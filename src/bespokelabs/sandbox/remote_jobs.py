"""Opt-in, provider-free client for the existing hosted-job HTTP routes.

No retries, provider fallback, cookie authentication, or redirect following are
performed. Transport errors leave the remote operation's outcome unknown.
"""

from __future__ import annotations

import http.client
import json
import math
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterator, Mapping
from dataclasses import asdict
from datetime import datetime
from typing import Annotated, Any, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field, field_validator

from bespokelabs.sandbox.remote import (
    ExtraHeaders,
    RemoteSandboxError,
    _normalize_api_prefix,
    _resolve_extra_headers,
    _sanitize_url_for_repr,
    _validate_extra_headers,
)
from bespokelabs.sandbox.token_source import (
    DEFAULT_REFRESH_MARGIN_SECS,
    CreateApprovalRequest,
    Token,
    TokenSource,
    _normalize_create_approval,
    _TokenManager,
    extract_jwt_jti,
    is_token_expired_response,
    resolve_job_route_auth,
)
from bespokelabs.sandbox.types import JobSpec, JobState

_MISSING: Any = object()

_MAX_REQUEST_BYTES = 64 * 1024
_MAX_RESPONSE_BYTES = 8 * 1024 * 1024  # JSON escaping of a 1 MiB log tail.
_MAX_SSE_LINE_BYTES = 128 * 1024
_MAX_SSE_FRAME_BYTES = 256 * 1024
_MAX_ERROR_BYTES = 4096
_MAX_DEDUP_CHARS = 64 * 1024
_VALID_PHASES = frozenset(
    {"reserved", "submitting", "uncertain", "active", "terminal"}
)
_VALID_STATES = frozenset(s.value for s in JobState)
_ID_PATTERN = r"[A-Za-z0-9_-]{1,255}"


class RemoteJobError(RemoteSandboxError):
    """Sanitized HTTP/protocol error; never proof of remote job failure.

    ``outcome`` remains ``unknown``, including for submit/cancel timeouts.
    ``retryable`` describes transport availability, not permission to submit a
    new operation. Recover a lost submit response with the SAME key and payload.
    """


class _Response(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


# Matches ``bespokelabs.sandbox.jobs.models.FAILURE_REASON_PATTERN`` so every
# server-accepted adapter failure reason is valid for the remote client SDK.
_REASON_PATTERN = r"^[a-z][a-z0-9_]{0,63}$"
_Reason = Annotated[str, Field(pattern=_REASON_PATTERN)]


class RemoteJobTaskFailure(_Response):
    """One failed task of a multi-task job: its index and why it failed."""

    index: int = Field(ge=0, lt=2**31)
    exit_code: int | None = Field(ge=-(2**31), lt=2**31)
    reason: _Reason | None


class RemoteJobTasks(_Response):
    """Task counts of a multi-task job by outcome, and its first failures.

    ``other`` counts tasks that neither succeeded nor failed. ``failures`` is
    bounded; ``truncated`` says the job had more than are listed.
    """

    count: int = Field(ge=0, lt=2**31)
    succeeded: int = Field(ge=0, lt=2**31)
    failed: int = Field(ge=0, lt=2**31)
    other: int = Field(ge=0, lt=2**31)
    failures: tuple[RemoteJobTaskFailure, ...] = Field(max_length=20)
    truncated: bool


class RemoteJobResult(_Response):
    """Allowlisted terminal snapshot, not stdout or a native JobStatus.

    Nullable fields are preserved exactly; absent exit codes are not zero.
    Timestamps remain timezone-aware ISO strings as returned by the service.
    ``reason`` tells ``quota_exceeded`` and ``capacity_unavailable`` apart
    from the generic ``batch_failed``. ``tasks`` is ``None`` for a single-task
    job, whose response carries no such key.
    """

    state: Literal["succeeded", "failed", "cancelled"] | None
    exit_code: int | None = Field(ge=-(2**31), lt=2**31)
    reason: _Reason | None
    started_at: str | None = Field(max_length=64)
    finished_at: str | None = Field(max_length=64)
    tasks: RemoteJobTasks | None = None

    @field_validator("started_at", "finished_at")
    @classmethod
    def _timestamp(cls, value: str | None) -> str | None:
        if value is not None and datetime.fromisoformat(value).tzinfo is None:
            raise ValueError("Timezone required")
        return value


class RemoteJobStatus(_Response):
    """Hosted observation including durable phase and confidence.

    Do not interpret cancellation intent, a missing provider observation, or a
    last-known state as verified completion. This deliberately does not reuse
    native JobStatus.done (where UNKNOWN has different terminal semantics).
    """

    id: str = Field(pattern="^" + _ID_PATTERN + "$", max_length=255)
    backend: str = Field(min_length=1, max_length=255)
    phase: Literal["reserved", "submitting", "uncertain", "active", "terminal"]
    state: JobState | None
    confidence: Literal[
        "unobserved", "verified", "missing", "unavailable", "ownership_conflict"
    ]
    cancel_requested: bool
    error_code: (
        Literal[
            "submit_unconfirmed",
            "provider_missing",
            "ownership_conflict",
            "provider_unavailable",
            "cancel_unavailable",
            "cancel_unconfirmed",
        ]
        | None
    )
    result: RemoteJobResult | None
    #: Present only when the service chose the job's region among several.
    region: str | None = Field(
        default=None, pattern="^[a-zA-Z0-9_.:-]+$", max_length=255
    )

    #: The provider's own name for the job, when the service is configured
    #: to return it; use it to find the job in the provider's logs or bill.
    provider_resource_id: str | None = Field(
        default=None, pattern="^[A-Za-z0-9_.:/-]+$", max_length=1024
    )
    owner_ref: str | None = Field(default=None, min_length=1, max_length=255)
    approval_id: str | None = Field(default=None, min_length=1, max_length=255)
    labels: dict[str, str] | None = Field(default=None, max_length=64)
    cost: dict[str, Any] | None = Field(default=None)

    @field_validator("id")
    @classmethod
    def _job_id(cls, value: str) -> str:
        return _identifier(value)


class RemoteJobList(_Response):
    """One cursor-paginated page of durable hosted jobs for this org."""

    items: tuple[RemoteJobStatus, ...] = Field(max_length=200)
    next_cursor: str | None = Field(default=None, max_length=256)


class _ResultResponse(_Response):
    result: RemoteJobResult | None


class _LogsResponse(_Response):
    logs: str = Field(max_length=1024 * 1024)

    @field_validator("logs")
    @classmethod
    def _log_bytes(cls, value: str) -> str:
        if len(value.encode("utf-8")) > 1024 * 1024:
            raise ValueError("Log limit exceeded")
        return value


class _NoRedirect(urllib.request.HTTPRedirectHandler):

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_ResponseT = TypeVar("_ResponseT", bound=_Response)


def _identifier(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(_ID_PATTERN, value):
        raise ValueError("job_id must be a bounded opaque path identifier")
    return value


def _build_list_query(
    *,
    phase: str | None = None,
    state: JobState | str | None = None,
    backend: str | None = None,
    cursor: str | None = None,
    limit: int = 50,
) -> str:
    """Validate hosted-job list filters and return the encoded query string."""
    if type(limit) is not int or not 1 <= limit <= 200:
        raise ValueError("limit must be an integer between 1 and 200")
    params: dict[str, str] = {"limit": str(limit)}
    if phase is not None:
        if not isinstance(phase, str) or phase not in _VALID_PHASES:
            raise ValueError("Invalid hosted-job phase")
        params["phase"] = phase
    if state is not None:
        state_value = state.value if isinstance(state, JobState) else state
        if not isinstance(state_value, str) or state_value not in _VALID_STATES:
            raise ValueError("Invalid hosted-job state")
        params["state"] = state_value
    if backend is not None:
        if not isinstance(backend, str) or not re.fullmatch(
            r"[A-Za-z0-9_.-]{1,255}", backend
        ):
            raise ValueError("Invalid hosted-job backend")
        params["backend"] = backend
    if cursor is not None:
        if not isinstance(cursor, str) or not re.fullmatch(
            r"[A-Za-z0-9_-]{1,256}", cursor
        ):
            raise ValueError("Invalid pagination cursor")
        params["cursor"] = cursor
    return urllib.parse.urlencode(params)


def _header(value: str, name: str, maximum: int) -> str:
    if not isinstance(value, str) or not re.fullmatch(
        rf"[\x21-\x7e]{{1,{maximum}}}", value
    ):
        raise ValueError(
            f"{name} must contain 1 to {maximum} visible ASCII characters"
        )
    return value


def _strip_suffix_prefix_overlap(emitted: str, chunk: str) -> str:
    """Strip the longest suffix of ``emitted`` that matches a prefix of ``chunk``."""
    tail = emitted[-_MAX_DEDUP_CHARS:]
    limit = min(len(tail), len(chunk))
    for size in range(limit, 0, -1):
        if tail.endswith(chunk[:size]):
            return chunk[size:]
    return chunk


def _approval_error_context(approval: str | None) -> dict[str, Any] | None:
    """Return safe idempotency metadata from an unverified JWT approval ``jti``."""
    if approval is None:
        return None
    jti = extract_jwt_jti(approval)
    if jti is None:
        return None
    return {"approval_id": jti, "idempotency_key": f"approval:{jti}"}


def _extra_headers(value: object) -> dict[str, str]:
    """Validate caller headers; errors never reflect caller input."""
    return _validate_extra_headers(value, error_cls=RemoteJobError)


def _base_url(value: str) -> str:
    # Reject ambiguous encodings before urlsplit can strip control characters.
    if not isinstance(value, str) or not re.fullmatch(r"[\x21-\x7e]+", value):
        raise ValueError("Invalid base_url")
    try:
        url = urllib.parse.urlsplit(value)
        if (
            url.scheme not in {"http", "https"}
            or not url.hostname
            or url.username is not None
            or url.password is not None
            or url.query
            or url.fragment
            or "?" in value
            or "#" in value
            or "\\" in value
            or "%" in url.netloc
            or url.port == 0
        ):
            raise ValueError()
        path = url.path.rstrip("/")
        if path and (
            not path.startswith("/")
            or any(
                not re.fullmatch(_ID_PATTERN, p) for p in path[1:].split("/")
            )
        ):
            raise ValueError()
        return urllib.parse.urlunsplit((url.scheme, url.netloc, path, "", ""))
    except ValueError:
        raise ValueError("Invalid base_url") from None


class JobClient:
    """Synchronous client for an explicitly enabled hosted-job API.

    ``base_url`` is an HTTP(S) origin with an optional plain path prefix; it
    must not contain credentials, query parameters, fragments or dot segments.
    ``api_prefix`` defaults to ``"/v1"`` and is prepended to every route path
    after ``base_url`` (pass ``""`` or ``"/"`` when routing through a gateway
    that mounts the routes directly under ``base_url``).
    Use HTTPS except for trusted local testing. Only the supplied bearer key is
    sent: no dashboard cookies, CSRF tokens, admin headers or ambient API keys.
    ``extra_headers`` optionally adds caller-supplied headers, for a platform
    that authenticates requests in front of the service. It is a mapping, or a
    zero-argument callable returning one that is evaluated for every request so
    a short-lived credential can be refreshed. It cannot set a header this
    client owns; an invalid value raises RemoteJobError before anything is sent.
    Like RemoteSandboxClient, the timeout defaults to 60 seconds and urllib's
    environment proxy handling is used; set ``trust_env=False`` to disable it.
    Redirects are always rejected, including same-origin redirects, to avoid
    credential forwarding and implicit POST replays. Instances contain no job
    registry and do not own remote resources or cancel on close/destruction.
    """

    def __init__(
        self,
        base_url: str,
        api_key: str | None = None,
        *,
        timeout_secs: float = 60,
        trust_env: bool = True,
        extra_headers: ExtraHeaders | None = None,
        api_prefix: str = "/v1",
        token_source: TokenSource | None = None,
        refresh_margin_secs: float = DEFAULT_REFRESH_MARGIN_SECS,
    ) -> None:
        self._base_url = _base_url(base_url)
        self._api_prefix = _normalize_api_prefix(api_prefix)
        if api_key is None and token_source is None:
            raise ValueError("Either api_key or token_source must be provided")
        self._api_key = (
            _header(api_key, "api_key", 4096) if api_key is not None else None
        )
        self._token_manager = (
            _TokenManager(token_source, refresh_margin_secs=refresh_margin_secs)
            if token_source is not None
            else None
        )
        if (
            isinstance(timeout_secs, bool)
            or not isinstance(timeout_secs, (int, float))
            or not math.isfinite(timeout_secs)
            or timeout_secs <= 0
        ):
            raise ValueError("timeout_secs must be positive and finite")
        if type(trust_env) is not bool:
            raise ValueError("trust_env must be a boolean")
        # A mapping is copied once; a callable is validated on every request.
        self._extra_headers: (
            dict[str, str] | Callable[[], Mapping[str, str]] | None
        ) = extra_headers
        if extra_headers is not None and not callable(extra_headers):
            self._extra_headers = _extra_headers(extra_headers)
        self._timeout_secs = timeout_secs
        self._opener = urllib.request.build_opener(
            urllib.request.ProxyHandler(None if trust_env else {}),
            _NoRedirect(),
        )

    def __repr__(self) -> str:
        safe_url = _sanitize_url_for_repr(self._base_url)
        return (
            f"JobClient(base_url={safe_url!r}, "
            f"api_prefix={self._api_prefix!r})"
        )

    def job(self, job_id: str) -> RemoteJob:
        """Return a handle for ``job_id`` without making an HTTP request.

        The handle reuses this client's authentication (including its
        ``token_source`` and token cache) on every subsequent call.
        """
        return RemoteJob(self, _identifier(job_id))

    def submit(
        self,
        spec: JobSpec,
        *,
        binding_id: str,
        idempotency_key: str | None = _MISSING,
        binding_version: int | None = None,
        approval: str | Token | None = None,
    ) -> RemoteJobStatus:
        """Submit once; caller MUST persist and reuse the key on uncertainty.

        The server scopes the key to the authenticated organization and rejects
        changed payloads/bindings with 409. No key is generated automatically.
        When using a ``token_source`` or explicit ``approval``,
        ``idempotency_key`` may be omitted so the approval's own identifier
        (``approval:<jti>``) acts as the idempotency key. On an ambiguous
        transport or server failure, ``RemoteJobError.context`` includes
        ``approval_id`` and ``idempotency_key`` (when the approval is a JWT
        carrying ``jti``); pass the same ``approval`` token (or reuse the same
        ``idempotency_key`` with a caching ``token_source``) to replay safely.
        Replays still require server admission and the original binding version;
        pass ``binding_version`` to pin a replay across a binding rotation.
        """
        explicit_approval_tok: Token | None = None
        if approval is not None:
            explicit_approval_tok = _normalize_create_approval(
                approval, op="submit"
            )
        uses_approval = (
            self._token_manager is not None or explicit_approval_tok is not None
        )
        if not uses_approval:
            if idempotency_key is _MISSING:
                raise TypeError(
                    "JobClient.submit() missing 1 required keyword-only "
                    "argument: 'idempotency_key'"
                )
            key: str | None = _header(idempotency_key, "idempotency_key", 512)  # type: ignore[arg-type]
        elif idempotency_key is _MISSING or idempotency_key is None:
            key = None
        else:
            key = _header(idempotency_key, "idempotency_key", 512)
        if not isinstance(binding_id, str) or not 1 <= len(binding_id) <= 255:
            raise ValueError("binding_id must contain 1 to 255 characters")
        if binding_version is not None and (
            type(binding_version) is not int or binding_version < 1
        ):
            raise ValueError("binding_version must be a positive integer")
        if not isinstance(spec, JobSpec):
            raise ValueError("spec must be a JobSpec")
        spec_payload = asdict(spec)
        if spec_payload.pop("snapshot_id", None) is not None:
            raise ValueError("Hosted jobs do not support JobSpec.snapshot_id")
        if spec_payload.pop("files", None) is not None:
            raise ValueError("Hosted jobs do not support JobSpec.files")
        if spec_payload.pop("keep_after_exit", False):
            raise ValueError(
                "Hosted jobs do not support JobSpec.keep_after_exit"
            )
        payload: dict[str, object] = {
            "binding_id": binding_id,
            "spec": spec_payload,
        }
        if binding_version is not None:
            payload["binding_version"] = binding_version
        try:
            if uses_approval:
                body = json.dumps(
                    payload,
                    allow_nan=False,
                    separators=(",", ":"),
                    sort_keys=True,
                ).encode("utf-8")
            else:
                body = json.dumps(payload, allow_nan=False).encode("utf-8")
        except (TypeError, ValueError, OverflowError, RecursionError):
            raise ValueError("spec must contain finite JSON values") from None
        if len(body) > _MAX_REQUEST_BYTES:
            raise ValueError("Hosted-job request exceeds 64 KiB")
        approval_req = (
            CreateApprovalRequest(
                resource_kind="job",
                method="POST",
                path=self._api_prefix + "/jobs",
                body=body,
                json_body=payload,
                idempotency_key=key,
            )
            if self._token_manager is not None and explicit_approval_tok is None
            else None
        )
        return self._request(
            "POST",
            "/jobs",
            RemoteJobStatus,
            body=body,
            key=key,
            expected=202,
            create_approval=approval_req,
            explicit_approval=explicit_approval_tok,
        )

    def list(
        self,
        *,
        phase: str | None = None,
        state: str | JobState | None = None,
        backend: str | None = None,
        cursor: str | None = None,
        limit: int = 50,
    ) -> RemoteJobList:
        """List durable jobs for the authenticated organization, newest first."""
        query = _build_list_query(
            phase=phase,
            state=state,
            backend=backend,
            cursor=cursor,
            limit=limit,
        )
        return self._request("GET", f"/jobs?{query}", RemoteJobList)

    def find(self, idempotency_key: str) -> RemoteJobStatus | None:
        """Return the job submitted under this key, or None if there is none.

        Recovers the job of an earlier attempt without resending its payload.
        The key is scoped to the authenticated organization. It is a read: a
        job still ``reserved`` is returned as such and only a replay of the
        submission dispatches it. ``None`` means no submission with this key
        reached the service's database, not that none is in flight.
        """
        key = _header(idempotency_key, "idempotency_key", 512)
        try:
            return self._request("GET", "/jobs", RemoteJobStatus, key=key)
        except RemoteJobError as exc:
            if exc.status_code == 404:
                return None
            raise

    def status(self, job_id: str) -> RemoteJobStatus:
        """Read/refresh a hosted observation; uncertainty is not completion."""
        return self._request(
            "GET", f"/jobs/{_identifier(job_id)}", RemoteJobStatus
        )

    def result(self, job_id: str) -> RemoteJobResult | None:
        """Return the terminal snapshot, or None (not a success assertion)."""
        return self._request(
            "GET", f"/jobs/{_identifier(job_id)}/result", _ResultResponse
        ).result

    def logs(self, job_id: str, *, tail: int = 1000) -> str:
        """Read at most 1000 log entries / 1 MiB, not a streaming log API."""
        job_id = _identifier(job_id)
        if type(tail) is not int or not 0 <= tail <= 1000:
            raise ValueError("tail must be an integer between 0 and 1000")
        return self._request(
            "GET", f"/jobs/{job_id}/logs?tail={tail}", _LogsResponse
        ).logs

    def stream_logs(
        self, job_id: str, *, tail: int = 1000, follow: bool = False
    ) -> Iterator[str]:
        """Stream log text chunks over SSE with bounded frame and total limits."""
        job_id = _identifier(job_id)
        if type(tail) is not int or not 0 <= tail <= 1000:
            raise ValueError("tail must be an integer between 0 and 1000")
        if type(follow) is not bool:
            raise ValueError("follow must be a boolean")
        follow_param = "true" if follow else "false"
        url = (
            f"{self._base_url}{self._api_prefix}/jobs/{job_id}/logs/stream"
            f"?tail={tail}&follow={follow_param}"
        )
        stream_auth = ("job", job_id, ("stream_logs",))

        def _open_stream(
            last_event_id: str | None, *, force_initial_refresh: bool = False
        ) -> tuple[Any, str | None]:
            for attempt in range(2):
                headers = self._caller_headers()
                auth_headers, used_token, _, _ = self._auth_headers(
                    create_approval=None,
                    resource_auth=stream_auth,
                    force_refresh=force_initial_refresh or attempt > 0,
                )
                headers.update(auth_headers)
                headers["Accept"] = "text/event-stream"
                if last_event_id is not None:
                    headers["Last-Event-ID"] = last_event_id
                request = urllib.request.Request(
                    url, headers=headers, method="GET"
                )
                try:
                    resp = self._opener.open(
                        request, timeout=self._timeout_secs
                    )
                except urllib.error.HTTPError as exc:
                    status = exc.code
                    err_body = b""
                    try:
                        err_body = exc.read(_MAX_ERROR_BYTES)
                    except (OSError, http.client.HTTPException):
                        pass
                    finally:
                        exc.close()
                    if (
                        attempt == 0
                        and self._token_manager is not None
                        and is_token_expired_response(status, err_body)
                    ):
                        self._token_manager.invalidate(
                            "job",
                            job_id,
                            ("stream_logs",),
                            failed_token=used_token,
                        )
                        continue
                    raise RemoteJobError(
                        f"Hosted-job HTTP request rejected (HTTP {status})",
                        status_code=status,
                        code="http_status",
                        op="stream_logs",
                    ) from None
                except (
                    OSError,
                    urllib.error.URLError,
                    http.client.HTTPException,
                ):
                    raise RemoteJobError(
                        "Hosted-job transport unavailable; remote outcome unknown",
                        code="connection",
                        op="stream_logs",
                        retryable=True,
                    ) from None
                content_type = (resp.headers.get("Content-Type") or "").lower()
                if resp.status != 200 or not content_type.startswith(
                    "text/event-stream"
                ):
                    status = resp.status
                    resp.close()
                    if status != 200:
                        raise RemoteJobError(
                            f"Unexpected hosted-job HTTP status (HTTP {status})",
                            status_code=status,
                            code="http_status",
                            op="stream_logs",
                        )
                    raise RemoteJobError(
                        "Invalid hosted-job log stream content type",
                        code="invalid_response",
                        op="stream_logs",
                    )
                return resp, used_token
            raise RemoteJobError(
                "Hosted-job HTTP request rejected (HTTP 401)",
                status_code=401,
                code="http_status",
                op="stream_logs",
            )

        response, current_token = _open_stream(None)

        def _iter_events() -> Iterator[str]:
            nonlocal response, current_token
            total_bytes = 0
            event_name = "message"
            data_lines: list[str] = []
            frame_bytes = 0
            frame_event_id: str | None = None
            last_event_id: str | None = None
            emitted_tail = ""
            dedup_pending = False
            dedup_snapshot = ""
            dedup_buf = ""
            saw_chunk_this_conn = False
            consecutive_empty_expiries = 0

            def dispatch_frame() -> tuple[str, str | None, str | None]:
                nonlocal event_name, data_lines, frame_bytes, frame_event_id
                current_id = frame_event_id
                frame_event_id = None
                if not data_lines:
                    event_name = "message"
                    frame_bytes = 0
                    return "none", None, current_id
                name = event_name
                raw_data = "\n".join(data_lines)
                event_name = "message"
                data_lines = []
                frame_bytes = 0
                try:
                    payload = json.loads(raw_data)
                except ValueError:
                    raise RemoteJobError(
                        "Invalid hosted-job log stream frame",
                        code="invalid_response",
                        op="stream_logs",
                    ) from None
                if not isinstance(payload, dict):
                    raise RemoteJobError(
                        "Invalid hosted-job log stream frame",
                        code="invalid_response",
                        op="stream_logs",
                    )
                if name == "done":
                    return "done", None, current_id
                if name == "token_expired":
                    return "token_expired", None, current_id
                if name == "error":
                    raise RemoteJobError(
                        "Hosted-job log stream failed",
                        code="stream_error",
                        op="stream_logs",
                    )
                if name == "message":
                    chunk = payload.get("chunk")
                    if not isinstance(chunk, str):
                        raise RemoteJobError(
                            "Invalid hosted-job log stream frame",
                            code="invalid_response",
                            op="stream_logs",
                        )
                    return "message", chunk, current_id
                raise RemoteJobError(
                    "Invalid hosted-job log stream event",
                    code="invalid_response",
                    op="stream_logs",
                )

            def _flush_dedup() -> str | None:
                nonlocal dedup_pending, dedup_buf, emitted_tail
                if not dedup_pending or not dedup_buf:
                    dedup_pending = False
                    dedup_buf = ""
                    return None
                remaining = _strip_suffix_prefix_overlap(
                    dedup_snapshot, dedup_buf
                )
                dedup_pending = False
                dedup_buf = ""
                if not remaining:
                    return None
                emitted_tail = (emitted_tail + remaining)[-_MAX_DEDUP_CHARS:]
                return remaining

            def _dedup_chunk(chunk: str, current_id: str | None) -> str | None:
                nonlocal last_event_id, emitted_tail
                nonlocal dedup_pending, dedup_buf
                if current_id is not None:
                    # Trust explicit server-issued event IDs; never suppress locally.
                    last_event_id = current_id
                    flushed = _flush_dedup() or ""
                    out = flushed + chunk
                    if out:
                        emitted_tail = (emitted_tail + out)[-_MAX_DEDUP_CHARS:]
                    return out
                if dedup_pending:
                    dedup_buf += chunk
                    if dedup_snapshot.endswith(dedup_buf):
                        dedup_buf = ""
                        dedup_pending = False
                        return None
                    if (
                        len(dedup_buf) < len(dedup_snapshot)
                        and dedup_buf in dedup_snapshot
                    ):
                        return None
                    return _flush_dedup()
                if chunk:
                    emitted_tail = (emitted_tail + chunk)[-_MAX_DEDUP_CHARS:]
                return chunk

            def _reconnect() -> None:
                nonlocal response, current_token, saw_chunk_this_conn
                nonlocal consecutive_empty_expiries, event_name, data_lines
                nonlocal frame_bytes, frame_event_id
                nonlocal dedup_pending, dedup_snapshot, dedup_buf
                if self._token_manager is None:
                    raise RemoteJobError(
                        "Hosted-job log stream token expired",
                        status_code=401,
                        code="token_expired",
                        op="stream_logs",
                    )
                if saw_chunk_this_conn:
                    consecutive_empty_expiries = 0
                else:
                    consecutive_empty_expiries += 1
                    if consecutive_empty_expiries > 3:
                        raise RemoteJobError(
                            "Hosted-job log stream token expired repeatedly",
                            status_code=401,
                            code="token_expired",
                            op="stream_logs",
                        )
                response.close()
                self._token_manager.invalidate(
                    "job",
                    job_id,
                    ("stream_logs",),
                    failed_token=current_token,
                )
                resume_id = last_event_id if tail != 0 else None
                response, current_token = _open_stream(
                    resume_id, force_initial_refresh=True
                )
                if tail > 0 and emitted_tail:
                    dedup_pending = True
                    dedup_snapshot = emitted_tail
                    dedup_buf = ""
                else:
                    dedup_pending = False
                    dedup_snapshot = ""
                    dedup_buf = ""
                saw_chunk_this_conn = False
                event_name = "message"
                data_lines = []
                frame_bytes = 0
                frame_event_id = None

            try:
                while True:
                    try:
                        raw_line = response.readline(_MAX_SSE_LINE_BYTES + 1)
                    except (
                        OSError,
                        urllib.error.URLError,
                        http.client.HTTPException,
                    ):
                        raise RemoteJobError(
                            "Hosted-job log stream interrupted",
                            code="connection",
                            op="stream_logs",
                            retryable=True,
                        ) from None
                    if not raw_line:
                        kind, chunk, current_id = dispatch_frame()
                        if kind == "token_expired":
                            flushed = _flush_dedup()
                            if flushed is not None:
                                saw_chunk_this_conn = True
                                yield flushed
                            _reconnect()
                            continue
                        if chunk is not None:
                            out = _dedup_chunk(chunk, current_id)
                            if out is not None:
                                yield out
                        flushed = _flush_dedup()
                        if flushed is not None:
                            yield flushed
                        return
                    if len(raw_line) > _MAX_SSE_LINE_BYTES:
                        raise RemoteJobError(
                            "Hosted-job log stream line limit exceeded",
                            code="invalid_response",
                            op="stream_logs",
                        )
                    total_bytes += len(raw_line)
                    if total_bytes > _MAX_RESPONSE_BYTES:
                        raise RemoteJobError(
                            "Hosted-job log stream size limit exceeded",
                            code="invalid_response",
                            op="stream_logs",
                        )
                    try:
                        line = raw_line.decode("utf-8")
                    except UnicodeDecodeError:
                        raise RemoteJobError(
                            "Invalid UTF-8 in hosted-job log stream",
                            code="invalid_response",
                            op="stream_logs",
                        ) from None
                    stripped = line.rstrip("\r\n")
                    if stripped == "":
                        kind, chunk, current_id = dispatch_frame()
                        if kind == "token_expired":
                            flushed = _flush_dedup()
                            if flushed is not None:
                                saw_chunk_this_conn = True
                                yield flushed
                            _reconnect()
                            continue
                        if chunk is not None:
                            out = _dedup_chunk(chunk, current_id)
                            if out is not None:
                                saw_chunk_this_conn = True
                                yield out
                        if kind == "done":
                            flushed = _flush_dedup()
                            if flushed is not None:
                                yield flushed
                            return
                        continue
                    if stripped.startswith(":"):
                        continue
                    frame_bytes += len(raw_line)
                    if frame_bytes > _MAX_SSE_FRAME_BYTES:
                        raise RemoteJobError(
                            "Hosted-job log stream frame limit exceeded",
                            code="invalid_response",
                            op="stream_logs",
                        )
                    field, sep, value = stripped.partition(":")
                    if value.startswith(" "):
                        value = value[1:]
                    if not sep:
                        continue
                    if field == "event":
                        event_name = value
                    elif field == "data":
                        data_lines.append(value)
                    elif field == "id" and re.fullmatch(
                        r"[\x21-\x7e]{1,512}", value
                    ):
                        frame_event_id = value
            finally:
                response.close()

        return _iter_events()

    def wait(
        self,
        job_id: str,
        *,
        timeout_secs: float | None = None,
        poll_interval_secs: float = 1.0,
        request_wait_secs: float = 30.0,
    ) -> RemoteJobStatus:
        """Wait for a hosted job to reach terminal phase via server-side wait."""
        job_id = _identifier(job_id)
        if timeout_secs is not None and (
            isinstance(timeout_secs, bool)
            or not isinstance(timeout_secs, (int, float))
            or not math.isfinite(timeout_secs)
            or timeout_secs < 0
        ):
            raise ValueError("timeout_secs must be nonnegative and finite")
        if (
            isinstance(poll_interval_secs, bool)
            or not isinstance(poll_interval_secs, (int, float))
            or not math.isfinite(poll_interval_secs)
            or not 0.1 <= poll_interval_secs <= 10.0
        ):
            raise ValueError("poll_interval_secs must be between 0.1 and 10.0")
        if (
            isinstance(request_wait_secs, bool)
            or not isinstance(request_wait_secs, (int, float))
            or not math.isfinite(request_wait_secs)
            or not 0 < request_wait_secs <= 60.0
        ):
            raise ValueError("request_wait_secs must be between 0 and 60.0")
        deadline = (
            None if timeout_secs is None else time.monotonic() + timeout_secs
        )
        while True:
            if deadline is not None:
                remaining = max(0.0, deadline - time.monotonic())
                wait_for = min(float(request_wait_secs), remaining)
            else:
                wait_for = float(request_wait_secs)
            query = urllib.parse.urlencode(
                {
                    "timeout_secs": f"{wait_for:g}",
                    "poll_interval_secs": f"{float(poll_interval_secs):g}",
                }
            )
            status = self._request(
                "GET",
                f"/jobs/{job_id}/wait?{query}",
                RemoteJobStatus,
                timeout_secs=max(self._timeout_secs, wait_for + 15.0),
            )
            if status.phase == "terminal":
                return status
            if deadline is not None and time.monotonic() >= deadline:
                return status

    def cancel(self, job_id: str) -> RemoteJobStatus:
        """Persist cancellation intent; response is not proof of cloud closure."""
        return self._request(
            "POST", f"/jobs/{_identifier(job_id)}/cancel", RemoteJobStatus
        )

    def _caller_headers(self) -> dict[str, str]:
        return _resolve_extra_headers(
            self._extra_headers, error_cls=RemoteJobError
        )

    def _auth_headers(
        self,
        *,
        create_approval: CreateApprovalRequest | None,
        resource_auth: tuple[str, str, tuple[str, ...]] | None,
        force_refresh: bool,
        explicit_approval: Token | None = None,
    ) -> tuple[dict[str, str], str | None, bytes | None, str | None]:
        if explicit_approval is not None:
            if self._api_key is None:
                auth_headers = {
                    "Authorization": f"Bearer {explicit_approval.value}"
                }
            else:
                auth_headers = {
                    "Authorization": f"Bearer {self._api_key}",
                    "X-Create-Approval": explicit_approval.value,
                }
            return (
                auth_headers,
                explicit_approval.value,
                explicit_approval.body,
                explicit_approval.idempotency_key,
            )
        if self._token_manager is None:
            assert self._api_key is not None
            return (
                {"Authorization": f"Bearer {self._api_key}"},
                None,
                None,
                None,
            )
        if create_approval is not None:
            approval = self._token_manager.get_create_approval(
                create_approval, force_refresh=force_refresh
            )
            if self._api_key is None:
                auth_headers = {"Authorization": f"Bearer {approval.value}"}
            else:
                auth_headers = {
                    "Authorization": f"Bearer {self._api_key}",
                    "X-Create-Approval": approval.value,
                }
            return (
                auth_headers,
                approval.value,
                approval.body,
                approval.idempotency_key,
            )
        if resource_auth is not None:
            kind, resource_id, actions = resource_auth
            token = self._token_manager.get_resource_token(
                kind, resource_id, actions, force_refresh=force_refresh
            )
            return {"Authorization": f"Bearer {token}"}, token, None, None
        if self._api_key is not None:
            return (
                {"Authorization": f"Bearer {self._api_key}"},
                None,
                None,
                None,
            )
        raise RemoteJobError(
            "An api_key is required for organization-wide routes; "
            "per-resource tokens cannot access this endpoint.",
            code="authentication",
            op="auth",
        )

    def _request(
        self,
        method: str,
        path: str,
        model: type[_ResponseT],
        *,
        body: bytes | None = None,
        key: str | None = None,
        expected: int = 200,
        timeout_secs: float | None = None,
        create_approval: CreateApprovalRequest | None = None,
        explicit_approval: Token | None = None,
    ) -> _ResponseT:
        is_approval_call = (
            create_approval is not None or explicit_approval is not None
        )
        resource_auth = (
            resolve_job_route_auth(method, path)
            if self._token_manager is not None and not is_approval_call
            else None
        )
        # Never auto-mint a replacement approval when the caller pinned one.
        can_refresh = (
            self._token_manager is not None
            and explicit_approval is None
            and (resource_auth is not None or create_approval is not None)
        )
        request_timeout = (
            self._timeout_secs if timeout_secs is None else timeout_secs
        )
        limit = (
            _MAX_RESPONSE_BYTES
            if model in {_LogsResponse, RemoteJobList}
            else _MAX_REQUEST_BYTES
        )
        raw = b""
        approval_ctx: dict[str, Any] | None = None
        for attempt in range(2):
            headers = self._caller_headers()
            auth_headers, used_token, override_body, override_key = (
                self._auth_headers(
                    create_approval=create_approval,
                    resource_auth=resource_auth,
                    force_refresh=attempt > 0,
                    explicit_approval=explicit_approval,
                )
            )
            effective_body = (
                override_body if override_body is not None else body
            )
            effective_key = (
                _header(override_key, "idempotency_key", 512)
                if override_key is not None
                else key
            )
            approval_ctx = (
                _approval_error_context(used_token)
                if is_approval_call
                else None
            )
            if effective_key is not None and is_approval_call:
                approval_ctx = dict(approval_ctx or {})
                approval_ctx["idempotency_key"] = effective_key
            headers.update(auth_headers)
            headers["Accept"] = "application/json"
            if effective_body is not None:
                headers["Content-Type"] = "application/json"
            if effective_key is not None:
                headers["Idempotency-Key"] = effective_key
            request = urllib.request.Request(
                self._base_url + self._api_prefix + path,
                data=effective_body,
                headers=headers,
                method=method,
            )
            try:
                with self._opener.open(
                    request, timeout=request_timeout
                ) as response:
                    if response.status != expected:
                        raise RemoteJobError(
                            "Unexpected hosted-job HTTP status "
                            f"(HTTP {response.status})",
                            status_code=response.status,
                            code="http_status",
                            op="http_request",
                            context=approval_ctx,
                        )
                    raw = response.read(limit + 1)
                break
            except urllib.error.HTTPError as exc:
                status = exc.code
                # Never reflect server/proxy error bodies, URLs or headers.
                err_body = b""
                try:
                    err_body = exc.read(_MAX_ERROR_BYTES)
                except (OSError, http.client.HTTPException):
                    pass
                finally:
                    exc.close()
                if (
                    attempt == 0
                    and can_refresh
                    and is_token_expired_response(status, err_body)
                ):
                    if resource_auth is not None:
                        assert self._token_manager is not None
                        self._token_manager.invalidate(
                            resource_auth[0],
                            resource_auth[1],
                            resource_auth[2],
                            failed_token=used_token,
                        )
                    elif create_approval is not None:
                        assert self._token_manager is not None
                        self._token_manager.invalidate_create_approval(
                            create_approval,
                            failed_token=used_token,
                        )
                    continue
                raise RemoteJobError(
                    f"Hosted-job HTTP request rejected (HTTP {status})",
                    status_code=status,
                    code="http_status",
                    op="http_request",
                    context=approval_ctx if status >= 500 else None,
                ) from None
            except (OSError, urllib.error.URLError, http.client.HTTPException):
                raise RemoteJobError(
                    "Hosted-job transport unavailable; remote outcome unknown",
                    code="connection",
                    op="http_request",
                    retryable=True,
                    context=approval_ctx,
                ) from None
        try:
            if len(raw) > limit:
                raise ValueError()
            parsed = model.model_validate_json(raw)
        except (ValueError, RecursionError):
            raise RemoteJobError(
                "Invalid or oversized hosted-job response; remote outcome unknown",
                code="invalid_response",
                op="http_request",
                context=approval_ctx,
            ) from None
        if create_approval is not None and self._token_manager is not None:
            self._token_manager.consume_create_approval(create_approval)
        return parsed


class RemoteJob:
    """Handle for a single hosted job addressed through :class:`JobClient`."""

    def __init__(self, client: JobClient, job_id: str) -> None:
        self._client = client
        self.id = _identifier(job_id)

    def __repr__(self) -> str:
        return f"RemoteJob(id={self.id!r})"

    def status(self) -> RemoteJobStatus:
        """Read/refresh the hosted job observation."""
        return self._client.status(self.id)

    def result(self) -> RemoteJobResult | None:
        """Return the terminal snapshot, or ``None`` if not terminal."""
        return self._client.result(self.id)

    def logs(self, *, tail: int = 1000) -> str:
        """Read the bounded log tail for this job."""
        return self._client.logs(self.id, tail=tail)

    def stream_logs(
        self, *, tail: int = 1000, follow: bool = False
    ) -> Iterator[str]:
        """Stream log chunks over SSE for this job."""
        return self._client.stream_logs(self.id, tail=tail, follow=follow)

    def wait(
        self,
        *,
        timeout_secs: float | None = None,
        poll_interval_secs: float = 1.0,
        request_wait_secs: float = 30.0,
    ) -> RemoteJobStatus:
        """Wait for this job to reach terminal phase via server-side wait."""
        return self._client.wait(
            self.id,
            timeout_secs=timeout_secs,
            poll_interval_secs=poll_interval_secs,
            request_wait_secs=request_wait_secs,
        )

    def cancel(self) -> RemoteJobStatus:
        """Request cancellation of this job."""
        return self._client.cancel(self.id)
