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
from typing import Annotated, Literal, TypeVar

from pydantic import BaseModel, ConfigDict, Field, field_validator

from bespokelabs.sandbox.remote import RemoteSandboxError
from bespokelabs.sandbox.types import JobSpec, JobState

_MAX_REQUEST_BYTES = 64 * 1024
_MAX_RESPONSE_BYTES = 8 * 1024 * 1024  # JSON escaping of a 1 MiB log tail.
_MAX_SSE_LINE_BYTES = 128 * 1024
_MAX_SSE_FRAME_BYTES = 256 * 1024
_MAX_ERROR_BYTES = 4096
_VALID_PHASES = frozenset(
    {"reserved", "submitting", "uncertain", "active", "terminal"}
)
_VALID_STATES = frozenset(s.value for s in JobState)
_ID_PATTERN = r"[A-Za-z0-9_-]{1,255}"
_MAX_EXTRA_HEADERS = 32
_MAX_HEADER_NAME_CHARS = 256
_MAX_HEADER_VALUE_CHARS = 8192
# Headers this client or its urllib transport sets; a caller cannot replace them.
_PROTECTED_HEADERS = frozenset(
    {
        "authorization",
        "accept",
        "content-type",
        "idempotency-key",
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "user-agent",
    }
)

ExtraHeaders = Mapping[str, str] | Callable[[], Mapping[str, str]]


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

    @field_validator("id")
    @classmethod
    def _job_id(cls, value: str) -> str:
        return _identifier(value)


class RemoteJobList(_Response):
    """One cursor-paginated page of durable hosted jobs for this org."""

    items: tuple[RemoteJobStatus, ...] = Field(max_length=200)
    next_cursor: str | None = Field(default=None, max_length=128)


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


def _header(value: str, name: str, maximum: int) -> str:
    if not isinstance(value, str) or not re.fullmatch(
        rf"[\x21-\x7e]{{1,{maximum}}}", value
    ):
        raise ValueError(
            f"{name} must contain 1 to {maximum} visible ASCII characters"
        )
    return value


def _extra_headers_error(message: str) -> RemoteJobError:
    # Raised before any request is sent; messages never contain header values.
    return RemoteJobError(message, code="extra_headers", op="extra_headers")


def _extra_headers(value: object) -> dict[str, str]:
    """Validate caller headers; errors never reflect caller input."""
    if not isinstance(value, Mapping):
        raise _extra_headers_error(
            "extra_headers must be a mapping or a callable returning one"
        )
    if len(value) > _MAX_EXTRA_HEADERS:
        raise _extra_headers_error(
            f"extra_headers accepts at most {_MAX_EXTRA_HEADERS} headers"
        )
    headers: dict[str, str] = {}
    seen: set[str] = set()
    for name, item in value.items():
        # An HTTP token; excludes CR, LF, spaces and separators.
        if not isinstance(name, str) or not re.fullmatch(
            rf"[!#$%&'*+.^_`|~0-9A-Za-z-]{{1,{_MAX_HEADER_NAME_CHARS}}}", name
        ):
            raise _extra_headers_error(
                "extra_headers names must be HTTP tokens of 1 to"
                f" {_MAX_HEADER_NAME_CHARS} characters"
            )
        folded = name.lower()
        if folded in _PROTECTED_HEADERS:
            raise _extra_headers_error(
                f"extra_headers cannot set the client-owned header {folded!r}"
            )
        if folded in seen:
            raise _extra_headers_error(
                "extra_headers names must be unique ignoring case"
            )
        seen.add(folded)
        if not isinstance(item, str) or not re.fullmatch(
            rf"[\t\x20-\x7e]{{1,{_MAX_HEADER_VALUE_CHARS}}}", item
        ):
            raise _extra_headers_error(
                "extra_headers values must be 1 to"
                f" {_MAX_HEADER_VALUE_CHARS} printable ASCII characters"
                " without line breaks"
            )
        headers[name] = item
    return headers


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


class RemoteJobClient:
    """Synchronous client for an explicitly enabled hosted-job API.

    ``base_url`` is an HTTP(S) origin with an optional plain path prefix; it
    must not contain credentials, query parameters, fragments or dot segments.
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
        api_key: str,
        *,
        timeout_secs: float = 60,
        trust_env: bool = True,
        extra_headers: ExtraHeaders | None = None,
    ) -> None:
        self._base_url = _base_url(base_url)
        self._api_key = _header(api_key, "api_key", 4096)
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

    def submit(
        self,
        spec: JobSpec,
        *,
        binding_id: str,
        idempotency_key: str,
        binding_version: int | None = None,
    ) -> RemoteJobStatus:
        """Submit once; caller MUST persist and reuse the key on uncertainty.

        The server scopes the key to the authenticated organization and rejects
        changed payloads/bindings with 409. No key is generated automatically.
        Replays still require server admission and the original binding version;
        pass ``binding_version`` to pin a replay across a binding rotation.
        """
        key = _header(idempotency_key, "idempotency_key", 512)
        if not isinstance(binding_id, str) or not 1 <= len(binding_id) <= 255:
            raise ValueError("binding_id must contain 1 to 255 characters")
        if binding_version is not None and (
            type(binding_version) is not int or binding_version < 1
        ):
            raise ValueError("binding_version must be a positive integer")
        if not isinstance(spec, JobSpec):
            raise ValueError("spec must be a JobSpec")
        payload: dict[str, object] = {
            "binding_id": binding_id,
            "spec": asdict(spec),
        }
        if binding_version is not None:
            payload["binding_version"] = binding_version
        try:
            body = json.dumps(payload, allow_nan=False).encode("utf-8")
        except (TypeError, ValueError, OverflowError, RecursionError):
            raise ValueError("spec must contain finite JSON values") from None
        if len(body) > _MAX_REQUEST_BYTES:
            raise ValueError("Hosted-job request exceeds 64 KiB")
        return self._request(
            "POST",
            "/v1/jobs",
            RemoteJobStatus,
            body=body,
            key=key,
            expected=202,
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
        if type(limit) is not int or not 1 <= limit <= 200:
            raise ValueError("limit must be an integer between 1 and 200")
        params: dict[str, str] = {"limit": str(limit)}
        if phase is not None:
            if not isinstance(phase, str) or phase not in _VALID_PHASES:
                raise ValueError("Invalid hosted-job phase")
            params["phase"] = phase
        if state is not None:
            state_value = state.value if isinstance(state, JobState) else state
            if (
                not isinstance(state_value, str)
                or state_value not in _VALID_STATES
            ):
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
                r"[A-Za-z0-9_-]{1,128}", cursor
            ):
                raise ValueError("Invalid pagination cursor")
            params["cursor"] = cursor
        query = urllib.parse.urlencode(params)
        return self._request("GET", f"/v1/jobs?{query}", RemoteJobList)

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
            return self._request("GET", "/v1/jobs", RemoteJobStatus, key=key)
        except RemoteJobError as exc:
            if exc.status_code == 404:
                return None
            raise

    def status(self, job_id: str) -> RemoteJobStatus:
        """Read/refresh a hosted observation; uncertainty is not completion."""
        return self._request(
            "GET", f"/v1/jobs/{_identifier(job_id)}", RemoteJobStatus
        )

    def result(self, job_id: str) -> RemoteJobResult | None:
        """Return the terminal snapshot, or None (not a success assertion)."""
        return self._request(
            "GET", f"/v1/jobs/{_identifier(job_id)}/result", _ResultResponse
        ).result

    def logs(self, job_id: str, *, tail: int = 1000) -> str:
        """Read at most 1000 log entries / 1 MiB, not a streaming log API."""
        job_id = _identifier(job_id)
        if type(tail) is not int or not 0 <= tail <= 1000:
            raise ValueError("tail must be an integer between 0 and 1000")
        return self._request(
            "GET", f"/v1/jobs/{job_id}/logs?tail={tail}", _LogsResponse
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
        headers = self._caller_headers()
        headers.update(
            {
                "Authorization": f"Bearer {self._api_key}",
                "Accept": "text/event-stream",
            }
        )
        follow_param = "true" if follow else "false"
        request = urllib.request.Request(
            f"{self._base_url}/v1/jobs/{job_id}/logs/stream"
            f"?tail={tail}&follow={follow_param}",
            headers=headers,
            method="GET",
        )
        try:
            response = self._opener.open(request, timeout=self._timeout_secs)
        except urllib.error.HTTPError as exc:
            status = exc.code
            try:
                exc.read(_MAX_ERROR_BYTES)
            except (OSError, http.client.HTTPException):
                pass
            finally:
                exc.close()
            raise RemoteJobError(
                "Hosted-job HTTP request rejected",
                status_code=status,
                code="http_status",
                op="stream_logs",
            ) from None
        except (OSError, urllib.error.URLError, http.client.HTTPException):
            raise RemoteJobError(
                "Hosted-job transport unavailable; remote outcome unknown",
                code="connection",
                op="stream_logs",
                retryable=True,
            ) from None
        content_type = (response.headers.get("Content-Type") or "").lower()
        if response.status != 200 or not content_type.startswith(
            "text/event-stream"
        ):
            status = response.status
            response.close()
            if status != 200:
                raise RemoteJobError(
                    "Unexpected hosted-job HTTP status",
                    status_code=status,
                    code="http_status",
                    op="stream_logs",
                )
            raise RemoteJobError(
                "Invalid hosted-job log stream content type",
                code="invalid_response",
                op="stream_logs",
            )

        def _iter_events() -> Iterator[str]:
            total_bytes = 0
            event_name = "message"
            data_lines: list[str] = []
            frame_bytes = 0

            def dispatch_frame() -> tuple[bool, str | None]:
                nonlocal event_name, data_lines, frame_bytes
                if not data_lines:
                    event_name = "message"
                    frame_bytes = 0
                    return False, None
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
                    return True, None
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
                    return False, chunk
                raise RemoteJobError(
                    "Invalid hosted-job log stream event",
                    code="invalid_response",
                    op="stream_logs",
                )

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
                        done, chunk = dispatch_frame()
                        if chunk is not None:
                            yield chunk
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
                        done, chunk = dispatch_frame()
                        if chunk is not None:
                            yield chunk
                        if done:
                            return
                        continue
                    if stripped.startswith(":"):
                        continue
                    field, sep, value = stripped.partition(":")
                    if value.startswith(" "):
                        value = value[1:]
                    if not sep:
                        continue
                    if field == "event":
                        event_name = value
                    elif field == "data":
                        frame_bytes += len(value.encode("utf-8"))
                        if frame_bytes > _MAX_SSE_FRAME_BYTES:
                            raise RemoteJobError(
                                "Hosted-job log stream frame limit exceeded",
                                code="invalid_response",
                                op="stream_logs",
                            )
                        data_lines.append(value)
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
                f"/v1/jobs/{job_id}/wait?{query}",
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
            "POST", f"/v1/jobs/{_identifier(job_id)}/cancel", RemoteJobStatus
        )

    def _caller_headers(self) -> dict[str, str]:
        extra = self._extra_headers
        if extra is None:
            return {}
        if not callable(extra):
            return dict(extra)
        try:
            produced = extra()
        except Exception as exc:
            # The message may hold a credential; report only the type.
            raise _extra_headers_error(
                "extra_headers callable raised "
                f"{type(exc).__name__}; no request was sent"
            ) from None
        return _extra_headers(produced)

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
    ) -> _ResponseT:
        headers = self._caller_headers()
        headers.update(
            {
                "Authorization": f"Bearer {self._api_key}",
                "Accept": "application/json",
            }
        )
        if body is not None:
            headers["Content-Type"] = "application/json"
        if key is not None:
            headers["Idempotency-Key"] = key
        request = urllib.request.Request(
            self._base_url + path, data=body, headers=headers, method=method
        )
        request_timeout = (
            self._timeout_secs if timeout_secs is None else timeout_secs
        )
        try:
            with self._opener.open(
                request, timeout=request_timeout
            ) as response:
                if response.status != expected:
                    raise RemoteJobError(
                        "Unexpected hosted-job HTTP status",
                        status_code=response.status,
                        code="http_status",
                        op="http_request",
                    )
                limit = (
                    _MAX_RESPONSE_BYTES
                    if model in {_LogsResponse, RemoteJobList}
                    else _MAX_REQUEST_BYTES
                )
                raw = response.read(limit + 1)
        except urllib.error.HTTPError as exc:
            status = exc.code
            # Never parse or reflect server/proxy error bodies, URLs or headers.
            try:
                exc.read(_MAX_ERROR_BYTES)
            except (OSError, http.client.HTTPException):
                pass
            finally:
                exc.close()
            raise RemoteJobError(
                "Hosted-job HTTP request rejected",
                status_code=status,
                code="http_status",
                op="http_request",
            ) from None
        except (OSError, urllib.error.URLError, http.client.HTTPException):
            raise RemoteJobError(
                "Hosted-job transport unavailable; remote outcome unknown",
                code="connection",
                op="http_request",
                retryable=True,
            ) from None
        try:
            if len(raw) > limit:
                raise ValueError()
            return model.model_validate_json(raw)
        except (ValueError, RecursionError):
            raise RemoteJobError(
                "Invalid or oversized hosted-job response; remote outcome unknown",
                code="invalid_response",
                op="http_request",
            ) from None
