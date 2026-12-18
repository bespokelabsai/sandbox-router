"""HTTP client for using many sandboxes with one product API key."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from bespokelabs.sandbox.exceptions import (
    FeatureNotSupportedError,
    SandboxConfigurationError,
    TokenSourceError,
)
from bespokelabs.sandbox.token_source import (
    DEFAULT_REFRESH_MARGIN_SECS,
    CreateApprovalRequest,
    TokenSource,
    _TokenManager,
    is_token_expired_response,
    resolve_sandbox_route_auth,
)
from bespokelabs.sandbox.types import (
    ExposedPort,
    ExternalFunctions,
    FileInfo,
    NetworkPolicy,
    SandboxResult,
    SnapshotInfo,
    SnapshotKind,
)

_API_PREFIX_SEGMENT_RE = re.compile(r"[A-Za-z0-9_.-]{1,255}")
_MAX_API_PREFIX_CHARS = 1024
_MAX_API_PREFIX_SEGMENTS = 32
_MAX_EXTRA_HEADERS = 32
_MAX_HEADER_NAME_CHARS = 256
_MAX_HEADER_VALUE_CHARS = 8192
# Headers remote clients or urllib transport set; a caller cannot replace them.
_PROTECTED_HEADERS = frozenset(
    {
        "authorization",
        "x-create-approval",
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


class RemoteSandboxError(Exception):
    """The sandbox control plane rejected or could not serve a request."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        code: str = "unknown",
        backend: str | None = None,
        op: str | None = None,
        retryable: bool = False,
        outcome: str = "unknown",
        context: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.backend = backend
        self.op = op
        self.retryable = retryable
        self.outcome = outcome
        self.context = dict(context or {})


@dataclass
class RemoteSandboxResult(SandboxResult):
    """Execution output plus gateway metering information."""

    request_id: str = ""
    usage: dict[str, str] = field(default_factory=dict)


@dataclass
class RemoteAgentRunResult(RemoteSandboxResult):
    """Hosted agent output with separate, labeled LLM usage and cost."""

    text: str = ""
    agent_usage: dict[str, Any] = field(default_factory=dict)


def _sanitize_url_for_repr(url: str) -> str:
    """Redact userinfo and strip query/fragment from a URL for ``repr``."""
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return "[REDACTED_URL]"
    has_userinfo = (
        parsed.username is not None
        or parsed.password is not None
        or "@" in parsed.netloc
    )
    if not has_userinfo and not parsed.query and not parsed.fragment:
        return url
    if has_userinfo:
        host = parsed.hostname or ""
        if ":" in host:
            host = f"[{host}]"
        try:
            port = parsed.port
        except ValueError:
            port = None
        netloc = f"[REDACTED]@{host}" if host else "[REDACTED]"
        if port is not None:
            netloc = f"{netloc}:{port}"
    else:
        netloc = parsed.netloc
    return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))


def _normalize_api_prefix(value: str) -> str:
    """Validate and normalize a route prefix (e.g. '/v1/' -> '/v1')."""
    if not isinstance(value, str):
        raise ValueError("Invalid api_prefix")
    if value == "":
        return ""
    if (
        len(value) > _MAX_API_PREFIX_CHARS
        or not re.fullmatch(r"[\x21-\x7e]+", value)
        or "//" in value
        or any(ch in value for ch in ("?", "#", "\\", "%"))
    ):
        raise ValueError("Invalid api_prefix")
    stripped = value.strip("/")
    if not stripped:
        return ""
    segments = stripped.split("/")
    if len(segments) > _MAX_API_PREFIX_SEGMENTS or any(
        seg in {".", ".."} or not _API_PREFIX_SEGMENT_RE.fullmatch(seg)
        for seg in segments
    ):
        raise ValueError("Invalid api_prefix")
    return "/" + "/".join(segments)


def _validate_extra_headers(
    value: object,
    *,
    error_cls: type[RemoteSandboxError] = RemoteSandboxError,
) -> dict[str, str]:
    """Validate caller headers; errors never reflect caller input."""
    if not isinstance(value, Mapping):
        raise error_cls(
            "extra_headers must be a mapping or a callable returning one",
            code="extra_headers",
            op="extra_headers",
        )
    if len(value) > _MAX_EXTRA_HEADERS:
        raise error_cls(
            f"extra_headers accepts at most {_MAX_EXTRA_HEADERS} headers",
            code="extra_headers",
            op="extra_headers",
        )
    headers: dict[str, str] = {}
    seen: set[str] = set()
    for name, item in value.items():
        # An HTTP token; excludes CR, LF, spaces and separators.
        if not isinstance(name, str) or not re.fullmatch(
            rf"[!#$%&'*+.^_`|~0-9A-Za-z-]{{1,{_MAX_HEADER_NAME_CHARS}}}", name
        ):
            raise error_cls(
                "extra_headers names must be HTTP tokens of 1 to"
                f" {_MAX_HEADER_NAME_CHARS} characters",
                code="extra_headers",
                op="extra_headers",
            )
        folded = name.lower()
        if folded in _PROTECTED_HEADERS:
            raise error_cls(
                f"extra_headers cannot set the client-owned header {folded!r}",
                code="extra_headers",
                op="extra_headers",
            )
        if folded in seen:
            raise error_cls(
                "extra_headers names must be unique ignoring case",
                code="extra_headers",
                op="extra_headers",
            )
        seen.add(folded)
        if not isinstance(item, str) or not re.fullmatch(
            rf"[\t\x20-\x7e]{{1,{_MAX_HEADER_VALUE_CHARS}}}", item
        ):
            raise error_cls(
                "extra_headers values must be 1 to"
                f" {_MAX_HEADER_VALUE_CHARS} printable ASCII characters"
                " without line breaks",
                code="extra_headers",
                op="extra_headers",
            )
        headers[name] = item
    return headers


def _resolve_extra_headers(
    extra: dict[str, str] | Callable[[], Mapping[str, str]] | None,
    *,
    error_cls: type[RemoteSandboxError] = RemoteSandboxError,
) -> dict[str, str]:
    """Return validated caller headers for one request."""
    if extra is None:
        return {}
    if not callable(extra):
        return dict(extra)
    try:
        produced = extra()
    except Exception as exc:
        # The message may hold a credential; report only the type.
        raise error_cls(
            "extra_headers callable raised "
            f"{type(exc).__name__}; no request was sent",
            code="extra_headers",
            op="extra_headers",
        ) from None
    return _validate_extra_headers(produced, error_cls=error_cls)


class RemoteSandboxClient:
    """Client for the hosted, multi-provider sandbox control plane.

    The one API key authenticates every sandbox created through this client;
    provider credentials stay in the control-plane deployment.

    ``api_prefix`` defaults to ``"/v1"`` and is prepended to every route path
    after ``base_url`` (pass ``""`` or ``"/"`` when routing through a gateway
    that mounts the routes directly under ``base_url``). ``extra_headers``
    optionally adds caller-supplied headers as a mapping (copied once) or a
    zero-argument callable returning a mapping (evaluated per request); it
    cannot override client-owned headers. ``trust_env`` defaults to ``True``
    (honoring urllib's environment proxy settings); set ``False`` to bypass
    environment proxies.
    """

    def __init__(
        self,
        base_url: str,
        api_key: str | None = None,
        *,
        timeout_secs: float = 60,
        api_prefix: str = "/v1",
        extra_headers: ExtraHeaders | None = None,
        trust_env: bool = True,
        token_source: TokenSource | None = None,
        refresh_margin_secs: float = DEFAULT_REFRESH_MARGIN_SECS,
    ) -> None:
        if not base_url.startswith(("http://", "https://")):
            raise ValueError("base_url must start with http:// or https://")
        if api_key is None and token_source is None:
            raise ValueError("Either api_key or token_source must be provided")
        if api_key is not None and not api_key:
            raise ValueError("api_key must not be empty")
        if type(trust_env) is not bool:
            raise ValueError("trust_env must be a boolean")
        self._base_url = base_url.rstrip("/")
        self._api_prefix = _normalize_api_prefix(api_prefix)
        self._api_key = api_key
        self._token_manager = (
            _TokenManager(token_source, refresh_margin_secs=refresh_margin_secs)
            if token_source is not None
            else None
        )
        self._timeout_secs = timeout_secs
        self._extra_headers: (
            dict[str, str] | Callable[[], Mapping[str, str]] | None
        ) = extra_headers
        if extra_headers is not None and not callable(extra_headers):
            self._extra_headers = _validate_extra_headers(extra_headers)
        self._opener = (
            None
            if trust_env
            else urllib.request.build_opener(urllib.request.ProxyHandler({}))
        )

    def __repr__(self) -> str:
        safe_url = _sanitize_url_for_repr(self._base_url)
        return (
            f"RemoteSandboxClient(base_url={safe_url!r}, "
            f"api_prefix={self._api_prefix!r})"
        )

    def create(
        self,
        backend: str,
        *,
        idempotency_key: str | None = None,
        network: NetworkPolicy | None = None,
        labels: dict[str, str] | None = None,
        **config: Any,
    ) -> RemoteSandbox:
        """Create a sandbox; *labels* are stored with it for later lookup."""
        payload = {"backend": backend, **config}
        if labels:
            payload["labels"] = dict(labels)
        if network is not None:
            if not isinstance(network, NetworkPolicy):
                raise SandboxConfigurationError(
                    "network must be a NetworkPolicy"
                )
            if config.get("allow_internet") is not None:
                raise SandboxConfigurationError(
                    "Pass either network or allow_internet, not both"
                )
            payload["network"] = asdict(network)
        approval_req: CreateApprovalRequest | None = None
        if self._token_manager is not None:
            body = json.dumps(
                payload, separators=(",", ":"), sort_keys=True
            ).encode("utf-8")
            approval_req = CreateApprovalRequest(
                resource_kind="sandbox",
                method="POST",
                path=self._api_prefix + "/sandboxes",
                body=body,
                json_body=payload,
                idempotency_key=idempotency_key,
            )
            record = self._request(
                "POST",
                "/sandboxes",
                idempotency_key=idempotency_key,
                data=body,
                content_type="application/json",
                create_approval=approval_req,
            )
        else:
            record = self._request(
                "POST",
                "/sandboxes",
                payload,
                idempotency_key=idempotency_key,
            )
        sandbox_id = record.get("id") if isinstance(record, Mapping) else None
        sandbox_backend = (
            record.get("backend") if isinstance(record, Mapping) else None
        )
        if (
            not isinstance(sandbox_id, str)
            or not sandbox_id
            or not isinstance(sandbox_backend, str)
            or not sandbox_backend
        ):
            raise RemoteSandboxError(
                "Invalid sandbox create response; remote outcome unknown",
                code="invalid_response",
                op="create",
                outcome="unknown",
            )
        if approval_req is not None and self._token_manager is not None:
            self._token_manager.consume_create_approval(approval_req)
        return RemoteSandbox(self, sandbox_id, sandbox_backend)

    def sandbox(self, sandbox_id: str, *, backend: str = "") -> RemoteSandbox:
        """Return a handle for ``sandbox_id`` without making an HTTP request.

        The handle reuses this client's authentication (including its
        ``token_source`` and token cache) on every subsequent call.
        """
        if not sandbox_id:
            raise ValueError("sandbox_id must not be empty")
        return RemoteSandbox(self, sandbox_id, backend)

    def get(self, sandbox_id: str) -> dict:
        return self._request("GET", f"/sandboxes/{sandbox_id}")

    def attach(self, sandbox_id: str) -> RemoteSandbox:
        """Return a handle to an existing sandbox of this organization.

        The service reconnects to the sandbox's runtime if it does not hold
        it already. Backends the deployment has not configured for runtime
        attachment raise ``RemoteSandboxError`` (``feature_not_supported``).
        Leaving a ``with`` block destroys the sandbox, as for ``create``.
        """
        record = self._request("POST", f"/sandboxes/{sandbox_id}/attach")
        return RemoteSandbox(self, record["id"], record["backend"])

    def list(self, *, labels: dict[str, str] | None = None) -> list[dict]:
        """List this organization's sandboxes that carry all of *labels*."""
        query = urllib.parse.urlencode(
            [
                ("label", f"{key}:{value}")
                for key, value in (labels or {}).items()
            ]
        )
        return self._request(
            "GET", f"/sandboxes?{query}" if query else "/sandboxes"
        )

    def terminate_by_labels(self, labels: dict[str, str]) -> list[dict]:
        """Terminate every live sandbox that carries all of *labels*.

        Returns one ``{"id", "outcome", "status"}`` item per matched sandbox,
        where ``outcome`` is ``terminated``, ``conflict`` or ``failed`` (the
        last two add ``error``). Requires ``sandboxes:terminate``; repeating
        the call is safe.
        """
        if not labels:
            raise ValueError("labels must name at least one label")
        return self._request(
            "POST", "/sandboxes/terminate", {"labels": dict(labels)}
        )["items"]

    def list_snapshots(self) -> list[dict]:
        """List the snapshots this organization took through the service.

        Only these can be passed as ``snapshot_id`` to :meth:`create`.
        """
        return self._request("GET", "/snapshots")["items"]

    def delete_snapshot(
        self, snapshot_id: str, *, backend: str | None = None
    ) -> None:
        """Delete an organization-owned snapshot recorded by the service."""
        encoded = urllib.parse.quote(snapshot_id, safe="")
        path = f"/snapshots/{encoded}"
        if backend:
            path = f"{path}?{urllib.parse.urlencode({'backend': backend})}"
        self._request("DELETE", path)

    def costs(
        self,
        *,
        group_by: str = "sandbox",
        start: str | None = None,
        end: str | None = None,
    ) -> dict:
        query = {"group_by": group_by}
        if start:
            query["start"] = start
        if end:
            query["end"] = end
        return self._request("GET", f"/costs?{urllib.parse.urlencode(query)}")

    def reconciliation(self) -> dict:
        """Return tenant-scoped provider reconciliation health."""
        return self._request("GET", "/reconciliation")

    def reconcile(self, backend: str) -> dict:
        """Run a configured provider reconciler for this tenant."""
        return self._request("POST", f"/reconciliation/{backend}")

    def _auth_headers(
        self,
        *,
        create_approval: CreateApprovalRequest | None,
        resource_auth: tuple[str, str, tuple[str, ...]] | None,
        force_refresh: bool,
    ) -> tuple[dict[str, str], str | None, bytes | None, str | None]:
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
        raise RemoteSandboxError(
            "An api_key is required for organization-wide routes; "
            "per-resource tokens cannot access this endpoint.",
            code="authentication",
            op="auth",
        )

    def _request(
        self,
        method: str,
        path: str,
        payload: dict | None = None,
        *,
        idempotency_key: str | None = None,
        data: bytes | None = None,
        raw_response: bool = False,
        content_type: str | None = None,
        create_approval: CreateApprovalRequest | None = None,
    ) -> Any:
        """Send one request; *data* is a raw body, sent instead of *payload*."""
        if idempotency_key is not None and not (
            1 <= len(idempotency_key) <= 255
        ):
            raise ValueError("idempotency key must contain 1 to 255 characters")
        body = json.dumps(payload).encode() if payload is not None else data
        resource_auth = (
            resolve_sandbox_route_auth(method, path)
            if self._token_manager is not None and create_approval is None
            else None
        )
        can_refresh = self._token_manager is not None and (
            resource_auth is not None or create_approval is not None
        )
        for attempt in range(2):
            headers = _resolve_extra_headers(self._extra_headers)
            auth_headers, used_token, override_body, override_key = (
                self._auth_headers(
                    create_approval=create_approval,
                    resource_auth=resource_auth,
                    force_refresh=attempt > 0,
                )
            )
            effective_body = (
                override_body if override_body is not None else body
            )
            effective_key = (
                override_key if override_key is not None else idempotency_key
            )
            if effective_key is not None and not (
                1 <= len(effective_key) <= 255
            ):
                if override_key is not None:
                    raise TokenSourceError(
                        "Token source returned an idempotency_key exceeding "
                        "255 characters",
                        op="get_create_approval",
                    )
                raise ValueError(
                    "idempotency key must contain 1 to 255 characters"
                )
            headers.update(auth_headers)
            headers["Accept"] = "application/json"
            if effective_body is not None:
                headers["Content-Type"] = (
                    content_type
                    if content_type is not None
                    else (
                        "application/json"
                        if payload is not None
                        else "application/octet-stream"
                    )
                )
            if effective_key is not None:
                headers["Idempotency-Key"] = effective_key
            request = urllib.request.Request(
                self._base_url + self._api_prefix + path,
                data=effective_body,
                headers=headers,
                method=method,
            )
            try:
                response_ctx = (
                    urllib.request.urlopen(request, timeout=self._timeout_secs)
                    if self._opener is None
                    else self._opener.open(request, timeout=self._timeout_secs)
                )
                with response_ctx as response:
                    raw = response.read()
                break
            except urllib.error.HTTPError as exc:
                raw = exc.read()
                if (
                    attempt == 0
                    and can_refresh
                    and is_token_expired_response(exc.code, raw)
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
                try:
                    detail = json.loads(raw).get("detail", raw.decode())
                except (json.JSONDecodeError, UnicodeDecodeError):
                    detail = str(exc)
                if isinstance(detail, dict):
                    raise RemoteSandboxError(
                        str(
                            detail.get("message", "Provider operation failed.")
                        ),
                        status_code=exc.code,
                        code=str(detail.get("code", "unknown")),
                        backend=detail.get("backend"),
                        op=detail.get("op"),
                        retryable=bool(detail.get("retryable", False)),
                        outcome=str(detail.get("outcome", "unknown")),
                        context=detail.get("context")
                        if isinstance(detail.get("context"), dict)
                        else None,
                    ) from exc
                raise RemoteSandboxError(
                    str(detail), status_code=exc.code
                ) from exc
            except urllib.error.URLError as exc:
                raise RemoteSandboxError(
                    "control plane unavailable",
                    code="connection",
                    op="http_request",
                    retryable=True,
                    outcome="unknown",
                ) from exc
        if raw_response:
            return raw
        return json.loads(raw) if raw else None


def _path_query(path: str) -> str:
    return urllib.parse.urlencode({"path": path})


class RemoteSandbox:
    """A live sandbox addressed through a :class:`RemoteSandboxClient`."""

    def __init__(
        self, client: RemoteSandboxClient, sandbox_id: str, backend: str
    ) -> None:
        self._client = client
        self.id = sandbox_id
        self.backend_name = backend
        self._destroyed = False

    def __repr__(self) -> str:
        return (
            f"RemoteSandbox(id={self.id!r}, "
            f"backend={self.backend_name!r}, alive={self.is_alive!r})"
        )

    def execute_code(
        self,
        code: str,
        language: str = "python",
        *,
        external_functions: ExternalFunctions | None = None,
        idempotency_key: str | None = None,
    ) -> RemoteSandboxResult:
        if external_functions is not None:
            raise FeatureNotSupportedError(
                "external_functions cannot be sent over HTTP; use local Monty",
                backend=self.backend_name,
                op="exec",
            )
        return self._execute(
            {"code": code, "language": language}, idempotency_key
        )

    def execute_command(
        self,
        command: str,
        args: list[str] | None = None,
        *,
        idempotency_key: str | None = None,
    ) -> RemoteSandboxResult:
        return self._execute(
            {"command": command, "args": args}, idempotency_key
        )

    def run_agent(
        self,
        prompt: str,
        *,
        harness: str = "claude-code",
        model: str | None = None,
        command: str | None = None,
        extra_args: list[str] | None = None,
        resume: bool = False,
        idempotency_key: str | None = None,
    ) -> RemoteAgentRunResult:
        """Run a hosted agent and persist its usage for the dashboard.

        Returns text/stdout/stderr/exit_code, compute ``usage``, and separate
        ``agent_usage`` with token counts and nullable, labeled model cost
        (empty without the ``usage:read`` scope).
        JSON output is required for metering. Reuse an idempotency key to
        retrieve the same result without running or billing twice.
        """
        if self._destroyed:
            raise RemoteSandboxError("sandbox has been destroyed")
        result = self._client._request(
            "POST",
            f"/sandboxes/{self.id}/agent",
            {
                "prompt": prompt,
                "harness": harness,
                "model": model,
                "command": command,
                "extra_args": extra_args,
                "resume": resume,
            },
            idempotency_key=idempotency_key
            if idempotency_key is not None
            else f"req_{uuid.uuid4().hex}",
        )
        return RemoteAgentRunResult(
            text=result["text"],
            stdout=result["stdout"],
            stderr=result["stderr"],
            exit_code=result["exit_code"],
            request_id=result["request_id"],
            usage=result["usage"],
            agent_usage=result.get("agent_usage", {}),
        )

    def set_network(self, policy: NetworkPolicy) -> None:
        """Replace egress policy; requires the ``sandboxes:network`` scope.

        Unsupported policies and provider failures raise RemoteSandboxError.
        This call does not retry automatically.
        """
        if self._destroyed:
            raise RemoteSandboxError("sandbox has been destroyed")
        if not isinstance(policy, NetworkPolicy):
            raise SandboxConfigurationError(
                "set_network() takes a NetworkPolicy",
                backend=self.backend_name,
                op="set_network",
            )
        self._client._request(
            "PUT", f"/sandboxes/{self.id}/network", asdict(policy)
        )

    def list_files(self, path: str = "/") -> list[FileInfo]:
        """List files and directories at *path* inside the sandbox."""
        result = self._call("GET", f"files?{_path_query(path)}")
        return [FileInfo(**item) for item in result["items"]]

    def read_file(self, path: str) -> bytes:
        """Read a whole file as bytes.

        A file above the service's per-request limit raises
        ``RemoteSandboxError`` with status 413; it is never truncated.
        """
        return self._call(
            "GET", f"files/content?{_path_query(path)}", raw_response=True
        )

    def write_file(self, path: str, content: bytes | str) -> None:
        """Write *content* to a file; ``str`` is sent as UTF-8."""
        data = content.encode() if isinstance(content, str) else bytes(content)
        self._call("PUT", f"files/content?{_path_query(path)}", data=data)

    def upload_file(self, local_path: str, remote_path: str) -> None:
        """Write a local file into the sandbox (see :meth:`write_file`)."""
        self.write_file(remote_path, Path(local_path).read_bytes())

    def download_file(self, remote_path: str, local_path: str) -> None:
        """Read a sandbox file into a local path (see :meth:`read_file`)."""
        Path(local_path).write_bytes(self.read_file(remote_path))

    def snapshot(
        self, kind: SnapshotKind | None = None, *, memory: bool | None = None
    ) -> SnapshotInfo:
        """Save the sandbox's state; requires the ``sandboxes:snapshot`` scope.

        Create a sandbox from it with ``client.create(backend,
        snapshot_id=...)``.
        """
        payload: dict[str, Any] = {}
        if kind is not None:
            payload["kind"] = kind
        if memory is not None:
            payload["memory"] = memory
        return SnapshotInfo(**self._call("POST", "snapshots", payload))

    def suspend(self) -> None:
        """Pause the sandbox, keeping its memory and disk, until ``resume``."""
        self._call("POST", "suspend")

    def wake(self) -> None:
        """Start a suspended sandbox running again."""
        self._call("POST", "wake")

    def resume(self) -> None:
        """Start a suspended sandbox running again."""
        self._call("POST", "resume")

    def expose_port(self, port: int) -> ExposedPort:
        """Return a URL reaching *port*; requires the ``sandboxes:network`` scope.

        Send the returned ``headers`` with each request and treat them as a
        secret. The service refuses backends whose port access needs its own
        provider credential.
        """
        result = self._call("POST", "ports", {"port": port})
        return ExposedPort(
            port=result["port"],
            url=result["url"],
            headers=result.get("headers") or {},
        )

    def _call(self, method: str, suffix: str, *args: Any, **kwargs: Any) -> Any:
        if self._destroyed:
            raise RemoteSandboxError("sandbox has been destroyed")
        return self._client._request(
            method, f"/sandboxes/{self.id}/{suffix}", *args, **kwargs
        )

    def destroy(self) -> None:
        if not self._destroyed:
            self._client._request("DELETE", f"/sandboxes/{self.id}")
            self._destroyed = True

    @property
    def is_alive(self) -> bool:
        return not self._destroyed

    def __enter__(self) -> RemoteSandbox:
        return self

    def __exit__(self, *exc: object) -> None:
        self.destroy()

    def _execute(
        self, payload: dict, idempotency_key: str | None
    ) -> RemoteSandboxResult:
        if self._destroyed:
            raise RemoteSandboxError("sandbox has been destroyed")
        request_id = (
            idempotency_key
            if idempotency_key is not None
            else f"req_{uuid.uuid4().hex}"
        )
        result = self._client._request(
            "POST",
            f"/sandboxes/{self.id}/execute",
            payload,
            idempotency_key=request_id,
        )
        return RemoteSandboxResult(
            stdout=result["stdout"],
            stderr=result["stderr"],
            exit_code=result["exit_code"],
            request_id=result["request_id"],
            usage=result["usage"],
        )
