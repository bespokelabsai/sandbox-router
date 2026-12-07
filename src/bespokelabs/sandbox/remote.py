"""HTTP client for using many sandboxes with one product API key."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from bespokelabs.sandbox.exceptions import (
    FeatureNotSupportedError,
    SandboxConfigurationError,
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


class RemoteSandboxClient:
    """Client for the hosted, multi-provider sandbox control plane.

    The one API key authenticates every sandbox created through this client;
    provider credentials stay in the control-plane deployment.
    """

    def __init__(
        self, base_url: str, api_key: str, *, timeout_secs: float = 60
    ) -> None:
        if not base_url.startswith(("http://", "https://")):
            raise ValueError("base_url must start with http:// or https://")
        if not api_key:
            raise ValueError("api_key must not be empty")
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._timeout_secs = timeout_secs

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
        record = self._request(
            "POST",
            "/v1/sandboxes",
            payload,
            idempotency_key=idempotency_key,
        )
        return RemoteSandbox(self, record["id"], record["backend"])

    def get(self, sandbox_id: str) -> dict:
        return self._request("GET", f"/v1/sandboxes/{sandbox_id}")

    def attach(self, sandbox_id: str) -> RemoteSandbox:
        """Return a handle to an existing sandbox of this organization.

        The service reconnects to the sandbox's runtime if it does not hold
        it already. Backends the deployment has not configured for runtime
        attachment raise ``RemoteSandboxError`` (``feature_not_supported``).
        Leaving a ``with`` block destroys the sandbox, as for ``create``.
        """
        record = self._request("POST", f"/v1/sandboxes/{sandbox_id}/attach")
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
            "GET", f"/v1/sandboxes?{query}" if query else "/v1/sandboxes"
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
            "POST", "/v1/sandboxes/terminate", {"labels": dict(labels)}
        )["items"]

    def list_snapshots(self) -> list[dict]:
        """List the snapshots this organization took through the service.

        Only these can be passed as ``snapshot_id`` to :meth:`create`.
        """
        return self._request("GET", "/v1/snapshots")["items"]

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
        return self._request(
            "GET", f"/v1/costs?{urllib.parse.urlencode(query)}"
        )

    def reconciliation(self) -> dict:
        """Return tenant-scoped provider reconciliation health."""
        return self._request("GET", "/v1/reconciliation")

    def reconcile(self, backend: str) -> dict:
        """Run a configured provider reconciler for this tenant."""
        return self._request("POST", f"/v1/reconciliation/{backend}")

    def _request(
        self,
        method: str,
        path: str,
        payload: dict | None = None,
        *,
        idempotency_key: str | None = None,
        data: bytes | None = None,
        raw_response: bool = False,
    ) -> Any:
        """Send one request; *data* is a raw body, sent instead of *payload*."""
        body = json.dumps(payload).encode() if payload is not None else data
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Accept": "application/json",
        }
        if body is not None:
            headers["Content-Type"] = (
                "application/json"
                if payload is not None
                else "application/octet-stream"
            )
        if idempotency_key is not None and not (
            1 <= len(idempotency_key) <= 255
        ):
            raise ValueError("idempotency key must contain 1 to 255 characters")
        if idempotency_key is not None:
            headers["Idempotency-Key"] = idempotency_key
        request = urllib.request.Request(
            self._base_url + path, data=body, headers=headers, method=method
        )
        try:
            with urllib.request.urlopen(
                request, timeout=self._timeout_secs
            ) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                detail = json.loads(raw).get("detail", raw.decode())
            except (json.JSONDecodeError, UnicodeDecodeError):
                detail = str(exc)
            if isinstance(detail, dict):
                raise RemoteSandboxError(
                    str(detail.get("message", "Provider operation failed.")),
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
            raise RemoteSandboxError(str(detail), status_code=exc.code) from exc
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
            f"/v1/sandboxes/{self.id}/agent",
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
            "PUT", f"/v1/sandboxes/{self.id}/network", asdict(policy)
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

    def snapshot(self, kind: SnapshotKind | None = None) -> SnapshotInfo:
        """Save the sandbox's state; requires the ``sandboxes:snapshot`` scope.

        Create a sandbox from it with ``client.create(backend,
        snapshot_id=...)``.
        """
        payload = {} if kind is None else {"kind": kind}
        return SnapshotInfo(**self._call("POST", "snapshots", payload))

    def suspend(self) -> None:
        """Pause the sandbox, keeping its memory and disk, until ``wake``."""
        self._call("POST", "suspend")

    def wake(self) -> None:
        """Start a suspended sandbox running again."""
        self._call("POST", "wake")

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
            method, f"/v1/sandboxes/{self.id}/{suffix}", *args, **kwargs
        )

    def destroy(self) -> None:
        if not self._destroyed:
            self._client._request("DELETE", f"/v1/sandboxes/{self.id}")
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
            f"/v1/sandboxes/{self.id}/execute",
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
