"""E2B code-interpreter sandbox backend."""

from __future__ import annotations

import os
import pathlib
import shlex
from typing import Any

from bespokelabs.sandbox.exceptions import (
    _FILE_OPS,
    BackendNotInstalledError,
    FeatureNotSupportedError,
    SandboxAuthenticationError,
    SandboxCapacityError,
    SandboxConnectionError,
    SandboxCreationError,
    SandboxError,
    SandboxExecutionError,
    SandboxNotFoundError,
    SandboxPathNotFoundError,
    SandboxQuotaError,
    SandboxRateLimitError,
    SandboxTimeoutError,
    _is_missing_sandbox_message,
)
from bespokelabs.sandbox.types import (
    BackendCapabilities,
    ExposedPort,
    FileInfo,
    SandboxConfig,
    SandboxResult,
    SnapshotInfo,
)


def _classify_e2b_error(
    exc: Exception, *, op: str, default_msg: str, backend: str = "e2b"
) -> SandboxError:
    """Translate E2B SDK exceptions into the public error taxonomy."""
    if isinstance(exc, SandboxError):
        return exc
    status_code = getattr(exc, "status_code", None)
    name = type(exc).__name__
    lower = str(exc).lower()
    context: dict[str, Any] = {}
    if isinstance(status_code, int):
        context["provider_status"] = status_code
    common: dict[str, Any] = {
        "backend": backend,
        "op": op,
        "context": context or None,
    }
    if (
        status_code in (401, 403)
        or name
        in {"AuthenticationException", "UnauthorizedError", "ForbiddenError"}
        or any(
            token in lower
            for token in ("unauthorized", "invalid api key", "authentication")
        )
    ):
        return SandboxAuthenticationError(default_msg, **common)
    if (
        status_code == 429
        or name in {"RateLimitException", "TooManyRequestsError"}
        or "rate limit" in lower
        or "too many requests" in lower
    ):
        return SandboxRateLimitError(default_msg, **common)
    if (
        name in {"QuotaExceededException", "QuotaError"}
        or "quota" in lower
        or "limit exceeded" in lower
        or "billing" in lower
    ):
        return SandboxQuotaError(default_msg, **common)
    if (
        status_code == 503
        or "capacity" in lower
        or "no available" in lower
        or "insufficient" in lower
    ):
        return SandboxCapacityError(default_msg, **common)
    if op in _FILE_OPS and isinstance(exc, FileNotFoundError):
        return SandboxPathNotFoundError(default_msg, **common)
    if (
        status_code == 404
        or name in {"NotFoundException", "SandboxNotFoundError"}
        or "not found" in lower
    ):
        if (
            op in _FILE_OPS
            and name != "SandboxNotFoundError"
            and not _is_missing_sandbox_message(lower)
        ):
            return SandboxPathNotFoundError(default_msg, **common)
        return SandboxNotFoundError(default_msg, **common)
    if (
        isinstance(exc, TimeoutError)
        or status_code in (408, 504)
        or name in {"TimeoutException", "TimeoutError"}
        or "timed out" in lower
        or "timeout" in lower
    ):
        return SandboxTimeoutError(default_msg, **common)
    if (
        isinstance(exc, ConnectionError)
        or status_code in (500, 502)
        or name in {"ConnectionError", "ConnectError", "NetworkError"}
    ):
        return SandboxConnectionError(default_msg, **common)
    if op in ("create", "resume"):
        return SandboxCreationError(default_msg, **common)
    return SandboxExecutionError(default_msg, **common)


class E2BClient:
    """Factory for E2B sandboxes."""

    capabilities = BackendCapabilities(
        signed_url_transfer=True,
        expose_port=True,
        resource_usage=True,
    )

    def __init__(self) -> None:
        try:
            from e2b_code_interpreter import (
                Sandbox as E2BSandbox,  # type: ignore[import-untyped]
            )
        except ImportError as exc:
            raise BackendNotInstalledError(
                "E2B SDK not installed. Run: pip install bespokelabs-sandbox[e2b]"
            ) from exc
        self._sandbox_cls = E2BSandbox

    def create(self, config: SandboxConfig) -> E2BSession:
        api_key = os.environ.get("E2B_API_KEY")
        if not api_key:
            raise SandboxAuthenticationError(
                "E2B_API_KEY environment variable is not set",
                backend="e2b",
                op="create",
            )

        try:
            kwargs: dict = {"timeout": config.timeout_secs}
            if config.template:
                kwargs["template"] = config.template
            if config.env_vars:
                kwargs["envs"] = config.env_vars
            if config.labels:
                kwargs["metadata"] = dict(config.labels)
            if config.backend_options:
                option_metadata = config.backend_options.get("metadata")
                kwargs.update(config.backend_options)
                if config.labels and isinstance(option_metadata, dict):
                    kwargs["metadata"] = {**config.labels, **option_metadata}
            sandbox = self._sandbox_cls.create(**kwargs)
        except Exception as exc:
            raise _classify_e2b_error(
                exc,
                op="create",
                default_msg=f"Failed to create E2B sandbox: {exc}",
            ) from exc

        return E2BSession(sandbox=sandbox)

    def resume(self, data: dict) -> E2BSession:
        api_key = os.environ.get("E2B_API_KEY")
        if not api_key:
            raise SandboxAuthenticationError(
                "E2B_API_KEY environment variable is not set",
                backend="e2b",
                op="resume",
            )
        try:
            sandbox = self._sandbox_cls.connect(data["sandbox_id"])
        except Exception as exc:
            raise _classify_e2b_error(
                exc,
                op="resume",
                default_msg=(
                    f"Cannot resume E2B sandbox '{data.get('sandbox_id')}': {exc}"
                ),
            ) from exc
        return E2BSession(sandbox=sandbox)


class E2BSession:
    """One live E2B sandbox."""

    def __init__(self, *, sandbox: object) -> None:
        self._sandbox: object = sandbox

    @property
    def provider_resource_id(self) -> str | None:
        """Return the E2B sandbox ID while it is attached."""
        value = getattr(self._sandbox, "sandbox_id", None)
        return str(value) if value is not None else None

    @property
    def native(self) -> Any:
        """Return the E2B SDK ``Sandbox`` object.

        Not portable: see ``Sandbox.native``.
        """
        return self._sandbox

    def execute_code(
        self, code: str, language: str = "python"
    ) -> SandboxResult:
        del language  # Unused; the E2B code endpoint always executes Python.
        try:
            execution = self._sandbox.run_code(code)
            stdout_parts = getattr(execution.logs, "stdout", []) or []
            stderr_parts = getattr(execution.logs, "stderr", []) or []
            stdout = (
                "\n".join(stdout_parts)
                if isinstance(stdout_parts, list)
                else str(stdout_parts)
            )
            stderr = (
                "\n".join(stderr_parts)
                if isinstance(stderr_parts, list)
                else str(stderr_parts)
            )
            exit_code = 0 if execution.error is None else 1
            return SandboxResult(
                stdout=stdout, stderr=stderr, exit_code=exit_code
            )
        except Exception as exc:
            raise _classify_e2b_error(
                exc,
                op="execute_code",
                default_msg=f"E2B code execution failed: {exc}",
            ) from exc

    def execute_command(
        self, command: str, args: list[str] | None = None
    ) -> SandboxResult:
        try:
            full_cmd = (
                command
                if not args
                else f"{command} {' '.join(shlex.quote(a) for a in args)}"
            )
            result = self._sandbox.commands.run(full_cmd)
            return SandboxResult(
                stdout=getattr(result, "stdout", "") or "",
                stderr=getattr(result, "stderr", "") or "",
                exit_code=getattr(result, "exit_code", 0) or 0,
            )
        except Exception as exc:
            raise _classify_e2b_error(
                exc,
                op="execute_command",
                default_msg=f"E2B command execution failed: {exc}",
            ) from exc

    def list_files(self, path: str = "/") -> list[FileInfo]:
        try:
            entries = self._sandbox.files.list(path)
            return [
                FileInfo(
                    path=getattr(e, "path", str(e))
                    if not isinstance(e, str)
                    else e,
                    is_dir=getattr(e, "is_dir", False)
                    if not isinstance(e, str)
                    else False,
                    size=getattr(e, "size", None)
                    if not isinstance(e, str)
                    else None,
                )
                for e in entries
            ]
        except Exception as exc:
            raise _classify_e2b_error(
                exc,
                op="list_files",
                default_msg=f"E2B list_files failed: {exc}",
            ) from exc

    def read_file(self, path: str) -> bytes:
        try:
            content = self._sandbox.files.read(path)
            return content if isinstance(content, bytes) else content.encode()
        except Exception as exc:
            raise _classify_e2b_error(
                exc,
                op="read_file",
                default_msg=f"E2B read_file failed: {exc}",
            ) from exc

    def write_file(self, path: str, content: bytes | str) -> None:
        try:
            self._sandbox.files.write(path, content)
        except Exception as exc:
            raise _classify_e2b_error(
                exc,
                op="write_file",
                default_msg=f"E2B write_file failed: {exc}",
            ) from exc

    def upload_file(self, local_path: str, remote_path: str) -> None:
        try:
            data = pathlib.Path(local_path).read_bytes()
        except (OSError, ValueError) as exc:
            raise SandboxExecutionError(
                f"E2B upload_file failed reading local path: {exc}",
                backend="e2b",
                op="upload_file",
            ) from exc
        try:
            self._sandbox.files.write(remote_path, data)
        except Exception as exc:
            raise _classify_e2b_error(
                exc,
                op="upload_file",
                default_msg=f"E2B upload_file failed: {exc}",
            ) from exc

    def download_file(self, remote_path: str, local_path: str) -> None:
        try:
            content = self._sandbox.files.read(remote_path)
            data = content if isinstance(content, bytes) else content.encode()
        except Exception as exc:
            raise _classify_e2b_error(
                exc,
                op="download_file",
                default_msg=f"E2B download_file failed: {exc}",
            ) from exc
        try:
            pathlib.Path(local_path).write_bytes(data)
        except (OSError, ValueError) as exc:
            raise SandboxExecutionError(
                f"E2B download_file failed writing local path: {exc}",
                backend="e2b",
                op="download_file",
            ) from exc

    def expose_port(self, port: int) -> ExposedPort:
        """Return the sandbox host for *port*.

        Sandboxes created with restricted public traffic hand out a traffic
        access token, which goes in the returned headers.
        """
        try:
            host = self._sandbox.get_host(port)
        except Exception as exc:
            raise _classify_e2b_error(
                exc,
                op="expose_port",
                default_msg=f"E2B get_host failed: {exc}",
            ) from exc
        token = getattr(self._sandbox, "traffic_access_token", None)
        headers = (
            {"e2b-traffic-access-token": token}
            if isinstance(token, str) and token
            else {}
        )
        return ExposedPort(port=port, url=f"https://{host}", headers=headers)

    def snapshot(self) -> SnapshotInfo:
        raise FeatureNotSupportedError(
            "Snapshots are not directly supported by the E2B code-interpreter SDK"
        )

    def session_state(self) -> dict:
        return {"sandbox_id": self._sandbox.sandbox_id}

    def destroy(self) -> None:
        try:
            if self._sandbox:
                self._sandbox.kill()
        except Exception:
            pass
        self._sandbox = None
