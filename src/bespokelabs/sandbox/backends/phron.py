"""Phron Sandboxes backend (the optional ``phron`` extra).

Phron serves an E2B-compatible API, so the adapter drives the core ``e2b``
SDK against Phron's domain with its own credentials.
"""

from __future__ import annotations

import os
import pathlib
import re
import shlex
from contextlib import contextmanager
from importlib.metadata import PackageNotFoundError, version
from typing import Any, Iterator

from bespokelabs.sandbox.backends.e2b import _classify_e2b_error
from bespokelabs.sandbox.exceptions import (
    BackendNotInstalledError,
    ErrorOutcome,
    FeatureNotSupportedError,
    SandboxAuthenticationError,
    SandboxConfigurationError,
    SandboxConnectionError,
    SandboxCreationError,
    SandboxError,
    SandboxNotFoundError,
    SandboxPathNotFoundError,
)
from bespokelabs.sandbox.shapes import provisioned_shape
from bespokelabs.sandbox.types import (
    BackendCapabilities,
    ExposedPort,
    FileInfo,
    SandboxConfig,
    SandboxResult,
    SnapshotInfo,
)

_DEFAULT_DOMAIN = "phronsandbox.com"
# The SDK's own count of retries for a control-plane call.
_SDK_RETRIES = 3
# A command's deadline when the session's lifetime is not known.
_DEFAULT_COMMAND_TIMEOUT_SECS = SandboxConfig.timeout_secs
# The first release tested with Phron; `create` needs `memory_mb` (2.66+).
_MIN_E2B = (2, 68, 1)
# Base classes of the errors raised when no HTTP response arrived (httpx, e2b).
_TRANSPORT_ERRORS = frozenset({"TransportError", "TimeoutException"})
# A gateway that gave up (502, 504) may already have passed the create on.
_GATEWAY_TIMEOUTS = frozenset({502, 504})
# What the SDK's response parsing raises on a body it does not expect, such as
# a gateway's HTML page on a 504; the status is lost with it. A missing body
# raises a bare Exception.
_UNREADABLE_ANSWER = (ValueError, KeyError, AttributeError, TypeError)


def _was_never_sent(exc: Exception) -> bool:
    """Whether the connection failed before the request was written."""
    import httpx  # Installed with e2b.

    return isinstance(exc, (httpx.ConnectError, httpx.ConnectTimeout))


def _may_have_created(exc: Exception) -> bool:
    """Whether a failed create leaves open that a sandbox exists."""
    return (
        isinstance(exc, (ConnectionError, TimeoutError, *_UNREADABLE_ANSWER))
        or type(exc) is Exception
        or getattr(exc, "status_code", None) in _GATEWAY_TIMEOUTS
        or any(cls.__name__ in _TRANSPORT_ERRORS for cls in type(exc).__mro__)
    )


def _check_sdk_version() -> None:
    try:
        installed = version("e2b")
    except PackageNotFoundError:
        return  # Importable without package metadata: nothing to compare.
    release = re.match(r"\d+(?:\.\d+)*", installed)
    if release and tuple(map(int, release[0].split("."))) < _MIN_E2B:
        raise BackendNotInstalledError(
            f"The Phron backend needs e2b 2.68.1 or later, found {installed}. "
            "Run: pip install 'bespokelabs-sandbox[phron]'"
        )


@contextmanager
def _operation(op: str) -> Iterator[None]:
    """Translate SDK failures into the public error taxonomy."""
    try:
        yield
    except SandboxError:
        raise
    except Exception as exc:
        message = f"Phron {op} failed: {exc}"
        name = type(exc).__name__
        if name == "FileNotFoundException":
            raise SandboxPathNotFoundError(
                message, backend="phron", op=op
            ) from exc
        if name == "SandboxNotFoundException":
            raise SandboxNotFoundError(message, backend="phron", op=op) from exc
        raise _classify_e2b_error(
            exc, op=op, default_msg=message, backend="phron"
        ) from exc


def _connection(op: str) -> dict[str, Any]:
    """Return the SDK connection arguments for Phron.

    Every value is passed explicitly, so ``E2B_API_KEY``, ``E2B_DOMAIN``,
    ``E2B_API_URL`` and ``E2B_DEBUG`` cannot redirect a Phron request or mix
    the two providers' credentials.
    """
    api_key = os.environ.get("PHRON_API_KEY")
    if not api_key:
        raise SandboxAuthenticationError(
            "PHRON_API_KEY environment variable is not set",
            backend="phron",
            op=op,
        )
    # The SDK has no argument that switches this override off.
    if os.environ.get("E2B_SANDBOX_URL"):
        raise SandboxConfigurationError(
            "Unset E2B_SANDBOX_URL to use the phron backend: the E2B SDK "
            "would send Phron sandbox traffic to that URL",
            backend="phron",
            op=op,
        )
    domain = os.environ.get("PHRON_DOMAIN") or _DEFAULT_DOMAIN
    if not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?", domain):
        raise SandboxConfigurationError(
            "PHRON_DOMAIN must be a hostname", backend="phron", op=op
        )
    return {
        "api_key": api_key,
        "domain": domain,
        "api_url": f"https://api.{domain}",
        "debug": False,
    }


def _template(template: str | None, disk_mb: int | None) -> str | None:
    """Add a requested disk size to the template name (``base@disk=20``)."""
    if disk_mb is None:
        return template
    name = template or "base"
    separator = "," if "@" in name else "@"
    return f"{name}{separator}disk={-(-disk_mb // 1024)}"


class PhronClient:
    """Factory for Phron sandboxes."""

    capabilities = BackendCapabilities(
        signed_url_transfer=True,
        expose_port=True,
        suspend_wake=True,
        disk=True,
    )

    def __init__(self) -> None:
        try:
            from e2b import Sandbox as E2BSandbox
        except ImportError as exc:
            raise BackendNotInstalledError(
                "E2B SDK not installed. Run: pip install "
                "'bespokelabs-sandbox[phron]' (Python 3.11 or newer)"
            ) from exc
        _check_sdk_version()
        self._sandbox_cls = E2BSandbox

    def create(self, config: SandboxConfig) -> PhronSession:
        connection = _connection("create")
        if not config.allow_internet:
            raise FeatureNotSupportedError(
                "Phron does not support allow_internet=False at creation",
                backend="phron",
                op="create",
            )
        if config.image is not None:
            raise FeatureNotSupportedError(
                "Phron takes a template, not an image; pass template= instead",
                backend="phron",
                op="create",
            )
        # The template names the Sandbox type, and each type has its sizes.
        template = config.backend_options.get("template") or _template(
            config.template, config.disk_mb
        )
        cpu_count, memory_mb = provisioned_shape(
            "phron", config.cpu, config.memory_mb, template
        )
        kwargs: dict[str, Any] = {
            "timeout": config.timeout_secs,
            "cpu_count": cpu_count,
            "memory_mb": memory_mb,
            **connection,
        }
        if template:
            kwargs["template"] = template
        if config.env_vars:
            kwargs["envs"] = dict(config.env_vars)
        if config.labels:
            kwargs["metadata"] = dict(config.labels)
        option_metadata = config.backend_options.get("metadata")
        kwargs.update(config.backend_options)
        if config.labels and isinstance(option_metadata, dict):
            kwargs["metadata"] = {**config.labels, **option_metadata}
        # One attempt, whatever the caller's count: the SDK would send a create
        # again after a 429, 502, 503 or 504, and only the last answer would be
        # seen here. The caller's count applies to the later calls.
        kwargs["retries"] = 0
        with _operation("create"):
            try:
                sandbox = self._sandbox_cls.create(**kwargs)
            except Exception as exc:
                if _was_never_sent(exc):
                    # Nothing was sent, so the router may fail over.
                    raise SandboxConnectionError(
                        f"Phron create could not connect: {exc}",
                        backend="phron",
                        op="create",
                    ) from exc
                if not _may_have_created(exc):
                    raise
                # The sandbox may exist, so nothing may retry.
                raise SandboxCreationError(
                    f"Phron create got no usable answer, the sandbox may "
                    f"exist: {exc}",
                    backend="phron",
                    op="create",
                    outcome=ErrorOutcome.UNKNOWN,
                ) from exc
        return PhronSession(
            sandbox=sandbox,
            timeout_secs=kwargs["timeout"],
            workdir=config.workdir,
            retries=config.backend_options.get("retries"),
        )

    def resume(self, data: dict) -> PhronSession:
        """Reconnect to a sandbox; a paused sandbox resumes."""
        connection = _connection("resume")
        sandbox_id = data.get("sandbox_id")
        # The ID becomes part of a hostname that receives the access token.
        if not isinstance(sandbox_id, str) or not re.fullmatch(
            r"[a-zA-Z0-9_-]+", sandbox_id
        ):
            raise SandboxConfigurationError(
                "Invalid Phron sandbox_id", backend="phron", op="resume"
            )
        timeout_secs = data.get("timeout_secs")
        retries = data.get("retries")
        if retries is not None:
            connection["retries"] = retries
        with _operation("resume"):
            sandbox = self._sandbox_cls.connect(
                sandbox_id, timeout=timeout_secs, **connection
            )
        return PhronSession(
            sandbox=sandbox,
            timeout_secs=timeout_secs,
            workdir=data.get("workdir"),
            retries=retries,
        )


class PhronSession:
    """One Phron sandbox."""

    def __init__(
        self,
        *,
        sandbox: Any,
        timeout_secs: int | None = None,
        workdir: str | None = None,
        retries: int | None = None,
    ) -> None:
        self._sandbox = sandbox
        self._timeout_secs = timeout_secs
        self._workdir = workdir
        self._destroyed = False
        # The caller's count, when one was chosen.
        self._retries = retries

    @property
    def _lifecycle_retries(self) -> int:
        return _SDK_RETRIES if self._retries is None else self._retries

    @property
    def provider_resource_id(self) -> str:
        return self._sandbox.sandbox_id

    @property
    def native(self) -> Any:
        """Return the E2B SDK ``Sandbox`` object.

        Not portable: see ``Sandbox.native``.
        """
        return self._sandbox

    def execute_code(
        self, code: str, language: str = "python"
    ) -> SandboxResult:
        interpreter = "python3" if language == "python" else language
        return self.execute_command(interpreter, ["-c", code])

    def execute_command(
        self, command: str, args: list[str] | None = None
    ) -> SandboxResult:
        full_command = command if not args else f"{command} {shlex.join(args)}"
        # The SDK's default is 60 seconds, and with 0 a stalled connection
        # blocks forever. No command needs longer than its sandbox lives.
        kwargs: dict[str, Any] = {
            "timeout": self._timeout_secs or _DEFAULT_COMMAND_TIMEOUT_SECS
        }
        if self._workdir:
            kwargs["cwd"] = self._workdir
        with _operation("execute_command"):
            try:
                result = self._sandbox.commands.run(full_command, **kwargs)
            except Exception as exc:
                # The SDK raises on a non-zero exit; that is a result here.
                if type(exc).__name__ != "CommandExitException":
                    raise
                result = exc
            return SandboxResult(
                stdout=result.stdout,
                stderr=result.stderr,
                exit_code=result.exit_code,
            )

    def list_files(self, path: str = "/") -> list[FileInfo]:
        with _operation("list_files"):
            return [
                FileInfo(
                    path=entry.path,
                    is_dir=getattr(entry.type, "value", None) == "dir",
                    size=entry.size,
                )
                for entry in self._sandbox.files.list(path)
            ]

    def read_file(self, path: str) -> bytes:
        with _operation("read_file"):
            return bytes(self._sandbox.files.read(path, format="bytes"))

    def write_file(self, path: str, content: bytes | str) -> None:
        with _operation("write_file"):
            self._sandbox.files.write(path, content)

    def upload_file(self, local_path: str, remote_path: str) -> None:
        with _operation("upload_file"):
            data = pathlib.Path(local_path).read_bytes()
            self._sandbox.files.write(remote_path, data)

    def download_file(self, remote_path: str, local_path: str) -> None:
        with _operation("download_file"):
            data = self._sandbox.files.read(remote_path, format="bytes")
            pathlib.Path(local_path).write_bytes(bytes(data))

    def expose_port(self, port: int) -> ExposedPort:
        """Return the sandbox URL for *port*.

        Ports are private: requests need the returned header.
        """
        with _operation("expose_port"):
            host = self._sandbox.get_host(port)
        token = self._sandbox.traffic_access_token
        headers = {"e2b-traffic-access-token": token} if token else {}
        return ExposedPort(port=port, url=f"https://{host}", headers=headers)

    def suspend(self) -> None:
        """Pause the sandbox, keeping memory, processes and files."""
        with _operation("suspend"):
            self._sandbox.pause(retries=self._lifecycle_retries)

    def wake(self) -> None:
        with _operation("wake"):
            # The created object carries create's retries=0.
            self._sandbox = self._sandbox.connect(
                timeout=self._timeout_secs, retries=self._lifecycle_retries
            )

    def snapshot(self) -> SnapshotInfo:
        raise FeatureNotSupportedError(
            "Phron has no snapshot API", backend="phron", op="snapshot"
        )

    def session_state(self) -> dict:
        state: dict[str, Any] = {"sandbox_id": self.provider_resource_id}
        if self._timeout_secs is not None:
            state["timeout_secs"] = self._timeout_secs
        if self._workdir:
            state["workdir"] = self._workdir
        if self._retries is not None:
            state["retries"] = self._retries
        return state

    def destroy(self) -> None:
        if self._destroyed:
            return
        with _operation("destroy"):
            # kill() returns False for a sandbox that is already gone.
            self._sandbox.kill(retries=self._lifecycle_retries)
        self._destroyed = True
