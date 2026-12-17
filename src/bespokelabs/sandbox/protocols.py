"""Protocols implemented by sandbox backend clients and sessions."""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable

from bespokelabs.sandbox.types import (
    AppListing,
    AppStopResult,
    BackendCapabilities,
    ExposedPort,
    FileInfo,
    ImageBuildSpec,
    ImageInfo,
    JobSpec,
    JobStatus,
    NetworkPolicy,
    SandboxConfig,
    SandboxEnd,
    SandboxListing,
    SandboxResult,
    SnapshotInfo,
    SnapshotKind,
)


@runtime_checkable
class SandboxBackendSession(Protocol):
    """A live sandbox instance on one backend."""

    @property
    def provider_resource_id(self) -> str | None:
        """Provider-owned resource ID, or ``None`` for local-only sessions."""
        ...

    @property
    def native(self) -> Any:
        """The provider SDK's own object for this sandbox (not portable).

        Raise ``FeatureNotSupportedError`` when the backend has no provider
        object.  ``Sandbox.native`` also raises it for sessions that do not
        define this property, so out-of-tree backends keep working.
        """
        ...

    def execute_code(self, code: str, language: str) -> SandboxResult:
        ...

    def execute_command(
        self, command: str, args: list[str] | None
    ) -> SandboxResult:
        ...

    def list_files(self, path: str) -> list[FileInfo]:
        ...

    def read_file(self, path: str) -> bytes:
        ...

    def write_file(self, path: str, content: bytes | str) -> None:
        ...

    def upload_file(self, local_path: str, remote_path: str) -> None:
        ...

    def download_file(self, remote_path: str, local_path: str) -> None:
        ...

    def snapshot(self, kind: SnapshotKind = "filesystem") -> SnapshotInfo:
        ...

    def session_state(self) -> dict:
        ...

    def destroy(self) -> None:
        ...


@runtime_checkable
class SandboxBackendClient(Protocol):
    """Factory for sandbox sessions on one backend.

    Construction verifies the backend is usable (SDK importable,
    platform requirements met) without doing network I/O.  Provider
    connections are established lazily in create() and reused across
    calls, so one client can cheaply create many sessions.

    resume() reattaches to a running sandbox from the payload produced
    by a session's session_state().  Backends without reattach support
    raise FeatureNotSupportedError from both methods.
    """

    capabilities: BackendCapabilities

    def create(self, config: SandboxConfig) -> SandboxBackendSession:
        ...

    def resume(self, data: dict) -> SandboxBackendSession:
        ...


def _bool_attr(obj: object, name: str, default: bool) -> bool:
    val = getattr(obj, name, default)
    if default:
        return val is not False
    return bool(val)


def _set_attr(obj: object, name: str) -> frozenset[str]:
    val = getattr(obj, name, None)
    if isinstance(val, (frozenset, set, list, tuple)):
        return frozenset(val)
    return frozenset()


_LEGACY_IMAGE_BACKENDS = frozenset(
    {"docker", "daytona", "modal", "tensorlake", "kubernetes"}
)
_LEGACY_RESOURCE_USAGE_BACKENDS = frozenset(
    {
        "docker",
        "daytona",
        "e2b",
        "modal",
        "runpod",
        "tensorlake",
        "boxd",
        "kubernetes",
        "maritime",
    }
)


def get_backend_capabilities(
    client: object, *, backend: str | None = None
) -> BackendCapabilities:
    """Return the :class:`BackendCapabilities` for a backend client or class.

    Reads ``client.capabilities`` when it is a :class:`BackendCapabilities`
    instance, and falls back to legacy class/instance attributes
    (``supports_commands``, ``supports_cpu_limits``, ``supports_dockerfile``,
    ``supports_sessions``, ``supports_directory_transfer``,
    ``network_modes``, ``network_option_keys``, ``snapshot_kinds``) for
    third-party custom backends and test doubles.
    """
    if client is None:
        return BackendCapabilities()
    caps = getattr(client, "capabilities", None)
    if isinstance(caps, BackendCapabilities):
        return caps
    normalized = backend.lower().strip() if isinstance(backend, str) else None
    return BackendCapabilities(
        commands=_bool_attr(client, "supports_commands", True),
        cpu_limits=_bool_attr(client, "supports_cpu_limits", True),
        dockerfile=_bool_attr(client, "supports_dockerfile", False),
        sessions=_bool_attr(client, "supports_sessions", True),
        directory_transfer=_bool_attr(
            client, "supports_directory_transfer", True
        ),
        network_modes=_set_attr(client, "network_modes"),
        network_option_keys=_set_attr(client, "network_option_keys"),
        snapshot_kinds=_set_attr(client, "snapshot_kinds"),
        resource_usage=normalized in _LEGACY_RESOURCE_USAGE_BACKENDS,
        image_based=normalized in _LEGACY_IMAGE_BACKENDS,
        docker=_bool_attr(client, "supports_docker", False),
    )


@runtime_checkable
class SandboxPortBackend(Protocol):
    """A live sandbox session that can expose a port to the outside."""

    def expose_port(self, port: int) -> ExposedPort:
        ...


@runtime_checkable
class SandboxNetworkBackend(Protocol):
    """A live sandbox session whose outbound network policy can be updated."""

    def set_network(self, policy: NetworkPolicy) -> None:
        ...


@runtime_checkable
class SandboxSuspendBackend(Protocol):
    """A live sandbox session that can be suspended and woken."""

    def suspend(self) -> None:
        ...

    def wake(self) -> None:
        ...


@runtime_checkable
class SandboxJobBackend(Protocol):
    """A backend client that runs detached jobs (e.g. ``gcp_batch``).

    ``kubernetes``, ``daytona``, and ``modal`` implement it too, beside
    their interactive sandboxes.

    ``SandboxClient``'s job methods raise ``FeatureNotSupportedError`` on a
    backend client without these methods.

    ``submit_job`` returns a job id that any process can pass to the other
    methods; it must carry everything needed to find the job again.
    ``cancel_job`` stops the job and returns its status after the request:
    terminal where cancellation is synchronous, or ``running`` with a
    ``cancelling`` reason where the provider cancels asynchronously.
    """

    def submit_job(self, spec: JobSpec) -> str:
        ...

    def job_status(self, job_id: str) -> JobStatus:
        ...

    def job_logs(self, job_id: str, tail: int | None) -> str:
        ...

    def cancel_job(self, job_id: str) -> JobStatus:
        ...


@runtime_checkable
class SandboxListingBackend(Protocol):
    """A backend client that can list its running sandboxes by label.

    ``list_sandboxes`` returns every running sandbox carrying *all* of the
    given labels, across every page the provider returns, or raises: a
    partial list is never returned.  ``SandboxClient.list_sandboxes`` raises
    ``FeatureNotSupportedError`` on a backend client without it.
    """

    def list_sandboxes(self, labels: dict[str, str]) -> list[SandboxListing]:
        ...


@runtime_checkable
class SandboxSnapshotBackend(Protocol):
    """A backend client that can list and delete its saved snapshots.

    ``list_snapshots`` returns every snapshot the credentials can see, in
    any state, or raises: a partial list is never returned.
    ``delete_snapshot`` succeeds when the snapshot is already gone.
    ``SandboxClient`` raises ``FeatureNotSupportedError`` for either on a
    backend client without it.
    """

    def list_snapshots(self) -> list[SnapshotInfo]:
        ...

    def delete_snapshot(self, snapshot_id: str) -> None:
        ...


@runtime_checkable
class SandboxSnapshotManagementBackend(SandboxSnapshotBackend, Protocol):
    """A backend client supporting full snapshot CRUD (e.g. Daytona).

    Extends :class:`SandboxSnapshotBackend` with ``create_snapshot`` and
    ``get_snapshot``.  Backends that only support listing and deleting
    snapshots (such as Tensorlake) implement :class:`SandboxSnapshotBackend`.
    """

    def create_snapshot(
        self,
        name: str,
        *,
        image: str | None = None,
        cpu: int | None = None,
        memory_mb: int | None = None,
        disk_mb: int | None = None,
        entrypoint: list[str] | None = None,
        backend_options: dict[str, Any] | None = None,
    ) -> SnapshotInfo:
        ...

    def get_snapshot(self, snapshot_id: str) -> SnapshotInfo:
        ...


@runtime_checkable
class SandboxAppBackend(Protocol):
    """A backend client whose sandboxes are grouped into named apps (Modal).

    ``stop_app`` stops the one app with exactly that name, never creating
    it, and reports a missing app as ``reason="not_found"``.  ``list_apps``
    returns every app that is not stopped, or raises.  ``SandboxClient``
    raises ``FeatureNotSupportedError`` for either on a backend client
    without it.
    """

    def stop_app(
        self,
        app_name: str,
        *,
        timeout_secs: float = ...,
        allow_default_app: bool = ...,
    ) -> AppStopResult:
        ...

    def list_apps(self, *, timeout_secs: float = ...) -> list[AppListing]:
        ...


@runtime_checkable
class SandboxImageBackend(Protocol):
    """A backend client that can build, publish, and list provider images."""

    def build_image(self, spec: ImageBuildSpec) -> ImageInfo:
        ...

    def publish_image(
        self,
        spec_or_image_id: ImageBuildSpec | str,
        name: str,
        *,
        app_name: str | None = None,
        enable_output: bool = False,
    ) -> ImageInfo:
        ...

    def list_images(self, *, prefix: str | None = None) -> list[ImageInfo]:
        ...


@runtime_checkable
class SandboxControl(Protocol):
    """Synchronous bounded control plane for direct sandbox operations."""

    def read_file(
        self, sandbox_id: str, path: str, *, timeout: float = 30.0
    ) -> bytes:
        ...

    def write_file(
        self, sandbox_id: str, path: str, data: bytes, *, timeout: float = 30.0
    ) -> None:
        ...

    def list_files(
        self, sandbox_id: str, path: str = "/", *, timeout: float = 30.0
    ) -> list[str]:
        ...

    def execute_command(
        self,
        sandbox_id: str,
        command: str,
        *,
        args: list[str] | None = None,
        timeout: float = 30.0,
        capture_output: bool = True,
        wait: bool = True,
    ) -> SandboxResult:
        ...

    def terminate(
        self, sandbox_id: str, *, timeout: float = 30.0, wait: bool = False
    ) -> None:
        ...

    def poll(self, sandbox_id: str, *, timeout: float = 30.0) -> int | None:
        ...

    def end(
        self, sandbox_id: str, *, timeout: float = 5.0
    ) -> SandboxEnd | None:
        ...

    def is_scheduled(
        self,
        sandbox_id: str,
        *,
        timeout: float = 40.0,
        probe_timeout: float = 10.0,
    ) -> bool | None:
        ...


@runtime_checkable
class AsyncSandboxControl(Protocol):
    """Asynchronous bounded control plane for direct sandbox operations."""

    async def read_file(
        self, sandbox_id: str, path: str, *, timeout: float = 30.0
    ) -> bytes:
        ...

    async def write_file(
        self, sandbox_id: str, path: str, data: bytes, *, timeout: float = 30.0
    ) -> None:
        ...

    async def list_files(
        self, sandbox_id: str, path: str = "/", *, timeout: float = 30.0
    ) -> list[str]:
        ...

    async def execute_command(
        self,
        sandbox_id: str,
        command: str,
        *,
        args: list[str] | None = None,
        timeout: float = 30.0,
        capture_output: bool = True,
        wait: bool = True,
    ) -> SandboxResult:
        ...

    async def terminate(
        self, sandbox_id: str, *, timeout: float = 30.0, wait: bool = False
    ) -> None:
        ...

    async def poll(
        self, sandbox_id: str, *, timeout: float = 30.0
    ) -> int | None:
        ...

    async def end(
        self, sandbox_id: str, *, timeout: float = 5.0
    ) -> SandboxEnd | None:
        ...

    async def is_scheduled(
        self,
        sandbox_id: str,
        *,
        timeout: float = 40.0,
        probe_timeout: float = 10.0,
    ) -> bool | None:
        ...
