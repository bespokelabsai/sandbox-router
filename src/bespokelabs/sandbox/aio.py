"""Async interface to sandboxes.

AsyncSandboxClient / AsyncSandbox mirror SandboxClient / Sandbox with
coroutine methods.  Backend SDKs are synchronous, so every blocking
call is offloaded to a worker thread via asyncio.to_thread — the event
loop is never blocked, and many sandboxes can be created and driven
concurrently with asyncio.gather.

Usage:
    from bespokelabs.sandbox import AsyncSandbox, AsyncSandboxClient

    async def main():
        client = AsyncSandboxClient("docker")
        async with await client.create(image="python:3.12-slim") as sb:
            result = await sb.execute_code('print("hello")')
            print(result.stdout)

        # One-step creation:
        async with await AsyncSandbox.create("local") as sb:
            await sb.execute_command("echo hi")
"""

from __future__ import annotations

import asyncio
import copy
import logging
import threading
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, TypeVar, overload

from bespokelabs.sandbox import _jobs
from bespokelabs.sandbox._callbacks import CallbackScope
from bespokelabs.sandbox.agents import (
    AgentCapability,
    AgentContext,
    AgentSession,
    AgentSpec,
)
from bespokelabs.sandbox.backends import BACKENDS
from bespokelabs.sandbox.exceptions import (
    FeatureNotSupportedError,
    SandboxConfigurationError,
    SandboxConflictError,
    SandboxCreationError,
    SandboxNotFoundError,
)
from bespokelabs.sandbox.presets import SandboxPreset
from bespokelabs.sandbox.protocols import (
    AsyncSandboxControl,
    SandboxBackendClient,
)
from bespokelabs.sandbox.sandbox import (
    Sandbox,
    _instantiate_backend_client,
    _snapshot_clock,
    _snapshot_timeout_error,
    _snapshot_wait_delay,
    _validate_backend_config,
    _validate_create_snapshot_options,
)
from bespokelabs.sandbox.types import (
    AgentRunResult,
    AppListing,
    AppStopResult,
    DestroyResult,
    ExposedPort,
    ExternalFunctions,
    FileInfo,
    ImageBuildSpec,
    ImageInfo,
    JobSpec,
    JobStatus,
    NetworkPolicy,
    SandboxListing,
    SandboxResult,
    SandboxSessionState,
    SnapshotInfo,
    SnapshotKind,
    Usage,
)

if TYPE_CHECKING:
    from bespokelabs.sandbox.workspace import Manifest

T = TypeVar("T")
_logger = logging.getLogger(__name__)


class AsyncSandbox:
    """Async wrapper around a live :class:`Sandbox` session.

    Obtain instances via :meth:`AsyncSandboxClient.create` or the
    one-step :meth:`AsyncSandbox.create` classmethod.  Wrapping an
    already-created synchronous Sandbox also works:

        sb = AsyncSandbox(existing_sync_sandbox)

    Supports ``async with`` for cleanup; the sandbox is destroyed on
    exit.
    """

    def __init__(self, sandbox: Sandbox) -> None:
        self._sandbox = sandbox

    @classmethod
    async def create(
        cls,
        backend: str,
        *,
        preset: str | SandboxPreset | None = None,
        cpu: float | None = None,
        memory_mb: int | None = None,
        disk_mb: int | None = None,
        gpu: str | None = None,
        timeout_secs: int | None = None,
        cpu_limit: int | float | None = None,
        memory_limit_mb: int | None = None,
        gpu_exact: bool = True,
        idle_timeout_secs: int | float | None = None,
        delete_on_stop: bool | None = None,
        ready_timeout_secs: float | None = None,
        image: str | None = None,
        dockerfile: str | Path | None = None,
        context_dir: str | Path | None = None,
        env_vars: dict[str, str] | None = None,
        allow_internet: bool | None = None,
        network: NetworkPolicy | None = None,
        app_name: str | None = None,
        template: str | None = None,
        snapshot_id: str | None = None,
        memory_snapshot: bool = False,
        workdir: str | None = None,
        docker: bool = False,
        labels: dict[str, str] | None = None,
        name: str | None = None,
        backend_options: dict | None = None,
        files: dict[str, bytes | str] | None = None,
        git_repo: str | None = None,
        git_ref: str | None = None,
        workspace: Manifest | None = None,
    ) -> AsyncSandbox:
        """One-step async creation; mirrors ``Sandbox(backend, ...)``."""
        return await AsyncSandboxClient(backend).create(
            preset=preset,
            cpu=cpu,
            memory_mb=memory_mb,
            disk_mb=disk_mb,
            gpu=gpu,
            timeout_secs=timeout_secs,
            cpu_limit=cpu_limit,
            memory_limit_mb=memory_limit_mb,
            gpu_exact=gpu_exact,
            idle_timeout_secs=idle_timeout_secs,
            delete_on_stop=delete_on_stop,
            ready_timeout_secs=ready_timeout_secs,
            image=image,
            dockerfile=dockerfile,
            context_dir=context_dir,
            env_vars=env_vars,
            allow_internet=allow_internet,
            network=network,
            app_name=app_name,
            template=template,
            snapshot_id=snapshot_id,
            memory_snapshot=memory_snapshot,
            workdir=workdir,
            docker=docker,
            labels=labels,
            name=name,
            backend_options=backend_options,
            files=files,
            git_repo=git_repo,
            git_ref=git_ref,
            workspace=workspace,
        )

    @classmethod
    async def resume(
        cls,
        state: SandboxSessionState,
        *,
        exec_timeout: float | int | None = None,
    ) -> AsyncSandbox:
        """Reattach to a running sandbox from serialized session state."""
        return await AsyncSandboxClient(state.backend).resume(
            state, exec_timeout=exec_timeout
        )

    # -- Core operations ---------------------------------------------------

    @overload
    async def execute_code(
        self,
        code: str,
        language: str = "python",
        *,
        external_functions: ExternalFunctions | None = None,
    ) -> SandboxResult:
        ...

    @overload
    async def execute_code(
        self,
        code: str,
        language: str = "python",
        *,
        return_type: type[T],
        external_functions: ExternalFunctions | None = None,
    ) -> T:
        ...

    async def execute_code(
        self,
        code: str,
        language: str = "python",
        *,
        return_type: type[T] | None = None,
        external_functions: ExternalFunctions | None = None,
    ) -> SandboxResult | T:
        """Execute in a worker thread, including synchronous host callbacks.

        Coroutine callbacks are unsupported. Cancellation revokes registration,
        but cannot interrupt a callback already started or the worker thread.
        Cleanup waits for that thread to finish; callbacks need host deadlines.
        """
        if external_functions is None or self.backend_name != "monty":
            kwargs = (
                {}
                if external_functions is None
                else {"external_functions": external_functions}
            )
            return await asyncio.to_thread(
                self._sandbox.execute_code,
                code,
                language,
                return_type=return_type,
                **kwargs,
            )
        scope = CallbackScope(external_functions)
        try:
            return await asyncio.to_thread(
                self._sandbox.execute_code,
                code,
                language,
                return_type=return_type,
                external_functions=scope.functions,
            )
        finally:
            scope.close()

    @overload
    async def execute_command(
        self,
        command: str,
        args: list[str] | None = None,
        *,
        timeout: float | int | None = None,
    ) -> SandboxResult:
        ...

    @overload
    async def execute_command(
        self,
        command: str,
        args: list[str] | None = None,
        *,
        return_type: type[T],
        inject_schema: bool = ...,
        timeout: float | int | None = None,
    ) -> T:
        ...

    async def execute_command(
        self,
        command: str,
        args: list[str] | None = None,
        *,
        return_type: type[T] | None = None,
        inject_schema: bool = False,
        timeout: float | int | None = None,
    ) -> SandboxResult | T:
        """Async version of :meth:`Sandbox.execute_command`."""
        return await asyncio.to_thread(
            self._sandbox.execute_command,
            command,
            args,
            return_type=return_type,
            inject_schema=inject_schema,
            timeout=timeout,
        )

    @staticmethod
    def parse_as(text: str, return_type: type[T]) -> T:
        """Parse a string (e.g. file contents) as JSON into *return_type*."""
        return Sandbox.parse_as(text, return_type)

    async def resource_usage(self) -> dict:
        """Async version of :meth:`Sandbox.resource_usage`."""
        return await asyncio.to_thread(self._sandbox.resource_usage)

    def estimate_compute_cost(self, elapsed_secs: float) -> float:
        """Estimate this sandbox's compute cost for a measured interval.

        Synchronous — computed from in-memory configuration and pricing
        tables without any I/O.
        """
        return self._sandbox.estimate_compute_cost(elapsed_secs)

    def agent(self, spec: AgentSpec) -> AgentSession:
        """Bind an agent spec to this sandbox.

        Synchronous — builds a lightweight wrapper around the underlying
        :class:`Sandbox` without any I/O.  The returned
        :class:`AgentSession` methods block, so call them off the event
        loop (for example via ``asyncio.to_thread``).
        """
        return self._sandbox.agent(spec)

    def agent_tools(
        self, capabilities: list[AgentCapability] | None = None
    ) -> AgentContext:
        """Return a capability-checked context for an outside agent.

        Synchronous — builds a lightweight wrapper around the underlying
        :class:`Sandbox` without any I/O.  The returned
        :class:`AgentContext` methods block, so call them off the event
        loop (for example via ``asyncio.to_thread``).
        """
        return self._sandbox.agent_tools(capabilities)

    async def run_agent(
        self,
        prompt: str,
        *,
        command: str | None = None,
        harness: str = "claude-code",
        model: str | None = None,
        extra_args: list[str] | None = None,
        output_format: str = "json",
        resume: bool = False,
    ) -> AgentRunResult:
        """Async version of :meth:`Sandbox.run_agent`."""
        return await asyncio.to_thread(
            self._sandbox.run_agent,
            prompt,
            command=command,
            harness=harness,
            model=model,
            extra_args=extra_args,
            output_format=output_format,
            resume=resume,
        )

    # -- File operations ---------------------------------------------------

    async def list_files(self, path: str = "/") -> list[FileInfo]:
        """Async version of :meth:`Sandbox.list_files`."""
        return await asyncio.to_thread(self._sandbox.list_files, path)

    async def read_file(
        self, path: str, *, timeout: float | int | None = None
    ) -> bytes:
        """Async version of :meth:`Sandbox.read_file`."""
        return await asyncio.to_thread(
            self._sandbox.read_file, path, timeout=timeout
        )

    async def write_file(
        self,
        path: str,
        content: bytes | str,
        *,
        timeout: float | int | None = None,
    ) -> None:
        """Async version of :meth:`Sandbox.write_file`."""
        return await asyncio.to_thread(
            self._sandbox.write_file, path, content, timeout=timeout
        )

    async def get_end_status(self) -> Any:
        """Async version of :meth:`Sandbox.get_end_status`."""
        return await asyncio.to_thread(self._sandbox.get_end_status)

    async def upload_file(
        self,
        local_path: str,
        remote_path: str,
        *,
        timeout: float | int | None = None,
    ) -> None:
        """Async version of :meth:`Sandbox.upload_file`."""
        await asyncio.to_thread(
            self._sandbox.upload_file, local_path, remote_path, timeout=timeout
        )

    async def download_file(
        self,
        remote_path: str,
        local_path: str,
        *,
        timeout: float | int | None = None,
    ) -> None:
        """Async version of :meth:`Sandbox.download_file`."""
        await asyncio.to_thread(
            self._sandbox.download_file,
            remote_path,
            local_path,
            timeout=timeout,
        )

    async def upload_dir(
        self,
        local_dir: str | Path,
        remote_dir: str,
        *,
        method: str = "auto",
        exclude: Iterable[str] = (),
        deterministic: bool = False,
    ) -> int:
        """Async version of :meth:`Sandbox.upload_dir`."""
        if isinstance(exclude, (str, bytes)):
            raise TypeError(
                "exclude must be an iterable of glob pattern strings, "
                f"got {type(exclude).__name__}"
            )
        exclude_snapshot = tuple(exclude)
        return await asyncio.to_thread(
            self._sandbox.upload_dir,
            local_dir,
            remote_dir,
            method=method,
            exclude=exclude_snapshot,
            deterministic=deterministic,
        )

    async def download_dir(
        self,
        remote_dir: str,
        local_dir: str | Path,
        *,
        method: str = "auto",
        allow_links: bool = False,
        max_entries: int | None = None,
        max_bytes: int | None = None,
    ) -> int:
        """Async version of :meth:`Sandbox.download_dir`."""
        return await asyncio.to_thread(
            self._sandbox.download_dir,
            remote_dir,
            local_dir,
            method=method,
            allow_links=allow_links,
            max_entries=max_entries,
            max_bytes=max_bytes,
        )

    # -- Lifecycle ---------------------------------------------------------

    async def expose_port(self, port: int) -> ExposedPort:
        """Async version of :meth:`Sandbox.expose_port`."""
        return await asyncio.to_thread(self._sandbox.expose_port, port)

    async def set_network(self, policy: NetworkPolicy) -> None:
        """Async version of :meth:`Sandbox.set_network`."""
        await asyncio.to_thread(self._sandbox.set_network, policy)

    async def snapshot(
        self, kind: SnapshotKind | None = None, *, memory: bool | None = None
    ) -> SnapshotInfo:
        """Async version of :meth:`Sandbox.snapshot`."""
        return await asyncio.to_thread(
            self._sandbox.snapshot, kind, memory=memory
        )

    async def suspend(self) -> None:
        """Async version of :meth:`Sandbox.suspend`."""
        await asyncio.to_thread(self._sandbox.suspend)

    async def wake(self) -> None:
        """Async version of :meth:`Sandbox.wake`."""
        await asyncio.to_thread(self._sandbox.wake)

    def session_state(self) -> SandboxSessionState:
        """Serialize a reattachable handle to this running sandbox.

        Synchronous — the state is assembled from in-memory handles
        without any I/O.
        """
        return self._sandbox.session_state()

    async def destroy(
        self,
        *,
        timeout_secs: float | None = 30.0,
        retries: int = 3,
    ) -> DestroyResult:
        """Async version of :meth:`Sandbox.destroy`."""
        return await asyncio.to_thread(
            self._sandbox.destroy,
            timeout_secs=timeout_secs,
            retries=retries,
        )

    # -- Context manager ---------------------------------------------------

    async def __aenter__(self) -> AsyncSandbox:
        return self

    async def _destroy_best_effort(self) -> None:
        try:
            await self.destroy()
        except Exception:
            pass

    async def __aexit__(self, *exc: object) -> None:
        # Context-manager cleanup remains best-effort for compatibility with
        # Sandbox.__exit__: a transient destroy failure must not mask an
        # exception raised inside the ``async with`` body.  Direct destroy()
        # calls still surface provider failures.
        await asyncio.shield(self._destroy_best_effort())

    # -- Properties --------------------------------------------------------

    @property
    def backend_name(self) -> str:
        return self._sandbox.backend_name

    @property
    def is_alive(self) -> bool:
        return self._sandbox.is_alive

    @property
    def provider_resource_id(self) -> str | None:
        """Return the backend resource identifier when it exposes one."""
        return self._sandbox.provider_resource_id

    @property
    def native(self) -> Any:
        """Return the provider SDK's own object; see :attr:`Sandbox.native`.

        The object is the provider's synchronous SDK object, so its methods
        block.  Call them off the event loop, for example
        ``await asyncio.to_thread(sb.native.stats, stream=False)``, or use the
        provider's own async API.
        """
        return self._sandbox.native

    @property
    def usage(self) -> Usage:
        """Cumulative token + cost usage across all :meth:`run_agent` calls."""
        return self._sandbox.usage


class AsyncSandboxClient:
    """Async counterpart of :class:`SandboxClient`.

    Construction validates the backend name without any I/O.  The
    backend SDK is imported during the first create() (in a worker
    thread), so BackendNotInstalledError surfaces there rather than at
    construction.  As with SandboxClient, provider-level connections
    are established once and reused across create() calls:

        client = AsyncSandboxClient("daytona")
        sandboxes = await asyncio.gather(*(client.create() for _ in range(10)))

    Use one client per event loop.
    """

    def __init__(
        self,
        backend: str = "local",
        *,
        backend_config: Mapping[str, Any] | None = None,
    ) -> None:
        backend = backend.lower().strip()
        if backend not in BACKENDS:
            raise SandboxConfigurationError(
                f"Unknown backend '{backend}'. Choose from: {', '.join(BACKENDS)}",
                context={"backend": backend},
            )
        self._backend_name = backend
        self._backend_config = _validate_backend_config(
            backend, BACKENDS[backend], backend_config
        )
        self._backend_client: SandboxBackendClient | None = None
        self._init_lock = asyncio.Lock()

    async def aclose(self) -> None:
        """Close any provider-level resources owned by this client."""
        client = self._backend_client
        if client is None:
            return
        acloser = getattr(client, "aclose", None)
        if callable(acloser):
            await acloser()
            return
        closer = getattr(client, "close", None)
        if callable(closer):
            await asyncio.to_thread(closer)

    async def __aenter__(self) -> AsyncSandboxClient:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    @property
    def backend_name(self) -> str:
        return self._backend_name

    async def create(
        self,
        *,
        preset: str | SandboxPreset | None = None,
        cpu: float | None = None,
        memory_mb: int | None = None,
        disk_mb: int | None = None,
        gpu: str | None = None,
        timeout_secs: int | None = None,
        cpu_limit: int | float | None = None,
        memory_limit_mb: int | None = None,
        gpu_exact: bool = True,
        idle_timeout_secs: int | float | None = None,
        delete_on_stop: bool | None = None,
        ready_timeout_secs: float | None = None,
        image: str | None = None,
        dockerfile: str | Path | None = None,
        context_dir: str | Path | None = None,
        env_vars: dict[str, str] | None = None,
        allow_internet: bool | None = None,
        network: NetworkPolicy | None = None,
        app_name: str | None = None,
        template: str | None = None,
        snapshot_id: str | None = None,
        memory_snapshot: bool = False,
        workdir: str | None = None,
        docker: bool = False,
        labels: dict[str, str] | None = None,
        name: str | None = None,
        backend_options: dict | None = None,
        files: dict[str, bytes | str] | None = None,
        git_repo: str | None = None,
        git_ref: str | None = None,
        workspace: Manifest | None = None,
    ) -> AsyncSandbox:
        """Create a new sandbox session.

        Accepts the same keyword arguments as ``Sandbox(...)``.
        """
        if name is not None and (not isinstance(name, str) or not name.strip()):
            raise SandboxConfigurationError(
                "name must be a non-empty string",
                backend=self._backend_name,
                op="create",
            )
        backend_client = await self._get_backend_client()
        lock = threading.Lock()
        cancelled = False
        created: Sandbox | None = None

        def _create() -> Sandbox | None:
            nonlocal created
            with lock:
                if cancelled:
                    return None
            sb = Sandbox(
                self._backend_name,
                preset=preset,
                cpu=cpu,
                memory_mb=memory_mb,
                disk_mb=disk_mb,
                gpu=gpu,
                timeout_secs=timeout_secs,
                cpu_limit=cpu_limit,
                memory_limit_mb=memory_limit_mb,
                gpu_exact=gpu_exact,
                idle_timeout_secs=idle_timeout_secs,
                delete_on_stop=delete_on_stop,
                ready_timeout_secs=ready_timeout_secs,
                image=image,
                dockerfile=dockerfile,
                context_dir=context_dir,
                env_vars=env_vars,
                allow_internet=allow_internet,
                network=network,
                app_name=app_name,
                template=template,
                snapshot_id=snapshot_id,
                memory_snapshot=memory_snapshot,
                workdir=workdir,
                docker=docker,
                labels=labels,
                name=name,
                backend_options=backend_options,
                files=files,
                git_repo=git_repo,
                git_ref=git_ref,
                workspace=workspace,
                _backend_client=backend_client,
            )
            with lock:
                if not cancelled:
                    created = sb
                    return sb
            try:
                sb.destroy()
            except Exception:
                _logger.warning(
                    "Failed to destroy orphaned %s sandbox after cancellation",
                    self._backend_name,
                    exc_info=True,
                )
            return None

        try:
            sandbox = await asyncio.to_thread(_create)
        except BaseException:
            orphan: Sandbox | None = None
            with lock:
                cancelled = True
                orphan = created
                created = None
            if orphan is not None:

                async def _destroy_orphan(sb: Sandbox) -> None:
                    try:
                        await asyncio.to_thread(sb.destroy)
                    except Exception:
                        _logger.warning(
                            "Failed to destroy orphaned %s sandbox after"
                            " cancellation",
                            self._backend_name,
                            exc_info=True,
                        )

                await asyncio.shield(_destroy_orphan(orphan))
            raise
        assert sandbox is not None
        return AsyncSandbox(sandbox)

    async def resume(
        self,
        state: SandboxSessionState,
        *,
        exec_timeout: float | int | None = None,
    ) -> AsyncSandbox:
        """Reattach to a running sandbox from serialized session state."""
        backend_client = await self._get_backend_client()
        sandbox = await asyncio.to_thread(
            Sandbox._resume_with,
            self._backend_name,
            backend_client,
            state,
            exec_timeout=exec_timeout,
        )
        return AsyncSandbox(sandbox)

    async def get_end_status(
        self,
        sandbox_id: str,
        *,
        namespace: str | None = None,
        context: str | None = None,
    ) -> Any:
        """Async version of :meth:`SandboxClient.get_end_status`."""
        import inspect

        method = await self._get_backend_method(
            "get_end_status",
            "get_end_status",
            f"The '{self._backend_name}' backend does not support "
            "get_end_status",
        )
        sig = inspect.signature(method)
        kwargs: dict[str, Any] = {}
        if namespace is not None and "namespace" in sig.parameters:
            kwargs["namespace"] = namespace
        if context is not None and "context" in sig.parameters:
            kwargs["context"] = context
        return await asyncio.to_thread(method, sandbox_id, **kwargs)

    async def warm_image(self, image: str, **kwargs: Any) -> dict[str, Any]:
        """Async version of :meth:`SandboxClient.warm_image`."""
        method = await self._get_backend_method(
            "warm_image",
            "warm_image",
            f"The '{self._backend_name}' backend does not support warm_image",
        )
        return await asyncio.to_thread(method, image, **kwargs)

    async def list_sandboxes(
        self, labels: Mapping[str, str], *, namespace: str | None = None
    ) -> list[SandboxListing]:
        """Async version of :meth:`SandboxClient.list_sandboxes`."""
        raw_labels = dict(labels or {})
        if not raw_labels or any(
            not str(k) or v is None for k, v in raw_labels.items()
        ):
            raise SandboxConfigurationError(
                "list_sandboxes needs at least one label with a non-empty key"
                " to filter by",
                backend=self._backend_name,
                op="list",
            )
        wanted = {str(k): str(v) for k, v in raw_labels.items()}
        lister = await self._get_backend_method(
            "list_sandboxes",
            "list",
            f"The '{self._backend_name}' backend cannot list sandboxes by"
            " label",
        )
        if namespace is None:
            return await asyncio.to_thread(lister, wanted)
        from bespokelabs.sandbox.sandbox import _accepts_kwarg

        if not _accepts_kwarg(lister, "namespace"):
            raise FeatureNotSupportedError(
                f"The '{self._backend_name}' backend does not support "
                "filtering list_sandboxes by namespace",
                backend=self._backend_name,
                op="list",
            )
        return await asyncio.to_thread(
            lambda: lister(wanted, namespace=namespace)
        )

    async def create_snapshot(
        self,
        name: str,
        *,
        image: str | None = None,
        cpu: int | None = None,
        memory_mb: int | None = None,
        disk_mb: int | None = None,
        entrypoint: list[str] | None = None,
        backend_options: dict[str, Any] | None = None,
        if_exists: Literal["raise", "return"] = "raise",
        wait: bool = False,
        timeout_secs: float | None = None,
        poll_interval_secs: float = 2.0,
        rebuild_on_failure: bool = False,
    ) -> SnapshotInfo:
        """Async version of :meth:`SandboxClient.create_snapshot`."""
        if not isinstance(name, str) or not name.strip():
            raise SandboxConfigurationError(
                "create_snapshot needs a non-empty snapshot name",
                backend=self._backend_name,
                op="create_snapshot",
            )
        effective_timeout, poll_interval = _validate_create_snapshot_options(
            if_exists=if_exists,
            wait=wait,
            timeout_secs=timeout_secs,
            poll_interval_secs=poll_interval_secs,
            rebuild_on_failure=rebuild_on_failure,
        )
        creator = await self._get_backend_method(
            "create_snapshot",
            "create_snapshot",
            f"The '{self._backend_name}' backend cannot create snapshots",
        )
        getter: Callable[[str], SnapshotInfo] | None = None
        if if_exists == "return" or wait:
            getter = await self._get_backend_method(
                "get_snapshot",
                "create_snapshot",
                f"The '{self._backend_name}' backend cannot get snapshots",
            )
            backend_client = await self._get_backend_client()
            preflight = getattr(
                type(backend_client),
                "check_get_snapshot_supported",
                None,
            )
            if callable(preflight):
                await asyncio.to_thread(
                    backend_client.check_get_snapshot_supported
                )
        deleter: Callable[[str], None] | None = None
        if rebuild_on_failure:
            deleter = await self._get_backend_method(
                "delete_snapshot",
                "create_snapshot",
                f"The '{self._backend_name}' backend cannot delete snapshots",
            )

        rebuilt = False
        deadline: float | None = (
            _snapshot_clock() + effective_timeout
            if wait and effective_timeout is not None
            else None
        )
        while True:
            owned_build = False
            try:
                snapshot = await asyncio.to_thread(
                    creator,
                    name,
                    image=image,
                    cpu=cpu,
                    memory_mb=memory_mb,
                    disk_mb=disk_mb,
                    entrypoint=entrypoint,
                    backend_options=backend_options,
                )
                owned_build = True
            except SandboxConflictError:
                if if_exists != "return":
                    raise
                assert getter is not None
                snapshot = await asyncio.to_thread(getter, name)

            if not wait:
                return snapshot

            assert getter is not None
            assert effective_timeout is not None
            assert deadline is not None
            target_id = snapshot.snapshot_id or name
            polled = False
            should_rebuild = False
            while True:
                try:
                    delay = _snapshot_wait_delay(
                        snapshot,
                        backend=self._backend_name,
                        target_id=target_id,
                        deadline=deadline,
                        timeout_secs=effective_timeout,
                        poll_interval_secs=poll_interval,
                        polled=polled,
                    )
                except SandboxCreationError:
                    if (
                        rebuild_on_failure
                        and owned_build
                        and not rebuilt
                        and deadline - _snapshot_clock() > 0
                    ):
                        assert deleter is not None
                        rebuilt = True
                        try:
                            await asyncio.to_thread(deleter, target_id)
                        except SandboxNotFoundError:
                            pass
                        if deadline - _snapshot_clock() <= 0:
                            raise
                        should_rebuild = True
                        break
                    raise
                if delay is None:
                    return snapshot
                await asyncio.sleep(delay)
                remaining = deadline - _snapshot_clock()
                if remaining <= 0:
                    raise _snapshot_timeout_error(
                        backend=self._backend_name,
                        target_id=target_id,
                        timeout_secs=effective_timeout,
                        state=snapshot.state,
                    )
                task = asyncio.create_task(asyncio.to_thread(getter, target_id))
                try:
                    done, _ = await asyncio.wait({task}, timeout=remaining)
                    if not done:
                        raise _snapshot_timeout_error(
                            backend=self._backend_name,
                            target_id=target_id,
                            timeout_secs=effective_timeout,
                            state=snapshot.state,
                        )
                    snapshot = task.result()
                finally:
                    if not task.done():
                        task.cancel()
                        task.add_done_callback(
                            lambda t: None if t.cancelled() else t.exception()
                        )
                    elif not task.cancelled():
                        task.exception()
                polled = True
            if should_rebuild:
                continue

    async def get_snapshot(self, snapshot_id: str) -> SnapshotInfo:
        """Async version of :meth:`SandboxClient.get_snapshot`."""
        if not isinstance(snapshot_id, str) or not snapshot_id.strip():
            raise SandboxConfigurationError(
                "get_snapshot needs a snapshot id",
                backend=self._backend_name,
                op="get_snapshot",
            )
        getter = await self._get_backend_method(
            "get_snapshot",
            "get_snapshot",
            f"The '{self._backend_name}' backend cannot get snapshots",
        )
        return await asyncio.to_thread(getter, snapshot_id)

    async def list_snapshots(self) -> list[SnapshotInfo]:
        """Async version of :meth:`SandboxClient.list_snapshots`."""
        lister = await self._get_backend_method(
            "list_snapshots",
            "list_snapshots",
            f"The '{self._backend_name}' backend cannot list snapshots",
        )
        return await asyncio.to_thread(lister)

    async def delete_snapshot(self, snapshot_id: str) -> None:
        """Async version of :meth:`SandboxClient.delete_snapshot`."""
        if not isinstance(snapshot_id, str) or not snapshot_id:
            raise SandboxConfigurationError(
                "delete_snapshot needs a snapshot id",
                backend=self._backend_name,
                op="delete_snapshot",
            )
        deleter = await self._get_backend_method(
            "delete_snapshot",
            "delete_snapshot",
            f"The '{self._backend_name}' backend cannot delete snapshots",
        )
        await asyncio.to_thread(deleter, snapshot_id)

    async def stop_app(
        self,
        app_name: str,
        *,
        timeout_secs: float = 30.0,
        allow_default_app: bool = False,
    ) -> AppStopResult:
        """Async version of :meth:`SandboxClient.stop_app`."""
        stopper = await self._get_backend_method(
            "stop_app",
            "stop_app",
            f"The '{self._backend_name}' backend has no apps to stop",
        )
        return await asyncio.to_thread(
            stopper,
            app_name,
            timeout_secs=timeout_secs,
            allow_default_app=allow_default_app,
        )

    async def list_apps(
        self, *, timeout_secs: float = 30.0
    ) -> list[AppListing]:
        """Async version of :meth:`SandboxClient.list_apps`."""
        lister = await self._get_backend_method(
            "list_apps",
            "list_apps",
            f"The '{self._backend_name}' backend has no apps to list",
        )
        return await asyncio.to_thread(lister, timeout_secs=timeout_secs)

    # -- Images ------------------------------------------------------------

    async def build_image(self, spec: ImageBuildSpec) -> ImageInfo:
        """Async version of :meth:`SandboxClient.build_image`."""
        if not isinstance(spec, ImageBuildSpec):
            raise SandboxConfigurationError(
                "build_image requires an ImageBuildSpec",
                backend=self._backend_name,
                op="build_image",
            )
        builder = await self._get_backend_method(
            "build_image",
            "build_image",
            f"The '{self._backend_name}' backend cannot build images",
        )
        return await asyncio.to_thread(builder, spec)

    async def publish_image(
        self,
        spec_or_image_id: ImageBuildSpec | str,
        name: str,
        *,
        app_name: str | None = None,
        enable_output: bool = False,
    ) -> ImageInfo:
        """Async version of :meth:`SandboxClient.publish_image`."""
        if not isinstance(name, str) or not name.strip():
            raise SandboxConfigurationError(
                "publish_image requires a non-empty image name",
                backend=self._backend_name,
                op="publish_image",
            )
        publisher = await self._get_backend_method(
            "publish_image",
            "publish_image",
            f"The '{self._backend_name}' backend cannot publish images",
        )
        return await asyncio.to_thread(
            publisher,
            spec_or_image_id,
            name,
            app_name=app_name,
            enable_output=enable_output,
        )

    async def list_images(
        self, *, prefix: str | None = None
    ) -> list[ImageInfo]:
        """Async version of :meth:`SandboxClient.list_images`."""
        lister = await self._get_backend_method(
            "list_images",
            "list_images",
            f"The '{self._backend_name}' backend cannot list images",
        )
        return await asyncio.to_thread(lister, prefix=prefix)

    # -- Bounded Control ---------------------------------------------------

    async def control(self) -> AsyncSandboxControl:
        """Return an asynchronous bounded control client for this backend.

        Supported on ``modal`` and ``daytona``; every other backend raises
        :class:`FeatureNotSupportedError`.
        """
        factory = await self._get_backend_method(
            "async_control",
            "control",
            f"The '{self._backend_name}' backend does not support bounded "
            "control",
        )
        return factory()

    # -- Jobs --------------------------------------------------------------

    async def submit_job(self, spec: JobSpec) -> str:
        """Async version of :meth:`SandboxClient.submit_job`.

        The job is built from a copy of *spec* taken at the call, before
        anything is awaited, so the caller may change *spec* (or its nested
        dicts) while the submit is in flight without changing the job.
        """
        # The support check first, so an unsupported backend says so whatever
        # the spec holds; then the copy, before anything is awaited.
        _jobs.check_supports_jobs(
            self._backend_name, BACKENDS[self._backend_name], "submit_job"
        )
        spec = copy.deepcopy(spec)
        runner = await self._jobs("submit_job")
        return await asyncio.to_thread(runner.submit_job, spec)

    async def job_status(self, job_id: str) -> JobStatus:
        """Async version of :meth:`SandboxClient.job_status`."""
        runner = await self._jobs("job_status")
        return await asyncio.to_thread(runner.job_status, job_id)

    async def wait_job(
        self,
        job_id: str,
        timeout_secs: float | None = None,
        poll_secs: float = 10.0,
        *,
        on_poll: Callable[[JobStatus], Any] | None = None,
        poll_max_secs: float | None = None,
        poll_fast_secs: float | None = None,
        stop: threading.Event | None = None,
    ) -> JobStatus:
        """Async version of :meth:`SandboxClient.wait_job`.

        Sleeps on the event loop between polls (using short non-blocking slices
        when *stop* is provided).  ``on_poll`` may be a plain function or a
        coroutine function.
        """
        runner = await self._jobs("wait_job")
        return await _jobs.wait_async(
            runner.job_status,
            job_id,
            timeout_secs=timeout_secs,
            poll_secs=poll_secs,
            on_poll=on_poll,
            poll_max_secs=poll_max_secs,
            poll_fast_secs=poll_fast_secs,
            stop=stop,
        )

    async def job_logs(self, job_id: str, tail: int | None = None) -> str:
        """Async version of :meth:`SandboxClient.job_logs`."""
        runner = await self._jobs("job_logs")
        if tail is not None and tail < 0:
            raise SandboxConfigurationError("tail must be >= 0")
        return await asyncio.to_thread(runner.job_logs, job_id, tail)

    async def job_read_file(self, job_id: str, path: str) -> bytes:
        """Async version of :meth:`SandboxClient.job_read_file`."""
        reader = await self._get_backend_method(
            "job_read_file",
            "job_read_file",
            f"The '{self._backend_name}' backend does not support reading "
            "files from jobs",
        )
        return await asyncio.to_thread(reader, job_id, path)

    async def list_jobs(
        self, labels: Mapping[str, str] | None = None
    ) -> list[SandboxListing]:
        """Async version of :meth:`SandboxClient.list_jobs`."""
        lister = await self._get_backend_method(
            "list_jobs",
            "list_jobs",
            f"The '{self._backend_name}' backend does not support listing jobs",
        )
        return await asyncio.to_thread(lister, labels=labels)

    async def cancel_job(self, job_id: str) -> JobStatus:
        """Async version of :meth:`SandboxClient.cancel_job`."""
        runner = await self._jobs("cancel_job")
        return await asyncio.to_thread(runner.cancel_job, job_id)

    # -- Internal ----------------------------------------------------------

    async def _get_backend_method(
        self, method_name: str, op: str, unsupported_message: str
    ) -> Callable[..., Any]:
        backend_cls = BACKENDS[self._backend_name]
        if isinstance(backend_cls, type) and not callable(
            getattr(backend_cls, method_name, None)
        ):
            raise FeatureNotSupportedError(
                unsupported_message,
                backend=self._backend_name,
                op=op,
            )
        backend_client = await self._get_backend_client()
        method = getattr(type(backend_client), method_name, None)
        if not callable(method):
            raise FeatureNotSupportedError(
                unsupported_message,
                backend=self._backend_name,
                op=op,
            )
        return getattr(backend_client, method_name)

    async def _jobs(self, op: str) -> Any:
        # Before constructing the client, so a backend without jobs says so
        # even when its optional SDK is not installed.
        _jobs.check_supports_jobs(
            self._backend_name, BACKENDS[self._backend_name], op
        )
        backend_client = await self._get_backend_client()
        return _jobs.job_runner(self._backend_name, backend_client, op)

    async def _get_backend_client(self) -> SandboxBackendClient:
        # Double-checked so only the first construction (SDK import,
        # availability checks) is serialized; subsequent create() calls
        # proceed concurrently.
        if self._backend_client is None:
            async with self._init_lock:
                if self._backend_client is None:
                    self._backend_client = await asyncio.to_thread(
                        _instantiate_backend_client,
                        self._backend_name,
                        self._backend_config,
                    )
        return self._backend_client
