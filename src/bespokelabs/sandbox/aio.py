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
from collections.abc import AsyncIterator, Callable, Iterable, Mapping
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
    TokenSourceError,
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


# ---------------------------------------------------------------------------
# Async remote HTTP clients (RemoteSandboxClient / JobClient parity)
# ---------------------------------------------------------------------------


def _sync_http_send(
    request: Any,
    *,
    opener: Any,
    timeout_secs: float,
    max_bytes: int | None = None,
    expected_status: int | None = None,
) -> tuple[int, bytes]:
    import urllib.request

    ctx = (
        urllib.request.urlopen(request, timeout=timeout_secs)
        if opener is None
        else opener.open(request, timeout=timeout_secs)
    )
    with ctx as response:
        status = response.status
        if expected_status is not None and status != expected_status:
            return status, b""
        raw = (
            response.read(max_bytes + 1)
            if max_bytes is not None
            else response.read()
        )
        return status, raw


class AsyncRemoteSandboxClient:
    """Async HTTP client for the hosted sandboxes API.

    Mirrors :class:`bespokelabs.sandbox.remote.RemoteSandboxClient` and accepts
    either a synchronous :class:`TokenSource` or an asynchronous
    :class:`AsyncTokenSource` via ``token_source=``.
    """

    def __init__(
        self,
        base_url: str,
        api_key: str | None = None,
        *,
        token_source: Any | None = None,
        refresh_margin_secs: float = 30.0,
        timeout_secs: float = 60.0,
        api_prefix: str = "/v1",
        extra_headers: Any | None = None,
        trust_env: bool = True,
    ) -> None:
        import urllib.request

        from bespokelabs.sandbox.remote import (
            _normalize_api_prefix,
            _validate_extra_headers,
        )
        from bespokelabs.sandbox.token_source import _AsyncTokenManager

        if not isinstance(base_url, str) or not base_url.startswith(
            ("http://", "https://")
        ):
            raise ValueError("base_url must start with http:// or https://")
        if api_key is None and token_source is None:
            raise ValueError("Pass api_key, token_source, or both")
        if api_key is not None and (
            not isinstance(api_key, str) or not api_key
        ):
            raise ValueError("api_key must be a non-empty string")
        self._base_url = base_url.rstrip("/")
        self._api_prefix = _normalize_api_prefix(api_prefix)
        self._api_key = api_key
        self._token_manager: _AsyncTokenManager | None = (
            _AsyncTokenManager(
                token_source, refresh_margin_secs=refresh_margin_secs
            )
            if token_source is not None
            else None
        )
        self._timeout_secs = timeout_secs
        self._extra_headers: Any = extra_headers
        if extra_headers is not None and not callable(extra_headers):
            self._extra_headers = _validate_extra_headers(extra_headers)
        self._opener = (
            None
            if trust_env
            else urllib.request.build_opener(urllib.request.ProxyHandler({}))
        )

    def __repr__(self) -> str:
        from bespokelabs.sandbox.remote import _sanitize_url_for_repr

        safe_url = _sanitize_url_for_repr(self._base_url)
        return (
            f"AsyncRemoteSandboxClient(base_url={safe_url!r}, "
            f"api_prefix={self._api_prefix!r})"
        )

    async def create(
        self,
        backend: str,
        *,
        idempotency_key: str | None = None,
        network: NetworkPolicy | None = None,
        labels: dict[str, str] | None = None,
        **config: Any,
    ) -> AsyncRemoteSandbox:
        import json
        from dataclasses import asdict

        from bespokelabs.sandbox.remote import RemoteSandboxError
        from bespokelabs.sandbox.token_source import CreateApprovalRequest

        payload: dict[str, Any] = {"backend": backend, **config}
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
            record = await self._request(
                "POST",
                "/sandboxes",
                idempotency_key=idempotency_key,
                data=body,
                content_type="application/json",
                create_approval=approval_req,
            )
        else:
            record = await self._request(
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
        return AsyncRemoteSandbox(self, sandbox_id, sandbox_backend)

    def sandbox(
        self, sandbox_id: str, *, backend: str = ""
    ) -> AsyncRemoteSandbox:
        if not sandbox_id:
            raise ValueError("sandbox_id must not be empty")
        return AsyncRemoteSandbox(self, sandbox_id, backend)

    async def get(self, sandbox_id: str) -> dict:
        return await self._request("GET", f"/sandboxes/{sandbox_id}")

    async def attach(self, sandbox_id: str) -> AsyncRemoteSandbox:
        record = await self._request("POST", f"/sandboxes/{sandbox_id}/attach")
        return AsyncRemoteSandbox(self, record["id"], record["backend"])

    async def list(self, *, labels: dict[str, str] | None = None) -> list[dict]:
        import urllib.parse

        query = urllib.parse.urlencode(
            [
                ("label", f"{key}:{value}")
                for key, value in (labels or {}).items()
            ]
        )
        return await self._request(
            "GET", f"/sandboxes?{query}" if query else "/sandboxes"
        )

    async def terminate_by_labels(self, labels: dict[str, str]) -> list[dict]:
        if not labels:
            raise ValueError("labels must name at least one label")
        return (
            await self._request(
                "POST", "/sandboxes/terminate", {"labels": dict(labels)}
            )
        )["items"]

    async def list_snapshots(self) -> list[dict]:
        return (await self._request("GET", "/snapshots"))["items"]

    async def delete_snapshot(
        self, snapshot_id: str, *, backend: str | None = None
    ) -> None:
        import urllib.parse

        encoded = urllib.parse.quote(snapshot_id, safe="")
        path = f"/snapshots/{encoded}"
        if backend:
            path = f"{path}?{urllib.parse.urlencode({'backend': backend})}"
        await self._request("DELETE", path)

    async def costs(
        self,
        *,
        group_by: str = "sandbox",
        start: str | None = None,
        end: str | None = None,
    ) -> dict:
        import urllib.parse

        query = {"group_by": group_by}
        if start:
            query["start"] = start
        if end:
            query["end"] = end
        return await self._request(
            "GET", f"/costs?{urllib.parse.urlencode(query)}"
        )

    async def reconciliation(self) -> dict:
        return await self._request("GET", "/reconciliation")

    async def reconcile(self, backend: str) -> dict:
        return await self._request("POST", f"/reconciliation/{backend}")

    async def _auth_headers(
        self,
        *,
        create_approval: Any | None,
        resource_auth: tuple[str, str, tuple[str, ...]] | None,
        force_refresh: bool,
    ) -> tuple[dict[str, str], str | None, bytes | None, str | None]:
        from bespokelabs.sandbox.remote import RemoteSandboxError

        if self._token_manager is None:
            assert self._api_key is not None
            return (
                {"Authorization": f"Bearer {self._api_key}"},
                None,
                None,
                None,
            )
        if create_approval is not None:
            approval = await self._token_manager.get_create_approval(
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
            token = await self._token_manager.get_resource_token(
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

    async def _request(
        self,
        method: str,
        path: str,
        payload: dict | None = None,
        *,
        idempotency_key: str | None = None,
        data: bytes | None = None,
        raw_response: bool = False,
        content_type: str | None = None,
        create_approval: Any | None = None,
    ) -> Any:
        import json
        import urllib.error
        import urllib.request

        from bespokelabs.sandbox.remote import (
            RemoteSandboxError,
            _resolve_extra_headers,
        )
        from bespokelabs.sandbox.token_source import (
            is_token_expired_response,
            resolve_sandbox_route_auth,
        )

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
        raw = b""
        for attempt in range(2):
            headers = _resolve_extra_headers(self._extra_headers)
            auth_headers, used_token, override_body, override_key = (
                await self._auth_headers(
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
                _, raw = await asyncio.to_thread(
                    _sync_http_send,
                    request,
                    opener=self._opener,
                    timeout_secs=self._timeout_secs,
                )
                break
            except urllib.error.HTTPError as exc:
                raw_err = exc.read()
                if (
                    attempt == 0
                    and can_refresh
                    and is_token_expired_response(exc.code, raw_err)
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
                    detail = json.loads(raw_err).get("detail", raw_err.decode())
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


class AsyncRemoteSandbox:
    """Async handle for a live sandbox addressed through :class:`AsyncRemoteSandboxClient`."""

    def __init__(
        self, client: AsyncRemoteSandboxClient, sandbox_id: str, backend: str
    ) -> None:
        self._client = client
        self.id = sandbox_id
        self.backend_name = backend
        self._destroyed = False

    def __repr__(self) -> str:
        return (
            f"AsyncRemoteSandbox(id={self.id!r}, "
            f"backend={self.backend_name!r}, alive={self.is_alive!r})"
        )

    async def execute_code(
        self,
        code: str,
        language: str = "python",
        *,
        external_functions: ExternalFunctions | None = None,
        idempotency_key: str | None = None,
    ) -> Any:
        if external_functions is not None:
            raise FeatureNotSupportedError(
                "external_functions cannot be sent over HTTP; use local Monty",
                backend=self.backend_name,
                op="exec",
            )
        return await self._execute(
            {"code": code, "language": language}, idempotency_key
        )

    async def execute_command(
        self,
        command: str,
        args: list[str] | None = None,
        *,
        idempotency_key: str | None = None,
    ) -> Any:
        return await self._execute(
            {"command": command, "args": args}, idempotency_key
        )

    async def run_agent(
        self,
        prompt: str,
        *,
        harness: str = "claude-code",
        model: str | None = None,
        command: str | None = None,
        extra_args: list[str] | None = None,
        resume: bool = False,
        idempotency_key: str | None = None,
    ) -> Any:
        import uuid

        from bespokelabs.sandbox.remote import (
            RemoteAgentRunResult,
            RemoteSandboxError,
        )

        if self._destroyed:
            raise RemoteSandboxError("sandbox has been destroyed")
        result = await self._client._request(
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

    async def set_network(self, policy: NetworkPolicy) -> None:
        from dataclasses import asdict

        from bespokelabs.sandbox.remote import RemoteSandboxError

        if self._destroyed:
            raise RemoteSandboxError("sandbox has been destroyed")
        if not isinstance(policy, NetworkPolicy):
            raise SandboxConfigurationError(
                "set_network() takes a NetworkPolicy",
                backend=self.backend_name,
                op="set_network",
            )
        await self._client._request(
            "PUT", f"/sandboxes/{self.id}/network", asdict(policy)
        )

    async def list_files(self, path: str = "/") -> list[FileInfo]:
        from bespokelabs.sandbox.remote import _path_query

        result = await self._call("GET", f"files?{_path_query(path)}")
        return [FileInfo(**item) for item in result["items"]]

    async def read_file(self, path: str) -> bytes:
        from bespokelabs.sandbox.remote import _path_query

        return await self._call(
            "GET", f"files/content?{_path_query(path)}", raw_response=True
        )

    async def write_file(self, path: str, content: bytes | str) -> None:
        from bespokelabs.sandbox.remote import _path_query

        data = content.encode() if isinstance(content, str) else bytes(content)
        await self._call("PUT", f"files/content?{_path_query(path)}", data=data)

    async def upload_file(self, local_path: str, remote_path: str) -> None:
        data = await asyncio.to_thread(Path(local_path).read_bytes)
        await self.write_file(remote_path, data)

    async def download_file(self, remote_path: str, local_path: str) -> None:
        data = await self.read_file(remote_path)
        await asyncio.to_thread(Path(local_path).write_bytes, data)

    async def snapshot(
        self, kind: SnapshotKind | None = None, *, memory: bool | None = None
    ) -> SnapshotInfo:
        payload: dict[str, Any] = {}
        if kind is not None:
            payload["kind"] = kind
        if memory is not None:
            payload["memory"] = memory
        return SnapshotInfo(**(await self._call("POST", "snapshots", payload)))

    async def suspend(self) -> None:
        await self._call("POST", "suspend")

    async def wake(self) -> None:
        await self._call("POST", "wake")

    async def resume(self) -> None:
        await self._call("POST", "resume")

    async def expose_port(self, port: int) -> ExposedPort:
        result = await self._call("POST", "ports", {"port": port})
        return ExposedPort(
            port=result["port"],
            url=result["url"],
            headers=result.get("headers") or {},
        )

    async def _call(
        self, method: str, suffix: str, *args: Any, **kwargs: Any
    ) -> Any:
        from bespokelabs.sandbox.remote import RemoteSandboxError

        if self._destroyed:
            raise RemoteSandboxError("sandbox has been destroyed")
        return await self._client._request(
            method, f"/sandboxes/{self.id}/{suffix}", *args, **kwargs
        )

    async def destroy(self) -> None:
        if not self._destroyed:
            await self._client._request("DELETE", f"/sandboxes/{self.id}")
            self._destroyed = True

    @property
    def is_alive(self) -> bool:
        return not self._destroyed

    async def __aenter__(self) -> AsyncRemoteSandbox:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.destroy()

    async def _execute(self, payload: dict, idempotency_key: str | None) -> Any:
        import uuid

        from bespokelabs.sandbox.remote import (
            RemoteSandboxError,
            RemoteSandboxResult,
        )

        if self._destroyed:
            raise RemoteSandboxError("sandbox has been destroyed")
        request_id = (
            idempotency_key
            if idempotency_key is not None
            else f"req_{uuid.uuid4().hex}"
        )
        result = await self._client._request(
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


_ASYNC_JOB_MISSING: Any = object()


class AsyncJobClient:
    """Async HTTP client for the hosted jobs API.

    Mirrors :class:`bespokelabs.sandbox.remote_jobs.JobClient` and accepts
    either a synchronous :class:`TokenSource` or an asynchronous
    :class:`AsyncTokenSource` via ``token_source=``.
    """

    def __init__(
        self,
        base_url: str,
        api_key: str | None = None,
        *,
        token_source: Any | None = None,
        refresh_margin_secs: float = 30.0,
        timeout_secs: float = 30.0,
        api_prefix: str = "/v1",
        extra_headers: Any | None = None,
        trust_env: bool = True,
    ) -> None:
        import math
        import urllib.request

        from bespokelabs.sandbox.remote import (
            _normalize_api_prefix,
            _validate_extra_headers,
        )
        from bespokelabs.sandbox.remote_jobs import (
            _base_url,
            _header,
            _NoRedirect,
        )
        from bespokelabs.sandbox.token_source import _AsyncTokenManager

        if api_key is None and token_source is None:
            raise ValueError("Pass api_key, token_source, or both")
        if (
            isinstance(timeout_secs, bool)
            or not isinstance(timeout_secs, (int, float))
            or not math.isfinite(timeout_secs)
            or timeout_secs <= 0
        ):
            raise ValueError("timeout_secs must be a positive finite number")
        self._base_url = _base_url(base_url)
        self._api_prefix = _normalize_api_prefix(api_prefix)
        self._api_key = (
            _header(api_key, "api_key", 4096) if api_key is not None else None
        )
        self._token_manager: _AsyncTokenManager | None = (
            _AsyncTokenManager(
                token_source, refresh_margin_secs=refresh_margin_secs
            )
            if token_source is not None
            else None
        )
        self._timeout_secs = float(timeout_secs)
        self._extra_headers: Any = extra_headers
        if extra_headers is not None and not callable(extra_headers):
            self._extra_headers = _validate_extra_headers(extra_headers)
        handlers: list[Any] = [_NoRedirect()]
        if not trust_env:
            handlers.append(urllib.request.ProxyHandler({}))
        self._opener = urllib.request.build_opener(*handlers)

    def __repr__(self) -> str:
        from bespokelabs.sandbox.remote import _sanitize_url_for_repr

        safe_url = _sanitize_url_for_repr(self._base_url)
        return (
            f"AsyncJobClient(base_url={safe_url!r}, "
            f"api_prefix={self._api_prefix!r})"
        )

    def job(self, job_id: str) -> AsyncRemoteJob:
        return AsyncRemoteJob(self, job_id)

    async def submit(
        self,
        spec: JobSpec,
        *,
        binding_id: str,
        idempotency_key: str | None = _ASYNC_JOB_MISSING,
        binding_version: int | None = None,
        approval: Any | None = None,
    ) -> Any:
        import json
        from dataclasses import asdict

        from bespokelabs.sandbox.remote_jobs import (
            _MAX_REQUEST_BYTES,
            RemoteJobStatus,
            _header,
        )
        from bespokelabs.sandbox.token_source import (
            CreateApprovalRequest,
            _normalize_create_approval,
        )

        explicit_approval_tok = (
            _normalize_create_approval(approval, op="submit")
            if approval is not None
            else None
        )
        uses_approval = (
            self._token_manager is not None or explicit_approval_tok is not None
        )
        if not uses_approval:
            if idempotency_key is _ASYNC_JOB_MISSING:
                raise TypeError(
                    "AsyncJobClient.submit() missing 1 required keyword-only "
                    "argument: 'idempotency_key'"
                )
            key: str | None = _header(idempotency_key, "idempotency_key", 512)  # type: ignore[arg-type]
        elif idempotency_key is _ASYNC_JOB_MISSING or idempotency_key is None:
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
        return await self._request(
            "POST",
            "/jobs",
            RemoteJobStatus,
            body=body,
            key=key,
            expected=202,
            create_approval=approval_req,
            explicit_approval=explicit_approval_tok,
        )

    async def list(
        self,
        *,
        phase: str | None = None,
        state: str | Any | None = None,
        backend: str | None = None,
        limit: int = 50,
        cursor: str | None = None,
    ) -> Any:
        from bespokelabs.sandbox.remote_jobs import (
            RemoteJobList,
            _build_list_query,
        )

        query = _build_list_query(
            phase=phase,
            state=state,
            backend=backend,
            cursor=cursor,
            limit=limit,
        )
        return await self._request("GET", f"/jobs?{query}", RemoteJobList)

    async def find(self, idempotency_key: str) -> Any:
        from bespokelabs.sandbox.remote_jobs import (
            RemoteJobError,
            RemoteJobStatus,
            _header,
        )

        key = _header(idempotency_key, "idempotency_key", 512)
        try:
            return await self._request(
                "GET",
                "/jobs",
                RemoteJobStatus,
                key=key,
            )
        except RemoteJobError as exc:
            if exc.status_code == 404:
                return None
            raise

    async def status(self, job_id: str) -> Any:
        from bespokelabs.sandbox.remote_jobs import (
            RemoteJobStatus,
            _identifier,
        )

        return await self._request(
            "GET", f"/jobs/{_identifier(job_id)}", RemoteJobStatus
        )

    async def result(self, job_id: str) -> Any:
        from bespokelabs.sandbox.remote_jobs import (
            _identifier,
            _ResultResponse,
        )

        return (
            await self._request(
                "GET", f"/jobs/{_identifier(job_id)}/result", _ResultResponse
            )
        ).result

    async def logs(self, job_id: str, *, tail: int = 1000) -> str:
        import urllib.parse

        from bespokelabs.sandbox.remote_jobs import _identifier, _LogsResponse

        if isinstance(tail, bool) or not isinstance(tail, int) or tail < 0:
            raise ValueError("tail must be a nonnegative integer")
        query = urllib.parse.urlencode({"tail": tail})
        return (
            await self._request(
                "GET",
                f"/jobs/{_identifier(job_id)}/logs?{query}",
                _LogsResponse,
            )
        ).logs

    def stream_logs(
        self, job_id: str, *, tail: int = 1000, follow: bool = False
    ) -> AsyncIterator[str]:
        """Stream log text chunks over SSE with bounded frame and total limits."""
        import http.client
        import json
        import re
        import urllib.error
        import urllib.request

        from bespokelabs.sandbox.remote import _resolve_extra_headers
        from bespokelabs.sandbox.remote_jobs import (
            _MAX_DEDUP_CHARS,
            _MAX_ERROR_BYTES,
            _MAX_RESPONSE_BYTES,
            _MAX_SSE_FRAME_BYTES,
            _MAX_SSE_LINE_BYTES,
            RemoteJobError,
            _identifier,
            _strip_suffix_prefix_overlap,
        )
        from bespokelabs.sandbox.token_source import is_token_expired_response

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

        async def _open_stream(
            last_event_id: str | None, *, force_initial_refresh: bool = False
        ) -> tuple[Any, str | None]:
            for attempt in range(2):
                headers = _resolve_extra_headers(
                    self._extra_headers, error_cls=RemoteJobError
                )
                auth_headers, used_token, _, _ = await self._auth_headers(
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
                    resp = await asyncio.to_thread(
                        self._opener.open, request, timeout=self._timeout_secs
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
                        "Hosted-job HTTP request rejected",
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
                return resp, used_token
            raise RemoteJobError(
                "Hosted-job HTTP request rejected",
                status_code=401,
                code="http_status",
                op="stream_logs",
            )

        async def _iter_events() -> AsyncIterator[str]:
            response, current_token = await _open_stream(None)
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

            async def _reconnect() -> None:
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
                response, current_token = await _open_stream(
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
                        raw_line = await asyncio.to_thread(
                            response.readline, _MAX_SSE_LINE_BYTES + 1
                        )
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
                            await _reconnect()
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
                            await _reconnect()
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

    async def wait(
        self,
        job_id: str,
        *,
        timeout_secs: float | None = None,
        poll_interval_secs: float = 1.0,
        request_wait_secs: float = 30.0,
    ) -> Any:
        import math
        import time
        import urllib.parse

        from bespokelabs.sandbox.remote_jobs import (
            RemoteJobStatus,
            _identifier,
        )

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
            status = await self._request(
                "GET",
                f"/jobs/{job_id}/wait?{query}",
                RemoteJobStatus,
                timeout_secs=max(self._timeout_secs, wait_for + 15.0),
            )
            if status.phase == "terminal":
                return status
            if deadline is not None and time.monotonic() >= deadline:
                return status

    async def cancel(self, job_id: str) -> Any:
        from bespokelabs.sandbox.remote_jobs import (
            RemoteJobStatus,
            _identifier,
        )

        return await self._request(
            "POST", f"/jobs/{_identifier(job_id)}/cancel", RemoteJobStatus
        )

    async def _auth_headers(
        self,
        *,
        create_approval: Any | None,
        resource_auth: tuple[str, str, tuple[str, ...]] | None,
        force_refresh: bool,
        explicit_approval: Any | None = None,
    ) -> tuple[dict[str, str], str | None, bytes | None, str | None]:
        from bespokelabs.sandbox.remote_jobs import RemoteJobError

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
            approval = await self._token_manager.get_create_approval(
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
            token = await self._token_manager.get_resource_token(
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

    async def _request(
        self,
        method: str,
        path: str,
        model: type[Any],
        *,
        body: bytes | None = None,
        key: str | None = None,
        expected: int = 200,
        timeout_secs: float | None = None,
        create_approval: Any | None = None,
        explicit_approval: Any | None = None,
    ) -> Any:
        import http.client
        import urllib.error
        import urllib.request

        from bespokelabs.sandbox.remote import _resolve_extra_headers
        from bespokelabs.sandbox.remote_jobs import (
            _MAX_ERROR_BYTES,
            _MAX_REQUEST_BYTES,
            _MAX_RESPONSE_BYTES,
            RemoteJobError,
            RemoteJobList,
            _approval_error_context,
            _header,
            _LogsResponse,
        )
        from bespokelabs.sandbox.token_source import (
            is_token_expired_response,
            resolve_job_route_auth,
        )

        is_approval_call = (
            create_approval is not None or explicit_approval is not None
        )
        resource_auth = (
            resolve_job_route_auth(method, path)
            if self._token_manager is not None and not is_approval_call
            else None
        )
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
            headers = _resolve_extra_headers(
                self._extra_headers, error_cls=RemoteJobError
            )
            auth_headers, used_token, override_body, override_key = (
                await self._auth_headers(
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
                status, raw = await asyncio.to_thread(
                    _sync_http_send,
                    request,
                    opener=self._opener,
                    timeout_secs=request_timeout,
                    max_bytes=limit,
                    expected_status=expected,
                )
                if status != expected:
                    raise RemoteJobError(
                        "Unexpected hosted-job HTTP status",
                        status_code=status,
                        code="http_status",
                        op="http_request",
                        context=approval_ctx,
                    )
                break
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
                    "Hosted-job HTTP request rejected",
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


class AsyncRemoteJob:
    """Async handle for a single hosted job addressed through :class:`AsyncJobClient`."""

    def __init__(self, client: AsyncJobClient, job_id: str) -> None:
        from bespokelabs.sandbox.remote_jobs import _identifier

        self._client = client
        self.id = _identifier(job_id)

    def __repr__(self) -> str:
        return f"AsyncRemoteJob(id={self.id!r})"

    async def status(self) -> Any:
        return await self._client.status(self.id)

    async def result(self) -> Any:
        return await self._client.result(self.id)

    async def logs(self, *, tail: int = 1000) -> str:
        return await self._client.logs(self.id, tail=tail)

    def stream_logs(
        self, *, tail: int = 1000, follow: bool = False
    ) -> AsyncIterator[str]:
        """Stream log chunks over SSE for this job."""
        return self._client.stream_logs(self.id, tail=tail, follow=follow)

    async def wait(
        self,
        *,
        timeout_secs: float | None = None,
        poll_interval_secs: float = 1.0,
        request_wait_secs: float = 30.0,
    ) -> Any:
        return await self._client.wait(
            self.id,
            timeout_secs=timeout_secs,
            poll_interval_secs=poll_interval_secs,
            request_wait_secs=request_wait_secs,
        )

    async def cancel(self) -> Any:
        return await self._client.cancel(self.id)
