"""Synchronous public sandbox and sandbox-client APIs."""

from __future__ import annotations

import dataclasses
import inspect
import json
import math
import random
import re
import shlex
import threading
import time
import typing
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any, Literal, TypeVar, overload

from bespokelabs.sandbox import _jobs, _transfer, pricing, telemetry
from bespokelabs.sandbox._usage import (
    parse_antigravity_result,
    parse_claude_result,
    parse_codex_result,
    parse_grok_result,
    parse_opencode_result,
    result_text,
    usage_from_result,
)
from bespokelabs.sandbox.agents import (
    AgentCapability,
    AgentContext,
    AgentSession,
    AgentSpec,
)
from bespokelabs.sandbox.backends import BACKENDS
from bespokelabs.sandbox.exceptions import (
    BackendNotInstalledError,
    CommandFailedError,
    ErrorOutcome,
    FeatureNotSupportedError,
    SandboxConfigurationError,
    SandboxConflictError,
    SandboxConnectionError,
    SandboxCreationError,
    SandboxError,
    SandboxExecutionError,
    SandboxNotFoundError,
    SandboxTimeoutError,
    _sandbox_ended_error,
)
from bespokelabs.sandbox.presets import (
    PRESETS,
    SandboxPreset,
    get_preset,
    register_preset,
)
from bespokelabs.sandbox.protocols import (
    SandboxBackendClient,
    SandboxBackendSession,
    SandboxControl,
    SandboxNetworkBackend,
    SandboxPortBackend,
    SandboxSuspendBackend,
    get_backend_capabilities,
)
from bespokelabs.sandbox.types import (
    AgentRunResult,
    AppListing,
    AppStopResult,
    BackendCapabilities,
    DestroyResult,
    ExposedPort,
    ExternalFunctions,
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
    SandboxSessionState,
    SnapshotInfo,
    SnapshotKind,
    Usage,
)

if typing.TYPE_CHECKING:
    from bespokelabs.sandbox.workspace import Manifest

T = TypeVar("T")

_DEFAULT_SNAPSHOT_WAIT_TIMEOUT_SECS = 1800.0
_SNAPSHOT_READY_STATES = frozenset({"active", "ready", "available"})
_SNAPSHOT_FAILED_STATES = frozenset(
    {"build_failed", "failed", "error", "errored"}
)
_snapshot_monotonic = time.monotonic


class Sandbox:
    """A live sandbox session with a unified interface across backends.

    Supported backends are Local, Safehouse, Docker, Ray, Daytona, Tensorlake,
    Modal, RunPod, E2B, Phron, boxd, Maritime, and Kubernetes.

    Usage:
        with Sandbox("safehouse", timeout_secs=300) as sb:
            result = sb.execute_code('print("hello")')
            print(result.stdout)

        # With a preset:
        with Sandbox("daytona", preset="claude-code") as sb:
            sb.execute_command("claude --version")

        # Or without context manager:
        sb = Sandbox("modal", app_name="my-app")
        sb.execute_command("ls /")
        sb.destroy()

    When creating many sandboxes on one backend, build a SandboxClient
    once and call client.create(...) instead — provider-level connections
    are then reused across sandboxes.
    """

    def __init__(
        self,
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
        _backend_client: SandboxBackendClient | None = None,
    ) -> None:
        # _backend_client is internal: SandboxClient.create() passes its
        # cached per-provider client here so connections are reused.
        backend = backend.lower().strip()
        if backend not in BACKENDS:
            raise SandboxConfigurationError(
                f"Unknown backend '{backend}'. Choose from: {', '.join(BACKENDS)}",
                context={"backend": backend},
            )

        caps = get_backend_capabilities(
            _backend_client
            if _backend_client is not None
            else BACKENDS[backend],
            backend=backend,
        )

        _check_network_args(
            backend,
            network,
            allow_internet,
            backend_options,
            caps,
        )

        dockerfile_path, context_path = _resolve_dockerfile(
            backend,
            dockerfile,
            context_dir,
            image=image,
            snapshot_id=snapshot_id,
        )

        # Resolve preset
        resolved_preset: SandboxPreset | None = None
        if isinstance(preset, str):
            resolved_preset = get_preset(preset)
        elif isinstance(preset, SandboxPreset):
            resolved_preset = preset

        if not caps.commands and (
            resolved_preset is not None or git_repo is not None
        ):
            raise FeatureNotSupportedError(
                f"Backend '{backend}' does not support presets or git_repo; "
                "seed virtual files with files= instead",
                backend=backend,
                op="create",
            )
        if cpu is not None and not caps.cpu_limits:
            raise FeatureNotSupportedError(
                f"Backend '{backend}' does not support CPU reservations",
                backend=backend,
                op="create",
            )
        if docker and not caps.docker:
            raise FeatureNotSupportedError(
                f"Backend '{backend}' does not support Docker inside sandboxes",
                backend=backend,
                op="create",
            )
        if ready_timeout_secs is not None and (
            isinstance(ready_timeout_secs, bool)
            or not isinstance(ready_timeout_secs, (int, float))
            or not math.isfinite(ready_timeout_secs)
            or ready_timeout_secs <= 0
        ):
            raise SandboxConfigurationError(
                "ready_timeout_secs must be a finite number greater than 0",
                backend=backend,
                op="create",
            )
        normalized_labels: dict[str, str] = {}
        if labels is not None:
            if not isinstance(labels, Mapping) or not all(
                isinstance(k, str) and isinstance(v, str)
                for k, v in labels.items()
            ):
                raise SandboxConfigurationError(
                    "labels must map strings to strings",
                    backend=backend,
                    op="create",
                )
            normalized_labels = dict(labels)
        if name is not None and (not isinstance(name, str) or not name.strip()):
            raise SandboxConfigurationError(
                "name must be a non-empty string",
                backend=backend,
                op="create",
            )

        # Pick the preset image for this backend: tensorlake uses a
        # project-scoped name (tensorlake_image), while RunPod uses its
        # SSH-ready default image and runs the preset setup commands there.
        # The ordinary preset OCI images do not run an SSH daemon. boxd
        # machines boot boxd's own image, and Maritime sandboxes boot a
        # Maritime template, so presets run their setup commands there too.
        # Phron takes templates, not images, and runs the setup commands.
        # Everything else uses the OCI `image` field.
        preset_image_for_backend = None
        if resolved_preset:
            if backend == "tensorlake":
                preset_image_for_backend = resolved_preset.tensorlake_image
            elif backend not in ("runpod", "boxd", "maritime", "phron"):
                preset_image_for_backend = resolved_preset.image
        if dockerfile_path is not None:
            # The Dockerfile replaces the preset image; setup commands run.
            preset_image_for_backend = None

        # Merge: explicit kwargs override preset defaults.  Without a
        # preset, an empty SandboxPreset supplies the standard defaults.
        defaults = (
            resolved_preset
            if resolved_preset is not None
            else SandboxPreset(name="", description="")
        )
        self._config = SandboxConfig(
            backend=backend,
            cpu=cpu if cpu is not None else defaults.cpu,
            memory_mb=memory_mb
            if memory_mb is not None
            else defaults.memory_mb,
            disk_mb=disk_mb,
            gpu=gpu,
            timeout_secs=timeout_secs
            if timeout_secs is not None
            else defaults.timeout_secs,
            timeout_secs_explicit=timeout_secs is not None,
            image=image if image is not None else preset_image_for_backend,
            dockerfile=dockerfile_path,
            context_dir=context_path,
            env_vars={**defaults.env_vars, **(env_vars or {})},
            allow_internet=_allow_internet(
                network, allow_internet, defaults.allow_internet
            ),
            network=network,
            app_name=app_name,
            template=template,
            snapshot_id=snapshot_id,
            memory_snapshot=memory_snapshot,
            workdir=workdir,
            backend_options=backend_options or {},
            docker=docker,
            labels=normalized_labels,
            idle_timeout_secs=idle_timeout_secs,
            delete_on_stop=delete_on_stop,
            cpu_limit=cpu_limit,
            memory_limit_mb=memory_limit_mb,
            gpu_exact=gpu_exact,
            name=name,
        )
        self._preset = resolved_preset
        # Capabilities are class attributes, so check them before the
        # adapter is built: an unsupported build should not depend on
        # whether that backend's SDK happens to be installed.
        if dockerfile_path is not None and not caps.dockerfile:
            raise FeatureNotSupportedError(
                f"Backend '{backend}' cannot build from a Dockerfile; use image=",
                backend=backend,
                op="create",
            )
        backend_client = (
            _backend_client
            if _backend_client is not None
            else BACKENDS[backend]()
        )
        self._capabilities = caps
        self._destroyed = False
        self._destroy_lock = threading.Lock()
        self._pending_destroy: (
            tuple[threading.Event, list[BaseException]] | None
        ) = None
        self._usage = Usage()
        self._usage_lock = threading.Lock()

        preset_name = resolved_preset.name if resolved_preset else None
        with telemetry.span(telemetry.OP_CREATE, backend, preset=preset_name):
            try:
                self._session: SandboxBackendSession = backend_client.create(
                    self._config
                )
            except (SandboxError, BackendNotInstalledError):
                raise
            except Exception as exc:
                raise SandboxCreationError(
                    f"Failed to create sandbox on '{backend}': {exc}",
                    backend=backend,
                    op="create",
                ) from exc
        self._created_at = time.monotonic()

        # Skip setup commands if the preset image was used (everything
        # is already baked into the image).  Fall back to setup_commands
        # for backends that don't support images (local, ray, etc.).
        using_preset_image = (
            preset_image_for_backend is not None
            and self._config.image == preset_image_for_backend
            and caps.image_based
        )
        # Presets may install prerequisites before cloning. Otherwise setup
        # runs after materialization, so it can rely on workspace files.
        # Any failure destroys the sandbox.
        try:
            if ready_timeout_secs is not None:
                self._wait_ready(
                    backend_client, timeout=float(ready_timeout_secs)
                )
            needs_setup = resolved_preset is not None and not using_preset_image
            with telemetry.span(
                telemetry.OP_SETUP, backend, preset=preset_name
            ):
                if needs_setup and resolved_preset.setup_before_workspace:
                    self._run_preset_setup(resolved_preset)
                if git_repo:
                    self._clone_repo(git_repo, git_ref)
                if files:
                    for path, content in files.items():
                        self._session.write_file(path, content)
                if workspace is not None:
                    workspace.apply(self)
                if needs_setup and not resolved_preset.setup_before_workspace:
                    self._run_preset_setup(resolved_preset)
        except Exception:
            self.destroy()
            raise

    # -- Core operations ---------------------------------------------------

    def _wait_ready(
        self, backend_client: SandboxBackendClient, *, timeout: float
    ) -> None:
        """Wait until the newly created sandbox accepts commands."""
        sandbox_id = self.provider_resource_id
        control: Any = None
        control_factory = getattr(backend_client, "control", None)
        if sandbox_id is not None and callable(control_factory):
            try:
                control = control_factory()
            except FeatureNotSupportedError:
                control = None
            wait_fn = (
                getattr(control, "wait_ready", None)
                if control is not None
                else None
            )
            if callable(wait_fn):
                wait_fn(
                    sandbox_id,
                    timeout=timeout,
                    requested_gpu=self._config.gpu,
                )
                return

        if not self._capabilities.commands:
            return

        control_end = (
            getattr(control, "end", None)
            if control is not None and sandbox_id is not None
            else None
        )
        session_end = getattr(self._session, "get_end_status", None)

        deadline = time.monotonic() + timeout
        delay = 0.25
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            result = self._run_ready_probe(remaining)
            if result is not None and result.exit_code == 0:
                return
            remaining = deadline - time.monotonic()
            end_timeout = min(5.0, remaining) if remaining > 0 else 5.0
            end_info: Any = None
            try:
                if callable(control_end) and sandbox_id is not None:
                    end_info = control_end(sandbox_id, timeout=end_timeout)
                elif callable(session_end):
                    end_info = session_end()
            except SandboxNotFoundError:
                raise
            except SandboxError:
                end_info = None
            if isinstance(end_info, SandboxEnd):
                raise _sandbox_ended_error(
                    self._config.backend, "create", sandbox_id, end_info
                )
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(delay, remaining))
            delay = min(delay * 2.0, 2.0)

        raise SandboxCreationError(
            f"Sandbox on '{self._config.backend}' did not become ready within "
            f"{timeout:g}s",
            backend=self._config.backend,
            op="create",
            outcome=ErrorOutcome.UNKNOWN,
            retryable=True,
        )

    def _run_ready_probe(self, timeout: float) -> SandboxResult | None:
        """Run one no-op readiness probe in a daemon thread bounded by *timeout*."""
        done = threading.Event()
        outcome: list[SandboxResult] = []
        caught: list[BaseException] = []

        def _probe() -> None:
            try:
                outcome.append(self._session.execute_command("true", None))
            except BaseException as exc:
                caught.append(exc)
            finally:
                done.set()

        worker = threading.Thread(target=_probe, daemon=True)
        try:
            worker.start()
        except RuntimeError as exc:
            raise SandboxCreationError(
                "Failed to start readiness probe thread for "
                f"'{self._config.backend}': {exc}",
                backend=self._config.backend,
                op="create",
                outcome=ErrorOutcome.UNKNOWN,
                retryable=True,
            ) from exc
        if not done.wait(timeout=timeout):
            return None
        if caught:
            exc = caught[0]
            if isinstance(
                exc,
                (
                    SandboxTimeoutError,
                    SandboxConnectionError,
                    SandboxExecutionError,
                ),
            ):
                return None
            raise exc
        return outcome[0] if outcome else None

    def resource_usage(self) -> dict:
        """Read sandbox-scoped counters without adding a billable execution.

        Requires Linux cgroup v2 and python3; GPU readings require nvidia-smi.
        Shared-host backends intentionally return unavailable measurements.
        """
        self._check_alive()
        from bespokelabs.sandbox import _resource_probe

        if not self._capabilities.resource_usage:
            return {}
        script = Path(_resource_probe.__file__).read_text()
        result = self._session.execute_command("python3", ["-c", script])
        if (result.exit_code is not None and result.exit_code != 0) or len(
            result.stdout
        ) > 65536:
            return {}
        try:
            value = json.loads(result.stdout)
        except (ValueError, TypeError):
            return {}
        return value if isinstance(value, dict) else {}

    @property
    def provider_resource_id(self) -> str | None:
        """Return the backend resource identifier when it exposes one."""
        value = getattr(self._session, "provider_resource_id", None)
        return str(value) if value is not None else None

    @property
    def native(self) -> Any:
        """Return the provider SDK's own object for this sandbox.

        Use it for provider features this library does not wrap, such as
        container stats on Docker or extending a sandbox's timeout on E2B.
        Code that uses it only works on one backend.

        Returns, by backend:

        - ``daytona``, ``e2b``, ``novita``, ``phron``: the provider SDK's
          ``Sandbox``
        - ``modal``: ``modal.Sandbox``
        - ``tensorlake``: the Tensorlake SDK sandbox
        - ``docker``: the docker SDK ``Container``
        - ``ray``: the Ray actor handle
        - ``boxd``: the ``boxd`` client; the machine id is
          :attr:`provider_resource_id`
        - ``runpod``, ``maritime``, ``monty``, ``local``, ``safehouse``: raises
          ``FeatureNotSupportedError``

        The returned type depends on the provider SDK version.  Keep using
        :meth:`destroy` to end the sandbox: terminating it through the
        provider object skips this library's cleanup and usage tracking.

        Raises:
            SandboxError: the sandbox has been destroyed.
            FeatureNotSupportedError: the backend has no provider object.

        """
        self._check_alive()
        if not hasattr(type(self._session), "native"):
            raise FeatureNotSupportedError(
                f"The {self._config.backend} backend does not expose a "
                "provider object",
                backend=self._config.backend,
                op="native",
            )
        return self._session.native

    @overload
    def execute_code(
        self,
        code: str,
        language: str = "python",
        *,
        external_functions: ExternalFunctions | None = None,
    ) -> SandboxResult:
        ...

    @overload
    def execute_code(
        self,
        code: str,
        language: str = "python",
        *,
        return_type: type[T],
        external_functions: ExternalFunctions | None = None,
    ) -> T:
        ...

    def execute_code(
        self,
        code: str,
        language: str = "python",
        *,
        return_type: type[T] | None = None,
        external_functions: ExternalFunctions | None = None,
    ) -> SandboxResult | T:
        """Execute a code snippet and return stdout/stderr/exit_code.

        ``external_functions`` registers synchronous host callbacks for this
        execution only, on Monty. Other backends reject it. Use AsyncSandbox
        from an event loop; coroutine callbacks/awaitable results are rejected.
        Host work needs its own deadlines and budgets (see docs/SDK_REFERENCE.md).

        If *return_type* is given, parse stdout as JSON and return an
        instance of that type instead of SandboxResult.  Works with
        dataclasses, Pydantic models, and any class whose ``__init__``
        accepts ``**kwargs``.
        """
        self._check_alive()
        if external_functions is not None and self.backend_name != "monty":
            raise FeatureNotSupportedError(
                "external_functions is supported only by local Monty executions",
                backend=self.backend_name,
                op="exec",
            )
        with telemetry.span(telemetry.OP_EXEC, self._config.backend) as sp:
            if external_functions is None:
                result = self._session.execute_code(code, language)
            else:
                from bespokelabs.sandbox.backends.monty import MontySession

                session = typing.cast(MontySession, self._session)
                result = session.execute_code(
                    code, language, external_functions=external_functions
                )
            sp.set(exit_code=result.exit_code, kind="code")
        if return_type is not None:
            return _parse_result(result, return_type)
        return result

    @overload
    def execute_command(
        self,
        command: str,
        args: list[str] | None = None,
        *,
        timeout: float | int | None = None,
    ) -> SandboxResult:
        ...

    @overload
    def execute_command(
        self,
        command: str,
        args: list[str] | None = None,
        *,
        return_type: type[T],
        inject_schema: bool = ...,
        timeout: float | int | None = None,
    ) -> T:
        ...

    def execute_command(
        self,
        command: str,
        args: list[str] | None = None,
        *,
        return_type: type[T] | None = None,
        inject_schema: bool = False,
        timeout: float | int | None = None,
    ) -> SandboxResult | T:
        """Execute a shell command and return stdout/stderr/exit_code.

        If *return_type* is given, stdout is parsed into an instance of
        that type.  Set ``inject_schema=True`` to automatically append
        the JSON schema to the last argument (useful when the last arg
        is an LLM prompt).  Pass *timeout* (in seconds) to override the
        session default on backends that support per-call command timeouts.
        """
        self._check_alive()
        if return_type is not None and inject_schema and args:
            args = list(args)
            args[-1] = args[-1] + " " + json_schema(return_type)
        with telemetry.span(telemetry.OP_EXEC, self._config.backend) as sp:
            if timeout is None:
                result = self._session.execute_command(command, args)
            elif _accepts_timeout(self._session.execute_command):
                result = self._session.execute_command(
                    command, args, timeout=timeout
                )
            else:
                raise FeatureNotSupportedError(
                    f"The '{self._config.backend}' backend does not support "
                    "per-call command timeout",
                    backend=self._config.backend,
                    op="exec",
                )
            sp.set(exit_code=result.exit_code, kind="command")
        if return_type is not None:
            return _parse_result(result, return_type)
        return result

    @staticmethod
    def parse_as(text: str, return_type: type[T]) -> T:
        """Parse a string (e.g. file contents) as JSON into *return_type*.

        Useful when a tool writes output to a file rather than stdout::

            sb.execute_command("codex", args=["exec", ..., "-o", "/tmp/out.txt"])
            raw = sb.read_file("/tmp/out.txt").decode()
            stats = Sandbox.parse_as(raw, RepoStats)
        """
        result = SandboxResult(stdout=text, stderr="", exit_code=0)
        return _parse_result(result, return_type)

    # -- File operations ---------------------------------------------------

    def list_files(self, path: str = "/") -> list[FileInfo]:
        """List files and directories at the given path."""
        self._check_alive()
        return self._session.list_files(path)

    def read_file(
        self, path: str, *, timeout: float | int | None = None
    ) -> bytes:
        """Read file contents as bytes."""
        self._check_alive()
        if timeout is None:
            return self._session.read_file(path)
        sig = inspect.signature(self._session.read_file)
        if "timeout" not in sig.parameters:
            raise FeatureNotSupportedError(
                f"The '{self._config.backend}' backend does not support "
                "per-call read_file timeouts",
                backend=self._config.backend,
                op="read_file",
            )
        return self._session.read_file(path, timeout=timeout)

    def write_file(
        self,
        path: str,
        content: bytes | str,
        *,
        timeout: float | int | None = None,
    ) -> None:
        """Write content to a file in the sandbox."""
        self._check_alive()
        if timeout is None:
            return self._session.write_file(path, content)
        sig = inspect.signature(self._session.write_file)
        if "timeout" not in sig.parameters:
            raise FeatureNotSupportedError(
                f"The '{self._config.backend}' backend does not support "
                "per-call write_file timeouts",
                backend=self._config.backend,
                op="write_file",
            )
        return self._session.write_file(path, content, timeout=timeout)

    def upload_file(
        self,
        local_path: str,
        remote_path: str,
        *,
        timeout: float | int | None = None,
    ) -> None:
        """Upload a local file into the sandbox."""
        self._check_alive()
        if timeout is None:
            self._session.upload_file(local_path, remote_path)
            return
        sig = inspect.signature(self._session.upload_file)
        if "timeout" not in sig.parameters:
            raise FeatureNotSupportedError(
                f"The '{self._config.backend}' backend does not support "
                "per-call upload_file timeouts",
                backend=self._config.backend,
                op="upload_file",
            )
        self._session.upload_file(local_path, remote_path, timeout=timeout)

    def download_file(
        self,
        remote_path: str,
        local_path: str,
        *,
        timeout: float | int | None = None,
    ) -> None:
        """Download a file from the sandbox to a local path."""
        self._check_alive()
        if timeout is None:
            self._session.download_file(remote_path, local_path)
            return
        sig = inspect.signature(self._session.download_file)
        if "timeout" not in sig.parameters:
            raise FeatureNotSupportedError(
                f"The '{self._config.backend}' backend does not support "
                "per-call download_file timeouts",
                backend=self._config.backend,
                op="download_file",
            )
        self._session.download_file(remote_path, local_path, timeout=timeout)

    def upload_dir(
        self,
        local_dir: str | Path,
        remote_dir: str,
        *,
        method: str = "auto",
        exclude: Iterable[str] = (),
        deterministic: bool = False,
    ) -> int:
        """Upload a local directory tree into the sandbox; return the file count.

        The single-file analogues are :meth:`upload_file` (one file) and
        the ``files=`` constructor argument (seed a tree *at creation*).
        This is the live-sandbox directory move: it walks *local_dir* and
        recreates it under *remote_dir*.

        By default (``method="auto"``) it packs the tree into one
        ``.tar.gz``, uploads that single file, and extracts it inside the
        sandbox — one round-trip, and tar restores both the directory
        layout and the unix executable bits.  It falls back to a
        file-by-file :meth:`upload_file` loop (re-applying executable bits
        afterward) when ``tar`` is unavailable in the sandbox.  Pass
        ``method="tar"`` or ``method="per_file"`` to force one strategy.

        Pass *exclude* as an iterable of glob patterns (trailing slashes
        stripped) matched case-sensitively with :func:`fnmatch.fnmatchcase`
        against both the full POSIX relative path (e.g. ``"sub/secret.txt"``)
        and each path segment / basename (e.g. ``".env"``, ``"*.pyc"``,
        ``"__pycache__"``, ``".git"``, ``"node_modules"``).  Excluded
        directories are pruned during traversal.  Pass ``deterministic=True``
        to emit byte-identical tar archives across runs with identical file
        contents (sorted entries, normalized POSIX modes ``0o644``/``0o755``,
        zeroed uid/gid/uname/gname/mtime, cleared PAX headers, and gzip
        ``mtime=0``).  Files or directories that vanish mid-walk are skipped.

        A relative *remote_dir* resolves under the working directory on
        the local backend and under the home directory on cloud backends.
        Symlinks in the source tree are skipped — links are never followed
        off-tree, so a stray symlink cannot copy a host file into the
        sandbox.  Empty source directories are a no-op (returns 0).
        """
        self._check_alive()
        if (
            not self._capabilities.directory_transfer
            or getattr(self._session, "supports_directory_transfer", True)
            is False
        ):
            raise FeatureNotSupportedError(
                "Directory transfers are unsupported; seed files with files= "
                "or upload_file() instead",
                backend=self.backend_name,
                op="upload_dir",
            )
        return _transfer.upload_dir(
            self,
            local_dir,
            remote_dir,
            method=method,
            exclude=exclude,
            deterministic=deterministic,
        )

    def download_dir(
        self,
        remote_dir: str,
        local_dir: str | Path,
        *,
        method: str = "auto",
        allow_links: bool = False,
        max_entries: int | None = None,
        max_bytes: int | None = None,
    ) -> int:
        """Download a directory tree from the sandbox to a local path; return the file count.

        The directory counterpart of :meth:`download_file`.  Walks
        *remote_dir* in the sandbox and recreates it under *local_dir*.
        Like :meth:`upload_dir` it defaults to a single ``.tar.gz``
        transfer (preserving layout and executable bits) and falls back
        to a per-file loop when ``tar`` is unavailable.

        By default (``allow_links=False``), symlink and hardlink members in
        downloaded archives are refused with :class:`WorkspaceError`.  Set
        ``allow_links=True`` to permit in-tree links (validated via PEP 706
        ``tarfile.data_filter`` so links cannot escape *local_dir*; on older
        interpreters without the filter, links remain rejected).  Optional
        *max_entries* (positive ``int``) caps the total archive entry count
        (including directories, or file count in per-file mode), and
        *max_bytes* (non-negative ``int``) caps total extracted bytes
        (checked against both archive headers and streamed file data).
        """
        self._check_alive()
        if (
            not self._capabilities.directory_transfer
            or getattr(self._session, "supports_directory_transfer", True)
            is False
        ):
            raise FeatureNotSupportedError(
                "Directory transfers are unsupported; use download_file() instead",
                backend=self.backend_name,
                op="download_dir",
            )
        return _transfer.download_dir(
            self,
            remote_dir,
            local_dir,
            method=method,
            allow_links=allow_links,
            max_entries=max_entries,
            max_bytes=max_bytes,
        )

    # -- Ports -------------------------------------------------------------

    def expose_port(self, port: int) -> ExposedPort:
        """Return a URL that reaches *port* inside the sandbox from outside.

        Send the returned ``headers`` with each request. On Daytona, and on
        E2B sandboxes with restricted public traffic, they carry the access
        token and the URL is useless without them; on Tensorlake they
        carry the API key unless the sandbox was created to allow
        unauthenticated access. Docker and Modal URLs are
        not authenticated, and both need the port opened at creation through
        ``backend_options``.  Raises FeatureNotSupportedError on backends
        that cannot expose ports.
        """
        self._check_alive()
        if (
            isinstance(port, bool)
            or not isinstance(port, int)
            or not 1 <= port <= 65535
        ):
            raise SandboxConfigurationError(
                f"port must be an int between 1 and 65535, got {port!r}",
                backend=self._config.backend,
                op="expose_port",
            )
        expose = getattr(self._session, "expose_port", None)
        if not isinstance(self._session, SandboxPortBackend) or not callable(
            expose
        ):
            raise FeatureNotSupportedError(
                f"Backend '{self._config.backend}' cannot expose ports",
                backend=self._config.backend,
                op="expose_port",
            )
        return expose(port)

    # -- Network -----------------------------------------------------------

    def set_network(self, policy: NetworkPolicy) -> None:
        """Replace the outbound network policy of the running sandbox.

        Raises FeatureNotSupportedError when the backend cannot change the
        policy after creation or cannot enforce this one.
        """
        self._check_alive()
        if not isinstance(policy, NetworkPolicy):
            raise SandboxConfigurationError(
                "set_network() takes a NetworkPolicy",
                backend=self._config.backend,
                op="set_network",
            )
        setter = getattr(self._session, "set_network", None)
        if not isinstance(self._session, SandboxNetworkBackend) or not callable(
            setter
        ):
            raise FeatureNotSupportedError(
                f"Backend '{self._config.backend}' cannot change the network "
                "policy of a running sandbox",
                backend=self._config.backend,
                op="set_network",
            )
        setter(policy)
        self._config.network = policy

    # -- Lifecycle ---------------------------------------------------------

    def snapshot(
        self, kind: SnapshotKind | None = None, *, memory: bool | None = None
    ) -> SnapshotInfo:
        """Save the current sandbox state. Not all backends support this.

        *kind* asks for a ``"filesystem"`` snapshot (disk only) or a
        ``"memory"`` one (disk, memory and running processes).  *memory* is a
        shorthand boolean for choosing ``"memory"`` vs ``"filesystem"``.
        Omitted, the backend takes the one kind it has, or the provider's
        default.  A kind the backend cannot take raises
        FeatureNotSupportedError, never a different kind of snapshot.
        """
        self._check_alive()
        if memory is not None:
            resolved_kind: SnapshotKind = "memory" if memory else "filesystem"
            if kind is not None and kind != resolved_kind:
                raise SandboxConfigurationError(
                    f"Conflicting snapshot options: kind={kind!r} and "
                    f"memory={memory!r}",
                    backend=self._config.backend,
                    op="snapshot",
                )
            kind = resolved_kind
        if kind is None:
            return self._session.snapshot()
        if kind not in ("filesystem", "memory"):
            raise SandboxConfigurationError(
                f"kind must be 'filesystem' or 'memory', got {kind!r}",
                backend=self._config.backend,
                op="snapshot",
            )
        allowed_kinds = set(self._capabilities.snapshot_kinds) | set(
            getattr(self._session, "snapshot_kinds", ())
        )
        if self._capabilities.filesystem_snapshot:
            allowed_kinds.add("filesystem")
        if self._capabilities.memory_snapshot:
            allowed_kinds.add("memory")
        if kind not in allowed_kinds:
            raise FeatureNotSupportedError(
                f"Backend '{self._config.backend}' cannot take a {kind} "
                "snapshot on request",
                backend=self._config.backend,
                op="snapshot",
            )
        snap_fn = self._session.snapshot
        accepts_kind = False
        try:
            params = list(inspect.signature(snap_fn).parameters.values())
            accepts_kind = any(
                p.kind
                in (
                    inspect.Parameter.POSITIONAL_ONLY,
                    inspect.Parameter.POSITIONAL_OR_KEYWORD,
                    inspect.Parameter.VAR_POSITIONAL,
                )
                for p in params
            )
        except (TypeError, ValueError):
            accepts_kind = True
        if accepts_kind:
            return snap_fn(kind)
        return snap_fn()

    def delete_snapshot(self, snapshot_id: str) -> None:
        """Delete a snapshot through this sandbox's own provider session.

        One that is already gone is a success.  Only Tensorlake supports
        this; other backends raise FeatureNotSupportedError.  It is the
        session-side twin of ``SandboxClient.delete_snapshot``, for callers
        that hold a sandbox but no client.
        """
        self._check_alive()
        if not isinstance(snapshot_id, str) or not snapshot_id:
            raise SandboxConfigurationError(
                "delete_snapshot needs a snapshot id",
                backend=self._config.backend,
                op="delete_snapshot",
            )
        deleter = getattr(self._session, "delete_snapshot", None)
        if deleter is None:
            raise FeatureNotSupportedError(
                f"Backend '{self._config.backend}' cannot delete snapshots",
                backend=self._config.backend,
                op="delete_snapshot",
            )
        deleter(snapshot_id)

    def suspend(self) -> None:
        """Pause the sandbox, keeping its memory and disk, until :meth:`wake`.

        A suspended sandbox runs nothing and cannot execute commands.
        Tensorlake and Phron support this; other backends raise
        FeatureNotSupportedError.
        """
        self._lifecycle_call("suspend", "be suspended")

    def wake(self) -> None:
        """Start a suspended sandbox running again (see :meth:`suspend`).

        Named ``wake`` because :meth:`resume` already means reattaching to a
        sandbox from its session state.
        """
        self._lifecycle_call("wake", "be woken")

    def _lifecycle_call(self, name: str, phrase: str) -> None:
        self._check_alive()
        method = getattr(self._session, name, None)
        if not isinstance(self._session, SandboxSuspendBackend) or not callable(
            method
        ):
            raise FeatureNotSupportedError(
                f"Backend '{self._config.backend}' sandboxes cannot {phrase}",
                backend=self._config.backend,
                op=name,
            )
        method()

    def session_state(self) -> SandboxSessionState:
        """Serialize a reattachable handle to this *running* sandbox.

        The result is JSON-safe (see ``to_json()``/``from_json()``) and
        can be passed to ``SandboxClient.resume()`` / ``Sandbox.resume()``
        from another process while the sandbox is still alive.  Raises
        FeatureNotSupportedError on backends without reattach support
        (e.g. ray).
        """
        self._check_alive()
        return SandboxSessionState(
            backend=self._config.backend,
            data=self._session.session_state(),
            config=_serialize_session_config(self._config),
        )

    # -- Agent helpers -----------------------------------------------------

    def agent(self, spec: AgentSpec) -> AgentSession:
        """Bind an agent spec to this sandbox.

        The returned AgentSession is additive: the Sandbox remains the core
        object for command execution, files, snapshots, and lifecycle.
        """
        self._check_alive()
        return AgentSession(self, spec)

    def agent_tools(
        self, capabilities: list[AgentCapability] | None = None
    ) -> AgentContext:
        """Return a capability-checked context for an outside agent."""
        self._check_alive()
        return AgentContext(self, capabilities)

    def run_agent(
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
        """Run Claude Code, OpenCode, Grok Build, Codex, or Antigravity CLI.

        JSON output is the default; CLI-reported tokens/cost and estimated
        sandbox compute cost are returned and added to :attr:`usage`.
        Unreported LLM cost is zero, not a claim that the run was free. Codex
        and Antigravity report tokens only. Cached input is counted separately;
        reasoning is included in output tokens, never counted twice.

        ``command`` overrides the selected CLI binary (``agy`` for
        Antigravity). ``model`` selects the model (provider/model for
        OpenCode); ``extra_args`` forwards CLI flags. ``resume=True``
        continues the latest conversation in the workspace (``codex exec
        resume --last`` for Codex, ``-c`` for the other CLIs). CLI auth,
        permissions, and session persistence remain caller-owned.

        Codex accepts ``json`` or ``text``. Grok accepts ``json``,
        ``streaming-json``, ``streaming-messages-json``, or ``plain`` (``text``
        aliases ``plain``). OpenCode accepts ``json`` or ``default`` (``text``
        aliases ``default``). Antigravity accepts ``json``, ``stream-json``,
        or ``text``. Plain text has no usage metadata. On non-zero exit, any
        parsed partial usage is retained; inspect ``exit_code``.
        """
        self._check_alive()
        parsers = {
            "claude-code": parse_claude_result,
            "opencode": parse_opencode_result,
            "grok": parse_grok_result,
            "codex": parse_codex_result,
            "antigravity": parse_antigravity_result,
        }
        if harness not in parsers:
            raise ValueError(f"Unsupported agent harness: {harness!r}")
        binaries = {"claude-code": "claude", "antigravity": "agy"}
        command = command or binaries.get(harness, harness)
        if harness == "opencode":
            if output_format not in {"json", "default", "text"}:
                raise ValueError(
                    "OpenCode output_format must be json, default, or text"
                )
            args = [
                "run",
                "--format",
                "default" if output_format == "text" else output_format,
            ]
        elif harness == "codex":
            if output_format not in {"json", "text"}:
                raise ValueError("Codex output_format must be json or text")
            args = ["exec"]
            if resume:
                args.extend(["resume", "--last"])
            if output_format == "json":
                args.append("--json")
        elif harness == "grok":
            if output_format not in {
                "json",
                "streaming-json",
                "streaming-messages-json",
                "plain",
                "text",
            }:
                raise ValueError(
                    "Grok output_format must be json, streaming-json, "
                    "streaming-messages-json, plain, or text"
                )
            args = [
                "--no-auto-update",
                "--output-format",
                "plain" if output_format == "text" else output_format,
            ]
        elif harness == "antigravity":
            if output_format not in {"json", "stream-json", "text"}:
                raise ValueError(
                    "Antigravity output_format must be json, stream-json, "
                    "or text"
                )
            args = ["--output-format", output_format]
        else:
            args = ["-p", prompt, "--output-format", output_format]
        if resume and harness != "codex":
            args.append("-c")
        if model is not None:
            args.extend(["--model", model])
        if extra_args:
            args.extend(extra_args)
        if harness in {"opencode", "codex"}:
            args.extend(["--", prompt])
        elif harness == "grok":
            # Equals form keeps leading hyphens in prompts from becoming flags.
            args.append(f"--single={prompt}")
        elif harness == "antigravity":
            # Same for agy's -p/--print, but agy still rejects a prompt that
            # is exactly one of its flag names, e.g. "-c" (exit code 2). The
            # equals form also keeps the local backend from rebasing a prompt
            # that starts with "/" as if it were a path.
            args.append(f"--print={prompt}")

        start = time.monotonic()
        with telemetry.span(telemetry.OP_EXEC, self._config.backend) as sp:
            result = self._session.execute_command(command, args)
            # Measure before the span exits: closing it dispatches telemetry
            # synchronously, which must not count as billable compute time.
            elapsed = time.monotonic() - start
            sp.set(exit_code=result.exit_code, kind="agent")

        record = parsers[harness](result.stdout)
        usage = usage_from_result(record) or Usage()
        usage.compute_cost_usd = self.estimate_compute_cost(elapsed)
        with self._usage_lock:
            self._usage = self._usage + usage

        text = result_text(record)
        return AgentRunResult(
            text=text if text is not None else result.stdout,
            usage=usage,
            stdout=result.stdout,
            stderr=result.stderr,
            exit_code=result.exit_code,
            raw=record,
        )

    def estimate_compute_cost(self, elapsed_secs: float) -> float:
        """Estimate this sandbox's compute cost for a measured interval.

        Dynamic provider pricing exposed by the live session takes precedence
        over the package's bundled estimates. Bundled estimates use the
        requested ``cpu`` and ``memory_mb`` (not ``cpu_limit`` or
        ``memory_limit_mb``), along with ``gpu``, ``disk_mb``, and the
        ``"sandbox"`` pricing tier when defined. This is also used by the
        control plane to meter ordinary command and code executions.
        """
        # GPU Pod pricing is selected dynamically from live capacity. Backends
        # that expose the actual hourly rate take precedence over the static
        # estimates bundled with this package.
        hourly_rate = getattr(self._session, "cost_per_hour", None)
        if isinstance(hourly_rate, (int, float)):
            return hourly_rate / 3600 * elapsed_secs
        opts = self._config.backend_options
        if isinstance(opts, dict) and "gpu" in opts:
            override_gpu = opts["gpu"]
            effective_gpu = (
                override_gpu
                if isinstance(override_gpu, str) and override_gpu.strip()
                else None
            )
        else:
            effective_gpu = self._config.gpu
        cost_per_sec = pricing.cost_per_second(
            self._config.backend,
            vcpu=self._config.cpu,
            ram_gib=self._config.memory_mb / 1024,
            gpu=effective_gpu,
            disk_gib=(
                self._config.disk_mb / 1024
                if self._config.disk_mb is not None
                else None
            ),
            tier="sandbox",
        )
        return cost_per_sec * elapsed_secs

    def _compute_cost(self, elapsed_secs: float) -> float:
        """Compatibility wrapper for the former private cost helper."""
        return self.estimate_compute_cost(elapsed_secs)

    def get_end_status(self) -> SandboxEnd | None:
        """Return normalized termination details for this sandbox, or ``None`` if active."""
        method = getattr(self._session, "get_end_status", None)
        if not callable(method):
            raise FeatureNotSupportedError(
                f"The '{self._config.backend}' backend does not support "
                "get_end_status",
                backend=self._config.backend,
                op="get_end_status",
            )
        return method()

    @classmethod
    def resume(
        cls,
        state: SandboxSessionState,
        *,
        exec_timeout: float | int | None = None,
    ) -> Sandbox:
        """Reattach to a running sandbox from serialized session state."""
        return SandboxClient(state.backend).resume(
            state, exec_timeout=exec_timeout
        )

    def destroy(
        self,
        *,
        timeout_secs: float | None = 30.0,
        retries: int = 3,
    ) -> DestroyResult:
        """Terminate and clean up the sandbox.

        Idempotent: calling ``destroy()`` on an already-destroyed handle or a
        sandbox the provider reports as missing (:class:`SandboxNotFoundError`
        with a confirmed outcome) returns
        ``DestroyResult(gone=True, outcome=ErrorOutcome.SUCCEEDED)``.

        Each backend call is bounded by a daemon thread so a hung provider
        returns ``DestroyResult(gone=False, outcome=ErrorOutcome.UNKNOWN)``
        within *timeout_secs* without retrying.  A backend
        :class:`SandboxTimeoutError` with ``outcome=ErrorOutcome.UNKNOWN``
        likewise returns ``DestroyResult(gone=False, outcome=ErrorOutcome.UNKNOWN)``
        without retrying.  Pass ``timeout_secs=None`` for an unbounded call.

        Retryable :class:`SandboxError` failures (with
        ``outcome != ErrorOutcome.UNKNOWN``) are retried up to *retries* times
        with exponential backoff and jitter inside the overall *timeout_secs*
        budget.  Non-retryable failures and retryable failures that exhaust
        *retries* are re-raised so callers and control planes do not mistake a
        failed cleanup for a confirmed deletion (``is_alive`` stays ``True``).
        """
        _validate_destroy_args(timeout_secs, retries)
        with self._destroy_lock:
            if self._destroyed:
                return DestroyResult(gone=True, outcome=ErrorOutcome.SUCCEEDED)

        created = getattr(self, "_created_at", None)
        deadline = (
            time.monotonic() + float(timeout_secs)
            if timeout_secs is not None
            else None
        )
        timed_out_sentinel: list[bool] = []
        try:
            with telemetry.span(
                telemetry.OP_DESTROY,
                self._config.backend,
                lifetime_secs=(
                    time.monotonic() - created if created is not None else None
                ),
            ):
                for attempt in range(retries + 1):
                    remaining: float | None = None
                    if deadline is not None:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            timed_out_sentinel.append(True)
                            raise SandboxTimeoutError(
                                "Sandbox destruction timed out.",
                                backend=self._config.backend,
                                op="destroy",
                                retryable=False,
                                outcome=ErrorOutcome.UNKNOWN,
                            )

                    completed, exc = self._await_session_destroy(remaining)
                    if not completed:
                        timed_out_sentinel.append(True)
                        raise SandboxTimeoutError(
                            "Sandbox destruction timed out.",
                            backend=self._config.backend,
                            op="destroy",
                            retryable=False,
                            outcome=ErrorOutcome.UNKNOWN,
                        )
                    if exc is None:
                        with self._destroy_lock:
                            self._destroyed = True
                        return DestroyResult(
                            gone=True, outcome=ErrorOutcome.SUCCEEDED
                        )
                    if (
                        isinstance(exc, SandboxNotFoundError)
                        and exc.outcome is not ErrorOutcome.UNKNOWN
                    ):
                        with self._destroy_lock:
                            self._destroyed = True
                        return DestroyResult(
                            gone=True, outcome=ErrorOutcome.SUCCEEDED
                        )
                    if (
                        isinstance(exc, SandboxTimeoutError)
                        and exc.outcome is ErrorOutcome.UNKNOWN
                    ):
                        timed_out_sentinel.append(True)
                        raise exc
                    is_retryable = (
                        isinstance(exc, SandboxError)
                        and exc.retryable
                        and exc.outcome is not ErrorOutcome.UNKNOWN
                    )
                    if not is_retryable or attempt >= retries:
                        raise exc

                    base = min(
                        _DESTROY_BACKOFF_MAX_SECS,
                        _DESTROY_BACKOFF_BASE_SECS * (2**attempt),
                    )
                    delay = base * (0.5 + random.random() * 0.5)
                    if deadline is not None:
                        remaining_after = deadline - time.monotonic()
                        if remaining_after <= 0:
                            timed_out_sentinel.append(True)
                            raise SandboxTimeoutError(
                                "Sandbox destruction timed out.",
                                backend=self._config.backend,
                                op="destroy",
                                retryable=False,
                                outcome=ErrorOutcome.UNKNOWN,
                            )
                        delay = min(delay, remaining_after)
                    time.sleep(delay)
        except SandboxTimeoutError:
            if timed_out_sentinel:
                return DestroyResult(gone=False, outcome=ErrorOutcome.UNKNOWN)
            raise
        return DestroyResult(gone=False, outcome=ErrorOutcome.UNKNOWN)

    def _await_session_destroy(
        self, timeout: float | None
    ) -> tuple[bool, BaseException | None]:
        """Run or join the in-flight ``self._session.destroy()`` daemon worker."""
        with self._destroy_lock:
            if self._destroyed:
                return True, None
            pending = self._pending_destroy
            if pending is None:
                done = threading.Event()
                caught: list[BaseException] = []
                pending = (done, caught)
                self._pending_destroy = pending
                destroy_fn = self._session.destroy
                pass_timeout = timeout is not None and _accepts_timeout(
                    destroy_fn
                )

                def _run() -> None:
                    try:
                        try:
                            if pass_timeout:
                                destroy_fn(timeout=timeout)  # type: ignore[call-arg]
                            else:
                                destroy_fn()
                        except BaseException as exc:
                            caught.append(exc)
                        if not caught or (
                            isinstance(caught[0], SandboxNotFoundError)
                            and caught[0].outcome is not ErrorOutcome.UNKNOWN
                        ):
                            with self._destroy_lock:
                                self._destroyed = True
                                if self._pending_destroy is pending:
                                    self._pending_destroy = None
                    finally:
                        done.set()

                threading.Thread(target=_run, daemon=True).start()
            else:
                done, caught = pending

        if not done.wait(timeout):
            return False, None
        with self._destroy_lock:
            if self._pending_destroy is pending:
                self._pending_destroy = None
        return True, (caught[0] if caught else None)

    # -- Context manager ---------------------------------------------------

    def __enter__(self) -> Sandbox:
        return self

    def __exit__(self, *exc: object) -> None:
        # Context-manager cleanup remains best-effort for compatibility. Direct
        # destroy() calls still surface provider failures so control planes can
        # record an accurate cleanup state instead of reporting a leak as gone.
        try:
            self.destroy()
        except Exception:
            pass

    # -- Properties --------------------------------------------------------

    @property
    def backend_name(self) -> str:
        return self._config.backend

    @property
    def capabilities(self) -> BackendCapabilities:
        """Declared capabilities for this sandbox's backend."""
        return self._capabilities

    @property
    def is_alive(self) -> bool:
        return not self._destroyed

    @property
    def usage(self) -> Usage:
        """Cumulative token + cost usage across all :meth:`run_agent` calls.

        The compute-cost component sums the durations of the tracked agent
        calls, not the sandbox's full wall-clock lifetime (idle time between
        calls is not billed here).
        """
        with self._usage_lock:
            return self._usage

    # -- Presets -----------------------------------------------------------

    @staticmethod
    def list_presets() -> dict[str, SandboxPreset]:
        """Return all registered presets."""
        return dict(PRESETS)

    @staticmethod
    def register_preset(preset: SandboxPreset) -> None:
        """Register a custom preset for use with the preset= parameter."""
        register_preset(preset)

    # -- Internal ----------------------------------------------------------

    def _check_alive(self) -> None:
        if self._destroyed:
            raise SandboxError("Sandbox has been destroyed")

    def _run_preset_setup(self, preset: SandboxPreset) -> None:
        """Run preset setup commands after sandbox creation."""
        setup_commands = preset.backend_setup_commands.get(
            self._config.backend,
            preset.setup_commands,
        )
        for cmd in setup_commands:
            result = self._session.execute_command(cmd)
            if result.exit_code is not None and result.exit_code != 0:
                raise SandboxCreationError(
                    f"Preset '{preset.name}' setup failed on command: {cmd}\n"
                    f"exit_code={result.exit_code}\nstderr={result.stderr}",
                    backend=self._config.backend,
                    op="preset_setup",
                    context={
                        "preset": preset.name,
                        "exit_code": result.exit_code,
                    },
                )

    def _clone_repo(self, repo: str, ref: str | None) -> None:
        """Clone *repo* into the sandbox working directory.

        Requires git inside the sandbox image. The destination is the
        repository name; *ref* may be a branch or tag.
        """
        dest = repo.rstrip("/").removesuffix(".git").rsplit("/", 1)[-1]
        cmd = "git clone --depth 1 "
        if ref:
            cmd += f"--branch {shlex.quote(ref)} "
        cmd += f"{shlex.quote(repo)} {shlex.quote(dest)}"
        result = self._session.execute_command(cmd, None)
        if result.exit_code is not None and result.exit_code != 0:
            raise SandboxCreationError(
                f"git clone of '{repo}' failed (exit {result.exit_code}):\n{result.stderr[:500]}",
                backend=self._config.backend,
                op="git_clone",
                context={"repo": repo, "exit_code": result.exit_code},
            )

    @classmethod
    def _from_session(
        cls,
        backend: str,
        session: SandboxBackendSession,
        config: SandboxConfig,
    ) -> Sandbox:
        """Wrap an existing live backend session (used by resume)."""
        del backend  # Unused; retained for compatibility with existing callers.
        sb = object.__new__(cls)
        sb._config = config
        sb._preset = None
        sb._session = session
        sb._capabilities = get_backend_capabilities(
            BACKENDS.get(config.backend)
        )
        sb._destroyed = False
        sb._destroy_lock = threading.Lock()
        sb._pending_destroy = None
        sb._usage = Usage()
        sb._usage_lock = threading.Lock()
        sb._created_at = time.monotonic()
        return sb

    @classmethod
    def _resume_with(
        cls,
        backend_name: str,
        backend_client: SandboxBackendClient,
        state: SandboxSessionState,
        *,
        exec_timeout: float | int | None = None,
    ) -> Sandbox:
        """Shared resume implementation for the sync and async clients."""
        if state.backend != backend_name:
            raise SandboxError(
                f"Session state is for backend '{state.backend}', not '{backend_name}'"
            )
        try:
            if exec_timeout is not None:
                sig = inspect.signature(backend_client.resume)
                if "exec_timeout" not in sig.parameters:
                    raise FeatureNotSupportedError(
                        f"The '{backend_name}' backend does not support "
                        "exec_timeout on resume",
                        backend=backend_name,
                        op="resume",
                    )
                session = backend_client.resume(
                    state.data, exec_timeout=exec_timeout
                )
            else:
                session = backend_client.resume(state.data)
        except (SandboxError, BackendNotInstalledError):
            raise
        except Exception as exc:
            raise SandboxCreationError(
                f"Failed to resume sandbox on '{backend_name}': {exc}",
                backend=backend_name,
                op="resume",
            ) from exc
        config = _config_for_resumed_session(backend_name, session, state)
        sb = cls._from_session(backend_name, session, config)
        sb._capabilities = get_backend_capabilities(backend_client)
        return sb


class SandboxClient:
    """Reusable factory for sandboxes on a single backend.

    Construction validates the backend and verifies its SDK is installed,
    without any network I/O.  Provider-level state (the Docker daemon
    connection, Daytona auth, the Ray runtime) is established on first
    create() and reused across calls, so one client can cheaply launch
    many sandboxes:

        client = SandboxClient("docker")
        for task in tasks:
            with client.create(image="python:3.12-slim") as sb:
                sb.execute_code(task)

    ``Sandbox(backend, ...)`` remains the one-step shorthand for
    ``SandboxClient(backend).create(...)``.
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
        self._backend_client: SandboxBackendClient = (
            _instantiate_backend_client(backend, backend_config)
        )

    def close(self) -> None:
        """Close any provider-level resources owned by this client."""
        closer = getattr(self._backend_client, "close", None)
        if callable(closer):
            closer()

    def __enter__(self) -> SandboxClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @property
    def backend_name(self) -> str:
        return self._backend_name

    @property
    def capabilities(self) -> BackendCapabilities:
        """Declared capabilities for this client's backend."""
        return get_backend_capabilities(self._backend_client)

    def create(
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
    ) -> Sandbox:
        """Create a new sandbox session.

        Accepts the same keyword arguments as ``Sandbox(...)``.
        """
        return Sandbox(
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
            _backend_client=self._backend_client,
        )

    def resume(
        self,
        state: SandboxSessionState,
        *,
        exec_timeout: float | int | None = None,
    ) -> Sandbox:
        """Reattach to a running sandbox from serialized session state.

        The state must come from a sandbox on this client's backend.
        Resume skips preset setup and workspace materialization — the
        sandbox is returned exactly as it is running.
        """
        return Sandbox._resume_with(
            self._backend_name,
            self._backend_client,
            state,
            exec_timeout=exec_timeout,
        )

    def get_end_status(
        self,
        sandbox_id: str,
        *,
        namespace: str | None = None,
        context: str | None = None,
    ) -> SandboxEnd | None:
        """Return normalized termination details for *sandbox_id*, or ``None`` if active."""
        method = getattr(self._backend_client, "get_end_status", None)
        if not callable(method):
            raise FeatureNotSupportedError(
                f"The '{self._backend_name}' backend does not support "
                "get_end_status",
                backend=self._backend_name,
                op="get_end_status",
            )
        sig = inspect.signature(method)
        kwargs: dict[str, Any] = {}
        if namespace is not None and "namespace" in sig.parameters:
            kwargs["namespace"] = namespace
        if context is not None and "context" in sig.parameters:
            kwargs["context"] = context
        return method(sandbox_id, **kwargs)

    def warm_image(self, image: str, **kwargs: Any) -> dict[str, Any]:
        """Pre-pull / warm *image* on the backend's compute pool."""
        method = getattr(self._backend_client, "warm_image", None)
        if not callable(method):
            raise FeatureNotSupportedError(
                f"The '{self._backend_name}' backend does not support "
                "warm_image",
                backend=self._backend_name,
                op="warm_image",
            )
        return method(image, **kwargs)

    def list_sandboxes(
        self, labels: Mapping[str, str], *, namespace: str | None = None
    ) -> list[SandboxListing]:
        """List this backend's running sandboxes that carry all of *labels*.

        Supported on ``daytona`` (resource labels), ``modal`` (sandbox
        tags), ``maritime`` (sandbox metadata), ``kubernetes`` (pod labels),
        and ``tensorlake`` (which has
        no labels: the sandbox name is the only key, ``{"name": ...}``);
        every other backend raises :class:`FeatureNotSupportedError`.
        *labels* must contain at least one label with a non-empty key: an
        unfiltered listing is refused, so a caller can never act on sandboxes
        it did not mark.  Empty string label values (``""``) are allowed on
        backends that support empty values (Tensorlake still requires a
        non-empty ``name``).  Provider failures raise; a partial list is never
        returned.  Pass a listing's ``session_state`` to :meth:`resume` to
        act on that sandbox.
        """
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
        lister = getattr(type(self._backend_client), "list_sandboxes", None)
        if not callable(lister):
            raise FeatureNotSupportedError(
                f"The '{self._backend_name}' backend cannot list sandboxes by label",
                backend=self._backend_name,
                op="list",
            )
        if namespace is None:
            return self._backend_client.list_sandboxes(wanted)
        if not _accepts_kwarg(self._backend_client.list_sandboxes, "namespace"):
            raise FeatureNotSupportedError(
                f"The '{self._backend_name}' backend does not support "
                "filtering list_sandboxes by namespace",
                backend=self._backend_name,
                op="list",
            )
        return self._backend_client.list_sandboxes(wanted, namespace=namespace)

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
        if_exists: Literal["raise", "return"] = "raise",
        wait: bool = False,
        timeout_secs: float | None = None,
        poll_interval_secs: float = 2.0,
        rebuild_on_failure: bool = False,
    ) -> SnapshotInfo:
        """Create a saved snapshot on this backend.

        Supported on ``daytona`` (and any backend implementing
        ``create_snapshot``); every other backend raises
        :class:`FeatureNotSupportedError`.

        When ``if_exists="return"``, a :class:`SandboxConflictError` (such as
        HTTP 409 for an existing snapshot with the same name) is handled by
        fetching and returning the existing snapshot via :meth:`get_snapshot`.

        When ``wait=True``, polls :meth:`get_snapshot` every
        ``poll_interval_secs`` until the snapshot enters a ready state
        (``"active"``, ``"ready"``, or ``"available"``).  Raises
        :class:`SandboxCreationError` on a failed state (``"build_failed"``,
        ``"failed"``, ``"error"``, or ``"errored"``) and
        :class:`SandboxTimeoutError` if ``timeout_secs`` elapses first
        (defaults to ``1800.0`` seconds when ``wait=True`` and omitted or
        ``None``).
        When ``rebuild_on_failure=True`` (requires ``wait=True``), if a build
        started by this call (not one joined after a conflict) enters a failed
        state, the failed snapshot is deleted and rebuilt at most once within
        the same ``timeout_secs`` budget.  A second failure raises.
        """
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
        creator = self._get_backend_method(
            "create_snapshot",
            "create_snapshot",
            f"The '{self._backend_name}' backend cannot create snapshots",
        )
        getter: Callable[[str], SnapshotInfo] | None = None
        if if_exists == "return" or wait:
            getter = self._get_backend_method(
                "get_snapshot",
                "create_snapshot",
                f"The '{self._backend_name}' backend cannot get snapshots",
            )
            preflight = getattr(
                type(self._backend_client),
                "check_get_snapshot_supported",
                None,
            )
            if callable(preflight):
                self._backend_client.check_get_snapshot_supported()
        deleter: Callable[[str], None] | None = None
        if rebuild_on_failure:
            deleter = self._get_backend_method(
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
                snapshot = creator(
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
                snapshot = getter(name)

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
                            deleter(target_id)
                        except SandboxNotFoundError:
                            pass
                        if deadline - _snapshot_clock() <= 0:
                            raise
                        should_rebuild = True
                        break
                    raise
                if delay is None:
                    return snapshot
                time.sleep(delay)
                if deadline - _snapshot_clock() <= 0:
                    raise _snapshot_timeout_error(
                        backend=self._backend_name,
                        target_id=target_id,
                        timeout_secs=effective_timeout,
                        state=snapshot.state,
                    )
                snapshot = getter(target_id)
                polled = True
            if should_rebuild:
                continue

    def get_snapshot(self, snapshot_id: str) -> SnapshotInfo:
        """Fetch metadata for one saved snapshot by id or name.

        Supported on ``daytona``; every other backend raises
        :class:`FeatureNotSupportedError`.
        """
        if not isinstance(snapshot_id, str) or not snapshot_id.strip():
            raise SandboxConfigurationError(
                "get_snapshot needs a snapshot id",
                backend=self._backend_name,
                op="get_snapshot",
            )
        getter = self._get_backend_method(
            "get_snapshot",
            "get_snapshot",
            f"The '{self._backend_name}' backend cannot get snapshots",
        )
        return getter(snapshot_id)

    def list_snapshots(self) -> list[SnapshotInfo]:
        """List the snapshots saved on this backend, in any state.

        Supported on ``daytona`` and ``tensorlake``; every other backend raises
        :class:`FeatureNotSupportedError`.  The listing covers every
        snapshot the credentials can see, not only ones this SDK took.
        Provider failures raise; a partial list is never returned.
        """
        lister = self._get_backend_method(
            "list_snapshots",
            "list_snapshots",
            f"The '{self._backend_name}' backend cannot list snapshots",
        )
        return lister()

    def delete_snapshot(self, snapshot_id: str) -> None:
        """Delete one saved snapshot; one that is already gone is a success.

        Supported on ``daytona`` and ``tensorlake``; every other backend raises
        :class:`FeatureNotSupportedError`.
        """
        if not isinstance(snapshot_id, str) or not snapshot_id:
            raise SandboxConfigurationError(
                "delete_snapshot needs a snapshot id",
                backend=self._backend_name,
                op="delete_snapshot",
            )
        deleter = self._get_backend_method(
            "delete_snapshot",
            "delete_snapshot",
            f"The '{self._backend_name}' backend cannot delete snapshots",
        )
        deleter(snapshot_id)

    def stop_app(
        self,
        app_name: str,
        *,
        timeout_secs: float = 30.0,
        allow_default_app: bool = False,
    ) -> AppStopResult:
        """Stop one provider app, ending every sandbox created under it.

        Only ``modal`` groups sandboxes into apps (``app_name=`` at
        creation); every other backend raises
        :class:`FeatureNotSupportedError`.  The app is resolved by its exact
        name and is never created: one that does not exist, or is already
        stopped, returns ``stopped=False`` with ``reason="not_found"``.  The
        backend's shared default app is refused with
        :class:`SandboxConfigurationError` unless ``allow_default_app=True``,
        because sandboxes created without an ``app_name`` all live in it.

        The call returns within about ``timeout_secs``:
        :class:`SandboxTimeoutError` (``outcome=unknown``, since the stop may
        still land) when the provider has not answered by then, and
        :class:`SandboxExecutionError` on a provider failure.  Stopping is
        repeatable, so either can be retried.
        """
        stopper = getattr(type(self._backend_client), "stop_app", None)
        if not callable(stopper):
            raise FeatureNotSupportedError(
                f"The '{self._backend_name}' backend has no apps to stop",
                backend=self._backend_name,
                op="stop_app",
            )
        return self._backend_client.stop_app(
            app_name,
            timeout_secs=timeout_secs,
            allow_default_app=allow_default_app,
        )

    def list_apps(self, *, timeout_secs: float = 30.0) -> list[AppListing]:
        """List the provider apps that are not stopped.

        Only ``modal`` supports this (apps in the configured Modal
        environment); every other backend raises
        :class:`FeatureNotSupportedError`.  The listing covers every app the
        credentials can see, not only ones this SDK created, so filter by
        your own naming scheme before passing a name to :meth:`stop_app`.
        Provider failures raise; a partial list is never returned.
        """
        lister = getattr(type(self._backend_client), "list_apps", None)
        if not callable(lister):
            raise FeatureNotSupportedError(
                f"The '{self._backend_name}' backend has no apps to list",
                backend=self._backend_name,
                op="list_apps",
            )
        return self._backend_client.list_apps(timeout_secs=timeout_secs)

    # -- Images ------------------------------------------------------------

    def build_image(self, spec: ImageBuildSpec) -> ImageInfo:
        """Build a provider image from *spec*.

        Supported on ``modal``; every other backend raises
        :class:`FeatureNotSupportedError`.
        """
        if not isinstance(spec, ImageBuildSpec):
            raise SandboxConfigurationError(
                "build_image requires an ImageBuildSpec",
                backend=self._backend_name,
                op="build_image",
            )
        builder = self._get_backend_method(
            "build_image",
            "build_image",
            f"The '{self._backend_name}' backend cannot build images",
        )
        return builder(spec)

    def publish_image(
        self,
        spec_or_image_id: ImageBuildSpec | str,
        name: str,
        *,
        app_name: str | None = None,
        enable_output: bool = False,
    ) -> ImageInfo:
        """Build (if given a spec) and publish an image under *name*.

        Supported on ``modal``; every other backend raises
        :class:`FeatureNotSupportedError`.
        """
        if not isinstance(name, str) or not name.strip():
            raise SandboxConfigurationError(
                "publish_image requires a non-empty image name",
                backend=self._backend_name,
                op="publish_image",
            )
        publisher = self._get_backend_method(
            "publish_image",
            "publish_image",
            f"The '{self._backend_name}' backend cannot publish images",
        )
        return publisher(
            spec_or_image_id,
            name,
            app_name=app_name,
            enable_output=enable_output,
        )

    def list_images(self, *, prefix: str | None = None) -> list[ImageInfo]:
        """List published images on this backend, optionally filtered by *prefix*.

        Supported on ``modal``; every other backend raises
        :class:`FeatureNotSupportedError`.
        """
        lister = self._get_backend_method(
            "list_images",
            "list_images",
            f"The '{self._backend_name}' backend cannot list images",
        )
        return lister(prefix=prefix)

    # -- Bounded Control ---------------------------------------------------

    def control(self) -> SandboxControl:
        """Return a synchronous bounded control client for this backend.

        Supported on ``modal`` and ``daytona``; every other backend raises
        :class:`FeatureNotSupportedError`.
        """
        factory = self._get_backend_method(
            "control",
            "control",
            f"The '{self._backend_name}' backend does not support bounded "
            "control",
        )
        return factory()

    # -- Jobs --------------------------------------------------------------

    def submit_job(self, spec: JobSpec) -> str:
        """Start *spec*'s command detached and return its job id at once.

        ``gcp_batch`` runs jobs as Google Cloud Batch jobs, ``kubernetes``
        as ``batch/v1`` Jobs, and ``daytona`` / ``modal`` as detached
        processes inside a sandbox (returning the sandbox id); every other
        backend raises :class:`FeatureNotSupportedError`.  The job keeps
        running when this process exits.  Store the returned id and any
        process can later pass it to :meth:`job_status`, :meth:`wait_job`,
        :meth:`job_logs`, :meth:`job_read_file`, or :meth:`cancel_job` on a
        ``SandboxClient`` of the same backend.
        """
        return self._jobs("submit_job").submit_job(spec)

    def job_status(self, job_id: str) -> JobStatus:
        """Read a job's current state from its provider.

        A provider job that no longer exists is reported as
        ``JobState.UNKNOWN`` (``reason`` says why), never as success.
        Transient provider failures raise; :meth:`wait_job` rides them out.
        """
        return self._jobs("job_status").job_status(job_id)

    def wait_job(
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
        """Poll until the job reaches a terminal state and return that status.

        ``timeout_secs=None`` waits indefinitely; otherwise
        :class:`SandboxTimeoutError` is raised when it elapses with the job
        still running.  When *stop* is set before the job reaches a terminal
        state, :class:`SandboxTimeoutError` is raised with
        ``context["stopped"] = True``.  ``poll_fast_secs`` and
        ``poll_max_secs`` enable an adaptive poll interval starting at
        ``poll_fast_secs`` and doubling up to ``poll_max_secs``.  ``on_poll``
        is called with every status read (e.g. to report progress to an
        orchestrator).  Before the job has been seen, four consecutive
        provider read failures are retried and the fifth raises; once it has,
        read failures are retried with backoff until the deadline.  Retryable
        rate-limit and capacity errors (HTTP 429/503) back off with jitter
        and do not count toward the consecutive failure budget.
        """
        runner = self._jobs("wait_job")
        return _jobs.wait_sync(
            runner.job_status,
            job_id,
            timeout_secs=timeout_secs,
            poll_secs=poll_secs,
            on_poll=on_poll,
            poll_max_secs=poll_max_secs,
            poll_fast_secs=poll_fast_secs,
            stop=stop,
        )

    def job_logs(self, job_id: str, tail: int | None = None) -> str:
        """Return the job's combined stdout/stderr, or its last *tail* lines."""
        runner = self._jobs("job_logs")
        if tail is not None and tail < 0:
            raise SandboxConfigurationError("tail must be >= 0")
        return runner.job_logs(job_id, tail)

    def job_read_file(self, job_id: str, path: str) -> bytes:
        """Read a file from a detached job's sandbox.

        Supported on sandbox-backed job backends (``daytona`` and ``modal``),
        typically used with ``JobSpec(keep_after_exit=True)`` to retrieve
        output artifacts after the job finishes.
        """
        reader = self._get_backend_method(
            "job_read_file",
            "job_read_file",
            f"The '{self._backend_name}' backend does not support reading "
            "files from jobs",
        )
        return reader(job_id, path)

    def list_jobs(
        self, labels: Mapping[str, str] | None = None
    ) -> list[SandboxListing]:
        """List detached jobs matching the optional *labels* filter.

        Supported on ``daytona`` and ``modal``; returns sandboxes carrying
        the detached-job marker label (``bespokelabs.job=true``) together
        with every entry in *labels*.
        """
        lister = self._get_backend_method(
            "list_jobs",
            "list_jobs",
            f"The '{self._backend_name}' backend does not support listing jobs",
        )
        return lister(labels=labels)

    def cancel_job(self, job_id: str) -> JobStatus:
        """Stop the job and release its resources; return its status after.

        ``gcp_batch`` and ``kubernetes`` cancel asynchronously: the result
        is ``running`` with ``reason="cancelling"`` until the provider settles
        the job as ``cancelled`` (``wait_job`` to see it).  ``daytona`` and
        ``modal`` terminate the sandbox synchronously and return
        ``cancelled``.  A finished job keeps its state on native job
        backends, and cancelling a job that is already gone returns its
        ``unknown`` status rather than raising.
        """
        return self._jobs("cancel_job").cancel_job(job_id)

    def _get_backend_method(
        self, method_name: str, op: str, unsupported_message: str
    ) -> Callable[..., Any]:
        method = getattr(type(self._backend_client), method_name, None)
        if not callable(method):
            raise FeatureNotSupportedError(
                unsupported_message,
                backend=self._backend_name,
                op=op,
            )
        return getattr(self._backend_client, method_name)

    def _jobs(self, op: str) -> Any:
        return _jobs.job_runner(self._backend_name, self._backend_client, op)


def _snapshot_clock() -> float:
    """Return the monotonic clock reading used by snapshot wait loops."""
    return _snapshot_monotonic()


def _validate_positive_finite_float(
    value: Any, field_name: str, *, allow_none: bool = False
) -> float:
    suffix = " or None" if allow_none else ""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(
            f"{field_name} must be a positive finite number{suffix}, got {value!r}"
        )
    try:
        numeric = float(value)
    except OverflowError as exc:
        raise ValueError(
            f"{field_name} must be a positive finite number{suffix}, got {value!r}"
        ) from exc
    if not math.isfinite(numeric) or numeric <= 0:
        raise ValueError(
            f"{field_name} must be a positive finite number{suffix}, got {value!r}"
        )
    return numeric


def _validate_create_snapshot_options(
    *,
    if_exists: Any,
    wait: Any,
    timeout_secs: Any,
    poll_interval_secs: Any,
    rebuild_on_failure: Any = False,
) -> tuple[float | None, float]:
    """Validate and normalize ``create_snapshot`` orchestration options."""
    if if_exists not in ("raise", "return"):
        raise ValueError(
            f"if_exists must be 'raise' or 'return', got {if_exists!r}"
        )
    if not isinstance(wait, bool):
        raise ValueError(f"wait must be a bool, got {wait!r}")
    if not isinstance(rebuild_on_failure, bool):
        raise ValueError(
            f"rebuild_on_failure must be a bool, got {rebuild_on_failure!r}"
        )
    if rebuild_on_failure and not wait:
        raise ValueError("rebuild_on_failure=True requires wait=True")
    parsed_timeout: float | None = None
    if timeout_secs is not None:
        parsed_timeout = _validate_positive_finite_float(
            timeout_secs, "timeout_secs", allow_none=True
        )
    parsed_poll_interval = _validate_positive_finite_float(
        poll_interval_secs, "poll_interval_secs"
    )
    effective_timeout: float | None = parsed_timeout
    if wait and effective_timeout is None:
        effective_timeout = _DEFAULT_SNAPSHOT_WAIT_TIMEOUT_SECS
    return effective_timeout, parsed_poll_interval


def _snapshot_timeout_error(
    *,
    backend: str,
    target_id: str,
    timeout_secs: float,
    state: str | None,
) -> SandboxTimeoutError:
    reported_state = (state or "").strip().lower() or "unknown"
    return SandboxTimeoutError(
        f"Timed out after {timeout_secs:g}s waiting for snapshot "
        f"'{target_id}' to become ready (last state: {reported_state})",
        backend=backend,
        op="create_snapshot",
        context={
            "snapshot_id": target_id,
            "state": reported_state,
            "timeout_secs": timeout_secs,
        },
    )


def _snapshot_wait_delay(
    snapshot: SnapshotInfo,
    *,
    backend: str,
    target_id: str,
    deadline: float,
    timeout_secs: float,
    poll_interval_secs: float,
    polled: bool = True,
) -> float | None:
    """Return sleep delay before the next poll, ``None`` if ready, or raise."""
    state = (snapshot.state or "").strip().lower()
    if state in _SNAPSHOT_FAILED_STATES:
        error_reason = snapshot.details.get("error_reason")
        context: dict[str, Any] = {"snapshot_id": target_id, "state": state}
        if error_reason:
            context["error_reason"] = str(error_reason)
            msg = (
                f"Snapshot '{target_id}' entered failed state '{state}': "
                f"{error_reason}"
            )
        else:
            msg = f"Snapshot '{target_id}' entered failed state '{state}'"
        raise SandboxCreationError(
            msg,
            backend=backend,
            op="create_snapshot",
            context=context,
        )
    if not polled and state in _SNAPSHOT_READY_STATES:
        return None
    remaining = deadline - _snapshot_clock()
    if remaining <= 0:
        raise _snapshot_timeout_error(
            backend=backend,
            target_id=target_id,
            timeout_secs=timeout_secs,
            state=state,
        )
    if state in _SNAPSHOT_READY_STATES:
        return None
    return min(poll_interval_secs, remaining)


def _validate_backend_config(
    backend: str,
    backend_cls: Any,
    backend_config: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Validate *backend_config* against *backend_cls*'s constructor signature."""
    if backend_config is None:
        return {}
    if not isinstance(backend_config, Mapping):
        raise SandboxConfigurationError(
            "backend_config must be a mapping",
            backend=backend,
            op="init",
        )
    cfg = dict(backend_config)
    if not cfg:
        return {}
    if any(not isinstance(k, str) for k in cfg):
        raise SandboxConfigurationError(
            "backend_config keys must be strings",
            backend=backend,
            op="init",
        )
    target = (
        backend_cls.__init__ if isinstance(backend_cls, type) else backend_cls
    )
    try:
        sig = inspect.signature(target)
    except (TypeError, ValueError):
        return cfg
    params = list(sig.parameters.values())
    if isinstance(backend_cls, type) and params and params[0].name == "self":
        params = params[1:]
    accepts_kwargs = any(
        p.kind is inspect.Parameter.VAR_KEYWORD for p in params
    )
    accepted_names = {
        p.name
        for p in params
        if p.kind
        in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        )
    }
    if not accepts_kwargs:
        unknown = sorted(k for k in cfg if k not in accepted_names)
        if unknown:
            if not accepted_names:
                raise SandboxConfigurationError(
                    f"Backend '{backend}' does not accept backend_config",
                    backend=backend,
                    op="init",
                    context={"unknown_keys": unknown},
                )
            raise SandboxConfigurationError(
                f"Unknown backend_config keys for '{backend}': {', '.join(unknown)}",
                backend=backend,
                op="init",
                context={"unknown_keys": unknown},
            )
    return cfg


def _instantiate_backend_client(
    backend: str,
    backend_config: Mapping[str, Any] | None = None,
) -> SandboxBackendClient:
    """Construct ``BACKENDS[backend]`` with optional per-client configuration."""
    backend_cls = BACKENDS[backend]
    cfg = _validate_backend_config(backend, backend_cls, backend_config)
    if not cfg:
        return backend_cls()
    try:
        return backend_cls(**cfg)
    except TypeError as exc:
        raise SandboxConfigurationError(
            f"Invalid backend_config for '{backend}': {exc}",
            backend=backend,
            op="init",
        ) from exc


def _resolve_dockerfile(
    backend: str,
    dockerfile: str | Path | None,
    context_dir: str | Path | None,
    *,
    image: str | None,
    snapshot_id: str | None,
) -> tuple[str | None, str | None]:
    """Validate the Dockerfile arguments and return absolute local paths.

    The build context defaults to the Dockerfile's directory.
    """
    if dockerfile is None:
        if context_dir is not None:
            raise SandboxConfigurationError(
                "context_dir requires dockerfile",
                backend=backend,
                op="create",
            )
        return None, None
    if image is not None or snapshot_id is not None:
        raise SandboxConfigurationError(
            "dockerfile cannot be combined with image or snapshot_id",
            backend=backend,
            op="create",
        )
    dockerfile_path = Path(dockerfile).expanduser().resolve()
    if not dockerfile_path.is_file():
        raise SandboxConfigurationError(
            f"Dockerfile not found: {dockerfile}",
            backend=backend,
            op="create",
        )
    context_path = (
        Path(context_dir).expanduser().resolve()
        if context_dir is not None
        else dockerfile_path.parent
    )
    if not context_path.is_dir():
        raise SandboxConfigurationError(
            f"Build context is not a directory: {context_dir}",
            backend=backend,
            op="create",
        )
    return str(dockerfile_path), str(context_path)


def _serialize_session_config(config: SandboxConfig) -> dict[str, Any]:
    """Extract JSON-safe resource metadata from a SandboxConfig for resume."""
    meta: dict[str, Any] = {
        "cpu": config.cpu,
        "memory_mb": config.memory_mb,
        "timeout_secs": config.timeout_secs,
        "allow_internet": config.allow_internet,
    }
    for key in (
        "disk_mb",
        "gpu",
        "image",
        "app_name",
        "template",
        "snapshot_id",
        "workdir",
    ):
        val = getattr(config, key)
        if val is not None:
            meta[key] = val
    return meta


def _config_for_resumed_session(
    backend_name: str,
    session: SandboxBackendSession,
    state: SandboxSessionState,
) -> SandboxConfig:
    """Reconstruct resource metadata for a resumed sandbox when available."""
    session_config = getattr(session, "config", None)
    if isinstance(session_config, SandboxConfig):
        return session_config
    kwargs: dict[str, Any] = {"backend": backend_name}
    if isinstance(state.config, Mapping):
        for key in (
            "cpu",
            "memory_mb",
            "disk_mb",
            "gpu",
            "timeout_secs",
            "image",
            "allow_internet",
            "app_name",
            "template",
            "snapshot_id",
            "workdir",
        ):
            if key in state.config and state.config[key] is not None:
                kwargs[key] = state.config[key]
    return SandboxConfig(**kwargs)


def _check_network_args(
    backend: str,
    network: NetworkPolicy | None,
    allow_internet: bool | None,
    backend_options: dict | None,
    capabilities: BackendCapabilities | object,
) -> None:
    """Validate ``network`` against the backend's class-level capabilities.

    Runs before the adapter is built, so the answer does not depend on
    whether the backend's SDK is installed.
    """
    if network is None:
        return
    if not isinstance(network, NetworkPolicy):
        raise SandboxConfigurationError(
            "network must be a NetworkPolicy",
            backend=backend,
            op="create",
        )
    if allow_internet is not None:
        raise SandboxConfigurationError(
            "Pass either network or allow_internet, not both",
            backend=backend,
            op="create",
        )
    caps = (
        capabilities
        if isinstance(capabilities, BackendCapabilities)
        else get_backend_capabilities(capabilities)
    )
    if network.mode != "public" and network.mode not in caps.network_modes:
        raise FeatureNotSupportedError(
            f"Backend '{backend}' cannot enforce network mode '{network.mode}'",
            backend=backend,
            op="create",
        )
    # backend_options merge last, so these keys would override the policy.
    clashes = sorted(set(backend_options or ()) & set(caps.network_option_keys))
    if clashes:
        raise SandboxConfigurationError(
            f"backend_options {clashes} control networking and would "
            "override network=; set the policy through network= only",
            backend=backend,
            op="create",
        )


def _allow_internet(
    network: NetworkPolicy | None,
    allow_internet: bool | None,
    default: bool,
) -> bool:
    """Derive the legacy flag, so adapters that only read it still block."""
    if network is not None:
        return network.mode != "none"
    return allow_internet if allow_internet is not None else default


# -- Structured output parsing ------------------------------------------------

# Regex to strip markdown code fences that LLMs often wrap JSON in.
_FENCE_RE = re.compile(r"```(?:json)?\s*\n?(.*?)\n?\s*```", re.DOTALL)


def _extract_json_candidates(text: str) -> list[dict]:
    """Extract all JSON dict candidates from *text*.

    Returns a list of parsed dicts, trying in order:
    1. Direct ``json.loads`` on the stripped text.
    2. Contents of markdown code fences.
    3. All ``{...}`` substrings that parse as valid JSON dicts.
    """
    text = text.strip()
    candidates: list[dict] = []

    # 1. Direct parse
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            candidates.append(obj)
            return candidates
    except (json.JSONDecodeError, ValueError):
        pass

    # 2. Markdown fence
    m = _FENCE_RE.search(text)
    if m:
        try:
            obj = json.loads(m.group(1))
            if isinstance(obj, dict):
                candidates.append(obj)
                return candidates
        except (json.JSONDecodeError, ValueError):
            pass

    # 3. All {…} substrings
    idx = 0
    while True:
        start = text.find("{", idx)
        if start == -1:
            break
        end = text.rfind("}")
        while end > start:
            try:
                obj = json.loads(text[start : end + 1])
                if isinstance(obj, dict):
                    candidates.append(obj)
                    break
            except (json.JSONDecodeError, ValueError):
                pass
            end = text.rfind("}", start, end)
        idx = start + 1

    return candidates


def _try_construct(data: dict, return_type: type[T]) -> T:
    """Attempt to construct *return_type* from *data*. Raises on failure."""
    if hasattr(return_type, "model_validate"):
        return return_type.model_validate(data)
    if dataclasses.is_dataclass(return_type):
        field_names = {f.name for f in dataclasses.fields(return_type)}
        filtered = {k: v for k, v in data.items() if k in field_names}
        return return_type(**filtered)
    return return_type(**data)


def _parse_result(result: SandboxResult, return_type: type[T]) -> T:
    """Parse a SandboxResult's stdout into *return_type*."""
    if result.exit_code is not None and result.exit_code != 0:
        raise CommandFailedError(
            f"Command failed (exit {result.exit_code}) before parsing return_type.\n"
            f"stderr: {result.stderr[:500]}",
            exit_code=result.exit_code,
            stdout=result.stdout,
            stderr=result.stderr,
            op="parse_result",
        )

    candidates = _extract_json_candidates(result.stdout)
    if not candidates:
        raise SandboxExecutionError(
            f"Could not extract JSON object from stdout:\n{result.stdout[:500]}"
        )

    # Try each candidate — return the first that validates against return_type
    last_error = None
    for data in candidates:
        try:
            return _try_construct(data, return_type)
        except Exception as exc:
            last_error = exc

    raise SandboxExecutionError(
        f"Failed to construct {return_type.__name__} from parsed JSON: {last_error}"
    ) from last_error


# -- Schema generation ---------------------------------------------------------


def json_schema(cls: type) -> str:
    """Generate a prompt instruction describing the expected JSON schema.

    Works with Pydantic v2 models (recommended) and dataclasses.
    Append the result to your prompt so the LLM knows what to return::

        prompt = f"Look up {repo}. {json_schema(RepoStats)}"
    """
    # Pydantic v2
    if hasattr(cls, "model_json_schema"):
        schema = cls.model_json_schema()
        return f"Return ONLY a JSON object matching this schema:\n{json.dumps(schema, indent=2)}"

    # Dataclass fallback
    if dataclasses.is_dataclass(cls):
        try:
            hints = typing.get_type_hints(cls)
        except Exception:
            hints = {}
        parts = []
        for f in dataclasses.fields(cls):
            tp = hints.get(f.name, f.type)
            # get_type_hints returns actual type objects; use __name__ for clean output
            name = getattr(tp, "__name__", str(tp))
            parts.append(f"{f.name} ({name})")
        return (
            "Return ONLY a JSON object with these fields: "
            + ", ".join(parts)
            + "."
        )

    return "Return ONLY a JSON object."


_DESTROY_BACKOFF_BASE_SECS = 0.25
_DESTROY_BACKOFF_MAX_SECS = 5.0


def _accepts_kwarg(fn: Callable[..., Any], name: str) -> bool:
    """Return True if *fn* declares an explicit keyword-capable *name* parameter."""
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False
    param = params.get(name)
    return param is not None and param.kind in (
        inspect.Parameter.POSITIONAL_OR_KEYWORD,
        inspect.Parameter.KEYWORD_ONLY,
    )


def _accepts_timeout(fn: Callable[..., Any]) -> bool:
    """Return True if *fn* declares an explicit keyword-capable ``timeout`` parameter."""
    return _accepts_kwarg(fn, "timeout")


def _validate_destroy_args(timeout_secs: float | None, retries: int) -> None:
    if timeout_secs is not None:
        if (
            isinstance(timeout_secs, bool)
            or not isinstance(timeout_secs, (int, float))
            or not math.isfinite(timeout_secs)
            or timeout_secs <= 0
        ):
            raise SandboxConfigurationError(
                "timeout_secs must be a positive finite number or None"
            )
    if isinstance(retries, bool) or not isinstance(retries, int) or retries < 0:
        raise SandboxConfigurationError(
            "retries must be a non-negative integer"
        )
