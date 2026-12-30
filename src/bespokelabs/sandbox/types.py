"""Shared value types for sandbox configuration, results, and usage."""

from __future__ import annotations

import ipaddress
import json
import math
import re
import types
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Literal, TypeAlias

from bespokelabs.sandbox.exceptions import (
    ErrorOutcome,
    SandboxConfigurationError,
)

# Synchronous callbacks; arguments and results use Monty-supported values.
ExternalFunctions: TypeAlias = Mapping[str, Callable[..., Any]]

NetworkMode = Literal["public", "none", "allowlist"]
SnapshotKind = Literal["filesystem", "memory"]


def _as_tuple(value: object) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,)
    return tuple(value)  # type: ignore[arg-type]


@dataclass(frozen=True)
class BackendCapabilities:
    """Explicit contract declaring what a sandbox backend supports.

    Every built-in backend client exposes a class-level ``capabilities``
    instance of this dataclass so ``Sandbox`` and callers can check support
    without probing ad-hoc attributes or hardcoding backend names.
    """

    commands: bool = True
    cpu_limits: bool = True
    dockerfile: bool = False
    sessions: bool = True
    directory_transfer: bool = True
    network_modes: frozenset[str] = frozenset()
    network_option_keys: frozenset[str] = frozenset()
    snapshot_kinds: frozenset[str] = frozenset()
    expose_port: bool = False
    suspend_wake: bool = False
    resource_usage: bool = False
    image_based: bool = False
    docker: bool = False
    max_timeout_secs: int | None = None
    disk: bool | None = None
    max_labels: int | None = None
    label_value_pattern: str | None = None
    sandbox_copy: bool | None = None
    build_from_context: bool = False
    nested_containers: bool | None = None
    network_egress_rules: bool | None = None
    persistent_volumes: bool = False
    exec_stream_reconnect: bool = False
    image_import: bool = False
    image_prepare: bool = False
    # New fields go last so positional construction keeps working.
    filesystem_snapshot: bool = False
    memory_snapshot: bool = False
    suspend_resume: bool = False
    ephemeral_job_secret: bool = False
    signed_url_transfer: bool = False

    def __post_init__(self) -> None:
        for attr in ("network_modes", "network_option_keys", "snapshot_kinds"):
            val = getattr(self, attr)
            if not isinstance(val, frozenset):
                object.__setattr__(self, attr, frozenset(val))
        if self.sandbox_copy is None:
            object.__setattr__(self, "sandbox_copy", bool(self.snapshot_kinds))
        if self.nested_containers is None:
            object.__setattr__(self, "nested_containers", bool(self.docker))
        if self.network_egress_rules is None:
            object.__setattr__(
                self,
                "network_egress_rules",
                "allowlist" in self.network_modes,
            )
        if "filesystem" in self.snapshot_kinds and not self.filesystem_snapshot:
            object.__setattr__(self, "filesystem_snapshot", True)
        if "memory" in self.snapshot_kinds and not self.memory_snapshot:
            object.__setattr__(self, "memory_snapshot", True)
        if self.suspend_wake and not self.suspend_resume:
            object.__setattr__(self, "suspend_resume", True)


@dataclass(frozen=True)
class NetworkPolicy:
    """Outbound network policy for a sandbox.

    ``public`` allows all egress, ``none`` blocks it, and ``allowlist``
    allows only ``domains`` and ``cidrs``.  Pass it as ``network=`` at
    creation or to ``Sandbox.set_network()``.  A backend that cannot enforce
    the requested policy raises instead of ignoring it.
    """

    mode: NetworkMode = "public"
    domains: tuple[str, ...] = ()
    cidrs: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "domains", _as_tuple(self.domains))
        object.__setattr__(self, "cidrs", _as_tuple(self.cidrs))
        if self.mode not in ("public", "none", "allowlist"):
            raise SandboxConfigurationError(
                f"Unknown network mode {self.mode!r}; use 'public', 'none' "
                "or 'allowlist'"
            )
        if self.mode == "allowlist":
            if not self.domains and not self.cidrs:
                raise SandboxConfigurationError(
                    "An allowlist policy needs at least one domain or CIDR"
                )
        elif self.domains or self.cidrs:
            raise SandboxConfigurationError(
                "domains and cidrs apply only to mode='allowlist'"
            )
        for cidr in self.cidrs:
            try:
                ipaddress.ip_network(cidr, strict=False)
            except ValueError as exc:
                raise SandboxConfigurationError(
                    f"Invalid CIDR {cidr!r}: {exc}"
                ) from exc


@dataclass
class SandboxConfig:
    """Normalized configuration passed to every backend adapter.

    Not all backends honour every field:
      - cpu / memory_mb: Daytona, Tensorlake, Modal, Docker, RunPod,
        Kubernetes, boxd (rounded up to the smallest boxd machine size),
        Phron (rounded up to a Phron size)
      - gpu: Modal (e.g. ``"L4"`` or ``"H100:2"``), RunPod (exact GPU
        type ID, optionally followed by a count, e.g.
        ``"NVIDIA H100 80GB HBM3:2"``), Tensorlake (GPU model, optionally
        followed by a count, e.g. ``"A10"`` or ``"H100:2"``), Kubernetes (a
        count, e.g. ``"1"``)
      - disk_mb: Daytona and RunPod (container disk), Tensorlake (root disk),
        Kubernetes (ephemeral storage), Phron (rounded up to whole GiB)
      - image: Modal, Daytona, RunPod (OCI image), Docker, Kubernetes
               (e.g. "python:3.12-slim"),
               Tensorlake (project-scoped image name, e.g. "tensorlake/ubuntu-minimal")
      - dockerfile / context_dir: Docker (local build), Daytona (declarative
        build), Modal (``Image.from_dockerfile``), Kubernetes (in-cluster
        build pushed to ``backend_options["build_registry"]``).  Local
        paths; the context
        defaults to the Dockerfile's directory.  Mutually exclusive with
        ``image`` and ``snapshot_id``.
      - template: E2B, Novita (Code Interpreter compatible), Phron, and RunPod
      - app_name: Modal only
      - allow_internet: legacy best-effort flag, mapped by Docker,
        Tensorlake and boxd, rejected when false on RunPod, ignored
        elsewhere.  Prefer ``network``.  When ``network`` is set this is
        derived from it.
      - network: enforced egress policy (``NetworkPolicy``). Daytona,
        Modal and boxd support every mode, Docker and Tensorlake ``public``
        and ``none``, Kubernetes those plus CIDR allow-lists; anything a
        backend cannot enforce raises.
      - snapshot_id: Tensorlake, Modal, boxd
      - env_vars: all backends (Monty exposes only the supplied mapping;
        Tensorlake and boxd pass them to each command)
      - timeout_secs: all backends (local and ray use subprocess timeout)
      - timeout_secs_explicit: whether ``timeout_secs`` was supplied by the
        caller rather than inherited from a preset or from the default above.
        Set by ``Sandbox(...)``; only Daytona, boxd and Kubernetes read it,
        because there timeout_secs becomes a hard wall-clock destroy
        (ttl_minutes, delete_after, activeDeadlineSeconds) and a value nobody asked for must not silently cap a
        sandbox's lifetime (without it Daytona gets a 24-hour TTL backstop
        instead).
      - workdir: Local, Safehouse (host directory used as the sandbox root),
                 Tensorlake, Daytona, Modal, RunPod, boxd (command working
                 directory; Tensorlake defaults to /tmp, RunPod to /workspace,
                 boxd to /home/boxd); Monty uses an absolute in-memory virtual
                 path.
      - docker: request Docker-in-sandbox support. Supported on Daytona
        (Sysbox) and Kubernetes (sets ``privileged=True`` unless explicitly
        overridden in ``backend_options``); rejected on backends without
        ``BackendCapabilities.docker``.
      - labels: portable caller key/value labels forwarded to provider-native
        metadata on Daytona (``labels``), Modal (``tags``), Kubernetes
        (``labels``), and E2B and Phron (``metadata``). Daytona and Modal
        deterministically
        normalize values that violate their character or length rules (appending
        a short SHA-256 suffix so colliding prefixes stay distinct) while
        leaving already-valid short values unchanged. Explicit
        ``backend_options`` entries merge on top of ``labels``.
      - name: optional portable sandbox name mapped onto Daytona (``name``) and
        Modal (``name``). Deterministically normalized to each provider's name
        rules (with a short SHA-256 suffix when shortened or sanitized) while
        leaving already-valid short names unchanged. Explicit
        ``backend_options["name"]`` overrides ``name``.
      - idle_timeout_secs: portable idle-stop timeout in seconds. Mapped to
        ``auto_stop_interval`` (rounded up to whole minutes, minimum 1) on
        Daytona and ``idle_timeout`` on Modal.
      - delete_on_stop: whether the sandbox should be deleted automatically
        when stopped. Mapped to ``ephemeral`` on Daytona.
      - cpu_limit: upper CPU burst/limit when larger than ``cpu`` (must be
        ``>= cpu``). On Modal, passed as ``(cpu, cpu_limit)``; when strictly
        greater than ``cpu``, common numerical thread env vars default to
        ``str(int(cpu_limit))`` unless already supplied by the caller.
      - memory_limit_mb: upper memory limit in MiB (must be ``>= memory_mb``).
        On Modal, passed as ``(memory_mb, memory_limit_mb)``.
      - gpu_exact: when ``True`` (default), pin ambiguous GPU specs to exact
        cards on backends that support auto-upgrade (on Modal: ``"H100"`` ->
        ``"H100!"``, ``"H100:2"`` -> ``"H100!:2"``, ``"A100"`` ->
        ``"A100-40GB"``). Set ``False`` to leave ``gpu`` unpinned.
      - backend_options: provider-specific escape hatch, merged last into the
        backend's underlying create call (Docker containers.run, Modal
        Sandbox.create, E2B Sandbox.create, Novita code_interpreter.create,
        Tensorlake create_and_connect,
        Daytona create params, RunPod REST create payload, boxd
        machines.create). Monty accepts only its documented resource/output
        options and binary_path, and Kubernetes only its documented pod
        options. Ignored by local/safehouse/ray.

    Monty uses memory_mb as an interpreter allocation budget, not an RSS
    ceiling. timeout_secs configures execution, worker-turn and sleep budgets,
    not one end-to-end wall deadline. It supports only network mode "none",
    and rejects images, disk/GPU configuration and session reattachment.
    """

    backend: str
    cpu: float = 1.0
    memory_mb: int = 1024
    disk_mb: int | None = None
    gpu: str | None = None
    timeout_secs: int = 600
    timeout_secs_explicit: bool = False
    image: str | None = None
    env_vars: dict[str, str] = field(default_factory=dict)
    allow_internet: bool = True
    app_name: str | None = None
    template: str | None = None
    snapshot_id: str | None = None
    workdir: str | None = None
    backend_options: dict = field(default_factory=dict)
    # New fields go last so positional construction keeps working.
    dockerfile: str | None = None
    context_dir: str | None = None
    network: NetworkPolicy | None = None
    docker: bool = False
    labels: dict[str, str] = field(default_factory=dict)
    idle_timeout_secs: int | float | None = None
    delete_on_stop: bool | None = None
    cpu_limit: int | float | None = None
    memory_limit_mb: int | None = None
    gpu_exact: bool = True
    name: str | None = None
    build_context_url: str | None = None
    dockerfile_path: str | None = None
    context_sha256: str | None = None
    nested_containers: bool = False
    allowed_hosts: list[str] | None = None
    volumes: list[dict[str, Any]] = field(default_factory=list)
    memory_snapshot: bool = False

    def __post_init__(self) -> None:
        if self.idle_timeout_secs is not None:
            if (
                isinstance(self.idle_timeout_secs, bool)
                or not isinstance(self.idle_timeout_secs, (int, float))
                or not _is_finite(self.idle_timeout_secs)
                or self.idle_timeout_secs <= 0
            ):
                raise SandboxConfigurationError(
                    "SandboxConfig.idle_timeout_secs must be a finite number "
                    f"greater than 0, got {self.idle_timeout_secs!r}"
                )
        if self.delete_on_stop is not None and not isinstance(
            self.delete_on_stop, bool
        ):
            raise SandboxConfigurationError(
                "SandboxConfig.delete_on_stop must be a bool or None, "
                f"got {self.delete_on_stop!r}"
            )
        if self.cpu_limit is not None:
            if (
                isinstance(self.cpu_limit, bool)
                or not isinstance(self.cpu_limit, (int, float))
                or not _is_finite(self.cpu_limit)
                or self.cpu_limit <= 0
            ):
                raise SandboxConfigurationError(
                    "SandboxConfig.cpu_limit must be a finite number greater "
                    f"than 0, got {self.cpu_limit!r}"
                )
            if (
                isinstance(self.cpu, (int, float))
                and not isinstance(self.cpu, bool)
                and self.cpu_limit < self.cpu
            ):
                raise SandboxConfigurationError(
                    f"SandboxConfig.cpu_limit ({self.cpu_limit}) must be >= "
                    f"cpu ({self.cpu})"
                )
        if self.memory_limit_mb is not None:
            if (
                isinstance(self.memory_limit_mb, bool)
                or not isinstance(self.memory_limit_mb, int)
                or self.memory_limit_mb <= 0
            ):
                raise SandboxConfigurationError(
                    "SandboxConfig.memory_limit_mb must be a positive integer, "
                    f"got {self.memory_limit_mb!r}"
                )
            if (
                isinstance(self.memory_mb, (int, float))
                and not isinstance(self.memory_mb, bool)
                and self.memory_limit_mb < self.memory_mb
            ):
                raise SandboxConfigurationError(
                    f"SandboxConfig.memory_limit_mb ({self.memory_limit_mb}) "
                    f"must be >= memory_mb ({self.memory_mb})"
                )
        if not isinstance(self.gpu_exact, bool):
            raise SandboxConfigurationError(
                "SandboxConfig.gpu_exact must be a bool, "
                f"got {self.gpu_exact!r}"
            )


@dataclass
class SandboxResult:
    """Normalized execution result returned by every backend.

    ``exit_code`` is ``None`` when the provider does not report one rather
    than being coerced to ``0``. ``timed_out`` is ``True`` when the command
    exceeded its execution timeout rather than exiting normally (for example,
    distinguishing a timeout from a command that actually exited with 124).
    """

    stdout: str = ""
    stderr: str = ""
    exit_code: int | None = 0
    timed_out: bool = field(default=False, kw_only=True)


@dataclass(frozen=True)
class SandboxEnd:
    """Normalized termination details for a stopped or failed sandbox.

    Returned by :meth:`bespokelabs.sandbox.protocols.SandboxControl.end` when
    a sandbox has ended and the provider exposes termination details.
    """

    status: str
    exit_code: int | None
    message: str
    oom_suspected: bool


@dataclass
class Usage:
    """Token and cost usage for an agent run.

    Token counts and ``llm_cost_usd`` come from the agent CLI's own report
    (e.g. Claude Code's ``total_cost_usd`` and ``usage`` block).
    Token buckets are disjoint: ``input_tokens`` excludes cache reads/writes;
    ``output_tokens`` includes reasoning. Unreported or incomplete LLM cost
    is zero, not a claim that the run is free. Standard Codex events report
    tokens but no dollar cost. Inspect :attr:`AgentRunResult.raw` for metadata.
    ``compute_cost_usd`` is the SDK's estimate of the sandbox compute the run
    consumed (elapsed wall-clock x the backend's per-second price).

    Instances add together so per-call usages aggregate into a sandbox total
    (see :attr:`bespokelabs.sandbox.Sandbox.usage`)::

        total = run_a.usage + run_b.usage
    """

    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_creation_tokens: int = 0
    llm_cost_usd: float = 0.0
    compute_cost_usd: float = 0.0

    @property
    def total_tokens(self) -> int:
        """All tokens billed for the run, including cache reads/writes."""
        return (
            self.input_tokens
            + self.output_tokens
            + self.cache_read_tokens
            + self.cache_creation_tokens
        )

    @property
    def total_cost_usd(self) -> float:
        """LLM token cost plus estimated sandbox compute cost."""
        return self.llm_cost_usd + self.compute_cost_usd

    def __add__(self, other: object) -> Usage:
        if not isinstance(other, Usage):
            return NotImplemented
        return Usage(
            input_tokens=self.input_tokens + other.input_tokens,
            output_tokens=self.output_tokens + other.output_tokens,
            cache_read_tokens=self.cache_read_tokens + other.cache_read_tokens,
            cache_creation_tokens=self.cache_creation_tokens
            + other.cache_creation_tokens,
            llm_cost_usd=self.llm_cost_usd + other.llm_cost_usd,
            compute_cost_usd=self.compute_cost_usd + other.compute_cost_usd,
        )


@dataclass
class AgentRunResult:
    """Result of :meth:`bespokelabs.sandbox.Sandbox.run_agent`.

    Carries the agent's text answer (``text``) alongside the token/cost
    :class:`Usage` for the call.  The raw ``stdout``/``stderr``/``exit_code``
    of the underlying CLI invocation are preserved, and ``raw`` holds the
    parsed JSON result record when one was found.
    """

    text: str = ""
    usage: Usage = field(default_factory=Usage)
    stdout: str = ""
    stderr: str = ""
    exit_code: int | None = 0
    raw: dict | None = None


@dataclass
class FileInfo:
    """Metadata for a file or directory inside the sandbox."""

    path: str
    is_dir: bool = False
    size: int | None = None


@dataclass
class SnapshotInfo:
    """Reference to a saved sandbox snapshot.

    ``kind`` is ``"filesystem"`` or ``"memory"`` and ``state`` the provider's
    raw state string, where the provider reports them.  ``details`` carries
    provider-specific facts such as the snapshot's size.
    """

    snapshot_id: str
    backend: str
    created_at: str | None = None
    kind: str | None = None
    state: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


ImageRegistryType = Literal["registry", "gcp_artifact_registry"]


@dataclass(frozen=True)
class ImageInfo:
    """Reference to a built or published provider image.

    Returned by ``SandboxClient.build_image``, ``publish_image``, and
    ``list_images``.  ``name`` is populated for published/named images
    (e.g. ``"my-worker:v1.0.0"``).
    """

    image_id: str
    backend: str
    name: str | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None
    details: dict[str, Any] = field(default_factory=dict)

    # ``details`` is a dict, so a generated hash would raise on use.
    __hash__ = None  # type: ignore[assignment]


@dataclass(frozen=True)
class ImagePullSecret:
    """Registry authentication credentials for pulling a base image.

    Supply either a provider-stored secret by ``name`` (optionally with
    ``required_keys``) OR inline key/value ``values`` — never both and
    never neither.
    """

    name: str | None = None
    required_keys: tuple[str, ...] = ()
    values: Mapping[str, str] | None = field(default=None, repr=False)

    __hash__ = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        has_name = self.name is not None
        has_values = self.values is not None
        if has_name == has_values:
            raise SandboxConfigurationError(
                "ImagePullSecret requires exactly one of 'name' or 'values'"
            )
        if has_name:
            if not isinstance(self.name, str) or not self.name.strip():
                raise SandboxConfigurationError(
                    "ImagePullSecret.name must be a non-empty string"
                )
        if has_values:
            if not isinstance(self.values, Mapping) or not self.values:
                raise SandboxConfigurationError(
                    "ImagePullSecret.values must be a non-empty mapping"
                )
            copied: dict[str, str] = {}
            for key, value in self.values.items():
                if not isinstance(key, str) or not key.strip():
                    raise SandboxConfigurationError(
                        "ImagePullSecret.values keys must be non-empty strings"
                    )
                if not isinstance(value, str):
                    raise SandboxConfigurationError(
                        f"ImagePullSecret.values[{key!r}] must be a string"
                    )
                copied[key] = value
            object.__setattr__(self, "values", types.MappingProxyType(copied))

        if isinstance(self.required_keys, str):
            keys = (self.required_keys,)
        else:
            keys = tuple(self.required_keys)
        for key in keys:
            if not isinstance(key, str) or not key.strip():
                raise SandboxConfigurationError(
                    "ImagePullSecret.required_keys entries must be non-empty "
                    "strings"
                )
        object.__setattr__(self, "required_keys", keys)


@dataclass(frozen=True)
class ImageBuildSpec:
    """Declarative specification for building a provider image.

    Consumed by ``SandboxClient.build_image`` and
    ``SandboxClient.publish_image`` on backends implementing
    :class:`bespokelabs.sandbox.protocols.SandboxImageBackend` (Modal).
    """

    base_image: str
    registry_type: ImageRegistryType = "registry"
    pull_secret: ImagePullSecret | None = None
    setup_dockerfile_commands: tuple[str, ...] = ()
    env: Mapping[str, str] | None = None
    local_files: tuple[tuple[str, str], ...] = ()
    local_dirs: tuple[tuple[str, str, str | None], ...] = ()
    run_commands: tuple[str, ...] = ()
    app_name: str | None = None
    enable_output: bool = False

    __hash__ = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if not isinstance(self.base_image, str) or not self.base_image.strip():
            raise SandboxConfigurationError(
                "ImageBuildSpec.base_image must be a non-empty string"
            )
        if self.registry_type not in ("registry", "gcp_artifact_registry"):
            raise SandboxConfigurationError(
                f"Unknown registry_type {self.registry_type!r}; use "
                "'registry' or 'gcp_artifact_registry'"
            )
        if self.pull_secret is not None and not isinstance(
            self.pull_secret, ImagePullSecret
        ):
            raise SandboxConfigurationError(
                "ImageBuildSpec.pull_secret must be an ImagePullSecret"
            )
        setup_cmds = _as_tuple(self.setup_dockerfile_commands)
        for cmd in setup_cmds:
            if not isinstance(cmd, str) or not cmd.strip():
                raise SandboxConfigurationError(
                    "ImageBuildSpec.setup_dockerfile_commands entries must be "
                    "non-empty strings"
                )
        object.__setattr__(self, "setup_dockerfile_commands", setup_cmds)

        if self.env is not None:
            if not isinstance(self.env, Mapping):
                raise SandboxConfigurationError(
                    "ImageBuildSpec.env must be a mapping"
                )
            env_copy: dict[str, str] = {}
            for key, value in self.env.items():
                if not isinstance(key, str) or not key.strip():
                    raise SandboxConfigurationError(
                        "ImageBuildSpec.env keys must be non-empty strings"
                    )
                if not isinstance(value, str):
                    raise SandboxConfigurationError(
                        f"ImageBuildSpec.env[{key!r}] must be a string"
                    )
                env_copy[key] = value
            object.__setattr__(self, "env", types.MappingProxyType(env_copy))

        files_norm: list[tuple[str, str]] = []
        for entry in self.local_files:
            if (
                not isinstance(entry, (tuple, list))
                or len(entry) != 2
                or not isinstance(entry[0], str)
                or not entry[0].strip()
                or not isinstance(entry[1], str)
                or not entry[1].strip()
            ):
                raise SandboxConfigurationError(
                    "ImageBuildSpec.local_files entries must be "
                    "(local_path, remote_path) non-empty string pairs"
                )
            files_norm.append((entry[0], entry[1]))
        object.__setattr__(self, "local_files", tuple(files_norm))

        dirs_norm: list[tuple[str, str, str | None]] = []
        for entry in self.local_dirs:
            if not isinstance(entry, (tuple, list)) or len(entry) not in (2, 3):
                raise SandboxConfigurationError(
                    "ImageBuildSpec.local_dirs entries must be "
                    "(local_dir, remote_dir, ignore_file) tuples"
                )
            local_dir = entry[0]
            remote_dir = entry[1]
            ignore_file = entry[2] if len(entry) == 3 else None
            if (
                not isinstance(local_dir, str)
                or not local_dir.strip()
                or not isinstance(remote_dir, str)
                or not remote_dir.strip()
            ):
                raise SandboxConfigurationError(
                    "ImageBuildSpec.local_dirs local_dir and remote_dir must "
                    "be non-empty strings"
                )
            if ignore_file is not None and (
                not isinstance(ignore_file, str) or not ignore_file.strip()
            ):
                raise SandboxConfigurationError(
                    "ImageBuildSpec.local_dirs ignore_file must be a non-empty "
                    "string or None"
                )
            dirs_norm.append((local_dir, remote_dir, ignore_file))
        object.__setattr__(self, "local_dirs", tuple(dirs_norm))

        run_cmds = _as_tuple(self.run_commands)
        for cmd in run_cmds:
            if not isinstance(cmd, str) or not cmd.strip():
                raise SandboxConfigurationError(
                    "ImageBuildSpec.run_commands entries must be non-empty "
                    "strings"
                )
        object.__setattr__(self, "run_commands", run_cmds)

        if self.app_name is not None and (
            not isinstance(self.app_name, str) or not self.app_name.strip()
        ):
            raise SandboxConfigurationError(
                "ImageBuildSpec.app_name must be a non-empty string"
            )
        if not isinstance(self.enable_output, bool):
            raise SandboxConfigurationError(
                "ImageBuildSpec.enable_output must be a bool"
            )


@dataclass
class ExposedPort:
    """A URL that reaches a port inside the sandbox from outside it.

    Send ``headers`` with every request. Where the provider authenticates the
    URL they carry its access token, so treat them as a secret; they are left
    out of ``repr``.
    """

    port: int
    url: str
    headers: dict[str, str] = field(default_factory=dict, repr=False)


@dataclass
class SandboxSessionState:
    """Serializable handle to a *running* sandbox.

    Produced by Sandbox.session_state() and consumed by
    SandboxClient.resume() / Sandbox.resume(), including from another
    process.  ``data`` is a backend-specific JSON-safe payload (e.g. a
    container or sandbox id).  ``config`` optionally carries resource
    metadata (cpu, memory_mb, etc.) so resumed sandboxes preserve their
    resource shape for cost estimation.  Unlike a snapshot, this does not
    save state — it reattaches to a sandbox that is still alive.
    """

    backend: str
    data: dict
    config: dict[str, Any] | None = None

    def to_json(self) -> str:
        payload: dict[str, Any] = {"backend": self.backend, "data": self.data}
        if self.config is not None:
            payload["config"] = self.config
        return json.dumps(payload)

    @classmethod
    def from_json(cls, raw: str) -> SandboxSessionState:
        obj = json.loads(raw)
        return cls(
            backend=obj["backend"],
            data=obj["data"],
            config=obj.get("config"),
        )


@dataclass(frozen=True)
class SandboxListing:
    """One running sandbox that a provider listed by its labels.

    Returned by ``SandboxClient.list_sandboxes``.  ``labels`` are the
    sandbox's own labels (Daytona) or tags (Modal); Tensorlake has neither,
    so its listings carry the sandbox name as ``{"name": ...}``.  Daytona and
    Modal normalize label values on creation and apply the same normalization
    to ``list_sandboxes`` filters so callers can query with original raw
    values; because neither provider exposes a separate unbounded annotation
    map, ``labels`` contains the provider-stored (normalized) values when
    normalization was required.  ``state`` is the
    provider's raw state string when it reports one.  ``created_at`` is a
    timezone-aware time when the provider reports it, else ``None`` (Modal's
    listing carries none).  ``labels_complete`` is ``False`` when the SDK
    cannot read the tags back (Modal before ``get_tags``): ``labels`` is then
    only the filter the provider matched, not every tag the sandbox has.
    ``session_state`` is what ``SandboxClient.resume`` takes to reattach to
    the sandbox.  Daytona also lists stopped and archived sandboxes: their
    ``state`` says so, and a reattached session to one can be destroyed but
    cannot run commands until the sandbox is started again.
    """

    provider_resource_id: str
    labels: dict[str, str]
    state: str | None
    created_at: datetime | None
    session_state: SandboxSessionState
    labels_complete: bool = True

    # Its labels are a dict, so a generated hash would raise on use: unhashable by intent.
    __hash__ = None  # type: ignore[assignment]


@dataclass(frozen=True)
class AppListing:
    """One provider app (a named group of sandboxes) that a backend listed.

    Returned by ``SandboxClient.list_apps``, which only Modal supports.
    ``name`` is the name ``SandboxClient.stop_app`` takes, or ``None`` for an
    app the provider reports without one.  ``state`` is the provider's raw
    state string (Modal: ``"deployed"``, ``"ephemeral"``, ...).  ``created_at``
    is a timezone-aware time, or ``None`` when the provider did not report
    one: an unknown age is never shown as an old one.
    """

    name: str | None
    app_id: str
    state: str | None
    created_at: datetime | None


@dataclass(frozen=True)
class AppStopResult:
    """What ``SandboxClient.stop_app`` did to one provider app.

    ``stopped`` is ``True`` when the provider accepted the stop, which ends
    every sandbox in the app.  Otherwise ``reason`` says why nothing was
    stopped; the only such outcome that is not an exception is
    ``"not_found"``: no running app has that exact name (it was never
    created, or is already stopped).  ``app_id`` is the stopped app's id.
    """

    app_name: str
    stopped: bool
    app_id: str | None = None
    reason: str | None = None

    @property
    def not_found(self) -> bool:
        """Whether the provider has no running app by this name."""
        return self.reason == "not_found"


@dataclass(frozen=True)
class DestroyResult:
    """Outcome of a bounded :meth:`Sandbox.destroy` or :meth:`AsyncSandbox.destroy` call.

    ``gone`` is ``True`` when the sandbox is confirmed terminated (including
    when it was already destroyed on this handle or the provider reported it
    missing with a confirmed :class:`SandboxNotFoundError`), in which case
    ``outcome`` is :attr:`ErrorOutcome.SUCCEEDED`.  When destruction times out
    or the provider returns an uncertain timeout, ``gone`` is ``False`` and
    ``outcome`` is :attr:`ErrorOutcome.UNKNOWN`.
    """

    gone: bool
    outcome: ErrorOutcome


# -- Jobs ----------------------------------------------------------------------

_ENV_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _is_finite(value: Any) -> bool:
    """Whether *value* is a finite number that fits in a float."""
    try:
        return math.isfinite(value)
    except (OverflowError, TypeError, ValueError):
        return False


class JobState(str, Enum):
    """Lifecycle state of a job submitted with ``SandboxClient.submit_job``.

    ``succeeded`` and ``failed`` normally come from the command's own exit
    code (``failed`` includes a command stopped by its ``timeout_secs``).
    A provider can also fail a job the command never ran in (Cloud Batch:
    ``exit_code=None``, ``reason="batch_failed"``, with the provider's
    message in ``details["message"]``).
    ``cancelled`` follows ``cancel_job``.  ``unknown`` is terminal and means
    the outcome can no longer be established (the provider job is gone).  It
    is never a guess at success; ``JobStatus.reason`` says why.
    """

    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    UNKNOWN = "unknown"


TERMINAL_JOB_STATES = frozenset(
    {
        JobState.SUCCEEDED,
        JobState.FAILED,
        JobState.CANCELLED,
        JobState.UNKNOWN,
    }
)


@dataclass
class JobSpec:
    """A command to run to completion, detached from the submitting process.

    Resource fields mean what they mean on :class:`SandboxConfig`.  Jobs
    run on ``gcp_batch``, ``kubernetes``, ``daytona``, and ``modal``; the
    docs map each field onto each backend.

      - command: an argv list (run without a shell) or a shell string (run
        with ``sh -c``).
      - image: the container image the job runs in (none for a Cloud Batch
        script job; required on Kubernetes).
      - env_vars: literal values exported for the command only.  Names must
        be valid shell identifiers.
      - timeout_secs: the command's own run-time limit (on Kubernetes the
        Job's deadline, which also counts time spent waiting to start; on
        Daytona/Modal the sandbox lifetime).
      - labels: provider labels (Cloud Batch job and VM labels; Kubernetes
        Job and pod labels; Daytona labels; Modal tags).
      - workdir: the command's working directory.
      - backend_options: provider settings; see the docs for each backend's
        supported keys.
      - snapshot_id: saved snapshot or image ID to start from (supported on
        ``daytona`` and ``modal``).
      - files: mapping of destination sandbox paths to raw bytes staged
        before the detached command starts (supported on ``daytona`` and
        ``modal``).  Parent directories are created automatically.
      - keep_after_exit: when ``True``, leave the sandbox alive after the
        job exits so outputs can still be read with ``job_read_file`` or
        ``job_logs`` (supported on ``daytona`` and ``modal``).  When
        ``False`` (default), the sandbox is destroyed once a terminal status
        is observed.
    """

    command: str | list[str]
    image: str | None = None
    env_vars: dict[str, str] = field(default_factory=dict)
    cpu: float = 1.0
    memory_mb: int = 1024
    disk_mb: int | None = None
    gpu: str | None = None
    timeout_secs: int = 3600
    allow_internet: bool = True
    labels: dict[str, str] = field(default_factory=dict)
    workdir: str | None = None
    backend_options: dict = field(default_factory=dict)
    snapshot_id: str | None = None
    files: dict[str, bytes] | None = None
    keep_after_exit: bool = False

    def __post_init__(self) -> None:
        if isinstance(self.command, str):
            if not self.command.strip():
                raise SandboxConfigurationError("JobSpec.command is empty")
        elif isinstance(self.command, (list, tuple)):
            if not self.command or not all(
                isinstance(part, str) for part in self.command
            ):
                raise SandboxConfigurationError(
                    "JobSpec.command must be a shell string or a non-empty "
                    "list of strings"
                )
            self.command = list(self.command)
        else:
            raise SandboxConfigurationError(
                "JobSpec.command must be a shell string or a list of strings"
            )
        for name in ("cpu", "memory_mb", "timeout_secs"):
            value = getattr(self, name)
            if isinstance(value, bool) or not value > 0:
                raise SandboxConfigurationError(
                    f"JobSpec.{name} must be positive, got {value!r}"
                )
        for name in ("memory_mb", "timeout_secs"):
            value = getattr(self, name)
            try:
                whole = int(value) == value
            except (OverflowError, TypeError, ValueError):
                whole = False
            if not whole:
                raise SandboxConfigurationError(
                    f"JobSpec.{name} must be a whole number, got {value!r}"
                )
        if self.disk_mb is not None and (
            isinstance(self.disk_mb, bool) or not self.disk_mb > 0
        ):
            raise SandboxConfigurationError(
                f"JobSpec.disk_mb must be positive, got {self.disk_mb!r}"
            )
        for name in ("cpu", "memory_mb", "timeout_secs", "disk_mb"):
            value = getattr(self, name)
            if value is not None and not _is_finite(value):
                raise SandboxConfigurationError(
                    f"JobSpec.{name} must be finite, got {value!r}"
                )
        for key, value in self.env_vars.items():
            if not isinstance(key, str) or not _ENV_NAME_RE.fullmatch(key):
                raise SandboxConfigurationError(
                    f"JobSpec.env_vars name {key!r} is not a valid variable "
                    "name"
                )
            if not isinstance(value, str):
                raise SandboxConfigurationError(
                    f"JobSpec.env_vars[{key!r}] must be a string"
                )
        for key, value in self.labels.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise SandboxConfigurationError(
                    "JobSpec.labels keys and values must be strings"
                )
        if self.snapshot_id is not None and (
            not isinstance(self.snapshot_id, str)
            or not self.snapshot_id.strip()
        ):
            raise SandboxConfigurationError(
                "JobSpec.snapshot_id must be a non-empty string"
            )
        if self.files is not None:
            if not isinstance(self.files, Mapping):
                raise SandboxConfigurationError(
                    "JobSpec.files must be a mapping of path strings to bytes"
                )
            normalized_files: dict[str, bytes] = {}
            for path, data in self.files.items():
                if (
                    not isinstance(path, str)
                    or not path.strip()
                    or "\x00" in path
                    or path.endswith("/")
                    or path in (".", "..")
                    or ".." in path.split("/")
                ):
                    raise SandboxConfigurationError(
                        f"JobSpec.files path {path!r} is invalid"
                    )
                if not isinstance(data, bytes):
                    raise SandboxConfigurationError(
                        f"JobSpec.files[{path!r}] must be bytes"
                    )
                normalized_files[path] = data
            self.files = normalized_files
        if not isinstance(self.keep_after_exit, bool):
            raise SandboxConfigurationError(
                "JobSpec.keep_after_exit must be a bool"
            )


@dataclass
class JobStatus:
    """A job's state as last observed from its provider.

    ``exit_code`` is the command's exit code once it is known.
    ``started_at`` / ``finished_at`` are timezone-aware UTC times when the
    provider reports them.  ``reason`` is a short machine-readable cause for
    non-success terminal states (e.g. ``"timeout"``, ``"job_not_found"``).
    ``details`` carries provider-specific facts such as the raw provider
    state.
    """

    job_id: str
    state: JobState
    exit_code: int | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    reason: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    @property
    def done(self) -> bool:
        """Whether the job reached a terminal state."""
        return self.state in TERMINAL_JOB_STATES
