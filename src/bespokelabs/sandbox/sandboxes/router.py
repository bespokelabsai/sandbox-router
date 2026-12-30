"""Requirement-based multi-cloud placement and backend router.

Selects an eligible sandbox backend (plus ordered fallbacks) from configured
backend profiles using allowlists, health status, capability requirements, GPU
support, and a deterministic ranking strategy.  Also provides safe failover
execution that retries only on proven non-mutating transient/capacity errors.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass, field, replace
from decimal import Decimal
from types import MappingProxyType
from typing import Any, Literal, TypeVar

from bespokelabs.sandbox.backends import BACKENDS
from bespokelabs.sandbox.exceptions import (
    ErrorCode,
    ErrorOutcome,
    SandboxConfigurationError,
    SandboxError,
)
from bespokelabs.sandbox.pricing import (
    cost_per_hour_usd,
    get_backend_pricing,
    pricing_tier,
)
from bespokelabs.sandbox.protocols import get_backend_capabilities
from bespokelabs.sandbox.shapes import estimated_shape, provisioned_shape
from bespokelabs.sandbox.types import BackendCapabilities

from .errors import ControlPlaneError

T = TypeVar("T")

RoutingStrategy = Literal["cost", "preference", "balanced"]

_VALID_STRATEGIES: frozenset[str] = frozenset(
    {"cost", "preference", "balanced"}
)
_VALID_NETWORK_MODES: frozenset[str] = frozenset(
    {"public", "none", "allowlist"}
)
_DISK_BACKENDS: frozenset[str] = frozenset(
    {"daytona", "runpod", "tensorlake", "kubernetes", "phron"}
)
_CANONICAL_GPU_TOKENS: tuple[str, ...] = (
    "B200",
    "H200",
    "H100",
    "A100",
    "L40S",
    "L40",
    "A40",
    "A10G",
    "A10",
    "L4",
    "T4",
    "V100",
    "P100",
    "K80",
    "RTX4090",
    "RTX3090",
)
_GPU_SPLIT_RE = re.compile(r"[\s/_-]+")
_UNHEALTHY_STATUSES: frozenset[str] = frozenset(
    {"unhealthy", "unconfigured", "down"}
)
_DEGRADED_STATUSES: frozenset[str] = frozenset({"degraded"})

_FAILOVER_HTTP_STATUSES: frozenset[int] = frozenset({429, 502, 503, 504})
_FAILOVER_ERROR_KEYWORDS: tuple[str, ...] = (
    "capacity",
    "exhausted",
    "insufficient",
    "overloaded",
    "quota",
    "rate limit",
    "rate_limit",
    "ratelimit",
    "resource_exhausted",
    "temporarily unavailable",
    "throttl",
    "too many requests",
    "try again",
    "unavailable",
)
_NON_FAILOVER_ERROR_CODES: frozenset[ErrorCode] = frozenset(
    {
        ErrorCode.AUTHENTICATION,
        ErrorCode.BACKEND_NOT_INSTALLED,
        ErrorCode.COMMAND_FAILED,
        ErrorCode.CONFIGURATION,
        ErrorCode.EXECUTION_FAILED,
        ErrorCode.FEATURE_NOT_SUPPORTED,
        ErrorCode.NOT_FOUND,
        ErrorCode.PATH_NOT_FOUND,
        ErrorCode.WORKSPACE,
    }
)

# Static capability facts verified against backend implementations in
# ``bespokelabs.sandbox.backends`` without importing any cloud SDKs.
_BACKEND_CAPABILITIES: dict[str, dict[str, bool]] = {
    "boxd": {
        "commands": True,
        "dockerfile": False,
        "expose_port": True,
        "suspend_wake": False,
        "snapshots": True,
        "docker": False,
    },
    "daytona": {
        "commands": True,
        "dockerfile": True,
        "expose_port": True,
        "suspend_wake": False,
        "snapshots": False,
        "docker": True,
    },
    "docker": {
        "commands": True,
        "dockerfile": True,
        "expose_port": True,
        "suspend_wake": False,
        "snapshots": True,
        "docker": False,
    },
    "e2b": {
        "commands": True,
        "dockerfile": False,
        "expose_port": True,
        "suspend_wake": False,
        "snapshots": False,
        "docker": False,
    },
    "gcp_batch": {
        "commands": True,
        "dockerfile": False,
        "expose_port": False,
        "suspend_wake": False,
        "snapshots": False,
        "docker": False,
    },
    "kubernetes": {
        "commands": True,
        "dockerfile": True,
        "expose_port": True,
        "suspend_wake": False,
        "snapshots": False,
        "docker": True,
    },
    "local": {
        "commands": True,
        "dockerfile": False,
        "expose_port": False,
        "suspend_wake": False,
        "snapshots": False,
        "docker": False,
    },
    "maritime": {
        "commands": True,
        "dockerfile": False,
        "expose_port": True,
        "suspend_wake": False,
        "snapshots": True,
        "docker": False,
    },
    "modal": {
        "commands": True,
        "dockerfile": True,
        "expose_port": True,
        "suspend_wake": False,
        "snapshots": True,
        "docker": False,
    },
    "monty": {
        "commands": False,
        "dockerfile": False,
        "expose_port": False,
        "suspend_wake": False,
        "snapshots": False,
        "docker": False,
    },
    "novita": {
        "commands": True,
        "dockerfile": False,
        "expose_port": True,
        "suspend_wake": False,
        "snapshots": False,
        "docker": False,
    },
    "phron": {
        "commands": True,
        "dockerfile": False,
        "expose_port": True,
        # No control-plane recovery path for a paused Phron sandbox yet;
        # direct SDK pause still works.
        "suspend_wake": False,
        "image": False,
        "snapshots": False,
        "docker": False,
    },
    "ray": {
        "commands": True,
        "dockerfile": False,
        "expose_port": False,
        "suspend_wake": False,
        "snapshots": False,
        "docker": False,
    },
    "runpod": {
        "commands": True,
        "dockerfile": False,
        "expose_port": False,
        "suspend_wake": False,
        "snapshots": False,
        "docker": False,
    },
    "safehouse": {
        "commands": True,
        "dockerfile": False,
        "expose_port": False,
        "suspend_wake": False,
        "snapshots": False,
        "docker": False,
    },
    "tensorlake": {
        "commands": True,
        "dockerfile": False,
        "expose_port": True,
        "suspend_wake": True,
        "snapshots": True,
        "docker": False,
    },
}

_BACKEND_GPUS: dict[str, frozenset[str]] = {
    "modal": frozenset(
        {
            "T4",
            "L4",
            "A10G",
            "A100",
            "A100-40GB",
            "A100-80GB",
            "L40S",
            "H100",
            "H200",
            "B200",
        }
    ),
    "runpod": frozenset(
        {
            "T4",
            "L4",
            "A10G",
            "A40",
            "L40",
            "L40S",
            "RTX4090",
            "A100",
            "A100-80GB",
            "H100",
            "H200",
            "B200",
        }
    ),
    "tensorlake": frozenset(
        {
            "T4",
            "L4",
            "A10",
            "A10G",
            "A100",
            "A100-80GB",
            "H100",
        }
    ),
}


def _normalize_name(name: str) -> str:
    return name.strip().lower()


# The SDK adapter can pause these, but the control plane has no way to reach a
# paused sandbox again after a server restart, so it does not offer it.
_SDK_ONLY_SUSPEND: frozenset[str] = frozenset({"phron"})


def control_plane_capabilities(
    backend: str, caps: BackendCapabilities
) -> BackendCapabilities:
    """Return *caps* without what the control plane does not offer."""
    if _normalize_name(backend) not in _SDK_ONLY_SUSPEND:
        return caps
    return replace(caps, suspend_wake=False, suspend_resume=False)


def _normalize_backend_tuple(values: Collection[str]) -> tuple[str, ...]:
    seen: list[str] = []
    for value in values:
        normalized = _normalize_name(value)
        if normalized and normalized not in seen:
            seen.append(normalized)
    return tuple(seen)


def _normalize_string_tuple(values: Collection[str]) -> tuple[str, ...]:
    seen: list[str] = []
    for value in values:
        cleaned = value.strip()
        if cleaned and cleaned not in seen:
            seen.append(cleaned)
    return tuple(seen)


def _normalize_gpu_class(gpu: str) -> str:
    """Normalize provider-specific GPU identifiers to canonical model names.

    Examples:
        ``"NVIDIA H100 80GB HBM3:2"`` -> ``"H100"``
        ``"nvidia-tesla-t4"`` -> ``"T4"``
        ``"NVIDIA A100 80GB PCIe"`` -> ``"A100-80GB"``
        ``"NVIDIA GeForce RTX 4090"`` -> ``"RTX4090"``

    """
    base = gpu.strip().split(":", 1)[0].strip().upper()
    if not base:
        return ""
    tokens = [tok for tok in _GPU_SPLIT_RE.split(base) if tok]
    token_set = set(tokens)
    if "RTX" in token_set and "4090" in token_set:
        return "RTX4090"
    if "RTX" in token_set and "3090" in token_set:
        return "RTX3090"
    if "A100" in token_set:
        if "80GB" in token_set:
            return "A100-80GB"
        if "40GB" in token_set:
            return "A100-40GB"
        return "A100"
    for canonical in _CANONICAL_GPU_TOKENS:
        if canonical in token_set:
            return canonical
    return base


@dataclass(frozen=True)
class PlacementRequest:
    """Workload requirements and preferences for backend placement."""

    cpu: float = 1.0
    memory_mb: int = 1024
    disk_mb: int | None = None
    gpu_class: str | None = None
    gpu_count: int = 0
    network_mode: str = "public"
    network_domains: tuple[str, ...] = ()
    network_cidrs: tuple[str, ...] = ()
    requires_dockerfile: bool = False
    requires_expose_port: bool = False
    requires_suspend_wake: bool = False
    requires_snapshots: bool = False
    preferred_backends: tuple[str, ...] = ()
    excluded_backends: tuple[str, ...] = ()
    strategy: RoutingStrategy = "balanced"
    requires_commands: bool = False
    requires_docker: bool = False
    requires_nested_containers: bool = False
    requires_network_egress_rules: bool = False
    requires_persistent_volumes: bool = False
    requires_build_from_context: bool = False
    requires_exec_stream_reconnect: bool = False
    requires_image: bool = False
    # Only for backends whose templates differ in sizes and prices (Phron).
    template: str | None = None

    def __post_init__(self) -> None:
        if self.cpu <= 0:
            raise ValueError("cpu must be positive")
        if self.memory_mb <= 0:
            raise ValueError("memory_mb must be positive")
        if self.disk_mb is not None and self.disk_mb <= 0:
            raise ValueError("disk_mb must be positive when provided")
        if self.gpu_count < 0:
            raise ValueError("gpu_count must be non-negative")
        network_mode = self.network_mode.strip().lower()
        if network_mode not in _VALID_NETWORK_MODES:
            raise ValueError(
                f"Unknown network_mode {self.network_mode!r}; "
                "expected 'public', 'none', or 'allowlist'"
            )
        strategy = self.strategy.strip().lower()
        if strategy not in _VALID_STRATEGIES:
            raise ValueError(
                f"Unknown strategy {self.strategy!r}; "
                "expected 'cost', 'preference', or 'balanced'"
            )
        object.__setattr__(self, "network_mode", network_mode)
        object.__setattr__(
            self,
            "network_domains",
            _normalize_string_tuple(self.network_domains),
        )
        object.__setattr__(
            self,
            "network_cidrs",
            _normalize_string_tuple(self.network_cidrs),
        )
        object.__setattr__(self, "strategy", strategy)
        object.__setattr__(
            self,
            "preferred_backends",
            _normalize_backend_tuple(self.preferred_backends),
        )
        object.__setattr__(
            self,
            "excluded_backends",
            _normalize_backend_tuple(self.excluded_backends),
        )
        if self.gpu_class is not None:
            cleaned = self.gpu_class.strip()
            object.__setattr__(self, "gpu_class", cleaned or None)


@dataclass(frozen=True)
class AccountCandidate:
    """One named credential account registered under a sandbox backend type."""

    name: str
    backend: str
    max_concurrent_sandboxes: int | None = None
    credentials: Mapping[str, Any] = field(default_factory=dict, repr=False)
    healthy: bool = True
    priority: int = 0
    remaining_capacity: Callable[[], int | None] | None = field(
        default=None, repr=False
    )

    def __post_init__(self) -> None:
        normalized_name = _normalize_name(self.name)
        normalized_backend = _normalize_name(self.backend)
        if not normalized_name:
            raise ValueError("AccountCandidate.name must not be empty")
        if not normalized_backend:
            raise ValueError("AccountCandidate.backend must not be empty")
        if self.max_concurrent_sandboxes is not None and (
            isinstance(self.max_concurrent_sandboxes, bool)
            or not isinstance(self.max_concurrent_sandboxes, int)
            or self.max_concurrent_sandboxes < 0
        ):
            raise ValueError(
                "AccountCandidate.max_concurrent_sandboxes must be a "
                "non-negative integer or None"
            )
        if self.remaining_capacity is not None and not callable(
            self.remaining_capacity
        ):
            raise ValueError(
                "AccountCandidate.remaining_capacity must be callable or None"
            )
        object.__setattr__(self, "name", normalized_name)
        object.__setattr__(self, "backend", normalized_backend)
        object.__setattr__(
            self, "credentials", MappingProxyType(dict(self.credentials))
        )


@dataclass(frozen=True)
class BackendCandidate:
    """Static and runtime profile for one candidate sandbox backend."""

    backend: str
    healthy: bool = True
    hourly_rate_usd: Decimal = Decimal("0")
    capabilities: dict[str, Any] = field(default_factory=dict)
    supported_gpus: frozenset[str] = frozenset()
    priority: int = 0
    vcpu_hourly_rate_usd: Decimal | None = None
    ram_gib_hourly_rate_usd: Decimal | None = None
    account: str | None = None
    max_concurrent_sandboxes: int | None = None
    remaining_capacity: Callable[[], int | None] | None = field(
        default=None, repr=False
    )

    def __post_init__(self) -> None:
        object.__setattr__(self, "backend", _normalize_name(self.backend))
        if not isinstance(self.hourly_rate_usd, Decimal):
            object.__setattr__(
                self, "hourly_rate_usd", Decimal(str(self.hourly_rate_usd))
            )
        if self.vcpu_hourly_rate_usd is not None and not isinstance(
            self.vcpu_hourly_rate_usd, Decimal
        ):
            object.__setattr__(
                self,
                "vcpu_hourly_rate_usd",
                Decimal(str(self.vcpu_hourly_rate_usd)),
            )
        if self.ram_gib_hourly_rate_usd is not None and not isinstance(
            self.ram_gib_hourly_rate_usd, Decimal
        ):
            object.__setattr__(
                self,
                "ram_gib_hourly_rate_usd",
                Decimal(str(self.ram_gib_hourly_rate_usd)),
            )
        if not isinstance(self.supported_gpus, frozenset):
            object.__setattr__(
                self, "supported_gpus", frozenset(self.supported_gpus)
            )

    def estimate_hourly_rate(
        self,
        *,
        cpu: float = 1.0,
        memory_mb: int = 1024,
        template: str | None = None,
    ) -> Decimal:
        """Estimate hourly USD rate for the requested CPU and memory."""
        if pricing_tier(self.backend, template, None) is not None:
            # A template with its own price list, not the profile's rates.
            return cost_per_hour_usd(
                self.backend,
                vcpu=cpu,
                ram_gib=memory_mb / 1024,
                template=template,
            )
        if (
            self.vcpu_hourly_rate_usd is not None
            or self.ram_gib_hourly_rate_usd is not None
        ):
            vcpu_rate = self.vcpu_hourly_rate_usd or Decimal("0")
            ram_rate = self.ram_gib_hourly_rate_usd or Decimal("0")
            cpu, memory_mb = estimated_shape(self.backend, cpu, memory_mb)
            ram_gib = Decimal(memory_mb) / Decimal(1024)
            return vcpu_rate * Decimal(str(cpu)) + ram_rate * ram_gib
        return self.hourly_rate_usd


@dataclass(frozen=True)
class PlacementDecision:
    """Result of backend placement selection."""

    selected_backend: str
    fallback_backends: tuple[str, ...]
    rejected: dict[str, str]
    strategy: str
    selected_account: str | None = None
    fallback_accounts: tuple[str | None, ...] = ()

    def __post_init__(self) -> None:
        if not self.fallback_accounts and self.fallback_backends:
            object.__setattr__(
                self,
                "fallback_accounts",
                tuple(None for _ in self.fallback_backends),
            )
        elif len(self.fallback_accounts) != len(self.fallback_backends):
            raise ValueError(
                "fallback_accounts must match the length of fallback_backends"
            )

    @property
    def ordered_backends(self) -> tuple[str, ...]:
        """Return selected backend followed by ordered fallbacks."""
        return (self.selected_backend, *self.fallback_backends)

    @property
    def ordered_candidates(self) -> tuple[tuple[str, str | None], ...]:
        """Return selected ``(backend, account)`` followed by ordered fallbacks."""
        return (
            (self.selected_backend, self.selected_account),
            *zip(self.fallback_backends, self.fallback_accounts, strict=True),
        )


@dataclass(frozen=True)
class FailoverAttempt:
    """Outcome of one backend provisioning attempt during failover."""

    backend: str
    succeeded: bool
    error: Exception | None = None
    failover_triggered: bool = False


class NoEligibleBackendError(ControlPlaneError):
    """Raised when no configured backend satisfies a placement request."""

    def __init__(
        self,
        rejected: Mapping[str, str],
        *,
        message: str | None = None,
        request: PlacementRequest | None = None,
    ) -> None:
        self.rejected: dict[str, str] = dict(sorted(rejected.items()))
        self.request = request
        if message is None:
            if self.rejected:
                details = ", ".join(
                    f"{backend}: {reason}"
                    for backend, reason in self.rejected.items()
                )
                message = f"No eligible backend found ({details})."
            else:
                message = "No eligible backend found."
        super().__init__(message)

    def payload(self) -> dict[str, Any]:
        """Return a structured, JSON-serializable error payload."""
        return {
            "message": str(self),
            "code": "no_eligible_backend",
            "retryable": False,
            "rejected": dict(self.rejected),
        }


class NoBackendCapacityError(NoEligibleBackendError):
    """Raised when the service or all eligible accounts are full or unhealthy."""

    def __init__(
        self,
        rejected: Mapping[str, str] | None = None,
        *,
        message: str | None = None,
        request: PlacementRequest | None = None,
        current: int | None = None,
        limit: int | None = None,
    ) -> None:
        self.current = current
        self.limit = limit
        if message is None:
            if rejected:
                details = ", ".join(
                    f"{name}: {reason}"
                    for name, reason in sorted(rejected.items())
                )
                message = f"No backend capacity available ({details})."
            else:
                message = "No backend capacity available."
        super().__init__(rejected or {}, message=message, request=request)

    def payload(self) -> dict[str, Any]:
        """Return a structured, JSON-serializable error payload."""
        data: dict[str, Any] = {
            "message": str(self),
            "code": "no_backend_capacity",
            "retryable": True,
            "rejected": dict(self.rejected),
        }
        if self.current is not None:
            data["current"] = self.current
        if self.limit is not None:
            data["limit"] = self.limit
        return data


def is_retryable_placement_error(exc: Exception) -> bool:
    """Return True only when *exc* is a safe, retryable placement failure.

    Failover is permitted only when the provider call is proven not to have
    created a resource (``ErrorOutcome.FAILED``) and failed due to a transient
    transport/timeout issue or capacity/quota/rate-limit exhaustion.
    Configuration, authentication, validation, unsupported-feature, and
    ambiguous ``ErrorOutcome.UNKNOWN`` failures never trigger failover.
    """
    if not isinstance(exc, SandboxError):
        return False
    if exc.outcome is ErrorOutcome.UNKNOWN:
        return False
    if exc.code in _NON_FAILOVER_ERROR_CODES:
        return False
    if exc.code in {
        ErrorCode.TIMEOUT,
        ErrorCode.CONNECTION,
        ErrorCode.QUOTA_EXCEEDED,
        ErrorCode.RATE_LIMITED,
        ErrorCode.CAPACITY_UNAVAILABLE,
    }:
        return True
    if exc.code is ErrorCode.CREATION_FAILED:
        if exc.retryable:
            return True
        status = exc.context.get("provider_status")
        if (
            isinstance(status, int)
            and not isinstance(status, bool)
            and status in _FAILOVER_HTTP_STATUSES
        ):
            return True
        text_parts = [exc.message]
        provider_code = exc.context.get("provider_code")
        if isinstance(provider_code, str):
            text_parts.append(provider_code)
        combined = " ".join(text_parts).lower()
        return any(keyword in combined for keyword in _FAILOVER_ERROR_KEYWORDS)
    return False


def default_backend_profiles() -> dict[str, BackendCandidate]:
    """Build default backend profiles from ``BACKENDS`` and ``pricing.py``.

    Does not import any optional cloud provider SDKs.
    """
    profiles: dict[str, BackendCandidate] = {}
    for name, client_cls in sorted(BACKENDS.items()):
        normalized = _normalize_name(name)
        pricing = get_backend_pricing(normalized) or {}
        vcpu_rate = Decimal(str(pricing.get("vcpu_per_hour_usd", 0.0)))
        ram_rate = Decimal(str(pricing.get("ram_gib_per_hour_usd", 0.0)))
        base_hourly = vcpu_rate + ram_rate

        backend_caps = control_plane_capabilities(
            normalized,
            get_backend_capabilities(client_cls, backend=normalized),
        )
        network_modes = (
            frozenset(_normalize_name(m) for m in backend_caps.network_modes)
            if backend_caps.network_modes
            else frozenset({"public"})
        )
        static_caps = _BACKEND_CAPABILITIES.get(normalized, {})
        capabilities: dict[str, Any] = {
            "sessions": backend_caps.sessions,
            "commands": backend_caps.commands,
            "dockerfile": backend_caps.dockerfile,
            "expose_port": backend_caps.expose_port,
            "suspend_wake": backend_caps.suspend_wake,
            "suspend_resume": backend_caps.suspend_resume,
            "filesystem_snapshot": backend_caps.filesystem_snapshot,
            "memory_snapshot": backend_caps.memory_snapshot,
            "snapshots": bool(backend_caps.snapshot_kinds)
            or bool(static_caps.get("snapshots", False)),
            "docker": backend_caps.docker
            or bool(static_caps.get("docker", False)),
            "nested_containers": bool(backend_caps.nested_containers)
            or bool(backend_caps.docker)
            or bool(static_caps.get("docker", False)),
            "sandbox_copy": bool(backend_caps.sandbox_copy),
            "build_from_context": bool(backend_caps.build_from_context),
            "network_egress_rules": bool(backend_caps.network_egress_rules),
            "persistent_volumes": bool(backend_caps.persistent_volumes),
            "exec_stream_reconnect": bool(backend_caps.exec_stream_reconnect),
            "disk": bool(static_caps.get("disk", normalized in _DISK_BACKENDS)),
            "image": bool(static_caps.get("image", True)),
            "network_modes": network_modes,
            "network_allowlist_domains": (
                "allowlist" in network_modes and normalized != "kubernetes"
            ),
            "network_allowlist_cidrs": (
                "allowlist" in network_modes and normalized != "maritime"
            ),
            "network_allowlist_mixed": (
                "allowlist" in network_modes and normalized != "daytona"
            ),
        }
        profiles[normalized] = BackendCandidate(
            backend=normalized,
            healthy=True,
            hourly_rate_usd=base_hourly,
            capabilities=capabilities,
            supported_gpus=_BACKEND_GPUS.get(normalized, frozenset()),
            priority=0,
            vcpu_hourly_rate_usd=vcpu_rate,
            ram_gib_hourly_rate_usd=ram_rate,
        )
    return profiles


def _gpu_supported(candidate: BackendCandidate, gpu_class: str) -> bool:
    if not candidate.supported_gpus:
        return False
    raw_supported = {g.strip().upper() for g in candidate.supported_gpus}
    if "*" in raw_supported:
        return True
    requested = gpu_class.strip().upper()
    if requested in raw_supported:
        return True
    base_gpu = requested.split(":", 1)[0].strip()
    if base_gpu in raw_supported:
        return True
    canonical_requested = _normalize_gpu_class(gpu_class)
    if not canonical_requested:
        return False
    canonical_supported = {
        _normalize_gpu_class(g) for g in candidate.supported_gpus
    }
    return canonical_requested in canonical_supported


def _health_tier(
    candidate: BackendCandidate,
    health_by_backend: Mapping[str, str] | None,
) -> tuple[bool, int]:
    """Return ``(eligible, health_rank)`` where rank 0 is healthy, 1 degraded."""
    if not candidate.healthy:
        return False, 2
    if health_by_backend is None:
        return True, 0
    raw_status = (
        health_by_backend.get(candidate.account)
        if candidate.account is not None
        else None
    )
    if raw_status is None:
        raw_status = health_by_backend.get(candidate.backend)
    if raw_status is None:
        return True, 0
    status = raw_status.strip().lower()
    if status in _UNHEALTHY_STATUSES:
        return False, 2
    if status in _DEGRADED_STATUSES:
        return True, 1
    return True, 0


def _rejection_reason(
    candidate: BackendCandidate,
    request: PlacementRequest,
    *,
    allowed: frozenset[str],
    org_allowed: frozenset[str] | None,
    org_allowed_accounts: frozenset[str] | None = None,
    excluded: frozenset[str],
    health_by_backend: Mapping[str, str] | None,
    active_by_account: Mapping[str, int] | None = None,
) -> tuple[str | None, int]:
    """Return ``(reason, health_rank)``; ``reason`` is ``None`` if eligible."""
    name = candidate.backend
    if name not in allowed:
        return "not_allowed", 2
    if org_allowed is not None and name not in org_allowed:
        return "not_allowed", 2
    if (
        org_allowed_accounts is not None
        and candidate.account is not None
        and candidate.account not in org_allowed_accounts
    ):
        return "account_not_allowed", 2
    if name in excluded:
        return "excluded", 2

    healthy, health_rank = _health_tier(candidate, health_by_backend)
    if not healthy:
        return "unhealthy", 2

    if candidate.remaining_capacity is not None:
        try:
            remaining = candidate.remaining_capacity()
        except Exception:
            remaining = None
        if (
            isinstance(remaining, int)
            and not isinstance(remaining, bool)
            and remaining <= 0
        ):
            return "at_capacity", 2
    if candidate.max_concurrent_sandboxes is not None:
        active_key = candidate.account or candidate.backend
        active = (active_by_account or {}).get(active_key, 0)
        if active >= candidate.max_concurrent_sandboxes:
            return "at_capacity", 2

    caps = candidate.capabilities
    if not caps.get("sessions", True):
        return "missing_capability:sessions", 2
    if request.requires_commands and not caps.get("commands", True):
        return "missing_capability:commands", 2
    if request.requires_dockerfile and not caps.get("dockerfile", False):
        return "missing_capability:dockerfile", 2
    if request.requires_expose_port and not caps.get("expose_port", False):
        return "missing_capability:expose_port", 2
    if request.requires_suspend_wake and not caps.get("suspend_wake", False):
        return "missing_capability:suspend_wake", 2
    if request.requires_snapshots and not caps.get("snapshots", False):
        return "missing_capability:snapshots", 2
    if request.requires_docker and not caps.get("docker", False):
        return "missing_capability:docker", 2
    if request.requires_nested_containers and not (
        caps.get("nested_containers", False) or caps.get("docker", False)
    ):
        return "missing_capability:nested_containers", 2
    if request.requires_build_from_context and not caps.get(
        "build_from_context", False
    ):
        return "missing_capability:build_from_context", 2
    if request.requires_persistent_volumes and not caps.get(
        "persistent_volumes", False
    ):
        return "missing_capability:persistent_volumes", 2
    if request.requires_exec_stream_reconnect and not caps.get(
        "exec_stream_reconnect", False
    ):
        return "missing_capability:exec_stream_reconnect", 2
    if request.disk_mb is not None and not caps.get("disk", True):
        return "missing_capability:disk", 2
    if request.requires_image and not caps.get("image", True):
        return "missing_capability:image", 2
    try:
        provisioned_shape(
            name, request.cpu, request.memory_mb, request.template
        )
    except SandboxConfigurationError:
        return "shape_unsupported", 2

    raw_modes = caps.get("network_modes")
    supported_modes = (
        frozenset(_normalize_name(m) for m in raw_modes)
        if raw_modes is not None
        else frozenset({"public"})
    )
    if request.requires_network_egress_rules and not caps.get(
        "network_egress_rules", "allowlist" in supported_modes
    ):
        return "missing_capability:network_egress_rules", 2
    if request.network_mode not in supported_modes:
        return f"unsupported_network_mode:{request.network_mode}", 2
    if request.network_mode == "allowlist":
        if request.network_domains and not caps.get(
            "network_allowlist_domains", name != "kubernetes"
        ):
            return "unsupported_network_allowlist:domains", 2
        if request.network_cidrs and not caps.get(
            "network_allowlist_cidrs", name != "maritime"
        ):
            return "unsupported_network_allowlist:cidrs", 2
        if (
            request.network_domains
            and request.network_cidrs
            and not caps.get("network_allowlist_mixed", name != "daytona")
        ):
            return "unsupported_network_allowlist:mixed", 2

    if request.gpu_class is not None:
        if not _gpu_supported(candidate, request.gpu_class):
            return f"unsupported_gpu:{request.gpu_class}", 2
    elif request.gpu_count > 0:
        if not candidate.supported_gpus:
            return "unsupported_gpu:any", 2

    return None, health_rank


class BackendRouter:
    """Multi-cloud placement and failover router for sandbox backends."""

    def __init__(
        self,
        profiles: Mapping[str, BackendCandidate] | None = None,
    ) -> None:
        source = (
            default_backend_profiles() if profiles is None else dict(profiles)
        )
        self._profiles: dict[str, BackendCandidate] = {
            _normalize_name(name): candidate
            for name, candidate in source.items()
        }

    @property
    def profiles(self) -> dict[str, BackendCandidate]:
        """Return a shallow copy of registered backend profiles."""
        return dict(self._profiles)

    def select(
        self,
        request: PlacementRequest,
        *,
        allowed_backends: Collection[str],
        org_allowed_backends: Collection[str] | None = None,
        health_by_backend: Mapping[str, str] | None = None,
        accounts: Collection[AccountCandidate] | None = None,
        org_allowed_accounts: Collection[str] | None = None,
        active_by_account: Mapping[str, int] | None = None,
        active_total: int | None = None,
        max_total_concurrent_sandboxes: int | None = None,
    ) -> PlacementDecision:
        """Select the best backend and ordered fallbacks for *request*."""
        if (
            max_total_concurrent_sandboxes is not None
            and active_total is not None
            and active_total >= max_total_concurrent_sandboxes
        ):
            raise NoBackendCapacityError(
                message=(
                    "Service-wide concurrent sandbox limit has been reached "
                    f"({active_total}/{max_total_concurrent_sandboxes})."
                ),
                request=request,
                current=active_total,
                limit=max_total_concurrent_sandboxes,
            )

        allowed = frozenset(_normalize_name(b) for b in allowed_backends)
        org_allowed = (
            frozenset(_normalize_name(b) for b in org_allowed_backends)
            if org_allowed_backends is not None
            else None
        )
        org_accounts = (
            frozenset(_normalize_name(a) for a in org_allowed_accounts)
            if org_allowed_accounts is not None
            else None
        )
        excluded = frozenset(request.excluded_backends)
        normalized_health: dict[str, str] | None = (
            {_normalize_name(k): v for k, v in health_by_backend.items()}
            if health_by_backend is not None
            else None
        )
        normalized_active: dict[str, int] | None = (
            {_normalize_name(k): int(v) for k, v in active_by_account.items()}
            if active_by_account is not None
            else None
        )

        rejected: dict[str, str] = {}
        eligible: list[tuple[BackendCandidate, int, Decimal]] = []

        if accounts is not None and len(accounts) > 0:
            candidate_entries: list[tuple[str, BackendCandidate]] = []
            accounted_backends = {acct.backend for acct in accounts}
            account_names = {acct.name for acct in accounts}
            for acct in sorted(accounts, key=lambda a: a.name):
                base = self._profiles.get(acct.backend)
                if base is None:
                    rejected[acct.name] = "unknown_backend"
                    continue
                candidate_entries.append(
                    (
                        acct.name,
                        replace(
                            base,
                            healthy=base.healthy and acct.healthy,
                            priority=acct.priority,
                            account=acct.name,
                            max_concurrent_sandboxes=(
                                acct.max_concurrent_sandboxes
                            ),
                            remaining_capacity=acct.remaining_capacity,
                        ),
                    )
                )
            for name in sorted(self._profiles):
                if name not in accounted_backends and name in allowed:
                    key = f"backend:{name}" if name in account_names else name
                    candidate_entries.append((key, self._profiles[name]))
        else:
            candidate_entries = [
                (name, self._profiles[name]) for name in sorted(self._profiles)
            ]

        for name, candidate in candidate_entries:
            reason, health_rank = _rejection_reason(
                candidate,
                request,
                allowed=allowed,
                org_allowed=org_allowed,
                org_allowed_accounts=org_accounts,
                excluded=excluded,
                health_by_backend=normalized_health,
                active_by_account=normalized_active,
            )
            if reason is not None:
                rejected[name] = reason
            else:
                rate = candidate.estimate_hourly_rate(
                    cpu=request.cpu,
                    memory_mb=request.memory_mb,
                    template=request.template,
                )
                eligible.append((candidate, health_rank, rate))

        if not eligible:
            if any(
                r in {"at_capacity", "unhealthy"} for r in rejected.values()
            ):
                raise NoBackendCapacityError(rejected, request=request)
            raise NoEligibleBackendError(rejected, request=request)

        ordered = self._rank(eligible, request)
        selected = ordered[0].backend
        selected_account = ordered[0].account
        fallbacks = tuple(c.backend for c in ordered[1:])
        fallback_accounts = tuple(c.account for c in ordered[1:])
        return PlacementDecision(
            selected_backend=selected,
            fallback_backends=fallbacks,
            rejected=rejected,
            strategy=request.strategy,
            selected_account=selected_account,
            fallback_accounts=fallback_accounts,
        )

    def execute_with_failover(
        self,
        decision: PlacementDecision,
        provision_fn: Callable[[str], T],
        *,
        is_failover_error: Callable[[Exception], bool] | None = None,
        attempts: list[FailoverAttempt] | None = None,
        on_attempt: Callable[[FailoverAttempt], None] | None = None,
    ) -> tuple[str, T]:
        """Execute *provision_fn* across *decision*'s ordered backends.

        Fails over to the next candidate only when *is_failover_error* (by
        default :func:`is_retryable_placement_error`) returns ``True``.
        Per-backend attempt outcomes are appended to *attempts* and/or passed
        to *on_attempt* when supplied.
        """
        predicate = (
            is_retryable_placement_error
            if is_failover_error is None
            else is_failover_error
        )
        candidates = decision.ordered_backends
        last_index = len(candidates) - 1

        for index, backend in enumerate(candidates):
            try:
                result = provision_fn(backend)
            except Exception as exc:
                should_failover = index < last_index and bool(predicate(exc))
                record = FailoverAttempt(
                    backend=backend,
                    succeeded=False,
                    error=exc,
                    failover_triggered=should_failover,
                )
                if attempts is not None:
                    attempts.append(record)
                if on_attempt is not None:
                    on_attempt(record)
                if not should_failover:
                    raise
            else:
                record = FailoverAttempt(
                    backend=backend,
                    succeeded=True,
                    error=None,
                    failover_triggered=False,
                )
                if attempts is not None:
                    attempts.append(record)
                if on_attempt is not None:
                    on_attempt(record)
                return backend, result

        # Unreachable because PlacementDecision always has selected_backend.
        raise RuntimeError("No backend candidates available for failover.")

    @staticmethod
    def _rank(
        eligible: list[tuple[BackendCandidate, int, Decimal]],
        request: PlacementRequest,
    ) -> list[BackendCandidate]:
        pref_order = {
            name: idx for idx, name in enumerate(request.preferred_backends)
        }
        pref_count = len(request.preferred_backends)

        if request.strategy == "preference":
            ranked = sorted(
                eligible,
                key=lambda item: (
                    item[1],  # health tier (0=healthy/unchecked, 1=degraded)
                    pref_order.get(item[0].backend, pref_count),
                    -item[0].priority,
                    item[2],  # hourly cost
                    item[0].backend,
                    item[0].account or "",
                ),
            )
            return [item[0] for item in ranked]

        if request.strategy == "cost":
            ranked = sorted(
                eligible,
                key=lambda item: (
                    item[1],  # health tier
                    item[2],  # hourly cost
                    pref_order.get(item[0].backend, pref_count),
                    -item[0].priority,
                    item[0].backend,
                    item[0].account or "",
                ),
            )
            return [item[0] for item in ranked]

        # Balanced strategy: health tier first, then deterministic Decimal
        # composite combining preference, normalized hourly cost, and priority.
        min_rate = min(item[2] for item in eligible)
        max_rate = max(item[2] for item in eligible)
        rate_span = max_rate - min_rate

        min_prio = min(item[0].priority for item in eligible)
        max_prio = max(item[0].priority for item in eligible)
        prio_span = max_prio - min_prio

        def balanced_key(
            item: tuple[BackendCandidate, int, Decimal],
        ) -> tuple[int, Decimal, Decimal, int, int, str, str]:
            candidate, health_rank, rate = item
            cost_norm = (
                (rate - min_rate) / rate_span if rate_span > 0 else Decimal("0")
            )
            prio_norm = (
                Decimal(max_prio - candidate.priority) / Decimal(prio_span)
                if prio_span > 0
                else Decimal("0")
            )
            if pref_count > 0:
                if candidate.backend in pref_order:
                    pref_norm = Decimal(
                        pref_order[candidate.backend]
                    ) / Decimal(pref_count)
                else:
                    pref_norm = Decimal("1")
                score = (
                    Decimal("0.55") * pref_norm
                    + Decimal("0.35") * cost_norm
                    + Decimal("0.10") * prio_norm
                )
            else:
                score = (
                    Decimal("0.75") * cost_norm + Decimal("0.25") * prio_norm
                )
            return (
                health_rank,
                score,
                rate,
                pref_order.get(candidate.backend, pref_count),
                -candidate.priority,
                candidate.backend,
                candidate.account or "",
            )

        ranked = sorted(eligible, key=balanced_key)
        return [item[0] for item in ranked]
