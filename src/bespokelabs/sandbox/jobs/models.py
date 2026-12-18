"""Durable hosted-job values and the trusted adapter boundary."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field, fields
from enum import Enum
from types import MappingProxyType
from typing import Any, Callable, Collection, Protocol

from bespokelabs.sandbox.types import JobSpec, JobStatus

DEFAULT_LOG_TAIL = 1000
MAX_LOG_TAIL = 1000
MAX_LOG_BYTES = 1024 * 1024
DEFAULT_STREAM_MAX_DURATION_SECS = 300.0
MAX_STREAM_DURATION_SECS = 300.0
STREAM_CHUNK_BYTES = 16 * 1024
MAX_SERVER_WAIT_SECS = 60.0
MIN_WAIT_POLL_INTERVAL_SECS = 0.1
MAX_WAIT_POLL_INTERVAL_SECS = 10.0
DEFAULT_LIST_LIMIT = 50
MAX_LIST_LIMIT = 200
#: Most failed tasks a multi-task result describes; more set ``truncated``.
MAX_TASK_FAILURES = 20
_MAX_TASKS = 2**31

COMMON_RESERVED_OPTIONS: frozenset[str] = frozenset(
    {
        "credentials",
        "binding",
        "binding_id",
        "binding_version",
        "account",
        "job_id",
        "job_id_prefix",
        "ephemeral_secret",
        "ephemeral_secret_ref",
        "ephemeral_secret_keys",
    }
)
DEFAULT_RESERVED_OPTIONS: frozenset[str] = frozenset(
    {
        "project",
        "region",
        "job_id",
        "job_id_prefix",
        "ephemeral_secret",
        "ephemeral_secret_ref",
        "ephemeral_secret_keys",
    }
)
COMMON_FAILURE_REASONS: frozenset[str] = frozenset(
    {
        "cancelled_before_dispatch",
        "cancelled",
        "timeout",
        "quota_exceeded",
        "capacity_unavailable",
        "exit_code",
    }
)
DEFAULT_FAILURE_REASONS: frozenset[str] = COMMON_FAILURE_REASONS | frozenset(
    {
        "batch_failed",
        "vm_preempted",
        "vm_lost",
        "vm_rebooted",
        "vm_unresponsive",
        "vm_recreated",
    }
)
_BINDING_KEYS: frozenset[str] = frozenset(
    {
        "id",
        "version",
        "backend",
        "account",
        "project",
        "region",
        "cluster",
        "namespace",
        "target",
    }
)


def _valid_identifier(value: object) -> bool:
    return isinstance(value, str) and bool(value) and len(value) <= 255


def adapter_reserved_options(adapter: object) -> frozenset[str]:
    """Return reserved backend_options for *adapter* plus common server keys."""
    declared = getattr(adapter, "reserved_options", None)
    if declared is None:
        return COMMON_RESERVED_OPTIONS | DEFAULT_RESERVED_OPTIONS
    if (
        not isinstance(declared, Collection)
        or isinstance(declared, (str, bytes))
        or not all(isinstance(key, str) and key for key in declared)
    ):
        raise ValueError("Invalid adapter reserved_options")
    return COMMON_RESERVED_OPTIONS | frozenset(declared)


FAILURE_REASON_PATTERN = r"^[a-z][a-z0-9_]{0,63}$"
_FAILURE_REASON_RE = re.compile(FAILURE_REASON_PATTERN)


def adapter_failure_reasons(adapter: object) -> frozenset[str]:
    """Return allowlisted terminal failure reasons for *adapter*."""
    declared = getattr(adapter, "known_failure_reasons", None)
    if declared is None:
        return DEFAULT_FAILURE_REASONS
    if (
        not isinstance(declared, Collection)
        or isinstance(declared, (str, bytes))
        or not all(
            isinstance(reason, str)
            and bool(_FAILURE_REASON_RE.fullmatch(reason))
            for reason in declared
        )
    ):
        raise ValueError("Invalid adapter known_failure_reasons")
    return COMMON_FAILURE_REASONS | frozenset(declared)


def bounded_tail(tail: int | None) -> int:
    if tail is None:
        return DEFAULT_LOG_TAIL
    if isinstance(tail, bool) or not isinstance(tail, int) or tail < 0:
        raise ValueError("Log tail must be a nonnegative integer")
    return min(tail, MAX_LOG_TAIL)


def bounded_log_text(value: str) -> str:
    # Slice before encoding so UTF-8 clipping itself has bounded allocations.
    return (
        value[:MAX_LOG_BYTES]
        .encode("utf-8")[:MAX_LOG_BYTES]
        .decode("utf-8", errors="ignore")
    )


def bounded_task_summary(
    value: object, reasons: Collection[str]
) -> dict | None:
    """Rebuild a multi-task summary from allowlisted fields only.

    Returns ``None`` for a single-task job (no summary) or a malformed one,
    so nothing but counts, task indexes, integer exit codes and reasons in
    ``reasons`` can pass, and at most ``MAX_TASK_FAILURES`` failures.
    """
    if not isinstance(value, dict):
        return None
    summary: dict = {}
    for key in ("count", "succeeded", "failed", "other"):
        number = value.get(key)
        if type(number) is not int or not 0 <= number < _MAX_TASKS:
            return None
        summary[key] = number
    listed = value.get("failures")
    if not isinstance(listed, (list, tuple)):
        listed = []
    failures = []
    for entry in listed[:MAX_TASK_FAILURES]:
        index = entry.get("index") if isinstance(entry, dict) else None
        if type(index) is not int or not 0 <= index < _MAX_TASKS:
            return None
        exit_code = entry.get("exit_code")
        reason = entry.get("reason")
        failures.append(
            {
                "index": index,
                "exit_code": exit_code
                if type(exit_code) is int and -(2**31) <= exit_code < 2**31
                else None,
                "reason": reason
                if isinstance(reason, str) and reason in reasons
                else None,
            }
        )
    summary["failures"] = failures
    summary["truncated"] = (
        value.get("truncated") is True or len(listed) > MAX_TASK_FAILURES
    )
    return summary


class JobPhase(str, Enum):
    RESERVED = "reserved"
    SUBMITTING = "submitting"
    UNCERTAIN = "uncertain"
    ACTIVE = "active"
    TERMINAL = "terminal"


class ObservationConfidence(str, Enum):
    UNOBSERVED = "unobserved"
    VERIFIED = "verified"
    MISSING = "missing"
    UNAVAILABLE = "unavailable"
    OWNERSHIP_CONFLICT = "ownership_conflict"


@dataclass(frozen=True)
class JobBinding:
    """Non-secret identity of an immutable server-configured credential binding.

    A version must never be repointed to another credential account, project,
    region, cluster, namespace, or target. Credentials themselves belong only
    in the adapter factory.
    """

    id: str
    version: int
    backend: str
    account: str
    project: str | None = None
    region: str | None = None
    cluster: str | None = None
    namespace: str | None = None
    target: str | None = None

    def __post_init__(self) -> None:
        if (
            not all(
                _valid_identifier(v)
                for v in (self.id, self.backend, self.account)
            )
            or not all(
                v is None or _valid_identifier(v)
                for v in (
                    self.project,
                    self.region,
                    self.cluster,
                    self.namespace,
                    self.target,
                )
            )
            or isinstance(self.version, bool)
            or not isinstance(self.version, int)
            or self.version < 1
        ):
            raise ValueError("Invalid hosted-job binding")

    def to_dict(self) -> dict[str, str | int]:
        """Canonical non-null mapping preserving legacy GCP binding_json."""
        data: dict[str, str | int] = {
            "id": self.id,
            "version": self.version,
            "backend": self.backend,
            "account": self.account,
        }
        for key in ("project", "region", "cluster", "namespace", "target"):
            value = getattr(self, key)
            if value is not None:
                data[key] = value
        return data

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> JobBinding:
        if not isinstance(data, Mapping) or not set(data).issubset(
            _BINDING_KEYS
        ):
            raise ValueError("Invalid hosted-job binding")
        return cls(**data)  # type: ignore[arg-type]


@dataclass(frozen=True)
class HostedJob:
    id: str
    organization_id: str
    binding: JobBinding
    resource_name: str
    ownership_marker: str
    phase: JobPhase
    version: int
    fingerprint: str
    uid: str | None = None
    state: str | None = None
    confidence: ObservationConfidence = ObservationConfidence.UNOBSERVED
    cancel_requested: bool = False
    terminal_result: dict | None = None
    error_code: str | None = None
    lease_token: str | None = None
    lease_until: float | None = None
    submit_deadline: float | None = None
    #: Set at dispatch when the binding chose among regions; else ``None``
    #: and the job is in ``binding.region``.
    region: str | None = None
    #: When the job must be over, if the host set a lifetime; the sweeper
    #: cancels a job still running after it.
    deadline: float | None = None
    #: Last time an observation of the job was claimed or recorded.
    checked_at: float | None = None
    #: Epoch seconds when the job row was reserved (0 for pre-migration rows).
    created_at: float | None = None
    #: Epoch seconds of the last non-lease lifecycle mutation (None for legacy rows).
    updated_at: float | None = None
    #: Monotonic change sequence assigned on reserve and non-lease mutations.
    change_seq: int = 0
    owner_ref: str | None = None
    approval_id: str | None = None
    labels: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )
    machine_shape: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )
    started_at: str | None = None
    reserved_gpus: int = 0
    reserved_spend_usd: str | None = None
    hourly_rate_usd: str | None = None
    cap_released: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.labels, MappingProxyType):
            object.__setattr__(
                self, "labels", MappingProxyType(dict(self.labels))
            )
        if not isinstance(self.machine_shape, MappingProxyType):
            object.__setattr__(
                self,
                "machine_shape",
                MappingProxyType(dict(self.machine_shape)),
            )

    def __hash__(self) -> int:
        return hash(
            tuple(
                tuple(sorted(getattr(self, item.name).items()))
                if item.name in {"labels", "machine_shape"}
                else getattr(self, item.name)
                for item in fields(self)
            )
        )


@dataclass(frozen=True)
class JobCapLimits:
    """Per-organization hosted-job limits enforced atomically at reserve."""

    max_concurrent_jobs: int | None = None
    max_concurrent_job_gpus: int | None = None
    max_job_spend_hourly_usd: str | None = None
    max_job_spend_daily_usd: str | None = None

    @property
    def is_configured(self) -> bool:
        return any(
            value is not None
            for value in (
                self.max_concurrent_jobs,
                self.max_concurrent_job_gpus,
                self.max_job_spend_hourly_usd,
                self.max_job_spend_daily_usd,
            )
        )


@dataclass(frozen=True)
class JobCapReservation:
    """Resource and estimated-spend footprint reserved for one hosted job."""

    gpus: int = 0
    estimated_spend_usd: str | None = None
    hourly_rate_usd: str | None = None


@dataclass(frozen=True)
class JobPlacement:
    """Where a job about to be dispatched will run, chosen by its adapter.

    ``probed`` counts the regions whose capacity was read and ``unreadable``
    those whose read failed. ``has_capacity`` is false when no region
    qualified and the job was sent to the first candidate to queue there.
    """

    region: str
    resource_name: str
    probed: int = 0
    unreadable: int = 0
    has_capacity: bool = True


@dataclass(frozen=True)
class JobObservation:
    """Status whose actual provider ownership labels and UID were verified."""

    status: JobStatus
    uid: str


class ProviderMissing(Exception):
    """A typed absence, not proof that dispatch failed or cancellation won."""


class OwnershipConflict(Exception):
    """The resource name is occupied by an unverified incarnation."""


class CancellationUnavailable(Exception):
    """Configure a bound SDK supporting CancelJob; deletion is never allowed."""


class HostedJobAdapter(Protocol):
    """Trusted adapter; reserve is local and must not perform provider I/O.

    Observations, cancellation, and logs must verify the reserved ownership
    marker and the pinned UID against actual provider status details. An
    adapter must not adopt an UNKNOWN status as a verified terminal outcome.
    """

    def resource_name(self, binding: JobBinding, token: str) -> str:
        ...

    def validate(self, spec: JobSpec, binding: JobBinding) -> None:
        """Pure local validation, with no client construction or network I/O."""
        ...

    def place(self, record: HostedJob, spec: JobSpec) -> JobPlacement | None:
        """Choose where a reserved job runs, before dispatch is authorized.

        May read provider capacity but must not create or change anything,
        and must fall back to a default instead of raising when that read
        fails. ``None`` keeps the reserved resource name.
        """
        ...

    def submit(self, record: HostedJob, spec: JobSpec) -> str:
        ...

    def observe(self, record: HostedJob) -> JobObservation:
        ...

    def cancel(self, record: HostedJob) -> JobObservation:
        ...

    def logs(self, record: HostedJob, tail: int | None) -> str:
        ...


@dataclass(frozen=True)
class ConfiguredJobBinding:
    """Server-only allowlist and lazy factory; never serialized to the DB."""

    binding: JobBinding
    organizations: frozenset[str]
    adapter_factory: Callable[[], HostedJobAdapter]
    reader_identity: str | None = None

    def __post_init__(self) -> None:
        if (
            not isinstance(self.binding, JobBinding)
            or not isinstance(self.organizations, (list, tuple, set, frozenset))
            or not all(
                isinstance(org, str) and org and len(org) <= 255
                for org in self.organizations
            )
            or not callable(self.adapter_factory)
        ):
            raise ValueError("Invalid hosted-job binding configuration")
        # Empty means explicitly no tenants, never a global/default grant.
        object.__setattr__(self, "organizations", frozenset(self.organizations))
