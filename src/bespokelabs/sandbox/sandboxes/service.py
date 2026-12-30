"""Tenant-aware sandbox lifecycle and metering service."""

from __future__ import annotations

import base64
import hashlib
import inspect
import ipaddress
import json
import logging
import posixpath
import re
import secrets
import threading
import time
import uuid
from collections import Counter
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any, Protocol
from urllib.parse import urlparse, urlsplit
from weakref import WeakValueDictionary

from bespokelabs.sandbox import pricing
from bespokelabs.sandbox.authority.approvals import (
    CREATE_APPROVAL_MODES,
    ApprovalLimitError,
    CreateApproval,
    enforce_approval_limits,
    merge_approval_labels,
    shape_within_limits,
)
from bespokelabs.sandbox.backends import BACKENDS
from bespokelabs.sandbox.common.coordination import Lease, LeaseCoordinator
from bespokelabs.sandbox.common.filesets import (
    DEFAULT_MAX_FILE_BYTES,
    EXPORT_PREPARE_SCRIPT,
    EXPORT_UPLOAD_SCRIPT,
    IMPORT_APPLY_SCRIPT,
    FileSetService,
    ImportTransferRecord,
    build_sqlite_fileset_service,
)
from bespokelabs.sandbox.common.object_store import (
    ObjectStore,
    org_key,
    read_object_sha256,
    validate_sha256_hex,
)
from bespokelabs.sandbox.common.usage import (
    DEFAULT_USAGE_LIMIT,
    MachineShape,
    UsageChangeItem,
)
from bespokelabs.sandbox.exceptions import (
    CapabilityNotSupportedError,
    ErrorOutcome,
    FeatureNotSupportedError,
    SandboxConfigurationError,
    SandboxCreationError,
    SandboxError,
    SandboxExecutionError,
    SandboxNotFoundError,
    SandboxTimeoutError,
)
from bespokelabs.sandbox.protocols import get_backend_capabilities
from bespokelabs.sandbox.sandbox import Sandbox
from bespokelabs.sandbox.sandboxes.agent_usage import (
    add_agent_usage,
    agent_usage_record,
    empty_agent_summary,
)
from bespokelabs.sandbox.sandboxes.attachments import (
    AttachmentConflict,
    AttachmentCoordinator,
    AttachmentDescriptor,
    AttachmentRecord,
    BindingRegistry,
    ProviderBinding,
    SDKAttachmentAdapter,
    release_owned_transport,
)
from bespokelabs.sandbox.sandboxes.errors import (
    AuthorizationError,
    ConflictError,
    FileTooLargeError,
    ImageBuildError,
    NotFoundError,
    PolicyDeniedError,
    normalize_provider_error,
    provider_error_payload,
)
from bespokelabs.sandbox.sandboxes.images import ImageService
from bespokelabs.sandbox.sandboxes.images_store import (
    SQLiteImageStore,
    derive_credential_key,
)
from bespokelabs.sandbox.sandboxes.interfaces import SandboxStore
from bespokelabs.sandbox.sandboxes.labels import validate_labels
from bespokelabs.sandbox.sandboxes.metrics import MetricsRegistry
from bespokelabs.sandbox.sandboxes.models import (
    AlertConfiguration,
    IssuedAPIKey,
    OrganizationPolicy,
    Principal,
    RetentionPolicy,
    SandboxRecord,
)
from bespokelabs.sandbox.sandboxes.provenance import (
    INCARNATION_ID_LABEL,
    PROVENANCE_LABEL,
    SANDBOX_ID_LABEL,
    sign_provenance,
    verify_provenance,
)
from bespokelabs.sandbox.sandboxes.provider_ops import (
    ProviderHealthCheck,
    ProviderTerminator,
    apply_provider_labels,
    apply_tenant_ownership,
)
from bespokelabs.sandbox.sandboxes.reaper import (
    LivenessReport,
    ReapCandidate,
    ReapLimits,
    plan_reap,
)
from bespokelabs.sandbox.sandboxes.reconciliation import (
    PROVIDER_STATUSES,
    ProviderObservation,
    ProviderReconciler,
    lookup_resource,
    normalize_observation,
    provider_timestamp,
)
from bespokelabs.sandbox.sandboxes.resource_metrics import (
    STALE_SECONDS,
    ResourceMonitor,
)
from bespokelabs.sandbox.sandboxes.router import (
    AccountCandidate,
    BackendRouter,
    NoBackendCapacityError,
    NoEligibleBackendError,
    PlacementDecision,
    PlacementRequest,
    control_plane_capabilities,
    is_retryable_placement_error,
)
from bespokelabs.sandbox.sandboxes.security import (
    decode_cursor,
    encode_cursor,
    redact_payload,
    sanitize_stream_text,
)
from bespokelabs.sandbox.sandboxes.storage_reaper import (
    StorageReaper,
    StorageReapReport,
)
from bespokelabs.sandbox.sandboxes.webhooks import (
    WEBHOOK_EVENT_TYPES,
    WebhookResolver,
    WebhookSender,
    build_webhook_headers,
    build_webhook_payload,
    send_webhook_request,
    validate_webhook_url,
)
from bespokelabs.sandbox.types import (
    AgentRunResult,
    BackendCapabilities,
    DestroyResult,
    NetworkPolicy,
    SandboxResult,
)

logger = logging.getLogger(__name__)


def _within_approval_shape(
    decision: PlacementDecision,
    approval: CreateApproval,
    config: Mapping[str, Any],
) -> PlacementDecision:
    """Drop candidates that would provision more than the approval allows.

    The decision is returned unchanged when none fits, so the limit check on
    the selected backend reports the violation.
    """
    candidates = decision.ordered_candidates
    fitting = [
        candidate
        for candidate in candidates
        if shape_within_limits(
            approval.limits,
            candidate[0],
            config.get("cpu"),
            config.get("memory_mb"),
            config.get("template"),
        )
    ]
    if not fitting or len(fitting) == len(candidates):
        return decision
    (selected, account), *fallbacks = fitting
    return replace(
        decision,
        selected_backend=selected,
        selected_account=account,
        fallback_backends=tuple(backend for backend, _ in fallbacks),
        fallback_accounts=tuple(name for _, name in fallbacks),
    )


def _destroy_runtime(runtime: Any, *, backend: str | None = None) -> None:
    """Destroy a runtime and raise if a bounded ``DestroyResult`` is not gone."""
    result = runtime.destroy()
    if isinstance(result, DestroyResult) and not result.gone:
        raise SandboxTimeoutError(
            "Sandbox destruction did not confirm termination.",
            backend=backend or getattr(runtime, "backend_name", None),
            op="destroy",
            retryable=False,
            outcome=result.outcome,
        )


_SANDBOX_CONFIG_FIELDS = {
    "preset",
    "cpu",
    "memory_mb",
    "disk_mb",
    "gpu",
    "timeout_secs",
    "idle_timeout_secs",
    "image",
    "image_id",
    "memory_snapshot",
    "env_vars",
    "allow_internet",
    "network",
    "app_name",
    "template",
    "snapshot_id",
    "workdir",
    "docker",
    "git_repo",
    "git_ref",
    "build_context_url",
    "dockerfile_path",
    "context_sha256",
    "nested_containers",
    "allowed_hosts",
    "volumes",
}

MAX_KEY_ROTATION_OVERLAP_SECS = 30 * 24 * 60 * 60
_BUILD_CONTEXT_SCHEMES = frozenset({"https", "http", "s3", "gs"})
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_COPY_EXCLUDED_CONFIG_KEYS = frozenset(
    {
        "snapshot_id",
        "image",
        "dockerfile",
        "context_dir",
        "build_context_url",
        "dockerfile_path",
        "context_sha256",
        "template",
        "git_repo",
        "git_ref",
    }
)
_CONTROL_PLANE_ONLY_CONFIG_KEYS = frozenset(
    {
        "build_context_url",
        "dockerfile_path",
        "context_sha256",
        "nested_containers",
        "allowed_hosts",
        "volumes",
    }
)

# Backends whose exposed-port request header is the service's own provider API
# key. Returning it would hand the caller the whole provider account.
_PROVIDER_KEY_PORT_BACKENDS = frozenset({"tensorlake"})
# Header names that carry an account credential rather than a per-port token.
_ACCOUNT_CREDENTIAL_HEADERS = frozenset(
    {"authorization", "proxy-authorization", "cookie", "x-api-key"}
)

# An idle timeout must comfortably exceed the in-flight heartbeat, so another
# service instance always sees a running operation as recent activity.
_MIN_IDLE_TIMEOUT_SECS = 60
_ACTIVITY_HEARTBEAT_SECS = 15.0


class SandboxRuntime(Protocol):
    """Operations the control plane needs from a live sandbox."""

    backend_name: str

    @property
    def provider_resource_id(self) -> str | None:
        ...

    def execute_code(
        self, code: str, language: str = "python"
    ) -> SandboxResult:
        ...

    def execute_command(
        self, command: str, args: list[str] | None = None
    ) -> SandboxResult:
        ...

    def run_agent(self, prompt: str, **kwargs: Any) -> AgentRunResult:
        ...

    def set_network(self, policy: NetworkPolicy) -> None:
        ...

    def estimate_compute_cost(self, elapsed_secs: float) -> float:
        ...

    def destroy(self) -> None:
        ...


def _invoke_terminator(
    terminator: Callable[..., None],
    organization_id: str,
    provider_resource_id: str,
) -> None:
    """Invoke a 2-arg tenant-aware terminator or a legacy 1-arg terminator."""
    if isinstance(terminator, ProviderTerminator):
        terminator(organization_id, provider_resource_id)
        return
    try:
        required_params = [
            p
            for p in inspect.signature(terminator).parameters.values()
            if p.kind
            in (
                inspect.Parameter.POSITIONAL_ONLY,
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
            )
            and p.default is inspect.Parameter.empty
        ]
    except (TypeError, ValueError):
        required_params = []
    if len(required_params) >= 2:
        terminator(organization_id, provider_resource_id)
    else:
        terminator(provider_resource_id)


def _parse_iso_utc(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(
            f"{value[:-1]}+00:00" if value.endswith("Z") else value
        )
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _sandbox_usage_item(
    record: SandboxRecord,
    cost: dict[str, str | None] | None,
    *,
    now: datetime,
) -> UsageChangeItem:
    config = record.config if isinstance(record.config, dict) else {}
    raw_cpu = config.get("cpu")
    raw_memory = config.get("memory_mb")
    raw_placement = config.get("placement")
    placement_cfg = raw_placement if isinstance(raw_placement, dict) else {}
    raw_gpu = config.get("gpu")
    if raw_gpu is None:
        raw_gpu = placement_cfg.get("gpu_class")
    raw_gpu_count = config.get("gpu_count")
    if raw_gpu_count is None:
        raw_gpu_count = placement_cfg.get("gpu_count")
    raw_region = config.get("region")
    shape = MachineShape(
        cpu=float(raw_cpu)
        if isinstance(raw_cpu, (int, float)) and not isinstance(raw_cpu, bool)
        else None,
        memory_mb=raw_memory if type(raw_memory) is int else None,
        gpu=raw_gpu if isinstance(raw_gpu, str) else None,
        gpu_count=raw_gpu_count if type(raw_gpu_count) is int else None,
    )
    started_at = record.running_at
    ended_at = record.terminated_at or record.destroyed_at or record.failed_at
    candidates = [
        ts
        for ts in (
            record.terminated_at,
            record.destroyed_at,
            record.failed_at,
            record.stopping_at,
            record.suspended_at,
            record.running_at,
            record.provisioning_at,
            record.last_provider_observed_at,
            cost.get("updated_at") if cost is not None else None,
            record.created_at,
        )
        if ts is not None
    ]
    updated_at = max(candidates) if candidates else record.created_at
    suspended_secs = float(record.suspended_secs or 0.0)
    if record.status == "suspended" and record.suspended_at is not None:
        susp_dt = _parse_iso_utc(record.suspended_at)
        if susp_dt is not None:
            suspended_secs += max(0.0, (now - susp_dt).total_seconds())
    running_secs: float = 0.0
    if cost is not None and cost.get("billable_seconds") is not None:
        try:
            running_secs = max(
                0.0, float(cost["billable_seconds"]) - suspended_secs  # type: ignore[arg-type]
            )
        except ValueError:
            running_secs = 0.0
    elif started_at is not None:
        start_dt = _parse_iso_utc(started_at)
        end_dt = _parse_iso_utc(ended_at) if ended_at is not None else now
        if start_dt is not None and end_dt is not None:
            running_secs = max(
                0.0, (end_dt - start_dt).total_seconds() - suspended_secs
            )
    estimated_cost_usd: str | None = None
    if cost is not None:
        estimated_cost_usd = cost.get("effective_cost_usd") or cost.get(
            "estimated_cost_usd"
        )
    final_state = (
        record.status
        if record.status in {"destroyed", "terminated", "failed"}
        else None
    )
    reason = record.termination_reason
    if reason is None and isinstance(record.latest_error, dict):
        err_code = record.latest_error.get("code")
        if isinstance(err_code, str) and err_code:
            reason = err_code
    return UsageChangeItem(
        id=record.id,
        kind="sandbox",
        organization_id=record.organization_id,
        owner_ref=record.owner_ref,
        approval_id=record.approval_id,
        labels=dict(record.labels),
        backend=record.backend,
        region=raw_region if isinstance(raw_region, str) else None,
        machine_shape=shape,
        task_count=1,
        created_at=record.created_at,
        started_at=started_at,
        ended_at=ended_at,
        updated_at=updated_at,
        state=record.status,
        final_state=final_state,
        reason=reason,
        running_secs=running_secs,
        suspended_secs=suspended_secs,
        estimated_cost_usd=estimated_cost_usd,
        version=record.version,
        change_seq=record.change_seq,
    )


class SandboxService:
    """Coordinates authentication, sandbox routing, and usage accounting."""

    def __init__(
        self,
        store: SandboxStore,
        *,
        sandbox_factory: Callable[..., SandboxRuntime] = Sandbox,
        customer_markup: Decimal | str = Decimal("1"),
        allowed_backends: Iterable[str] | None = None,
        provider_reconcilers: dict[str, ProviderReconciler] | None = None,
        provider_settings: dict[str, dict[str, str]] | None = None,
        provider_health_checks: (
            dict[str, Callable[[dict[str, str]], bool]] | None
        ) = None,
        provider_terminators: dict[str, Callable[[str], None]] | None = None,
        attachment_bindings: tuple[ProviderBinding, ...] = (),
        attachment_adapters: dict[str, SDKAttachmentAdapter] | None = None,
        supervision_interval_secs: float = 30,
        resource_sampling_interval_secs: float = 15,
        idle_timeout_secs: float | None = None,
        allow_unrecorded_snapshots: bool = False,
        router: BackendRouter | None = None,
        destroy_on_close: bool = True,
        orphan_reap_limits: ReapLimits | None = None,
        provenance_key: str | bytes | None = None,
        lease_coordinator: LeaseCoordinator | None = None,
        lease_owner_id: str | None = None,
        lease_ttl_secs: float = 60.0,
        reconciliation_batch_limit: int = 100,
        reconciliation_backoff_base_secs: float = 5.0,
        reconciliation_backoff_max_secs: float = 300.0,
        webhook_url_resolver: WebhookResolver | None = None,
        webhook_sender: WebhookSender | None = None,
        provider_snapshot_deleters: (
            dict[str, Callable[[str], None]] | None
        ) = None,
        storage_reaper: StorageReaper | None = None,
        image_service: ImageService | None = None,
        image_builders: (
            dict[str, Callable[[dict[str, Any]], dict[str, Any]]] | None
        ) = None,
        metrics: MetricsRegistry | None = None,
        now: Callable[[], datetime] | None = None,
        accounts: Iterable[AccountCandidate] | None = None,
        max_total_concurrent_sandboxes: int | None = None,
        org_allowed_accounts: Mapping[str, Collection[str]] | None = None,
        object_store: ObjectStore | None = None,
        file_set_service: FileSetService | None = None,
        transfer_store: Any | None = None,
        max_transfer_bytes: int = DEFAULT_MAX_FILE_BYTES,
    ) -> None:
        self.store = store
        if provenance_key is None:
            self._provenance_key: bytes | None = None
        elif isinstance(provenance_key, str):
            if not provenance_key:
                raise ValueError("provenance_key must not be empty")
            self._provenance_key = provenance_key.encode("utf-8")
        elif isinstance(provenance_key, (bytes, bytearray)):
            if not provenance_key:
                raise ValueError("provenance_key must not be empty")
            self._provenance_key = bytes(provenance_key)
        else:
            raise TypeError("provenance_key must be str, bytes, or None")
        self._router = router if router is not None else BackendRouter()
        if max_total_concurrent_sandboxes is not None and (
            isinstance(max_total_concurrent_sandboxes, bool)
            or not isinstance(max_total_concurrent_sandboxes, int)
            or max_total_concurrent_sandboxes < 0
        ):
            raise ValueError(
                "max_total_concurrent_sandboxes must be a non-negative "
                "integer or None"
            )
        self._max_total_concurrent_sandboxes = max_total_concurrent_sandboxes
        self._accounts: dict[str, AccountCandidate] = {}
        for account in accounts or ():
            if not isinstance(account, AccountCandidate):
                raise TypeError(
                    "accounts entries must be AccountCandidate instances"
                )
            if account.name in self._accounts:
                raise ValueError(f"duplicate account name: {account.name}")
            self._accounts[account.name] = account
        self._org_allowed_accounts: dict[str, frozenset[str]] = {
            org_id: frozenset(
                name.strip().lower() for name in names if name.strip()
            )
            for org_id, names in (org_allowed_accounts or {}).items()
        }
        self._image_builders = {
            name.lower().strip(): builder
            for name, builder in (image_builders or {}).items()
        }
        self._image_build_cache: dict[
            tuple[str, str, str, str], dict[str, Any]
        ] = {}
        self._image_build_lock = threading.Lock()
        self.metrics = metrics if metrics is not None else MetricsRegistry()
        # Off: a create may only name a snapshot this service recorded for
        # the caller's organization.
        self._allow_unrecorded_snapshots = allow_unrecorded_snapshots
        self._sandbox_factory = sandbox_factory
        self._provider_snapshot_deleters = dict(
            provider_snapshot_deleters or {}
        )
        self._storage_reaper = storage_reaper
        self._snapshot_pins_lock = threading.Lock()
        self._snapshot_pins: Counter[tuple[str, str]] = Counter()
        self._snapshot_locks: dict[tuple[str, str], threading.Lock] = {}
        self._customer_markup = Decimal(customer_markup)
        if self._customer_markup < 0:
            raise ValueError("customer_markup must be non-negative")
        # Job-only backends (no interactive sessions) cannot serve sandboxes:
        # never a default, and an error when named explicitly. Programmatic
        # callers default to all session-capable backends; the CLI fails closed
        # unless BESPOKE_ALLOWED_BACKENDS is explicitly configured.
        job_only = {
            name
            for name, cls in BACKENDS.items()
            if not getattr(cls, "supports_sessions", True)
        }
        if allowed_backends is None:
            allowed_backends = [
                name for name in BACKENDS if name not in job_only
            ]
        self._allowed_backends = set(allowed_backends)
        if self._allowed_backends & job_only:
            raise ValueError(
                "allowed_backends includes job-only backends that cannot "
                f"create sandboxes: {sorted(self._allowed_backends & job_only)}"
            )
        self._runtime_lock = threading.RLock()
        self._runtimes: dict[str, SandboxRuntime] = {}
        self._attachment_bindings = tuple(attachment_bindings)
        self._binding_registry = BindingRegistry(self._attachment_bindings)
        if self._attachment_bindings or attachment_adapters:
            self._binding_registry.attach_repository(
                store.attachment_repository
            )
        self._attachment_adapters = dict(attachment_adapters or {})
        self._attachment_backends = {
            binding.backend for binding in self._attachment_bindings
        } | self._attachment_adapters.keys()
        self._attachment_coordinators = {
            backend: AttachmentCoordinator(
                store.attachment_repository,
                self._binding_registry,
                adapter=adapter,
            )
            for backend, adapter in self._attachment_adapters.items()
        }
        self._runtime_attachment_records: dict[
            str, tuple[AttachmentRecord, ProviderBinding]
        ] = {}
        self._lifecycle_locks: WeakValueDictionary[str, threading.Lock] = (
            WeakValueDictionary()
        )
        self._provider_reconcilers = provider_reconcilers or {}
        self._provider_settings = {
            backend: dict(values)
            for backend, values in (provider_settings or {}).items()
        }
        self._provider_health_checks = provider_health_checks or {}
        self._provider_terminators = provider_terminators or {}
        self._supervision_interval_secs = supervision_interval_secs
        self._destroy_on_close = bool(destroy_on_close)
        self._orphan_reap_limits = (
            orphan_reap_limits
            if orphan_reap_limits is not None
            else ReapLimits()
        )
        self._orphan_first_seen: dict[tuple[str, str, str], datetime] = {}
        self._orphan_first_seen_lock = threading.Lock()
        if idle_timeout_secs and idle_timeout_secs < _MIN_IDLE_TIMEOUT_SECS:
            raise ValueError(
                "idle_timeout_secs must be 0 (disabled) or at least "
                f"{_MIN_IDLE_TIMEOUT_SECS} seconds"
            )
        # None or 0 disables idle reaping unless a sandbox sets its own timeout.
        self._idle_timeout_secs = idle_timeout_secs or None
        # Sandbox id -> operations in flight in this process. Guarded by _lock.
        self._active_operations: dict[str, int] = {}
        self._activity_heartbeat_secs = _ACTIVITY_HEARTBEAT_SECS
        self._activity_heartbeat_thread: threading.Thread | None = None
        self._supervisor_stop = threading.Event()
        self._supervisor_thread: threading.Thread | None = None
        self._supervisor_owner = f"supervisor-{uuid.uuid4().hex}"
        if lease_ttl_secs <= 0:
            raise ValueError("lease_ttl_secs must be positive")
        if reconciliation_batch_limit < 1:
            raise ValueError("reconciliation_batch_limit must be positive")
        if reconciliation_backoff_base_secs <= 0:
            raise ValueError(
                "reconciliation_backoff_base_secs must be positive"
            )
        if reconciliation_backoff_max_secs < reconciliation_backoff_base_secs:
            raise ValueError("reconciliation_backoff_max_secs must be >= base")
        self._lease_coordinator = lease_coordinator
        self._lease_owner_id = lease_owner_id or self._supervisor_owner
        self._lease_ttl_secs = float(lease_ttl_secs)
        self._active_watchdog_lease: Lease | None = None
        self._lease_lock = threading.Lock()
        self._reconciliation_batch_limit = int(reconciliation_batch_limit)
        self._reconciliation_backoff_base_secs = float(
            reconciliation_backoff_base_secs
        )
        self._reconciliation_backoff_max_secs = float(
            reconciliation_backoff_max_secs
        )
        self._reconciliation_backoff_lock = threading.Lock()
        self._reconciliation_backoff: dict[str, tuple[int, datetime]] = {}
        self._reconciliation_cursors: dict[str, tuple[str, str]] = {}
        self._webhook_url_resolver = webhook_url_resolver
        self._webhook_sender = webhook_sender
        self._image_service = image_service
        self._owns_image_service = False
        self._now = now or (lambda: datetime.now(timezone.utc))
        self.object_store = object_store
        self.max_transfer_bytes = max_transfer_bytes
        if file_set_service is None and object_store is not None:
            file_set_service = build_sqlite_fileset_service(
                store,
                object_store,
                clock=lambda: self._now().timestamp(),
            )
        self.file_set_service = file_set_service
        self._transfer_store = transfer_store
        self._lock = threading.RLock()
        if (
            resource_sampling_interval_secs != 0
            and not 5 <= resource_sampling_interval_secs <= 15
        ):
            raise ValueError(
                "resource sampling interval must be 0 (disabled) or 5–15 seconds"
            )
        self._resource_monitor = ResourceMonitor(
            self._resource_targets,
            store.record_resource_sample,
            self._now,
            interval=resource_sampling_interval_secs,
        )
        self._resource_pruned_at: datetime | None = None

    def bootstrap_organization(
        self, name: str
    ) -> tuple[dict[str, str], IssuedAPIKey]:
        organization = self.store.create_organization(name)
        key = self.store.issue_api_key(
            organization["id"], name="Initial key", scopes=("*",)
        )
        return organization, key

    def authenticate(self, secret: str, scope: str) -> Principal:
        principal = self.store.authenticate(secret)
        self.require(principal, scope)
        return principal

    @staticmethod
    def require(principal: Principal, scope: str) -> None:
        if not principal.allows(scope):
            raise AuthorizationError(f"API key requires scope: {scope}")

    @staticmethod
    def require_any(principal: Principal, *scopes: str) -> None:
        if not any(principal.allows(scope) for scope in scopes):
            raise AuthorizationError(
                f"API key requires one of: {', '.join(scopes)}"
            )

    def issue_api_key(
        self,
        principal: Principal,
        *,
        name: str,
        scopes: Iterable[str],
        expires_at: str | None = None,
    ) -> IssuedAPIKey:
        self.require(principal, "keys:write")
        requested_scopes = tuple(sorted(set(scopes)))
        if "*" not in principal.scopes:
            disallowed = [
                scope
                for scope in requested_scopes
                if not principal.allows(scope)
            ]
            if disallowed:
                raise AuthorizationError(
                    "API key cannot grant scopes it does not possess: "
                    f"{', '.join(disallowed)}"
                )
        return self.store.issue_api_key(
            principal.organization_id,
            name=name,
            scopes=requested_scopes,
            expires_at=expires_at,
        )

    def rotate_api_key(
        self,
        principal: Principal,
        key_id: str,
        *,
        overlap_secs: int = 3600,
        name: str | None = None,
    ) -> tuple[IssuedAPIKey, str]:
        """Issue a replacement key and schedule expiration of ``key_id``."""
        self.require(principal, "keys:write")
        if (
            isinstance(overlap_secs, bool)
            or not isinstance(overlap_secs, int)
            or not (0 <= overlap_secs <= MAX_KEY_ROTATION_OVERLAP_SECS)
        ):
            raise ValueError(
                "overlap_secs must be an integer between 0 and "
                f"{MAX_KEY_ROTATION_OVERLAP_SECS}"
            )
        if "*" not in principal.scopes:
            keys = {
                item["id"]: item
                for item in self.store.list_api_keys(principal.organization_id)
            }
            target = keys.get(key_id)
            if target is None or target.get("revoked_at") is not None:
                raise NotFoundError("API key not found")
            disallowed = sorted(
                scope
                for scope in target.get("scopes", ())
                if not principal.allows(scope)
            )
            if disallowed:
                raise AuthorizationError(
                    "API key cannot rotate a key with scopes it does not "
                    f"possess: {', '.join(disallowed)}"
                )
        issued, old_expires_at = self.store.rotate_api_key(
            principal.organization_id,
            key_id,
            overlap_secs=overlap_secs,
            name=name,
            timestamp=self._now().isoformat(),
        )
        self.record_audit(
            principal,
            action="api_key.rotate",
            outcome="success",
            resource_type="api_key",
            resource_id=key_id,
            details={
                "new_key_id": issued.id,
                "overlap_secs": overlap_secs,
                "previous_key_expires_at": old_expires_at,
            },
        )
        return issued, old_expires_at

    def _backend_capabilities_dict(self, backend: str) -> dict[str, Any]:
        """Return normalized capability flags for a backend from router or registry."""
        normalized = backend.lower().strip()
        profile = self._router.profiles.get(normalized)
        if profile is not None:
            return dict(profile.capabilities)
        client_cls = BACKENDS.get(normalized)
        if client_cls is None:
            return {}
        caps = get_backend_capabilities(client_cls, backend=normalized)
        return {
            "sandbox_copy": bool(caps.sandbox_copy),
            "build_from_context": bool(caps.build_from_context),
            "nested_containers": bool(caps.nested_containers)
            or bool(caps.docker),
            "docker": bool(caps.docker),
            "network_modes": set(caps.network_modes),
            "network_egress_rules": bool(caps.network_egress_rules),
            "persistent_volumes": bool(caps.persistent_volumes),
            "exec_stream_reconnect": bool(caps.exec_stream_reconnect),
        }

    def build_image_from_context(
        self,
        principal: Principal,
        *,
        backend: str,
        build_context_url: str,
        dockerfile_path: str = "Dockerfile",
        context_sha256: str | None = None,
    ) -> dict[str, Any]:
        """Build an image from a remote build context URL, cached by SHA-256."""
        self.require(principal, "sandboxes:create")
        normalized_backend = backend.lower().strip()
        if normalized_backend not in self._allowed_backends:
            raise ValueError(f"backend is not enabled: {normalized_backend}")
        parsed = urlparse(build_context_url.strip())
        if parsed.scheme.lower() not in _BUILD_CONTEXT_SCHEMES or not (
            parsed.netloc
        ):
            raise ValueError(
                "build_context_url must be a remote reference using "
                "https, http, s3, or gs"
            )
        clean_df = dockerfile_path.strip() or "Dockerfile"
        while clean_df.startswith("./"):
            clean_df = clean_df[2:]
        if (
            not clean_df
            or clean_df.startswith("/")
            or ".." in clean_df.split("/")
        ):
            raise ValueError("dockerfile_path must be a safe relative path")
        normalized_sha: str | None = None
        if context_sha256 is not None:
            cleaned_sha = context_sha256.strip()
            if not _SHA256_RE.fullmatch(cleaned_sha):
                raise ValueError(
                    "context_sha256 must be a 64-character hex digest"
                )
            normalized_sha = cleaned_sha.lower()

        caps = self._backend_capabilities_dict(normalized_backend)
        if not caps.get("build_from_context", False):
            raise FeatureNotSupportedError(
                "Backend does not support building from a build context.",
                backend=normalized_backend,
                op="build_from_context",
            )

        cache_key: tuple[str, str, str, str] | None = None
        if normalized_sha is not None:
            cache_key = (
                principal.organization_id,
                normalized_backend,
                normalized_sha,
                clean_df,
            )
            with self._image_build_lock:
                cached = self._image_build_cache.get(cache_key)
                if cached is not None:
                    return {**cached, "cached": True}

        builder = self._image_builders.get(normalized_backend)
        if builder is None:
            raise FeatureNotSupportedError(
                "No build-context image builder is configured for this backend.",
                backend=normalized_backend,
                op="build_from_context",
            )

        try:
            raw_result = builder(
                {
                    "backend": normalized_backend,
                    "build_context_url": build_context_url.strip(),
                    "dockerfile_path": clean_df,
                    "context_sha256": normalized_sha,
                }
            )
        except ImageBuildError:
            raise
        except Exception as exc:
            raw_logs = str(getattr(exc, "logs", "") or "")
            clean_logs, _ = sanitize_stream_text(raw_logs)
            raise ImageBuildError(
                f"Image build failed: {exc}",
                backend=normalized_backend,
                logs=clean_logs,
            ) from None

        if not isinstance(raw_result, dict):
            raise ImageBuildError(
                "Image builder returned an invalid response.",
                backend=normalized_backend,
            )
        raw_logs = str(raw_result.get("logs") or "")
        clean_logs, _ = sanitize_stream_text(raw_logs)
        if raw_result.get("error"):
            raise ImageBuildError(
                str(raw_result["error"]),
                backend=normalized_backend,
                logs=clean_logs,
            )
        image = raw_result.get("image")
        if not isinstance(image, str) or not image.strip():
            raise ImageBuildError(
                "Image builder did not return an image identifier.",
                backend=normalized_backend,
                logs=clean_logs,
            )
        result = {
            "image": image.strip(),
            "logs": clean_logs,
            "backend": normalized_backend,
            "dockerfile_path": clean_df,
            "context_sha256": normalized_sha,
            "cached": False,
            "built_at": self._now().isoformat(),
        }
        if cache_key is not None:
            with self._image_build_lock:
                self._image_build_cache[cache_key] = dict(result)
        return result

    @staticmethod
    def _coerce_placement_gpu_count(raw: Any) -> int | None:
        """Convert placement.gpu_count to a non-negative int or reject invalid values."""
        if raw is None:
            return None
        if isinstance(raw, bool):
            raise ValueError(
                "placement.gpu_count must be a non-negative integer"
            )
        if isinstance(raw, int):
            count = raw
        elif isinstance(raw, str):
            try:
                count = int(raw.strip())
            except ValueError as exc:
                raise ValueError(
                    "placement.gpu_count must be a non-negative integer"
                ) from exc
        else:
            raise ValueError(
                "placement.gpu_count must be a non-negative integer"
            )
        if count < 0:
            raise ValueError(
                "placement.gpu_count must be a non-negative integer"
            )
        return count

    def set_org_allowed_accounts(
        self, organization_id: str, accounts: Collection[str] | None
    ) -> None:
        """Restrict which named accounts *organization_id* may be placed on."""
        if accounts is None:
            self._org_allowed_accounts.pop(organization_id, None)
        else:
            self._org_allowed_accounts[organization_id] = frozenset(
                name.strip().lower() for name in accounts if name.strip()
            )

    def _active_sandbox_counts(self) -> tuple[int, dict[str, int]]:
        counter = getattr(self.store, "count_active_sandboxes", None)
        if callable(counter):
            return counter()
        return 0, {}

    def _effective_org_allowed_accounts(
        self, organization_id: str, policy: OrganizationPolicy | None
    ) -> frozenset[str] | None:
        service_allowed = self._org_allowed_accounts.get(organization_id)
        raw_policy_allowed = (
            getattr(policy, "allowed_accounts", None)
            if policy is not None
            else None
        )
        policy_allowed = (
            frozenset(
                name.strip().lower()
                for name in raw_policy_allowed
                if isinstance(name, str) and name.strip()
            )
            if raw_policy_allowed is not None
            else None
        )
        if service_allowed is not None and policy_allowed is not None:
            return service_allowed & policy_allowed
        return (
            service_allowed if service_allowed is not None else policy_allowed
        )

    def _raise_if_org_concurrency_exceeded(self, principal: Principal) -> None:
        policy = self.store.get_policy(principal.organization_id)
        if policy is None or policy.max_concurrent_sandboxes is None:
            return
        counter = getattr(self.store, "count_org_active_sandboxes", None)
        if not callable(counter):
            return
        active = counter(principal.organization_id)
        if active >= policy.max_concurrent_sandboxes:
            raise PolicyDeniedError(
                "Concurrent sandbox limit has been reached.",
                policy="max_concurrent_sandboxes",
                current=active,
                limit=policy.max_concurrent_sandboxes,
                code="org_concurrency_limit_exceeded",
                retryable=True,
                status_code=429,
            )

    def resolve_placement(
        self,
        principal: Principal,
        *,
        config: dict[str, Any],
        placement: dict[str, Any] | None = None,
        extra_allowed_backends: Iterable[str] | None = None,
    ) -> PlacementDecision:
        """Select a backend and ordered fallbacks from workload requirements."""
        if config.get("snapshot_id") is not None:
            raise ValueError("snapshot_id requires an explicit backend")
        opts = dict(placement or {})
        network = config.get("network")
        network_domains: tuple[str, ...] = ()
        network_cidrs: tuple[str, ...] = ()
        if isinstance(network, NetworkPolicy):
            network_mode = network.mode
            network_domains = tuple(network.domains)
            network_cidrs = tuple(network.cidrs)
        elif config.get("allowed_hosts"):
            network_mode = "allowlist"
            network_domains = tuple(config["allowed_hosts"])
        elif config.get("allow_internet") is False:
            network_mode = "none"
        else:
            network_mode = str(opts.get("network_mode", "public"))
            network_domains = tuple(opts.get("network_domains") or ())
            network_cidrs = tuple(opts.get("network_cidrs") or ())
        gpu = config.get("gpu")
        gpu_class: str | None = opts.get("gpu_class")
        gpu_count = self._coerce_placement_gpu_count(opts.get("gpu_count")) or 0
        if gpu_class is None and isinstance(gpu, str) and gpu.strip():
            parts = gpu.strip().split(":", 1)
            gpu_class = parts[0].strip()
            if len(parts) == 2 and parts[1].strip().isdigit():
                gpu_count = max(gpu_count, int(parts[1].strip()))
            else:
                gpu_count = max(gpu_count, 1)
        request = PlacementRequest(
            cpu=float(config.get("cpu", 1.0)),
            memory_mb=int(config.get("memory_mb", 1024)),
            disk_mb=config.get("disk_mb"),
            template=config.get("template"),
            gpu_class=gpu_class,
            gpu_count=gpu_count,
            network_mode=network_mode,
            network_domains=network_domains,
            network_cidrs=network_cidrs,
            requires_dockerfile=bool(
                opts.get("requires_dockerfile")
                or config.get("dockerfile") is not None
            ),
            requires_expose_port=bool(opts.get("requires_expose_port", False)),
            requires_suspend_wake=bool(
                opts.get("requires_suspend_wake", False)
            ),
            requires_snapshots=bool(opts.get("requires_snapshots", False)),
            requires_commands=bool(
                opts.get("requires_commands")
                or config.get("preset") is not None
                or config.get("git_repo") is not None
            ),
            requires_docker=bool(
                opts.get("requires_docker") or config.get("docker")
            ),
            requires_nested_containers=bool(
                opts.get("requires_nested_containers")
                or config.get("nested_containers")
            ),
            requires_network_egress_rules=bool(
                opts.get("requires_network_egress_rules")
                or network_mode == "allowlist"
                or bool(config.get("allowed_hosts"))
            ),
            requires_persistent_volumes=bool(
                opts.get("requires_persistent_volumes")
                or bool(config.get("volumes"))
            ),
            requires_build_from_context=bool(
                opts.get("requires_build_from_context")
                or config.get("build_context_url") is not None
            ),
            requires_exec_stream_reconnect=bool(
                opts.get("requires_exec_stream_reconnect", False)
            ),
            requires_image=config.get("image") is not None,
            preferred_backends=tuple(opts.get("preferred_backends") or ()),
            excluded_backends=tuple(opts.get("excluded_backends") or ()),
            strategy=opts.get("strategy", "balanced"),
        )
        policy = self.store.get_policy(principal.organization_id)
        org_allowed: Iterable[str] | None = (
            policy.allowed_backends if policy is not None else None
        )
        if extra_allowed_backends is not None:
            extra_set = {
                item.lower().strip() for item in extra_allowed_backends
            }
            if org_allowed is None:
                org_allowed = tuple(sorted(extra_set))
            else:
                org_allowed = tuple(sorted(set(org_allowed) & extra_set))
        stored_health = self.store.list_provider_health()
        health_by_backend = {
            name: row["status"]
            for name, row in stored_health.items()
            if isinstance(name, str)
            and isinstance(row, dict)
            and isinstance(row.get("status"), str)
        }
        org_allowed_accounts = self._effective_org_allowed_accounts(
            principal.organization_id, policy
        )
        accounts_to_use = (
            tuple(self._accounts.values()) if self._accounts else None
        )
        active_total: int | None = None
        active_by_account: dict[str, int] | None = None
        if accounts_to_use or self._max_total_concurrent_sandboxes is not None:
            active_total, active_by_account = self._active_sandbox_counts()
        try:
            return self._router.select(
                request,
                allowed_backends=self._allowed_backends,
                org_allowed_backends=org_allowed,
                health_by_backend=health_by_backend or None,
                accounts=accounts_to_use,
                org_allowed_accounts=org_allowed_accounts,
                active_by_account=active_by_account,
                active_total=active_total,
                max_total_concurrent_sandboxes=(
                    self._max_total_concurrent_sandboxes
                ),
            )
        except NoEligibleBackendError as exc:
            if exc.rejected:
                for reason in exc.rejected.values():
                    self.metrics.record_placement_failure(reason)
            else:
                self.metrics.record_placement_failure("no_eligible_backend")
            raise

    @staticmethod
    def _estimate_hourly_rate(
        backend: str,
        config: dict[str, Any],
        *,
        gpu_type: str | None = None,
        gpu_count: int | None = None,
    ) -> Decimal:
        disk_mb = config.get("disk_mb")
        disk_gib = float(disk_mb) / 1024.0 if disk_mb is not None else None
        config_gpu = config.get("gpu")
        effective_gpu = config_gpu if config_gpu else gpu_type
        base_gpu = effective_gpu
        suffix_count = 0
        if isinstance(effective_gpu, str) and ":" in effective_gpu:
            head, tail = effective_gpu.split(":", 1)
            if tail.strip().isdigit():
                base_gpu = head
                suffix_count = int(tail.strip())
        placement_count = (
            gpu_count if gpu_count is not None and gpu_count > 0 else 0
        )
        effective_gpu_count = max(suffix_count, placement_count) or (
            1 if base_gpu else 0
        )
        return pricing.cost_per_hour_usd(
            backend,
            vcpu=float(config.get("cpu", 1)),
            ram_gib=float(config.get("memory_mb", 1024)) / 1024.0,
            gpu=base_gpu,
            gpu_count=effective_gpu_count,
            disk_gib=disk_gib,
            tier="sandbox",
            template=config.get("template"),
        )

    @contextmanager
    def _pin_snapshot(
        self, backend: str | None, snapshot_id: object
    ) -> Iterator[None]:
        if (
            backend is None
            or not isinstance(snapshot_id, str)
            or not snapshot_id
        ):
            yield
            return
        normalized = backend.lower().strip()
        if normalized == "auto":
            yield
            return
        key = (normalized, snapshot_id)
        with self._snapshot_pins_lock:
            self._snapshot_pins[key] += 1
        try:
            yield
        finally:
            with self._snapshot_pins_lock:
                remaining = self._snapshot_pins.get(key, 0) - 1
                if remaining <= 0:
                    self._snapshot_pins.pop(key, None)
                else:
                    self._snapshot_pins[key] = remaining

    def _active_snapshot_pins(self) -> set[tuple[str, str]]:
        with self._snapshot_pins_lock:
            return set(self._snapshot_pins.keys())

    @contextmanager
    def lock_snapshot(
        self, backend: str, snapshot_id: str, *, blocking: bool = True
    ) -> Iterator[bool]:
        """Serialize snapshot restore admission and deletion across threads and replicas."""
        normalized = backend.lower().strip()
        key = (normalized, snapshot_id)
        with self._snapshot_pins_lock:
            local_lock = self._snapshot_locks.setdefault(key, threading.Lock())
        if not local_lock.acquire(blocking=blocking):
            yield False
            return
        snap_lease: Lease | None = None
        lease_name = f"snapshot:{normalized}:{snapshot_id}"
        holder = f"{self._supervisor_owner}:{uuid.uuid4().hex[:8]}"
        try:
            coordinator = self._lease_coordinator
            if coordinator is not None:
                ttl = max(10.0, min(self._lease_ttl_secs, 60.0))
                if not blocking:
                    snap_lease = coordinator.try_acquire(
                        lease_name, holder, ttl_secs=ttl
                    )
                    if snap_lease is None:
                        yield False
                        return
                else:
                    deadline = time.monotonic() + 5.0
                    while True:
                        snap_lease = coordinator.try_acquire(
                            lease_name, holder, ttl_secs=ttl
                        )
                        if snap_lease is not None:
                            break
                        if time.monotonic() >= deadline:
                            raise SandboxCreationError(
                                "Snapshot is currently busy; retry sandbox creation.",
                                backend=normalized,
                                op="create",
                                retryable=True,
                            )
                        time.sleep(0.05)
            yield True
        finally:
            if snap_lease is not None and self._lease_coordinator is not None:
                try:
                    self._lease_coordinator.release(
                        lease_name,
                        holder,
                        fencing_token=snap_lease.fencing_token,
                    )
                except Exception:
                    pass
            local_lock.release()

    def create_sandbox(
        self,
        principal: Principal,
        backend: str | None,
        config: dict[str, Any],
        *,
        idempotency_key: str | None = None,
        labels: dict[str, str] | None = None,
        placement: dict[str, Any] | None = None,
        approval: CreateApproval | None = None,
        raw_body: bytes | None = None,
        owner_ref: str | None = None,
        approval_id: str | None = None,
    ) -> SandboxRecord:
        self.require(principal, "sandboxes:create")
        snap_id = (
            config.get("snapshot_id") if isinstance(config, dict) else None
        )
        normalized = backend.lower().strip() if isinstance(backend, str) else ""
        with self._pin_snapshot(backend, snap_id), ExitStack() as lock_stack:
            if (
                normalized
                and normalized != "auto"
                and isinstance(snap_id, str)
                and snap_id
            ):
                lock_stack.enter_context(
                    self.lock_snapshot(normalized, snap_id, blocking=True)
                )
            return self._create_sandbox_impl(
                principal,
                backend,
                config,
                idempotency_key=idempotency_key,
                labels=labels,
                placement=placement,
                approval=approval,
                raw_body=raw_body,
                owner_ref=owner_ref,
                approval_id=approval_id,
                release_snapshot_lock=lock_stack.close,
            )

    def _create_sandbox_impl(
        self,
        principal: Principal,
        backend: str | None,
        config: dict[str, Any],
        *,
        idempotency_key: str | None = None,
        labels: dict[str, str] | None = None,
        placement: dict[str, Any] | None = None,
        approval: CreateApproval | None = None,
        raw_body: bytes | None = None,
        owner_ref: str | None = None,
        approval_id: str | None = None,
        release_snapshot_lock: Callable[[], None] | None = None,
    ) -> SandboxRecord:
        self.require(principal, "sandboxes:create")
        # Validated caller labels are persisted on the sandbox record and
        # forwarded to label-supporting cloud providers; reserved system keys
        # are rejected by validate_labels().
        labels = validate_labels(labels)
        auto_route = backend is None or backend.lower().strip() == "auto"
        normalized_backend = (
            "auto" if auto_route else backend.lower().strip()  # type: ignore[union-attr]
        )
        if not auto_route and normalized_backend not in self._allowed_backends:
            raise ValueError(f"backend is not enabled: {normalized_backend}")
        unknown_fields = set(config) - _SANDBOX_CONFIG_FIELDS
        if unknown_fields:
            names = ", ".join(sorted(unknown_fields))
            raise ValueError(f"unsupported sandbox configuration: {names}")

        config = dict(config)
        opts = placement if isinstance(placement, dict) else {}
        raw_gpu_type = opts.get("gpu_class")
        if raw_gpu_type is not None and not isinstance(raw_gpu_type, str):
            raise ValueError("placement.gpu_class must be a string")
        coerced_gpu_type: str | None = raw_gpu_type
        coerced_gpu_count: int | None = self._coerce_placement_gpu_count(
            opts.get("gpu_count")
        )
        coerced_machine_type: str | None = None
        if approval is not None:
            effective_key = approval.idempotency_key
            if idempotency_key is not None and idempotency_key not in {
                effective_key,
                approval.approval_id,
            }:
                raise ConflictError(
                    "idempotency key conflicts with create approval identifier"
                )
            idempotency_key = effective_key
            raw_machine_type = opts.get("machine_type")
            if raw_machine_type is not None and not isinstance(
                raw_machine_type, str
            ):
                raise ValueError("placement.machine_type must be a string")
            coerced_machine_type = raw_machine_type
            if (
                approval.limits.max_lifetime_secs is not None
                and config.get("timeout_secs") is None
            ):
                config["timeout_secs"] = approval.limits.max_lifetime_secs
            labels = merge_approval_labels(labels, approval.labels)
            owner_ref = approval.owner_ref
            approval_id = approval.approval_id

        if idempotency_key is not None and not (
            1 <= len(idempotency_key) <= 255
        ):
            raise ValueError("idempotency key must contain 1 to 255 characters")
        if config.get("snapshot_id") is not None:
            if auto_route:
                raise ValueError("snapshot_id requires an explicit backend")
            self._require_snapshot_access(
                principal, normalized_backend, config["snapshot_id"]
            )
            recorded_snap = self.store.get_snapshot(
                principal.organization_id,
                str(config["snapshot_id"]),
                backend=normalized_backend,
            )
            wants_memory = bool(config.get("memory_snapshot")) or (
                recorded_snap is not None
                and recorded_snap.get("kind") == "memory"
            )
            self._require_capability(
                normalized_backend,
                "memory_snapshot" if wants_memory else "filesystem_snapshot",
                op="create",
            )
        if config.get("build_context_url") is not None:
            if config.get("image") is not None or (
                config.get("snapshot_id") is not None
            ):
                raise SandboxConfigurationError(
                    "build_context_url cannot be combined with image or "
                    "snapshot_id",
                    backend=normalized_backend,
                    op="create",
                )
        if config.get("allowed_hosts") is not None:
            if config.get("network") is not None:
                raise SandboxConfigurationError(
                    "Pass either network or allowed_hosts, not both",
                    backend=normalized_backend,
                    op="create",
                )
            hosts = [
                str(h).strip()
                for h in config["allowed_hosts"]
                if str(h).strip()
            ]
            if not hosts:
                raise SandboxConfigurationError(
                    "allowed_hosts must contain at least one host",
                    backend=normalized_backend,
                    op="create",
                )
            config["network"] = NetworkPolicy(
                mode="allowlist", domains=tuple(hosts)
            )
            config.pop("allowed_hosts", None)
            config.pop("allow_internet", None)
        network = config.get("network")
        if network is not None:
            if not isinstance(network, NetworkPolicy):
                raise SandboxConfigurationError(
                    "network must be a NetworkPolicy",
                    backend=normalized_backend,
                    op="create",
                )
            if config.get("allow_internet") is not None:
                raise SandboxConfigurationError(
                    "Pass either network or allow_internet, not both",
                    backend=normalized_backend,
                    op="create",
                )
        request_config = dict(config)
        if network is not None:
            request_config["network"] = asdict(network)
        # A control-plane setting, recorded with the sandbox but never passed
        # to the provider.
        idle_timeout = config.pop("idle_timeout_secs", None)
        image_id = config.pop("image_id", None)
        if image_id is not None:
            if not isinstance(image_id, str) or not image_id.strip():
                raise ValueError("image_id must be a non-empty string")
            image_id = image_id.strip()
            if (
                config.get("image") is not None
                or config.get("template") is not None
            ):
                raise ValueError(
                    "Pass either image_id or image/template, not both"
                )
        if idle_timeout is not None and (
            isinstance(idle_timeout, bool)
            or not isinstance(idle_timeout, int)
            or idle_timeout < _MIN_IDLE_TIMEOUT_SECS
        ):
            raise ValueError(
                "idle_timeout_secs must be an integer of at least "
                f"{_MIN_IDLE_TIMEOUT_SECS} seconds"
            )
        persisted_config = dict(request_config)
        env_vars = persisted_config.pop("env_vars", None)
        if env_vars:
            persisted_config["env_var_names"] = sorted(env_vars)
        # Signed build URLs may embed temporary credentials; keep them out of
        # persisted config and GET responses while retaining request_payload
        # for idempotency fingerprinting.
        persisted_config.pop("build_context_url", None)
        if isinstance(placement, dict):
            p_gpu_count = placement.get("gpu_count")
            if (
                "gpu_count" not in persisted_config
                and type(p_gpu_count) is int
                and p_gpu_count > 0
            ):
                persisted_config["gpu_count"] = p_gpu_count
            p_gpu_class = placement.get("gpu_class")
            if (
                "gpu" not in persisted_config
                and isinstance(p_gpu_class, str)
                and p_gpu_class.strip()
            ):
                persisted_config["gpu"] = p_gpu_class.strip()

        request_payload: dict[str, Any] = {
            "backend": normalized_backend,
            **request_config,
            **({"labels": labels} if labels else {}),
            **({"placement": placement} if auto_route and placement else {}),
        }
        if idempotency_key is not None:
            existing = self.store.find_idempotent_sandbox(
                principal.organization_id, idempotency_key, request_payload
            )
            if existing is not None:
                if approval is not None:
                    enforce_approval_limits(
                        approval,
                        resource_kind="sandbox",
                        organization_id=principal.organization_id,
                        raw_body=raw_body,
                        backend=existing.backend,
                        cpu=config.get("cpu"),
                        memory_mb=config.get("memory_mb"),
                        gpu=config.get("gpu"),
                        gpu_count=coerced_gpu_count,
                        gpu_type=coerced_gpu_type,
                        machine_type=coerced_machine_type,
                        image=config.get("image"),
                        template=config.get("template"),
                        timeout_secs=config.get("timeout_secs"),
                    )
                return existing

        has_backend_accounts = (not auto_route) and any(
            acct.backend == normalized_backend
            for acct in self._accounts.values()
        )
        if auto_route:
            extra_backends = (
                approval.limits.allowed_backends
                if approval is not None
                else None
            )
            if extra_backends is not None:
                normalized_enabled = {
                    item.lower().strip() for item in self._allowed_backends
                }
                if not extra_backends or not (
                    normalized_enabled & extra_backends
                ):
                    raise ApprovalLimitError(
                        "approval_backend_not_allowed",
                        "No enabled backend is allowed by create approval.",
                        limit="allowed_backends",
                    )
            try:
                decision = self.resolve_placement(
                    principal,
                    config=config,
                    placement=placement,
                    extra_allowed_backends=extra_backends,
                )
            except NoBackendCapacityError:
                self._raise_if_org_concurrency_exceeded(principal)
                raise
        elif has_backend_accounts:
            try:
                decision = self.resolve_placement(
                    principal,
                    config=config,
                    placement=placement,
                    extra_allowed_backends=(normalized_backend,),
                )
            except NoBackendCapacityError:
                self._raise_if_org_concurrency_exceeded(principal)
                raise
        else:
            decision = PlacementDecision(
                selected_backend=normalized_backend,
                fallback_backends=(),
                rejected={},
                strategy="preference",
            )
            caps = self._backend_capabilities_dict(normalized_backend)
            if config.get("nested_containers") and not (
                caps.get("nested_containers", False)
                or caps.get("docker", False)
            ):
                raise FeatureNotSupportedError(
                    "Backend does not support nested containers.",
                    backend=normalized_backend,
                    op="create",
                )
            if (
                network is not None and network.mode == "allowlist"
            ) or config.get("allowed_hosts"):
                supported_modes = caps.get("network_modes") or set()
                if not caps.get(
                    "network_egress_rules", "allowlist" in supported_modes
                ):
                    raise FeatureNotSupportedError(
                        "Backend does not support network egress allowlist rules.",
                        backend=normalized_backend,
                        op="create",
                    )
            if config.get("volumes") and not caps.get(
                "persistent_volumes", False
            ):
                raise FeatureNotSupportedError(
                    "Backend does not support persistent volumes.",
                    backend=normalized_backend,
                    op="create",
                )

        if approval is not None:
            decision = _within_approval_shape(decision, approval, config)

        if config.get("build_context_url") is not None:
            built = self.build_image_from_context(
                principal,
                backend=decision.selected_backend,
                build_context_url=str(config["build_context_url"]),
                dockerfile_path=str(
                    config.get("dockerfile_path") or "Dockerfile"
                ),
                context_sha256=(
                    str(config["context_sha256"])
                    if config.get("context_sha256") is not None
                    else None
                ),
            )
            config["image"] = built["image"]
            persisted_config["image"] = built["image"]

        resolved_image_variant = False
        if image_id is not None:
            img_svc = self.image_service
            if img_svc is None:
                raise FeatureNotSupportedError(
                    "Image management is not configured on this control plane.",
                    backend=decision.selected_backend,
                    op="create",
                )
            resolved_image_variant = bool(
                config.get("gpu")
                or persisted_config.get("gpu")
                or (persisted_config.get("gpu_count") or 0) > 0
                or (coerced_gpu_count or 0) > 0
            )
            resolved_image = img_svc.resolve_sandbox_image(
                principal,
                image_id,
                backend=decision.selected_backend,
                gpu_variant=resolved_image_variant,
            )
            persisted_config["resolved_artifact_id"] = resolved_image[
                "artifact_id"
            ]
            config[resolved_image["target_field"]] = resolved_image[
                "artifact_id"
            ]

        if approval is not None:
            enforce_approval_limits(
                approval,
                resource_kind="sandbox",
                organization_id=principal.organization_id,
                raw_body=raw_body,
                backend=decision.selected_backend,
                cpu=config.get("cpu"),
                memory_mb=config.get("memory_mb"),
                gpu=config.get("gpu"),
                gpu_count=coerced_gpu_count,
                gpu_type=coerced_gpu_type,
                machine_type=coerced_machine_type,
                image=config.get("image"),
                template=config.get("template"),
                timeout_secs=config.get("timeout_secs"),
            )
            if approval.limits.allowed_backends is not None:
                for candidate in decision.fallback_backends:
                    if (
                        candidate.lower().strip()
                        not in approval.limits.allowed_backends
                    ):
                        raise ApprovalLimitError(
                            "approval_backend_not_allowed",
                            f"Backend {candidate!r} is not allowed by create approval.",
                            limit="allowed_backends",
                        )

        timestamp = self._now().isoformat()
        self._accrue_active(principal, timestamp=timestamp)
        hourly_rate = self._estimate_hourly_rate(
            decision.selected_backend,
            config,
            gpu_type=coerced_gpu_type,
            gpu_count=coerced_gpu_count,
        )
        creator_api_key_id = (
            None
            if principal.api_key_id.startswith("tok:")
            else principal.api_key_id
        )
        approval_kwargs: dict[str, Any] = {}
        if owner_ref is not None or approval_id is not None:
            approval_kwargs["owner_ref"] = owner_ref
            approval_kwargs["approval_id"] = approval_id
        selected_acct = (
            self._accounts.get(decision.selected_account)
            if decision.selected_account is not None
            else None
        )
        capacity_kwargs: dict[str, Any] = {}
        if (
            decision.selected_account is not None
            or self._max_total_concurrent_sandboxes is not None
        ):
            claim_params = inspect.signature(
                self.store.claim_sandbox_creation
            ).parameters
            if "account" in claim_params:
                capacity_kwargs["account"] = decision.selected_account
            if (
                "max_total_concurrent_sandboxes" in claim_params
                and self._max_total_concurrent_sandboxes is not None
            ):
                capacity_kwargs["max_total_concurrent_sandboxes"] = (
                    self._max_total_concurrent_sandboxes
                )
            if (
                "max_account_concurrent_sandboxes" in claim_params
                and selected_acct is not None
                and selected_acct.max_concurrent_sandboxes is not None
            ):
                capacity_kwargs["max_account_concurrent_sandboxes"] = (
                    selected_acct.max_concurrent_sandboxes
                )
        record, claimed = self.store.claim_sandbox_creation(
            principal.organization_id,
            decision.selected_backend,
            persisted_config,
            idempotency_key=idempotency_key,
            request_payload=request_payload,
            timestamp=timestamp,
            hourly_rate_usd=hourly_rate,
            pricing_source=pricing.get_pricing()["last_updated"],
            creator_api_key_id=creator_api_key_id,
            enforce_policy=True,
            labels=labels,
            **approval_kwargs,
            **capacity_kwargs,
        )
        # Durable 'creating' row is now committed (or idempotent hit returned);
        # release the per-snapshot admission lock before calling the provider.
        if release_snapshot_lock is not None:
            release_snapshot_lock()
        if not claimed:
            return record

        candidates = decision.ordered_backends
        ordered_candidates = decision.ordered_candidates
        last_index = len(candidates) - 1
        attempt_index = 0
        current_incarnation_id = record.incarnation_id

        def _provision_on_backend(chosen: str) -> SandboxRecord:
            nonlocal attempt_index, current_incarnation_id
            current_index = attempt_index
            attempt_index += 1
            chosen_account = ordered_candidates[current_index][1]
            runtime = None
            runtime_verified = False
            binding = None
            publication: list[AttachmentRecord] = []
            try:
                reconciler = self._provider_reconcilers.get(chosen)
                terminator = self._provider_terminators.get(chosen)
                tenant_label = getattr(
                    reconciler, "tenant_label", None
                ) or getattr(terminator, "tenant_label", None)
                provenance_tag = (
                    sign_provenance(
                        self._provenance_key,
                        organization_id=principal.organization_id,
                        backend=chosen,
                        sandbox_id=record.id,
                        incarnation_id=current_incarnation_id,
                    )
                    if self._provenance_key is not None
                    and current_incarnation_id
                    else None
                )
                attempt_config = dict(config)
                if (
                    image_id is not None
                    and chosen != decision.selected_backend
                    and self.image_service is not None
                ):
                    attempt_config.pop("image", None)
                    attempt_config.pop("template", None)
                    fallback_resolved = (
                        self.image_service.resolve_sandbox_image(
                            principal,
                            image_id,
                            backend=chosen,
                            gpu_variant=resolved_image_variant,
                        )
                    )
                    attempt_config[fallback_resolved["target_field"]] = (
                        fallback_resolved["artifact_id"]
                    )
                runtime_config = apply_provider_labels(
                    chosen, attempt_config, labels
                )
                if chosen_account is not None:
                    acct_obj = self._accounts.get(chosen_account)
                    if acct_obj is not None and acct_obj.credentials:
                        for cred_key, cred_val in acct_obj.credentials.items():
                            runtime_config.setdefault(cred_key, cred_val)
                if runtime_config.get("nested_containers") and not (
                    runtime_config.get("docker")
                ):
                    runtime_config["docker"] = True
                for cp_key in _CONTROL_PLANE_ONLY_CONFIG_KEYS:
                    runtime_config.pop(cp_key, None)
                if (
                    reconciler is not None
                    or terminator is not None
                    or self._provenance_key is not None
                ):
                    runtime_config = apply_tenant_ownership(
                        chosen,
                        principal.organization_id,
                        runtime_config,
                        sandbox_id=record.id,
                        incarnation_id=current_incarnation_id,
                        provenance_tag=provenance_tag,
                        **(
                            {"tenant_label": tenant_label}
                            if isinstance(tenant_label, str) and tenant_label
                            else {}
                        ),
                    )
                if chosen in self._attachment_backends:
                    binding = self._creation_binding(principal, chosen)
                    adapter = self._attachment_adapters.get(chosen)
                    create = getattr(adapter, "create", None)
                    if create is None:
                        raise FeatureNotSupportedError(
                            "Bound runtime creation is not configured.",
                            backend=chosen,
                            op="create",
                        )
                    try:
                        runtime = create(binding, **runtime_config)
                        adapter.verify_created(runtime, binding)
                    except Exception:
                        # Neither an unverified handle nor a create error's
                        # claimed identity grants cleanup authority. Discard
                        # opaque errors.
                        pass
                    else:
                        runtime_verified = True
                    if not runtime_verified:
                        release_owned_transport(runtime, unclaimed_only=True)
                        # Outside the verifier's handler: do not retain its
                        # error (which may contain credentials) in exception
                        # chaining.
                        raise SandboxCreationError(
                            "Runtime creation provenance could not be verified.",
                            backend=chosen,
                            op="create",
                            outcome=ErrorOutcome.UNKNOWN,
                            context={"cleanup_status": "unknown"},
                        )
                else:
                    runtime = self._sandbox_factory(chosen, **runtime_config)
                    runtime_verified = True
                dynamic_rate = None
                if chosen not in {
                    "docker",
                    "local",
                    "ray",
                    "safehouse",
                    "monty",
                }:
                    candidate_rate = Decimal(
                        str(runtime.estimate_compute_cost(3600))
                    )
                    if candidate_rate > 0:
                        dynamic_rate = candidate_rate

                def publish(connection):
                    assert binding is not None
                    publication.append(
                        self._attachment_coordinators[chosen].publish_created(
                            principal,
                            record.id,
                            runtime,
                            binding.id,
                            expected_generation=0,
                            remote_workdir=config.get("workdir")
                            if chosen in {"daytona", "tensorlake"}
                            else None,
                            scope="sandboxes:create",
                            connection=connection,
                        )
                    )

                self.store.complete_sandbox_creation(
                    record.id,
                    status="running",
                    provider_resource_id=self._provider_resource_id(runtime),
                    provider_uid=self._provider_uid(runtime),
                    timestamp=self._now().isoformat(),
                    hourly_rate_usd=dynamic_rate,
                    publish_attachment=publish if binding is not None else None,
                )
            except Exception as exc:
                failure = exc
                if runtime is not None and runtime_verified:
                    # Provenance succeeded but publication did not. Keep the
                    # known owned identity and ambiguous cleanup outcome, never
                    # an unverified handle or its claimed provider identity.
                    with self._runtime_lock:
                        self._runtimes[record.id] = runtime
                    failure = SandboxCreationError(
                        "Runtime publication failed.",
                        backend=chosen,
                        op="create",
                        outcome=ErrorOutcome.UNKNOWN,
                        context={
                            "provider_resource_id": self._provider_resource_id(
                                runtime
                            ),
                            "cleanup_status": "unknown",
                        },
                    )
                completed_at = self._now().isoformat()
                provider_error = normalize_provider_error(
                    failure, backend=chosen, op="create"
                )
                payload = provider_error_payload(provider_error)
                cleanup_status = payload["context"].get("cleanup_status")
                provider_resource_id = payload["context"].get(
                    "provider_resource_id"
                )
                retry_status = self._retry_status(
                    provider_error, cleanup_status
                )
                if current_index < last_index and is_retryable_placement_error(
                    provider_error
                ):
                    next_backend, next_account = ordered_candidates[
                        current_index + 1
                    ]
                    next_incarnation_id = f"inc_{uuid.uuid4().hex}"
                    failover_params = inspect.signature(
                        self.store.advance_sandbox_creation_failover
                    ).parameters
                    failover_kwargs: dict[str, Any] = {}
                    if "next_account" in failover_params:
                        failover_kwargs["next_account"] = next_account
                    next_acct = (
                        self._accounts.get(next_account)
                        if next_account is not None
                        else None
                    )
                    if (
                        "next_max_account_concurrent_sandboxes"
                        in failover_params
                        and next_acct is not None
                        and next_acct.max_concurrent_sandboxes is not None
                    ):
                        failover_kwargs[
                            "next_max_account_concurrent_sandboxes"
                        ] = next_acct.max_concurrent_sandboxes
                    try:
                        self.store.advance_sandbox_creation_failover(
                            record.id,
                            next_backend=next_backend,
                            next_hourly_rate_usd=self._estimate_hourly_rate(
                                next_backend,
                                config,
                                gpu_type=coerced_gpu_type,
                                gpu_count=coerced_gpu_count,
                            ),
                            error=payload,
                            retry_status=retry_status,
                            cleanup_status=cleanup_status,
                            timestamp=completed_at,
                            next_incarnation_id=next_incarnation_id,
                            **failover_kwargs,
                        )
                    except NoBackendCapacityError:
                        self.store.complete_sandbox_creation(
                            record.id,
                            status="failed",
                            error=payload,
                            retry_status=retry_status,
                            cleanup_status=cleanup_status,
                            provider_resource_id=provider_resource_id,
                            timestamp=completed_at,
                        )
                        raise
                    current_incarnation_id = next_incarnation_id
                else:
                    self.store.complete_sandbox_creation(
                        record.id,
                        status="failed",
                        error=payload,
                        retry_status=retry_status,
                        cleanup_status=cleanup_status,
                        provider_resource_id=provider_resource_id,
                        timestamp=completed_at,
                    )
                    failed = self.store.get_sandbox(
                        principal.organization_id, record.id
                    )
                    self._record_lifecycle_estimate(
                        failed,
                        completed_at,
                        observation_id=f"create:{record.id}",
                    )
                if runtime is not None and not runtime_verified:
                    raise provider_error from None
                if provider_error is exc:
                    raise
                raise provider_error from exc
            with self.store.attachment_repository.transaction() as connection:
                authority = self.store.attachment_repository.load_authority(
                    principal.organization_id, record.id, connection=connection
                )
                if authority.status != "running":
                    raise ConflictError("sandbox stopped during creation")
                with self._runtime_lock:
                    self._runtimes[record.id] = runtime
                    if binding is not None:
                        self._runtime_attachment_records[record.id] = (
                            publication[0],
                            binding,
                        )
            return self.store.get_sandbox(principal.organization_id, record.id)

        _, created = self._router.execute_with_failover(
            decision, _provision_on_backend
        )
        return created

    def list_sandboxes(
        self, principal: Principal, *, labels: dict[str, str] | None = None
    ) -> list[SandboxRecord]:
        self.require(principal, "sandboxes:read")
        return self.store.list_sandboxes(
            principal.organization_id,
            labels=validate_labels(labels, allow_reserved=True),
        )

    def list_sandbox_usage_changes(
        self,
        principal: Principal,
        *,
        limit: int = DEFAULT_USAGE_LIMIT,
        cursor: tuple[int, str] | None = None,
    ) -> tuple[list[UsageChangeItem], tuple[int, str] | None, bool]:
        """List sandboxes ordered by monotonic ``(change_seq, id)``."""
        self.require(principal, "usage:read")
        records, next_cursor, has_more = self.store.list_sandbox_changes(
            principal.organization_id, limit=limit, cursor=cursor
        )
        costs = self.store.sandbox_lifecycle_costs(
            principal.organization_id, [rec.id for rec in records]
        )
        now = self._now()
        items = [
            _sandbox_usage_item(rec, costs.get(rec.id), now=now)
            for rec in records
        ]
        return items, next_cursor, has_more

    def get_sandbox(
        self, principal: Principal, sandbox_id: str
    ) -> SandboxRecord:
        self.require(principal, "sandboxes:read")
        return self.store.get_sandbox(principal.organization_id, sandbox_id)

    def heartbeat_sandbox(
        self, principal: Principal, sandbox_id: str
    ) -> SandboxRecord:
        """Record activity on a running sandbox without changing its version."""
        self.require(principal, "sandboxes:execute")
        record = self.store.get_sandbox(principal.organization_id, sandbox_id)
        if record.status != "running":
            raise ConflictError(f"sandbox is {record.status}")
        self.store.touch_sandbox_activity(
            (sandbox_id,), self._now().isoformat()
        )
        updated = self.store.get_sandbox(principal.organization_id, sandbox_id)
        if updated.status != "running":
            raise ConflictError(f"sandbox is {updated.status}")
        return updated

    def extend_sandbox(
        self,
        principal: Principal,
        sandbox_id: str,
        *,
        extend_secs: int,
        approval_id: str | None = None,
    ) -> SandboxRecord:
        """Extend a running or suspended sandbox's billable lifetime."""
        self.require(principal, "sandboxes:execute")
        if (
            isinstance(extend_secs, bool)
            or not isinstance(extend_secs, int)
            or not 1 <= extend_secs <= 86400 * 30
        ):
            raise ValueError(
                "extend_secs must be an integer between 1 and 2592000"
            )
        now_iso = self._now().isoformat()
        updated = self.store.extend_sandbox_lifetime(
            principal.organization_id,
            sandbox_id,
            extend_secs=extend_secs,
            now=now_iso,
            approval_id=approval_id,
        )
        try:
            self.store.record_audit(
                principal.organization_id,
                action="sandbox.extend",
                outcome="succeeded",
                created_at=now_iso,
                api_key_id=principal.api_key_id,
                resource_type="sandbox",
                resource_id=sandbox_id,
                details={
                    "extend_secs": extend_secs,
                    "approval_id": approval_id,
                    "expires_at": updated.expires_at,
                },
            )
        except Exception:
            logger.warning(
                "Failed to record sandbox.extend audit event for sandbox %s",
                sandbox_id,
                exc_info=True,
            )
        return updated

    def _lifecycle_lock(self, sandbox_id: str) -> threading.Lock:
        """Share a per-sandbox lock across policy updates and termination."""
        with self._lock:
            return self._lifecycle_locks.setdefault(
                sandbox_id, threading.Lock()
            )

    @contextmanager
    def _sandbox_activity(self, sandbox_id: str) -> Iterator[None]:
        """Count an operation as use of the sandbox for as long as it runs.

        Call only after the caller's access to the sandbox is established. The
        watchdog never idle-claims a sandbox registered here; the heartbeat
        keeps its recorded activity fresh for other service instances.
        """
        with self._lock:
            self._active_operations[sandbox_id] = (
                self._active_operations.get(sandbox_id, 0) + 1
            )
            self._ensure_activity_heartbeat()
        try:
            self.store.touch_sandbox_activity(
                (sandbox_id,), self._now().isoformat()
            )
            yield
        finally:
            try:
                self.store.touch_sandbox_activity(
                    (sandbox_id,), self._now().isoformat()
                )
            except Exception:
                # Never replace the operation's own outcome. The start and
                # heartbeat records still stand.
                pass
            finally:
                with self._lock:
                    remaining = self._active_operations.get(sandbox_id, 1) - 1
                    if remaining > 0:
                        self._active_operations[sandbox_id] = remaining
                    else:
                        self._active_operations.pop(sandbox_id, None)

    def _ensure_activity_heartbeat(self) -> None:
        """Caller holds ``_lock``. Run one heartbeat while operations exist."""
        thread = self._activity_heartbeat_thread
        if thread is not None and thread.is_alive():
            return
        self._activity_heartbeat_thread = threading.Thread(
            target=self._activity_heartbeat_loop,
            name="sandbox-activity-heartbeat",
            daemon=True,
        )
        self._activity_heartbeat_thread.start()

    def _activity_heartbeat_loop(self) -> None:
        while True:
            time.sleep(self._activity_heartbeat_secs)
            with self._lock:
                sandbox_ids = tuple(self._active_operations)
                if not sandbox_ids:
                    self._activity_heartbeat_thread = None
                    return
            try:
                self.store.touch_sandbox_activity(
                    sandbox_ids, self._now().isoformat()
                )
            except Exception:
                logger.exception(
                    "Activity heartbeat failed for %d sandbox(es)",
                    len(sandbox_ids),
                )
                continue

    def _creation_binding(
        self, principal: Principal, backend: str
    ) -> ProviderBinding:
        candidates = [
            binding
            for binding in self._attachment_bindings
            if binding.backend == backend
            and principal.organization_id in binding.organization_ids
        ]
        if len(candidates) != 1:
            raise FeatureNotSupportedError(
                "A unique provider account binding is required.",
                backend=backend,
                op="create",
            )
        selected = candidates[0]
        # Check shared revocation/version authority before allocation, too.
        return self._binding_registry.resolve(
            principal.organization_id,
            AttachmentDescriptor(
                backend=selected.backend,
                binding_id=selected.id,
                binding_version=selected.version,
                provider_resource_id="creation",
            ),
        )

    def _validate_local_attachment(
        self,
        connection: Any,
        organization_id: str,
        sandbox_id: str,
        local: tuple[AttachmentRecord, ProviderBinding],
    ) -> None:
        authority = self.store.attachment_repository.load_authority(
            organization_id, sandbox_id, connection=connection
        )
        current = self.store.attachment_repository.load(
            organization_id, sandbox_id, connection=connection
        )
        if authority.status != "running" or current.descriptor is None:
            raise AttachmentConflict("Sandbox is not attachable.")
        binding = self._binding_registry.resolve(
            organization_id, current.descriptor, connection=connection
        )
        if (
            current != local[0]
            or binding is not local[1]
            or authority.provider_resource_id
            != current.descriptor.provider_resource_id
            or authority.backend != current.descriptor.backend
        ):
            raise AttachmentConflict("Runtime attachment changed.")

    def _resolve_runtime(
        self,
        principal: Principal,
        sandbox_id: str,
        *,
        scope: str,
        allowed_statuses: tuple[str, ...] = ("running",),
    ) -> SandboxRuntime:
        """Caller holds the lifecycle lock; install only under DB authority."""
        record = self.store.get_sandbox(principal.organization_id, sandbox_id)
        if record.status not in allowed_statuses:
            raise ConflictError(f"sandbox is {record.status}")
        with self._runtime_lock:
            runtime = self._runtimes.get(sandbox_id)
            local = self._runtime_attachment_records.get(sandbox_id)
        coordinator = self._attachment_coordinators.get(record.backend)
        if record.backend not in self._attachment_backends:
            if runtime is not None:
                return runtime
            raise ConflictError(
                "sandbox runtime is unavailable after a control-plane restart"
            )
        if coordinator is None:
            raise FeatureNotSupportedError(
                "Runtime attachment is not configured.",
                backend=record.backend,
                op="attach",
            )
        repository = self.store.attachment_repository
        installed = []
        resolved = False
        try:
            if runtime is not None and local is not None:
                with repository.transaction() as connection:
                    self._validate_local_attachment(
                        connection, principal.organization_id, sandbox_id, local
                    )
                    return runtime

            def install(runtime, attachment, binding):
                with self._runtime_lock:
                    previous = self._runtimes.get(sandbox_id)
                    self._runtimes[sandbox_id] = runtime
                    if previous is not None and previous is not runtime:
                        release_owned_transport(previous)
                    self._runtime_attachment_records[sandbox_id] = (
                        attachment,
                        binding,
                    )
                    installed.append(runtime)

            result = coordinator.resolve(
                principal, sandbox_id, scope=scope, install=install
            )
            resolved = True
            return result
        except AttachmentConflict:
            raise ConflictError(
                "Sandbox attachment conflicts with its lifecycle."
            ) from None
        except Exception:
            # SDK and adapter errors are never public messages or exception causes.
            raise FeatureNotSupportedError(
                "Runtime attachment is unavailable for this scope or provider.",
                backend=record.backend,
                op="attach",
            ) from None
        finally:
            if installed and not resolved:
                with self._runtime_lock:
                    if self._runtimes.get(sandbox_id) is installed[-1]:
                        self._runtimes.pop(sandbox_id, None)
                        self._runtime_attachment_records.pop(sandbox_id, None)
                release_owned_transport(installed[-1])
            # _runtimes remains the only local runtime authority used by shutdown,
            # termination and resource sampling. No second retained handle cache.
            coordinator.forget(
                principal.organization_id, sandbox_id, release_transport=False
            )

    def attach_sandbox(
        self, principal: Principal, sandbox_id: str
    ) -> SandboxRecord:
        """Attach a hosted identity, never a caller-supplied provider document."""
        self.require(principal, "sandboxes:execute")
        record = self.store.get_sandbox(principal.organization_id, sandbox_id)
        if record.backend not in self._attachment_backends:
            raise FeatureNotSupportedError(
                "Runtime attachment is not configured.",
                backend=record.backend,
                op="attach",
            )
        with self._lifecycle_lock(sandbox_id):
            with self._sandbox_activity(sandbox_id):
                self._resolve_runtime(
                    principal, sandbox_id, scope="sandboxes:execute"
                )
            return self.store.get_sandbox(principal.organization_id, sandbox_id)

    def set_network(
        self, principal: Principal, sandbox_id: str, policy: NetworkPolicy
    ) -> SandboxRecord:
        """Apply an egress policy before recording its successful replacement."""
        self.require(principal, "sandboxes:network")
        record = self.store.get_sandbox(principal.organization_id, sandbox_id)
        if not isinstance(policy, NetworkPolicy):
            raise SandboxConfigurationError(
                "set_network() takes a NetworkPolicy",
                backend=record.backend,
                op="set_network",
            )
        # Hold through persistence so termination cannot strand an applied policy.
        with self._lifecycle_lock(sandbox_id):
            with self._sandbox_activity(sandbox_id):
                record = self.store.get_sandbox(
                    principal.organization_id, sandbox_id
                )
                if record.status != "running":
                    raise ConflictError(f"sandbox is {record.status}")
                runtime = self._resolve_runtime(
                    principal, sandbox_id, scope="sandboxes:network"
                )
                try:
                    setter = getattr(runtime, "set_network", None)
                    if setter is None:
                        raise FeatureNotSupportedError(
                            "Backend cannot change the network policy of a running sandbox",
                            backend=record.backend,
                            op="set_network",
                        )
                    setter(policy)
                except Exception as exc:
                    provider_error = normalize_provider_error(
                        exc, backend=record.backend, op="set_network"
                    )
                    if provider_error is exc:
                        raise
                    raise provider_error from exc
                self.store.update_sandbox_network(
                    principal.organization_id, sandbox_id, asdict(policy)
                )
            return self.store.get_sandbox(principal.organization_id, sandbox_id)

    def execute(
        self,
        principal: Principal,
        sandbox_id: str,
        *,
        code: str | None = None,
        language: str = "python",
        command: str | None = None,
        args: list[str] | None = None,
        request_id: str | None = None,
    ) -> dict:
        self.require(principal, "sandboxes:execute")
        if (code is None) == (command is None):
            raise ValueError("provide exactly one of code or command")
        record = self.store.get_sandbox(principal.organization_id, sandbox_id)
        # Only the digest is persisted: code and arguments may contain secrets.
        fingerprint = self.store.fingerprint_execution_request(
            {
                "operation": "execute",
                "code": code,
                "language": language,
                "command": command,
                "args": args,
            }
        )
        request_id = request_id or f"req_{uuid.uuid4().hex}"
        cached = self.store.cached_execution(
            principal.organization_id, sandbox_id, request_id, fingerprint
        )
        if cached is not None:
            return cached
        if record.status != "running":
            raise ConflictError(f"sandbox is {record.status}")
        with self._sandbox_activity(sandbox_id):
            with self._lifecycle_lock(sandbox_id):
                runtime = self._resolve_runtime(
                    principal, sandbox_id, scope="sandboxes:execute"
                )

            execution_id, cached = self.store.begin_execution(
                principal.organization_id,
                sandbox_id,
                request_id,
                request_fingerprint=fingerprint,
            )
            if cached is not None:
                return cached

            started = time.monotonic()
            try:
                if code is not None:
                    result = runtime.execute_code(code, language)
                else:
                    result = runtime.execute_command(command or "", args)
                elapsed = time.monotonic() - started
                usage = self._record_usage(
                    principal,
                    record,
                    runtime,
                    execution_id,
                    request_id,
                    elapsed,
                )
                response = {
                    "execution_id": execution_id,
                    "request_id": request_id,
                    "stdout": result.stdout,
                    "stderr": result.stderr,
                    "exit_code": result.exit_code,
                    "usage": usage,
                }
                self.store.finish_execution(execution_id, response)
                return response
            except Exception as exc:
                elapsed = time.monotonic() - started
                self._record_usage(
                    principal,
                    record,
                    runtime,
                    execution_id,
                    request_id,
                    elapsed,
                )
                provider_error = normalize_provider_error(
                    exc, backend=record.backend, op="execute"
                )
                self.store.fail_execution(
                    execution_id,
                    json.dumps(
                        provider_error_payload(provider_error), sort_keys=True
                    ),
                )
                if provider_error is exc:
                    raise
                raise provider_error from exc

    def get_execution_output(
        self,
        principal: Principal,
        sandbox_id: str,
        execution_id: str,
        *,
        offset: int = 0,
        cursor: str | None = None,
        stderr_offset: int = 0,
    ) -> dict[str, Any]:
        """Return buffered execution output starting at ``offset`` or ``cursor``."""
        self.require(principal, "sandboxes:execute")
        if offset < 0 or stderr_offset < 0:
            raise ValueError("offset must be non-negative")
        eff_offset = decode_cursor(cursor) if cursor is not None else offset
        row = self.store.get_execution(
            principal.organization_id, sandbox_id, execution_id
        )
        stdout = ""
        stderr = ""
        exit_code = None
        response = row.get("response")
        if isinstance(response, dict):
            stdout = str(response.get("stdout") or "")
            stderr = str(response.get("stderr") or "")
            exit_code = response.get("exit_code")
        elif row["status"] == "running":
            with self._runtime_lock:
                runtime = self._runtimes.get(sandbox_id)
            reader = getattr(runtime, "get_execution_output", None)
            if callable(reader):
                live = reader(execution_id)
                if isinstance(live, dict):
                    stdout = str(live.get("stdout") or "")
                    stderr = str(live.get("stderr") or "")
                    exit_code = live.get("exit_code")
        next_offset = len(stdout)
        next_stderr_offset = len(stderr)
        status = row["status"]
        return {
            "execution_id": row["id"],
            "sandbox_id": row["sandbox_id"],
            "request_id": row["request_id"],
            "status": status,
            "done": status in {"completed", "failed", "cancelled"},
            "stdout": stdout[eff_offset:],
            "stderr": stderr[stderr_offset:],
            "exit_code": exit_code,
            "offset": eff_offset,
            "next_offset": next_offset,
            "next_cursor": encode_cursor(next_offset),
            "stderr_offset": stderr_offset,
            "next_stderr_offset": next_stderr_offset,
        }

    def cancel_execution(
        self,
        principal: Principal,
        sandbox_id: str,
        execution_id: str,
    ) -> dict[str, Any]:
        """Cancel a running execution (idempotent if already terminal)."""
        self.require(principal, "sandboxes:execute")
        row = self.store.get_execution(
            principal.organization_id, sandbox_id, execution_id
        )
        if row["status"] == "running":
            with self._runtime_lock:
                runtime = self._runtimes.get(sandbox_id)
            canceller = getattr(runtime, "cancel_execution", None)
            if callable(canceller):
                try:
                    canceller(execution_id)
                except Exception:
                    logger.warning(
                        "Runtime execution cancel failed for %s",
                        execution_id,
                        exc_info=True,
                    )
        updated = self.store.cancel_execution(
            principal.organization_id, sandbox_id, execution_id
        )
        return {
            "execution_id": updated["id"],
            "sandbox_id": updated["sandbox_id"],
            "status": updated["status"],
            "cancelled": updated["status"] == "cancelled",
        }

    def run_agent(
        self,
        principal: Principal,
        sandbox_id: str,
        *,
        prompt: str,
        harness: str = "claude-code",
        model: str | None = None,
        command: str | None = None,
        extra_args: list[str] | None = None,
        resume: bool = False,
        request_id: str | None = None,
    ) -> dict:
        """Execute a hosted agent and persist usage once per idempotency key."""
        self.require(principal, "sandboxes:execute")

        def visible_response(response: dict) -> dict:
            # Persist the full result, but authorize each delivery independently,
            # including replays made with a different API key.
            if principal.allows("usage:read"):
                return response
            return {k: v for k, v in response.items() if k != "agent_usage"}

        if harness not in {
            "claude-code",
            "opencode",
            "grok",
            "codex",
            "antigravity",
        }:
            raise ValueError("unsupported agent harness")
        record = self.store.get_sandbox(principal.organization_id, sandbox_id)
        options = {
            "harness": harness,
            "model": model,
            "command": command,
            "extra_args": extra_args,
            "resume": resume,
        }
        fingerprint = hashlib.sha256(
            json.dumps(
                {"operation": "agent", "prompt": prompt, **options},
                sort_keys=True,
            ).encode()
        ).hexdigest()
        request_id = request_id or f"req_{uuid.uuid4().hex}"
        cached = self.store.cached_agent_execution(
            principal.organization_id,
            sandbox_id,
            request_id,
            fingerprint,
        )
        if cached is not None:
            return visible_response(cached)
        if record.status != "running":
            raise ConflictError(f"sandbox is {record.status}")
        with self._sandbox_activity(sandbox_id):
            with self._lifecycle_lock(sandbox_id):
                runtime = self._resolve_runtime(
                    principal, sandbox_id, scope="sandboxes:execute"
                )
            execution_id, cached = self.store.begin_execution(
                principal.organization_id,
                sandbox_id,
                request_id,
                request_fingerprint=fingerprint,
            )
            if cached is not None:
                return visible_response(cached)
            started = time.monotonic()
            agent_usage = agent_usage_record(
                AgentRunResult(), harness=harness, model=model
            )
            try:
                result = runtime.run_agent(prompt, **options)
                elapsed = time.monotonic() - started
                agent_usage = agent_usage_record(
                    result,
                    harness=harness,
                    model=model,
                    extra_args=extra_args,
                )
                runtime_usage = self._record_usage(
                    principal,
                    record,
                    runtime,
                    execution_id,
                    request_id,
                    elapsed,
                )
                response = {
                    "request_id": request_id,
                    "text": result.text,
                    "stdout": result.stdout,
                    "stderr": result.stderr,
                    "exit_code": result.exit_code,
                    "usage": runtime_usage,
                    "agent_usage": agent_usage,
                }
                self.store.finish_execution(
                    execution_id, response, agent_usage=agent_usage
                )
                return visible_response(response)
            except Exception as exc:
                self._record_usage(
                    principal,
                    record,
                    runtime,
                    execution_id,
                    request_id,
                    time.monotonic() - started,
                )
                provider_error = normalize_provider_error(
                    exc, backend=record.backend, op="execute"
                )
                self.store.fail_execution(
                    execution_id,
                    json.dumps(
                        provider_error_payload(provider_error), sort_keys=True
                    ),
                    agent_usage=agent_usage,
                )
                if provider_error is exc:
                    raise
                raise provider_error from exc

    def _capabilities_for(
        self, backend: str, runtime: Any = None
    ) -> BackendCapabilities:
        normalized = backend.lower().strip()
        if runtime is not None:
            caps = getattr(runtime, "capabilities", None)
            if isinstance(caps, BackendCapabilities):
                return control_plane_capabilities(normalized, caps)
        client_cls = BACKENDS.get(normalized)
        if client_cls is not None:
            return control_plane_capabilities(
                normalized,
                get_backend_capabilities(client_cls, backend=normalized),
            )
        profile = self._router.profiles.get(normalized)
        if profile is not None:
            pc = profile.capabilities
            raw_kinds = pc.get("snapshot_kinds")
            kinds = (
                frozenset(raw_kinds)
                if isinstance(raw_kinds, (frozenset, set, list, tuple))
                else frozenset()
            )
            fs_default = bool(pc.get("sandbox_copy")) or bool(
                pc.get("snapshots")
            )
            return BackendCapabilities(
                snapshot_kinds=kinds,
                filesystem_snapshot=bool(
                    pc.get("filesystem_snapshot", fs_default)
                ),
                memory_snapshot=bool(pc.get("memory_snapshot", False)),
                suspend_resume=bool(
                    pc.get("suspend_resume", pc.get("suspend_wake", False))
                ),
                sandbox_copy=bool(pc.get("sandbox_copy", False)),
            )
        return get_backend_capabilities(None, backend=normalized)

    def _require_capability(
        self,
        backend: str,
        capability: str,
        *,
        op: str,
        runtime: Any = None,
    ) -> None:
        caps = self._capabilities_for(backend, runtime=runtime)
        if not getattr(caps, capability, False):
            raise CapabilityNotSupportedError(
                f"Backend '{backend}' does not support {capability}.",
                capability=capability,
                backend=backend,
                op=op,
            )

    def _call_runtime(
        self,
        principal: Principal,
        sandbox_id: str,
        *,
        scope: str,
        op: str,
        method: str,
        args: tuple = (),
        allowed_statuses: tuple[str, ...] = ("running",),
    ) -> Any:
        """Run one session operation on a sandbox, metered as use.

        The call counts as sandbox activity for its whole duration and records
        its runtime like an execution. A backend without *method* reports the
        operation as unsupported.
        """
        self.require(principal, scope)
        record = self.store.get_sandbox(principal.organization_id, sandbox_id)
        if record.status not in allowed_statuses:
            raise ConflictError(f"sandbox is {record.status}")
        if (
            op == "expose_port"
            and record.backend in _PROVIDER_KEY_PORT_BACKENDS
        ):
            raise FeatureNotSupportedError(
                "This backend authenticates exposed ports with the service's "
                "provider credential, which is never returned to a caller.",
                backend=record.backend,
                op=op,
            )
        with self._sandbox_activity(sandbox_id):
            with self._lifecycle_lock(sandbox_id):
                runtime = self._resolve_runtime(
                    principal,
                    sandbox_id,
                    scope=scope,
                    allowed_statuses=allowed_statuses,
                )
            started = time.monotonic()
            try:
                call = getattr(runtime, method, None)
                if call is None:
                    raise FeatureNotSupportedError(
                        f"Backend does not support {op}",
                        backend=record.backend,
                        op=op,
                    )
                return call(*args)
            except Exception as exc:
                provider_error = normalize_provider_error(
                    exc, backend=record.backend, op=op
                )
                if provider_error is exc:
                    raise
                raise provider_error from exc
            finally:
                self._record_usage(
                    principal,
                    record,
                    runtime,
                    None,
                    f"op_{uuid.uuid4().hex}",
                    time.monotonic() - started,
                )

    def list_files(
        self, principal: Principal, sandbox_id: str, path: str = "/"
    ) -> list[dict]:
        files = self._call_runtime(
            principal,
            sandbox_id,
            scope="sandboxes:execute",
            op="list_files",
            method="list_files",
            args=(path,),
        )
        return [asdict(item) for item in files]

    def _listed_file_size(
        self, principal: Principal, sandbox_id: str, path: str
    ) -> int | None:
        """Return the size the backend lists for a file, when it lists one."""
        try:
            entries = self.list_files(
                principal, sandbox_id, posixpath.dirname(path) or "."
            )
        except SandboxError:
            return None
        name = posixpath.basename(path)
        for entry in entries:
            if (
                not entry["is_dir"]
                and posixpath.basename(entry["path"]) == name
                and isinstance(entry["size"], int)
            ):
                return entry["size"]
        return None

    def read_file(
        self,
        principal: Principal,
        sandbox_id: str,
        path: str,
        *,
        max_bytes: int | None = None,
    ) -> bytes:
        """Read a whole file, refusing one larger than *max_bytes*.

        Sessions return a file in one piece, so the size is checked from a
        directory listing first and the file is not fetched when the backend
        reports it as too large. A backend that lists no size is only caught
        after the read.
        """
        if max_bytes is not None:
            size = self._listed_file_size(principal, sandbox_id, path)
            if size is not None and size > max_bytes:
                raise FileTooLargeError(path)
        content = self._call_runtime(
            principal,
            sandbox_id,
            scope="sandboxes:execute",
            op="read_file",
            method="read_file",
            args=(path,),
        )
        content = content if isinstance(content, bytes) else content.encode()
        if max_bytes is not None and len(content) > max_bytes:
            raise FileTooLargeError(path)
        return content

    def write_file(
        self, principal: Principal, sandbox_id: str, path: str, content: bytes
    ) -> None:
        self._call_runtime(
            principal,
            sandbox_id,
            scope="sandboxes:execute",
            op="write_file",
            method="write_file",
            args=(path, content),
        )

    def _require_transfer_store(self) -> Any:
        if self.file_set_service is not None:
            return self.file_set_service.repository
        if self._transfer_store is not None:
            return self._transfer_store
        raise FeatureNotSupportedError(
            "Durable import transfer storage is not configured for this "
            "database backend; supply file_set_service or transfer_store.",
            op="import_file",
            context={"http_status": 501},
        )

    def _save_import_transfer(self, record: ImportTransferRecord) -> None:
        self._require_transfer_store().create_transfer(record)

    def _load_import_transfer(
        self, organization_id: str, sandbox_id: str, transfer_id: str
    ) -> ImportTransferRecord:
        return self._require_transfer_store().get_transfer(
            organization_id, sandbox_id, transfer_id
        )

    def _set_import_transfer_state(
        self,
        organization_id: str,
        sandbox_id: str,
        transfer_id: str,
        state: str,
    ) -> None:
        self._require_transfer_store().update_transfer_state(
            organization_id, sandbox_id, transfer_id, state
        )

    @staticmethod
    def _allowlist_permits_host(
        network: dict[str, Any], host: str | None
    ) -> bool:
        if not host:
            return False
        target = host.lower().rstrip(".")
        for raw_domain in network.get("domains") or ():
            if not isinstance(raw_domain, str) or not raw_domain.strip():
                continue
            domain = raw_domain.strip().lower().rstrip(".")
            if domain == target:
                return True
            if domain.startswith("*.") and target.endswith(domain[1:]):
                return True
            if domain.startswith(".") and target.endswith(domain):
                return True
        try:
            addr = ipaddress.ip_address(target)
        except ValueError:
            return False
        for raw_cidr in network.get("cidrs") or ():
            if not isinstance(raw_cidr, str):
                continue
            try:
                if addr in ipaddress.ip_network(raw_cidr, strict=False):
                    return True
            except ValueError:
                continue
        return False

    def _object_store_host(self, url: str | None = None) -> str | None:
        if url is not None:
            parsed = urlsplit(url).hostname
            if parsed:
                return parsed
        host = getattr(self.object_store, "endpoint_host", None)
        return host if isinstance(host, str) and host else None

    def can_signed_url_transfer(
        self,
        record: SandboxRecord,
        runtime: Any | None = None,
        *,
        target_url: str | None = None,
    ) -> tuple[bool, str | None]:
        """Return ``(allowed, reason)`` for signed-URL transfer on *record*."""
        if self.object_store is None:
            return (False, "Object storage is not configured.")
        caps = getattr(runtime, "capabilities", None)
        if caps is None:
            backend_cls = BACKENDS.get(record.backend)
            caps = getattr(backend_cls, "capabilities", None)
        if caps is None or not caps.commands or not caps.signed_url_transfer:
            return (
                False,
                f"Backend '{record.backend}' does not support signed-URL "
                "file transfer.",
            )
        if record.config.get("allow_internet") is False:
            return (False, "Sandbox does not allow outbound network access.")
        network = record.config.get("network")
        if isinstance(network, dict):
            mode = network.get("mode")
            if mode == "none":
                return (
                    False,
                    "Sandbox does not allow outbound network access.",
                )
            if mode == "allowlist":
                host = self._object_store_host(target_url)
                if not self._allowlist_permits_host(network, host):
                    return (
                        False,
                        "Sandbox network allowlist does not permit access to "
                        "the object-store host.",
                    )
        return (True, None)

    def effective_capabilities(
        self,
        backend: str,
        *,
        allow_internet: bool = True,
        network: NetworkPolicy | dict[str, Any] | None = None,
    ) -> Any:
        """Return ``BackendCapabilities`` adjusted for object store & network."""
        backend_cls = BACKENDS.get(backend)
        if backend_cls is None:
            raise ValueError(f"Unknown backend: {backend}")
        caps = backend_cls.capabilities
        egress_ok = allow_internet
        if egress_ok and network is not None:
            net_dict = (
                asdict(network)
                if isinstance(network, NetworkPolicy)
                else network
            )
            mode = net_dict.get("mode")
            if mode == "none":
                egress_ok = False
            elif mode == "allowlist":
                egress_ok = self._allowlist_permits_host(
                    net_dict, self._object_store_host()
                )
        supported = bool(
            self.object_store is not None
            and caps.commands
            and caps.signed_url_transfer
            and egress_ok
        )
        return replace(caps, signed_url_transfer=supported)

    def _require_transfer_allowed(
        self, principal: Principal, sandbox_id: str, *, op: str
    ) -> SandboxRecord:
        self.require(principal, "sandboxes:execute")
        if self.object_store is None:
            raise FeatureNotSupportedError(
                "Object storage is not configured.", op=op
            )
        record = self.store.get_sandbox(principal.organization_id, sandbox_id)
        if record.status != "running":
            raise ConflictError(f"sandbox is {record.status}")
        with self._lifecycle_lock(sandbox_id):
            runtime = self._runtimes.get(sandbox_id)
        allowed, reason = self.can_signed_url_transfer(record, runtime)
        if not allowed:
            raise FeatureNotSupportedError(
                reason or "Signed-URL file transfer is not supported.",
                backend=record.backend,
                op=op,
            )
        return record

    def _ensure_sandbox_still_running(
        self, organization_id: str, sandbox_id: str
    ) -> SandboxRecord:
        record = self.store.get_sandbox(organization_id, sandbox_id)
        if record.status != "running":
            raise ConflictError(
                f"Sandbox was terminated mid-transfer (status={record.status})."
            )
        return record

    @staticmethod
    def _parse_transfer_output(result: Any, *, op: str, backend: str) -> dict:
        exit_code = getattr(result, "exit_code", 1)
        stdout = (getattr(result, "stdout", "") or "").strip()
        stderr = (getattr(result, "stderr", "") or "").lower()
        if exit_code == 127 or (
            exit_code != 0
            and "python3" in stderr
            and ("not found" in stderr or "no such file" in stderr)
        ):
            raise FeatureNotSupportedError(
                "Sandbox image does not have python3 installed (required for "
                "signed-URL file transfer).",
                backend=backend,
                op=op,
            )
        if exit_code != 0 or not stdout:
            raise SandboxExecutionError(
                f"Sandbox {op} command failed.",
                backend=backend,
                op=op,
            )
        last_line = stdout.splitlines()[-1]
        try:
            parsed = json.loads(last_line)
        except ValueError as exc:
            raise SandboxExecutionError(
                f"Sandbox {op} returned invalid output.",
                backend=backend,
                op=op,
            ) from exc
        if not isinstance(parsed, dict):
            raise SandboxExecutionError(
                f"Sandbox {op} returned invalid output.",
                backend=backend,
                op=op,
            )
        return parsed

    def export_sandbox_file(
        self,
        principal: Principal,
        sandbox_id: str,
        path: str,
        *,
        archive: bool = False,
        max_bytes: int | None = None,
        expires_in_secs: int = 900,
    ) -> dict[str, Any]:
        """Export a file or directory from a sandbox to managed object storage."""
        if not isinstance(path, str) or not path or "\x00" in path:
            raise ValueError("Invalid sandbox path.")
        record = self._require_transfer_allowed(
            principal, sandbox_id, op="export_file"
        )
        assert self.object_store is not None
        effective_max = self.max_transfer_bytes
        if max_bytes is not None:
            effective_max = min(effective_max, max_bytes)
        prep_cfg = base64.b64encode(
            json.dumps(
                {"archive": archive, "max_bytes": effective_max},
                separators=(",", ":"),
            ).encode("utf-8")
        ).decode("ascii")
        prep_res = self._call_runtime(
            principal,
            sandbox_id,
            scope="sandboxes:execute",
            op="export_file",
            method="execute_command",
            args=("python3", ["-c", EXPORT_PREPARE_SCRIPT, path, prep_cfg]),
        )
        prep = self._parse_transfer_output(
            prep_res, op="export_file", backend=record.backend
        )
        err = prep.get("error")
        if err == "not_found":
            raise NotFoundError(f"Path not found in sandbox: {path}")
        if err == "too_large":
            raise FileTooLargeError(path)
        if err is not None:
            raise SandboxExecutionError(
                f"Failed to prepare export: {prep.get('detail') or err}",
                backend=record.backend,
                op="export_file",
            )
        size_bytes = int(prep["size_bytes"])
        if size_bytes > effective_max:
            raise FileTooLargeError(path)
        sha256_hex = validate_sha256_hex(str(prep["sha256"]))
        is_archive = bool(prep["is_archive"])
        upload_path = str(prep["upload_path"])
        cleanup = bool(prep.get("cleanup"))

        self._ensure_sandbox_still_running(
            principal.organization_id, sandbox_id
        )
        transfer_id = f"exp_{uuid.uuid4().hex}"
        suffix = ".tar.gz" if is_archive else ""
        object_key = org_key(
            principal.organization_id,
            "sandboxes",
            sandbox_id,
            "exports",
            f"{transfer_id}{suffix}",
        )
        content_type = (
            "application/gzip" if is_archive else "application/octet-stream"
        )
        signed_upload = self.object_store.sign_upload_url(
            object_key,
            content_length=size_bytes,
            sha256_hex=sha256_hex,
            expires_in_secs=min(expires_in_secs, 900),
            content_type=content_type,
        )
        with self._lifecycle_lock(sandbox_id):
            runtime = self._runtimes.get(sandbox_id)
        allowed, reason = self.can_signed_url_transfer(
            record, runtime, target_url=signed_upload.url
        )
        if not allowed:
            raise FeatureNotSupportedError(
                reason or "Signed-URL file transfer is not supported.",
                backend=record.backend,
                op="export_file",
            )
        upload_cfg = base64.b64encode(
            json.dumps(
                {
                    "upload_path": upload_path,
                    "url": signed_upload.url,
                    "headers": dict(signed_upload.headers),
                    "cleanup": cleanup,
                    "expected_size": size_bytes,
                },
                separators=(",", ":"),
            ).encode("utf-8")
        ).decode("ascii")
        try:
            up_res = self._call_runtime(
                principal,
                sandbox_id,
                scope="sandboxes:execute",
                op="export_file",
                method="execute_command",
                args=("python3", ["-c", EXPORT_UPLOAD_SCRIPT, upload_cfg]),
            )
        except Exception:
            self.object_store.delete(object_key)
            self._ensure_sandbox_still_running(
                principal.organization_id, sandbox_id
            )
            raise
        try:
            self._ensure_sandbox_still_running(
                principal.organization_id, sandbox_id
            )
        except Exception:
            self.object_store.delete(object_key)
            raise
        up = self._parse_transfer_output(
            up_res, op="export_file", backend=record.backend
        )
        if up.get("error") == "size_changed":
            self.object_store.delete(object_key)
            raise ConflictError("Exported file changed during upload.")
        if not up.get("ok"):
            self.object_store.delete(object_key)
            raise SandboxExecutionError(
                f"Sandbox export upload failed: "
                f"{up.get('detail') or up.get('error')}",
                backend=record.backend,
                op="export_file",
            )
        sent_sha = up.get("sha256")
        sent_size = up.get("size_bytes")
        if (sent_sha is not None and str(sent_sha).lower() != sha256_hex) or (
            sent_size is not None and int(sent_size) != size_bytes
        ):
            self.object_store.delete(object_key)
            raise ConflictError("Exported file changed during upload.")
        try:
            stat = self.object_store.stat(object_key)
            actual_sha = (
                read_object_sha256(self.object_store, object_key, stat)
                if stat is not None
                else None
            )
        except Exception:
            try:
                self.object_store.delete(object_key)
            except Exception:
                pass
            raise
        if (
            stat is None
            or stat.size_bytes != size_bytes
            or actual_sha is None
            or actual_sha.lower() != sha256_hex
        ):
            self.object_store.delete(object_key)
            raise ConflictError("Exported object failed integrity check.")
        download_url = self.object_store.sign_download_url(
            object_key, expires_in_secs=expires_in_secs
        )
        return {
            "transfer_id": transfer_id,
            "path": path,
            "is_archive": is_archive,
            "size_bytes": size_bytes,
            "sha256": sha256_hex,
            "download_url": download_url,
            "expires_in_secs": expires_in_secs,
        }

    def initiate_sandbox_file_import(
        self,
        principal: Principal,
        sandbox_id: str,
        *,
        path: str,
        size_bytes: int,
        sha256: str,
        is_archive: bool = False,
        content_type: str = "application/octet-stream",
        expires_in_secs: int = 900,
    ) -> dict[str, Any]:
        """Issue a signed upload URL and transfer ID for importing into a sandbox."""
        if not isinstance(path, str) or not path or "\x00" in path:
            raise ValueError("Invalid sandbox path.")
        if size_bytes > self.max_transfer_bytes:
            raise FileTooLargeError(path)
        digest = validate_sha256_hex(sha256)
        self._require_transfer_allowed(principal, sandbox_id, op="import_file")
        self._require_transfer_store()
        assert self.object_store is not None
        now = self._now().timestamp()
        transfer_id = f"imp_{uuid.uuid4().hex}"
        object_key = org_key(
            principal.organization_id,
            "sandboxes",
            sandbox_id,
            "imports",
            transfer_id,
        )
        signed = self.object_store.sign_upload_url(
            object_key,
            content_length=size_bytes,
            sha256_hex=digest,
            expires_in_secs=expires_in_secs,
            content_type=content_type,
        )
        self._save_import_transfer(
            ImportTransferRecord(
                id=transfer_id,
                organization_id=principal.organization_id,
                sandbox_id=sandbox_id,
                object_key=object_key,
                target_path=path,
                size_bytes=size_bytes,
                sha256=digest,
                is_archive=is_archive,
                content_type=content_type,
                state="pending",
                created_at=now,
                expires_at=now + expires_in_secs,
            )
        )
        return {
            "transfer_id": transfer_id,
            "path": path,
            "is_archive": is_archive,
            "size_bytes": size_bytes,
            "sha256": digest,
            "upload_url": signed.url,
            "upload_method": signed.method,
            "upload_headers": dict(signed.headers),
            "expires_at": signed.expires_at,
        }

    def apply_sandbox_file_import(
        self, principal: Principal, sandbox_id: str, transfer_id: str
    ) -> dict[str, Any]:
        """Download a previously uploaded object into the sandbox and verify it."""
        record = self._require_transfer_allowed(
            principal, sandbox_id, op="import_file"
        )
        assert self.object_store is not None
        transfer = self._load_import_transfer(
            principal.organization_id, sandbox_id, transfer_id
        )
        if transfer.state == "applied":
            raise ConflictError("Import transfer has already been applied.")
        now = self._now().timestamp()
        if transfer.state == "expired" or transfer.expires_at <= now:
            self._set_import_transfer_state(
                principal.organization_id, sandbox_id, transfer_id, "expired"
            )
            raise ConflictError("Import transfer has expired.")
        stat = self.object_store.stat(transfer.object_key)
        if stat is None:
            raise ConflictError("Import object has not been uploaded yet.")
        if stat.size_bytes != transfer.size_bytes:
            raise ConflictError("Import object size does not match transfer.")
        actual_sha = read_object_sha256(
            self.object_store, transfer.object_key, stat
        )
        if actual_sha is None or actual_sha.lower() != transfer.sha256:
            raise ConflictError(
                "Import object SHA-256 does not match transfer."
            )
        download_url = self.object_store.sign_download_url(
            transfer.object_key, expires_in_secs=300
        )
        with self._lifecycle_lock(sandbox_id):
            runtime = self._runtimes.get(sandbox_id)
        allowed, reason = self.can_signed_url_transfer(
            record, runtime, target_url=download_url
        )
        if not allowed:
            raise FeatureNotSupportedError(
                reason or "Signed-URL file transfer is not supported.",
                backend=record.backend,
                op="import_file",
            )
        cfg = base64.b64encode(
            json.dumps(
                {
                    "url": download_url,
                    "size_bytes": transfer.size_bytes,
                    "sha256": transfer.sha256,
                    "is_archive": transfer.is_archive,
                    "max_unpacked_bytes": self.max_transfer_bytes,
                },
                separators=(",", ":"),
            ).encode("utf-8")
        ).decode("ascii")
        try:
            res = self._call_runtime(
                principal,
                sandbox_id,
                scope="sandboxes:execute",
                op="import_file",
                method="execute_command",
                args=(
                    "python3",
                    ["-c", IMPORT_APPLY_SCRIPT, transfer.target_path, cfg],
                ),
            )
        except Exception:
            self._ensure_sandbox_still_running(
                principal.organization_id, sandbox_id
            )
            raise
        self._ensure_sandbox_still_running(
            principal.organization_id, sandbox_id
        )
        parsed = self._parse_transfer_output(
            res, op="import_file", backend=record.backend
        )
        err = parsed.get("error")
        if err == "archive_too_large":
            raise FileTooLargeError(
                transfer.target_path, max_bytes=self.max_transfer_bytes
            )
        if err in {
            "size_mismatch",
            "sha256_mismatch",
            "unsafe_archive_path",
            "unsafe_archive_link",
            "target_is_directory",
            "target_is_symlink",
            "unsafe_target",
        }:
            raise ConflictError(f"Sandbox import rejected: {err}")
        if not parsed.get("ok"):
            raise SandboxExecutionError(
                f"Sandbox import failed: {parsed.get('detail') or err}",
                backend=record.backend,
                op="import_file",
            )
        self._set_import_transfer_state(
            principal.organization_id, sandbox_id, transfer_id, "applied"
        )
        return {
            "transfer_id": transfer_id,
            "path": transfer.target_path,
            "is_archive": transfer.is_archive,
            "size_bytes": transfer.size_bytes,
            "sha256": transfer.sha256,
            "state": "applied",
        }

    def snapshot_sandbox(
        self,
        principal: Principal,
        sandbox_id: str,
        kind: str | None = None,
        *,
        memory: bool | None = None,
    ) -> dict:
        """Save the sandbox's state and return the provider's snapshot info."""
        self.require(principal, "sandboxes:snapshot")
        if memory is not None:
            resolved = "memory" if memory else "filesystem"
            if kind is not None and kind != resolved:
                raise ValueError(
                    f"conflicting snapshot options: kind={kind!r} and "
                    f"memory={memory!r}"
                )
            kind = resolved
        # Read before the provider call: nothing between the snapshot and its
        # ownership record can then fail without naming the snapshot.
        record = self.store.get_sandbox(principal.organization_id, sandbox_id)
        with self._runtime_lock:
            runtime = self._runtimes.get(sandbox_id)
        caps = self._capabilities_for(record.backend, runtime=runtime)
        if kind == "memory":
            if not caps.memory_snapshot:
                raise CapabilityNotSupportedError(
                    f"Backend '{record.backend}' does not support "
                    "memory_snapshot.",
                    capability="memory_snapshot",
                    backend=record.backend,
                    op="snapshot",
                )
        elif kind == "filesystem":
            if not caps.filesystem_snapshot:
                raise CapabilityNotSupportedError(
                    f"Backend '{record.backend}' does not support "
                    "filesystem_snapshot.",
                    capability="filesystem_snapshot",
                    backend=record.backend,
                    op="snapshot",
                )
        elif not (caps.filesystem_snapshot or caps.memory_snapshot):
            raise CapabilityNotSupportedError(
                f"Backend '{record.backend}' does not support "
                "filesystem_snapshot.",
                capability="filesystem_snapshot",
                backend=record.backend,
                op="snapshot",
            )
        snapshot = self._call_runtime(
            principal,
            sandbox_id,
            scope="sandboxes:snapshot",
            op="snapshot",
            method="snapshot",
            args=() if kind is None else (kind,),
        )
        # Ownership is what later lets this organization, and no other,
        # create a sandbox from the snapshot.
        try:
            self.store.record_snapshot(
                principal.organization_id,
                backend=record.backend,
                snapshot_id=str(snapshot.snapshot_id),
                sandbox_id=sandbox_id,
                kind=snapshot.kind,
                created_at=self._now().isoformat(),
            )
        except ConflictError:
            raise
        except Exception:
            # A failed write can still have committed. Only a snapshot the
            # store confirms nobody owns is deleted; where the backend cannot,
            # or the store cannot say, the error names it instead, so it can
            # be recorded or deleted rather than lost.
            try:
                owner = self.store.snapshot_owner(
                    record.backend, str(snapshot.snapshot_id)
                )
            except Exception:
                owner, deleted = None, False
            else:
                deleted = owner is None and self._delete_unrecorded_snapshot(
                    sandbox_id, str(snapshot.snapshot_id)
                )
            if owner == principal.organization_id:
                # Recorded after all: the snapshot is the caller's.
                result = asdict(snapshot)
                result["details"] = redact_payload(result.get("details") or {})
                return result
            raise SandboxExecutionError(
                "Snapshot was created but its ownership was not recorded.",
                backend=record.backend,
                op="snapshot",
                outcome=ErrorOutcome.FAILED
                if deleted
                else ErrorOutcome.UNKNOWN,
                context={
                    "provider_resource_id": str(snapshot.snapshot_id),
                    "cleanup_status": "deleted" if deleted else "unknown",
                },
            ) from None
        result = asdict(snapshot)
        result["details"] = redact_payload(result.get("details") or {})
        return result

    def copy_sandbox(
        self,
        principal: Principal,
        sandbox_id: str,
        *,
        labels: dict[str, str] | None = None,
        timeout_secs: int | None = None,
        idle_timeout_secs: int | None = None,
        kind: str | None = None,
        idempotency_key: str | None = None,
        approval: CreateApproval | None = None,
        raw_body: bytes | None = None,
    ) -> SandboxRecord:
        """Copy a running sandbox via snapshot + restore under org limits."""
        self.require(principal, "sandboxes:create")
        self.require(principal, "sandboxes:snapshot")
        source = self.store.get_sandbox(principal.organization_id, sandbox_id)
        if source.status != "running":
            raise ConflictError(f"sandbox is {source.status}")
        caps = self._backend_capabilities_dict(source.backend)
        if not caps.get("sandbox_copy", False):
            raise FeatureNotSupportedError(
                "Backend does not support copying sandboxes.",
                backend=source.backend,
                op="copy",
            )
        effective_kind = kind
        if kind is not None:
            raw_kinds = caps.get("snapshot_kinds")
            if raw_kinds is None:
                client_cls = BACKENDS.get(source.backend)
                raw_kinds = (
                    get_backend_capabilities(
                        client_cls, backend=source.backend
                    ).snapshot_kinds
                    if client_cls is not None
                    else frozenset()
                )
            supported_kinds = set(raw_kinds)
            if supported_kinds:
                if kind not in supported_kinds:
                    raise FeatureNotSupportedError(
                        f"Backend does not support {kind!r} snapshots.",
                        backend=source.backend,
                        op="copy",
                    )
            elif kind == "filesystem":
                # Filesystem-only adapters (such as Modal, boxd, and Maritime)
                # expose a no-argument snapshot() method.
                effective_kind = None
            else:
                raise FeatureNotSupportedError(
                    f"Backend does not support {kind!r} snapshots.",
                    backend=source.backend,
                    op="copy",
                )
        snap = self.snapshot_sandbox(principal, sandbox_id, kind=effective_kind)
        snapshot_id = str(snap["snapshot_id"])
        copy_config: dict[str, Any] = {}
        for key, value in (source.config or {}).items():
            if key in _COPY_EXCLUDED_CONFIG_KEYS or (
                key not in _SANDBOX_CONFIG_FIELDS
            ):
                continue
            if key == "network" and isinstance(value, dict):
                copy_config["network"] = NetworkPolicy(**value)
            else:
                copy_config[key] = value
        if "network" in copy_config:
            copy_config.pop("allow_internet", None)
            copy_config.pop("allowed_hosts", None)
        copy_config["snapshot_id"] = snapshot_id
        if timeout_secs is not None:
            copy_config["timeout_secs"] = timeout_secs
        if idle_timeout_secs is not None:
            copy_config["idle_timeout_secs"] = idle_timeout_secs
        merged_labels = dict(source.labels)
        if labels is not None:
            merged_labels.update(labels)
        try:
            return self.create_sandbox(
                principal,
                source.backend,
                copy_config,
                idempotency_key=idempotency_key,
                labels=merged_labels or None,
                approval=approval,
                raw_body=raw_body,
            )
        except Exception:
            self._delete_unrecorded_snapshot(sandbox_id, snapshot_id)
            raise

    def _delete_unrecorded_snapshot(
        self, sandbox_id: str, snapshot_id: str
    ) -> bool:
        """Best-effort removal of a snapshot nobody owns; True when deleted."""
        with self._runtime_lock:
            runtime = self._runtimes.get(sandbox_id)
        deleter = getattr(runtime, "delete_snapshot", None)
        if deleter is None:
            return False
        try:
            deleter(snapshot_id)
        except Exception:
            return False
        return True

    def list_snapshots(self, principal: Principal) -> list[dict]:
        """List the snapshots this organization took through the service."""
        self.require(principal, "sandboxes:read")
        return self.store.list_snapshots(principal.organization_id)

    def delete_snapshot(
        self,
        principal: Principal,
        snapshot_id: str,
        *,
        backend: str | None = None,
    ) -> dict:
        """Delete an organization-owned snapshot and its ownership record."""
        self.require(principal, "sandboxes:snapshot")
        record = self.store.get_snapshot(
            principal.organization_id, snapshot_id, backend=backend
        )
        if record is None:
            raise NotFoundError("snapshot not found")
        deleter = self._provider_snapshot_deleters.get(record["backend"])
        if deleter is not None:
            try:
                deleter(snapshot_id)
            except SandboxNotFoundError as exc:
                if exc.outcome is not ErrorOutcome.FAILED:
                    raise
        else:
            if not self._delete_unrecorded_snapshot(
                record["sandbox_id"], snapshot_id
            ):
                raise SandboxExecutionError(
                    "Failed to delete snapshot from provider; ownership record retained.",
                    backend=record["backend"],
                    op="delete_snapshot",
                    outcome=ErrorOutcome.UNKNOWN,
                )
        deleted = self.store.delete_snapshot(
            principal.organization_id,
            snapshot_id,
            backend=record["backend"],
        )
        if deleted is None:
            raise NotFoundError("snapshot not found")
        return {**deleted, "deleted": True}

    def run_storage_reap_once(
        self, *, dry_run: bool = True
    ) -> StorageReapReport:
        """Run one pass of the configured storage reaper (or an empty one)."""
        deleters = {
            backend: (lambda candidate, fn=fn: fn(candidate.resource_id))
            for backend, fn in self._provider_snapshot_deleters.items()
        }
        reaper = self._storage_reaper or StorageReaper(
            self.store,
            deleters=deleters,
            referenced_ids=self._active_snapshot_pins,
            lock_snapshot=lambda b, s: self.lock_snapshot(b, s, blocking=False),
            lease_coordinator=self._lease_coordinator,
            owner_id=self._supervisor_owner,
            now=self._now,
        )
        return reaper.run_once(dry_run=dry_run)

    def _require_snapshot_access(
        self, principal: Principal, backend: str, snapshot_id: object
    ) -> None:
        """Allow a create from the organization's own recorded snapshot only.

        Another organization's snapshot and an unknown one look the same to
        the caller, so the response does not reveal which IDs exist.
        """
        owner = self.store.snapshot_owner(backend, str(snapshot_id))
        if owner == principal.organization_id:
            return
        if owner is None and self._allow_unrecorded_snapshots:
            return
        raise NotFoundError("snapshot not found")

    def suspend_sandbox(
        self, principal: Principal, sandbox_id: str
    ) -> SandboxRecord:
        self.require(principal, "sandboxes:execute")
        record = self.store.get_sandbox(principal.organization_id, sandbox_id)
        if record.status != "running":
            raise ConflictError(f"sandbox is {record.status}")
        with self._runtime_lock:
            runtime = self._runtimes.get(sandbox_id)
        self._require_capability(
            record.backend, "suspend_resume", op="suspend", runtime=runtime
        )
        self._call_runtime(
            principal,
            sandbox_id,
            scope="sandboxes:execute",
            op="suspend",
            method="suspend",
            allowed_statuses=("running",),
        )
        return self.store.mark_sandbox_suspended(
            principal.organization_id,
            sandbox_id,
            timestamp=self._now().isoformat(),
        )

    def wake_sandbox(
        self, principal: Principal, sandbox_id: str
    ) -> SandboxRecord:
        self.require(principal, "sandboxes:execute")
        record = self.store.get_sandbox(principal.organization_id, sandbox_id)
        with self._runtime_lock:
            runtime = self._runtimes.get(sandbox_id)
        if record.status not in {"running", "suspended"}:
            raise ConflictError(f"sandbox is {record.status}")
        self._require_capability(
            record.backend, "suspend_resume", op="resume", runtime=runtime
        )
        self._call_runtime(
            principal,
            sandbox_id,
            scope="sandboxes:execute",
            op="wake",
            method="wake",
            allowed_statuses=("running", "suspended"),
        )
        if record.status == "running":
            return self.store.get_sandbox(principal.organization_id, sandbox_id)
        return self.store.mark_sandbox_resumed(
            principal.organization_id,
            sandbox_id,
            timestamp=self._now().isoformat(),
        )

    def resume_sandbox(
        self, principal: Principal, sandbox_id: str
    ) -> SandboxRecord:
        """Resume a suspended sandbox (alias of :meth:`wake_sandbox`)."""
        return self.wake_sandbox(principal, sandbox_id)

    def expose_port(
        self, principal: Principal, sandbox_id: str, port: int
    ) -> dict:
        """Return a URL for *port* and the per-port headers it needs."""
        exposed = self._call_runtime(
            principal,
            sandbox_id,
            scope="sandboxes:network",
            op="expose_port",
            method="expose_port",
            args=(port,),
        )
        headers = dict(exposed.headers or {})
        if any(name.lower() in _ACCOUNT_CREDENTIAL_HEADERS for name in headers):
            backend = self.store.get_sandbox(
                principal.organization_id, sandbox_id
            ).backend
            raise FeatureNotSupportedError(
                "This backend authenticates exposed ports with an account "
                "credential, which is never returned to a caller.",
                backend=backend,
                op="expose_port",
            )
        return {"port": exposed.port, "url": exposed.url, "headers": headers}

    def destroy_sandbox(
        self,
        principal: Principal,
        sandbox_id: str,
        *,
        expected_version: int | None = None,
    ) -> SandboxRecord:
        self.require(principal, "sandboxes:terminate")
        self.store.get_sandbox(principal.organization_id, sandbox_id)
        with self._lifecycle_lock(sandbox_id):
            return self._destroy_sandbox(
                principal, sandbox_id, expected_version=expected_version
            )

    def _destroy_sandbox(
        self,
        principal: Principal,
        sandbox_id: str,
        *,
        expected_version: int | None,
    ) -> SandboxRecord:
        """Terminate while the caller holds this sandbox's lifecycle lock."""
        record = self.store.get_sandbox(principal.organization_id, sandbox_id)
        if record.status == "destroyed":
            return record
        terminator = self._provider_terminators.get(record.backend)
        with self._runtime_lock:
            runtime = self._runtimes.get(sandbox_id)
        if runtime is None and (
            terminator is None or record.provider_resource_id is None
        ):
            raise ConflictError(
                "sandbox runtime is not attached and provider termination "
                "is not configured"
            )
        stopping_at = self._now().isoformat()
        stopping = self.store.begin_termination(
            principal.organization_id,
            sandbox_id,
            timestamp=stopping_at,
            expected_version=expected_version,
        )
        with self._runtime_lock:
            if runtime is not None:
                self._runtimes.pop(sandbox_id, None)
            self._runtime_attachment_records.pop(sandbox_id, None)
        coordinator = self._attachment_coordinators.get(record.backend)
        if coordinator is not None:
            coordinator.forget(
                principal.organization_id,
                sandbox_id,
                release_transport=runtime is None,
            )
        try:
            if runtime is not None:
                _destroy_runtime(runtime, backend=record.backend)
            else:
                assert terminator is not None
                assert record.provider_resource_id is not None
                _invoke_terminator(
                    terminator,
                    principal.organization_id,
                    record.provider_resource_id,
                )
        except Exception as exc:
            failed_at = self._now().isoformat()
            provider_error = normalize_provider_error(
                exc, backend=record.backend, op="destroy"
            )
            self.store.fail_termination(
                sandbox_id,
                timestamp=failed_at,
                error=provider_error_payload(provider_error),
                expected_version=stopping.version,
            )
            self._record_lifecycle_estimate(
                self.store.get_sandbox_internal(sandbox_id),
                failed_at,
                observation_id=f"terminate-failed:{sandbox_id}",
            )
            if provider_error is exc:
                raise
            raise provider_error from exc
        finally:
            if runtime is not None:
                release_owned_transport(runtime)
        terminated_at = self._now().isoformat()
        terminator_api_key_id = (
            None
            if principal.api_key_id.startswith("tok:")
            else principal.api_key_id
        )
        self.store.mark_lifecycle(
            sandbox_id,
            "destroyed",
            terminated_at,
            actor_api_key_id=terminator_api_key_id,
            reason="operator",
        )
        record = self.store.get_sandbox(principal.organization_id, sandbox_id)
        self._record_lifecycle_estimate(
            record, terminated_at, observation_id=f"terminate:{sandbox_id}"
        )
        return self.store.get_sandbox(principal.organization_id, sandbox_id)

    def terminate_sandboxes_by_labels(
        self, principal: Principal, labels: dict[str, str]
    ) -> list[dict]:
        """Terminate the tenant's live sandboxes that carry all of *labels*.

        Each match goes through the single-sandbox termination path, so a
        provider failure is recorded exactly as it is for one delete. Already
        terminated sandboxes are not matched, which makes a repeat a no-op.
        """
        self.require(principal, "sandboxes:terminate")
        labels = validate_labels(labels, allow_reserved=True)
        if not labels:
            raise ValueError("a non-empty label selector is required")
        outcomes = []
        for record in self.store.list_sandboxes(
            principal.organization_id, labels=labels
        ):
            if record.status == "destroyed" or (
                record.status == "failed"
                and not self.store.resource_is_held(record.id)
            ):
                continue
            outcome: dict[str, Any] = {"id": record.id}
            try:
                with self._lifecycle_lock(record.id):
                    self._destroy_sandbox(
                        principal, record.id, expected_version=None
                    )
                outcome["outcome"] = "terminated"
            except ConflictError as exc:
                outcome["outcome"] = "conflict"
                outcome["error"] = {"code": "conflict", "message": str(exc)}
            except Exception as exc:
                outcome["outcome"] = "failed"
                outcome["error"] = provider_error_payload(
                    normalize_provider_error(
                        exc, backend=record.backend, op="destroy"
                    )
                )
            outcome["status"] = self.store.get_sandbox(
                principal.organization_id, record.id
            ).status
            self.record_audit(
                principal,
                action="sandbox.terminate",
                outcome={"terminated": "success", "conflict": "denied"}.get(
                    outcome["outcome"], "failure"
                ),
                resource_type="sandbox",
                resource_id=record.id,
                details={"selector": labels, "result": outcome["outcome"]},
            )
            outcomes.append(outcome)
        return outcomes

    def sandbox_detail(self, principal: Principal, sandbox_id: str) -> dict:
        self.require(principal, "sandboxes:read")
        self._accrue_active(principal)
        detail = self.store.sandbox_detail(
            principal.organization_id, sandbox_id
        )
        if principal.allows("usage:read"):
            runs = self.store.agent_runs(
                principal.organization_id, sandbox_id=sandbox_id
            )
            summary = empty_agent_summary()
            for run in runs:
                add_agent_usage(summary, run)
            detail.update(agent_usage=summary, agent_runs=runs)
            detail["resource_usage"] = self.resource_usage(
                principal, sandbox_id
            )
        else:
            detail.update(agent_usage=None, agent_runs=[])
            for execution in detail["executions"]:
                if execution["response"]:
                    execution["response"].pop("agent_usage", None)
        return detail

    def resource_usage(self, principal: Principal, sandbox_id: str) -> dict:
        """Read sampled resource history without executing provider commands."""
        self.require(principal, "sandboxes:read")
        self.require(principal, "usage:read")
        record = self.store.get_sandbox(principal.organization_id, sandbox_id)
        samples = self.store.resource_samples(
            principal.organization_id, sandbox_id
        )
        cutoff = self._now() - timedelta(hours=1)
        samples = [
            s
            for s in samples
            if datetime.fromisoformat(s["collected_at"]) >= cutoff
        ]
        latest = samples[-1] if samples else None
        with self._runtime_lock:
            attached = sandbox_id in self._runtimes
        if record.status != "running":
            status = "stopped"
        elif self._resource_monitor.interval <= 0:
            status = "disabled"
        elif not attached:
            status = "unavailable"
        elif latest is None:
            status = "waiting"
        elif (
            self._now() - datetime.fromisoformat(latest["collected_at"])
        ).total_seconds() > STALE_SECONDS:
            status = "stale"
        else:
            status = latest["status"]
        return {
            "status": status,
            "samples": samples,
            "interval_seconds": self._resource_monitor.interval,
            "stale_after_seconds": STALE_SECONDS,
            "window_seconds": 3600,
        }

    def _resource_targets(self) -> list:
        now = self._now()
        if (
            self._resource_pruned_at is None
            or now - self._resource_pruned_at >= timedelta(hours=1)
        ):
            self.store.prune_resource_samples(
                (now - timedelta(hours=24)).isoformat()
            )
            self._resource_pruned_at = now
        with self._runtime_lock:
            runtimes = list(self._runtimes.items())
            attachments = dict(self._runtime_attachment_records)
        targets = []
        for sandbox_id, runtime in runtimes:
            record = self.store.get_sandbox_internal(sandbox_id)
            if record.status != "running":
                continue
            if record.backend in self._attachment_backends:
                local = attachments.get(sandbox_id)
                if local is None:
                    continue
                try:
                    with (
                        self.store.attachment_repository.transaction() as connection
                    ):
                        self._validate_local_attachment(
                            connection,
                            record.organization_id,
                            sandbox_id,
                            local,
                        )
                except Exception:
                    # Sampling never reconnects or revives an invalidated handle.
                    continue
            targets.append((record, runtime))
        return targets

    def get_policy(self, principal: Principal) -> OrganizationPolicy:
        self.require(principal, "policies:read")
        return self.store.get_policy(principal.organization_id)

    _UNSET: Any = object()

    def set_policy(
        self,
        principal: Principal,
        *,
        max_concurrent_sandboxes: int | None,
        hourly_spend_limit_usd: Decimal | None,
        daily_spend_limit_usd: Decimal | None,
        allowed_backends: Iterable[str] | None,
        allowed_gpu_types: Iterable[str] | None,
        max_sandbox_lifetime_secs: int | None,
        create_approval_mode: str | None = None,
        max_concurrent_jobs: Any = _UNSET,
        max_concurrent_job_gpus: Any = _UNSET,
        max_job_spend_hourly_usd: Any = _UNSET,
        max_job_spend_daily_usd: Any = _UNSET,
        preserve_omitted_fields: frozenset[str] = frozenset(),
    ) -> OrganizationPolicy:
        self.require(principal, "policies:write")
        update_approval_mode = (
            create_approval_mode is not None
            and "create_approval_mode" not in preserve_omitted_fields
        )
        if update_approval_mode and (
            create_approval_mode not in CREATE_APPROVAL_MODES
        ):
            raise ValueError(
                "create_approval_mode must be one of: ignored, accepted, required"
            )
        update_max_concurrent_jobs = (
            max_concurrent_jobs is not self._UNSET
            and "max_concurrent_jobs" not in preserve_omitted_fields
        )
        update_max_concurrent_job_gpus = (
            max_concurrent_job_gpus is not self._UNSET
            and "max_concurrent_job_gpus" not in preserve_omitted_fields
        )
        update_max_job_spend_hourly_usd = (
            max_job_spend_hourly_usd is not self._UNSET
            and "max_job_spend_hourly_usd" not in preserve_omitted_fields
        )
        update_max_job_spend_daily_usd = (
            max_job_spend_daily_usd is not self._UNSET
            and "max_job_spend_daily_usd" not in preserve_omitted_fields
        )
        for name, should_update, value in (
            (
                "max_concurrent_jobs",
                update_max_concurrent_jobs,
                max_concurrent_jobs,
            ),
            (
                "max_concurrent_job_gpus",
                update_max_concurrent_job_gpus,
                max_concurrent_job_gpus,
            ),
        ):
            if should_update and value is not None:
                if (
                    isinstance(value, bool)
                    or not isinstance(value, int)
                    or not 0 <= value <= 2_147_483_647
                ):
                    raise ValueError(
                        f"{name} must be an integer between 0 and 2147483647"
                    )
        for name, should_update, value in (
            (
                "max_job_spend_hourly_usd",
                update_max_job_spend_hourly_usd,
                max_job_spend_hourly_usd,
            ),
            (
                "max_job_spend_daily_usd",
                update_max_job_spend_daily_usd,
                max_job_spend_daily_usd,
            ),
        ):
            if should_update and value is not None:
                if (
                    not isinstance(value, Decimal)
                    or not value.is_finite()
                    or value < 0
                ):
                    raise ValueError(
                        f"{name} must be a finite non-negative amount"
                    )
        if (
            max_concurrent_sandboxes is not None
            and max_concurrent_sandboxes < 0
        ):
            raise ValueError("max_concurrent_sandboxes must be non-negative")
        if (
            max_sandbox_lifetime_secs is not None
            and max_sandbox_lifetime_secs < 1
        ):
            raise ValueError("max_sandbox_lifetime_secs must be positive")
        for name, value in (
            ("hourly_spend_limit_usd", hourly_spend_limit_usd),
            ("daily_spend_limit_usd", daily_spend_limit_usd),
        ):
            if value is not None and value < 0:
                raise ValueError(f"{name} must be non-negative")
        normalized_backends = (
            tuple(sorted({item.lower().strip() for item in allowed_backends}))
            if allowed_backends is not None
            else None
        )
        if normalized_backends is not None:
            unknown = set(normalized_backends) - self._allowed_backends
            if unknown:
                raise ValueError(
                    f"backend is not enabled: {sorted(unknown)[0]}"
                )
        normalized_gpus = (
            tuple(sorted({item.strip() for item in allowed_gpu_types}))
            if allowed_gpu_types is not None
            else None
        )
        if normalized_gpus is not None and any(
            not item for item in normalized_gpus
        ):
            raise ValueError("allowed GPU types must not be empty strings")
        policy_kwargs: dict[str, Any] = {}
        if update_approval_mode:
            assert create_approval_mode is not None
            policy_kwargs["create_approval_mode"] = create_approval_mode
            policy_kwargs["update_create_approval_mode"] = True
        if update_max_concurrent_jobs:
            policy_kwargs["max_concurrent_jobs"] = max_concurrent_jobs
            policy_kwargs["update_max_concurrent_jobs"] = True
        if update_max_concurrent_job_gpus:
            policy_kwargs["max_concurrent_job_gpus"] = max_concurrent_job_gpus
            policy_kwargs["update_max_concurrent_job_gpus"] = True
        if update_max_job_spend_hourly_usd:
            policy_kwargs["max_job_spend_hourly_usd"] = max_job_spend_hourly_usd
            policy_kwargs["update_max_job_spend_hourly_usd"] = True
        if update_max_job_spend_daily_usd:
            policy_kwargs["max_job_spend_daily_usd"] = max_job_spend_daily_usd
            policy_kwargs["update_max_job_spend_daily_usd"] = True
        return self.store.set_policy(
            principal.organization_id,
            actor_api_key_id=principal.api_key_id,
            max_concurrent_sandboxes=max_concurrent_sandboxes,
            hourly_spend_limit_usd=hourly_spend_limit_usd,
            daily_spend_limit_usd=daily_spend_limit_usd,
            allowed_backends=normalized_backends,
            allowed_gpu_types=normalized_gpus,
            max_sandbox_lifetime_secs=max_sandbox_lifetime_secs,
            timestamp=self._now().isoformat(),
            **policy_kwargs,
        )

    def policy_summary(self, principal: Principal) -> dict:
        self.require(principal, "policies:read")
        self.require(principal, "usage:read")
        timestamp = self._now().isoformat()
        self._accrue_active(principal, timestamp=timestamp)
        return self.store.policy_summary(
            principal.organization_id, timestamp=timestamp
        )

    def provider_summary(self, principal: Principal) -> list[dict]:
        self.require(principal, "providers:read")
        stored = self.store.list_provider_health()
        backends = sorted(
            self._allowed_backends
            | set(self._provider_settings)
            | set(self._provider_health_checks)
        )
        return [
            self._provider_public_status(backend, stored.get(backend))
            for backend in backends
        ]

    def check_provider_health(self, principal: Principal, backend: str) -> dict:
        self.require(principal, "providers:write")
        backend = backend.lower().strip()
        if backend not in self._allowed_backends:
            raise ValueError(f"backend is not enabled: {backend}")
        previous = self.store.list_provider_health().get(backend)
        settings = self._provider_settings.get(backend, {})
        health_check = self._provider_health_checks.get(backend)
        configured = self._provider_is_configured(backend, settings)
        if not configured and not isinstance(health_check, ProviderHealthCheck):
            status = "unconfigured"
            message = "Provider configuration is incomplete."
        elif health_check is None:
            status = "unchecked"
            message = "Provider health check is unavailable."
        else:
            try:
                healthy = bool(health_check(dict(settings)))
            except Exception:
                healthy = False
            if healthy:
                status = "healthy"
                message = "Provider health check succeeded."
            else:
                status = "degraded"
                message = "Provider health check failed."
        checked_at = self._now().isoformat()
        # A newer check written first makes this one stale: it is not kept,
        # and it must not raise an alert either.
        accepted = self.store.record_provider_health(
            backend,
            status=status,
            checked_at=checked_at,
            message=message,
            actor_api_key_id=principal.api_key_id,
        )
        if (
            accepted
            and status == "degraded"
            and (previous is None or previous["status"] != "degraded")
        ):
            for organization_id in self.store.list_organization_ids():
                configuration = self.store.get_alert_configuration(
                    organization_id
                )
                if configuration.provider_degradation_enabled:
                    self.store.record_alert(
                        organization_id,
                        alert_type="provider_degradation",
                        severity="critical",
                        message=f"Provider {backend} is degraded.",
                        resource_type="provider",
                        resource_id=backend,
                        dedupe_key=(
                            f"provider_degradation:{backend}:{checked_at}"
                        ),
                        created_at=checked_at,
                    )
        return self._provider_public_status(
            backend, self.store.list_provider_health().get(backend)
        )

    def get_alert_configuration(
        self, principal: Principal
    ) -> AlertConfiguration:
        self.require(principal, "alerts:read")
        return self.store.get_alert_configuration(principal.organization_id)

    def set_alert_configuration(
        self,
        principal: Principal,
        *,
        budget_threshold_percent: int | None,
        repeated_failures_count: int | None,
        repeated_failures_window_minutes: int,
        provider_degradation_enabled: bool,
        long_running_secs: int | None,
        failed_cleanup_enabled: bool,
        unexpected_exit_enabled: bool | None = None,
        stale_observation_secs: int | None = None,
        preserve_omitted_fields: frozenset[str] = frozenset(),
    ) -> AlertConfiguration:
        self.require(principal, "alerts:write")
        update_unexpected_exit = (
            "unexpected_exit_enabled" not in preserve_omitted_fields
            and unexpected_exit_enabled is not None
        )
        update_stale_secs = (
            "stale_observation_secs" not in preserve_omitted_fields
        )
        if budget_threshold_percent is not None and not (
            1 <= budget_threshold_percent <= 100
        ):
            raise ValueError("budget threshold must be between 1 and 100")
        if repeated_failures_count is not None and repeated_failures_count < 1:
            raise ValueError("repeated failure count must be positive")
        if repeated_failures_window_minutes < 1:
            raise ValueError("repeated failure window must be positive")
        if long_running_secs is not None and long_running_secs < 1:
            raise ValueError("long-running threshold must be positive")
        if (
            update_stale_secs
            and stale_observation_secs is not None
            and stale_observation_secs < 1
        ):
            raise ValueError("stale observation threshold must be positive")
        return self.store.set_alert_configuration(
            principal.organization_id,
            actor_api_key_id=principal.api_key_id,
            budget_threshold_percent=budget_threshold_percent,
            repeated_failures_count=repeated_failures_count,
            repeated_failures_window_minutes=repeated_failures_window_minutes,
            provider_degradation_enabled=provider_degradation_enabled,
            long_running_secs=long_running_secs,
            failed_cleanup_enabled=failed_cleanup_enabled,
            unexpected_exit_enabled=(
                True
                if unexpected_exit_enabled is None
                else bool(unexpected_exit_enabled)
            ),
            stale_observation_secs=stale_observation_secs,
            update_unexpected_exit_enabled=update_unexpected_exit,
            update_stale_observation_secs=update_stale_secs,
            timestamp=self._now().isoformat(),
        )

    def lifecycle_overview(
        self,
        principal: Principal,
        *,
        issue_type: str | None = None,
        backend: str | None = None,
        stale_secs: int | None = None,
        offset: int = 0,
        limit: int = 50,
    ) -> tuple[list[dict], int | None]:
        """Return tenant-scoped sandboxes exhibiting lifecycle anomalies."""
        self.require(principal, "sandboxes:read")
        if stale_secs is not None and stale_secs < 1:
            raise ValueError("stale_secs must be positive")
        effective_stale_secs = stale_secs
        if effective_stale_secs is None:
            effective_stale_secs = self.store.get_alert_configuration(
                principal.organization_id
            ).stale_observation_secs
        stale_before = (
            (self._now() - timedelta(seconds=effective_stale_secs)).isoformat()
            if effective_stale_secs is not None
            else None
        )
        return self.store.list_lifecycle_issues(
            principal.organization_id,
            issue_type=issue_type,
            backend=backend,
            stale_before=stale_before,
            offset=offset,
            limit=limit,
        )

    def create_webhook(
        self,
        principal: Principal,
        *,
        url: str,
        event_types: Iterable[str] | None = None,
        signing_secret: str | None = None,
        allow_insecure_local: bool = False,
    ) -> dict:
        """Register a tenant-scoped SSRF-validated webhook subscription."""
        self.require(principal, "alerts:write")
        validated_url = validate_webhook_url(
            url,
            allow_insecure_local=allow_insecure_local,
            resolver=self._webhook_url_resolver,
        )
        if event_types is None:
            selected_events = sorted(WEBHOOK_EVENT_TYPES)
        else:
            selected_events = sorted(
                {str(item).strip() for item in event_types}
            )
            if not selected_events or not set(selected_events).issubset(
                WEBHOOK_EVENT_TYPES
            ):
                raise ValueError(
                    "event_types must be a non-empty subset of "
                    f"{sorted(WEBHOOK_EVENT_TYPES)}"
                )
        secret = (
            signing_secret
            if signing_secret is not None
            else secrets.token_hex(32)
        )
        if not isinstance(secret, str) or not secret.strip():
            raise ValueError("signing_secret must be a non-empty string")
        return self.store.create_webhook_subscription(
            principal.organization_id,
            url=validated_url,
            signing_secret=secret,
            event_types=selected_events,
            actor_api_key_id=principal.api_key_id,
            created_at=self._now().isoformat(),
        )

    def list_webhooks(self, principal: Principal) -> list[dict]:
        """List active webhook subscriptions for the caller's organization."""
        self.require(principal, "alerts:read")
        return self.store.list_webhook_subscriptions(principal.organization_id)

    def delete_webhook(self, principal: Principal, webhook_id: str) -> None:
        """Delete a tenant-owned webhook subscription."""
        self.require(principal, "alerts:write")
        deleted = self.store.delete_webhook_subscription(
            principal.organization_id,
            webhook_id,
            deleted_at=self._now().isoformat(),
        )
        if not deleted:
            raise NotFoundError(f"webhook not found: {webhook_id}")

    def dispatch_pending_webhooks(
        self,
        *,
        limit: int = 50,
        sender: WebhookSender | None = None,
        max_attempts: int = 5,
        base_backoff_secs: float = 5.0,
        max_backoff_secs: float = 300.0,
        lease_ttl_secs: float = 300.0,
        timeout_secs: float = 10.0,
        allow_insecure_local: bool = False,
    ) -> dict[str, int]:
        """Atomically claim and deliver due webhook events with bounded retries."""
        if limit < 1:
            raise ValueError("limit must be positive")
        if max_attempts < 1:
            raise ValueError("max_attempts must be positive")
        if lease_ttl_secs <= 0:
            raise ValueError("lease_ttl_secs must be positive")
        if timeout_secs <= 0:
            raise ValueError("timeout_secs must be positive")
        if lease_ttl_secs <= timeout_secs:
            raise ValueError("lease_ttl_secs must be greater than timeout_secs")
        # Bound each claimed sub-batch so worst-case timeouts stay strictly
        # within half of the claim lease duration.
        per_claim_limit = min(
            limit, max(1, int(lease_ttl_secs // max(timeout_secs, 1.0)) // 2)
        )
        deliver = (
            sender
            or self._webhook_sender
            or (
                lambda u, b, h: send_webhook_request(
                    u,
                    b,
                    h,
                    timeout_secs=timeout_secs,
                    allow_insecure_local=allow_insecure_local,
                    resolver=self._webhook_url_resolver,
                )
            )
        )
        summary = {
            "attempted": 0,
            "delivered": 0,
            "retried": 0,
            "dead_lettered": 0,
        }
        remaining = limit
        while remaining > 0:
            now = self._now().astimezone(timezone.utc)
            now_iso = now.isoformat()
            claim_token = f"whc-{uuid.uuid4().hex}"
            lease_expires_at = (
                now + timedelta(seconds=lease_ttl_secs)
            ).isoformat()
            due = self.store.claim_due_webhook_deliveries(
                now=now_iso,
                claim_token=claim_token,
                lease_expires_at=lease_expires_at,
                max_attempts=max_attempts,
                limit=min(per_claim_limit, remaining),
            )
            if not due:
                break
            for item in due:
                remaining -= 1
                summary["attempted"] += 1
                attempts = int(item["attempt_count"])
                payload_bytes = item["payload_json"].encode("utf-8")
                headers = build_webhook_headers(
                    secret=item["signing_secret"],
                    payload_bytes=payload_bytes,
                    event_id=item["event_id"],
                    delivery_id=item["delivery_id"],
                )
                status_code: int | None = None
                error_text: str | None = None
                try:
                    validate_webhook_url(
                        item["url"],
                        allow_insecure_local=allow_insecure_local,
                        resolver=self._webhook_url_resolver,
                    )
                    status_code, error_text = deliver(
                        item["url"], payload_bytes, headers
                    )
                except Exception as exc:
                    error_text = str(exc)[:500]
                done_now = self._now().astimezone(timezone.utc)
                done_iso = done_now.isoformat()
                if status_code is not None and 200 <= status_code < 300:
                    updated = self.store.update_webhook_delivery(
                        item["delivery_id"],
                        expected_claim_token=item["claim_token"],
                        status="delivered",
                        attempt_count=attempts,
                        next_attempt_at=done_iso,
                        last_status_code=status_code,
                        last_error=None,
                        updated_at=done_iso,
                    )
                    if updated:
                        summary["delivered"] += 1
                    continue
                safe_error = (
                    str(redact_payload(error_text))[:500]
                    if error_text is not None
                    else f"HTTP {status_code}"
                )
                if attempts >= max_attempts:
                    updated = self.store.update_webhook_delivery(
                        item["delivery_id"],
                        expected_claim_token=item["claim_token"],
                        status="dead_letter",
                        attempt_count=attempts,
                        next_attempt_at=done_iso,
                        last_status_code=status_code,
                        last_error=safe_error,
                        updated_at=done_iso,
                    )
                    if updated:
                        summary["dead_lettered"] += 1
                else:
                    delay = min(
                        max_backoff_secs,
                        base_backoff_secs * (2 ** (attempts - 1)),
                    )
                    next_at = (done_now + timedelta(seconds=delay)).isoformat()
                    updated = self.store.update_webhook_delivery(
                        item["delivery_id"],
                        expected_claim_token=item["claim_token"],
                        status="pending",
                        attempt_count=attempts,
                        next_attempt_at=next_at,
                        last_status_code=status_code,
                        last_error=safe_error,
                        updated_at=done_iso,
                    )
                    if updated:
                        summary["retried"] += 1
        return summary

    def _enqueue_lifecycle_webhook(
        self,
        organization_id: str,
        *,
        event_id: str,
        event_type: str,
        sandbox_id: str | None,
        backend: str | None,
        occurred_at: str,
        details: dict[str, Any] | None = None,
    ) -> int:
        _, payload_bytes = build_webhook_payload(
            event_id=event_id,
            event_type=event_type,
            organization_id=organization_id,
            sandbox_id=sandbox_id,
            backend=backend,
            occurred_at=occurred_at,
            details=details,
        )
        return self.store.enqueue_webhook_events(
            organization_id,
            event_id=event_id,
            event_type=event_type,
            payload_json=payload_bytes.decode("utf-8"),
            created_at=occurred_at,
        )

    def alert_history(
        self, principal: Principal, *, offset: int, limit: int
    ) -> tuple[list[dict], int | None]:
        self.require(principal, "alerts:read")
        self._evaluate_alerts(principal.organization_id)
        return self.store.list_alerts(
            principal.organization_id, offset=offset, limit=limit
        )

    def audit_history(
        self, principal: Principal, *, offset: int, limit: int
    ) -> tuple[list[dict], int | None]:
        self.require(principal, "audit:read")
        return self.store.list_audit(
            principal.organization_id, offset=offset, limit=limit
        )

    def record_audit(
        self,
        principal: Principal,
        *,
        action: str,
        outcome: str = "success",
        session_id: str | None = None,
        resource_type: str | None = None,
        resource_id: str | None = None,
        details: dict | None = None,
    ) -> str:
        return self.store.record_audit(
            principal.organization_id,
            api_key_id=principal.api_key_id,
            session_id=session_id,
            action=action,
            outcome=outcome,
            resource_type=resource_type,
            resource_id=resource_id,
            details=details,
            created_at=self._now().isoformat(),
        )

    def get_retention_policy(self, principal: Principal) -> RetentionPolicy:
        self.require(principal, "retention:read")
        return self.store.get_retention_policy(principal.organization_id)

    def set_retention_policy(
        self,
        principal: Principal,
        *,
        operational_days: int,
        audit_days: int,
        snapshot_retention_days: int | None = None,
        update_snapshot_retention: bool = True,
    ) -> RetentionPolicy:
        self.require(principal, "retention:write")
        if not 1 <= operational_days <= 3650:
            raise ValueError("operational retention must be 1 to 3650 days")
        if not 1 <= audit_days <= 3650:
            raise ValueError("audit retention must be 1 to 3650 days")
        if (
            update_snapshot_retention
            and snapshot_retention_days is not None
            and not (1 <= snapshot_retention_days <= 3650)
        ):
            raise ValueError("snapshot retention must be 1 to 3650 days")
        return self.store.set_retention_policy(
            principal.organization_id,
            actor_api_key_id=principal.api_key_id,
            operational_days=operational_days,
            audit_days=audit_days,
            snapshot_retention_days=snapshot_retention_days,
            update_snapshot_retention=update_snapshot_retention,
            timestamp=self._now().isoformat(),
        )

    def apply_retention(self, principal: Principal) -> dict[str, int]:
        self.require(principal, "retention:write")
        return self.store.apply_retention(
            principal.organization_id, timestamp=self._now().isoformat()
        )

    def export_rows(
        self,
        principal: Principal,
        *,
        kind: str,
        offset: int,
        limit: int,
    ) -> tuple[list[str], list[dict], int | None]:
        self.require(principal, "exports:read")
        self._accrue_active(principal)
        return self.store.export_rows(
            principal.organization_id, kind=kind, offset=offset, limit=limit
        )

    def cost_summary(
        self,
        principal: Principal,
        *,
        group_by: str = "sandbox",
        start: str | None = None,
        end: str | None = None,
    ) -> list[dict]:
        self.require(principal, "usage:read")
        self._accrue_active(principal)
        summaries = self.store.summarize_costs(
            principal.organization_id,
            group_by=group_by,
            start=start,
            end=end,
        )
        agent_totals = self.store.summarize_agent_usage(
            principal.organization_id,
            group_by=group_by,
            start=start,
            end=end,
        )
        items = {
            item.key: {
                "key": item.key,
                "runtime_seconds": str(item.runtime_seconds),
                "provider_cost_usd": str(item.provider_cost_usd),
                "customer_cost_usd": str(item.customer_cost_usd),
            }
            for item in summaries
        }
        for key in agent_totals:
            items.setdefault(
                key,
                {
                    "key": key,
                    "runtime_seconds": "0",
                    "provider_cost_usd": "0",
                    "customer_cost_usd": "0",
                },
            )
        return [
            {
                **items[key],
                "agent_usage": agent_totals.get(key, empty_agent_summary()),
            }
            for key in sorted(items)
        ]

    def reconcile(self, principal: Principal, backend: str) -> dict:
        """Observe one tenant without treating partial inventories as deletion."""
        self.require(principal, "providers:reconcile")
        backend = backend.lower().strip()
        if backend not in self._allowed_backends:
            raise ValueError(f"backend is not enabled: {backend}")
        reconciler = self._provider_reconcilers.get(backend)
        if reconciler is None:
            raise ValueError(f"reconciliation is not configured: {backend}")
        # Capture before I/O: a delayed missing result must not outrank a newer
        # positive observation from another reconciliation run.
        now = self._now().astimezone(timezone.utc)
        observed_at = now.isoformat()
        try:
            # Materialize inside the error boundary, including paginated iterators.
            listed = list(reconciler.list_resources(principal.organization_id))
        except Exception:
            self._accrue_active(principal, timestamp=observed_at)
            return {
                "backend": backend,
                "status": "partial_outage",
                "updated": 0,
                "missing": 0,
                "orphans": 0,
                "unknown": sum(
                    record.backend == backend
                    and (
                        (
                            record.provider_resource_id is not None
                            and record.status
                            in {"creating", "running", "stopping"}
                        )
                        or self.store.resource_is_held(record.id)
                    )
                    for record in self.store.list_sandboxes(
                        principal.organization_id
                    )
                ),
                "rejected": 0,
            }
        observations = []
        invalid_resources = set()
        rejected = 0
        for item in listed:
            normalized = normalize_observation(item, now=now)
            if normalized is None:
                rejected += 1
                # A malformed duplicate must not let a contradictory terminal
                # sibling stop billing. Preserve uncertainty for scoped IDs.
                if (
                    isinstance(item, ProviderObservation)
                    and isinstance(item.provider_resource_id, str)
                    and item.organization_id
                    in (None, principal.organization_id)
                    and item.backend in (None, backend)
                ):
                    invalid_resources.add(item.provider_resource_id)
            elif not normalized.matches(principal.organization_id, backend):
                rejected += 1
            else:
                observations.append(normalized)
        known_records = [
            r
            for r in self.store.list_sandboxes(principal.organization_id)
            if r.backend == backend and r.provider_resource_id
        ]
        known_resource_ids = {
            record.provider_resource_id for record in known_records
        }
        grouped: dict[str, list[ProviderObservation]] = {}
        for observation in observations:
            grouped.setdefault(observation.provider_resource_id, []).append(
                observation
            )
        by_resource = {}
        for resource_id, group in grouped.items():
            if resource_id in invalid_resources:
                continue
            # Boundary normalization makes these UTC strings comparable. Do not
            # parse arbitrary provider strings during duplicate selection.
            latest = max(item.observed_at for item in group)
            candidates = [item for item in group if item.observed_at == latest]
            rejected += len(group) - len(candidates)
            evidence = {
                (item.status, item.provider_cost_usd, item.currency)
                for item in candidates
            }
            if len(evidence) != 1:
                # Equal-time contradictory lifecycle/cost evidence is unknown,
                # regardless of pagination order. In particular terminal never
                # wins a tie against a live resource.
                rejected += len(candidates)
                by_resource[resource_id] = ProviderObservation(
                    f"conflict:{resource_id}:{latest}",
                    resource_id,
                    "unknown",
                    latest,
                )
            else:
                by_resource[resource_id] = min(
                    candidates, key=lambda item: item.observation_id
                )
        for resource_id in invalid_resources:
            rejected += len(grouped.get(resource_id, []))
            by_resource[resource_id] = ProviderObservation(
                f"invalid:{resource_id}:{observed_at}",
                resource_id,
                "unknown",
                observed_at,
            )
        updated = missing = 0
        unknown = sum(
            r.backend == backend
            and not r.provider_resource_id
            and self.store.resource_is_held(r.id)
            for r in self.store.list_sandboxes(principal.organization_id)
        )
        for record in known_records:
            observation = by_resource.get(record.provider_resource_id)
            active = record.status in {
                "creating",
                "running",
                "stopping",
            } or self.store.resource_is_held(record.id)
            if not active and observation is None:
                # Never probe terminal resources or reopen their billable window.
                continue
            if not active and observation.status in {"unknown", "missing"}:
                # A listing tombstone is not authoritative, even for an already
                # terminal resource. Only retain substantive terminal evidence.
                unknown += 1
                rejected += 1
                continue
            if active and (
                observation is None
                or observation.status == "missing"
                or (
                    observation.status == "unknown"
                    and callable(getattr(reconciler, "get_resource", None))
                )
            ):
                # Even an explicit listing tombstone needs direct confirmation.
                result = lookup_resource(
                    reconciler,
                    organization_id=principal.organization_id,
                    backend=backend,
                    provider_resource_id=record.provider_resource_id,
                    observed_at=observed_at,
                )
                observation = normalize_observation(result, now=now)
                if observation is None or (
                    observation.provider_resource_id
                    != record.provider_resource_id
                    or not observation.matches(
                        principal.organization_id, backend
                    )
                ):
                    rejected += 1
                    observation = None
            if observation is None:
                observation = ProviderObservation(
                    f"unknown:{record.id}:{observed_at}",
                    record.provider_resource_id,
                    "unknown",
                    observed_at,
                )
            status = observation.status
            diagnostics: dict[str, bool] = {}
            applied = self.store.reconcile_provider_observation(
                principal.organization_id,
                record.id,
                backend=backend,
                observation=observation,
                customer_markup=self._customer_markup,
                now=now,
                diagnostics=diagnostics,
            )
            unknown += (
                status == "unknown"
                or diagnostics.get("unknown", False)
                or self.store.resource_is_held(record.id)
            )
            if not applied:
                # Includes stale, terminal, and reused identities (exact replay
                # is a no-op too). None may masquerade as a successful update.
                rejected += 1
            elif status == "missing":
                missing += 1
                self._maybe_report_unexpected_exit(
                    organization_id=principal.organization_id,
                    backend=backend,
                    before=record,
                    observation=observation,
                    reported_at=observed_at,
                )
            elif status != "unknown":
                updated += 1
                self._maybe_report_unexpected_exit(
                    organization_id=principal.organization_id,
                    backend=backend,
                    before=record,
                    observation=observation,
                    reported_at=observed_at,
                )
        # Classify unknown provider resources when provenance or incomplete labels apply.
        unknown_resource_ids = sorted(set(by_resource) - known_resource_ids)
        quarantined = 0
        for resource_id in unknown_resource_ids:
            obs = by_resource[resource_id]
            if self._requires_provenance_classification(obs):
                (
                    classification,
                    reason,
                    sbx_id,
                    inc_id,
                    prov_status,
                ) = self._classify_unknown_resource(
                    organization_id=principal.organization_id,
                    backend=backend,
                    observation=obs,
                )
                if classification in {"ambiguous", "response_loss"}:
                    self.store.upsert_quarantined_resource(
                        organization_id=principal.organization_id,
                        backend=backend,
                        provider_resource_id=resource_id,
                        classification=classification,
                        reason=reason,
                        sandbox_id=sbx_id,
                        incarnation_id=inc_id,
                        provenance_status=prov_status,
                        observed_at=obs.observed_at,
                    )
                    quarantined += 1
        # Uncertainty retains both capacity and the billable window, including
        # the estimated tail after a cumulative provider cost observation.
        self._accrue_active(principal, timestamp=observed_at)
        summary = {
            "backend": backend,
            "status": "partial_outage" if unknown or rejected else "ok",
            "updated": updated,
            "missing": missing,
            "unknown": unknown,
            "rejected": rejected,
            "orphans": len(unknown_resource_ids),
        }
        if self._provenance_key is not None or quarantined > 0:
            summary["quarantined"] = quarantined
        return summary

    def _requires_provenance_classification(
        self, observation: ProviderObservation
    ) -> bool:
        if self._provenance_key is not None:
            return True
        if not observation.labels_complete:
            return True
        return bool(
            observation.labels is not None
            and PROVENANCE_LABEL in observation.labels
        )

    def _classify_unknown_resource(
        self,
        *,
        organization_id: str,
        backend: str,
        observation: ProviderObservation,
    ) -> tuple[str, str, str | None, str | None, str]:
        """Classify an unknown provider resource without guessing ownership."""
        if not observation.labels_complete or observation.labels is None:
            return (
                "ambiguous",
                "incomplete or missing provider labels",
                None,
                None,
                "incomplete",
            )
        sandbox_id = observation.labels.get(SANDBOX_ID_LABEL)
        incarnation_id = observation.labels.get(INCARNATION_ID_LABEL)
        signature = observation.labels.get(PROVENANCE_LABEL)
        if self._provenance_key is None:
            return (
                "ambiguous",
                "provenance key not configured to verify resource tag",
                sandbox_id,
                incarnation_id,
                "unverifiable",
            )
        if not sandbox_id or not incarnation_id or not signature:
            return (
                "ambiguous",
                "missing signed provenance metadata",
                sandbox_id,
                incarnation_id,
                "missing",
            )
        if not verify_provenance(
            self._provenance_key,
            organization_id=organization_id,
            backend=backend,
            sandbox_id=sandbox_id,
            incarnation_id=incarnation_id,
            signature=signature,
        ):
            return (
                "ambiguous",
                "invalid provenance signature",
                sandbox_id,
                incarnation_id,
                "invalid",
            )
        attempt = self.store.find_creation_attempt_by_incarnation(
            organization_id, incarnation_id
        )
        if attempt is not None and attempt["sandbox_id"] == sandbox_id:
            return (
                "response_loss",
                "matched known creation attempt incarnation",
                sandbox_id,
                incarnation_id,
                "valid",
            )
        return (
            "verified_orphan",
            "verified signed provenance with no active sandbox",
            sandbox_id,
            incarnation_id,
            "valid",
        )

    def list_quarantined_resources(
        self,
        principal: Principal,
        *,
        status: str | None = None,
        backend: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict]:
        """List tenant-scoped quarantined provider resources."""
        self.require(principal, "providers:reconcile")
        if status is not None and status not in {
            "quarantined",
            "terminating",
            "resolved_terminated",
            "resolved_dismissed",
        }:
            raise ValueError(f"invalid quarantine status: {status}")
        if limit < 1 or limit > 500:
            raise ValueError("limit must be between 1 and 500")
        if offset < 0:
            raise ValueError("offset must be non-negative")
        normalized_backend = (
            backend.lower().strip() if isinstance(backend, str) else None
        )
        return self.store.list_quarantined_resources(
            principal.organization_id,
            status=status,
            backend=normalized_backend,
            limit=limit,
            offset=offset,
        )

    def resolve_quarantined_resource(
        self,
        principal: Principal,
        quarantine_id: str,
        *,
        action: str,
        evidence: str,
    ) -> dict:
        """Resolve a quarantined provider resource with explicit operator evidence."""
        self.require(principal, "providers:reconcile")
        if action not in {"terminate", "dismiss"}:
            raise ValueError("action must be 'terminate' or 'dismiss'")
        cleaned_evidence = evidence.strip() if isinstance(evidence, str) else ""
        if not cleaned_evidence:
            raise ValueError("evidence must not be empty")
        claim_token: str | None = None
        if action == "terminate":
            claim_now = self._now()
            claim_token = uuid.uuid4().hex
            entry = self.store.claim_quarantine_termination(
                principal.organization_id,
                quarantine_id,
                claimed_at=claim_now.isoformat(),
                stale_before=(claim_now - timedelta(seconds=300)).isoformat(),
                claim_token=claim_token,
            )
            try:
                terminator = self._provider_terminators.get(entry["backend"])
                if terminator is None:
                    raise ValueError(
                        "provider terminator is not configured: "
                        f"{entry['backend']}"
                    )
                _invoke_terminator(
                    terminator,
                    principal.organization_id,
                    entry["provider_resource_id"],
                )
            except Exception:
                self.store.release_quarantine_termination(
                    principal.organization_id,
                    quarantine_id,
                    claim_token=claim_token,
                )
                raise
            target_status = "resolved_terminated"
        else:
            entry = self.store.get_quarantined_resource(
                principal.organization_id, quarantine_id
            )
            if entry["status"] != "quarantined":
                raise ConflictError("quarantined resource is already resolved")
            target_status = "resolved_dismissed"
        resolved_at = self._now().isoformat()
        resolved = self.store.resolve_quarantined_resource(
            principal.organization_id,
            quarantine_id,
            status=target_status,
            evidence=cleaned_evidence,
            actor_api_key_id=principal.api_key_id,
            resolved_at=resolved_at,
            expected_claim_token=claim_token,
        )
        self.store.record_audit(
            principal.organization_id,
            action=f"reconciliation.quarantine.{action}",
            outcome="succeeded",
            created_at=resolved_at,
            api_key_id=principal.api_key_id,
            resource_type="orphan_quarantine",
            resource_id=quarantine_id,
            details={
                "backend": entry["backend"],
                "provider_resource_id": entry["provider_resource_id"],
                "classification": entry["classification"],
                "status": target_status,
                "evidence": cleaned_evidence,
            },
        )
        return resolved

    def reconciliation_summary(self, principal: Principal) -> dict:
        """Return tenant-scoped reconciliation health."""
        self.require(principal, "sandboxes:read")
        records = self.store.list_sandboxes(principal.organization_id)
        return {
            "total": len(records),
            "unreconciled": sum(r.cost_state == "estimated" for r in records),
            "provider_reported": sum(
                r.cost_state in {"provider_reported", "reconciled"}
                for r in records
            ),
            "reconciled": sum(r.cost_state == "reconciled" for r in records),
            "missing": sum(r.provider_missing for r in records),
            "last_provider_observed_at": max(
                (
                    r.last_provider_observed_at
                    for r in records
                    if r.last_provider_observed_at
                ),
                default=None,
            ),
        }

    @property
    def image_service(self) -> ImageService | None:
        """Return the configured ``ImageService``, initializing lazily on SQLite."""
        if self._image_service is not None:
            return self._image_service
        connect = getattr(self.store, "connect", None)
        if not callable(connect):
            return None
        with self._lock:
            if self._image_service is None:
                enc_key = (
                    derive_credential_key(self._provenance_key)
                    if self._provenance_key is not None
                    else None
                )
                self._image_service = ImageService(
                    SQLiteImageStore(connect, encryption_key=enc_key)
                )
                self._owns_image_service = True
            return self._image_service

    def set_image_service(self, service: ImageService) -> None:
        """Attach an ``ImageService`` if unset, rejecting conflicting instances."""
        with self._lock:
            if (
                self._image_service is not None
                and self._image_service is not service
            ):
                raise ValueError(
                    "SandboxService already has a different image_service configured"
                )
            self._image_service = service

    def close(self) -> None:
        """Stop background workers and clean up or detach process-owned runtimes."""
        self.stop_supervision()
        if self._owns_image_service and self._image_service is not None:
            self._image_service.close()
        with self._runtime_lock:
            sandbox_ids = list(self._runtimes)
        if not self._destroy_on_close:
            for sandbox_id in sandbox_ids:
                with self._lifecycle_lock(sandbox_id):
                    with self._runtime_lock:
                        runtime = self._runtimes.pop(sandbox_id, None)
                        self._runtime_attachment_records.pop(sandbox_id, None)
                    if runtime is not None:
                        release_owned_transport(runtime)
            return
        for sandbox_id in sandbox_ids:
            with self._lifecycle_lock(sandbox_id):
                with self._runtime_lock:
                    runtime = self._runtimes.pop(sandbox_id, None)
                    self._runtime_attachment_records.pop(sandbox_id, None)
                if runtime is None:
                    continue
                try:
                    self.store.mark_lifecycle(
                        sandbox_id, "stopping", self._now().isoformat()
                    )
                except Exception:
                    # A persistence failure must not strand later provider
                    # runtimes during best-effort process shutdown.
                    pass
                try:
                    _destroy_runtime(runtime)
                except Exception:
                    status = "failed"
                    reason = None
                    observation = f"close-failed:{sandbox_id}"
                else:
                    status = "destroyed"
                    reason = "shutdown"
                    observation = f"close:{sandbox_id}"
                finally:
                    release_owned_transport(runtime)
                try:
                    completed_at = self._now().isoformat()
                    if status == "failed":
                        self.store.fail_termination(
                            sandbox_id,
                            timestamp=completed_at,
                            error=provider_error_payload(
                                normalize_provider_error(
                                    RuntimeError("Shutdown cleanup failed."),
                                    backend=self.store.get_sandbox_internal(
                                        sandbox_id
                                    ).backend,
                                    op="destroy",
                                )
                            ),
                        )
                    else:
                        self.store.mark_lifecycle(
                            sandbox_id, status, completed_at, reason=reason
                        )
                    self._record_lifecycle_estimate(
                        self.store.get_sandbox_internal(sandbox_id),
                        completed_at,
                        observation_id=observation,
                    )
                except Exception:
                    # Provider cleanup for later runtimes takes priority over
                    # best-effort shutdown bookkeeping while persistence is down.
                    pass

    def _record_usage(
        self,
        principal: Principal,
        record: SandboxRecord,
        runtime: SandboxRuntime,
        execution_id: str | None,
        request_id: str,
        elapsed: float,
    ) -> dict[str, str]:
        provider_cost = Decimal(str(runtime.estimate_compute_cost(elapsed)))
        customer_cost = provider_cost * self._customer_markup
        runtime_seconds = Decimal(str(elapsed))
        self.store.record_runtime_usage(
            organization_id=principal.organization_id,
            sandbox_id=record.id,
            execution_id=execution_id,
            request_id=request_id,
            runtime_seconds=runtime_seconds,
            provider_cost_usd=provider_cost,
            customer_cost_usd=customer_cost,
            price_version=pricing.get_pricing()["last_updated"],
        )
        return {
            "runtime_seconds": str(runtime_seconds),
            "provider_cost_usd": str(provider_cost),
            "customer_cost_usd": str(customer_cost),
        }

    @staticmethod
    def _provider_resource_id(runtime: SandboxRuntime) -> str | None:
        value = getattr(runtime, "provider_resource_id", None)
        return str(value) if value is not None else None

    @staticmethod
    def _provider_uid(runtime: SandboxRuntime) -> str | None:
        value = getattr(runtime, "provider_uid", None)
        return str(value) if value is not None else None

    def _accrue_active(
        self, principal: Principal, *, timestamp: str | None = None
    ) -> None:
        self._accrue_organization(
            principal.organization_id, timestamp=timestamp
        )

    def _accrue_organization(
        self, organization_id: str, *, timestamp: str | None = None
    ) -> None:
        timestamp = timestamp or self._now().isoformat()
        for record in self.store.list_accruable_sandboxes(organization_id):
            self._record_lifecycle_estimate(
                record,
                timestamp,
                observation_id=f"estimate:{record.id}:{timestamp}",
            )

    def start_supervision(self) -> None:
        """Start the daemon supervisor once for this service process."""
        self._resource_monitor.start()
        if self._supervision_interval_secs <= 0:
            return
        with self._lock:
            if self._supervisor_thread and self._supervisor_thread.is_alive():
                return
            self._supervisor_stop.clear()
            self._supervisor_thread = threading.Thread(
                target=self._supervision_loop,
                name="sandbox-lifecycle-supervisor",
                daemon=True,
            )
            self._supervisor_thread.start()

    def stop_supervision(self) -> None:
        self._resource_monitor.stop()
        self._supervisor_stop.set()
        thread = self._supervisor_thread
        if thread and thread is not threading.current_thread():
            thread.join(timeout=max(1, self._supervision_interval_secs + 1))
        self._supervisor_thread = None
        self._release_watchdog_lease()

    def _acquire_watchdog_lease(self) -> Lease | None:
        if self._lease_coordinator is None:
            return None
        lease = self._lease_coordinator.try_acquire(
            "control_plane:watchdog",
            self._lease_owner_id,
            ttl_secs=self._lease_ttl_secs,
        )
        with self._lease_lock:
            self._active_watchdog_lease = lease
        return lease

    def _renew_watchdog_lease(self, lease: Lease | None) -> Lease | None:
        if self._lease_coordinator is None or lease is None:
            return lease
        renewed = self._lease_coordinator.renew(
            "control_plane:watchdog",
            self._lease_owner_id,
            fencing_token=lease.fencing_token,
            ttl_secs=self._lease_ttl_secs,
        )
        with self._lease_lock:
            self._active_watchdog_lease = renewed
        return renewed

    def _release_watchdog_lease(self) -> None:
        with self._lease_lock:
            lease = self._active_watchdog_lease
            self._active_watchdog_lease = None
        if lease is not None and self._lease_coordinator is not None:
            try:
                self._lease_coordinator.release(
                    "control_plane:watchdog",
                    self._lease_owner_id,
                    fencing_token=lease.fencing_token,
                )
            except Exception:
                logger.exception("Failed to release watchdog lease on shutdown")

    def _emit_unexpected_exit_alert_and_webhooks(
        self,
        organization_id: str,
        *,
        sandbox_id: str,
        backend: str,
        provider_resource_id: str | None,
        observed_status: str,
        observed_at: str,
        last_error: str | None,
        reported_at: str,
    ) -> bool:
        """Persist a deduped unexpected_exit alert and matching webhooks."""
        evidence = redact_payload(
            {
                "backend": backend,
                "provider_resource_id": provider_resource_id,
                "observed_status": observed_status,
                "observed_at": observed_at,
                "last_error": (
                    str(last_error) if last_error is not None else None
                ),
            }
        )
        dedupe_key = f"unexpected_exit:{sandbox_id}:{observed_at}"
        message = (
            f"Sandbox {sandbox_id} exited unexpectedly on {backend} "
            f"(resource={evidence['provider_resource_id']}, "
            f"status={evidence['observed_status']}, "
            f"observed_at={evidence['observed_at']})"
        )
        if evidence.get("last_error"):
            message = f"{message}: {evidence['last_error']}"
        _, payload_bytes = build_webhook_payload(
            event_id=dedupe_key,
            event_type="unexpected_exit",
            organization_id=organization_id,
            sandbox_id=sandbox_id,
            backend=backend,
            occurred_at=observed_at,
            details=evidence,
        )
        return self.store.record_alert_with_webhooks(
            organization_id,
            alert_type="unexpected_exit",
            severity="critical",
            message=message[:1000],
            resource_type="sandbox",
            resource_id=sandbox_id,
            dedupe_key=dedupe_key,
            created_at=reported_at,
            webhook_payload_json=payload_bytes.decode("utf-8"),
        )

    def _maybe_report_unexpected_exit(
        self,
        *,
        organization_id: str,
        backend: str,
        before: SandboxRecord,
        observation: ProviderObservation,
        reported_at: str,
    ) -> bool:
        """Emit durable crash evidence only for confirmed unexpected exits."""
        if observation.status not in {"failed", "terminated", "missing"}:
            return False
        if (
            before.status not in {"creating", "running", "stopping"}
            or before.desired_state != "running"
            or before.terminated_by_api_key_id is not None
            or before.termination_reason is not None
        ):
            return False
        after = self.store.get_sandbox_internal(before.id)
        if (
            after.terminated_by_api_key_id is not None
            or after.termination_reason is not None
            or after.desired_state != "running"
        ):
            return False
        if (
            after.status not in {"failed", "terminated", "destroyed"}
            and not after.provider_missing
        ):
            return False
        configuration = self.store.get_alert_configuration(organization_id)
        if not configuration.unexpected_exit_enabled:
            return False
        last_error = after.error
        if last_error is None and isinstance(after.latest_error, dict):
            last_error = after.latest_error.get(
                "message"
            ) or after.latest_error.get("error")
        return self._emit_unexpected_exit_alert_and_webhooks(
            organization_id,
            sandbox_id=before.id,
            backend=backend,
            provider_resource_id=before.provider_resource_id,
            observed_status=observation.status,
            observed_at=observation.observed_at,
            last_error=str(last_error) if last_error is not None else None,
            reported_at=reported_at,
        )

    def _reconcile_backend_in_watchdog(
        self,
        backend: str,
        reconciler: ProviderReconciler,
        *,
        now_utc: datetime,
    ) -> dict[str, int]:
        """Run one bounded reconciliation pass for a single provider backend."""
        stats = {
            "reconciled": 0,
            "reconciled_missing": 0,
            "unexpected_exits": 0,
            "reconciliation_errors": 0,
            "reconciliation_skipped_backoff": 0,
        }
        with self._reconciliation_backoff_lock:
            backoff_entry = self._reconciliation_backoff.get(backend)
            if backoff_entry is not None and now_utc < backoff_entry[1]:
                stats["reconciliation_skipped_backoff"] = 1
                return stats
            cursor = self._reconciliation_cursors.get(backend)
        observed_at = now_utc.isoformat()
        all_candidates: list[tuple[str, SandboxRecord]] = []
        for organization_id in sorted(self.store.list_organization_ids()):
            for record in self.store.list_sandboxes(organization_id):
                if (
                    record.backend == backend
                    and record.provider_resource_id
                    and (
                        record.status in {"creating", "running", "stopping"}
                        or self.store.resource_is_held(record.id)
                    )
                ):
                    all_candidates.append((organization_id, record))
        if not all_candidates:
            with self._reconciliation_backoff_lock:
                self._reconciliation_cursors.pop(backend, None)
            return stats
        all_candidates.sort(key=lambda pair: (pair[0], pair[1].id))
        if cursor is not None:
            after_cursor = [
                pair
                for pair in all_candidates
                if (pair[0], pair[1].id) > cursor
            ]
            before_or_eq = [
                pair
                for pair in all_candidates
                if (pair[0], pair[1].id) <= cursor
            ]
            ordered_candidates = after_cursor + before_or_eq
        else:
            ordered_candidates = all_candidates
        selected = ordered_candidates[: self._reconciliation_batch_limit]
        grouped_batches: dict[str, list[SandboxRecord]] = {}
        org_order: list[str] = []
        for organization_id, record in selected:
            if organization_id not in grouped_batches:
                grouped_batches[organization_id] = []
                org_order.append(organization_id)
            grouped_batches[organization_id].append(record)
        backend_failed = False
        backend_succeeded = False
        last_processed: tuple[str, str] | None = None
        for organization_id in org_order:
            batch = grouped_batches[organization_id]
            # Advance cursor past the attempted tenant batch even if listing
            # fails so a persistently failing tenant cannot starve later ones.
            last_processed = (organization_id, batch[-1].id)
            try:
                listed = list(reconciler.list_resources(organization_id))
            except Exception:
                logger.exception(
                    "Background reconciliation failed to list resources "
                    "(backend=%s, organization_id=%s)",
                    backend,
                    organization_id,
                )
                backend_failed = True
                stats["reconciliation_errors"] += 1
                break
            backend_succeeded = True
            observations = []
            invalid_resources: set[str] = set()
            for item in listed:
                normalized = normalize_observation(item, now=now_utc)
                if normalized is None:
                    if (
                        isinstance(item, ProviderObservation)
                        and isinstance(item.provider_resource_id, str)
                        and item.organization_id in (None, organization_id)
                        and item.backend in (None, backend)
                    ):
                        invalid_resources.add(item.provider_resource_id)
                elif normalized.matches(organization_id, backend):
                    observations.append(normalized)
            grouped: dict[str, list[ProviderObservation]] = {}
            for observation in observations:
                grouped.setdefault(observation.provider_resource_id, []).append(
                    observation
                )
            by_resource: dict[str, ProviderObservation] = {}
            for resource_id, group in grouped.items():
                if resource_id in invalid_resources:
                    continue
                latest = max(item.observed_at for item in group)
                same_time = [
                    item for item in group if item.observed_at == latest
                ]
                evidence = {
                    (item.status, item.provider_cost_usd, item.currency)
                    for item in same_time
                }
                if len(evidence) != 1:
                    by_resource[resource_id] = ProviderObservation(
                        f"conflict:{resource_id}:{latest}",
                        resource_id,
                        "unknown",
                        latest,
                    )
                else:
                    by_resource[resource_id] = min(
                        same_time, key=lambda item: item.observation_id
                    )
            for resource_id in invalid_resources:
                by_resource[resource_id] = ProviderObservation(
                    f"invalid:{resource_id}:{observed_at}",
                    resource_id,
                    "unknown",
                    observed_at,
                )
            for record in batch:
                last_processed = (organization_id, record.id)
                observation = by_resource.get(record.provider_resource_id)
                if (
                    observation is None
                    or observation.status == "missing"
                    or (
                        observation.status == "unknown"
                        and callable(getattr(reconciler, "get_resource", None))
                    )
                ):
                    result = lookup_resource(
                        reconciler,
                        organization_id=organization_id,
                        backend=backend,
                        provider_resource_id=record.provider_resource_id,
                        observed_at=observed_at,
                    )
                    observation = normalize_observation(result, now=now_utc)
                    if observation is None or (
                        observation.provider_resource_id
                        != record.provider_resource_id
                        or not observation.matches(organization_id, backend)
                    ):
                        observation = None
                if observation is None:
                    observation = ProviderObservation(
                        f"unknown:{record.id}:{observed_at}",
                        record.provider_resource_id,
                        "unknown",
                        observed_at,
                    )
                applied = self.store.reconcile_provider_observation(
                    organization_id,
                    record.id,
                    backend=backend,
                    observation=observation,
                    customer_markup=self._customer_markup,
                    now=now_utc,
                )
                if not applied:
                    continue
                if observation.status == "missing":
                    stats["reconciled_missing"] += 1
                elif observation.status != "unknown":
                    stats["reconciled"] += 1
                if self._maybe_report_unexpected_exit(
                    organization_id=organization_id,
                    backend=backend,
                    before=record,
                    observation=observation,
                    reported_at=observed_at,
                ):
                    stats["unexpected_exits"] += 1
            self._accrue_organization(organization_id, timestamp=observed_at)
        with self._reconciliation_backoff_lock:
            if last_processed is not None:
                self._reconciliation_cursors[backend] = last_processed
            if backend_failed:
                prev_failures = (
                    self._reconciliation_backoff[backend][0]
                    if backend in self._reconciliation_backoff
                    else 0
                )
                failures = prev_failures + 1
                delay = min(
                    self._reconciliation_backoff_max_secs,
                    self._reconciliation_backoff_base_secs
                    * (2 ** (failures - 1)),
                )
                self._reconciliation_backoff[backend] = (
                    failures,
                    now_utc + timedelta(seconds=delay),
                )
            elif backend_succeeded:
                self._reconciliation_backoff.pop(backend, None)
        return stats

    def run_watchdog_once(self) -> dict[str, int]:
        """Clean expired, idle, and orphaned provider resources idempotently."""
        result = {
            "expired_claimed": 0,
            "expired_terminated": 0,
            "expired_failed": 0,
            "idle_claimed": 0,
            "idle_terminated": 0,
            "idle_failed": 0,
            "reconciled": 0,
            "reconciled_missing": 0,
            "unexpected_exits": 0,
            "reconciliation_errors": 0,
            "reconciliation_skipped_backoff": 0,
            "orphans_deleted": 0,
            "orphan_failures": 0,
            "orphans_quarantined": 0,
            "webhooks_delivered": 0,
            "webhooks_retried": 0,
            "webhooks_dead_lettered": 0,
            "skipped_not_leader": 0,
            "lease_lost": 0,
        }
        lease: Lease | None = None
        if self._lease_coordinator is not None:
            lease = self._acquire_watchdog_lease()
            if lease is None:
                result["skipped_not_leader"] = 1
                self.metrics.record_watchdog_run(outcome="skipped_not_leader")
                return result
        when = self._now()
        timestamp = when.isoformat()
        stale_before = (
            when
            - timedelta(seconds=max(60, self._supervision_interval_secs * 3))
        ).isoformat()
        # Registering a lifecycle operation and claiming expiry share this lock.
        # Defer busy sandboxes to the next pass without blocking unrelated cleanup.
        with self._lock:
            expired = self.store.claim_expired_sandboxes(
                timestamp=timestamp,
                owner=self._supervisor_owner,
                stale_before=stale_before,
                exclude_ids=tuple(self._lifecycle_locks),
            )
            # Idle reaping additionally spares every operation in flight here.
            idle = self.store.claim_idle_sandboxes(
                timestamp=timestamp,
                owner=self._supervisor_owner,
                stale_before=stale_before,
                default_idle_timeout_secs=self._idle_timeout_secs,
                exclude_ids=(
                    *self._lifecycle_locks,
                    *self._active_operations,
                ),
            )
        result["expired_claimed"] = len(expired)
        result["idle_claimed"] = len(idle)
        for record in expired:
            if self._supervised_destroy(
                record, timestamp, reason="ttl_expired"
            ):
                result["expired_terminated"] += 1
            else:
                result["expired_failed"] += 1
        for record in idle:
            if self._supervised_destroy(
                record, timestamp, reason="idle_timeout"
            ):
                result["idle_terminated"] += 1
            else:
                result["idle_failed"] += 1

        if self._lease_coordinator is not None:
            lease = self._renew_watchdog_lease(lease)
            if lease is None:
                result["lease_lost"] = 1
                return result

        now_utc = when.astimezone(timezone.utc)
        for backend, reconciler in self._provider_reconcilers.items():
            if self._lease_coordinator is not None:
                lease = self._renew_watchdog_lease(lease)
                if lease is None:
                    result["lease_lost"] = 1
                    return result
            rec_stats = self._reconcile_backend_in_watchdog(
                backend, reconciler, now_utc=now_utc
            )
            for key, count in rec_stats.items():
                result[key] += count

        if self._lease_coordinator is not None:
            lease = self._renew_watchdog_lease(lease)
            if lease is None:
                result["lease_lost"] = 1
                return result

        remaining_deletes = self._orphan_reap_limits.max_deletes
        for backend, reconciler in self._provider_reconcilers.items():
            if remaining_deletes <= 0:
                break
            terminator = self._provider_terminators.get(backend)
            if terminator is None:
                continue
            for organization_id in self.store.list_organization_ids():
                if remaining_deletes <= 0:
                    break
                try:
                    observations = list(
                        reconciler.list_resources(organization_id)
                    )
                except Exception:
                    logger.exception(
                        "Failed to list provider resources for orphan cleanup "
                        "(backend=%s, organization_id=%s)",
                        backend,
                        organization_id,
                    )
                    continue
                try:
                    known: set[str] | None = (
                        self.store.known_provider_resource_ids(
                            organization_id, backend
                        )
                    )
                except Exception:
                    logger.exception(
                        "Failed to read known provider resources for orphan "
                        "cleanup (backend=%s, organization_id=%s)",
                        backend,
                        organization_id,
                    )
                    known = None
                    liveness = LivenessReport.failed(
                        "failed to load known provider resources"
                    )
                candidates: list[ReapCandidate] = []
                observed_by_id: dict[str, str] = {}
                for raw_observation in observations:
                    observation = normalize_observation(
                        raw_observation, now=now_utc
                    )
                    if observation is None:
                        continue
                    if (
                        known is not None
                        and observation.provider_resource_id not in known
                        and self._requires_provenance_classification(
                            observation
                        )
                    ):
                        (
                            classification,
                            reason,
                            sbx_id,
                            inc_id,
                            prov_status,
                        ) = self._classify_unknown_resource(
                            organization_id=organization_id,
                            backend=backend,
                            observation=observation,
                        )
                        if classification in {"ambiguous", "response_loss"}:
                            self.store.upsert_quarantined_resource(
                                organization_id=organization_id,
                                backend=backend,
                                provider_resource_id=observation.provider_resource_id,
                                classification=classification,
                                reason=reason,
                                sandbox_id=sbx_id,
                                incarnation_id=inc_id,
                                provenance_status=prov_status,
                                observed_at=observation.observed_at,
                            )
                            result["orphans_quarantined"] += 1
                            continue
                    obs_created = (
                        provider_timestamp(observation.created_at)
                        if isinstance(observation.created_at, str)
                        else None
                    )
                    if obs_created is not None:
                        created_at = obs_created
                    else:
                        first_seen_key = (
                            organization_id,
                            backend,
                            observation.provider_resource_id,
                        )
                        with self._orphan_first_seen_lock:
                            if first_seen_key not in self._orphan_first_seen:
                                self._orphan_first_seen[first_seen_key] = (
                                    now_utc
                                )
                            created_at = self._orphan_first_seen[first_seen_key]
                    labels: dict[str, str] = {}
                    if observation.organization_id is not None:
                        labels["organization_id"] = observation.organization_id
                    if observation.backend is not None:
                        labels["backend"] = observation.backend
                    candidates.append(
                        ReapCandidate(
                            resource_id=observation.provider_resource_id,
                            created_at=created_at,
                            state=observation.status,
                            labels=labels,
                            labels_complete=observation.labels_complete,
                        )
                    )
                    if observation.provider_resource_id not in observed_by_id:
                        observed_by_id[observation.provider_resource_id] = (
                            observation.observed_at
                        )
                if known is not None:
                    unreferenced = {
                        candidate.resource_id
                        for candidate in candidates
                        if isinstance(candidate.resource_id, str)
                        and candidate.resource_id.strip()
                        and candidate.resource_id not in known
                    }
                    liveness = LivenessReport.from_facts(
                        in_use=known, not_in_use=unreferenced
                    )

                def _is_owned(
                    candidate: ReapCandidate,
                    expected_org: str = organization_id,
                    expected_backend: str = backend,
                ) -> bool:
                    obs_org = candidate.labels.get("organization_id")
                    obs_backend = candidate.labels.get("backend")
                    return obs_org in {None, expected_org} and obs_backend in {
                        None,
                        expected_backend,
                    }

                pass_limits = replace(
                    self._orphan_reap_limits,
                    max_deletes=remaining_deletes,
                )
                plan = plan_reap(
                    candidates,
                    liveness,
                    now=now_utc,
                    is_owned=_is_owned,
                    deletable_states=PROVIDER_STATUSES - {"unknown"},
                    limits=pass_limits,
                )
                for candidate in plan.deletes:
                    if remaining_deletes <= 0:
                        break
                    resource_id = candidate.resource_id
                    claim_id = self.store.claim_orphan_cleanup(
                        organization_id=organization_id,
                        backend=backend,
                        provider_resource_id=resource_id,
                        observed_at=observed_by_id[resource_id],
                        claimed_at=timestamp,
                        stale_before=stale_before,
                    )
                    if claim_id is None:
                        continue
                    if not self.store.renew_orphan_cleanup_claim(
                        backend,
                        resource_id,
                        claim_id=claim_id,
                        claimed_at=self._now().isoformat(),
                    ):
                        continue
                    remaining_deletes -= 1
                    try:
                        _invoke_terminator(
                            terminator, organization_id, resource_id
                        )
                        with self._orphan_first_seen_lock:
                            self._orphan_first_seen.pop(
                                (organization_id, backend, resource_id), None
                            )
                    except Exception:
                        cleanup_status = "failed"
                    else:
                        cleanup_status = "deleted"
                    completed = self.store.complete_orphan_cleanup(
                        backend,
                        resource_id,
                        claim_id=claim_id,
                        status=cleanup_status,
                        completed_at=timestamp,
                    )
                    if not completed:
                        continue
                    if cleanup_status == "deleted":
                        result["orphans_deleted"] += 1
                        continue
                    result["orphan_failures"] += 1
                    configuration = self.store.get_alert_configuration(
                        organization_id
                    )
                    if configuration.failed_cleanup_enabled:
                        dedupe_key = (
                            "failed_cleanup:orphan:"
                            f"{backend}:{resource_id}:"
                            f"{timestamp}"
                        )
                        _, payload_bytes = build_webhook_payload(
                            event_id=dedupe_key,
                            event_type="failed_cleanup",
                            organization_id=organization_id,
                            sandbox_id=None,
                            backend=backend,
                            occurred_at=timestamp,
                            details={
                                "provider_resource_id": resource_id,
                                "reason": "orphan_cleanup_failed",
                            },
                        )
                        self.store.record_alert_with_webhooks(
                            organization_id,
                            alert_type="failed_cleanup",
                            severity="critical",
                            message="Orphan provider cleanup failed.",
                            resource_type="provider_resource",
                            resource_id=resource_id,
                            dedupe_key=dedupe_key,
                            created_at=timestamp,
                            webhook_payload_json=payload_bytes.decode("utf-8"),
                        )
        if self._lease_coordinator is not None:
            lease = self._renew_watchdog_lease(lease)
            if lease is None:
                result["lease_lost"] = 1
                return result
        for organization_id in self.store.list_organization_ids():
            self._evaluate_alerts(organization_id)
        if self._lease_coordinator is not None:
            lease = self._renew_watchdog_lease(lease)
            if lease is None:
                result["lease_lost"] = 1
                return result
        try:
            webhook_stats = self.dispatch_pending_webhooks(limit=50)
            result["webhooks_delivered"] = webhook_stats["delivered"]
            result["webhooks_retried"] = webhook_stats["retried"]
            result["webhooks_dead_lettered"] = webhook_stats["dead_lettered"]
        except Exception:
            logger.exception("Failed to dispatch pending webhooks in watchdog")
        self.metrics.record_watchdog_run(
            outcome="success",
            errors={
                "expired_failed": result["expired_failed"],
                "idle_failed": result["idle_failed"],
                "reconciliation_errors": result["reconciliation_errors"],
                "orphan_failures": result["orphan_failures"],
            },
        )
        return result

    def _supervised_destroy(
        self, record: SandboxRecord, timestamp: str, *, reason: str
    ) -> bool:
        """Destroy a sandbox this supervisor claimed; False if cleanup failed."""
        idle = reason == "idle_timeout"
        with self._runtime_lock:
            runtime = self._runtimes.pop(record.id, None)
            self._runtime_attachment_records.pop(record.id, None)
        coordinator = self._attachment_coordinators.get(record.backend)
        if coordinator is not None:
            coordinator.forget(
                record.organization_id,
                record.id,
                release_transport=runtime is None,
            )
        retained = False
        try:
            if runtime is not None:
                _destroy_runtime(runtime, backend=record.backend)
            elif (
                record.provider_resource_id
                and record.backend in self._provider_terminators
            ):
                _invoke_terminator(
                    self._provider_terminators[record.backend],
                    record.organization_id,
                    record.provider_resource_id,
                )
            else:
                raise RuntimeError("provider terminator is unavailable")
        except Exception:
            error = normalize_provider_error(
                RuntimeError("supervised cleanup failed"),
                backend=record.backend,
                op="destroy",
            )
            self.store.fail_termination(
                record.id,
                timestamp=timestamp,
                error=provider_error_payload(error),
                expected_version=record.version,
            )
            if idle and runtime is not None:
                # Idle cleanup is retried on a later pass; keep the only handle
                # that can reach the provider without a terminator. A failed
                # sandbox is never executable through it.
                with self._runtime_lock:
                    self._runtimes.setdefault(record.id, runtime)
                retained = True
            configuration = self.store.get_alert_configuration(
                record.organization_id
            )
            if configuration.failed_cleanup_enabled:
                dedupe_key = (
                    f"failed_cleanup:sandbox:{record.id}:idle_timeout"
                    if idle
                    else f"failed_cleanup:sandbox:{record.id}:{timestamp}"
                )
                _, payload_bytes = build_webhook_payload(
                    event_id=dedupe_key,
                    event_type="failed_cleanup",
                    organization_id=record.organization_id,
                    sandbox_id=record.id,
                    backend=record.backend,
                    occurred_at=timestamp,
                    details={
                        "provider_resource_id": record.provider_resource_id,
                        "reason": reason,
                    },
                )
                self.store.record_alert_with_webhooks(
                    record.organization_id,
                    alert_type="failed_cleanup",
                    severity="critical",
                    message=(
                        "Idle sandbox cleanup failed."
                        if idle
                        else "Expired sandbox cleanup failed."
                    ),
                    resource_type="sandbox",
                    resource_id=record.id,
                    # Idle cleanup retries until it succeeds: alert once per
                    # sandbox rather than once per attempt.
                    dedupe_key=dedupe_key,
                    created_at=timestamp,
                    webhook_payload_json=payload_bytes.decode("utf-8"),
                )
            return False
        finally:
            if runtime is not None and not retained:
                release_owned_transport(runtime)
        self.store.mark_lifecycle(
            record.id,
            "destroyed",
            timestamp,
            reason=reason,
        )
        final = self.store.get_sandbox_internal(record.id)
        self._record_lifecycle_estimate(
            final,
            timestamp,
            observation_id=(
                f"watchdog-idle:{record.id}:{record.last_activity_at}"
                if idle
                else f"watchdog-expiry:{record.id}:{record.expires_at}"
            ),
        )
        return True

    def _evaluate_alerts(self, organization_id: str) -> None:
        configuration = self.store.get_alert_configuration(organization_id)
        when = self._now()
        timestamp = when.isoformat()
        if configuration.budget_threshold_percent is not None:
            self._accrue_organization(organization_id, timestamp=timestamp)
            summary = self.store.policy_summary(
                organization_id, timestamp=timestamp
            )
            policy = summary["policy"]
            usage = summary["usage"]
            budget_windows = (
                (
                    "hourly",
                    policy.hourly_spend_limit_usd,
                    usage["hourly_spend_usd"],
                    when.strftime("%Y-%m-%dT%H"),
                ),
                (
                    "daily",
                    policy.daily_spend_limit_usd,
                    usage["daily_spend_usd"],
                    when.strftime("%Y-%m-%d"),
                ),
            )
            for label, limit, current, bucket in budget_windows:
                if limit is None or Decimal(limit) <= 0:
                    continue
                percentage = Decimal(current) / Decimal(limit) * 100
                if percentage >= configuration.budget_threshold_percent:
                    self.store.record_alert(
                        organization_id,
                        alert_type="budget_threshold",
                        severity="warning",
                        message=(
                            f"{label.capitalize()} spend reached "
                            f"{int(percentage)}% of its budget."
                        ),
                        resource_type="organization",
                        resource_id=organization_id,
                        dedupe_key=f"budget:{label}:{bucket}",
                        created_at=timestamp,
                    )
        if configuration.repeated_failures_count is not None:
            since = (
                when
                - timedelta(
                    minutes=configuration.repeated_failures_window_minutes
                )
            ).isoformat()
            failures = self.store.failed_sandbox_count(
                organization_id, since=since
            )
            if failures >= configuration.repeated_failures_count:
                self.store.record_alert(
                    organization_id,
                    alert_type="repeated_failures",
                    severity="critical",
                    message=(
                        f"{failures} sandbox failures occurred in the configured "
                        "window."
                    ),
                    resource_type="organization",
                    resource_id=organization_id,
                    dedupe_key=(
                        "failures:"
                        f"{when.strftime('%Y-%m-%dT%H')}:"
                        f"{configuration.repeated_failures_count}"
                    ),
                    created_at=timestamp,
                )
        if configuration.long_running_secs is not None:
            started_before = (
                when - timedelta(seconds=configuration.long_running_secs)
            ).isoformat()
            for sandbox_id in self.store.long_running_sandboxes(
                organization_id, started_before=started_before
            ):
                self.store.record_alert(
                    organization_id,
                    alert_type="long_running",
                    severity="warning",
                    message="Sandbox exceeded the configured runtime threshold.",
                    resource_type="sandbox",
                    resource_id=sandbox_id,
                    dedupe_key=f"long_running:{sandbox_id}",
                    created_at=timestamp,
                )
        if configuration.stale_observation_secs is not None:
            cutoff = (
                when - timedelta(seconds=configuration.stale_observation_secs)
            ).isoformat()
            for record in self.store.stale_observation_sandboxes(
                organization_id, observed_before=cutoff
            ):
                last_seen = (
                    record.last_provider_observed_at
                    or record.running_at
                    or record.created_at
                )
                dedupe_key = f"stale_observation:{record.id}:{last_seen}"
                _, payload_bytes = build_webhook_payload(
                    event_id=dedupe_key,
                    event_type="stale_observation",
                    organization_id=organization_id,
                    sandbox_id=record.id,
                    backend=record.backend,
                    occurred_at=timestamp,
                    details={
                        "last_provider_observed_at": (
                            record.last_provider_observed_at
                        ),
                        "last_seen_at": last_seen,
                        "stale_observation_secs": (
                            configuration.stale_observation_secs
                        ),
                        "status": record.status,
                    },
                )
                self.store.record_alert_with_webhooks(
                    organization_id,
                    alert_type="stale_observation",
                    severity="warning",
                    message=(
                        f"Sandbox {record.id} has no fresh provider "
                        f"observation since {last_seen}."
                    ),
                    resource_type="sandbox",
                    resource_id=record.id,
                    dedupe_key=dedupe_key,
                    created_at=timestamp,
                    webhook_payload_json=payload_bytes.decode("utf-8"),
                )
        if configuration.unexpected_exit_enabled:
            # Retry durable unexpected_exit alert/webhook emission across all
            # pages for confirmed unexpected exits whose immediate write failed.
            offset = 0
            while True:
                issues, next_offset = self.store.list_lifecycle_issues(
                    organization_id,
                    issue_type="unexpected_exit",
                    offset=offset,
                    limit=100,
                )
                for issue in issues:
                    observed_at = issue["last_provider_observed_at"]
                    observed_status = issue["observed_state"] or (
                        "missing" if issue["provider_missing"] else None
                    )
                    if observed_at is None or observed_status not in {
                        "failed",
                        "terminated",
                        "missing",
                    }:
                        continue
                    self._emit_unexpected_exit_alert_and_webhooks(
                        organization_id,
                        sandbox_id=issue["sandbox_id"],
                        backend=issue["backend"],
                        provider_resource_id=issue["provider_resource_id"],
                        observed_status=observed_status,
                        observed_at=observed_at,
                        last_error=issue["error_summary"],
                        reported_at=timestamp,
                    )
                if next_offset is None:
                    break
                offset = next_offset

    def _supervision_loop(self) -> None:
        while not self._supervisor_stop.wait(self._supervision_interval_secs):
            try:
                self.run_watchdog_once()
            except Exception:
                self.metrics.record_watchdog_run(
                    outcome="error", errors={"exception": 1}
                )
                logger.exception("Lifecycle supervision pass failed")
                continue

    def _provider_public_status(
        self, backend: str, stored: dict | None
    ) -> dict:
        settings = self._provider_settings.get(backend, {})
        configured = self._provider_is_configured(backend, settings)
        return {
            "backend": backend,
            "configured": configured,
            "status": stored["status"] if stored else "unknown",
            "checked_at": stored["checked_at"] if stored else None,
            "message": stored["message"] if stored else "Not checked yet.",
        }

    @staticmethod
    def _provider_is_configured(backend: str, settings: dict[str, str]) -> bool:
        if backend in {"local", "docker", "ray", "safehouse", "monty"}:
            return True
        return bool(settings) and all(
            bool(value) for value in settings.values()
        )

    def _record_lifecycle_estimate(
        self,
        record: SandboxRecord,
        end_at: str,
        *,
        observation_id: str,
        provider_cost: Decimal | None = None,
        currency: str | None = None,
    ) -> None:
        started = record.provisioning_at or record.created_at
        seconds = max(
            Decimal(0),
            Decimal(
                str(
                    (
                        datetime.fromisoformat(end_at)
                        - datetime.fromisoformat(started)
                    ).total_seconds()
                )
            ),
        )
        rate = Decimal(record.hourly_rate_usd)
        if rate == 0 and provider_cost is None:
            return
        estimate = seconds * rate / Decimal(3600)
        self.store.record_lifecycle_cost(
            organization_id=record.organization_id,
            sandbox_id=record.id,
            observation_id=observation_id,
            billable_seconds=seconds,
            estimated_cost_usd=estimate,
            provider_reported_cost_usd=provider_cost,
            customer_markup=self._customer_markup,
            currency=currency or record.currency,
            pricing_source=(
                "provider"
                if provider_cost is not None
                else record.pricing_source
            ),
            timestamp=end_at,
        )

    @staticmethod
    def _retry_status(error: Exception, cleanup_status: object) -> str:
        outcome = getattr(error, "outcome", ErrorOutcome.UNKNOWN)
        if outcome is ErrorOutcome.UNKNOWN or cleanup_status == "unknown":
            return "blocked_cleanup_unknown"
        return (
            "retryable"
            if getattr(error, "retryable", False)
            else "not_retryable"
        )
