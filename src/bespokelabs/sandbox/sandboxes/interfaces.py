"""Storage interfaces the hosted sandbox service depends on.

``SandboxService`` and its HTTP routes call only the methods listed here, so a
store that implements them can replace the SQLite one. The methods are split
the way they can be moved to another database: ``SandboxRecordStore`` is the
sandbox rows and the claims several service instances race for, and
``SandboxStore`` adds everything else the service needs. Nothing here imports
a database driver.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from contextlib import AbstractContextManager
from datetime import datetime
from decimal import Decimal
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

from bespokelabs.sandbox.authority.interfaces import (
    AuthorityStore as AuthorityStore,
)
from bespokelabs.sandbox.authority.interfaces import (
    SeedableAuthorityStore as SeedableAuthorityStore,
)

from .models import (
    AlertConfiguration,
    CostSummary,
    IssuedAPIKey,
    OrganizationPolicy,
    Principal,
    RetentionPolicy,
    SandboxRecord,
)
from .reconciliation import ProviderObservation

if TYPE_CHECKING:
    from .attachments import (
        AttachmentDescriptor,
        AttachmentRecord,
        SandboxAuthority,
    )


@runtime_checkable
class AttachmentStorage(Protocol):
    """Durable runtime-attachment descriptors and binding versions.

    ``transaction()`` yields an opaque handle. Callers pass it back as
    ``connection`` and never run statements on it themselves; only the
    storage knows what it is. Given a handle, ``transaction(handle)`` joins
    the caller's open transaction instead of starting one, and leaves commit
    and rollback to the caller. Within one transaction the sandbox authority,
    the attachment row and the binding version read are consistent with each
    other and cannot be changed by another writer before it ends. A
    transaction that lost a race for that raises ``AttachmentConflict``.
    """

    def initialize(self) -> None:
        ...

    def transaction(self, connection: Any = None) -> AbstractContextManager:
        ...

    def load_authority(
        self, organization_id: str, sandbox_id: str, *, connection: Any
    ) -> SandboxAuthority:
        """Load the tenant-scoped sandbox row; raise if it is not visible."""
        ...

    def load(
        self, organization_id: str, sandbox_id: str, *, connection: Any
    ) -> AttachmentRecord:
        ...

    def publish(
        self,
        organization_id: str,
        sandbox_id: str,
        descriptor: AttachmentDescriptor,
        *,
        expected_generation: int,
        connection: Any = None,
    ) -> AttachmentRecord:
        ...

    def invalidate(
        self,
        organization_id: str,
        sandbox_id: str,
        *,
        expected_generation: int | None = None,
        connection: Any = None,
    ) -> bool:
        """Tombstone in the lifecycle transaction, optionally generation-CAS."""
        ...

    def load_binding(self, binding_id: str, *, connection: Any) -> tuple | None:
        """Return ``(version, backend, account_scope, digest, state)``."""
        ...

    def save_binding(
        self, binding_id: str, metadata: tuple, *, connection: Any
    ) -> None:
        """Record a binding as active; never accept an older or altered one."""
        ...

    def revoke_binding(self, binding_id: str, *, connection: Any) -> None:
        ...


@runtime_checkable
class SandboxRecordStore(Protocol):
    """Sandbox records, their lifecycle transitions, and supervision claims.

    Every transition is atomic and fenced by the row's current state, and
    where the caller passes one, by its ``version``. A claim hands each
    sandbox or orphaned resource to exactly one caller at a time.
    """

    def claim_sandbox_creation(
        self,
        organization_id: str,
        backend: str,
        config: dict,
        *,
        idempotency_key: str | None = None,
        request_payload: dict | None = None,
        timestamp: str | None = None,
        hourly_rate_usd: Decimal = Decimal("0"),
        currency: str = "USD",
        pricing_source: str = "bundled",
        creator_api_key_id: str | None = None,
        enforce_policy: bool = False,
        labels: dict[str, str] | None = None,
        incarnation_id: str | None = None,
        owner_ref: str | None = None,
        approval_id: str | None = None,
        account: str | None = None,
        max_total_concurrent_sandboxes: int | None = None,
        max_account_concurrent_sandboxes: int | None = None,
    ) -> tuple[SandboxRecord, bool]:
        """Atomically claim a logical create and its first provider attempt."""
        ...

    def find_idempotent_sandbox(
        self,
        organization_id: str,
        idempotency_key: str,
        request_payload: dict,
    ) -> SandboxRecord | None:
        """Return an existing sandbox for *idempotency_key* or raise on conflict."""
        ...

    def advance_sandbox_creation_failover(
        self,
        sandbox_id: str,
        *,
        next_backend: str,
        next_hourly_rate_usd: Decimal,
        error: dict | None = None,
        retry_status: str = "safe_to_retry",
        cleanup_status: str | None = None,
        timestamp: str | None = None,
        next_incarnation_id: str | None = None,
        next_account: str | None = None,
        next_max_account_concurrent_sandboxes: int | None = None,
    ) -> None:
        """Record a failed attempt and atomically switch to *next_backend*."""
        ...

    def complete_sandbox_creation(
        self,
        sandbox_id: str,
        *,
        status: str,
        error: dict | None = None,
        retry_status: str = "not_applicable",
        cleanup_status: str | None = None,
        provider_resource_id: str | None = None,
        provider_uid: str | None = None,
        timestamp: str | None = None,
        hourly_rate_usd: Decimal | None = None,
        publish_attachment: Callable[[Any], None] | None = None,
    ) -> None:
        """Finish creation, publishing optional metadata in the same transaction."""
        ...

    def get_sandbox(
        self, organization_id: str, sandbox_id: str
    ) -> SandboxRecord:
        ...

    def get_sandbox_internal(self, sandbox_id: str) -> SandboxRecord:
        """Load a sandbox for trusted lifecycle workers without tenant input."""
        ...

    def list_sandboxes(
        self, organization_id: str, *, labels: dict[str, str] | None = None
    ) -> list[SandboxRecord]:
        """List a tenant's sandboxes, optionally only those with all *labels*."""
        ...

    def count_sandboxes_by_backend_and_status(
        self,
    ) -> list[tuple[str, str, int]]:
        """Return ``(backend, status, count)`` aggregates without tenant data."""
        ...

    def list_sandbox_changes(
        self,
        organization_id: str,
        *,
        limit: int = 100,
        cursor: tuple[int, str] | None = None,
    ) -> tuple[list[SandboxRecord], tuple[int, str] | None, bool]:
        """Return sandboxes ordered by ``(change_seq ASC, id ASC)``."""
        ...

    def list_accruable_sandboxes(
        self, organization_id: str
    ) -> list[SandboxRecord]:
        """Return only sandboxes whose lifecycle cost still needs accrual."""
        ...

    def update_sandbox_network(
        self, organization_id: str, sandbox_id: str, network: dict
    ) -> None:
        """Persist the last applied policy without changing the create fingerprint."""
        ...

    def touch_sandbox_activity(
        self, sandbox_ids: Iterable[str], timestamp: str
    ) -> None:
        """Record that running sandboxes were used at ``timestamp``."""
        ...

    def extend_sandbox_lifetime(
        self,
        organization_id: str,
        sandbox_id: str,
        *,
        extend_secs: int,
        now: str,
        approval_id: str | None = None,
    ) -> SandboxRecord:
        """Atomically extend ``expires_at`` and optionally consume ``approval_id``."""
        ...

    def begin_termination(
        self,
        organization_id: str,
        sandbox_id: str,
        *,
        timestamp: str,
        expected_version: int | None = None,
    ) -> SandboxRecord:
        """Atomically move a sandbox to stopping with optional revision check."""
        ...

    def mark_sandbox_suspended(
        self, organization_id: str, sandbox_id: str, *, timestamp: str
    ) -> SandboxRecord:
        """Atomically transition a running sandbox to suspended."""
        ...

    def mark_sandbox_resumed(
        self, organization_id: str, sandbox_id: str, *, timestamp: str
    ) -> SandboxRecord:
        """Atomically transition a suspended sandbox back to running."""
        ...

    def fail_termination(
        self,
        sandbox_id: str,
        *,
        timestamp: str,
        error: dict,
        expected_version: int | None = None,
    ) -> None:
        # An RPC error is not proof of termination, regardless of error code or
        # message. Fence late callbacks against both closure and newer attempts.
        ...

    def mark_lifecycle(
        self,
        sandbox_id: str,
        status: str,
        timestamp: str,
        *,
        actor_api_key_id: str | None = None,
        reason: str | None = None,
    ) -> None:
        ...

    def resource_is_held(self, sandbox_id: str) -> bool:
        """Accounting uncertainty, never attachment or cleanup authority."""
        ...

    def claim_expired_sandboxes(
        self,
        *,
        timestamp: str,
        owner: str,
        stale_before: str,
        exclude_ids: Iterable[str] = (),
    ) -> list[SandboxRecord]:
        """Claim expired resources, deferring active in-process lifecycle work."""
        ...

    def claim_idle_sandboxes(
        self,
        *,
        timestamp: str,
        owner: str,
        stale_before: str,
        default_idle_timeout_secs: float | None,
        exclude_ids: Iterable[str] = (),
    ) -> list[SandboxRecord]:
        """Claim running sandboxes unused for longer than their idle timeout."""
        ...

    def list_organization_ids(self) -> list[str]:
        ...

    def known_provider_resource_ids(
        self, organization_id: str, backend: str
    ) -> set[str]:
        ...

    def claim_orphan_cleanup(
        self,
        *,
        organization_id: str,
        backend: str,
        provider_resource_id: str,
        observed_at: str,
        claimed_at: str,
        stale_before: str,
    ) -> str | None:
        ...

    def renew_orphan_cleanup_claim(
        self,
        backend: str,
        provider_resource_id: str,
        *,
        claim_id: str,
        claimed_at: str,
    ) -> bool:
        """Renew a still-current claim immediately before provider deletion."""
        ...

    def complete_orphan_cleanup(
        self,
        backend: str,
        provider_resource_id: str,
        *,
        claim_id: str,
        status: str,
        completed_at: str,
    ) -> bool:
        ...

    def record_snapshot(
        self,
        organization_id: str,
        *,
        backend: str,
        snapshot_id: str,
        sandbox_id: str,
        kind: str | None,
        created_at: str,
    ) -> dict:
        """Record the organization that owns a snapshot; never reassign one."""
        ...

    def snapshot_owner(self, backend: str, snapshot_id: str) -> str | None:
        """Return the organization that owns a recorded snapshot, if any."""
        ...

    def list_snapshots(self, organization_id: str) -> list[dict]:
        """List a tenant's recorded snapshots, newest first."""
        ...

    def get_snapshot(
        self,
        organization_id: str,
        snapshot_id: str,
        *,
        backend: str | None = None,
    ) -> dict | None:
        """Return one tenant-owned snapshot record, or ``None`` if absent."""
        ...

    def delete_snapshot(
        self,
        organization_id: str,
        snapshot_id: str,
        *,
        backend: str | None = None,
    ) -> dict | None:
        """Delete one tenant-owned snapshot record and return it, or ``None``."""
        ...

    def list_all_snapshots(self) -> list[dict]:
        """List all recorded snapshots across organizations (for storage reaping)."""
        ...

    def referenced_snapshot_ids(self) -> set[tuple[str, str]]:
        """Return ``(backend, snapshot_id)`` pairs referenced by non-terminal sandboxes."""
        ...

    def find_creation_attempt_by_incarnation(
        self, organization_id: str, incarnation_id: str
    ) -> dict | None:
        """Look up a creation attempt by its incarnation token within a tenant."""
        ...

    def upsert_quarantined_resource(
        self,
        *,
        organization_id: str,
        backend: str,
        provider_resource_id: str,
        classification: str,
        reason: str,
        observed_at: str,
        sandbox_id: str | None = None,
        incarnation_id: str | None = None,
        provenance_status: str = "missing",
    ) -> dict:
        """Record or refresh an ambiguous or response-loss provider resource."""
        ...

    def list_quarantined_resources(
        self,
        organization_id: str,
        *,
        status: str | None = None,
        backend: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict]:
        """List tenant-scoped quarantined provider resources."""
        ...

    def get_quarantined_resource(
        self, organization_id: str, quarantine_id: str
    ) -> dict:
        """Load one tenant-scoped quarantined resource or raise NotFoundError."""
        ...

    def claim_quarantine_termination(
        self,
        organization_id: str,
        quarantine_id: str,
        *,
        claimed_at: str,
        stale_before: str,
        claim_token: str,
    ) -> dict:
        """Atomically claim a quarantined or stale-terminating entry before RPC."""
        ...

    def release_quarantine_termination(
        self,
        organization_id: str,
        quarantine_id: str,
        *,
        claim_token: str,
    ) -> bool:
        """Return a terminating quarantine entry to quarantined if token matches."""
        ...

    def resolve_quarantined_resource(
        self,
        organization_id: str,
        quarantine_id: str,
        *,
        status: str,
        evidence: str,
        actor_api_key_id: str | None = None,
        resolved_at: str,
        expected_claim_token: str | None = None,
    ) -> dict:
        """Mark a quarantined resource resolved with operator evidence."""
        ...


@runtime_checkable
class SandboxStore(SandboxRecordStore, AuthorityStore, Protocol):
    """Everything ``SandboxService`` and the sandboxes API ask of a store.

    Besides sandbox records: organizations and API keys, dashboard sessions,
    audit, policies, alerts, retention, provider health and reconciliation,
    executions and their usage, lifecycle cost, resource samples, and exports.
    """

    attachment_repository: AttachmentStorage

    def ping(self) -> None:
        """Verify database readiness with a lightweight read query."""
        ...

    def create_organization(self, name: str) -> dict[str, str]:
        ...

    def issue_api_key(
        self,
        organization_id: str,
        *,
        name: str,
        scopes: Iterable[str] = ("*",),
        expires_at: str | None = None,
    ) -> IssuedAPIKey:
        ...

    def authenticate(
        self, secret: str, *, timestamp: str | None = None
    ) -> Principal:
        ...

    def revoke_api_key(self, organization_id: str, key_id: str) -> None:
        ...

    def rotate_api_key(
        self,
        organization_id: str,
        key_id: str,
        *,
        overlap_secs: int = 3600,
        name: str | None = None,
        timestamp: str | None = None,
    ) -> tuple[IssuedAPIKey, str]:
        """Issue a replacement API key and schedule expiration of the old key."""
        ...

    def list_api_keys(self, organization_id: str) -> list[dict]:
        ...

    def create_web_session(
        self,
        secret: str,
        *,
        ttl_seconds: int,
        timestamp: str | None = None,
    ) -> tuple[str, str, str, Principal]:
        """Exchange an API key for an opaque, hashed browser session."""
        ...

    def authenticate_web_session(
        self, token: str, *, timestamp: str | None = None
    ) -> tuple[Principal, str]:
        """Authenticate a non-revoked browser session and its source key."""
        ...

    def validate_session_csrf(self, session_id: str, token: str | None) -> bool:
        ...

    def session_csrf_token(self, session_id: str) -> str:
        """Return the stable, pepper-derived token for an active session."""
        ...

    def revoke_web_session(
        self, session_id: str, *, timestamp: str | None = None
    ) -> None:
        ...

    def record_audit(
        self,
        organization_id: str,
        *,
        action: str,
        outcome: str,
        created_at: str,
        api_key_id: str | None = None,
        session_id: str | None = None,
        resource_type: str | None = None,
        resource_id: str | None = None,
        details: dict | None = None,
    ) -> str:
        """Append a redacted audit record; no update API is exposed."""
        ...

    def list_audit(
        self, organization_id: str, *, offset: int, limit: int
    ) -> tuple[list[dict], int | None]:
        ...

    def get_policy(self, organization_id: str) -> OrganizationPolicy:
        ...

    def set_policy(
        self,
        organization_id: str,
        *,
        actor_api_key_id: str,
        max_concurrent_sandboxes: int | None,
        hourly_spend_limit_usd: Decimal | None,
        daily_spend_limit_usd: Decimal | None,
        allowed_backends: Iterable[str] | None,
        allowed_gpu_types: Iterable[str] | None,
        max_sandbox_lifetime_secs: int | None,
        create_approval_mode: str = "ignored",
        update_create_approval_mode: bool = False,
        max_concurrent_jobs: int | None = None,
        update_max_concurrent_jobs: bool = False,
        max_concurrent_job_gpus: int | None = None,
        update_max_concurrent_job_gpus: bool = False,
        max_job_spend_hourly_usd: Decimal | None = None,
        update_max_job_spend_hourly_usd: bool = False,
        max_job_spend_daily_usd: Decimal | None = None,
        update_max_job_spend_daily_usd: bool = False,
        timestamp: str | None = None,
    ) -> OrganizationPolicy:
        ...

    def policy_summary(
        self, organization_id: str, *, timestamp: str | None = None
    ) -> dict:
        ...

    def get_alert_configuration(
        self, organization_id: str
    ) -> AlertConfiguration:
        ...

    def set_alert_configuration(
        self,
        organization_id: str,
        *,
        actor_api_key_id: str,
        budget_threshold_percent: int | None,
        repeated_failures_count: int | None,
        repeated_failures_window_minutes: int,
        provider_degradation_enabled: bool,
        long_running_secs: int | None,
        failed_cleanup_enabled: bool,
        unexpected_exit_enabled: bool = True,
        stale_observation_secs: int | None = None,
        update_unexpected_exit_enabled: bool = True,
        update_stale_observation_secs: bool = True,
        timestamp: str | None = None,
    ) -> AlertConfiguration:
        ...

    def record_alert(
        self,
        organization_id: str,
        *,
        alert_type: str,
        severity: str,
        message: str,
        dedupe_key: str,
        created_at: str,
        resource_type: str | None = None,
        resource_id: str | None = None,
    ) -> bool:
        ...

    def record_alert_with_webhooks(
        self,
        organization_id: str,
        *,
        alert_type: str,
        severity: str,
        message: str,
        dedupe_key: str,
        created_at: str,
        webhook_payload_json: str,
        resource_type: str | None = None,
        resource_id: str | None = None,
    ) -> bool:
        ...

    def list_alerts(
        self, organization_id: str, *, offset: int, limit: int
    ) -> tuple[list[dict], int | None]:
        ...

    def failed_sandbox_count(self, organization_id: str, *, since: str) -> int:
        ...

    def long_running_sandboxes(
        self, organization_id: str, *, started_before: str
    ) -> list[str]:
        ...

    def stale_observation_sandboxes(
        self, organization_id: str, *, observed_before: str
    ) -> list[SandboxRecord]:
        ...

    def list_lifecycle_issues(
        self,
        organization_id: str,
        *,
        issue_type: str | None = None,
        backend: str | None = None,
        stale_before: str | None = None,
        offset: int = 0,
        limit: int = 50,
    ) -> tuple[list[dict], int | None]:
        ...

    def create_webhook_subscription(
        self,
        organization_id: str,
        *,
        url: str,
        signing_secret: str,
        event_types: Iterable[str],
        actor_api_key_id: str | None = None,
        created_at: str | None = None,
    ) -> dict:
        ...

    def list_webhook_subscriptions(self, organization_id: str) -> list[dict]:
        ...

    def delete_webhook_subscription(
        self,
        organization_id: str,
        webhook_id: str,
        *,
        deleted_at: str | None = None,
    ) -> bool:
        ...

    def enqueue_webhook_events(
        self,
        organization_id: str,
        *,
        event_id: str,
        event_type: str,
        payload_json: str,
        created_at: str,
    ) -> int:
        ...

    def claim_due_webhook_deliveries(
        self,
        *,
        now: str,
        claim_token: str,
        lease_expires_at: str,
        max_attempts: int = 5,
        limit: int = 50,
    ) -> list[dict]:
        ...

    def update_webhook_delivery(
        self,
        delivery_id: str,
        *,
        expected_claim_token: str,
        status: str,
        attempt_count: int,
        next_attempt_at: str,
        last_status_code: int | None = None,
        last_error: str | None = None,
        updated_at: str,
    ) -> bool:
        ...

    def list_webhook_deliveries(
        self,
        organization_id: str,
        *,
        subscription_id: str | None = None,
        limit: int = 50,
    ) -> list[dict]:
        ...

    def get_retention_policy(self, organization_id: str) -> RetentionPolicy:
        ...

    def set_retention_policy(
        self,
        organization_id: str,
        *,
        actor_api_key_id: str,
        operational_days: int,
        audit_days: int,
        snapshot_retention_days: int | None = None,
        update_snapshot_retention: bool = True,
        timestamp: str | None = None,
    ) -> RetentionPolicy:
        ...

    def apply_retention(
        self, organization_id: str, *, timestamp: str
    ) -> dict[str, int]:
        ...

    def record_provider_health(
        self,
        backend: str,
        *,
        status: str,
        checked_at: str,
        message: str,
        actor_api_key_id: str | None,
    ) -> bool:
        """Keep the newest check; return whether this one was kept."""
        ...

    def list_provider_health(self) -> dict[str, dict]:
        ...

    def sandbox_lifecycle_costs(
        self, organization_id: str, sandbox_ids: Iterable[str]
    ) -> dict[str, dict[str, str | None]]:
        """Return latest lifecycle cost rows keyed by ``sandbox_id``."""
        ...

    def record_lifecycle_cost(
        self,
        *,
        organization_id: str,
        sandbox_id: str,
        observation_id: str,
        billable_seconds: Decimal,
        estimated_cost_usd: Decimal,
        provider_reported_cost_usd: Decimal | None,
        customer_markup: Decimal,
        currency: str,
        pricing_source: str,
        timestamp: str,
    ) -> bool:
        ...

    def reconcile_provider_observation(
        self,
        organization_id: str,
        sandbox_id: str,
        *,
        backend: str,
        observation: ProviderObservation,
        customer_markup: Decimal,
        now: datetime | None = None,
        diagnostics: dict[str, bool] | None = None,
    ) -> bool:
        """Atomically fence identity/order, persist evidence, and meter its window."""
        ...

    def sandbox_detail(self, organization_id: str, sandbox_id: str) -> dict:
        """Return tenant-scoped operational history for a sandbox."""
        ...

    def fingerprint_execution_request(self, payload: dict) -> str:
        """Key an ordinary execution's canonical request digest with the store pepper."""
        ...

    def begin_execution(
        self,
        organization_id: str,
        sandbox_id: str,
        request_id: str,
        *,
        request_fingerprint: str | None = None,
    ) -> tuple[str, dict | None]:
        ...

    def finish_execution(
        self,
        execution_id: str,
        response: dict,
        *,
        agent_usage: dict | None = None,
    ) -> None:
        ...

    def fail_execution(
        self, execution_id: str, error: str, *, agent_usage: dict | None = None
    ) -> None:
        ...

    def get_execution(
        self, organization_id: str, sandbox_id: str, execution_id: str
    ) -> dict:
        """Return a stored execution record for a tenant-owned sandbox."""
        ...

    def cancel_execution(
        self, organization_id: str, sandbox_id: str, execution_id: str
    ) -> dict:
        """Mark a running execution as cancelled; idempotent if already done."""
        ...

    def cached_execution(
        self,
        organization_id: str,
        sandbox_id: str,
        request_id: str,
        fingerprint: str,
    ) -> dict | None:
        """Replay a verified result without needing a live sandbox runtime."""
        ...

    def cached_agent_execution(
        self,
        organization_id: str,
        sandbox_id: str,
        request_id: str,
        fingerprint: str,
    ) -> dict | None:
        """Replay completed agent requests even after runtime shutdown/restart."""
        ...

    def record_runtime_usage(
        self,
        *,
        organization_id: str,
        sandbox_id: str,
        execution_id: str | None,
        request_id: str,
        runtime_seconds: Decimal,
        provider_cost_usd: Decimal,
        customer_cost_usd: Decimal,
        price_version: str,
    ) -> bool:
        ...

    def record_resource_sample(
        self, organization_id: str, sandbox_id: str, sample: dict
    ) -> None:
        """Keep the latest 240 observations, excluding terminated sandboxes."""
        ...

    def resource_samples(
        self, organization_id: str, sandbox_id: str
    ) -> list[dict]:
        """Return bounded, tenant-scoped history in chronological order."""
        ...

    def prune_resource_samples(self, before: str) -> None:
        """Expire telemetry independently of billing/audit retention."""
        ...

    def agent_runs(
        self,
        organization_id: str,
        *,
        sandbox_id: str | None = None,
        start: str | None = None,
        end: str | None = None,
    ) -> list[dict]:
        """Read durable, tenant-scoped run usage; timestamps use [start, end)."""
        ...

    def summarize_agent_usage(
        self,
        organization_id: str,
        *,
        group_by: str = "sandbox",
        start: str | None = None,
        end: str | None = None,
    ) -> dict[str, dict]:
        ...

    def summarize_costs(
        self,
        organization_id: str,
        *,
        group_by: str = "sandbox",
        start: str | None = None,
        end: str | None = None,
    ) -> list[CostSummary]:
        ...

    def export_rows(
        self,
        organization_id: str,
        *,
        kind: str,
        offset: int,
        limit: int,
    ) -> tuple[list[str], list[dict], int | None]:
        """Read one tenant-scoped page for a stable CSV export contract."""
        ...
