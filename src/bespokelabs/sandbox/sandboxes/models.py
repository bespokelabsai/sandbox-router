"""Value objects used by the sandbox control plane."""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal

from bespokelabs.sandbox.authority.models import (
    IssuedAPIKey as IssuedAPIKey,
)
from bespokelabs.sandbox.authority.models import (
    Principal as Principal,
)


@dataclass(frozen=True)
class SandboxRecord:
    """Tenant-scoped metadata for a sandbox runtime."""

    id: str
    organization_id: str
    backend: str
    status: str
    config: dict
    created_at: str
    destroyed_at: str | None = None
    error: str | None = None
    attempt_count: int = 0
    latest_error: dict | None = None
    retry_status: str = "not_applicable"
    cleanup_status: str | None = None
    provider_resource_id: str | None = None
    requested_at: str | None = None
    provisioning_at: str | None = None
    running_at: str | None = None
    stopping_at: str | None = None
    terminated_at: str | None = None
    failed_at: str | None = None
    last_provider_observed_at: str | None = None
    hourly_rate_usd: str = "0"
    currency: str = "USD"
    pricing_source: str = "bundled"
    cost_state: str = "estimated"
    provider_missing: bool = False
    creator_api_key_id: str | None = None
    creator_api_key_name: str | None = None
    version: int = 1
    expires_at: str | None = None
    terminated_by_api_key_id: str | None = None
    terminated_by_api_key_name: str | None = None
    termination_reason: str | None = None
    last_activity_at: str | None = None
    idle_timeout_secs: int | None = None
    labels: dict[str, str] = field(default_factory=dict)
    provider_uid: str | None = None
    desired_state: str = "running"
    observed_state: str | None = None
    incarnation_id: str | None = None
    resource_hold: bool = False
    change_seq: int = 0
    owner_ref: str | None = None
    approval_id: str | None = None
    suspended_at: str | None = None
    suspended_secs: float = 0.0
    account: str | None = None


@dataclass(frozen=True)
class OrganizationPolicy:
    """Tenant-owned sandbox and spend guardrails."""

    organization_id: str
    max_concurrent_sandboxes: int | None = None
    hourly_spend_limit_usd: str | None = None
    daily_spend_limit_usd: str | None = None
    allowed_backends: tuple[str, ...] | None = None
    allowed_gpu_types: tuple[str, ...] | None = None
    max_sandbox_lifetime_secs: int | None = None
    version: int = 1
    updated_at: str | None = None
    updated_by_api_key_id: str | None = None
    create_approval_mode: str = "ignored"
    max_concurrent_jobs: int | None = None
    max_concurrent_job_gpus: int | None = None
    max_job_spend_hourly_usd: str | None = None
    max_job_spend_daily_usd: str | None = None


@dataclass(frozen=True)
class AlertConfiguration:
    """Tenant thresholds for durable operational alert events."""

    organization_id: str
    budget_threshold_percent: int | None = None
    repeated_failures_count: int | None = None
    repeated_failures_window_minutes: int = 60
    provider_degradation_enabled: bool = True
    long_running_secs: int | None = None
    failed_cleanup_enabled: bool = True
    unexpected_exit_enabled: bool = True
    stale_observation_secs: int | None = None
    version: int = 1
    updated_at: str | None = None
    updated_by_api_key_id: str | None = None


@dataclass(frozen=True)
class RetentionPolicy:
    """Tenant retention periods for operational and audit history."""

    organization_id: str
    operational_days: int = 90
    audit_days: int = 365
    version: int = 1
    updated_at: str | None = None
    updated_by_api_key_id: str | None = None
    # New fields go last so positional construction keeps working.
    snapshot_retention_days: int | None = None


@dataclass(frozen=True)
class CostSummary:
    """Aggregated provider and customer cost for one grouping key."""

    key: str
    runtime_seconds: Decimal
    provider_cost_usd: Decimal
    customer_cost_usd: Decimal
