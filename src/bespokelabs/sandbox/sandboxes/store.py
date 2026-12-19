"""SQLite persistence for API keys, sandbox metadata, and usage ledgers."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
import uuid
from collections.abc import Callable, Iterable
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

from bespokelabs.sandbox.authority.crypto import (
    api_key_digest as api_key_digest,
)
from bespokelabs.sandbox.common.usage import (
    DEFAULT_USAGE_LIMIT,
    validate_usage_list_args,
)
from bespokelabs.sandbox.sandboxes.accounting import LifecycleAccounting
from bespokelabs.sandbox.sandboxes.attachments import AttachmentRepository
from bespokelabs.sandbox.sandboxes.costs import (
    sandbox_detail_from_rows,
    summarize_cost_rows,
)
from bespokelabs.sandbox.sandboxes.errors import (
    AuthenticationError,
    ConflictError,
    NotFoundError,
    PolicyDeniedError,
)
from bespokelabs.sandbox.sandboxes.executions import (
    agent_run_from_row,
    replay_cached_execution,
    replay_claimed_execution,
    summarize_agent_runs,
    validate_agent_grouping,
)
from bespokelabs.sandbox.sandboxes.labels import labels_match
from bespokelabs.sandbox.sandboxes.models import (
    AlertConfiguration,
    CostSummary,
    IssuedAPIKey,
    OrganizationPolicy,
    Principal,
    RetentionPolicy,
    SandboxRecord,
)
from bespokelabs.sandbox.sandboxes.policy import (
    normalized_policy_values,
    policy_from_row,
    policy_violation,
    spend_window_starts,
    sum_amounts,
)
from bespokelabs.sandbox.sandboxes.router import NoBackendCapacityError
from bespokelabs.sandbox.sandboxes.security import (
    redact_payload,
    sanitize_execution_response,
)


def _fk_api_key_id(value: str | None) -> str | None:
    """Return *value* only if it can reference an ``api_keys(id)`` row."""
    if value is None or value.startswith("tok:"):
        return None
    return value


_SCHEMA = """
CREATE TABLE IF NOT EXISTS organizations (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id),
    name TEXT NOT NULL,
    key_prefix TEXT NOT NULL,
    key_digest TEXT NOT NULL UNIQUE,
    scopes_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_used_at TEXT,
    expires_at TEXT,
    revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS api_keys_org_idx
    ON api_keys(organization_id);

CREATE TABLE IF NOT EXISTS sandboxes (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id),
    backend TEXT NOT NULL,
    status TEXT NOT NULL,
    config_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    destroyed_at TEXT,
    error TEXT
);
CREATE INDEX IF NOT EXISTS sandboxes_org_idx
    ON sandboxes(organization_id, created_at);

CREATE TABLE IF NOT EXISTS executions (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id),
    sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
    request_id TEXT NOT NULL,
    status TEXT NOT NULL,
    response_json TEXT,
    error TEXT,
    created_at TEXT NOT NULL,
    completed_at TEXT,
    UNIQUE(organization_id, sandbox_id, request_id)
);

CREATE TABLE IF NOT EXISTS usage_events (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id),
    sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
    execution_id TEXT REFERENCES executions(id),
    request_id TEXT NOT NULL,
    metric TEXT NOT NULL,
    quantity TEXT NOT NULL,
    unit TEXT NOT NULL,
    provider_cost_usd TEXT NOT NULL,
    customer_cost_usd TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(organization_id, sandbox_id, request_id, metric)
);
CREATE INDEX IF NOT EXISTS usage_events_org_idx
    ON usage_events(organization_id, created_at);

CREATE TABLE IF NOT EXISTS ledger_entries (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(id),
    sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
    usage_event_id TEXT NOT NULL REFERENCES usage_events(id),
    kind TEXT NOT NULL,
    amount_usd TEXT NOT NULL,
    price_version TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(usage_event_id, kind)
);
"""

_MIGRATIONS = (
    (
        1,
        (
            "ALTER TABLE sandboxes ADD COLUMN idempotency_key TEXT",
            "ALTER TABLE sandboxes ADD COLUMN request_fingerprint TEXT",
            "ALTER TABLE sandboxes ADD COLUMN provider_resource_id TEXT",
            "ALTER TABLE sandboxes ADD COLUMN latest_error_json TEXT",
            "ALTER TABLE sandboxes ADD COLUMN retry_status TEXT NOT NULL "
            "DEFAULT 'not_applicable'",
            "ALTER TABLE sandboxes ADD COLUMN cleanup_status TEXT",
            "CREATE UNIQUE INDEX sandboxes_org_idempotency_idx "
            "ON sandboxes(organization_id, idempotency_key) "
            "WHERE idempotency_key IS NOT NULL",
            """
            CREATE TABLE sandbox_creation_attempts (
                id TEXT PRIMARY KEY,
                sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
                attempt_number INTEGER NOT NULL,
                status TEXT NOT NULL,
                error_json TEXT,
                retry_status TEXT NOT NULL,
                cleanup_status TEXT,
                provider_resource_id TEXT,
                started_at TEXT NOT NULL,
                completed_at TEXT,
                UNIQUE(sandbox_id, attempt_number)
            )
            """,
            "CREATE INDEX sandbox_creation_attempts_sandbox_idx "
            "ON sandbox_creation_attempts(sandbox_id, attempt_number)",
        ),
    ),
    (
        2,
        (
            "ALTER TABLE sandboxes ADD COLUMN requested_at TEXT",
            "ALTER TABLE sandboxes ADD COLUMN provisioning_at TEXT",
            "ALTER TABLE sandboxes ADD COLUMN running_at TEXT",
            "ALTER TABLE sandboxes ADD COLUMN stopping_at TEXT",
            "ALTER TABLE sandboxes ADD COLUMN terminated_at TEXT",
            "ALTER TABLE sandboxes ADD COLUMN failed_at TEXT",
            "ALTER TABLE sandboxes ADD COLUMN last_provider_observed_at TEXT",
            "ALTER TABLE sandboxes ADD COLUMN hourly_rate_usd TEXT NOT NULL DEFAULT '0'",
            "ALTER TABLE sandboxes ADD COLUMN currency TEXT NOT NULL DEFAULT 'USD'",
            "ALTER TABLE sandboxes ADD COLUMN pricing_source TEXT NOT NULL DEFAULT 'bundled'",
            "ALTER TABLE sandboxes ADD COLUMN cost_state TEXT NOT NULL DEFAULT 'estimated'",
            "ALTER TABLE sandboxes ADD COLUMN provider_missing INTEGER NOT NULL DEFAULT 0",
            """
            CREATE TABLE lifecycle_costs (
                sandbox_id TEXT PRIMARY KEY REFERENCES sandboxes(id),
                organization_id TEXT NOT NULL,
                billable_seconds TEXT NOT NULL,
                estimated_cost_usd TEXT NOT NULL,
                provider_reported_cost_usd TEXT,
                effective_cost_usd TEXT NOT NULL,
                customer_cost_usd TEXT NOT NULL,
                currency TEXT NOT NULL,
                pricing_source TEXT NOT NULL,
                cost_state TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE lifecycle_ledger_entries (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL,
                sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
                observation_id TEXT NOT NULL,
                provider_delta_usd TEXT NOT NULL,
                customer_delta_usd TEXT NOT NULL,
                cost_state TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE(sandbox_id, observation_id)
            )
            """,
            "CREATE INDEX lifecycle_ledger_org_idx ON lifecycle_ledger_entries(organization_id, created_at)",
            """
            UPDATE sandboxes SET requested_at = created_at,
                provisioning_at = created_at
            WHERE requested_at IS NULL
            """,
        ),
    ),
    (
        3,
        (
            "ALTER TABLE lifecycle_ledger_entries ADD COLUMN billable_seconds_delta TEXT NOT NULL DEFAULT '0'",
            """
            CREATE TABLE lifecycle_observations (
                sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
                observation_id TEXT NOT NULL,
                PRIMARY KEY(sandbox_id, observation_id)
            )
            """,
            """
            INSERT INTO lifecycle_observations(sandbox_id, observation_id)
            SELECT sandbox_id, observation_id FROM lifecycle_ledger_entries
            """,
            """
            UPDATE lifecycle_ledger_entries
            SET billable_seconds_delta = COALESCE(
                (SELECT lc.billable_seconds FROM lifecycle_costs lc
                 WHERE lc.sandbox_id = lifecycle_ledger_entries.sandbox_id),
                '0'
            )
            WHERE rowid = (
                SELECT MAX(previous.rowid)
                FROM lifecycle_ledger_entries previous
                WHERE previous.sandbox_id = lifecycle_ledger_entries.sandbox_id
            )
            """,
        ),
    ),
    (
        4,
        (
            "ALTER TABLE sandboxes ADD COLUMN creator_api_key_id TEXT REFERENCES api_keys(id)",
            "ALTER TABLE sandboxes ADD COLUMN version INTEGER NOT NULL DEFAULT 1",
            "CREATE INDEX sandboxes_org_status_idx ON sandboxes(organization_id, status, created_at)",
            """
            CREATE TABLE provider_observations (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL,
                sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
                observation_id TEXT NOT NULL,
                provider_resource_id TEXT,
                status TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                provider_cost_usd TEXT,
                currency TEXT,
                missing INTEGER NOT NULL DEFAULT 0,
                UNIQUE(sandbox_id, observation_id)
            )
            """,
            "CREATE INDEX provider_observations_sandbox_idx ON provider_observations(sandbox_id, observed_at)",
        ),
    ),
    (
        5,
        (
            "ALTER TABLE sandboxes ADD COLUMN expires_at TEXT",
            "ALTER TABLE sandboxes ADD COLUMN terminated_by_api_key_id TEXT REFERENCES api_keys(id)",
            "ALTER TABLE sandboxes ADD COLUMN termination_reason TEXT",
            "ALTER TABLE sandboxes ADD COLUMN supervision_owner TEXT",
            "ALTER TABLE sandboxes ADD COLUMN supervision_claimed_at TEXT",
            """
            CREATE TABLE organization_policies (
                organization_id TEXT PRIMARY KEY REFERENCES organizations(id),
                max_concurrent_sandboxes INTEGER,
                hourly_spend_limit_usd TEXT,
                daily_spend_limit_usd TEXT,
                allowed_backends_json TEXT,
                allowed_gpu_types_json TEXT,
                max_sandbox_lifetime_secs INTEGER,
                version INTEGER NOT NULL DEFAULT 1,
                updated_at TEXT NOT NULL,
                updated_by_api_key_id TEXT REFERENCES api_keys(id)
            )
            """,
            """
            CREATE TABLE policy_denials (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                api_key_id TEXT REFERENCES api_keys(id),
                policy TEXT NOT NULL,
                message TEXT NOT NULL,
                backend TEXT,
                gpu TEXT,
                requested_timeout_secs INTEGER,
                current_value TEXT,
                limit_value TEXT,
                created_at TEXT NOT NULL
            )
            """,
            "CREATE INDEX policy_denials_org_created_idx ON policy_denials(organization_id, created_at)",
            """
            CREATE TABLE provider_health (
                backend TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                checked_at TEXT NOT NULL,
                message TEXT NOT NULL,
                checked_by_api_key_id TEXT REFERENCES api_keys(id)
            )
            """,
            """
            CREATE TABLE orphan_cleanups (
                backend TEXT NOT NULL,
                provider_resource_id TEXT NOT NULL,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                status TEXT NOT NULL,
                observed_at TEXT NOT NULL,
                completed_at TEXT,
                PRIMARY KEY(backend, provider_resource_id)
            )
            """,
            "CREATE INDEX sandboxes_expiry_idx ON sandboxes(expires_at, status)",
        ),
    ),
    (
        6,
        (
            """
            CREATE TABLE web_sessions (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                api_key_id TEXT NOT NULL REFERENCES api_keys(id),
                token_digest TEXT NOT NULL UNIQUE,
                csrf_digest TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_used_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                revoked_at TEXT
            )
            """,
            "CREATE INDEX web_sessions_org_expiry_idx ON web_sessions(organization_id, expires_at)",
            """
            CREATE TABLE alert_configurations (
                organization_id TEXT PRIMARY KEY REFERENCES organizations(id),
                budget_threshold_percent INTEGER,
                repeated_failures_count INTEGER,
                repeated_failures_window_minutes INTEGER NOT NULL DEFAULT 60,
                provider_degradation_enabled INTEGER NOT NULL DEFAULT 1,
                long_running_secs INTEGER,
                failed_cleanup_enabled INTEGER NOT NULL DEFAULT 1,
                version INTEGER NOT NULL DEFAULT 1,
                updated_at TEXT NOT NULL,
                updated_by_api_key_id TEXT REFERENCES api_keys(id)
            )
            """,
            """
            CREATE TABLE alert_events (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                alert_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                message TEXT NOT NULL,
                resource_type TEXT,
                resource_id TEXT,
                dedupe_key TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE(organization_id, dedupe_key)
            )
            """,
            "CREATE INDEX alert_events_org_created_idx ON alert_events(organization_id, created_at DESC)",
            """
            CREATE TABLE audit_log (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                api_key_id TEXT REFERENCES api_keys(id),
                session_id TEXT REFERENCES web_sessions(id),
                action TEXT NOT NULL,
                resource_type TEXT,
                resource_id TEXT,
                outcome TEXT NOT NULL,
                details_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """,
            "CREATE INDEX audit_log_org_created_idx ON audit_log(organization_id, created_at DESC)",
            """
            CREATE TABLE retention_policies (
                organization_id TEXT PRIMARY KEY REFERENCES organizations(id),
                operational_days INTEGER NOT NULL DEFAULT 90,
                audit_days INTEGER NOT NULL DEFAULT 365,
                version INTEGER NOT NULL DEFAULT 1,
                updated_at TEXT NOT NULL,
                updated_by_api_key_id TEXT REFERENCES api_keys(id)
            )
            """,
            "CREATE INDEX ledger_entries_org_created_idx ON ledger_entries(organization_id, created_at)",
        ),
    ),
    (
        7,
        ("ALTER TABLE orphan_cleanups ADD COLUMN claimed_at TEXT",),
    ),
    (
        8,
        ("ALTER TABLE orphan_cleanups ADD COLUMN claim_id TEXT",),
    ),
    (
        9,
        (
            "ALTER TABLE executions ADD COLUMN request_fingerprint TEXT",
            """CREATE TABLE agent_usage (
                execution_id TEXT PRIMARY KEY REFERENCES executions(id),
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
                usage_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )""",
            "CREATE INDEX agent_usage_org_created_idx ON agent_usage(organization_id, created_at)",
        ),
    ),
    (
        10,
        (
            """CREATE TABLE resource_samples (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
                collected_at TEXT NOT NULL,
                sample_json TEXT NOT NULL
            )""",
            "CREATE INDEX resource_samples_sandbox_idx ON resource_samples(organization_id, sandbox_id, id)",
            "CREATE INDEX resource_samples_time_idx ON resource_samples(collected_at)",
        ),
    ),
    (
        11,
        (
            "ALTER TABLE sandboxes ADD COLUMN resource_hold INTEGER NOT NULL DEFAULT 0 CHECK(resource_hold IN (0, 1))",
            # Observation rows include rejected diagnostics, NOT proof that a
            # terminal transition applied. Only durable end timestamps exclude
            # an ambiguous prior stop/allocation from this conservative backfill.
            """UPDATE sandboxes SET resource_hold=1
               WHERE status='failed' AND terminated_at IS NULL
               AND destroyed_at IS NULL
               AND (stopping_at IS NOT NULL OR cleanup_status='unknown'
                    OR retry_status='blocked_cleanup_unknown'
                    OR (provider_resource_id IS NOT NULL
                        AND COALESCE(cleanup_status, 'unknown')
                            NOT IN ('deleted', 'not_found')))""",
        ),
    ),
    (
        12,
        (
            "ALTER TABLE sandboxes ADD COLUMN last_activity_at TEXT",
            "ALTER TABLE sandboxes ADD COLUMN idle_timeout_secs INTEGER",
            "ALTER TABLE sandboxes ADD COLUMN supervision_reason TEXT",
            # Earlier use of an existing sandbox was never recorded. Start its
            # idle clock at the upgrade, which can only postpone a reap; rows
            # left NULL are never idle-reaped.
            """UPDATE sandboxes
               SET last_activity_at = strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now')
               WHERE status = 'running'""",
        ),
    ),
    (
        13,
        (
            "ALTER TABLE sandboxes ADD COLUMN labels_json TEXT NOT NULL DEFAULT '{}'",
        ),
    ),
    (
        14,
        (
            """CREATE TABLE sandbox_snapshots (
                backend TEXT NOT NULL,
                snapshot_id TEXT NOT NULL,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
                kind TEXT,
                created_at TEXT NOT NULL,
                PRIMARY KEY(backend, snapshot_id)
            )""",
            "CREATE INDEX sandbox_snapshots_org_idx ON sandbox_snapshots(organization_id, created_at)",
        ),
    ),
    (
        15,
        (
            "ALTER TABLE sandboxes ADD COLUMN provider_uid TEXT",
            "ALTER TABLE sandboxes ADD COLUMN desired_state TEXT NOT NULL DEFAULT 'running'",
            "UPDATE sandboxes SET desired_state = 'terminated' "
            "WHERE status IN ('stopping', 'destroyed', 'terminated') "
            "OR (status = 'failed' AND stopping_at IS NOT NULL)",
            "ALTER TABLE sandboxes ADD COLUMN observed_state TEXT",
            "ALTER TABLE sandboxes ADD COLUMN incarnation_id TEXT",
            "ALTER TABLE sandbox_creation_attempts ADD COLUMN incarnation_id TEXT",
            "CREATE INDEX sandbox_creation_attempts_incarnation_idx "
            "ON sandbox_creation_attempts(incarnation_id)",
            """CREATE TABLE orphan_quarantine (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                backend TEXT NOT NULL,
                provider_resource_id TEXT NOT NULL,
                classification TEXT NOT NULL
                    CHECK(classification IN ('verified_orphan', 'response_loss', 'ambiguous')),
                reason TEXT NOT NULL,
                sandbox_id TEXT,
                incarnation_id TEXT,
                provenance_status TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'quarantined'
                    CHECK(status IN ('quarantined', 'terminating', 'resolved_terminated', 'resolved_dismissed')),
                first_seen_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                operator_evidence TEXT,
                resolved_by_api_key_id TEXT REFERENCES api_keys(id),
                resolved_at TEXT,
                claim_token TEXT,
                UNIQUE(backend, provider_resource_id)
            )""",
            "CREATE INDEX orphan_quarantine_org_status_idx "
            "ON orphan_quarantine(organization_id, status, last_seen_at)",
        ),
    ),
    (
        16,
        (
            "ALTER TABLE alert_configurations ADD COLUMN unexpected_exit_enabled INTEGER NOT NULL DEFAULT 1",
            "ALTER TABLE alert_configurations ADD COLUMN stale_observation_secs INTEGER",
            """CREATE TABLE webhook_subscriptions (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                url TEXT NOT NULL,
                signing_secret TEXT NOT NULL,
                event_types_json TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                created_by_api_key_id TEXT REFERENCES api_keys(id),
                deleted_at TEXT
            )""",
            "CREATE INDEX webhook_subscriptions_org_idx "
            "ON webhook_subscriptions(organization_id, enabled, created_at)",
            """CREATE TABLE webhook_deliveries (
                id TEXT PRIMARY KEY,
                subscription_id TEXT NOT NULL REFERENCES webhook_subscriptions(id),
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                event_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                status TEXT NOT NULL
                    CHECK(status IN ('pending', 'delivering', 'delivered', 'dead_letter')),
                attempt_count INTEGER NOT NULL DEFAULT 0,
                next_attempt_at TEXT NOT NULL,
                claim_token TEXT,
                claimed_at TEXT,
                lease_expires_at TEXT,
                last_status_code INTEGER,
                last_error TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                UNIQUE(subscription_id, event_id)
            )""",
            "CREATE INDEX webhook_deliveries_due_idx "
            "ON webhook_deliveries(status, next_attempt_at, created_at)",
            "CREATE INDEX webhook_deliveries_org_idx "
            "ON webhook_deliveries(organization_id, created_at)",
        ),
    ),
    (
        17,
        (
            "ALTER TABLE sandboxes ADD COLUMN change_seq INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE sandboxes ADD COLUMN owner_ref TEXT",
            "ALTER TABLE sandboxes ADD COLUMN approval_id TEXT",
            """CREATE TABLE IF NOT EXISTS sandbox_change_seq (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                seq INTEGER NOT NULL
            )""",
            "UPDATE sandboxes SET change_seq = rowid WHERE change_seq = 0",
            "INSERT OR REPLACE INTO sandbox_change_seq (id, seq) "
            "VALUES (1, COALESCE((SELECT MAX(change_seq) FROM sandboxes), 0))",
            "CREATE INDEX idx_sandboxes_org_change_seq "
            "ON sandboxes(organization_id, change_seq, id)",
        ),
    ),
    (
        18,
        (
            "ALTER TABLE organization_policies "
            "ADD COLUMN create_approval_mode TEXT NOT NULL DEFAULT 'ignored' "
            "CHECK(create_approval_mode IN ('ignored', 'accepted', 'required'))",
            "CREATE INDEX IF NOT EXISTS sandboxes_approval_idx "
            "ON sandboxes(organization_id, approval_id) "
            "WHERE approval_id IS NOT NULL",
        ),
    ),
    (
        19,
        (
            "ALTER TABLE organization_policies "
            "ADD COLUMN max_concurrent_jobs INTEGER "
            "CHECK(max_concurrent_jobs IS NULL OR max_concurrent_jobs >= 0)",
            "ALTER TABLE organization_policies "
            "ADD COLUMN max_concurrent_job_gpus INTEGER "
            "CHECK(max_concurrent_job_gpus IS NULL OR max_concurrent_job_gpus >= 0)",
            "ALTER TABLE organization_policies "
            "ADD COLUMN max_job_spend_hourly_usd TEXT",
            "ALTER TABLE organization_policies "
            "ADD COLUMN max_job_spend_daily_usd TEXT",
        ),
    ),
    (
        20,
        (
            "ALTER TABLE sandboxes ADD COLUMN suspended_at TEXT",
            "ALTER TABLE sandboxes ADD COLUMN suspended_secs REAL NOT NULL DEFAULT 0.0",
            "ALTER TABLE retention_policies "
            "ADD COLUMN snapshot_retention_days INTEGER "
            "CHECK(snapshot_retention_days IS NULL OR snapshot_retention_days >= 1)",
        ),
    ),
)

_LIFECYCLE_ISSUE_TYPES = frozenset(
    {
        "unexpected_exit",
        "stale_observation",
        "failed_cleanup",
        "provider_missing",
        "resource_hold",
    }
)


def _classify_lifecycle_issues(
    record: SandboxRecord, *, stale_before: str | None
) -> list[str]:
    issues: list[str] = []
    if (
        (
            record.running_at is not None
            or record.last_provider_observed_at is not None
        )
        and record.status in {"failed", "terminated", "destroyed"}
        and record.terminated_by_api_key_id is None
        and record.termination_reason is None
        and record.desired_state == "running"
    ):
        issues.append("unexpected_exit")
    if stale_before is not None and record.status in {
        "creating",
        "running",
        "stopping",
    }:
        last_seen = (
            record.last_provider_observed_at
            or record.running_at
            or record.created_at
        )
        if last_seen < stale_before:
            issues.append("stale_observation")
    if record.cleanup_status == "failed" or (
        record.status == "failed" and record.stopping_at is not None
    ):
        issues.append("failed_cleanup")
    if record.provider_missing:
        issues.append("provider_missing")
    if record.resource_hold:
        issues.append("resource_hold")
    return issues


def _redacted_error_summary(record: SandboxRecord) -> str | None:
    raw = record.error
    if raw is None and isinstance(record.latest_error, dict):
        raw = record.latest_error.get("message") or record.latest_error.get(
            "error"
        )
    if raw is None:
        return None
    return str(redact_payload(str(raw)))[:500]


def _lifecycle_issue_item(
    record: SandboxRecord,
    issue_types: list[str],
    *,
    selected_issue_type: str | None,
) -> dict:
    primary = (
        selected_issue_type
        if selected_issue_type in issue_types
        else issue_types[0]
    )
    return {
        "sandbox_id": record.id,
        "backend": record.backend,
        "status": record.status,
        "desired_state": record.desired_state,
        "observed_state": record.observed_state,
        "provider_resource_id": record.provider_resource_id,
        "issue_type": primary,
        "issue_types": issue_types,
        "provider_missing": record.provider_missing,
        "resource_hold": record.resource_hold,
        "cleanup_status": record.cleanup_status,
        "last_provider_observed_at": record.last_provider_observed_at,
        "created_at": record.created_at,
        "error_summary": _redacted_error_summary(record),
    }


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex}"


def _normalize_expiration(value: str | None) -> str | None:
    if value is None:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ValueError("expires_at must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise ValueError("expires_at must include a timezone")
    return parsed.astimezone(timezone.utc).isoformat()


def session_csrf_value(pepper: bytes, session_id: str) -> str:
    """Stable CSRF token derived from a dashboard session, for every store."""
    digest = hmac.new(
        pepper, f"dashboard-csrf:{session_id}".encode(), hashlib.sha256
    ).hexdigest()
    return f"csrf_{digest}"


def request_fingerprint(pepper: bytes, payload: dict) -> str:
    """Keyed digest of a canonical request, for every store."""
    canonical = json.dumps(
        payload, sort_keys=True, separators=(",", ":")
    ).encode()
    return hmac.new(pepper, canonical, hashlib.sha256).hexdigest()


def _elapsed_suspended_secs(
    suspended_at: str | None, timestamp: str, existing: float = 0.0
) -> float:
    """Add elapsed seconds since *suspended_at* to *existing*, clamped >= 0."""
    base = float(existing or 0.0)
    if not suspended_at:
        return base
    try:
        start = datetime.fromisoformat(suspended_at)
        end = datetime.fromisoformat(timestamp)
        delta = (end - start).total_seconds()
    except (TypeError, ValueError):
        return base
    return base + max(0.0, delta)


def snapshot_from_row(row, organization_id: str) -> dict:
    """Return a snapshot record for its owner, for every store."""
    if row["organization_id"] != organization_id:
        raise ConflictError("snapshot is recorded for another organization")
    return {
        key: row[key]
        for key in (
            "snapshot_id",
            "backend",
            "sandbox_id",
            "kind",
            "created_at",
        )
    }


def _parse_time_bound(value: str | None, name: str) -> datetime | None:
    if value is None:
        return None
    try:
        parsed = datetime.fromisoformat(
            f"{value[:-1]}+00:00" if value.endswith("Z") else value
        )
    except ValueError as exc:
        raise ValueError(f"{name} must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{name} must include a timezone")
    return parsed.astimezone(timezone.utc)


class SQLiteStore(LifecycleAccounting):
    """Small durable store suitable for a single control-plane deployment.

    A separate connection is opened per operation, which keeps this safe for
    FastAPI's worker threads. Production deployments can retain the service
    interface and replace this class with a Postgres implementation.
    """

    def __init__(self, path: str | Path, *, key_pepper: str) -> None:
        if not key_pepper:
            raise ValueError("key_pepper must not be empty")
        self._path = str(path)
        self._pepper = key_pepper.encode()
        self._initialize()
        self.attachment_repository = AttachmentRepository(self.connect)
        self.attachment_repository.initialize()

    def connect(self) -> sqlite3.Connection:
        """Open a caller-owned connection to this store's database.

        Extensions must close it and own their transaction boundaries. This
        preserves connection configuration without exposing storage internals.
        """
        return self._connect()

    @staticmethod
    def _next_sandbox_change_seq(connection: sqlite3.Connection) -> int:
        connection.execute(
            "UPDATE sandbox_change_seq SET seq = seq + 1 WHERE id = 1"
        )
        return int(
            connection.execute(
                "SELECT seq FROM sandbox_change_seq WHERE id = 1"
            ).fetchone()[0]
        )

    def _invalidate_attachment(
        self, connection: sqlite3.Connection, sandbox_id: str
    ) -> None:
        row = connection.execute(
            "SELECT organization_id FROM sandboxes WHERE id=?", (sandbox_id,)
        ).fetchone()
        if row is not None:
            self.attachment_repository.invalidate(
                row[0], sandbox_id, connection=connection
            )

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self._path, timeout=30)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    def ping(self) -> None:
        """Verify database readiness with a lightweight read query."""
        with self._connect() as connection:
            connection.execute("SELECT 1").fetchone()

    def _initialize(self) -> None:
        Path(self._path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.executescript(_SCHEMA)
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    applied_at TEXT NOT NULL
                )
                """
            )
            applied = {
                row[0]
                for row in connection.execute(
                    "SELECT version FROM schema_migrations"
                )
            }
            # Include DDL in the migration transaction: a crash between adding
            # the hold column, backfill, and version stamp must roll back all.
            connection.execute("BEGIN IMMEDIATE")
            for version, statements in _MIGRATIONS:
                if version in applied:
                    continue
                for statement in statements:
                    connection.execute(statement)
                connection.execute(
                    "INSERT INTO schema_migrations(version, applied_at) "
                    "VALUES (?, ?)",
                    (version, _now()),
                )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS sandbox_accounts (
                    sandbox_id TEXT PRIMARY KEY REFERENCES sandboxes(id),
                    account TEXT NOT NULL
                )
                """
            )

    def create_organization(self, name: str) -> dict[str, str]:
        name = name.strip()
        if not name:
            raise ValueError("organization name must not be empty")
        organization_id = _id("org")
        created_at = _now()
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO organizations(id, name, created_at) VALUES (?, ?, ?)",
                (organization_id, name, created_at),
            )
        return {
            "id": organization_id,
            "name": name,
            "created_at": created_at,
        }

    def ensure_organization(self, name: str) -> dict[str, str]:
        """Return the oldest organization with this name, creating it if absent."""
        name = name.strip()
        if not name:
            raise ValueError("organization name must not be empty")
        with self._connect() as connection:
            # Take the write lock first so two callers cannot both insert.
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT id, name, created_at FROM organizations "
                "WHERE name = ? ORDER BY created_at, id LIMIT 1",
                (name,),
            ).fetchone()
            if row is not None:
                return dict(row)
            organization = {
                "id": _id("org"),
                "name": name,
                "created_at": _now(),
            }
            connection.execute(
                "INSERT INTO organizations(id, name, created_at) VALUES (?, ?, ?)",
                tuple(organization.values()),
            )
        return organization

    def issue_api_key(
        self,
        organization_id: str,
        *,
        name: str,
        scopes: Iterable[str] = ("*",),
        expires_at: str | None = None,
    ) -> IssuedAPIKey:
        name = name.strip()
        if not name:
            raise ValueError("API-key name must not be empty")
        normalized_scopes = tuple(sorted(set(scopes)))
        if not normalized_scopes:
            raise ValueError("at least one API-key scope is required")
        secret = "bsk_live_" + secrets.token_urlsafe(32)
        prefix = secret[:17]
        key_id = _id("key")
        created_at = _now()
        expires_at = _normalize_expiration(expires_at)
        try:
            with self._connect() as connection:
                connection.execute(
                    """
                    INSERT INTO api_keys(
                        id, organization_id, name, key_prefix, key_digest,
                        scopes_json, created_at, expires_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        key_id,
                        organization_id,
                        name,
                        prefix,
                        self._digest(secret),
                        json.dumps(normalized_scopes),
                        created_at,
                        expires_at,
                    ),
                )
        except sqlite3.IntegrityError as exc:
            raise NotFoundError("organization not found") from exc
        return IssuedAPIKey(
            id=key_id,
            organization_id=organization_id,
            name=name,
            prefix=prefix,
            scopes=normalized_scopes,
            secret=secret,
            created_at=created_at,
        )

    def authenticate(
        self, secret: str, *, timestamp: str | None = None
    ) -> Principal:
        if not secret.startswith("bsk_live_"):
            raise AuthenticationError("invalid API key")
        now_iso = _normalize_expiration(timestamp) if timestamp else _now()
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT id, organization_id, scopes_json, expires_at, revoked_at
                FROM api_keys WHERE key_digest = ?
                """,
                (self._digest(secret),),
            ).fetchone()
            if row is None or row["revoked_at"] is not None:
                raise AuthenticationError("invalid API key")
            if row["expires_at"] and row["expires_at"] <= now_iso:
                raise AuthenticationError("API key has expired")
            connection.execute(
                "UPDATE api_keys SET last_used_at = ? WHERE id = ?",
                (now_iso, row["id"]),
            )
        return Principal(
            organization_id=row["organization_id"],
            api_key_id=row["id"],
            scopes=frozenset(json.loads(row["scopes_json"])),
        )

    def create_web_session(
        self,
        secret: str,
        *,
        ttl_seconds: int,
        timestamp: str | None = None,
    ) -> tuple[str, str, str, Principal]:
        """Exchange an API key for an opaque, hashed browser session."""
        if ttl_seconds < 1:
            raise ValueError("session lifetime must be positive")
        principal = self.authenticate(secret)
        created_at = timestamp or _now()
        expires_at = (
            datetime.fromisoformat(created_at) + timedelta(seconds=ttl_seconds)
        ).isoformat()
        session_id = _id("ses")
        token = "bss_" + secrets.token_urlsafe(32)
        csrf_token = self._session_csrf_value(session_id)
        with self._connect() as connection:
            connection.execute(
                """INSERT INTO web_sessions(
                   id, organization_id, api_key_id, token_digest, csrf_digest,
                   created_at, last_used_at, expires_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    session_id,
                    principal.organization_id,
                    principal.api_key_id,
                    self._digest(token),
                    self._digest(csrf_token),
                    created_at,
                    created_at,
                    expires_at,
                ),
            )
        return token, csrf_token, session_id, principal

    def authenticate_web_session(
        self, token: str, *, timestamp: str | None = None
    ) -> tuple[Principal, str]:
        """Authenticate a non-revoked browser session and its source key."""
        when = timestamp or _now()
        with self._connect() as connection:
            row = connection.execute(
                """SELECT s.id AS session_id, s.organization_id,
                   s.api_key_id, s.expires_at AS session_expires_at,
                   s.revoked_at AS session_revoked_at, k.scopes_json,
                   k.expires_at AS key_expires_at, k.revoked_at AS key_revoked_at
                   FROM web_sessions s JOIN api_keys k ON k.id=s.api_key_id
                   WHERE s.token_digest=?""",
                (self._digest(token),),
            ).fetchone()
            if (
                row is None
                or row["session_revoked_at"] is not None
                or row["key_revoked_at"] is not None
                or row["session_expires_at"] <= when
                or (row["key_expires_at"] and row["key_expires_at"] <= when)
            ):
                raise AuthenticationError("invalid dashboard session")
            connection.execute(
                "UPDATE web_sessions SET last_used_at=? WHERE id=?",
                (when, row["session_id"]),
            )
        return (
            Principal(
                organization_id=row["organization_id"],
                api_key_id=row["api_key_id"],
                scopes=frozenset(json.loads(row["scopes_json"])),
            ),
            row["session_id"],
        )

    def validate_session_csrf(self, session_id: str, token: str | None) -> bool:
        if token is None:
            return False
        with self._connect() as connection:
            row = connection.execute(
                "SELECT csrf_digest FROM web_sessions WHERE id=?",
                (session_id,),
            ).fetchone()
        return row is not None and hmac.compare_digest(
            row["csrf_digest"], self._digest(token)
        )

    def session_csrf_token(self, session_id: str) -> str:
        """Return the stable, pepper-derived token for an active session."""
        token = self._session_csrf_value(session_id)
        with self._connect() as connection:
            cursor = connection.execute(
                """UPDATE web_sessions SET csrf_digest=?
                   WHERE id=? AND revoked_at IS NULL""",
                (self._digest(token), session_id),
            )
        if cursor.rowcount == 0:
            raise AuthenticationError("invalid dashboard session")
        return token

    def revoke_web_session(
        self, session_id: str, *, timestamp: str | None = None
    ) -> None:
        with self._connect() as connection:
            connection.execute(
                """UPDATE web_sessions SET revoked_at=COALESCE(revoked_at, ?)
                   WHERE id=?""",
                (timestamp or _now(), session_id),
            )

    def revoke_api_key(self, organization_id: str, key_id: str) -> None:
        with self._connect() as connection:
            cursor = connection.execute(
                """
                UPDATE api_keys SET revoked_at = ?
                WHERE id = ? AND organization_id = ? AND revoked_at IS NULL
                """,
                (_now(), key_id, organization_id),
            )
            if cursor.rowcount == 0:
                raise NotFoundError("API key not found")

    def rotate_api_key(
        self,
        organization_id: str,
        key_id: str,
        *,
        overlap_secs: int = 3600,
        name: str | None = None,
        timestamp: str | None = None,
    ) -> tuple[IssuedAPIKey, str]:
        if overlap_secs < 0:
            raise ValueError("overlap_secs must be non-negative")
        now_iso = _normalize_expiration(timestamp) if timestamp else _now()
        assert now_iso is not None
        now_dt = datetime.fromisoformat(now_iso).astimezone(timezone.utc)
        target_expiry = (now_dt + timedelta(seconds=overlap_secs)).isoformat()
        secret = "bsk_live_" + secrets.token_urlsafe(32)
        prefix = secret[:17]
        new_key_id = _id("key")
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT id, name, scopes_json, expires_at, revoked_at
                FROM api_keys
                WHERE id = ? AND organization_id = ? AND revoked_at IS NULL
                """,
                (key_id, organization_id),
            ).fetchone()
            if row is None:
                raise NotFoundError("API key not found")
            if row["expires_at"] and row["expires_at"] <= now_iso:
                raise ConflictError("API key has expired")
            old_expires_at = target_expiry
            if row["expires_at"] and row["expires_at"] < old_expires_at:
                old_expires_at = row["expires_at"]
            new_name = (
                name.strip() if isinstance(name, str) and name.strip() else None
            ) or row["name"]
            scopes = tuple(sorted(set(json.loads(row["scopes_json"]))))
            connection.execute(
                """
                INSERT INTO api_keys(
                    id, organization_id, name, key_prefix, key_digest,
                    scopes_json, created_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
                """,
                (
                    new_key_id,
                    organization_id,
                    new_name,
                    prefix,
                    self._digest(secret),
                    json.dumps(scopes),
                    now_iso,
                ),
            )
            connection.execute(
                """
                UPDATE api_keys SET expires_at = ?
                WHERE id = ? AND organization_id = ?
                """,
                (old_expires_at, key_id, organization_id),
            )
        return (
            IssuedAPIKey(
                id=new_key_id,
                organization_id=organization_id,
                name=new_name,
                prefix=prefix,
                scopes=scopes,
                secret=secret,
                created_at=now_iso,
            ),
            old_expires_at,
        )

    def list_api_keys(self, organization_id: str) -> list[dict]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT id, name, key_prefix, scopes_json, created_at,
                       last_used_at, expires_at, revoked_at
                FROM api_keys WHERE organization_id = ? ORDER BY created_at
                """,
                (organization_id,),
            ).fetchall()
        return [
            {
                "id": row["id"],
                "name": row["name"],
                "prefix": row["key_prefix"],
                "scopes": json.loads(row["scopes_json"]),
                "created_at": row["created_at"],
                "last_used_at": row["last_used_at"],
                "expires_at": row["expires_at"],
                "revoked_at": row["revoked_at"],
            }
            for row in rows
        ]

    def get_policy(self, organization_id: str) -> OrganizationPolicy:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM organization_policies WHERE organization_id=?",
                (organization_id,),
            ).fetchone()
        if row is None:
            return OrganizationPolicy(organization_id=organization_id)
        return policy_from_row(row)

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
        if create_approval_mode not in {"ignored", "accepted", "required"}:
            raise ValueError(
                "create_approval_mode must be one of: ignored, accepted, required"
            )
        updated_at = timestamp or _now()
        backend_values = normalized_policy_values(allowed_backends)
        gpu_values = normalized_policy_values(allowed_gpu_types)
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """INSERT INTO organization_policies(
                   organization_id, max_concurrent_sandboxes,
                   hourly_spend_limit_usd, daily_spend_limit_usd,
                   allowed_backends_json, allowed_gpu_types_json,
                   max_sandbox_lifetime_secs, create_approval_mode,
                   max_concurrent_jobs, max_concurrent_job_gpus,
                   max_job_spend_hourly_usd, max_job_spend_daily_usd,
                   version, updated_at, updated_by_api_key_id
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                   ON CONFLICT(organization_id) DO UPDATE SET
                   max_concurrent_sandboxes=excluded.max_concurrent_sandboxes,
                   hourly_spend_limit_usd=excluded.hourly_spend_limit_usd,
                   daily_spend_limit_usd=excluded.daily_spend_limit_usd,
                   allowed_backends_json=excluded.allowed_backends_json,
                   allowed_gpu_types_json=excluded.allowed_gpu_types_json,
                   max_sandbox_lifetime_secs=excluded.max_sandbox_lifetime_secs,
                   create_approval_mode=CASE
                       WHEN ? THEN excluded.create_approval_mode
                       ELSE organization_policies.create_approval_mode
                   END,
                   max_concurrent_jobs=CASE
                       WHEN ? THEN excluded.max_concurrent_jobs
                       ELSE organization_policies.max_concurrent_jobs
                   END,
                   max_concurrent_job_gpus=CASE
                       WHEN ? THEN excluded.max_concurrent_job_gpus
                       ELSE organization_policies.max_concurrent_job_gpus
                   END,
                   max_job_spend_hourly_usd=CASE
                       WHEN ? THEN excluded.max_job_spend_hourly_usd
                       ELSE organization_policies.max_job_spend_hourly_usd
                   END,
                   max_job_spend_daily_usd=CASE
                       WHEN ? THEN excluded.max_job_spend_daily_usd
                       ELSE organization_policies.max_job_spend_daily_usd
                   END,
                   version=organization_policies.version+1,
                   updated_at=excluded.updated_at,
                   updated_by_api_key_id=excluded.updated_by_api_key_id""",
                (
                    organization_id,
                    max_concurrent_sandboxes,
                    str(hourly_spend_limit_usd)
                    if hourly_spend_limit_usd is not None
                    else None,
                    str(daily_spend_limit_usd)
                    if daily_spend_limit_usd is not None
                    else None,
                    json.dumps(backend_values)
                    if backend_values is not None
                    else None,
                    json.dumps(gpu_values) if gpu_values is not None else None,
                    max_sandbox_lifetime_secs,
                    create_approval_mode,
                    max_concurrent_jobs,
                    max_concurrent_job_gpus,
                    str(max_job_spend_hourly_usd)
                    if max_job_spend_hourly_usd is not None
                    else None,
                    str(max_job_spend_daily_usd)
                    if max_job_spend_daily_usd is not None
                    else None,
                    updated_at,
                    actor_api_key_id,
                    int(update_create_approval_mode),
                    int(update_max_concurrent_jobs),
                    int(update_max_concurrent_job_gpus),
                    int(update_max_job_spend_hourly_usd),
                    int(update_max_job_spend_daily_usd),
                ),
            )
        return self.get_policy(organization_id)

    def policy_summary(
        self, organization_id: str, *, timestamp: str | None = None
    ) -> dict:
        when, hour_start, day_start = spend_window_starts(timestamp or _now())
        policy = self.get_policy(organization_id)
        with self._connect() as connection:
            active = connection.execute(
                """SELECT COUNT(*) FROM sandboxes WHERE organization_id=?
                   AND (status IN ('creating', 'running', 'stopping') OR resource_hold=1)""",
                (organization_id,),
            ).fetchone()[0]
            hourly = self._spend_between(
                connection,
                organization_id,
                hour_start.isoformat(),
                when.isoformat(),
            )
            daily = self._spend_between(
                connection,
                organization_id,
                day_start.isoformat(),
                when.isoformat(),
            )
            denials = connection.execute(
                """SELECT d.policy, d.message, d.backend, d.gpu,
                   d.requested_timeout_secs, d.current_value, d.limit_value,
                   d.created_at, d.api_key_id,
                   (SELECT k.name FROM api_keys k
                    WHERE k.id=d.api_key_id) AS api_key_name
                   FROM policy_denials d WHERE d.organization_id=?
                   ORDER BY d.created_at DESC LIMIT 20""",
                (organization_id,),
            ).fetchall()
        return {
            "policy": policy,
            "usage": {
                "active_sandboxes": active,
                "hourly_spend_usd": str(hourly),
                "daily_spend_usd": str(daily),
            },
            "denials": [dict(row) for row in denials],
        }

    def get_alert_configuration(
        self, organization_id: str
    ) -> AlertConfiguration:
        with self._connect() as connection:
            row = connection.execute(
                """SELECT * FROM alert_configurations
                   WHERE organization_id=?""",
                (organization_id,),
            ).fetchone()
        if row is None:
            return AlertConfiguration(organization_id=organization_id)
        return AlertConfiguration(
            organization_id=row["organization_id"],
            budget_threshold_percent=row["budget_threshold_percent"],
            repeated_failures_count=row["repeated_failures_count"],
            repeated_failures_window_minutes=row[
                "repeated_failures_window_minutes"
            ],
            provider_degradation_enabled=bool(
                row["provider_degradation_enabled"]
            ),
            long_running_secs=row["long_running_secs"],
            failed_cleanup_enabled=bool(row["failed_cleanup_enabled"]),
            unexpected_exit_enabled=bool(row["unexpected_exit_enabled"]),
            stale_observation_secs=row["stale_observation_secs"],
            version=row["version"],
            updated_at=row["updated_at"],
            updated_by_api_key_id=row["updated_by_api_key_id"],
        )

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
        updated_at = timestamp or _now()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """INSERT INTO alert_configurations(
                   organization_id, budget_threshold_percent,
                   repeated_failures_count, repeated_failures_window_minutes,
                   provider_degradation_enabled, long_running_secs,
                   failed_cleanup_enabled, unexpected_exit_enabled,
                   stale_observation_secs, version, updated_at,
                   updated_by_api_key_id
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                   ON CONFLICT(organization_id) DO UPDATE SET
                   budget_threshold_percent=excluded.budget_threshold_percent,
                   repeated_failures_count=excluded.repeated_failures_count,
                   repeated_failures_window_minutes=excluded.repeated_failures_window_minutes,
                   provider_degradation_enabled=excluded.provider_degradation_enabled,
                   long_running_secs=excluded.long_running_secs,
                   failed_cleanup_enabled=excluded.failed_cleanup_enabled,
                   unexpected_exit_enabled=CASE
                       WHEN ? THEN excluded.unexpected_exit_enabled
                       ELSE alert_configurations.unexpected_exit_enabled
                   END,
                   stale_observation_secs=CASE
                       WHEN ? THEN excluded.stale_observation_secs
                       ELSE alert_configurations.stale_observation_secs
                   END,
                   version=alert_configurations.version+1,
                   updated_at=excluded.updated_at,
                   updated_by_api_key_id=excluded.updated_by_api_key_id""",
                (
                    organization_id,
                    budget_threshold_percent,
                    repeated_failures_count,
                    repeated_failures_window_minutes,
                    int(provider_degradation_enabled),
                    long_running_secs,
                    int(failed_cleanup_enabled),
                    int(unexpected_exit_enabled),
                    stale_observation_secs,
                    updated_at,
                    actor_api_key_id,
                    int(update_unexpected_exit_enabled),
                    int(update_stale_observation_secs),
                ),
            )
        return self.get_alert_configuration(organization_id)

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
        with self._connect() as connection:
            cursor = connection.execute(
                """INSERT OR IGNORE INTO alert_events(
                   id, organization_id, alert_type, severity, message,
                   resource_type, resource_id, dedupe_key, created_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    _id("alt"),
                    organization_id,
                    alert_type,
                    severity,
                    message,
                    resource_type,
                    resource_id,
                    dedupe_key,
                    created_at,
                ),
            )
        return cursor.rowcount == 1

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
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            cursor = connection.execute(
                """INSERT OR IGNORE INTO alert_events(
                   id, organization_id, alert_type, severity, message,
                   resource_type, resource_id, dedupe_key, created_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    _id("alt"),
                    organization_id,
                    alert_type,
                    severity,
                    message,
                    resource_type,
                    resource_id,
                    dedupe_key,
                    created_at,
                ),
            )
            if cursor.rowcount != 1:
                return False
            rows = connection.execute(
                """SELECT id, event_types_json FROM webhook_subscriptions
                   WHERE organization_id=? AND enabled=1
                     AND deleted_at IS NULL""",
                (organization_id,),
            ).fetchall()
            for row in rows:
                subscribed = json.loads(row["event_types_json"])
                if alert_type not in subscribed:
                    continue
                connection.execute(
                    """INSERT OR IGNORE INTO webhook_deliveries(
                           id, subscription_id, organization_id, event_id,
                           event_type, payload_json, status, attempt_count,
                           next_attempt_at, claim_token, claimed_at,
                           lease_expires_at, last_status_code, last_error,
                           created_at, updated_at
                       ) VALUES (?, ?, ?, ?, ?, ?, 'pending', 0, ?, NULL, NULL, NULL, NULL, NULL, ?, ?)""",
                    (
                        _id("whd"),
                        row["id"],
                        organization_id,
                        dedupe_key,
                        alert_type,
                        webhook_payload_json,
                        created_at,
                        created_at,
                        created_at,
                    ),
                )
        return True

    def list_alerts(
        self, organization_id: str, *, offset: int, limit: int
    ) -> tuple[list[dict], int | None]:
        with self._connect() as connection:
            rows = connection.execute(
                """SELECT id, alert_type, severity, message, resource_type,
                   resource_id, created_at FROM alert_events
                   WHERE organization_id=? ORDER BY created_at DESC, id DESC
                   LIMIT ? OFFSET ?""",
                (organization_id, limit + 1, offset),
            ).fetchall()
        has_more = len(rows) > limit
        return [dict(row) for row in rows[:limit]], (
            offset + limit if has_more else None
        )

    def failed_sandbox_count(self, organization_id: str, *, since: str) -> int:
        with self._connect() as connection:
            return connection.execute(
                """SELECT COUNT(*) FROM sandboxes WHERE organization_id=?
                   AND failed_at IS NOT NULL AND failed_at>=?""",
                (organization_id, since),
            ).fetchone()[0]

    def long_running_sandboxes(
        self, organization_id: str, *, started_before: str
    ) -> list[str]:
        with self._connect() as connection:
            rows = connection.execute(
                """SELECT s.id FROM sandboxes s WHERE s.organization_id=?
                   AND s.status IN ('creating', 'running', 'stopping')
                   AND s.created_at<=? ORDER BY s.created_at""",
                (organization_id, started_before),
            ).fetchall()
        return [row["id"] for row in rows]

    def stale_observation_sandboxes(
        self, organization_id: str, *, observed_before: str
    ) -> list[SandboxRecord]:
        with self._connect() as connection:
            rows = connection.execute(
                """SELECT s.*,
                          (SELECT COUNT(*) FROM sandbox_creation_attempts a
                           WHERE a.sandbox_id = s.id) AS attempt_count,
                          (SELECT name FROM api_keys k
                           WHERE k.id = s.creator_api_key_id) AS creator_api_key_name,
                          (SELECT name FROM api_keys k
                           WHERE k.id = s.terminated_by_api_key_id) AS terminated_by_api_key_name
                   FROM sandboxes s
                   WHERE s.organization_id=?
                     AND s.status IN ('creating', 'running', 'stopping')
                     AND COALESCE(
                         s.last_provider_observed_at,
                         s.running_at,
                         s.created_at
                     ) < ?
                   ORDER BY COALESCE(
                       s.last_provider_observed_at,
                       s.running_at,
                       s.created_at
                   ), s.id""",
                (organization_id, observed_before),
            ).fetchall()
        return [self._sandbox_from_row(row) for row in rows]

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
        if issue_type is not None and issue_type not in _LIFECYCLE_ISSUE_TYPES:
            raise ValueError(f"unsupported lifecycle issue_type: {issue_type}")
        normalized_backend = backend.lower().strip() if backend else None
        clauses = ["s.organization_id=?"]
        params: list[object] = [organization_id]
        if normalized_backend is not None:
            clauses.append("s.backend=?")
            params.append(normalized_backend)
        where = " AND ".join(clauses)
        with self._connect() as connection:
            rows = connection.execute(
                f"""SELECT s.*,
                           (SELECT COUNT(*) FROM sandbox_creation_attempts a
                            WHERE a.sandbox_id = s.id) AS attempt_count,
                           (SELECT name FROM api_keys k
                            WHERE k.id = s.creator_api_key_id) AS creator_api_key_name,
                           (SELECT name FROM api_keys k
                            WHERE k.id = s.terminated_by_api_key_id) AS terminated_by_api_key_name
                    FROM sandboxes s
                    WHERE {where}
                    ORDER BY COALESCE(
                        s.last_provider_observed_at,
                        s.failed_at,
                        s.terminated_at,
                        s.created_at
                    ) DESC, s.id DESC""",
                params,
            ).fetchall()
        matched: list[dict] = []
        for row in rows:
            record = self._sandbox_from_row(row)
            issues = _classify_lifecycle_issues(
                record, stale_before=stale_before
            )
            if not issues:
                continue
            if issue_type is not None and issue_type not in issues:
                continue
            matched.append(
                _lifecycle_issue_item(
                    record, issues, selected_issue_type=issue_type
                )
            )
        page = matched[offset : offset + limit]
        next_offset = offset + limit if len(matched) > offset + limit else None
        return page, next_offset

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
        webhook_id = _id("whk")
        now = created_at or _now()
        events = sorted(set(event_types))
        with self._connect() as connection:
            connection.execute(
                """INSERT INTO webhook_subscriptions(
                       id, organization_id, url, signing_secret,
                       event_types_json, enabled, created_at,
                       created_by_api_key_id, deleted_at
                   ) VALUES (?, ?, ?, ?, ?, 1, ?, ?, NULL)""",
                (
                    webhook_id,
                    organization_id,
                    url,
                    signing_secret,
                    json.dumps(events),
                    now,
                    actor_api_key_id,
                ),
            )
        return {
            "id": webhook_id,
            "url": url,
            "event_types": events,
            "enabled": True,
            "signing_secret": signing_secret,
            "created_at": now,
        }

    def list_webhook_subscriptions(self, organization_id: str) -> list[dict]:
        with self._connect() as connection:
            rows = connection.execute(
                """SELECT id, url, event_types_json, enabled, created_at
                   FROM webhook_subscriptions
                   WHERE organization_id=? AND deleted_at IS NULL
                   ORDER BY created_at DESC, id DESC""",
                (organization_id,),
            ).fetchall()
        return [
            {
                "id": row["id"],
                "url": row["url"],
                "event_types": json.loads(row["event_types_json"]),
                "enabled": bool(row["enabled"]),
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    def delete_webhook_subscription(
        self,
        organization_id: str,
        webhook_id: str,
        *,
        deleted_at: str | None = None,
    ) -> bool:
        now = deleted_at or _now()
        with self._connect() as connection:
            cursor = connection.execute(
                """UPDATE webhook_subscriptions
                   SET enabled=0, deleted_at=?
                   WHERE id=? AND organization_id=? AND deleted_at IS NULL""",
                (now, webhook_id, organization_id),
            )
        return cursor.rowcount == 1

    def enqueue_webhook_events(
        self,
        organization_id: str,
        *,
        event_id: str,
        event_type: str,
        payload_json: str,
        created_at: str,
    ) -> int:
        inserted = 0
        with self._connect() as connection:
            rows = connection.execute(
                """SELECT id, event_types_json FROM webhook_subscriptions
                   WHERE organization_id=? AND enabled=1
                     AND deleted_at IS NULL""",
                (organization_id,),
            ).fetchall()
            for row in rows:
                subscribed = json.loads(row["event_types_json"])
                if event_type not in subscribed:
                    continue
                cursor = connection.execute(
                    """INSERT OR IGNORE INTO webhook_deliveries(
                           id, subscription_id, organization_id, event_id,
                           event_type, payload_json, status, attempt_count,
                           next_attempt_at, last_status_code, last_error,
                           created_at, updated_at
                       ) VALUES (?, ?, ?, ?, ?, ?, 'pending', 0, ?, NULL, NULL, ?, ?)""",
                    (
                        _id("whd"),
                        row["id"],
                        organization_id,
                        event_id,
                        event_type,
                        payload_json,
                        created_at,
                        created_at,
                        created_at,
                    ),
                )
                if cursor.rowcount == 1:
                    inserted += 1
        return inserted

    def claim_due_webhook_deliveries(
        self,
        *,
        now: str,
        claim_token: str,
        lease_expires_at: str,
        max_attempts: int = 5,
        limit: int = 50,
    ) -> list[dict]:
        claimed: list[dict] = []
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """UPDATE webhook_deliveries
                   SET status='dead_letter',
                       claim_token=NULL,
                       claimed_at=NULL,
                       lease_expires_at=NULL,
                       last_error=COALESCE(
                           last_error,
                           'delivery lease expired after max attempts'
                       ),
                       updated_at=?
                   WHERE status='delivering'
                     AND (lease_expires_at IS NULL OR lease_expires_at<=?)
                     AND attempt_count>=?""",
                (now, now, max_attempts),
            )
            rows = connection.execute(
                """SELECT d.id AS delivery_id, d.subscription_id,
                          d.organization_id, d.event_id, d.event_type,
                          d.payload_json, d.attempt_count,
                          s.url, s.signing_secret
                   FROM webhook_deliveries d
                   JOIN webhook_subscriptions s ON s.id = d.subscription_id
                   WHERE d.attempt_count<?
                     AND (
                         (d.status='pending' AND d.next_attempt_at<=?)
                         OR (
                             d.status='delivering'
                             AND (d.lease_expires_at IS NULL OR d.lease_expires_at<=?)
                         )
                     )
                     AND s.enabled=1
                     AND s.deleted_at IS NULL
                   ORDER BY d.next_attempt_at, d.created_at, d.id
                   LIMIT ?""",
                (max_attempts, now, now, limit),
            ).fetchall()
            for row in rows:
                cursor = connection.execute(
                    """UPDATE webhook_deliveries
                       SET status='delivering',
                           attempt_count=attempt_count+1,
                           claim_token=?,
                           claimed_at=?,
                           lease_expires_at=?,
                           updated_at=?
                       WHERE id=?
                         AND attempt_count<?
                         AND (
                             (status='pending' AND next_attempt_at<=?)
                             OR (
                                 status='delivering'
                                 AND (lease_expires_at IS NULL OR lease_expires_at<=?)
                             )
                         )""",
                    (
                        claim_token,
                        now,
                        lease_expires_at,
                        now,
                        row["delivery_id"],
                        max_attempts,
                        now,
                        now,
                    ),
                )
                if cursor.rowcount == 1:
                    item = dict(row)
                    item["attempt_count"] = int(row["attempt_count"]) + 1
                    item["claim_token"] = claim_token
                    claimed.append(item)
        return claimed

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
        with self._connect() as connection:
            cursor = connection.execute(
                """UPDATE webhook_deliveries
                   SET status=?, attempt_count=?, next_attempt_at=?,
                       claim_token=NULL, claimed_at=NULL, lease_expires_at=NULL,
                       last_status_code=?, last_error=?, updated_at=?
                   WHERE id=? AND status='delivering' AND claim_token=?""",
                (
                    status,
                    attempt_count,
                    next_attempt_at,
                    last_status_code,
                    last_error,
                    updated_at,
                    delivery_id,
                    expected_claim_token,
                ),
            )
        return cursor.rowcount == 1

    def list_webhook_deliveries(
        self,
        organization_id: str,
        *,
        subscription_id: str | None = None,
        limit: int = 50,
    ) -> list[dict]:
        clauses = ["organization_id=?"]
        params: list[object] = [organization_id]
        if subscription_id is not None:
            clauses.append("subscription_id=?")
            params.append(subscription_id)
        params.append(limit)
        where = " AND ".join(clauses)
        with self._connect() as connection:
            rows = connection.execute(
                f"""SELECT id, subscription_id, event_id, event_type, status,
                           attempt_count, next_attempt_at, last_status_code,
                           last_error, created_at, updated_at
                    FROM webhook_deliveries
                    WHERE {where}
                    ORDER BY created_at DESC, id DESC
                    LIMIT ?""",
                params,
            ).fetchall()
        return [dict(row) for row in rows]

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
        audit_id = _id("aud")
        safe_details = redact_payload(details or {})
        fk_key_id = _fk_api_key_id(api_key_id)
        if api_key_id is not None and fk_key_id is None:
            safe_details = dict(safe_details)
            safe_details.setdefault("actor_token_id", api_key_id)
        with self._connect() as connection:
            connection.execute(
                """INSERT INTO audit_log(
                   id, organization_id, api_key_id, session_id, action,
                   resource_type, resource_id, outcome, details_json,
                   created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    audit_id,
                    organization_id,
                    fk_key_id,
                    session_id,
                    action,
                    resource_type,
                    resource_id,
                    outcome,
                    json.dumps(safe_details, sort_keys=True),
                    created_at,
                ),
            )
        return audit_id

    def list_audit(
        self, organization_id: str, *, offset: int, limit: int
    ) -> tuple[list[dict], int | None]:
        with self._connect() as connection:
            rows = connection.execute(
                """SELECT a.id, a.action, a.resource_type, a.resource_id,
                   a.outcome, a.details_json, a.created_at, a.api_key_id,
                   (SELECT k.name FROM api_keys k
                    WHERE k.id=a.api_key_id) AS api_key_name
                   FROM audit_log a WHERE a.organization_id=?
                   ORDER BY a.created_at DESC, a.id DESC LIMIT ? OFFSET ?""",
                (organization_id, limit + 1, offset),
            ).fetchall()
        has_more = len(rows) > limit
        items = []
        for row in rows[:limit]:
            item = dict(row)
            item["details"] = json.loads(item.pop("details_json"))
            items.append(item)
        return items, offset + limit if has_more else None

    def get_retention_policy(self, organization_id: str) -> RetentionPolicy:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM retention_policies WHERE organization_id=?",
                (organization_id,),
            ).fetchone()
        if row is None:
            return RetentionPolicy(organization_id=organization_id)
        keys = set(row.keys())
        return RetentionPolicy(
            organization_id=row["organization_id"],
            operational_days=row["operational_days"],
            audit_days=row["audit_days"],
            snapshot_retention_days=row["snapshot_retention_days"]
            if "snapshot_retention_days" in keys
            else None,
            version=row["version"],
            updated_at=row["updated_at"],
            updated_by_api_key_id=row["updated_by_api_key_id"],
        )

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
        updated_at = timestamp or _now()
        with self._connect() as connection:
            connection.execute(
                """INSERT INTO retention_policies(
                   organization_id, operational_days, audit_days,
                   snapshot_retention_days, version, updated_at,
                   updated_by_api_key_id
                   ) VALUES (?, ?, ?, ?, 1, ?, ?)
                   ON CONFLICT(organization_id) DO UPDATE SET
                   operational_days=excluded.operational_days,
                   audit_days=excluded.audit_days,
                   snapshot_retention_days=CASE
                       WHEN ? THEN excluded.snapshot_retention_days
                       ELSE retention_policies.snapshot_retention_days
                   END,
                   version=retention_policies.version+1,
                   updated_at=excluded.updated_at,
                   updated_by_api_key_id=excluded.updated_by_api_key_id""",
                (
                    organization_id,
                    operational_days,
                    audit_days,
                    snapshot_retention_days
                    if update_snapshot_retention
                    else None,
                    updated_at,
                    actor_api_key_id,
                    1 if update_snapshot_retention else 0,
                ),
            )
        return self.get_retention_policy(organization_id)

    def apply_retention(
        self, organization_id: str, *, timestamp: str
    ) -> dict[str, int]:
        policy = self.get_retention_policy(organization_id)
        when = datetime.fromisoformat(timestamp)
        operational_before = (
            when - timedelta(days=policy.operational_days)
        ).isoformat()
        audit_before = (when - timedelta(days=policy.audit_days)).isoformat()
        statements = {
            "alerts_deleted": (
                "DELETE FROM alert_events WHERE organization_id=? AND created_at<?",
                operational_before,
            ),
            "denials_deleted": (
                "DELETE FROM policy_denials WHERE organization_id=? AND created_at<?",
                operational_before,
            ),
            "observations_deleted": (
                "DELETE FROM provider_observations WHERE organization_id=? AND observed_at<?",
                operational_before,
            ),
            "audit_deleted": (
                "DELETE FROM audit_log WHERE organization_id=? AND created_at<?",
                audit_before,
            ),
        }
        deleted: dict[str, int] = {}
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            for name, (statement, cutoff) in statements.items():
                deleted[name] = connection.execute(
                    statement, (organization_id, cutoff)
                ).rowcount
        return deleted

    def create_sandbox(
        self, organization_id: str, backend: str, config: dict
    ) -> SandboxRecord:
        record, _ = self.claim_sandbox_creation(
            organization_id, backend, config
        )
        return record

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
        """Atomically claim a logical create and its first provider attempt.

        Returns ``(record, claimed)``. A repeated key returns the existing
        record with ``claimed=False`` and never starts another attempt.
        """
        timestamp = timestamp or _now()
        incarnation_token = incarnation_id or _id("inc")
        record = SandboxRecord(
            id=_id("sbx"),
            organization_id=organization_id,
            backend=backend,
            status="creating",
            config=config,
            created_at=timestamp,
            desired_state="running",
            incarnation_id=incarnation_token,
        )
        fingerprint = self._request_fingerprint(
            request_payload
            if request_payload is not None
            else {"backend": backend, **config}
        )
        idle_timeout_secs = config.get("idle_timeout_secs")
        requested_timeout = config.get("timeout_secs")
        expires_at = None
        if requested_timeout is not None:
            expires_at = (
                datetime.fromisoformat(timestamp)
                + timedelta(seconds=int(requested_timeout))
            ).isoformat()
        existing_id: str | None = None
        denied: PolicyDeniedError | None = None
        capacity_error: NoBackendCapacityError | None = None
        fk_creator = _fk_api_key_id(creator_api_key_id)
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if idempotency_key is not None:
                existing = connection.execute(
                    """SELECT id, request_fingerprint FROM sandboxes
                       WHERE organization_id=? AND idempotency_key=?""",
                    (organization_id, idempotency_key),
                ).fetchone()
                if existing is not None:
                    if not hmac.compare_digest(
                        existing["request_fingerprint"], fingerprint
                    ):
                        raise ConflictError(
                            "idempotency key was already used with a different request"
                        )
                    existing_id = existing["id"]
            if existing_id is None and enforce_policy:
                denied = self._policy_violation(
                    connection,
                    organization_id,
                    backend=backend,
                    gpu=config.get("gpu"),
                    requested_timeout_secs=requested_timeout,
                    timestamp=timestamp,
                )
                if denied is not None:
                    connection.execute(
                        """INSERT INTO policy_denials(
                           id, organization_id, api_key_id, policy, message,
                           backend, gpu, requested_timeout_secs, current_value,
                           limit_value, created_at
                           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                        (
                            _id("deny"),
                            organization_id,
                            creator_api_key_id,
                            denied.policy,
                            str(denied),
                            backend,
                            config.get("gpu"),
                            requested_timeout,
                            str(denied.current)
                            if denied.current is not None
                            else None,
                            str(denied.limit)
                            if denied.limit is not None
                            else None,
                            timestamp,
                        ),
                    )
            if existing_id is None and denied is None:
                if max_total_concurrent_sandboxes is not None:
                    active_total = int(
                        connection.execute(
                            "SELECT COUNT(*) FROM sandboxes "
                            "WHERE status IN ('creating', 'running', 'stopping') "
                            "OR resource_hold=1"
                        ).fetchone()[0]
                    )
                    if active_total >= max_total_concurrent_sandboxes:
                        capacity_error = NoBackendCapacityError(
                            message=(
                                "Service-wide concurrent sandbox limit has been "
                                f"reached ({active_total}/{max_total_concurrent_sandboxes})."
                            ),
                            current=active_total,
                            limit=max_total_concurrent_sandboxes,
                        )
                if (
                    capacity_error is None
                    and account is not None
                    and max_account_concurrent_sandboxes is not None
                ):
                    active_acct = int(
                        connection.execute(
                            "SELECT COUNT(*) FROM sandboxes s "
                            "JOIN sandbox_accounts sa ON sa.sandbox_id = s.id "
                            "WHERE sa.account = ? "
                            "AND (s.status IN ('creating', 'running', 'stopping') "
                            "OR s.resource_hold=1)",
                            (account,),
                        ).fetchone()[0]
                    )
                    if active_acct >= max_account_concurrent_sandboxes:
                        capacity_error = NoBackendCapacityError(
                            rejected={account: "at_capacity"},
                            current=active_acct,
                            limit=max_account_concurrent_sandboxes,
                        )
            if (
                existing_id is None
                and denied is None
                and capacity_error is None
            ):
                change_seq = self._next_sandbox_change_seq(connection)
                connection.execute(
                    """
                    INSERT INTO sandboxes(
                        id, organization_id, backend, status, config_json,
                        created_at, idempotency_key, request_fingerprint,
                        requested_at, provisioning_at, hourly_rate_usd,
                        currency, pricing_source, creator_api_key_id, expires_at,
                        last_activity_at, idle_timeout_secs, labels_json,
                        desired_state, incarnation_id, change_seq, owner_ref,
                        approval_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'running', ?, ?, ?, ?)
                    """,
                    (
                        record.id,
                        record.organization_id,
                        record.backend,
                        record.status,
                        json.dumps(record.config, sort_keys=True),
                        record.created_at,
                        idempotency_key,
                        fingerprint,
                        timestamp,
                        timestamp,
                        str(hourly_rate_usd),
                        currency,
                        pricing_source,
                        fk_creator,
                        expires_at,
                        timestamp,
                        int(idle_timeout_secs)
                        if idle_timeout_secs is not None
                        else None,
                        json.dumps(labels or {}, sort_keys=True),
                        incarnation_token,
                        change_seq,
                        owner_ref,
                        approval_id,
                    ),
                )
                connection.execute(
                    """
                    INSERT INTO sandbox_creation_attempts(
                        id, sandbox_id, attempt_number, status,
                        retry_status, started_at, incarnation_id
                    ) VALUES (?, ?, 1, 'creating', 'not_applicable', ?, ?)
                    """,
                    (
                        _id("att"),
                        record.id,
                        record.created_at,
                        incarnation_token,
                    ),
                )
                if account is not None:
                    connection.execute(
                        "INSERT OR REPLACE INTO sandbox_accounts("
                        "sandbox_id, account) VALUES (?, ?)",
                        (record.id, account),
                    )
        if existing_id is not None:
            return self.get_sandbox(organization_id, existing_id), False
        if denied is not None:
            raise denied
        if capacity_error is not None:
            raise capacity_error
        return self.get_sandbox(organization_id, record.id), True

    def find_idempotent_sandbox(
        self,
        organization_id: str,
        idempotency_key: str,
        request_payload: dict,
    ) -> SandboxRecord | None:
        """Return an existing sandbox for *idempotency_key* if one exists.

        Raises :class:`ConflictError` if the key was previously used with a
        different request payload.
        """
        fingerprint = self._request_fingerprint(request_payload)
        with self._connect() as connection:
            existing = connection.execute(
                """SELECT id, request_fingerprint FROM sandboxes
                   WHERE organization_id=? AND idempotency_key=?""",
                (organization_id, idempotency_key),
            ).fetchone()
        if existing is None:
            return None
        if not hmac.compare_digest(
            existing["request_fingerprint"], fingerprint
        ):
            raise ConflictError(
                "idempotency key was already used with a different request"
            )
        return self.get_sandbox(organization_id, existing["id"])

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
        """Record a failed attempt and switch the sandbox to *next_backend*.

        Updates the sandbox row and attempt history in a single transaction,
        preserving the original sandbox ID and idempotency key.
        """
        now = timestamp or _now()
        incarnation_token = next_incarnation_id or _id("inc")
        error_json = json.dumps(error, sort_keys=True) if error else None
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            current = connection.execute(
                "SELECT status FROM sandboxes WHERE id=?", (sandbox_id,)
            ).fetchone()
            if current is None or current[0] != "creating":
                raise ConflictError("sandbox creation is no longer active")
            if (
                next_account is not None
                and next_max_account_concurrent_sandboxes is not None
            ):
                active_next = int(
                    connection.execute(
                        "SELECT COUNT(*) FROM sandboxes s "
                        "JOIN sandbox_accounts sa ON sa.sandbox_id = s.id "
                        "WHERE sa.account = ? AND s.id != ? "
                        "AND (s.status IN ('creating', 'running', 'stopping') "
                        "OR s.resource_hold=1)",
                        (next_account, sandbox_id),
                    ).fetchone()[0]
                )
                if active_next >= next_max_account_concurrent_sandboxes:
                    raise NoBackendCapacityError(
                        rejected={next_account: "at_capacity"},
                        current=active_next,
                        limit=next_max_account_concurrent_sandboxes,
                    )
            latest = connection.execute(
                """SELECT COALESCE(MAX(attempt_number), 0)
                   FROM sandbox_creation_attempts WHERE sandbox_id=?""",
                (sandbox_id,),
            ).fetchone()[0]
            connection.execute(
                """
                UPDATE sandbox_creation_attempts
                SET status = 'failed', error_json = ?, retry_status = ?,
                    cleanup_status = ?, completed_at = ?
                WHERE sandbox_id = ? AND attempt_number = ?
                """,
                (
                    error_json,
                    retry_status,
                    cleanup_status,
                    now,
                    sandbox_id,
                    latest,
                ),
            )
            connection.execute(
                """
                INSERT INTO sandbox_creation_attempts(
                    id, sandbox_id, attempt_number, status,
                    retry_status, started_at, incarnation_id
                ) VALUES (?, ?, ?, 'creating', 'not_applicable', ?, ?)
                """,
                (_id("att"), sandbox_id, latest + 1, now, incarnation_token),
            )
            change_seq = self._next_sandbox_change_seq(connection)
            connection.execute(
                """
                UPDATE sandboxes
                SET backend = ?, hourly_rate_usd = ?,
                    latest_error_json = ?, retry_status = ?,
                    cleanup_status = ?, incarnation_id = ?,
                    change_seq = ?, version = version + 1
                WHERE id = ?
                """,
                (
                    next_backend,
                    str(next_hourly_rate_usd),
                    error_json,
                    retry_status,
                    cleanup_status,
                    incarnation_token,
                    change_seq,
                    sandbox_id,
                ),
            )
            if next_account is not None:
                connection.execute(
                    "INSERT OR REPLACE INTO sandbox_accounts("
                    "sandbox_id, account) VALUES (?, ?)",
                    (sandbox_id, next_account),
                )
            else:
                connection.execute(
                    "DELETE FROM sandbox_accounts WHERE sandbox_id = ?",
                    (sandbox_id,),
                )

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
        publish_attachment: Callable[[sqlite3.Connection], None] | None = None,
    ) -> None:
        """Finish creation, publishing optional metadata in the same transaction.

        A publication failure rolls back the lifecycle and attempt writes too.
        """
        completed_at = timestamp or _now()
        error_json = json.dumps(error, sort_keys=True) if error else None
        attempt_status = "succeeded" if status == "running" else status
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            current = connection.execute(
                "SELECT status FROM sandboxes WHERE id=?", (sandbox_id,)
            ).fetchone()
            if current is None or (
                current[0] != "creating"
                and not (
                    status == "failed"
                    and current[0] in {"stopping", "failed", "destroyed"}
                )
            ):
                raise ConflictError("sandbox creation is no longer active")
            connection.execute(
                """
                UPDATE sandbox_creation_attempts
                SET status = ?, error_json = ?, retry_status = ?,
                    cleanup_status = ?, provider_resource_id = ?,
                    completed_at = ?
                WHERE sandbox_id = ?
                  AND attempt_number = (
                      SELECT MAX(attempt_number)
                      FROM sandbox_creation_attempts
                      WHERE sandbox_id = ?
                  )
                """,
                (
                    attempt_status,
                    error_json,
                    retry_status,
                    cleanup_status,
                    provider_resource_id,
                    completed_at,
                    sandbox_id,
                    sandbox_id,
                ),
            )
            if current[0] != "creating":
                # A late allocation/failure must not reverse a stop or terminal
                # observation, but its known identity still needs durable cleanup
                # metadata. Never overwrite an already authoritative identity.
                change_seq = self._next_sandbox_change_seq(connection)
                connection.execute(
                    """UPDATE sandboxes SET
                       provider_resource_id=COALESCE(provider_resource_id, ?),
                       provider_uid=COALESCE(provider_uid, ?),
                       latest_error_json=?, retry_status=?, cleanup_status=?,
                       change_seq=?, version=version+1 WHERE id=?""",
                    (
                        provider_resource_id,
                        provider_uid,
                        error_json,
                        retry_status,
                        cleanup_status,
                        change_seq,
                        sandbox_id,
                    ),
                )
                self._invalidate_attachment(connection, sandbox_id)
                return
            change_seq = self._next_sandbox_change_seq(connection)
            connection.execute(
                """
                UPDATE sandboxes
                SET status = ?, latest_error_json = ?, retry_status = ?,
                    cleanup_status = ?, provider_resource_id = ?,
                    provider_uid = COALESCE(?, provider_uid),
                    error = NULL,
                    hourly_rate_usd = COALESCE(?, hourly_rate_usd),
                    running_at = CASE WHEN ? = 'running' THEN ? ELSE running_at END,
                    last_activity_at = CASE WHEN ? = 'running' THEN ? ELSE last_activity_at END,
                    failed_at = CASE WHEN ? = 'failed' THEN ? ELSE failed_at END,
                    resource_hold = ?,
                    change_seq = ?,
                    version = version + 1
                WHERE id = ?
                """,
                (
                    status,
                    error_json,
                    retry_status,
                    cleanup_status,
                    provider_resource_id,
                    provider_uid,
                    str(hourly_rate_usd)
                    if hourly_rate_usd is not None
                    else None,
                    status,
                    completed_at,
                    status,
                    completed_at,
                    status,
                    completed_at,
                    int(
                        status == "failed"
                        and (
                            cleanup_status == "unknown"
                            or retry_status == "blocked_cleanup_unknown"
                            or (
                                provider_resource_id is not None
                                and cleanup_status
                                not in {"deleted", "not_found"}
                            )
                        )
                    ),
                    change_seq,
                    sandbox_id,
                ),
            )
            if status != "running":
                self._invalidate_attachment(connection, sandbox_id)
            if publish_attachment is not None:
                publish_attachment(connection)

    def mark_lifecycle(
        self,
        sandbox_id: str,
        status: str,
        timestamp: str,
        *,
        actor_api_key_id: str | None = None,
        reason: str | None = None,
    ) -> None:
        column = {
            "stopping": "stopping_at",
            "destroyed": "terminated_at",
            "failed": "failed_at",
        }.get(status)
        if column is None:
            raise ValueError("unsupported lifecycle status")
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            current = connection.execute(
                "SELECT status, resource_hold, suspended_at, suspended_secs "
                "FROM sandboxes WHERE id=?",
                (sandbox_id,),
            ).fetchone()
            if current is None or (
                current[0] in {"destroyed", "failed"} and not current[1]
            ):
                return
            total_suspended = (
                _elapsed_suspended_secs(current[2], timestamp, current[3])
                if current[0] == "suspended"
                else float(current[3] or 0.0)
            )
            change_seq = self._next_sandbox_change_seq(connection)
            connection.execute(
                f"""UPDATE sandboxes SET status = ?, {column} = ?,
                   suspended_at = NULL, suspended_secs = ?,
                   desired_state=CASE WHEN ? IN ('stopping', 'destroyed') THEN 'terminated' ELSE desired_state END,
                   resource_hold=CASE WHEN ? IN ('destroyed', 'failed') THEN 0 ELSE resource_hold END,
                   terminated_by_api_key_id=CASE WHEN ? = 'destroyed'
                       THEN ? ELSE terminated_by_api_key_id END,
                   termination_reason=CASE WHEN ? = 'destroyed'
                       THEN ? ELSE termination_reason END,
                   supervision_owner=NULL, supervision_claimed_at=NULL,
                   change_seq = ?, version = version + 1 WHERE id = ?""",
                (
                    status,
                    timestamp,
                    total_suspended,
                    status,
                    status,
                    status,
                    _fk_api_key_id(actor_api_key_id),
                    status,
                    reason,
                    change_seq,
                    sandbox_id,
                ),
            )
            self._invalidate_attachment(connection, sandbox_id)

    def begin_termination(
        self,
        organization_id: str,
        sandbox_id: str,
        *,
        timestamp: str,
        expected_version: int | None = None,
    ) -> SandboxRecord:
        """Atomically move a sandbox to stopping with optional revision check."""
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT status, version, resource_hold, suspended_at, suspended_secs "
                "FROM sandboxes WHERE id=? AND organization_id=?",
                (sandbox_id, organization_id),
            ).fetchone()
            if row is None:
                raise NotFoundError("sandbox not found")
            if row["status"] == "destroyed" or (
                row["status"] == "failed" and not row["resource_hold"]
            ):
                raise ConflictError("sandbox is already terminal")
            if (
                expected_version is not None
                and row["version"] != expected_version
            ):
                raise ConflictError(
                    "sandbox changed; refresh before terminating"
                )
            if row["status"] == "stopping":
                raise ConflictError(
                    "sandbox termination is already in progress"
                )
            total_suspended = (
                _elapsed_suspended_secs(
                    row["suspended_at"], timestamp, row["suspended_secs"]
                )
                if row["status"] == "suspended"
                else float(row["suspended_secs"] or 0.0)
            )
            change_seq = self._next_sandbox_change_seq(connection)
            connection.execute(
                """UPDATE sandboxes SET status='stopping', desired_state='terminated',
                   stopping_at=?, suspended_at=NULL, suspended_secs=?,
                   change_seq=?, version=version+1 WHERE id=? AND organization_id=?""",
                (
                    timestamp,
                    total_suspended,
                    change_seq,
                    sandbox_id,
                    organization_id,
                ),
            )
            self._invalidate_attachment(connection, sandbox_id)
        return self.get_sandbox(organization_id, sandbox_id)

    def mark_sandbox_suspended(
        self, organization_id: str, sandbox_id: str, *, timestamp: str
    ) -> SandboxRecord:
        """Atomically transition a running sandbox to suspended."""
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT status FROM sandboxes WHERE id=? AND organization_id=?",
                (sandbox_id, organization_id),
            ).fetchone()
            if row is None:
                raise NotFoundError("sandbox not found")
            if row["status"] != "running":
                raise ConflictError(f"sandbox is {row['status']}")
            change_seq = self._next_sandbox_change_seq(connection)
            connection.execute(
                """UPDATE sandboxes SET status='suspended',
                   desired_state='suspended', suspended_at=?,
                   change_seq=?, version=version+1
                   WHERE id=? AND organization_id=?""",
                (timestamp, change_seq, sandbox_id, organization_id),
            )
        return self.get_sandbox(organization_id, sandbox_id)

    def mark_sandbox_resumed(
        self, organization_id: str, sandbox_id: str, *, timestamp: str
    ) -> SandboxRecord:
        """Atomically transition a suspended sandbox back to running."""
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT status, suspended_at, suspended_secs "
                "FROM sandboxes WHERE id=? AND organization_id=?",
                (sandbox_id, organization_id),
            ).fetchone()
            if row is None:
                raise NotFoundError("sandbox not found")
            if row["status"] != "suspended":
                raise ConflictError(f"sandbox is {row['status']}")
            total_suspended = _elapsed_suspended_secs(
                row["suspended_at"], timestamp, row["suspended_secs"]
            )
            change_seq = self._next_sandbox_change_seq(connection)
            connection.execute(
                """UPDATE sandboxes SET status='running',
                   desired_state='running', suspended_at=NULL,
                   suspended_secs=?, last_activity_at=?,
                   change_seq=?, version=version+1
                   WHERE id=? AND organization_id=?""",
                (
                    total_suspended,
                    timestamp,
                    change_seq,
                    sandbox_id,
                    organization_id,
                ),
            )
        return self.get_sandbox(organization_id, sandbox_id)

    def claim_expired_sandboxes(
        self,
        *,
        timestamp: str,
        owner: str,
        stale_before: str,
        exclude_ids: Iterable[str] = (),
    ) -> list[SandboxRecord]:
        """Claim expired resources, deferring active in-process lifecycle work."""
        excluded = set(exclude_ids)
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            rows = connection.execute(
                """SELECT id, status, suspended_at, suspended_secs FROM sandboxes
                   WHERE expires_at IS NOT NULL AND expires_at <= ?
                   AND ((status IN ('creating', 'running', 'suspended')
                         AND (supervision_claimed_at IS NULL
                              OR supervision_claimed_at < ?))
                        OR (status='stopping'
                            AND COALESCE(supervision_claimed_at,
                                         stopping_at, expires_at) < ?))
                   ORDER BY expires_at""",
                (timestamp, stale_before, stale_before),
            ).fetchall()
            selected = [row for row in rows if row["id"] not in excluded]
            ids = [row["id"] for row in selected]
            for row in selected:
                sandbox_id = row["id"]
                total_suspended = (
                    _elapsed_suspended_secs(
                        row["suspended_at"], timestamp, row["suspended_secs"]
                    )
                    if row["status"] == "suspended"
                    else float(row["suspended_secs"] or 0.0)
                )
                change_seq = self._next_sandbox_change_seq(connection)
                connection.execute(
                    """UPDATE sandboxes SET status='stopping',
                       desired_state='terminated',
                       stopping_at=COALESCE(stopping_at, ?),
                       suspended_at=NULL, suspended_secs=?,
                       supervision_owner=?, supervision_claimed_at=?,
                       supervision_reason=NULL,
                       change_seq=?, version=version+1 WHERE id=?""",
                    (
                        timestamp,
                        total_suspended,
                        owner,
                        timestamp,
                        change_seq,
                        sandbox_id,
                    ),
                )
                self._invalidate_attachment(connection, sandbox_id)
        return [self.get_sandbox_internal(sandbox_id) for sandbox_id in ids]

    def touch_sandbox_activity(
        self, sandbox_ids: Iterable[str], timestamp: str
    ) -> None:
        """Record that running sandboxes were used at ``timestamp``.

        The clock never moves backwards, and the record version is unchanged so
        activity does not invalidate a client's ``If-Match`` revision.
        """
        with self._connect() as connection:
            connection.executemany(
                """UPDATE sandboxes SET last_activity_at=?
                   WHERE id=? AND status='running'
                   AND (last_activity_at IS NULL OR last_activity_at < ?)""",
                [
                    (timestamp, sandbox_id, timestamp)
                    for sandbox_id in sandbox_ids
                ],
            )

    def extend_sandbox_lifetime(
        self,
        organization_id: str,
        sandbox_id: str,
        *,
        extend_secs: int,
        now: str,
        approval_id: str | None = None,
    ) -> SandboxRecord:
        """Atomically extend ``expires_at`` and optionally consume single-use ``approval_id``."""
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """CREATE TABLE IF NOT EXISTS consumed_approval_tokens (
                    organization_id TEXT NOT NULL,
                    approval_id TEXT NOT NULL,
                    resource_id TEXT NOT NULL,
                    consumed_at TEXT NOT NULL,
                    PRIMARY KEY (organization_id, approval_id)
                )"""
            )
            row = connection.execute(
                "SELECT status, expires_at FROM sandboxes "
                "WHERE organization_id=? AND id=?",
                (organization_id, sandbox_id),
            ).fetchone()
            if row is None:
                raise NotFoundError("sandbox not found")
            if row["status"] not in {"running", "suspended"}:
                raise ConflictError(f"sandbox is {row['status']}")
            if approval_id is not None:
                try:
                    connection.execute(
                        """INSERT INTO consumed_approval_tokens(
                           organization_id, approval_id, resource_id, consumed_at
                           ) VALUES (?, ?, ?, ?)""",
                        (organization_id, approval_id, sandbox_id, now),
                    )
                except sqlite3.IntegrityError:
                    raise ConflictError(
                        "extend approval token has already been used"
                    ) from None
            now_dt = datetime.fromisoformat(now)
            if now_dt.tzinfo is None:
                now_dt = now_dt.replace(tzinfo=timezone.utc)
            cur_exp = row["expires_at"]
            base_dt = now_dt
            if cur_exp:
                try:
                    parsed_exp = datetime.fromisoformat(cur_exp)
                    if parsed_exp.tzinfo is None:
                        parsed_exp = parsed_exp.replace(tzinfo=timezone.utc)
                    if parsed_exp > base_dt:
                        base_dt = parsed_exp
                except ValueError:
                    pass
            new_expires_at = (
                base_dt + timedelta(seconds=extend_secs)
            ).isoformat()
            change_seq = self._next_sandbox_change_seq(connection)
            connection.execute(
                """UPDATE sandboxes
                   SET expires_at=?,
                       last_activity_at=CASE
                           WHEN last_activity_at IS NULL OR last_activity_at < ?
                           THEN ? ELSE last_activity_at END,
                       change_seq=?,
                       version=version+1
                   WHERE id=? AND organization_id=?""",
                (
                    new_expires_at,
                    now,
                    now,
                    change_seq,
                    sandbox_id,
                    organization_id,
                ),
            )
        return self.get_sandbox(organization_id, sandbox_id)

    def claim_idle_sandboxes(
        self,
        *,
        timestamp: str,
        owner: str,
        stale_before: str,
        default_idle_timeout_secs: float | None,
        exclude_ids: Iterable[str] = (),
    ) -> list[SandboxRecord]:
        """Claim running sandboxes unused for longer than their idle timeout.

        A sandbox's own ``idle_timeout_secs`` wins over the service default;
        with neither it is never claimed, and neither is a row whose last
        activity is unknown or unreadable. An idle claim that stalled, or whose
        provider cleanup was recorded as failed, is claimed again once stale.
        """
        excluded = set(exclude_ids)
        now = datetime.fromisoformat(timestamp)
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            rows = connection.execute(
                """SELECT id, status, last_activity_at, idle_timeout_secs
                   FROM sandboxes
                   WHERE (status='running' AND last_activity_at IS NOT NULL)
                   OR (supervision_reason='idle_timeout'
                       AND terminated_at IS NULL AND destroyed_at IS NULL
                       AND ((status='stopping'
                             AND COALESCE(supervision_claimed_at,
                                          stopping_at) < ?)
                            OR (status='failed' AND resource_hold=1
                                AND COALESCE(failed_at,
                                             supervision_claimed_at) < ?)))
                   ORDER BY last_activity_at""",
                (stale_before, stale_before),
            ).fetchall()
            ids = []
            for row in rows:
                if row["id"] in excluded:
                    continue
                if row["status"] == "running":
                    timeout = row["idle_timeout_secs"]
                    if timeout is None:
                        timeout = default_idle_timeout_secs
                    if not timeout or timeout <= 0:
                        continue
                    try:
                        idle_for = now - datetime.fromisoformat(
                            row["last_activity_at"]
                        )
                    except (TypeError, ValueError):
                        continue
                    if idle_for < timedelta(seconds=timeout):
                        continue
                ids.append(row["id"])
            for sandbox_id in ids:
                change_seq = self._next_sandbox_change_seq(connection)
                connection.execute(
                    """UPDATE sandboxes SET status='stopping',
                       desired_state='terminated',
                       stopping_at=COALESCE(stopping_at, ?),
                       supervision_owner=?, supervision_claimed_at=?,
                       supervision_reason='idle_timeout',
                       change_seq=?, version=version+1 WHERE id=?""",
                    (timestamp, owner, timestamp, change_seq, sandbox_id),
                )
                self._invalidate_attachment(connection, sandbox_id)
        return [self.get_sandbox_internal(sandbox_id) for sandbox_id in ids]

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
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """INSERT OR IGNORE INTO sandbox_snapshots(
                       backend, snapshot_id, organization_id, sandbox_id,
                       kind, created_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    backend,
                    snapshot_id,
                    organization_id,
                    sandbox_id,
                    kind,
                    created_at,
                ),
            )
            row = connection.execute(
                """SELECT snapshot_id, backend, organization_id, sandbox_id,
                          kind, created_at
                   FROM sandbox_snapshots WHERE backend=? AND snapshot_id=?""",
                (backend, snapshot_id),
            ).fetchone()
        return snapshot_from_row(row, organization_id)

    def snapshot_owner(self, backend: str, snapshot_id: str) -> str | None:
        """Return the organization that owns a recorded snapshot, if any."""
        with self._connect() as connection:
            row = connection.execute(
                """SELECT organization_id FROM sandbox_snapshots
                   WHERE backend=? AND snapshot_id=?""",
                (backend, snapshot_id),
            ).fetchone()
        return row["organization_id"] if row else None

    def list_snapshots(self, organization_id: str) -> list[dict]:
        """List a tenant's recorded snapshots, newest first."""
        with self._connect() as connection:
            rows = connection.execute(
                """SELECT snapshot_id, backend, organization_id, sandbox_id,
                          kind, created_at
                   FROM sandbox_snapshots WHERE organization_id=?
                   ORDER BY created_at DESC, snapshot_id""",
                (organization_id,),
            ).fetchall()
        return [snapshot_from_row(row, organization_id) for row in rows]

    def get_snapshot(
        self,
        organization_id: str,
        snapshot_id: str,
        *,
        backend: str | None = None,
    ) -> dict | None:
        """Return one tenant-owned snapshot record, or ``None`` if absent."""
        with self._connect() as connection:
            if backend is not None:
                row = connection.execute(
                    """SELECT snapshot_id, backend, organization_id, sandbox_id,
                              kind, created_at
                       FROM sandbox_snapshots
                       WHERE organization_id=? AND snapshot_id=? AND backend=?""",
                    (organization_id, snapshot_id, backend),
                ).fetchone()
            else:
                row = connection.execute(
                    """SELECT snapshot_id, backend, organization_id, sandbox_id,
                              kind, created_at
                       FROM sandbox_snapshots
                       WHERE organization_id=? AND snapshot_id=?
                       ORDER BY created_at DESC LIMIT 1""",
                    (organization_id, snapshot_id),
                ).fetchone()
        return snapshot_from_row(row, organization_id) if row else None

    def delete_snapshot(
        self,
        organization_id: str,
        snapshot_id: str,
        *,
        backend: str | None = None,
    ) -> dict | None:
        """Delete one tenant-owned snapshot record and return it, or ``None``."""
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if backend is not None:
                row = connection.execute(
                    """SELECT snapshot_id, backend, organization_id, sandbox_id,
                              kind, created_at
                       FROM sandbox_snapshots
                       WHERE organization_id=? AND snapshot_id=? AND backend=?""",
                    (organization_id, snapshot_id, backend),
                ).fetchone()
            else:
                row = connection.execute(
                    """SELECT snapshot_id, backend, organization_id, sandbox_id,
                              kind, created_at
                       FROM sandbox_snapshots
                       WHERE organization_id=? AND snapshot_id=?
                       ORDER BY created_at DESC LIMIT 1""",
                    (organization_id, snapshot_id),
                ).fetchone()
            if row is None:
                return None
            record = snapshot_from_row(row, organization_id)
            connection.execute(
                """DELETE FROM sandbox_snapshots
                   WHERE organization_id=? AND backend=? AND snapshot_id=?""",
                (organization_id, row["backend"], snapshot_id),
            )
        return record

    def list_all_snapshots(self) -> list[dict]:
        """List all recorded snapshots across organizations."""
        with self._connect() as connection:
            rows = connection.execute(
                """SELECT snapshot_id, backend, organization_id, sandbox_id,
                          kind, created_at
                   FROM sandbox_snapshots
                   ORDER BY created_at ASC, snapshot_id"""
            ).fetchall()
        return [dict(row) for row in rows]

    def referenced_snapshot_ids(self) -> set[tuple[str, str]]:
        """Return ``(backend, snapshot_id)`` pairs referenced by non-terminal sandboxes."""
        with self._connect() as connection:
            rows = connection.execute(
                """SELECT backend, config_json FROM sandboxes
                   WHERE status IN ('creating', 'running', 'suspended', 'stopping')"""
            ).fetchall()
        referenced: set[tuple[str, str]] = set()
        for row in rows:
            try:
                cfg = json.loads(row["config_json"])
            except (TypeError, ValueError):
                continue
            snap_id = cfg.get("snapshot_id") if isinstance(cfg, dict) else None
            if isinstance(snap_id, str) and snap_id:
                referenced.add((str(row["backend"]), snap_id))
        return referenced

    def list_organization_ids(self) -> list[str]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT id FROM organizations ORDER BY id"
            ).fetchall()
        return [row["id"] for row in rows]

    def known_provider_resource_ids(
        self, organization_id: str, backend: str
    ) -> set[str]:
        with self._connect() as connection:
            rows = connection.execute(
                """SELECT provider_resource_id FROM sandboxes
                   WHERE organization_id=? AND backend=?
                   AND provider_resource_id IS NOT NULL""",
                (organization_id, backend),
            ).fetchall()
        return {row["provider_resource_id"] for row in rows}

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
        claim_id = _id("clm")
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                """SELECT status, claimed_at FROM orphan_cleanups
                   WHERE backend=? AND provider_resource_id=?""",
                (backend, provider_resource_id),
            ).fetchone()
            if existing is not None:
                is_stale_claim = existing["status"] == "claimed" and (
                    existing["claimed_at"] is None
                    or existing["claimed_at"] < stale_before
                )
                if existing["status"] != "failed" and not is_stale_claim:
                    return None
                connection.execute(
                    """UPDATE orphan_cleanups SET status='claimed',
                       organization_id=?, observed_at=?, claimed_at=?, claim_id=?,
                       completed_at=NULL
                       WHERE backend=? AND provider_resource_id=?""",
                    (
                        organization_id,
                        observed_at,
                        claimed_at,
                        claim_id,
                        backend,
                        provider_resource_id,
                    ),
                )
                return claim_id
            connection.execute(
                """INSERT INTO orphan_cleanups(
                   backend, provider_resource_id, organization_id,
                   status, observed_at, claimed_at, claim_id)
                   VALUES (?, ?, ?, 'claimed', ?, ?, ?)""",
                (
                    backend,
                    provider_resource_id,
                    organization_id,
                    observed_at,
                    claimed_at,
                    claim_id,
                ),
            )
        return claim_id

    def renew_orphan_cleanup_claim(
        self,
        backend: str,
        provider_resource_id: str,
        *,
        claim_id: str,
        claimed_at: str,
    ) -> bool:
        """Renew a still-current claim immediately before provider deletion."""
        with self._connect() as connection:
            cursor = connection.execute(
                """UPDATE orphan_cleanups SET claimed_at=?
                   WHERE backend=? AND provider_resource_id=?
                   AND status='claimed' AND claim_id=?""",
                (claimed_at, backend, provider_resource_id, claim_id),
            )
        return cursor.rowcount == 1

    def complete_orphan_cleanup(
        self,
        backend: str,
        provider_resource_id: str,
        *,
        claim_id: str,
        status: str,
        completed_at: str,
    ) -> bool:
        if status not in {"deleted", "failed"}:
            raise ValueError("invalid orphan cleanup status")
        with self._connect() as connection:
            cursor = connection.execute(
                """UPDATE orphan_cleanups SET status=?, completed_at=?
                   WHERE backend=? AND provider_resource_id=?
                   AND status='claimed' AND claim_id=?""",
                (
                    status,
                    completed_at,
                    backend,
                    provider_resource_id,
                    claim_id,
                ),
            )
        return cursor.rowcount == 1

    def find_creation_attempt_by_incarnation(
        self, organization_id: str, incarnation_id: str
    ) -> dict | None:
        """Look up a creation attempt by its incarnation token within a tenant."""
        if not incarnation_id:
            return None
        with self._connect() as connection:
            row = connection.execute(
                """SELECT a.id, a.sandbox_id, a.attempt_number, a.status,
                          a.provider_resource_id, a.incarnation_id,
                          s.backend, s.status AS sandbox_status
                   FROM sandbox_creation_attempts a
                   JOIN sandboxes s ON s.id = a.sandbox_id
                   WHERE s.organization_id = ? AND a.incarnation_id = ?
                   ORDER BY a.attempt_number DESC
                   LIMIT 1""",
                (organization_id, incarnation_id),
            ).fetchone()
        return dict(row) if row is not None else None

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
        if classification not in {
            "verified_orphan",
            "response_loss",
            "ambiguous",
        }:
            raise ValueError(
                f"invalid quarantine classification: {classification}"
            )
        entry_id = _id("qur")
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """INSERT INTO orphan_quarantine(
                       id, organization_id, backend, provider_resource_id,
                       classification, reason, sandbox_id, incarnation_id,
                       provenance_status, status, first_seen_at, last_seen_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'quarantined', ?, ?)
                   ON CONFLICT(backend, provider_resource_id) DO UPDATE SET
                       last_seen_at = CASE
                           WHEN orphan_quarantine.status = 'terminating'
                           THEN orphan_quarantine.last_seen_at
                           ELSE excluded.last_seen_at
                       END,
                       classification = CASE
                           WHEN orphan_quarantine.status = 'quarantined'
                           THEN excluded.classification
                           ELSE orphan_quarantine.classification
                       END,
                       reason = CASE
                           WHEN orphan_quarantine.status = 'quarantined'
                           THEN excluded.reason
                           ELSE orphan_quarantine.reason
                       END,
                       sandbox_id = COALESCE(
                           orphan_quarantine.sandbox_id, excluded.sandbox_id
                       ),
                       incarnation_id = COALESCE(
                           orphan_quarantine.incarnation_id,
                           excluded.incarnation_id
                       ),
                       provenance_status = CASE
                           WHEN orphan_quarantine.status = 'quarantined'
                           THEN excluded.provenance_status
                           ELSE orphan_quarantine.provenance_status
                       END""",
                (
                    entry_id,
                    organization_id,
                    backend,
                    provider_resource_id,
                    classification,
                    reason,
                    sandbox_id,
                    incarnation_id,
                    provenance_status,
                    observed_at,
                    observed_at,
                ),
            )
            row = connection.execute(
                """SELECT * FROM orphan_quarantine
                   WHERE backend = ? AND provider_resource_id = ?""",
                (backend, provider_resource_id),
            ).fetchone()
        return dict(row)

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
        clauses = ["organization_id = ?"]
        params: list[object] = [organization_id]
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        if backend is not None:
            clauses.append("backend = ?")
            params.append(backend)
        params.extend([limit, offset])
        where = " AND ".join(clauses)
        with self._connect() as connection:
            rows = connection.execute(
                f"""SELECT * FROM orphan_quarantine
                    WHERE {where}
                    ORDER BY last_seen_at DESC, id DESC
                    LIMIT ? OFFSET ?""",
                params,
            ).fetchall()
        return [dict(row) for row in rows]

    def get_quarantined_resource(
        self, organization_id: str, quarantine_id: str
    ) -> dict:
        """Load one tenant-scoped quarantined resource or raise NotFoundError."""
        with self._connect() as connection:
            row = connection.execute(
                """SELECT * FROM orphan_quarantine
                   WHERE id = ? AND organization_id = ?""",
                (quarantine_id, organization_id),
            ).fetchone()
        if row is None:
            raise NotFoundError("quarantined resource not found")
        return dict(row)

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
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """SELECT status, last_seen_at FROM orphan_quarantine
                   WHERE id = ? AND organization_id = ?""",
                (quarantine_id, organization_id),
            ).fetchone()
            if row is None:
                raise NotFoundError("quarantined resource not found")
            is_stale_terminating = (
                row["status"] == "terminating"
                and row["last_seen_at"] <= stale_before
            )
            if row["status"] != "quarantined" and not is_stale_terminating:
                raise ConflictError(
                    "quarantined resource is already resolved or terminating"
                )
            connection.execute(
                """UPDATE orphan_quarantine
                   SET status = 'terminating', last_seen_at = ?,
                       claim_token = ?
                   WHERE id = ? AND organization_id = ?
                     AND (
                         status = 'quarantined'
                         OR (status = 'terminating' AND last_seen_at <= ?)
                     )""",
                (
                    claimed_at,
                    claim_token,
                    quarantine_id,
                    organization_id,
                    stale_before,
                ),
            )
            claimed = connection.execute(
                """SELECT * FROM orphan_quarantine
                   WHERE id = ? AND organization_id = ?""",
                (quarantine_id, organization_id),
            ).fetchone()
        return dict(claimed)

    def release_quarantine_termination(
        self,
        organization_id: str,
        quarantine_id: str,
        *,
        claim_token: str,
    ) -> bool:
        """Return a terminating quarantine entry to quarantined if token matches."""
        with self._connect() as connection:
            cursor = connection.execute(
                """UPDATE orphan_quarantine
                   SET status = 'quarantined', claim_token = NULL
                   WHERE id = ? AND organization_id = ?
                     AND status = 'terminating' AND claim_token = ?""",
                (quarantine_id, organization_id, claim_token),
            )
        return cursor.rowcount == 1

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
        if status not in {"resolved_terminated", "resolved_dismissed"}:
            raise ValueError(f"invalid quarantine resolution status: {status}")
        cleaned_evidence = evidence.strip() if isinstance(evidence, str) else ""
        if not cleaned_evidence:
            raise ValueError("operator evidence must not be empty")
        allowed_from = (
            {"quarantined", "terminating"}
            if status == "resolved_terminated"
            else {"quarantined"}
        )
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """SELECT status, claim_token FROM orphan_quarantine
                   WHERE id = ? AND organization_id = ?""",
                (quarantine_id, organization_id),
            ).fetchone()
            if row is None:
                raise NotFoundError("quarantined resource not found")
            if expected_claim_token is not None:
                if (
                    row["status"] != "terminating"
                    or row["claim_token"] != expected_claim_token
                ):
                    raise ConflictError(
                        "quarantined resource termination claim was superseded"
                    )
            elif row["status"] not in allowed_from:
                raise ConflictError("quarantined resource is already resolved")
            connection.execute(
                """UPDATE orphan_quarantine
                   SET status = ?, operator_evidence = ?,
                       resolved_by_api_key_id = ?, resolved_at = ?,
                       claim_token = NULL
                   WHERE id = ? AND organization_id = ?""",
                (
                    status,
                    cleaned_evidence,
                    actor_api_key_id,
                    resolved_at,
                    quarantine_id,
                    organization_id,
                ),
            )
            updated = connection.execute(
                """SELECT * FROM orphan_quarantine
                   WHERE id = ? AND organization_id = ?""",
                (quarantine_id, organization_id),
            ).fetchone()
        return dict(updated)

    def record_provider_health(
        self,
        backend: str,
        *,
        status: str,
        checked_at: str,
        message: str,
        actor_api_key_id: str | None,
    ) -> bool:
        if status not in {
            "healthy",
            "degraded",
            "unchecked",
            "unconfigured",
        }:
            raise ValueError("invalid provider health status")
        with self._connect() as connection:
            cursor = connection.execute(
                """INSERT INTO provider_health(
                   backend, status, checked_at, message,
                   checked_by_api_key_id) VALUES (?, ?, ?, ?, ?)
                   ON CONFLICT(backend) DO UPDATE SET
                   status=excluded.status, checked_at=excluded.checked_at,
                   message=excluded.message,
                   checked_by_api_key_id=excluded.checked_by_api_key_id
                   WHERE provider_health.checked_at <= excluded.checked_at""",
                (
                    backend,
                    status,
                    checked_at,
                    message,
                    actor_api_key_id,
                ),
            )
        return cursor.rowcount == 1

    def list_provider_health(self) -> dict[str, dict]:
        with self._connect() as connection:
            rows = connection.execute(
                """SELECT backend, status, checked_at, message
                   FROM provider_health ORDER BY backend"""
            ).fetchall()
        return {row["backend"]: dict(row) for row in rows}

    def resource_is_held(self, sandbox_id: str) -> bool:
        """Accounting uncertainty, never attachment or cleanup authority."""
        with self._connect() as connection:
            row = connection.execute(
                "SELECT resource_hold FROM sandboxes WHERE id=?", (sandbox_id,)
            ).fetchone()
        return bool(row and row[0])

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
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            change_seq = self._next_sandbox_change_seq(connection)
            cursor = connection.execute(
                """UPDATE sandboxes SET status='failed', failed_at=?,
                   latest_error_json=?, retry_status='not_retryable',
                   resource_hold=1, change_seq=?, version=version+1
                   WHERE id=? AND (status IN ('creating', 'running', 'stopping')
                                   OR resource_hold=1)
                   AND terminated_at IS NULL AND destroyed_at IS NULL
                   AND (? IS NULL OR version=?)""",
                (
                    timestamp,
                    json.dumps(error, sort_keys=True),
                    change_seq,
                    sandbox_id,
                    expected_version,
                    expected_version,
                ),
            )
            if cursor.rowcount:
                self._invalidate_attachment(connection, sandbox_id)

    # -- LifecycleAccounting storage primitives -----------------------------

    @contextmanager
    def _accounting_transaction(
        self, connection: sqlite3.Connection | None = None, *, immediate=True
    ):
        if connection is not None:
            yield connection
            return
        with self._connect() as owned:
            if immediate:
                owned.execute("BEGIN IMMEDIATE")
            yield owned

    def _tx_sandbox_row(self, tx, organization_id: str, sandbox_id: str):
        return tx.execute(
            "SELECT * FROM sandboxes WHERE id=? AND organization_id=?",
            (sandbox_id, organization_id),
        ).fetchone()

    def _tx_provider_observations(self, tx, sandbox_id: str):
        return [
            (row[0], row[1])
            for row in tx.execute(
                "SELECT status, observed_at FROM provider_observations WHERE sandbox_id=?",
                (sandbox_id,),
            )
        ]

    def _tx_observation_identity_used(
        self, tx, sandbox_id: str, observation_id: str
    ) -> bool:
        return bool(
            tx.execute(
                "SELECT 1 FROM provider_observations WHERE sandbox_id=? AND observation_id=?",
                (sandbox_id, observation_id),
            ).fetchone()
            or tx.execute(
                "SELECT 1 FROM lifecycle_observations WHERE sandbox_id=? AND observation_id=?",
                (sandbox_id, observation_id),
            ).fetchone()
        )

    def _tx_insert_provider_observation(self, tx, values: tuple) -> bool:
        try:
            tx.execute(
                """INSERT INTO provider_observations(
                   id, organization_id, sandbox_id, observation_id,
                   provider_resource_id, status, observed_at,
                   provider_cost_usd, currency, missing
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (_id("obs"), *values),
            )
        except sqlite3.IntegrityError:
            return False
        return True

    def _tx_update_observed_lifecycle(
        self,
        tx,
        organization_id: str,
        sandbox_id: str,
        *,
        observed_at: str,
        missing: bool,
        normalized: str | None,
        observed_state: str | None = None,
        provider_uid: str | None = None,
    ) -> int:
        change_seq = self._next_sandbox_change_seq(tx)
        return tx.execute(
            """UPDATE sandboxes SET last_provider_observed_at=?,
               provider_missing=?, status=COALESCE(?, status),
               observed_state=COALESCE(?, observed_state),
               provider_uid=COALESCE(provider_uid, ?),
               resource_hold=CASE WHEN ? IN ('destroyed', 'failed') THEN 0 ELSE resource_hold END,
               provisioning_at=CASE WHEN ? = 'creating' THEN COALESCE(provisioning_at, ?) ELSE provisioning_at END,
               running_at=CASE WHEN ? = 'running' THEN COALESCE(running_at, ?) ELSE running_at END,
               stopping_at=CASE WHEN ? = 'stopping' THEN COALESCE(stopping_at, ?) ELSE stopping_at END,
               failed_at=CASE WHEN ? = 'failed' THEN ? ELSE failed_at END,
               terminated_at=CASE WHEN ? = 'destroyed' THEN ? ELSE terminated_at END,
               change_seq=?,
               version=version+1
               WHERE id=? AND organization_id=?""",
            (
                observed_at,
                int(missing),
                normalized,
                observed_state,
                provider_uid,
                normalized,
                normalized,
                observed_at,
                normalized,
                observed_at,
                normalized,
                observed_at,
                normalized,
                observed_at,
                normalized,
                observed_at,
                change_seq,
                sandbox_id,
                organization_id,
            ),
        ).rowcount

    def _tx_invalidate_attachment(self, tx, sandbox_id: str) -> None:
        self._invalidate_attachment(tx, sandbox_id)

    def _tx_lifecycle_cost_row(self, tx, organization_id: str, sandbox_id: str):
        return tx.execute(
            """
            SELECT billable_seconds, estimated_cost_usd,
                   provider_reported_cost_usd, effective_cost_usd,
                   customer_cost_usd, currency, pricing_source, cost_state,
                   updated_at
            FROM lifecycle_costs WHERE sandbox_id = ? AND organization_id = ?
            """,
            (sandbox_id, organization_id),
        ).fetchone()

    def _tx_claim_lifecycle_observation(
        self, tx, sandbox_id: str, observation_id: str
    ) -> bool:
        try:
            tx.execute(
                "INSERT INTO lifecycle_observations VALUES (?, ?)",
                (sandbox_id, observation_id),
            )
        except sqlite3.IntegrityError:
            return False
        return True

    def _tx_write_lifecycle_cost(
        self,
        tx,
        *,
        organization_id: str,
        sandbox_id: str,
        entries: list[tuple],
        cost: tuple,
        state: str,
        currency: str,
        pricing_source: str,
    ) -> None:
        previous = tx.execute(
            """SELECT billable_seconds, estimated_cost_usd,
                      provider_reported_cost_usd, effective_cost_usd,
                      customer_cost_usd, currency, pricing_source, cost_state,
                      updated_at
               FROM lifecycle_costs WHERE sandbox_id = ?""",
            (sandbox_id,),
        ).fetchone()
        cost_changed = previous is None or tuple(previous[:8]) != tuple(
            cost[:8]
        )
        persisted_cost = (
            cost if cost_changed else (*cost[:8], previous["updated_at"])
        )
        tx.executemany(
            """
                INSERT INTO lifecycle_ledger_entries(
                    id, organization_id, sandbox_id, observation_id,
                    provider_delta_usd, customer_delta_usd, cost_state,
                    created_at, billable_seconds_delta
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
            [
                (_id("lcl"), organization_id, sandbox_id, *entry)
                for entry in entries
            ],
        )
        tx.execute(
            """
            INSERT INTO lifecycle_costs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(sandbox_id) DO UPDATE SET
                billable_seconds=excluded.billable_seconds,
                estimated_cost_usd=excluded.estimated_cost_usd,
                provider_reported_cost_usd=excluded.provider_reported_cost_usd,
                effective_cost_usd=excluded.effective_cost_usd,
                customer_cost_usd=excluded.customer_cost_usd,
                currency=excluded.currency, pricing_source=excluded.pricing_source,
                cost_state=excluded.cost_state, updated_at=excluded.updated_at
            """,
            (sandbox_id, organization_id, *persisted_cost),
        )
        if cost_changed:
            change_seq = self._next_sandbox_change_seq(tx)
            tx.execute(
                """UPDATE sandboxes SET cost_state = ?, currency = ?,
                   pricing_source = ?, change_seq = ? WHERE id = ?""",
                (state, currency, pricing_source, change_seq, sandbox_id),
            )
        else:
            tx.execute(
                """UPDATE sandboxes SET cost_state = ?, currency = ?,
                   pricing_source = ? WHERE id = ?""",
                (state, currency, pricing_source, sandbox_id),
            )

    def update_sandbox_status(
        self, sandbox_id: str, status: str, *, error: str | None = None
    ) -> None:
        destroyed_at = _now() if status == "destroyed" else None
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            change_seq = self._next_sandbox_change_seq(connection)
            connection.execute(
                """
                UPDATE sandboxes
                SET status = ?, error = ?, destroyed_at = COALESCE(?, destroyed_at),
                    change_seq = ?, version = version + 1
                WHERE id = ?
                """,
                (status, error, destroyed_at, change_seq, sandbox_id),
            )
            if status != "running":
                self._invalidate_attachment(connection, sandbox_id)

    def update_sandbox_network(
        self, organization_id: str, sandbox_id: str, network: dict
    ) -> None:
        """Persist the last applied policy without changing the create fingerprint."""
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT config_json, status FROM sandboxes WHERE id=? AND organization_id=?",
                (sandbox_id, organization_id),
            ).fetchone()
            if row is None:
                raise NotFoundError("sandbox not found")
            if row["status"] != "running":
                raise ConflictError(f"sandbox is {row['status']}")
            config = json.loads(row["config_json"])
            config["network"] = network
            config.pop("allow_internet", None)
            change_seq = self._next_sandbox_change_seq(connection)
            connection.execute(
                """UPDATE sandboxes SET config_json=?, change_seq=?, version=version+1
                   WHERE id=? AND organization_id=?""",
                (
                    json.dumps(config, sort_keys=True),
                    change_seq,
                    sandbox_id,
                    organization_id,
                ),
            )

    def get_sandbox(
        self, organization_id: str, sandbox_id: str
    ) -> SandboxRecord:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT s.*,
                       (SELECT COUNT(*) FROM sandbox_creation_attempts a
                        WHERE a.sandbox_id = s.id) AS attempt_count,
                       (SELECT name FROM api_keys k
                        WHERE k.id = s.creator_api_key_id) AS creator_api_key_name,
                       (SELECT name FROM api_keys k
                        WHERE k.id = s.terminated_by_api_key_id) AS terminated_by_api_key_name,
                       (SELECT sa.account FROM sandbox_accounts sa
                        WHERE sa.sandbox_id = s.id) AS account
                FROM sandboxes s
                WHERE s.id = ? AND s.organization_id = ?
                """,
                (sandbox_id, organization_id),
            ).fetchone()
        if row is None:
            raise NotFoundError("sandbox not found")
        return self._sandbox_from_row(row)

    def list_sandboxes(
        self, organization_id: str, *, labels: dict[str, str] | None = None
    ) -> list[SandboxRecord]:
        """List a tenant's sandboxes, optionally only those with all *labels*."""
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT s.*,
                       (SELECT COUNT(*) FROM sandbox_creation_attempts a
                        WHERE a.sandbox_id = s.id) AS attempt_count,
                       (SELECT name FROM api_keys k
                        WHERE k.id = s.creator_api_key_id) AS creator_api_key_name,
                       (SELECT name FROM api_keys k
                        WHERE k.id = s.terminated_by_api_key_id) AS terminated_by_api_key_name,
                       (SELECT sa.account FROM sandbox_accounts sa
                        WHERE sa.sandbox_id = s.id) AS account
                FROM sandboxes s WHERE s.organization_id = ?
                ORDER BY s.created_at DESC
                """,
                (organization_id,),
            ).fetchall()
        records = [self._sandbox_from_row(row) for row in rows]
        if not labels:
            return records
        return [
            record for record in records if labels_match(record.labels, labels)
        ]

    def count_active_sandboxes(self) -> tuple[int, dict[str, int]]:
        """Return ``(total_active, active_by_account)`` from durable state."""
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT sa.account, COUNT(*)
                FROM sandboxes s
                LEFT JOIN sandbox_accounts sa ON sa.sandbox_id = s.id
                WHERE s.status IN ('creating', 'running', 'stopping')
                   OR s.resource_hold = 1
                GROUP BY sa.account
                """
            ).fetchall()
        total = 0
        by_account: dict[str, int] = {}
        for account_name, count in rows:
            cnt = int(count)
            total += cnt
            if isinstance(account_name, str) and account_name:
                by_account[account_name] = cnt
        return total, by_account

    def count_org_active_sandboxes(self, organization_id: str) -> int:
        """Return active sandbox count for one organization."""
        with self._connect() as connection:
            row = connection.execute(
                """SELECT COUNT(*) FROM sandboxes WHERE organization_id=?
                   AND (status IN ('creating', 'running', 'stopping')
                        OR resource_hold=1)""",
                (organization_id,),
            ).fetchone()
        return int(row[0]) if row is not None else 0

    def list_sandbox_changes(
        self,
        organization_id: str,
        *,
        limit: int = DEFAULT_USAGE_LIMIT,
        cursor: tuple[int, str] | None = None,
    ) -> tuple[list[SandboxRecord], tuple[int, str] | None, bool]:
        """Return sandboxes ordered by ``(change_seq ASC, id ASC)``."""
        limit, keyset = validate_usage_list_args(limit=limit, cursor=cursor)
        with self._connect() as connection:
            if keyset is not None:
                rows = connection.execute(
                    """
                    SELECT s.*,
                           (SELECT COUNT(*) FROM sandbox_creation_attempts a
                            WHERE a.sandbox_id = s.id) AS attempt_count,
                           (SELECT name FROM api_keys k
                            WHERE k.id = s.creator_api_key_id) AS creator_api_key_name,
                           (SELECT name FROM api_keys k
                            WHERE k.id = s.terminated_by_api_key_id) AS terminated_by_api_key_name
                    FROM sandboxes s
                    WHERE s.organization_id = ?
                      AND (s.change_seq, s.id) > (?, ?)
                    ORDER BY s.change_seq ASC, s.id ASC
                    LIMIT ?
                    """,
                    (organization_id, keyset[0], keyset[1], limit + 1),
                ).fetchall()
            else:
                rows = connection.execute(
                    """
                    SELECT s.*,
                           (SELECT COUNT(*) FROM sandbox_creation_attempts a
                            WHERE a.sandbox_id = s.id) AS attempt_count,
                           (SELECT name FROM api_keys k
                            WHERE k.id = s.creator_api_key_id) AS creator_api_key_name,
                           (SELECT name FROM api_keys k
                            WHERE k.id = s.terminated_by_api_key_id) AS terminated_by_api_key_name
                    FROM sandboxes s
                    WHERE s.organization_id = ?
                    ORDER BY s.change_seq ASC, s.id ASC
                    LIMIT ?
                    """,
                    (organization_id, limit + 1),
                ).fetchall()
        has_more = len(rows) > limit
        items = [self._sandbox_from_row(row) for row in rows[:limit]]
        next_cursor = (items[-1].change_seq, items[-1].id) if items else keyset
        return items, next_cursor, has_more

    def sandbox_lifecycle_costs(
        self, organization_id: str, sandbox_ids: Iterable[str]
    ) -> dict[str, dict[str, str | None]]:
        """Return latest lifecycle cost rows keyed by ``sandbox_id``."""
        ids = list(dict.fromkeys(sandbox_ids))
        if not ids:
            return {}
        placeholders = ", ".join("?" for _ in ids)
        with self._connect() as connection:
            rows = connection.execute(
                f"""
                SELECT sandbox_id, billable_seconds, estimated_cost_usd,
                       effective_cost_usd, updated_at
                FROM lifecycle_costs
                WHERE organization_id = ?
                  AND sandbox_id IN ({placeholders})
                """,
                (organization_id, *ids),
            ).fetchall()
        return {
            row["sandbox_id"]: {
                "billable_seconds": row["billable_seconds"],
                "estimated_cost_usd": row["estimated_cost_usd"],
                "effective_cost_usd": row["effective_cost_usd"],
                "updated_at": row["updated_at"],
            }
            for row in rows
        }

    def list_accruable_sandboxes(
        self, organization_id: str
    ) -> list[SandboxRecord]:
        """Return only sandboxes whose lifecycle cost still needs accrual."""
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT s.*,
                       (SELECT COUNT(*) FROM sandbox_creation_attempts a
                        WHERE a.sandbox_id = s.id) AS attempt_count,
                       (SELECT name FROM api_keys k
                        WHERE k.id = s.creator_api_key_id) AS creator_api_key_name,
                       (SELECT name FROM api_keys k
                        WHERE k.id = s.terminated_by_api_key_id) AS terminated_by_api_key_name
                FROM sandboxes s
                WHERE s.organization_id = ?
                  AND (
                      s.status IN ('creating', 'running', 'stopping')
                      OR s.resource_hold = 1
                  )
                ORDER BY s.created_at DESC
                """,
                (organization_id,),
            ).fetchall()
        return [self._sandbox_from_row(row) for row in rows]

    def get_sandbox_internal(self, sandbox_id: str) -> SandboxRecord:
        """Load a sandbox for trusted lifecycle workers without tenant input."""
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT s.*,
                       (SELECT COUNT(*) FROM sandbox_creation_attempts a
                        WHERE a.sandbox_id = s.id) AS attempt_count,
                       (SELECT name FROM api_keys k
                        WHERE k.id = s.creator_api_key_id) AS creator_api_key_name,
                       (SELECT name FROM api_keys k
                        WHERE k.id = s.terminated_by_api_key_id) AS terminated_by_api_key_name
                FROM sandboxes s WHERE s.id = ?
                """,
                (sandbox_id,),
            ).fetchone()
        if row is None:
            raise NotFoundError("sandbox not found")
        return self._sandbox_from_row(row)

    def sandbox_detail(self, organization_id: str, sandbox_id: str) -> dict:
        """Return tenant-scoped operational history for a sandbox."""
        sandbox = self.get_sandbox(organization_id, sandbox_id)
        with self._connect() as connection:
            attempts = connection.execute(
                """SELECT attempt_number, status, error_json, retry_status,
                   cleanup_status, provider_resource_id, started_at, completed_at
                   FROM sandbox_creation_attempts WHERE sandbox_id=?
                   ORDER BY attempt_number""",
                (sandbox_id,),
            ).fetchall()
            executions = connection.execute(
                """SELECT id, request_id, status, response_json, error,
                   created_at, completed_at FROM executions
                   WHERE sandbox_id=? AND organization_id=? ORDER BY created_at DESC""",
                (sandbox_id, organization_id),
            ).fetchall()
            cost = connection.execute(
                """SELECT billable_seconds, estimated_cost_usd,
                   provider_reported_cost_usd, effective_cost_usd,
                   customer_cost_usd, currency, pricing_source,
                   cost_state, updated_at FROM lifecycle_costs
                   WHERE sandbox_id=? AND organization_id=?""",
                (sandbox_id, organization_id),
            ).fetchone()
            observations = connection.execute(
                """SELECT observation_id, provider_resource_id, status,
                   observed_at, provider_cost_usd, currency, missing
                   FROM provider_observations
                   WHERE sandbox_id=? AND organization_id=? ORDER BY observed_at DESC""",
                (sandbox_id, organization_id),
            ).fetchall()

        return sandbox_detail_from_rows(
            sandbox, attempts, executions, cost, observations
        )

    def begin_execution(
        self,
        organization_id: str,
        sandbox_id: str,
        request_id: str,
        *,
        request_fingerprint: str | None = None,
    ) -> tuple[str, dict | None]:
        execution_id = _id("exe")
        try:
            with self._connect() as connection:
                connection.execute(
                    """
                    INSERT INTO executions(
                        id, organization_id, sandbox_id, request_id, status,
                        created_at, request_fingerprint
                    ) VALUES (?, ?, ?, ?, 'running', ?, ?)
                    """,
                    (
                        execution_id,
                        organization_id,
                        sandbox_id,
                        request_id,
                        _now(),
                        request_fingerprint,
                    ),
                )
            return execution_id, None
        except sqlite3.IntegrityError:
            with self._connect() as connection:
                row = connection.execute(
                    """
                    SELECT id, status, response_json, error, request_fingerprint FROM executions
                    WHERE organization_id = ? AND sandbox_id = ?
                          AND request_id = ?
                    """,
                    (organization_id, sandbox_id, request_id),
                ).fetchone()
            if row is None:
                raise
            return row["id"], replay_claimed_execution(row, request_fingerprint)

    def finish_execution(
        self,
        execution_id: str,
        response: dict,
        *,
        agent_usage: dict | None = None,
    ) -> None:
        persisted_response = sanitize_execution_response(response)
        with self._connect() as connection:
            connection.execute(
                """
                UPDATE executions
                SET status = 'completed', response_json = ?, completed_at = ?
                WHERE id = ?
                """,
                (json.dumps(persisted_response), _now(), execution_id),
            )
            if agent_usage is not None:
                self._insert_agent_usage(connection, execution_id, agent_usage)

    def fail_execution(
        self, execution_id: str, error: str, *, agent_usage: dict | None = None
    ) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                UPDATE executions
                SET status = 'failed', error = ?, completed_at = ? WHERE id = ?
                """,
                (error, _now(), execution_id),
            )
            if agent_usage is not None:
                self._insert_agent_usage(connection, execution_id, agent_usage)

    def get_execution(
        self, organization_id: str, sandbox_id: str, execution_id: str
    ) -> dict:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT id, sandbox_id, request_id, status, response_json, error,
                       created_at, completed_at
                FROM executions
                WHERE id = ? AND organization_id = ? AND sandbox_id = ?
                """,
                (execution_id, organization_id, sandbox_id),
            ).fetchone()
        if row is None:
            raise NotFoundError("execution not found")
        return {
            "id": row["id"],
            "sandbox_id": row["sandbox_id"],
            "request_id": row["request_id"],
            "status": row["status"],
            "response": (
                json.loads(row["response_json"])
                if row["response_json"]
                else None
            ),
            "error": row["error"],
            "created_at": row["created_at"],
            "completed_at": row["completed_at"],
        }

    def cancel_execution(
        self, organization_id: str, sandbox_id: str, execution_id: str
    ) -> dict:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT id, sandbox_id, request_id, status, response_json, error,
                       created_at, completed_at
                FROM executions
                WHERE id = ? AND organization_id = ? AND sandbox_id = ?
                """,
                (execution_id, organization_id, sandbox_id),
            ).fetchone()
            if row is None:
                raise NotFoundError("execution not found")
            if row["status"] == "running":
                now_iso = _now()
                connection.execute(
                    """
                    UPDATE executions
                    SET status = 'cancelled', completed_at = ?
                    WHERE id = ? AND status = 'running'
                    """,
                    (now_iso, execution_id),
                )
        return self.get_execution(organization_id, sandbox_id, execution_id)

    def count_sandboxes_by_backend_and_status(
        self,
    ) -> list[tuple[str, str, int]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT backend, status, COUNT(*) AS cnt "
                "FROM sandboxes GROUP BY backend, status"
            ).fetchall()
        return [
            (row["backend"], row["status"], int(row["cnt"])) for row in rows
        ]

    def cached_execution(
        self,
        organization_id: str,
        sandbox_id: str,
        request_id: str,
        fingerprint: str,
    ) -> dict | None:
        """Replay a verified result without needing a live sandbox runtime."""
        return self._cached_execution(
            organization_id, sandbox_id, request_id, fingerprint, agent=False
        )

    def cached_agent_execution(
        self,
        organization_id: str,
        sandbox_id: str,
        request_id: str,
        fingerprint: str,
    ) -> dict | None:
        """Replay completed agent requests even after runtime shutdown/restart."""
        return self._cached_execution(
            organization_id, sandbox_id, request_id, fingerprint, agent=True
        )

    def _cached_execution(
        self,
        organization_id: str,
        sandbox_id: str,
        request_id: str,
        fingerprint: str,
        *,
        agent: bool,
    ) -> dict | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT status, response_json, error, request_fingerprint FROM executions "
                "WHERE organization_id=? AND sandbox_id=? AND request_id=?",
                (organization_id, sandbox_id, request_id),
            ).fetchone()
        return replay_cached_execution(row, fingerprint, agent=agent)

    def record_resource_sample(
        self, organization_id: str, sandbox_id: str, sample: dict
    ) -> None:
        """Keep the latest 240 observations, excluding terminated sandboxes."""
        with self._connect() as connection:
            connection.execute(
                """INSERT INTO resource_samples(organization_id, sandbox_id, collected_at, sample_json)
                   SELECT organization_id, id, ?, ? FROM sandboxes
                   WHERE organization_id=? AND id=? AND status='running'""",
                (
                    sample["collected_at"],
                    json.dumps(sample, allow_nan=False),
                    organization_id,
                    sandbox_id,
                ),
            )
            connection.execute(
                """DELETE FROM resource_samples WHERE organization_id=? AND sandbox_id=?
                   AND id NOT IN (SELECT id FROM resource_samples WHERE organization_id=? AND sandbox_id=? ORDER BY id DESC LIMIT 240)""",
                (organization_id, sandbox_id, organization_id, sandbox_id),
            )

    def resource_samples(
        self, organization_id: str, sandbox_id: str
    ) -> list[dict]:
        """Return bounded, tenant-scoped history in chronological order."""
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT sample_json FROM resource_samples WHERE organization_id=? AND sandbox_id=? ORDER BY id DESC LIMIT 240",
                (organization_id, sandbox_id),
            ).fetchall()
        return [json.loads(row[0]) for row in reversed(rows)]

    def prune_resource_samples(self, before: str) -> None:
        """Expire telemetry independently of billing/audit retention."""
        with self._connect() as connection:
            connection.execute(
                "DELETE FROM resource_samples WHERE collected_at < ?", (before,)
            )

    @staticmethod
    def _insert_agent_usage(connection, execution_id: str, usage: dict) -> None:
        # Atomic with execution completion; one usage row per execution.
        connection.execute(
            """INSERT INTO agent_usage
               SELECT id, organization_id, sandbox_id, ?, ? FROM executions WHERE id=?
               ON CONFLICT(execution_id) DO NOTHING""",
            (json.dumps(usage), _now(), execution_id),
        )

    def agent_runs(
        self,
        organization_id: str,
        *,
        sandbox_id: str | None = None,
        start: str | None = None,
        end: str | None = None,
    ) -> list[dict]:
        """Read durable, tenant-scoped run usage; timestamps use [start, end)."""
        start_at = _parse_time_bound(start, "start")
        end_at = _parse_time_bound(end, "end")
        if start_at is not None and end_at is not None and start_at >= end_at:
            raise ValueError("start must be before end")
        clauses = ["a.organization_id=?"]
        params = [organization_id]
        for clause, value in (
            ("a.sandbox_id=?", sandbox_id),
            ("a.created_at>=?", start_at.isoformat() if start_at else None),
            ("a.created_at<?", end_at.isoformat() if end_at else None),
        ):
            if value is not None:
                clauses.append(clause)
                params.append(value)
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT a.*, s.backend FROM agent_usage a "
                "JOIN sandboxes s ON s.id=a.sandbox_id WHERE "
                + " AND ".join(clauses)
                + " ORDER BY a.created_at DESC, a.execution_id",
                params,
            ).fetchall()
        return [agent_run_from_row(row) for row in rows]

    def summarize_agent_usage(
        self,
        organization_id: str,
        *,
        group_by: str = "sandbox",
        start: str | None = None,
        end: str | None = None,
    ) -> dict[str, dict]:
        # Before the read, so an invalid grouping is reported first.
        validate_agent_grouping(group_by)
        return summarize_agent_runs(
            self.agent_runs(organization_id, start=start, end=end), group_by
        )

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
        event_id = _id("use")
        created_at = _now()
        try:
            with self._connect() as connection:
                connection.execute(
                    """
                    INSERT INTO usage_events(
                        id, organization_id, sandbox_id, execution_id,
                        request_id, metric, quantity, unit,
                        provider_cost_usd, customer_cost_usd, created_at
                    ) VALUES (?, ?, ?, ?, ?, 'runtime_seconds', ?, 'second',
                              ?, ?, ?)
                    """,
                    (
                        event_id,
                        organization_id,
                        sandbox_id,
                        execution_id,
                        request_id,
                        str(runtime_seconds),
                        str(provider_cost_usd),
                        str(customer_cost_usd),
                        created_at,
                    ),
                )
                connection.executemany(
                    """
                    INSERT INTO ledger_entries(
                        id, organization_id, sandbox_id, usage_event_id,
                        kind, amount_usd, price_version, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            _id("led"),
                            organization_id,
                            sandbox_id,
                            event_id,
                            "provider_cost",
                            str(provider_cost_usd),
                            price_version,
                            created_at,
                        ),
                        (
                            _id("led"),
                            organization_id,
                            sandbox_id,
                            event_id,
                            "customer_cost",
                            str(customer_cost_usd),
                            price_version,
                            created_at,
                        ),
                    ],
                )
            return True
        except sqlite3.IntegrityError:
            return False

    def summarize_costs(
        self,
        organization_id: str,
        *,
        group_by: str = "sandbox",
        start: str | None = None,
        end: str | None = None,
    ) -> list[CostSummary]:
        if group_by not in {"sandbox", "backend", "day"}:
            raise ValueError("group_by must be sandbox, backend, or day")
        start_at = _parse_time_bound(start, "start")
        end_at = _parse_time_bound(end, "end")
        if start_at is not None and end_at is not None and start_at >= end_at:
            raise ValueError("start must be before end")
        clauses = ["u.organization_id = ?"]
        params: list[str] = [organization_id]
        if start_at is not None:
            clauses.append("u.created_at >= ?")
            params.append(start_at.isoformat())
        if end_at is not None:
            clauses.append("u.created_at < ?")
            params.append(end_at.isoformat())
        with self._connect() as connection:
            rows = connection.execute(
                f"""
                SELECT u.sandbox_id, s.backend, u.created_at, u.quantity,
                       u.provider_cost_usd, u.customer_cost_usd
                FROM usage_events u
                JOIN sandboxes s ON s.id = u.sandbox_id
                WHERE {' AND '.join(clauses)}
                  AND NOT EXISTS (SELECT 1 FROM lifecycle_costs lc
                                  WHERE lc.sandbox_id = u.sandbox_id)
                ORDER BY u.created_at
                """,
                params,
            ).fetchall()
            lifecycle_rows = connection.execute(
                """
                SELECT l.sandbox_id, s.backend, l.created_at,
                       l.billable_seconds_delta AS quantity,
                       l.provider_delta_usd AS provider_cost_usd,
                       l.customer_delta_usd AS customer_cost_usd
                FROM lifecycle_ledger_entries l
                JOIN sandboxes s ON s.id = l.sandbox_id
                WHERE l.organization_id = ?
                """,
                (organization_id,),
            ).fetchall()

        return summarize_cost_rows(
            rows, lifecycle_rows, group_by, start_at=start_at, end_at=end_at
        )

    def export_rows(
        self,
        organization_id: str,
        *,
        kind: str,
        offset: int,
        limit: int,
    ) -> tuple[list[str], list[dict], int | None]:
        """Read one tenant-scoped page for a stable CSV export contract."""
        queries = {
            "usage": (
                [
                    "id",
                    "sandbox_id",
                    "request_id",
                    "metric",
                    "quantity",
                    "unit",
                    "provider_cost_usd",
                    "customer_cost_usd",
                    "created_at",
                ],
                """SELECT id, sandbox_id, request_id, metric, quantity,
                   unit, provider_cost_usd, customer_cost_usd, created_at
                   FROM usage_events WHERE organization_id=?
                   ORDER BY created_at, id LIMIT ? OFFSET ?""",
            ),
            "costs": (
                [
                    "sandbox_id",
                    "backend",
                    "billable_seconds",
                    "estimated_cost_usd",
                    "provider_reported_cost_usd",
                    "effective_cost_usd",
                    "customer_cost_usd",
                    "currency",
                    "pricing_source",
                    "cost_state",
                    "updated_at",
                ],
                """SELECT c.sandbox_id, s.backend, c.billable_seconds,
                   c.estimated_cost_usd, c.provider_reported_cost_usd,
                   c.effective_cost_usd, c.customer_cost_usd, c.currency,
                   c.pricing_source, c.cost_state, c.updated_at
                   FROM lifecycle_costs c JOIN sandboxes s ON s.id=c.sandbox_id
                   WHERE c.organization_id=? ORDER BY c.updated_at, c.sandbox_id
                   LIMIT ? OFFSET ?""",
            ),
            "ledger": (
                [
                    "id",
                    "sandbox_id",
                    "kind",
                    "reference_id",
                    "runtime_seconds",
                    "provider_delta_usd",
                    "customer_delta_usd",
                    "cost_state",
                    "created_at",
                ],
                """SELECT id, sandbox_id, kind, reference_id,
                   runtime_seconds, provider_delta_usd, customer_delta_usd,
                   cost_state, created_at FROM (
                     SELECT id, organization_id, sandbox_id, kind,
                       usage_event_id AS reference_id, '0' AS runtime_seconds,
                       CASE WHEN kind='provider_cost'
                         THEN amount_usd ELSE '0' END AS provider_delta_usd,
                       CASE WHEN kind='customer_cost'
                         THEN amount_usd ELSE '0' END AS customer_delta_usd,
                       'execution' AS cost_state, created_at
                     FROM ledger_entries
                     UNION ALL
                     SELECT id, organization_id, sandbox_id, 'lifecycle' AS kind,
                       observation_id AS reference_id,
                       billable_seconds_delta AS runtime_seconds,
                       provider_delta_usd, customer_delta_usd, cost_state,
                       created_at FROM lifecycle_ledger_entries
                   ) WHERE organization_id=? ORDER BY created_at, id
                   LIMIT ? OFFSET ?""",
            ),
        }
        if kind not in queries:
            raise ValueError("unsupported export kind")
        columns, query = queries[kind]
        with self._connect() as connection:
            rows = connection.execute(
                query, (organization_id, limit + 1, offset)
            ).fetchall()
        has_more = len(rows) > limit
        return (
            columns,
            [dict(row) for row in rows[:limit]],
            (offset + limit if has_more else None),
        )

    def _digest(self, secret: str) -> str:
        return api_key_digest(self._pepper, secret)

    def _session_csrf_value(self, session_id: str) -> str:
        return session_csrf_value(self._pepper, session_id)

    def fingerprint_execution_request(self, payload: dict) -> str:
        """Key an ordinary execution's canonical request digest with the store pepper."""
        return self._request_fingerprint(payload)

    def _request_fingerprint(self, payload: dict) -> str:
        return request_fingerprint(self._pepper, payload)

    @staticmethod
    def _sandbox_from_row(row: sqlite3.Row) -> SandboxRecord:
        keys = set(row.keys())
        return SandboxRecord(
            id=row["id"],
            organization_id=row["organization_id"],
            backend=row["backend"],
            status=row["status"],
            config=json.loads(row["config_json"]),
            created_at=row["created_at"],
            destroyed_at=row["destroyed_at"],
            error=row["error"],
            attempt_count=row["attempt_count"],
            latest_error=json.loads(row["latest_error_json"])
            if row["latest_error_json"]
            else None,
            retry_status=row["retry_status"],
            cleanup_status=row["cleanup_status"],
            provider_resource_id=row["provider_resource_id"],
            requested_at=row["requested_at"],
            provisioning_at=row["provisioning_at"],
            running_at=row["running_at"],
            stopping_at=row["stopping_at"],
            terminated_at=row["terminated_at"],
            failed_at=row["failed_at"],
            last_provider_observed_at=row["last_provider_observed_at"],
            hourly_rate_usd=row["hourly_rate_usd"],
            currency=row["currency"],
            pricing_source=row["pricing_source"],
            cost_state=row["cost_state"],
            provider_missing=bool(row["provider_missing"]),
            creator_api_key_id=row["creator_api_key_id"],
            creator_api_key_name=row["creator_api_key_name"],
            version=row["version"],
            expires_at=row["expires_at"],
            terminated_by_api_key_id=row["terminated_by_api_key_id"],
            terminated_by_api_key_name=row["terminated_by_api_key_name"],
            termination_reason=row["termination_reason"],
            last_activity_at=row["last_activity_at"],
            idle_timeout_secs=row["idle_timeout_secs"],
            labels=json.loads(row["labels_json"]),
            provider_uid=row["provider_uid"]
            if "provider_uid" in keys
            else None,
            desired_state=row["desired_state"]
            if "desired_state" in keys
            else "running",
            observed_state=row["observed_state"]
            if "observed_state" in keys
            else None,
            incarnation_id=row["incarnation_id"]
            if "incarnation_id" in keys
            else None,
            resource_hold=bool(row["resource_hold"])
            if "resource_hold" in keys
            else False,
            change_seq=int(row["change_seq"]) if "change_seq" in keys else 0,
            owner_ref=row["owner_ref"] if "owner_ref" in keys else None,
            approval_id=row["approval_id"] if "approval_id" in keys else None,
            suspended_at=row["suspended_at"]
            if "suspended_at" in keys
            else None,
            suspended_secs=float(row["suspended_secs"])
            if "suspended_secs" in keys and row["suspended_secs"] is not None
            else 0.0,
            account=row["account"] if "account" in keys else None,
        )

    def _policy_violation(
        self,
        connection: sqlite3.Connection,
        organization_id: str,
        *,
        backend: str,
        gpu: object,
        requested_timeout_secs: object,
        timestamp: str,
    ) -> PolicyDeniedError | None:
        row = connection.execute(
            "SELECT * FROM organization_policies WHERE organization_id=?",
            (organization_id,),
        ).fetchone()
        if row is None:
            return None
        return policy_violation(
            policy_from_row(row),
            backend=backend,
            gpu=gpu,
            requested_timeout_secs=requested_timeout_secs,
            timestamp=timestamp,
            count_active=lambda: connection.execute(
                """SELECT COUNT(*) FROM sandboxes WHERE organization_id=?
                   AND (status IN ('creating', 'running', 'stopping') OR resource_hold=1)""",
                (organization_id,),
            ).fetchone()[0],
            spend_between=lambda start, end: self._spend_between(
                connection, organization_id, start, end
            ),
        )

    @staticmethod
    def _spend_between(
        connection: sqlite3.Connection,
        organization_id: str,
        start: str,
        end: str,
    ) -> Decimal:
        lifecycle = connection.execute(
            """SELECT customer_delta_usd FROM lifecycle_ledger_entries
               WHERE organization_id=? AND created_at>=? AND created_at<=?""",
            (organization_id, start, end),
        ).fetchall()
        legacy = connection.execute(
            """SELECT u.customer_cost_usd FROM usage_events u
               WHERE u.organization_id=? AND u.created_at>=? AND u.created_at<=?
               AND NOT EXISTS (SELECT 1 FROM lifecycle_costs lc
                               WHERE lc.sandbox_id=u.sandbox_id)""",
            (organization_id, start, end),
        ).fetchall()
        return sum_amounts(row[0] for row in [*lifecycle, *legacy])
