"""PostgreSQL hosted-job repository, safe for several service instances.

The caller supplies a connection factory or pool for the database that owns
the ``organizations`` table, and the same server-secret HMAC function every
instance uses. Transitions are the shared ones from the SQLite repository; only
the SQL differs. Connections are expected at the default READ COMMITTED level.
"""

from __future__ import annotations

import hashlib
import time
import uuid
from collections.abc import Mapping
from decimal import Decimal
from typing import Any, Callable

from bespokelabs.sandbox.authority.errors import (
    ConflictError,
    NotFoundError,
)
from bespokelabs.sandbox.common.postgres import (
    ConnectionSource,
    apply_migrations,
    sql_module,
    transaction,
)
from bespokelabs.sandbox.common.usage import (
    DEFAULT_USAGE_LIMIT,
    validate_usage_list_args,
)

from .models import (
    DEFAULT_LIST_LIMIT,
    HostedJob,
    JobBinding,
    JobCapLimits,
    JobCapReservation,
    JobPhase,
)
from .store import (
    _LEASE_ONLY_COLUMNS,
    STALE_JOB,
    HostedJobRepositoryBase,
    canonical,
    check_column_names,
    check_job_cap_violation,
    validate_list_args,
)

_JOURNAL = "hosted_jobs_schema_migrations"

_MIGRATIONS = (
    (
        1,
        (
            """CREATE TABLE hosted_jobs (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                operation TEXT NOT NULL CHECK(operation = 'submit'),
                key_digest TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                binding_json TEXT NOT NULL,
                backend TEXT NOT NULL,
                account TEXT NOT NULL,
                resource_name TEXT NOT NULL,
                ownership_marker TEXT NOT NULL,
                phase TEXT NOT NULL CHECK(phase IN
                    ('reserved','submitting','uncertain','active','terminal')),
                version BIGINT NOT NULL DEFAULT 1,
                uid TEXT,
                state TEXT,
                confidence TEXT NOT NULL DEFAULT 'unobserved',
                cancel_requested INTEGER NOT NULL DEFAULT 0,
                terminal_result TEXT,
                error_code TEXT,
                lease_token TEXT,
                lease_until DOUBLE PRECISION,
                submit_deadline DOUBLE PRECISION,
                UNIQUE(organization_id, operation, key_digest),
                UNIQUE(backend, account, resource_name)
            )""",
        ),
    ),
    (2, ("ALTER TABLE hosted_jobs ADD COLUMN region TEXT",)),
    (
        3,
        (
            "ALTER TABLE hosted_jobs ADD COLUMN deadline DOUBLE PRECISION",
            "ALTER TABLE hosted_jobs ADD COLUMN checked_at DOUBLE PRECISION",
            # The sweeper's scan stays proportional to unfinished jobs.
            "CREATE INDEX hosted_jobs_unfinished ON hosted_jobs(checked_at) "
            "WHERE phase IN ('submitting','uncertain','active')",
        ),
    ),
    (
        4,
        (
            "ALTER TABLE hosted_jobs "
            "ADD COLUMN created_at DOUBLE PRECISION NOT NULL DEFAULT 0",
            "CREATE INDEX hosted_jobs_org_created "
            "ON hosted_jobs(organization_id, created_at DESC, id DESC)",
        ),
    ),
    (
        5,
        (
            "ALTER TABLE hosted_jobs "
            "ADD COLUMN IF NOT EXISTS change_seq BIGINT NOT NULL DEFAULT 0",
            "ALTER TABLE hosted_jobs "
            "ADD COLUMN IF NOT EXISTS updated_at DOUBLE PRECISION",
            "CREATE SEQUENCE IF NOT EXISTS hosted_job_change_seq",
            """WITH ranked AS (
                SELECT id, row_number() OVER (ORDER BY created_at, id) AS seq
                FROM hosted_jobs
                WHERE change_seq = 0
            )
            UPDATE hosted_jobs j SET change_seq = r.seq
            FROM ranked r WHERE j.id = r.id""",
            """SELECT setval(
                'hosted_job_change_seq',
                GREATEST(COALESCE((SELECT MAX(change_seq) FROM hosted_jobs), 0), 1),
                COALESCE((SELECT MAX(change_seq) FROM hosted_jobs), 0) > 0
            )""",
            "CREATE INDEX IF NOT EXISTS idx_hosted_jobs_org_change_seq "
            "ON hosted_jobs(organization_id, change_seq, id)",
        ),
    ),
    (
        6,
        (
            "ALTER TABLE hosted_jobs ADD COLUMN IF NOT EXISTS owner_ref TEXT",
            "ALTER TABLE hosted_jobs ADD COLUMN IF NOT EXISTS approval_id TEXT",
            "ALTER TABLE hosted_jobs ADD COLUMN IF NOT EXISTS labels_json TEXT",
        ),
    ),
    (
        7,
        (
            # Leave reserved_gpus NULL on pre-migration rows (hosted_jobs never
            # persists raw specs) so active_gpus conservatively counts them as 1.
            "ALTER TABLE hosted_jobs "
            "ADD COLUMN IF NOT EXISTS reserved_gpus INTEGER",
            "ALTER TABLE hosted_jobs "
            "ADD COLUMN IF NOT EXISTS reserved_spend_usd TEXT",
            "ALTER TABLE hosted_jobs "
            "ADD COLUMN IF NOT EXISTS hourly_rate_usd TEXT",
            "ALTER TABLE hosted_jobs "
            "ADD COLUMN IF NOT EXISTS cap_released INTEGER NOT NULL DEFAULT 0",
            "CREATE INDEX IF NOT EXISTS hosted_jobs_org_active_caps "
            "ON hosted_jobs(organization_id) "
            "WHERE phase != 'terminal' AND cap_released = 0",
        ),
    ),
    (
        8,
        (
            "ALTER TABLE hosted_jobs "
            "ADD COLUMN IF NOT EXISTS machine_shape_json TEXT",
            "ALTER TABLE hosted_jobs ADD COLUMN IF NOT EXISTS started_at TEXT",
        ),
    ),
)


class PostgresHostedJobRepository(HostedJobRepositoryBase):

    def __init__(
        self,
        connections: ConnectionSource,
        hmac_function: Callable[[bytes], str],
    ) -> None:
        self._connections = connections
        self._hmac = hmac_function
        apply_migrations(
            connections,
            _JOURNAL,
            _MIGRATIONS,
            requires_table="organizations",
            missing_message=(
                "Hosted jobs require the organization authority database"
            ),
        )
        lock_key = int.from_bytes(
            hashlib.sha256(_JOURNAL.encode()).digest()[:8], "big", signed=True
        )
        with transaction(self._connections) as cursor:
            cursor.execute("SELECT pg_advisory_xact_lock(%s)", (lock_key,))
            cursor.execute(
                """CREATE TABLE IF NOT EXISTS hosted_job_secrets (
                    job_id TEXT PRIMARY KEY REFERENCES hosted_jobs(id),
                    secret_ref TEXT NOT NULL
                )"""
            )

    def get(self, organization_id: str, job_id: str) -> HostedJob:
        with transaction(self._connections) as cursor:
            cursor.execute(
                "SELECT * FROM hosted_jobs WHERE organization_id=%s AND id=%s",
                (organization_id, job_id),
            )
            row = cursor.fetchone()
            if row is None:
                raise NotFoundError("Hosted job not found")
            return self._decode(row)

    def find(self, organization_id: str, key: str) -> HostedJob:
        with transaction(self._connections) as cursor:
            cursor.execute(
                "SELECT * FROM hosted_jobs WHERE organization_id=%s "
                "AND operation='submit' AND key_digest=%s",
                (organization_id, self.digest("submit-key", key)),
            )
            row = cursor.fetchone()
            if row is None:
                raise NotFoundError("Hosted job not found")
            return self._decode(row)

    def list(
        self,
        organization_id: str,
        *,
        phase: JobPhase | None = None,
        state: str | None = None,
        backend: str | None = None,
        limit: int = DEFAULT_LIST_LIMIT,
        cursor: tuple[float, str] | None = None,
    ) -> tuple[list[HostedJob], tuple[float, str] | None]:
        phase_val, state_val, backend_val, limit, keyset = validate_list_args(
            phase=phase,
            state=state,
            backend=backend,
            limit=limit,
            cursor=cursor,
        )
        clauses = ["organization_id=%s"]
        params: list[object] = [organization_id]
        if phase_val is not None:
            clauses.append("phase=%s")
            params.append(phase_val)
        if state_val is not None:
            clauses.append("state=%s")
            params.append(state_val)
        if backend_val is not None:
            clauses.append("backend=%s")
            params.append(backend_val)
        if keyset is not None:
            clauses.append("(created_at < %s OR (created_at = %s AND id < %s))")
            params.extend((keyset[0], keyset[0], keyset[1]))
        where = " AND ".join(clauses)
        params.append(limit + 1)
        with transaction(self._connections) as cursor_db:
            cursor_db.execute(
                f"SELECT * FROM hosted_jobs WHERE {where} "
                "ORDER BY created_at DESC, id DESC LIMIT %s",
                params,
            )
            rows = cursor_db.fetchall()
        has_more = len(rows) > limit
        items = [self._decode(row) for row in rows[:limit]]
        next_cursor = (
            (float(items[-1].created_at or 0.0), items[-1].id)
            if has_more and items
            else None
        )
        return items, next_cursor

    def list_changes(
        self,
        organization_id: str,
        *,
        limit: int = DEFAULT_USAGE_LIMIT,
        cursor: tuple[int, str] | None = None,
    ) -> tuple[list[HostedJob], tuple[int, str] | None, bool]:
        limit, keyset = validate_usage_list_args(limit=limit, cursor=cursor)
        with transaction(self._connections) as cursor_db:
            if keyset is not None:
                cursor_db.execute(
                    "SELECT * FROM hosted_jobs "
                    "WHERE organization_id=%s AND (change_seq, id) > (%s, %s) "
                    "ORDER BY change_seq ASC, id ASC LIMIT %s",
                    (organization_id, keyset[0], keyset[1], limit + 1),
                )
            else:
                cursor_db.execute(
                    "SELECT * FROM hosted_jobs "
                    "WHERE organization_id=%s "
                    "ORDER BY change_seq ASC, id ASC LIMIT %s",
                    (organization_id, limit + 1),
                )
            rows = cursor_db.fetchall()
        has_more = len(rows) > limit
        items = [self._decode(row) for row in rows[:limit]]
        next_cursor = (items[-1].change_seq, items[-1].id) if items else keyset
        return items, next_cursor, has_more

    @staticmethod
    def _lock_org(cursor: Any, organization_id: str) -> None:
        # Serialize sequence assignment and cap reservations per organization
        # so concurrent transactions commit in order and never both pass a cap.
        key = hashlib.sha256(
            f"hosted-job-change-seq\0{organization_id}".encode()
        ).digest()[:8]
        cursor.execute(
            "SELECT pg_advisory_xact_lock(%s)",
            (int.from_bytes(key, "big", signed=True),),
        )

    @classmethod
    def _next_change_seq(cls, cursor: Any, organization_id: str) -> int:
        cls._lock_org(cursor, organization_id)
        cursor.execute("SELECT nextval('hosted_job_change_seq') AS seq")
        return int(cursor.fetchone()["seq"])

    def reserve(
        self,
        organization_id: str,
        key: str,
        fingerprint: str,
        binding: JobBinding,
        resource_name: str,
        marker: str,
        *,
        owner_ref: str | None = None,
        approval_id: str | None = None,
        labels: dict[str, str] | None = None,
        machine_shape: Mapping[str, Any] | None = None,
        caps: JobCapLimits | None = None,
        reservation: JobCapReservation | None = None,
        now: float | None = None,
    ) -> HostedJob:
        key_digest = self.digest("submit-key", key)
        binding_json = canonical(binding.to_dict())
        effective_res = reservation or JobCapReservation()
        with transaction(self._connections) as cursor:
            cursor.execute(
                "SELECT 1 FROM organizations WHERE id=%s", (organization_id,)
            )
            if cursor.fetchone() is None:
                raise NotFoundError("Organization not found")
            # A concurrent reservation of this key blocks here until the other
            # transaction ends; with caps configured we also serialize reads
            # against active rows and check idempotent replay before enforcing.
            if caps is not None and caps.is_configured:
                self._lock_org(cursor, organization_id)
            cursor.execute(
                "SELECT * FROM hosted_jobs WHERE organization_id=%s "
                "AND operation='submit' AND key_digest=%s",
                (organization_id, key_digest),
            )
            existing = cursor.fetchone()
            if existing is not None:
                if (
                    existing["fingerprint"] != fingerprint
                    or existing["binding_json"] != binding_json
                ):
                    raise ConflictError(
                        "Idempotency key has a different request"
                    )
                return self._decode(existing)
            now_ts = now if now is not None else time.time()
            if caps is not None and caps.is_configured:

                def _active_jobs() -> int:
                    cursor.execute(
                        "SELECT COUNT(*) AS cnt FROM hosted_jobs "
                        "WHERE organization_id=%s AND phase != 'terminal' "
                        "AND cap_released = 0",
                        (organization_id,),
                    )
                    return int(cursor.fetchone()["cnt"])

                def _active_gpus() -> int:
                    cursor.execute(
                        "SELECT COALESCE(SUM(COALESCE(reserved_gpus, 1)), 0) AS total "
                        "FROM hosted_jobs "
                        "WHERE organization_id=%s AND phase != 'terminal' "
                        "AND cap_released = 0",
                        (organization_id,),
                    )
                    return int(cursor.fetchone()["total"])

                def _spend_since(start_ts: float) -> Decimal:
                    cursor.execute(
                        "SELECT reserved_spend_usd FROM hosted_jobs "
                        "WHERE organization_id=%s AND created_at >= %s "
                        "AND created_at <= %s "
                        "AND reserved_spend_usd IS NOT NULL",
                        (organization_id, start_ts, now_ts),
                    )
                    return sum(
                        (
                            Decimal(r["reserved_spend_usd"])
                            for r in cursor.fetchall()
                        ),
                        Decimal("0"),
                    )

                violation = check_job_cap_violation(
                    caps,
                    effective_res,
                    now_ts=now_ts,
                    active_jobs=_active_jobs,
                    active_gpus=_active_gpus,
                    spend_since=_spend_since,
                )
                if violation is not None:
                    raise violation
            change_seq = self._next_change_seq(cursor, organization_id)
            cursor.execute(
                """INSERT INTO hosted_jobs
                (id, organization_id, operation, key_digest, fingerprint,
                 binding_json, backend, account, resource_name,
                 ownership_marker, phase, created_at, updated_at, change_seq,
                 owner_ref, approval_id, labels_json, machine_shape_json,
                 reserved_gpus, reserved_spend_usd, hourly_rate_usd,
                 cap_released)
                VALUES (%s, %s, 'submit', %s, %s, %s, %s, %s, %s, %s, 'reserved', %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 0)
                ON CONFLICT (organization_id, operation, key_digest)
                DO NOTHING""",
                (
                    "hjob_" + uuid.uuid4().hex,
                    organization_id,
                    key_digest,
                    fingerprint,
                    binding_json,
                    binding.backend,
                    binding.account,
                    resource_name,
                    marker,
                    now_ts,
                    now_ts,
                    change_seq,
                    owner_ref,
                    approval_id,
                    canonical(dict(labels)) if labels else None,
                    canonical(dict(machine_shape)) if machine_shape else None,
                    effective_res.gpus,
                    effective_res.estimated_spend_usd,
                    effective_res.hourly_rate_usd,
                ),
            )
            cursor.execute(
                "SELECT * FROM hosted_jobs WHERE organization_id=%s "
                "AND operation='submit' AND key_digest=%s",
                (organization_id, key_digest),
            )
            row = cursor.fetchone()
            if row is None:
                # Only reachable above READ COMMITTED; never invent a job.
                raise ConflictError("Hosted-job reservation is not visible")
            if (
                row["fingerprint"] != fingerprint
                or row["binding_json"] != binding_json
            ):
                raise ConflictError("Idempotency key has a different request")
            return self._decode(row)

    def claim_stale(
        self, now: float, stale_before: float, duration: float
    ) -> HostedJob | None:
        # SKIP LOCKED: a row another sweeper is leasing right now is passed
        # over instead of waited for, so concurrent sweepers take different
        # jobs. Once that sweeper commits, its lease excludes the row.
        with transaction(self._connections) as cursor:
            cursor.execute(
                "UPDATE hosted_jobs SET lease_token=%s, lease_until=%s, "
                "checked_at=%s, version=version+1 WHERE id = ("
                + STALE_JOB.format("%s")
                + " FOR UPDATE SKIP LOCKED) RETURNING *",
                (uuid.uuid4().hex, now + duration, now, now, stale_before, now),
            )
            row = cursor.fetchone()
            return None if row is None else self._decode(row)

    def _update(self, record: HostedJob, changes: dict) -> bool:
        """Fence version, lease, UID and full binding in one atomic statement.

        A concurrent writer of the same row makes this statement wait and then
        re-check its predicate, so at most one of two racing updates applies.
        """
        check_column_names(changes)
        bump_seq = bool(set(changes) - _LEASE_ONLY_COLUMNS)
        sql = sql_module()
        with transaction(self._connections) as cursor:
            updated_changes = dict(changes)
            if bump_seq:
                updated_changes["change_seq"] = self._next_change_seq(
                    cursor, record.organization_id
                )
                updated_changes["updated_at"] = time.time()
            assignments = sql.SQL(", ").join(
                sql.SQL("{}=%s").format(sql.Identifier(key))
                for key in updated_changes
            )
            cursor.execute(
                sql.SQL(
                    "UPDATE hosted_jobs SET {}, version=version+1 "
                    "WHERE id=%s AND organization_id=%s AND version=%s "
                    "AND uid IS NOT DISTINCT FROM %s "
                    "AND lease_token IS NOT DISTINCT FROM %s "
                    "AND binding_json=%s AND resource_name=%s "
                    "AND phase=%s AND phase != 'terminal'"
                ).format(assignments),
                (
                    *updated_changes.values(),
                    record.id,
                    record.organization_id,
                    record.version,
                    record.uid,
                    record.lease_token,
                    canonical(record.binding.to_dict()),
                    record.resource_name,
                    record.phase.value,
                ),
            )
            return cursor.rowcount == 1

    def set_secret_ref(self, job_id: str, secret_ref: str) -> None:
        """Persist the opaque secret reference name for *job_id* (never the value)."""
        with transaction(self._connections) as cursor:
            cursor.execute(
                "INSERT INTO hosted_job_secrets(job_id, secret_ref) "
                "VALUES (%s, %s) "
                "ON CONFLICT (job_id) DO UPDATE SET secret_ref = EXCLUDED.secret_ref",
                (job_id, secret_ref),
            )

    def get_secret_ref(self, job_id: str) -> str | None:
        """Return the opaque secret reference stored for *job_id*, or ``None``."""
        with transaction(self._connections) as cursor:
            cursor.execute(
                "SELECT secret_ref FROM hosted_job_secrets WHERE job_id = %s",
                (job_id,),
            )
            row = cursor.fetchone()
        if row is None:
            return None
        return str(row["secret_ref"] if isinstance(row, dict) else row[0])

    def delete_secret_ref(self, job_id: str) -> None:
        """Remove the stored secret reference mapping for *job_id*."""
        with transaction(self._connections) as cursor:
            cursor.execute(
                "DELETE FROM hosted_job_secrets WHERE job_id = %s",
                (job_id,),
            )

    def delete_secret_ref_by_ref(self, secret_ref: str) -> None:
        """Remove any stored secret reference mapping matching *secret_ref*."""
        base = secret_ref.split("/versions/", 1)[0]
        with transaction(self._connections) as cursor:
            cursor.execute(
                "DELETE FROM hosted_job_secrets "
                "WHERE secret_ref = %s OR secret_ref = %s OR secret_ref LIKE %s",
                (secret_ref, base, f"{base}/versions/%"),
            )

    def list_active_secret_refs(self) -> set[str]:
        """Return opaque secret refs belonging to non-terminal hosted jobs."""
        with transaction(self._connections) as cursor:
            cursor.execute(
                """SELECT s.secret_ref
                   FROM hosted_job_secrets s
                   JOIN hosted_jobs j ON j.id = s.job_id
                   WHERE j.phase != 'terminal'"""
            )
            rows = cursor.fetchall()
        return {
            str(row["secret_ref"] if isinstance(row, dict) else row[0])
            for row in rows
        }

    def list_in_flight_secret_job_ids(self) -> set[str]:
        """Return IDs of jobs still in ``submitting`` whose cap is unreleased."""
        with transaction(self._connections) as cursor:
            cursor.execute(
                "SELECT id FROM hosted_jobs "
                "WHERE phase = 'submitting' AND cap_released = 0"
            )
            rows = cursor.fetchall()
        return {
            str(row["id"] if isinstance(row, dict) else row[0]) for row in rows
        }
