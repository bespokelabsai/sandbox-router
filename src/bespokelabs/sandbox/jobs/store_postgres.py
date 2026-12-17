"""PostgreSQL hosted-job repository, safe for several service instances.

The caller supplies a connection factory or pool for the database that owns
the ``organizations`` table, and the same server-secret HMAC function every
instance uses. Transitions are the shared ones from the SQLite repository; only
the SQL differs. Connections are expected at the default READ COMMITTED level.
"""

from __future__ import annotations

import time
import uuid
from typing import Callable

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

from .models import DEFAULT_LIST_LIMIT, HostedJob, JobBinding, JobPhase
from .store import (
    STALE_JOB,
    HostedJobRepositoryBase,
    canonical,
    check_column_names,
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
            "ALTER TABLE hosted_jobs ADD COLUMN owner_ref TEXT",
            "ALTER TABLE hosted_jobs ADD COLUMN approval_id TEXT",
            "ALTER TABLE hosted_jobs ADD COLUMN labels_json TEXT",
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
    ) -> HostedJob:
        key_digest = self.digest("submit-key", key)
        binding_json = canonical(binding.to_dict())
        with transaction(self._connections) as cursor:
            cursor.execute(
                "SELECT 1 FROM organizations WHERE id=%s", (organization_id,)
            )
            if cursor.fetchone() is None:
                raise NotFoundError("Organization not found")
            # A concurrent reservation of this key blocks here until the other
            # transaction ends, then inserts nothing; the read below runs in a
            # new statement snapshot and so sees the winner's committed row.
            cursor.execute(
                """INSERT INTO hosted_jobs
                (id, organization_id, operation, key_digest, fingerprint,
                 binding_json, backend, account, resource_name,
                 ownership_marker, phase, created_at, owner_ref, approval_id,
                 labels_json)
                VALUES (%s, %s, 'submit', %s, %s, %s, %s, %s, %s, %s, 'reserved', %s, %s, %s, %s)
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
                    time.time(),
                    owner_ref,
                    approval_id,
                    canonical(dict(labels)) if labels else None,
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
        sql = sql_module()
        assignments = sql.SQL(", ").join(
            sql.SQL("{}=%s").format(sql.Identifier(key)) for key in changes
        )
        with transaction(self._connections) as cursor:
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
                    *changes.values(),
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
