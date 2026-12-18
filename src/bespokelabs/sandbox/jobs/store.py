"""SQLite hosted-job repository sharing the organization authority database.

The caller supplies fresh connections and a stable, server-secret HMAC
function. No file paths, credentials, commands, or environment values are
retained here. Dispatch authorization is an irreversible compare-and-swap.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import sqlite3
import time
import uuid
from collections.abc import Mapping
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any, Callable, Iterator

from bespokelabs.sandbox.authority.errors import (
    ConflictError,
    JobCapExceededError,
    NotFoundError,
)
from bespokelabs.sandbox.common.usage import (
    DEFAULT_USAGE_LIMIT,
    validate_usage_list_args,
)

from .models import (
    DEFAULT_LIST_LIMIT,
    MAX_LIST_LIMIT,
    HostedJob,
    JobBinding,
    JobCapLimits,
    JobCapReservation,
    JobPhase,
    JobPlacement,
    ObservationConfidence,
)

_COLUMN_NAME = re.compile(r"[a-z_]+")

_SCHEMA = (
    """CREATE TABLE IF NOT EXISTS hosted_jobs_schema_migrations (
        version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS hosted_jobs (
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
        version INTEGER NOT NULL DEFAULT 1,
        uid TEXT,
        state TEXT,
        confidence TEXT NOT NULL DEFAULT 'unobserved',
        cancel_requested INTEGER NOT NULL DEFAULT 0,
        terminal_result TEXT,
        error_code TEXT,
        lease_token TEXT,
        lease_until REAL,
        submit_deadline REAL,
        region TEXT,
        deadline REAL,
        checked_at REAL,
        created_at REAL NOT NULL DEFAULT 0,
        updated_at REAL,
        change_seq INTEGER NOT NULL DEFAULT 0,
        owner_ref TEXT,
        approval_id TEXT,
        labels_json TEXT,
        machine_shape_json TEXT,
        started_at TEXT,
        reserved_gpus INTEGER NOT NULL DEFAULT 0,
        reserved_spend_usd TEXT,
        hourly_rate_usd TEXT,
        cap_released INTEGER NOT NULL DEFAULT 0,
        UNIQUE(organization_id, operation, key_digest),
        UNIQUE(backend, account, resource_name)
    )""",
)
# The sweeper's scan stays proportional to unfinished jobs, not to history.
_SWEEP_INDEX = (
    "CREATE INDEX IF NOT EXISTS hosted_jobs_unfinished "
    "ON hosted_jobs(checked_at) "
    "WHERE phase IN ('submitting','uncertain','active')"
)
_LIST_INDEX = (
    "CREATE INDEX IF NOT EXISTS hosted_jobs_org_created "
    "ON hosted_jobs(organization_id, created_at DESC, id DESC)"
)
_CHANGE_SEQ_INDEX = (
    "CREATE INDEX IF NOT EXISTS idx_hosted_jobs_org_change_seq "
    "ON hosted_jobs(organization_id, change_seq, id)"
)
_ACTIVE_CAPS_INDEX = (
    "CREATE INDEX IF NOT EXISTS hosted_jobs_org_active_caps "
    "ON hosted_jobs(organization_id) "
    "WHERE phase != 'terminal' AND cap_released = 0"
)
_LEASE_ONLY_COLUMNS = frozenset({"lease_token", "lease_until", "checked_at"})
# One due job, oldest check first. Parameters: now, stale_before, now.
STALE_JOB = (
    "SELECT id FROM hosted_jobs "
    "WHERE phase IN ('submitting','uncertain','active') "
    "AND (lease_until IS NULL OR lease_until <= {0}) "
    "AND (COALESCE(checked_at, 0) < {0} "
    "OR (deadline <= {0} AND cancel_requested = 0)) "
    "ORDER BY COALESCE(checked_at, 0), id LIMIT 1"
)


def canonical(value: object) -> str:
    """Strict deterministic JSON; non-finite numbers are not fingerprints."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), allow_nan=False
    )


def hosted_job_hmac(secret: bytes) -> Callable[[bytes], str]:
    """Return the keyed SHA-256 function every repository on a database shares."""
    return lambda payload: hmac.new(secret, payload, hashlib.sha256).hexdigest()


def check_column_names(changes: dict) -> None:
    """Reject any update key that is not a plain lower-case identifier."""
    for key in changes:
        if not _COLUMN_NAME.fullmatch(key):
            raise ValueError(f"not a hosted_jobs column name: {key!r}")


def reconcile_job_spend(
    *,
    reserved_spend_usd: str,
    hourly_rate_usd: str | None,
    result: dict | None,
) -> str:
    """Reconcile a job's reserved spend to actual runtime * hourly_rate.

    Clamps to ``[0, reserved_spend_usd]``. Returns ``"0"`` when cancelled
    before dispatch. Keeps the reserved estimate when actual timestamps or rate
    are unavailable.
    """
    estimated = max(Decimal("0"), Decimal(reserved_spend_usd))
    if isinstance(result, dict):
        if result.get("reason") == "cancelled_before_dispatch":
            return "0"
        started_raw = result.get("started_at")
        finished_raw = result.get("finished_at")
        if (
            isinstance(started_raw, str)
            and isinstance(finished_raw, str)
            and hourly_rate_usd is not None
        ):
            try:
                started = datetime.fromisoformat(started_raw)
                finished = datetime.fromisoformat(finished_raw)
                if started.tzinfo is None:
                    started = started.replace(tzinfo=timezone.utc)
                if finished.tzinfo is None:
                    finished = finished.replace(tzinfo=timezone.utc)
                elapsed_secs = max(
                    Decimal("0"),
                    Decimal(str((finished - started).total_seconds())),
                )
                rate = max(Decimal("0"), Decimal(hourly_rate_usd))
                actual = (elapsed_secs * rate) / Decimal("3600")
                return str(min(actual, estimated))
            except (ValueError, ArithmeticError):
                pass
    return str(estimated)


def check_job_cap_violation(
    caps: JobCapLimits,
    reservation: JobCapReservation,
    *,
    now_ts: float,
    active_jobs: Callable[[], int],
    active_gpus: Callable[[], int],
    spend_since: Callable[[float], Decimal],
) -> JobCapExceededError | None:
    """Return a cap-exceeded error for a new reservation, or ``None``."""
    if caps.max_concurrent_jobs is not None:
        current_jobs = active_jobs()
        if current_jobs + 1 > caps.max_concurrent_jobs:
            return JobCapExceededError(
                "Concurrent hosted-job limit has been reached.",
                code="job_concurrency_limit_exceeded",
                policy="max_concurrent_jobs",
                current=current_jobs,
                limit=caps.max_concurrent_jobs,
                requested=1,
            )
    if caps.max_concurrent_job_gpus is not None and reservation.gpus > 0:
        current_gpus = active_gpus()
        if current_gpus + reservation.gpus > caps.max_concurrent_job_gpus:
            return JobCapExceededError(
                "Concurrent hosted-job GPU limit has been reached.",
                code="job_gpu_limit_exceeded",
                policy="max_concurrent_job_gpus",
                current=current_gpus,
                limit=caps.max_concurrent_job_gpus,
                requested=reservation.gpus,
            )
    has_spend_cap = (
        caps.max_job_spend_hourly_usd is not None
        or caps.max_job_spend_daily_usd is not None
    )
    if has_spend_cap:
        if reservation.estimated_spend_usd is None:
            policy_name = (
                "max_job_spend_hourly_usd"
                if caps.max_job_spend_hourly_usd is not None
                else "max_job_spend_daily_usd"
            )
            return JobCapExceededError(
                "Hosted-job shape has no configured price and cannot be "
                "admitted while a job spend cap is enabled.",
                code="job_shape_unpriced",
                policy=policy_name,
                retryable=False,
                status_code=422,
            )
        requested_spend = max(
            Decimal("0"), Decimal(reservation.estimated_spend_usd)
        )
        when = datetime.fromtimestamp(now_ts, tz=timezone.utc)
        hour_start = (when - timedelta(hours=1)).timestamp()
        day_start = when.replace(
            hour=0, minute=0, second=0, microsecond=0
        ).timestamp()
        windows = (
            (
                "job_hourly_spend_limit_exceeded",
                "max_job_spend_hourly_usd",
                "Hourly hosted-job spend limit has been reached.",
                caps.max_job_spend_hourly_usd,
                hour_start,
            ),
            (
                "job_daily_spend_limit_exceeded",
                "max_job_spend_daily_usd",
                "Daily hosted-job spend limit has been reached.",
                caps.max_job_spend_daily_usd,
                day_start,
            ),
        )
        for code, policy_name, message, limit_str, start_ts in windows:
            if limit_str is None:
                continue
            limit_val = Decimal(limit_str)
            current_spend = spend_since(start_ts)
            if current_spend + requested_spend > limit_val:
                return JobCapExceededError(
                    message,
                    code=code,
                    policy=policy_name,
                    current=str(current_spend),
                    limit=limit_str,
                    requested=str(requested_spend),
                )
    return None


def validate_list_args(
    *,
    phase: JobPhase | None,
    state: str | None,
    backend: str | None,
    limit: int,
    cursor: tuple[float, str] | None,
) -> tuple[str | None, str | None, str | None, int, tuple[float, str] | None]:
    """Validate pagination and filter arguments shared by SQLite and Postgres."""
    if phase is not None and not isinstance(phase, JobPhase):
        raise ValueError("Invalid hosted-job phase")
    if state is not None and (
        not isinstance(state, str) or not 1 <= len(state) <= 64
    ):
        raise ValueError("Invalid hosted-job state")
    if backend is not None and (
        not isinstance(backend, str) or not 1 <= len(backend) <= 255
    ):
        raise ValueError("Invalid hosted-job backend")
    if (
        isinstance(limit, bool)
        or not isinstance(limit, int)
        or not 1 <= limit <= MAX_LIST_LIMIT
    ):
        raise ValueError(
            f"List limit must be an integer between 1 and {MAX_LIST_LIMIT}"
        )
    normalized_cursor: tuple[float, str] | None = None
    if cursor is not None:
        if (
            not isinstance(cursor, tuple)
            or len(cursor) != 2
            or isinstance(cursor[0], bool)
            or not isinstance(cursor[0], (int, float))
            or not isinstance(cursor[1], str)
            or not 1 <= len(cursor[1]) <= 255
        ):
            raise ValueError("Invalid hosted-job cursor")
        try:
            ts = float(cursor[0])
        except OverflowError:
            raise ValueError("Invalid hosted-job cursor") from None
        if not math.isfinite(ts):
            raise ValueError("Invalid hosted-job cursor")
        normalized_cursor = (ts, cursor[1])
    return (
        phase.value if phase is not None else None,
        state,
        backend,
        limit,
        normalized_cursor,
    )


class HostedJobRepositoryBase:
    """Storage-independent job transitions over a fenced row update.

    A subclass supplies ``get`` and ``_update``; ``_update`` must apply the
    changes atomically only while the stored row still matches the snapshot.
    """

    _hmac: Callable[[bytes], str]

    def get(self, organization_id: str, job_id: str) -> HostedJob:
        raise NotImplementedError

    def _update(self, record: HostedJob, changes: dict) -> bool:
        raise NotImplementedError

    def digest(self, domain: str, value: object) -> str:
        digest = self._hmac(
            canonical(["hosted-jobs-v1", domain, value]).encode()
        )
        if not isinstance(digest, str) or not re.fullmatch(
            r"[a-f0-9]{64}", digest
        ):
            raise ValueError("HMAC function must return a SHA-256 hex digest")
        return digest

    @staticmethod
    def _decode(row: Mapping[str, Any]) -> HostedJob:
        keys = set(row.keys())
        raw_labels = row["labels_json"] if "labels_json" in keys else None
        raw_shape = (
            row["machine_shape_json"] if "machine_shape_json" in keys else None
        )
        return HostedJob(
            id=row["id"],
            organization_id=row["organization_id"],
            binding=JobBinding.from_dict(json.loads(row["binding_json"])),
            resource_name=row["resource_name"],
            ownership_marker=row["ownership_marker"],
            phase=JobPhase(row["phase"]),
            version=row["version"],
            fingerprint=row["fingerprint"],
            uid=row["uid"],
            state=row["state"],
            confidence=ObservationConfidence(row["confidence"]),
            cancel_requested=bool(row["cancel_requested"]),
            terminal_result=json.loads(row["terminal_result"])
            if row["terminal_result"]
            else None,
            error_code=row["error_code"],
            lease_token=row["lease_token"],
            lease_until=row["lease_until"],
            submit_deadline=row["submit_deadline"],
            region=row["region"],
            deadline=row["deadline"],
            checked_at=row["checked_at"],
            created_at=row["created_at"],
            updated_at=row["updated_at"] if "updated_at" in keys else None,
            change_seq=int(row["change_seq"]) if "change_seq" in keys else 0,
            owner_ref=row["owner_ref"] if "owner_ref" in keys else None,
            approval_id=row["approval_id"] if "approval_id" in keys else None,
            labels=json.loads(raw_labels) if raw_labels else {},
            machine_shape=json.loads(raw_shape) if raw_shape else {},
            started_at=row["started_at"] if "started_at" in keys else None,
            reserved_gpus=int(row["reserved_gpus"])
            if "reserved_gpus" in keys and row["reserved_gpus"] is not None
            else 0,
            reserved_spend_usd=row["reserved_spend_usd"]
            if "reserved_spend_usd" in keys
            else None,
            hourly_rate_usd=row["hourly_rate_usd"]
            if "hourly_rate_usd" in keys
            else None,
            cap_released=bool(row["cap_released"])
            if "cap_released" in keys
            else False,
        )

    def start_dispatch(
        self,
        record: HostedJob,
        now: float,
        duration: float,
        placement: JobPlacement | None = None,
        deadline: float | None = None,
    ) -> bool:
        if record.phase is not JobPhase.RESERVED or record.cancel_requested:
            return False
        changes: dict = {
            "phase": JobPhase.SUBMITTING.value,
            "submit_deadline": now + duration,
            "deadline": deadline,
            # The dispatching request watches the job first; the sweeper
            # takes over once nothing has checked it for a while.
            "checked_at": now,
        }
        if placement is not None:
            # The same statement that consumes the dispatch authorization, so
            # a dispatched job is never observed under another name.
            changes.update(
                resource_name=placement.resource_name, region=placement.region
            )
        return self._update(record, changes)

    def request_cancel(self, organization_id: str, job_id: str) -> HostedJob:
        while True:
            record = self.get(organization_id, job_id)
            if record.cancel_requested or record.phase is JobPhase.TERMINAL:
                return record
            changes: dict = {"cancel_requested": 1}
            if record.phase is JobPhase.RESERVED:
                changes.update(
                    phase=JobPhase.TERMINAL.value,
                    state="cancelled",
                    confidence=ObservationConfidence.VERIFIED.value,
                    terminal_result=canonical(
                        {
                            "state": "cancelled",
                            "exit_code": None,
                            "reason": "cancelled_before_dispatch",
                        }
                    ),
                )
                if not record.cap_released:
                    changes["cap_released"] = 1
                    if record.reserved_spend_usd is not None:
                        changes["reserved_spend_usd"] = "0"
            if self._update(record, changes):
                return self.get(organization_id, job_id)

    def claim_observation(
        self, record: HostedJob, now: float, duration: float
    ) -> HostedJob | None:
        if record.phase in {JobPhase.RESERVED, JobPhase.TERMINAL}:
            return None
        if record.lease_until is not None and record.lease_until > now:
            return None
        token = uuid.uuid4().hex
        if not self._update(
            record,
            {
                "lease_token": token,
                "lease_until": now + duration,
                "checked_at": now,
            },
        ):
            return None
        claimed = self.get(record.organization_id, record.id)
        return claimed if claimed.lease_token == token else None

    def dispatch_unconfirmed(
        self, organization_id: str, job_id: str, *, release_cap: bool = False
    ) -> None:
        while True:
            record = self.get(organization_id, job_id)
            if record.phase is not JobPhase.SUBMITTING:
                return
            changes: dict[str, Any] = {
                "phase": JobPhase.UNCERTAIN.value,
                "confidence": ObservationConfidence.UNAVAILABLE.value,
                "error_code": "submit_unconfirmed",
            }
            if release_cap and not record.cap_released:
                changes["cap_released"] = 1
                if record.reserved_spend_usd is not None:
                    changes["reserved_spend_usd"] = "0"
            if self._update(record, changes):
                return

    def complete_observation(
        self,
        record: HostedJob,
        *,
        now: float,
        uid: str | None = None,
        state: str | None = None,
        result: dict | None = None,
        started_at: str | None = None,
        confidence: ObservationConfidence = ObservationConfidence.VERIFIED,
        error_code: str | None = None,
    ) -> bool:
        if record.lease_until is None or record.lease_until <= now:
            return False
        if record.uid is not None and uid is not None and record.uid != uid:
            return False
        # A later provider read must not regress an observed running job.
        if record.state == "running" and state == "pending":
            state = "running"
        pending_submit = (
            record.phase is JobPhase.SUBMITTING
            and record.submit_deadline is not None
            and now < record.submit_deadline
            and confidence
            in {
                ObservationConfidence.MISSING,
                ObservationConfidence.UNAVAILABLE,
            }
        )
        next_phase = (
            JobPhase.SUBMITTING.value
            if pending_submit
            else JobPhase.TERMINAL.value
            if result is not None
            else JobPhase.ACTIVE.value
            if confidence is ObservationConfidence.VERIFIED
            else JobPhase.UNCERTAIN.value
        )
        next_uid = uid or record.uid
        next_state = state or record.state
        effective_started_at = started_at
        if (
            effective_started_at is None
            and isinstance(result, dict)
            and isinstance(result.get("started_at"), str)
            and result["started_at"]
        ):
            effective_started_at = result["started_at"]
        if (
            effective_started_at is None
            and record.started_at is None
            and next_state == "running"
        ):
            effective_started_at = datetime.fromtimestamp(
                now, tz=timezone.utc
            ).isoformat()
        changes: dict[str, Any] = {
            "phase": next_phase,
            "uid": next_uid,
            "state": next_state,
            "terminal_result": canonical(result)
            if result is not None
            else None,
            "confidence": record.confidence.value
            if pending_submit
            else confidence.value,
            "error_code": record.error_code if pending_submit else error_code,
            "lease_token": None,
            "lease_until": None,
        }
        if (
            effective_started_at is not None
            and effective_started_at != record.started_at
        ):
            changes["started_at"] = effective_started_at
        if next_phase == JobPhase.TERMINAL.value and not record.cap_released:
            changes["cap_released"] = 1
            if record.reserved_spend_usd is not None:
                changes["reserved_spend_usd"] = reconcile_job_spend(
                    reserved_spend_usd=record.reserved_spend_usd,
                    hourly_rate_usd=record.hourly_rate_usd,
                    result=result,
                )
        return self._update(record, changes)

    def release_observation(self, record: HostedJob) -> bool:
        return self._update(record, {"lease_token": None, "lease_until": None})


class HostedJobRepository(HostedJobRepositoryBase):

    def __init__(
        self,
        connection_factory: Callable[[], sqlite3.Connection],
        hmac_function: Callable[[bytes], str],
    ) -> None:
        self._connection_factory = connection_factory
        self._hmac = hmac_function
        with self._transaction() as connection:
            if not connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='organizations'"
            ).fetchone():
                raise ValueError(
                    "Hosted jobs require the organization authority database"
                )
            for statement in _SCHEMA:
                connection.execute(statement)
            connection.execute(
                "INSERT OR IGNORE INTO hosted_jobs_schema_migrations VALUES (1, CURRENT_TIMESTAMP)"
            )
            columns = {
                row["name"]
                for row in connection.execute("PRAGMA table_info(hosted_jobs)")
            }
            if "submit_deadline" not in columns:
                connection.execute(
                    "ALTER TABLE hosted_jobs ADD COLUMN submit_deadline REAL"
                )
            connection.execute(
                "INSERT OR IGNORE INTO hosted_jobs_schema_migrations VALUES (2, CURRENT_TIMESTAMP)"
            )
            if "region" not in columns:
                connection.execute(
                    "ALTER TABLE hosted_jobs ADD COLUMN region TEXT"
                )
            connection.execute(
                "INSERT OR IGNORE INTO hosted_jobs_schema_migrations VALUES (3, CURRENT_TIMESTAMP)"
            )
            for column in ("deadline", "checked_at"):
                if column not in columns:
                    connection.execute(
                        f"ALTER TABLE hosted_jobs ADD COLUMN {column} REAL"
                    )
            connection.execute(_SWEEP_INDEX)
            connection.execute(
                "INSERT OR IGNORE INTO hosted_jobs_schema_migrations VALUES (4, CURRENT_TIMESTAMP)"
            )
            if "created_at" not in columns:
                connection.execute(
                    "ALTER TABLE hosted_jobs "
                    "ADD COLUMN created_at REAL NOT NULL DEFAULT 0"
                )
            connection.execute(_LIST_INDEX)
            connection.execute(
                "INSERT OR IGNORE INTO hosted_jobs_schema_migrations VALUES (5, CURRENT_TIMESTAMP)"
            )
            applied_v6 = (
                connection.execute(
                    "SELECT 1 FROM hosted_jobs_schema_migrations WHERE version=6"
                ).fetchone()
                is not None
            )
            if "change_seq" not in columns:
                connection.execute(
                    "ALTER TABLE hosted_jobs "
                    "ADD COLUMN change_seq INTEGER NOT NULL DEFAULT 0"
                )
            if "updated_at" not in columns:
                connection.execute(
                    "ALTER TABLE hosted_jobs ADD COLUMN updated_at REAL"
                )
            connection.execute(
                "CREATE TABLE IF NOT EXISTS hosted_job_change_seq ("
                "id INTEGER PRIMARY KEY CHECK (id = 1), "
                "seq INTEGER NOT NULL)"
            )
            if not applied_v6:
                connection.execute(
                    "UPDATE hosted_jobs SET change_seq = rowid "
                    "WHERE change_seq = 0"
                )
                connection.execute(
                    "INSERT OR REPLACE INTO hosted_job_change_seq (id, seq) "
                    "VALUES (1, COALESCE((SELECT MAX(change_seq) FROM hosted_jobs), 0))"
                )
            else:
                connection.execute(
                    "INSERT OR IGNORE INTO hosted_job_change_seq (id, seq) "
                    "VALUES (1, COALESCE((SELECT MAX(change_seq) FROM hosted_jobs), 0))"
                )
            connection.execute(_CHANGE_SEQ_INDEX)
            connection.execute(
                "INSERT OR IGNORE INTO hosted_jobs_schema_migrations VALUES (6, CURRENT_TIMESTAMP)"
            )
            for column in ("owner_ref", "approval_id", "labels_json"):
                if column not in columns:
                    connection.execute(
                        f"ALTER TABLE hosted_jobs ADD COLUMN {column} TEXT"
                    )
            connection.execute(
                "INSERT OR IGNORE INTO hosted_jobs_schema_migrations VALUES (7, CURRENT_TIMESTAMP)"
            )
            # Leave reserved_gpus NULL on pre-migration rows (hosted_jobs never
            # persists raw specs) so active_gpus conservatively counts them as 1.
            for column, col_type in (
                ("reserved_gpus", "INTEGER"),
                ("reserved_spend_usd", "TEXT"),
                ("hourly_rate_usd", "TEXT"),
                ("cap_released", "INTEGER NOT NULL DEFAULT 0"),
            ):
                if column not in columns:
                    connection.execute(
                        f"ALTER TABLE hosted_jobs ADD COLUMN {column} {col_type}"
                    )
            connection.execute(_ACTIVE_CAPS_INDEX)
            connection.execute(
                "INSERT OR IGNORE INTO hosted_jobs_schema_migrations VALUES (8, CURRENT_TIMESTAMP)"
            )
            for column in ("machine_shape_json", "started_at"):
                if column not in columns:
                    connection.execute(
                        f"ALTER TABLE hosted_jobs ADD COLUMN {column} TEXT"
                    )
            connection.execute(
                "INSERT OR IGNORE INTO hosted_jobs_schema_migrations VALUES (9, CURRENT_TIMESTAMP)"
            )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS hosted_job_secrets (
                    job_id TEXT PRIMARY KEY REFERENCES hosted_jobs(id),
                    secret_ref TEXT NOT NULL
                )"""
            )

    @contextmanager
    def _transaction(
        self, *, write: bool = True
    ) -> Iterator[sqlite3.Connection]:
        connection = self._connection_factory()
        try:
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield connection
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    def get(self, organization_id: str, job_id: str) -> HostedJob:
        with self._transaction(write=False) as connection:
            row = connection.execute(
                "SELECT * FROM hosted_jobs WHERE organization_id=? AND id=?",
                (organization_id, job_id),
            ).fetchone()
            if row is None:
                raise NotFoundError("Hosted job not found")
            return self._decode(row)

    def find(self, organization_id: str, key: str) -> HostedJob:
        with self._transaction(write=False) as connection:
            row = connection.execute(
                "SELECT * FROM hosted_jobs WHERE organization_id=? "
                "AND operation='submit' AND key_digest=?",
                (organization_id, self.digest("submit-key", key)),
            ).fetchone()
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
        clauses = ["organization_id=?"]
        params: list[object] = [organization_id]
        if phase_val is not None:
            clauses.append("phase=?")
            params.append(phase_val)
        if state_val is not None:
            clauses.append("state=?")
            params.append(state_val)
        if backend_val is not None:
            clauses.append("backend=?")
            params.append(backend_val)
        if keyset is not None:
            clauses.append("(created_at < ? OR (created_at = ? AND id < ?))")
            params.extend((keyset[0], keyset[0], keyset[1]))
        where = " AND ".join(clauses)
        params.append(limit + 1)
        with self._transaction(write=False) as connection:
            rows = connection.execute(
                f"SELECT * FROM hosted_jobs WHERE {where} "
                "ORDER BY created_at DESC, id DESC LIMIT ?",
                params,
            ).fetchall()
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
        with self._transaction(write=False) as connection:
            if keyset is not None:
                rows = connection.execute(
                    "SELECT * FROM hosted_jobs "
                    "WHERE organization_id=? AND (change_seq, id) > (?, ?) "
                    "ORDER BY change_seq ASC, id ASC LIMIT ?",
                    (organization_id, keyset[0], keyset[1], limit + 1),
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT * FROM hosted_jobs "
                    "WHERE organization_id=? "
                    "ORDER BY change_seq ASC, id ASC LIMIT ?",
                    (organization_id, limit + 1),
                ).fetchall()
        has_more = len(rows) > limit
        items = [self._decode(row) for row in rows[:limit]]
        next_cursor = (items[-1].change_seq, items[-1].id) if items else keyset
        return items, next_cursor, has_more

    @staticmethod
    def _next_change_seq(connection: sqlite3.Connection) -> int:
        connection.execute(
            "UPDATE hosted_job_change_seq SET seq = seq + 1 WHERE id = 1"
        )
        return int(
            connection.execute(
                "SELECT seq FROM hosted_job_change_seq WHERE id = 1"
            ).fetchone()[0]
        )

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
        with self._transaction() as connection:
            if not connection.execute(
                "SELECT 1 FROM organizations WHERE id=?", (organization_id,)
            ).fetchone():
                raise NotFoundError("Organization not found")
            row = connection.execute(
                "SELECT * FROM hosted_jobs WHERE organization_id=? AND operation='submit' AND key_digest=?",
                (organization_id, key_digest),
            ).fetchone()
            if row is not None:
                if row["fingerprint"] != fingerprint or row[
                    "binding_json"
                ] != canonical(binding.to_dict()):
                    raise ConflictError(
                        "Idempotency key has a different request"
                    )
                return self._decode(row)
            now_ts = now if now is not None else time.time()
            effective_res = reservation or JobCapReservation()
            if caps is not None and caps.is_configured:
                violation = check_job_cap_violation(
                    caps,
                    effective_res,
                    now_ts=now_ts,
                    active_jobs=lambda: int(
                        connection.execute(
                            "SELECT COUNT(*) FROM hosted_jobs "
                            "WHERE organization_id=? AND phase != 'terminal' "
                            "AND cap_released = 0",
                            (organization_id,),
                        ).fetchone()[0]
                    ),
                    active_gpus=lambda: int(
                        connection.execute(
                            "SELECT COALESCE(SUM(COALESCE(reserved_gpus, 1)), 0) "
                            "FROM hosted_jobs "
                            "WHERE organization_id=? AND phase != 'terminal' "
                            "AND cap_released = 0",
                            (organization_id,),
                        ).fetchone()[0]
                    ),
                    spend_since=lambda start_ts: sum(
                        (
                            Decimal(r[0])
                            for r in connection.execute(
                                "SELECT reserved_spend_usd FROM hosted_jobs "
                                "WHERE organization_id=? AND created_at >= ? "
                                "AND created_at <= ? "
                                "AND reserved_spend_usd IS NOT NULL",
                                (organization_id, start_ts, now_ts),
                            ).fetchall()
                        ),
                        Decimal("0"),
                    ),
                )
                if violation is not None:
                    raise violation
            job_id = "hjob_" + uuid.uuid4().hex
            change_seq = self._next_change_seq(connection)
            connection.execute(
                """INSERT INTO hosted_jobs
                (id, organization_id, operation, key_digest, fingerprint,
                 binding_json, backend, account, resource_name, ownership_marker,
                 phase, created_at, updated_at, change_seq, owner_ref,
                 approval_id, labels_json, machine_shape_json, reserved_gpus,
                 reserved_spend_usd, hourly_rate_usd, cap_released)
                VALUES (?, ?, 'submit', ?, ?, ?, ?, ?, ?, ?, 'reserved', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)""",
                (
                    job_id,
                    organization_id,
                    key_digest,
                    fingerprint,
                    canonical(binding.to_dict()),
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
            row = connection.execute(
                "SELECT * FROM hosted_jobs WHERE id=?", (job_id,)
            ).fetchone()
            return self._decode(row)

    def claim_stale(
        self, now: float, stale_before: float, duration: float
    ) -> HostedJob | None:
        # BEGIN IMMEDIATE admits one writer, so two sweepers cannot both read
        # the same row as unleased before one of them leases it.
        with self._transaction() as connection:
            row = connection.execute(
                STALE_JOB.format("?"), (now, stale_before, now)
            ).fetchone()
            if row is None:
                return None
            connection.execute(
                "UPDATE hosted_jobs SET lease_token=?, lease_until=?, "
                "checked_at=?, version=version+1 WHERE id=?",
                (uuid.uuid4().hex, now + duration, now, row["id"]),
            )
            return self._decode(
                connection.execute(
                    "SELECT * FROM hosted_jobs WHERE id=?", (row["id"],)
                ).fetchone()
            )

    def _update(self, record: HostedJob, changes: dict) -> bool:
        """Every mutable write fences version, lease, UID and full binding.

        Terminal snapshots are write-once. Only this repository constructs
        column names, and each must be a plain lower-case identifier;
        values never become SQL.
        """
        check_column_names(changes)
        bump_seq = bool(set(changes) - _LEASE_ONLY_COLUMNS)
        with self._transaction() as connection:
            updated_changes = dict(changes)
            if bump_seq:
                updated_changes["change_seq"] = self._next_change_seq(
                    connection
                )
                updated_changes["updated_at"] = time.time()
            assignments = ", ".join(f"{key}=?" for key in updated_changes)
            return (
                connection.execute(
                    f"UPDATE hosted_jobs SET {assignments}, version=version+1 "
                    "WHERE id=? AND organization_id=? AND version=? AND uid IS ? "
                    "AND lease_token IS ? AND binding_json=? AND resource_name=? "
                    "AND phase=? AND phase != 'terminal'",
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
                ).rowcount
                == 1
            )

    def set_secret_ref(self, job_id: str, secret_ref: str) -> None:
        """Persist the opaque secret reference name for *job_id* (never the value)."""
        with self._transaction() as connection:
            connection.execute(
                "INSERT OR REPLACE INTO hosted_job_secrets(job_id, secret_ref) "
                "VALUES (?, ?)",
                (job_id, secret_ref),
            )

    def get_secret_ref(self, job_id: str) -> str | None:
        """Return the opaque secret reference stored for *job_id*, or ``None``."""
        with self._transaction() as connection:
            row = connection.execute(
                "SELECT secret_ref FROM hosted_job_secrets WHERE job_id = ?",
                (job_id,),
            ).fetchone()
        return str(row[0]) if row is not None else None

    def delete_secret_ref(self, job_id: str) -> None:
        """Remove the stored secret reference mapping for *job_id*."""
        with self._transaction() as connection:
            connection.execute(
                "DELETE FROM hosted_job_secrets WHERE job_id = ?",
                (job_id,),
            )

    def delete_secret_ref_by_ref(self, secret_ref: str) -> None:
        """Remove any stored secret reference mapping matching *secret_ref*."""
        base = secret_ref.split("/versions/", 1)[0]
        with self._transaction() as connection:
            connection.execute(
                "DELETE FROM hosted_job_secrets "
                "WHERE secret_ref = ? OR secret_ref = ? OR secret_ref LIKE ?",
                (secret_ref, base, f"{base}/versions/%"),
            )

    def list_active_secret_refs(self) -> set[str]:
        """Return opaque secret refs belonging to non-terminal hosted jobs."""
        with self._transaction() as connection:
            rows = connection.execute(
                """SELECT s.secret_ref
                   FROM hosted_job_secrets s
                   JOIN hosted_jobs j ON j.id = s.job_id
                   WHERE j.phase != 'terminal'"""
            ).fetchall()
        return {str(row[0]) for row in rows}

    def list_in_flight_secret_job_ids(self) -> set[str]:
        """Return IDs of jobs still in ``submitting`` whose cap is unreleased."""
        with self._transaction() as connection:
            rows = connection.execute(
                "SELECT id FROM hosted_jobs "
                "WHERE phase = 'submitting' AND cap_released = 0"
            ).fetchall()
        return {str(row[0]) for row in rows}
