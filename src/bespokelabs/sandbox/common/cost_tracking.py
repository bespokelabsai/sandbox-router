"""Authoritative compute cost tracking contract for sandboxes and hosted jobs.

Computes normalized per-resource cost snapshots (with ``null``-vs-``0``
semantics for unpriceable vs. free shapes, running accrual, deferred
finalization when ``started_at`` is initially absent, and single-clock
immutable finalization), persists them durably in SQLite or PostgreSQL, and
aggregates filtered cost summaries for ``GET /v1/costs``.
"""

from __future__ import annotations

import base64
import json
import sqlite3
import threading
from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
from typing import Any, Literal

from bespokelabs.sandbox import pricing
from bespokelabs.sandbox.common.postgres import (
    ConnectionSource,
    apply_migrations,
    transaction,
)
from bespokelabs.sandbox.shapes import estimated_shape

ResourceKind = Literal["sandbox", "job"]

_ZERO = Decimal("0")
_SECONDS_PER_HOUR = Decimal("3600")
_EXTERNAL_COST_BACKENDS: frozenset[str] = frozenset({"kubernetes", "ray"})
_TERMINAL_SANDBOX_STATUSES: frozenset[str] = frozenset(
    {"destroyed", "terminated", "failed", "expired", "error"}
)
_TERMINAL_JOB_STATES: frozenset[str] = frozenset(
    {"succeeded", "failed", "cancelled", "timed_out", "timeout", "terminal"}
)
_LABEL_FILTER_KEYS: tuple[str, ...] = (
    "owner",
    "pipeline",
    "run_id",
    "workload_id",
    "project",
    "stage",
)
MAX_UNPRICED_PER_SHAPE = 5
DEFAULT_COST_LIMIT = 100
MAX_COST_LIMIT = 500
_DATE_ONLY_LEN = 10

_PG_JOURNAL = "resource_cost_records_schema_migrations"
_PG_MIGRATIONS = (
    (
        1,
        (
            """CREATE TABLE IF NOT EXISTS resource_cost_records (
                organization_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                resource_id TEXT NOT NULL,
                backend TEXT NOT NULL,
                status TEXT NOT NULL,
                labels_json TEXT NOT NULL DEFAULT '{}',
                shape_json TEXT NOT NULL DEFAULT '{}',
                task_count INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                started_at TEXT,
                finished_at TEXT,
                updated_at TEXT NOT NULL,
                finalized_at TEXT,
                cost_json TEXT NOT NULL,
                PRIMARY KEY (organization_id, kind, resource_id)
            )""",
            """CREATE INDEX IF NOT EXISTS idx_resource_cost_records_org_updated
                ON resource_cost_records (organization_id, updated_at)""",
            """CREATE INDEX IF NOT EXISTS idx_resource_cost_records_org_finalized
                ON resource_cost_records (organization_id, finalized_at)""",
        ),
    ),
)

_SQLITE_DDL = (
    """CREATE TABLE IF NOT EXISTS resource_cost_records (
        organization_id TEXT NOT NULL,
        kind TEXT NOT NULL,
        resource_id TEXT NOT NULL,
        backend TEXT NOT NULL,
        status TEXT NOT NULL,
        labels_json TEXT NOT NULL DEFAULT '{}',
        shape_json TEXT NOT NULL DEFAULT '{}',
        task_count INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        started_at TEXT,
        finished_at TEXT,
        updated_at TEXT NOT NULL,
        finalized_at TEXT,
        cost_json TEXT NOT NULL,
        PRIMARY KEY (organization_id, kind, resource_id)
    )""",
    """CREATE INDEX IF NOT EXISTS idx_resource_cost_records_org_updated
        ON resource_cost_records (organization_id, updated_at)""",
    """CREATE INDEX IF NOT EXISTS idx_resource_cost_records_org_finalized
        ON resource_cost_records (organization_id, finalized_at)""",
)


def _fmt_num(value: float | int) -> str:
    fval = float(value)
    if fval.is_integer():
        return str(int(fval))
    return f"{fval:g}"


def _parse_iso(value: str | None) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _format_iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _epoch_to_iso(value: float | int | None) -> str | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        fval = float(value)
    except (TypeError, ValueError):
        return None
    if fval <= 0:
        return None
    return _format_iso(datetime.fromtimestamp(fval, tz=timezone.utc))


def _is_iso_date_string(value: str | None) -> bool:
    if not isinstance(value, str) or len(value) != _DATE_ONLY_LEN:
        return False
    return (
        value[4] == "-" and value[7] == "-" and value.replace("-", "").isdigit()
    )


def _parse_gpu_for_shape(gpu: str | None) -> tuple[str | None, int]:
    if not isinstance(gpu, str) or not gpu.strip():
        return None, 0
    parts = gpu.strip().split(":", 1)
    name = pricing.normalize_gpu_name(parts[0])
    if not name:
        return None, 0
    if len(parts) == 2 and parts[1].strip().isdigit():
        return name, int(parts[1].strip())
    return name, 1


def extract_shape(config: Mapping[str, Any] | None) -> dict[str, Any]:
    """Extract normalized compute shape fields from a sandbox config or job spec."""
    cfg = config if isinstance(config, Mapping) else {}
    raw_cpu = cfg.get("cpu", 1)
    raw_mem = cfg.get("memory_mb", 1024)
    raw_disk = cfg.get("disk_mb")
    raw_boot_disk = cfg.get("boot_disk_mib")
    raw_gpu = cfg.get("gpu")
    raw_gpu_count = cfg.get("gpu_count")

    cpu = (
        float(raw_cpu)
        if isinstance(raw_cpu, (int, float)) and not isinstance(raw_cpu, bool)
        else 1.0
    )
    memory_mb = (
        int(raw_mem)
        if isinstance(raw_mem, (int, float)) and not isinstance(raw_mem, bool)
        else 1024
    )
    disk_mb: int | None = None
    if isinstance(raw_disk, (int, float)) and not isinstance(raw_disk, bool):
        disk_mb = int(raw_disk)
    elif isinstance(raw_boot_disk, (int, float)) and not isinstance(
        raw_boot_disk, bool
    ):
        disk_mb = int(raw_boot_disk)

    gpu_type: str | None = None
    gpu_count = 0
    if isinstance(raw_gpu, str) and raw_gpu.strip():
        gpu_type, parsed_count = _parse_gpu_for_shape(raw_gpu)
        if (
            isinstance(raw_gpu_count, int)
            and not isinstance(raw_gpu_count, bool)
            and raw_gpu_count > 0
        ):
            gpu_count = max(raw_gpu_count, parsed_count)
        else:
            gpu_count = parsed_count

    shape: dict[str, Any] = {
        "cpu": cpu,
        "memory_mb": memory_mb,
    }
    if disk_mb is not None:
        shape["disk_mb"] = disk_mb
    if gpu_type is not None and gpu_count > 0:
        shape["gpu"] = gpu_type
        shape["gpu_count"] = gpu_count
    return shape


def build_shape_label(shape: Mapping[str, Any]) -> str:
    """Build a canonical, deterministic shape label for unpriced-shape gating."""
    cpu = shape.get("cpu", 1)
    memory_mb = shape.get("memory_mb", 1024)
    parts = [f"cpu={_fmt_num(cpu)}", f"mem={int(memory_mb)}"]
    disk_mb = shape.get("disk_mb")
    if (
        isinstance(disk_mb, (int, float))
        and not isinstance(disk_mb, bool)
        and disk_mb > 0
    ):
        disk_gib = float(disk_mb) / 1024.0
        parts.append(f"disk={_fmt_num(disk_gib)}")
    gpu = shape.get("gpu")
    gpu_count = shape.get("gpu_count", 0)
    if (
        isinstance(gpu, str)
        and gpu.strip()
        and isinstance(gpu_count, int)
        and gpu_count > 0
    ):
        parts.append(f"gpu={pricing.normalize_gpu_name(gpu)}x{gpu_count}")
    return ",".join(parts)


@dataclass(frozen=True)
class ShapePricing:
    hourly_rate_usd: Decimal | None
    basis: str
    shape_label: str
    source: str = "estimate"


def resolve_shape_pricing(
    backend: str,
    shape: Mapping[str, Any],
    *,
    tier: str = "sandbox",
    live_hourly_rate_usd: Decimal | None = None,
) -> ShapePricing:
    """Resolve hourly rate and basis for ``(backend, shape)``.

    Returns ``hourly_rate_usd=None`` when the backend or requested GPU cannot be
    priced (distinct from ``Decimal("0")`` for genuinely free local backends).
    """
    normalized_backend = (backend or "").strip().lower()
    shape_label = build_shape_label(shape)
    # The basis names the size that is priced, which may be rounded up.
    cpu, memory_mb = estimated_shape(
        normalized_backend,
        float(shape.get("cpu", 1.0)),
        int(shape.get("memory_mb", 1024)),
        shape.get("template"),
    )
    tier = pricing.pricing_tier(normalized_backend, shape.get("template"), tier)
    ram_gib = memory_mb / 1024.0
    disk_mb = shape.get("disk_mb")
    disk_gib = (
        float(disk_mb) / 1024.0
        if isinstance(disk_mb, (int, float)) and not isinstance(disk_mb, bool)
        else None
    )
    gpu = shape.get("gpu") if isinstance(shape.get("gpu"), str) else None
    gpu_count = (
        int(shape.get("gpu_count", 0))
        if isinstance(shape.get("gpu_count"), int)
        else 0
    )

    desc_parts = [f"{_fmt_num(cpu)} vCPU", f"{_fmt_num(ram_gib)} GiB RAM"]
    if disk_gib is not None and disk_gib > 0:
        desc_parts.append(f"{_fmt_num(disk_gib)} GiB disk")
    if gpu and gpu_count > 0:
        desc_parts.append(f"{gpu_count}x {pricing.normalize_gpu_name(gpu)}")
    desc = ", ".join(desc_parts)

    if live_hourly_rate_usd is not None and live_hourly_rate_usd >= _ZERO:
        return ShapePricing(
            hourly_rate_usd=live_hourly_rate_usd,
            basis=f"{normalized_backend} provider rate: {desc}",
            shape_label=shape_label,
            source="provider",
        )

    info = pricing.get_backend_pricing(normalized_backend)
    if info is None:
        return ShapePricing(
            hourly_rate_usd=None,
            basis=f"unpriced: unknown backend '{normalized_backend}' ({desc})",
            shape_label=shape_label,
        )

    if gpu and gpu_count > 0:
        if pricing.lookup_gpu_hourly_rate(info, gpu, tier=tier) is None:
            return ShapePricing(
                hourly_rate_usd=None,
                basis=f"unpriced: {normalized_backend} has no rate for GPU '{pricing.normalize_gpu_name(gpu)}' ({desc})",
                shape_label=shape_label,
            )

    tiers = info.get("tiers")
    uses_tier = (
        isinstance(tiers, Mapping)
        and tier in tiers
        and isinstance(tiers[tier], Mapping)
    )
    hourly = pricing.cost_per_hour_usd(
        normalized_backend,
        vcpu=cpu,
        ram_gib=ram_gib,
        gpu=gpu,
        gpu_count=gpu_count if gpu_count > 0 else 1,
        disk_gib=disk_gib,
        tier=tier,
        template=shape.get("template"),
    )
    if normalized_backend in _EXTERNAL_COST_BACKENDS and hourly == _ZERO:
        return ShapePricing(
            hourly_rate_usd=None,
            basis=f"unpriced: {normalized_backend} uses external cluster billing ({desc})",
            shape_label=shape_label,
        )

    tier_label = f" {tier} tier" if uses_tier else ""
    return ShapePricing(
        hourly_rate_usd=hourly,
        basis=f"{normalized_backend}{tier_label}: {desc}",
        shape_label=shape_label,
    )


def compute_resource_cost(
    *,
    kind: ResourceKind,
    backend: str,
    shape: Mapping[str, Any],
    terminal: bool,
    created_at: datetime,
    started_at: datetime | None,
    finished_at: datetime | None,
    now: datetime,
    suspended_secs: float = 0.0,
    task_count: int = 1,
    currency: str = "USD",
    live_hourly_rate_usd: Decimal | None = None,
    existing_finalized_cost: Mapping[str, Any] | None = None,
    allow_deferred_finalization: bool = False,
) -> tuple[dict[str, Any], bool, datetime | None]:
    """Compute a normalized ``cost`` payload for one sandbox or hosted job.

    Returns ``(cost_dict, should_finalize, resolved_finished_at)``.
    If ``existing_finalized_cost`` is already finalized, returns it verbatim so
    stale non-terminal snapshots can never overwrite a finalized cost.
    """
    if (
        isinstance(existing_finalized_cost, Mapping)
        and existing_finalized_cost.get("finalized_at") is not None
    ):
        existing_dt = _parse_iso(str(existing_finalized_cost["finalized_at"]))
        return dict(existing_finalized_cost), False, existing_dt

    sp = resolve_shape_pricing(
        backend,
        shape,
        tier="sandbox",
        live_hourly_rate_usd=live_hourly_rate_usd,
    )
    hourly_float = (
        round(float(sp.hourly_rate_usd), 8)
        if sp.hourly_rate_usd is not None
        else None
    )
    eff_tasks = max(1, int(task_count))
    eff_suspended = max(0.0, float(suspended_secs or 0.0))

    # Effective billing start: sandboxes accrue from creation if started_at omitted.
    billing_start = (
        started_at
        if started_at is not None
        else (created_at if kind == "sandbox" and not terminal else None)
    )
    if (
        kind == "sandbox"
        and terminal
        and billing_start is None
        and started_at is not None
    ):
        billing_start = started_at

    if terminal and started_at is None:
        if allow_deferred_finalization:
            return (
                {
                    "cost_usd": 0.0,
                    "duration_seconds": 0.0,
                    "hourly_rate_usd": hourly_float,
                    "estimated": True,
                    "is_estimate": True,
                    "source": sp.source,
                    "currency": currency,
                    "basis": sp.basis,
                    "shape_label": sp.shape_label,
                    "finalized_at": None,
                },
                False,
                finished_at,
            )
        final_dt = finished_at or now
        return (
            {
                "cost_usd": 0.0,
                "duration_seconds": 0.0,
                "hourly_rate_usd": hourly_float,
                "estimated": False,
                "is_estimate": False,
                "source": sp.source,
                "currency": currency,
                "basis": sp.basis,
                "shape_label": sp.shape_label,
                "finalized_at": _format_iso(final_dt),
            },
            True,
            final_dt,
        )

    if terminal:
        assert started_at is not None
        final_dt = finished_at or now
        duration = max(
            0.0, (final_dt - started_at).total_seconds() - eff_suspended
        )
        cost_usd: float | None = None
        if sp.hourly_rate_usd is not None:
            raw_cost = (
                sp.hourly_rate_usd
                * Decimal(str(duration))
                / _SECONDS_PER_HOUR
                * Decimal(eff_tasks)
            )
            cost_usd = round(float(raw_cost), 8)
        return (
            {
                "cost_usd": cost_usd,
                "duration_seconds": round(duration, 6),
                "hourly_rate_usd": hourly_float,
                "estimated": False,
                "is_estimate": False,
                "source": sp.source,
                "currency": currency,
                "basis": sp.basis,
                "shape_label": sp.shape_label,
                "finalized_at": _format_iso(final_dt),
            },
            True,
            final_dt,
        )

    # Non-terminal (running or queued).
    if billing_start is None:
        duration = 0.0
    else:
        duration = max(
            0.0, (now - billing_start).total_seconds() - eff_suspended
        )
    cost_usd = None
    if sp.hourly_rate_usd is not None:
        raw_cost = (
            sp.hourly_rate_usd
            * Decimal(str(duration))
            / _SECONDS_PER_HOUR
            * Decimal(eff_tasks)
        )
        cost_usd = round(float(raw_cost), 8)
    return (
        {
            "cost_usd": cost_usd,
            "duration_seconds": round(duration, 6),
            "hourly_rate_usd": hourly_float,
            "estimated": True,
            "is_estimate": True,
            "source": sp.source,
            "currency": currency,
            "basis": sp.basis,
            "shape_label": sp.shape_label,
            "finalized_at": None,
        },
        False,
        None,
    )


def _row_to_dict(row: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "organization_id": row["organization_id"],
        "kind": row["kind"],
        "id": row["resource_id"],
        "backend": row["backend"],
        "status": row["status"],
        "labels": json.loads(row["labels_json"] or "{}"),
        "shape": json.loads(row["shape_json"] or "{}"),
        "task_count": int(row["task_count"] or 1),
        "created_at": row["created_at"],
        "started_at": row["started_at"],
        "finished_at": row["finished_at"],
        "updated_at": row["updated_at"],
        "finalized_at": row["finalized_at"],
        "cost": json.loads(row["cost_json"] or "{}"),
    }


class CostRecordStore:
    """Durable store for resource cost snapshots (SQLite, Postgres, or memory)."""

    def __init__(
        self,
        *,
        sqlite_connect: Callable[[], Any] | None = None,
        postgres_connections: ConnectionSource | None = None,
    ) -> None:
        self._sqlite_connect = sqlite_connect
        self._postgres_connections = postgres_connections
        self._lock = threading.Lock()
        self._memory: dict[tuple[str, str, str], dict[str, Any]] = {}
        if self._sqlite_connect is not None:
            with self._sqlite_connect() as conn:
                for stmt in _SQLITE_DDL:
                    conn.execute(stmt)
        elif self._postgres_connections is not None:
            apply_migrations(
                self._postgres_connections, _PG_JOURNAL, _PG_MIGRATIONS
            )

    @classmethod
    def from_control_plane_store(cls, store: object | None) -> CostRecordStore:
        """Build a durable store attached to a SQLite or PostgreSQL control-plane store."""
        if store is None:
            return cls()
        pg_conns = getattr(store, "_connections", None)
        if pg_conns is not None:
            return cls(postgres_connections=pg_conns)
        connect = getattr(store, "connect", None)
        if callable(connect):
            return cls(sqlite_connect=connect)
        conn_factory = getattr(store, "_connection_factory", None)
        if callable(conn_factory):

            @contextmanager
            def _wrapped() -> Iterator[Any]:
                conn = conn_factory()
                try:
                    if isinstance(conn, sqlite3.Connection):
                        conn.row_factory = sqlite3.Row
                    yield conn
                    conn.commit()
                except BaseException:
                    conn.rollback()
                    raise
                finally:
                    conn.close()

            return cls(sqlite_connect=_wrapped)
        return cls()

    def get(
        self, organization_id: str, kind: ResourceKind, resource_id: str
    ) -> dict[str, Any] | None:
        if self._sqlite_connect is not None:
            with self._sqlite_connect() as conn:
                row = conn.execute(
                    "SELECT * FROM resource_cost_records "
                    "WHERE organization_id = ? AND kind = ? AND resource_id = ?",
                    (organization_id, kind, resource_id),
                ).fetchone()
                return _row_to_dict(dict(row)) if row is not None else None
        if self._postgres_connections is not None:
            with transaction(self._postgres_connections) as cur:
                cur.execute(
                    "SELECT * FROM resource_cost_records "
                    "WHERE organization_id = %s AND kind = %s AND resource_id = %s",
                    (organization_id, kind, resource_id),
                )
                row = cur.fetchone()
                return _row_to_dict(row) if row is not None else None
        with self._lock:
            existing = self._memory.get((organization_id, kind, resource_id))
            return (
                json.loads(json.dumps(existing))
                if existing is not None
                else None
            )

    def upsert(
        self,
        *,
        organization_id: str,
        kind: ResourceKind,
        resource_id: str,
        backend: str,
        status: str,
        labels: Mapping[str, str],
        shape: Mapping[str, Any],
        task_count: int,
        created_at: str,
        started_at: str | None,
        finished_at: str | None,
        updated_at: str,
        finalized_at: str | None,
        cost: Mapping[str, Any],
        override_started_at: bool = False,
    ) -> dict[str, Any]:
        """Insert or update a cost snapshot, never overwriting a finalized row."""
        labels_json = json.dumps(dict(labels), sort_keys=True)
        shape_json = json.dumps(dict(shape), sort_keys=True)
        cost_json = json.dumps(dict(cost), sort_keys=True)
        params = (
            organization_id,
            kind,
            resource_id,
            backend,
            status,
            labels_json,
            shape_json,
            max(1, int(task_count)),
            created_at,
            started_at,
            finished_at,
            updated_at,
            finalized_at,
            cost_json,
        )
        if self._sqlite_connect is not None:
            with self._sqlite_connect() as conn:
                conn.execute(
                    """INSERT INTO resource_cost_records (
                        organization_id, kind, resource_id, backend, status,
                        labels_json, shape_json, task_count, created_at,
                        started_at, finished_at, updated_at, finalized_at, cost_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (organization_id, kind, resource_id) DO UPDATE SET
                        status = excluded.status,
                        labels_json = CASE
                            WHEN excluded.labels_json != '{}' THEN excluded.labels_json
                            ELSE resource_cost_records.labels_json
                        END,
                        shape_json = CASE
                            WHEN excluded.shape_json != '{}' THEN excluded.shape_json
                            ELSE resource_cost_records.shape_json
                        END,
                        task_count = excluded.task_count,
                        started_at = CASE
                            WHEN ? AND excluded.started_at IS NOT NULL THEN excluded.started_at
                            ELSE COALESCE(resource_cost_records.started_at, excluded.started_at)
                        END,
                        finished_at = COALESCE(excluded.finished_at, resource_cost_records.finished_at),
                        updated_at = excluded.updated_at,
                        finalized_at = excluded.finalized_at,
                        cost_json = excluded.cost_json
                    WHERE resource_cost_records.finalized_at IS NULL""",
                    (*params, 1 if override_started_at else 0),
                )
            stored = self.get(organization_id, kind, resource_id)
            assert stored is not None
            return stored
        if self._postgres_connections is not None:
            with transaction(self._postgres_connections) as cur:
                cur.execute(
                    """INSERT INTO resource_cost_records (
                        organization_id, kind, resource_id, backend, status,
                        labels_json, shape_json, task_count, created_at,
                        started_at, finished_at, updated_at, finalized_at, cost_json
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (organization_id, kind, resource_id) DO UPDATE SET
                        status = EXCLUDED.status,
                        labels_json = CASE
                            WHEN EXCLUDED.labels_json != '{}' THEN EXCLUDED.labels_json
                            ELSE resource_cost_records.labels_json
                        END,
                        shape_json = CASE
                            WHEN EXCLUDED.shape_json != '{}' THEN EXCLUDED.shape_json
                            ELSE resource_cost_records.shape_json
                        END,
                        task_count = EXCLUDED.task_count,
                        started_at = CASE
                            WHEN %s AND EXCLUDED.started_at IS NOT NULL THEN EXCLUDED.started_at
                            ELSE COALESCE(resource_cost_records.started_at, EXCLUDED.started_at)
                        END,
                        finished_at = COALESCE(EXCLUDED.finished_at, resource_cost_records.finished_at),
                        updated_at = EXCLUDED.updated_at,
                        finalized_at = EXCLUDED.finalized_at,
                        cost_json = EXCLUDED.cost_json
                    WHERE resource_cost_records.finalized_at IS NULL""",
                    (*params, bool(override_started_at)),
                )
            stored = self.get(organization_id, kind, resource_id)
            assert stored is not None
            return stored
        with self._lock:
            key = (organization_id, kind, resource_id)
            existing = self._memory.get(key)
            if (
                existing is not None
                and existing.get("finalized_at") is not None
            ):
                return json.loads(json.dumps(existing))
            merged_labels = (
                dict(labels)
                if labels
                else (dict(existing["labels"]) if existing else {})
            )
            merged_shape = (
                dict(shape)
                if shape
                else (dict(existing["shape"]) if existing else {})
            )
            if override_started_at and started_at is not None:
                merged_start = started_at
            else:
                merged_start = (
                    existing["started_at"] if existing else None
                ) or started_at
            merged_end = finished_at or (
                existing["finished_at"] if existing else None
            )
            entry = {
                "organization_id": organization_id,
                "kind": kind,
                "id": resource_id,
                "backend": backend,
                "status": status,
                "labels": merged_labels,
                "shape": merged_shape,
                "task_count": max(1, int(task_count)),
                "created_at": created_at,
                "started_at": merged_start,
                "finished_at": merged_end,
                "updated_at": updated_at,
                "finalized_at": finalized_at,
                "cost": dict(cost),
            }
            self._memory[key] = entry
            return json.loads(json.dumps(entry))

    def list(self, organization_id: str) -> list[dict[str, Any]]:
        if self._sqlite_connect is not None:
            with self._sqlite_connect() as conn:
                rows = conn.execute(
                    "SELECT * FROM resource_cost_records WHERE organization_id = ?",
                    (organization_id,),
                ).fetchall()
                return [_row_to_dict(dict(r)) for r in rows]
        if self._postgres_connections is not None:
            with transaction(self._postgres_connections) as cur:
                cur.execute(
                    "SELECT * FROM resource_cost_records WHERE organization_id = %s",
                    (organization_id,),
                )
                return [_row_to_dict(r) for r in cur.fetchall()]
        with self._lock:
            return [
                json.loads(json.dumps(v))
                for (org_id, _, _), v in self._memory.items()
                if org_id == organization_id
            ]


def sandbox_cost_entry(
    record: Any,
    *,
    store: CostRecordStore,
    now: datetime,
    allow_deferred_finalization: bool = False,
) -> dict[str, Any]:
    """Compute (and persist/finalize) the cost entry for a ``SandboxRecord``."""
    org_id = record.organization_id
    existing = store.get(org_id, "sandbox", record.id)
    if existing is not None and existing.get("finalized_at") is not None:
        return existing
    existing_cost = existing["cost"] if existing is not None else None
    shape = extract_shape(getattr(record, "config", None))
    status = str(getattr(record, "status", "unknown"))
    terminal = status.lower() in _TERMINAL_SANDBOX_STATUSES

    created_dt = _parse_iso(getattr(record, "created_at", None)) or now
    started_dt = (
        _parse_iso(getattr(record, "running_at", None))
        or _parse_iso(getattr(record, "provisioning_at", None))
        or (
            _parse_iso(existing["started_at"])
            if existing and existing.get("started_at")
            else None
        )
    )
    finished_dt = (
        _parse_iso(getattr(record, "terminated_at", None))
        or _parse_iso(getattr(record, "destroyed_at", None))
        or _parse_iso(getattr(record, "failed_at", None))
    )
    updated_dt = (
        finished_dt
        or _parse_iso(getattr(record, "last_provider_observed_at", None))
        or started_dt
        or created_dt
    )

    live_rate: Decimal | None = None
    pricing_source = getattr(record, "pricing_source", "bundled")
    if (
        isinstance(pricing_source, str)
        and pricing_source != "bundled"
        and not _is_iso_date_string(pricing_source)
    ):
        try:
            live_rate = Decimal(str(getattr(record, "hourly_rate_usd", "0")))
        except Exception:
            live_rate = None

    cost, should_finalize, resolved_end = compute_resource_cost(
        kind="sandbox",
        backend=str(getattr(record, "backend", "")),
        shape=shape,
        terminal=terminal,
        created_at=created_dt,
        started_at=started_dt,
        finished_at=finished_dt,
        now=now,
        suspended_secs=float(getattr(record, "suspended_secs", 0.0) or 0.0),
        currency=str(getattr(record, "currency", "USD") or "USD"),
        live_hourly_rate_usd=live_rate,
        existing_finalized_cost=existing_cost,
        allow_deferred_finalization=allow_deferred_finalization,
    )
    finalized_at = (
        cost.get("finalized_at")
        if should_finalize
        else (existing["finalized_at"] if existing else None)
    )
    return store.upsert(
        organization_id=org_id,
        kind="sandbox",
        resource_id=record.id,
        backend=str(getattr(record, "backend", "")),
        status=status,
        labels=dict(getattr(record, "labels", None) or {}),
        shape=shape,
        task_count=1,
        created_at=_format_iso(created_dt),
        started_at=_format_iso(started_dt) if started_dt is not None else None,
        finished_at=_format_iso(resolved_end)
        if resolved_end is not None
        else (_format_iso(finished_dt) if finished_dt is not None else None),
        updated_at=_format_iso(
            max(updated_dt, resolved_end) if resolved_end else updated_dt
        ),
        finalized_at=finalized_at,
        cost=cost,
    )


def job_cost_entry(
    record: Any,
    *,
    store: CostRecordStore,
    now: datetime,
    spec_shape: Mapping[str, Any] | None = None,
    task_count: int | None = None,
    allow_deferred_finalization: bool = False,
) -> dict[str, Any]:
    """Compute (and persist/finalize) the cost entry for a ``HostedJob``."""
    org_id = record.organization_id
    existing = store.get(org_id, "job", record.id)
    if existing is not None and existing.get("finalized_at") is not None:
        return existing
    existing_cost = existing["cost"] if existing is not None else None

    if spec_shape is not None:
        shape = dict(spec_shape)
    elif getattr(record, "machine_shape", None):
        shape = dict(record.machine_shape)
    elif existing is not None and existing.get("shape"):
        shape = dict(existing["shape"])
    else:
        shape = {}

    phase_val = getattr(
        getattr(record, "phase", None),
        "value",
        str(getattr(record, "phase", "")),
    )
    state_val = getattr(record, "state", None)
    status = str(state_val or phase_val or "unknown")
    terminal = phase_val == "terminal" or status.lower() in _TERMINAL_JOB_STATES

    result = getattr(record, "terminal_result", None)
    result_dict = result if isinstance(result, Mapping) else {}
    tasks_obj = result_dict.get("tasks")
    if task_count is not None:
        eff_tasks = max(1, int(task_count))
    elif isinstance(tasks_obj, Mapping) and isinstance(
        tasks_obj.get("count"), int
    ):
        eff_tasks = max(1, int(tasks_obj["count"]))
    elif existing is not None:
        eff_tasks = max(1, int(existing.get("task_count", 1)))
    else:
        eff_tasks = 1

    created_iso = _epoch_to_iso(getattr(record, "created_at", None))
    created_dt = _parse_iso(created_iso) or (
        _parse_iso(existing["created_at"])
        if existing and existing.get("created_at")
        else now
    )
    authoritative_started_dt = _parse_iso(
        result_dict.get("started_at")
    ) or _parse_iso(getattr(record, "started_at", None))
    started_dt = authoritative_started_dt or (
        _parse_iso(existing["started_at"])
        if existing and existing.get("started_at")
        else None
    )
    if started_dt is None and status.lower() == "running":
        started_dt = (
            _parse_iso(_epoch_to_iso(getattr(record, "updated_at", None)))
            or now
        )
    finished_dt = _parse_iso(result_dict.get("finished_at"))
    updated_iso = _epoch_to_iso(getattr(record, "updated_at", None))
    updated_dt = (
        _parse_iso(updated_iso) or finished_dt or started_dt or created_dt
    )

    backend = str(getattr(getattr(record, "binding", None), "backend", ""))
    labels = dict(getattr(record, "labels", None) or {})
    if not labels and existing is not None:
        labels = dict(existing.get("labels") or {})

    # If the job was submitted before shape was recorded and carries a persisted
    # hourly_rate_usd string, pass it as a fallback only when shape is empty.
    live_rate: Decimal | None = None
    if not shape and getattr(record, "hourly_rate_usd", None) is not None:
        try:
            live_rate = Decimal(str(record.hourly_rate_usd))
        except Exception:
            live_rate = None

    cost, should_finalize, resolved_end = compute_resource_cost(
        kind="job",
        backend=backend,
        shape=shape or {"cpu": 1.0, "memory_mb": 1024},
        terminal=terminal,
        created_at=created_dt,
        started_at=started_dt,
        finished_at=finished_dt,
        now=now,
        task_count=eff_tasks,
        live_hourly_rate_usd=live_rate,
        existing_finalized_cost=existing_cost,
        allow_deferred_finalization=allow_deferred_finalization,
    )
    finalized_at = (
        cost.get("finalized_at")
        if should_finalize
        else (existing["finalized_at"] if existing else None)
    )
    return store.upsert(
        organization_id=org_id,
        kind="job",
        resource_id=record.id,
        backend=backend,
        status=status,
        labels=labels,
        shape=shape,
        task_count=eff_tasks,
        created_at=_format_iso(created_dt),
        started_at=_format_iso(started_dt) if started_dt is not None else None,
        finished_at=_format_iso(resolved_end)
        if resolved_end is not None
        else (_format_iso(finished_dt) if finished_dt is not None else None),
        updated_at=_format_iso(
            max(updated_dt, resolved_end) if resolved_end else updated_dt
        ),
        finalized_at=finalized_at,
        cost=cost,
        override_started_at=authoritative_started_dt is not None,
    )


def encode_cost_cursor(updated_at: str, kind: str, resource_id: str) -> str:
    raw = json.dumps(
        {"u": updated_at, "k": kind, "i": resource_id},
        separators=(",", ":"),
    ).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_cost_cursor(cursor: str) -> tuple[str, str, str]:
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded))
        if (
            not isinstance(payload, dict)
            or set(payload.keys()) != {"u", "k", "i"}
            or not all(
                isinstance(payload[k], str) and payload[k]
                for k in ("u", "k", "i")
            )
            or payload["k"] not in ("sandbox", "job")
        ):
            raise ValueError("Invalid cursor")
        return payload["u"], payload["k"], payload["i"]
    except Exception as exc:
        raise ValueError("Invalid pagination cursor") from exc


def query_costs(
    *,
    organization_id: str,
    store: CostRecordStore,
    sandboxes: Iterable[Any],
    jobs: Iterable[Any],
    now: datetime,
    owner: str | None = None,
    pipeline: str | None = None,
    run_id: str | None = None,
    workload_id: str | None = None,
    project: str | None = None,
    stage: str | None = None,
    backend: str | None = None,
    kind: str | None = None,
    status: str | None = None,
    active_only: bool = False,
    since: str | None = None,
    until: str | None = None,
    updated_after: str | None = None,
    finalized_after: str | None = None,
    include_items: bool = True,
    limit: int = DEFAULT_COST_LIMIT,
    cursor: str | None = None,
) -> dict[str, Any]:
    """Aggregate and paginate authoritative compute costs for one organization."""
    since_dt = _parse_iso(since) if since is not None else None
    until_dt = _parse_iso(until) if until is not None else None
    updated_after_dt = (
        _parse_iso(updated_after) if updated_after is not None else None
    )
    finalized_after_dt = (
        _parse_iso(finalized_after) if finalized_after is not None else None
    )
    if since is not None and since_dt is None:
        raise ValueError("Invalid 'since' timestamp")
    if until is not None and until_dt is None:
        raise ValueError("Invalid 'until' timestamp")
    if updated_after is not None and updated_after_dt is None:
        raise ValueError("Invalid 'updated_after' timestamp")
    if finalized_after is not None and finalized_after_dt is None:
        raise ValueError("Invalid 'finalized_after' timestamp")

    cursor_key = decode_cost_cursor(cursor) if cursor is not None else None

    merged: dict[tuple[str, str], dict[str, Any]] = {}
    for persisted in store.list(organization_id):
        merged[(persisted["kind"], persisted["id"])] = persisted
    for sb in sandboxes:
        entry = sandbox_cost_entry(sb, store=store, now=now)
        merged[("sandbox", entry["id"])] = entry
    for job in jobs:
        entry = job_cost_entry(job, store=store, now=now)
        merged[("job", entry["id"])] = entry

    label_filters = {
        "owner": owner,
        "pipeline": pipeline,
        "run_id": run_id,
        "workload_id": workload_id,
        "project": project,
        "stage": stage,
    }

    matched: list[dict[str, Any]] = []
    for entry in merged.values():
        if kind is not None and entry["kind"] != kind:
            continue
        if (
            backend is not None
            and entry["backend"].lower() != backend.strip().lower()
        ):
            continue
        if (
            status is not None
            and entry["status"].lower() != status.strip().lower()
        ):
            continue
        if active_only and (
            entry["finalized_at"] is not None
            or entry["status"].lower() in _TERMINAL_SANDBOX_STATUSES
            or entry["status"].lower() in _TERMINAL_JOB_STATES
        ):
            continue
        labels = entry.get("labels") or {}
        if any(
            val is not None and labels.get(key) != val
            for key, val in label_filters.items()
        ):
            continue

        entry_updated = _parse_iso(entry["updated_at"]) or now
        if updated_after_dt is not None and entry_updated <= updated_after_dt:
            continue
        if finalized_after_dt is not None:
            entry_finalized = _parse_iso(entry["finalized_at"])
            if entry_finalized is None or entry_finalized <= finalized_after_dt:
                continue

        if since_dt is not None or until_dt is not None:
            start_dt = (
                _parse_iso(entry["started_at"])
                or _parse_iso(entry["created_at"])
                or now
            )
            end_dt = _parse_iso(entry["finished_at"]) or now
            if since_dt is not None and end_dt < since_dt:
                continue
            if until_dt is not None and start_dt > until_dt:
                continue

        matched.append(entry)

    total_cost = _ZERO
    finalized_cost = _ZERO
    estimated_cost = _ZERO
    unpriced_count = 0
    unpriced_by_shape: dict[str, int] = defaultdict(int)
    unpriced_jobs: list[dict[str, str]] = []
    unpriced_truncated = False

    matched.sort(key=lambda e: (e["updated_at"], e["kind"], e["id"]))
    for entry in matched:
        cost = entry["cost"]
        cval = cost.get("cost_usd")
        if cval is None:
            unpriced_count += 1
            slabel = str(
                cost.get("shape_label")
                or build_shape_label(entry.get("shape") or {})
            )
            unpriced_by_shape[slabel] += 1
            if unpriced_by_shape[slabel] <= MAX_UNPRICED_PER_SHAPE:
                unpriced_jobs.append(
                    {
                        "id": entry["id"],
                        "kind": entry["kind"],
                        "shape_label": slabel,
                    }
                )
            else:
                unpriced_truncated = True
        else:
            dec = Decimal(str(cval))
            total_cost += dec
            if cost.get("finalized_at") is not None:
                finalized_cost += dec
            else:
                estimated_cost += dec

    paged_source = matched
    if cursor_key is not None:
        paged_source = [
            e
            for e in matched
            if (e["updated_at"], e["kind"], e["id"]) > cursor_key
        ]
    clamped_limit = max(1, min(int(limit), MAX_COST_LIMIT))
    has_more = len(paged_source) > clamped_limit
    page = paged_source[:clamped_limit]
    next_cursor = (
        encode_cost_cursor(
            page[-1]["updated_at"], page[-1]["kind"], page[-1]["id"]
        )
        if has_more and page
        else None
    )

    items = (
        [
            {
                "id": e["id"],
                "kind": e["kind"],
                "backend": e["backend"],
                "status": e["status"],
                "labels": e["labels"],
                "shape": e["shape"],
                "started_at": e["started_at"],
                "finished_at": e["finished_at"],
                "updated_at": e["updated_at"],
                "cost": e["cost"],
            }
            for e in page
        ]
        if include_items
        else []
    )
    return {
        "total_cost_usd": round(float(total_cost), 8),
        "finalized_cost_usd": round(float(finalized_cost), 8),
        "estimated_running_cost_usd": round(float(estimated_cost), 8),
        "currency": "USD",
        "unpriced_count": unpriced_count,
        "unpriced_jobs": unpriced_jobs,
        "unpriced_shapes_truncated": unpriced_truncated,
        "items": items,
        "next_cursor": next_cursor,
        "has_more": has_more,
    }
