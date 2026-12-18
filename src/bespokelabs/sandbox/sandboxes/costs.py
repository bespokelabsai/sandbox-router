"""Cost summaries and sandbox detail shaping shared by every store.

A store supplies the stored rows; proration, grouping and the shape of the
result are decided here, so SQLite and PostgreSQL cannot drift apart.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any

from .models import CostSummary, SandboxRecord


def validate_cost_grouping(group_by: str) -> None:
    if group_by not in {"sandbox", "backend", "day"}:
        raise ValueError("group_by must be sandbox, backend, or day")


def summarize_cost_rows(
    rows: Iterable[Mapping[str, Any]],
    lifecycle_rows: Iterable[Mapping[str, Any]],
    group_by: str,
    *,
    start_at: datetime | None,
    end_at: datetime | None,
) -> list[CostSummary]:
    """Total usage and lifecycle ledger rows per sandbox, backend or day.

    *rows* are legacy usage events already bounded by the query. A lifecycle
    entry covers an interval, so only its overlap with ``[start_at, end_at)``
    is counted, with its cost prorated.
    """
    bounded_lifecycle_rows: list[dict[str, str]] = []
    for source in lifecycle_rows:
        row = dict(source)
        quantity = Decimal(row["quantity"])
        created_at = datetime.fromisoformat(row["created_at"])
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=timezone.utc)
        else:
            created_at = created_at.astimezone(timezone.utc)
        if quantity > 0:
            interval_end = created_at + timedelta(
                microseconds=int(quantity * Decimal(1_000_000))
            )
            overlap_start = max(
                value for value in (created_at, start_at) if value is not None
            )
            overlap_end = min(
                value for value in (interval_end, end_at) if value is not None
            )
            if overlap_start >= overlap_end:
                continue
            overlap_seconds = Decimal(
                str((overlap_end - overlap_start).total_seconds())
            )
            ratio = overlap_seconds / quantity
            row["created_at"] = overlap_start.isoformat()
            row["quantity"] = str(overlap_seconds)
            row["provider_cost_usd"] = str(
                Decimal(row["provider_cost_usd"]) * ratio
            )
            row["customer_cost_usd"] = str(
                Decimal(row["customer_cost_usd"]) * ratio
            )
        elif (start_at is not None and created_at < start_at) or (
            end_at is not None and created_at >= end_at
        ):
            continue
        bounded_lifecycle_rows.append(row)

    totals: dict[str, list[Decimal]] = {}
    for row in [*rows, *bounded_lifecycle_rows]:
        if group_by == "sandbox":
            key = row["sandbox_id"]
        elif group_by == "backend":
            key = row["backend"]
        else:
            key = row["created_at"][:10]
        values = totals.setdefault(key, [Decimal(0), Decimal(0), Decimal(0)])
        values[0] += Decimal(row["quantity"])
        values[1] += Decimal(row["provider_cost_usd"])
        values[2] += Decimal(row["customer_cost_usd"])
    return [
        CostSummary(
            key=key,
            runtime_seconds=values[0],
            provider_cost_usd=values[1],
            customer_cost_usd=values[2],
        )
        for key, values in sorted(totals.items())
    ]


def sandbox_detail_from_rows(
    sandbox: SandboxRecord,
    attempts: Iterable[Mapping[str, Any]],
    executions: Iterable[Mapping[str, Any]],
    cost: Mapping[str, Any] | None,
    observations: Iterable[Mapping[str, Any]],
) -> dict:
    """Shape a sandbox's operational history from its stored rows."""

    def decoded(value: str | None) -> dict | None:
        if not value:
            return None
        try:
            result = json.loads(value)
        except json.JSONDecodeError:
            return {"message": "Sandbox operation failed."}
        return result if isinstance(result, dict) else None

    return {
        "sandbox": sandbox,
        "attempts": [
            {
                **{key: row[key] for key in row.keys() if key != "error_json"},
                "error": decoded(row["error_json"]),
            }
            for row in attempts
        ],
        "executions": [
            {
                **{
                    key: row[key]
                    for key in row.keys()
                    if key not in {"response_json", "error"}
                },
                "response": decoded(row["response_json"]),
                "error": decoded(row["error"]),
            }
            for row in executions
        ],
        "cost": dict(cost) if cost else None,
        "provider_observations": [
            {**dict(row), "missing": bool(row["missing"])}
            for row in observations
        ],
    }
