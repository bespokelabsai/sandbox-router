"""Organization policy rules shared by every store.

A store supplies the rows and the two numbers that need a query (the count of
active sandboxes and the spend in a window); the decisions are made here, so
SQLite and PostgreSQL cannot drift apart.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Mapping
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any

from .errors import PolicyDeniedError
from .models import OrganizationPolicy

#: Maximum value for signed 32-bit INTEGER policy count columns (PostgreSQL).
MAX_POLICY_COUNT = 2_147_483_647


def policy_from_row(row: Mapping[str, Any]) -> OrganizationPolicy:
    """Build a policy from an ``organization_policies`` row of any store."""
    keys = set(row.keys())
    return OrganizationPolicy(
        organization_id=row["organization_id"],
        max_concurrent_sandboxes=row["max_concurrent_sandboxes"],
        hourly_spend_limit_usd=row["hourly_spend_limit_usd"],
        daily_spend_limit_usd=row["daily_spend_limit_usd"],
        allowed_backends=(
            tuple(json.loads(row["allowed_backends_json"]))
            if row["allowed_backends_json"] is not None
            else None
        ),
        allowed_gpu_types=(
            tuple(json.loads(row["allowed_gpu_types_json"]))
            if row["allowed_gpu_types_json"] is not None
            else None
        ),
        max_sandbox_lifetime_secs=row["max_sandbox_lifetime_secs"],
        create_approval_mode=(
            row["create_approval_mode"]
            if "create_approval_mode" in keys
            else "ignored"
        ),
        version=row["version"],
        updated_at=row["updated_at"],
        updated_by_api_key_id=row["updated_by_api_key_id"],
        max_concurrent_jobs=(
            row["max_concurrent_jobs"]
            if "max_concurrent_jobs" in keys
            else None
        ),
        max_concurrent_job_gpus=(
            row["max_concurrent_job_gpus"]
            if "max_concurrent_job_gpus" in keys
            else None
        ),
        max_job_spend_hourly_usd=(
            row["max_job_spend_hourly_usd"]
            if "max_job_spend_hourly_usd" in keys
            else None
        ),
        max_job_spend_daily_usd=(
            row["max_job_spend_daily_usd"]
            if "max_job_spend_daily_usd" in keys
            else None
        ),
    )


def normalized_policy_values(
    values: Iterable[str] | None,
) -> tuple[str, ...] | None:
    """Sort and deduplicate an allow-list; ``None`` means unrestricted."""
    return tuple(sorted(set(values))) if values is not None else None


def spend_window_starts(timestamp: str) -> tuple[datetime, datetime, datetime]:
    """Return ``(when, start of the last hour, start of the UTC day)``."""
    when = datetime.fromisoformat(timestamp).astimezone(timezone.utc)
    return (
        when,
        when - timedelta(hours=1),
        when.replace(hour=0, minute=0, second=0, microsecond=0),
    )


def sum_amounts(amounts: Iterable[str]) -> Decimal:
    """Add decimal strings exactly."""
    return sum((Decimal(amount) for amount in amounts), Decimal(0))


def policy_violation(
    policy: OrganizationPolicy,
    *,
    backend: str,
    gpu: object,
    requested_timeout_secs: object,
    timestamp: str,
    count_active: Callable[[], int],
    spend_between: Callable[[str, str], Decimal],
) -> PolicyDeniedError | None:
    """Return why a creation is denied, or ``None`` when it is allowed.

    ``count_active`` and ``spend_between(start, end)`` are called only when
    the policy sets the matching limit, in the caller's transaction.
    """
    if policy.allowed_backends is not None and backend not in set(
        policy.allowed_backends
    ):
        return PolicyDeniedError(
            f"Backend {backend} is not allowed by organization policy.",
            policy="allowed_backends",
            current=backend,
            limit=",".join(policy.allowed_backends),
        )
    if (
        gpu is not None
        and policy.allowed_gpu_types is not None
        and str(gpu) not in set(policy.allowed_gpu_types)
    ):
        return PolicyDeniedError(
            f"GPU type {gpu} is not allowed by organization policy.",
            policy="allowed_gpu_types",
            current=str(gpu),
            limit=",".join(policy.allowed_gpu_types),
        )
    if policy.max_sandbox_lifetime_secs is not None:
        if requested_timeout_secs is None:
            return PolicyDeniedError(
                "A sandbox lifetime is required by organization policy.",
                policy="max_sandbox_lifetime_secs",
                limit=policy.max_sandbox_lifetime_secs,
            )
        if int(requested_timeout_secs) > policy.max_sandbox_lifetime_secs:
            return PolicyDeniedError(
                "Requested sandbox lifetime exceeds organization policy.",
                policy="max_sandbox_lifetime_secs",
                current=int(requested_timeout_secs),
                limit=policy.max_sandbox_lifetime_secs,
            )
    if policy.max_concurrent_sandboxes is not None:
        active = count_active()
        if active >= policy.max_concurrent_sandboxes:
            return PolicyDeniedError(
                "Concurrent sandbox limit has been reached.",
                policy="max_concurrent_sandboxes",
                current=active,
                limit=policy.max_concurrent_sandboxes,
                code="org_concurrency_limit_exceeded",
                retryable=True,
                status_code=429,
            )
    when, hour_start, day_start = spend_window_starts(timestamp)
    spend_windows = (
        ("hourly_spend_limit_usd", policy.hourly_spend_limit_usd, hour_start),
        ("daily_spend_limit_usd", policy.daily_spend_limit_usd, day_start),
    )
    for name, limit_value, start in spend_windows:
        if limit_value is None:
            continue
        current = spend_between(start.isoformat(), when.isoformat())
        if current >= Decimal(limit_value):
            return PolicyDeniedError(
                f"{name.replace('_', ' ').capitalize()} has been reached.",
                policy=name,
                current=str(current),
                limit=limit_value,
            )
    return None
