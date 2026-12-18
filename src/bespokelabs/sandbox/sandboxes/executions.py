"""Execution replay and agent-usage rules shared by every store.

A store supplies the stored ``executions`` or ``agent_usage`` row; what a
repeated idempotency key may return is decided here, so SQLite and PostgreSQL
cannot drift apart.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from typing import Any

from .agent_usage import add_agent_usage, empty_agent_summary
from .errors import ConflictError


def replay_claimed_execution(
    row: Mapping[str, Any], request_fingerprint: str | None
) -> dict:
    """Return the saved response for a key that was already claimed.

    Raises ``ConflictError`` unless the earlier request was the same one and
    it completed.
    """
    if row["request_fingerprint"] is None:
        raise ConflictError(
            "execution has no request fingerprint; the prior payload "
            "cannot be verified and this key will not rerun it"
        ) from None
    if row["request_fingerprint"] != request_fingerprint:
        raise ConflictError(
            "idempotency key was used for a different request"
        ) from None
    if row["status"] == "completed":
        return json.loads(row["response_json"])
    detail = row["error"] or "execution is already in progress"
    raise ConflictError(detail) from None


def replay_cached_execution(
    row: Mapping[str, Any] | None, fingerprint: str, *, agent: bool
) -> dict | None:
    """Return a completed execution's response, or ``None`` if never run."""
    if row is None:
        return None
    if not agent and row["request_fingerprint"] is None:
        raise ConflictError(
            "execution has no request fingerprint; the prior payload "
            "cannot be verified and this key will not rerun it"
        )
    if row["request_fingerprint"] != fingerprint:
        raise ConflictError(
            "idempotency key was used for a different request"
        ) from None
    if row["status"] != "completed":
        if not agent:
            raise ConflictError(
                row["error"] or "execution is already in progress"
            ) from None
        kind = "agent execution"
        raise ConflictError(
            f"{kind} has no saved result (in progress, interrupted, "
            "or failed); this key will not rerun it. Inspect the sandbox "
            "and verify the prior run has stopped before deliberately "
            "submitting a new request with a new idempotency key"
        )
    return json.loads(row["response_json"])


def agent_run_from_row(row: Mapping[str, Any]) -> dict:
    """Build one agent run from an ``agent_usage`` row joined to its backend."""
    return {
        "execution_id": row["execution_id"],
        "sandbox_id": row["sandbox_id"],
        "backend": row["backend"],
        "created_at": row["created_at"],
        **json.loads(row["usage_json"]),
    }


def validate_agent_grouping(group_by: str) -> None:
    if group_by not in {"sandbox", "backend", "day"}:
        raise ValueError("group_by must be sandbox, backend, or day")


def summarize_agent_runs(
    runs: Iterable[dict], group_by: str
) -> dict[str, dict]:
    """Total agent usage per sandbox, backend or UTC day."""
    validate_agent_grouping(group_by)
    totals: dict[str, dict] = {}
    for run in runs:
        key = (
            run["sandbox_id"]
            if group_by == "sandbox"
            else run["backend"]
            if group_by == "backend"
            else run["created_at"][:10]
        )
        add_agent_usage(totals.setdefault(key, empty_agent_summary()), run)
    return totals
