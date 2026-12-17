"""Shared cursor encoding and response models for usage change listings.

This module depends only on the standard library and Pydantic so it stays safe
for the lean core ``bespokelabs-sandbox`` package as well as server modules.
"""

from __future__ import annotations

import base64
import json
import re
from typing import Literal

from pydantic import BaseModel, Field

DEFAULT_USAGE_LIMIT = 100
MAX_USAGE_LIMIT = 500
MAX_CHANGE_SEQ = (1 << 63) - 1
_CURSOR_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{1,256}")
_CURSOR_ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,255}")


def encode_usage_cursor(seq: int, item_id: str) -> str:
    """Encode a ``(change_seq, id)`` keyset cursor as unpadded base64url JSON."""
    raw = json.dumps(
        {"seq": int(seq), "id": item_id},
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_usage_cursor(cursor: str) -> tuple[int, str]:
    """Decode and strictly validate an opaque ``(change_seq, id)`` cursor."""
    if not isinstance(cursor, str) or not _CURSOR_TOKEN_RE.fullmatch(cursor):
        raise ValueError("Invalid pagination cursor")
    try:
        padded = cursor + "=" * (-len(cursor) % 4)

        def reject_constant(_: str) -> None:
            raise ValueError("Non-finite JSON number")

        payload = json.loads(
            base64.urlsafe_b64decode(padded),
            parse_constant=reject_constant,
        )
        if (
            not isinstance(payload, dict)
            or set(payload.keys()) != {"seq", "id"}
            or type(payload["seq"]) is not int
            or not 0 <= payload["seq"] <= MAX_CHANGE_SEQ
            or not isinstance(payload["id"], str)
            or not _CURSOR_ID_RE.fullmatch(payload["id"])
        ):
            raise ValueError("Invalid pagination cursor")
        decoded = (payload["seq"], payload["id"])
        if encode_usage_cursor(decoded[0], decoded[1]) != cursor:
            raise ValueError("Invalid pagination cursor")
        return decoded
    except Exception:
        raise ValueError("Invalid pagination cursor") from None


def validate_usage_list_args(
    *, limit: int, cursor: tuple[int, str] | None
) -> tuple[int, tuple[int, str] | None]:
    """Validate pagination arguments shared by SQLite and PostgreSQL stores."""
    if (
        isinstance(limit, bool)
        or not isinstance(limit, int)
        or not 1 <= limit <= MAX_USAGE_LIMIT
    ):
        raise ValueError(
            f"List limit must be an integer between 1 and {MAX_USAGE_LIMIT}"
        )
    if cursor is None:
        return limit, None
    if (
        not isinstance(cursor, tuple)
        or len(cursor) != 2
        or type(cursor[0]) is not int
        or not 0 <= cursor[0] <= MAX_CHANGE_SEQ
        or not isinstance(cursor[1], str)
        or not 1 <= len(cursor[1]) <= 255
    ):
        raise ValueError("Invalid pagination cursor")
    return limit, (cursor[0], cursor[1])


class MachineShape(BaseModel):
    """Requested compute shape for a sandbox or job, when recorded."""

    cpu: float | None = None
    memory_mb: int | None = None
    gpu: str | None = None
    gpu_count: int | None = None


class UsageChangeItem(BaseModel):
    """One sandbox or hosted-job snapshot in a monotonic change listing."""

    id: str
    kind: Literal["sandbox", "job"]
    organization_id: str
    owner_ref: str | None = None
    approval_id: str | None = None
    labels: dict[str, str] = Field(default_factory=dict)
    backend: str
    region: str | None = None
    machine_shape: MachineShape = Field(default_factory=MachineShape)
    task_count: int = 1
    created_at: str | None = None
    started_at: str | None = None
    ended_at: str | None = None
    updated_at: str | None = None
    state: str | None = None
    final_state: str | None = None
    reason: str | None = None
    running_secs: float | None = None
    suspended_secs: float | None = None
    estimated_cost_usd: str | None = None
    version: int
    change_seq: int


class UsageChangePage(BaseModel):
    """Cursor-paginated page of usage change records."""

    items: list[UsageChangeItem]
    next_cursor: str | None = None
    has_more: bool
