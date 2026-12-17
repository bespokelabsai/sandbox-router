"""Deterministic normalization for portable sandbox label values and names."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping

# Daytona and Kubernetes label values: empty or 1-63 ASCII chars of
# [A-Za-z0-9._-] starting and ending with an ASCII alphanumeric character.
ALNUM_EDGE_LABEL_VALUE_PATTERN = (
    r"^([A-Za-z0-9]([A-Za-z0-9._-]{0,61}[A-Za-z0-9])?)?$"
)
# Modal tag values: 0-63 ASCII chars of [A-Za-z0-9._-].
MODAL_LABEL_VALUE_PATTERN = r"^[A-Za-z0-9._-]{0,63}$"

DAYTONA_MAX_LABEL_VALUE_LENGTH = 63
DAYTONA_MAX_NAME_LENGTH = 63
MODAL_MAX_LABEL_VALUE_LENGTH = 63
# Modal sandbox names must be strictly shorter than 64 characters.
MODAL_MAX_NAME_LENGTH = 63
MODAL_MAX_LABELS = 10

_DEFAULT_HASH_LENGTH = 8
_MULTI_DASH_RE = re.compile(r"-{2,}")
_EDGE_PUNCT = "-_."


def _short_hash(value: str, length: int) -> str:
    return hashlib.sha256(
        value.encode("utf-8", errors="surrogatepass")
    ).hexdigest()[:length]


def _is_ascii_alnum(ch: str) -> bool:
    return ch.isascii() and ch.isalnum()


def normalize_provider_value(
    value: str,
    *,
    max_length: int,
    allowed_chars: str = "A-Za-z0-9._-",
    require_alnum_edges: bool = False,
    lowercase: bool = False,
    allow_empty: bool = True,
    hash_length: int = _DEFAULT_HASH_LENGTH,
) -> str:
    """Normalize *value* to fit a provider's character and length rules.

    Already-valid values are returned unchanged.  Whenever *value* must be
    sanitized, lowercased, edge-trimmed, or shortened (or is empty when
    ``allow_empty`` is ``False``), a deterministic ``-<sha256[:hash_length]>``
    suffix derived from the raw UTF-8 bytes of *value* is appended so distinct
    raw inputs that share a prefix or sanitize to the same text produce
    distinct stored values.  Because the output is already valid, calling this
    function again on its own result returns it unchanged.
    """
    if value == "":
        if allow_empty:
            return ""
        return _short_hash(value, min(hash_length, max_length))

    full_re = re.compile(rf"^[{allowed_chars}]+$")
    case_ok = (not lowercase) or (value == value.lower())
    edges_ok = (not require_alnum_edges) or (
        _is_ascii_alnum(value[0]) and _is_ascii_alnum(value[-1])
    )
    if (
        len(value) <= max_length
        and case_ok
        and edges_ok
        and full_re.fullmatch(value) is not None
    ):
        return value

    digest = _short_hash(value, hash_length)
    if max_length <= len(digest):
        return digest[:max_length]

    cleaned = value.lower() if lowercase else value
    cleaned = re.sub(rf"[^{allowed_chars}]+", "-", cleaned)
    cleaned = _MULTI_DASH_RE.sub("-", cleaned)
    cleaned = cleaned.strip(_EDGE_PUNCT)

    prefix_budget = max_length - len(digest) - 1
    if prefix_budget <= 0:
        return digest

    prefix = cleaned[:prefix_budget].rstrip(_EDGE_PUNCT)
    if not prefix:
        return digest
    return f"{prefix}-{digest}"


def normalize_label_values(
    labels: Mapping[str, str],
    *,
    max_length: int,
    allowed_chars: str = "A-Za-z0-9._-",
    require_alnum_edges: bool = False,
) -> dict[str, str]:
    """Return a copy of *labels* with each value normalized deterministically."""
    return {
        str(key): normalize_provider_value(
            str(value),
            max_length=max_length,
            allowed_chars=allowed_chars,
            require_alnum_edges=require_alnum_edges,
            allow_empty=True,
        )
        for key, value in labels.items()
    }
