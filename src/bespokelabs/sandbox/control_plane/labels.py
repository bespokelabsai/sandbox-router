"""Validation for caller-supplied sandbox labels and label selectors."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping

MAX_LABELS = 64
MAX_LABEL_KEY_LENGTH = 63
MAX_LABEL_VALUE_LENGTH = 255

# No ':' in a key, so ``key:value`` selectors split unambiguously.
_LABEL_KEY = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9_./-]{0,61}[A-Za-z0-9])?$")
_LABEL_VALUE = re.compile(r"^[A-Za-z0-9_.:/@=+ -]*$")

RESERVED_LABEL_PREFIXES: tuple[str, ...] = ("bespokelabs.sandbox/",)
RESERVED_LABEL_KEYS: frozenset[str] = frozenset(
    {
        "bespokelabs.ai/organization-id",
        "organization_id",
    }
)


def is_reserved_label_key(key: str) -> bool:
    """Return whether *key* is reserved for system ownership or provenance."""
    lowered = key.lower()
    return lowered in RESERVED_LABEL_KEYS or any(
        lowered.startswith(prefix) for prefix in RESERVED_LABEL_PREFIXES
    )


def validate_labels(
    labels: Mapping[str, str] | None, *, allow_reserved: bool = False
) -> dict[str, str]:
    """Return a copy of valid labels or raise ``ValueError``.

    Reserved system label keys are rejected by default (for sandbox creation)
    and allowed when ``allow_reserved=True`` (for read/terminate selectors
    matching legacy records).
    """
    if labels is None:
        return {}
    if not isinstance(labels, Mapping):
        raise ValueError("labels must be an object of string keys and values")
    if len(labels) > MAX_LABELS:
        raise ValueError(f"at most {MAX_LABELS} labels are allowed")
    for key, value in labels.items():
        if not isinstance(key, str) or not _LABEL_KEY.fullmatch(key):
            raise ValueError(
                "label keys must be 1 to 63 letters, digits, '_', '.', '/' "
                "or '-', starting and ending with a letter or digit"
            )
        if not allow_reserved and is_reserved_label_key(key):
            raise ValueError(f"label key {key!r} is reserved")
        if (
            not isinstance(value, str)
            or len(value) > MAX_LABEL_VALUE_LENGTH
            or not _LABEL_VALUE.fullmatch(value)
        ):
            raise ValueError(
                "label values must be at most 255 letters, digits, spaces or "
                "any of '_.:/@=+-'"
            )
    return dict(labels)


def parse_label_selector(
    items: Iterable[str] | None, *, allow_reserved: bool = True
) -> dict[str, str]:
    """Parse repeated ``key:value`` filters into labels that must all match."""
    selector: dict[str, str] = {}
    for item in items or ():
        key, separator, value = item.partition(":")
        if not separator:
            raise ValueError("label filters must be written as key:value")
        if selector.get(key, value) != value:
            raise ValueError("label filters name the same key twice")
        selector[key] = value
    return validate_labels(selector, allow_reserved=allow_reserved)


def labels_match(
    labels: Mapping[str, str], selector: Mapping[str, str]
) -> bool:
    """Return whether *labels* carry every key and value of *selector*."""
    return all(labels.get(key) == value for key, value in selector.items())
