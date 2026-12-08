"""Signed provenance metadata for fencing provider resources against ambiguity.

Control-plane created sandboxes stamp a compact HMAC-SHA256 provenance tag over
``(organization_id, backend, sandbox_id, incarnation_id)``. During orphan
discovery, only resources bearing a valid signature for the expected tenant and
backend can be classified as ``response_loss`` or ``verified_orphan``; anything
missing provenance, carrying an invalid signature, or matched only by name
prefix is quarantined for operator review rather than auto-deleted or adopted.
"""

from __future__ import annotations

import hashlib
import hmac
import json

SANDBOX_ID_LABEL = "bespokelabs.sandbox/sandbox-id"
INCARNATION_ID_LABEL = "bespokelabs.sandbox/incarnation-id"
PROVENANCE_LABEL = "bespokelabs.sandbox/provenance"

# 128-bit truncated HMAC-SHA256 hex digest (32 lowercase hex chars).
# Strictly valid as a Kubernetes label value (<= 63 chars, alphanumeric).
_PROVENANCE_HEX_LENGTH = 32
_PROVENANCE_DOMAIN = "bespokelabs.sandbox/provenance:v1"
_DERIVED_KEY_DOMAIN = b"bespokelabs.sandbox/provenance-key:v1"


def _coerce_key(key: str | bytes) -> bytes:
    if isinstance(key, str):
        raw = key.encode("utf-8")
    elif isinstance(key, (bytes, bytearray)):
        raw = bytes(key)
    else:
        raise TypeError("provenance key must be str or bytes")
    if not raw:
        raise ValueError("provenance key must not be empty")
    return raw


def _require_component(value: str, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value


def derive_provenance_key(key_pepper: str | bytes) -> bytes:
    """Derive a dedicated provenance signing key from an existing key pepper."""
    pepper_bytes = _coerce_key(key_pepper)
    return hmac.new(pepper_bytes, _DERIVED_KEY_DOMAIN, hashlib.sha256).digest()


def _canonical_payload(
    *,
    organization_id: str,
    backend: str,
    sandbox_id: str,
    incarnation_id: str,
) -> bytes:
    org = _require_component(organization_id, "organization_id")
    normalized_backend = _require_component(backend, "backend").strip().lower()
    sbx = _require_component(sandbox_id, "sandbox_id")
    inc = _require_component(incarnation_id, "incarnation_id")
    return json.dumps(
        [_PROVENANCE_DOMAIN, org, normalized_backend, sbx, inc],
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def sign_provenance(
    key: str | bytes,
    *,
    organization_id: str,
    backend: str,
    sandbox_id: str,
    incarnation_id: str,
) -> str:
    """Return a compact, label-safe HMAC-SHA256 provenance tag."""
    key_bytes = _coerce_key(key)
    payload = _canonical_payload(
        organization_id=organization_id,
        backend=backend,
        sandbox_id=sandbox_id,
        incarnation_id=incarnation_id,
    )
    digest = hmac.new(key_bytes, payload, hashlib.sha256).hexdigest()
    return digest[:_PROVENANCE_HEX_LENGTH]


def verify_provenance(
    key: str | bytes,
    *,
    organization_id: str,
    backend: str,
    sandbox_id: str,
    incarnation_id: str,
    signature: str,
) -> bool:
    """Verify a provenance tag in constant time, failing closed on bad inputs."""
    if (
        not isinstance(signature, str)
        or len(signature) != _PROVENANCE_HEX_LENGTH
        or not signature.isascii()
        or any(ch not in "0123456789abcdef" for ch in signature)
    ):
        return False
    try:
        expected = sign_provenance(
            key,
            organization_id=organization_id,
            backend=backend,
            sandbox_id=sandbox_id,
            incarnation_id=incarnation_id,
        )
    except (TypeError, ValueError):
        return False
    return hmac.compare_digest(expected, signature)
