"""Cryptographic helpers shared across authority stores."""

from __future__ import annotations

import hashlib
import hmac


def api_key_digest(pepper: bytes, secret: str) -> str:
    """Keyed digest under which an API key is stored, for every store."""
    return hmac.new(pepper, secret.encode(), hashlib.sha256).hexdigest()
