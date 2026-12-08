"""SSRF-safe client webhooks with HMAC signing and bounded redacted payloads."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import socket
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from .security import redact_payload

WEBHOOK_MAX_PAYLOAD_BYTES = 4096
WEBHOOK_EVENT_TYPES = frozenset(
    {"unexpected_exit", "stale_observation", "failed_cleanup"}
)
_MAX_URL_LENGTH = 2048
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_FORBIDDEN_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
    }
)
_FORBIDDEN_SUFFIXES = (".localhost", ".local", ".internal")

WebhookSender = Callable[
    [str, bytes, Mapping[str, str]], tuple[int | None, str | None]
]


def _is_disallowed_ip(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        if _is_disallowed_ip(address.ipv4_mapped):
            return True
    if (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    ):
        return True
    if isinstance(address, ipaddress.IPv4Address) and address in _CGNAT_NETWORK:
        return True
    return False


def _default_resolver(hostname: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    return [str(info[4][0]) for info in infos if info and info[4]]


def validate_webhook_url(
    url: str,
    *,
    allow_insecure_local: bool = False,
    resolver: Callable[[str, int], Iterable[str]] | None = None,
    require_dns: bool = False,
) -> str:
    """Validate that a webhook target URL is HTTPS and not SSRF-routable."""
    if not isinstance(url, str):
        raise ValueError("webhook URL must be a string")
    cleaned = url.strip()
    if not cleaned or len(cleaned) > _MAX_URL_LENGTH:
        raise ValueError("webhook URL must be non-empty and at most 2048 chars")
    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("webhook URL must not include embedded credentials")
    hostname = parsed.hostname
    if not hostname:
        raise ValueError("webhook URL must include a hostname")
    host_lower = hostname.lower().rstrip(".")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise ValueError("webhook URL contains an invalid port") from exc

    ip_literal: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    try:
        ip_literal = ipaddress.ip_address(host_lower)
    except ValueError:
        ip_literal = None

    is_local_target = host_lower == "localhost" or (
        ip_literal is not None and ip_literal.is_loopback
    )

    if scheme == "http":
        if not (allow_insecure_local and is_local_target):
            raise ValueError("webhook URL must use https://")
    elif scheme != "https":
        raise ValueError("webhook URL must use https://")

    if ip_literal is not None:
        if allow_insecure_local and ip_literal.is_loopback:
            return cleaned
        if _is_disallowed_ip(ip_literal):
            raise ValueError("webhook URL target IP address is not allowed")
        return cleaned

    if host_lower in _FORBIDDEN_HOSTNAMES or any(
        host_lower.endswith(suffix) for suffix in _FORBIDDEN_SUFFIXES
    ):
        if allow_insecure_local and host_lower == "localhost":
            return cleaned
        raise ValueError("webhook URL target hostname is not allowed")

    resolve_fn = resolver if resolver is not None else _default_resolver
    try:
        resolved = list(resolve_fn(host_lower, port))
    except socket.gaierror as exc:
        if require_dns:
            raise ValueError(
                "webhook URL hostname could not be resolved"
            ) from exc
        return cleaned

    for raw_ip in resolved:
        try:
            addr = ipaddress.ip_address(raw_ip)
        except ValueError as exc:
            raise ValueError(
                "webhook URL resolved to an invalid IP address"
            ) from exc
        if allow_insecure_local and addr.is_loopback:
            continue
        if _is_disallowed_ip(addr):
            raise ValueError("webhook URL resolved to a disallowed IP address")
    return cleaned


def _serialize_json(payload: Mapping[str, Any]) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def _truncate_strings(value: Any, *, max_len: int) -> Any:
    if isinstance(value, str):
        if len(value) <= max_len:
            return value
        return value[: max(0, max_len - 3)] + "..."
    if isinstance(value, Mapping):
        return {
            str(k): _truncate_strings(v, max_len=max_len)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_truncate_strings(item, max_len=max_len) for item in value]
    return value


def build_webhook_payload(
    *,
    event_id: str,
    event_type: str,
    organization_id: str,
    sandbox_id: str | None,
    backend: str | None,
    occurred_at: str,
    details: Mapping[str, Any] | None = None,
    max_bytes: int = WEBHOOK_MAX_PAYLOAD_BYTES,
) -> tuple[dict[str, Any], bytes]:
    """Build a redacted, bounded (<= 4 KiB) webhook event envelope."""
    safe_details = redact_payload(dict(details or {}))
    envelope: dict[str, Any] = {
        "event_id": str(event_id)[:256],
        "event_type": str(event_type)[:64],
        "organization_id": str(organization_id)[:128],
        "sandbox_id": str(sandbox_id)[:128] if sandbox_id is not None else None,
        "backend": str(backend)[:64] if backend is not None else None,
        "occurred_at": str(occurred_at)[:64],
        "details": safe_details,
    }
    encoded = _serialize_json(envelope)
    if len(encoded) <= max_bytes:
        return envelope, encoded

    for limit in (256, 128, 64, 24):
        envelope["details"] = _truncate_strings(safe_details, max_len=limit)
        encoded = _serialize_json(envelope)
        if len(encoded) <= max_bytes:
            return envelope, encoded

    envelope["details"] = {"truncated": True}
    encoded = _serialize_json(envelope)
    return envelope, encoded


def sign_webhook_payload(secret: str, payload_bytes: bytes) -> str:
    """Compute the ``X-Bespoke-Signature`` HMAC-SHA256 header value."""
    digest = hmac.new(
        secret.encode("utf-8"), payload_bytes, hashlib.sha256
    ).hexdigest()
    return f"sha256={digest}"


def build_webhook_headers(
    *,
    secret: str,
    payload_bytes: bytes,
    event_id: str,
    delivery_id: str,
) -> dict[str, str]:
    """Return signed + idempotent HTTP headers for a webhook delivery."""
    return {
        "Content-Type": "application/json",
        "X-Bespoke-Signature": sign_webhook_payload(secret, payload_bytes),
        "X-Bespoke-Event-Id": event_id,
        "X-Bespoke-Delivery-Id": delivery_id,
    }


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail closed on HTTP 3xx redirects to prevent SSRF redirect bypasses."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            "HTTP redirects are disabled for webhook deliveries",
            headers,
            fp,
        )


def send_webhook_request(
    url: str,
    payload_bytes: bytes,
    headers: Mapping[str, str],
    *,
    timeout_secs: float = 10.0,
    allow_insecure_local: bool = False,
) -> tuple[int | None, str | None]:
    """Deliver a webhook payload with redirects disabled and SSRF checks."""
    validate_webhook_url(url, allow_insecure_local=allow_insecure_local)
    request = urllib.request.Request(
        url,
        data=payload_bytes,
        headers=dict(headers),
        method="POST",
    )
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(request, timeout=timeout_secs) as response:
            status = getattr(response, "status", None) or response.getcode()
            return int(status), None
    except urllib.error.HTTPError as exc:
        return int(exc.code), f"HTTP {exc.code}: {exc.reason}"
    except Exception as exc:
        return None, str(exc)[:500]
