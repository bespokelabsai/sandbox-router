"""SSRF-safe client webhooks with HMAC signing and bounded redacted payloads."""

from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import socket
import ssl
import urllib.parse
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
WebhookResolver = Callable[[str, int], Iterable[str]]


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


def resolve_webhook_target(
    url: str,
    *,
    allow_insecure_local: bool = False,
    resolver: WebhookResolver | None = None,
) -> tuple[str, str, int, str, str]:
    """Validate a webhook URL and return ``(scheme, host, port, path, pinned_ip)``.

    Fails closed on DNS resolution failures and rejects private, loopback,
    link-local, metadata, multicast, reserved, or unspecified IP addresses.
    """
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

    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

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
            return scheme, host_lower, port, path, str(ip_literal)
        if _is_disallowed_ip(ip_literal):
            raise ValueError("webhook URL target IP address is not allowed")
        return scheme, host_lower, port, path, str(ip_literal)

    if host_lower in _FORBIDDEN_HOSTNAMES or any(
        host_lower.endswith(suffix) for suffix in _FORBIDDEN_SUFFIXES
    ):
        if allow_insecure_local and host_lower == "localhost":
            return scheme, host_lower, port, path, "127.0.0.1"
        raise ValueError("webhook URL target hostname is not allowed")

    resolve_fn = resolver if resolver is not None else _default_resolver
    try:
        resolved = list(resolve_fn(host_lower, port))
    except OSError as exc:
        raise ValueError("webhook URL hostname could not be resolved") from exc

    if not resolved:
        raise ValueError("webhook URL hostname could not be resolved")

    validated_ips: list[str] = []
    for raw_ip in resolved:
        try:
            addr = ipaddress.ip_address(raw_ip)
        except ValueError as exc:
            raise ValueError(
                "webhook URL resolved to an invalid IP address"
            ) from exc
        if allow_insecure_local and addr.is_loopback:
            validated_ips.append(str(addr))
            continue
        if _is_disallowed_ip(addr):
            raise ValueError("webhook URL resolved to a disallowed IP address")
        validated_ips.append(str(addr))
    return scheme, host_lower, port, path, validated_ips[0]


def validate_webhook_url(
    url: str,
    *,
    allow_insecure_local: bool = False,
    resolver: WebhookResolver | None = None,
) -> str:
    """Validate that a webhook target URL is HTTPS and not SSRF-routable."""
    resolve_webhook_target(
        url,
        allow_insecure_local=allow_insecure_local,
        resolver=resolver,
    )
    return url.strip()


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


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection pinned to a validated IP while verifying TLS SNI."""

    def __init__(
        self,
        pinned_ip: str,
        port: int,
        *,
        server_hostname: str,
        timeout: float,
        context: ssl.SSLContext | None = None,
    ) -> None:
        super().__init__(
            pinned_ip,
            port=port,
            timeout=timeout,
            context=context or ssl.create_default_context(),
        )
        self._pinned_ip = pinned_ip
        self._server_hostname = server_hostname

    def connect(self) -> None:
        raw_socket = socket.create_connection(
            (self._pinned_ip, self.port),
            self.timeout,
            self.source_address,
        )
        self.sock = self._context.wrap_socket(
            raw_socket, server_hostname=self._server_hostname
        )


def _host_header_value(scheme: str, host: str, port: int) -> str:
    formatted_host = f"[{host}]" if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    if port == default_port:
        return formatted_host
    return f"{formatted_host}:{port}"


def send_webhook_request(
    url: str,
    payload_bytes: bytes,
    headers: Mapping[str, str],
    *,
    timeout_secs: float = 10.0,
    allow_insecure_local: bool = False,
    resolver: WebhookResolver | None = None,
) -> tuple[int | None, str | None]:
    """Deliver a webhook to its validated pinned IP with redirects disabled."""
    scheme, host, port, path, pinned_ip = resolve_webhook_target(
        url,
        allow_insecure_local=allow_insecure_local,
        resolver=resolver,
    )
    request_headers = dict(headers)
    request_headers["Host"] = _host_header_value(scheme, host, port)
    conn: http.client.HTTPConnection
    if scheme == "https":
        conn = _PinnedHTTPSConnection(
            pinned_ip,
            port,
            server_hostname=host,
            timeout=timeout_secs,
        )
    else:
        conn = http.client.HTTPConnection(
            pinned_ip,
            port=port,
            timeout=timeout_secs,
        )
    try:
        conn.request("POST", path, body=payload_bytes, headers=request_headers)
        response = conn.getresponse()
        status = int(response.status)
        reason = response.reason
        response.read(1024)
        if 300 <= status < 400:
            return status, "HTTP redirects are disabled for webhook deliveries"
        if 200 <= status < 300:
            return status, None
        return status, f"HTTP {status}: {reason}"
    except Exception as exc:
        return None, str(exc)[:500]
    finally:
        conn.close()
