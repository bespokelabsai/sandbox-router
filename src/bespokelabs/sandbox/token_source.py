"""Caller-provided signed token sources, caching, and refresh helpers.

This module is strictly provider- and issuer-neutral and depends only on the
Python standard library (plus :mod:`bespokelabs.sandbox.exceptions`). The SDK
never signs or verifies tokens and never imports ``jwt``; it decodes only the
unverified ``exp`` claim of JWT-shaped strings to schedule proactive refreshes.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import inspect
import json
import math
import re
import threading
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Literal, Protocol, runtime_checkable

from bespokelabs.sandbox.exceptions import TokenSourceError

ResourceKind = Literal["sandbox", "job"]

DEFAULT_REFRESH_MARGIN_SECS: float = 30.0
_MAX_TOKEN_CHARS = 16384
_TOKEN_VALUE_RE = re.compile(rf"[\x21-\x7e]{{1,{_MAX_TOKEN_CHARS}}}")
_IDEMPOTENCY_KEY_RE = re.compile(r"[\x21-\x7e]{1,512}")
_BASE64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_NON_JWT_PREFIXES = ("bsk_live_", "bss_")


@dataclass(frozen=True)
class Token:
    """Optional wrapper carrying a raw credential string and optional metadata.

    ``value`` is always redacted in :func:`repr` and :func:`str`. When
    ``expires_at`` is omitted (``None``), the client attempts to read the
    unverified ``exp`` claim if ``value`` has a three-segment JWT shape.

    For create approvals returned by :meth:`TokenSource.get_create_approval` or
    :meth:`AsyncTokenSource.get_create_approval`, ``body`` and
    ``idempotency_key`` may also be provided to replace the SDK's serialized
    request body and ``Idempotency-Key`` header with the exact payload and key
    approved by the issuer.
    """

    value: str = field(repr=False)
    expires_at: float | None = None
    body: bytes | None = field(default=None, repr=False)
    idempotency_key: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.value, str) or not _TOKEN_VALUE_RE.fullmatch(
            self.value
        ):
            raise ValueError(
                "Token value must contain 1 to "
                f"{_MAX_TOKEN_CHARS} visible ASCII characters"
            )
        if self.expires_at is not None:
            if (
                isinstance(self.expires_at, bool)
                or not isinstance(self.expires_at, (int, float))
                or not math.isfinite(float(self.expires_at))
            ):
                raise ValueError("Token expires_at must be a finite number")
            object.__setattr__(self, "expires_at", float(self.expires_at))
        if self.body is not None and not isinstance(self.body, bytes):
            raise ValueError("Token body must be bytes")
        if self.idempotency_key is not None and (
            not isinstance(self.idempotency_key, str)
            or not _IDEMPOTENCY_KEY_RE.fullmatch(self.idempotency_key)
        ):
            raise ValueError(
                "Token idempotency_key must contain 1 to 512 visible ASCII "
                "characters"
            )

    def __repr__(self) -> str:
        parts = ["value='[REDACTED]'", f"expires_at={self.expires_at!r}"]
        if self.body is not None:
            parts.append(f"body=<{len(self.body)} bytes>")
        if self.idempotency_key is not None:
            parts.append(f"idempotency_key={self.idempotency_key!r}")
        return f"Token({', '.join(parts)})"

    def __str__(self) -> str:
        return self.__repr__()


@dataclass(frozen=True)
class CreateApprovalRequest:
    """Exact create request passed to :meth:`TokenSource.get_create_approval`.

    ``body`` contains the exact serialized UTF-8 bytes the SDK is about to send
    over HTTP so an external issuer can bind a ``request_sha256`` claim directly
    to ``hashlib.sha256(request.body).hexdigest()``.
    """

    resource_kind: ResourceKind
    method: str
    path: str
    body: bytes
    json_body: Mapping[str, Any]
    idempotency_key: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.json_body, MappingProxyType):
            object.__setattr__(
                self, "json_body", MappingProxyType(dict(self.json_body))
            )


@runtime_checkable
class TokenSource(Protocol):
    """Synchronous interface for obtaining create approvals and resource tokens."""

    def get_create_approval(
        self, request: CreateApprovalRequest
    ) -> str | Token:
        """Return a signed create approval for ``request``."""
        ...

    def get_resource_token(
        self,
        resource_kind: str,
        resource_id: str,
        actions: Sequence[str] | frozenset[str],
    ) -> str | Token:
        """Return a signed token scoped to one resource and set of actions."""
        ...


@runtime_checkable
class AsyncTokenSource(Protocol):
    """Asynchronous interface for obtaining create approvals and resource tokens."""

    async def get_create_approval(
        self, request: CreateApprovalRequest
    ) -> str | Token:
        """Return a signed create approval for ``request``."""
        ...

    async def get_resource_token(
        self,
        resource_kind: str,
        resource_id: str,
        actions: Sequence[str] | frozenset[str],
    ) -> str | Token:
        """Return a signed token scoped to one resource and set of actions."""
        ...


def validate_token_source(source: object) -> None:
    """Validate that ``source`` exposes the synchronous :class:`TokenSource` API."""
    if not (
        callable(getattr(source, "get_create_approval", None))
        and callable(getattr(source, "get_resource_token", None))
    ):
        raise ValueError(
            "token_source must provide get_create_approval and "
            "get_resource_token methods"
        )


def validate_refresh_margin(value: object) -> float:
    """Validate ``refresh_margin_secs`` is a non-negative finite number."""
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(float(value))
        or float(value) < 0
    ):
        raise ValueError(
            "refresh_margin_secs must be a non-negative finite number"
        )
    return float(value)


def _decode_unverified_jwt_payload(token: str) -> dict[str, Any] | None:
    """Decode the unverified JSON payload of a JWT-shaped string, or ``None``."""
    if not isinstance(token, str) or not token:
        return None
    if token.startswith(_NON_JWT_PREFIXES):
        return None
    parts = token.split(".")
    if len(parts) != 3 or not all(_BASE64URL_RE.fullmatch(p) for p in parts):
        return None
    payload_segment = parts[1]
    padding = "=" * (-len(payload_segment) % 4)
    try:
        raw = base64.urlsafe_b64decode(payload_segment + padding)
        parsed = json.loads(raw.decode("utf-8"))
    except (binascii.Error, UnicodeDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(parsed, dict):
        return None
    return parsed


def extract_jwt_exp(token: str) -> float | None:
    """Return the unverified ``exp`` claim from a JWT-shaped string, or ``None``.

    Never raises and never verifies signatures.
    """
    parsed = _decode_unverified_jwt_payload(token)
    if parsed is None:
        return None
    exp = parsed.get("exp")
    if isinstance(exp, bool) or not isinstance(exp, (int, float)):
        return None
    try:
        exp_float = float(exp)
    except (OverflowError, ValueError, TypeError):
        return None
    if not math.isfinite(exp_float):
        return None
    return exp_float


def extract_jwt_jti(token: str) -> str | None:
    """Return the unverified ``jti`` claim from a JWT-shaped string, or ``None``.

    Never raises and never verifies signatures.
    """
    parsed = _decode_unverified_jwt_payload(token)
    if parsed is None:
        return None
    jti = parsed.get("jti")
    if not isinstance(jti, str) or not re.fullmatch(r"[\x21-\x7e]{1,255}", jti):
        return None
    return jti


def is_token_expired_response(status_code: int, raw_body: bytes) -> bool:
    """Return True when an HTTP response is a 401 ``token_expired`` error."""
    if status_code != 401 or not raw_body:
        return False
    try:
        parsed = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return False
    if not isinstance(parsed, dict):
        return False
    detail = parsed.get("detail")
    if isinstance(detail, dict) and detail.get("code") == "token_expired":
        return True
    return parsed.get("code") == "token_expired"


def _normalize_token(
    raw: object, *, kind: str, op: str
) -> tuple[str, float | None]:
    if isinstance(raw, Token):
        value = raw.value
        expires_at = (
            raw.expires_at
            if raw.expires_at is not None
            else extract_jwt_exp(value)
        )
        return value, expires_at
    if isinstance(raw, str):
        if not _TOKEN_VALUE_RE.fullmatch(raw):
            raise TokenSourceError(
                f"Token source returned an invalid {kind}",
                op=op,
            )
        return raw, extract_jwt_exp(raw)
    raise TokenSourceError(
        f"Token source returned an unsupported {kind} type "
        f"({type(raw).__name__})",
        op=op,
    )


def _normalize_create_approval(
    raw: object, *, op: str, max_idempotency_key_len: int = 512
) -> Token:
    if isinstance(raw, Token):
        if (
            raw.idempotency_key is not None
            and len(raw.idempotency_key) > max_idempotency_key_len
        ):
            raise TokenSourceError(
                "Token source returned an idempotency_key exceeding "
                f"{max_idempotency_key_len} characters",
                op=op,
            )
        expires_at = (
            raw.expires_at
            if raw.expires_at is not None
            else extract_jwt_exp(raw.value)
        )
        return Token(
            value=raw.value,
            expires_at=expires_at,
            body=raw.body,
            idempotency_key=raw.idempotency_key,
        )
    if isinstance(raw, str):
        if not _TOKEN_VALUE_RE.fullmatch(raw):
            raise TokenSourceError(
                "Token source returned an invalid create approval",
                op=op,
            )
        return Token(value=raw, expires_at=extract_jwt_exp(raw))
    raise TokenSourceError(
        "Token source returned an unsupported create approval type "
        f"({type(raw).__name__})",
        op=op,
    )


def _approval_cache_key(
    request: CreateApprovalRequest,
) -> tuple[str, str, str, bytes, str | None]:
    return (
        request.resource_kind,
        request.method,
        request.path,
        request.body,
        request.idempotency_key,
    )


class _TokenManager:
    """Thread-safe cache and refresh wrapper around a synchronous TokenSource."""

    def __init__(
        self,
        source: TokenSource,
        *,
        refresh_margin_secs: float = DEFAULT_REFRESH_MARGIN_SECS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        validate_token_source(source)
        self._source = source
        self._refresh_margin_secs = validate_refresh_margin(refresh_margin_secs)
        self._clock = clock or time.time
        self._lock = threading.Lock()
        self._cache: dict[
            tuple[str, str, frozenset[str]], tuple[str, float | None]
        ] = {}
        self._approval_cache: dict[
            tuple[str, str, str, bytes, str | None], Token
        ] = {}

    def __repr__(self) -> str:
        return (
            "_TokenManager(source=[REDACTED], "
            f"refresh_margin_secs={self._refresh_margin_secs!r})"
        )

    def _is_fresh(self, expires_at: float | None) -> bool:
        return (
            expires_at is None
            or expires_at - self._clock() > self._refresh_margin_secs
        )

    def get_create_approval(
        self,
        request: CreateApprovalRequest,
        *,
        force_refresh: bool = False,
    ) -> Token:
        """Fetch a create approval, reusing an unconsumed non-expired one on retry."""
        key = _approval_cache_key(request)
        if not force_refresh:
            with self._lock:
                cached = self._approval_cache.get(key)
                if cached is not None and self._is_fresh(cached.expires_at):
                    return cached
        try:
            raw = self._source.get_create_approval(request)
        except Exception as exc:
            # Never reflect exception messages or chain __cause__; tracebacks
            # and logger.exception would otherwise print raw credentials.
            raise TokenSourceError(
                "Token source failed to provide a create approval "
                f"({type(exc).__name__})",
                op="get_create_approval",
                cause=exc,
            ) from None
        max_key_len = 255 if request.resource_kind == "sandbox" else 512
        token = _normalize_create_approval(
            raw,
            op="get_create_approval",
            max_idempotency_key_len=max_key_len,
        )
        with self._lock:
            self._approval_cache[key] = token
        return token

    def consume_create_approval(self, request: CreateApprovalRequest) -> None:
        """Drop a cached create approval once the create request succeeded."""
        key = _approval_cache_key(request)
        with self._lock:
            self._approval_cache.pop(key, None)

    def invalidate_create_approval(
        self,
        request: CreateApprovalRequest,
        *,
        failed_token: str | None = None,
    ) -> None:
        """Evict a cached create approval (e.g. after 401 ``token_expired``)."""
        key = _approval_cache_key(request)
        with self._lock:
            if failed_token is None:
                self._approval_cache.pop(key, None)
                return
            entry = self._approval_cache.get(key)
            if entry is not None and entry.value == failed_token:
                self._approval_cache.pop(key, None)

    def get_resource_token(
        self,
        resource_kind: str,
        resource_id: str,
        actions: Iterable[str],
        *,
        force_refresh: bool = False,
    ) -> str:
        """Return a cached resource token, refreshing when within margin."""
        action_set = frozenset(actions)
        key = (resource_kind, resource_id, action_set)
        if not force_refresh:
            with self._lock:
                entry = self._cache.get(key)
                if entry is not None:
                    value, expires_at = entry
                    if self._is_fresh(expires_at):
                        return value
        try:
            raw = self._source.get_resource_token(
                resource_kind, resource_id, action_set
            )
        except Exception as exc:
            # Never reflect exception messages or chain __cause__; tracebacks
            # and logger.exception would otherwise print raw credentials.
            raise TokenSourceError(
                "Token source failed to provide a resource token "
                f"({type(exc).__name__})",
                op="get_resource_token",
                cause=exc,
            ) from None
        value, expires_at = _normalize_token(
            raw, kind="resource token", op="get_resource_token"
        )
        with self._lock:
            self._cache[key] = (value, expires_at)
        return value

    def invalidate(
        self,
        resource_kind: str,
        resource_id: str,
        actions: Iterable[str],
        *,
        failed_token: str | None = None,
    ) -> None:
        """Evict a cached token, optionally only if it still matches ``failed_token``."""
        key = (resource_kind, resource_id, frozenset(actions))
        with self._lock:
            if failed_token is None:
                self._cache.pop(key, None)
                return
            entry = self._cache.get(key)
            if entry is not None and entry[0] == failed_token:
                self._cache.pop(key, None)


async def _invoke_source(fn: Callable[..., Any], *args: Any) -> Any:
    if inspect.iscoroutinefunction(fn):
        return await fn(*args)
    result = await asyncio.to_thread(fn, *args)
    if inspect.isawaitable(result):
        return await result
    return result


class _AsyncTokenManager:
    """Async cache and refresh wrapper accepting sync or async token sources."""

    def __init__(
        self,
        source: TokenSource | AsyncTokenSource,
        *,
        refresh_margin_secs: float = DEFAULT_REFRESH_MARGIN_SECS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        validate_token_source(source)
        self._source = source
        self._refresh_margin_secs = validate_refresh_margin(refresh_margin_secs)
        self._clock = clock or time.time
        self._lock = threading.Lock()
        self._cache: dict[
            tuple[str, str, frozenset[str]], tuple[str, float | None]
        ] = {}
        self._approval_cache: dict[
            tuple[str, str, str, bytes, str | None], Token
        ] = {}

    def __repr__(self) -> str:
        return (
            "_AsyncTokenManager(source=[REDACTED], "
            f"refresh_margin_secs={self._refresh_margin_secs!r})"
        )

    def _is_fresh(self, expires_at: float | None) -> bool:
        return (
            expires_at is None
            or expires_at - self._clock() > self._refresh_margin_secs
        )

    async def get_create_approval(
        self,
        request: CreateApprovalRequest,
        *,
        force_refresh: bool = False,
    ) -> Token:
        """Fetch a create approval, reusing an unconsumed non-expired one on retry."""
        key = _approval_cache_key(request)
        if not force_refresh:
            with self._lock:
                cached = self._approval_cache.get(key)
                if cached is not None and self._is_fresh(cached.expires_at):
                    return cached
        try:
            raw = await _invoke_source(
                self._source.get_create_approval, request
            )
        except Exception as exc:
            # Never reflect exception messages or chain __cause__; tracebacks
            # and logger.exception would otherwise print raw credentials.
            raise TokenSourceError(
                "Token source failed to provide a create approval "
                f"({type(exc).__name__})",
                op="get_create_approval",
                cause=exc,
            ) from None
        max_key_len = 255 if request.resource_kind == "sandbox" else 512
        token = _normalize_create_approval(
            raw,
            op="get_create_approval",
            max_idempotency_key_len=max_key_len,
        )
        with self._lock:
            self._approval_cache[key] = token
        return token

    def consume_create_approval(self, request: CreateApprovalRequest) -> None:
        key = _approval_cache_key(request)
        with self._lock:
            self._approval_cache.pop(key, None)

    def invalidate_create_approval(
        self,
        request: CreateApprovalRequest,
        *,
        failed_token: str | None = None,
    ) -> None:
        key = _approval_cache_key(request)
        with self._lock:
            if failed_token is None:
                self._approval_cache.pop(key, None)
                return
            entry = self._approval_cache.get(key)
            if entry is not None and entry.value == failed_token:
                self._approval_cache.pop(key, None)

    async def get_resource_token(
        self,
        resource_kind: str,
        resource_id: str,
        actions: Iterable[str],
        *,
        force_refresh: bool = False,
    ) -> str:
        action_set = frozenset(actions)
        key = (resource_kind, resource_id, action_set)
        if not force_refresh:
            with self._lock:
                entry = self._cache.get(key)
                if entry is not None:
                    value, expires_at = entry
                    if self._is_fresh(expires_at):
                        return value
        try:
            raw = await _invoke_source(
                self._source.get_resource_token,
                resource_kind,
                resource_id,
                action_set,
            )
        except Exception as exc:
            # Never reflect exception messages or chain __cause__; tracebacks
            # and logger.exception would otherwise print raw credentials.
            raise TokenSourceError(
                "Token source failed to provide a resource token "
                f"({type(exc).__name__})",
                op="get_resource_token",
                cause=exc,
            ) from None
        value, expires_at = _normalize_token(
            raw, kind="resource token", op="get_resource_token"
        )
        with self._lock:
            self._cache[key] = (value, expires_at)
        return value

    def invalidate(
        self,
        resource_kind: str,
        resource_id: str,
        actions: Iterable[str],
        *,
        failed_token: str | None = None,
    ) -> None:
        key = (resource_kind, resource_id, frozenset(actions))
        with self._lock:
            if failed_token is None:
                self._cache.pop(key, None)
                return
            entry = self._cache.get(key)
            if entry is not None and entry[0] == failed_token:
                self._cache.pop(key, None)


_SANDBOX_SUBROUTE_ACTIONS: Mapping[tuple[str, str], str] = MappingProxyType(
    {
        ("GET", "detail"): "read_status",
        ("GET", "resources"): "read_resources",
        ("PUT", "network"): "network",
        ("POST", "attach"): "exec",
        ("POST", "heartbeat"): "heartbeat",
        ("POST", "execute"): "exec",
        ("POST", "agent"): "exec",
        ("GET", "files"): "read_files",
        ("POST", "snapshots"): "snapshot",
        ("POST", "suspend"): "suspend",
        ("POST", "wake"): "wake",
        ("POST", "resume"): "wake",
        ("POST", "ports"): "ports",
    }
)

_JOB_SUBROUTE_ACTIONS: Mapping[tuple[str, str], str] = MappingProxyType(
    {
        ("GET", "wait"): "read_status",
        ("GET", "result"): "read_result",
        ("GET", "logs"): "read_logs",
        ("POST", "cancel"): "cancel",
    }
)


def resolve_sandbox_route_auth(
    method: str, path: str
) -> tuple[ResourceKind, str, tuple[str, ...]] | None:
    """Map a relative sandbox HTTP route to ``('sandbox', id, (action,))``."""
    verb = method.upper()
    route = path.split("?", 1)[0]
    parts = [segment for segment in route.split("/") if segment]
    if len(parts) < 2 or parts[0] != "sandboxes":
        return None
    sandbox_id = parts[1]
    if len(parts) == 2:
        if verb == "GET":
            return ("sandbox", sandbox_id, ("read_status",))
        if verb == "DELETE":
            return ("sandbox", sandbox_id, ("delete",))
        return None
    if len(parts) == 3:
        action = _SANDBOX_SUBROUTE_ACTIONS.get((verb, parts[2]))
        if action is not None:
            return ("sandbox", sandbox_id, (action,))
        return None
    if len(parts) == 4 and parts[2] == "files":
        if parts[3] == "content":
            if verb == "GET":
                return ("sandbox", sandbox_id, ("read_files",))
            if verb == "PUT":
                return ("sandbox", sandbox_id, ("write_files",))
        if verb == "POST" and parts[3] == "export":
            return ("sandbox", sandbox_id, ("read_files",))
        if verb == "POST" and parts[3] == "import":
            return ("sandbox", sandbox_id, ("write_files",))
    if (
        len(parts) == 6
        and verb == "POST"
        and parts[2] == "files"
        and parts[3] == "import"
        and parts[5] == "apply"
    ):
        return ("sandbox", sandbox_id, ("write_files",))
    if len(parts) == 4 and parts[2] == "executions" and verb == "GET":
        return ("sandbox", sandbox_id, ("exec",))
    if (
        len(parts) == 5
        and parts[2] == "executions"
        and parts[4] == "cancel"
        and verb == "POST"
    ):
        return ("sandbox", sandbox_id, ("exec",))
    return None


def resolve_job_route_auth(
    method: str, path: str
) -> tuple[ResourceKind, str, tuple[str, ...]] | None:
    """Map a relative job HTTP route to ``('job', id, (action,))``."""
    verb = method.upper()
    route = path.split("?", 1)[0]
    parts = [segment for segment in route.split("/") if segment]
    if len(parts) < 2 or parts[0] != "jobs":
        return None
    job_id = parts[1]
    if len(parts) == 2:
        if verb == "GET":
            return ("job", job_id, ("read_status",))
        return None
    if len(parts) == 3:
        action = _JOB_SUBROUTE_ACTIONS.get((verb, parts[2]))
        if action is not None:
            return ("job", job_id, (action,))
        return None
    if len(parts) == 4 and parts[2] == "logs" and parts[3] == "stream":
        if verb == "GET":
            return ("job", job_id, ("stream_logs",))
    return None
