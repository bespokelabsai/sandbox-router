"""Offline signed-token verification for configured trusted issuers."""

from __future__ import annotations

import base64
import binascii
import json
import logging
import re
import threading
import time
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

_LOGGER = logging.getLogger(__name__)

MAX_JWKS_BYTES = 256 * 1024

ALLOWED_TOKEN_ALGORITHMS = frozenset(
    {
        "RS256",
        "RS384",
        "RS512",
        "PS256",
        "PS384",
        "PS512",
        "ES256",
        "ES384",
        "ES512",
        "EdDSA",
    }
)

TOKEN_ERROR_CODES = frozenset(
    {
        "token_malformed",
        "token_missing_kid",
        "token_unknown_issuer",
        "token_unknown_kid",
        "token_algorithm_mismatch",
        "token_invalid_signature",
        "token_expired",
        "token_not_yet_valid",
        "token_invalid_audience",
        "token_invalid_issuer",
        "token_missing_claim",
        "token_invalid_organization",
        "token_jwks_unavailable",
    }
)

_BASE64URL_SEGMENT = re.compile(r"^[A-Za-z0-9_-]+$")
_NON_JWT_PREFIXES = ("bsk_live_", "bss_")


def _import_jwt() -> Any:
    """Import PyJWT lazily so the core SDK stays Pydantic-only."""
    try:
        import jwt  # type: ignore[import-not-found]
    except ImportError as exc:
        raise ImportError(
            "Signed-token verification requires PyJWT[crypto]. "
            "Install it with: pip install 'bespokelabs-sandbox[server]'"
        ) from exc
    return jwt


def looks_like_jwt(credential: str) -> bool:
    """Return True when ``credential`` has a three-segment base64url JWT shape."""
    if not isinstance(credential, str) or not credential:
        return False
    if credential.startswith(_NON_JWT_PREFIXES):
        return False
    parts = credential.split(".")
    if len(parts) != 3:
        return False
    return all(bool(_BASE64URL_SEGMENT.fullmatch(part)) for part in parts)


def _decode_jwt_segment(segment: str) -> dict[str, Any]:
    """Decode one unverified JWT JSON segment without trusting its contents."""
    padding = "=" * (-len(segment) % 4)
    try:
        raw = base64.urlsafe_b64decode(segment + padding)
        parsed = json.loads(raw.decode("utf-8"))
    except (
        binascii.Error,
        UnicodeDecodeError,
        ValueError,
        RecursionError,
    ) as exc:
        raise ValueError("invalid JWT segment") from exc
    if not isinstance(parsed, dict):
        raise ValueError("JWT segment must be a JSON object")
    return parsed


def _default_jwks_fetcher(
    timeout_secs: float,
) -> Callable[[str], Mapping[str, Any]]:
    """Build a proxy-free, size-bounded JWKS HTTP fetcher."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def fetch(url: str) -> Mapping[str, Any]:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("JWKS URL must use http or https")
        request = urllib.request.Request(
            url,
            headers={"Accept": "application/json"},
            method="GET",
        )
        with opener.open(request, timeout=timeout_secs) as response:
            status = getattr(response, "status", 200)
            if status != 200:
                raise ValueError(f"JWKS endpoint returned HTTP {status}")
            payload = response.read(MAX_JWKS_BYTES + 1)
        if len(payload) > MAX_JWKS_BYTES:
            raise ValueError("JWKS response exceeds maximum size")
        data = json.loads(payload.decode("utf-8"))
        if not isinstance(data, Mapping):
            raise ValueError("JWKS response must be a JSON object")
        return data

    return fetch


def _extract_jwks_map(payload: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """Index JWK entries by non-empty ``kid``."""
    raw_keys = payload.get("keys")
    if not isinstance(raw_keys, list):
        raise ValueError("JWKS document must contain a 'keys' list")
    indexed: dict[str, dict[str, Any]] = {}
    for entry in raw_keys:
        if not isinstance(entry, Mapping):
            continue
        kid = entry.get("kid")
        if isinstance(kid, str) and kid:
            indexed[kid] = dict(entry)
    return indexed


def _optional_timestamp(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    return None


@dataclass(frozen=True)
class TrustedIssuerConfig:
    """Configuration for one trusted asymmetric-token issuer."""

    issuer: str
    audience: str | tuple[str, ...]
    algorithms: tuple[str, ...]
    public_keys: Mapping[str, str | bytes | Mapping[str, Any]] | None = None
    jwks_url: str | None = None
    jwks_refresh_secs: float = 300.0
    jwks_max_age_secs: float = 3600.0
    jwks_min_refetch_interval_secs: float = 10.0
    jwks_timeout_secs: float = 5.0
    organization_id: str | None = None
    organization_claim: str | None = None
    allowed_organizations: frozenset[str] | None = None
    clock_skew_secs: float = 30.0
    jwks_fetcher: Callable[[str], Mapping[str, Any]] | None = field(
        default=None, repr=False
    )

    def __post_init__(self) -> None:
        if not isinstance(self.issuer, str) or not self.issuer.strip():
            raise ValueError("issuer must be a non-empty string")
        if isinstance(self.audience, str):
            if not self.audience.strip():
                raise ValueError("audience must be non-empty")
        elif isinstance(self.audience, tuple):
            if not self.audience or not all(
                isinstance(item, str) and item.strip() for item in self.audience
            ):
                raise ValueError(
                    "audience must be a non-empty tuple of non-empty strings"
                )
        else:
            raise ValueError("audience must be a string or tuple of strings")

        if not self.algorithms:
            raise ValueError("algorithms must be non-empty")
        for alg in self.algorithms:
            if alg not in ALLOWED_TOKEN_ALGORITHMS:
                raise ValueError(
                    f"Unsupported or disallowed token algorithm: {alg!r}; "
                    "only asymmetric algorithms are allowed"
                )

        has_public_keys = bool(self.public_keys)
        has_jwks_url = isinstance(self.jwks_url, str) and bool(
            self.jwks_url.strip()
        )
        if not has_public_keys and not has_jwks_url:
            raise ValueError(
                "At least one of public_keys or jwks_url must be configured"
            )
        if self.jwks_url is not None and not has_jwks_url:
            raise ValueError("jwks_url must be a non-empty string when set")

        if self.jwks_refresh_secs <= 0:
            raise ValueError("jwks_refresh_secs must be positive")
        if self.jwks_max_age_secs <= 0:
            raise ValueError("jwks_max_age_secs must be positive")
        if self.jwks_min_refetch_interval_secs < 0:
            raise ValueError(
                "jwks_min_refetch_interval_secs must be non-negative"
            )
        if self.jwks_timeout_secs <= 0:
            raise ValueError("jwks_timeout_secs must be positive")
        if self.clock_skew_secs < 0:
            raise ValueError("clock_skew_secs must be non-negative")

        has_org_id = isinstance(self.organization_id, str) and bool(
            self.organization_id.strip()
        )
        has_org_claim = isinstance(self.organization_claim, str) and bool(
            self.organization_claim.strip()
        )
        if not has_org_id and not has_org_claim:
            raise ValueError(
                "At least one of organization_id or organization_claim "
                "must be configured"
            )
        if self.organization_id is not None and not has_org_id:
            raise ValueError(
                "organization_id must be a non-empty string when set"
            )
        if self.organization_claim is not None and not has_org_claim:
            raise ValueError(
                "organization_claim must be a non-empty string when set"
            )

    @property
    def audiences(self) -> tuple[str, ...]:
        """Return expected audiences normalized as a tuple."""
        if isinstance(self.audience, str):
            return (self.audience,)
        return self.audience


@dataclass(frozen=True)
class VerifiedTokenClaims:
    """Verified claims extracted from a signed bearer token."""

    issuer: str
    subject: str | None
    audience: tuple[str, ...]
    token_id: str
    key_id: str
    organization_id: str
    issued_at: float | None
    not_before: float | None
    expires_at: float
    token_type: str | None
    raw_claims: Mapping[str, Any] = field(repr=False)


class TokenVerificationError(Exception):
    """Raised when a signed bearer token fails verification."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        token_id: str | None = None,
        key_id: str | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.token_id = token_id
        self.key_id = key_id

    def __repr__(self) -> str:
        return (
            f"TokenVerificationError(code={self.code!r}, "
            f"message={self.message!r}, token_id={self.token_id!r}, "
            f"key_id={self.key_id!r})"
        )


@dataclass
class _IssuerState:
    config: TrustedIssuerConfig
    lock: threading.Lock = field(default_factory=threading.Lock)
    jwks_keys: dict[str, dict[str, Any]] = field(default_factory=dict)
    last_success_at: float | None = None
    last_attempt_at: float | None = None
    fetcher: Callable[[str], Mapping[str, Any]] | None = None


class TokenVerifier:
    """Offline verifier for asymmetrically signed JWTs from trusted issuers."""

    def __init__(
        self,
        issuers: Iterable[TrustedIssuerConfig],
        *,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._clock = clock or time.monotonic
        self._issuers: dict[str, _IssuerState] = {}
        for cfg in issuers:
            if cfg.issuer in self._issuers:
                raise ValueError(f"Duplicate trusted issuer: {cfg.issuer!r}")
            fetcher = None
            if cfg.jwks_url is not None:
                fetcher = cfg.jwks_fetcher or _default_jwks_fetcher(
                    cfg.jwks_timeout_secs
                )
            self._issuers[cfg.issuer] = _IssuerState(
                config=cfg, fetcher=fetcher
            )

    def _refresh_jwks_locked(
        self, state: _IssuerState, now: float
    ) -> tuple[bool, bool]:
        """Attempt one JWKS fetch while holding ``state.lock``.

        Returns ``(attempted, succeeded)``.
        """
        cfg = state.config
        if cfg.jwks_url is None or state.fetcher is None:
            return False, False
        state.last_attempt_at = now
        try:
            document = state.fetcher(cfg.jwks_url)
            keys = _extract_jwks_map(document)
        except Exception:  # noqa: BLE001 - caller maps failures to stale/503-equivalent
            _LOGGER.warning("JWKS refresh failed for issuer=%s", cfg.issuer)
            return True, False
        state.jwks_keys = keys
        state.last_success_at = now
        return True, True

    def _resolve_raw_key(
        self,
        state: _IssuerState,
        kid: str,
        token_id: str | None,
    ) -> str | bytes | Mapping[str, Any]:
        cfg = state.config
        if cfg.public_keys and kid in cfg.public_keys:
            return cfg.public_keys[kid]

        if cfg.jwks_url is None:
            raise TokenVerificationError(
                "token_unknown_kid",
                "Token signing key is unknown.",
                token_id=token_id,
                key_id=kid,
            )

        with state.lock:
            now = self._clock()
            can_refetch = (
                state.last_attempt_at is None
                or now - state.last_attempt_at
                >= cfg.jwks_min_refetch_interval_secs
            )
            needs_refresh = state.last_success_at is None or (
                now - state.last_success_at >= cfg.jwks_refresh_secs
            )
            attempted = False
            succeeded = False
            if needs_refresh and can_refetch:
                attempted, succeeded = self._refresh_jwks_locked(state, now)

            if kid not in state.jwks_keys and not attempted and can_refetch:
                attempted, succeeded = self._refresh_jwks_locked(state, now)

            if state.last_success_at is None:
                raise TokenVerificationError(
                    "token_jwks_unavailable",
                    "Issuer signing keys are unavailable.",
                    token_id=token_id,
                    key_id=kid,
                )

            if not succeeded and (
                now - state.last_success_at > cfg.jwks_max_age_secs
            ):
                raise TokenVerificationError(
                    "token_jwks_unavailable",
                    "Issuer signing keys have expired and could not be refreshed.",
                    token_id=token_id,
                    key_id=kid,
                )

            if kid in state.jwks_keys:
                return state.jwks_keys[kid]

        raise TokenVerificationError(
            "token_unknown_kid",
            "Token signing key is unknown.",
            token_id=token_id,
            key_id=kid,
        )

    @staticmethod
    def _load_verification_key(
        jwt_mod: Any,
        raw_key: str | bytes | Mapping[str, Any],
        alg: str,
        token_id: str | None,
        kid: str,
    ) -> Any:
        if isinstance(raw_key, Mapping):
            key_alg = raw_key.get("alg")
            if key_alg is not None and key_alg != alg:
                raise TokenVerificationError(
                    "token_algorithm_mismatch",
                    "Token algorithm does not match signing key.",
                    token_id=token_id,
                    key_id=kid,
                )
            try:
                return jwt_mod.PyJWK.from_dict(dict(raw_key), algorithm=alg).key
            except (
                jwt_mod.PyJWTError,
                ValueError,
                TypeError,
                KeyError,
            ) as exc:
                raise TokenVerificationError(
                    "token_invalid_signature",
                    "Token signing key could not verify the declared algorithm.",
                    token_id=token_id,
                    key_id=kid,
                ) from exc
        return raw_key

    def verify(self, token: str) -> VerifiedTokenClaims:
        """Verify ``token`` against configured trusted issuers and return claims."""
        if not isinstance(token, str):
            raise TokenVerificationError(
                "token_malformed", "Token is malformed."
            )
        parts = token.split(".")
        if len(parts) != 3 or not all(
            bool(_BASE64URL_SEGMENT.fullmatch(part)) for part in parts
        ):
            raise TokenVerificationError(
                "token_malformed", "Token is malformed."
            )

        try:
            header = _decode_jwt_segment(parts[0])
            unverified_payload = _decode_jwt_segment(parts[1])
        except ValueError as exc:
            raise TokenVerificationError(
                "token_malformed", "Token is malformed."
            ) from exc

        raw_jti = unverified_payload.get("jti")
        token_id = raw_jti if isinstance(raw_jti, str) and raw_jti else None

        kid = header.get("kid")
        if not isinstance(kid, str) or not kid:
            raise TokenVerificationError(
                "token_missing_kid",
                "Token header is missing a key identifier.",
                token_id=token_id,
            )

        alg = header.get("alg")
        if not isinstance(alg, str) or not alg:
            raise TokenVerificationError(
                "token_malformed",
                "Token header is missing an algorithm.",
                token_id=token_id,
                key_id=kid,
            )

        iss = unverified_payload.get("iss")
        if not isinstance(iss, str) or iss not in self._issuers:
            raise TokenVerificationError(
                "token_unknown_issuer",
                "Token issuer is not trusted.",
                token_id=token_id,
                key_id=kid,
            )

        state = self._issuers[iss]
        cfg = state.config

        if alg not in cfg.algorithms or alg not in ALLOWED_TOKEN_ALGORITHMS:
            _LOGGER.debug(
                "Rejected token with disallowed algorithm token_id=%s key_id=%s",
                token_id,
                kid,
            )
            raise TokenVerificationError(
                "token_algorithm_mismatch",
                "Token algorithm is not allowed for this issuer.",
                token_id=token_id,
                key_id=kid,
            )

        raw_key = self._resolve_raw_key(state, kid, token_id)
        jwt_mod = _import_jwt()
        key = self._load_verification_key(jwt_mod, raw_key, alg, token_id, kid)

        try:
            decoded = jwt_mod.decode(
                token,
                key=key,
                algorithms=[alg],
                issuer=cfg.issuer,
                audience=list(cfg.audiences),
                leeway=cfg.clock_skew_secs,
                options={
                    "require": ["exp", "iss", "aud", "jti"],
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_nbf": True,
                    "verify_iss": True,
                    "verify_aud": True,
                },
            )
        except jwt_mod.ExpiredSignatureError as exc:
            raise TokenVerificationError(
                "token_expired",
                "Token has expired.",
                token_id=token_id,
                key_id=kid,
            ) from exc
        except jwt_mod.ImmatureSignatureError as exc:
            raise TokenVerificationError(
                "token_not_yet_valid",
                "Token is not yet valid.",
                token_id=token_id,
                key_id=kid,
            ) from exc
        except jwt_mod.InvalidAudienceError as exc:
            raise TokenVerificationError(
                "token_invalid_audience",
                "Token audience is not accepted.",
                token_id=token_id,
                key_id=kid,
            ) from exc
        except jwt_mod.InvalidIssuerError as exc:
            raise TokenVerificationError(
                "token_invalid_issuer",
                "Token issuer is invalid.",
                token_id=token_id,
                key_id=kid,
            ) from exc
        except jwt_mod.MissingRequiredClaimError as exc:
            raise TokenVerificationError(
                "token_missing_claim",
                "Token is missing a required claim.",
                token_id=token_id,
                key_id=kid,
            ) from exc
        except jwt_mod.InvalidAlgorithmError as exc:
            raise TokenVerificationError(
                "token_algorithm_mismatch",
                "Token algorithm is not allowed for this issuer.",
                token_id=token_id,
                key_id=kid,
            ) from exc
        except jwt_mod.InvalidSignatureError as exc:
            raise TokenVerificationError(
                "token_invalid_signature",
                "Token signature is invalid.",
                token_id=token_id,
                key_id=kid,
            ) from exc
        except jwt_mod.DecodeError as exc:
            raise TokenVerificationError(
                "token_malformed",
                "Token is malformed.",
                token_id=token_id,
                key_id=kid,
            ) from exc
        except jwt_mod.PyJWTError as exc:
            raise TokenVerificationError(
                "token_invalid_signature",
                "Token verification failed.",
                token_id=token_id,
                key_id=kid,
            ) from exc

        verified_jti = decoded.get("jti")
        if not isinstance(verified_jti, str) or not verified_jti.strip():
            raise TokenVerificationError(
                "token_missing_claim",
                "Token is missing a required claim.",
                key_id=kid,
            )

        expires_at = _optional_timestamp(decoded.get("exp"))
        if expires_at is None:
            raise TokenVerificationError(
                "token_missing_claim",
                "Token is missing a required claim.",
                token_id=verified_jti,
                key_id=kid,
            )

        if cfg.organization_id is not None:
            organization_id = cfg.organization_id
        else:
            assert cfg.organization_claim is not None
            raw_org = decoded.get(cfg.organization_claim)
            if not isinstance(raw_org, str) or not raw_org.strip():
                raise TokenVerificationError(
                    "token_invalid_organization",
                    "Token is missing a valid organization claim.",
                    token_id=verified_jti,
                    key_id=kid,
                )
            organization_id = raw_org

        if (
            cfg.allowed_organizations is not None
            and organization_id not in cfg.allowed_organizations
        ):
            raise TokenVerificationError(
                "token_invalid_organization",
                "Token organization is not permitted for this issuer.",
                token_id=verified_jti,
                key_id=kid,
            )

        raw_aud = decoded.get("aud")
        if isinstance(raw_aud, str):
            audience = (raw_aud,)
        elif isinstance(raw_aud, list):
            audience = tuple(str(item) for item in raw_aud)
        else:
            audience = ()

        raw_sub = decoded.get("sub")
        subject = raw_sub if isinstance(raw_sub, str) else None

        token_type: str | None = None
        for candidate in (
            decoded.get("kind"),
            decoded.get("token_use"),
            header.get("typ"),
        ):
            if isinstance(candidate, str) and candidate:
                token_type = candidate
                break

        _LOGGER.debug(
            "Verified signed token token_id=%s key_id=%s",
            verified_jti,
            kid,
        )

        return VerifiedTokenClaims(
            issuer=str(decoded["iss"]),
            subject=subject,
            audience=audience,
            token_id=verified_jti,
            key_id=kid,
            organization_id=organization_id,
            issued_at=_optional_timestamp(decoded.get("iat")),
            not_before=_optional_timestamp(decoded.get("nbf")),
            expires_at=expires_at,
            token_type=token_type,
            raw_claims=MappingProxyType(dict(decoded)),
        )
