"""Unit and HTTP integration tests for offline signed-token verification."""

from __future__ import annotations

import base64
import json
import logging
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from fastapi.testclient import TestClient

from bespokelabs.sandbox.authority import (
    TokenVerificationError,
    TokenVerifier,
    TrustedIssuerConfig,
    looks_like_jwt,
)
from bespokelabs.sandbox.control_plane.api import create_app
from bespokelabs.sandbox.control_plane.service import ControlPlane
from bespokelabs.sandbox.control_plane.store import SQLiteStore

ISSUER = "https://issuer.example"
AUDIENCE = "https://sandbox.example"


def _rsa_keypair() -> tuple[bytes, bytes]:
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = private.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = private.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv_pem, pub_pem


def _ec_keypair() -> tuple[bytes, bytes]:
    private = ec.generate_private_key(ec.SECP256R1())
    priv_pem = private.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = private.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv_pem, pub_pem


def _ed25519_keypair() -> tuple[bytes, bytes]:
    private = ed25519.Ed25519PrivateKey.generate()
    priv_pem = private.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = private.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return priv_pem, pub_pem


def _jwk_from_ec_pub(pub_pem: bytes, kid: str) -> dict[str, Any]:
    pub = serialization.load_pem_public_key(pub_pem)
    raw = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(pub))
    raw["kid"] = kid
    raw["use"] = "sig"
    return raw


def _make_claims(**overrides: Any) -> dict[str, Any]:
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "user-123",
        "jti": "tok-abc-123",
        "iat": now,
        "exp": now + 300,
    }
    claims.update(overrides)
    return claims


def _b64url(data: dict[str, Any]) -> str:
    return (
        base64.urlsafe_b64encode(json.dumps(data).encode("utf-8"))
        .decode("ascii")
        .rstrip("=")
    )


class LooksLikeJwtTest(unittest.TestCase):

    def test_distinguishes_jwt_from_api_keys(self) -> None:
        self.assertTrue(looks_like_jwt("eyJhbGciOiJFUzI1NiJ9.e30.c2ln"))
        self.assertFalse(looks_like_jwt("bsk_live_abc.def.ghi"))
        self.assertFalse(looks_like_jwt("bss_abc.def.ghi"))
        self.assertFalse(looks_like_jwt("bsk_live_1234567890"))
        self.assertFalse(looks_like_jwt("not-a-jwt"))
        self.assertFalse(looks_like_jwt("a.b"))
        self.assertFalse(looks_like_jwt("a..c"))
        self.assertFalse(looks_like_jwt("a.b.c.d"))
        self.assertFalse(looks_like_jwt(""))


class TrustedIssuerConfigTest(unittest.TestCase):

    def test_rejects_symmetric_and_none_algorithms(self) -> None:
        for bad_alg in ("HS256", "HS384", "HS512", "none", "NONE", "unknown"):
            with self.assertRaises(ValueError):
                TrustedIssuerConfig(
                    issuer=ISSUER,
                    audience=AUDIENCE,
                    algorithms=(bad_alg,),
                    public_keys={"k1": "pem"},
                    organization_id="org_1",
                )

    def test_requires_key_source_and_organization_mapping(self) -> None:
        with self.assertRaises(ValueError):
            TrustedIssuerConfig(
                issuer=ISSUER,
                audience=AUDIENCE,
                algorithms=("ES256",),
                organization_id="org_1",
            )
        with self.assertRaises(ValueError):
            TrustedIssuerConfig(
                issuer=ISSUER,
                audience=AUDIENCE,
                algorithms=("ES256",),
                public_keys={"k1": "pem"},
            )

    def test_rejects_duplicate_issuer(self) -> None:
        cfg = TrustedIssuerConfig(
            issuer=ISSUER,
            audience=AUDIENCE,
            algorithms=("ES256",),
            public_keys={"k1": "pem"},
            organization_id="org_1",
        )
        with self.assertRaises(ValueError):
            TokenVerifier([cfg, cfg])


class TokenVerifierTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls) -> None:
        cls.rsa_priv, cls.rsa_pub = _rsa_keypair()
        cls.ec_priv, cls.ec_pub = _ec_keypair()
        cls.ec_priv_2, cls.ec_pub_2 = _ec_keypair()
        cls.ed_priv, cls.ed_pub = _ed25519_keypair()

    def _verifier(self, **overrides: Any) -> TokenVerifier:
        params: dict[str, Any] = {
            "issuer": ISSUER,
            "audience": AUDIENCE,
            "algorithms": ("ES256",),
            "public_keys": {"ec-1": self.ec_pub},
            "organization_id": "org_1",
        }
        params.update(overrides)
        return TokenVerifier([TrustedIssuerConfig(**params)])

    def test_valid_rs256_es256_eddsa(self) -> None:
        verifier = TokenVerifier(
            [
                TrustedIssuerConfig(
                    issuer=ISSUER,
                    audience=AUDIENCE,
                    algorithms=("RS256", "ES256", "EdDSA"),
                    public_keys={
                        "rsa-1": self.rsa_pub,
                        "ec-1": self.ec_pub,
                        "ed-1": self.ed_pub,
                    },
                    organization_id="org_1",
                )
            ]
        )
        for alg, kid, priv in (
            ("RS256", "rsa-1", self.rsa_priv),
            ("ES256", "ec-1", self.ec_priv),
            ("EdDSA", "ed-1", self.ed_priv),
        ):
            token = jwt.encode(
                _make_claims(jti=f"jti-{alg}", kind="access"),
                priv,
                algorithm=alg,
                headers={"kid": kid},
            )
            claims = verifier.verify(token)
            self.assertEqual(claims.issuer, ISSUER)
            self.assertEqual(claims.audience, (AUDIENCE,))
            self.assertEqual(claims.token_id, f"jti-{alg}")
            self.assertEqual(claims.key_id, kid)
            self.assertEqual(claims.organization_id, "org_1")
            self.assertEqual(claims.subject, "user-123")
            self.assertEqual(claims.token_type, "access")

    def test_rotated_keys_both_active(self) -> None:
        verifier = self._verifier(
            public_keys={"ec-1": self.ec_pub, "ec-2": self.ec_pub_2}
        )
        t1 = jwt.encode(
            _make_claims(jti="j1"),
            self.ec_priv,
            algorithm="ES256",
            headers={"kid": "ec-1"},
        )
        t2 = jwt.encode(
            _make_claims(jti="j2"),
            self.ec_priv_2,
            algorithm="ES256",
            headers={"kid": "ec-2"},
        )
        self.assertEqual(verifier.verify(t1).key_id, "ec-1")
        self.assertEqual(verifier.verify(t2).key_id, "ec-2")

    def test_wrong_signature(self) -> None:
        verifier = self._verifier()
        token = jwt.encode(
            _make_claims(),
            self.ec_priv_2,
            algorithm="ES256",
            headers={"kid": "ec-1"},
        )
        with self.assertRaises(TokenVerificationError) as ctx:
            verifier.verify(token)
        self.assertEqual(ctx.exception.code, "token_invalid_signature")

    def test_wrong_issuer(self) -> None:
        verifier = self._verifier()
        token = jwt.encode(
            _make_claims(iss="https://other.example"),
            self.ec_priv,
            algorithm="ES256",
            headers={"kid": "ec-1"},
        )
        with self.assertRaises(TokenVerificationError) as ctx:
            verifier.verify(token)
        self.assertEqual(ctx.exception.code, "token_unknown_issuer")

    def test_wrong_audience(self) -> None:
        verifier = self._verifier()
        token = jwt.encode(
            _make_claims(aud="https://wrong.example"),
            self.ec_priv,
            algorithm="ES256",
            headers={"kid": "ec-1"},
        )
        with self.assertRaises(TokenVerificationError) as ctx:
            verifier.verify(token)
        self.assertEqual(ctx.exception.code, "token_invalid_audience")

    def test_expired_and_clock_skew(self) -> None:
        verifier = self._verifier(clock_skew_secs=30.0)
        now = int(time.time())
        within_skew = jwt.encode(
            _make_claims(exp=now - 10),
            self.ec_priv,
            algorithm="ES256",
            headers={"kid": "ec-1"},
        )
        self.assertEqual(verifier.verify(within_skew).token_id, "tok-abc-123")

        past_skew = jwt.encode(
            _make_claims(exp=now - 60),
            self.ec_priv,
            algorithm="ES256",
            headers={"kid": "ec-1"},
        )
        with self.assertRaises(TokenVerificationError) as ctx:
            verifier.verify(past_skew)
        self.assertEqual(ctx.exception.code, "token_expired")

    def test_not_yet_valid(self) -> None:
        verifier = self._verifier(clock_skew_secs=5.0)
        now = int(time.time())
        token = jwt.encode(
            _make_claims(nbf=now + 120),
            self.ec_priv,
            algorithm="ES256",
            headers={"kid": "ec-1"},
        )
        with self.assertRaises(TokenVerificationError) as ctx:
            verifier.verify(token)
        self.assertEqual(ctx.exception.code, "token_not_yet_valid")

    def test_unknown_kid(self) -> None:
        verifier = self._verifier()
        token = jwt.encode(
            _make_claims(),
            self.ec_priv,
            algorithm="ES256",
            headers={"kid": "ec-missing"},
        )
        with self.assertRaises(TokenVerificationError) as ctx:
            verifier.verify(token)
        self.assertEqual(ctx.exception.code, "token_unknown_kid")

    def test_algorithm_mismatch(self) -> None:
        verifier = self._verifier(
            algorithms=("ES256",),
            public_keys={"rsa-1": self.rsa_pub},
        )
        token = jwt.encode(
            _make_claims(),
            self.rsa_priv,
            algorithm="RS256",
            headers={"kid": "rsa-1"},
        )
        with self.assertRaises(TokenVerificationError) as ctx:
            verifier.verify(token)
        self.assertEqual(ctx.exception.code, "token_algorithm_mismatch")

    def test_missing_kid_and_missing_jti(self) -> None:
        verifier = self._verifier()
        no_kid = jwt.encode(_make_claims(), self.ec_priv, algorithm="ES256")
        with self.assertRaises(TokenVerificationError) as ctx:
            verifier.verify(no_kid)
        self.assertEqual(ctx.exception.code, "token_missing_kid")

        claims = _make_claims()
        del claims["jti"]
        no_jti = jwt.encode(
            claims,
            self.ec_priv,
            algorithm="ES256",
            headers={"kid": "ec-1"},
        )
        with self.assertRaises(TokenVerificationError) as ctx:
            verifier.verify(no_jti)
        self.assertEqual(ctx.exception.code, "token_missing_claim")

    def test_malformed_token(self) -> None:
        verifier = self._verifier()
        for bad in ("not.a", "a.b.c", f"{_b64url({'alg': 'ES256'})}.bad.sig"):
            with self.assertRaises(TokenVerificationError) as ctx:
                verifier.verify(bad)
            self.assertEqual(ctx.exception.code, "token_malformed")

    def test_organization_claim_and_allowlist(self) -> None:
        verifier = self._verifier(
            organization_id=None,
            organization_claim="org_id",
            allowed_organizations=frozenset({"org_a", "org_b"}),
        )
        ok = jwt.encode(
            _make_claims(org_id="org_a"),
            self.ec_priv,
            algorithm="ES256",
            headers={"kid": "ec-1"},
        )
        self.assertEqual(verifier.verify(ok).organization_id, "org_a")

        disallowed = jwt.encode(
            _make_claims(org_id="org_c"),
            self.ec_priv,
            algorithm="ES256",
            headers={"kid": "ec-1"},
        )
        with self.assertRaises(TokenVerificationError) as ctx:
            verifier.verify(disallowed)
        self.assertEqual(ctx.exception.code, "token_invalid_organization")

        missing = jwt.encode(
            _make_claims(),
            self.ec_priv,
            algorithm="ES256",
            headers={"kid": "ec-1"},
        )
        with self.assertRaises(TokenVerificationError) as ctx:
            verifier.verify(missing)
        self.assertEqual(ctx.exception.code, "token_invalid_organization")

    def test_jwks_caching_rate_limit_and_stale_fail_closed(self) -> None:
        clock_now = [1000.0]
        calls = [0]
        jwk_1 = _jwk_from_ec_pub(self.ec_pub, "ec-1")
        jwk_2 = _jwk_from_ec_pub(self.ec_pub_2, "ec-2")
        state = {"keys": [jwk_1], "fail": False}

        def fetcher(url: str) -> dict[str, Any]:
            self.assertEqual(url, f"{ISSUER}/.well-known/jwks.json")
            calls[0] += 1
            if state["fail"]:
                raise OSError("connection refused")
            return {"keys": list(state["keys"])}

        verifier = TokenVerifier(
            [
                TrustedIssuerConfig(
                    issuer=ISSUER,
                    audience=AUDIENCE,
                    algorithms=("ES256",),
                    jwks_url=f"{ISSUER}/.well-known/jwks.json",
                    jwks_refresh_secs=60.0,
                    jwks_max_age_secs=300.0,
                    jwks_min_refetch_interval_secs=10.0,
                    jwks_fetcher=fetcher,
                    organization_id="org_1",
                )
            ],
            clock=lambda: clock_now[0],
        )

        tok_1 = jwt.encode(
            _make_claims(jti="j1"),
            self.ec_priv,
            algorithm="ES256",
            headers={"kid": "ec-1"},
        )
        tok_2 = jwt.encode(
            _make_claims(jti="j2"),
            self.ec_priv_2,
            algorithm="ES256",
            headers={"kid": "ec-2"},
        )

        # First verify fetches JWKS; second uses cache.
        self.assertEqual(verifier.verify(tok_1).token_id, "j1")
        self.assertEqual(calls[0], 1)
        clock_now[0] = 1005.0
        self.assertEqual(verifier.verify(tok_1).token_id, "j1")
        self.assertEqual(calls[0], 1)

        # Unknown kid within min_refetch_interval does NOT refetch.
        state["keys"] = [jwk_1, jwk_2]
        with self.assertRaises(TokenVerificationError) as ctx:
            verifier.verify(tok_2)
        self.assertEqual(ctx.exception.code, "token_unknown_kid")
        self.assertEqual(calls[0], 1)

        # Past min_refetch_interval, unknown kid triggers one refetch and succeeds.
        clock_now[0] = 1011.0
        self.assertEqual(verifier.verify(tok_2).token_id, "j2")
        self.assertEqual(calls[0], 2)

        # JWKS down past refresh TTL, within max_age -> serves stale cache.
        state["fail"] = True
        clock_now[0] = 1100.0
        self.assertEqual(verifier.verify(tok_1).token_id, "j1")
        self.assertEqual(calls[0], 3)

        # JWKS down past max_age (last success at 1011 + 300 = 1311) -> fails closed.
        clock_now[0] = 1350.0
        with self.assertRaises(TokenVerificationError) as ctx:
            verifier.verify(tok_1)
        self.assertEqual(ctx.exception.code, "token_jwks_unavailable")
        self.assertEqual(calls[0], 4)

    def test_raw_token_never_leaks(self) -> None:
        verifier = self._verifier()
        valid_token = jwt.encode(
            _make_claims(secret_claim="do-not-print-me"),
            self.ec_priv,
            algorithm="ES256",
            headers={"kid": "ec-1"},
        )
        with self.assertLogs(
            "bespokelabs.sandbox.authority.tokens", level=logging.DEBUG
        ) as logs:
            claims = verifier.verify(valid_token)
        self.assertNotIn(valid_token, repr(claims))
        self.assertNotIn("do-not-print-me", repr(claims))
        for record in logs.output:
            self.assertNotIn(valid_token, record)
            self.assertNotIn("do-not-print-me", record)

        bad_token = jwt.encode(
            _make_claims(),
            self.ec_priv_2,
            algorithm="ES256",
            headers={"kid": "ec-1"},
        )
        captured_records: list[str] = []

        class _ListHandler(logging.Handler):

            def emit(self, record: logging.LogRecord) -> None:
                captured_records.append(self.format(record))

        logger = logging.getLogger("bespokelabs.sandbox.authority.tokens")
        handler = _ListHandler(level=logging.DEBUG)
        prev_level = logger.level
        logger.setLevel(logging.DEBUG)
        logger.addHandler(handler)
        try:
            with self.assertRaises(TokenVerificationError) as ctx:
                verifier.verify(bad_token)
        finally:
            logger.removeHandler(handler)
            logger.setLevel(prev_level)
        self.assertEqual(ctx.exception.code, "token_invalid_signature")
        self.assertNotIn(bad_token, str(ctx.exception))
        self.assertNotIn(bad_token, repr(ctx.exception))
        for record in captured_records:
            self.assertNotIn(bad_token, record)

    def test_initial_jwks_failure_is_rate_limited(self) -> None:
        clock_now = [1000.0]
        calls = [0]
        state = {"fail": True}
        jwk_1 = _jwk_from_ec_pub(self.ec_pub, "ec-1")

        def fetcher(_url: str) -> dict[str, Any]:
            calls[0] += 1
            if state["fail"]:
                raise OSError("connection refused")
            return {"keys": [jwk_1]}

        verifier = TokenVerifier(
            [
                TrustedIssuerConfig(
                    issuer=ISSUER,
                    audience=AUDIENCE,
                    algorithms=("ES256",),
                    jwks_url=f"{ISSUER}/.well-known/jwks.json",
                    jwks_min_refetch_interval_secs=10.0,
                    jwks_fetcher=fetcher,
                    organization_id="org_1",
                )
            ],
            clock=lambda: clock_now[0],
        )
        token = jwt.encode(
            _make_claims(),
            self.ec_priv,
            algorithm="ES256",
            headers={"kid": "ec-1"},
        )
        with self.assertRaises(TokenVerificationError) as ctx:
            verifier.verify(token)
        self.assertEqual(ctx.exception.code, "token_jwks_unavailable")
        self.assertEqual(calls[0], 1)

        # Repeated attempts within min_refetch_interval do not hammer JWKS.
        clock_now[0] = 1005.0
        with self.assertRaises(TokenVerificationError) as ctx:
            verifier.verify(token)
        self.assertEqual(ctx.exception.code, "token_jwks_unavailable")
        self.assertEqual(calls[0], 1)

        # Once interval elapses, retry runs and recovers.
        state["fail"] = False
        clock_now[0] = 1011.0
        self.assertEqual(verifier.verify(token).key_id, "ec-1")
        self.assertEqual(calls[0], 2)

    def test_deeply_nested_json_returns_token_malformed(self) -> None:
        verifier = self._verifier()
        nested = "[" * 5000 + "]" * 5000
        seg = (
            base64.urlsafe_b64encode(nested.encode("ascii"))
            .decode("ascii")
            .rstrip("=")
        )
        with self.assertRaises(TokenVerificationError) as ctx:
            verifier.verify(f"{seg}.{seg}.sig")
        self.assertEqual(ctx.exception.code, "token_malformed")

    def test_malformed_jwk_returns_token_verification_error(self) -> None:
        verifier = self._verifier(public_keys={"ec-1": {"kty": "EC", "x": "!"}})
        token = jwt.encode(
            _make_claims(),
            self.ec_priv,
            algorithm="ES256",
            headers={"kid": "ec-1"},
        )
        with self.assertRaises(TokenVerificationError):
            verifier.verify(token)


class ControlPlaneTokenAuthHttpTest(unittest.TestCase):

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.tmpdir.name) / "cp.db")
        self.store = SQLiteStore(self.db_path, key_pepper="test-pepper")
        self.org = self.store.create_organization("Example Org")
        self.api_key = self.store.issue_api_key(
            self.org["id"], name="root", scopes=("*",)
        )
        self.ec_priv, self.ec_pub = _ec_keypair()
        self.verifier = TokenVerifier(
            [
                TrustedIssuerConfig(
                    issuer=ISSUER,
                    audience=AUDIENCE,
                    algorithms=("ES256",),
                    public_keys={"ec-1": self.ec_pub},
                    organization_id=self.org["id"],
                )
            ]
        )
        self.cp = ControlPlane(self.store, allowed_backends=["local"])
        self.app = create_app(
            self.cp,
            admin_token="admin-secret",
            token_verifier=self.verifier,
        )
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        self.cp.close()
        self.tmpdir.cleanup()

    def test_api_key_unchanged_and_jwt_errors_return_401(self) -> None:
        ok = self.client.get(
            "/v1/session",
            headers={"Authorization": f"Bearer {self.api_key.secret}"},
        )
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.json()["auth_mode"], "api_key")

        expired = jwt.encode(
            _make_claims(exp=int(time.time()) - 120),
            self.ec_priv,
            algorithm="ES256",
            headers={"kid": "ec-1"},
        )
        resp = self.client.get(
            "/v1/session",
            headers={"Authorization": f"Bearer {expired}"},
        )
        self.assertEqual(resp.status_code, 401)
        self.assertEqual(
            resp.headers.get("www-authenticate"),
            'Bearer error="invalid_token"',
        )
        self.assertEqual(resp.json()["detail"]["code"], "token_expired")
        self.assertNotIn(expired, resp.text)

    def test_valid_jwt_attaches_claims_and_has_no_wildcard_scopes(self) -> None:
        token = jwt.encode(
            _make_claims(jti="jti-http-1"),
            self.ec_priv,
            algorithm="ES256",
            headers={"kid": "ec-1"},
        )
        captured: dict[str, Any] = {}

        @self.app.middleware("http")
        async def capture_state(request, call_next):
            response = await call_next(request)
            captured["claims"] = getattr(request.state, "token_claims", None)
            return response

        session_resp = self.client.get(
            "/v1/session",
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(session_resp.status_code, 200)
        body = session_resp.json()
        self.assertEqual(body["auth_mode"], "signed_token")
        self.assertEqual(body["api_key_id"], "tok:jti-http-1")
        self.assertEqual(body["scopes"], [])
        self.assertIsNotNone(captured["claims"])
        self.assertEqual(captured["claims"].token_id, "jti-http-1")

        # Scoped route is denied (no wildcard scope granted).
        list_resp = self.client.get(
            "/v1/sandboxes",
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(list_resp.status_code, 403)

        # Audited mutating route returns 403 cleanly without FK errors.
        create_resp = self.client.post(
            "/v1/sandboxes",
            headers={"Authorization": f"Bearer {token}"},
            json={"backend": "local"},
        )
        self.assertEqual(create_resp.status_code, 403)

    def test_without_verifier_jwt_falls_through_to_api_key_auth(self) -> None:
        plain_app = create_app(self.cp, admin_token="admin-secret")
        plain_client = TestClient(plain_app)
        token = jwt.encode(
            _make_claims(),
            self.ec_priv,
            algorithm="ES256",
            headers={"kid": "ec-1"},
        )
        resp = plain_client.get(
            "/v1/session",
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(resp.status_code, 401)
        self.assertIsInstance(resp.json()["detail"], str)

    def test_bearer_jwt_with_dashboard_cookie_precedence_and_logout(
        self,
    ) -> None:
        login_resp = self.client.post(
            "/v1/dashboard/session",
            json={"api_key": self.api_key.secret},
        )
        self.assertEqual(login_resp.status_code, 200)
        cookie = login_resp.cookies.get("bespoke_dashboard_session")
        self.assertIsNotNone(cookie)

        token = jwt.encode(
            _make_claims(jti="jti-combo-1"),
            self.ec_priv,
            algorithm="ES256",
            headers={"kid": "ec-1"},
        )
        # /v1/session reports signed_token when authenticated by Bearer JWT.
        session_resp = self.client.get(
            "/v1/session",
            headers={"Authorization": f"Bearer {token}"},
            cookies={"bespoke_dashboard_session": str(cookie)},
        )
        self.assertEqual(session_resp.status_code, 200)
        self.assertEqual(session_resp.json()["auth_mode"], "signed_token")

        # DELETE /v1/dashboard/session audits with api_key_id=None (no FK error).
        logout_resp = self.client.delete(
            "/v1/dashboard/session",
            headers={"Authorization": f"Bearer {token}"},
            cookies={"bespoke_dashboard_session": str(cookie)},
        )
        self.assertEqual(logout_resp.status_code, 204)
