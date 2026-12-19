"""Tests for per-resource signed token scopes and exhaustive route mapping."""

from __future__ import annotations

import re
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

from bespokelabs.sandbox.authority import (
    ACTION_TO_API_KEY_SCOPE,
    MAX_TOKEN_RESOURCES,
    ROUTE_ACTION_MAP,
    TOKEN_ACTIONS,
    TokenVerifier,
    TrustedIssuerConfig,
    authorize_per_resource_token,
)
from bespokelabs.sandbox.authority.errors import ControlPlaneError
from bespokelabs.sandbox.authority.models import Principal
from bespokelabs.sandbox.authority.scopes import TokenScopeError
from bespokelabs.sandbox.jobs.api import HostedJobConfiguration
from bespokelabs.sandbox.jobs.app import create_job_app
from bespokelabs.sandbox.jobs.store import HostedJobRepository, hosted_job_hmac
from bespokelabs.sandbox.sandboxes.api import create_app
from bespokelabs.sandbox.sandboxes.service import SandboxService
from bespokelabs.sandbox.sandboxes.store import SQLiteStore
from tests.test_control_plane import FakeFactory
from tests.test_hosted_jobs import Harness

ROOT = Path(__file__).resolve().parents[1]
ISSUER = "https://issuer.example"
AUDIENCE = "https://sandbox.example"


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


def _sign(priv_pem: bytes, **claims: Any) -> str:
    now = int(time.time())
    payload: dict[str, Any] = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "jti": f"tok-{time.time_ns()}",
        "iat": now,
        "exp": now + 300,
    }
    payload.update(claims)
    return jwt.encode(
        payload, priv_pem, algorithm="ES256", headers={"kid": "k1"}
    )


def _collect_v1_routes(app: Any) -> set[tuple[str, str]]:
    found: set[tuple[str, str]] = set()
    for route in app.routes:
        if not isinstance(route, APIRoute):
            continue
        if not route.path.startswith("/v1/"):
            continue
        for method in route.methods:
            if method in {"HEAD", "OPTIONS"}:
                continue
            found.add((method, route.path))
    return found


def _parse_doc_route_table() -> (
    dict[tuple[str, str], tuple[str, str, str, str]]
):
    doc = (ROOT / "docs" / "CONTROL_PLANE_API.md").read_text(encoding="utf-8")
    match = re.search(
        r"<!-- ROUTE_ACTION_MAP_START -->\s*(.*?)\s*<!-- ROUTE_ACTION_MAP_END -->",
        doc,
        flags=re.DOTALL,
    )
    assert match is not None, "Missing ROUTE_ACTION_MAP markers in docs"
    rows: dict[tuple[str, str], tuple[str, str, str, str]] = {}
    for raw_line in match.group(1).splitlines():
        line = raw_line.strip()
        if (
            not line.startswith("|")
            or line.startswith("|---")
            or "| Method |" in line
        ):
            continue
        cells = [
            ", ".join(
                part.strip().strip("`") for part in cell.strip().split(",")
            )
            for cell in line.strip("|").split("|")
        ]
        assert len(cells) == 6, f"Unexpected table row: {line}"
        method, route, action, kind, param, scope = cells
        key = (method, route)
        assert key not in rows, f"Duplicate route in docs table: {key}"
        rows[key] = (action, kind, param, scope)
    return rows


class RouteMapContractTest(unittest.TestCase):
    """Ensure ROUTE_ACTION_MAP and docs cover every /v1 route exhaustively."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.harness = Harness(str(Path(self.tmpdir.name) / "jobs.db"))
        self.job_config = HostedJobConfiguration(
            bindings=(self.harness.configured(),),
            submit_bindings={
                self.harness.binding.id: self.harness.binding.version
            },
            hmac_secret=self.harness.pepper,
            admit=lambda principal, binding, spec: True,
        )
        self.store = SQLiteStore(
            str(Path(self.tmpdir.name) / "cp.db"), key_pepper="pepper"
        )
        self.cp = SandboxService(self.store, allowed_backends={"local"})

    def tearDown(self) -> None:
        self.cp.close()
        self.tmpdir.cleanup()

    def test_every_v1_route_is_mapped_and_no_stale_entries(self) -> None:
        cp_app = create_app(
            self.cp,
            hosted_job_configuration=self.job_config,
            job_repository=self.harness.repository,
        )
        job_app = create_job_app(
            authority=self.store,
            repository=self.harness.repository,
            configuration=self.job_config,
        )
        cp_routes = _collect_v1_routes(cp_app)
        job_routes = _collect_v1_routes(job_app)
        all_routes = cp_routes | job_routes

        missing = all_routes - set(ROUTE_ACTION_MAP.keys())
        extra = set(ROUTE_ACTION_MAP.keys()) - all_routes
        self.assertEqual(missing, set(), f"Unmapped routes: {sorted(missing)}")
        self.assertEqual(
            extra, set(), f"Stale route-map entries: {sorted(extra)}"
        )
        self.assertTrue(job_routes.issubset(cp_routes))

    def test_docs_route_table_matches_route_action_map(self) -> None:
        doc_rows = _parse_doc_route_table()
        self.assertEqual(set(doc_rows.keys()), set(ROUTE_ACTION_MAP.keys()))
        for key, descriptor in ROUTE_ACTION_MAP.items():
            action, kind, param, scope = doc_rows[key]
            if descriptor.action is None:
                self.assertEqual(action, "denied", f"Mismatch for {key}")
                self.assertEqual((kind, param, scope), ("—", "—", "—"))
            else:
                self.assertEqual(
                    action, descriptor.action, f"Mismatch for {key}"
                )
                self.assertEqual(kind, descriptor.resource_kind)
                self.assertEqual(param, descriptor.resource_param)
                self.assertEqual(
                    scope, ", ".join(sorted(descriptor.api_key_scopes))
                )

    def test_all_token_actions_have_api_key_scope_mapping(self) -> None:
        mapped_actions = {action for _, action in ACTION_TO_API_KEY_SCOPE}
        self.assertEqual(mapped_actions, TOKEN_ACTIONS)
        self.assertEqual(
            ACTION_TO_API_KEY_SCOPE[("sandbox", "read_status")],
            "sandboxes:read",
        )
        self.assertEqual(
            ACTION_TO_API_KEY_SCOPE[("job", "read_status")],
            "jobs:read",
        )


class PerResourceTokenHttpTest(unittest.TestCase):
    """End-to-end HTTP enforcement across control-plane and hosted-job apps."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.tmpdir.name) / "shared.db")
        self.store = SQLiteStore(self.db_path, key_pepper="test-pepper")
        self.harness = Harness(self.db_path)
        self.org_a = self.harness.org
        self.org_b = self.harness.other_org
        self.key_a = self.store.issue_api_key(
            self.org_a, name="org-a-root", scopes=("*",)
        )
        self.key_b = self.store.issue_api_key(
            self.org_b, name="org-b-root", scopes=("*",)
        )
        self.priv, self.pub = _ec_keypair()
        self.verifier = TokenVerifier(
            [
                TrustedIssuerConfig(
                    issuer=ISSUER,
                    audience=AUDIENCE,
                    algorithms=("ES256",),
                    public_keys={"k1": self.pub},
                    organization_claim="org_id",
                    allowed_organizations=frozenset({self.org_a, self.org_b}),
                    clock_skew_secs=0.0,
                )
            ]
        )
        self.job_config = HostedJobConfiguration(
            bindings=(self.harness.configured(),),
            submit_bindings={
                self.harness.binding.id: self.harness.binding.version
            },
            hmac_secret=self.harness.pepper,
            admit=lambda principal, binding, spec: True,
        )
        self.job_repo = HostedJobRepository(
            self.store.connect, hosted_job_hmac(self.harness.pepper)
        )
        self.factory = FakeFactory()
        self.cp = SandboxService(
            self.store,
            sandbox_factory=self.factory,
            allowed_backends={"local"},
        )
        self.app = create_app(
            self.cp,
            admin_token="admin-secret",
            hosted_job_configuration=self.job_config,
            job_repository=self.job_repo,
            token_verifier=self.verifier,
            token_stream_grace_secs=0.05,
        )
        self.job_app = create_job_app(
            authority=self.store,
            repository=self.job_repo,
            configuration=self.job_config,
            token_verifier=self.verifier,
            token_stream_grace_secs=0.05,
        )
        self.client = TestClient(self.app)
        self.job_client = TestClient(self.job_app)

    def tearDown(self) -> None:
        self.cp.close()
        self.tmpdir.cleanup()

    def _create_sandbox(self, api_key: str) -> dict[str, Any]:
        resp = self.client.post(
            "/v1/sandboxes",
            headers={"Authorization": f"Bearer {api_key}"},
            json={"backend": "local"},
        )
        self.assertEqual(resp.status_code, 201, resp.text)
        return resp.json()

    def _create_job(self, api_key: str, idem: str) -> dict[str, Any]:
        resp = self.client.post(
            "/v1/jobs",
            headers={
                "Authorization": f"Bearer {api_key}",
                "Idempotency-Key": idem,
            },
            json={
                "binding_id": self.harness.binding.id,
                "spec": {"command": "printf hello"},
            },
        )
        self.assertEqual(resp.status_code, 202, resp.text)
        return resp.json()

    def _token(self, org_id: str, **claims: Any) -> dict[str, str]:
        tok = _sign(self.priv, org_id=org_id, **claims)
        return {"Authorization": f"Bearer {tok}"}

    def test_valid_sandbox_read_and_heartbeat_and_api_key_unchanged(
        self,
    ) -> None:
        sbx = self._create_sandbox(self.key_a.secret)
        sbx_id = sbx["id"]

        # Read status allowed with matching resource & action.
        headers = self._token(
            self.org_a,
            token_type="resource",
            resource_kind="sandbox",
            resource=sbx_id,
            actions=["read_status"],
        )
        resp = self.client.get(f"/v1/sandboxes/{sbx_id}", headers=headers)
        self.assertEqual(resp.status_code, 200, resp.text)
        self.assertEqual(resp.json()["id"], sbx_id)

        # Read resources allowed with read_resources action (requires both
        # sandboxes:read and usage:read downstream).
        res_headers = self._token(
            self.org_a,
            token_type="resource",
            resource_kind="sandbox",
            resource=sbx_id,
            actions=["read_resources"],
        )
        res_resp = self.client.get(
            f"/v1/sandboxes/{sbx_id}/resources", headers=res_headers
        )
        self.assertEqual(res_resp.status_code, 200, res_resp.text)

        # Heartbeat allowed with heartbeat action, keeps version unchanged.
        hb_headers = self._token(
            self.org_a,
            token_use="resource",
            resource=sbx_id,
            actions=["heartbeat"],
        )
        before_version = sbx["version"]
        before_activity = sbx.get("last_activity_at")
        self.assertIsNotNone(before_activity)
        future_now = datetime.fromisoformat(before_activity) + timedelta(
            seconds=60
        )
        with patch.object(self.cp, "_now", return_value=future_now):
            hb_resp = self.client.post(
                f"/v1/sandboxes/{sbx_id}/heartbeat", headers=hb_headers
            )
        self.assertEqual(hb_resp.status_code, 200, hb_resp.text)
        self.assertEqual(hb_resp.json()["version"], before_version)
        self.assertIsNotNone(hb_resp.json()["last_activity_at"])
        self.assertGreater(hb_resp.json()["last_activity_at"], before_activity)

        # API key still works on heartbeat and terminate.
        api_hb = self.client.post(
            f"/v1/sandboxes/{sbx_id}/heartbeat",
            headers={"Authorization": f"Bearer {self.key_a.secret}"},
        )
        self.assertEqual(api_hb.status_code, 200)

        del_resp = self.client.delete(
            f"/v1/sandboxes/{sbx_id}",
            headers={"Authorization": f"Bearer {self.key_a.secret}"},
        )
        self.assertEqual(del_resp.status_code, 200)

        # Heartbeat on terminated sandbox returns 409.
        hb_after = self.client.post(
            f"/v1/sandboxes/{sbx_id}/heartbeat", headers=hb_headers
        )
        self.assertEqual(hb_after.status_code, 409)

    def test_multiple_resources_list_enforced(self) -> None:
        sbx1 = self._create_sandbox(self.key_a.secret)["id"]
        sbx2 = self._create_sandbox(self.key_a.secret)["id"]
        sbx3 = self._create_sandbox(self.key_a.secret)["id"]

        headers = self._token(
            self.org_a,
            resources=[sbx1, sbx2],
            actions=["read_status"],
        )
        self.assertEqual(
            self.client.get(
                f"/v1/sandboxes/{sbx1}", headers=headers
            ).status_code,
            200,
        )
        self.assertEqual(
            self.client.get(
                f"/v1/sandboxes/{sbx2}", headers=headers
            ).status_code,
            200,
        )
        denied = self.client.get(f"/v1/sandboxes/{sbx3}", headers=headers)
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(
            denied.json()["detail"]["code"], "token_resource_not_allowed"
        )

    def test_wrong_resource_missing_action_and_kind_mismatch(self) -> None:
        sbx1 = self._create_sandbox(self.key_a.secret)["id"]
        sbx2 = self._create_sandbox(self.key_a.secret)["id"]

        # Wrong resource ID.
        resp = self.client.get(
            f"/v1/sandboxes/{sbx2}",
            headers=self._token(
                self.org_a, resource=sbx1, actions=["read_status"]
            ),
        )
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(
            resp.json()["detail"]["code"], "token_resource_not_allowed"
        )

        # Missing action (even when mapped to the same API-key scope sandboxes:execute).
        resp = self.client.get(
            f"/v1/sandboxes/{sbx1}/files",
            headers=self._token(self.org_a, resource=sbx1, actions=["exec"]),
        )
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(
            resp.json()["detail"]["code"], "token_action_not_allowed"
        )

        # Resource kind mismatch.
        resp = self.client.get(
            f"/v1/sandboxes/{sbx1}",
            headers=self._token(
                self.org_a,
                resource_kind="job",
                resource=sbx1,
                actions=["read_status"],
            ),
        )
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(
            resp.json()["detail"]["code"], "token_resource_not_allowed"
        )

    def test_wildcards_and_invalid_scopes_rejected(self) -> None:
        sbx1 = self._create_sandbox(self.key_a.secret)["id"]

        wildcard_cases = [
            {"resource": "*", "actions": ["read_status"]},
            {"resource": "sbx_*", "actions": ["read_status"]},
            {"resource": "sbx_?", "actions": ["read_status"]},
            {"resources": [sbx1, "*"], "actions": ["read_status"]},
            {"resource": sbx1, "actions": ["*"]},
            {"resource": sbx1, "actions": ["read_*"]},
        ]
        for claims in wildcard_cases:
            resp = self.client.get(
                f"/v1/sandboxes/{sbx1}",
                headers=self._token(self.org_a, **claims),
            )
            self.assertEqual(resp.status_code, 403, f"Failed for {claims}")
            self.assertEqual(
                resp.json()["detail"]["code"],
                "token_wildcard_forbidden",
                f"Failed for {claims}",
            )

        invalid_cases = [
            {"token_type": "resource"},
            {"resource": sbx1},
            {"actions": ["read_status"]},
            {"resource": sbx1, "resources": [sbx1], "actions": ["read_status"]},
            {"resources": [], "actions": ["read_status"]},
            {
                "resources": [
                    f"id-{i}" for i in range(MAX_TOKEN_RESOURCES + 1)
                ],
                "actions": ["read_status"],
            },
            {"resource": "", "actions": ["read_status"]},
            {"resource": sbx1, "actions": []},
            {"resource": sbx1, "actions": ["unknown_action"]},
            {
                "resource": sbx1,
                "resource_kind": "cluster",
                "actions": ["read_status"],
            },
        ]
        for claims in invalid_cases:
            resp = self.client.get(
                f"/v1/sandboxes/{sbx1}",
                headers=self._token(self.org_a, **claims),
            )
            self.assertEqual(resp.status_code, 403, f"Failed for {claims}")
            self.assertEqual(
                resp.json()["detail"]["code"],
                "token_invalid_scope",
                f"Failed for {claims}",
            )

    def test_list_create_and_admin_routes_refused(self) -> None:
        headers = self._token(
            self.org_a,
            token_type="resource",
            resource="sbx-1",
            actions=sorted(TOKEN_ACTIONS),
        )
        checks = [
            ("GET", "/v1/sandboxes", None),
            ("POST", "/v1/sandboxes", {"backend": "local"}),
            ("POST", "/v1/sandboxes/terminate", {"labels": {"a": "b"}}),
            ("GET", "/v1/snapshots", None),
            ("GET", "/v1/jobs", None),
            ("POST", "/v1/jobs", {}),
            ("GET", "/v1/costs", None),
            ("GET", "/v1/audit", None),
            ("GET", "/v1/session", None),
            ("GET", "/v1/api-keys", None),
        ]
        for method, path, body in checks:
            resp = self.client.request(method, path, headers=headers, json=body)
            self.assertEqual(
                resp.status_code, 403, f"{method} {path}: {resp.text}"
            )
            self.assertEqual(
                resp.json()["detail"]["code"],
                "token_route_not_allowed",
                f"{method} {path}: {resp.text}",
            )

        # Also check standalone jobs app refuses list & create.
        for method, path in (("GET", "/v1/jobs"), ("POST", "/v1/jobs")):
            resp = self.job_client.request(method, path, headers=headers)
            self.assertEqual(resp.status_code, 403)
            self.assertEqual(
                resp.json()["detail"]["code"], "token_route_not_allowed"
            )

    def test_org_mismatch_refused_for_sandbox_and_job(self) -> None:
        sbx_b = self._create_sandbox(self.key_b.secret)["id"]
        job_b = self._create_job(self.key_b.secret, "idem-org-b")["id"]

        # Confirm both resources are reachable by org B's own API key first.
        self.assertEqual(
            self.client.get(
                f"/v1/sandboxes/{sbx_b}",
                headers={"Authorization": f"Bearer {self.key_b.secret}"},
            ).status_code,
            200,
        )
        self.assertEqual(
            self.job_client.get(
                f"/v1/jobs/{job_b}",
                headers={"Authorization": f"Bearer {self.key_b.secret}"},
            ).status_code,
            200,
        )

        # Token issued for org A naming org B's sandbox.
        sbx_resp = self.client.get(
            f"/v1/sandboxes/{sbx_b}",
            headers=self._token(
                self.org_a,
                resource_kind="sandbox",
                resource=sbx_b,
                actions=["read_status"],
            ),
        )
        self.assertIn(sbx_resp.status_code, {403, 404})

        # Token issued for org A naming org B's job.
        job_resp = self.job_client.get(
            f"/v1/jobs/{job_b}",
            headers=self._token(
                self.org_a,
                resource_kind="job",
                resource=job_b,
                actions=["read_status"],
            ),
        )
        self.assertIn(job_resp.status_code, {403, 404})

    def test_valid_job_read_on_both_apps(self) -> None:
        job_id = self._create_job(self.key_a.secret, "idem-read-1")["id"]
        headers = self._token(
            self.org_a,
            token_type="resource",
            resource_kind="job",
            resource=job_id,
            actions=["read_status"],
        )
        r1 = self.client.get(f"/v1/jobs/{job_id}", headers=headers)
        self.assertEqual(r1.status_code, 200, r1.text)
        self.assertEqual(r1.json()["id"], job_id)

        r2 = self.job_client.get(f"/v1/jobs/{job_id}", headers=headers)
        self.assertEqual(r2.status_code, 200, r2.text)
        self.assertEqual(r2.json()["id"], job_id)

        # Wrong action on job route.
        denied = self.job_client.post(
            f"/v1/jobs/{job_id}/cancel", headers=headers
        )
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(
            denied.json()["detail"]["code"], "token_action_not_allowed"
        )

    def test_unmapped_route_fails_closed(self) -> None:
        with self.assertRaises(TokenScopeError) as ctx:
            claims = self.verifier.verify(
                _sign(
                    self.priv,
                    org_id=self.org_a,
                    resource="sbx-1",
                    actions=["read_status"],
                )
            )
            authorize_per_resource_token(
                claims,
                method="GET",
                route_template="/v1/sandboxes/{sandbox_id}/unmapped",
                path_params={"sandbox_id": "sbx-1"},
            )
        self.assertEqual(ctx.exception.code, "token_route_not_allowed")

    def test_sse_stream_closes_cleanly_on_token_expiry_without_cancelling(
        self,
    ) -> None:
        job_id = self._create_job(self.key_a.secret, "idem-stream-1")["id"]
        observed_stop: list[threading.Event] = []
        closed_cleanly = threading.Event()

        def fake_stream(
            principal: Any,
            jid: str,
            *,
            tail: int,
            follow: bool,
            stop_event: threading.Event | None = None,
        ):
            assert stop_event is not None
            observed_stop.append(stop_event)
            try:
                yield "line-1\n"
                stop_event.wait(timeout=6.0)
            finally:
                closed_cleanly.set()

        # Token expires in ~2-3 seconds; grace is 0.05s.
        short_exp = int(time.time()) + 3
        headers = self._token(
            self.org_a,
            token_type="resource",
            resource_kind="job",
            resource=job_id,
            actions=["stream_logs"],
            exp=short_exp,
        )
        with patch.object(
            self.job_app.state.hosted_jobs,
            "stream_logs",
            side_effect=fake_stream,
        ):
            resp = self.job_client.get(
                f"/v1/jobs/{job_id}/logs/stream?follow=true",
                headers=headers,
            )

        self.assertEqual(resp.status_code, 200, resp.text)
        body = resp.text
        self.assertIn("event: token_expired\n", body)
        self.assertIn('"code": "token_expired"', body)
        self.assertIn('"chunk": "line-1\\n"', body)

        self.assertEqual(len(observed_stop), 1)
        self.assertTrue(observed_stop[0].is_set())
        self.assertTrue(closed_cleanly.is_set())

        # Job must NOT be cancelled when the token expires.
        self.assertEqual(self.harness.backend.cancels, 0)
        status_resp = self.job_client.get(
            f"/v1/jobs/{job_id}",
            headers={"Authorization": f"Bearer {self.key_a.secret}"},
        )
        self.assertEqual(status_resp.status_code, 200)
        self.assertFalse(status_resp.json()["cancel_requested"])

    def test_stream_logs_delayed_first_pull_then_error_not_dropped(
        self,
    ) -> None:
        job_id = self._create_job(self.key_a.secret, "idem-stream-err")["id"]
        service = self.job_app.state.hosted_jobs
        principal = Principal(self.org_a, self.key_a.id, frozenset({"*"}))
        pulls = 0
        pull_lock = threading.Lock()

        def delayed_then_fail(
            record: Any,
            *,
            tail: int,
            follow: bool,
            stop_event: threading.Event | None = None,
        ):
            nonlocal pulls
            with pull_lock:
                pulls += 1
            # Exceed multiple 50ms consumer polling intervals before yielding.
            time.sleep(0.18)
            yield "first\n"
            with pull_lock:
                pulls += 1
            raise RuntimeError("backend stream failure")

        adapter = service._adapter(
            principal, self.job_repo.get(self.org_a, job_id)
        )
        with (
            patch.object(service, "_adapter", return_value=adapter),
            patch.object(
                adapter,
                "stream_logs",
                side_effect=delayed_then_fail,
                create=True,
            ),
        ):
            stream = service.stream_logs(
                principal, job_id, tail=100, follow=True
            )
            self.assertEqual(next(stream), "first\n")
            time.sleep(0.05)
            with pull_lock:
                self.assertEqual(pulls, 1)
            with self.assertRaises(ControlPlaneError):
                next(stream)

    def test_delete_sandbox_with_per_resource_jwt_succeeds_and_finalizes_cost(
        self,
    ) -> None:
        sbx = self._create_sandbox(self.key_a.secret)
        sbx_id = sbx["id"]
        delete_tok = _sign(
            self.priv,
            org_id=self.org_a,
            resource=sbx_id,
            actions=["delete"],
            jti="jwt-delete-fk-1",
        )
        resp = self.client.delete(
            f"/v1/sandboxes/{sbx_id}",
            headers={"Authorization": f"Bearer {delete_tok}"},
        )
        self.assertEqual(resp.status_code, 200, resp.text)
        body = resp.json()
        self.assertEqual(body["status"], "destroyed")

        # DB row is terminal, terminated_by_api_key_id is None (no FK violation).
        record = self.store.get_sandbox(self.org_a, sbx_id)
        self.assertEqual(record.status, "destroyed")
        self.assertIsNone(record.terminated_by_api_key_id)

        # Compute cost record is finalized.
        cost_entry = self.app.state.cost_store.get(
            self.org_a, "sandbox", sbx_id
        )
        self.assertIsNotNone(cost_entry)
        assert cost_entry is not None
        self.assertIsNotNone(cost_entry["finalized_at"])

        # Audit log succeeds for synthetic tok: principal and preserves actor_token_id.
        audit_id = self.store.record_audit(
            self.org_a,
            action="sandbox.delete",
            outcome="success",
            created_at="2026-12-18T23:00:00+00:00",
            api_key_id="tok:jwt-delete-fk-1",
            resource_type="sandbox",
            resource_id=sbx_id,
        )
        self.assertTrue(audit_id.startswith("aud_"))
        audit_rows, _ = self.store.list_audit(self.org_a, offset=0, limit=20)
        matching = [r for r in audit_rows if r["id"] == audit_id]
        self.assertEqual(len(matching), 1)
        self.assertIsNone(matching[0]["api_key_id"])
        self.assertEqual(
            matching[0]["details"]["actor_token_id"], "tok:jwt-delete-fk-1"
        )

    def test_extend_sandbox_requires_single_use_extend_approval_and_rejects_resource_tokens(
        self,
    ) -> None:
        import hashlib
        import json

        sbx = self._create_sandbox(self.key_a.secret)
        sbx_id = sbx["id"]

        # 1. Plain per-resource tokens (even with heartbeat/exec/*) MUST be
        #    rejected on POST /v1/sandboxes/{id}/extend.
        for actions in (["heartbeat"], ["exec"], ["*"]):
            res_tok = _sign(
                self.priv,
                org_id=self.org_a,
                resource=sbx_id,
                actions=actions,
            )
            r = self.client.post(
                f"/v1/sandboxes/{sbx_id}/extend",
                json={"extend_secs": 300},
                headers={"Authorization": f"Bearer {res_tok}"},
            )
            self.assertEqual(r.status_code, 403, f"actions={actions}: {r.text}")

        # 2. Valid single-use extend_approval JWT via Authorization: Bearer
        #    succeeds and extends expires_at.
        body_bytes = json.dumps(
            {"extend_secs": 600}, separators=(",", ":")
        ).encode("utf-8")
        ext_tok = _sign(
            self.priv,
            org_id=self.org_a,
            token_use="extend_approval",
            resource_kind="sandbox",
            resource_id=sbx_id,
            extend_secs=600,
            max_extend_secs=900,
            request_sha256=hashlib.sha256(body_bytes).hexdigest(),
            jti="ext-jti-1",
        )
        r_ok = self.client.post(
            f"/v1/sandboxes/{sbx_id}/extend",
            content=body_bytes,
            headers={
                "Authorization": f"Bearer {ext_tok}",
                "Content-Type": "application/json",
            },
        )
        self.assertEqual(r_ok.status_code, 200, r_ok.text)
        first_exp = self.store.get_sandbox(self.org_a, sbx_id).expires_at
        self.assertIsNotNone(first_exp)

        # 3. Replaying the exact same single-use jti fails with 409 Conflict
        #    and does NOT extend expires_at again.
        r_replay = self.client.post(
            f"/v1/sandboxes/{sbx_id}/extend",
            content=body_bytes,
            headers={
                "Authorization": f"Bearer {ext_tok}",
                "Content-Type": "application/json",
            },
        )
        self.assertEqual(r_replay.status_code, 409, r_replay.text)
        self.assertEqual(
            self.store.get_sandbox(self.org_a, sbx_id).expires_at, first_exp
        )

        # 4. Wrong resource_id -> 403 approval_resource_mismatch.
        wrong_res_tok = _sign(
            self.priv,
            org_id=self.org_a,
            token_use="extend_approval",
            resource_kind="sandbox",
            resource_id="sbx_other",
            extend_secs=300,
            jti="ext-jti-wrong-res",
        )
        r_wrong_res = self.client.post(
            f"/v1/sandboxes/{sbx_id}/extend",
            headers={"Authorization": f"Bearer {wrong_res_tok}"},
        )
        self.assertEqual(r_wrong_res.status_code, 403)
        self.assertEqual(
            r_wrong_res.json()["detail"]["code"], "approval_resource_mismatch"
        )

        # 5. Body hash mismatch -> 403 approval_body_hash_mismatch.
        bad_hash_tok = _sign(
            self.priv,
            org_id=self.org_a,
            token_use="extend_approval",
            resource_kind="sandbox",
            resource_id=sbx_id,
            extend_secs=300,
            request_sha256="0" * 64,
            jti="ext-jti-bad-hash",
        )
        r_bad_hash = self.client.post(
            f"/v1/sandboxes/{sbx_id}/extend",
            content=body_bytes,
            headers={
                "Authorization": f"Bearer {bad_hash_tok}",
                "Content-Type": "application/json",
            },
        )
        self.assertEqual(r_bad_hash.status_code, 403)
        self.assertEqual(
            r_bad_hash.json()["detail"]["code"], "approval_body_hash_mismatch"
        )

        # 6. Exceeding max_extend_secs -> 403 approval_lifetime_exceeded.
        cap_tok = _sign(
            self.priv,
            org_id=self.org_a,
            token_use="extend_approval",
            resource_kind="sandbox",
            resource_id=sbx_id,
            max_extend_secs=120,
            jti="ext-jti-cap",
        )
        r_cap = self.client.post(
            f"/v1/sandboxes/{sbx_id}/extend",
            json={"extend_secs": 300},
            headers={"Authorization": f"Bearer {cap_tok}"},
        )
        self.assertEqual(r_cap.status_code, 403)
        self.assertEqual(
            r_cap.json()["detail"]["code"], "approval_lifetime_exceeded"
        )

        # 7. Under create_approval_mode="required", API key without
        #    X-Extend-Approval (and without approvals:bypass) is rejected 403;
        #    providing X-Extend-Approval succeeds.
        exec_key = self.store.issue_api_key(
            self.org_a, name="exec-only", scopes=("sandboxes:execute",)
        )
        self.store.set_policy(
            self.org_a,
            actor_api_key_id=self.key_a.id,
            max_concurrent_sandboxes=None,
            hourly_spend_limit_usd=None,
            daily_spend_limit_usd=None,
            allowed_backends=None,
            allowed_gpu_types=None,
            max_sandbox_lifetime_secs=None,
            create_approval_mode="required",
            update_create_approval_mode=True,
        )
        r_no_appr = self.client.post(
            f"/v1/sandboxes/{sbx_id}/extend",
            json={"extend_secs": 120},
            headers={"Authorization": f"Bearer {exec_key.secret}"},
        )
        self.assertEqual(r_no_appr.status_code, 403)
        self.assertEqual(
            r_no_appr.json()["detail"]["code"], "approval_required"
        )

        hdr_tok = _sign(
            self.priv,
            org_id=self.org_a,
            token_use="extend_approval",
            resource_kind="sandbox",
            resource_id=sbx_id,
            extend_secs=120,
            jti="ext-jti-header-1",
        )
        r_hdr = self.client.post(
            f"/v1/sandboxes/{sbx_id}/extend",
            headers={
                "Authorization": f"Bearer {exec_key.secret}",
                "X-Extend-Approval": hdr_tok,
            },
        )
        self.assertEqual(r_hdr.status_code, 200, r_hdr.text)
        second_exp = self.store.get_sandbox(self.org_a, sbx_id).expires_at
        self.assertGreater(second_exp, first_exp)

        # 8. Contradictory token markers (e.g. token_use="extend_approval" with
        #    kind="resource", or the reverse) must never be accepted as extend
        #    approvals.
        for bad_claims in (
            {"token_use": "extend_approval", "kind": "resource"},
            {"token_use": "resource", "kind": "extend_approval"},
        ):
            conflict_tok = _sign(
                self.priv,
                org_id=self.org_a,
                resource_kind="sandbox",
                resource_id=sbx_id,
                actions=["sandbox:read", "sandbox:exec"],
                extend_secs=60,
                jti=f"ext-conflict-{bad_claims['token_use']}",
                **bad_claims,
            )
            r_conflict = self.client.post(
                f"/v1/sandboxes/{sbx_id}/extend",
                json={"extend_secs": 60},
                headers={"Authorization": f"Bearer {conflict_tok}"},
            )
            self.assertEqual(r_conflict.status_code, 403, r_conflict.text)

        # 9. A post-commit audit write failure must not turn a committed
        #    extension into an HTTP 500 error.
        orig_record_audit = self.store.record_audit

        def _failing_audit(*args, **kwargs):
            raise RuntimeError("transient audit failure")

        self.store.record_audit = _failing_audit
        try:
            audit_fail_tok = _sign(
                self.priv,
                org_id=self.org_a,
                token_use="extend_approval",
                resource_kind="sandbox",
                resource_id=sbx_id,
                extend_secs=60,
                jti="ext-jti-audit-fail",
            )
            r_audit_fail = self.client.post(
                f"/v1/sandboxes/{sbx_id}/extend",
                headers={"Authorization": f"Bearer {audit_fail_tok}"},
            )
            self.assertEqual(r_audit_fail.status_code, 200, r_audit_fail.text)
            third_exp = self.store.get_sandbox(self.org_a, sbx_id).expires_at
            self.assertGreater(third_exp, second_exp)
        finally:
            self.store.record_audit = orig_record_audit
