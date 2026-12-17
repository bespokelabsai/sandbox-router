"""Tests for parity gaps and remote-driver capabilities."""

from __future__ import annotations

import hashlib
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from bespokelabs.sandbox.authority import TokenVerifier, TrustedIssuerConfig
from bespokelabs.sandbox.control_plane.api import create_app
from bespokelabs.sandbox.control_plane.router import (
    BackendCandidate,
    BackendRouter,
)
from bespokelabs.sandbox.control_plane.service import ControlPlane
from bespokelabs.sandbox.control_plane.store import SQLiteStore
from bespokelabs.sandbox.exceptions import SandboxExecutionError
from bespokelabs.sandbox.types import (
    BackendCapabilities,
    SandboxConfig,
    SandboxResult,
    SnapshotInfo,
)

ISSUER = "https://issuer.example"
AUDIENCE = "https://sandbox.example"
SHA_A = hashlib.sha256(b"context-a").hexdigest()
SHA_B = hashlib.sha256(b"context-b").hexdigest()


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


class FakeDriverRuntime:
    """In-memory fake sandbox runtime for credential-free driver tests."""

    def __init__(
        self,
        backend: str,
        factory: FakeDriverFactory,
        config: dict[str, Any],
    ) -> None:
        self.backend_name = backend
        self._factory = factory
        self.config = dict(config)
        self.destroyed = False
        self.cancelled_executions: list[str] = []
        self.files: dict[str, bytes] = {}
        snap_id = config.get("snapshot_id")
        if snap_id and snap_id in factory.snapshots:
            self.files.update(factory.snapshots[snap_id])
        self._id = f"prov_{backend}_{len(factory.runtimes) + 1}"

    @property
    def provider_resource_id(self) -> str:
        return self._id

    def execute_code(self, code: str, language: str) -> SandboxResult:
        return SandboxResult(stdout=f"{language}:{code}", exit_code=0)

    def execute_command(
        self, command: str, args: list[str] | None
    ) -> SandboxResult:
        joined = " ".join([command, *(args or [])])
        return SandboxResult(
            stdout=f"line1:{joined}\nline2:done\n",
            stderr="warn:sample\n",
            exit_code=0,
        )

    def write_file(self, path: str, content: bytes) -> None:
        self.files[path] = content

    def read_file(self, path: str) -> bytes:
        if path not in self.files:
            raise SandboxExecutionError(
                "missing file", backend=self.backend_name
            )
        return self.files[path]

    def list_files(self, path: str) -> list[Any]:
        return []

    def snapshot(self, kind: str | None = None) -> SnapshotInfo:
        snap_id = f"snap_{self.backend_name}_{len(self._factory.snapshots) + 1}"
        self._factory.snapshots[snap_id] = dict(self.files)
        return SnapshotInfo(
            snapshot_id=snap_id,
            backend=self.backend_name,
            kind=kind or "filesystem",
        )

    def delete_snapshot(self, snapshot_id: str) -> None:
        self._factory.deleted_snapshots.append(snapshot_id)
        self._factory.snapshots.pop(snapshot_id, None)

    def cancel_execution(self, execution_id: str) -> None:
        self.cancelled_executions.append(execution_id)

    def estimate_compute_cost(self, elapsed_secs: float) -> float:
        return 0.0

    def destroy(self) -> None:
        if self._id in self._factory.fail_destroy_ids:
            raise SandboxExecutionError(
                "destroy failed", backend=self.backend_name, op="destroy"
            )
        self.destroyed = True


class FakeDriverFactory:
    """Tracks runtimes, snapshots, and injected failures across backends."""

    def __init__(self) -> None:
        self.runtimes: list[FakeDriverRuntime] = []
        self.snapshots: dict[str, dict[str, bytes]] = {}
        self.deleted_snapshots: list[str] = []
        self.fail_destroy_ids: set[str] = set()

    def __call__(self, backend: str, **kwargs: Any) -> FakeDriverRuntime:
        rt = FakeDriverRuntime(backend, self, kwargs)
        self.runtimes.append(rt)
        return rt


def _two_backend_router() -> BackendRouter:
    alpha = BackendCandidate(
        backend="alpha",
        healthy=True,
        hourly_rate_usd=Decimal("0.10"),
        capabilities={
            "sessions": True,
            "commands": True,
            "sandbox_copy": False,
            "build_from_context": False,
            "nested_containers": False,
            "docker": False,
            "network_modes": frozenset({"public", "none"}),
            "network_egress_rules": False,
            "persistent_volumes": False,
            "exec_stream_reconnect": False,
        },
        priority=10,
    )
    beta = BackendCandidate(
        backend="beta",
        healthy=True,
        hourly_rate_usd=Decimal("0.20"),
        capabilities={
            "sessions": True,
            "commands": True,
            "sandbox_copy": True,
            "build_from_context": True,
            "nested_containers": True,
            "docker": True,
            "network_modes": frozenset({"public", "none", "allowlist"}),
            "network_egress_rules": True,
            "persistent_volumes": True,
            "exec_stream_reconnect": True,
        },
        priority=5,
    )
    return BackendRouter({"alpha": alpha, "beta": beta})


class _MutableClock:

    def __init__(self, start: datetime) -> None:
        self.current = start

    def __call__(self) -> datetime:
        return self.current

    def advance(self, seconds: int) -> None:
        self.current += timedelta(seconds=seconds)


class ParityAndRemoteDriverTest(unittest.TestCase):
    """Covers sandbox copy, /metrics, key rotation, bulk terminate, and driver gaps."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.store = SQLiteStore(
            str(Path(self.tmpdir.name) / "cp.db"), key_pepper="test-pepper"
        )
        self.clock = _MutableClock(
            datetime(2026, 12, 17, 12, 0, 0, tzinfo=timezone.utc)
        )
        self.factory = FakeDriverFactory()
        self.build_calls: list[dict[str, Any]] = []
        self.build_should_fail = False

        def beta_builder(req: dict[str, Any]) -> dict[str, Any]:
            self.build_calls.append(dict(req))
            if self.build_should_fail:
                return {
                    "error": "Dockerfile RUN step failed",
                    "logs": "Step 1/2 : FROM python:3.12\n"
                    "ERROR: Bearer secret_tok_123 failed\n",
                }
            return {
                "image": f"registry.example/built:{len(self.build_calls)}",
                "logs": "Step 1/1 : OK\n",
            }

        self.priv_pem, self.pub_pem = _ec_keypair()
        self.cp = ControlPlane(
            self.store,
            sandbox_factory=self.factory,
            allowed_backends={"alpha", "beta"},
            router=_two_backend_router(),
            image_builders={"beta": beta_builder},
            idle_timeout_secs=120,
            now=self.clock,
        )
        self.org, self.key = self.cp.bootstrap_organization("acme-secret-org")
        self.headers = {"Authorization": f"Bearer {self.key.secret}"}
        self.verifier = TokenVerifier(
            (
                TrustedIssuerConfig(
                    issuer=ISSUER,
                    audience=AUDIENCE,
                    algorithms=("ES256",),
                    public_keys={"k1": self.pub_pem},
                    organization_claim="org_id",
                    allowed_organizations=frozenset({self.org["id"]}),
                ),
            )
        )
        self.app = create_app(
            self.cp,
            admin_token="admin-secret",
            enable_metrics_endpoint=True,
            token_verifier=self.verifier,
        )
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        self.cp.close()
        self.tmpdir.cleanup()

    def _resource_headers(
        self, sandbox_id: str, actions: list[str]
    ) -> dict[str, str]:
        tok = _sign(
            self.priv_pem,
            org_id=self.org["id"],
            token_type="resource",
            resource=sandbox_id,
            resource_kind="sandbox",
            actions=actions,
        )
        return {"Authorization": f"Bearer {tok}"}

    def test_backend_capabilities_derived_defaults(self) -> None:
        default_caps = BackendCapabilities()
        self.assertFalse(default_caps.sandbox_copy)
        self.assertFalse(default_caps.nested_containers)
        self.assertFalse(default_caps.network_egress_rules)
        self.assertFalse(default_caps.build_from_context)
        self.assertFalse(default_caps.persistent_volumes)
        self.assertFalse(default_caps.exec_stream_reconnect)

        derived = BackendCapabilities(
            snapshot_kinds=frozenset({"filesystem"}),
            docker=True,
            network_modes=frozenset({"public", "allowlist"}),
        )
        self.assertTrue(derived.sandbox_copy)
        self.assertTrue(derived.nested_containers)
        self.assertTrue(derived.network_egress_rules)

        cfg = SandboxConfig(
            backend="beta",
            build_context_url="https://example.com/ctx.tar.gz",
            dockerfile_path="Dockerfile",
            context_sha256=SHA_A,
            nested_containers=True,
            allowed_hosts=["pypi.org"],
            volumes=[{"name": "cache", "mount_path": "/cache"}],
        )
        self.assertEqual(cfg.context_sha256, SHA_A)
        self.assertTrue(cfg.nested_containers)

    def test_sandbox_copy_success_unsupported_limit_and_approval(self) -> None:
        # Unsupported backend (alpha) refused.
        resp = self.client.post(
            "/v1/sandboxes",
            json={"backend": "alpha"},
            headers=self.headers,
        )
        self.assertEqual(resp.status_code, 201, resp.text)
        alpha_id = resp.json()["id"]

        bad_copy = self.client.post(
            f"/v1/sandboxes/{alpha_id}/copy",
            headers=self.headers,
        )
        self.assertEqual(bad_copy.status_code, 422, bad_copy.text)

        # Supported backend (beta) succeeds and copies state + labels.
        resp = self.client.post(
            "/v1/sandboxes",
            json={"backend": "beta", "labels": {"env": "dev"}},
            headers=self.headers,
        )
        self.assertEqual(resp.status_code, 201, resp.text)
        src_id = resp.json()["id"]
        write = self.client.put(
            f"/v1/sandboxes/{src_id}/files/content",
            params={"path": "/hello.txt"},
            content=b"copied-state",
            headers=self.headers,
        )
        self.assertEqual(write.status_code, 200, write.text)

        # Per-resource token is denied on copy.
        denied_tok = self.client.post(
            f"/v1/sandboxes/{src_id}/copy",
            headers=self._resource_headers(src_id, ["snapshot", "read_status"]),
        )
        self.assertEqual(denied_tok.status_code, 403, denied_tok.text)

        copied = self.client.post(
            f"/v1/sandboxes/{src_id}/copy",
            json={"labels": {"role": "clone"}},
            headers=self.headers,
        )
        self.assertEqual(copied.status_code, 201, copied.text)
        clone = copied.json()
        self.assertEqual(clone["backend"], "beta")
        self.assertEqual(clone["labels"], {"env": "dev", "role": "clone"})
        read = self.client.get(
            f"/v1/sandboxes/{clone['id']}/files/content",
            params={"path": "/hello.txt"},
            headers=self.headers,
        )
        self.assertEqual(read.status_code, 200)
        self.assertEqual(read.content, b"copied-state")

        # Org concurrency limit (currently 3 running: alpha, src, clone).
        pol = self.client.put(
            "/v1/policies/current",
            json={"max_concurrent_sandboxes": 3},
            headers=self.headers,
        )
        self.assertEqual(pol.status_code, 200, pol.text)
        snaps_before = len(self.factory.deleted_snapshots)
        over_limit = self.client.post(
            f"/v1/sandboxes/{src_id}/copy",
            headers=self.headers,
        )
        self.assertEqual(over_limit.status_code, 429, over_limit.text)
        self.assertEqual(
            over_limit.json()["detail"]["code"],
            "org_concurrency_limit_exceeded",
        )
        # Temporary snapshot was cleaned up on failure.
        self.assertEqual(len(self.factory.deleted_snapshots), snaps_before + 1)

        # Create-approval mode = required blocks copy without approval.
        self.client.put(
            "/v1/policies/current",
            json={
                "max_concurrent_sandboxes": 10,
                "create_approval_mode": "required",
            },
            headers=self.headers,
        )
        no_approval = self.client.post(
            f"/v1/sandboxes/{src_id}/copy",
            headers=self.headers,
        )
        self.assertEqual(no_approval.status_code, 403, no_approval.text)
        self.assertEqual(
            no_approval.json()["detail"]["code"], "approval_required"
        )

    def test_metrics_endpoint_flags_scopes_and_no_tenant_leakage(self) -> None:
        # Disabled by default.
        disabled_app = create_app(self.cp)
        disabled_client = TestClient(disabled_app)
        self.assertEqual(
            disabled_client.get("/metrics", headers=self.headers).status_code,
            404,
        )

        # Enabled, requires metrics:read.
        reader_key = self.store.issue_api_key(
            self.org["id"], name="reader", scopes=("sandboxes:read",)
        )
        self.assertEqual(
            self.client.get(
                "/metrics",
                headers={"Authorization": f"Bearer {reader_key.secret}"},
            ).status_code,
            403,
        )
        metrics_key = self.store.issue_api_key(
            self.org["id"], name="scraper", scopes=("metrics:read",)
        )

        # Per-resource token denied.
        self.assertEqual(
            self.client.get(
                "/metrics",
                headers=self._resource_headers("sb_any", ["read_status"]),
            ).status_code,
            403,
        )

        # Generate traffic, sandbox state, watchdog run, placement failure,
        # and an unmatched URL containing a secret-looking token.
        sb_resp = self.client.post(
            "/v1/sandboxes",
            json={
                "backend": "beta",
                "labels": {"secret_label_key": "super-secret-label-value"},
            },
            headers=self.headers,
        )
        self.assertEqual(sb_resp.status_code, 201)
        sb_id = sb_resp.json()["id"]
        self.client.get(
            "/v1/sandboxes/sb_leak_probe/nonexistent", headers=self.headers
        )
        self.client.post(
            "/v1/sandboxes",
            json={"backend": "auto", "gpu": "H100"},
            headers=self.headers,
        )
        self.cp.run_watchdog_once()

        res = self.client.get(
            "/metrics",
            headers={"Authorization": f"Bearer {metrics_key.secret}"},
        )
        self.assertEqual(res.status_code, 200, res.text)
        self.assertIn("text/plain; version=0.0.4", res.headers["content-type"])
        body = res.text
        self.assertIn("sandbox_http_requests_total", body)
        self.assertIn('route="/v1/sandboxes"', body)
        self.assertIn('route="unmatched"', body)
        self.assertIn("sandbox_http_request_duration_seconds_bucket", body)
        self.assertIn(
            'sandbox_instances{backend="beta",state="running"} 1', body
        )
        self.assertIn('sandbox_watchdog_runs_total{outcome="success"} 1', body)
        self.assertIn(
            'sandbox_placement_failures_total{reason="unsupported_gpu"}', body
        )

        # Zero tenant / sandbox / arbitrary label leakage.
        for forbidden in (
            self.org["id"],
            "acme-secret-org",
            sb_id,
            "sb_leak_probe",
            self.key.id,
            "secret_label_key",
            "super-secret-label-value",
        ):
            self.assertNotIn(
                forbidden, body, f"Leaked {forbidden!r} in /metrics"
            )

    def test_api_key_rotation_overlap_expiry_and_audit(self) -> None:
        orig = self.store.issue_api_key(
            self.org["id"],
            name="svc-worker",
            scopes=("sandboxes:read", "keys:write"),
        )
        orig_headers = {"Authorization": f"Bearer {orig.secret}"}

        # Per-resource token denied.
        self.assertEqual(
            self.client.post(
                f"/v1/api-keys/{orig.id}/rotate",
                headers=self._resource_headers("sb_1", ["read_status"]),
            ).status_code,
            403,
        )

        rot = self.client.post(
            f"/v1/api-keys/{orig.id}/rotate",
            json={"overlap_secs": 120},
            headers=orig_headers,
        )
        self.assertEqual(rot.status_code, 201, rot.text)
        data = rot.json()
        new_secret = data["secret"]
        self.assertNotEqual(new_secret, orig.secret)
        self.assertEqual(data["previous_key_id"], orig.id)
        self.assertEqual(
            sorted(data["scopes"]), ["keys:write", "sandboxes:read"]
        )
        new_headers = {"Authorization": f"Bearer {new_secret}"}

        # Both keys work during overlap window.
        self.clock.advance(60)
        self.assertEqual(
            self.client.get("/v1/sandboxes", headers=orig_headers).status_code,
            200,
        )
        self.assertEqual(
            self.client.get("/v1/sandboxes", headers=new_headers).status_code,
            200,
        )

        # After overlap expires, old key is rejected, new key still works.
        self.clock.advance(61)
        self.assertEqual(
            self.client.get("/v1/sandboxes", headers=orig_headers).status_code,
            401,
        )
        self.assertEqual(
            self.client.get("/v1/sandboxes", headers=new_headers).status_code,
            200,
        )

        # Audit log records api_key.rotate without leaking the secret.
        audit = self.client.get("/v1/audit", headers=self.headers).json()[
            "items"
        ]
        rot_events = [e for e in audit if e["action"] == "api_key.rotate"]
        self.assertTrue(rot_events)
        self.assertNotIn(new_secret, str(rot_events))
        self.assertNotIn(orig.secret, str(rot_events))

        # A keys:write-only caller cannot escalate by rotating a wildcard key.
        escalate = self.client.post(
            f"/v1/api-keys/{self.key.id}/rotate",
            json={"overlap_secs": 60},
            headers=new_headers,
        )
        self.assertEqual(escalate.status_code, 403, escalate.text)

    def test_bulk_terminate_by_label_org_scoped_and_empty_rejected(
        self,
    ) -> None:
        other_org, other_key = self.cp.bootstrap_organization("other-org")
        other_headers = {"Authorization": f"Bearer {other_key.secret}"}

        s1 = self.client.post(
            "/v1/sandboxes",
            json={"backend": "alpha", "labels": {"batch": "b1", "tier": "t1"}},
            headers=self.headers,
        ).json()["id"]
        s2 = self.client.post(
            "/v1/sandboxes",
            json={"backend": "alpha", "labels": {"batch": "b1", "tier": "t1"}},
            headers=self.headers,
        ).json()["id"]
        s_other_label = self.client.post(
            "/v1/sandboxes",
            json={"backend": "alpha", "labels": {"batch": "b2"}},
            headers=self.headers,
        ).json()["id"]
        s_other_org = self.client.post(
            "/v1/sandboxes",
            json={"backend": "alpha", "labels": {"batch": "b1", "tier": "t1"}},
            headers=other_headers,
        ).json()["id"]

        # Inject failure on s2.
        s2_rec = self.store.get_sandbox(self.org["id"], s2)
        assert s2_rec.provider_resource_id is not None
        self.factory.fail_destroy_ids.add(s2_rec.provider_resource_id)

        # Empty selector rejected.
        self.assertEqual(
            self.client.post(
                "/v1/sandboxes/bulk-terminate",
                json={"labels": {}},
                headers=self.headers,
            ).status_code,
            422,
        )

        # Per-resource token denied.
        self.assertEqual(
            self.client.post(
                "/v1/sandboxes/bulk-terminate",
                json={"labels": {"batch": "b1"}},
                headers=self._resource_headers(s1, ["delete"]),
            ).status_code,
            403,
        )

        res = self.client.post(
            "/v1/sandboxes/bulk-terminate",
            json={"labels": {"batch": "b1", "tier": "t1"}},
            headers=self.headers,
        )
        self.assertEqual(res.status_code, 200, res.text)
        body = res.json()
        self.assertEqual(body["terminated"], [s1])
        self.assertEqual(len(body["failed"]), 1)
        self.assertEqual(body["failed"][0]["id"], s2)

        # Non-matching and other-org sandboxes remain running.
        self.assertEqual(
            self.store.get_sandbox(self.org["id"], s_other_label).status,
            "running",
        )
        self.assertEqual(
            self.store.get_sandbox(other_org["id"], s_other_org).status,
            "running",
        )

    def test_build_context_by_url_cache_and_errors(self) -> None:
        # Unsupported backend refused.
        self.assertEqual(
            self.client.post(
                "/v1/images/build",
                json={
                    "backend": "alpha",
                    "build_context_url": "https://example.com/a.tar.gz",
                    "context_sha256": SHA_A,
                },
                headers=self.headers,
            ).status_code,
            422,
        )

        # Invalid URL scheme and path traversal rejected.
        self.assertEqual(
            self.client.post(
                "/v1/images/build",
                json={
                    "backend": "beta",
                    "build_context_url": "file:///etc/passwd",
                },
                headers=self.headers,
            ).status_code,
            422,
        )
        self.assertEqual(
            self.client.post(
                "/v1/images/build",
                json={
                    "backend": "beta",
                    "build_context_url": "https://example.com/a.tar.gz",
                    "dockerfile_path": "../Dockerfile",
                },
                headers=self.headers,
            ).status_code,
            422,
        )

        # Cache miss then cache hit.
        r1 = self.client.post(
            "/v1/images/build",
            json={
                "backend": "beta",
                "build_context_url": "https://example.com/a.tar.gz",
                "context_sha256": SHA_A,
            },
            headers=self.headers,
        )
        self.assertEqual(r1.status_code, 200, r1.text)
        self.assertFalse(r1.json()["cached"])
        self.assertEqual(len(self.build_calls), 1)

        r2 = self.client.post(
            "/v1/images/build",
            json={
                "backend": "beta",
                "build_context_url": "https://example.com/a.tar.gz",
                "context_sha256": SHA_A,
            },
            headers=self.headers,
        )
        self.assertEqual(r2.status_code, 200, r2.text)
        self.assertTrue(r2.json()["cached"])
        self.assertEqual(r2.json()["image"], r1.json()["image"])
        self.assertEqual(len(self.build_calls), 1)

        # Build failure returns 422 with code=build_failed and sanitized logs.
        self.build_should_fail = True
        r_fail = self.client.post(
            "/v1/images/build",
            json={
                "backend": "beta",
                "build_context_url": "https://example.com/b.tar.gz",
                "context_sha256": SHA_B,
            },
            headers=self.headers,
        )
        self.assertEqual(r_fail.status_code, 422, r_fail.text)
        detail = r_fail.json()["detail"]
        self.assertEqual(detail["code"], "build_failed")
        self.assertIn("[REDACTED]", detail["logs"])
        self.assertNotIn("secret_tok_123", detail["logs"])

    def test_placement_rejects_missing_capabilities(self) -> None:
        # Explicit alpha rejects nested_containers, allowed_hosts, volumes.
        for payload in (
            {"backend": "alpha", "nested_containers": True},
            {"backend": "alpha", "allowed_hosts": ["pypi.org"]},
            {
                "backend": "alpha",
                "volumes": [{"name": "v1", "mount_path": "/data"}],
            },
        ):
            resp = self.client.post(
                "/v1/sandboxes", json=payload, headers=self.headers
            )
            self.assertEqual(resp.status_code, 422, (payload, resp.text))

        # Auto-route selects beta even though alpha is cheaper.
        resp = self.client.post(
            "/v1/sandboxes",
            json={
                "backend": "auto",
                "nested_containers": True,
                "allowed_hosts": ["pypi.org"],
                "placement": {"strategy": "cost"},
            },
            headers=self.headers,
        )
        self.assertEqual(resp.status_code, 201, resp.text)
        self.assertEqual(resp.json()["backend"], "beta")

        # Excluding beta yields 422 no_eligible_backend.
        no_match = self.client.post(
            "/v1/sandboxes",
            json={
                "backend": "auto",
                "nested_containers": True,
                "placement": {"excluded_backends": ["beta"]},
            },
            headers=self.headers,
        )
        self.assertEqual(no_match.status_code, 422, no_match.text)
        self.assertEqual(
            no_match.json()["detail"]["code"], "no_eligible_backend"
        )
        self.assertEqual(
            no_match.json()["detail"]["rejected"]["alpha"],
            "missing_capability:nested_containers",
        )

    def test_e2e_remote_driver_flow_two_fake_backends(self) -> None:
        # 1. Auto-route with build context + nested containers + network + volume -> beta.
        signed_url = (
            "https://example.com/driver.tar.gz?X-Amz-Signature=topsecret123"
        )
        created = self.client.post(
            "/v1/sandboxes",
            json={
                "backend": "auto",
                "build_context_url": signed_url,
                "dockerfile_path": "Dockerfile",
                "context_sha256": SHA_A,
                "nested_containers": True,
                "allowed_hosts": ["pypi.org"],
                "volumes": [{"name": "work", "mount_path": "/work"}],
                "labels": {"run": "e2e"},
                "placement": {"strategy": "cost"},
            },
            headers=self.headers,
        )
        self.assertEqual(created.status_code, 201, created.text)
        sb_id = created.json()["id"]
        self.assertEqual(created.json()["backend"], "beta")
        self.assertEqual(len(self.build_calls), 1)
        # Signed build URL must not leak in create/GET responses, and
        # control-plane-only fields like volumes must not reach the factory.
        self.assertNotIn("build_context_url", created.json().get("config", {}))
        fetched = self.client.get(
            f"/v1/sandboxes/{sb_id}", headers=self.headers
        )
        self.assertEqual(fetched.status_code, 200, fetched.text)
        self.assertNotIn("topsecret123", fetched.text)
        self.assertNotIn("build_context_url", fetched.json().get("config", {}))
        self.assertNotIn("volumes", self.factory.runtimes[0].config)

        # 2. Execute command, reconnect via offset and cursor.
        ex = self.client.post(
            f"/v1/sandboxes/{sb_id}/execute",
            json={"command": "echo", "args": ["hello"]},
            headers=self.headers,
        )
        self.assertEqual(ex.status_code, 200, ex.text)
        exec_id = ex.json()["execution_id"]
        full_stdout = ex.json()["stdout"]

        part1 = self.client.get(
            f"/v1/sandboxes/{sb_id}/executions/{exec_id}",
            params={"offset": 0},
            headers=self.headers,
        ).json()
        self.assertTrue(part1["done"])
        self.assertEqual(part1["stdout"], full_stdout)
        self.assertIsNotNone(part1["next_cursor"])

        part2 = self.client.get(
            f"/v1/sandboxes/{sb_id}/executions/{exec_id}",
            params={"cursor": part1["next_cursor"]},
            headers=self.headers,
        ).json()
        self.assertEqual(part2["stdout"], "")

        # 3. Cancel a running execution and verify hook called.
        running_exec_id, _ = self.store.begin_execution(
            self.org["id"], sb_id, "req-long-1"
        )
        cancel = self.client.post(
            f"/v1/sandboxes/{sb_id}/executions/{running_exec_id}/cancel",
            headers=self.headers,
        )
        self.assertEqual(cancel.status_code, 200, cancel.text)
        self.assertTrue(cancel.json()["cancelled"])
        self.assertIn(
            running_exec_id, self.factory.runtimes[0].cancelled_executions
        )

        # 4. Copy sandbox with explicit kind="filesystem" on a no-arg snapshot
        # runtime (and verify unsupported kind="memory" is rejected).
        src_rt = self.factory.runtimes[0]
        orig_snapshot = src_rt.snapshot
        src_rt.snapshot = lambda: orig_snapshot()  # type: ignore[method-assign]
        bad_kind = self.client.post(
            f"/v1/sandboxes/{sb_id}/copy",
            json={"kind": "memory"},
            headers=self.headers,
        )
        self.assertEqual(bad_kind.status_code, 422, bad_kind.text)
        clone = self.client.post(
            f"/v1/sandboxes/{sb_id}/copy",
            json={"labels": {"copy": "yes"}, "kind": "filesystem"},
            headers=self.headers,
        )
        self.assertEqual(clone.status_code, 201, clone.text)
        clone_id = clone.json()["id"]

        # 5. Idle timeout reaping: heartbeat sb_id, let clone_id go idle.
        self.clock.advance(100)
        hb = self.client.post(
            f"/v1/sandboxes/{sb_id}/heartbeat", headers=self.headers
        )
        self.assertEqual(hb.status_code, 200, hb.text)
        self.clock.advance(30)
        stats = self.cp.run_watchdog_once()
        self.assertEqual(stats["idle_terminated"], 1)
        self.assertEqual(
            self.store.get_sandbox(self.org["id"], clone_id).status, "destroyed"
        )
        self.assertEqual(
            self.store.get_sandbox(self.org["id"], sb_id).status, "running"
        )

        # 6. Bulk terminate remaining matching sandbox.
        bulk = self.client.post(
            "/v1/sandboxes/bulk-terminate",
            json={"labels": {"run": "e2e"}},
            headers=self.headers,
        ).json()
        self.assertEqual(bulk["terminated"], [sb_id])
        self.assertEqual(bulk["failed"], [])


if __name__ == "__main__":
    unittest.main()
