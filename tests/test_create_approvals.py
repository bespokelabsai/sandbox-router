"""Tests for single-use signed create approvals and org approval modes."""

from __future__ import annotations

import hashlib
import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

from bespokelabs.sandbox.authority import (
    ApprovalLimitError,
    CreateApproval,
    CreateApprovalLimits,
    TokenVerifier,
    TrustedIssuerConfig,
    enforce_approval_limits,
    parse_create_approval,
)
from bespokelabs.sandbox.control_plane.api import create_app
from bespokelabs.sandbox.control_plane.service import ControlPlane
from bespokelabs.sandbox.control_plane.store import SQLiteStore
from bespokelabs.sandbox.jobs.api import HostedJobConfiguration
from bespokelabs.sandbox.jobs.app import create_job_app
from bespokelabs.sandbox.jobs.models import (
    ConfiguredJobBinding,
    JobBinding,
    JobObservation,
)
from bespokelabs.sandbox.jobs.store import HostedJobRepository, hosted_job_hmac
from bespokelabs.sandbox.types import JobSpec, JobState, JobStatus

ISSUER = "https://issuer.example.test"
AUDIENCE = "sandbox-control-plane"
HMAC_SECRET = b"0" * 32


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


class _FakeSandbox:

    def __init__(self, backend: str, sandbox_id: str, **kwargs: Any) -> None:
        self.backend = backend
        self.sandbox_id = sandbox_id
        self.provider_resource_id = sandbox_id
        self.kwargs = kwargs
        self.destroyed = False

    def estimate_compute_cost(self, seconds: float) -> float:
        return 0.0

    def destroy(self) -> None:
        self.destroyed = True


class _FakeJobAdapter:

    def __init__(self) -> None:
        self.submits = 0
        self.last_spec: JobSpec | None = None
        self.last_record: Any = None
        self.uids: dict[str, str] = {}

    def resource_name(self, binding: JobBinding, token: str) -> str:
        return f"jobs/{token}"

    def validate(self, spec: JobSpec, binding: JobBinding) -> None:
        return None

    def place(self, record: Any, spec: JobSpec) -> None:
        return None

    def submit(self, record: Any, spec: JobSpec) -> str:
        self.submits += 1
        self.last_spec = spec
        self.last_record = record
        self.uids[record.resource_name] = f"uid-{self.submits}"
        return record.resource_name

    def observe(self, record: Any) -> JobObservation:
        uid = self.uids.get(record.resource_name, "uid-1")
        return JobObservation(
            status=JobStatus(state=JobState.RUNNING),
            uid=uid,
        )

    def cancel(self, record: Any) -> JobObservation:
        uid = self.uids.get(record.resource_name, "uid-1")
        return JobObservation(
            status=JobStatus(state=JobState.CANCELLED),
            uid=uid,
        )

    def logs(self, record: Any, tail: int | None) -> str:
        return ""


class _Harness:

    def __init__(self, tmp_path: Path) -> None:
        self.db_path = tmp_path / "cp.sqlite"
        self.priv_pem, self.pub_pem = _ec_keypair()
        self.clock = [datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)]
        self.created: list[_FakeSandbox] = []
        self.terminated_ids: list[str] = []
        self.job_adapter = _FakeJobAdapter()
        self.store = SQLiteStore(self.db_path, key_pepper="test-pepper")
        self.org = self.store.create_organization("Acme")["id"]
        self.other_org = self.store.create_organization("Other")["id"]
        self.api_key = self.store.issue_api_key(
            self.org, name="wildcard", scopes=("*",)
        )
        self.other_key = self.store.issue_api_key(
            self.other_org, name="other", scopes=("*",)
        )
        self.bypass_key = self.store.issue_api_key(
            self.org,
            name="break-glass",
            scopes=("sandboxes:create", "jobs:submit", "approvals:bypass"),
        )
        self.verifier = TokenVerifier(
            [
                TrustedIssuerConfig(
                    issuer=ISSUER,
                    audience=AUDIENCE,
                    algorithms=("ES256",),
                    public_keys={"ec-1": self.pub_pem},
                    organization_claim="org_id",
                    clock_skew_secs=0.0,
                )
            ]
        )
        self.cp = self._build_control_plane(self.store)
        self.job_config = self._build_job_config()
        self.app = create_app(
            self.cp,
            hosted_job_configuration=self.job_config,
            token_verifier=self.verifier,
        )
        self.client = TestClient(self.app)

    def _sandbox_factory(self, backend: str, **kwargs: Any) -> _FakeSandbox:
        sbx = _FakeSandbox(backend, f"prov-{len(self.created) + 1}", **kwargs)
        self.created.append(sbx)
        return sbx

    def _build_control_plane(self, store: SQLiteStore) -> ControlPlane:
        def terminator(organization_id: str, provider_resource_id: str) -> bool:
            self.terminated_ids.append(provider_resource_id)
            return True

        return ControlPlane(
            store,
            sandbox_factory=self._sandbox_factory,
            allowed_backends=["local", "docker"],
            provider_terminators={"local": terminator, "docker": terminator},
            destroy_on_close=False,
            resource_sampling_interval_secs=0,
            now=lambda: self.clock[0],
        )

    def _build_job_config(self) -> HostedJobConfiguration:
        binding = JobBinding(
            id="batch-default",
            version=1,
            backend="gcp_batch",
            account="acct-1",
            region="us-central1",
        )
        return HostedJobConfiguration(
            bindings=(
                ConfiguredJobBinding(
                    binding=binding,
                    organizations=frozenset({self.org}),
                    adapter_factory=lambda: self.job_adapter,
                ),
            ),
            submit_bindings={"batch-default": 1},
            hmac_secret=HMAC_SECRET,
            admit=lambda principal, b, spec: True,
        )

    def reopen(self) -> ControlPlane:
        self.cp.close()
        self.store = SQLiteStore(self.db_path, key_pepper="test-pepper")
        self.cp = self._build_control_plane(self.store)
        self.app = create_app(
            self.cp,
            hosted_job_configuration=self._build_job_config(),
            token_verifier=self.verifier,
        )
        self.client = TestClient(self.app)
        return self.cp

    def auth(self, secret: str | None = None) -> dict[str, str]:
        return {"Authorization": f"Bearer {secret or self.api_key.secret}"}

    def set_mode(self, mode: str, **extra: Any) -> dict[str, Any]:
        payload = {"create_approval_mode": mode, **extra}
        resp = self.client.put(
            "/v1/policies/current", headers=self.auth(), json=payload
        )
        assert resp.status_code == 200, resp.text
        return resp.json()

    def sign_approval(
        self,
        *,
        jti: str = "apr-1",
        org_id: str | None = None,
        resource_kind: str = "sandbox",
        owner_ref: str | None = None,
        labels: dict[str, str] | None = None,
        limits: dict[str, Any] | None = None,
        request_sha256: str | None = None,
        exp_offset_secs: int = 300,
        nested: bool = True,
    ) -> str:
        now = int(time.time())
        approval_body: dict[str, Any] = {"resource_kind": resource_kind}
        if owner_ref is not None:
            approval_body["owner_ref"] = owner_ref
        if labels is not None:
            approval_body["labels"] = labels
        if limits is not None:
            approval_body["limits"] = limits
        if request_sha256 is not None:
            approval_body["request_sha256"] = request_sha256
        claims: dict[str, Any] = {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "jti": jti,
            "org_id": org_id or self.org,
            "iat": now,
            "exp": now + exp_offset_secs,
            "token_use": "create_approval",
        }
        if nested:
            claims["approval"] = approval_body
        else:
            claims.update(approval_body)
        return jwt.encode(
            claims, self.priv_pem, algorithm="ES256", headers={"kid": "ec-1"}
        )


@pytest.fixture()
def h(tmp_path: Path) -> _Harness:
    harness = _Harness(tmp_path)
    yield harness
    harness.cp.close()


def test_parse_and_enforce_limits_unit(h: _Harness) -> None:
    token = h.sign_approval(
        jti="apr-unit",
        resource_kind="sandbox",
        owner_ref="owner-42",
        labels={"team": "ml"},
        limits={
            "allowed_backends": ["LOCAL"],
            "max_cpu": 4,
            "max_memory_mb": 4096,
            "max_gpu_count": 1,
            "allowed_gpu_types": ["A100"],
            "allowed_machine_types": ["a2-highgpu-1g"],
            "allowed_image_prefixes": ["registry.example.test/approved/"],
            "max_lifetime_secs": 600,
        },
        nested=False,
    )
    claims = h.verifier.verify(token)
    approval = parse_create_approval(claims)
    assert approval.approval_id == "apr-unit"
    assert approval.owner_ref == "owner-42"
    assert dict(approval.labels) == {"team": "ml"}
    assert approval.limits.allowed_backends == frozenset({"local"})
    assert approval.idempotency_key == "approval:apr-unit"

    # Omitted timeout_secs is clamped to max_lifetime_secs.
    assert (
        enforce_approval_limits(
            approval,
            resource_kind="sandbox",
            organization_id=h.org,
            backend="local",
            cpu=2,
            memory_mb=2048,
            gpu="A100:1",
            machine_type="a2-highgpu-1g",
            image="registry.example.test/approved/py:3.12",
            timeout_secs=None,
        )
        == 600
    )

    cases: list[tuple[dict[str, Any], str, str]] = [
        (
            {"organization_id": "other"},
            "approval_organization_mismatch",
            "organization_id",
        ),
        (
            {"resource_kind": "job"},
            "approval_kind_mismatch",
            "resource_kind",
        ),
        (
            {"backend": "docker"},
            "approval_backend_not_allowed",
            "allowed_backends",
        ),
        ({"cpu": 8}, "approval_cpu_exceeded", "max_cpu"),
        ({"memory_mb": 8192}, "approval_memory_exceeded", "max_memory_mb"),
        ({"gpu": "A100:2"}, "approval_gpu_exceeded", "max_gpu_count"),
        (
            {"gpu": "H100:1"},
            "approval_gpu_type_not_allowed",
            "allowed_gpu_types",
        ),
        (
            {"machine_type": "n2-standard-8"},
            "approval_machine_type_not_allowed",
            "allowed_machine_types",
        ),
        (
            {"image": "docker.io/library/alpine:latest"},
            "approval_image_not_allowed",
            "allowed_image_prefixes",
        ),
        (
            {"timeout_secs": 900},
            "approval_lifetime_exceeded",
            "max_lifetime_secs",
        ),
    ]
    for overrides, expected_code, expected_limit in cases:
        kwargs: dict[str, Any] = {
            "resource_kind": "sandbox",
            "organization_id": h.org,
            "backend": "local",
            "cpu": 2,
            "memory_mb": 2048,
            "gpu": "A100:1",
            "machine_type": "a2-highgpu-1g",
            "image": "registry.example.test/approved/py:3.12",
            "timeout_secs": 300,
        }
        kwargs.update(overrides)
        with pytest.raises(ApprovalLimitError) as exc_info:
            enforce_approval_limits(approval, **kwargs)
        assert exc_info.value.code == expected_code
        assert exc_info.value.limit == expected_limit

    # Unknown limit key fails closed.
    bad_claims = h.verifier.verify(
        h.sign_approval(jti="apr-bad", limits={"unknown_limit": 1})
    )
    with pytest.raises(ApprovalLimitError) as bad_exc:
        parse_create_approval(bad_claims)
    assert bad_exc.value.code == "approval_invalid"

    # Task count limit for jobs.
    job_approval = CreateApproval(
        approval_id="apr-job",
        organization_id=h.org,
        resource_kind="job",
        owner_ref=None,
        limits=CreateApprovalLimits(max_task_count=4),
    )
    enforce_approval_limits(job_approval, resource_kind="job", task_count=4)
    with pytest.raises(ApprovalLimitError) as task_exc:
        enforce_approval_limits(job_approval, resource_kind="job", task_count=5)
    assert task_exc.value.code == "approval_task_count_exceeded"
    assert task_exc.value.limit == "max_task_count"


def test_policy_mode_default_and_omitted_field_preservation(
    h: _Harness,
) -> None:
    initial = h.client.get("/v1/policies/current", headers=h.auth()).json()
    assert initial["create_approval_mode"] == "ignored"

    updated = h.set_mode("required", max_concurrent_sandboxes=5)
    assert updated["create_approval_mode"] == "required"
    assert updated["max_concurrent_sandboxes"] == 5

    # Omitting create_approval_mode preserves "required".
    preserved = h.client.put(
        "/v1/policies/current",
        headers=h.auth(),
        json={"max_concurrent_sandboxes": 10},
    )
    assert preserved.status_code == 200
    assert preserved.json()["create_approval_mode"] == "required"
    assert preserved.json()["max_concurrent_sandboxes"] == 10


def test_sandbox_three_modes_and_bypass_audit(h: _Harness) -> None:
    # Default mode is "ignored": X-Create-Approval is ignored (even invalid/expired).
    resp = h.client.post(
        "/v1/sandboxes",
        headers={**h.auth(), "X-Create-Approval": "not-even-a-jwt"},
        json={"backend": "local"},
    )
    assert resp.status_code == 201, resp.text
    assert resp.json()["approval_id"] is None

    # Bearer approval is rejected in "ignored" mode.
    token = h.sign_approval(jti="apr-ignored")
    resp = h.client.post(
        "/v1/sandboxes",
        headers={"Authorization": f"Bearer {token}"},
        json={"backend": "local"},
    )
    assert resp.status_code == 403

    # "accepted": API key without approval works.
    h.set_mode("accepted")
    resp = h.client.post(
        "/v1/sandboxes", headers=h.auth(), json={"backend": "local"}
    )
    assert resp.status_code == 201

    # "accepted": API key with X-Create-Approval enforces limits.
    restricted = h.sign_approval(jti="apr-acc-cpu", limits={"max_cpu": 1})
    resp = h.client.post(
        "/v1/sandboxes",
        headers={**h.auth(), "X-Create-Approval": restricted},
        json={"backend": "local", "cpu": 4},
    )
    assert resp.status_code == 403
    assert resp.json()["detail"]["code"] == "approval_cpu_exceeded"
    assert resp.json()["detail"]["limit"] == "max_cpu"

    # "accepted": Bearer approval directly (no API key) works without FK errors.
    bearer_tok = h.sign_approval(jti="apr-bearer-1", owner_ref="user-9")
    resp = h.client.post(
        "/v1/sandboxes",
        headers={"Authorization": f"Bearer {bearer_tok}"},
        json={"backend": "local"},
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["approval_id"] == "apr-bearer-1"
    assert body["owner_ref"] == "user-9"
    assert body["creator_api_key_id"] is None

    # "required": wildcard API key without approvals:bypass is rejected.
    h.set_mode("required")
    resp = h.client.post(
        "/v1/sandboxes", headers=h.auth(), json={"backend": "local"}
    )
    assert resp.status_code == 403
    assert resp.json()["detail"]["code"] == "approval_required"

    # "required": explicit approvals:bypass succeeds and audits approval.bypass.
    resp = h.client.post(
        "/v1/sandboxes",
        headers=h.auth(h.bypass_key.secret),
        json={"backend": "local"},
    )
    assert resp.status_code == 201, resp.text
    audit_items, _ = h.store.list_audit(h.org, offset=0, limit=50)
    bypass_entries = [
        a for a in audit_items if a["action"] == "approval.bypass"
    ]
    assert len(bypass_entries) == 1
    assert bypass_entries[0]["details"]["resource_kind"] == "sandbox"

    # Providing both Authorization bearer approval and X-Create-Approval fails.
    both_tok = h.sign_approval(jti="apr-both")
    resp = h.client.post(
        "/v1/sandboxes",
        headers={
            "Authorization": f"Bearer {both_tok}",
            "X-Create-Approval": both_tok,
        },
        json={"backend": "local"},
    )
    assert resp.status_code == 403
    assert resp.json()["detail"]["code"] == "approval_invalid"


def test_sandbox_labels_owner_ref_request_sha256_and_replay(
    h: _Harness,
) -> None:
    h.set_mode("accepted")
    raw_body = json.dumps(
        {
            "backend": "local",
            "labels": {"env": "spoofed", "caller": "ok"},
        },
        separators=(",", ":"),
    ).encode("utf-8")
    digest = hashlib.sha256(raw_body).hexdigest()

    token = h.sign_approval(
        jti="apr-sha-1",
        owner_ref="tenant-owner-1",
        labels={"env": "prod", "cost_center": "eng"},
        request_sha256=digest,
    )

    # Mismatched raw body -> 403 approval_body_hash_mismatch.
    bad_resp = h.client.post(
        "/v1/sandboxes",
        headers={
            **h.auth(),
            "Content-Type": "application/json",
            "X-Create-Approval": token,
        },
        content=b'{"backend":"local","labels":{"env":"other"}}',
    )
    assert bad_resp.status_code == 403
    assert bad_resp.json()["detail"]["code"] == "approval_body_hash_mismatch"
    assert len(h.created) == 0

    # Matching raw body -> 201, approval labels cannot be overwritten.
    ok_resp = h.client.post(
        "/v1/sandboxes",
        headers={
            **h.auth(),
            "Content-Type": "application/json",
            "X-Create-Approval": token,
        },
        content=raw_body,
    )
    assert ok_resp.status_code == 201, ok_resp.text
    first = ok_resp.json()
    assert first["owner_ref"] == "tenant-owner-1"
    assert first["approval_id"] == "apr-sha-1"
    assert first["labels"] == {
        "caller": "ok",
        "env": "prod",
        "cost_center": "eng",
    }
    assert len(h.created) == 1

    # GET returns owner_ref, approval_id, and stamped labels.
    fetched = h.client.get(
        f"/v1/sandboxes/{first['id']}", headers=h.auth()
    ).json()
    assert fetched["owner_ref"] == "tenant-owner-1"
    assert fetched["approval_id"] == "apr-sha-1"
    assert fetched["labels"]["env"] == "prod"

    # Single-use replay without request_sha256: same body -> same resource.
    replay_tok = h.sign_approval(jti="apr-replay-1")
    r1 = h.client.post(
        "/v1/sandboxes",
        headers={**h.auth(), "X-Create-Approval": replay_tok},
        json={"backend": "local", "cpu": 1},
    )
    assert r1.status_code == 201
    count_after_first = len(h.created)

    r2 = h.client.post(
        "/v1/sandboxes",
        headers={**h.auth(), "X-Create-Approval": replay_tok},
        json={"backend": "local", "cpu": 1},
    )
    assert r2.status_code == 201
    assert r2.json()["id"] == r1.json()["id"]
    assert len(h.created) == count_after_first

    # Same approval_id + different body -> 409.
    r3 = h.client.post(
        "/v1/sandboxes",
        headers={**h.auth(), "X-Create-Approval": replay_tok},
        json={"backend": "local", "cpu": 2},
    )
    assert r3.status_code == 409

    # Conflicting Idempotency-Key header -> 409.
    r4 = h.client.post(
        "/v1/sandboxes",
        headers={
            **h.auth(),
            "X-Create-Approval": replay_tok,
            "Idempotency-Key": "some-other-key",
        },
        json={"backend": "local", "cpu": 1},
    )
    assert r4.status_code == 409

    # Expired approval -> 401.
    expired = h.sign_approval(jti="apr-exp", exp_offset_secs=-60)
    r_exp = h.client.post(
        "/v1/sandboxes",
        headers={**h.auth(), "X-Create-Approval": expired},
        json={"backend": "local"},
    )
    assert r_exp.status_code == 401
    assert r_exp.json()["detail"]["code"] == "token_expired"


def test_sandbox_stricter_wins_and_snapshot_restore(h: _Harness) -> None:
    h.set_mode(
        "required",
        allowed_backends=["local"],
        max_sandbox_lifetime_secs=120,
    )

    # Approval allows docker, org policy only allows local -> denied (403).
    tok_docker = h.sign_approval(
        jti="apr-docker",
        limits={
            "allowed_backends": ["local", "docker"],
            "max_lifetime_secs": 300,
        },
    )
    r = h.client.post(
        "/v1/sandboxes",
        headers={**h.auth(), "X-Create-Approval": tok_docker},
        json={"backend": "docker", "timeout_secs": 60},
    )
    assert r.status_code == 403

    # Approval allows 300s, org policy allows 120s -> 200s denied (403).
    r = h.client.post(
        "/v1/sandboxes",
        headers={**h.auth(), "X-Create-Approval": tok_docker},
        json={"backend": "local", "timeout_secs": 200},
    )
    assert r.status_code == 403

    # Org policy allows 120s, approval allows 60s -> 90s denied by approval.
    tok_short = h.sign_approval(
        jti="apr-short", limits={"max_lifetime_secs": 60}
    )
    r = h.client.post(
        "/v1/sandboxes",
        headers={**h.auth(), "X-Create-Approval": tok_short},
        json={"backend": "local", "timeout_secs": 90},
    )
    assert r.status_code == 403
    assert r.json()["detail"]["code"] == "approval_lifetime_exceeded"

    # Snapshot restore requires approval and obeys limits.
    base = h.client.post(
        "/v1/sandboxes",
        headers={**h.auth(), "X-Create-Approval": tok_short},
        json={"backend": "local"},
    )
    assert base.status_code == 201
    h.store.record_snapshot(
        h.org,
        backend="local",
        snapshot_id="snap-1",
        sandbox_id=base.json()["id"],
        kind="filesystem",
        created_at=h.clock[0].isoformat(),
    )
    no_apr = h.client.post(
        "/v1/sandboxes",
        headers=h.auth(),
        json={"backend": "local", "snapshot_id": "snap-1"},
    )
    assert no_apr.status_code == 403
    assert no_apr.json()["detail"]["code"] == "approval_required"

    from unittest import mock

    from bespokelabs.sandbox.backends import BACKENDS
    from bespokelabs.sandbox.types import BackendCapabilities

    snap_tok = h.sign_approval(jti="apr-snap", limits={"max_cpu": 2})
    with mock.patch.object(
        BACKENDS["local"],
        "capabilities",
        BackendCapabilities(filesystem_snapshot=True),
    ):
        restored = h.client.post(
            "/v1/sandboxes",
            headers={**h.auth(), "X-Create-Approval": snap_tok},
            json={
                "backend": "local",
                "snapshot_id": "snap-1",
                "cpu": 1,
                "timeout_secs": 60,
            },
        )
    assert restored.status_code == 201, restored.text
    assert restored.json()["approval_id"] == "apr-snap"


def test_sandbox_max_lifetime_persists_across_restart_and_reaped(
    h: _Harness,
) -> None:
    h.set_mode("required")
    token = h.sign_approval(jti="apr-ttl", limits={"max_lifetime_secs": 120})
    resp = h.client.post(
        "/v1/sandboxes",
        headers={"Authorization": f"Bearer {token}"},
        json={"backend": "local"},
    )
    assert resp.status_code == 201, resp.text
    sbx_id = resp.json()["id"]
    expected_expiry = (h.clock[0] + timedelta(seconds=120)).isoformat()
    assert resp.json()["expires_at"] == expected_expiry

    # Close and reopen store + ControlPlane.
    reopened = h.reopen()
    record = reopened.store.get_sandbox(h.org, sbx_id)
    assert record.expires_at == expected_expiry
    assert record.approval_id == "apr-ttl"

    # Advance clock past expiry and run watchdog.
    h.clock[0] = h.clock[0] + timedelta(seconds=121)
    reopened.run_watchdog_once()
    after = reopened.store.get_sandbox(h.org, sbx_id)
    assert after.status in {"terminated", "destroyed"}
    assert h.terminated_ids == [record.provider_resource_id]


def test_hosted_jobs_approvals_limits_replay_and_bypass(h: _Harness) -> None:
    h.set_mode("required")

    # Without approval and without bypass -> 403 approval_required.
    resp = h.client.post(
        "/v1/jobs",
        headers={**h.auth(), "Idempotency-Key": "k-1"},
        json={
            "binding_id": "batch-default",
            "spec": {"command": ["echo", "hi"]},
        },
    )
    assert resp.status_code == 403
    assert resp.json()["detail"]["code"] == "approval_required"

    # Wrong resource_kind ("sandbox") -> 403 approval_kind_mismatch.
    sbx_tok = h.sign_approval(jti="apr-wrong-kind", resource_kind="sandbox")
    resp = h.client.post(
        "/v1/jobs",
        headers={"Authorization": f"Bearer {sbx_tok}"},
        json={
            "binding_id": "batch-default",
            "spec": {"command": ["echo", "hi"]},
        },
    )
    assert resp.status_code == 403
    assert resp.json()["detail"]["code"] == "approval_kind_mismatch"

    # Limits: max_task_count and allowed_machine_types.
    job_tok = h.sign_approval(
        jti="apr-job-1",
        resource_kind="job",
        owner_ref="job-owner-7",
        labels={"tier": "gold"},
        limits={
            "allowed_backends": ["gcp_batch"],
            "max_task_count": 2,
            "allowed_machine_types": ["e2-standard-4"],
            "max_lifetime_secs": 300,
        },
    )
    r_tasks = h.client.post(
        "/v1/jobs",
        headers={"Authorization": f"Bearer {job_tok}"},
        json={
            "binding_id": "batch-default",
            "spec": {
                "command": ["echo", "hi"],
                "backend_options": {
                    "task_count": 5,
                    "machine_type": "e2-standard-4",
                },
            },
        },
    )
    assert r_tasks.status_code == 403
    assert r_tasks.json()["detail"]["code"] == "approval_task_count_exceeded"

    r_ttl = h.client.post(
        "/v1/jobs",
        headers={"Authorization": f"Bearer {job_tok}"},
        json={
            "binding_id": "batch-default",
            "spec": {
                "command": ["echo", "hi"],
                "timeout_secs": 600,
                "backend_options": {"machine_type": "e2-standard-4"},
            },
        },
    )
    assert r_ttl.status_code == 403
    assert r_ttl.json()["detail"]["code"] == "approval_lifetime_exceeded"

    # Valid submit via Bearer approval (no Idempotency-Key needed; omitted
    # timeout_secs is clamped from default 3600 to 300; labels cannot be spoofed).
    payload = {
        "binding_id": "batch-default",
        "spec": {
            "command": ["echo", "hi"],
            "labels": {"tier": "spoofed", "run": "1"},
            "backend_options": {
                "task_count": 2,
                "machine_type": "e2-standard-4",
            },
        },
    }
    r_ok = h.client.post(
        "/v1/jobs",
        headers={"Authorization": f"Bearer {job_tok}"},
        json=payload,
    )
    assert r_ok.status_code == 202, r_ok.text
    job = r_ok.json()
    assert job["owner_ref"] == "job-owner-7"
    assert job["approval_id"] == "apr-job-1"
    assert job["labels"] == {"tier": "gold", "run": "1"}
    assert h.job_adapter.last_spec is not None
    assert h.job_adapter.last_spec.timeout_secs == 300
    assert h.job_adapter.last_spec.labels == {"tier": "gold", "run": "1"}
    assert h.job_adapter.last_record.deadline is not None
    assert h.job_adapter.submits == 1

    # GET returns owner_ref, approval_id, and labels.
    r_get = h.client.get(f"/v1/jobs/{job['id']}", headers=h.auth())
    assert r_get.status_code == 200
    assert r_get.json()["owner_ref"] == "job-owner-7"
    assert r_get.json()["approval_id"] == "apr-job-1"
    assert r_get.json()["labels"] == {"tier": "gold", "run": "1"}

    # Replay with same body -> same job id, no extra submit.
    r_replay = h.client.post(
        "/v1/jobs",
        headers={"Authorization": f"Bearer {job_tok}"},
        json=payload,
    )
    assert r_replay.status_code == 202
    assert r_replay.json()["id"] == job["id"]
    assert h.job_adapter.submits == 1

    # Replay with different body -> 409.
    r_diff = h.client.post(
        "/v1/jobs",
        headers={"Authorization": f"Bearer {job_tok}"},
        json={
            "binding_id": "batch-default",
            "spec": {
                "command": ["echo", "different"],
                "backend_options": {"machine_type": "e2-standard-4"},
            },
        },
    )
    assert r_diff.status_code == 409

    # Bypass key works on jobs and logs approval.bypass.
    r_bypass = h.client.post(
        "/v1/jobs",
        headers={**h.auth(h.bypass_key.secret), "Idempotency-Key": "k-bypass"},
        json={
            "binding_id": "batch-default",
            "spec": {"command": ["echo", "ok"]},
        },
    )
    assert r_bypass.status_code == 202
    audit_items, _ = h.store.list_audit(h.org, offset=0, limit=50)
    assert any(
        a["action"] == "approval.bypass"
        and a["details"].get("resource_kind") == "job"
        for a in audit_items
    )


def test_standalone_job_app_supports_approvals(h: _Harness) -> None:
    h.set_mode("required")
    repo = HostedJobRepository(h.store.connect, hosted_job_hmac(HMAC_SECRET))
    job_app = create_job_app(
        authority=h.store,
        repository=repo,
        configuration=h.job_config,
        token_verifier=h.verifier,
    )
    client = TestClient(job_app)
    r_denied = client.post(
        "/v1/jobs",
        headers={**h.auth(), "Idempotency-Key": "standalone-1"},
        json={
            "binding_id": "batch-default",
            "spec": {"command": ["echo", "1"]},
        },
    )
    assert r_denied.status_code == 403
    assert r_denied.json()["detail"]["code"] == "approval_required"

    tok = h.sign_approval(
        jti="apr-standalone-1",
        resource_kind="job",
        owner_ref="standalone-owner",
    )
    r_ok = client.post(
        "/v1/jobs",
        headers={"Authorization": f"Bearer {tok}"},
        json={
            "binding_id": "batch-default",
            "spec": {"command": ["echo", "1"]},
        },
    )
    assert r_ok.status_code == 202, r_ok.text
    assert r_ok.json()["approval_id"] == "apr-standalone-1"
    assert r_ok.json()["owner_ref"] == "standalone-owner"


def test_auto_backend_and_gpu_type_fail_closed(h: _Harness) -> None:
    # Direct call to enforce_approval_limits with backend="auto" or None fails closed.
    approval = CreateApproval(
        approval_id="apr-auto",
        organization_id=h.org,
        resource_kind="sandbox",
        owner_ref=None,
        limits=CreateApprovalLimits(
            allowed_backends=frozenset({"local"}),
            allowed_gpu_types=frozenset({"A100"}),
        ),
    )
    for bad_backend in ("auto", "AUTO", None, "docker"):
        with pytest.raises(ApprovalLimitError) as exc_info:
            enforce_approval_limits(
                approval, resource_kind="sandbox", backend=bad_backend
            )
        assert exc_info.value.code == "approval_backend_not_allowed"

    # config["gpu"]="H100:1" cannot be bypassed by placement.gpu_class="A100".
    h.set_mode("accepted")
    gpu_tok = h.sign_approval(
        jti="apr-gpu-1", limits={"allowed_gpu_types": ["A100"]}
    )
    r_spoof = h.client.post(
        "/v1/sandboxes",
        headers={**h.auth(), "X-Create-Approval": gpu_tok},
        json={
            "backend": "local",
            "gpu": "H100:1",
            "placement": {"gpu_class": "A100"},
        },
    )
    assert r_spoof.status_code == 403
    assert r_spoof.json()["detail"]["code"] == "approval_gpu_type_not_allowed"

    # Positive gpu_count without a GPU type fails closed when allowed_gpu_types is set.
    r_untyped = h.client.post(
        "/v1/sandboxes",
        headers={**h.auth(), "X-Create-Approval": gpu_tok},
        json={
            "backend": "local",
            "placement": {"gpu_count": 1},
        },
    )
    assert r_untyped.status_code == 403
    assert r_untyped.json()["detail"]["code"] == "approval_gpu_type_not_allowed"

    # Auto-routing via HTTP constrains placement to allowed_backends.
    auto_tok = h.sign_approval(
        jti="apr-auto-http", limits={"allowed_backends": ["local"]}
    )
    r_auto = h.client.post(
        "/v1/sandboxes",
        headers={**h.auth(), "X-Create-Approval": auto_tok},
        json={"backend": "auto"},
    )
    assert r_auto.status_code == 201, r_auto.text
    assert r_auto.json()["backend"] == "local"


def test_direct_set_policy_and_store_preserve_mode_by_default(
    h: _Harness,
) -> None:
    principal = h.store.authenticate(h.api_key.secret)
    h.cp.set_policy(
        principal,
        max_concurrent_sandboxes=3,
        hourly_spend_limit_usd=None,
        daily_spend_limit_usd=None,
        allowed_backends=None,
        allowed_gpu_types=None,
        max_sandbox_lifetime_secs=None,
        create_approval_mode="required",
    )
    assert h.store.get_policy(h.org).create_approval_mode == "required"

    # Direct ControlPlane.set_policy omitting create_approval_mode preserves "required".
    updated = h.cp.set_policy(
        principal,
        max_concurrent_sandboxes=8,
        hourly_spend_limit_usd=None,
        daily_spend_limit_usd=None,
        allowed_backends=None,
        allowed_gpu_types=None,
        max_sandbox_lifetime_secs=None,
    )
    assert updated.create_approval_mode == "required"
    assert updated.max_concurrent_sandboxes == 8

    # Direct store.set_policy omitting update_create_approval_mode preserves "required".
    store_updated = h.store.set_policy(
        h.org,
        actor_api_key_id=principal.api_key_id,
        max_concurrent_sandboxes=12,
        hourly_spend_limit_usd=None,
        daily_spend_limit_usd=None,
        allowed_backends=None,
        allowed_gpu_types=None,
        max_sandbox_lifetime_secs=None,
    )
    assert store_updated.create_approval_mode == "required"
    assert store_updated.max_concurrent_sandboxes == 12

    # Explicit downgrade to "ignored" still works.
    downgraded = h.cp.set_policy(
        principal,
        max_concurrent_sandboxes=12,
        hourly_spend_limit_usd=None,
        daily_spend_limit_usd=None,
        allowed_backends=None,
        allowed_gpu_types=None,
        max_sandbox_lifetime_secs=None,
        create_approval_mode="ignored",
    )
    assert downgraded.create_approval_mode == "ignored"


def test_organization_policy_positional_field_order() -> None:
    from bespokelabs.sandbox.control_plane.models import OrganizationPolicy

    policy = OrganizationPolicy(
        "org_1",
        5,
        None,
        None,
        None,
        None,
        600,
        3,
        "2026-01-01T00:00:00+00:00",
        "key_1",
    )
    assert policy.version == 3
    assert policy.updated_by_api_key_id == "key_1"
    assert policy.create_approval_mode == "ignored"


def test_pinned_approval_mode_prevents_mid_request_flip(h: _Harness) -> None:
    from bespokelabs.sandbox.control_plane.models import OrganizationPolicy

    calls = {"count": 0}
    real_get_policy = h.store.get_policy

    def flipping_get_policy(org_id: str) -> OrganizationPolicy:
        calls["count"] += 1
        policy = real_get_policy(org_id)
        if org_id == h.org and calls["count"] == 1:
            return OrganizationPolicy(
                organization_id=org_id, create_approval_mode="accepted"
            )
        if org_id == h.org:
            return OrganizationPolicy(
                organization_id=org_id, create_approval_mode="ignored"
            )
        return policy

    h.store.get_policy = flipping_get_policy  # type: ignore[method-assign]
    tok = h.sign_approval(jti="apr-flip", limits={"max_cpu": 1})
    # Because mode is pinned to "accepted" on first read, the approval limit
    # (max_cpu=1) is still enforced even though the policy flipped to "ignored"
    # immediately after authentication.
    resp = h.client.post(
        "/v1/sandboxes",
        headers={"Authorization": f"Bearer {tok}"},
        json={"backend": "local", "cpu": 4},
    )
    assert resp.status_code == 403
    assert resp.json()["detail"]["code"] == "approval_cpu_exceeded"
    assert len(h.created) == 0


def test_legacy_custom_store_compatibility(tmp_path: Path) -> None:
    base_store = SQLiteStore(tmp_path / "legacy.sqlite", key_pepper="p")
    org = base_store.create_organization("Legacy")["id"]
    key = base_store.issue_api_key(org, name="k", scopes=("*",))
    principal = base_store.authenticate(key.secret)

    class _LegacyStoreWrapper:

        def __init__(self, inner: SQLiteStore) -> None:
            self._inner = inner

        def __getattr__(self, name: str) -> Any:
            return getattr(self._inner, name)

        def claim_sandbox_creation(
            self,
            organization_id: str,
            backend: str,
            config: dict[str, Any],
            *,
            idempotency_key: str | None = None,
            request_payload: dict[str, Any] | None = None,
            timestamp: str | None = None,
            hourly_rate_usd: Any = 0,
            currency: str = "USD",
            pricing_source: str = "bundled",
            creator_api_key_id: str | None = None,
            enforce_policy: bool = False,
            labels: dict[str, str] | None = None,
            incarnation_id: str | None = None,
        ) -> Any:
            return self._inner.claim_sandbox_creation(
                organization_id,
                backend,
                config,
                idempotency_key=idempotency_key,
                request_payload=request_payload,
                timestamp=timestamp,
                hourly_rate_usd=hourly_rate_usd,
                currency=currency,
                pricing_source=pricing_source,
                creator_api_key_id=creator_api_key_id,
                enforce_policy=enforce_policy,
                labels=labels,
                incarnation_id=incarnation_id,
            )

        def set_policy(
            self,
            organization_id: str,
            *,
            actor_api_key_id: str,
            max_concurrent_sandboxes: int | None,
            hourly_spend_limit_usd: Any,
            daily_spend_limit_usd: Any,
            allowed_backends: Any,
            allowed_gpu_types: Any,
            max_sandbox_lifetime_secs: int | None,
            timestamp: str | None = None,
        ) -> Any:
            return self._inner.set_policy(
                organization_id,
                actor_api_key_id=actor_api_key_id,
                max_concurrent_sandboxes=max_concurrent_sandboxes,
                hourly_spend_limit_usd=hourly_spend_limit_usd,
                daily_spend_limit_usd=daily_spend_limit_usd,
                allowed_backends=allowed_backends,
                allowed_gpu_types=allowed_gpu_types,
                max_sandbox_lifetime_secs=max_sandbox_lifetime_secs,
                timestamp=timestamp,
            )

    legacy = _LegacyStoreWrapper(base_store)
    cp = ControlPlane(
        legacy,  # type: ignore[arg-type]
        sandbox_factory=lambda b, **kw: _FakeSandbox(b, "prov-legacy", **kw),
        allowed_backends=["local"],
        destroy_on_close=False,
        resource_sampling_interval_secs=0,
    )
    try:
        # Approval-free create succeeds without passing owner_ref/approval_id.
        record = cp.create_sandbox(principal, "local", {})
        assert record.status == "running"
        # set_policy without create_approval_mode succeeds without passing new kwargs.
        policy = cp.set_policy(
            principal,
            max_concurrent_sandboxes=2,
            hourly_spend_limit_usd=None,
            daily_spend_limit_usd=None,
            allowed_backends=None,
            allowed_gpu_types=None,
            max_sandbox_lifetime_secs=None,
        )
        assert policy.max_concurrent_sandboxes == 2
    finally:
        cp.close()


def test_job_explicit_empty_idempotency_key_rejected_with_approval(
    h: _Harness,
) -> None:
    h.set_mode("required")
    tok = h.sign_approval(jti="apr-job-empty-idem", resource_kind="job")
    resp = h.client.post(
        "/v1/jobs",
        headers={
            "Authorization": f"Bearer {tok}",
            "Idempotency-Key": "",
        },
        json={
            "binding_id": "batch-default",
            "spec": {"command": ["echo", "1"]},
        },
    )
    assert resp.status_code == 409


def test_omitted_machine_type_fails_closed_when_allowlist_set(
    h: _Harness,
) -> None:
    approval = CreateApproval(
        approval_id="apr-mt",
        organization_id=h.org,
        resource_kind="sandbox",
        owner_ref=None,
        limits=CreateApprovalLimits(
            allowed_machine_types=frozenset({"e2-standard-4"})
        ),
    )
    for missing in (None, "", "   "):
        with pytest.raises(ApprovalLimitError) as exc_info:
            enforce_approval_limits(
                approval, resource_kind="sandbox", machine_type=missing
            )
        assert exc_info.value.code == "approval_machine_type_not_allowed"

    # Explicit allowed machine type succeeds.
    enforce_approval_limits(
        approval, resource_kind="sandbox", machine_type="e2-standard-4"
    )

    # HTTP job request omitting machine_type is rejected when allowlist is set.
    h.set_mode("required")
    tok = h.sign_approval(
        jti="apr-mt-job",
        resource_kind="job",
        limits={"allowed_machine_types": ["e2-standard-4"]},
    )
    r_missing = h.client.post(
        "/v1/jobs",
        headers={"Authorization": f"Bearer {tok}"},
        json={
            "binding_id": "batch-default",
            "spec": {"command": ["echo", "1"]},
        },
    )
    assert r_missing.status_code == 403
    assert (
        r_missing.json()["detail"]["code"]
        == "approval_machine_type_not_allowed"
    )


def test_placement_gpu_count_string_coercion_and_invalid_rejected(
    h: _Harness,
) -> None:
    h.set_mode("accepted")
    tok = h.sign_approval(
        jti="apr-gpu-str",
        limits={"max_gpu_count": 1, "allowed_gpu_types": ["A100"]},
    )
    # String "2" is coerced to 2 and rejected against max_gpu_count=1.
    r_over = h.client.post(
        "/v1/sandboxes",
        headers={**h.auth(), "X-Create-Approval": tok},
        json={
            "backend": "local",
            "placement": {"gpu_class": "A100", "gpu_count": "2"},
        },
    )
    assert r_over.status_code == 403
    assert r_over.json()["detail"]["code"] == "approval_gpu_exceeded"

    # String "2" is also rejected when max_gpu_count=0.
    tok_zero = h.sign_approval(jti="apr-gpu-zero", limits={"max_gpu_count": 0})
    r_zero = h.client.post(
        "/v1/sandboxes",
        headers={**h.auth(), "X-Create-Approval": tok_zero},
        json={
            "backend": "local",
            "placement": {"gpu_class": "A100", "gpu_count": "2"},
        },
    )
    assert r_zero.status_code == 403
    assert r_zero.json()["detail"]["code"] == "approval_gpu_exceeded"

    # Invalid gpu_count string is rejected with 422/400 (not silently ignored).
    r_bad = h.client.post(
        "/v1/sandboxes",
        headers={**h.auth(), "X-Create-Approval": tok_zero},
        json={
            "backend": "local",
            "placement": {"gpu_class": "A100", "gpu_count": "not-a-number"},
        },
    )
    assert r_bad.status_code in {400, 422}


def test_approved_auto_route_replay_skips_placement_resolution(
    h: _Harness,
) -> None:
    h.set_mode("required")
    tok = h.sign_approval(
        jti="apr-auto-replay", limits={"allowed_backends": ["local"]}
    )
    first = h.client.post(
        "/v1/sandboxes",
        headers={"Authorization": f"Bearer {tok}"},
        json={"backend": "auto"},
    )
    assert first.status_code == 201, first.text
    first_id = first.json()["id"]

    # Simulate provider health / placement becoming unavailable after creation.
    def fail_placement(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("resolve_placement should not be called on replay")

    h.cp.resolve_placement = fail_placement  # type: ignore[method-assign]
    replayed = h.client.post(
        "/v1/sandboxes",
        headers={"Authorization": f"Bearer {tok}"},
        json={"backend": "auto"},
    )
    assert replayed.status_code == 201, replayed.text
    assert replayed.json()["id"] == first_id


def test_enabled_backends_normalized_before_approval_intersection(
    tmp_path: Path,
) -> None:
    store = SQLiteStore(tmp_path / "norm.sqlite", key_pepper="pepper")
    org = store.create_organization("Norm")["id"]
    key = store.issue_api_key(org, name="k", scopes=("*",))
    principal = store.authenticate(key.secret)
    cp = ControlPlane(
        store,
        sandbox_factory=lambda b, **kw: _FakeSandbox(b, "prov-norm", **kw),
        allowed_backends=["LOCAL ", "docker"],
        destroy_on_close=False,
        resource_sampling_interval_secs=0,
    )
    try:
        approval = CreateApproval(
            approval_id="apr-norm",
            organization_id=org,
            resource_kind="sandbox",
            owner_ref=None,
            limits=CreateApprovalLimits(allowed_backends=frozenset({"local"})),
        )
        record = cp.create_sandbox(
            principal,
            "auto",
            {},
            placement={"preferred_backends": ["docker"]},
            approval=approval,
        )
        assert record.backend == "local"
    finally:
        cp.close()


def test_hosted_job_remains_hashable_with_labels() -> None:
    from bespokelabs.sandbox.jobs.models import HostedJob, JobPhase

    binding = JobBinding(
        id="b1", version=1, backend="gcp_batch", account="acct-1"
    )
    j1 = HostedJob(
        id="hjob_1",
        organization_id="org_1",
        binding=binding,
        resource_name="jobs/1",
        ownership_marker="m1",
        phase=JobPhase.RESERVED,
        version=1,
        fingerprint="fp",
        labels={"b": "2", "a": "1"},
    )
    j2 = HostedJob(
        id="hjob_1",
        organization_id="org_1",
        binding=binding,
        resource_name="jobs/1",
        ownership_marker="m1",
        phase=JobPhase.RESERVED,
        version=1,
        fingerprint="fp",
        labels={"a": "1", "b": "2"},
    )
    assert hash(j1) == hash(j2)
    assert len({j1, j2}) == 1
    assert j1.labels == {"a": "1", "b": "2"}
    with pytest.raises(TypeError):
        j1.labels["x"] = "y"  # type: ignore[index]


def test_flat_bearer_create_approval_not_misclassified_as_per_resource(
    h: _Harness,
) -> None:
    h.set_mode("required")
    # Flat create-approval token carries top-level resource_kind, which must
    # not be misclassified as a per-resource token on POST /v1/sandboxes.
    flat_tok = h.sign_approval(jti="apr-flat-bearer", nested=False)
    resp = h.client.post(
        "/v1/sandboxes",
        headers={"Authorization": f"Bearer {flat_tok}"},
        json={"backend": "local"},
    )
    assert resp.status_code == 201, resp.text
    assert resp.json()["approval_id"] == "apr-flat-bearer"

    # A flat create-approval token carrying top-level resource_kind must be
    # rejected (403) on non-create routes like GET /v1/session.
    session_resp = h.client.get(
        "/v1/session",
        headers={"Authorization": f"Bearer {flat_tok}"},
    )
    assert session_resp.status_code == 403

    # A nested create-approval token must also be rejected (403) on GET /v1/session.
    nested_tok = h.sign_approval(jti="apr-nested-bearer", nested=True)
    nested_session_resp = h.client.get(
        "/v1/session",
        headers={"Authorization": f"Bearer {nested_tok}"},
    )
    assert nested_session_resp.status_code == 403

    # Flat create-approval token is also accepted on POST /v1/jobs.
    flat_job_tok = h.sign_approval(
        jti="apr-flat-job", resource_kind="job", nested=False
    )
    job_resp = h.client.post(
        "/v1/jobs",
        headers={"Authorization": f"Bearer {flat_job_tok}"},
        json={
            "binding_id": "batch-default",
            "spec": {"command": ["echo", "1"]},
        },
    )
    assert job_resp.status_code == 202, job_resp.text
    assert job_resp.json()["approval_id"] == "apr-flat-job"
