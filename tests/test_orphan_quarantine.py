"""Tests for PDK-455 (DB intent/identity) and PDK-447 (provenance & orphan quarantine)."""

from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from bespokelabs.sandbox.control_plane.api import create_app
from bespokelabs.sandbox.control_plane.errors import ConflictError
from bespokelabs.sandbox.control_plane.interfaces import (
    SandboxRecordStore,
    SandboxStore,
)
from bespokelabs.sandbox.control_plane.provenance import (
    INCARNATION_ID_LABEL,
    PROVENANCE_LABEL,
    SANDBOX_ID_LABEL,
    derive_provenance_key,
    sign_provenance,
    verify_provenance,
)
from bespokelabs.sandbox.control_plane.provider_ops import (
    TENANT_ORG_LABEL,
    KubernetesReconciler,
    TensorlakeReconciler,
    apply_tenant_ownership,
    build_provider_ops,
)
from bespokelabs.sandbox.control_plane.reaper import ReapLimits
from bespokelabs.sandbox.control_plane.reconciliation import (
    ProviderObservation,
    normalize_observation,
)
from bespokelabs.sandbox.control_plane.service import ControlPlane
from bespokelabs.sandbox.control_plane.store import _SCHEMA, SQLiteStore
from bespokelabs.sandbox.control_plane.store_postgres import (
    PostgresSandboxRecordStore,
    PostgresStore,
)

T0 = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
K8S_LABEL_VALUE_RE = re.compile(r"^[a-z0-9]([-a-z0-9_.]*[a-z0-9])?$")


class _Clock:

    def __init__(self, current: datetime = T0) -> None:
        self.current = current

    def __call__(self) -> datetime:
        return self.current

    def advance(self, seconds: float) -> datetime:
        self.current += timedelta(seconds=seconds)
        return self.current


class _FakeRuntime:

    def __init__(
        self,
        backend: str,
        *,
        provider_resource_id: str,
        provider_uid: str | None = None,
        config: dict | None = None,
    ) -> None:
        self.backend = backend
        self.provider_resource_id = provider_resource_id
        self.provider_uid = provider_uid
        self.config = dict(config or {})
        self.destroyed = False

    def estimate_compute_cost(self, _seconds: float) -> float:
        return 0.0

    def destroy(self) -> None:
        self.destroyed = True


class _FakeReconciler:

    def __init__(self, observations: list[ProviderObservation]) -> None:
        self.observations = list(observations)

    def list_resources(self, organization_id: str) -> list[ProviderObservation]:
        return [
            obs
            for obs in self.observations
            if obs.organization_id in (None, organization_id)
        ]


class _RecordingTerminator:

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def __call__(self, organization_id: str, provider_resource_id: str) -> None:
        self.calls.append((organization_id, provider_resource_id))


def _make_store_and_org(
    tmp_path: Path, name: str = "org-alpha"
) -> tuple[SQLiteStore, dict[str, str], object]:
    store = SQLiteStore(tmp_path / "control_plane.db", key_pepper="test-pepper")
    org = store.create_organization(name)
    key = store.issue_api_key(org["id"], name="admin", scopes=("*",))
    return store, org, key


# ---------------------------------------------------------------------------
# Part 1 — PDK-455: Sandbox intent, provider_uid, observed_state, incarnation
# ---------------------------------------------------------------------------


def test_sandbox_record_persists_intent_uid_observed_and_incarnation(tmp_path):
    store, org, key = _make_store_and_org(tmp_path)
    clock = _Clock()

    record, claimed = store.claim_sandbox_creation(
        org["id"],
        "kubernetes",
        {"cpu": 2},
        timestamp=clock().isoformat(),
        creator_api_key_id=key.id,
    )
    assert claimed is True
    assert record.desired_state == "running"
    assert record.observed_state is None
    assert record.provider_uid is None
    assert record.incarnation_id is not None
    assert record.incarnation_id.startswith("inc_")
    assert record.resource_hold is False

    # Creation attempt also stores the same incarnation_id.
    attempt = store.find_creation_attempt_by_incarnation(
        org["id"], record.incarnation_id
    )
    assert attempt is not None
    assert attempt["sandbox_id"] == record.id
    assert attempt["attempt_number"] == 1
    assert attempt["incarnation_id"] == record.incarnation_id

    # Complete creation with provider_uid.
    clock.advance(5)
    store.complete_sandbox_creation(
        record.id,
        status="running",
        provider_resource_id="default/pod-1",
        provider_uid="uid-abc-123",
        timestamp=clock().isoformat(),
    )
    running = store.get_sandbox(org["id"], record.id)
    assert running.provider_uid == "uid-abc-123"
    assert running.desired_state == "running"
    assert running.resource_hold is False

    # Reconcile provider observation updates observed_state and respects provider_uid.
    clock.advance(10)
    applied = store.reconcile_provider_observation(
        org["id"],
        record.id,
        backend="kubernetes",
        observation=ProviderObservation(
            observation_id="obs-1",
            provider_resource_id="default/pod-1",
            status="running",
            observed_at=clock().isoformat(),
            organization_id=org["id"],
            backend="kubernetes",
            provider_uid="uid-abc-123",
        ),
        customer_markup=Decimal("1"),
        now=clock(),
    )
    assert applied is True
    observed = store.get_sandbox(org["id"], record.id)
    assert observed.observed_state == "running"
    assert observed.provider_uid == "uid-abc-123"

    # Mismatched provider_uid (resource-ID reuse) is fenced and rejected.
    clock.advance(10)
    fenced = store.reconcile_provider_observation(
        org["id"],
        record.id,
        backend="kubernetes",
        observation=ProviderObservation(
            observation_id="obs-reuse",
            provider_resource_id="default/pod-1",
            status="terminated",
            observed_at=clock().isoformat(),
            organization_id=org["id"],
            backend="kubernetes",
            provider_uid="uid-reused-999",
        ),
        customer_markup=Decimal("1"),
        now=clock(),
    )
    assert fenced is False
    still_running = store.get_sandbox(org["id"], record.id)
    assert still_running.status == "running"
    assert still_running.observed_state == "running"

    # begin_termination sets desired_state='terminated'.
    clock.advance(10)
    stopping = store.begin_termination(
        org["id"], record.id, timestamp=clock().isoformat()
    )
    assert stopping.status == "stopping"
    assert stopping.desired_state == "terminated"

    # fail_termination sets resource_hold=True on the read record.
    clock.advance(5)
    store.fail_termination(
        record.id,
        timestamp=clock().isoformat(),
        error={"message": "timeout"},
    )
    held = store.get_sandbox(org["id"], record.id)
    assert held.status == "failed"
    assert held.resource_hold is True
    assert held.desired_state == "terminated"


def test_legacy_sqlite_database_migrates_cleanly_to_v15(tmp_path):
    db_path = tmp_path / "legacy_pre_v15.db"
    with sqlite3.connect(db_path) as conn:
        conn.executescript(_SCHEMA)
        conn.execute(
            "INSERT INTO organizations VALUES (?, ?, ?)",
            ("org_legacy", "Legacy Org", T0.isoformat()),
        )
        conn.execute(
            """INSERT INTO sandboxes(
                   id, organization_id, backend, status, config_json,
                   created_at, destroyed_at, error
               ) VALUES (?, ?, ?, ?, ?, ?, NULL, NULL)""",
            (
                "sbx_legacy",
                "org_legacy",
                "local",
                "running",
                json.dumps({}),
                T0.isoformat(),
            ),
        )

    store = SQLiteStore(db_path, key_pepper="test-pepper")
    record = store.get_sandbox("org_legacy", "sbx_legacy")
    assert record.id == "sbx_legacy"
    assert record.desired_state == "running"
    assert record.observed_state is None
    assert record.provider_uid is None
    assert record.incarnation_id is None
    assert record.resource_hold is False

    # Re-opening is idempotent.
    store_reopened = SQLiteStore(db_path, key_pepper="test-pepper")
    assert store_reopened.get_sandbox("org_legacy", "sbx_legacy") == record


# ---------------------------------------------------------------------------
# Part 2 — PDK-447: Signed provenance & provider metadata
# ---------------------------------------------------------------------------


def test_signed_provenance_generation_verification_and_k8s_label_validity():
    key = derive_provenance_key("test-pepper-material")
    tag = sign_provenance(
        key,
        organization_id="org_123",
        backend="kubernetes",
        sandbox_id="sbx_abc",
        incarnation_id="inc_xyz",
    )
    assert len(tag) == 32
    assert len(tag) <= 63
    assert K8S_LABEL_VALUE_RE.fullmatch(tag) is not None

    assert verify_provenance(
        key,
        organization_id="org_123",
        backend="kubernetes",
        sandbox_id="sbx_abc",
        incarnation_id="inc_xyz",
        signature=tag,
    )
    # Tamper checks: org, backend, sandbox_id, incarnation_id, key, signature.
    assert not verify_provenance(
        key,
        organization_id="org_other",
        backend="kubernetes",
        sandbox_id="sbx_abc",
        incarnation_id="inc_xyz",
        signature=tag,
    )
    assert not verify_provenance(
        key,
        organization_id="org_123",
        backend="daytona",
        sandbox_id="sbx_abc",
        incarnation_id="inc_xyz",
        signature=tag,
    )
    assert not verify_provenance(
        key,
        organization_id="org_123",
        backend="kubernetes",
        sandbox_id="sbx_tampered",
        incarnation_id="inc_xyz",
        signature=tag,
    )
    assert not verify_provenance(
        key,
        organization_id="org_123",
        backend="kubernetes",
        sandbox_id="sbx_abc",
        incarnation_id="inc_tampered",
        signature=tag,
    )
    assert not verify_provenance(
        "wrong-key",
        organization_id="org_123",
        backend="kubernetes",
        sandbox_id="sbx_abc",
        incarnation_id="inc_xyz",
        signature=tag,
    )
    assert not verify_provenance(
        key,
        organization_id="org_123",
        backend="kubernetes",
        sandbox_id="sbx_abc",
        incarnation_id="inc_xyz",
        signature=tag[:-1] + ("0" if tag[-1] != "0" else "1"),
    )
    assert not verify_provenance(
        key,
        organization_id="org_123",
        backend="kubernetes",
        sandbox_id="sbx_abc",
        incarnation_id="inc_xyz",
        signature="short",
    )


def test_apply_tenant_ownership_stamps_provenance_on_label_providers_only():
    for backend, field in (
        ("kubernetes", "labels"),
        ("daytona", "labels"),
        ("modal", "tags"),
        ("e2b", "metadata"),
    ):
        updated = apply_tenant_ownership(
            backend,
            "org_1",
            {},
            sandbox_id="sbx_1",
            incarnation_id="inc_1",
            provenance_tag="a" * 32,
        )
        mapping = updated["backend_options"][field]
        assert mapping[TENANT_ORG_LABEL] == "org_1"
        assert mapping[SANDBOX_ID_LABEL] == "sbx_1"
        assert mapping[INCARNATION_ID_LABEL] == "inc_1"
        assert mapping[PROVENANCE_LABEL] == "a" * 32

    # Tensorlake uses name prefix only; does not fabricate provenance labels.
    tl = apply_tenant_ownership(
        "tensorlake",
        "org_1",
        {},
        sandbox_id="sbx_1",
        incarnation_id="inc_1",
        provenance_tag="a" * 32,
    )
    assert tl["backend_options"]["name"].startswith("org_1-")
    assert "labels" not in tl["backend_options"]


def test_provider_reconcilers_populate_labels_uid_and_completeness():
    k8s_pod = {
        "metadata": {
            "name": "pod-1",
            "namespace": "default",
            "uid": "k8s-uid-42",
            "labels": {
                TENANT_ORG_LABEL: "org_1",
                SANDBOX_ID_LABEL: "sbx_1",
                INCARNATION_ID_LABEL: "inc_1",
                PROVENANCE_LABEL: "b" * 32,
            },
        },
        "status": {"phase": "Running"},
    }
    fake_core = SimpleNamespace(
        list_namespaced_pod=lambda namespace, **kwargs: SimpleNamespace(
            items=[k8s_pod]
        ),
        read_namespaced_pod=lambda name, namespace, **kwargs: k8s_pod,
    )
    k8s = KubernetesReconciler(
        client_factory=lambda: fake_core, namespace="default"
    )
    obs_list = k8s.list_resources("org_1")
    assert len(obs_list) == 1
    assert obs_list[0].provider_uid == "k8s-uid-42"
    assert obs_list[0].labels_complete is True
    assert obs_list[0].labels[PROVENANCE_LABEL] == "b" * 32

    # Tensorlake prefix-only resource is marked labels_complete=False.
    tl_item = SimpleNamespace(
        sandbox_id="tl-sbx-1", name="org_1-abc123", status="running"
    )
    tl_client = SimpleNamespace(list=lambda: [tl_item], get=lambda _id: tl_item)
    tl = TensorlakeReconciler(client_factory=lambda: tl_client)
    tl_obs = tl.list_resources("org_1")
    assert len(tl_obs) == 1
    assert tl_obs[0].labels is None
    assert tl_obs[0].labels_complete is False


# ---------------------------------------------------------------------------
# Part 2 — Watchdog response-loss, quarantine, and verified-orphan fencing
# ---------------------------------------------------------------------------


def test_response_loss_and_ambiguous_resources_are_quarantined_never_deleted(
    tmp_path,
):
    store, org, key = _make_store_and_org(tmp_path)
    clock = _Clock(T0)
    prov_key = "test-provenance-key-1"

    # Simulate a create-success / response-loss attempt: claimed in DB with
    # incarnation_id, but provider_resource_id was never recorded.
    lost_record, claimed = store.claim_sandbox_creation(
        org["id"],
        "kubernetes",
        {"cpu": 2},
        timestamp=(T0 - timedelta(hours=2)).isoformat(),
        creator_api_key_id=key.id,
    )
    assert claimed and lost_record.incarnation_id is not None

    response_loss_sig = sign_provenance(
        prov_key,
        organization_id=org["id"],
        backend="kubernetes",
        sandbox_id=lost_record.id,
        incarnation_id=lost_record.incarnation_id,
    )
    verified_orphan_sig = sign_provenance(
        prov_key,
        organization_id=org["id"],
        backend="kubernetes",
        sandbox_id="sbx_deleted_row",
        incarnation_id="inc_deleted_row",
    )

    old_created = (T0 - timedelta(hours=2)).isoformat()
    obs_time = T0.isoformat()

    observations = [
        # 1. Response-loss: valid provenance + matches known creation attempt.
        ProviderObservation(
            observation_id="obs-loss",
            provider_resource_id="default/pod-response-loss",
            status="running",
            observed_at=obs_time,
            organization_id=org["id"],
            backend="kubernetes",
            created_at=old_created,
            labels={
                TENANT_ORG_LABEL: org["id"],
                SANDBOX_ID_LABEL: lost_record.id,
                INCARNATION_ID_LABEL: lost_record.incarnation_id,
                PROVENANCE_LABEL: response_loss_sig,
            },
            labels_complete=True,
        ),
        # 2. Missing provenance: only tenant label.
        ProviderObservation(
            observation_id="obs-missing-prov",
            provider_resource_id="default/pod-no-provenance",
            status="running",
            observed_at=obs_time,
            organization_id=org["id"],
            backend="kubernetes",
            created_at=old_created,
            labels={TENANT_ORG_LABEL: org["id"]},
            labels_complete=True,
        ),
        # 3. Tampered provenance signature.
        ProviderObservation(
            observation_id="obs-bad-sig",
            provider_resource_id="default/pod-bad-sig",
            status="running",
            observed_at=obs_time,
            organization_id=org["id"],
            backend="kubernetes",
            created_at=old_created,
            labels={
                TENANT_ORG_LABEL: org["id"],
                SANDBOX_ID_LABEL: "sbx_fake",
                INCARNATION_ID_LABEL: "inc_fake",
                PROVENANCE_LABEL: "0" * 32,
            },
            labels_complete=True,
        ),
        # 4. Incomplete / prefix-only labels.
        ProviderObservation(
            observation_id="obs-prefix-only",
            provider_resource_id="default/pod-prefix-only",
            status="running",
            observed_at=obs_time,
            organization_id=org["id"],
            backend="kubernetes",
            created_at=old_created,
            labels=None,
            labels_complete=False,
        ),
        # 5. Verified orphan: valid provenance, no matching creation attempt.
        ProviderObservation(
            observation_id="obs-verified-orphan",
            provider_resource_id="default/pod-verified-orphan",
            status="running",
            observed_at=obs_time,
            organization_id=org["id"],
            backend="kubernetes",
            created_at=old_created,
            labels={
                TENANT_ORG_LABEL: org["id"],
                SANDBOX_ID_LABEL: "sbx_deleted_row",
                INCARNATION_ID_LABEL: "inc_deleted_row",
                PROVENANCE_LABEL: verified_orphan_sig,
            },
            labels_complete=True,
        ),
    ]

    terminator = _RecordingTerminator()
    cp = ControlPlane(
        store,
        allowed_backends=("kubernetes",),
        provider_reconcilers={"kubernetes": _FakeReconciler(observations)},
        provider_terminators={"kubernetes": terminator},
        orphan_reap_limits=ReapLimits(
            min_age=timedelta(seconds=60), max_deletes=10
        ),
        provenance_key=prov_key,
        now=clock,
    )

    result = cp.run_watchdog_once()
    assert result["orphans_quarantined"] == 4
    assert result["orphans_deleted"] == 1

    # ONLY the verified orphan was auto-deleted; all 4 others were spared!
    assert terminator.calls == [(org["id"], "default/pod-verified-orphan")]

    quarantined = store.list_quarantined_resources(org["id"])
    by_res = {item["provider_resource_id"]: item for item in quarantined}
    assert set(by_res) == {
        "default/pod-response-loss",
        "default/pod-no-provenance",
        "default/pod-bad-sig",
        "default/pod-prefix-only",
    }
    assert (
        by_res["default/pod-response-loss"]["classification"] == "response_loss"
    )
    assert by_res["default/pod-response-loss"]["sandbox_id"] == lost_record.id
    assert (
        by_res["default/pod-response-loss"]["incarnation_id"]
        == lost_record.incarnation_id
    )
    assert by_res["default/pod-response-loss"]["provenance_status"] == "valid"

    assert by_res["default/pod-no-provenance"]["classification"] == "ambiguous"
    assert by_res["default/pod-no-provenance"]["provenance_status"] == "missing"

    assert by_res["default/pod-bad-sig"]["classification"] == "ambiguous"
    assert by_res["default/pod-bad-sig"]["provenance_status"] == "invalid"

    assert by_res["default/pod-prefix-only"]["classification"] == "ambiguous"
    assert (
        by_res["default/pod-prefix-only"]["provenance_status"] == "incomplete"
    )


def test_create_sandbox_stamps_signed_provenance_and_persists_provider_uid(
    tmp_path,
):
    store, org, key = _make_store_and_org(tmp_path)
    clock = _Clock(T0)
    prov_key = "test-provenance-key-create"
    captured: list[dict] = []

    def fake_factory(backend: str, **kwargs):
        captured.append(kwargs)
        return _FakeRuntime(
            backend,
            provider_resource_id="default/pod-created",
            provider_uid="uid-created-1",
            config=kwargs,
        )

    cp = ControlPlane(
        store,
        sandbox_factory=fake_factory,
        allowed_backends=("kubernetes",),
        provenance_key=prov_key,
        now=clock,
    )
    principal = store.authenticate(key.secret)
    created = cp.create_sandbox(principal, "kubernetes", {})

    assert created.provider_uid == "uid-created-1"
    assert created.desired_state == "running"
    assert created.incarnation_id is not None
    assert len(captured) == 1
    labels = captured[0]["backend_options"]["labels"]
    assert labels[TENANT_ORG_LABEL] == org["id"]
    assert labels[SANDBOX_ID_LABEL] == created.id
    assert labels[INCARNATION_ID_LABEL] == created.incarnation_id
    assert verify_provenance(
        prov_key,
        organization_id=org["id"],
        backend="kubernetes",
        sandbox_id=created.id,
        incarnation_id=created.incarnation_id,
        signature=labels[PROVENANCE_LABEL],
    )


# ---------------------------------------------------------------------------
# Part 2 — Operator API routes: list & resolve quarantined resources
# ---------------------------------------------------------------------------


def test_operator_quarantine_api_list_resolve_audit_and_tenant_isolation(
    tmp_path,
):
    store, org_a, key_a = _make_store_and_org(tmp_path, name="Tenant A")
    org_b = store.create_organization("Tenant B")
    key_b = store.issue_api_key(org_b["id"], name="admin-b", scopes=("*",))
    readonly_key_a = store.issue_api_key(
        org_a["id"], name="reader-a", scopes=("sandboxes:read",)
    )

    clock = _Clock(T0)
    terminator = _RecordingTerminator()
    cp = ControlPlane(
        store,
        allowed_backends=("kubernetes",),
        provider_terminators={"kubernetes": terminator},
        provenance_key="test-provenance-key-api",
        now=clock,
    )

    q1 = store.upsert_quarantined_resource(
        organization_id=org_a["id"],
        backend="kubernetes",
        provider_resource_id="default/pod-q1",
        classification="ambiguous",
        reason="missing signed provenance metadata",
        provenance_status="missing",
        observed_at=T0.isoformat(),
    )
    q2 = store.upsert_quarantined_resource(
        organization_id=org_a["id"],
        backend="kubernetes",
        provider_resource_id="default/pod-q2",
        classification="response_loss",
        reason="matched known creation attempt incarnation",
        sandbox_id="sbx_lost",
        incarnation_id="inc_lost",
        provenance_status="valid",
        observed_at=(T0 + timedelta(seconds=5)).isoformat(),
    )

    app = create_app(cp)
    client = TestClient(app)
    auth_a = {"Authorization": f"Bearer {key_a.secret}"}
    auth_b = {"Authorization": f"Bearer {key_b.secret}"}
    auth_readonly = {"Authorization": f"Bearer {readonly_key_a.secret}"}

    # Scope enforcement: providers:reconcile required.
    assert (
        client.get(
            "/v1/reconciliation/quarantine", headers=auth_readonly
        ).status_code
        == 403
    )

    # Tenant A sees its 2 quarantined items; Tenant B sees 0.
    resp_a = client.get("/v1/reconciliation/quarantine", headers=auth_a)
    assert resp_a.status_code == 200
    assert len(resp_a.json()["items"]) == 2

    resp_b = client.get("/v1/reconciliation/quarantine", headers=auth_b)
    assert resp_b.status_code == 200
    assert resp_b.json()["items"] == []

    # Cross-tenant resolve returns 404.
    cross = client.post(
        f"/v1/reconciliation/quarantine/{q1['id']}/resolve",
        headers=auth_b,
        json={"action": "dismiss", "evidence": "not mine"},
    )
    assert cross.status_code == 404

    # Empty or whitespace-only evidence is rejected.
    bad_empty = client.post(
        f"/v1/reconciliation/quarantine/{q1['id']}/resolve",
        headers=auth_a,
        json={"action": "dismiss", "evidence": ""},
    )
    assert bad_empty.status_code == 422
    bad_ws = client.post(
        f"/v1/reconciliation/quarantine/{q1['id']}/resolve",
        headers=auth_a,
        json={"action": "dismiss", "evidence": "   "},
    )
    assert bad_ws.status_code == 422

    # Resolve q1 with action="terminate": invokes terminator, updates status, writes audit.
    clock.advance(30)
    term_resp = client.post(
        f"/v1/reconciliation/quarantine/{q1['id']}/resolve",
        headers=auth_a,
        json={
            "action": "terminate",
            "evidence": "Confirmed leaked pod via kubectl describe, ticket OPS-101",
        },
    )
    assert term_resp.status_code == 200
    body = term_resp.json()
    assert body["status"] == "resolved_terminated"
    assert (
        body["operator_evidence"]
        == "Confirmed leaked pod via kubectl describe, ticket OPS-101"
    )
    assert body["resolved_by_api_key_id"] == key_a.id
    assert body["resolved_at"] is not None
    assert terminator.calls == [(org_a["id"], "default/pod-q1")]

    # Re-resolving returns 409 Conflict.
    dup = client.post(
        f"/v1/reconciliation/quarantine/{q1['id']}/resolve",
        headers=auth_a,
        json={"action": "dismiss", "evidence": "second attempt"},
    )
    assert dup.status_code == 409

    # Resolve q2 with action="dismiss": does NOT call terminator.
    clock.advance(10)
    dismiss_resp = client.post(
        f"/v1/reconciliation/quarantine/{q2['id']}/resolve",
        headers=auth_a,
        json={
            "action": "dismiss",
            "evidence": "Manually inspected and belongs to external job",
        },
    )
    assert dismiss_resp.status_code == 200
    assert dismiss_resp.json()["status"] == "resolved_dismissed"
    assert len(terminator.calls) == 1

    # Status filter works.
    only_terminated = client.get(
        "/v1/reconciliation/quarantine?status=resolved_terminated&backend=kubernetes",
        headers=auth_a,
    )
    assert only_terminated.status_code == 200
    assert [item["id"] for item in only_terminated.json()["items"]] == [
        q1["id"]
    ]

    # Audit log contains both resolutions.
    audit_rows, _ = store.list_audit(org_a["id"], offset=0, limit=50)
    actions = {row["action"] for row in audit_rows}
    assert "reconciliation.quarantine.terminate" in actions
    assert "reconciliation.quarantine.dismiss" in actions


def test_postgres_store_declares_all_quarantine_and_incarnation_methods():
    for method_name in (
        "find_creation_attempt_by_incarnation",
        "upsert_quarantined_resource",
        "list_quarantined_resources",
        "get_quarantined_resource",
        "claim_quarantine_termination",
        "release_quarantine_termination",
        "resolve_quarantined_resource",
    ):
        assert hasattr(SandboxRecordStore, method_name)
        assert hasattr(SandboxStore, method_name)
        assert hasattr(PostgresSandboxRecordStore, method_name)
        assert hasattr(PostgresStore, method_name)


def test_tenant_label_cannot_collide_with_provenance_labels():
    for reserved in (SANDBOX_ID_LABEL, INCARNATION_ID_LABEL, PROVENANCE_LABEL):
        with pytest.raises(ValueError, match="reserved provenance label"):
            apply_tenant_ownership(
                "kubernetes", "org_1", {}, tenant_label=reserved
            )
        with pytest.raises(ValueError, match="reserved provenance label"):
            build_provider_ops(("kubernetes",), tenant_label=reserved)


def test_verify_provenance_rejects_non_ascii_signatures_without_raising():
    key = derive_provenance_key("test-pepper-ascii")
    non_ascii_32 = "é" * 32
    assert (
        verify_provenance(
            key,
            organization_id="org_1",
            backend="kubernetes",
            sandbox_id="sbx_1",
            incarnation_id="inc_1",
            signature=non_ascii_32,
        )
        is False
    )


def test_normalize_observation_rejects_non_string_labels():
    bad_value = ProviderObservation(
        observation_id="obs-bad-val",
        provider_resource_id="default/pod-1",
        status="running",
        observed_at=T0.isoformat(),
        organization_id="org_1",
        backend="kubernetes",
        labels={"ok": 123},  # type: ignore[dict-item]
    )
    bad_key = ProviderObservation(
        observation_id="obs-bad-key",
        provider_resource_id="default/pod-2",
        status="running",
        observed_at=T0.isoformat(),
        organization_id="org_1",
        backend="kubernetes",
        labels={123: "ok"},  # type: ignore[dict-item]
    )
    assert normalize_observation(bad_value, now=T0) is None
    assert normalize_observation(bad_key, now=T0) is None


def test_legacy_migration_backfills_desired_state_for_terminal_sandboxes(
    tmp_path,
):
    from bespokelabs.sandbox.control_plane.store import _MIGRATIONS

    db_path = tmp_path / "legacy_v14_backfill.db"
    with sqlite3.connect(db_path) as conn:
        conn.executescript(_SCHEMA)
        conn.execute(
            "CREATE TABLE schema_migrations "
            "(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
        )
        for version, statements in _MIGRATIONS:
            if version >= 15:
                break
            for statement in statements:
                conn.execute(statement)
            conn.execute(
                "INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)",
                (version, T0.isoformat()),
            )
        conn.execute(
            "INSERT INTO organizations VALUES (?, ?, ?)",
            ("org_bf", "Backfill Org", T0.isoformat()),
        )
        for sbx_id, status, stopping_at in (
            ("sbx_run", "running", None),
            ("sbx_stop", "stopping", T0.isoformat()),
            ("sbx_dead", "destroyed", T0.isoformat()),
            ("sbx_create_fail", "failed", None),
            ("sbx_term_fail", "failed", T0.isoformat()),
        ):
            conn.execute(
                """INSERT INTO sandboxes(
                       id, organization_id, backend, status, config_json,
                       created_at, stopping_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    sbx_id,
                    "org_bf",
                    "local",
                    status,
                    json.dumps({}),
                    T0.isoformat(),
                    stopping_at,
                ),
            )

    store = SQLiteStore(db_path, key_pepper="test-pepper")
    assert store.get_sandbox("org_bf", "sbx_run").desired_state == "running"
    assert store.get_sandbox("org_bf", "sbx_stop").desired_state == "terminated"
    assert store.get_sandbox("org_bf", "sbx_dead").desired_state == "terminated"
    assert (
        store.get_sandbox("org_bf", "sbx_create_fail").desired_state
        == "running"
    )
    assert (
        store.get_sandbox("org_bf", "sbx_term_fail").desired_state
        == "terminated"
    )


def test_quarantine_termination_claims_before_rpc_and_releases_on_failure(
    tmp_path,
):
    store, org, key = _make_store_and_org(tmp_path)
    clock = _Clock(T0)
    principal = store.authenticate(key.secret)

    entry = store.upsert_quarantined_resource(
        organization_id=org["id"],
        backend="kubernetes",
        provider_resource_id="default/pod-race",
        classification="ambiguous",
        reason="missing provenance",
        provenance_status="missing",
        observed_at=T0.isoformat(),
    )

    seen_conflict_during_rpc: list[bool] = []
    should_fail = [True]

    def flaky_terminator(organization_id: str, provider_resource_id: str):
        # While terminator is running, status is 'terminating', so concurrent
        # dismiss or second terminate must fail with ConflictError.
        with pytest.raises(ConflictError):
            cp.resolve_quarantined_resource(
                principal,
                entry["id"],
                action="dismiss",
                evidence="concurrent dismiss",
            )
        with pytest.raises(ConflictError):
            cp.resolve_quarantined_resource(
                principal,
                entry["id"],
                action="terminate",
                evidence="concurrent terminate",
            )
        seen_conflict_during_rpc.append(True)
        if should_fail[0]:
            raise RuntimeError("transient provider outage")

    cp = ControlPlane(
        store,
        allowed_backends=("kubernetes",),
        provider_terminators={"kubernetes": flaky_terminator},
        now=clock,
    )

    # First attempt fails during RPC -> claim is released back to 'quarantined'.
    with pytest.raises(RuntimeError, match="transient provider outage"):
        cp.resolve_quarantined_resource(
            principal,
            entry["id"],
            action="terminate",
            evidence="first attempt",
        )
    assert seen_conflict_during_rpc == [True]
    assert (
        store.get_quarantined_resource(org["id"], entry["id"])["status"]
        == "quarantined"
    )

    # Retry succeeds and transitions to 'resolved_terminated'.
    should_fail[0] = False
    resolved = cp.resolve_quarantined_resource(
        principal,
        entry["id"],
        action="terminate",
        evidence="retry succeeded",
    )
    assert resolved["status"] == "resolved_terminated"
    assert seen_conflict_during_rpc == [True, True]


def test_abandoned_quarantine_termination_claim_recovers_after_stale_window(
    tmp_path,
):
    store, org, key = _make_store_and_org(tmp_path)
    clock = _Clock(T0)
    principal = store.authenticate(key.secret)
    terminator = _RecordingTerminator()
    cp = ControlPlane(
        store,
        allowed_backends=("kubernetes",),
        provider_terminators={"kubernetes": terminator},
        now=clock,
    )

    entry = store.upsert_quarantined_resource(
        organization_id=org["id"],
        backend="kubernetes",
        provider_resource_id="default/pod-abandoned",
        classification="ambiguous",
        reason="missing provenance",
        provenance_status="missing",
        observed_at=T0.isoformat(),
    )

    # Simulate an abandoned claim left behind by a worker crash.
    claimed = store.claim_quarantine_termination(
        org["id"],
        entry["id"],
        claimed_at=T0.isoformat(),
        stale_before=(T0 - timedelta(seconds=300)).isoformat(),
        claim_token="token-abandoned",
    )
    assert claimed["status"] == "terminating"
    assert claimed["claim_token"] == "token-abandoned"

    # Even if watchdog refreshes the quarantine entry while terminating,
    # last_seen_at must not be bumped so the stale window still expires.
    clock.advance(60)
    store.upsert_quarantined_resource(
        organization_id=org["id"],
        backend="kubernetes",
        provider_resource_id="default/pod-abandoned",
        classification="ambiguous",
        reason="missing provenance",
        provenance_status="missing",
        observed_at=clock().isoformat(),
    )

    # Still within the 5-minute window: both dismiss and terminate conflict.
    with pytest.raises(ConflictError):
        cp.resolve_quarantined_resource(
            principal,
            entry["id"],
            action="terminate",
            evidence="too early",
        )
    with pytest.raises(ConflictError):
        cp.resolve_quarantined_resource(
            principal,
            entry["id"],
            action="dismiss",
            evidence="cannot dismiss while terminating",
        )

    # Advance past the 300s stale threshold: terminate recovers cleanly, while
    # dismiss is still blocked.
    clock.advance(245)
    with pytest.raises(ConflictError):
        cp.resolve_quarantined_resource(
            principal,
            entry["id"],
            action="dismiss",
            evidence="still cannot dismiss",
        )
    resolved = cp.resolve_quarantined_resource(
        principal,
        entry["id"],
        action="terminate",
        evidence="recovered stale terminating claim",
    )
    assert resolved["status"] == "resolved_terminated"
    assert resolved["claim_token"] is None
    assert terminator.calls == [(org["id"], "default/pod-abandoned")]


def test_stale_quarantine_claim_token_fences_release_and_resolve(tmp_path):
    store, org, key = _make_store_and_org(tmp_path)

    entry = store.upsert_quarantined_resource(
        organization_id=org["id"],
        backend="kubernetes",
        provider_resource_id="default/pod-fenced",
        classification="ambiguous",
        reason="missing provenance",
        provenance_status="missing",
        observed_at=T0.isoformat(),
    )

    # Caller A claims at T0.
    claim_a = store.claim_quarantine_termination(
        org["id"],
        entry["id"],
        claimed_at=T0.isoformat(),
        stale_before=(T0 - timedelta(seconds=300)).isoformat(),
        claim_token="token-A",
    )
    assert claim_a["status"] == "terminating"
    assert claim_a["claim_token"] == "token-A"

    # Caller B takes over after >300s.
    t_takeover = T0 + timedelta(seconds=305)
    claim_b = store.claim_quarantine_termination(
        org["id"],
        entry["id"],
        claimed_at=t_takeover.isoformat(),
        stale_before=(t_takeover - timedelta(seconds=300)).isoformat(),
        claim_token="token-B",
    )
    assert claim_b["status"] == "terminating"
    assert claim_b["claim_token"] == "token-B"

    # Caller A's late release is a no-op and leaves B's active claim intact.
    assert (
        store.release_quarantine_termination(
            org["id"], entry["id"], claim_token="token-A"
        )
        is False
    )
    current = store.get_quarantined_resource(org["id"], entry["id"])
    assert current["status"] == "terminating"
    assert current["claim_token"] == "token-B"

    # Caller A's late resolve fails with ConflictError without disturbing B.
    with pytest.raises(ConflictError):
        store.resolve_quarantined_resource(
            org["id"],
            entry["id"],
            status="resolved_terminated",
            evidence="late A resolution",
            actor_api_key_id=key.id,
            resolved_at=t_takeover.isoformat(),
            expected_claim_token="token-A",
        )
    current = store.get_quarantined_resource(org["id"], entry["id"])
    assert current["status"] == "terminating"
    assert current["claim_token"] == "token-B"

    # Caller B's resolve succeeds and clears claim_token.
    resolved = store.resolve_quarantined_resource(
        org["id"],
        entry["id"],
        status="resolved_terminated",
        evidence="B completed termination",
        actor_api_key_id=key.id,
        resolved_at=(t_takeover + timedelta(seconds=5)).isoformat(),
        expected_claim_token="token-B",
    )
    assert resolved["status"] == "resolved_terminated"
    assert resolved["claim_token"] is None


def test_tensorlake_reconciler_merges_metadata_and_labels():
    tl_item = SimpleNamespace(
        sandbox_id="tl-sbx-merged",
        name="org_1-merged",
        status="running",
        labels={"env": "prod"},
        metadata={
            TENANT_ORG_LABEL: "org_1",
            SANDBOX_ID_LABEL: "sbx_tl",
            INCARNATION_ID_LABEL: "inc_tl",
            PROVENANCE_LABEL: "c" * 32,
        },
    )
    tl_client = SimpleNamespace(list=lambda: [tl_item], get=lambda _id: tl_item)
    tl = TensorlakeReconciler(client_factory=lambda: tl_client)
    listed = tl.list_resources("org_1")
    assert len(listed) == 1
    assert listed[0].labels_complete is True
    assert listed[0].labels["env"] == "prod"
    assert listed[0].labels[PROVENANCE_LABEL] == "c" * 32
    looked_up = tl.get_resource("org_1", "tl-sbx-merged")
    assert looked_up is not None
    assert looked_up.labels["env"] == "prod"
    assert looked_up.labels[PROVENANCE_LABEL] == "c" * 32
