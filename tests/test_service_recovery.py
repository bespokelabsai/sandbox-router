"""ControlPlane sandbox restart recovery tests over SQLite + HTTP.

Covers PDK-454:
- Stable sandbox ID remains queryable after restart with zero in-memory runtimes.
- Idempotency-Key replay with identical payload returns the same sandbox ID
  without invoking the provider factory a second time.
- Idempotency-Key replay with a changed payload returns 409 Conflict without
  invoking the provider factory.
- Ambiguous/failed creation and failed termination with resource_hold=1 are
  not silently closed or released across restart and continue blocking capacity
  until reconciled.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

import pytest

from bespokelabs.sandbox.control_plane.reconciliation import (
    ProviderObservation,
)
from bespokelabs.sandbox.control_plane.service import ControlPlane
from bespokelabs.sandbox.control_plane.store import SQLiteStore
from bespokelabs.sandbox.exceptions import ErrorOutcome, SandboxCreationError
from bespokelabs.sandbox.types import SandboxResult

_KEY_PEPPER = "service-recovery-test-pepper"


class _FakeSandbox:
    """Offline fake sandbox runtime."""

    def __init__(
        self,
        backend: str,
        provider_resource_id: str,
        *,
        destroy_error: Exception | None = None,
        **config: object,
    ) -> None:
        self.backend_name = backend
        self.provider_resource_id = provider_resource_id
        self.config = config
        self.destroyed = False
        self._destroy_error = destroy_error

    def execute_code(
        self, code: str, language: str = "python"
    ) -> SandboxResult:
        return SandboxResult(stdout=f"{language}:{code}")

    def execute_command(
        self, command: str, args: list[str] | None = None
    ) -> SandboxResult:
        return SandboxResult(stdout=" ".join([command, *(args or [])]))

    def estimate_compute_cost(self, elapsed_secs: float) -> float:
        del elapsed_secs
        return 0.1

    def destroy(self) -> None:
        if self._destroy_error is not None:
            raise self._destroy_error
        self.destroyed = True


class _FakeFactory:
    """Tracks every provider sandbox creation call."""

    def __init__(
        self,
        *,
        create_error: Exception | None = None,
        destroy_error: Exception | None = None,
    ) -> None:
        self.created: list[_FakeSandbox] = []
        self.calls = 0
        self.create_error = create_error
        self.destroy_error = destroy_error

    def __call__(self, backend: str, **config: object) -> _FakeSandbox:
        self.calls += 1
        if self.create_error is not None:
            raise self.create_error
        sandbox = _FakeSandbox(
            backend,
            provider_resource_id=f"prov-{backend}-{self.calls}",
            destroy_error=self.destroy_error,
            **config,
        )
        self.created.append(sandbox)
        return sandbox


class _FakeReconciler:
    """Offline reconciler returning preconfigured provider observations."""

    def __init__(self) -> None:
        self.observations: list[ProviderObservation] = []

    def list_resources(self, organization_id: str) -> list[ProviderObservation]:
        return [
            obs
            for obs in self.observations
            if obs.organization_id in {None, organization_id}
        ]


def _make_instance(
    db_path: Path,
    *,
    factory: _FakeFactory,
    reconciler: _FakeReconciler | None = None,
    now: datetime | None = None,
):
    from fastapi.testclient import TestClient

    from bespokelabs.sandbox.control_plane.api import create_app

    store = SQLiteStore(db_path, key_pepper=_KEY_PEPPER)
    reconcilers = {"local": reconciler} if reconciler is not None else None
    clock = (lambda: now) if now is not None else None
    cp = ControlPlane(
        store,
        sandbox_factory=factory,
        allowed_backends={"local"},
        provider_reconcilers=reconcilers,
        resource_sampling_interval_secs=0,
        destroy_on_close=False,
        now=clock,
    )
    client = TestClient(create_app(cp))
    return store, cp, client


@pytest.fixture
def _require_server() -> None:
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")


def test_sandbox_survives_restart_with_idempotent_replay_and_conflict(
    tmp_path: Path, _require_server: None
) -> None:
    db_path = tmp_path / "control-plane.sqlite"
    factory_before = _FakeFactory()
    store_before, cp_before, client_before = _make_instance(
        db_path, factory=factory_before
    )
    _, api_key = cp_before.bootstrap_organization("Recovery Org")
    headers = {"Authorization": f"Bearer {api_key.secret}"}

    payload = {
        "backend": "local",
        "cpu": 2,
        "memory_mb": 2048,
        "labels": {"env": "recovery-test"},
    }
    idem_key = "sandbox-create-op-1"

    created = client_before.post(
        "/v1/sandboxes",
        headers={**headers, "Idempotency-Key": idem_key},
        json=payload,
    )
    assert created.status_code == 201, created.text
    created_body = created.json()
    sandbox_id = created_body["id"]
    assert created_body["status"] == "running"
    assert created_body["provider_resource_id"] == "prov-local-1"
    assert factory_before.calls == 1
    assert sandbox_id in cp_before._runtimes

    # Tear down ControlPlane with destroy_on_close=False (simulating restart).
    cp_before.close()
    assert factory_before.created[0].destroyed is False
    del store_before, cp_before, client_before

    # Construct brand-new ControlPlane + SQLiteStore against the same SQLite DB.
    factory_after = _FakeFactory()
    store_after, cp_after, client_after = _make_instance(
        db_path, factory=factory_after
    )
    try:
        # (a) Zero in-memory runtimes, yet stable sandbox ID remains queryable.
        assert cp_after._runtimes == {}
        fetched = client_after.get(
            f"/v1/sandboxes/{sandbox_id}", headers=headers
        )
        assert fetched.status_code == 200, fetched.text
        fetched_body = fetched.json()
        assert fetched_body["id"] == sandbox_id
        assert fetched_body["status"] == "running"
        assert fetched_body["backend"] == "local"
        assert fetched_body["provider_resource_id"] == "prov-local-1"
        assert fetched_body["labels"] == {"env": "recovery-test"}
        assert cp_after._runtimes == {}

        # (b) Replaying POST /v1/sandboxes with same Idempotency-Key and identical
        # payload returns the exact same sandbox ID without calling factory again.
        replayed = client_after.post(
            "/v1/sandboxes",
            headers={**headers, "Idempotency-Key": idem_key},
            json=payload,
        )
        assert replayed.status_code == 201, replayed.text
        assert replayed.json()["id"] == sandbox_id
        assert factory_after.calls == 0
        assert len(factory_after.created) == 0

        # (c) Replaying with same Idempotency-Key and changed payload returns 409
        # Conflict without invoking the provider factory.
        changed_payload = {**payload, "cpu": 4}
        conflict = client_after.post(
            "/v1/sandboxes",
            headers={**headers, "Idempotency-Key": idem_key},
            json=changed_payload,
        )
        assert conflict.status_code == 409, conflict.text
        assert factory_after.calls == 0
        assert len(factory_after.created) == 0
        assert store_after.get_sandbox_internal(sandbox_id).status == "running"
    finally:
        cp_after.close()


def test_ambiguous_creation_resource_hold_persists_across_restart_until_reconciled(
    tmp_path: Path, _require_server: None
) -> None:
    db_path = tmp_path / "ambiguous-create.sqlite"
    fixed_now = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
    ambiguous_error = SandboxCreationError(
        "Provider create timed out after allocation",
        backend="local",
        op="create",
        outcome=ErrorOutcome.UNKNOWN,
        context={
            "provider_resource_id": "prov-ambig-1",
            "cleanup_status": "unknown",
        },
    )
    factory_before = _FakeFactory(create_error=ambiguous_error)
    store_before, cp_before, client_before = _make_instance(
        db_path, factory=factory_before, now=fixed_now
    )
    org, api_key = cp_before.bootstrap_organization("Hold Create Org")
    principal = store_before.authenticate(api_key.secret)
    headers = {"Authorization": f"Bearer {api_key.secret}"}

    # Configure max_concurrent_sandboxes=1 to verify capacity hold enforcement.
    cp_before.set_policy(
        principal,
        max_concurrent_sandboxes=1,
        hourly_spend_limit_usd=None,
        daily_spend_limit_usd=None,
        allowed_backends=None,
        allowed_gpu_types=None,
        max_sandbox_lifetime_secs=None,
    )

    failed_create = client_before.post(
        "/v1/sandboxes",
        headers={**headers, "Idempotency-Key": "ambig-create-1"},
        json={"backend": "local"},
    )
    assert failed_create.status_code == 502
    sandboxes = client_before.get("/v1/sandboxes", headers=headers).json()
    assert len(sandboxes) == 1
    sandbox_id = sandboxes[0]["id"]
    assert sandboxes[0]["status"] == "failed"
    assert store_before.resource_is_held(sandbox_id) is True

    # Tear down and restart against the same SQLite file.
    cp_before.close()
    del store_before, cp_before, client_before

    reconciler = _FakeReconciler()
    factory_after = _FakeFactory()
    reconcile_now = fixed_now + timedelta(seconds=30)
    store_after, cp_after, client_after = _make_instance(
        db_path, factory=factory_after, reconciler=reconciler, now=reconcile_now
    )
    try:
        assert cp_after._runtimes == {}
        # Hold is NOT silently closed or released across restart.
        assert store_after.resource_is_held(sandbox_id) is True
        fetched = client_after.get(
            f"/v1/sandboxes/{sandbox_id}", headers=headers
        )
        assert fetched.status_code == 200
        assert fetched.json()["status"] == "failed"
        assert fetched.json()["terminated_at"] is None

        principal_after = store_after.authenticate(api_key.secret)
        assert (
            cp_after.policy_summary(principal_after)["usage"][
                "active_sandboxes"
            ]
            == 1
        )

        # Capacity remains blocked by the persisted hold.
        blocked = client_after.post(
            "/v1/sandboxes",
            headers={**headers, "Idempotency-Key": "new-after-hold"},
            json={"backend": "local"},
        )
        assert blocked.status_code == 403
        assert factory_after.calls == 0

        # Once reconciled as terminated at the provider, the hold releases.
        reconciler.observations = [
            ProviderObservation(
                observation_id="obs-terminated-1",
                provider_resource_id="prov-ambig-1",
                status="terminated",
                observed_at=reconcile_now.isoformat(),
                provider_cost_usd=Decimal("0"),
                organization_id=org["id"],
                backend="local",
            )
        ]
        reconcile_result = cp_after.reconcile(principal_after, "local")
        assert reconcile_result["updated"] == 1
        assert store_after.resource_is_held(sandbox_id) is False
        assert (
            cp_after.policy_summary(principal_after)["usage"][
                "active_sandboxes"
            ]
            == 0
        )

        # Capacity is now free and a new sandbox can be created.
        allowed = client_after.post(
            "/v1/sandboxes",
            headers={**headers, "Idempotency-Key": "new-after-reconcile"},
            json={"backend": "local"},
        )
        assert allowed.status_code == 201, allowed.text
        assert factory_after.calls == 1
    finally:
        cp_after.close()


def test_failed_termination_resource_hold_persists_across_restart_until_reconciled(
    tmp_path: Path, _require_server: None
) -> None:
    db_path = tmp_path / "failed-terminate.sqlite"
    fixed_now = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)
    factory_before = _FakeFactory(
        destroy_error=RuntimeError("provider terminate rpc unavailable")
    )
    store_before, cp_before, client_before = _make_instance(
        db_path, factory=factory_before, now=fixed_now
    )
    org, api_key = cp_before.bootstrap_organization("Hold Terminate Org")
    principal = store_before.authenticate(api_key.secret)
    headers = {"Authorization": f"Bearer {api_key.secret}"}

    cp_before.set_policy(
        principal,
        max_concurrent_sandboxes=1,
        hourly_spend_limit_usd=None,
        daily_spend_limit_usd=None,
        allowed_backends=None,
        allowed_gpu_types=None,
        max_sandbox_lifetime_secs=None,
    )

    created = client_before.post(
        "/v1/sandboxes",
        headers={**headers, "Idempotency-Key": "term-hold-1"},
        json={"backend": "local"},
    )
    assert created.status_code == 201
    sandbox_id = created.json()["id"]
    provider_resource_id = created.json()["provider_resource_id"]

    # Termination fails at provider -> status becomes failed with resource_hold=1.
    failed_delete = client_before.delete(
        f"/v1/sandboxes/{sandbox_id}", headers=headers
    )
    assert failed_delete.status_code == 502
    assert store_before.resource_is_held(sandbox_id) is True

    # Tear down and restart against the same SQLite DB.
    cp_before.close()
    del store_before, cp_before, client_before

    reconciler = _FakeReconciler()
    factory_after = _FakeFactory()
    reconcile_now = fixed_now + timedelta(seconds=30)
    store_after, cp_after, client_after = _make_instance(
        db_path, factory=factory_after, reconciler=reconciler, now=reconcile_now
    )
    try:
        assert cp_after._runtimes == {}
        assert store_after.resource_is_held(sandbox_id) is True
        fetched = client_after.get(
            f"/v1/sandboxes/{sandbox_id}", headers=headers
        )
        assert fetched.status_code == 200
        assert fetched.json()["status"] == "failed"
        assert fetched.json()["terminated_at"] is None

        principal_after = store_after.authenticate(api_key.secret)
        assert (
            cp_after.policy_summary(principal_after)["usage"][
                "active_sandboxes"
            ]
            == 1
        )

        # Hold blocks new sandbox creation across restart.
        blocked = client_after.post(
            "/v1/sandboxes",
            headers={**headers, "Idempotency-Key": "blocked-by-term-hold"},
            json={"backend": "local"},
        )
        assert blocked.status_code == 403
        assert factory_after.calls == 0

        # Reconcile provider confirming resource is terminated -> hold releases.
        reconciler.observations = [
            ProviderObservation(
                observation_id="obs-term-done-1",
                provider_resource_id=provider_resource_id,
                status="terminated",
                observed_at=reconcile_now.isoformat(),
                provider_cost_usd=Decimal("0"),
                organization_id=org["id"],
                backend="local",
            )
        ]
        reconcile_result = cp_after.reconcile(principal_after, "local")
        assert reconcile_result["updated"] == 1
        assert store_after.resource_is_held(sandbox_id) is False
        assert (
            cp_after.policy_summary(principal_after)["usage"][
                "active_sandboxes"
            ]
            == 0
        )

        # Capacity is released and a new sandbox succeeds.
        allowed = client_after.post(
            "/v1/sandboxes",
            headers={
                **headers,
                "Idempotency-Key": "allowed-after-term-reconcile",
            },
            json={"backend": "local"},
        )
        assert allowed.status_code == 201, allowed.text
        assert factory_after.calls == 1
    finally:
        cp_after.close()
