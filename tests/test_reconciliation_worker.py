"""Tests for PDK-458: bounded reconciliation worker, lease fencing & crash reporting."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from bespokelabs.sandbox.common.coordination import (
    Lease,
    LeaseCoordinator,
    LocalLeaseCoordinator,
)
from bespokelabs.sandbox.control_plane.reconciliation import ProviderObservation
from bespokelabs.sandbox.control_plane.service import ControlPlane
from bespokelabs.sandbox.control_plane.store import SQLiteStore
from bespokelabs.sandbox.types import SandboxResult

UTC = timezone.utc


class _MutableClock:

    def __init__(self, start: datetime) -> None:
        self.current = start

    def __call__(self) -> datetime:
        return self.current

    def advance(self, seconds: float) -> datetime:
        self.current = self.current + timedelta(seconds=seconds)
        return self.current

    def monotonic(self) -> float:
        return self.current.timestamp()


class _FakeRuntime:
    backend_name = "daytona"

    def __init__(
        self,
        resource_id: str,
        *,
        command_exit_code: int = 0,
        command_stderr: str = "",
    ) -> None:
        self.provider_resource_id = resource_id
        self._command_exit_code = command_exit_code
        self._command_stderr = command_stderr

    def execute_code(
        self, code: str, language: str = "python"
    ) -> SandboxResult:
        del language
        return SandboxResult(
            stdout=code,
            stderr=self._command_stderr,
            exit_code=self._command_exit_code,
        )

    def execute_command(self, command: str, args=None) -> SandboxResult:
        del command, args
        return SandboxResult(
            stdout="",
            stderr=self._command_stderr,
            exit_code=self._command_exit_code,
        )

    def estimate_compute_cost(self, elapsed_secs: float) -> float:
        del elapsed_secs
        return 0.0

    def destroy(self) -> None:
        pass


class _FakeFactory:

    def __init__(
        self,
        *,
        command_exit_code: int = 0,
        command_stderr: str = "",
    ) -> None:
        self.calls = 0
        self.command_exit_code = command_exit_code
        self.command_stderr = command_stderr

    def __call__(self, backend: str, **config: object) -> _FakeRuntime:
        del backend, config
        self.calls += 1
        return _FakeRuntime(
            f"res-{self.calls}",
            command_exit_code=self.command_exit_code,
            command_stderr=self.command_stderr,
        )


class _FakeReconciler:

    def __init__(self) -> None:
        self.observations: dict[str, list[ProviderObservation]] = {}
        self.lookup_results: dict[str, ProviderObservation | None] = {}
        self.fail_next = 0
        self.list_calls: list[str] = []
        self.lookup_calls: list[tuple[str, str]] = []

    def list_resources(self, organization_id: str) -> list[ProviderObservation]:
        self.list_calls.append(organization_id)
        if self.fail_next > 0:
            self.fail_next -= 1
            raise RuntimeError("provider temporarily unavailable")
        return list(self.observations.get(organization_id, ()))

    def get_resource(
        self, organization_id: str, provider_resource_id: str
    ) -> ProviderObservation | None:
        self.lookup_calls.append((organization_id, provider_resource_id))
        return self.lookup_results.get(provider_resource_id)


class _FailingRenewCoordinator:
    """Wraps a LeaseCoordinator and fails renew() after a configured count."""

    def __init__(
        self, inner: LeaseCoordinator, *, fail_after_renews: int = 0
    ) -> None:
        self._inner = inner
        self._remaining_renews = fail_after_renews
        self.renew_calls = 0

    def try_acquire(
        self, name: str, owner_id: str, *, ttl_secs: float
    ) -> Lease | None:
        return self._inner.try_acquire(name, owner_id, ttl_secs=ttl_secs)

    def renew(
        self,
        name: str,
        owner_id: str,
        *,
        fencing_token: int,
        ttl_secs: float,
    ) -> Lease | None:
        self.renew_calls += 1
        if self._remaining_renews <= 0:
            return None
        self._remaining_renews -= 1
        return self._inner.renew(
            name, owner_id, fencing_token=fencing_token, ttl_secs=ttl_secs
        )

    def release(self, name: str, owner_id: str, *, fencing_token: int) -> bool:
        return self._inner.release(name, owner_id, fencing_token=fencing_token)

    def current(self, name: str) -> Lease | None:
        return self._inner.current(name)


def _setup_service(
    tmp_path: Path,
    *,
    clock: _MutableClock,
    reconciler: _FakeReconciler,
    lease_coordinator: LeaseCoordinator | None = None,
    lease_owner_id: str | None = None,
    lease_ttl_secs: float = 60.0,
    reconciliation_batch_limit: int = 100,
    reconciliation_backoff_base_secs: float = 5.0,
    reconciliation_backoff_max_secs: float = 300.0,
    factory: _FakeFactory | None = None,
    store: SQLiteStore | None = None,
    destroy_on_close: bool = True,
):
    db = store or SQLiteStore(tmp_path / "cp.sqlite", key_pepper="test-pepper")
    cp = ControlPlane(
        db,
        sandbox_factory=factory or _FakeFactory(),
        allowed_backends=["daytona"],
        provider_reconcilers={"daytona": reconciler},
        lease_coordinator=lease_coordinator,
        lease_owner_id=lease_owner_id,
        lease_ttl_secs=lease_ttl_secs,
        reconciliation_batch_limit=reconciliation_batch_limit,
        reconciliation_backoff_base_secs=reconciliation_backoff_base_secs,
        reconciliation_backoff_max_secs=reconciliation_backoff_max_secs,
        supervision_interval_secs=0,
        resource_sampling_interval_secs=0,
        destroy_on_close=destroy_on_close,
        now=clock,
    )
    return db, cp


def test_bounded_reconciliation_batch_limit_in_watchdog(tmp_path: Path):
    clock = _MutableClock(datetime(2026, 6, 1, 12, 0, tzinfo=UTC))
    reconciler = _FakeReconciler()
    store, cp = _setup_service(
        tmp_path,
        clock=clock,
        reconciler=reconciler,
        reconciliation_batch_limit=2,
    )
    org, key = cp.bootstrap_organization("Acme")
    principal = cp.authenticate(key.secret, "*")

    records = []
    for _ in range(5):
        clock.advance(1)
        records.append(
            cp.create_sandbox(principal, backend="daytona", config={})
        )

    clock.advance(10)
    obs_time = clock.current.isoformat()
    reconciler.observations[org["id"]] = [
        ProviderObservation(
            observation_id=f"obs-{r.id}-1",
            provider_resource_id=r.provider_resource_id,
            status="running",
            observed_at=obs_time,
            organization_id=org["id"],
            backend="daytona",
        )
        for r in records
    ]

    first = cp.run_watchdog_once()
    assert first["reconciled"] == 2

    observed_after_first = [
        r.id
        for r in store.list_sandboxes(org["id"])
        if r.last_provider_observed_at is not None
    ]
    assert len(observed_after_first) == 2

    clock.advance(10)
    obs_time_2 = clock.current.isoformat()
    reconciler.observations[org["id"]] = [
        ProviderObservation(
            observation_id=f"obs-{r.id}-2",
            provider_resource_id=r.provider_resource_id,
            status="running",
            observed_at=obs_time_2,
            organization_id=org["id"],
            backend="daytona",
        )
        for r in records
    ]

    second = cp.run_watchdog_once()
    assert second["reconciled"] == 2
    observed_after_second = [
        r.id
        for r in store.list_sandboxes(org["id"])
        if r.last_provider_observed_at is not None
    ]
    assert len(observed_after_second) == 4


def test_reconciliation_exponential_backoff_and_recovery(tmp_path: Path):
    clock = _MutableClock(datetime(2026, 6, 1, 12, 0, tzinfo=UTC))
    reconciler = _FakeReconciler()
    _, cp = _setup_service(
        tmp_path,
        clock=clock,
        reconciler=reconciler,
        reconciliation_backoff_base_secs=10.0,
        reconciliation_backoff_max_secs=40.0,
    )
    org, key = cp.bootstrap_organization("Acme")
    principal = cp.authenticate(key.secret, "*")
    record = cp.create_sandbox(principal, backend="daytona", config={})

    # First outage -> 10s backoff
    reconciler.fail_next = 2
    r1 = cp.run_watchdog_once()
    assert r1["reconciliation_errors"] == 1
    assert len(reconciler.list_calls) == 1

    # Within 10s -> skipped, zero RPCs
    clock.advance(5)
    r2 = cp.run_watchdog_once()
    assert r2["reconciliation_skipped_backoff"] == 1
    assert len(reconciler.list_calls) == 1

    # After 10s -> fails again -> 20s backoff
    clock.advance(6)
    r3 = cp.run_watchdog_once()
    assert r3["reconciliation_errors"] == 1
    assert len(reconciler.list_calls) == 2

    # 15s later -> still inside 20s backoff -> skipped
    clock.advance(15)
    r4 = cp.run_watchdog_once()
    assert r4["reconciliation_skipped_backoff"] == 1
    assert len(reconciler.list_calls) == 2

    # After 20s -> succeeds and resets backoff
    clock.advance(6)
    reconciler.observations[org["id"]] = [
        ProviderObservation(
            observation_id="obs-recover",
            provider_resource_id=record.provider_resource_id,
            status="running",
            observed_at=clock.current.isoformat(),
            organization_id=org["id"],
            backend="daytona",
        )
    ]
    r5 = cp.run_watchdog_once()
    assert r5["reconciled"] == 1
    assert r5["reconciliation_errors"] == 0
    assert len(reconciler.list_calls) == 3

    # Next outage starts back at base 10s (not 40s)
    reconciler.fail_next = 1
    clock.advance(1)
    r6 = cp.run_watchdog_once()
    assert r6["reconciliation_errors"] == 1
    clock.advance(11)
    reconciler.observations[org["id"]] = [
        ProviderObservation(
            observation_id="obs-after-reset",
            provider_resource_id=record.provider_resource_id,
            status="running",
            observed_at=clock.current.isoformat(),
            organization_id=org["id"],
            backend="daytona",
        )
    ]
    r7 = cp.run_watchdog_once()
    assert r7["reconciled"] == 1


def test_lease_fencing_leader_follower_renewal_failure_and_release(
    tmp_path: Path,
):
    clock = _MutableClock(datetime(2026, 6, 1, 12, 0, tzinfo=UTC))
    coordinator = LocalLeaseCoordinator(clock=clock.monotonic)
    store = SQLiteStore(tmp_path / "shared.sqlite", key_pepper="shared-pepper")

    leader_reconciler = _FakeReconciler()
    follower_reconciler = _FakeReconciler()

    _, leader = _setup_service(
        tmp_path,
        clock=clock,
        reconciler=leader_reconciler,
        lease_coordinator=coordinator,
        lease_owner_id="replica-leader",
        lease_ttl_secs=30.0,
        store=store,
        destroy_on_close=False,
    )
    _, follower = _setup_service(
        tmp_path,
        clock=clock,
        reconciler=follower_reconciler,
        lease_coordinator=coordinator,
        lease_owner_id="replica-follower",
        lease_ttl_secs=30.0,
        store=store,
        destroy_on_close=False,
    )

    org, key = leader.bootstrap_organization("Acme")
    principal = leader.authenticate(key.secret, "*")
    record = leader.create_sandbox(principal, backend="daytona", config={})
    obs = ProviderObservation(
        observation_id="obs-leader-1",
        provider_resource_id=record.provider_resource_id,
        status="running",
        observed_at=clock.current.isoformat(),
        organization_id=org["id"],
        backend="daytona",
    )
    leader_reconciler.observations[org["id"]] = [obs]
    follower_reconciler.observations[org["id"]] = [obs]

    # Leader acquires lease and reconciles
    leader_result = leader.run_watchdog_once()
    assert leader_result["skipped_not_leader"] == 0
    assert leader_result["reconciled"] == 1
    assert len(leader_reconciler.list_calls) == 1

    # Follower skips with zero provider RPCs while lease is held
    follower_result = follower.run_watchdog_once()
    assert follower_result["skipped_not_leader"] == 1
    assert follower_result["reconciled"] == 0
    assert follower_reconciler.list_calls == []

    # Leader shuts down -> releases lease -> follower takes over immediately
    leader.close()
    assert coordinator.current("control_plane:watchdog") is None
    clock.advance(5)
    follower_reconciler.observations[org["id"]] = [
        ProviderObservation(
            observation_id="obs-follower-1",
            provider_resource_id=record.provider_resource_id,
            status="running",
            observed_at=clock.current.isoformat(),
            organization_id=org["id"],
            backend="daytona",
        )
    ]
    takeover = follower.run_watchdog_once()
    assert takeover["skipped_not_leader"] == 0
    assert takeover["reconciled"] == 1
    assert len(follower_reconciler.list_calls) == 1
    follower.close()

    # Renewal failure mid-pass aborts cleanly before reconciliation RPCs
    failing_coord = _FailingRenewCoordinator(coordinator, fail_after_renews=0)
    abort_reconciler = _FakeReconciler()
    _, aborting_cp = _setup_service(
        tmp_path,
        clock=clock,
        reconciler=abort_reconciler,
        lease_coordinator=failing_coord,
        lease_owner_id="replica-abort",
        lease_ttl_secs=30.0,
        store=store,
    )
    aborted = aborting_cp.run_watchdog_once()
    assert aborted["lease_lost"] == 1
    assert aborted["reconciled"] == 0
    assert abort_reconciler.list_calls == []


def test_confirmed_unexpected_exit_crash_reporting_and_dedupe(tmp_path: Path):
    clock = _MutableClock(datetime(2026, 6, 1, 12, 0, tzinfo=UTC))
    reconciler = _FakeReconciler()
    store, cp = _setup_service(tmp_path, clock=clock, reconciler=reconciler)
    org, key = cp.bootstrap_organization("Acme")
    principal = cp.authenticate(key.secret, "*")

    crashed = cp.create_sandbox(principal, backend="daytona", config={})
    intentional = cp.create_sandbox(principal, backend="daytona", config={})
    cp.destroy_sandbox(principal, intentional.id)

    clock.advance(30)
    crash_time = clock.current.isoformat()
    reconciler.observations[org["id"]] = [
        ProviderObservation(
            observation_id="obs-crash-1",
            provider_resource_id=crashed.provider_resource_id,
            status="failed",
            observed_at=crash_time,
            organization_id=org["id"],
            backend="daytona",
        ),
    ]

    summary = cp.run_watchdog_once()
    assert summary["unexpected_exits"] == 1

    alerts, _ = cp.alert_history(principal, offset=0, limit=50)
    unexpected = [a for a in alerts if a["alert_type"] == "unexpected_exit"]
    assert len(unexpected) == 1
    assert unexpected[0]["resource_id"] == crashed.id
    assert "daytona" in unexpected[0]["message"]
    assert crashed.provider_resource_id in unexpected[0]["message"]
    assert "failed" in unexpected[0]["message"]
    assert crash_time in unexpected[0]["message"]

    # Re-running watchdog does not duplicate the alert
    summary_2 = cp.run_watchdog_once()
    assert summary_2["unexpected_exits"] == 0
    alerts_2, _ = cp.alert_history(principal, offset=0, limit=50)
    assert (
        len([a for a in alerts_2 if a["alert_type"] == "unexpected_exit"]) == 1
    )

    # Also test missing resource confirmation emits unexpected_exit
    vanished = cp.create_sandbox(principal, backend="daytona", config={})
    clock.advance(30)
    reconciler.observations[org["id"]] = []
    reconciler.lookup_results[vanished.provider_resource_id] = None
    summary_3 = cp.run_watchdog_once()
    assert summary_3["reconciled_missing"] == 1
    assert summary_3["unexpected_exits"] == 1
    after_vanished = store.get_sandbox(org["id"], vanished.id)
    assert after_vanished.provider_missing is True


def test_execution_nonzero_exit_does_not_close_sandbox_or_emit_unexpected_exit(
    tmp_path: Path,
):
    clock = _MutableClock(datetime(2026, 6, 1, 12, 0, tzinfo=UTC))
    reconciler = _FakeReconciler()
    factory = _FakeFactory(
        command_exit_code=137, command_stderr="task failed with exit 137"
    )
    store, cp = _setup_service(
        tmp_path, clock=clock, reconciler=reconciler, factory=factory
    )
    org, key = cp.bootstrap_organization("Acme")
    principal = cp.authenticate(key.secret, "*")

    sandbox = cp.create_sandbox(principal, backend="daytona", config={})
    result = cp.execute(
        principal,
        sandbox.id,
        command="false",
        request_id="req-task-fail-1",
    )
    assert result["exit_code"] == 137

    # Sandbox resource remains running and no unexpected_exit alert is emitted
    record = store.get_sandbox(org["id"], sandbox.id)
    assert record.status == "running"
    assert record.desired_state == "running"
    alerts, _ = cp.alert_history(principal, offset=0, limit=50)
    assert [a for a in alerts if a["alert_type"] == "unexpected_exit"] == []


def test_provider_terminated_stored_as_destroyed_emits_unexpected_exit(
    tmp_path: Path,
):
    clock = _MutableClock(datetime(2026, 6, 1, 12, 0, tzinfo=UTC))
    reconciler = _FakeReconciler()
    store, cp = _setup_service(tmp_path, clock=clock, reconciler=reconciler)
    org, key = cp.bootstrap_organization("Acme")
    principal = cp.authenticate(key.secret, "*")

    sandbox = cp.create_sandbox(principal, backend="daytona", config={})
    clock.advance(20)
    reconciler.observations[org["id"]] = [
        ProviderObservation(
            observation_id="obs-term-1",
            provider_resource_id=sandbox.provider_resource_id,
            status="terminated",
            observed_at=clock.current.isoformat(),
            organization_id=org["id"],
            backend="daytona",
        )
    ]

    summary = cp.run_watchdog_once()
    assert summary["unexpected_exits"] == 1
    after = store.get_sandbox(org["id"], sandbox.id)
    assert after.status == "destroyed"
    alerts, _ = cp.alert_history(principal, offset=0, limit=50)
    unexpected = [a for a in alerts if a["alert_type"] == "unexpected_exit"]
    assert len(unexpected) == 1
    assert unexpected[0]["resource_id"] == sandbox.id
    issues, _ = cp.lifecycle_overview(
        principal, issue_type="unexpected_exit", offset=0, limit=50
    )
    assert [item["sandbox_id"] for item in issues] == [sandbox.id]


def test_reconciliation_batch_cursor_rotates_under_repeated_unknown(
    tmp_path: Path,
):
    clock = _MutableClock(datetime(2026, 6, 1, 12, 0, tzinfo=UTC))
    reconciler = _FakeReconciler()
    store, cp = _setup_service(
        tmp_path,
        clock=clock,
        reconciler=reconciler,
        reconciliation_batch_limit=2,
    )
    org, key = cp.bootstrap_organization("Acme")
    principal = cp.authenticate(key.secret, "*")

    records = [
        cp.create_sandbox(principal, backend="daytona", config={})
        for _ in range(4)
    ]
    ordered = sorted(records, key=lambda r: r.id)
    stuck = ordered[:2]
    healthy = ordered[2:]

    clock.advance(10)
    obs_time = clock.current.isoformat()
    reconciler.observations[org["id"]] = [
        ProviderObservation(
            observation_id=f"obs-unk-{r.id}",
            provider_resource_id=r.provider_resource_id,
            status="unknown",
            observed_at=obs_time,
            organization_id=org["id"],
            backend="daytona",
        )
        for r in stuck
    ] + [
        ProviderObservation(
            observation_id=f"obs-run-{r.id}",
            provider_resource_id=r.provider_resource_id,
            status="running",
            observed_at=obs_time,
            organization_id=org["id"],
            backend="daytona",
        )
        for r in healthy
    ]
    for r in stuck:
        reconciler.lookup_results[r.provider_resource_id] = ProviderObservation(
            observation_id=f"lookup-unk-{r.id}",
            provider_resource_id=r.provider_resource_id,
            status="unknown",
            observed_at=obs_time,
            organization_id=org["id"],
            backend="daytona",
        )

    # Pass 1 hits the first two (both return unknown -> last_provider_observed_at stays None)
    p1 = cp.run_watchdog_once()
    assert p1["reconciled"] == 0

    # Pass 2 must rotate past the stuck pair and reconcile the healthy pair
    clock.advance(5)
    p2 = cp.run_watchdog_once()
    assert p2["reconciled"] == 2
    observed_ids = {
        r.id
        for r in store.list_sandboxes(org["id"])
        if r.last_provider_observed_at is not None
    }
    assert observed_ids == {r.id for r in healthy}


def test_unexpected_exit_alert_is_retried_by_evaluate_alerts(tmp_path: Path):
    clock = _MutableClock(datetime(2026, 6, 1, 12, 0, tzinfo=UTC))
    reconciler = _FakeReconciler()
    store, cp = _setup_service(tmp_path, clock=clock, reconciler=reconciler)
    org, key = cp.bootstrap_organization("Acme")
    principal = cp.authenticate(key.secret, "*")

    sandbox = cp.create_sandbox(principal, backend="daytona", config={})
    clock.advance(15)
    reconciler.observations[org["id"]] = [
        ProviderObservation(
            observation_id="obs-retry-1",
            provider_resource_id=sandbox.provider_resource_id,
            status="failed",
            observed_at=clock.current.isoformat(),
            organization_id=org["id"],
            backend="daytona",
        )
    ]
    cp.run_watchdog_once()

    # Simulate transient alert persistence loss after terminal observation committed
    with store.connect() as conn:
        conn.execute("DELETE FROM alert_events")

    # Next watchdog pass retries durable unexpected_exit alert emission idempotently
    clock.advance(15)
    cp.run_watchdog_once()
    # Read directly from the store before calling alert_history() to prove
    # run_watchdog_once() itself recreated the alert.
    alerts, _ = store.list_alerts(org["id"], offset=0, limit=50)
    unexpected = [a for a in alerts if a["alert_type"] == "unexpected_exit"]
    assert [a["resource_id"] for a in unexpected] == [sandbox.id]


def test_failing_tenant_listing_advances_cursor_without_starving_later_tenants(
    tmp_path: Path,
):
    clock = _MutableClock(datetime(2026, 6, 1, 12, 0, tzinfo=UTC))

    class _SelectiveFailReconciler(_FakeReconciler):

        def __init__(self) -> None:
            super().__init__()
            self.fail_org: str | None = None

        def list_resources(
            self, organization_id: str
        ) -> list[ProviderObservation]:
            if organization_id == self.fail_org:
                self.list_calls.append(organization_id)
                raise RuntimeError("tenant A provider error")
            return super().list_resources(organization_id)

    reconciler = _SelectiveFailReconciler()
    store, cp = _setup_service(
        tmp_path,
        clock=clock,
        reconciler=reconciler,
        reconciliation_batch_limit=1,
        reconciliation_backoff_base_secs=5.0,
    )
    org_a, key_a = cp.bootstrap_organization("Tenant A")
    org_b, key_b = cp.bootstrap_organization("Tenant B")
    first_org, second_org = sorted([org_a["id"], org_b["id"]])
    principal_a = cp.authenticate(key_a.secret, "*")
    principal_b = cp.authenticate(key_b.secret, "*")
    sbx_a = cp.create_sandbox(principal_a, backend="daytona", config={})
    sbx_b = cp.create_sandbox(principal_b, backend="daytona", config={})

    reconciler.fail_org = first_org
    second_sbx = sbx_b if second_org == org_b["id"] else sbx_a
    clock.advance(10)
    reconciler.observations[second_org] = [
        ProviderObservation(
            observation_id="obs-second-org",
            provider_resource_id=second_sbx.provider_resource_id,
            status="running",
            observed_at=clock.current.isoformat(),
            organization_id=second_org,
            backend="daytona",
        )
    ]

    # Pass 1 hits first_org and fails -> enters 5s backoff but advances cursor
    p1 = cp.run_watchdog_once()
    assert p1["reconciliation_errors"] == 1

    # After 5s backoff, Pass 2 rotates to second_org and reconciles it cleanly
    clock.advance(6)
    p2 = cp.run_watchdog_once()
    assert p2["reconciled"] == 1
    assert (
        store.get_sandbox(second_org, second_sbx.id).last_provider_observed_at
        is not None
    )
