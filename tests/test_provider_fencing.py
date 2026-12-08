"""End-to-end provider observation normalization and identity fencing tests.

Exercises all 5 shipped provider ops adapters (kubernetes, modal, daytona, e2b,
tensorlake) through ``ControlPlane.reconcile(...)`` and
``SQLiteStore.reconcile_provider_observation(...)``, plus ``normalize_observation``
and ``lookup_resource`` boundary invariants.
"""

from __future__ import annotations

import enum
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from bespokelabs.sandbox.control_plane.provider_ops import (
    SUPPORTED_PROVIDERS,
    TENANT_ORG_LABEL,
    build_provider_ops,
)
from bespokelabs.sandbox.control_plane.reconciliation import (
    PROVIDER_STATUSES,
    ProviderObservation,
    lookup_resource,
    normalize_observation,
    provider_timestamp,
)
from bespokelabs.sandbox.control_plane.service import ControlPlane
from bespokelabs.sandbox.control_plane.store import SQLiteStore
from bespokelabs.sandbox.exceptions import ErrorOutcome, SandboxNotFoundError
from bespokelabs.sandbox.types import SandboxResult

UTC = timezone.utc
ALL_BACKENDS = tuple(sorted(SUPPORTED_PROVIDERS))
BASE_TIME = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)


# ---------------------------------------------------------------------------
# Controllable clock & fake provider exceptions
# ---------------------------------------------------------------------------


class _MutableClock:

    def __init__(self, current: datetime) -> None:
        self.current = current

    def __call__(self) -> datetime:
        return self.current

    def advance(self, **kwargs: float) -> datetime:
        self.current = self.current + timedelta(**kwargs)
        return self.current


class _HttpError(Exception):

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class _K8sApiException(Exception):

    def __init__(self, message: str, *, status: int) -> None:
        super().__init__(message)
        self.status = status


class NotFoundError(Exception):
    pass


class NotFoundException(Exception):
    pass


class DaytonaNotFoundError(Exception):
    pass


class ResourceNotFoundError(Exception):
    pass


class _DaytonaState(enum.Enum):
    CREATING = "creating"
    STARTED = "started"
    STOPPING = "stopping"
    STOPPED = "stopped"
    BUILD_FAILED = "build_failed"
    UNKNOWN_RAW = "cosmic_ray"


# ---------------------------------------------------------------------------
# Minimal offline fake clients for all 5 shipped provider ops adapters
# ---------------------------------------------------------------------------


class _FakeK8sCore:

    def __init__(self) -> None:
        self.pods: dict[tuple[str, str], dict[str, Any]] = {}
        self.list_error: Exception | None = None
        self.read_error: Exception | None = None

    def put_pod(
        self,
        name: str,
        *,
        namespace: str = "sandboxes",
        labels: dict[str, str] | None = None,
        phase: str = "Running",
        deleting: bool = False,
    ) -> None:
        meta: dict[str, Any] = {
            "name": name,
            "namespace": namespace,
            "uid": f"uid-{namespace}-{name}",
            "labels": dict(labels) if labels is not None else {},
        }
        if deleting:
            meta["deletionTimestamp"] = "2026-06-01T12:00:00Z"
        self.pods[(namespace, name)] = {
            "metadata": meta,
            "status": {"phase": phase},
        }

    def remove_pod(self, name: str, *, namespace: str = "sandboxes") -> None:
        self.pods.pop((namespace, name), None)

    def list_namespaced_pod(
        self,
        namespace: str,
        *,
        label_selector: str | None = None,
        limit: int | None = None,
        _continue: str | None = None,
        _request_timeout: float | None = None,
    ) -> dict[str, Any]:
        del _continue, _request_timeout
        if self.list_error is not None:
            raise self.list_error
        items = [pod for (ns, _), pod in self.pods.items() if ns == namespace]
        if label_selector:
            required: dict[str, str] = {}
            for clause in label_selector.split(","):
                if "=" in clause:
                    key, value = clause.split("=", 1)
                    required[key.strip()] = value.strip()
            items = [
                pod
                for pod in items
                if all(
                    (pod.get("metadata") or {}).get("labels", {}).get(k) == v
                    for k, v in required.items()
                )
            ]
        if limit is not None:
            items = items[:limit]
        return {"items": items, "metadata": {}}

    def read_namespaced_pod(
        self,
        name: str,
        namespace: str,
        *,
        _request_timeout: float | None = None,
    ) -> dict[str, Any]:
        del _request_timeout
        if self.read_error is not None:
            raise self.read_error
        pod = self.pods.get((namespace, name))
        if pod is None:
            raise _K8sApiException("pod not found", status=404)
        return pod


class _FakeModalSandbox:

    def __init__(
        self,
        object_id: str,
        *,
        tags: dict[str, str] | None = None,
        poll_value: int | None = None,
        status: str | None = None,
    ) -> None:
        self.object_id = object_id
        self._tags = dict(tags) if tags is not None else {}
        self._poll_value = poll_value
        if status is not None:
            self.status = status

    def get_tags(self) -> dict[str, str]:
        return dict(self._tags)

    def poll(self) -> int | None:
        return self._poll_value


class _FakeModalModule:

    def __init__(self) -> None:
        self.sandboxes: dict[str, _FakeModalSandbox] = {}
        self.list_error: Exception | None = None
        self.from_id_error: Exception | None = None
        self.Sandbox = self

    def list(self, *, tags: dict[str, str] | None = None):
        if self.list_error is not None:
            raise self.list_error
        items = list(self.sandboxes.values())
        if tags:
            items = [
                sb
                for sb in items
                if all(sb.get_tags().get(k) == v for k, v in tags.items())
            ]
        return iter(items)

    def from_id(self, sandbox_id: str) -> _FakeModalSandbox:
        if self.from_id_error is not None:
            raise self.from_id_error
        sb = self.sandboxes.get(sandbox_id)
        if sb is None:
            raise NotFoundError(f"modal sandbox {sandbox_id} missing")
        return sb


class _FakeDaytonaClient:

    def __init__(self) -> None:
        self.sandboxes: dict[str, SimpleNamespace] = {}
        self.list_error: Exception | None = None
        self.get_error: Exception | None = None

    def list(self, query: object = None) -> list[SimpleNamespace]:
        if self.list_error is not None:
            raise self.list_error
        items = list(self.sandboxes.values())
        if isinstance(query, dict) and query:
            items = [
                sb
                for sb in items
                if all(
                    (getattr(sb, "labels", None) or {}).get(k) == v
                    for k, v in query.items()
                )
            ]
        return items

    def get(self, sandbox_id: str) -> SimpleNamespace:
        if self.get_error is not None:
            raise self.get_error
        sb = self.sandboxes.get(sandbox_id)
        if sb is None:
            raise DaytonaNotFoundError(f"{sandbox_id} not found")
        return sb


class _FakeE2BClient:

    def __init__(self) -> None:
        self.sandboxes: dict[str, SimpleNamespace] = {}
        self.list_error: Exception | None = None
        self.get_error: Exception | None = None

    def list(self, *, limit: int | None = None) -> list[SimpleNamespace]:
        if self.list_error is not None:
            raise self.list_error
        items = list(self.sandboxes.values())
        return items[:limit] if limit is not None else items

    def get_info(self, sandbox_id: str) -> SimpleNamespace:
        if self.get_error is not None:
            raise self.get_error
        sb = self.sandboxes.get(sandbox_id)
        if sb is None:
            raise NotFoundException(f"e2b {sandbox_id} not found")
        return sb


class _FakeTensorlakeClient:

    def __init__(self) -> None:
        self.sandboxes: dict[str, SimpleNamespace] = {}
        self.list_error: Exception | None = None
        self.get_error: Exception | None = None

    def list(self) -> list[SimpleNamespace]:
        if self.list_error is not None:
            raise self.list_error
        return list(self.sandboxes.values())

    def get(self, sandbox_id: str) -> SimpleNamespace:
        if self.get_error is not None:
            raise self.get_error
        sb = self.sandboxes.get(sandbox_id)
        if sb is None:
            raise ResourceNotFoundError(f"tensorlake {sandbox_id} not found")
        return sb


# ---------------------------------------------------------------------------
# Unified provider harness & fake ControlPlane runtime
# ---------------------------------------------------------------------------


class _ProviderHarness:
    """Uniform test driver over all 5 shipped provider ops fake clients."""

    namespace = "sandboxes"

    def __init__(self, backend: str) -> None:
        self.backend = backend
        if backend == "kubernetes":
            self.client: Any = _FakeK8sCore()
        elif backend == "modal":
            self.client = _FakeModalModule()
        elif backend == "daytona":
            self.client = _FakeDaytonaClient()
        elif backend == "e2b":
            self.client = _FakeE2BClient()
        elif backend == "tensorlake":
            self.client = _FakeTensorlakeClient()
        else:
            raise AssertionError(f"unexpected backend: {backend}")

    def resource_id(self, name: str) -> str:
        if self.backend == "kubernetes":
            return f"{self.namespace}/{name}"
        return name

    def put_resource(
        self,
        name: str,
        *,
        org: str | None = None,
        status: str = "running",
        labels_override: dict[str, str] | None = None,
        name_override: str | None = None,
    ) -> str:
        labels = (
            dict(labels_override)
            if labels_override is not None
            else ({TENANT_ORG_LABEL: org} if org is not None else {})
        )
        if self.backend == "kubernetes":
            phase_map = {
                "provisioning": ("Pending", False),
                "running": ("Running", False),
                "stopping": ("Running", True),
                "terminated": ("Succeeded", False),
                "failed": ("Failed", False),
                "unknown": ("CosmicRay", False),
            }
            phase, deleting = phase_map[status]
            self.client.put_pod(
                name,
                namespace=self.namespace,
                labels=labels,
                phase=phase,
                deleting=deleting,
            )
        elif self.backend == "modal":
            if status == "running":
                sb = _FakeModalSandbox(name, tags=labels, poll_value=None)
            elif status == "terminated":
                sb = _FakeModalSandbox(name, tags=labels, poll_value=0)
            elif status == "failed":
                sb = _FakeModalSandbox(name, tags=labels, poll_value=137)
            elif status == "provisioning":
                sb = _FakeModalSandbox(name, tags=labels, status="starting")
            elif status == "stopping":
                sb = _FakeModalSandbox(name, tags=labels, status="stopping")
            else:
                sb = _FakeModalSandbox(name, tags=labels, status="cosmic_ray")
            self.client.sandboxes[name] = sb
        elif self.backend == "daytona":
            state_map = {
                "provisioning": _DaytonaState.CREATING,
                "running": _DaytonaState.STARTED,
                "stopping": _DaytonaState.STOPPING,
                "terminated": _DaytonaState.STOPPED,
                "failed": _DaytonaState.BUILD_FAILED,
                "unknown": _DaytonaState.UNKNOWN_RAW,
            }
            self.client.sandboxes[name] = SimpleNamespace(
                id=name,
                labels=labels,
                state=state_map[status],
            )
        elif self.backend == "e2b":
            state_map = {
                "provisioning": "starting",
                "running": "running",
                "stopping": "stopping",
                "terminated": "paused",
                "failed": "failed",
                "unknown": "cosmic_ray",
            }
            self.client.sandboxes[name] = SimpleNamespace(
                sandbox_id=name,
                metadata=labels,
                state=state_map[status],
            )
        elif self.backend == "tensorlake":
            status_map = {
                "provisioning": "pending",
                "running": "running",
                "stopping": "stopping",
                "terminated": "suspended",
                "failed": "timeout",
                "unknown": "cosmic_ray",
            }
            if name_override is not None:
                tl_name = name_override
            elif labels_override is None and org is not None:
                tl_name = f"{org}-{name}"
            else:
                tl_name = f"unowned-{name}"
            self.client.sandboxes[name] = SimpleNamespace(
                sandbox_id=name,
                name=tl_name,
                status=status_map[status],
                labels=labels if labels else None,
            )
        return self.resource_id(name)

    def remove_resource(self, name: str) -> None:
        if self.backend == "kubernetes":
            self.client.remove_pod(name, namespace=self.namespace)
        else:
            self.client.sandboxes.pop(name, None)

    def set_list_error(self, exc: Exception | None) -> None:
        self.client.list_error = exc

    def set_get_error(self, exc: Exception | None) -> None:
        if self.backend == "kubernetes":
            self.client.read_error = exc
        elif self.backend == "modal":
            self.client.from_id_error = exc
        else:
            self.client.get_error = exc


class _FakeRuntime:

    def __init__(self, backend: str, resource_id: str) -> None:
        self.backend_name = backend
        self.provider_resource_id = resource_id

    def execute_code(
        self, code: str, language: str = "python"
    ) -> SandboxResult:
        del language
        return SandboxResult(stdout=code)

    def execute_command(self, command: str, args=None) -> SandboxResult:
        del args
        return SandboxResult(stdout=command)

    def estimate_compute_cost(self, elapsed_secs: float) -> float:
        del elapsed_secs
        return 0.0

    def destroy(self) -> None:
        pass


def _build_env(tmp_path: Path, backend: str, *, separate_clocks: bool = False):
    cp_clock = _MutableClock(BASE_TIME)
    provider_clock = _MutableClock(BASE_TIME) if separate_clocks else cp_clock
    harness = _ProviderHarness(backend)
    bundle = build_provider_ops(
        [backend],
        client_factories={backend: lambda: harness.client},
        namespace=harness.namespace,
        now=provider_clock,
    )
    counter = {"n": 0}

    def factory(requested_backend: str, **cfg: object) -> _FakeRuntime:
        del cfg
        counter["n"] += 1
        return _FakeRuntime(
            requested_backend, harness.resource_id(f"sbx-{counter['n']}")
        )

    store = SQLiteStore(
        tmp_path / f"{backend}_fencing.sqlite3", key_pepper="fencing-test"
    )
    cp = ControlPlane(
        store,
        sandbox_factory=factory,
        allowed_backends={backend},
        provider_health_checks=bundle.health_checks,
        provider_reconcilers=bundle.reconcilers,
        provider_terminators=bundle.terminators,
        now=cp_clock,
        customer_markup=Decimal("1.25"),
        supervision_interval_secs=0,
        resource_sampling_interval_secs=0,
    )
    org_a, key_a = cp.bootstrap_organization("Tenant Alpha")
    org_b, key_b = cp.bootstrap_organization("Tenant Beta")
    principal_a = store.authenticate(key_a.secret)
    principal_b = store.authenticate(key_b.secret)
    return SimpleNamespace(
        backend=backend,
        store=store,
        cp=cp,
        harness=harness,
        reconciler=bundle.reconcilers[backend],
        cp_clock=cp_clock,
        provider_clock=provider_clock,
        org_a=org_a["id"],
        org_b=org_b["id"],
        principal_a=principal_a,
        principal_b=principal_b,
    )


# ---------------------------------------------------------------------------
# 1. Monotonic observations & terminal clamps (all 5 backends)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("backend", ALL_BACKENDS)
def test_monotonic_running_to_terminated_clamps_late_running_end_to_end(
    tmp_path: Path, backend: str
) -> None:
    env = _build_env(tmp_path, backend, separate_clocks=True)
    try:
        sandbox = env.cp.create_sandbox(env.principal_a, backend, {})
        env.harness.put_resource("sbx-1", org=env.org_a, status="running")

        t1 = env.cp_clock.advance(minutes=10)
        env.provider_clock.current = t1
        r1 = env.cp.reconcile(env.principal_a, backend)
        assert r1["status"] == "ok"
        assert r1["updated"] == 1
        assert r1["rejected"] == 0
        rec1 = env.cp.get_sandbox(env.principal_a, sandbox.id)
        assert rec1.status == "running"
        assert rec1.last_provider_observed_at == t1.isoformat()

        # Transition running -> terminated.
        t2 = env.cp_clock.advance(minutes=10)
        env.provider_clock.current = t2
        env.harness.put_resource("sbx-1", org=env.org_a, status="terminated")
        r2 = env.cp.reconcile(env.principal_a, backend)
        assert r2["status"] == "ok"
        assert r2["updated"] == 1
        closed = env.cp.get_sandbox(env.principal_a, sandbox.id)
        assert closed.status == "destroyed"
        assert closed.terminated_at == t2.isoformat()
        assert env.store.resource_is_held(sandbox.id) is False
        assert (
            env.cp.policy_summary(env.principal_a)["usage"]["active_sandboxes"]
            == 0
        )
        closed_costs = env.cp.cost_summary(env.principal_a)

        # Late / stale running observations at older, equal, and newer times
        # must all be rejected/clamped and never reopen the terminated sandbox.
        env.harness.put_resource("sbx-1", org=env.org_a, status="running")
        for late_cp_time, late_obs_time in (
            (t2, t1),
            (t2, t2),
            (t2 + timedelta(minutes=10), t2 + timedelta(minutes=10)),
        ):
            env.cp_clock.current = late_cp_time
            env.provider_clock.current = late_obs_time
            late_report = env.cp.reconcile(env.principal_a, backend)
            assert late_report["updated"] == 0
            assert late_report["rejected"] >= 1
            after = env.cp.get_sandbox(env.principal_a, sandbox.id)
            assert after.status == "destroyed"
            assert after.terminated_at == t2.isoformat()
            assert env.store.resource_is_held(sandbox.id) is False
            assert (
                env.cp.policy_summary(env.principal_a)["usage"][
                    "active_sandboxes"
                ]
                == 0
            )
            assert env.cp.cost_summary(env.principal_a) == closed_costs
    finally:
        env.cp.close()


@pytest.mark.parametrize("backend", ALL_BACKENDS)
def test_missing_lookup_closes_sandbox_and_clamps_late_resurrection(
    tmp_path: Path, backend: str
) -> None:
    env = _build_env(tmp_path, backend)
    try:
        sandbox = env.cp.create_sandbox(env.principal_a, backend, {})
        env.harness.put_resource("sbx-1", org=env.org_a, status="running")

        env.cp_clock.advance(minutes=10)
        assert env.cp.reconcile(env.principal_a, backend)["updated"] == 1

        # Remove resource from provider so list omits it and lookup returns 404.
        t_missing = env.cp_clock.advance(minutes=10)
        env.harness.remove_resource("sbx-1")
        r_missing = env.cp.reconcile(env.principal_a, backend)
        assert r_missing["missing"] == 1
        assert r_missing["status"] == "ok"
        closed = env.cp.get_sandbox(env.principal_a, sandbox.id)
        assert closed.status == "failed"
        assert closed.provider_missing is True
        assert closed.failed_at == t_missing.isoformat()
        assert env.store.resource_is_held(sandbox.id) is False
        closed_costs = env.cp.cost_summary(env.principal_a)

        # Reappearance as running after authoritative missing is clamped.
        env.cp_clock.advance(minutes=10)
        env.harness.put_resource("sbx-1", org=env.org_a, status="running")
        r_late = env.cp.reconcile(env.principal_a, backend)
        assert r_late["updated"] == 0
        assert r_late["rejected"] >= 1
        after = env.cp.get_sandbox(env.principal_a, sandbox.id)
        assert after.status == "failed"
        assert after.provider_missing is True
        assert after.failed_at == t_missing.isoformat()
        assert env.cp.cost_summary(env.principal_a) == closed_costs
    finally:
        env.cp.close()


@pytest.mark.parametrize("backend", ALL_BACKENDS)
def test_reconcile_provider_observation_terminal_clamp_with_cost(
    tmp_path: Path, backend: str
) -> None:
    env = _build_env(tmp_path, backend, separate_clocks=True)
    try:
        sandbox = env.cp.create_sandbox(env.principal_a, backend, {})
        res_id = sandbox.provider_resource_id

        # 1. Running observation from real adapter with explicit provider cost.
        t1 = env.cp_clock.advance(minutes=10)
        env.provider_clock.current = t1
        env.harness.put_resource("sbx-1", org=env.org_a, status="running")
        obs_run = env.reconciler.get_resource(env.org_a, res_id)
        assert obs_run is not None
        assert env.store.reconcile_provider_observation(
            env.org_a,
            sandbox.id,
            backend=backend,
            observation=replace(obs_run, provider_cost_usd=Decimal("0.50")),
            customer_markup=Decimal("1.25"),
            now=t1,
        )

        # 2. Terminated observation at t2.
        t2 = env.cp_clock.advance(minutes=10)
        env.provider_clock.current = t2
        env.harness.put_resource("sbx-1", org=env.org_a, status="terminated")
        obs_term = env.reconciler.get_resource(env.org_a, res_id)
        assert obs_term is not None
        assert env.store.reconcile_provider_observation(
            env.org_a,
            sandbox.id,
            backend=backend,
            observation=replace(obs_term, provider_cost_usd=Decimal("1.00")),
            customer_markup=Decimal("1.25"),
            now=t2,
        )
        assert env.cp.get_sandbox(env.principal_a, sandbox.id).status == (
            "destroyed"
        )
        summary_closed = env.cp.cost_summary(env.principal_a)[0]
        assert Decimal(summary_closed["provider_cost_usd"]) == Decimal("1.00")

        # 3. Late running observations (older, equal, newer) all return False.
        env.harness.put_resource("sbx-1", org=env.org_a, status="running")
        for idx, (now_ts, obs_ts) in enumerate(
            (
                (t2, t1 + timedelta(minutes=5)),
                (t2, t2),
                (t2 + timedelta(minutes=10), t2 + timedelta(minutes=10)),
            )
        ):
            env.provider_clock.current = obs_ts
            late_obs = env.reconciler.get_resource(env.org_a, res_id)
            assert late_obs is not None
            applied = env.store.reconcile_provider_observation(
                env.org_a,
                sandbox.id,
                backend=backend,
                observation=replace(
                    late_obs,
                    observation_id=f"{late_obs.observation_id}:late-{idx}",
                    provider_cost_usd=Decimal("9.99"),
                ),
                customer_markup=Decimal("1.25"),
                now=now_ts,
            )
            assert applied is False

        assert env.cp.get_sandbox(env.principal_a, sandbox.id).status == (
            "destroyed"
        )
        assert env.cp.cost_summary(env.principal_a)[0] == summary_closed
    finally:
        env.cp.close()


# ---------------------------------------------------------------------------
# 2. Stale & equal-time contradiction rejection (all 5 backends)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("backend", ALL_BACKENDS)
def test_stale_older_timestamp_observation_rejected(
    tmp_path: Path, backend: str
) -> None:
    env = _build_env(tmp_path, backend, separate_clocks=True)
    try:
        sandbox = env.cp.create_sandbox(env.principal_a, backend, {})
        env.harness.put_resource("sbx-1", org=env.org_a, status="running")

        t_newer = env.cp_clock.advance(minutes=20)
        env.provider_clock.current = t_newer
        assert env.cp.reconcile(env.principal_a, backend)["updated"] == 1
        before_record = env.cp.get_sandbox(env.principal_a, sandbox.id)
        before_costs = env.cp.cost_summary(env.principal_a)

        # Older terminated observation arrives after t_newer was already committed.
        t_older = BASE_TIME + timedelta(minutes=10)
        env.provider_clock.current = t_older
        env.harness.put_resource("sbx-1", org=env.org_a, status="terminated")
        stale_report = env.cp.reconcile(env.principal_a, backend)
        assert stale_report["updated"] == 0
        assert stale_report["missing"] == 0
        assert stale_report["rejected"] >= 1
        assert stale_report["status"] == "partial_outage"

        after_record = env.cp.get_sandbox(env.principal_a, sandbox.id)
        assert after_record.status == "running"
        assert after_record.last_provider_observed_at == t_newer.isoformat()
        assert after_record.terminated_at is None
        assert env.cp.cost_summary(env.principal_a) == before_costs

        # Direct store call with an older observation also returns False.
        stale_obs = env.reconciler.get_resource(
            env.org_a, sandbox.provider_resource_id
        )
        assert stale_obs is not None
        assert (
            env.store.reconcile_provider_observation(
                env.org_a,
                sandbox.id,
                backend=backend,
                observation=replace(
                    stale_obs,
                    observation_id=f"{stale_obs.observation_id}:direct-stale",
                ),
                customer_markup=Decimal("1.25"),
                now=t_newer,
            )
            is False
        )
        assert (
            env.cp.get_sandbox(env.principal_a, sandbox.id).status
            == before_record.status
        )
    finally:
        env.cp.close()


@pytest.mark.parametrize("backend", ALL_BACKENDS)
@pytest.mark.parametrize(
    ("first_status", "second_status"),
    [("running", "terminated"), ("terminated", "running")],
)
def test_equal_time_contradiction_rejected_as_unknown(
    tmp_path: Path, backend: str, first_status: str, second_status: str
) -> None:
    env = _build_env(tmp_path, backend)
    try:
        sandbox = env.cp.create_sandbox(env.principal_a, backend, {})
        t1 = env.cp_clock.advance(minutes=15)

        env.harness.put_resource("sbx-1", org=env.org_a, status=first_status)
        r1 = env.cp.reconcile(env.principal_a, backend)
        assert r1["updated"] == 1
        expected_status = (
            "running" if first_status == "running" else "destroyed"
        )
        assert (
            env.cp.get_sandbox(env.principal_a, sandbox.id).status
            == expected_status
        )
        before_costs = env.cp.cost_summary(env.principal_a)

        # Conflicting status at the exact same timestamp t1.
        env.harness.put_resource("sbx-1", org=env.org_a, status=second_status)
        r2 = env.cp.reconcile(env.principal_a, backend)
        assert r2["updated"] == 0
        assert r2["missing"] == 0
        assert r2["unknown"] == 1
        assert r2["rejected"] >= 1
        assert r2["status"] == "partial_outage"

        after = env.cp.get_sandbox(env.principal_a, sandbox.id)
        assert after.status == expected_status
        assert after.last_provider_observed_at == t1.isoformat()
        assert env.cp.cost_summary(env.principal_a) == before_costs

        # Direct reconcile_provider_observation reports conflict via diagnostics.
        conflict_obs = env.reconciler.get_resource(
            env.org_a, sandbox.provider_resource_id
        )
        assert conflict_obs is not None
        diag: dict[str, bool] = {}
        applied = env.store.reconcile_provider_observation(
            env.org_a,
            sandbox.id,
            backend=backend,
            observation=replace(
                conflict_obs,
                observation_id=f"{conflict_obs.observation_id}:direct-conflict",
            ),
            customer_markup=Decimal("1.25"),
            now=t1,
            diagnostics=diag,
        )
        assert applied is False
        assert diag.get("unknown") is True
        assert (
            env.cp.get_sandbox(env.principal_a, sandbox.id).status
            == expected_status
        )
    finally:
        env.cp.close()


@pytest.mark.parametrize("backend", ALL_BACKENDS)
def test_immutable_observation_id_replay_and_mutation_rejected(
    tmp_path: Path, backend: str
) -> None:
    env = _build_env(tmp_path, backend)
    try:
        sandbox = env.cp.create_sandbox(env.principal_a, backend, {})
        t1 = env.cp_clock.advance(minutes=10)
        env.harness.put_resource("sbx-1", org=env.org_a, status="running")
        obs = env.reconciler.get_resource(
            env.org_a, sandbox.provider_resource_id
        )
        assert obs is not None
        priced = replace(obs, provider_cost_usd=Decimal("0.75"))

        assert (
            env.store.reconcile_provider_observation(
                env.org_a,
                sandbox.id,
                backend=backend,
                observation=priced,
                customer_markup=Decimal("1.25"),
                now=t1,
            )
            is True
        )
        costs_after_first = env.cp.cost_summary(env.principal_a)

        # Exact replay is a no-op (False).
        assert (
            env.store.reconcile_provider_observation(
                env.org_a,
                sandbox.id,
                backend=backend,
                observation=priced,
                customer_markup=Decimal("1.25"),
                now=t1,
            )
            is False
        )

        # Mutated payload reusing the same observation_id is also rejected.
        mutated = replace(
            priced,
            status="terminated",
            observed_at=(t1 + timedelta(minutes=5)).isoformat(),
            provider_cost_usd=Decimal("5.00"),
        )
        assert (
            env.store.reconcile_provider_observation(
                env.org_a,
                sandbox.id,
                backend=backend,
                observation=mutated,
                customer_markup=Decimal("1.25"),
                now=t1 + timedelta(minutes=5),
            )
            is False
        )
        assert (
            env.cp.get_sandbox(env.principal_a, sandbox.id).status == "running"
        )
        assert env.cp.cost_summary(env.principal_a) == costs_after_first
    finally:
        env.cp.close()


# ---------------------------------------------------------------------------
# 3. Immutable resource identity & cross-tenant fencing (all 5 backends)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("backend", ALL_BACKENDS)
def test_cross_tenant_unlabeled_and_conflicting_labels_fail_closed(
    tmp_path: Path, backend: str
) -> None:
    env = _build_env(tmp_path, backend)
    try:
        sandbox_a = env.cp.create_sandbox(env.principal_a, backend, {})
        env.cp_clock.advance(minutes=10)

        # Populate foreign, unlabeled, and conflictingly-labeled resources.
        foreign_id = env.harness.put_resource(
            "foreign", org=env.org_b, status="running"
        )
        unlabeled_id = env.harness.put_resource(
            "unlabeled", org=None, status="running"
        )
        conflict_id = env.harness.put_resource(
            "conflict",
            status="running",
            labels_override={
                TENANT_ORG_LABEL: env.org_a,
                "bespokelabs.ai/organization-id": env.org_b,
            },
        )
        fenced_ids = [foreign_id, unlabeled_id, conflict_id]
        if backend == "tensorlake":
            prefix_collision_id = env.harness.put_resource(
                "prefix-collision",
                status="running",
                name_override=f"{env.org_a}0-sneaky",
            )
            fenced_ids.append(prefix_collision_id)

        # Owned sandbox is running.
        env.harness.put_resource("sbx-1", org=env.org_a, status="running")

        # Adapter listing omits all foreign/unlabeled/conflicting resources.
        listed_ids = {
            obs.provider_resource_id
            for obs in env.reconciler.list_resources(env.org_a)
        }
        assert listed_ids == {sandbox_a.provider_resource_id}

        # Direct lookup fails closed to unknown for every fenced resource.
        for bad_id in fenced_ids:
            obs = env.reconciler.get_resource(env.org_a, bad_id)
            assert obs is not None
            assert obs.status == "unknown"

        # ControlPlane.reconcile sees zero orphans from org_b/unlabeled/conflict.
        ok_report = env.cp.reconcile(env.principal_a, backend)
        assert ok_report["status"] == "ok"
        assert ok_report["updated"] == 1
        assert ok_report["orphans"] == 0

        # If org_a's resource ID on the provider is relabeled to org_b, stripped
        # of labels, or given conflicting labels (even if marked terminated),
        # reconciliation fails closed to unknown and never mutates org_a's record.
        for mutation in (
            {"org": env.org_b, "status": "terminated"},
            {"org": None, "status": "terminated"},
            {
                "status": "terminated",
                "labels_override": {
                    TENANT_ORG_LABEL: env.org_a,
                    "organization_id": env.org_b,
                },
            },
        ):
            env.cp_clock.advance(minutes=5)
            env.harness.put_resource("sbx-1", **mutation)
            report = env.cp.reconcile(env.principal_a, backend)
            assert report["status"] == "partial_outage"
            assert report["updated"] == 0
            assert report["missing"] == 0
            assert report["unknown"] == 1
            assert report["orphans"] == 0
            rec = env.cp.get_sandbox(env.principal_a, sandbox_a.id)
            assert rec.status == "running"
            assert rec.terminated_at is None
            assert (
                env.cp.policy_summary(env.principal_a)["usage"][
                    "active_sandboxes"
                ]
                == 1
            )
    finally:
        env.cp.close()


@pytest.mark.parametrize("backend", ALL_BACKENDS)
def test_reconcile_provider_observation_fences_identity_scope(
    tmp_path: Path, backend: str
) -> None:
    env = _build_env(tmp_path, backend)
    try:
        sandbox_a = env.cp.create_sandbox(env.principal_a, backend, {})
        t1 = env.cp_clock.advance(minutes=10)
        env.harness.put_resource("sbx-1", org=env.org_a, status="terminated")
        obs = env.reconciler.get_resource(
            env.org_a, sandbox_a.provider_resource_id
        )
        assert obs is not None
        assert obs.status == "terminated"

        other_backend = "daytona" if backend != "daytona" else "modal"
        bad_cases = [
            # Wrong organization on observation.
            (env.org_a, replace(obs, organization_id=env.org_b)),
            # Wrong backend on observation.
            (env.org_a, replace(obs, backend=other_backend)),
            # Mismatched provider_resource_id.
            (
                env.org_a,
                replace(
                    obs,
                    provider_resource_id=env.harness.resource_id("other-res"),
                ),
            ),
            # Cross-tenant caller targeting org_a's sandbox_id.
            (env.org_b, replace(obs, organization_id=env.org_b)),
        ]
        for idx, (caller_org, bad_obs) in enumerate(bad_cases):
            applied = env.store.reconcile_provider_observation(
                caller_org,
                sandbox_a.id,
                backend=backend,
                observation=replace(
                    bad_obs,
                    observation_id=f"{bad_obs.observation_id}:fence-{idx}",
                ),
                customer_markup=Decimal("1.25"),
                now=t1,
            )
            assert applied is False

        record = env.cp.get_sandbox(env.principal_a, sandbox_a.id)
        assert record.status == "running"
        assert record.terminated_at is None
        assert record.last_provider_observed_at is None
    finally:
        env.cp.close()


# ---------------------------------------------------------------------------
# 4. Explicit uncertainty (all 5 backends)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("backend", ALL_BACKENDS)
def test_transient_errors_and_unknown_state_preserve_capacity_and_holds(
    tmp_path: Path, backend: str
) -> None:
    env = _build_env(tmp_path, backend)
    try:
        sandbox = env.cp.create_sandbox(env.principal_a, backend, {})
        env.harness.put_resource("sbx-1", org=env.org_a, status="running")

        env.cp_clock.advance(minutes=10)
        assert env.cp.reconcile(env.principal_a, backend)["updated"] == 1

        # (a) Transient list error -> partial_outage, unknown=1, stays running.
        env.cp_clock.advance(minutes=10)
        env.harness.set_list_error(_HttpError("unavailable", status_code=503))
        r_list_err = env.cp.reconcile(env.principal_a, backend)
        assert r_list_err["status"] == "partial_outage"
        assert r_list_err["unknown"] == 1
        assert r_list_err["updated"] == 0
        assert r_list_err["missing"] == 0
        assert (
            env.cp.get_sandbox(env.principal_a, sandbox.id).status == "running"
        )
        assert (
            env.cp.policy_summary(env.principal_a)["usage"]["active_sandboxes"]
            == 1
        )
        env.harness.set_list_error(None)

        # (b) Resource omitted from list + transient lookup error -> unknown.
        env.cp_clock.advance(minutes=10)
        env.harness.remove_resource("sbx-1")
        env.harness.set_get_error(TimeoutError("provider lookup timed out"))
        r_get_err = env.cp.reconcile(env.principal_a, backend)
        assert r_get_err["status"] == "partial_outage"
        assert r_get_err["unknown"] == 1
        assert r_get_err["updated"] == 0
        assert r_get_err["missing"] == 0
        assert (
            env.cp.get_sandbox(env.principal_a, sandbox.id).status == "running"
        )
        assert (
            env.cp.policy_summary(env.principal_a)["usage"]["active_sandboxes"]
            == 1
        )
        env.harness.set_get_error(None)

        # (c) Provider reports unrecognized raw state -> explicit unknown.
        env.cp_clock.advance(minutes=10)
        env.harness.put_resource("sbx-1", org=env.org_a, status="unknown")
        r_unknown = env.cp.reconcile(env.principal_a, backend)
        assert r_unknown["status"] == "partial_outage"
        assert r_unknown["unknown"] == 1
        assert r_unknown["updated"] == 0
        assert r_unknown["missing"] == 0
        assert (
            env.cp.get_sandbox(env.principal_a, sandbox.id).status == "running"
        )
        assert (
            env.cp.policy_summary(env.principal_a)["usage"]["active_sandboxes"]
            == 1
        )

        # (d) Uncertain termination hold is NOT released under unknown/transient
        # errors, and IS released once provider confirms terminal state.
        t_fail = env.cp_clock.advance(minutes=5)
        stopping = env.store.begin_termination(
            env.org_a, sandbox.id, timestamp=t_fail.isoformat()
        )
        env.store.fail_termination(
            sandbox.id,
            timestamp=t_fail.isoformat(),
            error={"reason": "opaque rpc failure"},
            expected_version=stopping.version,
        )
        assert env.store.resource_is_held(sandbox.id) is True

        env.cp_clock.advance(minutes=5)
        r_held_unknown = env.cp.reconcile(env.principal_a, backend)
        assert r_held_unknown["unknown"] == 1
        assert r_held_unknown["updated"] == 0
        assert env.store.resource_is_held(sandbox.id) is True
        assert (
            env.cp.policy_summary(env.principal_a)["usage"]["active_sandboxes"]
            == 1
        )

        t_done = env.cp_clock.advance(minutes=5)
        env.harness.put_resource("sbx-1", org=env.org_a, status="terminated")
        r_released = env.cp.reconcile(env.principal_a, backend)
        assert r_released["status"] == "ok"
        assert r_released["updated"] == 1
        assert env.store.resource_is_held(sandbox.id) is False
        assert (
            env.cp.policy_summary(env.principal_a)["usage"]["active_sandboxes"]
            == 0
        )
        assert (
            env.cp.get_sandbox(env.principal_a, sandbox.id).terminated_at
            == t_done.isoformat()
        )
    finally:
        env.cp.close()


# ---------------------------------------------------------------------------
# 5. normalize_observation() & lookup_resource() invariants (all 5 backends)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("backend", ALL_BACKENDS)
def test_normalize_observation_invariants_across_backends(backend: str) -> None:
    clock = _MutableClock(BASE_TIME)
    harness = _ProviderHarness(backend)
    bundle = build_provider_ops(
        [backend],
        client_factories={backend: lambda: harness.client},
        namespace=harness.namespace,
        now=clock,
    )
    rec = bundle.reconcilers[backend]
    org = "org-alpha"

    for status in (
        "provisioning",
        "running",
        "stopping",
        "terminated",
        "failed",
        "unknown",
    ):
        harness.put_resource(f"res-{status}", org=org, status=status)

    listed = rec.list_resources(org)
    assert len(listed) == 6
    for obs in listed:
        norm = normalize_observation(obs, now=BASE_TIME)
        assert norm is not None
        assert norm.backend == backend
        assert norm.organization_id == org
        assert norm.status in PROVIDER_STATUSES
        assert provider_timestamp(norm.observed_at) == BASE_TIME

    sample = listed[0]

    # Clock skew within 30s is clamped to now; skew > 30s is rejected.
    skew_ok = replace(
        sample, observed_at=(BASE_TIME + timedelta(seconds=25)).isoformat()
    )
    clamped = normalize_observation(skew_ok, now=BASE_TIME)
    assert clamped is not None
    assert clamped.observed_at == BASE_TIME.isoformat()

    skew_too_far = replace(
        sample, observed_at=(BASE_TIME + timedelta(seconds=31)).isoformat()
    )
    assert normalize_observation(skew_too_far, now=BASE_TIME) is None

    # Unknown observations strip provider_cost_usd.
    unknown_with_cost = replace(
        sample, status="unknown", provider_cost_usd=Decimal("3.14")
    )
    norm_unknown = normalize_observation(unknown_with_cost, now=BASE_TIME)
    assert norm_unknown is not None
    assert norm_unknown.provider_cost_usd is None

    # Malformed observations fail closed to None.
    malformed = [
        "not-an-observation",
        replace(sample, observed_at="2026-06-01T12:00:00"),  # naive
        replace(sample, observed_at="2026-06-01T12:00:00+25:00"),  # bad offset
        replace(sample, status="bogus"),
        replace(sample, observation_id=""),
        replace(sample, provider_resource_id=""),
        replace(sample, currency=""),
        replace(sample, provider_cost_usd=Decimal("-0.01")),
        replace(sample, provider_cost_usd=Decimal("NaN")),
        replace(sample, provider_cost_usd=Decimal("Infinity")),
    ]
    for bad in malformed:
        assert normalize_observation(bad, now=BASE_TIME) is None


@pytest.mark.parametrize("backend", ALL_BACKENDS)
def test_lookup_resource_invariants_across_backends(backend: str) -> None:
    clock = _MutableClock(BASE_TIME)
    harness = _ProviderHarness(backend)
    bundle = build_provider_ops(
        [backend],
        client_factories={backend: lambda: harness.client},
        namespace=harness.namespace,
        now=clock,
    )
    rec = bundle.reconcilers[backend]
    org = "org-alpha"
    observed_at = BASE_TIME.isoformat()

    owned_id = harness.put_resource("live-1", org=org, status="running")
    foreign_id = harness.put_resource(
        "foreign-1", org="org-beta", status="running"
    )
    unlabeled_id = harness.put_resource(
        "unlabeled-1", org=None, status="running"
    )
    conflict_id = harness.put_resource(
        "conflict-1",
        status="running",
        labels_override={
            TENANT_ORG_LABEL: org,
            "bespokelabs.ai/organization-id": "org-beta",
        },
    )
    missing_id = harness.resource_id("absent-1")

    live = normalize_observation(
        lookup_resource(
            rec,
            organization_id=org,
            backend=backend,
            provider_resource_id=owned_id,
            observed_at=observed_at,
        ),
        now=BASE_TIME,
    )
    assert live is not None
    assert live.status == "running"
    assert live.matches(org, backend)

    missing = normalize_observation(
        lookup_resource(
            rec,
            organization_id=org,
            backend=backend,
            provider_resource_id=missing_id,
            observed_at=observed_at,
        ),
        now=BASE_TIME,
    )
    assert missing is not None
    assert missing.status == "missing"

    for fenced_id in (foreign_id, unlabeled_id, conflict_id):
        fenced = normalize_observation(
            lookup_resource(
                rec,
                organization_id=org,
                backend=backend,
                provider_resource_id=fenced_id,
                observed_at=observed_at,
            ),
            now=BASE_TIME,
        )
        assert fenced is not None
        assert fenced.status == "unknown"

    # Transient & permission errors map to explicit unknown.
    for err in (
        TimeoutError("timed out"),
        ConnectionError("reset"),
        _HttpError("service unavailable", status_code=503),
        _HttpError("forbidden", status_code=403),
    ):
        harness.set_get_error(err)
        errored = normalize_observation(
            lookup_resource(
                rec,
                organization_id=org,
                backend=backend,
                provider_resource_id=owned_id,
                observed_at=observed_at,
            ),
            now=BASE_TIME,
        )
        assert errored is not None
        assert errored.status == "unknown"
    harness.set_get_error(None)


@pytest.mark.parametrize("backend", ALL_BACKENDS)
def test_lookup_resource_not_found_scope_fencing(backend: str) -> None:
    """lookup_resource only confirms missing on scope-matching FAILED NotFound."""
    org = "org-alpha"
    res_id = "sandboxes/pod-1" if backend == "kubernetes" else "res-1"
    pre_request_at = BASE_TIME.isoformat()

    class _RaisingReconciler:

        def __init__(self, exc: Exception) -> None:
            self._exc = exc

        def list_resources(
            self, organization_id: str
        ) -> list[ProviderObservation]:
            del organization_id
            return []

        def get_resource(
            self, organization_id: str, provider_resource_id: str
        ) -> ProviderObservation | None:
            del organization_id, provider_resource_id
            raise self._exc

    # Matching scope + FAILED outcome -> confirmed missing at pre_request_at.
    matching = lookup_resource(
        _RaisingReconciler(
            SandboxNotFoundError(
                "not found",
                backend=backend,
                outcome=ErrorOutcome.FAILED,
                context={
                    "organization_id": org,
                    "provider_resource_id": res_id,
                },
            )
        ),
        organization_id=org,
        backend=backend,
        provider_resource_id=res_id,
        observed_at=pre_request_at,
    )
    norm_matching = normalize_observation(matching, now=BASE_TIME)
    assert norm_matching is not None
    assert norm_matching.status == "missing"
    assert norm_matching.observed_at == pre_request_at

    # Contradictory org, resource ID, backend, or UNKNOWN outcome -> unknown.
    other_backend = "daytona" if backend != "daytona" else "modal"
    for bad_exc in (
        SandboxNotFoundError(
            "wrong org",
            backend=backend,
            outcome=ErrorOutcome.FAILED,
            context={
                "organization_id": "org-beta",
                "provider_resource_id": res_id,
            },
        ),
        SandboxNotFoundError(
            "wrong resource",
            backend=backend,
            outcome=ErrorOutcome.FAILED,
            context={
                "organization_id": org,
                "provider_resource_id": "other-id",
            },
        ),
        SandboxNotFoundError(
            "wrong backend",
            backend=other_backend,
            outcome=ErrorOutcome.FAILED,
            context={
                "organization_id": org,
                "provider_resource_id": res_id,
            },
        ),
        SandboxNotFoundError(
            "unknown outcome",
            backend=backend,
            outcome=ErrorOutcome.UNKNOWN,
            context={
                "organization_id": org,
                "provider_resource_id": res_id,
            },
        ),
    ):
        result = lookup_resource(
            _RaisingReconciler(bad_exc),
            organization_id=org,
            backend=backend,
            provider_resource_id=res_id,
            observed_at=pre_request_at,
        )
        norm = normalize_observation(result, now=BASE_TIME)
        assert norm is not None
        assert norm.status == "unknown"
        assert norm.observed_at == pre_request_at
