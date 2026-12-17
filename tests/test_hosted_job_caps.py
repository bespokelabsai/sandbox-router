"""Offline tests for per-organization hosted-job caps and spend reservations."""

from __future__ import annotations

import copy
import secrets
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from decimal import Decimal

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from bespokelabs.sandbox.authority.errors import JobCapExceededError
from bespokelabs.sandbox.authority.models import Principal
from bespokelabs.sandbox.control_plane.api import create_app
from bespokelabs.sandbox.control_plane.models import OrganizationPolicy
from bespokelabs.sandbox.control_plane.service import ControlPlane
from bespokelabs.sandbox.control_plane.store import SQLiteStore
from bespokelabs.sandbox.exceptions import ErrorOutcome, SandboxCreationError
from bespokelabs.sandbox.jobs.api import (
    HostedJobConfiguration,
    install_job_routes,
)
from bespokelabs.sandbox.jobs.app import create_job_app
from bespokelabs.sandbox.jobs.models import (
    ConfiguredJobBinding,
    HostedJob,
    JobBinding,
    JobObservation,
    JobPhase,
    ObservationConfidence,
    ProviderMissing,
)
from bespokelabs.sandbox.jobs.service import (
    HostedJobService,
    default_job_hourly_rate,
)
from bespokelabs.sandbox.jobs.store import HostedJobRepository, hosted_job_hmac
from bespokelabs.sandbox.types import JobSpec, JobState, JobStatus


class FakeJobAdapter:
    """In-memory HostedJobAdapter with controllable submit/observe/cancel."""

    def __init__(self, binding: JobBinding) -> None:
        self.binding = binding
        self.submits = 0
        self.cancels = 0
        self.jobs: dict[str, JobObservation] = {}
        self.submit_error: Exception | None = None
        self.lost_response = False
        self.lock = threading.Lock()

    def resource_name(self, binding: JobBinding, token: str) -> str:
        return f"projects/{binding.project}/locations/{binding.region}/jobs/{token}"

    def validate(self, spec: JobSpec, binding: JobBinding) -> None:
        del spec, binding

    def place(self, record: HostedJob, spec: JobSpec):
        del record, spec
        return None

    def submit(self, record: HostedJob, spec: JobSpec) -> str:
        del spec
        with self.lock:
            self.submits += 1
            if self.submit_error is not None:
                raise self.submit_error
            uid = secrets.token_hex(8)
            self.jobs[record.resource_name] = JobObservation(
                status=JobStatus(
                    job_id=record.resource_name,
                    state=JobState.RUNNING,
                ),
                uid=uid,
            )
            if self.lost_response:
                raise TimeoutError("lost response")
            return record.resource_name

    def observe(self, record: HostedJob) -> JobObservation:
        with self.lock:
            obs = self.jobs.get(record.resource_name)
            if obs is None:
                raise ProviderMissing()
            return copy.deepcopy(obs)

    def cancel(self, record: HostedJob) -> JobObservation:
        with self.lock:
            self.cancels += 1
            obs = self.jobs.get(record.resource_name)
            if obs is None:
                raise ProviderMissing()
            cancelled = JobObservation(
                status=JobStatus(
                    job_id=record.resource_name,
                    state=JobState.CANCELLED,
                    reason="cancelled",
                ),
                uid=obs.uid,
            )
            self.jobs[record.resource_name] = cancelled
            return copy.deepcopy(cancelled)

    def finish(
        self,
        record: HostedJob,
        state: JobState,
        *,
        started_at: datetime | None = None,
        finished_at: datetime | None = None,
        reason: str | None = None,
        exit_code: int | None = 0,
    ) -> None:
        with self.lock:
            obs = self.jobs[record.resource_name]
            self.jobs[record.resource_name] = JobObservation(
                status=JobStatus(
                    job_id=record.resource_name,
                    state=state,
                    exit_code=exit_code,
                    started_at=started_at,
                    finished_at=finished_at,
                    reason=reason,
                ),
                uid=obs.uid,
            )

    def drop(self, record: HostedJob) -> None:
        with self.lock:
            self.jobs.pop(record.resource_name, None)

    def logs(self, record: HostedJob, tail: int | None) -> str:
        del record, tail
        return ""


class Harness:

    def __init__(self, tmp_path, *, estimate_hourly_rate=None) -> None:
        self.path = tmp_path / "caps.sqlite"
        self.store = SQLiteStore(self.path, key_pepper="test-pepper")
        self.secret = b"k" * 32
        self.repo = HostedJobRepository(
            self.store.connect, hosted_job_hmac(self.secret)
        )
        self.org_a = self.store.create_organization("org-a")["id"]
        self.org_b = self.store.create_organization("org-b")["id"]
        self.key_a = self.store.issue_api_key(
            self.org_a, name="admin-a", scopes=frozenset({"*"})
        )
        self.key_b = self.store.issue_api_key(
            self.org_b, name="admin-b", scopes=frozenset({"*"})
        )
        self.principal_a = Principal(
            self.org_a, self.key_a.id, frozenset({"*"})
        )
        self.principal_b = Principal(
            self.org_b, self.key_b.id, frozenset({"*"})
        )
        self.binding = JobBinding(
            id="batch-default",
            version=1,
            backend="gcp_batch",
            account="acct-1",
            project="proj-1",
            region="us-central1",
        )
        self.adapter = FakeJobAdapter(self.binding)
        self.configured = ConfiguredJobBinding(
            binding=self.binding,
            organizations=frozenset({self.org_a, self.org_b}),
            adapter_factory=lambda: self.adapter,
        )
        self.now = datetime(
            2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc
        ).timestamp()
        self.estimate_hourly_rate = estimate_hourly_rate
        self.service = HostedJobService(
            self.repo,
            (self.configured,),
            clock=lambda: self.now,
            get_policy=self.store.get_policy,
            estimate_hourly_rate=estimate_hourly_rate,
        )
        self.control_plane = ControlPlane(self.store)
        self.config = HostedJobConfiguration(
            bindings=(self.configured,),
            submit_bindings={"batch-default": 1},
            hmac_secret=self.secret,
            admit=lambda p, b, s: True,
            estimate_hourly_rate=estimate_hourly_rate,
        )
        self.app = create_app(
            self.control_plane,
            hosted_job_configuration=self.config,
            job_repository=self.repo,
        )
        self.client = TestClient(self.app)

    def headers(self, key) -> dict[str, str]:
        return {"Authorization": f"Bearer {key.secret}"}

    def set_caps(self, org_id=None, **caps) -> OrganizationPolicy:
        principal = (
            self.principal_a
            if org_id is None or org_id == self.org_a
            else self.principal_b
        )
        return self.control_plane.set_policy(
            principal,
            max_concurrent_sandboxes=None,
            hourly_spend_limit_usd=None,
            daily_spend_limit_usd=None,
            allowed_backends=None,
            allowed_gpu_types=None,
            max_sandbox_lifetime_secs=None,
            **caps,
        )

    def submit_svc(
        self, key: str, *, principal=None, **spec_kwargs
    ) -> HostedJob:
        spec = JobSpec(command=["echo", "hi"], **spec_kwargs)
        return self.service.submit(
            principal or self.principal_a,
            spec,
            idempotency_key=key,
            binding_id="batch-default",
            binding_version=1,
        )

    def submit_http(self, key: str, *, api_key=None, spec=None):
        payload = {
            "binding_id": "batch-default",
            "spec": spec or {"command": ["echo", "hi"]},
        }
        headers = self.headers(api_key or self.key_a)
        headers["Idempotency-Key"] = key
        return self.client.post("/v1/jobs", json=payload, headers=headers)


def _flat_rate(usd_per_hour: str):
    rate = Decimal(usd_per_hour)
    return lambda binding, spec: rate


def test_organization_policy_positional_constructor_preserved():
    p = OrganizationPolicy(
        "org_1",
        2,
        "1.0",
        "5.0",
        ("local",),
        ("A100",),
        60,
        3,
        "2026-01-01",
        "k1",
        "required",
    )
    assert p.create_approval_mode == "required"
    assert p.max_concurrent_jobs is None
    assert p.max_concurrent_job_gpus is None
    assert p.max_job_spend_hourly_usd is None
    assert p.max_job_spend_daily_usd is None


def test_no_limits_configured_behaves_like_today(tmp_path):
    h = Harness(tmp_path)
    for i in range(4):
        resp = h.submit_http(
            f"k-{i}", spec={"command": ["echo"], "gpu": "A100:2"}
        )
        assert resp.status_code == 202


def test_concurrent_jobs_cap_and_429_payload(tmp_path):
    h = Harness(tmp_path)
    h.set_caps(max_concurrent_jobs=1)

    r1 = h.submit_http("k-1")
    assert r1.status_code == 202
    assert r1.json()["phase"] == "active"

    r2 = h.submit_http("k-2")
    assert r2.status_code == 429
    detail = r2.json()["detail"]
    assert detail["code"] == "job_concurrency_limit_exceeded"
    assert detail["policy"] == "max_concurrent_jobs"
    assert detail["current"] == 1
    assert detail["limit"] == 1
    assert detail["requested"] == 1
    assert detail["retryable"] is True
    assert h.adapter.submits == 1

    # Other organization is unaffected.
    r_other = h.submit_http("k-1", api_key=h.key_b)
    assert r_other.status_code == 202


def test_concurrent_gpu_cap_and_zero_allows_cpu(tmp_path):
    h = Harness(tmp_path)
    h.set_caps(max_concurrent_job_gpus=4)

    r1 = h.submit_http("g-1", spec={"command": ["echo"], "gpu": "A100:2"})
    assert r1.status_code == 202

    r2 = h.submit_http("g-2", spec={"command": ["echo"], "gpu": "A100:3"})
    assert r2.status_code == 429
    detail = r2.json()["detail"]
    assert detail["code"] == "job_gpu_limit_exceeded"
    assert detail["policy"] == "max_concurrent_job_gpus"
    assert detail["current"] == 2
    assert detail["limit"] == 4
    assert detail["requested"] == 3

    # Exact fit of remaining 2 GPUs succeeds.
    r3 = h.submit_http("g-3", spec={"command": ["echo"], "gpu": "A100:2"})
    assert r3.status_code == 202

    # Zero GPU cap blocks GPUs but still permits CPU-only jobs.
    h.set_caps(max_concurrent_job_gpus=0)
    assert h.submit_http("cpu-1", spec={"command": ["echo"]}).status_code == 202
    assert (
        h.submit_http(
            "gpu-0", spec={"command": ["echo"], "gpu": "T4"}
        ).status_code
        == 429
    )


def test_hourly_and_daily_spend_caps_and_windows(tmp_path):
    # $10/hr per task.
    h = Harness(tmp_path, estimate_hourly_rate=_flat_rate("10"))
    h.set_caps(
        max_job_spend_hourly_usd=Decimal("10"),
        max_job_spend_daily_usd=Decimal("15"),
    )
    # 1 hour job = $10 -> allowed.
    j1 = h.submit_svc("s-1", timeout_secs=3600)
    assert j1.phase is JobPhase.ACTIVE
    assert Decimal(j1.reserved_spend_usd) == Decimal("10")

    # Another 30-min job ($5) in same hour -> $15 > $10 hourly cap.
    with pytest.raises(JobCapExceededError) as exc_info:
        h.submit_svc("s-2", timeout_secs=1800)
    assert exc_info.value.code == "job_hourly_spend_limit_exceeded"
    assert exc_info.value.policy == "max_job_spend_hourly_usd"
    assert exc_info.value.status_code == 429

    # Advance 61 minutes (still same UTC day): hourly window resets, daily is still $10.
    h.now += 61 * 60
    # 1 hour job ($10) -> $10 <= $10 hourly, but $20 > $15 daily cap!
    with pytest.raises(JobCapExceededError) as exc_info:
        h.submit_svc("s-3", timeout_secs=3600)
    assert exc_info.value.code == "job_daily_spend_limit_exceeded"
    assert exc_info.value.policy == "max_job_spend_daily_usd"
    assert exc_info.value.status_code == 429

    # 30-min job ($5) fits in both hourly ($5 <= $10) and daily ($15 <= $15).
    j4 = h.submit_svc("s-4", timeout_secs=1800)
    assert j4.phase is JobPhase.ACTIVE

    # Advance to next UTC day: both windows reset.
    next_day = datetime.fromtimestamp(h.now, tz=timezone.utc).replace(
        hour=0, minute=5, second=0, microsecond=0
    ) + timedelta(days=1)
    h.now = next_day.timestamp()
    j5 = h.submit_svc("s-5", timeout_secs=3600)
    assert j5.phase is JobPhase.ACTIVE


def test_http_spend_cap_returns_429(tmp_path):
    h = Harness(tmp_path, estimate_hourly_rate=_flat_rate("10"))
    h.set_caps(max_job_spend_hourly_usd=Decimal("5"))
    resp = h.submit_http(
        "over-1", spec={"command": ["echo"], "timeout_secs": 3600}
    )
    assert resp.status_code == 429
    assert resp.json()["detail"]["code"] == "job_hourly_spend_limit_exceeded"


def test_unpriced_shape_fails_closed_when_spend_cap_set(tmp_path):
    # gcp_batch is not in bundled pricing.json, so default estimator returns None.
    h = Harness(tmp_path, estimate_hourly_rate=None)
    assert default_job_hourly_rate(h.binding, JobSpec(command=["echo"])) is None

    # With only concurrency cap, unpriced shape is allowed.
    h.set_caps(max_concurrent_jobs=5)
    assert h.submit_http("ok-1").status_code == 202

    # Once a spend cap is enabled, unpriced shape is refused with 422.
    h.set_caps(max_job_spend_hourly_usd=Decimal("100"))
    resp = h.submit_http("unpriced-1")
    assert resp.status_code == 422
    detail = resp.json()["detail"]
    assert detail["code"] == "job_shape_unpriced"
    assert detail["retryable"] is False

    # Replaying the already-accepted key succeeds even after spend cap is enabled.
    replay = h.submit_http("ok-1")
    assert replay.status_code == 202


def test_idempotent_replay_does_not_consume_second_slot(tmp_path):
    h = Harness(tmp_path, estimate_hourly_rate=_flat_rate("10"))
    h.set_caps(
        max_concurrent_jobs=1,
        max_concurrent_job_gpus=2,
        max_job_spend_hourly_usd=Decimal("10"),
    )
    spec = {"command": ["echo"], "gpu": "A100:2", "timeout_secs": 3600}
    r1 = h.submit_http("same-key", spec=spec)
    assert r1.status_code == 202

    # Replay succeeds even though org is at 1/1 jobs, 2/2 GPUs, $10/$10 spend.
    r2 = h.submit_http("same-key", spec=spec)
    assert r2.status_code == 202
    assert r2.json()["id"] == r1.json()["id"]
    assert h.adapter.submits == 1

    # Different key is rejected.
    r3 = h.submit_http("other-key", spec=spec)
    assert r3.status_code == 429


def test_concurrent_submit_race_only_one_passes_limit_1(tmp_path):
    h = Harness(tmp_path)
    h.set_caps(max_concurrent_jobs=1)
    n_threads = 10
    barrier = threading.Barrier(n_threads)

    def worker(idx: int):
        barrier.wait()
        try:
            job = h.submit_svc(f"race-{idx}")
            return ("ok", job.id)
        except JobCapExceededError as exc:
            return ("cap", exc.code)

    with ThreadPoolExecutor(max_workers=n_threads) as pool:
        results = list(pool.map(worker, range(n_threads)))

    ok = [r for r in results if r[0] == "ok"]
    caps = [r for r in results if r[0] == "cap"]
    assert len(ok) == 1
    assert len(caps) == n_threads - 1
    assert all(code == "job_concurrency_limit_exceeded" for _, code in caps)
    assert h.adapter.submits == 1


@pytest.mark.parametrize(
    "terminal_state", [JobState.SUCCEEDED, JobState.FAILED]
)
def test_release_on_terminal_success_and_failure(tmp_path, terminal_state):
    h = Harness(tmp_path, estimate_hourly_rate=_flat_rate("10"))
    h.set_caps(
        max_concurrent_jobs=1,
        max_concurrent_job_gpus=2,
        max_job_spend_hourly_usd=Decimal("10"),
    )

    j1 = h.submit_svc("t-1", gpu="A100:2", timeout_secs=3600)
    assert Decimal(j1.reserved_spend_usd) == Decimal("10")
    with pytest.raises(JobCapExceededError):
        h.submit_svc("t-2", gpu="A100:2", timeout_secs=3600)

    # Claim a valid observation lease so the duplicate call exercises the DB
    # terminal/version fence rather than returning early on a cleared lease.
    leased = h.repo.claim_observation(j1, h.now, 60.0)
    assert leased is not None
    assert leased.lease_until is not None and leased.lease_until > h.now

    t0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    t1 = t0 + timedelta(seconds=900)  # 15 min -> $2.50
    t2 = t0 + timedelta(seconds=3600)  # 60 min -> $10.00 (must not overwrite)
    first_applied = h.repo.complete_observation(
        leased,
        now=h.now,
        uid=leased.uid,
        state=terminal_state.value,
        result={
            "state": terminal_state.value,
            "exit_code": 0 if terminal_state is JobState.SUCCEEDED else 1,
            "reason": None,
            "started_at": t0.isoformat(),
            "finished_at": t1.isoformat(),
        },
    )
    assert first_applied is True

    # Retry with the same still-valid lease snapshot: rejected by DB fence.
    second_applied = h.repo.complete_observation(
        leased,
        now=h.now,
        uid=leased.uid,
        state=terminal_state.value,
        result={
            "state": terminal_state.value,
            "exit_code": 0 if terminal_state is JobState.SUCCEEDED else 1,
            "reason": None,
            "started_at": t0.isoformat(),
            "finished_at": t2.isoformat(),
        },
    )
    assert second_applied is False

    refreshed = h.repo.get(h.org_a, j1.id)
    assert refreshed.phase is JobPhase.TERMINAL
    assert refreshed.cap_released is True
    assert Decimal(refreshed.reserved_spend_usd) == Decimal("2.5")

    # New job succeeds using the released slot, GPUs, and remaining $7.50 budget.
    j2 = h.submit_svc("t-2", gpu="A100:2", timeout_secs=1800)
    assert j2.phase is JobPhase.ACTIVE


def test_release_on_cancel_active_and_pre_dispatch(tmp_path):
    h = Harness(tmp_path, estimate_hourly_rate=_flat_rate("10"))
    h.set_caps(max_concurrent_jobs=1, max_job_spend_hourly_usd=Decimal("10"))

    # Active cancel
    j1 = h.submit_svc("c-1", timeout_secs=3600)
    cancelled = h.service.cancel(h.principal_a, j1.id)
    assert cancelled.phase is JobPhase.TERMINAL
    assert cancelled.cap_released is True

    # Pre-dispatch cancel via repository directly
    h.set_caps(max_concurrent_jobs=1, max_job_spend_hourly_usd=Decimal("10"))
    from bespokelabs.sandbox.jobs.models import JobCapLimits, JobCapReservation

    reserved = h.repo.reserve(
        h.org_b,
        "pre-1",
        "fp-1",
        h.binding,
        "res-pre-1",
        "marker-1",
        caps=JobCapLimits(max_concurrent_jobs=1, max_job_spend_hourly_usd="10"),
        reservation=JobCapReservation(
            gpus=0, estimated_spend_usd="10", hourly_rate_usd="10"
        ),
        now=h.now,
    )
    assert reserved.phase is JobPhase.RESERVED
    pre_cancelled = h.repo.request_cancel(h.org_b, reserved.id)
    assert pre_cancelled.phase is JobPhase.TERMINAL
    assert pre_cancelled.cap_released is True
    assert pre_cancelled.reserved_spend_usd == "0"


def test_transient_missing_keeps_reservation_until_terminal(tmp_path):
    h = Harness(tmp_path, estimate_hourly_rate=_flat_rate("10"))
    h.set_caps(max_concurrent_jobs=1, max_job_spend_hourly_usd=Decimal("10"))

    j1 = h.submit_svc("lost-1", timeout_secs=3600)
    saved_obs = copy.deepcopy(h.adapter.jobs[j1.resource_name])
    with pytest.raises(JobCapExceededError):
        h.submit_svc("lost-2", timeout_secs=3600)

    # Transient ProviderMissing must NOT release the reservation or zero spend.
    h.adapter.drop(j1)
    h.now += 120
    sweep = h.service.sweep_once(stale_after_secs=60)
    assert sweep["claimed"] == 1

    refreshed = h.repo.get(h.org_a, j1.id)
    assert refreshed.confidence is ObservationConfidence.MISSING
    assert refreshed.cap_released is False
    assert Decimal(refreshed.reserved_spend_usd) == Decimal("10")

    # Cap still blocks a second job so a re-appearing job cannot exceed the cap.
    with pytest.raises(JobCapExceededError):
        h.submit_svc("lost-2", timeout_secs=3600)

    # Job re-appears and finishes -> now the reservation is released.
    h.adapter.jobs[j1.resource_name] = saved_obs
    t0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    h.adapter.finish(
        j1,
        JobState.SUCCEEDED,
        started_at=t0,
        finished_at=t0 + timedelta(seconds=1800),
    )
    h.now += 120
    h.service.sweep_once(stale_after_secs=60)
    done = h.repo.get(h.org_a, j1.id)
    assert done.phase is JobPhase.TERMINAL
    assert done.cap_released is True
    assert Decimal(done.reserved_spend_usd) == Decimal("5")

    j2 = h.submit_svc("lost-2", timeout_secs=1800)
    assert j2.phase is JobPhase.ACTIVE


def test_proven_submit_failure_releases_and_ambiguous_keeps_reservation(
    tmp_path,
):
    h = Harness(tmp_path, estimate_hourly_rate=_flat_rate("10"))
    h.set_caps(max_concurrent_jobs=1, max_job_spend_hourly_usd=Decimal("10"))

    # Proven non-creation (ErrorOutcome.FAILED) releases reservation immediately.
    h.adapter.submit_error = SandboxCreationError(
        "rejected", outcome=ErrorOutcome.FAILED
    )
    failed = h.submit_svc("fail-proven", timeout_secs=3600)
    assert failed.phase is JobPhase.UNCERTAIN
    assert failed.confidence is ObservationConfidence.MISSING
    assert failed.cap_released is True
    assert failed.reserved_spend_usd == "0"

    # Ambiguous failure (RuntimeError / unknown outcome) keeps reservation.
    h.adapter.submit_error = RuntimeError("network reset")
    ambiguous = h.submit_svc("fail-ambiguous", timeout_secs=3600)
    assert ambiguous.phase is JobPhase.UNCERTAIN
    assert ambiguous.cap_released is False
    assert Decimal(ambiguous.reserved_spend_usd) == Decimal("10")
    with pytest.raises(JobCapExceededError):
        h.submit_svc("blocked-1", timeout_secs=3600)

    # On org_b, lost_response where job IS created keeps reservation as ACTIVE.
    h.set_caps(
        h.org_b, max_concurrent_jobs=1, max_job_spend_hourly_usd=Decimal("10")
    )
    h.adapter.submit_error = None
    h.adapter.lost_response = True
    adopted = h.submit_svc(
        "adopt-1", principal=h.principal_b, timeout_secs=3600
    )
    assert adopted.phase is JobPhase.ACTIVE
    assert adopted.cap_released is False
    h.adapter.lost_response = False
    with pytest.raises(JobCapExceededError):
        h.submit_svc("blocked-b", principal=h.principal_b, timeout_secs=3600)


def test_actual_runtime_spend_reconciliation(tmp_path):
    # $12/hr per task, 2 tasks -> $24/hr total.
    h = Harness(tmp_path, estimate_hourly_rate=_flat_rate("12"))
    h.set_caps(max_job_spend_hourly_usd=Decimal("24"))

    j1 = h.submit_svc(
        "rec-1",
        timeout_secs=3600,
        backend_options={"task_count": 2},
    )
    assert Decimal(j1.reserved_spend_usd) == Decimal("24")

    # Ran for 15 minutes (900s) -> $24 * 900 / 3600 = $6 actual.
    t0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    t1 = t0 + timedelta(seconds=900)
    h.adapter.finish(j1, JobState.SUCCEEDED, started_at=t0, finished_at=t1)
    done = h.service.get(h.principal_a, j1.id)
    assert Decimal(done.reserved_spend_usd) == Decimal("6")

    # Remaining hourly budget is $18 -> a $12 (1 task, 1 hr) job fits!
    j2 = h.submit_svc("rec-2", timeout_secs=3600)
    assert j2.phase is JobPhase.ACTIVE

    # Remaining hourly budget is $6 -> another $12 job is rejected.
    with pytest.raises(JobCapExceededError):
        h.submit_svc("rec-3", timeout_secs=3600)


def test_policy_api_preserves_omitted_fields_and_clears_explicit_null(tmp_path):
    h = Harness(tmp_path)
    headers = h.headers(h.key_a)

    r1 = h.client.put(
        "/v1/policies/current",
        headers=headers,
        json={
            "create_approval_mode": "accepted",
            "max_concurrent_jobs": 5,
            "max_concurrent_job_gpus": 8,
            "max_job_spend_hourly_usd": "25.50",
            "max_job_spend_daily_usd": "100.00",
        },
    )
    assert r1.status_code == 200
    body = r1.json()
    assert body["create_approval_mode"] == "accepted"
    assert body["max_concurrent_jobs"] == 5
    assert body["max_concurrent_job_gpus"] == 8
    assert body["max_job_spend_hourly_usd"] == "25.50"
    assert body["max_job_spend_daily_usd"] == "100.00"

    # Update only max_concurrent_sandboxes -> all omitted cap fields & approval mode preserved!
    r2 = h.client.put(
        "/v1/policies/current",
        headers=headers,
        json={"max_concurrent_sandboxes": 10},
    )
    assert r2.status_code == 200
    body2 = r2.json()
    assert body2["max_concurrent_sandboxes"] == 10
    assert body2["create_approval_mode"] == "accepted"
    assert body2["max_concurrent_jobs"] == 5
    assert body2["max_concurrent_job_gpus"] == 8
    assert body2["max_job_spend_hourly_usd"] == "25.50"
    assert body2["max_job_spend_daily_usd"] == "100.00"

    # Explicit null clears only the specified cap field.
    r3 = h.client.put(
        "/v1/policies/current",
        headers=headers,
        json={"max_concurrent_jobs": None},
    )
    assert r3.status_code == 200
    body3 = r3.json()
    assert body3["max_concurrent_jobs"] is None
    assert body3["max_concurrent_job_gpus"] == 8
    assert body3["create_approval_mode"] == "accepted"


def test_jobs_only_app_enforces_caps_from_authority_policy(tmp_path):
    h = Harness(tmp_path)
    h.set_caps(max_concurrent_jobs=1)
    job_app = create_job_app(
        authority=h.store,
        repository=h.repo,
        configuration=h.config,
    )
    client = TestClient(job_app)
    headers = h.headers(h.key_a)
    r1 = client.post(
        "/v1/jobs",
        json={"binding_id": "batch-default", "spec": {"command": ["echo"]}},
        headers={**headers, "Idempotency-Key": "ja-1"},
    )
    assert r1.status_code == 202
    r2 = client.post(
        "/v1/jobs",
        json={"binding_id": "batch-default", "spec": {"command": ["echo"]}},
        headers={**headers, "Idempotency-Key": "ja-2"},
    )
    assert r2.status_code == 429
    assert r2.json()["detail"]["code"] == "job_concurrency_limit_exceeded"


def test_legacy_repository_without_cap_kwargs_still_works(tmp_path):
    binding = JobBinding(
        id="b",
        version=1,
        backend="gcp_batch",
        account="a",
        project="p",
        region="r",
    )
    adapter = FakeJobAdapter(binding)
    configured = ConfiguredJobBinding(
        binding=binding,
        organizations=frozenset({"org-1"}),
        adapter_factory=lambda: adapter,
    )
    saved: dict[str, HostedJob] = {}

    class LegacyRepo:

        def digest(self, domain, value):
            return hosted_job_hmac(b"x" * 32)(f"{domain}:{value}".encode())

        def reserve(
            self,
            organization_id,
            key,
            fingerprint,
            binding,
            resource_name,
            marker,
            *,
            owner_ref=None,
            approval_id=None,
            labels=None,
        ):
            job = HostedJob(
                id="hjob_legacy",
                organization_id=organization_id,
                binding=binding,
                resource_name=resource_name,
                ownership_marker=marker,
                phase=JobPhase.RESERVED,
                version=1,
                fingerprint=fingerprint,
                owner_ref=owner_ref,
                approval_id=approval_id,
                labels=labels or {},
            )
            saved[job.id] = job
            return job

        def get(self, organization_id, job_id):
            del organization_id
            return saved[job_id]

        def start_dispatch(
            self, record, now, duration, placement=None, deadline=None
        ):
            del now, duration, placement, deadline
            saved[record.id] = HostedJob(
                id=record.id,
                organization_id=record.organization_id,
                binding=record.binding,
                resource_name=record.resource_name,
                ownership_marker=record.ownership_marker,
                phase=JobPhase.SUBMITTING,
                version=2,
                fingerprint=record.fingerprint,
            )
            return True

        def claim_observation(self, record, now, duration):
            del record, now, duration
            return None

    svc = HostedJobService(LegacyRepo(), (configured,))
    job = svc.submit(
        Principal("org-1", "k1", frozenset({"*"})),
        JobSpec(command=["echo"], gpu="A100:1"),
        idempotency_key="leg-1",
        binding_id="b",
        binding_version=1,
    )
    assert job.id == "hjob_legacy"


def test_kubernetes_bundled_zero_rate_fails_closed_when_spend_cap_set(tmp_path):
    k8s_binding = JobBinding(
        id="k8s-default",
        version=1,
        backend="kubernetes",
        account="cluster-1",
        namespace="default",
    )
    local_binding = JobBinding(
        id="local-default", version=1, backend="local", account="host"
    )
    spec = JobSpec(command=["echo"], cpu=2, memory_mb=2048, timeout_secs=3600)
    assert default_job_hourly_rate(k8s_binding, spec) is None
    assert default_job_hourly_rate(local_binding, spec) == Decimal("0")

    h = Harness(tmp_path, estimate_hourly_rate=None)
    h.set_caps(max_job_spend_hourly_usd=Decimal("10"))
    k8s_adapter = FakeJobAdapter(k8s_binding)
    k8s_cfg = ConfiguredJobBinding(
        binding=k8s_binding,
        organizations=frozenset({h.org_a}),
        adapter_factory=lambda: k8s_adapter,
    )
    svc = HostedJobService(
        h.repo, (k8s_cfg,), get_policy=h.store.get_policy, clock=lambda: h.now
    )
    with pytest.raises(JobCapExceededError) as exc_info:
        svc.submit(
            h.principal_a,
            spec,
            idempotency_key="k8s-1",
            binding_id="k8s-default",
            binding_version=1,
        )
    assert exc_info.value.code == "job_shape_unpriced"
    assert exc_info.value.status_code == 422

    # Explicit host-provided estimator overrides bundled placeholder.
    svc_priced = HostedJobService(
        h.repo,
        (k8s_cfg,),
        get_policy=h.store.get_policy,
        estimate_hourly_rate=_flat_rate("2"),
        clock=lambda: h.now,
    )
    job = svc_priced.submit(
        h.principal_a,
        spec,
        idempotency_key="k8s-1",
        binding_id="k8s-default",
        binding_version=1,
    )
    assert job.phase is JobPhase.ACTIVE
    assert Decimal(job.reserved_spend_usd) == Decimal("2")


def test_direct_install_job_routes_maps_cap_errors_without_shared_handlers(
    tmp_path,
):
    h = Harness(tmp_path, estimate_hourly_rate=None)
    h.set_caps(max_concurrent_jobs=1)
    bare_app = FastAPI()

    def auth(authorization, scope):
        del authorization, scope
        return h.principal_a

    install_job_routes(bare_app, h.store, h.config, auth)
    client = TestClient(bare_app)

    r1 = client.post(
        "/v1/jobs",
        json={"binding_id": "batch-default", "spec": {"command": ["echo"]}},
        headers={"Idempotency-Key": "bare-1"},
    )
    assert r1.status_code == 202
    r2 = client.post(
        "/v1/jobs",
        json={"binding_id": "batch-default", "spec": {"command": ["echo"]}},
        headers={"Idempotency-Key": "bare-2"},
    )
    assert r2.status_code == 429
    assert r2.json()["detail"]["code"] == "job_concurrency_limit_exceeded"

    # Unpriced shape with spend cap returns 422 directly too.
    h.set_caps(max_concurrent_jobs=5, max_job_spend_hourly_usd=Decimal("10"))
    r3 = client.post(
        "/v1/jobs",
        json={"binding_id": "batch-default", "spec": {"command": ["echo"]}},
        headers={"Idempotency-Key": "bare-3"},
    )
    assert r3.status_code == 422
    assert r3.json()["detail"]["code"] == "job_shape_unpriced"


def test_pre_migration_active_job_counts_conservatively_toward_gpu_cap(
    tmp_path,
):
    h = Harness(tmp_path)
    j1 = h.submit_svc("legacy-active")
    assert j1.phase is JobPhase.ACTIVE

    # Simulate pre-v8 schema by dropping the v8 columns/index and journal row.
    with sqlite3.connect(h.path) as conn:
        conn.execute("DROP INDEX hosted_jobs_org_active_caps")
        for col in (
            "reserved_gpus",
            "reserved_spend_usd",
            "hourly_rate_usd",
            "cap_released",
        ):
            conn.execute(f"ALTER TABLE hosted_jobs DROP COLUMN {col}")
        conn.execute(
            "DELETE FROM hosted_jobs_schema_migrations WHERE version = 8"
        )

    migrated_repo = HostedJobRepository(
        h.store.connect, hosted_job_hmac(h.secret)
    )
    with sqlite3.connect(h.path) as conn:
        raw_gpus = conn.execute(
            "SELECT reserved_gpus FROM hosted_jobs WHERE id = ?", (j1.id,)
        ).fetchone()[0]
    assert raw_gpus is None

    h.set_caps(max_concurrent_job_gpus=1)
    svc = HostedJobService(
        migrated_repo,
        (h.configured,),
        clock=lambda: h.now,
        get_policy=h.store.get_policy,
    )
    # Pre-migration active row conservatively counts as 1 GPU -> blocks 1-GPU job.
    with pytest.raises(JobCapExceededError) as exc_info:
        svc.submit(
            h.principal_a,
            JobSpec(command=["echo"], gpu="T4"),
            idempotency_key="gpu-after-mig",
            binding_id="batch-default",
            binding_version=1,
        )
    assert exc_info.value.code == "job_gpu_limit_exceeded"
    assert exc_info.value.current == 1

    # Newly created CPU-only job gets reserved_gpus=0 (allowed).
    cpu_job = svc.submit(
        h.principal_a,
        JobSpec(command=["echo"]),
        idempotency_key="cpu-after-mig",
        binding_id="batch-default",
        binding_version=1,
    )
    with sqlite3.connect(h.path) as conn:
        cpu_raw = conn.execute(
            "SELECT reserved_gpus FROM hosted_jobs WHERE id = ?", (cpu_job.id,)
        ).fetchone()[0]
    assert cpu_raw == 0


def test_policy_count_rejects_int32_overflow(tmp_path):
    h = Harness(tmp_path)
    resp = h.client.put(
        "/v1/policies/current",
        headers=h.headers(h.key_a),
        json={"max_concurrent_jobs": 2_147_483_648},
    )
    assert resp.status_code == 422
    with pytest.raises(ValueError, match="2147483647"):
        h.set_caps(max_concurrent_job_gpus=2_147_483_648)
