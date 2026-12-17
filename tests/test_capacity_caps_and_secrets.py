"""Tests for multi-account capacity caps (429 vs 503) and ephemeral job secrets."""

from __future__ import annotations

import json
import logging
import sqlite3
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from bespokelabs.sandbox.backends.gcp_batch import GcpBatchClient
from bespokelabs.sandbox.common.http import install_exception_handlers
from bespokelabs.sandbox.control_plane import (
    AccountCandidate,
    ControlPlane,
    SQLiteStore,
)
from bespokelabs.sandbox.control_plane.api import create_app
from bespokelabs.sandbox.exceptions import (
    ErrorCode,
    ErrorOutcome,
    SandboxCreationError,
)
from bespokelabs.sandbox.jobs import (
    GCPSecretManagerStore,
    HostedJobService,
    InMemorySecretStore,
)
from bespokelabs.sandbox.jobs.api import (
    HostedJobConfiguration,
    _Submission,
    install_job_routes,
)
from bespokelabs.sandbox.jobs.models import (
    ConfiguredJobBinding,
    HostedJob,
    JobBinding,
    JobObservation,
)
from bespokelabs.sandbox.jobs.secrets import MAX_EPHEMERAL_SECRET_BYTES
from bespokelabs.sandbox.jobs.store import HostedJobRepository, hosted_job_hmac
from bespokelabs.sandbox.types import (
    BackendCapabilities,
    JobSpec,
    JobState,
    JobStatus,
)


class _FakeRuntime:
    """Minimal sandbox runtime double for ControlPlane capacity tests."""

    def __init__(self, backend: str, kwargs: dict[str, Any]) -> None:
        self.backend = backend
        self.kwargs = kwargs
        self.provider_resource_id = f"prov-{backend}-{id(self)}"
        self.destroyed = False

    def estimate_compute_cost(self, seconds: int) -> float:
        del seconds
        return 0.0

    def destroy(self) -> None:
        self.destroyed = True


class _RecordingFactory:

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def __call__(self, backend: str, **kwargs: Any) -> _FakeRuntime:
        self.calls.append((backend, dict(kwargs)))
        return _FakeRuntime(backend, kwargs)


def _make_cp(
    db_path: Path,
    *,
    accounts: list[AccountCandidate] | None = None,
    max_total: int | None = None,
    org_allowed_accounts: dict[str, list[str]] | None = None,
    allowed_backends: tuple[str, ...] = ("modal", "daytona"),
    destroy_on_close: bool = False,
) -> tuple[ControlPlane, _RecordingFactory]:
    store = SQLiteStore(db_path, key_pepper="test-pepper-capacity")
    factory = _RecordingFactory()
    cp = ControlPlane(
        store=store,
        sandbox_factory=factory,  # type: ignore[arg-type]
        allowed_backends=allowed_backends,
        supervision_interval_secs=0,
        resource_sampling_interval_secs=0,
        destroy_on_close=destroy_on_close,
        accounts=accounts,
        max_total_concurrent_sandboxes=max_total,
        org_allowed_accounts=org_allowed_accounts,
    )
    return cp, factory


def test_two_accounts_overflow_and_503_when_full(tmp_path: Path) -> None:
    db = tmp_path / "cap.db"
    accounts = [
        AccountCandidate(
            name="modal-prod-1",
            backend="modal",
            max_concurrent_sandboxes=1,
            priority=10,
            credentials={"token_id": "tok-1-secret"},
        ),
        AccountCandidate(
            name="modal-prod-2",
            backend="modal",
            max_concurrent_sandboxes=1,
            priority=5,
            credentials={"token_id": "tok-2-secret"},
        ),
    ]
    cp, factory = _make_cp(db, accounts=accounts, allowed_backends=("modal",))
    _, key = cp.bootstrap_organization("org-a")
    headers = {"Authorization": f"Bearer {key.secret}"}

    with TestClient(create_app(cp)) as client:
        r1 = client.post("/v1/sandboxes", headers=headers, json={})
        assert r1.status_code == 201
        assert r1.json()["account"] == "modal-prod-1"
        assert "tok-1-secret" not in r1.text
        assert factory.calls[0][1]["token_id"] == "tok-1-secret"

        # Second overflows to modal-prod-2 (caller never names an account).
        r2 = client.post(
            "/v1/sandboxes", headers=headers, json={"backend": "modal"}
        )
        assert r2.status_code == 201
        assert r2.json()["account"] == "modal-prod-2"
        assert factory.calls[1][1]["token_id"] == "tok-2-secret"

        # Third gets 503 no_backend_capacity.
        r3 = client.post("/v1/sandboxes", headers=headers, json={})
        assert r3.status_code == 503
        detail = r3.json()["detail"]
        assert detail["code"] == "no_backend_capacity"
        assert detail["retryable"] is True
        assert detail["rejected"] == {
            "modal-prod-1": "at_capacity",
            "modal-prod-2": "at_capacity",
        }

    # Credentials must never be persisted to SQLite.
    raw_db = db.read_bytes()
    assert b"tok-1-secret" not in raw_db
    assert b"tok-2-secret" not in raw_db


def test_service_wide_cap_returns_503(tmp_path: Path) -> None:
    db = tmp_path / "total.db"
    accounts = [
        AccountCandidate(
            name="modal-1", backend="modal", max_concurrent_sandboxes=5
        ),
        AccountCandidate(
            name="modal-2", backend="modal", max_concurrent_sandboxes=5
        ),
    ]
    cp, _ = _make_cp(
        db, accounts=accounts, max_total=1, allowed_backends=("modal",)
    )
    _, key_a = cp.bootstrap_organization("org-a")
    _, key_b = cp.bootstrap_organization("org-b")

    with TestClient(create_app(cp)) as client:
        ok = client.post(
            "/v1/sandboxes",
            headers={"Authorization": f"Bearer {key_a.secret}"},
            json={},
        )
        assert ok.status_code == 201

        full = client.post(
            "/v1/sandboxes",
            headers={"Authorization": f"Bearer {key_b.secret}"},
            json={},
        )
        assert full.status_code == 503
        assert full.json()["detail"]["code"] == "no_backend_capacity"
        assert full.json()["detail"]["limit"] == 1
        assert full.json()["detail"]["current"] == 1


def test_org_limit_returns_429_distinct_from_503(tmp_path: Path) -> None:
    db = tmp_path / "org429.db"
    accounts = [
        AccountCandidate(
            name="modal-1", backend="modal", max_concurrent_sandboxes=1
        ),
    ]
    cp, _ = _make_cp(db, accounts=accounts, allowed_backends=("modal",))
    _, key = cp.bootstrap_organization("org-a")
    headers = {"Authorization": f"Bearer {key.secret}"}

    with TestClient(create_app(cp)) as client:
        pol = client.put(
            "/v1/policies/current",
            headers=headers,
            json={"max_concurrent_sandboxes": 1},
        )
        assert pol.status_code == 200

        r1 = client.post("/v1/sandboxes", headers=headers, json={})
        assert r1.status_code == 201

        # Both org limit (1) and account cap (1) are reached; org gets 429.
        r2 = client.post("/v1/sandboxes", headers=headers, json={})
        assert r2.status_code == 429
        detail = r2.json()["detail"]
        assert detail["code"] == "org_concurrency_limit_exceeded"
        assert detail["policy"] == "max_concurrent_sandboxes"
        assert detail["retryable"] is True


def test_per_org_allowed_accounts(tmp_path: Path) -> None:
    db = tmp_path / "allow.db"
    accounts = [
        AccountCandidate(name="modal-1", backend="modal", priority=100),
        AccountCandidate(name="modal-2", backend="modal", priority=1),
    ]
    cp, _ = _make_cp(db, accounts=accounts, allowed_backends=("modal",))
    org_a, key_a = cp.bootstrap_organization("org-a")
    cp.set_org_allowed_accounts(org_a["id"], ["modal-2"])

    with TestClient(create_app(cp)) as client:
        resp = client.post(
            "/v1/sandboxes",
            headers={"Authorization": f"Bearer {key_a.secret}"},
            json={},
        )
        assert resp.status_code == 201
        assert resp.json()["account"] == "modal-2"


def test_counts_rebuilt_across_restart(tmp_path: Path) -> None:
    db = tmp_path / "restart.db"
    accounts = [
        AccountCandidate(
            name="modal-1",
            backend="modal",
            max_concurrent_sandboxes=1,
            priority=10,
        ),
        AccountCandidate(
            name="modal-2",
            backend="modal",
            max_concurrent_sandboxes=1,
            priority=5,
        ),
    ]
    cp1, _ = _make_cp(db, accounts=accounts, allowed_backends=("modal",))
    _, key = cp1.bootstrap_organization("org-a")
    headers = {"Authorization": f"Bearer {key.secret}"}
    with TestClient(create_app(cp1)) as client1:
        r1 = client1.post("/v1/sandboxes", headers=headers, json={})
        assert r1.status_code == 201
        assert r1.json()["account"] == "modal-1"

    # Simulate restart: brand-new ControlPlane against the same SQLite DB.
    cp2, _ = _make_cp(db, accounts=accounts, allowed_backends=("modal",))
    with TestClient(create_app(cp2)) as client2:
        r2 = client2.post("/v1/sandboxes", headers=headers, json={})
        assert r2.status_code == 201
        assert r2.json()["account"] == "modal-2"

        r3 = client2.post("/v1/sandboxes", headers=headers, json={})
        assert r3.status_code == 503
        assert r3.json()["detail"]["code"] == "no_backend_capacity"


def test_provider_remaining_capacity_hook_and_unhealthy(tmp_path: Path) -> None:
    db = tmp_path / "hook.db"
    remaining = {"modal-1": 0, "modal-2": 2}
    accounts = [
        AccountCandidate(
            name="modal-1",
            backend="modal",
            priority=10,
            remaining_capacity=lambda: remaining["modal-1"],
        ),
        AccountCandidate(
            name="modal-2",
            backend="modal",
            priority=5,
            remaining_capacity=lambda: remaining["modal-2"],
        ),
        AccountCandidate(
            name="modal-bad",
            backend="modal",
            priority=20,
            healthy=False,
        ),
    ]
    cp, _ = _make_cp(db, accounts=accounts, allowed_backends=("modal",))
    _, key = cp.bootstrap_organization("org-a")
    headers = {"Authorization": f"Bearer {key.secret}"}

    with TestClient(create_app(cp)) as client:
        r1 = client.post("/v1/sandboxes", headers=headers, json={})
        assert r1.status_code == 201
        assert r1.json()["account"] == "modal-2"

        remaining["modal-2"] = 0
        r2 = client.post("/v1/sandboxes", headers=headers, json={})
        assert r2.status_code == 503
        assert r2.json()["detail"]["code"] == "no_backend_capacity"


# ---------------------------------------------------------------------------
# Per-job short-lived ephemeral secrets
# ---------------------------------------------------------------------------


class _FakeJobAdapter:

    def __init__(self, *, supports_secret: bool = True) -> None:
        self.supports_ephemeral_job_secret = supports_secret
        self.submitted_specs: list[tuple[str, JobSpec]] = []
        self.states: dict[str, JobState] = {}
        self.fail_submit: Exception | None = None

    def resource_name(self, binding: JobBinding, token: str) -> str:
        return f"projects/{binding.project}/locations/{binding.region}/jobs/{token}"

    def validate(self, spec: JobSpec, binding: JobBinding) -> None:
        del spec, binding

    def place(self, record: HostedJob, spec: JobSpec) -> None:
        del record, spec
        return None

    def submit(self, record: HostedJob, spec: JobSpec) -> str:
        if self.fail_submit is not None:
            raise self.fail_submit
        self.submitted_specs.append((record.id, spec))
        self.states[record.resource_name] = JobState.RUNNING
        return record.resource_name

    def observe(self, record: HostedJob) -> JobObservation:
        state = self.states.get(record.resource_name, JobState.RUNNING)
        return JobObservation(
            status=JobStatus(job_id=record.resource_name, state=state),
            uid=f"uid-{record.id}",
        )

    def cancel(self, record: HostedJob) -> JobObservation:
        self.states[record.resource_name] = JobState.CANCELLED
        return self.observe(record)

    def logs(self, record: HostedJob, tail: int | None) -> str:
        del record, tail
        return ""


def _make_jobs_app(
    tmp_path: Path,
    *,
    supports_secret: bool = True,
    secret_store: InMemorySecretStore | None = None,
    reader_identity: (
        str | None
    ) = "serviceAccount:runner@proj.iam.gserviceaccount.com",
    job_lifetime: Any = None,
) -> tuple[
    TestClient,
    dict[str, str],
    _FakeJobAdapter,
    HostedJobService,
    Path,
]:
    db = tmp_path / "jobs.db"
    store = SQLiteStore(db, key_pepper="jobs-pepper-123")
    cp = ControlPlane(
        store=store,
        supervision_interval_secs=0,
        resource_sampling_interval_secs=0,
        destroy_on_close=False,
    )
    org, issued = cp.bootstrap_organization("job-org")
    binding = JobBinding(
        id="b1",
        version=1,
        backend="gcp_batch",
        account="acct-1",
        project="demo-proj",
        region="us-central1",
    )
    adapter = _FakeJobAdapter(supports_secret=supports_secret)
    configured = ConfiguredJobBinding(
        binding=binding,
        organizations=frozenset({org["id"]}),
        adapter_factory=lambda: adapter,
        reader_identity=reader_identity,
    )
    hmac_secret = b"k" * 32
    repo = HostedJobRepository(store.connect, hosted_job_hmac(hmac_secret))
    cfg = HostedJobConfiguration(
        bindings=(configured,),
        submit_bindings={"b1": 1},
        hmac_secret=hmac_secret,
        admit=lambda principal, b, spec: True,
        job_lifetime=job_lifetime,
        secret_store=secret_store,
        secret_prefix="test-job-sec-",
    )
    app = FastAPI()
    install_exception_handlers(app)

    def auth(header: str | None, scope: str) -> Any:
        assert header == f"Bearer {issued.secret}"
        return cp.authenticate(issued.secret, scope)

    svc = install_job_routes(
        app, None, cfg, auth, repository=repo, audit=store.record_audit
    )
    return (
        TestClient(app),
        {"Authorization": f"Bearer {issued.secret}"},
        adapter,
        svc,
        db,
    )


def test_ephemeral_secret_never_leaks_and_cleans_up(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    secret_val = "SUPER_SECRET_TOKEN_XYZ_987654321"
    secret_store = InMemorySecretStore()
    client, headers, adapter, svc, db = _make_jobs_app(
        tmp_path, secret_store=secret_store
    )

    assert GcpBatchClient.capabilities.ephemeral_job_secret is True
    assert BackendCapabilities().ephemeral_job_secret is False

    # repr() of _Submission must not include secret value.
    sub_model = _Submission(
        binding_id="b1",
        spec={"command": ["echo", "hi"]},
        ephemeral_secret={"API_TOKEN": secret_val},
    )
    assert secret_val not in repr(sub_model)

    caplog.set_level(logging.DEBUG)
    resp = client.post(
        "/v1/jobs",
        headers={**headers, "Idempotency-Key": "k-success"},
        json={
            "binding_id": "b1",
            "spec": {"command": ["echo", "hi"]},
            "ephemeral_secret": {"API_TOKEN": secret_val},
        },
    )
    assert resp.status_code == 202
    job_id = resp.json()["id"]
    assert secret_val not in resp.text

    # Secret stored with reader identity; repr hides value.
    refs = secret_store.list_secrets("test-job-sec-")
    assert len(refs) == 1
    ref = refs[0]
    assert json.loads(secret_store.get_secret(ref) or "") == {
        "API_TOKEN": secret_val
    }
    assert (
        secret_store.get_reader_identity(ref)
        == "serviceAccount:runner@proj.iam.gserviceaccount.com"
    )
    assert secret_val not in repr(secret_store)

    # Adapter received opaque reference only.
    _, submitted_spec = adapter.submitted_specs[0]
    assert submitted_spec.backend_options["ephemeral_secret_ref"] == ref
    assert secret_val not in repr(submitted_spec)

    # DB rows and raw SQLite file must NEVER contain the secret value.
    assert secret_val.encode("utf-8") not in db.read_bytes()
    with sqlite3.connect(db) as conn:
        for (table,) in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall():
            rows = conn.execute(f"SELECT * FROM {table}").fetchall()
            assert secret_val not in str(rows)

    # Logs must NEVER contain the secret value.
    assert secret_val not in caplog.text

    # Idempotency replay with same secret succeeds; different secret -> 409.
    replay_ok = client.post(
        "/v1/jobs",
        headers={**headers, "Idempotency-Key": "k-success"},
        json={
            "binding_id": "b1",
            "spec": {"command": ["echo", "hi"]},
            "ephemeral_secret": {"API_TOKEN": secret_val},
        },
    )
    assert replay_ok.status_code == 202
    assert replay_ok.json()["id"] == job_id

    replay_conflict = client.post(
        "/v1/jobs",
        headers={**headers, "Idempotency-Key": "k-success"},
        json={
            "binding_id": "b1",
            "spec": {"command": ["echo", "hi"]},
            "ephemeral_secret": {"API_TOKEN": "DIFFERENT_SECRET"},
        },
    )
    assert replay_conflict.status_code == 409

    # Terminal: SUCCEEDED deletes the secret.
    resource_name = next(iter(adapter.states))
    adapter.states[resource_name] = JobState.SUCCEEDED
    got = client.get(f"/v1/jobs/{job_id}", headers=headers)
    assert got.status_code == 200
    assert got.json()["phase"] == "terminal"
    assert secret_val not in got.text
    assert secret_store.list_secrets("test-job-sec-") == []

    # Terminal: FAILED deletes the secret.
    r_fail = client.post(
        "/v1/jobs",
        headers={**headers, "Idempotency-Key": "k-fail"},
        json={
            "binding_id": "b1",
            "spec": {"command": ["false"]},
            "ephemeral_secret": {"API_TOKEN": "secret-fail"},
        },
    )
    assert r_fail.status_code == 202
    assert len(secret_store.list_secrets("test-job-sec-")) == 1
    for rn in list(adapter.states):
        if adapter.states[rn] is JobState.RUNNING:
            adapter.states[rn] = JobState.FAILED
    client.get(f"/v1/jobs/{r_fail.json()['id']}", headers=headers)
    assert secret_store.list_secrets("test-job-sec-") == []

    # Terminal: CANCELLED deletes the secret.
    r_cancel = client.post(
        "/v1/jobs",
        headers={**headers, "Idempotency-Key": "k-cancel"},
        json={
            "binding_id": "b1",
            "spec": {"command": ["sleep", "60"]},
            "ephemeral_secret": {"API_TOKEN": "secret-cancel"},
        },
    )
    assert r_cancel.status_code == 202
    assert len(secret_store.list_secrets("test-job-sec-")) == 1
    cancel_resp = client.post(
        f"/v1/jobs/{r_cancel.json()['id']}/cancel", headers=headers
    )
    assert cancel_resp.status_code == 200
    assert cancel_resp.json()["phase"] == "terminal"
    assert secret_store.list_secrets("test-job-sec-") == []

    # Terminal via sweep_once deletes the secret.
    r_sweep = client.post(
        "/v1/jobs",
        headers={**headers, "Idempotency-Key": "k-sweep"},
        json={
            "binding_id": "b1",
            "spec": {"command": ["echo", "sweep"]},
            "ephemeral_secret": {"API_TOKEN": "secret-sweep"},
        },
    )
    assert r_sweep.status_code == 202
    assert len(secret_store.list_secrets("test-job-sec-")) == 1
    for rn in list(adapter.states):
        if adapter.states[rn] is JobState.RUNNING:
            adapter.states[rn] = JobState.SUCCEEDED
    svc.sweep_once(stale_after_secs=0)
    assert secret_store.list_secrets("test-job-sec-") == []

    # Proven-not-created submit failure deletes the secret immediately.
    adapter.fail_submit = SandboxCreationError(
        "boom",
        backend="gcp_batch",
        op="submit_job",
        code=ErrorCode.CREATION_FAILED,
        outcome=ErrorOutcome.FAILED,
    )
    r_err = client.post(
        "/v1/jobs",
        headers={**headers, "Idempotency-Key": "k-err"},
        json={
            "binding_id": "b1",
            "spec": {"command": ["echo", "err"]},
            "ephemeral_secret": {"API_TOKEN": "secret-err"},
        },
    )
    assert r_err.status_code == 202
    assert secret_store.list_secrets("test-job-sec-") == []

    # Logs must NEVER contain any secret value across the entire lifecycle.
    for leaked in (
        secret_val,
        "DIFFERENT_SECRET",
        "secret-fail",
        "secret-cancel",
        "secret-sweep",
        "secret-err",
    ):
        assert leaked not in caplog.text


def test_ephemeral_secret_validation_and_unsupported_backend(
    tmp_path: Path,
) -> None:
    secret_store = InMemorySecretStore()
    client, headers, _, _, _ = _make_jobs_app(
        tmp_path, supports_secret=True, secret_store=secret_store
    )

    # Size limit exceeded (> 16 KiB).
    huge = "S" * (MAX_EPHEMERAL_SECRET_BYTES + 1)
    r_big = client.post(
        "/v1/jobs",
        headers={**headers, "Idempotency-Key": "k-big"},
        json={
            "binding_id": "b1",
            "spec": {"command": ["echo", "hi"]},
            "ephemeral_secret": {"K": huge},
        },
    )
    assert r_big.status_code == 422
    assert huge not in r_big.text
    assert secret_store.list_secrets("test-job-sec-") == []

    # Empty dict rejected.
    r_empty = client.post(
        "/v1/jobs",
        headers={**headers, "Idempotency-Key": "k-empty"},
        json={
            "binding_id": "b1",
            "spec": {"command": ["echo", "hi"]},
            "ephemeral_secret": {},
        },
    )
    assert r_empty.status_code == 422

    # Invalid env var name rejected.
    r_bad_key = client.post(
        "/v1/jobs",
        headers={**headers, "Idempotency-Key": "k-bad"},
        json={
            "binding_id": "b1",
            "spec": {"command": ["echo", "hi"]},
            "ephemeral_secret": {"123-BAD": "val"},
        },
    )
    assert r_bad_key.status_code == 422

    # Unsupported adapter refused at admission.
    (tmp_path / "unsup").mkdir(exist_ok=True)
    client_unsup, headers_unsup, adapter_unsup, _, _ = _make_jobs_app(
        tmp_path / "unsup", supports_secret=False, secret_store=secret_store
    )
    r_unsup = client_unsup.post(
        "/v1/jobs",
        headers={**headers_unsup, "Idempotency-Key": "k-unsup"},
        json={
            "binding_id": "b1",
            "spec": {"command": ["echo", "hi"]},
            "ephemeral_secret": {"API_TOKEN": "val"},
        },
    )
    assert r_unsup.status_code == 422
    assert adapter_unsup.submitted_specs == []
    assert secret_store.list_secrets("test-job-sec-") == []


def test_orphan_secret_sweep_preserves_active_job(tmp_path: Path) -> None:
    secret_store = InMemorySecretStore()
    client, headers, _, svc, _ = _make_jobs_app(
        tmp_path, secret_store=secret_store
    )

    # Active job with a secret.
    resp = client.post(
        "/v1/jobs",
        headers={**headers, "Idempotency-Key": "k-active"},
        json={
            "binding_id": "b1",
            "spec": {"command": ["sleep", "60"]},
            "ephemeral_secret": {"API_TOKEN": "active-val"},
        },
    )
    assert resp.status_code == 202
    active_refs = secret_store.list_secrets("test-job-sec-")
    assert len(active_refs) == 1

    # Simulate a leaked secret under the prefix and an unrelated secret.
    leaked_ref = secret_store.create_secret("test-job-sec-leaked-999", "old")
    other_ref = secret_store.create_secret("unrelated-secret", "keep")

    deleted = svc.sweep_orphan_secrets("test-job-sec-")
    assert deleted == 1
    assert secret_store.get_secret(leaked_ref) is None
    assert secret_store.get_secret(active_refs[0]) is not None
    assert secret_store.get_secret(other_ref) == "keep"


def test_gcp_secret_manager_store_with_fake_client() -> None:
    class _Bindings(list):

        def add(self, *, role: str, members: list[str]) -> None:
            self.append((role, list(members)))

    class _FakeGCPClient:

        def __init__(self) -> None:
            self.secrets: dict[str, bytes] = {}
            self.iam: dict[str, list[Any]] = {}

        def create_secret(self, *, request: dict[str, Any]) -> Any:
            name = f"{request['parent']}/secrets/{request['secret_id']}"
            self.secrets[name] = b""
            return SimpleNamespace(name=name)

        def add_secret_version(self, *, request: dict[str, Any]) -> Any:
            self.secrets[request["parent"]] = request["payload"]["data"]
            return SimpleNamespace(name=f"{request['parent']}/versions/1")

        def get_iam_policy(self, *, request: dict[str, Any]) -> Any:
            del request
            return SimpleNamespace(bindings=_Bindings())

        def set_iam_policy(self, *, request: dict[str, Any]) -> None:
            self.iam[request["resource"]] = list(request["policy"].bindings)

        def list_secrets(self, *, request: dict[str, Any]) -> list[Any]:
            prefix = f"{request['parent']}/secrets/"
            return [
                SimpleNamespace(name=name)
                for name in self.secrets
                if name.startswith(prefix)
            ]

        def delete_secret(self, *, request: dict[str, Any]) -> None:
            if request["name"] not in self.secrets:
                raise type("NotFound", (Exception,), {})()
            del self.secrets[request["name"]]

    fake = _FakeGCPClient()
    store = GCPSecretManagerStore("my-proj", client=fake)
    assert "my-proj" in repr(store)

    ref = store.create_secret(
        "hosted-job-secret-1",
        "top-secret",
        reader_identity="serviceAccount:job@my-proj.iam.gserviceaccount.com",
    )
    assert ref == "projects/my-proj/secrets/hosted-job-secret-1/versions/1"
    assert "top-secret" not in repr(store)
    assert fake.iam["projects/my-proj/secrets/hosted-job-secret-1"] == [
        (
            "roles/secretmanager.secretAccessor",
            ["serviceAccount:job@my-proj.iam.gserviceaccount.com"],
        )
    ]
    assert store.list_secrets("hosted-job-secret-") == [
        "projects/my-proj/secrets/hosted-job-secret-1"
    ]
    store.delete_secret(ref)
    assert store.list_secrets("hosted-job-secret-") == []
    # Idempotent delete.
    store.delete_secret(ref)


def test_account_cap_enforced_even_when_hook_reports_room(
    tmp_path: Path,
) -> None:
    db = tmp_path / "cap_hook.db"
    accounts = [
        AccountCandidate(
            name="modal-1",
            backend="modal",
            max_concurrent_sandboxes=1,
            remaining_capacity=lambda: 99,
        ),
    ]
    cp, _ = _make_cp(db, accounts=accounts, allowed_backends=("modal",))
    _, key = cp.bootstrap_organization("org-a")
    headers = {"Authorization": f"Bearer {key.secret}"}
    with TestClient(create_app(cp)) as client:
        assert (
            client.post("/v1/sandboxes", headers=headers, json={}).status_code
            == 201
        )
        r2 = client.post("/v1/sandboxes", headers=headers, json={})
        assert r2.status_code == 503
        assert r2.json()["detail"]["code"] == "no_backend_capacity"


def test_failover_rechecks_target_account_cap(tmp_path: Path) -> None:
    from bespokelabs.sandbox.control_plane.router import NoBackendCapacityError

    db = tmp_path / "failover_cap.db"
    store = SQLiteStore(db, key_pepper="pepper")
    org = store.create_organization("org-a")
    rec_b, _ = store.claim_sandbox_creation(
        org["id"],
        "modal",
        {},
        account="modal-2",
        max_account_concurrent_sandboxes=1,
    )
    rec_a, _ = store.claim_sandbox_creation(
        org["id"],
        "modal",
        {},
        account="modal-1",
        max_account_concurrent_sandboxes=1,
    )
    assert rec_b.account == "modal-2"
    with pytest.raises(NoBackendCapacityError):
        store.advance_sandbox_creation_failover(
            rec_a.id,
            next_backend="modal",
            next_hourly_rate_usd=store.get_sandbox(org["id"], rec_a.id).hourly_rate_usd,  # type: ignore[arg-type]
            next_account="modal-2",
            next_max_account_concurrent_sandboxes=1,
        )


def test_gcp_versioned_ref_not_swept_and_in_flight_protected(
    tmp_path: Path,
) -> None:
    class _VersionedStore:

        def __init__(self) -> None:
            self.items: dict[str, str] = {}

        def create_secret(
            self, name: str, value: str, *, reader_identity: str | None = None
        ) -> str:
            del value, reader_identity
            base = f"projects/p/secrets/{name}"
            self.items[base] = "v"
            return f"{base}/versions/1"

        def delete_secret(self, ref: str) -> None:
            self.items.pop(ref.split("/versions/", 1)[0], None)

        def list_secrets(self, prefix: str) -> list[str]:
            return [
                name
                for name in self.items
                if name.rsplit("/", 1)[-1].startswith(prefix)
            ]

    vstore = _VersionedStore()
    client, headers, _, svc, db = _make_jobs_app(
        tmp_path, secret_store=vstore  # type: ignore[arg-type]
    )
    resp = client.post(
        "/v1/jobs",
        headers={**headers, "Idempotency-Key": "k-v"},
        json={
            "binding_id": "b1",
            "spec": {"command": ["sleep", "60"]},
            "ephemeral_secret": {"K": "V"},
        },
    )
    assert resp.status_code == 202
    job_id = resp.json()["id"]
    # Active versioned secret must NOT be deleted when list_secrets returns base name.
    assert svc.sweep_orphan_secrets("test-job-sec-") == 0
    assert len(vstore.list_secrets("test-job-sec-")) == 1

    # Simulate an in-flight create_secret before hosted_job_secrets is committed:
    # phase='submitting' with cap_released=0 protects it even past submit_deadline
    # and even when sweep_orphan_secrets is given a broader prefix override.
    with sqlite3.connect(db) as conn:
        conn.execute(
            "DELETE FROM hosted_job_secrets WHERE job_id = ?", (job_id,)
        )
        conn.execute(
            "UPDATE hosted_jobs SET phase = 'submitting', cap_released = 0, "
            "submit_deadline = 1.0 WHERE id = ?",
            (job_id,),
        )
    # Also seed a secret created under the broader override prefix itself.
    vstore.create_secret(f"test-{job_id}", "v2")
    assert svc.sweep_orphan_secrets("test-job-sec-") == 0
    assert svc.sweep_orphan_secrets("test-") == 0
    assert len(vstore.list_secrets("test-")) == 2

    # Once a partial-create fails (uncertain + cap_released=1, no secret_ref),
    # sweep_orphan_secrets MUST clean up both orphaned secrets.
    with sqlite3.connect(db) as conn:
        conn.execute(
            "UPDATE hosted_jobs SET phase = 'uncertain', cap_released = 1 "
            "WHERE id = ?",
            (job_id,),
        )
    assert svc.sweep_orphan_secrets("test-") == 2
    assert vstore.list_secrets("test-") == []


def test_secret_name_prefix_validation_and_long_id_uniqueness() -> None:
    from bespokelabs.sandbox.jobs.secrets import (
        secret_name_for_job,
        validate_secret_prefix,
    )

    with pytest.raises(ValueError):
        validate_secret_prefix("p" * 200)
    with pytest.raises(ValueError):
        validate_secret_prefix("")
    n1 = secret_name_for_job("p-" * 20, "job-" + "a" * 300)
    n2 = secret_name_for_job("p-" * 20, "job-" + "b" * 300)
    assert len(n1) <= 255
    assert len(n2) <= 255
    assert n1 != n2


def test_create_secret_failure_releases_cap_without_502(tmp_path: Path) -> None:
    class _FailingStore(InMemorySecretStore):

        def create_secret(
            self, name: str, value: str, *, reader_identity: str | None = None
        ) -> str:
            del name, value, reader_identity
            raise RuntimeError("secret manager unavailable")

    fstore = _FailingStore()
    client, headers, adapter, _, db = _make_jobs_app(
        tmp_path, secret_store=fstore
    )
    resp = client.post(
        "/v1/jobs",
        headers={**headers, "Idempotency-Key": "k-fail-sec"},
        json={
            "binding_id": "b1",
            "spec": {"command": ["echo", "hi"]},
            "ephemeral_secret": {"K": "V"},
        },
    )
    # Handled as unconfirmed/proven-not-created rather than 502; adapter not called.
    assert resp.status_code == 202
    assert adapter.submitted_specs == []
    with sqlite3.connect(db) as conn:
        row = conn.execute(
            "SELECT phase, cap_released FROM hosted_jobs WHERE id = ?",
            (resp.json()["id"],),
        ).fetchone()
    assert row is not None
    assert row[0] != "submitting"
    assert row[1] == 1


def test_gcp_batch_adapter_delivers_ephemeral_secret_ref() -> None:
    from bespokelabs.sandbox.jobs.adapters.gcp_batch import (
        GcpBatchHostedAdapter,
    )
    from bespokelabs.sandbox.jobs.models import JobPhase

    submitted: list[JobSpec] = []

    class _FakeBatchClient:

        def submit_job(self, spec: JobSpec) -> str:
            submitted.append(spec)
            return f"projects/p/locations/us-central1/jobs/{spec.backend_options['job_id']}"

    binding = JobBinding(
        id="b1",
        version=1,
        backend="gcp_batch",
        account="acct",
        project="p",
        region="us-central1",
    )
    adapter = GcpBatchHostedAdapter(
        binding, lambda: _FakeBatchClient()  # type: ignore[arg-type,return-value]
    )
    record = HostedJob(
        id="j1",
        organization_id="o1",
        binding=binding,
        resource_name="projects/p/locations/us-central1/jobs/hosted-123",
        ownership_marker="a" * 32,
        phase=JobPhase.SUBMITTING,
        version=1,
        fingerprint="f" * 64,
    )
    ref = "projects/p/secrets/hosted-job-secret-j1/versions/1"
    spec = JobSpec(
        command=["echo", "hi"],
        backend_options={
            "ephemeral_secret_ref": ref,
            "ephemeral_secret_keys": ["API_TOKEN"],
        },
    )
    adapter.submit(record, spec)
    assert len(submitted) == 1
    assert submitted[0].backend_options["secret_env_vars"] == {
        "BESPOKE_EPHEMERAL_SECRET_JSON": ref
    }
    assert "ephemeral_secret_ref" not in submitted[0].backend_options


def test_reserved_ephemeral_secret_env_var_rejected_before_create(
    tmp_path: Path,
) -> None:
    secret_store = InMemorySecretStore()
    client, headers, adapter, _, _ = _make_jobs_app(
        tmp_path, secret_store=secret_store
    )
    r_env = client.post(
        "/v1/jobs",
        headers={**headers, "Idempotency-Key": "k-res-env"},
        json={
            "binding_id": "b1",
            "spec": {
                "command": ["echo", "hi"],
                "env_vars": {"BESPOKE_EPHEMERAL_SECRET_JSON": "collision"},
            },
            "ephemeral_secret": {"API_TOKEN": "val"},
        },
    )
    assert r_env.status_code == 422
    assert secret_store.list_secrets("test-job-sec-") == []
    assert adapter.submitted_specs == []

    r_sec_env = client.post(
        "/v1/jobs",
        headers={**headers, "Idempotency-Key": "k-res-sec-env"},
        json={
            "binding_id": "b1",
            "spec": {
                "command": ["echo", "hi"],
                "backend_options": {
                    "secret_env_vars": {
                        "BESPOKE_EPHEMERAL_SECRET_JSON": (
                            "projects/p/secrets/s/versions/1"
                        )
                    }
                },
            },
            "ephemeral_secret": {"API_TOKEN": "val"},
        },
    )
    assert r_sec_env.status_code == 422
    assert secret_store.list_secrets("test-job-sec-") == []
    assert adapter.submitted_specs == []


def test_gcp_secret_manager_store_cleans_up_on_iam_failure() -> None:
    class _Bindings(list):

        def add(self, *, role: str, members: list[str]) -> None:
            self.append((role, list(members)))

    class _FailingIAMClient:

        def __init__(self, *, fail_delete: bool = False) -> None:
            self.deleted: list[str] = []
            self.fail_delete = fail_delete

        def create_secret(self, *, request: dict[str, Any]) -> Any:
            return SimpleNamespace(
                name=f"{request['parent']}/secrets/{request['secret_id']}"
            )

        def add_secret_version(self, *, request: dict[str, Any]) -> Any:
            return SimpleNamespace(name=f"{request['parent']}/versions/1")

        def get_iam_policy(self, *, request: dict[str, Any]) -> Any:
            del request
            return SimpleNamespace(bindings=_Bindings())

        def set_iam_policy(self, *, request: dict[str, Any]) -> None:
            del request
            raise PermissionError("iam denied")

        def delete_secret(self, *, request: dict[str, Any]) -> None:
            self.deleted.append(request["name"])
            if self.fail_delete:
                raise RuntimeError("cleanup failed")

    fake = _FailingIAMClient()
    store = GCPSecretManagerStore("my-proj", client=fake)
    with pytest.raises(PermissionError, match="iam denied"):
        store.create_secret(
            "hosted-job-secret-iam",
            "val",
            reader_identity="serviceAccount:job@my-proj.iam.gserviceaccount.com",
        )
    assert fake.deleted == ["projects/my-proj/secrets/hosted-job-secret-iam"]

    # Even if cleanup fails, the original IAM error propagates.
    fake_del_fail = _FailingIAMClient(fail_delete=True)
    store2 = GCPSecretManagerStore("my-proj", client=fake_del_fail)
    with pytest.raises(PermissionError, match="iam denied"):
        store2.create_secret(
            "hosted-job-secret-iam2",
            "val",
            reader_identity="serviceAccount:job@my-proj.iam.gserviceaccount.com",
        )
    assert fake_del_fail.deleted == [
        "projects/my-proj/secrets/hosted-job-secret-iam2"
    ]


def test_unconfigured_backend_remains_eligible_alongside_accounts(
    tmp_path: Path,
) -> None:
    db = tmp_path / "mixed.db"
    accounts = [
        AccountCandidate(
            name="modal-prod-1", backend="modal", max_concurrent_sandboxes=1
        ),
    ]
    cp, _ = _make_cp(
        db, accounts=accounts, allowed_backends=("modal", "tensorlake")
    )
    _, key = cp.bootstrap_organization("org-a")
    headers = {"Authorization": f"Bearer {key.secret}"}
    with TestClient(create_app(cp)) as client:
        # Request a TensorLake capability (suspend_wake) when only Modal has an account.
        resp = client.post(
            "/v1/sandboxes",
            headers=headers,
            json={"placement": {"requires_suspend_wake": True}},
        )
        assert resp.status_code == 201, resp.text
        assert resp.json()["backend"] == "tensorlake"
        assert "account" not in resp.json()


def test_account_name_colliding_with_fallback_backend_preserves_503() -> None:
    from bespokelabs.sandbox.control_plane.router import (
        BackendRouter,
        NoBackendCapacityError,
        PlacementRequest,
    )

    router = BackendRouter()
    accounts = [
        AccountCandidate(
            name="daytona", backend="modal", max_concurrent_sandboxes=1
        )
    ]
    with pytest.raises(NoBackendCapacityError) as exc_info:
        router.select(
            PlacementRequest(gpu_class="H100"),
            allowed_backends=("modal", "daytona"),
            accounts=accounts,
            active_by_account={"daytona": 1},
        )
    assert exc_info.value.rejected["daytona"] == "at_capacity"
    assert exc_info.value.rejected["backend:daytona"] == "unsupported_gpu:H100"
