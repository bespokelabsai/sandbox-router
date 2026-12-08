"""Offline unit and HTTP integration tests for Kubernetes hosted jobs and multi-cloud bindings."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
import sys
from dataclasses import replace
from unittest import mock

import pytest

from bespokelabs.sandbox.backends import _kubernetes_job as _kjob
from bespokelabs.sandbox.backends import _kubernetes_pod as _kpod
from bespokelabs.sandbox.backends.kubernetes import KubernetesClient
from bespokelabs.sandbox.control_plane.errors import ControlPlaneError
from bespokelabs.sandbox.control_plane.models import Principal
from bespokelabs.sandbox.control_plane.store import SQLiteStore
from bespokelabs.sandbox.jobs.adapters.gcp_batch import GcpBatchHostedAdapter
from bespokelabs.sandbox.jobs.adapters.kubernetes import (
    OWNERSHIP_LABEL,
    KubernetesHostedJobAdapter,
)
from bespokelabs.sandbox.jobs.models import (
    MAX_LOG_BYTES,
    ConfiguredJobBinding,
    JobBinding,
    JobObservation,
    JobPhase,
    ObservationConfidence,
    OwnershipConflict,
    ProviderMissing,
)
from bespokelabs.sandbox.jobs.service import HostedJobService
from bespokelabs.sandbox.jobs.store import HostedJobRepository, canonical
from bespokelabs.sandbox.remote_jobs import RemoteJobResult, RemoteJobStatus
from bespokelabs.sandbox.types import JobSpec, JobState, JobStatus
from tests import kubernetes_fakes


def _pod(
    namespace: str,
    job_name: str,
    pod_name: str,
    *,
    phase: str = "Running",
    index: int = 0,
    exit_code: int | None = None,
    term_reason: str | None = None,
    term_message: str | None = None,
    status_reason: str | None = None,
    disruption_reason: str | None = None,
    creation_timestamp: str = "2026-01-01T00:00:00Z",
) -> dict:
    status: dict = {"phase": phase}
    if status_reason is not None:
        status["reason"] = status_reason
    if phase in ("Failed", "Succeeded"):
        terminated: dict = {}
        if exit_code is not None:
            terminated["exitCode"] = exit_code
        if term_reason is not None:
            terminated["reason"] = term_reason
        if term_message is not None:
            terminated["message"] = term_message
        status["containerStatuses"] = [{"state": {"terminated": terminated}}]
    elif phase == "Running":
        status["containerStatuses"] = [{"state": {"running": {}}}]
    if disruption_reason is not None:
        status["conditions"] = [
            {
                "type": "DisruptionTarget",
                "status": "True",
                "reason": disruption_reason,
                "message": "secret node eviction detail",
            }
        ]
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": pod_name,
            "namespace": namespace,
            "creationTimestamp": creation_timestamp,
            "labels": {
                _kpod.ID_LABEL: job_name,
                _kpod.KIND_LABEL: _kjob.JOB_KIND,
            },
            "annotations": {
                "batch.kubernetes.io/job-completion-index": str(index),
            },
        },
        "status": status,
    }


class K8sHarness:
    """Offline Kubernetes hosted-jobs harness backed by FakeCluster + SQLite."""

    def __init__(self, path, cluster: kubernetes_fakes.FakeCluster):
        self.path = path
        self.cluster = cluster
        self.cluster.in_cluster = True
        self.pepper = secrets.token_bytes(32)
        self.store = SQLiteStore(path, key_pepper=secrets.token_hex(32))
        self.org = self.store.create_organization("K8s Org")["id"]
        self.other_org = self.store.create_organization("Other Org")["id"]
        self.principal = Principal(self.org, "k8s-key", frozenset({"*"}))
        self.key = self.store.issue_api_key(
            self.org, name="K8s HTTP", scopes=("*",)
        )
        self.binding = JobBinding(
            id="k8s-prod",
            version=1,
            backend="kubernetes",
            account="ml-runner",
            cluster="prod-us-west",
            namespace="team-a",
        )
        self.k8s_client = KubernetesClient()
        self.now = 100.0
        self.repository = HostedJobRepository(
            lambda: sqlite3.connect(self.path, timeout=5),
            lambda value: hmac.new(
                self.pepper, value, hashlib.sha256
            ).hexdigest(),
        )
        self.service = HostedJobService(
            self.repository,
            [self.configured()],
            clock=lambda: self.now,
            observation_lease_secs=10,
        )
        self.spec = JobSpec(command="echo hello", image="python:3.12-slim")

    def configured(self, binding: JobBinding | None = None, **adapter_kwargs):
        chosen = binding or self.binding
        return ConfiguredJobBinding(
            chosen,
            frozenset({self.org}),
            lambda: KubernetesHostedJobAdapter(
                chosen,
                lambda: self.k8s_client,
                **adapter_kwargs,
            ),
        )

    def submit(self, spec: JobSpec | None = None, key: str = "k8s-op-1"):
        return self.service.submit(
            self.principal,
            spec or self.spec,
            idempotency_key=key,
            binding_id=self.binding.id,
            binding_version=self.binding.version,
        )

    def job_key(self, record) -> tuple[str, str]:
        return _kjob.parse_job_id(record.resource_name)

    def stored_job(self, record) -> dict:
        return self.cluster.jobs[self.job_key(record)]


@pytest.fixture
def k8s(tmp_path):
    cluster = kubernetes_fakes.FakeCluster()
    with mock.patch.dict(sys.modules, kubernetes_fakes.fake_module(cluster)):
        yield K8sHarness(tmp_path / "authority.sqlite", cluster)


# -- 1. JobBinding generalization and backward compatibility ------------------


def test_job_binding_gcp_backward_compat_and_multicloud_serialization(tmp_path):
    # Positional GCP construction remains identical and emits legacy 6-key JSON.
    gcp = JobBinding(
        "batch", 1, "gcp_batch", "worker-acct", "my-proj", "us-central1"
    )
    assert gcp.to_dict() == {
        "id": "batch",
        "version": 1,
        "backend": "gcp_batch",
        "account": "worker-acct",
        "project": "my-proj",
        "region": "us-central1",
    }
    assert gcp.cluster is None and gcp.namespace is None and gcp.target is None
    assert JobBinding.from_dict(gcp.to_dict()) == gcp

    # Non-GCP bindings do not require fake project/region values.
    k8s_binding = JobBinding(
        id="k8s",
        version=2,
        backend="kubernetes",
        account="svc-acct",
        cluster="eks-prod",
        namespace="ml-jobs",
    )
    assert k8s_binding.project is None and k8s_binding.region is None
    assert k8s_binding.to_dict() == {
        "id": "k8s",
        "version": 2,
        "backend": "kubernetes",
        "account": "svc-acct",
        "cluster": "eks-prod",
        "namespace": "ml-jobs",
    }
    assert JobBinding.from_dict(k8s_binding.to_dict()) == k8s_binding

    generic = JobBinding(
        id="aws",
        version=1,
        backend="aws_batch",
        account="iam-role",
        target="gpu-queue",
    )
    assert generic.to_dict() == {
        "id": "aws",
        "version": 1,
        "backend": "aws_batch",
        "account": "iam-role",
        "target": "gpu-queue",
    }
    assert JobBinding.from_dict(generic.to_dict()) == generic

    # Legacy 6-key binding_json row in SQLite decodes and passes CAS fencing.
    db_path = tmp_path / "legacy.sqlite"
    store = SQLiteStore(db_path, key_pepper=secrets.token_hex(32))
    org = store.create_organization("Legacy Org")["id"]
    pepper = secrets.token_bytes(32)
    repo = HostedJobRepository(
        lambda: sqlite3.connect(db_path, timeout=5),
        lambda value: hmac.new(pepper, value, hashlib.sha256).hexdigest(),
    )
    legacy_json = canonical(
        {
            "account": "worker-acct",
            "backend": "gcp_batch",
            "id": "batch",
            "project": "my-proj",
            "region": "us-central1",
            "version": 1,
        }
    )
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """INSERT INTO hosted_jobs
            (id, organization_id, operation, key_digest, fingerprint,
             binding_json, backend, account, resource_name, ownership_marker, phase)
            VALUES ('hjob_legacy', ?, 'submit', ?, ?, ?, 'gcp_batch',
                    'worker-acct', 'projects/my-proj/locations/us-central1/jobs/hosted-1',
                    ?, 'reserved')""",
            (org, "a" * 64, "b" * 64, legacy_json, "c" * 32),
        )
    loaded = repo.get(org, "hjob_legacy")
    assert loaded.binding == gcp
    assert repo.start_dispatch(loaded, 100.0, 60.0) is True
    assert repo.get(org, "hjob_legacy").phase is JobPhase.SUBMITTING


@pytest.mark.parametrize(
    "kwargs",
    [
        {"id": "", "version": 1, "backend": "kubernetes", "account": "a"},
        {"id": "k", "version": 0, "backend": "kubernetes", "account": "a"},
        {"id": "k", "version": True, "backend": "kubernetes", "account": "a"},
        {
            "id": "k",
            "version": 1,
            "backend": "kubernetes",
            "account": "a",
            "namespace": "",
        },
        {
            "id": "k",
            "version": 1,
            "backend": "kubernetes",
            "account": "a",
            "cluster": "x" * 256,
        },
        {
            "id": "k",
            "version": 1,
            "backend": "kubernetes",
            "account": "a",
            "target": "",
        },
    ],
)
def test_job_binding_validation_rejects_malformed_fields(kwargs):
    with pytest.raises(ValueError, match="Invalid hosted-job binding"):
        JobBinding(**kwargs)


def test_gcp_adapter_rejects_binding_without_project_or_region():
    k8s_binding = JobBinding(
        id="k8s",
        version=1,
        backend="gcp_batch",
        account="acct",
        namespace="default",
    )
    with pytest.raises(ValueError, match="Invalid Cloud Batch binding"):
        GcpBatchHostedAdapter(k8s_binding, lambda: None)  # type: ignore[arg-type]


# -- 2. De-GCP service & api: adapter-declared options & failure reasons ------


def test_custom_adapter_declared_reserved_options_and_failure_reasons(tmp_path):
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient

    from bespokelabs.sandbox.jobs.api import HostedJobConfiguration
    from bespokelabs.sandbox.jobs.app import create_job_app

    class CustomAdapter:
        reserved_options = frozenset({"queue_name"})
        known_failure_reasons = frozenset({"custom_oom"})

        def __init__(self, binding: JobBinding):
            self.binding = binding
            self.seen_options: dict | None = None
            self.reason = "custom_oom"

        def resource_name(self, binding: JobBinding, token: str) -> str:
            return f"custom/{token}"

        def validate(self, spec: JobSpec, binding: JobBinding) -> None:
            del spec, binding

        def place(self, record, spec: JobSpec):
            del record, spec
            return None

        def submit(self, record, spec: JobSpec) -> str:
            self.seen_options = dict(spec.backend_options)
            return record.resource_name

        def observe(self, record) -> JobObservation:
            return JobObservation(
                status=JobStatus(
                    job_id=record.resource_name,
                    state=JobState.FAILED,
                    exit_code=137,
                    reason=self.reason,
                    details={
                        "tasks": {
                            "count": 2,
                            "succeeded": 1,
                            "failed": 1,
                            "other": 0,
                            "failures": [
                                {
                                    "index": 1,
                                    "exit_code": 137,
                                    "reason": self.reason,
                                }
                            ],
                            "truncated": False,
                        }
                    },
                ),
                uid="custom-uid-1",
            )

        def cancel(self, record) -> JobObservation:
            return self.observe(record)

        def logs(self, record, tail: int | None) -> str:
            del record, tail
            return ""

    db_path = tmp_path / "custom.sqlite"
    store = SQLiteStore(db_path, key_pepper="pepper")
    org = store.create_organization("Custom Org")["id"]
    key = store.issue_api_key(org, name="k", scopes=("*",))
    pepper = secrets.token_bytes(32)
    repo = HostedJobRepository(
        lambda: sqlite3.connect(db_path, timeout=5),
        lambda value: hmac.new(pepper, value, hashlib.sha256).hexdigest(),
    )
    binding = JobBinding(
        id="custom",
        version=1,
        backend="custom_cloud",
        account="custom-acct",
        target="default-pool",
    )
    adapter = CustomAdapter(binding)
    cfg = HostedJobConfiguration(
        bindings=(
            ConfiguredJobBinding(binding, frozenset({org}), lambda: adapter),
        ),
        submit_bindings={"custom": 1},
        hmac_secret=pepper,
        admit=lambda p, b, s: True,
    )
    client = TestClient(
        create_job_app(authority=store, repository=repo, configuration=cfg)
    )
    headers = {"Authorization": f"Bearer {key.secret}"}

    # Adapter-declared reserved option is rejected with 422 and does not burn key.
    rejected = client.post(
        "/v1/jobs",
        headers={**headers, "Idempotency-Key": "reusable-custom"},
        json={
            "binding_id": "custom",
            "spec": {
                "command": "echo hi",
                "backend_options": {"queue_name": "spoof"},
            },
        },
    )
    assert rejected.status_code == 422

    # Non-GCP adapter is NOT blocked on GCP's "project"/"region" keys.
    accepted = client.post(
        "/v1/jobs",
        headers={**headers, "Idempotency-Key": "reusable-custom"},
        json={
            "binding_id": "custom",
            "spec": {
                "command": "echo hi",
                "backend_options": {"project": "tenant-tag"},
            },
        },
    )
    assert accepted.status_code == 202, accepted.text
    assert adapter.seen_options == {"project": "tenant-tag"}
    payload = accepted.json()
    assert payload["phase"] == "terminal"
    assert payload["result"]["reason"] == "custom_oom"
    assert payload["result"]["tasks"]["failures"][0]["reason"] == "custom_oom"

    res = client.get(f"/v1/jobs/{payload['id']}/result", headers=headers)
    assert res.status_code == 200
    assert res.json()["result"]["reason"] == "custom_oom"

    # Lookup by idempotency key (#115) also preserves adapter failure reasons.
    found = client.get(
        "/v1/jobs",
        headers={**headers, "Idempotency-Key": "reusable-custom"},
    )
    assert found.status_code == 200
    assert found.json()["id"] == payload["id"]
    assert found.json()["result"]["reason"] == "custom_oom"

    # Undeclared / raw secret reasons are still stripped.
    adapter.reason = "raw-provider-secret"
    second = client.post(
        "/v1/jobs",
        headers={**headers, "Idempotency-Key": "second-custom"},
        json={"binding_id": "custom", "spec": {"command": "echo hi"}},
    )
    assert second.status_code == 202
    assert second.json()["result"]["reason"] is None
    assert second.json()["result"]["tasks"]["failures"][0]["reason"] is None


# -- 3. KubernetesHostedJobAdapter unit tests ---------------------------------


def test_k8s_adapter_binding_and_resource_name_validation():
    valid = JobBinding(
        id="k8s",
        version=1,
        backend="kubernetes",
        account="runner",
        namespace="ml-jobs",
        cluster="prod",
    )
    adapter = KubernetesHostedJobAdapter(valid, lambda: None)  # type: ignore[arg-type]
    assert (
        adapter.resource_name(valid, "hosted-abc123") == "ml-jobs/hosted-abc123"
    )

    with pytest.raises(OwnershipConflict):
        adapter.resource_name(replace(valid, version=2), "hosted-abc123")
    with pytest.raises(OwnershipConflict):
        adapter.resource_name(valid, "UPPERCASE")
    with pytest.raises(OwnershipConflict):
        adapter.resource_name(valid, "1starts-with-digit")

    for bad in (
        replace(valid, backend="gcp_batch"),
        replace(valid, namespace=None),
        replace(valid, namespace="Bad_Namespace"),
        replace(valid, cluster="bad cluster"),
    ):
        with pytest.raises(ValueError, match="Invalid Kubernetes job binding"):
            KubernetesHostedJobAdapter(bad, lambda: None)  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="Invalid Kubernetes context"):
        KubernetesHostedJobAdapter(
            valid,
            lambda: None,  # type: ignore[arg-type]
            context="bad context",
        )
    with pytest.raises(ValueError, match="client factory"):
        KubernetesHostedJobAdapter(valid, "not-callable")  # type: ignore[arg-type]


def test_k8s_adapter_validate_is_pure_local_and_fail_closed():
    binding = JobBinding(
        id="k8s",
        version=1,
        backend="kubernetes",
        account="runner",
        namespace="ml-jobs",
    )

    def forbidden_factory():
        raise AssertionError("validate() must not construct a client")

    adapter = KubernetesHostedJobAdapter(binding, forbidden_factory)

    # Valid specs pass without calling client_factory.
    adapter.validate(
        JobSpec(
            command=["python", "-c", "print(1)"],
            image="python:3.12-slim",
            allow_internet=False,
            labels={"team": "ml"},
            backend_options={
                "task_count": 4,
                "parallelism": 2,
                "max_retry_count": 1,
                "secret_env_vars": {"API_KEY": "my-secret/api-key"},
                "node_selector": {"pool": "gpu"},
            },
        ),
        binding,
    )

    # Mismatched binding raises OwnershipConflict.
    with pytest.raises(OwnershipConflict):
        adapter.validate(
            JobSpec(command="echo hi", image="python:3.12"),
            replace(binding, version=2),
        )

    # Reserved routing options are rejected.
    for key in ("context", "namespace", "job_id", "job_id_prefix"):
        with pytest.raises(ValueError, match="server-controlled"):
            adapter.validate(
                JobSpec(
                    command="echo hi",
                    image="python:3.12",
                    backend_options={key: "spoof"},
                ),
                binding,
            )

    # Reserved ownership & backend labels are rejected.
    for label_key in (
        OWNERSHIP_LABEL,
        "HOSTED-JOB-OWNER",
        _kpod.MANAGED_BY_LABEL,
        _kpod.KIND_LABEL,
        _kpod.ID_LABEL,
        _kjob.EGRESS_LABEL,
    ):
        with pytest.raises(ValueError, match="server-controlled"):
            adapter.validate(
                JobSpec(
                    command="echo hi",
                    image="python:3.12",
                    labels={label_key: "spoof"},
                ),
                binding,
            )

    # Invalid Kubernetes job specs fail locally without reflecting secrets.
    for bad_spec in (
        JobSpec(command="echo hi", image=None),
        JobSpec(
            command="echo hi",
            image="python:3.12",
            backend_options={"unknown_opt": "secret-val"},
        ),
        JobSpec(
            command="echo hi",
            image="python:3.12",
            backend_options={"host_network": True},
        ),
        JobSpec(
            command="echo hi",
            image="python:3.12",
            backend_options={"task_count": 2, "parallelism": 5},
        ),
        JobSpec(
            command="echo hi",
            image="python:3.12",
            backend_options={"secret_env_vars": {"TOKEN": "pasted-raw-secret"}},
        ),
    ):
        with pytest.raises(ValueError) as exc_info:
            adapter.validate(bad_spec, binding)
        assert "pasted-raw-secret" not in str(exc_info.value)
        assert "secret-val" not in str(exc_info.value)


# -- 4. KubernetesHostedJobAdapter + HostedJobService lifecycle tests ---------


def test_k8s_submit_observe_succeed_and_idempotent_replay(k8s):
    spec = JobSpec(
        command="echo hello",
        image="python:3.12-slim",
        allow_internet=False,
        labels={"team": "evals"},
    )
    record = k8s.submit(spec=spec, key="op-success")
    assert record.phase is JobPhase.ACTIVE
    assert record.state == JobState.PENDING.value
    assert record.resource_name.startswith("team-a/hosted-")
    assert record.uid == f"uid-{record.resource_name.split('/', 1)[1]}"

    # Stored Job carries ownership label and deny-egress policy was created.
    job = k8s.stored_job(record)
    assert job["metadata"]["labels"][OWNERSHIP_LABEL] == record.ownership_marker
    assert job["metadata"]["labels"]["team"] == "evals"
    assert ("team-a", _kjob.DENY_EGRESS_POLICY) in k8s.cluster.policies

    # Idempotent replay does not dispatch a second Job.
    replayed = k8s.submit(spec=spec, key="op-success")
    assert replayed.id == record.id
    assert k8s.cluster.names().count("create_job") == 1

    # Complete the Job and verify terminal result.
    job["status"] = {
        "startTime": "2026-01-01T00:00:00Z",
        "completionTime": "2026-01-01T00:01:00Z",
        "conditions": [
            {
                "type": "Complete",
                "status": "True",
                "lastTransitionTime": "2026-01-01T00:01:00Z",
            }
        ],
    }
    result = k8s.service.result(k8s.principal, record.id)
    assert result == {
        "state": "succeeded",
        "exit_code": 0,
        "reason": None,
        "started_at": "2026-01-01T00:00:00+00:00",
        "finished_at": "2026-01-01T00:01:00+00:00",
    }


@pytest.mark.parametrize(
    "pod_kwargs,job_fail_reason,expected_reason,expected_exit",
    [
        (
            {"exit_code": 137, "term_reason": "OOMKilled"},
            "BackoffLimitExceeded",
            "out_of_memory",
            137,
        ),
        (
            {"exit_code": 7, "term_message": "raw-secret-stderr"},
            "BackoffLimitExceeded",
            "exit_code",
            7,
        ),
        (
            {"disruption_reason": "PreemptionByScheduler"},
            "BackoffLimitExceeded",
            "preempted",
            None,
        ),
        (
            {"disruption_reason": "EvictionByEvictionAPI"},
            "BackoffLimitExceeded",
            "evicted",
            None,
        ),
        (
            {},
            "DeadlineExceeded",
            "timeout",
            None,
        ),
    ],
)
def test_k8s_failure_reasons_sanitized_without_raw_messages(
    k8s, pod_kwargs, job_fail_reason, expected_reason, expected_exit
):
    record = k8s.submit(key=f"fail-{expected_reason}")
    ns, name = k8s.job_key(record)
    k8s.cluster.pods[(ns, f"{name}-0")] = _pod(
        ns, name, f"{name}-0", phase="Failed", **pod_kwargs
    )
    k8s.stored_job(record)["status"] = {
        "conditions": [
            {
                "type": "Failed",
                "status": "True",
                "reason": job_fail_reason,
                "message": "raw-cluster-secret-detail",
                "lastTransitionTime": "2026-01-01T00:05:00Z",
            }
        ]
    }
    result = k8s.service.result(k8s.principal, record.id)
    assert result == {
        "state": "failed",
        "exit_code": expected_exit,
        "reason": expected_reason,
        "started_at": None,
        "finished_at": "2026-01-01T00:05:00+00:00",
    }
    row_repr = repr(k8s.repository.get(k8s.org, record.id))
    assert "raw-cluster-secret-detail" not in row_repr
    assert "raw-secret-stderr" not in row_repr
    assert "secret node eviction detail" not in row_repr


def test_k8s_multitask_indexed_job_summary(k8s):
    spec = JobSpec(
        command="echo $BATCH_TASK_INDEX",
        image="python:3.12-slim",
        backend_options={"task_count": 4, "parallelism": 2},
    )
    record = k8s.submit(spec=spec, key="op-multitask")
    ns, name = k8s.job_key(record)
    k8s.cluster.pods[(ns, f"{name}-0")] = _pod(
        ns, name, f"{name}-0", phase="Succeeded", index=0, exit_code=0
    )
    k8s.cluster.pods[(ns, f"{name}-1")] = _pod(
        ns,
        name,
        f"{name}-1",
        phase="Failed",
        index=1,
        exit_code=137,
        term_reason="OOMKilled",
    )
    k8s.cluster.pods[(ns, f"{name}-2")] = _pod(
        ns,
        name,
        f"{name}-2",
        phase="Failed",
        index=2,
        disruption_reason="PreemptionByScheduler",
    )
    k8s.stored_job(record)["status"] = {
        "conditions": [
            {
                "type": "Failed",
                "status": "True",
                "reason": "BackoffLimitExceeded",
            }
        ]
    }
    result = k8s.service.result(k8s.principal, record.id)
    assert result == {
        "state": "failed",
        "exit_code": 137,
        "reason": "out_of_memory",
        "started_at": None,
        "finished_at": None,
        "tasks": {
            "count": 4,
            "succeeded": 1,
            "failed": 2,
            "other": 1,
            "failures": [
                {"index": 1, "exit_code": 137, "reason": "out_of_memory"},
                {"index": 2, "exit_code": None, "reason": "preempted"},
            ],
            "truncated": False,
        },
    }


def test_k8s_safe_cancel_suspends_and_never_blind_deletes(k8s):
    record = k8s.submit(key="op-cancel")
    ns, name = k8s.job_key(record)
    # Add an active running pod so cancellation transitions through running->cancelled.
    k8s.cluster.pods[(ns, f"{name}-0")] = _pod(
        ns, name, f"{name}-0", phase="Running"
    )
    k8s.stored_job(record)["status"] = {"active": 1}

    cancelling = k8s.service.cancel(k8s.principal, record.id)
    assert cancelling.cancel_requested is True
    assert cancelling.phase is JobPhase.ACTIVE
    assert cancelling.state == JobState.RUNNING.value
    assert "patch_job" in k8s.cluster.names()
    assert "delete_job" not in k8s.cluster.names()
    stored = k8s.stored_job(record)
    assert stored["spec"]["suspend"] is True
    assert (
        stored["metadata"]["annotations"][_kjob.CANCELLED_ANNOTATION] == "true"
    )

    # Once pods stop, observation records terminal cancelled.
    k8s.cluster.pods.pop((ns, f"{name}-0"))
    stored["status"] = {"active": 0}
    done = k8s.service.get(k8s.principal, record.id)
    assert done.phase is JobPhase.TERMINAL
    assert done.state == JobState.CANCELLED.value
    assert done.terminal_result["reason"] == "cancelled"
    assert "delete_job" not in k8s.cluster.names()


@pytest.mark.parametrize("tamper", ["uid", "owner", "missing"])
def test_k8s_cancel_verifies_ownership_and_uid_before_patching(k8s, tamper):
    record = k8s.submit(key=f"op-tamper-{tamper}")
    if tamper == "uid":
        k8s.stored_job(record)["metadata"]["uid"] = "other-incarnation"
    elif tamper == "owner":
        k8s.stored_job(record)["metadata"]["labels"][OWNERSHIP_LABEL] = "other"
    else:
        k8s.cluster.jobs.pop(k8s.job_key(record))

    current = k8s.service.cancel(k8s.principal, record.id)
    assert current.phase is JobPhase.UNCERTAIN
    assert current.confidence is (
        ObservationConfidence.MISSING
        if tamper == "missing"
        else ObservationConfidence.OWNERSHIP_CONFLICT
    )
    assert "patch_job" not in k8s.cluster.names()
    assert "delete_job" not in k8s.cluster.names()


def test_k8s_cancel_unavailable_when_backend_lacks_cancel(tmp_path):
    cluster = kubernetes_fakes.FakeCluster()
    with mock.patch.dict(sys.modules, kubernetes_fakes.fake_module(cluster)):
        h = K8sHarness(tmp_path / "nocancel.sqlite", cluster)
        record = h.submit(key="op-nocancel")

        class NoCancelBackend:

            def submit_job(self, spec):
                return h.k8s_client.submit_job(spec)

            def job_status(self, job_id):
                return h.k8s_client.job_status(job_id)

            def cancel_job(self, job_id):
                raise NotImplementedError("unsupported")

            def job_logs(self, job_id, tail=None):
                return ""

        adapter = KubernetesHostedJobAdapter(
            h.binding, lambda: NoCancelBackend()
        )
        h.service = HostedJobService(
            h.repository,
            [
                ConfiguredJobBinding(
                    h.binding, frozenset({h.org}), lambda: adapter
                )
            ],
            clock=lambda: h.now,
        )
        current = h.service.cancel(h.principal, record.id)
        assert current.phase is JobPhase.UNCERTAIN
        assert current.error_code == "cancel_unavailable"


def test_k8s_logs_bounded_and_verified_before_and_after(k8s):
    record = k8s.submit(key="op-logs")
    ns, name = k8s.job_key(record)
    pod_name = f"{name}-0"
    k8s.cluster.pods[(ns, pod_name)] = _pod(ns, name, pod_name, phase="Running")
    k8s.cluster.logs[pod_name] = "".join(f"line-{i}\n" for i in range(1500))

    # tail=0 skips log read after verifying ownership.
    assert k8s.service.logs(k8s.principal, record.id, 0) == ""
    assert "read_log" not in k8s.cluster.names()

    # tail > MAX_LOG_TAIL is capped at 1000.
    capped = k8s.service.logs(k8s.principal, record.id, 5000)
    assert len(capped.splitlines()) == 1000
    assert capped.splitlines()[0] == "line-500"
    assert capped.splitlines()[-1] == "line-1499"

    # Multi-byte UTF-8 > MAX_LOG_BYTES is cleanly truncated.
    k8s.cluster.logs[pod_name] = "€" * MAX_LOG_BYTES
    utf8_logs = k8s.service.logs(k8s.principal, record.id, 10)
    assert len(utf8_logs.encode("utf-8")) <= MAX_LOG_BYTES
    assert "\ufffd" not in utf8_logs

    # Invalid tail fails before provider access.
    with pytest.raises(ValueError):
        k8s.service.logs(k8s.principal, record.id, -1)
    with pytest.raises(ValueError):
        k8s.service.logs(k8s.principal, record.id, True)  # type: ignore[arg-type]


@pytest.mark.parametrize("when", ["before", "after"])
@pytest.mark.parametrize("change", ["uid", "owner", "missing"])
def test_k8s_logs_identity_checks_fail_closed(k8s, when, change):
    record = k8s.submit(key=f"op-logcheck-{when}-{change}")
    ns, name = k8s.job_key(record)
    pod_name = f"{name}-0"
    k8s.cluster.pods[(ns, pod_name)] = _pod(ns, name, pod_name, phase="Running")
    k8s.cluster.logs[pod_name] = "sensitive-output\n"

    def mutate():
        if change == "uid":
            k8s.stored_job(record)["metadata"]["uid"] = "replacement-uid"
        elif change == "owner":
            k8s.stored_job(record)["metadata"]["labels"][
                OWNERSHIP_LABEL
            ] = "other-owner"
        else:
            k8s.cluster.jobs.pop((ns, name))

    if when == "before":
        mutate()
    else:
        original_job_logs = k8s.k8s_client.job_logs

        def mutate_during_logs(job_id, tail=None):
            text = original_job_logs(job_id, tail=tail)
            mutate()
            return text

        k8s.k8s_client.job_logs = mutate_during_logs  # type: ignore[method-assign]

    with pytest.raises(ControlPlaneError, match="logs are unavailable"):
        k8s.service.logs(k8s.principal, record.id, 10)
    current = k8s.repository.get(k8s.org, record.id)
    assert current.confidence is (
        ObservationConfidence.MISSING
        if change == "missing"
        else ObservationConfidence.OWNERSHIP_CONFLICT
    )


def test_k8s_observe_missing_raises_provider_missing(k8s):
    record = k8s.submit(key="op-missing")
    k8s.cluster.jobs.pop(k8s.job_key(record))
    adapter = KubernetesHostedJobAdapter(k8s.binding, lambda: k8s.k8s_client)
    with pytest.raises(ProviderMissing):
        adapter.observe(record)


# -- 5. HTTP API + RemoteJobClient schema integration -------------------------


def test_k8s_http_api_end_to_end_and_remote_job_models(k8s):
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient

    from bespokelabs.sandbox.jobs.api import HostedJobConfiguration
    from bespokelabs.sandbox.jobs.app import create_job_app

    cfg = HostedJobConfiguration(
        bindings=(k8s.configured(),),
        submit_bindings={k8s.binding.id: k8s.binding.version},
        hmac_secret=k8s.pepper,
        admit=lambda principal, binding, spec: True,
    )
    app = create_job_app(
        authority=k8s.store,
        repository=k8s.repository,
        configuration=cfg,
    )
    client = TestClient(app)
    headers = {"Authorization": f"Bearer {k8s.key.secret}"}

    # Reserved k8s routing options are rejected with 422 without burning key.
    for opt in ("namespace", "context", "job_id", "job_id_prefix"):
        bad = client.post(
            "/v1/jobs",
            headers={**headers, "Idempotency-Key": "http-k8s-1"},
            json={
                "binding_id": k8s.binding.id,
                "spec": {
                    "command": "echo hi",
                    "image": "python:3.12-slim",
                    "backend_options": {opt: "spoof"},
                },
            },
        )
        assert bad.status_code == 422

    # Valid submit succeeds with 202 and parses cleanly with RemoteJobStatus.
    created = client.post(
        "/v1/jobs",
        headers={**headers, "Idempotency-Key": "http-k8s-1"},
        json={
            "binding_id": k8s.binding.id,
            "spec": {"command": "echo hi", "image": "python:3.12-slim"},
        },
    )
    assert created.status_code == 202, created.text
    status_model = RemoteJobStatus.model_validate_json(created.content)
    assert status_model.backend == "kubernetes"
    assert status_model.phase == "active"

    # Logs endpoint returns bounded pod output.
    record = k8s.repository.get(k8s.org, status_model.id)
    ns, name = k8s.job_key(record)
    k8s.cluster.pods[(ns, f"{name}-0")] = _pod(
        ns, name, f"{name}-0", phase="Running"
    )
    k8s.cluster.logs[f"{name}-0"] = "hello from k8s\n"
    logs_resp = client.get(
        f"/v1/jobs/{status_model.id}/logs?tail=10", headers=headers
    )
    assert logs_resp.status_code == 200
    assert logs_resp.json() == {"logs": "hello from k8s\n"}

    # Kubernetes OOM failure flows through GET /result and RemoteJobResult.
    k8s.cluster.pods[(ns, f"{name}-0")] = _pod(
        ns,
        name,
        f"{name}-0",
        phase="Failed",
        exit_code=137,
        term_reason="OOMKilled",
    )
    k8s.stored_job(record)["status"] = {
        "conditions": [
            {
                "type": "Failed",
                "status": "True",
                "reason": "BackoffLimitExceeded",
            }
        ]
    }
    res_resp = client.get(f"/v1/jobs/{status_model.id}/result", headers=headers)
    assert res_resp.status_code == 200
    parsed_result = RemoteJobResult.model_validate(res_resp.json()["result"])
    assert parsed_result.state == "failed"
    assert parsed_result.exit_code == 137
    assert parsed_result.reason == "out_of_memory"

    # GET /v1/jobs/{id} returns the same sanitized terminal status.
    get_resp = client.get(f"/v1/jobs/{status_model.id}", headers=headers)
    assert get_resp.status_code == 200
    parsed_status = RemoteJobStatus.model_validate_json(get_resp.content)
    assert parsed_status.phase == "terminal"
    assert parsed_status.result == parsed_result
