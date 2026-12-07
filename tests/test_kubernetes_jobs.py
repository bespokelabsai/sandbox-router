"""Detached jobs on the Kubernetes backend.

The ``kubernetes`` package is replaced by an in-memory fake, so these tests
need no extra, no cluster and no kubeconfig, and never call a real API.
"""

from __future__ import annotations

import datetime
import os
import unittest
from unittest import mock

from bespokelabs.sandbox import JobSpec, JobState, SandboxClient
from bespokelabs.sandbox.backends import _kubernetes_job as k8s_job
from bespokelabs.sandbox.backends.kubernetes import KubernetesClient
from bespokelabs.sandbox.exceptions import (
    FeatureNotSupportedError,
    SandboxAuthenticationError,
    SandboxConfigurationError,
    SandboxNotFoundError,
)
from tests import kubernetes_fakes as fakes

NAMESPACE = "team-a"
JOB_ID = f"{NAMESPACE}/train-1"


def _spec(**kwargs) -> JobSpec:
    options = {"job_id": "train-1", **kwargs.pop("backend_options", {})}
    defaults = {"command": ["python", "train.py"], "image": "trainer:1"}
    return JobSpec(**{**defaults, **kwargs}, backend_options=options)


def _condition(kind: str, reason: str = "", message: str = "") -> dict:
    return {
        "type": kind,
        "status": "True",
        "reason": reason,
        "message": message,
        "lastTransitionTime": "2026-10-17T12:05:00Z",
    }


class _JobsTest(unittest.TestCase):

    def setUp(self) -> None:
        self.cluster = fakes.install(self)
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("KUBERNETES_CONTEXT", None)
        os.environ.pop("KUBERNETES_NAMESPACE", None)
        self.client = KubernetesClient()

    def job(self, name: str = "train-1") -> dict:
        return self.cluster.jobs[(NAMESPACE, name)]

    def pod_spec(self) -> dict:
        return self.job()["spec"]["template"]["spec"]

    def container(self) -> dict:
        (container,) = self.pod_spec()["containers"]
        return container

    def add_pod(
        self,
        suffix: str = "a",
        *,
        phase: str = "Running",
        index: int = 0,
        exit_code: int | None = None,
        terminated_reason: str = "",
        status: dict | None = None,
        created: str = "2026-10-17T12:00:00Z",
    ) -> str:
        """Add one pod of the job, as the Job controller would create it."""
        name = f"train-1-{index}-{suffix}"
        pod_status: dict = {"phase": phase, **(status or {})}
        if exit_code is not None:
            pod_status["containerStatuses"] = [
                {
                    "state": {
                        "terminated": {
                            "exitCode": exit_code,
                            "reason": terminated_reason
                            or ("Completed" if exit_code == 0 else "Error"),
                        }
                    }
                }
            ]
        elif phase == "Running":
            pod_status["containerStatuses"] = [{"state": {"running": {}}}]
        self.cluster.pods[(NAMESPACE, name)] = {
            "metadata": {
                "name": name,
                "creationTimestamp": created,
                "labels": dict(
                    self.job()["spec"]["template"]["metadata"]["labels"]
                ),
                "annotations": {
                    "batch.kubernetes.io/job-completion-index": str(index)
                },
            },
            "status": pod_status,
        }
        return name


class SubmitTests(_JobsTest):

    def test_job_id_names_the_namespace_and_the_job(self) -> None:
        job_id = self.client.submit_job(_spec())

        self.assertEqual(job_id, JOB_ID)
        self.assertEqual(self.job()["kind"], "Job")
        self.assertEqual(self.job()["apiVersion"], "batch/v1")

    def test_generated_job_id_uses_the_prefix(self) -> None:
        spec = JobSpec(
            command="true",
            image="busybox",
            backend_options={"job_id_prefix": "eval", "namespace": "jobs"},
        )

        job_id = self.client.submit_job(spec)

        self.assertRegex(job_id, r"^jobs/eval-[0-9a-f]{16}$")

    def test_spec_maps_onto_one_container(self) -> None:
        self.client.submit_job(
            _spec(
                command="python train.py && echo done",
                cpu=2,
                memory_mb=4096,
                disk_mb=10240,
                gpu="1",
                env_vars={"EPOCHS": "3"},
                workdir="/app",
                timeout_secs=7200,
                labels={"team": "evals & research"},
            )
        )

        container = self.container()
        amounts = {
            "cpu": "2000m",
            "memory": "4096Mi",
            "ephemeral-storage": "10240Mi",
            "nvidia.com/gpu": "1",
        }
        self.assertEqual(container["name"], "job")
        self.assertEqual(container["image"], "trainer:1")
        self.assertEqual(
            container["command"],
            ["sh", "-c", "python train.py && echo done"],
        )
        self.assertEqual(
            container["resources"], {"requests": amounts, "limits": amounts}
        )
        self.assertEqual(container["workingDir"], "/app")
        self.assertIn({"name": "EPOCHS", "value": "3"}, container["env"])
        self.assertEqual(self.pod_spec()["restartPolicy"], "Never")
        self.assertEqual(self.job()["spec"]["activeDeadlineSeconds"], 7200)
        for labels in (
            self.job()["metadata"]["labels"],
            self.job()["spec"]["template"]["metadata"]["labels"],
        ):
            self.assertEqual(labels["team"], "evals---research")
            self.assertEqual(labels["bespokelabs.sandbox/kind"], "job")
            self.assertEqual(labels["bespokelabs.sandbox/id"], "train-1")

    def test_argv_command_runs_without_a_shell(self) -> None:
        self.client.submit_job(_spec(command=["python", "-c", "print(1)"]))

        self.assertEqual(
            self.container()["command"], ["python", "-c", "print(1)"]
        )

    def test_defaults_are_one_task_no_retries_and_no_ttl(self) -> None:
        self.client.submit_job(_spec())

        spec = self.job()["spec"]
        self.assertEqual(spec["backoffLimit"], 0)
        self.assertEqual(spec["completions"], 1)
        self.assertEqual(spec["parallelism"], 1)
        self.assertEqual(spec["completionMode"], "Indexed")
        self.assertEqual(spec["activeDeadlineSeconds"], 3600)
        self.assertNotIn("ttlSecondsAfterFinished", spec)
        self.assertNotIn("suspend", spec)

    def test_job_pods_get_no_privileges_or_credentials(self) -> None:
        self.client.submit_job(_spec())

        self.assertIs(self.container()["securityContext"]["privileged"], False)
        self.assertIs(self.pod_spec()["automountServiceAccountToken"], False)

    def test_retry_and_ttl_options(self) -> None:
        self.client.submit_job(
            _spec(
                backend_options={
                    "max_retry_count": 3,
                    "ttl_seconds_after_finished": 600,
                }
            )
        )

        self.assertEqual(self.job()["spec"]["backoffLimit"], 3)
        self.assertEqual(self.job()["spec"]["ttlSecondsAfterFinished"], 600)

    def test_pod_options_apply_to_the_job_pods(self) -> None:
        self.client.submit_job(
            _spec(
                backend_options={
                    "service_account": "trainer",
                    "node_selector": {"pool": "gpu"},
                    "tolerations": [{"key": "gpu", "operator": "Exists"}],
                    "runtime_class": "gvisor",
                    "image_pull_secrets": ["registry-creds"],
                    "annotations": {"example.com/owner": "me"},
                }
            )
        )

        pod = self.pod_spec()
        self.assertEqual(pod["serviceAccountName"], "trainer")
        self.assertEqual(pod["nodeSelector"], {"pool": "gpu"})
        self.assertEqual(pod["runtimeClassName"], "gvisor")
        self.assertEqual(pod["imagePullSecrets"], [{"name": "registry-creds"}])
        self.assertEqual(
            self.job()["spec"]["template"]["metadata"]["annotations"],
            {"example.com/owner": "me"},
        )

    def test_secret_env_vars_are_references_never_values(self) -> None:
        self.client.submit_job(
            _spec(
                backend_options={
                    "secret_env_vars": {"API_KEY": "provider-keys/api.key"}
                }
            )
        )

        self.assertIn(
            {
                "name": "API_KEY",
                "valueFrom": {
                    "secretKeyRef": {"name": "provider-keys", "key": "api.key"}
                },
            },
            self.container()["env"],
        )

    def test_malformed_secret_reference_is_not_echoed(self) -> None:
        with self.assertRaises(SandboxConfigurationError) as ctx:
            self.client.submit_job(
                _spec(backend_options={"secret_env_vars": {"KEY": "s3cr3t!"}})
            )

        self.assertNotIn("s3cr3t", str(ctx.exception))
        self.assertEqual(self.cluster.jobs, {})

    def test_secret_cannot_shadow_a_literal_variable(self) -> None:
        with self.assertRaisesRegex(SandboxConfigurationError, "both"):
            self.client.submit_job(
                _spec(
                    env_vars={"KEY": "x"},
                    backend_options={"secret_env_vars": {"KEY": "s/k"}},
                )
            )

    def test_task_count_and_parallelism_make_an_indexed_job(self) -> None:
        self.client.submit_job(
            _spec(backend_options={"task_count": 8, "parallelism": 2})
        )

        spec = self.job()["spec"]
        self.assertEqual(spec["completions"], 8)
        self.assertEqual(spec["parallelism"], 2)
        env = {item["name"]: item for item in self.container()["env"]}
        self.assertEqual(env["BATCH_TASK_COUNT"]["value"], "8")
        self.assertEqual(
            env["BATCH_TASK_INDEX"]["valueFrom"]["fieldRef"]["fieldPath"],
            "metadata.annotations['batch.kubernetes.io/job-completion-index']",
        )

    def test_parallelism_defaults_to_every_task(self) -> None:
        self.client.submit_job(_spec(backend_options={"task_count": 4}))

        self.assertEqual(self.job()["spec"]["parallelism"], 4)

    def test_no_internet_labels_pods_for_the_shared_deny_policy(self) -> None:
        self.client.submit_job(_spec(allow_internet=False))
        self.client.submit_job(
            _spec(allow_internet=False, backend_options={"job_id": "train-2"})
        )

        (policy,) = self.cluster.policies.values()
        self.assertEqual(
            policy["spec"],
            {
                "podSelector": {
                    "matchLabels": {"bespokelabs.sandbox/egress": "none"}
                },
                "policyTypes": ["Egress"],
                "egress": [],
            },
        )
        labels = self.job()["spec"]["template"]["metadata"]["labels"]
        self.assertEqual(labels["bespokelabs.sandbox/egress"], "none")
        names = self.cluster.names()
        self.assertLess(names.index("create_policy"), names.index("create_job"))

    def test_jobs_with_internet_create_no_policy(self) -> None:
        self.client.submit_job(_spec())

        self.assertEqual(self.cluster.policies, {})
        self.assertNotIn(
            "bespokelabs.sandbox/egress",
            self.job()["spec"]["template"]["metadata"]["labels"],
        )

    def test_invalid_specs_are_rejected_before_any_call(self) -> None:
        for kwargs in (
            {"image": None},
            {"gpu": "L4"},
            {"backend_options": {"job_id": "Not_Valid"}},
            {"backend_options": {"task_count": 0}},
            {"backend_options": {"task_count": 2, "parallelism": 3}},
            {"backend_options": {"max_retry_count": -1}},
            {"backend_options": {"ttl_seconds_after_finished": "soon"}},
            {"backend_options": {"labels": {"a": "b"}}},
            {"backend_options": {"command": ["x"]}},
            {"backend_options": {"region": "us-central1"}},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(SandboxConfigurationError) as ctx:
                    self.client.submit_job(_spec(**kwargs))
                self.assertEqual(ctx.exception.op, "submit_job")
        self.assertEqual(self.cluster.calls, [])

    def test_host_network_is_not_supported(self) -> None:
        with self.assertRaises(FeatureNotSupportedError):
            self.client.submit_job(
                _spec(backend_options={"host_network": True})
            )

    def test_forbidden_submit_is_an_authentication_error(self) -> None:
        self.cluster.failures["create_job"] = fakes.ApiException(
            403, "Forbidden", '{"message": "jobs.batch is forbidden"}'
        )

        with self.assertRaisesRegex(
            SandboxAuthenticationError, "jobs.batch is forbidden"
        ):
            self.client.submit_job(_spec())


class IdempotencyTests(_JobsTest):

    def test_same_job_id_and_spec_returns_the_existing_job(self) -> None:
        first = self.client.submit_job(_spec(env_vars={"A": "1"}))
        uid = self.job()["metadata"]["uid"]

        second = KubernetesClient().submit_job(_spec(env_vars={"A": "1"}))

        self.assertEqual(second, first)
        self.assertEqual(len(self.cluster.jobs), 1)
        self.assertEqual(self.job()["metadata"]["uid"], uid)

    def test_same_job_id_with_another_spec_is_a_conflict(self) -> None:
        self.client.submit_job(_spec(env_vars={"A": "1"}))

        with self.assertRaisesRegex(
            SandboxConfigurationError, "already exists with a different spec"
        ) as ctx:
            self.client.submit_job(_spec(env_vars={"A": "2"}))

        self.assertEqual(ctx.exception.context["job_id"], JOB_ID)
        self.assertEqual(len(self.cluster.jobs), 1)

    def test_job_made_by_something_else_is_a_conflict(self) -> None:
        self.cluster.jobs[(NAMESPACE, "train-1")] = {
            "metadata": {"name": "train-1"},
            "spec": {},
        }

        with self.assertRaisesRegex(
            SandboxConfigurationError, "already exists"
        ):
            self.client.submit_job(_spec())

    def test_fingerprint_is_stable_and_covers_the_whole_job(self) -> None:
        def digest(spec: JobSpec) -> str:
            manifest = k8s_job.job_manifest("train-1", spec)
            return manifest["metadata"]["annotations"][
                "bespokelabs.sandbox/spec-sha256"
            ]

        base = digest(_spec(env_vars={"A": "1", "B": "2"}))
        self.assertEqual(base, digest(_spec(env_vars={"A": "1", "B": "2"})))
        self.assertRegex(base, r"^[0-9a-f]{64}$")
        for changed in (
            _spec(env_vars={"A": "1", "B": "3"}),
            _spec(env_vars={"A": "1", "B": "2"}, timeout_secs=60),
            _spec(env_vars={"A": "1", "B": "2"}, image="trainer:2"),
            _spec(
                env_vars={"A": "1", "B": "2"},
                backend_options={"max_retry_count": 1},
            ),
        ):
            self.assertNotEqual(base, digest(changed))


class StatusTests(_JobsTest):

    def setUp(self) -> None:
        super().setUp()
        self.client.submit_job(_spec(labels={"run": "42"}))

    def status(self):
        return self.client.job_status(JOB_ID)

    def test_new_job_is_pending(self) -> None:
        status = self.status()

        self.assertIs(status.state, JobState.PENDING)
        self.assertIsNone(status.reason)
        self.assertFalse(status.done)
        self.assertEqual(status.job_id, JOB_ID)
        self.assertEqual(status.details["backend"], "kubernetes")
        self.assertEqual(status.details["uid"], "uid-train-1")
        self.assertEqual(status.details["labels"]["run"], "42")

    def test_running_pod_means_running(self) -> None:
        self.job()["status"] = {
            "active": 1,
            "startTime": "2026-10-17T12:00:01Z",
        }
        self.add_pod()

        status = self.status()

        self.assertIs(status.state, JobState.RUNNING)
        self.assertEqual(
            status.started_at,
            datetime.datetime(
                2026, 10, 17, 12, 0, 1, tzinfo=datetime.timezone.utc
            ),
        )
        self.assertIsNone(status.finished_at)

    def test_complete_job_succeeded(self) -> None:
        self.job()["status"] = {
            "succeeded": 1,
            "completionTime": "2026-10-17T12:04:00Z",
            "conditions": [_condition("Complete")],
        }
        self.add_pod(phase="Succeeded", exit_code=0)

        status = self.status()

        self.assertIs(status.state, JobState.SUCCEEDED)
        self.assertEqual(status.exit_code, 0)
        self.assertIsNone(status.reason)
        self.assertEqual(status.finished_at.minute, 4)
        self.assertTrue(status.done)

    def test_failed_command_reports_its_exit_code(self) -> None:
        self.job()["status"] = {
            "failed": 1,
            "conditions": [
                _condition("Failed", "BackoffLimitExceeded", "backoff limit")
            ],
        }
        self.add_pod(phase="Failed", exit_code=3)

        status = self.status()

        self.assertIs(status.state, JobState.FAILED)
        self.assertEqual(status.exit_code, 3)
        self.assertEqual(status.reason, "exit_code")
        self.assertEqual(status.finished_at.minute, 5)

    def test_deadline_exceeded_is_a_timeout(self) -> None:
        self.job()["status"] = {
            "conditions": [
                _condition(
                    "Failed",
                    "DeadlineExceeded",
                    "Job was active longer than specified deadline",
                )
            ]
        }

        status = self.status()

        self.assertIs(status.state, JobState.FAILED)
        self.assertEqual(status.reason, "timeout")
        self.assertIsNone(status.exit_code)
        self.assertIn("deadline", status.details["message"])

    def test_out_of_memory_kill_is_named(self) -> None:
        self.job()["status"] = {"conditions": [_condition("Failed")]}
        self.add_pod(
            phase="Failed", exit_code=137, terminated_reason="OOMKilled"
        )

        status = self.status()

        self.assertEqual(status.reason, "out_of_memory")
        self.assertEqual(status.exit_code, 137)

    def test_evicted_and_preempted_pods_are_told_apart(self) -> None:
        cases = [
            ({"reason": "Evicted", "message": "node low on memory"}, "evicted"),
            (
                {
                    "conditions": [
                        {
                            "type": "DisruptionTarget",
                            "status": "True",
                            "reason": "PreemptionByScheduler",
                            "message": "preempted by a higher priority pod",
                        }
                    ]
                },
                "preempted",
            ),
            (
                {
                    "conditions": [
                        {
                            "type": "DisruptionTarget",
                            "status": "True",
                            "reason": "DeletionByTaintManager",
                        }
                    ]
                },
                "evicted",
            ),
        ]
        self.job()["status"] = {"conditions": [_condition("Failed")]}
        for pod_status, reason in cases:
            with self.subTest(reason=reason, pod_status=pod_status):
                self.cluster.pods.clear()
                self.add_pod(phase="Failed", status=pod_status)

                status = self.status()

                self.assertIs(status.state, JobState.FAILED)
                self.assertEqual(status.reason, reason)
                self.assertIsNone(status.exit_code)

    def test_failed_job_without_pods_says_job_failed(self) -> None:
        self.job()["status"] = {
            "conditions": [
                _condition("Failed", "BackoffLimitExceeded", "backoff limit")
            ]
        }

        status = self.status()

        self.assertEqual(status.reason, "job_failed")
        self.assertEqual(status.details["message"], "backoff limit")

    def test_unschedulable_pod_is_pending_for_capacity(self) -> None:
        self.add_pod(
            phase="Pending",
            status=fakes.unschedulable_status("0/3 nodes: Insufficient cpu")(
                {}
            ),
        )

        status = self.status()

        self.assertIs(status.state, JobState.PENDING)
        self.assertEqual(status.reason, "capacity_unavailable")
        self.assertIn("Insufficient cpu", status.details["message"])

    def test_image_pull_failure_is_pending_with_a_reason(self) -> None:
        self.add_pod(
            phase="Pending",
            status=fakes.waiting_status("ImagePullBackOff", "pull denied")({}),
        )

        status = self.status()

        self.assertIs(status.state, JobState.PENDING)
        self.assertEqual(status.reason, "image_pull_failed")
        self.assertIn("pull denied", status.details["message"])

    def test_quota_that_blocks_pod_creation_is_reported(self) -> None:
        self.cluster.events = [
            {
                "reason": "FailedCreate",
                "message": 'pods "train-1-0-x" is forbidden: exceeded quota: '
                "compute, requested: cpu=2, used: cpu=8, limited: cpu=8",
            }
        ]

        status = self.status()

        self.assertIs(status.state, JobState.PENDING)
        self.assertEqual(status.reason, "quota_exceeded")
        _, _, kwargs = self.cluster.calls[-1]
        self.assertIn("involvedObject.name=train-1", kwargs["field_selector"])

    def test_missing_job_is_unknown_never_success(self) -> None:
        status = self.client.job_status(f"{NAMESPACE}/gone")

        self.assertIs(status.state, JobState.UNKNOWN)
        self.assertEqual(status.reason, "job_not_found")
        self.assertTrue(status.done)

    def test_job_being_deleted_is_still_running(self) -> None:
        self.job()["metadata"]["deletionTimestamp"] = "2026-10-17T12:06:00Z"
        self.add_pod()

        status = self.status()

        self.assertIs(status.state, JobState.RUNNING)
        self.assertEqual(status.reason, "deleting")

    def test_malformed_job_id_is_a_configuration_error(self) -> None:
        for job_id in ("train-1", "a/b/c", "projects/p/locations/r/jobs/j", ""):
            with self.subTest(job_id=job_id):
                with self.assertRaises(SandboxConfigurationError):
                    self.client.job_status(job_id)

    def test_only_this_jobs_pods_are_read(self) -> None:
        self.status()

        (_, namespace, kwargs) = [
            call for call in self.cluster.calls if call[0] == "list_pods"
        ][-1]
        self.assertEqual(namespace, NAMESPACE)
        self.assertEqual(
            kwargs["label_selector"],
            "bespokelabs.sandbox/id=train-1,bespokelabs.sandbox/kind=job",
        )

    def test_read_failure_raises(self) -> None:
        self.cluster.failures["read_job"] = fakes.ApiException(
            500, "Internal Server Error", '{"message": "etcd unavailable"}'
        )

        with self.assertRaisesRegex(Exception, "etcd unavailable"):
            self.status()


class MultiTaskStatusTests(_JobsTest):

    def setUp(self) -> None:
        super().setUp()
        self.client.submit_job(
            _spec(backend_options={"task_count": 4, "max_retry_count": 1})
        )

    def test_tasks_are_counted_by_outcome(self) -> None:
        self.job()["status"] = {"active": 1}
        self.add_pod(phase="Succeeded", index=0, exit_code=0)
        self.add_pod(phase="Failed", index=1, exit_code=2)
        self.add_pod(phase="Running", index=2)

        status = self.client.job_status(JOB_ID)

        self.assertIs(status.state, JobState.RUNNING)
        self.assertEqual(
            status.details["tasks"],
            {
                "count": 4,
                "succeeded": 1,
                "failed": 1,
                "other": 2,
                "failures": [
                    {"index": 1, "exit_code": 2, "reason": "exit_code"}
                ],
                "truncated": False,
            },
        )

    def test_job_fails_with_its_lowest_index_failure(self) -> None:
        self.job()["status"] = {"conditions": [_condition("Failed")]}
        self.add_pod(phase="Failed", index=3, exit_code=9)
        self.add_pod(phase="Failed", index=1, exit_code=4)

        status = self.client.job_status(JOB_ID)

        self.assertIs(status.state, JobState.FAILED)
        self.assertEqual(status.exit_code, 4)
        self.assertEqual(status.reason, "exit_code")
        self.assertEqual(status.details["tasks"]["failed"], 2)

    def test_retried_task_that_then_succeeded_did_not_fail(self) -> None:
        self.add_pod("a", phase="Failed", index=0, exit_code=1)
        self.add_pod(
            "b",
            phase="Succeeded",
            index=0,
            exit_code=0,
            created="2026-10-17T12:01:00Z",
        )

        tasks = self.client.job_status(JOB_ID).details["tasks"]

        self.assertEqual((tasks["succeeded"], tasks["failed"]), (1, 0))

    def test_retried_task_reports_its_latest_failure(self) -> None:
        self.job()["status"] = {"conditions": [_condition("Failed")]}
        self.add_pod("z", phase="Failed", index=0, exit_code=1)
        self.add_pod(
            "a",
            phase="Failed",
            index=0,
            exit_code=7,
            created="2026-10-17T12:01:00Z",
        )

        self.assertEqual(self.client.job_status(JOB_ID).exit_code, 7)

    def test_single_task_job_has_no_task_summary(self) -> None:
        self.client.submit_job(_spec(backend_options={"job_id": "solo"}))

        status = self.client.job_status(f"{NAMESPACE}/solo")

        self.assertNotIn("tasks", status.details)


class LogTests(_JobsTest):

    def setUp(self) -> None:
        super().setUp()
        self.client.submit_job(_spec(backend_options={"task_count": 2}))

    def test_logs_of_every_pod_in_task_order(self) -> None:
        second = self.add_pod(index=1)
        first = self.add_pod(index=0)
        self.cluster.logs = {first: "a1\na2\n", second: "b1\nb2"}

        self.assertEqual(self.client.job_logs(JOB_ID), "a1\na2\nb1\nb2\n")
        _, _, _, kwargs = self.cluster.calls[-1]
        self.assertEqual(kwargs, {"container": "job"})

    def test_tail_returns_the_last_lines(self) -> None:
        first = self.add_pod(index=0)
        second = self.add_pod(index=1)
        self.cluster.logs = {first: "a1\na2\na3\n", second: "b1\n"}

        self.assertEqual(self.client.job_logs(JOB_ID, tail=2), "a3\nb1\n")
        self.assertEqual(self.cluster.calls[-1][3]["tail_lines"], 2)

    def test_tail_zero_reads_nothing(self) -> None:
        self.add_pod()
        self.cluster.calls.clear()

        self.assertEqual(self.client.job_logs(JOB_ID, tail=0), "")
        self.assertNotIn("read_log", self.cluster.names())

    def test_pod_that_has_not_started_has_no_logs_yet(self) -> None:
        self.add_pod(phase="Pending")

        self.assertEqual(self.client.job_logs(JOB_ID), "")

    def test_logs_of_a_missing_job_raise_not_found(self) -> None:
        with self.assertRaisesRegex(SandboxNotFoundError, "no longer exists"):
            self.client.job_logs(f"{NAMESPACE}/gone")

    def test_log_read_failure_raises(self) -> None:
        self.add_pod()
        self.cluster.failures["read_log"] = fakes.ApiException(
            403, "Forbidden", '{"message": "pods/log is forbidden"}'
        )

        with self.assertRaisesRegex(
            SandboxAuthenticationError, "pods/log is forbidden"
        ):
            self.client.job_logs(JOB_ID)


class CancelTests(_JobsTest):

    def setUp(self) -> None:
        super().setUp()
        self.client.submit_job(_spec())

    def test_cancel_suspends_the_job_and_reports_cancelling(self) -> None:
        self.job()["status"] = {"active": 1}
        self.add_pod()

        status = self.client.cancel_job(JOB_ID)

        self.assertIs(status.state, JobState.RUNNING)
        self.assertEqual(status.reason, "cancelling")
        self.assertIs(self.job()["spec"]["suspend"], True)
        self.assertEqual(
            self.job()["metadata"]["annotations"][
                "bespokelabs.sandbox/cancelled"
            ],
            "true",
        )
        # Consistent with what job_status says while the pods stop.
        self.assertEqual(self.client.job_status(JOB_ID).reason, "cancelling")

    def test_cancelled_job_settles_once_its_pods_are_gone(self) -> None:
        self.job()["status"] = {"active": 1}
        self.add_pod()
        self.client.cancel_job(JOB_ID)
        # The Job controller deletes a suspended Job's pods.
        self.cluster.pods.clear()
        self.job()["status"] = {
            "conditions": [_condition("Suspended", "JobSuspended")]
        }

        status = self.client.job_status(JOB_ID)

        self.assertIs(status.state, JobState.CANCELLED)
        self.assertEqual(status.reason, "cancelled")
        self.assertTrue(status.done)

    def test_cancel_twice_patches_once(self) -> None:
        self.job()["status"] = {"active": 1}
        self.add_pod()

        self.client.cancel_job(JOB_ID)
        self.client.cancel_job(JOB_ID)

        self.assertEqual(self.cluster.names().count("patch_job"), 1)

    def test_finished_job_keeps_its_state(self) -> None:
        self.job()["status"] = {"conditions": [_condition("Complete")]}

        status = self.client.cancel_job(JOB_ID)

        self.assertIs(status.state, JobState.SUCCEEDED)
        self.assertNotIn("patch_job", self.cluster.names())

    def test_job_that_finished_before_the_cancel_landed_stays_finished(
        self,
    ) -> None:
        self.client.cancel_job(JOB_ID)
        self.job()["status"] = {"conditions": [_condition("Complete")]}

        self.assertIs(self.client.job_status(JOB_ID).state, JobState.SUCCEEDED)

    def test_cancelling_a_missing_job_returns_unknown(self) -> None:
        status = self.client.cancel_job(f"{NAMESPACE}/gone")

        self.assertIs(status.state, JobState.UNKNOWN)
        self.assertEqual(status.reason, "job_not_found")

    def test_failed_cancel_raises(self) -> None:
        self.cluster.failures["patch_job"] = fakes.ApiException(
            403, "Forbidden", '{"message": "cannot patch jobs.batch"}'
        )

        with self.assertRaisesRegex(
            SandboxAuthenticationError, "cannot patch jobs.batch"
        ):
            self.client.cancel_job(JOB_ID)


class SandboxClientJobsTests(_JobsTest):
    """The backend behind the public ``SandboxClient`` job methods."""

    def test_submit_wait_logs_through_the_public_api(self) -> None:
        client = SandboxClient("kubernetes")
        job_id = client.submit_job(_spec())
        pod = self.add_pod(phase="Succeeded", exit_code=0)
        self.cluster.logs[pod] = "done\n"
        self.job()["status"] = {"conditions": [_condition("Complete")]}

        status = client.wait_job(job_id, timeout_secs=5, poll_secs=0.1)

        self.assertIs(status.state, JobState.SUCCEEDED)
        self.assertEqual(client.job_logs(job_id, tail=10), "done\n")

    def test_sandboxes_and_jobs_do_not_list_each_other(self) -> None:
        client = SandboxClient("kubernetes")
        client.submit_job(_spec(labels={"owner": "tests"}))
        self.add_pod()

        self.assertEqual(client.list_sandboxes({"owner": "tests"}), [])


if __name__ == "__main__":
    unittest.main()
