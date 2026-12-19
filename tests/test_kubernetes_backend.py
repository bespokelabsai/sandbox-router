"""Kubernetes backend tests.

The ``kubernetes`` package is replaced by an in-memory fake, so these tests
need no extra, no cluster and no kubeconfig, and never call a real API.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

from bespokelabs.sandbox import (
    AsyncSandboxClient,
    NetworkPolicy,
    Sandbox,
    SandboxClient,
)
from bespokelabs.sandbox.backends import BACKENDS
from bespokelabs.sandbox.backends import _kubernetes_job as k8s_job
from bespokelabs.sandbox.backends import _kubernetes_pod as k8s_pod
from bespokelabs.sandbox.backends import kubernetes as k8s_backend
from bespokelabs.sandbox.backends.kubernetes import (
    KubernetesClient,
    KubernetesSession,
)
from bespokelabs.sandbox.exceptions import (
    BackendNotInstalledError,
    ErrorOutcome,
    FeatureNotSupportedError,
    SandboxAuthenticationError,
    SandboxConfigurationError,
    SandboxCreationError,
    SandboxExecutionError,
    SandboxNotFoundError,
    SandboxPathNotFoundError,
    SandboxTimeoutError,
)
from bespokelabs.sandbox.types import (
    JobSpec,
    SandboxConfig,
    SandboxEnd,
    SandboxSessionState,
)
from tests import kubernetes_fakes as fakes


def _config(**kwargs) -> SandboxConfig:
    return SandboxConfig(backend="kubernetes", **kwargs)


class _KubernetesTest(unittest.TestCase):

    def setUp(self) -> None:
        self.cluster = fakes.install(self)
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("KUBERNETES_CONTEXT", None)
        os.environ.pop("KUBERNETES_NAMESPACE", None)
        sleep = mock.patch.object(k8s_backend.time, "sleep")
        sleep.start()
        self.addCleanup(sleep.stop)
        self.client = KubernetesClient()

    def create(self, **kwargs) -> KubernetesSession:
        return self.client.create(_config(**kwargs))

    def pod(self) -> dict:
        (pod,) = self.cluster.pods.values()
        return pod

    def container(self) -> dict:
        (container,) = self.pod()["spec"]["containers"]
        return container


class RegistrationTests(unittest.TestCase):

    def test_backend_is_registered(self) -> None:
        self.assertIs(BACKENDS["kubernetes"], KubernetesClient)

    def test_missing_client_package_says_what_to_install(self) -> None:
        with mock.patch.dict(sys.modules, {"kubernetes": None}):
            with self.assertRaisesRegex(
                BackendNotInstalledError, r"bespokelabs-sandbox\[kubernetes\]"
            ):
                KubernetesClient()


class CredentialTests(_KubernetesTest):

    def test_in_a_pod_uses_the_service_account(self) -> None:
        self.cluster.in_cluster = True
        with mock.patch.object(
            k8s_backend, "_read_text", return_value="pod-ns"
        ):
            session = self.create()

        self.assertEqual(self.cluster.loaded, [("incluster",)])
        self.assertEqual(session.provider_resource_id.split("/")[0], "pod-ns")

    def test_outside_a_pod_uses_the_kubeconfig_and_its_namespace(self) -> None:
        session = self.create()

        self.assertEqual(self.cluster.loaded, [("kubeconfig", None)])
        self.assertEqual(session.provider_resource_id.split("/")[0], "team-a")

    def test_context_option_wins_over_in_cluster_credentials(self) -> None:
        self.cluster.in_cluster = True

        session = self.create(backend_options={"context": "other"})

        self.assertEqual(self.cluster.loaded, [("kubeconfig", "other")])
        # That context names no namespace.
        self.assertEqual(session.provider_resource_id.split("/")[0], "default")
        self.assertEqual(session.session_state()["context"], "other")

    def test_environment_selects_context_and_namespace(self) -> None:
        os.environ["KUBERNETES_CONTEXT"] = "other"
        os.environ["KUBERNETES_NAMESPACE"] = "from-env"

        session = self.create()

        self.assertEqual(self.cluster.loaded, [("kubeconfig", "other")])
        self.assertEqual(session.provider_resource_id.split("/")[0], "from-env")

    def test_namespace_option_wins_over_the_environment(self) -> None:
        os.environ["KUBERNETES_NAMESPACE"] = "from-env"

        session = self.create(backend_options={"namespace": "chosen"})

        self.assertEqual(session.provider_resource_id.split("/")[0], "chosen")

    def test_credentials_load_once_per_context(self) -> None:
        self.create()
        self.create()

        self.assertEqual(self.cluster.loaded, [("kubeconfig", None)])

    def test_no_credentials_is_an_authentication_error(self) -> None:
        with self.assertRaisesRegex(
            SandboxAuthenticationError, "No usable Kubernetes credentials"
        ):
            self.create(backend_options={"context": "missing"})
        self.assertEqual(self.cluster.pods, {})


class PodManifestTests(_KubernetesTest):

    def test_defaults(self) -> None:
        session = self.create()

        pod = self.pod()
        container = self.container()
        self.assertEqual(container["image"], "python:3.12-slim")
        self.assertEqual(container["command"], ["tail", "-f", "/dev/null"])
        self.assertEqual(
            container["resources"],
            {
                "requests": {"cpu": "1000m", "memory": "1024Mi"},
                "limits": {"cpu": "1000m", "memory": "1024Mi"},
            },
        )
        self.assertNotIn("env", container)
        self.assertNotIn("workingDir", container)
        self.assertEqual(pod["spec"]["restartPolicy"], "Never")
        self.assertNotIn("activeDeadlineSeconds", pod["spec"])
        self.assertNotIn("serviceAccountName", pod["spec"])
        self.assertNotIn("hostNetwork", pod["spec"])
        name = pod["metadata"]["name"]
        self.assertRegex(name, r"^sandbox-[0-9a-f]{16}$")
        self.assertEqual(session.provider_resource_id, f"team-a/{name}")
        self.assertEqual(
            pod["metadata"]["labels"],
            {
                "app.kubernetes.io/managed-by": "bespokelabs-sandbox",
                "bespokelabs.sandbox/kind": "sandbox",
                "bespokelabs.sandbox/id": name,
            },
        )

    def test_untrusted_code_gets_no_privileges_or_credentials(self) -> None:
        self.create()

        self.assertIs(self.container()["securityContext"]["privileged"], False)
        self.assertIs(self.pod()["spec"]["automountServiceAccountToken"], False)
        self.assertIs(self.pod()["spec"]["enableServiceLinks"], False)

    def test_config_fields_map_onto_the_pod(self) -> None:
        self.create(
            image="ghcr.io/example/app:1",
            cpu=0.5,
            memory_mb=2048,
            disk_mb=4096,
            gpu="2",
            env_vars={"A": "1", "B": "two"},
            workdir="/work",
            timeout_secs=900,
            timeout_secs_explicit=True,
        )

        container = self.container()
        amounts = {
            "cpu": "500m",
            "memory": "2048Mi",
            "ephemeral-storage": "4096Mi",
            "nvidia.com/gpu": "2",
        }
        self.assertEqual(container["image"], "ghcr.io/example/app:1")
        self.assertEqual(
            container["resources"], {"requests": amounts, "limits": amounts}
        )
        self.assertEqual(
            container["env"],
            [{"name": "A", "value": "1"}, {"name": "B", "value": "two"}],
        )
        self.assertEqual(container["workingDir"], "/work")
        self.assertEqual(self.pod()["spec"]["activeDeadlineSeconds"], 900)

    def test_a_default_timeout_does_not_cap_the_pod_lifetime(self) -> None:
        self.create(timeout_secs=900)

        self.assertNotIn("activeDeadlineSeconds", self.pod()["spec"])

    def test_gpu_resource_name_can_be_overridden(self) -> None:
        self.create(gpu="1", backend_options={"gpu_resource": "amd.com/gpu"})

        limits = self.container()["resources"]["limits"]
        self.assertEqual(limits["amd.com/gpu"], "1")
        self.assertNotIn("nvidia.com/gpu", limits)

    def test_gpu_must_be_a_count(self) -> None:
        with self.assertRaisesRegex(SandboxConfigurationError, "node_selector"):
            self.create(gpu="L4")
        self.assertEqual(self.cluster.calls, [])

    def test_labels_are_sanitized_and_cannot_replace_ours(self) -> None:
        self.create(
            backend_options={
                "labels": {
                    "team": "research & dev",
                    "example.com/run id": "42",
                    "bespokelabs.sandbox/kind": "spoofed",
                }
            }
        )

        labels = self.pod()["metadata"]["labels"]
        self.assertEqual(labels["team"], "research---dev")
        self.assertEqual(labels["example.com/run-id"], "42")
        self.assertEqual(labels["bespokelabs.sandbox/kind"], "sandbox")

    def test_a_label_key_with_nothing_valid_is_rejected(self) -> None:
        with self.assertRaisesRegex(SandboxConfigurationError, "label name"):
            self.create(backend_options={"labels": {"!!!": "x"}})

    def test_scheduling_and_runtime_options(self) -> None:
        tolerations = [
            {"key": "gpu", "operator": "Exists", "effect": "NoSchedule"}
        ]
        self.create(
            backend_options={
                "service_account": "runner",
                "node_selector": {"pool": "sandboxes"},
                "tolerations": tolerations,
                "runtime_class": "gvisor",
                "image_pull_secrets": ["registry-creds"],
                "image_pull_policy": "Always",
                "annotations": {"example.com/owner": "me"},
            }
        )

        spec = self.pod()["spec"]
        self.assertEqual(spec["serviceAccountName"], "runner")
        self.assertEqual(spec["nodeSelector"], {"pool": "sandboxes"})
        self.assertEqual(spec["tolerations"], tolerations)
        self.assertEqual(spec["runtimeClassName"], "gvisor")
        self.assertEqual(spec["imagePullSecrets"], [{"name": "registry-creds"}])
        self.assertEqual(self.container()["imagePullPolicy"], "Always")
        self.assertEqual(
            self.pod()["metadata"]["annotations"], {"example.com/owner": "me"}
        )
        # Naming a service account does not hand its token to the sandbox.
        self.assertIs(spec["automountServiceAccountToken"], False)

    def test_privileged_and_token_mount_are_explicit_opt_ins(self) -> None:
        self.create(
            backend_options={
                "privileged": True,
                "automount_service_account_token": True,
            }
        )

        self.assertIs(self.container()["securityContext"]["privileged"], True)
        self.assertIs(self.pod()["spec"]["automountServiceAccountToken"], True)

    def test_privileged_must_be_a_real_boolean(self) -> None:
        with self.assertRaisesRegex(SandboxConfigurationError, "privileged"):
            self.create(backend_options={"privileged": "false"})

    def test_start_command_replaces_the_keepalive(self) -> None:
        self.create(backend_options={"command": ["python", "-m", "server"]})
        self.assertEqual(
            self.container()["command"], ["python", "-m", "server"]
        )

    def test_start_command_string_runs_in_a_shell(self) -> None:
        self.create(backend_options={"command": "serve & wait"})
        self.assertEqual(
            self.container()["command"], ["sh", "-c", "serve & wait"]
        )

    def test_host_network_is_not_supported(self) -> None:
        with self.assertRaises(FeatureNotSupportedError):
            self.create(backend_options={"host_network": True})
        self.assertEqual(self.cluster.calls, [])

    def test_unknown_option_is_rejected(self) -> None:
        with self.assertRaisesRegex(SandboxConfigurationError, "hostPID"):
            self.create(backend_options={"hostPID": True})

    def test_bad_option_values_are_rejected(self) -> None:
        for options in (
            {"image_pull_policy": "Sometimes"},
            {"tolerations": {"key": "gpu"}},
            {"node_selector": {"pool": 1}},
            {"create_timeout": 0},
            {"command": []},
        ):
            with self.subTest(options=options):
                with self.assertRaises(SandboxConfigurationError):
                    self.create(backend_options=options)


class CreateFailureTests(_KubernetesTest):

    def assert_nothing_left(self) -> None:
        self.assertEqual(
            [
                pod
                for pod in self.cluster.pods.values()
                if not pod.get("deleted")
            ],
            [],
        )
        self.assertEqual(self.cluster.policies, {})

    def test_image_pull_failure_is_reported_and_the_pod_deleted(self) -> None:
        self.cluster.status_for = fakes.waiting_status(
            "ImagePullBackOff", 'Back-off pulling image "nope:1"'
        )

        with self.assertRaises(SandboxCreationError) as ctx:
            self.create(image="nope:1")

        self.assertIn("ImagePullBackOff", str(ctx.exception))
        self.assertIn('Back-off pulling image "nope:1"', str(ctx.exception))
        self.assertEqual(ctx.exception.context["cleanup"], "deleted")
        self.assertIs(ctx.exception.outcome, ErrorOutcome.FAILED)
        self.assert_nothing_left()

    def test_unschedulable_pod_times_out_with_the_scheduler_reason(
        self,
    ) -> None:
        self.cluster.status_for = fakes.unschedulable_status(
            "0/3 nodes are available: 3 Insufficient nvidia.com/gpu."
        )
        self.cluster.events = [
            {"reason": "FailedScheduling", "message": "no GPU nodes"}
        ]

        with self.assertRaises(SandboxTimeoutError) as ctx:
            self.create(gpu="1", backend_options={"create_timeout": 0.01})

        message = str(ctx.exception)
        self.assertIn("Unschedulable", message)
        self.assertIn("3 Insufficient nvidia.com/gpu", message)
        self.assertIn("FailedScheduling: no GPU nodes", message)
        self.assert_nothing_left()

    def test_container_that_exits_at_once_fails_the_create(self) -> None:
        self.cluster.status_for = lambda pod: {
            "phase": "Failed",
            "containerStatuses": [
                {"state": {"terminated": {"reason": "Error", "exitCode": 127}}}
            ],
        }

        with self.assertRaisesRegex(
            SandboxCreationError, r"Error \(exit code 127\)"
        ):
            self.create(backend_options={"command": ["missing-binary"]})
        self.assert_nothing_left()

    def test_rejected_pod_is_an_error_and_leaves_no_policy(self) -> None:
        self.cluster.failures["create_pod"] = fakes.ApiException(
            422, "Unprocessable Entity", '{"message": "bad image name"}'
        )

        with self.assertRaisesRegex(SandboxCreationError, "bad image name"):
            self.create(network=NetworkPolicy(mode="none"))

        self.assertIn("delete_policy", self.cluster.names())
        self.assert_nothing_left()

    def test_forbidden_create_is_an_authentication_error(self) -> None:
        self.cluster.failures["create_pod"] = fakes.ApiException(
            403, "Forbidden", '{"message": "pods is forbidden"}'
        )

        with self.assertRaisesRegex(
            SandboxAuthenticationError, "pods is forbidden"
        ):
            self.create()

    def test_interrupted_create_still_deletes_the_pod(self) -> None:
        self.cluster.status_for = fakes.waiting_status("ContainerCreating", "")
        k8s_backend.time.sleep.side_effect = KeyboardInterrupt

        with self.assertRaises(KeyboardInterrupt):
            self.create()

        self.assert_nothing_left()

    def test_failed_cleanup_makes_the_outcome_unknown(self) -> None:
        self.cluster.status_for = fakes.waiting_status("ErrImagePull", "denied")
        self.cluster.failures["delete_pod"] = fakes.ApiException(
            500, "Internal Server Error", '{"message": "etcd unavailable"}'
        )

        with self.assertRaises(SandboxCreationError) as ctx:
            self.create()

        self.assertIs(ctx.exception.outcome, ErrorOutcome.UNKNOWN)
        self.assertIn("failed", ctx.exception.context["cleanup"])
        self.assertIn("/sandbox-", ctx.exception.context["pod"])


class ExecTests(_KubernetesTest):

    def setUp(self) -> None:
        super().setUp()
        self.session = self.create()

    def test_shell_command_returns_output_and_exit_code(self) -> None:
        result = self.session.execute_command("echo out; echo err >&2; exit 3")

        self.assertEqual(result.stdout, "out\n")
        self.assertEqual(result.stderr, "err\n")
        self.assertEqual(result.exit_code, 3)

    def test_shell_command_is_passed_as_one_argument(self) -> None:
        self.session.execute_command("echo 'a b' \"$HOME\"")

        command = self.cluster.exec_commands[-1]
        self.assertEqual(command[:2], ["sh", "-c"])
        self.assertEqual(command[-1], "echo 'a b' \"$HOME\"")

    def test_args_run_without_a_shell(self) -> None:
        result = self.session.execute_command("printf", ["%s|", "a b", "$c"])

        self.assertEqual(self.cluster.exec_commands[-1][0], "printf")
        self.assertEqual(result.stdout, "a b|$c|")
        self.assertEqual(result.exit_code, 0)

    def test_execute_code(self) -> None:
        result = self.session.execute_code("echo $((6 * 7))", language="sh")

        self.assertEqual(result.stdout, "42\n")

    def test_exec_targets_the_sandbox_container(self) -> None:
        self.session.execute_command("true")

        _, namespace, name, kwargs = self.cluster.calls[-1]
        self.assertEqual(
            f"{namespace}/{name}", self.session.provider_resource_id
        )
        self.assertEqual(kwargs["container"], "sandbox")
        self.assertIs(kwargs["tty"], False)
        self.assertIs(kwargs["stdin"], False)

    def test_command_that_outlives_the_timeout_returns_124(self) -> None:
        self.cluster.exec_hangs = True
        self.session._timeout = 0.05

        result = self.session.execute_command("sleep 60")

        self.assertEqual(result.exit_code, 124)
        self.assertIn("timed out after 0.05s", result.stderr)
        self.assertTrue(self.cluster.streams[-1].closed)

    def test_command_the_runtime_cannot_start_raises(self) -> None:
        self.cluster.exec_handler = lambda command, stdin: (
            b"",
            b"",
            b'{"status": "Failure", "reason": "InternalError", "message": '
            b'"executable file not found in $PATH"}',
        )

        with self.assertRaisesRegex(
            SandboxExecutionError, "executable file not found"
        ):
            self.session.execute_command("nope", ["x"])

    def test_exec_in_a_pod_that_is_gone_raises_not_found(self) -> None:
        self.cluster.pods.clear()
        self.cluster.failures["exec"] = fakes.ApiException(
            0, "Handshake status 404 Not Found"
        )

        with self.assertRaisesRegex(SandboxNotFoundError, "no longer exists"):
            self.session.execute_command("true")

    def test_exec_in_a_pod_that_stopped_names_its_state(self) -> None:
        self.cluster.status_for = fakes.failed_status(
            "DeadlineExceeded", "Pod was active on the node longer than allowed"
        )
        self.cluster.failures["exec"] = fakes.ApiException(
            0, "Handshake status 400 Bad Request"
        )

        with self.assertRaisesRegex(
            SandboxExecutionError, "is not running: DeadlineExceeded"
        ):
            self.session.execute_command("true")

    def test_stream_that_ends_without_a_status_raises(self) -> None:
        self.cluster.exec_handler = lambda command, stdin: (
            b"partial",
            b"",
            b"",
        )

        with self.assertRaisesRegex(
            SandboxExecutionError, "without an exit status"
        ):
            self.session.execute_command("true")


class FileTests(_KubernetesTest):

    def setUp(self) -> None:
        super().setUp()
        self.session = self.create()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)

    def test_binary_round_trip(self) -> None:
        data = bytes(range(256)) * 300 + b"\x00\xff\r\n"
        path = str(self.root / "deep" / "dir with space" / "blob.bin")

        self.session.write_file(path, data)

        self.assertEqual(pathlib.Path(path).read_bytes(), data)
        self.assertEqual(self.session.read_file(path), data)

    def test_transfers_go_through_tar_on_the_exec_stream(self) -> None:
        path = str(self.root / "note.txt")

        self.session.write_file(path, "héllo\n")
        self.session.read_file(path)

        write, read = self.cluster.exec_commands[-2:]
        self.assertIn("tar xf -", write[2])
        self.assertEqual(read[:2], ["tar", "chf"])
        self.assertIs(self.cluster.calls[-2][3]["stdin"], True)
        self.assertEqual(
            pathlib.Path(path).read_text(encoding="utf-8"), "héllo\n"
        )

    def test_empty_file(self) -> None:
        path = str(self.root / "empty")

        self.session.write_file(path, b"")

        self.assertEqual(self.session.read_file(path), b"")

    def test_upload_and_download(self) -> None:
        data = os.urandom(4096)
        source = self.root / "source.bin"
        source.write_bytes(data)
        remote = str(self.root / "remote" / "copy.bin")
        target = self.root / "target.bin"

        self.session.upload_file(str(source), remote)
        self.session.download_file(remote, str(target))

        self.assertEqual(target.read_bytes(), data)

    def test_reading_a_missing_file_raises(self) -> None:
        with self.assertRaises(SandboxPathNotFoundError):
            self.session.read_file(str(self.root / "missing"))

    def test_reading_a_file_with_other_error_raises_execution_error(
        self,
    ) -> None:
        self.cluster.exec_handler = lambda command, stdin: (
            b"",
            b"tar: /secret: Cannot open: Permission denied\n",
            fakes.exit_status(2),
        )
        with self.assertRaisesRegex(SandboxExecutionError, "Permission denied"):
            self.session.read_file("/secret")

    def test_listing_a_missing_directory_raises_path_not_found(self) -> None:
        with self.assertRaises(SandboxPathNotFoundError):
            self.session.list_files(str(self.root / "no-such-dir"))

    def test_reading_a_directory_raises(self) -> None:
        (self.root / "folder").mkdir()

        with self.assertRaisesRegex(SandboxExecutionError, "not a regular"):
            self.session.read_file(str(self.root / "folder"))

    def test_failed_write_raises(self) -> None:
        (self.root / "file").write_text("x")

        with self.assertRaisesRegex(SandboxExecutionError, "write_file failed"):
            self.session.write_file(str(self.root / "file" / "child"), b"x")

    def test_list_files(self) -> None:
        (self.root / "a.txt").write_text("abc")
        (self.root / "sub").mkdir()

        found = {
            os.path.basename(item.path): item
            for item in self.session.list_files(str(self.root))
        }

        self.assertEqual(set(found), {"a.txt", "sub"})
        self.assertIs(found["sub"].is_dir, True)
        self.assertIs(found["a.txt"].is_dir, False)

    def test_list_files_falls_back_to_ls(self) -> None:
        (self.root / "a.txt").write_text("abc")
        (self.root / "sub").mkdir()

        def without_find_printf(command, stdin):
            if command[0] == "find":
                return b"", b"find: unrecognized: -printf", fakes.exit_status(1)
            return fakes.run_locally(command, stdin)

        self.cluster.exec_handler = without_find_printf

        found = self.session.list_files(str(self.root))

        self.assertEqual(
            sorted(
                (os.path.basename(item.path), item.is_dir) for item in found
            ),
            [("a.txt", False), ("sub", True)],
        )


class NetworkTests(_KubernetesTest):

    def policy(self) -> dict:
        (policy,) = self.cluster.policies.values()
        return policy

    def test_public_creates_no_policy(self) -> None:
        self.create(network=NetworkPolicy(mode="public"))

        self.assertEqual(self.cluster.policies, {})
        self.assertNotIn("annotations", self.pod()["metadata"])

    def test_none_denies_all_egress_for_that_pod_only(self) -> None:
        self.create(network=NetworkPolicy(mode="none"))

        name = self.pod()["metadata"]["name"]
        policy = self.policy()
        self.assertEqual(policy["metadata"]["name"], name)
        self.assertEqual(
            policy["spec"],
            {
                "podSelector": {
                    "matchLabels": {"bespokelabs.sandbox/id": name}
                },
                "policyTypes": ["Egress"],
                "egress": [],
            },
        )
        self.assertEqual(
            self.pod()["metadata"]["labels"]["bespokelabs.sandbox/id"], name
        )
        # The policy exists before the pod can start.
        names = self.cluster.names()
        self.assertLess(names.index("create_policy"), names.index("create_pod"))

    def test_legacy_allow_internet_false_also_blocks_egress(self) -> None:
        self.create(allow_internet=False)

        self.assertEqual(self.policy()["spec"]["egress"], [])

    def test_destroy_deletes_the_policy_after_the_pod_is_gone(self) -> None:
        session = self.create(network=NetworkPolicy(mode="none"))
        self.cluster.terminating_reads = 2
        self.cluster.calls.clear()

        session.destroy()

        self.assertEqual(
            self.cluster.names(),
            ["delete_pod", "read_pod", "read_pod", "read_pod", "delete_policy"],
        )
        self.assertEqual(self.cluster.pods, {})
        self.assertEqual(self.cluster.policies, {})

    def test_policy_stays_while_the_pod_will_not_stop(self) -> None:
        session = self.create(network=NetworkPolicy(mode="none"))
        self.cluster.terminating_reads = 10**6

        with mock.patch.object(k8s_backend, "_DELETE_WAIT_SECS", 0.01):
            with self.assertRaisesRegex(SandboxTimeoutError, "left in place"):
                session.destroy()

        self.assertEqual(len(self.cluster.policies), 1)

    def test_allowlist_of_cidrs_becomes_ip_blocks(self) -> None:
        self.create(
            network=NetworkPolicy(
                mode="allowlist", cidrs=["10.1.2.3/8", "192.0.2.10/32"]
            )
        )

        self.assertEqual(
            self.policy()["spec"]["egress"],
            [
                {
                    "to": [
                        {"ipBlock": {"cidr": "10.0.0.0/8"}},
                        {"ipBlock": {"cidr": "192.0.2.10/32"}},
                    ]
                }
            ],
        )

    def test_allowlist_of_domains_is_not_supported(self) -> None:
        with self.assertRaisesRegex(FeatureNotSupportedError, "domain"):
            self.create(
                network=NetworkPolicy(mode="allowlist", domains=["pypi.org"])
            )
        self.assertEqual(self.cluster.calls, [])

    def test_running_sandbox_cannot_change_its_policy(self) -> None:
        self.assertFalse(hasattr(KubernetesSession, "set_network"))


class LifecycleTests(_KubernetesTest):

    def test_destroy_deletes_the_pod_once(self) -> None:
        session = self.create()
        self.cluster.calls.clear()

        session.destroy()
        session.destroy()

        self.assertEqual(self.cluster.names(), ["delete_pod"])

    def test_destroying_a_pod_that_is_already_gone_succeeds(self) -> None:
        session = self.create()
        self.cluster.pods.clear()

        session.destroy()

    def test_destroy_surfaces_a_failed_delete(self) -> None:
        session = self.create()
        self.cluster.failures["delete_pod"] = fakes.ApiException(
            500, "Internal Server Error", '{"message": "etcd unavailable"}'
        )

        with self.assertRaisesRegex(SandboxExecutionError, "etcd unavailable"):
            session.destroy()

        del self.cluster.failures["delete_pod"]
        session.destroy()
        self.assertTrue(self.pod()["deleted"])

    def test_session_state_round_trips_through_resume(self) -> None:
        session = self.create(timeout_secs=120)
        state = session.session_state()
        self.assertEqual(
            state,
            {
                "namespace": "team-a",
                "pod_name": self.pod()["metadata"]["name"],
                "timeout": 120,
            },
        )

        resumed = KubernetesClient().resume(state)

        self.assertEqual(
            resumed.provider_resource_id, session.provider_resource_id
        )
        self.assertEqual(resumed.session_state(), state)
        self.assertEqual(resumed.execute_command("echo hi").stdout, "hi\n")

    def test_resume_of_a_missing_pod_raises_not_found(self) -> None:
        with self.assertRaisesRegex(SandboxNotFoundError, "not found"):
            self.client.resume({"namespace": "team-a", "pod_name": "gone"})

    def test_resume_needs_a_pod_name(self) -> None:
        with self.assertRaisesRegex(SandboxCreationError, "pod_name"):
            self.client.resume({"namespace": "team-a"})

    def test_resumed_dead_pod_cannot_run_but_can_be_destroyed(self) -> None:
        state = self.create().session_state()
        self.cluster.status_for = fakes.failed_status("DeadlineExceeded")
        self.cluster.failures["exec"] = fakes.ApiException(
            0, "Handshake status 400 Bad Request"
        )

        resumed = self.client.resume(state)

        with self.assertRaisesRegex(SandboxExecutionError, "is not running"):
            resumed.execute_command("true")
        resumed.destroy()
        self.assertTrue(self.pod()["deleted"])

    def test_resumed_session_still_removes_the_network_policy(self) -> None:
        state = self.create(network=NetworkPolicy(mode="none")).session_state()

        KubernetesClient().resume(state).destroy()

        self.assertEqual(self.cluster.policies, {})

    def test_native_is_the_core_api_client(self) -> None:
        session = self.create()

        self.assertTrue(hasattr(session.native, "read_namespaced_pod"))
        self.assertTrue(
            hasattr(session.native, "connect_get_namespaced_pod_exec")
        )

    def test_snapshot_is_not_supported(self) -> None:
        with self.assertRaises(FeatureNotSupportedError):
            self.create().snapshot()


class ExposePortTests(_KubernetesTest):

    def test_url_is_the_pod_address(self) -> None:
        exposed = self.create().expose_port(8080)

        self.assertEqual(exposed.port, 8080)
        self.assertEqual(exposed.url, "http://10.0.0.7:8080")
        self.assertEqual(exposed.headers, {})

    def test_ipv6_address_is_bracketed(self) -> None:
        session = self.create()
        self.cluster.status_for = lambda pod: {
            "phase": "Running",
            "podIP": "fd00::7",
        }

        self.assertEqual(session.expose_port(80).url, "http://[fd00::7]:80")

    def test_pod_without_an_address_raises(self) -> None:
        session = self.create()
        self.cluster.status_for = fakes.failed_status("Evicted")

        with self.assertRaisesRegex(SandboxExecutionError, "no IP address"):
            session.expose_port(80)

    def test_no_service_or_ingress_is_created(self) -> None:
        self.create().expose_port(8080)

        self.assertEqual(set(self.cluster.names()), {"create_pod", "read_pod"})


class ListSandboxesTests(_KubernetesTest):

    def test_lists_by_label_selector(self) -> None:
        mine = self.create(backend_options={"labels": {"run": "42"}})
        self.create(backend_options={"labels": {"run": "43"}})
        self.cluster.calls.clear()

        (found,) = self.client.list_sandboxes({"run": "42"})

        (_, namespace, kwargs) = self.cluster.calls[0]
        self.assertEqual(namespace, "team-a")
        self.assertEqual(
            kwargs["label_selector"],
            "app.kubernetes.io/managed-by=bespokelabs-sandbox,"
            "bespokelabs.sandbox/kind=sandbox,run=42",
        )
        self.assertEqual(found.provider_resource_id, mine.provider_resource_id)
        self.assertEqual(found.labels["run"], "42")
        self.assertEqual(found.state, "Running")
        self.assertTrue(found.labels_complete)
        self.assertEqual(found.session_state.backend, "kubernetes")
        self.assertEqual(
            found.session_state.data,
            {
                "namespace": "team-a",
                "pod_name": mine.session_state()["pod_name"],
            },
        )

    def test_selector_uses_the_same_sanitizing_as_create(self) -> None:
        self.create(backend_options={"labels": {"team": "research & dev"}})

        found = self.client.list_sandboxes({"team": "research & dev"})

        self.assertEqual(len(found), 1)

    def test_reads_every_page(self) -> None:
        for _ in range(5):
            self.create(backend_options={"labels": {"run": "42"}})
        self.cluster.page_size = 2
        self.cluster.calls.clear()

        found = self.client.list_sandboxes({"run": "42"})

        self.assertEqual(len(found), 5)
        self.assertEqual(self.cluster.names(), ["list_pods"] * 3)

    def test_stopped_pods_are_listed_with_their_phase(self) -> None:
        self.create(backend_options={"labels": {"run": "42"}})
        self.cluster.status_for = fakes.failed_status("DeadlineExceeded")

        (found,) = self.client.list_sandboxes({"run": "42"})

        self.assertEqual(found.state, "Failed")

    def test_creation_time_is_timezone_aware(self) -> None:
        self.create(backend_options={"labels": {"run": "42"}})
        self.pod()["metadata"]["creationTimestamp"] = "2026-10-17T12:00:05Z"

        (found,) = self.client.list_sandboxes({"run": "42"})

        self.assertEqual(
            found.created_at.isoformat(), "2026-10-17T12:00:05+00:00"
        )

    def test_failure_raises_instead_of_a_partial_list(self) -> None:
        self.cluster.failures["list_pods"] = fakes.ApiException(
            403, "Forbidden", '{"message": "pods is forbidden"}'
        )

        with self.assertRaises(SandboxAuthenticationError):
            self.client.list_sandboxes({"run": "42"})


class SandboxApiTests(_KubernetesTest):
    """The backend behind the public ``Sandbox`` / ``SandboxClient`` API."""

    def test_sandbox_runs_and_cleans_up(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = os.path.join(tmp.name, "seed.txt")

        with Sandbox(
            "kubernetes",
            image="python:3.12-slim",
            timeout_secs=300,
            network=NetworkPolicy(mode="none"),
            files={path: "seeded"},
        ) as sb:
            self.assertEqual(sb.execute_command(f"cat {path}").stdout, "seeded")
            self.assertEqual(self.pod()["spec"]["activeDeadlineSeconds"], 300)
            self.assertEqual(sb.expose_port(8000).url, "http://10.0.0.7:8000")

        self.assertEqual(self.cluster.pods, {})
        self.assertEqual(self.cluster.policies, {})

    def test_list_then_resume_then_destroy(self) -> None:
        client = SandboxClient("kubernetes")
        client.create(backend_options={"labels": {"owner": "tests"}})

        for found in client.list_sandboxes({"owner": "tests"}):
            client.resume(found.session_state).destroy()

        self.assertTrue(self.pod()["deleted"])

    def test_session_state_resumes_through_the_public_api(self) -> None:
        sb = Sandbox("kubernetes")
        blob = sb.session_state().to_json()

        resumed = Sandbox.resume(SandboxSessionState.from_json(blob))

        self.assertEqual(
            resumed.execute_command("echo again").stdout, "again\n"
        )

    def test_snapshots_and_suspend_are_not_supported(self) -> None:
        client = SandboxClient("kubernetes")
        sb = client.create()

        for call in (
            sb.snapshot,
            lambda: sb.snapshot(kind="filesystem"),
            sb.suspend,
            sb.wake,
            client.list_snapshots,
            lambda: client.delete_snapshot("snap-1"),
        ):
            with self.assertRaises(FeatureNotSupportedError):
                call()


class SecretTests(_KubernetesTest):

    def test_secret_env_vars_and_env_from_secrets(self) -> None:
        self.create(
            env_vars={"PLAIN": "1"},
            backend_options={
                "secret_env_vars": {"API_KEY": "prod-keys/api.key"},
                "env_from_secrets": ["shared-env"],
            },
        )
        container = self.container()
        self.assertEqual(
            container["env"],
            [
                {"name": "PLAIN", "value": "1"},
                {
                    "name": "API_KEY",
                    "valueFrom": {
                        "secretKeyRef": {"name": "prod-keys", "key": "api.key"}
                    },
                },
            ],
        )
        self.assertEqual(
            container["envFrom"], [{"secretRef": {"name": "shared-env"}}]
        )
        self.assertEqual(self.cluster.secrets, {})

    def test_invalid_secret_ref_does_not_echo_value(self) -> None:
        leaked = "super-secret-token-12345!"
        with self.assertRaises(SandboxConfigurationError) as ctx:
            self.create(backend_options={"secret_env_vars": {"KEY": leaked}})
        self.assertNotIn(leaked, str(ctx.exception))

    def test_ephemeral_secret_lifecycle_and_no_plaintext_leak(self) -> None:
        secret_value = "tok_live_never_in_pod_spec"
        session = self.create(
            env_vars={"MODE": "test"},
            backend_options={
                "secret_env": {"API_TOKEN": secret_value},
                "labels": {"team": "core"},
            },
        )
        pod = self.pod()
        pod_name = pod["metadata"]["name"]
        pod_uid = pod["metadata"]["uid"]
        secret_name = f"sandbox-env-{pod_name}"

        self.assertNotIn(secret_value, json.dumps(pod))
        self.assertNotIn(secret_value, json.dumps(session.session_state()))
        self.assertNotIn(secret_value, repr(session))
        self.assertEqual(
            self.container()["envFrom"],
            [{"secretRef": {"name": secret_name}}],
        )
        self.assertEqual(
            self.container()["env"], [{"name": "MODE", "value": "test"}]
        )
        self.assertEqual(
            pod["metadata"]["annotations"][k8s_pod.SECRET_ANNOTATION],
            secret_name,
        )

        # Pod is created first so the Secret is created atomically with
        # ownerReferences already set (never an unowned Secret window).
        names = self.cluster.names()
        self.assertLess(names.index("create_pod"), names.index("create_secret"))
        self.assertNotIn("patch_secret", names)

        secret = self.cluster.secrets[("team-a", secret_name)]
        self.assertEqual(secret["type"], "Opaque")
        self.assertEqual(
            base64.b64decode(secret["data"]["API_TOKEN"]).decode(),
            secret_value,
        )
        self.assertEqual(secret["metadata"]["labels"]["team"], "core")
        self.assertEqual(
            secret["metadata"]["ownerReferences"],
            [
                {
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "name": pod_name,
                    "uid": pod_uid,
                    "controller": True,
                    "blockOwnerDeletion": False,
                }
            ],
        )

        # destroy() deletes the owned secret best-effort and ignores 404.
        session.destroy()
        self.assertEqual(self.cluster.secrets, {})
        self.assertIn("delete_secret", self.cluster.names())

    def test_env_vars_in_secret_moves_plain_env(self) -> None:
        self.create(
            env_vars={"DB_PASS": "pw123"},
            backend_options={"env_vars_in_secret": True},
        )
        self.assertNotIn("env", self.container())
        self.assertNotIn("pw123", json.dumps(self.pod()))
        (secret,) = self.cluster.secrets.values()
        secret_name = secret["metadata"]["name"]
        self.assertEqual(
            self.container()["envFrom"], [{"secretRef": {"name": secret_name}}]
        )
        self.assertEqual(base64.b64decode(secret["data"]["DB_PASS"]), b"pw123")

    def test_caller_secret_annotation_is_stripped_without_ephemeral_secret(
        self,
    ) -> None:
        self.cluster.secrets[("team-a", "victim-secret")] = {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"name": "victim-secret"},
        }
        session = self.create(
            backend_options={
                "annotations": {k8s_pod.SECRET_ANNOTATION: "victim-secret"}
            }
        )
        self.assertNotIn("annotations", self.pod()["metadata"])
        resumed = self.client.resume(session.session_state())
        resumed.destroy()
        self.assertIn(("team-a", "victim-secret"), self.cluster.secrets)

    def test_invalid_secret_dns_labels_rejected(self) -> None:
        for bad_name in ("foo..bar", "a" * 64, f"ok.{'a' * 64}"):
            with self.subTest(bad_name=bad_name):
                with self.assertRaises(SandboxConfigurationError):
                    self.create(
                        backend_options={"env_from_secrets": [bad_name]}
                    )
                with self.assertRaises(SandboxConfigurationError):
                    self.create(
                        backend_options={
                            "secret_env_vars": {"K": f"{bad_name}/key"}
                        }
                    )

    def test_env_vars_in_secret_empty_creates_no_secret(self) -> None:
        self.create(backend_options={"env_vars_in_secret": True})
        self.assertEqual(self.cluster.secrets, {})

    def test_env_key_collisions_rejected_before_secret_create(self) -> None:
        for env_vars, opts in (
            ({"K": "a"}, {"secret_env": {"K": "b"}}),
            ({"K": "a"}, {"secret_env_vars": {"K": "s/k"}}),
            ({}, {"secret_env": {"K": "b"}, "secret_env_vars": {"K": "s/k"}}),
        ):
            with self.subTest(env_vars=env_vars, opts=opts):
                with self.assertRaises(SandboxConfigurationError):
                    self.create(env_vars=env_vars, backend_options=opts)
                self.assertEqual(self.cluster.secrets, {})
                self.assertEqual(self.cluster.calls, [])

    def test_pod_options_repr_hides_secret_env(self) -> None:
        opts = k8s_pod.parse_options({"secret_env": {"K": "hidden-val"}})
        self.assertNotIn("hidden-val", repr(opts))

    def test_rollback_secret_when_pod_create_fails(self) -> None:
        self.cluster.failures["create_pod"] = fakes.ApiException(
            403, "Forbidden", '{"message": "quota"}'
        )
        with self.assertRaises(SandboxAuthenticationError):
            self.create(backend_options={"secret_env": {"K": "v"}})
        self.assertEqual(self.cluster.secrets, {})
        self.assertEqual(self.cluster.pods, {})

    def test_rollback_pod_when_secret_create_fails(self) -> None:
        self.cluster.failures["create_secret"] = fakes.ApiException(
            500, "Internal Server Error", '{"message": "boom"}'
        )
        with self.assertRaises(SandboxCreationError):
            self.create(backend_options={"secret_env": {"K": "v"}})
        self.assertEqual(self.cluster.secrets, {})
        self.assertEqual(
            [p for p in self.cluster.pods.values() if not p.get("deleted")],
            [],
        )

    def test_rollback_when_pod_uid_missing(self) -> None:
        self.cluster.omit_pod_uid = True
        with self.assertRaisesRegex(SandboxCreationError, "metadata.uid"):
            self.create(backend_options={"secret_env": {"K": "v"}})
        self.assertEqual(self.cluster.secrets, {})
        self.assertEqual(
            [p for p in self.cluster.pods.values() if not p.get("deleted")],
            [],
        )

    def test_destroy_ignores_missing_secret(self) -> None:
        session = self.create(backend_options={"secret_env": {"K": "v"}})
        self.cluster.secrets.clear()
        session.destroy()
        self.assertIn("delete_secret", self.cluster.names())

    def test_jobs_reject_sandbox_only_options(self) -> None:
        for key, value in (
            ("secret_env", {"K": "v"}),
            ("env_vars_in_secret", True),
            ("network_policy_labels", {"tier": "isolated"}),
        ):
            with self.subTest(key=key):
                with self.assertRaises(SandboxConfigurationError):
                    k8s_job.job_manifest(
                        "job-1",
                        JobSpec(
                            command=["echo", "hi"],
                            image="python:3.12-slim",
                            backend_options={key: value},
                        ),
                    )


class ExecTimeoutAndNamespaceTests(_KubernetesTest):

    def test_per_call_exec_timeout_overrides_session_default(self) -> None:
        session = self.create(timeout_secs=600)
        self.cluster.exec_hangs = True
        result = session.execute_command("sleep 60", timeout=0.05)
        self.assertEqual(result.exit_code, 124)
        self.assertIn("timed out after 0.05s", result.stderr)
        self.assertTrue(self.cluster.streams[-1].closed)

    def test_per_call_exec_code_timeout(self) -> None:
        session = self.create(timeout_secs=600)
        self.cluster.exec_hangs = True
        result = session.execute_code(
            "import time; time.sleep(60)", timeout=0.05
        )
        self.assertEqual(result.exit_code, 124)

    def test_invalid_exec_timeout_rejected(self) -> None:
        session = self.create()
        for bad in (0, -1, -0.1, False, float("nan"), float("inf"), 10**1000):
            with self.subTest(bad=bad):
                with self.assertRaises(SandboxConfigurationError):
                    session.execute_command("echo hi", timeout=bad)

    def test_resume_accepts_exec_timeout_and_preserves_float(self) -> None:
        session = self.create(timeout_secs=600)
        state = {"namespace": "team-a", "pod_name": session._name}
        resumed = self.client.resume(state, exec_timeout=0.05)
        self.cluster.exec_hangs = True
        result = resumed.execute_command("sleep 60")
        self.assertEqual(result.exit_code, 124)
        self.assertIn("0.05s", result.stderr)

        resumed_from_data = self.client.resume({**state, "timeout": 0.25})
        self.assertEqual(resumed_from_data._timeout, 0.25)

    def test_sandbox_execute_command_threads_timeout(self) -> None:
        sb = Sandbox("kubernetes")
        self.cluster.exec_hangs = True
        result = sb.execute_command("sleep 60", timeout=0.05)
        self.assertEqual(result.exit_code, 124)

    def test_list_sandboxes_accepts_namespace(self) -> None:
        os.environ["KUBERNETES_NAMESPACE"] = "env-ns"
        self.create(
            backend_options={"namespace": "ns-a", "labels": {"run": "1"}}
        )
        self.create(
            backend_options={"namespace": "ns-b", "labels": {"run": "1"}}
        )

        in_a = self.client.list_sandboxes({"run": "1"}, namespace="ns-a")
        self.assertEqual(
            [item.session_state.data["namespace"] for item in in_a], ["ns-a"]
        )

        in_env = self.client.list_sandboxes({"run": "1"})
        self.assertEqual(in_env, [])

        with self.assertRaises(SandboxConfigurationError):
            self.client.list_sandboxes({"run": "1"}, namespace="")

    def test_client_default_namespace_and_public_api_forwarding(self) -> None:
        scoped = KubernetesClient(namespace="ns-a")
        scoped.create(_config(backend_options={"labels": {"team": "ml"}}))
        self.assertEqual(len(scoped.list_sandboxes({"team": "ml"})), 1)
        self.assertEqual(
            scoped.list_sandboxes({"team": "ml"}, namespace="ns-b"), []
        )

        pub = SandboxClient("kubernetes")
        self.assertEqual(
            len(pub.list_sandboxes({"team": "ml"}, namespace="ns-a")), 1
        )
        async_pub = AsyncSandboxClient("kubernetes")
        self.assertEqual(
            len(
                asyncio.run(
                    async_pub.list_sandboxes({"team": "ml"}, namespace="ns-a")
                )
            ),
            1,
        )


class NetworkLabelPullPolicyAndGpuTypeTests(_KubernetesTest):

    def test_network_policy_labels_and_client_defaults(self) -> None:
        client = KubernetesClient(
            network_policy_labels={"net.example.com/tier": "restricted"}
        )
        client.create(
            _config(
                network=NetworkPolicy(mode="allowlist", cidrs=["10.0.0.0/8"]),
                backend_options={
                    "network_policy_labels": {"egress group": "proxy"},
                    "labels": {"team": "sec"},
                },
            )
        )
        labels = self.pod()["metadata"]["labels"]
        self.assertEqual(labels["net.example.com/tier"], "restricted")
        self.assertEqual(labels["egress-group"], "proxy")
        self.assertEqual(labels["team"], "sec")
        self.assertEqual(len(self.cluster.policies), 1)

    def test_network_policy_labels_reject_reserved_keys(self) -> None:
        for key in (
            k8s_pod.MANAGED_BY_LABEL,
            k8s_pod.KIND_LABEL,
            k8s_pod.ID_LABEL,
        ):
            with self.subTest(key=key):
                with self.assertRaisesRegex(
                    SandboxConfigurationError, "reserved"
                ):
                    self.create(
                        backend_options={"network_policy_labels": {key: "x"}}
                    )

    def test_image_pull_policy_if_not_present_and_never(self) -> None:
        for policy in ("IfNotPresent", "Never"):
            self.cluster.pods.clear()
            self.create(backend_options={"image_pull_policy": policy})
            self.assertEqual(self.container()["imagePullPolicy"], policy)

    def test_gpu_type_node_selector_key_and_map(self) -> None:
        client = KubernetesClient(
            gpu_node_selector_key="accelerator.example.com/type",
            gpu_type_node_selectors={
                "l4": {"accelerator.example.com/pool": "gpu-l4"}
            },
        )
        client.create(
            _config(
                gpu="1",
                backend_options={
                    "gpu_type": "l4",
                    "node_selector": {"zone": "us-a"},
                },
            )
        )
        self.assertEqual(
            self.pod()["spec"]["nodeSelector"],
            {"zone": "us-a", "accelerator.example.com/pool": "gpu-l4"},
        )
        self.cluster.pods.clear()
        client.create(_config(gpu="2", backend_options={"gpu_type": "a100"}))
        self.assertEqual(
            self.pod()["spec"]["nodeSelector"],
            {"accelerator.example.com/type": "a100"},
        )

    def test_gpu_type_unmapped_raises(self) -> None:
        with self.assertRaisesRegex(SandboxConfigurationError, "gpu_type"):
            self.create(gpu="1", backend_options={"gpu_type": "l4"})
        with self.assertRaisesRegex(
            SandboxConfigurationError, "Unknown gpu_type"
        ):
            self.create(
                gpu="1",
                backend_options={
                    "gpu_type": "h100",
                    "gpu_type_node_selectors": {"l4": {"gpu": "l4"}},
                },
            )
        self.assertEqual(self.cluster.calls, [])


class EndStatusTests(_KubernetesTest):

    def _set_pod_state(
        self,
        session: KubernetesSession,
        *,
        status: dict | None = None,
        deletion_ts: str | None = None,
    ) -> None:
        pod = self.cluster.pods[("team-a", session._name)]
        if status is not None:
            pod["status"] = status
        if deletion_ts is not None:
            pod["metadata"]["deletionTimestamp"] = deletion_ts

    def test_running_and_pending_return_none(self) -> None:
        session = self.create()
        self.assertIsNone(session.get_end_status())
        self._set_pod_state(session, status={"phase": "Pending"})
        self.assertIsNone(session.get_end_status())

    def test_oom_killed_and_last_state_terminated(self) -> None:
        session = self.create()
        self._set_pod_state(
            session,
            status={
                "phase": "Failed",
                "containerStatuses": [
                    {
                        "name": "sandbox",
                        "state": {
                            "terminated": {
                                "reason": "OOMKilled",
                                "exitCode": 137,
                                "message": "Container exceeded memory limit",
                            }
                        },
                    }
                ],
            },
        )
        end = session.get_end_status()
        self.assertEqual(
            end,
            SandboxEnd(
                status="FAILURE",
                exit_code=137,
                message="Container exceeded memory limit",
                oom_suspected=True,
            ),
        )

        # lastState.terminated when container is waiting (not running)
        self._set_pod_state(
            session,
            status={
                "phase": "Running",
                "containerStatuses": [
                    {
                        "name": "sandbox",
                        "state": {"waiting": {"reason": "CrashLoopBackOff"}},
                        "lastState": {
                            "terminated": {
                                "reason": "OOMKilled",
                                "exitCode": 137,
                            }
                        },
                    }
                ],
            },
        )
        end_last = session.get_end_status()
        self.assertIsNotNone(end_last)
        assert end_last is not None
        self.assertEqual(end_last.status, "FAILURE")
        self.assertTrue(end_last.oom_suspected)

    def test_evicted_deadline_preempted_completed_error_deleted_and_404(
        self,
    ) -> None:
        session = self.create()
        cases = [
            (
                {"phase": "Failed", "reason": "Evicted", "message": "disk"},
                None,
                "EVICTED",
                None,
                False,
            ),
            (
                {"phase": "Failed", "reason": "NodeLost", "message": "gone"},
                None,
                "EVICTED",
                None,
                False,
            ),
            (
                {"phase": "Failed", "reason": "DeadlineExceeded"},
                None,
                "TIMEOUT",
                None,
                False,
            ),
            (
                {
                    "phase": "Failed",
                    "conditions": [
                        {
                            "type": "DisruptionTarget",
                            "status": "True",
                            "reason": "PreemptionByScheduler",
                            "message": "preempted",
                        }
                    ],
                },
                None,
                "PREEMPTED",
                None,
                False,
            ),
            (
                {
                    "phase": "Succeeded",
                    "containerStatuses": [
                        {
                            "state": {
                                "terminated": {
                                    "reason": "Completed",
                                    "exitCode": 0,
                                }
                            }
                        }
                    ],
                },
                None,
                "SUCCESS",
                0,
                False,
            ),
            (
                {
                    "phase": "Failed",
                    "containerStatuses": [
                        {
                            "state": {
                                "terminated": {
                                    "reason": "Error",
                                    "exitCode": 2,
                                    "message": "boom",
                                }
                            }
                        }
                    ],
                },
                None,
                "FAILURE",
                2,
                False,
            ),
            (
                {
                    "phase": "Running",
                    "containerStatuses": [{"state": {"running": {}}}],
                },
                "2026-12-18T11:00:00Z",
                "DELETED",
                None,
                False,
            ),
        ]
        for status, deletion_ts, exp_status, exp_code, exp_oom in cases:
            with self.subTest(exp_status=exp_status, status=status):
                self.cluster.pods[("team-a", session._name)]["metadata"].pop(
                    "deletionTimestamp", None
                )
                self._set_pod_state(
                    session, status=status, deletion_ts=deletion_ts
                )
                end = session.get_end_status()
                self.assertIsNotNone(end)
                assert end is not None
                self.assertEqual(end.status, exp_status)
                self.assertEqual(end.exit_code, exp_code)
                self.assertEqual(end.oom_suspected, exp_oom)

        # 404 via session and client
        self.cluster.pods.clear()
        end_404 = session.get_end_status()
        self.assertIsNotNone(end_404)
        assert end_404 is not None
        self.assertEqual(end_404.status, "NOT_FOUND")
        self.assertEqual(
            self.client.get_end_status(f"team-a/{session._name}"), end_404
        )
        self.assertEqual(
            self.client.get_end_status(session._name, namespace="team-a"),
            end_404,
        )


class Post081GapTests(_KubernetesTest):
    """Coverage for end status, file timeouts, warm_image, and resume options."""

    def test_ended_pod_exec_error_carries_end_status_and_public_api(
        self,
    ) -> None:
        import asyncio

        from bespokelabs.sandbox import AsyncSandboxClient, SandboxClient

        client = SandboxClient(
            "kubernetes", backend_config={"namespace": "team-a"}
        )
        sb = client.create(image="python:3.12-slim")
        pod_name = sb._session._name
        # Active pod -> None via public Sandbox and SandboxClient.
        self.assertIsNone(sb.get_end_status())
        self.assertIsNone(client.get_end_status(pod_name, namespace="team-a"))

        # Simulate OOMKill on pod and failed exec.
        self.cluster.pods[("team-a", pod_name)]["status"] = {
            "phase": "Failed",
            "containerStatuses": [
                {
                    "state": {
                        "terminated": {
                            "reason": "OOMKilled",
                            "exitCode": 137,
                            "message": "container ran out of memory",
                        }
                    }
                }
            ],
        }
        self.cluster.failures["exec"] = RuntimeError("websocket closed")
        with self.assertRaises(SandboxExecutionError) as caught:
            sb.execute_command("echo hi")
        self.assertEqual(caught.exception.context["end_status"], "FAILURE")
        self.assertTrue(caught.exception.context["oom_suspected"])
        self.assertEqual(caught.exception.context["exit_code"], 137)
        self.assertEqual(caught.exception.context["end"].status, "FAILURE")

        # Public get_end_status on Sandbox and SandboxClient (sync & async).
        end = sb.get_end_status()
        self.assertIsNotNone(end)
        assert end is not None
        self.assertEqual(end.status, "FAILURE")
        self.assertTrue(end.oom_suspected)
        self.assertEqual(
            client.get_end_status(f"team-a/{pod_name}"),
            end,
        )

        async def _check_async() -> None:
            ac = AsyncSandboxClient(
                "kubernetes", backend_config={"namespace": "team-a"}
            )
            aend = await ac.get_end_status(f"team-a/{pod_name}")
            self.assertEqual(aend, end)

        asyncio.run(_check_async())

        # 404 pod also attaches NOT_FOUND end status to SandboxNotFoundError.
        self.cluster.pods.clear()
        with self.assertRaises(SandboxNotFoundError) as caught_404:
            sb.execute_command("echo hi")
        self.assertEqual(
            caught_404.exception.context["end_status"], "NOT_FOUND"
        )

    def test_timed_out_command_sets_structured_flag_vs_real_124(self) -> None:
        session = self.create()
        self.cluster.exec_hangs = True
        timed_out = session.execute_command("sleep 99", timeout=0.02)
        self.assertEqual(timed_out.exit_code, 124)
        self.assertTrue(timed_out.timed_out)

        # A command that genuinely exits 124 has timed_out=False.
        self.cluster.exec_hangs = False
        self.cluster.exec_handler = lambda cmd, stdin: (
            b"",
            b"real 124",
            fakes.exit_status(124),
        )
        real_124 = session.execute_command("exit 124", timeout=5.0)
        self.assertEqual(real_124.exit_code, 124)
        self.assertFalse(real_124.timed_out)

    def test_file_transfer_timeouts_and_separate_exec_timeout(self) -> None:
        import asyncio
        import tempfile

        from bespokelabs.sandbox import (
            AsyncSandbox,
            FeatureNotSupportedError,
            SandboxClient,
        )

        client = SandboxClient(
            "kubernetes",
            backend_config={"namespace": "team-a", "exec_timeout": 0.05},
        )
        # Pod deadline is 3600s, but session exec timeout is 0.05s.
        sb = client.create(image="python:3.12-slim", timeout_secs=3600)
        self.assertEqual(sb._session._timeout, 0.05)
        self.assertEqual(self.pod()["spec"]["activeDeadlineSeconds"], 3600)

        captured_timeouts: list[float | int | None] = []
        orig_exec = sb._session._exec

        def _spy_exec(
            argv: list[str],
            *,
            stdin: bytes = b"",
            timeout: float | int | None = None,
        ) -> tuple[bytes, bytes, int | None]:
            captured_timeouts.append(timeout)
            return orig_exec(argv, stdin=stdin, timeout=timeout)

        sb._session._exec = _spy_exec  # type: ignore[method-assign]
        self.cluster.exec_hangs = True

        with tempfile.TemporaryDirectory() as tmpdir:
            src_path = os.path.join(tmpdir, "src.bin")
            dst_path = os.path.join(tmpdir, "dst.bin")
            with open(src_path, "wb") as f:
                f.write(b"payload")

            with self.assertRaises(SandboxTimeoutError) as ctx_read:
                sb.read_file("/etc/hosts", timeout=0.02)
            self.assertIn("0.02s", str(ctx_read.exception))

            with self.assertRaises(SandboxTimeoutError) as ctx_write:
                sb.write_file("/tmp/a.txt", b"data", timeout=0.02)
            self.assertIn("0.02s", str(ctx_write.exception))

            with self.assertRaises(SandboxTimeoutError) as ctx_list:
                sb._session.list_files("/", timeout=0.02)
            self.assertIn("0.02s", str(ctx_list.exception))

            with self.assertRaises(SandboxTimeoutError) as ctx_up:
                sb.upload_file(src_path, "/tmp/up.bin", timeout=0.02)
            self.assertIn("0.02s", str(ctx_up.exception))

            with self.assertRaises(SandboxTimeoutError) as ctx_down:
                sb.download_file("/etc/hosts", dst_path, timeout=0.02)
            self.assertIn("0.02s", str(ctx_down.exception))

            async def _run_async() -> None:
                asb = AsyncSandbox(sb)
                with self.assertRaises(SandboxTimeoutError):
                    await asb.upload_file(
                        src_path, "/tmp/up2.bin", timeout=0.02
                    )
                with self.assertRaises(SandboxTimeoutError):
                    await asb.download_file(
                        "/etc/hosts", dst_path, timeout=0.02
                    )

            asyncio.run(_run_async())

        self.assertEqual(len(captured_timeouts), 7)
        self.assertTrue(
            all(t == 0.02 for t in captured_timeouts),
            f"expected every exec to honor timeout=0.02, got {captured_timeouts}",
        )

        # Backends whose session upload_file/download_file lack timeout= raise
        # FeatureNotSupportedError when timeout is specified.
        class _NoTimeoutSession:

            def upload_file(self, local_path: str, remote_path: str) -> None:
                return None

            def download_file(self, remote_path: str, local_path: str) -> None:
                return None

        sb._session = _NoTimeoutSession()  # type: ignore[assignment]
        with self.assertRaises(FeatureNotSupportedError):
            sb.upload_file("/tmp/a", "/tmp/b", timeout=1.0)
        with self.assertRaises(FeatureNotSupportedError):
            sb.download_file("/tmp/a", "/tmp/b", timeout=1.0)

    def test_cleanup_orphaned_secrets(self) -> None:
        session = self.create(backend_options={"secret_env": {"LIVE": "1"}})
        live_secret = f"sandbox-env-{session._name}"
        # Plant an orphaned managed secret whose pod is gone, plus an unrelated secret.
        self.cluster.secrets[("team-a", "sandbox-env-sandbox-deadbeef")] = {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {
                "name": "sandbox-env-sandbox-deadbeef",
                "labels": {
                    k8s_pod.MANAGED_BY_LABEL: k8s_pod.MANAGED_BY,
                    k8s_pod.KIND_LABEL: k8s_pod.SANDBOX_KIND,
                    k8s_pod.ID_LABEL: "sandbox-deadbeef",
                },
            },
        }
        self.cluster.secrets[("team-a", "user-secret")] = {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"name": "user-secret", "labels": {}},
        }
        deleted = self.client.cleanup_orphaned_secrets(namespace="team-a")
        self.assertEqual(deleted, ["sandbox-env-sandbox-deadbeef"])
        self.assertIn(("team-a", live_secret), self.cluster.secrets)
        self.assertIn(("team-a", "user-secret"), self.cluster.secrets)
        self.assertNotIn(
            ("team-a", "sandbox-env-sandbox-deadbeef"), self.cluster.secrets
        )

    def test_warm_image_prepull_daemonset_and_public_client(self) -> None:
        import asyncio

        from bespokelabs.sandbox import AsyncSandboxClient, SandboxClient

        client = SandboxClient(
            "kubernetes", backend_config={"namespace": "team-a"}
        )
        res = client.warm_image(
            "ghcr.io/example/worker:v1",
            node_selector={"pool": "sandbox"},
            image_pull_secrets=["regcred"],
            cleanup=True,
        )
        self.assertEqual(res["image"], "ghcr.io/example/worker:v1")
        self.assertEqual(res["desired_nodes"], 2)
        self.assertEqual(res["ready_nodes"], 2)
        self.assertTrue(res["cleaned_up"])
        # Cleaned up after becoming ready.
        self.assertEqual(self.cluster.daemonsets, {})

        # With cleanup=False, DaemonSet stays active for newly scaled nodes,
        # and its manifest carries nodeSelector, imagePullSecrets, and
        # shell-free init/pause containers.
        res_keep = client.warm_image(
            "ghcr.io/example/worker:v1",
            node_selector={"pool": "sandbox"},
            image_pull_secrets=["regcred"],
            cleanup=False,
        )
        self.assertFalse(res_keep["cleaned_up"])
        self.assertEqual(res_keep["daemonset"], res["daemonset"])
        self.assertIn(
            ("team-a", res_keep["daemonset"]), self.cluster.daemonsets
        )
        ds = self.cluster.daemonsets[("team-a", res_keep["daemonset"])]
        pod_spec = ds["spec"]["template"]["spec"]
        self.assertEqual(pod_spec["nodeSelector"], {"pool": "sandbox"})
        self.assertEqual(pod_spec["imagePullSecrets"], [{"name": "regcred"}])
        self.assertEqual(
            pod_spec["volumes"], [{"name": "warm-bin", "emptyDir": {}}]
        )
        init_containers = pod_spec["initContainers"]
        self.assertEqual(len(init_containers), 2)
        self.assertEqual(init_containers[0]["name"], "bootstrap")
        self.assertEqual(
            init_containers[0]["image"], k8s_pod.PREPULL_BOOTSTRAP_IMAGE
        )
        self.assertEqual(
            init_containers[0]["command"],
            ["cp", "/bin/busybox", "/.warm/busybox"],
        )
        self.assertEqual(init_containers[1]["name"], "prepull")
        self.assertEqual(
            init_containers[1]["image"], "ghcr.io/example/worker:v1"
        )
        self.assertEqual(
            init_containers[1]["command"], ["/.warm/busybox", "true"]
        )
        containers = pod_spec["containers"]
        self.assertEqual(len(containers), 1)
        self.assertEqual(containers[0]["name"], "pause")
        self.assertEqual(containers[0]["image"], k8s_pod.PREPULL_PAUSE_IMAGE)
        self.assertNotIn("command", containers[0])

        # Same image with different scheduling/pull options gets a distinct
        # DaemonSet name and does not adopt the first DaemonSet.
        res_other_pool = client.warm_image(
            "ghcr.io/example/worker:v1",
            node_selector={"pool": "gpu"},
            image_pull_secrets=["regcred"],
            cleanup=False,
        )
        self.assertNotEqual(res_other_pool["daemonset"], res_keep["daemonset"])
        self.assertIn(
            ("team-a", res_other_pool["daemonset"]), self.cluster.daemonsets
        )
        other_pod_spec = self.cluster.daemonsets[
            ("team-a", res_other_pool["daemonset"])
        ]["spec"]["template"]["spec"]
        self.assertEqual(other_pod_spec["nodeSelector"], {"pool": "gpu"})

        # AsyncSandboxClient.warm_image also works.
        async def _run_async() -> None:
            ac = AsyncSandboxClient(
                "kubernetes", backend_config={"namespace": "team-a"}
            )
            ares = await ac.warm_image(
                "ghcr.io/example/worker:v2", cleanup=True
            )
            self.assertEqual(ares["ready_nodes"], 2)

        asyncio.run(_run_async())

        # Timeout cleans up DaemonSet and raises SandboxTimeoutError.
        self.cluster.ds_status_for = lambda ds: {
            "observedGeneration": 1,
            "desiredNumberScheduled": 3,
            "numberReady": 1,
        }
        with self.assertRaises(SandboxTimeoutError):
            client.warm_image(
                "ghcr.io/example/slow:v1", timeout=0.02, cleanup=True
            )
        self.assertNotIn(
            "ghcr.io/example/slow:v1",
            json.dumps(list(self.cluster.daemonsets.values())),
        )

    def test_wait_running_retries_transient_missing_secret_config_error(
        self,
    ) -> None:
        polls = 0

        def _transient_missing_secret(pod: dict) -> dict:
            nonlocal polls
            polls += 1
            if polls == 1:
                pod_name = pod["metadata"]["name"]
                return {
                    "phase": "Pending",
                    "containerStatuses": [
                        {
                            "name": k8s_pod.CONTAINER_NAME,
                            "state": {
                                "waiting": {
                                    "reason": "CreateContainerConfigError",
                                    "message": (
                                        f'secret "sandbox-env-{pod_name}" '
                                        "not found"
                                    ),
                                }
                            },
                        }
                    ],
                }
            return {
                "phase": "Running",
                "containerStatuses": [
                    {
                        "name": k8s_pod.CONTAINER_NAME,
                        "state": {"running": {}},
                    }
                ],
            }

        self.cluster.status_for = _transient_missing_secret
        session = self.create(backend_options={"secret_env": {"TOKEN": "s"}})
        self.assertEqual(polls, 2)
        self.assertIsNotNone(session._secret_name)

        # Even with an ephemeral secret, CreateContainerConfigError for an
        # unrelated missing external Secret must fail fast.
        unrelated_polls = 0

        def _missing_external_secret(pod: dict) -> dict:
            nonlocal unrelated_polls
            unrelated_polls += 1
            return {
                "phase": "Pending",
                "containerStatuses": [
                    {
                        "name": k8s_pod.CONTAINER_NAME,
                        "state": {
                            "waiting": {
                                "reason": "CreateContainerConfigError",
                                "message": (
                                    'secret "missing-user-secret" not found'
                                ),
                            }
                        },
                    }
                ],
            }

        self.cluster.status_for = _missing_external_secret
        with self.assertRaises(SandboxCreationError):
            self.create(
                backend_options={
                    "secret_env": {"TOKEN": "s"},
                    "env_from_secrets": ["missing-user-secret"],
                }
            )
        self.assertEqual(unrelated_polls, 1)

        # Without an ephemeral secret, CreateContainerConfigError still fails fast.
        self.cluster.status_for = lambda pod: {
            "phase": "Pending",
            "containerStatuses": [
                {
                    "name": k8s_pod.CONTAINER_NAME,
                    "state": {
                        "waiting": {
                            "reason": "CreateContainerConfigError",
                            "message": 'secret "missing-user-secret" not found',
                        }
                    },
                }
            ],
        }
        with self.assertRaises(SandboxCreationError):
            self.create()

    def test_exec_timeout_overflow_raises_configuration_error(self) -> None:
        with self.assertRaises(SandboxConfigurationError):
            k8s_pod.parse_options({"exec_timeout": 10**400})

    def test_job_rejects_exec_timeout_option(self) -> None:
        from bespokelabs.sandbox.backends import _kubernetes_job as k8s_job
        from bespokelabs.sandbox.types import JobSpec

        spec = JobSpec(
            image="alpine:3.20",
            command=["true"],
            backend_options={"exec_timeout": 30},
        )
        with self.assertRaises(SandboxConfigurationError) as ctx:
            k8s_job.pod_options(spec)
        self.assertIn("exec_timeout", str(ctx.exception))

    def test_sandbox_result_timed_out_keyword_only_for_subclasses(self) -> None:
        from bespokelabs.sandbox.remote import RemoteSandboxResult
        from bespokelabs.sandbox.types import SandboxResult

        remote = RemoteSandboxResult(
            "out", "err", 0, "req-123", {"tokens": "10"}
        )
        self.assertEqual(remote.stdout, "out")
        self.assertEqual(remote.stderr, "err")
        self.assertEqual(remote.exit_code, 0)
        self.assertEqual(remote.request_id, "req-123")
        self.assertEqual(remote.usage, {"tokens": "10"})
        self.assertFalse(remote.timed_out)

        res = SandboxResult("out", "err", 124, timed_out=True)
        self.assertTrue(res.timed_out)
        with self.assertRaises(TypeError):
            SandboxResult("out", "err", 0, True)  # type: ignore[misc]

    def test_public_resume_threads_exec_timeout(self) -> None:
        import asyncio

        from bespokelabs.sandbox import (
            AsyncSandboxClient,
            Sandbox,
            SandboxClient,
        )

        client = SandboxClient(
            "kubernetes", backend_config={"namespace": "team-a"}
        )
        sb = client.create(image="python:3.12-slim", timeout_secs=3600)
        state = sb.session_state()

        resumed = client.resume(state, exec_timeout=15)
        self.assertEqual(resumed._session._timeout, 15)

        resumed_cls = Sandbox.resume(state, exec_timeout=22)
        self.assertEqual(resumed_cls._session._timeout, 22)

        async def _run_async() -> None:
            ac = AsyncSandboxClient(
                "kubernetes", backend_config={"namespace": "team-a"}
            )
            aresumed = await ac.resume(state, exec_timeout=33)
            self.assertEqual(aresumed._sandbox._session._timeout, 33)

        asyncio.run(_run_async())

    def test_ephemeral_block_volumes_pod_spec_and_client_default(self) -> None:
        from bespokelabs.sandbox.backends.kubernetes import KubernetesClient

        self.create(
            docker=True,
            backend_options={
                "runtime_class": "microvm",
                "ephemeral_block_volumes": [
                    {
                        "name": "docker-data",
                        "device_path": "/dev/xvda",
                        "size_gb": 50,
                        "storage_class": "standard-rwo",
                    },
                    {
                        "name": "scratch-blk",
                        "device_path": "/dev/xvdb",
                        "size": "1.5Gi",
                        "access_modes": ["ReadWriteOncePod"],
                    },
                ],
            },
        )
        pod = self.pod()
        container = self.container()
        self.assertEqual(pod["spec"]["runtimeClassName"], "microvm")
        self.assertTrue(container["securityContext"]["privileged"])
        self.assertEqual(
            container["volumeDevices"],
            [
                {"name": "docker-data", "devicePath": "/dev/xvda"},
                {"name": "scratch-blk", "devicePath": "/dev/xvdb"},
            ],
        )
        self.assertEqual(
            pod["spec"]["volumes"],
            [
                {
                    "name": "docker-data",
                    "ephemeral": {
                        "volumeClaimTemplate": {
                            "spec": {
                                "accessModes": ["ReadWriteOnce"],
                                "volumeMode": "Block",
                                "storageClassName": "standard-rwo",
                                "resources": {"requests": {"storage": "50Gi"}},
                            }
                        }
                    },
                },
                {
                    "name": "scratch-blk",
                    "ephemeral": {
                        "volumeClaimTemplate": {
                            "spec": {
                                "accessModes": ["ReadWriteOncePod"],
                                "volumeMode": "Block",
                                "resources": {"requests": {"storage": "1.5Gi"}},
                            }
                        }
                    },
                },
            ],
        )

        # Exponent quantities (e.g. '1e3', '1.5E6') are valid Kubernetes
        # resource quantities and must be accepted.
        parsed_exp = k8s_pod.parse_ephemeral_block_volumes(
            [
                {
                    "name": "exp-lower",
                    "device_path": "/dev/xvda",
                    "size": "1e3",
                },
                {
                    "name": "exp-upper",
                    "device_path": "/dev/xvdb",
                    "size": "1.5E6",
                },
            ]
        )
        self.assertEqual(parsed_exp[0]["storage"], "1e3")
        self.assertEqual(parsed_exp[1]["storage"], "1.5E6")

        # Client-level default is snapshotted deeply so caller mutations
        # after init cannot alter later pods.
        modes = ["ReadWriteOnce"]
        default_vols = [
            {
                "name": "default-blk",
                "device_path": "/dev/xvdc",
                "size_gb": 30,
                "access_modes": modes,
            }
        ]
        default_client = KubernetesClient(
            namespace="team-a",
            ephemeral_block_volumes=default_vols,
        )
        modes.append("InvalidModeAfterInit")
        default_vols.clear()
        default_client.create(
            SandboxConfig(backend="kubernetes", image="python:3.12-slim")
        )
        pods = list(self.cluster.pods.values())
        self.assertEqual(
            pods[-1]["spec"]["containers"][0]["volumeDevices"],
            [{"name": "default-blk", "devicePath": "/dev/xvdc"}],
        )
        self.assertEqual(
            pods[-1]["spec"]["volumes"][0]["ephemeral"]["volumeClaimTemplate"][
                "spec"
            ]["accessModes"],
            ["ReadWriteOnce"],
        )

    def test_ephemeral_block_volumes_validation_errors(self) -> None:
        bad_cases = [
            "not-a-list",
            ["not-a-dict"],
            [
                {
                    "name": "a",
                    "device_path": "/dev/xvda",
                    "size_gb": 10,
                    "extra": 1,
                }
            ],
            [{"name": "BAD_NAME", "device_path": "/dev/xvda", "size_gb": 10}],
            [{"name": "a", "device_path": "/mnt/not-dev", "size_gb": 10}],
            [{"name": "a", "device_path": "/dev/../etc/passwd", "size_gb": 10}],
            [{"name": "a", "device_path": "/dev/xvda"}],
            [
                {
                    "name": "a",
                    "device_path": "/dev/xvda",
                    "size_gb": 10,
                    "size": "10Gi",
                }
            ],
            [{"name": "a", "device_path": "/dev/xvda", "size_gb": 0}],
            [{"name": "a", "device_path": "/dev/xvda", "size_gb": True}],
            [{"name": "a", "device_path": "/dev/xvda", "size": "not-a-size"}],
            [{"name": "a", "device_path": "/dev/xvda", "size": "0Gi"}],
            [{"name": "a", "device_path": "/dev/xvda", "size": "0.0Gi"}],
            [{"name": "a", "device_path": "/dev/xvda", "size": "0e3"}],
            [{"name": "a", "device_path": "/dev/xvda", "size": "1e3Gi"}],
            [
                {
                    "name": "a",
                    "device_path": "/dev/xvda",
                    "size_gb": 10,
                    "extra": 1,
                    123: "mixed-key",
                }
            ],
            [
                {
                    "name": "a",
                    "device_path": "/dev/xvda",
                    "size_gb": 10,
                    "storage_class": "BAD_SC",
                }
            ],
            [
                {
                    "name": "a",
                    "device_path": "/dev/xvda",
                    "size_gb": 10,
                    "access_modes": ["InvalidMode"],
                }
            ],
            [
                {"name": "dup", "device_path": "/dev/xvda", "size_gb": 10},
                {"name": "dup", "device_path": "/dev/xvdb", "size_gb": 10},
            ],
            [
                {"name": "a", "device_path": "/dev/xvda", "size_gb": 10},
                {"name": "b", "device_path": "/dev/xvda", "size_gb": 10},
            ],
        ]
        for bad in bad_cases:
            with self.subTest(bad=bad):
                with self.assertRaises(SandboxConfigurationError):
                    self.create(
                        backend_options={"ephemeral_block_volumes": bad}
                    )


if __name__ == "__main__":
    unittest.main()
