"""Kubernetes backend tests.

The ``kubernetes`` package is replaced by an in-memory fake, so these tests
need no extra, no cluster and no kubeconfig, and never call a real API.
"""

from __future__ import annotations

import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

from bespokelabs.sandbox import NetworkPolicy, Sandbox, SandboxClient
from bespokelabs.sandbox.backends import BACKENDS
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
    SandboxTimeoutError,
)
from bespokelabs.sandbox.types import SandboxConfig, SandboxSessionState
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
        with self.assertRaisesRegex(SandboxExecutionError, "read_file failed"):
            self.session.read_file(str(self.root / "missing"))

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

    def test_dockerfile_builds_are_not_supported(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        dockerfile = pathlib.Path(tmp.name) / "Dockerfile"
        dockerfile.write_text("FROM python:3.12-slim\n")

        with self.assertRaises(FeatureNotSupportedError):
            Sandbox("kubernetes", dockerfile=dockerfile)

    def test_jobs_are_not_supported(self) -> None:
        with self.assertRaises(FeatureNotSupportedError):
            SandboxClient("kubernetes").job_status("job-1")


if __name__ == "__main__":
    unittest.main()
