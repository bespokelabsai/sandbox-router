"""In-cluster image builds on the Kubernetes backend.

The ``kubernetes`` package is replaced by an in-memory fake, so these tests
need no extra, no cluster and no registry, and never call a real API.
"""

from __future__ import annotations

import base64
import gzip
import io
import os
import pathlib
import tarfile
import tempfile
import unittest
from unittest import mock

from bespokelabs.sandbox import Sandbox
from bespokelabs.sandbox.backends import _kubernetes_build as k8s_build
from bespokelabs.sandbox.backends import kubernetes as k8s_backend
from bespokelabs.sandbox.backends.kubernetes import KubernetesClient
from bespokelabs.sandbox.exceptions import (
    SandboxAuthenticationError,
    SandboxConfigurationError,
    SandboxCreationError,
    SandboxTimeoutError,
)
from bespokelabs.sandbox.types import SandboxConfig
from tests import kubernetes_fakes as fakes

NAMESPACE = "team-a"
REGISTRY = "registry.example.com/team/sandboxes"
COMPLETE = {"conditions": [{"type": "Complete", "status": "True"}]}
FAILED = {
    "conditions": [
        {
            "type": "Failed",
            "status": "True",
            "reason": "BackoffLimitExceeded",
            "message": "Job has reached the specified backoff limit",
        }
    ]
}


def _members(archive: bytes) -> dict[str, tarfile.TarInfo]:
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(archive))) as tar:
        return {member.name: member for member in tar.getmembers()}


class _BuildTest(unittest.TestCase):

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name) / "project"
        self.root.mkdir()
        (self.root / "app.txt").write_text("hi")
        (self.root / "bin").mkdir()
        script = self.root / "bin" / "run.sh"
        script.write_text("#!/bin/sh\necho run\n")
        script.chmod(0o755)
        self.dockerfile = self.root / "Dockerfile"
        self.dockerfile.write_text("FROM busybox:stable\nCOPY . /app\n")

    def pack(self) -> tuple[bytes, str]:
        return k8s_build.pack_context(str(self.dockerfile), str(self.root))


class PackContextTests(_BuildTest):

    def test_archive_holds_the_context_and_the_dockerfile(self) -> None:
        archive, digest = self.pack()

        members = _members(archive)
        self.assertEqual(
            sorted(members),
            [
                "context/Dockerfile",
                "context/app.txt",
                "context/bin",
                "context/bin/run.sh",
                "dockerfile/Dockerfile",
            ],
        )
        self.assertEqual(members["context/bin/run.sh"].mode, 0o755)
        self.assertEqual(members["context/app.txt"].mode, 0o644)
        self.assertRegex(digest, r"^[0-9a-f]{64}$")

    def test_same_files_give_the_same_archive_whenever_packed(self) -> None:
        first = self.pack()
        os.utime(self.root / "app.txt", (1, 1))
        (self.root / "app.txt").chmod(0o600)

        self.assertEqual(self.pack(), first)

    def test_any_change_to_the_inputs_changes_the_digest(self) -> None:
        _, base = self.pack()

        (self.root / "app.txt").write_text("changed")
        _, content = self.pack()
        (self.root / "app.txt").write_text("hi")
        (self.root / "app.txt").chmod(0o755)
        _, mode = self.pack()
        (self.root / "app.txt").chmod(0o644)
        self.dockerfile.write_text("FROM busybox:stable\n")
        _, dockerfile = self.pack()

        self.assertEqual(len({base, content, mode, dockerfile}), 4)

    def test_dockerfile_outside_the_context_is_still_shipped(self) -> None:
        outside = self.root.parent / "Dockerfile.other"
        outside.write_text("FROM alpine:3\n")

        archive, _ = k8s_build.pack_context(str(outside), str(self.root))

        with tarfile.open(fileobj=io.BytesIO(gzip.decompress(archive))) as tar:
            shipped = tar.extractfile("dockerfile/Dockerfile").read()
        self.assertEqual(shipped, b"FROM alpine:3\n")

    def test_symlinks_are_kept_as_symlinks(self) -> None:
        os.symlink("app.txt", self.root / "link.txt")

        member = _members(self.pack()[0])["context/link.txt"]

        self.assertTrue(member.issym())
        self.assertEqual(member.linkname, "app.txt")

    def test_context_too_large_for_a_configmap_is_rejected(self) -> None:
        (self.root / "big.bin").write_bytes(
            os.urandom(k8s_build.MAX_CONTEXT_BYTES + 1024)
        )

        with self.assertRaises(SandboxConfigurationError) as ctx:
            self.pack()

        self.assertIn(str(k8s_build.MAX_CONTEXT_BYTES), str(ctx.exception))
        self.assertIn("image=", str(ctx.exception))

    def test_limit_leaves_room_inside_a_configmap(self) -> None:
        self.assertLess(k8s_build.MAX_CONTEXT_BYTES, 1024 * 1024)


class _ClusterBuildTest(_BuildTest):

    def setUp(self) -> None:
        super().setUp()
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
        # A build Job finishes on the second read of it.
        self.reads = 0
        self.outcome = COMPLETE
        self.cluster.job_status_for = self._job_status

    def _job_status(self, job: dict) -> dict:
        self.reads += 1
        return self.outcome if self.reads >= 2 else {"active": 1}

    def create(self, **options):
        return self.client.create(
            SandboxConfig(
                backend="kubernetes",
                dockerfile=str(self.dockerfile),
                context_dir=str(self.root),
                backend_options={"build_registry": REGISTRY, **options},
            )
        )

    def build_job(self) -> dict:
        (job,) = self.cluster.jobs.values()
        return job

    def build_pod(self) -> dict:
        return self.build_job()["spec"]["template"]["spec"]

    def builder(self) -> dict:
        (container,) = self.build_pod()["containers"]
        return container

    def sandbox_image(self) -> str:
        (pod,) = self.cluster.pods.values()
        return pod["spec"]["containers"][0]["image"]


class BuildTests(_ClusterBuildTest):

    def test_sandbox_runs_the_image_the_build_pushed(self) -> None:
        self.create()

        image = self.sandbox_image()
        self.assertRegex(image, rf"^{REGISTRY}:[0-9a-f]{{32}}$")
        job = self.build_job()
        self.assertEqual(
            job["metadata"]["annotations"]["bespokelabs.sandbox/image"], image
        )
        self.assertIn(
            f"type=image,name={image},push=true", self.builder()["command"]
        )
        self.assertEqual(
            job["metadata"]["labels"]["bespokelabs.sandbox/kind"], "build"
        )
        names = self.cluster.names()
        self.assertLess(names.index("create_job"), names.index("create_pod"))

    def test_context_travels_in_a_configmap_the_job_owns(self) -> None:
        archive, _ = self.pack()

        self.create()

        (_, namespace, configmap) = next(
            call for call in self.cluster.calls if call[0] == "create_configmap"
        )
        name = self.build_job()["metadata"]["name"]
        self.assertEqual(namespace, NAMESPACE)
        self.assertEqual(configmap["metadata"]["name"], name)
        self.assertEqual(
            base64.b64decode(configmap["binaryData"]["context.tar.gz"]), archive
        )
        self.assertEqual(
            configmap["metadata"]["ownerReferences"],
            [
                {
                    "apiVersion": "batch/v1",
                    "kind": "Job",
                    "name": name,
                    "uid": f"uid-{name}",
                }
            ],
        )
        self.assertIn(
            {"name": "input", "configMap": {"name": name}},
            self.build_pod()["volumes"],
        )
        # No shared volume: only the ConfigMap and scratch space.
        kinds = {
            key
            for volume in self.build_pod()["volumes"]
            for key in volume
            if key != "name"
        }
        self.assertEqual(kinds, {"configMap", "emptyDir"})

    def test_finished_build_keeps_the_job_and_drops_the_context(self) -> None:
        self.create()

        self.assertEqual(len(self.cluster.jobs), 1)
        self.assertEqual(self.cluster.configmaps, {})

    def test_builder_is_rootless_and_gets_no_credentials(self) -> None:
        self.create()

        security = self.builder()["securityContext"]
        self.assertEqual(self.builder()["image"], k8s_build.BUILDER_IMAGE)
        self.assertIn("-rootless", k8s_build.BUILDER_IMAGE)
        self.assertEqual(security["runAsUser"], 1000)
        self.assertIs(security["privileged"], False)
        self.assertEqual(security["seccompProfile"], {"type": "Unconfined"})
        self.assertIs(self.build_pod()["automountServiceAccountToken"], False)
        self.assertNotIn("serviceAccountName", self.build_pod())
        self.assertEqual(self.build_pod()["restartPolicy"], "Never")
        self.assertEqual(self.build_job()["spec"]["backoffLimit"], 0)
        self.assertEqual(
            self.build_job()["spec"]["activeDeadlineSeconds"], 1800
        )

    def test_build_command_unpacks_then_runs_buildkit(self) -> None:
        self.create()

        command = self.builder()["command"]
        self.assertEqual(command[:2], ["sh", "-c"])
        self.assertIn("tar xzf /input/context.tar.gz", command[2])
        self.assertIn('exec buildctl-daemonless.sh build "$@"', command[2])
        self.assertEqual(
            command[4:],
            [
                "--frontend",
                "dockerfile.v0",
                "--local",
                "context=/workspace/src/context",
                "--local",
                "dockerfile=/workspace/src/dockerfile",
                "--output",
                f"type=image,name={self.sandbox_image()},push=true",
            ],
        )

    def test_push_secret_becomes_the_docker_config(self) -> None:
        self.create(build_push_secret="registry-push")

        self.assertIn(
            {
                "name": "registry-auth",
                "secret": {
                    "secretName": "registry-push",
                    "items": [
                        {"key": ".dockerconfigjson", "path": "config.json"}
                    ],
                },
            },
            self.build_pod()["volumes"],
        )
        self.assertIn(
            {
                "name": "registry-auth",
                "mountPath": "/home/user/.docker",
                "readOnly": True,
            },
            self.builder()["volumeMounts"],
        )
        self.assertIn(
            {"name": "DOCKER_CONFIG", "value": "/home/user/.docker"},
            self.builder()["env"],
        )

    def test_service_account_cache_timeout_and_builder_options(self) -> None:
        self.create(
            build_service_account="image-builder",
            build_cache_repo="registry.example.com/team/cache",
            build_timeout=600,
            builder_image="mirror.example.com/buildkit:v0.35.1-rootless",
        )

        command = self.builder()["command"]
        self.assertEqual(
            self.build_pod()["serviceAccountName"], "image-builder"
        )
        self.assertIn(
            "type=registry,ref=registry.example.com/team/cache,mode=max",
            command,
        )
        self.assertIn(
            "type=registry,ref=registry.example.com/team/cache", command
        )
        self.assertEqual(self.build_job()["spec"]["activeDeadlineSeconds"], 600)
        self.assertEqual(
            self.builder()["image"],
            "mirror.example.com/buildkit:v0.35.1-rootless",
        )

    def test_build_options_do_not_leak_into_the_sandbox_pod(self) -> None:
        self.create(
            build_service_account="image-builder",
            image_pull_secrets=["registry-pull"],
        )

        (pod,) = self.cluster.pods.values()
        self.assertNotIn("serviceAccountName", pod["spec"])
        self.assertEqual(
            pod["spec"]["imagePullSecrets"], [{"name": "registry-pull"}]
        )
        self.assertIs(
            pod["spec"]["containers"][0]["securityContext"]["privileged"], False
        )


class SkipTests(_ClusterBuildTest):

    def test_unchanged_dockerfile_is_not_built_again(self) -> None:
        self.create()
        first = self.sandbox_image()
        self.cluster.pods.clear()
        self.cluster.calls.clear()

        self.create()

        self.assertEqual(self.sandbox_image(), first)
        self.assertNotIn("create_job", self.cluster.names())
        self.assertNotIn("create_configmap", self.cluster.names())
        self.assertEqual(len(self.cluster.jobs), 1)

    def test_changed_context_builds_a_new_image(self) -> None:
        self.create()
        first = self.sandbox_image()
        self.cluster.pods.clear()
        (self.root / "app.txt").write_text("changed")
        self.reads = 0

        self.create()

        self.assertNotEqual(self.sandbox_image(), first)
        self.assertEqual(len(self.cluster.jobs), 2)

    def test_another_registry_or_builder_is_another_build(self) -> None:
        _, digest = self.pack()

        def ref(**options) -> str:
            build, _ = k8s_build.split_options(
                {"build_registry": REGISTRY, **options}
            )
            return k8s_build.image_ref(build, digest)

        base = ref()
        other_builder = ref(builder_image="moby/buildkit:v0.30.0-rootless")
        other_registry = ref(build_registry="registry.example.com/other")
        self.assertEqual(base, ref(build_push_secret="x", build_timeout=5))
        self.assertNotEqual(base, other_builder)
        self.assertEqual(
            len(
                {
                    k8s_build.job_name(r)
                    for r in (base, other_builder, other_registry)
                }
            ),
            3,
        )

    def test_build_already_running_is_waited_for_not_duplicated(self) -> None:
        archive, digest = self.pack()
        build, _ = k8s_build.split_options({"build_registry": REGISTRY})
        image = k8s_build.image_ref(build, digest)
        name = k8s_build.job_name(image)
        # Another create started this build, and has not yet sent the context.
        self.cluster.jobs[(NAMESPACE, name)] = {
            **k8s_build.job_manifest(name, image, build),
            "status": {},
        }
        self.cluster.jobs[(NAMESPACE, name)]["metadata"]["uid"] = "uid-other"

        self.create()

        self.assertNotIn("create_job", self.cluster.names())
        self.assertEqual(self.cluster.names().count("create_configmap"), 1)
        self.assertEqual(self.sandbox_image(), image)

    def test_lost_race_to_create_the_job_waits_for_the_winner(self) -> None:
        real_read = self.cluster.record

        def record(name, *args):
            # The Job appears between this create's read and its create.
            if name == "create_job":
                body = args[1]
                key = (args[0], body["metadata"]["name"])
                self.cluster.jobs[key] = {**body, "status": {}}
            return real_read(name, *args)

        self.cluster.record = record

        self.create()

        self.assertEqual(len(self.cluster.jobs), 1)
        self.assertEqual(len(self.cluster.pods), 1)


class BuildFailureTests(_ClusterBuildTest):

    def add_build_pod(self, log: str) -> None:
        job = self.build_job()
        name = f"{job['metadata']['name']}-abcde"
        self.cluster.pods[(NAMESPACE, name)] = {
            "metadata": {
                "name": name,
                "labels": job["spec"]["template"]["metadata"]["labels"],
            },
            "status": {"phase": "Failed"},
        }
        self.cluster.logs[name] = log

    def test_failed_build_raises_with_its_output_and_cleans_up(self) -> None:
        self.outcome = FAILED
        original = self._job_status

        def status(job: dict) -> dict:
            if not self.cluster.logs:
                self.add_build_pod(
                    "#5 [2/2] RUN make\n#5 ERROR: exit code: 2\n"
                )
            return original(job)

        self.cluster.job_status_for = status

        with self.assertRaises(SandboxCreationError) as ctx:
            self.create()

        message = str(ctx.exception)
        self.assertIn(
            "Image build for registry.example.com/team/sandboxes:", message
        )
        self.assertIn("BackoffLimitExceeded", message)
        self.assertIn("#5 ERROR: exit code: 2", message)
        self.assertEqual(self.cluster.jobs, {})
        self.assertEqual(self.cluster.configmaps, {})
        self.assertNotIn("create_pod", self.cluster.names())
        delete = next(c for c in self.cluster.calls if c[0] == "delete_job")
        self.assertEqual(delete[3], {"propagation_policy": "Background"})

    def test_failed_build_is_not_reused(self) -> None:
        self.outcome = FAILED
        with self.assertRaises(SandboxCreationError):
            self.create()
        self.outcome = COMPLETE
        self.reads = 0

        self.create()

        self.assertEqual(len(self.cluster.pods), 1)

    def test_stale_failed_job_is_replaced(self) -> None:
        _, digest = self.pack()
        build, _ = k8s_build.split_options({"build_registry": REGISTRY})
        image = k8s_build.image_ref(build, digest)
        name = k8s_build.job_name(image)
        self.cluster.jobs[(NAMESPACE, name)] = {
            "metadata": {"name": name, "uid": "uid-stale"},
            "status": FAILED,
        }
        statuses = iter([FAILED, {"active": 1}, COMPLETE])
        self.cluster.job_status_for = lambda job: next(statuses)

        self.create()

        names = self.cluster.names()
        self.assertLess(names.index("delete_job"), names.index("create_job"))
        self.assertEqual(self.build_job()["metadata"]["uid"], f"uid-{name}")
        self.assertEqual(self.sandbox_image(), image)

    def test_build_that_never_finishes_times_out_and_is_deleted(self) -> None:
        self.cluster.job_status_for = lambda job: {"active": 1}

        with mock.patch.object(k8s_backend, "_BUILD_GRACE_SECS", 0):
            with self.assertRaisesRegex(
                SandboxTimeoutError, "did not finish within 0.01s"
            ):
                self.create(build_timeout=0.01)

        self.assertEqual(self.cluster.jobs, {})
        self.assertNotIn("create_pod", self.cluster.names())

    def test_forbidden_build_is_an_authentication_error(self) -> None:
        self.cluster.failures["create_job"] = fakes.ApiException(
            403, "Forbidden", '{"message": "jobs.batch is forbidden"}'
        )

        with self.assertRaisesRegex(
            SandboxAuthenticationError, "jobs.batch is forbidden"
        ):
            self.create()


class BuildOptionTests(_ClusterBuildTest):

    def test_dockerfile_needs_a_registry(self) -> None:
        with self.assertRaisesRegex(
            SandboxConfigurationError, "build_registry"
        ):
            self.client.create(
                SandboxConfig(
                    backend="kubernetes",
                    dockerfile=str(self.dockerfile),
                    context_dir=str(self.root),
                )
            )
        self.assertEqual(self.cluster.calls, [])

    def test_bad_build_options_are_rejected_before_any_call(self) -> None:
        for options in (
            {"build_registry": "registry.example.com/team/sandboxes:latest"},
            {"build_registry": "Registry.example.com/Team"},
            {"build_registry": "sandboxes"},
            {"build_cache_repo": "cache,mode=max"},
            {"build_timeout": 0},
            {"build_push_secret": ""},
            {"builder_image": "bad image"},
        ):
            with self.subTest(options=options):
                with self.assertRaises(SandboxConfigurationError):
                    self.create(**options)
        self.assertEqual(self.cluster.calls, [])

    def test_registry_with_a_port_is_accepted(self) -> None:
        self.create(build_registry="registry.internal:5000/sandboxes")

        self.assertTrue(
            self.sandbox_image().startswith("registry.internal:5000/sandboxes:")
        )

    def test_build_options_without_a_dockerfile_build_nothing(self) -> None:
        self.client.create(
            SandboxConfig(
                backend="kubernetes",
                image="python:3.12-slim",
                backend_options={"build_registry": REGISTRY},
            )
        )

        self.assertEqual(self.cluster.jobs, {})
        self.assertEqual(self.sandbox_image(), "python:3.12-slim")


class SandboxDockerfileTests(_ClusterBuildTest):
    """``dockerfile=`` through the public ``Sandbox`` API."""

    def test_sandbox_from_a_dockerfile(self) -> None:
        with Sandbox(
            "kubernetes",
            dockerfile=self.dockerfile,
            backend_options={"build_registry": REGISTRY},
        ) as sb:
            self.assertTrue(self.sandbox_image().startswith(f"{REGISTRY}:"))
            self.assertEqual(sb.execute_command("echo ok").stdout, "ok\n")

        # The build record outlives the sandbox.
        self.assertEqual(len(self.cluster.jobs), 1)


if __name__ == "__main__":
    unittest.main()
