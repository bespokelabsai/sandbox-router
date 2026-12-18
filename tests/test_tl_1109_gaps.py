"""Tests for TL-1109 library gaps: Docker-in-sandbox, portable labels, and 24h timeouts.

All provider SDK calls are faked in-memory so these tests run 100% offline
without optional cloud extras installed.
"""

from __future__ import annotations

import asyncio
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from bespokelabs.sandbox import (
    AsyncSandboxClient,
    Sandbox,
    SandboxClient,
)
from bespokelabs.sandbox.backends import _kubernetes_pod as k8s_pod
from bespokelabs.sandbox.backends.daytona import (
    _CREATE_TOKEN_LABEL,
    DaytonaClient,
    _build_params,
)
from bespokelabs.sandbox.backends.e2b import E2BClient
from bespokelabs.sandbox.backends.kubernetes import KubernetesClient
from bespokelabs.sandbox.backends.modal import ModalClient
from bespokelabs.sandbox.exceptions import (
    FeatureNotSupportedError,
    SandboxConfigurationError,
)
from bespokelabs.sandbox.sandboxes.labels import (
    is_reserved_label_key,
    parse_label_selector,
    validate_labels,
)
from bespokelabs.sandbox.sandboxes.provenance import (
    INCARNATION_ID_LABEL,
    PROVENANCE_LABEL,
    SANDBOX_ID_LABEL,
)
from bespokelabs.sandbox.sandboxes.provider_ops import (
    TENANT_ORG_LABEL,
    KubernetesReconciler,
    _make_kubernetes_terminator,
    apply_provider_labels,
    apply_tenant_ownership,
)
from bespokelabs.sandbox.sandboxes.router import (
    BackendRouter,
    NoEligibleBackendError,
    PlacementRequest,
)
from bespokelabs.sandbox.sandboxes.service import SandboxService
from bespokelabs.sandbox.sandboxes.store import SQLiteStore
from bespokelabs.sandbox.types import SandboxConfig, SandboxResult

try:
    from fastapi.testclient import TestClient

    from bespokelabs.sandbox.sandboxes.api import create_app
except ImportError:  # pragma: no cover - server extra is optional
    TestClient = None
    create_app = None


def _fake_daytona_modules() -> dict[str, types.ModuleType]:
    """Return minimal in-memory ``daytona`` modules for offline _build_params tests."""

    class _FakeParams:

        def __init__(self, **kwargs: object) -> None:
            for key, value in kwargs.items():
                setattr(self, key, value)
            self._kwargs = dict(kwargs)

    class _FakeResources:

        def __init__(self, **kwargs: object) -> None:
            for key, value in kwargs.items():
                setattr(self, key, value)

    root = types.ModuleType("daytona")
    root.CreateSandboxFromImageParams = _FakeParams  # type: ignore[attr-defined]
    root.CreateSandboxFromSnapshotParams = _FakeParams  # type: ignore[attr-defined]

    common = types.ModuleType("daytona.common")
    sandbox_mod = types.ModuleType("daytona.common.sandbox")
    sandbox_mod.Resources = _FakeResources  # type: ignore[attr-defined]
    return {
        "daytona": root,
        "daytona.common": common,
        "daytona.common.sandbox": sandbox_mod,
    }


class _FakeSandboxRuntime:

    def __init__(self, backend: str, **config: object) -> None:
        self.backend_name = backend
        self.config = config
        self.provider_resource_id = f"{backend}-res-1"

    def execute_code(
        self, code: str, language: str = "python"
    ) -> SandboxResult:
        return SandboxResult(stdout=f"{language}:{code}")

    def estimate_compute_cost(self, elapsed_secs: float) -> float:
        del elapsed_secs
        return 0.0

    def destroy(self) -> None:
        pass


class _FakeRuntimeFactory:

    def __init__(self) -> None:
        self.created: list[_FakeSandboxRuntime] = []

    def __call__(self, backend: str, **config: object) -> _FakeSandboxRuntime:
        runtime = _FakeSandboxRuntime(backend, **config)
        self.created.append(runtime)
        return runtime


class DockerInSandboxTests(unittest.TestCase):
    """Tests for docker=True capability enforcement, Kubernetes mapping, and routing."""

    def test_backend_capabilities_docker_flags(self) -> None:
        self.assertTrue(DaytonaClient.capabilities.docker)
        self.assertTrue(KubernetesClient.capabilities.docker)
        self.assertFalse(ModalClient.capabilities.docker)

    def test_modal_rejects_docker_with_feature_not_supported(self) -> None:
        with self.assertRaises(FeatureNotSupportedError) as ctx:
            Sandbox("modal", docker=True)
        self.assertEqual(ctx.exception.backend, "modal")
        self.assertEqual(ctx.exception.op, "create")

    def test_daytona_and_kubernetes_accept_docker_true_via_sdk(self) -> None:
        for backend_name, cls in (
            ("daytona", DaytonaClient),
            ("kubernetes", KubernetesClient),
        ):
            with self.subTest(backend=backend_name):
                captured: list[SandboxConfig] = []

                class _StubClient:
                    capabilities = cls.capabilities

                    def __init__(self, out: list[SandboxConfig]) -> None:
                        self._out = out

                    def create(self, config: SandboxConfig) -> mock.MagicMock:
                        self._out.append(config)
                        return mock.MagicMock()

                with Sandbox(
                    backend_name,
                    docker=True,
                    _backend_client=_StubClient(captured),
                ):
                    pass
                self.assertEqual(len(captured), 1)
                self.assertTrue(captured[0].docker)

    def test_sandbox_client_and_async_client_forward_docker(self) -> None:
        captured: list[SandboxConfig] = []

        class _StubClient:
            capabilities = DaytonaClient.capabilities

            def create(self, config: SandboxConfig) -> mock.MagicMock:
                captured.append(config)
                return mock.MagicMock()

        sync_client = object.__new__(SandboxClient)
        sync_client._backend_name = "daytona"
        sync_client._backend_client = _StubClient()
        with sync_client.create(docker=True):
            pass

        async def _run_async() -> None:
            async_client = AsyncSandboxClient("daytona")
            async_client._backend_client = _StubClient()
            async with await async_client.create(docker=True):
                pass

        asyncio.run(_run_async())
        self.assertEqual([cfg.docker for cfg in captured], [True, True])

    def test_kubernetes_maps_docker_true_to_privileged_unless_overridden(
        self,
    ) -> None:
        default_opts = k8s_pod.parse_options({})
        docker_pod = k8s_pod.pod_manifest(
            "sbx-docker",
            SandboxConfig(backend="kubernetes", docker=True),
            default_opts,
            policy_name=None,
        )
        self.assertTrue(
            docker_pod["spec"]["containers"][0]["securityContext"]["privileged"]
        )

        plain_pod = k8s_pod.pod_manifest(
            "sbx-plain",
            SandboxConfig(backend="kubernetes", docker=False),
            default_opts,
            policy_name=None,
        )
        self.assertFalse(
            plain_pod["spec"]["containers"][0]["securityContext"]["privileged"]
        )

        override_opts = k8s_pod.parse_options({"privileged": False})
        overridden_pod = k8s_pod.pod_manifest(
            "sbx-override",
            SandboxConfig(backend="kubernetes", docker=True),
            override_opts,
            policy_name=None,
        )
        self.assertFalse(
            overridden_pod["spec"]["containers"][0]["securityContext"][
                "privileged"
            ]
        )

    def test_router_routes_requires_docker_to_daytona_or_k8s_and_rejects_modal(
        self,
    ) -> None:
        router = BackendRouter()
        decision = router.select(
            PlacementRequest(requires_docker=True),
            allowed_backends={"modal", "daytona", "kubernetes"},
        )
        self.assertIn(decision.selected_backend, {"daytona", "kubernetes"})
        self.assertNotIn("modal", decision.ordered_backends)
        self.assertEqual(
            decision.rejected.get("modal"), "missing_capability:docker"
        )

        with self.assertRaises(NoEligibleBackendError) as ctx:
            router.select(
                PlacementRequest(requires_docker=True),
                allowed_backends={
                    "modal",
                    "e2b",
                    "tensorlake",
                    "docker",
                    "local",
                },
            )
        for unsupported in ("modal", "docker", "local"):
            self.assertEqual(
                ctx.exception.rejected[unsupported],
                "missing_capability:docker",
            )


class PortableLabelsSDKTests(unittest.TestCase):
    """Direct SDK tests forwarding portable labels to provider-native metadata."""

    def test_invalid_labels_rejected_by_sandbox(self) -> None:
        with self.assertRaises(SandboxConfigurationError):
            Sandbox("local", labels={"k": 123})  # type: ignore[dict-item]

    def test_daytona_merges_config_labels_with_backend_options_and_reap_token(
        self,
    ) -> None:
        with mock.patch.dict(sys.modules, _fake_daytona_modules()):
            config = SandboxConfig(
                backend="daytona",
                snapshot_id="snap-1",
                labels={"run": "r1", "shared": "from-config"},
                backend_options={
                    "labels": {"shared": "from-options", "extra": "yes"}
                },
            )
            params = _build_params(config, create_token="tok-123")

        self.assertEqual(params.labels["run"], "r1")
        self.assertEqual(params.labels["shared"], "from-options")
        self.assertEqual(params.labels["extra"], "yes")
        self.assertEqual(params.labels[_CREATE_TOKEN_LABEL], "tok-123")

    def test_modal_merges_config_labels_into_tags(self) -> None:
        modal = mock.MagicMock()
        modal.App.lookup.return_value = mock.sentinel.app
        modal.Sandbox.create.return_value = mock.MagicMock(object_id="sb-m1")

        client = object.__new__(ModalClient)
        client._modal = modal

        client.create(
            SandboxConfig(
                backend="modal",
                labels={"run": "r1", "shared": "from-config"},
                backend_options={
                    "tags": {"shared": "from-options", "owner": "sys"}
                },
            )
        )
        _, kwargs = modal.Sandbox.create.call_args
        self.assertEqual(
            kwargs["tags"],
            {"run": "r1", "shared": "from-options", "owner": "sys"},
        )

    def test_modal_rejects_more_than_ten_tags_before_rpc(self) -> None:
        modal = mock.MagicMock()
        modal.App.lookup.return_value = mock.sentinel.app
        client = object.__new__(ModalClient)
        client._modal = modal

        too_many = {f"k{i}": f"v{i}" for i in range(11)}
        with self.assertRaises(SandboxConfigurationError) as ctx:
            client.create(SandboxConfig(backend="modal", labels=too_many))
        self.assertIn("10", str(ctx.exception))
        modal.App.lookup.assert_not_called()
        modal.Sandbox.create.assert_not_called()

    def test_kubernetes_merges_config_labels_into_pod_labels(self) -> None:
        opts = k8s_pod.parse_options(
            {"labels": {"shared": "from-options", "tier": "worker"}}
        )
        manifest = k8s_pod.pod_manifest(
            "sbx-lbl",
            SandboxConfig(
                backend="kubernetes",
                labels={"run": "r1", "shared": "from-config"},
            ),
            opts,
            policy_name=None,
        )
        labels = manifest["metadata"]["labels"]
        self.assertEqual(labels["run"], "r1")
        self.assertEqual(labels["shared"], "from-options")
        self.assertEqual(labels["tier"], "worker")
        self.assertEqual(labels[k8s_pod.ID_LABEL], "sbx-lbl")

    def test_kubernetes_lowercases_uppercase_dns_prefix_in_pod_labels(
        self,
    ) -> None:
        manifest = k8s_pod.pod_manifest(
            "sbx-prefix",
            SandboxConfig(
                backend="kubernetes",
                labels={"Team.Example/owner": "alice"},
            ),
            k8s_pod.parse_options({}),
            policy_name=None,
        )
        self.assertEqual(
            manifest["metadata"]["labels"]["team.example/owner"], "alice"
        )

    def test_e2b_merges_config_labels_into_metadata(self) -> None:
        fake_sandbox_cls = mock.MagicMock()
        fake_sandbox_cls.create.return_value = mock.MagicMock(
            sandbox_id="e2b-1"
        )
        client = object.__new__(E2BClient)
        client._sandbox_cls = fake_sandbox_cls

        with mock.patch.dict(os.environ, {"E2B_API_KEY": "test-placeholder"}):
            client.create(
                SandboxConfig(
                    backend="e2b",
                    labels={"run": "r1", "shared": "from-config"},
                    backend_options={
                        "metadata": {"shared": "from-options", "sys": "1"}
                    },
                )
            )
        _, kwargs = fake_sandbox_cls.create.call_args
        self.assertEqual(
            kwargs["metadata"],
            {"run": "r1", "shared": "from-options", "sys": "1"},
        )

    def test_sandbox_client_create_threads_labels_to_config(self) -> None:
        captured: list[SandboxConfig] = []

        class _StubClient:
            capabilities = DaytonaClient.capabilities

            def create(self, config: SandboxConfig) -> mock.MagicMock:
                captured.append(config)
                return mock.MagicMock()

        sync_client = object.__new__(SandboxClient)
        sync_client._backend_name = "daytona"
        sync_client._backend_client = _StubClient()
        with sync_client.create(labels={"run": "r1"}):
            pass

        async def _run_async() -> None:
            async_client = AsyncSandboxClient("daytona")
            async_client._backend_client = _StubClient()
            async with await async_client.create(labels={"run": "r2"}):
                pass

        asyncio.run(_run_async())
        self.assertEqual(
            [cfg.labels for cfg in captured], [{"run": "r1"}, {"run": "r2"}]
        )


class ReservedLabelsAndOwnershipTests(unittest.TestCase):
    """Reserved label fencing and provider-label ordering tests."""

    def test_reserved_label_keys_are_rejected(self) -> None:
        reserved = [
            "bespokelabs.sandbox/organization-id",
            "bespokelabs.sandbox/sandbox-id",
            "bespokelabs.sandbox/incarnation-id",
            "bespokelabs.sandbox/provenance",
            "bespokelabs.sandbox/custom",
            "BESPOKELABS.SANDBOX/organization-id",
            "bespokelabs.ai/organization-id",
            "organization_id",
            "ORGANIZATION_ID",
        ]
        for key in reserved:
            with self.subTest(key=key):
                self.assertTrue(is_reserved_label_key(key))
                with self.assertRaises(ValueError):
                    validate_labels({key: "spoofed"})

    def test_normal_labels_still_pass_validation(self) -> None:
        self.assertEqual(
            validate_labels({"run": "r1", "team": "ml", "env": "prod"}),
            {"run": "r1", "team": "ml", "env": "prod"},
        )

    def test_allow_reserved_keeps_selectors_usable_for_legacy_records(
        self,
    ) -> None:
        self.assertEqual(
            validate_labels({"organization_id": "legacy"}, allow_reserved=True),
            {"organization_id": "legacy"},
        )
        self.assertEqual(
            parse_label_selector(["organization_id:legacy"]),
            {"organization_id": "legacy"},
        )

    def test_kubernetes_provider_label_prefix_normalization_and_validation(
        self,
    ) -> None:
        normalized = apply_provider_labels(
            "kubernetes", {}, {"Team.Example/owner": "alice"}
        )
        self.assertEqual(
            normalized["backend_options"]["labels"],
            {"team.example/owner": "alice"},
        )
        for bad_labels in (
            {"bad_prefix/owner": "alice"},
            {"a/b/c": "x"},
            {"Team/a": "1", "team/a": "2"},
        ):
            with self.subTest(bad_labels=bad_labels):
                with self.assertRaises(ValueError):
                    apply_provider_labels("kubernetes", {}, bad_labels)

    def test_kubernetes_custom_tenant_label_prefix_consistent_across_ops(
        self,
    ) -> None:
        raw_tenant_label = "Team.Example/org"
        tagged = apply_tenant_ownership(
            "kubernetes",
            "org-42",
            {},
            tenant_label=raw_tenant_label,
        )
        pod_labels = tagged["backend_options"]["labels"]
        self.assertEqual(pod_labels, {"team.example/org": "org-42"})

        pod = {
            "metadata": {
                "name": "sbx-pod-1",
                "namespace": "default",
                "uid": "uid-1",
                "labels": dict(pod_labels),
            },
            "status": {"phase": "Running"},
        }
        core = mock.MagicMock()
        core.list_namespaced_pod.return_value = {"items": [pod]}
        core.read_namespaced_pod.return_value = pod

        reconciler = KubernetesReconciler(
            client_factory=lambda: core,
            namespace="default",
            tenant_label=raw_tenant_label,
        )
        self.assertEqual(reconciler.tenant_label, "team.example/org")
        observations = reconciler.list_resources("org-42")
        self.assertEqual(len(observations), 1)
        self.assertEqual(
            observations[0].provider_resource_id, "default/sbx-pod-1"
        )
        _, list_kwargs = core.list_namespaced_pod.call_args
        self.assertEqual(
            list_kwargs["label_selector"], "team.example/org=org-42"
        )

        terminator = _make_kubernetes_terminator(
            client_factory=lambda: core,
            namespace="default",
            tenant_label=raw_tenant_label,
        )
        self.assertEqual(terminator.tenant_label, "team.example/org")
        terminator.terminate("default/sbx-pod-1", organization_id="org-42")
        core.delete_namespaced_pod.assert_called_once()

    def test_modal_provider_label_limit_enforced_with_ownership_tags(
        self,
    ) -> None:
        eleven = {f"k{i}": f"v{i}" for i in range(11)}
        with self.assertRaises(ValueError):
            apply_provider_labels("modal", {}, eleven)

        # 8 caller labels + 4 system ownership/provenance tags = 12 > 10.
        eight = {f"k{i}": f"v{i}" for i in range(8)}
        cfg = apply_provider_labels("modal", {}, eight)
        with self.assertRaises(ValueError):
            apply_tenant_ownership(
                "modal",
                "org-real",
                cfg,
                sandbox_id="sbx-1",
                incarnation_id="inc-1",
                provenance_tag="prov-1",
            )

    def test_apply_provider_labels_and_ownership_always_preserve_ownership(
        self,
    ) -> None:
        for backend, opt_key in (
            ("daytona", "labels"),
            ("kubernetes", "labels"),
            ("modal", "tags"),
            ("e2b", "metadata"),
        ):
            with self.subTest(backend=backend):
                # Even if a caller somehow bypassed validate_labels,
                # apply_tenant_ownership stamped last MUST win.
                cfg = apply_provider_labels(
                    backend,
                    {},
                    {
                        "run": "r1",
                        TENANT_ORG_LABEL: "spoof-org",
                        SANDBOX_ID_LABEL: "spoof-sbx",
                        INCARNATION_ID_LABEL: "spoof-inc",
                        PROVENANCE_LABEL: "spoof-prov",
                    },
                )
                cfg = apply_tenant_ownership(
                    backend,
                    "org-real",
                    cfg,
                    sandbox_id="sbx-real",
                    incarnation_id="inc-real",
                    provenance_tag="prov-real",
                )
                provider_map = cfg["backend_options"][opt_key]
                self.assertEqual(provider_map["run"], "r1")
                self.assertEqual(provider_map[TENANT_ORG_LABEL], "org-real")
                self.assertEqual(provider_map[SANDBOX_ID_LABEL], "sbx-real")
                self.assertEqual(provider_map[INCARNATION_ID_LABEL], "inc-real")
                self.assertEqual(provider_map[PROVENANCE_LABEL], "prov-real")

        # Tensorlake and local are no-ops for apply_provider_labels.
        self.assertEqual(
            apply_provider_labels("tensorlake", {}, {"run": "r1"}), {}
        )
        self.assertEqual(apply_provider_labels("local", {}, {"run": "r1"}), {})


class LongTimeoutTests(unittest.TestCase):
    """24-hour (86400s) timeout tests across Daytona, Modal, and Kubernetes."""

    def test_daytona_24h_timeout_sets_ttl_and_disables_idle_auto_stop(
        self,
    ) -> None:
        with mock.patch.dict(sys.modules, _fake_daytona_modules()):
            params = _build_params(
                SandboxConfig(
                    backend="daytona",
                    snapshot_id="snap-1",
                    timeout_secs=86400,
                    timeout_secs_explicit=True,
                ),
                create_token="tok-24h",
            )
        self.assertEqual(params.ttl_minutes, 1440)
        self.assertEqual(params.auto_stop_interval, 0)

    def test_daytona_explicit_auto_stop_interval_option_overrides_default_zero(
        self,
    ) -> None:
        with mock.patch.dict(sys.modules, _fake_daytona_modules()):
            params = _build_params(
                SandboxConfig(
                    backend="daytona",
                    snapshot_id="snap-1",
                    timeout_secs=86400,
                    timeout_secs_explicit=True,
                    backend_options={"auto_stop_interval": 30},
                ),
                create_token="tok-24h",
            )
        self.assertEqual(params.ttl_minutes, 1440)
        self.assertEqual(params.auto_stop_interval, 30)

    def test_daytona_non_explicit_timeout_uses_lifecycle_defaults(self) -> None:
        with mock.patch.dict(sys.modules, _fake_daytona_modules()):
            params = _build_params(
                SandboxConfig(
                    backend="daytona",
                    snapshot_id="snap-1",
                    timeout_secs=600,
                    timeout_secs_explicit=False,
                ),
                create_token="tok-default",
            )
        self.assertEqual(params.ttl_minutes, 1440)
        self.assertEqual(params.auto_stop_interval, 240)
        self.assertEqual(params.auto_delete_interval, 60)

    def test_daytona_explicit_timeout_preserves_zero_when_options_none(
        self,
    ) -> None:
        with mock.patch.dict(sys.modules, _fake_daytona_modules()):
            params = _build_params(
                SandboxConfig(
                    backend="daytona",
                    snapshot_id="snap-1",
                    timeout_secs=7200,
                    timeout_secs_explicit=True,
                    backend_options={
                        "auto_stop_interval": None,
                        "ttl_minutes": None,
                    },
                ),
                create_token="tok-2h-none",
            )
        self.assertEqual(params.ttl_minutes, 120)
        self.assertEqual(params.auto_stop_interval, 0)
        self.assertEqual(params.auto_delete_interval, 60)

    def test_modal_24h_timeout_sets_timeout_86400(self) -> None:
        modal = mock.MagicMock()
        modal.App.lookup.return_value = mock.sentinel.app
        modal.Sandbox.create.return_value = mock.MagicMock(object_id="sb-m24")
        client = object.__new__(ModalClient)
        client._modal = modal

        client.create(
            SandboxConfig(
                backend="modal",
                timeout_secs=86400,
                timeout_secs_explicit=True,
            )
        )
        _, kwargs = modal.Sandbox.create.call_args
        self.assertEqual(kwargs["timeout"], 86400)

    def test_kubernetes_24h_timeout_sets_active_deadline_86400(self) -> None:
        manifest = k8s_pod.pod_manifest(
            "sbx-24h",
            SandboxConfig(
                backend="kubernetes",
                timeout_secs=86400,
                timeout_secs_explicit=True,
            ),
            k8s_pod.parse_options({}),
            policy_name=None,
        )
        self.assertEqual(manifest["spec"]["activeDeadlineSeconds"], 86400)


@unittest.skipIf(TestClient is None, "server extra is not installed")
class ControlPlaneTL1109APITests(unittest.TestCase):
    """End-to-end Control Plane HTTP tests for docker, labels, and 24h timeouts."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.store = SQLiteStore(
            Path(self.temp_dir.name) / "cp.db", key_pepper="cp-pepper"
        )
        self.factory = _FakeRuntimeFactory()
        self.service = SandboxService(
            self.store,
            sandbox_factory=self.factory,
            allowed_backends={
                "daytona",
                "kubernetes",
                "modal",
                "e2b",
                "tensorlake",
            },
            provenance_key="test-provenance-key",
            resource_sampling_interval_secs=0,
        )
        self.org, key = self.service.bootstrap_organization("Acme")
        self.headers = {"Authorization": f"Bearer {key.secret}"}
        self.client = TestClient(create_app(self.service))

    def tearDown(self) -> None:
        self.client.close()
        self.service.close()
        self.temp_dir.cleanup()

    def test_post_sandboxes_with_docker_true_routes_away_from_modal(
        self,
    ) -> None:
        resp = self.client.post(
            "/v1/sandboxes",
            json={
                "backend": "auto",
                "docker": True,
                "placement": {
                    "strategy": "preference",
                    "preferred_backends": ["modal", "daytona"],
                },
            },
            headers=self.headers,
        )
        self.assertEqual(resp.status_code, 201, resp.text)
        body = resp.json()
        self.assertEqual(body["backend"], "daytona")
        self.assertTrue(self.factory.created[-1].config.get("docker"))

        rejected = self.client.post(
            "/v1/sandboxes",
            json={
                "backend": "auto",
                "docker": True,
                "placement": {
                    "excluded_backends": ["daytona", "kubernetes"],
                },
            },
            headers=self.headers,
        )
        self.assertEqual(rejected.status_code, 422, rejected.text)
        detail = rejected.json()["detail"]
        self.assertEqual(detail["code"], "no_eligible_backend")
        self.assertEqual(
            detail["rejected"]["modal"], "missing_capability:docker"
        )

    def test_post_sandboxes_forwards_labels_and_stamps_ownership_last(
        self,
    ) -> None:
        for backend, opt_key in (
            ("daytona", "labels"),
            ("kubernetes", "labels"),
            ("modal", "tags"),
            ("e2b", "metadata"),
        ):
            with self.subTest(backend=backend):
                resp = self.client.post(
                    "/v1/sandboxes",
                    json={"backend": backend, "labels": {"run": "r1"}},
                    headers=self.headers,
                )
                self.assertEqual(resp.status_code, 201, resp.text)
                created = resp.json()
                self.assertEqual(created["labels"], {"run": "r1"})
                runtime = self.factory.created[-1]
                provider_labels = runtime.config["backend_options"][opt_key]
                self.assertEqual(provider_labels["run"], "r1")
                self.assertEqual(
                    provider_labels[TENANT_ORG_LABEL], self.org["id"]
                )
                self.assertEqual(
                    provider_labels[SANDBOX_ID_LABEL], created["id"]
                )
                self.assertIn(PROVENANCE_LABEL, provider_labels)

    def test_post_sandboxes_rejects_reserved_label_spoofing(self) -> None:
        for key in (
            "bespokelabs.sandbox/organization-id",
            "bespokelabs.sandbox/provenance",
            "bespokelabs.ai/organization-id",
            "organization_id",
        ):
            with self.subTest(key=key):
                resp = self.client.post(
                    "/v1/sandboxes",
                    json={"backend": "daytona", "labels": {key: "evil"}},
                    headers=self.headers,
                )
                self.assertEqual(resp.status_code, 422, resp.text)
        self.assertEqual(self.factory.created, [])

    def test_legacy_reserved_labels_can_still_be_listed_and_terminated(
        self,
    ) -> None:
        # Simulate a legacy sandbox record stored before reserved-key fencing.
        record, _ = self.store.claim_sandbox_creation(
            self.org["id"],
            "daytona",
            {},
            idempotency_key=None,
            request_payload={"backend": "daytona"},
            timestamp="2026-01-01T00:00:00+00:00",
            hourly_rate_usd=0,
            pricing_source="test",
            creator_api_key_id=None,
            enforce_policy=False,
            labels={"organization_id": "legacy"},
        )
        self.store.complete_sandbox_creation(
            record.id,
            status="running",
            provider_resource_id="daytona-legacy-1",
            provider_uid=None,
            timestamp="2026-01-01T00:00:01+00:00",
            hourly_rate_usd=None,
        )
        self.service._runtimes[record.id] = _FakeSandboxRuntime("daytona")

        listed = self.client.get(
            "/v1/sandboxes?label=organization_id:legacy", headers=self.headers
        )
        self.assertEqual(listed.status_code, 200, listed.text)
        self.assertEqual([item["id"] for item in listed.json()], [record.id])

        terminated = self.client.post(
            "/v1/sandboxes/terminate",
            json={"labels": {"organization_id": "legacy"}},
            headers=self.headers,
        )
        self.assertEqual(terminated.status_code, 200, terminated.text)
        self.assertEqual(
            [
                {k: v for k, v in item.items() if k != "cost"}
                for item in terminated.json()["items"]
            ],
            [
                {
                    "id": record.id,
                    "outcome": "terminated",
                    "status": "destroyed",
                }
            ],
        )

    def test_post_sandboxes_accepts_24h_timeout(self) -> None:
        resp = self.client.post(
            "/v1/sandboxes",
            json={"backend": "daytona", "timeout_secs": 86400},
            headers=self.headers,
        )
        self.assertEqual(resp.status_code, 201, resp.text)
        captured_kwargs = self.factory.created[-1].config
        self.assertEqual(captured_kwargs["timeout_secs"], 86400)

        captured_configs: list[SandboxConfig] = []

        class _CaptureDaytonaClient:
            capabilities = DaytonaClient.capabilities

            def create(self, config: SandboxConfig) -> mock.MagicMock:
                captured_configs.append(config)
                return mock.MagicMock()

        with Sandbox(
            "daytona",
            **captured_kwargs,
            _backend_client=_CaptureDaytonaClient(),
        ):
            pass
        self.assertEqual(len(captured_configs), 1)
        self.assertTrue(captured_configs[0].timeout_secs_explicit)
        with mock.patch.dict(sys.modules, _fake_daytona_modules()):
            params = _build_params(captured_configs[0], create_token="tok-api")
        self.assertEqual(params.ttl_minutes, 1440)
        self.assertEqual(params.auto_stop_interval, 0)


if __name__ == "__main__":
    unittest.main()
