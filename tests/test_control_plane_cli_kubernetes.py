"""Tests for Kubernetes and provider-ops wiring in control_plane.cli."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from bespokelabs.sandbox.control_plane import cli
from bespokelabs.sandbox.control_plane.provider_ops import (
    DEFAULT_KUBERNETES_NAMESPACE,
    KubernetesReconciler,
    ProviderHealthCheck,
    ProviderTerminator,
)
from bespokelabs.sandbox.control_plane.service import ControlPlane


class ControlPlaneCliKubernetesTests(unittest.TestCase):
    """Verify CLI environment parsing and lazy provider-ops wiring."""

    def test_provider_settings_from_environment_captures_kubernetes_vars(
        self,
    ) -> None:
        settings = cli._provider_settings_from_environment(
            {
                "KUBECONFIG": "/etc/rancher/kubeconfig.yaml",
                "KUBERNETES_CONTEXT": "sandbox-cluster",
                "KUBERNETES_NAMESPACE": "privileged",
            }
        )
        self.assertEqual(
            settings["kubernetes"],
            {
                "KUBECONFIG": "/etc/rancher/kubeconfig.yaml",
                "KUBERNETES_CONTEXT": "sandbox-cluster",
                "KUBERNETES_NAMESPACE": "privileged",
            },
        )

        empty_settings = cli._provider_settings_from_environment({})
        self.assertEqual(
            empty_settings["kubernetes"],
            {
                "KUBECONFIG": "",
                "KUBERNETES_CONTEXT": "",
                "KUBERNETES_NAMESPACE": "",
            },
        )

    def test_provider_ops_for_backends_wires_kubernetes_lazily(self) -> None:
        saved_k8s = {
            name: mod
            for name, mod in list(sys.modules.items())
            if name == "kubernetes" or name.startswith("kubernetes.")
        }
        for name in saved_k8s:
            sys.modules.pop(name, None)
        try:
            kwargs = cli._provider_ops_for_backends(
                ["kubernetes", "local"],
                {"KUBERNETES_NAMESPACE": "privileged"},
            )
            self.assertNotIn("kubernetes", sys.modules)
            self.assertEqual(
                set(kwargs.keys()),
                {
                    "provider_health_checks",
                    "provider_reconcilers",
                    "provider_terminators",
                },
            )
            self.assertEqual(
                set(kwargs["provider_health_checks"].keys()), {"kubernetes"}
            )
            self.assertEqual(
                set(kwargs["provider_reconcilers"].keys()), {"kubernetes"}
            )
            self.assertEqual(
                set(kwargs["provider_terminators"].keys()), {"kubernetes"}
            )
            self.assertIsInstance(
                kwargs["provider_health_checks"]["kubernetes"],
                ProviderHealthCheck,
            )
            reconciler = kwargs["provider_reconcilers"]["kubernetes"]
            self.assertIsInstance(reconciler, KubernetesReconciler)
            self.assertEqual(reconciler._namespace, "privileged")
            self.assertIsInstance(
                kwargs["provider_terminators"]["kubernetes"],
                ProviderTerminator,
            )
        finally:
            sys.modules.update(saved_k8s)

    def test_provider_ops_for_backends_defaults_namespace_when_unset(
        self,
    ) -> None:
        kwargs = cli._provider_ops_for_backends(["kubernetes"], {})
        reconciler = kwargs["provider_reconcilers"]["kubernetes"]
        self.assertIsInstance(reconciler, KubernetesReconciler)
        self.assertEqual(reconciler._namespace, DEFAULT_KUBERNETES_NAMESPACE)

    def test_provider_ops_for_backends_returns_empty_for_local_only(
        self,
    ) -> None:
        self.assertEqual(cli._provider_ops_for_backends(["local"], {}), {})

    def test_cli_main_wires_kubernetes_provider_ops_into_control_plane(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "cli-k8s.db"
            captured: dict[str, object] = {}

            def fake_run(app, *, host, port):
                captured["app"] = app
                captured["host"] = host
                captured["port"] = port

            real_init = ControlPlane.__init__

            def spy_init(cp_self, *args, **kwargs):
                captured["kwargs"] = dict(kwargs)
                return real_init(cp_self, *args, **kwargs)

            env = {
                "BESPOKE_API_KEY_PEPPER": "test-pepper",
                "BESPOKE_CONTROL_PLANE_ADMIN_TOKEN": "test-admin",
                "BESPOKE_CONTROL_PLANE_DB": str(db_path),
                "BESPOKE_ALLOWED_BACKENDS": "kubernetes",
                "KUBERNETES_NAMESPACE": "privileged",
                "BESPOKE_SUPERVISION_INTERVAL_SECS": "0",
                "BESPOKE_RESOURCE_SAMPLING_INTERVAL_SECS": "0",
            }
            with (
                mock.patch.dict(cli.os.environ, env, clear=True),
                mock.patch("uvicorn.run", side_effect=fake_run),
                mock.patch.object(
                    ControlPlane,
                    "__init__",
                    autospec=True,
                    side_effect=spy_init,
                ),
            ):
                cli.main()

            cp_kwargs = captured["kwargs"]
            assert isinstance(cp_kwargs, dict)
            self.assertEqual(cp_kwargs["allowed_backends"], ["kubernetes"])
            self.assertEqual(
                cp_kwargs["provider_settings"]["kubernetes"][
                    "KUBERNETES_NAMESPACE"
                ],
                "privileged",
            )
            self.assertIn("kubernetes", cp_kwargs["provider_health_checks"])
            self.assertIn("kubernetes", cp_kwargs["provider_reconcilers"])
            self.assertIn("kubernetes", cp_kwargs["provider_terminators"])
            self.assertEqual(
                cp_kwargs["provider_reconcilers"]["kubernetes"]._namespace,
                "privileged",
            )


if __name__ == "__main__":
    unittest.main()
