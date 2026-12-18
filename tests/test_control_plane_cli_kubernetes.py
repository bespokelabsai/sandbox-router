"""Tests for Kubernetes and provider-ops wiring in control_plane.cli."""

from __future__ import annotations

import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from bespokelabs.sandbox.sandboxes import cli
from bespokelabs.sandbox.sandboxes.provider_ops import (
    DEFAULT_KUBERNETES_NAMESPACE,
    TENANT_ORG_LABEL,
    KubernetesReconciler,
    ProviderHealthCheck,
    ProviderTerminator,
    _default_kubernetes_client,
)
from bespokelabs.sandbox.sandboxes.service import SandboxService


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
            health_check = kwargs["provider_health_checks"]["kubernetes"]
            self.assertIsInstance(health_check, ProviderHealthCheck)
            self.assertEqual(health_check.backend, "kubernetes")
            reconciler = kwargs["provider_reconcilers"]["kubernetes"]
            self.assertIsInstance(reconciler, KubernetesReconciler)
            self.assertEqual(reconciler.backend, "kubernetes")
            self.assertEqual(reconciler._namespace, "privileged")
            terminator = kwargs["provider_terminators"]["kubernetes"]
            self.assertIsInstance(terminator, ProviderTerminator)
            self.assertEqual(terminator.backend, "kubernetes")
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

    def test_kubernetes_context_propagates_to_health_reconciler_and_terminator(
        self,
    ) -> None:
        load_calls: list[dict[str, object]] = []
        deleted_pods: list[tuple[str, str]] = []

        class _FakeCoreV1Api:

            def list_namespaced_pod(self, namespace: str, **kwargs: object):
                del namespace, kwargs
                return types.SimpleNamespace(items=[])

            def read_namespaced_pod(
                self, name: str, namespace: str, **kwargs: object
            ):
                del kwargs
                return types.SimpleNamespace(
                    metadata=types.SimpleNamespace(
                        name=name,
                        namespace=namespace,
                        uid="pod-uid-1",
                        labels={TENANT_ORG_LABEL: "org-1"},
                    ),
                    status=types.SimpleNamespace(phase="Running"),
                )

            def delete_namespaced_pod(
                self, name: str, namespace: str, **kwargs: object
            ):
                del kwargs
                deleted_pods.append((namespace, name))

        fake_client_mod = types.ModuleType("kubernetes.client")
        fake_client_mod.CoreV1Api = _FakeCoreV1Api  # type: ignore[attr-defined]

        fake_config_mod = types.ModuleType("kubernetes.config")

        def _fake_load_kube_config(
            *, config_file: str | None = None, context: str | None = None
        ) -> None:
            load_calls.append({"config_file": config_file, "context": context})

        fake_config_mod.load_kube_config = _fake_load_kube_config  # type: ignore[attr-defined]

        fake_k8s_pkg = types.ModuleType("kubernetes")
        fake_k8s_pkg.client = fake_client_mod  # type: ignore[attr-defined]
        fake_k8s_pkg.config = fake_config_mod  # type: ignore[attr-defined]

        fake_modules = {
            "kubernetes": fake_k8s_pkg,
            "kubernetes.client": fake_client_mod,
            "kubernetes.config": fake_config_mod,
        }

        kwargs = cli._provider_ops_for_backends(
            ["kubernetes"],
            {
                "KUBECONFIG": "/etc/kube/prod.yaml",
                "KUBERNETES_CONTEXT": "prod",
                "KUBERNETES_NAMESPACE": "privileged",
            },
        )
        health_check = kwargs["provider_health_checks"]["kubernetes"]
        reconciler = kwargs["provider_reconcilers"]["kubernetes"]
        terminator = kwargs["provider_terminators"]["kubernetes"]

        with (
            mock.patch.dict(sys.modules, fake_modules),
            mock.patch.dict(cli.os.environ, {}, clear=True),
        ):
            # Health check (including with empty settings dict)
            result = health_check({"KUBERNETES_CONTEXT": "", "KUBECONFIG": ""})
            self.assertTrue(result)
            # Reconciler (0-arg client factory)
            self.assertEqual(reconciler.list_resources("org-1"), [])
            # Terminator (0-arg client factory)
            terminator("org-1", "pod-1")
            # Direct _default_kubernetes_client with KUBERNETES_CONTEXT key
            _default_kubernetes_client({"KUBERNETES_CONTEXT": "prod"})

        self.assertEqual(deleted_pods, [("privileged", "pod-1")])
        self.assertEqual(len(load_calls), 4)
        self.assertEqual(
            load_calls[:3],
            [
                {"config_file": "/etc/kube/prod.yaml", "context": "prod"},
                {"config_file": "/etc/kube/prod.yaml", "context": "prod"},
                {"config_file": "/etc/kube/prod.yaml", "context": "prod"},
            ],
        )
        self.assertEqual(
            load_calls[3], {"config_file": None, "context": "prod"}
        )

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

            real_init = SandboxService.__init__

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
                    SandboxService,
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

    def test_cli_help_and_version_exit_zero_without_env_vars(self) -> None:
        import io
        import os
        from contextlib import redirect_stdout

        import bespokelabs.sandbox as sandbox_pkg
        from bespokelabs.sandbox.sandboxes import cli

        self.assertIsInstance(sandbox_pkg.__version__, str)
        self.assertTrue(sandbox_pkg.__version__)

        buf = io.StringIO()
        with mock.patch.dict(os.environ, {}, clear=True), redirect_stdout(buf):
            with self.assertRaises(SystemExit) as caught:
                cli.main(["--help"])
        self.assertEqual(caught.exception.code, 0)
        help_text = buf.getvalue()
        self.assertIn("BESPOKE_API_KEY_PEPPER", help_text)
        self.assertIn("BESPOKE_ALLOWED_BACKENDS", help_text)

        vbuf = io.StringIO()
        with mock.patch.dict(os.environ, {}, clear=True), redirect_stdout(vbuf):
            with self.assertRaises(SystemExit) as vcaught:
                cli.main(["--version"])
        self.assertEqual(vcaught.exception.code, 0)
        self.assertIn(sandbox_pkg.__version__, vbuf.getvalue())

    def test_remote_job_error_includes_http_status_in_message(self) -> None:
        import io
        import urllib.error
        from email.message import Message

        from bespokelabs.sandbox import JobClient, RemoteJobError

        client = JobClient("https://jobs.example.test", "bsk_live_test")
        err_resp = urllib.error.HTTPError(
            "https://jobs.example.test/v1/jobs/hjob_1",
            403,
            "Forbidden",
            Message(),
            io.BytesIO(b'{"detail": "secret-internal-text"}'),
        )
        with mock.patch.object(client._opener, "open", side_effect=err_resp):
            with self.assertRaises(RemoteJobError) as caught:
                client.status("hjob_1")
        self.assertEqual(caught.exception.status_code, 403)
        self.assertIn("HTTP 403", str(caught.exception))
        self.assertNotIn("secret-internal-text", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
