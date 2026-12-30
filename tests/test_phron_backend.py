"""Offline tests for the Phron backend; the ``e2b`` SDK is faked."""

import json
import os
import sys
import tempfile
import unittest
from decimal import Decimal
from importlib.metadata import PackageNotFoundError
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import MagicMock, patch

import httpx

from bespokelabs.sandbox import Sandbox, pricing
from bespokelabs.sandbox.authority.approvals import (
    ApprovalLimitError,
    CreateApproval,
    CreateApprovalLimits,
    shape_within_limits,
)
from bespokelabs.sandbox.backends.phron import PhronClient, PhronSession
from bespokelabs.sandbox.common.cost_tracking import resolve_shape_pricing
from bespokelabs.sandbox.exceptions import (
    BackendNotInstalledError,
    CapabilityNotSupportedError,
    ErrorOutcome,
    FeatureNotSupportedError,
    SandboxAuthenticationError,
    SandboxCapacityError,
    SandboxConfigurationError,
    SandboxConnectionError,
    SandboxCreationError,
    SandboxError,
    SandboxNotFoundError,
    SandboxPathNotFoundError,
    SandboxRateLimitError,
)
from bespokelabs.sandbox.sandboxes.cli import (
    _provider_settings_from_environment,
)
from bespokelabs.sandbox.sandboxes.metrics import normalize_placement_reason
from bespokelabs.sandbox.sandboxes.provider_ops import apply_provider_labels
from bespokelabs.sandbox.sandboxes.router import (
    BackendRouter,
    PlacementRequest,
    default_backend_profiles,
    is_retryable_placement_error,
)
from bespokelabs.sandbox.sandboxes.service import SandboxService
from bespokelabs.sandbox.sandboxes.store import SQLiteStore

_CONNECTION = {
    "api_key": "phron-key",
    "domain": "phronsandbox.com",
    "api_url": "https://api.phronsandbox.com",
    "debug": False,
}


class CommandExitException(Exception):
    stdout = "out"
    stderr = "err"
    exit_code = 3


class FileNotFoundException(Exception):
    pass


class SandboxNotFoundException(Exception):
    pass


class RateLimitException(Exception):
    pass


class PhronBackendTests(unittest.TestCase):

    def setUp(self):
        self.sdk = MagicMock()
        self.native = self.sdk.create.return_value
        self.native.sandbox_id = "sbx123"
        self.native.commands.run.return_value = SimpleNamespace(
            stdout="hi\n", stderr="", exit_code=0
        )
        module = ModuleType("e2b")
        module.Sandbox = self.sdk
        version = patch(
            "bespokelabs.sandbox.backends.phron.version", return_value="2.68.1"
        )
        self.version = version.start()
        self.addCleanup(version.stop)
        for patcher in (
            patch.dict(sys.modules, {"e2b": module}),
            patch.dict(
                os.environ,
                {"PHRON_API_KEY": "phron-key", "E2B_API_KEY": "other-key"},
                clear=True,
            ),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_create_passes_phron_connection_and_rounded_size(self):
        Sandbox("phron", timeout_secs=300)
        self.sdk.create.assert_called_once_with(
            timeout=300,
            cpu_count=1,
            memory_mb=2048,
            retries=0,
            **_CONNECTION,
        )

    def test_sizes_round_up(self):
        for cpu, memory_mb, expected in (
            (2, 4096, (2, 4096)),
            (3, 1024, (4, 8192)),
            (1, 6144, (2, 6144)),
            (4, 9000, (4, 12288)),
            (8, 32768, (8, 32768)),
        ):
            with self.subTest(cpu=cpu, memory_mb=memory_mb):
                self.sdk.create.reset_mock()
                Sandbox("phron", cpu=cpu, memory_mb=memory_mb)
                kwargs = self.sdk.create.call_args.kwargs
                self.assertEqual(
                    (kwargs["cpu_count"], kwargs["memory_mb"]), expected
                )

    def test_lifecycle_calls_keep_the_callers_retry_count(self):
        self.native.connect.return_value.sandbox_id = "sbx123"
        sandbox = Sandbox("phron", backend_options={"retries": 0})
        self.assertEqual(self.sdk.create.call_args.kwargs["retries"], 0)
        sandbox.suspend()
        self.native.pause.assert_called_once_with(retries=0)
        sandbox.wake()
        self.assertEqual(self.native.connect.call_args.kwargs["retries"], 0)
        state = sandbox.session_state()
        self.assertEqual(state.data["retries"], 0)
        sandbox.destroy()
        self.native.connect.return_value.kill.assert_called_once_with(retries=0)
        resumed = PhronClient().resume(state.data)
        self.assertEqual(self.sdk.connect.call_args.kwargs["retries"], 0)
        resumed.destroy()
        self.sdk.connect.return_value.kill.assert_called_once_with(retries=0)

    def test_create_is_sent_once_whatever_the_callers_retry_count(self):
        Sandbox("phron", backend_options={"retries": 5})
        self.assertEqual(self.sdk.create.call_args.kwargs["retries"], 0)

    def test_oversized_request_is_rejected(self):
        for template, cpu, memory_mb in (
            (None, 32, 1024),
            ("computer", 16, 1024),
            ("computer", 1, 40000),
            ("computer@cpu=performance", 24, 100000),
        ):
            with self.subTest(template=template, cpu=cpu, memory_mb=memory_mb):
                with self.assertRaises(SandboxConfigurationError):
                    Sandbox(
                        "phron",
                        template=template,
                        cpu=cpu,
                        memory_mb=memory_mb,
                    )
        self.sdk.create.assert_not_called()

    def test_each_type_has_its_own_sizes(self):
        performance = "computer@cpu=performance"
        for template, cpu, memory_mb, expected in (
            (None, 16, 1024, (16, 32768)),
            ("base", 24, 98304, (24, 98304)),
            ("computer", 1, 5000, (2, 6144)),
            ("computer", 8, 32768, (8, 32768)),
            (performance, 1, 5000, (1, 6144)),
            (performance + ",disk=40", 2, 12288, (2, 12288)),
            (performance, 16, 98304, (16, 98304)),
            (performance, 24, 98304, (24, 98304)),
        ):
            with self.subTest(template=template, cpu=cpu, memory_mb=memory_mb):
                self.sdk.create.reset_mock()
                Sandbox(
                    "phron", template=template, cpu=cpu, memory_mb=memory_mb
                )
                kwargs = self.sdk.create.call_args.kwargs
                self.assertEqual(
                    (kwargs["cpu_count"], kwargs["memory_mb"]), expected
                )
                self.assertEqual(kwargs.get("template"), template)

    def test_template_in_backend_options_decides_the_size(self):
        Sandbox(
            "phron",
            memory_mb=6144,
            backend_options={"template": "computer@cpu=performance"},
        )
        kwargs = self.sdk.create.call_args.kwargs
        self.assertEqual((kwargs["cpu_count"], kwargs["memory_mb"]), (1, 6144))

    def test_devbox_prices(self):
        performance = "computer@cpu=performance"
        for template, cpu, ram_gib, disk_gib, expected in (
            (None, 2, 4, None, "0.0058"),
            ("computer", 2, 4, None, "0.011"),
            ("computer", 2, 4, 20, "0.011"),
            ("computer", 2, 4, 30, "0.01196"),
            (performance, 2, 4, None, "0.0152"),
            (performance, 16, 96, None, "0.32"),
        ):
            with self.subTest(template=template, cpu=cpu, disk_gib=disk_gib):
                self.assertEqual(
                    pricing.cost_per_hour_usd(
                        "phron",
                        vcpu=cpu,
                        ram_gib=ram_gib,
                        disk_gib=disk_gib,
                        template=template,
                    ),
                    Decimal(expected),
                )

    def test_control_plane_estimates_use_the_type(self):
        template = "computer@cpu=performance"
        config = {"cpu": 2, "memory_mb": 4096, "template": template}
        self.assertEqual(
            SandboxService._estimate_hourly_rate("phron", config),
            Decimal("0.0152"),
        )
        self.assertEqual(
            default_backend_profiles()["phron"].estimate_hourly_rate(
                cpu=2, memory_mb=4096, template=template
            ),
            Decimal("0.0152"),
        )
        shape = resolve_shape_pricing("phron", config)
        self.assertEqual(shape.hourly_rate_usd, Decimal("0.0152"))
        self.assertIn("devbox_performance", shape.basis)

    def test_placement_and_approval_limits_use_the_type(self):
        template = "computer@cpu=performance"
        router = BackendRouter()
        request = PlacementRequest(cpu=1, memory_mb=6144, template=template)
        with patch.object(router, "_rank", wraps=router._rank) as rank:
            router.select(request, allowed_backends=("phron",))
        rates = {c.backend: rate for c, _, rate in rank.call_args.args[0]}
        self.assertEqual(rates["phron"], Decimal("0.02"))
        approval = CreateApprovalLimits(max_cpu=1, max_memory_mb=6144)
        self.assertTrue(
            shape_within_limits(approval, "phron", 1, 6144, template)
        )
        self.assertFalse(shape_within_limits(approval, "phron", 1, 6144))

    def test_template_disk_and_domain_override(self):
        os.environ["PHRON_DOMAIN"] = "sandbox.example.com"
        Sandbox("phron", template="computer")
        Sandbox("phron", disk_mb=20000)
        first, second = [c.kwargs for c in self.sdk.create.call_args_list]
        self.assertEqual(first["template"], "computer")
        self.assertEqual(second["template"], "base@disk=20")
        self.assertEqual(second["api_url"], "https://api.sandbox.example.com")

    def test_missing_key_and_sandbox_url_override(self):
        os.environ["E2B_SANDBOX_URL"] = "https://elsewhere.example.com"
        with self.assertRaises(SandboxConfigurationError):
            Sandbox("phron")
        del os.environ["PHRON_API_KEY"]
        with self.assertRaises(SandboxAuthenticationError):
            Sandbox("phron")
        self.sdk.create.assert_not_called()

    def test_offline_network_is_rejected(self):
        with self.assertRaises(FeatureNotSupportedError):
            Sandbox("phron", allow_internet=False)
        self.sdk.create.assert_not_called()

    def test_env_vars_and_labels_are_set_at_create(self):
        sb = Sandbox(
            "phron",
            env_vars={"A": "1"},
            labels={"team": "evals"},
            workdir="/home/user",
        )
        kwargs = self.sdk.create.call_args.kwargs
        self.assertEqual(kwargs["envs"], {"A": "1"})
        self.assertEqual(kwargs["metadata"], {"team": "evals"})
        result = sb.execute_code("print('hi')")
        self.assertEqual(result.stdout, "hi\n")
        # The sandbox holds the variables; commands do not send them again.
        self.native.commands.run.assert_called_with(
            "python3 -c 'print('\"'\"'hi'\"'\"')'",
            timeout=600,
            cwd="/home/user",
        )
        self.assertNotIn("env_vars", sb.session_state().data)

    def test_backend_option_metadata_merges_over_labels(self):
        Sandbox(
            "phron",
            labels={"team": "evals", "run": "1"},
            backend_options={"metadata": {"run": "2"}},
        )
        self.assertEqual(
            self.sdk.create.call_args.kwargs["metadata"],
            {"team": "evals", "run": "2"},
        )

    def test_non_zero_exit_is_a_result(self):
        self.native.commands.run.side_effect = CommandExitException()
        result = Sandbox("phron").execute_command("false")
        self.assertEqual((result.exit_code, result.stderr), (3, "err"))

    def test_files_and_port(self):
        self.native.files.list.return_value = [
            SimpleNamespace(
                path="/tmp/d", type=SimpleNamespace(value="dir"), size=0
            )
        ]
        self.native.files.read.return_value = bytearray(b"\x00\xff")
        self.native.get_host.return_value = "8080-sbx123.phronsandbox.com"
        self.native.traffic_access_token = "traffic"
        sb = Sandbox("phron")
        self.assertTrue(sb.list_files("/tmp")[0].is_dir)
        self.assertEqual(sb.read_file("/tmp/f"), b"\x00\xff")
        exposed = sb.expose_port(8080)
        self.assertEqual(exposed.url, "https://8080-sbx123.phronsandbox.com")
        self.assertEqual(
            exposed.headers, {"e2b-traffic-access-token": "traffic"}
        )

    def test_errors_are_classified_as_phron(self):
        session = PhronSession(sandbox=self.native)
        for raised, expected in (
            (FileNotFoundException("no file"), SandboxPathNotFoundError),
            (SandboxNotFoundException("gone"), SandboxNotFoundError),
        ):
            self.native.files.read.side_effect = raised
            with self.assertRaises(expected) as ctx:
                session.read_file("/x")
            self.assertEqual(ctx.exception.backend, "phron")

    def test_suspend_wake_and_destroy(self):
        sb = Sandbox("phron", timeout_secs=900)
        sb.suspend()
        sb.wake()
        self.native.pause.assert_called_once_with(retries=3)
        self.native.connect.assert_called_once_with(timeout=900, retries=3)
        session = PhronSession(sandbox=self.native)
        session.destroy()
        session.destroy()
        self.native.kill.assert_called_once_with(retries=3)

    def test_resume(self):
        client = PhronClient()
        client.resume({"sandbox_id": "sbx123", "timeout_secs": 900})
        self.sdk.connect.assert_called_once_with(
            "sbx123", timeout=900, **_CONNECTION
        )
        with self.assertRaises(SandboxConfigurationError):
            client.resume({"sandbox_id": "evil.example.com/x"})

    def test_explicit_image_is_rejected(self):
        with self.assertRaises(FeatureNotSupportedError):
            Sandbox("phron", image="python:3.12")
        self.sdk.create.assert_not_called()

    def test_preset_runs_setup_instead_of_its_image(self):
        Sandbox("phron", preset="claude-code")
        self.sdk.create.assert_called_once()
        self.native.commands.run.assert_called()

    def test_create_without_a_response_is_unknown(self):
        for raised in (
            httpx.ReadTimeout("timed out"),
            httpx.WriteTimeout("timed out"),
            httpx.RemoteProtocolError("connection reset"),
            httpx.WriteError("broken pipe"),
            ConnectionError("reset"),
        ):
            with self.subTest(raised=type(raised).__name__):
                self.sdk.create.side_effect = raised
                with self.assertRaises(SandboxCreationError) as ctx:
                    Sandbox("phron")
                self.assertIs(ctx.exception.outcome, ErrorOutcome.UNKNOWN)
                self.assertFalse(is_retryable_placement_error(ctx.exception))

    def test_create_that_never_connected_can_fail_over(self):
        for raised in (
            httpx.ConnectError("name not found"),
            httpx.ConnectTimeout("timed out"),
        ):
            with self.subTest(raised=type(raised).__name__):
                self.sdk.create.side_effect = raised
                with self.assertRaises(SandboxConnectionError) as ctx:
                    Sandbox("phron")
                self.assertIs(ctx.exception.outcome, ErrorOutcome.FAILED)
                self.assertTrue(is_retryable_placement_error(ctx.exception))

    def test_create_gateway_timeout_is_unknown(self):
        class GatewayError(Exception):

            def __init__(self, status: int) -> None:
                super().__init__(f"{status}: gateway")
                self.status_code = status

        for status in (502, 504):
            with self.subTest(status=status):
                self.sdk.create.side_effect = GatewayError(status)
                with self.assertRaises(SandboxCreationError) as ctx:
                    Sandbox("phron")
                self.assertIs(ctx.exception.outcome, ErrorOutcome.UNKNOWN)
                self.assertFalse(is_retryable_placement_error(ctx.exception))

    def test_create_other_gateway_status_is_not_unknown(self):
        class GatewayError(Exception):

            def __init__(self, status: int) -> None:
                super().__init__(f"{status}: refused")
                self.status_code = status

        self.sdk.create.side_effect = GatewayError(400)
        with self.assertRaises(SandboxError) as ctx:
            Sandbox("phron")
        self.assertIsNot(ctx.exception.outcome, ErrorOutcome.UNKNOWN)

    def test_create_with_an_unreadable_answer_is_unknown(self):
        # What the SDK raises for a body it does not expect.
        for raised in (
            json.JSONDecodeError("Expecting value", "<html>", 0),
            KeyError("code"),
            AttributeError("'list' object has no attribute 'items'"),
            Exception("Body of the request is None"),
        ):
            with self.subTest(raised=type(raised).__name__):
                self.sdk.create.side_effect = raised
                with self.assertRaises(SandboxCreationError) as ctx:
                    Sandbox("phron")
                self.assertIs(ctx.exception.outcome, ErrorOutcome.UNKNOWN)

    def test_create_refused_by_the_api_stays_retryable(self):
        self.sdk.create.side_effect = RateLimitException("429: slow down")
        with self.assertRaises(SandboxRateLimitError) as ctx:
            Sandbox("phron")
        self.assertIs(ctx.exception.outcome, ErrorOutcome.FAILED)
        self.assertTrue(is_retryable_placement_error(ctx.exception))

    def test_session_keeps_the_overridden_timeout(self):
        sb = Sandbox(
            "phron", timeout_secs=300, backend_options={"timeout": 3600}
        )
        self.assertEqual(sb.session_state().data["timeout_secs"], 3600)
        sb.suspend()
        sb.wake()
        self.native.connect.assert_called_once_with(timeout=3600, retries=3)

    def test_command_deadline_is_the_sandbox_lifetime(self):
        Sandbox("phron", timeout_secs=1800).execute_command("true")
        self.native.commands.run.assert_called_with("true", timeout=1800)
        PhronSession(sandbox=self.native).execute_command("true")
        self.native.commands.run.assert_called_with("true", timeout=600)

    def test_old_sdk_is_rejected(self):
        for installed in ("1.11.1", "2.66.0", "2.68.0"):
            with self.subTest(installed=installed):
                self.version.return_value = installed
                with self.assertRaises(BackendNotInstalledError):
                    PhronClient()
        for installed in ("2.68.1", "2.69.0rc1", "3.0"):
            self.version.return_value = installed
            PhronClient()
        self.version.side_effect = PackageNotFoundError("e2b")
        PhronClient()


def _approval(organization_id: str, **limits) -> CreateApproval:
    return CreateApproval(
        approval_id="apr-shape",
        organization_id=organization_id,
        resource_kind="sandbox",
        owner_ref=None,
        limits=CreateApprovalLimits(**limits),
    )


class _Runtime:
    capabilities = PhronClient.capabilities

    def __init__(self, backend: str) -> None:
        self.provider_resource_id = f"{backend}-1"

    def estimate_compute_cost(self, seconds: float) -> float:
        return 0.0

    def destroy(self) -> None:
        return None


class PhronControlPlaneTests(unittest.TestCase):

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.attempts = []
        self.configs = []
        self.failures = {}
        self.cp = SandboxService(
            store=SQLiteStore(
                Path(directory.name) / "cp.db", key_pepper="test-pepper"
            ),
            sandbox_factory=self._factory,
            allowed_backends=("phron", "e2b"),
            supervision_interval_secs=0,
            resource_sampling_interval_secs=0,
        )
        self.addCleanup(self.cp.close)
        _, key = self.cp.bootstrap_organization("acme")
        self.principal = self.cp.authenticate(key.secret, "sandboxes:create")

    def _factory(self, backend, **config):
        self.attempts.append(backend)
        self.configs.append(config)
        if backend in self.failures:
            raise self.failures[backend]
        return _Runtime(backend)

    def _create(self, config, *, first="phron", **kwargs):
        second = "e2b" if first == "phron" else "phron"
        return self.cp.create_sandbox(
            self.principal,
            None,
            config,
            placement={
                "preferred_backends": (first, second),
                "strategy": "preference",
            },
            **kwargs,
        )

    def test_approval_is_checked_against_the_provisioned_size(self):
        approval = _approval(self.principal.organization_id, max_memory_mb=1024)
        with self.assertRaises(ApprovalLimitError) as ctx:
            self.cp.create_sandbox(
                self.principal, "phron", {}, approval=approval
            )
        self.assertEqual(ctx.exception.code, "approval_memory_exceeded")
        self.assertIn("Provisioned memory (2048 MB)", str(ctx.exception))
        self.assertEqual(self.attempts, [])

    def test_approval_skips_candidates_that_round_past_it(self):
        approval = _approval(self.principal.organization_id, max_cpu=3)
        record = self._create({"cpu": 3.0}, approval=approval)
        self.assertEqual((record.backend, self.attempts), ("e2b", ["e2b"]))

    def test_approval_also_covers_fallbacks(self):
        self.failures["e2b"] = SandboxCapacityError(
            "out of capacity", backend="e2b", op="create"
        )
        approval = _approval(self.principal.organization_id, max_cpu=3)
        with self.assertRaises(SandboxCapacityError):
            self._create({"cpu": 3.0}, first="e2b", approval=approval)
        self.assertEqual(self.attempts, ["e2b"])

    def test_create_without_a_response_does_not_fail_over(self):
        self.failures["phron"] = SandboxCreationError(
            "no response",
            backend="phron",
            op="create",
            outcome=ErrorOutcome.UNKNOWN,
        )
        with self.assertRaises(SandboxCreationError):
            self._create({})
        self.assertEqual(self.attempts, ["phron"])

    def test_labels_become_metadata(self):
        self._create({}, labels={"team": "evals"})
        self.assertEqual(
            self.configs[0]["backend_options"]["metadata"], {"team": "evals"}
        )
        self.assertEqual(
            apply_provider_labels("phron", {}, {"a": "b"}),
            {"backend_options": {"metadata": {"a": "b"}}},
        )

    def test_suspend_is_not_offered(self):
        record = self._create({})
        with self.assertRaises(CapabilityNotSupportedError):
            self.cp.suspend_sandbox(self.principal, record.id)
        profile = default_backend_profiles()["phron"]
        self.assertFalse(profile.capabilities["suspend_wake"])
        self.assertFalse(profile.capabilities["suspend_resume"])
        self.assertTrue(PhronClient.capabilities.suspend_wake)


class PhronPlacementTests(unittest.TestCase):

    def test_placement_skips_what_phron_cannot_run(self):
        for request, reason in (
            (PlacementRequest(cpu=32), "shape_unsupported"),
            (PlacementRequest(memory_mb=100000), "shape_unsupported"),
            (PlacementRequest(requires_image=True), "missing_capability:image"),
        ):
            with self.subTest(reason=reason):
                decision = BackendRouter().select(
                    request, allowed_backends=("phron", "e2b")
                )
                self.assertEqual(decision.ordered_backends, ("e2b",))
                self.assertEqual(decision.rejected["phron"], reason)
                self.assertEqual(normalize_placement_reason(reason), reason)

    def test_estimates_price_the_provisioned_size(self):
        expected = Decimal("0.011600")  # 4 vCPUs and 8 GiB
        profile = default_backend_profiles()["phron"]
        self.assertEqual(
            profile.estimate_hourly_rate(cpu=3, memory_mb=1024), expected
        )
        self.assertEqual(
            pricing.cost_per_hour_usd("phron", vcpu=3, ram_gib=1.0), expected
        )

    def test_control_plane_reads_the_phron_key(self):
        settings = _provider_settings_from_environment({"PHRON_API_KEY": "k"})
        self.assertEqual(settings["phron"], {"PHRON_API_KEY": "k"})


if __name__ == "__main__":
    unittest.main()
