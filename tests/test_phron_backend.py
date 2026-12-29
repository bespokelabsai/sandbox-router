"""Offline tests for the Phron backend; the ``e2b`` SDK is faked."""

import os
import sys
import unittest
from types import ModuleType, SimpleNamespace
from unittest.mock import MagicMock, patch

from bespokelabs.sandbox import Sandbox
from bespokelabs.sandbox.backends.phron import PhronClient, PhronSession
from bespokelabs.sandbox.exceptions import (
    FeatureNotSupportedError,
    SandboxAuthenticationError,
    SandboxConfigurationError,
    SandboxNotFoundError,
    SandboxPathNotFoundError,
)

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
            timeout=300, cpu_count=1, memory_mb=2048, **_CONNECTION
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

    def test_oversized_request_is_rejected(self):
        with self.assertRaises(SandboxConfigurationError):
            Sandbox("phron", cpu=16)
        self.sdk.create.assert_not_called()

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
        self.native.pause.assert_called_once_with()
        self.native.connect.assert_called_once_with(timeout=900)
        session = PhronSession(sandbox=self.native)
        session.destroy()
        session.destroy()
        self.native.kill.assert_called_once_with()

    def test_resume(self):
        client = PhronClient()
        client.resume({"sandbox_id": "sbx123", "timeout_secs": 900})
        self.sdk.connect.assert_called_once_with(
            "sbx123", timeout=900, **_CONNECTION
        )
        with self.assertRaises(SandboxConfigurationError):
            client.resume({"sandbox_id": "evil.example.com/x"})


if __name__ == "__main__":
    unittest.main()
