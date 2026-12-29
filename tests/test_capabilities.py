"""Tests for BackendCapabilities, optional session protocols, resume config, and usage lock."""

from __future__ import annotations

import inspect
import threading
import unittest
from dataclasses import FrozenInstanceError
from types import SimpleNamespace
from unittest import mock

from bespokelabs.sandbox import (
    BackendCapabilities,
    NetworkPolicy,
    Sandbox,
    SandboxClient,
    SandboxSessionState,
    Usage,
)
from bespokelabs.sandbox.backends import BACKENDS
from bespokelabs.sandbox.backends.boxd import BoxdSession
from bespokelabs.sandbox.backends.daytona import DaytonaSession
from bespokelabs.sandbox.backends.docker import DockerSession
from bespokelabs.sandbox.backends.e2b import E2BSession
from bespokelabs.sandbox.backends.kubernetes import KubernetesSession
from bespokelabs.sandbox.backends.local import LocalSession
from bespokelabs.sandbox.backends.maritime import MaritimeSession
from bespokelabs.sandbox.backends.modal import ModalSession
from bespokelabs.sandbox.backends.monty import MontySession
from bespokelabs.sandbox.backends.novita import NovitaSession
from bespokelabs.sandbox.backends.phron import PhronSession
from bespokelabs.sandbox.backends.ray import RaySession
from bespokelabs.sandbox.backends.runpod import RunpodSession
from bespokelabs.sandbox.backends.safehouse import SafehouseSession
from bespokelabs.sandbox.backends.tensorlake import TensorlakeSession
from bespokelabs.sandbox.exceptions import FeatureNotSupportedError
from bespokelabs.sandbox.presets import SandboxPreset
from bespokelabs.sandbox.protocols import (
    SandboxBackendSession,
    SandboxNetworkBackend,
    SandboxPortBackend,
    SandboxSuspendBackend,
    get_backend_capabilities,
)
from bespokelabs.sandbox.types import SandboxConfig, SandboxResult

_SESSION_CLASSES = {
    "daytona": DaytonaSession,
    "tensorlake": TensorlakeSession,
    "modal": ModalSession,
    "e2b": E2BSession,
    "novita": NovitaSession,
    "phron": PhronSession,
    "docker": DockerSession,
    "local": LocalSession,
    "monty": MontySession,
    "ray": RaySession,
    "runpod": RunpodSession,
    "safehouse": SafehouseSession,
    "boxd": BoxdSession,
    "maritime": MaritimeSession,
    "kubernetes": KubernetesSession,
}


class BackendCapabilitiesContractTests(unittest.TestCase):

    def test_capabilities_is_frozen_and_normalizes_sets(self) -> None:
        caps = BackendCapabilities(
            dockerfile=True,
            network_modes={"public", "none"},  # type: ignore[arg-type]
            network_option_keys=["net"],  # type: ignore[arg-type]
            snapshot_kinds=("filesystem",),  # type: ignore[arg-type]
        )
        self.assertEqual(caps.network_modes, frozenset({"public", "none"}))
        self.assertEqual(caps.network_option_keys, frozenset({"net"}))
        self.assertEqual(caps.snapshot_kinds, frozenset({"filesystem"}))
        self.assertIsInstance(hash(caps), int)
        with self.assertRaises(FrozenInstanceError):
            caps.dockerfile = False  # type: ignore[misc]

    def test_every_builtin_backend_declares_capabilities(self) -> None:
        for name, client_cls in BACKENDS.items():
            with self.subTest(backend=name):
                caps = getattr(client_cls, "capabilities", None)
                self.assertIsInstance(caps, BackendCapabilities)
                self.assertIs(get_backend_capabilities(client_cls), caps)

    def test_capabilities_match_session_protocols(self) -> None:
        for name, session_cls in _SESSION_CLASSES.items():
            with self.subTest(backend=name):
                caps = get_backend_capabilities(BACKENDS[name])
                session = session_cls.__new__(session_cls)
                self.assertEqual(
                    caps.expose_port,
                    isinstance(session, SandboxPortBackend),
                )
                self.assertEqual(
                    caps.suspend_wake,
                    isinstance(session, SandboxSuspendBackend),
                )

    def test_key_backend_capability_values(self) -> None:
        self.assertFalse(get_backend_capabilities(BACKENDS["monty"]).commands)
        self.assertFalse(get_backend_capabilities(BACKENDS["monty"]).cpu_limits)
        self.assertFalse(
            get_backend_capabilities(BACKENDS["monty"]).directory_transfer
        )
        self.assertFalse(
            get_backend_capabilities(BACKENDS["gcp_batch"]).sessions
        )
        self.assertEqual(
            get_backend_capabilities(BACKENDS["tensorlake"]).snapshot_kinds,
            frozenset({"filesystem", "memory"}),
        )
        self.assertTrue(
            get_backend_capabilities(BACKENDS["tensorlake"]).suspend_wake
        )
        for name in ("docker", "daytona", "modal", "tensorlake", "kubernetes"):
            self.assertTrue(
                get_backend_capabilities(BACKENDS[name]).image_based, name
            )
        for name in (
            "docker",
            "modal",
            "daytona",
            "e2b",
            "runpod",
            "tensorlake",
            "boxd",
        ):
            self.assertTrue(
                get_backend_capabilities(BACKENDS[name]).resource_usage, name
            )

    def test_legacy_fallback_for_third_party_backends(self) -> None:
        class LegacyBackend:
            supports_commands = False
            supports_cpu_limits = False
            supports_dockerfile = True
            supports_sessions = False
            supports_directory_transfer = False
            network_modes = {"none"}
            network_option_keys = {"net_mode"}
            snapshot_kinds = {"filesystem"}

        caps = get_backend_capabilities(LegacyBackend)
        self.assertFalse(caps.commands)
        self.assertFalse(caps.cpu_limits)
        self.assertTrue(caps.dockerfile)
        self.assertFalse(caps.sessions)
        self.assertFalse(caps.directory_transfer)
        self.assertEqual(caps.network_modes, frozenset({"none"}))
        self.assertEqual(caps.network_option_keys, frozenset({"net_mode"}))
        self.assertEqual(caps.snapshot_kinds, frozenset({"filesystem"}))


class CapabilityProtocolsTests(unittest.TestCase):

    def test_snapshot_protocol_accepts_kind_default_filesystem(self) -> None:
        sig = inspect.signature(SandboxBackendSession.snapshot)
        self.assertIn("kind", sig.parameters)
        self.assertEqual(sig.parameters["kind"].default, "filesystem")

    def test_optional_session_protocols_enforced_by_sandbox(self) -> None:
        class MinimalSession:
            provider_resource_id = None

            def destroy(self) -> None:
                pass

        sb = Sandbox._from_session(
            "local", MinimalSession(), SandboxConfig(backend="local")
        )
        self.assertNotIsInstance(sb._session, SandboxPortBackend)
        self.assertNotIsInstance(sb._session, SandboxNetworkBackend)
        self.assertNotIsInstance(sb._session, SandboxSuspendBackend)

        with self.assertRaises(FeatureNotSupportedError):
            sb.expose_port(8080)
        with self.assertRaises(FeatureNotSupportedError):
            sb.set_network(NetworkPolicy(mode="none"))
        with self.assertRaises(FeatureNotSupportedError):
            sb.suspend()
        with self.assertRaises(FeatureNotSupportedError):
            sb.wake()


class SandboxCapabilityDrivenBehaviorTests(unittest.TestCase):

    def test_resource_usage_uses_capabilities_not_backend_name(self) -> None:
        session = mock.MagicMock()
        session.execute_command.return_value = SandboxResult(
            stdout='{"memory_bytes": 1024}', exit_code=0
        )

        class CustomClient:
            capabilities = BackendCapabilities(resource_usage=True)

            def create(self, config: SandboxConfig):
                return session

        with Sandbox("local", _backend_client=CustomClient()) as sb:
            self.assertEqual(sb.resource_usage(), {"memory_bytes": 1024})
            self.assertTrue(sb.capabilities.resource_usage)

    def test_preset_image_uses_capabilities_image_based(self) -> None:
        session = mock.MagicMock()
        session.execute_command.return_value = SandboxResult(exit_code=0)

        class ImageClient:
            capabilities = BackendCapabilities(image_based=True)

            def create(self, config: SandboxConfig):
                return session

        preset = SandboxPreset(
            name="custom",
            description="custom",
            image="example/img:1",
            setup_commands=["echo should-not-run"],
        )
        with Sandbox("local", preset=preset, _backend_client=ImageClient()):
            pass
        session.execute_command.assert_not_called()

    def test_sandbox_client_exposes_capabilities(self) -> None:
        client = SandboxClient("local")
        self.assertEqual(client.capabilities, BACKENDS["local"].capabilities)


class ResumeConfigMetadataTests(unittest.TestCase):

    def test_resume_preserves_config_metadata_through_json(self) -> None:
        with Sandbox("local", memory_mb=8192, timeout_secs=123) as sb:
            raw = sb.session_state().to_json()
            restored_state = SandboxSessionState.from_json(raw)
            resumed = Sandbox.resume(restored_state)
            try:
                self.assertEqual(resumed._config.memory_mb, 8192)
                self.assertEqual(resumed._config.timeout_secs, 123)
            finally:
                resumed.destroy()

    def test_resume_uses_session_config_when_provided(self) -> None:
        custom_cfg = SandboxConfig(
            backend="local", cpu=8.0, memory_mb=16384, gpu="H100"
        )
        fake_session = SimpleNamespace(
            config=custom_cfg,
            destroy=lambda: None,
        )

        class FakeClient:
            capabilities = BackendCapabilities()

            def resume(self, data: dict):
                return fake_session

        state = SandboxSessionState(backend="local", data={"id": "1"})
        sb = Sandbox._resume_with("local", FakeClient(), state)
        self.assertEqual(sb._config.cpu, 8.0)
        self.assertEqual(sb._config.memory_mb, 16384)
        self.assertEqual(sb._config.gpu, "H100")


class UsageLockTests(unittest.TestCase):

    def test_concurrent_run_agent_usage_updates_are_synchronized(self) -> None:
        import time

        payload = (
            '{"result": "ok", "total_cost_usd": 0.01, '
            '"usage": {"input_tokens": 10, "output_tokens": 5}}'
        )
        worker_count = 8
        barrier = threading.Barrier(worker_count)

        def _exec(cmd: str, args: list[str]) -> SandboxResult:
            barrier.wait(timeout=5)
            return SandboxResult(stdout=payload, exit_code=0)

        session = SimpleNamespace(
            execute_command=_exec,
            destroy=lambda: None,
        )
        sb = Sandbox._from_session(
            "local", session, SandboxConfig(backend="local")
        )
        self.assertIsInstance(sb._usage_lock, type(threading.Lock()))

        class _SlowUsage(Usage):

            def __add__(self, other: Usage) -> _SlowUsage:
                time.sleep(0.005)
                merged = super().__add__(other)
                return _SlowUsage(
                    input_tokens=merged.input_tokens,
                    output_tokens=merged.output_tokens,
                    cache_read_tokens=merged.cache_read_tokens,
                    cache_creation_tokens=merged.cache_creation_tokens,
                    llm_cost_usd=merged.llm_cost_usd,
                    compute_cost_usd=merged.compute_cost_usd,
                )

        sb._usage = _SlowUsage()

        threads = [
            threading.Thread(target=sb.run_agent, args=("hi",))
            for _ in range(worker_count)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(sb.usage.input_tokens, worker_count * 10)
        self.assertEqual(sb.usage.output_tokens, worker_count * 5)
        self.assertAlmostEqual(
            sb.usage.llm_cost_usd, worker_count * 0.01, places=6
        )
        self.assertIsInstance(sb.usage, Usage)


if __name__ == "__main__":
    unittest.main()
