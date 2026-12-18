"""Offline tests for portable lifecycle/resource options and readiness waiting."""

from __future__ import annotations

import asyncio
import sys
import threading
import time
import types
import unittest
from typing import Any, Optional, Tuple, Union
from unittest import mock

from bespokelabs.sandbox import (
    AsyncSandbox,
    AsyncSandboxClient,
    ErrorOutcome,
    FeatureNotSupportedError,
    Sandbox,
    SandboxCapacityError,
    SandboxClient,
    SandboxConfig,
    SandboxConfigurationError,
    SandboxConnectionError,
    SandboxCreationError,
    SandboxExecutionError,
    SandboxNotFoundError,
    SandboxResult,
    SandboxTimeoutError,
)
from bespokelabs.sandbox.backends.daytona import DaytonaClient, _build_params
from bespokelabs.sandbox.backends.kubernetes import KubernetesClient
from bespokelabs.sandbox.backends.maritime import MaritimeClient
from bespokelabs.sandbox.backends.modal import (
    AsyncModalControl,
    ModalClient,
    ModalControl,
)
from bespokelabs.sandbox.backends.runpod import RunpodClient
from bespokelabs.sandbox.backends.tensorlake import TensorlakeClient


def _fake_daytona_modules() -> dict[str, types.ModuleType]:
    class _Params:

        def __init__(self, **kwargs: Any) -> None:
            self.kwargs = kwargs

    class _Resources:

        def __init__(self, **kwargs: Any) -> None:
            self.kwargs = kwargs

    daytona_mod = types.ModuleType("daytona")
    daytona_mod.CreateSandboxFromImageParams = _Params  # type: ignore[attr-defined]
    daytona_mod.CreateSandboxFromSnapshotParams = _Params  # type: ignore[attr-defined]

    common_mod = types.ModuleType("daytona.common")
    sandbox_mod = types.ModuleType("daytona.common.sandbox")
    sandbox_mod.Resources = _Resources  # type: ignore[attr-defined]
    return {
        "daytona": daytona_mod,
        "daytona.common": common_mod,
        "daytona.common.sandbox": sandbox_mod,
    }


def _make_modal_client() -> tuple[ModalClient, mock.MagicMock]:
    modal = mock.MagicMock()
    modal.App.lookup.return_value = mock.sentinel.app
    modal.Sandbox.create.return_value = mock.MagicMock(object_id="sb-modal-1")
    modal.Secret.from_dict.side_effect = lambda d: ("secret", dict(d))

    client = object.__new__(ModalClient)
    client._modal = modal
    return client, modal


class CapabilitiesTests(unittest.TestCase):

    def test_modal_capabilities(self) -> None:
        caps = ModalClient.capabilities
        self.assertEqual(caps.max_timeout_secs, 86400)
        self.assertIs(caps.disk, False)

    def test_disk_capable_backends(self) -> None:
        for cls in (
            DaytonaClient,
            TensorlakeClient,
            RunpodClient,
            KubernetesClient,
            MaritimeClient,
        ):
            with self.subTest(backend=cls.__name__):
                self.assertIs(cls.capabilities.disk, True)
                self.assertIsNone(cls.capabilities.max_timeout_secs)


class SandboxConfigValidationTests(unittest.TestCase):

    def test_rejects_invalid_idle_timeout_secs(self) -> None:
        for bad in (0, -10, -0.5, True, False, float("inf"), float("nan")):
            with self.subTest(bad=bad):
                with self.assertRaises(SandboxConfigurationError):
                    SandboxConfig(backend="modal", idle_timeout_secs=bad)  # type: ignore[arg-type]

    def test_rejects_invalid_delete_on_stop(self) -> None:
        with self.assertRaises(SandboxConfigurationError):
            SandboxConfig(backend="daytona", delete_on_stop="yes")  # type: ignore[arg-type]

    def test_rejects_invalid_cpu_limit(self) -> None:
        for bad in (0, -1, True, float("inf"), float("nan")):
            with self.subTest(bad=bad):
                with self.assertRaises(SandboxConfigurationError):
                    SandboxConfig(backend="modal", cpu_limit=bad)  # type: ignore[arg-type]

        with self.assertRaises(SandboxConfigurationError):
            SandboxConfig(backend="modal", cpu=4.0, cpu_limit=2.0)

    def test_rejects_invalid_memory_limit_mb(self) -> None:
        for bad in (0, -512, True, 2048.5):
            with self.subTest(bad=bad):
                with self.assertRaises(SandboxConfigurationError):
                    SandboxConfig(backend="modal", memory_limit_mb=bad)  # type: ignore[arg-type]

        with self.assertRaises(SandboxConfigurationError):
            SandboxConfig(backend="modal", memory_mb=4096, memory_limit_mb=2048)

    def test_rejects_invalid_gpu_exact(self) -> None:
        with self.assertRaises(SandboxConfigurationError):
            SandboxConfig(backend="modal", gpu_exact=1)  # type: ignore[arg-type]

    def test_rejects_invalid_ready_timeout_secs(self) -> None:
        for bad in (0, -1, True, float("inf"), float("nan")):
            with self.subTest(bad=bad):
                with self.assertRaises(SandboxConfigurationError):
                    Sandbox("local", ready_timeout_secs=bad)  # type: ignore[arg-type]


class DaytonaLifecycleMappingTests(unittest.TestCase):

    def _build(self, config: SandboxConfig) -> dict[str, Any]:
        with mock.patch.dict(sys.modules, _fake_daytona_modules()):
            params = _build_params(config, create_token="tok-1")
        return params.kwargs  # type: ignore[attr-defined]

    def test_idle_timeout_and_delete_on_stop(self) -> None:
        kwargs = self._build(
            SandboxConfig(
                backend="daytona",
                idle_timeout_secs=3600,
                delete_on_stop=True,
            )
        )
        self.assertEqual(kwargs["auto_stop_interval"], 60)
        self.assertIs(kwargs["ephemeral"], True)
        self.assertNotIn("auto_delete_interval", kwargs)
        self.assertEqual(kwargs["ttl_minutes"], 1440)

    def test_idle_timeout_rounds_up_to_whole_minutes(self) -> None:
        kwargs = self._build(
            SandboxConfig(backend="daytona", idle_timeout_secs=30)
        )
        self.assertEqual(kwargs["auto_stop_interval"], 1)

    def test_idle_timeout_overrides_explicit_timeout_secs_auto_stop_zero(
        self,
    ) -> None:
        kwargs = self._build(
            SandboxConfig(
                backend="daytona",
                timeout_secs=7200,
                timeout_secs_explicit=True,
                idle_timeout_secs=1800,
            )
        )
        self.assertEqual(kwargs["ttl_minutes"], 120)
        self.assertEqual(kwargs["auto_stop_interval"], 30)

    def test_backend_options_override_portable_lifecycle(self) -> None:
        kwargs = self._build(
            SandboxConfig(
                backend="daytona",
                idle_timeout_secs=3600,
                delete_on_stop=True,
                backend_options={"auto_stop_interval": 15, "ephemeral": False},
            )
        )
        self.assertEqual(kwargs["auto_stop_interval"], 15)
        self.assertIs(kwargs["ephemeral"], False)

    def test_auto_pause_interval_suppresses_derived_auto_stop(self) -> None:
        kwargs = self._build(
            SandboxConfig(
                backend="daytona",
                idle_timeout_secs=3600,
                backend_options={"auto_pause_interval": 30},
            )
        )
        self.assertEqual(kwargs["auto_pause_interval"], 30)
        self.assertNotIn("auto_stop_interval", kwargs)

    def test_auto_delete_interval_suppresses_derived_ephemeral(self) -> None:
        kwargs = self._build(
            SandboxConfig(
                backend="daytona",
                delete_on_stop=True,
                backend_options={"auto_delete_interval": 60},
            )
        )
        self.assertEqual(kwargs["auto_delete_interval"], 60)
        self.assertNotIn("ephemeral", kwargs)


class ModalLifecycleAndResourceMappingTests(unittest.TestCase):

    def test_full_resource_and_lifecycle_mapping(self) -> None:
        client, modal = _make_modal_client()
        client.create(
            SandboxConfig(
                backend="modal",
                cpu=3,
                cpu_limit=8,
                memory_mb=16384,
                memory_limit_mb=65536,
                gpu="H100",
                idle_timeout_secs=900,
                workdir="/workspace",
                timeout_secs=86400,
            )
        )
        _, kwargs = modal.Sandbox.create.call_args
        self.assertEqual(kwargs["cpu"], (3, 8))
        self.assertEqual(kwargs["memory"], (16384, 65536))
        self.assertEqual(kwargs["gpu"], "H100!")
        self.assertEqual(kwargs["idle_timeout"], 900)
        self.assertEqual(kwargs["workdir"], "/workspace")
        self.assertEqual(kwargs["timeout"], 86400)
        secret_tag, env = kwargs["secrets"][0]
        self.assertEqual(secret_tag, "secret")
        self.assertEqual(
            env,
            {
                "OMP_NUM_THREADS": "8",
                "OPENBLAS_NUM_THREADS": "8",
                "MKL_NUM_THREADS": "8",
                "NUMEXPR_NUM_THREADS": "8",
                "VECLIB_MAXIMUM_THREADS": "8",
            },
        )

    def test_caller_thread_env_var_wins(self) -> None:
        client, modal = _make_modal_client()
        client.create(
            SandboxConfig(
                backend="modal",
                cpu=2,
                cpu_limit=8,
                env_vars={"OMP_NUM_THREADS": "4", "CUSTOM": "1"},
            )
        )
        _, kwargs = modal.Sandbox.create.call_args
        _, env = kwargs["secrets"][0]
        self.assertEqual(env["OMP_NUM_THREADS"], "4")
        self.assertEqual(env["OPENBLAS_NUM_THREADS"], "8")
        self.assertEqual(env["CUSTOM"], "1")

    def test_no_thread_env_vars_when_cpu_limit_equals_cpu(self) -> None:
        client, modal = _make_modal_client()
        client.create(SandboxConfig(backend="modal", cpu=4, cpu_limit=4))
        _, kwargs = modal.Sandbox.create.call_args
        self.assertEqual(kwargs["cpu"], (4, 4))
        self.assertNotIn("secrets", kwargs)

    def test_gpu_exact_pinning_variants(self) -> None:
        cases = [
            ("H100", True, "H100!"),
            ("H100:2", True, "H100!:2"),
            ("H100!", True, "H100!"),
            ("H100!:4", True, "H100!:4"),
            ("A100", True, "A100-40GB"),
            ("A100:2", True, "A100-40GB:2"),
            ("A100-80GB", True, "A100-80GB"),
            ("A100-80GB:2", True, "A100-80GB:2"),
            ("L40S", True, "L40S"),
            ("any", True, "any"),
            ("H100", False, "H100"),
            ("H100:2", False, "H100:2"),
            ("A100", False, "A100"),
        ]
        for gpu, exact, expected in cases:
            with self.subTest(gpu=gpu, exact=exact):
                client, modal = _make_modal_client()
                client.create(
                    SandboxConfig(backend="modal", gpu=gpu, gpu_exact=exact)
                )
                _, kwargs = modal.Sandbox.create.call_args
                self.assertEqual(kwargs["gpu"], expected)

    def test_invalid_gpu_syntax_rejected(self) -> None:
        for bad in (
            "",
            " ",
            "H100:0",
            "H100:-1",
            "H100:abc",
            "H100:1:2",
            ":2",
            "H100!!",
            "H100:2!",
            "H100; ls",
            "any!",
            "any:2",
        ):
            with self.subTest(bad=bad):
                client, modal = _make_modal_client()
                with self.assertRaises(SandboxConfigurationError):
                    client.create(SandboxConfig(backend="modal", gpu=bad))
                modal.App.lookup.assert_not_called()

    def test_timeout_exceeding_max_rejected(self) -> None:
        client, modal = _make_modal_client()
        with self.assertRaises(SandboxConfigurationError):
            client.create(SandboxConfig(backend="modal", timeout_secs=90000))
        modal.App.lookup.assert_not_called()

    def test_disk_mb_rejected(self) -> None:
        client, modal = _make_modal_client()
        with self.assertRaises(SandboxConfigurationError):
            client.create(SandboxConfig(backend="modal", disk_mb=10240))
        modal.App.lookup.assert_not_called()

    def test_cpu_limit_and_memory_limit_gated_on_sdk_signature(self) -> None:
        client, modal = _make_modal_client()

        def legacy_create(
            app: Any = None,
            timeout: int = 600,
            cpu: Optional[float] = None,
            memory: Optional[int] = None,
        ) -> Any:
            return mock.MagicMock(object_id="sb-legacy")

        modal.Sandbox.create = legacy_create

        with self.assertRaises(FeatureNotSupportedError):
            client.create(SandboxConfig(backend="modal", cpu=2, cpu_limit=4))
        with self.assertRaises(FeatureNotSupportedError):
            client.create(
                SandboxConfig(
                    backend="modal", memory_mb=1024, memory_limit_mb=4096
                )
            )
        modal.App.lookup.assert_not_called()

        def modern_create(
            app: Any = None,
            timeout: int = 600,
            cpu: Optional[Union[float, Tuple[float, float]]] = None,
            memory: Optional[Union[int, Tuple[int, int]]] = None,
            secrets: Any = None,
        ) -> Any:
            return mock.MagicMock(object_id="sb-modern")

        modal.Sandbox.create = modern_create
        client.create(
            SandboxConfig(
                backend="modal",
                cpu=2,
                cpu_limit=4,
                memory_mb=1024,
                memory_limit_mb=4096,
            )
        )

    def test_idle_timeout_gated_on_sdk_signature(self) -> None:
        client, modal = _make_modal_client()

        def legacy_create(
            app: Any = None,
            timeout: int = 600,
            cpu: Optional[float] = None,
            memory: Optional[int] = None,
        ) -> Any:
            return mock.MagicMock(object_id="sb-legacy")

        modal.Sandbox.create = legacy_create
        with self.assertRaises(FeatureNotSupportedError):
            client.create(SandboxConfig(backend="modal", idle_timeout_secs=300))
        modal.App.lookup.assert_not_called()


class ModalWaitReadyTests(unittest.TestCase):

    def _control(self) -> AsyncModalControl:
        client, _ = _make_modal_client()
        return AsyncModalControl(client)

    def test_succeeds_after_retries(self) -> None:
        ctrl = self._control()
        calls = 0

        async def fake_exec(*args: Any, **kwargs: Any) -> SandboxResult:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise SandboxTimeoutError("booting", backend="modal")
            if calls == 2:
                raise SandboxConnectionError("not up", backend="modal")
            if calls == 3:
                return SandboxResult(exit_code=1)
            return SandboxResult(exit_code=0)

        ctrl.execute_command = fake_exec  # type: ignore[method-assign]
        ctrl.is_scheduled = mock.AsyncMock(return_value=True)  # type: ignore[method-assign]

        asyncio.run(
            ctrl.wait_ready(
                "sb-123",
                timeout=5.0,
                probe_timeout=1.0,
                poll_interval=0.005,
                max_poll_interval=0.01,
            )
        )
        self.assertEqual(calls, 4)
        ctrl.is_scheduled.assert_not_called()

    def test_unscheduled_raises_capacity_error(self) -> None:
        ctrl = self._control()
        ctrl.execute_command = mock.AsyncMock(  # type: ignore[method-assign]
            side_effect=SandboxTimeoutError("still pending", backend="modal")
        )
        ctrl.is_scheduled = mock.AsyncMock(return_value=False)  # type: ignore[method-assign]

        with self.assertRaises(SandboxCapacityError) as ctx:
            asyncio.run(
                ctrl.wait_ready(
                    "sb-unsched",
                    timeout=0.03,
                    probe_timeout=0.01,
                    poll_interval=0.005,
                    max_poll_interval=0.01,
                    requested_gpu="H100",
                )
            )
        err = ctx.exception
        self.assertTrue(err.retryable)
        self.assertEqual(err.context["requested_gpu"], "H100")
        call_kwargs = ctrl.is_scheduled.call_args.kwargs
        self.assertGreater(call_kwargs["timeout"], call_kwargs["probe_timeout"])

    def test_scheduled_unresponsive_raises_creation_error_unknown(self) -> None:
        ctrl = self._control()
        ctrl.execute_command = mock.AsyncMock(  # type: ignore[method-assign]
            side_effect=SandboxExecutionError("exec failed", backend="modal")
        )
        ctrl.is_scheduled = mock.AsyncMock(return_value=True)  # type: ignore[method-assign]

        with self.assertRaises(SandboxCreationError) as ctx:
            asyncio.run(
                ctrl.wait_ready(
                    "sb-stuck",
                    timeout=0.03,
                    probe_timeout=0.01,
                    poll_interval=0.005,
                    max_poll_interval=0.01,
                )
            )
        err = ctx.exception
        self.assertEqual(err.outcome, ErrorOutcome.UNKNOWN)
        self.assertTrue(err.retryable)
        self.assertTrue(err.context["scheduled"])

    def test_not_found_propagates_immediately(self) -> None:
        ctrl = self._control()
        ctrl.execute_command = mock.AsyncMock(  # type: ignore[method-assign]
            side_effect=SandboxNotFoundError("gone", backend="modal")
        )
        with self.assertRaises(SandboxNotFoundError):
            asyncio.run(
                ctrl.wait_ready(
                    "sb-gone",
                    timeout=5.0,
                    probe_timeout=1.0,
                    poll_interval=0.01,
                )
            )
        self.assertEqual(ctrl.execute_command.await_count, 1)

    def test_sync_wrapper_delegates(self) -> None:
        client, _ = _make_modal_client()
        ctrl = ModalControl(client)
        ctrl._async.execute_command = mock.AsyncMock(  # type: ignore[method-assign]
            return_value=SandboxResult(exit_code=0)
        )
        ctrl.wait_ready("sb-sync", timeout=2.0, probe_timeout=0.5)
        ctrl._async.execute_command.assert_awaited_once()


class CreateReadyTimeoutTests(unittest.TestCase):

    def test_sync_create_delegates_to_control_wait_ready(self) -> None:
        session = mock.MagicMock(provider_resource_id="sb-42")
        control = mock.MagicMock()
        backend = mock.MagicMock()
        backend.create.return_value = session
        backend.control.return_value = control

        with mock.patch.dict(
            "bespokelabs.sandbox.backends.BACKENDS",
            {"modal": mock.Mock(return_value=backend)},
        ):
            client = SandboxClient("modal")
            sb = client.create(
                cpu=2,
                cpu_limit=8,
                gpu="H100",
                gpu_exact=False,
                idle_timeout_secs=300,
                ready_timeout_secs=12.5,
            )
            sb.destroy()

        cfg = backend.create.call_args.args[0]
        self.assertEqual(cfg.cpu, 2)
        self.assertEqual(cfg.cpu_limit, 8)
        self.assertFalse(cfg.gpu_exact)
        self.assertEqual(cfg.idle_timeout_secs, 300)
        control.wait_ready.assert_called_once_with(
            "sb-42", timeout=12.5, requested_gpu="H100"
        )

    def test_sync_create_destroys_sandbox_on_ready_failure(self) -> None:
        session = mock.MagicMock(provider_resource_id="sb-fail")
        control = mock.MagicMock()
        control.wait_ready.side_effect = SandboxCapacityError(
            "no gpu", backend="modal", retryable=True
        )
        backend = mock.MagicMock()
        backend.create.return_value = session
        backend.control.return_value = control

        with mock.patch.dict(
            "bespokelabs.sandbox.backends.BACKENDS",
            {"modal": mock.Mock(return_value=backend)},
        ):
            with self.assertRaises(SandboxCapacityError):
                Sandbox("modal", gpu="H100", ready_timeout_secs=1.0)

        session.destroy.assert_called_once_with()

    def test_generic_backend_ready_fallback(self) -> None:
        session = mock.MagicMock(provider_resource_id=None)
        session.execute_command.side_effect = [
            SandboxResult(exit_code=1),
            SandboxResult(exit_code=0),
        ]
        backend = mock.MagicMock(spec=["create", "resume"])
        backend.create.return_value = session

        with (
            mock.patch.dict(
                "bespokelabs.sandbox.backends.BACKENDS",
                {"local": mock.Mock(return_value=backend)},
            ),
            mock.patch("bespokelabs.sandbox.sandbox.time.sleep"),
        ):
            sb = Sandbox("local", ready_timeout_secs=5.0)
            sb.destroy()

        self.assertEqual(session.execute_command.call_count, 2)

    def test_generic_backend_ready_bounds_hanging_probe(self) -> None:
        release = threading.Event()
        session = mock.MagicMock(provider_resource_id=None)

        def hang(*args: Any, **kwargs: Any) -> SandboxResult:
            release.wait(timeout=5.0)
            return SandboxResult(exit_code=0)

        session.execute_command.side_effect = hang
        backend = mock.MagicMock(spec=["create", "resume"])
        backend.create.return_value = session

        start = time.monotonic()
        try:
            with mock.patch.dict(
                "bespokelabs.sandbox.backends.BACKENDS",
                {"local": mock.Mock(return_value=backend)},
            ):
                with self.assertRaises(SandboxCreationError) as ctx:
                    Sandbox("local", ready_timeout_secs=0.05)
        finally:
            release.set()

        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 1.0)
        self.assertEqual(ctx.exception.outcome, ErrorOutcome.UNKNOWN)
        self.assertTrue(ctx.exception.retryable)
        session.destroy.assert_called_once_with()

    def test_async_create_threads_options_and_ready_timeout(self) -> None:
        session = mock.MagicMock(provider_resource_id="sb-async")
        control = mock.MagicMock()
        backend = mock.MagicMock()
        backend.create.return_value = session
        backend.control.return_value = control

        async def _run() -> None:
            with mock.patch.dict(
                "bespokelabs.sandbox.backends.BACKENDS",
                {"modal": mock.Mock(return_value=backend)},
            ):
                sb = await AsyncSandbox.create(
                    "modal",
                    cpu=3,
                    cpu_limit=8,
                    memory_mb=1024,
                    memory_limit_mb=4096,
                    idle_timeout_secs=600,
                    delete_on_stop=True,
                    gpu="H100",
                    ready_timeout_secs=7.0,
                )
                await sb.destroy()

                client = AsyncSandboxClient("modal")
                sb2 = await client.create(ready_timeout_secs=3.0)
                await sb2.destroy()

        asyncio.run(_run())
        cfg = backend.create.call_args_list[0].args[0]
        self.assertEqual(cfg.cpu, 3)
        self.assertEqual(cfg.cpu_limit, 8)
        self.assertEqual(cfg.memory_mb, 1024)
        self.assertEqual(cfg.memory_limit_mb, 4096)
        self.assertEqual(cfg.idle_timeout_secs, 600)
        self.assertIs(cfg.delete_on_stop, True)
        self.assertEqual(cfg.gpu, "H100")
        self.assertEqual(control.wait_ready.call_count, 2)
        self.assertEqual(
            control.wait_ready.call_args_list[0].kwargs,
            {"timeout": 7.0, "requested_gpu": "H100"},
        )
        self.assertEqual(
            control.wait_ready.call_args_list[1].kwargs,
            {"timeout": 3.0, "requested_gpu": None},
        )

    def test_modal_wait_ready_fails_fast_when_sandbox_ended(self) -> None:
        from bespokelabs.sandbox import SandboxEnd
        from bespokelabs.sandbox.backends.modal import AsyncModalControl

        client, _ = _make_modal_client()
        ctrl = AsyncModalControl(client)
        ctrl.execute_command = mock.AsyncMock(  # type: ignore[method-assign]
            side_effect=SandboxExecutionError("exec failed", backend="modal")
        )
        ctrl.end = mock.AsyncMock(  # type: ignore[method-assign]
            return_value=SandboxEnd(
                status="OOMKilled",
                exit_code=137,
                message="container killed by OOM",
                oom_suspected=True,
            )
        )
        ctrl.is_scheduled = mock.AsyncMock(return_value=True)  # type: ignore[method-assign]

        with self.assertRaises(SandboxCreationError) as ctx:
            asyncio.run(
                ctrl.wait_ready(
                    "sb-oom",
                    timeout=30.0,
                    probe_timeout=1.0,
                    poll_interval=5.0,
                )
            )
        self.assertEqual(ctrl.execute_command.await_count, 1)
        self.assertEqual(ctrl.end.await_count, 1)
        ctrl.is_scheduled.assert_not_called()
        err = ctx.exception
        self.assertFalse(err.retryable)
        self.assertEqual(err.outcome, ErrorOutcome.FAILED)
        self.assertEqual(err.context["end_status"], "OOMKilled")
        self.assertEqual(err.context["exit_code"], 137)
        self.assertTrue(err.context["oom_suspected"])
        self.assertIn("OOMKilled", str(err))
        self.assertIn("container killed by OOM", str(err))

    def test_generic_wait_ready_fails_fast_on_control_end(self) -> None:
        from bespokelabs.sandbox import Sandbox, SandboxEnd

        class _EndedControl:

            def __init__(self) -> None:
                self.end_calls = 0

            def end(
                self, sandbox_id: str, *, timeout: float = 5.0
            ) -> SandboxEnd:
                self.end_calls += 1
                return SandboxEnd(
                    status="Failed",
                    exit_code=1,
                    message="bad entrypoint",
                    oom_suspected=False,
                )

        class _StubSession:
            provider_resource_id = "sb-day-1"
            exec_calls = 0

            def execute_command(self, command: str, args: Any) -> SandboxResult:
                self.exec_calls += 1
                raise SandboxExecutionError("not ready", backend="daytona")

            def destroy(self) -> None:
                pass

        control = _EndedControl()
        session = _StubSession()
        backend = mock.MagicMock()
        backend.create.return_value = session
        backend.control.return_value = control
        with mock.patch.dict(
            "bespokelabs.sandbox.backends.BACKENDS",
            {"daytona": lambda: backend},
            clear=False,
        ):
            with self.assertRaises(SandboxCreationError) as ctx:
                Sandbox("daytona", ready_timeout_secs=30.0)
        self.assertEqual(session.exec_calls, 1)
        self.assertEqual(control.end_calls, 1)
        self.assertEqual(ctx.exception.context["end_status"], "Failed")
        self.assertIn("bad entrypoint", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
