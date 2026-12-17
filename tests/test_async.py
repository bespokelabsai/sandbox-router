"""Tests for the async API (AsyncSandboxClient / AsyncSandbox)."""

from __future__ import annotations

import asyncio
import threading
import time
import unittest
from unittest import mock

from pydantic import BaseModel

from bespokelabs.sandbox import (
    AgentSpec,
    AsyncSandbox,
    AsyncSandboxClient,
    Sandbox,
    SandboxError,
)
from bespokelabs.sandbox.exceptions import (
    BackendNotInstalledError,
    FeatureNotSupportedError,
    SandboxConfigurationError,
)
from bespokelabs.sandbox.types import (
    AppListing,
    AppStopResult,
    SandboxListing,
    SandboxResult,
    SandboxSessionState,
    SnapshotInfo,
)


class Point(BaseModel):
    x: int
    y: int


class AsyncSandboxClientLocalTests(unittest.IsolatedAsyncioTestCase):
    """End-to-end behavior of the async API on the local backend."""

    async def test_create_returns_working_sandbox(self) -> None:
        client = AsyncSandboxClient("local")
        sb = await client.create()
        try:
            result = await sb.execute_code('print("via async client")')
            self.assertEqual(result.exit_code, 0)
            self.assertEqual(result.stdout.strip(), "via async client")
        finally:
            await sb.destroy()

    async def test_async_context_manager_destroys(self) -> None:
        client = AsyncSandboxClient("local")
        async with await client.create() as sb:
            self.assertTrue(sb.is_alive)
            result = await sb.execute_command("echo ok")
            self.assertEqual(result.exit_code, 0)
        self.assertFalse(sb.is_alive)

    async def test_one_step_classmethod(self) -> None:
        async with await AsyncSandbox.create("local") as sb:
            self.assertEqual(sb.backend_name, "local")
            result = await sb.execute_code("print(1 + 1)")
            self.assertEqual(result.stdout.strip(), "2")

    async def test_concurrent_creates_are_isolated(self) -> None:
        client = AsyncSandboxClient("local")
        sb1, sb2 = await asyncio.gather(client.create(), client.create())
        try:
            await sb1.write_file("/only_in_first.txt", "1")

            self.assertEqual(await sb1.read_file("/only_in_first.txt"), b"1")
            names = [f.path for f in await sb2.list_files("/")]
            self.assertNotIn("/only_in_first.txt", names)
        finally:
            await asyncio.gather(sb1.destroy(), sb2.destroy())

    async def test_commands_run_concurrently(self) -> None:
        client = AsyncSandboxClient("local")
        sb1, sb2 = await asyncio.gather(client.create(), client.create())
        try:
            start = time.monotonic()
            await asyncio.gather(
                sb1.execute_command("sleep 1"),
                sb2.execute_command("sleep 1"),
            )
            elapsed = time.monotonic() - start
            # Serial execution would take >= 2s; generous slack for CI.
            self.assertLess(elapsed, 1.8)
        finally:
            await asyncio.gather(sb1.destroy(), sb2.destroy())

    async def test_return_type_passthrough(self) -> None:
        async with await AsyncSandbox.create("local") as sb:
            point = await sb.execute_code(
                'import json; print(json.dumps({"x": 1, "y": 2}))',
                return_type=Point,
            )
            self.assertEqual((point.x, point.y), (1, 2))

    async def test_use_after_destroy_raises(self) -> None:
        sb = await AsyncSandbox.create("local")
        await sb.destroy()
        with self.assertRaises(SandboxError):
            await sb.execute_code("print(1)")

    async def test_wraps_existing_sync_sandbox(self) -> None:
        sync_sb = Sandbox("local")
        sb = AsyncSandbox(sync_sb)
        try:
            result = await sb.execute_command("echo wrapped")
            self.assertEqual(result.stdout.strip(), "wrapped")
        finally:
            await sb.destroy()
        self.assertFalse(sync_sb.is_alive)

    def test_unknown_backend_raises_at_construction(self) -> None:
        with self.assertRaises(SandboxError):
            AsyncSandboxClient("not-a-backend")


class AsyncBackendClientReuseTests(unittest.IsolatedAsyncioTestCase):

    async def test_gpu_is_forwarded_to_config(self) -> None:
        configs: list[object] = []

        class RecordingBackendClient:

            def create(self, config: object) -> mock.MagicMock:
                configs.append(config)
                return mock.MagicMock()

        with mock.patch.dict(
            "bespokelabs.sandbox.backends.BACKENDS",
            {"modal": RecordingBackendClient},
        ):
            async with await AsyncSandbox.create("modal", gpu="H100"):
                pass

        self.assertEqual(configs[0].gpu, "H100")

    async def test_backend_client_constructed_once_across_concurrent_creates(
        self,
    ) -> None:
        instances: list[object] = []

        class RecordingBackendClient:

            def __init__(self) -> None:
                instances.append(self)

            def create(self, config: object) -> mock.MagicMock:
                session = mock.MagicMock()
                session.execute_command.return_value = SandboxResult()
                return session

        with mock.patch.dict(
            "bespokelabs.sandbox.backends.BACKENDS",
            {"fake": RecordingBackendClient},
            clear=False,
        ):
            client = AsyncSandboxClient("fake")
            await asyncio.gather(
                client.create(), client.create(), client.create()
            )

        self.assertEqual(len(instances), 1)

    async def test_missing_sdk_surfaces_at_create(self) -> None:
        class MissingBackendClient:

            def __init__(self) -> None:
                raise BackendNotInstalledError("SDK not installed")

        with mock.patch.dict(
            "bespokelabs.sandbox.backends.BACKENDS",
            {"missing": MissingBackendClient},
            clear=False,
        ):
            client = AsyncSandboxClient("missing")
            with self.assertRaises(BackendNotInstalledError):
                await client.create()


class AsyncCancellationAndAexitTests(unittest.IsolatedAsyncioTestCase):
    """Deterministic tests for create() cancellation cleanup and __aexit__."""

    async def test_create_cancellation_destroys_orphaned_sandbox(self) -> None:
        create_started = threading.Event()
        allow_create_finish = threading.Event()
        destroyed = threading.Event()
        created_sessions: list[mock.MagicMock] = []

        class SlowBackendClient:

            def create(self, config: object) -> mock.MagicMock:
                del config
                create_started.set()
                allow_create_finish.wait(timeout=5.0)
                session = mock.MagicMock()
                session.destroy.side_effect = lambda: destroyed.set()
                created_sessions.append(session)
                return session

        with mock.patch.dict(
            "bespokelabs.sandbox.backends.BACKENDS",
            {"slow": SlowBackendClient},
            clear=False,
        ):
            client = AsyncSandboxClient("slow")
            task = asyncio.create_task(client.create())
            self.assertTrue(await asyncio.to_thread(create_started.wait, 5.0))

            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task

            # Cancellation returned immediately before worker finished.
            self.assertEqual(created_sessions, [])
            allow_create_finish.set()

            self.assertTrue(await asyncio.to_thread(destroyed.wait, 5.0))
            self.assertEqual(len(created_sessions), 1)
            created_sessions[0].destroy.assert_called_once()

    async def test_create_cancellation_logs_and_ignores_orphan_destroy_error(
        self,
    ) -> None:
        create_started = threading.Event()
        allow_create_finish = threading.Event()
        destroy_attempted = threading.Event()

        class SlowBackendClient:

            def create(self, config: object) -> mock.MagicMock:
                del config
                create_started.set()
                allow_create_finish.wait(timeout=5.0)
                session = mock.MagicMock()

                def _fail_destroy() -> None:
                    destroy_attempted.set()
                    raise RuntimeError("provider destroy failed")

                session.destroy.side_effect = _fail_destroy
                return session

        with mock.patch.dict(
            "bespokelabs.sandbox.backends.BACKENDS",
            {"slow_err": SlowBackendClient},
            clear=False,
        ):
            client = AsyncSandboxClient("slow_err")
            task = asyncio.create_task(client.create())
            self.assertTrue(await asyncio.to_thread(create_started.wait, 5.0))

            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task

            allow_create_finish.set()
            self.assertTrue(
                await asyncio.to_thread(destroy_attempted.wait, 5.0)
            )

    async def test_create_cancellation_after_worker_returns_destroys_orphan(
        self,
    ) -> None:
        created_sessions: list[mock.MagicMock] = []

        class FastBackendClient:

            def create(self, config: object) -> mock.MagicMock:
                del config
                session = mock.MagicMock()
                created_sessions.append(session)
                return session

        real_to_thread = asyncio.to_thread
        first_create_call = True

        async def _cancel_after_create(func, *args, **kwargs):
            nonlocal first_create_call
            if first_create_call and getattr(func, "__name__", "") == "_create":
                first_create_call = False
                await real_to_thread(func, *args, **kwargs)
                raise asyncio.CancelledError()
            return await real_to_thread(func, *args, **kwargs)

        with (
            mock.patch.dict(
                "bespokelabs.sandbox.backends.BACKENDS",
                {"fast_race": FastBackendClient},
                clear=False,
            ),
            mock.patch(
                "bespokelabs.sandbox.aio.asyncio.to_thread",
                side_effect=_cancel_after_create,
            ),
        ):
            client = AsyncSandboxClient("fast_race")
            with self.assertRaises(asyncio.CancelledError):
                await client.create()

        self.assertEqual(len(created_sessions), 1)
        created_sessions[0].destroy.assert_called_once()

    async def test_aexit_does_not_mask_body_exception_on_destroy_error(
        self,
    ) -> None:
        sync_sb = mock.MagicMock(spec=Sandbox)
        sync_sb.destroy.side_effect = RuntimeError("transient destroy error")
        sb = AsyncSandbox(sync_sb)

        with self.assertRaisesRegex(ValueError, "body failure"):
            async with sb:
                raise ValueError("body failure")

        sync_sb.destroy.assert_called_once()

    async def test_aexit_swallows_destroy_error_on_normal_exit(self) -> None:
        sync_sb = mock.MagicMock(spec=Sandbox)
        sync_sb.destroy.side_effect = RuntimeError("transient destroy error")
        sb = AsyncSandbox(sync_sb)

        async with sb:
            pass

        sync_sb.destroy.assert_called_once()

    async def test_direct_destroy_still_raises(self) -> None:
        sync_sb = mock.MagicMock(spec=Sandbox)
        sync_sb.destroy.side_effect = RuntimeError("direct destroy error")
        sb = AsyncSandbox(sync_sb)

        with self.assertRaisesRegex(RuntimeError, "direct destroy error"):
            await sb.destroy()

    async def test_aexit_shields_destroy_from_cancellation(self) -> None:
        destroy_started = threading.Event()
        allow_destroy_finish = threading.Event()
        destroy_finished = threading.Event()

        def _slow_destroy(**_kwargs: object) -> None:
            destroy_started.set()
            allow_destroy_finish.wait(timeout=5.0)
            destroy_finished.set()

        sync_sb = mock.MagicMock(spec=Sandbox)
        sync_sb.destroy.side_effect = _slow_destroy
        sb = AsyncSandbox(sync_sb)

        async def _use_sandbox() -> None:
            async with sb:
                pass

        task = asyncio.create_task(_use_sandbox())
        self.assertTrue(await asyncio.to_thread(destroy_started.wait, 5.0))

        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task

        allow_destroy_finish.set()
        self.assertTrue(await asyncio.to_thread(destroy_finished.wait, 5.0))
        sync_sb.destroy.assert_called_once()


class AsyncApiParityTests(unittest.IsolatedAsyncioTestCase):
    """Tests for AsyncSandbox and AsyncSandboxClient API parity."""

    async def test_async_sandbox_parity_methods_and_properties(self) -> None:
        class ParityBackendClient:

            def create(self, config: object) -> mock.MagicMock:
                del config
                session = mock.MagicMock()
                session.provider_resource_id = "res-123"
                session.cost_per_hour = 3.6
                session.execute_command.return_value = SandboxResult(
                    stdout='{"cpu_percent": 12.5}', stderr="", exit_code=0
                )
                return session

        with mock.patch.dict(
            "bespokelabs.sandbox.backends.BACKENDS",
            {"docker": ParityBackendClient},
        ):
            async with await AsyncSandbox.create("docker") as sb:
                self.assertEqual(sb.provider_resource_id, "res-123")
                self.assertAlmostEqual(sb.estimate_compute_cost(10.0), 0.01)

                usage = await sb.resource_usage()
                self.assertEqual(usage, {"cpu_percent": 12.5})

                parsed = AsyncSandbox.parse_as('{"x": 3, "y": 4}', Point)
                self.assertEqual((parsed.x, parsed.y), (3, 4))

                spec = AgentSpec.inside(name="helper", command=["echo"])
                agent_session = sb.agent(spec)
                self.assertIs(agent_session.spec, spec)

                tools = sb.agent_tools(["shell", "files"])
                self.assertEqual(tools.capabilities, {"shell", "files"})

    async def test_async_client_list_sandboxes(self) -> None:
        listing = SandboxListing(
            provider_resource_id="sb-1",
            labels={"env": "test"},
            state="running",
            created_at=None,
            session_state=SandboxSessionState(
                backend="fake_list", data={"id": "sb-1"}
            ),
        )
        received: list[dict[str, str]] = []

        class ListingBackendClient:

            def list_sandboxes(
                self, labels: dict[str, str]
            ) -> list[SandboxListing]:
                received.append(labels)
                return [listing]

        with mock.patch.dict(
            "bespokelabs.sandbox.backends.BACKENDS",
            {"fake_list": ListingBackendClient},
            clear=False,
        ):
            client = AsyncSandboxClient("fake_list")
            result = await client.list_sandboxes({"env": "test"})
            self.assertEqual(result, [listing])
            self.assertEqual(received, [{"env": "test"}])

            with self.assertRaises(SandboxConfigurationError):
                await client.list_sandboxes({})
            with self.assertRaises(SandboxConfigurationError):
                await client.list_sandboxes({"": "x"})
            with self.assertRaises(SandboxConfigurationError):
                await client.list_sandboxes({"env": None})  # type: ignore[dict-item]

        with self.assertRaises(FeatureNotSupportedError):
            await AsyncSandboxClient("local").list_sandboxes({"env": "test"})

    async def test_async_client_snapshots(self) -> None:
        snap = SnapshotInfo(snapshot_id="snap-1", backend="fake_snap")
        deleted: list[str] = []

        class SnapshotBackendClient:

            def list_snapshots(self) -> list[SnapshotInfo]:
                return [snap]

            def delete_snapshot(self, snapshot_id: str) -> None:
                deleted.append(snapshot_id)

        with mock.patch.dict(
            "bespokelabs.sandbox.backends.BACKENDS",
            {"fake_snap": SnapshotBackendClient},
            clear=False,
        ):
            client = AsyncSandboxClient("fake_snap")
            self.assertEqual(await client.list_snapshots(), [snap])
            await client.delete_snapshot("snap-1")
            self.assertEqual(deleted, ["snap-1"])

            with self.assertRaises(SandboxConfigurationError):
                await client.delete_snapshot("")

        local_client = AsyncSandboxClient("local")
        with self.assertRaises(FeatureNotSupportedError):
            await local_client.list_snapshots()
        with self.assertRaises(FeatureNotSupportedError):
            await local_client.delete_snapshot("snap-1")

    async def test_async_client_apps(self) -> None:
        app = AppListing(
            name="my-app",
            app_id="ap-1",
            state="deployed",
            created_at=None,
        )
        stop_result = AppStopResult(
            app_name="my-app",
            stopped=True,
            app_id="ap-1",
        )
        calls: list[tuple[str, dict[str, object]]] = []

        class AppBackendClient:

            def list_apps(self, *, timeout_secs: float = 30.0):
                calls.append(("list_apps", {"timeout_secs": timeout_secs}))
                return [app]

            def stop_app(
                self,
                app_name: str,
                *,
                timeout_secs: float = 30.0,
                allow_default_app: bool = False,
            ):
                calls.append(
                    (
                        "stop_app",
                        {
                            "app_name": app_name,
                            "timeout_secs": timeout_secs,
                            "allow_default_app": allow_default_app,
                        },
                    )
                )
                return stop_result

        with mock.patch.dict(
            "bespokelabs.sandbox.backends.BACKENDS",
            {"fake_app": AppBackendClient},
            clear=False,
        ):
            client = AsyncSandboxClient("fake_app")
            self.assertEqual(await client.list_apps(timeout_secs=12.5), [app])
            self.assertEqual(
                await client.stop_app(
                    "my-app", timeout_secs=15.0, allow_default_app=True
                ),
                stop_result,
            )
            self.assertEqual(
                calls,
                [
                    ("list_apps", {"timeout_secs": 12.5}),
                    (
                        "stop_app",
                        {
                            "app_name": "my-app",
                            "timeout_secs": 15.0,
                            "allow_default_app": True,
                        },
                    ),
                ],
            )

        local_client = AsyncSandboxClient("local")
        with self.assertRaises(FeatureNotSupportedError):
            await local_client.list_apps()
        with self.assertRaises(FeatureNotSupportedError):
            await local_client.stop_app("my-app")


if __name__ == "__main__":
    unittest.main()
