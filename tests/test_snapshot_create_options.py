from __future__ import annotations

import asyncio
import itertools
import math
import threading
import unittest
from collections.abc import Callable
from typing import Any
from unittest import mock

from bespokelabs.sandbox import (
    AsyncSandboxClient,
    FeatureNotSupportedError,
    SandboxClient,
    SandboxConflictError,
    SandboxCreationError,
    SandboxTimeoutError,
    SnapshotInfo,
)
from bespokelabs.sandbox.sandbox import _DEFAULT_SNAPSHOT_WAIT_TIMEOUT_SECS


def _make_clock(*values: float) -> Callable[[], float]:
    """Return a monotonic clock callable that holds its final value."""
    it = itertools.chain(values, itertools.repeat(values[-1]))
    return lambda: next(it)


class _FakeSnapshotBackend:

    def __init__(self) -> None:
        self.create_responses: list[SnapshotInfo | Exception] = []
        self.get_responses: list[SnapshotInfo | Exception] = []
        self.create_calls: list[tuple[str, dict[str, Any]]] = []
        self.get_calls: list[str] = []

    def create_snapshot(
        self,
        name: str,
        *,
        image: str | None = None,
        cpu: int | None = None,
        memory_mb: int | None = None,
        disk_mb: int | None = None,
        entrypoint: list[str] | None = None,
        backend_options: dict[str, Any] | None = None,
    ) -> SnapshotInfo:
        self.create_calls.append(
            (
                name,
                {
                    "image": image,
                    "cpu": cpu,
                    "memory_mb": memory_mb,
                    "disk_mb": disk_mb,
                    "entrypoint": entrypoint,
                    "backend_options": backend_options,
                },
            )
        )
        if not self.create_responses:
            raise AssertionError("Unexpected create_snapshot call")
        resp = self.create_responses.pop(0)
        if isinstance(resp, Exception):
            raise resp
        return resp

    def get_snapshot(self, snapshot_id: str) -> SnapshotInfo:
        self.get_calls.append(snapshot_id)
        if not self.get_responses:
            raise AssertionError("Unexpected get_snapshot call")
        resp = self.get_responses.pop(0)
        if isinstance(resp, Exception):
            raise resp
        return resp


class _CreateOnlySnapshotBackend:

    def __init__(self) -> None:
        self.create_called = False

    def create_snapshot(
        self,
        name: str,
        *,
        image: str | None = None,
        cpu: int | None = None,
        memory_mb: int | None = None,
        disk_mb: int | None = None,
        entrypoint: list[str] | None = None,
        backend_options: dict[str, Any] | None = None,
    ) -> SnapshotInfo:
        del image, cpu, memory_mb, disk_mb, entrypoint, backend_options
        self.create_called = True
        return SnapshotInfo(
            snapshot_id=name, backend="fake_create_only", state="active"
        )


class _PreflightFailSnapshotBackend(_CreateOnlySnapshotBackend):

    def get_snapshot(self, snapshot_id: str) -> SnapshotInfo:
        del snapshot_id
        raise AssertionError("get_snapshot should not be called")

    def check_get_snapshot_supported(self) -> None:
        raise FeatureNotSupportedError(
            "get_snapshot unsupported at runtime",
            backend="fake_preflight_fail",
            op="get_snapshot",
        )


def _snap(
    snapshot_id: str = "snap-1",
    state: str | None = "active",
    *,
    error_reason: str | None = None,
    backend: str = "fake_snap_crud",
) -> SnapshotInfo:
    details: dict[str, Any] = {}
    if error_reason is not None:
        details["error_reason"] = error_reason
    return SnapshotInfo(
        snapshot_id=snapshot_id,
        backend=backend,
        state=state,
        details=details,
    )


class CreateSnapshotOptionsSyncTests(unittest.TestCase):

    def _make_client(
        self,
    ) -> tuple[SandboxClient, _FakeSnapshotBackend]:
        backend = _FakeSnapshotBackend()

        def factory() -> _FakeSnapshotBackend:
            return backend

        with mock.patch.dict(
            "bespokelabs.sandbox.backends.BACKENDS",
            {"fake_snap_crud": factory},
            clear=False,
        ):
            client = SandboxClient("fake_snap_crud")
        return client, backend

    def test_default_if_exists_raise_propagates_conflict(self) -> None:
        client, backend = self._make_client()
        backend.create_responses.append(
            SandboxConflictError(
                "already exists",
                backend="fake_snap_crud",
                op="create_snapshot",
                context={"provider_status": 409},
            )
        )
        with self.assertRaises(SandboxConflictError):
            client.create_snapshot("dup-snap", image="python:3.12-slim")
        self.assertEqual(backend.get_calls, [])

    def test_if_exists_return_fetches_existing_on_conflict(self) -> None:
        client, backend = self._make_client()
        existing = _snap("dup-snap", "building")
        backend.create_responses.append(
            SandboxConflictError("conflict", backend="fake_snap_crud")
        )
        backend.get_responses.append(existing)

        result = client.create_snapshot(
            "dup-snap", image="python:3.12-slim", if_exists="return"
        )
        self.assertEqual(result, existing)
        self.assertEqual(backend.get_calls, ["dup-snap"])

    def test_wait_returns_immediately_when_already_ready(self) -> None:
        for state in ("active", "ACTIVE", "ready", "Available"):
            with self.subTest(state=state):
                client, backend = self._make_client()
                ready = _snap("snap-ready", state)
                backend.create_responses.append(ready)
                with mock.patch(
                    "bespokelabs.sandbox.sandbox.time.sleep"
                ) as sleep_mock:
                    result = client.create_snapshot(
                        "snap-ready", image="python:3.12-slim", wait=True
                    )
                self.assertEqual(result, ready)
                self.assertEqual(backend.get_calls, [])
                sleep_mock.assert_not_called()

    def test_wait_returns_already_ready_with_tiny_timeout(self) -> None:
        client, backend = self._make_client()
        ready = _snap("snap-ready", "active")
        backend.create_responses.append(ready)
        with (
            mock.patch(
                "bespokelabs.sandbox.sandbox._snapshot_monotonic",
                side_effect=_make_clock(0.0, 1.0),
            ),
            mock.patch("bespokelabs.sandbox.sandbox.time.sleep") as sleep_mock,
        ):
            result = client.create_snapshot(
                "snap-ready",
                image="python:3.12-slim",
                wait=True,
                timeout_secs=1e-9,
            )
        self.assertEqual(result, ready)
        self.assertEqual(backend.get_calls, [])
        sleep_mock.assert_not_called()

    def test_wait_polls_until_active(self) -> None:
        client, backend = self._make_client()
        backend.create_responses.append(_snap("snap-id-1", "pending"))
        backend.get_responses.extend(
            [
                _snap("snap-id-1", "building"),
                _snap("snap-id-1", "active"),
            ]
        )
        with (
            mock.patch(
                "bespokelabs.sandbox.sandbox._snapshot_monotonic",
                side_effect=_make_clock(100.0, 100.5, 102.5, 102.6, 104.6),
            ),
            mock.patch("bespokelabs.sandbox.sandbox.time.sleep") as sleep_mock,
        ):
            result = client.create_snapshot(
                "snap-name",
                image="python:3.12-slim",
                wait=True,
                timeout_secs=30.0,
                poll_interval_secs=2.0,
            )
        self.assertEqual(result.state, "active")
        self.assertEqual(backend.get_calls, ["snap-id-1", "snap-id-1"])
        self.assertEqual(
            [c.args[0] for c in sleep_mock.call_args_list], [2.0, 2.0]
        )

    def test_wait_raises_creation_error_on_failed_state(self) -> None:
        for state in ("build_failed", "BUILD_FAILED", "failed", "error"):
            with self.subTest(state=state):
                client, backend = self._make_client()
                backend.create_responses.append(_snap("snap-fail", "building"))
                backend.get_responses.append(
                    _snap("snap-fail", state, error_reason="dockerfile error")
                )
                with (
                    mock.patch(
                        "bespokelabs.sandbox.sandbox._snapshot_monotonic",
                        side_effect=_make_clock(0.0, 0.1, 2.1),
                    ),
                    mock.patch("bespokelabs.sandbox.sandbox.time.sleep"),
                    self.assertRaises(SandboxCreationError) as ctx,
                ):
                    client.create_snapshot(
                        "snap-fail", image="python:3.12-slim", wait=True
                    )
                self.assertIn("dockerfile error", str(ctx.exception))
                self.assertEqual(ctx.exception.context["state"], state.lower())
                self.assertEqual(
                    ctx.exception.context["error_reason"], "dockerfile error"
                )
                self.assertEqual(ctx.exception.op, "create_snapshot")

    def test_wait_raises_timeout_error_and_clamps_sleep(self) -> None:
        client, backend = self._make_client()
        backend.create_responses.append(_snap("snap-slow", "building"))
        with (
            mock.patch(
                "bespokelabs.sandbox.sandbox._snapshot_monotonic",
                side_effect=_make_clock(10.0, 14.2, 15.0),
            ),
            mock.patch("bespokelabs.sandbox.sandbox.time.sleep") as sleep_mock,
            self.assertRaises(SandboxTimeoutError) as ctx,
        ):
            client.create_snapshot(
                "snap-slow",
                image="python:3.12-slim",
                wait=True,
                timeout_secs=5.0,
                poll_interval_secs=2.0,
            )
        sleep_mock.assert_called_once()
        self.assertAlmostEqual(sleep_mock.call_args.args[0], 0.8)
        self.assertEqual(backend.get_calls, [])
        self.assertEqual(ctx.exception.context["state"], "building")
        self.assertEqual(ctx.exception.context["timeout_secs"], 5.0)
        self.assertEqual(ctx.exception.op, "create_snapshot")

    def test_wait_rejects_ready_result_after_deadline(self) -> None:
        client, backend = self._make_client()
        backend.create_responses.append(_snap("snap-late", "building"))
        backend.get_responses.append(_snap("snap-late", "active"))
        with (
            mock.patch(
                "bespokelabs.sandbox.sandbox._snapshot_monotonic",
                side_effect=_make_clock(0.0, 1.0, 2.0, 6.0),
            ),
            mock.patch("bespokelabs.sandbox.sandbox.time.sleep"),
            self.assertRaises(SandboxTimeoutError) as ctx,
        ):
            client.create_snapshot(
                "snap-late",
                image="python:3.12-slim",
                wait=True,
                timeout_secs=5.0,
                poll_interval_secs=1.0,
            )
        self.assertEqual(backend.get_calls, ["snap-late"])
        self.assertEqual(ctx.exception.context["timeout_secs"], 5.0)

    def test_wait_defaults_timeout_to_1800_when_omitted(self) -> None:
        client, backend = self._make_client()
        backend.create_responses.append(_snap("snap-default-to", "building"))
        with (
            mock.patch(
                "bespokelabs.sandbox.sandbox._snapshot_monotonic",
                side_effect=_make_clock(
                    0.0, _DEFAULT_SNAPSHOT_WAIT_TIMEOUT_SECS
                ),
            ),
            mock.patch("bespokelabs.sandbox.sandbox.time.sleep") as sleep_mock,
            self.assertRaises(SandboxTimeoutError) as ctx,
        ):
            client.create_snapshot(
                "snap-default-to", image="python:3.12-slim", wait=True
            )
        sleep_mock.assert_not_called()
        self.assertEqual(
            ctx.exception.context["timeout_secs"],
            _DEFAULT_SNAPSHOT_WAIT_TIMEOUT_SECS,
        )

    def test_if_exists_return_and_wait_waits_for_existing_building(
        self,
    ) -> None:
        client, backend = self._make_client()
        backend.create_responses.append(
            SandboxConflictError("exists", backend="fake_snap_crud")
        )
        backend.get_responses.extend(
            [
                _snap("existing-snap", "building"),
                _snap("existing-snap", "active"),
            ]
        )
        with (
            mock.patch(
                "bespokelabs.sandbox.sandbox._snapshot_monotonic",
                side_effect=_make_clock(0.0, 0.1, 0.6, 0.7),
            ),
            mock.patch("bespokelabs.sandbox.sandbox.time.sleep") as sleep_mock,
        ):
            result = client.create_snapshot(
                "existing-snap",
                image="python:3.12-slim",
                if_exists="return",
                wait=True,
                poll_interval_secs=0.5,
            )
        self.assertEqual(result.state, "active")
        self.assertEqual(backend.get_calls, ["existing-snap", "existing-snap"])
        sleep_mock.assert_called_once_with(0.5)

    def test_if_exists_return_and_wait_raises_on_existing_failed(self) -> None:
        client, backend = self._make_client()
        backend.create_responses.append(
            SandboxConflictError("exists", backend="fake_snap_crud")
        )
        backend.get_responses.append(_snap("bad-snap", "build_failed"))
        with (
            mock.patch("bespokelabs.sandbox.sandbox.time.sleep") as sleep_mock,
            self.assertRaises(SandboxCreationError),
        ):
            client.create_snapshot(
                "bad-snap",
                image="python:3.12-slim",
                if_exists="return",
                wait=True,
            )
        sleep_mock.assert_not_called()

    def test_validation_rejects_invalid_options(self) -> None:
        client, backend = self._make_client()
        invalid_cases: list[dict[str, Any]] = [
            {"if_exists": "ignore"},
            {"if_exists": None},
            {"wait": 1},
            {"wait": "true"},
            {"timeout_secs": 0},
            {"timeout_secs": -1},
            {"timeout_secs": math.inf},
            {"timeout_secs": math.nan},
            {"timeout_secs": 10**1000},
            {"timeout_secs": -(10**1000)},
            {"timeout_secs": True},
            {"timeout_secs": "10"},
            {"poll_interval_secs": 0},
            {"poll_interval_secs": -0.5},
            {"poll_interval_secs": math.inf},
            {"poll_interval_secs": math.nan},
            {"poll_interval_secs": 10**1000},
            {"poll_interval_secs": -(10**1000)},
            {"poll_interval_secs": False},
            {"poll_interval_secs": None},
        ]
        for kwargs in invalid_cases:
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    client.create_snapshot(
                        "snap-1", image="python:3.12-slim", **kwargs
                    )
        self.assertEqual(backend.create_calls, [])

    def test_requires_get_snapshot_when_if_exists_return_or_wait(self) -> None:
        backend = _CreateOnlySnapshotBackend()
        with mock.patch.dict(
            "bespokelabs.sandbox.backends.BACKENDS",
            {"fake_create_only": lambda: backend},
            clear=False,
        ):
            client = SandboxClient("fake_create_only")

        with self.assertRaises(FeatureNotSupportedError):
            client.create_snapshot("snap-1", if_exists="return")
        with self.assertRaises(FeatureNotSupportedError):
            client.create_snapshot("snap-1", wait=True)
        self.assertFalse(backend.create_called)

        # Default options still work without get_snapshot.
        result = client.create_snapshot("snap-1")
        self.assertEqual(result.snapshot_id, "snap-1")
        self.assertTrue(backend.create_called)

    def test_preflight_check_get_snapshot_supported_blocks_create(self) -> None:
        backend = _PreflightFailSnapshotBackend()
        with mock.patch.dict(
            "bespokelabs.sandbox.backends.BACKENDS",
            {"fake_preflight_fail": lambda: backend},
            clear=False,
        ):
            client = SandboxClient("fake_preflight_fail")

        with self.assertRaises(FeatureNotSupportedError):
            client.create_snapshot("snap-1", if_exists="return")
        with self.assertRaises(FeatureNotSupportedError):
            client.create_snapshot("snap-1", wait=True)
        self.assertFalse(backend.create_called)

        # Default options skip preflight.
        result = client.create_snapshot("snap-1")
        self.assertEqual(result.snapshot_id, "snap-1")
        self.assertTrue(backend.create_called)


class CreateSnapshotOptionsAsyncTests(unittest.IsolatedAsyncioTestCase):

    async def test_async_if_exists_return_and_wait(self) -> None:
        backend = _FakeSnapshotBackend()
        backend.create_responses.append(
            SandboxConflictError("exists", backend="fake_snap_crud")
        )
        backend.get_responses.extend(
            [
                _snap("async-snap", "building"),
                _snap("async-snap", "ready"),
            ]
        )
        with (
            mock.patch.dict(
                "bespokelabs.sandbox.backends.BACKENDS",
                {"fake_snap_crud": lambda: backend},
                clear=False,
            ),
            mock.patch(
                "bespokelabs.sandbox.sandbox._snapshot_monotonic",
                side_effect=_make_clock(0.0, 0.2, 1.7, 1.8),
            ),
            mock.patch(
                "bespokelabs.sandbox.aio.asyncio.sleep",
                new_callable=mock.AsyncMock,
            ) as sleep_mock,
        ):
            client = AsyncSandboxClient("fake_snap_crud")
            result = await client.create_snapshot(
                "async-snap",
                image="python:3.12-slim",
                if_exists="return",
                wait=True,
                timeout_secs=60,
                poll_interval_secs=1.5,
            )
        self.assertEqual(result.state, "ready")
        self.assertEqual(backend.get_calls, ["async-snap", "async-snap"])
        sleep_mock.assert_awaited_once_with(1.5)

    async def test_async_wait_failed_and_timeout_and_validation(self) -> None:
        backend = _FakeSnapshotBackend()
        backend.create_responses.extend(
            [
                _snap("async-fail", "error", error_reason="boom"),
                _snap("async-slow", "pending"),
            ]
        )
        with (
            mock.patch.dict(
                "bespokelabs.sandbox.backends.BACKENDS",
                {"fake_snap_crud": lambda: backend},
                clear=False,
            ),
            mock.patch(
                "bespokelabs.sandbox.sandbox._snapshot_monotonic",
                side_effect=_make_clock(0.0, 1.0, 2.0),
            ),
        ):
            client = AsyncSandboxClient("fake_snap_crud")
            with self.assertRaises(ValueError):
                await client.create_snapshot("x", if_exists="bad")  # type: ignore[arg-type]
            with self.assertRaises(SandboxCreationError):
                await client.create_snapshot("async-fail", wait=True)
            with self.assertRaises(SandboxTimeoutError):
                await client.create_snapshot(
                    "async-slow", wait=True, timeout_secs=0.5
                )

    async def test_async_wait_bounds_hanging_get_snapshot(self) -> None:
        release = threading.Event()

        class _HangingGetBackend:

            def create_snapshot(self, name: str, **_: Any) -> SnapshotInfo:
                return _snap(name, "building")

            def get_snapshot(self, snapshot_id: str) -> SnapshotInfo:
                release.wait(timeout=5.0)
                return _snap(snapshot_id, "active")

        try:
            with (
                mock.patch.dict(
                    "bespokelabs.sandbox.backends.BACKENDS",
                    {"fake_hanging_get": _HangingGetBackend},
                    clear=False,
                ),
                mock.patch(
                    "bespokelabs.sandbox.sandbox._snapshot_monotonic",
                    side_effect=_make_clock(0.0, 0.01, 0.02),
                ),
                mock.patch(
                    "bespokelabs.sandbox.aio.asyncio.sleep",
                    new_callable=mock.AsyncMock,
                ),
            ):
                client = AsyncSandboxClient("fake_hanging_get")
                with self.assertRaises(SandboxTimeoutError) as ctx:
                    await client.create_snapshot(
                        "hang-snap",
                        wait=True,
                        timeout_secs=0.05,
                        poll_interval_secs=0.01,
                    )
            self.assertEqual(ctx.exception.context["snapshot_id"], "hang-snap")
            self.assertEqual(ctx.exception.context["state"], "building")
        finally:
            release.set()

    async def test_async_wait_propagates_getter_timeout_error(self) -> None:
        backend = _FakeSnapshotBackend()
        backend.create_responses.append(_snap("snap-to", "building"))
        backend_err = TimeoutError("backend socket timed out")
        backend.get_responses.append(backend_err)
        with (
            mock.patch.dict(
                "bespokelabs.sandbox.backends.BACKENDS",
                {"fake_snap_crud": lambda: backend},
                clear=False,
            ),
            mock.patch(
                "bespokelabs.sandbox.sandbox._snapshot_monotonic",
                side_effect=_make_clock(0.0, 0.1, 0.2),
            ),
            mock.patch(
                "bespokelabs.sandbox.aio.asyncio.sleep",
                new_callable=mock.AsyncMock,
            ),
        ):
            client = AsyncSandboxClient("fake_snap_crud")
            with self.assertRaises(TimeoutError) as ctx:
                await client.create_snapshot(
                    "snap-to", wait=True, timeout_secs=10.0
                )
        # CPython 3.11/3.12's asyncio.futures._convert_future_exc recreates
        # TimeoutError(*exc.args) when copying from a worker-thread Future, so
        # assert exact exception type and message rather than object identity.
        self.assertIs(type(ctx.exception), TimeoutError)
        self.assertEqual(str(ctx.exception), "backend socket timed out")

    async def test_async_wait_cancels_poll_task_on_caller_cancel(self) -> None:
        started = threading.Event()
        release = threading.Event()
        created_tasks: list[asyncio.Task[Any]] = []
        cancel_calls: list[asyncio.Task[Any]] = []
        real_create_task = asyncio.create_task
        real_sleep = asyncio.sleep

        def tracking_create_task(coro: Any) -> asyncio.Task[Any]:
            task = real_create_task(coro)
            orig_cancel = task.cancel

            def tracking_cancel(*args: Any, **kwargs: Any) -> bool:
                cancel_calls.append(task)
                return orig_cancel(*args, **kwargs)

            task.cancel = tracking_cancel  # type: ignore[method-assign]
            created_tasks.append(task)
            return task

        class _BlockingGetBackend:

            def create_snapshot(self, name: str, **_: Any) -> SnapshotInfo:
                return _snap(name, "building")

            def get_snapshot(self, snapshot_id: str) -> SnapshotInfo:
                started.set()
                release.wait(timeout=5.0)
                return _snap(snapshot_id, "active")

        try:
            with (
                mock.patch.dict(
                    "bespokelabs.sandbox.backends.BACKENDS",
                    {"fake_blocking_get": _BlockingGetBackend},
                    clear=False,
                ),
                mock.patch(
                    "bespokelabs.sandbox.sandbox._snapshot_monotonic",
                    side_effect=_make_clock(0.0, 0.1, 0.2),
                ),
                mock.patch(
                    "bespokelabs.sandbox.aio.asyncio.sleep",
                    new_callable=mock.AsyncMock,
                ),
                mock.patch(
                    "bespokelabs.sandbox.aio.asyncio.create_task",
                    side_effect=tracking_create_task,
                ),
            ):
                client = AsyncSandboxClient("fake_blocking_get")
                outer = real_create_task(
                    client.create_snapshot(
                        "cancel-snap", wait=True, timeout_secs=10.0
                    )
                )
                while not started.is_set():
                    await real_sleep(0.005)
                outer.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await outer
            self.assertEqual(len(created_tasks), 1)
            self.assertEqual(cancel_calls, created_tasks)
        finally:
            release.set()

    async def test_async_requires_get_snapshot_and_preflight(self) -> None:
        create_only = _CreateOnlySnapshotBackend()
        preflight_fail = _PreflightFailSnapshotBackend()
        with mock.patch.dict(
            "bespokelabs.sandbox.backends.BACKENDS",
            {
                "fake_create_only": lambda: create_only,
                "fake_preflight_fail": lambda: preflight_fail,
            },
            clear=False,
        ):
            with self.assertRaises(FeatureNotSupportedError):
                await AsyncSandboxClient("fake_create_only").create_snapshot(
                    "snap-1", wait=True
                )
            with self.assertRaises(FeatureNotSupportedError):
                await AsyncSandboxClient("fake_preflight_fail").create_snapshot(
                    "snap-1", if_exists="return"
                )
        self.assertFalse(create_only.create_called)
        self.assertFalse(preflight_fail.create_called)


class _DeletableSnapshotBackend(_FakeSnapshotBackend):

    def __init__(self) -> None:
        super().__init__()
        self.delete_calls: list[str] = []
        self.events: list[str] = []
        self.on_delete: Callable[[str], None] | None = None

    def create_snapshot(self, name: str, **kwargs: Any) -> SnapshotInfo:
        self.events.append(f"create:{len(self.create_calls) + 1}")
        return super().create_snapshot(name, **kwargs)

    def delete_snapshot(self, snapshot_id: str) -> None:
        self.delete_calls.append(snapshot_id)
        self.events.append(f"delete:{snapshot_id}")
        if self.on_delete is not None:
            self.on_delete(snapshot_id)


class RebuildOnFailureSnapshotTests(unittest.TestCase):

    def test_validation_errors(self) -> None:
        create_only = _FakeSnapshotBackend()
        with mock.patch.dict(
            "bespokelabs.sandbox.backends.BACKENDS",
            {"fake_nodelete": lambda: create_only},
            clear=False,
        ):
            client = SandboxClient("fake_nodelete")
            with self.assertRaises(ValueError):
                client.create_snapshot("s", wait=False, rebuild_on_failure=True)
            with self.assertRaises(ValueError):
                client.create_snapshot(
                    "s",
                    wait=True,
                    rebuild_on_failure="yes",  # type: ignore[arg-type]
                )
            with self.assertRaises(FeatureNotSupportedError):
                client.create_snapshot("s", wait=True, rebuild_on_failure=True)
        self.assertEqual(create_only.create_calls, [])

    def test_rebuilds_owned_failed_snapshot_once_and_succeeds(self) -> None:
        backend = _DeletableSnapshotBackend()
        backend.create_responses = [
            SnapshotInfo(snapshot_id="s-1", backend="fake", state="building"),
            SnapshotInfo(snapshot_id="s-2", backend="fake", state="building"),
        ]
        backend.get_responses = [
            SnapshotInfo(
                snapshot_id="s-1",
                backend="fake",
                state="build_failed",
                details={"error_reason": "transient pull error"},
            ),
            SnapshotInfo(snapshot_id="s-2", backend="fake", state="active"),
        ]
        with (
            mock.patch.dict(
                "bespokelabs.sandbox.backends.BACKENDS",
                {"fake_del": lambda: backend},
                clear=False,
            ),
            mock.patch("bespokelabs.sandbox.sandbox.time.sleep"),
        ):
            result = SandboxClient("fake_del").create_snapshot(
                "snap",
                image="python:3.12",
                wait=True,
                poll_interval_secs=0.1,
                rebuild_on_failure=True,
            )
        self.assertEqual(result.snapshot_id, "s-2")
        self.assertEqual(result.state, "active")
        self.assertEqual(backend.delete_calls, ["s-1"])
        self.assertEqual(len(backend.create_calls), 2)
        self.assertEqual(backend.events, ["create:1", "delete:s-1", "create:2"])

    def test_second_failure_raises_without_second_delete(self) -> None:
        backend = _DeletableSnapshotBackend()
        backend.create_responses = [
            SnapshotInfo(
                snapshot_id="s-1", backend="fake", state="build_failed"
            ),
            SnapshotInfo(
                snapshot_id="s-2", backend="fake", state="build_failed"
            ),
        ]
        with mock.patch.dict(
            "bespokelabs.sandbox.backends.BACKENDS",
            {"fake_del": lambda: backend},
            clear=False,
        ):
            with self.assertRaises(SandboxCreationError):
                SandboxClient("fake_del").create_snapshot(
                    "snap", wait=True, rebuild_on_failure=True
                )
        self.assertEqual(backend.delete_calls, ["s-1"])
        self.assertEqual(len(backend.create_calls), 2)
        self.assertEqual(backend.events, ["create:1", "delete:s-1", "create:2"])

    def test_unowned_conflict_snapshot_is_not_deleted(self) -> None:
        backend = _DeletableSnapshotBackend()
        backend.create_responses = [SandboxConflictError("exists")]
        backend.get_responses = [
            SnapshotInfo(
                snapshot_id="s-other", backend="fake", state="build_failed"
            )
        ]
        with mock.patch.dict(
            "bespokelabs.sandbox.backends.BACKENDS",
            {"fake_del": lambda: backend},
            clear=False,
        ):
            with self.assertRaises(SandboxCreationError):
                SandboxClient("fake_del").create_snapshot(
                    "snap",
                    if_exists="return",
                    wait=True,
                    rebuild_on_failure=True,
                )
        self.assertEqual(backend.delete_calls, [])
        self.assertEqual(len(backend.create_calls), 1)

    def test_poll_auth_error_does_not_delete_snapshot(self) -> None:
        from bespokelabs.sandbox import SandboxAuthenticationError

        backend = _DeletableSnapshotBackend()
        backend.create_responses = [
            SnapshotInfo(snapshot_id="s-1", backend="fake", state="building")
        ]
        backend.get_responses = [SandboxAuthenticationError("token expired")]
        with (
            mock.patch.dict(
                "bespokelabs.sandbox.backends.BACKENDS",
                {"fake_del": lambda: backend},
                clear=False,
            ),
            mock.patch("bespokelabs.sandbox.sandbox.time.sleep"),
        ):
            with self.assertRaises(SandboxAuthenticationError):
                SandboxClient("fake_del").create_snapshot(
                    "snap",
                    wait=True,
                    poll_interval_secs=0.1,
                    rebuild_on_failure=True,
                )
        self.assertEqual(backend.delete_calls, [])
        self.assertEqual(len(backend.create_calls), 1)

    def test_slow_delete_past_deadline_skips_second_create(self) -> None:
        now = 0.0

        def clock() -> float:
            return now

        def slow_delete(_snapshot_id: str) -> None:
            nonlocal now
            now = 2.0

        backend = _DeletableSnapshotBackend()
        backend.on_delete = slow_delete
        backend.create_responses = [
            SnapshotInfo(
                snapshot_id="s-1", backend="fake", state="build_failed"
            )
        ]
        with (
            mock.patch.dict(
                "bespokelabs.sandbox.backends.BACKENDS",
                {"fake_del": lambda: backend},
                clear=False,
            ),
            mock.patch("bespokelabs.sandbox.sandbox._snapshot_clock", clock),
        ):
            with self.assertRaises(SandboxCreationError):
                SandboxClient("fake_del").create_snapshot(
                    "snap",
                    wait=True,
                    timeout_secs=1.0,
                    rebuild_on_failure=True,
                )
        self.assertEqual(backend.delete_calls, ["s-1"])
        self.assertEqual(len(backend.create_calls), 1)


class AsyncRebuildOnFailureSnapshotTests(unittest.IsolatedAsyncioTestCase):

    async def test_async_rebuilds_owned_failed_snapshot_once(self) -> None:
        backend = _DeletableSnapshotBackend()
        backend.create_responses = [
            SnapshotInfo(
                snapshot_id="s-1", backend="fake", state="build_failed"
            ),
            SnapshotInfo(snapshot_id="s-2", backend="fake", state="active"),
        ]
        with mock.patch.dict(
            "bespokelabs.sandbox.backends.BACKENDS",
            {"fake_del": lambda: backend},
            clear=False,
        ):
            result = await AsyncSandboxClient("fake_del").create_snapshot(
                "snap", wait=True, rebuild_on_failure=True
            )
        self.assertEqual(result.snapshot_id, "s-2")
        self.assertEqual(backend.delete_calls, ["s-1"])
        self.assertEqual(len(backend.create_calls), 2)
        self.assertEqual(backend.events, ["create:1", "delete:s-1", "create:2"])


if __name__ == "__main__":
    unittest.main()
