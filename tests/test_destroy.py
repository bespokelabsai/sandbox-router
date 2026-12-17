"""Unit tests for bounded, idempotent, retrying Sandbox.destroy()."""

from __future__ import annotations

import threading
import time
import unittest
from dataclasses import FrozenInstanceError
from unittest import mock

from bespokelabs.sandbox import (
    AsyncSandbox,
    DestroyResult,
    ErrorOutcome,
    Sandbox,
    SandboxAuthenticationError,
    SandboxConfig,
    SandboxConfigurationError,
    SandboxError,
    SandboxNotFoundError,
    SandboxRateLimitError,
    SandboxTimeoutError,
)
from bespokelabs.sandbox.backends.daytona import DaytonaSession
from bespokelabs.sandbox.control_plane.service import _destroy_runtime


class _StubSession:
    """Minimal session stub whose destroy() can succeed, fail, or block."""

    def __init__(self, behavior=None) -> None:
        self._behavior = behavior
        self.calls = 0

    def destroy(self) -> None:
        self.calls += 1
        if callable(self._behavior):
            self._behavior(self.calls)
        elif isinstance(self._behavior, BaseException):
            raise self._behavior


class _TimeoutAwareSession:
    """Session stub accepting an explicit timeout keyword argument."""

    def __init__(self) -> None:
        self.timeouts: list[float | None] = []

    def destroy(self, *, timeout: float | None = None) -> None:
        self.timeouts.append(timeout)


def _sandbox(session: object, backend: str = "stub") -> Sandbox:
    return Sandbox._from_session(
        backend, session, SandboxConfig(backend=backend)
    )


class DestroyResultTests(unittest.TestCase):

    def test_destroy_result_is_frozen(self) -> None:
        res = DestroyResult(gone=True, outcome=ErrorOutcome.SUCCEEDED)
        self.assertTrue(res.gone)
        self.assertIs(res.outcome, ErrorOutcome.SUCCEEDED)
        with self.assertRaises(FrozenInstanceError):
            res.gone = False  # type: ignore[misc]


class SandboxDestroyTests(unittest.TestCase):

    def test_sandbox_error_rejects_succeeded_outcome(self) -> None:
        with self.assertRaises(ValueError):
            SandboxError("cannot succeed", outcome=ErrorOutcome.SUCCEEDED)
        with self.assertRaises(ValueError):
            SandboxError("cannot succeed", outcome="succeeded")

    def test_validation_rejects_invalid_args(self) -> None:
        session = _StubSession()
        sb = _sandbox(session)
        for bad_timeout in (
            0,
            -1,
            -0.01,
            float("nan"),
            float("inf"),
            True,
            False,
            "1",
        ):
            with self.assertRaises(SandboxConfigurationError):
                sb.destroy(timeout_secs=bad_timeout)  # type: ignore[arg-type]
        for bad_retries in (-1, -5, True, False, 1.5, "1"):
            with self.assertRaises(SandboxConfigurationError):
                sb.destroy(retries=bad_retries)  # type: ignore[arg-type]
        self.assertEqual(session.calls, 0)
        self.assertTrue(sb.is_alive)

    def test_success_and_idempotent_second_call(self) -> None:
        session = _StubSession()
        sb = _sandbox(session)

        first = sb.destroy()
        self.assertEqual(
            first, DestroyResult(gone=True, outcome=ErrorOutcome.SUCCEEDED)
        )
        self.assertFalse(sb.is_alive)
        self.assertEqual(session.calls, 1)

        second = sb.destroy()
        self.assertEqual(
            second, DestroyResult(gone=True, outcome=ErrorOutcome.SUCCEEDED)
        )
        self.assertEqual(session.calls, 1)

    def test_not_found_treated_as_already_gone(self) -> None:
        session = _StubSession(
            SandboxNotFoundError(
                "already deleted", backend="stub", op="destroy"
            )
        )
        sb = _sandbox(session)

        res = sb.destroy()
        self.assertEqual(
            res, DestroyResult(gone=True, outcome=ErrorOutcome.SUCCEEDED)
        )
        self.assertFalse(sb.is_alive)
        self.assertEqual(session.calls, 1)

        # Subsequent call stays idempotent and skips backend.
        self.assertEqual(
            sb.destroy(),
            DestroyResult(gone=True, outcome=ErrorOutcome.SUCCEEDED),
        )
        self.assertEqual(session.calls, 1)

    def test_uncertain_not_found_is_not_treated_as_gone(self) -> None:
        err = SandboxNotFoundError(
            "uncertain", outcome=ErrorOutcome.UNKNOWN, backend="stub"
        )
        session = _StubSession(err)
        sb = _sandbox(session)

        with self.assertRaises(SandboxNotFoundError) as ctx:
            sb.destroy()
        self.assertIs(ctx.exception, err)
        self.assertTrue(sb.is_alive)
        self.assertEqual(session.calls, 1)

    def test_hung_provider_returns_promptly_with_unknown_and_no_retry(
        self,
    ) -> None:
        release = threading.Event()
        session = _StubSession(lambda _n: release.wait(timeout=5.0))
        sb = _sandbox(session)

        start = time.monotonic()
        try:
            res = sb.destroy(timeout_secs=0.05, retries=3)
            elapsed = time.monotonic() - start
            self.assertTrue(sb.is_alive)
        finally:
            release.set()

        self.assertEqual(
            res, DestroyResult(gone=False, outcome=ErrorOutcome.UNKNOWN)
        )
        self.assertEqual(session.calls, 1)
        self.assertLess(elapsed, 0.5)

    def test_backend_timeout_error_with_unknown_outcome_does_not_retry(
        self,
    ) -> None:
        session = _StubSession(
            SandboxTimeoutError(
                "request timed out",
                backend="stub",
                op="destroy",
                outcome=ErrorOutcome.UNKNOWN,
            )
        )
        sb = _sandbox(session)

        res = sb.destroy(timeout_secs=5.0, retries=3)
        self.assertEqual(
            res, DestroyResult(gone=False, outcome=ErrorOutcome.UNKNOWN)
        )
        self.assertTrue(sb.is_alive)
        self.assertEqual(session.calls, 1)

    def test_two_retryable_errors_then_success(self) -> None:
        def _flaky(attempt: int) -> None:
            if attempt <= 2:
                raise SandboxRateLimitError(
                    "429",
                    backend="stub",
                    op="destroy",
                    outcome=ErrorOutcome.FAILED,
                )

        session = _StubSession(_flaky)
        sb = _sandbox(session)

        with mock.patch("bespokelabs.sandbox.sandbox.time.sleep") as sleep_mock:
            res = sb.destroy(timeout_secs=10.0, retries=3)

        self.assertEqual(
            res, DestroyResult(gone=True, outcome=ErrorOutcome.SUCCEEDED)
        )
        self.assertFalse(sb.is_alive)
        self.assertEqual(session.calls, 3)
        self.assertEqual(sleep_mock.call_count, 2)

    def test_retryable_errors_exhausted_raises_and_stays_alive(self) -> None:
        err = SandboxRateLimitError(
            "429", backend="stub", op="destroy", outcome=ErrorOutcome.FAILED
        )
        session = _StubSession(err)
        sb = _sandbox(session)

        with mock.patch("bespokelabs.sandbox.sandbox.time.sleep") as sleep_mock:
            with self.assertRaises(SandboxRateLimitError) as ctx:
                sb.destroy(timeout_secs=10.0, retries=2)

        self.assertIs(ctx.exception, err)
        self.assertTrue(sb.is_alive)
        self.assertEqual(session.calls, 3)
        self.assertEqual(sleep_mock.call_count, 2)

    def test_non_retryable_error_does_not_retry(self) -> None:
        err = SandboxAuthenticationError(
            "bad key", backend="stub", op="destroy"
        )
        session = _StubSession(err)
        sb = _sandbox(session)

        with mock.patch("bespokelabs.sandbox.sandbox.time.sleep") as sleep_mock:
            with self.assertRaises(SandboxAuthenticationError) as ctx:
                sb.destroy(timeout_secs=10.0, retries=3)

        self.assertIs(ctx.exception, err)
        self.assertTrue(sb.is_alive)
        self.assertEqual(session.calls, 1)
        sleep_mock.assert_not_called()

    def test_second_destroy_reuses_inflight_worker_after_timeout(self) -> None:
        started = threading.Event()
        release = threading.Event()

        def _slow(_n: int) -> None:
            started.set()
            release.wait(timeout=5.0)

        session = _StubSession(_slow)
        sb = _sandbox(session)

        first = sb.destroy(timeout_secs=0.05, retries=3)
        self.assertEqual(
            first, DestroyResult(gone=False, outcome=ErrorOutcome.UNKNOWN)
        )
        self.assertTrue(started.is_set())
        self.assertEqual(session.calls, 1)

        second_result: list[DestroyResult] = []
        second_thread = threading.Thread(
            target=lambda: second_result.append(sb.destroy(timeout_secs=5.0)),
            daemon=True,
        )
        second_thread.start()
        second_thread.join(timeout=0.05)
        self.assertTrue(second_thread.is_alive())
        self.assertEqual(session.calls, 1)

        release.set()
        second_thread.join(timeout=5.0)
        self.assertFalse(second_thread.is_alive())
        self.assertEqual(
            second_result,
            [DestroyResult(gone=True, outcome=ErrorOutcome.SUCCEEDED)],
        )
        self.assertEqual(session.calls, 1)
        self.assertFalse(sb.is_alive)

    def test_timeout_secs_none_runs_unbounded(self) -> None:
        started = threading.Event()
        release = threading.Event()
        timeouts: list[float | None] = []

        class _BlockingTimeoutSession:

            def destroy(self, *, timeout: float | None = None) -> None:
                timeouts.append(timeout)
                started.set()
                release.wait(timeout=5.0)

        sb = _sandbox(_BlockingTimeoutSession())
        results: list[DestroyResult] = []
        caller = threading.Thread(
            target=lambda: results.append(sb.destroy(timeout_secs=None)),
            daemon=True,
        )
        caller.start()
        self.assertTrue(started.wait(timeout=2.0))
        caller.join(timeout=0.1)
        self.assertTrue(caller.is_alive())

        release.set()
        caller.join(timeout=5.0)
        self.assertFalse(caller.is_alive())
        self.assertEqual(
            results, [DestroyResult(gone=True, outcome=ErrorOutcome.SUCCEEDED)]
        )
        self.assertEqual(timeouts, [None])

    def test_timeout_forwarded_to_timeout_aware_session(self) -> None:
        session = _TimeoutAwareSession()
        sb = _sandbox(session)

        res = sb.destroy(timeout_secs=12.0)
        self.assertEqual(
            res, DestroyResult(gone=True, outcome=ErrorOutcome.SUCCEEDED)
        )
        self.assertEqual(len(session.timeouts), 1)
        self.assertIsNotNone(session.timeouts[0])
        assert session.timeouts[0] is not None
        self.assertGreater(session.timeouts[0], 0.0)
        self.assertLessEqual(session.timeouts[0], 12.0)

    def test_context_manager_does_not_mask_body_exception(self) -> None:
        session = _StubSession(SandboxAuthenticationError("bad key"))
        sb = _sandbox(session)

        with self.assertRaisesRegex(RuntimeError, "body boom"):
            with sb:
                raise RuntimeError("body boom")

        self.assertEqual(session.calls, 1)

    def test_daytona_session_forwards_timeout_only_when_accepted(self) -> None:
        class _ClientWithTimeout:

            def __init__(self) -> None:
                self.calls: list[tuple[object, float]] = []

            def delete(self, sandbox: object, timeout: float = 60) -> None:
                self.calls.append((sandbox, timeout))

        class _ClientWithoutTimeout:

            def __init__(self) -> None:
                self.calls: list[object] = []

            def delete(self, sandbox: object) -> None:
                self.calls.append(sandbox)

        c1 = _ClientWithTimeout()
        s1 = DaytonaSession(client=c1, sandbox=object())
        s1.destroy(timeout=7.5)
        self.assertEqual(len(c1.calls), 1)
        self.assertEqual(c1.calls[0][1], 7.5)

        s1_unbounded = DaytonaSession(client=c1, sandbox=object())
        s1_unbounded.destroy(timeout=None)
        self.assertEqual(len(c1.calls), 2)
        self.assertEqual(c1.calls[1][1], 0)

        c2 = _ClientWithoutTimeout()
        s2 = DaytonaSession(client=c2, sandbox=object())
        s2.destroy(timeout=7.5)
        self.assertEqual(len(c2.calls), 1)

    def test_control_plane_helper_raises_on_unknown_destroy_result(
        self,
    ) -> None:
        class _Runtime:
            backend_name = "stub"

            def __init__(self, result: object) -> None:
                self._result = result

            def destroy(self) -> object:
                return self._result

        _destroy_runtime(_Runtime(None))
        _destroy_runtime(
            _Runtime(DestroyResult(gone=True, outcome=ErrorOutcome.SUCCEEDED))
        )
        with self.assertRaises(SandboxTimeoutError) as ctx:
            _destroy_runtime(
                _Runtime(
                    DestroyResult(gone=False, outcome=ErrorOutcome.UNKNOWN)
                )
            )
        self.assertIs(ctx.exception.outcome, ErrorOutcome.UNKNOWN)


class AsyncSandboxDestroyTests(unittest.IsolatedAsyncioTestCase):

    async def test_async_destroy_retries_and_is_idempotent(self) -> None:
        def _flaky(attempt: int) -> None:
            if attempt == 1:
                raise SandboxRateLimitError("429", outcome=ErrorOutcome.FAILED)

        session = _StubSession(_flaky)
        sb = AsyncSandbox(_sandbox(session))

        with mock.patch("bespokelabs.sandbox.sandbox.time.sleep"):
            first = await sb.destroy(timeout_secs=5.0, retries=2)
        self.assertEqual(
            first, DestroyResult(gone=True, outcome=ErrorOutcome.SUCCEEDED)
        )
        self.assertEqual(session.calls, 2)

        second = await sb.destroy()
        self.assertEqual(
            second, DestroyResult(gone=True, outcome=ErrorOutcome.SUCCEEDED)
        )
        self.assertEqual(session.calls, 2)

    async def test_async_destroy_timeout_returns_unknown(self) -> None:
        release = threading.Event()
        session = _StubSession(lambda _n: release.wait(timeout=5.0))
        sb = AsyncSandbox(_sandbox(session))

        try:
            res = await sb.destroy(timeout_secs=0.05, retries=3)
            self.assertTrue(sb.is_alive)
        finally:
            release.set()

        self.assertEqual(
            res, DestroyResult(gone=False, outcome=ErrorOutcome.UNKNOWN)
        )
        self.assertEqual(session.calls, 1)


if __name__ == "__main__":
    unittest.main()
