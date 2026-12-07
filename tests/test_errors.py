"""Tests for the structured error taxonomy in bespokelabs.sandbox.exceptions."""

from __future__ import annotations

import unittest

from pydantic import BaseModel

from bespokelabs.sandbox import (
    BackendNotInstalledError,
    CommandFailedError,
    ErrorCode,
    ErrorOutcome,
    FeatureNotSupportedError,
    Sandbox,
    SandboxAuthenticationError,
    SandboxCapacityError,
    SandboxConfigurationError,
    SandboxConnectionError,
    SandboxCreationError,
    SandboxError,
    SandboxExecutionError,
    SandboxNotFoundError,
    SandboxQuotaError,
    SandboxRateLimitError,
    SandboxTimeoutError,
    WorkspaceError,
)


class BackwardCompatTests(unittest.TestCase):

    def test_plain_message_unchanged(self) -> None:
        err = SandboxError("boom")
        self.assertEqual(str(err), "boom")
        self.assertEqual(err.message, "boom")
        self.assertEqual(err.code, ErrorCode.UNKNOWN)
        self.assertFalse(err.retryable)
        self.assertEqual(err.context, {})
        self.assertIsNone(err.backend)
        self.assertIsNone(err.op)
        self.assertEqual(err.outcome, ErrorOutcome.FAILED)

    def test_subclass_plain_message_has_no_suffix(self) -> None:
        # Even though subclasses carry a non-UNKNOWN code, a bare message must
        # render exactly as before (no structured fields -> no suffix).
        self.assertEqual(str(SandboxCreationError("nope")), "nope")
        self.assertEqual(str(SandboxExecutionError("nope")), "nope")

    def test_provider_authentication_remains_a_creation_error(self) -> None:
        self.assertIsInstance(
            SandboxAuthenticationError("nope"), SandboxCreationError
        )


class StructuredContextTests(unittest.TestCase):

    def test_enriched_str_includes_fields(self) -> None:
        err = SandboxCreationError(
            "create failed",
            backend="daytona",
            op="create",
            context={"exit_code": 1},
        )
        s = str(err)
        self.assertIn("create failed", s)
        self.assertIn("backend=daytona", s)
        self.assertIn("op=create", s)
        self.assertIn("code=creation_failed", s)
        self.assertIn("exit_code=1", s)

    def test_retryable_shown_only_when_true(self) -> None:
        self.assertIn("retryable", str(SandboxTimeoutError("t", op="exec")))
        self.assertNotIn(
            "retryable", str(SandboxCreationError("c", op="create"))
        )

    def test_cause_is_preserved(self) -> None:
        root = ValueError("root")
        try:
            try:
                raise root
            except ValueError as exc:
                raise SandboxCreationError("wrapped", backend="modal") from exc
        except SandboxCreationError as e:
            self.assertIs(e.__cause__, root)

    def test_per_instance_overrides(self) -> None:
        err = SandboxCreationError(
            "x", retryable=True, code=ErrorCode.CONNECTION
        )
        self.assertTrue(err.retryable)
        self.assertEqual(err.code, ErrorCode.CONNECTION)


class SubclassDefaultsTests(unittest.TestCase):

    def test_codes_and_retryability(self) -> None:
        cases = [
            (BackendNotInstalledError, ErrorCode.BACKEND_NOT_INSTALLED, False),
            (SandboxConfigurationError, ErrorCode.CONFIGURATION, False),
            (SandboxCreationError, ErrorCode.CREATION_FAILED, False),
            (SandboxExecutionError, ErrorCode.EXECUTION_FAILED, False),
            (CommandFailedError, ErrorCode.COMMAND_FAILED, False),
            (SandboxTimeoutError, ErrorCode.TIMEOUT, True),
            (SandboxConnectionError, ErrorCode.CONNECTION, True),
            (
                SandboxAuthenticationError,
                ErrorCode.AUTHENTICATION,
                False,
            ),
            (SandboxNotFoundError, ErrorCode.NOT_FOUND, False),
            (FeatureNotSupportedError, ErrorCode.FEATURE_NOT_SUPPORTED, False),
            (WorkspaceError, ErrorCode.WORKSPACE, False),
            (SandboxQuotaError, ErrorCode.QUOTA_EXCEEDED, False),
            (SandboxRateLimitError, ErrorCode.RATE_LIMITED, True),
            (SandboxCapacityError, ErrorCode.CAPACITY_UNAVAILABLE, True),
        ]
        for cls, code, retryable in cases:
            err = cls("msg")
            self.assertEqual(err.code, code, cls.__name__)
            self.assertEqual(err.retryable, retryable, cls.__name__)
            self.assertIsInstance(err, SandboxError, cls.__name__)

    def test_command_failed_is_execution_error_and_carries_fields(self) -> None:
        err = CommandFailedError(
            "boom", exit_code=42, stdout="out", stderr="err"
        )
        self.assertIsInstance(err, SandboxExecutionError)
        self.assertEqual(err.exit_code, 42)
        self.assertEqual(err.stdout, "out")
        self.assertEqual(err.stderr, "err")
        self.assertEqual(err.context["exit_code"], 42)


class IntegrationTests(unittest.TestCase):

    def test_unknown_backend_is_configuration_error(self) -> None:
        with self.assertRaises(SandboxConfigurationError) as ctx:
            Sandbox("not-a-backend")
        # Still catchable as the base type (backward compatible).
        self.assertIsInstance(ctx.exception, SandboxError)
        self.assertEqual(ctx.exception.context.get("backend"), "not-a-backend")

    def test_nonzero_exit_with_return_type_raises_command_failed(self) -> None:
        class M(BaseModel):
            x: int = 0

        with Sandbox("local") as sb:
            with self.assertRaises(CommandFailedError) as ctx:
                sb.execute_command(
                    "sh", ["-c", "echo bad >&2; exit 3"], return_type=M
                )
        err = ctx.exception
        self.assertEqual(err.exit_code, 3)
        self.assertEqual(err.code, ErrorCode.COMMAND_FAILED)
        self.assertIn("exit_code", err.context)
        # Old code catching SandboxExecutionError still works.
        self.assertIsInstance(err, SandboxExecutionError)


class BackendErrorClassificationTests(unittest.TestCase):
    """Normalized multi-cloud error taxonomy across backend classifiers."""

    def test_e2b_error_classification(self) -> None:
        from bespokelabs.sandbox.backends.e2b import _classify_e2b_error

        class _StatusError(Exception):

            def __init__(self, msg: str, status_code: int) -> None:
                super().__init__(msg)
                self.status_code = status_code

        cases = [
            (_StatusError("bad key", 401), SandboxAuthenticationError),
            (_StatusError("rate limited", 429), SandboxRateLimitError),
            (RuntimeError("account quota exceeded"), SandboxQuotaError),
            (_StatusError("no capacity", 503), SandboxCapacityError),
            (_StatusError("missing", 404), SandboxNotFoundError),
            (TimeoutError("timed out"), SandboxTimeoutError),
            (ConnectionError("reset"), SandboxConnectionError),
            (RuntimeError("boom"), SandboxCreationError),
        ]
        for exc, expected in cases:
            with self.subTest(exc=exc):
                err = _classify_e2b_error(
                    exc, op="create", default_msg=f"e2b: {exc}"
                )
                self.assertIs(type(err), expected)
                self.assertEqual(err.backend, "e2b")
                self.assertEqual(err.op, "create")

    def test_modal_error_classification(self) -> None:
        from bespokelabs.sandbox.backends.modal import _classify_modal_error

        AuthError = type("AuthError", (Exception,), {})
        NotFoundError = type("NotFoundError", (Exception,), {})
        RateLimitError = type("RateLimitError", (Exception,), {})
        QuotaExceededError = type("QuotaExceededError", (Exception,), {})
        ResourceExhaustedError = type(
            "ResourceExhaustedError", (Exception,), {}
        )

        cases = [
            (AuthError("bad token"), SandboxAuthenticationError),
            (
                RuntimeError("insufficient permissions for workspace"),
                SandboxAuthenticationError,
            ),
            (NotFoundError("sbx-1"), SandboxNotFoundError),
            (RateLimitError("slow down"), SandboxRateLimitError),
            (QuotaExceededError("limit"), SandboxQuotaError),
            (ResourceExhaustedError("no H100"), SandboxCapacityError),
            (
                RuntimeError("insufficient capacity in region"),
                SandboxCapacityError,
            ),
            (TimeoutError("deadline"), SandboxTimeoutError),
            (ConnectionError("dropped"), SandboxConnectionError),
            (RuntimeError("other"), SandboxExecutionError),
        ]
        for exc, expected in cases:
            with self.subTest(exc=exc):
                err = _classify_modal_error(
                    exc, op="execute_command", default_msg=str(exc)
                )
                self.assertIsInstance(err, expected)
                self.assertEqual(err.backend, "modal")

    def test_docker_error_classification(self) -> None:
        from bespokelabs.sandbox.backends.docker import _classify_docker_error

        NotFound = type("NotFound", (Exception,), {})

        class _ApiError(Exception):

            def __init__(self, msg: str, status_code: int) -> None:
                super().__init__(msg)
                self.status_code = status_code

        cases = [
            (NotFound("no such container"), "resume", SandboxNotFoundError),
            (_ApiError("toomanyrequests", 429), "pull", SandboxRateLimitError),
            (
                RuntimeError("no space left on device"),
                "create",
                SandboxQuotaError,
            ),
            (
                _ApiError("service unavailable", 503),
                "create",
                SandboxCapacityError,
            ),
            (
                TimeoutError("read timed out"),
                "execute_code",
                SandboxTimeoutError,
            ),
            (RuntimeError("daemon down"), "connect", SandboxConnectionError),
        ]
        for exc, op, expected in cases:
            with self.subTest(exc=exc, op=op):
                err = _classify_docker_error(exc, op=op, default_msg=str(exc))
                self.assertIsInstance(err, expected)
                self.assertEqual(err.backend, "docker")

    def test_runpod_error_classification(self) -> None:
        from bespokelabs.sandbox.backends.runpod import (
            _classify_runpod_error,
            _RunpodApiError,
        )

        cases = [
            (
                _RunpodApiError("unauthorized", status_code=401),
                SandboxAuthenticationError,
            ),
            (
                _RunpodApiError("not found", status_code=404),
                SandboxNotFoundError,
            ),
            (
                _RunpodApiError("too many requests", status_code=429),
                SandboxRateLimitError,
            ),
            (
                _RunpodApiError("insufficient funds", status_code=400),
                SandboxQuotaError,
            ),
            (
                _RunpodApiError("no GPUs available", status_code=503),
                SandboxCapacityError,
            ),
            (
                _RunpodApiError("Could not connect to the RunPod API"),
                SandboxConnectionError,
            ),
        ]
        for exc, expected in cases:
            with self.subTest(exc=exc):
                err = _classify_runpod_error(
                    exc, op="create", default_msg=str(exc)
                )
                self.assertIsInstance(err, expected)
                self.assertEqual(err.backend, "runpod")

    def test_gcp_batch_quota_rate_limit_and_capacity(self) -> None:
        from bespokelabs.sandbox.backends.gcp_batch import _classify

        TooManyRequests = type("TooManyRequests", (Exception,), {})
        ResourceExhausted = type("ResourceExhausted", (Exception,), {})
        ServiceUnavailable = type("ServiceUnavailable", (Exception,), {})

        self.assertIsInstance(
            _classify(TooManyRequests("429"), "submit_job"),
            SandboxRateLimitError,
        )
        self.assertIsInstance(
            _classify(ResourceExhausted("Quota CPUS exceeded"), "submit_job"),
            SandboxQuotaError,
        )
        self.assertIsInstance(
            _classify(ResourceExhausted("rate limit exceeded"), "submit_job"),
            SandboxRateLimitError,
        )
        self.assertIsInstance(
            _classify(
                ResourceExhausted("zone does not have enough resources"),
                "submit_job",
            ),
            SandboxCapacityError,
        )
        self.assertIsInstance(
            _classify(ServiceUnavailable("503"), "submit_job"),
            SandboxConnectionError,
        )

    def test_daytona_file_methods_classify_errors(self) -> None:
        import tempfile
        from unittest import mock

        from bespokelabs.sandbox.backends.daytona import DaytonaSession

        sandbox = mock.MagicMock()
        sandbox.fs.list_files.side_effect = TimeoutError("list timeout")
        sandbox.fs.download_file.side_effect = ConnectionError("read reset")
        sandbox.fs.upload_file.side_effect = RuntimeError("429 rate limit")
        session = DaytonaSession(client=mock.MagicMock(), sandbox=sandbox)

        with self.assertRaises(SandboxTimeoutError) as ctx_list:
            session.list_files("/")
        self.assertEqual(ctx_list.exception.backend, "daytona")
        self.assertEqual(ctx_list.exception.op, "list_files")

        with self.assertRaises(SandboxConnectionError) as ctx_read:
            session.read_file("/a.txt")
        self.assertEqual(ctx_read.exception.op, "read_file")

        with self.assertRaises(SandboxRateLimitError) as ctx_write:
            session.write_file("/a.txt", "hello")
        self.assertEqual(ctx_write.exception.op, "write_file")

        with tempfile.NamedTemporaryFile() as tmp:
            with self.assertRaises(SandboxRateLimitError) as ctx_up:
                session.upload_file(tmp.name, "/a.txt")
            self.assertEqual(ctx_up.exception.op, "upload_file")

            with self.assertRaises(SandboxConnectionError) as ctx_down:
                session.download_file("/a.txt", tmp.name)
            self.assertEqual(ctx_down.exception.op, "download_file")


if __name__ == "__main__":
    unittest.main()
