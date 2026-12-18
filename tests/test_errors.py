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
    SandboxConflictError,
    SandboxConnectionError,
    SandboxCreationError,
    SandboxError,
    SandboxExecutionError,
    SandboxNotFoundError,
    SandboxPathNotFoundError,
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

    def test_timeout_error_inherits_builtin_timeout_error(self) -> None:
        err = SandboxTimeoutError("x")
        self.assertIsInstance(err, TimeoutError)
        self.assertIsInstance(err, SandboxError)
        self.assertIsInstance(SandboxTimeoutError(), TimeoutError)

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
            (SandboxPathNotFoundError, ErrorCode.PATH_NOT_FOUND, False),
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

    def test_not_found_resource_defaults_and_provider_message(self) -> None:
        sb_err = SandboxNotFoundError("sandbox missing")
        self.assertEqual(sb_err.code, ErrorCode.NOT_FOUND)
        self.assertEqual(sb_err.context.get("resource"), "sandbox")
        self.assertIsNone(sb_err.provider_message)

        path_err = SandboxPathNotFoundError(
            "file missing", provider_message="ENOENT"
        )
        self.assertEqual(path_err.code, ErrorCode.PATH_NOT_FOUND)
        self.assertEqual(path_err.context.get("resource"), "path")
        self.assertEqual(path_err.provider_message, "ENOENT")
        self.assertNotIsInstance(path_err, SandboxNotFoundError)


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

    def test_daytona_path_vs_sandbox_not_found_and_provider_message(
        self,
    ) -> None:
        import sys
        import types
        from unittest import mock

        from bespokelabs.sandbox.backends.daytona import (
            DaytonaSession,
            _classify_daytona_error,
        )

        class _DaytonaNotFoundError(Exception):
            status_code = 404

        class _DaytonaAuthError(Exception):
            status_code = 401

        errors_mod = types.ModuleType("daytona.common.errors")
        errors_mod.DaytonaAuthenticationError = _DaytonaAuthError  # type: ignore[attr-defined]
        errors_mod.DaytonaConnectionError = type("DC", (Exception,), {})  # type: ignore[attr-defined]
        errors_mod.DaytonaForbiddenError = type("DF", (Exception,), {})  # type: ignore[attr-defined]
        errors_mod.DaytonaNotFoundError = _DaytonaNotFoundError  # type: ignore[attr-defined]
        errors_mod.DaytonaTimeoutError = type("DT", (Exception,), {})  # type: ignore[attr-defined]
        errors_mod.DaytonaRateLimitError = type("DR", (Exception,), {})  # type: ignore[attr-defined]
        modules = {
            "daytona": types.ModuleType("daytona"),
            "daytona.common": types.ModuleType("daytona.common"),
            "daytona.common.errors": errors_mod,
        }

        with mock.patch.dict(sys.modules, modules):
            sandbox = mock.MagicMock()
            session = DaytonaSession(client=mock.MagicMock(), sandbox=sandbox)

            # Missing file inside live sandbox -> SandboxPathNotFoundError.
            for raw in (
                _DaytonaNotFoundError("file /workspace/missing.txt not found"),
                _DaytonaNotFoundError("path /sandbox/missing.txt not found"),
                FileNotFoundError("no such file or directory: /tmp/nope"),
            ):
                sandbox.fs.download_file.side_effect = raw
                with self.assertRaises(SandboxPathNotFoundError) as ctx:
                    session.read_file("/workspace/missing.txt")
                self.assertEqual(ctx.exception.code, ErrorCode.PATH_NOT_FOUND)
                self.assertEqual(ctx.exception.context["resource"], "path")
                self.assertEqual(ctx.exception.provider_message, str(raw))
                self.assertIn(str(raw), str(ctx.exception))

            # Missing or terminated sandbox -> SandboxNotFoundError.
            for raw in (
                _DaytonaNotFoundError("Sandbox sbx-123 not found"),
                _DaytonaNotFoundError("sandbox has been deleted"),
            ):
                sandbox.fs.download_file.side_effect = raw
                with self.assertRaises(SandboxNotFoundError) as ctx:
                    session.read_file("/workspace/a.txt")
                self.assertEqual(ctx.exception.code, ErrorCode.NOT_FOUND)
                self.assertEqual(ctx.exception.context["resource"], "sandbox")
                self.assertEqual(ctx.exception.provider_message, str(raw))
                self.assertIn(str(raw), str(ctx.exception))

            # Non-file op 404 stays SandboxNotFoundError.
            non_file = _classify_daytona_error(
                _DaytonaNotFoundError("missing"), op="connect"
            )
            self.assertIsInstance(non_file, SandboxNotFoundError)
            self.assertEqual(non_file.context["resource"], "sandbox")
            self.assertEqual(non_file.provider_message, "missing")
            self.assertIn("missing", str(non_file))

            # Auth error preserves provider message.
            auth_err = _classify_daytona_error(
                _DaytonaAuthError("invalid api key prefix"), op="create"
            )
            self.assertIsInstance(auth_err, SandboxAuthenticationError)
            self.assertEqual(
                auth_err.provider_message, "invalid api key prefix"
            )
            self.assertIn("invalid api key prefix", str(auth_err))

            # Very long provider messages are bounded.
            long_msg = "x" * 5000
            bounded = _classify_daytona_error(
                RuntimeError(long_msg), op="execute"
            )
            assert bounded.provider_message is not None
            self.assertLessEqual(len(bounded.provider_message), 2048)
            self.assertTrue(bounded.provider_message.endswith("..."))

    def test_modal_path_vs_sandbox_status_message_and_type_first(self) -> None:
        import sys
        import types
        from unittest import mock

        from bespokelabs.sandbox.backends.modal import (
            ModalSession,
            _classify_modal_error,
        )

        class Error(Exception):
            pass

        class AuthError(Error):
            pass

        class NotFoundError(Error):

            def __init__(self, msg: str, *, status_code: int | None = None):
                super().__init__(msg)
                if status_code is not None:
                    self.status_code = status_code

        class AlreadyExistsError(Error):
            pass

        class InvalidError(Error):
            pass

        class RemoteError(Error):
            pass

        class _GrpcStatus:

            def __init__(self, name: str) -> None:
                self.name = name

        class _GrpcError(Exception):

            def __init__(self, msg: str, code_name: str) -> None:
                super().__init__(msg)
                self._code_name = code_name

            def code(self) -> _GrpcStatus:
                return _GrpcStatus(self._code_name)

        modal_exc_mod = types.ModuleType("modal.exception")
        modal_exc_mod.Error = Error  # type: ignore[attr-defined]
        modal_exc_mod.AuthError = AuthError  # type: ignore[attr-defined]
        modal_exc_mod.NotFoundError = NotFoundError  # type: ignore[attr-defined]
        modal_exc_mod.AlreadyExistsError = AlreadyExistsError  # type: ignore[attr-defined]
        modal_exc_mod.InvalidError = InvalidError  # type: ignore[attr-defined]
        modal_exc_mod.RemoteError = RemoteError  # type: ignore[attr-defined]
        modal_mod = types.ModuleType("modal")
        modal_mod.exception = modal_exc_mod  # type: ignore[attr-defined]
        modules = {"modal": modal_mod, "modal.exception": modal_exc_mod}

        with mock.patch.dict(sys.modules, modules):
            # Missing file in live Modal session -> SandboxPathNotFoundError.
            sandbox = mock.MagicMock()
            session = ModalSession(sandbox=sandbox)
            for raw in (
                FileNotFoundError("No such file or directory: '/tmp/missing'"),
                NotFoundError("file /tmp/missing not found", status_code=404),
                _GrpcError("open /sandbox/missing: ENOENT", "NOT_FOUND"),
            ):
                sandbox.open.side_effect = raw
                with self.assertRaises(SandboxPathNotFoundError) as ctx:
                    session.read_file("/tmp/missing")
                self.assertEqual(ctx.exception.code, ErrorCode.PATH_NOT_FOUND)
                self.assertEqual(ctx.exception.context["resource"], "path")
                self.assertEqual(ctx.exception.provider_message, str(raw))
                self.assertIn(str(raw), str(ctx.exception))

            # Missing/terminated sandbox during read_file -> SandboxNotFoundError.
            for raw in (
                NotFoundError("Sandbox sb-abc123 not found", status_code=404),
                NotFoundError("Sandbox has already terminated"),
                NotFoundError("object_id sb-abc123 not found"),
            ):
                sandbox.open.side_effect = raw
                with self.assertRaises(SandboxNotFoundError) as ctx:
                    session.read_file("/tmp/a.txt")
                self.assertEqual(ctx.exception.code, ErrorCode.NOT_FOUND)
                self.assertEqual(ctx.exception.context["resource"], "sandbox")
                self.assertEqual(ctx.exception.provider_message, str(raw))

            # provider_status populated from status_code and gRPC code().
            http_err = _classify_modal_error(
                NotFoundError("missing", status_code=404),
                op="resume",
                default_msg="Modal resume failed",
            )
            self.assertEqual(http_err.context["provider_status"], 404)
            self.assertIn("missing", str(http_err))

            grpc_err = _classify_modal_error(
                _GrpcError("no such file", "NOT_FOUND"),
                op="read_file",
                default_msg="Modal read_file failed",
            )
            self.assertIsInstance(grpc_err, SandboxPathNotFoundError)
            self.assertEqual(grpc_err.context["provider_status"], "NOT_FOUND")

            # Type-first classification: AlreadyExistsError, InvalidError, and
            # subclasses of modal.exception.Error ignore message fallback.
            self.assertIsInstance(
                _classify_modal_error(
                    AlreadyExistsError("dup"), op="create", default_msg="fail"
                ),
                SandboxConflictError,
            )
            self.assertIsInstance(
                _classify_modal_error(
                    InvalidError("bad arg"), op="create", default_msg="fail"
                ),
                SandboxConfigurationError,
            )
            sub_auth = _classify_modal_error(
                RemoteError("unauthenticated"),
                op="execute_command",
                default_msg="fail",
            )
            self.assertNotIsInstance(sub_auth, SandboxAuthenticationError)
            self.assertIsInstance(sub_auth, SandboxExecutionError)

            # Conservative fallback on base Error does NOT over-classify.
            vol_err = _classify_modal_error(
                Error("Permission denied for volume x"),
                op="execute_command",
                default_msg="Modal exec failed: Permission denied for volume x",
            )
            self.assertNotIsInstance(vol_err, SandboxAuthenticationError)
            self.assertIsInstance(vol_err, SandboxExecutionError)
            self.assertEqual(
                vol_err.provider_message, "Permission denied for volume x"
            )
            # Provider message is not duplicated in str(err).
            self.assertEqual(
                str(vol_err).count("Permission denied for volume x"), 1
            )

            cfg_err = _classify_modal_error(
                Error("Config key foo not found"),
                op="execute_command",
                default_msg="Modal exec failed: Config key foo not found",
            )
            self.assertNotIsInstance(cfg_err, SandboxNotFoundError)
            self.assertIsInstance(cfg_err, SandboxExecutionError)

    def test_e2b_and_docker_distinguish_path_from_sandbox_not_found(
        self,
    ) -> None:
        from bespokelabs.sandbox.backends.docker import _classify_docker_error
        from bespokelabs.sandbox.backends.e2b import _classify_e2b_error

        NotFoundException = type("NotFoundException", (Exception,), {})
        NotFound = type("NotFound", (Exception,), {})

        self.assertIsInstance(
            _classify_e2b_error(
                NotFoundException("file /app/missing.txt not found"),
                op="read_file",
                default_msg="fail",
            ),
            SandboxPathNotFoundError,
        )
        self.assertIsInstance(
            _classify_e2b_error(
                NotFoundException("sandbox sbx-1 not found"),
                op="read_file",
                default_msg="fail",
            ),
            SandboxNotFoundError,
        )
        self.assertIsInstance(
            _classify_docker_error(
                NotFound("Could not find the file /app/missing.txt"),
                op="read_file",
                default_msg="fail",
            ),
            SandboxPathNotFoundError,
        )
        self.assertIsInstance(
            _classify_docker_error(
                NotFound("No such container: abc123"),
                op="read_file",
                default_msg="fail",
            ),
            SandboxNotFoundError,
        )

    def test_generic_filename_task_or_sandbox_not_misclassified_as_missing_sandbox(
        self,
    ) -> None:
        from bespokelabs.sandbox.backends.modal import _classify_modal_error

        NotFoundError = type("NotFoundError", (Exception,), {})
        for msg in (
            "file task not found",
            "task not found",
            "file sandbox not found",
            "path container not found",
            "sandbox.txt not found",
            "'pod' not found",
            "file /task/data.txt not found",
            "Sandbox file /x not found",
            "sandbox: file /x not found",
            "no such sandbox file",
            "container path /a not found",
            "sandbox /x not found",
        ):
            with self.subTest(msg=msg):
                err = _classify_modal_error(
                    NotFoundError(msg), op="read_file", default_msg=msg
                )
                self.assertIsInstance(err, SandboxPathNotFoundError)
                self.assertEqual(err.context["resource"], "path")

        # Explicit task/sandbox IDs still classify as SandboxNotFoundError.
        for msg in (
            "Modal task ta-12345 not found",
            "Sandbox sb-99999 terminated",
            "Container abc123 not found",
            "Sandbox not found while opening file /x",
            "Container deleted while reading path /y",
        ):
            with self.subTest(msg=msg):
                err = _classify_modal_error(
                    NotFoundError(msg), op="read_file", default_msg=msg
                )
                self.assertIsInstance(err, SandboxNotFoundError)
                self.assertEqual(err.context["resource"], "sandbox")

    def test_host_local_file_errors_are_not_sandbox_path_not_found(
        self,
    ) -> None:
        import io
        import tarfile
        import tempfile
        from unittest import mock

        from bespokelabs.sandbox.backends.daytona import DaytonaSession
        from bespokelabs.sandbox.backends.docker import DockerSession
        from bespokelabs.sandbox.backends.e2b import E2BSession
        from bespokelabs.sandbox.backends.modal import ModalSession

        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            info = tarfile.TarInfo("a.txt")
            info.size = 2
            tar.addfile(info, io.BytesIO(b"hi"))
        tar_bytes = buf.getvalue()

        docker_container = mock.MagicMock()
        docker_container.get_archive.return_value = ([tar_bytes], {})
        daytona_sb = mock.MagicMock()
        daytona_sb.fs.download_file.return_value = b"hi"
        e2b_sb = mock.MagicMock()
        e2b_sb.files.read.return_value = b"hi"
        modal_handle = mock.MagicMock()
        modal_handle.__enter__.return_value.read.return_value = b"hi"
        modal_sb = mock.MagicMock()
        modal_sb.open.return_value = modal_handle

        sessions = [
            DockerSession(container=docker_container, timeout=10),
            DaytonaSession(client=mock.MagicMock(), sandbox=daytona_sb),
            E2BSession(sandbox=e2b_sb),
            ModalSession(sandbox=modal_sb),
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            missing_local = f"{tmpdir}/does_not_exist.txt"
            missing_parent = f"{tmpdir}/no_such_dir/out.txt"
            for session in sessions:
                name = type(session).__name__
                with self.subTest(session=name, op="upload_file"):
                    with self.assertRaises(SandboxExecutionError) as ctx:
                        session.upload_file(missing_local, "/remote.txt")
                    self.assertNotIsInstance(
                        ctx.exception, SandboxPathNotFoundError
                    )
                    self.assertIsInstance(
                        ctx.exception.__cause__, FileNotFoundError
                    )
                with self.subTest(session=name, op="upload_file_nul"):
                    with self.assertRaises(SandboxExecutionError) as ctx:
                        session.upload_file("bad\x00path", "/remote.txt")
                    self.assertNotIsInstance(
                        ctx.exception, SandboxPathNotFoundError
                    )
                    self.assertIsInstance(ctx.exception.__cause__, ValueError)
                with self.subTest(session=name, op="download_file"):
                    with self.assertRaises(SandboxExecutionError) as ctx:
                        session.download_file("/remote.txt", missing_parent)
                    self.assertNotIsInstance(
                        ctx.exception, SandboxPathNotFoundError
                    )
                    self.assertIsInstance(
                        ctx.exception.__cause__, FileNotFoundError
                    )
                with self.subTest(session=name, op="download_file_nul"):
                    with self.assertRaises(SandboxExecutionError) as ctx:
                        session.download_file("/remote.txt", "bad\x00path")
                    self.assertNotIsInstance(
                        ctx.exception, SandboxPathNotFoundError
                    )
                    self.assertIsInstance(ctx.exception.__cause__, ValueError)

    def test_daytona_504_and_modal_classification_parity(self) -> None:
        import sys
        from types import ModuleType
        from unittest import mock

        from bespokelabs.sandbox import SandboxPermissionDeniedError
        from bespokelabs.sandbox.backends.daytona import _classify_daytona_error
        from bespokelabs.sandbox.backends.modal import _classify_modal_error

        class _DaytonaError(Exception):

            def __init__(self, msg: str, status_code: int | None = None):
                super().__init__(msg)
                self.status_code = status_code

        class _DaytonaTimeoutError(_DaytonaError):
            pass

        daytona_errors = ModuleType("daytona.common.errors")
        daytona_errors.DaytonaError = _DaytonaError  # type: ignore[attr-defined]
        daytona_errors.DaytonaAuthenticationError = type(  # type: ignore[attr-defined]
            "DaytonaAuthenticationError", (_DaytonaError,), {}
        )
        daytona_errors.DaytonaForbiddenError = type(  # type: ignore[attr-defined]
            "DaytonaForbiddenError", (_DaytonaError,), {}
        )
        daytona_errors.DaytonaNotFoundError = type(  # type: ignore[attr-defined]
            "DaytonaNotFoundError", (_DaytonaError,), {}
        )
        daytona_errors.DaytonaTimeoutError = _DaytonaTimeoutError  # type: ignore[attr-defined]
        daytona_errors.DaytonaConnectionError = type(  # type: ignore[attr-defined]
            "DaytonaConnectionError", (_DaytonaError,), {}
        )
        daytona_errors.DaytonaRateLimitError = type(  # type: ignore[attr-defined]
            "DaytonaRateLimitError", (_DaytonaError,), {}
        )
        with mock.patch.dict(
            sys.modules, {"daytona.common.errors": daytona_errors}
        ):
            bare_504 = _classify_daytona_error(
                _DaytonaError("Gateway Timeout", status_code=504),
                op="create",
            )
            self.assertIs(type(bare_504), SandboxConnectionError)
            self.assertTrue(bare_504.retryable)
            self.assertNotIsInstance(bare_504, TimeoutError)

            typed_504 = _classify_daytona_error(
                _DaytonaTimeoutError("timed out", status_code=504),
                op="create",
            )
            self.assertIs(type(typed_504), SandboxTimeoutError)
            self.assertTrue(typed_504.retryable)

        class _ModalError(Exception):

            def __init__(self, msg: str, status_code: int | None = None):
                super().__init__(msg)
                self.status_code = status_code

        class _PermissionDeniedError(_ModalError):
            pass

        class _AuthError(_ModalError):
            pass

        _PermissionDeniedError.__name__ = "PermissionDeniedError"
        _AuthError.__name__ = "AuthError"
        _ModalError.__name__ = "Error"

        modal_exc = ModuleType("modal.exception")
        modal_exc.Error = _ModalError  # type: ignore[attr-defined]
        modal_exc.AuthError = _AuthError  # type: ignore[attr-defined]
        modal_exc.PermissionDeniedError = _PermissionDeniedError  # type: ignore[attr-defined]
        with mock.patch.dict(sys.modules, {"modal.exception": modal_exc}):
            perm = _classify_modal_error(
                _PermissionDeniedError("Workspace denies sandbox creation"),
                op="create",
                default_msg="create failed",
            )
            self.assertIs(type(perm), SandboxPermissionDeniedError)
            self.assertIsInstance(perm, SandboxAuthenticationError)
            self.assertEqual(perm.status_code, 403)
            self.assertEqual(perm.context["provider_status"], 403)

            perm_status = _classify_modal_error(
                _ModalError("denied", status_code=403),
                op="create",
                default_msg="create failed",
            )
            self.assertIs(type(perm_status), SandboxPermissionDeniedError)
            self.assertEqual(perm_status.status_code, 403)

            auth = _classify_modal_error(
                _AuthError("Token missing"),
                op="create",
                default_msg="create failed",
            )
            self.assertIs(type(auth), SandboxAuthenticationError)
            self.assertNotIsInstance(auth, SandboxPermissionDeniedError)

            for text in (
                "upstream connection reset",
                "request rejected (429)",
                "deadline exceeded while scheduling",
            ):
                with self.subTest(text=text):
                    err = _classify_modal_error(
                        _ModalError(text),
                        op="create",
                        default_msg="create failed",
                    )
                    self.assertIs(type(err), SandboxCreationError)
                    self.assertFalse(err.retryable)

            rl = _classify_modal_error(
                _ModalError("429 Too Many Requests"),
                op="create",
                default_msg="create failed",
            )
            self.assertIs(type(rl), SandboxRateLimitError)

            unavailable = _classify_modal_error(
                _ModalError("503 Service Unavailable"),
                op="create",
                default_msg="create failed",
            )
            self.assertIs(type(unavailable), SandboxConnectionError)


if __name__ == "__main__":
    unittest.main()
