"""Bounded control calls on a running Modal sandbox, against a fake SDK."""

from __future__ import annotations

import asyncio
import sys
import types
import unittest
from unittest import mock

from bespokelabs.sandbox import (
    SandboxClient,
    SandboxControl,
    SandboxEnd,
    SandboxSessionState,
)
from bespokelabs.sandbox.backends import modal as modal_backend
from bespokelabs.sandbox.backends.modal import ModalClient, ModalControl
from bespokelabs.sandbox.exceptions import (
    ErrorCode,
    ErrorOutcome,
    FeatureNotSupportedError,
    SandboxConfigurationError,
    SandboxConnectionError,
    SandboxError,
    SandboxExecutionError,
    SandboxNotFoundError,
    SandboxTimeoutError,
)

_CLIENT_TYPE = object()


class _Aio:
    """A method the SDK exposes as ``method.aio(...)``."""

    def __init__(self, function):
        self.aio = function


class _NotFoundError(Exception):
    pass


class _FilesystemNotFoundError(Exception):
    """The SDK's file error, which is no subclass of its NotFoundError."""


class _ServiceError(Exception):
    """The SDK's error for a control plane that could not serve the call."""


class _LookalikeNotFoundError(Exception):
    """Not the SDK's: only its name says "NotFound"."""


class _FakeClient:
    """An explicit client: constructed, opened, then closed, once each."""

    def __init__(self, sdk, server_url, client_type, credentials):
        self.sdk = sdk
        self.args = (server_url, client_type, credentials)
        self.opened = False
        self.closed = False
        self._open = _Aio(self._do_open)
        closer = _Aio(self._do_close)
        if sdk.public_close:
            self.close = closer
        else:
            self._close = closer
        sdk.clients.append(self)

    async def _do_open(self):
        if self.sdk.open_error is not None:
            raise self.sdk.open_error
        self.opened = True

    async def _do_close(self):
        if self.sdk.close_hangs:
            await asyncio.sleep(3600)
        self.closed = True
        if self.sdk.close_error is not None:
            raise self.sdk.close_error


class _FakeProcess:

    def __init__(self, sdk):
        self.wait = _Aio(self._wait)
        self._sdk = sdk

    async def _wait(self):
        if self._sdk.exec_hangs:
            await asyncio.sleep(3600)
        return self._sdk.exit_code


class _FakeSandbox:

    def __init__(self, sdk, sandbox_id, client):
        self.sdk = sdk
        self.object_id = sandbox_id
        self.client = client
        self.returncode = sdk.returncode
        self.exec = _Aio(self._exec)
        self.terminate = _Aio(self._terminate)
        if sdk.has_filesystem:
            self.filesystem = types.SimpleNamespace(
                read_bytes=_Aio(self._read),
                write_bytes=_Aio(self._write),
                list_files=_Aio(self._list),
            )
        if sdk.task_lookup is not None:
            self._get_task_id = _Aio(sdk.task_lookup)

    async def _exec(self, *command):
        self.sdk.calls.append(("exec", command))
        return _FakeProcess(self.sdk)

    async def _terminate(self, *, wait=True):
        self.sdk.calls.append(("terminate", wait))
        if self.sdk.terminate_error is not None:
            raise self.sdk.terminate_error

    async def _read(self, path):
        self.sdk.calls.append(("read", path))
        if self.sdk.read_raises is not None:
            self.sdk.read_raises()
        if path not in self.sdk.files:
            raise _FilesystemNotFoundError(path)
        return self.sdk.files[path]

    async def _write(self, data, path):
        self.sdk.calls.append(("write", path))
        self.sdk.files[path] = data

    async def _list(self, path):
        self.sdk.calls.append(("list", path))
        if self.sdk.list_error is not None:
            raise self.sdk.list_error
        return list(self.sdk.listing)


class _FakeModal:
    """The slice of the Modal SDK a control call uses, with no network."""

    def __init__(self, *, config_as_module=True, public_close=True):
        sdk = self
        settings = {
            "server_url": "https://modal.invalid",
            "token_id": "id",
            "token_secret": "secret",
        }
        # Newer SDKs expose a module whose ``config`` attribute is the mapping;
        # older ones expose the mapping itself.
        self.config = (
            types.SimpleNamespace(config=settings)
            if config_as_module
            else settings
        )
        self.exception = types.SimpleNamespace(
            NotFoundError=_NotFoundError,
            SandboxFilesystemNotFoundError=_FilesystemNotFoundError,
            ServiceError=_ServiceError,
        )
        self.public_close = public_close
        self.clients: list[_FakeClient] = []
        self.calls: list[tuple] = []
        self.files: dict[str, bytes] = {}
        self.listing: list = []
        self.exit_code = 0
        self.returncode = None
        self.has_filesystem = True
        self.task_lookup = None
        self.lookup_error: Exception | None = None
        self.open_error: Exception | None = None
        self.close_error: Exception | None = None
        self.terminate_error: Exception | None = None
        self.list_error: Exception | None = None
        self.read_raises = None
        self.exec_hangs = False
        self.close_hangs = False

        def client(server_url, client_type, credentials):
            return _FakeClient(sdk, server_url, client_type, credentials)

        self.Client = client

        async def from_id(sandbox_id, client=None):
            sdk.calls.append(("from_id", sandbox_id))
            if sdk.lookup_error is not None:
                raise sdk.lookup_error
            return _FakeSandbox(sdk, sandbox_id, client)

        self.Sandbox = types.SimpleNamespace(from_id=_Aio(from_id))

    def control(self, sandbox_id="sb-1") -> ModalControl:
        client = object.__new__(ModalClient)
        client._modal = self
        return client.control({"sandbox_id": sandbox_id})


class _ControlCase(unittest.TestCase):

    def setUp(self) -> None:
        api_pb2 = types.SimpleNamespace(CLIENT_TYPE_CLIENT=_CLIENT_TYPE)
        patcher = mock.patch.dict(
            sys.modules,
            {
                "modal_proto": types.SimpleNamespace(api_pb2=api_pb2),
                "modal_proto.api_pb2": api_pb2,
            },
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def assert_each_client_opened_and_closed(self, sdk, count):
        self.assertEqual(len(sdk.clients), count)
        for client in sdk.clients:
            self.assertTrue(client.opened)
            self.assertTrue(client.closed)


class ModalControlCallTests(_ControlCase):
    """Each call does one thing on a connection of its own."""

    def test_each_call_opens_and_closes_its_own_client(self) -> None:
        for public_close in (True, False):
            with self.subTest(public_close=public_close):
                sdk = _FakeModal(public_close=public_close)
                control = sdk.control()

                control.write_file("/work/a.txt", "hello")
                self.assertEqual(control.read_file("/work/a.txt"), b"hello")
                self.assertEqual(control.execute_command("true"), 0)

                self.assert_each_client_opened_and_closed(sdk, 3)
                self.assertEqual(len({id(c) for c in sdk.clients}), 3)

    def test_the_client_is_built_from_the_sdk_configuration(self) -> None:
        for config_as_module in (True, False):
            with self.subTest(config_as_module=config_as_module):
                sdk = _FakeModal(config_as_module=config_as_module)

                sdk.control().execute_command("true")

                self.assertEqual(
                    sdk.clients[0].args,
                    ("https://modal.invalid", _CLIENT_TYPE, ("id", "secret")),
                )

    def test_a_command_runs_under_bash_and_returns_its_exit_code(self) -> None:
        sdk = _FakeModal()
        sdk.exit_code = 3

        self.assertEqual(sdk.control("sb-9").execute_command("exit 3"), 3)

        self.assertEqual(
            sdk.calls,
            [("from_id", "sb-9"), ("exec", ("bash", "-c", "exit 3"))],
        )

    def test_list_files_returns_file_infos(self) -> None:
        sdk = _FakeModal()
        directory = types.SimpleNamespace(name="DIRECTORY")
        sdk.listing = [
            types.SimpleNamespace(
                name="out", path="/work/out", type=directory, size=0
            ),
            types.SimpleNamespace(
                name="a.txt",
                path="/work/a.txt",
                type=types.SimpleNamespace(name="FILE"),
                size=5,
            ),
            "plain",
        ]

        found = sdk.control().list_files("/work/")

        self.assertEqual(
            [(f.path, f.is_dir, f.size) for f in found],
            [
                ("/work/out", True, 0),
                ("/work/a.txt", False, 5),
                ("/work/plain", False, None),
            ],
        )

    def test_terminate_does_not_wait_for_the_sandbox_to_end(self) -> None:
        sdk = _FakeModal()

        self.assertIsNone(sdk.control().terminate())

        self.assertIn(("terminate", False), sdk.calls)
        self.assert_each_client_opened_and_closed(sdk, 1)

    def test_nothing_is_sent_until_a_call_is_made(self) -> None:
        sdk = _FakeModal()

        control = sdk.control("sb-7")

        self.assertEqual(control.provider_resource_id, "sb-7")
        self.assertEqual(control.session_state(), {"sandbox_id": "sb-7"})
        self.assertEqual(sdk.clients, [])
        self.assertEqual(sdk.calls, [])

    def test_a_call_works_from_inside_a_running_event_loop(self) -> None:
        sdk = _FakeModal()
        sdk.files["/a"] = b"x"

        async def caller():
            return sdk.control().read_file("/a")

        self.assertEqual(asyncio.run(caller()), b"x")
        self.assert_each_client_opened_and_closed(sdk, 1)


class ModalControlFailureTests(_ControlCase):
    """A failure says what is known, and never leaves a client open."""

    def test_a_call_past_its_deadline_raises_and_closes_its_client(
        self,
    ) -> None:
        sdk = _FakeModal()
        sdk.exec_hangs = True

        with self.assertRaises(SandboxTimeoutError) as raised:
            sdk.control().execute_command("sleep 9", timeout_secs=0.05)

        self.assertEqual(raised.exception.op, "exec")
        self.assertIs(raised.exception.outcome, ErrorOutcome.UNKNOWN)
        self.assertEqual(raised.exception.context["sandbox_id"], "sb-1")
        self.assert_each_client_opened_and_closed(sdk, 1)

    def test_a_close_that_hangs_or_fails_does_not_change_the_result(
        self,
    ) -> None:
        sdk = _FakeModal()
        sdk.close_error = RuntimeError("close failed")
        self.assertEqual(sdk.control().execute_command("true"), 0)

        sdk = _FakeModal()
        sdk.close_hangs = True
        with mock.patch.object(
            modal_backend, "CONTROL_CLOSE_TIMEOUT_SECS", 0.05
        ):
            self.assertEqual(sdk.control().execute_command("true"), 0)

    def test_a_missing_sandbox_is_not_found(self) -> None:
        sdk = _FakeModal()
        sdk.lookup_error = _NotFoundError("no such sandbox")

        with self.assertRaises(SandboxNotFoundError) as raised:
            sdk.control().list_files("/work")

        self.assertIs(raised.exception.__cause__, sdk.lookup_error)
        self.assert_each_client_opened_and_closed(sdk, 1)

    def test_a_missing_sandbox_is_found_down_the_explicit_cause_chain(
        self,
    ) -> None:
        sdk = _FakeModal()

        def raises():
            try:
                raise _NotFoundError("sandbox ended")
            except _NotFoundError as exc:
                raise RuntimeError("read failed") from exc

        sdk.read_raises = raises

        with self.assertRaises(SandboxNotFoundError):
            sdk.control().read_file("/work/a")

    def test_a_missing_path_is_not_a_missing_sandbox(self) -> None:
        sdk = _FakeModal()

        with self.assertRaises(SandboxExecutionError) as raised:
            sdk.control().read_file("/work/absent")

        self.assertNotIsInstance(raised.exception, SandboxNotFoundError)
        self.assertIs(raised.exception.code, ErrorCode.NOT_FOUND)
        self.assertEqual(raised.exception.context["path"], "/work/absent")
        self.assertIsInstance(
            raised.exception.__cause__, _FilesystemNotFoundError
        )

    def test_a_local_file_not_found_error_is_not_the_providers_answer(
        self,
    ) -> None:
        sdk = _FakeModal()
        sdk.list_error = FileNotFoundError("/home/me/.config/token")

        with self.assertRaises(SandboxExecutionError) as raised:
            sdk.control().list_files("/work")

        self.assertNotIsInstance(raised.exception, SandboxNotFoundError)
        self.assertIs(raised.exception.code, ErrorCode.EXECUTION_FAILED)

    def test_a_name_that_only_says_not_found_is_not_the_providers_answer(
        self,
    ) -> None:
        sdk = _FakeModal()
        sdk.list_error = _LookalikeNotFoundError("something else")

        with self.assertRaises(SandboxExecutionError) as raised:
            sdk.control().list_files("/work")

        self.assertNotIsInstance(raised.exception, SandboxNotFoundError)
        self.assertIs(raised.exception.code, ErrorCode.EXECUTION_FAILED)

    def test_a_transport_failure_while_handling_not_found_is_not_not_found(
        self,
    ) -> None:
        """Only an explicit ``raise ... from`` carries the provider's answer."""
        for handled in (
            FileNotFoundError("local cache miss"),
            _NotFoundError("a different lookup"),
            _FilesystemNotFoundError("a different path"),
        ):
            with self.subTest(handled=type(handled).__name__):
                sdk = _FakeModal()

                def raises(handled=handled):
                    try:
                        raise handled
                    except Exception:
                        # Implicit chaining on purpose: no ``from``.
                        raise ConnectionError("stream reset")  # noqa: B904

                sdk.read_raises = raises

                with self.assertRaises(SandboxExecutionError) as raised:
                    sdk.control().read_file("/work/a")

                error = raised.exception
                self.assertNotIsInstance(error, SandboxNotFoundError)
                self.assertIs(error.code, ErrorCode.EXECUTION_FAILED)
                self.assertIsInstance(error.__cause__, ConnectionError)

    def test_unavailable_reported_as_not_found_is_a_connection_error(
        self,
    ) -> None:
        """A service error the SDK reports as not-found is not an answer.

        The SDK's file calls raise its NotFoundError in place of a service
        error, suppressing the original.
        """
        sdk = _FakeModal()

        def raises():
            try:
                raise _ServiceError("control plane 503")
            except _ServiceError:
                raise _NotFoundError("The sandbox is unavailable.") from None

        sdk.read_raises = raises

        with self.assertRaises(SandboxConnectionError) as raised:
            sdk.control().read_file("/work/a")

        self.assertNotIsInstance(raised.exception, SandboxNotFoundError)
        self.assertTrue(raised.exception.retryable)

    def test_not_found_translated_from_not_found_is_a_missing_sandbox(
        self,
    ) -> None:
        sdk = _FakeModal()

        def raises():
            try:
                raise _NotFoundError("sandbox not found")
            except _NotFoundError:
                raise _NotFoundError("The sandbox is unavailable.") from None

        sdk.read_raises = raises

        with self.assertRaises(SandboxNotFoundError):
            sdk.control().read_file("/work/a")

    def test_not_found_with_unrelated_context_is_a_missing_sandbox(
        self,
    ) -> None:
        sdk = _FakeModal()

        def raises():
            try:
                raise KeyError("cache")
            except KeyError:
                raise _NotFoundError("sandbox not found") from None

        sdk.read_raises = raises

        with self.assertRaises(SandboxNotFoundError):
            sdk.control().read_file("/work/a")

    def test_a_timeout_the_sdk_raised_is_not_the_calls_deadline(self) -> None:
        sdk = _FakeModal()
        sdk.list_error = TimeoutError("transport deadline")

        with self.assertRaises(SandboxExecutionError) as raised:
            sdk.control().list_files("/work", timeout_secs=30)

        self.assertNotIsInstance(raised.exception, SandboxTimeoutError)
        self.assertIs(raised.exception.__cause__, sdk.list_error)

    def test_any_other_failure_is_an_execution_error_with_its_cause(
        self,
    ) -> None:
        sdk = _FakeModal()
        sdk.list_error = ConnectionError("stream reset")

        with self.assertRaises(SandboxExecutionError) as raised:
            sdk.control().list_files("/work")

        self.assertNotIsInstance(raised.exception, SandboxNotFoundError)
        self.assertIs(raised.exception.__cause__, sdk.list_error)
        self.assertIs(raised.exception.outcome, ErrorOutcome.FAILED)

    def test_a_failed_terminate_raises_instead_of_claiming_success(
        self,
    ) -> None:
        sdk = _FakeModal()
        sdk.terminate_error = RuntimeError("refused")

        with self.assertRaises(SandboxExecutionError) as raised:
            sdk.control().terminate()

        self.assertIs(raised.exception.outcome, ErrorOutcome.UNKNOWN)
        self.assert_each_client_opened_and_closed(sdk, 1)

    def test_a_client_that_cannot_open_fails_the_call(self) -> None:
        sdk = _FakeModal()
        sdk.open_error = ConnectionError("no route")

        with self.assertRaises(SandboxExecutionError):
            sdk.control().execute_command("true")

        self.assertEqual(sdk.calls, [])

    def test_a_timeout_must_be_a_positive_finite_number(self) -> None:
        sdk = _FakeModal()
        for bad in (0, -1, float("inf"), float("nan"), True, "30", None):
            with self.subTest(timeout_secs=bad):
                with self.assertRaises(SandboxConfigurationError):
                    sdk.control().read_file("/a", timeout_secs=bad)
                with self.assertRaises(SandboxConfigurationError):
                    sdk.control().was_scheduled(timeout_secs=bad)
        self.assertEqual(sdk.clients, [])

    def test_an_sdk_without_the_file_api_is_unsupported(self) -> None:
        sdk = _FakeModal()
        sdk.has_filesystem = False

        with self.assertRaises(FeatureNotSupportedError):
            sdk.control().read_file("/a")

        self.assert_each_client_opened_and_closed(sdk, 1)

    def test_an_sdk_without_an_explicit_client_is_unsupported(self) -> None:
        sdk = _FakeModal()
        del sdk.Client

        with self.assertRaises(FeatureNotSupportedError):
            sdk.control().execute_command("true")


class ModalControlEndTests(_ControlCase):
    """``end`` reports the provider's recorded result, on either SDK shape."""

    def _install_result(self, result, *, on_impl: bool):
        class _Status:

            @staticmethod
            def Name(value):
                return {2: "GENERIC_STATUS_FAILURE"}[value]

        api_pb2 = sys.modules["modal_proto.api_pb2"]
        api_pb2.GenericResult = types.SimpleNamespace(GenericStatus=_Status)
        inner = (
            types.SimpleNamespace(_impl=types.SimpleNamespace(result=result))
            if on_impl
            else types.SimpleNamespace(_result=result)
        )
        synchronizer = types.SimpleNamespace(_translate_in=lambda _: inner)
        async_utils = types.SimpleNamespace(synchronizer=synchronizer)
        patcher = mock.patch.dict(
            sys.modules,
            {
                "modal": types.SimpleNamespace(),
                "modal._utils": types.SimpleNamespace(async_utils=async_utils),
                "modal._utils.async_utils": async_utils,
            },
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_an_ended_sandbox_reports_status_exit_code_and_detail(self) -> None:
        for on_impl in (False, True):
            with self.subTest(on_impl=on_impl):
                sdk = _FakeModal()
                sdk.returncode = 137
                self._install_result(
                    types.SimpleNamespace(status=2, exception="Runner killed"),
                    on_impl=on_impl,
                )

                self.assertEqual(
                    sdk.control().end(),
                    SandboxEnd(
                        status="FAILURE", exit_code=137, detail="Runner killed"
                    ),
                )
                self.assert_each_client_opened_and_closed(sdk, 1)

    def test_a_running_sandbox_has_no_end(self) -> None:
        for result in (None, types.SimpleNamespace(status=0, exception="")):
            with self.subTest(result=result):
                sdk = _FakeModal()
                self._install_result(result, on_impl=True)

                self.assertIsNone(sdk.control().end())

    def test_an_sdk_that_hides_the_result_is_unsupported(self) -> None:
        sdk = _FakeModal()
        # No ``modal._utils.async_utils`` to read the result through.
        with mock.patch.dict(sys.modules, {"modal._utils.async_utils": None}):
            with self.assertRaises(FeatureNotSupportedError):
                sdk.control().end()


class ModalControlScheduledTests(_ControlCase):
    """``was_scheduled`` answers yes, no, or unknown, and never raises."""

    def test_a_placed_sandbox_was_scheduled(self) -> None:
        sdk = _FakeModal()

        async def placed():
            return "ta-1"

        sdk.task_lookup = placed

        self.assertIs(sdk.control().was_scheduled(), True)

    def test_a_sandbox_no_worker_took_was_not_scheduled(self) -> None:
        sdk = _FakeModal()

        async def never():
            await asyncio.sleep(3600)

        sdk.task_lookup = never

        self.assertIs(sdk.control().was_scheduled(timeout_secs=0.05), False)
        self.assert_each_client_opened_and_closed(sdk, 1)

    def test_a_timeout_raised_by_the_lookup_is_unknown_not_unscheduled(
        self,
    ) -> None:
        sdk = _FakeModal()

        async def transport_timeout():
            raise TimeoutError("transport deadline")

        sdk.task_lookup = transport_timeout

        self.assertIsNone(sdk.control().was_scheduled(timeout_secs=5))

    def test_unknown_when_the_sdk_or_the_lookup_cannot_say(self) -> None:
        sdk = _FakeModal()
        self.assertIsNone(sdk.control().was_scheduled())

        async def broken():
            raise RuntimeError("lookup failed")

        sdk.task_lookup = broken
        self.assertIsNone(sdk.control().was_scheduled())

        sdk.lookup_error = _NotFoundError("gone")
        self.assertIsNone(sdk.control().was_scheduled())


class SandboxClientControlTests(unittest.TestCase):
    """``SandboxClient.control`` is the public way in."""

    def _client(self, backend_name, backend_client) -> SandboxClient:
        client = object.__new__(SandboxClient)
        client._backend_name = backend_name
        client._backend_client = backend_client
        return client

    def test_modal_returns_a_control_for_the_state(self) -> None:
        backend = object.__new__(ModalClient)
        backend._modal = _FakeModal()
        state = SandboxSessionState(
            backend="modal", data={"sandbox_id": "sb-3"}
        )

        control = self._client("modal", backend).control(state)

        self.assertIsInstance(control, SandboxControl)
        self.assertEqual(control.provider_resource_id, "sb-3")

    def test_state_without_a_sandbox_id_is_refused(self) -> None:
        backend = object.__new__(ModalClient)
        backend._modal = _FakeModal()
        for data in ({}, {"sandbox_id": ""}, {"sandbox_id": 7}):
            with self.subTest(data=data):
                state = SandboxSessionState(backend="modal", data=data)
                with self.assertRaises(SandboxConfigurationError):
                    self._client("modal", backend).control(state)

    def test_state_from_another_backend_is_refused(self) -> None:
        backend = object.__new__(ModalClient)
        backend._modal = _FakeModal()
        state = SandboxSessionState(backend="daytona", data={"sandbox_id": "x"})

        with self.assertRaises(SandboxError):
            self._client("modal", backend).control(state)

    def test_other_backends_are_unsupported(self) -> None:
        state = SandboxSessionState(backend="local", data={"workdir": "/tmp"})

        with self.assertRaises(FeatureNotSupportedError) as raised:
            self._client("local", object()).control(state)

        self.assertEqual(raised.exception.op, "control")


if __name__ == "__main__":
    unittest.main()
