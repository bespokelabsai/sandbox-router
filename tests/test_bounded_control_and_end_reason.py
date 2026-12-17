"""Tests for bounded control, DaytonaControl, Modal filesystem API, and SandboxEnd."""

from __future__ import annotations

import asyncio
import sys
import threading
import time
import types
import unittest
from dataclasses import dataclass
from typing import Any
from unittest import mock

from bespokelabs.sandbox import (
    AgentRunResult,
    AsyncSandboxClient,
    CommandFailedError,
    ErrorOutcome,
    Sandbox,
    SandboxClient,
    SandboxConfig,
    SandboxConfigurationError,
    SandboxCreationError,
    SandboxEnd,
    SandboxError,
    SandboxNotFoundError,
    SandboxPathNotFoundError,
    SandboxPreset,
    SandboxResult,
    SandboxTimeoutError,
)
from bespokelabs.sandbox.backends.daytona import (
    AsyncDaytonaControl,
    DaytonaControl,
    DaytonaSession,
)
from bespokelabs.sandbox.protocols import AsyncSandboxControl, SandboxControl
from bespokelabs.sandbox.sandbox import _parse_result


class _AsyncMethod:
    """Dual sync / ``.aio`` wrapper matching the Modal SDK convention."""

    def __init__(self, async_fn: Any) -> None:
        self._async_fn = async_fn
        self.aio = async_fn

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        return self._async_fn(*args, **kwargs)


def _make_modal_modules(sandbox_factory: Any) -> dict[str, types.ModuleType]:
    class _Client:

        def __init__(
            self,
            server_url: str,
            client_type: int,
            credentials: tuple[str, str],
        ) -> None:
            self.server_url = server_url
            self.client_type = client_type
            self.credentials = credentials
            self.closed = False
            self._open = _AsyncMethod(self._open_impl)
            self.close = _AsyncMethod(self._close_impl)

        async def _open_impl(self) -> None:
            return None

        async def _close_impl(self) -> None:
            self.closed = True

    class _Sandbox:

        @staticmethod
        async def _from_id_impl(sandbox_id: str, *, client: Any = None) -> Any:
            return sandbox_factory(sandbox_id, client)

        from_id = _AsyncMethod(_from_id_impl.__func__)  # type: ignore[attr-defined]

    modal_mod = types.ModuleType("modal")
    modal_mod.Client = _Client  # type: ignore[attr-defined]
    modal_mod.Sandbox = _Sandbox  # type: ignore[attr-defined]
    modal_mod.config = types.SimpleNamespace(  # type: ignore[attr-defined]
        config={"token_id": "tid", "token_secret": "tsec"}
    )

    class _GenericStatus:
        _NAMES = {
            0: "GENERIC_STATUS_UNSPECIFIED",
            1: "GENERIC_STATUS_SUCCESS",
            2: "GENERIC_STATUS_FAILURE",
            3: "GENERIC_STATUS_TERMINATED",
            4: "GENERIC_STATUS_TIMEOUT",
        }

        @classmethod
        def Name(cls, val: int) -> str:
            if val not in cls._NAMES:
                raise ValueError(val)
            return cls._NAMES[val]

    proto_mod = types.ModuleType("modal_proto")
    api_pb2 = types.ModuleType("modal_proto.api_pb2")
    api_pb2.CLIENT_TYPE_CLIENT = 1  # type: ignore[attr-defined]
    api_pb2.GenericResult = types.SimpleNamespace(  # type: ignore[attr-defined]
        GenericStatus=_GenericStatus
    )
    proto_mod.api_pb2 = api_pb2  # type: ignore[attr-defined]
    return {
        "modal": modal_mod,
        "modal_proto": proto_mod,
        "modal_proto.api_pb2": api_pb2,
    }


@dataclass
class _FakeDaytonaConfig:
    api_key: str
    api_url: str
    target: str


class _FakeDaytonaNotFoundError(Exception):
    status_code = 404


class _FakeDaytonaSandbox:

    def __init__(
        self,
        sandbox_id: str = "dy-1",
        *,
        state: Any = "started",
        error_reason: str | None = None,
        exit_code: int | None = None,
        files: dict[str, bytes] | None = None,
        exec_response: Any = None,
        exec_delay: float = 0.0,
        read_error: Exception | None = None,
        exec_error: Exception | None = None,
    ) -> None:
        self.id = sandbox_id
        self.state = state
        self.error_reason = error_reason
        self.exit_code = exit_code
        self.files = dict(files or {})
        self.exec_response = exec_response
        self.exec_delay = exec_delay
        self.read_error = read_error
        self.exec_error = exec_error
        self.exec_calls: list[str] = []
        self.fs = types.SimpleNamespace(
            download_file=self._download_file,
            upload_file=self._upload_file,
            list_files=self._list_files,
        )
        self.process = types.SimpleNamespace(
            exec=self._exec,
            code_run=self._code_run,
        )

    def _download_file(self, path: str) -> bytes:
        if self.read_error is not None:
            raise self.read_error
        if path not in self.files:
            raise _FakeDaytonaNotFoundError(f"file not found: {path}")
        return self.files[path]

    def _upload_file(self, data: bytes, path: str) -> None:
        self.files[path] = data

    def _list_files(self, path: str) -> list[Any]:
        del path
        return [types.SimpleNamespace(name=name) for name in sorted(self.files)]

    def _exec(self, command: str, cwd: str | None = None) -> Any:
        del cwd
        self.exec_calls.append(command)
        if self.exec_delay:
            time.sleep(self.exec_delay)
        if self.exec_error is not None:
            raise self.exec_error
        if self.exec_response is not None:
            return self.exec_response
        return types.SimpleNamespace(result="ok", exit_code=0)

    def _code_run(self, code: str) -> Any:
        del code
        if self.exec_response is not None:
            return self.exec_response
        return types.SimpleNamespace(result="ok", exit_code=0)


def _make_daytona_modules(
    sandboxes: dict[str, _FakeDaytonaSandbox],
    *,
    get_delay: float = 0.0,
) -> tuple[dict[str, types.ModuleType], dict[str, Any]]:
    state: dict[str, Any] = {"deleted": [], "clients": []}

    class _FakeDaytona:

        def __init__(self, config: _FakeDaytonaConfig) -> None:
            self.config = config
            self.closed = False
            state["clients"].append(self)

        def get(self, sandbox_id: str) -> _FakeDaytonaSandbox:
            if get_delay:
                time.sleep(get_delay)
            if sandbox_id not in sandboxes:
                raise _FakeDaytonaNotFoundError(f"not found: {sandbox_id}")
            return sandboxes[sandbox_id]

        def delete(self, sandbox: Any) -> None:
            state["deleted"].append(sandbox.id)
            sandboxes.pop(sandbox.id, None)

        def close(self) -> None:
            self.closed = True

    daytona_mod = types.ModuleType("daytona")
    daytona_mod.Daytona = _FakeDaytona  # type: ignore[attr-defined]
    daytona_mod.DaytonaConfig = _FakeDaytonaConfig  # type: ignore[attr-defined]

    common_mod = types.ModuleType("daytona.common")
    errors_mod = types.ModuleType("daytona.common.errors")
    errors_mod.DaytonaAuthenticationError = type("E1", (Exception,), {})  # type: ignore[attr-defined]
    errors_mod.DaytonaConnectionError = type("E2", (Exception,), {})  # type: ignore[attr-defined]
    errors_mod.DaytonaForbiddenError = type("E3", (Exception,), {})  # type: ignore[attr-defined]
    errors_mod.DaytonaNotFoundError = _FakeDaytonaNotFoundError  # type: ignore[attr-defined]
    errors_mod.DaytonaTimeoutError = type("E4", (Exception,), {})  # type: ignore[attr-defined]
    errors_mod.DaytonaRateLimitError = type("E5", (Exception,), {})  # type: ignore[attr-defined]

    return (
        {
            "daytona": daytona_mod,
            "daytona.common": common_mod,
            "daytona.common.errors": errors_mod,
        },
        state,
    )


class SandboxTimeoutAndResultTests(unittest.TestCase):

    def test_sandbox_timeout_error_inherits_builtin_timeout_error(self) -> None:
        err_default = SandboxTimeoutError()
        err_msg = SandboxTimeoutError("x", backend="modal", op="exec")
        for err in (err_default, err_msg):
            self.assertIsInstance(err, TimeoutError)
            self.assertIsInstance(err, SandboxError)
        self.assertEqual(err_default.message, "")
        self.assertEqual(err_msg.message, "x")
        self.assertEqual(err_msg.backend, "modal")
        self.assertTrue(err_msg.retryable)

    def test_sandbox_result_allows_none_exit_code(self) -> None:
        self.assertEqual(SandboxResult().exit_code, 0)
        res = SandboxResult(stdout="hi", exit_code=None)
        self.assertIsNone(res.exit_code)

    def test_daytona_session_preserves_none_and_zero_exit_code(self) -> None:
        sb_none = _FakeDaytonaSandbox(
            exec_response=types.SimpleNamespace(result="out", exit_code=None)
        )
        session = DaytonaSession(client=object(), sandbox=sb_none)
        self.assertIsNone(session.execute_command("echo hi").exit_code)
        self.assertIsNone(session.execute_code("print(1)").exit_code)

        sb_zero = _FakeDaytonaSandbox(
            exec_response=types.SimpleNamespace(result="out", exit_code=0)
        )
        session_zero = DaytonaSession(client=object(), sandbox=sb_zero)
        self.assertEqual(session_zero.execute_command("echo hi").exit_code, 0)
        self.assertEqual(session_zero.execute_code("print(1)").exit_code, 0)


class ModalControlFilesystemAndEndTests(unittest.TestCase):

    def test_modal_control_execute_command_preserves_none_and_zero(
        self,
    ) -> None:
        def _factory(sandbox_id: str, _client: Any) -> Any:
            rc = None if sandbox_id == "sb-none" else 0

            async def _exec(*_parts: str) -> Any:
                return types.SimpleNamespace(
                    stdout=types.SimpleNamespace(
                        read=_AsyncMethod(self._coro("out"))
                    ),
                    stderr=types.SimpleNamespace(
                        read=_AsyncMethod(self._coro(""))
                    ),
                    returncode=rc,
                    wait=_AsyncMethod(self._coro(rc)),
                )

            return types.SimpleNamespace(exec=_AsyncMethod(_exec))

        modules = _make_modal_modules(_factory)
        with mock.patch.dict(sys.modules, modules):
            with SandboxClient("modal") as client:
                ctrl = client.control()
                res_none = ctrl.execute_command("sb-none", "echo x")
                self.assertIsNone(res_none.exit_code)
                self.assertEqual(res_none.stdout, "out")
                res_zero = ctrl.execute_command("sb-zero", "echo x")
                self.assertEqual(res_zero.exit_code, 0)

    @staticmethod
    def _coro(value: Any) -> Any:
        async def _fn() -> Any:
            return value

        return _fn

    def test_modal_control_prefers_filesystem_api_and_enforces_timeout(
        self,
    ) -> None:
        calls: list[tuple[str, Any]] = []
        open_called = False

        async def _read_bytes(path: str, timeout: float | None = None) -> bytes:
            calls.append(("read_bytes", path, timeout))
            return b"from-fs"

        async def _write_bytes(
            data: bytes, path: str, timeout: float | None = None
        ) -> None:
            calls.append(("write_bytes", data, path, timeout))

        async def _slow_read_bytes(
            path: str, timeout: float | None = None
        ) -> bytes:
            del path, timeout
            await asyncio.sleep(5.0)
            return b"never"

        async def _open(*_args: Any, **_kwargs: Any) -> Any:
            nonlocal open_called
            open_called = True
            raise AssertionError("sandbox.open should not be called")

        def _factory(sandbox_id: str, _client: Any) -> Any:
            read_impl = (
                _slow_read_bytes if sandbox_id == "sb-slow" else _read_bytes
            )
            return types.SimpleNamespace(
                filesystem=types.SimpleNamespace(
                    read_bytes=_AsyncMethod(read_impl),
                    write_bytes=_AsyncMethod(_write_bytes),
                ),
                open=_AsyncMethod(_open),
            )

        modules = _make_modal_modules(_factory)
        with mock.patch.dict(sys.modules, modules):
            with SandboxClient("modal") as client:
                ctrl = client.control()
                self.assertEqual(
                    ctrl.read_file("sb-1", "/tmp/a.bin", timeout=12.0),
                    b"from-fs",
                )
                ctrl.write_file("sb-1", "/tmp/b.bin", b"xyz", timeout=15.0)
                self.assertFalse(open_called)
                self.assertEqual(calls[0], ("read_bytes", "/tmp/a.bin", 12.0))
                self.assertEqual(
                    calls[1], ("write_bytes", b"xyz", "/tmp/b.bin", 15.0)
                )

                start = time.monotonic()
                with self.assertRaises(SandboxTimeoutError) as ctx:
                    ctrl.read_file("sb-slow", "/tmp/a.bin", timeout=0.05)
                self.assertLess(time.monotonic() - start, 1.0)
                self.assertEqual(ctx.exception.outcome, ErrorOutcome.UNKNOWN)

    def test_modal_control_falls_back_to_chunked_open(self) -> None:
        read_chunks = [b"aaa", b"bbb", b""]
        written_chunks: list[bytes] = []
        open_calls: list[tuple[str, str]] = []
        closed = False

        async def _open(path: str, mode: str) -> Any:
            open_calls.append((path, mode))

            async def _read(size: int) -> bytes:
                self.assertGreater(size, 0)
                return read_chunks.pop(0)

            async def _write(data: bytes) -> None:
                written_chunks.append(data)

            async def _close() -> None:
                nonlocal closed
                closed = True

            return types.SimpleNamespace(
                read=_AsyncMethod(_read),
                write=_AsyncMethod(_write),
                close=_AsyncMethod(_close),
                mode=mode,
            )

        modules = _make_modal_modules(
            lambda _sid, _c: types.SimpleNamespace(open=_AsyncMethod(_open))
        )
        big_payload = b"x" * (1024 * 1024 + 5)
        with mock.patch.dict(sys.modules, modules):
            with SandboxClient("modal") as client:
                ctrl = client.control()
                self.assertEqual(ctrl.read_file("sb-1", "/tmp/a"), b"aaabbb")
                self.assertTrue(closed)
                ctrl.write_file("sb-1", "/tmp/b", big_payload)
                self.assertEqual(len(written_chunks), 2)
                self.assertEqual(b"".join(written_chunks), big_payload)
                self.assertEqual(
                    open_calls, [("/tmp/a", "rb"), ("/tmp/b", "wb")]
                )

    def test_modal_control_end_oom_terminated_running_and_not_found(
        self,
    ) -> None:
        class _NotFoundError(Exception):
            status_code = 404

        def _factory(sandbox_id: str, _client: Any) -> Any:
            if sandbox_id == "sb-oom":
                return types.SimpleNamespace(
                    poll=_AsyncMethod(self._coro(137)),
                    _result=types.SimpleNamespace(
                        status=2, exitcode=137, exception="container killed"
                    ),
                )
            if sandbox_id == "sb-term":
                return types.SimpleNamespace(
                    poll=_AsyncMethod(self._coro(137)),
                    _result=types.SimpleNamespace(
                        status=3, exitcode=137, exception=""
                    ),
                )
            if sandbox_id == "sb-run":
                return types.SimpleNamespace(
                    poll=_AsyncMethod(self._coro(None)),
                    _result=None,
                )
            if sandbox_id == "sb-gone":

                async def _poll_err() -> None:
                    raise _NotFoundError("Sandbox sb-gone not found")

                return types.SimpleNamespace(
                    poll=_AsyncMethod(_poll_err),
                    _result=types.SimpleNamespace(
                        status="FAILURE",
                        exitcode=137,
                        exception="OOMKilled",
                    ),
                )
            raise AssertionError(sandbox_id)

        modules = _make_modal_modules(_factory)
        with mock.patch.dict(sys.modules, modules):
            with SandboxClient("modal") as client:
                ctrl = client.control()
                oom_end = ctrl.end("sb-oom")
                self.assertEqual(
                    oom_end,
                    SandboxEnd(
                        status="FAILURE",
                        exit_code=137,
                        message="container killed",
                        oom_suspected=True,
                    ),
                )

                term_end = ctrl.end("sb-term")
                self.assertEqual(
                    term_end,
                    SandboxEnd(
                        status="TERMINATED",
                        exit_code=137,
                        message="",
                        oom_suspected=False,
                    ),
                )

                self.assertIsNone(ctrl.end("sb-run"))

                with self.assertRaises(SandboxNotFoundError) as ctx:
                    ctrl.poll("sb-gone")
                self.assertEqual(
                    ctx.exception.context.get("end"),
                    SandboxEnd(
                        status="FAILURE",
                        exit_code=137,
                        message="OOMKilled",
                        oom_suspected=True,
                    ),
                )


class DaytonaControlTests(unittest.TestCase):

    def test_sync_and_async_daytona_control_full_lifecycle(self) -> None:
        sb = _FakeDaytonaSandbox(
            "dy-1",
            state="started",
            files={"/a.txt": b"hello"},
        )
        sb_none = _FakeDaytonaSandbox(
            "dy-none",
            state="started",
            exec_response=types.SimpleNamespace(result="done", exit_code=None),
        )
        sb_oom = _FakeDaytonaSandbox(
            "dy-oom",
            state="error",
            error_reason="OOMKilled: memory limit exceeded",
            exit_code=137,
        )
        sb_stopped = _FakeDaytonaSandbox(
            "dy-stopped",
            state="stopped",
            error_reason=None,
            exit_code=0,
        )
        sb_gone = _FakeDaytonaSandbox(
            "dy-gone",
            state="error",
            error_reason="sandbox terminated (oom)",
            exit_code=137,
            exec_error=_FakeDaytonaNotFoundError("sandbox dy-gone not found"),
        )
        sandboxes = {
            "dy-1": sb,
            "dy-none": sb_none,
            "dy-oom": sb_oom,
            "dy-stopped": sb_stopped,
            "dy-gone": sb_gone,
        }
        modules, state = _make_daytona_modules(sandboxes)

        with mock.patch.dict(sys.modules, modules):
            with SandboxClient(
                "daytona", backend_config={"api_key": "k"}
            ) as client:
                with client.control() as ctrl:
                    self.assertIsInstance(ctrl, DaytonaControl)
                    self.assertIsInstance(ctrl, SandboxControl)
                    self.assertEqual(ctrl.read_file("dy-1", "/a.txt"), b"hello")
                    ctrl.write_file("dy-1", "/b.txt", b"world")
                    self.assertEqual(
                        ctrl.list_files("dy-1", "/"), ["/a.txt", "/b.txt"]
                    )

                    res = ctrl.execute_command("dy-1", "echo", args=["hi"])
                    self.assertEqual(res.exit_code, 0)
                    self.assertEqual(res.stdout, "ok")
                    self.assertEqual(sb.exec_calls, ["echo hi"])

                    res_none = ctrl.execute_command("dy-none", "echo hi")
                    self.assertIsNone(res_none.exit_code)
                    self.assertEqual(sb_none.exec_calls, ["echo hi"])

                    self.assertIsNone(ctrl.poll("dy-1"))
                    self.assertTrue(ctrl.is_scheduled("dy-1"))
                    self.assertIsNone(ctrl.end("dy-1"))

                    self.assertEqual(ctrl.poll("dy-oom"), 137)
                    self.assertEqual(
                        ctrl.end("dy-oom"),
                        SandboxEnd(
                            status="FAILURE",
                            exit_code=137,
                            message="OOMKilled: memory limit exceeded",
                            oom_suspected=True,
                        ),
                    )
                    self.assertEqual(ctrl.poll("dy-stopped"), 0)
                    self.assertEqual(
                        ctrl.end("dy-stopped"),
                        SandboxEnd(
                            status="STOPPED",
                            exit_code=0,
                            message="",
                            oom_suspected=False,
                        ),
                    )

                    with self.assertRaises(SandboxPathNotFoundError):
                        ctrl.read_file("dy-1", "/missing.txt")

                    with self.assertRaises(SandboxNotFoundError) as missing_ctx:
                        ctrl.read_file("dy-does-not-exist", "/a.txt")
                    self.assertNotIn("end", missing_ctx.exception.context)

                    with self.assertRaises(SandboxNotFoundError) as gone_ctx:
                        ctrl.execute_command("dy-gone", "echo hi")
                    self.assertEqual(
                        gone_ctx.exception.context.get("end"),
                        SandboxEnd(
                            status="FAILURE",
                            exit_code=137,
                            message="sandbox terminated (oom)",
                            oom_suspected=True,
                        ),
                    )

                    with self.assertRaises(SandboxConfigurationError):
                        ctrl.poll("dy-1", timeout=0)

                    ctrl.terminate("dy-1")
                    self.assertEqual(state["deleted"], ["dy-1"])

                # Closing control does not close the parent Daytona SDK client.
                self.assertFalse(state["clients"][0].closed)

            async def _run_async() -> None:
                async with AsyncSandboxClient(
                    "daytona", backend_config={"api_key": "k"}
                ) as aclient:
                    async with await aclient.control() as actrl:
                        self.assertIsInstance(actrl, AsyncDaytonaControl)
                        self.assertIsInstance(actrl, AsyncSandboxControl)
                        self.assertIsNone(await actrl.poll("dy-none"))
                        self.assertIsNone(
                            (
                                await actrl.execute_command("dy-none", "echo x")
                            ).exit_code
                        )
                        end = await actrl.end("dy-oom")
                        self.assertIsNotNone(end)
                        assert end is not None
                        self.assertTrue(end.oom_suspected)

            asyncio.run(_run_async())

    def test_daytona_control_timeout_does_not_block_on_hung_call(self) -> None:
        release = threading.Event()
        sb = _FakeDaytonaSandbox("dy-hang")

        def _hung_exec(_command: str) -> Any:
            release.wait(timeout=10.0)
            return types.SimpleNamespace(result="", exit_code=0)

        sb.process.exec = _hung_exec
        modules, _ = _make_daytona_modules({"dy-hang": sb})

        try:
            with mock.patch.dict(sys.modules, modules):
                with SandboxClient(
                    "daytona", backend_config={"api_key": "k"}
                ) as client:
                    ctrl = client.control()
                    start = time.monotonic()
                    with self.assertRaises(SandboxTimeoutError) as ctx:
                        ctrl.execute_command(
                            "dy-hang", "sleep 100", timeout=0.05
                        )
                    elapsed = time.monotonic() - start
                    self.assertLess(elapsed, 1.0)
                    self.assertEqual(ctx.exception.backend, "daytona")
                    self.assertEqual(ctx.exception.op, "execute_command")
                    self.assertEqual(
                        ctx.exception.outcome, ErrorOutcome.UNKNOWN
                    )

                async def _run_async() -> None:
                    async with AsyncSandboxClient(
                        "daytona", backend_config={"api_key": "k"}
                    ) as aclient:
                        actrl = await aclient.control()
                        start_a = time.monotonic()
                        with self.assertRaises(SandboxTimeoutError):
                            await actrl.execute_command(
                                "dy-hang", "sleep 100", timeout=0.05
                            )
                        self.assertLess(time.monotonic() - start_a, 1.0)

                asyncio.run(_run_async())
        finally:
            release.set()

    def test_daytona_transitional_states_not_terminal(self) -> None:
        sandboxes = {
            f"dy-{st}": _FakeDaytonaSandbox(f"dy-{st}", state=st)
            for st in ("stopping", "archiving", "destroying")
        }
        modules, _ = _make_daytona_modules(sandboxes)
        with mock.patch.dict(sys.modules, modules):
            with SandboxClient(
                "daytona", backend_config={"api_key": "k"}
            ) as client:
                ctrl = client.control()
                for st in ("stopping", "archiving", "destroying"):
                    sid = f"dy-{st}"
                    self.assertIsNone(ctrl.end(sid))
                    self.assertIsNone(ctrl.poll(sid))
                    self.assertFalse(ctrl.is_scheduled(sid))

    def test_daytona_is_scheduled_honors_shorter_probe_timeout(self) -> None:
        modules, _ = _make_daytona_modules(
            {"dy-slow": _FakeDaytonaSandbox("dy-slow")}, get_delay=5.0
        )
        with mock.patch.dict(sys.modules, modules):
            with SandboxClient(
                "daytona", backend_config={"api_key": "k"}
            ) as client:
                ctrl = client.control()
                start = time.monotonic()
                with self.assertRaises(SandboxTimeoutError):
                    ctrl.is_scheduled(
                        "dy-slow", timeout=10.0, probe_timeout=0.05
                    )
                self.assertLess(time.monotonic() - start, 1.0)

            async def _run_async() -> None:
                async with AsyncSandboxClient(
                    "daytona", backend_config={"api_key": "k"}
                ) as aclient:
                    actrl = await aclient.control()
                    start_a = time.monotonic()
                    with self.assertRaises(SandboxTimeoutError):
                        await actrl.is_scheduled(
                            "dy-slow", timeout=10.0, probe_timeout=0.05
                        )
                    self.assertLess(time.monotonic() - start_a, 1.0)

            asyncio.run(_run_async())

    def test_async_daytona_execute_command_snapshots_args(self) -> None:
        sb = _FakeDaytonaSandbox("dy-1", exec_delay=0.05)
        modules, _ = _make_daytona_modules({"dy-1": sb})

        async def _run() -> None:
            async with AsyncSandboxClient(
                "daytona", backend_config={"api_key": "k"}
            ) as aclient:
                actrl = await aclient.control()
                caller_args = ["original"]
                task = asyncio.create_task(
                    actrl.execute_command("dy-1", "echo", args=caller_args)
                )
                await asyncio.sleep(0)
                caller_args.append("mutated")
                await task

        with mock.patch.dict(sys.modules, modules):
            asyncio.run(_run())
        self.assertEqual(sb.exec_calls, ["echo original"])

    def test_nullable_exit_code_in_preset_setup_and_parse_result(self) -> None:
        preset = SandboxPreset(
            name="test-preset",
            description="test preset",
            setup_commands=["echo setup"],
        )
        sb_none = Sandbox._from_session(
            "daytona",
            DaytonaSession(
                client=object(),
                sandbox=_FakeDaytonaSandbox(
                    exec_response=types.SimpleNamespace(
                        result="ok", exit_code=None
                    )
                ),
            ),
            SandboxConfig(backend="daytona"),
        )
        # Unknown exit_code (None) must not abort preset setup as nonzero.
        sb_none._run_preset_setup(preset)

        sb_fail = Sandbox._from_session(
            "daytona",
            DaytonaSession(
                client=object(),
                sandbox=_FakeDaytonaSandbox(
                    exec_response=types.SimpleNamespace(
                        result="boom", exit_code=2
                    )
                ),
            ),
            SandboxConfig(backend="daytona"),
        )
        with self.assertRaises(SandboxCreationError):
            sb_fail._run_preset_setup(preset)

        parsed = _parse_result(
            SandboxResult(stdout='{"x": 1}', exit_code=None), dict
        )
        self.assertEqual(parsed, {"x": 1})
        with self.assertRaises(CommandFailedError):
            _parse_result(SandboxResult(stdout='{"x": 1}', exit_code=1), dict)

        agent_res = AgentRunResult(text="done", exit_code=None)
        self.assertIsNone(agent_res.exit_code)


if __name__ == "__main__":
    unittest.main()
