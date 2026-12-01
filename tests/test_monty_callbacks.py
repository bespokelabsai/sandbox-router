"""Host callback contract, using real Monty workers and deterministic host code."""

from __future__ import annotations

import asyncio
import gc
import threading
import time
import weakref
from dataclasses import dataclass
from unittest import mock

import pytest

from bespokelabs.sandbox import (
    AsyncSandbox,
    ExternalFunctions,
    FeatureNotSupportedError,
    RemoteSandbox,
    Sandbox,
    SandboxConfigurationError,
    SandboxExecutionError,
)


@pytest.fixture
def monty():
    return pytest.importorskip("pydantic_monty")


def test_conditional_followup_and_structured_results(monty):
    calls = []

    def ask(trace: str, questions: dict[str, str]) -> dict[str, float]:
        calls.append((trace, questions))
        return dict.fromkeys(questions, 0.9 if "failure" in trace else 0.1)

    @dataclass
    class Decision:
        answer: str

    functions: ExternalFunctions = {"ask": ask}
    with Sandbox("monty") as sb:
        result = sb.execute_code(
            """
import json
def decide(trace, ask):
    for chunk in trace.split("\\n\\n"):
        probabilities = ask(chunk, {"failure": "Does this show a failure?"})
        if probabilities["failure"] > 0.7:
            confirmation = ask(trace, questions={"confirmed": "Supported?"})
            return "yes" if confirmation["confirmed"] > 0.6 else "no"
    return "no"
print(json.dumps({"answer": decide("ok\\n\\nfailure", ask)}))
""",
            external_functions=functions,
            return_type=Decision,
        )
        assert result == Decision("yes")
    assert calls == [
        ("ok", {"failure": "Does this show a failure?"}),
        ("failure", {"failure": "Does this show a failure?"}),
        ("ok\n\nfailure", {"confirmed": "Supported?"}),
    ]


@pytest.mark.parametrize("registration", [None, {}])
def test_retained_references_need_current_registration(monty, registration):
    old = mock.Mock(return_value=1)
    new = mock.Mock(return_value=2)
    with Sandbox("monty") as sb, Sandbox("monty") as other:
        assert (
            sb.execute_code(
                "saved = ask\nrefs = [ask]\ndef later(f=ask):\n    return f()\nprint(ask())",
                external_functions={"ask": old},
            ).stdout
            == "1\n"
        )
        for code in ("ask()", "saved()", "refs[0]()", "later()"):
            result = sb.execute_code(code, external_functions=registration)
            assert result.exit_code == 1
            assert "NameError" in result.stderr
        assert other.execute_code("ask()").exit_code == 1
        assert (
            sb.execute_code(
                "print(saved(), refs[0](), later())",
                external_functions={"ask": new},
            ).stdout
            == "2 2 2\n"
        )
        assert sb.execute_code("print(42)").stdout == "42\n"
    old.assert_called_once_with()
    assert new.call_count == 3


def test_callback_mapping_is_snapshotted(monty):
    functions = {}

    def ask():
        functions.clear()
        return 7

    functions["ask"] = ask
    with Sandbox("monty") as sb:
        assert (
            sb.execute_code(
                "print(ask(), ask())", external_functions=functions
            ).stdout
            == "7 7\n"
        )


@pytest.mark.parametrize(
    "code",
    [
        "unregistered()",
        "ask.__globals__",
        "ask.__closure__",
        "import subprocess",
        "import socket",
    ],
)
def test_callbacks_do_not_expose_host_internals(monty, code):
    with Sandbox("monty") as sb:
        result = sb.execute_code(code, external_functions={"ask": lambda: 1})
        assert result.exit_code == 1


def test_host_budget_errors_are_guest_catchable(monty):
    remaining = 1

    def ask():
        nonlocal remaining
        if remaining == 0:
            raise ValueError("call budget exhausted")
        remaining -= 1
        return {"score": 0.9}

    with Sandbox("monty") as sb:
        result = sb.execute_code(
            "print(ask())\ntry:\n    ask()\nexcept ValueError as e:\n    print(str(e))",
            external_functions={"ask": ask},
        )
        assert result.exit_code == 0
        assert "call budget exhausted" in result.stdout
        result = sb.execute_code("ask()", external_functions={"ask": ask})
        assert result.exit_code == 1
        assert "ValueError: call budget exhausted" in result.stderr
        assert __file__ not in result.stderr
        assert sb.execute_code("print(3)").stdout == "3\n"
        assert sb.execute_code("ask()").exit_code == 1


@pytest.mark.parametrize(
    "code, options, expected",
    [
        ("ask()\nwhile True: pass", {"timeout_secs": 0.02}, 124),
        ('ask()\nx = "a" * 100_000_000', {"memory_mb": 1}, 1),
        ("print(ask())", {"backend_options": {"max_output_bytes": 1}}, 1),
        (
            "for i in range(20):\n    ask()",
            {"backend_options": {"max_suspensions": 3}},
            1,
        ),
    ],
)
def test_limits_close_worker_and_release_callbacks(
    monty, code, options, expected
):
    callback = mock.Mock(return_value="result")
    ref = weakref.ref(callback)
    with Sandbox("monty", **options) as sb:
        result = sb.execute_code(code, external_functions={"ask": callback})
        assert result.exit_code == expected
        assert callback.called
        del callback
        gc.collect()
        assert ref() is None
        with pytest.raises(SandboxExecutionError, match="closed"):
            sb.execute_code("print(1)")


@pytest.mark.parametrize("code", ["saved = ask; ask()", "ask(); 1 / 0", "if"])
def test_success_and_errors_release_callback_objects(monty, code):
    callback = mock.Mock(return_value=1)
    ref = weakref.ref(callback)
    with Sandbox("monty") as sb:
        sb.execute_code(code, external_functions={"ask": callback})
        del callback
        gc.collect()
        assert ref() is None
        assert sb.execute_code("ask()").exit_code == 1


@pytest.mark.parametrize(
    "functions", [{"not a name": lambda: 1}, {"for": lambda: 1}, {"ask": 1}]
)
def test_invalid_callback_registration(monty, functions):
    with Sandbox("monty") as sb:
        with pytest.raises(SandboxConfigurationError, match="identifiers"):
            sb.execute_code("print(1)", external_functions=functions)
        assert sb.execute_code("print(2)").stdout == "2\n"


def test_coroutine_callbacks_and_hidden_awaitables_rejected(monty):
    async def ask():
        return 1

    class AsyncCallable:

        async def __call__(self):
            return 1

    with Sandbox("monty") as sb:
        for callback in (ask, AsyncCallable()):
            with pytest.raises(SandboxConfigurationError, match="synchronous"):
                sb.execute_code("ask()", external_functions={"ask": callback})
        coroutine = ask()
        result = sb.execute_code(
            "ask()", external_functions={"ask": lambda: coroutine}
        )
        assert result.exit_code == 1
        assert "must not return awaitables" in result.stderr
        assert coroutine.cr_frame is None  # Closed, not leaked or scheduled.


def test_host_work_is_not_bounded_by_guest_timeout(monty):
    def ask():
        time.sleep(0.04)
        return {"done": True}

    with Sandbox("monty", timeout_secs=0.01) as sb:
        result = sb.execute_code(
            'print(ask()["done"])', external_functions={"ask": ask}
        )
        assert result.stdout == "True\n"
        assert result.exit_code == 0


def test_async_callbacks_use_worker_thread_and_cancellation_revokes(monty):
    async def run():
        entered = threading.Event()
        release = threading.Event()
        calls = []
        loop_thread = threading.get_ident()

        def ask():
            calls.append(threading.get_ident())
            entered.set()
            assert release.wait(5), "test failed to release host callback"
            return 1

        async with await AsyncSandbox.create("monty") as sb:
            task = asyncio.create_task(
                sb.execute_code(
                    "saved = ask\nprint(ask())\nprint(ask())",
                    external_functions={"ask": ask},
                )
            )
            try:

                async def wait_for_callback():
                    while not entered.is_set():
                        await asyncio.sleep(0.001)

                await asyncio.wait_for(wait_for_callback(), 3)
                assert calls == [calls[0]] and calls[0] != loop_thread
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
            finally:
                release.set()
                if not task.done():
                    await task
            # Session lock waits until the previous feed has finished. Its second
            # call must not reach the host even though the first was in flight.
            assert (await sb.execute_code("print(42)")).stdout == "42\n"
            assert len(calls) == 1
            assert (await sb.execute_code("saved()")).exit_code == 1
            assert (
                await sb.execute_code(
                    "print(saved())",
                    external_functions={"ask": lambda: 9},
                )
            ).stdout == "9\n"

    asyncio.run(run())


def test_async_registration_and_sync_event_loop_rejection(monty):
    async def callback():
        return 1

    async def run():
        async with await AsyncSandbox.create("monty") as sb:
            with pytest.raises(SandboxConfigurationError, match="synchronous"):
                await sb.execute_code(
                    "ask()", external_functions={"ask": callback}
                )
            with pytest.raises(SandboxConfigurationError, match="AsyncSandbox"):
                sb._sandbox.execute_code(
                    "ask()", external_functions={"ask": lambda: 1}
                )
            result = await sb.execute_code(
                'print(ask()["answer"])',
                external_functions={"ask": lambda: {"answer": 42}},
            )
            assert result.stdout == "42\n"

    asyncio.run(run())


@pytest.mark.parametrize("functions", [{}, {"ask": lambda: 1}])
def test_unsupported_backend_and_remote_reject_before_execution(functions):
    with Sandbox("local") as sb:
        with mock.patch.object(sb._session, "execute_code") as execute:
            with pytest.raises(FeatureNotSupportedError, match="Monty"):
                sb.execute_code("ask()", external_functions=functions)
            execute.assert_not_called()
    client = mock.Mock()
    remote = RemoteSandbox(client, "test", "monty")
    with pytest.raises(FeatureNotSupportedError, match="HTTP"):
        remote.execute_code("ask()", external_functions=functions)
    client._request.assert_not_called()


def test_async_unsupported_backend_rejects():
    async def run():
        async with await AsyncSandbox.create("local") as sb:
            with pytest.raises(FeatureNotSupportedError, match="Monty"):
                await sb.execute_code(
                    "ask()", external_functions={"ask": lambda: 1}
                )

    asyncio.run(run())


def test_host_interruption_discards_worker_and_revokes_wrappers(monty):
    retained = []

    def interrupted_feed(code, **kwargs):
        retained.append(kwargs["external_lookup"]["ask"])
        raise KeyboardInterrupt("interrupted while driving worker")

    with Sandbox("monty") as sb:
        # The ExitStack still owns the actual worker; replace only its driver.
        sb._session._session = mock.Mock(feed_run=interrupted_feed)
        with pytest.raises(KeyboardInterrupt):
            sb.execute_code("ask()", external_functions={"ask": lambda: 1})
        with pytest.raises(RuntimeError, match="expired"):
            retained[0]()
        with pytest.raises(SandboxExecutionError, match="closed"):
            sb.execute_code("print(1)")
