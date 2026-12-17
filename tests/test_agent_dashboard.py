"""Hosted agent metering, persistence, isolation, and cost provenance."""

from __future__ import annotations

import json
import tempfile
import unittest
from decimal import Decimal
from pathlib import Path
from unittest.mock import Mock, patch

from bespokelabs.sandbox import RemoteSandbox, RemoteSandboxClient, Sandbox
from bespokelabs.sandbox.control_plane.agent_usage import agent_usage_record
from bespokelabs.sandbox.control_plane.errors import (
    AuthorizationError,
    ConflictError,
    NotFoundError,
)
from bespokelabs.sandbox.control_plane.service import ControlPlane
from bespokelabs.sandbox.control_plane.store import SQLiteStore
from bespokelabs.sandbox.exceptions import SandboxExecutionError
from bespokelabs.sandbox.types import (
    AgentRunResult,
    SandboxConfig,
    SandboxResult,
    Usage,
)

try:
    from fastapi.testclient import TestClient

    from bespokelabs.sandbox.control_plane.api import create_app
except ImportError:
    TestClient = create_app = None


CODEX_OUTPUT = "\n".join(
    json.dumps(e)
    for e in [
        {"type": "thread.started", "thread_id": "demo-thread"},
        {"type": "turn.started"},
        {
            "type": "item.completed",
            "item": {"type": "agent_message", "text": "Done."},
        },
        {
            "type": "turn.completed",
            "usage": {
                "input_tokens": 1000000,
                "cached_input_tokens": 200000,
                "output_tokens": 50000,
            },
        },
    ]
)
GROK_OUTPUT = json.dumps(
    {
        "text": "Grok done.",
        "usage": {
            "input_tokens": 1000,
            "output_tokens": 200,
            "cache_read_input_tokens": 300,
        },
        "total_cost_usd": 1.25,
    }
)
ANTIGRAVITY_ENVELOPE = {
    "conversation_id": "agy-1",
    "status": "SUCCESS",
    "response": "Done.",
    "usage": {
        "input_tokens": 100,
        "output_tokens": 30,
        "thinking_tokens": 20,
        "cache_read_tokens": 80,
        "total_tokens": 130,
    },
}


class AgentDashboardTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "agent.db"
        self.store = SQLiteStore(self.path, key_pepper="test")
        self.sessions = []

        def factory(backend, **config):
            session = Mock()
            session.execute_command.return_value = SandboxResult(
                stdout=CODEX_OUTPUT
            )
            self.sessions.append(session)
            runtime = Sandbox._from_session(
                backend, session, SandboxConfig(backend=backend)
            )
            runtime.estimate_compute_cost = lambda elapsed: 0.5
            return runtime

        self.service = ControlPlane(
            self.store, sandbox_factory=factory, allowed_backends=["local"]
        )
        _, self.key = self.service.bootstrap_organization("One")
        self.principal = self.store.authenticate(self.key.secret)
        _, other_key = self.service.bootstrap_organization("Other")
        self.other = self.store.authenticate(other_key.secret)
        self.sb = self.service.create_sandbox(self.principal, "local", {})

    def tearDown(self):
        self.service.close()
        self.temp.cleanup()

    def run_agent(self, **kwargs):
        return self.service.run_agent(
            self.principal,
            self.sb.id,
            prompt="Explain",
            harness="codex",
            model="gpt-5.3-codex",
            **kwargs,
        )

    def test_estimate_cache_split_persistence_and_idempotency(self):
        first = self.run_agent(request_id="once")
        second = self.run_agent(request_id="once")
        self.assertEqual(first, second)
        self.sessions[0].execute_command.assert_called_once()
        usage = first["agent_usage"]
        self.assertEqual(usage["input_tokens"], 800000)
        self.assertEqual(usage["cache_read_tokens"], 200000)
        self.assertEqual(usage["total_tokens"], 1050000)
        self.assertEqual(Decimal(usage["cost_usd"]), Decimal("2.135"))
        self.assertEqual(usage["cost_state"], "estimated")
        self.assertEqual(usage["pricing_as_of"], "2026-11-07")
        self.assertEqual(usage["rates_per_million"]["cached_input"], "0.175")
        self.assertEqual(first["usage"]["provider_cost_usd"], "0.5")
        reopened = SQLiteStore(self.path, key_pepper="test")
        fresh_service = ControlPlane(reopened, allowed_backends=["local"])
        replay = fresh_service.run_agent(
            self.principal,
            self.sb.id,
            prompt="Explain",
            harness="codex",
            model="gpt-5.3-codex",
            request_id="once",
        )
        self.assertEqual(replay, first)
        detail = fresh_service.sandbox_detail(self.principal, self.sb.id)
        self.assertEqual(detail["agent_usage"]["runs"], 1)
        self.assertEqual(detail["agent_runs"][0]["cost_state"], "estimated")
        self.assertEqual(detail["agent_usage"]["estimated_cost_usd"], "2.135")
        with reopened._connect() as connection:
            self.assertEqual(
                connection.execute(
                    "SELECT count(*) FROM agent_usage"
                ).fetchone()[0],
                1,
            )
            self.assertEqual(
                connection.execute(
                    "SELECT count(*) FROM usage_events"
                ).fetchone()[0],
                1,
            )

    def test_mixed_reported_estimated_unknown_and_date_filters(self):
        self.run_agent()
        self.sessions[0].execute_command.return_value = SandboxResult(
            stdout=GROK_OUTPUT, exit_code=1
        )
        response = self.service.run_agent(
            self.principal, self.sb.id, prompt="Explain", harness="grok"
        )
        self.assertEqual(response["exit_code"], 1)
        self.assertEqual(response["agent_usage"]["cost_state"], "reported")
        self.sessions[0].execute_command.return_value = SandboxResult(
            stdout="CLI crashed", exit_code=1
        )
        self.run_agent()
        for group in ("sandbox", "backend", "day"):
            rows = self.service.cost_summary(self.principal, group_by=group)
            usage = next(
                r["agent_usage"] for r in rows if r["agent_usage"]["runs"]
            )
            self.assertEqual(usage["runs"], 3)
            self.assertEqual(usage["total_tokens"], 1051500)
            self.assertEqual(usage["reported_cost_usd"], "1.25")
            self.assertEqual(usage["estimated_cost_usd"], "2.135")
            self.assertEqual(usage["unknown_cost_runs"], 1)
            self.assertEqual(usage["unknown_usage_runs"], 1)
        with self.store._connect() as connection:
            connection.execute(
                "UPDATE agent_usage SET created_at='2026-01-02T00:00:00+00:00'"
            )
        inclusive = self.store.summarize_agent_usage(
            self.principal.organization_id,
            start="2026-01-02T00:00:00Z",
            end="2026-01-03T00:00:00Z",
        )
        self.assertEqual(inclusive[self.sb.id]["runs"], 3)
        exclusive = self.store.summarize_agent_usage(
            self.principal.organization_id, end="2026-01-02T00:00:00Z"
        )
        self.assertEqual(exclusive, {})
        with self.assertRaises(ValueError):
            self.store.summarize_agent_usage(
                self.principal.organization_id,
                start="2026-01-03T00:00:00Z",
                end="2026-01-02T00:00:00Z",
            )

    def test_antigravity_runs_are_metered_without_a_cost(self):
        self.sessions[0].execute_command.return_value = SandboxResult(
            stdout=json.dumps(ANTIGRAVITY_ENVELOPE)
        )
        response = self.service.run_agent(
            self.principal,
            self.sb.id,
            prompt="Explain",
            harness="antigravity",
            model="gemini-3.8-flash-medium",
        )
        self.sessions[0].execute_command.assert_called_once_with(
            "agy",
            [
                "--output-format",
                "json",
                "--model",
                "gemini-3.8-flash-medium",
                "--print=Explain",
            ],
        )
        self.assertEqual(response["text"], "Done.")
        usage = response["agent_usage"]
        self.assertEqual(usage["harness"], "antigravity")
        self.assertEqual(usage["total_tokens"], 210)
        self.assertEqual(usage["cache_read_tokens"], 80)
        self.assertTrue(usage["tokens_known"])
        self.assertFalse(usage["usage_is_incomplete"])
        self.assertEqual(usage["cost_state"], "unavailable")
        self.assertIsNone(usage["cost_usd"])
        detail = self.service.sandbox_detail(self.principal, self.sb.id)
        self.assertEqual(detail["agent_usage"]["unknown_cost_runs"], 1)

    def test_isolation_read_scope_and_request_conflicts(self):
        self.run_agent(request_id="once")
        with self.assertRaises(NotFoundError):
            self.service.sandbox_detail(self.other, self.sb.id)
        with self.assertRaises(NotFoundError):
            self.service.run_agent(self.other, self.sb.id, prompt="Explain")
        self.assertEqual(self.service.cost_summary(self.other), [])
        key = self.service.issue_api_key(
            self.principal, name="Inventory only", scopes=["sandboxes:read"]
        )
        reader = self.store.authenticate(key.secret)
        detail = self.service.sandbox_detail(reader, self.sb.id)
        self.assertIsNone(detail["agent_usage"])
        self.assertEqual(detail["agent_runs"], [])
        self.assertNotIn("agent_usage", detail["executions"][0]["response"])
        with self.assertRaises(AuthorizationError):
            self.service.run_agent(reader, self.sb.id, prompt="Explain")
        with self.assertRaises(ConflictError):
            self.service.run_agent(
                self.principal,
                self.sb.id,
                prompt="Different",
                harness="codex",
                model="gpt-5.3-codex",
                request_id="once",
            )
        with self.assertRaises(ConflictError):
            self.service.execute(
                self.principal, self.sb.id, command="echo", request_id="once"
            )
        self.assertEqual(self.sessions[0].execute_command.call_count, 1)

    def test_provider_failure_is_unknown_and_not_rerun(self):
        self.sessions[0].execute_command.side_effect = RuntimeError(
            "Disconnected"
        )
        with self.assertRaises(SandboxExecutionError):
            self.run_agent(request_id="failed")
        usage = self.store.agent_runs(self.principal.organization_id)[0]
        self.assertEqual(usage["cost_state"], "unavailable")
        self.assertFalse(usage["tokens_known"])
        self.assertIsNone(usage["cost_usd"])
        with self.assertRaises(ConflictError):
            self.run_agent(request_id="failed")
        self.assertEqual(self.sessions[0].execute_command.call_count, 1)

    def test_execute_only_responses_and_replays_hide_usage(self):
        key = self.service.issue_api_key(
            self.principal, name="Execute only", scopes=["sandboxes:execute"]
        )
        executor = self.store.authenticate(key.secret)

        def execute(principal, request_id):
            return self.service.run_agent(
                principal,
                self.sb.id,
                prompt="Explain",
                harness="codex",
                model="gpt-5.3-codex",
                request_id=request_id,
            )

        # Authorization belongs to the caller, not the key that created the
        # cached result. Full metadata must still be stored for usage readers.
        for creator in (executor, self.principal):
            request_id = creator.api_key_id
            first = execute(creator, request_id)
            self.assertEqual(
                "agent_usage" in first, creator.allows("usage:read")
            )
            self.assertNotIn("agent_usage", execute(executor, request_id))
            self.assertEqual(
                execute(self.principal, request_id)["agent_usage"][
                    "cost_state"
                ],
                "estimated",
            )
            # Exercise the race path where begin_execution sees a completion
            # that was not present at the initial cache lookup.
            with patch.object(
                self.store, "cached_agent_execution", return_value=None
            ):
                self.assertNotIn("agent_usage", execute(executor, request_id))
        self.assertEqual(self.sessions[0].execute_command.call_count, 2)
        self.assertEqual(
            len(self.store.agent_runs(self.principal.organization_id)), 2
        )

        remote = RemoteSandboxClient("https://testserver", key.secret)
        with patch.object(
            remote,
            "_request",
            return_value=execute(executor, executor.api_key_id),
        ):
            result = RemoteSandbox(remote, self.sb.id, "local").run_agent(
                "Explain"
            )
        self.assertEqual(result.agent_usage, {})
        self.assertEqual(result.text, "Done.")

    def test_interrupted_run_is_not_reexecuted_after_restart(self):
        # Simulate termination of the process between the external side effect
        # and saving the response. The original outcome cannot be inferred.
        self.sessions[0].execute_command.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self.run_agent(request_id="interrupted")
        restarted = ControlPlane(SQLiteStore(self.path, key_pepper="test"))
        with self.assertRaisesRegex(
            ConflictError, "verify the prior run has stopped"
        ):
            restarted.run_agent(
                self.principal,
                self.sb.id,
                prompt="Explain",
                harness="codex",
                model="gpt-5.3-codex",
                request_id="interrupted",
            )
        self.sessions[0].execute_command.assert_called_once()
        self.assertEqual(
            self.store.agent_runs(self.principal.organization_id), []
        )

    @unittest.skipIf(TestClient is None, "server dependencies missing")
    def test_http_and_remote_client_end_to_end(self):
        client = TestClient(create_app(self.service))
        remote = RemoteSandboxClient("https://testserver", self.key.secret)

        def request(method, path, payload=None, *, idempotency_key=None):
            headers = {"Authorization": f"Bearer {self.key.secret}"}
            if idempotency_key:
                headers["Idempotency-Key"] = idempotency_key
            response = client.request(
                method, remote._api_prefix + path, json=payload, headers=headers
            )
            self.assertEqual(response.status_code, 200, response.text)
            return response.json()

        with patch.object(remote, "_request", side_effect=request):
            sb = RemoteSandbox(remote, self.sb.id, "local")
            result = sb.run_agent(
                "Explain",
                harness="codex",
                model="gpt-5.3-codex",
                idempotency_key="http-once",
            )
            self.assertEqual(result.text, "Done.")
            self.assertEqual(result.agent_usage["cost_state"], "estimated")
            self.assertEqual(
                sb.run_agent(
                    "Explain",
                    harness="codex",
                    model="gpt-5.3-codex",
                    idempotency_key="http-once",
                ),
                result,
            )
            costs = remote.costs()
            self.assertEqual(
                costs["items"][0]["agent_usage"]["estimated_cost_runs"], 1
            )
        self.assertEqual(
            client.post(
                f"/v1/sandboxes/{self.sb.id}/agent", json={"prompt": "x"}
            ).status_code,
            401,
        )
        response = client.post(
            f"/v1/sandboxes/{self.sb.id}/agent",
            json={"prompt": "x", "harness": "bad"},
            headers={"Authorization": f"Bearer {self.key.secret}"},
        )
        self.assertEqual(response.status_code, 422)
        self.sessions[0].execute_command.return_value = SandboxResult(
            stdout=json.dumps(ANTIGRAVITY_ENVELOPE)
        )
        response = client.post(
            f"/v1/sandboxes/{self.sb.id}/agent",
            json={"prompt": "x", "harness": "antigravity"},
            headers={"Authorization": f"Bearer {self.key.secret}"},
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(
            response.json()["agent_usage"]["cost_state"], "unavailable"
        )
        client.close()


class EstimateTests(unittest.TestCase):

    def test_opencode_failure_keeps_tokens_but_not_complete_cost(self):
        from bespokelabs.sandbox._usage import (
            parse_opencode_result,
            usage_from_result,
        )

        step = {
            "type": "step_finish",
            "part": {
                "id": "step-1",
                "cost": 0.25,
                "tokens": {"input": 100, "output": 20},
            },
        }
        for exit_code, error in ((0, False), (1, False), (0, True), (1, True)):
            with self.subTest(exit_code=exit_code, error=error):
                events = [step]
                if error:
                    events.append(
                        {"type": "error", "error": {"message": "Failed"}}
                    )
                raw = parse_opencode_result("\n".join(map(json.dumps, events)))
                result = AgentRunResult(
                    raw=raw, usage=usage_from_result(raw), exit_code=exit_code
                )
                row = agent_usage_record(result, harness="opencode", model=None)
                failed = bool(exit_code or error)
                self.assertEqual(row["usage_is_incomplete"], failed)
                self.assertEqual(
                    row["cost_state"], "unavailable" if failed else "reported"
                )
                self.assertEqual(row["cost_usd"], None if failed else "0.25")
                self.assertTrue(row["tokens_known"])
                self.assertEqual(row["total_tokens"], 120)

    def result(self, raw=None):
        return AgentRunResult(
            usage=Usage(
                input_tokens=100, output_tokens=20, cache_read_tokens=50
            ),
            raw=raw or {"usage": {"input_tokens": 100, "output_tokens": 20}},
        )

    def test_unknown_models_incomplete_usage_and_overrides_are_not_priced(self):
        for model, kwargs in [
            (None, {}),
            ("future-model", {}),
            ("gpt-5.3-codex", {"extra_args": ["-m", "other"]}),
            (
                "gpt-5.3-codex",
                {"extra_args": ['--config=model_provider="custom"']},
            ),
        ]:
            row = agent_usage_record(
                self.result(), harness="codex", model=model, **kwargs
            )
            self.assertIsNone(row["cost_usd"])
            self.assertEqual(row["cost_state"], "unavailable")
        row = agent_usage_record(
            self.result(
                {"usage": {"input_tokens": 100}, "usage_is_incomplete": True}
            ),
            harness="codex",
            model="gpt-5.3-codex",
        )
        self.assertIsNone(row["cost_usd"])
        self.assertTrue(row["usage_is_incomplete"])

    def test_reported_zero_and_missing_cost_are_different(self):
        for value, expected in [(0, "reported"), (None, "unavailable")]:
            row = agent_usage_record(
                self.result(
                    {"usage": {"input_tokens": 100}, "total_cost_usd": value}
                ),
                harness="grok",
                model=None,
            )
            self.assertEqual(row["cost_state"], expected)
        row = agent_usage_record(
            self.result(
                {
                    "usage": {"input_tokens": 100},
                    "total_cost_usd": 1,
                    "cost_is_partial": True,
                }
            ),
            harness="grok",
            model=None,
        )
        self.assertIsNone(row["cost_usd"])

    def test_malformed_or_missing_source_cost_is_not_reported_zero(self):
        from bespokelabs.sandbox._usage import parse_grok_result

        for cost in (None, True, float("nan"), float("inf"), -1, "unknown"):
            raw = parse_grok_result(
                json.dumps({"text": "Done", "total_cost_usd": cost})
            )
            row = agent_usage_record(
                self.result(raw), harness="grok", model=None
            )
            self.assertEqual(row["cost_state"], "unavailable")
            self.assertIsNone(row["cost_usd"])

    def test_incomplete_codex_run_has_no_full_cost_estimate(self):
        raw = {
            "events": [
                {
                    "type": "turn.completed",
                    "usage": {"input_tokens": 100, "output_tokens": 20},
                },
                {"type": "turn.started"},
                {"type": "turn.failed"},
            ]
        }
        row = agent_usage_record(
            self.result(raw), harness="codex", model="gpt-5.3-codex"
        )
        self.assertTrue(row["usage_is_incomplete"])
        self.assertIsNone(row["cost_usd"])

    def test_antigravity_usage_is_complete_only_after_success(self):
        from bespokelabs.sandbox._usage import (
            parse_antigravity_result,
            usage_from_result,
        )

        step = {
            "event": "step_update",
            "step_update": {
                "conversation_id": "agy-1",
                "step_index": 2,
                "state": "DONE",
                "step_type": "agent_response",
                "usage": ANTIGRAVITY_ENVELOPE["usage"],
            },
        }
        done = {"event": "result", "result": ANTIGRAVITY_ENVELOPE}
        for name, events, incomplete in [
            ("json", [ANTIGRAVITY_ENVELOPE], False),
            ("stream", [step, done], False),
            ("interrupted stream", [step], True),
            ("error", [{**ANTIGRAVITY_ENVELOPE, "status": "ERROR"}], True),
            (
                "print timeout",
                [{**ANTIGRAVITY_ENVELOPE, "finished_reason": "print_timeout"}],
                True,
            ),
        ]:
            with self.subTest(name):
                raw = parse_antigravity_result(
                    "\n".join(map(json.dumps, events))
                )
                row = agent_usage_record(
                    AgentRunResult(raw=raw, usage=usage_from_result(raw)),
                    harness="antigravity",
                    model="gemini-3.8-flash-medium",
                )
                self.assertTrue(row["tokens_known"])
                self.assertEqual(row["usage_is_incomplete"], incomplete)
                self.assertEqual(row["total_tokens"], 210)
                self.assertEqual(row["cost_state"], "unavailable")
                self.assertIsNone(row["cost_usd"])

    def test_real_antigravity_error_output_is_incomplete(self):
        # Output of agy 1.5.14 with an invalid GEMINI_API_KEY, which exited
        # with code 3. The error text is shortened.
        from bespokelabs.sandbox._usage import (
            parse_antigravity_result,
            usage_from_result,
        )

        envelope = {
            "conversation_id": "c-1",
            "status": "ERROR",
            "response": "",
            "error": "agent executor error: generating and executing: "
            "Error 400, Message: API key not valid. Please pass a valid "
            "API key., Status: INVALID_ARGUMENT",
            "duration_seconds": 0,
            "num_turns": 1,
            "usage": {
                "input_tokens": 0,
                "output_tokens": 0,
                "thinking_tokens": 0,
                "cache_read_tokens": 0,
                "total_tokens": 0,
            },
            "finished_reason": "error",
        }

        def step(index, step_type):
            return {
                "event": "step_update",
                "step_update": {
                    "conversation_id": "c-1",
                    "step_index": index,
                    "state": "DONE",
                    "step_type": step_type,
                },
            }

        init = {
            "event": "init",
            "conversation_id": "c-1",
            "init": {
                "cwd": "/",
                "tools": ["run_command"],
                "permission_mode": "request-review",
            },
        }
        result = {"event": "result", "result": envelope}
        for name, events in [
            ("json", [envelope]),
            (
                "stream-json",
                [init, step(0, "user_input"), step(1, "error_message"), result],
            ),
        ]:
            with self.subTest(name):
                raw = parse_antigravity_result(
                    "\n".join(map(json.dumps, events))
                )
                self.assertEqual(raw["result"], "")
                self.assertEqual(raw["error"], envelope["error"])
                self.assertEqual(raw["finished_reason"], "error")
                row = agent_usage_record(
                    AgentRunResult(
                        raw=raw, usage=usage_from_result(raw), exit_code=3
                    ),
                    harness="antigravity",
                    model=None,
                )
                self.assertTrue(row["tokens_known"])
                self.assertTrue(row["usage_is_incomplete"])
                self.assertEqual(row["total_tokens"], 0)
                self.assertEqual(row["cost_state"], "unavailable")

    def test_antigravity_stream_cut_before_any_usage_is_incomplete(self):
        from bespokelabs.sandbox._usage import (
            parse_antigravity_result,
            usage_from_result,
        )

        # The stream stopped after the prompt step, before any step reported
        # tokens, e.g., because the sandbox timeout ended the command.
        events = [
            {"event": "init", "conversation_id": "c-1", "init": {"cwd": "/"}},
            {
                "event": "step_update",
                "step_update": {
                    "conversation_id": "c-1",
                    "step_index": 0,
                    "state": "DONE",
                    "step_type": "user_input",
                },
            },
        ]
        raw = parse_antigravity_result("\n".join(map(json.dumps, events)))
        row = agent_usage_record(
            AgentRunResult(
                raw=raw, usage=usage_from_result(raw), exit_code=124
            ),
            harness="antigravity",
            model=None,
        )
        self.assertFalse(row["tokens_known"])
        self.assertTrue(row["usage_is_incomplete"])
        self.assertEqual(row["cost_state"], "unavailable")
        # Text output has no events, so it is not marked incomplete.
        row = agent_usage_record(
            AgentRunResult(text="done"), harness="antigravity", model=None
        )
        self.assertFalse(row["tokens_known"])
        self.assertFalse(row["usage_is_incomplete"])

    def test_reported_cost_wins_over_codex_estimate(self):
        result = self.result(
            {"usage": {"input_tokens": 100}, "total_cost_usd": 0.75}
        )
        row = agent_usage_record(result, harness="codex", model="gpt-5.3-codex")
        self.assertEqual(row["cost_state"], "reported")
        self.assertEqual(row["cost_usd"], "0.75")
