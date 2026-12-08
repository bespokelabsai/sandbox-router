"""Focused security, reliability, and reaper hardening tests for the control plane."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import threading
import time
import unittest
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from fastapi.testclient import TestClient

from bespokelabs.sandbox.control_plane import cli, store_postgres
from bespokelabs.sandbox.control_plane.api import create_app
from bespokelabs.sandbox.control_plane.errors import AuthorizationError
from bespokelabs.sandbox.control_plane.interfaces import (
    SandboxRecordStore,
    SandboxStore,
)
from bespokelabs.sandbox.control_plane.reaper import ReapLimits
from bespokelabs.sandbox.control_plane.reconciliation import ProviderObservation
from bespokelabs.sandbox.control_plane.resource_metrics import ResourceMonitor
from bespokelabs.sandbox.control_plane.security import (
    MAX_PERSISTED_STREAM_BYTES,
    sanitize_execution_response,
    sanitize_stream_text,
)
from bespokelabs.sandbox.control_plane.service import ControlPlane
from bespokelabs.sandbox.control_plane.store import SQLiteStore
from bespokelabs.sandbox.control_plane.store_postgres import (
    PostgresSandboxRecordStore,
    PostgresStore,
)
from bespokelabs.sandbox.types import SandboxResult

UTC = timezone.utc


class _MutableClock:

    def __init__(self, initial: datetime) -> None:
        self.value = initial

    def __call__(self) -> datetime:
        return self.value


class _FakeRuntime:

    def __init__(
        self,
        backend: str,
        *,
        stdout: str = "ok\n",
        stderr: str = "",
        provider_resource_id: str | None = None,
        **_: object,
    ) -> None:
        self.backend_name = backend
        self.provider_resource_id = provider_resource_id or f"res-{id(self)}"
        self.stdout = stdout
        self.stderr = stderr
        self.destroyed = False

    def execute_code(
        self, code: str, language: str = "python"
    ) -> SandboxResult:
        del code, language
        return SandboxResult(
            stdout=self.stdout, stderr=self.stderr, exit_code=0
        )

    def execute_command(
        self, command: str, args: list[str] | None = None
    ) -> SandboxResult:
        del command, args
        return SandboxResult(
            stdout=self.stdout, stderr=self.stderr, exit_code=0
        )

    def estimate_compute_cost(self, elapsed_secs: float) -> float:
        return elapsed_secs * 0.0001

    def destroy(self) -> None:
        self.destroyed = True


class _FakeReconciler:

    def __init__(
        self, observations: dict[str, list[ProviderObservation]]
    ) -> None:
        self._observations = observations

    def list_resources(self, organization_id: str) -> list[ProviderObservation]:
        return list(self._observations.get(organization_id, ()))


class ControlPlaneHardeningTests(unittest.TestCase):

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmpdir.name) / "hardening.db"
        self.store = SQLiteStore(self.db_path, key_pepper="hardening-pepper")
        self.clock = _MutableClock(datetime(2026, 9, 10, 12, 0, tzinfo=UTC))

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    # 1. Fail-closed BESPOKE_ALLOWED_BACKENDS in CLI
    def test_cli_allowed_backends_fails_closed_when_unset_or_empty(
        self,
    ) -> None:
        with self.assertRaises(SystemExit) as unset_exc:
            cli._allowed_backends_from_environment({})
        self.assertIn("BESPOKE_ALLOWED_BACKENDS", str(unset_exc.exception))

        with self.assertRaises(SystemExit):
            cli._allowed_backends_from_environment(
                {"BESPOKE_ALLOWED_BACKENDS": " , , "}
            )

        self.assertEqual(
            cli._allowed_backends_from_environment(
                {"BESPOKE_ALLOWED_BACKENDS": "daytona, modal ,"}
            ),
            ["daytona", "modal"],
        )

    def test_cli_main_exits_without_allowed_backends_and_respects_destroy_on_close(
        self,
    ) -> None:
        base_env = {
            "BESPOKE_API_KEY_PEPPER": "pepper",
            "BESPOKE_CONTROL_PLANE_ADMIN_TOKEN": "admin",
            "BESPOKE_CONTROL_PLANE_DB": str(self.db_path),
        }
        with mock.patch.dict(cli.os.environ, base_env, clear=True):
            with self.assertRaises(SystemExit) as exc:
                cli.main()
            self.assertIn("BESPOKE_ALLOWED_BACKENDS", str(exc.exception))

        captured: dict[str, object] = {}

        def fake_run(app, *, host, port):
            captured["app"] = app
            captured["host"] = host
            captured["port"] = port

        real_init = ControlPlane.__init__

        def spy_init(cp_self, *args, **kwargs):
            captured["allowed_backends"] = kwargs.get("allowed_backends")
            captured["destroy_on_close"] = kwargs.get("destroy_on_close")
            return real_init(cp_self, *args, **kwargs)

        env = {
            **base_env,
            "BESPOKE_ALLOWED_BACKENDS": "daytona,e2b",
            "BESPOKE_DESTROY_ON_CLOSE": "0",
        }
        with (
            mock.patch.dict(cli.os.environ, env, clear=True),
            mock.patch("uvicorn.run", side_effect=fake_run),
            mock.patch.object(
                ControlPlane, "__init__", autospec=True, side_effect=spy_init
            ),
        ):
            cli.main()
        self.assertEqual(captured["allowed_backends"], ["daytona", "e2b"])
        self.assertIs(captured["destroy_on_close"], False)

    def test_programmatic_control_plane_keeps_backward_compatible_default(
        self,
    ) -> None:
        default_cp = ControlPlane(self.store, supervision_interval_secs=0)
        self.assertIn("local", default_cp._allowed_backends)
        default_cp.close()

        closed_cp = ControlPlane(
            self.store, allowed_backends=(), supervision_interval_secs=0
        )
        _, admin_key = closed_cp.bootstrap_organization("Closed org")
        principal = self.store.authenticate(admin_key.secret)
        with self.assertRaises(ValueError):
            closed_cp.create_sandbox(principal, "local", {})
        closed_cp.close()

    # 2. Fix keys:write privilege escalation
    def test_issue_api_key_prevents_scope_escalation(self) -> None:
        service = ControlPlane(
            self.store,
            allowed_backends=("daytona",),
            supervision_interval_secs=0,
        )
        _, admin_key = service.bootstrap_organization("Esc org")
        admin = self.store.authenticate(admin_key.secret)

        # Admin (*) can mint any scoped key.
        key_writer_only = service.issue_api_key(
            admin, name="KeyWriter", scopes=("keys:write",)
        )
        limited_writer = self.store.authenticate(key_writer_only.secret)

        with self.assertRaises(AuthorizationError):
            service.issue_api_key(
                limited_writer, name="EscalatedWildcard", scopes=("*",)
            )
        with self.assertRaises(AuthorizationError):
            service.issue_api_key(
                limited_writer,
                name="EscalatedCreate",
                scopes=("keys:write", "sandboxes:create"),
            )

        # Subset of caller scopes succeeds.
        reader_writer = service.issue_api_key(
            admin,
            name="ReaderKeyWriter",
            scopes=("keys:write", "sandboxes:read"),
        )
        reader_writer_principal = self.store.authenticate(reader_writer.secret)
        delegated = service.issue_api_key(
            reader_writer_principal,
            name="DelegatedReader",
            scopes=("sandboxes:read",),
        )
        self.assertEqual(delegated.scopes, ("sandboxes:read",))

        # Legacy sandboxes:write implies sandboxes:create.
        legacy_writer = service.issue_api_key(
            admin,
            name="LegacyWriter",
            scopes=("keys:write", "sandboxes:write"),
        )
        legacy_principal = self.store.authenticate(legacy_writer.secret)
        sub_creator = service.issue_api_key(
            legacy_principal,
            name="CreatorOnly",
            scopes=("sandboxes:create",),
        )
        self.assertEqual(sub_creator.scopes, ("sandboxes:create",))

        # HTTP endpoint returns 403 on escalation attempt.
        app = create_app(service, admin_token="admin")
        with TestClient(app) as client:
            response = client.post(
                "/v1/api-keys",
                headers={"Authorization": f"Bearer {key_writer_only.secret}"},
                json={"name": "AdminEscalation", "scopes": ["*"]},
            )
            self.assertEqual(response.status_code, 403)
        service.close()

    # 3. Cap & redact persisted execution output
    def test_persisted_execution_output_is_capped_and_redacted(self) -> None:
        secret_stdout = (
            "header Authorization: Bearer tok_super_secret_123\n"
            "api_key=bsk_live_abcDEF123456\n"
            "session=bss_sessionToken_987654\n"
        )
        oversized_stderr = "E" * (MAX_PERSISTED_STREAM_BYTES + 4096)

        service = ControlPlane(
            self.store,
            sandbox_factory=lambda backend, **kw: _FakeRuntime(
                backend, stdout=secret_stdout, stderr=oversized_stderr
            ),
            allowed_backends=("daytona",),
            supervision_interval_secs=0,
            resource_sampling_interval_secs=0,
            now=self.clock,
        )
        _, key = service.bootstrap_organization("Output org")
        principal = self.store.authenticate(key.secret)
        sandbox = service.create_sandbox(principal, "daytona", {})
        service.execute(
            principal, sandbox.id, code="print('x')", request_id="req-redact-1"
        )

        with sqlite3.connect(self.db_path) as connection:
            raw_json = connection.execute(
                "SELECT response_json FROM executions WHERE request_id = ?",
                ("req-redact-1",),
            ).fetchone()[0]
        persisted = json.loads(raw_json)

        self.assertNotIn("tok_super_secret_123", raw_json)
        self.assertNotIn("bsk_live_abcDEF123456", raw_json)
        self.assertNotIn("bss_sessionToken_987654", raw_json)
        self.assertEqual(persisted["stdout"].count("[REDACTED]"), 3)
        self.assertTrue(persisted["output_truncated"])
        self.assertEqual(persisted["truncated_fields"], ["stderr"])
        self.assertLessEqual(
            len(persisted["stderr"].encode("utf-8")),
            MAX_PERSISTED_STREAM_BYTES,
        )
        self.assertTrue(persisted["stderr"].endswith("...[truncated]"))

        # Normal small output without secrets is unchanged.
        clean = sanitize_execution_response(
            {"stdout": "hello", "stderr": "", "exit_code": 0}
        )
        self.assertEqual(
            clean, {"stdout": "hello", "stderr": "", "exit_code": 0}
        )
        text, truncated = sanitize_stream_text("x" * 100, max_bytes=32)
        self.assertTrue(truncated)
        self.assertLessEqual(len(text.encode("utf-8")), 32)
        service.close()

    # 4. /readyz in control_plane/api.py
    def test_readyz_reports_ready_unavailable_and_timeout(self) -> None:
        service = ControlPlane(
            self.store,
            allowed_backends=("daytona",),
            supervision_interval_secs=0,
            resource_sampling_interval_secs=0,
        )
        app = create_app(service, admin_token="admin")
        with TestClient(app) as client:
            ok = client.get("/readyz")
            self.assertEqual(ok.status_code, 200)
            self.assertEqual(ok.json(), {"status": "ready"})

        failing_app = create_app(
            service,
            admin_token="admin",
            readiness_check=lambda: (_ for _ in ()).throw(
                RuntimeError("sqlite locked")
            ),
        )
        with TestClient(failing_app) as client:
            fail = client.get("/readyz")
            self.assertEqual(fail.status_code, 503)
            self.assertEqual(fail.json(), {"status": "unavailable"})

        release = threading.Event()
        slow_app = create_app(
            service,
            admin_token="admin",
            readiness_check=lambda: release.wait(5),
            readiness_timeout_secs=0.05,
        )
        try:
            with TestClient(slow_app) as client:
                started = time.monotonic()
                timeout_resp = client.get("/readyz")
                elapsed = time.monotonic() - started
                self.assertEqual(timeout_resp.status_code, 503)
                self.assertEqual(timeout_resp.json(), {"status": "unavailable"})
                self.assertLess(elapsed, 1.0)
        finally:
            release.set()
            service.close()

    # 5. Fix _accrue_organization() N+1 full-history scan
    def test_accrue_organization_queries_only_accruable_sandboxes(self) -> None:
        service = ControlPlane(
            self.store,
            sandbox_factory=lambda backend, **kw: _FakeRuntime(backend),
            allowed_backends=("daytona",),
            supervision_interval_secs=0,
            resource_sampling_interval_secs=0,
            now=self.clock,
        )
        org, key = service.bootstrap_organization("Accrue org")
        principal = self.store.authenticate(key.secret)

        active = service.create_sandbox(principal, "daytona", {})
        destroyed = service.create_sandbox(principal, "daytona", {})
        service.destroy_sandbox(principal, destroyed.id)
        held = service.create_sandbox(principal, "daytona", {})
        self.store.fail_termination(
            held.id,
            timestamp=self.clock.value.isoformat(),
            error={"message": "failed", "code": "unknown"},
        )

        accruable_ids = {
            r.id for r in self.store.list_accruable_sandboxes(org["id"])
        }
        self.assertEqual(accruable_ids, {active.id, held.id})
        self.assertNotIn(destroyed.id, accruable_ids)

        self.clock.value += timedelta(seconds=60)
        with (
            mock.patch.object(
                self.store,
                "list_sandboxes",
                side_effect=AssertionError("must not full-scan list_sandboxes"),
            ),
            mock.patch.object(
                self.store,
                "resource_is_held",
                side_effect=AssertionError("must not N+1 resource_is_held"),
            ),
        ):
            service._accrue_organization(org["id"])
        service.close()

    # 6. Structured logging in background loops
    def test_background_loops_log_exceptions(self) -> None:
        service = ControlPlane(
            self.store,
            allowed_backends=("daytona",),
            supervision_interval_secs=0.01,
            resource_sampling_interval_secs=0,
            now=self.clock,
        )

        def failing_watchdog():
            service._supervisor_stop.set()
            raise RuntimeError("watchdog boom")

        service.run_watchdog_once = failing_watchdog  # type: ignore[method-assign]
        with self.assertLogs(
            "bespokelabs.sandbox.control_plane.service", level="ERROR"
        ) as supervisor_logs:
            service._supervision_loop()
        self.assertTrue(
            any("watchdog boom" in msg for msg in supervisor_logs.output)
        )

        # Activity heartbeat loop logs exceptions.
        service._activity_heartbeat_secs = 0.01
        service._active_operations["sbx-1"] = 1

        def failing_touch(sandbox_ids, timestamp):
            del sandbox_ids, timestamp
            service._active_operations.clear()
            raise RuntimeError("heartbeat boom")

        with (
            mock.patch.object(
                self.store, "touch_sandbox_activity", side_effect=failing_touch
            ),
            self.assertLogs(
                "bespokelabs.sandbox.control_plane.service", level="ERROR"
            ) as hb_logs,
        ):
            service._activity_heartbeat_loop()
        self.assertTrue(any("heartbeat boom" in msg for msg in hb_logs.output))

        # ResourceMonitor._loop logs exceptions.
        monitor = ResourceMonitor(
            targets=lambda: [],
            save=lambda *a: None,
            now=self.clock,
            interval=5,
        )

        def failing_tick():
            monitor._stop.set()
            raise RuntimeError("monitor boom")

        monitor.tick = failing_tick  # type: ignore[method-assign]
        with self.assertLogs(
            "bespokelabs.sandbox.control_plane.resource_metrics", level="ERROR"
        ) as mon_logs:
            monitor._loop()
        self.assertTrue(any("monitor boom" in msg for msg in mon_logs.output))
        service.close()

    # 7. Fail-closed reaper.py planner in watchdog orphan cleanup
    def test_watchdog_orphan_cleanup_enforces_plan_reap_guards(self) -> None:
        deleted: list[str] = []
        service = ControlPlane(
            self.store,
            sandbox_factory=lambda backend, **kw: _FakeRuntime(
                backend, provider_resource_id="known-res"
            ),
            allowed_backends=("daytona",),
            provider_terminators={"daytona": deleted.append},
            orphan_reap_limits=ReapLimits(
                min_age=timedelta(minutes=30), max_deletes=2
            ),
            supervision_interval_secs=0,
            resource_sampling_interval_secs=0,
            now=self.clock,
        )
        org, key = service.bootstrap_organization("Reaper org")
        principal = self.store.authenticate(key.secret)
        service.create_sandbox(principal, "daytona", {})

        old_1 = (self.clock.value - timedelta(hours=3)).isoformat()
        old_2 = (self.clock.value - timedelta(hours=2)).isoformat()
        old_3 = (self.clock.value - timedelta(hours=1)).isoformat()
        too_young = (self.clock.value - timedelta(minutes=5)).isoformat()
        naive_time = "2026-09-10T09:00:00"

        reconciler = _FakeReconciler(
            {
                org["id"]: [
                    # Known active sandbox -> kept (IN_USE)
                    ProviderObservation(
                        "o-known",
                        "known-res",
                        "running",
                        old_1,
                        created_at=old_1,
                    ),
                    # Too young (in-flight creating race) -> kept (TOO_YOUNG)
                    ProviderObservation(
                        "o-young",
                        "res-young",
                        "running",
                        too_young,
                        created_at=too_young,
                    ),
                    # Naive timestamp -> kept (AGE_UNKNOWN)
                    ProviderObservation(
                        "o-naive", "res-naive", "running", naive_time
                    ),
                    # Wrong organization -> kept (NOT_OWNED)
                    ProviderObservation(
                        "o-other-org",
                        "res-other-org",
                        "running",
                        old_1,
                        organization_id="org_other",
                        created_at=old_1,
                    ),
                    # Wrong backend -> kept (NOT_OWNED)
                    ProviderObservation(
                        "o-other-backend",
                        "res-other-backend",
                        "running",
                        old_1,
                        backend="e2b",
                        created_at=old_1,
                    ),
                    # Duplicate listing -> kept (DUPLICATE_LISTING)
                    ProviderObservation(
                        "o-dup-1",
                        "res-dup",
                        "running",
                        old_1,
                        created_at=old_1,
                    ),
                    ProviderObservation(
                        "o-dup-2",
                        "res-dup",
                        "running",
                        old_2,
                        created_at=old_2,
                    ),
                    # Unknown state -> kept (STATE_NOT_DELETABLE)
                    ProviderObservation(
                        "o-unk",
                        "res-unknown",
                        "unknown",
                        old_1,
                        created_at=old_1,
                    ),
                    # Three eligible old orphans -> capped at 2 oldest per pass
                    ProviderObservation(
                        "o-el-3",
                        "res-old-3",
                        "running",
                        old_3,
                        created_at=old_3,
                    ),
                    ProviderObservation(
                        "o-el-1",
                        "res-old-1",
                        "running",
                        old_1,
                        created_at=old_1,
                    ),
                    ProviderObservation(
                        "o-el-2",
                        "res-old-2",
                        "running",
                        old_2,
                        created_at=old_2,
                    ),
                ]
            }
        )
        service._provider_reconcilers["daytona"] = reconciler

        first = service.run_watchdog_once()
        self.assertEqual(first["orphans_deleted"], 2)
        self.assertEqual(deleted, ["res-old-1", "res-old-2"])

        # After removing deleted resources from provider listing, next pass deletes 3rd.
        reconciler._observations[org["id"]] = [
            obs
            for obs in reconciler._observations[org["id"]]
            if obs.provider_resource_id not in {"res-old-1", "res-old-2"}
        ]
        second = service.run_watchdog_once()
        self.assertEqual(second["orphans_deleted"], 1)
        self.assertEqual(deleted, ["res-old-1", "res-old-2", "res-old-3"])

        # Liveness read failure refuses the run and deletes nothing.
        reconciler._observations[org["id"]] = [
            ProviderObservation("o-fail", "res-liveness-fail", "running", old_1)
        ]
        with mock.patch.object(
            self.store,
            "known_provider_resource_ids",
            side_effect=RuntimeError("db down"),
        ):
            refused = service.run_watchdog_once()
        self.assertEqual(refused["orphans_deleted"], 0)
        self.assertNotIn("res-liveness-fail", deleted)
        service.close()

    # 8. Non-destructive shutdown option
    def test_destroy_on_close_false_preserves_live_sandboxes(self) -> None:
        runtimes: list[_FakeRuntime] = []

        def factory(backend: str, **kw: object) -> _FakeRuntime:
            rt = _FakeRuntime(backend, **kw)
            runtimes.append(rt)
            return rt

        service = ControlPlane(
            self.store,
            sandbox_factory=factory,
            allowed_backends=("daytona",),
            supervision_interval_secs=0,
            resource_sampling_interval_secs=0,
            destroy_on_close=False,
            now=self.clock,
        )
        _, key = service.bootstrap_organization("Rolling deploy org")
        principal = self.store.authenticate(key.secret)
        sandbox = service.create_sandbox(principal, "daytona", {})
        self.assertEqual(len(runtimes), 1)

        service.close()

        self.assertFalse(runtimes[0].destroyed)
        self.assertEqual(
            self.store.get_sandbox(
                principal.organization_id, sandbox.id
            ).status,
            "running",
        )
        self.assertEqual(service._runtimes, {})

        # Default destroy_on_close=True still destroys on close.
        destructive = ControlPlane(
            self.store,
            sandbox_factory=factory,
            allowed_backends=("daytona",),
            supervision_interval_secs=0,
            resource_sampling_interval_secs=0,
            now=self.clock,
        )
        sandbox2 = destructive.create_sandbox(principal, "daytona", {})
        destructive.close()
        self.assertTrue(runtimes[1].destroyed)
        self.assertEqual(
            self.store.get_sandbox(
                principal.organization_id, sandbox2.id
            ).status,
            "destroyed",
        )


class _FakePostgresCursor:

    def __init__(self, rows: list[dict] | None = None) -> None:
        self.executed: list[tuple[str, tuple | None]] = []
        self._rows = list(rows or [])
        self.fetched_one = False

    def execute(self, sql: str, params: tuple | None = None) -> None:
        self.executed.append((sql, params))

    def fetchone(self) -> dict | None:
        self.fetched_one = True
        return self._rows[0] if self._rows else None

    def fetchall(self) -> list[dict]:
        return list(self._rows)


class PostgresStoreHardeningTests(unittest.TestCase):

    def _make_store(self) -> PostgresStore:
        store = PostgresStore.__new__(PostgresStore)
        store._connections = object()
        return store

    def test_store_protocol_conformance(self) -> None:
        self.assertTrue(
            issubclass(PostgresSandboxRecordStore, SandboxRecordStore)
        )
        pg_store = self._make_store()
        pg_store.attachment_repository = mock.Mock()
        self.assertIsInstance(pg_store, SandboxStore)
        self.assertTrue(hasattr(SQLiteStore, "ping"))
        self.assertTrue(hasattr(SQLiteStore, "list_accruable_sandboxes"))
        self.assertTrue(hasattr(PostgresStore, "ping"))
        self.assertTrue(hasattr(PostgresStore, "list_accruable_sandboxes"))

    def test_postgres_store_ping_executes_select_one(self) -> None:
        store = self._make_store()
        cursor = _FakePostgresCursor([{"?column?": 1}])

        @contextmanager
        def fake_transaction(_connections: object):
            yield cursor

        with mock.patch.object(
            store_postgres, "transaction", side_effect=fake_transaction
        ):
            store.ping()

        self.assertEqual(cursor.executed, [("SELECT 1", None)])
        self.assertTrue(cursor.fetched_one)

        @contextmanager
        def failing_transaction(_connections: object):
            raise RuntimeError("postgres unreachable")
            yield  # pragma: no cover

        with mock.patch.object(
            store_postgres, "transaction", side_effect=failing_transaction
        ):
            with self.assertRaises(RuntimeError):
                store.ping()

    def test_postgres_store_list_accruable_sandboxes_filters_active_or_held(
        self,
    ) -> None:
        store = self._make_store()
        now = "2026-09-10T12:00:00+00:00"
        row = {
            "id": "sbx_pg_active",
            "organization_id": "org_1",
            "backend": "daytona",
            "status": "running",
            "config_json": "{}",
            "created_at": now,
            "destroyed_at": None,
            "error": None,
            "latest_error_json": None,
            "retry_status": "not_applicable",
            "cleanup_status": None,
            "provider_resource_id": "res_1",
            "requested_at": now,
            "provisioning_at": now,
            "running_at": now,
            "stopping_at": None,
            "terminated_at": None,
            "failed_at": None,
            "termination_reason": None,
            "hourly_rate_usd": "0.10",
            "currency": "USD",
            "pricing_source": "bundled",
            "cost_state": "estimated",
            "provider_missing": 0,
            "last_provider_observed_at": None,
            "version": 1,
            "attempt_count": 1,
            "creator_api_key_id": None,
            "creator_api_key_name": None,
            "terminated_by_api_key_id": None,
            "terminated_by_api_key_name": None,
            "expires_at": None,
            "last_activity_at": now,
            "idle_timeout_secs": None,
            "labels_json": "{}",
        }
        cursor = _FakePostgresCursor([row])

        @contextmanager
        def fake_transaction(_connections: object):
            yield cursor

        with mock.patch.object(
            store_postgres, "transaction", side_effect=fake_transaction
        ):
            records = store.list_accruable_sandboxes("org_1")

        self.assertEqual([r.id for r in records], ["sbx_pg_active"])
        sql, params = cursor.executed[0]
        self.assertEqual(params, ("org_1",))
        self.assertIn("s.status IN ('creating', 'running', 'stopping')", sql)
        self.assertIn("s.resource_hold = 1", sql)

    def test_postgres_store_finish_execution_sanitizes_and_caps_streams(
        self,
    ) -> None:
        store = self._make_store()
        cursor = _FakePostgresCursor()

        @contextmanager
        def fake_transaction(_connections: object):
            yield cursor

        oversized = (
            "token=bsk_live_pgsecret123 session=bss_pgsess456 "
            "Authorization: Bearer pg_bearer_tok "
            + ("y" * (MAX_PERSISTED_STREAM_BYTES + 1024))
        )
        with mock.patch.object(
            store_postgres, "transaction", side_effect=fake_transaction
        ):
            store.finish_execution(
                "exe_pg_1",
                {
                    "stdout": oversized,
                    "stderr": "Bearer pg_err_secret",
                    "exit_code": 0,
                },
            )

        self.assertEqual(len(cursor.executed), 1)
        _, params = cursor.executed[0]
        assert params is not None
        persisted = json.loads(params[0])
        self.assertNotIn("bsk_live_pgsecret123", persisted["stdout"])
        self.assertNotIn("bss_pgsess456", persisted["stdout"])
        self.assertNotIn("pg_bearer_tok", persisted["stdout"])
        self.assertNotIn("pg_err_secret", persisted["stderr"])
        self.assertLessEqual(
            len(persisted["stdout"].encode("utf-8")),
            MAX_PERSISTED_STREAM_BYTES,
        )
        self.assertTrue(persisted["output_truncated"])
        self.assertEqual(persisted["truncated_fields"], ["stdout"])


if __name__ == "__main__":
    unittest.main()
