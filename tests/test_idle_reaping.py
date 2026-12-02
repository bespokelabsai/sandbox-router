"""Idle-sandbox reaping: activity tracking, claims, retries, and migration."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

from bespokelabs.sandbox.control_plane.errors import NotFoundError
from bespokelabs.sandbox.control_plane.service import ControlPlane
from bespokelabs.sandbox.control_plane.store import _SCHEMA, SQLiteStore
from bespokelabs.sandbox.types import SandboxResult

try:
    from fastapi.testclient import TestClient

    from bespokelabs.sandbox.control_plane.api import create_app
except ImportError:  # pragma: no cover - server extra is optional
    TestClient = None
    create_app = None


UTC = timezone.utc


class MutableClock:

    def __init__(self, value: datetime) -> None:
        self.value = value

    def __call__(self) -> datetime:
        return self.value

    def advance(self, seconds: float) -> None:
        self.value += timedelta(seconds=seconds)


class IdleRuntime:

    def __init__(self, backend: str, resource_id: str) -> None:
        self.backend_name = backend
        self.provider_resource_id = resource_id
        self.destroy_calls = 0
        self.destroyed = False
        self.fail_destroy = False
        self.entered = threading.Event()
        self.release: threading.Event | None = None

    def execute_code(
        self, code: str, language: str = "python"
    ) -> SandboxResult:
        return SandboxResult(stdout=f"{language}:{code}")

    def execute_command(
        self, command: str, args: list[str] | None = None
    ) -> SandboxResult:
        self.entered.set()
        if self.release is not None:
            self.release.wait(timeout=10)
        return SandboxResult(stdout=command)

    def estimate_compute_cost(self, elapsed_secs: float) -> float:
        return elapsed_secs / 3600

    def destroy(self) -> None:
        self.destroy_calls += 1
        if self.fail_destroy:
            raise RuntimeError("provider unavailable")
        self.destroyed = True


class IdleFactory:

    def __init__(self) -> None:
        self.created: list[IdleRuntime] = []
        self.configs: list[dict] = []

    def __call__(self, backend: str, **config: object) -> IdleRuntime:
        self.configs.append(dict(config))
        runtime = IdleRuntime(backend, f"fake-{backend}-{len(self.created)}")
        self.created.append(runtime)
        return runtime


class IdleReapingTest(unittest.TestCase):

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.path = Path(self.temp_dir.name) / "idle.db"
        self.store = SQLiteStore(self.path, key_pepper="idle")
        self.clock = MutableClock(datetime(2026, 9, 4, 12, tzinfo=UTC))
        self.factory = IdleFactory()
        self.services: list[ControlPlane] = []
        self.service = self.make_service(idle_timeout_secs=600)
        self.org, self.key = self.service.bootstrap_organization("Idle org")
        self.principal = self.store.authenticate(self.key.secret)

    def tearDown(self) -> None:
        for service in self.services:
            service.close()
        self.temp_dir.cleanup()

    def make_service(self, **kwargs: object) -> ControlPlane:
        service = ControlPlane(
            self.store,
            sandbox_factory=self.factory,
            allowed_backends={"daytona"},
            now=self.clock,
            supervision_interval_secs=0,
            **kwargs,
        )
        self.services.append(service)
        return service

    def record(self, sandbox_id: str):
        return self.store.get_sandbox(
            self.principal.organization_id, sandbox_id
        )

    def test_idle_sandbox_is_destroyed_with_idle_timeout_reason(self) -> None:
        created = self.service.create_sandbox(self.principal, "daytona", {})
        self.assertEqual(created.last_activity_at, self.clock.value.isoformat())

        self.clock.advance(599)
        early = self.service.run_watchdog_once()
        self.assertEqual(early["idle_claimed"], 0)
        self.assertEqual(self.record(created.id).status, "running")

        self.clock.advance(1)
        result = self.service.run_watchdog_once()

        self.assertEqual(result["idle_claimed"], 1)
        self.assertEqual(result["idle_terminated"], 1)
        self.assertEqual(result["idle_failed"], 0)
        self.assertEqual(result["expired_claimed"], 0)
        final = self.record(created.id)
        self.assertEqual(final.status, "destroyed")
        self.assertEqual(final.termination_reason, "idle_timeout")
        self.assertTrue(self.factory.created[0].destroyed)
        repeated = self.service.run_watchdog_once()
        self.assertEqual(repeated["idle_claimed"], 0)
        self.assertEqual(self.factory.created[0].destroy_calls, 1)

    def test_disabled_by_default(self) -> None:
        service = self.make_service()
        zero = self.make_service(idle_timeout_secs=0)
        created = service.create_sandbox(self.principal, "daytona", {})

        self.clock.advance(60 * 86400)

        self.assertEqual(service.run_watchdog_once()["idle_claimed"], 0)
        self.assertEqual(zero.run_watchdog_once()["idle_claimed"], 0)
        self.assertEqual(self.record(created.id).status, "running")

    def test_activity_resets_the_idle_clock(self) -> None:
        created = self.service.create_sandbox(self.principal, "daytona", {})

        self.clock.advance(500)
        self.service.execute(self.principal, created.id, code="1")
        self.assertEqual(
            self.record(created.id).last_activity_at,
            self.clock.value.isoformat(),
        )

        self.clock.advance(500)
        self.assertEqual(self.service.run_watchdog_once()["idle_claimed"], 0)
        self.assertEqual(self.record(created.id).status, "running")

        self.clock.advance(100)
        self.assertEqual(self.service.run_watchdog_once()["idle_terminated"], 1)

    def test_activity_does_not_change_the_record_version(self) -> None:
        created = self.service.create_sandbox(self.principal, "daytona", {})
        before = self.record(created.id).version
        self.clock.advance(5)
        self.store.touch_sandbox_activity(
            [created.id], self.clock.value.isoformat()
        )
        after = self.record(created.id)
        self.assertEqual(after.version, before)
        self.assertEqual(after.last_activity_at, self.clock.value.isoformat())
        # The clock never moves backwards.
        self.store.touch_sandbox_activity(
            [created.id], (self.clock.value - timedelta(hours=1)).isoformat()
        )
        self.assertEqual(
            self.record(created.id).last_activity_at,
            self.clock.value.isoformat(),
        )

    def test_another_tenant_cannot_keep_a_sandbox_alive(self) -> None:
        created = self.service.create_sandbox(self.principal, "daytona", {})
        _, other_key = self.service.bootstrap_organization("Other org")
        other = self.store.authenticate(other_key.secret)

        self.clock.advance(300)
        with self.assertRaises(NotFoundError):
            self.service.execute(other, created.id, code="1")

        self.assertEqual(
            self.record(created.id).last_activity_at, created.last_activity_at
        )

    def test_operation_in_flight_is_not_reaped(self) -> None:
        created = self.service.create_sandbox(self.principal, "daytona", {})
        runtime = self.factory.created[0]
        runtime.release = threading.Event()
        # Rely on the in-process registration only, not on the heartbeat.
        self.service._activity_heartbeat_secs = 3600
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(
                self.service.execute,
                self.principal,
                created.id,
                command="sleep",
            )
            self.assertTrue(runtime.entered.wait(timeout=5))
            self.clock.advance(3600)

            result = self.service.run_watchdog_once()

            self.assertEqual(result["idle_claimed"], 0)
            self.assertEqual(self.record(created.id).status, "running")
            runtime.release.set()
            self.assertEqual(future.result(timeout=5)["exit_code"], 0)

        # Finishing counts as activity: the clock restarts at completion.
        self.assertEqual(
            self.record(created.id).last_activity_at,
            self.clock.value.isoformat(),
        )
        self.assertEqual(self.service.run_watchdog_once()["idle_claimed"], 0)
        self.clock.advance(600)
        self.assertEqual(self.service.run_watchdog_once()["idle_terminated"], 1)

    def test_heartbeat_protects_an_operation_from_another_instance(
        self,
    ) -> None:
        created = self.service.create_sandbox(self.principal, "daytona", {})
        runtime = self.factory.created[0]
        runtime.release = threading.Event()
        self.service._activity_heartbeat_secs = 0.01
        other = self.make_service(idle_timeout_secs=600)
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(
                self.service.execute,
                self.principal,
                created.id,
                command="sleep",
            )
            self.assertTrue(runtime.entered.wait(timeout=5))
            self.clock.advance(3600)
            deadline = time.monotonic() + 5
            while (
                self.record(created.id).last_activity_at
                != self.clock.value.isoformat()
            ):
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.01)

            result = other.run_watchdog_once()

            self.assertEqual(result["idle_claimed"], 0)
            self.assertEqual(self.record(created.id).status, "running")
            runtime.release.set()
            future.result(timeout=5)

    def test_sandbox_timeout_applies_without_a_service_default(self) -> None:
        disabled = self.make_service()
        short = disabled.create_sandbox(
            self.principal, "daytona", {"idle_timeout_secs": 120}
        )
        plain = disabled.create_sandbox(self.principal, "daytona", {})
        self.assertEqual(short.idle_timeout_secs, 120)
        self.assertIsNone(plain.idle_timeout_secs)
        # The setting belongs to the control plane, not the provider.
        self.assertEqual(self.factory.configs, [{}, {}])

        self.clock.advance(121)
        result = disabled.run_watchdog_once()

        self.assertEqual(result["idle_terminated"], 1)
        self.assertEqual(self.record(short.id).status, "destroyed")
        self.clock.advance(30 * 86400)
        self.assertEqual(disabled.run_watchdog_once()["idle_claimed"], 0)
        self.assertEqual(self.record(plain.id).status, "running")

    def test_sandbox_timeout_overrides_the_service_default(self) -> None:
        plain = self.service.create_sandbox(self.principal, "daytona", {})
        long = self.service.create_sandbox(
            self.principal, "daytona", {"idle_timeout_secs": 3600}
        )

        self.clock.advance(601)
        result = self.service.run_watchdog_once()

        self.assertEqual(result["idle_terminated"], 1)
        self.assertEqual(self.record(plain.id).status, "destroyed")
        self.assertEqual(self.record(long.id).status, "running")
        self.clock.advance(3000)
        self.assertEqual(self.service.run_watchdog_once()["idle_terminated"], 1)
        self.assertEqual(
            self.record(long.id).termination_reason, "idle_timeout"
        )

    def test_invalid_timeouts_are_rejected(self) -> None:
        for value in (0, 59, -1, True, 90.5, "120"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.service.create_sandbox(
                    self.principal, "daytona", {"idle_timeout_secs": value}
                )
        self.assertEqual(self.factory.created, [])
        for value in (59, -1):
            with self.subTest(default=value), self.assertRaises(ValueError):
                ControlPlane(self.store, idle_timeout_secs=value)

    def test_failed_destroy_alerts_once_and_is_retried(self) -> None:
        created = self.service.create_sandbox(self.principal, "daytona", {})
        runtime = self.factory.created[0]
        runtime.fail_destroy = True
        self.clock.advance(600)

        first = self.service.run_watchdog_once()

        self.assertEqual(first["idle_claimed"], 1)
        self.assertEqual(first["idle_failed"], 1)
        self.assertEqual(first["idle_terminated"], 0)
        failed = self.record(created.id)
        self.assertEqual(failed.status, "failed")
        self.assertTrue(self.store.resource_is_held(created.id))

        # Not retried before the claim is stale.
        self.assertEqual(self.service.run_watchdog_once()["idle_claimed"], 0)
        self.clock.advance(61)
        second = self.service.run_watchdog_once()
        self.assertEqual(second["idle_failed"], 1)

        runtime.fail_destroy = False
        self.clock.advance(61)
        third = self.service.run_watchdog_once()

        self.assertEqual(third["idle_claimed"], 1)
        self.assertEqual(third["idle_terminated"], 1)
        self.assertEqual(runtime.destroy_calls, 3)
        final = self.record(created.id)
        self.assertEqual(final.status, "destroyed")
        self.assertEqual(final.termination_reason, "idle_timeout")
        self.assertFalse(self.store.resource_is_held(created.id))
        alerts, _ = self.store.list_alerts(
            self.principal.organization_id, offset=0, limit=50
        )
        cleanup = [a for a in alerts if a["alert_type"] == "failed_cleanup"]
        self.assertEqual(len(cleanup), 1)
        self.assertEqual(cleanup[0]["resource_id"], created.id)
        self.assertEqual(self.service.run_watchdog_once()["idle_claimed"], 0)

    def test_failed_ttl_cleanup_is_still_not_retried(self) -> None:
        created = self.service.create_sandbox(
            self.principal, "daytona", {"timeout_secs": 10}
        )
        self.factory.created[0].fail_destroy = True
        self.clock.advance(20)
        self.assertEqual(self.service.run_watchdog_once()["expired_failed"], 1)

        self.clock.advance(7200)
        result = self.service.run_watchdog_once()

        self.assertEqual(result["expired_claimed"], 0)
        self.assertEqual(result["idle_claimed"], 0)
        self.assertEqual(self.record(created.id).status, "failed")

    def test_expiry_takes_precedence_over_idle(self) -> None:
        created = self.service.create_sandbox(
            self.principal, "daytona", {"timeout_secs": 700}
        )
        self.clock.advance(701)

        result = self.service.run_watchdog_once()

        self.assertEqual(result["expired_terminated"], 1)
        self.assertEqual(result["idle_claimed"], 0)
        self.assertEqual(
            self.record(created.id).termination_reason, "ttl_expired"
        )

    def test_two_supervisors_destroy_an_idle_sandbox_once(self) -> None:
        created = self.service.create_sandbox(self.principal, "daytona", {})
        self.service._runtimes.clear()  # Only provider terminators remain.
        terminated: list[str] = []
        lock = threading.Lock()

        def terminate(resource_id: str) -> None:
            with lock:
                terminated.append(resource_id)

        supervisors = [
            self.make_service(
                idle_timeout_secs=600,
                provider_terminators={"daytona": terminate},
            )
            for _ in range(2)
        ]
        self.clock.advance(601)
        barrier = threading.Barrier(2)

        def run(service: ControlPlane) -> dict[str, int]:
            barrier.wait(timeout=5)
            return service.run_watchdog_once()

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(run, supervisors))

        self.assertEqual(sum(r["idle_claimed"] for r in results), 1)
        self.assertEqual(sum(r["idle_terminated"] for r in results), 1)
        self.assertEqual(terminated, [created.provider_resource_id])
        self.assertEqual(self.record(created.id).status, "destroyed")

    def test_stalled_idle_claim_is_reclaimed_when_stale(self) -> None:
        created = self.service.create_sandbox(self.principal, "daytona", {})
        self.service._runtimes.clear()
        self.clock.advance(601)
        claimed = self.store.claim_idle_sandboxes(
            timestamp=self.clock.value.isoformat(),
            owner="dead-process",
            stale_before=(self.clock.value - timedelta(seconds=60)).isoformat(),
            default_idle_timeout_secs=600,
        )
        self.assertEqual([item.id for item in claimed], [created.id])
        deleted: list[str] = []
        restarted = self.make_service(
            idle_timeout_secs=600,
            provider_terminators={"daytona": deleted.append},
        )

        self.assertEqual(restarted.run_watchdog_once()["idle_claimed"], 0)
        self.clock.advance(61)
        result = restarted.run_watchdog_once()

        self.assertEqual(result["idle_terminated"], 1)
        self.assertEqual(deleted, [created.provider_resource_id])
        self.assertEqual(
            self.record(created.id).termination_reason, "idle_timeout"
        )

    def test_unknown_last_activity_is_never_reaped(self) -> None:
        created = self.service.create_sandbox(self.principal, "daytona", {})
        unreadable = self.service.create_sandbox(self.principal, "daytona", {})
        with sqlite3.connect(self.path) as connection:
            connection.execute(
                "UPDATE sandboxes SET last_activity_at=NULL WHERE id=?",
                (created.id,),
            )
            connection.execute(
                "UPDATE sandboxes SET last_activity_at='not-a-time' WHERE id=?",
                (unreadable.id,),
            )
        self.clock.advance(365 * 86400)

        self.assertEqual(self.service.run_watchdog_once()["idle_claimed"], 0)
        self.assertEqual(self.record(created.id).status, "running")
        self.assertEqual(self.record(unreadable.id).status, "running")

    def test_legacy_rows_start_their_idle_clock_at_the_upgrade(self) -> None:
        path = Path(self.temp_dir.name) / "legacy.db"
        with sqlite3.connect(path) as connection:
            connection.executescript(_SCHEMA)
            connection.execute(
                "INSERT INTO organizations VALUES (?, ?, ?)",
                ("org_old", "Legacy", "2026-01-01T00:00:00+00:00"),
            )
            for sandbox_id, status in (
                ("sbx_running", "running"),
                ("sbx_destroyed", "destroyed"),
            ):
                connection.execute(
                    """INSERT INTO sandboxes(
                        id, organization_id, backend, status, config_json,
                        created_at, destroyed_at, error
                    ) VALUES (?, ?, ?, ?, ?, ?, NULL, NULL)""",
                    (
                        sandbox_id,
                        "org_old",
                        "daytona",
                        status,
                        json.dumps({}),
                        "2026-01-01T00:00:00+00:00",
                    ),
                )
        before = datetime.now(UTC).replace(microsecond=0)

        store = SQLiteStore(path, key_pepper="legacy")

        running = store.get_sandbox("org_old", "sbx_running")
        upgraded_at = datetime.fromisoformat(running.last_activity_at)
        self.assertGreaterEqual(upgraded_at, before)
        self.assertLessEqual(upgraded_at, datetime.now(UTC))
        self.assertIsNone(running.idle_timeout_secs)
        self.assertIsNone(
            store.get_sandbox("org_old", "sbx_destroyed").last_activity_at
        )
        # Months old by creation time, but idle only since the upgrade.
        self.assertEqual(
            store.claim_idle_sandboxes(
                timestamp=(upgraded_at + timedelta(seconds=599)).isoformat(),
                owner="test",
                stale_before=upgraded_at.isoformat(),
                default_idle_timeout_secs=600,
            ),
            [],
        )
        claimed = store.claim_idle_sandboxes(
            timestamp=(upgraded_at + timedelta(seconds=600)).isoformat(),
            owner="test",
            stale_before=upgraded_at.isoformat(),
            default_idle_timeout_secs=600,
        )
        self.assertEqual([item.id for item in claimed], ["sbx_running"])


@unittest.skipIf(TestClient is None, "FastAPI test dependencies missing")
class IdleReapingAPITest(unittest.TestCase):

    def test_create_accepts_and_validates_idle_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = SQLiteStore(Path(directory) / "api.db", key_pepper="api")
            factory = IdleFactory()
            service = ControlPlane(
                store,
                sandbox_factory=factory,
                allowed_backends={"daytona"},
                supervision_interval_secs=0,
            )
            _, key = service.bootstrap_organization("API org")
            headers = {"Authorization": f"Bearer {key.secret}"}
            with TestClient(create_app(service)) as client:
                rejected = client.post(
                    "/v1/sandboxes",
                    json={"backend": "daytona", "idle_timeout_secs": 30},
                    headers=headers,
                )
                created = client.post(
                    "/v1/sandboxes",
                    json={"backend": "daytona", "idle_timeout_secs": 900},
                    headers=headers,
                )
            self.assertEqual(rejected.status_code, 422)
            self.assertEqual(created.status_code, 201)
            body = created.json()
            self.assertEqual(body["idle_timeout_secs"], 900)
            self.assertIsNotNone(body["last_activity_at"])
            self.assertEqual(factory.configs, [{}])
            service.close()


if __name__ == "__main__":
    unittest.main()
