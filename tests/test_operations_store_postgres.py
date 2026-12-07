"""Sessions, alerts, retention and health on PostgreSQL.

Database tests need ``SANDBOX_TEST_POSTGRES_DSN`` and are skipped without it,
so the default run stays offline. Each test works in its own throwaway schema.
"""

from __future__ import annotations

import inspect
import os
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from bespokelabs.sandbox.control_plane.interfaces import (
    SandboxRecordStore,
    SandboxStore,
)
from bespokelabs.sandbox.control_plane.store import SQLiteStore
from bespokelabs.sandbox.control_plane.store_postgres import PostgresStore
from tests import test_operations_store as sqlite_suite
from tests import test_sandbox_record_store as records_suite
from tests.test_sandbox_record_store import at
from tests.test_sandbox_record_store_postgres import (
    DSN_VARIABLE,
    RACERS,
    PostgresHarness,
)

# Protocol methods the PostgreSQL store does not implement yet.
NOT_YET = {
    "get_policy",
    "set_policy",
    "policy_summary",
    "record_lifecycle_cost",
    "reconcile_provider_observation",
    "sandbox_detail",
    "fingerprint_execution_request",
    "begin_execution",
    "finish_execution",
    "fail_execution",
    "cached_execution",
    "cached_agent_execution",
    "record_runtime_usage",
    "record_resource_sample",
    "resource_samples",
    "prune_resource_samples",
    "agent_runs",
    "summarize_agent_usage",
    "summarize_costs",
    "export_rows",
}


class Harness(PostgresHarness, sqlite_suite.Harness):
    """One ``PostgresStore`` class is the authority and the records."""

    def open_authority(self):
        return self.store()

    def store(self):
        return PostgresStore(self.connections, key_pepper=self.pepper)


def _harness(mode):
    dsn = os.environ.get(DSN_VARIABLE)
    if not dsn:
        pytest.skip(f"{DSN_VARIABLE} is not set")
    return Harness(dsn, mode)


@pytest.fixture(params=["factory", "pool"])
def h(request):
    harness = _harness(request.param)
    yield harness
    harness.close()


@pytest.fixture
def pg():
    harness = _harness("factory")
    yield harness
    harness.close()


_REUSED = {
    name: test
    for suite in (sqlite_suite, records_suite)
    for name, test in vars(suite).items()
    if name.startswith("test_")
    and callable(test)
    and "h" in inspect.signature(test).parameters
}
globals().update(_REUSED)


def test_sqlite_behaviour_suites_are_reused():
    # The record-store suite runs again, on the combined store.
    assert len(_REUSED) >= 20
    module = sys.modules[__name__]
    for name, test in _REUSED.items():
        assert getattr(module, name, None) is test, name
    collected = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", __file__],
        capture_output=True,
        text=True,
        check=False,
    ).stdout
    for name in _REUSED:
        assert f"::{name}[" in collected, name


def test_postgres_store_implements_the_protocol_so_far():
    assert issubclass(PostgresStore, SandboxRecordStore)
    declared = records_suite._protocol_methods(SandboxStore)
    missing = {name for name in declared if not hasattr(PostgresStore, name)}
    # Exactly the known gap: a new protocol method must be ported or listed.
    assert missing == NOT_YET
    for name in set(declared) - NOT_YET:
        records_suite._assert_implements(
            declared[name], getattr(PostgresStore, name), name
        )


def test_migrations_share_one_database_and_are_idempotent(pg):
    journals = (
        "authority_schema_migrations",
        "sandbox_schema_migrations",
        "attachment_schema_migrations",
        "control_plane_schema_migrations",
    )
    before = {name: pg.rows(f"SELECT * FROM {name}") for name in journals}
    assert all(before.values())
    pg.store()
    assert before == {
        name: pg.rows(f"SELECT * FROM {name}") for name in journals
    }
    assert pg.rows(
        "SELECT count(*) FROM information_schema.tables "
        "WHERE table_schema=%s AND table_name IN "
        "('organizations', 'api_keys', 'audit_log')",
        (pg.schema,),
    ) == [(3,)]


def test_sessions_use_the_sqlite_digest_scheme(pg, tmp_path):
    sqlite_store = SQLiteStore(tmp_path / "s.sqlite", key_pepper=pg.pepper)
    token, csrf, session_id, _ = pg.ops.create_web_session(
        pg.key.secret, ttl_seconds=60
    )
    assert pg.rows(
        "SELECT token_digest, csrf_digest FROM web_sessions WHERE id=%s",
        (session_id,),
    ) == [(sqlite_store._digest(token), sqlite_store._digest(csrf))]
    assert csrf == sqlite_store._session_csrf_value(session_id)
    assert token not in str(pg.rows("SELECT * FROM web_sessions"))


def test_retention_also_purges_denials_and_observations(pg):
    sandboxes = {pg.org: pg.create(), pg.other_org: pg.create(pg.other_org)}
    with pg.connect() as connection:
        for name, org in (("", pg.org), ("other_", pg.other_org)):
            for day in (0, 5):
                connection.execute(
                    "INSERT INTO policy_denials(id, organization_id, policy, "
                    "message, created_at) VALUES (%s, %s, 'p', 'm', %s)",
                    (f"{name}deny_{day}", org, at(day * 86400)),
                )
                connection.execute(
                    "INSERT INTO provider_observations(id, organization_id, "
                    "sandbox_id, observation_id, status, observed_at) "
                    "VALUES (%s, %s, %s, %s, 'running', %s)",
                    (
                        f"{name}obs_{day}",
                        org,
                        sandboxes[org].id,
                        f"o{day}",
                        at(day * 86400),
                    ),
                )
    pg.ops.set_retention_policy(
        pg.org, actor_api_key_id=pg.key.id, operational_days=2, audit_days=2
    )
    deleted = pg.ops.apply_retention(pg.org, timestamp=at(6 * 86400))
    assert (deleted["denials_deleted"], deleted["observations_deleted"]) == (
        1,
        1,
    )
    # The other organization's aged rows are untouched.
    assert pg.rows("SELECT id FROM policy_denials ORDER BY id") == [
        ("deny_5",),
        ("other_deny_0",),
        ("other_deny_5",),
    ]
    assert pg.rows("SELECT id FROM provider_observations ORDER BY id") == [
        ("obs_5",),
        ("other_obs_0",),
        ("other_obs_5",),
    ]


def _race(count, call):
    barrier = threading.Barrier(count, timeout=10)

    def run(index):
        barrier.wait()
        return call(index)

    with ThreadPoolExecutor(max_workers=count) as executor:
        return list(executor.map(run, range(count), timeout=60))


def test_simultaneous_alerts_with_one_key_are_recorded_once(pg):
    stores = [pg.store() for _ in range(RACERS)]
    results = _race(
        RACERS,
        lambda index: stores[index].record_alert(
            pg.org,
            alert_type="budget_threshold",
            severity="warning",
            message="m",
            dedupe_key="contended",
            created_at=at(index),
        ),
    )
    assert sorted(results) == [False] * (RACERS - 1) + [True]
    assert len(pg.ops.list_alerts(pg.org, offset=0, limit=20)[0]) == 1


def test_simultaneous_configuration_updates_each_advance_the_version(pg):
    stores = [pg.store() for _ in range(RACERS)]

    def update(index):
        stores[index].set_retention_policy(
            pg.org,
            actor_api_key_id=pg.key.id,
            operational_days=index + 1,
            audit_days=index + 1,
        )
        stores[index].set_alert_configuration(
            pg.org,
            actor_api_key_id=pg.key.id,
            budget_threshold_percent=index + 1,
            repeated_failures_count=None,
            repeated_failures_window_minutes=60,
            provider_degradation_enabled=True,
            long_running_secs=None,
            failed_cleanup_enabled=True,
        )

    _race(RACERS, update)
    # The first write creates version 1; each later one adds exactly one.
    assert pg.ops.get_retention_policy(pg.org).version == RACERS
    assert pg.ops.get_alert_configuration(pg.org).version == RACERS
