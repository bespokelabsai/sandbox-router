"""Sandbox records on PostgreSQL: the SQLite expectations plus real concurrency.

Database tests need ``SANDBOX_TEST_POSTGRES_DSN`` and are skipped without it,
so the default run stays offline. Each test works in its own throwaway schema.
"""

from __future__ import annotations

import inspect
import os
import secrets
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from bespokelabs.sandbox.sandboxes.errors import (
    ConflictError,
    NotFoundError,
)
from bespokelabs.sandbox.sandboxes.interfaces import SandboxRecordStore
from bespokelabs.sandbox.sandboxes.store import SQLiteStore
from bespokelabs.sandbox.sandboxes.store_postgres import (
    PostgresAuthorityStore,
    PostgresSandboxRecordStore,
)
from tests import test_sandbox_record_store as sqlite_suite
from tests.test_sandbox_record_store import at

DSN_VARIABLE = "SANDBOX_TEST_POSTGRES_DSN"
RACERS = 8


class PostgresHarness(sqlite_suite.Harness):
    """The SQLite suite's harness with both stores swapped for PostgreSQL."""

    def __init__(self, dsn, mode):
        import psycopg

        self.dsn = dsn
        self.schema = "sandbox_records_test_" + secrets.token_hex(8)
        self.options = f"-c search_path={self.schema}"
        self.pool = None
        with psycopg.connect(dsn, autocommit=True) as connection:
            connection.execute(f"CREATE SCHEMA {self.schema}")
        if mode == "pool":
            from psycopg_pool import ConnectionPool

            self.pool = ConnectionPool(
                dsn,
                kwargs={"options": self.options},
                min_size=1,
                max_size=RACERS,
                open=True,
            )
        self.connections = self.pool or self.connect
        super().__init__(None)

    def connect(self):
        import psycopg

        return psycopg.connect(self.dsn, options=self.options)

    def open_authority(self):
        return PostgresAuthorityStore(self.connections, key_pepper=self.pepper)

    def store(self):
        return PostgresSandboxRecordStore(
            self.connections, key_pepper=self.pepper
        )

    def rows(self, query, parameters=()):
        with self.connect() as connection:
            return connection.execute(query, parameters).fetchall()

    def close(self):
        import psycopg

        if self.pool is not None:
            self.pool.close()
        with psycopg.connect(self.dsn, autocommit=True) as connection:
            connection.execute(f"DROP SCHEMA {self.schema} CASCADE")


def _harness(mode):
    dsn = os.environ.get(DSN_VARIABLE)
    if not dsn:
        pytest.skip(f"{DSN_VARIABLE} is not set")
    # With a database configured, a missing driver is a failure, not a skip.
    return PostgresHarness(dsn, mode)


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
    for name, test in vars(sqlite_suite).items()
    if name.startswith("test_")
    and callable(test)
    and "h" in inspect.signature(test).parameters
}
globals().update(_REUSED)


def test_sqlite_behaviour_suite_is_reused():
    assert len(_REUSED) >= 12
    assert (
        "test_expired_sandboxes_are_claimed_once_until_the_claim_is_stale"
        in (_REUSED)
    )
    assert "test_orphan_cleanup_is_claimed_by_one_owner_at_a_time" in _REUSED
    # Collected, not merely listed: pytest finds each one in this module under
    # its own name, running the shared function with this module's fixture.
    module = sys.modules[__name__]
    for name, test in _REUSED.items():
        assert getattr(module, name, None) is test, name
        assert test.__module__ == sqlite_suite.__name__
    collected = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", __file__],
        capture_output=True,
        text=True,
        check=False,
    ).stdout
    for name in _REUSED:
        assert f"::{name}[" in collected, name


def test_postgres_store_satisfies_the_record_protocol():
    assert issubclass(PostgresSandboxRecordStore, SandboxRecordStore)
    for name, declared in sqlite_suite._protocol_methods(
        SandboxRecordStore
    ).items():
        assert inspect.signature(
            getattr(PostgresSandboxRecordStore, name)
        ) == inspect.signature(declared), name


def test_postgres_store_imports_without_the_driver():
    script = (
        "import sys\n"
        "sys.modules['psycopg'] = None\n"
        "from bespokelabs.sandbox.sandboxes.store_postgres import "
        "PostgresSandboxRecordStore\n"
        "try:\n"
        "    PostgresSandboxRecordStore(lambda: None, key_pepper='pepper')\n"
        "except ImportError as exc:\n"
        "    assert 'postgres' in str(exc), exc\n"
        "else:\n"
        "    raise SystemExit('expected ImportError')\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_migrations_are_journaled_idempotent_and_need_the_authority(pg):
    journal = "SELECT * FROM sandbox_schema_migrations"
    applied = pg.rows(journal)
    assert [row[0] for row in applied] == [1, 2, 3, 4, 5, 6, 7]
    record = pg.create()
    pg.store()
    assert pg.rows(journal) == applied
    assert pg.records.get_sandbox(pg.org, record.id) == record

    import psycopg

    with psycopg.connect(pg.dsn, autocommit=True) as connection:
        connection.execute(f"CREATE SCHEMA {pg.schema}_empty")
    try:
        with pytest.raises(ValueError, match="organization authority"):
            PostgresSandboxRecordStore(
                lambda: psycopg.connect(
                    pg.dsn, options=f"-c search_path={pg.schema}_empty"
                ),
                key_pepper=pg.pepper,
            )
    finally:
        with psycopg.connect(pg.dsn, autocommit=True) as connection:
            connection.execute(f"DROP SCHEMA {pg.schema}_empty CASCADE")
    with pytest.raises(ValueError, match="key_pepper"):
        PostgresSandboxRecordStore(pg.connections, key_pepper="")


def test_instances_starting_together_migrate_once(pg):
    import psycopg

    schema = pg.schema + "_start"
    options = f"-c search_path={schema}"
    with psycopg.connect(pg.dsn, autocommit=True) as connection:
        connection.execute(f"CREATE SCHEMA {schema}")
    barrier = threading.Barrier(RACERS, timeout=10)

    def start():
        def connect():
            return psycopg.connect(pg.dsn, options=options)

        barrier.wait()
        PostgresAuthorityStore(connect, key_pepper="pepper")
        PostgresSandboxRecordStore(connect, key_pepper="pepper")

    try:
        with ThreadPoolExecutor(max_workers=RACERS) as executor:
            for future in [executor.submit(start) for _ in range(RACERS)]:
                future.result(30)
        with psycopg.connect(pg.dsn, options=options) as connection:
            assert connection.execute(
                "SELECT version FROM sandbox_schema_migrations ORDER BY version"
            ).fetchall() == [(1,), (2,), (3,), (4,), (5,), (6,), (7,)]
    finally:
        with psycopg.connect(pg.dsn, autocommit=True) as connection:
            connection.execute(f"DROP SCHEMA {schema} CASCADE")


def test_request_fingerprints_use_the_sqlite_scheme(pg, tmp_path):
    sqlite_store = SQLiteStore(tmp_path / "s.sqlite", key_pepper=pg.pepper)
    payload = {"backend": "local", "cpu": 2}
    record, _ = pg.records.claim_sandbox_creation(
        pg.org, "local", {"cpu": 2}, idempotency_key="k"
    )
    (stored,) = pg.rows(
        "SELECT request_fingerprint FROM sandboxes WHERE id=%s", (record.id,)
    )
    assert stored[0] == sqlite_store._request_fingerprint(payload)


def test_what_is_not_stored_yet_is_refused_not_ignored(pg):
    with pytest.raises(NotImplementedError, match="policies"):
        pg.records.claim_sandbox_creation(
            pg.org, "local", {}, enforce_policy=True
        )
    assert pg.records.list_sandboxes(pg.org) == []
    with pytest.raises(NotFoundError, match="organization"):
        pg.records.claim_sandbox_creation("org_missing", "local", {})


def test_timestamps_compare_bytewise_whatever_the_database_locale(pg):
    # '+' sorts before '.' bytewise but not in every locale: a deadline on a
    # whole second must count as passed half a second later.
    record = pg.create(timeout_secs=60)
    assert pg.records.get_sandbox_internal(record.id).expires_at == at(60)
    claimed = pg.records.claim_expired_sandboxes(
        timestamp=at(60.5), owner="one", stale_before=at(0)
    )
    assert [item.id for item in claimed] == [record.id]
    collations = pg.rows(
        "SELECT DISTINCT collation_name FROM information_schema.columns "
        "WHERE table_schema=%s AND table_name='sandboxes' "
        "AND column_name LIKE %s",
        (pg.schema, "%\\_at"),
    )
    assert collations == [("C",)]


def _race(count, call):
    """Run ``call(index)`` on *count* threads released at the same moment."""
    barrier = threading.Barrier(count, timeout=10)

    def run(index):
        barrier.wait()
        try:
            return call(index)
        except ConflictError as exc:
            return exc

    with ThreadPoolExecutor(max_workers=count) as executor:
        return list(executor.map(run, range(count), timeout=60))


def test_simultaneous_creations_with_one_key_claim_once(pg):
    stores = [pg.store() for _ in range(RACERS)]
    results = _race(
        RACERS,
        lambda index: stores[index].claim_sandbox_creation(
            pg.org, "local", {"cpu": 1}, idempotency_key="contended"
        ),
    )
    assert sorted(claimed for _, claimed in results) == [False] * (
        RACERS - 1
    ) + [True]
    assert len({record.id for record, _ in results}) == 1
    assert pg.rows("SELECT count(*) FROM sandboxes") == [(1,)]
    assert pg.rows("SELECT count(*) FROM sandbox_creation_attempts") == [(1,)]


@pytest.mark.parametrize("kind", ["expired", "idle"])
def test_instances_never_claim_the_same_sandbox(pg, kind):
    sandboxes = [
        pg.create(timeout_secs=60, idle_timeout_secs=60) for _ in range(40)
    ]
    stores = [pg.store() for _ in range(RACERS)]

    def claim(index):
        if kind == "expired":
            return stores[index].claim_expired_sandboxes(
                timestamp=at(100), owner=f"owner-{index}", stale_before=at(10)
            )
        return stores[index].claim_idle_sandboxes(
            timestamp=at(100),
            owner=f"owner-{index}",
            stale_before=at(10),
            default_idle_timeout_secs=None,
        )

    # Rows locked by one instance are skipped by the others, so a single
    # pass can leave some unclaimed; a later pass picks them up.
    claimed = []
    for _ in range(3):
        for records in _race(RACERS, claim):
            claimed.extend(record.id for record in records)
    assert sorted(claimed) == sorted(record.id for record in sandboxes)
    owners = pg.rows(
        "SELECT supervision_owner, version FROM sandboxes WHERE status='stopping'"
    )
    assert len(owners) == 40
    # Claimed exactly once: one version step past the running record.
    assert {version for _, version in owners} == {sandboxes[0].version + 1}


def test_activity_racing_an_idle_claim_never_revives_a_claimed_sandbox(pg):
    sandboxes = [pg.create(idle_timeout_secs=60) for _ in range(40)]
    ids = [record.id for record in sandboxes]
    stores = [pg.store() for _ in range(RACERS)]

    def work(index):
        if index % 2:
            stores[index].touch_sandbox_activity(ids, at(100))
            return []
        return stores[index].claim_idle_sandboxes(
            timestamp=at(100),
            owner=f"owner-{index}",
            stale_before=at(10),
            default_idle_timeout_secs=None,
        )

    claimed = [r.id for records in _race(RACERS, work) for r in records]
    assert len(claimed) == len(set(claimed))
    for sandbox_id in ids:
        record = pg.records.get_sandbox_internal(sandbox_id)
        if sandbox_id in claimed:
            # Claimed while idle: the racing activity record did not apply.
            assert record.status == "stopping"
            assert record.last_activity_at == at(0)
        else:
            assert record.status == "running"
            assert record.last_activity_at == at(100)


def test_simultaneous_terminations_begin_once(pg):
    record = pg.create()
    stores = [pg.store() for _ in range(RACERS)]
    results = _race(
        RACERS,
        lambda index: stores[index].begin_termination(
            pg.org,
            record.id,
            timestamp=at(1),
            expected_version=record.version,
        ),
    )
    winners = [r for r in results if not isinstance(r, ConflictError)]
    assert len(winners) == 1
    assert winners[0].version == record.version + 1
    assert pg.records.get_sandbox(pg.org, record.id).version == (
        record.version + 1
    )


def test_simultaneous_snapshot_records_have_one_owner(pg):
    sources = [pg.create(), pg.create(pg.other_org)]
    stores = [pg.store() for _ in range(RACERS)]

    def record(index):
        org = (pg.org, pg.other_org)[index % 2]
        return org, stores[index].record_snapshot(
            org,
            backend="local",
            snapshot_id="contended",
            sandbox_id=sources[index % 2].id,
            kind=None,
            created_at=at(index),
        )

    results = _race(RACERS, record)
    owners = {r[0] for r in results if not isinstance(r, ConflictError)}
    assert len(owners) == 1
    assert sum(isinstance(r, ConflictError) for r in results) == RACERS // 2
    assert pg.records.snapshot_owner("local", "contended") in owners
    assert pg.rows("SELECT count(*) FROM sandbox_snapshots") == [(1,)]


def test_simultaneous_orphan_claims_have_one_owner(pg):
    stores = [pg.store() for _ in range(RACERS)]

    def claim(when):
        return [
            claim_id
            for claim_id in _race(
                RACERS,
                lambda index: stores[index].claim_orphan_cleanup(
                    organization_id=pg.org,
                    backend="local",
                    provider_resource_id="stray-1",
                    observed_at=at(when),
                    claimed_at=at(when),
                    stale_before=at(when - 90),
                ),
            )
            if claim_id is not None
        ]

    assert len(claim(0)) == 1
    assert claim(10) == []
    # A stale claim is taken over by exactly one instance, too.
    assert len(claim(500)) == 1


def test_postgres_jwt_synthetic_actor_skips_api_key_fk(pg):
    record, _ = pg.records.claim_sandbox_creation(
        pg.org,
        "local",
        {},
        timestamp=at(10),
        creator_api_key_id="tok:jwt-create-1",
    )
    assert record.creator_api_key_id is None
    pg.records.mark_lifecycle(
        record.id,
        "destroyed",
        at(20),
        actor_api_key_id="tok:jwt-delete-1",
        reason="operator",
    )
    updated = pg.records.get_sandbox(pg.org, record.id)
    assert updated.status == "destroyed"
    assert updated.terminated_by_api_key_id is None
    audit_id = pg.authority.record_audit(
        pg.org,
        action="sandbox.delete",
        outcome="success",
        created_at=at(20),
        api_key_id="tok:jwt-delete-1",
        resource_type="sandbox",
        resource_id=record.id,
    )
    assert audit_id.startswith("aud_")


def test_postgres_extend_sandbox_lifetime_and_single_use_jti(pg):
    record = pg.create()
    extended = pg.records.extend_sandbox_lifetime(
        pg.org,
        record.id,
        extend_secs=600,
        now=at(10),
        approval_id="ext-pg-jti-1",
    )
    assert extended.expires_at == at(610)
    assert extended.version == record.version + 1
    with pytest.raises(ConflictError, match="already been used"):
        pg.records.extend_sandbox_lifetime(
            pg.org,
            record.id,
            extend_secs=600,
            now=at(11),
            approval_id="ext-pg-jti-1",
        )
