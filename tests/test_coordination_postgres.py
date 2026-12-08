"""Multi-replica PostgreSQL lease coordination parity tests.

Database tests require ``SANDBOX_TEST_POSTGRES_DSN`` (or ``POSTGRES_TEST_URL``)
and are skipped automatically when unset, keeping the default test run offline.
Each test executes in its own throwaway schema.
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

from bespokelabs.sandbox.common.coordination import (
    Lease,
    PostgresLeaseCoordinator,
)
from tests import test_coordination as core_suite
from tests.postgres_reuse import DSN_VARIABLE

ALT_DSN_VARIABLE = "POSTGRES_TEST_URL"
RACERS = 8


def _postgres_dsn() -> str:
    dsn = os.environ.get(DSN_VARIABLE) or os.environ.get(ALT_DSN_VARIABLE)
    if not dsn:
        pytest.skip(f"neither {DSN_VARIABLE} nor {ALT_DSN_VARIABLE} is set")
    return dsn


class PostgresCoordinationHarness(core_suite.CoordinatorHarness):
    """Throwaway-schema PostgreSQL harness matching ``CoordinatorHarness``."""

    def __init__(self, dsn: str, mode: str) -> None:
        import psycopg

        self.dsn = dsn
        self.schema = "coordination_test_" + secrets.token_hex(8)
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
        clock = core_suite.FakeClock(1000.0)
        super().__init__(
            lambda c: PostgresLeaseCoordinator(self.connections, clock=c),
            clock,
        )

    def connect(self):
        import psycopg

        return psycopg.connect(self.dsn, options=self.options)

    def rows(self, query: str, parameters: tuple = ()):
        with self.connect() as connection:
            return connection.execute(query, parameters).fetchall()

    def close(self) -> None:
        import psycopg

        if self.pool is not None:
            self.pool.close()
        with psycopg.connect(self.dsn, autocommit=True) as connection:
            connection.execute(f"DROP SCHEMA {self.schema} CASCADE")


@pytest.fixture(params=["factory", "pool"])
def harness(request):
    pg_harness = PostgresCoordinationHarness(_postgres_dsn(), request.param)
    yield pg_harness
    pg_harness.close()


@pytest.fixture
def pg():
    pg_harness = PostgresCoordinationHarness(_postgres_dsn(), "factory")
    yield pg_harness
    pg_harness.close()


_REUSED = {
    name: test
    for name, test in vars(core_suite).items()
    if name.startswith("test_")
    and callable(test)
    and "harness" in inspect.signature(test).parameters
}
globals().update(_REUSED)


def test_coordination_behavior_suite_is_reused() -> None:
    assert len(_REUSED) >= 8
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


def test_postgres_migrations_are_idempotent(
    pg: PostgresCoordinationHarness,
) -> None:
    before = pg.rows(
        "SELECT version FROM coordination_schema_migrations ORDER BY version"
    )
    assert before == [(1,), (2,)]
    pg.new_replica()
    after = pg.rows(
        "SELECT version FROM coordination_schema_migrations ORDER BY version"
    )
    assert after == before


def test_postgres_deleted_lease_row_still_issues_strictly_greater_token(
    pg: PostgresCoordinationHarness,
) -> None:
    coord = pg.coordinator
    lease1 = coord.try_acquire("reaper", "replica-a", ttl_secs=30.0)
    assert lease1 is not None and lease1.fencing_token == 1

    with pg.connect() as connection:
        connection.execute("DELETE FROM service_leases WHERE name = 'reaper'")
        connection.commit()

    lease2 = coord.try_acquire("reaper", "replica-a", ttl_secs=30.0)
    assert lease2 is not None
    assert lease2.fencing_token > lease1.fencing_token
    assert (
        coord.renew(
            "reaper",
            "replica-a",
            fencing_token=lease1.fencing_token,
            ttl_secs=60.0,
        )
        is None
    )
    assert (
        coord.release("reaper", "replica-a", fencing_token=lease1.fencing_token)
        is False
    )


def test_postgres_multi_replica_failover_and_stale_token_fencing(
    pg: PostgresCoordinationHarness,
) -> None:
    replicas = [pg.new_replica() for _ in range(RACERS)]
    barrier = threading.Barrier(RACERS, timeout=10.0)

    def race(index: int) -> Lease | None:
        barrier.wait()
        return replicas[index].try_acquire(
            "control-plane-reaper", f"replica-{index}", ttl_secs=15.0
        )

    with ThreadPoolExecutor(max_workers=RACERS) as executor:
        initial = list(executor.map(race, range(RACERS), timeout=30.0))

    winners = [lease for lease in initial if lease is not None]
    assert len(winners) == 1
    first = winners[0]
    assert first.fencing_token == 1

    # Advance past expiry and race again; exactly one replica takes over with
    # a strictly greater fencing token.
    pg.clock.advance(15.0)
    with ThreadPoolExecutor(max_workers=RACERS) as executor:
        failover = list(executor.map(race, range(RACERS), timeout=30.0))

    failover_winners = [lease for lease in failover if lease is not None]
    assert len(failover_winners) == 1
    second = failover_winners[0]
    assert second.fencing_token == 2

    # Stale token from the first lease fails closed on renew and release.
    assert (
        replicas[0].renew(
            "control-plane-reaper",
            first.owner_id,
            fencing_token=first.fencing_token,
            ttl_secs=15.0,
        )
        is None
    )
    assert (
        replicas[0].release(
            "control-plane-reaper",
            first.owner_id,
            fencing_token=first.fencing_token,
        )
        is False
    )
    assert replicas[0].current("control-plane-reaper") == second

    # Clean release by the active holder enables immediate takeover with a
    # strictly greater fencing token, even if the same owner_id reacquires.
    assert (
        replicas[0].release(
            "control-plane-reaper",
            second.owner_id,
            fencing_token=second.fencing_token,
        )
        is True
    )
    third = replicas[0].try_acquire(
        "control-plane-reaper", second.owner_id, ttl_secs=20.0
    )
    assert third is not None
    assert third.owner_id == second.owner_id
    assert third.fencing_token == 3
    assert (
        replicas[0].renew(
            "control-plane-reaper",
            second.owner_id,
            fencing_token=second.fencing_token,
            ttl_secs=20.0,
        )
        is None
    )
    assert (
        replicas[0].release(
            "control-plane-reaper",
            second.owner_id,
            fencing_token=second.fencing_token,
        )
        is False
    )
    assert replicas[0].current("control-plane-reaper") == third
