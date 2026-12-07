"""Executions, usage and samples on PostgreSQL, with real concurrency.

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

from bespokelabs.sandbox.control_plane.errors import ConflictError
from bespokelabs.sandbox.control_plane.store import SQLiteStore
from bespokelabs.sandbox.control_plane.store_postgres import PostgresStore
from tests import test_execution_store as sqlite_suite
from tests.test_sandbox_record_store_postgres import (
    DSN_VARIABLE,
    RACERS,
    PostgresHarness,
)


class Harness(PostgresHarness, sqlite_suite.Harness):

    def open_authority(self):
        return self.store()

    def store(self):
        return PostgresStore(self.connections, key_pepper=self.pepper)

    def usage_rows(self) -> list[dict]:
        fields = (
            "sandbox_id",
            "request_id",
            "quantity",
            "provider_cost_usd",
            "customer_cost_usd",
        )
        rows = self.rows(
            "SELECT sandbox_id, request_id, quantity, provider_cost_usd, "
            "customer_cost_usd FROM usage_events WHERE organization_id=%s",
            (self.org,),
        )
        return [dict(zip(fields, row, strict=True)) for row in rows]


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
    for name, test in vars(sqlite_suite).items()
    if name.startswith("test_")
    and callable(test)
    and "h" in inspect.signature(test).parameters
}
globals().update(_REUSED)


def test_sqlite_behaviour_suite_is_reused():
    assert len(_REUSED) >= 5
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


def test_execution_fingerprints_use_the_sqlite_scheme(pg, tmp_path):
    sqlite_store = SQLiteStore(tmp_path / "s.sqlite", key_pepper=pg.pepper)
    payload = {"operation": "execute", "code": "print(1)", "args": None}
    assert pg.records.fingerprint_execution_request(
        payload
    ) == sqlite_store.fingerprint_execution_request(payload)


def test_metered_usage_writes_one_event_and_two_ledger_entries(pg):
    sandbox = pg.create()
    assert pg.meter(pg.records, sandbox.id, "req-1")
    assert not pg.meter(pg.records, sandbox.id, "req-1")
    assert pg.rows(
        "SELECT metric, quantity, unit, provider_cost_usd, customer_cost_usd, "
        "execution_id FROM usage_events"
    ) == [("runtime_seconds", "1.5", "second", "0.002", "0.003", None)]
    assert pg.rows(
        "SELECT kind, amount_usd, price_version FROM ledger_entries "
        "ORDER BY kind"
    ) == [
        ("customer_cost", "0.003", "2026-01-01"),
        ("provider_cost", "0.002", "2026-01-01"),
    ]


def _race(count, call):
    barrier = threading.Barrier(count, timeout=10)

    def run(index):
        barrier.wait()
        try:
            return call(index)
        except ConflictError as exc:
            return exc

    with ThreadPoolExecutor(max_workers=count) as executor:
        return list(executor.map(run, range(count), timeout=60))


def test_one_request_sent_to_every_instance_runs_once(pg):
    sandbox = pg.create()
    stores = [pg.store() for _ in range(RACERS)]
    fingerprint = pg.fingerprint()
    results = _race(
        RACERS,
        lambda index: stores[index].begin_execution(
            pg.org, sandbox.id, "contended", request_fingerprint=fingerprint
        ),
    )
    started = [r for r in results if not isinstance(r, ConflictError)]
    assert len(started) == 1 and started[0][1] is None
    assert all(
        "already in progress" in str(r) for r in results if r is not started[0]
    )
    assert pg.rows("SELECT count(*) FROM executions") == [(1,)]

    # Once it has finished, every instance replays the one result.
    pg.records.finish_execution(started[0][0], {"stdout": "ok"})
    replays = _race(
        RACERS,
        lambda index: stores[index].begin_execution(
            pg.org, sandbox.id, "contended", request_fingerprint=fingerprint
        ),
    )
    assert replays == [(started[0][0], {"stdout": "ok"})] * RACERS


def test_simultaneous_samples_never_exceed_the_cap(pg):
    sandbox = pg.create()
    for index in range(240):
        pg.records.record_resource_sample(
            pg.org,
            sandbox.id,
            {"collected_at": sqlite_suite.at(index), "n": index},
        )
    stores = [pg.store() for _ in range(RACERS)]
    for round_number in range(5):
        _race(
            RACERS,
            lambda index, base=240 + round_number * RACERS: stores[
                index
            ].record_resource_sample(
                pg.org,
                sandbox.id,
                {
                    "collected_at": sqlite_suite.at(base + index),
                    "n": base + index,
                },
            ),
        )
        assert pg.rows("SELECT count(*) FROM resource_samples") == [(240,)]
    newest = {
        item["n"] for item in pg.records.resource_samples(pg.org, sandbox.id)
    }
    assert newest == set(range(5 * RACERS, 240 + 5 * RACERS))


def test_one_request_metered_by_every_instance_is_billed_once(pg):
    sandbox = pg.create()
    stores = [pg.store() for _ in range(RACERS)]
    results = _race(
        RACERS, lambda index: pg.meter(stores[index], sandbox.id, "contended")
    )
    assert sorted(results) == [False] * (RACERS - 1) + [True]
    assert pg.rows("SELECT count(*) FROM usage_events") == [(1,)]
    assert pg.rows("SELECT count(*) FROM ledger_entries") == [(2,)]
