"""Lifecycle cost and reconciliation on PostgreSQL, compared with SQLite.

Database tests need ``SANDBOX_TEST_POSTGRES_DSN`` and are skipped without it,
so the default run stays offline. Each test works in its own throwaway schema.
"""

from __future__ import annotations

import inspect
import os
import random
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal

import pytest

from bespokelabs.sandbox.control_plane.accounting import LifecycleAccounting
from bespokelabs.sandbox.control_plane.errors import PolicyDeniedError
from bespokelabs.sandbox.control_plane.store import SQLiteStore
from bespokelabs.sandbox.control_plane.store_postgres import PostgresStore
from tests import test_accounting_store as sqlite_suite
from tests.test_sandbox_record_store import at
from tests.test_sandbox_record_store_postgres import (
    DSN_VARIABLE,
    RACERS,
    PostgresHarness,
)


class Harness(PostgresHarness, sqlite_suite.Harness):

    placeholder = "%s"

    def open_authority(self):
        return self.store()

    def store(self):
        return PostgresStore(self.connections, key_pepper=self.pepper)

    def query(self, statement, parameters):
        return self.rows(statement, parameters)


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
    assert len(_REUSED) >= 7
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


def test_both_stores_run_the_one_copy_of_the_billing_rules():
    for name in (
        "record_lifecycle_cost",
        "reconcile_provider_observation",
        "apply_provider_observation",
        "record_provider_observation",
    ):
        shared = getattr(LifecycleAccounting, name)
        assert getattr(SQLiteStore, name) is shared
        assert getattr(PostgresStore, name) is shared


RECORD_FIELDS = (
    "status",
    "version",
    "cost_state",
    "currency",
    "pricing_source",
    "provider_missing",
    "last_provider_observed_at",
    "running_at",
    "stopping_at",
    "terminated_at",
    "failed_at",
    "retry_status",
)


def _state(h, sandbox) -> dict:
    """Everything accounting can change, without store-generated IDs."""
    record = h.records.get_sandbox_internal(sandbox.id)
    return {
        "record": {name: getattr(record, name) for name in RECORD_FIELDS},
        "held": h.records.resource_is_held(sandbox.id),
        "cost": h.cost(sandbox.id),
        "ledger": sorted(h.ledger(sandbox.id)),
        "observations": sorted(
            # The resource ID embeds the store-generated sandbox ID; compare
            # it with that ID taken out, so a missing or wrong value differs.
            (row[0], str(row[1]).replace(sandbox.id, "<sandbox>"), *row[2:])
            for row in h.observations(sandbox.id)
        ),
    }


def _random_step(generator: random.Random, index: int):
    """Return one accounting operation as ``(description, call)``."""
    # Mostly moving forward, sometimes stale, repeated or a day ahead.
    seconds = index * 45 + generator.choice([-90, -45, 0, 0, 20, 40, 86400])
    name = generator.choice([f"id-{index}", f"id-{max(0, index - 2)}", "fixed"])
    kind = generator.random()
    if kind < 0.4:
        return (
            f"estimate {name} {seconds}",
            lambda h, sandbox: h.estimate(sandbox, seconds, name),
        )
    if kind < 0.43:
        return (
            f"stop {seconds}",
            lambda h, sandbox: _stop(h, sandbox, seconds),
        )
    status = generator.choice(
        ["running"] * 8
        + ["provisioning", "stopping", "stopping", "unknown", "unknown"]
        + ["terminated", "failed", "missing"]
    )
    cost = generator.choice([None, None, "0.01", "0.5", "2", "40"])
    resource = generator.choice([None] * 7 + ["someone-else"])
    extra = {"resource": resource} if resource else {}
    return (
        f"observe {name} {status} {seconds} {cost} {resource}",
        lambda h, sandbox: h.observe(
            sandbox, name, status, seconds, cost=cost, **extra
        ),
    )


def _stop(h, sandbox, seconds):
    try:
        h.records.begin_termination(h.org, sandbox.id, timestamp=at(seconds))
    except Exception as exc:  # noqa: BLE001 - both stores must agree on it
        return type(exc).__name__
    h.records.mark_lifecycle(sandbox.id, "destroyed", at(seconds + 1))
    return "stopped"


@pytest.mark.parametrize("seed", range(20))
def test_random_histories_end_identically_in_both_stores(pg, tmp_path, seed):
    """The same operations leave the same rows in SQLite and PostgreSQL."""
    sqlite = sqlite_suite.Harness(tmp_path / "reference.sqlite")
    generator = random.Random(seed)
    rate = generator.choice(["0", "3.6", "3600"])
    sandboxes = {store: store.priced(rate) for store in (sqlite, pg)}
    history = []
    for index in range(40):
        description, call = _random_step(generator, index)
        history.append(description)
        results = {}
        for store in (sqlite, pg):
            try:
                results[store] = call(store, sandboxes[store])
            except Exception as exc:  # noqa: BLE001 - compared below
                results[store] = (type(exc).__name__, str(exc))
        assert results[sqlite] == results[pg], history
        assert _state(sqlite, sandboxes[sqlite]) == _state(
            pg, sandboxes[pg]
        ), history


def _race(count, call):
    barrier = threading.Barrier(count, timeout=10)

    def run(index):
        barrier.wait()
        return call(index)

    with ThreadPoolExecutor(max_workers=count) as executor:
        return list(executor.map(run, range(count), timeout=60))


def test_one_estimate_posted_by_every_instance_is_charged_once(pg):
    sandbox = pg.priced("3600")
    stores = [pg.store() for _ in range(RACERS)]
    results = _race(
        RACERS,
        lambda index: pg.estimate(
            sandbox, 10, "contended", store=stores[index]
        ),
    )
    assert sorted(results) == [False] * (RACERS - 1) + [True]
    assert Decimal(pg.cost(sandbox.id)["effective_cost_usd"]) == Decimal("10")
    assert len(pg.ledger(sandbox.id)) == 1


def test_simultaneous_estimates_never_lose_or_double_a_charge(pg):
    sandbox = pg.priced("3600")
    stores = [pg.store() for _ in range(RACERS)]
    for round_number in range(3):
        _race(
            RACERS,
            lambda index, base=round_number * 100: pg.estimate(
                sandbox,
                base + (index + 1) * 10,
                f"tick-{base}-{index}",
                store=stores[index],
            ),
        )
        furthest = round_number * 100 + RACERS * 10
        cost = pg.cost(sandbox.id)
        assert Decimal(cost["billable_seconds"]) == furthest
        ledger = pg.ledger(sandbox.id)
        # Whatever order they committed in, the ledger adds up to the
        # furthest window exactly: one dollar per second, doubled for the
        # customer.
        assert sqlite_suite.total(ledger, 1) == furthest
        assert sqlite_suite.total(ledger, 2) == 2 * furthest
        assert sqlite_suite.total(ledger, 5) == furthest


def test_one_observation_seen_by_every_instance_is_applied_once(pg):
    sandbox = pg.priced("3600")
    stores = [pg.store() for _ in range(RACERS)]
    results = _race(
        RACERS,
        lambda index: pg.observe(
            sandbox, "seen", "terminated", 30, cost="45", store=stores[index]
        )[0],
    )
    assert sorted(results) == [False] * (RACERS - 1) + [True]
    record = pg.records.get_sandbox_internal(sandbox.id)
    assert (record.status, record.version) == ("destroyed", sandbox.version + 1)
    assert len(pg.observations(sandbox.id)) == 1
    assert Decimal(pg.cost(sandbox.id)["effective_cost_usd"]) == Decimal("45")


def test_the_spend_limit_holds_while_cost_is_being_posted(pg):
    sandbox = pg.priced("3600")
    pg.estimate(sandbox, 9, "tick-1")  # $18 to the customer
    pg.records.set_policy(
        pg.org,
        actor_api_key_id=pg.key.id,
        max_concurrent_sandboxes=None,
        hourly_spend_limit_usd=Decimal("20"),
        daily_spend_limit_usd=None,
        allowed_backends=None,
        allowed_gpu_types=None,
        max_sandbox_lifetime_secs=None,
    )
    record, claimed = pg.records.claim_sandbox_creation(
        pg.org, "local", {}, timestamp=at(60), enforce_policy=True
    )
    assert claimed
    pg.estimate(sandbox, 10, "tick-2")  # $20: the limit is reached
    with pytest.raises(PolicyDeniedError):
        pg.records.claim_sandbox_creation(
            pg.org, "local", {}, timestamp=at(61), enforce_policy=True
        )
