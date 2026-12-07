"""Organization policies on PostgreSQL, including the cross-instance limit.

Database tests need ``SANDBOX_TEST_POSTGRES_DSN`` and are skipped without it,
so the default run stays offline. Each test works in its own throwaway schema.
"""

from __future__ import annotations

import inspect
import os
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal

import pytest

from bespokelabs.sandbox.common.postgres import transaction
from bespokelabs.sandbox.control_plane.errors import PolicyDeniedError
from bespokelabs.sandbox.control_plane.store_postgres import (
    PostgresSandboxRecordStore,
    PostgresStore,
)
from tests import test_policy_store as sqlite_suite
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


def test_a_denial_is_recorded_even_though_the_claim_is_refused(pg):
    pg.policy(allowed_backends=["docker"])
    with pytest.raises(PolicyDeniedError):
        pg.claim(gpu="a10", timeout_secs=30)
    assert pg.rows(
        "SELECT organization_id, api_key_id, policy, backend, gpu, "
        "requested_timeout_secs, current_value, limit_value, created_at "
        "FROM policy_denials"
    ) == [
        (
            pg.org,
            pg.key.id,
            "allowed_backends",
            "local",
            "a10",
            30,
            "local",
            "docker",
            sqlite_suite.at(10),
        )
    ]
    assert pg.rows("SELECT count(*) FROM sandboxes") == [(0,)]


@pytest.mark.parametrize(
    "field", ["hourly_spend_limit_usd", "daily_spend_limit_usd"]
)
def test_a_spend_limit_that_cannot_be_checked_refuses_creation(pg, field):
    pg.policy(**{field: Decimal("5")})
    with pytest.raises(NotImplementedError, match="Spend limits"):
        pg.claim()
    assert pg.rows("SELECT count(*) FROM sandboxes") == [(0,)]
    # Rules that come first are still decided, and their denial recorded.
    pg.policy(**{field: Decimal("5"), "allowed_backends": ["docker"]})
    with pytest.raises(PolicyDeniedError):
        pg.claim()
    assert pg.rows("SELECT count(*) FROM policy_denials") == [(1,)]


def _race(count, call):
    barrier = threading.Barrier(count, timeout=10)

    def run(index):
        barrier.wait()
        try:
            return call(index)
        except PolicyDeniedError as exc:
            return exc

    with ThreadPoolExecutor(max_workers=count) as executor:
        return list(executor.map(run, range(count), timeout=60))


def test_the_concurrent_limit_holds_across_instances(pg):
    limit = 3
    pg.policy(max_concurrent_sandboxes=limit)
    stores = [pg.store() for _ in range(RACERS)]
    admitted = 0
    for round_number in range(4):
        results = _race(RACERS, lambda index: pg.claim(store=stores[index]))
        admitted += sum(not isinstance(r, Exception) for r in results)
        denials = [r for r in results if isinstance(r, PolicyDeniedError)]
        # Every instance asked at once; only the free slots were handed out.
        assert admitted == limit, (round_number, admitted)
        assert all(d.policy == "max_concurrent_sandboxes" for d in denials)
        assert all(d.current == limit for d in denials)
    assert pg.rows("SELECT count(*) FROM sandboxes") == [(limit,)]
    assert pg.rows("SELECT count(*) FROM policy_denials") == [
        (4 * RACERS - limit,)
    ]
    # The other organization is not serialized behind this one, or limited.
    assert all(
        not isinstance(r, Exception)
        for r in _race(
            RACERS, lambda i: pg.claim(store=stores[i], org=pg.other_org)
        )
    )


def test_a_creation_waits_only_for_its_own_organization(pg):
    pg.policy(max_concurrent_sandboxes=5)
    pg.policy(org=pg.other_org, max_concurrent_sandboxes=5)
    holder, other = pg.store(), pg.store()
    waiting = (
        "SELECT count(*) FROM pg_stat_activity "
        "WHERE %s = ANY(pg_blocking_pids(pid))"
    )
    with ThreadPoolExecutor(max_workers=1) as executor:
        with transaction(pg.connections) as cursor:
            # An unfinished creation of the first organization.
            holder._lock_organization_policy(cursor, pg.org)
            pid = (cursor.connection.info.backend_pid,)
            # Another organization's creation completes meanwhile.
            record, claimed = pg.claim(store=other, org=pg.other_org)
            assert claimed and record.organization_id == pg.other_org
            # The same organization's creation waits for the first one.
            pending = executor.submit(pg.claim, store=other)
            deadline = time.monotonic() + 10
            while not pg.rows(waiting, pid)[0][0]:
                assert not pending.done(), "the creation was not serialized"
                assert time.monotonic() < deadline
                time.sleep(0.02)
        assert pending.result(10)[1]


def test_the_record_store_alone_never_claims_to_enforce(pg):
    records = PostgresSandboxRecordStore(pg.connections, key_pepper=pg.pepper)
    records.claim_sandbox_creation(pg.org, "local", {}, idempotency_key="k")
    for key in ("k", "new", None):
        with pytest.raises(NotImplementedError, match="policies"):
            records.claim_sandbox_creation(
                pg.org, "local", {}, idempotency_key=key, enforce_policy=True
            )
    assert pg.rows("SELECT count(*) FROM sandboxes") == [(1,)]


def test_one_key_sent_to_every_instance_uses_one_slot(pg):
    pg.policy(max_concurrent_sandboxes=1)
    stores = [pg.store() for _ in range(RACERS)]
    results = _race(
        RACERS, lambda index: pg.claim(store=stores[index], key="same")
    )
    assert not any(isinstance(r, Exception) for r in results)
    assert sorted(claimed for _, claimed in results) == [False] * (
        RACERS - 1
    ) + [True]
    assert len({record.id for record, _ in results}) == 1
    assert pg.rows("SELECT count(*) FROM policy_denials") == [(0,)]
