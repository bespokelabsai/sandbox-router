"""Unit tests for local and SQLite high-availability lease coordinators."""

from __future__ import annotations

import dataclasses
import math
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from bespokelabs.sandbox.common.coordination import (
    Lease,
    LeaseCoordinator,
    LocalLeaseCoordinator,
    SQLiteLeaseCoordinator,
)


class FakeClock:
    """Deterministic controllable clock for lease expiration tests."""

    def __init__(self, start: float = 1000.0) -> None:
        self._now = float(start)
        self._lock = threading.Lock()

    def __call__(self) -> float:
        with self._lock:
            return self._now

    def advance(self, seconds: float) -> float:
        with self._lock:
            self._now += float(seconds)
            return self._now


class CoordinatorHarness:
    """Factory wrapper supplying coordinators that share one clock and store."""

    def __init__(
        self,
        factory,
        clock: FakeClock,
    ) -> None:
        self._factory = factory
        self.clock = clock
        self.coordinator: LeaseCoordinator = factory(clock)

    def new_replica(self) -> LeaseCoordinator:
        return self._factory(self.clock)


@pytest.fixture(
    params=["local", "sqlite_path", "sqlite_factory", "sqlite_memory"]
)
def harness(request, tmp_path):
    clock = FakeClock(1000.0)
    if request.param == "local":
        shared = LocalLeaseCoordinator(clock=clock)
        yield CoordinatorHarness(lambda _clock: shared, clock)
        return
    if request.param == "sqlite_memory":
        shared_mem = SQLiteLeaseCoordinator(":memory:", clock=clock)
        try:
            yield CoordinatorHarness(lambda _clock: shared_mem, clock)
        finally:
            shared_mem.close()
        return
    db_path = tmp_path / "leases.sqlite"
    if request.param == "sqlite_path":
        yield CoordinatorHarness(
            lambda c: SQLiteLeaseCoordinator(db_path, clock=c),
            clock,
        )
        return

    def connect() -> sqlite3.Connection:
        conn = sqlite3.connect(str(db_path), timeout=30.0)
        conn.execute("PRAGMA busy_timeout = 30000")
        return conn

    yield CoordinatorHarness(
        lambda c: SQLiteLeaseCoordinator(connect, clock=c),
        clock,
    )


def test_lease_is_frozen_and_coordinators_satisfy_protocol(
    harness: CoordinatorHarness,
) -> None:
    assert isinstance(harness.coordinator, LeaseCoordinator)
    lease = harness.coordinator.try_acquire(
        "reaper", "replica-a", ttl_secs=30.0
    )
    assert isinstance(lease, Lease)
    with pytest.raises(dataclasses.FrozenInstanceError):
        lease.owner_id = "replica-b"  # type: ignore[misc]


def test_single_acquisition_and_current_inspection(
    harness: CoordinatorHarness,
) -> None:
    coord = harness.coordinator
    assert coord.current("reaper") is None

    lease = coord.try_acquire("reaper", "replica-a", ttl_secs=30.0)
    assert lease == Lease(
        name="reaper",
        owner_id="replica-a",
        fencing_token=1,
        expires_at=1030.0,
    )
    assert coord.current("reaper") == lease
    assert coord.current("sweeper") is None


def test_independent_lease_names_do_not_interfere(
    harness: CoordinatorHarness,
) -> None:
    coord = harness.coordinator
    reaper = coord.try_acquire("reaper", "replica-a", ttl_secs=30.0)
    sweeper = coord.try_acquire("sweeper", "replica-b", ttl_secs=45.0)
    assert reaper is not None and reaper.fencing_token == 1
    assert sweeper is not None and sweeper.fencing_token > reaper.fencing_token
    assert coord.current("reaper") == reaper
    assert coord.current("sweeper") == sweeper


def test_contention_rejects_second_replica_while_active(
    harness: CoordinatorHarness,
) -> None:
    replica_a = harness.coordinator
    replica_b = harness.new_replica()

    first = replica_a.try_acquire("reaper", "replica-a", ttl_secs=30.0)
    assert first is not None

    harness.clock.advance(29.9)
    assert replica_b.try_acquire("reaper", "replica-b", ttl_secs=30.0) is None
    assert replica_b.current("reaper") == first


def test_expiry_and_failover_increment_fencing_token_monotonically(
    harness: CoordinatorHarness,
) -> None:
    replica_a = harness.coordinator
    replica_b = harness.new_replica()
    replica_c = harness.new_replica()

    lease1 = replica_a.try_acquire("reaper", "replica-a", ttl_secs=10.0)
    assert lease1 is not None and lease1.fencing_token == 1

    # Exactly at expiry boundary, lease is no longer active.
    harness.clock.advance(10.0)
    assert replica_b.current("reaper") is None

    lease2 = replica_b.try_acquire("reaper", "replica-b", ttl_secs=15.0)
    assert lease2 == Lease(
        name="reaper",
        owner_id="replica-b",
        fencing_token=2,
        expires_at=1025.0,
    )

    harness.clock.advance(20.0)
    lease3 = replica_c.try_acquire("reaper", "replica-c", ttl_secs=5.0)
    assert lease3 == Lease(
        name="reaper",
        owner_id="replica-c",
        fencing_token=3,
        expires_at=1035.0,
    )
    assert lease1.fencing_token < lease2.fencing_token < lease3.fencing_token


def test_same_owner_reacquire_increments_fencing_token_and_fences_old_token(
    harness: CoordinatorHarness,
) -> None:
    coord = harness.coordinator
    lease1 = coord.try_acquire("reaper", "replica-a", ttl_secs=10.0)
    assert lease1 is not None and lease1.fencing_token == 1

    harness.clock.advance(4.0)
    lease2 = coord.try_acquire("reaper", "replica-a", ttl_secs=20.0)
    assert lease2 == Lease(
        name="reaper",
        owner_id="replica-a",
        fencing_token=2,
        expires_at=1024.0,
    )

    # The superseded fencing token cannot renew or release the newer lease.
    assert (
        coord.renew(
            "reaper",
            "replica-a",
            fencing_token=lease1.fencing_token,
            ttl_secs=20.0,
        )
        is None
    )
    assert (
        coord.release("reaper", "replica-a", fencing_token=lease1.fencing_token)
        is False
    )
    assert coord.current("reaper") == lease2


def test_renew_extends_active_lease_and_fails_closed_on_stale_or_expired(
    harness: CoordinatorHarness,
) -> None:
    replica_a = harness.coordinator
    replica_b = harness.new_replica()

    assert (
        replica_a.renew("reaper", "replica-a", fencing_token=1, ttl_secs=10.0)
        is None
    )

    lease = replica_a.try_acquire("reaper", "replica-a", ttl_secs=10.0)
    assert lease is not None

    harness.clock.advance(5.0)
    renewed = replica_a.renew(
        "reaper",
        "replica-a",
        fencing_token=lease.fencing_token,
        ttl_secs=20.0,
    )
    assert renewed == Lease(
        name="reaper",
        owner_id="replica-a",
        fencing_token=1,
        expires_at=1025.0,
    )

    # Wrong owner or wrong fencing token fails closed.
    assert (
        replica_b.renew("reaper", "replica-b", fencing_token=1, ttl_secs=20.0)
        is None
    )
    assert (
        replica_a.renew("reaper", "replica-a", fencing_token=99, ttl_secs=20.0)
        is None
    )
    assert replica_a.current("reaper") == renewed

    # Once expired, renew fails closed even before another replica takes over.
    harness.clock.advance(20.0)
    assert (
        replica_a.renew(
            "reaper",
            "replica-a",
            fencing_token=lease.fencing_token,
            ttl_secs=20.0,
        )
        is None
    )

    # After failover, old owner's stale token still fails closed.
    takeover = replica_b.try_acquire("reaper", "replica-b", ttl_secs=30.0)
    assert takeover is not None and takeover.fencing_token == 2
    assert (
        replica_a.renew(
            "reaper",
            "replica-a",
            fencing_token=lease.fencing_token,
            ttl_secs=30.0,
        )
        is None
    )
    assert replica_b.current("reaper") == takeover


def test_release_enables_immediate_takeover_and_rejects_stale_tokens(
    harness: CoordinatorHarness,
) -> None:
    replica_a = harness.coordinator
    replica_b = harness.new_replica()

    assert replica_a.release("reaper", "replica-a", fencing_token=1) is False

    lease_a = replica_a.try_acquire("reaper", "replica-a", ttl_secs=60.0)
    assert lease_a is not None

    # Wrong owner or wrong token cannot release.
    assert (
        replica_b.release(
            "reaper", "replica-b", fencing_token=lease_a.fencing_token
        )
        is False
    )
    assert (
        replica_a.release(
            "reaper", "replica-a", fencing_token=lease_a.fencing_token + 1
        )
        is False
    )
    assert replica_a.current("reaper") == lease_a

    # Valid release succeeds and allows immediate takeover.
    assert (
        replica_a.release(
            "reaper", "replica-a", fencing_token=lease_a.fencing_token
        )
        is True
    )
    assert replica_a.current("reaper") is None
    assert (
        replica_a.release(
            "reaper", "replica-a", fencing_token=lease_a.fencing_token
        )
        is False
    )

    lease_b = replica_b.try_acquire("reaper", "replica-b", ttl_secs=60.0)
    assert lease_b is not None
    assert lease_b.owner_id == "replica-b"
    assert lease_b.fencing_token == 2

    # Stale release from replica-a cannot delete replica-b's lease.
    assert (
        replica_a.release(
            "reaper", "replica-a", fencing_token=lease_a.fencing_token
        )
        is False
    )
    assert replica_b.current("reaper") == lease_b


def test_reacquire_after_release_preserves_monotonic_fencing_token(
    harness: CoordinatorHarness,
) -> None:
    coord = harness.coordinator
    lease1 = coord.try_acquire("reaper", "replica-a", ttl_secs=30.0)
    assert lease1 is not None and lease1.fencing_token == 1

    assert (
        coord.release("reaper", "replica-a", fencing_token=lease1.fencing_token)
        is True
    )
    assert coord.current("reaper") is None

    # Reacquiring with the exact same owner_id must still increment the token.
    lease2 = coord.try_acquire("reaper", "replica-a", ttl_secs=30.0)
    assert lease2 is not None
    assert lease2.owner_id == "replica-a"
    assert lease2.fencing_token == 2

    # A stale holder with token 1 and the same owner_id cannot renew or release.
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
    assert coord.current("reaper") == lease2


def test_sqlite_in_memory_coordinator_lifecycle_and_close() -> None:
    clock = FakeClock(500.0)
    coord = SQLiteLeaseCoordinator(":memory:", clock=clock)
    lease = coord.try_acquire("reaper", "replica-a", ttl_secs=10.0)
    assert lease == Lease(
        name="reaper",
        owner_id="replica-a",
        fencing_token=1,
        expires_at=510.0,
    )
    renewed = coord.renew("reaper", "replica-a", fencing_token=1, ttl_secs=25.0)
    assert renewed == Lease(
        name="reaper",
        owner_id="replica-a",
        fencing_token=1,
        expires_at=525.0,
    )
    assert coord.release("reaper", "replica-a", fencing_token=1) is True
    assert coord.current("reaper") is None
    reacquired = coord.try_acquire("reaper", "replica-a", ttl_secs=10.0)
    assert reacquired is not None and reacquired.fencing_token == 2
    coord.close()
    with pytest.raises(RuntimeError, match="closed"):
        coord.current("reaper")
    with pytest.raises(RuntimeError, match="closed"):
        coord.try_acquire("reaper", "replica-a", ttl_secs=10.0)
    # Second close is a safe no-op.
    coord.close()


def test_sqlite_deleted_lease_row_still_issues_strictly_greater_token(
    tmp_path,
) -> None:
    db_path = tmp_path / "leases.sqlite"
    clock = FakeClock(1000.0)
    coord = SQLiteLeaseCoordinator(db_path, clock=clock)
    lease1 = coord.try_acquire("reaper", "replica-a", ttl_secs=30.0)
    assert lease1 is not None and lease1.fencing_token == 1

    # Simulate a legacy delete removing the lease row directly.
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute("DELETE FROM service_leases WHERE name = 'reaper'")
        conn.commit()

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


def test_input_validation(harness: CoordinatorHarness) -> None:
    coord = harness.coordinator

    for bad_name in ("", "   ", "\t\n"):
        with pytest.raises(ValueError, match="name"):
            coord.try_acquire(bad_name, "owner-a", ttl_secs=10.0)
        with pytest.raises(ValueError, match="name"):
            coord.renew(bad_name, "owner-a", fencing_token=1, ttl_secs=10.0)
        with pytest.raises(ValueError, match="name"):
            coord.release(bad_name, "owner-a", fencing_token=1)
        with pytest.raises(ValueError, match="name"):
            coord.current(bad_name)

    for bad_owner in ("", "   ", "\n"):
        with pytest.raises(ValueError, match="owner_id"):
            coord.try_acquire("reaper", bad_owner, ttl_secs=10.0)
        with pytest.raises(ValueError, match="owner_id"):
            coord.renew("reaper", bad_owner, fencing_token=1, ttl_secs=10.0)
        with pytest.raises(ValueError, match="owner_id"):
            coord.release("reaper", bad_owner, fencing_token=1)

    for bad_ttl in (0, -1, -0.001, math.nan, math.inf, -math.inf, True, False):
        with pytest.raises(ValueError, match="ttl_secs"):
            coord.try_acquire("reaper", "owner-a", ttl_secs=bad_ttl)
        with pytest.raises(ValueError, match="ttl_secs"):
            coord.renew("reaper", "owner-a", fencing_token=1, ttl_secs=bad_ttl)

    for bad_token in (0, -1, -42, True, False, 1.5):
        with pytest.raises(ValueError, match="fencing_token"):
            coord.renew(
                "reaper",
                "owner-a",
                fencing_token=bad_token,  # type: ignore[arg-type]
                ttl_secs=10.0,
            )
        with pytest.raises(ValueError, match="fencing_token"):
            coord.release(
                "reaper",
                "owner-a",
                fencing_token=bad_token,  # type: ignore[arg-type]
            )


def test_sqlite_coordinator_rejects_invalid_source() -> None:
    with pytest.raises(ValueError, match="empty"):
        SQLiteLeaseCoordinator("   ")
    with pytest.raises(ValueError, match="path or connection factory"):
        SQLiteLeaseCoordinator(123)  # type: ignore[arg-type]


def test_concurrent_acquisitions_yield_single_winner(
    harness: CoordinatorHarness,
) -> None:
    racers = 8
    barrier = threading.Barrier(racers, timeout=10.0)
    coordinators = [harness.new_replica() for _ in range(racers)]

    def contend(index: int) -> Lease | None:
        barrier.wait()
        return coordinators[index].try_acquire(
            "contended-lease", f"replica-{index}", ttl_secs=30.0
        )

    with ThreadPoolExecutor(max_workers=racers) as pool:
        results = list(pool.map(contend, range(racers), timeout=30.0))

    winners = [lease for lease in results if lease is not None]
    assert len(winners) == 1
    assert winners[0].fencing_token == 1
    assert harness.coordinator.current("contended-lease") == winners[0]
