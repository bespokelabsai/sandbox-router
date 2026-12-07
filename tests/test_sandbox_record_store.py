"""Storage-independent behaviour of sandbox records and supervision claims.

Every test takes the ``h`` harness and uses only the ``SandboxRecordStore``
protocol, so ``tests/test_sandbox_record_store_postgres.py`` reruns them all
against PostgreSQL.
"""

from __future__ import annotations

import inspect
import re
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

import pytest

from bespokelabs.sandbox.control_plane import service as service_module
from bespokelabs.sandbox.control_plane.errors import (
    ConflictError,
    NotFoundError,
)
from bespokelabs.sandbox.control_plane.interfaces import (
    SandboxRecordStore,
    SandboxStore,
)
from bespokelabs.sandbox.control_plane.store import SQLiteStore

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)


def at(seconds: float) -> str:
    return (T0 + timedelta(seconds=seconds)).isoformat()


class Harness:
    """One database with two organizations; ``store()`` is one more instance."""

    def __init__(self, path):
        self.path = path
        self.pepper = "record-store-pepper"
        self.authority = self.open_authority()
        self.records = self.store()
        self.org = self.authority.create_organization("Public example")["id"]
        self.other_org = self.authority.create_organization("Second")["id"]
        self.key = self.authority.issue_api_key(self.org, name="Launcher")

    def open_authority(self):
        return SQLiteStore(self.path, key_pepper=self.pepper)

    def store(self):
        """Open the records as another service instance would."""
        return SQLiteStore(self.path, key_pepper=self.pepper)

    def create(self, org=None, *, running=True, when=0.0, **config):
        labels = config.pop("labels", None)
        record, claimed = self.records.claim_sandbox_creation(
            org or self.org,
            "local",
            config,
            timestamp=at(when),
            creator_api_key_id=self.key.id if org in (None, self.org) else None,
            labels=labels,
        )
        assert claimed
        if running:
            self.records.complete_sandbox_creation(
                record.id,
                status="running",
                provider_resource_id=f"provider-{record.id}",
                timestamp=at(when),
            )
        return self.records.get_sandbox_internal(record.id)

    def close(self):
        pass


@pytest.fixture
def h(tmp_path):
    harness = Harness(tmp_path / "records.sqlite")
    yield harness
    harness.close()


def test_creation_claim_records_the_request(h):
    record, claimed = h.records.claim_sandbox_creation(
        h.org,
        "local",
        {"cpu": 2, "timeout_secs": 600, "idle_timeout_secs": 120},
        timestamp=at(0),
        hourly_rate_usd=Decimal("0.25"),
        pricing_source="2026-01-01",
        creator_api_key_id=h.key.id,
        labels={"team": "search"},
    )
    assert claimed
    assert record.id.startswith("sbx_")
    assert (record.organization_id, record.backend) == (h.org, "local")
    assert record.status == "creating"
    assert record.config == {
        "cpu": 2,
        "timeout_secs": 600,
        "idle_timeout_secs": 120,
    }
    assert record.labels == {"team": "search"}
    assert record.created_at == record.requested_at == at(0)
    assert record.expires_at == at(600)
    assert record.last_activity_at == at(0)
    assert record.idle_timeout_secs == 120
    assert (record.hourly_rate_usd, record.pricing_source) == (
        "0.25",
        "2026-01-01",
    )
    assert (record.version, record.attempt_count) == (1, 1)
    assert record.creator_api_key_name == "Launcher"
    assert record.provider_resource_id is None
    assert not h.records.resource_is_held(record.id)


def test_repeated_creation_key_returns_the_first_claim(h):
    first, claimed = h.records.claim_sandbox_creation(
        h.org, "local", {"cpu": 1}, idempotency_key="launch"
    )
    again, claimed_again = h.store().claim_sandbox_creation(
        h.org, "local", {"cpu": 1}, idempotency_key="launch"
    )
    assert (claimed, claimed_again) == (True, False)
    assert again == first
    with pytest.raises(ConflictError, match="different request"):
        h.records.claim_sandbox_creation(
            h.org, "local", {"cpu": 2}, idempotency_key="launch"
        )
    other, other_claimed = h.records.claim_sandbox_creation(
        h.other_org, "local", {"cpu": 1}, idempotency_key="launch"
    )
    assert other_claimed and other.id != first.id
    unkeyed = [
        h.records.claim_sandbox_creation(h.org, "local", {})[0].id
        for _ in range(2)
    ]
    assert len({first.id, *unkeyed}) == 3
    assert len(h.records.list_sandboxes(h.org)) == 3


def test_completed_creation_runs_once(h):
    record, _ = h.records.claim_sandbox_creation(
        h.org, "local", {}, timestamp=at(0)
    )
    h.records.complete_sandbox_creation(
        record.id,
        status="running",
        provider_resource_id="provider-1",
        timestamp=at(5),
        hourly_rate_usd=Decimal("1.5"),
    )
    running = h.records.get_sandbox(h.org, record.id)
    assert running.status == "running"
    assert running.provider_resource_id == "provider-1"
    assert running.running_at == running.last_activity_at == at(5)
    assert running.hourly_rate_usd == "1.5"
    assert running.version == 2
    assert not h.records.resource_is_held(record.id)
    with pytest.raises(ConflictError, match="no longer active"):
        h.records.complete_sandbox_creation(record.id, status="running")
    with pytest.raises(ConflictError, match="no longer active"):
        h.records.complete_sandbox_creation("sbx_missing", status="running")


@pytest.mark.parametrize(
    ("cleanup_status", "provider_resource_id", "held"),
    [
        ("unknown", None, True),
        (None, "provider-1", True),
        ("deleted", "provider-1", False),
        (None, None, False),
    ],
)
def test_failed_creation_holds_a_resource_that_may_exist(
    h, cleanup_status, provider_resource_id, held
):
    record, _ = h.records.claim_sandbox_creation(h.org, "local", {})
    h.records.complete_sandbox_creation(
        record.id,
        status="failed",
        error={"code": "creation_failed"},
        retry_status="not_retryable",
        cleanup_status=cleanup_status,
        provider_resource_id=provider_resource_id,
        timestamp=at(3),
    )
    failed = h.records.get_sandbox(h.org, record.id)
    assert failed.status == "failed"
    assert failed.failed_at == at(3)
    assert failed.latest_error == {"code": "creation_failed"}
    assert failed.retry_status == "not_retryable"
    assert failed.cleanup_status == cleanup_status
    assert h.records.resource_is_held(record.id) is held


def test_late_creation_failure_does_not_reverse_a_stop(h):
    record, _ = h.records.claim_sandbox_creation(h.org, "local", {})
    h.records.begin_termination(h.org, record.id, timestamp=at(1))
    h.records.complete_sandbox_creation(
        record.id,
        status="failed",
        error={"code": "timeout"},
        cleanup_status="unknown",
        provider_resource_id="provider-late",
        timestamp=at(2),
    )
    stopped = h.records.get_sandbox(h.org, record.id)
    assert stopped.status == "stopping"
    assert stopped.provider_resource_id == "provider-late"
    assert stopped.cleanup_status == "unknown"
    with pytest.raises(ConflictError):
        h.records.complete_sandbox_creation(record.id, status="running")


def test_reads_are_tenant_scoped_and_filter_by_labels(h):
    first = h.create(when=1, labels={"team": "a", "run": "1"})
    second = h.create(when=2, labels={"team": "a"})
    foreign = h.create(h.other_org, when=3, labels={"team": "a"})

    assert [r.id for r in h.records.list_sandboxes(h.org)] == [
        second.id,
        first.id,
    ]
    assert [
        r.id for r in h.records.list_sandboxes(h.org, labels={"team": "a"})
    ] == [second.id, first.id]
    assert [
        r.id
        for r in h.records.list_sandboxes(
            h.org, labels={"team": "a", "run": "1"}
        )
    ] == [first.id]
    assert h.records.list_sandboxes(h.org, labels={"team": "b"}) == []
    assert h.records.get_sandbox(h.other_org, foreign.id).id == foreign.id
    with pytest.raises(NotFoundError):
        h.records.get_sandbox(h.org, foreign.id)
    assert h.records.get_sandbox_internal(foreign.id).id == foreign.id
    with pytest.raises(NotFoundError):
        h.records.get_sandbox_internal("sbx_missing")
    assert h.records.known_provider_resource_ids(h.org, "local") == {
        first.provider_resource_id,
        second.provider_resource_id,
    }
    assert h.records.known_provider_resource_ids(h.org, "docker") == set()
    assert h.records.list_organization_ids() == sorted([h.org, h.other_org])


def test_network_update_replaces_the_recorded_policy(h):
    record = h.create(allow_internet=True, cpu=1)
    h.records.update_sandbox_network(h.org, record.id, {"mode": "none"})
    updated = h.records.get_sandbox(h.org, record.id)
    assert updated.config == {"cpu": 1, "network": {"mode": "none"}}
    assert updated.version == record.version + 1
    with pytest.raises(NotFoundError):
        h.records.update_sandbox_network(h.other_org, record.id, {})
    h.records.begin_termination(h.org, record.id, timestamp=at(1))
    with pytest.raises(ConflictError, match="stopping"):
        h.records.update_sandbox_network(h.org, record.id, {"mode": "public"})


def test_activity_only_moves_forward_and_keeps_the_version(h):
    running = h.create(when=10)
    creating = h.create(running=False, when=10)
    h.records.touch_sandbox_activity(
        [running.id, creating.id, "sbx_missing", running.id], at(20)
    )
    h.records.touch_sandbox_activity([running.id], at(15))
    h.records.touch_sandbox_activity([], at(30))
    touched = h.records.get_sandbox_internal(running.id)
    assert touched.last_activity_at == at(20)
    assert touched.version == running.version
    assert h.records.get_sandbox_internal(creating.id).last_activity_at == at(
        10
    )


def test_termination_is_fenced_by_state_and_version(h):
    record = h.create()
    with pytest.raises(NotFoundError):
        h.records.begin_termination(h.other_org, record.id, timestamp=at(1))
    with pytest.raises(ConflictError, match="refresh"):
        h.records.begin_termination(
            h.org, record.id, timestamp=at(1), expected_version=1
        )
    stopping = h.records.begin_termination(
        h.org, record.id, timestamp=at(1), expected_version=record.version
    )
    assert (stopping.status, stopping.stopping_at) == ("stopping", at(1))
    assert stopping.version == record.version + 1
    with pytest.raises(ConflictError, match="in progress"):
        h.store().begin_termination(h.org, record.id, timestamp=at(2))

    h.records.mark_lifecycle(
        record.id,
        "destroyed",
        at(3),
        actor_api_key_id=h.key.id,
        reason="operator",
    )
    destroyed = h.records.get_sandbox(h.org, record.id)
    assert (destroyed.status, destroyed.terminated_at) == ("destroyed", at(3))
    assert destroyed.terminated_by_api_key_name == "Launcher"
    assert destroyed.termination_reason == "operator"
    with pytest.raises(ConflictError, match="terminal"):
        h.records.begin_termination(h.org, record.id, timestamp=at(4))
    # A terminal record is final: later lifecycle writes change nothing.
    h.records.mark_lifecycle(record.id, "failed", at(5))
    h.records.fail_termination(record.id, timestamp=at(5), error={})
    assert h.records.get_sandbox(h.org, record.id) == destroyed
    with pytest.raises(ValueError):
        h.records.mark_lifecycle(record.id, "running", at(6))


def test_failed_termination_holds_the_resource_until_it_is_destroyed(h):
    record = h.create()
    stopping = h.records.begin_termination(h.org, record.id, timestamp=at(1))
    # A callback from an older attempt is fenced by the version.
    h.records.fail_termination(
        record.id,
        timestamp=at(2),
        error={"code": "stale"},
        expected_version=stopping.version - 1,
    )
    assert h.records.get_sandbox(h.org, record.id).status == "stopping"

    h.records.fail_termination(
        record.id,
        timestamp=at(2),
        error={"code": "connection"},
        expected_version=stopping.version,
    )
    failed = h.records.get_sandbox(h.org, record.id)
    assert (failed.status, failed.failed_at) == ("failed", at(2))
    assert failed.latest_error == {"code": "connection"}
    assert failed.retry_status == "not_retryable"
    assert h.records.resource_is_held(record.id)

    # Held, so termination can be tried again and then recorded.
    retried = h.records.begin_termination(h.org, record.id, timestamp=at(3))
    assert retried.status == "stopping"
    h.records.mark_lifecycle(record.id, "destroyed", at(4), reason="operator")
    assert h.records.get_sandbox(h.org, record.id).status == "destroyed"
    assert not h.records.resource_is_held(record.id)


def test_expired_sandboxes_are_claimed_once_until_the_claim_is_stale(h):
    expired = h.create(timeout_secs=60)
    creating = h.create(running=False, timeout_secs=30)
    excluded = h.create(timeout_secs=60)
    later = h.create(timeout_secs=3600)
    unbounded = h.create()

    def claim(store, when, owner):
        return [
            record.id
            for record in store.claim_expired_sandboxes(
                timestamp=at(when),
                owner=owner,
                stale_before=at(when - 90),
                exclude_ids=[excluded.id],
            )
        ]

    assert claim(h.records, 100, "one") == [creating.id, expired.id]
    claimed = h.records.get_sandbox_internal(expired.id)
    assert (claimed.status, claimed.stopping_at) == ("stopping", at(100))
    assert claimed.version == expired.version + 1
    # Another instance, a moment later: nothing left to claim.
    assert claim(h.store(), 101, "two") == []
    for untouched in (excluded, later, unbounded):
        assert h.records.get_sandbox_internal(untouched.id).status == "running"
    # The first owner stalled: its claim is taken over once stale.
    assert claim(h.store(), 200, "two") == [creating.id, expired.id]
    assert h.records.get_sandbox_internal(expired.id).stopping_at == at(100)
    h.records.mark_lifecycle(expired.id, "destroyed", at(201), reason="expired")
    assert claim(h.records, 400, "one") == [creating.id]


def test_idle_sandboxes_are_claimed_by_their_own_or_the_default_timeout(h):
    own = h.create(idle_timeout_secs=60)
    default = h.create()
    patient = h.create(idle_timeout_secs=3600)
    busy = h.create(idle_timeout_secs=60)
    excluded = h.create(idle_timeout_secs=60)
    creating = h.create(running=False, idle_timeout_secs=60)
    h.records.touch_sandbox_activity([busy.id], at(80))

    def claim(store, when, default_timeout):
        return {
            record.id
            for record in store.claim_idle_sandboxes(
                timestamp=at(when),
                owner="reaper",
                stale_before=at(when - 90),
                default_idle_timeout_secs=default_timeout,
                exclude_ids=[excluded.id],
            )
        }

    assert claim(h.records, 100, None) == {own.id}
    claimed = h.records.get_sandbox_internal(own.id)
    assert (claimed.status, claimed.stopping_at) == ("stopping", at(100))
    assert claim(h.store(), 101, None) == set()
    assert claim(h.store(), 130, 120) == {default.id}
    for untouched in (patient, busy, excluded, creating):
        assert (
            h.records.get_sandbox_internal(untouched.id).status
            == untouched.status
        )
    # Activity after a claim does not revive a sandbox that is stopping.
    h.records.touch_sandbox_activity([own.id], at(140))
    assert h.records.get_sandbox_internal(own.id).last_activity_at == at(0)

    # A stalled idle claim, and a failed idle cleanup, are claimed again.
    h.records.fail_termination(default.id, timestamp=at(131), error={})
    assert claim(h.records, 300, 0) == {own.id, default.id, busy.id}
    h.records.mark_lifecycle(
        own.id, "destroyed", at(301), reason="idle_timeout"
    )
    assert claim(h.records, 600, 0) == {default.id, busy.id}


def test_orphan_cleanup_is_claimed_by_one_owner_at_a_time(h):
    def claim(store, when):
        return store.claim_orphan_cleanup(
            organization_id=h.org,
            backend="local",
            provider_resource_id="stray-1",
            observed_at=at(when),
            claimed_at=at(when),
            stale_before=at(when - 90),
        )

    first = claim(h.records, 0)
    assert first is not None
    assert claim(h.store(), 10) is None
    # A different resource, and the same ID on another backend, are separate.
    assert h.records.claim_orphan_cleanup(
        organization_id=h.org,
        backend="docker",
        provider_resource_id="stray-1",
        observed_at=at(0),
        claimed_at=at(0),
        stale_before=at(-90),
    )

    assert h.records.renew_orphan_cleanup_claim(
        "local", "stray-1", claim_id=first, claimed_at=at(80)
    )
    assert claim(h.store(), 100) is None
    second = claim(h.store(), 200)
    assert second not in (None, first)
    # The owner that lost its claim can neither renew nor complete it.
    assert not h.records.renew_orphan_cleanup_claim(
        "local", "stray-1", claim_id=first, claimed_at=at(201)
    )
    assert not h.records.complete_orphan_cleanup(
        "local", "stray-1", claim_id=first, status="deleted", completed_at=at(2)
    )

    assert h.records.complete_orphan_cleanup(
        "local", "stray-1", claim_id=second, status="failed", completed_at=at(3)
    )
    third = claim(h.records, 205)
    assert third is not None
    assert h.records.complete_orphan_cleanup(
        "local", "stray-1", claim_id=third, status="deleted", completed_at=at(4)
    )
    assert claim(h.records, 1000) is None
    with pytest.raises(ValueError):
        h.records.complete_orphan_cleanup(
            "local",
            "stray-1",
            claim_id=third,
            status="gone",
            completed_at=at(5),
        )


def test_a_snapshot_belongs_to_the_organization_that_recorded_it(h):
    source = h.create()
    foreign_source = h.create(h.other_org)

    def record(
        store, org, sandbox_id, snapshot_id="snap-1", when=1, backend="local"
    ):
        return store.record_snapshot(
            org,
            backend=backend,
            snapshot_id=snapshot_id,
            sandbox_id=sandbox_id,
            kind="filesystem",
            created_at=at(when),
        )

    first = record(h.records, h.org, source.id)
    assert first == {
        "snapshot_id": "snap-1",
        "backend": "local",
        "sandbox_id": source.id,
        "kind": "filesystem",
        "created_at": at(1),
    }
    # Recording it again changes nothing; another organization never takes it.
    assert record(h.store(), h.org, source.id, when=5) == first
    with pytest.raises(ConflictError, match="another organization"):
        record(h.store(), h.other_org, foreign_source.id)
    assert h.records.snapshot_owner("local", "snap-1") == h.org
    # The same provider ID on another backend is a different snapshot.
    assert h.records.snapshot_owner("docker", "snap-1") is None
    record(h.records, h.other_org, foreign_source.id, backend="docker")
    assert h.records.snapshot_owner("docker", "snap-1") == h.other_org
    assert h.records.snapshot_owner("local", "snap-1") == h.org
    assert h.records.snapshot_owner("local", "snap-missing") is None

    record(h.records, h.org, source.id, "snap-2", when=2)
    record(h.records, h.other_org, foreign_source.id, "snap-3", when=3)
    assert [s["snapshot_id"] for s in h.records.list_snapshots(h.org)] == [
        "snap-2",
        "snap-1",
    ]
    assert [
        (s["backend"], s["snapshot_id"])
        for s in h.records.list_snapshots(h.other_org)
    ] == [("local", "snap-3"), ("docker", "snap-1")]


def _protocol_methods(protocol) -> dict:
    return {
        name: member
        for base in protocol.__mro__
        for name, member in vars(base).items()
        if inspect.isfunction(member) and not name.startswith("_")
    }


def test_sqlite_store_satisfies_the_storage_protocols(tmp_path):
    store = SQLiteStore(tmp_path / "protocol.sqlite", key_pepper="pepper")
    assert isinstance(store, SandboxRecordStore)
    assert isinstance(store, SandboxStore)
    for name, declared in _protocol_methods(SandboxStore).items():
        _assert_implements(declared, getattr(SQLiteStore, name), name)


def _assert_implements(declared, implementation, name) -> None:
    """Fail unless a caller using the declared signature can call this."""
    wanted = inspect.signature(declared).parameters
    implemented = inspect.signature(implementation).parameters
    extras = [p for p in implemented.values() if p.name not in wanted]
    # A store may add private, optional arguments; a required one would
    # break every caller that only knows the protocol.
    for parameter in extras:
        assert parameter.name.startswith("_"), (name, parameter.name)
        assert parameter.default is not parameter.empty, (name, parameter.name)
    assert list(wanted) == [p for p in implemented if p in wanted], name
    for parameter in wanted.values():
        actual = implemented[parameter.name]
        assert (parameter.kind, parameter.default) == (
            actual.kind,
            actual.default,
        ), (name, parameter.name)


def test_signature_check_rejects_a_required_private_parameter():
    def declared(self, sandbox_id: str) -> None:
        ...

    def optional(self, sandbox_id: str, _connection=None) -> None:
        ...

    def required(self, sandbox_id: str, *, _required) -> None:
        ...

    def public(self, sandbox_id: str, extra=None) -> None:
        ...

    _assert_implements(declared, optional, "optional")
    for broken in (required, public):
        with pytest.raises(AssertionError):
            _assert_implements(declared, broken, broken.__name__)


def test_the_protocol_names_every_store_call_the_service_makes():
    package = Path(service_module.__file__).parent
    called = set()
    for module in ("service.py", "api.py"):
        called |= set(
            re.findall(r"\bstore\.([a-z_]+)", (package / module).read_text())
        )
    declared = set(_protocol_methods(SandboxStore)) | {"attachment_repository"}
    assert called - declared == set()
    assert "claim_idle_sandboxes" in called
