"""Storage-independent behaviour of runtime-attachment storage.

Every test takes the ``h`` harness and uses only the ``AttachmentStorage``
and ``SandboxRecordStore`` protocols, so
``tests/test_attachment_storage_postgres.py`` reruns them all on PostgreSQL.
"""

from __future__ import annotations

import inspect
from pathlib import Path
from types import SimpleNamespace

import pytest

from bespokelabs.sandbox.control_plane import attachments as attachments_module
from bespokelabs.sandbox.control_plane import service as service_module
from bespokelabs.sandbox.control_plane.attachments import (
    AttachmentConflict,
    AttachmentCoordinator,
    AttachmentDescriptor,
    AttachmentError,
    AttachmentRecord,
    AttachmentRepository,
    BindingRegistry,
    ProviderBinding,
    SDKAttachmentAdapter,
)
from bespokelabs.sandbox.control_plane.interfaces import AttachmentStorage
from bespokelabs.sandbox.control_plane.models import Principal
from tests import test_sandbox_record_store as records_suite
from tests.test_sandbox_record_store import at


class Harness(records_suite.Harness):
    """The record-store harness plus its attachment storage."""

    @property
    def attachments(self):
        return self.records.attachment_repository

    def running(self, resource="resource-a"):
        """Create a running e2b sandbox with a known provider identity."""
        record, _ = self.records.claim_sandbox_creation(
            self.org,
            "e2b",
            {"timeout_secs": 60, "idle_timeout_secs": 60},
            timestamp=at(0),
        )
        self.records.complete_sandbox_creation(
            record.id,
            status="running",
            provider_resource_id=resource,
            timestamp=at(0),
        )
        return self.records.get_sandbox_internal(record.id)


@pytest.fixture
def h(tmp_path):
    harness = Harness(tmp_path / "attachments.sqlite")
    yield harness
    harness.close()


def descriptor(resource="resource-a", version=1) -> AttachmentDescriptor:
    return AttachmentDescriptor(
        backend="e2b",
        binding_id="binding-a",
        binding_version=version,
        provider_resource_id=resource,
    )


def binding(h, version=1, **changes) -> ProviderBinding:
    values = {
        "id": "binding-a",
        "version": version,
        "backend": "e2b",
        "account_scope": "account-a",
        "organization_ids": frozenset({h.org}),
        "settings": {},
        "credentials": {"api_key": "not-a-real-credential"},
    }
    values.update(changes)
    return ProviderBinding(**values)


class FakeAdapter(SDKAttachmentAdapter):
    """Reconnects without a provider SDK, recording what it was asked for."""

    def __init__(self) -> None:
        self.reconnected: list[AttachmentDescriptor] = []

    def verify_created(self, runtime, binding) -> None:
        pass

    def reconnect(self, descriptor, binding):
        self.reconnected.append(descriptor)
        return SimpleNamespace(
            backend_name=descriptor.backend,
            provider_resource_id=descriptor.provider_resource_id,
        )


def instance(h, *, version=1):
    """Return one service instance's records, registry and coordinator."""
    records = h.store()
    registry = BindingRegistry((binding(h, version),))
    registry.attach_repository(records.attachment_repository)
    adapter = FakeAdapter()
    coordinator = AttachmentCoordinator(
        records.attachment_repository, registry, adapter=adapter
    )
    return SimpleNamespace(
        records=records,
        registry=registry,
        coordinator=coordinator,
        adapter=adapter,
    )


def principal(h) -> Principal:
    return Principal(h.org, h.key.id, frozenset({"*"}))


def test_publication_advances_a_generation_and_is_idempotent(h):
    sandbox = h.running()
    key = (h.org, sandbox.id)
    with h.attachments.transaction() as handle:
        assert h.attachments.load(*key, connection=handle) == AttachmentRecord(
            *key
        )
    first = h.attachments.publish(*key, descriptor(), expected_generation=0)
    assert (first.generation, first.version) == (1, 1)
    assert first.descriptor == descriptor()
    # The same document at the generation it was written from is a no-op.
    assert (
        h.attachments.publish(*key, descriptor(), expected_generation=1)
        == first
    )
    for stale in (0, 2):
        with pytest.raises(AttachmentConflict, match="generation changed"):
            h.attachments.publish(
                *key, descriptor("resource-b"), expected_generation=stale
            )
    second = h.store().attachment_repository.publish(
        *key, descriptor("resource-b"), expected_generation=1
    )
    assert (second.generation, second.version) == (2, 2)
    with h.attachments.transaction() as handle:
        assert h.attachments.load(*key, connection=handle) == second
        # Another organization's row is a different, unwritten row.
        other = h.attachments.load(h.other_org, sandbox.id, connection=handle)
        assert other == AttachmentRecord(h.other_org, sandbox.id)


def test_invalidation_leaves_a_tombstone_that_fences_stale_writers(h):
    sandbox = h.running()
    key = (h.org, sandbox.id)
    h.attachments.publish(*key, descriptor(), expected_generation=0)
    assert not h.attachments.invalidate(*key, expected_generation=5)
    assert h.attachments.invalidate(*key, expected_generation=1)
    with h.attachments.transaction() as handle:
        tombstone = h.attachments.load(*key, connection=handle)
    assert tombstone == AttachmentRecord(*key, 2, 2, None)
    with pytest.raises(AttachmentConflict):
        h.attachments.publish(*key, descriptor(), expected_generation=1)
    # Invalidation also tombstones a row that was never written.
    assert h.attachments.invalidate(h.org, "sbx_never_attached")
    with h.attachments.transaction() as handle:
        absent = h.attachments.load(
            h.org, "sbx_never_attached", connection=handle
        )
    assert (absent.generation, absent.descriptor) == (1, None)
    for invalid in (-1, True, "1"):
        with pytest.raises(AttachmentConflict):
            h.attachments.invalidate(*key, expected_generation=invalid)
        with pytest.raises(AttachmentConflict):
            h.attachments.publish(
                *key, descriptor(), expected_generation=invalid
            )


def test_a_failed_transaction_writes_nothing(h):
    sandbox = h.running()
    key = (h.org, sandbox.id)
    with pytest.raises(RuntimeError, match="abandon"):
        with h.attachments.transaction() as handle:
            h.attachments.publish(
                *key, descriptor(), expected_generation=0, connection=handle
            )
            h.attachments.save_binding(
                "binding-a",
                (1, "e2b", "account-a", "d" * 64),
                connection=handle,
            )
            raise RuntimeError("abandon")
    with h.attachments.transaction() as handle:
        assert h.attachments.load(*key, connection=handle).generation == 0
        assert (
            h.attachments.load_binding("binding-a", connection=handle) is None
        )


def test_authority_is_the_tenant_scoped_sandbox_row(h):
    sandbox = h.running()
    with h.attachments.transaction() as handle:
        authority = h.attachments.load_authority(
            h.org, sandbox.id, connection=handle
        )
        assert (
            authority.organization_id,
            authority.sandbox_id,
            authority.backend,
            authority.status,
            authority.version,
            authority.provider_resource_id,
        ) == (
            h.org,
            sandbox.id,
            "e2b",
            "running",
            sandbox.version,
            "resource-a",
        )
        for org, sandbox_id in (
            (h.other_org, sandbox.id),
            (h.org, "sbx_missing"),
        ):
            with pytest.raises(AttachmentError, match="unavailable"):
                h.attachments.load_authority(org, sandbox_id, connection=handle)


def test_binding_versions_only_move_forward(h):
    first = (1, "e2b", "account-a", "a" * 64)

    def save(metadata, storage=None):
        storage = storage or h.attachments
        with storage.transaction() as handle:
            storage.save_binding("binding-a", metadata, connection=handle)

    def stored():
        with h.attachments.transaction() as handle:
            return h.attachments.load_binding("binding-a", connection=handle)

    assert stored() is None
    save(first)
    save(first, h.store().attachment_repository)
    assert stored() == (*first, "active")
    for altered in (
        (1, "e2b", "account-a", "b" * 64),
        (1, "e2b", "account-b", "a" * 64),
        (1, "modal", "account-a", "a" * 64),
    ):
        with pytest.raises(AttachmentError, match="newer version"):
            save(altered)
    newer = (3, "e2b", "account-b", "c" * 64)
    save(newer)
    with pytest.raises(AttachmentError, match="newer version"):
        save((2, "e2b", "account-a", "a" * 64))
    assert stored() == (*newer, "active")

    with h.attachments.transaction() as handle:
        h.attachments.revoke_binding("binding-a", connection=handle)
    assert stored() == (*newer, "revoked")
    # A revoked binding returns only with a newer version.
    with pytest.raises(AttachmentError, match="newer version"):
        save(newer)
    save((4, "e2b", "account-b", "c" * 64))
    assert stored()[4] == "active"


def test_revocation_by_one_instance_stops_every_instance(h):
    one, two = instance(h), instance(h)
    assert two.registry.resolve(h.org, descriptor()).id == "binding-a"
    one.registry.revoke("binding-a")
    with pytest.raises(AttachmentError, match="unavailable"):
        two.registry.resolve(h.org, descriptor())
    # A replacement is accepted from an instance that has the new version,
    # and an instance still on the old one stays shut out.
    three = instance(h, version=2)
    assert three.registry.resolve(h.org, descriptor(version=2)).version == 2
    with pytest.raises(AttachmentError, match="unavailable"):
        two.registry.resolve(h.org, descriptor())
    with pytest.raises(AttachmentError, match="newer version"):
        instance(h, version=1)


def created_with_attachment(h, service, resource="resource-a"):
    """Create a sandbox the way the service does, publishing in-transaction."""
    record, _ = service.records.claim_sandbox_creation(
        h.org,
        "e2b",
        {"timeout_secs": 60, "idle_timeout_secs": 60},
        timestamp=at(0),
    )
    runtime = SimpleNamespace(backend_name="e2b", provider_resource_id=resource)
    published = []

    def publish(handle):
        published.append(
            service.coordinator.publish_created(
                principal(h),
                record.id,
                runtime,
                "binding-a",
                expected_generation=0,
                connection=handle,
            )
        )

    service.records.complete_sandbox_creation(
        record.id,
        status="running",
        provider_resource_id=resource,
        timestamp=at(0),
        publish_attachment=publish,
    )
    return record.id, published[0]


def load(h, sandbox_id) -> AttachmentRecord:
    with h.attachments.transaction() as handle:
        return h.attachments.load(h.org, sandbox_id, connection=handle)


def test_another_instance_reconnects_from_the_published_descriptor(h):
    creator, other = instance(h), instance(h)
    sandbox_id, published = created_with_attachment(h, creator)
    assert published.descriptor == descriptor()
    assert load(h, sandbox_id) == published

    installed = []
    runtime = other.coordinator.resolve(
        principal(h),
        sandbox_id,
        install=lambda *args: installed.append(args),
    )
    assert other.adapter.reconnected == [descriptor()]
    assert runtime.provider_resource_id == "resource-a"
    assert installed[0][0] is runtime and installed[0][1] == published
    # Authority is read again on every use, and the handle is reused.
    assert other.coordinator.resolve(principal(h), sandbox_id) is runtime
    assert len(other.adapter.reconnected) == 1

    with pytest.raises(Exception, match="scope"):
        other.coordinator.resolve(
            Principal(h.org, h.key.id, frozenset({"sandboxes:read"})),
            sandbox_id,
        )
    with pytest.raises(AttachmentError):
        other.coordinator.resolve(
            Principal(h.other_org, "key", frozenset({"*"})), sandbox_id
        )


def test_a_failed_publication_rolls_back_the_creation(h):
    service = instance(h)
    record, _ = service.records.claim_sandbox_creation(h.org, "e2b", {})

    def publish(handle):
        h.attachments.publish(
            h.org,
            record.id,
            descriptor(),
            expected_generation=0,
            connection=handle,
        )
        raise AttachmentError("publication failed")

    with pytest.raises(AttachmentError, match="publication failed"):
        service.records.complete_sandbox_creation(
            record.id,
            status="running",
            provider_resource_id="resource-a",
            publish_attachment=publish,
        )
    current = h.records.get_sandbox_internal(record.id)
    assert (current.status, current.provider_resource_id) == ("creating", None)
    assert load(h, record.id).generation == 0


def _begin_termination(h, sandbox_id):
    h.records.begin_termination(h.org, sandbox_id, timestamp=at(1))


def _mark_destroyed(h, sandbox_id):
    h.records.mark_lifecycle(sandbox_id, "destroyed", at(1))


def _fail_termination(h, sandbox_id):
    h.records.fail_termination(sandbox_id, timestamp=at(1), error={})


def _claim_expired(h, sandbox_id):
    claimed = h.records.claim_expired_sandboxes(
        timestamp=at(100), owner="one", stale_before=at(10)
    )
    assert [record.id for record in claimed] == [sandbox_id]


def _claim_idle(h, sandbox_id):
    claimed = h.records.claim_idle_sandboxes(
        timestamp=at(100),
        owner="one",
        stale_before=at(10),
        default_idle_timeout_secs=None,
    )
    assert [record.id for record in claimed] == [sandbox_id]


@pytest.mark.parametrize(
    "stop",
    [
        _begin_termination,
        _mark_destroyed,
        _fail_termination,
        _claim_expired,
        _claim_idle,
    ],
)
def test_every_stopping_transition_invalidates_the_descriptor(h, stop):
    creator, other = instance(h), instance(h)
    sandbox_id, published = created_with_attachment(h, creator)
    runtime = other.coordinator.resolve(principal(h), sandbox_id)

    stop(h, sandbox_id)

    tombstone = load(h, sandbox_id)
    assert tombstone.descriptor is None
    assert tombstone.generation == published.generation + 1
    # Neither a fresh reconnect nor an instance's cached handle is usable.
    for service in (creator, other):
        with pytest.raises(AttachmentConflict, match="not attachable"):
            service.coordinator.resolve(principal(h), sandbox_id)
    assert other.adapter.reconnected == [descriptor()]
    assert runtime is not None


def test_a_failed_creation_invalidates_the_descriptor_row(h):
    record, _ = h.records.claim_sandbox_creation(h.org, "e2b", {})
    h.records.complete_sandbox_creation(
        record.id, status="failed", error={"code": "creation_failed"}
    )
    assert load(h, record.id) == AttachmentRecord(h.org, record.id, 1, 1, None)


def test_publication_needs_a_running_sandbox_with_the_same_identity(h):
    service = instance(h)
    sandbox = h.running("resource-a")
    wrong = SimpleNamespace(
        backend_name="e2b", provider_resource_id="resource-b"
    )
    with pytest.raises(AttachmentConflict, match="does not match"):
        service.coordinator.publish_created(
            principal(h), sandbox.id, wrong, "binding-a", expected_generation=0
        )
    _begin_termination(h, sandbox.id)
    right = SimpleNamespace(
        backend_name="e2b", provider_resource_id="resource-a"
    )
    with pytest.raises(AttachmentConflict, match="not attachable"):
        service.coordinator.publish_created(
            principal(h), sandbox.id, right, "binding-a", expected_generation=1
        )


def test_sqlite_repository_satisfies_the_storage_protocol():
    assert issubclass(AttachmentRepository, AttachmentStorage)
    for name, declared in records_suite._protocol_methods(
        AttachmentStorage
    ).items():
        records_suite._assert_implements(
            declared, getattr(AttachmentRepository, name), name
        )


def test_only_the_repository_touches_a_database_connection():
    """No SQL and no driver outside the storage implementations."""
    source = Path(service_module.__file__).read_text()
    assert "sqlite3" not in source
    assert ".execute(" not in source
    module = inspect.getsource(attachments_module)
    repository = inspect.getsource(AttachmentRepository)
    outside = module.replace(repository, "")
    assert "sqlite3." not in outside
    assert ".execute(" not in outside
    assert "cp_provider_bindings_v1" not in outside
