"""Attachment storage on PostgreSQL: the SQLite expectations plus concurrency.

Database tests need ``SANDBOX_TEST_POSTGRES_DSN`` and are skipped without it,
so the default run stays offline. Each test works in its own throwaway schema.
"""

from __future__ import annotations

import inspect
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from bespokelabs.sandbox.control_plane.attachments import (
    AttachmentConflict,
    AttachmentError,
)
from bespokelabs.sandbox.control_plane.errors import ConflictError
from bespokelabs.sandbox.control_plane.interfaces import AttachmentStorage
from bespokelabs.sandbox.control_plane.store_postgres import (
    PostgresAttachmentRepository,
)
from tests import test_attachment_storage as sqlite_suite
from tests import test_sandbox_record_store as records_suite
from tests.test_attachment_storage import (
    created_with_attachment,
    descriptor,
    instance,
    load,
    principal,
)
from tests.test_sandbox_record_store import at
from tests.test_sandbox_record_store_postgres import (
    DSN_VARIABLE,
    RACERS,
    PostgresHarness,
)


class Harness(PostgresHarness, sqlite_suite.Harness):
    pass


def _harness(mode):
    import os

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
    assert len(_REUSED) >= 10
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


def test_postgres_repository_satisfies_the_storage_protocol():
    assert issubclass(PostgresAttachmentRepository, AttachmentStorage)
    for name, declared in records_suite._protocol_methods(
        AttachmentStorage
    ).items():
        records_suite._assert_implements(
            declared, getattr(PostgresAttachmentRepository, name), name
        )


def test_migrations_are_journaled_and_need_the_sandbox_records(pg):
    journal = "SELECT version FROM attachment_schema_migrations"
    assert pg.rows(journal) == [(1,)]
    pg.store()
    assert pg.rows(journal) == [(1,)]

    import psycopg

    with psycopg.connect(pg.dsn, autocommit=True) as connection:
        connection.execute(f"CREATE SCHEMA {pg.schema}_empty")
    try:
        repository = PostgresAttachmentRepository(
            lambda: psycopg.connect(
                pg.dsn, options=f"-c search_path={pg.schema}_empty"
            )
        )
        with pytest.raises(ValueError, match="sandbox record"):
            repository.initialize()
    finally:
        with psycopg.connect(pg.dsn, autocommit=True) as connection:
            connection.execute(f"DROP SCHEMA {pg.schema}_empty CASCADE")


def test_jobs_and_sandboxes_share_one_database(pg):
    """Every PostgreSQL store migrates into, and works in, the same schema."""
    from bespokelabs.sandbox.jobs.models import JobBinding
    from bespokelabs.sandbox.jobs.store import hosted_job_hmac
    from bespokelabs.sandbox.jobs.store_postgres import (
        PostgresHostedJobRepository,
    )

    jobs = PostgresHostedJobRepository(
        pg.connections, hosted_job_hmac(b"k" * 32)
    )
    journals = {
        name: pg.rows(f"SELECT count(*) FROM {name}")[0][0]
        for name in (
            "authority_schema_migrations",
            "hosted_jobs_schema_migrations",
            "sandbox_schema_migrations",
            "attachment_schema_migrations",
        )
    }
    assert all(journals.values()), journals
    tables = {
        row[0]
        for row in pg.rows(
            "SELECT table_name FROM information_schema.tables "
            "WHERE table_schema=%s",
            (pg.schema,),
        )
    }
    # One organizations/api_keys/audit_log set, used by jobs and sandboxes;
    # later migrations may add tables.
    assert tables >= set(journals) | {
        "organizations",
        "api_keys",
        "audit_log",
        "hosted_jobs",
        "sandboxes",
        "sandbox_creation_attempts",
        "orphan_cleanups",
        "cp_runtime_attachments_v1",
        "cp_provider_bindings_v1",
    }
    # Reopening every store in any order changes nothing.
    pg.store()
    pg.open_authority()
    PostgresHostedJobRepository(pg.connections, hosted_job_hmac(b"k" * 32))
    assert journals == {
        name: pg.rows(f"SELECT count(*) FROM {name}")[0][0] for name in journals
    }

    # The same organization and key own a job and a sandbox.
    job = jobs.reserve(
        pg.org,
        "submit-key",
        "f" * 64,
        JobBinding("batch", 1, "gcp_batch", "account", "project", "region"),
        "resource-1",
        "marker-1",
    )
    sandbox = pg.running()
    assert jobs.get(pg.org, job.id).organization_id == pg.org
    assert sandbox.organization_id == pg.org
    assert pg.authority.authenticate(pg.key.secret).organization_id == pg.org
    pg.authority.record_audit(
        pg.org, action="sandbox.create", outcome="success", created_at=at(0)
    )
    assert pg.rows("SELECT count(*) FROM audit_log") == [(1,)]


def test_a_handle_must_be_inside_a_transaction(pg):
    sandbox = pg.running()
    with pg.connect() as connection:
        connection.autocommit = True
        with connection.cursor() as cursor:
            with pytest.raises(AttachmentError, match="active transaction"):
                pg.attachments.publish(
                    pg.org,
                    sandbox.id,
                    descriptor(),
                    expected_generation=0,
                    connection=cursor,
                )
    assert load(pg, sandbox.id).generation == 0


def _race(count, call):
    barrier = threading.Barrier(count, timeout=10)

    def run(index):
        barrier.wait()
        try:
            return call(index)
        except (AttachmentError, ConflictError) as exc:
            return exc

    with ThreadPoolExecutor(max_workers=count) as executor:
        return list(executor.map(run, range(count), timeout=60))


def test_simultaneous_publications_at_one_generation_write_once(pg):
    sandbox = pg.running()
    stores = [pg.store().attachment_repository for _ in range(RACERS)]
    results = _race(
        RACERS,
        lambda index: stores[index].publish(
            pg.org,
            sandbox.id,
            descriptor(f"resource-{index}"),
            expected_generation=0,
        ),
    )
    winners = [r for r in results if not isinstance(r, Exception)]
    assert len(winners) == 1
    assert all(
        isinstance(r, AttachmentConflict)
        for r in results
        if r is not winners[0]
    )
    assert load(pg, sandbox.id) == winners[0]
    assert winners[0].generation == 1


def test_simultaneous_binding_versions_never_go_backwards(pg):
    stores = [pg.store().attachment_repository for _ in range(RACERS)]

    def save(index):
        version = index + 1
        with stores[index].transaction() as handle:
            stores[index].save_binding(
                "binding-race",
                (version, "e2b", "account-a", "a" * 64),
                connection=handle,
            )
        return version

    for _ in range(3):
        results = _race(RACERS, save)
        with pg.attachments.transaction() as handle:
            stored = pg.attachments.load_binding(
                "binding-race", connection=handle
            )
        # Whatever order they arrived in, the newest version is what stayed.
        assert stored[0] == RACERS
        assert RACERS in results


def _blocked_until_commit(pg, read, write) -> None:
    """Assert ``write`` cannot finish while a transaction that ``read`` is open."""
    # Sessions whose statement is blocked by the reading transaction itself.
    waiting = (
        "SELECT count(*) FROM pg_stat_activity "
        "WHERE %s = ANY(pg_blocking_pids(pid))"
    )
    with ThreadPoolExecutor(max_workers=1) as executor:
        with pg.attachments.transaction() as handle:
            read(handle)
            reader = (handle.connection.info.backend_pid,)
            pending = executor.submit(write)
            # The server itself reports the writer's statement as waiting on
            # a lock; a writer that was never blocked finishes instead.
            deadline = time.monotonic() + 10
            while not pg.rows(waiting, reader)[0][0]:
                assert not pending.done(), "the write was not blocked"
                assert time.monotonic() < deadline, "the write never started"
                time.sleep(0.02)
            assert not pending.done()
        pending.result(10)


def test_a_read_authority_holds_off_every_stop_until_the_transaction_ends(pg):
    sandbox = pg.running()
    other = pg.store()
    _blocked_until_commit(
        pg,
        lambda handle: pg.attachments.load_authority(
            pg.org, sandbox.id, connection=handle
        ),
        lambda: other.begin_termination(pg.org, sandbox.id, timestamp=at(1)),
    )
    assert pg.records.get_sandbox_internal(sandbox.id).status == "stopping"


def test_a_read_descriptor_holds_off_invalidation_and_publication(pg):
    sandbox = pg.running()
    other = pg.store().attachment_repository
    key = (pg.org, sandbox.id)
    _blocked_until_commit(
        pg,
        lambda handle: pg.attachments.load(*key, connection=handle),
        lambda: other.invalidate(*key),
    )
    _blocked_until_commit(
        pg,
        lambda handle: pg.attachments.load(*key, connection=handle),
        lambda: other.publish(*key, descriptor(), expected_generation=1),
    )
    assert load(pg, sandbox.id).generation == 2


def test_a_read_binding_holds_off_revocation(pg):
    service, other = instance(pg), pg.store().attachment_repository

    def revoke():
        with other.transaction() as handle:
            other.revoke_binding("binding-a", connection=handle)

    _blocked_until_commit(
        pg,
        lambda handle: service.registry.resolve(
            pg.org, descriptor(), connection=handle
        ),
        revoke,
    )
    with pytest.raises(AttachmentError):
        service.registry.resolve(pg.org, descriptor())


def _stop_while_reconnecting(pg, creator) -> None:
    sandbox_id, _ = created_with_attachment(pg, creator)
    services = [instance(pg) for _ in range(RACERS - 1)]
    installed = []

    def install(runtime, record, binding):
        # Runs inside the final authority transaction, which holds the
        # sandbox row: the sandbox cannot be stopping here.
        installed.append(pg.records.get_sandbox_internal(sandbox_id).status)

    def work(index):
        if index == RACERS - 1:
            pg.records.begin_termination(pg.org, sandbox_id, timestamp=at(1))
            return "stopped"
        return services[index].coordinator.resolve(
            principal(pg), sandbox_id, install=install
        )

    assert "stopped" in _race(RACERS, work)
    assert set(installed) <= {"running"}
    assert load(pg, sandbox_id).descriptor is None
    for service in services:
        with pytest.raises(AttachmentConflict):
            service.coordinator.resolve(principal(pg), sandbox_id)


def test_termination_racing_a_reconnect_never_installs_a_stopped_sandbox(pg):
    creator = instance(pg)
    for _ in range(5):
        _stop_while_reconnecting(pg, creator)
