"""One process, one PostgreSQL database: the sandboxes API and the jobs API.

Database tests need ``SANDBOX_TEST_POSTGRES_DSN`` and are skipped without it,
so the default run stays offline. Each test works in its own throwaway schema.
"""

from __future__ import annotations

import os
import random
from unittest import mock

import pytest

from bespokelabs.sandbox.control_plane import cli
from bespokelabs.sandbox.control_plane.interfaces import SandboxStore
from bespokelabs.sandbox.control_plane.store_postgres import PostgresStore
from tests import test_accounting_store as accounting_suite
from tests import test_sandbox_record_store as records_suite
from tests.test_accounting_store_postgres import (
    Harness as AccountingHarness,
)
from tests.test_accounting_store_postgres import _random_step
from tests.test_control_plane import FakeFactory
from tests.test_hosted_jobs_postgres import DSN_VARIABLE
from tests.test_job_app_postgres import PostgresAppHarness

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

from bespokelabs.sandbox.control_plane.app import (  # noqa: E402
    create_postgres_app,
)


def test_job_events_reach_the_audit_trail_with_a_ready_repository(tmp_path):
    """Whichever repository holds the jobs, their events are audited."""
    from bespokelabs.sandbox.control_plane.api import create_app
    from bespokelabs.sandbox.control_plane.service import ControlPlane
    from bespokelabs.sandbox.control_plane.store import SQLiteStore
    from bespokelabs.sandbox.jobs import api as jobs_api

    store = SQLiteStore(tmp_path / "audit.sqlite", key_pepper="pepper")
    control_plane = ControlPlane(
        store, allowed_backends={"local"}, resource_sampling_interval_secs=0
    )
    configuration, repository = mock.sentinel.configuration, mock.sentinel.repo
    with mock.patch.object(jobs_api, "install_job_routes") as install:
        create_app(
            control_plane,
            hosted_job_configuration=configuration,
            job_repository=repository,
        )
        create_app(control_plane, hosted_job_configuration=configuration)
    ready, default = install.call_args_list
    # A ready repository replaces the store, never the audit trail.
    assert ready.args[1] is None
    assert ready.kwargs["repository"] is repository
    assert ready.kwargs["audit"] == store.record_audit
    assert default.args[1] is store
    assert default.kwargs["audit"] == store.record_audit
    control_plane.close()


def _dsn() -> str:
    dsn = os.environ.get(DSN_VARIABLE)
    if not dsn:
        pytest.skip(f"{DSN_VARIABLE} is not set")
    return dsn


@pytest.fixture
def h():
    harness = PostgresAppHarness(_dsn(), "factory")
    yield harness
    harness.close()


def instance(h, **options):
    """Start one service instance on the harness's database."""
    return TestClient(
        create_postgres_app(
            h.connect,
            key_pepper=h.authority_pepper,
            hosted_job_configuration=h.configuration(),
            control_plane_options={
                "sandbox_factory": FakeFactory(),
                "allowed_backends": {"local"},
                "resource_sampling_interval_secs": 0,
                "supervision_interval_secs": 0,
            },
            admin_token="admin-token",
            **options,
        )
    )


def test_postgres_store_implements_the_whole_protocol():
    declared = records_suite._protocol_methods(SandboxStore)
    assert len(declared) >= 60
    for name, method in declared.items():
        records_suite._assert_implements(
            method, getattr(PostgresStore, name), name
        )


def test_one_process_serves_jobs_and_sandboxes_from_one_database(h):
    closed = []
    with instance(h, on_shutdown=lambda: closed.append(True)) as client:
        headers = h.bearer()
        # The key was issued by the authority store; the same tables serve
        # the sandboxes API and the jobs API.
        job = h.post(client=client)
        assert job.status_code == 202, job.text
        created = client.post(
            "/v1/sandboxes",
            json={"backend": "local", "labels": {"run": "1"}},
            headers={**headers, "Idempotency-Key": "launch"},
        )
        assert created.status_code == 201, created.text
        sandbox_id = created.json()["id"]
        executed = client.post(
            f"/v1/sandboxes/{sandbox_id}/execute",
            json={"code": "print(1)"},
            headers={**headers, "Idempotency-Key": "req-1"},
        )
        assert executed.status_code == 200, executed.text
        replayed = client.post(
            f"/v1/sandboxes/{sandbox_id}/execute",
            json={"code": "print(1)"},
            headers={**headers, "Idempotency-Key": "req-1"},
        )
        assert replayed.json() == executed.json()

        assert (
            client.get(f"/v1/jobs/{job.json()['id']}", headers=headers).json()[
                "id"
            ]
            == job.json()["id"]
        )
        detail = client.get(
            f"/v1/sandboxes/{sandbox_id}/detail", headers=headers
        ).json()
        assert [e["request_id"] for e in detail["executions"]] == ["req-1"]
        assert client.get("/v1/costs", headers=headers).status_code == 200
        exported = client.get("/v1/exports/usage.csv", headers=headers)
        assert exported.status_code == 200 and "req-1" in exported.text
        assert (
            client.get("/v1/policy-summary", headers=headers).json()["usage"][
                "active_sandboxes"
            ]
            == 1
        )
        actions = {
            item["action"]
            for item in client.get(
                "/v1/audit?limit=50", headers=headers
            ).json()["items"]
        }
        assert {"job.submit", "sandbox.create", "sandbox.execute"} <= actions
        # A new organization made through this app can use both APIs' keys.
        made = client.post(
            "/v1/organizations",
            json={"name": "Second tenant"},
            headers={"X-Control-Plane-Admin": "admin-token"},
        )
        assert made.status_code == 201, made.text
        other = {"Authorization": f"Bearer {made.json()['api_key']['secret']}"}
        assert client.get("/v1/sandboxes", headers=other).json() == []
        assert (
            client.get(
                f"/v1/jobs/{job.json()['id']}", headers=other
            ).status_code
            == 404
        )
    assert closed == [True]
    # One set of authority tables, whatever API wrote to them.
    assert h.rows(
        "SELECT count(*) FROM information_schema.tables WHERE table_schema=%s "
        "AND table_name IN ('organizations', 'api_keys', 'audit_log', "
        "'hosted_jobs', 'sandboxes')",
        (h.schema,),
    ) == [(5,)]


def test_a_second_instance_shares_records_but_not_live_handles(h):
    with instance(h) as first, instance(h) as second:
        headers = h.bearer()
        created = first.post(
            "/v1/sandboxes",
            json={"backend": "local"},
            headers={**headers, "Idempotency-Key": "launch"},
        ).json()
        url = f"/v1/sandboxes/{created['id']}"
        first.post(
            f"{url}/execute",
            json={"code": "print(1)"},
            headers={**headers, "Idempotency-Key": "req-1"},
        )

        # The other instance sees the record, replays a creation key and a
        # completed execution, and reads the same history.
        assert second.get(url, headers=headers).json()["id"] == created["id"]
        assert [
            s["id"] for s in second.get("/v1/sandboxes", headers=headers).json()
        ] == [created["id"]]
        again = second.post(
            "/v1/sandboxes",
            json={"backend": "local"},
            headers={**headers, "Idempotency-Key": "launch"},
        )
        assert again.json()["id"] == created["id"]
        replay = second.post(
            f"{url}/execute",
            json={"code": "print(1)"},
            headers={**headers, "Idempotency-Key": "req-1"},
        )
        assert (
            replay.status_code == 200 and replay.json()["request_id"] == "req-1"
        )
        # It holds no live handle for a backend without runtime attachment.
        fresh = second.post(
            f"{url}/execute",
            json={"code": "print(2)"},
            headers={**headers, "Idempotency-Key": "req-2"},
        )
        assert fresh.status_code == 409
        assert "unavailable" in fresh.json()["detail"]
        # The instance that created it still can.
        assert (
            first.post(
                f"{url}/execute",
                json={"code": "print(2)"},
                headers={**headers, "Idempotency-Key": "req-3"},
            ).status_code
            == 200
        )


def _without_ids(rows: list[dict], sandbox_id: str) -> list[dict]:
    return [
        {
            key: str(value).replace(sandbox_id, "<sandbox>")
            for key, value in row.items()
            if key != "id"
        }
        for row in rows
    ]


@pytest.mark.parametrize("seed", range(8))
def test_costs_exports_and_detail_match_sqlite(tmp_path, seed):
    """The read side agrees with SQLite after the same random history."""
    pg = AccountingHarness(_dsn(), "factory")
    try:
        sqlite = accounting_suite.Harness(tmp_path / "reference.sqlite")
        generator = random.Random(seed)
        sandboxes = {store: store.priced("3600") for store in (sqlite, pg)}
        for index in range(25):
            description, call = _random_step(generator, index)
            outcomes = {}
            for store in (sqlite, pg):
                try:
                    outcomes[store] = call(store, sandboxes[store])
                except Exception as exc:  # noqa: BLE001 - compared below
                    outcomes[store] = (type(exc).__name__, str(exc))
            # A call PostgreSQL rejects must be one SQLite rejects as well.
            assert outcomes[sqlite] == outcomes[pg], description
        # The history did something: cost was posted, so the views below
        # compare real rows rather than two empty stores.
        for store in (sqlite, pg):
            assert store.ledger(sandboxes[store].id)
            assert store.cost(sandboxes[store].id) is not None
        views = {}
        for store in (sqlite, pg):
            sandbox_id = sandboxes[store].id
            records = store.records
            detail = records.sandbox_detail(store.org, sandbox_id)
            views[store] = {
                "costs": {
                    group: [
                        (
                            summary.key.replace(sandbox_id, "<sandbox>"),
                            summary.runtime_seconds,
                            summary.provider_cost_usd,
                            summary.customer_cost_usd,
                        )
                        for summary in records.summarize_costs(
                            store.org, group_by=group
                        )
                    ]
                    for group in ("sandbox", "backend", "day")
                },
                "bounded": [
                    (s.runtime_seconds, s.customer_cost_usd)
                    for s in records.summarize_costs(
                        store.org,
                        start="2026-01-01T00:01:00Z",
                        end="2026-01-01T00:05:00Z",
                    )
                ],
                "exports": {
                    kind: (
                        records.export_rows(
                            store.org, kind=kind, offset=0, limit=500
                        )[0],
                        _without_ids(
                            records.export_rows(
                                store.org, kind=kind, offset=0, limit=500
                            )[1],
                            sandbox_id,
                        ),
                    )
                    for kind in ("usage", "costs")
                },
                "ledger": sorted(
                    tuple(sorted(row.items()))
                    for row in _without_ids(
                        records.export_rows(
                            store.org, kind="ledger", offset=0, limit=500
                        )[1],
                        sandbox_id,
                    )
                ),
                "detail": {
                    "cost": detail["cost"],
                    "attempts": [
                        {
                            key: str(value).replace(sandbox_id, "<sandbox>")
                            for key, value in attempt.items()
                        }
                        for attempt in detail["attempts"]
                    ],
                    "observations": sorted(
                        tuple(
                            sorted(
                                (k, str(v).replace(sandbox_id, "<sandbox>"))
                                for k, v in row.items()
                            )
                        )
                        for row in detail["provider_observations"]
                    ),
                },
            }
        assert views[sqlite] == views[pg]
        with pytest.raises(ValueError, match="unsupported export kind"):
            pg.records.export_rows(pg.org, kind="other", offset=0, limit=1)
        page, _, next_offset = pg.records.export_rows(
            pg.org, kind="ledger", offset=0, limit=1
        )
        assert page[0] == "id" and next_offset in (1, None)
    finally:
        pg.close()


def test_the_command_line_selects_postgresql_from_the_environment():
    dsn = _dsn()
    captured = {}

    class Pool:

        def __init__(self, url, open):  # noqa: A002 - the pool's own name
            captured["url"] = url

        def close(self):
            captured["closed"] = True

    environment = {
        "BESPOKE_API_KEY_PEPPER": "pepper",
        "BESPOKE_CONTROL_PLANE_ADMIN_TOKEN": "admin",
        "BESPOKE_ALLOWED_BACKENDS": "local",
        "BESPOKE_CONTROL_PLANE_DATABASE_URL": dsn,
        "BESPOKE_RESOURCE_SAMPLING_INTERVAL_SECS": "0",
    }

    def store(connections, *, key_pepper):
        captured["store"] = (type(connections).__name__, key_pepper)
        return mock.sentinel.store

    with (
        mock.patch.dict(os.environ, environment, clear=True),
        mock.patch("psycopg_pool.ConnectionPool", Pool),
        mock.patch(
            "bespokelabs.sandbox.control_plane.store_postgres.PostgresStore",
            store,
        ),
        mock.patch.object(cli, "ControlPlane") as control_plane,
        mock.patch(
            "bespokelabs.sandbox.control_plane.api.create_app"
        ) as create_app,
        mock.patch("uvicorn.run"),
    ):
        cli.main()
    assert captured["url"] == dsn
    assert captured["store"] == ("Pool", "pepper")
    assert control_plane.call_args.args == (mock.sentinel.store,)
    create_app.call_args.kwargs["on_shutdown"]()
    assert captured["closed"] is True
