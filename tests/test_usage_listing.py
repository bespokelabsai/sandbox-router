"""Tests for cursor-based monotonic usage change listings."""

from __future__ import annotations

import base64
import json
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from bespokelabs.sandbox.authority.models import Principal
from bespokelabs.sandbox.common.usage import (
    MAX_CHANGE_SEQ,
    MAX_USAGE_LIMIT,
    decode_usage_cursor,
    encode_usage_cursor,
)
from bespokelabs.sandbox.jobs.api import (
    HostedJobConfiguration,
    install_job_routes,
)
from bespokelabs.sandbox.jobs.interfaces import JobRepository
from bespokelabs.sandbox.jobs.models import (
    ConfiguredJobBinding,
    JobBinding,
    ObservationConfidence,
)
from bespokelabs.sandbox.jobs.store import HostedJobRepository, hosted_job_hmac
from bespokelabs.sandbox.jobs.store_postgres import PostgresHostedJobRepository
from bespokelabs.sandbox.sandboxes.api import create_app
from bespokelabs.sandbox.sandboxes.interfaces import (
    SandboxRecordStore,
    SandboxStore,
)
from bespokelabs.sandbox.sandboxes.service import SandboxService
from bespokelabs.sandbox.sandboxes.store import SQLiteStore
from bespokelabs.sandbox.sandboxes.store_postgres import (
    PostgresSandboxRecordStore,
    PostgresStore,
)
from tests.test_sandbox_record_store import (
    _assert_implements,
    _protocol_methods,
)

T0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
_HMAC_SECRET = b"usage-listing-test-hmac-secret-32b!"
_EXPECTED_ITEM_KEYS = frozenset(
    {
        "id",
        "kind",
        "organization_id",
        "owner_ref",
        "approval_id",
        "labels",
        "backend",
        "region",
        "machine_shape",
        "task_count",
        "created_at",
        "started_at",
        "ended_at",
        "updated_at",
        "state",
        "final_state",
        "reason",
        "running_secs",
        "suspended_secs",
        "estimated_cost_usd",
        "version",
        "change_seq",
    }
)


def _at(seconds: float) -> str:
    return (T0 + timedelta(seconds=seconds)).isoformat()


def _binding() -> JobBinding:
    return JobBinding(
        id="bind-1",
        version=1,
        backend="batch",
        account="acct-1",
        region="us-central1",
    )


class _DummyAdapter:

    def submit(self, *args, **kwargs):
        raise NotImplementedError

    def observe(self, *args, **kwargs):
        raise NotImplementedError

    def cancel(self, *args, **kwargs):
        raise NotImplementedError


def _make_harness(tmp_path: Path):
    db_path = tmp_path / "usage.sqlite"
    store = SQLiteStore(db_path, key_pepper="usage-test-pepper")
    org_a = store.create_organization("Org A")["id"]
    org_b = store.create_organization("Org B")["id"]
    key_a_usage = store.issue_api_key(
        org_a, name="reader", scopes=("usage:read",)
    )
    key_a_no_usage = store.issue_api_key(
        org_a, name="other", scopes=("sandboxes:read", "jobs:read")
    )
    key_b_usage = store.issue_api_key(
        org_b, name="reader-b", scopes=("usage:read",)
    )
    binding = _binding()
    job_config = HostedJobConfiguration(
        bindings=(
            ConfiguredJobBinding(
                binding, frozenset({org_a, org_b}), _DummyAdapter
            ),
        ),
        submit_bindings={binding.id: binding.version},
        hmac_secret=_HMAC_SECRET,
        admit=lambda *_: True,
    )
    job_repo = HostedJobRepository(store.connect, hosted_job_hmac(_HMAC_SECRET))
    service = SandboxService(store=store)
    app = create_app(
        service,
        hosted_job_configuration=job_config,
        job_repository=job_repo,
    )
    client = TestClient(app)
    return {
        "path": db_path,
        "store": store,
        "job_repo": job_repo,
        "binding": binding,
        "org_a": org_a,
        "org_b": org_b,
        "key_a_usage": key_a_usage.secret,
        "key_a_no_usage": key_a_no_usage.secret,
        "key_b_usage": key_b_usage.secret,
        "client": client,
        "app": app,
        "job_config": job_config,
    }


def _auth(secret: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {secret}"}


def test_cursor_roundtrip_and_rejection():
    encoded = encode_usage_cursor(42, "sbx_abc123")
    assert decode_usage_cursor(encoded) == (42, "sbx_abc123")
    max_encoded = encode_usage_cursor(MAX_CHANGE_SEQ, "sbx_max")
    assert decode_usage_cursor(max_encoded) == (MAX_CHANGE_SEQ, "sbx_max")

    for bad in (
        "",
        "not-base64!!!",
        base64.urlsafe_b64encode(b"{}").decode().rstrip("="),
        base64.urlsafe_b64encode(b'{"seq":-1,"id":"a"}').decode().rstrip("="),
        base64.urlsafe_b64encode(
            f'{{"seq":{MAX_CHANGE_SEQ + 1},"id":"a"}}'.encode()
        )
        .decode()
        .rstrip("="),
        base64.urlsafe_b64encode(b'{"seq":true,"id":"a"}').decode().rstrip("="),
        base64.urlsafe_b64encode(b'{"seq":1.5,"id":"a"}').decode().rstrip("="),
        base64.urlsafe_b64encode(b'{"seq":1,"id":""}').decode().rstrip("="),
        base64.urlsafe_b64encode(b'{"seq":1,"id":"a","extra":2}')
        .decode()
        .rstrip("="),
        # Non-canonical spacing
        base64.urlsafe_b64encode(b'{"seq": 1, "id": "a"}').decode().rstrip("="),
        # Padded cursor
        encoded + "==",
    ):
        with pytest.raises(ValueError):
            decode_usage_cursor(bad)


def test_postgres_stores_match_protocol_signatures():
    for name, declared in _protocol_methods(SandboxRecordStore).items():
        _assert_implements(
            declared, getattr(PostgresSandboxRecordStore, name), name
        )
    for name, declared in _protocol_methods(SandboxStore).items():
        _assert_implements(declared, getattr(PostgresStore, name), name)
    for name, declared in _protocol_methods(JobRepository).items():
        _assert_implements(declared, getattr(HostedJobRepository, name), name)
        _assert_implements(
            declared, getattr(PostgresHostedJobRepository, name), name
        )


def test_sandbox_and_job_usage_fields_and_openapi(tmp_path):
    h = _make_harness(tmp_path)
    store: SQLiteStore = h["store"]
    job_repo: HostedJobRepository = h["job_repo"]
    org_a = h["org_a"]

    sbx, claimed = store.claim_sandbox_creation(
        org_a,
        "docker",
        {
            "cpu": 4,
            "memory_mb": 8192,
            "gpu": "L4",
            "gpu_count": 2,
            "region": "us-east-1",
        },
        timestamp=_at(0),
        labels={"env": "prod"},
    )
    assert claimed
    store.complete_sandbox_creation(
        sbx.id,
        status="running",
        provider_resource_id="prov-1",
        timestamp=_at(10),
    )
    store.record_lifecycle_cost(
        organization_id=org_a,
        sandbox_id=sbx.id,
        observation_id="obs-1",
        billable_seconds=Decimal("120.5"),
        estimated_cost_usd=Decimal("0.42"),
        provider_reported_cost_usd=None,
        customer_markup=Decimal("1"),
        currency="USD",
        pricing_source="bundled",
        timestamp=_at(130),
    )
    store.mark_lifecycle(sbx.id, "destroyed", _at(130.5), reason="user_request")

    resp = h["client"].get(
        "/v1/usage/sandboxes", headers=_auth(h["key_a_usage"])
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["has_more"] is False
    assert body["next_cursor"] is not None
    assert len(body["items"]) == 1
    item = body["items"][0]
    assert set(item.keys()) == _EXPECTED_ITEM_KEYS
    assert item["id"] == sbx.id
    assert item["kind"] == "sandbox"
    assert item["organization_id"] == org_a
    assert item["owner_ref"] is None
    assert item["approval_id"] is None
    assert item["labels"] == {"env": "prod"}
    assert item["backend"] == "docker"
    assert item["region"] == "us-east-1"
    assert item["machine_shape"] == {
        "cpu": 4.0,
        "memory_mb": 8192,
        "gpu": "L4",
        "gpu_count": 2,
    }
    assert item["task_count"] == 1
    assert item["state"] == "destroyed"
    assert item["final_state"] == "destroyed"
    assert item["reason"] == "user_request"
    assert item["running_secs"] == pytest.approx(120.5)
    assert item["suspended_secs"] == 0.0
    assert item["estimated_cost_usd"] == "0.42"
    assert item["change_seq"] >= 4

    # Job with multi-task terminal result
    job = job_repo.reserve(
        org_a, "k1", "fp1", h["binding"], "res-1", "marker-1"
    )
    assert job_repo.start_dispatch(job, now=100.0, duration=60.0)
    job = job_repo.get(org_a, job.id)
    claimed_job = job_repo.claim_observation(job, now=110.0, duration=30.0)
    assert claimed_job is not None
    # Lease-only claim must not bump change_seq.
    assert claimed_job.change_seq == job.change_seq
    assert job_repo.complete_observation(
        claimed_job,
        now=120.0,
        uid="uid-1",
        state="succeeded",
        result={
            "state": "succeeded",
            "exit_code": 0,
            "reason": None,
            "started_at": _at(100),
            "finished_at": _at(125),
            "tasks": {
                "count": 8,
                "succeeded": 8,
                "failed": 0,
                "other": 0,
                "failures": [],
                "truncated": False,
            },
        },
        confidence=ObservationConfidence.VERIFIED,
    )
    jresp = h["client"].get("/v1/usage/jobs", headers=_auth(h["key_a_usage"]))
    assert jresp.status_code == 200
    jbody = jresp.json()
    assert jbody["has_more"] is False
    assert len(jbody["items"]) == 1
    jitem = jbody["items"][0]
    assert set(jitem.keys()) == _EXPECTED_ITEM_KEYS
    assert jitem["id"] == job.id
    assert jitem["kind"] == "job"
    assert jitem["region"] == "us-central1"
    assert jitem["task_count"] == 8
    assert jitem["state"] == "succeeded"
    assert jitem["final_state"] == "succeeded"
    assert jitem["running_secs"] == pytest.approx(25.0)
    assert jitem["suspended_secs"] is None
    assert jitem["estimated_cost_usd"] is None
    assert jitem["change_seq"] > job.change_seq

    # OpenAPI schema check
    schema = h["app"].openapi()
    assert "/v1/usage/sandboxes" in schema["paths"]
    assert "/v1/usage/jobs" in schema["paths"]
    assert "UsageChangePage" in schema["components"]["schemas"]
    assert "UsageChangeItem" in schema["components"]["schemas"]


def test_pagination_validation_org_isolation_and_scopes(tmp_path):
    h = _make_harness(tmp_path)
    store: SQLiteStore = h["store"]
    job_repo: HostedJobRepository = h["job_repo"]
    client: TestClient = h["client"]

    # Empty listing starts with next_cursor=None
    for path in ("/v1/usage/sandboxes", "/v1/usage/jobs"):
        r = client.get(path, headers=_auth(h["key_a_usage"]))
        assert r.status_code == 200
        assert r.json() == {"items": [], "next_cursor": None, "has_more": False}

    # Populate 5 sandboxes and 5 jobs in org A, plus 2 in org B
    for i in range(5):
        store.claim_sandbox_creation(
            h["org_a"], "local", {"cpu": 1}, timestamp=_at(i)
        )
        job_repo.reserve(
            h["org_a"], f"ka-{i}", f"fpa-{i}", h["binding"], f"ra-{i}", "m"
        )
    for i in range(2):
        store.claim_sandbox_creation(
            h["org_b"], "local", {"cpu": 1}, timestamp=_at(i)
        )
        job_repo.reserve(
            h["org_b"], f"kb-{i}", f"fpb-{i}", h["binding"], f"rb-{i}", "m"
        )

    for path in ("/v1/usage/sandboxes", "/v1/usage/jobs"):
        seen = []
        cursor = None
        pages = 0
        while True:
            params = {"limit": 2}
            if cursor is not None:
                params["cursor"] = cursor
            r = client.get(path, params=params, headers=_auth(h["key_a_usage"]))
            assert r.status_code == 200
            data = r.json()
            pages += 1
            seen.extend(data["items"])
            cursor = data["next_cursor"]
            if not data["has_more"]:
                break
        assert pages == 3
        assert len(seen) == 5
        assert all(item["organization_id"] == h["org_a"] for item in seen)
        keys = [(item["change_seq"], item["id"]) for item in seen]
        assert keys == sorted(keys) and len(set(keys)) == 5

        # Org B only sees its own 2 items
        rb = client.get(path, headers=_auth(h["key_b_usage"]))
        assert rb.status_code == 200
        assert len(rb.json()["items"]) == 2
        assert all(
            item["organization_id"] == h["org_b"] for item in rb.json()["items"]
        )

        # Missing usage:read scope -> 403
        r_forbid = client.get(path, headers=_auth(h["key_a_no_usage"]))
        assert r_forbid.status_code == 403

        # Unauthenticated -> 401
        assert client.get(path).status_code == 401

        # Bounded limit & invalid cursor -> 422
        for bad_limit in (0, -1, MAX_USAGE_LIMIT + 1, "abc"):
            assert (
                client.get(
                    path,
                    params={"limit": bad_limit},
                    headers=_auth(h["key_a_usage"]),
                ).status_code
                == 422
            )
        assert (
            client.get(
                path,
                params={"cursor": "invalid!!!"},
                headers=_auth(h["key_a_usage"]),
            ).status_code
            == 422
        )

    # Extra query param on /v1/usage/jobs -> 422
    assert (
        client.get(
            "/v1/usage/jobs",
            params={"unknown": "1"},
            headers=_auth(h["key_a_usage"]),
        ).status_code
        == 422
    )


def test_per_resource_tokens_are_rejected(tmp_path):
    h = _make_harness(tmp_path)

    # 1. Principal with api_key_id starting with "tok:" on jobs app
    app_tok = FastAPI()
    install_job_routes(
        app_tok,
        None,
        h["job_config"],
        lambda _auth_hdr, _scope: Principal(
            organization_id=h["org_a"],
            api_key_id="tok:sbx_123",
            scopes=frozenset({"usage:read"}),
        ),
        repository=h["job_repo"],
    )
    assert TestClient(app_tok).get("/v1/usage/jobs").status_code == 403

    # 2. request.state.token_claims set via middleware on both endpoints
    app_claims = create_app(
        SandboxService(store=h["store"]),
        hosted_job_configuration=h["job_config"],
        job_repository=h["job_repo"],
    )

    @app_claims.middleware("http")
    async def inject_claims(request, call_next):
        request.state.token_claims = {"sub": "sbx_123"}
        return await call_next(request)

    c = TestClient(app_claims)
    assert (
        c.get(
            "/v1/usage/sandboxes", headers=_auth(h["key_a_usage"])
        ).status_code
        == 403
    )
    assert (
        c.get("/v1/usage/jobs", headers=_auth(h["key_a_usage"])).status_code
        == 403
    )


def test_concurrent_writers_and_polling_reader_sandboxes_and_jobs(tmp_path):
    h = _make_harness(tmp_path)
    store: SQLiteStore = h["store"]
    job_repo: HostedJobRepository = h["job_repo"]
    org_a = h["org_a"]
    binding = h["binding"]

    num_threads = 4
    items_per_thread = 15
    stop_event = threading.Event()
    expected_sbx_ids: set[str] = set()
    expected_job_ids: set[str] = set()
    id_lock = threading.Lock()

    def write_sandboxes(worker: int) -> None:
        for i in range(items_per_thread):
            rec, _ = store.claim_sandbox_creation(
                org_a, "local", {"cpu": 1}, timestamp=_at(worker * 100 + i)
            )
            with id_lock:
                expected_sbx_ids.add(rec.id)
            store.complete_sandbox_creation(
                rec.id, status="running", timestamp=_at(worker * 100 + i + 1)
            )
            if i % 2 == 0:
                store.mark_lifecycle(
                    rec.id, "destroyed", _at(worker * 100 + i + 2)
                )

    def write_jobs(worker: int) -> None:
        for i in range(items_per_thread):
            job = job_repo.reserve(
                org_a,
                f"k-{worker}-{i}",
                f"fp-{worker}-{i}",
                binding,
                f"res-{worker}-{i}",
                "marker",
            )
            with id_lock:
                expected_job_ids.add(job.id)
            assert job_repo.start_dispatch(
                job, now=float(worker * 100 + i), duration=60.0
            )
            if i % 2 == 0:
                job_repo.request_cancel(org_a, job.id)

    seen_sbx: list[tuple[int, str, str]] = []
    seen_jobs: list[tuple[int, str, str]] = []
    poll_errors: list[BaseException] = []

    def poll_sandboxes() -> None:
        try:
            cursor = None
            while True:
                items, cursor, has_more = store.list_sandbox_changes(
                    org_a, limit=7, cursor=cursor
                )
                for item in items:
                    seen_sbx.append((item.change_seq, item.id, item.status))
                if not has_more and stop_event.is_set():
                    # One final drain after writers finish
                    items, cursor, _ = store.list_sandbox_changes(
                        org_a, limit=500, cursor=cursor
                    )
                    for item in items:
                        seen_sbx.append((item.change_seq, item.id, item.status))
                    break
        except BaseException as exc:
            poll_errors.append(exc)

    def poll_jobs() -> None:
        try:
            cursor = None
            while True:
                items, cursor, has_more = job_repo.list_changes(
                    org_a, limit=7, cursor=cursor
                )
                for item in items:
                    seen_jobs.append(
                        (item.change_seq, item.id, item.phase.value)
                    )
                if not has_more and stop_event.is_set():
                    items, cursor, _ = job_repo.list_changes(
                        org_a, limit=500, cursor=cursor
                    )
                    for item in items:
                        seen_jobs.append(
                            (item.change_seq, item.id, item.phase.value)
                        )
                    break
        except BaseException as exc:
            poll_errors.append(exc)

    t_sbx = threading.Thread(target=poll_sandboxes)
    t_job = threading.Thread(target=poll_jobs)
    t_sbx.start()
    t_job.start()

    with ThreadPoolExecutor(max_workers=num_threads * 2) as pool:
        futs = [pool.submit(write_sandboxes, w) for w in range(num_threads)]
        futs += [pool.submit(write_jobs, w) for w in range(num_threads)]
        for fut in futs:
            fut.result(30)
    stop_event.set()
    t_sbx.join(30)
    t_job.join(30)
    if poll_errors:
        raise poll_errors[0]

    assert len(expected_sbx_ids) == num_threads * items_per_thread
    assert len(expected_job_ids) == num_threads * items_per_thread

    # Strictly monotonic (change_seq, id) and zero missed latest rows
    sbx_keys = [(seq, sid) for seq, sid, _ in seen_sbx]
    assert sbx_keys == sorted(sbx_keys)
    assert len(sbx_keys) == len(set(sbx_keys))
    latest_sbx = {}
    for seq, sid, _ in seen_sbx:
        latest_sbx[sid] = seq
    assert set(latest_sbx.keys()) == expected_sbx_ids
    for sid in expected_sbx_ids:
        assert latest_sbx[sid] == store.get_sandbox(org_a, sid).change_seq

    job_keys = [(seq, jid) for seq, jid, _ in seen_jobs]
    assert job_keys == sorted(job_keys)
    assert len(job_keys) == len(set(job_keys))
    latest_jobs = {}
    for seq, jid, _ in seen_jobs:
        latest_jobs[jid] = seq
    assert set(latest_jobs.keys()) == expected_job_ids
    for jid in expected_job_ids:
        assert latest_jobs[jid] == job_repo.get(org_a, jid).change_seq

    # Mutating a resource again surfaces it again at a higher change_seq
    cursor_sbx = (sbx_keys[-1][0], sbx_keys[-1][1])
    running_id = next(
        sid
        for sid in expected_sbx_ids
        if store.get_sandbox(org_a, sid).status == "running"
    )
    old_seq = store.get_sandbox(org_a, running_id).change_seq
    store.update_sandbox_network(org_a, running_id, {"mode": "none"})
    items, _, _ = store.list_sandbox_changes(org_a, cursor=cursor_sbx)
    assert [i.id for i in items] == [running_id]
    assert items[0].change_seq > old_seq


def test_migration_backfills_existing_rows_and_advances_sequence(tmp_path):
    h = _make_harness(tmp_path)
    path = h["path"]
    org_a = h["org_a"]
    s1, _ = h["store"].claim_sandbox_creation(
        org_a, "local", {}, timestamp=_at(0)
    )
    s2, _ = h["store"].claim_sandbox_creation(
        org_a, "local", {}, timestamp=_at(1)
    )
    j1 = h["job_repo"].reserve(org_a, "mk1", "mfp1", h["binding"], "mr1", "m")
    j2 = h["job_repo"].reserve(org_a, "mk2", "mfp2", h["binding"], "mr2", "m")

    # Simulate pre-v17 / pre-v6 tables
    with sqlite3.connect(path) as conn:
        conn.execute("DROP INDEX sandboxes_approval_idx")
        for col in (
            "create_approval_mode",
            "max_concurrent_jobs",
            "max_concurrent_job_gpus",
            "max_job_spend_hourly_usd",
            "max_job_spend_daily_usd",
        ):
            conn.execute(f"ALTER TABLE organization_policies DROP COLUMN {col}")
        conn.execute("DROP INDEX idx_sandboxes_org_change_seq")
        conn.execute("DROP TABLE sandbox_change_seq")
        conn.execute("ALTER TABLE sandboxes DROP COLUMN change_seq")
        conn.execute("ALTER TABLE sandboxes DROP COLUMN owner_ref")
        conn.execute("ALTER TABLE sandboxes DROP COLUMN approval_id")
        conn.execute("ALTER TABLE sandboxes DROP COLUMN suspended_at")
        conn.execute("ALTER TABLE sandboxes DROP COLUMN suspended_secs")
        conn.execute(
            "ALTER TABLE retention_policies DROP COLUMN snapshot_retention_days"
        )
        conn.execute("DELETE FROM schema_migrations WHERE version >= 17")

        conn.execute("DROP INDEX idx_hosted_jobs_org_change_seq")
        conn.execute("DROP TABLE hosted_job_change_seq")
        conn.execute("ALTER TABLE hosted_jobs DROP COLUMN change_seq")
        conn.execute("ALTER TABLE hosted_jobs DROP COLUMN updated_at")
        conn.execute(
            "DELETE FROM hosted_jobs_schema_migrations WHERE version = 6"
        )

    reopened_store = SQLiteStore(path, key_pepper="usage-test-pepper")
    reopened_jobs = HostedJobRepository(
        reopened_store.connect, hosted_job_hmac(_HMAC_SECRET)
    )
    sbx_items, _, _ = reopened_store.list_sandbox_changes(org_a)
    assert [i.id for i in sbx_items] == [s1.id, s2.id]
    assert 0 < sbx_items[0].change_seq < sbx_items[1].change_seq
    s3, _ = reopened_store.claim_sandbox_creation(
        org_a, "local", {}, timestamp=_at(2)
    )
    assert s3.change_seq > sbx_items[1].change_seq

    job_items, _, _ = reopened_jobs.list_changes(org_a)
    assert [i.id for i in job_items] == [j1.id, j2.id]
    assert 0 < job_items[0].change_seq < job_items[1].change_seq
    j3 = reopened_jobs.reserve(org_a, "mk3", "mfp3", h["binding"], "mr3", "m")
    assert j3.change_seq > job_items[1].change_seq


def test_sqlite_index_plan_and_10k_row_latency(tmp_path):
    h = _make_harness(tmp_path)
    path = h["path"]
    org_a = h["org_a"]
    binding_json = json.dumps(h["binding"].to_dict(), sort_keys=True)

    n = 10_000
    with sqlite3.connect(path) as conn:
        conn.executemany(
            """INSERT INTO sandboxes(
                id, organization_id, backend, status, config_json,
                created_at, change_seq
            ) VALUES (?, ?, 'local', 'destroyed', '{}', ?, ?)""",
            [(f"sbx_{i:06d}", org_a, _at(i), i + 1) for i in range(n)],
        )
        conn.execute("UPDATE sandbox_change_seq SET seq = ? WHERE id = 1", (n,))
        conn.executemany(
            """INSERT INTO hosted_jobs(
                id, organization_id, operation, key_digest, fingerprint,
                binding_json, backend, account, resource_name,
                ownership_marker, phase, created_at, change_seq
            ) VALUES (?, ?, 'submit', ?, ?, ?, 'batch', 'acct-1', ?, 'm', 'terminal', ?, ?)""",
            [
                (
                    f"hjob_{i:06d}",
                    org_a,
                    f"{i:064x}",
                    f"{i:064x}",
                    binding_json,
                    f"res-{i:06d}",
                    float(i),
                    i + 1,
                )
                for i in range(n)
            ],
        )
        conn.execute(
            "UPDATE hosted_job_change_seq SET seq = ? WHERE id = 1", (n,)
        )

        sbx_plan = "\n".join(
            row[3]
            for row in conn.execute(
                "EXPLAIN QUERY PLAN "
                "SELECT * FROM sandboxes "
                "WHERE organization_id = ? AND (change_seq, id) > (?, ?) "
                "ORDER BY change_seq ASC, id ASC LIMIT 101",
                (org_a, 5000, "sbx_004999"),
            ).fetchall()
        )
        job_plan = "\n".join(
            row[3]
            for row in conn.execute(
                "EXPLAIN QUERY PLAN "
                "SELECT * FROM hosted_jobs "
                "WHERE organization_id = ? AND (change_seq, id) > (?, ?) "
                "ORDER BY change_seq ASC, id ASC LIMIT 101",
                (org_a, 5000, "hjob_004999"),
            ).fetchall()
        )

    assert "USING INDEX idx_sandboxes_org_change_seq" in sbx_plan
    assert "SCAN" not in sbx_plan
    assert "TEMP B-TREE" not in sbx_plan

    assert "USING INDEX idx_hosted_jobs_org_change_seq" in job_plan
    assert "SCAN" not in job_plan
    assert "TEMP B-TREE" not in job_plan

    t0 = time.perf_counter()
    items, _, has_more = h["store"].list_sandbox_changes(
        org_a, limit=100, cursor=(9500, "sbx_009499")
    )
    sbx_ms = (time.perf_counter() - t0) * 1000.0
    assert len(items) == 100 and has_more is True

    t0 = time.perf_counter()
    jitems, _, jmore = h["job_repo"].list_changes(
        org_a, limit=100, cursor=(9500, "hjob_009499")
    )
    job_ms = (time.perf_counter() - t0) * 1000.0
    assert len(jitems) == 100 and jmore is True

    # Generous upper bound for CI; typically < 5 ms.
    assert sbx_ms < 250.0, f"sandbox 10k query took {sbx_ms:.2f} ms"
    assert job_ms < 250.0, f"job 10k query took {job_ms:.2f} ms"


def test_int64_overflow_cursor_returns_422_and_store_raises(tmp_path):
    h = _make_harness(tmp_path)
    overflow_cursor = (
        base64.urlsafe_b64encode(
            f'{{"seq":{MAX_CHANGE_SEQ + 1},"id":"sbx_1"}}'.encode()
        )
        .decode()
        .rstrip("=")
    )
    for path in ("/v1/usage/sandboxes", "/v1/usage/jobs"):
        r = h["client"].get(
            path,
            params={"cursor": overflow_cursor},
            headers=_auth(h["key_a_usage"]),
        )
        assert r.status_code == 422
    with pytest.raises(ValueError, match="Invalid pagination cursor"):
        h["store"].list_sandbox_changes(
            h["org_a"], cursor=(MAX_CHANGE_SEQ + 1, "sbx_1")
        )
    with pytest.raises(ValueError, match="Invalid pagination cursor"):
        h["job_repo"].list_changes(
            h["org_a"], cursor=(MAX_CHANGE_SEQ + 1, "hjob_1")
        )


def test_placement_gpu_fields_and_cost_updated_at_and_noop_cost(tmp_path):
    h = _make_harness(tmp_path)
    store: SQLiteStore = h["store"]
    org_a = h["org_a"]

    sbx, _ = store.claim_sandbox_creation(
        org_a,
        "local",
        {"cpu": 2, "gpu": "H100", "gpu_count": 4},
        timestamp=_at(0),
    )
    store.complete_sandbox_creation(sbx.id, status="running", timestamp=_at(5))
    store.record_lifecycle_cost(
        organization_id=org_a,
        sandbox_id=sbx.id,
        observation_id="obs-a",
        billable_seconds=Decimal("10"),
        estimated_cost_usd=Decimal("1.00"),
        provider_reported_cost_usd=None,
        customer_markup=Decimal("1"),
        currency="USD",
        pricing_source="bundled",
        timestamp=_at(500),
    )
    seq_after_cost = store.get_sandbox(org_a, sbx.id).change_seq
    # Identical cost values with a new observation_id must not bump change_seq.
    store.record_lifecycle_cost(
        organization_id=org_a,
        sandbox_id=sbx.id,
        observation_id="obs-b",
        billable_seconds=Decimal("10"),
        estimated_cost_usd=Decimal("1.00"),
        provider_reported_cost_usd=None,
        customer_markup=Decimal("1"),
        currency="USD",
        pricing_source="bundled",
        timestamp=_at(600),
    )
    assert store.get_sandbox(org_a, sbx.id).change_seq == seq_after_cost

    # Placement fallback when nested in config dict
    sbx_p, _ = store.claim_sandbox_creation(
        org_a,
        "local",
        {"placement": {"gpu_class": "A100", "gpu_count": 2}},
        timestamp=_at(1),
    )
    resp = h["client"].get(
        "/v1/usage/sandboxes", headers=_auth(h["key_a_usage"])
    )
    assert resp.status_code == 200
    by_id = {item["id"]: item for item in resp.json()["items"]}
    assert by_id[sbx.id]["machine_shape"]["gpu"] == "H100"
    assert by_id[sbx.id]["machine_shape"]["gpu_count"] == 4
    assert by_id[sbx.id]["updated_at"] == _at(500)
    assert by_id[sbx_p.id]["machine_shape"]["gpu"] == "A100"
    assert by_id[sbx_p.id]["machine_shape"]["gpu_count"] == 2

    # Placement passed to SandboxService.create_sandbox persists gpu/gpu_count
    from tests.test_control_plane import FakeFactory

    cp = SandboxService(
        store=store,
        allowed_backends={"local"},
        sandbox_factory=FakeFactory(),
    )
    root_key = store.issue_api_key(org_a, name="root-placement", scopes=("*",))
    root_principal = store.authenticate(root_key.secret)
    created = cp.create_sandbox(
        root_principal,
        "local",
        {"cpu": 2},
        placement={"gpu_class": "L40S", "gpu_count": 3},
    )
    assert created.config["gpu"] == "L40S"
    assert created.config["gpu_count"] == 3
    cp.close()


def test_job_updated_at_advances_on_cancel_not_lease_and_reads_are_audited(
    tmp_path,
):
    h = _make_harness(tmp_path)
    job_repo: HostedJobRepository = h["job_repo"]
    org_a = h["org_a"]

    # Reserved job cancelled before dispatch advances updated_at
    job = job_repo.reserve(
        org_a, "cancel-k", "fp-c", h["binding"], "res-c", "m"
    )
    assert job.updated_at is not None
    initial_updated = job.updated_at
    time.sleep(0.01)
    cancelled = job_repo.request_cancel(org_a, job.id)
    assert cancelled.updated_at is not None
    assert cancelled.updated_at > initial_updated
    assert cancelled.change_seq > job.change_seq

    # Lease-only claim/release does not advance updated_at or change_seq
    job2 = job_repo.reserve(
        org_a, "lease-k", "fp-l", h["binding"], "res-l", "m"
    )
    assert job_repo.start_dispatch(job2, now=100.0, duration=60.0)
    dispatched = job_repo.get(org_a, job2.id)
    claimed = job_repo.claim_observation(dispatched, now=110.0, duration=30.0)
    assert claimed is not None
    assert claimed.updated_at == dispatched.updated_at
    assert claimed.change_seq == dispatched.change_seq
    assert job_repo.release_observation(claimed)
    released = job_repo.get(org_a, job2.id)
    assert released.updated_at == dispatched.updated_at
    assert released.change_seq == dispatched.change_seq

    # Successful usage reads are audited
    assert (
        h["client"]
        .get("/v1/usage/sandboxes", headers=_auth(h["key_a_usage"]))
        .status_code
        == 200
    )
    assert (
        h["client"]
        .get("/v1/usage/jobs", headers=_auth(h["key_a_usage"]))
        .status_code
        == 200
    )
    audit_rows, _ = h["store"].list_audit(org_a, offset=0, limit=50)
    actions = {row["action"] for row in audit_rows}
    assert "usage.list_sandboxes" in actions
    assert "usage.list_jobs" in actions


def test_signed_token_rejected_with_403_when_token_verifier_configured(
    tmp_path,
):
    from datetime import timedelta as td

    from bespokelabs.sandbox.authority.tokens import (
        TokenVerifier,
        TrustedIssuerConfig,
    )

    try:
        import jwt
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
    except ImportError:
        pytest.skip("PyJWT/cryptography not installed")

    h = _make_harness(tmp_path)
    priv = ec.generate_private_key(ec.SECP256R1())
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    now = datetime.now(timezone.utc)
    token = jwt.encode(
        {
            "iss": "https://issuer.example.test",
            "aud": "sandbox-api",
            "sub": "user-1",
            "jti": "tok-123",
            "iat": int(now.timestamp()),
            "exp": int((now + td(minutes=5)).timestamp()),
        },
        priv,
        algorithm="ES256",
        headers={"kid": "k1"},
    )
    verifier = TokenVerifier(
        [
            TrustedIssuerConfig(
                issuer="https://issuer.example.test",
                audience="sandbox-api",
                algorithms=("ES256",),
                public_keys={"k1": pub_pem},
                organization_id=h["org_a"],
            )
        ]
    )
    app = create_app(
        SandboxService(store=h["store"]),
        hosted_job_configuration=h["job_config"],
        job_repository=h["job_repo"],
        token_verifier=verifier,
    )
    client = TestClient(app)
    for path in ("/v1/usage/sandboxes", "/v1/usage/jobs"):
        resp = client.get(path, headers={"Authorization": f"Bearer {token}"})
        assert resp.status_code == 403


def test_job_usage_listing_owner_approval_labels_shape_running_and_cost(
    tmp_path,
):
    from bespokelabs.sandbox.jobs.models import JobObservation
    from bespokelabs.sandbox.types import JobState, JobStatus

    h = _make_harness(tmp_path)
    job_repo: HostedJobRepository = h["job_repo"]
    org_a = h["org_a"]
    client: TestClient = h["client"]

    priced_binding = JobBinding(
        id="b_modal",
        version=1,
        backend="modal",
        account="acct-1",
        region="us-east-1",
    )
    # Reserve a job with approval metadata, labels, and machine shape.
    job = job_repo.reserve(
        org_a,
        "approved-job-k1",
        "fp-approved-1",
        priced_binding,
        "res-approved-1",
        "marker-approved-1",
        owner_ref="team-ml/user-42",
        approval_id="apr_999",
        labels={"env": "prod", "project": "train"},
        machine_shape={
            "cpu": 4.0,
            "memory_mb": 16384,
            "gpu": "L4",
            "gpu_count": 2,
        },
    )
    assert job.owner_ref == "team-ml/user-42"
    assert job.approval_id == "apr_999"
    assert dict(job.labels) == {"env": "prod", "project": "train"}
    assert dict(job.machine_shape) == {
        "cpu": 4.0,
        "memory_mb": 16384,
        "gpu": "L4",
        "gpu_count": 2,
    }
    assert job.started_at is None

    # Initial usage listing before running: owner/approval/labels/shape present,
    # started_at and running_secs still None.
    r0 = client.get("/v1/usage/jobs", headers=_auth(h["key_a_usage"]))
    assert r0.status_code == 200
    body0 = r0.json()
    assert len(body0["items"]) == 1
    item0 = body0["items"][0]
    assert item0["id"] == job.id
    assert item0["owner_ref"] == "team-ml/user-42"
    assert item0["approval_id"] == "apr_999"
    assert item0["labels"] == {"env": "prod", "project": "train"}
    assert item0["machine_shape"] == {
        "cpu": 4.0,
        "memory_mb": 16384,
        "gpu": "L4",
        "gpu_count": 2,
    }
    assert item0["started_at"] is None
    assert item0["ended_at"] is None
    assert item0["running_secs"] is None
    cursor_after_reserve = body0["next_cursor"]

    # Transition to dispatched, then observed running: started_at is set and
    # change_seq advances so the cursor consumer sees it again.
    now_ts = time.time()
    assert job_repo.start_dispatch(job, now=now_ts, duration=60.0)
    dispatched = job_repo.get(org_a, job.id)
    claimed = job_repo.claim_observation(dispatched, now=now_ts, duration=30.0)
    assert claimed is not None
    start_iso = datetime.fromtimestamp(
        now_ts - 10.0, tz=timezone.utc
    ).isoformat()
    assert job_repo.complete_observation(
        claimed,
        now=now_ts,
        uid="uid-approved-1",
        state="running",
        started_at=start_iso,
        confidence=ObservationConfidence.VERIFIED,
    )
    running_job = job_repo.get(org_a, job.id)
    assert running_job.started_at == start_iso
    assert running_job.change_seq > dispatched.change_seq

    # Cursor consumer sees the job again with started_at, growing running_secs,
    # and an estimated cost.
    r1 = client.get(
        "/v1/usage/jobs",
        params={"cursor": cursor_after_reserve},
        headers=_auth(h["key_a_usage"]),
    )
    assert r1.status_code == 200
    items1 = r1.json()["items"]
    assert len(items1) == 1
    item1 = items1[0]
    assert item1["started_at"] == start_iso
    assert item1["ended_at"] is None
    assert item1["state"] == "running"
    assert item1["final_state"] is None
    assert item1["running_secs"] is not None
    assert item1["running_secs"] >= 9.5
    assert item1["estimated_cost_usd"] is not None
    assert float(item1["estimated_cost_usd"]) > 0.0
    cursor_after_running = r1.json()["next_cursor"]

    # Second read a moment later shows growing running_secs.
    time.sleep(0.05)
    r2 = client.get("/v1/usage/jobs", headers=_auth(h["key_a_usage"]))
    assert r2.status_code == 200
    item2 = r2.json()["items"][0]
    assert item2["running_secs"] > item1["running_secs"]

    # Updating started_at to a refined provider timestamp bumps change_seq.
    claimed2 = job_repo.claim_observation(
        running_job, now=now_ts + 1.0, duration=30.0
    )
    assert claimed2 is not None
    refined_start = datetime.fromtimestamp(
        now_ts - 12.0, tz=timezone.utc
    ).isoformat()
    assert job_repo.complete_observation(
        claimed2,
        now=now_ts + 1.0,
        uid="uid-approved-1",
        state="running",
        started_at=refined_start,
        confidence=ObservationConfidence.VERIFIED,
    )
    r_refined = client.get(
        "/v1/usage/jobs",
        params={"cursor": cursor_after_running},
        headers=_auth(h["key_a_usage"]),
    )
    assert r_refined.status_code == 200
    assert len(r_refined.json()["items"]) == 1
    assert r_refined.json()["items"][0]["started_at"] == refined_start

    # Complete the job: ended_at and fixed running_secs are reported.
    running_job2 = job_repo.get(org_a, job.id)
    claimed3 = job_repo.claim_observation(
        running_job2, now=now_ts + 2.0, duration=30.0
    )
    assert claimed3 is not None
    end_iso = datetime.fromtimestamp(now_ts + 48.0, tz=timezone.utc).isoformat()
    assert job_repo.complete_observation(
        claimed3,
        now=now_ts + 2.0,
        uid="uid-approved-1",
        state="succeeded",
        result={
            "state": "succeeded",
            "exit_code": 0,
            "reason": None,
            "started_at": refined_start,
            "finished_at": end_iso,
        },
        confidence=ObservationConfidence.VERIFIED,
    )
    r_done = client.get("/v1/usage/jobs", headers=_auth(h["key_a_usage"]))
    assert r_done.status_code == 200
    done_item = r_done.json()["items"][0]
    assert done_item["started_at"] == refined_start
    assert done_item["ended_at"] == end_iso
    assert done_item["final_state"] == "succeeded"
    assert done_item["running_secs"] == pytest.approx(60.0)
    assert done_item["estimated_cost_usd"] is not None
    assert float(done_item["estimated_cost_usd"]) > 0.0

    # Also verify that _save() sets started_at when state transitions to running
    # even if status.started_at is omitted by the backend.
    job_no_ts = job_repo.reserve(
        org_a,
        "approved-job-k2",
        "fp-approved-2",
        h["binding"],
        "res-approved-2",
        "marker-approved-2",
    )
    assert job_repo.start_dispatch(job_no_ts, now=now_ts, duration=60.0)
    dispatched2 = job_repo.get(org_a, job_no_ts.id)
    claimed_no_ts = job_repo.claim_observation(
        dispatched2, now=now_ts, duration=30.0
    )
    assert claimed_no_ts is not None
    obs = JobObservation(
        status=JobStatus(
            job_id="res-approved-2",
            state=JobState.RUNNING,
        ),
        uid="uid-approved-2",
    )
    assert h["app"].state.hosted_jobs._save(claimed_no_ts, obs)
    saved_no_ts = job_repo.get(org_a, job_no_ts.id)
    assert saved_no_ts.started_at is not None


def test_job_usage_listing_via_http_submit_with_signed_approval(tmp_path):
    import hashlib
    from datetime import timedelta as td

    from bespokelabs.sandbox.authority.tokens import (
        TokenVerifier,
        TrustedIssuerConfig,
    )
    from bespokelabs.sandbox.jobs.models import (
        ConfiguredJobBinding,
        JobObservation,
    )
    from bespokelabs.sandbox.types import JobState, JobStatus

    try:
        import jwt
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
    except ImportError:
        pytest.skip("PyJWT/cryptography not installed")

    h = _make_harness(tmp_path)
    org_a = h["org_a"]
    priv = ec.generate_private_key(ec.SECP256R1())
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    verifier = TokenVerifier(
        [
            TrustedIssuerConfig(
                issuer="https://issuer.example.test",
                audience="sandbox-api",
                algorithms=("ES256",),
                public_keys={"k1": pub_pem},
                organization_id=org_a,
            )
        ]
    )
    submit_key_rec = h["store"].issue_api_key(
        org_a,
        name="submitter",
        scopes=("jobs:submit", "jobs:read", "usage:read"),
    )
    submit_key = submit_key_rec.secret
    h["store"].set_policy(
        org_a,
        actor_api_key_id=submit_key_rec.id,
        max_concurrent_sandboxes=None,
        hourly_spend_limit_usd=None,
        daily_spend_limit_usd=None,
        allowed_backends=None,
        allowed_gpu_types=None,
        max_sandbox_lifetime_secs=None,
        create_approval_mode="accepted",
        update_create_approval_mode=True,
    )
    modal_binding = JobBinding(
        id="b_http_modal",
        version=1,
        backend="modal",
        account="acct-1",
        region="us-east-1",
    )

    class _RunningAdapter:

        def resource_name(self, binding, token):
            return f"projects/p/locations/us-east-1/jobs/job-{token[:12]}"

        def validate(self, spec, binding):
            return None

        def place(self, record, spec):
            return None

        def submit(self, record, spec):
            return record.resource_name

        def observe(self, record):
            return JobObservation(
                status=JobStatus(
                    job_id=record.resource_name,
                    state=JobState.RUNNING,
                    started_at=datetime.now(timezone.utc) - td(seconds=5),
                ),
                uid="uid-http-1",
            )

        def cancel(self, record):
            return self.observe(record)

        def logs(self, record, tail=1000):
            return ""

    job_config = HostedJobConfiguration(
        hmac_secret=_HMAC_SECRET,
        bindings=(
            ConfiguredJobBinding(
                modal_binding,
                frozenset({org_a}),
                _RunningAdapter,
            ),
        ),
        submit_bindings={modal_binding.id: modal_binding.version},
        admit=lambda *_: True,
    )
    app = create_app(
        SandboxService(store=h["store"]),
        hosted_job_configuration=job_config,
        job_repository=h["job_repo"],
        token_verifier=verifier,
    )
    client = TestClient(app)

    payload = {
        "binding_id": modal_binding.id,
        "spec": {
            "command": ["echo", "hello"],
            "image": "ubuntu:22.04",
            "cpu": 2.0,
            "memory_mb": 4096,
            "gpu": "L4",
            "labels": {"caller": "yes"},
        },
    }
    raw_body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    now = datetime.now(timezone.utc)
    approval_jwt = jwt.encode(
        {
            "iss": "https://issuer.example.test",
            "aud": "sandbox-api",
            "sub": "owner-http-1",
            "jti": "apr_http_1",
            "iat": int(now.timestamp()),
            "exp": int((now + td(minutes=5)).timestamp()),
            "token_use": "create_approval",
            "resource_kind": "job",
            "org_id": org_a,
            "owner_ref": "owner-http-1",
            "request_sha256": hashlib.sha256(raw_body).hexdigest(),
            "labels": {"team": "infra"},
        },
        priv,
        algorithm="ES256",
        headers={"kid": "k1"},
    )
    submit_resp = client.post(
        "/v1/jobs",
        content=raw_body,
        headers={
            "Authorization": f"Bearer {submit_key}",
            "Content-Type": "application/json",
            "X-Create-Approval": approval_jwt,
        },
    )
    assert submit_resp.status_code == 202, submit_resp.text
    job_payload = submit_resp.json()

    usage_resp = client.get(
        "/v1/usage/jobs", headers={"Authorization": f"Bearer {submit_key}"}
    )
    assert usage_resp.status_code == 200
    items = usage_resp.json()["items"]
    assert len(items) == 1
    item = items[0]
    assert item["id"] == job_payload["id"]
    assert item["owner_ref"] == job_payload["owner_ref"] == "owner-http-1"
    assert item["approval_id"] == job_payload["approval_id"] == "apr_http_1"
    assert (
        item["labels"]
        == job_payload["labels"]
        == {
            "caller": "yes",
            "team": "infra",
        }
    )
    assert item["machine_shape"] == {
        "cpu": 2.0,
        "memory_mb": 4096,
        "gpu": "L4",
        "gpu_count": 1,
    }
    assert item["started_at"] is not None
    assert item["running_secs"] is not None
    assert item["running_secs"] >= 4.0
    assert item["estimated_cost_usd"] is not None
    assert float(item["estimated_cost_usd"]) > 0.0


def test_job_cost_entry_replaces_fallback_start_with_observed_durable_start(
    tmp_path,
):
    """Fallback start from an early read is replaced when durable started_at arrives."""
    import sqlite3
    from contextlib import contextmanager
    from datetime import datetime, timezone
    from types import SimpleNamespace

    from bespokelabs.sandbox.common.cost_tracking import (
        CostRecordStore,
        job_cost_entry,
    )

    db_path = tmp_path / "cost_fallback.db"

    @contextmanager
    def _connect():
        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    for cost_store in (
        CostRecordStore(sqlite_connect=_connect),
        CostRecordStore(),
    ):
        t_created = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
        t_fallback_read = datetime(2026, 6, 1, 12, 5, 0, tzinfo=timezone.utc)
        t_observe = datetime(2026, 6, 1, 12, 6, 0, tzinfo=timezone.utc)

        legacy_running = SimpleNamespace(
            id="hjob_legacy_1",
            organization_id="org_1",
            phase="running",
            state="running",
            created_at=t_created.timestamp(),
            updated_at=t_fallback_read.timestamp(),
            started_at=None,
            terminal_result=None,
            machine_shape={"cpu": 2.0, "memory_mb": 4096},
            hourly_rate_usd=None,
            binding=SimpleNamespace(backend="modal"),
            labels={"env": "test"},
        )
        # First read before observation persists the fallback started_at.
        first = job_cost_entry(
            legacy_running,
            store=cost_store,
            now=t_fallback_read,
        )
        assert first["started_at"] == "2026-06-01T12:05:00Z"
        assert first["cost"]["duration_seconds"] == pytest.approx(0.0)

        # Observation later populates durable record.started_at (earlier than fallback).
        legacy_running.started_at = "2026-06-01T12:01:00Z"
        legacy_running.updated_at = t_observe.timestamp()
        observed = job_cost_entry(
            legacy_running,
            store=cost_store,
            now=t_observe,
        )
        assert observed["started_at"] == "2026-06-01T12:01:00Z"
        assert observed["cost"]["duration_seconds"] == pytest.approx(300.0)
        assert observed["cost"]["cost_usd"] > 0.0

        # Subsequent read without started_at on the record preserves the durable start.
        legacy_running.started_at = None
        subsequent = job_cost_entry(
            legacy_running,
            store=cost_store,
            now=t_observe,
        )
        assert subsequent["started_at"] == "2026-06-01T12:01:00Z"
        assert subsequent["cost"]["duration_seconds"] == pytest.approx(300.0)
