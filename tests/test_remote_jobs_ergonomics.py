"""Offline tests for PDK-450 remote-job discovery, pinned replay, streaming, and waiting."""

from __future__ import annotations

import http.server
import json
import socket
import sqlite3
import threading
import time
from dataclasses import replace

import pytest

from bespokelabs.sandbox.authority.errors import (
    AuthorizationError,
    ConflictError,
    ControlPlaneError,
)
from bespokelabs.sandbox.authority.models import Principal
from bespokelabs.sandbox.jobs.models import (
    ConfiguredJobBinding,
    JobPhase,
    ObservationConfidence,
    OwnershipConflict,
    ProviderMissing,
)
from bespokelabs.sandbox.jobs.service import HostedJobService
from bespokelabs.sandbox.remote_jobs import (
    RemoteJobClient,
    RemoteJobError,
    RemoteJobList,
)
from bespokelabs.sandbox.types import JobSpec, JobState
from tests.test_hosted_job_api import HTTPHarness
from tests.test_hosted_jobs import Harness


@pytest.fixture
def h(tmp_path):
    return Harness(tmp_path / "authority.sqlite")


@pytest.fixture
def http_h(tmp_path):
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    return HTTPHarness(tmp_path / "authority.sqlite")


@pytest.fixture
def live_http(tmp_path):
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    uvicorn = pytest.importorskip("uvicorn")
    harness = HTTPHarness(tmp_path / "authority.sqlite")
    ready = threading.Event()

    class Server(uvicorn.Server):

        async def startup(self, sockets=None):
            await super().startup(sockets=sockets)
            ready.set()

    server = Server(
        uvicorn.Config(
            harness.client.app,
            host="127.0.0.1",
            port=0,
            log_level="critical",
            access_log=False,
            ws="none",
        )
    )
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        origin = f"http://127.0.0.1:{listener.getsockname()[1]}"
        worker = threading.Thread(
            target=server.run, kwargs={"sockets": [listener]}, daemon=True
        )
        worker.start()
        try:
            assert ready.wait(5), "Local HTTP server did not start"
            client = RemoteJobClient(
                origin, harness.key.secret, trust_env=False
            )
            yield harness, client, origin
        finally:
            server.should_exit = True
            worker.join(5)
            assert not worker.is_alive(), "Local HTTP server did not stop"
            harness.client.close()


# ---------------------------------------------------------------------------
# 1. Listing / Discovery
# ---------------------------------------------------------------------------


def test_repository_and_service_list_pagination_filters_and_isolation(h):
    first = h.submit(key="list-1")
    second = h.submit(key="list-2")
    third = h.submit(key="list-3")
    h.finish(second)
    h.service.get(h.principal, second.id)

    other_job = h.submit(principal=h.other, key="list-other")

    with sqlite3.connect(h.path) as conn:
        conn.execute(
            "UPDATE hosted_jobs SET created_at=100.0 WHERE id=?", (first.id,)
        )
        conn.execute(
            "UPDATE hosted_jobs SET created_at=200.0 WHERE id=?", (second.id,)
        )
        conn.execute(
            "UPDATE hosted_jobs SET created_at=300.0 WHERE id=?", (third.id,)
        )

    # Service list performs zero provider RPCs.
    reads_before = h.backend.reads
    page1, next1 = h.service.list(h.principal, limit=2)
    assert h.backend.reads == reads_before
    assert [r.id for r in page1] == [third.id, second.id]
    assert next1 == (200.0, second.id)

    # Inserting a newer job between pages does not shift or duplicate page 2.
    newest = h.submit(key="list-newest")
    with sqlite3.connect(h.path) as conn:
        conn.execute(
            "UPDATE hosted_jobs SET created_at=400.0 WHERE id=?", (newest.id,)
        )
    reads_after_insert = h.backend.reads
    page2, next2 = h.service.list(h.principal, limit=2, cursor=next1)
    assert [r.id for r in page2] == [first.id]
    assert next2 is None
    assert h.backend.reads == reads_after_insert

    # Filters
    term, term_next = h.service.list(h.principal, phase=JobPhase.TERMINAL)
    assert [r.id for r in term] == [second.id] and term_next is None
    running, _ = h.service.list(h.principal, state="running")
    assert {r.id for r in running} == {first.id, third.id, newest.id}
    by_backend, _ = h.service.list(h.principal, backend="gcp_batch")
    assert len(by_backend) == 4
    none_backend, none_next = h.service.list(h.principal, backend="other")
    assert none_backend == [] and none_next is None

    # Tenant isolation
    other_items, _ = h.service.list(h.other)
    assert [r.id for r in other_items] == [other_job.id]

    # Authorization: requires jobs:read
    submit_only = Principal(h.org, "k-sub", frozenset({"jobs:submit"}))
    with pytest.raises(AuthorizationError):
        h.service.list(submit_only)

    # Oversized integer cursor is rejected as ValueError (not OverflowError).
    with pytest.raises(ValueError):
        h.repository.list(h.org, cursor=(10**400, "hjob_overflow"))


def test_sqlite_created_at_migration_defaults_existing_rows(h):
    record = h.submit(key="pre-migration")
    with sqlite3.connect(h.path) as conn:
        conn.execute("DROP INDEX hosted_jobs_org_created")
        conn.execute("ALTER TABLE hosted_jobs DROP COLUMN created_at")
        conn.execute(
            "DELETE FROM hosted_jobs_schema_migrations WHERE version=5"
        )
    reopened = h.repo()
    items, next_offset = reopened.list(h.org)
    assert len(items) == 1
    assert items[0].id == record.id
    assert items[0].created_at == 0.0
    assert next_offset is None


def test_http_list_cursor_pagination_filters_and_find_backcompat(http_h):
    j1 = http_h.post(key="http-list-1").json()
    j2 = http_h.post(key="http-list-2").json()
    j3 = http_h.post(key="http-list-3").json()
    with http_h.store.connect() as conn:
        conn.execute(
            "UPDATE hosted_jobs SET created_at=10.0 WHERE id=?", (j1["id"],)
        )
        conn.execute(
            "UPDATE hosted_jobs SET created_at=20.0 WHERE id=?", (j2["id"],)
        )
        conn.execute(
            "UPDATE hosted_jobs SET created_at=30.0 WHERE id=?", (j3["id"],)
        )

    # Backward compatibility: GET /v1/jobs WITH Idempotency-Key still returns the single job.
    found = http_h.client.get(
        "/v1/jobs",
        headers={**http_h.headers, "Idempotency-Key": "http-list-2"},
    )
    assert found.status_code == 200
    assert found.json()["id"] == j2["id"]
    assert found.headers["cache-control"] == "no-store"

    # Malformed Idempotency-Key still returns 422.
    bad_key = http_h.client.get(
        "/v1/jobs",
        headers={**http_h.headers, "Idempotency-Key": ""},
    )
    assert bad_key.status_code == 422

    # Without Idempotency-Key: cursor-paginated listing, zero provider RPCs.
    reads_before = http_h.backend.reads
    p1 = http_h.client.get("/v1/jobs?limit=2", headers=http_h.headers)
    assert p1.status_code == 200
    assert p1.headers["cache-control"] == "no-store"
    body1 = p1.json()
    assert http_h.backend.reads == reads_before
    assert [item["id"] for item in body1["items"]] == [j3["id"], j2["id"]]
    assert isinstance(body1["next_cursor"], str) and body1["next_cursor"]

    # Insert a newer job ahead of page 1 before fetching page 2: no duplicates.
    j4 = http_h.post(key="http-list-4").json()
    with http_h.store.connect() as conn:
        conn.execute(
            "UPDATE hosted_jobs SET created_at=40.0 WHERE id=?", (j4["id"],)
        )
    reads_after_insert = http_h.backend.reads
    p2 = http_h.client.get(
        f"/v1/jobs?limit=2&cursor={body1['next_cursor']}",
        headers=http_h.headers,
    )
    assert p2.status_code == 200
    body2 = p2.json()
    assert [item["id"] for item in body2["items"]] == [j1["id"]]
    assert body2["next_cursor"] is None
    assert http_h.backend.reads == reads_after_insert

    # Tenant isolation on HTTP list.
    other_list = http_h.client.get(
        "/v1/jobs",
        headers={"Authorization": f"Bearer {http_h.other_key.secret}"},
    )
    assert other_list.status_code == 200
    assert other_list.json() == {"items": [], "next_cursor": None}

    # Invalid cursors and query params return 422 cleanly.
    for bad_query in (
        "cursor=not-valid-base64!!!",
        "cursor=e30",  # valid base64url for "{}" missing key "o"
        "cursor=eyJvIjotMX0",  # negative offset
        "limit=0",
        "limit=201",
        "limit=abc",
        "phase=unknown",
        "state=bogus",
        "unknown_param=1",
    ):
        resp = http_h.client.get(
            f"/v1/jobs?{bad_query}", headers=http_h.headers
        )
        assert resp.status_code == 422, (bad_query, resp.text)


def test_remote_job_client_list_over_loopback(live_http):
    harness, client, _ = live_http
    j1 = client.submit(
        JobSpec("true"), binding_id="batch", idempotency_key="cli-list-1"
    )
    j2 = client.submit(
        JobSpec("true"), binding_id="batch", idempotency_key="cli-list-2"
    )
    j3 = client.submit(
        JobSpec("true"), binding_id="batch", idempotency_key="cli-list-3"
    )
    # Non-matching state (succeeded) and non-matching backend (other_backend).
    j_done = client.submit(
        JobSpec("true"), binding_id="batch", idempotency_key="cli-list-done"
    )
    j_other_backend = client.submit(
        JobSpec("true"),
        binding_id="batch",
        idempotency_key="cli-list-other-backend",
    )
    with harness.store.connect() as conn:
        conn.execute(
            "UPDATE hosted_jobs SET created_at=10.0 WHERE id=?", (j1.id,)
        )
        conn.execute(
            "UPDATE hosted_jobs SET created_at=20.0 WHERE id=?", (j2.id,)
        )
        conn.execute(
            "UPDATE hosted_jobs SET created_at=30.0 WHERE id=?", (j3.id,)
        )
        conn.execute(
            "UPDATE hosted_jobs SET created_at=25.0, phase='terminal', "
            "state='succeeded' WHERE id=?",
            (j_done.id,),
        )
        conn.execute(
            "UPDATE hosted_jobs SET created_at=35.0, backend='other_backend' "
            "WHERE id=?",
            (j_other_backend.id,),
        )

    page1 = client.list(limit=2, backend="gcp_batch", state=JobState.RUNNING)
    assert isinstance(page1, RemoteJobList)
    assert [item.id for item in page1.items] == [j3.id, j2.id]
    assert page1.next_cursor is not None

    page2 = client.list(
        limit=2,
        backend="gcp_batch",
        cursor=page1.next_cursor,
        state=JobState.RUNNING,
    )
    assert [item.id for item in page2.items] == [j1.id]
    assert page2.next_cursor is None

    # Confirm non-matching jobs are reachable under their own filters.
    done_page = client.list(backend="gcp_batch", state=JobState.SUCCEEDED)
    assert [item.id for item in done_page.items] == [j_done.id]
    other_page = client.list(backend="other_backend")
    assert [item.id for item in other_page.items] == [j_other_backend.id]

    with pytest.raises(ValueError):
        client.list(limit=0)
    with pytest.raises(ValueError):
        client.list(limit=201)
    with pytest.raises(ValueError):
        client.list(phase="invalid")


# ---------------------------------------------------------------------------
# 2. Version-Pinned Submission Replay
# ---------------------------------------------------------------------------


def test_version_pinned_replay_and_retired_new_submit_rejection(http_h):
    # Submit a job on v1.
    spec = {"command": "printf pinned"}
    first = http_h.post(
        key="pinned-op", body={"binding_id": "batch", "spec": spec}
    )
    assert first.status_code == 202
    job_v1 = first.json()
    assert http_h.backend.submits == 1

    # Rotate submit_bindings to v2 while retaining v1 in bindings (restricted to primary org).
    v1_cfg = replace(http_h.configured(), organizations=frozenset({http_h.org}))
    v2_binding = replace(http_h.binding, version=2)
    v2_cfg = http_h.configured(v2_binding)
    rotated = http_h.restart(
        http_h.config(bindings=(v1_cfg, v2_cfg), submit_bindings={"batch": 2})
    )

    # 1. Replaying existing v1 job with binding_version=1 succeeds (202, same ID, no new dispatch).
    replayed = http_h.post(
        key="pinned-op",
        client=rotated,
        body={"binding_id": "batch", "binding_version": 1, "spec": spec},
    )
    assert replayed.status_code == 202
    assert replayed.json()["id"] == job_v1["id"]
    assert http_h.backend.submits == 1

    # 2. Replaying existing v1 job with binding_version=1 and DIFFERENT spec returns 409.
    conflict_spec = http_h.post(
        key="pinned-op",
        client=rotated,
        body={
            "binding_id": "batch",
            "binding_version": 1,
            "spec": {"command": "printf changed"},
        },
    )
    assert conflict_spec.status_code == 409

    # 3. Brand-new submission on retired v1 is rejected with 422 and never reserves/dispatches.
    retired_new = http_h.post(
        key="brand-new-on-v1",
        client=rotated,
        body={"binding_id": "batch", "binding_version": 1, "spec": spec},
    )
    assert retired_new.status_code == 422
    assert http_h.backend.submits == 1

    # 4. Brand-new submission on active v2 with explicit binding_version=2 succeeds.
    active_v2 = http_h.post(
        key="new-on-v2",
        client=rotated,
        body={"binding_id": "batch", "binding_version": 2, "spec": spec},
    )
    assert active_v2.status_code == 202
    assert http_h.backend.submits == 2

    # 5. Replaying existing v2 job with binding_version=1 returns 409.
    wrong_ver = http_h.post(
        key="new-on-v2",
        client=rotated,
        body={"binding_id": "batch", "binding_version": 1, "spec": spec},
    )
    assert wrong_ver.status_code == 409

    # 6. Admission is still enforced on pinned replay.
    http_h.allowed = False
    denied = http_h.post(
        key="pinned-op",
        client=rotated,
        body={"binding_id": "batch", "binding_version": 1, "spec": spec},
    )
    assert denied.status_code == 403
    http_h.allowed = True

    # 7. Organization allowlist is enforced on retired version.
    other_org_replay = http_h.post(
        key="pinned-op",
        client=rotated,
        headers={"Authorization": f"Bearer {http_h.other_key.secret}"},
        body={"binding_id": "batch", "binding_version": 1, "spec": spec},
    )
    assert other_org_replay.status_code == 403

    # 8. Nonexistent binding_version returns 422.
    missing_ver = http_h.post(
        key="pinned-op",
        client=rotated,
        body={"binding_id": "batch", "binding_version": 99, "spec": spec},
    )
    assert missing_ver.status_code == 422


def test_remote_job_client_submit_binding_version_wire_compat(live_http):
    harness, client, _ = live_http
    # Without binding_version, request succeeds and omits key from JSON body.
    captured_bodies: list[dict] = []
    original_request = client._request

    def spy_request(method, path, model, **kwargs):
        if kwargs.get("body"):
            captured_bodies.append(json.loads(kwargs["body"]))
        return original_request(method, path, model, **kwargs)

    client._request = spy_request
    first = client.submit(
        JobSpec("true"), binding_id="batch", idempotency_key="wire-op"
    )
    assert "binding_version" not in captured_bodies[-1]

    # With explicit active binding_version=1, key is included and replays cleanly.
    second = client.submit(
        JobSpec("true"),
        binding_id="batch",
        idempotency_key="wire-op",
        binding_version=1,
    )
    assert captured_bodies[-1]["binding_version"] == 1
    assert second.id == first.id
    assert harness.backend.submits == 1

    with pytest.raises(ValueError):
        client.submit(
            JobSpec("true"),
            binding_id="batch",
            idempotency_key="bad-ver",
            binding_version=0,
        )


# ---------------------------------------------------------------------------
# 3. Streaming Logs
# ---------------------------------------------------------------------------


def test_service_stream_logs_adapter_fallback_and_caps(h):
    # Fallback chunking when adapter has no stream_logs method.
    record = h.submit(key="stream-fallback")
    chunks = list(h.service.stream_logs(h.principal, record.id, tail=100))
    assert "".join(chunks) == "runtime output\n"

    # Custom streaming adapter with max_bytes (including multibyte UTF-8) and max_duration_secs.
    now = [1000.0]

    class StreamingAdapter:

        def __init__(self, inner, emitted):
            self._inner = inner
            self._emitted = emitted
            self.calls = []

        def __getattr__(self, name):
            return getattr(self._inner, name)

        def stream_logs(self, rec, *, tail=None, follow=False):
            self.calls.append((rec.id, tail, follow))
            for item in self._emitted:
                if callable(item):
                    yield item()
                else:
                    yield item

    base_adapter = h.configured().adapter_factory()
    streaming = StreamingAdapter(base_adapter, ["hello ", "世界", " overflow"])
    binding = ConfiguredJobBinding(h.binding, (h.org,), lambda: streaming)
    svc = HostedJobService(h.repository, (binding,), clock=lambda: now[0])
    # "hello " is 6 bytes, "世界" is 6 bytes -> cap at 10 bytes clips cleanly.
    capped = list(
        svc.stream_logs(
            h.principal, record.id, tail=50, follow=True, max_bytes=10
        )
    )
    joined = "".join(capped)
    assert len(joined.encode("utf-8")) <= 10
    assert joined.startswith("hello ")
    assert streaming.calls == [(record.id, 50, True)]

    # Duration cap stops iteration once clock exceeds max_duration_secs.
    def advance_and_yield():
        now[0] += 5.0
        return "second\n"

    timed = StreamingAdapter(
        base_adapter, ["first\n", advance_and_yield, "never\n"]
    )
    timed_svc = HostedJobService(
        h.repository,
        (ConfiguredJobBinding(h.binding, (h.org,), lambda: timed),),
        clock=lambda: now[0],
    )
    out = list(
        timed_svc.stream_logs(h.principal, record.id, max_duration_secs=3.0)
    )
    assert out == ["first\n"]

    # Unverified uid raises ConflictError eagerly.
    h.backend.submit_error = RuntimeError("fail-submit")
    unverified = h.submit(key="stream-unverified")
    h.backend.submit_error = None
    with pytest.raises(ConflictError):
        h.service.stream_logs(h.principal, unverified.id)

    # ProviderMissing / OwnershipConflict mid-stream records error & raises ControlPlaneError.
    for exc_type, expected_conf in (
        (ProviderMissing, ObservationConfidence.MISSING),
        (OwnershipConflict, ObservationConfidence.OWNERSHIP_CONFLICT),
    ):
        r2 = h.submit(key=f"stream-err-{expected_conf.value}")

        def failing_stream(rec, *, tail=None, follow=False, exc=exc_type):
            yield "before\n"
            raise exc()

        err_adapter = StreamingAdapter(base_adapter, [])
        err_adapter.stream_logs = failing_stream
        err_svc = HostedJobService(
            h.repository,
            (
                ConfiguredJobBinding(
                    h.binding, (h.org,), lambda a=err_adapter: a
                ),
            ),
        )
        gen = err_svc.stream_logs(h.principal, r2.id)
        assert next(gen) == "before\n"
        with pytest.raises(ControlPlaneError):
            next(gen)
        stored = h.repository.get(h.org, r2.id)
        assert stored.confidence is expected_conf

    # Blocking follow=True stream exits promptly at max_duration_secs.
    unblock = threading.Event()
    try:

        def blocking_stream(rec, *, tail=None, follow=False):
            yield "before-block\n"
            unblock.wait(5.0)
            yield "after-block\n"

        blocking_adapter = StreamingAdapter(base_adapter, [])
        blocking_adapter.stream_logs = blocking_stream
        blocking_svc = HostedJobService(
            h.repository,
            (
                ConfiguredJobBinding(
                    h.binding, (h.org,), lambda: blocking_adapter
                ),
            ),
        )
        t0 = time.monotonic()
        blocking_out = list(
            blocking_svc.stream_logs(
                h.principal, record.id, follow=True, max_duration_secs=0.15
            )
        )
        elapsed = time.monotonic() - t0
        assert blocking_out == ["before-block\n"]
        assert elapsed < 2.0
    finally:
        unblock.set()

    # Cooperative adapter accepting stop_event wakes immediately when stream ends.
    stopped_cleanly = threading.Event()

    def cooperative_stream(rec, *, tail=None, follow=False, stop_event=None):
        yield "coop-1\n"
        assert stop_event is not None
        if stop_event.wait(5.0):
            stopped_cleanly.set()

    coop_adapter = StreamingAdapter(base_adapter, [])
    coop_adapter.stream_logs = cooperative_stream
    coop_svc = HostedJobService(
        h.repository,
        (ConfiguredJobBinding(h.binding, (h.org,), lambda: coop_adapter),),
    )
    coop_out = list(
        coop_svc.stream_logs(
            h.principal, record.id, follow=True, max_duration_secs=0.15
        )
    )
    assert coop_out == ["coop-1\n"]
    assert stopped_cleanly.wait(2.0)

    # Oversized 200 KiB chunk from a custom streaming adapter is split below STREAM_CHUNK_BYTES.
    huge_chunk = "x" * (200 * 1024)
    huge_adapter = StreamingAdapter(base_adapter, [huge_chunk])
    huge_svc = HostedJobService(
        h.repository,
        (ConfiguredJobBinding(h.binding, (h.org,), lambda: huge_adapter),),
    )
    huge_out = list(huge_svc.stream_logs(h.principal, record.id))
    assert "".join(huge_out) == huge_chunk
    assert len(huge_out) > 1
    assert all(
        len(json.dumps({"chunk": c}).encode("utf-8")) <= 16 * 1024
        for c in huge_out
    )

    # Fallback chunking bounds multibyte emoji by JSON-encoded SSE size.
    emoji_text = "\U0001f600" * 16384

    class EmojiLogsAdapter:

        def __init__(self, inner):
            self._inner = inner

        def __getattr__(self, name):
            return getattr(self._inner, name)

        def logs(self, rec, tail):
            return emoji_text

    emoji_svc = HostedJobService(
        h.repository,
        (
            ConfiguredJobBinding(
                h.binding, (h.org,), lambda: EmojiLogsAdapter(base_adapter)
            ),
        ),
    )
    emoji_chunks = list(emoji_svc.stream_logs(h.principal, record.id))
    assert "".join(emoji_chunks) == emoji_text
    assert len(emoji_chunks) > 1
    assert all(
        len(json.dumps({"chunk": c}).encode("utf-8")) <= 16 * 1024
        for c in emoji_chunks
    )


def test_http_and_client_stream_logs_sse_and_errors(live_http):
    harness, client, origin = live_http
    job = client.submit(
        JobSpec("true"), binding_id="batch", idempotency_key="sse-op"
    )
    chunks = list(client.stream_logs(job.id, tail=100, follow=False))
    assert "".join(chunks) == "runtime output\n"

    # Direct FastAPI TestClient check for SSE headers & event framing.
    resp = harness.client.get(
        f"/v1/jobs/{job.id}/logs/stream?tail=10&follow=true",
        headers=harness.headers,
    )
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/event-stream")
    assert resp.headers["cache-control"] == "no-store"
    assert 'data: {"chunk": "runtime output\\n"}' in resp.text
    assert "event: done" in resp.text

    # Invalid query params return 422.
    assert (
        harness.client.get(
            f"/v1/jobs/{job.id}/logs/stream?follow=maybe",
            headers=harness.headers,
        ).status_code
        == 422
    )
    assert (
        harness.client.get(
            f"/v1/jobs/{job.id}/logs/stream?tail=1001",
            headers=harness.headers,
        ).status_code
        == 422
    )

    # Error frame from SSE server raises RemoteJobError(code="stream_error").
    class ErrorSSEHandler(http.server.BaseHTTPRequestHandler):

        def do_GET(self):
            if self.path.startswith("/redirect"):
                self.send_response(302)
                self.send_header("Location", "/v1/jobs/j/logs/stream")
                self.end_headers()
                return
            if self.path.startswith("/empty-flood"):
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                # Many empty `data:` lines must still trip the frame byte limit.
                self.wfile.write(b"data:\n" * 50000)
                self.wfile.write(b"\n")
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            self.wfile.write(b'data: {"chunk": "part1\\n"}\n\n')
            self.wfile.write(
                b'event: error\ndata: {"error": "logs_unavailable"}\n\n'
            )

        def log_message(self, *args):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), ErrorSSEHandler)
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        err_client = RemoteJobClient(
            f"http://127.0.0.1:{port}", "synthetic-api-key", trust_env=False
        )
        gen = err_client.stream_logs("hjob_test")
        assert next(gen) == "part1\n"
        with pytest.raises(RemoteJobError) as caught:
            next(gen)
        assert caught.value.code == "stream_error"

        # Redirects are never followed (_NoRedirect).
        redir_client = RemoteJobClient(
            f"http://127.0.0.1:{port}/redirect",
            "synthetic-api-key",
            trust_env=False,
        )
        with pytest.raises(RemoteJobError) as caught:
            redir_client.stream_logs("hjob_test")
        assert caught.value.status_code == 302

        # Empty data: line flood trips the frame limit.
        flood_client = RemoteJobClient(
            f"http://127.0.0.1:{port}/empty-flood",
            "synthetic-api-key",
            trust_env=False,
        )
        with pytest.raises(RemoteJobError) as caught:
            list(flood_client.stream_logs("hjob_test"))
        assert caught.value.code == "invalid_response"
        assert "frame" in str(caught.value).lower()
        assert "limit" in str(caught.value).lower()
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# 4. Server-Side Waiting
# ---------------------------------------------------------------------------


def test_service_wait_completion_timeout_and_cap(h):
    now = [1000.0]
    sleeps: list[float] = []

    def fake_sleep(dt: float) -> None:
        sleeps.append(dt)
        now[0] += dt
        if len(sleeps) == 2:
            h.finish(record)

    svc = HostedJobService(
        h.repository,
        (h.configured(),),
        clock=lambda: now[0],
        sleep=fake_sleep,
    )
    record = h.submit(service=svc, key="wait-complete")
    done = svc.wait(
        h.principal, record.id, timeout_secs=10.0, poll_interval_secs=0.5
    )
    assert done.phase is JobPhase.TERMINAL
    assert sleeps == [0.5, 0.5]

    # Already-terminal job returns immediately with zero sleeps.
    sleeps.clear()
    already = svc.wait(
        h.principal, record.id, timeout_secs=10.0, poll_interval_secs=0.5
    )
    assert already.phase is JobPhase.TERMINAL and sleeps == []

    # Timeout caps at 60s and returns non-terminal snapshot cleanly.
    sleeps.clear()
    never_done = h.submit(service=svc, key="wait-timeout")
    timed_out = svc.wait(
        h.principal, never_done.id, timeout_secs=120.0, poll_interval_secs=25.0
    )
    assert timed_out.phase is JobPhase.ACTIVE
    assert sum(sleeps) == pytest.approx(60.0)


def test_http_and_client_wait_completion_and_timeout(live_http):
    harness, client, _ = live_http
    job = client.submit(
        JobSpec("true"), binding_id="batch", idempotency_key="wait-http-op"
    )

    # Timeout case: returns non-terminal status cleanly after short wait.
    still_active = client.wait(
        job.id,
        timeout_secs=0.2,
        poll_interval_secs=0.1,
        request_wait_secs=0.2,
    )
    assert still_active.phase == "active"

    # Completion case: finishes in background while client.wait is polling.
    def finish_soon():
        threading.Event().wait(0.15)
        provider = harness.backend.jobs[harness.row()["resource_name"]]
        provider.state = JobState.SUCCEEDED
        provider.exit_code = 0

    finisher = threading.Thread(target=finish_soon, daemon=True)
    finisher.start()
    completed = client.wait(
        job.id,
        timeout_secs=5.0,
        poll_interval_secs=0.1,
        request_wait_secs=1.0,
    )
    finisher.join(2)
    assert completed.phase == "terminal"
    assert (
        completed.result is not None and completed.result.state == "succeeded"
    )

    # Invalid wait query params return 422.
    for bad in (
        "timeout_secs=61",
        "timeout_secs=-1",
        "poll_interval_secs=0.01",
        "poll_interval_secs=11",
        "extra=1",
    ):
        resp = harness.client.get(
            f"/v1/jobs/{job.id}/wait?{bad}", headers=harness.headers
        )
        assert resp.status_code == 422, (bad, resp.text)
