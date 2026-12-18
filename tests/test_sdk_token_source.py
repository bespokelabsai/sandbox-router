"""Offline tests for caller-provided token sources and automatic refresh."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import logging
import threading
import urllib.error
from email.message import Message
from types import SimpleNamespace
from unittest import mock

import pytest

from bespokelabs.sandbox import (
    AsyncJobClient,
    AsyncRemoteSandboxClient,
    AsyncTokenSource,
    CreateApprovalRequest,
    ErrorCode,
    JobClient,
    JobSpec,
    RemoteJob,
    RemoteJobError,
    RemoteSandbox,
    RemoteSandboxClient,
    RemoteSandboxError,
    SandboxError,
    Token,
    TokenSource,
    TokenSourceError,
    remote_jobs,
)
from bespokelabs.sandbox.authority.scopes import ROUTE_ACTION_MAP
from bespokelabs.sandbox.token_source import (
    _TokenManager,
    extract_jwt_exp,
    resolve_job_route_auth,
    resolve_sandbox_route_auth,
)


def _fake_jwt(payload: dict) -> str:
    """Build an unsigned three-segment JWT-shaped string for offline tests."""
    header = {"alg": "EdDSA", "typ": "JWT", "kid": "k1"}
    segments = []
    for part in (header, payload):
        raw = json.dumps(part, separators=(",", ":")).encode("utf-8")
        segments.append(
            base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
        )
    segments.append("c2lnbmF0dXJl")
    return ".".join(segments)


def _http_error(
    status: int, body: dict | str | bytes, url: str = "https://example.test"
) -> urllib.error.HTTPError:
    if isinstance(body, dict):
        raw = json.dumps(body).encode("utf-8")
    elif isinstance(body, str):
        raw = body.encode("utf-8")
    else:
        raw = body
    headers = Message()
    headers["Content-Type"] = "application/json"
    return urllib.error.HTTPError(
        url, status, f"HTTP {status}", headers, io.BytesIO(raw)
    )


class _JsonResponse(io.BytesIO):

    def __init__(self, payload: object, status: int = 200) -> None:
        raw = (
            payload
            if isinstance(payload, bytes)
            else json.dumps(payload).encode("utf-8")
        )
        super().__init__(raw)
        self.status = status
        self.headers = Message()
        self.headers["Content-Type"] = "application/json"


class _SseResponse(io.BytesIO):

    def __init__(self, text: str, status: int = 200) -> None:
        super().__init__(text.encode("utf-8"))
        self.status = status
        self.headers = Message()
        self.headers["Content-Type"] = "text/event-stream; charset=utf-8"


def _job_status(job_id: str = "hjob_1", **extra: object) -> dict:
    return {
        "id": job_id,
        "backend": "gcp_batch",
        "phase": "active",
        "state": "running",
        "confidence": "verified",
        "cancel_requested": False,
        "error_code": None,
        "result": None,
        **extra,
    }


class _RecordingTokenSource:

    def __init__(self, *, approval_fn=None, resource_fn=None) -> None:
        self.approval_requests: list[CreateApprovalRequest] = []
        self.resource_requests: list[tuple[str, str, frozenset[str]]] = []
        self._approval_fn = approval_fn or (lambda req: "appr_default_tok")
        self._resource_fn = resource_fn or (
            lambda kind, rid, actions: _fake_jwt({"exp": 9_999_999_999})
        )

    def get_create_approval(
        self, request: CreateApprovalRequest
    ) -> str | Token:
        self.approval_requests.append(request)
        return self._approval_fn(request)

    def get_resource_token(
        self, resource_kind: str, resource_id: str, actions
    ) -> str | Token:
        action_set = frozenset(actions)
        self.resource_requests.append((resource_kind, resource_id, action_set))
        return self._resource_fn(resource_kind, resource_id, action_set)


def _patch_job_opener(monkeypatch, queued: list):
    calls: list[tuple[object, float]] = []

    def open_request(request, *, timeout):
        calls.append((request, timeout))
        item = queued.pop(0)
        if isinstance(item, Exception):
            raise item
        return item

    opener = SimpleNamespace(open=open_request)
    monkeypatch.setattr(
        remote_jobs.urllib.request, "build_opener", lambda *args: opener
    )
    return calls


# ---------------------------------------------------------------------------
# 1. Protocol conformance & Token / JWT helpers
# ---------------------------------------------------------------------------


def test_protocols_and_token_redaction() -> None:
    src = _RecordingTokenSource()
    assert isinstance(src, TokenSource)

    class _AsyncSource:

        async def get_create_approval(
            self, request: CreateApprovalRequest
        ) -> Token:
            return Token("async-appr-secret", expires_at=1234.5)

        async def get_resource_token(
            self, resource_kind: str, resource_id: str, actions
        ) -> str:
            return "async-res-secret"

    async_src = _AsyncSource()
    assert isinstance(async_src, AsyncTokenSource)

    async def _run() -> None:
        req = CreateApprovalRequest(
            "sandbox", "POST", "/v1/sandboxes", b"{}", {}
        )
        tok = await async_src.get_create_approval(req)
        assert tok.value == "async-appr-secret"
        assert "async-appr-secret" not in repr(tok)
        assert "async-appr-secret" not in str(tok)
        assert "[REDACTED]" in repr(tok)

    asyncio.run(_run())


def test_extract_jwt_exp_without_pyjwt() -> None:
    jwt_str = _fake_jwt({"exp": 1_800_000_000})
    assert extract_jwt_exp(jwt_str) == 1_800_000_000.0
    assert extract_jwt_exp(_fake_jwt({"exp": 10**400})) is None
    assert extract_jwt_exp("bsk_live_not.a.jwt") is None
    assert extract_jwt_exp("opaque-token") is None
    assert extract_jwt_exp("a.b.c") is None
    assert extract_jwt_exp(_fake_jwt({"sub": "u1"})) is None
    assert extract_jwt_exp(_fake_jwt({"exp": True})) is None


def test_route_action_map_parity() -> None:
    for (method, template), descriptor in ROUTE_ACTION_MAP.items():
        rel = template.removeprefix("/v1")
        if rel.startswith("/sandboxes"):
            concrete = rel.replace("{sandbox_id}", "sbx_42")
            resolved = resolve_sandbox_route_auth(method, concrete)
        elif rel.startswith("/jobs"):
            concrete = rel.replace("{job_id}", "hjob_42")
            resolved = resolve_job_route_auth(method, concrete)
        else:
            continue
        if descriptor.action is None:
            assert resolved is None, f"Expected None for {(method, template)}"
        else:
            assert (
                resolved is not None
            ), f"Missing mapping for {(method, template)}"
            kind, rid, actions = resolved
            assert kind == descriptor.resource_kind
            assert rid == ("sbx_42" if kind == "sandbox" else "hjob_42")
            assert actions == (descriptor.action,)


# ---------------------------------------------------------------------------
# 2. Constructor validation & plain api_key unchanged
# ---------------------------------------------------------------------------


def test_client_auth_validation() -> None:
    with pytest.raises(ValueError, match="Either api_key or token_source"):
        RemoteSandboxClient("https://sandbox.example")
    with pytest.raises(ValueError, match="api_key must not be empty"):
        RemoteSandboxClient("https://sandbox.example", "")
    with pytest.raises(ValueError, match="Either api_key or token_source"):
        JobClient("https://jobs.example.test")
    with pytest.raises(ValueError, match="api_key"):
        JobClient("https://jobs.example.test", "")
    with pytest.raises(ValueError, match="get_create_approval"):
        RemoteSandboxClient("https://sandbox.example", token_source=object())  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="refresh_margin_secs"):
        RemoteSandboxClient(
            "https://sandbox.example",
            token_source=_RecordingTokenSource(),
            refresh_margin_secs=-1.0,
        )


@mock.patch("bespokelabs.sandbox.remote.urllib.request.urlopen")
def test_plain_api_key_unchanged(urlopen: mock.MagicMock) -> None:
    urlopen.return_value = _JsonResponse({"id": "sbx_1", "backend": "e2b"})
    client = RemoteSandboxClient("https://sandbox.example", "bsk_live_plain")
    client.create("e2b")
    req = urlopen.call_args.args[0]
    assert req.get_header("Authorization") == "Bearer bsk_live_plain"
    assert req.get_header("X-create-approval") is None
    assert "bsk_live_plain" not in repr(client)


def test_repr_redacts_base_url_userinfo_query_and_fragment() -> None:
    client = RemoteSandboxClient(
        "https://alice:top-secret-pass@sandbox.example:8443/gw?token=qsecret#fsecret",
        "bsk_live_plain",
    )
    rendered = repr(client)
    assert "alice" not in rendered
    assert "top-secret-pass" not in rendered
    assert "qsecret" not in rendered
    assert "fsecret" not in rendered
    assert "bsk_live_plain" not in rendered
    assert "[REDACTED]@sandbox.example:8443/gw" in rendered

    query_only = RemoteSandboxClient(
        "https://host/gateway?token=secret#frag",
        "bsk_live_plain",
    )
    rendered_q = repr(query_only)
    assert "secret" not in rendered_q
    assert "frag" not in rendered_q
    assert "https://host/gateway" in rendered_q


# ---------------------------------------------------------------------------
# 3. Create with approval, exact bytes, headers, and replay
# ---------------------------------------------------------------------------


@mock.patch("bespokelabs.sandbox.remote.urllib.request.urlopen")
def test_sandbox_create_approval_bearer_and_exact_bytes(
    urlopen: mock.MagicMock,
) -> None:
    seen_digests: list[str] = []

    def issue(req: CreateApprovalRequest) -> str:
        assert req.resource_kind == "sandbox"
        assert req.method == "POST"
        assert req.path == "/v1/sandboxes"
        assert req.json_body["backend"] == "e2b"
        digest = hashlib.sha256(req.body).hexdigest()
        seen_digests.append(digest)
        return f"appr_for_{digest[:8]}"

    src = _RecordingTokenSource(approval_fn=issue)
    urlopen.side_effect = [
        _JsonResponse({"id": "sbx_1", "backend": "e2b"}, status=201),
        _JsonResponse({"id": "sbx_1", "backend": "e2b"}, status=201),
    ]
    client = RemoteSandboxClient("https://sandbox.example", token_source=src)
    # Different dict insertion orders produce identical bytes on replay.
    sb1 = client.create("e2b", labels={"b": "2", "a": "1"}, cpu=2)
    sb2 = client.create("e2b", cpu=2, labels={"a": "1", "b": "2"})

    assert sb1.id == sb2.id == "sbx_1"
    req1 = urlopen.call_args_list[0].args[0]
    req2 = urlopen.call_args_list[1].args[0]
    assert req1.data == src.approval_requests[0].body
    assert req1.data == req2.data
    assert seen_digests[0] == seen_digests[1]
    assert (
        req1.get_header("Authorization")
        == f"Bearer appr_for_{seen_digests[0][:8]}"
    )
    assert req1.get_header("X-create-approval") is None
    assert req1.get_header("Content-type") == "application/json"


@mock.patch("bespokelabs.sandbox.remote.urllib.request.urlopen")
def test_sandbox_create_approval_with_api_key_uses_header(
    urlopen: mock.MagicMock,
) -> None:
    src = _RecordingTokenSource(approval_fn=lambda req: "appr_header_only")
    urlopen.return_value = _JsonResponse({"id": "sbx_2", "backend": "e2b"}, 201)
    client = RemoteSandboxClient(
        "https://sandbox.example", "bsk_live_org", token_source=src
    )
    client.create("e2b")
    req = urlopen.call_args.args[0]
    assert req.get_header("Authorization") == "Bearer bsk_live_org"
    assert req.get_header("X-create-approval") == "appr_header_only"


@mock.patch("bespokelabs.sandbox.remote.urllib.request.urlopen")
def test_sandbox_create_retries_once_on_401_expired_with_same_bytes(
    urlopen: mock.MagicMock,
) -> None:
    approvals = iter(["appr_expired", "appr_fresh"])
    src = _RecordingTokenSource(approval_fn=lambda req: next(approvals))
    urlopen.side_effect = [
        _http_error(401, {"detail": {"code": "token_expired"}}),
        _JsonResponse({"id": "sbx_3", "backend": "e2b"}, 201),
    ]
    client = RemoteSandboxClient("https://sandbox.example", token_source=src)
    sb = client.create("e2b", cpu=1)
    assert sb.id == "sbx_3"
    req1 = urlopen.call_args_list[0].args[0]
    req2 = urlopen.call_args_list[1].args[0]
    assert req1.data == req2.data
    assert req1.get_header("Authorization") == "Bearer appr_expired"
    assert req2.get_header("Authorization") == "Bearer appr_fresh"
    assert len(src.approval_requests) == 2


def test_job_submit_approval_optional_key_and_metadata(monkeypatch) -> None:
    src = _RecordingTokenSource(
        approval_fn=lambda req: f"appr_{hashlib.sha256(req.body).hexdigest()[:6]}"
    )
    queued = [
        _JsonResponse(
            _job_status(
                "hjob_9",
                owner_ref="user-1",
                approval_id="jti-1",
                labels={"env": "dev"},
            ),
            status=202,
        )
    ]
    calls = _patch_job_opener(monkeypatch, queued)
    client = JobClient("https://jobs.example.test", token_source=src)
    st = client.submit(JobSpec(["echo", "hi"]), binding_id="batch")
    assert st.id == "hjob_9"
    assert st.owner_ref == "user-1"
    assert st.approval_id == "jti-1"
    assert st.labels == {"env": "dev"}
    req = calls[0][0]
    assert req.data == src.approval_requests[0].body
    assert req.get_header("Idempotency-key") is None
    expected_digest = hashlib.sha256(req.data).hexdigest()[:6]
    assert req.get_header("Authorization") == f"Bearer appr_{expected_digest}"


def test_job_submit_with_api_key_sends_x_create_approval(monkeypatch) -> None:
    src = _RecordingTokenSource(approval_fn=lambda req: "appr_job_hdr")
    queued = [_JsonResponse(_job_status("hjob_10"), status=202)]
    calls = _patch_job_opener(monkeypatch, queued)
    client = JobClient(
        "https://jobs.example.test", "bsk_live_jobs", token_source=src
    )
    client.submit(
        JobSpec(["echo", "hi"]),
        binding_id="batch",
        idempotency_key="approval:jti-10",
    )
    req = calls[0][0]
    assert req.get_header("Authorization") == "Bearer bsk_live_jobs"
    assert req.get_header("X-create-approval") == "appr_job_hdr"
    assert req.get_header("Idempotency-key") == "approval:jti-10"


def test_job_submit_ambiguous_error_exposes_jti_and_explicit_approval_replay(
    monkeypatch,
) -> None:
    appr_jwt = _fake_jwt({"jti": "appr-42", "exp": 9_999_999_999})
    src = _RecordingTokenSource(approval_fn=lambda req: appr_jwt)
    queued = [
        urllib.error.URLError("timed out"),
        _JsonResponse(_job_status("hjob_42", approval_id="appr-42"), 202),
        _http_error(401, {"detail": {"code": "token_expired"}}),
    ]
    calls = _patch_job_opener(monkeypatch, queued)
    client = JobClient("https://jobs.example.test", token_source=src)

    with pytest.raises(RemoteJobError) as caught:
        client.submit(JobSpec(["echo", "hi"]), binding_id="batch")
    assert caught.value.context == {
        "approval_id": "appr-42",
        "idempotency_key": "approval:appr-42",
    }
    assert appr_jwt not in str(caught.value)
    assert appr_jwt not in repr(caught.value)
    assert len(src.approval_requests) == 1

    # Explicit replay with the same approval does not mint a new one.
    replayed = client.submit(
        JobSpec(["echo", "hi"]), binding_id="batch", approval=appr_jwt
    )
    assert replayed.id == "hjob_42"
    assert len(src.approval_requests) == 1
    assert calls[0][0].data == calls[1][0].data
    assert calls[1][0].get_header("Authorization") == f"Bearer {appr_jwt}"

    # Pinned approval is NOT auto-replaced on 401 token_expired.
    with pytest.raises(RemoteJobError) as expired:
        client.submit(
            JobSpec(["echo", "hi"]), binding_id="batch", approval=appr_jwt
        )
    assert expired.value.status_code == 401
    assert len(src.approval_requests) == 1


# ---------------------------------------------------------------------------
# 4. Caching & proactive refresh
# ---------------------------------------------------------------------------


def test_token_manager_caching_and_proactive_refresh() -> None:
    now = [1000.0]
    issued = iter(
        [
            _fake_jwt({"exp": 1100.0, "seq": 1}),
            Token("explicit_tok_2", expires_at=1200.0),
            Token("explicit_tok_3", expires_at=1200.0),
        ]
    )
    src = _RecordingTokenSource(resource_fn=lambda k, r, a: next(issued))
    mgr = _TokenManager(src, refresh_margin_secs=30.0, clock=lambda: now[0])

    t1 = mgr.get_resource_token("sandbox", "sbx_1", ("exec",))
    # Still outside refresh margin (100s > 30s) -> cached.
    now[0] = 1069.0
    assert mgr.get_resource_token("sandbox", "sbx_1", ("exec",)) == t1
    assert len(src.resource_requests) == 1

    # Within refresh margin (30s <= 30s) -> proactively refreshes.
    now[0] = 1070.0
    t2 = mgr.get_resource_token("sandbox", "sbx_1", ("exec",))
    assert t2 == "explicit_tok_2"
    assert len(src.resource_requests) == 2

    # Separate action uses a separate cache entry.
    t3 = mgr.get_resource_token("sandbox", "sbx_1", ("read_status",))
    assert t3 != t2
    assert len(src.resource_requests) == 3


def test_token_manager_thread_safe_cache_access() -> None:
    src = _RecordingTokenSource(
        resource_fn=lambda k, r, a: Token(f"tok_{r}", expires_at=9_999_999_999)
    )
    mgr = _TokenManager(src)
    results: list[str] = []
    errors: list[Exception] = []

    def worker(idx: int) -> None:
        try:
            results.append(
                mgr.get_resource_token("job", f"j_{idx % 4}", ("read_status",))
            )
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    assert len(results) == 20


# ---------------------------------------------------------------------------
# 5. 401 token_expired single retry (no loop)
# ---------------------------------------------------------------------------


@mock.patch("bespokelabs.sandbox.remote.urllib.request.urlopen")
def test_sandbox_401_expired_retries_once_then_succeeds(
    urlopen: mock.MagicMock,
) -> None:
    tokens = iter(["tok_old", "tok_new"])
    src = _RecordingTokenSource(resource_fn=lambda k, r, a: next(tokens))
    urlopen.side_effect = [
        _http_error(401, {"detail": {"code": "token_expired"}}),
        _JsonResponse({"id": "sbx_1", "status": "running"}),
    ]
    client = RemoteSandboxClient("https://sandbox.example", token_source=src)
    assert client.get("sbx_1")["status"] == "running"
    assert len(src.resource_requests) == 2
    assert src.resource_requests[0] == (
        "sandbox",
        "sbx_1",
        frozenset({"read_status"}),
    )
    assert (
        urlopen.call_args_list[0].args[0].get_header("Authorization")
        == "Bearer tok_old"
    )
    assert (
        urlopen.call_args_list[1].args[0].get_header("Authorization")
        == "Bearer tok_new"
    )


@mock.patch("bespokelabs.sandbox.remote.urllib.request.urlopen")
def test_sandbox_401_expired_twice_does_not_loop(
    urlopen: mock.MagicMock,
) -> None:
    counter = [0]

    def issue(k, r, a):
        counter[0] += 1
        return f"tok_{counter[0]}"

    src = _RecordingTokenSource(resource_fn=issue)
    urlopen.side_effect = [
        _http_error(401, {"detail": {"code": "token_expired"}}),
        _http_error(401, {"detail": {"code": "token_expired"}}),
    ]
    client = RemoteSandboxClient("https://sandbox.example", token_source=src)
    with pytest.raises(RemoteSandboxError) as caught:
        client.get("sbx_1")
    assert caught.value.status_code == 401
    assert counter[0] == 2
    assert urlopen.call_count == 2


@mock.patch("bespokelabs.sandbox.remote.urllib.request.urlopen")
def test_sandbox_non_expired_401_and_403_do_not_retry(
    urlopen: mock.MagicMock,
) -> None:
    src = _RecordingTokenSource(resource_fn=lambda k, r, a: "tok_1")
    urlopen.side_effect = [
        _http_error(401, {"detail": {"code": "token_invalid_signature"}}),
        _http_error(403, {"detail": {"code": "token_action_not_allowed"}}),
    ]
    client = RemoteSandboxClient("https://sandbox.example", token_source=src)
    with pytest.raises(RemoteSandboxError) as e1:
        client.get("sbx_1")
    assert e1.value.status_code == 401
    with pytest.raises(RemoteSandboxError) as e2:
        client.get("sbx_1")
    assert e2.value.status_code == 403
    assert urlopen.call_count == 2
    assert len(src.resource_requests) == 1


def test_job_401_expired_retries_once_and_does_not_reflect_body(
    monkeypatch,
) -> None:
    tokens = iter(["jtok_1", "jtok_2"])
    src = _RecordingTokenSource(resource_fn=lambda k, r, a: next(tokens))
    queued = [
        _http_error(
            401, {"detail": {"code": "token_expired", "message": "secret-leak"}}
        ),
        _JsonResponse(_job_status("hjob_5")),
    ]
    calls = _patch_job_opener(monkeypatch, queued)
    client = JobClient("https://jobs.example.test", token_source=src)
    assert client.status("hjob_5").id == "hjob_5"
    assert len(calls) == 2
    assert calls[0][0].get_header("Authorization") == "Bearer jtok_1"
    assert calls[1][0].get_header("Authorization") == "Bearer jtok_2"


# ---------------------------------------------------------------------------
# 6. Stream reconnect on event: token_expired & 401 on open
# ---------------------------------------------------------------------------


def test_job_stream_reconnects_on_token_expired_with_last_event_id(
    monkeypatch,
) -> None:
    tokens = iter(["stok_1", "stok_2"])
    src = _RecordingTokenSource(resource_fn=lambda k, r, a: next(tokens))
    stream1 = (
        "id: evt-1\n"
        'data: {"chunk": "hello "}\n\n'
        "event: token_expired\n"
        'data: {"code": "token_expired", "message": "expired"}\n\n'
    )
    stream2 = (
        "id: evt-2\n"
        'data: {"chunk": "world"}\n\n'
        "event: done\n"
        'data: {"done": true}\n\n'
    )
    calls = _patch_job_opener(
        monkeypatch, [_SseResponse(stream1), _SseResponse(stream2)]
    )
    client = JobClient("https://jobs.example.test", token_source=src)
    chunks = list(client.stream_logs("hjob_7", tail=50, follow=True))
    assert chunks == ["hello ", "world"]
    assert len(calls) == 2
    assert calls[0][0].get_header("Authorization") == "Bearer stok_1"
    assert calls[0][0].get_header("Last-event-id") is None
    assert calls[1][0].get_header("Authorization") == "Bearer stok_2"
    assert calls[1][0].get_header("Last-event-id") == "evt-1"


def test_job_stream_401_on_open_retries_once(monkeypatch) -> None:
    tokens = iter(["stok_old", "stok_new"])
    src = _RecordingTokenSource(resource_fn=lambda k, r, a: next(tokens))
    calls = _patch_job_opener(
        monkeypatch,
        [
            _http_error(401, {"detail": {"code": "token_expired"}}),
            _SseResponse('data: {"chunk": "ok"}\n\nevent: done\ndata: {}\n\n'),
        ],
    )
    client = JobClient("https://jobs.example.test", token_source=src)
    assert list(client.stream_logs("hjob_8")) == ["ok"]
    assert len(calls) == 2
    assert len(src.resource_requests) == 2
    assert calls[0][0].get_header("Authorization") == "Bearer stok_old"
    assert calls[1][0].get_header("Authorization") == "Bearer stok_new"


def test_job_stream_tail_zero_reconnect_never_drops_chunks(monkeypatch) -> None:
    tokens = iter(["stok_1", "stok_2"])
    src = _RecordingTokenSource(resource_fn=lambda k, r, a: next(tokens))
    first_50 = "".join(
        f'id: {i}\ndata: {{"chunk": "c{i}\\n"}}\n\n' for i in range(1, 51)
    )
    s1 = (
        first_50
        + "event: token_expired\n"
        + 'data: {"code": "token_expired"}\n\n'
    )
    next_5 = "".join(
        f'id: {i}\ndata: {{"chunk": "c{50 + i}\\n"}}\n\n' for i in range(1, 6)
    )
    s2 = next_5 + 'event: done\ndata: {"done": true}\n\n'
    calls = _patch_job_opener(monkeypatch, [_SseResponse(s1), _SseResponse(s2)])
    client = JobClient("https://jobs.example.test", token_source=src)
    chunks = list(client.stream_logs("hjob_11", tail=0, follow=True))
    assert chunks == [f"c{i}\n" for i in range(1, 56)]
    assert calls[1][0].get_header("Last-event-id") is None


def test_job_stream_shifted_tail_deduplicates_without_data_loss(
    monkeypatch,
) -> None:
    # 1. Multi-chunk shifted tail: ["a\n", "b\n", "c\n"] -> ["b\n", "c\n", "d\n"].
    tokens = iter(["stok_1", "stok_2"])
    src = _RecordingTokenSource(resource_fn=lambda k, r, a: next(tokens))
    s1 = (
        'data: {"chunk": "a\\n"}\n\n'
        'data: {"chunk": "b\\n"}\n\n'
        'data: {"chunk": "c\\n"}\n\n'
        "event: token_expired\n"
        'data: {"code": "token_expired"}\n\n'
    )
    s2 = (
        'data: {"chunk": "b\\n"}\n\n'
        'data: {"chunk": "c\\n"}\n\n'
        'data: {"chunk": "d\\n"}\n\n'
        'event: done\ndata: {"done": true}\n\n'
    )
    _patch_job_opener(monkeypatch, [_SseResponse(s1), _SseResponse(s2)])
    client = JobClient("https://jobs.example.test", token_source=src)
    assert list(client.stream_logs("hjob_12", tail=10, follow=True)) == [
        "a\n",
        "b\n",
        "c\n",
        "d\n",
    ]

    # 2. Coalesced shifted tail: "b\nc\nd\n".
    tokens2 = iter(["stok_3", "stok_4"])
    src2 = _RecordingTokenSource(resource_fn=lambda k, r, a: next(tokens2))
    s2_coalesced = (
        'data: {"chunk": "b\\nc\\nd\\n"}\n\n'
        'event: done\ndata: {"done": true}\n\n'
    )
    _patch_job_opener(
        monkeypatch, [_SseResponse(s1), _SseResponse(s2_coalesced)]
    )
    client2 = JobClient("https://jobs.example.test", token_source=src2)
    assert "".join(client2.stream_logs("hjob_13", tail=10, follow=True)) == (
        "a\nb\nc\nd\n"
    )

    # 3. Non-overlapping "b\n" followed by "x\n" is NOT dropped.
    tokens3 = iter(["stok_5", "stok_6"])
    src3 = _RecordingTokenSource(resource_fn=lambda k, r, a: next(tokens3))
    s2_new = (
        'data: {"chunk": "b\\n"}\n\n'
        'data: {"chunk": "x\\n"}\n\n'
        'event: done\ndata: {"done": true}\n\n'
    )
    _patch_job_opener(monkeypatch, [_SseResponse(s1), _SseResponse(s2_new)])
    client3 = JobClient("https://jobs.example.test", token_source=src3)
    assert "".join(client3.stream_logs("hjob_14", tail=10, follow=True)) == (
        "a\nb\nc\nb\nx\n"
    )


def test_job_stream_explicit_event_id_forwarded_without_numeric_suppression(
    monkeypatch,
) -> None:
    tokens = iter(["stok_1", "stok_2", "stok_3"])
    src = _RecordingTokenSource(resource_fn=lambda k, r, a: next(tokens))
    s1 = (
        "id: cursor-9\n"
        'data: {"chunk": "one\\n"}\n\n'
        "event: token_expired\n"
        'data: {"code": "token_expired"}\n\n'
    )
    s2 = (
        "id: 50\n"
        'data: {"chunk": "two\\n"}\n\n'
        "event: token_expired\n"
        'data: {"code": "token_expired"}\n\n'
    )
    s3 = (
        "id: 1\n"
        'data: {"chunk": "three\\n"}\n\n'
        'event: done\ndata: {"done": true}\n\n'
    )
    calls = _patch_job_opener(
        monkeypatch, [_SseResponse(s1), _SseResponse(s2), _SseResponse(s3)]
    )
    client = JobClient("https://jobs.example.test", token_source=src)
    assert list(client.stream_logs("hjob_15", tail=10, follow=True)) == [
        "one\n",
        "two\n",
        "three\n",
    ]
    assert calls[1][0].get_header("Last-event-id") == "cursor-9"
    assert calls[2][0].get_header("Last-event-id") == "50"


def test_job_stream_repeated_empty_token_expired_stops_looping(
    monkeypatch,
) -> None:
    counter = [0]

    def issue(k, r, a):
        counter[0] += 1
        return f"stok_{counter[0]}"

    src = _RecordingTokenSource(resource_fn=issue)
    expired_only = (
        "event: token_expired\n" 'data: {"code": "token_expired"}\n\n'
    )
    calls = _patch_job_opener(
        monkeypatch, [_SseResponse(expired_only) for _ in range(10)]
    )
    client = JobClient("https://jobs.example.test", token_source=src)
    with pytest.raises(RemoteJobError) as caught:
        list(client.stream_logs("hjob_9"))
    assert caught.value.code == "token_expired"
    assert caught.value.status_code == 401
    assert len(calls) == 4


# ---------------------------------------------------------------------------
# 7. Refusing token source & redaction
# ---------------------------------------------------------------------------


def test_refusing_token_source_raises_token_source_error_without_leaking(
    caplog: pytest.LogCaptureFixture,
) -> None:
    raw_secret = "super_secret_token_987654321"
    raw_approval = "super_secret_approval_123456789"

    def refuse_approval(req):
        raise RuntimeError(f"denied because of {raw_approval}")

    def refuse_resource(k, r, a):
        raise PermissionError(f"denied for {raw_secret}")

    src = _RecordingTokenSource(
        approval_fn=refuse_approval, resource_fn=refuse_resource
    )
    client = RemoteSandboxClient("https://sandbox.example", token_source=src)
    handle = client.sandbox("sbx_1", backend="e2b")
    job_client = JobClient("https://jobs.example.test", token_source=src)
    job_handle = job_client.job("hjob_1")

    with caplog.at_level(logging.DEBUG):
        with pytest.raises(TokenSourceError) as e_appr:
            client.create("e2b")
        with pytest.raises(TokenSourceError) as e_res:
            handle.execute_code("print(1)")

    assert isinstance(e_appr.value, SandboxError)
    assert not isinstance(e_appr.value, RemoteSandboxError)
    assert e_appr.value.code is ErrorCode.TOKEN_SOURCE
    assert e_res.value.code is ErrorCode.TOKEN_SOURCE
    assert e_appr.value.__cause__ is None
    assert isinstance(e_appr.value.cause, RuntimeError)
    assert e_res.value.__cause__ is None
    assert isinstance(e_res.value.cause, PermissionError)

    rendered = "\n".join(
        [
            repr(client),
            repr(handle),
            repr(job_client),
            repr(job_handle),
            str(e_appr.value),
            e_appr.value.message,
            repr(e_appr.value),
            str(e_res.value),
            e_res.value.message,
            repr(e_res.value),
            caplog.text,
        ]
    )
    assert raw_secret not in rendered
    assert raw_approval not in rendered


def test_invalid_token_source_return_values_raise_token_source_error() -> None:
    for bad in ("", "has space", "bad\r\nheader", 12345, None):
        src = _RecordingTokenSource(resource_fn=lambda k, r, a, b=bad: b)
        client = RemoteSandboxClient(
            "https://sandbox.example", token_source=src
        )
        with pytest.raises(TokenSourceError):
            client.get("sbx_1")


def test_cached_token_never_appears_in_repr_or_logs(
    caplog: pytest.LogCaptureFixture, monkeypatch
) -> None:
    secret_tok = "tok_ultra_secret_abcdef"
    secret_appr = "appr_ultra_secret_fedcba"
    src = _RecordingTokenSource(
        approval_fn=lambda req: secret_appr,
        resource_fn=lambda k, r, a: Token(secret_tok, expires_at=9_999_999_999),
    )
    calls = _patch_job_opener(
        monkeypatch,
        [
            _JsonResponse(_job_status("hjob_sec"), status=202),
            _JsonResponse(_job_status("hjob_sec")),
        ],
    )
    with caplog.at_level(logging.DEBUG):
        client = JobClient("https://jobs.example.test", token_source=src)
        st = client.submit(JobSpec("true"), binding_id="batch")
        job = client.job(st.id)
        job.status()

    assert len(calls) == 2
    combined = repr(client) + repr(job) + caplog.text
    assert secret_tok not in combined
    assert secret_appr not in combined


# ---------------------------------------------------------------------------
# 8. Handles & org-wide route gating
# ---------------------------------------------------------------------------


@mock.patch("bespokelabs.sandbox.remote.urllib.request.urlopen")
def test_sandbox_handle_rebuild_and_org_route_gating(
    urlopen: mock.MagicMock,
) -> None:
    src = _RecordingTokenSource(
        resource_fn=lambda k, r, a: f"tok_{r}_{sorted(a)[0]}"
    )
    client = RemoteSandboxClient("https://sandbox.example", token_source=src)
    # Zero-RPC handle rebuild.
    sb = client.sandbox("sbx_99", backend="e2b")
    assert isinstance(sb, RemoteSandbox)
    assert urlopen.call_count == 0

    urlopen.return_value = _JsonResponse(
        {
            "stdout": "hi",
            "stderr": "",
            "exit_code": 0,
            "request_id": "r1",
            "usage": {},
        }
    )
    res = sb.execute_code("print('hi')")
    assert res.stdout == "hi"
    assert (
        urlopen.call_args.args[0].get_header("Authorization")
        == "Bearer tok_sbx_99_exec"
    )

    # Org-wide route without api_key fails with authentication error.
    with pytest.raises(RemoteSandboxError) as caught:
        client.list()
    assert caught.value.code == "authentication"


def test_job_handle_delegates_and_org_route_with_api_key(monkeypatch) -> None:
    src = _RecordingTokenSource(
        resource_fn=lambda k, r, a: f"tok_{sorted(a)[0]}"
    )
    calls = _patch_job_opener(
        monkeypatch,
        [
            _JsonResponse({"items": [], "next_cursor": None}),
            _JsonResponse(_job_status("hjob_42")),
            _JsonResponse({"result": None}),
            _JsonResponse({"logs": "line\n"}),
            _JsonResponse(_job_status("hjob_42", cancel_requested=True)),
        ],
    )
    client = JobClient(
        "https://jobs.example.test", "bsk_live_org", token_source=src
    )
    # Org-wide route uses api_key.
    assert client.list().items == ()
    assert calls[0][0].get_header("Authorization") == "Bearer bsk_live_org"

    # Per-job handle uses per-resource tokens.
    job = client.job("hjob_42")
    assert isinstance(job, RemoteJob)
    assert job.status().id == "hjob_42"
    assert job.result() is None
    assert job.logs() == "line\n"
    assert job.cancel().cancel_requested is True
    assert [c[0].get_header("Authorization") for c in calls[1:]] == [
        "Bearer tok_read_status",
        "Bearer tok_read_result",
        "Bearer tok_read_logs",
        "Bearer tok_cancel",
    ]


# ---------------------------------------------------------------------------
# Create body / idempotency_key overrides, retry reuse, error chaining, async
# ---------------------------------------------------------------------------


def test_sandbox_create_approval_replaces_body_and_key_and_reuses_on_retry(
    monkeypatch,
) -> None:
    import urllib.error

    approved_body = b'{"backend":"e2b","labels":{"approved":"true"}}'
    approved_key = "approval:jti-sbx-1"
    clock = [1000.0]

    src = _RecordingTokenSource(
        approval_fn=lambda req: Token(
            value=f"appr_sbx_{len(src.approval_requests)}",
            expires_at=clock[0] + 120.0,
            body=approved_body,
            idempotency_key=approved_key,
        )
    )
    sent: list[object] = []
    outcomes = iter(
        [
            urllib.error.URLError("connection reset"),
            _JsonResponse({"id": "sbx_ov_1", "backend": "e2b"}),
            _JsonResponse({"id": "sbx_ov_2", "backend": "e2b"}),
        ]
    )

    def fake_urlopen(request, timeout=None):
        sent.append(request)
        outcome = next(outcomes)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    client = RemoteSandboxClient(
        "https://sandbox.example", token_source=src, refresh_margin_secs=10.0
    )
    client._token_manager._clock = lambda: clock[0]

    # First attempt loses connection after approval was issued.
    with pytest.raises(RemoteSandboxError) as err:
        client.create("e2b", idempotency_key="caller-key-1")
    assert err.value.retryable is True
    assert len(src.approval_requests) == 1
    assert sent[0].data == approved_body
    assert sent[0].get_header("Idempotency-key") == approved_key
    assert sent[0].get_header("Authorization") == "Bearer appr_sbx_1"

    # Retry of the same create reuses the cached approval, body, and key
    # without calling the issuer again.
    sb = client.create("e2b", idempotency_key="caller-key-1")
    assert sb.id == "sbx_ov_1"
    assert len(src.approval_requests) == 1
    assert sent[1].data == approved_body
    assert sent[1].get_header("Idempotency-key") == approved_key
    assert sent[1].get_header("Authorization") == "Bearer appr_sbx_1"

    # After 2xx success, the approval is consumed; a new create asks issuer again.
    sb2 = client.create("e2b", idempotency_key="caller-key-1")
    assert sb2.id == "sbx_ov_2"
    assert len(src.approval_requests) == 2
    assert sent[2].get_header("Authorization") == "Bearer appr_sbx_2"


def test_sandbox_create_retry_reasks_issuer_after_approval_expiry(
    monkeypatch,
) -> None:
    import urllib.error

    clock = [1000.0]
    src = _RecordingTokenSource(
        approval_fn=lambda req: Token(
            value=f"appr_exp_{len(src.approval_requests)}",
            expires_at=clock[0] + 60.0,
            body=f'{{"n":{len(src.approval_requests)}}}'.encode("utf-8"),
            idempotency_key=f"approval:jti-{len(src.approval_requests)}",
        )
    )
    sent: list[object] = []
    outcomes = iter(
        [
            urllib.error.URLError("timeout"),
            _JsonResponse({"id": "sbx_after_exp", "backend": "e2b"}),
        ]
    )

    def fake_urlopen(request, timeout=None):
        sent.append(request)
        outcome = next(outcomes)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    client = RemoteSandboxClient(
        "https://sandbox.example", token_source=src, refresh_margin_secs=10.0
    )
    client._token_manager._clock = lambda: clock[0]

    with pytest.raises(RemoteSandboxError):
        client.create("e2b", idempotency_key="k-exp")
    assert len(src.approval_requests) == 1

    # Advance clock past expiry margin -> retry must ask issuer again.
    clock[0] += 55.0
    sb = client.create("e2b", idempotency_key="k-exp")
    assert sb.id == "sbx_after_exp"
    assert len(src.approval_requests) == 2
    assert sent[1].data == b'{"n":2}'
    assert sent[1].get_header("Idempotency-key") == "approval:jti-2"


def test_job_submit_approval_replaces_body_and_key_and_reuses_on_retry(
    monkeypatch,
) -> None:
    import urllib.error

    approved_body = (
        b'{"binding_id":"b1","spec":{"command":["echo","approved"]}}'
    )
    approved_key = "approval:jti-job-1"
    clock = [1000.0]

    src = _RecordingTokenSource(
        approval_fn=lambda req: Token(
            value="appr_job_1",
            expires_at=clock[0] + 120.0,
            body=approved_body,
            idempotency_key=approved_key,
        )
    )
    calls = _patch_job_opener(
        monkeypatch,
        [
            urllib.error.URLError("connection lost"),
            _JsonResponse(_job_status("hjob_ov_1"), status=202),
        ],
    )
    client = JobClient("https://jobs.example.test", token_source=src)
    client._token_manager._clock = lambda: clock[0]
    spec = JobSpec(command=["echo", "original"])

    with pytest.raises(RemoteJobError) as err:
        client.submit(spec, binding_id="b1", idempotency_key="caller-job-key")
    assert err.value.context is not None
    assert err.value.context.get("idempotency_key") == approved_key
    assert len(src.approval_requests) == 1
    assert calls[0][0].data == approved_body
    assert calls[0][0].get_header("Idempotency-key") == approved_key

    status = client.submit(
        spec, binding_id="b1", idempotency_key="caller-job-key"
    )
    assert status.id == "hjob_ov_1"
    assert len(src.approval_requests) == 1
    assert calls[1][0].data == approved_body
    assert calls[1][0].get_header("Idempotency-key") == approved_key


def test_token_source_error_preserves_cause_on_initial_proactive_and_401_refresh(
    monkeypatch, caplog: pytest.LogCaptureFixture
) -> None:
    class BudgetExceededError(Exception):

        def __init__(self, msg: str, *, limit_usd: float, retry_after: int):
            super().__init__(msg)
            self.limit_usd = limit_usd
            self.retry_after = retry_after

    clock = [1000.0]
    secret_hint = "tok_never_leak_999"
    phase = ["ok"]

    def res_fn(kind, rid, actions):
        if phase[0] == "ok":
            return Token(value=secret_hint, expires_at=clock[0] + 60.0)
        raise BudgetExceededError(
            f"over budget for {secret_hint}",
            limit_usd=50.0,
            retry_after=120,
        )

    src = _RecordingTokenSource(resource_fn=res_fn)
    monkeypatch.setattr(
        "urllib.request.urlopen",
        lambda req, timeout=None: _JsonResponse({"id": "sbx_1"}),
    )
    client = RemoteSandboxClient(
        "https://sandbox.example", token_source=src, refresh_margin_secs=10.0
    )
    client._token_manager._clock = lambda: clock[0]

    # Initial success populates cache.
    assert client.get("sbx_1")["id"] == "sbx_1"

    # Proactive refresh fails -> preserves BudgetExceededError on .cause only.
    phase[0] = "fail"
    clock[0] += 55.0
    with caplog.at_level(logging.DEBUG):
        with pytest.raises(TokenSourceError) as caught_proactive:
            client.get("sbx_1")
    assert caught_proactive.value.__cause__ is None
    assert isinstance(caught_proactive.value.cause, BudgetExceededError)
    assert caught_proactive.value.cause.limit_usd == 50.0
    assert caught_proactive.value.cause.retry_after == 120
    assert secret_hint not in str(caught_proactive.value)
    assert secret_hint not in repr(caught_proactive.value)
    assert secret_hint not in caplog.text

    # 401 token_expired refresh fails -> preserves BudgetExceededError on .cause.
    phase[0] = "ok"
    clock[0] = 2000.0
    client._token_manager._cache.clear()
    responses = iter([_http_error(401, {"detail": {"code": "token_expired"}})])

    def fake_urlopen_401(req, timeout=None):
        phase[0] = "fail"
        raise next(responses)

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen_401)
    with pytest.raises(TokenSourceError) as caught_401:
        client.get("sbx_1")
    assert caught_401.value.__cause__ is None
    assert isinstance(caught_401.value.cause, BudgetExceededError)
    assert caught_401.value.cause.retry_after == 120
    assert secret_hint not in str(caught_401.value)


def test_async_remote_sandbox_and_job_clients_with_async_and_sync_token_sources(
    monkeypatch,
) -> None:
    import asyncio
    import urllib.error

    from bespokelabs.sandbox import AsyncJobClient, AsyncRemoteSandboxClient

    class QuotaRefusal(Exception):

        def __init__(self, retry_after: int):
            super().__init__("quota exceeded secret_tok_abc")
            self.retry_after = retry_after

    async def _run() -> None:
        clock = [1000.0]
        sbx_body = b'{"backend":"e2b","labels":{"from":"async_issuer"}}'
        sbx_key = "approval:jti-async-sbx"
        approval_count = 0
        resource_count = 0

        class _AsyncSource:

            async def get_create_approval(self, req: CreateApprovalRequest):
                nonlocal approval_count
                await asyncio.sleep(0)
                approval_count += 1
                return Token(
                    value=f"async_appr_{approval_count}",
                    expires_at=clock[0] + 120.0,
                    body=sbx_body,
                    idempotency_key=sbx_key,
                )

            async def get_resource_token(self, kind, rid, actions):
                nonlocal resource_count
                await asyncio.sleep(0)
                resource_count += 1
                if rid == "sbx_refuse":
                    raise QuotaRefusal(retry_after=45)
                return Token(
                    value=f"async_tok_{resource_count}",
                    expires_at=clock[0] + 60.0,
                )

        sent_sbx: list[object] = []
        sbx_outcomes = iter(
            [
                urllib.error.URLError("dropped"),
                _JsonResponse({"id": "sbx_async_1", "backend": "e2b"}),
                _JsonResponse({"id": "sbx_async_1"}),
                _JsonResponse({"id": "sbx_async_1"}),
                _http_error(401, {"detail": {"code": "token_expired"}}),
                _JsonResponse({"id": "sbx_async_1"}),
            ]
        )

        def fake_sbx_open(req, timeout=None):
            sent_sbx.append(req)
            out = next(sbx_outcomes)
            if isinstance(out, BaseException):
                raise out
            return out

        monkeypatch.setattr("urllib.request.urlopen", fake_sbx_open)
        aclient = AsyncRemoteSandboxClient(
            "https://sandbox.example",
            token_source=_AsyncSource(),
            refresh_margin_secs=10.0,
        )
        aclient._token_manager._clock = lambda: clock[0]

        # Lost response then retry reuses exact approval, body, and key.
        with pytest.raises(RemoteSandboxError):
            await aclient.create("e2b", idempotency_key="orig-key")
        sb = await aclient.create("e2b", idempotency_key="orig-key")
        assert sb.id == "sbx_async_1"
        assert approval_count == 1
        assert sent_sbx[0].data == sbx_body
        assert sent_sbx[1].data == sbx_body
        assert sent_sbx[0].get_header("Idempotency-key") == sbx_key
        assert sent_sbx[1].get_header("Idempotency-key") == sbx_key

        # Resource token caching + proactive refresh + 401 retry.
        await aclient.get("sbx_async_1")
        assert resource_count == 1
        await aclient.get("sbx_async_1")
        assert resource_count == 1  # cached
        clock[0] += 55.0  # within refresh margin -> proactive refresh
        await aclient.get("sbx_async_1")
        assert resource_count == 3  # proactive (2) -> 401 -> retry (3)

        # Error handling preserves custom attributes on .cause without leaking text.
        with pytest.raises(TokenSourceError) as err:
            await aclient.get("sbx_refuse")
        assert err.value.__cause__ is None
        assert isinstance(err.value.cause, QuotaRefusal)
        assert err.value.cause.retry_after == 45
        assert "secret_tok_abc" not in str(err.value)

        # AsyncJobClient with sync TokenSource AND body/key replacement.
        job_body = b'{"binding_id":"b1","spec":{"command":["true"]}}'
        job_key = "approval:jti-async-job"
        sync_src = _RecordingTokenSource(
            approval_fn=lambda req: Token(
                value="sync_appr_job",
                expires_at=clock[0] + 120.0,
                body=job_body,
                idempotency_key=job_key,
            ),
            resource_fn=lambda k, r, a: "sync_res_job",
        )
        job_calls = _patch_job_opener(
            monkeypatch,
            [
                _JsonResponse(_job_status("hjob_async_1"), status=202),
                _JsonResponse(_job_status("hjob_async_1")),
            ],
        )
        ajob_client = AsyncJobClient(
            "https://jobs.example.test", token_source=sync_src
        )
        ajob_client._token_manager._clock = lambda: clock[0]
        submitted = await ajob_client.submit(
            JobSpec(command=["echo", "orig"]), binding_id="b1"
        )
        assert submitted.id == "hjob_async_1"
        assert job_calls[0][0].data == job_body
        assert job_calls[0][0].get_header("Idempotency-key") == job_key
        handle = ajob_client.job("hjob_async_1")
        assert (await handle.status()).id == "hjob_async_1"
        assert (
            job_calls[1][0].get_header("Authorization") == "Bearer sync_res_job"
        )

    asyncio.run(_run())


def test_async_remote_sandbox_client_rejects_non_http_scheme() -> None:
    for bad_url in (
        "ftp://sandbox.example",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "sandbox.example",
        "",
    ):
        with pytest.raises(ValueError, match="http:// or https://"):
            AsyncRemoteSandboxClient(bad_url, api_key="k_test")


def test_async_job_client_list_validates_backend_and_cursor(
    monkeypatch,
) -> None:
    import asyncio

    calls = _patch_job_opener(
        monkeypatch,
        [_JsonResponse({"items": [], "next_cursor": None})],
    )
    client = AsyncJobClient("https://jobs.example.test", api_key="k_test")

    async def _run() -> None:
        for bad_backend in ("e2b&evil=1", "bad space", "a/b", "", "x" * 256):
            with pytest.raises(ValueError, match="Invalid hosted-job backend"):
                await client.list(backend=bad_backend)
        for bad_cursor in ("bad cursor", "cur&x=1", "a/b", "", "c" * 257):
            with pytest.raises(ValueError, match="Invalid pagination cursor"):
                await client.list(cursor=bad_cursor)

        listed = await client.list(
            backend="gcp_batch-1.0", cursor="cur_abc-123", limit=10
        )
        assert listed.items == ()
        assert "backend=gcp_batch-1.0" in calls[0][0].full_url
        assert "cursor=cur_abc-123" in calls[0][0].full_url

    asyncio.run(_run())


def test_token_source_error_traceback_and_logger_exception_never_leak_secret(
    caplog: pytest.LogCaptureFixture,
) -> None:
    import asyncio
    import traceback

    secret = "tok_ultra_secret_do_not_log_999"

    class SecretIssuerError(RuntimeError):

        def __init__(self) -> None:
            super().__init__(f"failed with bearer {secret}")
            self.retry_after = 33

    sync_src = _RecordingTokenSource(
        approval_fn=lambda req: (_ for _ in ()).throw(SecretIssuerError()),
        resource_fn=lambda k, r, a: (_ for _ in ()).throw(SecretIssuerError()),
    )
    sync_client = RemoteSandboxClient(
        "https://sandbox.example", token_source=sync_src
    )
    async_client = AsyncRemoteSandboxClient(
        "https://sandbox.example", token_source=sync_src
    )
    log = logging.getLogger("test.token_source.redaction")

    def _check_redacted(fn) -> None:
        with caplog.at_level(logging.ERROR):
            try:
                fn()
            except TokenSourceError as exc:
                assert exc.__cause__ is None
                assert isinstance(exc.cause, SecretIssuerError)
                assert exc.cause.retry_after == 33
                tb = traceback.format_exc()
                log.exception("token source failure")
                assert secret not in tb
                assert secret not in caplog.text
                assert secret not in str(exc)
                assert secret not in repr(exc)
            else:  # pragma: no cover
                raise AssertionError("Expected TokenSourceError")

    _check_redacted(lambda: sync_client.create("e2b"))
    _check_redacted(lambda: sync_client.get("sbx_1"))

    async def _check_async(coro) -> None:
        with caplog.at_level(logging.ERROR):
            try:
                await coro
            except TokenSourceError as exc:
                assert exc.__cause__ is None
                assert isinstance(exc.cause, SecretIssuerError)
                assert exc.cause.retry_after == 33
                tb = traceback.format_exc()
                log.exception("async token source failure")
                assert secret not in tb
                assert secret not in caplog.text
            else:  # pragma: no cover
                raise AssertionError("Expected TokenSourceError")

    asyncio.run(_check_async(async_client.create("e2b")))
    asyncio.run(_check_async(async_client.get("sbx_1")))


def test_async_job_client_find_returns_none_on_404_and_reraises_other_errors(
    monkeypatch,
) -> None:
    import asyncio

    _patch_job_opener(
        monkeypatch,
        [
            _http_error(404, {"detail": "not found"}),
            _JsonResponse(_job_status("hjob_found")),
            _http_error(500, {"detail": "server error"}),
        ],
    )
    client = AsyncJobClient("https://jobs.example.test", api_key="k_test")

    async def _run() -> None:
        assert await client.find("idem-missing") is None
        found = await client.find("idem-present")
        assert found is not None and found.id == "hjob_found"
        with pytest.raises(RemoteJobError) as err:
            await client.find("idem-boom")
        assert err.value.status_code == 500

    asyncio.run(_run())


def test_token_source_error_forwards_sandbox_error_kwargs() -> None:
    from bespokelabs.sandbox.exceptions import ErrorOutcome

    inner = RuntimeError("inner")
    err = TokenSourceError(
        "refused",
        backend="e2b",
        op="get_create_approval",
        context={"attempt": 1},
        retryable=True,
        code=ErrorCode.RATE_LIMITED,
        outcome=ErrorOutcome.UNKNOWN,
        provider_message="quota exceeded",
        cause=inner,
    )
    assert err.backend == "e2b"
    assert err.op == "get_create_approval"
    assert err.context == {"attempt": 1}
    assert err.retryable is True
    assert err.code is ErrorCode.RATE_LIMITED
    assert err.outcome is ErrorOutcome.UNKNOWN
    assert err.provider_message == "quota exceeded"
    assert err.cause is inner


def test_create_approval_idempotency_key_length_reconciled_per_resource_kind(
    monkeypatch,
) -> None:
    import asyncio

    long_key = "k" * 300  # > 255 (sandbox max) but <= 512 (job max)
    src = _RecordingTokenSource(
        approval_fn=lambda req: Token(
            value="appr_long_key",
            idempotency_key=long_key,
        )
    )
    sbx_client = RemoteSandboxClient(
        "https://sandbox.example", token_source=src
    )
    with pytest.raises(TokenSourceError, match="255"):
        sbx_client.create("e2b")
    assert sbx_client._token_manager._approval_cache == {}

    asbx_client = AsyncRemoteSandboxClient(
        "https://sandbox.example", token_source=src
    )
    with pytest.raises(TokenSourceError, match="255"):
        asyncio.run(asbx_client.create("e2b"))
    assert asbx_client._token_manager._approval_cache == {}

    # Hosted jobs still accept up to 512 chars on both sync and async clients.
    job_calls = _patch_job_opener(
        monkeypatch,
        [
            _JsonResponse(_job_status("hjob_long_1"), status=202),
            _JsonResponse(_job_status("hjob_long_2"), status=202),
        ],
    )
    job_client = JobClient("https://jobs.example.test", token_source=src)
    assert (
        job_client.submit(JobSpec(command=["true"]), binding_id="b1").id
        == "hjob_long_1"
    )
    assert job_calls[0][0].get_header("Idempotency-key") == long_key

    ajob_client = AsyncJobClient("https://jobs.example.test", token_source=src)
    assert (
        asyncio.run(
            ajob_client.submit(JobSpec(command=["true"]), binding_id="b1")
        ).id
        == "hjob_long_2"
    )
    assert job_calls[1][0].get_header("Idempotency-key") == long_key


def test_job_submit_preserves_cached_approval_on_invalid_202_response(
    monkeypatch,
) -> None:
    import asyncio

    approved_body = b'{"binding_id":"b1","spec":{"command":["true"]}}'
    approved_key = "approval:jti-preserve-on-invalid"
    clock = [5000.0]

    # Sync JobClient
    sync_src = _RecordingTokenSource(
        approval_fn=lambda req: Token(
            value="appr_sync_invalid",
            expires_at=clock[0] + 120.0,
            body=approved_body,
            idempotency_key=approved_key,
        )
    )
    sync_calls = _patch_job_opener(
        monkeypatch,
        [
            _JsonResponse(b"{truncated-json", status=202),
            _JsonResponse(_job_status("hjob_recovered"), status=202),
            _JsonResponse(_job_status("hjob_fresh"), status=202),
        ],
    )
    client = JobClient("https://jobs.example.test", token_source=sync_src)
    client._token_manager._clock = lambda: clock[0]

    with pytest.raises(RemoteJobError) as err:
        client.submit(JobSpec(command=["echo", "hi"]), binding_id="b1")
    assert err.value.code == "invalid_response"
    assert len(sync_src.approval_requests) == 1

    # Retry reuses the cached approval without calling the issuer again.
    recovered = client.submit(JobSpec(command=["echo", "hi"]), binding_id="b1")
    assert recovered.id == "hjob_recovered"
    assert len(sync_src.approval_requests) == 1
    assert sync_calls[1][0].data == approved_body
    assert sync_calls[1][0].get_header("Idempotency-key") == approved_key

    # Now that the valid 202 response was validated, the approval was consumed.
    fresh = client.submit(JobSpec(command=["echo", "hi"]), binding_id="b1")
    assert fresh.id == "hjob_fresh"
    assert len(sync_src.approval_requests) == 2

    # Async AsyncJobClient
    async def _run_async() -> None:
        async_src = _RecordingTokenSource(
            approval_fn=lambda req: Token(
                value="appr_async_invalid",
                expires_at=clock[0] + 120.0,
                body=approved_body,
                idempotency_key=approved_key,
            )
        )
        async_calls = _patch_job_opener(
            monkeypatch,
            [
                _JsonResponse(b"not-valid-json", status=202),
                _JsonResponse(_job_status("hjob_async_recovered"), status=202),
                _JsonResponse(_job_status("hjob_async_fresh"), status=202),
            ],
        )
        aclient = AsyncJobClient(
            "https://jobs.example.test", token_source=async_src
        )
        aclient._token_manager._clock = lambda: clock[0]

        with pytest.raises(RemoteJobError) as aerr:
            await aclient.submit(
                JobSpec(command=["echo", "hi"]), binding_id="b1"
            )
        assert aerr.value.code == "invalid_response"
        assert len(async_src.approval_requests) == 1

        arecovered = await aclient.submit(
            JobSpec(command=["echo", "hi"]), binding_id="b1"
        )
        assert arecovered.id == "hjob_async_recovered"
        assert len(async_src.approval_requests) == 1
        assert async_calls[1][0].data == approved_body
        assert async_calls[1][0].get_header("Idempotency-key") == approved_key

        afresh = await aclient.submit(
            JobSpec(command=["echo", "hi"]), binding_id="b1"
        )
        assert afresh.id == "hjob_async_fresh"
        assert len(async_src.approval_requests) == 2

    asyncio.run(_run_async())


def test_async_job_client_stream_logs_refresh_reconnect_and_handle_delegation(
    monkeypatch,
) -> None:
    import asyncio

    issued = 0

    class AsyncStreamTokenSource:

        async def get_create_approval(self, request):
            return "appr"

        async def get_resource_token(self, kind, resource_id, actions):
            nonlocal issued
            issued += 1
            return Token(value=f"stream_tok_{issued}", expires_at=9999999999.0)

    sse_first = (
        "id: ev1\n"
        'data: {"chunk": "hello "}\n\n'
        "event: token_expired\n"
        "data: {}\n\n"
    )
    sse_second = (
        "id: ev2\n"
        'data: {"chunk": "world"}\n\n'
        "event: done\n"
        "data: {}\n\n"
    )
    calls = _patch_job_opener(
        monkeypatch,
        [
            _http_error(401, {"detail": {"code": "token_expired"}}),
            _SseResponse(sse_first),
            _SseResponse(sse_second),
        ],
    )
    client = AsyncJobClient(
        "https://jobs.example.test", token_source=AsyncStreamTokenSource()
    )

    # Synchronous validation errors before iteration starts.
    with pytest.raises(ValueError, match="job_id"):
        client.stream_logs("bad/id")
    with pytest.raises(ValueError, match="tail"):
        client.stream_logs("hjob_1", tail=1001)
    with pytest.raises(ValueError, match="follow"):
        client.stream_logs("hjob_1", follow="yes")  # type: ignore[arg-type]

    async def _run() -> None:
        handle = client.job("hjob_stream_1")
        chunks = [
            chunk async for chunk in handle.stream_logs(tail=10, follow=True)
        ]
        assert chunks == ["hello ", "world"]
        assert len(calls) == 3
        assert calls[0][0].get_header("Authorization") == "Bearer stream_tok_1"
        assert calls[1][0].get_header("Authorization") == "Bearer stream_tok_2"
        assert calls[2][0].get_header("Authorization") == "Bearer stream_tok_3"
        assert calls[2][0].get_header("Last-event-id") == "ev1"

    asyncio.run(_run())


def test_sandbox_create_preserves_cached_approval_on_incomplete_2xx_response(
    monkeypatch,
) -> None:
    approved_body = b'{"backend":"e2b","image":"approved:1"}'
    approved_key = "approval:jti-sandbox-incomplete-2xx"
    clock = [6000.0]

    # Sync RemoteSandboxClient
    sync_src = _RecordingTokenSource(
        approval_fn=lambda req: Token(
            value="appr_sbx_sync",
            expires_at=clock[0] + 120.0,
            body=approved_body,
            idempotency_key=approved_key,
        )
    )
    sync_responses = iter(
        [
            _JsonResponse({}),
            _JsonResponse(b"[]"),
            _JsonResponse({"id": "sbx_recovered", "backend": "e2b"}),
            _JsonResponse({"id": "sbx_fresh", "backend": "e2b"}),
        ]
    )
    sync_calls: list[object] = []

    def fake_urlopen_sync(req, timeout=None):
        sync_calls.append(req)
        return next(sync_responses)

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen_sync)
    client = RemoteSandboxClient(
        "https://sandbox.example", token_source=sync_src
    )
    client._token_manager._clock = lambda: clock[0]

    for _ in range(2):
        with pytest.raises(RemoteSandboxError) as err:
            client.create("e2b", image="requested:1")
        assert err.value.code == "invalid_response"
        assert err.value.outcome == "unknown"
    assert len(sync_src.approval_requests) == 1

    # Retry reuses the exact cached approval, body, and idempotency key.
    recovered = client.create("e2b", image="requested:1")
    assert recovered.id == "sbx_recovered"
    assert len(sync_src.approval_requests) == 1
    assert sync_calls[2].data == approved_body
    assert sync_calls[2].get_header("Idempotency-key") == approved_key

    # Now that the valid record was validated, the approval was consumed.
    fresh = client.create("e2b", image="requested:1")
    assert fresh.id == "sbx_fresh"
    assert len(sync_src.approval_requests) == 2

    # Async AsyncRemoteSandboxClient
    async def _run_async() -> None:
        async_src = _RecordingTokenSource(
            approval_fn=lambda req: Token(
                value="appr_sbx_async",
                expires_at=clock[0] + 120.0,
                body=approved_body,
                idempotency_key=approved_key,
            )
        )
        async_responses = iter(
            [
                _JsonResponse({}),
                _JsonResponse(b"null"),
                _JsonResponse({"id": "sbx_async_recovered", "backend": "e2b"}),
                _JsonResponse({"id": "sbx_async_fresh", "backend": "e2b"}),
            ]
        )
        async_calls: list[object] = []

        def fake_urlopen_async(req, timeout=None):
            async_calls.append(req)
            return next(async_responses)

        monkeypatch.setattr("urllib.request.urlopen", fake_urlopen_async)
        aclient = AsyncRemoteSandboxClient(
            "https://sandbox.example", token_source=async_src
        )
        aclient._token_manager._clock = lambda: clock[0]

        for _ in range(2):
            with pytest.raises(RemoteSandboxError) as aerr:
                await aclient.create("e2b", image="requested:1")
            assert aerr.value.code == "invalid_response"
            assert aerr.value.outcome == "unknown"
        assert len(async_src.approval_requests) == 1

        arecovered = await aclient.create("e2b", image="requested:1")
        assert arecovered.id == "sbx_async_recovered"
        assert len(async_src.approval_requests) == 1
        assert async_calls[2].data == approved_body
        assert async_calls[2].get_header("Idempotency-key") == approved_key

        afresh = await aclient.create("e2b", image="requested:1")
        assert afresh.id == "sbx_async_fresh"
        assert len(async_src.approval_requests) == 2

    asyncio.run(_run_async())
