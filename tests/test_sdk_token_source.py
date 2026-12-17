"""Offline tests for caller-provided token sources and automatic refresh."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import logging
import threading
import traceback
import urllib.error
from email.message import Message
from types import SimpleNamespace
from unittest import mock

import pytest

from bespokelabs.sandbox import (
    AsyncTokenSource,
    CreateApprovalRequest,
    ErrorCode,
    JobSpec,
    RemoteJob,
    RemoteJobClient,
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
        RemoteJobClient("https://jobs.example.test")
    with pytest.raises(ValueError, match="api_key"):
        RemoteJobClient("https://jobs.example.test", "")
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
    client = RemoteJobClient("https://jobs.example.test", token_source=src)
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
    client = RemoteJobClient(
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
    client = RemoteJobClient("https://jobs.example.test", token_source=src)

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
    client = RemoteJobClient("https://jobs.example.test", token_source=src)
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
    client = RemoteJobClient("https://jobs.example.test", token_source=src)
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
    client = RemoteJobClient("https://jobs.example.test", token_source=src)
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
    client = RemoteJobClient("https://jobs.example.test", token_source=src)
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
    client = RemoteJobClient("https://jobs.example.test", token_source=src)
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
    client2 = RemoteJobClient("https://jobs.example.test", token_source=src2)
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
    client3 = RemoteJobClient("https://jobs.example.test", token_source=src3)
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
    client = RemoteJobClient("https://jobs.example.test", token_source=src)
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
    client = RemoteJobClient("https://jobs.example.test", token_source=src)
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
    job_client = RemoteJobClient("https://jobs.example.test", token_source=src)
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

    rendered = "\n".join(
        [
            repr(client),
            repr(handle),
            repr(job_client),
            repr(job_handle),
            str(e_appr.value),
            repr(e_appr.value),
            "".join(traceback.format_exception(e_appr.value)),
            str(e_res.value),
            repr(e_res.value),
            "".join(traceback.format_exception(e_res.value)),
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
        client = RemoteJobClient("https://jobs.example.test", token_source=src)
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
    client = RemoteJobClient(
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
