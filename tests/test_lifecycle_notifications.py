"""Tests for PDK-449: stale-observation alerts, lifecycle overview & client webhooks."""

from __future__ import annotations

import hashlib
import hmac
import json
import socket
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

import pytest
from fastapi.testclient import TestClient

from bespokelabs.sandbox.control_plane.api import create_app
from bespokelabs.sandbox.control_plane.reconciliation import ProviderObservation
from bespokelabs.sandbox.control_plane.service import ControlPlane
from bespokelabs.sandbox.control_plane.store import SQLiteStore
from bespokelabs.sandbox.control_plane.webhooks import (
    WEBHOOK_MAX_PAYLOAD_BYTES,
    build_webhook_payload,
    resolve_webhook_target,
    send_webhook_request,
    sign_webhook_payload,
    validate_webhook_url,
)
from bespokelabs.sandbox.types import SandboxResult

UTC = timezone.utc


class _Clock:

    def __init__(self, start: datetime) -> None:
        self.current = start

    def __call__(self) -> datetime:
        return self.current

    def advance(self, seconds: float) -> datetime:
        self.current = self.current + timedelta(seconds=seconds)
        return self.current


class _FakeRuntime:
    backend_name = "daytona"

    def __init__(self, resource_id: str, *, fail_destroy: bool = False) -> None:
        self.provider_resource_id = resource_id
        self._fail_destroy = fail_destroy

    def execute_code(
        self, code: str, language: str = "python"
    ) -> SandboxResult:
        del language
        return SandboxResult(stdout=code)

    def execute_command(self, command: str, args=None) -> SandboxResult:
        del args
        return SandboxResult(stdout=command)

    def estimate_compute_cost(self, elapsed_secs: float) -> float:
        del elapsed_secs
        return 0.0

    def destroy(self) -> None:
        if self._fail_destroy:
            raise RuntimeError("provider destroy failed")


class _FakeFactory:

    def __init__(self, *, fail_destroy: bool = False) -> None:
        self.calls = 0
        self.fail_destroy = fail_destroy

    def __call__(self, backend: str, **config: object) -> _FakeRuntime:
        del backend, config
        self.calls += 1
        return _FakeRuntime(f"res-{self.calls}", fail_destroy=self.fail_destroy)


class _FakeReconciler:

    def __init__(self) -> None:
        self.observations: dict[str, list[ProviderObservation]] = {}
        self.lookup_results: dict[str, ProviderObservation | None] = {}

    def list_resources(self, organization_id: str) -> list[ProviderObservation]:
        return list(self.observations.get(organization_id, ()))

    def get_resource(
        self, organization_id: str, provider_resource_id: str
    ) -> ProviderObservation | None:
        return self.lookup_results.get(provider_resource_id)


def _public_resolver(host: str, port: int) -> list[str]:
    del host, port
    return ["93.184.216.34"]


def _make_cp_and_client(
    tmp_path: Path,
    *,
    clock: _Clock,
    reconciler: _FakeReconciler | None = None,
    factory: _FakeFactory | None = None,
    webhook_sender=None,
):
    store = SQLiteStore(tmp_path / "notif.sqlite", key_pepper="notif-pepper")
    cp = ControlPlane(
        store,
        sandbox_factory=factory or _FakeFactory(),
        allowed_backends=["daytona", "modal"],
        provider_reconcilers={"daytona": reconciler or _FakeReconciler()},
        supervision_interval_secs=0,
        resource_sampling_interval_secs=0,
        webhook_url_resolver=_public_resolver,
        webhook_sender=webhook_sender,
        now=clock,
    )
    app = create_app(cp)
    return store, cp, TestClient(app)


def test_alert_configuration_and_stale_observation_emission(tmp_path: Path):
    clock = _Clock(datetime(2026, 6, 1, 12, 0, tzinfo=UTC))
    reconciler = _FakeReconciler()
    _, cp, client = _make_cp_and_client(
        tmp_path, clock=clock, reconciler=reconciler
    )
    org, key = cp.bootstrap_organization("Acme")
    headers = {"Authorization": f"Bearer {key.secret}"}

    # Defaults are backward-compatible
    default_cfg = client.get("/v1/alerts/configuration", headers=headers)
    assert default_cfg.status_code == 200
    body = default_cfg.json()
    assert body["unexpected_exit_enabled"] is True
    assert body["stale_observation_secs"] is None

    # Update alert configuration with stale_observation_secs
    updated = client.put(
        "/v1/alerts/configuration",
        headers=headers,
        json={
            "unexpected_exit_enabled": True,
            "stale_observation_secs": 120,
        },
    )
    assert updated.status_code == 200
    assert updated.json()["stale_observation_secs"] == 120

    principal = cp.authenticate(key.secret, "*")
    sbx_stale = cp.create_sandbox(principal, backend="daytona", config={})
    clock.advance(180)
    sbx_fresh = cp.create_sandbox(principal, backend="daytona", config={})

    alerts_resp = client.get("/v1/alerts", headers=headers)
    assert alerts_resp.status_code == 200
    stale_alerts = [
        item
        for item in alerts_resp.json()["items"]
        if item["alert_type"] == "stale_observation"
    ]
    assert [item["resource_id"] for item in stale_alerts] == [sbx_stale.id]
    assert sbx_fresh.id not in [item["resource_id"] for item in stale_alerts]

    # Legacy PUT omitting unexpected_exit_enabled and stale_observation_secs preserves them
    preserved = client.put(
        "/v1/alerts/configuration",
        headers=headers,
        json={"budget_threshold_percent": 80},
    )
    assert preserved.status_code == 200
    assert preserved.json()["budget_threshold_percent"] == 80
    assert preserved.json()["unexpected_exit_enabled"] is True
    assert preserved.json()["stale_observation_secs"] == 120

    # First verify unexpected_exit IS emitted while enabled (non-vacuous baseline)
    sbx_emit = cp.create_sandbox(principal, backend="daytona", config={})
    clock.advance(5)
    reconciler.observations[org["id"]] = [
        ProviderObservation(
            observation_id="obs-stale-running",
            provider_resource_id=sbx_stale.provider_resource_id,
            status="running",
            observed_at=clock.current.isoformat(),
            organization_id=org["id"],
            backend="daytona",
        ),
        ProviderObservation(
            observation_id="obs-fresh-running",
            provider_resource_id=sbx_fresh.provider_resource_id,
            status="running",
            observed_at=clock.current.isoformat(),
            organization_id=org["id"],
            backend="daytona",
        ),
        ProviderObservation(
            observation_id="obs-enabled-fail",
            provider_resource_id=sbx_emit.provider_resource_id,
            status="failed",
            observed_at=clock.current.isoformat(),
            organization_id=org["id"],
            backend="daytona",
        ),
    ]
    cp.reconcile(principal, "daytona")
    alerts_enabled = client.get("/v1/alerts", headers=headers).json()["items"]
    assert [
        a["resource_id"]
        for a in alerts_enabled
        if a["alert_type"] == "unexpected_exit"
    ] == [sbx_emit.id]

    # Disabling unexpected_exit_enabled suppresses unexpected_exit for subsequent failures
    client.put(
        "/v1/alerts/configuration",
        headers=headers,
        json={
            "unexpected_exit_enabled": False,
            "stale_observation_secs": 120,
        },
    )
    clock.advance(5)
    reconciler.observations[org["id"]] = [
        ProviderObservation(
            observation_id="obs-stale-running-2",
            provider_resource_id=sbx_stale.provider_resource_id,
            status="running",
            observed_at=clock.current.isoformat(),
            organization_id=org["id"],
            backend="daytona",
        ),
        ProviderObservation(
            observation_id="obs-suppressed",
            provider_resource_id=sbx_fresh.provider_resource_id,
            status="failed",
            observed_at=clock.current.isoformat(),
            organization_id=org["id"],
            backend="daytona",
        ),
    ]
    cp.reconcile(principal, "daytona")
    alerts_after = client.get("/v1/alerts", headers=headers).json()["items"]
    assert [
        a["resource_id"]
        for a in alerts_after
        if a["alert_type"] == "unexpected_exit"
    ] == [sbx_emit.id]


def test_lifecycle_overview_filtering_redaction_and_tenant_isolation(
    tmp_path: Path,
):
    clock = _Clock(datetime(2026, 6, 1, 12, 0, tzinfo=UTC))
    reconciler = _FakeReconciler()
    factory = _FakeFactory(fail_destroy=True)
    store, cp, client = _make_cp_and_client(
        tmp_path, clock=clock, reconciler=reconciler, factory=factory
    )
    org_a, key_a = cp.bootstrap_organization("Tenant A")
    org_b, key_b = cp.bootstrap_organization("Tenant B")
    principal_a = cp.authenticate(key_a.secret, "*")
    principal_b = cp.authenticate(key_b.secret, "*")
    headers_a = {"Authorization": f"Bearer {key_a.secret}"}
    headers_b = {"Authorization": f"Bearer {key_b.secret}"}

    # Tenant A: unexpected_exit + failed_cleanup + stale_observation + provider_missing
    sbx_crash = cp.create_sandbox(principal_a, backend="daytona", config={})
    sbx_missing = cp.create_sandbox(principal_a, backend="daytona", config={})
    sbx_stale = cp.create_sandbox(principal_a, backend="modal", config={})
    sbx_cleanup = cp.create_sandbox(
        principal_a, backend="daytona", config={"timeout_secs": 10}
    )

    # Tenant B: crashed sandbox that Tenant A must never see
    sbx_other = cp.create_sandbox(principal_b, backend="daytona", config={})

    clock.advance(60)
    reconciler.observations[org_a["id"]] = [
        ProviderObservation(
            observation_id="obs-a-crash",
            provider_resource_id=sbx_crash.provider_resource_id,
            status="failed",
            observed_at=clock.current.isoformat(),
            organization_id=org_a["id"],
            backend="daytona",
        ),
        ProviderObservation(
            observation_id="obs-a-cleanup-still-running",
            provider_resource_id=sbx_cleanup.provider_resource_id,
            status="running",
            observed_at=clock.current.isoformat(),
            organization_id=org_a["id"],
            backend="daytona",
        ),
    ]
    reconciler.lookup_results[sbx_missing.provider_resource_id] = None
    reconciler.observations[org_b["id"]] = [
        ProviderObservation(
            observation_id="obs-b-crash",
            provider_resource_id=sbx_other.provider_resource_id,
            status="failed",
            observed_at=clock.current.isoformat(),
            organization_id=org_b["id"],
            backend="daytona",
        ),
    ]
    cp.run_watchdog_once()

    # Inject a Bearer token in error column to confirm redaction
    with store.connect() as conn:
        conn.execute(
            "UPDATE sandboxes SET error=? WHERE id=?",
            ("crash detail Bearer example-bearer-value-123", sbx_crash.id),
        )

    all_a = client.get(
        "/v1/lifecycle/overview?stale_secs=30", headers=headers_a
    )
    assert all_a.status_code == 200
    items_a = all_a.json()["items"]
    ids_a = {item["sandbox_id"] for item in items_a}
    assert {sbx_crash.id, sbx_missing.id, sbx_stale.id, sbx_cleanup.id} <= ids_a
    assert sbx_other.id not in ids_a

    crash_item = next(i for i in items_a if i["sandbox_id"] == sbx_crash.id)
    assert "unexpected_exit" in crash_item["issue_types"]
    assert "example-bearer-value-123" not in (crash_item["error_summary"] or "")
    assert "[REDACTED]" in (crash_item["error_summary"] or "")

    # Filter by issue_type=provider_missing
    missing_resp = client.get(
        "/v1/lifecycle/overview?issue_type=provider_missing", headers=headers_a
    )
    assert missing_resp.status_code == 200
    assert [i["sandbox_id"] for i in missing_resp.json()["items"]] == [
        sbx_missing.id
    ]

    # Filter by issue_type=failed_cleanup and resource_hold
    cleanup_resp = client.get(
        "/v1/lifecycle/overview?issue_type=failed_cleanup", headers=headers_a
    )
    assert cleanup_resp.status_code == 200
    assert [i["sandbox_id"] for i in cleanup_resp.json()["items"]] == [
        sbx_cleanup.id
    ]
    hold_resp = client.get(
        "/v1/lifecycle/overview?issue_type=resource_hold", headers=headers_a
    )
    assert hold_resp.status_code == 200
    assert [i["sandbox_id"] for i in hold_resp.json()["items"]] == [
        sbx_cleanup.id
    ]

    # Filter by backend=modal & stale_secs=30
    modal_resp = client.get(
        "/v1/lifecycle/overview?backend=modal&stale_secs=30&issue_type=stale_observation",
        headers=headers_a,
    )
    assert modal_resp.status_code == 200
    assert [i["sandbox_id"] for i in modal_resp.json()["items"]] == [
        sbx_stale.id
    ]

    # Provisioning failure (running_at IS NULL) must NOT be classified as unexpected_exit
    prov_failed = store.create_sandbox(
        org_a["id"],
        "daytona",
        {},
    )
    store.mark_lifecycle(
        prov_failed.id,
        "failed",
        clock.current.isoformat(),
    )
    unexpected_a = client.get(
        "/v1/lifecycle/overview?issue_type=unexpected_exit", headers=headers_a
    )
    assert unexpected_a.status_code == 200
    assert prov_failed.id not in [
        i["sandbox_id"] for i in unexpected_a.json()["items"]
    ]

    # Tenant B only sees its own crashed sandbox
    b_resp = client.get("/v1/lifecycle/overview", headers=headers_b)
    assert b_resp.status_code == 200
    assert [i["sandbox_id"] for i in b_resp.json()["items"]] == [sbx_other.id]


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://hooks.example.com/events",
        "ftp://hooks.example.com/events",
        "https://127.0.0.1/hook",
        "https://10.0.0.1/hook",
        "https://172.16.0.5/hook",
        "https://192.168.1.10/hook",
        "https://169.254.169.254/latest/meta-data/",
        "https://[::1]/hook",
        "https://localhost/hook",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://user:pass@hooks.example.com/hook",
    ],
)
def test_webhook_url_ssrf_and_scheme_rejection(bad_url: str):
    with pytest.raises(ValueError):
        validate_webhook_url(bad_url)


def test_webhook_url_dns_failure_fails_closed_and_ip_pinning():
    # DNS resolution failure fails closed
    def _failing_dns(host: str, port: int):
        del host, port
        raise socket.gaierror("DNS lookup failed")

    with pytest.raises(ValueError, match="could not be resolved"):
        validate_webhook_url(
            "https://unresolvable.example.com/hook", resolver=_failing_dns
        )
    with pytest.raises(ValueError, match="could not be resolved"):
        validate_webhook_url(
            "https://empty.example.com/hook", resolver=lambda h, p: []
        )

    # DNS resolving to private IP is rejected
    with pytest.raises(ValueError, match="disallowed IP"):
        validate_webhook_url(
            "https://rebind.example.com/hook",
            resolver=lambda host, port: ["10.20.30.40"],
        )

    scheme, host, port, path, pinned_ip = resolve_webhook_target(
        "https://hooks.example.com/events?v=1",
        resolver=lambda h, p: ["93.184.216.34"],
    )
    assert (scheme, host, port, path, pinned_ip) == (
        "https",
        "hooks.example.com",
        443,
        "/events?v=1",
        "93.184.216.34",
    )

    assert (
        validate_webhook_url(
            "http://127.0.0.1:8080/hook", allow_insecure_local=True
        )
        == "http://127.0.0.1:8080/hook"
    )

    # send_webhook_request pins TCP target to validated IP, sets Host + SNI, rejects 3xx
    connections: list[dict[str, object]] = []

    class _FakeResp:
        status = 302
        reason = "Found"
        headers = {"Location": "https://other.example/redirect"}

        def getheader(self, name: str, default=None):
            return self.headers.get(name, default)

        def read(self, n: int = -1) -> bytes:
            del n
            return b""

    class _FakePinnedConn:

        def __init__(self, pinned_ip, port, *, server_hostname, timeout):
            self._record: dict[str, object] = {
                "pinned_ip": pinned_ip,
                "port": port,
                "server_hostname": server_hostname,
                "timeout": timeout,
            }
            connections.append(self._record)

        def request(self, method, path, body=None, headers=None):
            self._record["method"] = method
            self._record["path"] = path
            self._record["headers"] = dict(headers or {})

        def getresponse(self):
            return _FakeResp()

        def close(self):
            self._record["closed"] = True

    with mock.patch(
        "bespokelabs.sandbox.control_plane.webhooks._PinnedHTTPSConnection",
        _FakePinnedConn,
    ):
        status, err = send_webhook_request(
            "https://hooks.example.com/events",
            b'{"ok":true}',
            {"Content-Type": "application/json"},
            resolver=lambda h, p: ["93.184.216.34"],
        )
    assert status == 302
    assert err == "HTTP redirects are disabled for webhook deliveries"
    assert len(connections) == 1
    captured_conn = connections[0]
    assert captured_conn["pinned_ip"] == "93.184.216.34"
    assert captured_conn["server_hostname"] == "hooks.example.com"
    assert captured_conn["headers"]["Host"] == "hooks.example.com"
    assert captured_conn["closed"] is True


def test_webhook_payload_redaction_and_4kib_cap():
    envelope, raw = build_webhook_payload(
        event_id="evt-1",
        event_type="unexpected_exit",
        organization_id="org-1",
        sandbox_id="sbx-1",
        backend="daytona",
        occurred_at="2026-06-01T12:00:00+00:00",
        details={
            "authorization": "example-header-val",
            "api_key": "example-key-val",
            "note": "Bearer example-token-xyz",
            "huge_blob": "x" * 10000,
        },
    )
    assert len(raw) <= WEBHOOK_MAX_PAYLOAD_BYTES
    parsed = json.loads(raw.decode("utf-8"))
    assert parsed["event_id"] == "evt-1"
    assert "example-header-val" not in raw.decode("utf-8")
    assert "example-key-val" not in raw.decode("utf-8")
    assert "example-token-xyz" not in raw.decode("utf-8")
    assert envelope["event_type"] == "unexpected_exit"


def test_webhook_crud_signing_retries_and_dead_letter(tmp_path: Path):
    clock = _Clock(datetime(2026, 6, 1, 12, 0, tzinfo=UTC))
    reconciler = _FakeReconciler()
    store, cp, client = _make_cp_and_client(
        tmp_path, clock=clock, reconciler=reconciler
    )
    org_a, key_a = cp.bootstrap_organization("Tenant A")
    _, key_b = cp.bootstrap_organization("Tenant B")
    headers_a = {"Authorization": f"Bearer {key_a.secret}"}
    headers_b = {"Authorization": f"Bearer {key_b.secret}"}

    # Reject SSRF URL at API boundary
    bad = client.post(
        "/v1/webhooks",
        headers=headers_a,
        json={"url": "http://169.254.169.254/latest"},
    )
    assert bad.status_code == 422

    # Create valid subscription
    created = client.post(
        "/v1/webhooks",
        headers=headers_a,
        json={
            "url": "https://hooks.example.com/lifecycle",
            "event_types": ["unexpected_exit", "stale_observation"],
        },
    )
    assert created.status_code == 200
    wh = created.json()
    signing_secret = wh["signing_secret"]
    assert signing_secret

    # GET /v1/webhooks does not expose signing_secret and is tenant-scoped
    listed_a = client.get("/v1/webhooks", headers=headers_a).json()["items"]
    assert len(listed_a) == 1
    assert "signing_secret" not in listed_a[0]
    assert client.get("/v1/webhooks", headers=headers_b).json()["items"] == []

    # Tenant B cannot delete Tenant A's webhook
    cross_del = client.delete(f"/v1/webhooks/{wh['id']}", headers=headers_b)
    assert cross_del.status_code == 404

    # Trigger unexpected_exit -> enqueues webhook delivery
    principal_a = cp.authenticate(key_a.secret, "*")
    sbx = cp.create_sandbox(principal_a, backend="daytona", config={})
    clock.advance(30)
    reconciler.observations[org_a["id"]] = [
        ProviderObservation(
            observation_id="obs-wh-1",
            provider_resource_id=sbx.provider_resource_id,
            status="failed",
            observed_at=clock.current.isoformat(),
            organization_id=org_a["id"],
            backend="daytona",
        )
    ]
    cp.reconcile(principal_a, "daytona")

    captured: list[tuple[str, bytes, dict[str, str]]] = []

    def _failing_sender(url, body, hdrs):
        captured.append((url, body, dict(hdrs)))
        return 503, "upstream unavailable"

    # Attempt 1 -> retried with 5s backoff
    d1 = cp.dispatch_pending_webhooks(
        sender=_failing_sender, max_attempts=3, base_backoff_secs=5.0
    )
    assert d1 == {
        "attempted": 1,
        "delivered": 0,
        "retried": 1,
        "dead_lettered": 0,
    }
    assert len(captured) == 1
    sent_url, sent_body, sent_headers = captured[0]
    assert sent_url == "https://hooks.example.com/lifecycle"
    expected_sig = (
        "sha256="
        + hmac.new(
            signing_secret.encode("utf-8"), sent_body, hashlib.sha256
        ).hexdigest()
    )
    assert sent_headers["X-Bespoke-Signature"] == expected_sig
    assert sent_headers["X-Bespoke-Signature"] == sign_webhook_payload(
        signing_secret, sent_body
    )
    assert sent_headers["X-Bespoke-Event-Id"]
    assert sent_headers["X-Bespoke-Delivery-Id"]

    # Too early for retry -> 0 attempted
    clock.advance(3)
    d_early = cp.dispatch_pending_webhooks(
        sender=_failing_sender, max_attempts=3, base_backoff_secs=5.0
    )
    assert d_early["attempted"] == 0

    # Attempt 2 (after 5s) -> retried with 10s backoff
    clock.advance(3)
    d2 = cp.dispatch_pending_webhooks(
        sender=_failing_sender, max_attempts=3, base_backoff_secs=5.0
    )
    assert d2["retried"] == 1

    # Attempt 3 (after 10s) -> transitions to dead_letter
    clock.advance(11)
    d3 = cp.dispatch_pending_webhooks(
        sender=_failing_sender, max_attempts=3, base_backoff_secs=5.0
    )
    assert d3["dead_lettered"] == 1

    deliveries = store.list_webhook_deliveries(org_a["id"])
    assert len(deliveries) == 1
    assert deliveries[0]["status"] == "dead_letter"
    assert deliveries[0]["attempt_count"] == 3
    assert deliveries[0]["last_status_code"] == 503

    # Trigger stale_observation and verify successful delivery
    client.put(
        "/v1/alerts/configuration",
        headers=headers_a,
        json={"stale_observation_secs": 30},
    )
    cp.create_sandbox(principal_a, backend="modal", config={})
    clock.advance(60)
    cp.alert_history(principal_a, offset=0, limit=50)

    d_ok = cp.dispatch_pending_webhooks(sender=lambda u, b, h: (200, None))
    assert d_ok["delivered"] == 1

    # Delete webhook cleanly
    deleted = client.delete(f"/v1/webhooks/{wh['id']}", headers=headers_a)
    assert deleted.status_code == 200
    assert client.get("/v1/webhooks", headers=headers_a).json()["items"] == []


def test_webhook_atomic_claim_cas_and_watchdog_dispatch(tmp_path: Path):
    clock = _Clock(datetime(2026, 6, 1, 12, 0, tzinfo=UTC))
    reconciler = _FakeReconciler()
    delivered_events: list[str] = []

    def _recording_sender(url, body, hdrs):
        del url, body
        delivered_events.append(hdrs["X-Bespoke-Event-Id"])
        return 200, None

    store, cp, client = _make_cp_and_client(
        tmp_path,
        clock=clock,
        reconciler=reconciler,
        webhook_sender=_recording_sender,
    )
    org, key = cp.bootstrap_organization("Tenant A")
    headers = {"Authorization": f"Bearer {key.secret}"}
    principal = cp.authenticate(key.secret, "*")

    client.post(
        "/v1/webhooks",
        headers=headers,
        json={"url": "https://hooks.example.com/events"},
    )

    # Verify simultaneous claims via Barrier(2) never double-claim a delivery
    enqueued = store.enqueue_webhook_events(
        org["id"],
        event_id="evt-cas-1",
        event_type="unexpected_exit",
        payload_json='{"event_id":"evt-cas-1"}',
        created_at=clock.current.isoformat(),
    )
    assert enqueued == 1
    lease_end = (clock.current + timedelta(seconds=60)).isoformat()
    barrier = threading.Barrier(2)
    claim_results: list[list[dict]] = [[], []]
    errors: list[BaseException] = []

    def _claim_worker(idx: int) -> None:
        try:
            barrier.wait()
            claim_results[idx] = store.claim_due_webhook_deliveries(
                now=clock.current.isoformat(),
                claim_token=f"tok-{idx}",
                lease_expires_at=lease_end,
                max_attempts=3,
                limit=10,
            )
        except BaseException as exc:
            errors.append(exc)

    t0 = threading.Thread(target=_claim_worker, args=(0,))
    t1 = threading.Thread(target=_claim_worker, args=(1,))
    t0.start()
    t1.start()
    t0.join()
    t1.join()
    assert not errors
    assert len(claim_results[0]) + len(claim_results[1]) == 1
    winner = claim_results[0] or claim_results[1]
    assert winner[0]["attempt_count"] == 1
    # Wrong claim token cannot update delivery
    assert (
        store.update_webhook_delivery(
            winner[0]["delivery_id"],
            expected_claim_token="wrong-token",
            status="dead_letter",
            attempt_count=1,
            next_attempt_at=clock.current.isoformat(),
            updated_at=clock.current.isoformat(),
        )
        is False
    )
    # After lease expires, watchdog reclaims and delivers automatically
    clock.advance(65)
    sbx = cp.create_sandbox(principal, backend="daytona", config={})
    reconciler.observations[org["id"]] = [
        ProviderObservation(
            observation_id="obs-wd-wh",
            provider_resource_id=sbx.provider_resource_id,
            status="running",
            observed_at=clock.current.isoformat(),
            organization_id=org["id"],
            backend="daytona",
        )
    ]
    wd = cp.run_watchdog_once()
    assert wd["webhooks_delivered"] == 1
    assert delivered_events == ["evt-cas-1"]

    # Expired delivering row at max_attempts auto-dead-letters on next claim
    store.enqueue_webhook_events(
        org["id"],
        event_id="evt-crash-dlq",
        event_type="unexpected_exit",
        payload_json='{"event_id":"evt-crash-dlq"}',
        created_at=clock.current.isoformat(),
    )
    claimed_once = store.claim_due_webhook_deliveries(
        now=clock.current.isoformat(),
        claim_token="tok-crash",
        lease_expires_at=(clock.current + timedelta(seconds=30)).isoformat(),
        max_attempts=1,
        limit=10,
    )
    assert len(claimed_once) == 1
    assert claimed_once[0]["attempt_count"] == 1
    # Before lease expiry, another claim does NOT dead-letter the live delivery
    before_expiry = store.claim_due_webhook_deliveries(
        now=clock.current.isoformat(),
        claim_token="tok-too-early",
        lease_expires_at=(clock.current + timedelta(seconds=30)).isoformat(),
        max_attempts=1,
        limit=10,
    )
    assert before_expiry == []
    live_rows = [
        d
        for d in store.list_webhook_deliveries(org["id"])
        if d["event_id"] == "evt-crash-dlq"
    ]
    assert len(live_rows) == 1
    assert live_rows[0]["status"] == "delivering"
    clock.advance(35)
    reclaimed = store.claim_due_webhook_deliveries(
        now=clock.current.isoformat(),
        claim_token="tok-reclaim",
        lease_expires_at=(clock.current + timedelta(seconds=30)).isoformat(),
        max_attempts=1,
        limit=10,
    )
    assert reclaimed == []
    dlq_rows = [
        d
        for d in store.list_webhook_deliveries(org["id"])
        if d["event_id"] == "evt-crash-dlq"
    ]
    assert len(dlq_rows) == 1
    assert dlq_rows[0]["status"] == "dead_letter"

    # Lease TTL must strictly exceed timeout_secs
    with pytest.raises(ValueError, match="lease_ttl_secs"):
        cp.dispatch_pending_webhooks(lease_ttl_secs=5.0, timeout_secs=10.0)
    with pytest.raises(ValueError, match="lease_ttl_secs"):
        cp.dispatch_pending_webhooks(lease_ttl_secs=10.0, timeout_secs=10.0)
