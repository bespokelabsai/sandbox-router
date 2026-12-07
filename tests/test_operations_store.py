"""Storage-independent behaviour of sessions, alerts, retention and health.

Every test takes the ``h`` harness and uses only ``SandboxStore`` protocol
methods, so ``tests/test_operations_store_postgres.py`` reruns them all on
PostgreSQL.
"""

from __future__ import annotations

from datetime import timedelta

import pytest

from bespokelabs.sandbox.control_plane.errors import (
    AuthenticationError,
    NotFoundError,
)
from bespokelabs.sandbox.control_plane.service import ControlPlane
from tests import test_sandbox_record_store as records_suite
from tests.test_sandbox_record_store import T0, at

DAY = 86400


class Harness(records_suite.Harness):
    """The record-store harness; ``store`` is the whole control-plane store."""

    @property
    def ops(self):
        return self.records


@pytest.fixture
def h(tmp_path):
    harness = Harness(tmp_path / "operations.sqlite")
    yield harness
    harness.close()


def test_a_dashboard_session_follows_its_key(h):
    token, csrf, session_id, principal = h.ops.create_web_session(
        h.key.secret, ttl_seconds=600, timestamp=at(0)
    )
    assert token.startswith("bss_") and csrf.startswith("csrf_")
    assert principal.organization_id == h.org

    # Any instance authenticates the session; only digests are stored.
    other = h.store()
    authenticated, authenticated_id = other.authenticate_web_session(
        token, timestamp=at(10)
    )
    assert (authenticated, authenticated_id) == (principal, session_id)
    assert other.validate_session_csrf(session_id, csrf)
    assert not other.validate_session_csrf(session_id, "csrf_wrong")
    assert not other.validate_session_csrf(session_id, None)
    assert not other.validate_session_csrf("ses_missing", csrf)
    assert other.session_csrf_token(session_id) == csrf

    for bad in ("bss_unknown", h.key.secret):
        with pytest.raises(AuthenticationError):
            h.ops.authenticate_web_session(bad, timestamp=at(10))
    with pytest.raises(AuthenticationError):
        h.ops.authenticate_web_session(token, timestamp=at(600))
    with pytest.raises(ValueError):
        h.ops.create_web_session(h.key.secret, ttl_seconds=0)
    with pytest.raises(AuthenticationError):
        h.ops.create_web_session("bsk_live_unknown", ttl_seconds=60)

    h.ops.revoke_web_session(session_id, timestamp=at(20))
    h.ops.revoke_web_session(session_id, timestamp=at(30))
    with pytest.raises(AuthenticationError):
        other.authenticate_web_session(token, timestamp=at(21))
    with pytest.raises(AuthenticationError):
        other.session_csrf_token(session_id)


def test_revoking_a_key_ends_it_and_its_sessions(h):
    token, _, _, _ = h.ops.create_web_session(
        h.key.secret, ttl_seconds=600, timestamp=at(0)
    )
    with pytest.raises(NotFoundError):
        h.ops.revoke_api_key(h.other_org, h.key.id)
    h.ops.revoke_api_key(h.org, h.key.id)
    with pytest.raises(NotFoundError):
        h.ops.revoke_api_key(h.org, h.key.id)
    with pytest.raises(AuthenticationError):
        h.store().authenticate(h.key.secret)
    with pytest.raises(AuthenticationError):
        h.store().authenticate_web_session(token, timestamp=at(1))
    (listed,) = h.ops.list_api_keys(h.org)
    assert listed["id"] == h.key.id and listed["revoked_at"] is not None


def test_audit_history_is_paginated_newest_first_per_tenant(h):
    for index in range(5):
        h.ops.record_audit(
            h.org,
            action=f"action.{index}",
            outcome="success",
            created_at=at(index),
            api_key_id=h.key.id,
            resource_type="sandbox",
            resource_id=f"sbx_{index}",
            details={"status_code": 200, "token": "hide-me"},
        )
    h.ops.record_audit(
        h.other_org, action="other", outcome="denied", created_at=at(9)
    )
    first, next_offset = h.ops.list_audit(h.org, offset=0, limit=2)
    assert [item["action"] for item in first] == ["action.4", "action.3"]
    assert next_offset == 2
    assert first[0]["api_key_name"] == "Launcher"
    assert first[0]["details"] == {"status_code": 200, "token": "[REDACTED]"}
    assert set(first[0]) == {
        "id",
        "action",
        "resource_type",
        "resource_id",
        "outcome",
        "created_at",
        "api_key_id",
        "api_key_name",
        "details",
    }
    rest, end = h.ops.list_audit(h.org, offset=2, limit=10)
    assert [item["action"] for item in rest] == [
        "action.2",
        "action.1",
        "action.0",
    ]
    assert end is None
    (foreign,) = h.ops.list_audit(h.other_org, offset=0, limit=10)[0]
    assert (foreign["action"], foreign["api_key_name"]) == ("other", None)


def test_alert_configuration_is_versioned(h):
    default = h.ops.get_alert_configuration(h.org)
    assert (default.version, default.updated_at) == (1, None)
    assert default.provider_degradation_enabled
    assert default.failed_cleanup_enabled
    assert default.repeated_failures_window_minutes == 60

    def configure(store, when, **changes):
        values = {
            "budget_threshold_percent": 80,
            "repeated_failures_count": 3,
            "repeated_failures_window_minutes": 30,
            "provider_degradation_enabled": False,
            "long_running_secs": 3600,
            "failed_cleanup_enabled": True,
        }
        values.update(changes)
        return store.set_alert_configuration(
            h.org, actor_api_key_id=h.key.id, timestamp=at(when), **values
        )

    first = configure(h.ops, 1)
    assert (first.version, first.updated_at) == (1, at(1))
    assert (first.budget_threshold_percent, first.long_running_secs) == (
        80,
        3600,
    )
    assert first.provider_degradation_enabled is False
    assert first.updated_by_api_key_id == h.key.id
    second = configure(h.store(), 2, budget_threshold_percent=None)
    assert (second.version, second.budget_threshold_percent) == (2, None)
    assert h.ops.get_alert_configuration(h.org) == second
    assert h.ops.get_alert_configuration(h.other_org).version == 1


def test_alerts_are_recorded_once_per_dedupe_key(h):
    def alert(store, key, when, org=None):
        return store.record_alert(
            org or h.org,
            alert_type="failed_cleanup",
            severity="critical",
            message=f"cleanup failed {key}",
            dedupe_key=key,
            created_at=at(when),
            resource_type="sandbox",
            resource_id="sbx_1",
        )

    assert alert(h.ops, "a", 1)
    assert not alert(h.store(), "a", 2)
    assert alert(h.ops, "a", 3, h.other_org)
    assert alert(h.ops, "b", 4)
    items, next_offset = h.ops.list_alerts(h.org, offset=0, limit=1)
    assert next_offset == 1
    assert items[0]["id"].startswith("alt_") and len(items[0]["id"]) > 8
    assert items == [
        {
            "id": items[0]["id"],
            "alert_type": "failed_cleanup",
            "severity": "critical",
            "message": "cleanup failed b",
            "resource_type": "sandbox",
            "resource_id": "sbx_1",
            "created_at": at(4),
        }
    ]
    rest, end = h.ops.list_alerts(h.org, offset=1, limit=5)
    assert ([item["message"] for item in rest], end) == (
        ["cleanup failed a"],
        None,
    )


def test_failed_and_long_running_sandboxes_are_counted_per_tenant(h):
    old = h.create(when=0)
    recent = h.create(when=100)
    creating = h.create(running=False, when=10)
    failing = h.create(when=5)
    h.create(h.other_org, when=0)
    h.records.fail_termination(failing.id, timestamp=at(50), error={})

    assert h.ops.long_running_sandboxes(h.org, started_before=at(20)) == [
        old.id,
        creating.id,
    ]
    assert h.ops.long_running_sandboxes(h.org, started_before=at(100)) == [
        old.id,
        creating.id,
        recent.id,
    ]
    assert h.ops.failed_sandbox_count(h.org, since=at(50)) == 1
    assert h.ops.failed_sandbox_count(h.org, since=at(51)) == 0
    assert h.ops.failed_sandbox_count(h.other_org, since=at(0)) == 0


def test_retention_deletes_only_the_tenants_aged_history(h):
    default = h.ops.get_retention_policy(h.org)
    assert (default.operational_days, default.audit_days) == (90, 365)
    assert (default.version, default.updated_at) == (1, None)
    policy = h.ops.set_retention_policy(
        h.org,
        actor_api_key_id=h.key.id,
        operational_days=10,
        audit_days=20,
        timestamp=at(1),
    )
    assert (policy.version, policy.updated_by_api_key_id) == (1, h.key.id)
    policy = h.store().set_retention_policy(
        h.org,
        actor_api_key_id=h.key.id,
        operational_days=2,
        audit_days=4,
        timestamp=at(2),
    )
    assert (policy.version, policy.operational_days, policy.audit_days) == (
        2,
        2,
        4,
    )

    for org in (h.org, h.other_org):
        for day in (0, 3, 5):
            h.ops.record_alert(
                org,
                alert_type="long_running",
                severity="warning",
                message="m",
                dedupe_key=f"day-{day}",
                created_at=at(day * DAY),
            )
            h.ops.record_audit(
                org,
                action=f"day.{day}",
                outcome="success",
                created_at=at(day * DAY),
            )

    deleted = h.ops.apply_retention(h.org, timestamp=at(6 * DAY))
    assert deleted == {
        "alerts_deleted": 2,
        "denials_deleted": 0,
        "observations_deleted": 0,
        "audit_deleted": 1,
    }
    assert [
        a["created_at"] for a in h.ops.list_alerts(h.org, offset=0, limit=9)[0]
    ] == [at(5 * DAY)]
    assert [
        a["action"] for a in h.ops.list_audit(h.org, offset=0, limit=9)[0]
    ] == [
        "day.5",
        "day.3",
    ]
    # Repeating deletes nothing more, and the other tenant keeps everything.
    assert set(
        h.ops.apply_retention(h.org, timestamp=at(6 * DAY)).values()
    ) == {0}
    assert len(h.ops.list_alerts(h.other_org, offset=0, limit=9)[0]) == 3
    assert len(h.ops.list_audit(h.other_org, offset=0, limit=9)[0]) == 3


def test_provider_health_keeps_the_latest_check(h):
    assert h.ops.list_provider_health() == {}
    h.ops.record_provider_health(
        "daytona",
        status="healthy",
        checked_at=at(1),
        message="ok",
        actor_api_key_id=h.key.id,
    )
    h.store().record_provider_health(
        "daytona",
        status="degraded",
        checked_at=at(2),
        message="slow",
        actor_api_key_id=None,
    )
    h.ops.record_provider_health(
        "e2b",
        status="unconfigured",
        checked_at=at(3),
        message="",
        actor_api_key_id=None,
    )
    assert h.ops.list_provider_health() == {
        "daytona": {
            "backend": "daytona",
            "status": "degraded",
            "checked_at": at(2),
            "message": "slow",
        },
        "e2b": {
            "backend": "e2b",
            "status": "unconfigured",
            "checked_at": at(3),
            "message": "",
        },
    }
    # A check that finished earlier but was written later changes nothing.
    before = h.ops.list_provider_health()
    assert not h.store().record_provider_health(
        "daytona",
        status="healthy",
        checked_at=at(1.5),
        message="late",
        actor_api_key_id=None,
    )
    assert h.ops.list_provider_health() == before
    assert h.ops.record_provider_health(
        "daytona",
        status="healthy",
        checked_at=at(2),
        message="same instant",
        actor_api_key_id=None,
    )
    with pytest.raises(ValueError):
        h.ops.record_provider_health(
            "e2b",
            status="broken",
            checked_at=at(4),
            message="",
            actor_api_key_id=None,
        )


def test_a_stale_provider_check_is_dropped_without_an_alert(tmp_path):
    # The service needs the whole store, so this one runs on SQLite only.
    h = Harness(tmp_path / "service.sqlite")
    service = ControlPlane(
        h.store(),
        allowed_backends={"daytona"},
        provider_settings={"daytona": {"token": "configured"}},
        provider_health_checks={"daytona": lambda _: False},
        supervision_interval_secs=0,
        resource_sampling_interval_secs=0,
        now=lambda: T0,
    )
    principal = h.ops.authenticate(h.key.secret)
    # Another instance finished a later check first.
    h.ops.record_provider_health(
        "daytona",
        status="healthy",
        checked_at=at(60),
        message="ok",
        actor_api_key_id=None,
    )
    service.check_provider_health(principal, "daytona")
    assert h.ops.list_provider_health()["daytona"]["status"] == "healthy"
    assert service.alert_history(principal, offset=0, limit=10)[0] == []

    # The same failing check, when it is the newest, is kept and alerts.
    service._now = lambda: T0 + timedelta(seconds=120)
    service.check_provider_health(principal, "daytona")
    assert h.ops.list_provider_health()["daytona"]["status"] == "degraded"
    (alert,) = service.alert_history(principal, offset=0, limit=10)[0]
    assert alert["alert_type"] == "provider_degradation"
    service.close()
