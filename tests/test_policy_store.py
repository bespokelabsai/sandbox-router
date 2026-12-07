"""Storage-independent behaviour of organization policies at creation.

Every test takes the ``h`` harness and uses only ``SandboxStore`` protocol
methods, so ``tests/test_policy_store_postgres.py`` reruns them all on
PostgreSQL.
"""

from __future__ import annotations

from decimal import Decimal

import pytest

from bespokelabs.sandbox.control_plane.errors import PolicyDeniedError
from tests import test_sandbox_record_store as records_suite
from tests.test_sandbox_record_store import at


class Harness(records_suite.Harness):

    def policy(self, org=None, when=0, **limits):
        values = {
            "max_concurrent_sandboxes": None,
            "hourly_spend_limit_usd": None,
            "daily_spend_limit_usd": None,
            "allowed_backends": None,
            "allowed_gpu_types": None,
            "max_sandbox_lifetime_secs": None,
        }
        values.update(limits)
        return self.records.set_policy(
            org or self.org,
            actor_api_key_id=self.key.id,
            timestamp=at(when),
            **values,
        )

    def claim(self, store=None, org=None, backend="local", key=None, **config):
        return (store or self.records).claim_sandbox_creation(
            org or self.org,
            backend,
            config,
            idempotency_key=key,
            timestamp=at(10),
            creator_api_key_id=self.key.id,
            enforce_policy=True,
        )


@pytest.fixture
def h(tmp_path):
    harness = Harness(tmp_path / "policies.sqlite")
    yield harness
    harness.close()


def test_policy_is_versioned_and_normalized(h):
    default = h.records.get_policy(h.org)
    assert (default.version, default.updated_at) == (1, None)
    assert default.max_concurrent_sandboxes is None
    assert default.allowed_backends is None

    first = h.policy(
        max_concurrent_sandboxes=2,
        hourly_spend_limit_usd=Decimal("1.50"),
        allowed_backends=["local", "docker", "local"],
        allowed_gpu_types=[],
        max_sandbox_lifetime_secs=600,
        when=1,
    )
    assert (first.version, first.updated_at) == (1, at(1))
    assert first.updated_by_api_key_id == h.key.id
    assert first.allowed_backends == ("docker", "local")
    assert first.allowed_gpu_types == ()
    assert first.hourly_spend_limit_usd == "1.50"
    assert first.daily_spend_limit_usd is None
    second = h.policy(max_concurrent_sandboxes=5, when=2)
    assert (second.version, second.max_concurrent_sandboxes) == (2, 5)
    assert second.allowed_backends is None
    assert h.store().get_policy(h.org) == second
    assert h.records.get_policy(h.other_org).version == 1


def test_without_a_policy_every_creation_is_allowed(h):
    for _ in range(3):
        _, claimed = h.claim(gpu="any")
        assert claimed


@pytest.mark.parametrize(
    ("limits", "request_config", "backend", "policy", "current", "limit"),
    [
        (
            {"allowed_backends": ["docker"]},
            {},
            "local",
            "allowed_backends",
            "local",
            "docker",
        ),
        (
            {"allowed_gpu_types": ["a10"]},
            {"gpu": "h100"},
            "local",
            "allowed_gpu_types",
            "h100",
            "a10",
        ),
        (
            {"max_sandbox_lifetime_secs": 60},
            {},
            "local",
            "max_sandbox_lifetime_secs",
            None,
            60,
        ),
        (
            {"max_sandbox_lifetime_secs": 60},
            {"timeout_secs": 61},
            "local",
            "max_sandbox_lifetime_secs",
            61,
            60,
        ),
        (
            {"max_concurrent_sandboxes": 0},
            {},
            "local",
            "max_concurrent_sandboxes",
            0,
            0,
        ),
    ],
)
def test_a_denied_creation_claims_nothing(
    h, limits, request_config, backend, policy, current, limit
):
    h.policy(**limits)
    with pytest.raises(PolicyDeniedError) as denied:
        h.claim(backend=backend, **request_config)
    assert (denied.value.policy, denied.value.current, denied.value.limit) == (
        policy,
        current,
        limit,
    )
    assert h.records.list_sandboxes(h.org) == []
    # The other organization has no policy and is unaffected.
    record, claimed = h.claim(
        org=h.other_org, backend=backend, **request_config
    )
    assert claimed and record.organization_id == h.other_org
    assert [r.id for r in h.records.list_sandboxes(h.other_org)] == [record.id]
    assert h.records.list_sandboxes(h.org) == []


def test_allowed_requests_pass_every_rule(h):
    h.policy(
        max_concurrent_sandboxes=1,
        allowed_backends=["local"],
        allowed_gpu_types=["a10"],
        max_sandbox_lifetime_secs=60,
    )
    record, claimed = h.claim(gpu="a10", timeout_secs=60)
    assert claimed and record.status == "creating"


def test_the_concurrent_limit_counts_everything_that_may_still_run(h):
    h.policy(max_concurrent_sandboxes=2)
    first, _ = h.claim(key="first")
    second, _ = h.claim()
    with pytest.raises(PolicyDeniedError) as denied:
        h.claim()
    assert (denied.value.current, denied.value.limit) == (2, 2)
    # Replaying a creation that was already admitted is not a new sandbox.
    replayed, claimed = h.claim(store=h.store(), key="first")
    assert (replayed.id, claimed) == (first.id, False)

    # A failed sandbox whose resource may still exist keeps its slot...
    h.records.complete_sandbox_creation(
        second.id, status="failed", cleanup_status="unknown"
    )
    with pytest.raises(PolicyDeniedError):
        h.claim()
    # ...and one that is known to be gone frees it.
    h.records.mark_lifecycle(second.id, "destroyed", at(20))
    third, claimed = h.claim()
    assert claimed
    h.records.complete_sandbox_creation(third.id, status="running")
    h.records.begin_termination(h.org, third.id, timestamp=at(30))
    with pytest.raises(PolicyDeniedError):
        h.claim()
