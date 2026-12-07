"""Storage-independent behaviour of lifecycle cost and reconciliation.

Every test takes the ``h`` harness and uses only ``SandboxStore`` protocol
methods plus the harness's two readers, so
``tests/test_accounting_store_postgres.py`` reruns them all on PostgreSQL.
"""

from __future__ import annotations

from decimal import Decimal

import pytest

from bespokelabs.sandbox.control_plane.errors import (
    NotFoundError,
    PolicyDeniedError,
)
from bespokelabs.sandbox.control_plane.reconciliation import ProviderObservation
from tests import test_sandbox_record_store as records_suite
from tests.test_sandbox_record_store import T0, at

COST_FIELDS = (
    "billable_seconds",
    "estimated_cost_usd",
    "provider_reported_cost_usd",
    "effective_cost_usd",
    "customer_cost_usd",
    "currency",
    "pricing_source",
    "cost_state",
    "updated_at",
)
LEDGER_FIELDS = (
    "observation_id",
    "provider_delta_usd",
    "customer_delta_usd",
    "cost_state",
    "created_at",
    "billable_seconds_delta",
)
OBSERVATION_FIELDS = (
    "observation_id",
    "provider_resource_id",
    "status",
    "observed_at",
    "provider_cost_usd",
    "currency",
    "missing",
)


class Harness(records_suite.Harness):
    """Adds direct reads of the accounting tables, which have no API yet."""

    placeholder = "?"

    def query(self, statement: str, parameters: tuple) -> list[tuple]:
        connection = self.records.connect()
        try:
            return [
                tuple(row) for row in connection.execute(statement, parameters)
            ]
        finally:
            connection.close()

    def table(self, name: str, fields: tuple, sandbox_id: str, order: str):
        return self.query(
            f"SELECT {', '.join(fields)} FROM {name} "
            f"WHERE sandbox_id={self.placeholder} ORDER BY {order}",
            (sandbox_id,),
        )

    def cost(self, sandbox_id: str) -> dict | None:
        rows = self.table(
            "lifecycle_costs", COST_FIELDS, sandbox_id, "sandbox_id"
        )
        return dict(zip(COST_FIELDS, rows[0], strict=True)) if rows else None

    def ledger(self, sandbox_id: str) -> list[tuple]:
        return self.table(
            "lifecycle_ledger_entries",
            LEDGER_FIELDS,
            sandbox_id,
            "created_at, observation_id",
        )

    def observations(self, sandbox_id: str) -> list[tuple]:
        return self.table(
            "provider_observations",
            OBSERVATION_FIELDS,
            sandbox_id,
            "observed_at, observation_id",
        )

    def priced(self, rate="3.6", org=None, when=0.0):
        """Create a running sandbox billed at *rate* dollars per hour."""
        record, _ = self.records.claim_sandbox_creation(
            org or self.org,
            "local",
            {},
            timestamp=at(when),
            hourly_rate_usd=Decimal(rate),
        )
        self.records.complete_sandbox_creation(
            record.id,
            status="running",
            provider_resource_id=f"provider-{record.id}",
            timestamp=at(when),
        )
        return self.records.get_sandbox_internal(record.id)

    def estimate(self, sandbox, seconds, name, store=None, org=None):
        """Post the local estimate for the first *seconds* of a sandbox."""
        return (store or self.records).record_lifecycle_cost(
            organization_id=org or self.org,
            sandbox_id=sandbox.id,
            observation_id=name,
            billable_seconds=Decimal(seconds),
            estimated_cost_usd=Decimal(seconds)
            * Decimal(sandbox.hourly_rate_usd)
            / Decimal(3600),
            provider_reported_cost_usd=None,
            customer_markup=Decimal("2"),
            currency="USD",
            pricing_source="bundled",
            timestamp=at(seconds),
        )

    def observe(
        self, sandbox, name, status, seconds, cost=None, store=None, **extra
    ):
        diagnostics: dict = {}
        applied = (store or self.records).reconcile_provider_observation(
            self.org,
            sandbox.id,
            backend="local",
            observation=ProviderObservation(
                observation_id=name,
                provider_resource_id=extra.pop(
                    "resource", sandbox.provider_resource_id
                ),
                status=status,
                observed_at=at(seconds),
                provider_cost_usd=Decimal(cost) if cost is not None else None,
            ),
            customer_markup=Decimal("2"),
            now=T0.replace(year=T0.year + 1),
            diagnostics=diagnostics,
        )
        return applied, diagnostics


@pytest.fixture
def h(tmp_path):
    harness = Harness(tmp_path / "accounting.sqlite")
    yield harness
    harness.close()


def total(rows: list[tuple], index: int) -> Decimal:
    return sum((Decimal(row[index]) for row in rows), Decimal(0))


def test_estimates_only_move_forward_and_post_their_deltas(h):
    sandbox = h.priced("3.6")  # one tenth of a cent per second
    assert h.cost(sandbox.id) is None
    assert h.estimate(sandbox, 100, "tick-1")
    assert h.cost(sandbox.id) == {
        "billable_seconds": "100",
        "estimated_cost_usd": "0.1",
        "provider_reported_cost_usd": None,
        "effective_cost_usd": "0.1",
        "customer_cost_usd": "0.2",
        "currency": "USD",
        "pricing_source": "bundled",
        "cost_state": "estimated",
        "updated_at": at(100),
    }
    # A replayed identity, an older window and an equal window post nothing.
    assert h.estimate(sandbox, 100, "tick-1", store=h.store()) is False
    assert h.estimate(sandbox, 50, "tick-old") is False
    assert h.estimate(sandbox, 100, "tick-same") is False
    assert h.estimate(sandbox, 250, "tick-2", store=h.store())

    cost = h.cost(sandbox.id)
    assert (cost["billable_seconds"], cost["updated_at"]) == ("250", at(250))
    ledger = h.ledger(sandbox.id)
    assert [row[0] for row in ledger] == ["tick-1:time:0", "tick-2:time:0"]
    assert [row[5] for row in ledger] == ["100.0", "150.0"]
    # The ledger sums to exactly what the cost row says was charged.
    assert total(ledger, 1) == Decimal(cost["effective_cost_usd"])
    assert total(ledger, 2) == Decimal(cost["customer_cost_usd"])
    assert h.records.get_sandbox_internal(sandbox.id).cost_state == "estimated"
    with pytest.raises(NotFoundError, match="sandbox not found"):
        h.estimate(sandbox, 300, "foreign", org=h.other_org)


def test_a_window_crossing_midnight_is_split_by_day(h):
    sandbox = h.priced("3.6", when=-3600)
    seconds = 7200
    assert h.records.record_lifecycle_cost(
        organization_id=h.org,
        sandbox_id=sandbox.id,
        observation_id="overnight",
        billable_seconds=Decimal(seconds),
        estimated_cost_usd=Decimal("7.2"),
        provider_reported_cost_usd=None,
        customer_markup=Decimal("1"),
        currency="USD",
        pricing_source="bundled",
        timestamp=at(3600),
    )
    ledger = h.ledger(sandbox.id)
    assert [(row[0], row[4], row[5]) for row in ledger] == [
        ("overnight:time:0", at(-3600), "3600.0"),
        ("overnight:time:1", at(0), "3600.0"),
    ]
    assert total(ledger, 1) == Decimal("7.2")


def test_a_provider_total_replaces_the_estimate_and_never_refunds(h):
    sandbox = h.priced("3.6")
    assert h.estimate(sandbox, 100, "tick-1")
    applied, _ = h.observe(sandbox, "bill-1", "running", 100, cost="0.25")
    assert applied
    cost = h.cost(sandbox.id)
    assert (cost["cost_state"], cost["pricing_source"]) == (
        "reconciled",
        "provider",
    )
    assert cost["provider_reported_cost_usd"] == "0.25"
    assert Decimal(cost["effective_cost_usd"]) == Decimal("0.25")
    assert Decimal(cost["customer_cost_usd"]) == Decimal("0.5")
    assert h.records.get_sandbox_internal(sandbox.id).cost_state == "reconciled"

    # A later, lower cumulative report does not reduce what was posted.
    assert h.observe(sandbox, "bill-2", "running", 120, cost="0.10")[0]
    cost = h.cost(sandbox.id)
    assert Decimal(cost["effective_cost_usd"]) == Decimal("0.25")
    # A live estimate after the provider total adds only its own tail.
    assert h.estimate(sandbox, 220, "tick-2")
    cost = h.cost(sandbox.id)
    assert cost["cost_state"] == "reconciled"
    assert Decimal(cost["effective_cost_usd"]) == Decimal("0.25") + Decimal(
        "0.1"
    )
    ledger = h.ledger(sandbox.id)
    assert total(ledger, 1) == Decimal(cost["effective_cost_usd"])
    assert total(ledger, 2) == Decimal(cost["customer_cost_usd"])


def test_observations_are_fenced_by_identity_order_and_replay(h):
    sandbox = h.priced("3.6")
    assert h.observe(sandbox, "seen-1", "running", 60)[0]
    record = h.records.get_sandbox_internal(sandbox.id)
    assert record.last_provider_observed_at == at(60)
    assert record.version == sandbox.version + 1
    assert h.cost(sandbox.id)["billable_seconds"] == "60.0"

    # An exact replay, another resource, an older time and another backend's
    # evidence all change nothing and store no second observation.
    assert (
        h.observe(sandbox, "seen-1", "running", 60, store=h.store())[0] is False
    )
    assert (
        h.observe(sandbox, "seen-2", "running", 70, resource="other")[0]
        is False
    )
    assert h.observe(sandbox, "seen-3", "running", 30)[0] is False
    assert [row[0] for row in h.observations(sandbox.id)] == ["seen-1"]
    assert h.records.get_sandbox_internal(sandbox.id) == record

    # An unknown status is kept as evidence but moves nothing.
    assert h.observe(sandbox, "seen-4", "unknown", 80)[0]
    assert h.records.get_sandbox_internal(sandbox.id) == record
    assert [row[2] for row in h.observations(sandbox.id)] == [
        "running",
        "unknown",
    ]


def test_terminal_evidence_closes_the_sandbox_and_stays_closed(h):
    sandbox = h.priced("3.6")
    assert h.observe(sandbox, "seen-1", "running", 60)[0]
    # The same instant cannot be both alive and gone: nothing is applied and
    # the contradiction is reported.
    applied, diagnostics = h.observe(sandbox, "gone-0", "terminated", 60)
    assert (applied, diagnostics) == (False, {"unknown": True})
    assert h.records.get_sandbox_internal(sandbox.id).status == "running"

    assert h.observe(sandbox, "gone-1", "terminated", 120, store=h.store())[0]
    closed = h.records.get_sandbox_internal(sandbox.id)
    assert (closed.status, closed.terminated_at) == ("destroyed", at(120))
    assert h.cost(sandbox.id)["billable_seconds"] == "120.0"
    # Later positives are kept for investigation but never reopen or bill.
    assert h.observe(sandbox, "back-1", "running", 300)[0] is False
    assert h.records.get_sandbox_internal(sandbox.id) == closed
    assert h.cost(sandbox.id)["billable_seconds"] == "120.0"
    assert sorted(row[0] for row in h.observations(sandbox.id)) == [
        "back-1",
        "gone-0",
        "gone-1",
        "seen-1",
    ]
    # A late local estimate is fenced to the closed window.
    assert h.estimate(sandbox, 500, "tick-late") is False


def test_a_missing_resource_fails_the_sandbox(h):
    sandbox = h.priced("0")
    assert h.observe(sandbox, "lost-1", "missing", 90)[0]
    record = h.records.get_sandbox_internal(sandbox.id)
    assert (record.status, record.failed_at) == ("failed", at(90))
    assert record.provider_missing is True
    assert h.observations(sandbox.id)[0][6] == 1
    # No rate and no provider cost: nothing is billed.
    assert h.cost(sandbox.id) is None


def test_spend_limits_and_the_policy_summary_follow_the_ledger(h):
    sandbox = h.priced("3600")  # one dollar per second
    assert h.estimate(sandbox, 5, "tick-1")  # $5 provider, $10 customer
    h.records.set_policy(
        h.org,
        actor_api_key_id=h.key.id,
        max_concurrent_sandboxes=None,
        hourly_spend_limit_usd=Decimal("10"),
        daily_spend_limit_usd=None,
        allowed_backends=None,
        allowed_gpu_types=None,
        max_sandbox_lifetime_secs=None,
    )

    def claim(when):
        return h.records.claim_sandbox_creation(
            h.org, "local", {}, timestamp=at(when), enforce_policy=True
        )

    with pytest.raises(PolicyDeniedError) as denied:
        claim(60)
    assert denied.value.policy == "hourly_spend_limit_usd"
    assert Decimal(denied.value.current) == Decimal("10")
    assert denied.value.limit == "10"
    # The window is the last hour: later the same spend no longer counts.
    assert claim(3700)[1]

    summary = h.store().policy_summary(h.org, timestamp=at(60))
    usage = summary["usage"]
    assert usage["active_sandboxes"] == 2
    assert Decimal(usage["hourly_spend_usd"]) == Decimal("10")
    assert Decimal(usage["daily_spend_usd"]) == Decimal("10")
    assert summary["policy"].hourly_spend_limit_usd == "10"
    (denial,) = summary["denials"]
    assert (denial["policy"], denial["limit_value"]) == (
        "hourly_spend_limit_usd",
        "10",
    )
    assert Decimal(denial["current_value"]) == Decimal("10")
    other = h.records.policy_summary(h.other_org, timestamp=at(60))
    assert Decimal(other["usage"]["hourly_spend_usd"]) == 0
    assert other["denials"] == []
