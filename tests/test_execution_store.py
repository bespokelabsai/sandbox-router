"""Storage-independent behaviour of executions, usage and resource samples.

Every test takes the ``h`` harness and uses only ``SandboxStore`` protocol
methods, so ``tests/test_execution_store_postgres.py`` reruns them all on
PostgreSQL.
"""

from __future__ import annotations

from decimal import Decimal

import pytest

from bespokelabs.sandbox.control_plane.agent_usage import agent_usage_record
from bespokelabs.sandbox.control_plane.errors import ConflictError
from bespokelabs.sandbox.types import AgentRunResult
from tests import test_sandbox_record_store as records_suite
from tests.test_sandbox_record_store import at


class Harness(records_suite.Harness):

    def fingerprint(self, code="print(1)"):
        return self.records.fingerprint_execution_request(
            {"operation": "execute", "code": code}
        )

    def usage_rows(self) -> list[dict]:
        """Return the organization's stored usage events."""
        fields = (
            "sandbox_id",
            "request_id",
            "quantity",
            "provider_cost_usd",
            "customer_cost_usd",
        )
        _, rows, _ = self.records.export_rows(
            self.org, kind="usage", offset=0, limit=100
        )
        return [{field: row[field] for field in fields} for row in rows]

    def meter(self, store, sandbox_id, request_id, execution_id=None):
        return store.record_runtime_usage(
            organization_id=self.org,
            sandbox_id=sandbox_id,
            execution_id=execution_id,
            request_id=request_id,
            runtime_seconds=Decimal("1.5"),
            provider_cost_usd=Decimal("0.002"),
            customer_cost_usd=Decimal("0.003"),
            price_version="2026-01-01",
        )


def by_runs(summary: dict) -> list[int]:
    return [totals["runs"] for totals in summary.values()]


@pytest.fixture
def h(tmp_path):
    harness = Harness(tmp_path / "executions.sqlite")
    yield harness
    harness.close()


def test_a_request_id_runs_once_and_replays_its_result(h):
    sandbox = h.create()
    fingerprint = h.fingerprint()
    assert fingerprint == h.store().fingerprint_execution_request(
        {"code": "print(1)", "operation": "execute"}
    )
    assert fingerprint != h.fingerprint("print(2)")
    key = (h.org, sandbox.id, "req-1")
    assert h.records.cached_execution(*key, fingerprint) is None

    execution_id, cached = h.records.begin_execution(
        *key, request_fingerprint=fingerprint
    )
    assert execution_id.startswith("exe_") and cached is None
    # While it runs, another instance may neither rerun nor read it.
    other = h.store()
    for call in (
        lambda: other.begin_execution(*key, request_fingerprint=fingerprint),
        lambda: other.cached_execution(*key, fingerprint),
    ):
        with pytest.raises(ConflictError, match="already in progress"):
            call()

    response = {"request_id": "req-1", "stdout": "1\n", "exit_code": 0}
    h.records.finish_execution(execution_id, response)
    assert other.begin_execution(*key, request_fingerprint=fingerprint) == (
        execution_id,
        response,
    )
    assert other.cached_execution(*key, fingerprint) == response
    assert other.cached_agent_execution(*key, fingerprint) == response
    # The same key with another request is refused, not replayed.
    different = h.fingerprint("print(2)")
    for call in (
        lambda: other.begin_execution(*key, request_fingerprint=different),
        lambda: other.cached_execution(*key, different),
        lambda: other.cached_agent_execution(*key, different),
    ):
        with pytest.raises(ConflictError, match="different request"):
            call()
    # Keys are scoped to the sandbox.
    second = h.create()
    assert (
        h.records.cached_execution(h.org, second.id, "req-1", fingerprint)
        is None
    )
    assert (
        h.records.begin_execution(
            h.org, second.id, "req-1", request_fingerprint=fingerprint
        )[1]
        is None
    )


def test_a_failed_execution_is_never_rerun_by_its_key(h):
    sandbox = h.create()
    fingerprint = h.fingerprint()
    key = (h.org, sandbox.id, "req-1")
    execution_id, _ = h.records.begin_execution(
        *key, request_fingerprint=fingerprint
    )
    h.records.fail_execution(execution_id, '{"code": "timeout"}')
    for call in (
        lambda: h.store().begin_execution(
            *key, request_fingerprint=fingerprint
        ),
        lambda: h.store().cached_execution(*key, fingerprint),
    ):
        with pytest.raises(ConflictError, match="timeout"):
            call()
    with pytest.raises(ConflictError, match="no saved result"):
        h.store().cached_agent_execution(*key, fingerprint)


def test_agent_usage_is_stored_once_with_its_execution(h):
    first, second = h.create(), h.create(h.other_org)
    usage = agent_usage_record(AgentRunResult(), harness="codex", model=None)

    def run(org, sandbox, request_id, finish=True):
        execution_id, _ = h.records.begin_execution(
            org, sandbox.id, request_id, request_fingerprint="f"
        )
        if finish:
            h.records.finish_execution(
                execution_id, {"text": "done"}, agent_usage=usage
            )
            # A repeated completion does not add a second usage row.
            h.records.finish_execution(
                execution_id, {"text": "done"}, agent_usage=usage
            )
        else:
            h.records.fail_execution(execution_id, "{}", agent_usage=usage)
        return execution_id

    ok = run(h.org, first, "a")
    failed = run(h.org, first, "b", finish=False)
    run(h.other_org, second, "a")

    runs = h.store().agent_runs(h.org)
    assert sorted(item["execution_id"] for item in runs) == sorted([ok, failed])
    assert all(item["sandbox_id"] == first.id for item in runs)
    assert all(item["backend"] == "local" for item in runs)
    assert all(item["harness"] == "codex" for item in runs)
    assert by_runs(h.records.summarize_agent_usage(h.org)) == [2]
    assert h.records.agent_runs(h.org, sandbox_id="sbx_other") == []
    assert len(h.records.agent_runs(h.org, sandbox_id=first.id)) == 2
    assert h.records.agent_runs(h.org, end="2000-01-01T00:00:00Z") == []
    assert len(h.records.agent_runs(h.org, start="2000-01-01T00:00:00Z")) == 2
    for bad in (
        {"start": "2026-01-02T00:00:00Z", "end": "2026-01-01T00:00:00Z"},
        {"start": "yesterday"},
        {"end": "2026-01-01T00:00:00"},
    ):
        with pytest.raises(ValueError):
            h.records.agent_runs(h.org, **bad)

    by_sandbox = h.records.summarize_agent_usage(h.org)
    by_backend = h.records.summarize_agent_usage(h.org, group_by="backend")
    by_day = h.records.summarize_agent_usage(h.org, group_by="day")
    assert list(by_sandbox) == [first.id]
    assert list(by_backend) == ["local"]
    assert list(by_day) == [runs[0]["created_at"][:10]]
    assert by_sandbox[first.id] == by_backend["local"]
    assert len(h.records.summarize_agent_usage(h.other_org)) == 1
    with pytest.raises(ValueError, match="group_by"):
        h.records.summarize_agent_usage(h.org, group_by="hour", start="bad")


def test_runtime_usage_is_metered_once_per_request(h):
    sandbox = h.create()
    execution_id, _ = h.records.begin_execution(
        h.org, sandbox.id, "req-1", request_fingerprint="f"
    )
    assert h.meter(h.records, sandbox.id, "req-1", execution_id)
    assert not h.meter(h.store(), sandbox.id, "req-1", execution_id)
    # Operations without an execution are metered by their own request ID.
    assert h.meter(h.records, sandbox.id, "op-1")
    assert not h.meter(h.records, sandbox.id, "op-1")
    # Usage that cannot be attached to a sandbox is not recorded.
    assert not h.meter(h.records, "sbx_missing", "req-9")
    assert sorted(h.usage_rows(), key=lambda row: row["request_id"]) == [
        {
            "sandbox_id": sandbox.id,
            "request_id": "op-1",
            "quantity": "1.5",
            "provider_cost_usd": "0.002",
            "customer_cost_usd": "0.003",
        },
        {
            "sandbox_id": sandbox.id,
            "request_id": "req-1",
            "quantity": "1.5",
            "provider_cost_usd": "0.002",
            "customer_cost_usd": "0.003",
        },
    ]


def test_resource_samples_are_bounded_and_tenant_scoped(h):
    running, creating = h.create(), h.create(running=False)
    foreign = h.create(h.other_org)

    def sample(store, org, sandbox, index):
        store.record_resource_sample(
            org, sandbox.id, {"collected_at": at(index), "cpu": index}
        )

    for index in range(245):
        sample(h.records if index % 2 else h.store(), h.org, running, index)
    sample(h.records, h.org, creating, 1)
    sample(h.records, h.other_org, running, 1)
    sample(h.records, h.other_org, foreign, 7)

    samples = h.records.resource_samples(h.org, running.id)
    assert [item["cpu"] for item in samples] == list(range(5, 245))
    assert samples[0] == {"collected_at": at(5), "cpu": 5}
    assert h.records.resource_samples(h.org, creating.id) == []
    assert h.records.resource_samples(h.other_org, running.id) == []
    assert h.records.resource_samples(h.org, foreign.id) == []
    with pytest.raises(ValueError):
        h.records.record_resource_sample(
            h.org, running.id, {"collected_at": at(1), "cpu": float("nan")}
        )

    assert h.records.resource_samples(h.other_org, foreign.id) == [
        {"collected_at": at(7), "cpu": 7}
    ]
    h.store().prune_resource_samples(at(240))
    assert [
        item["cpu"] for item in h.records.resource_samples(h.org, running.id)
    ] == [240, 241, 242, 243, 244]
    assert h.records.resource_samples(h.other_org, foreign.id) == []
