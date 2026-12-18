from __future__ import annotations

import sqlite3
import tempfile
import unittest
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from bespokelabs.sandbox.common.cost_tracking import (
    MAX_UNPRICED_PER_SHAPE,
    CostRecordStore,
    build_shape_label,
    compute_resource_cost,
    extract_shape,
    query_costs,
    sandbox_cost_entry,
)
from bespokelabs.sandbox.sandboxes.api import create_app
from bespokelabs.sandbox.sandboxes.models import SandboxRecord
from bespokelabs.sandbox.sandboxes.service import SandboxService
from bespokelabs.sandbox.sandboxes.store import SQLiteStore


class _Clock:

    def __init__(self, start: datetime) -> None:
        self.current = start

    def __call__(self) -> datetime:
        return self.current

    def advance(self, seconds: float) -> datetime:
        self.current = self.current + timedelta(seconds=seconds)
        return self.current


class _FakeRuntime:

    def __init__(self, provider_id: str) -> None:
        self.provider_resource_id = provider_id
        self.provider_uid = f"uid-{provider_id}"
        self.destroyed = False

    def estimate_compute_cost(self, elapsed_secs: float) -> float:
        return 0.0

    def destroy(self) -> None:
        self.destroyed = True

    def close(self) -> None:
        pass


class CostTrackingInvariantTests(unittest.TestCase):

    def setUp(self) -> None:
        self.base = datetime(2026, 12, 18, 12, 0, 0, tzinfo=timezone.utc)

    def test_null_vs_zero_semantics(self) -> None:
        # Unpriceable GPU -> null (never 0)
        unpriced, _, _ = compute_resource_cost(
            kind="sandbox",
            backend="modal",
            shape={
                "cpu": 2,
                "memory_mb": 4096,
                "gpu": "FUTURE-GPU",
                "gpu_count": 1,
            },
            terminal=False,
            created_at=self.base,
            started_at=self.base,
            finished_at=None,
            now=self.base + timedelta(seconds=60),
        )
        self.assertIsNone(unpriced["cost_usd"])
        self.assertIsNone(unpriced["hourly_rate_usd"])
        self.assertEqual(
            unpriced["shape_label"], "cpu=2,mem=4096,gpu=FUTURE-GPUx1"
        )
        self.assertTrue(unpriced["estimated"])
        self.assertTrue(unpriced["is_estimate"])

        # Unknown backend -> null
        unknown_be, _, _ = compute_resource_cost(
            kind="job",
            backend="gcp_batch",
            shape={"cpu": 2, "memory_mb": 4096},
            terminal=False,
            created_at=self.base,
            started_at=self.base,
            finished_at=None,
            now=self.base + timedelta(seconds=60),
        )
        self.assertIsNone(unknown_be["cost_usd"])
        self.assertIsNone(unknown_be["hourly_rate_usd"])

        # External cluster backend with zero bundled rate -> null
        k8s, _, _ = compute_resource_cost(
            kind="sandbox",
            backend="kubernetes",
            shape={"cpu": 2, "memory_mb": 4096},
            terminal=False,
            created_at=self.base,
            started_at=self.base,
            finished_at=None,
            now=self.base + timedelta(seconds=60),
        )
        self.assertIsNone(k8s["cost_usd"])

        # Free local backend -> 0.0 (not null)
        local, _, _ = compute_resource_cost(
            kind="sandbox",
            backend="local",
            shape={"cpu": 2, "memory_mb": 4096},
            terminal=False,
            created_at=self.base,
            started_at=self.base,
            finished_at=None,
            now=self.base + timedelta(seconds=60),
        )
        self.assertEqual(local["cost_usd"], 0.0)
        self.assertEqual(local["hourly_rate_usd"], 0.0)

    def test_terminal_without_start_and_deferred_finalization(self) -> None:
        # Terminal without start at create -> deferred (not finalized yet)
        deferred, should_fin, _ = compute_resource_cost(
            kind="job",
            backend="modal",
            shape={"cpu": 2, "memory_mb": 4096},
            terminal=True,
            created_at=self.base,
            started_at=None,
            finished_at=self.base + timedelta(seconds=10),
            now=self.base + timedelta(seconds=10),
            allow_deferred_finalization=True,
        )
        self.assertEqual(deferred["cost_usd"], 0.0)
        self.assertEqual(deferred["duration_seconds"], 0.0)
        self.assertTrue(deferred["estimated"])
        self.assertIsNone(deferred["finalized_at"])
        self.assertFalse(should_fin)

        # Terminal without start on later read -> finalized $0
        final_zero, should_fin, _ = compute_resource_cost(
            kind="job",
            backend="modal",
            shape={"cpu": 2, "memory_mb": 4096},
            terminal=True,
            created_at=self.base,
            started_at=None,
            finished_at=self.base + timedelta(seconds=10),
            now=self.base + timedelta(seconds=10),
            allow_deferred_finalization=False,
        )
        self.assertEqual(final_zero["cost_usd"], 0.0)
        self.assertEqual(final_zero["duration_seconds"], 0.0)
        self.assertFalse(final_zero["estimated"])
        self.assertIsNotNone(final_zero["finalized_at"])
        self.assertTrue(should_fin)

    def test_finalized_cost_is_immutable_in_sqlite_store(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "costs.db"

            @contextmanager
            def connect():
                conn = sqlite3.connect(db_path)
                conn.row_factory = sqlite3.Row
                try:
                    yield conn
                    conn.commit()
                finally:
                    conn.close()

            store = CostRecordStore(sqlite_connect=connect)
            sb = SandboxRecord(
                id="sb-1",
                organization_id="org-1",
                backend="modal",
                status="destroyed",
                config={"cpu": 2, "memory_mb": 4096, "gpu": "H100"},
                created_at=self.base.isoformat(),
                running_at=self.base.isoformat(),
                terminated_at=(self.base + timedelta(seconds=180)).isoformat(),
                labels={"owner": "w1", "run_id": "r1"},
            )
            first = sandbox_cost_entry(
                sb, store=store, now=self.base + timedelta(seconds=200)
            )
            self.assertFalse(first["cost"]["estimated"])
            self.assertIsNotNone(first["cost"]["finalized_at"])
            self.assertEqual(first["cost"]["duration_seconds"], 180.0)
            self.assertGreater(first["cost"]["cost_usd"], 0.2)

            # Stale non-terminal snapshot later must NOT overwrite finalized cost.
            stale = SandboxRecord(
                id="sb-1",
                organization_id="org-1",
                backend="modal",
                status="running",
                config={"cpu": 2, "memory_mb": 4096, "gpu": "H100"},
                created_at=self.base.isoformat(),
                running_at=self.base.isoformat(),
                labels={"owner": "w1", "run_id": "r1"},
            )
            second = sandbox_cost_entry(
                stale, store=store, now=self.base + timedelta(seconds=999)
            )
            self.assertEqual(second["cost"], first["cost"])
            self.assertEqual(second["status"], "destroyed")

            # Directly exercise SQLite WHERE finalized_at IS NULL upsert guard.
            direct = store.upsert(
                organization_id="org-1",
                kind="sandbox",
                resource_id="sb-1",
                backend="modal",
                status="running",
                labels={"owner": "w1"},
                shape={"cpu": 99, "memory_mb": 99999},
                task_count=1,
                created_at=self.base.isoformat(),
                started_at=self.base.isoformat(),
                finished_at=None,
                updated_at=(self.base + timedelta(seconds=9999)).isoformat(),
                finalized_at=None,
                cost={
                    "cost_usd": 999.0,
                    "estimated": True,
                    "finalized_at": None,
                },
            )
            self.assertEqual(direct["cost"], first["cost"])

    def test_query_costs_filters_bounds_unpriced_and_retains_deleted(
        self,
    ) -> None:
        store = CostRecordStore()
        # Deleted finalized sandbox persisted in store only (not in live list).
        deleted = SandboxRecord(
            id="sb-deleted",
            organization_id="org-1",
            backend="daytona",
            status="destroyed",
            config={"cpu": 1, "memory_mb": 1024},
            created_at=self.base.isoformat(),
            running_at=self.base.isoformat(),
            terminated_at=(self.base + timedelta(seconds=3600)).isoformat(),
            labels={"owner": "w1", "pipeline": "p1", "run_id": "r1"},
        )
        sandbox_cost_entry(
            deleted, store=store, now=self.base + timedelta(seconds=3600)
        )

        # Live running sandbox
        running = SandboxRecord(
            id="sb-run",
            organization_id="org-1",
            backend="daytona",
            status="running",
            config={"cpu": 1, "memory_mb": 1024},
            created_at=(self.base + timedelta(seconds=1800)).isoformat(),
            running_at=(self.base + timedelta(seconds=1800)).isoformat(),
            labels={"owner": "w1", "pipeline": "p1", "run_id": "r1"},
        )

        # 7 unpriced sandboxes of the same shape (should cap at 5 and set truncated=True)
        unpriced_list = [
            SandboxRecord(
                id=f"sb-unp-{i}",
                organization_id="org-1",
                backend="kubernetes",
                status="running",
                config={"cpu": 4, "memory_mb": 8192},
                created_at=(self.base + timedelta(seconds=i)).isoformat(),
                running_at=(self.base + timedelta(seconds=i)).isoformat(),
                labels={"owner": "w1", "pipeline": "p1", "run_id": "r1"},
            )
            for i in range(MAX_UNPRICED_PER_SHAPE + 2)
        ]

        # Different owner and same-owner pipeline/run_id decoys (must be filtered out)
        other = SandboxRecord(
            id="sb-other",
            organization_id="org-1",
            backend="daytona",
            status="running",
            config={"cpu": 1, "memory_mb": 1024},
            created_at=self.base.isoformat(),
            running_at=self.base.isoformat(),
            labels={"owner": "w2", "pipeline": "p1", "run_id": "r2"},
        )
        wrong_pipeline = SandboxRecord(
            id="sb-wrong-pipe",
            organization_id="org-1",
            backend="daytona",
            status="running",
            config={"cpu": 1, "memory_mb": 1024},
            created_at=self.base.isoformat(),
            running_at=self.base.isoformat(),
            labels={"owner": "w1", "pipeline": "p-other", "run_id": "r1"},
        )
        wrong_run = SandboxRecord(
            id="sb-wrong-run",
            organization_id="org-1",
            backend="daytona",
            status="running",
            config={"cpu": 1, "memory_mb": 1024},
            created_at=self.base.isoformat(),
            running_at=self.base.isoformat(),
            labels={"owner": "w1", "pipeline": "p1", "run_id": "r-other"},
        )

        res = query_costs(
            organization_id="org-1",
            store=store,
            sandboxes=[
                running,
                *unpriced_list,
                other,
                wrong_pipeline,
                wrong_run,
            ],
            jobs=[],
            now=self.base + timedelta(seconds=3600),
            owner="w1",
            pipeline="p1",
            run_id="r1",
            limit=3,
        )
        self.assertAlmostEqual(res["finalized_cost_usd"], 0.054, places=6)
        self.assertAlmostEqual(
            res["estimated_running_cost_usd"], 0.027, places=6
        )
        self.assertAlmostEqual(res["total_cost_usd"], 0.081, places=6)
        self.assertEqual(res["unpriced_count"], MAX_UNPRICED_PER_SHAPE + 2)
        self.assertEqual(len(res["unpriced_jobs"]), MAX_UNPRICED_PER_SHAPE)
        self.assertTrue(res["unpriced_shapes_truncated"])
        self.assertEqual(len(res["items"]), 3)
        self.assertTrue(res["has_more"])
        self.assertIsNotNone(res["next_cursor"])

        # Follow cursor
        page2 = query_costs(
            organization_id="org-1",
            store=store,
            sandboxes=[running, *unpriced_list, other],
            jobs=[],
            now=self.base + timedelta(seconds=3600),
            owner="w1",
            limit=10,
            cursor=res["next_cursor"],
        )
        self.assertEqual(len(page2["items"]), 6)
        self.assertFalse(page2["has_more"])

        # finalized_after cursor returns only newly finalized record
        fin = query_costs(
            organization_id="org-1",
            store=store,
            sandboxes=[running, *unpriced_list, other],
            jobs=[],
            now=self.base + timedelta(seconds=3600),
            finalized_after=(self.base + timedelta(seconds=3599)).isoformat(),
        )
        self.assertEqual([i["id"] for i in fin["items"]], ["sb-deleted"])

    def test_http_sandbox_lifecycle_and_costs_endpoint(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            clock = _Clock(self.base)
            store = SQLiteStore(
                str(Path(tmpdir) / "cp.db"), key_pepper="test-pepper"
            )
            org = store.create_organization("acme")
            issued = store.issue_api_key(
                org["id"],
                name="main",
                scopes=(
                    "sandboxes:create",
                    "sandboxes:read",
                    "sandboxes:terminate",
                    "usage:read",
                ),
            )
            headers = {"Authorization": f"Bearer {issued.secret}"}
            counter = 0

            def factory(backend: str, **kwargs: object) -> _FakeRuntime:
                nonlocal counter
                counter += 1
                return _FakeRuntime(f"prov-{counter}")

            cp = SandboxService(store, sandbox_factory=factory)
            cp._now = clock  # type: ignore[method-assign]
            app = create_app(cp)
            client = TestClient(app)

            # Create with caller-supplied spoofed cost -> must be ignored.
            created = client.post(
                "/v1/sandboxes",
                headers=headers,
                json={
                    "backend": "daytona",
                    "cpu": 1,
                    "memory_mb": 1024,
                    "labels": {"owner": "u1", "run_id": "run-9"},
                    "cost": {"cost_usd": 9999},
                    "cost_usd": 9999,
                },
            )
            self.assertEqual(created.status_code, 201, created.text)
            body = created.json()
            sb_id = body["id"]
            self.assertIn("cost", body)
            self.assertEqual(body["cost"]["cost_usd"], 0.0)
            self.assertTrue(body["cost"]["estimated"])

            clock.advance(1800)
            fetched = client.get(f"/v1/sandboxes/{sb_id}", headers=headers)
            self.assertEqual(fetched.status_code, 200)
            self.assertAlmostEqual(
                fetched.json()["cost"]["cost_usd"], 0.027, places=5
            )

            deleted = client.delete(f"/v1/sandboxes/{sb_id}", headers=headers)
            self.assertEqual(deleted.status_code, 200)
            self.assertFalse(deleted.json()["cost"]["estimated"])
            self.assertIsNotNone(deleted.json()["cost"]["finalized_at"])

            # GET /v1/costs aggregation
            costs = client.get(
                "/v1/costs?owner=u1&run_id=run-9", headers=headers
            )
            self.assertEqual(costs.status_code, 200)
            cdata = costs.json()
            self.assertAlmostEqual(cdata["finalized_cost_usd"], 0.027, places=5)
            self.assertEqual(cdata["unpriced_count"], 0)

            # Legacy grouped dashboard query still works.
            grouped = client.get("/v1/costs?group_by=backend", headers=headers)
            self.assertEqual(grouped.status_code, 200)
            gdata = grouped.json()
            self.assertEqual(gdata["group_by"], "backend")
            self.assertIsInstance(gdata["items"], list)
            daytona_rows = [
                item for item in gdata["items"] if item.get("key") == "daytona"
            ]
            self.assertEqual(len(daytona_rows), 1)
            for field in (
                "runtime_seconds",
                "provider_cost_usd",
                "customer_cost_usd",
            ):
                self.assertIn(field, daytona_rows[0])

    def test_extract_shape_and_label(self) -> None:
        shape = extract_shape(
            {"cpu": 2.0, "memory_mb": 4096, "disk_mb": 51200, "gpu": "H100!:2"}
        )
        self.assertEqual(
            build_shape_label(shape), "cpu=2,mem=4096,disk=50,gpu=H100x2"
        )


if __name__ == "__main__":
    unittest.main()
