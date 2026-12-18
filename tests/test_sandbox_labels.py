"""Tests for caller labels on hosted sandboxes and bulk termination."""

from __future__ import annotations

import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from bespokelabs.sandbox.remote import RemoteSandboxClient
from bespokelabs.sandbox.sandboxes.labels import (
    parse_label_selector,
    validate_labels,
)
from bespokelabs.sandbox.sandboxes.service import SandboxService
from bespokelabs.sandbox.sandboxes.store import _SCHEMA, SQLiteStore
from bespokelabs.sandbox.types import SandboxResult

try:
    from fastapi.testclient import TestClient

    from bespokelabs.sandbox.sandboxes.api import create_app
except ImportError:  # pragma: no cover - server extra is optional
    TestClient = None
    create_app = None


class FakeSandbox:

    def __init__(self, backend: str, **config: object) -> None:
        self.backend_name = backend
        self.config = config
        self.destroy_calls = 0
        self.fail_destroy = False
        self.provider_resource_id = "provider-1"

    def execute_code(
        self, code: str, language: str = "python"
    ) -> SandboxResult:
        return SandboxResult(stdout=f"{language}:{code}")

    def estimate_compute_cost(self, elapsed_secs: float) -> float:
        del elapsed_secs
        return 0.0

    def destroy(self) -> None:
        self.destroy_calls += 1
        if self.fail_destroy:
            raise RuntimeError("provider said no: secret-detail")


class FakeFactory:

    def __init__(self) -> None:
        self.created: list[FakeSandbox] = []

    def __call__(self, backend: str, **config: object) -> FakeSandbox:
        sandbox = FakeSandbox(backend, **config)
        self.created.append(sandbox)
        return sandbox


class LabelValidationTest(unittest.TestCase):

    def test_valid_labels_are_copied(self) -> None:
        labels = {"team": "search", "run/id": "2026-01-01 a=b"}
        self.assertEqual(validate_labels(labels), labels)
        self.assertEqual(validate_labels(None), {})

    def test_invalid_labels_are_rejected(self) -> None:
        invalid = [
            {"": "x"},
            {"-lead": "x"},
            {"has:colon": "x"},
            {"k" * 64: "x"},
            {"k": "v" * 256},
            {"k": "line\nbreak"},
            {"k": 1},
            {f"k{n}": "v" for n in range(65)},
        ]
        for labels in invalid:
            with self.subTest(labels=labels), self.assertRaises(ValueError):
                validate_labels(labels)

    def test_selector_parsing(self) -> None:
        self.assertEqual(
            parse_label_selector(["a:1", "b:x:y", "a:1"]),
            {"a": "1", "b": "x:y"},
        )
        for items in (["novalue"], ["a:1", "a:2"], [":x"]):
            with self.subTest(items=items), self.assertRaises(ValueError):
                parse_label_selector(items)


@unittest.skipIf(TestClient is None, "server extra is not installed")
class SandboxLabelsAPITest(unittest.TestCase):

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.store = SQLiteStore(
            Path(self.temp_dir.name) / "labels.db", key_pepper="labels-pepper"
        )
        self.factory = FakeFactory()
        self.service = SandboxService(
            self.store,
            sandbox_factory=self.factory,
            allowed_backends={"local"},
            resource_sampling_interval_secs=0,
        )
        _, key = self.service.bootstrap_organization("Acme")
        self.headers = {"Authorization": f"Bearer {key.secret}"}
        _, other_key = self.service.bootstrap_organization("Other")
        self.other_headers = {"Authorization": f"Bearer {other_key.secret}"}
        self.client = TestClient(create_app(self.service))

    def tearDown(self) -> None:
        self.client.close()
        self.service.close()
        self.temp_dir.cleanup()

    def create(self, labels: dict | None = None, headers=None) -> dict:
        body: dict = {"backend": "local"}
        if labels is not None:
            body["labels"] = labels
        response = self.client.post(
            "/v1/sandboxes", json=body, headers=headers or self.headers
        )
        self.assertEqual(response.status_code, 201, response.text)
        return response.json()

    def listed(self, query: str = "", headers=None) -> list[str]:
        response = self.client.get(
            f"/v1/sandboxes{query}", headers=headers or self.headers
        )
        self.assertEqual(response.status_code, 200, response.text)
        return sorted(item["id"] for item in response.json())

    def terminate(self, labels: dict, headers=None):
        return self.client.post(
            "/v1/sandboxes/terminate",
            json={"labels": labels},
            headers=headers or self.headers,
        )

    def test_labels_are_stored_returned_and_not_sent_to_the_provider(
        self,
    ) -> None:
        created = self.create({"team": "search", "run": "42"})
        self.assertEqual(created["labels"], {"team": "search", "run": "42"})
        self.assertNotIn("labels", created["config"])
        self.assertNotIn("labels", self.factory.created[0].config)
        fetched = self.client.get(
            f"/v1/sandboxes/{created['id']}", headers=self.headers
        ).json()
        detail = self.client.get(
            f"/v1/sandboxes/{created['id']}/detail", headers=self.headers
        ).json()
        self.assertEqual(fetched["labels"], created["labels"])
        self.assertEqual(detail["sandbox"]["labels"], created["labels"])
        self.assertEqual(self.create()["labels"], {})

    def test_invalid_labels_fail_validation_without_creating(self) -> None:
        for labels in ({"bad key": "x"}, {"k": "v" * 256}, {"k": 3}, ["a"]):
            with self.subTest(labels=labels):
                response = self.client.post(
                    "/v1/sandboxes",
                    json={"backend": "local", "labels": labels},
                    headers=self.headers,
                )
                self.assertEqual(response.status_code, 422)
        self.assertEqual(self.factory.created, [])

    def test_labels_are_part_of_the_idempotent_request(self) -> None:
        headers = {**self.headers, "Idempotency-Key": "launch-1"}
        body = {"backend": "local", "labels": {"run": "1"}}
        first = self.client.post("/v1/sandboxes", json=body, headers=headers)
        again = self.client.post("/v1/sandboxes", json=body, headers=headers)
        changed = self.client.post(
            "/v1/sandboxes",
            json={"backend": "local", "labels": {"run": "2"}},
            headers=headers,
        )
        self.assertEqual(first.json()["id"], again.json()["id"])
        self.assertEqual(changed.status_code, 409)

    def test_list_filter_requires_every_label_and_is_tenant_scoped(
        self,
    ) -> None:
        both = self.create({"team": "search", "run": "1"})["id"]
        team = self.create({"team": "search"})["id"]
        plain = self.create()["id"]
        foreign = self.create({"team": "search"}, self.other_headers)["id"]

        self.assertEqual(self.listed(), sorted([both, team, plain]))
        self.assertEqual(
            self.listed("?label=team:search"), sorted([both, team])
        )
        self.assertEqual(self.listed("?label=team:search&label=run:1"), [both])
        self.assertEqual(self.listed("?label=team:other"), [])
        self.assertEqual(
            self.listed("?label=team:search", self.other_headers), [foreign]
        )
        for query in ("?label=team", "?label=team:a&label=team:b"):
            response = self.client.get(
                f"/v1/sandboxes{query}", headers=self.headers
            )
            self.assertEqual(response.status_code, 422)

    def test_bulk_terminate_only_touches_the_callers_matching_sandboxes(
        self,
    ) -> None:
        matched = self.create({"run": "1"})["id"]
        other_run = self.create({"run": "2"})["id"]
        foreign = self.create({"run": "1"}, self.other_headers)["id"]

        response = self.terminate({"run": "1"})

        self.assertEqual(response.status_code, 200, response.text)
        items = response.json()["items"]
        self.assertEqual(len(items), 1)
        self.assertIn("cost", items[0])
        self.assertEqual(
            {k: v for k, v in items[0].items() if k != "cost"},
            {
                "id": matched,
                "outcome": "terminated",
                "status": "destroyed",
            },
        )
        self.assertEqual(
            [sandbox.destroy_calls for sandbox in self.factory.created],
            [1, 0, 0],
        )
        for sandbox_id, headers in (
            (other_run, self.headers),
            (foreign, self.other_headers),
        ):
            record = self.client.get(
                f"/v1/sandboxes/{sandbox_id}", headers=headers
            ).json()
            self.assertEqual(record["status"], "running")
        # Repeating is a no-op: terminated sandboxes are no longer matched.
        self.assertEqual(self.terminate({"run": "1"}).json(), {"items": []})
        self.assertEqual(self.factory.created[0].destroy_calls, 1)

    def test_bulk_terminate_reports_failures_and_retries_them(self) -> None:
        good = self.create({"run": "1"})["id"]
        bad = self.create({"run": "1"})["id"]
        failing = self.factory.created[1]
        failing.fail_destroy = True

        first = self.terminate({"run": "1"})

        self.assertEqual(first.status_code, 200, first.text)
        outcomes = {item["id"]: item for item in first.json()["items"]}
        self.assertEqual(outcomes[good]["outcome"], "terminated")
        self.assertEqual(outcomes[bad]["outcome"], "failed")
        # The same uncertain-termination record a single delete leaves behind.
        self.assertEqual(outcomes[bad]["status"], "failed")
        self.assertEqual(outcomes[bad]["error"]["op"], "destroy")
        self.assertNotIn("secret-detail", first.text)
        self.assertTrue(self.store.resource_is_held(bad))

        # A single delete has the same recorded outcome.
        single = self.create({"run": "9"})["id"]
        self.factory.created[2].fail_destroy = True
        self.client.delete(f"/v1/sandboxes/{single}", headers=self.headers)
        self.assertEqual(
            self.store.get_sandbox_internal(single).status, "failed"
        )
        self.assertTrue(self.store.resource_is_held(single))

        # A held failure stays matched, so a repeat retries only that one.
        failing.fail_destroy = False
        self.service._runtimes[bad] = failing
        second = self.terminate({"run": "1"})
        second_items = second.json()["items"]
        self.assertEqual(len(second_items), 1)
        self.assertIn("cost", second_items[0])
        self.assertEqual(
            {k: v for k, v in second_items[0].items() if k != "cost"},
            {"id": bad, "outcome": "terminated", "status": "destroyed"},
        )

    def test_bulk_terminate_reports_conflicts_per_sandbox(self) -> None:
        stuck = self.create({"run": "1"})["id"]
        # No live handle and no provider terminator: the single delete's 409.
        self.service._runtimes.pop(stuck)

        response = self.terminate({"run": "1"})

        self.assertEqual(response.status_code, 200, response.text)
        (item,) = response.json()["items"]
        self.assertEqual(item["outcome"], "conflict")
        self.assertEqual(item["status"], "running")
        self.assertEqual(item["error"]["code"], "conflict")

    def test_bulk_terminate_requires_a_selector_and_the_terminate_scope(
        self,
    ) -> None:
        self.create({"run": "1"})
        for body in ({}, {"labels": {}}, {"labels": {"bad key": "x"}}):
            with self.subTest(body=body):
                response = self.client.post(
                    "/v1/sandboxes/terminate", json=body, headers=self.headers
                )
                self.assertEqual(response.status_code, 422)
        issued = self.client.post(
            "/v1/api-keys",
            json={"name": "reader", "scopes": ["sandboxes:read"]},
            headers=self.headers,
        ).json()
        denied = self.terminate(
            {"run": "1"}, {"Authorization": f"Bearer {issued['secret']}"}
        )
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(self.factory.created[0].destroy_calls, 0)

    def test_bulk_terminate_is_audited_per_route_and_per_sandbox(self) -> None:
        matched = self.create({"run": "1"})["id"]
        self.terminate({"run": "1"})
        audit = self.client.get("/v1/audit", headers=self.headers).json()
        actions = {
            (item["action"], item["resource_type"], item["resource_id"])
            for item in audit["items"]
        }
        self.assertIn(("sandbox.terminate", "sandbox", matched), actions)
        self.assertIn(
            (
                "sandbox.terminate_by_labels",
                "http_route",
                "/v1/sandboxes/terminate",
            ),
            actions,
        )


class SandboxLabelsMigrationTest(unittest.TestCase):

    def test_existing_sandboxes_gain_empty_labels(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "legacy.db"
            with sqlite3.connect(path) as connection:
                connection.executescript(_SCHEMA)
                connection.execute(
                    "INSERT INTO organizations VALUES (?, ?, ?)",
                    ("org_old", "Legacy", "2026-01-01T00:00:00+00:00"),
                )
                connection.execute(
                    """INSERT INTO sandboxes(
                           id, organization_id, backend, status, config_json,
                           created_at
                       ) VALUES ('sbx_old', 'org_old', 'local', 'running',
                                 '{}', '2026-01-01T00:00:00+00:00')"""
                )
            store = SQLiteStore(path, key_pepper="labels-migration")
            self.assertEqual(store.get_sandbox("org_old", "sbx_old").labels, {})
            self.assertEqual(
                store.list_sandboxes("org_old", labels={"a": "b"}), []
            )


class FakeResponse(io.BytesIO):

    def __enter__(self) -> FakeResponse:
        return self

    def __exit__(self, *exc: object) -> None:
        pass


class RemoteLabelsTest(unittest.TestCase):

    @mock.patch("bespokelabs.sandbox.remote.urllib.request.urlopen")
    def test_client_sends_labels_filters_and_bulk_terminate(
        self, urlopen: mock.MagicMock
    ) -> None:
        items = [
            {"id": "sbx_1", "outcome": "terminated", "status": "destroyed"}
        ]
        urlopen.side_effect = [
            FakeResponse(b'{"id": "sbx_1", "backend": "local"}'),
            FakeResponse(b"[]"),
            FakeResponse(b"[]"),
            FakeResponse(json.dumps({"items": items}).encode()),
        ]
        client = RemoteSandboxClient("https://sandbox.example", "key")

        client.create("local", labels={"run": "1"})
        client.list(labels={"run": "1", "team": "a b"})
        client.list()
        result = client.terminate_by_labels({"run": "1"})

        create, filtered, unfiltered, terminate = (
            call.args[0] for call in urlopen.call_args_list
        )
        self.assertEqual(json.loads(create.data)["labels"], {"run": "1"})
        self.assertEqual(
            filtered.full_url,
            "https://sandbox.example/v1/sandboxes?label=run%3A1&label=team%3Aa+b",
        )
        self.assertEqual(
            unfiltered.full_url, "https://sandbox.example/v1/sandboxes"
        )
        self.assertEqual(terminate.get_method(), "POST")
        self.assertEqual(
            terminate.full_url, "https://sandbox.example/v1/sandboxes/terminate"
        )
        self.assertEqual(json.loads(terminate.data), {"labels": {"run": "1"}})
        self.assertEqual(result, items)
        with self.assertRaises(ValueError):
            client.terminate_by_labels({})
