"""Service API contract tests for hosted-job HTTP routes over SQLite.

Covers PDK-452 (observation states, safe error allowlist, monotonic state,
zero-provider-read auth/tenant isolation) and PDK-453 (durable cancel intent
across provider failure and process restart without provider delete).
"""

from __future__ import annotations

import copy
import secrets
import sqlite3
from pathlib import Path
from types import SimpleNamespace

import pytest

from bespokelabs.sandbox.control_plane.store import SQLiteStore
from bespokelabs.sandbox.jobs.adapters.gcp_batch import (
    OWNERSHIP_LABEL,
    GcpBatchHostedAdapter,
)
from bespokelabs.sandbox.jobs.api import _SAFE_ERRORS, HostedJobConfiguration
from bespokelabs.sandbox.jobs.app import create_job_app
from bespokelabs.sandbox.jobs.models import ConfiguredJobBinding, JobBinding
from bespokelabs.sandbox.jobs.store import (
    HostedJobRepository,
    hosted_job_hmac,
)
from bespokelabs.sandbox.types import JobState, JobStatus

_AUTHORITY_PEPPER = "service-api-contract-test-pepper"


class _FakeProviderBackend:
    """Offline provider fake tracking all reads, log reads, cancels, and deletes."""

    def __init__(self) -> None:
        self.submits = 0
        self.reads = 0
        self.log_reads = 0
        self.cancels = 0
        self.deletes = 0
        self.jobs: dict[str, JobStatus] = {}
        self.submit_error: Exception | None = None
        self.status_error: Exception | None = None
        self.cancel_error: Exception | None = None
        self.cancel_unavailable = False
        self.cancel_transitions_to: JobState = JobState.CANCELLED

    def reset_counters(self) -> None:
        self.reads = 0
        self.log_reads = 0
        self.cancels = 0
        self.deletes = 0

    def submit_job(self, spec) -> str:
        self.submits += 1
        if self.submit_error is not None:
            raise self.submit_error
        options = spec.backend_options
        name = (
            f"projects/{options['project']}"
            f"/locations/{options['region']}"
            f"/jobs/{options['job_id']}"
        )
        self.jobs[name] = JobStatus(
            name,
            JobState.RUNNING,
            details={
                "uid": f"uid-{secrets.token_hex(8)}",
                "labels": dict(spec.labels),
            },
        )
        return name

    def job_status(self, job_id: str) -> JobStatus:
        self.reads += 1
        if self.status_error is not None:
            raise self.status_error
        status = self.jobs.get(job_id)
        if status is None:
            return JobStatus(job_id, JobState.UNKNOWN, reason="job_not_found")
        return copy.deepcopy(status)

    def cancel_job(self, job_id: str) -> JobStatus:
        self.cancels += 1
        if self.cancel_error is not None:
            raise self.cancel_error
        status = self.jobs[job_id]
        if not status.done:
            status.state = self.cancel_transitions_to
            status.reason = "cancelled"
        return copy.deepcopy(status)

    def delete_job(self, job_id: str) -> None:
        self.deletes += 1
        raise AssertionError(
            f"Provider delete must never be called for {job_id}"
        )


def _logging_response(text: str) -> SimpleNamespace:
    class _Entry:
        text_payload = text

        def __contains__(self, field: str) -> bool:
            return field == "text_payload"

    return SimpleNamespace(
        pages=iter([SimpleNamespace(entries=[_Entry()], next_page_token="")])
    )


class _ServiceAPIHarness:
    """Real create_job_app + SQLiteStore + HostedJobRepository over TestClient."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.hmac_secret = secrets.token_bytes(32)
        self.authority = SQLiteStore(self.db_path, key_pepper=_AUTHORITY_PEPPER)
        self.org = self.authority.create_organization("Primary Org")["id"]
        self.other_org = self.authority.create_organization("Other Org")["id"]
        self.key = self.authority.issue_api_key(
            self.org, name="Primary", scopes=("*",)
        )
        self.other_key = self.authority.issue_api_key(
            self.other_org, name="Other", scopes=("*",)
        )
        self.binding = JobBinding(
            "batch",
            1,
            "gcp_batch",
            "worker-account",
            "example-project",
            "us-central1",
        )
        self.backend = _FakeProviderBackend()
        self.client = self.restart()

    def _cancel_client(self):
        backend = self.backend
        if backend.cancel_unavailable:

            class _DeleteOnlyClient:

                def delete_job(self, *, name, retry=None, timeout=30):
                    return backend.delete_job(name)

            return _DeleteOnlyClient()

        class _CancelClient:

            def cancel_job(self, *, name, retry=None, timeout=30):
                return backend.cancel_job(name)

            def delete_job(self, *, name, retry=None, timeout=30):
                return backend.delete_job(name)

        return _CancelClient()

    def _logging_client(self):
        backend = self.backend

        def list_log_entries(*, request, retry, timeout):
            del request, retry, timeout
            backend.log_reads += 1
            return _logging_response("job output line\n")

        return SimpleNamespace(list_log_entries=list_log_entries)

    def _configured_binding(self) -> ConfiguredJobBinding:
        return ConfiguredJobBinding(
            self.binding,
            frozenset({self.org, self.other_org}),
            lambda: GcpBatchHostedAdapter(
                self.binding,
                lambda: self.backend,
                cancel_client_factory=self._cancel_client,
                logging_client_factory=self._logging_client,
            ),
        )

    def restart(self):
        from fastapi.testclient import TestClient

        authority = SQLiteStore(self.db_path, key_pepper=_AUTHORITY_PEPPER)
        repository = HostedJobRepository(
            authority.connect, hosted_job_hmac(self.hmac_secret)
        )
        configuration = HostedJobConfiguration(
            bindings=(self._configured_binding(),),
            submit_bindings={self.binding.id: self.binding.version},
            hmac_secret=self.hmac_secret,
            admit=lambda principal, binding, spec: True,
        )
        app = create_job_app(
            authority=authority,
            repository=repository,
            configuration=configuration,
        )
        self.authority = authority
        self.client = TestClient(app)
        return self.client

    def headers(self, issued=None) -> dict[str, str]:
        return {"Authorization": f"Bearer {(issued or self.key).secret}"}

    def scoped_headers(self, *scopes: str) -> dict[str, str]:
        issued = self.authority.issue_api_key(
            self.org, name="Scoped", scopes=scopes
        )
        return self.headers(issued)

    def submit_job(self, key: str = "op-1", client=None):
        return (client or self.client).post(
            "/v1/jobs",
            headers={**self.headers(), "Idempotency-Key": key},
            json={
                "binding_id": self.binding.id,
                "spec": {"command": "echo hello"},
            },
        )

    def db_row(self, job_id: str) -> dict:
        with sqlite3.connect(self.db_path) as connection:
            connection.row_factory = sqlite3.Row
            row = connection.execute(
                "SELECT * FROM hosted_jobs WHERE id = ?", (job_id,)
            ).fetchone()
            assert row is not None
            return dict(row)


@pytest.fixture
def h(tmp_path: Path) -> _ServiceAPIHarness:
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    return _ServiceAPIHarness(tmp_path / "jobs.sqlite")


def test_explicit_uncertain_observations_and_null_result_over_http(
    h: _ServiceAPIHarness,
) -> None:
    # 1. Failed submit: dispatch_unconfirmed followed by immediate observation
    # sees no provider job -> uncertain + missing + provider_missing.
    h.backend.submit_error = RuntimeError("upstream-submit-internal-detail")
    unconfirmed = h.submit_job(key="op-submit-fail")
    assert unconfirmed.status_code == 202
    unconfirmed_body = unconfirmed.json()
    assert unconfirmed_body["phase"] == "uncertain"
    assert unconfirmed_body["confidence"] == "missing"
    assert unconfirmed_body["error_code"] == "provider_missing"
    assert unconfirmed_body["error_code"] in _SAFE_ERRORS
    assert unconfirmed_body["result"] is None
    assert "upstream-submit-internal-detail" not in unconfirmed.text
    res = h.client.get(
        f"/v1/jobs/{unconfirmed_body['id']}/result", headers=h.headers()
    )
    assert res.status_code == 200
    assert res.json() == {"result": None}

    # Reset submit error and create a verified active job for observation cases.
    h.backend.submit_error = None
    created = h.submit_job(key="op-observe")
    assert created.status_code == 202
    job_id = created.json()["id"]
    resource_name = h.db_row(job_id)["resource_name"]
    original_status = copy.deepcopy(h.backend.jobs[resource_name])

    # 2. provider_unavailable (unknown/transient provider observation failure)
    h.backend.status_error = RuntimeError("raw-provider-stack-trace")
    unavailable = h.client.get(f"/v1/jobs/{job_id}", headers=h.headers())
    assert unavailable.status_code == 200
    unavailable_body = unavailable.json()
    assert unavailable_body["phase"] == "uncertain"
    assert unavailable_body["confidence"] == "unavailable"
    assert unavailable_body["error_code"] == "provider_unavailable"
    assert unavailable_body["error_code"] in _SAFE_ERRORS
    assert unavailable_body["result"] is None
    assert "raw-provider-stack-trace" not in unavailable.text
    res = h.client.get(f"/v1/jobs/{job_id}/result", headers=h.headers())
    assert res.status_code == 200
    assert res.json() == {"result": None}
    h.backend.status_error = None

    # 3. provider_missing (provider reports UNKNOWN / job disappeared)
    h.backend.jobs.pop(resource_name)
    missing = h.client.get(f"/v1/jobs/{job_id}", headers=h.headers())
    assert missing.status_code == 200
    missing_body = missing.json()
    assert missing_body["phase"] == "uncertain"
    assert missing_body["confidence"] == "missing"
    assert missing_body["error_code"] == "provider_missing"
    assert missing_body["error_code"] in _SAFE_ERRORS
    assert missing_body["result"] is None
    res = h.client.get(f"/v1/jobs/{job_id}/result", headers=h.headers())
    assert res.status_code == 200
    assert res.json() == {"result": None}

    # 4. ownership_conflict (provider returns mismatched UID / owner label)
    conflict_status = copy.deepcopy(original_status)
    conflict_status.details["uid"] = "different-provider-uid"
    conflict_status.details["labels"] = {OWNERSHIP_LABEL: "wrong-owner"}
    h.backend.jobs[resource_name] = conflict_status
    conflict = h.client.get(f"/v1/jobs/{job_id}", headers=h.headers())
    assert conflict.status_code == 200
    conflict_body = conflict.json()
    assert conflict_body["phase"] == "uncertain"
    assert conflict_body["confidence"] == "ownership_conflict"
    assert conflict_body["error_code"] == "ownership_conflict"
    assert conflict_body["error_code"] in _SAFE_ERRORS
    assert conflict_body["result"] is None
    res = h.client.get(f"/v1/jobs/{job_id}/result", headers=h.headers())
    assert res.status_code == 200
    assert res.json() == {"result": None}


def test_error_code_allowlist_filters_unrecognized_values(
    h: _ServiceAPIHarness,
) -> None:
    created = h.submit_job(key="op-allowlist")
    assert created.status_code == 202
    job_id = created.json()["id"]
    resource_name = h.db_row(job_id)["resource_name"]

    # Transition to terminal so GET reads directly from DB without overwriting.
    h.backend.jobs[resource_name].state = JobState.SUCCEEDED
    h.backend.jobs[resource_name].exit_code = 0
    done = h.client.get(f"/v1/jobs/{job_id}", headers=h.headers())
    assert done.status_code == 200
    assert done.json()["phase"] == "terminal"

    # Inject a non-allowlisted error_code directly in SQLite and confirm it is stripped.
    with sqlite3.connect(h.db_path) as connection:
        connection.execute(
            "UPDATE hosted_jobs SET error_code = ? WHERE id = ?",
            ("unlisted_internal_error", job_id),
        )
    filtered = h.client.get(f"/v1/jobs/{job_id}", headers=h.headers())
    assert filtered.status_code == 200
    assert filtered.json()["error_code"] is None
    assert "unlisted_internal_error" not in filtered.text


def test_stale_running_to_pending_regression_rejected_monotonically_over_http(
    h: _ServiceAPIHarness,
) -> None:
    created = h.submit_job(key="op-monotonic")
    assert created.status_code == 202
    job_id = created.json()["id"]
    assert created.json()["phase"] == "active"
    assert created.json()["state"] == "running"
    resource_name = h.db_row(job_id)["resource_name"]

    # Provider returns stale PENDING for an already-observed RUNNING job.
    h.backend.jobs[resource_name].state = JobState.PENDING
    regressed = h.client.get(f"/v1/jobs/{job_id}", headers=h.headers())
    assert regressed.status_code == 200
    body = regressed.json()
    assert body["phase"] == "active"
    assert body["state"] == "running"
    assert body["confidence"] == "verified"
    assert body["result"] is None
    assert h.db_row(job_id)["state"] == "running"

    result = h.client.get(f"/v1/jobs/{job_id}/result", headers=h.headers())
    assert result.status_code == 200
    assert result.json() == {"result": None}

    # Once terminal, stale non-terminal provider states never reopen the job.
    h.backend.jobs[resource_name].state = JobState.SUCCEEDED
    h.backend.jobs[resource_name].exit_code = 0
    terminal = h.client.get(f"/v1/jobs/{job_id}", headers=h.headers())
    assert terminal.status_code == 200
    assert terminal.json()["phase"] == "terminal"
    assert terminal.json()["state"] == "succeeded"

    h.backend.reset_counters()
    h.backend.jobs[resource_name].state = JobState.PENDING
    after_terminal = h.client.get(f"/v1/jobs/{job_id}", headers=h.headers())
    assert after_terminal.status_code == 200
    assert after_terminal.json()["phase"] == "terminal"
    assert after_terminal.json()["state"] == "succeeded"
    assert h.backend.reads == 0


def test_zero_provider_reads_on_401_403_404_across_all_job_routes(
    h: _ServiceAPIHarness,
) -> None:
    created = h.submit_job(key="op-isolation")
    assert created.status_code == 202
    job_id = created.json()["id"]
    h.backend.reset_counters()

    def hit_all(target_id: str, hdrs: dict[str, str]) -> list[int]:
        return [
            h.client.get(f"/v1/jobs/{target_id}", headers=hdrs).status_code,
            h.client.get(
                f"/v1/jobs/{target_id}/result", headers=hdrs
            ).status_code,
            h.client.get(
                f"/v1/jobs/{target_id}/logs", headers=hdrs
            ).status_code,
            h.client.post(
                f"/v1/jobs/{target_id}/cancel", headers=hdrs
            ).status_code,
        ]

    # 401: missing credentials and invalid credentials.
    assert hit_all(job_id, {}) == [401, 401, 401, 401]
    assert hit_all(job_id, {"Authorization": "Bearer invalid-token"}) == [
        401,
        401,
        401,
        401,
    ]

    # 403: valid same-org key without job scopes.
    no_job_scope = h.scoped_headers("sandboxes:read")
    assert hit_all(job_id, no_job_scope) == [403, 403, 403, 403]

    # 403: mismatched narrow job scopes.
    read_only = h.scoped_headers("jobs:read")
    assert (
        h.client.get(f"/v1/jobs/{job_id}/result", headers=read_only).status_code
        == 403
    )
    assert (
        h.client.get(f"/v1/jobs/{job_id}/logs", headers=read_only).status_code
        == 403
    )
    assert (
        h.client.post(
            f"/v1/jobs/{job_id}/cancel", headers=read_only
        ).status_code
        == 403
    )
    cancel_only = h.scoped_headers("jobs:cancel")
    assert (
        h.client.get(f"/v1/jobs/{job_id}", headers=cancel_only).status_code
        == 403
    )

    # 404: cross-tenant valid key and nonexistent job id.
    assert hit_all(job_id, h.headers(h.other_key)) == [404, 404, 404, 404]
    assert hit_all("nonexistent-job-id", h.headers()) == [404, 404, 404, 404]

    # Provider must never have been touched by any rejected request.
    assert h.backend.reads == 0
    assert h.backend.log_reads == 0
    assert h.backend.cancels == 0
    assert h.backend.deletes == 0


def test_durable_cancel_intent_survives_provider_failure_and_restart_via_get(
    h: _ServiceAPIHarness,
) -> None:
    created = h.submit_job(key="op-cancel-get")
    assert created.status_code == 202
    job_id = created.json()["id"]

    # Provider cancel fails transiently during POST /cancel.
    h.backend.cancel_error = RuntimeError("transient-cancel-rpc-failure")
    failed_cancel = h.client.post(
        f"/v1/jobs/{job_id}/cancel", headers=h.headers()
    )
    assert failed_cancel.status_code == 200
    body = failed_cancel.json()
    assert body["cancel_requested"] is True
    assert body["phase"] == "uncertain"
    assert body["confidence"] == "unavailable"
    assert body["error_code"] == "cancel_unconfirmed"
    assert body["result"] is None
    assert "transient-cancel-rpc-failure" not in failed_cancel.text
    assert h.db_row(job_id)["cancel_requested"] == 1
    assert h.backend.cancels == 1
    assert h.backend.deletes == 0

    # Restart with fresh app, fresh SQLiteStore, and fresh HostedJobRepository.
    restarted = h.restart()
    h.backend.cancel_error = None

    # Subsequent GET drives the persisted cancel intent to completion.
    observed = restarted.get(f"/v1/jobs/{job_id}", headers=h.headers())
    assert observed.status_code == 200
    observed_body = observed.json()
    assert observed_body["cancel_requested"] is True
    assert observed_body["phase"] == "terminal"
    assert observed_body["state"] == "cancelled"
    assert observed_body["confidence"] == "verified"
    assert observed_body["result"]["state"] == "cancelled"
    assert h.backend.cancels == 2
    assert h.backend.deletes == 0

    result = restarted.get(f"/v1/jobs/{job_id}/result", headers=h.headers())
    assert result.status_code == 200
    assert result.json()["result"]["state"] == "cancelled"


def test_durable_cancel_intent_survives_unavailable_cancel_and_restart_via_post(
    h: _ServiceAPIHarness,
) -> None:
    created = h.submit_job(key="op-cancel-post")
    assert created.status_code == 202
    job_id = created.json()["id"]

    # Provider cancel RPC is unavailable (delete-only client must never be called).
    h.backend.cancel_unavailable = True
    unavailable = h.client.post(
        f"/v1/jobs/{job_id}/cancel", headers=h.headers()
    )
    assert unavailable.status_code == 200
    body = unavailable.json()
    assert body["cancel_requested"] is True
    assert body["phase"] == "uncertain"
    assert body["confidence"] == "unavailable"
    assert body["error_code"] == "cancel_unavailable"
    assert body["result"] is None
    assert h.db_row(job_id)["cancel_requested"] == 1
    assert h.backend.cancels == 0
    assert h.backend.deletes == 0

    # Result endpoint stays null while cancellation is unconfirmed.
    res = h.client.get(f"/v1/jobs/{job_id}/result", headers=h.headers())
    assert res.status_code == 200
    assert res.json() == {"result": None}
    assert h.backend.deletes == 0

    # Restart with fresh app/repository and restore cancel RPC availability.
    restarted = h.restart()
    h.backend.cancel_unavailable = False

    # Replaying POST /cancel after restart completes cancellation without delete.
    cancelled = restarted.post(f"/v1/jobs/{job_id}/cancel", headers=h.headers())
    assert cancelled.status_code == 200
    cancelled_body = cancelled.json()
    assert cancelled_body["cancel_requested"] is True
    assert cancelled_body["phase"] == "terminal"
    assert cancelled_body["state"] == "cancelled"
    assert cancelled_body["result"]["state"] == "cancelled"
    assert h.backend.cancels == 1
    assert h.backend.deletes == 0
