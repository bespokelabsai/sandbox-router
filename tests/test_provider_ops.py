"""Offline unit and boundary tests for concrete provider-ops adapters."""

from __future__ import annotations

import enum
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from bespokelabs.sandbox.control_plane import provider_ops
from bespokelabs.sandbox.control_plane.provider_ops import (
    SUPPORTED_PROVIDERS,
    TENANT_ORG_LABEL,
    HealthCheckResult,
    ProviderOpsBundle,
    build_provider_ops,
    map_provider_status,
)
from bespokelabs.sandbox.control_plane.reconciliation import (
    PROVIDER_STATUSES,
    lookup_resource,
    normalize_observation,
)
from bespokelabs.sandbox.control_plane.service import ControlPlane
from bespokelabs.sandbox.control_plane.store import SQLiteStore
from bespokelabs.sandbox.exceptions import (
    BackendNotInstalledError,
    SandboxAuthenticationError,
    SandboxConnectionError,
    SandboxError,
    SandboxExecutionError,
    SandboxTimeoutError,
)
from bespokelabs.sandbox.types import SandboxResult

UTC = timezone.utc
FIXED_NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)


# ---------------------------------------------------------------------------
# Fake error classes mimicking provider SDK exceptions
# ---------------------------------------------------------------------------


class _HttpError(Exception):

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class _K8sApiException(Exception):

    def __init__(self, message: str, *, status: int) -> None:
        super().__init__(message)
        self.status = status


class NotFoundError(Exception):
    pass


class NotFoundException(Exception):
    pass


class DaytonaNotFoundError(Exception):
    pass


class SandboxNotFoundError(Exception):
    pass


class _DaytonaState(enum.Enum):
    STARTED = "started"
    CREATING = "creating"
    STOPPING = "stopping"
    STOPPED = "stopped"
    BUILD_FAILED = "build_failed"
    WEIRD = "cosmic_ray"


class _StepClock:

    def __init__(self, values: list[float]) -> None:
        self._values = list(values)

    def __call__(self) -> float:
        return self._values.pop(0)


# ---------------------------------------------------------------------------
# Fake clients for each of the 5 providers
# ---------------------------------------------------------------------------


class _FakeK8sCore:

    def __init__(self) -> None:
        self.pods: dict[tuple[str, str], dict] = {}
        self.deleted: list[tuple[str, str]] = []
        self.list_error: Exception | None = None
        self.read_error: Exception | None = None
        self.delete_error: Exception | None = None
        self.paginated: bool = False

    def add_pod(
        self,
        name: str,
        *,
        namespace: str = "sandboxes",
        org: str | None = "org-1",
        phase: str = "Running",
        deleting: bool = False,
    ) -> None:
        labels = {TENANT_ORG_LABEL: org} if org is not None else {}
        meta: dict[str, object] = {
            "name": name,
            "namespace": namespace,
            "labels": labels,
        }
        if deleting:
            meta["deletionTimestamp"] = "2026-06-01T11:59:59Z"
        self.pods[(namespace, name)] = {
            "metadata": meta,
            "status": {"phase": phase},
        }

    def list_namespaced_pod(
        self,
        namespace: str,
        *,
        label_selector: str | None = None,
        limit: int | None = None,
        _continue: str | None = None,
        _request_timeout: float | None = None,
    ) -> dict:
        del label_selector, _request_timeout
        if self.list_error is not None:
            raise self.list_error
        items = [pod for (ns, _), pod in self.pods.items() if ns == namespace]
        if limit is not None:
            return {"items": items[:limit], "metadata": {}}
        if self.paginated and len(items) > 1:
            if _continue is None:
                return {"items": items[:1], "metadata": {"continue": "tok-2"}}
            return {"items": items[1:], "metadata": {}}
        return {"items": items, "metadata": {}}

    def read_namespaced_pod(
        self,
        name: str,
        namespace: str,
        *,
        _request_timeout: float | None = None,
    ) -> dict:
        del _request_timeout
        if self.read_error is not None:
            raise self.read_error
        pod = self.pods.get((namespace, name))
        if pod is None:
            raise _K8sApiException("pod not found", status=404)
        return pod

    def delete_namespaced_pod(
        self,
        name: str,
        namespace: str,
        *,
        _request_timeout: float | None = None,
    ) -> None:
        del _request_timeout
        if self.delete_error is not None:
            raise self.delete_error
        if (namespace, name) not in self.pods:
            raise _K8sApiException("pod not found", status=404)
        self.deleted.append((namespace, name))
        del self.pods[(namespace, name)]


class _FakeModalSandbox:

    def __init__(
        self,
        object_id: str,
        *,
        org: str | None = "org-1",
        poll_value: int | None = None,
        status: str | None = None,
        terminate_error: Exception | None = None,
    ) -> None:
        self.object_id = object_id
        self._tags = {TENANT_ORG_LABEL: org} if org is not None else {}
        self._poll_value = poll_value
        if status is not None:
            self.status = status
        self.terminated = False
        self._terminate_error = terminate_error

    def get_tags(self) -> dict[str, str]:
        return dict(self._tags)

    def poll(self) -> int | None:
        return self._poll_value

    def terminate(self) -> None:
        if self._terminate_error is not None:
            raise self._terminate_error
        self.terminated = True


class _FakeModalModule:

    def __init__(self) -> None:
        self.sandboxes: dict[str, _FakeModalSandbox] = {}
        self.list_error: Exception | None = None
        self.from_id_error: Exception | None = None
        self.Sandbox = self

    def add(self, sb: _FakeModalSandbox) -> None:
        self.sandboxes[sb.object_id] = sb

    def list(self, *, tags: dict[str, str] | None = None):
        del tags
        if self.list_error is not None:
            raise self.list_error
        return iter(list(self.sandboxes.values()))

    def from_id(self, sandbox_id: str) -> _FakeModalSandbox:
        if self.from_id_error is not None:
            raise self.from_id_error
        sb = self.sandboxes.get(sandbox_id)
        if sb is None:
            raise NotFoundError(f"modal sandbox {sandbox_id} missing")
        return sb


class _FakeDaytonaClient:

    def __init__(self) -> None:
        self.sandboxes: dict[str, SimpleNamespace] = {}
        self.deleted: list[str] = []
        self.list_error: Exception | None = None
        self.get_error: Exception | None = None
        self.delete_error: Exception | None = None

    def add(
        self,
        sandbox_id: str,
        *,
        org: str | None = "org-1",
        state: object = _DaytonaState.STARTED,
    ) -> None:
        labels = {TENANT_ORG_LABEL: org} if org is not None else {}
        self.sandboxes[sandbox_id] = SimpleNamespace(
            id=sandbox_id, labels=labels, state=state
        )

    def list(self, query: object = None) -> list[SimpleNamespace]:
        del query
        if self.list_error is not None:
            raise self.list_error
        return list(self.sandboxes.values())

    def get(self, sandbox_id: str) -> SimpleNamespace:
        if self.get_error is not None:
            raise self.get_error
        sb = self.sandboxes.get(sandbox_id)
        if sb is None:
            raise DaytonaNotFoundError(f"{sandbox_id} not found")
        return sb

    def delete(self, sandbox: SimpleNamespace) -> None:
        if self.delete_error is not None:
            raise self.delete_error
        if sandbox.id not in self.sandboxes:
            raise DaytonaNotFoundError(f"{sandbox.id} not found")
        self.deleted.append(sandbox.id)
        del self.sandboxes[sandbox.id]


class _FakeE2BPaginator:

    def __init__(self, pages: list[list[SimpleNamespace]]) -> None:
        self._pages = list(pages)

    @property
    def has_next(self) -> bool:
        return bool(self._pages)

    def next_items(self) -> list[SimpleNamespace]:
        return self._pages.pop(0) if self._pages else []


class _FakeE2BClient:

    def __init__(self) -> None:
        self.sandboxes: dict[str, SimpleNamespace] = {}
        self.killed: list[str] = []
        self.list_error: Exception | None = None
        self.get_error: Exception | None = None
        self.kill_error: Exception | None = None
        self.use_paginator: bool = True

    def add(
        self,
        sandbox_id: str,
        *,
        org: str | None = "org-1",
        state: str | None = None,
    ) -> None:
        metadata = {TENANT_ORG_LABEL: org} if org is not None else {}
        self.sandboxes[sandbox_id] = SimpleNamespace(
            sandbox_id=sandbox_id, metadata=metadata, state=state
        )

    def list(self, *, limit: int | None = None):
        if self.list_error is not None:
            raise self.list_error
        items = list(self.sandboxes.values())
        if limit is not None:
            items = items[:limit]
        if self.use_paginator and len(items) > 1:
            return _FakeE2BPaginator([items[:1], items[1:]])
        return items

    def get_info(self, sandbox_id: str) -> SimpleNamespace:
        if self.get_error is not None:
            raise self.get_error
        sb = self.sandboxes.get(sandbox_id)
        if sb is None:
            raise NotFoundException(f"e2b {sandbox_id} not found")
        return sb

    def kill(self, sandbox_id: str) -> bool:
        if self.kill_error is not None:
            raise self.kill_error
        if sandbox_id not in self.sandboxes:
            raise NotFoundException(f"e2b {sandbox_id} not found")
        self.killed.append(sandbox_id)
        del self.sandboxes[sandbox_id]
        return True


class _FakeTensorlakeClient:

    def __init__(self) -> None:
        self.sandboxes: dict[str, SimpleNamespace] = {}
        self.deleted: list[str] = []
        self.list_error: Exception | None = None
        self.get_error: Exception | None = None
        self.delete_error: Exception | None = None

    def add(
        self,
        sandbox_id: str,
        *,
        name: str | None = "org-1-sbx",
        status: str = "running",
        labels: dict[str, str] | None = None,
    ) -> None:
        self.sandboxes[sandbox_id] = SimpleNamespace(
            sandbox_id=sandbox_id, name=name, status=status, labels=labels
        )

    def list(self) -> list[SimpleNamespace]:
        if self.list_error is not None:
            raise self.list_error
        return list(self.sandboxes.values())

    def get(self, sandbox_id: str) -> SimpleNamespace:
        if self.get_error is not None:
            raise self.get_error
        sb = self.sandboxes.get(sandbox_id)
        if sb is None:
            raise SandboxNotFoundError(f"tensorlake {sandbox_id} not found")
        return sb

    def delete(self, sandbox_id: str) -> None:
        if self.delete_error is not None:
            raise self.delete_error
        if sandbox_id not in self.sandboxes:
            raise SandboxNotFoundError(f"tensorlake {sandbox_id} not found")
        self.deleted.append(sandbox_id)
        del self.sandboxes[sandbox_id]


# ---------------------------------------------------------------------------
# General contract tests
# ---------------------------------------------------------------------------


def test_no_cloud_sdks_imported_at_module_load():
    for sdk in (
        "kubernetes",
        "modal",
        "daytona",
        "e2b_code_interpreter",
        "tensorlake",
    ):
        assert sdk not in sys.modules, f"{sdk} should not be eagerly imported"


def test_build_provider_ops_bundle_and_validation():
    bundle = build_provider_ops(
        ["Kubernetes", " modal ", "daytona", "e2b", "tensorlake"],
        client_factories={
            "kubernetes": _FakeK8sCore,
            "modal": _FakeModalModule,
            "daytona": _FakeDaytonaClient,
            "e2b": _FakeE2BClient,
            "tensorlake": _FakeTensorlakeClient,
        },
        now=lambda: FIXED_NOW,
    )
    assert isinstance(bundle, ProviderOpsBundle)
    assert set(bundle.health_checks) == SUPPORTED_PROVIDERS
    assert set(bundle.reconcilers) == SUPPORTED_PROVIDERS
    assert set(bundle.terminators) == SUPPORTED_PROVIDERS

    hc, rec, term = bundle
    assert hc is bundle.health_checks
    assert rec is bundle.reconcilers
    assert term is bundle.terminators

    kwargs = bundle.as_control_plane_kwargs()
    assert set(kwargs) == {
        "provider_health_checks",
        "provider_reconcilers",
        "provider_terminators",
    }

    with pytest.raises(ValueError, match="unsupported provider ops backend"):
        build_provider_ops(["unknown_cloud"])


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Pending", "provisioning"),
        ("creating", "provisioning"),
        ("starting", "provisioning"),
        ("running", "running"),
        ("started", "running"),
        ("stopping", "stopping"),
        ("destroying", "stopping"),
        ("suspending", "stopping"),
        ("terminated", "terminated"),
        ("stopped", "terminated"),
        ("suspended", "terminated"),
        ("Succeeded", "terminated"),
        ("failed", "failed"),
        ("build-failed", "failed"),
        ("timeout", "failed"),
        (_DaytonaState.STARTED, "running"),
        (_DaytonaState.BUILD_FAILED, "failed"),
        (_DaytonaState.WEIRD, "unknown"),
        (None, "unknown"),
        ("unrecognized-state", "unknown"),
    ],
)
def test_map_provider_status(raw: object, expected: str):
    mapped = map_provider_status(raw)
    assert mapped == expected
    assert mapped in PROVIDER_STATUSES


# ---------------------------------------------------------------------------
# Parametrized cross-provider health-check tests
# ---------------------------------------------------------------------------


def _make_fake_for(backend: str):
    if backend == "kubernetes":
        return _FakeK8sCore()
    if backend == "modal":
        return _FakeModalModule()
    if backend == "daytona":
        return _FakeDaytonaClient()
    if backend == "e2b":
        return _FakeE2BClient()
    if backend == "tensorlake":
        return _FakeTensorlakeClient()
    raise AssertionError(backend)


@pytest.mark.parametrize("backend", sorted(SUPPORTED_PROVIDERS))
def test_health_check_healthy_and_latency(backend: str):
    fake = _make_fake_for(backend)
    clock = _StepClock([10.0, 10.0425])
    bundle = build_provider_ops(
        [backend],
        client_factories={backend: lambda: fake},
        namespace="sandboxes",
        now=lambda: FIXED_NOW,
        monotonic=clock,
    )
    res = bundle.health_checks[backend]()
    assert isinstance(res, dict)
    assert isinstance(res, HealthCheckResult)
    assert bool(res) is True
    assert res["backend"] == backend
    assert res["status"] == "healthy"
    assert res["latency_ms"] == 42.5
    assert res["checked_at"] == FIXED_NOW.isoformat()
    assert res["error"] is None


@pytest.mark.parametrize("backend", sorted(SUPPORTED_PROVIDERS))
def test_health_check_degraded_on_transient_error(backend: str):
    fake = _make_fake_for(backend)
    fake.list_error = TimeoutError("upstream timed out")
    bundle = build_provider_ops(
        [backend],
        client_factories={backend: lambda: fake},
        namespace="sandboxes",
        now=lambda: FIXED_NOW,
    )
    res = bundle.health_checks[backend]({"API_KEY": "placeholder"})
    assert bool(res) is False
    assert res["status"] == "degraded"
    assert res["error"] is not None
    assert "TimeoutError" in res["error"]


@pytest.mark.parametrize("backend", sorted(SUPPORTED_PROVIDERS))
def test_health_check_unhealthy_and_redacts_secrets(backend: str):
    fake = _make_fake_for(backend)
    fake.list_error = _HttpError(
        "401 Unauthorized: Bearer supersecret123 e2b_live_tok999 "
        "dtn_secret888 bsk_live_abc123 api_key=my_raw_key",
        status_code=401,
    )
    bundle = build_provider_ops(
        [backend],
        client_factories={backend: lambda: fake},
        namespace="sandboxes",
        now=lambda: FIXED_NOW,
    )
    res = bundle.health_checks[backend]()
    assert bool(res) is False
    assert res["status"] == "unhealthy"
    assert res["error"] is not None
    for leaked in (
        "supersecret123",
        "e2b_live_tok999",
        "dtn_secret888",
        "bsk_live_abc123",
        "my_raw_key",
    ):
        assert leaked not in res["error"]
    assert "[REDACTED]" in res["error"]


@pytest.mark.parametrize("backend", sorted(SUPPORTED_PROVIDERS))
def test_health_check_unhealthy_when_sdk_missing(backend: str):
    def missing_sdk():
        raise BackendNotInstalledError("sdk missing", backend=backend)

    bundle = build_provider_ops(
        [backend],
        client_factories={backend: missing_sdk},
        now=lambda: FIXED_NOW,
    )
    res = bundle.health_checks[backend]()
    assert bool(res) is False
    assert res["status"] == "unhealthy"


# ---------------------------------------------------------------------------
# Provider-specific reconciler & terminator tests
# ---------------------------------------------------------------------------


def test_kubernetes_reconciler_and_terminator():
    core = _FakeK8sCore()
    core.paginated = True
    core.add_pod("pod-run", org="org-1", phase="Running")
    core.add_pod("pod-stop", org="org-1", phase="Running", deleting=True)
    core.add_pod("pod-pend", org="org-1", phase="Pending")
    core.add_pod("pod-done", org="org-1", phase="Succeeded")
    core.add_pod("pod-fail", org="org-1", phase="Failed")
    core.add_pod("pod-other", org="org-2", phase="Running")
    core.add_pod("pod-unlabeled", org=None, phase="Running")

    bundle = build_provider_ops(
        ["kubernetes"],
        client_factories={"kubernetes": lambda: core},
        namespace="sandboxes",
        now=lambda: FIXED_NOW,
    )
    rec = bundle.reconcilers["kubernetes"]
    term = bundle.terminators["kubernetes"]

    listed = rec.list_resources("org-1")
    by_id = {obs.provider_resource_id: obs for obs in listed}
    assert set(by_id) == {
        "sandboxes/pod-run",
        "sandboxes/pod-stop",
        "sandboxes/pod-pend",
        "sandboxes/pod-done",
        "sandboxes/pod-fail",
    }
    assert by_id["sandboxes/pod-run"].status == "running"
    assert by_id["sandboxes/pod-stop"].status == "stopping"
    assert by_id["sandboxes/pod-pend"].status == "provisioning"
    assert by_id["sandboxes/pod-done"].status == "terminated"
    assert by_id["sandboxes/pod-fail"].status == "failed"
    for obs in listed:
        assert obs.matches("org-1", "kubernetes")
        assert normalize_observation(obs, now=FIXED_NOW) is not None

    # Direct lookup: found, missing (404), cross-tenant (fail-closed unknown),
    # transient (503 -> unknown), permission (403 -> unknown).
    assert rec.get_resource("org-1", "sandboxes/pod-run").status == "running"
    assert rec.get_resource("org-1", "sandboxes/gone").status == "missing"
    assert rec.get_resource("org-1", "sandboxes/pod-other").status == "unknown"

    core.read_error = _K8sApiException("unavailable", status=503)
    assert rec.get_resource("org-1", "sandboxes/pod-run").status == "unknown"
    core.read_error = _K8sApiException("forbidden", status=403)
    assert rec.get_resource("org-1", "sandboxes/pod-run").status == "unknown"
    core.read_error = None

    # Terminator: cross-tenant rejected, owned deleted, 404 idempotent, 500 raises.
    with pytest.raises(SandboxAuthenticationError):
        term("org-1", "sandboxes/pod-other")
    assert ("sandboxes", "pod-other") in core.pods

    term("org-1", "sandboxes/pod-run")
    assert ("sandboxes", "pod-run") in core.deleted
    assert ("sandboxes", "pod-run") not in core.pods

    # Idempotent repeat on already-deleted resource.
    term("org-1", "sandboxes/pod-run")
    term("sandboxes/pod-run")

    core.delete_error = _K8sApiException("internal error", status=500)
    with pytest.raises(SandboxConnectionError) as exc_info:
        term("org-1", "sandboxes/pod-pend")
    assert exc_info.value.backend == "kubernetes"
    assert exc_info.value.op == "destroy"


def test_modal_reconciler_and_terminator():
    modal = _FakeModalModule()
    modal.add(_FakeModalSandbox("sb-run", org="org-1", poll_value=None))
    modal.add(_FakeModalSandbox("sb-done", org="org-1", poll_value=0))
    modal.add(_FakeModalSandbox("sb-fail", org="org-1", poll_value=137))
    modal.add(_FakeModalSandbox("sb-prov", org="org-1", status="starting"))
    modal.add(_FakeModalSandbox("sb-other", org="org-2", poll_value=None))
    modal.add(_FakeModalSandbox("sb-unlabeled", org=None, poll_value=None))

    bundle = build_provider_ops(
        ["modal"],
        client_factories={"modal": lambda: modal},
        now=lambda: FIXED_NOW,
    )
    rec = bundle.reconcilers["modal"]
    term = bundle.terminators["modal"]

    listed = rec.list_resources("org-1")
    by_id = {obs.provider_resource_id: obs.status for obs in listed}
    assert by_id == {
        "sb-run": "running",
        "sb-done": "terminated",
        "sb-fail": "failed",
        "sb-prov": "provisioning",
    }

    assert rec.get_resource("org-1", "sb-run").status == "running"
    assert rec.get_resource("org-1", "sb-missing").status == "missing"
    assert rec.get_resource("org-1", "sb-other").status == "unknown"

    modal.from_id_error = ConnectionError("network reset")
    assert rec.get_resource("org-1", "sb-run").status == "unknown"
    modal.from_id_error = PermissionError("denied")
    assert rec.get_resource("org-1", "sb-run").status == "unknown"
    modal.from_id_error = None

    with pytest.raises(SandboxAuthenticationError):
        term("org-1", "sb-other")
    assert modal.sandboxes["sb-other"].terminated is False

    term("org-1", "sb-run")
    assert modal.sandboxes["sb-run"].terminated is True

    # Already gone -> idempotent success.
    term("org-1", "sb-missing")

    # Failure propagation.
    modal.sandboxes["sb-prov"]._terminate_error = TimeoutError("rpc timeout")
    with pytest.raises(SandboxTimeoutError) as exc_info:
        term("org-1", "sb-prov")
    assert exc_info.value.backend == "modal"
    assert exc_info.value.op == "destroy"


def test_daytona_reconciler_and_terminator():
    client = _FakeDaytonaClient()
    client.add("d-run", org="org-1", state=_DaytonaState.STARTED)
    client.add("d-prov", org="org-1", state=_DaytonaState.CREATING)
    client.add("d-stop", org="org-1", state=_DaytonaState.STOPPING)
    client.add("d-term", org="org-1", state=_DaytonaState.STOPPED)
    client.add("d-fail", org="org-1", state=_DaytonaState.BUILD_FAILED)
    client.add("d-weird", org="org-1", state=_DaytonaState.WEIRD)
    client.add("d-other", org="org-2", state=_DaytonaState.STARTED)

    bundle = build_provider_ops(
        ["daytona"],
        client_factories={"daytona": lambda: client},
        now=lambda: FIXED_NOW,
    )
    rec = bundle.reconcilers["daytona"]
    term = bundle.terminators["daytona"]

    listed = rec.list_resources("org-1")
    by_id = {obs.provider_resource_id: obs.status for obs in listed}
    assert by_id == {
        "d-run": "running",
        "d-prov": "provisioning",
        "d-stop": "stopping",
        "d-term": "terminated",
        "d-fail": "failed",
        "d-weird": "unknown",
    }

    assert rec.get_resource("org-1", "d-run").status == "running"
    assert rec.get_resource("org-1", "d-absent").status == "missing"
    assert rec.get_resource("org-1", "d-other").status == "unknown"

    client.get_error = _HttpError("rate limited", status_code=429)
    assert rec.get_resource("org-1", "d-run").status == "unknown"
    client.get_error = _HttpError("unauthorized", status_code=401)
    assert rec.get_resource("org-1", "d-run").status == "unknown"
    client.get_error = None

    with pytest.raises(SandboxAuthenticationError):
        term("org-1", "d-other")
    assert "d-other" in client.sandboxes

    term("org-1", "d-run")
    assert "d-run" in client.deleted
    term("org-1", "d-run")  # idempotent 404

    # Single-arg ControlPlane call signature.
    term("d-term")
    assert "d-term" in client.deleted

    client.delete_error = RuntimeError("unexpected 500")
    with pytest.raises(SandboxExecutionError) as exc_info:
        term("org-1", "d-prov")
    assert exc_info.value.backend == "daytona"
    assert exc_info.value.op == "destroy"


def test_e2b_reconciler_and_terminator():
    client = _FakeE2BClient()
    client.add("e-run", org="org-1", state=None)
    client.add("e-paused", org="org-1", state="paused")
    client.add("e-other", org="org-2", state="running")
    client.add("e-unlabeled", org=None, state="running")

    bundle = build_provider_ops(
        ["e2b"],
        client_factories={"e2b": lambda: client},
        now=lambda: FIXED_NOW,
    )
    rec = bundle.reconcilers["e2b"]
    term = bundle.terminators["e2b"]

    listed = rec.list_resources("org-1")
    by_id = {obs.provider_resource_id: obs.status for obs in listed}
    assert by_id == {"e-run": "running", "e-paused": "terminated"}

    assert rec.get_resource("org-1", "e-paused").status == "terminated"
    assert rec.get_resource("org-1", "e-missing").status == "missing"
    assert rec.get_resource("org-1", "e-other").status == "unknown"

    client.get_error = _HttpError("gateway timeout", status_code=504)
    assert rec.get_resource("org-1", "e-run").status == "unknown"
    client.get_error = None

    with pytest.raises(SandboxAuthenticationError):
        term("org-1", "e-other")
    assert "e-other" in client.sandboxes

    term("org-1", "e-run")
    assert "e-run" in client.killed
    term("org-1", "e-run")  # idempotent 404

    client.kill_error = _HttpError("forbidden", status_code=403)
    with pytest.raises(SandboxAuthenticationError):
        term("org-1", "e-paused")


def test_tensorlake_reconciler_and_terminator():
    client = _FakeTensorlakeClient()
    client.add("tl-run", name="org-1-job1", status="running")
    client.add("tl-pend", name="org-1/job2", status="pending")
    client.add("tl-susp", name="org-1:job3", status="suspended")
    client.add("tl-to", name="org-1", status="timeout")
    client.add(
        "tl-labeled",
        name="custom-name",
        status="running",
        labels={TENANT_ORG_LABEL: "org-1"},
    )
    # Prefix-collision guard: org-10 must NOT match org-1!
    client.add("tl-collision", name="org-10-job", status="running")
    client.add("tl-other", name="org-2-job", status="running")

    bundle = build_provider_ops(
        ["tensorlake"],
        client_factories={"tensorlake": lambda: client},
        now=lambda: FIXED_NOW,
    )
    rec = bundle.reconcilers["tensorlake"]
    term = bundle.terminators["tensorlake"]

    listed = rec.list_resources("org-1")
    by_id = {obs.provider_resource_id: obs.status for obs in listed}
    assert by_id == {
        "tl-run": "running",
        "tl-pend": "provisioning",
        "tl-susp": "terminated",
        "tl-to": "failed",
        "tl-labeled": "running",
    }

    assert rec.get_resource("org-1", "tl-run").status == "running"
    assert rec.get_resource("org-1", "tl-gone").status == "missing"
    assert rec.get_resource("org-1", "tl-collision").status == "unknown"
    assert rec.get_resource("org-1", "tl-other").status == "unknown"

    client.get_error = _HttpError("server error", status_code=500)
    assert rec.get_resource("org-1", "tl-run").status == "unknown"
    client.get_error = None

    with pytest.raises(SandboxAuthenticationError):
        term("org-1", "tl-collision")
    assert "tl-collision" in client.sandboxes

    term("org-1", "tl-run")
    assert "tl-run" in client.deleted
    term("org-1", "tl-run")  # idempotent not-found

    client.delete_error = ConnectionError("reset by peer")
    with pytest.raises(SandboxConnectionError) as exc_info:
        term("org-1", "tl-pend")
    assert exc_info.value.backend == "tensorlake"
    assert exc_info.value.op == "destroy"


def test_list_resources_propagates_normalized_sandbox_error():
    client = _FakeDaytonaClient()
    client.list_error = _HttpError("service unavailable", status_code=503)
    bundle = build_provider_ops(
        ["daytona"],
        client_factories={"daytona": lambda: client},
        now=lambda: FIXED_NOW,
    )
    with pytest.raises(SandboxConnectionError) as exc_info:
        bundle.reconcilers["daytona"].list_resources("org-1")
    assert exc_info.value.backend == "daytona"
    assert exc_info.value.op == "list"


def test_lookup_resource_helper_integration():
    client = _FakeDaytonaClient()
    client.add("d-live", org="org-1", state=_DaytonaState.STARTED)
    bundle = build_provider_ops(
        ["daytona"],
        client_factories={"daytona": lambda: client},
        now=lambda: FIXED_NOW,
    )
    rec = bundle.reconcilers["daytona"]

    live = lookup_resource(
        rec,
        organization_id="org-1",
        backend="daytona",
        provider_resource_id="d-live",
        observed_at=FIXED_NOW.isoformat(),
    )
    assert normalize_observation(live, now=FIXED_NOW).status == "running"

    missing = lookup_resource(
        rec,
        organization_id="org-1",
        backend="daytona",
        provider_resource_id="d-missing",
        observed_at=FIXED_NOW.isoformat(),
    )
    assert normalize_observation(missing, now=FIXED_NOW).status == "missing"

    client.get_error = TimeoutError("slow")
    unknown = lookup_resource(
        rec,
        organization_id="org-1",
        backend="daytona",
        provider_resource_id="d-live",
        observed_at=FIXED_NOW.isoformat(),
    )
    assert normalize_observation(unknown, now=FIXED_NOW).status == "unknown"


def test_control_plane_end_to_end_wiring():
    daytona = _FakeDaytonaClient()

    class _FakeRuntime:
        backend_name = "daytona"

        def __init__(self, resource_id: str) -> None:
            self.provider_resource_id = resource_id

        def execute_code(self, code: str, language: str = "python"):
            del language
            return SandboxResult(stdout=code)

        def execute_command(self, command: str, args=None):
            del args
            return SandboxResult(stdout=command)

        def estimate_compute_cost(self, elapsed_secs: float) -> float:
            del elapsed_secs
            return 0.0

        def destroy(self) -> None:
            pass

    bundle = build_provider_ops(
        ["daytona"],
        client_factories={"daytona": lambda: daytona},
        now=lambda: FIXED_NOW,
    )

    with tempfile.TemporaryDirectory() as tmpdir:
        store = SQLiteStore(Path(tmpdir) / "cp.db", key_pepper="test-pepper")
        cp = ControlPlane(
            store,
            sandbox_factory=lambda backend, **cfg: _FakeRuntime("d-1"),
            allowed_backends=["daytona"],
            provider_settings={"daytona": {"DAYTONA_API_KEY": "configured"}},
            now=lambda: FIXED_NOW,
            **bundle.as_control_plane_kwargs(),
        )
        org, key = cp.bootstrap_organization("Acme")
        principal = cp.authenticate(key.secret, "providers:write")

        # 1. Health check: healthy -> degraded when probe fails.
        healthy = cp.check_provider_health(principal, "daytona")
        assert healthy["status"] == "healthy"

        daytona.list_error = TimeoutError("probe timed out")
        degraded = cp.check_provider_health(principal, "daytona")
        assert degraded["status"] == "degraded"
        daytona.list_error = None

        # 2. Reconcile: create sandbox, then simulate provider deletion (404).
        record = cp.create_sandbox(principal, "daytona", {})
        daytona.add("d-1", org=org["id"], state=_DaytonaState.STARTED)
        report = cp.reconcile(principal, "daytona")
        assert report["status"] == "ok"

        # Simulate restart (detach in-process runtime) and terminate via provider terminator.
        cp._runtimes.clear()
        destroyed = cp.destroy_sandbox(principal, record.id)
        assert destroyed.status == "destroyed"
        assert "d-1" in daytona.deleted


def test_terminator_rejects_empty_identifiers():
    bundle = build_provider_ops(
        ["e2b"],
        client_factories={"e2b": _FakeE2BClient},
    )
    term = bundle.terminators["e2b"]
    with pytest.raises(ValueError):
        term()
    with pytest.raises(ValueError):
        term("   ")
    with pytest.raises(ValueError):
        term("", "res-1")
    assert issubclass(SandboxExecutionError, SandboxError)
    assert isinstance(provider_ops.TENANT_ORG_LABEL, str)
