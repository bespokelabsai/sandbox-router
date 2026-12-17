"""Hosted file, snapshot, suspend/wake and port operations, and their client."""

from __future__ import annotations

import io
import urllib.error
from datetime import datetime, timedelta, timezone
from unittest import mock

import pytest

from bespokelabs.sandbox.control_plane.errors import ConflictError
from bespokelabs.sandbox.control_plane.service import ControlPlane
from bespokelabs.sandbox.control_plane.store import SQLiteStore
from bespokelabs.sandbox.exceptions import (
    FeatureNotSupportedError,
    SandboxExecutionError,
)
from bespokelabs.sandbox.remote import RemoteSandboxClient, RemoteSandboxError
from bespokelabs.sandbox.types import (
    BackendCapabilities,
    ExposedPort,
    FileInfo,
    SandboxResult,
    SnapshotInfo,
)
from tests.test_remote import FakeResponse

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

from bespokelabs.sandbox.control_plane.api import create_app  # noqa: E402

MAX_FILE_BYTES = 64
BINARY = bytes(range(256))[:MAX_FILE_BYTES]


class FakeSession:
    """A backend session with every optional operation."""

    capabilities = BackendCapabilities(
        snapshot_kinds=frozenset({"filesystem", "memory"}),
        filesystem_snapshot=True,
        memory_snapshot=True,
        expose_port=True,
        suspend_wake=True,
        suspend_resume=True,
    )

    def __init__(self, backend: str, **config: object) -> None:
        self.backend_name = backend
        self.config = config
        self.provider_resource_id = "provider-1"
        self.files: dict[str, bytes] = {}
        self.calls: list[tuple] = []
        self.port_headers = {"X-Preview-Token": "per-port-token"}
        self.snapshot_id = "snap-1"

    def execute_code(
        self, code: str, language: str = "python"
    ) -> SandboxResult:
        return SandboxResult(stdout=code)

    def estimate_compute_cost(self, elapsed_secs: float) -> float:
        del elapsed_secs
        return 0.25

    def destroy(self) -> None:
        self.calls.append(("destroy",))

    def list_files(self, path: str) -> list[FileInfo]:
        self.calls.append(("list_files", path))
        return [
            FileInfo(path=name, size=len(content))
            for name, content in sorted(self.files.items())
            if name.startswith(path)
        ] + [FileInfo(path=f"{path.rstrip('/')}/sub", is_dir=True)]

    def read_file(self, path: str) -> bytes:
        self.calls.append(("read_file", path))
        if path not in self.files:
            raise SandboxExecutionError(f"read failed: no such file {path}")
        return self.files[path]

    def write_file(self, path: str, content: bytes | str) -> None:
        self.calls.append(("write_file", path))
        self.files[path] = content

    def snapshot(self, kind: str | None = None) -> SnapshotInfo:
        self.calls.append(("snapshot", kind))
        return SnapshotInfo(
            snapshot_id=self.snapshot_id,
            backend=self.backend_name,
            created_at="2026-01-01T00:00:00+00:00",
            kind=kind or "filesystem",
            state="completed",
            details={"size_bytes": 12, "upload_token": "provider-secret"},
        )

    def suspend(self) -> None:
        self.calls.append(("suspend",))

    def wake(self) -> None:
        self.calls.append(("wake",))

    def expose_port(self, port: int) -> ExposedPort:
        self.calls.append(("expose_port", port))
        return ExposedPort(
            port=port,
            url=f"https://{port}-sandbox.example",
            headers=self.port_headers,
        )


class BareSession:
    """A backend session without any optional operation."""

    def __init__(self, backend: str, **config: object) -> None:
        self.backend_name = backend
        self.provider_resource_id = "provider-bare"

    def estimate_compute_cost(self, elapsed_secs: float) -> float:
        del elapsed_secs
        return 0.0

    def snapshot(self, kind: str | None = None) -> SnapshotInfo:
        raise FeatureNotSupportedError("no snapshots: internal detail")

    def destroy(self) -> None:
        pass


@pytest.fixture
def hosted(tmp_path):
    store = SQLiteStore(tmp_path / "operations.db", key_pepper="test-pepper")
    runtimes = []

    def factory(backend, **config):
        session = (BareSession if backend == "docker" else FakeSession)(
            backend, **config
        )
        runtimes.append(session)
        return session

    service = ControlPlane(
        store,
        sandbox_factory=factory,
        allowed_backends={"daytona", "docker", "tensorlake"},
        resource_sampling_interval_secs=0,
        supervision_interval_secs=0,
    )
    _, key = service.bootstrap_organization("Operations tests")
    from bespokelabs.sandbox.backends import BACKENDS

    with (
        mock.patch.object(
            BACKENDS["daytona"], "capabilities", FakeSession.capabilities
        ),
        TestClient(
            create_app(service, max_file_bytes=MAX_FILE_BYTES),
            base_url="https://testserver",
        ) as client,
    ):
        yield service, client, key, runtimes
    service.close()


def auth(key):
    return {"Authorization": f"Bearer {key.secret}"}


def create(hosted, backend="daytona", **config):
    _, client, key, _ = hosted
    response = client.post(
        "/v1/sandboxes", json={"backend": backend, **config}, headers=auth(key)
    )
    assert response.status_code == 201, response.text
    if backend != "docker":
        hosted[3][-1].files["/work/a.bin"] = b"seed"
    return response.json()["id"]


def scoped(hosted, *scopes):
    service, _, key, _ = hosted
    principal = service.store.authenticate(key.secret)
    issued = service.issue_api_key(principal, name="scoped", scopes=scopes)
    return {"Authorization": f"Bearer {issued.secret}"}


OPERATIONS = [
    ("GET", "files?path=/work", None, "sandboxes:execute"),
    ("GET", "files/content?path=/work/a.bin", None, "sandboxes:execute"),
    ("PUT", "files/content?path=/work/a.bin", b"x", "sandboxes:execute"),
    ("POST", "snapshots", None, "sandboxes:snapshot"),
    ("POST", "suspend", None, "sandboxes:execute"),
    ("POST", "wake", None, "sandboxes:execute"),
    ("POST", "ports", b'{"port": 8080}', "sandboxes:network"),
]


def send(client, method, url, body, headers):
    if body is not None and body.startswith(b"{"):
        headers = {**headers, "Content-Type": "application/json"}
    return client.request(method, url, content=body, headers=headers)


def test_files_round_trip_binary_content(hosted):
    _, client, key, runtimes = hosted
    sandbox_id = create(hosted)
    base = f"/v1/sandboxes/{sandbox_id}/files"

    written = client.put(
        f"{base}/content?path=/work/a.bin", content=BINARY, headers=auth(key)
    )
    assert written.status_code == 200, written.text
    assert written.json() == {"path": "/work/a.bin", "size": len(BINARY)}
    assert runtimes[0].files["/work/a.bin"] == BINARY

    read = client.get(f"{base}/content?path=/work/a.bin", headers=auth(key))
    assert read.status_code == 200
    assert read.content == BINARY
    assert read.headers["content-type"] == "application/octet-stream"
    assert read.headers["cache-control"] == "no-store"

    listed = client.get(f"{base}?path=/work", headers=auth(key))
    assert listed.json() == {
        "items": [
            {"path": "/work/a.bin", "is_dir": False, "size": len(BINARY)},
            {"path": "/work/sub", "is_dir": True, "size": None},
        ]
    }
    assert client.get(base, headers=auth(key)).status_code == 200
    assert runtimes[0].calls[-1] == ("list_files", "/")


def test_files_above_the_limit_are_refused_not_truncated(hosted):
    _, client, key, runtimes = hosted
    sandbox_id = create(hosted)
    url = f"/v1/sandboxes/{sandbox_id}/files/content?path=/big"
    too_big = b"x" * (MAX_FILE_BYTES + 1)

    written = client.put(url, content=too_big, headers=auth(key))
    assert written.status_code == 413
    assert str(MAX_FILE_BYTES) in written.json()["detail"]
    assert "/big" not in runtimes[0].files

    def chunks():
        yield b"x" * MAX_FILE_BYTES
        yield b"x"

    # No Content-Length to trust: the stream itself is bounded.
    streamed = client.put(url, content=chunks(), headers=auth(key))
    assert streamed.status_code == 413
    assert "/big" not in runtimes[0].files

    # The listing reports the size, so the file itself is never fetched.
    runtimes[0].files["/big"] = too_big
    read = client.get(url, headers=auth(key))
    assert read.status_code == 413
    assert str(MAX_FILE_BYTES) in read.json()["detail"]
    assert ("read_file", "/big") not in runtimes[0].calls

    # A backend that lists no size, or cannot list, is caught after the read.
    for list_files in (
        lambda path: [FileInfo(path="/big")],
        mock.Mock(side_effect=SandboxExecutionError("no listing")),
    ):
        runtimes[0].list_files = list_files
        runtimes[0].calls.clear()
        read = client.get(url, headers=auth(key))
        assert read.status_code == 413
        assert runtimes[0].calls == [("read_file", "/big")]


def test_missing_path_is_a_validation_error_and_read_failure_is_sanitized(
    hosted,
):
    _, client, key, _ = hosted
    sandbox_id = create(hosted)
    url = f"/v1/sandboxes/{sandbox_id}/files/content"
    assert client.get(url, headers=auth(key)).status_code == 422
    assert client.put(url, content=b"x", headers=auth(key)).status_code == 422

    missing = client.get(f"{url}?path=/nope", headers=auth(key))
    assert missing.status_code == 502
    assert missing.json()["detail"]["code"] == "execution_failed"
    assert missing.json()["detail"]["op"] == "read_file"
    assert "/nope" not in missing.text


def test_snapshot_returns_snapshot_info_and_restores_through_create(hosted):
    _, client, key, runtimes = hosted
    sandbox_id = create(hosted)
    url = f"/v1/sandboxes/{sandbox_id}/snapshots"

    default = client.post(url, headers=auth(key))
    assert default.status_code == 201, default.text
    assert default.json() == {
        "snapshot_id": "snap-1",
        "backend": "daytona",
        "created_at": "2026-01-01T00:00:00+00:00",
        "kind": "filesystem",
        "state": "completed",
        "details": {"size_bytes": 12, "upload_token": "[REDACTED]"},
    }
    memory = client.post(url, json={"kind": "memory"}, headers=auth(key))
    assert memory.json()["kind"] == "memory"
    assert [c for c in runtimes[0].calls if c[0] == "snapshot"] == [
        ("snapshot", None),
        ("snapshot", "memory"),
    ]
    for body in ({"kind": "disk"}, {"kind": "memory", "extra": 1}):
        assert client.post(url, json=body, headers=auth(key)).status_code == 422

    create(hosted, snapshot_id=default.json()["snapshot_id"])
    assert runtimes[1].config["snapshot_id"] == "snap-1"


def snapshot_of(hosted, sandbox_id, key=None, snapshot_id="snap-1"):
    _, client, own_key, runtimes = hosted
    for runtime in runtimes:
        if isinstance(runtime, FakeSession):
            runtime.snapshot_id = snapshot_id
    response = client.post(
        f"/v1/sandboxes/{sandbox_id}/snapshots", headers=auth(key or own_key)
    )
    assert response.status_code == 201, response.text
    return response.json()["snapshot_id"]


def create_from(hosted, snapshot_id, key=None, backend="daytona"):
    _, client, own_key, _ = hosted
    return client.post(
        "/v1/sandboxes",
        json={"backend": backend, "snapshot_id": snapshot_id},
        headers=auth(key or own_key),
    )


def test_snapshots_are_recorded_and_listed_for_their_organization(hosted):
    service, client, key, _ = hosted
    _, other_key = service.bootstrap_organization("Other tenant")
    sandbox_id = create(hosted)
    snapshot_of(hosted, sandbox_id, snapshot_id="snap-a")
    snapshot_of(hosted, sandbox_id, snapshot_id="snap-b")

    listed = client.get("/v1/snapshots", headers=auth(key))
    assert listed.status_code == 200, listed.text
    items = listed.json()["items"]
    assert sorted(item["snapshot_id"] for item in items) == ["snap-a", "snap-b"]
    assert set(items[0]) == {
        "snapshot_id",
        "backend",
        "sandbox_id",
        "kind",
        "created_at",
    }
    assert {item["sandbox_id"] for item in items} == {sandbox_id}
    assert {item["backend"] for item in items} == {"daytona"}
    assert client.get("/v1/snapshots", headers=auth(other_key)).json() == {
        "items": []
    }
    assert client.get("/v1/snapshots").status_code == 401
    denied = client.get(
        "/v1/snapshots", headers=scoped(hosted, "sandboxes:execute")
    )
    assert denied.status_code == 403


def test_only_the_owning_organization_can_create_from_a_snapshot(hosted):
    service, client, key, runtimes = hosted
    _, other_key = service.bootstrap_organization("Other tenant")
    snapshot_id = snapshot_of(hosted, create(hosted))
    created = len(runtimes)

    def count(for_key):
        return len(client.get("/v1/sandboxes", headers=auth(for_key)).json())

    # Another organization's snapshot, an unknown one, and the right ID on
    # the wrong backend all look the same, and nothing is created.
    refusals = [
        create_from(hosted, snapshot_id, other_key),
        create_from(hosted, "snap-unknown"),
        create_from(hosted, snapshot_id, backend="docker"),
    ]
    for refused in refusals:
        assert refused.status_code == 404, refused.text
        assert refused.json() == {"detail": "snapshot not found"}
    assert len(runtimes) == created
    assert (count(key), count(other_key)) == (1, 0)

    allowed = create_from(hosted, snapshot_id)
    assert allowed.status_code == 201, allowed.text
    assert runtimes[-1].config["snapshot_id"] == snapshot_id


def test_unrecorded_snapshots_need_the_operator_setting(hosted):
    service, client, key, runtimes = hosted
    _, other_key = service.bootstrap_organization("Other tenant")
    snapshot_id = snapshot_of(hosted, create(hosted))
    assert create_from(hosted, "snap-legacy").status_code == 404

    service._allow_unrecorded_snapshots = True
    legacy = create_from(hosted, "snap-legacy", other_key)
    assert legacy.status_code == 201, legacy.text
    assert runtimes[-1].config["snapshot_id"] == "snap-legacy"
    # The setting admits unrecorded IDs only: a recorded snapshot still
    # belongs to its organization.
    assert create_from(hosted, snapshot_id, other_key).status_code == 404

    # An operator can instead give a legacy snapshot to one organization.
    service._allow_unrecorded_snapshots = False
    principal = service.store.authenticate(key.secret)
    source = service.list_sandboxes(principal)[-1]
    service.store.record_snapshot(
        principal.organization_id,
        backend="daytona",
        snapshot_id="snap-adopted",
        sandbox_id=source.id,
        kind=None,
        created_at=source.created_at,
    )
    assert create_from(hosted, "snap-adopted").status_code == 201
    assert create_from(hosted, "snap-adopted", other_key).status_code == 404


def test_a_snapshot_that_cannot_be_recorded_is_named_in_the_error(hosted):
    service, client, key, _ = hosted
    sandbox_id = create(hosted)
    with mock.patch.object(
        service.store,
        "record_snapshot",
        side_effect=RuntimeError("database down: secret-detail"),
    ):
        response = client.post(
            f"/v1/sandboxes/{sandbox_id}/snapshots", headers=auth(key)
        )
    assert response.status_code == 502
    detail = response.json()["detail"]
    assert (detail["op"], detail["outcome"]) == ("snapshot", "unknown")
    assert detail["context"] == {
        "provider_resource_id": "snap-1",
        "cleanup_status": "unknown",
    }
    assert "secret-detail" not in response.text
    # Guard the ordering: any store read made after the provider snapshot
    # would fail here and turn this into a 500 without the snapshot ID.
    real_get = service.store.get_sandbox
    runtime = hosted[3][0]
    runtime.calls.clear()

    def get_until_snapshot(*args):
        if ("snapshot", None) in runtime.calls:
            raise RuntimeError("database down")
        return real_get(*args)

    with (
        mock.patch.object(service.store, "get_sandbox", get_until_snapshot),
        mock.patch.object(
            service.store, "record_snapshot", side_effect=RuntimeError("down")
        ),
    ):
        again = client.post(
            f"/v1/sandboxes/{sandbox_id}/snapshots", headers=auth(key)
        )
    assert again.status_code == 502
    assert again.json()["detail"]["context"]["provider_resource_id"] == "snap-1"
    # Unrecorded, so nobody can create from it until an operator records it.
    assert create_from(hosted, "snap-1").status_code == 404
    assert client.get("/v1/snapshots", headers=auth(key)).json() == {
        "items": []
    }


def test_an_unrecorded_snapshot_is_deleted_where_the_backend_can(hosted):
    service, client, key, runtimes = hosted
    sandbox_id = create(hosted)
    runtime = runtimes[0]
    runtime.delete_snapshot = mock.Mock()

    def snapshot():
        with mock.patch.object(
            service.store, "record_snapshot", side_effect=RuntimeError("down")
        ):
            return client.post(
                f"/v1/sandboxes/{sandbox_id}/snapshots", headers=auth(key)
            )

    cleaned = snapshot()
    assert cleaned.status_code == 502
    detail = cleaned.json()["detail"]
    assert detail["outcome"] == "failed"
    assert detail["context"] == {
        "provider_resource_id": "snap-1",
        "cleanup_status": "deleted",
    }
    runtime.delete_snapshot.assert_called_once_with("snap-1")

    # A deletion that fails leaves the outcome unknown, never "deleted".
    runtime.delete_snapshot.side_effect = RuntimeError("provider: secret")
    stranded = snapshot()
    assert stranded.status_code == 502
    assert stranded.json()["detail"]["outcome"] == "unknown"
    assert stranded.json()["detail"]["context"]["cleanup_status"] == "unknown"
    assert "secret" not in stranded.text

    runtime.delete_snapshot.reset_mock(side_effect=True)
    # A write that failed after it was stored: the snapshot is the caller's,
    # so it is returned and not deleted.
    real_record = service.store.record_snapshot

    def record_then_fail(*args, **kwargs):
        real_record(*args, **kwargs)
        raise RuntimeError("connection lost after commit")

    with mock.patch.object(service.store, "record_snapshot", record_then_fail):
        committed = client.post(
            f"/v1/sandboxes/{sandbox_id}/snapshots", headers=auth(key)
        )
    assert committed.status_code == 201, committed.text
    assert create_from(hosted, "snap-1").status_code == 201
    # A store that cannot say who owns it: nothing is deleted on a guess.
    with (
        mock.patch.object(
            service.store, "record_snapshot", side_effect=RuntimeError("down")
        ),
        mock.patch.object(
            service.store, "snapshot_owner", side_effect=RuntimeError("down")
        ),
    ):
        blind = client.post(
            f"/v1/sandboxes/{sandbox_id}/snapshots", headers=auth(key)
        )
    assert blind.status_code == 502
    assert blind.json()["detail"]["outcome"] == "unknown"
    assert blind.json()["detail"]["context"]["cleanup_status"] == "unknown"
    runtime.delete_snapshot.assert_not_called()

    # A snapshot that was recorded is never deleted by this path, and neither
    # is one whose ID another organization owns.
    assert (
        client.post(
            f"/v1/sandboxes/{sandbox_id}/snapshots", headers=auth(key)
        ).status_code
        == 201
    )
    with mock.patch.object(
        service.store,
        "record_snapshot",
        side_effect=ConflictError("snapshot is recorded elsewhere"),
    ):
        assert (
            client.post(
                f"/v1/sandboxes/{sandbox_id}/snapshots", headers=auth(key)
            ).status_code
            == 409
        )
    runtime.delete_snapshot.assert_not_called()


def test_a_snapshot_id_already_owned_elsewhere_is_never_reassigned(hosted):
    service, client, key, _ = hosted
    _, other_key = service.bootstrap_organization("Other tenant")
    snapshot_of(hosted, create(hosted), snapshot_id="snap-shared")
    other_sandbox = client.post(
        "/v1/sandboxes", json={"backend": "daytona"}, headers=auth(other_key)
    ).json()["id"]
    hosted[3][-1].snapshot_id = "snap-shared"

    clash = client.post(
        f"/v1/sandboxes/{other_sandbox}/snapshots", headers=auth(other_key)
    )
    assert clash.status_code == 409
    assert create_from(hosted, "snap-shared", other_key).status_code == 404
    assert create_from(hosted, "snap-shared").status_code == 201


def test_suspend_and_wake_return_the_sandbox_record(hosted):
    _, client, key, runtimes = hosted
    sandbox_id = create(hosted)
    for action in ("suspend", "wake"):
        response = client.post(
            f"/v1/sandboxes/{sandbox_id}/{action}", headers=auth(key)
        )
        assert response.status_code == 200, response.text
        assert response.json()["id"] == sandbox_id
        assert "organization_id" not in response.json()
        assert runtimes[0].calls[-1] == (action,)


def test_expose_port_returns_url_and_per_port_headers(hosted):
    _, client, key, _ = hosted
    sandbox_id = create(hosted)
    url = f"/v1/sandboxes/{sandbox_id}/ports"

    response = client.post(url, json={"port": 8080}, headers=auth(key))
    assert response.status_code == 200, response.text
    assert response.json() == {
        "port": 8080,
        "url": "https://8080-sandbox.example",
        "headers": {"X-Preview-Token": "per-port-token"},
    }
    assert response.headers["cache-control"] == "no-store"
    for body in (
        {"port": 0},
        {"port": 65536},
        {"port": "http"},
        {"port": "8080"},
        {"port": True},
        {"port": 8080.0},
        {},
    ):
        assert client.post(url, json=body, headers=auth(key)).status_code == 422


def test_expose_port_never_returns_a_provider_account_credential(hosted):
    _, client, key, runtimes = hosted
    # A backend known to authenticate ports with the provider API key is
    # refused before the provider is called.
    listed = create(hosted, backend="tensorlake")
    refused = client.post(
        f"/v1/sandboxes/{listed}/ports", json={"port": 8080}, headers=auth(key)
    )
    assert refused.status_code == 422
    assert refused.json()["detail"]["code"] == "feature_not_supported"
    assert refused.json()["detail"]["op"] == "expose_port"
    assert ("expose_port", 8080) not in runtimes[0].calls


@pytest.mark.parametrize(
    "header",
    [
        "Authorization",
        "proxy-authorization",
        "Cookie",
        "X-API-Key",
        "x-api-key",
    ],
)
def test_expose_port_refuses_any_account_credential_header(hosted, header):
    _, client, key, runtimes = hosted
    sandbox_id = create(hosted)
    runtimes[0].port_headers = {
        "X-Preview-Token": "per-port-token",
        header: "provider-api-key",
    }
    leaked = client.post(
        f"/v1/sandboxes/{sandbox_id}/ports",
        json={"port": 8080},
        headers=auth(key),
    )
    assert leaked.status_code == 422
    assert leaked.json()["detail"]["code"] == "feature_not_supported"
    assert "provider-api-key" not in leaked.text
    assert "per-port-token" not in leaked.text


@pytest.mark.parametrize(("method", "suffix", "body", "scope"), OPERATIONS)
def test_backend_without_the_feature_reports_not_supported(
    hosted, method, suffix, body, scope
):
    _, client, key, _ = hosted
    sandbox_id = create(hosted, backend="docker")
    response = send(
        client, method, f"/v1/sandboxes/{sandbox_id}/{suffix}", body, auth(key)
    )
    if suffix in {"suspend", "wake"}:
        assert response.status_code == 501, response.text
        detail = response.json()["detail"]
        assert detail["code"] == "capability_not_supported"
    else:
        assert response.status_code == 422, response.text
        detail = response.json()["detail"]
        assert detail["code"] == "feature_not_supported"
    assert detail["backend"] == "docker"
    assert "internal detail" not in response.text


@pytest.mark.parametrize(("method", "suffix", "body", "scope"), OPERATIONS)
def test_operations_enforce_scope_tenant_and_running_state(
    hosted, method, suffix, body, scope
):
    service, client, key, runtimes = hosted
    sandbox_id = create(hosted)
    url = f"/v1/sandboxes/{sandbox_id}/{suffix}"
    before = list(runtimes[0].calls)

    assert send(client, method, url, body, {}).status_code == 401
    others = {
        "sandboxes:read",
        "sandboxes:execute",
        "sandboxes:snapshot",
        "sandboxes:network",
        "sandboxes:write",
    } - {scope}
    if scope == "sandboxes:execute":
        others.discard("sandboxes:write")
    denied = send(client, method, url, body, scoped(hosted, *others))
    assert denied.status_code == 403
    _, other_key = service.bootstrap_organization("Other tenant")
    foreign = send(client, method, url, body, auth(other_key))
    assert foreign.status_code == 404
    assert runtimes[0].calls == before

    if suffix == "wake":
        assert (
            client.post(
                f"/v1/sandboxes/{sandbox_id}/suspend", headers=auth(key)
            ).status_code
            == 200
        )
        before = list(runtimes[0].calls)

    allowed = send(client, method, url, body, scoped(hosted, scope))
    assert allowed.status_code < 300, allowed.text

    client.delete(f"/v1/sandboxes/{sandbox_id}", headers=auth(key))
    stopped = send(client, method, url, body, auth(key))
    assert stopped.status_code == 409


@pytest.mark.parametrize(("method", "suffix", "body", "scope"), OPERATIONS)
def test_operations_count_as_activity_are_metered_and_audited(
    hosted, method, suffix, body, scope
):
    service, client, key, _ = hosted
    sandbox_id = create(hosted)
    if suffix == "wake":
        assert (
            client.post(
                f"/v1/sandboxes/{sandbox_id}/suspend", headers=auth(key)
            ).status_code
            == 200
        )
    principal = service.store.authenticate(key.secret)
    later = datetime.now(timezone.utc) + timedelta(hours=1)
    service._now = lambda: later

    response = send(
        client, method, f"/v1/sandboxes/{sandbox_id}/{suffix}", body, auth(key)
    )
    assert response.status_code < 300, response.text

    record = service.get_sandbox(principal, sandbox_id)
    assert record.last_activity_at == later.isoformat()
    columns, rows, _ = service.store.export_rows(
        principal.organization_id, kind="usage", offset=0, limit=10
    )
    # One usage event per provider call: a read also lists the directory, and
    # wake runs after the setup suspend call.
    expected_rows = (
        2
        if ("files/content" in suffix and method == "GET") or suffix == "wake"
        else 1
    )
    assert len(rows) == expected_rows
    assert {row["sandbox_id"] for row in rows} == {sandbox_id}
    assert {row["metric"] for row in rows} == {"runtime_seconds"}
    audit, _ = service.audit_history(principal, offset=0, limit=10)
    assert audit[0]["action"].startswith("sandbox.")
    assert audit[0]["action"] != "sandbox.create"
    assert audit[0]["resource_id"] == (
        f"/v1/sandboxes/{sandbox_id}/{suffix.split('?')[0]}"
    )


def remote_transport(http):
    def urlopen(request, **kwargs):
        response = http.request(
            request.get_method(),
            request.full_url,
            content=request.data,
            headers=dict(request.header_items()),
        )
        if response.is_error:
            raise urllib.error.HTTPError(
                request.full_url,
                response.status_code,
                response.reason_phrase,
                {},
                io.BytesIO(response.content),
            )
        fake = FakeResponse(None)
        fake._body = response.content
        return fake

    return mock.patch(
        "bespokelabs.sandbox.remote.urllib.request.urlopen", side_effect=urlopen
    )


def test_remote_sandbox_operations_through_the_http_api(hosted, tmp_path):
    _, http, key, runtimes = hosted
    with remote_transport(http) as transport:
        client = RemoteSandboxClient("https://testserver", key.secret)
        sandbox = client.create("daytona")

        sandbox.write_file("/work/a.bin", BINARY)
        sandbox.write_file("/work/note.txt", "héllo")
        assert sandbox.read_file("/work/a.bin") == BINARY
        assert sandbox.read_file("/work/note.txt") == "héllo".encode()
        assert FileInfo(path="/work/a.bin", size=len(BINARY)) in (
            sandbox.list_files("/work")
        )
        local = tmp_path / "local.bin"
        local.write_bytes(BINARY[::-1])
        sandbox.upload_file(str(local), "/work/up.bin")
        sandbox.download_file("/work/up.bin", str(tmp_path / "down.bin"))
        assert (tmp_path / "down.bin").read_bytes() == BINARY[::-1]
        with pytest.raises(RemoteSandboxError) as too_big:
            sandbox.write_file("/big", b"x" * (MAX_FILE_BYTES + 1))
        assert too_big.value.status_code == 413

        snapshot = sandbox.snapshot("memory")
        assert isinstance(snapshot, SnapshotInfo)
        assert (snapshot.snapshot_id, snapshot.kind) == ("snap-1", "memory")
        assert sandbox.snapshot().kind == "filesystem"
        assert [s["snapshot_id"] for s in client.list_snapshots()] == ["snap-1"]
        with pytest.raises(RemoteSandboxError) as unknown:
            client.create("daytona", snapshot_id="snap-unknown")
        assert unknown.value.status_code == 404

        sandbox.suspend()
        sandbox.wake()
        assert runtimes[0].calls[-2:] == [("suspend",), ("wake",)]

        port = sandbox.expose_port(8080)
        assert port == ExposedPort(
            port=8080,
            url="https://8080-sandbox.example",
            headers={"X-Preview-Token": "per-port-token"},
        )
        assert "per-port-token" not in repr(port)

        bare = client.create("docker")
        with pytest.raises(RemoteSandboxError) as unsupported:
            bare.snapshot()
        assert unsupported.value.status_code == 422
        assert unsupported.value.code == "feature_not_supported"
        assert unsupported.value.op == "snapshot"

        # This deployment has no runtime attachment for the backend.
        with pytest.raises(RemoteSandboxError) as unattachable:
            client.attach(sandbox.id)
        assert unattachable.value.code == "feature_not_supported"

        sandbox.destroy()
        transport.reset_mock()
        for call in (
            lambda: sandbox.read_file("/work/a.bin"),
            lambda: sandbox.write_file("/work/a.bin", b""),
            sandbox.list_files,
            sandbox.snapshot,
            sandbox.suspend,
            sandbox.wake,
            lambda: sandbox.expose_port(8080),
        ):
            with pytest.raises(RemoteSandboxError, match="destroyed"):
                call()
        transport.assert_not_called()


def test_remote_client_attaches_by_id_through_the_attach_route():
    with mock.patch(
        "bespokelabs.sandbox.remote.urllib.request.urlopen"
    ) as transport:
        transport.side_effect = [
            FakeResponse({"id": "sbx_1", "backend": "daytona"}),
            FakeResponse(
                {
                    "request_id": "r",
                    "stdout": "ok",
                    "stderr": "",
                    "exit_code": 0,
                    "usage": {},
                }
            ),
        ]
        client = RemoteSandboxClient("https://sandbox.example", "key")
        sandbox = client.attach("sbx_1")
        assert (sandbox.id, sandbox.backend_name) == ("sbx_1", "daytona")
        assert sandbox.execute_command("true").stdout == "ok"

        attach = transport.call_args_list[0].args[0]
        assert attach.get_method() == "POST"
        assert attach.full_url == (
            "https://sandbox.example/v1/sandboxes/sbx_1/attach"
        )
        assert attach.data is None
