from __future__ import annotations

import sqlite3
import sys
import types
from datetime import datetime, timedelta, timezone
from unittest import mock

import pytest

from bespokelabs.sandbox.backends import BACKENDS
from bespokelabs.sandbox.backends.modal import ModalClient, ModalSession
from bespokelabs.sandbox.common.coordination import LocalLeaseCoordinator
from bespokelabs.sandbox.exceptions import FeatureNotSupportedError
from bespokelabs.sandbox.sandboxes.service import SandboxService
from bespokelabs.sandbox.sandboxes.storage_reaper import (
    StorageReapCandidate,
    StorageReaper,
)
from bespokelabs.sandbox.sandboxes.store import (
    _MIGRATIONS,
    _SCHEMA,
    SQLiteStore,
)
from bespokelabs.sandbox.types import (
    BackendCapabilities,
    SandboxConfig,
    SnapshotInfo,
)

pytest.importorskip("fastapi")
pytest.importorskip("httpx")
from fastapi.testclient import TestClient  # noqa: E402

from bespokelabs.sandbox.sandboxes.api import create_app  # noqa: E402


class _Clock:

    def __init__(self, start: datetime | None = None) -> None:
        self.now = start or datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs: float) -> datetime:
        self.now += timedelta(**kwargs)
        return self.now


class _FakeRuntime:

    def __init__(self, backend: str, **config: object) -> None:
        self.backend_name = backend
        self.config = config
        self.provider_resource_id = f"prov-{backend}-{id(self)}"
        self.calls: list[tuple] = []
        self._snap_seq = 0

    def snapshot(self, kind: str | None = None) -> SnapshotInfo:
        self._snap_seq += 1
        self.calls.append(("snapshot", kind))
        return SnapshotInfo(
            snapshot_id=f"snap-{self._snap_seq}",
            backend=self.backend_name,
            kind=kind or "filesystem",
        )

    def suspend(self) -> None:
        self.calls.append(("suspend",))

    def wake(self) -> None:
        self.calls.append(("wake",))

    def estimate_compute_cost(self, elapsed_secs: float) -> float:
        return round(elapsed_secs * 0.001, 6)

    def destroy(self) -> None:
        self.calls.append(("destroy",))


def _auth(secret: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {secret}"}


def _make_hosted(
    tmp_path,
    *,
    clock: _Clock | None = None,
    idle_timeout_secs: int | None = None,
    provider_snapshot_deleters: dict | None = None,
    allowed_backends: set[str] | None = None,
):
    clk = clock or _Clock()
    store = SQLiteStore(tmp_path / "cp.db", key_pepper="test-pepper")
    runtimes: list[_FakeRuntime] = []

    def factory(backend: str, **config: object) -> _FakeRuntime:
        rt = _FakeRuntime(backend, **config)
        runtimes.append(rt)
        return rt

    service = SandboxService(
        store,
        sandbox_factory=factory,
        allowed_backends=allowed_backends
        or {"tensorlake", "daytona", "docker", "e2b", "kubernetes", "modal"},
        idle_timeout_secs=idle_timeout_secs,
        provider_snapshot_deleters=provider_snapshot_deleters,
        resource_sampling_interval_secs=0,
        supervision_interval_secs=0,
        now=clk,
    )
    org, key = service.bootstrap_organization("Org A")
    client = TestClient(create_app(service), base_url="https://testserver")
    return service, client, org, key, runtimes, clk


# ---------------------------------------------------------------------------
# 1. Capability flags & admission-time rejection
# ---------------------------------------------------------------------------


def test_backend_capability_flags() -> None:
    tl = BACKENDS["tensorlake"].capabilities
    assert (tl.filesystem_snapshot, tl.memory_snapshot, tl.suspend_resume) == (
        True,
        True,
        True,
    )
    daytona = BACKENDS["daytona"].capabilities
    assert (
        daytona.filesystem_snapshot,
        daytona.memory_snapshot,
        daytona.suspend_resume,
    ) == (False, False, False)
    docker = BACKENDS["docker"].capabilities
    assert (
        docker.filesystem_snapshot,
        docker.memory_snapshot,
        docker.suspend_resume,
    ) == (True, False, False)
    boxd = BACKENDS["boxd"].capabilities
    assert (
        boxd.filesystem_snapshot,
        boxd.memory_snapshot,
        boxd.suspend_resume,
    ) == (False, False, False)
    for name in ("e2b", "kubernetes", "local", "runpod"):
        caps = BACKENDS[name].capabilities
        assert (
            caps.filesystem_snapshot,
            caps.memory_snapshot,
            caps.suspend_resume,
        ) == (False, False, False), name

    derived = BackendCapabilities(
        snapshot_kinds=frozenset({"memory"}), suspend_wake=True
    )
    assert derived.memory_snapshot is True
    assert derived.suspend_resume is True


def test_admission_rejects_unsupported_capabilities(tmp_path) -> None:
    service, client, _, key, runtimes, _ = _make_hosted(tmp_path)
    try:
        # e2b lacks filesystem_snapshot, memory_snapshot, suspend_resume
        r = client.post(
            "/v1/sandboxes",
            json={"backend": "e2b"},
            headers=_auth(key.secret),
        )
        assert r.status_code == 201
        sb_id = r.json()["id"]
        rt = runtimes[-1]

        snap_fs = client.post(
            f"/v1/sandboxes/{sb_id}/snapshots",
            json={"kind": "filesystem"},
            headers=_auth(key.secret),
        )
        assert snap_fs.status_code == 501
        assert snap_fs.json()["detail"]["code"] == "capability_not_supported"
        assert snap_fs.json()["detail"]["capability"] == "filesystem_snapshot"

        snap_mem = client.post(
            f"/v1/sandboxes/{sb_id}/snapshots",
            json={"memory": True},
            headers=_auth(key.secret),
        )
        assert snap_mem.status_code == 501
        assert snap_mem.json()["detail"]["capability"] == "memory_snapshot"

        susp = client.post(
            f"/v1/sandboxes/{sb_id}/suspend",
            headers=_auth(key.secret),
        )
        assert susp.status_code == 501
        assert susp.json()["detail"]["capability"] == "suspend_resume"

        # Runtime was never invoked for any rejected call.
        assert rt.calls == []

        # docker has filesystem_snapshot=True, memory_snapshot=False
        r_d = client.post(
            "/v1/sandboxes",
            json={"backend": "docker"},
            headers=_auth(key.secret),
        )
        d_id = r_d.json()["id"]
        d_rt = runtimes[-1]
        d_mem = client.post(
            f"/v1/sandboxes/{d_id}/snapshots",
            json={"kind": "memory"},
            headers=_auth(key.secret),
        )
        assert d_mem.status_code == 501
        assert d_mem.json()["detail"]["capability"] == "memory_snapshot"
        assert d_rt.calls == []

        # Restoring with memory_snapshot=True on docker is rejected at admission
        service.store.record_snapshot(
            service.store.list_organization_ids()[0],
            backend="docker",
            snapshot_id="snap-d-mem",
            sandbox_id=d_id,
            kind="memory",
            created_at="2026-12-01T12:00:00+00:00",
        )
        restore = client.post(
            "/v1/sandboxes",
            json={
                "backend": "docker",
                "snapshot_id": "snap-d-mem",
                "memory_snapshot": True,
            },
            headers=_auth(key.secret),
        )
        assert restore.status_code == 501
        assert restore.json()["detail"]["capability"] == "memory_snapshot"
    finally:
        client.close()
        service.close()


# ---------------------------------------------------------------------------
# 2. Modal memory snapshot & restore (mocked SDK)
# ---------------------------------------------------------------------------


def test_modal_memory_snapshot_and_restore_mocked() -> None:
    fake_snap = types.SimpleNamespace(object_id="im-mem-123")
    fake_restored_sb = types.SimpleNamespace(object_id="sb-restored")
    fake_live_sb = types.SimpleNamespace(
        object_id="sb-live",
        snapshot_memory=mock.Mock(return_value=fake_snap),
        snapshot_filesystem=mock.Mock(
            return_value=types.SimpleNamespace(object_id="im-fs-1")
        ),
    )

    class _FakeSandbox:
        snapshot_memory = staticmethod(lambda: fake_snap)
        from_memory_snapshot = mock.Mock(return_value=fake_restored_sb)
        create = mock.Mock()

    fake_modal = types.ModuleType("modal")
    fake_modal.Sandbox = _FakeSandbox  # type: ignore[attr-defined]
    fake_modal.App = types.SimpleNamespace(  # type: ignore[attr-defined]
        lookup=mock.Mock(return_value=object())
    )
    fake_modal.Image = types.SimpleNamespace(  # type: ignore[attr-defined]
        from_id=mock.Mock()
    )
    fake_modal.Secret = types.SimpleNamespace(  # type: ignore[attr-defined]
        from_dict=mock.Mock()
    )

    with mock.patch.dict(sys.modules, {"modal": fake_modal}):
        mc = ModalClient()
        assert mc.capabilities.memory_snapshot is True
        assert "memory" in mc.capabilities.snapshot_kinds

        session = ModalSession(sandbox=fake_live_sb)
        info = session.snapshot("memory")
        assert info.snapshot_id == "im-mem-123"
        assert info.kind == "memory"
        fake_live_sb.snapshot_memory.assert_called_once()

        fs_info = session.snapshot("filesystem")
        assert fs_info.snapshot_id == "im-fs-1"
        assert fs_info.kind == "filesystem"

        restored = mc.create(
            SandboxConfig(
                backend="modal",
                snapshot_id="im-mem-123",
                memory_snapshot=True,
            )
        )
        assert restored.provider_resource_id == "sb-restored"
        _FakeSandbox.from_memory_snapshot.assert_called_once()
        assert _FakeSandbox.from_memory_snapshot.call_args.args == (
            "im-mem-123",
        )
        fake_modal.Image.from_id.assert_not_called()
        _FakeSandbox.create.assert_not_called()


def test_modal_memory_snapshot_experimental_api_mocked() -> None:
    fake_snap = types.SimpleNamespace(object_id="im-exp-99")
    fake_restored_sb = types.SimpleNamespace(object_id="sb-exp-restored")
    fake_live_sb = types.SimpleNamespace(
        object_id="sb-live-exp",
        _experimental_snapshot=mock.Mock(return_value=fake_snap),
    )

    created_kwargs: list[dict] = []

    class _ExpSandbox:
        _experimental_snapshot = staticmethod(lambda: fake_snap)
        _experimental_from_snapshot = mock.Mock(return_value=fake_restored_sb)

        @staticmethod
        def create(*, _experimental_enable_snapshot: bool = False, **kwargs):
            created_kwargs.append(
                {
                    "_experimental_enable_snapshot": _experimental_enable_snapshot,
                    **kwargs,
                }
            )
            return fake_live_sb

    fake_modal = types.ModuleType("modal")
    fake_modal.Sandbox = _ExpSandbox  # type: ignore[attr-defined]
    fake_modal.App = types.SimpleNamespace(  # type: ignore[attr-defined]
        lookup=mock.Mock(return_value=object())
    )
    fake_modal.Image = types.SimpleNamespace(  # type: ignore[attr-defined]
        from_id=mock.Mock()
    )

    with mock.patch.dict(sys.modules, {"modal": fake_modal}):
        mc = ModalClient()
        assert mc.capabilities.memory_snapshot is True
        assert "memory" in mc.capabilities.snapshot_kinds

        mc.create(SandboxConfig(backend="modal"))
        assert created_kwargs[0]["_experimental_enable_snapshot"] is False

        mc.create(SandboxConfig(backend="modal", memory_snapshot=True))
        assert created_kwargs[1]["_experimental_enable_snapshot"] is True

        session = ModalSession(sandbox=fake_live_sb)
        info = session.snapshot("memory")
        assert info.snapshot_id == "im-exp-99"
        assert info.kind == "memory"
        fake_live_sb._experimental_snapshot.assert_called_once()

        restored = mc.create(
            SandboxConfig(
                backend="modal",
                snapshot_id="im-exp-99",
                memory_snapshot=True,
            )
        )
        assert restored.provider_resource_id == "sb-exp-restored"
        assert _ExpSandbox._experimental_from_snapshot.call_args.args == (
            "im-exp-99",
        )


def test_modal_memory_snapshot_unsupported_sdk_raises() -> None:
    fake_live_sb = types.SimpleNamespace(object_id="sb-old")

    class _OldSandbox:
        create = mock.Mock()

    fake_modal = types.ModuleType("modal")
    fake_modal.Sandbox = _OldSandbox  # type: ignore[attr-defined]
    fake_modal.App = types.SimpleNamespace(  # type: ignore[attr-defined]
        lookup=mock.Mock(return_value=object())
    )
    fake_modal.Image = types.SimpleNamespace(  # type: ignore[attr-defined]
        from_id=mock.Mock()
    )

    with mock.patch.dict(sys.modules, {"modal": fake_modal}):
        mc = ModalClient()
        assert mc.capabilities.memory_snapshot is False
        assert "memory" not in mc.capabilities.snapshot_kinds

        session = ModalSession(sandbox=fake_live_sb)
        with pytest.raises(FeatureNotSupportedError):
            session.snapshot("memory")

        with pytest.raises(FeatureNotSupportedError):
            mc.create(
                SandboxConfig(
                    backend="modal",
                    snapshot_id="im-mem-old",
                    memory_snapshot=True,
                )
            )


# ---------------------------------------------------------------------------
# 3. Tracked suspended state & suspend/resume & watchdog rules
# ---------------------------------------------------------------------------


def test_suspend_resume_transitions_and_usage(tmp_path) -> None:
    clock = _Clock()
    service, client, _, key, runtimes, _ = _make_hosted(tmp_path, clock=clock)
    try:
        r = client.post(
            "/v1/sandboxes",
            json={"backend": "tensorlake", "timeout_secs": 3600},
            headers=_auth(key.secret),
        )
        assert r.status_code == 201
        sb_id = r.json()["id"]
        assert r.json()["status"] == "running"
        assert r.json()["suspended_secs"] == 0.0

        clock.advance(seconds=30)
        susp = client.post(
            f"/v1/sandboxes/{sb_id}/suspend", headers=_auth(key.secret)
        )
        assert susp.status_code == 200
        assert susp.json()["status"] == "suspended"
        assert susp.json()["suspended_at"] == clock.now.isoformat()

        # Double-suspend rejected with 409.
        assert (
            client.post(
                f"/v1/sandboxes/{sb_id}/suspend", headers=_auth(key.secret)
            ).status_code
            == 409
        )

        # Listing shows status="suspended".
        listed = client.get("/v1/sandboxes", headers=_auth(key.secret)).json()
        assert listed[0]["status"] == "suspended"

        # Usage listing includes live suspended_secs.
        clock.advance(seconds=120)
        usage = client.get(
            "/v1/usage/sandboxes", headers=_auth(key.secret)
        ).json()
        assert usage["items"][0]["suspended_secs"] == pytest.approx(
            120.0, abs=1.0
        )

        # Resume via /resume endpoint.
        res = client.post(
            f"/v1/sandboxes/{sb_id}/resume", headers=_auth(key.secret)
        )
        assert res.status_code == 200
        assert res.json()["status"] == "running"
        assert res.json()["suspended_at"] is None
        assert res.json()["suspended_secs"] == pytest.approx(120.0, abs=0.5)
        assert runtimes[0].calls == [("suspend",), ("wake",)]

        # Resume/wake while already running is idempotent (200, stays running).
        again = client.post(
            f"/v1/sandboxes/{sb_id}/resume", headers=_auth(key.secret)
        )
        assert again.status_code == 200
        assert again.json()["status"] == "running"
    finally:
        client.close()
        service.close()


def test_watchdog_skips_idle_for_suspended_but_reaps_lifetime_cap(
    tmp_path,
) -> None:
    clock = _Clock()
    service, client, _, key, runtimes, _ = _make_hosted(
        tmp_path, clock=clock, idle_timeout_secs=60
    )
    try:
        r = client.post(
            "/v1/sandboxes",
            json={"backend": "tensorlake", "timeout_secs": 300},
            headers=_auth(key.secret),
        )
        sb_id = r.json()["id"]

        # Suspend immediately.
        assert (
            client.post(
                f"/v1/sandboxes/{sb_id}/suspend", headers=_auth(key.secret)
            ).status_code
            == 200
        )

        # Advance well past idle_timeout_secs (60s), still before timeout_secs (300s).
        clock.advance(seconds=200)
        stats = service.run_watchdog_once()
        assert stats["idle_claimed"] == 0
        assert stats["expired_claimed"] == 0
        assert ("destroy",) not in runtimes[0].calls
        cur = client.get(
            f"/v1/sandboxes/{sb_id}", headers=_auth(key.secret)
        ).json()
        assert cur["status"] == "suspended"

        # Advance past hard lifetime cap (300s total).
        clock.advance(seconds=150)
        stats2 = service.run_watchdog_once()
        assert stats2["expired_claimed"] == 1
        assert stats2["expired_terminated"] == 1
        assert ("destroy",) in runtimes[0].calls
        final = client.get(
            f"/v1/sandboxes/{sb_id}", headers=_auth(key.secret)
        ).json()
        assert final["status"] == "destroyed"
        assert final["suspended_secs"] == pytest.approx(350.0, abs=1.0)
    finally:
        client.close()
        service.close()


# ---------------------------------------------------------------------------
# 4. Org-owned snapshot list & delete (cross-org refused)
# ---------------------------------------------------------------------------


def test_org_owned_snapshot_list_and_delete(tmp_path) -> None:
    deleted_remote: list[str] = []
    service, client, _, key_a, _, _ = _make_hosted(
        tmp_path,
        provider_snapshot_deleters={"tensorlake": deleted_remote.append},
    )
    _, key_b = service.bootstrap_organization("Org B")
    try:
        sb_id = client.post(
            "/v1/sandboxes",
            json={"backend": "tensorlake"},
            headers=_auth(key_a.secret),
        ).json()["id"]

        snap = client.post(
            f"/v1/sandboxes/{sb_id}/snapshots",
            json={"memory": True},
            headers=_auth(key_a.secret),
        )
        assert snap.status_code == 201
        snap_id = snap.json()["snapshot_id"]
        assert snap.json()["kind"] == "memory"

        # Org A sees it; Org B does not.
        assert [
            s["snapshot_id"]
            for s in client.get(
                "/v1/snapshots", headers=_auth(key_a.secret)
            ).json()["items"]
        ] == [snap_id]
        assert (
            client.get("/v1/snapshots", headers=_auth(key_b.secret)).json()[
                "items"
            ]
            == []
        )

        # Cross-org delete refused with 404.
        cross = client.delete(
            f"/v1/snapshots/{snap_id}", headers=_auth(key_b.secret)
        )
        assert cross.status_code == 404
        assert deleted_remote == []

        # Owning org deletes it.
        ok = client.delete(
            f"/v1/snapshots/{snap_id}", headers=_auth(key_a.secret)
        )
        assert ok.status_code == 200
        assert ok.json()["deleted"] is True
        assert deleted_remote == [snap_id]
        assert (
            client.get("/v1/snapshots", headers=_auth(key_a.secret)).json()[
                "items"
            ]
            == []
        )

        # Deleting again returns 404.
        assert (
            client.delete(
                f"/v1/snapshots/{snap_id}", headers=_auth(key_a.secret)
            ).status_code
            == 404
        )
    finally:
        client.close()
        service.close()


# ---------------------------------------------------------------------------
# 5. StorageReaper (grace period, retention, unowned, dry-run, audit, HA)
# ---------------------------------------------------------------------------


def test_storage_reaper_policies_audit_and_ha_fencing(tmp_path) -> None:
    clock = _Clock()
    store = SQLiteStore(tmp_path / "reap.db", key_pepper="test-pepper")
    service = SandboxService(
        store,
        sandbox_factory=_FakeRuntime,
        allowed_backends={"tensorlake"},
        resource_sampling_interval_secs=0,
        supervision_interval_secs=0,
        now=clock,
    )
    org_row, key = service.bootstrap_organization("Reap Org")
    org = org_row["id"]
    principal = service.store.authenticate(key.secret)
    assert principal is not None

    try:
        # Source sandbox for ownership records.
        src = service.create_sandbox(principal, backend="tensorlake", config={})
        t0 = clock.now.isoformat()
        store.record_snapshot(
            org,
            backend="tensorlake",
            snapshot_id="snap-old-unref",
            sandbox_id=src.id,
            kind="memory",
            created_at=t0,
        )
        store.record_snapshot(
            org,
            backend="tensorlake",
            snapshot_id="snap-old-ref",
            sandbox_id=src.id,
            kind="memory",
            created_at=t0,
        )
        # Live sandbox referencing snap-old-ref.
        service.create_sandbox(
            principal,
            backend="tensorlake",
            config={"snapshot_id": "snap-old-ref", "memory_snapshot": True},
        )
        # Advance 10 minutes and add a young snapshot.
        clock.advance(minutes=10)
        store.record_snapshot(
            org,
            backend="tensorlake",
            snapshot_id="snap-young",
            sandbox_id=src.id,
            kind="filesystem",
            created_at=clock.now.isoformat(),
        )
        # Now advance 2 hours past t0 (grace_period=1h).
        clock.advance(hours=2)
        # Wait — also make snap-young 20 minutes old instead.
        young_ts = (clock.now - timedelta(minutes=20)).isoformat()
        with store._connect() as conn:
            conn.execute(
                "UPDATE sandbox_snapshots SET created_at=? WHERE snapshot_id=?",
                (young_ts, "snap-young"),
            )

        deleted_ids: list[str] = []
        extra_objects = [
            StorageReapCandidate(
                resource_id="obj-unowned",
                backend="tensorlake",
                kind="object",
                created_at=clock.now - timedelta(days=5),
                labels={},
                labels_complete=True,
            ),
            StorageReapCandidate(
                resource_id="tpl-owned-by-label",
                backend="tensorlake",
                kind="template",
                organization_id=org,
                created_at=clock.now - timedelta(days=5),
                labels={"managed_by": "bespokelabs-sandbox"},
                labels_complete=True,
            ),
        ]
        coordinator = LocalLeaseCoordinator()

        reaper = StorageReaper(
            store,
            deleters={
                "tensorlake": lambda c: deleted_ids.append(c.resource_id)
            },
            listers={"tensorlake": lambda: extra_objects},
            ownership_labels={"managed_by": "bespokelabs-sandbox"},
            grace_period=timedelta(hours=1),
            lease_coordinator=coordinator,
            owner_id="replica-1",
            now=clock,
        )

        # Dry run lists what would be deleted without deleting or auditing.
        audit_before_dry, _ = store.list_audit(org, limit=50, offset=0)
        dry = reaper.run_once(dry_run=True)
        assert dry.dry_run is True
        assert set(dry.would_delete) == {"snap-old-unref", "tpl-owned-by-label"}
        assert [u["resource_id"] for u in dry.unowned] == ["obj-unowned"]
        assert deleted_ids == []
        audit_after_dry, _ = store.list_audit(org, limit=50, offset=0)
        assert audit_after_dry == audit_before_dry
        reasons = {k["resource_id"]: k["reason"] for k in dry.kept}
        assert reasons["snap-old-ref"] == "referenced"
        assert reasons["snap-young"] == "within_grace_period"
        assert reasons["obj-unowned"] == "unowned"

        # Per-org snapshot retention keeps snap-old-unref and tpl-owned-by-label.
        service.set_retention_policy(
            principal,
            operational_days=90,
            audit_days=365,
            snapshot_retention_days=30,
        )
        retained = reaper.run_once(dry_run=True)
        assert retained.would_delete == ()

        # Clear snapshot_retention_days so grace period applies again.
        service.set_retention_policy(
            principal,
            operational_days=90,
            audit_days=365,
            snapshot_retention_days=None,
        )

        # HA fencing: another replica holds the lease -> skipped_not_leader.
        other_lease = coordinator.try_acquire(
            "storage-reaper", "replica-2", ttl_secs=60.0
        )
        assert other_lease is not None
        blocked = reaper.run_once(dry_run=False)
        assert blocked.skipped_not_leader is True
        assert deleted_ids == []
        coordinator.release(
            "storage-reaper",
            "replica-2",
            fencing_token=other_lease.fencing_token,
        )

        # Live run deletes eligible owned items and writes audit entries.
        report = reaper.run_once(dry_run=False)
        assert report.skipped_not_leader is False
        assert report.lease_lost is False
        assert set(report.deleted) == {"snap-old-unref", "tpl-owned-by-label"}
        assert set(deleted_ids) == {"snap-old-unref", "tpl-owned-by-label"}
        assert [u["resource_id"] for u in report.unowned] == ["obj-unowned"]
        assert store.get_snapshot(org, "snap-old-unref") is None
        assert store.get_snapshot(org, "snap-old-ref") is not None

        audit_items, _ = store.list_audit(org, limit=50, offset=0)
        reap_audits = [a for a in audit_items if a["action"] == "storage.reap"]
        assert {a["resource_id"] for a in reap_audits} == {
            "snap-old-unref",
            "tpl-owned-by-label",
        }

        # Recorded snapshot without a configured deleter is kept in the DB.
        store.record_snapshot(
            org,
            backend="boxd",
            snapshot_id="snap-no-deleter",
            sandbox_id=src.id,
            kind="memory",
            created_at=t0,
        )
        no_del_report = reaper.run_once(dry_run=False)
        assert "snap-no-deleter" not in no_del_report.deleted
        assert any(
            f["resource_id"] == "snap-no-deleter"
            and f["error"] == "no deleter configured"
            for f in no_del_report.failed
        )
        assert store.get_snapshot(org, "snap-no-deleter") is not None
    finally:
        service.close()


# ---------------------------------------------------------------------------
# 6. SQLite migration v19 -> v20
# ---------------------------------------------------------------------------


def test_sqlite_migration_v19_to_v20(tmp_path) -> None:
    db_path = tmp_path / "v19.db"
    with sqlite3.connect(db_path) as conn:
        conn.executescript(_SCHEMA)
        conn.execute(
            "CREATE TABLE schema_migrations ("
            "version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
        )
        for version, statements in _MIGRATIONS:
            if version >= 20:
                continue
            for stmt in statements:
                conn.execute(stmt)
            conn.execute(
                "INSERT INTO schema_migrations(version, applied_at) "
                "VALUES (?, '2026-01-01T00:00:00+00:00')",
                (version,),
            )
    store = SQLiteStore(db_path, key_pepper="test-pepper")
    with store._connect() as conn:
        sb_cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(sandboxes)").fetchall()
        }
        ret_cols = {
            row["name"]
            for row in conn.execute(
                "PRAGMA table_info(retention_policies)"
            ).fetchall()
        }
        max_ver = conn.execute(
            "SELECT MAX(version) FROM schema_migrations"
        ).fetchone()[0]
    assert max_ver >= 20
    assert {"suspended_at", "suspended_secs"}.issubset(sb_cols)
    assert "snapshot_retention_days" in ret_cols


def test_review_regressions_reaper_retention_lifecycle_and_sandbox(
    tmp_path,
) -> None:
    from bespokelabs.sandbox.sandbox import Sandbox
    from bespokelabs.sandbox.sandboxes.service import _sandbox_usage_item

    # 1. Default run_storage_reap_once wires provider_snapshot_deleters and
    #    scopes references by (backend, snapshot_id) + active snapshot pins.
    clock = _Clock()
    reaped: list[tuple[str, str]] = []
    service, client, org_row, key, _, _ = _make_hosted(
        tmp_path,
        clock=clock,
        provider_snapshot_deleters={
            "tensorlake": lambda sid: reaped.append(("tensorlake", sid)),
            "modal": lambda sid: reaped.append(("modal", sid)),
        },
    )
    org = org_row["id"]
    principal = service.store.authenticate(key.secret)
    assert principal is not None
    try:
        sb_tl = service.create_sandbox(principal, "tensorlake", {})
        t0 = clock.now.isoformat()
        service.store.record_snapshot(
            org,
            backend="tensorlake",
            snapshot_id="shared-id",
            sandbox_id=sb_tl.id,
            kind="filesystem",
            created_at=t0,
        )
        service.store.record_snapshot(
            org,
            backend="modal",
            snapshot_id="shared-id",
            sandbox_id=sb_tl.id,
            kind="filesystem",
            created_at=t0,
        )
        # Only tensorlake references "shared-id"; modal's is unreferenced.
        service.create_sandbox(
            principal, "tensorlake", {"snapshot_id": "shared-id"}
        )
        clock.advance(hours=2)

        # Pinning modal's "shared-id" prevents default reaper from deleting it.
        with service._pin_snapshot("modal", "shared-id"):
            pinned_report = service.run_storage_reap_once(dry_run=False)
            assert pinned_report.deleted == ()

        # Once unpinned, modal's "shared-id" is deleted while tensorlake's stays.
        report = service.run_storage_reap_once(dry_run=False)
        assert report.deleted == ("shared-id",)
        assert reaped == [("modal", "shared-id")]
        assert (
            service.store.get_snapshot(org, "shared-id", backend="tensorlake")
            is not None
        )
        assert (
            service.store.get_snapshot(org, "shared-id", backend="modal")
            is None
        )

        # 2. PUT /v1/retention/current preserves snapshot_retention_days when omitted.
        r1 = client.put(
            "/v1/retention/current",
            json={
                "operational_days": 60,
                "audit_days": 180,
                "snapshot_retention_days": 14,
            },
            headers=_auth(key.secret),
        )
        assert r1.status_code == 200
        assert r1.json()["snapshot_retention_days"] == 14
        r2 = client.put(
            "/v1/retention/current",
            json={"operational_days": 90, "audit_days": 365},
            headers=_auth(key.secret),
        )
        assert r2.status_code == 200
        assert r2.json()["snapshot_retention_days"] == 14
        r3 = client.put(
            "/v1/retention/current",
            json={
                "operational_days": 90,
                "audit_days": 365,
                "snapshot_retention_days": None,
            },
            headers=_auth(key.secret),
        )
        assert r3.status_code == 200
        assert r3.json()["snapshot_retention_days"] is None

        # 3. delete_snapshot keeps ownership record when no deleter is configured.
        service.store.record_snapshot(
            org,
            backend="docker",
            snapshot_id="snap-docker-no-del",
            sandbox_id=sb_tl.id,
            kind="filesystem",
            created_at=t0,
        )
        del_fail = client.delete(
            "/v1/snapshots/snap-docker-no-del", headers=_auth(key.secret)
        )
        assert del_fail.status_code == 502
        assert (
            service.store.get_snapshot(
                org, "snap-docker-no-del", backend="docker"
            )
            is not None
        )

        # 4. mark_lifecycle accumulates suspended_secs on exit from suspended.
        sb_s = service.create_sandbox(principal, "tensorlake", {})
        service.store.mark_sandbox_suspended(
            org, sb_s.id, timestamp=clock.now.isoformat()
        )
        clock.advance(seconds=90)
        service.store.mark_lifecycle(
            sb_s.id, "destroyed", clock.now.isoformat(), reason="close"
        )
        ended = service.store.get_sandbox(org, sb_s.id)
        assert ended.suspended_secs == pytest.approx(90.0, abs=0.5)
        assert ended.suspended_at is None

        # 5. _sandbox_usage_item subtracts suspended_secs from billable_seconds.
        item = _sandbox_usage_item(
            ended, {"billable_seconds": "150.0"}, now=clock.now
        )
        assert item.running_secs == pytest.approx(60.0, abs=0.5)
        assert item.suspended_secs == pytest.approx(90.0, abs=0.5)
    finally:
        client.close()
        service.close()

    # 6. Sandbox.snapshot(kind="filesystem") and snapshot(memory=False) call a
    #    no-arg provider snapshot() when filesystem_snapshot=True and snapshot_kinds is empty.
    calls: list[str] = []

    class _NoArgSession:

        def snapshot(self) -> SnapshotInfo:
            calls.append("no-arg")
            return SnapshotInfo(
                snapshot_id="s-1", backend="docker", kind="filesystem"
            )

    sb = Sandbox.__new__(Sandbox)
    sb._destroyed = False
    sb._session = _NoArgSession()  # type: ignore[assignment]
    sb._config = SandboxConfig(backend="docker")
    sb._capabilities = BackendCapabilities(filesystem_snapshot=True)
    assert sb.snapshot(kind="filesystem").snapshot_id == "s-1"
    assert sb.snapshot(memory=False).snapshot_id == "s-1"
    assert calls == ["no-arg", "no-arg"]


def test_reaper_empty_backend_lock_and_atomic_retention(tmp_path) -> None:
    from contextlib import contextmanager

    clock = _Clock()
    store = SQLiteStore(tmp_path / "r2.db", key_pepper="test-pepper")
    coordinator = LocalLeaseCoordinator()
    service = SandboxService(
        store,
        sandbox_factory=_FakeRuntime,
        allowed_backends={"tensorlake"},
        lease_coordinator=coordinator,
        resource_sampling_interval_secs=0,
        supervision_interval_secs=0,
        now=clock,
    )
    org_row, key = service.bootstrap_organization("Lock Org")
    org = org_row["id"]
    principal = store.authenticate(key.secret)
    assert principal is not None
    try:
        # 1. Empty-backend lister candidate resolves to its configured backend.
        deleted_backends: list[tuple[str, str]] = []
        reaper = StorageReaper(
            store,
            deleters={
                "tensorlake": lambda c: deleted_backends.append(
                    (c.backend, c.resource_id)
                )
            },
            listers={
                "tensorlake": lambda: [
                    StorageReapCandidate(
                        resource_id="tpl-empty-backend",
                        backend="",
                        kind="template",
                        organization_id=org,
                        created_at=clock.now - timedelta(days=2),
                        labels={"managed_by": "bespokelabs-sandbox"},
                        labels_complete=True,
                    )
                ]
            },
            ownership_labels={"managed_by": "bespokelabs-sandbox"},
            grace_period=timedelta(hours=1),
            now=clock,
        )
        rep = reaper.run_once(dry_run=False)
        assert rep.deleted == ("tpl-empty-backend",)
        assert deleted_backends == [("tensorlake", "tpl-empty-backend")]

        # 2. Reaper holds lock_snapshot across re-check + delete; contention defers.
        src = service.create_sandbox(principal, "tensorlake", {})
        store.record_snapshot(
            org,
            backend="tensorlake",
            snapshot_id="snap-locked",
            sandbox_id=src.id,
            kind="filesystem",
            created_at=(clock.now - timedelta(days=2)).isoformat(),
        )
        # Holding the HA lease from another replica defers deletion.
        held = coordinator.try_acquire(
            "snapshot:tensorlake:snap-locked", "other-replica", ttl_secs=30.0
        )
        assert held is not None
        deferred = service.run_storage_reap_once(dry_run=False)
        assert deferred.deleted == ()
        assert any(
            k["resource_id"] == "snap-locked" and k["reason"] == "snapshot_busy"
            for k in deferred.kept
        )
        coordinator.release(
            "snapshot:tensorlake:snap-locked",
            "other-replica",
            fencing_token=held.fencing_token,
        )

        # Verify custom lock_snapshot is held during both re-check and delete.
        events: list[str] = []

        @contextmanager
        def _trace_lock(backend: str, snap_id: str):
            events.append(f"lock:{backend}:{snap_id}")
            try:
                yield True
            finally:
                events.append(f"unlock:{backend}:{snap_id}")

        traced = StorageReaper(
            store,
            deleters={
                "tensorlake": lambda c: events.append(f"del:{c.resource_id}")
            },
            lock_snapshot=_trace_lock,
            grace_period=timedelta(hours=1),
            now=clock,
        )
        traced.run_once(dry_run=False)
        assert events == [
            "lock:tensorlake:snap-locked",
            "del:snap-locked",
            "unlock:tensorlake:snap-locked",
        ]

        # 2b. create_sandbox holds lock_snapshot across validation + claim.
        store.record_snapshot(
            org,
            backend="tensorlake",
            snapshot_id="snap-create-lock",
            sandbox_id=src.id,
            kind="filesystem",
            created_at=clock.now.isoformat(),
        )
        create_events: list[str] = []
        orig_lock = service.lock_snapshot
        orig_claim = store.claim_sandbox_creation

        @contextmanager
        def _spy_lock(backend: str, snap_id: str, *, blocking: bool = True):
            create_events.append(f"lock:{snap_id}")
            with orig_lock(backend, snap_id, blocking=blocking) as ok:
                yield ok
            create_events.append(f"unlock:{snap_id}")

        def _spy_claim(*args, **kwargs):
            create_events.append("claim")
            return orig_claim(*args, **kwargs)

        with (
            mock.patch.object(service, "lock_snapshot", _spy_lock),
            mock.patch.object(store, "claim_sandbox_creation", _spy_claim),
        ):
            service.create_sandbox(
                principal, "tensorlake", {"snapshot_id": "snap-create-lock"}
            )
        assert create_events == [
            "lock:snap-create-lock",
            "claim",
            "unlock:snap-create-lock",
        ]

        # 3. Atomic retention update in store preserves snapshot_retention_days without read.
        store.set_retention_policy(
            org,
            actor_api_key_id=principal.api_key_id,
            operational_days=30,
            audit_days=90,
            snapshot_retention_days=21,
        )
        with mock.patch.object(
            store, "get_retention_policy", wraps=store.get_retention_policy
        ) as spy_get:
            updated = service.set_retention_policy(
                principal,
                operational_days=45,
                audit_days=120,
                update_snapshot_retention=False,
            )
            assert updated.snapshot_retention_days == 21
            assert updated.operational_days == 45
            # Only the single post-UPDATE return fetch inside store.set_retention_policy ran.
            assert spy_get.call_count == 1
    finally:
        service.close()
