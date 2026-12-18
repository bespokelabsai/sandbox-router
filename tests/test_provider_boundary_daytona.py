"""Tests for per-client provider configuration and Daytona snapshot CRUD (PDK-472)."""

from __future__ import annotations

import os
import sys
import types
import unittest
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any
from unittest import mock

from bespokelabs.sandbox import (
    AsyncSandboxClient,
    ErrorCode,
    ErrorOutcome,
    FeatureNotSupportedError,
    SandboxAuthenticationError,
    SandboxClient,
    SandboxConfigurationError,
    SandboxConflictError,
    SandboxConnectionError,
    SandboxExecutionError,
    SandboxNotFoundError,
    SandboxRateLimitError,
    SandboxTimeoutError,
    SnapshotInfo,
)
from bespokelabs.sandbox.protocols import (
    SandboxSnapshotBackend,
    SandboxSnapshotManagementBackend,
)


class _FakeSnapshotState(str, Enum):
    ACTIVE = "ACTIVE"
    BUILDING = "BUILDING"
    ERROR = "ERROR"


class _FakeDaytonaAuthError(Exception):
    status_code = 401


class _FakeDaytonaForbiddenError(Exception):
    status_code = 403


class _FakeDaytonaNotFoundError(Exception):
    status_code = 404


class _FakeDaytonaRateLimitError(Exception):
    status_code = 429


class _FakeDaytonaTimeoutError(Exception):
    status_code = 504


class _FakeDaytonaConnectionError(Exception):
    status_code = 502


class _StatusError(Exception):

    def __init__(self, message: str, status_code: int) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass
class _FakeDaytonaConfig:
    api_key: str
    api_url: str
    target: str


@dataclass
class _FakeResources:
    cpu: int | None = None
    memory: int | None = None
    disk: int | None = None


@dataclass
class _FakeCreateSnapshotParams:
    name: str
    image: str
    entrypoint: list[str] | None = None
    resources: _FakeResources | None = None
    region: str | None = None


@dataclass
class _FakeSnapshotItem:
    name: str
    state: Any = _FakeSnapshotState.ACTIVE
    general: bool = False
    created_at: Any = None
    updated_at: Any = None
    last_used_at: Any = None
    error_reason: str | None = None
    id: str | None = None


class _FakeSnapshotAPI:

    def __init__(self) -> None:
        self.pages: dict[int, tuple[list[_FakeSnapshotItem], int]] = {}
        self.items_by_id: dict[str, _FakeSnapshotItem] = {}
        self.list_calls: list[tuple[int, int]] = []
        self.get_calls: list[str] = []
        self.create_calls: list[_FakeCreateSnapshotParams] = []
        self.delete_calls: list[Any] = []
        self.list_error: Exception | None = None
        self.get_error: Exception | None = None
        self.create_error: Exception | None = None
        self.delete_error: Exception | None = None
        self.delete_requires_object: bool = False

    def list(self, *, page: int = 1, limit: int = 100) -> Any:
        self.list_calls.append((page, limit))
        if self.list_error is not None:
            raise self.list_error
        items, total_pages = self.pages.get(page, ([], 1))
        return types.SimpleNamespace(items=items, total_pages=total_pages)

    def get(self, snapshot_id: str) -> _FakeSnapshotItem:
        self.get_calls.append(snapshot_id)
        if self.get_error is not None:
            raise self.get_error
        if snapshot_id not in self.items_by_id:
            raise _FakeDaytonaNotFoundError(f"not found: {snapshot_id}")
        return self.items_by_id[snapshot_id]

    def create(self, params: _FakeCreateSnapshotParams) -> _FakeSnapshotItem:
        self.create_calls.append(params)
        if self.create_error is not None:
            raise self.create_error
        if params.name in self.items_by_id:
            raise _StatusError("snapshot already exists", 409)
        item = _FakeSnapshotItem(
            name=params.name,
            state=_FakeSnapshotState.ACTIVE,
            general=False,
            created_at=datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc),
            updated_at=datetime(2026, 12, 1, 10, 5, tzinfo=timezone.utc),
            last_used_at=None,
            error_reason=None,
        )
        self.items_by_id[params.name] = item
        return item

    def delete(self, snapshot: Any) -> None:
        self.delete_calls.append(snapshot)
        if self.delete_error is not None:
            raise self.delete_error
        if self.delete_requires_object:
            snap_id = snapshot.id
        else:
            snap_id = snapshot
        if snap_id not in self.items_by_id:
            raise _FakeDaytonaNotFoundError(f"missing: {snap_id}")
        del self.items_by_id[snap_id]


def _install_fake_daytona() -> tuple[dict[str, types.ModuleType], list[Any]]:
    """Build fake ``daytona`` modules without requiring the optional extra."""
    created_instances: list[Any] = []

    class _FakeDaytona:

        def __init__(self, config: _FakeDaytonaConfig) -> None:
            self.config = config
            self.snapshot = _FakeSnapshotAPI()
            self.closed = False
            created_instances.append(self)

        def close(self) -> None:
            self.closed = True

    daytona_mod = types.ModuleType("daytona")
    daytona_mod.Daytona = _FakeDaytona  # type: ignore[attr-defined]
    daytona_mod.DaytonaConfig = _FakeDaytonaConfig  # type: ignore[attr-defined]
    daytona_mod.CreateSnapshotParams = _FakeCreateSnapshotParams  # type: ignore[attr-defined]

    common_mod = types.ModuleType("daytona.common")
    errors_mod = types.ModuleType("daytona.common.errors")
    errors_mod.DaytonaAuthenticationError = _FakeDaytonaAuthError  # type: ignore[attr-defined]
    errors_mod.DaytonaForbiddenError = _FakeDaytonaForbiddenError  # type: ignore[attr-defined]
    errors_mod.DaytonaNotFoundError = _FakeDaytonaNotFoundError  # type: ignore[attr-defined]
    errors_mod.DaytonaRateLimitError = _FakeDaytonaRateLimitError  # type: ignore[attr-defined]
    errors_mod.DaytonaTimeoutError = _FakeDaytonaTimeoutError  # type: ignore[attr-defined]
    errors_mod.DaytonaConnectionError = _FakeDaytonaConnectionError  # type: ignore[attr-defined]

    sandbox_mod = types.ModuleType("daytona.common.sandbox")
    sandbox_mod.Resources = _FakeResources  # type: ignore[attr-defined]

    modules = {
        "daytona": daytona_mod,
        "daytona.common": common_mod,
        "daytona.common.errors": errors_mod,
        "daytona.common.sandbox": sandbox_mod,
    }
    return modules, created_instances


class ConflictExceptionTests(unittest.TestCase):

    def test_sandbox_conflict_error_defaults_and_exports(self) -> None:
        err = SandboxConflictError("duplicate snapshot")
        self.assertEqual(err.code, ErrorCode.CONFLICT)
        self.assertFalse(err.retryable)
        self.assertEqual(err.outcome, ErrorOutcome.FAILED)
        self.assertEqual(str(err), "duplicate snapshot")

    def test_daytona_client_satisfies_snapshot_protocols(self) -> None:
        modules, _ = _install_fake_daytona()
        with mock.patch.dict(sys.modules, modules):
            client = SandboxClient("daytona")
            self.assertIsInstance(
                client._backend_client, SandboxSnapshotBackend
            )
            self.assertIsInstance(
                client._backend_client, SandboxSnapshotManagementBackend
            )


class PerClientDaytonaConfigTests(unittest.TestCase):

    def test_explicit_backend_config_does_not_mutate_env_and_closes(
        self,
    ) -> None:
        modules, instances = _install_fake_daytona()
        env_before = dict(os.environ)
        with mock.patch.dict(sys.modules, modules):
            with mock.patch.dict(
                os.environ,
                {
                    "DAYTONA_API_KEY": "env-key-ignored",
                    "DAYTONA_API_URL": "https://env.example/api",
                    "DAYTONA_TARGET": "eu",
                },
                clear=False,
            ):
                with SandboxClient(
                    "daytona",
                    backend_config={
                        "api_key": "client-key-alpha",
                        "api_url": "https://explicit.example/api",
                        "target": "us",
                    },
                ) as client:
                    client.list_snapshots()
                    self.assertEqual(len(instances), 1)
                    sdk_client = instances[0]
                    self.assertEqual(
                        sdk_client.config.api_key, "client-key-alpha"
                    )
                    self.assertEqual(
                        sdk_client.config.api_url,
                        "https://explicit.example/api",
                    )
                    self.assertEqual(sdk_client.config.target, "us")
                    # Environment remains untouched.
                    self.assertEqual(
                        os.environ["DAYTONA_API_KEY"], "env-key-ignored"
                    )
                    self.assertEqual(
                        os.environ["DAYTONA_API_URL"],
                        "https://env.example/api",
                    )
                    self.assertEqual(os.environ["DAYTONA_TARGET"], "eu")
                self.assertTrue(sdk_client.closed)
        self.assertEqual(
            os.environ.get("DAYTONA_API_KEY"),
            env_before.get("DAYTONA_API_KEY"),
        )

    def test_unknown_backend_config_key_raises_configuration_error(
        self,
    ) -> None:
        modules, _ = _install_fake_daytona()
        with mock.patch.dict(sys.modules, modules):
            with self.assertRaises(SandboxConfigurationError) as ctx:
                SandboxClient(
                    "daytona", backend_config={"nonexistent_option": "x"}
                )
            self.assertEqual(
                ctx.exception.context.get("unknown_keys"),
                ["nonexistent_option"],
            )

    def test_backend_without_config_params_rejects_nonempty_config(
        self,
    ) -> None:
        with self.assertRaises(SandboxConfigurationError):
            SandboxClient("local", backend_config={"api_key": "nope"})

    def test_non_string_backend_config_keys_raise_configuration_error(
        self,
    ) -> None:
        modules, _ = _install_fake_daytona()
        with mock.patch.dict(sys.modules, modules):
            with self.assertRaises(SandboxConfigurationError):
                SandboxClient(
                    "daytona",
                    backend_config={"unknown": 1, 2: 3},  # type: ignore[dict-item]
                )

    def test_unsupported_snapshot_methods_raise_feature_not_supported(
        self,
    ) -> None:
        with SandboxClient("local") as client:
            with self.assertRaises(FeatureNotSupportedError):
                client.create_snapshot("snap-1", image="python:3.12-slim")
            with self.assertRaises(FeatureNotSupportedError):
                client.get_snapshot("snap-1")


class DaytonaSnapshotCrudSyncTests(unittest.TestCase):

    def _make_client(self) -> tuple[SandboxClient, _FakeSnapshotAPI]:
        client = SandboxClient(
            "daytona",
            backend_config={
                "api_key": "client-key-alpha",
                "api_url": "https://explicit.example/api",
                "target": "us",
            },
        )
        # Force lazy init to access the fake snapshot API.
        sdk_client = client._backend_client._ensure_client()  # type: ignore[attr-defined]
        return client, sdk_client.snapshot

    def test_list_snapshots_paginates_and_normalizes_fields(self) -> None:
        modules, _ = _install_fake_daytona()
        with mock.patch.dict(sys.modules, modules):
            client, api = self._make_client()
            api.pages = {
                1: (
                    [
                        _FakeSnapshotItem(
                            name="snap-a",
                            state=_FakeSnapshotState.ACTIVE,
                            general=True,
                            created_at="2026-12-01T10:00:00Z",
                            updated_at="2026-12-01T10:05:00Z",
                            last_used_at="2026-12-02T12:00:00Z",
                            error_reason=None,
                        ),
                    ],
                    2,
                ),
                2: (
                    [
                        _FakeSnapshotItem(
                            name="snap-b",
                            state=_FakeSnapshotState.ERROR,
                            general=False,
                            created_at=datetime(
                                2026, 12, 3, 8, 0, tzinfo=timezone.utc
                            ),
                            updated_at=None,
                            last_used_at=None,
                            error_reason="image pull failed",
                        ),
                    ],
                    2,
                ),
            }

            result = client.list_snapshots()
            self.assertEqual(api.list_calls, [(1, 100), (2, 100)])
            self.assertEqual(len(result), 2)

            first, second = result
            self.assertIsInstance(first, SnapshotInfo)
            self.assertEqual(first.snapshot_id, "snap-a")
            self.assertEqual(first.backend, "daytona")
            self.assertEqual(first.state, "active")
            self.assertEqual(first.created_at, "2026-12-01T10:00:00+00:00")
            self.assertTrue(first.details["general"])
            self.assertEqual(
                first.details["updated_at"], "2026-12-01T10:05:00+00:00"
            )
            self.assertEqual(
                first.details["last_used_at"], "2026-12-02T12:00:00+00:00"
            )
            self.assertIsNone(first.details["error_reason"])

            self.assertEqual(second.snapshot_id, "snap-b")
            self.assertEqual(second.state, "error")
            self.assertFalse(second.details["general"])
            self.assertEqual(
                second.details["error_reason"], "image pull failed"
            )

    def test_list_snapshots_stops_on_empty_page_even_if_total_pages_high(
        self,
    ) -> None:
        modules, _ = _install_fake_daytona()
        with mock.patch.dict(sys.modules, modules):
            client, api = self._make_client()
            api.pages = {1: ([], 99)}
            self.assertEqual(client.list_snapshots(), [])
            self.assertEqual(api.list_calls, [(1, 100)])

    def test_list_snapshots_raises_when_pagination_exceeds_safety_cap(
        self,
    ) -> None:
        modules, _ = _install_fake_daytona()
        with mock.patch.dict(sys.modules, modules):
            client, api = self._make_client()
            api.list = lambda *, page=1, limit=100: types.SimpleNamespace(  # type: ignore[method-assign]
                items=[_FakeSnapshotItem(name=f"snap-{page}")],
                total_pages=1005,
            )
            with self.assertRaises(SandboxExecutionError) as ctx:
                client.list_snapshots()
            self.assertIn("safety limit", str(ctx.exception))

    def test_get_snapshot_and_error_classification(self) -> None:
        modules, _ = _install_fake_daytona()
        with mock.patch.dict(sys.modules, modules):
            client, api = self._make_client()
            api.items_by_id["snap-1"] = _FakeSnapshotItem(
                name="snap-1",
                state=_FakeSnapshotState.BUILDING,
                general=False,
                created_at="2026-12-01T00:00:00Z",
            )

            found = client.get_snapshot("snap-1")
            self.assertEqual(found.snapshot_id, "snap-1")
            self.assertEqual(found.state, "building")

            with self.assertRaises(SandboxNotFoundError) as ctx_404:
                client.get_snapshot("missing")
            self.assertEqual(ctx_404.exception.context["provider_status"], 404)

            for err, expected in (
                (
                    _FakeDaytonaAuthError("unauthorized"),
                    SandboxAuthenticationError,
                ),
                (
                    _FakeDaytonaForbiddenError("forbidden"),
                    SandboxAuthenticationError,
                ),
                (_StatusError("rate limited", 429), SandboxRateLimitError),
                (_StatusError("request timeout", 408), SandboxTimeoutError),
                (_StatusError("gateway timeout", 504), SandboxConnectionError),
                (_StatusError("internal error", 500), SandboxConnectionError),
            ):
                with self.subTest(expected=expected.__name__):
                    api.get_error = err
                    with self.assertRaises(expected) as ctx:
                        client.get_snapshot("snap-1")
                    self.assertIs(ctx.exception.__cause__, err)

    def test_create_snapshot_params_resources_conflict_and_validation(
        self,
    ) -> None:
        modules, _ = _install_fake_daytona()
        with mock.patch.dict(sys.modules, modules):
            client, api = self._make_client()

            created = client.create_snapshot(
                "py312-base",
                image="python:3.12-slim",
                cpu=2,
                memory_mb=4096,
                disk_mb=10240,
                entrypoint=["/bin/sh", "-c", "sleep infinity"],
            )
            self.assertEqual(created.snapshot_id, "py312-base")
            self.assertEqual(created.backend, "daytona")
            self.assertEqual(created.state, "active")

            self.assertEqual(len(api.create_calls), 1)
            params = api.create_calls[0]
            self.assertEqual(params.name, "py312-base")
            self.assertEqual(params.image, "python:3.12-slim")
            self.assertEqual(
                params.entrypoint, ["/bin/sh", "-c", "sleep infinity"]
            )
            self.assertEqual(
                params.resources, _FakeResources(cpu=2, memory=4, disk=10)
            )

            # Duplicate create maps 409 / already exists -> SandboxConflictError.
            with self.assertRaises(SandboxConflictError) as conflict_ctx:
                client.create_snapshot("py312-base", image="python:3.12-slim")
            self.assertEqual(
                conflict_ctx.exception.context["provider_status"], 409
            )

            # Status 409 without "already exists" or "conflict" wording still maps to SandboxConflictError.
            api.create_error = _StatusError("duplicate snapshot", 409)
            try:
                with self.assertRaises(SandboxConflictError) as status_ctx:
                    client.create_snapshot(
                        "py312-dup-status", image="python:3.12-slim"
                    )
                self.assertEqual(
                    status_ctx.exception.context["provider_status"], 409
                )
            finally:
                api.create_error = None

            # backend_options memory_gib / disk_gib support.
            client.create_snapshot(
                "py312-gib",
                image="python:3.12-slim",
                backend_options={"memory_gib": 8, "disk_gib": 20},
            )
            self.assertEqual(
                api.create_calls[-1].resources,
                _FakeResources(cpu=None, memory=8, disk=20),
            )

            # Invalid values raise SandboxConfigurationError.
            with self.assertRaises(SandboxConfigurationError):
                client.create_snapshot("bad-img", image="")
            with self.assertRaises(SandboxConfigurationError):
                client.create_snapshot(
                    "bad-mem", image="python:3.12-slim", memory_mb=0
                )
            with self.assertRaises(SandboxConfigurationError):
                client.create_snapshot(
                    "bad-disk", image="python:3.12-slim", disk_mb=-1024
                )

    def test_create_snapshot_if_exists_return_and_wait_daytona_409(
        self,
    ) -> None:
        modules, _ = _install_fake_daytona()
        with mock.patch.dict(sys.modules, modules):
            client, api = self._make_client()
            api.items_by_id["py312-existing"] = _FakeSnapshotItem(
                name="py312-existing",
                state=_FakeSnapshotState.BUILDING,
            )

            original_get = api.get
            polls = 0
            events: list[tuple[str, Any]] = []

            def advancing_get(snapshot_id: str) -> _FakeSnapshotItem:
                nonlocal polls
                polls += 1
                events.append(("get", snapshot_id))
                item = original_get(snapshot_id)
                if polls >= 2:
                    item.state = _FakeSnapshotState.ACTIVE
                return item

            api.get = advancing_get  # type: ignore[method-assign]
            with mock.patch(
                "bespokelabs.sandbox.sandbox.time.sleep",
                side_effect=lambda delay: events.append(("sleep", delay)),
            ):
                result = client.create_snapshot(
                    "py312-existing",
                    image="python:3.12-slim",
                    if_exists="return",
                    wait=True,
                    timeout_secs=30.0,
                    poll_interval_secs=0.5,
                )
            self.assertEqual(result.snapshot_id, "py312-existing")
            self.assertEqual(result.state, "active")
            self.assertEqual(len(api.create_calls), 1)
            self.assertEqual(
                events,
                [
                    ("get", "py312-existing"),
                    ("sleep", 0.5),
                    ("get", "py312-existing"),
                ],
            )

    def test_create_snapshot_preflights_daytona_snapshot_get(self) -> None:
        modules, instances = _install_fake_daytona()
        with mock.patch.dict(sys.modules, modules):
            client, api = self._make_client()
            create_only_api = types.SimpleNamespace(create=api.create)
            instances[-1].snapshot = create_only_api
            with self.assertRaises(FeatureNotSupportedError):
                client.create_snapshot(
                    "py312-noget",
                    image="python:3.12-slim",
                    if_exists="return",
                )
            with self.assertRaises(FeatureNotSupportedError):
                client.create_snapshot(
                    "py312-noget",
                    image="python:3.12-slim",
                    wait=True,
                )
            self.assertEqual(api.create_calls, [])

    def test_delete_snapshot_success_idempotent_not_found_and_auth_error(
        self,
    ) -> None:
        modules, _ = _install_fake_daytona()
        with mock.patch.dict(sys.modules, modules):
            client, api = self._make_client()
            api.items_by_id["snap-del"] = _FakeSnapshotItem(
                name="snap-del", id="snap-del"
            )

            client.delete_snapshot("snap-del")
            self.assertNotIn("snap-del", api.items_by_id)

            # Deleting an already-gone snapshot succeeds idempotently.
            client.delete_snapshot("snap-del")

            # SDK expecting Snapshot object falls back to get() + delete(obj).
            api.items_by_id["snap-obj"] = _FakeSnapshotItem(
                name="snap-obj", id="snap-obj"
            )
            api.delete_requires_object = True
            client.delete_snapshot("snap-obj")
            self.assertNotIn("snap-obj", api.items_by_id)

            # 403 must still raise SandboxAuthenticationError.
            api.delete_requires_object = False
            api.delete_error = _FakeDaytonaForbiddenError("forbidden")
            with self.assertRaises(SandboxAuthenticationError):
                client.delete_snapshot("snap-forbidden")


class DaytonaSnapshotCrudAsyncTests(unittest.IsolatedAsyncioTestCase):

    async def test_async_client_backend_config_snapshot_crud_and_aclose(
        self,
    ) -> None:
        modules, instances = _install_fake_daytona()
        with mock.patch.dict(sys.modules, modules):
            with self.assertRaises(SandboxConfigurationError):
                AsyncSandboxClient(
                    "daytona", backend_config={"bogus_key": "value"}
                )

            async with AsyncSandboxClient(
                "daytona",
                backend_config={
                    "api_key": "async-key-beta",
                    "api_url": "https://async.example/api",
                    "target": "eu",
                },
            ) as client:
                created = await client.create_snapshot(
                    "async-snap",
                    image="python:3.12-slim",
                    cpu=4,
                    memory_mb=8192,
                )
                self.assertEqual(created.snapshot_id, "async-snap")

                fetched = await client.get_snapshot("async-snap")
                self.assertEqual(fetched.snapshot_id, "async-snap")

                sdk_client = instances[0]
                self.assertEqual(sdk_client.config.api_key, "async-key-beta")
                self.assertEqual(
                    sdk_client.config.api_url, "https://async.example/api"
                )
                self.assertEqual(sdk_client.config.target, "eu")

                sdk_client.snapshot.pages = {
                    1: ([sdk_client.snapshot.items_by_id["async-snap"]], 1)
                }
                listed = await client.list_snapshots()
                self.assertEqual(
                    [s.snapshot_id for s in listed], ["async-snap"]
                )

                await client.delete_snapshot("async-snap")
                # Idempotent second delete.
                await client.delete_snapshot("async-snap")

            self.assertTrue(instances[0].closed)


class PerClientModalConfigTests(unittest.TestCase):

    def _fake_modal_module(self) -> tuple[types.ModuleType, dict[str, Any]]:
        recorded: dict[str, Any] = {
            "from_credentials": [],
            "set_env_client_called": False,
            "app_lookup": [],
            "sandbox_create": [],
            "sandbox_list": [],
            "sandbox_from_id": [],
            "client_closed": False,
        }

        class _FakeModalClient:

            def __exit__(self, *args: object) -> None:
                recorded["client_closed"] = True

        fake_client_obj = _FakeModalClient()

        class _FakeClientCls:

            @staticmethod
            def from_credentials(
                token_id: str,
                token_secret: str,
                *,
                server_url: str | None = None,
            ) -> _FakeModalClient:
                recorded["from_credentials"].append(
                    {
                        "token_id": token_id,
                        "token_secret": token_secret,
                        "server_url": server_url,
                    }
                )
                return fake_client_obj

            @staticmethod
            def set_env_client(*args: object, **kwargs: object) -> None:
                recorded["set_env_client_called"] = True

        class _FakeApp:

            @staticmethod
            def lookup(
                name: str,
                *,
                create_if_missing: bool = False,
                client: Any = None,
                environment_name: str | None = None,
            ) -> Any:
                recorded["app_lookup"].append(
                    {
                        "name": name,
                        "create_if_missing": create_if_missing,
                        "client": client,
                        "environment_name": environment_name,
                    }
                )
                return types.SimpleNamespace(app_id="ap-123")

        class _FakeSandbox:

            @staticmethod
            def create(
                *,
                app: Any,
                timeout: int,
                cpu: float,
                memory: int,
                client: Any = None,
                environment_name: str | None = None,
                **kwargs: Any,
            ) -> Any:
                recorded["sandbox_create"].append(
                    {
                        "app": app,
                        "client": client,
                        "environment_name": environment_name,
                    }
                )
                return types.SimpleNamespace(
                    object_id="sb-modal-1",
                    terminate=lambda: None,
                )

            @staticmethod
            def list(
                *,
                tags: dict[str, str],
                client: Any = None,
                environment_name: str | None = None,
            ) -> list[Any]:
                recorded["sandbox_list"].append(
                    {
                        "tags": tags,
                        "client": client,
                        "environment_name": environment_name,
                    }
                )
                return []

            @staticmethod
            def from_id(sandbox_id: str, *, client: Any = None) -> Any:
                recorded["sandbox_from_id"].append(
                    {"sandbox_id": sandbox_id, "client": client}
                )
                return types.SimpleNamespace(
                    object_id=sandbox_id,
                    terminate=lambda: None,
                )

        modal_mod = types.ModuleType("modal")
        modal_mod.Client = _FakeClientCls  # type: ignore[attr-defined]
        modal_mod.App = _FakeApp  # type: ignore[attr-defined]
        modal_mod.Sandbox = _FakeSandbox  # type: ignore[attr-defined]
        recorded["client_obj"] = fake_client_obj
        return modal_mod, recorded

    def test_paired_token_validation(self) -> None:
        modal_mod, _ = self._fake_modal_module()
        with mock.patch.dict(sys.modules, {"modal": modal_mod}):
            with self.assertRaises(SandboxConfigurationError):
                SandboxClient("modal", backend_config={"token_id": "only-id"})
            with self.assertRaises(SandboxConfigurationError):
                SandboxClient(
                    "modal", backend_config={"token_secret": "only-secret"}
                )
            with self.assertRaises(SandboxConfigurationError):
                SandboxClient(
                    "modal",
                    backend_config={"token_id": "", "token_secret": "sec"},
                )

    def test_explicit_modal_credentials_thread_client_and_env_and_close(
        self,
    ) -> None:
        modal_mod, recorded = self._fake_modal_module()
        with mock.patch.dict(sys.modules, {"modal": modal_mod}):
            with mock.patch.dict(
                os.environ,
                {
                    "MODAL_TOKEN_ID": "env-modal-id",
                    "MODAL_TOKEN_SECRET": "env-modal-secret",
                },
                clear=False,
            ):
                with SandboxClient(
                    "modal",
                    backend_config={
                        "token_id": "test-token-id",
                        "token_secret": "test-token-value",
                        "environment": "staging",
                        "server_url": "https://modal.example",
                    },
                ) as client:
                    sb = client.create(app_name="my-app")
                    client.list_sandboxes({"team": "infra"})
                    client.resume(sb.session_state())

                    self.assertFalse(recorded["set_env_client_called"])
                    self.assertEqual(
                        os.environ["MODAL_TOKEN_ID"], "env-modal-id"
                    )
                    self.assertEqual(
                        os.environ["MODAL_TOKEN_SECRET"], "env-modal-secret"
                    )
                    self.assertEqual(
                        recorded["from_credentials"],
                        [
                            {
                                "token_id": "test-token-id",
                                "token_secret": "test-token-value",
                                "server_url": "https://modal.example",
                            }
                        ],
                    )
                    expected_client = recorded["client_obj"]
                    self.assertIs(
                        recorded["app_lookup"][0]["client"], expected_client
                    )
                    self.assertEqual(
                        recorded["app_lookup"][0]["environment_name"],
                        "staging",
                    )
                    self.assertIs(
                        recorded["sandbox_create"][0]["client"],
                        expected_client,
                    )
                    self.assertEqual(
                        recorded["sandbox_create"][0]["environment_name"],
                        "staging",
                    )
                    self.assertIs(
                        recorded["sandbox_list"][0]["client"], expected_client
                    )
                    self.assertEqual(
                        recorded["sandbox_list"][0]["environment_name"],
                        "staging",
                    )
                    self.assertIs(
                        recorded["sandbox_from_id"][0]["client"],
                        expected_client,
                    )
                self.assertTrue(recorded["client_closed"])

    def test_unsupported_server_url_on_from_credentials_raises_config_error(
        self,
    ) -> None:
        modal_mod, recorded = self._fake_modal_module()

        class _LegacyClientCls:

            @staticmethod
            def from_credentials(
                token_id: str,
                token_secret: str,
            ) -> Any:
                recorded["from_credentials"].append(
                    {"token_id": token_id, "token_secret": token_secret}
                )
                return recorded["client_obj"]

        modal_mod.Client = _LegacyClientCls  # type: ignore[attr-defined]
        with mock.patch.dict(sys.modules, {"modal": modal_mod}):
            with SandboxClient(
                "modal",
                backend_config={
                    "token_id": "test-token-id",
                    "token_secret": "test-token-value",
                    "server_url": "https://custom.modal.example",
                },
            ) as client:
                with self.assertRaises(SandboxConfigurationError) as ctx:
                    client.list_sandboxes({"team": "infra"})
                self.assertIn("server_url", str(ctx.exception))
                self.assertEqual(recorded["from_credentials"], [])


if __name__ == "__main__":
    unittest.main()
