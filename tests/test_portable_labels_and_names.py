"""Unit tests for portable label-value and sandbox-name normalization.

All Daytona and Modal SDK calls are mocked in-memory so these tests run offline
without optional cloud extras installed.
"""

from __future__ import annotations

import asyncio
import re
import sys
import types
import unittest
from unittest import mock

from bespokelabs.sandbox import (
    AsyncSandbox,
    AsyncSandboxClient,
    BackendCapabilities,
    Sandbox,
    SandboxClient,
)
from bespokelabs.sandbox._labels import (
    ALNUM_EDGE_LABEL_VALUE_PATTERN,
    MODAL_LABEL_VALUE_PATTERN,
    normalize_provider_value,
)
from bespokelabs.sandbox.backends import BACKENDS
from bespokelabs.sandbox.backends.daytona import (
    _CREATE_TOKEN_LABEL,
    DaytonaClient,
    _build_params,
)
from bespokelabs.sandbox.backends.kubernetes import KubernetesClient
from bespokelabs.sandbox.backends.modal import ModalClient
from bespokelabs.sandbox.exceptions import (
    FeatureNotSupportedError,
    SandboxConfigurationError,
)
from bespokelabs.sandbox.types import SandboxConfig


def _fake_daytona_modules() -> dict[str, types.ModuleType]:
    """Return minimal in-memory ``daytona`` modules for offline tests."""

    class _FakeParams:

        def __init__(self, **kwargs: object) -> None:
            for key, value in kwargs.items():
                setattr(self, key, value)
            self._kwargs = dict(kwargs)

    class _FakeResources:

        def __init__(self, **kwargs: object) -> None:
            for key, value in kwargs.items():
                setattr(self, key, value)

    class _FakeQuery:

        def __init__(self, *, labels: dict[str, str] | None = None) -> None:
            self.labels = dict(labels or {})

    root = types.ModuleType("daytona")
    root.CreateSandboxFromImageParams = _FakeParams  # type: ignore[attr-defined]
    root.CreateSandboxFromSnapshotParams = _FakeParams  # type: ignore[attr-defined]
    root.ListSandboxesQuery = _FakeQuery  # type: ignore[attr-defined]

    common = types.ModuleType("daytona.common")
    sandbox_mod = types.ModuleType("daytona.common.sandbox")
    sandbox_mod.Resources = _FakeResources  # type: ignore[attr-defined]
    return {
        "daytona": root,
        "daytona.common": common,
        "daytona.common.sandbox": sandbox_mod,
    }


def _make_daytona_client() -> tuple[DaytonaClient, list[object]]:
    """Build a DaytonaClient backed by an in-memory fake SDK client."""
    live: list[types.SimpleNamespace] = []

    class _FakeSDKClient:

        def create(self, params: object, **kwargs: object) -> object:
            del kwargs
            sb = types.SimpleNamespace(
                id=f"dt-{len(live) + 1}",
                labels=dict(getattr(params, "labels", None) or {}),
                name=getattr(params, "name", None),
                state="started",
                created_at=None,
                process=mock.MagicMock(),
            )
            live.append(sb)
            return sb

        def list(self, query: object = None):
            wanted = getattr(query, "labels", None) or {}
            return iter(
                [
                    sb
                    for sb in live
                    if all(sb.labels.get(k) == v for k, v in wanted.items())
                ]
            )

    client = object.__new__(DaytonaClient)
    client._client = _FakeSDKClient()
    return client, live


def _make_modal_client() -> (
    tuple[ModalClient, mock.MagicMock, list[types.SimpleNamespace]]
):
    """Build a ModalClient backed by an in-memory fake SDK module."""
    live: list[types.SimpleNamespace] = []
    modal = mock.MagicMock()
    modal.App.lookup.return_value = mock.sentinel.app

    def _create(**kwargs: object) -> types.SimpleNamespace:
        tags = dict(kwargs.get("tags") or {})  # type: ignore[arg-type]
        sb = types.SimpleNamespace(
            object_id=f"md-{len(live) + 1}",
            name=kwargs.get("name"),
            _tags=tags,
            get_tags=lambda t=tags: dict(t),
        )
        live.append(sb)
        return sb

    def _list(*, tags: dict[str, str] | None = None, **kwargs: object):
        del kwargs
        wanted = tags or {}
        return iter(
            [
                sb
                for sb in live
                if all(sb._tags.get(k) == v for k, v in wanted.items())
            ]
        )

    modal.Sandbox.create.side_effect = _create
    modal.Sandbox.list.side_effect = _list

    client = object.__new__(ModalClient)
    client._modal = modal
    return client, modal, live


class NormalizeHelperTests(unittest.TestCase):
    """Tests for the shared deterministic normalization helper."""

    def test_already_valid_values_are_unchanged(self) -> None:
        for val in ("r1", "from-config", "my.tag_1", "a" * 63):
            self.assertEqual(
                normalize_provider_value(
                    val, max_length=63, require_alnum_edges=True
                ),
                val,
            )

    def test_empty_value_respects_allow_empty(self) -> None:
        self.assertEqual(
            normalize_provider_value("", max_length=63, allow_empty=True), ""
        )
        non_empty = normalize_provider_value(
            "", max_length=63, allow_empty=False
        )
        non_empty_again = normalize_provider_value(
            "", max_length=63, allow_empty=False
        )
        self.assertEqual(non_empty, non_empty_again)
        self.assertEqual(len(non_empty), 8)
        self.assertRegex(non_empty, r"^[0-9a-f]{8}$")

    def test_colliding_sanitized_values_stay_distinct(self) -> None:
        plain = normalize_provider_value("foo-bar", max_length=63)
        space = normalize_provider_value("foo bar", max_length=63)
        slash = normalize_provider_value("foo/bar", max_length=63)
        self.assertEqual(plain, "foo-bar")
        self.assertEqual(len({plain, space, slash}), 3)
        self.assertTrue(space.startswith("foo-bar-"))
        self.assertTrue(slash.startswith("foo-bar-"))

    def test_all_punctuation_or_unicode_produces_valid_hash(self) -> None:
        for raw in ("   ", "///", "café", "\ud800"):
            out = normalize_provider_value(
                raw, max_length=63, require_alnum_edges=True, allow_empty=False
            )
            self.assertRegex(out, ALNUM_EDGE_LABEL_VALUE_PATTERN)
            self.assertTrue(out)

    def test_lone_surrogates_are_deterministic_and_distinct(self) -> None:
        a = normalize_provider_value("\ud800", max_length=63)
        a_again = normalize_provider_value("\ud800", max_length=63)
        b = normalize_provider_value("\ud801", max_length=63)
        self.assertEqual(a, a_again)
        self.assertNotEqual(a, b)
        self.assertRegex(a, r"^[0-9a-f]{8}$")

    def test_normalization_is_idempotent(self) -> None:
        samples = [
            "simple",
            "a " * 120,
            "x" * 60 + "alpha-12345",
            "x" * 60 + "bravo-67890",
            "-leading-and-trailing-",
            "My Sandbox / Run #42",
        ]
        for raw in samples:
            once = normalize_provider_value(
                raw, max_length=63, require_alnum_edges=True
            )
            twice = normalize_provider_value(
                once, max_length=63, require_alnum_edges=True
            )
            self.assertEqual(once, twice)


class DaytonaPortableLabelsAndNamesTests(unittest.TestCase):
    """Daytona create/list_sandboxes normalization tests."""

    def test_long_label_with_spaces_creates_and_lists_by_raw_value(
        self,
    ) -> None:
        raw = " ".join(f"segment-{i}" for i in range(40))
        self.assertGreater(len(raw), 200)
        client, live = _make_daytona_client()

        with mock.patch.dict(sys.modules, _fake_daytona_modules()):
            client.create(
                SandboxConfig(backend="daytona", labels={"desc": raw})
            )
            stored = live[0].labels["desc"]  # type: ignore[attr-defined]
            self.assertLessEqual(len(stored), 63)
            self.assertRegex(stored, ALNUM_EDGE_LABEL_VALUE_PATTERN)
            self.assertIn(_CREATE_TOKEN_LABEL, live[0].labels)  # type: ignore[attr-defined]

            (found,) = client.list_sandboxes({"desc": raw})
            self.assertEqual(found.provider_resource_id, "dt-1")
            self.assertEqual(found.labels["desc"], stored)

    def test_two_values_sharing_60_char_prefix_produce_distinct_labels(
        self,
    ) -> None:
        prefix = "p" * 60
        raw_a = prefix + "-first-branch"
        raw_b = prefix + "-second-branch"
        client, live = _make_daytona_client()

        with mock.patch.dict(sys.modules, _fake_daytona_modules()):
            client.create(
                SandboxConfig(backend="daytona", labels={"run": raw_a})
            )
            client.create(
                SandboxConfig(backend="daytona", labels={"run": raw_b})
            )
            stored_a = live[0].labels["run"]  # type: ignore[attr-defined]
            stored_b = live[1].labels["run"]  # type: ignore[attr-defined]
            self.assertNotEqual(stored_a, stored_b)
            self.assertLessEqual(len(stored_a), 63)
            self.assertLessEqual(len(stored_b), 63)

            (found_a,) = client.list_sandboxes({"run": raw_a})
            (found_b,) = client.list_sandboxes({"run": raw_b})
            self.assertEqual(found_a.provider_resource_id, "dt-1")
            self.assertEqual(found_b.provider_resource_id, "dt-2")

    def test_already_valid_short_label_and_name_unchanged(self) -> None:
        with mock.patch.dict(sys.modules, _fake_daytona_modules()):
            params = _build_params(
                SandboxConfig(
                    backend="daytona",
                    labels={"env": "prod", "team": "core-1"},
                    name="worker-42",
                ),
                create_token="tok-1",
            )
        self.assertEqual(params.labels["env"], "prod")
        self.assertEqual(params.labels["team"], "core-1")
        self.assertEqual(params.name, "worker-42")

    def test_name_normalization_and_backend_options_override(self) -> None:
        raw_name = "My Eval Run / " + ("long-segment-" * 10)
        with mock.patch.dict(sys.modules, _fake_daytona_modules()):
            params = _build_params(
                SandboxConfig(backend="daytona", name=raw_name),
                create_token="tok-1",
            )
            overridden = _build_params(
                SandboxConfig(
                    backend="daytona",
                    name="ignored-name",
                    backend_options={"name": "explicit-override"},
                ),
                create_token="tok-2",
            )
            omitted = _build_params(
                SandboxConfig(backend="daytona"),
                create_token="tok-3",
            )

        self.assertLessEqual(len(params.name), 63)
        self.assertRegex(params.name, r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
        self.assertEqual(overridden.name, "explicit-override")
        self.assertNotIn("name", omitted._kwargs)


class ModalPortableLabelsAndNamesTests(unittest.TestCase):
    """Modal create/list_sandboxes normalization tests."""

    def test_long_label_with_spaces_creates_and_lists_by_raw_value(
        self,
    ) -> None:
        raw = " ".join(f"segment-{i}" for i in range(40))
        self.assertGreater(len(raw), 200)
        client, _, live = _make_modal_client()

        client.create(SandboxConfig(backend="modal", labels={"desc": raw}))
        stored = live[0]._tags["desc"]
        self.assertLessEqual(len(stored), 63)
        self.assertRegex(stored, MODAL_LABEL_VALUE_PATTERN)

        (found,) = client.list_sandboxes({"desc": raw})
        self.assertEqual(found.provider_resource_id, "md-1")
        self.assertEqual(found.labels["desc"], stored)

    def test_two_values_sharing_60_char_prefix_produce_distinct_tags(
        self,
    ) -> None:
        prefix = "p" * 60
        raw_a = prefix + "-first-branch"
        raw_b = prefix + "-second-branch"
        client, _, live = _make_modal_client()

        client.create(SandboxConfig(backend="modal", labels={"run": raw_a}))
        client.create(SandboxConfig(backend="modal", labels={"run": raw_b}))
        stored_a = live[0]._tags["run"]
        stored_b = live[1]._tags["run"]
        self.assertNotEqual(stored_a, stored_b)
        self.assertLessEqual(len(stored_a), 63)
        self.assertLessEqual(len(stored_b), 63)

        (found_a,) = client.list_sandboxes({"run": raw_a})
        (found_b,) = client.list_sandboxes({"run": raw_b})
        self.assertEqual(found_a.provider_resource_id, "md-1")
        self.assertEqual(found_b.provider_resource_id, "md-2")

    def test_modal_without_get_tags_uses_normalized_filter(self) -> None:
        raw = "has spaces " + "x" * 100
        old_sb = mock.MagicMock(spec=["object_id"], object_id="md-old")
        modal = mock.MagicMock()
        modal.Sandbox.list.return_value = iter([old_sb])
        client = object.__new__(ModalClient)
        client._modal = modal

        (found,) = client.list_sandboxes({"desc": raw})
        expected = normalize_provider_value(raw, max_length=63)
        modal.Sandbox.list.assert_called_once_with(tags={"desc": expected})
        self.assertFalse(found.labels_complete)
        self.assertEqual(found.labels, {"desc": expected})

    def test_already_valid_short_label_and_name_unchanged(self) -> None:
        client, modal, _ = _make_modal_client()
        client.create(
            SandboxConfig(
                backend="modal",
                labels={"env": "prod", "tag": "-edge_ok.1"},
                name="My.Sandbox_42",
            )
        )
        _, kwargs = modal.Sandbox.create.call_args
        self.assertEqual(kwargs["tags"], {"env": "prod", "tag": "-edge_ok.1"})
        self.assertEqual(kwargs["name"], "My.Sandbox_42")

    def test_name_normalization_and_backend_options_override(self) -> None:
        client, modal, _ = _make_modal_client()
        raw_name = "My Modal Sandbox / " + ("part-" * 20)
        client.create(SandboxConfig(backend="modal", name=raw_name))
        _, kwargs = modal.Sandbox.create.call_args
        self.assertLessEqual(len(kwargs["name"]), 63)
        self.assertRegex(kwargs["name"], r"^[A-Za-z0-9._-]+$")

        client.create(
            SandboxConfig(
                backend="modal",
                name="ignored",
                backend_options={"name": "override.name"},
            )
        )
        _, kwargs_override = modal.Sandbox.create.call_args
        self.assertEqual(kwargs_override["name"], "override.name")

    def test_old_modal_sdk_without_name_raises_feature_not_supported(
        self,
    ) -> None:
        modal = mock.MagicMock()

        def _legacy_create(*, app, timeout, cpu, memory):
            del app, timeout, cpu, memory
            raise AssertionError("should not be called")

        modal.Sandbox.create = _legacy_create
        client = object.__new__(ModalClient)
        client._modal = modal

        with self.assertRaises(FeatureNotSupportedError) as ctx:
            client.create(SandboxConfig(backend="modal", name="my-sandbox"))
        self.assertIn("name", str(ctx.exception))
        self.assertIn("1.1.1", str(ctx.exception))
        modal.App.lookup.assert_not_called()


class PublicApiAndCapabilitiesTests(unittest.TestCase):
    """Tests for name= threading, async listing, and BackendCapabilities."""

    def test_name_threaded_through_sync_and_async_clients(self) -> None:
        captured: list[SandboxConfig] = []

        class _StubClient:
            capabilities = DaytonaClient.capabilities

            def create(self, config: SandboxConfig) -> mock.MagicMock:
                captured.append(config)
                return mock.MagicMock()

        sync_client = object.__new__(SandboxClient)
        sync_client._backend_name = "daytona"
        sync_client._backend_client = _StubClient()
        with sync_client.create(name="sync-name"):
            pass

        with Sandbox(
            "daytona", name="direct-name", _backend_client=_StubClient()
        ):
            pass

        async def _run_async() -> None:
            async_client = AsyncSandboxClient("daytona")
            async_client._backend_client = _StubClient()
            async with await async_client.create(name="async-client-name"):
                pass

            with mock.patch.dict(
                "bespokelabs.sandbox.backends.BACKENDS",
                {"daytona": mock.Mock(return_value=_StubClient())},
            ):
                async with await AsyncSandbox.create(
                    "daytona", name="async-direct-name"
                ):
                    pass

        asyncio.run(_run_async())
        self.assertEqual(
            [cfg.name for cfg in captured],
            [
                "sync-name",
                "direct-name",
                "async-client-name",
                "async-direct-name",
            ],
        )

    def test_empty_or_whitespace_name_rejected(self) -> None:
        for bad in ("", "   ", 123):
            with self.subTest(name=bad):
                with self.assertRaises(SandboxConfigurationError):
                    Sandbox("local", name=bad)  # type: ignore[arg-type]

    def test_async_invalid_name_rejected_before_backend_client_init(
        self,
    ) -> None:
        async def _run() -> None:
            client = AsyncSandboxClient("daytona")
            with mock.patch.object(
                client,
                "_get_backend_client",
                new=mock.AsyncMock(
                    side_effect=AssertionError("must not init backend")
                ),
            ) as getter:
                for bad in ("", "   ", 123):
                    with self.assertRaises(SandboxConfigurationError):
                        await client.create(name=bad)  # type: ignore[arg-type]
                getter.assert_not_called()

            with mock.patch.object(
                AsyncSandboxClient,
                "_get_backend_client",
                new=mock.AsyncMock(
                    side_effect=AssertionError("must not init backend")
                ),
            ) as cls_getter:
                with self.assertRaises(SandboxConfigurationError):
                    await AsyncSandbox.create("daytona", name="   ")
                cls_getter.assert_not_called()

        asyncio.run(_run())

    def test_create_and_list_with_empty_label_value(self) -> None:
        modal_client, _, _ = _make_modal_client()
        modal_client.create(SandboxConfig(backend="modal", labels={"flag": ""}))

        sync_client = object.__new__(SandboxClient)
        sync_client._backend_name = "modal"
        sync_client._backend_client = modal_client
        (found_sync,) = sync_client.list_sandboxes({"flag": ""})
        self.assertEqual(found_sync.provider_resource_id, "md-1")
        self.assertEqual(found_sync.labels, {"flag": ""})

        async def _run() -> list[object]:
            async_client = AsyncSandboxClient("modal")
            async_client._backend_client = modal_client
            return await async_client.list_sandboxes({"flag": ""})

        (found_async,) = asyncio.run(_run())
        self.assertEqual(found_async.provider_resource_id, "md-1")  # type: ignore[attr-defined]

    def test_async_list_sandboxes_finds_normalized_label(self) -> None:
        raw = "async query with spaces " + "z" * 180
        modal_client, _, _ = _make_modal_client()
        modal_client.create(SandboxConfig(backend="modal", labels={"q": raw}))

        async def _run() -> list[object]:
            async_client = AsyncSandboxClient("modal")
            async_client._backend_client = modal_client
            return await async_client.list_sandboxes({"q": raw})

        (found,) = asyncio.run(_run())
        self.assertEqual(found.provider_resource_id, "md-1")  # type: ignore[attr-defined]

    def test_backend_capabilities_label_fields(self) -> None:
        self.assertEqual(ModalClient.capabilities.max_labels, 10)
        self.assertEqual(
            ModalClient.capabilities.label_value_pattern,
            MODAL_LABEL_VALUE_PATTERN,
        )
        self.assertIsNone(DaytonaClient.capabilities.max_labels)
        self.assertEqual(
            DaytonaClient.capabilities.label_value_pattern,
            ALNUM_EDGE_LABEL_VALUE_PATTERN,
        )
        self.assertEqual(
            KubernetesClient.capabilities.label_value_pattern,
            ALNUM_EDGE_LABEL_VALUE_PATTERN,
        )
        # Default BackendCapabilities and backends without label limits stay None.
        default_caps = BackendCapabilities()
        self.assertIsNone(default_caps.max_labels)
        self.assertIsNone(default_caps.label_value_pattern)
        self.assertIsNone(BACKENDS["local"].capabilities.max_labels)
        self.assertIsNone(BACKENDS["local"].capabilities.label_value_pattern)
        # Verify patterns against independent valid and invalid examples.
        assert ModalClient.capabilities.label_value_pattern is not None
        assert DaytonaClient.capabilities.label_value_pattern is not None
        modal_re = re.compile(ModalClient.capabilities.label_value_pattern)
        daytona_re = re.compile(DaytonaClient.capabilities.label_value_pattern)

        for valid in ("", "a", "ok-1.2_3", "-edge_ok.1", "a" * 63):
            self.assertIsNotNone(modal_re.fullmatch(valid), valid)
        for invalid in ("has space", "a/b", "a" * 64, "café", "\ud800"):
            self.assertIsNone(modal_re.fullmatch(invalid), invalid)

        for valid in ("", "a", "ok-1.2_3", "A_B.C-9", "a" * 63):
            self.assertIsNotNone(daytona_re.fullmatch(valid), valid)
        for invalid in (
            "-bad",
            "bad-",
            ".bad",
            "_bad",
            "has space",
            "a/b",
            "a" * 64,
            "café",
        ):
            self.assertIsNone(daytona_re.fullmatch(invalid), invalid)


if __name__ == "__main__":
    unittest.main()
