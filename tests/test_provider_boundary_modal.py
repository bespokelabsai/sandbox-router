"""Tests for Modal image lifecycle and bounded fresh-client control (PDK-472)."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import time
import types
import unittest
from datetime import datetime, timezone
from typing import Any
from unittest import mock

from bespokelabs.sandbox import (
    AsyncSandboxClient,
    ErrorOutcome,
    FeatureNotSupportedError,
    ImageBuildSpec,
    ImageInfo,
    ImagePullSecret,
    SandboxAuthenticationError,
    SandboxClient,
    SandboxConfigurationError,
    SandboxExecutionError,
    SandboxNotFoundError,
    SandboxPathNotFoundError,
    SandboxRateLimitError,
    SandboxResult,
    SandboxTimeoutError,
)
from bespokelabs.sandbox.protocols import (
    AsyncSandboxControl,
    SandboxControl,
    SandboxImageBackend,
)


class _AsyncMethod:
    """Mimics Modal's synchronicity dual sync / ``.aio`` method wrapper."""

    def __init__(self, async_fn: Any) -> None:
        self._async_fn = async_fn
        self.aio = async_fn

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        return self._async_fn(*args, **kwargs)


class _FakeImageRecipe:
    """Tracks chained Modal image builder calls and build/publish actions."""

    def __init__(
        self,
        source: str,
        ref: str,
        *,
        secret: Any = None,
        setup_dockerfile_commands: list[str] | None = None,
        environment_name: str | None = None,
        object_id: str = "im-built-001",
        supports_publish: bool = True,
    ) -> None:
        self.source = source
        self.ref = ref
        self.secret = secret
        self.setup_dockerfile_commands = setup_dockerfile_commands
        self.environment_name = environment_name
        self.object_id = object_id
        self.steps: list[tuple[Any, ...]] = []
        self.built_with: list[Any] = []
        self.published_names: list[str] = []
        if supports_publish:
            self.publish = self._publish  # type: ignore[method-assign]

    def env(self, mapping: dict[str, str]) -> _FakeImageRecipe:
        self.steps.append(("env", dict(mapping)))
        return self

    def add_local_file(
        self, local_path: str, remote_path: str, *, copy: bool = False
    ) -> _FakeImageRecipe:
        self.steps.append(("add_local_file", local_path, remote_path, copy))
        return self

    def add_local_dir(
        self,
        local_dir: str,
        remote_dir: str,
        *,
        copy: bool = False,
        ignore: Any = None,
    ) -> _FakeImageRecipe:
        self.steps.append(
            ("add_local_dir", local_dir, remote_dir, copy, ignore)
        )
        return self

    def run_commands(self, *commands: str) -> _FakeImageRecipe:
        self.steps.append(("run_commands", commands))
        return self

    def build(self, app: Any) -> _FakeImageRecipe:
        self.built_with.append(app)
        return self

    def _publish(self, name: str) -> None:
        self.published_names.append(name)


class _FakeControlSandbox:
    """Fake async Modal sandbox handle for bounded control tests."""

    def __init__(self, sandbox_id: str, state: dict[str, Any]) -> None:
        self.object_id = sandbox_id
        self._state = state
        self.open = _AsyncMethod(self._open)
        self.ls = _AsyncMethod(self._ls)
        self.exec = _AsyncMethod(self._exec)
        self.terminate = _AsyncMethod(self._terminate)
        self.poll = _AsyncMethod(self._poll)
        if state.get("has_get_task_id", True):
            self._get_task_id = _AsyncMethod(self._get_task_id_impl)

    async def _open(self, path: str, mode: str) -> Any:
        delay = self._state.get("open_delay", 0.0)
        if delay:
            await asyncio.sleep(delay)
        if "open_error" in self._state:
            raise self._state["open_error"]
        files: dict[str, bytes] = self._state.setdefault("files", {})
        closed_handles: list[str] = self._state.setdefault("closed_handles", [])
        state = self._state

        class _Handle:

            def __init__(self) -> None:
                self.read = _AsyncMethod(self._read)
                self.write = _AsyncMethod(self._write)
                self.close = _AsyncMethod(self._close)

            async def _read(self) -> bytes:
                read_delay = state.get("read_delay", 0.0)
                if read_delay:
                    await asyncio.sleep(read_delay)
                return files.get(path, b"")

            async def _write(self, data: bytes) -> None:
                files[path] = data

            async def _close(self) -> None:
                close_delay = state.get("handle_close_delay", 0.0)
                if close_delay:
                    await asyncio.sleep(close_delay)
                closed_handles.append(path)

        return _Handle()

    async def _ls(self, path: str) -> list[str]:
        if "ls_error" in self._state:
            raise self._state["ls_error"]
        return list(self._state.get("ls_entries", ["a.txt", "b.py"]))

    async def _exec(self, *cmd_parts: str) -> Any:
        self._state.setdefault("exec_calls", []).append(cmd_parts)
        delay = self._state.get("exec_delay", 0.0)
        if delay:
            await asyncio.sleep(delay)
        if "exec_error" in self._state:
            raise self._state["exec_error"]
        state = self._state

        class _Stream:

            def __init__(self, key: str, value: str) -> None:
                self._key = key
                self._value = value
                self.read = _AsyncMethod(self._read)

            async def _read(self) -> str:
                state.setdefault("streams_read", []).append(self._key)
                if state.get("hang_on_stream_read"):
                    await asyncio.sleep(30.0)
                return self._value

        class _Proc:

            def __init__(self) -> None:
                self.stdout = _Stream(
                    "stdout", state.get("exec_stdout", "ok\n")
                )
                self.stderr = _Stream("stderr", state.get("exec_stderr", ""))
                self.returncode = state.get("exec_returncode", 0)
                self.wait = _AsyncMethod(self._wait)

            async def _wait(self) -> int:
                state.setdefault("wait_calls", []).append(cmd_parts)
                if state.get("hang_on_wait"):
                    await asyncio.sleep(30.0)
                return self.returncode

        return _Proc()

    async def _terminate(self, *, wait: bool = False) -> None:
        self._state.setdefault("terminate_calls", []).append({"wait": wait})
        delay = self._state.get("terminate_delay", 0.0)
        if delay:
            await asyncio.sleep(delay)
        if "terminate_error" in self._state:
            raise self._state["terminate_error"]

    async def _poll(self) -> int | None:
        if "poll_error" in self._state:
            raise self._state["poll_error"]
        return self._state.get("poll_result", None)

    async def _get_task_id_impl(self) -> str | None:
        delay = self._state.get("task_id_delay", 0.0)
        if delay:
            await asyncio.sleep(delay)
        return self._state.get("task_id", "ta-12345")


def _install_fake_modal(
    *,
    supports_from_name: bool = True,
    supports_from_gcp: bool = True,
    supports_publish: bool = True,
    direct_client_ctor: bool = True,
    control_state: dict[str, Any] | None = None,
) -> tuple[dict[str, types.ModuleType], dict[str, Any]]:
    """Install fake ``modal`` and ``modal_proto`` modules for offline tests."""
    state: dict[str, Any] = {
        "created_clients": [],
        "on_shutdown": [],
        "app_lookups": [],
        "sandbox_creates": [],
        "sandbox_from_ids": [],
        "secret_from_names": [],
        "secret_from_dicts": [],
        "images": [],
        "enable_output_entered": 0,
        "control": control_state if control_state is not None else {},
    }

    class _FakeModalClient:

        def __init__(
            self,
            server_url: str,
            client_type: int,
            credentials: tuple[str, str],
        ) -> None:
            if not direct_client_ctor:
                raise TypeError("direct constructor disabled")
            self.server_url = server_url
            self.client_type = client_type
            self.credentials = credentials
            self.opened = False
            self.closed = False
            self.via_from_credentials = False
            self._open = _AsyncMethod(self._open_impl)
            self.close = _AsyncMethod(self._close_impl)
            state["created_clients"].append(self)

        async def _open_impl(self) -> None:
            self.opened = True

        async def _close_impl(self) -> None:
            self.closed = True

        @classmethod
        def from_credentials(
            cls,
            *,
            token_id: str,
            token_secret: str,
            server_url: str | None = None,
        ) -> _FakeModalClient:
            # Simulate modal < 1.6.4 global on_shutdown registration leak.
            inst = object.__new__(cls)
            inst.server_url = server_url or "https://api.modal.com"
            inst.client_type = 1
            inst.credentials = (token_id, token_secret)
            inst.opened = True
            inst.closed = False
            inst.via_from_credentials = True
            inst._open = _AsyncMethod(inst._open_impl)
            inst.close = _AsyncMethod(inst._close_impl)
            state["on_shutdown"].append(inst)
            state["created_clients"].append(inst)
            return inst

        def __exit__(self, *args: object) -> None:
            self.closed = True

    class _FakeSecret:

        @staticmethod
        def from_name(
            name: str,
            *,
            required_keys: list[str] | None = None,
            environment_name: str | None = None,
        ) -> Any:
            rec = {
                "kind": "from_name",
                "name": name,
                "required_keys": required_keys,
                "environment_name": environment_name,
            }
            state["secret_from_names"].append(rec)
            return rec

        @staticmethod
        def from_dict(values: dict[str, str]) -> Any:
            rec = {"kind": "from_dict", "values": dict(values)}
            state["secret_from_dicts"].append(rec)
            return rec

    class _FakeFilePatternMatcher:

        @staticmethod
        def from_file(path: str) -> Any:
            return ("ignore_file", path)

    class _FakeImage:

        @staticmethod
        def from_registry(
            tag: str,
            *,
            secret: Any = None,
            setup_dockerfile_commands: list[str] | None = None,
        ) -> _FakeImageRecipe:
            img = _FakeImageRecipe(
                "registry",
                tag,
                secret=secret,
                setup_dockerfile_commands=setup_dockerfile_commands,
                supports_publish=supports_publish,
            )
            state["images"].append(img)
            return img

        @staticmethod
        def from_id(image_id: str, *, client: Any = None) -> _FakeImageRecipe:
            img = _FakeImageRecipe(
                "id",
                image_id,
                object_id=image_id,
                supports_publish=supports_publish,
            )
            state["images"].append(img)
            return img

        @staticmethod
        def from_dockerfile(
            path: str, *, context_dir: str | None = None
        ) -> _FakeImageRecipe:
            img = _FakeImageRecipe(
                "dockerfile",
                path,
                supports_publish=supports_publish,
            )
            state["images"].append(img)
            return img

    if supports_from_name:

        def _from_name(
            name: str, *, environment_name: str | None = None
        ) -> _FakeImageRecipe:
            img = _FakeImageRecipe(
                "from_name",
                name,
                environment_name=environment_name,
                supports_publish=supports_publish,
            )
            state["images"].append(img)
            return img

        _FakeImage.from_name = staticmethod(_from_name)  # type: ignore[attr-defined]

    if supports_from_gcp:

        def _from_gcp(
            tag: str,
            *,
            secret: Any = None,
            setup_dockerfile_commands: list[str] | None = None,
        ) -> _FakeImageRecipe:
            img = _FakeImageRecipe(
                "gcp_artifact_registry",
                tag,
                secret=secret,
                setup_dockerfile_commands=setup_dockerfile_commands,
                supports_publish=supports_publish,
            )
            state["images"].append(img)
            return img

        _FakeImage.from_gcp_artifact_registry = staticmethod(_from_gcp)  # type: ignore[attr-defined]

    class _FakeApp:

        @staticmethod
        def lookup(
            name: str,
            *,
            create_if_missing: bool = False,
            client: Any = None,
            environment_name: str | None = None,
        ) -> Any:
            app = types.SimpleNamespace(
                name=name,
                create_if_missing=create_if_missing,
                client=client,
                environment_name=environment_name,
            )
            state["app_lookups"].append(app)
            return app

    class _FakeSandbox:

        @staticmethod
        def create(**kwargs: Any) -> Any:
            state["sandbox_creates"].append(kwargs)
            return types.SimpleNamespace(
                object_id="sb-modal-001", kwargs=kwargs
            )

        @staticmethod
        async def _from_id_aio(
            sandbox_id: str, *, client: Any = None
        ) -> _FakeControlSandbox:
            state["sandbox_from_ids"].append((sandbox_id, client))
            if "from_id_error" in state["control"]:
                raise state["control"]["from_id_error"]
            return _FakeControlSandbox(sandbox_id, state["control"])

    _FakeSandbox.from_id = _AsyncMethod(_FakeSandbox._from_id_aio)  # type: ignore[attr-defined]

    class _EnableOutputCtx:

        def __enter__(self) -> None:
            state["enable_output_entered"] += 1

        def __exit__(self, *args: object) -> None:
            pass

    modal_mod = types.ModuleType("modal")
    modal_mod.Client = _FakeModalClient  # type: ignore[attr-defined]
    modal_mod.Secret = _FakeSecret  # type: ignore[attr-defined]
    modal_mod.Image = _FakeImage  # type: ignore[attr-defined]
    modal_mod.App = _FakeApp  # type: ignore[attr-defined]
    modal_mod.Sandbox = _FakeSandbox  # type: ignore[attr-defined]
    modal_mod.FilePatternMatcher = _FakeFilePatternMatcher  # type: ignore[attr-defined]
    modal_mod.enable_output = lambda: _EnableOutputCtx()  # type: ignore[attr-defined]
    modal_mod.config = types.SimpleNamespace(  # type: ignore[attr-defined]
        config={
            "token_id": "cfg-id-default",
            "token_secret": "cfg-val-default",
            "server_url": "https://cfg.modal.test",
        }
    )

    utils_mod = types.ModuleType("modal._utils")
    async_utils_mod = types.ModuleType("modal._utils.async_utils")
    async_utils_mod.on_shutdown = state["on_shutdown"]  # type: ignore[attr-defined]

    proto_mod = types.ModuleType("modal_proto")
    api_pb2_mod = types.ModuleType("modal_proto.api_pb2")
    api_pb2_mod.CLIENT_TYPE_CLIENT = 1  # type: ignore[attr-defined]

    modules = {
        "modal": modal_mod,
        "modal._utils": utils_mod,
        "modal._utils.async_utils": async_utils_mod,
        "modal_proto": proto_mod,
        "modal_proto.api_pb2": api_pb2_mod,
    }
    return modules, state


class ImageTypeValidationTests(unittest.TestCase):

    def test_image_pull_secret_named_and_inline_validation(self) -> None:
        named = ImagePullSecret(
            name="gcp-ar-secret", required_keys=("SERVICE_ACCOUNT_JSON",)
        )
        self.assertEqual(named.name, "gcp-ar-secret")
        self.assertEqual(named.required_keys, ("SERVICE_ACCOUNT_JSON",))
        self.assertIsNone(named.values)

        inline = ImagePullSecret(values={"USERNAME": "bot", "TOKEN": "val"})
        self.assertIsNone(inline.name)
        self.assertEqual(
            dict(inline.values or {}), {"USERNAME": "bot", "TOKEN": "val"}
        )
        # Inline credentials must not leak into repr().
        self.assertNotIn("bot", repr(inline))
        self.assertNotIn("val", repr(inline))
        self.assertNotIn("TOKEN", repr(inline))

        # Neither provided
        with self.assertRaises(SandboxConfigurationError):
            ImagePullSecret()
        # Both provided
        with self.assertRaises(SandboxConfigurationError):
            ImagePullSecret(name="s", values={"K": "V"})
        # Blank name
        with self.assertRaises(SandboxConfigurationError):
            ImagePullSecret(name="   ")
        # Empty values
        with self.assertRaises(SandboxConfigurationError):
            ImagePullSecret(values={})
        # Non-string value
        with self.assertRaises(SandboxConfigurationError):
            ImagePullSecret(values={"K": 123})  # type: ignore[dict-item]

    def test_image_build_spec_validation_and_normalization(self) -> None:
        spec = ImageBuildSpec(
            base_image="python:3.12-slim",
            registry_type="gcp_artifact_registry",
            pull_secret=ImagePullSecret(name="ar-creds"),
            setup_dockerfile_commands=("RUN apt-get update",),
            env={"PYTHONUNBUFFERED": "1"},
            local_files=(("./a.py", "/app/a.py"),),
            local_dirs=(("./src", "/app/src", ".dockerignore"),),
            run_commands=("pip install httpx",),
            app_name="img-builder",
            enable_output=True,
        )
        self.assertEqual(spec.base_image, "python:3.12-slim")
        self.assertEqual(
            spec.local_dirs, (("./src", "/app/src", ".dockerignore"),)
        )

        with self.assertRaises(SandboxConfigurationError):
            ImageBuildSpec(base_image="  ")
        with self.assertRaises(SandboxConfigurationError):
            ImageBuildSpec(base_image="python:3.12", registry_type="ecr")  # type: ignore[arg-type]
        with self.assertRaises(SandboxConfigurationError):
            ImageBuildSpec(base_image="python:3.12", pull_secret="bad")  # type: ignore[arg-type]
        with self.assertRaises(SandboxConfigurationError):
            ImageBuildSpec(base_image="python:3.12", local_files=(("", "/x"),))
        with self.assertRaises(SandboxConfigurationError):
            ImageBuildSpec(base_image="python:3.12", app_name="")


class ModalCreateImageResolutionTests(unittest.TestCase):

    def test_create_with_image_name(self) -> None:
        modules, state = _install_fake_modal()
        with mock.patch.dict(sys.modules, modules):
            with SandboxClient(
                "modal", backend_config={"environment": "staging"}
            ) as client:
                with client.create(
                    backend_options={"image_name": "my-worker:v1.0.0"}
                ):
                    pass
        self.assertEqual(len(state["sandbox_creates"]), 1)
        kwargs = state["sandbox_creates"][0]
        self.assertNotIn("image_name", kwargs)
        img = kwargs["image"]
        self.assertEqual(img.source, "from_name")
        self.assertEqual(img.ref, "my-worker:v1.0.0")
        self.assertEqual(img.environment_name, "staging")

    def test_create_with_image_name_unsupported_sdk(self) -> None:
        modules, _ = _install_fake_modal(supports_from_name=False)
        with mock.patch.dict(sys.modules, modules):
            with SandboxClient("modal") as client:
                with self.assertRaises(FeatureNotSupportedError):
                    client.create(backend_options={"image_name": "worker:v1"})

    def test_create_with_gcp_artifact_registry_and_pull_secret(self) -> None:
        modules, state = _install_fake_modal()
        secret = ImagePullSecret(
            name="gcp-ar-creds", required_keys=("SERVICE_ACCOUNT_JSON",)
        )
        with mock.patch.dict(sys.modules, modules):
            with SandboxClient("modal") as client:
                with client.create(
                    backend_options={
                        "gcp_artifact_registry": "us-docker.pkg.dev/p/r/img:v1",
                        "image_pull_secret": secret,
                    }
                ):
                    pass
        kwargs = state["sandbox_creates"][0]
        self.assertNotIn("gcp_artifact_registry", kwargs)
        self.assertNotIn("image_pull_secret", kwargs)
        img = kwargs["image"]
        self.assertEqual(img.source, "gcp_artifact_registry")
        self.assertEqual(img.ref, "us-docker.pkg.dev/p/r/img:v1")
        self.assertEqual(img.secret["kind"], "from_name")
        self.assertEqual(img.secret["name"], "gcp-ar-creds")
        self.assertEqual(img.secret["required_keys"], ["SERVICE_ACCOUNT_JSON"])

    def test_create_with_image_and_registry_type_gcp_inline_secret(
        self,
    ) -> None:
        modules, state = _install_fake_modal()
        with mock.patch.dict(sys.modules, modules):
            with SandboxClient("modal") as client:
                with client.create(
                    image="us-docker.pkg.dev/p/r/img:v2",
                    backend_options={
                        "image_registry_type": "gcp_artifact_registry",
                        "image_pull_secret": {
                            "values": {"SERVICE_ACCOUNT_JSON": "{}"}
                        },
                    },
                ):
                    pass
        kwargs = state["sandbox_creates"][0]
        img = kwargs["image"]
        self.assertEqual(img.source, "gcp_artifact_registry")
        self.assertEqual(img.ref, "us-docker.pkg.dev/p/r/img:v2")
        self.assertEqual(img.secret["kind"], "from_dict")
        self.assertEqual(img.secret["values"], {"SERVICE_ACCOUNT_JSON": "{}"})

    def test_create_with_standard_image_and_pull_secret(self) -> None:
        modules, state = _install_fake_modal()
        with mock.patch.dict(sys.modules, modules):
            with SandboxClient("modal") as client:
                with client.create(
                    image="ghcr.io/org/private:latest",
                    backend_options={
                        "image_pull_secret": ImagePullSecret(name="ghcr-creds")
                    },
                ):
                    pass
        img = state["sandbox_creates"][0]["image"]
        self.assertEqual(img.source, "registry")
        self.assertEqual(img.ref, "ghcr.io/org/private:latest")
        self.assertEqual(img.secret["name"], "ghcr-creds")

    def test_create_rejects_mutually_exclusive_image_sources(self) -> None:
        modules, _ = _install_fake_modal()
        with mock.patch.dict(sys.modules, modules):
            with SandboxClient("modal") as client:
                with self.assertRaises(SandboxConfigurationError):
                    client.create(
                        image="python:3.12-slim",
                        backend_options={"image_name": "worker:v1"},
                    )
                with self.assertRaises(SandboxConfigurationError):
                    client.create(
                        snapshot_id="im-snap-1",
                        backend_options={
                            "gcp_artifact_registry": "us-docker.pkg.dev/p/r/i:1"
                        },
                    )
                with self.assertRaises(SandboxConfigurationError):
                    client.create(
                        backend_options={
                            "image_name": "worker:v1",
                            "image_pull_secret": ImagePullSecret(name="s"),
                        }
                    )


class ModalImageLifecycleTests(unittest.TestCase):

    def test_modal_client_satisfies_image_protocol(self) -> None:
        modules, _ = _install_fake_modal()
        with mock.patch.dict(sys.modules, modules):
            with SandboxClient("modal") as client:
                self.assertIsInstance(
                    client._backend_client, SandboxImageBackend
                )

    def test_build_and_publish_image_sync_and_async(self) -> None:
        modules, state = _install_fake_modal()
        spec = ImageBuildSpec(
            base_image="us-docker.pkg.dev/proj/repo/base:v1",
            registry_type="gcp_artifact_registry",
            pull_secret=ImagePullSecret(
                name="gcp-ar", required_keys=("SERVICE_ACCOUNT_JSON",)
            ),
            setup_dockerfile_commands=("RUN apt-get update",),
            env={"APP_ENV": "prod"},
            local_files=(("local.py", "/app/local.py"),),
            local_dirs=(("src", "/app/src", ".modalignore"),),
            run_commands=("pip install httpx", "echo done"),
            app_name="builder-app",
            enable_output=True,
        )
        with mock.patch.dict(sys.modules, modules):
            with SandboxClient("modal") as client:
                built = client.build_image(spec)
                self.assertIsInstance(built, ImageInfo)
                self.assertEqual(built.image_id, "im-built-001")
                self.assertEqual(built.backend, "modal")
                self.assertIsNone(built.name)
                self.assertEqual(state["enable_output_entered"], 1)

                img = state["images"][0]
                self.assertEqual(img.source, "gcp_artifact_registry")
                self.assertEqual(
                    img.setup_dockerfile_commands, ["RUN apt-get update"]
                )
                self.assertEqual(
                    img.steps,
                    [
                        ("env", {"APP_ENV": "prod"}),
                        ("add_local_file", "local.py", "/app/local.py", True),
                        (
                            "add_local_dir",
                            "src",
                            "/app/src",
                            True,
                            ("ignore_file", ".modalignore"),
                        ),
                        ("run_commands", ("pip install httpx", "echo done")),
                    ],
                )

                pub_from_spec = client.publish_image(spec, "my-worker:v1.0.0")
                self.assertEqual(pub_from_spec.image_id, "im-built-001")
                self.assertEqual(pub_from_spec.name, "my-worker:v1.0.0")
                self.assertEqual(
                    state["images"][-1].published_names, ["my-worker:v1.0.0"]
                )

                pub_from_id = client.publish_image(
                    "im-existing-999", "my-worker:v2.0.0"
                )
                self.assertEqual(pub_from_id.image_id, "im-existing-999")
                self.assertEqual(pub_from_id.name, "my-worker:v2.0.0")

            async def _run_async() -> tuple[ImageInfo, ImageInfo]:
                async with AsyncSandboxClient("modal") as aclient:
                    b = await aclient.build_image(spec)
                    p = await aclient.publish_image(
                        "im-existing-777", "my-worker:v3.0.0"
                    )
                    return b, p

            b_async, p_async = asyncio.run(_run_async())
            self.assertEqual(b_async.image_id, "im-built-001")
            self.assertEqual(p_async.image_id, "im-existing-777")
            self.assertEqual(p_async.name, "my-worker:v3.0.0")

    def test_publish_image_unsupported_sdk_raises(self) -> None:
        modules, _ = _install_fake_modal(supports_publish=False)
        with mock.patch.dict(sys.modules, modules):
            with SandboxClient("modal") as client:
                with self.assertRaises(FeatureNotSupportedError):
                    client.publish_image("im-123", "worker:v1")

    def test_list_images_cli_parsing_env_credentials_and_errors(self) -> None:
        modules, _ = _install_fake_modal()
        cli_rows = [
            {
                "image_id": "im-1",
                "tag": "my-worker:v1.0.0",
                "created_at": "2026-12-01T10:00:00Z",
                "updated_at": "2026-12-02T12:30:00+00:00",
                "size_bytes": 12345,
            }
        ]
        captured_calls: list[tuple[list[str], dict[str, str]]] = []

        def _fake_run(
            cmd: list[str], **kwargs: Any
        ) -> subprocess.CompletedProcess[str]:
            captured_calls.append((list(cmd), dict(kwargs["env"])))
            return subprocess.CompletedProcess(
                cmd, 0, stdout=json.dumps(cli_rows), stderr=""
            )

        env_before = dict(os.environ)
        with mock.patch.dict(sys.modules, modules):
            with mock.patch(
                "bespokelabs.sandbox.backends.modal.subprocess.run",
                side_effect=_fake_run,
            ):
                with SandboxClient(
                    "modal",
                    backend_config={
                        "token_id": "tok-id-alpha",
                        "token_secret": "tok-val-alpha",
                        "environment": "prod-env",
                    },
                ) as client:
                    images = client.list_images(prefix="my-worker:")
                    self.assertEqual(len(images), 1)
                    self.assertEqual(images[0].image_id, "im-1")
                    self.assertEqual(images[0].name, "my-worker:v1.0.0")
                    self.assertEqual(
                        images[0].created_at,
                        datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc),
                    )
                    self.assertEqual(
                        images[0].updated_at,
                        datetime(2026, 12, 2, 12, 30, tzinfo=timezone.utc),
                    )
                    self.assertEqual(images[0].details, {"size_bytes": 12345})

                    # Async list_images
                    async def _list_async() -> list[ImageInfo]:
                        async with AsyncSandboxClient("modal") as aclient:
                            return await aclient.list_images(
                                prefix="my-worker:"
                            )

                    async_images = asyncio.run(_list_async())
                    self.assertEqual(len(async_images), 1)

        cmd, sub_env = captured_calls[0]
        self.assertEqual(
            cmd,
            [
                "modal",
                "image",
                "names",
                "list",
                "--json",
                "--prefix",
                "my-worker:",
            ],
        )
        self.assertEqual(sub_env["MODAL_TOKEN_ID"], "tok-id-alpha")
        self.assertEqual(sub_env["MODAL_TOKEN_SECRET"], "tok-val-alpha")
        self.assertEqual(sub_env["MODAL_ENVIRONMENT"], "prod-env")
        # Process environment was never mutated.
        self.assertEqual(
            os.environ.get("MODAL_TOKEN_ID"), env_before.get("MODAL_TOKEN_ID")
        )
        self.assertEqual(
            os.environ.get("MODAL_TOKEN_SECRET"),
            env_before.get("MODAL_TOKEN_SECRET"),
        )

        # CLI auth failure -> SandboxAuthenticationError
        with mock.patch.dict(sys.modules, modules):
            with mock.patch(
                "bespokelabs.sandbox.backends.modal.subprocess.run",
                return_value=subprocess.CompletedProcess(
                    ["modal"],
                    1,
                    stdout="",
                    stderr="Error: Token missing or unauthorized",
                ),
            ):
                with SandboxClient("modal") as client:
                    with self.assertRaises(SandboxAuthenticationError):
                        client.list_images()

        # CLI generic failure -> SandboxExecutionError
        with mock.patch.dict(sys.modules, modules):
            with mock.patch(
                "bespokelabs.sandbox.backends.modal.subprocess.run",
                return_value=subprocess.CompletedProcess(
                    ["modal"], 2, stdout="", stderr="unexpected cli failure"
                ),
            ):
                with SandboxClient("modal") as client:
                    with self.assertRaises(SandboxExecutionError):
                        client.list_images()

    def test_unsupported_backend_raises_feature_not_supported(self) -> None:
        client = SandboxClient("local")
        spec = ImageBuildSpec(base_image="python:3.12-slim")
        with self.assertRaises(FeatureNotSupportedError):
            client.build_image(spec)
        with self.assertRaises(FeatureNotSupportedError):
            client.publish_image(spec, "x:v1")
        with self.assertRaises(FeatureNotSupportedError):
            client.list_images()
        with self.assertRaises(FeatureNotSupportedError):
            client.control()

        async def _check_async() -> None:
            aclient = AsyncSandboxClient("local")
            with self.assertRaises(FeatureNotSupportedError):
                await aclient.build_image(spec)
            with self.assertRaises(FeatureNotSupportedError):
                await aclient.publish_image(spec, "x:v1")
            with self.assertRaises(FeatureNotSupportedError):
                await aclient.list_images()
            with self.assertRaises(FeatureNotSupportedError):
                await aclient.control()

        asyncio.run(_check_async())


class ModalBoundedControlTests(unittest.TestCase):

    def test_async_and_sync_control_operations_and_protocols(self) -> None:
        control_state: dict[str, Any] = {
            "files": {"/tmp/hello.txt": b"hello"},
            "ls_entries": ["one.txt", "two.py"],
            "exec_stdout": "output-line\n",
            "exec_stderr": "warn-line\n",
            "exec_returncode": 0,
            "poll_result": None,
            "task_id": "ta-running-1",
        }
        modules, state = _install_fake_modal(control_state=control_state)

        async def _run() -> None:
            async with AsyncSandboxClient(
                "modal",
                backend_config={
                    "token_id": "ctrl-id-1",
                    "token_secret": "ctrl-val-1",
                    "server_url": "https://explicit.modal.test",
                },
            ) as aclient:
                ctrl = await aclient.control()
                self.assertIsInstance(ctrl, AsyncSandboxControl)

                data = await ctrl.read_file("sb-1", "/tmp/hello.txt")
                self.assertEqual(data, b"hello")
                self.assertEqual(
                    control_state["closed_handles"], ["/tmp/hello.txt"]
                )

                await ctrl.write_file("sb-1", "/tmp/out.bin", b"\x00\x01")
                self.assertEqual(
                    control_state["files"]["/tmp/out.bin"], b"\x00\x01"
                )
                self.assertEqual(
                    control_state["closed_handles"],
                    ["/tmp/hello.txt", "/tmp/out.bin"],
                )

                entries = await ctrl.list_files("sb-1", "/tmp")
                self.assertEqual(entries, ["one.txt", "two.py"])

                res = await ctrl.execute_command(
                    "sb-1", "echo hi", capture_output=True
                )
                self.assertEqual(
                    res,
                    SandboxResult(
                        stdout="output-line\n",
                        stderr="warn-line\n",
                        exit_code=0,
                    ),
                )
                self.assertEqual(
                    control_state["streams_read"], ["stdout", "stderr"]
                )

                # capture_output=False, wait=True awaits proc.wait() for real
                # exit code without reading stdout/stderr.
                control_state["streams_read"].clear()
                control_state["hang_on_stream_read"] = True
                control_state["exec_returncode"] = 7
                wrapper_res = await ctrl.execute_command(
                    "sb-1",
                    "daemon &",
                    timeout=1.0,
                    capture_output=False,
                    wait=True,
                )
                self.assertEqual(
                    wrapper_res,
                    SandboxResult(stdout="", stderr="", exit_code=7),
                )
                self.assertEqual(control_state["streams_read"], [])

                # wait=False launches the process and returns immediately
                # without awaiting proc.wait() or reading stdout/stderr.
                control_state["wait_calls"].clear()
                control_state["hang_on_wait"] = True
                bg_res = await ctrl.execute_command(
                    "sb-1",
                    "python",
                    args=["-m", "http.server"],
                    timeout=0.5,
                    capture_output=False,
                    wait=False,
                )
                self.assertEqual(
                    bg_res, SandboxResult(stdout="", stderr="", exit_code=0)
                )
                self.assertEqual(control_state["streams_read"], [])
                self.assertEqual(control_state["wait_calls"], [])
                control_state["hang_on_stream_read"] = False
                control_state["hang_on_wait"] = False
                control_state["exec_returncode"] = 0

                self.assertIsNone(await ctrl.poll("sb-1"))
                self.assertTrue(await ctrl.is_scheduled("sb-1"))

                await ctrl.terminate("sb-1", wait=False)
                self.assertEqual(
                    control_state["terminate_calls"], [{"wait": False}]
                )

                # Also test sync ModalControl called from INSIDE a running loop!
                with SandboxClient(
                    "modal",
                    backend_config={
                        "token_id": "ctrl-id-1",
                        "token_secret": "ctrl-val-1",
                        "server_url": "https://explicit.modal.test",
                    },
                ) as sclient:
                    sctrl = sclient.control()
                    self.assertIsInstance(sctrl, SandboxControl)
                    self.assertEqual(
                        sctrl.read_file("sb-1", "/tmp/hello.txt"), b"hello"
                    )

        env_before = dict(os.environ)
        with mock.patch.dict(sys.modules, modules):
            asyncio.run(_run())

        # Every control call opened and closed a fresh client with explicit creds,
        # and each Sandbox.from_id attachment received its corresponding client.
        self.assertGreaterEqual(len(state["created_clients"]), 10)
        self.assertEqual(
            len(state["sandbox_from_ids"]), len(state["created_clients"])
        )
        for (_, attached_client), created_client in zip(
            state["sandbox_from_ids"], state["created_clients"], strict=True
        ):
            self.assertIs(attached_client, created_client)
        for c in state["created_clients"]:
            self.assertTrue(c.opened)
            self.assertTrue(c.closed)
            self.assertFalse(c.via_from_credentials)
            self.assertEqual(c.credentials, ("ctrl-id-1", "ctrl-val-1"))
            self.assertEqual(c.server_url, "https://explicit.modal.test")
        # Memory-leak regression: ZERO entries added to on_shutdown!
        self.assertEqual(state["on_shutdown"], [])
        self.assertEqual(os.environ, env_before)

    def test_stalling_file_handle_close_still_respects_timeout(self) -> None:
        control_state: dict[str, Any] = {
            "files": {"/tmp/slow.txt": b"data"},
            "read_delay": 10.0,
            "handle_close_delay": 10.0,
        }
        modules, state = _install_fake_modal(control_state=control_state)

        async def _run() -> float:
            async with AsyncSandboxClient("modal") as aclient:
                ctrl = await aclient.control()
                start = time.monotonic()
                with self.assertRaises(SandboxTimeoutError) as ctx:
                    await ctrl.read_file("sb-1", "/tmp/slow.txt", timeout=0.05)
                elapsed = time.monotonic() - start
                self.assertEqual(ctx.exception.outcome, ErrorOutcome.UNKNOWN)
                self.assertEqual(ctx.exception.op, "read_file")
                return elapsed

        with mock.patch.dict(sys.modules, modules):
            elapsed = asyncio.run(_run())

        self.assertLess(elapsed, 1.0)
        self.assertEqual(len(state["created_clients"]), 1)
        self.assertTrue(state["created_clients"][0].closed)
        self.assertEqual(state["on_shutdown"], [])

    def test_is_scheduled_probe_timeout_and_unavailable(self) -> None:
        # Case 1: probe times out -> False
        control_state_slow: dict[str, Any] = {"task_id_delay": 1.0}
        modules, state = _install_fake_modal(control_state=control_state_slow)
        with mock.patch.dict(sys.modules, modules):
            with SandboxClient("modal") as client:
                ctrl = client.control()
                self.assertFalse(
                    ctrl.is_scheduled(
                        "sb-slow", timeout=2.0, probe_timeout=0.05
                    )
                )
        self.assertTrue(state["created_clients"][0].closed)

        # Case 2: _get_task_id unavailable -> None
        control_state_missing: dict[str, Any] = {"has_get_task_id": False}
        modules2, state2 = _install_fake_modal(
            control_state=control_state_missing
        )
        with mock.patch.dict(sys.modules, modules2):
            with SandboxClient("modal") as client:
                ctrl = client.control()
                self.assertIsNone(ctrl.is_scheduled("sb-old"))
        self.assertTrue(state2["created_clients"][0].closed)

    def test_timeout_raises_unknown_outcome_and_still_closes_client(
        self,
    ) -> None:
        control_state: dict[str, Any] = {"terminate_delay": 1.0}
        modules, state = _install_fake_modal(control_state=control_state)

        async def _run() -> None:
            async with AsyncSandboxClient("modal") as aclient:
                ctrl = await aclient.control()
                with self.assertRaises(SandboxTimeoutError) as ctx:
                    await ctrl.terminate("sb-hang", timeout=0.05, wait=True)
                self.assertEqual(ctx.exception.outcome, ErrorOutcome.UNKNOWN)
                self.assertTrue(ctx.exception.retryable)
                self.assertEqual(ctx.exception.backend, "modal")
                self.assertEqual(ctx.exception.op, "terminate")

        with mock.patch.dict(sys.modules, modules):
            asyncio.run(_run())

        self.assertEqual(len(state["created_clients"]), 1)
        self.assertTrue(state["created_clients"][0].closed)
        self.assertEqual(state["on_shutdown"], [])

    def test_invalid_timeout_rejected(self) -> None:
        modules, _ = _install_fake_modal()
        with mock.patch.dict(sys.modules, modules):
            with SandboxClient("modal") as client:
                ctrl = client.control()
                for bad in (0, -1.0, float("nan"), True):
                    with self.assertRaises(SandboxConfigurationError):
                        ctrl.poll("sb-1", timeout=bad)  # type: ignore[arg-type]

    def test_error_normalization_not_found_chain_and_modal_classification(
        self,
    ) -> None:
        class _NestedNotFoundError(Exception):
            pass

        class _RateLimitError(Exception):
            pass

        root = _NestedNotFoundError("gone")
        wrapped = RuntimeError("wrapper")
        wrapped.__cause__ = root

        control_state: dict[str, Any] = {"poll_error": wrapped}
        modules, state = _install_fake_modal(control_state=control_state)
        with mock.patch.dict(sys.modules, modules):
            with SandboxClient("modal") as client:
                ctrl = client.control()
                with self.assertRaises(SandboxNotFoundError) as ctx:
                    ctrl.poll("sb-missing")
                self.assertEqual(ctx.exception.backend, "modal")
                self.assertEqual(ctx.exception.op, "poll")
        self.assertTrue(state["created_clients"][0].closed)

        # Rate-limit error routed through _classify_modal_error
        control_state["poll_error"] = _RateLimitError("429 too many requests")
        with mock.patch.dict(sys.modules, modules):
            with SandboxClient("modal") as client:
                ctrl = client.control()
                with self.assertRaises(SandboxRateLimitError):
                    ctrl.poll("sb-throttled")

    def test_control_read_file_distinguishes_path_from_sandbox_not_found(
        self,
    ) -> None:
        class _NotFoundError(Exception):
            status_code = 404

        # Missing file on an attached sandbox -> SandboxPathNotFoundError.
        for err in (
            FileNotFoundError("no such file: /tmp/missing.txt"),
            _NotFoundError("file /tmp/missing.txt not found"),
        ):
            modules, _ = _install_fake_modal(control_state={"open_error": err})
            with mock.patch.dict(sys.modules, modules):
                with SandboxClient("modal") as client:
                    ctrl = client.control()
                    with self.assertRaises(SandboxPathNotFoundError) as ctx:
                        ctrl.read_file("sb-live", "/tmp/missing.txt")
                    self.assertEqual(ctx.exception.context["resource"], "path")
                    self.assertEqual(ctx.exception.provider_message, str(err))
                    if isinstance(err, _NotFoundError):
                        self.assertEqual(
                            ctx.exception.context["provider_status"], 404
                        )

        # Missing sandbox during Sandbox.from_id -> SandboxNotFoundError even
        # when op is read_file and message is bare "not found".
        modules, _ = _install_fake_modal(
            control_state={"from_id_error": _NotFoundError("not found")}
        )
        with mock.patch.dict(sys.modules, modules):
            with SandboxClient("modal") as client:
                ctrl = client.control()
                with self.assertRaises(SandboxNotFoundError) as ctx:
                    ctrl.read_file("sb-gone", "/tmp/a.txt")
                self.assertEqual(ctx.exception.context["resource"], "sandbox")
                self.assertEqual(ctx.exception.context["provider_status"], 404)

        # Terminated/missing sandbox during open -> SandboxNotFoundError.
        modules, _ = _install_fake_modal(
            control_state={
                "open_error": _NotFoundError("Sandbox sb-dead not found")
            }
        )
        with mock.patch.dict(sys.modules, modules):
            with SandboxClient("modal") as client:
                ctrl = client.control()
                with self.assertRaises(SandboxNotFoundError) as ctx:
                    ctrl.read_file("sb-dead", "/tmp/a.txt")
                self.assertEqual(ctx.exception.context["resource"], "sandbox")

    def test_memory_leak_regression_repeated_control_calls(self) -> None:
        modules, state = _install_fake_modal(control_state={"poll_result": 0})
        with mock.patch.dict(sys.modules, modules):
            with SandboxClient(
                "modal",
                backend_config={
                    "token_id": "leak-id",
                    "token_secret": "leak-val",
                },
            ) as client:
                ctrl = client.control()
                for _ in range(25):
                    self.assertEqual(ctrl.poll("sb-repeat"), 0)

        self.assertEqual(len(state["created_clients"]), 25)
        self.assertTrue(all(c.closed for c in state["created_clients"]))
        self.assertEqual(state["on_shutdown"], [])

    def test_list_files_uses_filesystem_list_files_without_ls(self) -> None:
        from bespokelabs.sandbox import FeatureNotSupportedError
        from bespokelabs.sandbox.backends.modal import ModalSession

        calls: list[str] = []

        async def _fs_list(path: str) -> list[Any]:
            calls.append(path)
            return [
                types.SimpleNamespace(path="/app/a.py", is_dir=False),
                "b.txt",
            ]

        class _NewModalSandbox:

            def __init__(self) -> None:
                self.filesystem = types.SimpleNamespace(
                    list_files=_AsyncMethod(_fs_list)
                )

        new_sb = _NewModalSandbox()
        modules, _ = _install_fake_modal()
        modules["modal"].Sandbox.from_id = _AsyncMethod(  # type: ignore[attr-defined]
            lambda sandbox_id, **_: _return_async(new_sb)
        )
        with mock.patch.dict(sys.modules, modules):
            with SandboxClient("modal") as client:
                entries = client.control().list_files("sb-new", "/app")
        self.assertEqual(entries, ["/app/a.py", "b.txt"])
        self.assertEqual(calls, ["/app"])

        sync_sb = types.SimpleNamespace(
            filesystem=types.SimpleNamespace(
                list_files=lambda path: [
                    types.SimpleNamespace(path=f"{path}/x.py", is_dir=False)
                ]
            )
        )
        session = ModalSession(sandbox=sync_sb)
        files = session.list_files("/work")
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0].path, "/work/x.py")

        broken_session = ModalSession(sandbox=types.SimpleNamespace())
        with self.assertRaises(FeatureNotSupportedError):
            broken_session.list_files("/work")


async def _return_async(value: Any) -> Any:
    return value


if __name__ == "__main__":
    unittest.main()
