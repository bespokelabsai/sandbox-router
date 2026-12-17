from __future__ import annotations

import os
import sys
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest import mock

from bespokelabs.sandbox.backends.tensorlake import (
    TensorlakeClient,
    TensorlakeSession,
)
from bespokelabs.sandbox.exceptions import (
    ErrorOutcome,
    FeatureNotSupportedError,
    SandboxAuthenticationError,
    SandboxConfigurationError,
    SandboxConnectionError,
    SandboxCreationError,
    SandboxExecutionError,
    SandboxTimeoutError,
)
from bespokelabs.sandbox.sandbox import Sandbox, SandboxClient
from bespokelabs.sandbox.types import SandboxConfig


class _FakeTensorlakeSandbox:
    sandbox_id = "sbx-test"

    def __init__(self) -> None:
        self.calls: list[tuple[str, list[str]]] = []
        self.envs: list[dict[str, str] | None] = []

    def run(
        self,
        command: str,
        args: list[str],
        env: dict[str, str] | None = None,
    ) -> object:
        self.calls.append((command, args))
        self.envs.append(env)
        return SimpleNamespace(stdout="ok", stderr="", exit_code=0)

    def close(self) -> None:
        pass


class TensorlakeSessionTests(unittest.TestCase):

    def test_execute_command_runs_from_default_writable_workdir_with_user_npm_path(
        self,
    ) -> None:
        sandbox = _FakeTensorlakeSandbox()
        session = TensorlakeSession(client=object(), sandbox=sandbox)

        result = session.execute_command(
            "git",
            [
                "clone",
                "--depth",
                "1",
                "https://github.com/acme/project.git",
                "project",
            ],
        )

        self.assertEqual(result.exit_code, 0)
        self.assertEqual(sandbox.calls[0][0], "bash")
        self.assertEqual(
            sandbox.calls[0][1],
            [
                "-c",
                'export PATH="$HOME/.npm-global/bin:$PATH"; '
                "mkdir -p /tmp && cd /tmp && "
                "git clone --depth 1 https://github.com/acme/project.git project",
            ],
        )

    def test_execute_command_quotes_custom_workdir(self) -> None:
        sandbox = _FakeTensorlakeSandbox()
        session = TensorlakeSession(
            client=object(),
            sandbox=sandbox,
            workdir="/tmp/sandbox work",
        )

        session.execute_command("pwd")

        self.assertEqual(
            sandbox.calls[0][1],
            [
                "-c",
                'export PATH="$HOME/.npm-global/bin:$PATH"; '
                "mkdir -p '/tmp/sandbox work' && cd '/tmp/sandbox work' && pwd",
            ],
        )

    def test_session_deletes_a_snapshot_with_its_own_client(self) -> None:
        client = mock.Mock()
        session = TensorlakeSession(
            client=client, sandbox=_FakeTensorlakeSandbox()
        )
        session.delete_snapshot("snap-1")
        client.delete_snapshot.assert_called_once_with("snap-1")

        # A transient failure is sent again, a bounded number of times.
        client.delete_snapshot.reset_mock()
        client.delete_snapshot.side_effect = [_ApiError(503), None]
        with mock.patch("time.sleep") as slept:
            session.delete_snapshot("snap-1")
            self.assertEqual(client.delete_snapshot.call_count, 2)
            client.delete_snapshot.side_effect = _ApiError(503)
            with self.assertRaises(SandboxExecutionError):
                session.delete_snapshot("snap-1")
        self.assertEqual(
            client.delete_snapshot.call_count,
            2 + TensorlakeClient.retry_attempts,
        )
        self.assertTrue(slept.called)
        # A client configured for no retries still makes the one call.
        client.delete_snapshot.reset_mock(side_effect=True)
        with mock.patch.object(TensorlakeClient, "retry_attempts", 0):
            session.delete_snapshot("snap-1")
        client.delete_snapshot.assert_called_once_with("snap-1")

        # Already gone is a success; any other failure is reported.
        client.delete_snapshot.side_effect = _ApiError(404)
        session.delete_snapshot("snap-1")
        client.delete_snapshot.side_effect = _ApiError(400)
        with self.assertRaises(SandboxExecutionError) as caught:
            session.delete_snapshot("snap-1")
        self.assertEqual(caught.exception.op, "delete_snapshot")

        old_sdk = TensorlakeSession(
            client=object(), sandbox=_FakeTensorlakeSandbox()
        )
        with self.assertRaises(FeatureNotSupportedError):
            old_sdk.delete_snapshot("snap-1")

    def test_session_state_preserves_workdir(self) -> None:
        session = TensorlakeSession(
            client=object(),
            sandbox=_FakeTensorlakeSandbox(),
            workdir="/tmp/project",
        )

        self.assertEqual(
            session.session_state(),
            {"sandbox_id": "sbx-test", "workdir": "/tmp/project"},
        )

    def test_env_vars_reach_commands_and_are_omitted_from_session_state(
        self,
    ) -> None:
        sandbox = _FakeTensorlakeSandbox()
        session = TensorlakeSession(
            client=object(),
            sandbox=sandbox,
            env_vars={"SECRET_KEY": "super-secret"},
        )

        session.execute_command("env")
        session.execute_code("print(1)")

        self.assertEqual(sandbox.envs, [{"SECRET_KEY": "super-secret"}] * 2)
        state = session.session_state()
        self.assertNotIn("env_vars", state)
        self.assertNotIn("super-secret", repr(state))

        sdk = mock.MagicMock()
        sdk.connect.return_value = sandbox
        _client(sdk).resume(state).execute_command("env")
        self.assertIsNone(sandbox.envs[-1])

    def test_resume_accepts_legacy_session_state_with_env_vars(self) -> None:
        sandbox = _FakeTensorlakeSandbox()
        sdk = mock.MagicMock()
        sdk.connect.return_value = sandbox

        resumed = _client(sdk).resume(
            {"sandbox_id": "sbx-test", "env_vars": {"TOKEN": "abc"}}
        )
        resumed.execute_command("env")
        self.assertEqual(sandbox.envs[-1], {"TOKEN": "abc"})
        self.assertNotIn("env_vars", resumed.session_state())

    def test_no_env_is_sent_without_env_vars(self) -> None:
        sandbox = _FakeTensorlakeSandbox()

        TensorlakeSession(client=object(), sandbox=sandbox).execute_command(
            "env"
        )

        self.assertEqual(sandbox.envs, [None])


def _port_url(ingress: str, sandbox_id: str, port: int | None = None) -> str:
    """Stands in for the SDK's sandbox_url_from_ingress_endpoint."""
    return f"https://{port}-{sandbox_id}.{ingress.removeprefix('https://')}"


def _port_access(public: bool = False, ingress: str | None = "https://in.test"):
    return SimpleNamespace(
        allow_unauthenticated_access=public, ingress_endpoint=ingress
    )


class TensorlakeExposePortTests(unittest.TestCase):
    """expose_port opens the port on the proxy and says how to reach it."""

    def setUp(self) -> None:
        sdk_module = SimpleNamespace(
            sandbox_url_from_ingress_endpoint=_port_url
        )
        patches = [
            mock.patch.dict(sys.modules, {"tensorlake.sandbox": sdk_module}),
            mock.patch.dict(os.environ, {"TENSORLAKE_API_KEY": "key-1"}),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        self.sdk = mock.MagicMock()
        self.sdk.get_port_access.return_value = _port_access()
        self.session = TensorlakeSession(
            client=self.sdk, sandbox=_FakeTensorlakeSandbox()
        )

    def test_an_authenticated_url_carries_the_api_key(self) -> None:
        exposed = self.session.expose_port(8080)

        # The access mode is left alone, so the port stays authenticated.
        self.sdk.expose_ports.assert_called_once_with("sbx-test", [8080])
        self.assertEqual(exposed.port, 8080)
        self.assertEqual(exposed.url, "https://8080-sbx-test.in.test")
        self.assertEqual(exposed.headers, {"Authorization": "Bearer key-1"})
        self.assertNotIn("key-1", repr(exposed))

    def test_an_unauthenticated_sandbox_needs_no_headers(self) -> None:
        self.sdk.get_port_access.return_value = _port_access(public=True)

        exposed = self.session.expose_port(8080)

        self.assertEqual(exposed.headers, {})

    def test_an_authenticated_url_without_an_api_key_is_refused(self) -> None:
        with mock.patch.dict(os.environ, clear=True):
            with self.assertRaises(SandboxConfigurationError):
                self.session.expose_port(8080)

    def test_the_management_port_is_refused_without_a_request(self) -> None:
        with self.assertRaises(SandboxConfigurationError):
            self.session.expose_port(9501)

        self.sdk.expose_ports.assert_not_called()

    def test_an_sdk_without_port_access_is_unsupported(self) -> None:
        session = TensorlakeSession(
            client=object(), sandbox=_FakeTensorlakeSandbox()
        )

        with self.assertRaises(FeatureNotSupportedError):
            session.expose_port(8080)

    def test_an_sdk_without_the_url_builder_is_unsupported(self) -> None:
        with mock.patch.dict(
            sys.modules, {"tensorlake.sandbox": SimpleNamespace()}
        ):
            with self.assertRaises(FeatureNotSupportedError):
                self.session.expose_port(8080)

        self.sdk.expose_ports.assert_not_called()

    def test_a_provider_failure_is_translated(self) -> None:
        self.sdk.expose_ports.side_effect = _ApiError(403)

        with self.assertRaises(SandboxAuthenticationError):
            self.session.expose_port(8080)

    def test_a_missing_ingress_endpoint_raises(self) -> None:
        self.sdk.get_port_access.return_value = _port_access(ingress=None)

        with self.assertRaises(SandboxExecutionError):
            self.session.expose_port(8080)


# Stands in for the SDK's connection error, which the backend matches by name.
_SdkConnectionError = type("SandboxConnectionError", (Exception,), {})


class _ApiError(Exception):
    """Stands in for the SDK's RemoteAPIError."""

    def __init__(self, status_code: int, sandbox_id: str | None = None) -> None:
        super().__init__(f"API error (status {status_code})")
        self.status_code = status_code
        self.sandbox_id = sandbox_id


class _StartupError(Exception):
    """Stands in for an SDK error about a sandbox that was already created."""

    def __init__(self, sandbox_id: str) -> None:
        super().__init__(f"Sandbox {sandbox_id} is still pending")
        self.sandbox_id = sandbox_id


def _client(sdk: object) -> TensorlakeClient:
    """Wrap a faked SDK client in a backend client that never waits."""
    client = object.__new__(TensorlakeClient)
    client._client = sdk
    client.retry_backoff_secs = 0.0
    return client


def _info(
    sandbox_id: str,
    name: str | None,
    status: str = "running",
    created_at: datetime | None = None,
) -> SimpleNamespace:
    return SimpleNamespace(
        sandbox_id=sandbox_id,
        name=name,
        status=SimpleNamespace(value=status),
        created_at=created_at,
    )


class TensorlakeListSandboxesTests(unittest.TestCase):
    """list_sandboxes finds sandboxes by name, the only label Tensorlake has."""

    def test_lists_live_sandboxes_with_the_name(self) -> None:
        created = datetime(2026, 1, 2, 3, 4, 5)
        sdk = mock.MagicMock()
        sdk.list.return_value = iter(
            [
                _info("sbx-1", "job-a", created_at=created),
                _info("sbx-2", "job-b"),
                _info("sbx-3", None),
                _info("sbx-4", "job-a", status="suspended"),
                _info("sbx-5", "job-a", status="terminated"),
            ]
        )

        first, second = _client(sdk).list_sandboxes({"name": "job-a"})

        sdk.list.assert_called_once_with()
        self.assertEqual(first.provider_resource_id, "sbx-1")
        self.assertEqual(first.labels, {"name": "job-a"})
        self.assertTrue(first.labels_complete)
        self.assertEqual(first.state, "running")
        self.assertEqual(first.created_at, created.replace(tzinfo=timezone.utc))
        self.assertEqual(first.session_state.backend, "tensorlake")
        self.assertEqual(first.session_state.data, {"sandbox_id": "sbx-1"})
        self.assertEqual(second.provider_resource_id, "sbx-4")
        self.assertEqual(second.state, "suspended")
        self.assertIsNone(second.created_at)

    def test_any_label_other_than_name_is_refused_without_a_request(
        self,
    ) -> None:
        sdk = mock.MagicMock()
        for labels in ({"team": "x"}, {"name": "job-a", "team": "x"}):
            with self.assertRaises(FeatureNotSupportedError):
                _client(sdk).list_sandboxes(labels)
        sdk.list.assert_not_called()

    def test_a_transient_failure_is_retried(self) -> None:
        sdk = mock.MagicMock()
        sdk.list.side_effect = [
            _SdkConnectionError("reset"),
            _ApiError(429),
            [_info("sbx-1", "job-a")],
        ]

        (only,) = _client(sdk).list_sandboxes({"name": "job-a"})

        self.assertEqual(only.provider_resource_id, "sbx-1")
        self.assertEqual(sdk.list.call_count, 3)

    def test_retries_are_bounded_and_then_raise(self) -> None:
        sdk = mock.MagicMock()
        sdk.list.side_effect = _SdkConnectionError("reset")
        client = _client(sdk)

        with self.assertRaises(SandboxConnectionError) as caught:
            client.list_sandboxes({"name": "job-a"})

        self.assertEqual(sdk.list.call_count, client.retry_attempts)
        self.assertTrue(caught.exception.retryable)
        self.assertEqual(caught.exception.backend, "tensorlake")

    def test_a_permanent_failure_is_not_retried(self) -> None:
        sdk = mock.MagicMock()
        sdk.list.side_effect = _ApiError(403)

        with self.assertRaises(SandboxAuthenticationError):
            _client(sdk).list_sandboxes({"name": "job-a"})

        sdk.list.assert_called_once_with()

    def test_a_sandbox_without_an_id_raises_instead_of_a_partial_list(
        self,
    ) -> None:
        sdk = mock.MagicMock()
        sdk.list.return_value = [_info("sbx-1", "job-a"), _info("", "job-a")]

        with self.assertRaises(SandboxExecutionError):
            _client(sdk).list_sandboxes({"name": "job-a"})

    def test_the_wait_between_retries_doubles_up_to_a_cap(self) -> None:
        sdk = mock.MagicMock()
        sdk.list.side_effect = _ApiError(503)
        client = _client(sdk)
        client.retry_attempts = 5
        client.retry_backoff_secs = 1.0
        client.retry_backoff_max_secs = 3.0

        with mock.patch(
            "bespokelabs.sandbox.backends.tensorlake.time.sleep"
        ) as sleep:
            with self.assertRaises(SandboxExecutionError):
                client.list_sandboxes({"name": "job-a"})

        self.assertEqual(
            [call.args[0] for call in sleep.call_args_list],
            [1.0, 2.0, 3.0, 3.0],
        )


class TensorlakeCreateTests(unittest.TestCase):
    """create is sent once and says what a failure may have left behind."""

    def _create(self, sdk: mock.MagicMock, **options: object) -> object:
        return _client(sdk).create(
            SandboxConfig(backend="tensorlake", backend_options=options)
        )

    def test_a_dropped_connection_is_not_retried_and_is_reported_unknown(
        self,
    ) -> None:
        sdk = mock.MagicMock()
        sdk.create_and_connect.side_effect = _SdkConnectionError("reset")

        with self.assertRaises(SandboxCreationError) as caught:
            self._create(sdk, name="job-a")

        sdk.create_and_connect.assert_called_once()
        sdk.delete.assert_not_called()
        error = caught.exception
        self.assertIs(error.outcome, ErrorOutcome.UNKNOWN)
        self.assertFalse(error.retryable)
        self.assertEqual(error.context["name"], "job-a")
        self.assertIn("list_sandboxes({'name': 'job-a'})", error.message)

    def test_a_server_error_is_reported_unknown(self) -> None:
        sdk = mock.MagicMock()
        sdk.create_and_connect.side_effect = _ApiError(502)

        with self.assertRaises(SandboxCreationError) as caught:
            self._create(sdk)

        sdk.create_and_connect.assert_called_once()
        self.assertIs(caught.exception.outcome, ErrorOutcome.UNKNOWN)
        self.assertFalse(caught.exception.retryable)
        self.assertEqual(caught.exception.context, {"provider_status": 502})

    def test_a_quota_rejection_created_nothing_and_may_be_retried(self) -> None:
        sdk = mock.MagicMock()
        sdk.create_and_connect.side_effect = _ApiError(429)

        with self.assertRaises(SandboxCreationError) as caught:
            self._create(sdk)

        sdk.create_and_connect.assert_called_once()
        self.assertIs(caught.exception.outcome, ErrorOutcome.FAILED)
        self.assertTrue(caught.exception.retryable)

    def test_a_refused_request_created_nothing(self) -> None:
        for raised, error_type in (
            (_ApiError(409), SandboxCreationError),
            (_ApiError(401), SandboxAuthenticationError),
            (TypeError("unexpected keyword"), SandboxCreationError),
        ):
            sdk = mock.MagicMock()
            sdk.create_and_connect.side_effect = raised

            with self.assertRaises(error_type) as caught:
                self._create(sdk)

            self.assertIs(caught.exception.outcome, ErrorOutcome.FAILED)
            self.assertFalse(caught.exception.retryable)

    def test_a_sandbox_that_never_started_is_deleted(self) -> None:
        sdk = mock.MagicMock()
        sdk.create_and_connect.side_effect = _StartupError("sbx-9")
        sdk.delete.side_effect = [_ApiError(503), None]

        with self.assertRaises(SandboxCreationError) as caught:
            self._create(sdk)

        self.assertEqual(sdk.delete.call_args_list, [mock.call("sbx-9")] * 2)
        error = caught.exception
        self.assertIs(error.outcome, ErrorOutcome.FAILED)
        self.assertEqual(
            error.context,
            {"provider_resource_id": "sbx-9", "cleanup_status": "deleted"},
        )

    def test_an_already_gone_sandbox_counts_as_deleted(self) -> None:
        sdk = mock.MagicMock()
        sdk.create_and_connect.side_effect = _StartupError("sbx-9")
        sdk.delete.side_effect = _ApiError(404)

        with self.assertRaises(SandboxCreationError) as caught:
            self._create(sdk)

        self.assertIs(caught.exception.outcome, ErrorOutcome.FAILED)

    def test_a_failed_cleanup_is_reported_unknown_with_the_sandbox_id(
        self,
    ) -> None:
        sdk = mock.MagicMock()
        sdk.create_and_connect.side_effect = _StartupError("sbx-9")
        sdk.delete.side_effect = _ApiError(400)

        with self.assertRaises(SandboxCreationError) as caught:
            self._create(sdk)

        sdk.delete.assert_called_once_with("sbx-9")
        error = caught.exception
        self.assertIs(error.outcome, ErrorOutcome.UNKNOWN)
        self.assertEqual(error.context["provider_resource_id"], "sbx-9")
        self.assertEqual(error.context["cleanup_status"], "unknown")

    def test_a_successful_create_passes_options_through(self) -> None:
        sdk = mock.MagicMock()

        session = self._create(sdk, name="job-a")

        self.assertEqual(
            sdk.create_and_connect.call_args.kwargs["name"], "job-a"
        )
        self.assertIs(session.native, sdk.create_and_connect.return_value)

    def _create_with(self, sdk: object, **fields: object) -> object:
        return _client(sdk).create(
            SandboxConfig(backend="tensorlake", **fields)
        )

    def test_disk_and_gpu_are_requested(self) -> None:
        sdk = mock.MagicMock()

        self._create_with(sdk, disk_mb=20480, gpu="H100:2")

        kwargs = sdk.create_and_connect.call_args.kwargs
        self.assertEqual(kwargs["disk_mb"], 20480)
        self.assertEqual(kwargs["gpu_model"], "H100")
        self.assertEqual(kwargs["gpus"], 2)

    def test_a_gpu_without_a_count_is_one_gpu(self) -> None:
        sdk = mock.MagicMock()

        self._create_with(sdk, gpu="A10")

        kwargs = sdk.create_and_connect.call_args.kwargs
        self.assertEqual((kwargs["gpu_model"], kwargs["gpus"]), ("A10", 1))

    def test_no_disk_or_gpu_is_sent_unless_asked_for(self) -> None:
        sdk = mock.MagicMock()

        self._create_with(sdk)

        kwargs = sdk.create_and_connect.call_args.kwargs
        self.assertFalse({"disk_mb", "gpu_model", "gpus"} & set(kwargs))

    def test_a_malformed_gpu_is_refused_without_a_request(self) -> None:
        for gpu in ("", ":2", "A10:0", "A10:two"):
            sdk = mock.MagicMock()
            with self.subTest(gpu=gpu):
                with self.assertRaises(SandboxConfigurationError):
                    self._create_with(sdk, gpu=gpu)
                sdk.create_and_connect.assert_not_called()

    def test_gpu_cannot_be_combined_with_gpu_backend_options(self) -> None:
        sdk = mock.MagicMock()

        with self.assertRaises(SandboxConfigurationError):
            self._create_with(sdk, gpu="A10", backend_options={"gpus": 2})

        sdk.create_and_connect.assert_not_called()

    def test_an_sdk_without_gpu_or_disk_arguments_is_unsupported(self) -> None:
        calls: list[tuple] = []

        def create_and_connect(
            cpus, memory_mb, timeout_secs, allow_internet_access
        ):
            calls.append((cpus, memory_mb))

        old_sdk = SimpleNamespace(create_and_connect=create_and_connect)

        for fields in ({"gpu": "A10"}, {"disk_mb": 20480}):
            with self.subTest(fields=fields):
                with self.assertRaises(FeatureNotSupportedError):
                    self._create_with(old_sdk, **fields)
        self.assertEqual(calls, [])

    def test_an_entrypoint_and_env_vars_reach_the_sandbox(self) -> None:
        sdk = mock.MagicMock()
        sdk.create_and_connect.return_value = sandbox = _FakeTensorlakeSandbox()

        session = self._create_with(
            sdk,
            env_vars={"TOKEN": "abc"},
            backend_options={"entrypoint": ["sleep", "infinity"]},
        )
        session.execute_command("env")

        kwargs = sdk.create_and_connect.call_args.kwargs
        self.assertEqual(kwargs["entrypoint"], ["sleep", "infinity"])
        # The SDK's create takes no environment; commands carry it instead.
        self.assertNotIn("env_vars", kwargs)
        self.assertEqual(sandbox.envs, [{"TOKEN": "abc"}])


class TensorlakeResumeTests(unittest.TestCase):

    def test_reattaching_retries_a_transient_failure(self) -> None:
        sdk = mock.MagicMock()
        sandbox = _FakeTensorlakeSandbox()
        sdk.connect.side_effect = [_ApiError(503), sandbox]

        session = _client(sdk).resume({"sandbox_id": "sbx-test"})

        self.assertEqual(
            sdk.connect.call_args_list, [mock.call("sbx-test")] * 2
        )
        self.assertIs(session.native, sandbox)

    def test_a_missing_sandbox_is_not_retried(self) -> None:
        sdk = mock.MagicMock()
        sdk.connect.side_effect = _ApiError(404)

        with self.assertRaises(SandboxCreationError):
            _client(sdk).resume({"sandbox_id": "sbx-test"})

        sdk.connect.assert_called_once_with("sbx-test")


def _snapshot(
    status: str,
    snapshot_type: str | None = None,
    snapshot_id: str = "snap-1",
    **fields: object,
) -> SimpleNamespace:
    return SimpleNamespace(
        snapshot_id=snapshot_id,
        status=SimpleNamespace(value=status),
        snapshot_type=snapshot_type and SimpleNamespace(value=snapshot_type),
        **fields,
    )


# Stands in for the SDK's SnapshotType enum.
_SnapshotType = SimpleNamespace(MEMORY="type-memory", FILESYSTEM="type-fs")


class TensorlakeSnapshotTests(unittest.TestCase):
    """snapshot() returns a durable snapshot of the kind asked for, or raises."""

    def setUp(self) -> None:
        patches = [
            mock.patch.dict(
                sys.modules,
                {
                    "tensorlake.sandbox": SimpleNamespace(
                        SnapshotType=_SnapshotType
                    )
                },
            ),
            mock.patch("time.sleep"),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)
        self.sdk = mock.MagicMock()
        self.sdk.snapshot.return_value = SimpleNamespace(snapshot_id="snap-1")
        self.sdk.get_snapshot.return_value = _snapshot("completed")
        self.session = TensorlakeSession(
            client=self.sdk, sandbox=_FakeTensorlakeSandbox()
        )

    def test_it_waits_past_local_ready_until_completed(self) -> None:
        created = datetime(2026, 1, 2, tzinfo=timezone.utc)
        self.sdk.get_snapshot.side_effect = [
            _snapshot("in_progress"),
            _snapshot("local_ready"),
            _ApiError(503),
            _snapshot(
                "completed", "filesystem", created_at=created, size_bytes=7
            ),
        ]

        info = self.session.snapshot()

        # No kind was asked for, so the provider picks its default.
        self.sdk.snapshot.assert_called_once_with("sbx-test")
        self.assertEqual(self.sdk.get_snapshot.call_count, 4)
        self.assertEqual(info.snapshot_id, "snap-1")
        self.assertEqual(info.backend, "tensorlake")
        self.assertEqual(info.kind, "filesystem")
        self.assertEqual(info.state, "completed")
        self.assertEqual(info.created_at, created.isoformat())
        self.assertEqual(info.details, {"size_bytes": 7})

    def test_a_kind_is_requested_by_the_sdk_type(self) -> None:
        for kind, sdk_type in (
            ("memory", "type-memory"),
            ("filesystem", "type-fs"),
        ):
            with self.subTest(kind=kind):
                self.sdk.get_snapshot.return_value = _snapshot(
                    "completed", kind
                )

                info = self.session.snapshot(kind)

                self.sdk.snapshot.assert_called_with(
                    "sbx-test", snapshot_type=sdk_type
                )
                self.assertEqual(info.kind, kind)

    def test_an_sdk_without_the_kind_is_unsupported(self) -> None:
        with mock.patch.dict(
            sys.modules, {"tensorlake.sandbox": SimpleNamespace()}
        ):
            with self.assertRaises(FeatureNotSupportedError):
                self.session.snapshot("memory")

        self.sdk.snapshot.assert_not_called()

    def test_an_sdk_whose_snapshot_takes_no_type_is_unsupported(self) -> None:
        self.sdk.snapshot = lambda sandbox_id: self.fail("was sent")

        with self.assertRaises(FeatureNotSupportedError):
            self.session.snapshot("memory")

    def test_an_sdk_that_cannot_poll_is_unsupported(self) -> None:
        session = TensorlakeSession(
            client=SimpleNamespace(snapshot_and_wait=mock.MagicMock()),
            sandbox=_FakeTensorlakeSandbox(),
        )

        with self.assertRaises(FeatureNotSupportedError):
            session.snapshot()

    def test_a_snapshot_of_another_kind_is_an_error(self) -> None:
        self.sdk.get_snapshot.return_value = _snapshot(
            "completed", "filesystem"
        )

        with self.assertRaises(SandboxExecutionError) as caught:
            self.session.snapshot("memory")

        self.assertEqual(caught.exception.context["snapshot_id"], "snap-1")

    def test_a_failed_snapshot_raises_with_the_reason(self) -> None:
        self.sdk.get_snapshot.return_value = _snapshot(
            "failed", error="no space"
        )

        with self.assertRaises(SandboxExecutionError) as caught:
            self.session.snapshot()

        self.assertIn("no space", str(caught.exception))

    def test_the_wait_is_bounded_and_names_the_snapshot(self) -> None:
        self.sdk.get_snapshot.return_value = _snapshot("local_ready")
        session = TensorlakeSession(
            client=self.sdk,
            sandbox=_FakeTensorlakeSandbox(),
            snapshot_timeout_secs=0.0,
        )

        with self.assertRaises(SandboxTimeoutError) as caught:
            session.snapshot()

        error = caught.exception
        self.assertIs(error.outcome, ErrorOutcome.UNKNOWN)
        self.assertEqual(error.context["snapshot_id"], "snap-1")
        self.assertIn("local_ready", str(error))

    def test_a_rejected_request_is_translated(self) -> None:
        self.sdk.snapshot.side_effect = _ApiError(403)

        with self.assertRaises(SandboxAuthenticationError):
            self.session.snapshot()

    def test_a_permanent_poll_failure_stops_the_wait(self) -> None:
        self.sdk.get_snapshot.side_effect = _ApiError(400)

        with self.assertRaises(SandboxExecutionError) as caught:
            self.session.snapshot()

        self.sdk.get_snapshot.assert_called_once()
        self.assertIs(caught.exception.outcome, ErrorOutcome.UNKNOWN)

    def test_the_timeout_is_a_backend_option_kept_across_resume(self) -> None:
        self.sdk.create_and_connect.return_value = _FakeTensorlakeSandbox()

        session = _client(self.sdk).create(
            SandboxConfig(
                backend="tensorlake",
                backend_options={"snapshot_timeout_secs": 900},
            )
        )

        self.assertNotIn(
            "snapshot_timeout_secs",
            self.sdk.create_and_connect.call_args.kwargs,
        )
        state = session.session_state()
        self.assertEqual(state["snapshot_timeout_secs"], 900.0)
        self.sdk.connect.return_value = _FakeTensorlakeSandbox()
        resumed = _client(self.sdk).resume(state)
        self.assertEqual(resumed.session_state(), state)


class TensorlakeSuspendTests(unittest.TestCase):

    def test_suspend_and_wake_call_the_sandbox(self) -> None:
        sandbox = mock.MagicMock()
        session = TensorlakeSession(client=object(), sandbox=sandbox)

        session.suspend()
        sandbox.suspend.assert_called_once_with()
        sandbox.resume.assert_not_called()

        session.wake()
        sandbox.resume.assert_called_once_with()

    def test_a_provider_failure_is_translated(self) -> None:
        sandbox = mock.MagicMock()
        sandbox.suspend.side_effect = _ApiError(400)
        sandbox.resume.side_effect = _SdkConnectionError("reset")
        session = TensorlakeSession(client=object(), sandbox=sandbox)

        with self.assertRaises(SandboxExecutionError) as caught:
            session.suspend()
        self.assertEqual(caught.exception.op, "suspend")
        with self.assertRaises(SandboxConnectionError) as caught:
            session.wake()
        self.assertEqual(caught.exception.op, "wake")

    def test_env_vars_and_state_outlive_a_suspend_and_wake(self) -> None:
        sandbox = _FakeTensorlakeSandbox()
        sandbox.suspend = mock.MagicMock()
        sandbox.resume = mock.MagicMock()
        session = TensorlakeSession(
            client=object(),
            sandbox=sandbox,
            env_vars={"TOKEN": "abc"},
            snapshot_timeout_secs=900.0,
        )

        session.suspend()
        session.wake()
        session.execute_command("env")

        self.assertEqual(sandbox.envs, [{"TOKEN": "abc"}])
        self.assertEqual(
            session.session_state(),
            {
                "sandbox_id": "sbx-test",
                "workdir": "/tmp",
                "snapshot_timeout_secs": 900.0,
            },
        )

    def test_an_sdk_without_suspend_is_unsupported(self) -> None:
        session = TensorlakeSession(
            client=object(), sandbox=_FakeTensorlakeSandbox()
        )

        for call in (session.suspend, session.wake):
            with self.assertRaises(FeatureNotSupportedError):
                call()


class TensorlakeSnapshotStoreTests(unittest.TestCase):
    """list_snapshots and delete_snapshot act on the whole project."""

    def test_every_snapshot_is_listed_with_its_state(self) -> None:
        sdk = mock.MagicMock()
        sdk.list_snapshots.side_effect = [
            _ApiError(503),
            iter(
                [
                    _snapshot("completed", "memory", sandbox_id="sbx-1"),
                    _snapshot("failed", snapshot_id="snap-2"),
                ]
            ),
        ]

        found = _client(sdk).list_snapshots()

        self.assertEqual(
            [(s.snapshot_id, s.kind, s.state) for s in found],
            [("snap-1", "memory", "completed"), ("snap-2", None, "failed")],
        )
        self.assertEqual(found[0].details, {"sandbox_id": "sbx-1"})

    def test_a_listing_failure_raises(self) -> None:
        sdk = mock.MagicMock()
        sdk.list_snapshots.side_effect = _ApiError(403)

        with self.assertRaises(SandboxAuthenticationError):
            _client(sdk).list_snapshots()

    def test_a_snapshot_without_an_id_raises_instead_of_a_partial_list(
        self,
    ) -> None:
        sdk = mock.MagicMock()
        sdk.list_snapshots.return_value = [
            _snapshot("completed", snapshot_id="")
        ]

        with self.assertRaises(SandboxExecutionError):
            _client(sdk).list_snapshots()

    def test_delete_retries_and_treats_a_missing_snapshot_as_deleted(
        self,
    ) -> None:
        sdk = mock.MagicMock()
        sdk.delete_snapshot.side_effect = [_ApiError(503), _ApiError(404)]

        _client(sdk).delete_snapshot("snap-1")

        self.assertEqual(
            sdk.delete_snapshot.call_args_list, [mock.call("snap-1")] * 2
        )

    def test_a_failed_delete_raises(self) -> None:
        sdk = mock.MagicMock()
        sdk.delete_snapshot.side_effect = _ApiError(400)

        with self.assertRaises(SandboxExecutionError) as caught:
            _client(sdk).delete_snapshot("snap-1")

        self.assertEqual(caught.exception.context["snapshot_id"], "snap-1")

    def test_an_sdk_without_snapshot_calls_is_unsupported(self) -> None:
        client = _client(SimpleNamespace())

        with self.assertRaises(FeatureNotSupportedError):
            client.list_snapshots()
        with self.assertRaises(FeatureNotSupportedError):
            client.delete_snapshot("snap-1")


class SnapshotAndSuspendFacadeTests(unittest.TestCase):
    """Backends without these features refuse them instead of guessing."""

    def test_local_refuses_a_snapshot_kind_suspend_and_wake(self) -> None:
        with Sandbox("local") as sb:
            for call in (lambda: sb.snapshot("memory"), sb.suspend, sb.wake):
                with self.assertRaises(FeatureNotSupportedError):
                    call()

    def test_an_unknown_snapshot_kind_is_a_configuration_error(self) -> None:
        with Sandbox("local") as sb:
            with self.assertRaises(SandboxConfigurationError):
                sb.snapshot("disk")

    def test_local_has_no_snapshots_to_list_or_delete(self) -> None:
        client = SandboxClient("local")

        with self.assertRaises(FeatureNotSupportedError):
            client.list_snapshots()
        with self.assertRaises(FeatureNotSupportedError):
            client.delete_snapshot("snap-1")
        with self.assertRaises(SandboxConfigurationError):
            client.delete_snapshot("")


if __name__ == "__main__":
    unittest.main()
