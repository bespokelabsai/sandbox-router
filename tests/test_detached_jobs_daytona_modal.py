"""Offline tests for detached jobs on Daytona and Modal."""

from __future__ import annotations

import asyncio
import os
import shlex
import signal
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from bespokelabs.sandbox import (
    AsyncSandboxClient,
    JobSpec,
    JobState,
    JobStatus,
    SandboxClient,
    _jobs,
)
from bespokelabs.sandbox.backends.daytona import DaytonaClient
from bespokelabs.sandbox.backends.modal import ModalClient
from bespokelabs.sandbox.exceptions import (
    FeatureNotSupportedError,
    SandboxCapacityError,
    SandboxConfigurationError,
    SandboxConnectionError,
    SandboxError,
    SandboxNotFoundError,
    SandboxPathNotFoundError,
    SandboxRateLimitError,
    SandboxTimeoutError,
)
from bespokelabs.sandbox.protocols import SandboxJobBackend
from bespokelabs.sandbox.types import (
    NetworkPolicy,
    SandboxConfig,
    SandboxEnd,
    SandboxListing,
    SandboxResult,
    SandboxSessionState,
)


class _FakeSandbox:
    """In-memory sandbox with a backing temp directory for real POSIX sh runs."""

    def __init__(
        self,
        sandbox_id: str,
        backend: str,
        config: SandboxConfig,
        root: Path,
        state_dir: Path,
    ) -> None:
        self.id = sandbox_id
        self.backend = backend
        self.config = config
        self.root = root
        self.state_dir = state_dir
        self.labels = dict(config.labels)
        self.files: dict[str, bytes] = {}
        self.destroyed = False
        self.end_info: SandboxEnd | None = None
        self.probe_outputs: list[str | Exception] | None = None
        self.fail_on_write: Exception | None = None
        self.fail_on_launch: Exception | None = None
        self.launched_pids: list[int] = []

    def _rewrite_paths(self, text: str) -> str:
        return text.replace(
            _jobs.DEFAULT_JOB_STATE_DIR, str(self.state_dir)
        ).replace("/workspace", str(self.root))

    def _host_path(self, remote_path: str) -> Path:
        if remote_path.startswith(_jobs.DEFAULT_JOB_STATE_DIR):
            rel = remote_path[len(_jobs.DEFAULT_JOB_STATE_DIR) :].lstrip("/")
            return self.state_dir / rel if rel else self.state_dir
        if remote_path.startswith("/workspace/"):
            rel = remote_path[len("/workspace/") :]
            return self.root / rel
        if remote_path.startswith("/"):
            return self.root / remote_path.lstrip("/")
        return self.root / remote_path

    def write_file(self, path: str, content: bytes | str) -> None:
        if self.fail_on_write is not None and path not in (
            f"{_jobs.DEFAULT_JOB_STATE_DIR}/run.sh",
            f"{_jobs.DEFAULT_JOB_STATE_DIR}/keep_after_exit",
        ):
            raise self.fail_on_write
        data = (
            content if isinstance(content, bytes) else content.encode("utf-8")
        )
        self.files[path] = data
        if path.startswith(_jobs.DEFAULT_JOB_STATE_DIR):
            data = self._rewrite_paths(data.decode("utf-8")).encode("utf-8")
        target = self._host_path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)

    def read_file(self, path: str) -> bytes:
        target = self._host_path(path)
        if target.exists():
            return target.read_bytes()
        if path in self.files:
            return self.files[path]
        raise SandboxPathNotFoundError(
            f"Path not found: {path}", backend=self.backend, op="read_file"
        )

    def exec_sh(self, script: str) -> SandboxResult:
        if "run.sh" in script and self.fail_on_launch is not None:
            raise self.fail_on_launch
        rewritten = self._rewrite_paths(script)
        env = dict(os.environ)
        env.update(self.config.env_vars)
        cwd = self.root
        if self.config.workdir and not self.config.workdir.startswith("/"):
            cwd = self.root / self.config.workdir
            cwd.mkdir(parents=True, exist_ok=True)
        proc = subprocess.run(
            ["sh", "-c", rewritten],
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        return SandboxResult(
            stdout=proc.stdout, stderr=proc.stderr, exit_code=proc.returncode
        )

    def cleanup_processes(self) -> None:
        pid_file = self.state_dir / "pid"
        if pid_file.exists():
            try:
                pid = int(pid_file.read_text().strip())
                os.kill(pid, signal.SIGKILL)
            except (OSError, ValueError):
                pass


class _FakeStore:
    """Shared fake backend state simulating separate processes/clients."""

    def __init__(self, backend: str, tmp_dir: Path) -> None:
        self.backend = backend
        self.tmp_dir = tmp_dir
        self.sandboxes: dict[str, _FakeSandbox] = {}
        self.created_configs: list[SandboxConfig] = []
        self._counter = 0

    def create(self, config: SandboxConfig) -> _FakeSandbox:
        self._counter += 1
        sid = f"{self.backend}-sb-{self._counter}"
        root = self.tmp_dir / f"{sid}-root"
        state_dir = self.tmp_dir / f"{sid}-state"
        root.mkdir(parents=True, exist_ok=True)
        sb = _FakeSandbox(sid, self.backend, config, root, state_dir)
        self.sandboxes[sid] = sb
        self.created_configs.append(config)
        return sb

    def get(self, sandbox_id: str, op: str) -> _FakeSandbox:
        sb = self.sandboxes.get(sandbox_id)
        if sb is None or sb.destroyed:
            ctx: dict[str, Any] = {}
            if sb is not None and sb.end_info is not None:
                ctx["end"] = sb.end_info
            raise SandboxNotFoundError(
                f"Sandbox {sandbox_id} not found",
                backend=self.backend,
                op=op,
                context=ctx,
            )
        return sb

    def cleanup_all(self) -> None:
        for sb in self.sandboxes.values():
            sb.cleanup_processes()


class _FakeSession:

    def __init__(self, sb: _FakeSandbox) -> None:
        self._sb = sb

    @property
    def provider_resource_id(self) -> str:
        return self._sb.id

    def execute_command(
        self, command: str, args: list[str] | None = None
    ) -> SandboxResult:
        if command == "sh" and args and args[0] == "-c":
            return self._sb.exec_sh(args[1])
        return self._sb.exec_sh(
            " ".join(shlex.quote(p) for p in [command, *(args or [])])
        )

    def write_file(self, path: str, content: bytes | str) -> None:
        self._sb.write_file(path, content)

    def destroy(self) -> None:
        self._sb.cleanup_processes()
        self._sb.destroyed = True


class _FakeControl:

    def __init__(self, store: _FakeStore) -> None:
        self._store = store

    def execute_command(
        self,
        sandbox_id: str,
        command: str,
        *,
        args: list[str] | None = None,
        timeout: float = 30.0,
        capture_output: bool = True,
        wait: bool = True,
    ) -> SandboxResult:
        del timeout, capture_output, wait
        sb = self._store.get(sandbox_id, "execute_command")
        if sb.probe_outputs is not None:
            if not sb.probe_outputs:
                raise AssertionError("No queued probe outputs left")
            item = sb.probe_outputs.pop(0)
            if isinstance(item, Exception):
                raise item
            return SandboxResult(stdout=item, stderr="", exit_code=0)
        if command == "sh" and args and args[0] == "-c":
            return sb.exec_sh(args[1])
        return sb.exec_sh(
            " ".join(shlex.quote(p) for p in [command, *(args or [])])
        )

    def read_file(
        self, sandbox_id: str, path: str, *, timeout: float = 30.0
    ) -> bytes:
        del timeout
        sb = self._store.get(sandbox_id, "read_file")
        return sb.read_file(path)

    def terminate(
        self, sandbox_id: str, *, timeout: float = 30.0, wait: bool = False
    ) -> None:
        del timeout, wait
        sb = self._store.get(sandbox_id, "terminate")
        sb.cleanup_processes()
        sb.destroyed = True


def _make_backend_client(
    backend: str,
    store: _FakeStore,
    *,
    fail_on_write: Exception | None = None,
    fail_on_launch: Exception | None = None,
) -> DaytonaClient | ModalClient:
    """Instantiate real DaytonaClient or ModalClient with stubbed provider I/O."""
    cls = DaytonaClient if backend == "daytona" else ModalClient
    instance = cls.__new__(cls)

    def fake_create(config: SandboxConfig) -> _FakeSession:
        sb = store.create(config)
        sb.fail_on_write = fail_on_write
        sb.fail_on_launch = fail_on_launch
        return _FakeSession(sb)

    def fake_control() -> _FakeControl:
        return _FakeControl(store)

    def fake_list_sandboxes(labels: dict[str, str]) -> list[SandboxListing]:
        results: list[SandboxListing] = []
        for sb in store.sandboxes.values():
            if sb.destroyed:
                continue
            if all(sb.labels.get(k) == v for k, v in labels.items()):
                results.append(
                    SandboxListing(
                        provider_resource_id=sb.id,
                        labels=dict(sb.labels),
                        state="running",
                        created_at=None,
                        session_state=SandboxSessionState(
                            backend=backend, data={"sandbox_id": sb.id}
                        ),
                    )
                )
        return results

    instance.create = fake_create  # type: ignore[method-assign]
    instance.control = fake_control  # type: ignore[method-assign]
    instance.list_sandboxes = fake_list_sandboxes  # type: ignore[method-assign]
    return instance


def _make_sandbox_client(
    backend: str,
    store: _FakeStore,
    *,
    fail_on_write: Exception | None = None,
    fail_on_launch: Exception | None = None,
) -> SandboxClient:
    backend_client = _make_backend_client(
        backend,
        store,
        fail_on_write=fail_on_write,
        fail_on_launch=fail_on_launch,
    )
    client = SandboxClient.__new__(SandboxClient)
    client._backend_name = backend  # type: ignore[attr-defined]
    client._backend_client = backend_client  # type: ignore[attr-defined]
    client._closed = False  # type: ignore[attr-defined]
    return client


def _make_async_client(backend: str, store: _FakeStore) -> AsyncSandboxClient:
    backend_client = _make_backend_client(backend, store)
    client = AsyncSandboxClient(backend)
    client._backend_client = backend_client  # type: ignore[attr-defined]
    return client


class JobSpecExtensionTests(unittest.TestCase):

    def test_defaults(self) -> None:
        spec = JobSpec(command="true")
        self.assertIsNone(spec.snapshot_id)
        self.assertIsNone(spec.files)
        self.assertFalse(spec.keep_after_exit)

    def test_rejects_invalid_snapshot_id(self) -> None:
        for bad in ("", "   ", 123):
            with self.subTest(bad=bad):
                with self.assertRaises(SandboxConfigurationError):
                    JobSpec(command="true", snapshot_id=bad)  # type: ignore[arg-type]

    def test_rejects_invalid_files(self) -> None:
        bad_cases: list[Any] = [
            "not-a-dict",
            {"": b"x"},
            {"   ": b"x"},
            {"bad\x00name": b"x"},
            {"dir/": b"x"},
            {".": b"x"},
            {"..": b"x"},
            {"../escape": b"x"},
            {"/workspace/../escape": b"x"},
            {"ok.txt": "not-bytes"},
        ]
        for bad in bad_cases:
            with self.subTest(bad=bad):
                with self.assertRaises(SandboxConfigurationError):
                    JobSpec(command="true", files=bad)

    def test_accepts_valid_files_and_keep_after_exit(self) -> None:
        spec = JobSpec(
            command="true",
            snapshot_id="snap-1",
            files={"/workspace/a.txt": b"hello", "sub/b.bin": b"\x00\x01"},
            keep_after_exit=True,
        )
        self.assertEqual(spec.snapshot_id, "snap-1")
        self.assertEqual(
            spec.files,
            {"/workspace/a.txt": b"hello", "sub/b.bin": b"\x00\x01"},
        )
        self.assertTrue(spec.keep_after_exit)

    def test_rejects_non_bool_keep_after_exit(self) -> None:
        with self.assertRaises(SandboxConfigurationError):
            JobSpec(command="true", keep_after_exit="yes")  # type: ignore[arg-type]


class DetachedJobsDaytonaModalTests(unittest.TestCase):

    BACKENDS = ("daytona", "modal")

    def test_protocol_conformance(self) -> None:
        for cls in (DaytonaClient, ModalClient):
            instance = cls.__new__(cls)
            self.assertIsInstance(instance, SandboxJobBackend)

    def test_submit_survives_new_client_and_succeeds(self) -> None:
        for backend in self.BACKENDS:
            with (
                self.subTest(backend=backend),
                tempfile.TemporaryDirectory() as td,
            ):
                store = _FakeStore(backend, Path(td))
                try:
                    c1 = _make_sandbox_client(backend, store)
                    job_id = c1.submit_job(
                        JobSpec(
                            command=["sh", "-c", "echo hello; echo err >&2"],
                            image="python:3.12-slim",
                            cpu=2.0,
                            memory_mb=2048,
                            disk_mb=4096 if backend == "daytona" else None,
                            gpu="L4" if backend == "modal" else None,
                            env_vars={"FOO": "bar"},
                            labels={"team": "ml"},
                            timeout_secs=120,
                            allow_internet=False,
                            keep_after_exit=True,
                        )
                    )
                    self.assertEqual(job_id, f"{backend}-sb-1")
                    cfg = store.created_configs[0]
                    self.assertEqual(cfg.image, "python:3.12-slim")
                    self.assertEqual(cfg.cpu, 2.0)
                    self.assertEqual(cfg.memory_mb, 2048)
                    self.assertEqual(cfg.timeout_secs, 120)
                    self.assertTrue(cfg.timeout_secs_explicit)
                    self.assertEqual(cfg.network, NetworkPolicy(mode="none"))
                    self.assertEqual(
                        cfg.labels,
                        {"team": "ml", "bespokelabs.job": "true"},
                    )

                    # Separate client instance (simulates another process).
                    c2 = _make_sandbox_client(backend, store)
                    status = c2.wait_job(job_id, timeout_secs=5, poll_secs=0.1)
                    self.assertEqual(status.state, JobState.SUCCEEDED)
                    self.assertEqual(status.exit_code, 0)
                    self.assertFalse(store.sandboxes[job_id].destroyed)

                    logs = c2.job_logs(job_id)
                    self.assertIn("hello", logs)
                    self.assertIn("err", logs)
                    self.assertEqual(c2.job_logs(job_id, tail=1), "err\n")
                finally:
                    store.cleanup_all()

    def test_files_staged_and_keep_after_exit_true_vs_false(self) -> None:
        for backend in self.BACKENDS:
            with (
                self.subTest(backend=backend),
                tempfile.TemporaryDirectory() as td,
            ):
                store = _FakeStore(backend, Path(td))
                try:
                    client = _make_sandbox_client(backend, store)
                    # keep_after_exit=True preserves sandbox for job_read_file.
                    job_keep = client.submit_job(
                        JobSpec(
                            command="cat /workspace/in/data.txt > /workspace/out.txt",
                            files={"/workspace/in/data.txt": b"payload-123"},
                            keep_after_exit=True,
                        )
                    )
                    st = client.wait_job(
                        job_keep, timeout_secs=5, poll_secs=0.1
                    )
                    self.assertEqual(st.state, JobState.SUCCEEDED)
                    self.assertEqual(
                        client.job_read_file(job_keep, "/workspace/out.txt"),
                        b"payload-123",
                    )
                    self.assertFalse(store.sandboxes[job_keep].destroyed)

                    # keep_after_exit=False cleans up sandbox on terminal poll.
                    job_clean = client.submit_job(
                        JobSpec(
                            command=["sh", "-c", "exit 7"],
                            keep_after_exit=False,
                        )
                    )
                    st2 = client.wait_job(
                        job_clean, timeout_secs=5, poll_secs=0.1
                    )
                    self.assertEqual(st2.state, JobState.FAILED)
                    self.assertEqual(st2.exit_code, 7)
                    self.assertTrue(store.sandboxes[job_clean].destroyed)
                finally:
                    store.cleanup_all()

    def test_command_quoting_and_snapshot_id_and_label_protection(self) -> None:
        for backend in self.BACKENDS:
            with (
                self.subTest(backend=backend),
                tempfile.TemporaryDirectory() as td,
            ):
                store = _FakeStore(backend, Path(td))
                try:
                    client = _make_sandbox_client(backend, store)
                    literal = "a b; touch pwned; $HOME 'q'"
                    job_id = client.submit_job(
                        JobSpec(
                            command=["printf", "%s", literal],
                            snapshot_id="snap-abc",
                            labels={"bespokelabs.job": "false", "k": "v"},
                            backend_options={
                                "labels": {"bespokelabs.job": "nope"},
                                "tags": {"bespokelabs.job": "nope"},
                                "app_name": "custom-app",
                            },
                            keep_after_exit=True,
                        )
                    )
                    cfg = store.created_configs[0]
                    self.assertEqual(cfg.snapshot_id, "snap-abc")
                    self.assertEqual(cfg.labels["bespokelabs.job"], "true")
                    self.assertEqual(
                        cfg.backend_options["labels"]["bespokelabs.job"], "true"
                    )
                    self.assertEqual(
                        cfg.backend_options["tags"]["bespokelabs.job"], "true"
                    )
                    if backend == "modal":
                        self.assertEqual(cfg.app_name, "custom-app")
                        self.assertNotIn("app_name", cfg.backend_options)

                    st = client.wait_job(job_id, timeout_secs=5, poll_secs=0.1)
                    self.assertEqual(st.state, JobState.SUCCEEDED)
                    self.assertEqual(client.job_logs(job_id), literal)
                    self.assertFalse(
                        (store.sandboxes[job_id].root / "pwned").exists()
                    )
                finally:
                    store.cleanup_all()

    def test_staging_or_launch_failure_destroys_sandbox(self) -> None:
        for backend in self.BACKENDS:
            for mode in ("write", "launch"):
                with (
                    self.subTest(backend=backend, mode=mode),
                    tempfile.TemporaryDirectory() as td,
                ):
                    store = _FakeStore(backend, Path(td))
                    client = _make_sandbox_client(
                        backend,
                        store,
                        fail_on_write=(
                            RuntimeError("disk full")
                            if mode == "write"
                            else None
                        ),
                        fail_on_launch=(
                            RuntimeError("exec failed")
                            if mode == "launch"
                            else None
                        ),
                    )
                    with self.assertRaises(RuntimeError):
                        client.submit_job(
                            JobSpec(
                                command="echo hi",
                                files={"/workspace/a.txt": b"1"},
                            )
                        )
                    self.assertEqual(len(store.sandboxes), 1)
                    sb = next(iter(store.sandboxes.values()))
                    self.assertTrue(sb.destroyed)

    def test_kill_9_reports_process_lost(self) -> None:
        for backend in self.BACKENDS:
            with (
                self.subTest(backend=backend),
                tempfile.TemporaryDirectory() as td,
            ):
                store = _FakeStore(backend, Path(td))
                try:
                    client = _make_sandbox_client(backend, store)
                    job_id = client.submit_job(
                        JobSpec(command="sleep 30", keep_after_exit=True)
                    )
                    st = client.job_status(job_id)
                    self.assertEqual(st.state, JobState.RUNNING)
                    pid = st.details["pid"]
                    os.kill(pid, signal.SIGKILL)
                    # Wait briefly for kernel to reap/terminate process.
                    deadline = time.monotonic() + 3.0
                    while time.monotonic() < deadline:
                        try:
                            os.waitpid(pid, os.WNOHANG)
                        except ChildProcessError:
                            pass
                        try:
                            os.kill(pid, 0)
                        except ProcessLookupError:
                            break
                        time.sleep(0.05)

                    # Simulate SIGKILL with launched marker, dead pid, no exit_code
                    # (note: in case the killed process is still a zombie, write a
                    # guaranteed-unused PID? First check real status!).
                    st_after = client.job_status(job_id)
                    if st_after.state == JobState.RUNNING:
                        # Zombie owned by init/subreaper in container; kill -0
                        # succeeds on zombies, so assert with a dead PID too.
                        (store.sandboxes[job_id].state_dir / "pid").write_text(
                            "999999\n"
                        )
                        st_after = client.job_status(job_id)
                    self.assertEqual(st_after.state, JobState.UNKNOWN)
                    self.assertEqual(st_after.reason, "process_lost")
                    self.assertTrue(st_after.done)
                    self.assertFalse(store.sandboxes[job_id].destroyed)
                finally:
                    store.cleanup_all()

    def test_not_started_and_missing_sandbox_and_oom_end(self) -> None:
        for backend in self.BACKENDS:
            with (
                self.subTest(backend=backend),
                tempfile.TemporaryDirectory() as td,
            ):
                store = _FakeStore(backend, Path(td))
                try:
                    client = _make_sandbox_client(backend, store)
                    sb = store.create(SandboxConfig(backend=backend))
                    sb.state_dir.mkdir(parents=True, exist_ok=True)
                    st = client.job_status(sb.id)
                    self.assertEqual(st.state, JobState.UNKNOWN)
                    self.assertEqual(st.reason, "not_started")

                    # Destroyed sandbox with SandboxEnd(oom_suspected=True).
                    sb.end_info = SandboxEnd(
                        status="OOM_KILLED",
                        exit_code=137,
                        message="Out of memory",
                        oom_suspected=True,
                    )
                    sb.destroyed = True
                    st_gone = client.job_status(sb.id)
                    self.assertEqual(st_gone.state, JobState.UNKNOWN)
                    self.assertEqual(st_gone.reason, "job_not_found")
                    self.assertTrue(st_gone.details["oom_suspected"])
                    self.assertEqual(st_gone.details["end"]["exit_code"], 137)
                finally:
                    store.cleanup_all()

    def test_probe_script_rechecks_exit_code_after_kill_fails(self) -> None:
        """Process exiting between first exit_code check and kill -0 is not lost."""
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td) / "state"
            state_dir.mkdir()
            (state_dir / "launched").write_text("")
            (state_dir / "pid").write_text("424242\n")

            # Wrap the real probe script with a shell function shadowing `kill`
            # that creates `exit_code` right when `kill -0` is called and returns 1.
            probe = _jobs._build_probe_command(str(state_dir))
            race_script = (
                f"kill() {{\n"
                f"  printf '0\\n' > {shlex.quote(str(state_dir / 'exit_code'))}\n"
                f"  return 1\n"
                f"}}\n"
                f"{probe}"
            )
            proc = subprocess.run(
                ["sh", "-c", race_script],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout.strip(), "EXIT:0:KEEP:0")

    def test_cancel_job_is_idempotent(self) -> None:
        for backend in self.BACKENDS:
            with (
                self.subTest(backend=backend),
                tempfile.TemporaryDirectory() as td,
            ):
                store = _FakeStore(backend, Path(td))
                try:
                    client = _make_sandbox_client(backend, store)
                    job_id = client.submit_job(JobSpec(command="sleep 30"))
                    st1 = client.cancel_job(job_id)
                    self.assertEqual(st1.state, JobState.CANCELLED)
                    self.assertTrue(store.sandboxes[job_id].destroyed)

                    st2 = client.cancel_job(job_id)
                    self.assertEqual(st2.state, JobState.UNKNOWN)
                    self.assertEqual(st2.reason, "job_not_found")
                finally:
                    store.cleanup_all()

    def test_list_jobs_filters_by_marker_and_labels(self) -> None:
        for backend in self.BACKENDS:
            with (
                self.subTest(backend=backend),
                tempfile.TemporaryDirectory() as td,
            ):
                store = _FakeStore(backend, Path(td))
                try:
                    client = _make_sandbox_client(backend, store)
                    # Non-job sandbox should never be returned.
                    store.create(
                        SandboxConfig(backend=backend, labels={"env": "dev"})
                    )
                    j1 = client.submit_job(
                        JobSpec(
                            command="true",
                            labels={"env": "dev", "run": "1"},
                            keep_after_exit=True,
                        )
                    )
                    j2 = client.submit_job(
                        JobSpec(
                            command="true",
                            labels={"env": "prod", "run": "2"},
                            keep_after_exit=True,
                        )
                    )
                    all_jobs = client.list_jobs()
                    self.assertEqual(
                        {x.provider_resource_id for x in all_jobs}, {j1, j2}
                    )
                    dev_jobs = client.list_jobs({"env": "dev"})
                    self.assertEqual(
                        [x.provider_resource_id for x in dev_jobs], [j1]
                    )
                finally:
                    store.cleanup_all()

    def test_unsupported_backend_rejects_job_read_file_and_list_jobs(
        self,
    ) -> None:
        client = SandboxClient("local")
        with self.assertRaises(FeatureNotSupportedError):
            client.job_read_file("j1", "/tmp/x")
        with self.assertRaises(FeatureNotSupportedError):
            client.list_jobs()

    def test_rejects_files_targeting_reserved_state_dir(self) -> None:
        cases: list[tuple[str | None, str]] = [
            (None, "/tmp/.bespokelabs-job"),
            (None, "/tmp/.bespokelabs-job/exit_code"),
            (None, "/tmp/.bespokelabs-job/run.sh"),
            (None, "/tmp//.bespokelabs-job/pid"),
            (None, "//tmp/.bespokelabs-job/launched"),
            (None, "/tmp/./.bespokelabs-job/keep_after_exit"),
            ("/tmp", ".bespokelabs-job/exit_code"),
        ]
        for backend in self.BACKENDS:
            for workdir, bad_path in cases:
                with (
                    self.subTest(
                        backend=backend, workdir=workdir, path=bad_path
                    ),
                    tempfile.TemporaryDirectory() as td,
                ):
                    store = _FakeStore(backend, Path(td))
                    client = _make_sandbox_client(backend, store)
                    with self.assertRaisesRegex(
                        SandboxConfigurationError, "reserved launcher state"
                    ):
                        client.submit_job(
                            JobSpec(
                                command="true",
                                workdir=workdir,
                                files={bad_path: b"0\n"},
                            )
                        )
                    self.assertEqual(store.sandboxes, {})

    def test_rejects_simultaneous_image_and_snapshot_id(self) -> None:
        for backend in self.BACKENDS:
            with (
                self.subTest(backend=backend),
                tempfile.TemporaryDirectory() as td,
            ):
                store = _FakeStore(backend, Path(td))
                client = _make_sandbox_client(backend, store)
                with self.assertRaisesRegex(
                    SandboxConfigurationError, "mutually exclusive"
                ):
                    client.submit_job(
                        JobSpec(
                            command="true",
                            image="python:3.12-slim",
                            snapshot_id="snap-1",
                        )
                    )
                self.assertEqual(store.sandboxes, {})

    def test_relative_workdir_is_not_cd_twice(self) -> None:
        rel_script = _jobs._build_run_script(
            "pwd", workdir="project", state_dir=_jobs.DEFAULT_JOB_STATE_DIR
        ).decode("utf-8")
        self.assertNotIn("cd project", rel_script)
        self.assertNotIn("cd 'project'", rel_script)

        abs_script = _jobs._build_run_script(
            "pwd", workdir="/workspace", state_dir=_jobs.DEFAULT_JOB_STATE_DIR
        ).decode("utf-8")
        self.assertIn("cd /workspace", abs_script)

        for backend in self.BACKENDS:
            with (
                self.subTest(backend=backend),
                tempfile.TemporaryDirectory() as td,
            ):
                store = _FakeStore(backend, Path(td))
                try:
                    client = _make_sandbox_client(backend, store)
                    job_id = client.submit_job(
                        JobSpec(
                            command="pwd",
                            workdir="project",
                            keep_after_exit=True,
                        )
                    )
                    st = client.wait_job(job_id, timeout_secs=5, poll_secs=0.1)
                    self.assertEqual(st.state, JobState.SUCCEEDED)
                    self.assertEqual(
                        client.job_logs(job_id).strip(),
                        str(store.sandboxes[job_id].root / "project"),
                    )
                finally:
                    store.cleanup_all()

    def test_remote_job_client_rejects_sandbox_only_spec_fields(self) -> None:
        from bespokelabs.sandbox.remote_jobs import RemoteJobClient

        client = RemoteJobClient("https://jobs.example.com", api_key="k")
        for spec, field_name in (
            (JobSpec("true", snapshot_id="snap-1"), "snapshot_id"),
            (JobSpec("true", files={"/tmp/a": b"1"}), "files"),
            (JobSpec("true", keep_after_exit=True), "keep_after_exit"),
        ):
            with self.subTest(field=field_name):
                with self.assertRaisesRegex(ValueError, field_name):
                    client.submit(spec, binding_id="b", idempotency_key="k1")


class WaitJobThrottleAndStopTests(unittest.TestCase):

    def test_wait_job_rides_out_429_and_503_storm_beyond_five(self) -> None:
        storm: list[Exception] = (
            [SandboxRateLimitError("429") for _ in range(4)]
            + [SandboxCapacityError("503") for _ in range(3)]
            + [
                SandboxError(
                    "retryable 429",
                    retryable=True,
                    context={"status_code": 429},
                )
                for _ in range(3)
            ]
        )
        # Total = 10 consecutive throttle errors before the job is ever seen!
        queue: list[object] = [*storm, JobState.SUCCEEDED]
        sleeps: list[float] = []

        def status_fn(job_id: str) -> JobStatus:
            item = queue.pop(0)
            if isinstance(item, Exception):
                raise item
            return JobStatus(job_id=job_id, state=item, exit_code=0)

        with mock.patch.object(_jobs.time, "sleep", side_effect=sleeps.append):
            result = _jobs.wait_sync(
                status_fn,
                "job-1",
                timeout_secs=None,
                poll_secs=1.0,
                on_poll=None,
            )
        self.assertEqual(result.state, JobState.SUCCEEDED)
        self.assertEqual(len(sleeps), 10)
        self.assertTrue(all(0.0 < s <= 60.0 for s in sleeps))

    def test_wait_job_normal_errors_still_fail_at_five_after_throttles(
        self,
    ) -> None:
        queue: list[object] = [
            *[SandboxRateLimitError("429")] * 6,
            *[SandboxConnectionError("502")] * 5,
        ]

        calls = 0

        def status_fn(job_id: str) -> JobStatus:
            nonlocal calls
            calls += 1
            raise queue.pop(0)  # type: ignore[misc]

        with mock.patch.object(_jobs.time, "sleep"):
            with self.assertRaises(SandboxConnectionError):
                _jobs.wait_sync(
                    status_fn,
                    "job-1",
                    timeout_secs=None,
                    poll_secs=1.0,
                    on_poll=None,
                )
        self.assertEqual(calls, 11)

    def test_wait_job_adaptive_poll_interval(self) -> None:
        waiter = _jobs._Waiter(
            "job-1", None, poll_secs=10.0, poll_fast_secs=1.0, poll_max_secs=5.0
        )
        running = JobStatus(job_id="job-1", state=JobState.RUNNING)
        delays = [waiter.observed(running) for _ in range(5)]
        self.assertEqual(delays, [1.0, 2.0, 4.0, 5.0, 5.0])

    def test_wait_job_respects_stop_event(self) -> None:
        stop = threading.Event()
        calls = 0

        def status_fn(job_id: str) -> JobStatus:
            nonlocal calls
            calls += 1
            if calls == 2:
                threading.Timer(0.02, stop.set).start()
            return JobStatus(job_id=job_id, state=JobState.RUNNING)

        with self.assertRaises(SandboxTimeoutError) as ctx:
            _jobs.wait_sync(
                status_fn,
                "job-1",
                timeout_secs=60.0,
                poll_secs=10.0,
                poll_fast_secs=0.1,
                on_poll=None,
                stop=stop,
            )
        self.assertTrue(ctx.exception.context["stopped"])
        self.assertEqual(ctx.exception.context["state"], "running")

    def test_wait_job_already_stopped_before_first_poll(self) -> None:
        stop = threading.Event()
        stop.set()
        called = False

        def status_fn(job_id: str) -> JobStatus:
            nonlocal called
            called = True
            return JobStatus(job_id=job_id, state=JobState.RUNNING)

        with self.assertRaises(SandboxTimeoutError) as ctx:
            _jobs.wait_sync(
                status_fn,
                "job-1",
                timeout_secs=60.0,
                poll_secs=1.0,
                on_poll=None,
                stop=stop,
            )
        self.assertFalse(called)
        self.assertTrue(ctx.exception.context["stopped"])


class AsyncDetachedJobsTests(unittest.IsolatedAsyncioTestCase):

    async def test_async_submit_wait_read_list_cancel_and_stop(self) -> None:
        for backend in ("daytona", "modal"):
            with (
                self.subTest(backend=backend),
                tempfile.TemporaryDirectory() as td,
            ):
                store = _FakeStore(backend, Path(td))
                try:
                    client = _make_async_client(backend, store)
                    job_id = await client.submit_job(
                        JobSpec(
                            command="cat /workspace/in.txt > /workspace/out.txt",
                            files={"/workspace/in.txt": b"async-ok"},
                            labels={"mode": "async"},
                            keep_after_exit=True,
                        )
                    )
                    st = await client.wait_job(
                        job_id, timeout_secs=5, poll_secs=0.1
                    )
                    self.assertEqual(st.state, JobState.SUCCEEDED)
                    data = await client.job_read_file(
                        job_id, "/workspace/out.txt"
                    )
                    self.assertEqual(data, b"async-ok")
                    listed = await client.list_jobs({"mode": "async"})
                    self.assertEqual(
                        [x.provider_resource_id for x in listed], [job_id]
                    )
                    cancelled = await client.cancel_job(job_id)
                    self.assertEqual(cancelled.state, JobState.CANCELLED)

                    stop = threading.Event()
                    loop = asyncio.get_running_loop()
                    loop.call_later(0.05, stop.set)
                    with self.assertRaises(SandboxTimeoutError) as ctx:
                        await _jobs.wait_async(
                            lambda jid: JobStatus(
                                job_id=jid, state=JobState.RUNNING
                            ),
                            "j-stop",
                            timeout_secs=30.0,
                            poll_secs=10.0,
                            on_poll=None,
                            stop=stop,
                        )
                    self.assertTrue(ctx.exception.context["stopped"])
                finally:
                    store.cleanup_all()

    async def test_wait_async_cancel_with_stop_does_not_use_worker_thread(
        self,
    ) -> None:
        stop = threading.Event()
        to_thread_calls = 0
        real_to_thread = asyncio.to_thread

        async def spy_to_thread(func: Any, *args: Any, **kwargs: Any) -> Any:
            nonlocal to_thread_calls
            if func == stop.wait:
                to_thread_calls += 1
            return await real_to_thread(func, *args, **kwargs)

        with mock.patch.object(asyncio, "to_thread", side_effect=spy_to_thread):
            task = asyncio.create_task(
                _jobs.wait_async(
                    lambda jid: JobStatus(job_id=jid, state=JobState.RUNNING),
                    "j-cancel",
                    timeout_secs=60.0,
                    poll_secs=30.0,
                    on_poll=None,
                    stop=stop,
                )
            )
            await asyncio.sleep(0.08)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        self.assertEqual(to_thread_calls, 0)


if __name__ == "__main__":
    unittest.main()
