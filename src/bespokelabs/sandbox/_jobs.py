"""Detached jobs: backend lookup, wait loop, and sandbox job helpers.

A job runs one command to completion without the submitting process staying
attached, like an AWS Batch job.  Backends that support detached jobs
(``gcp_batch``, ``kubernetes``, ``daytona``, ``modal``) implement
:class:`SandboxJobBackend`.
Asking any other backend for a job raises :class:`FeatureNotSupportedError`.

``daytona`` and ``modal`` run detached jobs inside a sandbox using the shared
launcher/probe helpers in this module, storing minimal state files (PID,
launched marker, atomic exit code, combined log, and optional keep-after-exit
marker) in a dedicated directory inside the sandbox.

The wait loop rides out transient provider read failures: a few consecutive
failures are tolerated before the job has been seen alive; once seen alive,
failures are tolerated until the caller's deadline.  Retryable rate-limit and
capacity errors (e.g. HTTP 429/503) back off with jitter and never count
toward the consecutive failure budget.
"""

from __future__ import annotations

import asyncio
import inspect
import logging
import math
import posixpath
import random
import shlex
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import asdict
from typing import Any

from bespokelabs.sandbox.exceptions import (
    BackendNotInstalledError,
    ErrorCode,
    FeatureNotSupportedError,
    SandboxAuthenticationError,
    SandboxCapacityError,
    SandboxConfigurationError,
    SandboxError,
    SandboxExecutionError,
    SandboxNotFoundError,
    SandboxPathNotFoundError,
    SandboxRateLimitError,
    SandboxTimeoutError,
)
from bespokelabs.sandbox.types import (
    JobSpec,
    JobState,
    JobStatus,
    NetworkPolicy,
    SandboxConfig,
    SandboxEnd,
    SandboxListing,
)

logger = logging.getLogger(__name__)

# Wait-loop tolerance: consecutive failed provider reads tolerated before the
# job has been seen alive, and the ceiling on the backoff between them.
_PROVIDER_READ_ATTEMPTS = 5
_PROVIDER_READ_MAX_BACKOFF = 60.0

# Label stamped on every sandbox-backed detached job so list_jobs can find it.
DETACHED_JOB_LABEL_KEY = "bespokelabs.job"
DETACHED_JOB_LABEL_VALUE = "true"

# Default directory inside a sandbox holding detached-job launcher state.
DEFAULT_JOB_STATE_DIR = "/tmp/.bespokelabs-job"

# Bounded timeout (seconds) used for control-plane probes, logs, and cleanup.
_CONTROL_OP_TIMEOUT_SECS = 30.0

# Errors no amount of retrying fixes; the wait loop raises them at once.
_FATAL_ERRORS = (
    SandboxConfigurationError,
    SandboxAuthenticationError,
    BackendNotInstalledError,
    FeatureNotSupportedError,
)


def check_supports_jobs(backend_name: str, backend_cls: type, op: str) -> None:
    """Raise unless *backend_cls* supports detached jobs.

    Checked on the class, so it needs no backend SDK installed (and a mock
    instance does not qualify by accident).
    """
    if not callable(getattr(backend_cls, "submit_job", None)):
        raise FeatureNotSupportedError(
            f"The '{backend_name}' backend does not support jobs; "
            "use SandboxClient('gcp_batch'), SandboxClient('kubernetes'), "
            "SandboxClient('daytona'), or SandboxClient('modal')",
            backend=backend_name,
            op=op,
        )


def job_runner(backend_name: str, backend_client: Any, op: str) -> Any:
    """Return the backend client if it supports detached jobs, else raise."""
    check_supports_jobs(backend_name, type(backend_client), op)
    return backend_client


# -- Wait loop -----------------------------------------------------------------


def _is_finite_positive(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(value) and value > 0


def _is_throttle_error(exc: Exception) -> bool:
    """Return True for retryable rate-limit or capacity errors."""
    if isinstance(exc, (SandboxRateLimitError, SandboxCapacityError)):
        return True
    if isinstance(exc, SandboxError) and exc.retryable:
        if exc.code in (ErrorCode.RATE_LIMITED, ErrorCode.CAPACITY_UNAVAILABLE):
            return True
        status = exc.context.get("status_code")
        if status is None:
            status = exc.context.get("http_status")
        if status in (429, 503):
            return True
    return False


class _Waiter:
    """Polling policy shared by the sync and async ``wait_job``."""

    def __init__(
        self,
        job_id: str,
        timeout_secs: float | None,
        poll_secs: float,
        *,
        poll_max_secs: float | None = None,
        poll_fast_secs: float | None = None,
    ) -> None:
        if timeout_secs is not None and timeout_secs < 0:
            raise SandboxConfigurationError("timeout_secs must be >= 0")
        if poll_fast_secs is not None and not _is_finite_positive(
            poll_fast_secs
        ):
            raise SandboxConfigurationError(
                "poll_fast_secs must be a finite number > 0"
            )
        if poll_max_secs is not None and not _is_finite_positive(poll_max_secs):
            raise SandboxConfigurationError(
                "poll_max_secs must be a finite number > 0"
            )
        base_poll = max(0.1, float(poll_secs))
        start_poll = (
            max(0.1, float(poll_fast_secs))
            if poll_fast_secs is not None
            else base_poll
        )
        if poll_max_secs is not None:
            max_poll = max(0.1, float(poll_max_secs))
            if max_poll < start_poll:
                raise SandboxConfigurationError(
                    "poll_max_secs must be >= the initial poll interval"
                )
        else:
            max_poll = max(start_poll, base_poll)
        self._job_id = job_id
        self._timeout = timeout_secs
        self._deadline = (
            None if timeout_secs is None else time.monotonic() + timeout_secs
        )
        self._poll = base_poll
        self._current_poll = start_poll
        self._poll_max = max_poll
        self._failures = 0
        self._throttle_failures = 0
        self._observed = False
        self._last: JobStatus | None = None

    def _remaining(self) -> float | None:
        if self._deadline is None:
            return None
        return self._deadline - time.monotonic()

    def _timeout_error(self) -> SandboxTimeoutError:
        state = self._last.state.value if self._last else "unobserved"
        return SandboxTimeoutError(
            f"Timed out after {self._timeout}s waiting for the job; "
            f"last state: {state}",
            op="wait_job",
            context={"job_id": self._job_id, "state": state},
        )

    def stopped_error(self) -> SandboxTimeoutError:
        """Build the error raised when the caller's ``stop`` event is set."""
        state = self._last.state.value if self._last else "unobserved"
        return SandboxTimeoutError(
            f"Stopped waiting for the job; last state: {state}",
            op="wait_job",
            context={"job_id": self._job_id, "state": state, "stopped": True},
        )

    def observed(self, status: JobStatus) -> float | None:
        """Record a status; the delay before the next poll, or ``None`` if done."""
        self._failures = 0
        self._throttle_failures = 0
        self._last = status
        if status.done:
            return None
        self._observed = True
        remaining = self._remaining()
        if remaining is not None and remaining <= 0:
            raise self._timeout_error()
        delay = self._current_poll
        if self._current_poll < self._poll_max:
            self._current_poll = min(self._poll_max, self._current_poll * 2)
        return delay if remaining is None else min(delay, remaining)

    def failed(self, exc: Exception) -> float:
        """Record a failed read; the delay before retrying, or raise."""
        if isinstance(exc, _FATAL_ERRORS):
            raise exc
        remaining = self._remaining()
        if remaining is not None and remaining <= 0:
            if self._observed:
                raise self._timeout_error() from exc
            raise exc
        if _is_throttle_error(exc):
            self._throttle_failures += 1
            logger.info(
                "Job status read throttled (%d in a row); backing off: %s",
                self._throttle_failures,
                exc,
            )
            index = min(self._throttle_failures, _PROVIDER_READ_ATTEMPTS) - 1
            cap = min(_PROVIDER_READ_MAX_BACKOFF, self._poll * 2**index)
            delay = cap * (0.5 + 0.5 * random.random())
            return (
                delay if remaining is None else max(0.0, min(delay, remaining))
            )
        self._failures += 1
        if self._failures >= _PROVIDER_READ_ATTEMPTS and not self._observed:
            raise exc
        logger.info(
            "Job status read failed (%d in a row); retrying: %s",
            self._failures,
            exc,
        )
        index = min(self._failures, _PROVIDER_READ_ATTEMPTS) - 1
        delay = min(_PROVIDER_READ_MAX_BACKOFF, self._poll * 2**index)
        return delay if remaining is None else max(0.0, min(delay, remaining))


def _sleep_sync(delay: float, stop: threading.Event | None) -> bool:
    """Sleep for *delay* seconds; return True if interrupted by *stop*."""
    if stop is None:
        time.sleep(delay)
        return False
    return stop.wait(timeout=delay)


_ASYNC_STOP_SLICE_SECS = 0.05


async def _sleep_async(delay: float, stop: threading.Event | None) -> bool:
    """Async sleep for *delay* seconds; return True if interrupted by *stop*."""
    if stop is None:
        await asyncio.sleep(delay)
        return False
    deadline = time.monotonic() + delay
    while True:
        if stop.is_set():
            return True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return False
        await asyncio.sleep(min(remaining, _ASYNC_STOP_SLICE_SECS))


def wait_sync(
    status_fn: Callable[[str], JobStatus],
    job_id: str,
    *,
    timeout_secs: float | None,
    poll_secs: float,
    on_poll: Callable[[JobStatus], Any] | None,
    poll_max_secs: float | None = None,
    poll_fast_secs: float | None = None,
    stop: threading.Event | None = None,
) -> JobStatus:
    waiter = _Waiter(
        job_id,
        timeout_secs,
        poll_secs,
        poll_max_secs=poll_max_secs,
        poll_fast_secs=poll_fast_secs,
    )
    while True:
        if stop is not None and stop.is_set():
            raise waiter.stopped_error()
        try:
            status = status_fn(job_id)
        except Exception as exc:
            delay = waiter.failed(exc)
            if _sleep_sync(delay, stop):
                raise waiter.stopped_error() from exc
            continue
        if on_poll is not None:
            on_poll(status)
        delay = waiter.observed(status)
        if delay is None:
            return status
        if _sleep_sync(delay, stop):
            raise waiter.stopped_error()


async def wait_async(
    status_fn: Callable[[str], JobStatus],
    job_id: str,
    *,
    timeout_secs: float | None,
    poll_secs: float,
    on_poll: Callable[[JobStatus], Any] | None,
    poll_max_secs: float | None = None,
    poll_fast_secs: float | None = None,
    stop: threading.Event | None = None,
) -> JobStatus:
    waiter = _Waiter(
        job_id,
        timeout_secs,
        poll_secs,
        poll_max_secs=poll_max_secs,
        poll_fast_secs=poll_fast_secs,
    )
    while True:
        if stop is not None and stop.is_set():
            raise waiter.stopped_error()
        try:
            status = await asyncio.to_thread(status_fn, job_id)
        except Exception as exc:
            delay = waiter.failed(exc)
            if await _sleep_async(delay, stop):
                raise waiter.stopped_error() from exc
            continue
        if on_poll is not None:
            outcome = on_poll(status)
            if inspect.isawaitable(outcome):
                await outcome
        delay = waiter.observed(status)
        if delay is None:
            return status
        if await _sleep_async(delay, stop):
            raise waiter.stopped_error()


# -- Sandbox-backed detached jobs (Daytona, Modal) ----------------------------


def _build_run_script(
    command: str | list[str],
    *,
    workdir: str | None,
    state_dir: str,
) -> bytes:
    """Build a POSIX ``sh`` wrapper that atomically records the exit code."""
    q_dir = shlex.quote(state_dir)
    if isinstance(command, list):
        cmd_line = " ".join(shlex.quote(part) for part in command)
    else:
        cmd_line = f"sh -c {shlex.quote(command)}"
    lines = [
        "#!/bin/sh",
        f"_d={q_dir}",
        '_record() { printf "%s\\n" "$1" > "$_d/exit_code.tmp.$$" '
        '&& mv -f "$_d/exit_code.tmp.$$" "$_d/exit_code"; }',
    ]
    # Relative workdirs are already applied by the sandbox backend (Daytona's
    # cwd=self._workdir, Modal's Sandbox.create(workdir=...)); only emit cd for
    # absolute paths so we never cd into a relative workdir twice.
    if workdir and posixpath.isabs(workdir):
        lines.append(
            f'cd {shlex.quote(workdir)} || {{ rc=$?; _record "$rc"; '
            'exit "$rc"; }'
        )
    lines.extend(
        [
            cmd_line,
            "rc=$?",
            '_record "$rc"',
            'exit "$rc"',
        ]
    )
    return ("\n".join(lines) + "\n").encode("utf-8")


def _build_launch_command(state_dir: str) -> str:
    """Build the POSIX ``sh`` command that starts ``run.sh`` detached."""
    q_dir = shlex.quote(state_dir)
    return (
        f"_d={q_dir}\n"
        "if command -v nohup >/dev/null 2>&1; then\n"
        '  nohup sh "$_d/run.sh" </dev/null >"$_d/output.log" 2>&1 &\n'
        "else\n"
        '  (trap "" HUP; exec sh "$_d/run.sh") '
        '</dev/null >"$_d/output.log" 2>&1 &\n'
        "fi\n"
        "pid=$!\n"
        'printf "%s\\n" "$pid" > "$_d/pid.tmp" '
        '&& mv -f "$_d/pid.tmp" "$_d/pid"\n'
        ': > "$_d/launched"\n'
    )


def _build_probe_command(state_dir: str) -> str:
    """Build the POSIX ``sh`` probe that inspects detached-job state files."""
    q_dir = shlex.quote(state_dir)
    return (
        f"_d={q_dir}\n"
        "keep=0\n"
        '[ -f "$_d/keep_after_exit" ] && keep=1\n'
        'if [ -f "$_d/exit_code" ]; then\n'
        '  rc=$(cat "$_d/exit_code" 2>/dev/null)\n'
        '  printf "EXIT:%s:KEEP:%s\\n" "$rc" "$keep"\n'
        "  exit 0\n"
        "fi\n"
        'if [ ! -f "$_d/launched" ] && [ ! -f "$_d/pid" ]; then\n'
        '  printf "NOT_STARTED:KEEP:%s\\n" "$keep"\n'
        "  exit 0\n"
        "fi\n"
        'pid=$(cat "$_d/pid" 2>/dev/null)\n'
        'if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then\n'
        '  printf "RUNNING:%s:KEEP:%s\\n" "$pid" "$keep"\n'
        "  exit 0\n"
        "fi\n"
        'if [ -f "$_d/exit_code" ]; then\n'
        '  rc=$(cat "$_d/exit_code" 2>/dev/null)\n'
        '  printf "EXIT:%s:KEEP:%s\\n" "$rc" "$keep"\n'
        "  exit 0\n"
        "fi\n"
        'printf "PROCESS_LOST:KEEP:%s\\n" "$keep"\n'
    )


def _end_details(exc: SandboxNotFoundError) -> dict[str, Any]:
    """Extract optional ``SandboxEnd`` metadata from a not-found error."""
    end = exc.context.get("end")
    if end is None:
        return {}
    if isinstance(end, SandboxEnd):
        return {"end": asdict(end), "oom_suspected": end.oom_suspected}
    return {"end": end}


def _best_effort_terminate(control: Any, job_id: str) -> None:
    """Terminate a sandbox after reading terminal status, ignoring misses."""
    try:
        control.terminate(job_id, timeout=_CONTROL_OP_TIMEOUT_SECS)
    except SandboxNotFoundError:
        pass
    except Exception:
        logger.warning(
            "Failed to clean up finished job sandbox %s",
            job_id,
            exc_info=True,
        )


def _require_job_id(job_id: str, *, backend: str, op: str) -> None:
    if not isinstance(job_id, str) or not job_id.strip():
        raise SandboxConfigurationError(
            f"{op} requires a non-empty job_id",
            backend=backend,
            op=op,
        )


def _build_sandbox_config(backend: str, spec: JobSpec) -> SandboxConfig:
    options = dict(spec.backend_options) if spec.backend_options else {}
    app_name: str | None = None
    if backend == "modal" and isinstance(options.get("app_name"), str):
        app_name = options.pop("app_name")

    # Preserve caller labels and ensure the detached-job marker cannot be
    # overwritten by backend_options["labels"] / backend_options["tags"].
    labels = dict(spec.labels) if spec.labels else {}
    labels[DETACHED_JOB_LABEL_KEY] = DETACHED_JOB_LABEL_VALUE
    for opt_key in ("labels", "tags"):
        extra = options.get(opt_key)
        if isinstance(extra, dict):
            options[opt_key] = {
                **extra,
                DETACHED_JOB_LABEL_KEY: DETACHED_JOB_LABEL_VALUE,
            }

    network = None if spec.allow_internet else NetworkPolicy(mode="none")
    return SandboxConfig(
        backend=backend,
        cpu=spec.cpu,
        memory_mb=int(spec.memory_mb),
        disk_mb=int(spec.disk_mb) if spec.disk_mb is not None else None,
        gpu=spec.gpu,
        timeout_secs=int(spec.timeout_secs),
        timeout_secs_explicit=True,
        image=spec.image,
        env_vars=dict(spec.env_vars) if spec.env_vars else {},
        allow_internet=spec.allow_internet,
        app_name=app_name,
        snapshot_id=spec.snapshot_id,
        workdir=spec.workdir,
        backend_options=options,
        network=network,
        labels=labels,
    )


def _normalize_posix_path(path: str) -> str:
    norm = posixpath.normpath(path)
    if norm.startswith("//"):
        norm = "/" + norm.lstrip("/")
    return norm


def sandbox_submit_job(
    client: Any,
    spec: JobSpec,
    *,
    backend: str,
    state_dir: str = DEFAULT_JOB_STATE_DIR,
) -> str:
    """Create a sandbox, stage ``spec.files``, and launch ``spec.command``."""
    if spec.image is not None and spec.snapshot_id is not None:
        raise SandboxConfigurationError(
            "JobSpec.image and JobSpec.snapshot_id are mutually exclusive",
            backend=backend,
            op="submit_job",
        )
    norm_state_dir = _normalize_posix_path(state_dir)
    state_prefix = norm_state_dir.rstrip("/") + "/"
    dirs = {state_dir}
    staged: list[tuple[str, bytes]] = []
    for path, data in (spec.files or {}).items():
        target = (
            posixpath.join(spec.workdir, path)
            if spec.workdir and not path.startswith("/")
            else path
        )
        norm_target = _normalize_posix_path(target)
        if norm_target == norm_state_dir or norm_target.startswith(
            state_prefix
        ):
            raise SandboxConfigurationError(
                f"JobSpec.files path {path!r} targets reserved launcher state "
                f"directory {state_dir!r}",
                backend=backend,
                op="submit_job",
            )
        parent = posixpath.dirname(target)
        if parent and parent not in ("/", "."):
            dirs.add(parent)
        staged.append((target, data))

    config = _build_sandbox_config(backend, spec)
    session = client.create(config)
    try:
        job_id = session.provider_resource_id
        if not job_id:
            raise SandboxExecutionError(
                f"{backend} sandbox did not return a provider resource id",
                backend=backend,
                op="submit_job",
            )

        mkdir_cmd = "mkdir -p " + " ".join(shlex.quote(d) for d in sorted(dirs))
        mkdir_res = session.execute_command("sh", ["-c", mkdir_cmd])
        if mkdir_res.exit_code != 0:
            raise SandboxExecutionError(
                f"Failed to prepare job directories: "
                f"{mkdir_res.stderr or mkdir_res.stdout}",
                backend=backend,
                op="submit_job",
                context={"exit_code": mkdir_res.exit_code},
            )

        for target, data in staged:
            session.write_file(target, data)

        run_script = _build_run_script(
            spec.command, workdir=spec.workdir, state_dir=state_dir
        )
        session.write_file(f"{state_dir}/run.sh", run_script)
        if spec.keep_after_exit:
            session.write_file(f"{state_dir}/keep_after_exit", b"1\n")

        launch_res = session.execute_command(
            "sh", ["-c", _build_launch_command(state_dir)]
        )
        if launch_res.exit_code != 0:
            raise SandboxExecutionError(
                f"Failed to launch detached job: "
                f"{launch_res.stderr or launch_res.stdout}",
                backend=backend,
                op="submit_job",
                context={"exit_code": launch_res.exit_code},
            )
        return str(job_id)
    except BaseException:
        try:
            session.destroy()
        except Exception:
            logger.warning(
                "Failed to destroy %s sandbox after submit_job failure",
                backend,
                exc_info=True,
            )
        raise


def sandbox_job_status(
    control: Any,
    job_id: str,
    *,
    backend: str,
    state_dir: str = DEFAULT_JOB_STATE_DIR,
) -> JobStatus:
    """Probe a detached job's state using a bounded control client."""
    _require_job_id(job_id, backend=backend, op="job_status")
    try:
        result = control.execute_command(
            job_id,
            "sh",
            args=["-c", _build_probe_command(state_dir)],
            timeout=_CONTROL_OP_TIMEOUT_SECS,
        )
    except SandboxNotFoundError as exc:
        return JobStatus(
            job_id=job_id,
            state=JobState.UNKNOWN,
            reason="job_not_found",
            details=_end_details(exc),
        )

    lines = [
        line.strip()
        for line in (result.stdout or "").splitlines()
        if line.strip()
    ]
    if result.exit_code != 0 or not lines:
        raise SandboxExecutionError(
            f"Unexpected output probing detached job {job_id}",
            backend=backend,
            op="job_status",
            context={
                "exit_code": result.exit_code,
                "stdout": result.stdout,
                "stderr": result.stderr,
            },
        )
    marker = lines[-1]
    parts = marker.split(":")
    keep = len(parts) >= 2 and parts[-2] == "KEEP" and parts[-1] == "1"

    if parts[0] == "EXIT" and len(parts) == 4 and parts[2] == "KEEP":
        try:
            exit_code = int(parts[1].strip())
        except ValueError as exc:
            raise SandboxExecutionError(
                f"Invalid exit code in job probe for {job_id}: {marker!r}",
                backend=backend,
                op="job_status",
            ) from exc
        state = JobState.SUCCEEDED if exit_code == 0 else JobState.FAILED
        if not keep:
            _best_effort_terminate(control, job_id)
        return JobStatus(job_id=job_id, state=state, exit_code=exit_code)

    if parts[0] == "RUNNING" and len(parts) == 4 and parts[2] == "KEEP":
        details: dict[str, Any] = {}
        try:
            details["pid"] = int(parts[1].strip())
        except ValueError:
            details["pid"] = parts[1].strip()
        return JobStatus(job_id=job_id, state=JobState.RUNNING, details=details)

    if parts[0] == "NOT_STARTED" and len(parts) == 3 and parts[1] == "KEEP":
        return JobStatus(
            job_id=job_id, state=JobState.UNKNOWN, reason="not_started"
        )

    if parts[0] == "PROCESS_LOST" and len(parts) == 3 and parts[1] == "KEEP":
        if not keep:
            _best_effort_terminate(control, job_id)
        return JobStatus(
            job_id=job_id, state=JobState.UNKNOWN, reason="process_lost"
        )

    raise SandboxExecutionError(
        f"Unrecognized job probe response for {job_id}: {marker!r}",
        backend=backend,
        op="job_status",
    )


def sandbox_cancel_job(control: Any, job_id: str, *, backend: str) -> JobStatus:
    """Terminate a detached job's sandbox (idempotent if already gone)."""
    _require_job_id(job_id, backend=backend, op="cancel_job")
    try:
        control.terminate(job_id, timeout=_CONTROL_OP_TIMEOUT_SECS)
    except SandboxNotFoundError as exc:
        return JobStatus(
            job_id=job_id,
            state=JobState.UNKNOWN,
            reason="job_not_found",
            details=_end_details(exc),
        )
    return JobStatus(job_id=job_id, state=JobState.CANCELLED)


def sandbox_job_logs(
    control: Any,
    job_id: str,
    tail: int | None = None,
    *,
    backend: str,
    state_dir: str = DEFAULT_JOB_STATE_DIR,
) -> str:
    """Read combined stdout/stderr captured by the detached-job launcher."""
    _require_job_id(job_id, backend=backend, op="job_logs")
    if tail is not None and tail < 0:
        raise SandboxConfigurationError(
            "tail must be >= 0", backend=backend, op="job_logs"
        )
    if tail == 0:
        return ""
    try:
        raw = control.read_file(
            job_id, f"{state_dir}/output.log", timeout=_CONTROL_OP_TIMEOUT_SECS
        )
    except SandboxPathNotFoundError:
        return ""
    text = raw.decode("utf-8", errors="replace")
    if tail is not None:
        lines = text.splitlines()
        return "".join(f"{line}\n" for line in lines[-tail:])
    return text


def sandbox_job_read_file(
    control: Any, job_id: str, path: str, *, backend: str
) -> bytes:
    """Read a file from a detached job's sandbox."""
    _require_job_id(job_id, backend=backend, op="job_read_file")
    if not isinstance(path, str) or not path.strip():
        raise SandboxConfigurationError(
            "job_read_file requires a non-empty path",
            backend=backend,
            op="job_read_file",
        )
    return control.read_file(job_id, path, timeout=_CONTROL_OP_TIMEOUT_SECS)


def sandbox_list_jobs(
    client: Any,
    *,
    labels: Mapping[str, str] | None = None,
    backend: str | None = None,
) -> list[SandboxListing]:
    """List sandboxes matching the detached-job marker and optional labels."""
    merged: dict[str, str] = {}
    if labels is not None:
        for key, value in dict(labels).items():
            k = str(key)
            v = str(value)
            if not k or not v:
                raise SandboxConfigurationError(
                    "list_jobs label keys and values must be non-empty",
                    backend=backend,
                    op="list_jobs",
                )
            merged[k] = v
    merged[DETACHED_JOB_LABEL_KEY] = DETACHED_JOB_LABEL_VALUE
    return client.list_sandboxes(merged)
