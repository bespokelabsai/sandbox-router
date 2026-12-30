# Python SDK reference

[Back to README](../README.md)

For a complete first workflow, see [process a file in a sandbox](../README.md#process-a-file-in-a-sandbox). Agent execution and presets are covered in the [agent guide](AGENT_GUIDE.md).

**On this page**

- [API Reference](#api-reference)
- [Creating a Sandbox](#creating-a-sandbox)
- [Building from a Dockerfile](#building-from-a-dockerfile)
- [Executing Code](#executing-code)
- [Running Shell Commands](#running-shell-commands)
- [Structured output](#structured-output)
- [File Operations](#file-operations)
- [Exposing ports](#exposing-ports)
- [Declarative workspaces](#declarative-workspaces)
- [Errors](#errors)
- [Workspace convenience arguments](#workspace-convenience-arguments)
- [Network policy](#network-policy)
- [Backend-specific options](#backend-specific-options)
- [Session state (resume)](#session-state-resume)
- [Listing sandboxes by label](#listing-sandboxes-by-label)
- [Detached jobs (Google Cloud Batch)](#detached-jobs-google-cloud-batch)
- [Snapshots](#snapshots)
- [Lifecycle](#lifecycle)
- [Reusing a client across many sandboxes](#reusing-a-client-across-many-sandboxes)
- [Async](#async)
- [Exceptions](#exceptions)
- [Lifecycle telemetry](#lifecycle-telemetry)

## API Reference

### Creating a Sandbox

```python
from bespokelabs.sandbox import Sandbox

sb = Sandbox(
    "local",              # "local" | "safehouse" | "docker" | "ray" | "daytona" | "tensorlake" | "modal" | "runpod" | "e2b" | "phron" | "boxd" | "kubernetes"
    preset=None,          # Preset name or SandboxPreset object
    cpu=1.0,              # vCPUs (Tensorlake, Modal, Docker, Daytona, RunPod, boxd, Phron)
    memory_mb=1024,       # RAM in MB (Tensorlake, Modal, Docker, Daytona, RunPod, boxd, Phron)
    disk_mb=None,         # Disk in MB (Daytona, RunPod, Tensorlake, Kubernetes, Maritime, Phron)
    gpu=None,             # GPU type/count (Modal, RunPod, Tensorlake)
    timeout_secs=None,    # Omitted: preset default, otherwise 600 seconds
    cpu_limit=None,       # Optional CPU burst/upper limit (>= cpu; Modal)
    memory_limit_mb=None, # Optional memory upper limit in MiB (>= memory_mb; Modal)
    gpu_exact=True,       # Pin ambiguous GPU specs on Modal (e.g. "H100" -> "H100!")
    idle_timeout_secs=None, # Portable idle-stop timeout in seconds (Daytona, Modal)
    delete_on_stop=None,  # Delete sandbox automatically when stopped (Daytona)
    ready_timeout_secs=None, # Optional wait-until-ready deadline in seconds
    image=None,           # OCI image, or Tensorlake project image name
    dockerfile=None,      # Local Dockerfile to build instead of image (Docker, Daytona, Modal, Kubernetes)
    context_dir=None,     # Build context for dockerfile (default: its directory)
    template=None,        # Template ID (E2B, Phron, RunPod)
    env_vars=None,        # dict of environment variables
    allow_internet=True,  # Legacy best-effort flag; prefer network= (see Network policy)
    network=None,         # NetworkPolicy: enforced egress policy, or an error
    app_name=None,        # App name (Modal)
    snapshot_id=None,     # Restore from snapshot (Tensorlake, Modal, Daytona, boxd)
    workdir=None,         # Sandbox root or command working directory
    docker=False,         # Request Docker-in-sandbox (Daytona, Kubernetes)
    labels=None,          # dict[str, str] forwarded to provider-native metadata
    name=None,            # Optional portable sandbox name (Daytona, Modal)
    backend_options=None, # dict merged into the backend's native create call
    files=None,           # {path: bytes|str} written into the sandbox on create
    git_repo=None,        # repo URL cloned into the sandbox on create
    git_ref=None,         # branch/tag for git_repo
    workspace=None,       # Manifest of files/dirs/repos to materialize on create
)
```

Not every backend uses every parameter. Most unsupported parameters are
ignored; a backend rejects values it cannot safely honor, such as network
isolation on RunPod or `docker=True` on backends without
`BackendCapabilities.docker`.

- **`docker=True`:** Supported on **Daytona** (Sysbox) and **Kubernetes** (sets
  `securityContext.privileged=True` unless explicitly overridden in
  `backend_options`). Raises `FeatureNotSupportedError` on other backends.
- **`labels`:** Portable `dict[str, str]` forwarded to provider-native metadata
  on **Daytona** (`labels`), **Kubernetes** (`labels`), **Modal** (`tags`, at
  most 10 tags per sandbox — validated before creating), and **E2B** and
  **Phron** (`metadata`). On **Daytona** and **Modal**, values that exceed 63 characters
  or contain disallowed characters are deterministically normalized (sanitized
  to `-`, truncated, and suffixed with `-<8-hex-sha256>` of the raw UTF-8
  value so colliding prefixes remain distinct), while already-valid short
  values are sent unchanged. Entries inside `backend_options` merge on top of
  `labels`. Inspect `BackendCapabilities.max_labels` and
  `BackendCapabilities.label_value_pattern` for backend limits (`None` when
  unspecified).
- **`name`:** Optional non-empty portable sandbox name forwarded to **Daytona**
  (`name`, lowercase `[a-z0-9-]` up to 63 characters) and **Modal** (`name`,
  `[A-Za-z0-9._-]` up to 63 characters). Already-valid short names are sent
  unchanged; names that are too long or contain disallowed characters are
  deterministically normalized with the same `-<8-hex-sha256>` suffix. Explicit
  `backend_options["name"]` overrides `name`.
- **`idle_timeout_secs` and `delete_on_stop`:** Portable lifecycle options
  (validated as positive finite seconds and `bool | None`). On **Daytona**,
  `idle_timeout_secs` sets `auto_stop_interval` rounded up to whole minutes
  (minimum `1`, overriding both the `240` min default and the `0` set by an
  explicit `timeout_secs`), and `delete_on_stop` sets `ephemeral` (skipping the
  `auto_delete_interval=60` default). Explicit entries in `backend_options`
  still take precedence. On **Modal**, `idle_timeout_secs` sets `idle_timeout`.
- **`cpu_limit` and `memory_limit_mb`:** Optional upper resource limits (must
  be `>= cpu` and `>= memory_mb`, respectively). On **Modal**, they are passed
  as `(cpu, cpu_limit)` and `(memory_mb, memory_limit_mb)`. When
  `cpu_limit > cpu`, Modal sets `OMP_NUM_THREADS`, `OPENBLAS_NUM_THREADS`,
  `MKL_NUM_THREADS`, `NUMEXPR_NUM_THREADS`, and `VECLIB_MAXIMUM_THREADS` to
  `str(int(cpu_limit))` via `setdefault` so caller-supplied `env_vars` win.
- **`estimate_compute_cost` and `bespokelabs.sandbox.pricing`:**
  `pricing.cost_per_second(backend, vcpu=1.0, ram_gib=1.0, *, gpu=None, gpu_count=1, disk_gib=None, tier="sandbox")`
  (and `Decimal`-backed `pricing.cost_per_hour_usd(...)`) compute bundled
  estimates including `tiers[tier]` overrides (such as Modal's sandbox-tier
  CPU/RAM rates), normalized GPU rates (e.g. `"H100!"`, `"H100:2"`), and disk
  above `free_disk_gib` (e.g. Daytona's 5 GiB free allowance).
  `Sandbox.estimate_compute_cost(elapsed_secs)` uses the *requested* `cpu` and
  `memory_mb` (not `cpu_limit` or `memory_limit_mb`), plus effective `gpu`
  (including `backend_options["gpu"]` overrides) and `disk_mb` at
  `tier="sandbox"`.
- **`gpu_exact`:** Defaults to `True`. On **Modal**, pins ambiguous GPU specs
  to exact cards (`"H100"` → `"H100!"`, `"H100:2"` → `"H100!:2"`, `"A100"` →
  `"A100-40GB"`, `"A100:2"` → `"A100-40GB:2"`) while leaving explicit specs
  (`"H100!"`, `"A100-80GB"`, `"L40S"`, `"any"`) untouched. Set
  `gpu_exact=False` to pass the validated GPU string without pinning. Invalid
  Modal GPU syntax raises `SandboxConfigurationError`.
- **`workdir`:** Forwarded to `modal.Sandbox.create(workdir=...)` on Modal in
  addition to the other backends listed in `SandboxConfig`.
- **`ready_timeout_secs`:** When set on `Sandbox(...)`,
  `SandboxClient.create(...)`, `AsyncSandbox.create(...)`, or
  `AsyncSandboxClient.create(...)`, waits up to that many seconds for the newly
  created sandbox to accept commands before running preset setup or workspace
  materialization. On **Modal**, delegates to `ModalControl.wait_ready(...)`
  (raising `SandboxCapacityError` with `context["requested_gpu"]` when never
  scheduled, or `SandboxCreationError(outcome=ErrorOutcome.UNKNOWN,
  retryable=True)` when scheduled/unknown and unresponsive). On other backends
  that support commands, retries a no-op `true` command with backoff. If
  readiness fails or times out, the newly created sandbox is destroyed before
  re-raising.
- **`BackendCapabilities.signed_url_transfer`:** Defaults to `False` (for
  example on `monty` and `gcp_batch`). Set to `True` on command-capable
  backends with outbound network access. At runtime, the control plane reports
  effective support as `True` only when an `ObjectStore` is configured and the
  sandbox allows outbound internet (`allow_internet` is not `False` and
  `network.mode != "none"`).
- **`BackendCapabilities.max_timeout_secs` and `BackendCapabilities.disk`:**
  Modal sets `max_timeout_secs=86400` and `disk=False`, raising
  `SandboxConfigurationError` if `timeout_secs > 86400` or if `disk_mb` is
  explicitly provided. Daytona, Tensorlake, RunPod, Kubernetes, and Maritime
  set `disk=True`.
- **Snapshot & suspend capabilities (`BackendCapabilities`):**
  `filesystem_snapshot`, `memory_snapshot`, and `suspend_resume` expose granular
  boolean flags (synchronized with `snapshot_kinds` and `suspend_wake`).
  `Sandbox.snapshot(kind=..., memory=...)` and `AsyncSandbox.snapshot(...)`
  accept `memory: bool | None` as shorthand for `kind="memory"` /
  `"filesystem"`. `SandboxConfig.memory_snapshot` (forwarded from `Sandbox`,
  `AsyncSandbox`, and `SandboxClient.create`) requests restoring a memory
  snapshot from `snapshot_id`. `RemoteSandbox.resume()` calls
  `POST /v1/sandboxes/{id}/resume`, and
  `RemoteSandboxClient.delete_snapshot(snapshot_id, backend=...)` calls
  `DELETE /v1/snapshots/{snapshot_id}`.
- **Additional `BackendCapabilities` and `SandboxConfig` fields:**
  - `BackendCapabilities.sandbox_copy` (derived from `bool(snapshot_kinds)` when
    omitted; explicitly `True` on Modal, boxd, and Maritime, and `True` via
    `snapshot_kinds` on Tensorlake) gates `POST /v1/sandboxes/{sandbox_id}/copy`.
  - `BackendCapabilities.build_from_context` (default `False`) gates
    `POST /v1/images/build` and `build_context_url` on `POST /v1/sandboxes`.
  - `BackendCapabilities.nested_containers` (derived from `bool(docker)` when
    omitted) and `BackendCapabilities.network_egress_rules` (derived from
    `"allowlist" in network_modes` when omitted) are enforced by control-plane
    placement and explicit-backend checks.
  - `BackendCapabilities.persistent_volumes` (default `False`) and
    `BackendCapabilities.exec_stream_reconnect` (default `False`) declare
    persistent volume and native streaming exec reconnect support.
  - `SandboxConfig` adds optional `build_context_url`, `dockerfile_path`,
    `context_sha256`, `nested_containers`, `allowed_hosts`, and `volumes`.
- **Daytona `timeout_secs` and lifecycle defaults:** Passing `timeout_secs`
  explicitly on Daytona sets `ttl_minutes` (rounded up, minimum 1) and
  `auto_stop_interval=0` so long-running lifetimes (such as `86400` / 24 hours)
  are governed by `ttl_minutes` rather than idle auto-stop. When omitted (or
  `None`), Daytona defaults to `auto_stop_interval=240` (4h),
  `auto_delete_interval=60` (1h after stop), and `ttl_minutes=1440` (24h). Pass
  explicit values in `backend_options` (including `0`) to override. See
  [BACKENDS.md](BACKENDS.md#daytona-lifecycle-defaults-keepalive-and-idle-gap-metrics).

Modal GPU sandboxes accept Modal's GPU reservation strings, including a GPU
type such as `gpu="L4"` or a type and count such as `gpu="H100:2"`:

```python
with Sandbox("modal", gpu="A100") as sb:
    result = sb.execute_command("nvidia-smi")
    print(result.stdout)
```

GPU sandboxes can be preempted, so GPU workloads should tolerate interruption.

RunPod uses exact GPU type IDs and requires a GPU selection. Its official
PyTorch image is used by default because it includes SSH support:

```python
with Sandbox(
    "runpod",
    gpu="NVIDIA H100 80GB HBM3:2",
    backend_options={"ssh_private_key_path": "~/.ssh/id_ed25519"},
) as sb:
    result = sb.execute_command("nvidia-smi")
    print(result.stdout)
```

For capacity fallback, pass RunPod's native creation fields through
`backend_options`, such as a `gpuTypeIds` list containing `"NVIDIA L40S"` and
`"NVIDIA RTX A6000"`, with `gpuTypePriority="availability"`. Custom images and
templates must run an SSH daemon on port 22. Add the matching public key to the
RunPod account before creating a sandbox. `ssh_private_key_path` is optional
when the key is already discoverable by OpenSSH.

boxd rounds `cpu` and `memory_mb` up to the smallest machine size that holds
both: 1 vCPU/4 GiB, 2/8, 4/16, or 8/32. Machines boot boxd's Ubuntu 24.04 image
with Python, Node, Docker, git, and the Claude Code, Codex, and OpenCode CLIs,
so `image=`, `dockerfile=`, and `gpu=` are rejected; restore a boxd snapshot
with `snapshot_id`, or run an image inside the machine with Docker. Every
machine is created isolated, without the in-VM boxd CLI, account integrations,
or agent logins:

```python
with Sandbox("boxd", cpu=2, memory_mb=8192) as sb:
    result = sb.execute_command("docker run --rm hello-world")
    print(result.stdout)
```

Commands run as the `boxd` user, who has passwordless sudo, in `/home/boxd`.
`/workspace` is created for that user. The file helpers use boxd's file API as
that user, so a write creates missing parent directories, keeps an existing
file's mode and writes through a symlink; for root-owned paths they fall back
to sudo. `env_vars` are exported into each command rather than written to the
machine, so they stay out of its disk and its snapshots. boxd closes a command
that prints nothing for 30 minutes, so the adapter writes a NUL byte to stderr
every five minutes while one runs and strips it from the result.

`timeout_secs` is a command timeout on Local, Safehouse, Docker, Ray, and
RunPod. E2B, Phron and Modal pass it as the provider sandbox timeout; Tensorlake passes
it to `create_and_connect`. Daytona maps an explicit value to a wall-clock
`ttl_minutes` deadline, rounded up to at least one minute.
RunPod creation has a separate 10-minute default readiness timeout, adjustable
with `backend_options={"create_timeout_secs": ...}`. Daytona
destroys the sandbox when that deadline elapses in whatever state it is in,
running work included; no activity resets the clock, and the clock starts at
creation, so image pull and boot count against it. Passing `timeout_secs`
explicitly also sets `auto_stop_interval=0` so `ttl_minutes` governs lifetime
(unless overridden in `backend_options`). Omit it — including when a preset
supplies its own recommended value — and the Daytona sandbox gets a 24-hour
`ttl_minutes` backstop (`1440`), `auto_stop_interval=240`, and
`auto_delete_interval=60` (see
[Daytona lifecycle defaults](BACKENDS.md#lifecycle-defaults)).
boxd treats an explicit value the same way, as a `delete_after` deadline that
the platform enforces even while the machine sleeps. Without one, a boxd
machine lives until `destroy()`, and hibernates after 4 hours without network
traffic.

On Maritime, an explicit `timeout_secs` selects the ephemeral API, with a
whole-minute lifetime rounded up and clamped to 5 minutes–24 hours. Commands
keep their separate timeout (capped at an hour). Omitted values request no
lifetime timer. The ephemeral API also expires idle sandboxes after five
minutes by default; see the [Maritime guide](BACKENDS.md#maritime-cloud-microvms).

Constructing a `Sandbox` creates the underlying sandbox immediately. To launch
many sandboxes on one backend, or to use `async`/`await`, see
[Reusing a client across many sandboxes](#reusing-a-client-across-many-sandboxes)
and [Async](#async).

### Building from a Dockerfile

Pass a local Dockerfile instead of an image name. The build context defaults
to the Dockerfile's directory:

```python
with Sandbox("daytona", dockerfile="env/Dockerfile") as sb:
    sb.execute_command("cat /etc/os-release")

with Sandbox("docker", dockerfile="env/Dockerfile", context_dir=".") as sb:
    ...
```

Docker builds the image with the local daemon and leaves it untagged. Daytona
builds it declaratively (`Image.from_dockerfile`) as part of the create call,
so raise `backend_options={"create_timeout": ...}` for slow builds; it uses the
Dockerfile's directory as the context and rejects any other `context_dir`.
Modal uses `Image.from_dockerfile`. Kubernetes builds it inside the cluster
with rootless BuildKit and pushes it to `backend_options["build_registry"]`;
see [Building from a Dockerfile on Kubernetes](BACKENDS.md#building-from-a-dockerfile-on-kubernetes).
`dockerfile` cannot be combined with
`image` or `snapshot_id`, and with a preset it replaces the preset image, so
the preset's setup commands run. Other backends raise
`FeatureNotSupportedError`.

### Executing Code

```python
result = sb.execute_code('print(1 + 1)', language="python")

print(result.stdout)     # "2"
print(result.stderr)     # ""
print(result.exit_code)  # 0
```

`language` defaults to `"python"`. The Daytona and E2B adapters ignore this
argument and call their Python code endpoints. Other adapters invoke an
installed interpreter as `<language> -c <code>`; for runtimes with different
flags, use `execute_command` explicitly.

By default, inspect `exit_code` (`int | None`) and `timed_out` (`bool`,
default `False`) on the returned `SandboxResult`; `timed_out=True` distinguishes
an execution timeout from a command that genuinely exited with code 124.
a nonzero exit is not uniformly converted into an exception. When a provider
does not report an exit code (such as `DaytonaSession.execute_code`,
`DaytonaSession.execute_command`, `DaytonaControl.execute_command`, or
`ModalControl.execute_command`), `exit_code` is `None` rather than being
coerced to `0`. Local, Safehouse, Docker, and Ray return exit code `124` on
execution timeout. Provider/transport failures can instead raise `SandboxError`
subclasses.

### Monty host callbacks

Supply `external_functions: ExternalFunctions | None` to a local Monty
`execute_code` call. `ExternalFunctions` is exported from `bespokelabs.sandbox`
and is a `Mapping[str, Callable[..., Any]]` of **synchronous** callbacks.
Names must be Python identifiers and values must be callable.

```python
from bespokelabs.sandbox import ExternalFunctions, Sandbox

# This function runs on the host. A model client and credentials can stay here.
def ask(trace: str, questions: dict[str, str]) -> dict[str, float]:
    return {key: 0.9 if "failure" in trace.lower() else 0.1 for key in questions}

functions: ExternalFunctions = {"ask": ask}
with Sandbox("monty") as sb:
    result = sb.execute_code(
        'scores = ask("failure", {"failure": "Did it fail?"})\n'
        'print(scores["failure"] > 0.7)',
        external_functions=functions,
    )
    assert result.stdout == "True\n"
```

Guest code continues to run in the Monty worker. The adapter supplies only the
registered callbacks through Monty's `external_lookup`; it never evaluates guest
code on the host or looks up names in host globals. Arguments (including keyword
arguments) and results cross Monty's value boundary; plain dictionaries, lists,
strings and numbers work. Only data you intend to share should be returned.
The callbacks' host globals, closures, filesystem and environment are not made
available to guest code. A callback itself runs with the host's authority, so
validate its inputs and keep credentials out of its results and error messages.

Registration is copied for each execution and released on completion or failure.
Previously saved guest aliases, containers and default arguments can retain a
function *name*, but cannot call it in a later execution unless that name is
registered again. Re-registering a name targets the new callback. Other sandboxes
have independent registrations. Names already defined by guest code or builtins
are not overridden by `external_lookup`. Omitting callbacks preserves normal
execution and guest state. Printed output and `return_type=` work as usual.

**Async and cancellation:** `AsyncSandbox.execute_code` accepts the same
synchronous callbacks and runs them in its worker thread, away from the event
loop. Coroutine functions (including async callable objects) are rejected with
`SandboxConfigurationError`. A callback returning an awaitable produces a guest
`TypeError`; native coroutine results are closed without being scheduled or left
unawaited. Other awaitables are not driven or cancelled by this package. Use the
async sandbox wrapper when calling from an event loop: the synchronous API rejects
callback registration on a running event-loop thread.

Cancelling the async task revokes its registrations, preventing subsequent host
callback invocations. It cannot interrupt a callback already acquired by the
worker, undo host side effects, or stop the execution thread. The guest may
continue after that callback returns, including catching the expired-registration
error. The session stays serialized: another execution, `destroy()`, or context
exit waits for the current execution to finish. Always bound host work yourself;
a callback that never returns can also prevent cleanup from completing.

**Errors, limits and cleanup:** ordinary callback exceptions become guest
exceptions and can be caught by guest code. Uncaught exceptions produce
`SandboxResult(exit_code=1, stderr=...)` with a guest traceback; Monty can normalize
unsupported exception types to `RuntimeError`. Error messages cross the boundary,
but host tracebacks do not. An uncaught `TimeoutError` (including from a callback)
returns 124; an uncaught timeout or `MemoryError`, an exhausted suspension budget,
or a worker crash discards the session. Ordinary errors leave it reusable.
Host-side interruption while driving the worker also closes the session.
Callback registration is released in all of these cases; context exit or
`destroy()` closes the worker pool.

Guest `timeout_secs`, memory, output and suspension limits **do not bound arbitrary
host callback work**. Host calls can outlast guest timeouts. Callbacks must enforce
their own request deadlines, input/output sizes, call/token/cost budgets and,
when needed, cooperative cancellation. Budgets should continue rejecting calls
after exhaustion even if the guest catches the exception. Application model
clients and budget policies belong in your application, not in this package.
Callbacks should not re-enter or destroy the same sandbox while it is executing.

Other backends and `RemoteSandbox` reject `external_functions` with
`FeatureNotSupportedError`, including an empty mapping. Callables are never
serialized or sent over HTTP. The HTTP execute schema rejects unknown fields,
including `external_functions` and `external_lookup`, with 422. Persistent
`backend_options` cannot register callbacks.

Run [the deterministic example](../examples/monty_host_callbacks.py) with
`python examples/monty_host_callbacks.py` after installing the Monty extra. It
uses loops and conditional follow-up calls with an application-owned call budget,
without API keys or model charges. See also Monty's
[host functions](https://pydantic.dev/docs/monty/concepts/host-functions/) and
[value conversion rules](https://pydantic.dev/docs/monty/limitations/host-values/).

### Running Shell Commands

```python
result = sb.execute_command("ls -la /tmp")
result = sb.execute_command("grep", args=["-r", "TODO", "/app"])
result = sb.execute_command("sleep 10", timeout=2.0)  # optional per-call override where supported
```

Pass `timeout` (keyword-only, in seconds) to override the session timeout on
backends that support per-call command timeouts (such as Kubernetes); backends
that do not accept `timeout` raise `FeatureNotSupportedError`.

### Structured output

Pass `return_type` to `execute_code` or `execute_command` to parse stdout into
a Pydantic model, dataclass, or class accepting keyword arguments:

```python
from pydantic import BaseModel
from bespokelabs.sandbox import Sandbox

class Stats(BaseModel):
    count: int
    mean: float

with Sandbox("local") as sb:
    stats = sb.execute_code(
        'import json; print(json.dumps(dict(count=3, mean=2.0)))',
        return_type=Stats,
    )
    print(stats.count, stats.mean)

# Parse existing text, including a downloaded file's decoded contents.
stats = Sandbox.parse_as('{"count": 3, "mean": 2.0}', Stats)
```

Parsing accepts JSON objects, including objects in Markdown fences or
surrounding text. It raises `CommandFailedError` if execution exited nonzero,
and `SandboxExecutionError` if no object can be parsed or constructed.
`json_schema(Stats)` generates a prompt instruction; for command calls,
`inject_schema=True` appends that instruction to the last item in `args` when
`return_type` is supplied. These helpers do not force the command to emit JSON.

### File Operations

```python
# List files
files = sb.list_files("/home")
for f in files:
    print(f.path, f.is_dir, f.size)

# Read / write in-memory content (optional per-call timeout= on backends that support it)
sb.write_file("/tmp/config.json", '{"key": "value"}')
data = sb.read_file("/tmp/config.json")  # returns bytes

# Upload a local file into the sandbox (optional timeout= on supported backends)
sb.upload_file("./local_data.csv", "/home/user/data.csv")

# Download a file from the sandbox to local disk (optional timeout= on supported backends)
sb.download_file("/home/user/results.json", "./results.json")

# Move a whole directory tree in or out (preserves structure + executable bits).
# Defaults to a single tar.gz transfer, falling back to a per-file loop.
sb.upload_dir("~/.claude/skills/my-skill", ".claude/skills/my-skill")
sb.download_dir("/workspace/output", "./results")
```

> Directory transfer is built on the single-file primitives above, so it works
> on every backend with the required shell tools. To seed a tree during
> creation, use `build_files_map(local, remote)` with
> `Sandbox(files=...)`, or a `Manifest` containing `LocalDir`.
> See [`examples/move_files_into_sandbox.py`](../examples/move_files_into_sandbox.py).

Directory methods return the number of transferred files. Uploads skip symlinks,
empty directories, and files or directories that vanish mid-walk.
`method="auto"` uses tar when available, otherwise `"per_file"`; the per-file
download fallback does not preserve executable bits. `build_files_map` and
`files=` carry contents only. Some provider file APIs require parent directories
to exist, so create them before writing nested paths. On macOS,
`COPYFILE_DISABLE=1` avoids AppleDouble metadata files in local tar downloads.

`upload_dir` accepts two optional keyword-only safety parameters (also forwarded
on `AsyncSandbox.upload_dir`):

- `exclude: Iterable[str] = ()` — glob patterns (trailing `/` stripped; bare
  `str`/`bytes` raises `TypeError`) matched case-sensitively with
  `fnmatch.fnmatchcase` against both the full POSIX relative path (for example,
  `"sub/secret.txt"`) and each individual path segment/basename (for example,
  `".env"`, `"*.pyc"`, `"__pycache__"`, `".git"`, `"node_modules"`). Matching
  directories are pruned during traversal and never descended into.
- `deterministic: bool = False` — when `True`, sorts entries deterministically,
  normalizes tar metadata (`uid=0`, `gid=0`, `uname=""`, `gname=""`, `mtime=0`,
  POSIX modes `0o755` for executable files and `0o644` otherwise, empty
  `pax_headers`), and writes the gzip stream with `mtime=0` so identical content
  produces byte-identical archives across runs.

`download_dir` accepts three optional keyword-only safety parameters (also
forwarded on `AsyncSandbox.download_dir`):

- `allow_links: bool = False` — by default, symlink and hardlink archive members
  are refused with `WorkspaceError`. Set `allow_links=True` to allow in-tree
  links validated with PEP 706 `tarfile.data_filter` (links escaping `local_dir`
  are always rejected; on interpreters without `tarfile.data_filter`, links
  remain rejected).
- `max_entries: int | None = None` — optional positive integer upper bound on
  the total number of archive entries (including directories, or total file
  count in `"per_file"` mode). Exceeding the limit raises `WorkspaceError`.
- `max_bytes: int | None = None` — optional non-negative integer upper bound on
  total extracted bytes, checked against both tar header sizes and streamed file
  writes (or downloaded file sizes in `"per_file"` mode). Exceeding the limit
  removes the partial file and raises `WorkspaceError`.

### Exposing ports

`expose_port(port)` returns an `ExposedPort` with a `url` that reaches a server
listening on that port inside the sandbox, plus any `headers` the request
needs:

```python
import httpx

sb.execute_command("nohup python3 -m http.server 8080 >/dev/null 2>&1 &")
exposed = sb.expose_port(8080)
httpx.get(exposed.url, headers=exposed.headers)
```

The URLs are authenticated where the provider supports it. Daytona returns the
sandbox's preview link and keeps the sandbox private, so the link answers 401
without the `X-Daytona-Preview-Token` header in `headers`. E2B returns the
`get_host` address, and adds its traffic access token to `headers` when the
sandbox was created with restricted public traffic. Tensorlake opens the port
on the sandbox proxy and returns its URL with an `Authorization` header that
carries the Tensorlake API key (from `TENSORLAKE_API_KEY`); a sandbox created
with `backend_options={"allow_unauthenticated_access": True}` gets a public
URL and no headers. Treat `headers` as a secret; it is left out of `repr`.

Docker and Modal can only open ports at creation, and their URLs carry no
authentication. On Docker, publish the port with
`backend_options={"ports": {"8080/tcp": ("127.0.0.1", None)}}`; the URL points
at the host side of that mapping. On Modal, pass
`backend_options={"encrypted_ports": [8080]}`; the URL is the tunnel address.
Other backends raise `FeatureNotSupportedError`.

### Declarative workspaces

`files=`, `git_repo=`, and `upload_dir()` cover the imperative cases. For
anything richer, pass a `Manifest` — a typed, ordered map of *destination →
source* materialized at creation (built on the primitives above, so it works on
every backend):

```python
from bespokelabs.sandbox import Sandbox, Manifest, GitRepo, LocalDir, LocalFile, File

with Sandbox("daytona", workspace=Manifest(entries={
    "repo": GitRepo("https://github.com/org/proj", ref="main"),
    ".claude/skills/pirate": LocalDir("~/.claude/skills/talk-like-a-pirate"),
    "data/seed.csv": LocalFile("./seed.csv"),
    "config.json": File('{"env": "prod"}'),
})) as sb:
    ...
```

Custom presets default to `git_repo` clone → `files` → `workspace` entries →
preset setup (when needed). Built-in agent presets install before workspace
materialization so npm and Git are ready before cloning. All of this happens
after the provider resource exists; setup/materialization failure triggers a
cleanup attempt. Entries materialize
in insertion order, so a later one overlays an earlier one.
`GitRepo` clones, `LocalDir` / `LocalFile` upload (preserving the executable
bit), and `File` writes in-memory content. Subclass `WorkspaceEntry` for custom
sources, or call `manifest.apply(sb)` on a live sandbox.

### Errors

SDK operation errors use `SandboxError` subclasses carrying a machine-readable
`code`, the `backend` and `op` when supplied, a `retryable` flag, `outcome`, a
`context` dict, and an optional bounded `provider_message` preserving the
underlying provider SDK's error text (also included in `str(err)` for
classified Daytona and Modal errors). Branch on these fields instead of parsing
message strings:

```python
from bespokelabs.sandbox import (
    Sandbox,
    SandboxError,
    SandboxNotFoundError,
    SandboxPathNotFoundError,
)

try:
    with Sandbox("daytona") as sb:
        sb.read_file("/workspace/missing.txt")
except SandboxPathNotFoundError as e:
    # Missing file or directory inside a live sandbox (context["resource"] == "path").
    print(e.code, e.context, e.provider_message)
except SandboxNotFoundError as e:
    # Missing or terminated sandbox/session/snapshot (context["resource"] == "sandbox").
    print(e.code, e.context, e.provider_message)
except SandboxError as e:
    print(e.code, e.backend, e.op, e.retryable, e.outcome, e.context)
    # Decide whether retrying this operation is safe before repeating it.
```

Subtypes include `SandboxConfigurationError`, `SandboxCreationError`,
`SandboxExecutionError`, `CommandFailedError` (with `exit_code` / `stdout` /
`stderr`), `SandboxTimeoutError` (which also inherits from builtin
`TimeoutError`) and `SandboxConnectionError` (both
`retryable`), `SandboxAuthenticationError`, `SandboxPermissionDeniedError`
(subclass of `SandboxAuthenticationError` with `status_code=403`, currently
raised by the Modal backend for `PermissionDeniedError`, HTTP 403, and
`PERMISSION_DENIED`; other backends such as Daytona continue to raise
`SandboxAuthenticationError` for HTTP 403), `SandboxNotFoundError`,
`SandboxPathNotFoundError`, `SandboxConflictError`, `SandboxQuotaError`,
`SandboxRateLimitError` (`retryable`), `SandboxCapacityError` (`retryable`),
`WorkspaceError`, `BackendNotInstalledError`, and `FeatureNotSupportedError`.
Invalid helper arguments can still raise standard Python exceptions, such as
`KeyError` for an unknown preset. `RemoteSandboxError` is a separate HTTP-client
exception and does not inherit from `SandboxError`.

Common `context` keys populated by backend classifiers:

- `resource` — `"path"` on `SandboxPathNotFoundError` (`ErrorCode.PATH_NOT_FOUND`)
  and `"sandbox"` by default on `SandboxNotFoundError` (`ErrorCode.NOT_FOUND`),
  so callers can distinguish a missing path from a missing sandbox via either
  `isinstance(...)` or `err.context.get("resource")`.
- `provider_status` — HTTP status code (e.g. `404`, `429`) or gRPC/provider
  status (e.g. `"NOT_FOUND"`) when exposed on the underlying provider exception
  (populated by Daytona and Modal classifiers, among others).
- `end` — a `SandboxEnd` instance attached to `SandboxNotFoundError` raised by
  `ModalControl` or `DaytonaControl` when termination details are known for the
  attached sandbox.
- `provider_code` — provider-specific error code string when available.

A retryable transport failure alone does not prove that repeating a create or
command is safe. Check `outcome` and cleanup state: `"unknown"` can mean the
provider performed the operation but its response was lost.

### Workspace convenience arguments

Populate the sandbox at creation instead of scripting uploads afterwards.
`files` are written after any `git_repo` clone. Built-in agent presets run setup
before workspace materialization. Custom presets default to setup afterward;
set `setup_before_workspace=True` when they install workspace prerequisites.

`files` needs nothing special and works on every backend and image:

```python
with Sandbox(
    "docker",
    image="python:3.12-slim",
    files={"/work/run.py": "print('ready')"},
) as sb:
    print(sb.execute_command("python", ["/work/run.py"]).stdout)
```

`files` values may be `str` or `bytes`.

`git_repo` runs `git clone` **inside** the sandbox, so `git` must be present in
the image. Built-in agent presets install missing Git before cloning on
Docker/Daytona/Modal when the base image supports their prerequisite setup.
For other images, make sure `git` is installed; the host-based backends
(`local`, `safehouse`) use the host's `git`.

```python
with Sandbox(
    "local",
    git_repo="https://github.com/psf/requests",
    git_ref="main",                      # optional branch/tag
) as sb:
    entries = sb.list_files("/requests")  # local workspace root / repo name
    print(f"cloned {len(entries)} entries")
```

`git_repo=` clones into a relative `<repo-name>` under the command working
directory; the location is not always `/<repo-name>` on cloud backends. Use
`Manifest(entries={"/explicit/path": GitRepo(...)})` to choose a destination.
For Local and Safehouse, `workdir` is a host directory: an explicit directory
survives `destroy()`, while an automatically created temporary directory is
removed. Daytona and Tensorlake use `workdir` for shell commands only; their
code and file APIs keep provider path semantics. RunPod defaults command
execution to `/workspace`, while its file helpers use SSH path semantics.
boxd runs commands in `/home/boxd` unless `workdir` is set, and resolves
relative file paths there.
Docker, Modal, E2B, and Ray do not map the top-level `workdir` option.

### Network policy

`network=` sets an egress policy that the backend enforces or refuses:

```python
from bespokelabs.sandbox import NetworkPolicy, Sandbox

hub_only = NetworkPolicy(mode="allowlist", domains=["8080-abc.daytonaproxy01.net"])
with Sandbox("daytona", network=hub_only) as sb:
    ...
    sb.set_network(NetworkPolicy(mode="none"))    # cut egress mid-run
    sb.set_network(NetworkPolicy())               # back to public
```

`mode` is `"public"` (the default), `"none"`, or `"allowlist"` with `domains`
and/or `cidrs`. A backend that cannot enforce the requested mode raises
`FeatureNotSupportedError` instead of creating an open sandbox. `public` is
accepted everywhere.

- Daytona: every mode, at creation and through `set_network()`. Allow-lists
  take domains or IPv4 CIDRs, not both. Preview hosts share proxy IPs, so a
  CIDR that reaches one preview host reaches all of them; allow a preview host
  by domain, which Daytona filters by SNI.
- Modal: every mode at creation (`block_network`, `outbound_cidr_allowlist`,
  `outbound_domain_allowlist`). `set_network()` uses Modal's experimental
  outbound policy API and supports `public` and `allowlist`, not `none`.
- Docker and Tensorlake: `public` and `none` at creation.
- Kubernetes: `public`, `none`, and `allowlist` with CIDRs, at creation, as a
  per-pod NetworkPolicy. Domains are refused. Enforcement depends on the
  cluster's network plugin; see the
  [Kubernetes guide](BACKENDS.md#kubernetes-pods-on-your-own-cluster).
- boxd: every mode, at creation and through `set_network()`, as an egress
  allow-list. HTTP and HTTPS are admitted by hostname and other traffic by
  address, so a CIDR does not open HTTPS to a bare IP in it. `none` admits
  nothing: DNS lookups fail and every connection is dropped. The policy is
  enforced before `Sandbox(...)` or `set_network()` returns.

`allow_internet` keeps its old best-effort behavior (see the matrix) for
compatibility. Passing both `network` and `allow_internet` is an error; with
`network`, `allow_internet` is derived from it.

The hosted API and `RemoteSandboxClient.create(network=...)` also accept
network policies. Remote sandbox handles expose `set_network(policy)`;
runtime updates require the `sandboxes:network` scope. See the
[hosted network policy contract](CONTROL_PLANE_API.md#network-policies)
for JSON payloads, errors, and persistence semantics.

### Backend-specific options

`backend_options` is an escape hatch: the dict is merged into the backend's
native creation call, so you can reach provider features the unified API
doesn't model — without waiting for a new keyword. It is forwarded to Docker
`containers.run`, Modal `Sandbox.create`, E2B `Sandbox.create`, Tensorlake
`create_and_connect`, Daytona's create params, the RunPod REST creation
payload, and boxd `machines.create`; ignored by local, safehouse, and ray.

```python
# e.g. set the container hostname (a Docker-only knob)
with Sandbox("docker", backend_options={"hostname": "build-box"}) as sb:
    sb.execute_command("hostname")
```

On Kubernetes the dict is not merged into the Pod: only the keys in the
[Kubernetes guide](BACKENDS.md#kubernetes-pods-on-your-own-cluster) are
accepted, and any other key is rejected.

On Daytona, `env_vars` given here is merged over the `env_vars=` parameter
rather than replacing it, and `create_timeout` (seconds) is consumed by the SDK
adapter to bound the create call itself instead of being passed as a sandbox
parameter.

On Tensorlake, keys are `create_and_connect` arguments, such as `name`,
`entrypoint` (the sandbox's start command, as an argv list),
`allow_unauthenticated_access` and `exposed_ports`. `gpu`, `gpus` and
`gpu_model` cannot be combined with the `gpu=` parameter.

On RunPod, transport-only options are consumed by the adapter rather than sent
to the REST API: `create_timeout_secs`, `api_timeout_secs`,
`poll_interval_secs`, `ssh_private_key_path`, `ssh_user`,
`ssh_connect_timeout_secs`, `ssh_strict_host_key_checking`, and
`ssh_known_hosts_file`. Other keys use RunPod's native camelCase field names.

On boxd, `name`, `name_prefix`, `ready_timeout_secs`, `snapshot_timeout_secs`,
and `auto_hibernate_timeout` are consumed by the adapter. Other keys are
`machines.create` arguments such as `org`, `labels`, `auto_destroy_timeout`,
or `idle_ignore_outbound`; an unknown key is rejected before anything is
created. `isolated` cannot be turned off.

### Provider objects (`native`)

`backend_options` reaches provider features at creation time. For provider
features on a running sandbox that the unified API doesn't model, `sb.native`
returns the provider SDK's own object:

```python
with Sandbox("docker") as sb:
    container = sb.native              # docker SDK Container
    stats = container.stats(stream=False)
    print(stats["memory_stats"]["usage"])
```

| Backend | `sb.native` returns |
|---|---|
| `daytona` | Daytona SDK `Sandbox` |
| `e2b` | E2B SDK `Sandbox` |
| `novita` | Novita SDK `Sandbox` |
| `phron` | E2B SDK `Sandbox` |
| `modal` | `modal.Sandbox` |
| `tensorlake` | Tensorlake SDK sandbox |
| `docker` | docker SDK `Container` |
| `ray` | Ray actor handle |
| `kubernetes` | `kubernetes.client.CoreV1Api`; split `sb.provider_resource_id` (`<namespace>/<pod name>`) for its arguments |
| `boxd` | The authenticated `boxd` client; pass `sb.provider_resource_id` as the machine id to `client.machines.*` |
| `runpod`, `maritime`, `monty`, `local`, `safehouse` | Raises `FeatureNotSupportedError` (no provider object) |

Code that uses `native` only works on one backend, and the object's type
follows the provider SDK version you have installed. Keep ending the sandbox
with `sb.destroy()` or the context manager: terminating it through the
provider object skips this library's cleanup and usage tracking. Reading
`native` after the sandbox is destroyed raises `SandboxError`.

### Session state (resume)

A **snapshot** saves state to restore later; **session state** is a
lightweight, serializable handle that reattaches to a sandbox that is *still
running* — including from another process or machine:

```python
sb = Sandbox("e2b", timeout_secs=600)
sb.execute_command("echo hi > /tmp/work.txt")

state = sb.session_state()
blob = state.to_json()          # JSON-safe; stash in a queue/DB/file
# ... do NOT destroy sb — the sandbox must stay alive to reattach ...

# Elsewhere — another worker, another process:
from bespokelabs.sandbox import Sandbox, SandboxSessionState

sb2 = Sandbox.resume(SandboxSessionState.from_json(blob))
print(sb2.read_file("/tmp/work.txt"))   # b"hi\n"
```

`SandboxClient("e2b").resume(state)` is equivalent; an existing client can
also pass `exec_timeout=<seconds>` on backends that support it (such as
Kubernetes). `Sandbox.get_end_status()` and
`SandboxClient.get_end_status(sandbox_id, ...)` (plus their `Async*` mirrors)
expose normalized `SandboxEnd` termination details when supported, and
`SandboxClient.warm_image(image, ...)` / `AsyncSandboxClient.warm_image(...)`
pre-pulls an image onto the backend's compute pool (such as a Kubernetes node
pool). `Sandbox.read_file(path, *, timeout=None)` and
`Sandbox.write_file(path, content, *, timeout=None)` (and their `AsyncSandbox`
mirrors) forward an optional per-call timeout on backends that support it.
reuse its provider connection.
Resume skips preset setup and workspace materialization. Provider credentials
must be available in the resuming process; host-directory sessions require the
same accessible directory. Session state is not a complete configuration or
usage checkpoint: wrapper configuration and cumulative agent usage reset on
resume. Local, Safehouse, boxd, and Maritime state include the supplied environment
overlay, which may contain secrets. Resuming a boxd machine that is in standby,
hibernated, or stopped wakes it first. Both attached handles refer to the same resource, so
destroying either affects the other.

| Backend | Resume by | session_state payload |
|---|---|---|
| Docker | container id (`containers.get`) | `container_id` |
| E2B | sandbox id (`Sandbox.connect`) | `sandbox_id` |
| Modal | sandbox id (`Sandbox.from_id`) | `sandbox_id` |
| Phron | sandbox id (`Sandbox.connect`; resumes a paused sandbox) | `sandbox_id`, `timeout_secs`, `workdir` (when set), `retries` (when chosen); `env_vars` stay in the sandbox |
| Tensorlake | sandbox id (`client.connect`) | `sandbox_id`, `workdir`, `snapshot_timeout_secs` (when non-default); `env_vars` are omitted |
| Daytona | sandbox id (`client.get`) | `sandbox_id`, `workdir` (when set) |
| RunPod | Pod id (`GET /pods/{id}`) | `pod_id`, workdir and SSH transport settings |
| boxd | machine id (`machines.get`) | `machine_id`, workdir, env vars, org |
| Maritime | sandbox id (`GET /v1/sandboxes/{id}`) | `sandbox_id`, workdir, env vars, command timeout |
| Kubernetes | namespace and pod name (`read_namespaced_pod`) | `namespace`, `pod_name`, command timeout, `context` (when chosen) |
| Local, Safehouse | host workdir | `workdir`, env overlay |
| Ray | — (not supported) | raises `FeatureNotSupportedError` |

### Listing sandboxes by label

`SandboxClient.list_sandboxes(labels, *, namespace=None)` returns the sandboxes that carry *all*
of the given labels, on Daytona (resource labels), Modal (sandbox tags),
Maritime (sandbox metadata), and Kubernetes (pod labels).
On Kubernetes, pass `namespace="..."` to list a specific namespace instead of
the client default, environment, or kubeconfig namespace; passing `namespace`
on a backend that does not support it raises `FeatureNotSupportedError`.
Each `SandboxListing` has the provider id, the sandbox's own labels, the raw
provider state, the creation time when the provider reports one (`None` on
Modal), and a `session_state` to pass to `resume()`, for example to destroy a
sandbox nobody owns any more:

```python
client = SandboxClient("daytona")
for found in client.list_sandboxes({"team": "research", "run": "42"}):
    client.resume(found.session_state).destroy()
```

At least one label with a non-empty key is required, so an unfiltered listing is
refused (empty string label values `""` are allowed on backends that support
them; Tensorlake still requires a non-empty `name`). A provider failure raises; a partial list is never returned. Daytona
lists sandboxes in any state (a stopped one's session can be destroyed, not run
in, until it is started); Kubernetes lists sandbox pods in any phase; Modal
lists running ones only. On a Modal SDK that
cannot read tags back, `labels` is only the matched filter and
`labels_complete` is `False`. On Daytona and Modal, `list_sandboxes` applies
the same label-value normalization used on creation so you can filter with the
original raw value; because neither provider exposes a separate unbounded
annotation map, `SandboxListing.labels` returns the normalized values stored by
the provider when normalization was required. Other backends raise
`FeatureNotSupportedError`.

Maritime lists live sandboxes, including paused ones, matching labels set via
`backend_options={"metadata": {...}}`. Its reserved `bespokelabs_session`
metadata restores workdir, environment and command timeout when a listing is
resumed by a new client. This entry contains environment values and must be
protected like session state; it is not exposed as a listing label. Legacy
sandboxes without it require explicit session state to recover custom settings.

Sandboxes created through the hosted API have separate, service-side labels
that work on every backend: `RemoteSandboxClient.create(labels=...)`,
`list(labels=...)` and `terminate_by_labels(...)`. See
[Labels](CONTROL_PLANE_API.md#labels).

Tensorlake sandboxes have no labels or tags, and its SDK lists a whole project
without a filter. The one caller-chosen value a sandbox carries is its name, so
Tensorlake accepts exactly one label key, `name`, and matches it against the
name the sandbox was created with:

```python
client = SandboxClient("tensorlake")
sb = client.create(backend_options={"name": "run-42"})
...
for found in client.list_sandboxes({"name": "run-42"}):
    client.resume(found.session_state).destroy()
```

Any other key raises `FeatureNotSupportedError` instead of matching nothing.
The project listing is filtered client-side; pending, running, and suspended
sandboxes are returned with their `state`, and ended ones are left out. A
sandbox created without a name cannot be found this way.

### Per-client provider configuration (`backend_config`)

Both `SandboxClient` and `AsyncSandboxClient` accept an optional `backend_config`
mapping to supply per-client provider credentials and endpoints without mutating
`os.environ` or global SDK state:

```python
with SandboxClient(
    "daytona",
    backend_config={"api_key": key, "api_url": url, "target": "us"},
) as client:
    sandboxes = client.list_sandboxes({"team": "research"})

async with AsyncSandboxClient(
    "modal",
    backend_config={
        "token_id": modal_id,
        "token_secret": modal_secret,
        "environment": "staging",
    },
) as client:
    sb = await client.create(image="python:3.12-slim")
```

Unknown keys or unsupported backends raise `SandboxConfigurationError`. Call
`client.close()` / `await client.aclose()` (or use `with` / `async with`) to
release any client-owned provider transport.

- **Daytona** accepts `api_key`, `api_url`, and `target` (falling back to
  `DAYTONA_API_KEY`, `DAYTONA_API_URL`, and `DAYTONA_TARGET` only for omitted
  fields).
- **Modal** accepts `token_id`, `token_secret` (must be both provided or both
  omitted), `environment`, and `server_url`. When explicit credentials are
  provided, `ModalClient` creates a client-owned `modal.Client` and closes it
  on `close()`.

### Client-level snapshot CRUD

`SandboxClient` and `AsyncSandboxClient` expose snapshot management methods:

- `create_snapshot(name, *, image=..., cpu=..., memory_mb=..., disk_mb=..., entrypoint=..., backend_options=..., if_exists="raise", wait=False, timeout_secs=None, poll_interval_secs=2.0, rebuild_on_failure=False) -> SnapshotInfo` (Daytona)
- `get_snapshot(snapshot_id) -> SnapshotInfo` (Daytona)
- `list_snapshots() -> list[SnapshotInfo]` (Daytona, Tensorlake)
- `delete_snapshot(snapshot_id) -> None` (Daytona, Tensorlake; idempotent when missing)

```python
with SandboxClient("daytona") as client:
    snap = client.create_snapshot(
        "py312-base",
        image="python:3.12-slim",
        cpu=2,
        memory_mb=4096,
        disk_mb=10240,
        if_exists="return",
        wait=True,
        timeout_secs=600,
    )
    fetched = client.get_snapshot(snap.snapshot_id)
    all_snaps = client.list_snapshots()
    client.delete_snapshot(snap.snapshot_id)
```

`create_snapshot()` orchestration options (implemented in `SandboxClient` and
`AsyncSandboxClient` for any backend supporting `create_snapshot` and
`get_snapshot`):

- `if_exists`: `"raise"` (default) raises `SandboxConflictError` on duplicate
  creation; `"return"` fetches and returns the existing snapshot via
  `get_snapshot(name)` instead.
- `wait`: when `True` (default `False`), polls `get_snapshot(snapshot.snapshot_id or name)`
  until the snapshot reaches a ready state (`"active"`, `"ready"`, or
  `"available"`, matched case-insensitively). Raises `SandboxCreationError` if
  it enters a failed state (`"build_failed"`, `"failed"`, `"error"`, or
  `"errored"`), including `details["error_reason"]` when present.
- `timeout_secs`: positive finite wait timeout in seconds, or `None`. Defaults
  to `1800.0` (30 minutes) when `wait=True` and omitted or `None`. Raises
  `SandboxTimeoutError` if the deadline elapses before the snapshot is ready.
- `poll_interval_secs`: positive finite polling interval in seconds (default
  `2.0`). `AsyncSandboxClient.create_snapshot()` sleeps asynchronously via
  `asyncio.sleep()`.
- `rebuild_on_failure`: when `True` (default `False`; requires `wait=True`), if
  a build started by this call (not one joined after a `SandboxConflictError`
  with `if_exists="return"`) enters a failed state, the failed snapshot is
  deleted via `delete_snapshot()` and rebuilt at most once within the same
  `timeout_secs` budget. A second failure raises `SandboxCreationError`.

Invalid values for `if_exists`, `wait`, `timeout_secs`, `poll_interval_secs`,
or `rebuild_on_failure` (including `rebuild_on_failure=True` with `wait=False`)
raise `ValueError`. If `if_exists="return"` or `wait=True` is requested on a
backend without `get_snapshot()`, or `rebuild_on_failure=True` is requested on
a backend without `delete_snapshot()`, `FeatureNotSupportedError` is raised
before creating the snapshot.

On Daytona, `list_snapshots()` paginates through all pages, `state` is
normalized to lower case, `details` carries `general`, `updated_at`,
`last_used_at`, and `error_reason`, duplicate snapshot creation raises
`SandboxConflictError` (unless `if_exists="return"`), missing snapshots raise
`SandboxNotFoundError` on `get_snapshot()` and succeed idempotently on
`delete_snapshot()`.

### Modal image lifecycle (`ImageBuildSpec`, `ImagePullSecret`, `ImageInfo`)

`SandboxClient` and `AsyncSandboxClient` expose image build, publish, and
listing methods (supported on `modal`; other backends raise
`FeatureNotSupportedError`):

- `build_image(spec: ImageBuildSpec) -> ImageInfo`
- `publish_image(spec_or_image_id: ImageBuildSpec | str, name: str, *, app_name: str | None = None, enable_output: bool = False) -> ImageInfo`
- `list_images(*, prefix: str | None = None) -> list[ImageInfo]`

`ImageBuildSpec` declaratively specifies a base image (`registry_type="registry"`
or `"gcp_artifact_registry"`), optional `ImagePullSecret` (either a named Modal
secret via `name=` + optional `required_keys=`, or inline `values=`),
`setup_dockerfile_commands`, `env`, `local_files`, `local_dirs`, and
`run_commands`:

```python
from bespokelabs.sandbox import ImageBuildSpec, ImagePullSecret, SandboxClient

spec = ImageBuildSpec(
    base_image="us-docker.pkg.dev/my-proj/repo/worker:latest",
    registry_type="gcp_artifact_registry",
    pull_secret=ImagePullSecret(
        name="gcp-ar-creds", required_keys=("SERVICE_ACCOUNT_JSON",)
    ),
    env={"PYTHONUNBUFFERED": "1"},
    run_commands=("pip install --no-cache-dir httpx",),
)

with SandboxClient("modal") as client:
    published = client.publish_image(spec, "my-worker:v1.0.0")
    images = client.list_images(prefix="my-worker:")
```

When creating Modal sandboxes with `create(...)`, `backend_options` also accepts
structured image keys (mutually exclusive with `image=`, `dockerfile=`, and
`snapshot_id=`):

- `image_name`: resolves a published image via `modal.Image.from_name(...)`.
- `gcp_artifact_registry` (or `image_registry_type="gcp_artifact_registry"` with
  `image=`): resolves via `modal.Image.from_gcp_artifact_registry(...)`.
- `image_pull_secret`: an `ImagePullSecret` or mapping passed as `secret=` to
  `Image.from_registry(...)` or `Image.from_gcp_artifact_registry(...)`.

### Bounded control (`SandboxClient.control()` / `AsyncSandboxClient.control()`)

For control-plane and orchestrator workloads that need strict per-call timeouts,
`SandboxClient.control()` (sync, `SandboxControl`) and
`await AsyncSandboxClient.control()` (async, `AsyncSandboxControl`) return a
bounded control client (supported on `modal` and `daytona`; other backends raise
`FeatureNotSupportedError`):

- `read_file(sandbox_id, path, *, timeout=30.0) -> bytes`
- `write_file(sandbox_id, path, data, *, timeout=30.0) -> None`
- `list_files(sandbox_id, path="/", *, timeout=30.0) -> list[str]`
- `execute_command(sandbox_id, command, *, args=None, timeout=30.0, capture_output=True, wait=True) -> SandboxResult`
- `terminate(sandbox_id, *, timeout=30.0, wait=False) -> None`
- `poll(sandbox_id, *, timeout=30.0) -> int | None`
- `end(sandbox_id, *, timeout=5.0) -> SandboxEnd | None`
- `is_scheduled(sandbox_id, *, timeout=40.0, probe_timeout=10.0) -> bool | None`
- On **Modal** (`ModalControl` / `AsyncModalControl`):
  `wait_ready(sandbox_id, *, timeout=300.0, probe_timeout=10.0, poll_interval=1.0, max_poll_interval=5.0, is_scheduled_timeout=10.0, requested_gpu=None) -> None`
  — repeatedly runs a bounded no-op `true` probe with exponential backoff until
  it succeeds or `timeout` elapses. On timeout, calls `is_scheduled(...)` to
  distinguish an unscheduled sandbox (`SandboxCapacityError`, `retryable=True`,
  with `context["requested_gpu"]` when provided) from a scheduled or unknown
  sandbox that never answered (`SandboxCreationError` with
  `outcome=ErrorOutcome.UNKNOWN`, `retryable=True`).

```python
async with AsyncSandboxClient(
    "modal",
    backend_config={"token_id": modal_id, "token_secret": modal_secret},
) as client:
    ctrl = await client.control()
    res = await ctrl.execute_command(
        "sb-123", "echo ready", timeout=15.0, capture_output=True
    )
    end = await ctrl.end("sb-123", timeout=5.0)
    await ctrl.terminate("sb-123", timeout=15.0, wait=False)
```

On **Modal** (`ModalControl` / `AsyncModalControl`), every call opens a fresh
`modal.Client` using the parent client's configured credentials (without
mutating `os.environ` or registering on Modal's global `on_shutdown` list),
enforces `timeout` via `asyncio.wait_for`, and closes the fresh client in an
outer `finally` block even if the operation times out. `read_file` and
`write_file` prefer `sandbox.filesystem` (`read_bytes` / `write_bytes`) when
exposed by the installed Modal SDK and fall back to chunked `sandbox.open`
transfers on older SDKs, with `timeout` covering the full transfer. Pass
`capture_output=False` to `execute_command` when running a wrapper command whose
background child inherits stdout/stderr pipes, or `wait=False` to launch a
process and return immediately without awaiting exit or reading output.

On **Daytona** (`DaytonaControl` / `AsyncDaytonaControl`), every call runs in a
daemon thread bounded by `timeout` (never waiting in
`ThreadPoolExecutor.__exit__(wait=True)` on timeout) and supports context
management via `close()` / `aclose()` (without closing the parent client).

`end()` returns a frozen `SandboxEnd(status, exit_code, message, oom_suspected)`
(exported from `bespokelabs.sandbox`) when termination details are available, or
`None` if the sandbox is still running (or transitioning) or the provider does
not expose enough termination information. `oom_suspected` is `True` only when
`status == "FAILURE"` (or an OOM status) and `exit_code == 137` or OOM is
indicated in the status/message; caller-initiated terminations and clean exits
set `oom_suspected=False`. Timeouts raise `SandboxTimeoutError` with
`outcome=ErrorOutcome.UNKNOWN`, missing sandboxes raise `SandboxNotFoundError`
(`context["resource"] == "sandbox"`, plus `context["end"]` when known), and
missing files or directories inside a live sandbox raise
`SandboxPathNotFoundError` (`context["resource"] == "path"`).

### Stopping a Modal app

Modal creates every sandbox under an app: the one named by `app_name=`, or the
shared default `sandbox-sdk`. Stopping an app ends every sandbox in it at once,
so a caller that gives each workload its own app can clean up after a workload
that crashed without destroying its sandboxes:

```python
client = SandboxClient("modal")
sandbox = client.create(app_name="run-42")
...
result = client.stop_app("run-42", timeout_secs=30)
if result.stopped:
    print("stopped", result.app_id)
elif result.not_found:
    print("nothing to stop")
```

`stop_app` looks the app up by its exact name and never creates it. There is no
prefix or pattern match, and an app id is refused. It returns an
`AppStopResult`:

| Outcome | Result |
|---|---|
| The app was stopped | `stopped=True`, `app_id` set |
| No running app has that name (never created, or already stopped) | `stopped=False`, `reason="not_found"` (`result.not_found`) |
| The name is the shared default `sandbox-sdk` | `SandboxConfigurationError`, unless `allow_default_app=True` |
| Modal did not answer within `timeout_secs` (default 30) | `SandboxTimeoutError` with `outcome=unknown`: the stop may still land |
| The lookup failed | `SandboxExecutionError` with `outcome=failed` |
| The stop request failed | `SandboxExecutionError` with `outcome=unknown` |
| The installed SDK cannot stop apps | `FeatureNotSupportedError` |

Stopping is repeatable, so a timeout or failure can be retried; a retry after a
stop that did land returns `not_found`. A stopped app's name can be used again:
the next `create(app_name=...)` makes a new app.

`client.list_apps(timeout_secs=30)` returns an `AppListing` (`name`, `app_id`,
`state`, `created_at`) for every app in the configured Modal environment that
is not stopped. It lists every app the credentials can see, including ones this
SDK did not create, so select by your own naming scheme. `state` is Modal's own
string, such as `deployed` or `ephemeral`. `created_at` is timezone-aware, or
`None` when Modal reports no creation time. A failure raises; a partial list is
never returned. To stop stale apps safely, see
[Stopping stale Modal apps](RESOURCE_REAPER.md#stopping-stale-modal-apps).

| Call | Modal SDK call | Needs |
|---|---|---|
| `stop_app` | `App.lookup(name)` then `App.stop()` | `modal>=1.6.3` |
| `stop_app` on an older SDK | `App.lookup(name)` then `modal.experimental.stop_app(name)` | `modal>=1.2.5` |
| `list_apps` | `Environment.from_context().apps.list()` and `App.info()` | `modal>=1.6.0` |

An older SDK raises `FeatureNotSupportedError`, as does every other backend.
Both calls use the SDK's ambient credentials and environment, like `create`.

### Tensorlake retries and failed creates

The Tensorlake backend retries calls that are safe to repeat (listing,
reattaching with `resume()`, and deleting a sandbox left by a failed create) on
connection errors and HTTP 408, 429, 500, 502, 503, and 504: four attempts in
all, with a delay that doubles from 0.5 seconds. Commands, file operations,
and snapshots are never retried.

`create` is sent once. When it fails, `SandboxCreationError.outcome` says what
is known:

| Failure | `outcome` | `retryable` |
|---|---|---|
| Request refused (4xx other than 408, such as a 429 rate or quota limit, or a 409 for a name already in use) | `failed` | `True` for 429, else `False` |
| Sandbox was created but never started, or was still queued when the wait ran out; the backend deleted it | `failed` | `False` |
| Same, but the delete failed (`context["provider_resource_id"]` has the id) | `unknown` | `False` |
| Connection error, timeout, HTTP 408, or 5xx | `unknown` | `False` |

An `unknown` outcome means a sandbox may exist, so do not send the same create
again blindly. If the create had a `name`, look it up with
`list_sandboxes({"name": ...})` first; Tensorlake also refuses a second create
with a name that is in use (HTTP 409).

### Detached jobs (Google Cloud Batch)

A job runs one command to completion without the submitting process staying
attached, like an AWS Batch job. Jobs run on `gcp_batch` (Google Cloud Batch
jobs on GCP VMs), `kubernetes` (`batch/v1` Jobs on your own cluster), and
`daytona` / `modal` (detached processes inside a sandbox, returning the sandbox
id); every other backend raises `FeatureNotSupportedError` ("does not support
jobs") from the job methods. This section describes the shared API and Cloud
Batch; the Kubernetes field mapping, options, states and reasons are in
[Detached jobs on Kubernetes](BACKENDS.md#detached-jobs-on-kubernetes), and
Daytona/Modal details are in
[Detached jobs on Daytona and Modal](BACKENDS.md#detached-jobs-on-daytona-and-modal).
Submit returns a job id at once; the job keeps running if your process exits,
and any process holding the id can check on it, wait for it, read its logs,
or cancel it. This is the reattach path for a worker that restarts mid-job.

```python
from bespokelabs.sandbox import JobSpec, SandboxClient

client = SandboxClient("gcp_batch")
job_id = client.submit_job(JobSpec(
    command=["python", "train.py", "--epochs", "3"],   # argv, or a shell string
    image="us-docker.pkg.dev/my-project/repo/trainer@sha256:...",
    env_vars={"WANDB_API_KEY": key},                   # exported for the command
    cpu=4, memory_mb=8192, timeout_secs=2 * 3600,
    labels={"team": "evals"},
    backend_options={"project": "my-project", "region": "us-central1"},
))
# ... store job_id (a plain string) anywhere ...

# Later, possibly in a new process:
client = SandboxClient("gcp_batch")
status = client.wait_job(job_id, timeout_secs=3 * 3600, poll_secs=30,
                         on_poll=lambda s: print(s.state.value))
print(status.state, status.exit_code, status.reason)
print(client.job_logs(job_id, tail=100))     # combined stdout + stderr
client.cancel_job(job_id)                    # stop it
```

| Method | Returns |
|---|---|
| `submit_job(spec: JobSpec)` | job id (`str`) |
| `job_status(job_id)` | `JobStatus` |
| `wait_job(job_id, timeout_secs=None, poll_secs=10.0, *, on_poll=None, poll_max_secs=None, poll_fast_secs=None, stop=None)` | terminal `JobStatus`; `SandboxTimeoutError` if `timeout_secs` passes first or `stop` is set (`context["stopped"] = True`) |
| `job_logs(job_id, tail=None)` | combined stdout/stderr (`str`), or its last `tail` lines |
| `job_read_file(job_id, path)` | raw file bytes (`bytes`) from a job's sandbox (`daytona`, `modal`) |
| `list_jobs(labels=None)` | `list[SandboxListing]` matching `bespokelabs.job=true` plus optional `labels` (`daytona`, `modal`) |
| `cancel_job(job_id)` | `JobStatus` after the cancel request |

`AsyncSandboxClient` has the same methods as coroutines; its `wait_job` sleeps
on the event loop and accepts a coroutine `on_poll`.

`JobStatus.state` is a `JobState`: `pending`, `running`, `succeeded`,
`failed`, `cancelled` or `unknown`. `succeeded` and `failed` normally come from the
command's own exit code (`reason="timeout"` when `timeout_secs` stopped it);
Cloud Batch can also fail a job whose command never ran, with
`exit_code=None` and `reason="batch_failed"`, or one of two more specific
reasons when Batch names the cause: `"quota_exceeded"` (the project's quota
does not cover the VMs) and `"capacity_unavailable"` (the zone has no such
VMs to give right now, a stock-out). See "Capacity failures" below.
`unknown` is terminal and means the outcome can no longer be established: the
Batch job or sandbox is gone (`reason="job_not_found"`), or on `daytona` /
`modal` the launcher never started (`reason="not_started"`) or the process
exited without writing an exit code such as after `SIGKILL`
(`reason="process_lost"`). On `daytona` / `modal`, when a missing sandbox
carries a `SandboxEnd` payload, `details["end"]` and `details["oom_suspected"]`
are included. It is never reported as success.
`JobStatus.done` is true for every terminal state; `started_at` /
`finished_at` are UTC datetimes when known, and `details` carries provider
facts such as the raw Batch state (`details["batch_state"]`) and, on
`gcp_batch`, the job's labels as Batch stored them (`details["labels"]`), so a
caller can check a job is one it started before it cancels it.

`wait_job` rides out provider hiccups: before the job has been seen, four
consecutive failed reads are retried and the fifth raises; once it has been
seen, failed reads are retried with backoff (capped at 60s) until the deadline.
Retryable rate-limit and capacity errors (`SandboxRateLimitError`,
`SandboxCapacityError`, or retryable `SandboxError` with HTTP status 429/503)
back off with jitter and never count toward the five-failure budget before the
job is seen. Passing `poll_fast_secs` and `poll_max_secs` starts polling at
`poll_fast_secs` and doubles the interval after each non-terminal poll up to
`poll_max_secs`. Passing a `threading.Event` via `stop` interrupts sleeping
between polls and raises `SandboxTimeoutError` with `context["stopped"] = True`
if set before a terminal status is reached. Configuration, authentication and
not-installed errors raise at once.

`JobSpec` also accepts three optional fields used by `daytona` and `modal`
(defaulting to `None` / `False` for full backward compatibility):

- `snapshot_id`: saved snapshot or image ID to start the job sandbox from
  (mutually exclusive with `image` on `daytona` and `modal`).
- `files`: mapping of sandbox destination paths to `bytes`, staged before the
  detached command starts (parent directories are created automatically; empty
  paths, NUL bytes, `..` path-traversal segments, and paths targeting the
  reserved `/tmp/.bespokelabs-job` state directory are rejected).
- `keep_after_exit`: when `True`, keeps the sandbox alive after the job reaches
  a terminal state so outputs can be read with `job_read_file` or `job_logs`.
  When `False` (default), `job_status` terminates the sandbox once a terminal
  state (`succeeded`, `failed`, or `process_lost`) is observed.

`JobClient.submit` omits these fields when left at their defaults and
raises `ValueError` if any of them is set (hosted jobs do not support them).

**How a Batch job runs.** `SandboxClient("gcp_batch")` runs each job as a Batch
job with one task (or `task_count` tasks), a container by default; interactive `Sandbox("gcp_batch")` raises
`FeatureNotSupportedError`. The job id is the job's resource name,
`projects/<project>/locations/<region>/jobs/<id>`. `image` is any container
URI the VMs can pull (e.g. Artifact Registry); `cpu` / `memory_mb` become the
task's compute resource, `disk_mb` the boot disk, `timeout_secs` its
`maxRunDuration`, `env_vars` its environment, `labels` the job's and VMs'
labels (coerced to GCP label syntax; keys that collide once coerced
are rejected), `workdir` the container's `--workdir`,
and `allow_internet=False` blocks the container's external network. `gpu`
takes `L4`, `T4`, `V100`, `P100`, `P4`, `A100`, `A100-80GB`, `H100`,
`H200`, `B200` or a Compute Engine type such as `nvidia-l4`, optionally with
`:<count>`; Batch installs the driver, and the smallest machine type with that
GPU count that fits `cpu` and `memory_mb` is chosen (H100 counts below 8 need
`provisioning_model` `SPOT` or `FLEX_START`). An accelerator-optimized machine
type (A2, A3, A4, G2) carries its GPUs, so the job names only the machine type;
T4, V100, P100 and P4 attach to an N1 VM as accelerators. GPUs reach the
container through Batch's own driver install; check that the image sees them
(`nvidia-smi`) before relying on it, and add `--gpus all` through
`container_options` if it does not. Pin an image by digest (`.../repo/image@sha256:...`) to run exactly what was
built. Status maps Batch's job state;
the exit code comes from the task, and Batch's reserved exit codes become
reasons (`50005` is `"timeout"`, `50001` `"vm_preempted"`, ...). Logs are read
from Cloud Logging (`batch_task_logs`, by job uid) and may lag a few seconds.
`cancel_job` uses Batch's CancelJob on a pending or running job and keeps its
record. Batch cancels asynchronously, so `cancel_job` (and `job_status`)
return `running` with `reason="cancelling"` while it stops the VMs, then
`job_status` reads `cancelled`; `wait_job` after `cancel_job` to confirm. If
the installed SDK or the service lacks CancelJob, the job is deleted instead
(`reason="deleting"`, again what `job_status` says while Batch deletes it)
and later reads as `unknown` /
`"job_not_found"`. When Batch reports an event description, the status
carries the latest one in `details["message"]` (for a failure, why it failed:
the task's exit, or the job-level cause when no task exited); the key is
absent when Batch has given none, so read it with `details.get("message")`. Files reach the job through the
image or Cloud Storage. Credentials are Application Default Credentials.

**Multi-task jobs.** `task_count` runs the same command as that many tasks
of one Batch job, and `parallelism` caps how many run at once:

```python
job_id = client.submit_job(JobSpec(
    command='python -m worker --shard "$BATCH_TASK_INDEX" --of "$BATCH_TASK_COUNT"',
    image="us-docker.pkg.dev/example-project/repo/worker:1",
    backend_options={"task_count": 20, "parallelism": 5},
))
status = client.wait_job(job_id)
tasks = status.details["tasks"]
print(tasks["succeeded"], tasks["failed"], tasks["other"])
for failure in tasks["failures"]:
    print(failure["index"], failure["exit_code"], failure["reason"])
```

- `task_count` is an integer from 1 (the default) to 10,000
  (`gcp_batch.MAX_TASK_COUNT`). `parallelism` is an integer from 1 to
  `task_count`, at most 5,000 (`gcp_batch.MAX_PARALLELISM`); left out, Batch
  runs as many tasks at once as it can. Both are rejected with
  `SandboxConfigurationError` otherwise.
- Batch itself tells each task which one it is: the environment variable
  `BATCH_TASK_INDEX` is the task's 0-based index and `BATCH_TASK_COUNT` the
  number of tasks. This SDK adds no variable of its own. `cpu`, `memory_mb`,
  `timeout_secs` and `max_retry_count` apply to each task.
- `JobStatus.state` stays the Batch job's state. For a job with more than one
  task, a status read after the job left `pending` also carries
  `details["tasks"]`:

  ```python
  {
      "count": 20,       # tasks in the job
      "succeeded": 17,
      "failed": 2,
      "other": 1,        # pending, running, never run, or not listed yet
      "failures": [      # by task index, at most 20 (MAX_TASK_FAILURES)
          {"index": 3, "exit_code": 2, "reason": "exit_code"},
          {"index": 11, "exit_code": None, "reason": "capacity_unavailable"},
      ],
      "truncated": False,  # True when more failed than are listed
  }
  ```

  Each failure's `reason` is one of the job-level failure reasons
  (`exit_code`, `timeout`, `vm_preempted`, ..., `batch_failed`,
  `quota_exceeded`, `capacity_unavailable`); the provider's message is not
  repeated per task. For a failed job, `exit_code`, `reason` and
  `details["message"]` describe the failed task with the lowest index;
  `started_at` is when the first task started and `finished_at`, once the job
  is terminal, when the last one finished. A succeeded job has `exit_code=0`.
- A status read lists every task of the job, page by page (it asks Batch
  for 1,000 tasks per page), so it costs more API calls the more tasks the
  job has. A job that was not created by this SDK and
  has more than 10,000 tasks is counted up to that many, with
  `truncated=True`.
- A job with `task_count` absent or 1 has no `details["tasks"]`; its status is
  exactly what it was before these options existed. `job_logs` returns the
  job's log lines whichever task wrote them.

**Capacity failures.** A job that fails before any task exits has
`exit_code=None`. Its `reason` is:

| `reason` | Meaning | What usually helps |
|---|---|---|
| `quota_exceeded` | The project's quota (CPUs, GPUs, disk, ...) in the region does not cover the job's VMs | Another region or project, a smaller request, or a quota increase; retrying the same request fails the same way |
| `capacity_unavailable` | The zone could not provide the VMs right now (a stock-out), although quota allows them | Another zone or region (`allowed_locations`, `region`), another machine type or provisioning model, or a later retry |
| `batch_failed` | Any other cause (image pull, permissions, an invalid VM setting, ...), and every case Batch did not label | Read `details["message"]` |

The two capacity reasons are derived from the error codes Batch and Compute
Engine put in the job's and the task's newest status events
(`CODE_GCE_QUOTA_EXCEEDED`, `QUOTA_EXCEEDED`;
`CODE_GCE_ZONE_RESOURCE_POOL_EXHAUSTED`, `ZONE_RESOURCE_POOL_EXHAUSTED`,
`STOCKOUT`) and from Compute Engine's fixed wording for them. The reason is
one of these fixed values and never the provider's text, which stays in
`details["message"]`. Batch does not always fail such a job: it can keep it
`pending` while it waits for quota or capacity, and a pending job has no
reason. A task that did exit keeps its exit-code reason whatever the events
say.

**Secrets, scripts and VM settings.** These are `backend_options` too:

```python
client.submit_job(JobSpec(
    command="#!/bin/bash\nset -euo pipefail\n/opt/worker/run.sh\n",
    env_vars={"MODE": "fast"},
    disk_mb=200 * 1024,
    labels={"team": "evals"},                       # job and VMs
    backend_options={
        "runnable": "script",                       # no image: runs on the VM
        "secret_env_vars": {
            "API_KEY": "projects/example-project/secrets/api-key/versions/latest",
        },
        "boot_disk_image": "projects/example-project/global/images/worker-image",
        "boot_disk_type": "pd-balanced",
        "machine_type": "g2-standard-8",
        "install_gpu_drivers": True,
        "block_project_ssh_keys": True,
        "instance_labels": {"pool": "gpu"},         # VMs only
        "service_account": "worker@example-project.iam.gserviceaccount.com",
    },
))
```

- `secret_env_vars` maps a variable name to a Secret Manager secret version,
  `projects/<project>/secrets/<name>/versions/<version>` (a number, `latest`
  or an alias). The job spec carries the reference and Batch reads the value
  on the VM, so the value is never in the job, this SDK's errors, or
  `JobStatus`. The VMs' service account needs
  `roles/secretmanager.secretAccessor` on the secret. A name may not also be
  in `env_vars`, and a malformed reference is rejected without being echoed.
- `runnable="script"` runs `command` (a string, the script text) as a Batch
  script runnable on the VM itself instead of in a container. Start it with a
  shebang such as `#!/bin/bash`; without one Batch uses `/bin/sh`. A job has
  exactly one of an `image` or `runnable="script"`: a script job with an
  `image`, an argv-list `command`, `workdir`, `container_options` or
  `allow_internet=False` (a container-only network block) is rejected. The
  script runs with the VM's service account and outside any container.
- `boot_disk_image` and `boot_disk_type` set the boot disk's image (a Batch
  image name such as `batch-debian`, or
  `projects/<project>/global/images/<image>`) and type (`pd-standard`,
  `pd-balanced`, `pd-ssd`, ...); `disk_mb` stays its size, and either works
  without it.
- Batch rejects a job whose boot disk is smaller than its image. When a job
  names both a Compute Engine `boot_disk_image`
  (`projects/<project>/global/images/<image>` or `.../images/family/<family>`,
  with or without the project) and a `disk_mb`, `submit_job` reads the image's
  `diskSizeGb` and **raises a smaller disk to that minimum**; a disk that
  already fits is not changed, and nothing is added on top. The size the job
  was created with is in `JobStatus.details["boot_disk_gb"]`. The lookup needs
  `compute.images.get` (or `compute.images.getFromFamily`) on the image's
  project and is cached per process for an hour. If it fails, or the image is
  one of Batch's own names such as `batch-debian`, the size is submitted as
  requested and Batch decides. `boot_disk_fit_image=False` turns the lookup
  off for callers that want the requested size or a rejection.
- `max_retry_count` is how many times Batch retries a failed task (0 to 10
  on Batch's side). On its own it retries **any** failure, including a
  command that simply exits non-zero. `retry_exit_codes` narrows that to a
  list of exit codes: the job gets one Batch lifecycle policy with action
  `RETRY_TASK` on those codes, under which Batch retries a task that failed
  with a listed code and fails the task immediately on any other. The codes
  select *which* failures are retried and `max_retry_count` still bounds
  *how many* retries a task gets, so the list is rejected unless
  `max_retry_count` is at least 1. Batch reports its own infrastructure
  failures as reserved exit codes, so `{"max_retry_count": 1,
  "retry_exit_codes": [50001, 50002, 50003]}` reruns a task whose Spot VM
  was preempted (50001), whose VM stopped reporting (50002) or rebooted
  (50003), and not one whose command failed. The list holds 1 to 16 distinct
  positive integers (`gcp_batch.MAX_RETRY_EXIT_CODES`). A retried task runs
  the same command again from the start on a new attempt; each attempt gets
  the full `timeout_secs`.
- `install_gpu_drivers` defaults to whether `gpu` is set. `True` without `gpu`
  needs an accelerator-optimized `machine_type` (A2, A3, A4, G2 or G4), whose
  VMs carry their GPUs; `False` with `gpu` skips the install for an image that
  ships its own drivers.
- `instance_labels` are added to the VMs only. `labels` still go on both the
  job and the VMs, so a key in both sets (after coercion) is rejected.
- `job_labels_on_instances=False` keeps `labels` on the job alone: the VMs
  then carry exactly `instance_labels` (none, if that is absent), and an
  instance label may reuse a job label's key. Use it when VM labels feed
  something that must not see every job label, such as a cost export keyed on
  a fixed label set. The default, `True`, copies job labels to the VMs so
  their cost is attributed like the job's.

| `backend_options` key | Meaning |
|---|---|
| `project`, `region` | Where to submit (else `GOOGLE_CLOUD_PROJECT`, and `GOOGLE_CLOUD_REGION` or `CLOUDSDK_COMPUTE_REGION`) |
| `regions`, `region_quota` | Used when `region` is not given. `regions` lists candidate regions in preference order; `region_quota` maps Compute regional quota metrics to the amount the job needs free, e.g. `{"CPUS": 16, "SSD_TOTAL_GB": 600}`. The job goes to the first candidate with that much free, else to the first candidate so it queues. With `regions` alone, the first candidate is used. The check reads quota (`compute.regions.get`); it reserves nothing and does not see Spot capacity. A region-specific `subnetwork` must exist in whichever region is chosen |
| `service_account` | Service account email the VMs run as (it needs Artifact Registry read and whatever the job touches, e.g. GCS) |
| `service_account_scopes` | OAuth scopes for that service account (list) |
| `network`, `subnetwork` | VPC network and subnetwork for the VMs (`projects/<p>/global/networks/<n>`, `projects/<p>/regions/<r>/subnetworks/<s>`) |
| `no_external_ip` | `True` gives the VMs no external IP; the subnet then needs Private Google Access (Artifact Registry, GCS) or Cloud NAT |
| `machine_type` | Overrides the chosen machine type |
| `runnable` | `container` (default) or `script`: run `command` as a script on the VM, with no `image` |
| `secret_env_vars` | `{"NAME": "projects/<project>/secrets/<name>/versions/<version>"}`: environment variables Batch reads from Secret Manager |
| `boot_disk_image`, `boot_disk_type` | Boot disk image and type, e.g. a custom VM image and `pd-balanced` |
| `boot_disk_fit_image` | `False` submits `disk_mb` as given; by default a disk smaller than a Compute Engine `boot_disk_image` is raised to the image's minimum |
| `install_gpu_drivers` | Whether Batch installs GPU drivers (default: whether `gpu` is set); `True` without `gpu` needs an accelerator-optimized `machine_type` |
| `block_project_ssh_keys` | `True` keeps project-wide SSH keys off the VMs |
| `instance_labels` | Labels for the VMs only, on top of `labels` |
| `job_labels_on_instances` | `False` keeps `labels` off the VMs, which then carry exactly `instance_labels` (default `True`) |
| `provisioning_model` | `STANDARD`, `SPOT`, `PREEMPTIBLE` or `FLEX_START` |
| `allowed_locations` | e.g. `["zones/us-central1-a"]` |
| `max_retry_count` | Task retries (default 0); every failure is retried unless `retry_exit_codes` is set |
| `retry_exit_codes` | Exit codes worth retrying, e.g. `[50001]`; any other failure then fails the task at once. Needs `max_retry_count` of at least 1 |
| `task_count` | Number of tasks, 1 (default) to 10,000; each gets its index in Batch's `BATCH_TASK_INDEX` |
| `parallelism` | Most tasks running at once, 1 to `task_count` (at most 5,000); default: Batch's own |
| `container_options` | Extra `docker run` options |
| `gpu_driver_version` | GPU driver version for Batch to install |
| `job_id`, `job_id_prefix` | Explicit Batch job id, or its prefix (default `job`) |

### Snapshots

```python
snap = sb.snapshot()
print(snap.snapshot_id)

# Restore later
sb2 = Sandbox("tensorlake", snapshot_id=snap.snapshot_id)
```

| Backend | Snapshot support |
|---|---|
| Docker | Yes (`container.commit()`) |
| Tensorlake | Yes (filesystem or memory, see below) |
| Modal | Yes (filesystem) |
| boxd | Yes (memory and disk, running processes included) |
| Maritime | Yes (disk, as a named snapshot) |
| Daytona, E2B, Local, Ray, RunPod, Safehouse | No |

Maritime snapshots outlive the sandbox; delete them through Maritime when no
longer needed. Pass their name as `snapshot_id=` to restore.

Restore a Docker snapshot using `image=snap.snapshot_id`; Docker does not map
`snapshot_id`. Modal, Tensorlake, and boxd accept `snapshot_id`; boxd snapshots
outlive the sandbox, so remove them with `boxd snapshot remove` when you are
done. Daytona can create
from an existing provider snapshot via `snapshot_id`, although this adapter
cannot create snapshots with `snapshot()`.

#### Snapshot kind

`snapshot(kind=...)` asks for a `"filesystem"` snapshot (disk only; a sandbox
restored from it boots fresh) or a `"memory"` snapshot (disk, memory and
running processes). Only Tensorlake lets the caller choose. Any other backend
raises `FeatureNotSupportedError` when a kind is given, as does a Tensorlake
SDK too old to request it: a snapshot of a different kind is never returned in
its place. Without `kind`, each backend takes the one kind it has, and
Tensorlake takes its own default.

```python
snap = sb.snapshot(kind="memory")
snap.kind, snap.state      # "memory", "completed"
```

Tensorlake `snapshot()` returns only once the snapshot is `completed`, which
is when it is durable; before that it may exist only on the machine that took
it. The wait is bounded by `backend_options={"snapshot_timeout_secs": ...}`
(default 300). When it runs out, `SandboxTimeoutError` carries the snapshot id
in `context["snapshot_id"]` with `outcome` unknown, since the snapshot may
still complete: find it with `list_snapshots()` or delete it. Restore a memory
snapshot with the `cpu=` and `memory_mb=` of the sandbox it was taken from.

#### Listing and deleting snapshots

Snapshots outlive their sandbox. On Tensorlake, list and delete them through
the client; other backends raise `FeatureNotSupportedError`.

```python
client = SandboxClient("tensorlake")
for snap in client.list_snapshots():
    print(snap.snapshot_id, snap.kind, snap.state, snap.created_at, snap.details)
client.delete_snapshot(snap.snapshot_id)
```

A live sandbox can delete a snapshot too, with its own session's credentials:
`sb.delete_snapshot(snap.snapshot_id)`.

The listing is the whole project's, in every state (`in_progress`,
`local_ready`, `completed`, `failed`, ...), including snapshots this library
did not take. `details` carries the source `sandbox_id`, `size_bytes`,
`snapshot_uri` and `base_image` when Tensorlake reports them. Deleting a
snapshot that is already gone succeeds.

### Suspend and wake

`suspend()` pauses a sandbox, keeping its memory and disk, and `wake()` starts
it running again. Both block until the sandbox has changed state. A suspended
sandbox cannot run commands. The method is `wake()` because `resume()` already
means reattaching to a sandbox from its session state.

```python
sb = Sandbox("tensorlake", backend_options={"name": "builder"})
sb.suspend()
sb.wake()
```

Tensorlake and Phron support this (the control plane offers it for Tensorlake,
not for Phron). Tensorlake does so only for sandboxes
created with a name and refuses to suspend an unnamed sandbox. Other backends
raise `FeatureNotSupportedError`.

### Lifecycle

```python
# Context manager (recommended) — auto-destroys on exit
with Sandbox("local") as sb:
    sb.execute_code("print('hi')")

# Manual cleanup (bounded, idempotent, retrying)
sb = Sandbox("docker")
sb.execute_code("print('hi')")
result = sb.destroy(timeout_secs=30.0, retries=3)
# DestroyResult(gone=True, outcome=ErrorOutcome.SUCCEEDED)

# Check state
sb.is_alive       # True/False
sb.backend_name   # "docker"
sb.provider_resource_id  # provider ID, or None for local-style backends
```

`Sandbox.destroy(*, timeout_secs=30.0, retries=3)` (and `AsyncSandbox.destroy`
with the same keyword arguments) returns a frozen `DestroyResult(gone, outcome)`
exported from `bespokelabs.sandbox`:

- **Idempotent & already-gone:** Calling `destroy()` on an already-destroyed
  handle or when the provider raises a confirmed `SandboxNotFoundError` marks
  the handle destroyed and returns
  `DestroyResult(gone=True, outcome=ErrorOutcome.SUCCEEDED)`.
- **Bounded wall-clock wait:** Each backend `destroy()` attempt runs on a daemon
  thread bounded by `timeout_secs` (pass `timeout_secs=None` for an unbounded
  call). If the provider hangs past `timeout_secs` or raises
  `SandboxTimeoutError` with `outcome=ErrorOutcome.UNKNOWN`, `destroy()` returns
  promptly with `DestroyResult(gone=False, outcome=ErrorOutcome.UNKNOWN)`
  without retrying and leaves `is_alive` as `True`. When a backend session
  accepts a `timeout` keyword argument (such as Daytona), the remaining budget
  is also forwarded to the provider call.
- **Retries & errors:** Retryable `SandboxError` failures whose `outcome` is not
  `ErrorOutcome.UNKNOWN` (for example `SandboxRateLimitError`) are retried up to
  `retries` times with exponential backoff and jitter inside the remaining
  `timeout_secs` budget. Non-retryable failures (such as
  `SandboxAuthenticationError`) and retryable failures that exhaust `retries`
  are re-raised with `is_alive` remaining `True`. Invalid `timeout_secs` or
  `retries` values raise `SandboxConfigurationError`. Context-manager exit
  (`__exit__` / `__aexit__`) remains best-effort so cleanup failures do not mask
  exceptions raised inside the block.

`is_alive` tracks whether this wrapper has been destroyed; it does not poll the
provider or detect external termination. Cleanup behavior varies by adapter:
some suppress provider deletion errors. Use provider inventory or configured
control-plane reconciliation when you need confirmation of resource removal.

### Reusing a client across many sandboxes

`Sandbox(backend, ...)` builds a fresh provider connection per sandbox. When
launching many sandboxes on one backend, create a `SandboxClient` once and
reuse it — provider-level state (the Docker daemon connection, Daytona auth,
the Ray runtime) is shared across `create()` calls:

```python
from bespokelabs.sandbox import SandboxClient

client = SandboxClient("docker")

for task in tasks:
    with client.create(image="python:3.12-slim") as sb:
        sb.execute_code(task)
```

`client.create(...)` accepts the same keyword arguments as `Sandbox(...)`
and returns a regular `Sandbox` session. `SandboxClient(backend)` validates
the backend name and SDK availability up front — it raises
`BackendNotInstalledError` immediately if the backend's extra isn't
installed — but performs no network I/O until `create()`.

### Async

`AsyncSandboxClient` / `AsyncSandbox` mirror the sync API with coroutine
methods, so you can create and drive many sandboxes concurrently from one
event loop:

```python
import asyncio
from bespokelabs.sandbox import AsyncSandbox, AsyncSandboxClient

async def run_snippet(client: AsyncSandboxClient, code: str) -> str:
    async with await client.create() as sb:
        result = await sb.execute_code(code)
        return result.stdout

async def main():
    client = AsyncSandboxClient("local")
    snippets = ["print(1 + 1)", "print(2 + 2)"]
    outputs = await asyncio.gather(*(run_snippet(client, c) for c in snippets))
    print(outputs)

asyncio.run(main())
```

One-step creation works too: `sb = await AsyncSandbox.create("local")`.
Use one `AsyncSandboxClient` per event loop. Execution, files, `run_agent`,
snapshots, resume, and destruction are awaitable; `session_state()` and
properties remain synchronous. The wrapper does not expose `agent()` or
`agent_tools()`.

Backend SDKs are synchronous, so async calls are offloaded to worker
threads — the event loop is never blocked. The exception is
`sb.native`: it returns the provider's synchronous SDK object, so call its
methods off the loop, e.g.
`await asyncio.to_thread(sb.native.stats, stream=False)`. Note that the missing-SDK check
(`BackendNotInstalledError`) surfaces at the first `await client.create()`
rather than at `AsyncSandboxClient(...)` construction, which does no I/O.

## Caller-provided token sources

`RemoteSandboxClient`, `JobClient`, `AsyncRemoteSandboxClient`, and
`AsyncJobClient` accept an optional `token_source` (and
`refresh_margin_secs: float = 30.0`) instead of, or alongside, `api_key`. The
async clients accept either a synchronous `TokenSource` or an asynchronous
`AsyncTokenSource`. The SDK stays issuer-neutral and Pydantic-only: it never
signs or verifies tokens and reads only the unverified JWT `exp` claim (when no
explicit `Token.expires_at` is given) to schedule proactive refreshes.

Exported symbols from `bespokelabs.sandbox`:

- `TokenSource` (sync `Protocol`) and `AsyncTokenSource` (async `Protocol`):
  - `get_create_approval(request: CreateApprovalRequest) -> str | Token`
  - `get_resource_token(resource_kind: str, resource_id: str, actions: Sequence[str] | frozenset[str]) -> str | Token`
- `CreateApprovalRequest(resource_kind, method, path, body, json_body, idempotency_key=None)` —
  `body` is the exact deterministically serialized UTF-8 request body the SDK
  is about to send so issuers can bind `request_sha256` directly to
  `hashlib.sha256(request.body).hexdigest()`.
- `Token(value, expires_at=None, body=None, idempotency_key=None)` — optional
  wrapper whose `repr()` and `str()` always redact `value` to `'[REDACTED]'`
  and never include raw `body` bytes. For create approvals, `body: bytes`
  replaces the SDK's serialized request body and `idempotency_key: str`
  replaces the caller's `Idempotency-Key` header.
- `TokenSourceError` — `SandboxError` subclass (`ErrorCode.TOKEN_SOURCE`) raised
  when `token_source` raises or returns an invalid token, keeping issuer-side
  refusals distinct from service HTTP `401`/`403` responses. The original
  issuer exception is preserved on `.cause` (preserving custom attributes such
  as budget limits or retry-after values) across initial fetches, proactive
  refreshes, and 401 retries, while `__cause__` is suppressed (`from None`) so
  `message`, `str()`, `repr()`, `traceback.format_exc()`, and
  `logger.exception()` never leak token text or raw exception messages.
- `AsyncRemoteSandboxClient` / `AsyncRemoteSandbox` and `AsyncJobClient` /
  `AsyncRemoteJob` — async counterparts to `RemoteSandboxClient` /
  `RemoteSandbox` and `JobClient` / `RemoteJob`.

Header and refresh behavior:

- **Create requests (`POST /v1/sandboxes`, `POST /v1/jobs`):** The body is
  serialized once and passed to `get_create_approval(...)`. If the returned
  `Token` supplies `body` and/or `idempotency_key`, the client sends those in
  place of its own serialized body and `Idempotency-Key`. The approval is sent
  as `Authorization: Bearer <approval>` when `api_key` is omitted, or as
  `X-Create-Approval: <approval>` alongside `Authorization: Bearer <api_key>`
  when both are provided. An unconsumed approval is cached for retries of the
  same create request (reusing the exact same approval token, replacement
  `body`, and replacement `idempotency_key` after a lost response or 5xx, and
  fetching again only if the cached approval has expired or entered the
  configured `refresh_margin_secs`), and evicted once the create response is
  successfully validated.
- **Per-resource requests:** Tokens are fetched via
  `get_resource_token(resource_kind, resource_id, actions)` using the action
  names from `ROUTE_ACTION_MAP` and cached per
  `(resource_kind, resource_id, frozenset(actions))` (thread-safe) until within
  `refresh_margin_secs` of expiry.
- **Organization-wide routes** (such as `list()`, `costs()`, `reconciliation()`):
  Require an `api_key`; without one, the client raises `RemoteSandboxError` /
  `RemoteJobError` with `code="authentication"`.
- **Single retry on HTTP 401 `token_expired`:** On `401` with
  `detail.code == "token_expired"`, the client invalidates the cached token,
  requests one fresh token, and retries the request exactly once (reusing the
  exact same body bytes on create). A second `401` raises without looping.
- **Handles:** `RemoteSandbox` (returned by `create()`, `attach(id)`, or the
  zero-RPC `client.sandbox(id)`) and `RemoteJob` (returned by `client.job(id)`)
  reuse the parent client's `token_source` and token cache. Client, handle, and
  `Token` `repr()` outputs never include raw keys, tokens, or approvals.

## Exceptions

```python
from bespokelabs.sandbox import (
    SandboxError,              # Base class for all errors (carries provider_message)
    SandboxCreationError,      # Sandbox failed to start
    SandboxExecutionError,     # Code or command execution failed
    SandboxNotFoundError,      # Sandbox, session, or snapshot not found
    SandboxPathNotFoundError,  # File or directory path not found inside a sandbox
    BackendNotInstalledError,  # pip package missing for chosen backend
    FeatureNotSupportedError,  # Backend doesn't support this operation
    TokenSourceError,          # Caller-provided token source failed or refused
)
```

All exceptions inherit from `SandboxError`, so you can catch broadly or narrowly:

```python
try:
    sb.snapshot()
except FeatureNotSupportedError:
    print("This backend doesn't support snapshots")
except SandboxError as e:
    print(f"Something else went wrong: {e}")
```

## Lifecycle telemetry

Every `create`, `setup` (preset, clone, files, workspace), `exec`, and
`destroy` emits one `telemetry.SandboxEvent` with backend, duration, outcome,
and the stable error code. Events are logged to
`bespokelabs.sandbox.telemetry` (WARNING on failure) and passed to listeners:

```python
from bespokelabs.sandbox import telemetry

telemetry.add_listener(
    lambda e: statsd.timing(
        f"sandbox.{e.op}", e.duration_secs * 1000,
        tags=[f"backend:{e.backend}", f"outcome:{e.outcome}"],
    )
)
```

A command that exits non-zero is `outcome="ok"` with `exit_code` set. Events
never include commands, code, paths, env vars, or error messages.

For distribution metrics (such as Daytona's idle-gap metrics), register a
custom callback with `bespokelabs.sandbox.set_metrics_sink(fn)` (`fn(name,
value, tags)`) or set DogStatsD env vars (`DD_DOGSTATSD_SOCKET`,
`DD_AGENT_HOST` / `DD_DOGSTATSD_HOST`, `DD_DOGSTATSD_PORT`). Pass `None` to
reset. See
[Daytona idle-gap metrics](BACKENDS.md#idle-gap-metrics).
