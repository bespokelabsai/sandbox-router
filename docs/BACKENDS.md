# Backends and feature support

[Back to README](../README.md)

Provider requirements, Monty usage, adapter capabilities, and authentication settings.

**On this page**

- [Supported Backends](#supported-backends)
- [Local](#local)
- [Cloud](#cloud)
- [Maritime: cloud microVMs](#maritime-cloud-microvms)
- [Monty: local Python execution](#monty-local-python-execution)
- [Novita: Code Interpreter](#novita-code-interpreter)
- [Phron: Sandboxes and Devboxes](#phron-sandboxes-and-devboxes)
- [Kubernetes: pods on your own cluster](#kubernetes-pods-on-your-own-cluster)
- [Daytona: lifecycle defaults, keepalive, and idle-gap metrics](#daytona-lifecycle-defaults-keepalive-and-idle-gap-metrics)
- [Feature Support Matrix](#feature-support-matrix)
- [Remote-Driver Capability Table](#remote-driver-capability-table)
- [Environment Variables](#environment-variables)

## Supported Backends

### Local

Local execution needs no provider account. Docker, Ray, and Safehouse have
the runtime requirements listed below.

| Backend | Extra | Requires |
|---|---|---|
| Local subprocess | _(none)_ | Python installed |
| [Monty](https://github.com/pydantic/monty) | `[monty]` | Bundled Monty worker binary |
| [Agent Safehouse](https://github.com/eugene1g/agent-safehouse) | _(none)_ | macOS + `safehouse` CLI |
| [Docker](https://www.docker.com) | `[docker]` | Docker daemon running |
| [Ray](https://www.ray.io) | `[ray]` | Ray installed (local or remote cluster) |

### Cloud

| Backend | Extra | Auth |
|---|---|---|
| [Daytona](https://www.daytona.io) | `[daytona]` | `DAYTONA_API_KEY` |
| [Tensorlake](https://tensorlake.ai) | `[tensorlake]` | `TENSORLAKE_API_KEY` or `tl login` |
| [Modal](https://modal.com) | `[modal]` | `MODAL_TOKEN_ID` + `MODAL_TOKEN_SECRET` |
| [RunPod](https://www.runpod.io) | _(none)_ | `RUNPOD_API_KEY` + registered SSH key |
| [E2B](https://e2b.dev) | `[e2b]` | `E2B_API_KEY` |
| [Novita](https://novita.ai) | `[novita]` | `NOVITA_API_KEY` |
| [Phron](https://phron.net/products/sandboxes/) | `[phron]` (Python 3.11+) | `PHRON_API_KEY` |
| [boxd](https://boxd.sh) | `[boxd]` | `BOXD_API_KEY` |
| [Maritime](https://maritime.sh) | _(none)_ | `MARITIME_API_KEY` |
| [Google Cloud Batch](https://cloud.google.com/batch) (jobs only) | `[gcp-batch]` | Application Default Credentials |
| [Kubernetes](https://kubernetes.io) (your own cluster; sandboxes and jobs) | `[kubernetes]` | kubeconfig, or the pod's service account in-cluster |

You only need to install the backend you use. The others are lazily imported.

Local and Ray execute subprocesses on the host or Ray worker and inherit its
environment. Their workspace path rewriting is a convenience, not an OS
security boundary. Safehouse wraps subprocesses with its macOS policy, while
its file helpers still access the host directly. Use the isolation properties
of your selected backend when deciding which workloads to run.

## Maritime: cloud microVMs

`Sandbox("maritime")` uses Maritime's REST API with the Python standard
library. Set `MARITIME_API_KEY`; optionally set `MARITIME_API_URL` to another
API root. No extra package is needed. Use `template=` or `snapshot_id=` for
a provider template or saved disk; the adapter rejects `image=`, `dockerfile=`
and `gpu=`. Preset setup runs on first boot.

```python
with Sandbox("maritime", cpu=2, memory_mb=4096,
             timeout_secs=600, workdir="/home/user") as sb:
    sb.write_file("hello.py", "print('hello')")
    print(sb.execute_command("python3", ["hello.py"]).stdout)
```

CPU rounds up to whole vCPUs (1–16), memory to whole GiB (1–64), and disk
has a 5 GiB minimum. Commands run through Bash in `/home/user` or `workdir`,
with supplied environment variables. The binary-safe file API resolves
relative paths against the same directory.

`timeout_secs` remains the per-command timeout, capped at one hour. An
explicit value also selects `POST /api/sandboxes/ephemeral` and sets
`timeLimitMinutes`, rounded up to whole minutes and clamped to Maritime's
5-minute minimum and 24-hour maximum. The ephemeral API has a separate
idle expiry (default five minutes); `backend_options={"idleMinutes": 60}`
can change it. Omitted timeouts use `POST /v1/sandboxes` without adding a
lifetime timer. Legacy timer fields cannot be mixed with an explicit
`timeout_secs`. See Maritime's
[ephemeral API](https://maritime.sh/docs/ephemeral-sandboxes).

All network modes work at creation and through `set_network()`. Allowlists
accept hostnames and wildcard domains, not CIDRs. `expose_port()` returns a
private URL containing the sandbox's token: treat the URL as a credential.
`snapshot()` creates a named disk snapshot that outlives the sandbox.
`native` raises `FeatureNotSupportedError`; use `provider_resource_id` with
the provider's REST API when needed.

`list_sandboxes(labels)` filters all pages of live sandboxes by metadata,
including paused sandboxes. Set labels through
`backend_options={"metadata": {"run": "42"}}`. The adapter reserves the
`bespokelabs_session` metadata key to retain the original workdir, environment
overlay and command timeout across clients. **This metadata and serialized
session state contain supplied environment values, which may be secrets.**
Protect access to them and avoid logging them. The reserved entry is excluded
from `SandboxListing.labels` and cannot be overwritten through backend options.
Legacy or externally created sandboxes without this entry resume with default
settings; an explicit serialized session state can provide the settings.
Malformed reserved metadata raises instead of silently losing context.

## Monty: local Python execution

Monty runs a Python subset in a local Rust interpreter worker. It needs no
provider account or Docker daemon. Install `bespokelabs-sandbox[monty]`
(Python 3.10+), then use the same code and file APIs:

```python
from bespokelabs.sandbox import NetworkPolicy, Sandbox

with Sandbox(
    "monty",
    memory_mb=64,
    timeout_secs=5,
    network=NetworkPolicy(mode="none"),
    files={"/data/numbers.json": "[1, 2, 3]"},
) as sb:
    result = sb.execute_code(
        "import json\n"
        "numbers = json.loads(open('/data/numbers.json').read())\n"
        "print(sum(numbers))"
    )
    print(result.stdout)  # 6
```

Globals and files persist between calls in one sandbox. `execute_code()`
accepts `python` or `python3` and returns captured stdout/stderr and an exit
code; trailing expression values are not printed automatically. `return_type=`
still parses printed JSON. `SandboxClient` and the async wrappers also work;
each sandbox owns a separate worker pool, closed by `destroy()` or context exit.
Calls on the same session are serialized.

Files live in memory through Monty's `OSAccess`, including writes from code
and single-file uploads/downloads. `workdir` is an absolute **virtual** POSIX
path (default `/`), created automatically and reset before each execution.
Relative SDK paths use that directory. `env_vars` exposes only supplied
values; host files, environment, network and modules are not exposed.
Explicit synchronous host callbacks can be registered for one execution through
`execute_code(..., external_functions={"ask": ask})`; see the
[callback API, limits and cancellation contract](SDK_REFERENCE.md#monty-host-callbacks).
Callbacks run on the host and need their own deadlines and budgets.
Networking is always unavailable, including with the default legacy
`allow_internet=True`; explicit `network=` accepts only `none`.

`memory_mb` limits Monty's allocator usage, not worker RSS or total host memory.
`timeout_secs` sets the per-feed execution budget, per-turn worker deadline,
and sleep budget; it is not a single end-to-end wall-clock deadline.
Timeouts return exit code 124; guest errors return 1. A timeout, memory/output
limit, exhausted suspension budget, or worker crash closes the session: create a new sandbox afterward.
Ordinary syntax and runtime errors leave the session usable.

Supported `backend_options` are `binary_path` (explicit worker executable),
`max_output_bytes` (default 10 MiB per execution), `max_file_bytes` (default
50,000,000 total file-content bytes), `max_recursion_depth` (default 1000),
and `max_suspensions` (default 1000 host round trips per session). Numeric limits
must be positive; unknown options are rejected. File and output budgets are
separate from interpreter memory.

Shell commands, CLI agents, package installation, presets, `git_repo`, directory
transfers, executable permissions, images, CPU/GPU reservations, disk volumes,
ports, snapshots, and session reattachment are unsupported. Use `files=` (or
`build_files_map`) to seed directory contents. Monty is a language-level sandbox;
it does not provide container/VM isolation or full CPython/package compatibility.
See the upstream [language limitations](https://pydantic.dev/docs/monty/limitations/)
and [security model](https://pydantic.dev/docs/monty/concepts/security/).

## Novita: Code Interpreter

Install `bespokelabs-sandbox[novita]` and supply `NOVITA_API_KEY` through your
process environment. `NOVITA_DOMAIN` is optional; the adapter leaves endpoint
selection to the SDK. This is a separate backend; the E2B adapter is unchanged.

```python
from bespokelabs.sandbox import Sandbox

sb = Sandbox("novita", timeout_secs=600)
try:
    result = sb.execute_code("print(6 * 7)")
    print(result.stdout)
    sb.write_file("/tmp/data.bin", b"\x00\xff")
    assert sb.read_file("/tmp/data.bin") == b"\x00\xff"
finally:
    sb.destroy()  # Explicit cleanup surfaces errors; context exit is best-effort.
```

The adapter forwards `timeout_secs` as `timeout` (seconds, router default 600),
`template` as `template`, and `env_vars` as `envs`. `backend_options` is merged
last. A custom template must include the Code Interpreter/Jupyter runtime;
an arbitrary base template is not sufficient. The SDK default is
`code-interpreter-v1`. The documented default region is `us-phx-1`, domain
`us-phx-1.sandbox.novita.ai`. This pair passed the dedicated public and protected
live acceptance tests with SDK 2.1.3; other regions/templates were not tested.

Supported adapter operations are Python execution (`python`/`python3`), synchronous
shell commands (including nonzero exit results), file listing, binary-safe
read/write and whole-file upload/download, explicit destruction, and port
exposure. Python execution errors return exit code 1 and traceback in stderr.
`expose_port()` returns HTTPS and, for protected services, the
`Sandbox-Traffic-Access-Token` header recommended by the current
[secured-access guide](https://docs.novita.ai/guides/sandbox-secured-access).
This header passed live protected-service checks before and after reconnect;
missing/wrong tokens were rejected. SDK 2.1.3 itself still uses
`E2B-Traffic-Access-Token` internally for `run_code`; the adapter does not patch
SDK internals or change the E2B adapter. `TRAFFIC_ACCESS_TOKEN` in documentation
examples is a variable holding the credential, not an HTTP header name.
Headers are secrets; do not log them. Start and bind your service to `0.0.0.0` separately.

No snapshots, jobs, listing protocol, separate pause/resume API, runtime network
updates, or generic CPU/RAM/disk/GPU/image mappings are provided. Dockerfiles
and restrictive `NetworkPolicy` modes remain rejected by shared validation.
`allow_internet=False` is **not mapped** and does not enforce isolation. Native
creation options are an escape hatch, not portable network-policy support.

### Reattachment and lifecycle

State contains only the sandbox ID and API domain, never credentials or access
tokens. `Sandbox.resume(state)` creates a fresh `Novita(domain=...)` client and
calls `code_interpreter.connect(sandbox_id)`. The SDK returns a
`CodeInterpreterSandbox` and obtains controller/traffic authentication itself.
The adapter uses no cached handle, raw GET reconstruction, or deprecated handle
constructor. It does not create a replacement or rerun workspace/preset setup.
Credentials must be supplied separately in the reconnecting process environment.

This is native SDK connect behavior, not read-only attachment: SDK 2.1.3 POSTs
`/sandboxes/{id}/connect` with its default `timeout=300`. It may extend a running
sandbox's expiry and can wake a paused sandbox. The adapter neither gates on
running state/auto-resume policy nor restores the old expiry. No additional
pause, snapshot restore, or automatic recreation feature is implemented; recovery
of paused, deleted, or expired resources is not an adapter acceptance guarantee.
Paused recovery was not live-tested. Ambiguous connect timeouts/transport errors
have unknown outcome and are not marked retryable.

State serialization supports domain-based endpoints only: custom
`api_url`/`sandbox_url` overrides and SDK debug mode cannot be serialized. They
remain SDK connection settings, not secret-bearing URLs saved in JSON. Reconnect
uses current environment credentials and SDK connection configuration; callers
must supply consistent settings in a different process.

The verified SDK baseline is **novita-sandbox 2.1.3** (import `novita_sandbox`,
package metadata requires Python >=3.9; this project requires >=3.10). Both
`Novita().code_interpreter.create(...)` and `.connect(id)` return
`CodeInterpreterSandbox`. The optional dependency remains `>=2.1.3,<2.2` as a
conservative tested-baseline bound, not because the adapter still needs the old
internal reconstruction path. Earlier/newer SDK releases and other Python
versions were not tested, so the supported range has not been broadened.

Files use `read(path, format="bytes")` (SDK `bytearray`, converted to `bytes`)
and `EntryInfo.type == FileType.DIR` (`"dir"`, versus `"file"`). A completed
nonzero command raises `CommandExitException` with stdout, stderr and exit code;
the adapter returns those fields as `SandboxResult`. `kill()` returns `False`
only for an already-absent resource (HTTP 404); other failures are surfaced.

References: [PyPI 2.1.3](https://pypi.org/project/novita-sandbox/2.1.3/),
[first Code Interpreter sandbox](https://docs.novita.ai/guides/sandbox-your-first-agent-sandbox),
[regions](https://docs.novita.ai/guides/sandbox-faq-regions),
[connect semantics](https://docs.novita.ai/guides/sandbox-connect).

### Dedicated acceptance tests

Offline, from a checkout installed with `[dev,novita]`:

```bash
python -m pytest -q tests/test_novita_backend.py tests/test_novita_e2e.py
```

The live tests are skipped unless explicitly opted in. After securely injecting
`NOVITA_API_KEY`, choose the domain/template deliberately and run **only** this
Novita target (the general regression suite probes unrelated providers):

```bash
NOVITA_RUN_E2E=1 \
NOVITA_DOMAIN=us-phx-1.sandbox.novita.ai \
NOVITA_E2E_TEMPLATE=code-interpreter-v1 \
python -m pytest -q tests/test_novita_e2e.py --tb=short --show-capture=no \
  -o log_cli=false -o log_level=CRITICAL --junitxml=novita-e2e.xml
```

Do not enable local-variable traceback capture or SDK debug logging. The two
cases test public and protected services, use test-owned resources with a
300-second initial lifetime, reconnect through a new SDK client, and explicitly
destroy and verify absence by GET/404 in `finally`. The report records SDK version,
domain/template, resource ID, pre/post-connect `end_at`, expiry delta and cleanup
evidence, not credentials or headers. Expiry equality is not an acceptance
criterion. Missing credentials or required settings after opting in cause a skip,
not a pass. A protected reconnect failure remains an acceptance blocker; tests
must not switch the sandbox to public or bypass authentication.

Dedicated acceptance passed on 2026-11-13 UTC with Python 3.13.14,
SDK 2.1.3, `us-phx-1.sandbox.novita.ai` / `code-interpreter-v1`:

- Offline adapter and actual SDK `httpx.MockTransport`: **68 passed**, with
  socket connections blocked; opt-out live tests: **2 skipped**.
- Public/protected live tests: **2 passed, 0 failed, 0 skipped**. Python state
  and sandbox ID survived fresh-client and separate-process reconnect. Shell
  success/nonzero results, binary/empty files, transfers, directory listing and
  service access passed. Protected services rejected missing/wrong tokens with
  HTTP 403; both test resources were explicitly destroyed and confirmed absent
  by GET/404. Native connect extended their lifetimes, as expected.

Paused recovery, other regions/templates, and other SDK versions remain
unverified and outside this acceptance scope. Other providers' cloud tests
were not executed. Do not collect `tests/test_regression.py` for Novita-only
validation: its collection can create unrelated provider resources.

## Google Cloud Batch: detached jobs

`gcp_batch` runs detached jobs only (`SandboxClient("gcp_batch").submit_job`);
it has no interactive sandboxes. (Kubernetes runs both; see
[Detached jobs on Kubernetes](#detached-jobs-on-kubernetes).) A job is one Batch job with one task, or
with `task_count` tasks of the same command, on VMs
in your own project, authenticated with Application Default Credentials.

Beyond the generic `JobSpec` fields, `backend_options` reaches these Batch
features:

| Feature | `backend_options` |
|---|---|
| Container (default) or a shell script on the VM | `runnable` (`container` / `script`); a script job takes `command` as the script text and no `image` |
| Environment variables from Secret Manager | `secret_env_vars` (`{"NAME": "projects/<project>/secrets/<name>/versions/<version>"}`); the VMs' service account needs `roles/secretmanager.secretAccessor`. `GcpBatchClient.capabilities.ephemeral_job_secret` is `True` (all other built-in backends default to `False`). |
| Boot disk | `boot_disk_image`, `boot_disk_type` (size is `JobSpec.disk_mb`, raised to the image's minimum when smaller unless `boot_disk_fit_image` is `False`) |
| GPU drivers | Installed when `JobSpec.gpu` is set; `install_gpu_drivers` requests them for an accelerator-optimized `machine_type`, or turns them off |
| VM hardening | `block_project_ssh_keys`, `no_external_ip`, `network` / `subnetwork`, `service_account` |
| Labels | `JobSpec.labels` on the job and its VMs; `instance_labels` on the VMs only; `job_labels_on_instances=False` keeps job labels off the VMs |
| Placement and cost | `region` / `regions` / `region_quota`, `allowed_locations`, `machine_type`, `provisioning_model` |
| Retries | `max_retry_count` retries any failed task; with `retry_exit_codes` (e.g. `[50001]` for a preempted Spot VM) only those exit codes are retried and any other failure is final |
| Several tasks in one job | `task_count` (1 to 10,000) and `parallelism` (1 to `task_count`); each task reads its index from Batch's `BATCH_TASK_INDEX`, and the status counts tasks by outcome in `details["tasks"]` |

A job that fails before any task exits reports why in `JobStatus.reason`:
`quota_exceeded` when the project's quota does not cover the VMs,
`capacity_unavailable` when the zone has none to give (a stock-out, worth
retrying in another zone or region), and `batch_failed` for anything else.

See [Detached jobs](SDK_REFERENCE.md#detached-jobs-google-cloud-batch) for
every key and its validation, and [Hosted jobs](HOSTED_JOBS.md) for which of
them a remote caller of the hosted API may send.

## Phron: Sandboxes and Devboxes

[Phron](https://phron.net/products/sandboxes/) serves an
[E2B-compatible API](https://phron.net/docs/sandboxes/e2b/), so the adapter
uses the core `e2b` SDK. Install `bespokelabs-sandbox[phron]` (Python 3.11 or
newer; an `e2b` older than 2.68.1 raises `BackendNotInstalledError`) and set
`PHRON_API_KEY`. `PHRON_DOMAIN` optionally overrides
`phronsandbox.com`. The `E2B_API_KEY`, `E2B_DOMAIN` and `E2B_API_URL`
variables do not apply to this backend, and it refuses to run while
`E2B_SANDBOX_URL` is set.

```python
from bespokelabs.sandbox import Sandbox

with Sandbox("phron", cpu=2, memory_mb=4096) as sb:
    print(sb.execute_command("echo hello").stdout)
    sb.suspend()  # memory, processes and files are kept
    sb.wake()
```

`template=` chooses one of three
[types](https://phron.net/docs/sandboxes/types/):

| Type | `template=` | vCPUs | GiB of memory per vCPU |
|---|---|---|---|
| Standard Sandbox, an isolated environment for running code | `base` (default), or another template | 1, 2, 4, 8, 16, 24 | 2, 3, 4 |
| Standard Devbox, a full Linux machine with its own kernel, Docker, systemd and a desktop | `computer` | 1, 2, 4, 8 | 2, 3, 4 |
| Performance Devbox, the same on faster processors, in Germany only | `computer@cpu=performance` | 1, 2, 4, 8, 16, 24 | 2, 3, 4, 6 (24 vCPUs: 2, 3, 4) |

```python
with Sandbox(
    "phron", template="computer@cpu=performance", cpu=4, memory_mb=8192
) as machine:
    print(machine.execute_command("docker --version").stdout)
```

`cpu` and `memory_mb` are rounded up to the next size of the type (the defaults
become 1 vCPU and 2 GiB); a request above the type's largest size raises
`SandboxConfigurationError`. The adapter reads the type from the template name,
so your own Devbox template counts as a Standard Sandbox unless it ends in
`@cpu=performance`. The control plane uses the type's rounded size and rates for
create-approval limits, placement and cost estimates. Devboxes
[cost more](https://phron.net/pricing/devbox/) and include 10 GiB of disk per
vCPU. A Standard Sandbox estimate leaves out the default disk when `disk_mb` is
not set. `disk_mb` rounds up to whole GiB and is added to
the template name (`base@disk=20`). `template=` picks a template (default
`base`). Sandboxes run in Europe: Falkenstein by default, and
`template="base@hel1"` selects Helsinki. An explicit `image=` raises
`FeatureNotSupportedError`, and `backend="auto"` placement skips Phron for such
a request; presets run their setup commands instead of using their image.

`timeout_secs` is the sandbox lifetime: a sandbox is deleted when it passes.
A pause ends that timer, and `wake()` or `resume()` starts a new one with the
same value; a `backend_options["timeout"]` override is that value. A command
may run as long as that lifetime (600 seconds when the session does not know
it), in place of the SDK's default of 60 seconds; extending the lifetime on the
native object does not extend this.
`execute_code()` runs `<language> -c <code>` (`python` means `python3`); there
is no persistent interpreter between calls.

If a create may have arrived but gets no usable answer (a timeout or a dropped
connection, a 502 or 504, or an answer the SDK cannot read),
`SandboxCreationError` has `outcome="unknown"`: the sandbox may exist, and the
control plane does not fail over. A connection that could not be made raises
`SandboxConnectionError`, and the control plane can fail over.

The SDK does not retry a create here (the adapter passes `retries=0`), so a
failed create is reported once, and SDK users lose the SDK's automatic retry of
a 429 on create. `destroy()`, `suspend()`, `wake()` and `resume()` keep the
SDK's retries. `backend_options["retries"]` sets the count for those four calls
(and is kept in `session_state()`); it does not apply to the create. The object from `native` keeps `retries=0` after a create: pass
`retries=` on control-plane calls made on it.

`env_vars` are set when the sandbox is created, and every command gets them,
also after `suspend()` / `wake()` or `resume()`; they are not part of
`session_state()`. Code in the sandbox can read them. Phron keeps them only in
the sandbox's memory: they are lost on a restart that starts from disk, and
they are not carried into saved templates. `labels` are stored as the
sandbox's metadata, and `backend_options["metadata"]` entries merge on top.
The limits are 64 KiB for environment variables and 16 KiB for metadata.
`name` is ignored. `allow_internet=False` and `network=` modes other than `public` are
rejected; set the
[egress policy](https://phron.net/docs/sandboxes/egress/) on Phron instead.
There is no snapshot API and no GPU. Ports are private: send the headers that
`expose_port()` returns. A request to an exposed port may resume a paused
sandbox; this has not been verified. `backend_options` is merged into
`Sandbox.create`.

The control plane does not offer suspend and wake for Phron yet, because it has
no way to reach a paused sandbox again after a server restart. `suspend()` and
`wake()` work in the SDK.

## Kubernetes: pods on your own cluster

`Sandbox("kubernetes")` runs each sandbox as one single-container Pod on a
cluster you operate. Install `bespokelabs-sandbox[kubernetes]` (the official
`kubernetes` Python client, 26.1.0 or newer).

```python
from bespokelabs.sandbox import NetworkPolicy, Sandbox

with Sandbox(
    "kubernetes",
    image="python:3.12-slim",
    cpu=2,
    memory_mb=4096,
    timeout_secs=3600,
    network=NetworkPolicy(mode="none"),
    backend_options={
        "namespace": "sandboxes",
        "labels": {"team": "research"},
        "runtime_class": "gvisor",
    },
) as sb:
    print(sb.execute_command("python -V").stdout)
```

**Credentials.** Inside a pod the client uses that pod's service account.
Anywhere else it reads your kubeconfig (`KUBECONFIG`, else `~/.kube/config`)
and its current context. `backend_options["context"]` or `KUBERNETES_CONTEXT`
picks another context, and always uses the kubeconfig. The namespace is
`backend_options["namespace"]`, else `KUBERNETES_NAMESPACE`, else the
namespace of the pod or of the kubeconfig context, else `default`.

**How `Sandbox(...)` arguments map onto the Pod.**

| Argument | Pod |
|---|---|
| `image` | Container image (default `python:3.12-slim`) |
| `cpu`, `memory_mb`, `disk_mb` | `cpu`, `memory` and `ephemeral-storage`, as requests equal to limits |
| `gpu` | A whole number of GPUs, e.g. `gpu="1"`, as an `nvidia.com/gpu` limit. Pick a GPU model with `node_selector` |
| `env_vars` | Container environment |
| `workdir` | Container working directory; commands start there |
| `timeout_secs` | Per-command timeout. When you pass it explicitly it is also the pod's `activeDeadlineSeconds`: Kubernetes kills the pod that long after it starts. A preset or default timeout never caps the pod's lifetime |
| `network` | See below |

**`backend_options`.** An unknown key is rejected.

| Key | Effect |
|---|---|
| `context`, `namespace` | Which cluster and namespace (see above) |
| `labels` | Pod labels, which `list_sandboxes(labels)` matches. Characters a label cannot hold become `-`, and names and values are cut to 63 characters; listing applies the same mapping |
| `annotations` | Pod annotations |
| `command` | Container command in place of the idle keep-alive (`tail -f /dev/null`): an argv list, or a shell string run with `sh -c`. The sandbox is usable only while it keeps running |
| `service_account` | Service account the pod runs as |
| `automount_service_account_token` | Mount that account's API token into the pod. Default `False`: sandboxed code gets no cluster credentials |
| `node_selector`, `tolerations` | Scheduling, in the Pod spec's own shapes |
| `runtime_class` | `runtimeClassName`, e.g. a sandboxed runtime such as gVisor or Kata Containers |
| `image_pull_secrets`, `image_pull_policy` | Names of pull Secrets; `Always`, `IfNotPresent` or `Never` |
| `privileged` | Run the container privileged. Default `False` |
| `gpu_resource` | Extended resource that `gpu` counts, instead of `nvidia.com/gpu` |
| `gpu_type` | Provider-neutral GPU class/type name mapped via `gpu_type_node_selectors` or `gpu_node_selector_key` (raises `SandboxConfigurationError` if unmapped) |
| `gpu_node_selector_key` | Node label key used when `gpu_type` is set (for example `cloud.google.com/gke-accelerator`). Can also be set as a default on `KubernetesClient(gpu_node_selector_key=...)` |
| `gpu_type_node_selectors` | Mapping of GPU type name to `nodeSelector` dict (takes precedence over `gpu_node_selector_key`). Can also be set on `KubernetesClient(gpu_type_node_selectors=...)` |
| `network_policy_labels` | Labels applied to the Pod for matching cluster-managed `NetworkPolicy` selectors. Validated/sanitized and cannot collide with reserved `bespokelabs.sandbox/*` or `app.kubernetes.io/managed-by` labels. Can also be set as defaults on `KubernetesClient(network_policy_labels=...)` |
| `secret_env_vars` | Variables read from pre-existing Kubernetes Secrets in the pod's namespace, as `{"NAME": "<secret name>/<key>"}` (injected via `secretKeyRef`, never plain-text values) |
| `env_from_secrets` | List of pre-existing Kubernetes Secret names injected via `envFrom` (`secretRef`) |
| `secret_env` | Mapping of variable names to sensitive string values stored in an ephemeral, pod-owned `Opaque` Secret (`sandbox-env-<pod>`) and injected via `envFrom` so values never appear in the Pod spec |
| `ephemeral_block_volumes` | List of ephemeral raw block volume specs (`{"name": ..., "device_path": "/dev/...", "size_gb": 50, "storage_class": "...", "access_modes": ["ReadWriteOnce"]}` — or `"size": "50Gi"` instead of `"size_gb"`). Emits `volumeDevices` on the container and `ephemeral.volumeClaimTemplate` with `volumeMode: Block` on the Pod (useful for fast overlayfs/ext4 storage inside microVM / Kata Docker-in-Docker pods). Can also be set as a default on `KubernetesClient(ephemeral_block_volumes=...)` |
| `env_vars_in_secret` | When `True`, moves `env_vars` into the same ephemeral, pod-owned `Opaque` Secret instead of plain-text container `env`. Default `False` |
| `create_timeout` | Seconds to wait for the pod to run (default 300) |

`host_network` raises `FeatureNotSupportedError`: sandboxes never share the
node's network namespace. Pods also get `enableServiceLinks: false`, so the
namespace's Service addresses are not injected into the environment.

**Creation failures.** A pod whose image cannot be pulled, or whose container
cannot be created or exits at once, fails the create with the reason
Kubernetes reports (for example `ImagePullBackOff: ...`). A pod that cannot be
scheduled is given until `create_timeout`, since an autoscaler may still add a
node; the timeout error then carries the scheduler's message and the pod's
latest warning events. Either way the pod (and its NetworkPolicy) is deleted
before the error is raised. The error's `context["cleanup"]` is `deleted`, or
says why the delete failed, in which case `outcome` is `unknown`.

**Secrets.** Avoid putting sensitive values in plain-text Pod `env`:
- Reference pre-existing Secrets with `secret_env_vars={"API_KEY": "my-secret/api-key"}` (`secretKeyRef`) or `env_from_secrets=["my-secret"]` (`envFrom`).
- Pass `secret_env={"API_KEY": "..."}` (and/or `env_vars_in_secret=True`) to have the backend create the Pod first and then atomically create a pod-owned `Opaque` Secret (`sandbox-env-<pod>`) with `metadata.ownerReferences` pointing to the Pod's UID from creation (injected via `envFrom`). Because ownership is set at Secret creation time, a crash at any point during `create()` cannot leave behind an unowned Secret. If Secret creation fails, the Pod is deleted before re-raising. `destroy()` also deletes the Secret best-effort (ignoring 404), and `KubernetesClient.cleanup_orphaned_secrets(namespace=...)` sweeps any legacy `sandbox-env-*` Secrets whose Pod is gone. Key collisions across `env_vars`, `secret_env`, and `secret_env_vars` are rejected before creating any resources. Secret values are never stored in `session_state()`, logs, error messages, or `repr()`.

**GPU by type.** Keep defaults provider-neutral by configuring `gpu_type_node_selectors` or `gpu_node_selector_key` on `KubernetesClient(...)` or in `backend_options`:

```python
client = KubernetesClient(
    gpu_node_selector_key="cloud.google.com/gke-accelerator",  # example label key
)
```

When `backend_options["gpu_type"]` is requested without a matching entry in `gpu_type_node_selectors` and without `gpu_node_selector_key`, `create()` raises `SandboxConfigurationError` instead of silently ignoring the request. Use `node_selector` and `tolerations` for any additional scheduling constraints.

**Commands and files.** `execute_command` and `execute_code` use the exec API
and return the command's stdout, stderr and exit code. A shell string runs
under `bash` when the image has it, else `sh`. Set
`backend_options={"exec_timeout": <seconds>}` (or
`KubernetesClient(exec_timeout=...)`) to bound session exec/file operations
separately from the pod's `timeout_secs` (`activeDeadlineSeconds`), or pass
`timeout=<seconds>` on `execute_command`, `KubernetesSession.execute_code`,
`read_file`, `write_file`, `list_files`, `upload_file`, or `download_file`
(`timeout <= 0` raises `SandboxConfigurationError`). A command still running
after its timeout returns `SandboxResult(..., exit_code=124, timed_out=True)`
and closes the websocket (distinguishable from a command that genuinely exited
124, which has `timed_out=False`); Kubernetes does not promise to stop a
process whose exec connection closed, so it may keep running in the pod. File
reads and writes stream a tar archive over exec, so they are binary-safe and
need `tar`, `sh` and `head` in the image (BusyBox versions work). A timed-out
file operation raises `SandboxTimeoutError`; `read_file` and `list_files` raise
`SandboxPathNotFoundError` when the target path does not exist, and
`SandboxExecutionError` for other failures.

**Network.** `network=NetworkPolicy(mode="none")` creates a Kubernetes
NetworkPolicy that selects only that pod and allows no egress; it is created
before the pod and deleted after the pod is gone. `mode="allowlist"` with
`cidrs` allows egress to those CIDRs only, so DNS lookups fail too unless a
CIDR covers the cluster's DNS service; `domains` raise `FeatureNotSupportedError`, because a
NetworkPolicy cannot name domains. `public` creates no policy. You can also attach `network_policy_labels` (per
sandbox or via `KubernetesClient(network_policy_labels=...)`) to match
pre-existing cluster-managed `NetworkPolicy` objects alongside or instead of
the per-pod CIDR `NetworkPolicy`. **Enforcement
depends on the cluster's network plugin:** a cluster whose CNI does not
implement NetworkPolicy accepts the object and enforces nothing. Check yours
before relying on it. `set_network()` is not supported.

**Ports.** `expose_port(port)` returns `http://<pod IP>:<port>`. It is
reachable from inside the cluster network only, is not authenticated, and no
Service, Ingress or load balancer is created. From outside the cluster use
your own Service or `kubectl port-forward`.

**Resume, listing, and end status.** Session state is the namespace and pod name (plus the
kubeconfig context, when one was chosen). `resume` raises
`SandboxNotFoundError` when the pod is gone. Pass `exec_timeout=<seconds>` to
`SandboxClient.resume(state, exec_timeout=...)`,
`AsyncSandboxClient.resume(state, exec_timeout=...)`,
`Sandbox.resume(state, exec_timeout=...)`, or
`KubernetesClient.resume(data, exec_timeout=...)` (or set `data["timeout"]`) to
override the default 600s per-command timeout when resuming (for example from a
listing entry). A pod that exists but no longer runs (it failed or passed its
deadline) still resumes, so that it can be destroyed; commands on it raise with
the pod's phase and normalized `SandboxEnd` details attached to
`error.context` (`end_status`, `oom_suspected`, `exit_code`, `end_message`,
`end`).
`list_sandboxes(labels, namespace=None)` lists this backend's sandbox pods in
any phase, in the specified `namespace` or else the client default / environment
/ kubeconfig namespace. A pod that reached its deadline stays in the cluster as
`Failed` until it is destroyed.

Call `sb.get_end_status()`, `client.get_end_status("<namespace>/<pod>")`
(also on `AsyncSandbox` / `AsyncSandboxClient`), or the backend session/client
directly to inspect why a pod stopped. It returns `None` while the pod is active
(`Running`/`Pending`), or a `SandboxEnd(status, exit_code, message, oom_suspected)`
covering `OOMKilled` (`FAILURE`, `oom_suspected=True`), `DeadlineExceeded`
(`TIMEOUT`), `Preempted` (`PREEMPTED`), `Evicted`/`NodeLost` (`EVICTED`),
`Completed`/`Succeeded` (`SUCCESS`), `Error`/`Failed` (`FAILURE`),
`deletionTimestamp` (`DELETED`), and HTTP `404` (`NOT_FOUND`).

`sb.native` is the `kubernetes.client.CoreV1Api` in use; split
`sb.provider_resource_id` (`<namespace>/<pod name>`) for the arguments its
calls take.

**RBAC.** The identity that creates sandboxes needs, in the sandbox namespace:

| Resource | Verbs | Used for |
|---|---|---|
| `pods` | `create`, `get`, `delete` | Lifecycle, status, `expose_port` |
| `pods` | `list` | `list_sandboxes` only |
| `pods/exec` | `create`, `get` | Commands and file transfer (`get` for the websocket upgrade) |
| `events` | `list` | Optional: adds warning events to a create-timeout error |
| `networkpolicies` (`networking.k8s.io`) | `create`, `delete` | Only for `network` modes `none` and `allowlist` |
| `secrets` | `create`, `list`, `delete` | Only for ephemeral secrets (`secret_env` or `env_vars_in_secret=True`) and `cleanup_orphaned_secrets()` |
| `daemonsets` (`apps`) | `create`, `get`, `delete` | Only for `warm_image()` image pre-pulling |

**Fast start / pre-pull workflow.** Kubernetes does not support live pod
snapshots. To minimize cold-start latency:
1. Build and push content-addressed images using the in-cluster BuildKit helper
   (`dockerfile=` + `backend_options["build_registry"]`, see below) or CI.
2. Call `client.warm_image(image, node_selector=..., tolerations=..., image_pull_secrets=..., bootstrap_image="busybox:1.36", pause_image="registry.k8s.io/pause:3.10", timeout=300.0, cleanup=True)`
   (available on `SandboxClient`, `AsyncSandboxClient`, and `KubernetesClient`)
   to pre-pull the image onto matching sandbox nodes via a managed `apps/v1`
   DaemonSet (`sandbox-prepull-<hash>`, keyed by image and effective scheduling
   and pull options). The DaemonSet does not require `sh` or `tail` inside the
   target image (it works on distroless and `scratch` images). Pass
   `cleanup=False` to keep the DaemonSet running so newly scaled nodes also
   pre-pull the image.
3. Set `backend_options={"image_pull_policy": "IfNotPresent"}` so pods reuse
   cached node images instead of querying the registry on every start.

**Not supported.** Snapshots (taking, listing or deleting them), `suspend()`
and `wake()`, `set_network()`, and domain allow-lists.

### Building from a Dockerfile on Kubernetes

`Sandbox("kubernetes", dockerfile=...)` builds the image inside the cluster
and starts the sandbox from it. You name a repository the cluster can push to
and pull from:

```python
with Sandbox(
    "kubernetes",
    dockerfile="env/Dockerfile",
    backend_options={
        "build_registry": "registry.example.com/team/sandboxes",
        "build_push_secret": "registry-push",       # dockerconfigjson Secret
        "image_pull_secrets": ["registry-pull"],    # for the sandbox pod
    },
) as sb:
    sb.execute_command("python -V")
```

The build is a `batch/v1` Job that runs [BuildKit](https://github.com/moby/buildkit)
in rootless mode (`moby/buildkit:v0.35.1-rootless` by default) and pushes the
image. There is no standalone "build an image" call: the build happens as
part of creating a sandbox, as on the other backends.

| Key | Effect |
|---|---|
| `build_registry` | Repository to push to and pull from, e.g. `registry.example.com/team/sandboxes` (no tag). Required with `dockerfile=` |
| `build_push_secret` | Name of a `kubernetes.io/dockerconfigjson` Secret with push credentials, mounted as the builder's Docker config |
| `build_service_account` | Service account for the build pod, for registries that authenticate the workload itself. Its API token is not mounted |
| `build_cache_repo` | Repository for BuildKit's registry cache (`mode=max`), so a changed Dockerfile reuses unchanged layers |
| `build_timeout` | Seconds one build may take (default 1800) |
| `builder_image` | Another rootless BuildKit image, e.g. a mirror of the default |

**Unchanged builds are skipped.** The image is pushed as
`<build_registry>:<tag>`, where the tag is a digest of the Dockerfile, every
file in the context (contents, names, executable bit; not times or owners)
and the builder image. The build Job's name is derived from that reference,
and a finished build Job is kept as the record that the image exists. Creating
another sandbox from the same inputs finds the Job and builds nothing; a
build that another process already started is waited for instead of being run
twice. Delete the Job (`sandbox-build-...`) to force a rebuild, for example
after removing the image from the registry. A failed build is deleted, so the
next create tries again, and its error carries the end of the build output.

**The build context travels in a ConfigMap**, so no shared volume or object
store is needed. A ConfigMap holds at most 1 MiB, so the context is limited to
700 KiB after gzip compression; a larger one is rejected before anything is
created, with its size in the error. Use a smaller `context_dir`, or build and
push the image yourself and pass `image=`. `.dockerignore` is honored by the
build but does not shrink what is uploaded. The ConfigMap is owned by the
build Job and removed as soon as the build finishes.

**Security.** The builder runs as a non-root user and is not privileged, but
rootless BuildKit needs `seccompProfile: Unconfined` and an unconfined
AppArmor profile to set up its user namespace. A namespace that enforces the
`baseline` or `restricted` Pod Security Standard rejects such a pod: run
builds in a namespace that allows it, or build elsewhere and use `image=`.
The build pod does not use the sandbox's `service_account`, `node_selector`,
`tolerations` or `runtime_class`.

**RBAC for builds**, in addition to the sandbox verbs:

| Resource | Verbs | Used for |
|---|---|---|
| `jobs` (`batch`) | `create`, `get`, `delete` | The build Job; `delete` removes a failed build |
| `configmaps` | `create`, `delete` | The build context |
| `pods` | `list` | Finding the build pod after a failure |
| `pods/log` | `get` | The build output in a failed build's error |

### Detached jobs on Kubernetes

`SandboxClient("kubernetes")` also runs [detached jobs](SDK_REFERENCE.md#detached-jobs-google-cloud-batch)
(`submit_job`, `job_status`, `wait_job`, `job_logs`, `cancel_job`), each as
one `batch/v1` Job with a single container:

```python
from bespokelabs.sandbox import JobSpec, SandboxClient

client = SandboxClient("kubernetes")
job_id = client.submit_job(JobSpec(
    command=["python", "train.py"],
    image="registry.example.com/trainer:1",
    cpu=4, memory_mb=8192, timeout_secs=2 * 3600,
    labels={"team": "evals"},
    backend_options={
        "namespace": "jobs",
        "job_id": "train-2026-10-17",              # makes the submit idempotent
        "secret_env_vars": {"API_KEY": "provider-keys/api-key"},
        "ttl_seconds_after_finished": 86400,
    },
))                                                  # "jobs/train-2026-10-17"
status = client.wait_job(job_id, poll_secs=10)
print(status.state, status.exit_code, status.reason)
print(client.job_logs(job_id, tail=100))
```

The job id is `<namespace>/<Job name>`. Status, logs and cancel find the
cluster through `KUBERNETES_CONTEXT` (or the current context), so a job
submitted with `backend_options["context"]` needs that variable set to be
read back.

| `JobSpec` | Job |
|---|---|
| `command` | Container command: an argv list as is, a string under `sh -c` |
| `image` | Container image (required) |
| `cpu`, `memory_mb`, `disk_mb`, `gpu` | As for sandboxes |
| `env_vars`, `workdir`, `labels` | Container environment and working directory; labels on the Job and its pods, sanitized as for sandboxes |
| `timeout_secs` | The Job's `activeDeadlineSeconds`. It counts from when the Job starts, so time spent waiting for a node or an image is included |
| `allow_internet=False` | The job's pods are labelled `bespokelabs.sandbox/egress=none`, and one NetworkPolicy per namespace, `bespokelabs-sandbox-jobs-deny-egress`, denies egress to every pod with that label. It is created on first use and left in place. Enforcement depends on the network plugin, as for sandboxes |

`backend_options` takes the sandbox keys that describe a pod (`context`,
`namespace`, `service_account`, `automount_service_account_token`,
`node_selector`, `tolerations`, `runtime_class`, `image_pull_secrets`,
`image_pull_policy`, `annotations`, `privileged`, `gpu_resource`) and:

| Key | Effect |
|---|---|
| `secret_env_vars` | Variables read from Kubernetes Secrets in the job's namespace, as `{"NAME": "<secret name>/<key>"}`. The Job carries a `secretKeyRef`, never the value |
| `max_retry_count` | The Job's `backoffLimit` (default 0): how many failed pods are retried, counted across all tasks of the job |
| `ttl_seconds_after_finished` | Kubernetes deletes the finished Job and its pods after this many seconds. Unset, they are kept until you delete them |
| `task_count`, `parallelism` | An Indexed Job with `task_count` completions (1 to 10,000), at most `parallelism` at once (default: all). Each task reads its index from `BATCH_TASK_INDEX` and the total from `BATCH_TASK_COUNT`, the names Cloud Batch uses; `details["tasks"]` counts tasks by outcome |
| `job_id`, `job_id_prefix` | The Job's name, or the prefix of a random one (default `job`) |

**Idempotent submit.** With `job_id`, submitting again returns the existing
job instead of starting another, provided the spec is the same. The Job
carries a SHA-256 digest of its own manifest (canonical, sorted-key JSON) in
the `bespokelabs.sandbox/spec-sha256` annotation; a second submit whose
digest differs raises `SandboxConfigurationError`.

**States and reasons.**

| Job | `state` | `reason` |
|---|---|---|
| No pod has started | `pending` | `capacity_unavailable` (unschedulable), `image_pull_failed`, `quota_exceeded` (a ResourceQuota blocks the pod), or none; the cluster's message is in `details["message"]` |
| A pod started | `running` | |
| `Complete` | `succeeded` | |
| `Failed`, deadline passed | `failed` | `timeout` |
| `Failed`, a pod failed | `failed` | `exit_code` (with `exit_code`), `out_of_memory`, `evicted` (node pressure, drain, taint or shutdown), `preempted` (by the scheduler), `pod_failed` (no exit code reported) |
| `Failed`, no pod left to read | `failed` | `job_failed` |
| Cancelled, pods stopping | `running` | `cancelling` |
| Cancelled, pods gone | `cancelled` | `cancelled` |
| Being deleted | `running` | `deleting` |
| Not found | `unknown` | `job_not_found` |

A pending reason is advice, not an outcome: the job stays `pending` until it
runs, is cancelled, or reaches its deadline, and a job that times out while
unschedulable ends as `timeout` because Kubernetes removes its pods.

**Cancel.** `cancel_job` suspends the Job, which makes Kubernetes delete its
pods, and marks it with the `bespokelabs.sandbox/cancelled` annotation. The
Job object stays (with no pods), so it keeps reading as `cancelled`;
`ttl_seconds_after_finished` does not remove it, so delete it yourself when
you no longer need the record.

**Logs.** `job_logs` reads the pods' logs through the API, oldest task first.
They exist only while the pods do: not after a cancel, and not after the TTL
removes the Job.

**RBAC for jobs**, in the job's namespace (jobs need none of the sandbox
verbs above):

| Resource | Verbs | Used for |
|---|---|---|
| `jobs` (`batch`) | `create`, `get` | Submit and status |
| `jobs` (`batch`) | `patch` | `cancel_job` |
| `pods` | `list` | Status and logs |
| `pods/log` | `get` | `job_logs` |
| `events` | `list` | Status of a job that has no pod yet |
| `networkpolicies` (`networking.k8s.io`) | `create` | Only for `allow_internet=False` |

## Daytona: lifecycle defaults, keepalive, and idle-gap metrics

### Lifecycle defaults

Daytona's documented 15-minute idle auto-stop is an SDK-side default; an
organization's effective default can be disabled, and auto-delete/auto-archive
timers only count while stopped. When the caller does not specify a field (or
passes `None` in `backend_options`), the Daytona backend fills:

| Field | Default | Notes |
|---|---|---|
| `auto_stop_interval` | `240` min (4h) | Skipped when `auto_pause_interval` is non-zero or when `timeout_secs` is passed explicitly (which sets `auto_stop_interval=0` so `ttl_minutes` governs lifetime) |
| `auto_delete_interval` | `60` min after stop | Skipped when `ephemeral` is set (since `ephemeral` controls auto-delete) |
| `ttl_minutes` | `1440` min (24h) | Wall-clock backstop when `timeout_secs` is omitted; an explicit `timeout_secs` replaces it |

Explicit values in `backend_options` — including `0` ("disabled" for auto-stop
and TTL, or "delete on stop" for auto-delete) — are always preserved. Portable
`idle_timeout_secs` (mapped to `auto_stop_interval`, rounded up to whole
minutes, minimum `1`) and `delete_on_stop` (mapped to `ephemeral`) override
both the defaults above and the `auto_stop_interval=0` set by an explicit
`timeout_secs`, while still yielding to explicit keys in `backend_options`
(including a nonzero `auto_pause_interval`, which skips the derived
`auto_stop_interval`, and an explicit `auto_delete_interval`, which skips the
derived `ephemeral`).

### In-flight keepalive (heartbeat)

While a blocking `execute_command` or `execute_code` call is in flight, the
Daytona backend calls `Sandbox.refresh_activity()` every 5 minutes (`300s`) so
Daytona's idle auto-stop clock cannot expire mid-call. The heartbeat stops when
the call returns or raises. Each refresh uses a 30-second request timeout, logs
failures without breaking the call, and gives up for the remainder of that call
after 3 consecutive failures.

Configure the interval in seconds with
`backend_options={"keepalive_interval_secs": ...}` or
`BESPOKELABS_SANDBOX_DAYTONA_KEEPALIVE_SECS` (`0` disables it). The active
interval (from either source) is persisted in `session_state()` so a session
resumed from `session_state()` keeps it regardless of the resuming process's
environment. Note that `list_sandboxes()` listings carry only `sandbox_id`, so
resuming from a listing falls back to the resuming process's environment and
default (just like `workdir`). Processes
started in the background and polled are not covered; the polling calls
themselves count as activity.

### Idle-gap metrics

The Daytona backend records two distribution metrics per session:

- `bespokelabs.sandbox.idle_gap_seconds` — emitted (at `DEBUG` on logger
  `bespokelabs.sandbox.metrics`) after each Toolbox call (`execute_command`,
  `execute_code`, `list_files`, `read_file`, `write_file`, `upload_file`,
  `download_file`), measuring seconds since the previous activity mark (session
  start/resume, previous call start/end, or successful keepalive). Includes
  `op`.
- `bespokelabs.sandbox.max_idle_gap_seconds` — emitted once (at `INFO`) at
  `destroy()` (after the delete, so a slow sink cannot delay cleanup),
  including trailing idle time before `destroy()`.

Default tags are `backend:daytona`, `sandbox_class` (e.g. `cpu2-mem4g` or
`unknown`), and `caller` (from `BESPOKELABS_SANDBOX_CALLER` when set). Optional
sandbox-label mappings can be configured via
`backend_options={"metric_tag_labels": {"tag": "label-key"}}` or
`BESPOKELABS_SANDBOX_METRIC_TAG_LABELS="tag=label-key,..."` (persisted in
`session_state()`, including `{}` — not recovered when resuming from
`list_sandboxes()`; a mapped `caller` label overrides
`BESPOKELABS_SANDBOX_CALLER`). `backend_options={"metric_tags": {...}}` is
applied last and wins.

Points go to the first configured sink (with no extra dependency), in order:
1. A callable registered with `bespokelabs.sandbox.set_metrics_sink(fn)`
   (`fn(name, value, tags)`), run synchronously on the caller's thread.
2. DogStatsD to a local Datadog Agent via `DD_DOGSTATSD_SOCKET` (Unix datagram
   socket) or `DD_AGENT_HOST` / `DD_DOGSTATSD_HOST` (UDP, port
   `DD_DOGSTATSD_PORT`, default `8125`), appending `env` / `service` from
   `DD_ENV` / `DD_SERVICE` when set. Failed socket setup retries every 30s.
3. No-op (structured JSON lines are still written to
   `bespokelabs.sandbox.metrics`). Emission never raises.

## Modal: resource limits, GPU pinning, and readiness

- **Capabilities and validation:** `ModalClient.capabilities` declares
  `max_timeout_secs=86400` and `disk=False`. Passing `timeout_secs > 86400` or
  an explicit `disk_mb` raises `SandboxConfigurationError` before calling the
  Modal API.
- **CPU, memory, idle timeout, and `workdir`:** `cpu_limit` and
  `memory_limit_mb` are passed as `(cpu, cpu_limit)` and
  `(memory_mb, memory_limit_mb)`. When `cpu_limit > cpu`, the adapter sets
  `OMP_NUM_THREADS`, `OPENBLAS_NUM_THREADS`, `MKL_NUM_THREADS`,
  `NUMEXPR_NUM_THREADS`, and `VECLIB_MAXIMUM_THREADS` to `str(int(cpu_limit))`
  unless already supplied in `env_vars`. `idle_timeout_secs` maps to
  `idle_timeout`, and `workdir` maps to `workdir`. Older Modal SDKs whose
  `Sandbox.create` signature does not accept `idle_timeout` or `(request,
  limit)` tuples for `cpu`/`memory` raise `FeatureNotSupportedError` with an
  upgrade hint. Explicit keys in `backend_options` still win.
- **GPU syntax and `gpu_exact`:** By default (`gpu_exact=True`), `"H100"` is
  pinned to `"H100!"`, `"H100:2"` to `"H100!:2"`, and `"A100"` to
  `"A100-40GB"` (preserving count suffixes). Already-pinned or explicit specs
  (`"H100!"`, `"A100-80GB"`, `"L40S"`, `"any"`) are untouched. Pass
  `gpu_exact=False` to disable pinning. Invalid GPU syntax raises
  `SandboxConfigurationError`.
- **Readiness:** `ModalControl.wait_ready` and `AsyncModalControl.wait_ready`
  poll a bounded no-op `true` command until it succeeds or `timeout` elapses.
  After each unsuccessful probe, they check `end()` (and `Sandbox` readiness
  waits on other backends check `control.end()` or `session.get_end_status()`
  when exposed) and fail immediately with `SandboxCreationError` carrying the
  `SandboxEnd` details (`end_status`, `exit_code`, `oom_suspected`, and
  optional `end_message`) if the sandbox has already terminated. On timeout,
  Modal probes `is_scheduled` to raise `SandboxCapacityError` (unscheduled) or
  `SandboxCreationError(outcome=ErrorOutcome.UNKNOWN, retryable=True)`
  (scheduled or unknown).

## Detached jobs on Daytona and Modal

Both `daytona` and `modal` implement `SandboxJobBackend` (`submit_job`,
`job_status`, `job_logs`, `cancel_job`) plus `job_read_file` and `list_jobs`
using the shared detached-job launcher in `bespokelabs.sandbox._jobs`.

- **Submission & isolation:** `submit_job` creates a sandbox using the existing
  backend adapter (forwarding `image`, `snapshot_id`, `cpu`, `memory_mb`,
  `disk_mb`, `gpu`, `env_vars`, `labels`, `workdir`, `timeout_secs`,
  `allow_internet=False` → `NetworkPolicy(mode="none")`, and `backend_options`),
  stages `JobSpec.files`, writes a POSIX `sh` wrapper script under
  `/tmp/.bespokelabs-job`, and starts it detached (`nohup`, with a `trap '' HUP`
  fallback). The returned `job_id` is the provider sandbox ID. If staging or
  launching fails after creation, the sandbox is destroyed before raising.
- **State & cleanup:** The launcher records `pid`, `launched`, `output.log`, an
  atomically written `exit_code` (`exit_code.tmp.$$` → `mv -f`), and an
  optional `keep_after_exit` marker file. `job_status` probes via the bounded
  `control()` client, re-checking `exit_code` after `kill -0` fails to avoid
  racing with process exit. It returns `running`, `succeeded`, `failed`, or
  `unknown` with `reason` in `{"job_not_found", "not_started", "process_lost"}`.
  When `job_not_found` occurs and `SandboxNotFoundError.context["end"]` is
  present, `details["end"]` and `details["oom_suspected"]` are populated. When
  `keep_after_exit=False` (default), the sandbox is terminated (best-effort)
  once a terminal state is read; when `keep_after_exit=True`, the sandbox stays
  alive for `job_read_file` / `job_logs` until `cancel_job` is called.
- **Listing & cancellation:** Every job sandbox is tagged with
  `bespokelabs.job=true` (cannot be overridden by `backend_options`), which
  `list_jobs(labels=...)` filters on alongside any caller labels. `cancel_job`
  terminates the sandbox synchronously and returns `cancelled` (or `unknown`
  with `reason="job_not_found"` if already gone).

## Feature Support Matrix

### Snapshot & Suspend Capabilities (`BackendCapabilities`)

| Backend | `filesystem_snapshot` | `memory_snapshot` | `suspend_resume` | Notes |
|---|---|---|---|---|
| `tensorlake` | Yes | Yes | Yes | Supports filesystem & memory snapshots and suspend/wake |
| `modal` | Yes | SDK-gated (opt-in) | No | `memory_snapshot=True` capability when Modal SDK exposes `Sandbox.snapshot_memory` or (`Sandbox.experimental_snapshot` / `Sandbox._experimental_snapshot` with `Sandbox.create(..., _experimental_enable_snapshot=...)`). Pass `memory_snapshot=True` at create time (default `False`) to opt in to `_experimental_enable_snapshot=True`; restore uses `from_memory_snapshot` / `from_snapshot` / `_experimental_from_snapshot` / `create(..., snapshot=...)` |
| `daytona` | No | No | No | `DaytonaSession.snapshot()` is not supported; declarative client-level snapshots are managed via `DaytonaClient.create_snapshot` |
| `docker` | Yes | No | No | Container commit filesystem snapshot |
| `phron` | No | No | Yes | Pause keeps memory, processes and files (`suspend()` / `wake()`); SDK only, not through the control plane |
| `boxd` | No | No | No | `BoxdSession.snapshot()` captures memory and disk without a kind parameter; kind-aware snapshot capabilities are not declared |
| `e2b`, `kubernetes`, `novita`, `runpod`, `local`, `safehouse`, `ray`, `monty`, `maritime`, `gcp_batch` | No | No | No | — |

This table describes the adapters in this repository, not every feature offered
by each provider's native SDK. “Interpreter” means an installed binary that
accepts `-c`; use shell commands for other language runtimes.

Monty's Python-only capability set is described [above](#monty-local-python-execution).
Novita's reattachment limitations are covered in the
[Novita section](#novita-code-interpreter).

| Feature | Local | Safehouse | Docker | Ray | Daytona | Tensorlake | Modal | RunPod | E2B | Novita | Phron | boxd | Maritime | Kubernetes |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `execute_code` | Interpreter | Interpreter | Interpreter | Interpreter | Python | Interpreter | Interpreter | Interpreter | Python | Python | Interpreter | Interpreter | Interpreter | Interpreter |
| `execute_command` | Shell | Shell | Shell | Shell | Shell | Shell | Shell | SSH | Shell | Shell | Shell | Shell | Shell | Shell |
| `list_files` | Native | Native | `find` / `ls` | Native | Native SDK | via `ls` | Native SDK | via SSH | Native SDK | Native SDK | Native SDK | Native SDK | File API | `find` / `ls` |
| `read_file` | Native | Native | `get_archive` | Native | Native SDK | via `cat` | Native SDK | via SSH | Native SDK | Binary SDK | Native SDK | Native SDK | Binary file API | tar over exec |
| `write_file` | Native | Native | `put_archive` | Native | Native SDK | via base64 | Native SDK | via SSH | Native SDK | Native SDK | Native SDK | Native SDK | Binary file API | tar over exec |
| `upload_file` | `shutil.copy` | `shutil.copy` | `put_archive` | Actor RPC | Native SDK | via base64 | Native SDK | via SSH | Native SDK | Whole file | Whole file | Native SDK | Whole file | tar over exec |
| `download_file` | `shutil.copy` | `shutil.copy` | `get_archive` | Actor RPC | Native SDK | via base64 | Native SDK | via SSH | Native SDK | Whole file | Whole file | Native SDK | Whole file | tar over exec |
| `snapshot` | No | No | Yes | No | No | Yes | Yes | No | No | No | No | Yes | Yes (disk) | No |
| `snapshot(kind=)` | No | No | No | No | No | filesystem, memory | No | No | No | No | No | No | No | No |
| `list_snapshots()` / `delete_snapshot(id)` | No | No | No | No | Client-level | Yes | No | No | No | No | No | No | No | No |
| `suspend()` / `wake()` | No | No | No | No | No | Named sandboxes | No | No | No | No | Yes | No | No | No |
| `dockerfile=` | Rejected | Rejected | Local build | Rejected | Declarative build | Rejected | `Image.from_dockerfile` | Rejected | Rejected | Rejected | Rejected | Rejected | Rejected | In-cluster BuildKit build |
| `image_import` (control plane) | No | No | No | No | No | Yes | No | No | No | No | No | No | No | No |
| `image_prepare` (control plane) | No | No | Direct no-op | No | Direct no-op | Yes | Direct no-op | No | No | No | No | No | No | Direct no-op |
| `expose_port` | No | No | Published port | No | Preview link + token | Proxy URL + API key | Tunnel | No | `get_host` | `get_host` + token | `get_host` + token | Public HTTPS proxy | Private HTTPS + token | Pod IP (in-cluster only) |
| Resource limits | No | No | cpu, memory | cpu (Ray) | cpu, memory, disk | cpu, memory, disk, gpu | cpu, memory, gpu | cpu, memory, disk, gpu | Tier-based | Template-defined | cpu, memory, disk (fixed steps) | cpu, memory (size class) | cpu, memory, disk | cpu, memory, disk, gpu |
| `allow_internet=False` (legacy, prefer `network=`) | Ignored | Ignored | Yes | Ignored | Ignored | Yes | Ignored | Rejected | Ignored | Ignored | Rejected | Yes | Yes | Yes (NetworkPolicy) |
| `network=` modes | public | public | public, none | public | all | public, none | all | public | public | public | public | all | all (no CIDRs) | public, none, allowlist (CIDRs only) |
| `docker=True` (Docker-in-sandbox) | Rejected | Rejected | Rejected | Rejected | Yes (Sysbox) | Rejected | Rejected | Rejected | Rejected | Rejected | Rejected | Rejected | Rejected | Yes (`privileged` pod) |
| `labels=` (portable metadata) | Ignored | Ignored | Ignored | Ignored | `labels` (normalized) | Ignored | `tags` (max 10, normalized) | Ignored | `metadata` | Ignored | `metadata` | Ignored | Ignored | `labels` |
| `name=` (portable sandbox name) | Ignored | Ignored | Ignored | Ignored | `name` (normalized) | Ignored | `name` (normalized) | Ignored | Ignored | Ignored | Ignored | Ignored | Ignored | Ignored |
| `list_sandboxes(labels)` | No | No | No | No | Labels | `name` only | Tags | No | No | No | No | No | Metadata | Labels |
| Detached jobs (`submit_job` / `wait_job` / `list_jobs`) | No | No | No | No | Yes (sandbox) | No | Yes (sandbox) | No | No | No | No | No | No | Yes (`batch/v1`, no `list_jobs`) |
| `signed_url_transfer` (requires `ObjectStore`, allowed egress, and `python3` in image) | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes | Yes |
| `stop_app(name)` / `list_apps()` | No | No | No | No | No | No | Yes | No | No | No | No | No | No | No |
| `set_network()` | No | No | No | No | Yes | No | public, allowlist | No | No | No | No | Yes | Yes | No |
| Isolation | Process-level | macOS `sandbox-exec` | Container | Process | Full VM | Container | Container | Container | Full VM | MicroVM | Standard Sandbox, or a Devbox (`template="computer"`) | Full VM | MicroVM | Container (or your `runtime_class`) |
| `native` | No | No | `Container` | Actor handle | SDK `Sandbox` | SDK sandbox | `modal.Sandbox` | No | SDK `Sandbox` | SDK `Sandbox` | SDK `Sandbox` | `boxd` client | No | `CoreV1Api` client |
| `gpu=` reservation | No | No | No | No | No | Yes | Yes | Yes | No | No | No | No | No | Yes (count) |
| Needs install | Nothing | `safehouse` CLI | Docker daemon | `ray` | API key | `tl login` | API key | API key + OpenSSH | API key | API key | API key | API key | API key | Cluster access |

Daytona applies CPU/RAM/disk overrides when creating from `image`; the snapshot
creation path uses the snapshot's resources. Passing `timeout_secs` explicitly
on Daytona sets `ttl_minutes` and `auto_stop_interval=0` (preventing idle
auto-stop from stopping long-running sandboxes such as 24-hour runs, unless
`auto_stop_interval` is overridden in `backend_options`). When `timeout_secs`
and lifecycle options are omitted, Daytona defaults to
`auto_stop_interval=240`, `auto_delete_interval=60`, and `ttl_minutes=1440`
(see [Daytona: lifecycle defaults, keepalive, and idle-gap metrics](#daytona-lifecycle-defaults-keepalive-and-idle-gap-metrics)).
Modal enforces a limit of 10 tags per sandbox (validated across merged `labels`
and `backend_options["tags"]` before creation). Both Daytona and Modal
deterministically normalize label values (up to 63 characters) and `name=` (up
to 63 characters; lowercase `[a-z0-9-]` on Daytona, `[A-Za-z0-9._-]` on Modal)
by appending `-<8-hex-sha256>` when sanitizing or shortening while leaving
already-valid short values unchanged. `list_sandboxes(labels)` applies the same
normalization to its filter, and `SandboxListing.labels` returns the normalized
values stored by the provider. RunPod CPU/RAM values are minimums
per GPU, not exact allocations. Ray reserves CPU scheduling resources without
requesting GPU or memory limits. Tensorlake's create call takes no
environment, so `env_vars` are passed to every `execute_code` and
`execute_command` instead of being set on the sandbox: a process started by a
custom entrypoint does not see them, and `env_vars` are omitted from
`session_state()` so persisted session handles do not store secret values (a
resumed session does not retain them). Tensorlake `gpu=` is a GPU model, optionally
followed by a count (`"A10"`, `"H100:2"`); the model names are the Tensorlake
SDK's. There is no entrypoint keyword: pass
`backend_options={"entrypoint": [...]}`. Tensorlake `expose_port` URLs require
the returned `Authorization` header, which carries the Tensorlake API key
(read from `TENSORLAKE_API_KEY`), unless the sandbox was created with
`backend_options={"allow_unauthenticated_access": True}`; port 9501 is
reserved and cannot be exposed. Its `read_file` converts text stdout to bytes;
use `download_file` for binary data. Tensorlake `snapshot()` waits until the snapshot is durable
and can be asked for a memory snapshot; see
[Snapshots](SDK_REFERENCE.md#snapshots). Tensorlake suspends only sandboxes
created with `backend_options={"name": ...}`. Tensorlake sandboxes have no labels, so `list_sandboxes`
accepts only `{"name": ...}`; see
[Listing sandboxes by label](SDK_REFERENCE.md#listing-sandboxes-by-label). Modal is the
only backend that groups sandboxes into apps; see
[Stopping a Modal app](SDK_REFERENCE.md#stopping-a-modal-app). boxd `expose_port` URLs are public and unauthenticated; the
first one on a machine waits for its TLS certificate, which takes about 20
seconds.

## Remote-Driver Capability Table

Summary of the seven remote-driver capability areas across built-in interactive
sandbox backends (verified against `BackendCapabilities` and adapter code;
`gcp_batch` is jobs-only and does not serve interactive sandboxes). Control-plane
idle reaping (`claim_idle_sandboxes` in the watchdog loop when heartbeats stop)
defaults to **disabled** (`BESPOKE_IDLE_TIMEOUT_SECS=0` /
`SandboxService(idle_timeout_secs=None)`); when enabled or passed per sandbox, the
minimum is **60 seconds**.

| Backend | 1. Build context (`dockerfile` / `build_from_context`) | 2. GPU | 3. Nested containers (`nested_containers`) | 4. Network egress rules (`network_egress_rules`) | 5. Long commands / reconnect & cancel | 6. Files / snapshots / copy / volumes | 7. Bulk terminate & default idle timeout |
|---|---|---|---|---|---|---|---|
| `daytona` | Local declarative Dockerfile (`build_from_context` requires builder) | No | Yes (Sysbox) | Yes (`public`, `none`, `allowlist`) | Control-plane buffered `offset`/`cursor` & cancel (`exec_stream_reconnect=False`) | Files: Yes; Snapshot: No (client CRUD only); Copy: No; Persistent volumes: No | Control-plane `POST /v1/sandboxes/bulk-terminate`; provider default `auto_stop_interval=240` min, control-plane default `0` (off) |
| `modal` | Local `Image.from_dockerfile` (`build_from_context` requires builder) | Yes (e.g. `L4`, `H100:2`) | No | Yes (`public`, `none`, `allowlist`) | Control-plane buffered `offset`/`cursor` & cancel (`exec_stream_reconnect=False`) | Files: Yes; Snapshot: Yes (filesystem); Copy: Yes; Persistent volumes: No | Control-plane `bulk-terminate` + native `list_sandboxes` (max 10 tags); control-plane default `0` (off) |
| `tensorlake` | No (`build_from_context` requires builder) | Yes (e.g. `A10`, `H100:2`) | No | No (`public`, `none` only) | Control-plane buffered `offset`/`cursor` & cancel (`exec_stream_reconnect=False`) | Files: Yes; Snapshot: Yes (filesystem & memory); Copy: Yes; Persistent volumes: No | Control-plane `bulk-terminate`; control-plane default `0` (off) |
| `kubernetes` | In-cluster BuildKit Dockerfile (`build_from_context` requires builder) | Yes (count + optional `gpu_type` node selector) | Yes (`privileged` pod) | Yes (`public`, `none`, CIDR `allowlist`) | Control-plane buffered `offset`/`cursor` & cancel (`exec_stream_reconnect=False`) | Files: Yes (tar over exec); Snapshot: No; Copy: No; Persistent volumes: No | Control-plane `bulk-terminate` + native label listing; control-plane default `0` (off) |
| `boxd` | No (`build_from_context` requires builder) | No | No | Yes (`public`, `none`, `allowlist`) | Control-plane buffered `offset`/`cursor` & cancel (`exec_stream_reconnect=False`) | Files: Yes; Snapshot: Yes; Copy: Yes; Persistent volumes: No | Control-plane `bulk-terminate`; control-plane default `0` (off) |
| `maritime` | No (`build_from_context` requires builder) | No | No | Yes (`public`, `none`, domain `allowlist`) | Control-plane buffered `offset`/`cursor` & cancel (`exec_stream_reconnect=False`) | Files: Yes; Snapshot: Yes (disk); Copy: Yes; Persistent volumes: No | Control-plane `bulk-terminate` + metadata listing; ephemeral default idle 5 min, control-plane default `0` (off) |
| `docker` | Local Dockerfile (`build_from_context` requires builder) | No | No | No (`public`, `none` only) | Control-plane buffered `offset`/`cursor` & cancel (`exec_stream_reconnect=False`) | Files: Yes; Snapshot: Yes (`commit`); Copy: No; Persistent volumes: No | Control-plane `bulk-terminate`; control-plane default `0` (off) |
| `runpod` | No | Yes | No | No (`public` only) | Control-plane buffered `offset`/`cursor` & cancel (`exec_stream_reconnect=False`) | Files: Yes (SSH); Snapshot: No; Copy: No; Persistent volumes: No | Control-plane `bulk-terminate`; control-plane default `0` (off) |
| `e2b` | No | No | No | No (`public` only) | Control-plane buffered `offset`/`cursor` & cancel (`exec_stream_reconnect=False`) | Files: Yes; Snapshot: No; Copy: No; Persistent volumes: No | Control-plane `bulk-terminate`; control-plane default `0` (off) |
| `novita` | No | No | No | No (`public` only) | Control-plane buffered `offset`/`cursor` & cancel (`exec_stream_reconnect=False`) | Files: Yes; Snapshot: No; Copy: No; Persistent volumes: No | Control-plane `bulk-terminate`; control-plane default `0` (off) |
| `phron` | No | No | No | No (`public` only) | Control-plane buffered `offset`/`cursor` & cancel (`exec_stream_reconnect=False`) | Files: Yes; Snapshot: No; Copy: No; Persistent volumes: No | Control-plane `bulk-terminate`; control-plane default `0` (off) |
| `local` | No | No | No | No | Control-plane buffered `offset`/`cursor` & cancel (`exec_stream_reconnect=False`) | Files: Yes; Snapshot: No; Copy: No; Persistent volumes: No | Control-plane `bulk-terminate`; control-plane default `0` (off) |
| `safehouse` | No | No | No | No | Control-plane buffered `offset`/`cursor` & cancel (`exec_stream_reconnect=False`) | Files: Yes; Snapshot: No; Copy: No; Persistent volumes: No | Control-plane `bulk-terminate`; control-plane default `0` (off) |
| `ray` | No | No | No | No | Control-plane buffered `offset`/`cursor` & cancel (`exec_stream_reconnect=False`) | Files: Yes; Snapshot: No; Copy: No; Persistent volumes: No | Control-plane `bulk-terminate`; control-plane default `0` (off) |
| `monty` | No | No | No | No (`none` only) | Python-only (no shell commands) | Files: Virtual in-memory; Snapshot: No; Copy: No; Persistent volumes: No | Control-plane `bulk-terminate`; control-plane default `0` (off) |

## Environment Variables

Maritime reads `MARITIME_API_KEY` and optionally `MARITIME_API_URL`.

```bash
# Docker — no auth needed, just a running Docker daemon

# Local — no auth needed

# Ray — optional remote cluster
export RAY_ADDRESS=ray://head-node:10001  # omit for local cluster

# Daytona
export DAYTONA_API_KEY=your_key
export DAYTONA_API_URL=https://app.daytona.io/api   # optional
export DAYTONA_TARGET=us                              # optional
export BESPOKELABS_SANDBOX_DAYTONA_KEEPALIVE_SECS=300 # optional; 0 disables in-flight heartbeat
export BESPOKELABS_SANDBOX_CALLER=my-job              # optional; adds caller metric tag
export BESPOKELABS_SANDBOX_METRIC_TAG_LABELS=team=t   # optional; tag=label pairs for metrics

# Tensorlake
export TENSORLAKE_API_KEY=your_key
# Or authenticate via CLI:
tl login

# Modal
export MODAL_TOKEN_ID=your_id
export MODAL_TOKEN_SECRET=your_secret

# RunPod — add the matching public key to your RunPod account
export RUNPOD_API_KEY=your_key

# E2B
export E2B_API_KEY=your_key

# Novita
export NOVITA_API_KEY=your_key
# NOVITA_DOMAIN is optional; omit it to use the SDK default region.

# Phron (Standard Sandbox, Standard Devbox, Performance Devbox)
export PHRON_API_KEY=your_key
export PHRON_DOMAIN=phronsandbox.com   # optional

# boxd
export BOXD_API_KEY=your_key
export BOXD_ORG=your_org      # optional; picks the org for a BOXD_TOKEN session

# Kubernetes — kubeconfig, or the pod's service account when run in-cluster
export KUBERNETES_CONTEXT=my-context      # optional; default is the current context
export KUBERNETES_NAMESPACE=sandboxes     # optional

# Google Cloud Batch (jobs) — Application Default Credentials
gcloud auth application-default login
export GOOGLE_CLOUD_PROJECT=your-project
export GOOGLE_CLOUD_REGION=us-central1
```
