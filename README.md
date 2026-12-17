<p align="center">
  <a href="https://bespokelabs.ai/" target="_blank">
    <picture>
      <source media="(prefers-color-scheme: light)" width="100px" srcset="https://raw.githubusercontent.com/bespokelabsai/curator/main/docs/Bespoke-Labs-Logomark-Red-crop.png">
      <img alt="Bespoke Labs Logo" width="100px" src="https://raw.githubusercontent.com/bespokelabsai/curator/main/docs/Bespoke-Labs-Logomark-Red-crop.png">
    </picture>
  </a>
</p>

<h1 align="center">Universal Sandbox Interface</h1>
<h3 align="center">One Python API for code and agents across sandbox providers, and observability.</h3>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/bespokelabsai/sandbox-router/main/docs/images/sandbox-agent-loop-dark.gif">
    <img alt="Animation: the inside-sandbox agent example runs Codex on 10 backends by changing only the backend string, and each run's create, setup, exec, and destroy events appear in a telemetry view" src="https://raw.githubusercontent.com/bespokelabsai/sandbox-router/main/docs/images/sandbox-agent-loop-light.gif" width="100%">
  </picture>
</p>
<br/>

Create a sandbox, run code or shell commands, move files in and out, and clean
up through a common Python API. Run locally or choose Docker, Daytona, E2B,
Modal, and other providers. Add the optional self-hosted control plane when
your team needs a shared dashboard, usage tracking, and provisioning policies.

**[Quickstart](#quickstart)** · **[Run an agent](#run-your-first-agent)** ·
**[Providers](#supported-backends)** · **[Documentation](#documentation)**

## Install

Use Python **3.10+** for the lean SDK (`bespokelabs-sandbox`). Install only the
provider extras you need; the core package requires only Pydantic.

```bash
pip install bespokelabs-sandbox
```

For the self-hosted control plane and hosted-jobs service (Python **3.11+**),
the repository also ships the `bespokelabs-sandbox-server` package under
[`packages/server`](https://github.com/bespokelabsai/sandbox-router/blob/main/packages/server/pyproject.toml)
(or install `bespokelabs-sandbox[server]` / `bespokelabs-sandbox[server,postgres]`).

See [installation options](https://github.com/bespokelabsai/sandbox-router/blob/main/docs/INSTALLATION.md) for provider extras, the
server (Python 3.11+), and using Sandbox alongside other Bespoke packages.

## Quickstart

Run your first snippet locally, with no provider account or Docker daemon:

```python
from bespokelabs.sandbox import Sandbox

with Sandbox("local") as sb:
    result = sb.execute_code('print("Ready to run")')
    if result.exit_code != 0:
        raise RuntimeError(result.stderr)
    print(result.stdout)  # Ready to run
```

`local` executes on your host and does not provide an isolation boundary.
The context manager requests cleanup when the block exits, including on errors.
The Docker workflow below runs code in a container.

## Process a file in a sandbox

With Docker installed and running, install the Docker extra:

```bash
pip install 'bespokelabs-sandbox[docker]'
```

This complete workflow seeds a JSON file, processes it in a container, downloads
the output to your machine, and cleans up the container on exit:

```python
import json
from pathlib import Path

from bespokelabs.sandbox import Sandbox

with Sandbox(
    "docker",
    image="python:3.12-slim",
    files={"/tmp/numbers.json": json.dumps([10, 20, 30])},
) as sb:
    result = sb.execute_code("""
import json
from pathlib import Path

numbers = json.loads(Path("/tmp/numbers.json").read_text())
summary = {"count": len(numbers), "total": sum(numbers)}
Path("/tmp/summary.json").write_text(json.dumps(summary))
""")
    if result.exit_code != 0:
        raise RuntimeError(result.stderr)
    sb.download_file("/tmp/summary.json", "sandbox-result.json")

# The downloaded result remains after the sandbox is destroyed.
print(json.loads(Path("sandbox-result.json").read_text()))
# {'count': 3, 'total': 60}
```

Docker pulls the image on the first run if it is not already available.
For shell commands, use `sb.execute_command("python", ["/path/to/script.py"])`.
Code and command results expose `stdout`, `stderr`, and `exit_code`; inspect the
exit code for command failures. Provider or transport failures can raise
[`SandboxError`](https://github.com/bespokelabsai/sandbox-router/blob/main/docs/SDK_REFERENCE.md#errors).

The same API works with configured cloud providers, subject to their
[feature support](https://github.com/bespokelabsai/sandbox-router/blob/main/docs/BACKENDS.md#feature-support-matrix). See the reference for
[repository and directory setup](https://github.com/bespokelabsai/sandbox-router/blob/main/docs/SDK_REFERENCE.md#workspace-convenience-arguments),
[file operations](https://github.com/bespokelabsai/sandbox-router/blob/main/docs/SDK_REFERENCE.md#file-operations), and
[async execution](https://github.com/bespokelabsai/sandbox-router/blob/main/docs/SDK_REFERENCE.md#async).

## Run your first agent

Use the same Docker installation to run a CLI agent inside a sandbox. This
example uses the `codex` preset, which installs the CLI at startup on the
backend's base image. Provide your model API key in the environment before
running the Python example:

```bash
export CODEX_API_KEY='your-api-key'
```

```python
import os

from bespokelabs.sandbox import Sandbox

with Sandbox(
    "docker",
    preset="codex",
    env_vars={"CODEX_API_KEY": os.environ["CODEX_API_KEY"]},
    files={"/tmp/example.py": "def average(xs):\n    return sum(xs) / len(xs)\n"},
) as sb:
    result = sb.run_agent(
        "Read /tmp/example.py. Explain what happens for an empty list and "
        "suggest a fix. Do not modify files.",
        harness="codex",
        extra_args=["--skip-git-repo-check"],
    )
    if result.exit_code != 0:
        raise RuntimeError(result.stderr or result.stdout)
    print(result.text)
    print("Tokens:", result.usage.total_tokens)
```

This makes a model API call using your account. `--skip-git-repo-check` allows
this file-only example to run without a Git repository. Startup installation
needs network access and adds setup time. The preset installs tools; it does
not supply credentials. `preset=` selects the environment and `harness=`
selects the CLI that `run_agent()` invokes.

Use `run_agent()` for supported CLI agents and normalized output and usage.
Use `agent(AgentSpec.inside(...))` when you need a custom command, working
directory, or prompt delivery mode. For an agent running in your own process,
use `agent_tools()` or `AgentSpec.outside(...)` to drive the sandbox.

The [agent guide](https://github.com/bespokelabsai/sandbox-router/blob/main/docs/AGENT_GUIDE.md) covers Claude Code, Codex, OpenCode, Grok,
Antigravity CLI, custom runners, presets, and resuming conversations. Direct SDK runs are not
uploaded to the dashboard; use the
[hosted agent workflow](https://github.com/bespokelabsai/sandbox-router/blob/main/docs/AGENT_GUIDE.md#token-usage--cost) to persist usage
in the control plane.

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

See the [feature matrix](https://github.com/bespokelabsai/sandbox-router/blob/main/docs/BACKENDS.md#feature-support-matrix),
[credential setup](https://github.com/bespokelabsai/sandbox-router/blob/main/docs/BACKENDS.md#environment-variables), and
[Monty guide](https://github.com/bespokelabsai/sandbox-router/blob/main/docs/BACKENDS.md#monty-local-python-execution) and
[Novita guide](https://github.com/bespokelabsai/sandbox-router/blob/main/docs/BACKENDS.md#novita-code-interpreter) for adapter details
(including Novita's native connect lifecycle and protected-service authentication).

## Hosted control plane & architecture

The repository is split cleanly into two distributions:

- **Lean SDK (`bespokelabs-sandbox`):** `Sandbox` / `SandboxClient` /
  `AsyncSandboxClient` for interactive sessions, `RemoteSandboxClient` for
  remote sandboxes, and `JobClient` (alias `RemoteJobClient`) for remote batch
  jobs.
- **Control Plane (`bespokelabs-sandbox-server` in `packages/server`):**
  - **Shared platform:** `bespokelabs.sandbox.authority` (tenant
    authentication, scopes, error contracts) and `bespokelabs.sandbox.common`
    (PostgreSQL/SQLite primitives, HTTP helpers, fenced lease coordination).
  - **Sandboxes Service (`/v1/sandboxes` — interactive sessions):**
    `bespokelabs.sandbox.sandboxes` (`SandboxService`, `SandboxStore`,
    `BackendRouter`, `create_app`, `create_postgres_app`, `build_provider_ops`;
    backed by `bespokelabs.sandbox.control_plane.*` for backward compatibility).
  - **Jobs Service (`/v1/jobs` — detached batch jobs):**
    `bespokelabs.sandbox.jobs` (`JobService`, legacy alias `HostedJobService`).

Key platform capabilities:

- **Explicit capabilities & error taxonomy:** Every backend declares a
  class-level `BackendCapabilities` contract (`bespokelabs.sandbox.types`), and
  provider failures normalize into typed exceptions including
  `SandboxQuotaError`, `SandboxRateLimitError`, and `SandboxCapacityError` with
  structured `code`, `retryable`, and `outcome` fields.
- **Service-side placement & failover router:** `POST /v1/sandboxes` supports
  `backend="auto"` with `placement` constraints (capabilities, GPU class,
  network mode, `preferred_backends` / `excluded_backends`, and `cost`,
  `preference`, or `balanced` strategies) powered by
  `bespokelabs.sandbox.sandboxes.BackendRouter` (`control_plane/router.py`),
  retrying only on proven non-mutating transient/capacity errors.
- **Concrete provider operational adapters:**
  `bespokelabs.sandbox.sandboxes.build_provider_ops`
  (`control_plane/provider_ops.py`) ships lazy-imported health checks,
  reconcilers, and out-of-process terminators for **Kubernetes**, **Modal**,
  **Daytona**, **E2B**, and **Tensorlake**, paired with HMAC-SHA256 signed
  provenance (`control_plane/provenance.py`) and orphan quarantine.
- **Hosted native jobs:** Durable, tenant-scoped hosted jobs (`JobService`)
  support both **Google Cloud Batch** (`jobs/adapters/gcp_batch.py`) and
  **Kubernetes `batch/v1` Jobs** (`jobs/adapters/kubernetes.py` —
  `KubernetesHostedJobAdapter`) over the shared `authority` boundary.
- **PostgreSQL & SQLite parity with HA coordination:** Both the Sandboxes
  Service and Jobs Service run on SQLite (single process) or PostgreSQL
  (multi-replica), backed by fenced lease coordination in
  `common/coordination.py` (`LocalLeaseCoordinator`, `SQLiteLeaseCoordinator`,
  `PostgresLeaseCoordinator`).

Provider credentials stay on your server; applications connect with
organization-scoped product keys through `RemoteSandboxClient`, `JobClient`
(`RemoteJobClient`), or HTTP. Embedded servers can also opt into offline
verification of asymmetrically signed Bearer JWTs from configured trusted
issuers via `TokenVerifier` (see
[signed-token authentication](https://github.com/bespokelabsai/sandbox-router/blob/main/docs/CONTROL_PLANE_API.md#signed-token-authentication-optional),
[single-use signed create approvals](https://github.com/bespokelabsai/sandbox-router/blob/main/docs/CONTROL_PLANE_API.md#single-use-signed-create-approvals),
and
[issuer & JWKS rotation](https://github.com/bespokelabsai/sandbox-router/blob/main/docs/CONTROL_PLANE_OPERATIONS.md#trusted-signed-token-issuers-and-jwks-rotation)).
The direct SDK works independently, and its runs are not automatically uploaded.

When connecting with short-lived, caller-issued signed tokens instead of (or alongside) a static API key, pass a `token_source` implementing `TokenSource` to `RemoteSandboxClient` or `RemoteJobClient`:

```python
import hashlib
from bespokelabs.sandbox import CreateApprovalRequest, RemoteSandboxClient

class StubTokenSource:
    def get_create_approval(self, request: CreateApprovalRequest) -> str:
        digest = hashlib.sha256(request.body).hexdigest()
        return fetch_signed_approval(request.resource_kind, request_sha256=digest)

    def get_resource_token(self, resource_kind: str, resource_id: str, actions) -> str:
        return fetch_signed_resource_token(resource_kind, resource_id, sorted(actions))

client = RemoteSandboxClient("https://sandbox.example", token_source=StubTokenSource())
with client.create("e2b") as sb:
    print(sb.execute_code("print('ok')").stdout)
```

The dashboard shows resource usage, compute spend, hosted agent token and model
cost records, execution history, and cleanup state. Provisioning policies cover
concurrency, compute spend, allowed providers and GPUs, and requested lifetimes.

![Docker, Monty, and Daytona usage overview with illustrative workload totals and measured resource peaks](https://raw.githubusercontent.com/bespokelabsai/sandbox-router/main/docs/images/sandbox-usage-overview.svg)

*Illustrative Docker + Monty + Daytona workload, with measured resource peaks from
small live smoke tests shown separately. Monty resource telemetry is unavailable
and excluded from idle totals. Cost estimates exclude local host compute.*

<details>
<summary>See the current per-sandbox dashboard</summary>

![Per-sandbox CPU, RAM, GPU utilization, and GPU memory charts](https://raw.githubusercontent.com/bespokelabsai/sandbox-router/main/docs/images/sandbox-resource-dashboard.jpg)

*Actual dashboard with fixture data. Resource charts refresh every 15 seconds;
available metrics depend on the provider and sandbox image.*

</details>

Follow the [control plane setup guide](https://github.com/bespokelabsai/sandbox-router/blob/main/docs/CONTROL_PLANE_GUIDE.md) to install
the server, configure a provider, issue a product key, run a client job, and
open the dashboard.

This is a service you operate. Run one API process per SQLite database, or use
PostgreSQL for multi-replica deployments. Live execution handles live in the
creating process (or reconnect via runtime attachments where configured).
Compute budget checks apply at creation and exclude model spend. See the
[operations runbook](https://github.com/bespokelabsai/sandbox-router/blob/main/docs/CONTROL_PLANE_OPERATIONS.md)
before deploying.

## Documentation

| Guide | Contents |
|---|---|
| [Installation](https://github.com/bespokelabsai/sandbox-router/blob/main/docs/INSTALLATION.md) | Python versions, provider extras, server installation, package compatibility |
| [Backends and feature support](https://github.com/bespokelabsai/sandbox-router/blob/main/docs/BACKENDS.md) | Provider requirements, Monty, feature matrix, environment variables |
| [Python SDK reference](https://github.com/bespokelabsai/sandbox-router/blob/main/docs/SDK_REFERENCE.md) | Creation options, execution, files, workspaces, networking, GPUs, jobs, snapshots, lifecycle, async, errors, telemetry |
| [Running agents](https://github.com/bespokelabsai/sandbox-router/blob/main/docs/AGENT_GUIDE.md) | Agent placement, CLI harnesses, presets, token usage, cost reporting |
| [Control plane setup](https://github.com/bespokelabsai/sandbox-router/blob/main/docs/CONTROL_PLANE_GUIDE.md) | Server setup, product keys, auto-placement, remote execution, dashboard, policies |
| [Control plane operations](https://github.com/bespokelabsai/sandbox-router/blob/main/docs/CONTROL_PLANE_OPERATIONS.md) | Deployment, PostgreSQL, provider ops adapters, HA coordination, supervision, recovery |
| [Provider reconciliation](https://github.com/bespokelabsai/sandbox-router/blob/main/docs/PROVIDER_RECONCILIATION.md) | Conservative reconciliation, signed provenance, orphan quarantine, billing ledger |
| [Resource reaper](https://github.com/bespokelabsai/sandbox-router/blob/main/docs/RESOURCE_REAPER.md) | Fail-closed orphan/leak planning and fenced deletion library |
| [Hosted native jobs](https://github.com/bespokelabsai/sandbox-router/blob/main/docs/HOSTED_JOBS.md) | Durable tenant-scoped Cloud Batch and Kubernetes jobs over shared authority |
| [Remote hosted-job SDK](https://github.com/bespokelabsai/sandbox-router/blob/main/docs/REMOTE_JOBS.md) | `JobClient` / `RemoteJobClient` for submit, list, wait, SSE log streaming, and cancel |
| [Jobs-only service deployment](https://github.com/bespokelabsai/sandbox-router/blob/main/docs/JOBS_SERVICE_DEPLOYMENT.md) | Running the hosted-jobs API as a stateless container service on PostgreSQL |
| [HTTP API contract](https://github.com/bespokelabsai/sandbox-router/blob/main/docs/CONTROL_PLANE_API.md) | Endpoints, authentication, placement, lifecycle overview, webhooks, quarantine resolution, exports |
| [Changelog](https://github.com/bespokelabsai/sandbox-router/blob/main/CHANGELOG.md) | Release highlights and unreleased user-facing changes |

## Examples

Run examples from a source checkout after installing the package. Each script
lists its own provider and agent prerequisites.

| Example | Demonstrates |
|---|---|
| [move_files_into_sandbox.py](https://github.com/bespokelabsai/sandbox-router/blob/main/examples/move_files_into_sandbox.py) | Generated local directory, file-map seeding, and live transfers |
| [find_cheapest.py](https://github.com/bespokelabsai/sandbox-router/blob/main/examples/find_cheapest.py) | Cold-start/execution benchmarks and bundled compute estimates |
| [sandbox_repo.py](https://github.com/bespokelabsai/sandbox-router/blob/main/examples/sandbox_repo.py) | Claude Code or Codex inside Daytona/Tensorlake, with a clone or web input |
| [claude_code_outside.py](https://github.com/bespokelabsai/sandbox-router/blob/main/examples/claude_code_outside.py) | Host-side agent driving sandbox commands through a local bridge |
| [claude_code_persona.py](https://github.com/bespokelabsai/sandbox-router/blob/main/examples/claude_code_persona.py) | Declarative workspace and agent persona files |
| [github_stats.py](https://github.com/bespokelabsai/sandbox-router/blob/main/examples/github_stats.py) | Parsing agent output into a Pydantic model |
| [jobs_service_host.py](https://github.com/bespokelabsai/sandbox-router/blob/main/examples/jobs_service_host.py) | Host module for the jobs-only service: PostgreSQL stores, one batch binding, an admission policy |

A local transfer demo needs no cloud credentials or agent CLI:

```bash
python examples/move_files_into_sandbox.py --backend local
```

## Development

See the [development setup guide](https://github.com/bespokelabsai/sandbox-router/blob/main/docs/DEVELOPMENT_GUIDE.md) for environment
setup, tests, linting, and the codebase map. [DEVELOPMENT.md](https://github.com/bespokelabsai/sandbox-router/blob/main/DEVELOPMENT.md)
describes design direction and compatibility rules.

## License

[Apache License 2.0](https://github.com/bespokelabsai/sandbox-router/blob/main/LICENSE).
