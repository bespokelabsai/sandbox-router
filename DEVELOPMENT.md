# Development Direction

This package should focus on sandboxes for agents: creating, preparing,
resuming, and exposing isolated workspaces that agents can use safely. It
should not become a full agent framework.

The core ownership boundary is:

- This package owns sandbox lifecycle, filesystem access, command execution,
  snapshots, session resume, workspace preparation, and provider adapters.
- Agent frameworks own planning, model routing, handoffs, long-term memory,
  and agent orchestration.
- Integrations should let OpenAI Agents SDK, Claude SDK, LangGraph, custom
  runners, and CLI agents use the same sandbox primitive.

## Offline Python Checks

CI runs the offline test suite on Python 3.10, 3.11, 3.12, and 3.13. In a fresh
virtual environment, install only the declared development and server extras:

```sh
python -m pip install -e '.[dev,server]'
python -m pytest \
  --deselect=tests/test_regression.py::TensorlakeRegressionTests \
  --deselect=tests/test_regression.py::DaytonaRegressionTests \
  --deselect=tests/test_regression.py::E2BRegressionTests \
  --deselect=tests/test_regression.py::BoxdRegressionTests \
  --deselect=tests/test_regression.py::ModalRegressionTests \
  --deselect=tests/test_regression.py::DockerRegressionTests \
  --deselect=tests/test_regression.py::SafehouseRegressionTests \
  --ignore=tests/test_novita_e2e.py \
  --deselect=tests/test_boxd_backend.py::BoxdLiveTests -ra
python -m ruff check .
python -m pyink --check .
```

Do not install provider extras or supply cloud credentials for this lane.
The ignored module and deselected classes exercise live providers or Docker;
all other tests, including `LocalRegressionTests` and remote-client regressions
using local fake HTTP servers, remain eligible. Tests requiring uninstalled optional SDKs
report skips with their reasons through `-ra`. Local HTTP servers are allowed;
this lane does not require external services or deploy anything.

Ruff and Pyink check the full repository using `pyproject.toml`; formatting
failures are errors, not exclusions or automatic rewrites.

## Package Boundaries & Module Layout

The repository separates the lean client SDK from the self-hosted server
runtime while keeping shared primitives strictly layered:

- **Package split:**
  - `pyproject.toml` (`bespokelabs-sandbox`, Python 3.10+): lean SDK
    (`SandboxClient` / `AsyncSandboxClient`, `RemoteSandboxClient`, and
    `JobClient` / `RemoteJobClient`) whose only core dependency is
    `pydantic>=2.0`, with provider SDKs, `server`, and `postgres` behind
    optional extras.
  - `packages/server/pyproject.toml` (`bespokelabs-sandbox-server`, Python
    3.11+): self-hosted Control Plane hosting two sibling workload services —
    the **Sandboxes Service** (`/v1/sandboxes`) and the **Jobs Service**
    (`/v1/jobs`) — depending on `bespokelabs-sandbox`, `fastapi`, `uvicorn`,
    `psycopg`, and `psycopg-pool`, and exposing `bespokelabs-sandbox-api` and
    `bespokelabs-sandbox-jobs-seed`.
- **Shared platform (`authority/` + `common/`):**
  - `src/bespokelabs/sandbox/authority/`: owns `Principal`, `IssuedAPIKey`,
    `api_key_digest`, `AuthorityStore`, `SeedableAuthorityStore`, and shared
    error types (`ControlPlaneError`, `AuthenticationError`,
    `AuthorizationError`, `ConflictError`, `NotFoundError`,
    `PolicyDeniedError`, `FileTooLargeError`, `provider_error_payload`). Both
    sibling services depend on `authority/` rather than importing each other's
    internals.
  - `src/bespokelabs/sandbox/common/`: shared SQLite/PostgreSQL helpers, HTTP
    transport utilities, and high-availability lease coordination
    (`coordination.py`: `LeaseCoordinator`, `LocalLeaseCoordinator`,
    `SQLiteLeaseCoordinator`, `PostgresLeaseCoordinator`).
- **Sandboxes Service (`/v1/sandboxes` — `src/bespokelabs/sandbox/sandboxes/` & `control_plane/`):**
  - `bespokelabs.sandbox.sandboxes` is the canonical facade package exporting
    `SandboxService` (alias of `ControlPlane`), `SandboxStore`, `SQLiteStore`,
    `PostgresStore`, `BackendRouter`, `create_app`, `create_postgres_app`,
    `build_provider_ops`, `ProviderOpsBundle`, `SandboxRecord`, and `Principal`.
    The legacy `bespokelabs.sandbox.control_plane.*` modules remain intact for
    backward compatibility:
  - `control_plane/router.py`: multi-cloud placement (`BackendRouter`,
    `PlacementRequest`, `BackendCandidate`, `PlacementDecision`) and safe
    failover (`is_retryable_placement_error`).
  - `control_plane/provider_ops.py`: concrete lazy-imported health-check,
    reconciliation, and out-of-process terminator adapters
    (`build_provider_ops`, `ProviderOpsBundle`, and reconcilers for Kubernetes,
    Modal, Daytona, E2B, and Tensorlake).
  - `control_plane/provenance.py`: compact label-safe HMAC-SHA256 provenance
    tags (`derive_provenance_key`, `sign_provenance`, `verify_provenance`) over
    `(organization_id, backend, sandbox_id, incarnation_id)`.
  - `control_plane/reconciliation.py`: conservative provider observation
    normalization and direct lookup (`ProviderObservation`,
    `ProviderReconciler`, `ProviderResourceLookup`, `normalize_observation`,
    `lookup_resource`).
  - `control_plane/reaper.py`: fail-closed leak planning and execution
    (`plan_reap`, `execute_reap_plan`, `LivenessReport`, `ReapLimits`).
- **Jobs Service (`/v1/jobs` — `src/bespokelabs/sandbox/jobs/`):**
  - Exports `JobService` (canonical sibling alias of `HostedJobService`) from
    `bespokelabs.sandbox.jobs` and `bespokelabs.sandbox.jobs.service`.
  - `adapters/gcp_batch.py` (`GcpBatchHostedAdapter`) and
    `adapters/kubernetes.py` (`KubernetesHostedJobAdapter`) implement
    `HostedJobAdapter` over the generalized `JobBinding` model.

### Boundary & Parity Tests

Changes touching package metadata, authority imports, or persistence must keep
these guard tests green:

- `tests/test_authority_boundary.py`: AST checks enforcing that `authority/`,
  `common/`, and `jobs/` maintain clean import boundaries without coupling to
  `sandboxes/` or `control_plane/` internals, and verifying identity of the
  unified `SandboxService`, `JobService`, and `JobClient` aliases.
- `tests/test_package_split.py`: verifies `pyproject.toml` and
  `packages/server/pyproject.toml` version alignment, dependency separation,
  and console scripts.
- `tests/test_sandbox_record_store.py` (and
  `tests/test_sandbox_record_store_postgres.py` when PostgreSQL is configured):
  verifies SQLite and PostgreSQL parity for sandbox lifecycle records,
  `provider_uid` / `desired_state` / `observed_state` / `incarnation_id`, and
  transactional state transitions.

## Stable Core API

Keep the current `Sandbox` primitive stable. Existing users such as Curator
depend on direct code execution and file access:

```python
with Sandbox("docker", image="python:3.11") as sb:
    sb.write_file("/workspace/program.py", code)
    result = sb.execute_command("python3", ["program.py"])
```

Do not make users opt into an agent abstraction just to run code. The following
APIs should remain stable:

- `Sandbox(...)`
- `SandboxClient(...)`
- `execute_command(...)`
- `execute_code(...)`
- `write_file(...)`, `read_file(...)`, `list_files(...)`
- `snapshot()`
- `session_state()` and `resume(...)`
- context manager cleanup behavior

Agent support should be additive.

## Agent Placement

Agent placement should be explicit because it affects security, credentials,
logging, dependency installation, and failure modes.

There are two first-class modes:

- `inside`: the agent process runs inside the sandbox. This fits CLI agents
  such as Codex CLI, Claude Code, Gemini CLI, or a custom inference runner.
- `outside`: the agent process runs outside the sandbox and drives it through
  sandbox-backed tools such as shell, files, patches, ports, and artifacts.

Example shape:

```python
from bespokelabs.sandbox import AgentSpec, Sandbox

with Sandbox("docker", git_repo="https://github.com/acme/project") as sb:
    agent = sb.agent(AgentSpec.inside(
        name="codex",
        command=["codex", "exec"],
        cwd="/workspace/project",
    ))
    result = agent.run("Run the eval and summarize failures")
```

Outside-driver shape:

```python
with Sandbox("docker", image="python:3.12-slim") as sb:
    tools = sb.agent_tools(capabilities=["shell", "files", "patch"])
    result = my_agent.run("Inspect the dataset and run inference", tools=tools)
```

The low-level sandbox object remains the source of truth. Agent APIs should sit
beside it, not replace it:

```python
agent = sb.agent(AgentSpec.inside(...))
tools = sb.agent_tools(...)
```

Avoid changing `with Sandbox(...) as sb` to return an agent session.

## Suggested Agent Types

The initial agent-facing API can be small:

- `AgentSpec`: declares name, placement, command, environment, working
  directory, input mode, and capabilities.
- `AgentSession`: wraps an inside-sandbox agent process and exposes `run(...)`.
- `AgentContext`: wraps a sandbox for outside agents and exposes capability
  methods such as `shell(...)`, `read_file(...)`, `write_file(...)`, and
  `apply_patch(...)`.
- `agent_tools(...)`: returns framework-specific or generic tools backed by
  sandbox operations.

Capabilities should be explicit. Start with:

- `shell`
- `files`
- `patch`
- `ports`
- `artifacts`

## Workspace Declaration

The current `files=` and `git_repo=` kwargs are useful conveniences, but the
agent-focused API should grow toward a manifest-style workspace declaration.

Potential shape:

```python
workspace = Workspace(
    git_repo="https://github.com/acme/project",
    git_ref="main",
    files={"task.md": "..."},
    workdir="/workspace/project",
    env={"PYTHONUNBUFFERED": "1"},
)

with Sandbox("docker", workspace=workspace) as sb:
    ...
```

Keep `files=` and `git_repo=` as compatibility conveniences and translate them
into the workspace model internally.

## OpenAI Agents SDK

The OpenAI Agents SDK has useful patterns to borrow:

- sandbox agents distinguish the outer agent runtime from the sandbox session;
- manifests declare the initial workspace;
- run config chooses sandbox client, session state, snapshot, and options;
- capabilities expose shell/files behavior instead of assuming every agent gets
  unrestricted access;
- sandbox session state and tracing make agent runs easier to resume and audit.

Do not make `openai-agents` a core dependency. It brings in the full agent
runtime stack, while this package should stay lightweight and provider-neutral.
Instead, add OpenAI support behind an optional extra or separate adapter package.

Possible integration points:

- `bespokelabs-sandbox[openai-agents]`
- `Sandbox.to_openai_tools()`
- `Sandbox.to_openai_shell_tool()`
- `BespokeSandboxClient` implementing the OpenAI Agents SDK sandbox client
  interface
- conversion helpers between this package's workspace model and the OpenAI
  Agents SDK manifest model

## Documentation Rule

Every PR that adds, changes, deprecates, or removes a feature, API, CLI option,
environment variable, backend capability, or operational behavior must update
the matching Markdown docs and remove any stale statements in the same PR, and
record user-facing changes under `## [Unreleased]` in `CHANGELOG.md`. See
`AGENTS.md` for the full file-mapping table.

## Compatibility Rules

When adding agent features:

- Make new APIs additive.
- Do not change the return type or context manager behavior of `Sandbox`.
- Do not require agent dependencies for basic sandbox execution.
- Keep provider SDKs behind optional extras.
- Preserve direct eval and inference use cases.
- Keep Curator-style usage working without changes.
- Prefer small adapter layers over importing large agent frameworks in core.
