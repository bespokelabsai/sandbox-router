# Repository guidelines for agents and contributors

`sandbox-router` (`bespokelabs-sandbox` and `bespokelabs-sandbox-server`) is a
public, provider-neutral Python SDK and optional control plane for running
isolated sandboxes and detached batch jobs.

## Mandatory documentation rule

Whenever you add, change, deprecate, or remove a feature, API, CLI option,
environment variable, backend capability, or operational behavior, **update the
relevant Markdown documentation in the same PR** before requesting review or
merging. Do not leave stale notes behind (for example, remove "not supported
yet" or "no list route" claims when shipping the feature).

| Change area | Files to update |
|---|---|
| Python SDK (`Sandbox`, `AsyncSandbox`, `SandboxClient`, `AsyncSandboxClient`, types, errors) | `docs/SDK_REFERENCE.md` |
| Install extras, Python version requirements, packaging | `docs/INSTALLATION.md` |
| Backend behavior, capabilities, feature matrix, provider env vars | `docs/BACKENDS.md` |
| Control-plane HTTP routes, request/response fields, scopes, webhooks, alerts | `docs/CONTROL_PLANE_API.md` |
| Control-plane setup, onboarding, CLI usage | `docs/CONTROL_PLANE_GUIDE.md` |
| Control-plane deployment, ops env vars, `provider_ops`, HA, schema versions | `docs/CONTROL_PLANE_OPERATIONS.md` |
| Reconciliation, provenance, orphan quarantine, reaper | `docs/PROVIDER_RECONCILIATION.md`, `docs/RESOURCE_REAPER.md` |
| Hosted jobs API and repository contract | `docs/HOSTED_JOBS.md` |
| Remote job HTTP client (`JobClient` / `RemoteJobClient`) | `docs/REMOTE_JOBS.md` |
| New top-level guide or doc file | `README.md` (`## Documentation` table) |
| Any user-facing addition, change, or fix | `CHANGELOG.md` (under `## [Unreleased]`) |
| Architecture or module layout | `DEVELOPMENT.md` |

Verify every documented symbol, route, query parameter, scope, and environment
variable against `src/bespokelabs/sandbox/` rather than writing from memory.

## Public repository hygiene

- Keep this repository strictly provider-neutral and public-safe.
- Never include internal/private service names, customer identifiers, tokens,
  API keys, or proprietary business logic in code, tests, docs, or commits.
- Never commit secrets or local credential files.

## Engineering conventions

- **Keep the core SDK lean:** `bespokelabs-sandbox` depends only on Pydantic.
  Keep provider SDKs and server dependencies behind optional extras or
  `packages/server/pyproject.toml` (`bespokelabs-sandbox-server`).
- **Additive changes:** Preserve existing return types, context manager
  behavior, and backward-compatible aliases (`ControlPlane` / `SandboxService`,
  `HostedJobService` / `JobService`, `RemoteJobClient` / `JobClient`).
- **Formatting and lint:** Run `ruff check .` and `pyink --check .` before
  pushing, and run the relevant unit/contract tests for your change.

## Key documentation

- `README.md` — overview, quickstart, and full documentation index.
- `CHANGELOG.md` — release highlights and unreleased user-facing changes.
- `DEVELOPMENT.md` — repository layout, module boundaries, and compatibility rules.
