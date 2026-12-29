# Control-plane operations runbook

This runbook covers the hosted control plane. On SQLite, the default, it is one
API process with its built-in supervisor. On PostgreSQL several instances can
share one database; see [PostgreSQL](#postgresql). Provider calls,
reconciliations, and automated cleanup must be tested with non-billable fakes
before production.

## Deployment baseline

Terminate TLS at a trusted reverse proxy and forward only to a loopback or
private listener. Preserve the original HTTPS scheme, restrict request-body
size, and do not cache `/dashboard` or `/v1/*`. Run one control-plane process
for each SQLite database. To run more than one, use PostgreSQL, and read
[what a second instance can and cannot do](#what-a-second-instance-can-and-cannot-do)
first: the database is shared, live provider handles are not.

Required server-owned values are:

| Variable | Purpose |
|---|---|
| `BESPOKE_API_KEY_PEPPER` | Stable HMAC pepper for API keys and sessions |
| `BESPOKE_CONTROL_PLANE_ADMIN_TOKEN` | Organization bootstrap only |
| `BESPOKE_CONTROL_PLANE_DB` | Absolute persistent SQLite database path; unused when `BESPOKE_CONTROL_PLANE_DATABASE_URL` is set |
| `BESPOKE_ALLOWED_BACKENDS` | Required comma-separated provider allowlist (fails closed if unset or empty) |

Optional operational values are:

| Variable | Default | Purpose |
|---|---:|---|
| `BESPOKE_CONTROL_PLANE_DATABASE_URL` | unset | PostgreSQL connection URL. When set, the service stores everything in that database instead of SQLite. See [PostgreSQL](#postgresql) |
| `BESPOKE_CUSTOMER_MARKUP` | `1` | Customer/provider cost multiplier |
| `BESPOKE_SUPERVISION_INTERVAL_SECS` | `30` | TTL, idle, cleanup, orphan, and alert scan interval; `0` disables the loop |
| `BESPOKE_RESOURCE_SAMPLING_INTERVAL_SECS` | `15` | Live cgroup/GPU probe interval in seconds; `0` disables sampling |
| `BESPOKE_DESTROY_ON_CLOSE` | `1` | Destroy attached sandboxes on graceful shutdown; set `0` to preserve live sandboxes across restarts |
| `BESPOKE_IDLE_TIMEOUT_SECS` | `0` | Destroy a sandbox unused for this many seconds; `0` disables idle reaping. See [Idle sandbox reaping](#idle-sandbox-reaping) |
| `BESPOKE_ALLOW_UNRECORDED_SNAPSHOTS` | `0` | `1` lets any organization create from a snapshot ID the service never recorded. See [Snapshot ownership](#snapshot-ownership) |
| `BESPOKE_SESSION_COOKIE_SECURE` | `1` | Keep `1` behind HTTPS |
| `BESPOKE_DASHBOARD_SESSION_TTL_SECS` | `28800` | Browser session lifetime |
| `BESPOKE_ENABLE_LOCAL_DASHBOARD_LOGIN` | `0` | Enables `/dashboard/local`; development only |
| `SANDBOX_METRICS_ENABLED` | `0` | Set `1` (`true`/`yes`) to expose `GET /metrics` (Prometheus text format 0.0.4, guarded by `metrics:read`, denied for per-resource tokens, zero tenant/sandbox labels) |
| `HOST` / `PORT` | `127.0.0.1` / `8000` | Private application listener |

Keep the pepper, admin token, product keys, session values, and provider
credentials out of source control, process arguments, logs, and support
transcripts. Rotate a disclosed product key immediately. Changing the pepper
invalidates all existing keys and sessions.

## Trusted signed-token issuers and JWKS rotation

To accept offline-verified Bearer JWTs alongside API keys, construct a
`TokenVerifier` from one or more `TrustedIssuerConfig` entries and pass it via
`token_verifier=` to `create_app(...)`, `create_postgres_app(...)`, or
`create_job_app(...)` (requires `bespokelabs-sandbox[server]` or
`bespokelabs-sandbox-server` for `PyJWT[crypto]`):

```python
from bespokelabs.sandbox.authority import TokenVerifier, TrustedIssuerConfig
from bespokelabs.sandbox.sandboxes.api import create_app

verifier = TokenVerifier(
    [
        TrustedIssuerConfig(
            issuer="https://issuer.example",
            audience="https://sandbox.example",
            algorithms=("ES256",),
            jwks_url="https://issuer.example/.well-known/jwks.json",
            jwks_refresh_secs=300.0,
            jwks_max_age_secs=3600.0,
            jwks_min_refetch_interval_secs=10.0,
            organization_id="org_123",
            clock_skew_secs=30.0,
        )
    ]
)
app = create_app(control_plane, token_verifier=verifier)
```

Configuration and rotation rules:

- **Asymmetric algorithms only:** Pin `algorithms` to values in
  `ALLOWED_TOKEN_ALGORITHMS` (`RS256`–`RS512`, `PS256`–`PS512`,
  `ES256`–`ES512`, `EdDSA`). Symmetric algorithms (`HS256`) and `none` are
  rejected at configuration time with `ValueError`.
- **Static keys or JWKS:** Supply at least one of `public_keys` (mapping `kid`
  to PEM string/bytes or a JWK dict) or `jwks_url` (or both; static keys take
  precedence for matching `kid`). The default JWKS fetcher bypasses environment
  proxies (`ProxyHandler({})`), enforces `jwks_timeout_secs` (default `5.0s`),
  and caps responses at 256 KiB.
- **Organization binding:** Set either a fixed `organization_id` or an
  `organization_claim` (optionally restricted with `allowed_organizations`).
  Configuration fails closed if neither is provided.
- **Key rotation & outage resilience:** Publish the new key in the JWKS (or
  `public_keys`) before signing with it, and keep the previous key active until
  outstanding tokens expire. Cached JWKS refreshes every `jwks_refresh_secs`
  (default `300s`), and an unknown `kid` triggers at most one refetch per
  `jwks_min_refetch_interval_secs` (default `10s`). If the JWKS endpoint is
  unreachable, the last good keyset continues serving until
  `jwks_max_age_secs` (default `3600s`) elapses from the last successful fetch,
  after which verification fails closed with `token_jwks_unavailable`.

## Provider setup

Install only the extras for enabled providers. Configure provider credentials
on the server (`DAYTONA_API_KEY`, `E2B_API_KEY`, `KUBECONFIG` /
`KUBERNETES_CONTEXT` / `KUBERNETES_NAMESPACE` for `kubernetes`, `MODAL_TOKEN_ID`
plus `MODAL_TOKEN_SECRET`, `RUNPOD_API_KEY`, `TENSORLAKE_API_KEY`,
`BOXD_API_KEY`, `MARITIME_API_KEY`, or `PHRON_API_KEY`). Credential values remain in process memory and are neither
persisted nor returned by the API. A configured provider is `unchecked` until a deployment-supplied checker
runs; it is `healthy` only after a successful check.

`phron` has no built-in health check, reconciliation or out-of-process
terminator, and suspend and wake are not offered for it. A create that may
have arrived but got no response, a 502 or 504, or an unreadable answer is
recorded with an unknown outcome; check the Phron console for a sandbox it may
have left.

Before enabling a provider, verify create, execute, terminate, not-found
cleanup, ambiguous-create cleanup, list/reconcile, reported cost, and credential
failure behavior in a staging tenant. Limit the allowlist until those checks
pass.

### Concrete `provider_ops` adapters and stock CLI boundary

`bespokelabs.sandbox.sandboxes.provider_ops` ships concrete, lazy-imported
health-check, reconciliation (listing + direct lookup), and out-of-process
terminator adapters for five cloud providers (`SUPPORTED_PROVIDERS`):
**Kubernetes**, **Modal**, **Daytona**, **E2B**, and **Tensorlake**
(`KubernetesReconciler`, `ModalReconciler`, `DaytonaReconciler`,
`E2BReconciler`, `TensorlakeReconciler`). Build and wire them with
`build_provider_ops(...)`, which returns a `ProviderOpsBundle(health_checks,
reconcilers, terminators)` ready to pass into `SandboxService(...)`:

```python
from bespokelabs.sandbox.sandboxes.provider_ops import build_provider_ops
from bespokelabs.sandbox.sandboxes.provenance import derive_provenance_key
from bespokelabs.sandbox.sandboxes.service import SandboxService

ops = build_provider_ops(["kubernetes", "modal", "daytona", "e2b", "tensorlake"])
control_plane = SandboxService(
    store,
    allowed_backends=["kubernetes", "modal", "daytona", "e2b", "tensorlake"],
    provider_health_checks=ops.health_checks,
    provider_reconcilers=ops.reconcilers,
    provider_terminators=ops.terminators,
    provenance_key=derive_provenance_key(key_pepper),
)
```

All provider SDK imports stay lazy inside the default client factories so the
module loads with zero optional provider packages installed and tests can inject
deterministic fakes without network I/O.

The stock `bespokelabs-sandbox-api` CLI reads provider settings, derives
`provenance_key` from `BESPOKE_API_KEY_PEPPER`, and automatically attaches lazy
`build_provider_ops(...)` health checkers, reconcilers, and out-of-process
terminators for every backend in `BESPOKE_ALLOWED_BACKENDS` that belongs to
`SUPPORTED_PROVIDERS`. For `kubernetes`, it forwards `KUBECONFIG`,
`KUBERNETES_CONTEXT` (or `KUBE_CONTEXT`), and `KUBERNETES_NAMESPACE` into the
lazy client factory. Providers outside `SUPPORTED_PROVIDERS` still require
custom adapters, and you can also construct `SandboxService` directly in Python
with `build_provider_ops(...)` (or custom adapters) to override defaults.

### Multi-account capacity caps

Pass `accounts=[AccountCandidate(...), ...]`, `max_total_concurrent_sandboxes`,
and optional `org_allowed_accounts` (or call `set_org_allowed_accounts`) when
constructing `SandboxService`. Account credentials are stored
with `repr=False`, merged into the runtime config only at provisioning time,
and never written to SQLite or API responses.

Placement checks any `remaining_capacity` hook first; otherwise it queries
durable active sandbox counts from SQLite (`creating`, `running`, `stopping`,
or `resource_hold=1`) so caps remain accurate across process restarts. When
all eligible accounts are full or unhealthy, or the service-wide cap is hit,
the API returns HTTP `503` (`no_backend_capacity`); when an organization hits
its own `max_concurrent_sandboxes`, the API returns HTTP `429`
(`org_concurrency_limit_exceeded`).

## Migrations and releases

Schema migrations are ordered, transactional, and applied automatically when
`SQLiteStore` opens. The current schema version is 16. Before upgrading:

1. Stop the API cleanly and confirm no supervisor process still owns the DB.
2. Checkpoint the WAL and take a consistent backup of the database.
3. Retain the old package and backup until the new process has opened the DB and
   `/healthz`, login, listing, and a fake-provider smoke test pass.
4. Never downgrade an upgraded database in place. Restore the pre-upgrade
   backup if rollback is required.

The offline suite covers SQLite. Two CI jobs run against a PostgreSQL service
container: the store suites (records, attachments, operations, policies,
executions, accounting, hosted jobs), and the control-plane suites rerun on
`PostgresStore` together with the combined application. Locally, set
`SANDBOX_TEST_POSTGRES_DSN` to a disposable database to run them; each test
uses and drops its own schema.

Release validation must include formatting, lint, the complete offline suite,
fresh and legacy migration tests, wheel build/install, and a production-session
dashboard smoke test. See `PHASE5_VERIFICATION.md` for the recorded evidence.

## PostgreSQL

SQLite remains the default and is unchanged. On PostgreSQL the whole service
runs on one database: organizations, API keys, audit, sandboxes and their
billing, and hosted jobs, which use the same `organizations`, `api_keys` and
`audit_log` tables. Several service instances can share it.

Install the `postgres` extra. There are two ways to start it.

**From the environment.** Set `BESPOKE_CONTROL_PLANE_DATABASE_URL` to a
PostgreSQL URL and start `bespokelabs-sandbox-api` as usual. The service opens
a connection pool on it, applies its migrations, and closes the pool at
shutdown. `BESPOKE_CONTROL_PLANE_DB` is then ignored. Every other variable
means what it does on SQLite; every instance must be given the same
`BESPOKE_API_KEY_PEPPER`. This entry point serves the sandboxes API.

**From Python,** for the sandboxes API and the jobs API in one process:

```python
from psycopg_pool import ConnectionPool

from bespokelabs.sandbox.sandboxes.app import create_postgres_app

pool = ConnectionPool(database_url, open=True)
app = create_postgres_app(
    pool,
    key_pepper=key_pepper,
    hosted_job_configuration=job_configuration,  # omit to serve sandboxes only
    control_plane_options={"allowed_backends": ["daytona"]},
    admin_token=admin_token,
    on_shutdown=pool.close,
)
```

`control_plane_options` are `SandboxService`'s arguments (backends, provider
settings, supervision and idle timeouts, attachment bindings) and the remaining
keyword arguments are `create_app`'s. With `hosted_job_configuration` the app
also serves `/v1/jobs`, from a `PostgresHostedJobRepository` on the same
connections keyed with that configuration's HMAC secret, so one key issued by
the service works for both APIs. Nothing is read from the environment. To
assemble the pieces yourself, `PostgresStore(pool, key_pepper=...)` is the
store `SandboxService` takes, and `create_app(control_plane,
hosted_job_configuration=..., job_repository=...)` accepts a ready job
repository.

The stores take a `psycopg_pool` pool or a zero-argument function returning a
new `psycopg` connection, and expect the default READ COMMITTED isolation. Key
digests, session digests and request fingerprints are computed as in SQLite.
Each part applies its own ordered migrations in one transaction under an
advisory lock, journaled in `authority_schema_migrations`,
`sandbox_schema_migrations`, `attachment_schema_migrations`,
`control_plane_schema_migrations` and `hosted_jobs_schema_migrations`, so
instances that start together migrate once and the journals and tables of
jobs and sandboxes do not collide. There is no tool that copies an existing
SQLite database into PostgreSQL. Never downgrade a migrated database in place.

`PostgresStore` implements the same `SandboxStore` protocol
(`sandboxes/interfaces.py`) as `SQLiteStore`. The rules are not
duplicated: policies (`policy.py`), execution replay (`executions.py`),
lifecycle cost and reconciliation (`accounting.py`) and cost summaries
(`costs.py`) are shared modules both stores call. What differs is the locking,
described next.

Policies are enforced with the same rules as SQLite
(`sandboxes/policy.py`). A creation that enforces policy takes a
transaction-scoped advisory lock for its organization before it counts active
sandboxes, so the concurrent-sandbox limit holds when every instance receives
creations at once; organizations do not wait for each other. A creation
replayed with an idempotency key that was already admitted is not counted
again. A denial is recorded even though the creation is refused.

Executions, their usage events and ledger entries, agent usage and resource
samples are stored with the same replay rules as SQLite
(`sandboxes/executions.py`). A request ID sent to several instances at
once starts one execution; the others get a conflict while it runs and its
saved response once it completes. Usage for a request is metered once.

Lifecycle cost and provider reconciliation run the same rules as SQLite
(`sandboxes/accounting.py`); the store supplies only the reads and writes.
Every accounting transaction first locks the sandbox's row, as every
lifecycle transition does, so an estimate, a provider observation and a stop
of one sandbox are applied one after another on whichever instances they
arrive, while different sandboxes do not wait for each other. An observation
or estimate identity is applied once. Spend limits and the policy summary
read the resulting ledger.

Alerts are recorded once per dedupe key whichever instance raises them, and
concurrent updates of the alert configuration or retention policy each advance
its version. Retention deletes one organization's aged history in a single
transaction.

What the record store guarantees between instances:

| Operation | Guarantee |
|---|---|
| Creation with an `Idempotency-Key` | One sandbox row and one attempt, whichever instances receive the request; a different request with the same key is a conflict |
| Begin termination, completion, failure, lifecycle marks, network update | One transaction that locks the sandbox row; the `version` check and the state checks see the latest committed row |
| Expired and idle claims | `FOR UPDATE SKIP LOCKED`: a sandbox is claimed by one instance; rows another instance is deciding are skipped and picked up on a later pass |
| Activity records | Wait for a claim on the same row and then do not apply, so activity never revives a claimed sandbox |
| Orphan cleanup claims | One claim per provider resource; a failed or stale claim is taken over by exactly one instance |

### High-availability lease coordination

For multi-replica deployments that need leader election or single-writer
background loops, `bespokelabs.sandbox.common.coordination` provides a
storage-agnostic `LeaseCoordinator` protocol returning time-bounded, fenced
`Lease(name, owner_id, fencing_token, expires_at)` objects whose
`fencing_token` increases strictly monotonically across acquisitions and
failovers:

- `LocalLeaseCoordinator`: thread-safe in-memory coordinator for single-process
  deployments and deterministic unit tests.
- `SQLiteLeaseCoordinator`: durable SQLite coordinator using `BEGIN IMMEDIATE`
  transactions (`service_leases`, `service_lease_tokens`) for single-writer
  deployments.
- `PostgresLeaseCoordinator`: multi-replica PostgreSQL coordinator using atomic
  `INSERT ... ON CONFLICT ... DO UPDATE`, sequence-backed monotonic tokens
  (`service_leases`, `service_leases_token_seq`,
  `coordination_schema_migrations`), and fenced `UPDATE`/`DELETE` operations.

Callers pass the lease's `fencing_token` to `renew()` and `release()`, and can
fence downstream writes against stale leaders.

### Bounded reconciliation worker and webhook delivery

`SandboxService` accepts the following keyword arguments (when using
`create_postgres_app(...)`, pass `lease_coordinator` directly and pass the other
options inside `control_plane_options={...}` — unrecognized top-level kwargs are
forwarded to `create_app`):

- `lease_coordinator`, `lease_owner_id`, `lease_ttl_secs` (default `60.0`):
  when set, `run_watchdog_once()` acquires the `control_plane:watchdog` lease at
  the start of the cycle (covering the initial expired/idle cleanup pass), then
  renews it after cleanup, before each provider reconciliation backend, and
  before/after alert evaluation (exiting early if the lease cannot be acquired
  or renewed).
- `reconciliation_batch_limit` (default `100`),
  `reconciliation_backoff_base_secs` (default `5.0`),
  `reconciliation_backoff_max_secs` (default `300.0`): bound per-cycle
  reconciliation with a rotating per-backend cursor and exponential backoff on
  provider errors.
- `webhook_url_resolver`, `webhook_sender`: optional overrides for webhook DNS
  resolution and HTTP delivery (useful for tests or custom egress). Call
  `control_plane.dispatch_pending_webhooks(...)` to flush queued outbox
  deliveries.

### What a second instance can and cannot do

With a sandbox another instance created:

- It can read and list the record, record activity, begin termination, and
  claim it when expired or idle. It can then destroy the provider resource
  from the stored `provider_resource_id`, but only for backends with a
  configured provider terminator; otherwise termination from an instance
  without the live handle is the existing `409`.
- It cannot execute, transfer files, or change the network on its own: live
  provider handles exist only in the process that created or attached them.
  For backends configured for [runtime attachment](RUNTIME_ATTACHMENTS.md)
  (the SDK adapters for Daytona, E2B, Modal, and Tensorlake), an instance
  reconnects from the stored descriptor, which the record store keeps in the
  same database (see
  [PostgreSQL storage](RUNTIME_ATTACHMENTS.md#postgresql-storage)). Every
  other backend returns the existing `409`
  "sandbox runtime is unavailable after a control-plane restart" from any
  instance but the creator, so those backends need requests for a sandbox
  routed to the instance that created it.
- It replays a creation key and a completed execution's saved response, and
  refuses a key whose execution is still running elsewhere.
- Each instance runs its own supervisor. Claims make sure an expired or idle
  sandbox, and an orphaned provider resource, is cleaned up by one of them.
- The idle heartbeat and the watchdog's exclusion of in-flight operations are
  per process. Other instances see an operation only through its recorded
  activity, exactly as described under
  [Idle sandbox reaping](#idle-sandbox-reaping).

## Snapshot ownership

A create may name a `snapshot_id` only if the service recorded that snapshot
for the caller's organization, which it does for every snapshot taken through
`POST /v1/sandboxes/{id}/snapshots`. Without this, any organization that
learned a snapshot ID could start a sandbox from another organization's data,
because every organization shares the deployment's provider account.

After upgrading, snapshot IDs created before the record existed, or made
directly with the provider, are refused with `404`. There are two ways to keep
using them:

- **Record it for one organization** (preferred). From an operator shell on
  the service's database:

  ```python
  store.record_snapshot(
      organization_id,
      backend="tensorlake",
      snapshot_id="...",
      sandbox_id=source_sandbox_id,  # any sandbox of that organization
      kind=None,
      created_at="2026-01-01T00:00:00+00:00",
  )
  ```

  A snapshot already recorded for another organization is not reassigned;
  the call raises a conflict.
- **Accept every unrecorded ID**: set `BESPOKE_ALLOW_UNRECORDED_SNAPSHOTS=1`
  (`SandboxService(allow_unrecorded_snapshots=True)`). Any organization can then
  create from any snapshot the provider account can read that the service has
  no record of. Recorded snapshots stay restricted to their owner. Use this
  only when one organization uses the deployment, or while recording legacy
  snapshots.

This is a deployment setting rather than an organization policy on purpose: an
organization can change its own policy, and this decision protects other
organizations' data.

## Managed images and registry credentials

`SQLiteImageStore` (`bespokelabs.sandbox.sandboxes.images_store`) uses its
own migration table, `images_schema_migrations` (currently schema version `1`),
sharing the SQLite connection factory without altering the core control-plane
tables.

- **Credential encryption:** `bespokelabs-sandbox-api` encrypts stored registry
  credentials using `BESPOKE_IMAGE_CREDENTIAL_KEY` when set, falling back to a
  key derived from `BESPOKE_API_KEY_PEPPER`. When `cryptography` is installed
  (included with `bespokelabs-sandbox[server]`), secrets are wrapped with
  Fernet; otherwise a stdlib HMAC-SHA256 authenticated envelope is used.
- **Tenant isolation:** During image import, only the requesting organization's
  credential is passed into a clean environment dict (or isolated subprocess).
  `os.environ` is never mutated, and raw secrets are scrubbed from errors,
  logs, `repr()`, and API responses.
- **Registry allow-list:** Set `BESPOKE_IMAGE_ALLOWED_REGISTRIES` to a
  comma-separated list of permitted source registry hostnames (supports leading
  wildcards such as `*.gcr.io`). Programmatic callers can also configure
  per-organization overrides on `ImageService`.
- **Reconciliation safety:** `POST /v1/images/reconcile` marks stored records
  missing from provider inventory as `missing` and reports unrecognized
  provider images under `unknown`. It never deletes an image the service cannot
  prove it owns.

## Supervisor and reconciler operation

The in-process supervisor scans durable sandbox state at the configured
interval. It reclaims expired or interrupted stopping resources, retries failed
orphan deletions, removes confirmed provider orphans, and evaluates configured
alerts.
Its claims are durable and idempotent across restart. Actual cleanup after a
restart still requires an injected provider terminator, and orphan detection
requires an injected reconciler. Keep exactly one active supervisor per SQLite
database.

Reconciliation is provider-specific and requires injected reconcilers (for
example from `build_provider_ops`). `GET /v1/reconciliation` reports tenant
state; an authorized `POST /v1/reconciliation/{backend}` lists provider
resources, applies status and cost observations, detects missing resources, and
classifies unrecognized resources using HMAC-SHA256 signed provenance
(`bespokelabs.sandbox.sandboxes.provenance`). Only resources with a valid
signature for the expected tenant and backend are classified as `response_loss`
or `verified_orphan`; resources with missing, incomplete, or invalid provenance
are quarantined rather than auto-deleted. Operators inspect quarantined items
with `GET /v1/reconciliation/quarantine` and resolve them with explicit
evidence (`terminate` or `dismiss`) via
`POST /v1/reconciliation/quarantine/{quarantine_id}/resolve`. A later
supervisor pass performs verified-orphan cleanup only when both a reconciler
and provider terminator are injected. Repeating an observation does not
duplicate ledger cost.
Schedule reconciliation at a frequency compatible with provider rate limits
and billing freshness. Treat a missing checker or reconciler as `unchecked`,
not healthy.

### Idle sandbox reaping

A sandbox that nobody uses keeps costing money until something destroys it.
The supervisor can destroy a running sandbox once it has gone unused for a
configured time, recording `termination_reason=idle_timeout`.

**Idle reaping is off by default** (`BESPOKE_IDLE_TIMEOUT_SECS=0`, or
`SandboxService(idle_timeout_secs=None)`), so upgrading does not change what an
existing deployment destroys. Turning it on is recommended for any deployment
that bills for runtime: `BESPOKE_IDLE_TIMEOUT_SECS=3600` (one hour) is a
reasonable starting point; choose a value longer than the longest pause you
expect between two operations on a sandbox that is still wanted. The minimum is
60 seconds. A create request may set its own `idle_timeout_secs`, which
replaces the service default for that sandbox and also works when the service
default is off. A request cannot disable the default, but there is no upper
bound on the value it may ask for. The supervisor loop must be running
(`BESPOKE_SUPERVISION_INTERVAL_SECS` above `0`) for any of this to happen.

What counts as use:

- Creating the sandbox, and it becoming `running`.
- Every execute and agent request, for as long as it runs: activity is
  recorded when the request starts, periodically while it is in flight, and
  when it finishes. A long command is never idle.
- Attaching to the sandbox and changing its network policy, including
  attempts that fail.

What does not count: reading the sandbox record, detail, resource samples,
costs, or a replayed idempotent response; and anything the control plane cannot
see, such as a background process that an earlier command left running or
traffic that reaches the sandbox directly. A sandbox that does unattended work
between requests needs a longer `idle_timeout_secs` of its own.

Safety properties:

- A sandbox whose last use is unknown is never idle-reaped. Sandboxes that
  were already running when the database was upgraded have their idle clock
  started at the upgrade, never earlier, so they get a full timeout after it.
- A sandbox with an operation in flight in the supervising process is never
  claimed. Other instances see that operation through the recorded activity,
  which is refreshed every 15 seconds; this is why the minimum timeout is 60
  seconds.
- Claims are made in one database transaction, so two supervisors do not both
  destroy the same sandbox. A claim abandoned by a crashed process is taken
  over once it is stale (the larger of 60 seconds and three scan intervals).
- A failed idle cleanup marks the sandbox `failed`, keeps it held as possibly
  still running, raises one `failed_cleanup` alert for that sandbox, and is
  retried on later passes once stale until the provider confirms deletion.
- A hard deadline (`timeout_secs`) still applies and wins when both are due.

`run_watchdog_once()` reports `idle_claimed`, `idle_terminated`, and
`idle_failed` next to the expiry counts. As with expiry, destroying a sandbox
whose in-memory runtime was lost in a restart needs an injected provider
terminator; without one the cleanup fails, alerts, and keeps retrying.

## Alerts, audit, and retention

Each tenant can configure budget percentage, repeated-failure count/window,
provider-degradation, long-running, and failed-cleanup alerts. Events use stable
deduplication keys and are evaluated by supervision and alert reads. Alert
history and audit history are cursor-paginated and tenant-scoped.

Audit rows record authenticated mutations, exports, login/logout identity,
outcome, and a redacted details object. Rows have no update endpoint and are
append-only until an explicit retention purge. Secret-looking keys and product
key/Bearer values are redacted before persistence.

Retention defaults to 90 days for operational history and 365 days for audit.
Applying retention deletes old alerts, policy denials, provider observations,
and audit rows for that tenant. It deliberately preserves sandbox records,
usage, lifecycle cost, and financial ledgers. Export or archive evidence before
reducing retention, according to legal and billing requirements.

## Usage change listing, schema versions, and ordering

Incremental usage listing (`GET /v1/usage/sandboxes` and `GET /v1/usage/jobs`)
uses a monotonic `change_seq` column backed by a composite index:

- **SQLite control plane (`schema_migrations` v17):** adds `change_seq`,
  nullable `owner_ref`, and nullable `approval_id` to `sandboxes`, creates the
  single-row `sandbox_change_seq` counter table, backfills existing rows using
  `rowid`, and creates `idx_sandboxes_org_change_seq ON sandboxes(organization_id, change_seq, id)`.
- **SQLite hosted jobs (`hosted_jobs_schema_migrations` v6):** adds `change_seq`
  and `updated_at` to `hosted_jobs`, creates the single-row `hosted_job_change_seq` counter table,
  backfills existing rows using `rowid`, and creates
  `idx_hosted_jobs_org_change_seq ON hosted_jobs(organization_id, change_seq, id)`.
- **PostgreSQL sandboxes (`sandbox_schema_migrations` v4):** adds `change_seq`
  (`BIGINT`), `owner_ref`, and `approval_id`, creates sequence
  `sandbox_change_seq`, backfills existing rows in `(created_at, id)` order via
  `row_number()`, advances the sequence past the max, and creates
  `idx_sandboxes_org_change_seq`.
- **PostgreSQL hosted jobs (`hosted_jobs_schema_migrations` v5):** adds
  `change_seq` (`BIGINT`) and `updated_at` (`DOUBLE PRECISION`), creates sequence `hosted_job_change_seq`, backfills
  existing rows in `(created_at, id)` order, advances the sequence past the max,
  and creates `idx_hosted_jobs_org_change_seq`.

Per-organization hosted-job caps add:

- **SQLite control plane (`schema_migrations` v19):** adds nullable
  `max_concurrent_jobs`, `max_concurrent_job_gpus`, `max_job_spend_hourly_usd`,
  and `max_job_spend_daily_usd` columns to `organization_policies`.
- **PostgreSQL control plane (`control_plane_schema_migrations` v7):** adds the
  same four nullable columns to `organization_policies`.
- **SQLite hosted jobs (`hosted_jobs_schema_migrations` v8) and PostgreSQL
  hosted jobs (`hosted_jobs_schema_migrations` v7):** add `reserved_gpus`
  (nullable for pre-migration rows because `hosted_jobs` does not persist raw
  job specs; counted conservatively as `1` GPU while active until terminal),
  `reserved_spend_usd`, `hourly_rate_usd`, and `cap_released` to `hosted_jobs`,
  plus partial index `hosted_jobs_org_active_caps ON hosted_jobs(organization_id) WHERE phase != 'terminal' AND cap_released = 0`.
- **SQLite hosted jobs (`hosted_jobs_schema_migrations` v9) and PostgreSQL
  hosted jobs (`hosted_jobs_schema_migrations` v8):** add nullable
  `machine_shape_json` and `started_at` columns to `hosted_jobs` so
  `GET /v1/usage/jobs` reports admitted compute shapes, live running time, and
  estimated cost.
- **SQLite control plane (`schema_migrations` v21) and PostgreSQL sandboxes
  (`sandbox_schema_migrations` v7):** create `consumed_approval_tokens`
  (`PRIMARY KEY (organization_id, approval_id)`) in a serialized migration to
  enforce single-use replay protection for `extend_approval` intent tokens.

**Concurrency and commit-order visibility:** In SQLite, `BEGIN IMMEDIATE`
serializes writers so `change_seq` assignment and commit order always match. In
PostgreSQL under `READ COMMITTED`, a raw `nextval()` from two concurrent
transactions can commit out of order (a higher sequence committing before a lower
one), which would otherwise allow a cursor reader to skip the slower transaction.
To prevent missed rows across replicas without blocking unrelated tenants, both
`PostgresSandboxRecordStore` and `PostgresHostedJobRepository` acquire a
transaction-scoped per-organization advisory lock (`pg_advisory_xact_lock`)
immediately before calling `nextval()`, guaranteeing that `change_seq` values
become visible in strict commit order within each organization.

**Retention window:** Operational retention (`POST /v1/retention/apply`) does not
delete `sandboxes` or `hosted_jobs` rows, so polling cursors remain valid across
retention runs. If operators manually archive or purge historical rows outside
the API, pollers must drain before the purge window closes to avoid gaps.

**Recorded SQLite index benchmark (10,000 rows):** Verified with
`EXPLAIN QUERY PLAN` using `SEARCH ... USING INDEX` (no `SCAN` and no
`TEMP B-TREE`) across 50 iterations querying `limit=100` from cursor position
9,500 on a 10,000-row table:

| Query | Index | p50 | p95 | min |
|---|---|---:|---:|---:|
| `SQLiteStore.list_sandbox_changes` | `idx_sandboxes_org_change_seq` | 4.94 ms | 6.68 ms | 3.85 ms |
| `HostedJobRepository.list_changes` | `idx_hosted_jobs_org_change_seq` | 3.92 ms | 5.73 ms | 2.57 ms |

## Backup and restore

Use a volume with encryption, backups, and free-space monitoring. For an offline
backup, stop the API, checkpoint the WAL with `sqlite3 DB 'PRAGMA wal_checkpoint(TRUNCATE);'`,
then copy the database file and record its package version, schema version, and
pepper identifier. Do not copy only the main file while writes are active.

To restore, stop the API, preserve the failed database for investigation,
restore the backup to a new explicit path with restrictive permissions, supply
the same pepper, start one process, and validate schema version, organization
login, tenant isolation, sandbox inventory, and ledger totals before reopening
traffic. Reconcile every enabled provider after restore; resources created
after the backup may appear as orphans and require deliberate cleanup.

## Incident cleanup

For `cleanup_status=unknown` or ambiguous creation, do not retry creation until
provider inventory resolves whether a resource exists. Reconcile first; if a
resource exists, terminate it with the provider identifier and confirm deletion
before marking the incident resolved. For failed TTL cleanup, preserve the
alert/audit trail, verify provider credentials and reachability, then perform a
deliberate, scoped provider-side deletion. The current watchdog does not retry
a TTL cleanup after termination has been recorded as failed. A failed idle
cleanup is retried automatically; if its `failed_cleanup` alert persists, the
provider is still rejecting the deletion and needs the same investigation.

For an orphan alert, verify tenant/account ownership and the absence of a local
sandbox record before deletion. Never bulk-delete using an unbounded provider
query. For suspected credential disclosure, disable ingress, rotate the affected
credential/key, revoke product keys, terminate unrecognized resources, export
audit/ledger evidence, and reconcile all providers.

Health checks: `/healthz` proves process availability only; `/readyz` verifies
database connectivity with a single-flight bounded probe (`200 {"status":"ready"}`
or `503 {"status":"unavailable"}`). Operational health
also requires database writes, supervisor progress, current provider checks,
reconciliation freshness, absence of failed-cleanup alerts, and expected audit
events. Escalate growing WAL size, repeated 5xx responses, stale observations,
or unexplained ledger deltas.

Object storage and import transfers: on SQLite deployments, `SandboxService`
automatically creates a durable `FileSetRepository` (backed by its own
`filesets_schema_migrations` table) when an `ObjectStore` is provided. On
PostgreSQL deployments, `SandboxService` does **not** fall back to process-local
memory for sandbox import transfers; pass an explicit durable
`file_set_service` or `transfer_store`, otherwise import routes return HTTP
`501` (`feature_not_supported`).
