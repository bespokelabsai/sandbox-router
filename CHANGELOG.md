# Changelog

All notable user-facing changes to `bespokelabs-sandbox` and
`bespokelabs-sandbox-server` are documented in this file.

## [Unreleased]

### Added

- Added the `phron` backend (`bespokelabs-sandbox[phron]`, Python 3.11+) for
  Phron's Standard Sandbox, Standard Devbox (`template="computer"`) and
  Performance Devbox (`template="computer@cpu=performance"`), each with its own
  sizes and rates, through Phron's E2B-compatible API, with
  `PHRON_API_KEY`, optional `PHRON_DOMAIN`, `env_vars` and `labels` set at
  creation, and `suspend()` / `wake()` in the SDK (not yet through the control
  plane). Create-approval limits, placement and cost estimates use the size
  Phron rounds a request up to.

## [0.9.2] - 2026-12-21

### Added

- Added billable sandbox lifetime extension (`POST /v1/sandboxes/{sandbox_id}/extend`)
  backed by single-use trusted-issuer intent tokens (`token_use="extend_approval"`,
  via `Authorization: Bearer <token>` or `X-Extend-Approval: <token>`):
  - Plain per-resource/session JWTs (`token_use="resource"`) are explicitly
    denied (`403`) on `POST /v1/sandboxes/{sandbox_id}/extend`, ensuring
    holders of session tokens cannot unilaterally extend billable sandbox time
    without going back to the trusted issuer.
  - `extend_approval` tokens bind `organization_id`, `resource_kind="sandbox"`,
    `resource_id` (`sandbox_id`), optional `request_sha256`, `extend_secs` /
    `max_extend_secs`, and single-use `jti` (durably enforced via
    `consumed_approval_tokens` in both SQLite and PostgreSQL, returning `409`
    on replay).

## [0.9.1] - 2026-12-19

### Added

- Added generic ephemeral raw block volume support to the Kubernetes backend
  (`backend_options["ephemeral_block_volumes"]` and
  `KubernetesClient(ephemeral_block_volumes=...)`): emits container
  `volumeDevices` and Pod `ephemeral.volumeClaimTemplate` specs with
  `volumeMode: Block` (supporting `name`, `device_path`, `size_gb` or `size`,
  optional `storage_class`, and optional `access_modes`), enabling fast block
  storage for microVM / Kata Docker-in-Docker pods.

## [0.9.0] - 2026-12-18

### Added

- Extended the SDK token-source contract (`bespokelabs.sandbox.token_source`,
  `remote`, `remote_jobs`, `aio`):
  - `Token` now accepts optional `body: bytes` and `idempotency_key: str`
    fields so a create-approval issuer can replace the serialized create body
    and `Idempotency-Key` header sent by `RemoteSandboxClient.create`,
    `JobClient.submit`, `AsyncRemoteSandboxClient.create`, and
    `AsyncJobClient.submit`. Retrying the same create after a lost or invalid
    response reuses the cached approval, body, and key without re-calling the
    issuer unless expired or within `refresh_margin_secs`; validated creates
    evict the entry.
  - `TokenSourceError` now preserves the issuer's original exception on `.cause`
    (across initial fetch, proactive refresh, and 401 retry) while suppressing
    `__cause__` (`from None`) so token text and raw exception text never leak
    into `message`, `str()`, `repr()`, tracebacks, or `logger.exception()`.
  - Added `AsyncRemoteSandboxClient` / `AsyncRemoteSandbox` and
    `AsyncJobClient` / `AsyncRemoteJob` (including async `stream_logs()`) in
    `bespokelabs.sandbox.aio` (re-exported from `bespokelabs.sandbox`),
    accepting either sync `TokenSource` or async `AsyncTokenSource` with the
    same caching, proactive refresh, 401 retry, body/key override, and error
    handling.
- Closed Kubernetes backend and public SDK gaps:
  - Exposed `get_end_status()` on `Sandbox`, `AsyncSandbox`, `SandboxClient`,
    and `AsyncSandboxClient`, and attached normalized `SandboxEnd` details
    (`end_status`, `oom_suspected`, `exit_code`, `end_message`, `end`) to
    `error.context` when exec fails on an ended or missing Kubernetes pod.
  - Added per-call `timeout=` support to `read_file`, `write_file`,
    `list_files`, `upload_file`, and `download_file` (raising
    `SandboxTimeoutError` on timeout), plus `exec_timeout` on
    `KubernetesClient` / `backend_options` separate from the pod's
    `timeout_secs` (`activeDeadlineSeconds`).
  - Added structured `SandboxResult.timed_out: bool = False` (set `True` when a
    Kubernetes exec times out, distinguishing timeouts from a command that
    genuinely exits 124).
  - Made ephemeral env Secret ownership atomic by creating the Pod first and
    embedding `ownerReferences` directly in `create_namespaced_secret` (removing
    the unowned-Secret crash window), and added
    `KubernetesClient.cleanup_orphaned_secrets()` to sweep any orphaned
    `sandbox-env-*` Secrets whose pod is gone.
  - Added `warm_image()` on `KubernetesClient`, `SandboxClient`, and
    `AsyncSandboxClient` to pre-pull images onto matching sandbox node pools
    via a managed `apps/v1` DaemonSet (`cleanup=True` removes it once ready;
    `cleanup=False` keeps it for newly scaled nodes).
  - Threaded `exec_timeout=` through `Sandbox.resume`, `SandboxClient.resume`,
    `AsyncSandbox.resume`, and `AsyncSandboxClient.resume`.
- Completed `GET /v1/usage/jobs` parity with `GET /v1/usage/sandboxes`:
  - Hosted-job usage items now populate `owner_ref`, `approval_id`, `labels`,
    and `machine_shape` (`cpu`, `memory_mb`, `gpu`, `gpu_count`) from the
    durable job record (persisted via SQLite `hosted_jobs_schema_migrations` v9
    and PostgreSQL `hosted_jobs_schema_migrations` v8).
  - `started_at` is persisted as soon as a job is observed running (advancing
    `change_seq` so cursor consumers observe the update), `running_secs` is
    reported live for running jobs (elapsed time at read) as well as terminal
    jobs, and `estimated_cost_usd` is populated when the admitted shape has a
    configured price.
- Exported `bespokelabs.sandbox.__version__` and included the HTTP status code
  (e.g. `(HTTP 403)`) in `RemoteJobError` messages while continuing to avoid
  reflecting raw response bodies.

### Fixed

- Fixed HTTP 500 `FOREIGN KEY constraint failed` when calling
  `DELETE /v1/sandboxes/{id}` (or writing audit/lifecycle records) authenticated
  with a signed JWT per-resource token (`tok:...` synthetic principal). Both
  `SQLiteStore` and `PostgresStore` now store `NULL` in `api_keys(id)` foreign
  key columns (`terminated_by_api_key_id`, `creator_api_key_id`, `api_key_id`)
  for JWT principals, preserve `actor_token_id` in audit log `details`, and
  cleanly finalize the sandbox's compute cost record.
- Fixed `bespokelabs-sandbox-api --help` (and added `--version`) so help prints
  and exits `0` without requiring `BESPOKE_API_KEY_PEPPER` to be set.
- Fixed a timeout race in `AsyncModalControl.wait_ready` where passing equal
  outer `timeout` and inner `probe_timeout` values to `is_scheduled()` could
  fire the outer `_with_sandbox` timeout before the inner `probe_timeout` when
  `_get_task_id` hung; the outer timeout now includes a margin above
  `probe_timeout` so unscheduled sandboxes reliably classify as
  `SandboxCapacityError`.

## [0.8.3] - 2026-12-18

### Added
- Added authoritative compute cost tracking (`bespokelabs.sandbox.common.cost_tracking`):
  - Every sandbox and hosted-job lifecycle HTTP response (`POST /v1/sandboxes`,
    `GET /v1/sandboxes/{id}`, `DELETE /v1/sandboxes/{id}`,
    `POST /v1/sandboxes/terminate`, `POST /v1/jobs`, `GET /v1/jobs/{id}`,
    `POST /v1/jobs/{id}/cancel`, plus list/detail/lifecycle mutation responses)
    now includes a server-owned `cost` object (`cost_usd`, `duration_seconds`,
    `hourly_rate_usd`, `estimated`, `is_estimate`, `source`, `currency`,
    `basis`, `shape_label`, `finalized_at`).
  - Preserves `null`-vs-`0` semantics (`cost_usd: null` / `hourly_rate_usd: null`
    for unpriceable backends or GPUs vs. `0.0` for free local backends or
    terminal-without-start resources), single-clock immutable finalization
    persisted in `resource_cost_records` (SQLite and PostgreSQL), deferred
    finalization when a create response is already terminal without
    `started_at`, running accrual from creation for sandboxes, and ignores
    caller-supplied `cost` / `cost_usd` fields.
  - Extended `GET /v1/costs` (when `group_by` is omitted) to return filtered
    window totals (`total_cost_usd`, `finalized_cost_usd`,
    `estimated_running_cost_usd`), bounded unpriced-shape metadata
    (`unpriced_count`, up to 5 `unpriced_jobs` per `shape_label`,
    `unpriced_shapes_truncated`), and cursor-paginated `items` across sandboxes
    and jobs (including durable finalized records for deleted resources), with
    `owner`, `pipeline`, `run_id`, `workload_id`, `project`, `stage`, `backend`,
    `kind`, `status`, `active_only`, `since`, `until`, `updated_after`, and
    `finalized_after` filters. Passing `group_by=sandbox|backend|day` retains
    the grouped ledger summary format.
- Extended `bespokelabs.sandbox.pricing.cost_per_second()` with keyword-only
  `gpu=None`, `gpu_count=1`, `disk_gib=None`, and `tier="sandbox"` parameters,
  and added `Decimal`-backed `cost_per_hour_usd()`, `lookup_gpu_hourly_rate()`,
  and `normalize_gpu_name()`.
- Added bundled Modal `tiers.sandbox` CPU/RAM rates, Modal `gpu_per_hour_usd`
  rates (`T4`, `L4`, `A10`, `L40S`, `A100`, `A100-40GB`, `A100-80GB`,
  `RTX-PRO-6000`, `H100`, `H200`, `B200`, `B300`), and Daytona
  `disk_gib_per_hour_usd` / `free_disk_gib` (5 GiB free) to `pricing.json`.

### Changed

- Updated `Sandbox.estimate_compute_cost()` to price from the requested `cpu`
  and `memory_mb` (not `cpu_limit` or `memory_limit_mb`), forwarding `gpu`,
  `disk_mb`, and `tier="sandbox"`.
- Updated `SandboxService._estimate_hourly_rate()` to reuse
  `pricing.cost_per_hour_usd()` (including GPU, disk, and sandbox-tier rates),
  and updated `default_job_hourly_rate()` to look up normalized GPU names (e.g.
  `"H100!"`) while continuing to return `None` for unpriced GPU shapes.

## [0.8.2] - 2026-12-18

### Added

- Added `SandboxPermissionDeniedError` (subclass of
  `SandboxAuthenticationError` with `status_code=403`) to distinguish HTTP 403
  / `PERMISSION_DENIED` refusals from 401 authentication errors.
- Added `rebuild_on_failure=False` to `SandboxClient.create_snapshot()` and
  `AsyncSandboxClient.create_snapshot()` (requires `wait=True`): when a build
  started by the caller enters a failed state, the failed snapshot is deleted
  and rebuilt at most once within the same `timeout_secs` budget without
  deleting builds owned by other callers after a conflict.

### Changed

- Updated Modal `ModalControl.list_files()`, `AsyncModalControl.list_files()`,
  and `ModalSession.list_files()` to prefer `sandbox.filesystem.list_files`
  (required on newer Modal SDKs where `Sandbox.ls` is absent), falling back to
  `sandbox.ls` when present.
- Updated `ModalControl.wait_ready()`, `AsyncModalControl.wait_ready()`, and
  generic `Sandbox` readiness waits to inspect `end()` / `get_end_status()`
  after each unsuccessful probe and fail immediately with `SandboxCreationError`
  carrying `SandboxEnd` details when the sandbox has already ended.
- Made Modal's `_experimental_enable_snapshot=True` opt-in via
  `memory_snapshot=True` (default `False`) instead of enabling it on every
  Modal sandbox creation.
- Tightened Daytona and Modal error classification:
  - Untyped Daytona HTTP `504` responses now classify as transient
    `SandboxConnectionError` instead of `SandboxTimeoutError` (typed
    `DaytonaTimeoutError` / `TimeoutError` and HTTP `408` remain timeouts).
  - Modal `PermissionDeniedError`, HTTP `403`, and `PERMISSION_DENIED` now
    classify as `SandboxPermissionDeniedError` (carrying `status_code=403`).
  - Modal base-error message fallback no longer misclassifies bare `"429"`,
    `"deadline exceeded"` / `"timed out"`, or bare `"connection reset"` text
    without a matching exception type, status code, or explicit HTTP reason
    phrase.

## [0.8.1] - 2026-12-18

### Added

- Enhanced the Kubernetes backend (`KubernetesClient` / `KubernetesSession`):
  - Added secret injection without plain-text Pod environment variables:
    `secret_env_vars` (`{"NAME": "<secret>/<key>"}` via `secretKeyRef`, reusing
    the job backend convention), `env_from_secrets` (list of Secret names via
    `envFrom`), and ephemeral pod-owned `Opaque` Secrets (`secret_env` and
    `env_vars_in_secret=True`) created before the Pod, patched with a Pod
    `ownerReference`, rolled back on failed Pod creation/patch, and deleted
    best-effort on `destroy()`. Key collisions across `env_vars`, `secret_env`,
    and `secret_env_vars` are rejected before creating any Secret.
  - Added per-call `timeout` on `KubernetesSession.execute_command` /
    `execute_code` (and threaded optional `timeout` through
    `Sandbox.execute_command` / `AsyncSandbox.execute_command`, raising
    `FeatureNotSupportedError` on backends without support) and `exec_timeout`
    on `KubernetesClient.resume` (also preserving float `data["timeout"]` and
    rejecting `timeout <= 0`).
  - Added optional `namespace` filtering to `KubernetesClient.list_sandboxes`
    (threaded through `SandboxClient.list_sandboxes` and
    `AsyncSandboxClient.list_sandboxes`) plus optional client-level defaults on
    `KubernetesClient(...)` (`namespace`, `network_policy_labels`,
    `gpu_node_selector_key`, `gpu_type_node_selectors`).
  - Updated `KubernetesSession.read_file` and `list_files` to raise
    `SandboxPathNotFoundError` when the target path does not exist, keeping
    `SandboxExecutionError` for other command failures.
  - Added `network_policy_labels` for label-based `NetworkPolicy` isolation
    (sanitized and validated to reject collisions with reserved internal labels).
  - Added provider-neutral GPU type selection via `gpu_type`,
    `gpu_node_selector_key`, and `gpu_type_node_selectors`, raising
    `SandboxConfigurationError` at admission when `gpu_type` cannot be mapped.
  - Added `get_end_status()` on `KubernetesSession` and `KubernetesClient`,
    returning normalized `SandboxEnd` details (`OOMKilled`, `Evicted`,
    `NodeLost`, `DeadlineExceeded`, `Preempted`, `Completed`, `Error`,
    `deletionTimestamp`, and HTTP `404` `NOT_FOUND`, or `None` while active).
  - Documented the Kubernetes fast-start / snapshot-equivalent workflow
    (BuildKit image caching, DaemonSet pre-pulling, and
    `image_pull_policy="IfNotPresent"`) and Secret RBAC in `docs/BACKENDS.md`.

## [0.8.0] - 2026-12-18

### Changed

- **Breaking:** Folded `bespokelabs.sandbox.control_plane` directly into
  `bespokelabs.sandbox.sandboxes` and removed the `control_plane` package and
  deprecated class aliases (`ControlPlane` -> `SandboxService`,
  `HostedJobService` -> `JobService`, `RemoteJobClient` -> `JobClient`).
  Updated console script entry points and package data accordingly; HTTP routes
  and database tables/migrations are unchanged.
- `FileTooLargeError` now carries an optional `max_bytes` attribute, and HTTP
  `413` responses for oversized unpacked transfer archives
  (`archive_too_large`) report the configured `max_transfer_bytes` limit instead
  of the default inline file limit.

### Added

- Added pluggable object storage, staged file sets for hosted jobs, and
  signed-URL large file export/import for sandboxes:
  - Added `bespokelabs.sandbox.common.object_store` with the `ObjectStore`
    protocol (`sign_upload_url`, `sign_download_url`, `stat`, `delete`,
    `list_prefix`, `compute_sha256`), `InMemoryObjectStore` (for dev/tests), and `GCSObjectStore`
    (lazy `google.cloud.storage` import, V4 signed URLs with
    `x-goog-content-length-range`, `Content-Type`,
    `x-goog-if-generation-match: 0`, and `x-goog-meta-sha256`), enforcing
    strict per-organization key isolation (`orgs/{organization_id}/...`) and
    rejecting path traversal.
  - Added `bespokelabs.sandbox.common.filesets` with its own SQLite migration
    table (`filesets_schema_migrations`), `FileSetService`, `FileSetLimits`,
    `sweep_expired(now)`, and HTTP routes (`POST /v1/file-sets`,
    `POST /v1/file-sets/{file_set_id}/files`,
    `POST /v1/file-sets/{file_set_id}/seal`, `GET /v1/file-sets/{file_set_id}`,
    `DELETE /v1/file-sets/{file_set_id}`) guarded by `files:write` and
    `files:read` and denied for per-resource tokens.
  - Wired optional `file_set_ids` into `POST /v1/jobs` (refusing missing,
    cross-org, unsealed, expired, or tampered file sets), included resolved
    `(file_set_id, content_digest)` pairs in the job idempotency fingerprint
    (returning HTTP `409` on mismatch), and exposed `output_files` signed
    download URLs on terminal job results when managed outputs exist.
  - Added `BackendCapabilities.signed_url_transfer` (default `False`; enabled
    on command-capable backends with outbound network and gated at runtime by
    `ObjectStore` configuration and egress policy) and sandbox routes
    `POST /v1/sandboxes/{sandbox_id}/files/export`,
    `POST /v1/sandboxes/{sandbox_id}/files/import`, and
    `POST /v1/sandboxes/{sandbox_id}/files/import/{transfer_id}/apply`
    (supporting `.tar.gz` archives with traversal/link checks, SHA-256
    verification, size limits, and mid-transfer termination handling).
- Added multi-account placement and service/per-account sandbox capacity caps:
  - Added `AccountCandidate` and `NoBackendCapacityError` in
    `bespokelabs.sandbox.control_plane.router` (re-exported from
    `bespokelabs.sandbox.control_plane`), supporting multiple named credential
    accounts per backend type, per-account `max_concurrent_sandboxes`, optional
    `remaining_capacity` hooks, `max_total_concurrent_sandboxes` on
    `ControlPlane`, and per-organization `org_allowed_accounts` filtering
    (plus `set_org_allowed_accounts`). Active sandbox counts are read from
    durable SQLite state (`sandbox_accounts`) so they survive restarts.
  - Mapped organization concurrency exhaustion (`max_concurrent_sandboxes`) to
    HTTP `429` (`org_concurrency_limit_exceeded`, `retryable: true`) and
    service-wide or all-accounts-full/unhealthy capacity exhaustion to HTTP
    `503` (`no_backend_capacity`, `retryable: true`), with org `429` taking
    precedence over `503`.
- Added per-job short-lived ephemeral secrets for hosted jobs:
  - Added `BackendCapabilities.ephemeral_job_secret` (default `False`, `True`
    on `GcpBatchClient`) and `GcpBatchHostedAdapter.supports_ephemeral_job_secret`.
  - Added `bespokelabs.sandbox.jobs.secrets` defining the `SecretStore`
    protocol, `InMemorySecretStore`, and `GCPSecretManagerStore` (with lazy
    `google.cloud.secretmanager` import), plus strict validation (16 KiB max).
  - Extended `POST /v1/jobs` and `HostedJobService.submit` with optional
    `ephemeral_secret: dict[str, str] | None`. Secret values are never written
    to the database, logs, error messages, `repr()`, or API responses; only the
    opaque reference is persisted (`hosted_job_secrets`) and forwarded to the
    adapter. Idempotency hashes include a keyed HMAC of the secret. Secrets are
    deleted on terminal transitions and via `sweep_orphan_secrets(prefix)`.
- Added granular `BackendCapabilities` flags (`filesystem_snapshot`,
  `memory_snapshot`, `suspend_resume`) populated across built-in backends and
  `BackendRouter`, plus admission-time rejection via
  `CapabilityNotSupportedError` (HTTP `501`, `code: "capability_not_supported"`).
- Added memory snapshot & restore support:
  - Added `memory: bool | None` shorthand on `Sandbox.snapshot`,
    `AsyncSandbox.snapshot`, `RemoteSandbox.snapshot`, and
    `POST /v1/sandboxes/{sandbox_id}/snapshots`, plus `memory_snapshot: bool`
    on `SandboxConfig`, `Sandbox`, `AsyncSandbox`, `SandboxClient.create`, and
    `POST /v1/sandboxes`.
  - Added SDK-gated Modal memory snapshot and restore in `ModalClient` /
    `ModalSession` (`snapshot_memory` / `experimental_snapshot` /
    `_experimental_snapshot`, and `from_memory_snapshot` / `from_snapshot` /
    `_experimental_from_snapshot` / `create(..., snapshot=...)`),
    raising `FeatureNotSupportedError` when the installed Modal SDK lacks them.
  - Added `DELETE /v1/snapshots/{snapshot_id}` (org-scoped, `404` for
    cross-org/unknown) and `RemoteSandboxClient.delete_snapshot`.
- Added tracked `suspended` lifecycle state in the control plane:
  - Added `POST /v1/sandboxes/{sandbox_id}/resume` alongside `/wake`, and
    persisted `status = "suspended"`, `suspended_at`, and cumulative
    `suspended_secs` (SQLite v20 / PostgreSQL sandbox v6).
  - Updated `GET /v1/usage/sandboxes` to report cumulative `suspended_secs` and
    exclude suspension time from fallback `running_secs`.
  - Ensured `suspended` sandboxes are skipped by idle reaping and
    reconciliation while still being reaped when their hard lifetime cap
    (`expires_at`) is reached.
- Added `StorageReaper` (`bespokelabs.sandbox.control_plane.storage_reaper`) for
  fail-closed, ownership-proof-only reaping of unreferenced owned snapshots,
  templates, and storage objects with grace period, per-organization
  `RetentionPolicy.snapshot_retention_days` (SQLite v20 / PostgreSQL
  control-plane v8), `dry_run` mode, audit logging (`storage.reap`), and HA
  lease fencing via `LeaseCoordinator`.
- Added backend-neutral managed image import, per-organization registry
  credentials, inventory, reconciliation, and per-backend image preparation in
  `bespokelabs.sandbox.control_plane.images`, `images_store`, and `images_api`
  (with a dedicated `images_schema_migrations` table, schema v1):
  - Added `BackendCapabilities.image_import` and
    `BackendCapabilities.image_prepare` (both `True` on `TensorlakeClient`,
    `False` by default elsewhere).
  - Added `POST/GET/DELETE /v1/registry-credentials` (`images:write` /
    `images:read`), encrypting secrets at rest when an encryption key or
    `SecretCipher` is configured (Fernet when `cryptography` is installed,
    HMAC-SHA256 envelope fallback; `PlaintextSecretCipher` base64 encoding only
    when no key is provided in embedded usage) and passing only the requesting
    organization's credential into an isolated environment mapping/subprocess
    during import without mutating `os.environ`.
  - Added `POST /v1/images/import` (async, idempotent on
    `(organization_id, source_ref, digest)`, enforcing per-organization source
    registry allow-lists with HTTP `403`, and returning HTTP `501` for
    unsupported backends), `GET /v1/images`, `GET /v1/images/{image_id}`,
    `DELETE /v1/images/{image_id}` (cascading to prepared artifacts and
    best-effort provider deletion), and `POST /v1/images/reconcile` (marking
    absent records `missing` and reporting unknown provider images without ever
    deleting them), plus `TensorlakeImageAdapter` and `SubprocessImageImporter`.
  - Added `POST /v1/images/{image_id}/prepare` (async, idempotent on
    `(image_id, image_digest, backend, gpu_variant, canonical_options)`, with
    immediate no-op `ready` artifacts returning `source_ref` for
    direct-container backends) and `GET /v1/images/{image_id}/artifacts`.
  - Added `image_id` support to `POST /v1/sandboxes` and
    `ControlPlane.create_sandbox`, refusing cross-organization access (`403`)
    unless `shared=True` and automatically resolving the ready prepared
    artifact for the chosen backend and GPU variant.
  - Registered all 10 new routes in `ROUTE_ACTION_MAP` (refused for
    per-resource signed tokens) and documented them in
    `docs/CONTROL_PLANE_API.md`, `docs/BACKENDS.md`, and
    `docs/CONTROL_PLANE_OPERATIONS.md`.
- Added control-plane parity and remote-driver capabilities:
  - **Sandbox copy:** `POST /v1/sandboxes/{sandbox_id}/copy` (snapshot +
    restore, gated by `BackendCapabilities.sandbox_copy`, enforced against
    organization concurrency/spend limits and `create_approval_mode`, denied for
    per-resource tokens).
  - **Optional Prometheus `/metrics` endpoint:** Enabled via
    `enable_metrics_endpoint=True` or `SANDBOX_METRICS_ENABLED=1` (off by
    default), guarded by `metrics:read` (denied for per-resource tokens),
    exporting tenant-free HTTP request counts/latencies per route template,
    sandbox and job counts by backend and state, watchdog/sweeper runs and
    errors, and normalized placement failures.
  - **API-key rotation:** `POST /v1/api-keys/{key_id}/rotate` atomically
    issues a replacement key with the same organization and scopes and sets
    `expires_at = now + overlap_secs` (default `3600`, max `2592000`) on the
    previous key for zero-downtime rollover, audited as `api_key.rotate`.
  - **Bulk terminate by label:** `POST /v1/sandboxes/bulk-terminate`
    (org-scoped, rejects empty selector, denied for per-resource tokens,
    returns `{"terminated": [...], "failed": [...]}`).
  - **Build context by reference:** `POST /v1/images/build` and optional
    `build_context_url` / `dockerfile_path` / `context_sha256` on
    `POST /v1/sandboxes` and `SandboxConfig`, cached by `context_sha256` per
    organization/backend, returning sanitized build logs and `build_failed`
    errors, gated by `BackendCapabilities.build_from_context`.
  - **Capability flags and placement enforcement:** Added `sandbox_copy`,
    `build_from_context`, `nested_containers`, `network_egress_rules`,
    `persistent_volumes`, and `exec_stream_reconnect` to `BackendCapabilities`
    and `nested_containers`, `allowed_hosts`, and `volumes` to `SandboxConfig`;
    placement rejects backends lacking requested capabilities.
  - **Execution reconnect and cancel:** `POST /v1/sandboxes/{sandbox_id}/execute`
    now returns `execution_id`; added
    `GET /v1/sandboxes/{sandbox_id}/executions/{exec_id}` (offset/cursor output
    slicing) and `POST /v1/sandboxes/{sandbox_id}/executions/{exec_id}/cancel`.
- Added caller-provided signed token source and automatic refresh support to
  `RemoteSandboxClient` and `RemoteJobClient` (`JobClient`), keeping the core
  SDK strictly issuer-neutral and Pydantic-only (no `jwt` import):
  - Added and exported `TokenSource`, `AsyncTokenSource`,
    `CreateApprovalRequest`, `Token` (redacting `value` in `repr`/`str`), and
    `TokenSourceError` (`ErrorCode.TOKEN_SOURCE`, distinct from service
    `401`/`403` errors and never reflecting raw tokens or issuer exception
    messages).
  - Updated `RemoteSandboxClient` and `RemoteJobClient` to accept optional
    `token_source` and `refresh_margin_secs` (default `30.0`), preserving plain
    `api_key` behavior unchanged.
  - Serialized create request bodies once deterministically before calling
    `get_create_approval(...)` with exact bytes (for `request_sha256` binding),
    sending approvals via `Authorization: Bearer` (when `api_key` is omitted)
    or `X-Create-Approval` (when `api_key` is also supplied), and reusing the
    exact same bytes on retry/replay. Allowed omitting `idempotency_key` on
    `RemoteJobClient.submit()` when using `token_source`, and added optional
    `owner_ref`, `approval_id`, and `labels` fields to `RemoteJobStatus`.
  - Added thread-safe per-`(resource_kind, resource_id, frozenset(actions))`
    token caching with proactive refresh based on `Token.expires_at` or the
    unverified JWT `exp` claim, single retry on HTTP `401` `token_expired` (no
    retry loop), and automatic SSE reconnect on `event: token_expired` (plus
    `401` `token_expired` on open/reconnect) in `RemoteJobClient.stream_logs()`,
    forwarding `Last-Event-ID` when present.
  - Added `RemoteSandboxClient.sandbox(sandbox_id)` and `RemoteJob` /
    `RemoteJobClient.job(job_id)` zero-RPC handle builders bound to the
    client's `token_source` and cache, explicit `approval=` replay and
    `RemoteJobError.context` `approval_id`/`idempotency_key` metadata on
    ambiguous submit failures, verbatim `Last-Event-ID` forwarding when the
    server emits explicit SSE `id:` values plus bounded 64 KiB rolling-suffix
    overlap deduplication (for `tail > 0`) on `stream_logs()` reconnect, and
    secret-free `__repr__` implementations (including `base_url` userinfo,
    query, and fragment redaction) on clients and handles.
- Added per-organization hosted-job caps (`max_concurrent_jobs`,
  `max_concurrent_job_gpus`, bounded to `0`–`2147483647`, plus
  `max_job_spend_hourly_usd` and `max_job_spend_daily_usd`) on
  `OrganizationPolicy`, editable live via `GET/PUT /v1/policies/current`
  (omitted fields are preserved; explicit `null` clears a cap). Reservations
  are checked and recorded atomically inside `reserve()` (`BEGIN IMMEDIATE` on
  SQLite, per-organization `pg_advisory_xact_lock` on PostgreSQL) after
  idempotent replay lookup, so replays never consume a second slot and
  concurrent submits cannot both pass a limit of 1. Active reservations are
  released idempotently on confirmed terminal transitions, pre-dispatch
  cancellation, and proven non-creation (`ErrorOutcome.FAILED`), while
  transient/ambiguous `ProviderMissing` observations retain reservations until
  terminal confirmation; reserved spend is reconciled to actual runtime ×
  hourly rate (clamped to `[0, reserved]`). Added `JobCapExceededError` mapped
  directly in `install_job_routes` and `common/http.py` to HTTP `429`
  (`job_concurrency_limit_exceeded`, `job_gpu_limit_exceeded`,
  `job_hourly_spend_limit_exceeded`, `job_daily_spend_limit_exceeded`) and
  fail-closed HTTP `422` (`job_shape_unpriced`) when a spend cap is enabled for
  an unpriced shape (including zero bundled placeholder rates for externally
  billed backends such as `kubernetes` and `ray`), optional
  `estimate_hourly_rate` on `HostedJobConfiguration` / `HostedJobService`, and
  SQLite/PostgreSQL migrations (SQLite control plane v19 / hosted_jobs v8;
  PostgreSQL control_plane v7 / hosted_jobs v7; pre-migration active rows leave
  `reserved_gpus` as `NULL` and conservatively count as `1` GPU until terminal).
- Added detached job support (`SandboxJobBackend`) on `daytona` and `modal`
  using a shared launcher/probe helper in `bespokelabs.sandbox._jobs`:
  - Extended `JobSpec` with optional `snapshot_id`, `files` (staged before
    launch with parent directory creation and path-traversal validation), and
    `keep_after_exit` (default `False`; terminates the sandbox on terminal
    poll when `False`, or leaves it alive for `job_read_file` when `True`).
  - Implemented `submit_job`, `job_status`, `job_logs`, `cancel_job`,
    `job_read_file`, and `list_jobs` on `DaytonaClient` and `ModalClient`,
    using POSIX `sh` launcher state under `/tmp/.bespokelabs-job` with atomic
    `exit_code` recording, double-checked `kill -0` probing, bounded
    `control()` calls, cleanup on staging/launch failure, `SandboxEnd` /
    `oom_suspected` propagation on `job_not_found`, idempotent `cancel_job`,
    and the `bespokelabs.job=true` label/tag for `list_jobs`.
  - Exposed `job_read_file` and `list_jobs` on `SandboxClient` and
    `AsyncSandboxClient`.
  - Enhanced `wait_job` (sync and async) with optional `poll_fast_secs`,
    `poll_max_secs`, and `stop: threading.Event` (raising
    `SandboxTimeoutError` with `context["stopped"] = True` when triggered), and
    jittered backoff for retryable rate-limit/capacity errors (HTTP 429/503)
    that does not count toward the 5-failure budget before the job is seen.
- Added portable label-value normalization and `name=` support for Daytona and
  Modal, plus label capability metadata:
  - Added `SandboxConfig.name` and keyword-only `name: str | None = None` on
    `Sandbox`, `SandboxClient.create`, `AsyncSandbox.create`, and
    `AsyncSandboxClient.create` (rejecting empty or whitespace-only strings
    with `SandboxConfigurationError`, before initializing the backend client on
    async callers, and raising `FeatureNotSupportedError` on Modal SDKs older
    than `1.1.1` whose `Sandbox.create` does not accept `name`).
  - Added deterministic normalization in `bespokelabs.sandbox._labels` for
    Daytona and Modal label values and sandbox names: already-valid short values
    are kept unchanged, while values that exceed provider length limits or
    contain disallowed characters are sanitized and suffixed with
    `-<8-hex-sha256>` of the raw value (encoded with `utf-8` / `surrogatepass`)
    so distinct inputs sharing a prefix never collide.
  - Updated `DaytonaClient.list_sandboxes` and `ModalClient.list_sandboxes` to
    apply the same label-value normalization to query filters so callers can
    look up sandboxes by their original raw values (`SandboxListing.labels`
    returns the provider-stored normalized values, as neither provider exposes
    a separate unbounded annotation map). `SandboxClient.list_sandboxes` and
    `AsyncSandboxClient.list_sandboxes` now accept empty string label values
    (`""`) while still rejecting empty selectors, empty keys, and `None` values.
  - Added `BackendCapabilities.max_labels` and
    `BackendCapabilities.label_value_pattern` (defaulting to `None`), populated
    for Modal (`max_labels=10`, `^[A-Za-z0-9._-]{0,63}$`), Daytona
    (`^([A-Za-z0-9]([A-Za-z0-9._-]{0,61}[A-Za-z0-9])?)?$`), and Kubernetes
    (`^([A-Za-z0-9]([A-Za-z0-9._-]{0,61}[A-Za-z0-9])?)?$`).
- Added single-use signed create approvals with limit enforcement and per-org
  modes (`"ignored"`, `"accepted"`, `"required"`) in
  `bespokelabs.sandbox.authority.approvals` (`CreateApproval`,
  `CreateApprovalLimits`, `ApprovalLimitError`, `parse_create_approval`,
  `enforce_approval_limits`, `merge_approval_labels`, `APPROVAL_BYPASS_SCOPE`,
  `CREATE_APPROVAL_MODES`, `APPROVAL_ERROR_CODES`). Supports passing approvals
  via `X-Create-Approval` or `Authorization: Bearer <jwt>` on
  `POST /v1/sandboxes` (including `snapshot_id` restores) and `POST /v1/jobs`,
  with `create_approval_mode` exposed on `GET/PUT /v1/policies/current`
  (omitted-field preserved, defaulting to `"ignored"`), explicit
  `approvals:bypass` break-glass auditing (`action="approval.bypass"`),
  `approval:<jti>` single-use idempotency replay/conflict enforcement, stamped
  non-overridable labels, `max_lifetime_secs` persistence across restarts,
  structured `403` error responses, and SQLite/PostgreSQL migrations adding
  `create_approval_mode` on `organization_policies`, `sandboxes_approval_idx` on
  `sandboxes` (reusing `owner_ref` and `approval_id`), and `owner_ref`,
  `approval_id`, and `labels_json` on `hosted_jobs` (SQLite v18 / hosted_jobs
  v7; PostgreSQL sandbox v5 / control_plane v6 / hosted_jobs v6).
- Added portable lifecycle/resource options, capability limits, and readiness
  waiting:
  - Added optional, validated `idle_timeout_secs`, `delete_on_stop`,
    `cpu_limit`, `memory_limit_mb`, and `gpu_exact` (default `True`) fields to
    `SandboxConfig` and creation methods (`Sandbox`, `SandboxClient.create`,
    `AsyncSandbox.create`, `AsyncSandboxClient.create`), plus
    `ready_timeout_secs` on creation (destroying the sandbox on readiness
    failure/timeout).
  - Mapped `idle_timeout_secs` → `auto_stop_interval` (rounded up to whole
    minutes, minimum `1`, overriding both the `240` min default and the `0` set
    by explicit `timeout_secs`) and `delete_on_stop` → `ephemeral` on Daytona,
    preserving `backend_options` precedence (including nonzero
    `auto_pause_interval` and explicit `auto_delete_interval`).
  - Mapped `idle_timeout_secs` → `idle_timeout`, `cpu`/`cpu_limit` →
    `(cpu, cpu_limit)`, `memory_mb`/`memory_limit_mb` →
    `(memory_mb, memory_limit_mb)`, and `workdir` on Modal (gating
    `idle_timeout` and `(request, limit)` tuples on the installed Modal SDK's
    `Sandbox.create` signature with `FeatureNotSupportedError`). When
    `cpu_limit > cpu`, defaulted `OMP_NUM_THREADS`, `OPENBLAS_NUM_THREADS`,
    `MKL_NUM_THREADS`, `NUMEXPR_NUM_THREADS`, and `VECLIB_MAXIMUM_THREADS` to
    `str(int(cpu_limit))` without overriding caller-supplied `env_vars`. Added
    Modal GPU syntax validation and `gpu_exact=True` pinning (`H100` → `H100!`,
    `H100:2` → `H100!:2`, `A100` → `A100-40GB`).
  - Added `BackendCapabilities.max_timeout_secs` (`86400` on Modal) and
    `BackendCapabilities.disk` (`False` on Modal; `True` on Daytona,
    Tensorlake, RunPod, Kubernetes, and Maritime). Modal now raises
    `SandboxConfigurationError` when `timeout_secs > 86400` or when `disk_mb`
    is explicitly set.
  - Added `ModalControl.wait_ready` and `AsyncModalControl.wait_ready` next to
    `is_scheduled`, probing `true` with bounded timeouts and backoff, and on
    timeout probing `is_scheduled` to raise `SandboxCapacityError` (retryable,
    with `context["requested_gpu"]` when supplied) if unscheduled or
    `SandboxCreationError(outcome=ErrorOutcome.UNKNOWN, retryable=True)`
    otherwise.
- Added per-resource signed-token scope enforcement and an exhaustive
  fail-closed route-to-action map in `bespokelabs.sandbox.authority.scopes`
  (`TOKEN_ACTIONS`, `ACTION_TO_API_KEY_SCOPE`, `ROUTE_ACTION_MAP`,
  `RouteAction`, `PerResourceScope`, `TokenScopeError`,
  `parse_per_resource_scope`, `authorize_per_resource_token`,
  `is_per_resource_token`, `api_key_scope_for`, `api_key_scopes_for`),
  rejecting wildcards (`*`, `?`), create/list/org-wide routes, and unmapped
  routes with structured `403` error codes while mapping allowed requests onto
  the existing API-key scope(s) (`read_resources` grants both `sandboxes:read`
  and `usage:read`). Added `POST /v1/sandboxes/{sandbox_id}/heartbeat` (and
  `ControlPlane.heartbeat_sandbox`) to refresh `last_activity_at` on a running
  sandbox without changing its version, and added cooperative mid-stream SSE
  expiry on `GET /v1/jobs/{job_id}/logs/stream` (`token_stream_grace_secs`,
  default `5.0`s, using `stop_event` on `HostedJobService.stream_logs`),
  emitting `event: token_expired` before closing without cancelling the
  underlying job.
- Added bounded Daytona control, Modal filesystem support, and provider end
  reasons:
  - Updated `SandboxResult.exit_code` to `int | None` (default `0`) and stopped
    coalescing `None` exit codes to `0` in `DaytonaSession.execute_command`,
    `DaytonaSession.execute_code`, `DaytonaControl.execute_command`, and
    `ModalControl.execute_command`.
  - Updated `SandboxTimeoutError` to inherit from both `SandboxError` and
    builtin `TimeoutError` (preserving the existing constructor signature).
  - Updated `AsyncModalControl.read_file` / `write_file` to prefer
    `sandbox.filesystem` (`read_bytes` / `write_bytes`) when available and fall
    back to chunked `sandbox.open` transfers on older SDKs, bounded end-to-end
    by `timeout`.
  - Added `DaytonaControl` and `AsyncDaytonaControl` via
    `SandboxClient("daytona").control()` and
    `AsyncSandboxClient("daytona").control()`, bounding each call with a daemon
    thread timeout (never blocking in `ThreadPoolExecutor.__exit__(wait=True)`)
    and supporting context-manager `close()` / `aclose()`.
  - Added frozen dataclass `SandboxEnd(status, exit_code, message, oom_suspected)`
    (exported from `bespokelabs.sandbox`) and `end(sandbox_id, *, timeout=5.0)`
    to `SandboxControl` / `AsyncSandboxControl` (implemented on Modal and
    Daytona), attaching `context["end"]` to `SandboxNotFoundError` when end
    details are available on an attached sandbox.
- Added additive `if_exists` (`"raise"` or `"return"`, default `"raise"`),
  `wait` (default `False`), `timeout_secs` (defaults to `1800.0` when
  `wait=True` and omitted or `None`), and `poll_interval_secs` (default `2.0`)
  options to `SandboxClient.create_snapshot()` and
  `AsyncSandboxClient.create_snapshot()` for get-or-create and wait-until-ready
  semantics across any backend implementing `create_snapshot` and
  `get_snapshot`.
- Added indexed, cursor-based monotonic usage change listings
  (`GET /v1/usage/sandboxes` and `GET /v1/usage/jobs`, scope `usage:read`,
  `limit` 1–500, opaque base64url JSON `{"seq", "id"}` cursor, rejecting
  per-resource tokens with `403`). Added `change_seq` (plus nullable `owner_ref`
  and `approval_id` on `sandboxes`) with SQLite schema v17 / hosted-jobs v6 and
  PostgreSQL migrations (`sandbox_schema_migrations` v4 /
  `hosted_jobs_schema_migrations` v5), composite `(organization_id, change_seq, id)`
  indexes, backfill of existing rows, and per-organization PostgreSQL advisory
  locking (`pg_advisory_xact_lock`) for commit-ordered visibility under
  concurrency.
- Made `Sandbox.destroy()` and `AsyncSandbox.destroy()` bounded, idempotent,
  and retrying (`timeout_secs: float | None = 30.0`, `retries: int = 3`),
  returning a new frozen `DestroyResult(gone, outcome)` dataclass (exported from
  `bespokelabs.sandbox`) and adding `ErrorOutcome.SUCCEEDED` (rejected on
  `SandboxError` construction). Confirmed `SandboxNotFoundError` responses and
  repeat calls return `gone=True`; hung providers (bounded via a single reused
  daemon worker per sandbox) and `SandboxTimeoutError` with
  `outcome=ErrorOutcome.UNKNOWN` return `DestroyResult(gone=False,
  outcome=ErrorOutcome.UNKNOWN)` without retrying; retryable `SandboxError`
  failures retry with exponential backoff and jitter within the remaining budget
  while non-retryable and exhausted failures continue to raise. `DaytonaSession.destroy()`
  now forwards `timeout` (`0` when `None`) to the SDK `delete()` method when
  accepted, and `ControlPlane` treats `DestroyResult(gone=False, ...)` as a
  failed termination.
- Added configurable `api_prefix` (default `"/v1"`) on `RemoteSandboxClient`
  and `RemoteJobClient` (`JobClient`), plus `extra_headers` (mapping or
  zero-argument callable with client-owned header protection) and `trust_env`
  (default `True`) on `RemoteSandboxClient` to support gateway deployments and
  proxies without hardcoded `/v1` route prefixes (`docs/CONTROL_PLANE_GUIDE.md`,
  `docs/CONTROL_PLANE_API.md`, `docs/REMOTE_JOBS.md`).
- Improved error classification and distinguished missing paths from missing
  sandboxes:
  - Added `ErrorCode.PATH_NOT_FOUND` (`"path_not_found"`) and
    `SandboxPathNotFoundError` (exported from `bespokelabs.sandbox` and
    `bespokelabs.sandbox.exceptions`), defaulting `context["resource"]` to
    `"path"` on `SandboxPathNotFoundError` and `"sandbox"` on
    `SandboxNotFoundError`.
  - Updated Modal (session and bounded fresh-client control classifiers),
    Daytona, E2B, and Docker file operations to raise
    `SandboxPathNotFoundError` for missing files/paths in a live sandbox while
    preserving `SandboxNotFoundError` when the sandbox itself is missing or
    terminated.
  - Added `SandboxError.provider_message` (bounded original provider exception
    text, also preserved in `str(err)`) and populated `context["provider_status"]`
    on Modal classified errors when available.
  - Updated Modal error classification to inspect exception types and
    structured status codes first, limiting message-text matching to a
    conservative fallback on the base `modal.exception.Error` and generic
    `RuntimeError` / `Exception` wrappers (avoiding false positives such as
    treating `"Permission denied for volume x"` as authentication failure or
    `"Config key foo not found"` as `SandboxNotFoundError`).
- Added optional offline signed-token (JWT) verification from configured trusted
  issuers in `bespokelabs.sandbox.authority.tokens` (`TrustedIssuerConfig`,
  `VerifiedTokenClaims`, `TokenVerificationError`, `TokenVerifier`,
  `looks_like_jwt`, `ALLOWED_TOKEN_ALGORITHMS`), supporting asymmetric
  algorithms only (`RS*`, `PS*`, `ES*`, `EdDSA`), static keys and cached JWKS
  with rate-limited unknown-`kid` refetch and stale-while-error fail-closed
  bounds, and lazy `PyJWT[crypto]>=2.8.0` loading (added to the `[server]`
  extra and `bespokelabs-sandbox-server` so the core SDK remains
  Pydantic-only). Wired `token_verifier` into `create_app(...)`,
  `create_postgres_app(...)`, and `create_job_app(...)` with empty default
  scopes (`frozenset()`), `request.state.token_claims` attachment, and
  structured `401` responses with stable error codes.
- Added directory transfer safety options to `upload_dir` (`exclude` glob
  filtering with directory pruning, `deterministic=True` byte-identical tar.gz
  output, and graceful skipping of files vanishing mid-walk) and `download_dir`
  (`allow_links=False` default rejecting symlinks/hardlinks, plus `max_entries`
  and `max_bytes` extraction limits with streaming byte checks), forwarded on
  both `Sandbox` and `AsyncSandbox`.
- Omitted `env_vars` from Tensorlake `session_state()` so serialized session
  handles do not persist secret values; `resume()` remains backward-compatible
  whether `env_vars` is absent or present in legacy payloads.
- Raised the `[tensorlake]` (and `[all]`) extra floor in `pyproject.toml` from
  `tensorlake>=0.1.0` to `tensorlake>=0.5.1`, the first release whose sandbox
  creation API accepts `disk_mb`.
- Added Daytona lifecycle defaults (`auto_stop_interval=240`,
  `auto_delete_interval=60`, `ttl_minutes=1440` when omitted or `None`),
  in-flight `refresh_activity()` keepalive heartbeat during blocking
  `execute_command` / `execute_code` calls (`keepalive_interval_secs` /
  `BESPOKELABS_SANDBOX_DAYTONA_KEEPALIVE_SECS`, default `300s`), and idle-gap
  distribution metrics (`bespokelabs.sandbox.idle_gap_seconds`,
  `bespokelabs.sandbox.max_idle_gap_seconds`, `set_metrics_sink()`, and
  optional dependency-free DogStatsD / JSON logging).
- Added `AGENTS.md`, `CHANGELOG.md`, and `.github/pull_request_template.md`
  establishing the repository rule that every feature or behavior change
  updates its Markdown docs in the same PR.
- Backfilled missing and stale documentation for `v0.7.0` features across
  `README.md`, `DEVELOPMENT.md`, `docs/SDK_REFERENCE.md`, `docs/BACKENDS.md`,
  `docs/CONTROL_PLANE_API.md`, `docs/CONTROL_PLANE_OPERATIONS.md`,
  `docs/HOSTED_JOBS.md`, and `docs/REMOTE_JOBS.md`.

## [0.7.0] - 2026-12-17

### Added

- **Kubernetes backend & control-plane integration:** Run interactive pods and
  detached `batch/v1` jobs on your own Kubernetes cluster via
  `bespokelabs-sandbox[kubernetes]` (`docs/INSTALLATION.md`,
  `docs/BACKENDS.md#kubernetes-pods-on-your-own-cluster`), plus
  `KubernetesHostedJobAdapter` for hosted jobs (`docs/HOSTED_JOBS.md`) and
  automatic lazy `build_provider_ops(...)` wiring in `bespokelabs-sandbox-api`
  honoring `KUBECONFIG`, `KUBERNETES_CONTEXT`, and `KUBERNETES_NAMESPACE`
  (`docs/CONTROL_PLANE_OPERATIONS.md`).
- **Unified SDK without direct provider SDK calls** (`docs/SDK_REFERENCE.md`):
  - Per-client `backend_config` and `close()` / `aclose()` on `SandboxClient`
    and `AsyncSandboxClient` (Daytona and Modal), plus `SandboxConflictError`.
  - Daytona client-level snapshot CRUD (`create_snapshot`, `get_snapshot`,
    `list_snapshots`, `delete_snapshot`).
  - Modal image lifecycle (`ImageBuildSpec`, `ImagePullSecret`, `ImageInfo`,
    `build_image`, `publish_image`, `list_images`, `image_name`, and
    `gcp_artifact_registry`).
  - Leak-free, bounded fresh-client `SandboxClient.control()` /
    `AsyncSandboxClient.control()`.
- **Docker-in-sandbox, portable labels, and 24-hour Daytona timeouts**
  (`docs/SDK_REFERENCE.md`, `docs/BACKENDS.md`, `docs/CONTROL_PLANE_API.md`):
  - `docker=True` parameter and `BackendCapabilities.docker` (Daytona Sysbox
    and Kubernetes; `requires_docker` in control-plane `placement`).
  - Portable `labels` forwarded to Daytona (`labels`), Kubernetes (`labels`),
    Modal (`tags`, max 10), and E2B (`metadata`), with reserved-key protection on
    control-plane creation (`allow_reserved=True` retained for legacy
    selectors).
  - Explicit `timeout_secs` on Daytona sets `ttl_minutes` and
    `auto_stop_interval=0` so long-running sandboxes (e.g. 24h / `86400s`) are
    not stopped early by Daytona's default 15-minute idle auto-stop.
- **Control plane & hosted jobs readiness**
  (`docs/CONTROL_PLANE_GUIDE.md`, `docs/CONTROL_PLANE_API.md`,
  `docs/CONTROL_PLANE_OPERATIONS.md`, `docs/PROVIDER_RECONCILIATION.md`,
  `docs/HOSTED_JOBS.md`, `docs/REMOTE_JOBS.md`):
  - Two-package split: lean `bespokelabs-sandbox` SDK and
    `bespokelabs-sandbox-server` (`packages/server`).
  - Unified naming aliases: `SandboxService` (`ControlPlane`), `JobService`
    (`HostedJobService`), and `JobClient` (`RemoteJobClient`), plus shared
    `bespokelabs.sandbox.authority` layer.
  - Service-side multi-cloud placement & failover router (`BackendRouter`),
    fail-closed `BESPOKE_ALLOWED_BACKENDS`, `/readyz`, and `destroy_on_close`.
  - Concrete lazy `provider_ops` adapters (Kubernetes, Modal, Daytona, E2B,
    Tensorlake), HMAC-SHA256 signed provenance, and orphan quarantine
    endpoints (`/v1/reconciliation/quarantine`).
  - HA `LeaseCoordinator` (`LocalLeaseCoordinator`, `SQLiteLeaseCoordinator`,
    `PostgresLeaseCoordinator`) with monotonic `fencing_token`.
  - Bounded lease-fenced reconciliation worker, `unexpected_exit` and
    `stale_observation` alerts, `GET /v1/lifecycle/overview`, and SSRF-safe
    IP-pinned TLS HMAC webhooks (`/v1/webhooks`).
  - Remote-job discovery (`GET /v1/jobs` with keyset cursor &
    `RemoteJobClient.list()`), version-pinned `binding_version` replay, SSE log
    streaming (`GET /v1/jobs/{id}/logs/stream` & `stream_logs()`), and
    server-side wait (`GET /v1/jobs/{id}/wait` & `wait()`).
