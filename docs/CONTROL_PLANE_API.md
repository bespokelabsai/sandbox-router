# Hosted control-plane API contract

Tenant resources returned by `/v1` are scoped to the authenticated product key.
Provider configuration and health from `GET /v1/providers` and
`POST /v1/providers/{backend}/health-check` are deployment-scoped metadata,
redacted and protected by provider scopes rather than tenant-specific provider
accounts. JSON errors use `{"detail": ...}`. Authentication failure is `401`,
missing scope or policy denial is `403`, missing tenant resource is `404`,
stale/idempotency conflict is `409`, and invalid input is `422`. Provider errors
expose only the stable, redacted fields `code`, `backend`, `op`, `retryable`,
`outcome`, and `context`. Unexpected errors return a fixed `500` message.

## Authentication and request safety

Non-browser clients send `Authorization: Bearer bsk_live_...`. Browser users
submit the product key once to `POST /v1/dashboard/session`; the response sets
an expiring `bespoke_dashboard_session` cookie with `HttpOnly`, `Secure`,
`SameSite=Strict`, and `Path=/`. The key and raw session/CSRF tokens are never
stored in the database. `GET /v1/session` returns capabilities and the stable
CSRF token for that session. Cookie-authenticated `POST`, `PUT`, `PATCH`, and
`DELETE` requests must send that value in `X-CSRF-Token`. Bearer requests do
not use CSRF.

`/dashboard/local` is available only when explicitly enabled. It uses a Bearer
key held in tab-local `sessionStorage` and is for loopback development only.
All responses include CSP, clickjacking, MIME-sniffing, referrer, permissions,
opener, and HSTS protections.

### Signed-token authentication (optional)

Hosts embedding `create_app(...)`, `create_postgres_app(...)`, or
`create_job_app(...)` may pass a `TokenVerifier` (from
`bespokelabs.sandbox.authority`) to verify asymmetrically signed Bearer JWTs
offline against configured trusted issuers. When `token_verifier` is omitted
(`None`), API-key and dashboard-session authentication are unchanged.

When `token_verifier` is configured and `Authorization: Bearer <token>` has a
three-segment base64url JWT shape (`looks_like_jwt`, excluding `bsk_live_` API
keys and `bss_` sessions):

- The token must carry `kid` and `alg` in its header, and `iss`, `aud`, `exp`,
  and `jti` in its payload (with optional `sub`, `iat`, `nbf`, and `kind` /
  `token_use`). Only asymmetric algorithms in `ALLOWED_TOKEN_ALGORITHMS`
  (`RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`,
  `ES512`, `EdDSA`) are accepted; symmetric algorithms and `none` are rejected.
- On success, `VerifiedTokenClaims` is attached to `request.state.token_claims`
  and the caller receives a `Principal` with `api_key_id="tok:<jti>"` and
  `scopes=frozenset()` (no wildcard `*` scope is granted; per-resource tokens
  are evaluated against `ROUTE_ACTION_MAP` and single-use create approvals
  authorize `POST /v1/sandboxes` and `POST /v1/jobs` as described below).
  `GET /v1/session` reports `"auth_mode": "signed_token"`. Audit entries record
  `api_key_id=null` along with `token_id`, `key_id`, and `issuer` in `details`.
- On failure, the server returns HTTP `401` with
  `WWW-Authenticate: Bearer error="invalid_token"` and
  `{"detail": {"code": "<error_code>", "message": "..."}}`. Raw token strings
  are never echoed in responses, exception messages, or logs.

Stable signed-token error codes:

| Code | Meaning |
|---|---|
| `token_malformed` | Token cannot be parsed as a three-segment JWT or lacks `alg` |
| `token_missing_kid` | Header omits `kid` |
| `token_unknown_issuer` | `iss` is missing or not in configured trusted issuers |
| `token_unknown_kid` | `kid` is not found in the issuer's static keys or JWKS |
| `token_algorithm_mismatch` | `alg` is not permitted for the issuer or mismatches the key |
| `token_invalid_signature` | Signature verification failed |
| `token_expired` | `exp` is past the allowed clock skew |
| `token_not_yet_valid` | `nbf` is ahead of the allowed clock skew |
| `token_invalid_audience` | `aud` does not match the issuer's configured audience |
| `token_invalid_issuer` | `iss` failed issuer validation |
| `token_missing_claim` | Required claim (`exp`, `iss`, `aud`, or `jti`) is missing or empty |
| `token_invalid_organization` | Configured organization claim is missing or not allowlisted |
| `token_jwks_unavailable` | JWKS fetch failed and no valid cached keyset remains within `jwks_max_age_secs` |

### Single-use signed create approvals

When `token_verifier` is configured, each organization controls create-approval
enforcement through `create_approval_mode` on `GET/PUT /v1/policies/current`
(default `"ignored"`; omitting `create_approval_mode` on `PUT` preserves the
stored value):

- `"ignored"` — default behavior; `X-Create-Approval` is ignored and Bearer
  approval tokens do not authorize creates.
- `"accepted"` — API keys continue to work normally; callers may also attach a
  signed create approval in `X-Create-Approval: <jwt>` (alongside an API key in
  `Authorization`) or directly in `Authorization: Bearer <jwt>` (without an API
  key; `creator_api_key_id` is stored as `null`).
- `"required"` — every `POST /v1/sandboxes` (including `snapshot_id` restores)
  and `POST /v1/jobs` must carry a valid create approval, except a credential
  with the explicit break-glass scope `approvals:bypass` (not matched by `*`),
  whose use is appended to the audit log with `action="approval.bypass"`.

Providing a create approval in both `Authorization` and `X-Create-Approval` is
rejected with `403` (`approval_invalid`).

A create approval token has `token_use: "create_approval"` (or `kind:
"create_approval"`, or an `approval` object claim with no conflicting
`token_use`/`kind`). Claims may be nested under `"approval"` or placed at the
top level:

- `jti` (required) — stored as `approval_id`; derives the effective idempotency
  key `approval:<jti>` (max 246 characters).
- `resource_kind` (required) — `"sandbox"` or `"job"`.
- `owner_ref` (optional) — opaque owner string (1–255 chars), persisted and
  returned on create and get responses.
- `labels` (optional) — string map validated with standard label rules
  (reserved keys forbidden), stamped onto the resource and provider metadata so
  caller labels cannot override them.
- `request_sha256` (optional) — lowercase 64-char hex SHA-256 of the raw HTTP
  request body, binding the approval to one exact payload.
- `limits` (optional) — unknown keys fail closed:
  - `allowed_backends` (`list[str]`)
  - `max_cpu` (`float > 0`)
  - `max_memory_mb` (`int >= 1`)
  - `max_gpu_count` (`int >= 0`)
  - `allowed_gpu_types` (`list[str]`)
  - `allowed_machine_types` (`list[str]`)
  - `allowed_image_prefixes` (`list[str]`)
  - `max_lifetime_secs` (`int >= 1`) — rejects explicitly larger `timeout_secs`;
    if `timeout_secs` is omitted, applies `max_lifetime_secs` so sandbox
    `expires_at` (and job `deadline`) persist across restarts.
  - `max_task_count` (`int >= 1`, for jobs)

Approval limits are evaluated in addition to organization policy (stricter
wins). Reusing the same `approval_id` with an identical request returns the
existing resource; reusing it with a different body or a conflicting
`Idempotency-Key` header returns `409`. Expired or unverified approval tokens
return `401`. Sandbox create and get responses include `owner_ref`,
`approval_id`, and the stamped `labels`.

`max_cpu` and `max_memory_mb` are compared with the size the backend
provisions. `phron` rounds a request up to the fixed sizes of the type that
`template` names, so a 1024 MiB
request counts as 2048 MiB. With `backend="auto"`, candidates whose size
exceeds the limits are skipped, for the first attempt and for failover.

Violations return HTTP `403` with
`{"detail": {"code": "<error_code>", "limit": "<limit_name>", "message": "..."}}`:

| Code | `limit` |
|---|---|
| `approval_required` | `create_approval` |
| `approval_invalid` | field or `limits` / `create_approval` |
| `approval_organization_mismatch` | `organization_id` |
| `approval_kind_mismatch` | `resource_kind` |
| `approval_body_hash_mismatch` | `request_sha256` |
| `approval_backend_not_allowed` | `allowed_backends` |
| `approval_cpu_exceeded` | `max_cpu` |
| `approval_memory_exceeded` | `max_memory_mb` |
| `approval_gpu_exceeded` | `max_gpu_count` |
| `approval_gpu_type_not_allowed` | `allowed_gpu_types` |
| `approval_machine_type_not_allowed` | `allowed_machine_types` |
| `approval_image_not_allowed` | `allowed_image_prefixes` |
| `approval_lifetime_exceeded` | `max_lifetime_secs` |
| `approval_task_count_exceeded` | `max_task_count` |

### Per-resource token scopes

A verified signed token is treated as a **per-resource token** when `kind`,
`token_use`, or `token_type` equals `"resource"`, or when any of `resource`,
`resources`, `actions`, or `resource_kind` is present in its payload:

- `resource` or `resources` (mutually exclusive): either a single non-empty
  resource identifier string or a non-empty list of at most `32` (`MAX_TOKEN_RESOURCES`)
  identifiers. Wildcards (`*`, `?`) are rejected.
- `actions`: a non-empty list of actions drawn from `TOKEN_ACTIONS`
  (`bespokelabs.sandbox.authority`). Wildcards (`*`, `?`) and unknown actions
  are rejected.
- `resource_kind` (optional): `"sandbox"` or `"job"`. When present, it must
  match the route's resource kind.

Per-resource tokens are evaluated **fail-closed** against `ROUTE_ACTION_MAP` in
both `create_app(...)` and `create_job_app(...)`. Any route absent from
`ROUTE_ACTION_MAP` is refused for signed-token callers, and any route whose
descriptor sets `action=None` (including create, list, bulk, session, and
organization-wide admin/usage routes) is refused for per-resource tokens.
When a per-resource token passes validation, route, action, resource-kind, and
resource-ID checks, it is granted only the mapped API-key scope(s) for that
request (a single scope for every action except `read_resources`, which maps to
both `sandboxes:read` and `usage:read` to match `SandboxService.resource_usage`)
so downstream service and organization checks remain authoritative.
API-key and dashboard-session authentication are unchanged.

Stable per-resource scope rejection codes (HTTP `403`,
`{"detail": {"code": "<error_code>", "message": "..."}}`):

| Code | Meaning |
|---|---|
| `token_invalid_scope` | Missing, empty, conflicting, oversized, or unrecognized scope claims |
| `token_wildcard_forbidden` | A resource identifier or action contains `*` or `?` |
| `token_route_not_allowed` | Route is unmapped or explicitly refused for per-resource tokens |
| `token_action_not_allowed` | Token does not grant the action required by the matched route |
| `token_resource_not_allowed` | Resource ID or `resource_kind` does not match the token's scope |

#### Action-to-API-key scope mapping

| Resource kind | Action | API-key scope |
|---|---|---|
| `sandbox` | `read_status` | `sandboxes:read` |
| `sandbox` | `read_resources` | `sandboxes:read`, `usage:read` |
| `sandbox` | `heartbeat` | `sandboxes:execute` |
| `sandbox` | `exec` | `sandboxes:execute` |
| `sandbox` | `read_files` | `sandboxes:execute` |
| `sandbox` | `write_files` | `sandboxes:execute` |
| `sandbox` | `snapshot` | `sandboxes:snapshot` |
| `sandbox` | `suspend` | `sandboxes:execute` |
| `sandbox` | `wake` | `sandboxes:execute` |
| `sandbox` | `network` | `sandboxes:network` |
| `sandbox` | `ports` | `sandboxes:network` |
| `sandbox` | `delete` | `sandboxes:terminate` |
| `job` | `read_status` | `jobs:read` |
| `job` | `read_logs` | `jobs:logs` |
| `job` | `stream_logs` | `jobs:logs` |
| `job` | `read_result` | `jobs:result` |
| `job` | `cancel` | `jobs:cancel` |

#### Route-to-action map

<!-- ROUTE_ACTION_MAP_START -->
| Method | Route | Action | Resource kind | Resource param | API-key scope |
|---|---|---|---|---|---|
| `POST` | `/v1/dashboard/session` | denied | — | — | — |
| `DELETE` | `/v1/dashboard/session` | denied | — | — | — |
| `GET` | `/v1/session` | denied | — | — | — |
| `POST` | `/v1/organizations` | denied | — | — | — |
| `GET` | `/v1/api-keys` | denied | — | — | — |
| `POST` | `/v1/api-keys` | denied | — | — | — |
| `POST` | `/v1/api-keys/{key_id}/rotate` | denied | — | — | — |
| `DELETE` | `/v1/api-keys/{key_id}` | denied | — | — | — |
| `GET` | `/v1/policies/current` | denied | — | — | — |
| `PUT` | `/v1/policies/current` | denied | — | — | — |
| `GET` | `/v1/policy-summary` | denied | — | — | — |
| `GET` | `/v1/providers` | denied | — | — | — |
| `POST` | `/v1/providers/{backend}/health-check` | denied | — | — | — |
| `GET` | `/v1/alerts/configuration` | denied | — | — | — |
| `PUT` | `/v1/alerts/configuration` | denied | — | — | — |
| `GET` | `/v1/alerts` | denied | — | — | — |
| `GET` | `/v1/lifecycle/overview` | denied | — | — | — |
| `POST` | `/v1/webhooks` | denied | — | — | — |
| `GET` | `/v1/webhooks` | denied | — | — | — |
| `DELETE` | `/v1/webhooks/{webhook_id}` | denied | — | — | — |
| `GET` | `/v1/audit` | denied | — | — | — |
| `GET` | `/v1/retention/current` | denied | — | — | — |
| `PUT` | `/v1/retention/current` | denied | — | — | — |
| `POST` | `/v1/retention/apply` | denied | — | — | — |
| `GET` | `/v1/exports/{kind}.csv` | denied | — | — | — |
| `GET` | `/v1/costs` | denied | — | — | — |
| `GET` | `/v1/usage/sandboxes` | denied | — | — | — |
| `GET` | `/v1/usage/jobs` | denied | — | — | — |
| `GET` | `/v1/reconciliation` | denied | — | — | — |
| `GET` | `/v1/reconciliation/quarantine` | denied | — | — | — |
| `POST` | `/v1/reconciliation/quarantine/{quarantine_id}/resolve` | denied | — | — | — |
| `POST` | `/v1/reconciliation/{backend}` | denied | — | — | — |
| `POST` | `/v1/images/build` | denied | — | — | — |
| `POST` | `/v1/sandboxes` | denied | — | — | — |
| `GET` | `/v1/sandboxes` | denied | — | — | — |
| `POST` | `/v1/sandboxes/terminate` | denied | — | — | — |
| `POST` | `/v1/sandboxes/bulk-terminate` | denied | — | — | — |
| `POST` | `/v1/sandboxes/{sandbox_id}/copy` | denied | — | — | — |
| `GET` | `/v1/snapshots` | denied | — | — | — |
| `DELETE` | `/v1/snapshots/{snapshot_id}` | denied | — | — | — |
| `POST` | `/v1/registry-credentials` | denied | — | — | — |
| `GET` | `/v1/registry-credentials` | denied | — | — | — |
| `DELETE` | `/v1/registry-credentials/{cred_id}` | denied | — | — | — |
| `POST` | `/v1/images/import` | denied | — | — | — |
| `POST` | `/v1/images/reconcile` | denied | — | — | — |
| `GET` | `/v1/images` | denied | — | — | — |
| `GET` | `/v1/images/{image_id}` | denied | — | — | — |
| `DELETE` | `/v1/images/{image_id}` | denied | — | — | — |
| `POST` | `/v1/images/{image_id}/prepare` | denied | — | — | — |
| `GET` | `/v1/images/{image_id}/artifacts` | denied | — | — | — |
| `GET` | `/v1/sandboxes/{sandbox_id}` | `read_status` | `sandbox` | `sandbox_id` | `sandboxes:read` |
| `GET` | `/v1/sandboxes/{sandbox_id}/detail` | `read_status` | `sandbox` | `sandbox_id` | `sandboxes:read` |
| `GET` | `/v1/sandboxes/{sandbox_id}/resources` | `read_resources` | `sandbox` | `sandbox_id` | `sandboxes:read`, `usage:read` |
| `PUT` | `/v1/sandboxes/{sandbox_id}/network` | `network` | `sandbox` | `sandbox_id` | `sandboxes:network` |
| `POST` | `/v1/sandboxes/{sandbox_id}/attach` | `exec` | `sandbox` | `sandbox_id` | `sandboxes:execute` |
| `POST` | `/v1/sandboxes/{sandbox_id}/heartbeat` | `heartbeat` | `sandbox` | `sandbox_id` | `sandboxes:execute` |
| `POST` | `/v1/sandboxes/{sandbox_id}/extend` | denied | — | — | — |
| `POST` | `/v1/sandboxes/{sandbox_id}/execute` | `exec` | `sandbox` | `sandbox_id` | `sandboxes:execute` |
| `GET` | `/v1/sandboxes/{sandbox_id}/executions/{exec_id}` | `exec` | `sandbox` | `sandbox_id` | `sandboxes:execute` |
| `POST` | `/v1/sandboxes/{sandbox_id}/executions/{exec_id}/cancel` | `exec` | `sandbox` | `sandbox_id` | `sandboxes:execute` |
| `GET` | `/v1/sandboxes/{sandbox_id}/files` | `read_files` | `sandbox` | `sandbox_id` | `sandboxes:execute` |
| `GET` | `/v1/sandboxes/{sandbox_id}/files/content` | `read_files` | `sandbox` | `sandbox_id` | `sandboxes:execute` |
| `PUT` | `/v1/sandboxes/{sandbox_id}/files/content` | `write_files` | `sandbox` | `sandbox_id` | `sandboxes:execute` |
| `POST` | `/v1/sandboxes/{sandbox_id}/files/export` | `read_files` | `sandbox` | `sandbox_id` | `sandboxes:execute` |
| `POST` | `/v1/sandboxes/{sandbox_id}/files/import` | `write_files` | `sandbox` | `sandbox_id` | `sandboxes:execute` |
| `POST` | `/v1/sandboxes/{sandbox_id}/files/import/{transfer_id}/apply` | `write_files` | `sandbox` | `sandbox_id` | `sandboxes:execute` |
| `POST` | `/v1/sandboxes/{sandbox_id}/snapshots` | `snapshot` | `sandbox` | `sandbox_id` | `sandboxes:snapshot` |
| `POST` | `/v1/sandboxes/{sandbox_id}/suspend` | `suspend` | `sandbox` | `sandbox_id` | `sandboxes:execute` |
| `POST` | `/v1/sandboxes/{sandbox_id}/wake` | `wake` | `sandbox` | `sandbox_id` | `sandboxes:execute` |
| `POST` | `/v1/sandboxes/{sandbox_id}/resume` | `wake` | `sandbox` | `sandbox_id` | `sandboxes:execute` |
| `POST` | `/v1/sandboxes/{sandbox_id}/ports` | `ports` | `sandbox` | `sandbox_id` | `sandboxes:network` |
| `POST` | `/v1/sandboxes/{sandbox_id}/agent` | `exec` | `sandbox` | `sandbox_id` | `sandboxes:execute` |
| `DELETE` | `/v1/sandboxes/{sandbox_id}` | `delete` | `sandbox` | `sandbox_id` | `sandboxes:terminate` |
| `POST` | `/v1/file-sets` | denied | — | — | — |
| `POST` | `/v1/file-sets/{file_set_id}/files` | denied | — | — | — |
| `POST` | `/v1/file-sets/{file_set_id}/seal` | denied | — | — | — |
| `GET` | `/v1/file-sets/{file_set_id}` | denied | — | — | — |
| `DELETE` | `/v1/file-sets/{file_set_id}` | denied | — | — | — |
| `POST` | `/v1/jobs` | denied | — | — | — |
| `GET` | `/v1/jobs` | denied | — | — | — |
| `GET` | `/v1/jobs/{job_id}` | `read_status` | `job` | `job_id` | `jobs:read` |
| `GET` | `/v1/jobs/{job_id}/wait` | `read_status` | `job` | `job_id` | `jobs:read` |
| `GET` | `/v1/jobs/{job_id}/result` | `read_result` | `job` | `job_id` | `jobs:result` |
| `GET` | `/v1/jobs/{job_id}/logs` | `read_logs` | `job` | `job_id` | `jobs:logs` |
| `GET` | `/v1/jobs/{job_id}/logs/stream` | `stream_logs` | `job` | `job_id` | `jobs:logs` |
| `POST` | `/v1/jobs/{job_id}/cancel` | `cancel` | `job` | `job_id` | `jobs:cancel` |
<!-- ROUTE_ACTION_MAP_END -->

#### Long-running streams and token expiry

On `GET /v1/jobs/{job_id}/logs/stream`, when authenticated via a signed token
with `exp`, the server stops the SSE stream cleanly at
`expires_at + token_stream_grace_secs` (configurable on `create_app(...)`,
`create_postgres_app(...)`, `create_job_app(...)`, and `install_job_routes(...)`;
default `5.0` seconds). Before closing, it emits a terminal SSE frame:

```text
event: token_expired
data: {"code": "token_expired", "message": "Token has expired; reconnect with a fresh token."}
```

Token expiry closes only the caller's stream; it **never** terminates or cancels
the running job or sandbox.

## Scopes

| Area | Read | Mutate |
|---|---|---|
| Sandboxes | `sandboxes:read` | `sandboxes:create`, `sandboxes:execute`, `sandboxes:terminate`, `sandboxes:network`, `sandboxes:snapshot` |
| Usage/cost | `usage:read` | — |
| Policy | `policies:read` | `policies:write` |
| Providers | `providers:read` | `providers:write`, `providers:reconcile` |
| Alerts | `alerts:read` | `alerts:write` |
| Audit | `audit:read` | — |
| CSV exports | `exports:read` | — |
| Retention | `retention:read` | `retention:write` |
| API keys | — | `keys:write` |
| Create approvals | — | `approvals:bypass` (explicit break-glass; not matched by `*`) |
| File sets | `files:read` | `files:write` |

`*` grants all scopes. Legacy `sandboxes:write` maps to create, execute,
terminate, and provider reconciliation only.
Changing a running sandbox's network policy requires `sandboxes:network` or
`*`; neither `sandboxes:execute` nor legacy `sandboxes:write` grants it.
The same holds for exposing a port (`sandboxes:network`) and for taking a
snapshot (`sandboxes:snapshot`).

## Endpoints

| Method and path | Scope | Contract |
|---|---|---|
| `GET /healthz` | public | Process liveness probe (`{"status": "ok"}`) |
| `GET /readyz` | public | Store readiness probe (`200 {"status": "ready"}` or `503 {"status": "unavailable"}`) |
| `POST /v1/dashboard/session` | valid product key | Create browser session; returns CSRF and expiry |
| `DELETE /v1/dashboard/session` | session | Revoke and delete cookie |
| `GET /v1/session` | authenticated | Identity role, scopes, capabilities, session CSRF |
| `POST /v1/organizations` | admin header | Bootstrap tenant and reveal initial key once |
| `GET /v1/api-keys` | `keys:write` | List tenant keys |
| `POST /v1/api-keys` | `keys:write` | Issue a tenant key and reveal its secret once |
| `DELETE /v1/api-keys/{key_id}` | `keys:write` | Revoke a tenant key by ID |
| `POST /v1/sandboxes` | `sandboxes:create` | Policy-atomic, idempotent provider creation |
| `GET /v1/sandboxes` | `sandboxes:read` | Tenant inventory; optional repeated `label=key:value` filter |
| `POST /v1/sandboxes/terminate` | `sandboxes:terminate` | Terminate every live sandbox matching a label selector |
| `GET /v1/sandboxes/{id}` | `sandboxes:read` | Lifecycle record |
| `GET /v1/sandboxes/{id}/detail` | `sandboxes:read` | Timeline, attempts, executions, cost, observations |
| `PUT /v1/sandboxes/{id}/network` | `sandboxes:network` | Replace egress policy; returns updated lifecycle record |
| `POST /v1/sandboxes/{id}/heartbeat` | `sandboxes:execute` | Refresh `last_activity_at` on a running sandbox without changing its version or `expires_at` |
| `POST /v1/sandboxes/{id}/extend` | `sandboxes:execute` (or single-use `extend_approval` JWT) | Extend a running or suspended sandbox's billable `expires_at` by `extend_secs` (1–2592000). Plain per-resource JWTs are denied (`403`); when `create_approval_mode` is `"required"`, callers must supply a signed single-use `token_use="extend_approval"` JWT via `Authorization: Bearer` or `X-Extend-Approval` (unless holding `approvals:bypass`). Replaying a consumed `jti` returns `409`. |
| `POST /v1/sandboxes/{id}/execute` | `sandboxes:execute` | Exactly one code or command request |
| `GET /v1/sandboxes/{id}/files?path=` | `sandboxes:execute` | List a directory (default `/`) |
| `GET /v1/sandboxes/{id}/files/content?path=` | `sandboxes:execute` | Read one file as raw bytes |
| `PUT /v1/sandboxes/{id}/files/content?path=` | `sandboxes:execute` | Write the raw request body to one file |
| `POST /v1/sandboxes/{id}/files/export` | `sandboxes:execute` | Export a sandbox file or directory (as `.tar.gz`) to managed object storage via signed URL |
| `POST /v1/sandboxes/{id}/files/import` | `sandboxes:execute` | Issue a create-only signed upload URL and `transfer_id` for importing a file or archive |
| `POST /v1/sandboxes/{id}/files/import/{transfer_id}/apply` | `sandboxes:execute` | Download, verify SHA-256, and place (or extract) an uploaded import object in the sandbox |
| `POST /v1/file-sets` | `files:write` | Create an open staged file set with a retention TTL (default `86400`s) |
| `POST /v1/file-sets/{file_set_id}/files` | `files:write` | Register a file in an open file set and return a create-only signed upload URL |
| `POST /v1/file-sets/{file_set_id}/seal` | `files:write` | Verify all registered objects exist (size and SHA-256), compute `content_digest`, and mark immutable |
| `GET /v1/file-sets/{file_set_id}` | `files:read` | Inspect metadata and registered files for an org-owned file set |
| `DELETE /v1/file-sets/{file_set_id}` | `files:write` | Delete an org-owned file set and its objects |
| `POST /v1/sandboxes/{id}/snapshots` | `sandboxes:snapshot` | Save the sandbox's state; optional `kind` (`filesystem`\|`memory`) or `memory` bool |
| `GET /v1/snapshots` | `sandboxes:read` | Snapshots the organization took through this API |
| `DELETE /v1/snapshots/{snapshot_id}` | `sandboxes:snapshot` | Delete an organization-owned snapshot (optional `backend` query param) |
| `POST /v1/sandboxes/{id}/suspend` | `sandboxes:execute` | Pause the sandbox (`status: "suspended"`); returns the lifecycle record |
| `POST /v1/sandboxes/{id}/wake` | `sandboxes:execute` | Start a suspended sandbox again (`status: "running"`) |
| `POST /v1/sandboxes/{id}/resume` | `sandboxes:execute` | Resume a suspended sandbox (alias of `wake`) |
| `POST /v1/sandboxes/{id}/ports` | `sandboxes:network` | Expose a port; returns its URL and request headers |
| `DELETE /v1/sandboxes/{id}` | `sandboxes:terminate` | Idempotent termination; optional revision `If-Match` |
| `GET /v1/usage/sandboxes` | `usage:read` | Cursor-paginated sandbox changes ordered by `(change_seq ASC, id ASC)` |
| `GET /v1/usage/jobs` | `usage:read` | Cursor-paginated hosted-job changes ordered by `(change_seq ASC, id ASC)` (when hosted jobs are enabled) |
| `GET /v1/costs` | `usage:read` | Authoritative sandbox/job cost aggregation (`total_cost_usd`, `finalized_cost_usd`, `estimated_running_cost_usd`, `unpriced_count`, `unpriced_jobs`, `unpriced_shapes_truncated`, paginated `items`) with filters (`owner`, `pipeline`, `run_id`, `workload_id`, `project`, `stage`, `backend`, `kind`, `status`, `active_only`, `since`, `until`, `updated_after`, `finalized_after`, `include_items`, `limit`, `cursor`). Pass `group_by=sandbox|backend|day` (with optional `start`/`end`) for grouped ledger summaries. |
| `GET/PUT /v1/policies/current` | policy scope | Tenant guardrails (including optional `max_concurrent_jobs`, `max_concurrent_job_gpus`, `max_job_spend_hourly_usd`, `max_job_spend_daily_usd`; omitted fields are preserved on `PUT`, explicit `null` clears them) |
| `GET /v1/policy-summary` | policy + usage read | Limits, utilization, denials |
| `GET /v1/providers` | `providers:read` | Redacted configuration/health |
| `POST /v1/providers/{backend}/health-check` | `providers:write` | Run configured checker |
| `GET /v1/reconciliation` | `sandboxes:read` | Reconciliation summary |
| `GET /v1/reconciliation/quarantine` | `providers:reconcile` | List quarantined provider resources (`status`, `backend`, `limit`, `offset`) |
| `POST /v1/reconciliation/quarantine/{quarantine_id}/resolve` | `providers:reconcile` | Resolve quarantined resource (`terminate` or `dismiss`) with operator evidence |
| `POST /v1/reconciliation/{backend}` | `providers:reconcile` | Apply provider observations |
| `GET/PUT /v1/alerts/configuration` | alert scope | Thresholds and feature toggles |
| `GET /v1/alerts` | `alerts:read` | Cursor-paginated durable events |
| `GET /v1/lifecycle/overview` | `sandboxes:read` | Cursor-paginated sandboxes with lifecycle anomalies |
| `POST /v1/webhooks` | `alerts:write` | Register a tenant-scoped webhook subscription (returns `signing_secret` once) |
| `GET /v1/webhooks` | `alerts:read` | List active tenant webhook subscriptions |
| `DELETE /v1/webhooks/{webhook_id}` | `alerts:write` | Delete a tenant webhook subscription |
| `GET /v1/audit` | `audit:read` | Cursor-paginated append-only history |
| `GET/PUT /v1/retention/current` | retention scope | Operational, audit, and optional `snapshot_retention_days` (1–3650; omitted preserves existing value, explicit `null` clears) |
| `POST /v1/retention/apply` | `retention:write` | Apply tenant purge and return counts |
| `GET /v1/exports/{kind}.csv` | `exports:read` | `usage`, `costs`, or `ledger` page |

Creation and execution accept `Idempotency-Key`. Reusing a creation key with an
identical request returns the same logical sandbox; changing the request returns
`409`. Termination accepts a positive version in `If-Match` and rejects a stale
revision with `409`, while an already completed termination remains idempotent.

## Health and readiness probes

`GET /healthz` returns `200 {"status": "ok"}` whenever the HTTP server is
accepting requests. `GET /readyz` runs a bounded database readiness check
(`store.ping` by default), coalescing concurrent probes into a single in-flight
check so an unresponsive database cannot exhaust worker threads. It returns
`200 {"status": "ready"}` when the check succeeds within the deadline and
`503 {"status": "unavailable"}` on failure or timeout.

## Multi-cloud placement and failover

`POST /v1/sandboxes` accepts either an explicit `backend` name or
`"backend": "auto"` (or omitted `backend`) together with an optional
`placement` object:

```json
{
  "backend": "auto",
  "cpu": 2,
  "memory_mb": 4096,
  "gpu": "T4",
  "placement": {
    "strategy": "balanced",
    "preferred_backends": ["modal", "tensorlake"],
    "excluded_backends": ["local"],
    "requires_expose_port": true
  }
}
```

Supported `placement` fields:

- `strategy`: `"balanced"` (default), `"cost"`, or `"preference"`.
- `preferred_backends`: ordered list of preferred backends.
- `excluded_backends`: backends to exclude from this request.
- `gpu_class`, `gpu_count`: GPU requirements (also inferred from top-level `gpu`).
- `network_mode`, `network_domains`, `network_cidrs`: egress requirements (also
  inferred from top-level `network` or `allow_internet`).
- Capability requirements: `requires_dockerfile`, `requires_expose_port`,
  `requires_suspend_wake`, `requires_snapshots`, `requires_commands`,
  `requires_docker` (also inferred from top-level `docker`).

A backend that has no size for the requested CPU and memory is rejected as
`shape_unsupported`. A request with `image` rejects `phron`, which takes
templates only, as `missing_capability:image`.

`BackendRouter` (`sandboxes/router.py`) intersects the server's
`BESPOKE_ALLOWED_BACKENDS` with the organization's policy allowlist, filters out
unhealthy/unconfigured backends and capability mismatches, and ranks eligible
candidates. If no backend satisfies the request, `POST /v1/sandboxes` returns
`422` with `NoEligibleBackendError`'s structured rejection reasons in `detail`.
Creating from a `snapshot_id` requires an explicit `backend` and is rejected
with `backend="auto"`.

During provisioning, the service attempts the selected backend and fails over to
ordered fallbacks **only** when a failure is proven non-mutating
(`outcome="failed"`) and retryable across providers (such as
`SandboxRateLimitError`, `SandboxCapacityError`, `SandboxQuotaError`, or
transient `429`/`502`/`503`/`504` transport errors). Ambiguous errors with
`outcome="unknown"` never trigger automatic failover.

### Multi-account placement and capacity errors

Operators can register multiple named `AccountCandidate` entries per backend
type on `SandboxService` (e.g. `modal-prod-1`, `modal-prod-2`), each with its own
`credentials`, optional `max_concurrent_sandboxes`, optional `priority`, and
optional `remaining_capacity` hook, alongside an optional service-wide
`max_total_concurrent_sandboxes` cap and per-organization
`org_allowed_accounts` filters (callers never need to name an account). When an
account is placed, the response includes `"account"` (omitted when no named
account is used). Active counts are read from durable storage (`sandbox_accounts`
joined with active `sandboxes` rows) so they survive restarts.

Capacity and concurrency rejections return distinct machine-readable responses:

| Status | `detail.code` | `retryable` | When returned |
| --- | --- | --- | --- |
| `429` | `org_concurrency_limit_exceeded` | `true` | The caller's organization reached its `max_concurrent_sandboxes` policy limit (takes precedence over `503`). |
| `503` | `no_backend_capacity` | `true` | The service-wide `max_total_concurrent_sandboxes` cap is reached, or all eligible accounts/backends are at capacity or unhealthy (`NoBackendCapacityError`). |
| `422` | `no_eligible_backend` | `false` | No allowed backend satisfies static capability, GPU, network, or allowlist requirements. |

## Sandbox identity, intent, and orphan quarantine

Each persisted `SandboxRecord` returned by the sandboxes API records both
desired intent and provider-side identity:

- `provider_resource_id`: provider handle or name for the sandbox.
- `provider_uid`: immutable provider-assigned UID (for example a Kubernetes Pod
  UID) used to fence against resource-name reuse.
- `desired_state`: intended lifecycle state (default `"running"`).
- `observed_state`: most recent normalized state observed from the provider.
- `incarnation_id`: unique identifier stamped into signed provenance metadata
  for each creation attempt.
- `resource_hold`: whether a failed termination or ambiguous allocation is still
  holding capacity and billing until confirmed closure.

During reconciliation, unrecognized provider resources are classified using
HMAC-SHA256 signed provenance (`bespokelabs.sandbox/sandbox-id`,
`bespokelabs.sandbox/incarnation-id`, `bespokelabs.sandbox/provenance`).
Resources with missing, incomplete, or invalid provenance—or classified as
`ambiguous`—are quarantined instead of auto-deleted:

- `GET /v1/reconciliation/quarantine` (scope `providers:reconcile`) lists
  tenant-scoped quarantined resources with optional `status`
  (`quarantined`, `terminating`, `resolved_terminated`, `resolved_dismissed`),
  `backend`, `limit` (1–500, default 100), and `offset` (default 0).
- `POST /v1/reconciliation/quarantine/{quarantine_id}/resolve` (scope
  `providers:reconcile`) resolves an entry with
  `{"action": "terminate" | "dismiss", "evidence": "<operator note>"}` (1–2000
  characters). `"terminate"` claims the entry, invokes the configured provider
  terminator, transitions to `resolved_terminated`, and writes a
  `reconciliation.quarantine.terminate` audit event; `"dismiss"` marks it
  `resolved_dismissed` without calling the provider and writes a
  `reconciliation.quarantine.dismiss` audit event.

## Labels

`POST /v1/sandboxes` accepts optional `labels`, an object of string keys and
values the caller chooses to find its sandboxes again:

```json
{"backend": "daytona", "labels": {"team": "search", "run": "2026-01-14"}}
```

A sandbox carries at most 64 labels. A key is 1 to 63 letters, digits, `_`,
`.`, `/` or `-`, and starts and ends with a letter or digit. A value is at most
255 letters, digits, spaces or any of `_.:/@=+-`, and may be empty. Anything
else returns `422` and creates nothing. Reserved system keys
(`bespokelabs.sandbox/*`, `bespokelabs.ai/organization-id`, and
`organization_id`, matched case-insensitively) are rejected on creation with
`422`. Validated labels are stored with the sandbox record, returned as `labels`
by every sandbox response (`{}` when none were given), and forwarded to
provider-native metadata on label-supporting backends (`daytona` and
`kubernetes` `labels`, `modal` `tags`, `e2b` and `phron` `metadata`; no-op on
backends without portable label maps such as `tensorlake` or `local`). System ownership
and provenance tags always take precedence over caller labels. Note that Modal
enforces a hard limit of 10 tags per sandbox **including** system ownership and
provenance tags (up to 4 slots when provenance signing is configured), so a
request with more remaining caller labels can fail before provider creation even
though it is under the 64-label control-plane limit. Labels are part
of the idempotent creation request and cannot be changed after creation.

Read and terminate label selectors (`GET /v1/sandboxes` and
`POST /v1/sandboxes/terminate`) still allow reserved keys so operators can match
legacy records.

`GET /v1/sandboxes` accepts a repeatable `label=key:value` query parameter and
returns only sandboxes that carry every given label, in any lifecycle state.
The first `:` separates key from value. A filter without `:`, or two different
values for one key, returns `422`.

`POST /v1/sandboxes/terminate` terminates every sandbox of the caller's
organization that carries all labels of a non-empty selector and is not already
terminated:

```json
{"labels": {"run": "2026-01-14"}}
```

The response always has status `200` and reports each matched sandbox:

```json
{"items": [
  {"id": "sbx_1", "outcome": "terminated", "status": "destroyed"},
  {"id": "sbx_2", "outcome": "failed", "status": "failed",
   "error": {"code": "connection", "op": "destroy", "...": "..."}}
]}
```

`outcome` is `terminated`; `conflict` when the single delete would return `409`
(for example a termination already in progress), with the sandbox left as it
was; or `failed` when the provider call failed, with the same structured
`error` and the same recorded uncertain termination as
`DELETE /v1/sandboxes/{id}`. Each sandbox is terminated through that same path,
one at a time, and one failure does not stop the others. Sandboxes that are
already terminated are not matched, so repeating the call is safe and returns
only the sandboxes that still needed work; a `failed` one is tried again. An
empty or missing selector returns `422`. The call writes one
`sandbox.terminate_by_labels` audit record and one `sandbox.terminate` record
per matched sandbox. It does not accept `If-Match`.

## Idle timeout

`POST /v1/sandboxes` accepts an optional `idle_timeout_secs` (integer, at least
`60`). The supervisor destroys the sandbox once it has gone that long without
being used through this API, and records `termination_reason` as
`idle_timeout`. When the field is omitted the server's default applies, which
is off unless the operator configured one. A request cannot switch a
server-configured default off, only replace it with another duration.

```json
{"backend": "daytona", "idle_timeout_secs": 1800}
```

Use is creation, attach, a network-policy update, and every execute or agent
request for its whole duration, so a long-running command is never treated as
idle. Reads do not count. Sandbox responses include `last_activity_at`, the
time of the most recent recorded use, and `idle_timeout_secs`, the per-sandbox
value (`null` when the server default applies). Recording activity does not
change `version`. This is independent of `timeout_secs`, which sets a hard
deadline regardless of use. See
[Idle sandbox reaping](CONTROL_PLANE_OPERATIONS.md#idle-sandbox-reaping).

The execute request accepts only `code`, `language`, `command`, and `args`;
unknown fields receive HTTP 422. Host callbacks (`external_functions` or
`external_lookup`) are supported only through the local Monty SDK, never through
HTTP. `RemoteSandbox.execute_code(..., external_functions=...)` rejects the
argument before sending a request.

## Files, snapshots, suspend and ports

These routes run the matching SDK session operation on a running sandbox of
the caller's organization. Every one of them, reads included, counts as
[use of the sandbox](#idle-timeout) for its whole duration, records its
runtime as a usage event exactly as an execution does, and writes an audit
record (`sandbox.list_files`, `sandbox.read_file`, `sandbox.write_file`,
`sandbox.snapshot`, `sandbox.suspend`, `sandbox.wake`, `sandbox.expose_port`).
Audit records hold the route, never a file path or file content. A sandbox that
is not running returns `409`; one whose runtime this server no longer holds
behaves as it does for execute. None of these routes accepts an
`Idempotency-Key`, and none is retried by the client.

A backend that lacks an operation returns `422` with
`detail.code="feature_not_supported"` and the operation in `detail.op`. Other
provider failures, including a file that does not exist, keep the structured
provider error (`502`, or `504` for a timeout); on backends that distinguish
missing paths from missing sandboxes (such as Modal, Daytona, E2B, and Docker),
a missing file or directory reports `detail.code="path_not_found"` with message
`"Requested path was not found in the sandbox."` (distinct from
`detail.code="not_found"` for a missing sandbox or snapshot). Provider messages
and paths are not echoed.

### Large file transfers by signed URL

When an `ObjectStore` (`InMemoryObjectStore`, `GCSObjectStore`, or a custom
implementation of `bespokelabs.sandbox.common.object_store.ObjectStore`) is
configured on `SandboxService` or `create_app`, callers can move large files or
directories without buffering them through the control-plane process:

- `POST /v1/sandboxes/{sandbox_id}/files/export` accepts `{path, archive=false,
  max_bytes=null, expires_in_secs=900}`. Directories (or any path when
  `archive=true`) are packed as `.tar.gz` before upload. The sandbox runs a
  bounded command to compute the SHA-256 digest and PUT the payload to a
  create-only signed URL under `orgs/{organization_id}/sandboxes/{sandbox_id}/exports/`.
  Returns `{transfer_id, path, is_archive, size_bytes, sha256, download_url,
  expires_in_secs}`.
- `POST /v1/sandboxes/{sandbox_id}/files/import` accepts `{path, size_bytes,
  sha256, is_archive=false, content_type="application/octet-stream",
  expires_in_secs=900}` and returns `{transfer_id, upload_url, upload_method,
  upload_headers, expires_at}`.
- `POST /v1/sandboxes/{sandbox_id}/files/import/{transfer_id}/apply` verifies
  the object in storage, downloads it inside the sandbox via a short-lived
  signed GET URL, checks size and SHA-256, and writes it to `path` (or safely
  extracts `.tar.gz` when `is_archive=true`, rejecting path traversal and
  escaping links).

Requests are refused at admission with HTTP `422` when no `ObjectStore` is
configured, when the backend lacks `BackendCapabilities.signed_url_transfer`,
when the sandbox disables outbound network (`allow_internet=false` or
`network.mode="none"`), or when `network.mode="allowlist"` does not permit the
object-store host (fail-closed when the host cannot be determined). Transfer
commands require `python3` inside the sandbox image and return HTTP `422` if
`python3` is missing. Import routes require a durable transfer store (auto-wired
on SQLite via `FileSetService`, or supplied explicitly via `file_set_service` /
`transfer_store` on PostgreSQL); without one they return HTTP `501`
(`feature_not_supported`) rather than falling back to process-local memory.
Single-file imports targeting an existing directory, expired transfers, missing
uploads, files modified during export, or sandboxes terminated mid-transfer
return `409` (or `404` when deleted or owned by another organization).

**Files.** `path` is a required query parameter of 1 to 4096 characters
(optional for a listing, where it defaults to `/`); relative paths resolve as
they do in the SDK. A listing returns
`{"items": [{"path": string, "is_dir": bool, "size": int|null}]}`. A read
returns the file's bytes as `application/octet-stream`. A write takes the
request body as the file's exact bytes, whatever its `Content-Type`, replaces
the file, and returns `{"path": string, "size": int}`. Nothing is decoded or
re-encoded, so binary content is safe in both directions.

One request carries at most 16 MiB (16,777,216 bytes) of file content. The
service buffers a file whole, so this bounds its memory per request; there is
no other body limit on the sandboxes API to align with. A larger write is
refused with `413` before any byte reaches the sandbox, whether or not
`Content-Length` was sent, and a larger read returns `413` instead of a
truncated file. Before a read the service lists the file's directory and
refuses without fetching when the backend reports a size above the limit. On
a backend that lists no size, or when a file grows between the listing and the
read, the file is fetched first and then refused, so the limit is not a hard
bound on the service's memory. Move larger data in
pieces, or have the sandbox fetch or push it itself.

**Snapshots.** The optional body is `{"kind": "filesystem"}` or
`{"kind": "memory"}` (or shorthand `{"memory": true|false}`); without it the
backend takes its one kind or its default. Requests for a snapshot capability a
backend does not support (`filesystem_snapshot` or `memory_snapshot`) are
rejected at admission with HTTP `501` and
`detail.code = "capability_not_supported"` (never part-way through, and never
substituted with a different snapshot kind). The `201` response is the SDK's
`SnapshotInfo`: `snapshot_id`, `backend`, `created_at`, `kind`, `state` and
provider `details` (values under secret-looking keys are redacted). Create a
sandbox from it by passing `snapshot_id` (and optional `memory_snapshot: true`
for memory snapshots) to `POST /v1/sandboxes` on the same backend; restoring a
memory snapshot on a backend lacking `memory_snapshot` also returns HTTP `501`
(`capability_not_supported`) at admission.

The service records each snapshot taken through this route with its
organization, backend, source sandbox, kind and time, and
`GET /v1/snapshots` returns the caller's own, newest first, as
`{"items": [{"snapshot_id", "backend", "sandbox_id", "kind", "created_at"}]}`.
`DELETE /v1/snapshots/{snapshot_id}` (scope `sandboxes:snapshot`, optional
`backend` query parameter) deletes an organization-owned snapshot (calling the
configured provider snapshot deleter or attached runtime deleter when present)
and removes its ownership record; another organization's snapshot or an unknown
ID returns `404` (`"snapshot not found"`). `POST /v1/sandboxes` accepts a
`snapshot_id` only when the caller's organization owns that snapshot on that
backend. Another organization's snapshot, an ID the service never recorded, and
a snapshot of a different backend all return `404` with `"snapshot not found"`,
so the response does not reveal which IDs exist, and no sandbox is recorded or
created. Ownership never moves: if a provider returns a snapshot ID already
recorded for another organization, the snapshot request fails with `409`. If the
provider made the snapshot but the service could not record it, the request
fails with `502` and the snapshot ID in `detail.context.provider_resource_id`.
Where the backend can delete snapshots (Tensorlake), the service deletes the
unowned snapshot first and reports `detail.context.cleanup_status="deleted"`
with `detail.outcome="failed"`: nothing is left behind and the request can be
repeated. The service deletes only after confirming that no organization owns
the snapshot; if the failed write turns out to have been stored, the request
succeeds normally. Otherwise, or if the deletion fails, `cleanup_status` and
`outcome` are `"unknown"`: the snapshot may or may not still exist. An operator
should check the provider first, then record it for the organization or delete
it. Records are kept after the source sandbox is terminated until explicitly
deleted or reaped by `StorageReaper` (see [RESOURCE_REAPER.md](RESOURCE_REAPER.md)).

Snapshot IDs that predate this record, or were made outside the service, are
refused by default. An operator can either record one for a single
organization, or accept all unrecorded IDs for every organization; see
[Snapshot ownership](CONTROL_PLANE_OPERATIONS.md#snapshot-ownership).

**Suspend and resume (`wake`).** Both `POST /v1/sandboxes/{id}/suspend` and
`POST /v1/sandboxes/{id}/resume` (or `/wake`) check
`BackendCapabilities.suspend_resume` at admission and return HTTP `501`
(`capability_not_supported`) on backends that do not support it. `phron` is one
of them: its SDK adapter can pause, but the control plane has no way to reach a
paused Phron sandbox again after a restart. On success:

- `suspend` transitions a `running` sandbox to `status = "suspended"`, records
  `suspended_at`, and sets `desired_state = "suspended"`. Listings
  (`GET /v1/sandboxes`) and single-sandbox reads expose `status: "suspended"`,
  `suspended_at`, and cumulative `suspended_secs`.
- `resume` / `wake` transitions a `suspended` sandbox back to
  `status = "running"`, adds the elapsed pause duration to `suspended_secs`,
  clears `suspended_at`, and refreshes `last_activity_at` so resumption does not
  immediately trigger idle reaping.
- **Idle timeout & reconciliation rule:** A `suspended` sandbox is **never**
  counted as idle and is **never** reaped as dead or missing by reconciliation
  while suspended.
- **Hard lifetime cap rule:** A `suspended` sandbox **is** still reaped when its
  hard lifetime cap (`expires_at` / `timeout_secs` / `max_sandbox_lifetime_secs`)
  is reached; final elapsed pause time is flushed into `suspended_secs` when
  claimed for expiry or terminated.
- **Usage & storage cost accounting during suspension:** Usage listings
  (`GET /v1/usage/sandboxes`) report cumulative `suspended_secs` (including the
  in-progress pause while `status = "suspended"`) and exclude suspended duration
  from fallback wall-clock `running_secs`. Providers may continue to bill
  persistent disk/memory snapshot storage while a sandbox is suspended; storage
  charges are accounted separately from active compute seconds.

**Ports.** The body is `{"port": 1-65535}`, a JSON integer. The response is
`{"port": int, "url": string, "headers": {...}}` with `Cache-Control: no-store`.
Send `headers` with every request to `url` and treat them, and the URL, as
secrets: where the provider authenticates the URL they carry an access token
for that sandbox. The service returns only credentials scoped to the caller's
own sandbox. A backend that authenticates exposed ports with the deployment's
provider API key (Tensorlake) is refused with `feature_not_supported` before
the provider is called, and so is any response whose headers include
`Authorization`, `Proxy-Authorization`, `Cookie` or `X-API-Key`. The URL is
whatever the provider reports: on Docker it addresses the server's own host,
and on Kubernetes the pod IP inside the cluster network. Docker and Modal still
need the port opened at creation, which the hosted API cannot request.

## Network policies

`POST /v1/sandboxes` accepts a `network` object using the SDK's `NetworkPolicy`
fields:

```json
{
  "backend": "daytona",
  "network": {
    "mode": "allowlist",
    "domains": ["api.example.com"],
    "cidrs": []
  }
}
```

`mode` is `public` (the default), `none`, or `allowlist`. `domains` and `cidrs`
are arrays of strings, defaulting to empty. An allowlist needs at least one
entry; the other modes cannot include entries. CIDRs must be valid IP networks.
Unknown policy fields are rejected. Supplying both a non-null `network` and
non-null `allow_internet` returns `422`, even when their intent agrees. Omitting
`network` preserves the existing legacy behavior.

To replace a running sandbox's policy, send the policy itself as the body of
`PUT /v1/sandboxes/{id}/network`, for example `{"mode":"none"}`. This replaces
the entire policy, including previous allowlist entries; it is not a patch.
The response is the sandbox record with `config.network` set to the last
successfully applied policy and an incremented `version`. An old
`config.allow_internet` field is removed after a successful replacement.
Creation idempotency still compares the original creation request: replaying
it returns the existing record and does not restore the original policy.

Backend capabilities and restrictions match the
[direct SDK](SDK_REFERENCE.md#network-policy). Unsupported modes or runtime
updates return `422` with `detail.code="feature_not_supported"`; invalid
provider-specific configuration also returns `422`. Provider errors retain
their structured fields, including `op="set_network"`. Detached runtimes
(including after a server restart) and non-running sandboxes return `409`.
Updates are tenant-scoped, require `sandboxes:network`, obey browser CSRF
protection, and produce `sandbox.set_network` audit records.

Network updates and operator/shutdown termination serialize per sandbox,
including the provider call and policy persistence. TTL cleanup defers a
sandbox with an active lifecycle operation until a later supervisor pass;
other expired sandboxes can still be cleaned up in the current pass.

The server records the new policy only after the provider call succeeds.
A timeout or connection error can leave the provider state unknown; the
stored policy is the last confirmed value, not independent verification of
current egress. Updates do not use creation/execution idempotency keys and
the client does not retry them automatically.

With `RemoteSandboxClient`, pass the existing Python value object:

```python
from bespokelabs.sandbox import NetworkPolicy, RemoteSandboxClient

client = RemoteSandboxClient("https://sandbox.example", product_api_key)
# Behind a gateway, pass api_prefix="", extra_headers={...}, and/or trust_env=False.
with client.create(
    "daytona",
    network=NetworkPolicy(mode="allowlist", domains=["api.example.com"]),
) as sandbox:
    sandbox.set_network(NetworkPolicy(mode="none"))
```

This example's key needs `sandboxes:create`, `sandboxes:network`, and
`sandboxes:terminate` (or `*`). `RemoteSandbox.set_network()` returns `None`
on success and raises `RemoteSandboxError` for HTTP/provider failures.
`client.get(sandbox.id)` exposes the recorded policy with `sandboxes:read`.

## Pagination and CSV

`GET /v1/alerts` and `/v1/audit` accept opaque `cursor` plus `limit` from 1 to
200 and return `{"items": [...], "next_cursor": string|null}`. Do not parse or
modify cursors. CSV endpoints accept `limit` from 1 to 1000 and return the next
opaque value in `X-Next-Cursor`; absence means the export is complete. Each CSV
page repeats a stable header. Follow the cursor until absent and concatenate
data rows without repeating headers.

To prevent spreadsheet formula execution, the HTTP export layer prefixes text
cells beginning with `=`, `+`, `-`, `@`, tab, carriage return, or line feed with
a single quote. Fixed numeric columns—including signed reconciliation deltas—
remain numeric and are not altered. Consumers that need the original text may
remove exactly one leading quote only when the following character is one of
those protected prefixes.

Exports are snapshot-like pages over ordered current data, not a transaction
spanning every page. If exact point-in-time evidence is required, quiesce tenant
writes or export from a consistent database backup. Financial ledger rows are
not affected by operational retention.

## Usage change listings

`GET /v1/usage/sandboxes` and (when hosted jobs are mounted) `GET /v1/usage/jobs`
expose incremental, organization-scoped "changed since" feeds for polling usage
and lifecycle consumers. Both endpoints require the `usage:read` scope and reject
per-resource tokens (`api_key_id` prefixed with `tok:` or requests carrying
`request.state.token_claims`) with `403`.

Query parameters:

- `cursor` (optional string): opaque, unpadded base64url-encoded JSON encoding
  `{"seq": <int>, "id": <str>}`. Malformed, padded, or non-canonical cursors
  return `422`.
- `limit` (optional integer, default `100`, bounded `1`–`500`): maximum number of
  items returned per page. Values outside `1`–`500` return `422`.

Response (`UsageChangePage`):

```json
{
  "items": [ ... ],
  "next_cursor": "eyJzZXEiOjQyLCJpZCI6InNieF8xMjMifQ",
  "has_more": false
}
```

Items are ordered strictly by `(change_seq ASC, id ASC)` using a monotonic
per-table change sequence assigned inside the same transaction as each insert or
state/metadata mutation. Each `UsageChangeItem` contains:
`id`, `kind` (`"sandbox"` or `"job"`), `organization_id`, `owner_ref`,
`approval_id`, `labels`, `backend`, `region`, `machine_shape` (`cpu`,
`memory_mb`, `gpu`, `gpu_count`), `task_count`, `created_at`, `started_at`,
`ended_at`, `updated_at`, `state`, `final_state`, `reason`, `running_secs`,
`suspended_secs`, `estimated_cost_usd`, `version`, and `change_seq`.

Cursor and mutation rules:

- Resume polling from `next_cursor` on each subsequent request (both while
  `has_more` is `true` and after catching up). When a page is empty, `next_cursor`
  echoes the input cursor (or `null` when no cursor was supplied).
- When a resource is mutated again after a poll, it receives a strictly higher
  `change_seq` and reappears in a later page.
- High-frequency keepalive/lease heartbeats (`touch_sandbox_activity` and
  hosted-job observation-lease claims/releases) do not bump `change_seq`.
- For sandboxes, `running_secs` reflects recorded lifecycle `billable_seconds`
  when available (falling back to wall-clock elapsed time since `running_at`),
  `estimated_cost_usd` reflects the latest `lifecycle_costs` row (or `null` when
  unavailable), and `suspended_secs` is currently `0.0` (separate suspended
  intervals are not persisted on `sandboxes`).
- For hosted jobs, each item carries `owner_ref`, `approval_id`, and `labels`
  from the durable job record (matching `GET /v1/jobs/{id}`), and
  `machine_shape` (`cpu`, `memory_mb`, `gpu`, `gpu_count`) from the admitted
  job spec. `started_at` is populated as soon as the job is observed running
  (using the provider's start time when available, or the observation timestamp
  when first seen running), and recording or updating `started_at` advances
  `change_seq`. For running jobs, `running_secs` is the elapsed time from
  `started_at` to the moment of the read; for terminal jobs, it is the elapsed
  time from `started_at` to `ended_at`. `estimated_cost_usd` follows the
  compute-pricing estimate/finalized cost when the admitted shape has a
  configured price (or `null` when unpriced or when no shape was recorded on a
  pre-migration row). `task_count` is taken from the verified terminal task
  summary (or recorded cost entry) when present, defaulting to `1`.

## Alert and retention payloads

Alert configuration fields are `budget_threshold_percent` (1–100 or null),
`repeated_failures_count` (positive or null),
`repeated_failures_window_minutes` (1–10080),
`provider_degradation_enabled`, `long_running_secs` (positive or null),
`failed_cleanup_enabled`, `unexpected_exit_enabled` (boolean, default `true`),
and `stale_observation_secs` (positive or null). When `unexpected_exit_enabled`
or `stale_observation_secs` is omitted on `PUT /v1/alerts/configuration`, its
existing stored value is preserved. Alert types are `budget_threshold`,
`repeated_failures`, `provider_degradation`, `long_running`, `failed_cleanup`,
`unexpected_exit`, and `stale_observation`.

## Lifecycle overview

`GET /v1/lifecycle/overview` (scope `sandboxes:read`) returns a cursor-paginated
list (`{"items": [...], "next_cursor": string|null}`) of tenant sandboxes
exhibiting lifecycle anomalies. Supported query parameters:

- `issue_type`: optional filter — one of `unexpected_exit`,
  `stale_observation`, `failed_cleanup`, `provider_missing`, or `resource_hold`.
- `backend`: optional backend name filter.
- `stale_secs`: optional positive integer overriding the organization's
  configured `stale_observation_secs`.
- `cursor`, `limit` (1–200, default 50).

## Webhooks

Tenant-scoped webhooks receive signed HTTP `POST` notifications for lifecycle
alerts (`event_types`: subset of `unexpected_exit`, `stale_observation`, and
`failed_cleanup`; omitting `event_types` subscribes to all three):

- `POST /v1/webhooks` (scope `alerts:write`): body
  `{"url": "https://...", "event_types": [...]}`. Returns the created
  subscription including `signing_secret` **once**.
- `GET /v1/webhooks` (scope `alerts:read`): returns `{"items": [...]}` of active
  subscriptions (without `signing_secret`).
- `DELETE /v1/webhooks/{webhook_id}` (scope `alerts:write`): returns
  `{"deleted": true, "id": "..."}`.

Deliveries send a redacted JSON envelope bounded to 4 KiB (`event_id`,
`event_type`, `organization_id`, `sandbox_id`, `backend`, `occurred_at`,
`details`) with headers `X-Bespoke-Signature` (`sha256=<HMAC-SHA256 hex>`),
`X-Bespoke-Event-Id`, and `X-Bespoke-Delivery-Id`. Webhook URLs are validated
against SSRF and DNS rebinding (blocking loopback, private, link-local, CGNAT,
metadata, and `.localhost`/`.local`/`.internal` targets), connected directly to
the validated pinned IP (preserving TLS SNI and `Host`), and sent with HTTP
redirects disabled.

Retention accepts `operational_days` and `audit_days`, each from 1 to 3650.
Applying it deletes only aged alerts, policy denials, provider observations,
and audit events in the authenticated tenant. The response reports one deletion
count per dataset.

## Registry credentials and managed images

Per-organization container registry credentials and managed images are gated by
the `images:read` and `images:write` API-key scopes (and refused for
per-resource signed tokens).

### Registry credentials

- `POST /v1/registry-credentials` (`201`, scope `images:write`): body
  `{"name", "registry", "username", "secret"}`. Stores the secret encrypted at
  rest whenever an encryption key or `SecretCipher` is configured (`bespokelabs-sandbox-api`
  always configures one via `BESPOKE_IMAGE_CREDENTIAL_KEY` or a key derived from
  `BESPOKE_API_KEY_PEPPER`, and an embedded `SandboxService` derives one from
  `provenance_key`; when neither a key nor a cipher is supplied in an embedded
  deployment, `SQLiteImageStore` defaults to `PlaintextSecretCipher`, which only
  base64-encodes secrets and must not be used in production). Returns credential
  metadata without `secret`.
- `GET /v1/registry-credentials` (`200`, scope `images:read`): returns
  `{"items": [...]}` for the authenticated organization (never returns raw
  secrets).
- `DELETE /v1/registry-credentials/{cred_id}` (`204`, scope `images:write`):
  deletes an organization-owned credential.

During import, only the requesting organization's credential is placed into an
isolated environment mapping passed to the importer or subprocess
(`REGISTRY_HOST`, `REGISTRY_USERNAME`, `REGISTRY_PASSWORD`,
`REGISTRY_CREDENTIAL_ID`). `os.environ` is never mutated.

### Image import, inventory, and reconciliation

- `POST /v1/images/import` (`202`, scope `images:write`): body
  `{"source_ref", "backend"?, "digest"?, "credential_id"?, "shared"?}`.
  Defaults `backend` to `tensorlake`. Unsupported backends return `501`
  (`feature_not_supported`). Enforces the organization's source registry
  allow-list (returning `403` with `policy: "allowed_registries"` when
  disallowed). Idempotent on `(organization_id, source_ref, digest)`.
- `GET /v1/images` (`200`, scope `images:read`): lists the organization's
  images; pass `include_shared=true` to include shared images and optional
  `backend` to filter.
- `GET /v1/images/{image_id}` (`200`, scope `images:read`): returns status and
  metadata for an owned or shared image (`404` otherwise).
- `DELETE /v1/images/{image_id}` (`204`, scope `images:write`): deletes an
  owned image record, cascades to its prepared artifacts, and performs
  best-effort cleanup on the provider.
- `POST /v1/images/reconcile` (`200`, scope `images:write`): optional body
  `{"backend"?}`. Compares stored images against provider inventory, marks
  absent records as `missing`, and returns `{"backend", "checked", "missing",
  "unknown"}`. Unknown provider images are never deleted.

### Per-backend image prepare and sandbox resolution

- `POST /v1/images/{image_id}/prepare` (`202`, scope `images:write`): body
  `{"backend", "gpu_variant"?, "options"?}`. Asynchronously prepares an image
  for the target backend, tracking `state` (`pending`, `running`, `ready`,
  `failed`), `artifact_id`, and `logs`. Idempotent on
  `(image_id, image_digest, backend, gpu_variant, canonical_options)`.
  Backends that boot container images directly (such as `docker`, `kubernetes`,
  `modal`, and `daytona`) return an immediate no-op artifact with
  `state="ready"` and `artifact_id=source_ref`.
- `GET /v1/images/{image_id}/artifacts` (`200`, scope `images:read`): lists
  prepared artifacts for an owned or shared image.
- `POST /v1/sandboxes` accepts optional `image_id` (mutually exclusive with
  `image` and `template`). Creating a sandbox with another organization's
  non-shared `image_id` is refused with `403`. When accepted, the control plane
  resolves the ready prepared artifact for the selected backend and GPU variant
  (or `source_ref` for direct-container backends) and returns `409` if no ready
  artifact exists yet.

## Sandbox copy, bulk terminate, and build contexts

### Copy a sandbox (`POST /v1/sandboxes/{sandbox_id}/copy`)

Requires scopes `sandboxes:create` and `sandboxes:snapshot` (denied for
per-resource tokens; participates in `create_approval_mode` via `Authorization`
or `X-Create-Approval` just like `POST /v1/sandboxes`). Takes a snapshot of the
running source sandbox and restores a new sandbox on the same backend, counted
against the organization's concurrency and spend limits. Returns HTTP `422` when
the backend does not declare `BackendCapabilities.sandbox_copy`.

Optional JSON body: `labels`, `timeout_secs`, `idle_timeout_secs` (`>= 60`),
`kind` (`"filesystem"` or `"memory"`). If creation fails after snapshotting, the
temporary snapshot is deleted on a best-effort basis.

### Bulk terminate by label (`POST /v1/sandboxes/bulk-terminate`)

Requires scope `sandboxes:terminate` (denied for per-resource tokens). Accepts
`{"labels": {"k": "v"}}` (must be non-empty; empty selectors return HTTP `422`).
Terminates all non-terminal sandboxes in the authenticated organization that
carry every requested label and returns:

```json
{"terminated": ["sb_..."], "failed": [{"id": "sb_...", "outcome": "failed", "status": "...", "error": {}}]}
```

(The existing `POST /v1/sandboxes/terminate` endpoint remains available and
returns `{"items": [...]}`.)

### Build from a remote context (`POST /v1/images/build`)

Requires scope `sandboxes:create` (denied for per-resource tokens). Accepts a
build context by reference (never inline):

```json
{
  "backend": "modal",
  "build_context_url": "https://example.com/context.tar.gz",
  "dockerfile_path": "Dockerfile",
  "context_sha256": "<64-hex-chars>"
}
```

Supported URL schemes are `https`, `http`, `s3`, and `gs`. `dockerfile_path`
must be a relative path without `..` segments. Gated by
`BackendCapabilities.build_from_context` and a configured backend image builder
(HTTP `422` when unsupported). Results are cached per organization, backend,
`context_sha256`, and `dockerfile_path`; cache hits return `"cached": true`.
Build failures return HTTP `422` with `detail.code == "build_failed"` and
sanitized `detail.logs`.

`POST /v1/sandboxes` also accepts optional `build_context_url`,
`dockerfile_path`, and `context_sha256` (mutually exclusive with `image` and
`snapshot_id`), plus `nested_containers`, `allowed_hosts`, and `volumes`.
Placement rejects backends lacking requested capabilities.

## Execution reconnect and cancel

`POST /v1/sandboxes/{sandbox_id}/execute` returns `execution_id` alongside
`request_id`, `stdout`, `stderr`, `exit_code`, and `usage`.

- `GET /v1/sandboxes/{sandbox_id}/executions/{exec_id}` (scope
  `sandboxes:execute`): returns buffered output sliced from `offset` (or opaque
  `cursor`) and `stderr_offset`, together with `status`, `done`, `next_offset`,
  `next_cursor`, and `next_stderr_offset`.
- `POST /v1/sandboxes/{sandbox_id}/executions/{exec_id}/cancel` (scope
  `sandboxes:execute`): cancels a `running` execution (calling the runtime's
  `cancel_execution` hook when present) and returns
  `{"execution_id", "sandbox_id", "status", "cancelled"}`. Idempotent if the
  execution is already terminal.

## API-key rotation (`POST /v1/api-keys/{key_id}/rotate`)

Requires scope `keys:write` (denied for per-resource tokens). Atomically issues
a new API key with the same organization and scopes and sets `expires_at` on the
previous key to `now + overlap_secs` (default `3600`, bounded `0`–`2592000`;
clamped if the old key already expires sooner). Optional body:
`{"overlap_secs": 3600, "name": "..."}`. Both keys authenticate during the
overlap window; once elapsed, the previous key is rejected with HTTP `401`.
Recorded in the audit log as `api_key.rotate`.

## Prometheus metrics (`GET /metrics`)

Disabled by default (returns HTTP `404`). Enable with
`create_app(..., enable_metrics_endpoint=True)` or `SANDBOX_METRICS_ENABLED=1`
in the CLI. Requires scope `metrics:read` and is denied for per-resource signed
tokens. Returns Prometheus text exposition format (`text/plain; version=0.0.4`)
containing only low-cardinality operational labels (HTTP method, matched route
template, status code, backend, state, outcome, and normalized placement failure
reason) — never organization IDs, names, sandbox IDs, job IDs, or caller labels.
