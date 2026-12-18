# Remote hosted-job SDK

`JobClient` is a
synchronous HTTP client for the
[existing hosted-job API](HOSTED_JOBS.md). It does not enable that API, deploy a
service, or change `Sandbox`, `SandboxClient`, `RemoteSandboxClient`, native
job methods, their defaults, or their return types. Importing it requires only
the core SDK dependencies, not FastAPI, provider SDKs, or cloud credentials.

## Submit and observe

```python
import os

from bespokelabs.sandbox import JobSpec, JobClient, RemoteJobError

client = JobClient(
    "https://jobs.example.test",
    os.environ["SANDBOX_API_KEY"],
    timeout_secs=60,
    trust_env=False,
)
spec = JobSpec(["python", "worker.py"], image="python:3.12-slim")
# Persist this operation key and the exact spec/binding before sending.
operation_key = "example-operation-001"
try:
    job = client.submit(spec, binding_id="batch", idempotency_key=operation_key)
except RemoteJobError:
    # Outcome may be unknown. Do not generate another key or cancel resources.
    # After diagnosing the error, replay this exact call with the SAME key.
    raise

observation = client.status(job.id)
print(observation.phase, observation.state, observation.confidence)
print(client.logs(job.id, tail=100))
result = client.result(job.id)  # RemoteJobResult | None; None is not success.
if result is not None:
    print(result.state, result.exit_code, result.reason)

# Optional, explicit intent only; cancellation may lose a completion race.
# cancellation = client.cancel(job.id)
```

The server must already have an allowed binding, replay-safe admission, durable
storage, and credentials configured by its operator. Only the opaque binding ID
and existing `JobSpec` fields are sent. Server admission and validation remain
authoritative; this client does not add policy or discover provider credentials.

| Client method | Route | Required scope | Return |
| --- | --- | --- | --- |
| `submit(spec, *, binding_id, idempotency_key=..., binding_version=None, approval=None)` | `POST /v1/jobs` | `jobs:submit` | `RemoteJobStatus` (HTTP 202); optional `binding_version` pins replay; `idempotency_key` is required with `api_key` and optional when using `token_source` or explicit `approval` |
| `job(job_id)` | *(none)* | *(none)* | `RemoteJob` handle bound to this client's auth and token cache |
| `list(*, phase=None, state=None, backend=None, cursor=None, limit=50)` | `GET /v1/jobs` | `jobs:read` | `RemoteJobList` (`items`, `next_cursor`; `limit` 1–200, newest first) |
| `status(job_id)` | `GET /v1/jobs/{id}` | `jobs:read` | `RemoteJobStatus` |
| `find(idempotency_key)` | `GET /v1/jobs` with `Idempotency-Key` header | `jobs:read` | `RemoteJobStatus`, or `None` on 404 |
| `wait(job_id, *, timeout_secs=None, poll_interval_secs=1.0, request_wait_secs=30.0)` | `GET /v1/jobs/{id}/wait` | `jobs:read` | `RemoteJobStatus` (loops bounded server-side waits until terminal or timeout) |
| `result(job_id)` | `GET /v1/jobs/{id}/result` | `jobs:result` | `RemoteJobResult` or `None` |
| `logs(job_id, *, tail=1000)` | `GET /v1/jobs/{id}/logs` | `jobs:logs` | `str` |
| `stream_logs(job_id, *, tail=1000, follow=False)` | `GET /v1/jobs/{id}/logs/stream` | `jobs:logs` | `Iterator[str]` over SSE (bounded frame and total limits; `tail` 0–1000) |
| `cancel(job_id)` | `POST /v1/jobs/{id}/cancel` | `jobs:cancel` | `RemoteJobStatus` |

There is no delete, binding discovery, or provider fallback method. For
asyncio callers, use `AsyncJobClient` and `AsyncRemoteJob` (importable from
`bespokelabs.sandbox` or `bespokelabs.sandbox.aio`), which mirror the
synchronous methods including `stream_logs()`. Clients in separate processes
can observe the same opaque job ID or discover organization jobs via `list()`;
no local handle registry is required.

## Idempotency, timeouts, and uncertainty

Submission requires a **caller-owned**, nonempty visible-ASCII idempotency key
of at most 512 characters. No key is generated, no request is automatically
retried, and no resource is cancelled on an exception or client destruction.
The server scopes keys to the authenticated organization and rejects changed
payloads/bindings with 409. Replays must retain the original spec and binding;
server admission is evaluated again. Binding-version rotation can conflict with
an old submission replay; the client cannot select an old version. Operators
must preserve recovery access to existing reservations.

`find(idempotency_key)` returns the job an earlier attempt created under a
key, without resending the spec: use it when the process that submitted is
gone and only the key was kept. It is scoped like the key itself, so the same
key used by another organization is never returned. It is a read. A job found
still `reserved` was never dispatched, and only a replay of `submit` with the
same key and payload runs it. `None` means no submission with that key reached
the service's database; it does not rule out one still on its way, so the safe
next step is always `submit` with the **same** key, never a new one.

A transport timeout or invalid response does not establish whether submission
or cancellation took effect. `RemoteJobError.outcome` stays `"unknown"`.
After diagnosing a lost submission response, replay with the **same key and
payload**, never a new key. This is not a claim of exactly-once workload execution.
The client uses urllib's socket timeout, not an end-to-end workload deadline.
`JobSpec.timeout_secs` separately describes the requested command limit.

`RemoteJobStatus` is a strict, frozen response model with exactly `id`,
`backend`, `phase`, `state`, `confidence`, `cancel_requested`, `error_code`, and
`result`, plus `region`: the region the service chose for the job, or `None`
when its binding has a single region. A client older than this field rejects
a response that carries it, so upgrade clients before giving a binding
candidate regions. The same holds for `provider_resource_id`, the provider's
own name for the job (for Cloud Batch, its resource name), which is `None`
unless the service was configured to return it. State uses the existing `JobState` enum, but this is **not** a native
`JobStatus`: it deliberately has no `done` property. Preserve phase/confidence
and nullable result fields. A missing/unavailable/ownership-conflicting
observation, an uncertain submission, a last-known state, or cancellation intent
must not be treated as verified completion or successful cloud cleanup.
`RemoteJobResult` preserves nullable state, exit code, reason, and timezone-aware
ISO timestamp strings. Missing exit codes are never replaced with zero.

`RemoteJobResult.reason` is `None` or one of the service's fixed values
([the full table](HOSTED_JOBS.md#result-reasons-and-multi-task-results)). Three
of them describe a job that failed before any task exited, and they call for
different handling:

| `reason` | Retry? |
| --- | --- |
| `quota_exceeded` | Not as is: the project's quota in that region does not cover the job. Use another binding, a smaller request, or more quota |
| `capacity_unavailable` | Yes, later or through a binding for another region: the zone had no such VMs to give (a stock-out) |
| `batch_failed` | Unclassified: any other cause, including capacity problems the provider did not label |

```python
result = client.result(job.id)
if result is not None and result.state == "failed":
    if result.reason == "capacity_unavailable":
        ...  # submit to another binding with a NEW idempotency key
    elif result.reason == "quota_exceeded":
        ...  # do not retry the same request against the same binding
```

A retry is a new operation: use a new idempotency key, never the failed job's.

For a job submitted with `backend_options={"task_count": N}` (N > 1,
optionally with `"parallelism"`), `RemoteJobResult.tasks` is a
`RemoteJobTasks`: `count`, `succeeded`, `failed`, `other`, a `failures` tuple
of at most 20 `RemoteJobTaskFailure` (`index`, `exit_code`, `reason`) ordered
by task index, and `truncated`, which is `True` when more tasks failed than are
listed. For a single-task job `tasks` is `None`, because the service sends no
such key. Each task learns its index from the provider's `BATCH_TASK_INDEX`
environment variable. A client older than these fields rejects a multi-task
result as an invalid response (it forbids unknown keys); single-task results
parse as before.

## HTTP and security behavior

- `base_url` must be an HTTP(S) origin with an optional plain path prefix, such
  as `https://jobs.example.test/gateway`. No userinfo, query, fragment, encoded
  paths, or dot segments are accepted. `api_prefix` defaults to `"/v1"` and is
  prepended to every route path after `base_url` (for example, `api_prefix=""`
  or `"/"` sends `POST https://gw.example/x/jobs` when
  `base_url="https://gw.example/x"`, while `"/custom/v2/"` or `"custom/v2"`
  normalizes to `"/custom/v2"`). Consecutive slashes, dot segments (`.` / `..`),
  whitespace, control characters, percent-encoding, backslashes, queries, and
  fragments are rejected with `ValueError`. Job IDs must be bounded opaque
  ASCII letters/digits/underscore/hyphen identifiers, never paths or URLs.
- Use HTTPS outside trusted local tests. The client sends only the explicit
  bearer key; no dashboard cookies, CSRF tokens, ambient API credentials, or
  admin headers are supplied, apart from any `extra_headers` you configure
  (see below). Existing server bearer/cookie/CSRF precedence is unchanged. Do not include keys in URLs or log client credentials.
- All redirects, including same-origin redirects, are rejected rather than
  forwarding credentials or implicitly replaying a POST. Configure the final
  service URL, including any reverse-proxy prefix.
- The default `timeout_secs=60` and standard-library HTTP transport follow the
  existing remote-client pattern. `trust_env=True` (default) honors urllib's
  environment proxy settings; `False` disables environment proxies. Configure
  proxy and TLS trust deliberately; certificate verification is not disabled.
- Requests are capped at 64 KiB. Log tails must be integers from 0 to 1000;
  returned log text is capped at 1 MiB UTF-8 (8 MiB JSON envelope limit).
  Other response envelopes are capped at 64 KiB. Unknown fields, invalid types,
  and malformed/oversized responses raise sanitized protocol errors.
- HTTP errors expose a status code and fixed message through `RemoteJobError`
  (a `RemoteSandboxError` subclass), never the response body, URL, credentials,
  or raw transport exception. At most 4 KiB of an error body is read and then
  discarded. `retryable=True` on transport errors is not authorization to
  create a new submission operation. Log content is authorized workload output,
  not automatically redacted data; callers must handle it accordingly.

## Calling a service with a signed token source

Pass `token_source` (and optional `refresh_margin_secs=30.0`) to
`JobClient(base_url, token_source=...)` or
`AsyncJobClient(base_url, token_source=...)` (accepting sync `TokenSource` or
async `AsyncTokenSource`) instead of, or alongside, `api_key`:

- `submit()` serializes the JSON body deterministically once, calls
  `token_source.get_create_approval(CreateApprovalRequest(...))`, and sends the
  approval as `Authorization: Bearer <approval>` (or `X-Create-Approval` when
  `api_key` is also passed). If the returned `Token` sets `body` and/or
  `idempotency_key`, the client sends those in place of its own body and
  `Idempotency-Key` header. Retrying the same `submit()` after a lost response
  reuses the cached approval, replacement `body`, and replacement
  `idempotency_key` without asking the issuer again unless the approval has
  expired (evicted once the create succeeds). `idempotency_key` may be omitted
  so the approval's `jti` (`approval:<jti>`) acts as the idempotency key. On an
  ambiguous transport or 5xx failure, `RemoteJobError.context` includes
  `approval_id` and `idempotency_key` (reflecting any issuer-supplied override
  or `approval:<jti>`); pass the same explicit `approval=` token or retry
  `submit()` to replay safely without minting a new approval, or recover with
  `find(idempotency_key)` when using an API key.
- Per-job methods (`status`, `wait`, `result`, `logs`, `stream_logs`, `cancel`)
  request cached, short-lived per-resource tokens matching `ROUTE_ACTION_MAP`
  (`read_status`, `read_result`, `read_logs`, `stream_logs`, `cancel`).
- Organization-wide methods (`list`, `find`) require an `api_key`.
- On HTTP `401` with `detail.code == "token_expired"`, the client invalidates
  the cached token, fetches one fresh token, and retries once (still never
  reflecting the error body in `RemoteJobError`).
- In `stream_logs()`, when the service emits `event: token_expired`, the client
  invalidates the expired token, fetches a fresh `stream_logs` token, and
  reconnects automatically. If the server explicitly emitted SSE `id:` fields
  (and `tail != 0`), `Last-Event-ID` is forwarded verbatim without local
  numeric suppression. Otherwise, when `tail > 0`, the client deduplicates any
  overlapping prefix of the reconnected stream against a bounded 64 KiB rolling
  suffix of already-yielded text (so shifted tails do not replay overlapping
  lines or drop unseen chunks); when `tail == 0`, the client reconnects live
  without sending `Last-Event-ID` or skipping new chunks.
- Use `client.job(job_id)` to rebuild a `RemoteJob` handle in any process with
  only a `job_id` and `token_source`. Issuer failures raise `TokenSourceError`
  without exposing raw tokens or exception messages.
- `RemoteJobStatus` also accepts optional `owner_ref`, `approval_id`, `labels`
  (when returned by approval-enabled servers), and `cost` (the server-owned
  compute cost object when the caller holds `usage:read`; costs are still
  persisted and finalized server-side for all jobs).

## Calling a service behind a platform that authenticates requests

Some deployments put the service behind a layer that authenticates every
request before it reaches the application: an identity-aware proxy, a private
container platform that requires a platform identity token, or a gateway that
expects its own header. The API key still authenticates the caller to the
service; `extra_headers` carries the additional credential for the layer in
front of it.

`extra_headers` is either a mapping, copied when the client is constructed, or
a zero-argument callable returning a mapping. The callable is evaluated for
every request, so it can return a fresh short-lived token each time. The client
never retries, so a call you repeat yourself evaluates it again.

```python
import os

from bespokelabs.sandbox import JobClient


def platform_headers() -> dict[str, str]:
    # Replace with your platform's way of obtaining an identity token for
    # this service, cached until shortly before it expires.
    token = fetch_platform_identity_token(audience="https://jobs.example.test")
    return {"X-Platform-Identity-Token": token}


client = JobClient(
    "https://jobs.example.test",
    os.environ["SANDBOX_API_KEY"],
    extra_headers=platform_headers,
)
```

Use the header name your platform documents. The client is synchronous, so the
callable runs inline on each request; cache the token rather than fetching one
every time.

- A caller cannot set a header the client or its transport owns:
  `Authorization` (the API key), `Idempotency-Key`, `Content-Type`, `Accept`,
  `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, or `User-Agent`,
  in any letter case. A platform that only accepts its credential in
  `Authorization` cannot be used together with the API key through this client.
- At most 32 headers. Names are HTTP tokens of at most 256 characters, unique
  ignoring case. Values are 1 to 8192 printable ASCII characters (spaces and
  tabs allowed) with no line breaks.
- A violation raises `RemoteJobError` with `code="extra_headers"`: at
  construction for a mapping, and on the call for a callable. Nothing is sent.
  If the callable raises, the error names only the exception type, because the
  message could contain a credential.
- Header values never appear in errors or in the client's `repr`. They are
  credentials: keep them out of your own logs too.
- When a forward proxy from the environment tunnels an HTTPS request, the
  transport hands a `Proxy-Authorization` header to that proxy instead of the
  service. Set `trust_env=False` if the header is meant for the service's
  platform.

## Service limitations remain unchanged

This client supports distributed **callers**; it does not itself make a service
horizontally scalable. With the default SQLite store, the
[existing SQLite operations constraints](CONTROL_PLANE_OPERATIONS.md) still
apply: one active API process per SQLite database, a single writer, and one
active supervisor. The hosted-job routes alone can run as several instances on
the optional [PostgreSQL store](HOSTED_JOBS.md#postgresql-store); the sandbox
control plane's runtime registry and supervisor remain single-process either
way. A client does not replace durable host storage, shared runtime
custody, restart recovery, or operator admission/security/live-provider gates.
No workers, hosting configuration, or deployment is included.
This SDK addition is not evidence that a service is production-ready or deployed.

Listing/discovery, version-pinned replay (`binding_version`), SSE log streaming,
server-side wait, and async wrappers (`AsyncJobClient` / `AsyncRemoteJob`) are
supported via the routes and client methods listed above. Delete, binding
discovery, and client-side provider fallback remain unsupported.
