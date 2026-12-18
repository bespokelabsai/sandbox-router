"""Explicitly enabled hosted-job HTTP plugin (optional server dependencies).

Import this module only in server applications. No adapter or provider SDK is
imported or selected here. Admission is mandatory, server-owned, and fail-closed.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import json
import math
import re
import threading
import time
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal
from typing import (
    TYPE_CHECKING,
    Annotated,
    Callable,
    Collection,
    Iterator,
    Protocol,
)

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field, JsonValue

from bespokelabs.sandbox.authority.approvals import (
    APPROVAL_BYPASS_SCOPE,
    ApprovalLimitError,
    CreateApproval,
    enforce_approval_limits,
    merge_approval_labels,
    parse_create_approval,
)
from bespokelabs.sandbox.authority.errors import (
    AuthorizationError,
    ConflictError,
    JobCapExceededError,
    NotFoundError,
)
from bespokelabs.sandbox.authority.interfaces import AuthorityStore
from bespokelabs.sandbox.authority.models import Principal
from bespokelabs.sandbox.authority.scopes import (
    DEFAULT_TOKEN_STREAM_GRACE_SECS,
)
from bespokelabs.sandbox.common.cost_tracking import (
    CostRecordStore,
    compute_resource_cost,
    extract_shape,
    job_cost_entry,
)
from bespokelabs.sandbox.common.filesets import (
    FileSetRepository,
    FileSetService,
    install_fileset_routes,
    list_job_outputs_for_store,
)
from bespokelabs.sandbox.common.http import reject_per_resource_token
from bespokelabs.sandbox.common.object_store import ObjectStore
from bespokelabs.sandbox.common.usage import (
    DEFAULT_USAGE_LIMIT,
    MAX_USAGE_LIMIT,
    MachineShape,
    UsageChangeItem,
    UsageChangePage,
    decode_usage_cursor,
    encode_usage_cursor,
)
from bespokelabs.sandbox.exceptions import (
    FeatureNotSupportedError,
    SandboxConfigurationError,
)
from bespokelabs.sandbox.types import JobSpec, JobState

from .interfaces import JobRepository
from .models import (
    COMMON_RESERVED_OPTIONS,
    DEFAULT_FAILURE_REASONS,
    DEFAULT_LIST_LIMIT,
    MAX_LIST_LIMIT,
    MAX_SERVER_WAIT_SECS,
    MAX_WAIT_POLL_INTERVAL_SECS,
    MIN_WAIT_POLL_INTERVAL_SECS,
    ConfiguredJobBinding,
    HostedJob,
    JobBinding,
    JobPhase,
    bounded_task_summary,
)
from .secrets import (
    DEFAULT_EPHEMERAL_SECRET_PREFIX,
    SecretStore,
    validate_secret_prefix,
)
from .service import JobService, _accepts_stop_event
from .store import HostedJobRepository, hosted_job_hmac

if TYPE_CHECKING:
    import sqlite3

    from bespokelabs.sandbox.authority.tokens import TokenVerifier

    class _SQLiteAuthorityStore(AuthorityStore, Protocol):

        def connect(self) -> sqlite3.Connection:
            ...


_MAX_REQUEST_BYTES = 64 * 1024
_LIST_QUERY_PARAMS = frozenset({"phase", "state", "backend", "cursor", "limit"})
_USAGE_LIST_QUERY_PARAMS = frozenset({"cursor", "limit"})
_STREAM_QUERY_PARAMS = frozenset({"tail", "follow"})
_WAIT_QUERY_PARAMS = frozenset({"timeout_secs", "poll_interval_secs"})
_VALID_STATES = frozenset(s.value for s in JobState)
_STREAM_END = object()


def _encode_cursor(cursor: tuple[float, str]) -> str:
    raw = json.dumps(
        {"created_at": float(cursor[0]), "id": cursor[1]},
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _decode_cursor(cursor: str) -> tuple[float, str]:
    if not isinstance(cursor, str) or not re.fullmatch(
        r"[A-Za-z0-9_-]{1,256}", cursor
    ):
        raise HTTPException(422, "Invalid pagination cursor")
    try:
        padded = cursor + "=" * (-len(cursor) % 4)

        def reject_constant(_: str):
            raise ValueError("Non-finite JSON number")

        payload = json.loads(
            base64.urlsafe_b64decode(padded),
            parse_constant=reject_constant,
        )
        if (
            not isinstance(payload, dict)
            or set(payload.keys()) != {"created_at", "id"}
            or isinstance(payload["created_at"], bool)
            or not isinstance(payload["created_at"], (int, float))
            or not math.isfinite(payload["created_at"])
            or not isinstance(payload["id"], str)
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,255}", payload["id"])
        ):
            raise ValueError()
        decoded = (float(payload["created_at"]), payload["id"])
        if _encode_cursor(decoded) != cursor:
            raise ValueError()
        return decoded
    except Exception:
        raise HTTPException(422, "Invalid pagination cursor") from None


def _next_stream_chunk(iterator: Iterator[str]) -> str | object:
    return next(iterator, _STREAM_END)


def _parse_bounded_float(
    raw: str, *, minimum: float, maximum: float, message: str
) -> float:
    if len(raw) > 32:
        raise HTTPException(422, message)
    try:
        value = float(raw)
    except ValueError:
        raise HTTPException(422, message) from None
    if not math.isfinite(value) or not minimum <= value <= maximum:
        raise HTTPException(422, message)
    return value


_SAFE_ERRORS = frozenset(
    {
        "submit_unconfirmed",
        "provider_missing",
        "ownership_conflict",
        "provider_unavailable",
        "cancel_unavailable",
        "cancel_unconfirmed",
    }
)


@dataclass(frozen=True)
class HostedJobConfiguration:
    """Trusted server configuration, never accepted from an HTTP request.

    ``submit_bindings`` maps opaque binding IDs to current submission versions;
    older versions stay in ``bindings`` for observation/cancellation. Empty
    containers grant nothing. ``admit`` must return exactly True before any key
    reservation or provider access, or raise/return False to deny. It enforces
    additional host-specific resource, image, account, deadline, and option
    policies. Per-organization concurrency, GPU, and spend-window caps are
    enforced atomically at reservation time from ``OrganizationPolicy`` when
    a policy store is configured; this is not a replacement billing ledger.
    """

    bindings: tuple[ConfiguredJobBinding, ...]
    submit_bindings: dict[str, int]
    hmac_secret: bytes = field(repr=False)
    admit: Callable[[Principal, JobBinding, JobSpec], bool] = field(repr=False)
    #: Seconds after dispatch by which a job with this spec must be over, or
    #: ``None`` for no deadline. The sweeper cancels a job that outlives it.
    job_lifetime: Callable[[JobSpec], float | None] | None = field(
        default=None, repr=False
    )
    #: Return each verified job's provider resource name to its own
    #: organization, as ``provider_resource_id``. The name carries the
    #: binding's project and region, so it is withheld unless enabled.
    expose_provider_resource_id: bool = False
    #: Optional per-task hourly USD rate estimator ``(binding, spec) -> Decimal | None``
    #: used when enforcing hosted-job spend caps. Returning ``None`` marks the
    #: shape unpriced and fails closed when a spend cap is enabled.
    estimate_hourly_rate: (
        Callable[[JobBinding, JobSpec], Decimal | None] | None
    ) = field(default=None, repr=False)
    #: Optional store for per-job short-lived ephemeral secrets.
    secret_store: SecretStore | None = field(default=None, repr=False)
    #: Name prefix used when creating per-job ephemeral secrets.
    secret_prefix: str = DEFAULT_EPHEMERAL_SECRET_PREFIX

    def __post_init__(self) -> None:
        if (
            not isinstance(self.bindings, (list, tuple))
            or not all(
                isinstance(b, ConfiguredJobBinding) for b in self.bindings
            )
            or not isinstance(self.submit_bindings, dict)
            or not isinstance(self.hmac_secret, bytes)
            or len(self.hmac_secret) < 32
            or not callable(self.admit)
            or not (self.job_lifetime is None or callable(self.job_lifetime))
            or not isinstance(self.expose_provider_resource_id, bool)
            or not (
                self.estimate_hourly_rate is None
                or callable(self.estimate_hourly_rate)
            )
        ):
            raise ValueError("Invalid hosted-job server configuration")
        bindings = tuple(self.bindings)
        versions = {(b.binding.id, b.binding.version) for b in bindings}
        if len(versions) != len(bindings) or any(
            not isinstance(k, str)
            or not k
            or type(v) is not int
            or (k, v) not in versions
            for k, v in self.submit_bindings.items()
        ):
            raise ValueError("Invalid hosted-job submission binding versions")
        object.__setattr__(self, "bindings", bindings)
        object.__setattr__(self, "submit_bindings", dict(self.submit_bindings))
        object.__setattr__(
            self, "secret_prefix", validate_secret_prefix(self.secret_prefix)
        )


class _Spec(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)

    command: str | list[str]
    image: str | None = Field(default=None, max_length=2048)
    env_vars: dict[str, str] = Field(default_factory=dict, max_length=256)
    cpu: float = Field(default=1.0, gt=0, le=256)
    memory_mb: int = Field(default=1024, gt=0, le=1048576)
    disk_mb: int | None = Field(default=None, gt=0, le=16777216)
    gpu: str | None = Field(default=None, max_length=128)
    timeout_secs: int = Field(default=3600, gt=0, le=604800)
    allow_internet: bool = True
    labels: dict[str, str] = Field(default_factory=dict, max_length=64)
    workdir: str | None = Field(default=None, max_length=4096)
    backend_options: dict[str, JsonValue] = Field(
        default_factory=dict, max_length=64
    )


class _Submission(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    binding_id: str = Field(min_length=1, max_length=255)
    binding_version: int | None = Field(default=None, ge=1)
    spec: _Spec
    ephemeral_secret: dict[str, str] | None = Field(default=None, repr=False)
    file_set_ids: list[str] = Field(default_factory=list, max_length=64)


def _result_response(
    result: dict | None,
    *,
    safe_reasons: Collection[str] = DEFAULT_FAILURE_REASONS,
) -> dict | None:
    if not isinstance(result, dict):
        return None
    states = {"succeeded", "failed", "cancelled"}
    response = {
        "state": result.get("state")
        if isinstance(result.get("state"), str) and result["state"] in states
        else None,
        "exit_code": result.get("exit_code")
        if type(result.get("exit_code")) is int
        and -(2**31) <= result["exit_code"] < 2**31
        else None,
        "reason": result.get("reason")
        if isinstance(result.get("reason"), str)
        and result["reason"] in safe_reasons
        else None,
    }
    for key in ("started_at", "finished_at"):
        value = result.get(key)
        response[key] = None
        if isinstance(value, str) and len(value) <= 64:
            try:
                parsed = datetime.fromisoformat(value)
                if parsed.tzinfo is not None:
                    response[key] = parsed.isoformat()
            except ValueError:
                pass
    # Multi-task jobs only: the key is absent from a single-task result.
    tasks = bounded_task_summary(result.get("tasks"), safe_reasons)
    if tasks is not None:
        response["tasks"] = tasks
    return response


def _job_response(
    record: HostedJob,
    expose_resource: bool = False,
    *,
    safe_reasons: Collection[str] = DEFAULT_FAILURE_REASONS,
) -> dict:
    # Deliberately not asdict/model_dump: provider identity and metadata never
    # cross this boundary, even if a future adapter adds fields to its snapshot.
    response = {
        "id": record.id,
        "backend": record.binding.backend,
        "phase": record.phase.value,
        "state": record.state
        if record.state in {s.value for s in JobState}
        else None,
        "confidence": record.confidence.value,
        "cancel_requested": record.cancel_requested,
        "error_code": record.error_code
        if record.error_code in _SAFE_ERRORS
        else None,
        "result": _result_response(
            record.terminal_result, safe_reasons=safe_reasons
        )
        if record.phase is JobPhase.TERMINAL
        else None,
    }
    # Only a job whose binding chose among regions: the key is absent from
    # every other job, so its response is exactly the eight keys above.
    if isinstance(record.region, str) and re.fullmatch(
        r"[a-zA-Z0-9_.:-]{1,255}", record.region
    ):
        response["region"] = record.region
    # Only when the host enabled it, and only once the job was verified at
    # the provider (its UID is pinned): a name that was reserved, or sent in
    # a submission whose outcome is unknown, may name nothing there.
    if (
        expose_resource
        and record.uid is not None
        and isinstance(record.resource_name, str)
        and re.fullmatch(r"[A-Za-z0-9_.:/-]{1,1024}", record.resource_name)
    ):
        response["provider_resource_id"] = record.resource_name
    if record.owner_ref is not None:
        response["owner_ref"] = record.owner_ref
    if record.approval_id is not None:
        response["approval_id"] = record.approval_id
    if record.labels:
        response["labels"] = dict(record.labels)
    return response


def _epoch_to_iso(value: float | None) -> str | None:
    if value is None or value <= 0:
        return None
    return datetime.fromtimestamp(value, tz=timezone.utc).isoformat()


def _parse_iso_utc(value: str | None) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _format_cost_usd(value: float | int | Decimal | str | None) -> str | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        dec = Decimal(str(value))
    except Exception:
        return None
    if not dec.is_finite():
        return None
    if dec == 0:
        return "0"
    return format(dec.normalize(), "f")


def _job_usage_item(
    record: HostedJob,
    *,
    safe_reasons: Collection[str] = DEFAULT_FAILURE_REASONS,
    cost_record: dict | None = None,
    now: datetime | None = None,
) -> UsageChangeItem:
    read_now = now if now is not None else datetime.now(timezone.utc)
    result = (
        _result_response(record.terminal_result, safe_reasons=safe_reasons)
        if record.phase is JobPhase.TERMINAL
        else None
    )
    created_at = _epoch_to_iso(record.created_at)
    started_at = (
        (result.get("started_at") if result else None)
        or record.started_at
        or (
            cost_record.get("started_at")
            if isinstance(cost_record, dict)
            else None
        )
    )
    ended_at = result.get("finished_at") if result else None
    updated_at = (
        _epoch_to_iso(record.updated_at)
        or ended_at
        or _epoch_to_iso(record.checked_at)
        or created_at
    )
    start_dt = _parse_iso_utc(started_at)
    end_dt = _parse_iso_utc(ended_at)
    running_secs: float | None = None
    if start_dt is not None:
        if end_dt is not None:
            running_secs = max(0.0, (end_dt - start_dt).total_seconds())
        elif record.phase is not JobPhase.TERMINAL:
            running_secs = max(0.0, (read_now - start_dt).total_seconds())
    tasks = result.get("tasks") if result else None
    if isinstance(tasks, dict) and type(tasks.get("count")) is int:
        task_count = tasks["count"]
    elif (
        isinstance(cost_record, dict)
        and type(cost_record.get("task_count")) is int
        and cost_record["task_count"] > 0
    ):
        task_count = cost_record["task_count"]
    else:
        task_count = 1
    raw_shape: dict = {}
    if record.machine_shape:
        raw_shape = dict(record.machine_shape)
    elif isinstance(cost_record, dict) and isinstance(
        cost_record.get("shape"), dict
    ):
        raw_shape = dict(cost_record["shape"])
    raw_cpu = raw_shape.get("cpu")
    raw_mem = raw_shape.get("memory_mb")
    raw_gpu = raw_shape.get("gpu")
    raw_gpu_count = raw_shape.get("gpu_count")
    machine_shape = MachineShape(
        cpu=float(raw_cpu)
        if isinstance(raw_cpu, (int, float)) and not isinstance(raw_cpu, bool)
        else None,
        memory_mb=int(raw_mem)
        if isinstance(raw_mem, (int, float)) and not isinstance(raw_mem, bool)
        else None,
        gpu=raw_gpu if isinstance(raw_gpu, str) and raw_gpu else None,
        gpu_count=int(raw_gpu_count)
        if isinstance(raw_gpu_count, int)
        and not isinstance(raw_gpu_count, bool)
        and raw_gpu_count > 0
        else None,
    )
    estimated_cost_usd: str | None = None
    if (
        isinstance(cost_record, dict)
        and cost_record.get("finalized_at") is not None
    ):
        cost_payload = cost_record.get("cost")
        if isinstance(cost_payload, dict):
            estimated_cost_usd = _format_cost_usd(cost_payload.get("cost_usd"))
    elif raw_shape or record.hourly_rate_usd is not None:
        live_rate: Decimal | None = None
        if not raw_shape and record.hourly_rate_usd is not None:
            try:
                live_rate = Decimal(str(record.hourly_rate_usd))
            except Exception:
                live_rate = None
        created_dt = _parse_iso_utc(created_at) or read_now
        computed_cost, _, _ = compute_resource_cost(
            kind="job",
            backend=record.binding.backend,
            shape=raw_shape or {"cpu": 1.0, "memory_mb": 1024},
            terminal=record.phase is JobPhase.TERMINAL,
            created_at=created_dt,
            started_at=start_dt,
            finished_at=end_dt,
            now=read_now,
            task_count=task_count,
            live_hourly_rate_usd=live_rate,
            allow_deferred_finalization=False,
        )
        estimated_cost_usd = _format_cost_usd(computed_cost.get("cost_usd"))
    state = (
        record.state if record.state in _VALID_STATES else record.phase.value
    )
    final_state: str | None = None
    if record.phase is JobPhase.TERMINAL:
        final_state = (
            result.get("state")
            if result and result.get("state") is not None
            else (record.state if record.state in _VALID_STATES else None)
        )
    reason = result.get("reason") if result else None
    if reason is None and record.error_code in _SAFE_ERRORS:
        reason = record.error_code
    region = record.region or record.binding.region
    return UsageChangeItem(
        id=record.id,
        kind="job",
        organization_id=record.organization_id,
        owner_ref=record.owner_ref,
        approval_id=record.approval_id,
        labels=dict(record.labels),
        backend=record.binding.backend,
        region=region,
        machine_shape=machine_shape,
        task_count=task_count,
        created_at=created_at,
        started_at=started_at,
        ended_at=ended_at,
        updated_at=updated_at,
        state=state,
        final_state=final_state,
        reason=reason,
        running_secs=running_secs,
        suspended_secs=None,
        estimated_cost_usd=estimated_cost_usd,
        version=record.version,
        change_seq=record.change_seq,
    )


def install_job_routes(
    app: FastAPI,
    store: _SQLiteAuthorityStore | None,
    configuration: HostedJobConfiguration,
    authenticate: Callable[[str | None, str], Principal],
    *,
    repository: JobRepository | None = None,
    audit: Callable[..., object] | None = None,
    token_verifier: TokenVerifier | None = None,
    get_approval_mode: Callable[[str], str] | None = None,
    get_policy: Callable[[str], object] | None = None,
    token_stream_grace_secs: float = DEFAULT_TOKEN_STREAM_GRACE_SECS,
    object_store: ObjectStore | None = None,
    file_set_service: FileSetService | None = None,
    cost_store: CostRecordStore | None = None,
) -> JobService:
    """Install routes sharing the host's existing auth, CSRF, audit, and DB.

    By default the repository is built on ``store``'s SQLite database. Pass a
    ready ``repository`` (and ``store=None``) to use another implementation; it
    must have been built with ``hosted_job_hmac(configuration.hmac_secret)`` on
    the database that owns the organizations ``authenticate`` resolves.
    ``audit`` is the authority's ``record_audit`` for events that are not an
    HTTP request, such as a region choice or a sweep; it defaults to
    ``store``'s.

    Returns the service behind the routes, also set as
    ``app.state.hosted_jobs``, so the host can run its sweeper.
    """
    if not isinstance(configuration, HostedJobConfiguration):
        raise ValueError("Explicit hosted-job server configuration is required")
    if (
        isinstance(token_stream_grace_secs, bool)
        or not isinstance(token_stream_grace_secs, (int, float))
        or not math.isfinite(token_stream_grace_secs)
        or token_stream_grace_secs < 0
    ):
        raise ValueError("token_stream_grace_secs must be non-negative")
    if (store is None) == (repository is None):
        raise ValueError(
            "Exactly one of an authority store or a job repository is required"
        )
    # Snapshot mutable server containers; there is no second path/DB authority.
    bindings = tuple(configuration.bindings)
    versions = dict(configuration.submit_bindings)
    configured = {(b.binding.id, b.binding.version): b for b in bindings}
    secret = configuration.hmac_secret
    admit = configuration.admit
    expose_resource = configuration.expose_provider_resource_id

    if repository is None:
        repository = HostedJobRepository(store.connect, hosted_job_hmac(secret))
    if audit is None and store is not None:
        audit = store.record_audit
    if get_policy is None and store is not None:
        candidate = getattr(store, "get_policy", None)
        if callable(candidate):
            get_policy = candidate
    service = JobService(
        repository,
        bindings,
        audit=audit,
        job_lifetime=configuration.job_lifetime,
        get_policy=get_policy,
        estimate_hourly_rate=configuration.estimate_hourly_rate,
        secret_store=configuration.secret_store,
        secret_prefix=configuration.secret_prefix,
    )

    if (
        file_set_service is None
        and object_store is not None
        and store is not None
    ):
        connect = getattr(store, "connect", None)
        if callable(connect):
            file_set_service = FileSetService(
                FileSetRepository(connect), object_store
            )
    install_fileset_routes(app, authenticate, file_set_service=file_set_service)

    def invoke(operation: Callable):
        try:
            return operation()
        except (ApprovalLimitError, HTTPException):
            raise
        except JobCapExceededError as exc:
            raise HTTPException(
                status_code=exc.status_code, detail=exc.payload()
            ) from None
        except AuthorizationError:
            raise HTTPException(403, "Hosted-job access denied") from None
        except NotFoundError:
            raise HTTPException(404, "Hosted job not found") from None
        except ConflictError:
            raise HTTPException(
                409, "Hosted-job operation conflicts with current state"
            ) from None
        except (
            ValueError,
            SandboxConfigurationError,
            FeatureNotSupportedError,
        ):
            raise HTTPException(422, "Invalid hosted-job request") from None
        except Exception:
            raise HTTPException(
                502, "Hosted-job operation unavailable"
            ) from None

    def attach_output_files(
        principal: Principal, job_id: str, result_payload: dict | None
    ) -> dict | None:
        if result_payload is None:
            return None
        outputs: list[dict] = []
        if file_set_service is not None:
            outputs = file_set_service.list_job_output_files(
                principal.organization_id, job_id
            )
        elif object_store is not None:
            outputs = list_job_outputs_for_store(
                object_store, principal.organization_id, job_id
            )
        if outputs:
            result_payload["output_files"] = outputs
        return result_payload

    effective_cost_store = (
        cost_store
        if cost_store is not None
        else CostRecordStore.from_control_plane_store(store or repository)
    )
    app.state.hosted_job_repository = repository
    app.state.cost_store = effective_cost_store

    def job_response(
        principal: Principal,
        record: HostedJob,
        *,
        spec_shape: dict | None = None,
        task_count: int | None = None,
        allow_deferred_finalization: bool = False,
    ) -> dict:
        reasons = (
            service.failure_reasons_for(principal, record)
            if record.phase is JobPhase.TERMINAL
            else DEFAULT_FAILURE_REASONS
        )
        payload = _job_response(record, expose_resource, safe_reasons=reasons)
        if (
            record.phase is JobPhase.TERMINAL
            and payload.get("result")
            and principal.allows("jobs:result")
        ):
            attach_output_files(principal, record.id, payload["result"])
        entry = job_cost_entry(
            record,
            store=effective_cost_store,
            now=datetime.now(timezone.utc),
            spec_shape=spec_shape,
            task_count=task_count,
            allow_deferred_finalization=allow_deferred_finalization,
        )
        if principal.allows("usage:read"):
            payload["cost"] = entry["cost"]
        return payload

    @app.post("/v1/jobs", status_code=202)
    async def submit(request: Request):
        principal = authenticate(
            request.headers.get("authorization"), "jobs:submit"
        )
        mode = (
            get_approval_mode(principal.organization_id)
            if get_approval_mode is not None
            else "ignored"
        )
        approval: CreateApproval | None = None
        bypassed_approval = False
        if mode in {"accepted", "required"}:
            bearer_claims = getattr(
                request.state, "bearer_approval_claims", None
            )
            x_create_approval = request.headers.get("x-create-approval")
            if bearer_claims is not None:
                if x_create_approval is not None:
                    raise ApprovalLimitError(
                        "approval_invalid",
                        "Provide a create approval in either Authorization or "
                        "X-Create-Approval, not both.",
                        limit="create_approval",
                    )
                approval = parse_create_approval(bearer_claims)
            elif x_create_approval is not None:
                raw_token = x_create_approval.strip()
                if not raw_token:
                    raise ApprovalLimitError(
                        "approval_invalid",
                        "X-Create-Approval header must not be empty.",
                        limit="create_approval",
                    )
                if token_verifier is None:
                    raise ApprovalLimitError(
                        "approval_invalid",
                        "Signed create approval verification is not configured.",
                        limit="create_approval",
                    )
                approval = parse_create_approval(
                    token_verifier.verify(raw_token)
                )
            elif mode == "required":
                if APPROVAL_BYPASS_SCOPE in principal.scopes:
                    bypassed_approval = True
                else:
                    raise ApprovalLimitError(
                        "approval_required",
                        "A signed create approval is required for this organization.",
                        limit="create_approval",
                    )

        has_idempotency_header = "idempotency-key" in request.headers
        raw_key = request.headers.get("idempotency-key", "")
        if approval is not None:
            key = approval.idempotency_key
            if has_idempotency_header and raw_key not in {
                key,
                approval.approval_id,
            }:
                raise HTTPException(
                    409,
                    "Idempotency-Key conflicts with create approval identifier",
                )
        else:
            key = raw_key
            if not re.fullmatch(r"[\x21-\x7e]{1,512}", key):
                raise HTTPException(
                    422, "A bounded Idempotency-Key header is required"
                )
        data = bytearray()
        async for chunk in request.stream():
            if len(data) + len(chunk) > _MAX_REQUEST_BYTES:
                raise HTTPException(413, "Hosted-job request is too large")
            data.extend(chunk)
        try:

            def reject_constant(_: str):
                raise ValueError("Non-finite JSON number")

            # Reject non-JSON numeric constants too (including inside options).
            body = _Submission.model_validate(
                json.loads(data, parse_constant=reject_constant)
            )
            spec = JobSpec(**body.spec.model_dump())
            if COMMON_RESERVED_OPTIONS.intersection(spec.backend_options):
                raise ValueError()
        except Exception:
            raise HTTPException(422, "Invalid hosted-job request") from None
        active_version = versions.get(body.binding_id)
        pinned_replay = False
        if (
            body.binding_version is None
            or body.binding_version == active_version
        ):
            version = active_version
            binding = configured.get((body.binding_id, version))
            if (
                binding is None
                or principal.organization_id not in binding.organizations
            ):
                raise HTTPException(403, "Hosted-job binding not allowed")
        else:
            version = body.binding_version
            binding = configured.get((body.binding_id, version))
            if binding is None:
                raise HTTPException(422, "Invalid hosted-job binding version")
            if principal.organization_id not in binding.organizations:
                raise HTTPException(403, "Hosted-job binding not allowed")
            pinned_replay = True

        merged_labels: dict[str, str] | None = None
        if approval is not None:
            raw_machine_type = spec.backend_options.get("machine_type")
            raw_task_count = spec.backend_options.get("task_count")
            explicit_timeout = (
                body.spec.timeout_secs
                if "timeout_secs" in body.spec.model_fields_set
                else None
            )
            effective_timeout = enforce_approval_limits(
                approval,
                resource_kind="job",
                organization_id=principal.organization_id,
                raw_body=bytes(data),
                backend=binding.binding.backend,
                cpu=spec.cpu,
                memory_mb=spec.memory_mb,
                gpu=spec.gpu,
                machine_type=(
                    raw_machine_type
                    if isinstance(raw_machine_type, str)
                    else None
                ),
                image=spec.image,
                timeout_secs=explicit_timeout,
                task_count=(
                    raw_task_count
                    if isinstance(raw_task_count, int)
                    and not isinstance(raw_task_count, bool)
                    else None
                ),
            )
            if effective_timeout is not None and explicit_timeout is None:
                spec.timeout_secs = effective_timeout
            merged_labels = merge_approval_labels(spec.labels, approval.labels)
            spec.labels = merged_labels

        def dispatch():
            if bypassed_approval and audit is not None:
                audit(
                    principal.organization_id,
                    api_key_id=(
                        None
                        if principal.api_key_id.startswith("tok:")
                        else principal.api_key_id
                    ),
                    action="approval.bypass",
                    outcome="success",
                    resource_type="hosted_job",
                    resource_id=body.binding_id,
                    details={"resource_kind": "job", "mode": mode},
                    created_at=datetime.now(timezone.utc).isoformat(),
                )
            if pinned_replay:
                try:
                    existing = repository.find(principal.organization_id, key)
                except NotFoundError:
                    raise ValueError(
                        "Retired binding version is only allowed for replay"
                    ) from None
                if (
                    existing.binding.id != body.binding_id
                    or existing.binding.version != version
                ):
                    raise ConflictError(
                        "Idempotency key has a different request"
                    )
            try:
                allowed = admit(principal, binding.binding, copy.deepcopy(spec))
            except Exception:
                allowed = False
            if allowed is not True:
                raise AuthorizationError()
            file_set_digests: list[tuple[str, str]] | None = None
            staged_files: list[dict] | None = None
            if body.file_set_ids:
                if file_set_service is None:
                    raise HTTPException(
                        422,
                        "Object storage is not configured for file_set_ids.",
                    )
                try:
                    file_set_digests = file_set_service.resolve_for_job(
                        principal.organization_id, body.file_set_ids
                    )
                    stage_ttl = min(max(spec.timeout_secs + 600, 3600), 604800)
                    staged_files = file_set_service.build_job_staging_manifest(
                        principal.organization_id,
                        body.file_set_ids,
                        expires_in_secs=stage_ttl,
                    )
                except NotFoundError as exc:
                    raise HTTPException(404, str(exc)) from None
                except ConflictError as exc:
                    raise HTTPException(409, str(exc)) from None
                except ValueError as exc:
                    raise HTTPException(422, str(exc)) from None
            spec_dump = body.spec.model_dump()
            spec_shape = extract_shape(spec_dump)
            backend_opts = spec_dump.get("backend_options")
            raw_tasks = (
                backend_opts.get("task_count")
                if isinstance(backend_opts, dict)
                else None
            )
            if raw_tasks is None:
                raw_tasks = spec_dump.get("tasks") or spec_dump.get(
                    "task_count"
                )
            spec_task_count = (
                int(raw_tasks)
                if isinstance(raw_tasks, int)
                and not isinstance(raw_tasks, bool)
                and raw_tasks > 0
                else 1
            )
            return job_response(
                principal,
                service.submit(
                    principal,
                    spec,
                    idempotency_key=key,
                    binding_id=body.binding_id,
                    binding_version=version,
                    owner_ref=approval.owner_ref if approval else None,
                    approval_id=approval.approval_id if approval else None,
                    labels=merged_labels,
                    max_lifetime_secs=(
                        approval.limits.max_lifetime_secs if approval else None
                    ),
                    ephemeral_secret=body.ephemeral_secret,
                    file_set_digests=file_set_digests,
                    staged_files=staged_files,
                ),
                spec_shape=spec_shape,
                task_count=spec_task_count,
                allow_deferred_finalization=True,
            )

        return await run_in_threadpool(invoke, dispatch)

    @app.get("/v1/jobs")
    def find_or_list_jobs(request: Request):
        principal = authenticate(
            request.headers.get("authorization"), "jobs:read"
        )
        # When Idempotency-Key is present, preserve lookup-by-key unchanged:
        # the key travels only in a header, never in a URL.
        if "idempotency-key" in request.headers:
            key = request.headers.get("idempotency-key", "")
            if not re.fullmatch(r"[\x21-\x7e]{1,512}", key):
                raise HTTPException(
                    422, "A bounded Idempotency-Key header is required"
                )
            return invoke(
                lambda: job_response(principal, service.find(principal, key))
            )
        if set(request.query_params.keys()) - _LIST_QUERY_PARAMS:
            raise HTTPException(422, "Invalid hosted-job query parameters")
        raw_phase = request.query_params.get("phase")
        phase: JobPhase | None = None
        if raw_phase is not None:
            try:
                phase = JobPhase(raw_phase)
            except ValueError:
                raise HTTPException(422, "Invalid hosted-job phase") from None
        state = request.query_params.get("state")
        if state is not None and state not in _VALID_STATES:
            raise HTTPException(422, "Invalid hosted-job state")
        backend = request.query_params.get("backend")
        if backend is not None and not re.fullmatch(
            r"[A-Za-z0-9_.-]{1,255}", backend
        ):
            raise HTTPException(422, "Invalid hosted-job backend")
        raw_limit = request.query_params.get("limit", str(DEFAULT_LIST_LIMIT))
        if (
            not re.fullmatch(r"[0-9]{1,3}", raw_limit)
            or not 1 <= int(raw_limit) <= MAX_LIST_LIMIT
        ):
            raise HTTPException(
                422, f"List limit must be between 1 and {MAX_LIST_LIMIT}"
            )
        limit = int(raw_limit)
        raw_cursor = request.query_params.get("cursor")
        keyset = _decode_cursor(raw_cursor) if raw_cursor is not None else None

        def list_page():
            items, next_keyset = service.list(
                principal,
                phase=phase,
                state=state,
                backend=backend,
                limit=limit,
                cursor=keyset,
            )
            return {
                "items": [job_response(principal, rec) for rec in items],
                "next_cursor": _encode_cursor(next_keyset)
                if next_keyset is not None
                else None,
            }

        return invoke(list_page)

    @app.get("/v1/jobs/{job_id}/wait")
    async def wait_job(job_id: str, request: Request):
        principal = authenticate(
            request.headers.get("authorization"), "jobs:read"
        )
        if set(request.query_params.keys()) - _WAIT_QUERY_PARAMS:
            raise HTTPException(422, "Invalid hosted-job query parameters")
        timeout_secs = _parse_bounded_float(
            request.query_params.get("timeout_secs", "30"),
            minimum=0.0,
            maximum=MAX_SERVER_WAIT_SECS,
            message=f"timeout_secs must be between 0 and {int(MAX_SERVER_WAIT_SECS)}",
        )
        poll_interval_secs = _parse_bounded_float(
            request.query_params.get("poll_interval_secs", "1"),
            minimum=MIN_WAIT_POLL_INTERVAL_SECS,
            maximum=MAX_WAIT_POLL_INTERVAL_SECS,
            message=(
                f"poll_interval_secs must be between "
                f"{MIN_WAIT_POLL_INTERVAL_SECS} and {MAX_WAIT_POLL_INTERVAL_SECS}"
            ),
        )
        return await run_in_threadpool(
            invoke,
            lambda: job_response(
                principal,
                service.wait(
                    principal,
                    job_id,
                    timeout_secs=timeout_secs,
                    poll_interval_secs=poll_interval_secs,
                ),
            ),
        )

    @app.get("/v1/jobs/{job_id}/logs/stream")
    async def stream_logs(job_id: str, request: Request):
        principal = authenticate(
            request.headers.get("authorization"), "jobs:logs"
        )
        if set(request.query_params.keys()) - _STREAM_QUERY_PARAMS:
            raise HTTPException(422, "Invalid hosted-job query parameters")
        raw_tail = request.query_params.get("tail", "1000")
        if not re.fullmatch(r"[0-9]{1,4}", raw_tail) or int(raw_tail) > 1000:
            raise HTTPException(422, "Log tail must be between 0 and 1000")
        raw_follow = request.query_params.get("follow", "false").lower()
        if raw_follow in {"true", "1"}:
            follow = True
        elif raw_follow in {"false", "0"}:
            follow = False
        else:
            raise HTTPException(422, "Log follow must be a boolean")
        token_claims = getattr(request.state, "token_claims", None)
        deadline: float | None = None
        if token_claims is not None and token_claims.expires_at is not None:
            deadline = float(token_claims.expires_at) + float(
                token_stream_grace_secs
            )
        expiry_frame = (
            "event: token_expired\n"
            f"data: {json.dumps({'code': 'token_expired', 'message': 'Token has expired; reconnect with a fresh token.'})}\n\n"
        )
        stop_event = threading.Event()

        def _open_stream():
            streamer = service.stream_logs
            if _accepts_stop_event(streamer):
                return streamer(
                    principal,
                    job_id,
                    tail=int(raw_tail),
                    follow=follow,
                    stop_event=stop_event,
                )
            return streamer(
                principal, job_id, tail=int(raw_tail), follow=follow
            )

        chunks = await run_in_threadpool(invoke, _open_stream)

        def _close_chunks_safely() -> None:
            close = getattr(chunks, "close", None)
            if callable(close):
                with suppress(Exception):
                    close()

        async def event_stream():
            pending_task: asyncio.Task[object] | None = None
            iterator_busy = False
            try:
                while True:
                    if deadline is not None and deadline - time.time() <= 0:
                        stop_event.set()
                        yield expiry_frame
                        return
                    pending_task = asyncio.create_task(
                        run_in_threadpool(_next_stream_chunk, chunks)
                    )
                    iterator_busy = True
                    if deadline is not None:
                        remaining = max(0.0, deadline - time.time())
                        done, _ = await asyncio.wait(
                            {pending_task}, timeout=remaining
                        )
                        if pending_task not in done:
                            stop_event.set()
                            done, _ = await asyncio.wait(
                                {pending_task}, timeout=0.5
                            )
                            if pending_task in done:
                                iterator_busy = False
                                with suppress(Exception):
                                    pending_task.result()
                            yield expiry_frame
                            return
                        chunk = pending_task.result()
                        iterator_busy = False
                    else:
                        chunk = await pending_task
                        iterator_busy = False
                    if chunk is _STREAM_END:
                        yield f"event: done\ndata: {json.dumps({'done': True})}\n\n"
                        return
                    yield f"data: {json.dumps({'chunk': chunk})}\n\n"
            except Exception:
                yield f"event: error\ndata: {json.dumps({'error': 'logs_unavailable'})}\n\n"
            finally:
                stop_event.set()
                if iterator_busy and pending_task is not None:
                    if not pending_task.done():
                        with suppress(asyncio.CancelledError):
                            await asyncio.wait({pending_task}, timeout=0.5)
                    if pending_task.done():
                        iterator_busy = False
                        with suppress(Exception):
                            pending_task.result()
                    else:

                        def _deferred_close(task: asyncio.Task[object]) -> None:
                            with suppress(Exception):
                                task.result()
                            _close_chunks_safely()

                        pending_task.add_done_callback(_deferred_close)
                if not iterator_busy:
                    _close_chunks_safely()

        return StreamingResponse(
            event_stream(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-store",
                "X-Accel-Buffering": "no",
            },
        )

    @app.get("/v1/jobs/{job_id}")
    def get_job(job_id: str, request: Request):
        principal = authenticate(
            request.headers.get("authorization"), "jobs:read"
        )
        return invoke(
            lambda: job_response(principal, service.get(principal, job_id))
        )

    @app.get("/v1/jobs/{job_id}/result")
    def result(job_id: str, request: Request):
        principal = authenticate(
            request.headers.get("authorization"), "jobs:result"
        )

        def read_result():
            terminal = service.result(principal, job_id)
            if terminal is None:
                return {"result": None}
            record = repository.get(principal.organization_id, job_id)
            result_payload = _result_response(
                terminal,
                safe_reasons=service.failure_reasons_for(principal, record),
            )
            attach_output_files(principal, job_id, result_payload)
            return {"result": result_payload}

        return invoke(read_result)

    @app.get("/v1/jobs/{job_id}/logs")
    def logs(job_id: str, request: Request):
        principal = authenticate(
            request.headers.get("authorization"), "jobs:logs"
        )
        raw_tail = request.query_params.get("tail", "1000")
        if not re.fullmatch(r"[0-9]{1,4}", raw_tail) or int(raw_tail) > 1000:
            raise HTTPException(422, "Log tail must be between 0 and 1000")
        return invoke(
            lambda: {"logs": service.logs(principal, job_id, int(raw_tail))}
        )

    @app.post("/v1/jobs/{job_id}/cancel")
    def cancel(job_id: str, request: Request):
        principal = authenticate(
            request.headers.get("authorization"), "jobs:cancel"
        )
        return invoke(
            lambda: job_response(principal, service.cancel(principal, job_id))
        )

    @app.get("/v1/usage/jobs", response_model=UsageChangePage)
    def list_job_usage_changes(
        request: Request,
        cursor: Annotated[str | None, Query()] = None,
        limit: Annotated[
            int, Query(ge=1, le=MAX_USAGE_LIMIT)
        ] = DEFAULT_USAGE_LIMIT,
    ) -> UsageChangePage:
        principal = authenticate(
            request.headers.get("authorization"), "usage:read"
        )
        reject_per_resource_token(request, principal)
        if set(request.query_params.keys()) - _USAGE_LIST_QUERY_PARAMS:
            raise HTTPException(422, "Invalid hosted-job query parameters")
        try:
            keyset = decode_usage_cursor(cursor) if cursor is not None else None
        except ValueError:
            raise HTTPException(422, "Invalid pagination cursor") from None

        def list_page() -> UsageChangePage:
            items, next_keyset, has_more = service.list_usage_changes(
                principal, limit=limit, cursor=keyset
            )
            now = datetime.now(timezone.utc)
            usage_items = [
                _job_usage_item(
                    rec,
                    safe_reasons=(
                        service.failure_reasons_for(principal, rec)
                        if rec.phase is JobPhase.TERMINAL
                        else DEFAULT_FAILURE_REASONS
                    ),
                    cost_record=effective_cost_store.get(
                        principal.organization_id, "job", rec.id
                    ),
                    now=now,
                )
                for rec in items
            ]
            return UsageChangePage(
                items=usage_items,
                next_cursor=encode_usage_cursor(next_keyset[0], next_keyset[1])
                if next_keyset is not None
                else None,
                has_more=has_more,
            )

        return invoke(list_page)

    app.state.hosted_jobs = service
    return service
