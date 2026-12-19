"""FastAPI transport for the sandbox control plane."""

from __future__ import annotations

import asyncio
import csv
import dataclasses
import io
import json
import logging
import secrets
import time
from collections import defaultdict
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from contextvars import ContextVar
from datetime import datetime
from decimal import Decimal
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any, Literal

from fastapi import (
    FastAPI,
    Header,
    HTTPException,
    Query,
    Request,
    Response,
    status,
)
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, model_validator

from bespokelabs.sandbox.authority.approvals import (
    APPROVAL_BYPASS_SCOPE,
    ApprovalLimitError,
    CreateApproval,
    ExtendApproval,
    enforce_extend_approval,
    is_create_approval_claims,
    is_extend_approval_claims,
    parse_create_approval,
    parse_extend_approval,
)
from bespokelabs.sandbox.authority.scopes import (
    DEFAULT_TOKEN_STREAM_GRACE_SECS,
)
from bespokelabs.sandbox.authority.tokens import looks_like_jwt
from bespokelabs.sandbox.common.cost_tracking import (
    DEFAULT_COST_LIMIT,
    MAX_COST_LIMIT,
    CostRecordStore,
    query_costs,
    sandbox_cost_entry,
)
from bespokelabs.sandbox.common.filesets import (
    FileSetService,
    build_sqlite_fileset_service,
    install_fileset_routes,
)
from bespokelabs.sandbox.common.http import (
    add_security_headers,
    audit_outcome,
    bearer,
    install_exception_handlers,
    job_route_action,
    matched_route_template,
    path_job_mutation_action,
    reject_per_resource_token,
    token_scopes_for_request,
)
from bespokelabs.sandbox.common.object_store import ObjectStore
from bespokelabs.sandbox.common.usage import (
    DEFAULT_USAGE_LIMIT,
    MAX_USAGE_LIMIT,
    UsageChangePage,
    decode_usage_cursor,
    encode_usage_cursor,
)
from bespokelabs.sandbox.exceptions import (
    FeatureNotSupportedError,
    SandboxConfigurationError,
)
from bespokelabs.sandbox.sandboxes.errors import (
    AuthenticationError,
    FileTooLargeError,
    ImageBuildError,
)
from bespokelabs.sandbox.sandboxes.images import ImageService
from bespokelabs.sandbox.sandboxes.images_api import install_image_routes
from bespokelabs.sandbox.sandboxes.labels import (
    MAX_LABELS,
    parse_label_selector,
    validate_labels,
)
from bespokelabs.sandbox.sandboxes.metrics import PROMETHEUS_CONTENT_TYPE
from bespokelabs.sandbox.sandboxes.models import Principal, SandboxRecord
from bespokelabs.sandbox.sandboxes.policy import MAX_POLICY_COUNT
from bespokelabs.sandbox.sandboxes.router import (
    NoBackendCapacityError,
    NoEligibleBackendError,
)
from bespokelabs.sandbox.sandboxes.security import (
    decode_cursor,
    encode_cursor,
)
from bespokelabs.sandbox.sandboxes.service import (
    MAX_KEY_ROTATION_OVERLAP_SECS,
    SandboxService,
)
from bespokelabs.sandbox.types import NetworkPolicy

if TYPE_CHECKING:
    from bespokelabs.sandbox.authority.tokens import TokenVerifier
    from bespokelabs.sandbox.jobs.api import HostedJobConfiguration
    from bespokelabs.sandbox.jobs.interfaces import JobRepository

# Largest file one read or write request may carry. Files are buffered whole
# in the service, so this bounds its memory per request.
MAX_FILE_BYTES = 16 * 1024 * 1024
_SandboxPath = Annotated[str, Query(min_length=1, max_length=4096)]
_AUDITED_READS = frozenset(
    {
        "sandbox.list_files",
        "sandbox.read_file",
        "usage.list_sandboxes",
        "usage.list_jobs",
    }
)

_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")
_CSV_NUMERIC_COLUMNS = frozenset(
    {
        "quantity",
        "provider_cost_usd",
        "customer_cost_usd",
        "billable_seconds",
        "estimated_cost_usd",
        "provider_reported_cost_usd",
        "effective_cost_usd",
        "runtime_seconds",
        "provider_delta_usd",
        "customer_delta_usd",
    }
)


class OrganizationCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)


class APIKeyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    scopes: list[str] = Field(default_factory=lambda: ["*"])
    expires_at: datetime | None = None


class APIKeyRotateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    overlap_secs: int = Field(
        default=3600, ge=0, le=MAX_KEY_ROTATION_OVERLAP_SECS
    )
    name: str | None = Field(default=None, min_length=1, max_length=200)


class NetworkPolicyRequest(BaseModel):
    """Validated JSON representation of the SDK egress policy."""

    model_config = ConfigDict(extra="forbid")

    mode: Literal["public", "none", "allowlist"] = "public"
    domains: list[str] = Field(default_factory=list)
    cidrs: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_policy(self) -> NetworkPolicyRequest:
        try:
            self.to_policy()
        except SandboxConfigurationError as exc:
            raise ValueError(exc.message) from exc
        return self

    def to_policy(self) -> NetworkPolicy:
        return NetworkPolicy(
            mode=self.mode, domains=tuple(self.domains), cidrs=tuple(self.cidrs)
        )


class SandboxCreate(BaseModel):
    backend: str | None = None
    placement: dict[str, Any] | None = None
    preset: str | None = None
    cpu: float | None = Field(default=None, gt=0)
    memory_mb: int | None = Field(default=None, gt=0)
    disk_mb: int | None = Field(default=None, gt=0)
    gpu: str | None = None
    timeout_secs: int | None = Field(default=None, gt=0)
    idle_timeout_secs: int | None = Field(default=None, ge=60)
    image: str | None = None
    image_id: str | None = None
    env_vars: dict[str, str] | None = None
    allow_internet: bool | None = None
    network: NetworkPolicyRequest | None = None
    app_name: str | None = None
    template: str | None = None
    snapshot_id: str | None = None
    memory_snapshot: bool | None = None
    workdir: str | None = None
    docker: bool | None = None
    nested_containers: bool | None = None
    allowed_hosts: list[str] | None = None
    volumes: list[dict[str, Any]] | None = None
    build_context_url: str | None = None
    dockerfile_path: str | None = None
    context_sha256: str | None = None
    git_repo: str | None = None
    git_ref: str | None = None
    labels: dict[str, str] | None = None

    @model_validator(mode="after")
    def validate_sandbox_labels(self) -> SandboxCreate:
        validate_labels(self.labels)
        return self


class SandboxCopyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    labels: dict[str, str] | None = None
    timeout_secs: int | None = Field(default=None, gt=0)
    idle_timeout_secs: int | None = Field(default=None, ge=60)
    kind: Literal["filesystem", "memory"] | None = None

    @model_validator(mode="after")
    def validate_copy_labels(self) -> SandboxCopyRequest:
        validate_labels(self.labels)
        return self


class ImageBuildRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    backend: str = Field(min_length=1, max_length=100)
    build_context_url: str = Field(min_length=1, max_length=2048)
    dockerfile_path: str = Field(
        default="Dockerfile", min_length=1, max_length=512
    )
    context_sha256: str | None = None


class LabelSelector(BaseModel):
    model_config = ConfigDict(extra="forbid")

    labels: dict[str, str] = Field(min_length=1)

    @model_validator(mode="after")
    def validate_selector(self) -> LabelSelector:
        validate_labels(self.labels, allow_reserved=True)
        return self


class OrganizationPolicyUpdate(BaseModel):
    max_concurrent_sandboxes: int | None = Field(default=None, ge=0)
    hourly_spend_limit_usd: Decimal | None = Field(default=None, ge=0)
    daily_spend_limit_usd: Decimal | None = Field(default=None, ge=0)
    allowed_backends: list[str] | None = None
    allowed_gpu_types: list[str] | None = None
    max_sandbox_lifetime_secs: int | None = Field(default=None, gt=0)
    create_approval_mode: Literal["ignored", "accepted", "required"] = "ignored"
    max_concurrent_jobs: int | None = Field(
        default=None, ge=0, le=MAX_POLICY_COUNT
    )
    max_concurrent_job_gpus: int | None = Field(
        default=None, ge=0, le=MAX_POLICY_COUNT
    )
    max_job_spend_hourly_usd: Decimal | None = Field(default=None, ge=0)
    max_job_spend_daily_usd: Decimal | None = Field(default=None, ge=0)


class DashboardLogin(BaseModel):
    api_key: str = Field(min_length=1, max_length=512)


class AlertConfigurationUpdate(BaseModel):
    budget_threshold_percent: int | None = Field(default=None, ge=1, le=100)
    repeated_failures_count: int | None = Field(default=None, ge=1)
    repeated_failures_window_minutes: int = Field(default=60, ge=1, le=10080)
    provider_degradation_enabled: bool = True
    long_running_secs: int | None = Field(default=None, ge=1)
    failed_cleanup_enabled: bool = True
    unexpected_exit_enabled: bool = True
    stale_observation_secs: int | None = Field(default=None, ge=1)


class WebhookCreateRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    event_types: list[str] | None = None


class RetentionPolicyUpdate(BaseModel):
    operational_days: int = Field(default=90, ge=1, le=3650)
    audit_days: int = Field(default=365, ge=1, le=3650)
    snapshot_retention_days: int | None = Field(default=None, ge=1, le=3650)


class AgentRequest(BaseModel):
    prompt: str = Field(min_length=1)
    harness: Literal[
        "claude-code", "opencode", "grok", "codex", "antigravity"
    ] = "claude-code"
    model: str | None = None
    command: str | None = None
    extra_args: list[str] | None = None
    resume: bool = False


class ExecuteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str | None = None
    language: str = "python"
    command: str | None = None
    args: list[str] | None = None

    @model_validator(mode="after")
    def validate_operation(self) -> ExecuteRequest:
        if (self.code is None) == (self.command is None):
            raise ValueError("provide exactly one of code or command")
        return self


class SnapshotCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["filesystem", "memory"] | None = None
    memory: bool | None = None

    @model_validator(mode="after")
    def validate_snapshot_kind(self) -> SnapshotCreate:
        if self.memory is not None:
            resolved: Literal["filesystem", "memory"] = (
                "memory" if self.memory else "filesystem"
            )
            if self.kind is not None and self.kind != resolved:
                raise ValueError(
                    "conflicting snapshot options: kind and memory disagree"
                )
        return self


class PortExpose(BaseModel):
    model_config = ConfigDict(extra="forbid")

    port: int = Field(ge=1, le=65535, strict=True)


class ResolveQuarantineRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Literal["terminate", "dismiss"]
    evidence: str = Field(min_length=1, max_length=2000)


def _sandbox_response(record: SandboxRecord) -> dict[str, Any]:
    result = dataclasses.asdict(record)
    result.pop("organization_id")
    if result.get("account") is None:
        result.pop("account", None)
    if result.get("error"):
        result["error"] = "Sandbox operation failed."
    return result


def _if_match_version(value: str | None) -> int | None:
    if value is None:
        return None
    normalized = value.strip().removeprefix("W/").strip('"')
    try:
        version = int(normalized)
    except ValueError as exc:
        raise ValueError("If-Match must contain a sandbox version") from exc
    if version < 1:
        raise ValueError("If-Match must contain a positive sandbox version")
    return version


def _spreadsheet_safe_csv_rows(
    columns: list[str], rows: list[dict]
) -> list[dict]:
    """Neutralize formula-like text while preserving numeric CSV fields."""
    safe_rows = []
    for row in rows:
        safe_row = dict(row)
        for column in columns:
            value = safe_row.get(column)
            if (
                column not in _CSV_NUMERIC_COLUMNS
                and isinstance(value, str)
                and value.startswith(_CSV_FORMULA_PREFIXES)
            ):
                safe_row[column] = f"'{value}"
        safe_rows.append(safe_row)
    return safe_rows


class SandboxFileExportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    path: str = Field(min_length=1, max_length=4096)
    archive: bool = False
    max_bytes: int | None = Field(default=None, ge=1)
    expires_in_secs: int = Field(default=900, ge=60, le=86400)


class SandboxFileImportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    path: str = Field(min_length=1, max_length=4096)
    size_bytes: int = Field(ge=0)
    sha256: str = Field(min_length=64, max_length=64)
    is_archive: bool = False
    content_type: str = Field(
        default="application/octet-stream", min_length=1, max_length=255
    )
    expires_in_secs: int = Field(default=900, ge=60, le=3600)


def create_app(
    control_plane: SandboxService,
    *,
    admin_token: str | None = None,
    session_cookie_secure: bool = True,
    enable_local_dashboard_login: bool = False,
    enable_metrics_endpoint: bool = False,
    session_ttl_seconds: int = 8 * 60 * 60,
    hosted_job_configuration: HostedJobConfiguration | None = None,
    job_repository: JobRepository | None = None,
    on_shutdown: Callable[[], None] | None = None,
    max_file_bytes: int = MAX_FILE_BYTES,
    readiness_check: Callable[[], None] | None = None,
    readiness_timeout_secs: float = 5.0,
    token_verifier: TokenVerifier | None = None,
    token_stream_grace_secs: float = DEFAULT_TOKEN_STREAM_GRACE_SECS,
    image_service: ImageService | None = None,
    object_store: ObjectStore | None = None,
    file_set_service: FileSetService | None = None,
) -> FastAPI:
    """Create an HTTP API around an initialized control-plane service."""
    dashboard_dir = Path(__file__).with_name("static")

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        control_plane.start_supervision()
        try:
            yield
        finally:
            control_plane.close()
            if on_shutdown is not None:
                on_shutdown()

    app = FastAPI(
        title="Bespoke Sandbox Control Plane",
        version="0.1.0",
        lifespan=lifespan,
    )
    app.mount(
        "/dashboard/assets",
        StaticFiles(directory=dashboard_dir),
        name="dashboard-assets",
    )
    request_auth: ContextVar[dict] = ContextVar("request_auth")

    def record_request_audit(
        principal: Principal,
        *,
        action: str,
        outcome: str = "success",
        session_id: str | None = None,
        resource_type: str | None = None,
        resource_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        token_claims = request_auth.get({}).get("token_claims")
        if token_claims is not None:
            merged_details = dict(details or {})
            merged_details.update(
                {
                    "token_id": token_claims.token_id,
                    "key_id": token_claims.key_id,
                    "issuer": token_claims.issuer,
                }
            )
            control_plane.store.record_audit(
                principal.organization_id,
                api_key_id=None,
                session_id=session_id,
                action=action,
                outcome=outcome,
                resource_type=resource_type,
                resource_id=resource_id,
                details=merged_details,
                created_at=control_plane._now().isoformat(),
            )
            return
        control_plane.record_audit(
            principal,
            action=action,
            outcome=outcome,
            session_id=session_id,
            resource_type=resource_type,
            resource_id=resource_id,
            details=details,
        )

    def job_mutation_action(request: Request) -> str | None:
        # CSRF is checked before routing, so route metadata is not available yet.
        if hosted_job_configuration is None:
            return None
        return path_job_mutation_action(request)

    def audit_action(request: Request) -> str:
        mutation = job_mutation_action(request)
        if mutation is not None:
            return mutation
        if request.url.path.startswith(("/v1/jobs", "/v1/file-sets")):
            return job_route_action(request)
        route = request.scope.get("route")
        template = getattr(route, "path", request.url.path)
        names = {
            ("POST", "/v1/sandboxes"): "sandbox.create",
            ("DELETE", "/v1/sandboxes/{sandbox_id}"): "sandbox.terminate",
            ("POST", "/v1/sandboxes/terminate"): "sandbox.terminate_by_labels",
            (
                "POST",
                "/v1/sandboxes/bulk-terminate",
            ): "sandbox.bulk_terminate",
            ("POST", "/v1/sandboxes/{sandbox_id}/copy"): "sandbox.copy",
            ("POST", "/v1/sandboxes/{sandbox_id}/execute"): "sandbox.execute",
            (
                "POST",
                "/v1/sandboxes/{sandbox_id}/executions/{exec_id}/cancel",
            ): "sandbox.cancel_execution",
            ("POST", "/v1/images/build"): "image.build",
            (
                "POST",
                "/v1/sandboxes/{sandbox_id}/heartbeat",
            ): "sandbox.heartbeat",
            (
                "POST",
                "/v1/sandboxes/{sandbox_id}/extend",
            ): "sandbox.extend",
            ("POST", "/v1/sandboxes/{sandbox_id}/attach"): "sandbox.attach",
            ("GET", "/v1/sandboxes/{sandbox_id}/files"): "sandbox.list_files",
            (
                "GET",
                "/v1/sandboxes/{sandbox_id}/files/content",
            ): "sandbox.read_file",
            (
                "PUT",
                "/v1/sandboxes/{sandbox_id}/files/content",
            ): "sandbox.write_file",
            (
                "POST",
                "/v1/sandboxes/{sandbox_id}/files/export",
            ): "sandbox.export_file",
            (
                "POST",
                "/v1/sandboxes/{sandbox_id}/files/import",
            ): "sandbox.import_file",
            (
                "POST",
                "/v1/sandboxes/{sandbox_id}/files/import/{transfer_id}/apply",
            ): "sandbox.import_file_apply",
            (
                "POST",
                "/v1/sandboxes/{sandbox_id}/snapshots",
            ): "sandbox.snapshot",
            ("DELETE", "/v1/snapshots/{snapshot_id}"): "snapshot.delete",
            ("POST", "/v1/sandboxes/{sandbox_id}/suspend"): "sandbox.suspend",
            ("POST", "/v1/sandboxes/{sandbox_id}/wake"): "sandbox.wake",
            ("POST", "/v1/sandboxes/{sandbox_id}/resume"): "sandbox.resume",
            ("POST", "/v1/sandboxes/{sandbox_id}/ports"): "sandbox.expose_port",
            (
                "PUT",
                "/v1/sandboxes/{sandbox_id}/network",
            ): "sandbox.set_network",
            ("PUT", "/v1/policies/current"): "policy.update",
            (
                "POST",
                "/v1/providers/{backend}/health-check",
            ): "provider.health_check",
            ("POST", "/v1/reconciliation/{backend}"): "provider.reconcile",
            ("POST", "/v1/api-keys"): "api_key.create",
            ("POST", "/v1/api-keys/{key_id}/rotate"): "api_key.rotate",
            ("DELETE", "/v1/api-keys/{key_id}"): "api_key.revoke",
            ("PUT", "/v1/alerts/configuration"): "alerts.configure",
            ("PUT", "/v1/retention/current"): "retention.configure",
            ("POST", "/v1/retention/apply"): "retention.apply",
            ("GET", "/v1/usage/sandboxes"): "usage.list_sandboxes",
            ("GET", "/v1/usage/jobs"): "usage.list_jobs",
        }
        return names.get(
            (request.method, template), f"{request.method.lower()} {template}"
        )

    @app.middleware("http")
    async def security_middleware(request: Request, call_next):
        started = time.monotonic()
        state: dict = {"request": request}
        context_token = request_auth.set(state)
        try:
            cookie = request.cookies.get("bespoke_dashboard_session")
            if cookie:
                try:
                    principal, session_id = (
                        control_plane.store.authenticate_web_session(
                            cookie, timestamp=control_plane._now().isoformat()
                        )
                    )
                except AuthenticationError:
                    pass
                else:
                    state["principal"] = principal
                    state["session_id"] = session_id
            is_login = (
                request.method == "POST"
                and request.url.path == "/v1/dashboard/session"
            )
            supplied_admin = request.headers.get("X-Control-Plane-Admin")
            # Only organization bootstrap authenticates with the legacy admin token.
            admin_authenticated = (
                request.method == "POST"
                and request.url.path == "/v1/organizations"
                and admin_token is not None
                and supplied_admin is not None
                and secrets.compare_digest(
                    supplied_admin.encode(), admin_token.encode()
                )
            )
            if (
                state.get("session_id")
                and not request.headers.get("Authorization")
                and not admin_authenticated
                and request.method in {"POST", "PUT", "PATCH", "DELETE"}
                and not is_login
                and not control_plane.store.validate_session_csrf(
                    state["session_id"], request.headers.get("X-CSRF-Token")
                )
            ):
                action = job_mutation_action(request)
                if action is not None:
                    control_plane.record_audit(
                        state["principal"],
                        action=action,
                        outcome="denied",
                        session_id=state["session_id"],
                        resource_type="http_route",
                        resource_id=action,
                        details={"status_code": 403},
                    )
                response = JSONResponse(
                    status_code=403,
                    content={"detail": "CSRF token is missing or invalid"},
                )
                if request.url.path.startswith("/v1/jobs"):
                    response.headers["Cache-Control"] = "no-store"
                return add_security_headers(response)
            response = await call_next(request)
            if request.url.path.startswith("/v1/jobs"):
                response.headers["Cache-Control"] = "no-store"
            principal = state.get("principal")
            should_audit = request.url.path.startswith("/v1/") and (
                request.method in {"POST", "PUT", "PATCH", "DELETE"}
                or request.url.path.startswith("/v1/exports/")
                or request.url.path.startswith("/v1/jobs")
                or audit_action(request) in _AUDITED_READS
            )
            if principal is not None and should_audit and not is_login:
                action_name = audit_action(request)
                resource_id = (
                    action_name
                    if request.url.path.startswith("/v1/jobs")
                    else request.url.path[:255]
                )
                try:
                    record_request_audit(
                        principal,
                        action=action_name,
                        outcome=audit_outcome(response.status_code),
                        session_id=state.get("session_id"),
                        resource_type="http_route",
                        resource_id=resource_id,
                        details={"status_code": response.status_code},
                    )
                except Exception:
                    logging.getLogger(__name__).warning(
                        "Failed to record HTTP request audit event for %s %s",
                        request.method,
                        request.url.path,
                        exc_info=True,
                    )
            route_label = matched_route_template(request) or "unmatched"
            control_plane.metrics.record_http_request(
                method=request.method,
                route=route_label,
                status_code=response.status_code,
                duration_secs=time.monotonic() - started,
            )
            return add_security_headers(response)
        finally:
            request_auth.reset(context_token)

    install_exception_handlers(app)

    @app.exception_handler(NoBackendCapacityError)
    async def no_backend_capacity_error(
        _: Request, exc: NoBackendCapacityError
    ) -> JSONResponse:
        return JSONResponse(status_code=503, content={"detail": exc.payload()})

    @app.exception_handler(NoEligibleBackendError)
    async def no_eligible_backend_error(
        _: Request, exc: NoEligibleBackendError
    ) -> JSONResponse:
        return JSONResponse(status_code=422, content={"detail": exc.payload()})

    @app.exception_handler(ImageBuildError)
    async def image_build_error(
        _: Request, exc: ImageBuildError
    ) -> JSONResponse:
        return JSONResponse(status_code=422, content={"detail": exc.payload()})

    def current_principal(authorization: str | None) -> Principal:
        state = request_auth.get({})
        if authorization:
            credential = bearer(authorization)
            if token_verifier is not None and looks_like_jwt(credential):
                claims = token_verifier.verify(credential)
                request_obj = state.get("request")
                state["token_claims"] = claims
                if request_obj is not None:
                    request_obj.state.token_claims = claims
                state["principal"] = Principal(
                    organization_id=claims.organization_id,
                    api_key_id=f"tok:{claims.token_id}",
                    scopes=frozenset(),
                )
                route_tpl = matched_route_template(request_obj)
                if (
                    route_tpl == "/v1/sandboxes/{sandbox_id}/extend"
                    and is_extend_approval_claims(claims)
                ):
                    principal = Principal(
                        organization_id=claims.organization_id,
                        api_key_id=f"tok:{claims.token_id}",
                        scopes=frozenset({"sandboxes:execute"}),
                    )
                    state["principal"] = principal
                    state["bearer_extend_approval_claims"] = claims
                    if request_obj is not None:
                        request_obj.state.bearer_extend_approval_claims = claims
                    return principal
                scopes = token_scopes_for_request(
                    claims, request_obj, require_mapped_route=True
                )
                principal = Principal(
                    organization_id=claims.organization_id,
                    api_key_id=f"tok:{claims.token_id}",
                    scopes=scopes,
                )
                state["principal"] = principal
                return principal
            principal = control_plane.store.authenticate(
                credential, timestamp=control_plane._now().isoformat()
            )
            state["principal"] = principal
            return principal
        principal = state.get("principal")
        if principal is None:
            raise AuthenticationError(
                "Bearer API key or dashboard session required"
            )
        return principal

    def pinned_approval_mode(organization_id: str) -> str:
        state = request_auth.get({})
        pinned: dict[str, str] | None = state.get("create_approval_modes")
        if pinned is not None and organization_id in pinned:
            return pinned[organization_id]
        mode = control_plane.store.get_policy(
            organization_id
        ).create_approval_mode
        if pinned is None:
            pinned = {}
            state["create_approval_modes"] = pinned
        pinned[organization_id] = mode
        return mode

    def authenticate(authorization: str | None, scope: str) -> Principal:
        principal = current_principal(authorization)
        if scope in {"sandboxes:create", "jobs:submit"}:
            state = request_auth.get({})
            token_claims = state.get("token_claims")
            if token_claims is not None and is_create_approval_claims(
                token_claims
            ):
                mode = pinned_approval_mode(principal.organization_id)
                if mode in {"accepted", "required"}:
                    request_obj = state.get("request")
                    granted_scopes = (
                        frozenset({"sandboxes:create", "sandboxes:snapshot"})
                        if scope == "sandboxes:create"
                        and matched_route_template(request_obj)
                        == "/v1/sandboxes/{sandbox_id}/copy"
                        else frozenset({scope})
                    )
                    principal = Principal(
                        organization_id=principal.organization_id,
                        api_key_id=principal.api_key_id,
                        scopes=granted_scopes,
                    )
                    state["principal"] = principal
                    state["bearer_approval_claims"] = token_claims
                    if request_obj is not None:
                        request_obj.state.bearer_approval_claims = token_claims
                    return principal
        control_plane.require(principal, scope)
        return principal

    if image_service is not None:
        control_plane.set_image_service(image_service)

    install_image_routes(
        app,
        lambda: control_plane.image_service,
        authenticate,
    )

    effective_object_store = (
        object_store if object_store is not None else control_plane.object_store
    )
    effective_file_sets = (
        file_set_service
        if file_set_service is not None
        else control_plane.file_set_service
    )
    if effective_file_sets is None and effective_object_store is not None:
        effective_file_sets = build_sqlite_fileset_service(
            control_plane.store,
            effective_object_store,
            clock=lambda: control_plane._now().timestamp(),
        )
    if (
        effective_object_store is not None
        and control_plane.object_store is None
    ):
        control_plane.object_store = effective_object_store
    if (
        effective_file_sets is not None
        and control_plane.file_set_service is None
    ):
        control_plane.file_set_service = effective_file_sets

    cost_store = CostRecordStore.from_control_plane_store(control_plane.store)
    app.state.cost_store = cost_store

    def sandbox_payload(
        record: SandboxRecord, *, allow_deferred_finalization: bool = False
    ) -> dict[str, Any]:
        payload = _sandbox_response(record)
        entry = sandbox_cost_entry(
            record,
            store=cost_store,
            now=control_plane._now(),
            allow_deferred_finalization=allow_deferred_finalization,
        )
        payload["cost"] = entry["cost"]
        return payload

    if hosted_job_configuration is not None:
        from bespokelabs.sandbox.jobs.api import install_job_routes

        install_job_routes(
            app,
            # A ready repository replaces the one built on a SQLite store.
            control_plane.store if job_repository is None else None,
            hosted_job_configuration,
            authenticate,
            repository=job_repository,
            # Events that are not a request, such as a placement, go to the
            # same audit trail whichever repository holds the jobs.
            audit=control_plane.store.record_audit,
            token_verifier=token_verifier,
            get_approval_mode=pinned_approval_mode,
            get_policy=control_plane.store.get_policy,
            token_stream_grace_secs=token_stream_grace_secs,
            object_store=effective_object_store,
            file_set_service=effective_file_sets,
            cost_store=cost_store,
        )
    install_fileset_routes(
        app, authenticate, file_set_service=effective_file_sets
    )

    @app.get("/", include_in_schema=False)
    def root() -> RedirectResponse:
        return RedirectResponse("/dashboard")

    @app.get("/dashboard", include_in_schema=False)
    def dashboard() -> FileResponse:
        return FileResponse(
            dashboard_dir / "dashboard.html", media_type="text/html"
        )

    @app.get("/dashboard/local", include_in_schema=False)
    def local_dashboard() -> FileResponse:
        if not enable_local_dashboard_login:
            raise HTTPException(404, "local dashboard login is disabled")
        return FileResponse(
            dashboard_dir / "dashboard.html", media_type="text/html"
        )

    @app.get("/healthz")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/metrics", include_in_schema=False)
    def prometheus_metrics(
        request: Request,
        authorization: Annotated[str | None, Header()] = None,
    ) -> Response:
        if not enable_metrics_endpoint:
            raise HTTPException(404, "metrics endpoint is disabled")
        principal = current_principal(authorization)
        reject_per_resource_token(request, principal)
        control_plane.require(principal, "metrics:read")
        sandbox_counts = (
            control_plane.store.count_sandboxes_by_backend_and_status()
        )
        job_counts: list[tuple[str, str, int]] = []
        if job_repository is not None:
            agg: dict[tuple[str, str], int] = defaultdict(int)
            for org_id in control_plane.store.list_organization_ids():
                cursor = None
                while True:
                    page, cursor = job_repository.list(
                        org_id, limit=200, cursor=cursor
                    )
                    for item in page:
                        backend = getattr(item, "backend", "unknown")
                        job_state = getattr(item, "state", "unknown")
                        agg[(str(backend), str(job_state))] += 1
                    if cursor is None:
                        break
            job_counts = [(b, s, c) for (b, s), c in agg.items()]
        payload = control_plane.metrics.render(
            sandbox_counts=sandbox_counts, job_counts=job_counts
        )
        return Response(
            content=payload,
            media_type=PROMETHEUS_CONTENT_TYPE,
            headers={"Cache-Control": "no-store"},
        )

    check_ready = readiness_check or control_plane.store.ping
    probe: list[asyncio.Future] = []

    def probe_finished(finished: asyncio.Future) -> None:
        probe.clear()
        if not finished.cancelled():
            finished.exception()

    @app.get("/readyz")
    async def ready():
        # A database that accepts a statement and never answers would
        # otherwise park one worker per probe. All callers wait on a single
        # check, and each stops waiting at the deadline.
        if not probe:
            probe.append(asyncio.ensure_future(run_in_threadpool(check_ready)))
            probe[0].add_done_callback(probe_finished)
        try:
            await asyncio.wait_for(
                asyncio.shield(probe[0]), readiness_timeout_secs
            )
        except Exception:
            return JSONResponse(
                status_code=503, content={"status": "unavailable"}
            )
        return {"status": "ready"}

    @app.post("/v1/dashboard/session")
    def create_dashboard_session(body: DashboardLogin) -> JSONResponse:
        token, csrf_token, session_id, principal = (
            control_plane.store.create_web_session(
                body.api_key,
                ttl_seconds=session_ttl_seconds,
                timestamp=control_plane._now().isoformat(),
            )
        )
        control_plane.record_audit(
            principal,
            action="dashboard.login",
            session_id=session_id,
            resource_type="dashboard_session",
            resource_id=session_id,
        )
        response = JSONResponse(
            {
                "authenticated": True,
                "csrf_token": csrf_token,
                "expires_in": session_ttl_seconds,
            }
        )
        response.set_cookie(
            "bespoke_dashboard_session",
            token,
            max_age=session_ttl_seconds,
            httponly=True,
            secure=session_cookie_secure,
            samesite="strict",
            path="/",
        )
        return response

    @app.delete("/v1/dashboard/session", status_code=204)
    def delete_dashboard_session(
        authorization: Annotated[str | None, Header()] = None,
    ) -> Response:
        principal = current_principal(authorization)
        state = request_auth.get({})
        session_id = state.get("session_id")
        if session_id is None:
            raise ValueError("dashboard session is not active")
        control_plane.store.revoke_web_session(
            session_id, timestamp=control_plane._now().isoformat()
        )
        record_request_audit(
            principal,
            action="dashboard.logout",
            session_id=session_id,
            resource_type="dashboard_session",
            resource_id=session_id,
        )
        response = Response(status_code=204)
        response.delete_cookie(
            "bespoke_dashboard_session",
            path="/",
            secure=session_cookie_secure,
            httponly=True,
            samesite="strict",
        )
        return response

    @app.get("/v1/session")
    def session(
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = current_principal(authorization)
        state = request_auth.get({})
        session_id = state.get("session_id")
        result = {
            "api_key_id": principal.api_key_id,
            "scopes": sorted(principal.scopes),
            "role": (
                "administrator"
                if principal.allows("policies:write")
                and principal.allows("providers:write")
                else "operator"
                if principal.allows("sandboxes:terminate")
                else "observer"
            ),
            "can_terminate": principal.allows("sandboxes:terminate"),
            "can_view_policy": principal.allows("policies:read")
            and principal.allows("usage:read"),
            "can_manage_policy": principal.allows("policies:write"),
            "can_view_providers": principal.allows("providers:read"),
            "can_manage_providers": principal.allows("providers:write"),
            "can_create": principal.allows("sandboxes:create"),
            "can_view_usage": principal.allows("usage:read"),
            "can_view_alerts": principal.allows("alerts:read"),
            "can_view_audit": principal.allows("audit:read"),
            "can_export": principal.allows("exports:read"),
            "auth_mode": (
                "signed_token"
                if state.get("token_claims") is not None
                else ("session" if session_id else "api_key")
            ),
        }
        if session_id:
            result["csrf_token"] = control_plane.store.session_csrf_token(
                session_id
            )
        return result

    @app.get("/v1/policies/current")
    def get_policy(
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "policies:read")
        policy = dataclasses.asdict(control_plane.get_policy(principal))
        policy.pop("organization_id")
        return policy

    @app.put("/v1/policies/current")
    def set_policy(
        body: OrganizationPolicyUpdate,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "policies:write")
        omitted = frozenset(
            field
            for field in (
                "create_approval_mode",
                "max_concurrent_jobs",
                "max_concurrent_job_gpus",
                "max_job_spend_hourly_usd",
                "max_job_spend_daily_usd",
            )
            if field not in body.model_fields_set
        )
        policy = dataclasses.asdict(
            control_plane.set_policy(
                principal,
                preserve_omitted_fields=omitted,
                **body.model_dump(),
            )
        )
        policy.pop("organization_id")
        return policy

    @app.get("/v1/policy-summary")
    def policy_summary(
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "policies:read")
        summary = control_plane.policy_summary(principal)
        summary["policy"] = dataclasses.asdict(summary["policy"])
        summary["policy"].pop("organization_id")
        return summary

    @app.get("/v1/providers")
    def provider_summary(
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "providers:read")
        return {"items": control_plane.provider_summary(principal)}

    @app.post("/v1/providers/{backend}/health-check")
    def check_provider_health(
        backend: str,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "providers:write")
        return control_plane.check_provider_health(principal, backend)

    @app.get("/v1/alerts/configuration")
    def get_alert_configuration(
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "alerts:read")
        result = dataclasses.asdict(
            control_plane.get_alert_configuration(principal)
        )
        result.pop("organization_id")
        return result

    @app.put("/v1/alerts/configuration")
    def set_alert_configuration(
        body: AlertConfigurationUpdate,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "alerts:write")
        omitted = frozenset(
            field
            for field in ("unexpected_exit_enabled", "stale_observation_secs")
            if field not in body.model_fields_set
        )
        result = dataclasses.asdict(
            control_plane.set_alert_configuration(
                principal,
                preserve_omitted_fields=omitted,
                **body.model_dump(),
            )
        )
        result.pop("organization_id")
        return result

    @app.get("/v1/alerts")
    def list_alerts(
        authorization: Annotated[str | None, Header()] = None,
        cursor: str | None = None,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
    ) -> dict:
        principal = authenticate(authorization, "alerts:read")
        items, next_offset = control_plane.alert_history(
            principal, offset=decode_cursor(cursor), limit=limit
        )
        return {"items": items, "next_cursor": encode_cursor(next_offset or 0)}

    @app.get("/v1/lifecycle/overview")
    def lifecycle_overview(
        authorization: Annotated[str | None, Header()] = None,
        issue_type: str | None = None,
        backend: str | None = None,
        stale_secs: Annotated[int | None, Query(ge=1)] = None,
        cursor: str | None = None,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
    ) -> dict:
        principal = authenticate(authorization, "sandboxes:read")
        items, next_offset = control_plane.lifecycle_overview(
            principal,
            issue_type=issue_type,
            backend=backend,
            stale_secs=stale_secs,
            offset=decode_cursor(cursor),
            limit=limit,
        )
        return {"items": items, "next_cursor": encode_cursor(next_offset or 0)}

    @app.post("/v1/webhooks")
    def create_webhook(
        body: WebhookCreateRequest,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "alerts:write")
        return control_plane.create_webhook(
            principal,
            url=body.url,
            event_types=body.event_types,
        )

    @app.get("/v1/webhooks")
    def list_webhooks(
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "alerts:read")
        return {"items": control_plane.list_webhooks(principal)}

    @app.delete("/v1/webhooks/{webhook_id}")
    def delete_webhook(
        webhook_id: str,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "alerts:write")
        control_plane.delete_webhook(principal, webhook_id)
        return {"deleted": True, "id": webhook_id}

    @app.get("/v1/audit")
    def list_audit(
        authorization: Annotated[str | None, Header()] = None,
        cursor: str | None = None,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
    ) -> dict:
        principal = authenticate(authorization, "audit:read")
        items, next_offset = control_plane.audit_history(
            principal, offset=decode_cursor(cursor), limit=limit
        )
        return {"items": items, "next_cursor": encode_cursor(next_offset or 0)}

    @app.get("/v1/retention/current")
    def get_retention_policy(
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "retention:read")
        result = dataclasses.asdict(
            control_plane.get_retention_policy(principal)
        )
        result.pop("organization_id")
        return result

    @app.put("/v1/retention/current")
    def set_retention_policy(
        body: RetentionPolicyUpdate,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "retention:write")
        kwargs = body.model_dump()
        kwargs["update_snapshot_retention"] = (
            "snapshot_retention_days" in body.model_fields_set
        )
        result = dataclasses.asdict(
            control_plane.set_retention_policy(principal, **kwargs)
        )
        result.pop("organization_id")
        return result

    @app.post("/v1/retention/apply")
    def apply_retention(
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict[str, int]:
        principal = authenticate(authorization, "retention:write")
        return control_plane.apply_retention(principal)

    @app.get("/v1/exports/{kind}.csv")
    def export_csv(
        kind: str,
        authorization: Annotated[str | None, Header()] = None,
        cursor: str | None = None,
        limit: Annotated[int, Query(ge=1, le=1000)] = 500,
    ) -> Response:
        principal = authenticate(authorization, "exports:read")
        columns, rows, next_offset = control_plane.export_rows(
            principal,
            kind=kind,
            offset=decode_cursor(cursor),
            limit=limit,
        )
        output = io.StringIO(newline="")
        writer = csv.DictWriter(
            output, fieldnames=columns, extrasaction="ignore"
        )
        writer.writeheader()
        writer.writerows(_spreadsheet_safe_csv_rows(columns, rows))
        headers = {
            "Content-Disposition": f'attachment; filename="bespoke-{kind}.csv"',
        }
        if next_offset is not None:
            headers["X-Next-Cursor"] = encode_cursor(next_offset)
        return Response(
            output.getvalue(),
            media_type="text/csv; charset=utf-8",
            headers=headers,
        )

    @app.post("/v1/organizations", status_code=status.HTTP_201_CREATED)
    def create_organization(
        body: OrganizationCreate,
        x_control_plane_admin: Annotated[str | None, Header()] = None,
    ) -> dict:
        if admin_token is None:
            raise HTTPException(503, "organization bootstrap is disabled")
        if x_control_plane_admin is None or not secrets.compare_digest(
            x_control_plane_admin, admin_token
        ):
            raise HTTPException(401, "invalid control-plane admin token")
        organization, api_key = control_plane.bootstrap_organization(body.name)
        return {
            "organization": organization,
            "api_key": {
                "id": api_key.id,
                "name": api_key.name,
                "prefix": api_key.prefix,
                "scopes": api_key.scopes,
                "secret": api_key.secret,
                "created_at": api_key.created_at,
            },
        }

    @app.get("/v1/api-keys")
    def list_api_keys(
        authorization: Annotated[str | None, Header()] = None,
    ) -> list[dict]:
        principal = authenticate(authorization, "keys:write")
        return control_plane.store.list_api_keys(principal.organization_id)

    @app.post("/v1/api-keys", status_code=status.HTTP_201_CREATED)
    def issue_api_key(
        body: APIKeyCreate,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "keys:write")
        issued = control_plane.issue_api_key(
            principal,
            name=body.name,
            scopes=body.scopes,
            expires_at=body.expires_at.isoformat() if body.expires_at else None,
        )
        return {
            "id": issued.id,
            "name": issued.name,
            "prefix": issued.prefix,
            "scopes": issued.scopes,
            "secret": issued.secret,
            "created_at": issued.created_at,
        }

    @app.delete("/v1/api-keys/{key_id}", status_code=204)
    def revoke_api_key(
        key_id: str,
        authorization: Annotated[str | None, Header()] = None,
    ) -> Response:
        principal = authenticate(authorization, "keys:write")
        control_plane.store.revoke_api_key(principal.organization_id, key_id)
        return Response(status_code=204)

    @app.post(
        "/v1/api-keys/{key_id}/rotate", status_code=status.HTTP_201_CREATED
    )
    def rotate_api_key(
        key_id: str,
        body: APIKeyRotateRequest | None = None,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "keys:write")
        req = body if body is not None else APIKeyRotateRequest()
        issued, old_expires_at = control_plane.rotate_api_key(
            principal,
            key_id,
            overlap_secs=req.overlap_secs,
            name=req.name,
        )
        return {
            "id": issued.id,
            "name": issued.name,
            "prefix": issued.prefix,
            "scopes": issued.scopes,
            "secret": issued.secret,
            "created_at": issued.created_at,
            "previous_key_id": key_id,
            "previous_key_expires_at": old_expires_at,
        }

    @app.post("/v1/images/build")
    def build_image(
        body: ImageBuildRequest,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "sandboxes:create")
        return control_plane.build_image_from_context(
            principal,
            backend=body.backend,
            build_context_url=body.build_context_url,
            dockerfile_path=body.dockerfile_path,
            context_sha256=body.context_sha256,
        )

    def resolve_create_approval(
        principal: Principal,
        *,
        x_create_approval: str | None,
        resource_label: str,
    ) -> CreateApproval | None:
        mode = pinned_approval_mode(principal.organization_id)
        if mode not in {"accepted", "required"}:
            return None
        bearer_claims = request_auth.get({}).get("bearer_approval_claims")
        if bearer_claims is not None:
            if x_create_approval is not None:
                raise ApprovalLimitError(
                    "approval_invalid",
                    "Provide a create approval in either Authorization or "
                    "X-Create-Approval, not both.",
                    limit="create_approval",
                )
            return parse_create_approval(bearer_claims)
        if x_create_approval is not None:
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
            return parse_create_approval(token_verifier.verify(raw_token))
        if mode == "required":
            if APPROVAL_BYPASS_SCOPE in principal.scopes:
                record_request_audit(
                    principal,
                    action="approval.bypass",
                    outcome="success",
                    session_id=request_auth.get({}).get("session_id"),
                    resource_type="sandbox",
                    resource_id=resource_label,
                    details={"resource_kind": "sandbox", "mode": mode},
                )
                return None
            raise ApprovalLimitError(
                "approval_required",
                "A signed create approval is required for this organization.",
                limit="create_approval",
            )
        return None

    @app.post("/v1/sandboxes", status_code=status.HTTP_201_CREATED)
    async def create_sandbox(
        body: SandboxCreate,
        request: Request,
        authorization: Annotated[str | None, Header()] = None,
        idempotency_key: Annotated[str | None, Header()] = None,
        x_create_approval: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "sandboxes:create")
        raw_body = await request.body()
        approval = resolve_create_approval(
            principal,
            x_create_approval=x_create_approval,
            resource_label=body.backend or "auto",
        )
        values = body.model_dump(
            exclude={"backend", "labels", "placement"}, exclude_none=True
        )
        if body.network is not None:
            values["network"] = body.network.to_policy()
        record = await run_in_threadpool(
            control_plane.create_sandbox,
            principal,
            body.backend,
            values,
            idempotency_key=idempotency_key,
            labels=body.labels,
            placement=body.placement,
            approval=approval,
            raw_body=raw_body,
        )
        return sandbox_payload(record, allow_deferred_finalization=True)

    @app.get("/v1/sandboxes")
    def list_sandboxes(
        authorization: Annotated[str | None, Header()] = None,
        label: Annotated[list[str] | None, Query(max_length=MAX_LABELS)] = None,
    ) -> list[dict]:
        principal = authenticate(authorization, "sandboxes:read")
        return [
            sandbox_payload(item)
            for item in control_plane.list_sandboxes(
                principal, labels=parse_label_selector(label)
            )
        ]

    @app.post("/v1/sandboxes/terminate")
    def terminate_sandboxes_by_labels(
        body: LabelSelector,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "sandboxes:terminate")
        outcomes = control_plane.terminate_sandboxes_by_labels(
            principal, body.labels
        )
        now = control_plane._now()
        enriched = []
        for item in outcomes:
            entry_item = dict(item)
            rec = control_plane.store.get_sandbox(
                principal.organization_id, item["id"]
            )
            if rec is not None:
                entry_item["cost"] = sandbox_cost_entry(
                    rec, store=cost_store, now=now
                )["cost"]
            enriched.append(entry_item)
        return {"items": enriched}

    @app.post("/v1/sandboxes/bulk-terminate")
    def bulk_terminate_sandboxes(
        request: Request,
        body: LabelSelector,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = current_principal(authorization)
        reject_per_resource_token(request, principal)
        control_plane.require(principal, "sandboxes:terminate")
        outcomes = control_plane.terminate_sandboxes_by_labels(
            principal, body.labels
        )
        terminated = [
            item["id"] for item in outcomes if item["outcome"] == "terminated"
        ]
        failed = [item for item in outcomes if item["outcome"] != "terminated"]
        return {"terminated": terminated, "failed": failed}

    @app.post(
        "/v1/sandboxes/{sandbox_id}/copy", status_code=status.HTTP_201_CREATED
    )
    async def copy_sandbox(
        sandbox_id: str,
        request: Request,
        body: SandboxCopyRequest | None = None,
        authorization: Annotated[str | None, Header()] = None,
        idempotency_key: Annotated[str | None, Header()] = None,
        x_create_approval: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "sandboxes:create")
        control_plane.require(principal, "sandboxes:snapshot")
        raw_body = await request.body()
        approval = resolve_create_approval(
            principal,
            x_create_approval=x_create_approval,
            resource_label=f"copy:{sandbox_id}",
        )
        req = body if body is not None else SandboxCopyRequest()
        record = await run_in_threadpool(
            control_plane.copy_sandbox,
            principal,
            sandbox_id,
            labels=req.labels,
            timeout_secs=req.timeout_secs,
            idle_timeout_secs=req.idle_timeout_secs,
            kind=req.kind,
            idempotency_key=idempotency_key,
            approval=approval,
            raw_body=raw_body,
        )
        return sandbox_payload(record)

    @app.get("/v1/sandboxes/{sandbox_id}")
    def get_sandbox(
        sandbox_id: str,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "sandboxes:read")
        return sandbox_payload(control_plane.get_sandbox(principal, sandbox_id))

    @app.get("/v1/sandboxes/{sandbox_id}/detail")
    def sandbox_detail(
        sandbox_id: str,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "sandboxes:read")
        detail = control_plane.sandbox_detail(principal, sandbox_id)
        detail["sandbox"] = sandbox_payload(detail["sandbox"])
        for attempt in detail["attempts"]:
            attempt.pop("error_json", None)
        for execution in detail["executions"]:
            execution.pop("response_json", None)
        return detail

    @app.get("/v1/sandboxes/{sandbox_id}/resources")
    def resource_usage(
        sandbox_id: str,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "usage:read")
        return control_plane.resource_usage(principal, sandbox_id)

    @app.put("/v1/sandboxes/{sandbox_id}/network")
    def set_network(
        sandbox_id: str,
        body: NetworkPolicyRequest,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "sandboxes:network")
        return sandbox_payload(
            control_plane.set_network(principal, sandbox_id, body.to_policy())
        )

    @app.post(
        "/v1/sandboxes/{sandbox_id}/attach",
        operation_id="attach_hosted_sandbox",
    )
    async def attach_sandbox(
        sandbox_id: str,
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> dict:
        principal = authenticate(authorization, "sandboxes:execute")
        if request.query_params or await request.body():
            # Do not echo rejected provider documents or credential values in
            # validation responses. The path is the entire attachment request.
            raise ValueError("Attachment accepts only a hosted sandbox ID.")
        record = await run_in_threadpool(
            control_plane.attach_sandbox, principal, sandbox_id
        )
        return sandbox_payload(record)

    @app.post("/v1/sandboxes/{sandbox_id}/heartbeat")
    def heartbeat_sandbox(
        sandbox_id: str,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "sandboxes:execute")
        return sandbox_payload(
            control_plane.heartbeat_sandbox(principal, sandbox_id)
        )

    @app.post("/v1/sandboxes/{sandbox_id}/extend")
    async def extend_sandbox(
        sandbox_id: str,
        request: Request,
        authorization: Annotated[str | None, Header()] = None,
        x_extend_approval: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "sandboxes:execute")
        raw_body = await request.body()
        requested_secs: int | None = None
        if raw_body:
            try:
                parsed_body = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                raise HTTPException(
                    status_code=422, detail="Invalid JSON body."
                ) from None
            if not isinstance(parsed_body, dict):
                raise HTTPException(
                    status_code=422, detail="Extend body must be a JSON object."
                )
            unknown_keys = sorted(set(parsed_body) - {"extend_secs"}, key=repr)
            if unknown_keys:
                raise HTTPException(
                    status_code=422,
                    detail=f"Unknown extend field(s): {unknown_keys}",
                )
            if "extend_secs" in parsed_body:
                raw_secs = parsed_body["extend_secs"]
                if (
                    isinstance(raw_secs, bool)
                    or not isinstance(raw_secs, int)
                    or raw_secs < 1
                ):
                    raise HTTPException(
                        status_code=422,
                        detail="extend_secs must be a positive integer.",
                    )
                requested_secs = raw_secs

        state = request_auth.get({})
        bearer_extend_claims = state.get("bearer_extend_approval_claims")
        extend_approval: ExtendApproval | None = None
        if bearer_extend_claims is not None:
            if x_extend_approval is not None:
                raise ApprovalLimitError(
                    "approval_invalid",
                    "Provide an extend approval in either Authorization or "
                    "X-Extend-Approval, not both.",
                    limit="extend_approval",
                )
            extend_approval = parse_extend_approval(bearer_extend_claims)
        elif x_extend_approval is not None:
            raw_tok = x_extend_approval.strip()
            if not raw_tok:
                raise ApprovalLimitError(
                    "approval_invalid",
                    "X-Extend-Approval header must not be empty.",
                    limit="extend_approval",
                )
            if token_verifier is None:
                raise ApprovalLimitError(
                    "approval_invalid",
                    "Signed extend approval verification is not configured.",
                    limit="extend_approval",
                )
            extend_approval = parse_extend_approval(
                token_verifier.verify(raw_tok)
            )
        else:
            mode = pinned_approval_mode(principal.organization_id)
            if (
                mode == "required"
                and APPROVAL_BYPASS_SCOPE not in principal.scopes
            ):
                raise ApprovalLimitError(
                    "approval_required",
                    "A signed extend approval is required for this organization.",
                    limit="extend_approval",
                )

        if extend_approval is not None:
            effective_secs = enforce_extend_approval(
                extend_approval,
                organization_id=principal.organization_id,
                sandbox_id=sandbox_id,
                requested_extend_secs=requested_secs,
                raw_body=raw_body,
            )
        else:
            if requested_secs is None:
                raise HTTPException(
                    status_code=422,
                    detail="extend_secs is required when no extend approval is supplied.",
                )
            effective_secs = requested_secs

        updated = await run_in_threadpool(
            lambda: control_plane.extend_sandbox(
                principal,
                sandbox_id,
                extend_secs=effective_secs,
                approval_id=(
                    extend_approval.approval_id
                    if extend_approval is not None
                    else None
                ),
            )
        )
        return sandbox_payload(updated)

    @app.post("/v1/sandboxes/{sandbox_id}/execute")
    def execute(
        sandbox_id: str,
        body: ExecuteRequest,
        authorization: Annotated[str | None, Header()] = None,
        idempotency_key: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "sandboxes:execute")
        return control_plane.execute(
            principal,
            sandbox_id,
            code=body.code,
            language=body.language,
            command=body.command,
            args=body.args,
            request_id=idempotency_key,
        )

    @app.get("/v1/sandboxes/{sandbox_id}/executions/{exec_id}")
    def get_execution(
        sandbox_id: str,
        exec_id: str,
        authorization: Annotated[str | None, Header()] = None,
        offset: Annotated[int, Query(ge=0)] = 0,
        stderr_offset: Annotated[int, Query(ge=0)] = 0,
        cursor: str | None = None,
    ) -> dict:
        principal = authenticate(authorization, "sandboxes:execute")
        return control_plane.get_execution_output(
            principal,
            sandbox_id,
            exec_id,
            offset=offset,
            cursor=cursor,
            stderr_offset=stderr_offset,
        )

    @app.post("/v1/sandboxes/{sandbox_id}/executions/{exec_id}/cancel")
    def cancel_execution(
        sandbox_id: str,
        exec_id: str,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "sandboxes:execute")
        return control_plane.cancel_execution(principal, sandbox_id, exec_id)

    def file_too_large(limit: int | None = None) -> HTTPException:
        effective = max_file_bytes if limit is None else limit
        return HTTPException(
            413,
            f"file exceeds the {effective}-byte limit for one hosted "
            "file request",
        )

    @app.get("/v1/sandboxes/{sandbox_id}/files")
    def list_files(
        sandbox_id: str,
        path: _SandboxPath = "/",
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "sandboxes:execute")
        return {"items": control_plane.list_files(principal, sandbox_id, path)}

    @app.get("/v1/sandboxes/{sandbox_id}/files/content")
    def read_file(
        sandbox_id: str,
        path: _SandboxPath,
        authorization: Annotated[str | None, Header()] = None,
    ) -> Response:
        principal = authenticate(authorization, "sandboxes:execute")
        try:
            content = control_plane.read_file(
                principal, sandbox_id, path, max_bytes=max_file_bytes
            )
        except FileTooLargeError:
            # Never a truncated file: the caller must fetch it another way.
            raise file_too_large() from None
        return Response(
            content,
            media_type="application/octet-stream",
            headers={"Cache-Control": "no-store"},
        )

    @app.put("/v1/sandboxes/{sandbox_id}/files/content")
    async def write_file(
        sandbox_id: str,
        request: Request,
        path: _SandboxPath,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "sandboxes:execute")
        declared = request.headers.get("content-length", "")
        if declared.isdigit() and int(declared) > max_file_bytes:
            raise file_too_large()
        data = bytearray()
        async for chunk in request.stream():
            if len(data) + len(chunk) > max_file_bytes:
                raise file_too_large()
            data.extend(chunk)
        await run_in_threadpool(
            control_plane.write_file, principal, sandbox_id, path, bytes(data)
        )
        return {"path": path, "size": len(data)}

    @app.post("/v1/sandboxes/{sandbox_id}/files/export")
    async def export_file(
        sandbox_id: str,
        body: SandboxFileExportRequest,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "sandboxes:execute")
        try:
            return await run_in_threadpool(
                control_plane.export_sandbox_file,
                principal,
                sandbox_id,
                body.path,
                archive=body.archive,
                max_bytes=body.max_bytes,
                expires_in_secs=body.expires_in_secs,
            )
        except FeatureNotSupportedError as exc:
            if exc.context.get("http_status") == 501:
                raise HTTPException(
                    status_code=501,
                    detail={
                        "code": "feature_not_supported",
                        "message": str(exc),
                    },
                ) from None
            raise HTTPException(
                status_code=422,
                detail=str(exc),
            ) from None
        except FileTooLargeError as exc:
            raise file_too_large(exc.max_bytes) from None

    @app.post(
        "/v1/sandboxes/{sandbox_id}/files/import",
        status_code=status.HTTP_201_CREATED,
    )
    def initiate_import_file(
        sandbox_id: str,
        body: SandboxFileImportRequest,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "sandboxes:execute")
        try:
            return control_plane.initiate_sandbox_file_import(
                principal,
                sandbox_id,
                path=body.path,
                size_bytes=body.size_bytes,
                sha256=body.sha256,
                is_archive=body.is_archive,
                content_type=body.content_type,
                expires_in_secs=body.expires_in_secs,
            )
        except FeatureNotSupportedError as exc:
            if exc.context.get("http_status") == 501:
                raise HTTPException(
                    status_code=501,
                    detail={
                        "code": "feature_not_supported",
                        "message": str(exc),
                    },
                ) from None
            raise HTTPException(
                status_code=422,
                detail=str(exc),
            ) from None
        except FileTooLargeError as exc:
            raise file_too_large(exc.max_bytes) from None

    @app.post("/v1/sandboxes/{sandbox_id}/files/import/{transfer_id}/apply")
    async def apply_import_file(
        sandbox_id: str,
        transfer_id: str,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "sandboxes:execute")
        try:
            return await run_in_threadpool(
                control_plane.apply_sandbox_file_import,
                principal,
                sandbox_id,
                transfer_id,
            )
        except FeatureNotSupportedError as exc:
            if exc.context.get("http_status") == 501:
                raise HTTPException(
                    status_code=501,
                    detail={
                        "code": "feature_not_supported",
                        "message": str(exc),
                    },
                ) from None
            raise HTTPException(
                status_code=422,
                detail=str(exc),
            ) from None
        except FileTooLargeError as exc:
            raise file_too_large(exc.max_bytes) from None

    @app.post(
        "/v1/sandboxes/{sandbox_id}/snapshots",
        status_code=status.HTTP_201_CREATED,
    )
    def create_snapshot(
        sandbox_id: str,
        body: SnapshotCreate | None = None,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "sandboxes:snapshot")
        return control_plane.snapshot_sandbox(
            principal,
            sandbox_id,
            body.kind if body else None,
            memory=body.memory if body else None,
        )

    @app.get("/v1/snapshots")
    def list_snapshots(
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "sandboxes:read")
        return {"items": control_plane.list_snapshots(principal)}

    @app.delete("/v1/snapshots/{snapshot_id}")
    def delete_snapshot(
        snapshot_id: str,
        backend: str | None = None,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "sandboxes:snapshot")
        return control_plane.delete_snapshot(
            principal, snapshot_id, backend=backend
        )

    @app.post("/v1/sandboxes/{sandbox_id}/suspend")
    def suspend_sandbox(
        sandbox_id: str,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "sandboxes:execute")
        return sandbox_payload(
            control_plane.suspend_sandbox(principal, sandbox_id)
        )

    @app.post("/v1/sandboxes/{sandbox_id}/wake")
    def wake_sandbox(
        sandbox_id: str,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "sandboxes:execute")
        return sandbox_payload(
            control_plane.wake_sandbox(principal, sandbox_id)
        )

    @app.post("/v1/sandboxes/{sandbox_id}/resume")
    def resume_sandbox(
        sandbox_id: str,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "sandboxes:execute")
        return sandbox_payload(
            control_plane.resume_sandbox(principal, sandbox_id)
        )

    @app.post("/v1/sandboxes/{sandbox_id}/ports")
    def expose_port(
        sandbox_id: str,
        body: PortExpose,
        authorization: Annotated[str | None, Header()] = None,
    ) -> JSONResponse:
        principal = authenticate(authorization, "sandboxes:network")
        # The headers can hold a per-port access token.
        return JSONResponse(
            control_plane.expose_port(principal, sandbox_id, body.port),
            headers={"Cache-Control": "no-store"},
        )

    @app.post("/v1/sandboxes/{sandbox_id}/agent")
    def run_agent(
        sandbox_id: str,
        body: AgentRequest,
        authorization: Annotated[str | None, Header()] = None,
        idempotency_key: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "sandboxes:execute")
        return control_plane.run_agent(
            principal,
            sandbox_id,
            **body.model_dump(),
            request_id=idempotency_key,
        )

    @app.delete("/v1/sandboxes/{sandbox_id}")
    def destroy_sandbox(
        sandbox_id: str,
        authorization: Annotated[str | None, Header()] = None,
        if_match: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "sandboxes:terminate")
        return sandbox_payload(
            control_plane.destroy_sandbox(
                principal,
                sandbox_id,
                expected_version=_if_match_version(if_match),
            )
        )

    @app.get("/v1/usage/sandboxes", response_model=UsageChangePage)
    def list_sandbox_usage_changes(
        request: Request,
        cursor: Annotated[str | None, Query()] = None,
        limit: Annotated[
            int, Query(ge=1, le=MAX_USAGE_LIMIT)
        ] = DEFAULT_USAGE_LIMIT,
        authorization: Annotated[str | None, Header()] = None,
    ) -> UsageChangePage:
        principal = current_principal(authorization)
        reject_per_resource_token(request, principal)
        control_plane.require(principal, "usage:read")
        try:
            keyset = decode_usage_cursor(cursor) if cursor is not None else None
        except ValueError:
            raise HTTPException(422, "Invalid pagination cursor") from None
        items, next_keyset, has_more = control_plane.list_sandbox_usage_changes(
            principal, limit=limit, cursor=keyset
        )
        return UsageChangePage(
            items=items,
            next_cursor=encode_usage_cursor(next_keyset[0], next_keyset[1])
            if next_keyset is not None
            else None,
            has_more=has_more,
        )

    @app.get("/v1/costs")
    def costs(
        authorization: Annotated[str | None, Header()] = None,
        group_by: Annotated[
            str | None, Query(pattern="^(sandbox|backend|day)$")
        ] = None,
        start: str | None = None,
        end: str | None = None,
        owner: str | None = None,
        pipeline: str | None = None,
        run_id: str | None = None,
        workload_id: str | None = None,
        project: str | None = None,
        stage: str | None = None,
        backend: str | None = None,
        kind: Annotated[str | None, Query(pattern="^(sandbox|job)$")] = None,
        status: str | None = None,
        active_only: bool = False,
        since: str | None = None,
        until: str | None = None,
        updated_after: str | None = None,
        finalized_after: str | None = None,
        include_items: bool = True,
        limit: Annotated[
            int, Query(ge=1, le=MAX_COST_LIMIT)
        ] = DEFAULT_COST_LIMIT,
        cursor: str | None = None,
    ) -> dict:
        principal = authenticate(authorization, "usage:read")
        if group_by is not None:
            items = control_plane.cost_summary(
                principal,
                group_by=group_by,
                start=start or since,
                end=end or until,
            )
            return {"group_by": group_by, "items": items}
        sandboxes = control_plane.store.list_sandboxes(
            principal.organization_id
        )
        all_jobs: list[Any] = []
        active_job_repo = getattr(app.state, "hosted_job_repository", None)
        if active_job_repo is None:
            active_job_repo = job_repository
        if active_job_repo is not None:
            job_cursor = None
            while True:
                page, job_cursor = active_job_repo.list(
                    principal.organization_id, limit=200, cursor=job_cursor
                )
                all_jobs.extend(page)
                if job_cursor is None or not page:
                    break
        try:
            return query_costs(
                organization_id=principal.organization_id,
                store=cost_store,
                sandboxes=sandboxes,
                jobs=all_jobs,
                now=control_plane._now(),
                owner=owner,
                pipeline=pipeline,
                run_id=run_id,
                workload_id=workload_id,
                project=project,
                stage=stage,
                backend=backend,
                kind=kind,
                status=status,
                active_only=active_only,
                since=since or start,
                until=until or end,
                updated_after=updated_after,
                finalized_after=finalized_after,
                include_items=include_items,
                limit=limit,
                cursor=cursor,
            )
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None

    @app.get("/v1/reconciliation")
    def reconciliation_summary(
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "sandboxes:read")
        return control_plane.reconciliation_summary(principal)

    @app.get("/v1/reconciliation/quarantine")
    def list_quarantined_resources(
        status: Annotated[str | None, Query()] = None,
        backend: Annotated[str | None, Query()] = None,
        limit: Annotated[int, Query(ge=1, le=500)] = 100,
        offset: Annotated[int, Query(ge=0)] = 0,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "providers:reconcile")
        items = control_plane.list_quarantined_resources(
            principal,
            status=status,
            backend=backend,
            limit=limit,
            offset=offset,
        )
        return {"items": items}

    @app.post("/v1/reconciliation/quarantine/{quarantine_id}/resolve")
    def resolve_quarantined_resource(
        quarantine_id: str,
        body: ResolveQuarantineRequest,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "providers:reconcile")
        return control_plane.resolve_quarantined_resource(
            principal,
            quarantine_id,
            action=body.action,
            evidence=body.evidence,
        )

    @app.post("/v1/reconciliation/{backend}")
    def reconcile(
        backend: str,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict:
        principal = authenticate(authorization, "providers:reconcile")
        return control_plane.reconcile(principal, backend)

    return app
