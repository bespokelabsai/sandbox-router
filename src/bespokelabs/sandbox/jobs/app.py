"""Jobs-only HTTP application: the hosted-job routes and nothing else.

The app holds no state of its own, so several instances can serve one
database. It builds no sandbox control plane, mounts no dashboard, and exposes
no organization or key administration. Its only background thread is the
job sweeper, and only when the host sets ``sweep_interval_secs``. The host
supplies the stores and the hosted-job configuration as Python objects;
nothing here is read from the environment.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from contextvars import ContextVar
from datetime import datetime, timezone

from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse

from bespokelabs.sandbox.authority.approvals import is_create_approval_claims
from bespokelabs.sandbox.authority.errors import (
    AuthorizationError,
    NotFoundError,
)
from bespokelabs.sandbox.authority.interfaces import AuthorityStore
from bespokelabs.sandbox.authority.models import Principal
from bespokelabs.sandbox.authority.scopes import (
    DEFAULT_TOKEN_STREAM_GRACE_SECS,
)
from bespokelabs.sandbox.authority.tokens import TokenVerifier, looks_like_jwt
from bespokelabs.sandbox.common.filesets import (
    FileSetRepository,
    FileSetService,
)
from bespokelabs.sandbox.common.http import (
    add_security_headers,
    audit_outcome,
    bearer,
    install_exception_handlers,
    job_route_action,
    path_job_mutation_action,
    token_scopes_for_request,
)
from bespokelabs.sandbox.common.object_store import ObjectStore

from .api import HostedJobConfiguration, install_job_routes
from .interfaces import JobRepository

_READINESS_PROBE_ID = "readiness-probe"


def create_job_app(
    *,
    authority: AuthorityStore,
    repository: JobRepository,
    configuration: HostedJobConfiguration,
    readiness_check: Callable[[], None] | None = None,
    readiness_timeout_secs: float = 5.0,
    on_shutdown: Callable[[], None] | None = None,
    sweep_interval_secs: float = 0,
    sweep_stale_after_secs: float = 60,
    sweep_limit: int = 100,
    token_verifier: TokenVerifier | None = None,
    get_approval_mode: Callable[[str], str] | None = None,
    token_stream_grace_secs: float = DEFAULT_TOKEN_STREAM_GRACE_SECS,
    object_store: ObjectStore | None = None,
    file_set_service: FileSetService | None = None,
) -> FastAPI:
    """Create the hosted-jobs API over caller-owned stores.

    ``repository`` must be built with ``hosted_job_hmac(configuration.hmac_secret)``
    on the database ``authority`` uses. ``readiness_check`` replaces the default
    database round trip behind ``/readyz``; it must raise when not ready. A
    check still running after ``readiness_timeout_secs`` counts as not ready.
    ``on_shutdown`` runs once at server shutdown, for example to close a
    connection pool the host opened.

    A positive ``sweep_interval_secs`` runs ``HostedJobService.sweep_once``
    that often while the server is up, with ``sweep_stale_after_secs`` and
    ``sweep_limit`` as its arguments. Every instance may sweep. The service
    is also ``app.state.hosted_jobs``, for a host that sweeps on its own
    schedule instead.
    """
    if not isinstance(configuration, HostedJobConfiguration):
        raise ValueError("Explicit hosted-job server configuration is required")

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        service = app.state.hosted_jobs
        if sweep_interval_secs > 0:
            service.start_sweeper(
                sweep_interval_secs,
                stale_after_secs=sweep_stale_after_secs,
                limit=sweep_limit,
            )
        try:
            yield
        finally:
            # A stopping sweeper may be mid-pass; it must be done with the
            # stores before the host closes them.
            await run_in_threadpool(service.stop_sweeper)
            if on_shutdown is not None:
                on_shutdown()

    app = FastAPI(
        title="Bespoke Sandbox Hosted Jobs",
        version="0.1.0",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    request_auth: ContextVar[dict] = ContextVar("request_auth")

    def database_round_trip() -> None:
        # The storage protocol has no ping; a lookup that cannot match still
        # proves a connection was obtained and a statement was answered.
        try:
            repository.get(_READINESS_PROBE_ID, _READINESS_PROBE_ID)
        except NotFoundError:
            pass

    check_ready = readiness_check or database_round_trip

    @app.middleware("http")
    async def security_middleware(request: Request, call_next):
        state: dict = {"request": request}
        context_token = request_auth.set(state)
        try:
            response = await call_next(request)
            if request.url.path.startswith(("/v1/jobs", "/v1/file-sets")):
                response.headers["Cache-Control"] = "no-store"
                principal = state.get("principal")
                if principal is not None:
                    token_claims = state.get("token_claims")
                    audit_details: dict[str, object] = {
                        "status_code": response.status_code
                    }
                    if token_claims is not None:
                        audit_details["token_id"] = token_claims.token_id
                        audit_details["key_id"] = token_claims.key_id
                        audit_details["issuer"] = token_claims.issuer
                    action = path_job_mutation_action(
                        request
                    ) or job_route_action(request)
                    await run_in_threadpool(
                        authority.record_audit,
                        principal.organization_id,
                        api_key_id=(
                            None
                            if token_claims is not None
                            else principal.api_key_id
                        ),
                        action=action,
                        outcome=audit_outcome(response.status_code),
                        resource_type="http_route",
                        resource_id=action,
                        details=audit_details,
                        created_at=datetime.now(timezone.utc).isoformat(),
                    )
            return add_security_headers(response)
        finally:
            request_auth.reset(context_token)

    install_exception_handlers(app)

    def resolve_approval_mode(organization_id: str) -> str:
        state = request_auth.get({})
        pinned: dict[str, str] | None = state.get("create_approval_modes")
        if pinned is not None and organization_id in pinned:
            return pinned[organization_id]
        if get_approval_mode is not None:
            mode = get_approval_mode(organization_id)
        else:
            get_policy = getattr(authority, "get_policy", None)
            mode = (
                get_policy(organization_id).create_approval_mode
                if callable(get_policy)
                else "ignored"
            )
        if pinned is None:
            pinned = {}
            state["create_approval_modes"] = pinned
        pinned[organization_id] = mode
        return mode

    def authenticate(authorization: str | None, scope: str) -> Principal:
        state = request_auth.get({})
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
            scopes = token_scopes_for_request(
                claims, request_obj, require_mapped_route=True
            )
            if (
                scope == "jobs:submit"
                and is_create_approval_claims(claims)
                and resolve_approval_mode(claims.organization_id)
                in {"accepted", "required"}
            ):
                scopes = frozenset({"jobs:submit"})
                state["bearer_approval_claims"] = claims
                if request_obj is not None:
                    request_obj.state.bearer_approval_claims = claims
            principal = Principal(
                organization_id=claims.organization_id,
                api_key_id=f"tok:{claims.token_id}",
                scopes=scopes,
            )
        else:
            principal = authority.authenticate(credential)
        state["principal"] = principal
        if not principal.allows(scope):
            raise AuthorizationError(f"API key requires scope: {scope}")
        return principal

    if file_set_service is None and object_store is not None:
        connect = getattr(authority, "connect", None)
        if callable(connect):
            file_set_service = FileSetService(
                FileSetRepository(connect), object_store
            )
    policy_reader = getattr(authority, "get_policy", None)
    install_job_routes(
        app,
        None,
        configuration,
        authenticate,
        repository=repository,
        audit=authority.record_audit,
        token_verifier=token_verifier,
        get_approval_mode=resolve_approval_mode,
        get_policy=policy_reader if callable(policy_reader) else None,
        token_stream_grace_secs=token_stream_grace_secs,
        object_store=object_store,
        file_set_service=file_set_service,
    )

    @app.get("/healthz")
    def health() -> dict[str, str]:
        return {"status": "ok"}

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

    return app
