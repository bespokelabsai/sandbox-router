"""HTTP pieces shared by the control-plane app and the jobs-only app.

Nothing here touches a store, a provider, or the hosted-job plugin, so both
app factories can use it without importing each other.
"""

from __future__ import annotations

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse

from bespokelabs.sandbox.authority.approvals import (
    ApprovalLimitError,
    is_create_approval_claims,
)
from bespokelabs.sandbox.authority.errors import (
    AuthenticationError,
    AuthorizationError,
    ConflictError,
    JobCapExceededError,
    NotFoundError,
    PolicyDeniedError,
    provider_error_payload,
)
from bespokelabs.sandbox.authority.models import Principal
from bespokelabs.sandbox.authority.scopes import (
    ROUTE_ACTION_MAP,
    TokenScopeError,
    authorize_per_resource_token,
    is_per_resource_token,
)
from bespokelabs.sandbox.authority.tokens import (
    TokenVerificationError,
    VerifiedTokenClaims,
)
from bespokelabs.sandbox.exceptions import (
    CapabilityNotSupportedError,
    ErrorCode,
    SandboxError,
)

_JOB_ROUTE_ACTIONS = {
    ("POST", "/v1/jobs"): "job.submit",
    ("GET", "/v1/jobs"): "job.find",
    ("GET", "/v1/jobs/{job_id}"): "job.read",
    ("GET", "/v1/jobs/{job_id}/result"): "job.result",
    ("GET", "/v1/jobs/{job_id}/logs"): "job.logs",
    ("POST", "/v1/jobs/{job_id}/cancel"): "job.cancel",
    ("GET", "/v1/usage/jobs"): "usage.list_jobs",
    ("POST", "/v1/file-sets"): "file_set.create",
    ("POST", "/v1/file-sets/{file_set_id}/files"): "file_set.register_file",
    ("POST", "/v1/file-sets/{file_set_id}/seal"): "file_set.seal",
    ("GET", "/v1/file-sets/{file_set_id}"): "file_set.read",
    ("DELETE", "/v1/file-sets/{file_set_id}"): "file_set.delete",
}


def matched_route_template(request: Request | None) -> str | None:
    """Return the matched Starlette/FastAPI route template, or ``None``."""
    if request is None:
        return None
    route = request.scope.get("route")
    template = getattr(route, "path", None)
    return template if isinstance(template, str) else None


_CREATE_APPROVAL_ROUTES = frozenset(
    {
        ("POST", "/v1/sandboxes"),
        ("POST", "/v1/sandboxes/{sandbox_id}/copy"),
        ("POST", "/v1/jobs"),
    }
)


def token_scopes_for_request(
    claims: VerifiedTokenClaims,
    request: Request | None,
    *,
    require_mapped_route: bool = True,
) -> frozenset[str]:
    """Resolve the effective API-key scopes for a verified signed token.

    For per-resource tokens, validates scope claims and route/action/resource
    authorization and returns the single mapped API-key scope. For other signed
    tokens, fails closed on unmapped routes when ``require_mapped_route`` is
    True and otherwise returns ``frozenset()`` (no implicit scopes).
    """
    template = matched_route_template(request)
    method = request.method.upper() if request is not None else ""
    is_create_approval_route = (method, template) in _CREATE_APPROVAL_ROUTES
    if is_create_approval_claims(claims):
        if not is_create_approval_route:
            raise TokenScopeError(
                "token_route_not_allowed",
                "Create approval tokens are only valid on create routes.",
            )
        return frozenset()
    if is_per_resource_token(claims):
        authorize_per_resource_token(
            claims,
            method=method,
            route_template=template,
            path_params=request.path_params if request is not None else {},
        )
        assert template is not None
        return ROUTE_ACTION_MAP[(method, template)].api_key_scopes
    if require_mapped_route and (
        template is None or (method, template) not in ROUTE_ACTION_MAP
    ):
        raise TokenScopeError(
            "token_route_not_allowed",
            "This route is not accessible with a signed token.",
        )
    return frozenset()


def reject_per_resource_token(request: Request, principal: Principal) -> None:
    """Reject per-resource tokens from reading organization-wide listings."""
    if principal.api_key_id.startswith("tok:") or hasattr(
        request.state, "token_claims"
    ):
        raise HTTPException(
            status_code=403,
            detail="Per-resource tokens cannot access organization usage listings",
        )


def bearer(authorization: str | None) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise AuthenticationError("Bearer API key required")
    return authorization.removeprefix("Bearer ").strip()


def add_security_headers(response: Response) -> Response:
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; connect-src 'self'; font-src 'self'; "
        "base-uri 'none'; form-action 'self'; frame-ancestors 'none'; "
        "object-src 'none'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Strict-Transport-Security"] = (
        "max-age=63072000; includeSubDomains"
    )
    if response.headers.get("content-type", "").startswith("text/html"):
        response.headers["Cache-Control"] = "no-store"
    return response


def path_job_mutation_action(request: Request) -> str | None:
    """Name a job mutation from the raw path, before routing has happened."""
    if request.method != "POST":
        return None
    if request.url.path == "/v1/jobs":
        return "job.submit"
    parts = request.url.path.split("/")
    if (
        len(parts) == 5
        and parts[1:3] == ["v1", "jobs"]
        and parts[3]
        and parts[4] == "cancel"
    ):
        return "job.cancel"
    return None


def job_route_action(request: Request) -> str:
    """Return the matched job route's fixed audit name, never a path value."""
    route = request.scope.get("route")
    template = getattr(route, "path", request.url.path)
    return _JOB_ROUTE_ACTIONS.get((request.method, template), "job.request")


def audit_outcome(status_code: int) -> str:
    if status_code < 400:
        return "success"
    return "denied" if status_code < 500 else "failure"


def install_exception_handlers(app: FastAPI) -> None:
    """Map control-plane errors to fixed JSON responses."""

    @app.exception_handler(ApprovalLimitError)
    async def approval_limit_error(
        _: Request, exc: ApprovalLimitError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=403,
            content={
                "detail": {
                    "code": exc.code,
                    "limit": exc.limit,
                    "message": exc.message,
                }
            },
        )

    @app.exception_handler(TokenVerificationError)
    async def token_verification_error(
        _: Request, exc: TokenVerificationError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=401,
            content={"detail": {"code": exc.code, "message": exc.message}},
            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
        )

    @app.exception_handler(AuthenticationError)
    async def authentication_error(
        _: Request, exc: AuthenticationError
    ) -> JSONResponse:
        return JSONResponse(status_code=401, content={"detail": str(exc)})

    @app.exception_handler(TokenScopeError)
    async def token_scope_error(
        _: Request, exc: TokenScopeError
    ) -> JSONResponse:
        return JSONResponse(status_code=403, content={"detail": exc.payload()})

    @app.exception_handler(AuthorizationError)
    async def authorization_error(
        _: Request, exc: AuthorizationError
    ) -> JSONResponse:
        return JSONResponse(status_code=403, content={"detail": str(exc)})

    @app.exception_handler(NotFoundError)
    async def not_found_error(_: Request, exc: NotFoundError) -> JSONResponse:
        return JSONResponse(status_code=404, content={"detail": str(exc)})

    @app.exception_handler(ConflictError)
    async def conflict_error(_: Request, exc: ConflictError) -> JSONResponse:
        return JSONResponse(status_code=409, content={"detail": str(exc)})

    @app.exception_handler(PolicyDeniedError)
    async def policy_denied_error(
        _: Request, exc: PolicyDeniedError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code, content={"detail": exc.payload()}
        )

    @app.exception_handler(JobCapExceededError)
    async def job_cap_exceeded_error(
        _: Request, exc: JobCapExceededError
    ) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code, content={"detail": exc.payload()}
        )

    @app.exception_handler(ValueError)
    async def invalid_request(_: Request, exc: ValueError) -> JSONResponse:
        return JSONResponse(status_code=422, content={"detail": str(exc)})

    @app.exception_handler(CapabilityNotSupportedError)
    async def capability_not_supported(
        _: Request, exc: CapabilityNotSupportedError
    ) -> JSONResponse:
        payload = provider_error_payload(exc)
        payload["code"] = "capability_not_supported"
        payload["capability"] = exc.capability
        return JSONResponse(status_code=501, content={"detail": payload})

    @app.exception_handler(SandboxError)
    async def provider_error(_: Request, exc: SandboxError) -> JSONResponse:
        status_code = 504 if exc.code is ErrorCode.TIMEOUT else 502
        if exc.code in {
            ErrorCode.BACKEND_NOT_INSTALLED,
            ErrorCode.CONFIGURATION,
            ErrorCode.FEATURE_NOT_SUPPORTED,
        }:
            status_code = 422
        return JSONResponse(
            status_code=status_code,
            content={"detail": provider_error_payload(exc)},
        )

    @app.exception_handler(Exception)
    async def unexpected_error(_: Request, __: Exception) -> JSONResponse:
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal control-plane error."},
        )
