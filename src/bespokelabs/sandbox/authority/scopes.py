"""Fixed per-resource token action vocabulary and exhaustive route mapping."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Literal

from .errors import AuthorizationError
from .tokens import VerifiedTokenClaims

ResourceKind = Literal["sandbox", "job"]

VALID_RESOURCE_KINDS: frozenset[str] = frozenset({"sandbox", "job"})
MAX_TOKEN_RESOURCES = 32
DEFAULT_TOKEN_STREAM_GRACE_SECS = 5.0

_WILDCARD_CHARS = ("*", "?")
_RESOURCE_CLAIM_KEYS = frozenset(
    {"resource", "resources", "actions", "resource_kind"}
)

TOKEN_SCOPE_ERROR_CODES: frozenset[str] = frozenset(
    {
        "token_invalid_scope",
        "token_wildcard_forbidden",
        "token_route_not_allowed",
        "token_action_not_allowed",
        "token_resource_not_allowed",
    }
)

# Maps (resource_kind, action) to the single existing API-key scope required by
# downstream service checks, keeping one permission model across API keys and
# per-resource signed tokens.
ACTION_TO_API_KEY_SCOPE: Mapping[tuple[ResourceKind, str], str] = (
    MappingProxyType(
        {
            ("sandbox", "read_status"): "sandboxes:read",
            ("sandbox", "read_resources"): "usage:read",
            ("sandbox", "heartbeat"): "sandboxes:execute",
            ("sandbox", "exec"): "sandboxes:execute",
            ("sandbox", "read_files"): "sandboxes:execute",
            ("sandbox", "write_files"): "sandboxes:execute",
            ("sandbox", "snapshot"): "sandboxes:snapshot",
            ("sandbox", "suspend"): "sandboxes:execute",
            ("sandbox", "wake"): "sandboxes:execute",
            ("sandbox", "network"): "sandboxes:network",
            ("sandbox", "ports"): "sandboxes:network",
            ("sandbox", "delete"): "sandboxes:terminate",
            ("job", "read_status"): "jobs:read",
            ("job", "read_logs"): "jobs:logs",
            ("job", "stream_logs"): "jobs:logs",
            ("job", "read_result"): "jobs:result",
            ("job", "cancel"): "jobs:cancel",
        }
    )
)

_EXTRA_API_KEY_SCOPES: Mapping[tuple[ResourceKind, str], frozenset[str]] = (
    MappingProxyType(
        {
            ("sandbox", "read_resources"): frozenset({"sandboxes:read"}),
        }
    )
)

TOKEN_ACTIONS: frozenset[str] = frozenset(
    action for _, action in ACTION_TO_API_KEY_SCOPE
)


def api_key_scope_for(resource_kind: ResourceKind, action: str) -> str:
    """Return the primary API-key scope mapped to ``(resource_kind, action)``."""
    return ACTION_TO_API_KEY_SCOPE[(resource_kind, action)]


def api_key_scopes_for(
    resource_kind: ResourceKind, action: str
) -> frozenset[str]:
    """Return all API-key scopes required by ``(resource_kind, action)``."""
    primary = ACTION_TO_API_KEY_SCOPE[(resource_kind, action)]
    extra = _EXTRA_API_KEY_SCOPES.get((resource_kind, action), frozenset())
    return frozenset({primary, *extra})


@dataclass(frozen=True)
class RouteAction:
    """Authorization descriptor for one ``(method, route_template)`` entry.

    When ``action`` is ``None``, the route is explicitly refused for
    per-resource signed tokens (for example, create, list, or org-wide admin
    routes).
    """

    action: str | None
    resource_kind: ResourceKind | None = None
    resource_param: str | None = None

    def __post_init__(self) -> None:
        if self.action is None:
            if (
                self.resource_kind is not None
                or self.resource_param is not None
            ):
                raise ValueError(
                    "Refused route descriptors must not set resource fields"
                )
            return
        if self.action not in TOKEN_ACTIONS:
            raise ValueError(f"Unknown token action: {self.action!r}")
        if self.resource_kind not in VALID_RESOURCE_KINDS:
            raise ValueError(
                f"Invalid resource_kind for action {self.action!r}: "
                f"{self.resource_kind!r}"
            )
        if not self.resource_param:
            raise ValueError(
                f"resource_param is required for action {self.action!r}"
            )
        if (self.resource_kind, self.action) not in ACTION_TO_API_KEY_SCOPE:
            raise ValueError(
                f"No API-key scope mapping for "
                f"({self.resource_kind!r}, {self.action!r})"
            )

    @property
    def api_key_scope(self) -> str | None:
        """Return the primary mapped API-key scope, or ``None`` if refused."""
        if self.action is None or self.resource_kind is None:
            return None
        return ACTION_TO_API_KEY_SCOPE[(self.resource_kind, self.action)]

    @property
    def api_key_scopes(self) -> frozenset[str]:
        """Return all mapped API-key scopes, or empty when refused."""
        if self.action is None or self.resource_kind is None:
            return frozenset()
        return api_key_scopes_for(self.resource_kind, self.action)


_DENIED = RouteAction(action=None)


# Exhaustive map of every /v1 HTTP route across the control plane and hosted
# jobs apps. Routes absent from this map are refused fail-closed for signed
# token callers.
ROUTE_ACTION_MAP: Mapping[tuple[str, str], RouteAction] = MappingProxyType(
    {
        # Session & dashboard
        ("POST", "/v1/dashboard/session"): _DENIED,
        ("DELETE", "/v1/dashboard/session"): _DENIED,
        ("GET", "/v1/session"): _DENIED,
        # Organization bootstrap & API keys
        ("POST", "/v1/organizations"): _DENIED,
        ("GET", "/v1/api-keys"): _DENIED,
        ("POST", "/v1/api-keys"): _DENIED,
        ("POST", "/v1/api-keys/{key_id}/rotate"): _DENIED,
        ("DELETE", "/v1/api-keys/{key_id}"): _DENIED,
        # Org-wide policies, providers, alerts, webhooks, audit, retention, exports
        ("GET", "/v1/policies/current"): _DENIED,
        ("PUT", "/v1/policies/current"): _DENIED,
        ("GET", "/v1/policy-summary"): _DENIED,
        ("GET", "/v1/providers"): _DENIED,
        ("POST", "/v1/providers/{backend}/health-check"): _DENIED,
        ("GET", "/v1/alerts/configuration"): _DENIED,
        ("PUT", "/v1/alerts/configuration"): _DENIED,
        ("GET", "/v1/alerts"): _DENIED,
        ("GET", "/v1/lifecycle/overview"): _DENIED,
        ("POST", "/v1/webhooks"): _DENIED,
        ("GET", "/v1/webhooks"): _DENIED,
        ("DELETE", "/v1/webhooks/{webhook_id}"): _DENIED,
        ("GET", "/v1/audit"): _DENIED,
        ("GET", "/v1/retention/current"): _DENIED,
        ("PUT", "/v1/retention/current"): _DENIED,
        ("POST", "/v1/retention/apply"): _DENIED,
        ("GET", "/v1/exports/{kind}.csv"): _DENIED,
        ("GET", "/v1/costs"): _DENIED,
        ("GET", "/v1/usage/sandboxes"): _DENIED,
        ("GET", "/v1/usage/jobs"): _DENIED,
        # Reconciliation & quarantine
        ("GET", "/v1/reconciliation"): _DENIED,
        ("GET", "/v1/reconciliation/quarantine"): _DENIED,
        (
            "POST",
            "/v1/reconciliation/quarantine/{quarantine_id}/resolve",
        ): _DENIED,
        ("POST", "/v1/reconciliation/{backend}"): _DENIED,
        # Images
        ("POST", "/v1/images/build"): _DENIED,
        # Sandbox collection / create / bulk routes (refused for per-resource tokens)
        ("POST", "/v1/sandboxes"): _DENIED,
        ("GET", "/v1/sandboxes"): _DENIED,
        ("POST", "/v1/sandboxes/terminate"): _DENIED,
        ("POST", "/v1/sandboxes/bulk-terminate"): _DENIED,
        ("POST", "/v1/sandboxes/{sandbox_id}/copy"): _DENIED,
        ("GET", "/v1/snapshots"): _DENIED,
        ("DELETE", "/v1/snapshots/{snapshot_id}"): _DENIED,
        # Registry credentials and managed images (refused for per-resource tokens)
        ("POST", "/v1/registry-credentials"): _DENIED,
        ("GET", "/v1/registry-credentials"): _DENIED,
        ("DELETE", "/v1/registry-credentials/{cred_id}"): _DENIED,
        ("POST", "/v1/images/import"): _DENIED,
        ("POST", "/v1/images/reconcile"): _DENIED,
        ("GET", "/v1/images"): _DENIED,
        ("GET", "/v1/images/{image_id}"): _DENIED,
        ("DELETE", "/v1/images/{image_id}"): _DENIED,
        ("POST", "/v1/images/{image_id}/prepare"): _DENIED,
        ("GET", "/v1/images/{image_id}/artifacts"): _DENIED,
        # Per-sandbox routes
        ("GET", "/v1/sandboxes/{sandbox_id}"): RouteAction(
            action="read_status",
            resource_kind="sandbox",
            resource_param="sandbox_id",
        ),
        ("GET", "/v1/sandboxes/{sandbox_id}/detail"): RouteAction(
            action="read_status",
            resource_kind="sandbox",
            resource_param="sandbox_id",
        ),
        ("GET", "/v1/sandboxes/{sandbox_id}/resources"): RouteAction(
            action="read_resources",
            resource_kind="sandbox",
            resource_param="sandbox_id",
        ),
        ("PUT", "/v1/sandboxes/{sandbox_id}/network"): RouteAction(
            action="network",
            resource_kind="sandbox",
            resource_param="sandbox_id",
        ),
        ("POST", "/v1/sandboxes/{sandbox_id}/attach"): RouteAction(
            action="exec",
            resource_kind="sandbox",
            resource_param="sandbox_id",
        ),
        ("POST", "/v1/sandboxes/{sandbox_id}/heartbeat"): RouteAction(
            action="heartbeat",
            resource_kind="sandbox",
            resource_param="sandbox_id",
        ),
        # Billable lifetime extension is forbidden for plain per-resource
        # tokens; callers must present a single-use extend_approval intent
        # token (or an API key when approval mode allows it).
        ("POST", "/v1/sandboxes/{sandbox_id}/extend"): _DENIED,
        ("POST", "/v1/sandboxes/{sandbox_id}/execute"): RouteAction(
            action="exec",
            resource_kind="sandbox",
            resource_param="sandbox_id",
        ),
        (
            "GET",
            "/v1/sandboxes/{sandbox_id}/executions/{exec_id}",
        ): RouteAction(
            action="exec",
            resource_kind="sandbox",
            resource_param="sandbox_id",
        ),
        (
            "POST",
            "/v1/sandboxes/{sandbox_id}/executions/{exec_id}/cancel",
        ): RouteAction(
            action="exec",
            resource_kind="sandbox",
            resource_param="sandbox_id",
        ),
        ("GET", "/v1/sandboxes/{sandbox_id}/files"): RouteAction(
            action="read_files",
            resource_kind="sandbox",
            resource_param="sandbox_id",
        ),
        ("GET", "/v1/sandboxes/{sandbox_id}/files/content"): RouteAction(
            action="read_files",
            resource_kind="sandbox",
            resource_param="sandbox_id",
        ),
        ("PUT", "/v1/sandboxes/{sandbox_id}/files/content"): RouteAction(
            action="write_files",
            resource_kind="sandbox",
            resource_param="sandbox_id",
        ),
        ("POST", "/v1/sandboxes/{sandbox_id}/files/export"): RouteAction(
            action="read_files",
            resource_kind="sandbox",
            resource_param="sandbox_id",
        ),
        ("POST", "/v1/sandboxes/{sandbox_id}/files/import"): RouteAction(
            action="write_files",
            resource_kind="sandbox",
            resource_param="sandbox_id",
        ),
        (
            "POST",
            "/v1/sandboxes/{sandbox_id}/files/import/{transfer_id}/apply",
        ): RouteAction(
            action="write_files",
            resource_kind="sandbox",
            resource_param="sandbox_id",
        ),
        ("POST", "/v1/sandboxes/{sandbox_id}/snapshots"): RouteAction(
            action="snapshot",
            resource_kind="sandbox",
            resource_param="sandbox_id",
        ),
        ("POST", "/v1/sandboxes/{sandbox_id}/suspend"): RouteAction(
            action="suspend",
            resource_kind="sandbox",
            resource_param="sandbox_id",
        ),
        ("POST", "/v1/sandboxes/{sandbox_id}/wake"): RouteAction(
            action="wake",
            resource_kind="sandbox",
            resource_param="sandbox_id",
        ),
        ("POST", "/v1/sandboxes/{sandbox_id}/resume"): RouteAction(
            action="wake",
            resource_kind="sandbox",
            resource_param="sandbox_id",
        ),
        ("POST", "/v1/sandboxes/{sandbox_id}/ports"): RouteAction(
            action="ports",
            resource_kind="sandbox",
            resource_param="sandbox_id",
        ),
        ("POST", "/v1/sandboxes/{sandbox_id}/agent"): RouteAction(
            action="exec",
            resource_kind="sandbox",
            resource_param="sandbox_id",
        ),
        ("DELETE", "/v1/sandboxes/{sandbox_id}"): RouteAction(
            action="delete",
            resource_kind="sandbox",
            resource_param="sandbox_id",
        ),
        # Staged file sets (refused for per-resource tokens)
        ("POST", "/v1/file-sets"): _DENIED,
        ("POST", "/v1/file-sets/{file_set_id}/files"): _DENIED,
        ("POST", "/v1/file-sets/{file_set_id}/seal"): _DENIED,
        ("GET", "/v1/file-sets/{file_set_id}"): _DENIED,
        ("DELETE", "/v1/file-sets/{file_set_id}"): _DENIED,
        # Hosted job collection / create routes (refused for per-resource tokens)
        ("POST", "/v1/jobs"): _DENIED,
        ("GET", "/v1/jobs"): _DENIED,
        # Per-job routes
        ("GET", "/v1/jobs/{job_id}"): RouteAction(
            action="read_status",
            resource_kind="job",
            resource_param="job_id",
        ),
        ("GET", "/v1/jobs/{job_id}/wait"): RouteAction(
            action="read_status",
            resource_kind="job",
            resource_param="job_id",
        ),
        ("GET", "/v1/jobs/{job_id}/result"): RouteAction(
            action="read_result",
            resource_kind="job",
            resource_param="job_id",
        ),
        ("GET", "/v1/jobs/{job_id}/logs"): RouteAction(
            action="read_logs",
            resource_kind="job",
            resource_param="job_id",
        ),
        ("GET", "/v1/jobs/{job_id}/logs/stream"): RouteAction(
            action="stream_logs",
            resource_kind="job",
            resource_param="job_id",
        ),
        ("POST", "/v1/jobs/{job_id}/cancel"): RouteAction(
            action="cancel",
            resource_kind="job",
            resource_param="job_id",
        ),
    }
)


class TokenScopeError(AuthorizationError):
    """Raised when a signed token fails scope or route-level authorization."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message

    def payload(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message}


@dataclass(frozen=True)
class PerResourceScope:
    """Validated per-resource scope claims extracted from a signed token."""

    resources: frozenset[str]
    actions: frozenset[str]
    resource_kind: ResourceKind | None = None


def _contains_wildcard(value: str) -> bool:
    return any(ch in value for ch in _WILDCARD_CHARS)


def is_per_resource_token(claims: VerifiedTokenClaims) -> bool:
    """Return True when ``claims`` carries per-resource token markers or fields."""
    if claims.token_type == "resource":
        return True
    raw = claims.raw_claims
    for key in ("kind", "token_use", "token_type"):
        if raw.get(key) == "resource":
            return True
    return any(key in raw for key in _RESOURCE_CLAIM_KEYS)


def parse_per_resource_scope(claims: VerifiedTokenClaims) -> PerResourceScope:
    """Parse and strictly validate per-resource claims from ``claims``.

    Raises :class:`TokenScopeError` (HTTP 403) on missing, malformed, or
    wildcard-containing scope claims.
    """
    raw = claims.raw_claims
    has_single = "resource" in raw
    has_many = "resources" in raw
    if has_single and has_many:
        raise TokenScopeError(
            "token_invalid_scope",
            "Token must not specify both 'resource' and 'resources'.",
        )
    if not has_single and not has_many:
        raise TokenScopeError(
            "token_invalid_scope",
            "Per-resource token is missing 'resource' or 'resources'.",
        )

    raw_resources: list[Any]
    if has_single:
        single = raw["resource"]
        if not isinstance(single, str):
            raise TokenScopeError(
                "token_invalid_scope",
                "Token 'resource' claim must be a non-empty string.",
            )
        raw_resources = [single]
    else:
        many = raw["resources"]
        if not isinstance(many, list) or not many:
            raise TokenScopeError(
                "token_invalid_scope",
                "Token 'resources' claim must be a non-empty list of strings.",
            )
        if len(many) > MAX_TOKEN_RESOURCES:
            raise TokenScopeError(
                "token_invalid_scope",
                f"Token 'resources' claim exceeds maximum of "
                f"{MAX_TOKEN_RESOURCES} entries.",
            )
        raw_resources = many

    resources: set[str] = set()
    for item in raw_resources:
        if not isinstance(item, str) or not item or item != item.strip():
            raise TokenScopeError(
                "token_invalid_scope",
                "Each token resource identifier must be a non-empty string.",
            )
        if _contains_wildcard(item):
            raise TokenScopeError(
                "token_wildcard_forbidden",
                "Wildcards are not permitted in token resource identifiers.",
            )
        resources.add(item)

    if "actions" not in raw:
        raise TokenScopeError(
            "token_invalid_scope",
            "Per-resource token is missing 'actions'.",
        )
    raw_actions = raw["actions"]
    if not isinstance(raw_actions, list) or not raw_actions:
        raise TokenScopeError(
            "token_invalid_scope",
            "Token 'actions' claim must be a non-empty list of strings.",
        )

    actions: set[str] = set()
    for item in raw_actions:
        if not isinstance(item, str) or not item or item != item.strip():
            raise TokenScopeError(
                "token_invalid_scope",
                "Each token action must be a non-empty string.",
            )
        if _contains_wildcard(item):
            raise TokenScopeError(
                "token_wildcard_forbidden",
                "Wildcards are not permitted in token actions.",
            )
        if item not in TOKEN_ACTIONS:
            raise TokenScopeError(
                "token_invalid_scope",
                f"Token action is not recognized: {item!r}.",
            )
        actions.add(item)

    resource_kind: ResourceKind | None = None
    if "resource_kind" in raw and raw["resource_kind"] is not None:
        raw_kind = raw["resource_kind"]
        if (
            not isinstance(raw_kind, str)
            or raw_kind not in VALID_RESOURCE_KINDS
        ):
            raise TokenScopeError(
                "token_invalid_scope",
                "Token 'resource_kind' must be 'sandbox' or 'job'.",
            )
        resource_kind = raw_kind  # type: ignore[assignment]

    return PerResourceScope(
        resources=frozenset(resources),
        actions=frozenset(actions),
        resource_kind=resource_kind,
    )


def authorize_per_resource_token(
    claims: VerifiedTokenClaims,
    *,
    method: str,
    route_template: str | None,
    path_params: Mapping[str, Any],
) -> str:
    """Authorize a per-resource token against one matched HTTP route.

    Returns the single existing API-key scope to grant for this request.
    Raises :class:`TokenScopeError` (HTTP 403) when denied.
    """
    scope = parse_per_resource_scope(claims)
    if route_template is None:
        raise TokenScopeError(
            "token_route_not_allowed",
            "This route is not accessible with a per-resource token.",
        )
    descriptor = ROUTE_ACTION_MAP.get((method.upper(), route_template))
    if descriptor is None or descriptor.action is None:
        raise TokenScopeError(
            "token_route_not_allowed",
            "This route is not accessible with a per-resource token.",
        )
    if descriptor.action not in scope.actions:
        raise TokenScopeError(
            "token_action_not_allowed",
            f"Token does not grant action '{descriptor.action}'.",
        )
    if (
        scope.resource_kind is not None
        and descriptor.resource_kind != scope.resource_kind
    ):
        raise TokenScopeError(
            "token_resource_not_allowed",
            "Token is not scoped to this resource kind.",
        )
    assert descriptor.resource_param is not None
    resource_id = path_params.get(descriptor.resource_param)
    if not isinstance(resource_id, str) or resource_id not in scope.resources:
        raise TokenScopeError(
            "token_resource_not_allowed",
            "Token does not grant access to the requested resource.",
        )
    mapped_scope = descriptor.api_key_scope
    assert mapped_scope is not None
    return mapped_scope
