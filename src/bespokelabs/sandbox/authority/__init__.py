"""Shared authority primitives for control-plane, jobs, and HTTP layers."""

from .approvals import (
    APPROVAL_BYPASS_SCOPE,
    APPROVAL_ERROR_CODES,
    CREATE_APPROVAL_MODES,
    ApprovalLimitError,
    CreateApproval,
    CreateApprovalLimits,
    enforce_approval_limits,
    is_create_approval_claims,
    merge_approval_labels,
    parse_create_approval,
    parse_gpu_spec,
)
from .crypto import api_key_digest
from .errors import (
    AuthenticationError,
    AuthorizationError,
    ConflictError,
    ControlPlaneError,
    FileTooLargeError,
    NotFoundError,
    PolicyDeniedError,
    provider_error_payload,
)
from .interfaces import AuthorityStore, SeedableAuthorityStore
from .models import IssuedAPIKey, Principal
from .tokens import (
    ALLOWED_TOKEN_ALGORITHMS,
    TOKEN_ERROR_CODES,
    TokenVerificationError,
    TokenVerifier,
    TrustedIssuerConfig,
    VerifiedTokenClaims,
    looks_like_jwt,
)

__all__ = [
    "ALLOWED_TOKEN_ALGORITHMS",
    "APPROVAL_BYPASS_SCOPE",
    "APPROVAL_ERROR_CODES",
    "ApprovalLimitError",
    "AuthenticationError",
    "AuthorizationError",
    "AuthorityStore",
    "CREATE_APPROVAL_MODES",
    "ConflictError",
    "ControlPlaneError",
    "CreateApproval",
    "CreateApprovalLimits",
    "FileTooLargeError",
    "IssuedAPIKey",
    "NotFoundError",
    "PolicyDeniedError",
    "Principal",
    "SeedableAuthorityStore",
    "TOKEN_ERROR_CODES",
    "TokenVerificationError",
    "TokenVerifier",
    "TrustedIssuerConfig",
    "VerifiedTokenClaims",
    "api_key_digest",
    "enforce_approval_limits",
    "is_create_approval_claims",
    "looks_like_jwt",
    "merge_approval_labels",
    "parse_create_approval",
    "parse_gpu_spec",
    "provider_error_payload",
]
