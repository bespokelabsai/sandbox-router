"""Single-use signed create approvals and resource limit enforcement."""

from __future__ import annotations

import hashlib
import hmac
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Literal

from bespokelabs.sandbox.shapes import estimated_shape

from .tokens import VerifiedTokenClaims

CREATE_APPROVAL_MODES = frozenset({"ignored", "accepted", "required"})
APPROVAL_BYPASS_SCOPE = "approvals:bypass"
APPROVAL_IDEMPOTENCY_PREFIX = "approval:"
MAX_APPROVAL_ID_LENGTH = 255 - len(APPROVAL_IDEMPOTENCY_PREFIX)

APPROVAL_ERROR_CODES = frozenset(
    {
        "approval_required",
        "approval_invalid",
        "approval_organization_mismatch",
        "approval_kind_mismatch",
        "approval_body_hash_mismatch",
        "approval_backend_not_allowed",
        "approval_cpu_exceeded",
        "approval_memory_exceeded",
        "approval_gpu_exceeded",
        "approval_gpu_type_not_allowed",
        "approval_machine_type_not_allowed",
        "approval_image_not_allowed",
        "approval_lifetime_exceeded",
        "approval_task_count_exceeded",
        "approval_resource_mismatch",
    }
)

_SHA256_HEX_RE = re.compile(r"^[a-f0-9]{64}$")
_MAX_LABELS = 64
_LABEL_KEY_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9_./-]{0,61}[A-Za-z0-9])?$"
)
_LABEL_VALUE_RE = re.compile(r"^[A-Za-z0-9_.:/@=+ -]*$")
_RESERVED_LABEL_PREFIXES = ("bespokelabs.sandbox/",)
_RESERVED_LABEL_KEYS = frozenset(
    {
        "bespokelabs.ai/organization-id",
        "organization_id",
    }
)
_ALLOWED_LIMIT_KEYS = frozenset(
    {
        "allowed_backends",
        "max_cpu",
        "max_memory_mb",
        "max_gpu_count",
        "allowed_gpu_types",
        "allowed_machine_types",
        "allowed_image_prefixes",
        "max_lifetime_secs",
        "max_task_count",
    }
)


class ApprovalLimitError(Exception):
    """Raised when a create request violates a signed create approval."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        limit: str | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.limit = limit

    def __repr__(self) -> str:
        return (
            f"ApprovalLimitError(code={self.code!r}, "
            f"limit={self.limit!r}, message={self.message!r})"
        )


@dataclass(frozen=True)
class CreateApprovalLimits:
    """Resource and placement constraints carried by a create approval."""

    allowed_backends: frozenset[str] | None = None
    max_cpu: float | None = None
    max_memory_mb: int | None = None
    max_gpu_count: int | None = None
    allowed_gpu_types: frozenset[str] | None = None
    allowed_machine_types: frozenset[str] | None = None
    allowed_image_prefixes: tuple[str, ...] | None = None
    max_lifetime_secs: int | None = None
    max_task_count: int | None = None


@dataclass(frozen=True)
class CreateApproval:
    """Parsed, validated claims of a single-use create approval token."""

    approval_id: str
    organization_id: str
    resource_kind: Literal["sandbox", "job"]
    owner_ref: str | None
    labels: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )
    expires_at: float = 0.0
    limits: CreateApprovalLimits = field(default_factory=CreateApprovalLimits)
    request_sha256: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.labels, MappingProxyType):
            object.__setattr__(
                self, "labels", MappingProxyType(dict(self.labels))
            )

    @property
    def idempotency_key(self) -> str:
        """Return the effective idempotency key for this approval."""
        return f"{APPROVAL_IDEMPOTENCY_PREFIX}{self.approval_id}"


def is_create_approval_claims(claims: VerifiedTokenClaims) -> bool:
    """Return True when verified token claims represent a create approval."""
    token_use = claims.raw_claims.get("token_use")
    kind = claims.raw_claims.get("kind")
    if token_use == "create_approval" or kind == "create_approval":
        return True
    if token_use is not None or kind is not None:
        return False
    if claims.token_type == "create_approval":
        return True
    return isinstance(claims.raw_claims.get("approval"), Mapping)


_MAX_EXTEND_SECS = 86400 * 30


@dataclass(frozen=True)
class ExtendApproval:
    """Verified, immutable single-use intent token for extending sandbox lifetime."""

    approval_id: str
    organization_id: str
    resource_kind: str
    resource_id: str
    owner_ref: str | None = None
    expires_at: float = 0.0
    extend_secs: int | None = None
    max_extend_secs: int | None = None
    request_sha256: str | None = None


def is_extend_approval_claims(claims: VerifiedTokenClaims) -> bool:
    """Return True when verified token claims represent an extend approval."""
    explicit = [
        claims.raw_claims.get(key)
        for key in ("token_use", "kind", "token_type")
        if claims.raw_claims.get(key) is not None
    ]
    if explicit:
        return all(marker == "extend_approval" for marker in explicit)
    return claims.token_type == "extend_approval"


def parse_extend_approval(claims: VerifiedTokenClaims) -> ExtendApproval:
    """Parse and validate an :class:`ExtendApproval` from verified JWT claims."""
    if not is_extend_approval_claims(claims):
        raise ApprovalLimitError(
            "approval_invalid",
            "Token is not an extend approval.",
            limit="token_use",
        )
    approval_id = claims.token_id
    if (
        not isinstance(approval_id, str)
        or not approval_id.strip()
        or len(approval_id) > MAX_APPROVAL_ID_LENGTH
    ):
        raise ApprovalLimitError(
            "approval_invalid",
            "Extend approval token identifier (jti) is missing or too long.",
            limit="jti",
        )
    raw_claims = claims.raw_claims
    if "approval" in raw_claims and raw_claims["approval"] is not None:
        payload = raw_claims["approval"]
        if not isinstance(payload, Mapping):
            raise ApprovalLimitError(
                "approval_invalid",
                "Approval claim must be an object.",
                limit="approval",
            )
    else:
        payload = raw_claims

    resource_kind = payload.get("resource_kind", "sandbox")
    if resource_kind != "sandbox":
        raise ApprovalLimitError(
            "approval_invalid",
            "Extend approval resource_kind must be 'sandbox'.",
            limit="resource_kind",
        )

    resource_id = payload.get("resource_id") or payload.get("resource")
    if (
        not isinstance(resource_id, str)
        or not resource_id.strip()
        or len(resource_id) > 255
    ):
        raise ApprovalLimitError(
            "approval_invalid",
            "Extend approval resource_id must be a non-empty string.",
            limit="resource_id",
        )

    owner_ref = payload.get("owner_ref")
    if owner_ref is not None and (
        not isinstance(owner_ref, str)
        or not owner_ref.strip()
        or len(owner_ref) > 255
    ):
        raise ApprovalLimitError(
            "approval_invalid",
            "Extend approval owner_ref must be a non-empty string of at most 255 characters.",
            limit="owner_ref",
        )

    extend_secs = payload.get("extend_secs")
    if extend_secs is not None:
        if (
            isinstance(extend_secs, bool)
            or not isinstance(extend_secs, int)
            or not 1 <= extend_secs <= _MAX_EXTEND_SECS
        ):
            raise ApprovalLimitError(
                "approval_invalid",
                f"Extend approval extend_secs must be an integer between 1 and {_MAX_EXTEND_SECS}.",
                limit="extend_secs",
            )

    max_extend_secs = payload.get("max_extend_secs")
    if max_extend_secs is not None:
        if (
            isinstance(max_extend_secs, bool)
            or not isinstance(max_extend_secs, int)
            or not 1 <= max_extend_secs <= _MAX_EXTEND_SECS
        ):
            raise ApprovalLimitError(
                "approval_invalid",
                f"Extend approval max_extend_secs must be an integer between 1 and {_MAX_EXTEND_SECS}.",
                limit="max_extend_secs",
            )

    if extend_secs is None and max_extend_secs is None:
        raise ApprovalLimitError(
            "approval_invalid",
            "Extend approval must specify extend_secs or max_extend_secs.",
            limit="extend_secs",
        )
    if max_extend_secs is None:
        max_extend_secs = extend_secs
    elif extend_secs is not None and extend_secs > max_extend_secs:
        raise ApprovalLimitError(
            "approval_invalid",
            "Extend approval extend_secs cannot exceed max_extend_secs.",
            limit="max_extend_secs",
        )

    request_sha256 = payload.get("request_sha256")
    if request_sha256 is not None and (
        not isinstance(request_sha256, str)
        or not _SHA256_HEX_RE.fullmatch(request_sha256)
    ):
        raise ApprovalLimitError(
            "approval_invalid",
            "Extend approval request_sha256 must be a lowercase 64-character hex digest.",
            limit="request_sha256",
        )

    return ExtendApproval(
        approval_id=approval_id,
        organization_id=claims.organization_id,
        resource_kind=resource_kind,
        resource_id=resource_id.strip(),
        owner_ref=owner_ref,
        expires_at=claims.expires_at,
        extend_secs=extend_secs,
        max_extend_secs=max_extend_secs,
        request_sha256=request_sha256,
    )


def enforce_extend_approval(
    approval: ExtendApproval,
    *,
    organization_id: str,
    sandbox_id: str,
    requested_extend_secs: int | None,
    raw_body: bytes | None = None,
) -> int:
    """Validate an extend request against *approval* and return effective seconds."""
    if approval.organization_id != organization_id:
        raise ApprovalLimitError(
            "approval_organization_mismatch",
            "Extend approval organization does not match caller organization.",
            limit="organization_id",
        )
    if approval.resource_id != sandbox_id:
        raise ApprovalLimitError(
            "approval_resource_mismatch",
            "Extend approval is not bound to this sandbox.",
            limit="resource_id",
        )
    if approval.request_sha256 is not None:
        actual = hashlib.sha256(raw_body or b"").hexdigest()
        if not hmac.compare_digest(actual, approval.request_sha256):
            raise ApprovalLimitError(
                "approval_body_hash_mismatch",
                "Request body does not match extend approval request_sha256.",
                limit="request_sha256",
            )
    effective = (
        requested_extend_secs
        if requested_extend_secs is not None
        else approval.extend_secs
    )
    if (
        effective is None
        or isinstance(effective, bool)
        or not isinstance(effective, int)
        or effective < 1
    ):
        raise ApprovalLimitError(
            "approval_invalid",
            "extend_secs must be a positive integer.",
            limit="extend_secs",
        )
    if (
        approval.max_extend_secs is not None
        and effective > approval.max_extend_secs
    ):
        raise ApprovalLimitError(
            "approval_lifetime_exceeded",
            "Requested extend_secs exceeds extend approval max_extend_secs.",
            limit="max_extend_secs",
        )
    return effective


def _validate_approval_labels(raw: Any) -> dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, Mapping):
        raise ApprovalLimitError(
            "approval_invalid",
            "Approval labels must be an object of string keys and values.",
            limit="labels",
        )
    if len(raw) > _MAX_LABELS:
        raise ApprovalLimitError(
            "approval_invalid",
            f"Approval may contain at most {_MAX_LABELS} labels.",
            limit="labels",
        )
    validated: dict[str, str] = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not _LABEL_KEY_RE.fullmatch(key):
            raise ApprovalLimitError(
                "approval_invalid",
                "Approval label key is invalid.",
                limit="labels",
            )
        lowered = key.lower()
        if lowered in _RESERVED_LABEL_KEYS or any(
            lowered.startswith(prefix) for prefix in _RESERVED_LABEL_PREFIXES
        ):
            raise ApprovalLimitError(
                "approval_invalid",
                f"Approval label key {key!r} is reserved.",
                limit="labels",
            )
        if (
            not isinstance(value, str)
            or len(value) > 255
            or not _LABEL_VALUE_RE.fullmatch(value)
        ):
            raise ApprovalLimitError(
                "approval_invalid",
                "Approval label value is invalid.",
                limit="labels",
            )
        validated[key] = value
    return validated


def _parse_string_collection(
    raw: Any,
    name: str,
    *,
    lowercase: bool = False,
) -> tuple[str, ...] | None:
    if raw is None:
        return None
    if not isinstance(raw, list) or not all(
        isinstance(item, str) and item.strip() for item in raw
    ):
        raise ApprovalLimitError(
            "approval_invalid",
            f"Approval limit {name!r} must be a list of non-empty strings.",
            limit=name,
        )
    items = [item.strip() for item in raw]
    if lowercase:
        items = [item.lower() for item in items]
    return tuple(items)


def _parse_positive_int(raw: Any, name: str) -> int | None:
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 1:
        raise ApprovalLimitError(
            "approval_invalid",
            f"Approval limit {name!r} must be a positive integer.",
            limit=name,
        )
    return raw


def _parse_non_negative_int(raw: Any, name: str) -> int | None:
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
        raise ApprovalLimitError(
            "approval_invalid",
            f"Approval limit {name!r} must be a non-negative integer.",
            limit=name,
        )
    return raw


def _parse_positive_float(raw: Any, name: str) -> float | None:
    if raw is None:
        return None
    if (
        isinstance(raw, bool)
        or not isinstance(raw, (int, float))
        or not math.isfinite(float(raw))
        or float(raw) <= 0
    ):
        raise ApprovalLimitError(
            "approval_invalid",
            f"Approval limit {name!r} must be a positive finite number.",
            limit=name,
        )
    return float(raw)


def _parse_limits(raw: Any) -> CreateApprovalLimits:
    if raw is None:
        return CreateApprovalLimits()
    if not isinstance(raw, Mapping):
        raise ApprovalLimitError(
            "approval_invalid",
            "Approval limits must be an object.",
            limit="limits",
        )
    unknown = set(raw.keys()) - _ALLOWED_LIMIT_KEYS
    if unknown:
        raise ApprovalLimitError(
            "approval_invalid",
            f"Unsupported approval limit: {sorted(unknown)[0]!r}.",
            limit="limits",
        )
    backends = _parse_string_collection(
        raw.get("allowed_backends"), "allowed_backends", lowercase=True
    )
    gpu_types = _parse_string_collection(
        raw.get("allowed_gpu_types"), "allowed_gpu_types"
    )
    machine_types = _parse_string_collection(
        raw.get("allowed_machine_types"), "allowed_machine_types"
    )
    image_prefixes = _parse_string_collection(
        raw.get("allowed_image_prefixes"), "allowed_image_prefixes"
    )
    return CreateApprovalLimits(
        allowed_backends=frozenset(backends) if backends is not None else None,
        max_cpu=_parse_positive_float(raw.get("max_cpu"), "max_cpu"),
        max_memory_mb=_parse_positive_int(
            raw.get("max_memory_mb"), "max_memory_mb"
        ),
        max_gpu_count=_parse_non_negative_int(
            raw.get("max_gpu_count"), "max_gpu_count"
        ),
        allowed_gpu_types=(
            frozenset(gpu_types) if gpu_types is not None else None
        ),
        allowed_machine_types=(
            frozenset(machine_types) if machine_types is not None else None
        ),
        allowed_image_prefixes=image_prefixes,
        max_lifetime_secs=_parse_positive_int(
            raw.get("max_lifetime_secs"), "max_lifetime_secs"
        ),
        max_task_count=_parse_positive_int(
            raw.get("max_task_count"), "max_task_count"
        ),
    )


def parse_create_approval(claims: VerifiedTokenClaims) -> CreateApproval:
    """Parse and validate a :class:`CreateApproval` from verified JWT claims."""
    if not is_create_approval_claims(claims):
        raise ApprovalLimitError(
            "approval_invalid",
            "Token is not a create approval.",
            limit="token_use",
        )
    approval_id = claims.token_id
    if (
        not isinstance(approval_id, str)
        or not approval_id.strip()
        or len(approval_id) > MAX_APPROVAL_ID_LENGTH
    ):
        raise ApprovalLimitError(
            "approval_invalid",
            "Approval token identifier is missing or too long.",
            limit="jti",
        )
    raw_claims = claims.raw_claims
    if "approval" in raw_claims and raw_claims["approval"] is not None:
        payload = raw_claims["approval"]
        if not isinstance(payload, Mapping):
            raise ApprovalLimitError(
                "approval_invalid",
                "Approval claim must be an object.",
                limit="approval",
            )
    else:
        payload = raw_claims

    resource_kind = payload.get("resource_kind")
    if resource_kind not in {"sandbox", "job"}:
        raise ApprovalLimitError(
            "approval_invalid",
            "Approval resource_kind must be 'sandbox' or 'job'.",
            limit="resource_kind",
        )

    owner_ref = payload.get("owner_ref")
    if owner_ref is not None and (
        not isinstance(owner_ref, str)
        or not owner_ref.strip()
        or len(owner_ref) > 255
    ):
        raise ApprovalLimitError(
            "approval_invalid",
            "Approval owner_ref must be a non-empty string of at most 255 characters.",
            limit="owner_ref",
        )

    labels = _validate_approval_labels(payload.get("labels"))
    limits = _parse_limits(payload.get("limits"))

    request_sha256 = payload.get("request_sha256")
    if request_sha256 is not None and (
        not isinstance(request_sha256, str)
        or not _SHA256_HEX_RE.fullmatch(request_sha256)
    ):
        raise ApprovalLimitError(
            "approval_invalid",
            "Approval request_sha256 must be a lowercase 64-character hex digest.",
            limit="request_sha256",
        )

    return CreateApproval(
        approval_id=approval_id,
        organization_id=claims.organization_id,
        resource_kind=resource_kind,
        owner_ref=owner_ref,
        labels=MappingProxyType(labels),
        expires_at=claims.expires_at,
        limits=limits,
        request_sha256=request_sha256,
    )


def merge_approval_labels(
    caller_labels: Mapping[str, str] | None,
    approval_labels: Mapping[str, str],
) -> dict[str, str]:
    """Merge caller and approval labels so approval labels cannot be overwritten."""
    merged = dict(caller_labels or {})
    merged.update(approval_labels)
    if len(merged) > _MAX_LABELS:
        raise ApprovalLimitError(
            "approval_invalid",
            f"Combined labels exceed the maximum of {_MAX_LABELS}.",
            limit="labels",
        )
    return merged


def parse_gpu_spec(gpu: str | None) -> tuple[str | None, int]:
    """Parse a GPU string like ``'A100:2'`` into ``(gpu_type, count)``."""
    if not isinstance(gpu, str) or not gpu.strip():
        return None, 0
    parts = gpu.strip().split(":", 1)
    gpu_type = parts[0].strip() or None
    if len(parts) == 2 and parts[1].strip().isdigit():
        return gpu_type, int(parts[1].strip())
    return gpu_type, 1 if gpu_type is not None else 0


def _limited_shape(
    backend: str | None,
    cpu: float | None,
    memory_mb: int | None,
    template: str | None = None,
) -> tuple[float, float, float, float]:
    """Return the requested and the provisioned ``(cpu, memory_mb)``."""
    requested_cpu = 1.0 if cpu is None else float(cpu)
    requested_memory = 1024 if memory_mb is None else int(memory_mb)
    provisioned_cpu, provisioned_memory = estimated_shape(
        backend if isinstance(backend, str) else None,
        requested_cpu,
        requested_memory,
        template,
    )
    return (
        requested_cpu,
        requested_memory,
        float(provisioned_cpu),
        int(provisioned_memory),
    )


def shape_within_limits(
    limits: CreateApprovalLimits,
    backend: str,
    cpu: float | None,
    memory_mb: int | None,
    template: str | None = None,
) -> bool:
    """Whether what *backend* provisions fits the CPU and memory limits."""
    _, _, provisioned_cpu, provisioned_memory = _limited_shape(
        backend, cpu, memory_mb, template
    )
    return (limits.max_cpu is None or provisioned_cpu <= limits.max_cpu) and (
        limits.max_memory_mb is None
        or provisioned_memory <= limits.max_memory_mb
    )


def enforce_approval_limits(
    approval: CreateApproval,
    *,
    resource_kind: Literal["sandbox", "job"],
    organization_id: str | None = None,
    raw_body: bytes | None = None,
    backend: str | None = None,
    cpu: float | None = None,
    memory_mb: int | None = None,
    gpu: str | None = None,
    gpu_count: int | None = None,
    gpu_type: str | None = None,
    machine_type: str | None = None,
    image: str | None = None,
    timeout_secs: int | None = None,
    task_count: int | None = None,
    template: str | None = None,
) -> int | None:
    """Enforce every constraint present on ``approval``.

    Returns the effective ``timeout_secs`` to apply (which equals
    ``approval.limits.max_lifetime_secs`` when the caller omitted
    ``timeout_secs`` and the approval caps lifetime).
    """
    if (
        organization_id is not None
        and approval.organization_id != organization_id
    ):
        raise ApprovalLimitError(
            "approval_organization_mismatch",
            "Create approval belongs to a different organization.",
            limit="organization_id",
        )
    if approval.resource_kind != resource_kind:
        raise ApprovalLimitError(
            "approval_kind_mismatch",
            f"Create approval is for {approval.resource_kind!r}, not {resource_kind!r}.",
            limit="resource_kind",
        )
    if approval.request_sha256 is not None:
        if raw_body is None:
            raise ApprovalLimitError(
                "approval_body_hash_mismatch",
                "Create approval requires a matching raw request body.",
                limit="request_sha256",
            )
        digest = hashlib.sha256(raw_body).hexdigest()
        if not hmac.compare_digest(digest, approval.request_sha256):
            raise ApprovalLimitError(
                "approval_body_hash_mismatch",
                "Request body does not match approval request_sha256.",
                limit="request_sha256",
            )

    limits = approval.limits
    if limits.allowed_backends is not None:
        normalized_backend = (
            backend.lower().strip() if isinstance(backend, str) else None
        )
        if not limits.allowed_backends:
            raise ApprovalLimitError(
                "approval_backend_not_allowed",
                "Create approval allows no backends.",
                limit="allowed_backends",
            )
        if (
            normalized_backend is None
            or normalized_backend not in limits.allowed_backends
        ):
            raise ApprovalLimitError(
                "approval_backend_not_allowed",
                f"Backend {normalized_backend!r} is not allowed by create approval.",
                limit="allowed_backends",
            )

    requested_cpu, requested_memory, effective_cpu, effective_memory = (
        _limited_shape(backend, cpu, memory_mb, template)
    )
    if limits.max_cpu is not None and effective_cpu > limits.max_cpu:
        label = "Requested" if effective_cpu == requested_cpu else "Provisioned"
        raise ApprovalLimitError(
            "approval_cpu_exceeded",
            f"{label} CPU ({effective_cpu}) exceeds approval limit ({limits.max_cpu}).",
            limit="max_cpu",
        )

    if (
        limits.max_memory_mb is not None
        and effective_memory > limits.max_memory_mb
    ):
        label = (
            "Requested"
            if effective_memory == requested_memory
            else "Provisioned"
        )
        raise ApprovalLimitError(
            "approval_memory_exceeded",
            f"{label} memory ({effective_memory} MB) exceeds approval limit ({limits.max_memory_mb} MB).",
            limit="max_memory_mb",
        )

    parsed_gpu_type, parsed_gpu_count = parse_gpu_spec(gpu)
    effective_gpu_count = max(parsed_gpu_count, int(gpu_count or 0))
    if limits.max_gpu_count is not None:
        if effective_gpu_count > limits.max_gpu_count:
            raise ApprovalLimitError(
                "approval_gpu_exceeded",
                f"Requested GPU count ({effective_gpu_count}) exceeds approval limit ({limits.max_gpu_count}).",
                limit="max_gpu_count",
            )

    if limits.allowed_gpu_types is not None:
        requested_gpu_types = [
            item for item in (parsed_gpu_type, gpu_type) if item is not None
        ]
        if effective_gpu_count > 0 and not requested_gpu_types:
            raise ApprovalLimitError(
                "approval_gpu_type_not_allowed",
                "GPU request must specify an allowed GPU type.",
                limit="allowed_gpu_types",
            )
        for requested_type in requested_gpu_types:
            if requested_type not in limits.allowed_gpu_types:
                raise ApprovalLimitError(
                    "approval_gpu_type_not_allowed",
                    f"GPU type {requested_type!r} is not allowed by create approval.",
                    limit="allowed_gpu_types",
                )

    if limits.allowed_machine_types is not None:
        if (
            machine_type is None
            or not isinstance(machine_type, str)
            or not machine_type.strip()
        ):
            raise ApprovalLimitError(
                "approval_machine_type_not_allowed",
                "Request must specify an allowed machine type.",
                limit="allowed_machine_types",
            )
        if machine_type not in limits.allowed_machine_types:
            raise ApprovalLimitError(
                "approval_machine_type_not_allowed",
                f"Machine type {machine_type!r} is not allowed by create approval.",
                limit="allowed_machine_types",
            )

    if limits.allowed_image_prefixes is not None and image is not None:
        if not any(
            image.startswith(prefix) for prefix in limits.allowed_image_prefixes
        ):
            raise ApprovalLimitError(
                "approval_image_not_allowed",
                f"Image {image!r} does not match any allowed approval prefix.",
                limit="allowed_image_prefixes",
            )

    effective_timeout = timeout_secs
    if limits.max_lifetime_secs is not None:
        if timeout_secs is None:
            effective_timeout = limits.max_lifetime_secs
        elif int(timeout_secs) > limits.max_lifetime_secs:
            raise ApprovalLimitError(
                "approval_lifetime_exceeded",
                f"Requested timeout ({int(timeout_secs)}s) exceeds approval limit ({limits.max_lifetime_secs}s).",
                limit="max_lifetime_secs",
            )

    if limits.max_task_count is not None:
        effective_tasks = 1 if task_count is None else int(task_count)
        if effective_tasks > limits.max_task_count:
            raise ApprovalLimitError(
                "approval_task_count_exceeded",
                f"Requested task count ({effective_tasks}) exceeds approval limit ({limits.max_task_count}).",
                limit="max_task_count",
            )

    return effective_timeout
