"""Concrete cloud provider operational adapters for the control plane.

Ships health-check, reconciliation (listing + direct lookup), and
out-of-process termination adapters for Kubernetes, Modal, Daytona, E2B,
and Tensorlake.

All cloud SDK imports are lazy inside the default client factories so this
module loads with zero optional provider dependencies installed and tests can
inject fake clients without network I/O.
"""

from __future__ import annotations

import inspect
import os
import re
import threading
import time
import uuid
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, TypeVar

from bespokelabs.sandbox.exceptions import (
    BackendNotInstalledError,
    ErrorOutcome,
    SandboxAuthenticationError,
    SandboxConfigurationError,
    SandboxConnectionError,
    SandboxError,
    SandboxExecutionError,
    SandboxNotFoundError,
    SandboxTimeoutError,
)
from bespokelabs.sandbox.sandboxes.errors import normalize_provider_error
from bespokelabs.sandbox.sandboxes.provenance import (
    INCARNATION_ID_LABEL,
    PROVENANCE_LABEL,
    SANDBOX_ID_LABEL,
)
from bespokelabs.sandbox.sandboxes.reconciliation import (
    PROVIDER_STATUSES,
    ProviderObservation,
    ProviderReconciler,
    ProviderResourceLookup,
)
from bespokelabs.sandbox.sandboxes.security import redact_payload

TENANT_ORG_LABEL = "bespokelabs.sandbox/organization-id"
_RESERVED_PROVENANCE_LABELS = frozenset(
    {SANDBOX_ID_LABEL, INCARNATION_ID_LABEL, PROVENANCE_LABEL}
)
TENANT_ORG_LABEL_ALIASES: tuple[str, ...] = (
    TENANT_ORG_LABEL,
    "bespokelabs.ai/organization-id",
    "organization_id",
)
DEFAULT_PROBE_TIMEOUT_SECS = 10.0
DEFAULT_KUBERNETES_NAMESPACE = "default"

_T = TypeVar("_T")

SUPPORTED_PROVIDERS = frozenset(
    {"kubernetes", "modal", "daytona", "e2b", "tensorlake"}
)

HEALTH_STATUSES = frozenset({"healthy", "degraded", "unhealthy"})

_ERROR_MAX_LEN = 240
_EXTRA_SECRET_PATTERNS = re.compile(
    r"(?:"
    r"(?:api[_-]?key|token|secret|password|authorization)\s*[:=]\s*\S+"
    r"|e2b_[A-Za-z0-9_-]+"
    r"|dtn_[A-Za-z0-9_-]+"
    r"|tl_[A-Za-z0-9_-]+"
    r"|ak-[A-Za-z0-9_-]+"
    r"|as-[A-Za-z0-9_-]+"
    r"|sk-[A-Za-z0-9_-]+"
    r")",
    re.IGNORECASE,
)

_NOT_FOUND_CLASS_NAMES = frozenset(
    {
        "NotFoundError",
        "NotFoundException",
        "DaytonaNotFoundError",
        "SandboxNotFoundError",
        "ResourceNotFoundError",
    }
)
_AUTH_CLASS_NAMES = frozenset(
    {
        "AuthenticationError",
        "AuthorizationError",
        "AuthError",
        "DaytonaAuthenticationError",
        "DaytonaForbiddenError",
        "UnauthorizedError",
        "ForbiddenError",
    }
)
_TIMEOUT_CLASS_NAMES = frozenset(
    {
        "TimeoutError",
        "DaytonaTimeoutError",
        "TimeoutException",
        "ReadTimeout",
        "ConnectTimeout",
    }
)
_TRANSIENT_CLASS_NAMES = frozenset(
    {
        "DaytonaConnectionError",
        "SandboxConnectionError",
        "RateLimitError",
        "ServiceUnavailableError",
        "APIConnectionError",
        "InternalServerError",
    }
)
_TRANSIENT_HTTP_STATUSES = frozenset({408, 429, 500, 502, 503, 504})

_CANONICAL_STATE_MAP: dict[str, str] = {
    # Provisioning
    "pending": "provisioning",
    "creating": "provisioning",
    "starting": "provisioning",
    "initializing": "provisioning",
    "provisioning": "provisioning",
    "building": "provisioning",
    "restoring": "provisioning",
    "queued": "provisioning",
    "scheduled": "provisioning",
    # Running
    "running": "running",
    "started": "running",
    "active": "running",
    "ready": "running",
    # Stopping
    "stopping": "stopping",
    "terminating": "stopping",
    "destroying": "stopping",
    "deleting": "stopping",
    "archiving": "stopping",
    "pausing": "stopping",
    "suspending": "stopping",
    "shutting_down": "stopping",
    "killing": "stopping",
    # Terminated
    "terminated": "terminated",
    "stopped": "terminated",
    "destroyed": "terminated",
    "deleted": "terminated",
    "archived": "terminated",
    "paused": "terminated",
    "suspended": "terminated",
    "killed": "terminated",
    "succeeded": "terminated",
    "completed": "terminated",
    "exited": "terminated",
    "ended": "terminated",
    # Failed
    "failed": "failed",
    "error": "failed",
    "errored": "failed",
    "build_failed": "failed",
    "crashed": "failed",
    "timeout": "failed",
    "timed_out": "failed",
    # Unknown
    "unknown": "unknown",
}


class HealthCheckResult(dict):
    """Structured provider health report compatible with boolean checks.

    Behaves as a plain ``dict`` with keys ``backend``, ``status``
    (``healthy`` / ``degraded`` / ``unhealthy``), ``latency_ms``,
    ``checked_at``, and ``error`` (sanitized). Evaluates truthy only when
    ``status == "healthy"``, so it plugs directly into
    ``SandboxService(provider_health_checks=...)``.
    """

    def __bool__(self) -> bool:
        return self.get("status") == "healthy"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _http_status(exc: BaseException) -> int | None:
    for attr in ("status", "status_code"):
        value = getattr(exc, attr, None)
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    response = getattr(exc, "response", None)
    if response is not None:
        value = getattr(response, "status_code", None)
        if isinstance(value, int) and not isinstance(value, bool):
            return value
    return None


def _is_not_found(exc: BaseException) -> bool:
    if isinstance(exc, SandboxNotFoundError):
        return True
    if _http_status(exc) == 404:
        return True
    return type(exc).__name__ in _NOT_FOUND_CLASS_NAMES


def _is_auth_error(exc: BaseException) -> bool:
    if isinstance(exc, (SandboxAuthenticationError, PermissionError)):
        return True
    if _http_status(exc) in (401, 403):
        return True
    return type(exc).__name__ in _AUTH_CLASS_NAMES


def _is_timeout_error(exc: BaseException) -> bool:
    if isinstance(exc, (SandboxTimeoutError, TimeoutError)):
        return True
    if _http_status(exc) in (408, 504):
        return True
    return type(exc).__name__ in _TIMEOUT_CLASS_NAMES


def _is_transient_error(exc: BaseException) -> bool:
    if _is_not_found(exc) or _is_auth_error(exc):
        return False
    if _is_timeout_error(exc):
        return True
    if isinstance(exc, (SandboxConnectionError, ConnectionError)):
        return True
    if _http_status(exc) in _TRANSIENT_HTTP_STATUSES:
        return True
    if type(exc).__name__ in _TRANSIENT_CLASS_NAMES:
        return True
    return type(exc).__module__.startswith("urllib3")


def _sanitize_error(exc: BaseException) -> str:
    """Return a bounded, secret-redacted error description."""
    raw = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
    redacted = str(redact_payload(raw))
    redacted = _EXTRA_SECRET_PATTERNS.sub("[REDACTED]", redacted)
    redacted = " ".join(redacted.split())
    if len(redacted) > _ERROR_MAX_LEN:
        return redacted[: _ERROR_MAX_LEN - 3] + "..."
    return redacted


def _classify_provider_error(
    exc: Exception,
    *,
    backend: str,
    op: str,
    provider_resource_id: str | None = None,
) -> SandboxError:
    """Normalize a raw provider SDK exception into ``SandboxError``."""
    context: dict[str, Any] = {}
    status = _http_status(exc)
    if status is not None:
        context["provider_status"] = status
    if provider_resource_id:
        context["provider_resource_id"] = provider_resource_id

    if isinstance(exc, SandboxError):
        return normalize_provider_error(exc, backend=backend, op=op)
    if _is_not_found(exc):
        return SandboxNotFoundError(
            f"{backend} resource was not found during {op}.",
            backend=backend,
            op=op,
            context=context,
            outcome=ErrorOutcome.FAILED,
        )
    if _is_auth_error(exc):
        return SandboxAuthenticationError(
            f"{backend} authentication or authorization failed during {op}.",
            backend=backend,
            op=op,
            context=context,
            outcome=ErrorOutcome.FAILED,
        )
    if _is_timeout_error(exc):
        return SandboxTimeoutError(
            f"{backend} {op} timed out.",
            backend=backend,
            op=op,
            context=context,
            retryable=True,
            outcome=ErrorOutcome.UNKNOWN,
        )
    if _is_transient_error(exc):
        return SandboxConnectionError(
            f"{backend} {op} encountered a transient provider error.",
            backend=backend,
            op=op,
            context=context,
            retryable=True,
            outcome=ErrorOutcome.UNKNOWN,
        )
    return SandboxExecutionError(
        f"{backend} {op} failed.",
        backend=backend,
        op=op,
        context=context,
        outcome=ErrorOutcome.UNKNOWN,
    )


def map_provider_status(raw: object) -> str:
    """Map a raw provider state or enum value into ``PROVIDER_STATUSES``."""
    if raw is None:
        return "unknown"
    value = getattr(raw, "value", raw)
    if not isinstance(value, str):
        value = str(value)
    normalized = value.strip().lower().replace("-", "_").replace(" ", "_")
    mapped = _CANONICAL_STATE_MAP.get(normalized, "unknown")
    return mapped if mapped in PROVIDER_STATUSES else "unknown"


def _make_observation(
    *,
    backend: str,
    op: str,
    organization_id: str,
    provider_resource_id: str,
    status: str,
    observed_at: str,
    labels: Mapping[str, str] | None = None,
    labels_complete: bool = True,
    provider_uid: str | None = None,
) -> ProviderObservation:
    return ProviderObservation(
        observation_id=f"{backend}:{op}:{provider_resource_id}:{observed_at}",
        provider_resource_id=provider_resource_id,
        status=status,
        observed_at=observed_at,
        organization_id=organization_id,
        backend=backend,
        labels=dict(labels) if labels is not None else None,
        labels_complete=labels_complete,
        provider_uid=provider_uid,
    )


def _extract_mapping(value: object) -> dict[str, str] | None:
    if value is None:
        return None
    if isinstance(value, Mapping):
        return {str(k): str(v) for k, v in value.items()}
    return None


def _require_non_empty(value: str, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value.strip()


def _tenant_label_keys(tenant_label: str = TENANT_ORG_LABEL) -> tuple[str, ...]:
    """Return canonical organization ownership label keys for *tenant_label*.

    When using the default ``TENANT_ORG_LABEL``, all canonical SandboxService
    ownership labels (``bespokelabs.sandbox/organization-id``,
    ``bespokelabs.ai/organization-id``, and ``organization_id``) are accepted.
    Custom ``tenant_label`` values match strictly on that key alone.
    """
    if tenant_label == TENANT_ORG_LABEL:
        return TENANT_ORG_LABEL_ALIASES
    return (tenant_label,)


def _extract_tenant_org(
    labels: Mapping[str, str] | None,
    tenant_label: str = TENANT_ORG_LABEL,
) -> str | None:
    """Extract the owning organization ID from resource labels/tags/metadata.

    Fails closed (returns ``None``) if no canonical ownership label is present
    or if multiple ownership labels are present with conflicting values.
    """
    if not labels:
        return None
    found: set[str] = set()
    for key in _tenant_label_keys(tenant_label):
        if key in labels:
            value = labels.get(key)
            if not isinstance(value, str) or not value.strip():
                return None
            found.add(value.strip())
    if len(found) != 1:
        return None
    return next(iter(found))


def _run_with_timeout(
    fn: Callable[[], _T],
    timeout_secs: float,
    *,
    backend: str,
    op: str = "health_check",
) -> _T:
    """Execute *fn* on a daemon worker thread with a hard wall-clock timeout.

    Using a daemon thread avoids leaking non-daemon executor workers or
    blocking interpreter shutdown if a provider SDK call hangs indefinitely.
    """
    if timeout_secs <= 0:
        raise ValueError("timeout_secs must be positive")
    result: list[_T] = []
    error: list[BaseException] = []

    def _target() -> None:
        try:
            result.append(fn())
        except BaseException as exc:  # noqa: BLE001
            error.append(exc)

    thread = threading.Thread(
        target=_target,
        name=f"provider-ops-{backend}",
        daemon=True,
    )
    thread.start()
    thread.join(timeout=timeout_secs)
    if thread.is_alive():
        raise SandboxTimeoutError(
            f"{backend} {op} timed out after {timeout_secs:g}s.",
            backend=backend,
            op=op,
            retryable=True,
            outcome=ErrorOutcome.UNKNOWN,
        )
    if error:
        raise error[0]
    return result[0]


# ---------------------------------------------------------------------------
# Base adapter abstractions
# ---------------------------------------------------------------------------


class ProviderHealthCheck:
    """Bounded credential/connectivity probe for one cloud provider.

    Callable both with no arguments (``check()``) and with a settings mapping
    (``check(settings)``) as invoked by ``SandboxService.check_provider_health``.
    """

    def __init__(
        self,
        backend: str,
        *,
        client_factory: Callable[[Mapping[str, str] | None], Any],
        probe: Callable[[Any, float], None],
        timeout_secs: float = DEFAULT_PROBE_TIMEOUT_SECS,
        now: Callable[[], datetime] = _utc_now,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        if timeout_secs <= 0:
            raise ValueError("timeout_secs must be positive")
        self.backend = backend
        self._client_factory = client_factory
        self._probe = probe
        self._timeout_secs = timeout_secs
        self._now = now
        self._monotonic = monotonic

    def __call__(
        self, settings: Mapping[str, str] | None = None
    ) -> HealthCheckResult:
        started = self._monotonic()
        checked_at = self._now().astimezone(timezone.utc).isoformat()

        def _execute_probe() -> None:
            client = self._client_factory(settings)
            try:
                self._probe(client, self._timeout_secs)
            finally:
                if isinstance(client, _ModalClientAdapter):
                    client.close()

        try:
            _run_with_timeout(
                _execute_probe,
                self._timeout_secs,
                backend=self.backend,
                op="health_check",
            )
        except Exception as exc:
            elapsed_ms = round(
                max(0.0, (self._monotonic() - started) * 1000), 3
            )
            if isinstance(
                exc, (BackendNotInstalledError, SandboxConfigurationError)
            ) or _is_auth_error(exc):
                status = "unhealthy"
            elif _is_transient_error(exc):
                status = "degraded"
            else:
                status = "unhealthy"
            return HealthCheckResult(
                backend=self.backend,
                status=status,
                latency_ms=elapsed_ms,
                checked_at=checked_at,
                error=_sanitize_error(exc),
            )
        elapsed_ms = round(max(0.0, (self._monotonic() - started) * 1000), 3)
        return HealthCheckResult(
            backend=self.backend,
            status="healthy",
            latency_ms=elapsed_ms,
            checked_at=checked_at,
            error=None,
        )


class ProviderReconcilerAdapter(ProviderReconciler, ProviderResourceLookup):
    """Base reconciler implementing listing and direct lookup with fail-closed semantics.

    SandboxService label visibility contract: provider resources must carry a
    canonical organization ownership label (``bespokelabs.sandbox/organization-id``,
    ``bespokelabs.ai/organization-id``, or ``organization_id``) — or the custom
    ``tenant_label`` when configured — for reconciliation and tenant-scoped
    termination to observe them. Unlabeled or conflictingly-labeled resources
    fail closed and are never exposed across tenants.
    """

    backend: str

    def __init__(
        self,
        *,
        client_factory: Callable[[], Any],
        tenant_label: str = TENANT_ORG_LABEL,
        timeout_secs: float = DEFAULT_PROBE_TIMEOUT_SECS,
        now: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._client_factory = client_factory
        self._tenant_label = tenant_label
        self._timeout_secs = timeout_secs
        self._now = now

    @property
    def tenant_label(self) -> str:
        return self._tenant_label

    def _observed_at(self) -> str:
        return self._now().astimezone(timezone.utc).isoformat()

    def _get_client(self) -> Any:
        return self._client_factory()

    def list_resources(self, organization_id: str) -> list[ProviderObservation]:
        raise NotImplementedError

    def get_resource(
        self, organization_id: str, provider_resource_id: str
    ) -> ProviderObservation | None:
        raise NotImplementedError


class ProviderTerminator:
    """Out-of-process terminator for one cloud provider.

    Requires a non-empty tenant ``organization_id`` — either passed explicitly
    as ``terminator(organization_id, provider_resource_id)`` or bound via
    ``default_organization_id`` / :meth:`for_organization` for single-arg
    callers such as ``SandboxService``. Calling an unbound terminator without an
    ``organization_id`` fails closed with ``SandboxConfigurationError``.
    Already-deleted (404 / NotFound) resources succeed idempotently; real
    failures raise a normalized ``SandboxError``.
    """

    def __init__(
        self,
        backend: str,
        *,
        terminate_fn: Callable[[str, str], None],
        default_organization_id: str | None = None,
        tenant_label: str = TENANT_ORG_LABEL,
    ) -> None:
        self.backend = backend
        self.tenant_label = tenant_label
        self._terminate_fn = terminate_fn
        self._default_organization_id = (
            _require_non_empty(
                default_organization_id, "default_organization_id"
            )
            if default_organization_id is not None
            else None
        )

    def for_organization(self, organization_id: str) -> ProviderTerminator:
        """Return a tenant-bound terminator for single-arg callers."""
        org_id = _require_non_empty(organization_id, "organization_id")
        return ProviderTerminator(
            self.backend,
            terminate_fn=self._terminate_fn,
            default_organization_id=org_id,
            tenant_label=self.tenant_label,
        )

    def terminate(
        self,
        provider_resource_id: str,
        *,
        organization_id: str | None = None,
    ) -> None:
        resource_id = _require_non_empty(
            provider_resource_id, "provider_resource_id"
        )
        org_id = (
            _require_non_empty(organization_id, "organization_id")
            if organization_id is not None
            else self._default_organization_id
        )
        if not org_id:
            raise SandboxConfigurationError(
                f"{self.backend} termination requires a non-empty "
                "organization_id to verify tenant ownership.",
                backend=self.backend,
                op="destroy",
                context={"provider_resource_id": resource_id},
                outcome=ErrorOutcome.FAILED,
            )
        try:
            self._terminate_fn(org_id, resource_id)
        except Exception as exc:
            if _is_not_found(exc):
                return
            raise _classify_provider_error(
                exc,
                backend=self.backend,
                op="destroy",
                provider_resource_id=resource_id,
            ) from exc

    def __call__(
        self,
        first: str | None = None,
        second: str | None = None,
        *,
        organization_id: str | None = None,
        provider_resource_id: str | None = None,
    ) -> None:
        if provider_resource_id is not None:
            org = organization_id if organization_id is not None else first
            self.terminate(provider_resource_id, organization_id=org)
            return
        if first is None:
            raise ValueError("provider_resource_id must be provided")
        if second is not None:
            self.terminate(second, organization_id=first)
            return
        self.terminate(first, organization_id=organization_id)


def _assert_tenant_ownership(
    *,
    backend: str,
    organization_id: str,
    provider_resource_id: str,
    actual_org: str | None,
) -> None:
    if actual_org != organization_id:
        raise SandboxAuthenticationError(
            f"{backend} resource does not belong to organization.",
            backend=backend,
            op="destroy",
            context={"provider_resource_id": provider_resource_id},
            outcome=ErrorOutcome.FAILED,
        )


# ---------------------------------------------------------------------------
# Lazy default SDK client factories (zero top-level SDK imports)
# ---------------------------------------------------------------------------


def _default_kubernetes_client(
    settings: Mapping[str, str] | None = None,
) -> Any:
    try:
        import kubernetes.client  # type: ignore[import-untyped]
        import kubernetes.config  # type: ignore[import-untyped]
    except ImportError as exc:
        raise BackendNotInstalledError(
            "Kubernetes SDK not installed. Run: pip install bespokelabs-sandbox[kubernetes]",
            backend="kubernetes",
            op="connect",
        ) from exc
    settings = settings or {}
    context = (
        settings.get("context")
        or settings.get("KUBERNETES_CONTEXT")
        or settings.get("KUBE_CONTEXT")
        or os.environ.get("KUBERNETES_CONTEXT")
        or os.environ.get("KUBE_CONTEXT")
    )
    kubeconfig = (
        settings.get("kubeconfig")
        or settings.get("KUBECONFIG")
        or os.environ.get("KUBECONFIG")
    )
    try:
        if kubeconfig or context:
            kubernetes.config.load_kube_config(
                config_file=kubeconfig, context=context
            )
        else:
            try:
                kubernetes.config.load_incluster_config()
            except Exception:
                kubernetes.config.load_kube_config()
    except Exception as exc:
        raise SandboxConfigurationError(
            f"Kubernetes configuration failed: {exc}",
            backend="kubernetes",
            op="connect",
        ) from exc
    return kubernetes.client.CoreV1Api()


class _ModalSandboxProxy:
    """Forwards ``modal.Sandbox`` operations with an explicit ``modal.Client``."""

    def __init__(self, sandbox_cls: Any, client: Any) -> None:
        self._sandbox_cls = sandbox_cls
        self._client = client

    def list(self, **kwargs: Any) -> Any:
        kwargs.setdefault("client", self._client)
        return self._sandbox_cls.list(**kwargs)

    def from_id(self, sandbox_id: str, **kwargs: Any) -> Any:
        kwargs.setdefault("client", self._client)
        return self._sandbox_cls.from_id(sandbox_id, **kwargs)


class _ModalClientAdapter:
    """Wraps the Modal SDK module with an explicit credential-bound client."""

    def __init__(self, modal_module: Any, client: Any) -> None:
        self._modal = modal_module
        self.client = client
        self.Sandbox = _ModalSandboxProxy(modal_module.Sandbox, client)

    def close(self) -> None:
        exit_fn = getattr(self.client, "__exit__", None)
        if callable(exit_fn):
            try:
                exit_fn(None, None, None)
            except Exception:
                pass


def _default_modal_client(settings: Mapping[str, str] | None = None) -> Any:
    try:
        import modal  # type: ignore[import-untyped]
    except ImportError as exc:
        raise BackendNotInstalledError(
            "Modal SDK not installed. Run: pip install bespokelabs-sandbox[modal]",
            backend="modal",
            op="connect",
        ) from exc
    settings = settings or {}
    token_id = settings.get("MODAL_TOKEN_ID") or os.environ.get(
        "MODAL_TOKEN_ID"
    )
    token_secret = settings.get("MODAL_TOKEN_SECRET") or os.environ.get(
        "MODAL_TOKEN_SECRET"
    )
    if (settings or token_id or token_secret) and (
        not token_id or not token_secret
    ):
        raise SandboxAuthenticationError(
            "MODAL_TOKEN_ID and MODAL_TOKEN_SECRET must be configured.",
            backend="modal",
            op="connect",
        )
    if token_id and token_secret:
        client = modal.Client.from_credentials(
            token_id=token_id,
            token_secret=token_secret,
        )
        return _ModalClientAdapter(modal, client)
    return modal


def _default_daytona_client(settings: Mapping[str, str] | None = None) -> Any:
    try:
        from daytona import (  # type: ignore[import-untyped]
            Daytona,
            DaytonaConfig,
        )
    except ImportError as exc:
        raise BackendNotInstalledError(
            "Daytona SDK not installed. Run: pip install bespokelabs-sandbox[daytona]",
            backend="daytona",
            op="connect",
        ) from exc
    settings = settings or {}
    api_key = settings.get("DAYTONA_API_KEY") or os.environ.get(
        "DAYTONA_API_KEY"
    )
    if not api_key:
        raise SandboxAuthenticationError(
            "DAYTONA_API_KEY is not configured.",
            backend="daytona",
            op="connect",
        )
    api_url = settings.get("DAYTONA_API_URL") or os.environ.get(
        "DAYTONA_API_URL", "https://app.daytona.io/api"
    )
    target = settings.get("DAYTONA_TARGET") or os.environ.get(
        "DAYTONA_TARGET", "us"
    )
    return Daytona(
        DaytonaConfig(api_key=api_key, api_url=api_url, target=target)
    )


class _E2BClientAdapter:
    """Thin wrapper binding an explicit E2B API key to E2B classmethods."""

    def __init__(self, sandbox_cls: Any, *, api_key: str) -> None:
        self._sandbox_cls = sandbox_cls
        self._api_key = api_key

    def list(self, **kwargs: Any) -> Any:
        kwargs.setdefault("api_key", self._api_key)
        try:
            return self._sandbox_cls.list(**kwargs)
        except TypeError:
            kwargs.pop("api_key", None)
            return self._sandbox_cls.list(**kwargs)

    def get_info(self, sandbox_id: str, **kwargs: Any) -> Any:
        kwargs.setdefault("api_key", self._api_key)
        try:
            return self._sandbox_cls.get_info(sandbox_id, **kwargs)
        except TypeError:
            kwargs.pop("api_key", None)
            return self._sandbox_cls.get_info(sandbox_id, **kwargs)

    def kill(self, sandbox_id: str, **kwargs: Any) -> Any:
        kwargs.setdefault("api_key", self._api_key)
        try:
            return self._sandbox_cls.kill(sandbox_id, **kwargs)
        except TypeError:
            kwargs.pop("api_key", None)
            return self._sandbox_cls.kill(sandbox_id, **kwargs)


def _default_e2b_client(settings: Mapping[str, str] | None = None) -> Any:
    try:
        from e2b_code_interpreter import (  # type: ignore[import-untyped]
            Sandbox as E2BSandbox,
        )
    except ImportError as exc:
        raise BackendNotInstalledError(
            "E2B SDK not installed. Run: pip install bespokelabs-sandbox[e2b]",
            backend="e2b",
            op="connect",
        ) from exc
    settings = settings or {}
    api_key = settings.get("E2B_API_KEY") or os.environ.get("E2B_API_KEY")
    if not api_key:
        raise SandboxAuthenticationError(
            "E2B_API_KEY is not configured.",
            backend="e2b",
            op="connect",
        )
    return _E2BClientAdapter(E2BSandbox, api_key=api_key)


def _default_tensorlake_client(
    settings: Mapping[str, str] | None = None,
) -> Any:
    try:
        from tensorlake.sandbox import (  # type: ignore[import-untyped]
            SandboxClient,
        )
    except ImportError as exc:
        raise BackendNotInstalledError(
            "Tensorlake SDK not installed. Run: pip install bespokelabs-sandbox[tensorlake]",
            backend="tensorlake",
            op="connect",
        ) from exc
    settings = settings or {}
    api_key = settings.get("TENSORLAKE_API_KEY") or os.environ.get(
        "TENSORLAKE_API_KEY"
    )
    if not api_key:
        raise SandboxAuthenticationError(
            "TENSORLAKE_API_KEY is not configured.",
            backend="tensorlake",
            op="connect",
        )
    return SandboxClient(api_key=api_key)


# ---------------------------------------------------------------------------
# Kubernetes adapters
# ---------------------------------------------------------------------------


def _k8s_split_resource_id(
    provider_resource_id: str, default_namespace: str
) -> tuple[str, str]:
    if "/" in provider_resource_id:
        namespace, name = provider_resource_id.split("/", 1)
        if namespace and name:
            return namespace, name
    return default_namespace, provider_resource_id


def _k8s_pod_metadata(pod: object) -> dict[str, Any]:
    if isinstance(pod, Mapping):
        return dict(pod.get("metadata") or {})
    meta = getattr(pod, "metadata", None)
    if meta is None:
        return {}
    if isinstance(meta, Mapping):
        return dict(meta)
    return {
        "name": getattr(meta, "name", None),
        "namespace": getattr(meta, "namespace", None),
        "uid": getattr(meta, "uid", None),
        "labels": getattr(meta, "labels", None),
        "deletionTimestamp": getattr(meta, "deletion_timestamp", None)
        or getattr(meta, "deletionTimestamp", None),
    }


def _k8s_pod_status(pod: object) -> str:
    meta = _k8s_pod_metadata(pod)
    phase: object = None
    if isinstance(pod, Mapping):
        phase = (pod.get("status") or {}).get("phase")
    else:
        status_obj = getattr(pod, "status", None)
        if isinstance(status_obj, Mapping):
            phase = status_obj.get("phase")
        elif status_obj is not None:
            phase = getattr(status_obj, "phase", None)
    mapped = map_provider_status(phase)
    if meta.get("deletionTimestamp") and mapped in {"provisioning", "running"}:
        return "stopping"
    return mapped


def _k8s_list_pods(
    core: Any,
    namespace: str,
    *,
    label_selector: str,
    timeout_secs: float,
) -> list[Any]:
    pods: list[Any] = []
    token: str | None = None
    while True:
        kwargs: dict[str, Any] = {
            "label_selector": label_selector,
            "_request_timeout": timeout_secs,
        }
        if token:
            kwargs["_continue"] = token
        try:
            page = core.list_namespaced_pod(namespace, **kwargs)
        except TypeError:
            kwargs.pop("_request_timeout", None)
            if not token:
                kwargs.pop("_continue", None)
            page = core.list_namespaced_pod(namespace, **kwargs)
        if isinstance(page, list):
            pods.extend(page)
            break
        items = (
            page.get("items")
            if isinstance(page, Mapping)
            else getattr(page, "items", None)
        )
        pods.extend(items or [])
        meta = (
            page.get("metadata")
            if isinstance(page, Mapping)
            else getattr(page, "metadata", None)
        )
        if isinstance(meta, Mapping):
            token = meta.get("continue") or meta.get("_continue")
        else:
            token = getattr(meta, "_continue", None) or getattr(
                meta, "continue", None
            )
        if not token:
            break
    return pods


class KubernetesReconciler(ProviderReconcilerAdapter):
    """Kubernetes pod reconciler and direct lookup adapter."""

    backend = "kubernetes"

    def __init__(
        self,
        *,
        client_factory: Callable[[], Any],
        namespace: str = DEFAULT_KUBERNETES_NAMESPACE,
        tenant_label: str = TENANT_ORG_LABEL,
        timeout_secs: float = DEFAULT_PROBE_TIMEOUT_SECS,
        now: Callable[[], datetime] = _utc_now,
    ) -> None:
        normalized_label = _normalize_kubernetes_label_key(
            _validate_tenant_label(tenant_label)
        )
        super().__init__(
            client_factory=client_factory,
            tenant_label=normalized_label,
            timeout_secs=timeout_secs,
            now=now,
        )
        self._namespace = namespace

    def list_resources(self, organization_id: str) -> list[ProviderObservation]:
        org_id = _require_non_empty(organization_id, "organization_id")
        observed_at = self._observed_at()
        core = self._get_client()
        pods: list[Any] = []
        try:
            for label_key in _tenant_label_keys(self._tenant_label):
                selector = f"{label_key}={org_id}"
                pods.extend(
                    _k8s_list_pods(
                        core,
                        self._namespace,
                        label_selector=selector,
                        timeout_secs=self._timeout_secs,
                    )
                )
        except Exception as exc:
            raise _classify_provider_error(
                exc, backend=self.backend, op="list"
            ) from exc

        observations: list[ProviderObservation] = []
        seen: set[str] = set()
        for pod in pods:
            meta = _k8s_pod_metadata(pod)
            labels = _extract_mapping(meta.get("labels")) or {}
            if _extract_tenant_org(labels, self._tenant_label) != org_id:
                continue
            name = meta.get("name")
            if not name:
                continue
            ns = meta.get("namespace") or self._namespace
            resource_id = f"{ns}/{name}"
            if resource_id in seen:
                continue
            seen.add(resource_id)
            uid = meta.get("uid")
            observations.append(
                _make_observation(
                    backend=self.backend,
                    op="list",
                    organization_id=org_id,
                    provider_resource_id=resource_id,
                    status=_k8s_pod_status(pod),
                    observed_at=observed_at,
                    labels=labels,
                    provider_uid=str(uid) if uid else None,
                )
            )
        return observations

    def get_resource(
        self, organization_id: str, provider_resource_id: str
    ) -> ProviderObservation | None:
        org_id = _require_non_empty(organization_id, "organization_id")
        res_id = _require_non_empty(
            provider_resource_id, "provider_resource_id"
        )
        observed_at = self._observed_at()
        namespace, name = _k8s_split_resource_id(res_id, self._namespace)
        try:
            core = self._get_client()
            try:
                pod = core.read_namespaced_pod(
                    name, namespace, _request_timeout=self._timeout_secs
                )
            except TypeError:
                pod = core.read_namespaced_pod(name, namespace)
        except Exception as exc:
            status = "missing" if _is_not_found(exc) else "unknown"
            return _make_observation(
                backend=self.backend,
                op="lookup",
                organization_id=org_id,
                provider_resource_id=res_id,
                status=status,
                observed_at=observed_at,
            )

        meta = _k8s_pod_metadata(pod)
        labels = _extract_mapping(meta.get("labels")) or {}
        if _extract_tenant_org(labels, self._tenant_label) != org_id:
            return _make_observation(
                backend=self.backend,
                op="lookup",
                organization_id=org_id,
                provider_resource_id=res_id,
                status="unknown",
                observed_at=observed_at,
            )
        uid = meta.get("uid")
        return _make_observation(
            backend=self.backend,
            op="lookup",
            organization_id=org_id,
            provider_resource_id=res_id,
            status=_k8s_pod_status(pod),
            observed_at=observed_at,
            labels=labels,
            provider_uid=str(uid) if uid else None,
        )


def _make_kubernetes_health_check(
    *,
    client_factory: Callable[[Mapping[str, str] | None], Any],
    namespace: str = DEFAULT_KUBERNETES_NAMESPACE,
    timeout_secs: float = DEFAULT_PROBE_TIMEOUT_SECS,
    now: Callable[[], datetime] = _utc_now,
    monotonic: Callable[[], float] = time.monotonic,
) -> ProviderHealthCheck:
    def probe(core: Any, timeout: float) -> None:
        try:
            core.list_namespaced_pod(
                namespace, limit=1, _request_timeout=timeout
            )
        except TypeError:
            core.list_namespaced_pod(namespace, limit=1)

    return ProviderHealthCheck(
        "kubernetes",
        client_factory=client_factory,
        probe=probe,
        timeout_secs=timeout_secs,
        now=now,
        monotonic=monotonic,
    )


def _make_kubernetes_terminator(
    *,
    client_factory: Callable[[], Any],
    namespace: str = DEFAULT_KUBERNETES_NAMESPACE,
    tenant_label: str = TENANT_ORG_LABEL,
    timeout_secs: float = DEFAULT_PROBE_TIMEOUT_SECS,
    default_organization_id: str | None = None,
) -> ProviderTerminator:
    normalized_label = _normalize_kubernetes_label_key(
        _validate_tenant_label(tenant_label)
    )

    def terminate(organization_id: str, resource_id: str) -> None:
        core = client_factory()
        ns, name = _k8s_split_resource_id(resource_id, namespace)
        try:
            pod = core.read_namespaced_pod(
                name, ns, _request_timeout=timeout_secs
            )
        except TypeError:
            pod = core.read_namespaced_pod(name, ns)
        meta = _k8s_pod_metadata(pod)
        labels = _extract_mapping(meta.get("labels")) or {}
        _assert_tenant_ownership(
            backend="kubernetes",
            organization_id=organization_id,
            provider_resource_id=resource_id,
            actual_org=_extract_tenant_org(labels, normalized_label),
        )
        pod_uid = meta.get("uid")
        if not isinstance(pod_uid, str) or not pod_uid.strip():
            raise SandboxExecutionError(
                f"Kubernetes pod '{ns}/{name}' is missing metadata.uid; "
                "refusing unpinned deletion.",
                backend="kubernetes",
                op="destroy",
                context={"provider_resource_id": resource_id},
            )
        delete_body = {"preconditions": {"uid": pod_uid.strip()}}
        try:
            core.delete_namespaced_pod(
                name, ns, body=delete_body, _request_timeout=timeout_secs
            )
        except TypeError:
            core.delete_namespaced_pod(name, ns, body=delete_body)

    return ProviderTerminator(
        "kubernetes",
        terminate_fn=terminate,
        default_organization_id=default_organization_id,
        tenant_label=normalized_label,
    )


# ---------------------------------------------------------------------------
# Modal adapters
# ---------------------------------------------------------------------------


def _modal_tags(sandbox: object) -> dict[str, str] | None:
    get_tags = getattr(sandbox, "get_tags", None)
    if callable(get_tags):
        return _extract_mapping(get_tags())
    raw = getattr(sandbox, "tags", None)
    return _extract_mapping(raw)


def _modal_status(sandbox: object) -> str:
    for attr in ("status", "state"):
        raw = getattr(sandbox, attr, None)
        if raw is not None:
            return map_provider_status(raw)
    poll = getattr(sandbox, "poll", None)
    if callable(poll):
        code = poll()
        if code is None:
            return "running"
        if isinstance(code, int) and not isinstance(code, bool):
            return "terminated" if code == 0 else "failed"
    return "unknown"


class ModalReconciler(ProviderReconcilerAdapter):
    """Modal sandbox reconciler and direct lookup adapter."""

    backend = "modal"

    def list_resources(self, organization_id: str) -> list[ProviderObservation]:
        org_id = _require_non_empty(organization_id, "organization_id")
        observed_at = self._observed_at()
        modal = self._get_client()
        try:
            found: list[Any] = []
            try:
                for label_key in _tenant_label_keys(self._tenant_label):
                    found.extend(modal.Sandbox.list(tags={label_key: org_id}))
            except Exception as exc:
                raise _classify_provider_error(
                    exc, backend=self.backend, op="list"
                ) from exc

            observations: list[ProviderObservation] = []
            seen: set[str] = set()
            for sandbox in found:
                sandbox_id = getattr(sandbox, "object_id", None) or getattr(
                    sandbox, "id", None
                )
                if not sandbox_id:
                    continue
                sid = str(sandbox_id)
                if sid in seen:
                    continue
                tags = _modal_tags(sandbox)
                if (
                    tags is not None
                    and _extract_tenant_org(tags, self._tenant_label) != org_id
                ):
                    continue
                seen.add(sid)
                status = _modal_status(sandbox)
                if (
                    status == "unknown"
                    and getattr(sandbox, "poll", None) is None
                ):
                    # Modal Sandbox.list() returns active sandboxes only.
                    status = "running"
                observations.append(
                    _make_observation(
                        backend=self.backend,
                        op="list",
                        organization_id=org_id,
                        provider_resource_id=sid,
                        status=status,
                        observed_at=observed_at,
                        labels=tags,
                        labels_complete=tags is not None,
                    )
                )
            return observations
        finally:
            if isinstance(modal, _ModalClientAdapter):
                modal.close()

    def get_resource(
        self, organization_id: str, provider_resource_id: str
    ) -> ProviderObservation | None:
        org_id = _require_non_empty(organization_id, "organization_id")
        res_id = _require_non_empty(
            provider_resource_id, "provider_resource_id"
        )
        observed_at = self._observed_at()
        modal: Any = None
        try:
            modal = self._get_client()
            sandbox = modal.Sandbox.from_id(res_id)
            tags = _modal_tags(sandbox)
            status = _modal_status(sandbox)
        except Exception as exc:
            err_status = "missing" if _is_not_found(exc) else "unknown"
            return _make_observation(
                backend=self.backend,
                op="lookup",
                organization_id=org_id,
                provider_resource_id=res_id,
                status=err_status,
                observed_at=observed_at,
            )
        finally:
            if isinstance(modal, _ModalClientAdapter):
                modal.close()

        if (
            tags is None
            or _extract_tenant_org(tags, self._tenant_label) != org_id
        ):
            return _make_observation(
                backend=self.backend,
                op="lookup",
                organization_id=org_id,
                provider_resource_id=res_id,
                status="unknown",
                observed_at=observed_at,
            )
        return _make_observation(
            backend=self.backend,
            op="lookup",
            organization_id=org_id,
            provider_resource_id=res_id,
            status=status,
            observed_at=observed_at,
            labels=tags,
            labels_complete=tags is not None,
        )


def _make_modal_health_check(
    *,
    client_factory: Callable[[Mapping[str, str] | None], Any],
    timeout_secs: float = DEFAULT_PROBE_TIMEOUT_SECS,
    now: Callable[[], datetime] = _utc_now,
    monotonic: Callable[[], float] = time.monotonic,
) -> ProviderHealthCheck:
    def probe(modal: Any, timeout: float) -> None:
        del timeout
        iterator = iter(
            modal.Sandbox.list(tags={"bespokelabs.sandbox/healthcheck": "1"})
        )
        next(iterator, None)

    return ProviderHealthCheck(
        "modal",
        client_factory=client_factory,
        probe=probe,
        timeout_secs=timeout_secs,
        now=now,
        monotonic=monotonic,
    )


def _make_modal_terminator(
    *,
    client_factory: Callable[[], Any],
    tenant_label: str = TENANT_ORG_LABEL,
    default_organization_id: str | None = None,
) -> ProviderTerminator:
    def terminate(organization_id: str, resource_id: str) -> None:
        modal = client_factory()
        try:
            sandbox = modal.Sandbox.from_id(resource_id)
            tags = _modal_tags(sandbox)
            _assert_tenant_ownership(
                backend="modal",
                organization_id=organization_id,
                provider_resource_id=resource_id,
                actual_org=_extract_tenant_org(tags, tenant_label),
            )
            sandbox.terminate()
        finally:
            if isinstance(modal, _ModalClientAdapter):
                modal.close()

    return ProviderTerminator(
        "modal",
        terminate_fn=terminate,
        default_organization_id=default_organization_id,
        tenant_label=tenant_label,
    )


# ---------------------------------------------------------------------------
# Daytona adapters
# ---------------------------------------------------------------------------


def _daytona_list(client: Any, labels: dict[str, str]) -> list[Any]:
    try:
        from daytona import (  # type: ignore[import-untyped]
            ListSandboxesQuery,
        )

        query: Any = ListSandboxesQuery(labels=dict(labels))
    except ImportError:
        query = dict(labels)
    try:
        return list(client.list(query))
    except TypeError:
        return list(client.list(labels=dict(labels)))


def _daytona_get(client: Any, resource_id: str) -> Any:
    getter = getattr(client, "get", None) or getattr(client, "find_one", None)
    if not callable(getter):
        raise SandboxConfigurationError(
            "Daytona client does not expose get() or find_one().",
            backend="daytona",
            op="lookup",
        )
    return getter(resource_id)


def _daytona_labels(sandbox: object) -> dict[str, str]:
    return _extract_mapping(getattr(sandbox, "labels", None)) or {}


def _daytona_status(sandbox: object) -> str:
    raw = getattr(sandbox, "state", None)
    if raw is None:
        raw = getattr(sandbox, "status", None)
    return map_provider_status(raw)


class DaytonaReconciler(ProviderReconcilerAdapter):
    """Daytona sandbox reconciler and direct lookup adapter."""

    backend = "daytona"

    def list_resources(self, organization_id: str) -> list[ProviderObservation]:
        org_id = _require_non_empty(organization_id, "organization_id")
        observed_at = self._observed_at()
        client = self._get_client()
        found: list[Any] = []
        try:
            for label_key in _tenant_label_keys(self._tenant_label):
                found.extend(_daytona_list(client, {label_key: org_id}))
        except Exception as exc:
            raise _classify_provider_error(
                exc, backend=self.backend, op="list"
            ) from exc

        observations: list[ProviderObservation] = []
        seen: set[str] = set()
        for sandbox in found:
            sandbox_id = getattr(sandbox, "id", None)
            if not sandbox_id:
                continue
            sid = str(sandbox_id)
            if sid in seen:
                continue
            labels = _daytona_labels(sandbox)
            if _extract_tenant_org(labels, self._tenant_label) != org_id:
                continue
            seen.add(sid)
            observations.append(
                _make_observation(
                    backend=self.backend,
                    op="list",
                    organization_id=org_id,
                    provider_resource_id=sid,
                    status=_daytona_status(sandbox),
                    observed_at=observed_at,
                    labels=labels,
                )
            )
        return observations

    def get_resource(
        self, organization_id: str, provider_resource_id: str
    ) -> ProviderObservation | None:
        org_id = _require_non_empty(organization_id, "organization_id")
        res_id = _require_non_empty(
            provider_resource_id, "provider_resource_id"
        )
        observed_at = self._observed_at()
        try:
            client = self._get_client()
            sandbox = _daytona_get(client, res_id)
        except Exception as exc:
            status = "missing" if _is_not_found(exc) else "unknown"
            return _make_observation(
                backend=self.backend,
                op="lookup",
                organization_id=org_id,
                provider_resource_id=res_id,
                status=status,
                observed_at=observed_at,
            )

        labels = _daytona_labels(sandbox)
        if _extract_tenant_org(labels, self._tenant_label) != org_id:
            return _make_observation(
                backend=self.backend,
                op="lookup",
                organization_id=org_id,
                provider_resource_id=res_id,
                status="unknown",
                observed_at=observed_at,
            )
        return _make_observation(
            backend=self.backend,
            op="lookup",
            organization_id=org_id,
            provider_resource_id=res_id,
            status=_daytona_status(sandbox),
            observed_at=observed_at,
            labels=labels,
        )


def _make_daytona_health_check(
    *,
    client_factory: Callable[[Mapping[str, str] | None], Any],
    timeout_secs: float = DEFAULT_PROBE_TIMEOUT_SECS,
    now: Callable[[], datetime] = _utc_now,
    monotonic: Callable[[], float] = time.monotonic,
) -> ProviderHealthCheck:
    def probe(client: Any, timeout: float) -> None:
        del timeout
        _daytona_list(client, {"bespokelabs.sandbox/healthcheck": "1"})

    return ProviderHealthCheck(
        "daytona",
        client_factory=client_factory,
        probe=probe,
        timeout_secs=timeout_secs,
        now=now,
        monotonic=monotonic,
    )


def _make_daytona_terminator(
    *,
    client_factory: Callable[[], Any],
    tenant_label: str = TENANT_ORG_LABEL,
    default_organization_id: str | None = None,
) -> ProviderTerminator:
    def terminate(organization_id: str, resource_id: str) -> None:
        client = client_factory()
        sandbox = _daytona_get(client, resource_id)
        labels = _daytona_labels(sandbox)
        _assert_tenant_ownership(
            backend="daytona",
            organization_id=organization_id,
            provider_resource_id=resource_id,
            actual_org=_extract_tenant_org(labels, tenant_label),
        )
        delete_fn = getattr(client, "delete", None)
        if callable(delete_fn):
            delete_fn(sandbox)
            return
        sandbox_delete = getattr(sandbox, "delete", None)
        if callable(sandbox_delete):
            sandbox_delete()
            return
        raise SandboxConfigurationError(
            "Daytona client does not expose delete().",
            backend="daytona",
            op="destroy",
        )

    return ProviderTerminator(
        "daytona",
        terminate_fn=terminate,
        default_organization_id=default_organization_id,
        tenant_label=tenant_label,
    )


# ---------------------------------------------------------------------------
# E2B adapters
# ---------------------------------------------------------------------------


def _e2b_list_all(
    client: Any,
    *,
    limit: int | None = None,
    timeout_secs: float | None = None,
) -> list[Any]:
    kwargs: dict[str, Any] = {}
    if limit is not None:
        kwargs["limit"] = limit
    if timeout_secs is not None:
        kwargs["request_timeout"] = timeout_secs
    try:
        result = client.list(**kwargs)
    except TypeError:
        kwargs.pop("request_timeout", None)
        try:
            result = client.list(**kwargs)
        except TypeError:
            result = client.list()

    next_items = getattr(result, "next_items", None)
    if callable(next_items):
        items: list[Any] = []
        while True:
            batch = list(next_items() or [])
            items.extend(batch)
            if limit is not None and len(items) >= limit:
                return items[:limit]
            has_next = getattr(result, "has_next", False)
            if not has_next or not batch:
                break
        return items
    collected = list(result or [])
    return collected[:limit] if limit is not None else collected


def _e2b_metadata(info: object) -> dict[str, str]:
    raw = getattr(info, "metadata", None)
    if raw is None and isinstance(info, Mapping):
        raw = info.get("metadata")
    return _extract_mapping(raw) or {}


def _e2b_sandbox_id(info: object) -> str | None:
    value = getattr(info, "sandbox_id", None)
    if value is None and isinstance(info, Mapping):
        value = info.get("sandbox_id") or info.get("id")
    if value is None:
        value = getattr(info, "id", None)
    return str(value) if value else None


def _e2b_status(info: object, *, from_list: bool = False) -> str:
    raw = getattr(info, "state", None)
    if raw is None:
        raw = getattr(info, "status", None)
    if raw is None and isinstance(info, Mapping):
        raw = info.get("state") or info.get("status")
    if raw is None:
        return "running" if from_list else "unknown"
    return map_provider_status(raw)


class E2BReconciler(ProviderReconcilerAdapter):
    """E2B sandbox reconciler and direct lookup adapter."""

    backend = "e2b"

    def list_resources(self, organization_id: str) -> list[ProviderObservation]:
        org_id = _require_non_empty(organization_id, "organization_id")
        observed_at = self._observed_at()
        client = self._get_client()
        try:
            found = _e2b_list_all(client)
        except Exception as exc:
            raise _classify_provider_error(
                exc, backend=self.backend, op="list"
            ) from exc

        observations: list[ProviderObservation] = []
        for info in found:
            sandbox_id = _e2b_sandbox_id(info)
            if not sandbox_id:
                continue
            metadata = _e2b_metadata(info)
            if _extract_tenant_org(metadata, self._tenant_label) != org_id:
                continue
            observations.append(
                _make_observation(
                    backend=self.backend,
                    op="list",
                    organization_id=org_id,
                    provider_resource_id=sandbox_id,
                    status=_e2b_status(info, from_list=True),
                    observed_at=observed_at,
                    labels=metadata,
                )
            )
        return observations

    def get_resource(
        self, organization_id: str, provider_resource_id: str
    ) -> ProviderObservation | None:
        org_id = _require_non_empty(organization_id, "organization_id")
        res_id = _require_non_empty(
            provider_resource_id, "provider_resource_id"
        )
        observed_at = self._observed_at()
        try:
            client = self._get_client()
            info = client.get_info(res_id)
        except Exception as exc:
            status = "missing" if _is_not_found(exc) else "unknown"
            return _make_observation(
                backend=self.backend,
                op="lookup",
                organization_id=org_id,
                provider_resource_id=res_id,
                status=status,
                observed_at=observed_at,
            )

        metadata = _e2b_metadata(info)
        if _extract_tenant_org(metadata, self._tenant_label) != org_id:
            return _make_observation(
                backend=self.backend,
                op="lookup",
                organization_id=org_id,
                provider_resource_id=res_id,
                status="unknown",
                observed_at=observed_at,
            )
        return _make_observation(
            backend=self.backend,
            op="lookup",
            organization_id=org_id,
            provider_resource_id=res_id,
            status=_e2b_status(info, from_list=False),
            observed_at=observed_at,
            labels=metadata,
        )


def _make_e2b_health_check(
    *,
    client_factory: Callable[[Mapping[str, str] | None], Any],
    timeout_secs: float = DEFAULT_PROBE_TIMEOUT_SECS,
    now: Callable[[], datetime] = _utc_now,
    monotonic: Callable[[], float] = time.monotonic,
) -> ProviderHealthCheck:
    def probe(client: Any, timeout: float) -> None:
        _e2b_list_all(client, limit=1, timeout_secs=timeout)

    return ProviderHealthCheck(
        "e2b",
        client_factory=client_factory,
        probe=probe,
        timeout_secs=timeout_secs,
        now=now,
        monotonic=monotonic,
    )


def _make_e2b_terminator(
    *,
    client_factory: Callable[[], Any],
    tenant_label: str = TENANT_ORG_LABEL,
    default_organization_id: str | None = None,
) -> ProviderTerminator:
    def terminate(organization_id: str, resource_id: str) -> None:
        client = client_factory()
        get_info = getattr(client, "get_info", None)
        if not callable(get_info):
            raise SandboxConfigurationError(
                "E2B client does not expose get_info() for tenant ownership "
                "verification.",
                backend="e2b",
                op="destroy",
                context={"provider_resource_id": resource_id},
                outcome=ErrorOutcome.FAILED,
            )
        info = get_info(resource_id)
        metadata = _e2b_metadata(info)
        _assert_tenant_ownership(
            backend="e2b",
            organization_id=organization_id,
            provider_resource_id=resource_id,
            actual_org=_extract_tenant_org(metadata, tenant_label),
        )
        client.kill(resource_id)

    return ProviderTerminator(
        "e2b",
        terminate_fn=terminate,
        default_organization_id=default_organization_id,
        tenant_label=tenant_label,
    )


# ---------------------------------------------------------------------------
# Tensorlake adapters
# ---------------------------------------------------------------------------


def _tensorlake_org_matches(
    info: object, organization_id: str, tenant_label: str
) -> bool:
    label_keys = _tenant_label_keys(tenant_label)
    for attr in ("labels", "metadata"):
        mapping = _extract_mapping(getattr(info, attr, None))
        if mapping is not None and any(key in mapping for key in label_keys):
            return _extract_tenant_org(mapping, tenant_label) == organization_id
    name = getattr(info, "name", None)
    if not isinstance(name, str) or not name:
        return False
    if name == organization_id:
        return True
    return any(
        name.startswith(f"{organization_id}{sep}") for sep in ("-", "/", ":")
    )


def _tensorlake_labels(info: object) -> dict[str, str] | None:
    labels = _extract_mapping(getattr(info, "labels", None))
    metadata = _extract_mapping(getattr(info, "metadata", None))
    if labels is None and metadata is None:
        return None
    merged: dict[str, str] = {}
    if metadata:
        merged.update(metadata)
    if labels:
        merged.update(labels)
    return merged


def _tensorlake_sandbox_id(info: object) -> str | None:
    value = getattr(info, "sandbox_id", None) or getattr(info, "id", None)
    return str(value) if value else None


def _tensorlake_status(info: object) -> str:
    raw = getattr(info, "status", None)
    if raw is None:
        raw = getattr(info, "state", None)
    return map_provider_status(raw)


class TensorlakeReconciler(ProviderReconcilerAdapter):
    """Tensorlake sandbox reconciler and direct lookup adapter."""

    backend = "tensorlake"

    def list_resources(self, organization_id: str) -> list[ProviderObservation]:
        org_id = _require_non_empty(organization_id, "organization_id")
        observed_at = self._observed_at()
        client = self._get_client()
        try:
            found = list(client.list())
        except Exception as exc:
            raise _classify_provider_error(
                exc, backend=self.backend, op="list"
            ) from exc

        observations: list[ProviderObservation] = []
        for info in found:
            sandbox_id = _tensorlake_sandbox_id(info)
            if not sandbox_id:
                continue
            if not _tensorlake_org_matches(info, org_id, self._tenant_label):
                continue
            tl_labels = _tensorlake_labels(info)
            observations.append(
                _make_observation(
                    backend=self.backend,
                    op="list",
                    organization_id=org_id,
                    provider_resource_id=sandbox_id,
                    status=_tensorlake_status(info),
                    observed_at=observed_at,
                    labels=tl_labels,
                    labels_complete=tl_labels is not None,
                )
            )
        return observations

    def get_resource(
        self, organization_id: str, provider_resource_id: str
    ) -> ProviderObservation | None:
        org_id = _require_non_empty(organization_id, "organization_id")
        res_id = _require_non_empty(
            provider_resource_id, "provider_resource_id"
        )
        observed_at = self._observed_at()
        try:
            client = self._get_client()
            info = client.get(res_id)
        except Exception as exc:
            status = "missing" if _is_not_found(exc) else "unknown"
            return _make_observation(
                backend=self.backend,
                op="lookup",
                organization_id=org_id,
                provider_resource_id=res_id,
                status=status,
                observed_at=observed_at,
            )

        if not _tensorlake_org_matches(info, org_id, self._tenant_label):
            return _make_observation(
                backend=self.backend,
                op="lookup",
                organization_id=org_id,
                provider_resource_id=res_id,
                status="unknown",
                observed_at=observed_at,
            )
        tl_labels = _tensorlake_labels(info)
        return _make_observation(
            backend=self.backend,
            op="lookup",
            organization_id=org_id,
            provider_resource_id=res_id,
            status=_tensorlake_status(info),
            observed_at=observed_at,
            labels=tl_labels,
            labels_complete=tl_labels is not None,
        )


def _make_tensorlake_health_check(
    *,
    client_factory: Callable[[Mapping[str, str] | None], Any],
    timeout_secs: float = DEFAULT_PROBE_TIMEOUT_SECS,
    now: Callable[[], datetime] = _utc_now,
    monotonic: Callable[[], float] = time.monotonic,
) -> ProviderHealthCheck:
    def probe(client: Any, timeout: float) -> None:
        del timeout
        iterator = iter(client.list())
        next(iterator, None)

    return ProviderHealthCheck(
        "tensorlake",
        client_factory=client_factory,
        probe=probe,
        timeout_secs=timeout_secs,
        now=now,
        monotonic=monotonic,
    )


def _make_tensorlake_terminator(
    *,
    client_factory: Callable[[], Any],
    tenant_label: str = TENANT_ORG_LABEL,
    default_organization_id: str | None = None,
) -> ProviderTerminator:
    def terminate(organization_id: str, resource_id: str) -> None:
        client = client_factory()
        getter = getattr(client, "get", None)
        if not callable(getter):
            raise SandboxConfigurationError(
                "Tensorlake client does not expose get() for tenant ownership "
                "verification.",
                backend="tensorlake",
                op="destroy",
                context={"provider_resource_id": resource_id},
                outcome=ErrorOutcome.FAILED,
            )
        info = getter(resource_id)
        if not _tensorlake_org_matches(info, organization_id, tenant_label):
            raise SandboxAuthenticationError(
                "tensorlake resource does not belong to organization.",
                backend="tensorlake",
                op="destroy",
                context={"provider_resource_id": resource_id},
                outcome=ErrorOutcome.FAILED,
            )
        client.delete(resource_id)

    return ProviderTerminator(
        "tensorlake",
        terminate_fn=terminate,
        default_organization_id=default_organization_id,
        tenant_label=tenant_label,
    )


# ---------------------------------------------------------------------------
# Bundle & factory
# ---------------------------------------------------------------------------


def _validate_tenant_label(tenant_label: str) -> str:
    label_key = (
        tenant_label.strip()
        if isinstance(tenant_label, str) and tenant_label.strip()
        else TENANT_ORG_LABEL
    )
    if label_key in _RESERVED_PROVENANCE_LABELS:
        raise ValueError(
            "tenant_label cannot collide with reserved provenance label: "
            f"{label_key!r}"
        )
    return label_key


_LABEL_CAPABLE_PROVIDERS = frozenset(
    {"daytona", "kubernetes", "modal", "e2b", "phron"}
)
_MODAL_MAX_TAGS = 10
_K8S_LABEL_PREFIX_RE = re.compile(
    r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$"
)
_K8S_LABEL_NAME_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$"
)


def _normalize_kubernetes_label_key(raw_key: str) -> str:
    """Validate and lowercase the DNS-subdomain prefix of a Kubernetes label key."""
    key = str(raw_key)
    prefix, slash, name = key.rpartition("/")
    if slash:
        prefix = prefix.lower()
        if len(prefix) > 253 or not _K8S_LABEL_PREFIX_RE.fullmatch(prefix):
            raise ValueError(
                f"label key {key!r} has an invalid Kubernetes DNS "
                "subdomain prefix"
            )
    if not name or not _K8S_LABEL_NAME_RE.fullmatch(name):
        raise ValueError(
            f"label key {key!r} is not a valid Kubernetes label name"
        )
    return f"{prefix}/{name}" if slash else name


def _normalize_kubernetes_labels(
    labels: Mapping[str, str],
) -> dict[str, str]:
    """Validate and lowercase DNS-subdomain prefixes for Kubernetes label keys."""
    normalized: dict[str, str] = {}
    for raw_key, raw_value in labels.items():
        clean_key = _normalize_kubernetes_label_key(raw_key)
        if clean_key in normalized:
            raise ValueError(
                "label keys collide on Kubernetes after prefix normalization: "
                f"{clean_key!r}"
            )
        normalized[clean_key] = str(raw_value)
    return normalized


def apply_provider_labels(
    backend: str,
    config: dict[str, Any],
    labels: Mapping[str, str] | None,
) -> dict[str, Any]:
    """Return a copy of *config* with caller *labels* merged into provider options.

    Forwards caller labels to provider-native metadata on label-supporting
    backends (``daytona`` / ``kubernetes`` -> ``labels``, ``modal`` -> ``tags``,
    ``e2b`` / ``phron`` -> ``metadata``). Existing provider options win so system ownership
    and provenance tags can never be overwritten by caller labels. No-op on
    providers without portable label maps (e.g. ``tensorlake``, ``local``).
    """
    if not labels:
        return config
    normalized = backend.strip().lower()
    if normalized not in _LABEL_CAPABLE_PROVIDERS:
        return config

    updated = dict(config)
    options = dict(updated.get("backend_options") or {})
    if normalized in {"e2b", "phron"}:
        option_key = "metadata"
    elif normalized == "modal":
        option_key = "tags"
    else:
        option_key = "labels"

    existing = dict(options.get(option_key) or {})
    prepared = (
        _normalize_kubernetes_labels(labels)
        if normalized == "kubernetes"
        else {str(key): str(value) for key, value in labels.items()}
    )
    merged = {**prepared, **existing}
    if normalized == "modal" and len(merged) > _MODAL_MAX_TAGS:
        raise ValueError(
            f"Modal supports at most {_MODAL_MAX_TAGS} tags per sandbox "
            f"(got {len(merged)})."
        )
    options[option_key] = merged
    updated["backend_options"] = options
    return updated


def apply_tenant_ownership(
    backend: str,
    organization_id: str,
    config: dict[str, Any],
    *,
    tenant_label: str = TENANT_ORG_LABEL,
    sandbox_id: str | None = None,
    incarnation_id: str | None = None,
    provenance_tag: str | None = None,
) -> dict[str, Any]:
    """Return a copy of *config* tagged with *organization_id* for *backend*.

    Propagates *tenant_label* (and optional signed provenance metadata) into
    provider-native label/tag/metadata options (or name prefix on Tensorlake)
    so SandboxService-created resources are visible to ``ProviderReconciler``
    and verifiable by ``ProviderTerminator``.
    """
    label_key = _validate_tenant_label(tenant_label)
    normalized = backend.strip().lower()
    if normalized not in SUPPORTED_PROVIDERS:
        return config
    if normalized == "kubernetes":
        label_key = _normalize_kubernetes_label_key(label_key)
    provenance_labels: dict[str, str] = {}
    if sandbox_id:
        provenance_labels[SANDBOX_ID_LABEL] = sandbox_id
    if incarnation_id:
        provenance_labels[INCARNATION_ID_LABEL] = incarnation_id
    if provenance_tag:
        provenance_labels[PROVENANCE_LABEL] = provenance_tag

    updated = dict(config)
    options = dict(updated.get("backend_options") or {})
    if normalized == "e2b":
        metadata = dict(options.get("metadata") or {})
        metadata[label_key] = organization_id
        metadata.update(provenance_labels)
        options["metadata"] = metadata
    elif normalized == "modal":
        tags = dict(options.get("tags") or {})
        tags[label_key] = organization_id
        tags.update(provenance_labels)
        if len(tags) > _MODAL_MAX_TAGS:
            raise ValueError(
                f"Modal supports at most {_MODAL_MAX_TAGS} tags per sandbox "
                f"(got {len(tags)})."
            )
        options["tags"] = tags
    elif normalized == "tensorlake":
        existing_name = options.get("name")
        prefix = f"{organization_id}-"
        if isinstance(existing_name, str) and existing_name.startswith(prefix):
            options["name"] = existing_name
        else:
            options["name"] = f"{prefix}{uuid.uuid4().hex[:12]}"
    else:
        labels = dict(options.get("labels") or {})
        labels[label_key] = organization_id
        labels.update(provenance_labels)
        options["labels"] = labels
    updated["backend_options"] = options
    return updated


@dataclass(frozen=True)
class ProviderOpsBundle:
    """Ready-to-wire operational adapters for ``SandboxService``."""

    health_checks: dict[str, ProviderHealthCheck]
    reconcilers: dict[str, ProviderReconcilerAdapter]
    terminators: dict[str, ProviderTerminator]

    def __iter__(self):
        yield self.health_checks
        yield self.reconcilers
        yield self.terminators

    def as_control_plane_kwargs(
        self, *, organization_id: str | None = None
    ) -> dict[str, Any]:
        """Return keyword arguments suitable for ``SandboxService(...)``.

        When *organization_id* is provided, each terminator is bound to that
        tenant via :meth:`ProviderTerminator.for_organization` so single-arg
        ``SandboxService`` termination calls still verify tenant ownership.
        """
        terminators = (
            {
                backend: term.for_organization(organization_id)
                for backend, term in self.terminators.items()
            }
            if organization_id is not None
            else dict(self.terminators)
        )
        return {
            "provider_health_checks": dict(self.health_checks),
            "provider_reconcilers": dict(self.reconcilers),
            "provider_terminators": terminators,
        }


def _accepts_positional_arg(fn: Callable[..., Any]) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for param in sig.parameters.values():
        if param.kind in (
            inspect.Parameter.POSITIONAL_ONLY,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.VAR_POSITIONAL,
        ):
            return True
    return False


def _wrap_client_factory(
    custom: Callable[..., Any] | None,
    default: Callable[[Mapping[str, str] | None], Any],
) -> tuple[Callable[[Mapping[str, str] | None], Any], Callable[[], Any]]:
    """Adapt either 0-arg or 1-arg injectable factories cleanly."""
    if custom is None:
        return default, lambda: default(None)

    takes_arg = _accepts_positional_arg(custom)

    def with_settings(settings: Mapping[str, str] | None) -> Any:
        return custom(settings) if takes_arg else custom()

    def without_settings() -> Any:
        return custom(None) if takes_arg else custom()

    return with_settings, without_settings


def build_provider_ops(
    backends: Iterable[str],
    *,
    client_factories: Mapping[str, Callable[..., Any]] | None = None,
    tenant_label: str = TENANT_ORG_LABEL,
    default_organization_id: str | None = None,
    timeout_secs: float = DEFAULT_PROBE_TIMEOUT_SECS,
    namespace: str = DEFAULT_KUBERNETES_NAMESPACE,
    now: Callable[[], datetime] = _utc_now,
    monotonic: Callable[[], float] = time.monotonic,
) -> ProviderOpsBundle:
    """Build health checks, reconcilers, and terminators for *backends*.

    Supported backends: ``kubernetes``, ``modal``, ``daytona``, ``e2b``,
    ``tensorlake``.
    """
    tenant_label = _validate_tenant_label(tenant_label)
    factories = dict(client_factories or {})
    health_checks: dict[str, ProviderHealthCheck] = {}
    reconcilers: dict[str, ProviderReconcilerAdapter] = {}
    terminators: dict[str, ProviderTerminator] = {}

    for raw_name in backends:
        backend = raw_name.lower().strip()
        if backend not in SUPPORTED_PROVIDERS:
            raise ValueError(
                f"unsupported provider ops backend: {backend!r} "
                f"(supported: {', '.join(sorted(SUPPORTED_PROVIDERS))})"
            )

        if backend == "kubernetes":
            hc_factory, ops_factory = _wrap_client_factory(
                factories.get("kubernetes"), _default_kubernetes_client
            )
            health_checks[backend] = _make_kubernetes_health_check(
                client_factory=hc_factory,
                namespace=namespace,
                timeout_secs=timeout_secs,
                now=now,
                monotonic=monotonic,
            )
            reconcilers[backend] = KubernetesReconciler(
                client_factory=ops_factory,
                namespace=namespace,
                tenant_label=tenant_label,
                timeout_secs=timeout_secs,
                now=now,
            )
            terminators[backend] = _make_kubernetes_terminator(
                client_factory=ops_factory,
                namespace=namespace,
                tenant_label=tenant_label,
                timeout_secs=timeout_secs,
                default_organization_id=default_organization_id,
            )
        elif backend == "modal":
            hc_factory, ops_factory = _wrap_client_factory(
                factories.get("modal"), _default_modal_client
            )
            health_checks[backend] = _make_modal_health_check(
                client_factory=hc_factory,
                timeout_secs=timeout_secs,
                now=now,
                monotonic=monotonic,
            )
            reconcilers[backend] = ModalReconciler(
                client_factory=ops_factory,
                tenant_label=tenant_label,
                timeout_secs=timeout_secs,
                now=now,
            )
            terminators[backend] = _make_modal_terminator(
                client_factory=ops_factory,
                tenant_label=tenant_label,
                default_organization_id=default_organization_id,
            )
        elif backend == "daytona":
            hc_factory, ops_factory = _wrap_client_factory(
                factories.get("daytona"), _default_daytona_client
            )
            health_checks[backend] = _make_daytona_health_check(
                client_factory=hc_factory,
                timeout_secs=timeout_secs,
                now=now,
                monotonic=monotonic,
            )
            reconcilers[backend] = DaytonaReconciler(
                client_factory=ops_factory,
                tenant_label=tenant_label,
                timeout_secs=timeout_secs,
                now=now,
            )
            terminators[backend] = _make_daytona_terminator(
                client_factory=ops_factory,
                tenant_label=tenant_label,
                default_organization_id=default_organization_id,
            )
        elif backend == "e2b":
            hc_factory, ops_factory = _wrap_client_factory(
                factories.get("e2b"), _default_e2b_client
            )
            health_checks[backend] = _make_e2b_health_check(
                client_factory=hc_factory,
                timeout_secs=timeout_secs,
                now=now,
                monotonic=monotonic,
            )
            reconcilers[backend] = E2BReconciler(
                client_factory=ops_factory,
                tenant_label=tenant_label,
                timeout_secs=timeout_secs,
                now=now,
            )
            terminators[backend] = _make_e2b_terminator(
                client_factory=ops_factory,
                tenant_label=tenant_label,
                default_organization_id=default_organization_id,
            )
        elif backend == "tensorlake":
            hc_factory, ops_factory = _wrap_client_factory(
                factories.get("tensorlake"), _default_tensorlake_client
            )
            health_checks[backend] = _make_tensorlake_health_check(
                client_factory=hc_factory,
                timeout_secs=timeout_secs,
                now=now,
                monotonic=monotonic,
            )
            reconcilers[backend] = TensorlakeReconciler(
                client_factory=ops_factory,
                tenant_label=tenant_label,
                timeout_secs=timeout_secs,
                now=now,
            )
            terminators[backend] = _make_tensorlake_terminator(
                client_factory=ops_factory,
                tenant_label=tenant_label,
                default_organization_id=default_organization_id,
            )

    return ProviderOpsBundle(
        health_checks=health_checks,
        reconcilers=reconcilers,
        terminators=terminators,
    )
