"""Modal sandbox backend."""

from __future__ import annotations

import asyncio
import contextlib
import importlib
import inspect
import json
import math
import os
import pathlib
import re
import subprocess
import threading
import time
import types
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import replace
from datetime import datetime
from typing import Any, TypeVar

from bespokelabs.sandbox import _jobs
from bespokelabs.sandbox._labels import (
    MODAL_LABEL_VALUE_PATTERN,
    MODAL_MAX_LABEL_VALUE_LENGTH,
    MODAL_MAX_LABELS,
    MODAL_MAX_NAME_LENGTH,
    normalize_label_values,
    normalize_provider_value,
)
from bespokelabs.sandbox.exceptions import (
    _FILE_OPS,
    BackendNotInstalledError,
    ErrorOutcome,
    FeatureNotSupportedError,
    SandboxAuthenticationError,
    SandboxCapacityError,
    SandboxConfigurationError,
    SandboxConflictError,
    SandboxConnectionError,
    SandboxCreationError,
    SandboxError,
    SandboxExecutionError,
    SandboxNotFoundError,
    SandboxPathNotFoundError,
    SandboxPermissionDeniedError,
    SandboxQuotaError,
    SandboxRateLimitError,
    SandboxTimeoutError,
    _append_provider_message,
    _extract_provider_message,
    _is_missing_sandbox_message,
    _sandbox_ended_error,
)
from bespokelabs.sandbox.types import (
    AppListing,
    AppStopResult,
    BackendCapabilities,
    ExposedPort,
    FileInfo,
    ImageBuildSpec,
    ImageInfo,
    ImagePullSecret,
    JobSpec,
    JobStatus,
    NetworkPolicy,
    SandboxConfig,
    SandboxEnd,
    SandboxListing,
    SandboxResult,
    SandboxSessionState,
    SnapshotInfo,
)

T = TypeVar("T")

# Sandboxes created without ``app_name`` all share this app.
DEFAULT_APP_NAME = "sandbox-sdk"
DEFAULT_APP_TIMEOUT_SECS = 30.0

# ``App.lookup`` also resolves an app *id* on newer SDKs; stop_app takes names only.
_APP_ID_RE = re.compile(r"ap-[a-zA-Z0-9]{22}")

_MODAL_MAX_TIMEOUT_SECS = 86400
_MODAL_GPU_RE = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]*)(!?)(?::([1-9][0-9]*))?$"
)
_THREAD_ENV_VARS = (
    "OMP_NUM_THREADS",
    "OPENBLAS_NUM_THREADS",
    "MKL_NUM_THREADS",
    "NUMEXPR_NUM_THREADS",
    "VECLIB_MAXIMUM_THREADS",
)


def _format_modal_gpu(gpu: str, *, exact: bool) -> str:
    """Validate and optionally pin a Modal GPU specification."""
    if not isinstance(gpu, str) or not gpu:
        raise SandboxConfigurationError(
            f"Invalid Modal GPU specification {gpu!r}; expected a non-empty "
            "string such as 'H100', 'H100:2', 'H100!', or 'A100-80GB'",
            backend="modal",
            op="create",
        )
    match = _MODAL_GPU_RE.fullmatch(gpu)
    if match is None:
        raise SandboxConfigurationError(
            f"Invalid Modal GPU specification {gpu!r}; expected e.g. 'H100', "
            "'H100:2', 'H100!', or 'A100-80GB'",
            backend="modal",
            op="create",
        )
    model, bang, count = match.groups()
    if model.lower() == "any" and (bang or count):
        raise SandboxConfigurationError(
            f"Invalid Modal GPU specification {gpu!r}; 'any' cannot carry "
            "a pin or count suffix",
            backend="modal",
            op="create",
        )
    if not exact or model.lower() == "any":
        return gpu
    if model.upper() == "H100" and not bang:
        bang = "!"
    elif model.upper() == "A100" and not bang:
        model = "A100-40GB"
    return f"{model}{bang}:{count}" if count else f"{model}{bang}"


def _normalize_labels(labels: Mapping[str, str]) -> dict[str, str]:
    """Normalize Modal tag values to <= 63 chars of ``[A-Za-z0-9._-]``."""
    return normalize_label_values(
        labels,
        max_length=MODAL_MAX_LABEL_VALUE_LENGTH,
    )


def _normalize_name(name: str) -> str:
    """Normalize a Modal sandbox name to <= 63 chars of ``[A-Za-z0-9._-]``."""
    return normalize_provider_value(
        name,
        max_length=MODAL_MAX_NAME_LENGTH,
        allowed_chars="A-Za-z0-9._-",
        allow_empty=False,
    )


def _extract_modal_status(exc: BaseException) -> int | str | None:
    """Extract an HTTP or gRPC status code from a Modal exception if present."""
    for attr in ("status_code", "status"):
        val = getattr(exc, attr, None)
        if isinstance(val, bool):
            continue
        if isinstance(val, int):
            return val
        if isinstance(val, str) and val.strip():
            return val.strip()
        name = getattr(val, "name", None)
        if isinstance(name, str) and name.strip():
            return name.strip()
    code_attr = getattr(exc, "code", None)
    if callable(code_attr):
        try:
            code_val = code_attr()
        except Exception:
            code_val = None
    else:
        code_val = code_attr
    if isinstance(code_val, int) and not isinstance(code_val, bool):
        return code_val
    if isinstance(code_val, str) and code_val.strip():
        return code_val.strip()
    name = getattr(code_val, "name", None)
    if isinstance(name, str) and name.strip():
        return name.strip()
    return None


def _modal_exception_module() -> Any:
    try:
        import modal.exception as modal_exc  # type: ignore[import-untyped]
    except ImportError:
        return None
    return modal_exc


def _matches_modal_type(
    exc: BaseException,
    modal_exc: Any,
    names: frozenset[str],
) -> bool:
    """Return True if ``exc`` matches any Modal exception class by type or name."""
    if modal_exc is not None:
        sdk_types = tuple(
            cls
            for cls_name in names
            if isinstance(cls := getattr(modal_exc, cls_name, None), type)
            and issubclass(cls, BaseException)
        )
        if sdk_types and isinstance(exc, sdk_types):
            return True
    for cls in type(exc).__mro__:
        clean = cls.__name__.lstrip("_")
        if clean in names:
            return True
    return False


def _allow_modal_message_fallback(exc: BaseException, modal_exc: Any) -> bool:
    """Only allow message-text fallback on base Modal Error / RuntimeError / Exception."""
    exc_type = type(exc)
    modal_base = (
        getattr(modal_exc, "Error", None) if modal_exc is not None else None
    )
    if isinstance(modal_base, type) and issubclass(modal_base, BaseException):
        if isinstance(exc, modal_base):
            return exc_type is modal_base
    if exc_type is RuntimeError or exc_type is Exception:
        return True
    if exc_type.__name__ == "Error" and not any(
        base.__name__ == "Error" for base in exc_type.__mro__[1:]
    ):
        return True
    return False


_MODAL_AUTH_TYPES = frozenset({"AuthError"})
_MODAL_PERMISSION_TYPES = frozenset({"PermissionDeniedError"})
_MODAL_NOT_FOUND_TYPES = frozenset({"NotFoundError"})
_MODAL_CONFLICT_TYPES = frozenset({"AlreadyExistsError"})
_MODAL_INVALID_TYPES = frozenset({"InvalidError"})
_MODAL_RATE_LIMIT_TYPES = frozenset({"RateLimitError", "TooManyRequestsError"})
_MODAL_QUOTA_TYPES = frozenset({"QuotaExceededError", "BillingError"})
_MODAL_CAPACITY_TYPES = frozenset({"ResourceExhaustedError", "CapacityError"})
_MODAL_TIMEOUT_TYPES = frozenset(
    {"TimeoutError", "DeadlineExceededError", "SandboxTimeoutError"}
)
_MODAL_CONNECTION_TYPES = frozenset(
    {"ConnectionError", "ServiceError", "InternalError", "ClientClosed"}
)


def _modal_not_found_error(
    message: str,
    *,
    op: str,
    lower: str,
    common: dict[str, Any],
    sandbox_attached: bool,
) -> SandboxError:
    if (
        sandbox_attached
        and op in _FILE_OPS
        and not _is_missing_sandbox_message(lower)
    ):
        return SandboxPathNotFoundError(message, **common)
    return SandboxNotFoundError(message, **common)


def _classify_modal_error(
    exc: Exception,
    *,
    op: str,
    default_msg: str,
    sandbox_attached: bool = True,
) -> SandboxError:
    """Translate Modal SDK exceptions into the public error taxonomy.

    Classifies by exception type and structured status code first, falling back
    to conservative message inspection only for the base ``modal.exception.Error``
    (never its subclasses) or plain ``RuntimeError`` / ``Exception`` wrappers.
    """
    if isinstance(exc, SandboxError):
        return exc
    provider_message = _extract_provider_message(exc)
    provider_status = _extract_modal_status(exc)
    context: dict[str, Any] = {}
    if provider_status is not None:
        context["provider_status"] = provider_status
    common: dict[str, Any] = {
        "backend": "modal",
        "op": op,
        "context": context or None,
        "provider_message": provider_message,
    }
    msg = _append_provider_message(default_msg, provider_message)
    lower = str(exc).lower()
    modal_exc = _modal_exception_module()

    # 1. Exact exception type classification.
    if _matches_modal_type(exc, modal_exc, _MODAL_AUTH_TYPES):
        return SandboxAuthenticationError(msg, **common)
    if _matches_modal_type(exc, modal_exc, _MODAL_PERMISSION_TYPES):
        perm_context = dict(context)
        perm_context.setdefault("provider_status", 403)
        return SandboxPermissionDeniedError(
            msg, **{**common, "context": perm_context}
        )
    if (
        sandbox_attached
        and op in _FILE_OPS
        and isinstance(exc, FileNotFoundError)
    ):
        return SandboxPathNotFoundError(msg, **common)
    if _matches_modal_type(exc, modal_exc, _MODAL_NOT_FOUND_TYPES):
        return _modal_not_found_error(
            msg,
            op=op,
            lower=lower,
            common=common,
            sandbox_attached=sandbox_attached,
        )
    if _matches_modal_type(exc, modal_exc, _MODAL_CONFLICT_TYPES):
        return SandboxConflictError(msg, **common)
    if _matches_modal_type(exc, modal_exc, _MODAL_INVALID_TYPES):
        return SandboxConfigurationError(msg, **common)
    if _matches_modal_type(exc, modal_exc, _MODAL_RATE_LIMIT_TYPES):
        return SandboxRateLimitError(msg, **common)
    if _matches_modal_type(exc, modal_exc, _MODAL_QUOTA_TYPES):
        return SandboxQuotaError(msg, **common)
    if _matches_modal_type(exc, modal_exc, _MODAL_CAPACITY_TYPES):
        return SandboxCapacityError(msg, **common)
    if isinstance(
        exc, (TimeoutError, asyncio.TimeoutError)
    ) or _matches_modal_type(exc, modal_exc, _MODAL_TIMEOUT_TYPES):
        return SandboxTimeoutError(msg, **common)
    if isinstance(exc, ConnectionError) or _matches_modal_type(
        exc, modal_exc, _MODAL_CONNECTION_TYPES
    ):
        return SandboxConnectionError(msg, **common)

    # 2. Structured HTTP / gRPC status code classification.
    status_upper = (
        provider_status.upper() if isinstance(provider_status, str) else None
    )
    if provider_status == 401 or status_upper == "UNAUTHENTICATED":
        return SandboxAuthenticationError(msg, **common)
    if provider_status == 403 or status_upper == "PERMISSION_DENIED":
        perm_context = dict(context)
        perm_context.setdefault("provider_status", 403)
        return SandboxPermissionDeniedError(
            msg, **{**common, "context": perm_context}
        )
    if provider_status == 404 or status_upper == "NOT_FOUND":
        return _modal_not_found_error(
            msg,
            op=op,
            lower=lower,
            common=common,
            sandbox_attached=sandbox_attached,
        )
    if provider_status == 409 or status_upper == "ALREADY_EXISTS":
        return SandboxConflictError(msg, **common)
    if provider_status == 429 or status_upper == "TOO_MANY_REQUESTS":
        return SandboxRateLimitError(msg, **common)
    if status_upper == "RESOURCE_EXHAUSTED":
        return SandboxCapacityError(msg, **common)
    if provider_status in (408, 504) or status_upper == "DEADLINE_EXCEEDED":
        return SandboxTimeoutError(msg, **common)
    if (
        isinstance(provider_status, int) and 500 <= provider_status < 600
    ) or status_upper in {"UNAVAILABLE", "INTERNAL"}:
        return SandboxConnectionError(msg, **common)

    # 3. Conservative message fallback for base Error / generic wrappers only.
    if _allow_modal_message_fallback(exc, modal_exc):
        if (
            "unauthenticated" in lower
            or "unauthorized" in lower
            or "authentication failed" in lower
            or "token missing" in lower
            or "missing token" in lower
            or "invalid token" in lower
            or "insufficient permission" in lower
            or "insufficient privilege" in lower
        ):
            return SandboxAuthenticationError(msg, **common)
        if _is_missing_sandbox_message(lower):
            return SandboxNotFoundError(msg, **common)
        if (
            sandbox_attached
            and op in _FILE_OPS
            and (
                "no such file or directory" in lower
                or "file not found" in lower
                or "enoent" in lower
            )
        ):
            return SandboxPathNotFoundError(msg, **common)
        if "rate limit" in lower or "too many requests" in lower:
            return SandboxRateLimitError(msg, **common)
        if (
            "quota" in lower
            or "billing" in lower
            or "spending limit" in lower
            or "account limit" in lower
        ):
            return SandboxQuotaError(msg, **common)
        if (
            "insufficient capacity" in lower
            or "no gpu" in lower
            or "insufficient gpu" in lower
            or "insufficient resources" in lower
            or "resource exhausted" in lower
        ):
            return SandboxCapacityError(msg, **common)
        if (
            "500 internal server error" in lower
            or "502 bad gateway" in lower
            or "503 service unavailable" in lower
            or "504 gateway timeout" in lower
            or "504 gateway time-out" in lower
        ):
            return SandboxConnectionError(msg, **common)

    if op in ("create", "resume"):
        return SandboxCreationError(msg, **common)
    return SandboxExecutionError(msg, **common)


def _modal_list_files_fn(sandbox: Any) -> Callable[[str], Any]:
    """Return the Modal SDK directory-listing callable for *sandbox*."""
    filesystem = getattr(sandbox, "filesystem", None)
    fs_list = getattr(filesystem, "list_files", None)
    if callable(fs_list):
        return fs_list
    ls_fn = getattr(sandbox, "ls", None)
    if callable(ls_fn):
        return ls_fn
    raise FeatureNotSupportedError(
        "This Modal SDK sandbox handle does not expose "
        "filesystem.list_files or ls",
        backend="modal",
        op="list_files",
    )


def _modal_memory_snapshot_method(target: Any) -> Callable[[], Any] | None:
    """Return Modal's memory-snapshot callable when supported by the SDK."""
    for name in (
        "snapshot_memory",
        "experimental_snapshot",
        "_experimental_snapshot",
    ):
        method = getattr(target, name, None)
        if callable(method):
            return method
    return None


def _modal_create_accepts_kwarg(modal_mod: Any, name: str) -> bool:
    """Return True when ``modal.Sandbox.create`` declares keyword *name*."""
    sandbox_cls = getattr(modal_mod, "Sandbox", None)
    create_fn = getattr(sandbox_cls, "create", None)
    if not callable(create_fn):
        return False
    try:
        params = inspect.signature(create_fn).parameters
    except (TypeError, ValueError):
        return False
    return name in params


def _modal_supports_memory_snapshot(modal_mod: Any = None) -> bool:
    """Return True when the installed or supplied Modal SDK supports memory snapshots."""
    if modal_mod is None:
        try:
            modal_mod = importlib.import_module("modal")
        except ImportError:
            return False
    sandbox_cls = getattr(modal_mod, "Sandbox", None)
    if sandbox_cls is None:
        return False
    if callable(getattr(sandbox_cls, "snapshot_memory", None)):
        return True
    if callable(getattr(sandbox_cls, "experimental_snapshot", None)) or (
        callable(getattr(sandbox_cls, "_experimental_snapshot", None))
    ):
        return _modal_create_accepts_kwarg(
            modal_mod, "_experimental_enable_snapshot"
        )
    return False


def _restore_modal_memory_snapshot(
    modal: Any,
    snapshot_id: str,
    *,
    app: Any,
    client: Any,
    environment_name: str | None,
    create_kwargs: dict[str, Any],
) -> Any:
    """Restore a Modal sandbox from a memory snapshot when SDK supports it."""
    sandbox_cls = getattr(modal, "Sandbox", None)
    snap_ref: Any = snapshot_id
    snap_cls = getattr(modal, "SandboxSnapshot", None)
    from_id = getattr(snap_cls, "from_id", None) if snap_cls else None
    if callable(from_id):
        extra = _optional_kwargs(
            from_id, client=client, environment_name=environment_name
        )
        snap_ref = from_id(snapshot_id, **extra)

    for method_name in (
        "from_memory_snapshot",
        "from_snapshot",
        "_experimental_from_snapshot",
    ):
        restore = getattr(sandbox_cls, method_name, None)
        if callable(restore):
            extra = _optional_kwargs(
                restore,
                app=app,
                client=client,
                environment_name=environment_name,
            )
            return restore(snap_ref, **extra)

    create_fn = getattr(sandbox_cls, "create", None)
    if callable(create_fn):
        try:
            params = inspect.signature(create_fn).parameters
        except (TypeError, ValueError):
            params = {}
        if "snapshot" in params:
            return create_fn(**{**create_kwargs, "snapshot": snap_ref})
        if "memory_snapshot" in params:
            return create_fn(**{**create_kwargs, "memory_snapshot": snap_ref})

    raise FeatureNotSupportedError(
        "Restoring a Modal memory snapshot requires a Modal SDK supporting "
        "Sandbox.from_memory_snapshot, Sandbox.from_snapshot, "
        "Sandbox._experimental_from_snapshot, or a "
        "snapshot/memory_snapshot parameter on Sandbox.create",
        backend="modal",
        op="create",
    )


_MODAL_MEMORY_SNAPSHOT = _modal_supports_memory_snapshot()


class ModalClient:
    """Factory for Modal sandboxes."""

    # cidr_allowlist is the deprecated name of outbound_cidr_allowlist.
    capabilities = BackendCapabilities(
        signed_url_transfer=True,
        dockerfile=True,
        network_modes=frozenset({"public", "none", "allowlist"}),
        network_option_keys=frozenset(
            {
                "block_network",
                "outbound_cidr_allowlist",
                "outbound_domain_allowlist",
                "cidr_allowlist",
            }
        ),
        snapshot_kinds=(
            frozenset({"filesystem", "memory"})
            if _MODAL_MEMORY_SNAPSHOT
            else frozenset({"filesystem"})
        ),
        filesystem_snapshot=True,
        memory_snapshot=_MODAL_MEMORY_SNAPSHOT,
        expose_port=True,
        resource_usage=True,
        image_based=True,
        max_timeout_secs=_MODAL_MAX_TIMEOUT_SECS,
        disk=False,
        max_labels=MODAL_MAX_LABELS,
        label_value_pattern=MODAL_LABEL_VALUE_PATTERN,
        sandbox_copy=True,
    )

    _token_id: str | None = None
    _token_secret: str | None = None
    _environment: str | None = None
    _server_url: str | None = None
    _owned_client: Any = None
    _client_lock: threading.Lock | None = None

    def __init__(
        self,
        *,
        token_id: str | None = None,
        token_secret: str | None = None,
        environment: str | None = None,
        server_url: str | None = None,
    ) -> None:
        try:
            import modal  # type: ignore[import-untyped]
        except ImportError as exc:
            raise BackendNotInstalledError(
                "Modal SDK not installed. Run: pip install bespokelabs-sandbox[modal]"
            ) from exc
        for field_name, val in (
            ("token_id", token_id),
            ("token_secret", token_secret),
            ("environment", environment),
            ("server_url", server_url),
        ):
            if val is not None and (
                not isinstance(val, str) or not val.strip()
            ):
                raise SandboxConfigurationError(
                    f"Modal {field_name} must be a non-empty string",
                    backend="modal",
                    op="init",
                )
        if (token_id is None) != (token_secret is None):
            raise SandboxConfigurationError(
                "Modal token_id and token_secret must both be provided or both omitted",
                backend="modal",
                op="init",
            )
        self._modal = modal
        self._token_id = token_id
        self._token_secret = token_secret
        self._environment = environment
        self._server_url = server_url
        self._owned_client = None
        self._client_lock = threading.Lock()
        mem_supported = _modal_supports_memory_snapshot(modal)
        if mem_supported != self.capabilities.memory_snapshot:
            self.capabilities = replace(
                self.capabilities,
                memory_snapshot=mem_supported,
                snapshot_kinds=(
                    frozenset({"filesystem", "memory"})
                    if mem_supported
                    else frozenset({"filesystem"})
                ),
            )

    def _ensure_client(self, op: str) -> Any:
        if self._token_id is None and self._token_secret is None:
            return None
        lock = self._client_lock
        if lock is None:
            lock = threading.Lock()
            self._client_lock = lock
        if self._owned_client is None:
            with lock:
                if self._owned_client is None:
                    client_cls = getattr(self._modal, "Client", None)
                    from_creds = getattr(client_cls, "from_credentials", None)
                    if not callable(from_creds):
                        raise FeatureNotSupportedError(
                            "This Modal SDK does not support modal.Client.from_credentials",
                            backend="modal",
                            op=op,
                        )
                    extra = _optional_kwargs(
                        from_creds, server_url=self._server_url
                    )
                    if (
                        self._server_url is not None
                        and "server_url" not in extra
                    ):
                        raise SandboxConfigurationError(
                            "Installed modal SDK does not support server_url on Client.from_credentials",
                            backend="modal",
                            op="connect",
                        )
                    try:
                        self._owned_client = from_creds(
                            token_id=self._token_id,
                            token_secret=self._token_secret,
                            **extra,
                        )
                    except Exception as exc:
                        raise _classify_modal_error(
                            exc,
                            op=op,
                            default_msg=f"Failed to initialize Modal client: {exc}",
                        ) from exc
        return self._owned_client

    def close(self) -> None:
        """Close the client-owned ``modal.Client`` if one was created."""
        lock = self._client_lock
        if lock is not None:
            with lock:
                client, self._owned_client = self._owned_client, None
        else:
            client, self._owned_client = self._owned_client, None
        if client is not None:
            exit_fn = getattr(client, "__exit__", None)
            close_fn = getattr(client, "close", None)
            try:
                if callable(exit_fn):
                    exit_fn(None, None, None)
                elif callable(close_fn):
                    close_fn()
            except Exception:
                pass

    def create(self, config: SandboxConfig) -> ModalSession:
        modal = self._modal
        max_timeout = self.capabilities.max_timeout_secs
        if max_timeout is not None and config.timeout_secs > max_timeout:
            raise SandboxConfigurationError(
                f"Modal timeout_secs={config.timeout_secs} exceeds maximum "
                f"{max_timeout}s",
                backend="modal",
                op="create",
            )
        if config.disk_mb is not None:
            raise SandboxConfigurationError(
                "Modal does not support disk_mb (disk size is fixed by the "
                "provider)",
                backend="modal",
                op="create",
            )
        if config.idle_timeout_secs is not None:
            _require_create_kwargs(
                modal,
                {"idle_timeout": config.idle_timeout_secs},
                reason="configure idle_timeout_secs",
            )
        if config.cpu_limit is not None or config.memory_limit_mb is not None:
            _require_resource_tuple_support(
                modal,
                cpu_tuple=config.cpu_limit is not None,
                memory_tuple=config.memory_limit_mb is not None,
            )
        formatted_gpu = (
            _format_modal_gpu(config.gpu, exact=config.gpu_exact)
            if config.gpu is not None
            else None
        )
        client = self._ensure_client("create")
        try:
            remaining_options = (
                dict(config.backend_options) if config.backend_options else {}
            )
            merged_tags: dict | None = None
            option_tags = remaining_options.get("tags")
            if config.labels and isinstance(option_tags, dict):
                merged_tags = {**config.labels, **option_tags}
            elif config.labels:
                merged_tags = dict(config.labels)
            elif isinstance(option_tags, dict):
                merged_tags = dict(option_tags)
            if merged_tags is not None and len(merged_tags) > MODAL_MAX_LABELS:
                raise SandboxConfigurationError(
                    f"Modal supports at most {MODAL_MAX_LABELS} tags per sandbox "
                    f"(got {len(merged_tags)}).",
                    backend="modal",
                    op="create",
                )
            if merged_tags is not None:
                merged_tags = _normalize_labels(merged_tags)
            if config.name is not None:
                _require_create_kwargs(
                    modal,
                    {"name": config.name},
                    reason="create named sandboxes (requires modal>=1.1.1)",
                )
            resolved_image = self._resolve_create_image(
                config, remaining_options
            )

            app_name = config.app_name or DEFAULT_APP_NAME
            lookup_extra = _optional_kwargs(
                modal.App.lookup,
                client=client,
                environment_name=self._environment,
            )
            app = modal.App.lookup(
                app_name, create_if_missing=True, **lookup_extra
            )

            cpu_arg: float | tuple[float, float] = (
                (config.cpu, config.cpu_limit)
                if config.cpu_limit is not None
                else config.cpu
            )
            memory_arg: int | tuple[int, int] = (
                (config.memory_mb, config.memory_limit_mb)
                if config.memory_limit_mb is not None
                else config.memory_mb
            )
            create_kwargs: dict = {
                "app": app,
                "timeout": config.timeout_secs,
                "cpu": cpu_arg,
                "memory": memory_arg,
            }
            if config.idle_timeout_secs is not None:
                create_kwargs["idle_timeout"] = config.idle_timeout_secs
            if config.workdir is not None:
                create_kwargs["workdir"] = config.workdir
            create_kwargs.update(
                _optional_kwargs(
                    modal.Sandbox.create,
                    client=client,
                    environment_name=self._environment,
                )
            )

            if config.name is not None:
                create_kwargs["name"] = _normalize_name(config.name)

            if formatted_gpu is not None:
                create_kwargs["gpu"] = formatted_gpu

            if resolved_image is not None:
                create_kwargs["image"] = resolved_image

            env_vars = dict(config.env_vars) if config.env_vars else {}
            if config.cpu_limit is not None and config.cpu_limit > config.cpu:
                threads = str(max(1, int(config.cpu_limit)))
                for var in _THREAD_ENV_VARS:
                    env_vars.setdefault(var, threads)
            if env_vars:
                create_kwargs["secrets"] = [modal.Secret.from_dict(env_vars)]

            network_kwargs = _network_kwargs(config.network)
            if network_kwargs:
                _require_create_kwargs(modal, network_kwargs)
            create_kwargs.update(network_kwargs)

            if remaining_options:
                create_kwargs.update(remaining_options)
            if (
                config.memory_snapshot
                and self.capabilities.memory_snapshot
                and "_experimental_enable_snapshot" not in create_kwargs
                and _modal_create_accepts_kwarg(
                    modal, "_experimental_enable_snapshot"
                )
            ):
                create_kwargs["_experimental_enable_snapshot"] = True
            if merged_tags is not None:
                create_kwargs["tags"] = merged_tags

            if config.snapshot_id and config.memory_snapshot:
                sandbox = _restore_modal_memory_snapshot(
                    modal,
                    config.snapshot_id,
                    app=app,
                    client=client,
                    environment_name=self._environment,
                    create_kwargs=create_kwargs,
                )
            else:
                sandbox = modal.Sandbox.create(**create_kwargs)
        except SandboxError:
            raise
        except Exception as exc:
            raise _classify_modal_error(
                exc,
                op="create",
                default_msg=f"Failed to create Modal sandbox: {exc}",
            ) from exc

        return ModalSession(sandbox=sandbox)

    def _resolve_create_image(
        self,
        config: SandboxConfig,
        remaining_options: dict[str, Any],
    ) -> Any:
        """Resolve the Modal ``Image`` from *config* and *remaining_options*.

        Consumes structured image keys (``image_name``,
        ``gcp_artifact_registry``, ``image_registry_type``,
        ``image_pull_secret``) from *remaining_options* so they are not
        forwarded verbatim to ``modal.Sandbox.create``.
        """
        modal = self._modal
        image_name = remaining_options.pop("image_name", None)
        gcp_artifact_registry = remaining_options.pop(
            "gcp_artifact_registry", None
        )
        image_registry_type = remaining_options.pop("image_registry_type", None)
        raw_pull_secret = remaining_options.pop("image_pull_secret", None)
        has_raw_image = (
            "image" in remaining_options
            and remaining_options["image"] is not None
        )

        if image_name is not None and (
            not isinstance(image_name, str) or not image_name.strip()
        ):
            raise SandboxConfigurationError(
                "backend_options['image_name'] must be a non-empty string",
                backend="modal",
                op="create",
            )
        if gcp_artifact_registry is not None and (
            not isinstance(gcp_artifact_registry, str)
            or not gcp_artifact_registry.strip()
        ):
            raise SandboxConfigurationError(
                "backend_options['gcp_artifact_registry'] must be a non-empty "
                "string",
                backend="modal",
                op="create",
            )
        if image_registry_type is not None and image_registry_type not in (
            "registry",
            "gcp_artifact_registry",
        ):
            raise SandboxConfigurationError(
                f"Unknown image_registry_type {image_registry_type!r}; use "
                "'registry' or 'gcp_artifact_registry'",
                backend="modal",
                op="create",
            )

        sources: list[str] = []
        if config.image:
            sources.append("image")
        if config.dockerfile:
            sources.append("dockerfile")
        if config.snapshot_id:
            sources.append("snapshot_id")
        if image_name is not None:
            sources.append("image_name")
        if gcp_artifact_registry is not None:
            sources.append("gcp_artifact_registry")
        if has_raw_image:
            sources.append("backend_options.image")
        if len(sources) > 1:
            raise SandboxConfigurationError(
                "Mutually exclusive Modal image sources specified: "
                f"{', '.join(sources)}",
                backend="modal",
                op="create",
            )

        if image_registry_type is not None and not config.image:
            raise SandboxConfigurationError(
                "backend_options['image_registry_type'] requires image=",
                backend="modal",
                op="create",
            )

        secret_obj: Any = None
        if raw_pull_secret is not None:
            if not config.image and gcp_artifact_registry is None:
                raise SandboxConfigurationError(
                    "backend_options['image_pull_secret'] requires image= or "
                    "backend_options['gcp_artifact_registry']",
                    backend="modal",
                    op="create",
                )
            pull_secret = _coerce_pull_secret(raw_pull_secret, op="create")
            secret_obj = _build_modal_secret(
                modal,
                pull_secret,
                environment_name=self._environment,
                op="create",
            )

        if image_name is not None:
            from_name = getattr(
                getattr(modal, "Image", None), "from_name", None
            )
            if not callable(from_name):
                raise FeatureNotSupportedError(
                    "This Modal SDK does not support modal.Image.from_name; "
                    "upgrade modal",
                    backend="modal",
                    op="create",
                )
            extra = _optional_kwargs(
                from_name, environment_name=self._environment
            )
            return from_name(image_name, **extra)

        if gcp_artifact_registry is not None or (
            config.image and image_registry_type == "gcp_artifact_registry"
        ):
            img_ref = (
                gcp_artifact_registry
                if gcp_artifact_registry is not None
                else config.image
            )
            from_gcp = getattr(
                getattr(modal, "Image", None),
                "from_gcp_artifact_registry",
                None,
            )
            if not callable(from_gcp):
                raise FeatureNotSupportedError(
                    "This Modal SDK does not support "
                    "modal.Image.from_gcp_artifact_registry; upgrade modal",
                    backend="modal",
                    op="create",
                )
            if secret_obj is not None:
                return from_gcp(img_ref, secret=secret_obj)
            return from_gcp(img_ref)

        if config.image:
            if secret_obj is not None:
                return modal.Image.from_registry(
                    config.image, secret=secret_obj
                )
            return modal.Image.from_registry(config.image)

        if config.dockerfile:
            return _image_from_dockerfile(modal, config)

        if config.snapshot_id and not config.memory_snapshot:
            return modal.Image.from_id(config.snapshot_id)

        return None

    def _build_image_definition(self, spec: ImageBuildSpec, *, op: str) -> Any:
        """Assemble a ``modal.Image`` recipe from *spec* without building it."""
        modal = self._modal
        secret_obj: Any = None
        if spec.pull_secret is not None:
            secret_obj = _build_modal_secret(
                modal,
                spec.pull_secret,
                environment_name=self._environment,
                op=op,
            )

        base_kwargs: dict[str, Any] = {}
        if secret_obj is not None:
            base_kwargs["secret"] = secret_obj
        if spec.setup_dockerfile_commands:
            base_kwargs["setup_dockerfile_commands"] = list(
                spec.setup_dockerfile_commands
            )

        if spec.registry_type == "gcp_artifact_registry":
            from_gcp = getattr(
                getattr(modal, "Image", None),
                "from_gcp_artifact_registry",
                None,
            )
            if not callable(from_gcp):
                raise FeatureNotSupportedError(
                    "This Modal SDK does not support "
                    "modal.Image.from_gcp_artifact_registry; upgrade modal",
                    backend="modal",
                    op=op,
                )
            image = from_gcp(spec.base_image, **base_kwargs)
        else:
            image = modal.Image.from_registry(spec.base_image, **base_kwargs)

        if spec.env:
            image = image.env(dict(spec.env))

        for local_path, remote_path in spec.local_files:
            image = image.add_local_file(local_path, remote_path, copy=True)

        for local_dir, remote_dir, ignore_file in spec.local_dirs:
            if ignore_file is not None:
                matcher_cls = getattr(modal, "FilePatternMatcher", None)
                from_file = getattr(matcher_cls, "from_file", None)
                if not callable(from_file):
                    raise FeatureNotSupportedError(
                        "This Modal SDK does not support "
                        "modal.FilePatternMatcher.from_file; upgrade modal",
                        backend="modal",
                        op=op,
                    )
                ignore = from_file(ignore_file)
                image = image.add_local_dir(
                    local_dir, remote_dir, copy=True, ignore=ignore
                )
            else:
                image = image.add_local_dir(local_dir, remote_dir, copy=True)

        if spec.run_commands:
            image = image.run_commands(*spec.run_commands)

        return image

    def _build_image_object(
        self,
        spec: ImageBuildSpec,
        *,
        app_name: str | None = None,
        enable_output: bool = False,
        op: str,
    ) -> Any:
        modal = self._modal
        client = self._ensure_client(op)
        effective_app_name = app_name or spec.app_name or DEFAULT_APP_NAME
        effective_output = enable_output or spec.enable_output
        image = self._build_image_definition(spec, op=op)
        lookup_extra = _optional_kwargs(
            modal.App.lookup,
            client=client,
            environment_name=self._environment,
        )
        app = modal.App.lookup(
            effective_app_name, create_if_missing=True, **lookup_extra
        )
        enable_ctx_fn = getattr(modal, "enable_output", None)
        ctx = (
            enable_ctx_fn()
            if effective_output and callable(enable_ctx_fn)
            else contextlib.nullcontext()
        )
        with ctx:
            return image.build(app)

    def build_image(self, spec: ImageBuildSpec) -> ImageInfo:
        """Build a Modal image from *spec* and return its :class:`ImageInfo`."""
        if not isinstance(spec, ImageBuildSpec):
            raise SandboxConfigurationError(
                "build_image requires an ImageBuildSpec",
                backend="modal",
                op="build_image",
            )
        try:
            built = self._build_image_object(spec, op="build_image")
            image_id = getattr(built, "object_id", None)
            if not image_id:
                raise SandboxExecutionError(
                    "Modal image.build() returned an image without an object_id",
                    backend="modal",
                    op="build_image",
                )
            return ImageInfo(image_id=str(image_id), backend="modal")
        except SandboxError:
            raise
        except Exception as exc:
            raise _classify_modal_error(
                exc,
                op="build_image",
                default_msg=f"Failed to build Modal image: {exc}",
            ) from exc

    def publish_image(
        self,
        spec_or_image_id: ImageBuildSpec | str,
        name: str,
        *,
        app_name: str | None = None,
        enable_output: bool = False,
    ) -> ImageInfo:
        """Build (if given a spec) and publish a Modal image under *name*."""
        if not isinstance(name, str) or not name.strip():
            raise SandboxConfigurationError(
                "publish_image requires a non-empty image name",
                backend="modal",
                op="publish_image",
            )
        if app_name is not None and (
            not isinstance(app_name, str) or not app_name.strip()
        ):
            raise SandboxConfigurationError(
                "publish_image app_name must be a non-empty string",
                backend="modal",
                op="publish_image",
            )
        try:
            client = self._ensure_client("publish_image")
            if isinstance(spec_or_image_id, ImageBuildSpec):
                img = self._build_image_object(
                    spec_or_image_id,
                    app_name=app_name,
                    enable_output=enable_output,
                    op="publish_image",
                )
                fallback_id: str | None = None
            elif isinstance(spec_or_image_id, str) and spec_or_image_id.strip():
                from_id = self._modal.Image.from_id
                img = from_id(
                    spec_or_image_id,
                    **_optional_kwargs(from_id, client=client),
                )
                fallback_id = spec_or_image_id
            else:
                raise SandboxConfigurationError(
                    "publish_image requires an ImageBuildSpec or non-empty "
                    "image_id string",
                    backend="modal",
                    op="publish_image",
                )

            publish_fn = getattr(img, "publish", None)
            if not callable(publish_fn):
                raise FeatureNotSupportedError(
                    "This Modal SDK does not support Image.publish(); "
                    "upgrade modal",
                    backend="modal",
                    op="publish_image",
                )
            publish_extra = _optional_kwargs(
                publish_fn,
                client=client,
                environment_name=self._environment,
            )
            publish_fn(name, **publish_extra)
            image_id = getattr(img, "object_id", None) or fallback_id
            if not image_id:
                raise SandboxExecutionError(
                    "Modal image.publish() did not expose an image_id",
                    backend="modal",
                    op="publish_image",
                )
            return ImageInfo(image_id=str(image_id), backend="modal", name=name)
        except SandboxError:
            raise
        except Exception as exc:
            raise _classify_modal_error(
                exc,
                op="publish_image",
                default_msg=f"Failed to publish Modal image '{name}': {exc}",
            ) from exc

    def list_images(self, *, prefix: str | None = None) -> list[ImageInfo]:
        """List published Modal images, optionally filtered by *prefix*."""
        if prefix is not None and not isinstance(prefix, str):
            raise SandboxConfigurationError(
                "list_images prefix must be a string or None",
                backend="modal",
                op="list_images",
            )
        list_api = getattr(getattr(self._modal, "Image", None), "list", None)
        if callable(list_api):
            try:
                client = self._ensure_client("list_images")
                extra = _optional_kwargs(
                    list_api,
                    prefix=prefix,
                    client=client,
                    environment_name=self._environment,
                )
                raw_items = list(list_api(**extra))
                results = [_image_info_from_record(item) for item in raw_items]
                if prefix:
                    results = [
                        item
                        for item in results
                        if item.name and item.name.startswith(prefix)
                    ]
                return results
            except SandboxError:
                raise
            except Exception as exc:
                raise _classify_modal_error(
                    exc,
                    op="list_images",
                    default_msg=f"Failed to list Modal images: {exc}",
                ) from exc

        cmd = ["modal", "image", "names", "list", "--json"]
        if prefix:
            cmd.extend(["--prefix", prefix])
        env = dict(os.environ)
        if self._token_id is not None:
            env["MODAL_TOKEN_ID"] = self._token_id
        if self._token_secret is not None:
            env["MODAL_TOKEN_SECRET"] = self._token_secret
        if self._environment is not None:
            env["MODAL_ENVIRONMENT"] = self._environment
        if self._server_url is not None:
            env["MODAL_SERVER_URL"] = self._server_url
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=30.0,
                env=env,
                check=False,
            )
        except FileNotFoundError as exc:
            raise SandboxExecutionError(
                "Modal CLI ('modal') was not found on PATH",
                backend="modal",
                op="list_images",
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise SandboxTimeoutError(
                "Modal image list CLI timed out after 30s",
                backend="modal",
                op="list_images",
            ) from exc
        except Exception as exc:
            raise _classify_modal_error(
                exc,
                op="list_images",
                default_msg=f"Failed to run Modal image list CLI: {exc}",
            ) from exc

        if proc.returncode != 0:
            err_text = (proc.stderr or proc.stdout or "").strip()
            msg = (
                f"Modal image list CLI failed (exit {proc.returncode}): "
                f"{err_text}"
                if err_text
                else f"Modal image list CLI failed (exit {proc.returncode})"
            )
            raise _classify_modal_error(
                RuntimeError(err_text or msg),
                op="list_images",
                default_msg=msg,
            )

        raw_stdout = (proc.stdout or "").strip()
        if not raw_stdout:
            return []
        try:
            payload = json.loads(raw_stdout)
        except ValueError as exc:
            raise SandboxExecutionError(
                f"Failed to parse Modal image list JSON: {exc}",
                backend="modal",
                op="list_images",
            ) from exc
        if isinstance(payload, dict):
            payload = payload.get("images") or payload.get("items") or []
        if not isinstance(payload, list):
            raise SandboxExecutionError(
                "Unexpected JSON shape from Modal image list CLI",
                backend="modal",
                op="list_images",
            )
        return [_image_info_from_record(item) for item in payload]

    def control(self) -> ModalControl:
        """Return a synchronous leak-free bounded control client for Modal."""
        return ModalControl(self)

    def async_control(self) -> AsyncModalControl:
        """Return an asynchronous leak-free bounded control client for Modal."""
        return AsyncModalControl(self)

    def submit_job(self, spec: JobSpec) -> str:
        """Start a detached command inside a Modal sandbox."""
        return _jobs.sandbox_submit_job(self, spec, backend="modal")

    def job_status(self, job_id: str) -> JobStatus:
        """Probe the state of a detached job running in a Modal sandbox."""
        return _jobs.sandbox_job_status(self.control(), job_id, backend="modal")

    def job_logs(self, job_id: str, tail: int | None = None) -> str:
        """Read combined stdout/stderr for a detached Modal job."""
        return _jobs.sandbox_job_logs(
            self.control(), job_id, tail, backend="modal"
        )

    def cancel_job(self, job_id: str) -> JobStatus:
        """Terminate a detached Modal job's sandbox (idempotent)."""
        return _jobs.sandbox_cancel_job(self.control(), job_id, backend="modal")

    def job_read_file(self, job_id: str, path: str) -> bytes:
        """Read a file from a detached Modal job's sandbox."""
        return _jobs.sandbox_job_read_file(
            self.control(), job_id, path, backend="modal"
        )

    def list_jobs(
        self, labels: Mapping[str, str] | None = None
    ) -> list[SandboxListing]:
        """List Modal sandboxes carrying the detached-job marker tag."""
        return _jobs.sandbox_list_jobs(self, labels=labels, backend="modal")

    def list_sandboxes(self, labels: dict[str, str]) -> list[SandboxListing]:
        """Every running sandbox whose tags include all of *labels*.

        Modal filters on tags server-side and lists running sandboxes only;
        its listing carries no creation time, so ``created_at`` is ``None``.
        Filter values are normalized with the same rules used on creation so
        callers can query with original raw values.  Where the SDK can read a
        sandbox's tags back (``get_tags``), one whose own tags do not match is
        dropped rather than trusted; an older SDK's server-side match is
        reported with ``labels_complete=False``.  Because Modal caps tags at 10
        per sandbox with no separate annotation map, ``SandboxListing.labels``
        carries the normalized tag values stored by Modal.  Any failure raises
        instead of returning part of the list.
        """
        normalized = _normalize_labels(labels)
        client = self._ensure_client("list")
        try:
            list_extra = _optional_kwargs(
                self._modal.Sandbox.list,
                client=client,
                environment_name=self._environment,
            )
            found = list(
                self._modal.Sandbox.list(tags=dict(normalized), **list_extra)
            )
            listings: list[SandboxListing] = []
            for sandbox in found:
                sandbox_id = getattr(sandbox, "object_id", None)
                if not sandbox_id:
                    raise SandboxExecutionError(
                        "Modal listed a sandbox without an id.",
                        backend="modal",
                        op="list",
                    )
                get_tags = getattr(sandbox, "get_tags", None)
                # An SDK without get_tags() (older than tag read-back) leaves only the
                # server-side filter, which matched every requested tag; the listing says
                # its labels are that filter, not the sandbox's whole tag set.
                complete = callable(get_tags)
                tags = get_tags() if complete else normalized
                own = {
                    str(key): str(value) for key, value in (tags or {}).items()
                }
                if any(
                    own.get(key) != value for key, value in normalized.items()
                ):
                    continue
                listings.append(
                    SandboxListing(
                        provider_resource_id=str(sandbox_id),
                        labels=own,
                        state="running",
                        created_at=None,
                        session_state=SandboxSessionState(
                            backend="modal",
                            data={"sandbox_id": str(sandbox_id)},
                        ),
                        labels_complete=complete,
                    )
                )
        except SandboxExecutionError:
            raise
        except Exception as exc:
            raise _classify_modal_error(
                exc, op="list", default_msg=f"Modal list failed: {exc}"
            ) from exc
        return listings

    def stop_app(
        self,
        app_name: str,
        *,
        timeout_secs: float = DEFAULT_APP_TIMEOUT_SECS,
        allow_default_app: bool = False,
    ) -> AppStopResult:
        """Stop the app named exactly *app_name*, ending all its sandboxes.

        The app is looked up by name without creating it, so an app that
        does not exist (or is already stopped) is reported as
        ``reason="not_found"``.  There is no prefix match and no listing: one
        call stops at most one app.  The shared default app is refused unless
        *allow_default_app* is set, and an app id is refused because only a
        name can be checked against it.

        Uses ``App.stop()`` (modal>=1.6.3), else
        ``modal.experimental.stop_app`` (modal>=1.2.5); an older SDK raises
        ``FeatureNotSupportedError``.  The whole call is abandoned after
        *timeout_secs* with ``SandboxTimeoutError``; the stop may still land.
        """
        name = _checked_app_name(app_name, allow_default_app)
        timeout = _checked_timeout(timeout_secs, "stop_app")
        modal = self._modal
        lookup = getattr(getattr(modal, "App", None), "lookup", None)
        legacy_stop = _experimental_stop_app(modal)
        if not callable(lookup) or not (
            callable(getattr(modal.App, "stop", None)) or callable(legacy_stop)
        ):
            raise FeatureNotSupportedError(
                "Stopping a Modal app needs modal>=1.2.5 "
                "(App.stop or modal.experimental.stop_app); upgrade modal",
                backend="modal",
                op="stop_app",
            )
        client = self._ensure_client("stop_app")
        return _call_bounded(
            lambda: _stop_app_by_name(
                modal,
                name,
                legacy_stop,
                client=client,
                environment_name=self._environment,
            ),
            timeout_secs=timeout,
            op="stop_app",
            outcome=ErrorOutcome.UNKNOWN,
        )

    def list_apps(
        self, *, timeout_secs: float = DEFAULT_APP_TIMEOUT_SECS
    ) -> list[AppListing]:
        """Every app in the configured Modal environment that is not stopped.

        Uses ``Environment.from_context().apps.list()`` and ``App.info()``
        (modal>=1.6.0; one extra call per app before 1.6.3); an older SDK
        raises ``FeatureNotSupportedError``.  The list covers every app the
        credentials can see.  Any failure raises instead of returning part
        of the list.
        """
        timeout = _checked_timeout(timeout_secs, "list_apps")
        modal = self._modal
        environment = getattr(modal, "Environment", None)
        if not (
            callable(getattr(environment, "from_context", None))
            and hasattr(environment, "apps")
            and callable(getattr(getattr(modal, "App", None), "info", None))
        ):
            raise FeatureNotSupportedError(
                "Listing Modal apps needs modal>=1.6.0 "
                "(Environment.apps.list and App.info); upgrade modal",
                backend="modal",
                op="list_apps",
            )
        client = self._ensure_client("list_apps")
        return _call_bounded(
            lambda: _list_apps(
                modal, client=client, environment_name=self._environment
            ),
            timeout_secs=timeout,
            op="list_apps",
            outcome=ErrorOutcome.FAILED,
        )

    def resume(self, data: dict) -> ModalSession:
        client = self._ensure_client("resume")
        try:
            from_id_extra = _optional_kwargs(
                self._modal.Sandbox.from_id, client=client
            )
            sandbox = self._modal.Sandbox.from_id(
                data["sandbox_id"], **from_id_extra
            )
        except Exception as exc:
            raise _classify_modal_error(
                exc,
                op="resume",
                default_msg=(
                    f"Cannot resume Modal sandbox '{data.get('sandbox_id')}': {exc}"
                ),
            ) from exc
        return ModalSession(sandbox=sandbox)


def _checked_app_name(app_name: object, allow_default_app: bool) -> str:
    """Return *app_name* if it names exactly one app this call may stop."""
    if (
        not isinstance(app_name, str)
        or not app_name
        or app_name.strip() != app_name
    ):
        raise SandboxConfigurationError(
            "stop_app needs the app's exact, non-empty name",
            backend="modal",
            op="stop_app",
        )
    if _APP_ID_RE.fullmatch(app_name):
        raise SandboxConfigurationError(
            "stop_app takes an app name, not an app id",
            backend="modal",
            op="stop_app",
        )
    if app_name == DEFAULT_APP_NAME and not allow_default_app:
        raise SandboxConfigurationError(
            f"'{DEFAULT_APP_NAME}' is the default app shared by every sandbox "
            "created without app_name; pass allow_default_app=True to stop "
            "them all",
            backend="modal",
            op="stop_app",
        )
    return app_name


def _checked_timeout(timeout_secs: object, op: str) -> float:
    if (
        isinstance(timeout_secs, bool)
        or not isinstance(timeout_secs, (int, float))
        or not math.isfinite(timeout_secs)
        or timeout_secs <= 0
    ):
        raise SandboxConfigurationError(
            "timeout_secs must be a finite number greater than 0",
            backend="modal",
            op=op,
        )
    return float(timeout_secs)


def _experimental_stop_app(modal: object) -> Callable[[str], object] | None:
    """``modal.experimental.stop_app``, the stop call before ``App.stop``."""
    experimental = getattr(modal, "experimental", None)
    if experimental is None and isinstance(modal, types.ModuleType):
        # Older SDKs do not import the submodule with the package.
        try:
            experimental = importlib.import_module(
                f"{modal.__name__}.experimental"
            )
        except Exception:
            return None
    return getattr(experimental, "stop_app", None)


def _not_found_errors(modal: object) -> tuple[type[BaseException], ...]:
    error = getattr(getattr(modal, "exception", None), "NotFoundError", None)
    if isinstance(error, type) and issubclass(error, BaseException):
        return (error,)
    return ()


def _optional_kwargs(func: Any, **candidates: Any) -> dict[str, Any]:
    """Return non-None candidate kwargs accepted by *func*'s signature."""
    present = {k: v for k, v in candidates.items() if v is not None}
    if not present:
        return {}
    try:
        params = inspect.signature(func).parameters
    except (TypeError, ValueError):
        return present
    if any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
        return present
    return {k: v for k, v in present.items() if k in params}


def _stop_app_by_name(
    modal: Any,
    app_name: str,
    legacy_stop: Callable[..., object] | None,
    *,
    client: Any = None,
    environment_name: str | None = None,
) -> AppStopResult:
    """Look *app_name* up without creating it, then stop that one app."""
    not_found = _not_found_errors(modal)
    absent = AppStopResult(app_name=app_name, stopped=False, reason="not_found")
    try:
        lookup_extra = _optional_kwargs(
            modal.App.lookup, client=client, environment_name=environment_name
        )
        app = modal.App.lookup(
            app_name, create_if_missing=False, **lookup_extra
        )
    except not_found:
        return absent
    except Exception as exc:
        raise SandboxExecutionError(
            f"Modal app lookup failed: {exc}", backend="modal", op="stop_app"
        ) from exc
    stop = getattr(app, "stop", None)
    try:
        if callable(stop):
            stop()
        elif legacy_stop is not None:
            legacy_extra = _optional_kwargs(
                legacy_stop, client=client, environment_name=environment_name
            )
            legacy_stop(app_name, **legacy_extra)
        else:
            raise FeatureNotSupportedError(
                "This Modal SDK cannot stop an app; upgrade modal",
                backend="modal",
                op="stop_app",
            )
    except FeatureNotSupportedError:
        raise
    except not_found:
        # Stopped by someone else between the lookup and the stop.
        return absent
    except Exception as exc:
        # The request may have reached Modal before it failed.
        raise SandboxExecutionError(
            f"Modal app stop failed: {exc}",
            backend="modal",
            op="stop_app",
            outcome=ErrorOutcome.UNKNOWN,
        ) from exc
    app_id = getattr(app, "app_id", None)
    return AppStopResult(
        app_name=app_name,
        stopped=True,
        app_id=str(app_id) if app_id else None,
    )


def _list_apps(
    modal: Any,
    *,
    client: Any = None,
    environment_name: str | None = None,
) -> list[AppListing]:
    try:
        listings: list[AppListing] = []
        from_name = getattr(modal.Environment, "from_name", None)
        if environment_name is not None and callable(from_name):
            env = from_name(
                environment_name,
                **_optional_kwargs(from_name, client=client),
            )
        else:
            from_context = modal.Environment.from_context
            env = from_context(
                **_optional_kwargs(
                    from_context,
                    client=client,
                    environment_name=environment_name,
                )
            )
        for app in env.apps.list():
            app_id = getattr(app, "app_id", None)
            if not app_id:
                raise SandboxExecutionError(
                    "Modal listed an app without an id.",
                    backend="modal",
                    op="list_apps",
                )
            lifecycle = app.info().lifecycle
            state = getattr(lifecycle, "state", None)
            state = getattr(state, "value", state)
            # The SDK's listing normally leaves stopped apps out already.
            if isinstance(state, str) and state.lower() == "stopped":
                continue
            name = getattr(app, "name", None) or getattr(
                app, "description", None
            )
            listings.append(
                AppListing(
                    name=str(name) if name else None,
                    app_id=str(app_id),
                    state=str(state) if state else None,
                    created_at=_known_time(
                        getattr(lifecycle, "created_at", None)
                    ),
                )
            )
    except SandboxExecutionError:
        raise
    except Exception as exc:
        raise SandboxExecutionError(
            f"Modal app list failed: {exc}", backend="modal", op="list_apps"
        ) from exc
    return listings


def _known_time(value: object) -> datetime | None:
    """Return a timezone-aware time after the epoch, else ``None``.

    A creation time the server left unset arrives as the epoch itself; that
    is an unknown age, not a very old app.
    """
    if not isinstance(value, datetime) or value.tzinfo is None:
        return None
    return value if value.timestamp() > 0 else None


def _call_bounded(
    call: Callable[[], T],
    *,
    timeout_secs: float,
    op: str,
    outcome: ErrorOutcome,
) -> T:
    """Run *call* in a daemon thread and give up after *timeout_secs*.

    The SDK's own calls take no deadline, so the bound is enforced here.  A
    thread still running past it is abandoned; it can only finish *call*.
    """
    result: dict[str, Any] = {}

    def target() -> None:
        try:
            result["value"] = call()
        except BaseException as exc:
            result["error"] = exc

    worker = threading.Thread(target=target, name=f"modal-{op}", daemon=True)
    worker.start()
    worker.join(timeout_secs)
    if worker.is_alive():
        raise SandboxTimeoutError(
            f"Modal {op} did not finish within {timeout_secs:g}s",
            backend="modal",
            op=op,
            outcome=outcome,
        )
    error = result.get("error")
    if isinstance(error, Exception):
        raise error
    if error is not None:
        raise SandboxExecutionError(
            f"Modal {op} was interrupted: {type(error).__name__}",
            backend="modal",
            op=op,
            outcome=outcome,
        )
    return result["value"]


def _image_from_dockerfile(modal: object, config: SandboxConfig) -> object:
    """Build ``Image.from_dockerfile`` with the build context.

    ``context_dir`` arrived in modal 0.74; older SDKs only take a
    ``context_mount``, so fail clearly instead of with a TypeError.
    """
    from_dockerfile = modal.Image.from_dockerfile  # type: ignore[attr-defined]
    try:
        params = inspect.signature(from_dockerfile).parameters
    except (TypeError, ValueError):
        params = None
    if params is not None and not (
        "context_dir" in params
        or any(p.kind is p.VAR_KEYWORD for p in params.values())
    ):
        raise FeatureNotSupportedError(
            "Building from a Dockerfile on Modal needs modal>=0.74 "
            "(Image.from_dockerfile(context_dir=...)); upgrade modal",
            backend="modal",
            op="create",
        )
    return from_dockerfile(config.dockerfile, context_dir=config.context_dir)


def _require_create_kwargs(
    modal: object, kwargs: dict, *, reason: str = "enforce this network policy"
) -> None:
    """Refuse options this Modal SDK's ``Sandbox.create`` cannot accept.

    Newer arguments (such as outbound allowlists, ``idle_timeout``, and
    ``name``) are absent on older releases above the ``modal>=0.60`` floor; an
    older SDK would reject them with ``TypeError``, so fail as unsupported
    instead.
    """
    try:
        params = inspect.signature(
            modal.Sandbox.create  # type: ignore[attr-defined]
        ).parameters
    except (TypeError, ValueError):
        return
    if any(p.kind is p.VAR_KEYWORD for p in params.values()):
        return
    missing = sorted(k for k in kwargs if k not in params)
    if missing:
        raise FeatureNotSupportedError(
            "This Modal SDK's Sandbox.create does not accept "
            f"{', '.join(missing)}, so it cannot {reason}; upgrade modal",
            backend="modal",
            op="create",
        )


def _require_resource_tuple_support(
    modal: object, *, cpu_tuple: bool, memory_tuple: bool
) -> None:
    """Refuse ``(request, limit)`` tuples when the Modal SDK's signature rejects them."""
    try:
        params = inspect.signature(
            modal.Sandbox.create  # type: ignore[attr-defined]
        ).parameters
    except (TypeError, ValueError):
        return
    for enabled, param_name, option_name in (
        (cpu_tuple, "cpu", "cpu_limit"),
        (memory_tuple, "memory", "memory_limit_mb"),
    ):
        if not enabled:
            continue
        param = params.get(param_name)
        if param is None or param.annotation is inspect.Parameter.empty:
            continue
        ann_text = str(param.annotation).lower()
        if "tuple" not in ann_text and "any" not in ann_text:
            raise FeatureNotSupportedError(
                "This Modal SDK's Sandbox.create does not support "
                f"{option_name} ({param_name} tuple); upgrade modal",
                backend="modal",
                op="create",
            )


def _network_kwargs(policy: NetworkPolicy | None) -> dict:
    """Map a policy onto ``Sandbox.create`` keyword arguments."""
    if policy is None or policy.mode == "public":
        return {}
    if policy.mode == "none":
        return {"block_network": True}
    kwargs: dict = {}
    if policy.cidrs:
        kwargs["outbound_cidr_allowlist"] = list(policy.cidrs)
    if policy.domains:
        kwargs["outbound_domain_allowlist"] = list(policy.domains)
    return kwargs


class ModalSession:
    """One live Modal sandbox."""

    def __init__(
        self, *, sandbox: object, owned_client: object | None = None
    ) -> None:
        self._sandbox: object = sandbox
        # Only hosted reconnect's explicit factory client is owned. Native SDK
        # sessions (including implicit/shared clients) retain legacy behavior.
        self._owned_client = owned_client
        # Custody can be consumed, but a hosted handle must never fall back to
        # legacy exception-swallowing semantics after transport disposal.
        self._hosted_strict = owned_client is not None
        self._owned_client_lock = threading.Lock()
        # One immutable local cache-publication claim for this hosted wrapper.
        # Never clear it on transfer/disposal: aliases must not be republished.
        self._attachment_custody: object | None = None

    @property
    def provider_resource_id(self) -> str | None:
        """Return the Modal sandbox object ID while it is attached."""
        value = getattr(self._sandbox, "object_id", None)
        return str(value) if value is not None else None

    @property
    def native(self) -> Any:
        """Return the ``modal.Sandbox`` object.

        Not portable: see ``Sandbox.native``.
        """
        return self._sandbox

    def execute_code(
        self, code: str, language: str = "python"
    ) -> SandboxResult:
        try:
            process = self._sandbox.exec(language, "-c", code)
            stdout = process.stdout.read()
            stderr = process.stderr.read()
            process.wait()
            return SandboxResult(
                stdout=stdout,
                stderr=stderr,
                exit_code=process.returncode or 0,
            )
        except Exception as exc:
            raise _classify_modal_error(
                exc,
                op="execute_code",
                default_msg=f"Modal code execution failed: {exc}",
            ) from exc

    def execute_command(
        self, command: str, args: list[str] | None = None
    ) -> SandboxResult:
        try:
            cmd_parts = (
                ["bash", "-c", command] if not args else [command] + args
            )
            process = self._sandbox.exec(*cmd_parts)
            stdout = process.stdout.read()
            stderr = process.stderr.read()
            process.wait()
            return SandboxResult(
                stdout=stdout,
                stderr=stderr,
                exit_code=process.returncode or 0,
            )
        except Exception as exc:
            raise _classify_modal_error(
                exc,
                op="execute_command",
                default_msg=f"Modal command execution failed: {exc}",
            ) from exc

    def list_files(self, path: str = "/") -> list[FileInfo]:
        try:
            entries = _modal_list_files_fn(self._sandbox)(path)
            return [
                FileInfo(
                    path=f"{path.rstrip('/')}/{e}"
                    if isinstance(e, str)
                    else getattr(e, "path", str(e)),
                    is_dir=getattr(e, "is_dir", False)
                    if not isinstance(e, str)
                    else False,
                )
                for e in entries
            ]
        except Exception as exc:
            raise _classify_modal_error(
                exc,
                op="list_files",
                default_msg=f"Modal list_files failed: {exc}",
            ) from exc

    def read_file(self, path: str) -> bytes:
        try:
            with self._sandbox.open(path, "rb") as f:
                return f.read()
        except Exception as exc:
            raise _classify_modal_error(
                exc,
                op="read_file",
                default_msg=f"Modal read_file failed: {exc}",
            ) from exc

    def write_file(self, path: str, content: bytes | str) -> None:
        try:
            data = content if isinstance(content, bytes) else content.encode()
            with self._sandbox.open(path, "wb") as f:
                f.write(data)
        except Exception as exc:
            raise _classify_modal_error(
                exc,
                op="write_file",
                default_msg=f"Modal write_file failed: {exc}",
            ) from exc

    def upload_file(self, local_path: str, remote_path: str) -> None:
        try:
            data = pathlib.Path(local_path).read_bytes()
        except (OSError, ValueError) as exc:
            raise SandboxExecutionError(
                f"Modal upload_file failed reading local path: {exc}",
                backend="modal",
                op="upload_file",
            ) from exc
        try:
            with self._sandbox.open(remote_path, "wb") as f:
                f.write(data)
        except Exception as exc:
            raise _classify_modal_error(
                exc,
                op="upload_file",
                default_msg=f"Modal upload_file failed: {exc}",
            ) from exc

    def download_file(self, remote_path: str, local_path: str) -> None:
        try:
            with self._sandbox.open(remote_path, "rb") as f:
                data = f.read()
        except Exception as exc:
            raise _classify_modal_error(
                exc,
                op="download_file",
                default_msg=f"Modal download_file failed: {exc}",
            ) from exc
        try:
            pathlib.Path(local_path).write_bytes(data)
        except (OSError, ValueError) as exc:
            raise SandboxExecutionError(
                f"Modal download_file failed writing local path: {exc}",
                backend="modal",
                op="download_file",
            ) from exc

    def expose_port(self, port: int) -> ExposedPort:
        """Return the tunnel URL for a port opened at creation."""
        try:
            tunnels = self._sandbox.tunnels()
        except Exception as exc:
            raise _classify_modal_error(
                exc,
                op="expose_port",
                default_msg=f"Modal tunnel lookup failed: {exc}",
            ) from exc
        url = _tunnel_url(tunnels, port)
        if url is None:
            raise SandboxConfigurationError(
                f"Modal opens ports only at creation; pass "
                f"backend_options={{'encrypted_ports': [{port}]}}",
                backend="modal",
                op="expose_port",
            )
        return ExposedPort(port=port, url=url)

    def set_network(self, policy: NetworkPolicy) -> None:
        """Replace the outbound policy via Modal's experimental API."""
        setter = getattr(
            self._sandbox, "_experimental_set_outbound_network_policy", None
        )
        if setter is None:
            raise FeatureNotSupportedError(
                "This Modal SDK cannot change the network policy of a "
                "running sandbox",
                backend="modal",
                op="set_network",
            )
        if policy.mode == "none":
            raise FeatureNotSupportedError(
                "Modal blocks all egress only at creation; pass "
                "network=NetworkPolicy(mode='none') to the constructor",
                backend="modal",
                op="set_network",
            )
        kwargs: dict = {}
        if policy.mode == "allowlist":
            kwargs = {
                "outbound_cidr_allowlist": list(policy.cidrs) or None,
                "outbound_domain_allowlist": list(policy.domains) or None,
            }
        try:
            setter(**kwargs)
        except Exception as exc:
            raise _classify_modal_error(
                exc,
                op="set_network",
                default_msg=f"Modal set_network failed: {exc}",
            ) from exc

    def snapshot(self, kind: str | None = None) -> SnapshotInfo:
        if kind not in (None, "filesystem", "memory"):
            raise SandboxConfigurationError(
                f"kind must be 'filesystem' or 'memory', got {kind!r}",
                backend="modal",
                op="snapshot",
            )
        if kind == "memory":
            method = _modal_memory_snapshot_method(self._sandbox)
            if method is None:
                raise FeatureNotSupportedError(
                    "Modal memory snapshots require a Modal SDK supporting "
                    "Sandbox.snapshot_memory, Sandbox.experimental_snapshot, "
                    "or Sandbox._experimental_snapshot",
                    backend="modal",
                    op="snapshot",
                )
            try:
                snap = method()
                return SnapshotInfo(
                    snapshot_id=getattr(snap, "object_id", str(snap)),
                    backend="modal",
                    kind="memory",
                )
            except SandboxError:
                raise
            except Exception as exc:
                raise _classify_modal_error(
                    exc,
                    op="snapshot",
                    default_msg=f"Modal memory snapshot failed: {exc}",
                ) from exc
        try:
            image = self._sandbox.snapshot_filesystem()
            return SnapshotInfo(
                snapshot_id=getattr(image, "object_id", str(image)),
                backend="modal",
                kind="filesystem",
            )
        except Exception as exc:
            raise _classify_modal_error(
                exc,
                op="snapshot",
                default_msg=f"Modal snapshot failed: {exc}",
            ) from exc

    def session_state(self) -> dict:
        return {"sandbox_id": self._sandbox.object_id}

    def _claim_attachment_custody(self, custody: object) -> bool:
        """Claim one cache publication, not provider ownership/delete rights."""
        with self._owned_client_lock:
            if not self._hosted_strict:
                return True
            if self._owned_client is None:
                return False
            if self._attachment_custody is None:
                self._attachment_custody = custody
            return self._attachment_custody is custody

    def _release_owned_client(
        self, *, custody: object | None = None, unclaimed_only: bool = False
    ) -> None:
        """Release local custody only; never delete a provider resource.

        Rejected reconnects may dispose only unclaimed clients. Published cache
        custody must match its immutable claim, even after cache displacement.
        Direct session/service owners retain the existing no-argument disposal.
        """
        with self._owned_client_lock:
            if custody is not None and self._attachment_custody is not custody:
                return
            if unclaimed_only and self._attachment_custody is not None:
                return
            client, self._owned_client = self._owned_client, None
        if client is not None:
            try:
                client.__exit__(None, None, None)
            except Exception:
                # Transport cleanup cannot change a confirmed provider outcome
                # or expose credentials. Consume ownership even if exit fails.
                pass

    def destroy(self) -> None:
        if self._hosted_strict:
            if self._sandbox is None:
                # A prior confirmed termination stays idempotent after disposal.
                return
            if self._owned_client is not None:
                try:
                    self._sandbox.terminate()
                except Exception:
                    # Keep owned transport for an explicit retry until disposed.
                    # Raise outside the handler so SDK text is not chained.
                    pass
                else:
                    self._sandbox = None
                    self._release_owned_client()
                    return
            # A released hosted client is not a native/shared session. Refuse
            # without an RPC, rather than silently claiming cloud termination.
            raise SandboxError(
                "Modal sandbox termination could not be confirmed.",
                backend="modal",
                op="destroy",
                outcome=ErrorOutcome.UNKNOWN,
            )
        # Preserve native/default SDK cleanup semantics for unowned clients.
        try:
            if self._sandbox:
                self._sandbox.terminate()
        except Exception:
            pass
        self._sandbox = None


def _tunnel_url(tunnels: object, port: int) -> str | None:
    """Find *port*'s URL in a ``Sandbox.tunnels()`` result.

    modal>=0.64.153 returns ``{port: Tunnel}``; earlier releases return a
    list of ``TunnelData`` protos, whose URL we build the way ``Tunnel.url``
    does.
    """
    if isinstance(tunnels, dict):
        tunnel = tunnels.get(port)
        return None if tunnel is None else tunnel.url
    for data in tunnels:  # type: ignore[attr-defined]
        if data.container_port == port:
            url = f"https://{data.host}"
            return url if data.port == 443 else f"{url}:{data.port}"
    return None


# -- Image helpers ------------------------------------------------------------

_PULL_SECRET_KEYS = frozenset({"name", "required_keys", "values"})


def _coerce_pull_secret(raw: Any, *, op: str) -> ImagePullSecret:
    """Convert an ``ImagePullSecret`` or mapping into ``ImagePullSecret``."""
    if isinstance(raw, ImagePullSecret):
        return raw
    if isinstance(raw, Mapping):
        unknown = sorted(k for k in raw if k not in _PULL_SECRET_KEYS)
        if unknown:
            raise SandboxConfigurationError(
                f"Unknown image_pull_secret keys: {', '.join(unknown)}",
                backend="modal",
                op=op,
            )
        return ImagePullSecret(
            name=raw.get("name"),
            required_keys=raw.get("required_keys", ()),
            values=raw.get("values"),
        )
    raise SandboxConfigurationError(
        "image_pull_secret must be an ImagePullSecret or mapping",
        backend="modal",
        op=op,
    )


def _build_modal_secret(
    modal: Any,
    secret: ImagePullSecret,
    *,
    environment_name: str | None = None,
    op: str,
) -> Any:
    """Build a ``modal.Secret`` from an :class:`ImagePullSecret`."""
    secret_cls = getattr(modal, "Secret", None)
    if secret.name is not None:
        from_name = getattr(secret_cls, "from_name", None)
        if not callable(from_name):
            raise FeatureNotSupportedError(
                "This Modal SDK does not support modal.Secret.from_name",
                backend="modal",
                op=op,
            )
        kwargs: dict[str, Any] = _optional_kwargs(
            from_name, environment_name=environment_name
        )
        if secret.required_keys:
            kwargs["required_keys"] = list(secret.required_keys)
        return from_name(secret.name, **kwargs)
    from_dict = getattr(secret_cls, "from_dict", None)
    if not callable(from_dict):
        raise FeatureNotSupportedError(
            "This Modal SDK does not support modal.Secret.from_dict",
            backend="modal",
            op=op,
        )
    assert secret.values is not None
    return from_dict(dict(secret.values))


def _parse_iso_datetime(value: Any) -> datetime | None:
    """Parse an ISO-8601 timestamp string or datetime into a datetime."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def _image_info_from_record(item: Any) -> ImageInfo:
    """Normalize a Modal image CLI JSON dict or SDK object into ``ImageInfo``."""
    if isinstance(item, Mapping):
        image_id = (
            item.get("image_id")
            or item.get("id")
            or item.get("object_id")
            or ""
        )
        name = item.get("name") or item.get("tag")
        created_at = _parse_iso_datetime(item.get("created_at"))
        updated_at = _parse_iso_datetime(item.get("updated_at"))
        details = {
            str(k): v
            for k, v in item.items()
            if k
            not in {
                "image_id",
                "id",
                "object_id",
                "name",
                "tag",
                "created_at",
                "updated_at",
            }
        }
        return ImageInfo(
            image_id=str(image_id),
            backend="modal",
            name=str(name) if name is not None else None,
            created_at=created_at,
            updated_at=updated_at,
            details=details,
        )
    image_id = (
        getattr(item, "image_id", None)
        or getattr(item, "object_id", None)
        or getattr(item, "id", None)
        or ""
    )
    name = getattr(item, "name", None) or getattr(item, "tag", None)
    created_at = _parse_iso_datetime(getattr(item, "created_at", None))
    updated_at = _parse_iso_datetime(getattr(item, "updated_at", None))
    return ImageInfo(
        image_id=str(image_id),
        backend="modal",
        name=str(name) if name is not None else None,
        created_at=created_at,
        updated_at=updated_at,
    )


# -- Bounded fresh-client control --------------------------------------------

DEFAULT_MODAL_SERVER_URL = "https://api.modal.com"
_CLOSE_CLIENT_TIMEOUT_SECS = 5.0
_FILE_CHUNK_SIZE = 1024 * 1024
_MODAL_STATUS_NAMES: dict[int, str] = {
    0: "UNSPECIFIED",
    1: "SUCCESS",
    2: "FAILURE",
    3: "TERMINATED",
    4: "TIMEOUT",
    5: "INIT_FAILURE",
    6: "INTERNAL_FAILURE",
    7: "IDLE_TIMEOUT",
}
_OOM_TOKENS = ("oom", "out of memory", "oomkilled", "oom_killed")


def _as_bytes(data: Any) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, str):
        return data.encode("utf-8")
    return bytes(data)


def _resolve_aio(obj: Any, attr: str) -> Callable[..., Any] | None:
    if obj is None:
        return None
    fn = getattr(obj, attr, None)
    if fn is None:
        return None
    aio_fn = getattr(fn, "aio", None)
    if callable(aio_fn):
        return aio_fn
    return fn if callable(fn) else None


def _resolve_fs_method(fs: Any, name: str) -> Callable[..., Any] | None:
    if fs is None:
        return None
    fn = _resolve_aio(fs, name)
    if fn is not None:
        return fn
    fs_aio = getattr(fs, "aio", None)
    if fs_aio is not None and fs_aio is not fs:
        return _resolve_aio(fs_aio, name)
    return None


def _read_accepts_size(read_fn: Callable[..., Any]) -> bool:
    try:
        sig = inspect.signature(read_fn)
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


def _normalize_modal_status(raw_status: Any) -> str | None:
    if raw_status is None or isinstance(raw_status, bool):
        return None
    if isinstance(raw_status, int):
        name: str | None = None
        try:
            api_pb2 = importlib.import_module("modal_proto.api_pb2")
            name = api_pb2.GenericResult.GenericStatus.Name(raw_status)
        except Exception:
            name = _MODAL_STATUS_NAMES.get(raw_status)
        if not name:
            return None
        text = name
    elif isinstance(getattr(raw_status, "name", None), str):
        text = raw_status.name
    elif isinstance(raw_status, str):
        text = raw_status
    else:
        return None
    normalized = text.strip().upper()
    if normalized.startswith("GENERIC_STATUS_"):
        normalized = normalized[len("GENERIC_STATUS_") :]
    if not normalized or normalized == "UNSPECIFIED":
        return None
    return normalized


def _is_modal_oom(exit_code: int | None, status: str, message: str) -> bool:
    if status in ("TERMINATED", "SUCCESS"):
        return False
    lower_status = status.lower()
    if any(tok in lower_status for tok in _OOM_TOKENS):
        return True
    if status == "FAILURE":
        if exit_code == 137:
            return True
        lower_msg = message.lower()
        return any(tok in lower_msg for tok in _OOM_TOKENS)
    return False


def _extract_modal_end(
    sandbox: Any, *, polled_code: int | None = None
) -> SandboxEnd | None:
    """Extract normalized termination details from a Modal sandbox object."""
    result_obj = getattr(sandbox, "result", None)
    if callable(result_obj) or result_obj is None:
        result_obj = getattr(sandbox, "_result", None)
        if callable(result_obj):
            result_obj = None

    status: str | None = None
    exit_code: int | None = None
    message = ""

    if result_obj is not None:
        status = _normalize_modal_status(getattr(result_obj, "status", None))
        for attr in ("exitcode", "exit_code", "returncode"):
            raw_exit = getattr(result_obj, attr, None)
            if isinstance(raw_exit, int) and not isinstance(raw_exit, bool):
                exit_code = int(raw_exit)
                break
        raw_msg = (
            getattr(result_obj, "exception", None)
            or getattr(result_obj, "message", None)
            or ""
        )
        if raw_msg:
            message = str(raw_msg).strip()

    if exit_code is None:
        for candidate in (polled_code, getattr(sandbox, "returncode", None)):
            if isinstance(candidate, int) and not isinstance(candidate, bool):
                exit_code = int(candidate)
                break

    if status is None and exit_code is None and not message:
        return None
    if status is None:
        status = "SUCCESS" if exit_code == 0 else "FAILURE"

    return SandboxEnd(
        status=status,
        exit_code=exit_code,
        message=message,
        oom_suspected=_is_modal_oom(exit_code, status, message),
    )


def _checked_control_timeout(timeout: object, *, op: str) -> float:
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise SandboxConfigurationError(
            "timeout must be a finite number greater than 0",
            backend="modal",
            op=op,
        )
    return float(timeout)


def _iter_exception_chain(exc: BaseException) -> list[BaseException]:
    """Walk ``__cause__`` / ``__context__`` without revisiting nodes."""
    chain: list[BaseException] = []
    seen: set[int] = set()
    cur: BaseException | None = exc
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        chain.append(cur)
        cur = cur.__cause__ if cur.__cause__ is not None else cur.__context__
    return chain


def _has_not_found_in_chain(exc: BaseException) -> bool:
    """Walk ``__cause__`` / ``__context__`` looking for a ``*NotFound*`` error."""
    return any(
        "NotFound" in type(cur).__name__ for cur in _iter_exception_chain(exc)
    )


def _has_file_not_found_in_chain(exc: BaseException) -> bool:
    """Walk ``__cause__`` / ``__context__`` looking for ``FileNotFoundError``."""
    return any(
        isinstance(cur, FileNotFoundError) for cur in _iter_exception_chain(exc)
    )


def _classify_control_error(
    exc: Exception, *, op: str, sandbox_attached: bool = True
) -> SandboxError:
    """Normalize exceptions raised by fresh-client Modal control operations."""
    if isinstance(exc, SandboxError):
        return exc
    provider_message = _extract_provider_message(exc)
    provider_status = _extract_modal_status(exc)
    if provider_status is None:
        for cur in _iter_exception_chain(exc)[1:]:
            provider_status = _extract_modal_status(cur)
            if provider_status is not None:
                break
    context: dict[str, Any] = {}
    if provider_status is not None:
        context["provider_status"] = provider_status
    common: dict[str, Any] = {
        "backend": "modal",
        "op": op,
        "context": context or None,
        "provider_message": provider_message,
    }
    if isinstance(exc, (asyncio.TimeoutError, TimeoutError)):
        return SandboxTimeoutError(
            _append_provider_message(
                f"Modal control {op} timed out", provider_message
            ),
            retryable=True,
            outcome=ErrorOutcome.UNKNOWN,
            **common,
        )
    if (
        sandbox_attached
        and op in _FILE_OPS
        and _has_file_not_found_in_chain(exc)
    ):
        return SandboxPathNotFoundError(
            _append_provider_message(
                f"Modal path not found during {op}", provider_message
            ),
            **common,
        )
    if _has_not_found_in_chain(exc):
        chain_lower = " ".join(
            str(cur).lower() for cur in _iter_exception_chain(exc)
        )
        if (
            sandbox_attached
            and op in _FILE_OPS
            and not _is_missing_sandbox_message(chain_lower)
        ):
            return SandboxPathNotFoundError(
                _append_provider_message(
                    f"Modal path not found during {op}", provider_message
                ),
                **common,
            )
        return SandboxNotFoundError(
            _append_provider_message(
                f"Modal sandbox not found during {op}", provider_message
            ),
            **common,
        )
    return _classify_modal_error(
        exc,
        op=op,
        default_msg=_append_provider_message(
            f"Modal control {op} failed", provider_message
        ),
        sandbox_attached=sandbox_attached,
    )


async def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


async def _close_file_handle(handle: Any, *, timeout: float) -> None:
    """Close an async Modal file handle with a bounded timeout."""
    close_fn = getattr(handle, "close", None)
    if close_fn is None:
        return
    close_aio = getattr(close_fn, "aio", None)
    if callable(close_aio):
        coro = close_aio()
    elif callable(close_fn):
        coro = _maybe_await(close_fn())
    else:
        return
    try:
        await asyncio.wait_for(
            coro, timeout=min(_CLOSE_CLIENT_TIMEOUT_SECS, timeout)
        )
    except Exception:
        pass


async def _close_client(client: Any) -> None:
    """Close a fresh Modal client, preferring the public async close API."""
    for attr in ("close", "_close"):
        fn = getattr(client, attr, None)
        if fn is None:
            continue
        aio_fn = getattr(fn, "aio", None)
        if callable(aio_fn):
            await aio_fn()
            return
        if callable(fn):
            await _maybe_await(fn())
            return
    aexit = getattr(client, "__aexit__", None)
    if callable(aexit):
        await aexit(None, None, None)
        return
    exit_fn = getattr(client, "__exit__", None)
    if callable(exit_fn):
        exit_fn(None, None, None)


def _run_sync_coro(coro: Awaitable[T]) -> T:
    """Execute *coro* synchronously, even if called from a running event loop."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)  # type: ignore[arg-type]

    result: dict[str, Any] = {}

    def _runner() -> None:
        try:
            result["value"] = asyncio.run(coro)  # type: ignore[arg-type]
        except BaseException as exc:
            result["error"] = exc

    thread = threading.Thread(
        target=_runner, name="modal-control-sync", daemon=True
    )
    thread.start()
    thread.join()
    if "error" in result:
        raise result["error"]
    return result["value"]


class AsyncModalControl:
    """Async leak-free bounded control client for Modal sandboxes.

    Every operation opens a fresh ``modal.Client`` using the parent
    :class:`ModalClient`'s configured credentials (never mutating
    ``os.environ`` or registering on Modal's global ``on_shutdown`` list),
    enforces ``timeout`` with ``asyncio.wait_for``, and closes the fresh
    client in an outer ``finally`` block even when the operation times out.
    """

    def __init__(self, modal_client: ModalClient) -> None:
        self._modal_client = modal_client

    def _resolve_credentials(
        self,
    ) -> tuple[str | None, str | None, str]:
        mc = self._modal_client
        token_id = mc._token_id
        token_secret = mc._token_secret
        server_url = mc._server_url
        cfg = getattr(getattr(mc._modal, "config", None), "config", None)
        if isinstance(cfg, Mapping) or hasattr(cfg, "get"):
            if token_id is None:
                token_id = cfg.get("token_id")
            if token_secret is None:
                token_secret = cfg.get("token_secret")
            if server_url is None:
                server_url = cfg.get("server_url")
        if not server_url:
            server_url = DEFAULT_MODAL_SERVER_URL
        return token_id, token_secret, str(server_url)

    async def _open_fresh_client(self, *, op: str, holder: list[Any]) -> Any:
        modal = self._modal_client._modal
        client_cls = getattr(modal, "Client", None)
        if client_cls is None:
            raise FeatureNotSupportedError(
                "This Modal SDK does not expose modal.Client",
                backend="modal",
                op=op,
            )
        token_id, token_secret, server_url = self._resolve_credentials()
        if not token_id or not token_secret:
            raise SandboxAuthenticationError(
                "Modal credentials (token_id and token_secret) are not "
                "configured",
                backend="modal",
                op=op,
            )

        # Prefer constructing modal.Client directly with CLIENT_TYPE_CLIENT and
        # opening it via _open.aio() so we bypass Client.from_credentials's
        # process-global on_shutdown registration leak in modal < 1.6.4.
        client_type = None
        try:
            api_pb2 = importlib.import_module("modal_proto.api_pb2")
            client_type = getattr(api_pb2, "CLIENT_TYPE_CLIENT", None)
        except Exception:
            client_type = None

        if client_type is not None and callable(client_cls):
            try:
                client = client_cls(
                    server_url, client_type, (token_id, token_secret)
                )
            except TypeError:
                client = None
            if client is not None:
                holder.append(client)
                open_fn = getattr(client, "_open", None)
                open_aio = getattr(open_fn, "aio", None)
                if callable(open_aio):
                    await open_aio()
                elif callable(open_fn):
                    await _maybe_await(open_fn())
                return client

        from_creds = getattr(client_cls, "from_credentials", None)
        if not callable(from_creds):
            raise FeatureNotSupportedError(
                "This Modal SDK does not support modal.Client.from_credentials",
                backend="modal",
                op=op,
            )
        from_creds_aio = getattr(from_creds, "aio", None)
        target = from_creds_aio if callable(from_creds_aio) else from_creds
        extra = _optional_kwargs(target, server_url=server_url)
        client = await _maybe_await(
            target(
                token_id=token_id,
                token_secret=token_secret,
                **extra,
            )
        )
        holder.append(client)
        return client

    async def _attach_sandbox(self, sandbox_id: str, *, client: Any) -> Any:
        from_id = self._modal_client._modal.Sandbox.from_id
        from_id_aio = getattr(from_id, "aio", None)
        target = from_id_aio if callable(from_id_aio) else from_id
        extra = _optional_kwargs(target, client=client)
        return await _maybe_await(target(sandbox_id, **extra))

    async def _with_sandbox(
        self,
        sandbox_id: str,
        *,
        op: str,
        timeout: float,
        action: Callable[[Any], Awaitable[T]],
    ) -> T:
        timeout_val = _checked_control_timeout(timeout, op=op)
        if not isinstance(sandbox_id, str) or not sandbox_id.strip():
            raise SandboxConfigurationError(
                f"{op} requires a non-empty sandbox_id",
                backend="modal",
                op=op,
            )
        holder: list[Any] = []
        sandbox_ref: list[Any] = []
        attached = False
        try:

            async def _run() -> T:
                nonlocal attached
                client = await self._open_fresh_client(op=op, holder=holder)
                sandbox = await self._attach_sandbox(sandbox_id, client=client)
                sandbox_ref.append(sandbox)
                attached = True
                return await action(sandbox)

            return await asyncio.wait_for(_run(), timeout=timeout_val)
        except SandboxError:
            raise
        except asyncio.TimeoutError as exc:
            raise SandboxTimeoutError(
                f"Modal control {op} timed out after {timeout_val:g}s",
                backend="modal",
                op=op,
                retryable=True,
                outcome=ErrorOutcome.UNKNOWN,
            ) from exc
        except Exception as exc:
            err = _classify_control_error(exc, op=op, sandbox_attached=attached)
            if (
                isinstance(err, SandboxNotFoundError)
                and sandbox_ref
                and "end" not in err.context
            ):
                end_info = _extract_modal_end(sandbox_ref[0])
                if end_info is not None:
                    err.context["end"] = end_info
            raise err from exc
        finally:
            if holder:
                client = holder[0]
                try:
                    await asyncio.wait_for(
                        _close_client(client),
                        timeout=_CLOSE_CLIENT_TIMEOUT_SECS,
                    )
                except Exception:
                    pass

    async def read_file(
        self, sandbox_id: str, path: str, *, timeout: float = 30.0
    ) -> bytes:
        timeout_val = _checked_control_timeout(timeout, op="read_file")

        async def _action(sandbox: Any) -> bytes:
            fs = getattr(sandbox, "filesystem", None)
            read_bytes_fn = _resolve_fs_method(fs, "read_bytes")
            if read_bytes_fn is not None:
                extra = _optional_kwargs(read_bytes_fn, timeout=timeout_val)
                data = await _maybe_await(read_bytes_fn(path, **extra))
                return _as_bytes(data)

            open_fn = sandbox.open
            open_aio = getattr(open_fn, "aio", None)
            handle = await _maybe_await(
                open_aio(path, "rb")
                if callable(open_aio)
                else open_fn(path, "rb")
            )
            try:
                read_fn = handle.read
                read_aio = getattr(read_fn, "aio", None)
                target = read_aio if callable(read_aio) else read_fn
                if _read_accepts_size(target):
                    chunks: list[bytes] = []
                    while True:
                        chunk = await _maybe_await(target(_FILE_CHUNK_SIZE))
                        if not chunk:
                            break
                        chunks.append(_as_bytes(chunk))
                    return b"".join(chunks)
                data = await _maybe_await(target())
                return _as_bytes(data)
            finally:
                await _close_file_handle(handle, timeout=timeout_val)

        return await self._with_sandbox(
            sandbox_id, op="read_file", timeout=timeout_val, action=_action
        )

    async def write_file(
        self, sandbox_id: str, path: str, data: bytes, *, timeout: float = 30.0
    ) -> None:
        timeout_val = _checked_control_timeout(timeout, op="write_file")
        payload = data if isinstance(data, bytes) else bytes(data)

        async def _action(sandbox: Any) -> None:
            fs = getattr(sandbox, "filesystem", None)
            write_bytes_fn = _resolve_fs_method(fs, "write_bytes")
            if write_bytes_fn is not None:
                extra = _optional_kwargs(write_bytes_fn, timeout=timeout_val)
                await _maybe_await(write_bytes_fn(payload, path, **extra))
                return

            open_fn = sandbox.open
            open_aio = getattr(open_fn, "aio", None)
            handle = await _maybe_await(
                open_aio(path, "wb")
                if callable(open_aio)
                else open_fn(path, "wb")
            )
            try:
                write_fn = handle.write
                write_aio = getattr(write_fn, "aio", None)
                target = write_aio if callable(write_aio) else write_fn
                if len(payload) <= _FILE_CHUNK_SIZE:
                    await _maybe_await(target(payload))
                else:
                    for offset in range(0, len(payload), _FILE_CHUNK_SIZE):
                        chunk = payload[offset : offset + _FILE_CHUNK_SIZE]
                        await _maybe_await(target(chunk))
            finally:
                await _close_file_handle(handle, timeout=timeout_val)

        await self._with_sandbox(
            sandbox_id, op="write_file", timeout=timeout_val, action=_action
        )

    async def list_files(
        self, sandbox_id: str, path: str = "/", *, timeout: float = 30.0
    ) -> list[str]:
        async def _action(sandbox: Any) -> list[str]:
            ls_fn = _modal_list_files_fn(sandbox)
            ls_aio = getattr(ls_fn, "aio", None)
            entries = await _maybe_await(
                ls_aio(path) if callable(ls_aio) else ls_fn(path)
            )
            return [
                e if isinstance(e, str) else str(getattr(e, "path", e))
                for e in entries
            ]

        return await self._with_sandbox(
            sandbox_id, op="list_files", timeout=timeout, action=_action
        )

    async def execute_command(
        self,
        sandbox_id: str,
        command: str,
        *,
        args: list[str] | None = None,
        timeout: float = 30.0,
        capture_output: bool = True,
        wait: bool = True,
    ) -> SandboxResult:
        cmd_parts = ["bash", "-c", command] if not args else [command, *args]

        async def _action(sandbox: Any) -> SandboxResult:
            exec_fn = sandbox.exec
            exec_aio = getattr(exec_fn, "aio", None)
            proc = await _maybe_await(
                exec_aio(*cmd_parts)
                if callable(exec_aio)
                else exec_fn(*cmd_parts)
            )
            if not wait:
                return SandboxResult(stdout="", stderr="", exit_code=0)
            stdout_str = ""
            stderr_str = ""
            if capture_output:
                stdout_read = proc.stdout.read
                stdout_aio = getattr(stdout_read, "aio", None)
                raw_out = await _maybe_await(
                    stdout_aio() if callable(stdout_aio) else stdout_read()
                )
                stderr_read = proc.stderr.read
                stderr_aio = getattr(stderr_read, "aio", None)
                raw_err = await _maybe_await(
                    stderr_aio() if callable(stderr_aio) else stderr_read()
                )
                stdout_str = (
                    raw_out.decode("utf-8", errors="replace")
                    if isinstance(raw_out, bytes)
                    else str(raw_out or "")
                )
                stderr_str = (
                    raw_err.decode("utf-8", errors="replace")
                    if isinstance(raw_err, bytes)
                    else str(raw_err or "")
                )
            wait_fn = proc.wait
            wait_aio = getattr(wait_fn, "aio", None)
            rc = await _maybe_await(
                wait_aio() if callable(wait_aio) else wait_fn()
            )
            if rc is None:
                rc = getattr(proc, "returncode", None)
            return SandboxResult(
                stdout=stdout_str,
                stderr=stderr_str,
                exit_code=None if rc is None else int(rc),
            )

        return await self._with_sandbox(
            sandbox_id, op="execute_command", timeout=timeout, action=_action
        )

    async def terminate(
        self, sandbox_id: str, *, timeout: float = 30.0, wait: bool = False
    ) -> None:
        async def _action(sandbox: Any) -> None:
            term_fn = sandbox.terminate
            term_aio = getattr(term_fn, "aio", None)
            target = term_aio if callable(term_aio) else term_fn
            extra = _optional_kwargs(target, wait=wait)
            await _maybe_await(target(**extra))

        await self._with_sandbox(
            sandbox_id, op="terminate", timeout=timeout, action=_action
        )

    async def poll(
        self, sandbox_id: str, *, timeout: float = 30.0
    ) -> int | None:
        async def _action(sandbox: Any) -> int | None:
            poll_fn = sandbox.poll
            poll_aio = getattr(poll_fn, "aio", None)
            return await _maybe_await(
                poll_aio() if callable(poll_aio) else poll_fn()
            )

        return await self._with_sandbox(
            sandbox_id, op="poll", timeout=timeout, action=_action
        )

    async def end(
        self, sandbox_id: str, *, timeout: float = 5.0
    ) -> SandboxEnd | None:
        async def _action(sandbox: Any) -> SandboxEnd | None:
            polled_code: int | None = None
            poll_fn = _resolve_aio(sandbox, "poll")
            if poll_fn is not None:
                raw_poll = await _maybe_await(poll_fn())
                if isinstance(raw_poll, int) and not isinstance(raw_poll, bool):
                    polled_code = int(raw_poll)
            return _extract_modal_end(sandbox, polled_code=polled_code)

        return await self._with_sandbox(
            sandbox_id, op="end", timeout=timeout, action=_action
        )

    async def is_scheduled(
        self,
        sandbox_id: str,
        *,
        timeout: float = 40.0,
        probe_timeout: float = 10.0,
    ) -> bool | None:
        probe_timeout_val = _checked_control_timeout(
            probe_timeout, op="is_scheduled"
        )

        async def _action(sandbox: Any) -> bool | None:
            get_task_id = getattr(sandbox, "_get_task_id", None)
            get_task_id_aio = getattr(get_task_id, "aio", None)
            if not callable(get_task_id_aio):
                return None
            try:
                task_id = await asyncio.wait_for(
                    get_task_id_aio(), timeout=probe_timeout_val
                )
            except asyncio.TimeoutError:
                return False
            return bool(task_id)

        return await self._with_sandbox(
            sandbox_id, op="is_scheduled", timeout=timeout, action=_action
        )

    async def wait_ready(
        self,
        sandbox_id: str,
        *,
        timeout: float = 300.0,
        probe_timeout: float = 10.0,
        poll_interval: float = 1.0,
        max_poll_interval: float = 5.0,
        is_scheduled_timeout: float = 10.0,
        requested_gpu: str | None = None,
    ) -> None:
        """Wait until *sandbox_id* accepts and succeeds on a no-op command.

        On timeout, probes :meth:`is_scheduled` to distinguish an unscheduled
        sandbox (:class:`SandboxCapacityError`, retryable) from a scheduled or
        unknown sandbox that never answered (:class:`SandboxCreationError` with
        ``outcome=ErrorOutcome.UNKNOWN``, retryable).
        """
        timeout_val = _checked_control_timeout(timeout, op="wait_ready")
        probe_timeout_val = _checked_control_timeout(
            probe_timeout, op="wait_ready"
        )
        poll_interval_val = _checked_control_timeout(
            poll_interval, op="wait_ready"
        )
        max_poll_interval_val = _checked_control_timeout(
            max_poll_interval, op="wait_ready"
        )
        is_scheduled_timeout_val = _checked_control_timeout(
            is_scheduled_timeout, op="wait_ready"
        )
        if not isinstance(sandbox_id, str) or not sandbox_id.strip():
            raise SandboxConfigurationError(
                "wait_ready requires a non-empty sandbox_id",
                backend="modal",
                op="wait_ready",
            )

        deadline = time.monotonic() + timeout_val
        delay = poll_interval_val
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            step_timeout = min(probe_timeout_val, remaining)
            try:
                result = await self.execute_command(
                    sandbox_id,
                    "true",
                    timeout=step_timeout,
                    capture_output=False,
                    wait=True,
                )
            except (
                SandboxTimeoutError,
                SandboxConnectionError,
                SandboxExecutionError,
            ):
                result = None
            else:
                if result.exit_code == 0:
                    return
            remaining = deadline - time.monotonic()
            end_timeout = (
                min(probe_timeout_val, remaining)
                if remaining > 0
                else is_scheduled_timeout_val
            )
            try:
                end_info = await self.end(sandbox_id, timeout=end_timeout)
            except SandboxNotFoundError:
                raise
            except SandboxError:
                end_info = None
            if isinstance(end_info, SandboxEnd):
                raise _sandbox_ended_error(
                    "modal", "wait_ready", sandbox_id, end_info
                )
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            await asyncio.sleep(min(delay, remaining))
            delay = min(delay * 2.0, max_poll_interval_val)

        scheduled: bool | None = None
        outer_is_scheduled_timeout = is_scheduled_timeout_val + min(
            5.0, max(0.5, is_scheduled_timeout_val * 0.5)
        )
        try:
            scheduled = await self.is_scheduled(
                sandbox_id,
                timeout=outer_is_scheduled_timeout,
                probe_timeout=is_scheduled_timeout_val,
            )
        except SandboxError:
            scheduled = None

        if scheduled is False:
            ctx: dict[str, Any] = {"sandbox_id": sandbox_id}
            if requested_gpu is not None:
                ctx["requested_gpu"] = requested_gpu
            raise SandboxCapacityError(
                f"Modal sandbox {sandbox_id!r} was not scheduled within "
                f"{timeout_val:g}s",
                backend="modal",
                op="wait_ready",
                retryable=True,
                context=ctx,
            )
        raise SandboxCreationError(
            f"Modal sandbox {sandbox_id!r} did not become ready within "
            f"{timeout_val:g}s",
            backend="modal",
            op="wait_ready",
            outcome=ErrorOutcome.UNKNOWN,
            retryable=True,
            context={"sandbox_id": sandbox_id, "scheduled": scheduled},
        )


class ModalControl:
    """Synchronous wrapper around :class:`AsyncModalControl`."""

    def __init__(self, modal_client: ModalClient) -> None:
        self._async = AsyncModalControl(modal_client)

    def read_file(
        self, sandbox_id: str, path: str, *, timeout: float = 30.0
    ) -> bytes:
        return _run_sync_coro(
            self._async.read_file(sandbox_id, path, timeout=timeout)
        )

    def write_file(
        self, sandbox_id: str, path: str, data: bytes, *, timeout: float = 30.0
    ) -> None:
        _run_sync_coro(
            self._async.write_file(sandbox_id, path, data, timeout=timeout)
        )

    def list_files(
        self, sandbox_id: str, path: str = "/", *, timeout: float = 30.0
    ) -> list[str]:
        return _run_sync_coro(
            self._async.list_files(sandbox_id, path, timeout=timeout)
        )

    def execute_command(
        self,
        sandbox_id: str,
        command: str,
        *,
        args: list[str] | None = None,
        timeout: float = 30.0,
        capture_output: bool = True,
        wait: bool = True,
    ) -> SandboxResult:
        return _run_sync_coro(
            self._async.execute_command(
                sandbox_id,
                command,
                args=args,
                timeout=timeout,
                capture_output=capture_output,
                wait=wait,
            )
        )

    def terminate(
        self, sandbox_id: str, *, timeout: float = 30.0, wait: bool = False
    ) -> None:
        _run_sync_coro(
            self._async.terminate(sandbox_id, timeout=timeout, wait=wait)
        )

    def poll(self, sandbox_id: str, *, timeout: float = 30.0) -> int | None:
        return _run_sync_coro(self._async.poll(sandbox_id, timeout=timeout))

    def end(
        self, sandbox_id: str, *, timeout: float = 5.0
    ) -> SandboxEnd | None:
        return _run_sync_coro(self._async.end(sandbox_id, timeout=timeout))

    def is_scheduled(
        self,
        sandbox_id: str,
        *,
        timeout: float = 40.0,
        probe_timeout: float = 10.0,
    ) -> bool | None:
        return _run_sync_coro(
            self._async.is_scheduled(
                sandbox_id, timeout=timeout, probe_timeout=probe_timeout
            )
        )

    def wait_ready(
        self,
        sandbox_id: str,
        *,
        timeout: float = 300.0,
        probe_timeout: float = 10.0,
        poll_interval: float = 1.0,
        max_poll_interval: float = 5.0,
        is_scheduled_timeout: float = 10.0,
        requested_gpu: str | None = None,
    ) -> None:
        """Wait synchronously until *sandbox_id* accepts commands."""
        _run_sync_coro(
            self._async.wait_ready(
                sandbox_id,
                timeout=timeout,
                probe_timeout=probe_timeout,
                poll_interval=poll_interval,
                max_poll_interval=max_poll_interval,
                is_scheduled_timeout=is_scheduled_timeout,
                requested_gpu=requested_gpu,
            )
        )
