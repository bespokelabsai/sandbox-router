"""Daytona sandbox backend."""

from __future__ import annotations

import asyncio
import inspect
import ipaddress
import logging
import math
import os
import pathlib
import shlex
import threading
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, TypeVar

from bespokelabs.sandbox import _jobs, _metrics
from bespokelabs.sandbox._labels import (
    ALNUM_EDGE_LABEL_VALUE_PATTERN,
    DAYTONA_MAX_LABEL_VALUE_LENGTH,
    DAYTONA_MAX_NAME_LENGTH,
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
    SandboxQuotaError,
    SandboxRateLimitError,
    SandboxTimeoutError,
    _append_provider_message,
    _extract_provider_message,
    _is_missing_sandbox_message,
)
from bespokelabs.sandbox.types import (
    BackendCapabilities,
    ExposedPort,
    FileInfo,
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

logger = logging.getLogger(__name__)
T = TypeVar("T")


def _normalize_labels(labels: Mapping[str, str]) -> dict[str, str]:
    """Normalize Daytona label values to <= 63 ASCII chars with alnum edges."""
    return normalize_label_values(
        labels,
        max_length=DAYTONA_MAX_LABEL_VALUE_LENGTH,
        require_alnum_edges=True,
    )


def _normalize_name(name: str) -> str:
    """Normalize a Daytona sandbox name to a lowercase DNS-style slug."""
    return normalize_provider_value(
        name,
        max_length=DAYTONA_MAX_NAME_LENGTH,
        allowed_chars="a-z0-9-",
        require_alnum_edges=True,
        lowercase=True,
        allow_empty=False,
    )


# Label stamped on every sandbox this backend creates, carrying a token unique
# to the create call.  Daytona filters on labels server-side, so this token is
# the only handle we have on a sandbox whose create call failed *after* the
# server had already built it.
_CREATE_TOKEN_LABEL = "bespokelabs.sandbox/create-token"

# backend_options key that overrides the deadline passed to Daytona.create().
_CREATE_TIMEOUT_OPTION = "create_timeout"
# backend_options key setting the in-flight exec keepalive interval in seconds
# (0 disables it); see _Keepalive.  The env var is the fallback, which also
# covers resume().
_KEEPALIVE_OPTION = "keepalive_interval_secs"
_KEEPALIVE_ENV = "BESPOKELABS_SANDBOX_DAYTONA_KEEPALIVE_SECS"
_DEFAULT_KEEPALIVE_SECS = 300.0
# Bounds on one refresh_activity call, and on how many failures in a row the
# keepalive tolerates before it gives up for the rest of that exec.
_KEEPALIVE_REQUEST_TIMEOUT_SECS = 30.0
_KEEPALIVE_MAX_CONSECUTIVE_FAILURES = 3
# backend_options key with extra metric tags (e.g. {"caller": "my-job"}).
_METRIC_TAGS_OPTION = "metric_tags"
# backend_options key mapping a metric tag name to the sandbox label whose
# value becomes that tag (e.g. {"pipeline": "my-pipeline-label"}).  The env
# var is the fallback, as "tag=label,tag=label".  There is no default mapping.
_METRIC_TAG_LABELS_OPTION = "metric_tag_labels"
_METRIC_TAG_LABELS_ENV = "BESPOKELABS_SANDBOX_METRIC_TAG_LABELS"
# Lifecycle keys where ``None`` in backend_options means "unset", so it must
# not wipe out values derived from an explicit ``timeout_secs`` before
# _apply_lifecycle_defaults runs.
_LIFECYCLE_OPTION_KEYS = frozenset(
    {
        "auto_stop_interval",
        "auto_delete_interval",
        "auto_pause_interval",
        "ephemeral",
        "ttl_minutes",
    }
)
# Options this backend consumes itself; none of them reach the params object.
_LOCAL_OPTIONS = frozenset(
    {
        _CREATE_TIMEOUT_OPTION,
        _KEEPALIVE_OPTION,
        _METRIC_TAGS_OPTION,
        _METRIC_TAG_LABELS_OPTION,
    }
)

IDLE_GAP_METRIC = "bespokelabs.sandbox.idle_gap_seconds"
MAX_IDLE_GAP_METRIC = "bespokelabs.sandbox.max_idle_gap_seconds"
_CALLER_ENV = "BESPOKELABS_SANDBOX_CALLER"

# Lifecycle defaults for a sandbox whose caller set none (see
# _apply_lifecycle_defaults).
#
# Idle stop: Daytona resets this clock on every Toolbox API call, and every
# exec, file read and file write this backend makes is one.  Processes inside
# the sandbox do not reset it, and Daytona does not document whether a call
# still in flight counts as activity.  A long single blocking agent call can
# run past an hour, and so make no Toolbox call for well over an hour while
# the work is very much alive, so the window is 4 hours, not 1.  A driver
# silent for that long is gone; the idle stop is a backstop for a killed
# driver, not a tight cost control.  The in-flight keepalive (_Keepalive)
# refreshes activity under a blocking exec; with it turned off, a call that
# may run longer should pass an explicit backend_options auto_stop_interval.
_DEFAULT_AUTO_STOP_MINUTES = 4 * 60
# Delete after stop: this backend never stops a sandbox itself and resume()
# does not restart one, so a stopped sandbox is already unusable from here.
# The hour is only a grace period for someone to inspect or restart it by
# hand; after that it is disk and quota held for nothing.
_DEFAULT_AUTO_DELETE_MINUTES = 60
# Wall-clock backstop when no timeout_secs was given: destroys the sandbox in
# any state, active or not, so it also bounds a sandbox kept awake by a
# runaway poller.  A day is far above any run the agent presets plan for
# (their recommended timeouts are 30 minutes), so it cannot cut off normal
# work; anything longer passes timeout_secs, or ttl_minutes=0 to disable.
_DEFAULT_TTL_MINUTES = 24 * 60


@dataclass(frozen=True)
class _CleanupReport:
    status: str
    provider_resource_id: str | None = None


def _classify_daytona_error(
    exc: Exception,
    *,
    op: str,
    cleanup: _CleanupReport | None = None,
    sandbox_attached: bool = True,
) -> SandboxError:
    """Translate Daytona SDK exception types into the public error taxonomy."""
    try:
        from daytona.common.errors import (  # type: ignore[import-untyped]
            DaytonaAuthenticationError,
            DaytonaConnectionError,
            DaytonaForbiddenError,
            DaytonaNotFoundError,
            DaytonaTimeoutError,
        )
    except ImportError:  # pragma: no cover - DaytonaClient guards installation
        DaytonaAuthenticationError = ()
        DaytonaConnectionError = ()
        DaytonaForbiddenError = ()
        DaytonaNotFoundError = ()
        DaytonaTimeoutError = ()

    try:
        from daytona.common.errors import (  # type: ignore[import-untyped]
            DaytonaRateLimitError,
        )
    except ImportError:
        DaytonaRateLimitError = ()

    context: dict[str, str | int] = {}
    provider_status = getattr(exc, "status_code", None)
    if not isinstance(provider_status, int):
        status_attr = getattr(exc, "status", None)
        if isinstance(status_attr, int):
            provider_status = status_attr
    provider_code = getattr(exc, "code", None)
    if isinstance(provider_status, int):
        context["provider_status"] = provider_status
    if isinstance(provider_code, str):
        context["provider_code"] = provider_code
    if cleanup is not None:
        context["cleanup_status"] = cleanup.status
        if cleanup.provider_resource_id:
            context["provider_resource_id"] = cleanup.provider_resource_id

    outcome = (
        ErrorOutcome.UNKNOWN
        if cleanup is not None and cleanup.status == "unknown"
        else ErrorOutcome.FAILED
    )
    provider_message = _extract_provider_message(exc)
    common: dict[str, Any] = {
        "backend": "daytona",
        "op": op,
        "context": context,
        "outcome": outcome,
        "provider_message": provider_message,
    }
    lower = str(exc).lower()
    if isinstance(
        exc, (DaytonaAuthenticationError, DaytonaForbiddenError)
    ) or provider_status in (401, 403):
        return SandboxAuthenticationError(
            _append_provider_message(
                "Daytona authentication failed.", provider_message
            ),
            **common,
        )
    if (
        provider_status == 409
        or "already exists" in lower
        or "conflict" in lower
    ):
        return SandboxConflictError(
            _append_provider_message(
                f"Daytona {op} conflicted with an existing resource.",
                provider_message,
            ),
            **common,
        )
    if (
        sandbox_attached
        and op in _FILE_OPS
        and isinstance(exc, FileNotFoundError)
    ):
        return SandboxPathNotFoundError(
            _append_provider_message(
                f"Daytona path was not found during {op}.", provider_message
            ),
            **common,
        )
    if isinstance(exc, DaytonaNotFoundError) or provider_status == 404:
        if (
            sandbox_attached
            and op in _FILE_OPS
            and not _is_missing_sandbox_message(lower)
        ):
            return SandboxPathNotFoundError(
                _append_provider_message(
                    f"Daytona path was not found during {op}.",
                    provider_message,
                ),
                **common,
            )
        return SandboxNotFoundError(
            _append_provider_message(
                f"Daytona resource was not found during {op}.",
                provider_message,
            ),
            **common,
        )
    if (
        isinstance(exc, DaytonaRateLimitError)
        or provider_status == 429
        or "rate limit" in lower
        or "too many requests" in lower
    ):
        return SandboxRateLimitError(
            _append_provider_message(
                f"Daytona {op} was rate limited.", provider_message
            ),
            retryable=outcome is ErrorOutcome.FAILED,
            **common,
        )
    if "quota" in lower or "limit exceeded" in lower:
        return SandboxQuotaError(
            _append_provider_message(
                f"Daytona {op} exceeded quota.", provider_message
            ),
            **common,
        )
    if provider_status == 503 or "capacity" in lower or "insufficient" in lower:
        return SandboxCapacityError(
            _append_provider_message(
                f"Daytona {op} has no available capacity.", provider_message
            ),
            retryable=outcome is ErrorOutcome.FAILED,
            **common,
        )
    if (
        isinstance(exc, (DaytonaTimeoutError, TimeoutError))
        or provider_status == 408
    ):
        return SandboxTimeoutError(
            _append_provider_message(
                f"Daytona {op} timed out.", provider_message
            ),
            retryable=outcome is ErrorOutcome.FAILED,
            **common,
        )
    if isinstance(exc, (DaytonaConnectionError, ConnectionError)) or (
        isinstance(provider_status, int) and 500 <= provider_status < 600
    ):
        return SandboxConnectionError(
            _append_provider_message(
                f"Daytona {op} connection failed.", provider_message
            ),
            retryable=outcome is ErrorOutcome.FAILED,
            **common,
        )
    if op == "create":
        # Preserve the historical local-library message for opaque/older SDK
        # failures. The hosted API never serializes this provider text.
        return SandboxCreationError(
            _append_provider_message(
                "Failed to create Daytona sandbox.", provider_message
            ),
            **common,
        )
    return SandboxExecutionError(
        _append_provider_message(f"Daytona {op} failed.", provider_message),
        **common,
    )


class DaytonaClient:
    """Factory for Daytona sandboxes.

    The authenticated SDK client is built on first create() (reading
    DAYTONA_* env vars at that point) and reused for every session
    created through this client.
    """

    capabilities = BackendCapabilities(
        signed_url_transfer=True,
        dockerfile=True,
        network_modes=frozenset({"public", "none", "allowlist"}),
        network_option_keys=frozenset(
            {"network_block_all", "network_allow_list", "domain_allow_list"}
        ),
        expose_port=True,
        resource_usage=True,
        image_based=True,
        docker=True,
        disk=True,
        label_value_pattern=ALNUM_EDGE_LABEL_VALUE_PATTERN,
    )

    _api_key: str | None = None
    _api_url: str | None = None
    _target: str | None = None

    def __init__(
        self,
        *,
        api_key: str | None = None,
        api_url: str | None = None,
        target: str | None = None,
    ) -> None:
        try:
            from daytona import (  # type: ignore[import-untyped]
                Daytona,
                DaytonaConfig,
            )
        except ImportError as exc:
            raise BackendNotInstalledError(
                "Daytona SDK not installed. Run: pip install bespokelabs-sandbox[daytona]"
            ) from exc
        for field_name, val in (
            ("api_key", api_key),
            ("api_url", api_url),
            ("target", target),
        ):
            if val is not None and (
                not isinstance(val, str) or not val.strip()
            ):
                raise SandboxConfigurationError(
                    f"Daytona {field_name} must be a non-empty string",
                    backend="daytona",
                    op="init",
                )
        self._api_key = api_key
        self._api_url = api_url
        self._target = target
        self._daytona_cls = Daytona
        self._daytona_config_cls = DaytonaConfig
        self._client: object = None
        # create() may run concurrently (e.g. via AsyncSandboxClient);
        # guard the one-time authenticated client construction.
        self._connect_lock = threading.Lock()

    def close(self) -> None:
        """Close the underlying Daytona SDK client if one was initialized."""
        with self._connect_lock:
            client, self._client = self._client, None
        if client is not None:
            closer = getattr(client, "close", None)
            if callable(closer):
                closer()

    def _ensure_client(self, op: str = "create") -> object:
        if self._client is None:
            with self._connect_lock:
                if self._client is None:
                    api_key = (
                        self._api_key
                        if self._api_key is not None
                        else os.environ.get("DAYTONA_API_KEY")
                    )
                    if not api_key:
                        raise SandboxAuthenticationError(
                            "DAYTONA_API_KEY environment variable is not set",
                            backend="daytona",
                            op=op,
                        )
                    api_url = (
                        self._api_url
                        if self._api_url is not None
                        else os.environ.get(
                            "DAYTONA_API_URL", "https://app.daytona.io/api"
                        )
                    )
                    target = (
                        self._target
                        if self._target is not None
                        else os.environ.get("DAYTONA_TARGET", "us")
                    )
                    self._client = self._daytona_cls(
                        self._daytona_config_cls(
                            api_key=api_key,
                            api_url=api_url,
                            target=target,
                        )
                    )
        return self._client

    def resume(self, data: dict) -> DaytonaSession:
        client = self._ensure_client()
        getter = getattr(client, "get", None) or getattr(
            client, "find_one", None
        )
        if getter is None:
            raise FeatureNotSupportedError(
                "This Daytona SDK version has no get()/find_one(); cannot resume by id"
            )
        try:
            sandbox = getter(data["sandbox_id"])
        except Exception as exc:
            raise _classify_daytona_error(exc, op="connect") from exc
        # Client-local options (workdir, keepalive, metric tags/label mappings)
        # are restored when resuming from session_state().  Listings from
        # list_sandboxes() carry only sandbox_id, so resuming a listing falls
        # back to the resuming process's environment and built-in defaults.
        return DaytonaSession(
            client=client,
            sandbox=sandbox,
            workdir=data.get("workdir"),
            keepalive_secs=data.get(_KEEPALIVE_OPTION),
            metric_tags=data.get(_METRIC_TAGS_OPTION),
            metric_tag_labels=data.get(_METRIC_TAG_LABELS_OPTION),
        )

    def control(self) -> DaytonaControl:
        """Return a synchronous bounded control client for Daytona."""
        return DaytonaControl(self)

    def async_control(self) -> AsyncDaytonaControl:
        """Return an asynchronous bounded control client for Daytona."""
        return AsyncDaytonaControl(self)

    def submit_job(self, spec: JobSpec) -> str:
        """Start a detached command inside a Daytona sandbox."""
        return _jobs.sandbox_submit_job(self, spec, backend="daytona")

    def job_status(self, job_id: str) -> JobStatus:
        """Probe the state of a detached job running in a Daytona sandbox."""
        return _jobs.sandbox_job_status(
            self.control(), job_id, backend="daytona"
        )

    def job_logs(self, job_id: str, tail: int | None = None) -> str:
        """Read combined stdout/stderr for a detached Daytona job."""
        return _jobs.sandbox_job_logs(
            self.control(), job_id, tail, backend="daytona"
        )

    def cancel_job(self, job_id: str) -> JobStatus:
        """Terminate a detached Daytona job's sandbox (idempotent)."""
        return _jobs.sandbox_cancel_job(
            self.control(), job_id, backend="daytona"
        )

    def job_read_file(self, job_id: str, path: str) -> bytes:
        """Read a file from a detached Daytona job's sandbox."""
        return _jobs.sandbox_job_read_file(
            self.control(), job_id, path, backend="daytona"
        )

    def list_jobs(
        self, labels: Mapping[str, str] | None = None
    ) -> list[SandboxListing]:
        """List Daytona sandboxes carrying the detached-job marker label."""
        return _jobs.sandbox_list_jobs(self, labels=labels, backend="daytona")

    def list_sandboxes(self, labels: dict[str, str]) -> list[SandboxListing]:
        """Every sandbox, in any state, that carries all of *labels*.

        Daytona filters on labels server-side and the SDK's ``list()`` pages
        through every result.  Filter values are normalized with the same rules
        used on creation so callers can query with original raw values.  A
        sandbox whose own labels do not match is dropped rather than trusted,
        and any failure raises instead of returning part of the list.  Because
        Daytona exposes only ``sandbox.labels`` (no separate annotation map),
        ``SandboxListing.labels`` carries the normalized values stored by
        Daytona.
        """
        normalized = _normalize_labels(labels)
        client = self._ensure_client(op="list")
        try:
            from daytona import (
                ListSandboxesQuery,  # type: ignore[import-untyped]
            )
        except ImportError as exc:
            raise FeatureNotSupportedError(
                "This Daytona SDK version cannot list sandboxes by label",
                backend="daytona",
                op="list",
            ) from exc
        try:
            # list() is a generator, so materialize it inside the guard.
            found = list(
                client.list(ListSandboxesQuery(labels=dict(normalized)))
            )
        except Exception as exc:
            raise _classify_daytona_error(exc, op="list") from exc
        listings: list[SandboxListing] = []
        for sandbox in found:
            sandbox_id = getattr(sandbox, "id", None)
            if not sandbox_id:
                raise SandboxExecutionError(
                    "Daytona listed a sandbox without an id.",
                    backend="daytona",
                    op="list",
                )
            own = {
                str(key): str(value)
                for key, value in (
                    getattr(sandbox, "labels", None) or {}
                ).items()
            }
            if any(own.get(key) != value for key, value in normalized.items()):
                continue
            state = getattr(sandbox, "state", None)
            state = getattr(state, "value", state)
            listings.append(
                SandboxListing(
                    provider_resource_id=str(sandbox_id),
                    labels=own,
                    state=None if state is None else str(state),
                    created_at=_aware_time(
                        getattr(sandbox, "created_at", None)
                    ),
                    session_state=SandboxSessionState(
                        backend="daytona", data={"sandbox_id": str(sandbox_id)}
                    ),
                )
            )
        return listings

    def list_snapshots(self) -> list[SnapshotInfo]:
        """List every Daytona snapshot across all pages."""
        client = self._ensure_client(op="list_snapshots")
        snapshot_api = getattr(client, "snapshot", None)
        if snapshot_api is None or not callable(
            getattr(snapshot_api, "list", None)
        ):
            raise FeatureNotSupportedError(
                "This Daytona SDK version cannot list snapshots",
                backend="daytona",
                op="list_snapshots",
            )
        snapshots: list[SnapshotInfo] = []
        page = 1
        limit = 100
        max_pages = 1000
        while True:
            if page > max_pages:
                raise SandboxExecutionError(
                    "Daytona snapshot pagination exceeded safety limit.",
                    backend="daytona",
                    op="list_snapshots",
                )
            try:
                response = snapshot_api.list(page=page, limit=limit)
            except Exception as exc:
                raise _classify_daytona_error(exc, op="list_snapshots") from exc
            if isinstance(response, list):
                items = response
                total_pages: int | None = 1
            else:
                items = list(getattr(response, "items", None) or [])
                raw_total_pages = getattr(response, "total_pages", None)
                total_pages = (
                    raw_total_pages
                    if isinstance(raw_total_pages, int) and raw_total_pages > 0
                    else None
                )
            for item in items:
                snapshots.append(_snapshot_info(item, op="list_snapshots"))
            if total_pages is not None:
                if page >= total_pages:
                    break
            elif not items or len(items) < limit:
                break
            if not items:
                break
            page += 1
        return snapshots

    def check_get_snapshot_supported(self) -> None:
        """Raise :class:`FeatureNotSupportedError` unless ``snapshot.get`` exists."""
        self._require_snapshot_get_api(op="get_snapshot")

    def _require_snapshot_get_api(self, *, op: str) -> Any:
        client = self._ensure_client(op=op)
        snapshot_api = getattr(client, "snapshot", None)
        if snapshot_api is None or not callable(
            getattr(snapshot_api, "get", None)
        ):
            raise FeatureNotSupportedError(
                "This Daytona SDK version cannot get snapshots",
                backend="daytona",
                op=op,
            )
        return snapshot_api

    def get_snapshot(self, snapshot_id: str) -> SnapshotInfo:
        """Fetch one Daytona snapshot by name or id."""
        if not isinstance(snapshot_id, str) or not snapshot_id.strip():
            raise SandboxConfigurationError(
                "get_snapshot needs a snapshot id",
                backend="daytona",
                op="get_snapshot",
            )
        snapshot_api = self._require_snapshot_get_api(op="get_snapshot")
        try:
            item = snapshot_api.get(snapshot_id)
        except Exception as exc:
            raise _classify_daytona_error(exc, op="get_snapshot") from exc
        return _snapshot_info(item, op="get_snapshot")

    def create_snapshot(
        self,
        name: str,
        *,
        image: str | None = None,
        cpu: int | None = None,
        memory_mb: int | None = None,
        disk_mb: int | None = None,
        entrypoint: list[str] | None = None,
        backend_options: dict[str, Any] | None = None,
    ) -> SnapshotInfo:
        """Create a new Daytona snapshot from an OCI image."""
        if not isinstance(name, str) or not name.strip():
            raise SandboxConfigurationError(
                "create_snapshot requires a non-empty name",
                backend="daytona",
                op="create_snapshot",
            )
        if not isinstance(image, str) or not image.strip():
            raise SandboxConfigurationError(
                "Daytona create_snapshot requires a non-empty image",
                backend="daytona",
                op="create_snapshot",
            )
        if entrypoint is not None:
            if (
                isinstance(entrypoint, str)
                or not isinstance(entrypoint, (list, tuple))
                or not all(isinstance(part, str) for part in entrypoint)
            ):
                raise SandboxConfigurationError(
                    "entrypoint must be a list of strings",
                    backend="daytona",
                    op="create_snapshot",
                )

        options = dict(backend_options or {})
        resources_kwargs = _snapshot_resources_kwargs(
            cpu=cpu,
            memory_mb=memory_mb,
            disk_mb=disk_mb,
            options=options,
        )

        client = self._ensure_client(op="create_snapshot")
        snapshot_api = getattr(client, "snapshot", None)
        if snapshot_api is None or not callable(
            getattr(snapshot_api, "create", None)
        ):
            raise FeatureNotSupportedError(
                "This Daytona SDK version cannot create snapshots",
                backend="daytona",
                op="create_snapshot",
            )

        try:
            from daytona import (
                CreateSnapshotParams,  # type: ignore[import-untyped]
            )
        except ImportError:
            try:
                from daytona.common.snapshot import (  # type: ignore[import-untyped]
                    CreateSnapshotParams,
                )
            except ImportError as exc:
                raise FeatureNotSupportedError(
                    "This Daytona SDK version does not expose CreateSnapshotParams",
                    backend="daytona",
                    op="create_snapshot",
                ) from exc

        resources = None
        if resources_kwargs:
            from daytona.common.sandbox import (
                Resources,  # type: ignore[import-untyped]
            )

            resources = Resources(**resources_kwargs)

        param_kwargs: dict[str, Any] = {
            "name": name,
            "image": image,
        }
        if entrypoint is not None:
            param_kwargs["entrypoint"] = list(entrypoint)
        if resources is not None:
            param_kwargs["resources"] = resources
        if options:
            param_kwargs.update(options)

        params = CreateSnapshotParams(**param_kwargs)
        try:
            item = snapshot_api.create(params)
        except Exception as exc:
            raise _classify_daytona_error(exc, op="create_snapshot") from exc
        return _snapshot_info(item, op="create_snapshot")

    def delete_snapshot(self, snapshot_id: str) -> None:
        """Delete a Daytona snapshot; missing snapshots succeed idempotently."""
        if not isinstance(snapshot_id, str) or not snapshot_id.strip():
            raise SandboxConfigurationError(
                "delete_snapshot needs a snapshot id",
                backend="daytona",
                op="delete_snapshot",
            )
        client = self._ensure_client(op="delete_snapshot")
        snapshot_api = getattr(client, "snapshot", None)
        if snapshot_api is None or not callable(
            getattr(snapshot_api, "delete", None)
        ):
            raise FeatureNotSupportedError(
                "This Daytona SDK version cannot delete snapshots",
                backend="daytona",
                op="delete_snapshot",
            )
        try:
            try:
                snapshot_api.delete(snapshot_id)
            except AttributeError:
                # Some Daytona SDK versions expect a Snapshot object rather than a string.
                getter = getattr(snapshot_api, "get", None)
                if not callable(getter):
                    raise
                snapshot_obj = getter(snapshot_id)
                snapshot_api.delete(snapshot_obj)
        except Exception as exc:
            classified = _classify_daytona_error(exc, op="delete_snapshot")
            if isinstance(classified, SandboxNotFoundError):
                return
            raise classified from exc

    def create(self, config: SandboxConfig) -> DaytonaSession:
        self._ensure_client()
        keepalive_secs = _keepalive_option(config)
        metric_tags = _metric_tags_option(config)
        metric_tag_labels = _metric_tag_labels_option(config)

        # Unique to this create call.  If the call fails after Daytona has
        # already built the sandbox, this token is how we find the orphan.
        create_token = uuid.uuid4().hex
        create_kwargs = _create_kwargs(config)
        _check_dockerfile_context(config)
        # Validate here so a bad policy is a config error, not a create error.
        _network_params(config.network)

        try:
            params = _build_params(config, create_token=create_token)
            sandbox = self._client.create(params, **create_kwargs)
            if config.workdir:
                # process.exec(cwd=...) does not create the directory, so make
                # it once here.  Inside the try, so a failure is still reaped.
                sandbox.process.exec(f"mkdir -p {shlex.quote(config.workdir)}")
        except Exception as exc:
            cleanup = self._reap_orphan(create_token)
            raise _classify_daytona_error(
                exc, op="create", cleanup=cleanup
            ) from exc
        except BaseException:
            # KeyboardInterrupt / SystemExit: still reap, then propagate as-is.
            self._reap_orphan(create_token)
            raise

        return DaytonaSession(
            client=self._client,
            sandbox=sandbox,
            workdir=config.workdir,
            keepalive_secs=keepalive_secs,
            metric_tags=metric_tags,
            metric_tag_labels=metric_tag_labels,
        )

    def _reap_orphan(self, create_token: str) -> _CleanupReport:
        """Delete the sandbox a failed create may have left running.

        When the create request's HTTP response times out, the sandbox exists
        server-side -- started, and billing -- and only the reply was lost.  The
        Daytona SDK's exception carries no sandbox id: not as an attribute, not
        in the message, and not in ``__cause__`` (its ``intercept_errors``
        decorator re-raises ``from None``).  No caller above this layer can
        clean that up, so it has to happen here, using the create-token label
        ``_build_params`` stamped on the sandbox as the only remaining handle.

        Best effort by design: any failure here is logged and swallowed so it
        can never mask the creation error the caller actually needs to see.
        """
        try:
            from daytona import (
                ListSandboxesQuery,  # type: ignore[import-untyped]
            )

            query = ListSandboxesQuery(
                labels={_CREATE_TOKEN_LABEL: create_token}
            )
            # list() is a generator, so materialize it inside the guard.
            orphans = list(self._client.list(query))
        except Exception:
            logger.warning(
                "Could not search for a Daytona sandbox orphaned by a failed create "
                "(label %s=%s); it may still be running and billing.",
                _CREATE_TOKEN_LABEL,
                create_token,
                exc_info=True,
            )
            return _CleanupReport("unknown")

        if not orphans:
            return _CleanupReport("not_found")

        deleted_ids: list[str] = []
        unknown_id: str | None = None
        for orphan in orphans:
            orphan_id = getattr(orphan, "id", "<unknown>")
            try:
                self._client.delete(orphan)
            except Exception:
                logger.warning(
                    "Failed to delete Daytona sandbox %s orphaned by a failed create; delete it manually.",
                    orphan_id,
                    exc_info=True,
                )
                if unknown_id is None and orphan_id != "<unknown>":
                    unknown_id = str(orphan_id)
            else:
                deleted_ids.append(str(orphan_id))
                logger.warning(
                    "Deleted Daytona sandbox %s orphaned by a failed create.",
                    orphan_id,
                )
        if unknown_id is not None or len(deleted_ids) != len(orphans):
            return _CleanupReport("unknown", unknown_id)
        return _CleanupReport(
            "deleted", deleted_ids[0] if len(deleted_ids) == 1 else None
        )


def _aware_time(value: object) -> datetime | None:
    """Return a provider timestamp as an aware datetime (naive means UTC), or None."""
    if isinstance(value, str) and value.strip():
        try:
            value = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
    if not isinstance(value, datetime):
        return None
    return (
        value
        if value.tzinfo is not None
        else value.replace(tzinfo=timezone.utc)
    )


def _positive_int(value: Any, *, field_name: str, op: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise SandboxConfigurationError(
            f"{field_name} must be a positive integer, got {value!r}",
            backend="daytona",
            op=op,
        )
    return value


def _snapshot_resources_kwargs(
    *,
    cpu: int | None,
    memory_mb: int | None,
    disk_mb: int | None,
    options: dict[str, Any],
) -> dict[str, int]:
    """Convert snapshot resource inputs to Daytona ``Resources`` GiB kwargs."""
    op = "create_snapshot"
    resources: dict[str, int] = {}
    if cpu is not None:
        resources["cpu"] = _positive_int(cpu, field_name="cpu", op=op)
    if memory_mb is not None and "memory_gib" in options:
        raise SandboxConfigurationError(
            "Specify either memory_mb or backend_options['memory_gib'], not both",
            backend="daytona",
            op=op,
        )
    if memory_mb is not None:
        mb = _positive_int(memory_mb, field_name="memory_mb", op=op)
        resources["memory"] = math.ceil(mb / 1024)
    elif "memory_gib" in options:
        resources["memory"] = _positive_int(
            options.pop("memory_gib"),
            field_name="backend_options['memory_gib']",
            op=op,
        )
    if disk_mb is not None and "disk_gib" in options:
        raise SandboxConfigurationError(
            "Specify either disk_mb or backend_options['disk_gib'], not both",
            backend="daytona",
            op=op,
        )
    if disk_mb is not None:
        mb = _positive_int(disk_mb, field_name="disk_mb", op=op)
        resources["disk"] = math.ceil(mb / 1024)
    elif "disk_gib" in options:
        resources["disk"] = _positive_int(
            options.pop("disk_gib"),
            field_name="backend_options['disk_gib']",
            op=op,
        )
    return resources


def _snapshot_info(item: object, *, op: str) -> SnapshotInfo:
    """Normalize a Daytona snapshot object into :class:`SnapshotInfo`."""
    snapshot_id = getattr(item, "name", None) or getattr(item, "id", None)
    if not snapshot_id:
        raise SandboxExecutionError(
            "Daytona returned a snapshot without a name or id.",
            backend="daytona",
            op=op,
        )
    created = _aware_time(getattr(item, "created_at", None))
    updated = _aware_time(getattr(item, "updated_at", None))
    last_used = _aware_time(getattr(item, "last_used_at", None))
    raw_state = getattr(item, "state", None)
    raw_state = getattr(raw_state, "value", raw_state)
    state = None if raw_state is None else str(raw_state).lower()
    error_reason = getattr(item, "error_reason", None)
    details: dict[str, Any] = {
        "general": bool(getattr(item, "general", False)),
        "updated_at": updated.isoformat() if updated else None,
        "last_used_at": last_used.isoformat() if last_used else None,
        "error_reason": None if error_reason is None else str(error_reason),
    }
    return SnapshotInfo(
        snapshot_id=str(snapshot_id),
        backend="daytona",
        created_at=created.isoformat() if created else None,
        state=state,
        details=details,
    )


def _create_kwargs(config: SandboxConfig) -> dict:
    """Keyword arguments for ``Daytona.create()`` itself (not the params object)."""
    raw = config.backend_options.get(_CREATE_TIMEOUT_OPTION)
    if raw is None:
        return {}
    try:
        timeout = float(raw)
    except (TypeError, ValueError) as exc:
        raise SandboxConfigurationError(
            f"backend_options['{_CREATE_TIMEOUT_OPTION}'] must be a number of seconds, got {raw!r}",
            backend="daytona",
            op="create",
        ) from exc
    if timeout <= 0:
        raise SandboxConfigurationError(
            f"backend_options['{_CREATE_TIMEOUT_OPTION}'] must be positive; the Daytona SDK treats 0 as "
            "'no timeout at all', so pass a large finite value instead.",
            backend="daytona",
            op="create",
        )
    return {"timeout": timeout}


def _keepalive_option(config: SandboxConfig) -> float | None:
    """Return the keepalive interval from backend_options, or ``None``."""
    raw = config.backend_options.get(_KEEPALIVE_OPTION)
    if raw is None:
        return None
    if isinstance(raw, bool):
        raise SandboxConfigurationError(
            f"backend_options['{_KEEPALIVE_OPTION}'] must be a number of "
            f"seconds (0 disables), got {raw!r}",
            backend="daytona",
            op="create",
        )
    try:
        value = float(raw)
    except (TypeError, ValueError) as exc:
        raise SandboxConfigurationError(
            f"backend_options['{_KEEPALIVE_OPTION}'] must be a number of "
            f"seconds (0 disables), got {raw!r}",
            backend="daytona",
            op="create",
        ) from exc
    if value < 0 or not math.isfinite(value):
        raise SandboxConfigurationError(
            f"backend_options['{_KEEPALIVE_OPTION}'] must be >= 0, got {raw!r}",
            backend="daytona",
            op="create",
        )
    return value


def _metric_tags_option(config: SandboxConfig) -> dict[str, str] | None:
    raw = config.backend_options.get(_METRIC_TAGS_OPTION)
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise SandboxConfigurationError(
            f"backend_options['{_METRIC_TAGS_OPTION}'] must be a dict of "
            f"tag name to value, got {raw!r}",
            backend="daytona",
            op="create",
        )
    return {str(k): str(v) for k, v in raw.items()}


def _metric_tag_labels_option(
    config: SandboxConfig,
) -> dict[str, str] | None:
    """Return the tag-to-label mapping from backend_options, or ``None``."""
    raw = config.backend_options.get(_METRIC_TAG_LABELS_OPTION)
    if raw is None:
        return None
    if not isinstance(raw, dict) or not all(
        isinstance(k, str) and k and isinstance(v, str) and v
        for k, v in raw.items()
    ):
        raise SandboxConfigurationError(
            f"backend_options['{_METRIC_TAG_LABELS_OPTION}'] must be a dict "
            f"of metric tag name to sandbox label key, got {raw!r}",
            backend="daytona",
            op="create",
        )
    return dict(raw)


def _env_metric_tag_labels() -> dict[str, str] | None:
    """Parse ``tag=label,tag=label`` from the env var, or return ``None``.

    A malformed entry is logged and skipped; it never fails the caller.
    """
    raw = os.environ.get(_METRIC_TAG_LABELS_ENV)
    if not raw:
        return None
    mapping: dict[str, str] = {}
    for raw_entry in raw.split(","):
        entry = raw_entry.strip()
        if not entry:
            continue
        tag, sep, label = (part.strip() for part in entry.partition("="))
        if not sep or not tag or not label:
            logger.warning(
                "Ignoring %r in %s: expected tag=label",
                entry,
                _METRIC_TAG_LABELS_ENV,
            )
            continue
        mapping[tag] = label
    return mapping or None


def _env_keepalive_secs() -> float | None:
    """Return a valid interval from the env var, or ``None``."""
    raw = os.environ.get(_KEEPALIVE_ENV)
    if not raw:
        return None
    try:
        value = float(raw)
    except ValueError:
        logger.warning(
            "Ignoring %s=%r: not a number of seconds", _KEEPALIVE_ENV, raw
        )
        return None
    if value >= 0 and math.isfinite(value):
        return value
    logger.warning("Ignoring %s=%r: must be >= 0", _KEEPALIVE_ENV, raw)
    return None


def _resolve_keepalive_secs(explicit: float | None) -> float:
    """Return the explicit interval, else the env var, else the default."""
    if explicit is not None:
        return float(explicit)
    from_env = _env_keepalive_secs()
    return _DEFAULT_KEEPALIVE_SECS if from_env is None else from_env


def _sandbox_class(sandbox: object) -> str:
    """Return a coarse size class such as ``cpu2-mem4g``, or ``unknown``."""

    def num(name: str) -> float | None:
        value = getattr(sandbox, name, None)
        return (
            float(value)
            if isinstance(value, (int, float)) and not isinstance(value, bool)
            else None
        )

    cpu, memory, gpu = num("cpu"), num("memory"), num("gpu")
    if cpu is None and memory is None:
        return "unknown"
    parts = []
    if cpu is not None:
        parts.append(f"cpu{cpu:g}")
    if memory is not None:
        parts.append(f"mem{memory:g}g")
    if gpu:
        parts.append(f"gpu{gpu:g}")
    return "-".join(parts)


class _Keepalive:
    """Call ``refresh_activity()`` on a timer while one blocking call runs.

    Daytona resets its idle auto-stop clock on Toolbox calls but does not
    document whether a call still in flight counts, so a long blocking exec
    could be idle-stopped mid-run.  ``POST /sandbox/{id}/last-activity``
    (``Sandbox.refresh_activity``) resets the clock explicitly.

    Best effort and bounded: each refresh has a request timeout, failures are
    logged and never reach the exec, the thread gives up after a few failures
    in a row, and it is a daemon thread that stop() joins only briefly.
    """

    def __init__(
        self, sandbox: object, interval: float, on_refresh=None
    ) -> None:
        self._sandbox = sandbox
        self._interval = interval
        self._on_refresh = on_refresh
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.refreshes = 0
        self.failures = 0

    def __enter__(self) -> _Keepalive:
        refresh = getattr(self._sandbox, "refresh_activity", None)
        if self._interval > 0 and callable(refresh):
            self._thread = threading.Thread(
                target=self._run,
                args=(refresh,),
                name="daytona-keepalive",
                daemon=True,
            )
            self._thread.start()
        return self

    def __exit__(self, *exc_info) -> None:
        self._stop.set()
        if self._thread is not None:
            # A refresh in flight finishes on its own (it is bounded by
            # _KEEPALIVE_REQUEST_TIMEOUT_SECS); never hold up the exec result.
            self._thread.join(timeout=1.0)

    def _run(self, refresh) -> None:
        consecutive = 0
        while not self._stop.wait(self._interval):
            try:
                refresh(request_timeout=_KEEPALIVE_REQUEST_TIMEOUT_SECS)
            except Exception:  # noqa: BLE001 - never fail the exec
                self.failures += 1
                consecutive += 1
                logger.warning(
                    "Daytona keepalive refresh_activity failed for sandbox %s "
                    "(%d in a row)",
                    getattr(self._sandbox, "id", "<unknown>"),
                    consecutive,
                    exc_info=True,
                )
                if consecutive >= _KEEPALIVE_MAX_CONSECUTIVE_FAILURES:
                    logger.warning(
                        "Daytona keepalive giving up for this call after %d "
                        "failures in a row",
                        consecutive,
                    )
                    return
            else:
                consecutive = 0
                self.refreshes += 1
                if self._on_refresh is not None:
                    self._on_refresh()


def _check_dockerfile_context(config: SandboxConfig) -> None:
    """Reject a build context Daytona's declarative builder cannot use.

    ``Image.from_dockerfile`` resolves COPY sources against the Dockerfile's
    own directory and takes no separate context argument.
    """
    if not config.dockerfile or not config.context_dir:
        return
    dockerfile_dir = os.path.dirname(os.path.realpath(config.dockerfile))
    if os.path.realpath(config.context_dir) != dockerfile_dir:
        raise SandboxConfigurationError(
            "Daytona builds use the Dockerfile's directory as the build "
            "context; move the Dockerfile to the context root or omit "
            "context_dir.",
            backend="daytona",
            op="create",
        )


def _image_source(config: SandboxConfig) -> object | None:
    """Return a registry image name, a declarative Image, or ``None``."""
    if config.dockerfile:
        from daytona import Image  # type: ignore[import-untyped]

        return Image.from_dockerfile(config.dockerfile)
    return config.image


def _network_params(
    policy: NetworkPolicy | None, *, update: bool = False
) -> dict:
    """Map a policy onto Daytona's network fields.

    Daytona allow-lists take either domains or IPv4 CIDRs, not both.  A CIDR
    to a preview host opens every preview host, since they share proxy IPs;
    a domain allow-list filters on SNI and isolates correctly.
    """
    if policy is None or policy.mode == "public":
        # On update, False also clears a stored allow-list.
        return {"network_block_all": False} if update else {}
    if policy.mode == "none":
        return {"network_block_all": True}
    if policy.domains and policy.cidrs:
        raise SandboxConfigurationError(
            "Daytona cannot combine domain and CIDR allow-lists; use one",
            backend="daytona",
            op="set_network" if update else "create",
        )
    if policy.cidrs:
        for cidr in policy.cidrs:
            if ipaddress.ip_network(cidr, strict=False).version != 4:
                raise SandboxConfigurationError(
                    f"Daytona CIDR allow-lists take IPv4 only, got {cidr!r}",
                    backend="daytona",
                    op="set_network" if update else "create",
                )
        return {"network_allow_list": ",".join(policy.cidrs)}
    return {"domain_allow_list": ",".join(policy.domains)}


def _apply_lifecycle_defaults(common: dict) -> None:
    """Bound a sandbox whose caller set no lifecycle of its own.

    Daytona's documented 15-minute idle auto-stop is only the *SDK-side*
    description; the effective default is the organization's, which can be
    off.  Where it is off, a sandbox created with nothing set never stops,
    so the auto-delete and auto-archive timers (which only count while
    stopped) never start either, and a driver that dies without reaching
    destroy() (SIGKILL, OOM, a preempted VM) leaves it billing indefinitely.
    Each default below fills a field only when the caller passed nothing (or
    ``None``) for it, through timeout_secs or backend_options; an explicit
    value, including 0 ("disabled"), is kept as given.
    """
    # At most one of auto_stop_interval and auto_pause_interval may be
    # non-zero, so a caller who chose auto-pause gets no auto-stop default.
    if common.get("auto_stop_interval") is None and not common.get(
        "auto_pause_interval"
    ):
        common["auto_stop_interval"] = _DEFAULT_AUTO_STOP_MINUTES
    # ephemeral is itself an auto-delete setting (it forces 0), so either key
    # means the caller decided.
    if (
        common.get("auto_delete_interval") is None
        and common.get("ephemeral") is None
    ):
        common["auto_delete_interval"] = _DEFAULT_AUTO_DELETE_MINUTES
    if common.get("ttl_minutes") is None:
        common["ttl_minutes"] = _DEFAULT_TTL_MINUTES


def _build_params(config: SandboxConfig, *, create_token: str) -> object:
    """Build the appropriate Daytona params object for the config.

    Always returns a params object -- never ``None`` -- so the create-token
    label lands on every sandbox.  ``Daytona.create(params)`` with neither a
    snapshot nor an image behaves exactly like ``Daytona.create()``.
    """
    from daytona import (  # type: ignore[import-untyped]
        CreateSandboxFromImageParams,
        CreateSandboxFromSnapshotParams,
    )
    from daytona.common.sandbox import Resources  # type: ignore[import-untyped]

    # _LOCAL_OPTIONS are consumed by this backend (create_timeout targets
    # Daytona.create() itself), not the params object; leaving them in would
    # be silently swallowed (params ignore extra fields).
    options = {
        k: v
        for k, v in config.backend_options.items()
        if k not in _LOCAL_OPTIONS
    }

    common: dict = {}
    if config.env_vars:
        common["env_vars"] = config.env_vars
    common.update(_network_params(config.network))

    # timeout_secs is documented as the sandbox's max lifetime, and ttl_minutes
    # is the only absolute bound Daytona offers, so that is what it maps to.
    # The auto_* intervals cannot stand in.  Per
    # https://www.daytona.io/docs/en/sandboxes/#automated-lifecycle-management
    # auto_stop_interval is an *idle* timer (default 15 minutes) that "triggers
    # even if there are internal processes running", but its clock is reset by
    # every Toolbox API call -- which is what every exec, file read and file
    # write in this backend is.  A sandbox a driver polls every 10s therefore
    # never trips it.  auto_archive_interval, auto_delete_interval and
    # ephemeral only start counting once a sandbox is *stopped*, so they never
    # fire on one that never stops.  Nothing but ttl_minutes bounds it.
    #
    # But ttl_minutes (same page, #wall-clock-ttl) destroys the sandbox "in any
    # state: started, stopped, paused, or archived", counts wall-clock from
    # creation (snapshot pull and boot included), and is reset by no activity
    # at all.  That is a lifetime cap, not a recommendation, so it is set only
    # from a timeout_secs the caller actually asked for -- never from the
    # preset or dataclass default, which would silently kill running work at
    # 30 or 10 minutes.
    #
    # Rounded up, and floored at Daytona's 1-minute granularity, because
    # ttl_minutes=0 means "no TTL" -- the opposite of a sub-minute bound.
    if config.timeout_secs_explicit:
        common["ttl_minutes"] = max(1, math.ceil(config.timeout_secs / 60))
        # Disable Daytona's 15-minute default idle auto-stop so an explicit
        # lifetime (such as 24h / 86400s) is governed by ttl_minutes rather
        # than toolbox inactivity, unless the caller explicitly overrides
        # auto_stop_interval via idle_timeout_secs or backend_options.
        common["auto_stop_interval"] = 0

    if config.idle_timeout_secs is not None and not options.get(
        "auto_pause_interval"
    ):
        # Rounded up and floored at Daytona's 1-minute granularity, matching
        # ttl_minutes above (0 disables auto-stop in Daytona, so a positive
        # idle_timeout_secs must not round down to 0).  Skipped when
        # backend_options specifies a nonzero auto_pause_interval, since
        # Daytona permits at most one nonzero interval and backend_options wins.
        common["auto_stop_interval"] = max(
            1, math.ceil(config.idle_timeout_secs / 60)
        )
    if (
        config.delete_on_stop is not None
        and options.get("auto_delete_interval") is None
    ):
        # Skipped when backend_options explicitly sets auto_delete_interval,
        # because Daytona forces auto_delete_interval=0 whenever ephemeral=True
        # (and backend_options["ephemeral"] still applies below if given).
        common["ephemeral"] = config.delete_on_stop

    if config.name is not None:
        common["name"] = _normalize_name(config.name)

    if config.labels:
        common["labels"] = dict(config.labels)

    if options:
        # backend_options wins, as the documented escape hatch -- except that
        # env_vars and labels are merged rather than replaced, so a caller
        # adding one entry here cannot silently drop everything passed via
        # env_vars= or labels=, and ``None`` for a lifecycle key is treated as
        # unset so it cannot erase values derived from explicit timeout_secs.
        option_env = options.get("env_vars")
        option_labels = options.get("labels")
        for key, value in options.items():
            if value is None and key in _LIFECYCLE_OPTION_KEYS:
                continue
            common[key] = value
        if option_env and config.env_vars:
            common["env_vars"] = {**config.env_vars, **option_env}
        if config.labels and isinstance(option_labels, dict):
            common["labels"] = {**config.labels, **option_labels}

    # After backend_options, so a value the caller passed there always wins.
    _apply_lifecycle_defaults(common)

    # Normalize caller label values before stamping the internal create token.
    if isinstance(common.get("labels"), dict):
        common["labels"] = _normalize_labels(common["labels"])

    # Stamped after backend_options so a caller's labels can add to the reap
    # handle but never replace it.
    common["labels"] = {
        **(common.get("labels") or {}),
        _CREATE_TOKEN_LABEL: create_token,
    }

    image = _image_source(config)
    if image is not None:
        # Build resources if non-default cpu or memory is specified
        resources_kwargs: dict = {}
        if config.cpu != 1.0:
            resources_kwargs["cpu"] = max(1, int(config.cpu))
        if config.memory_mb != 1024:
            # Daytona SDK expects memory in GiB
            resources_kwargs["memory"] = math.ceil(config.memory_mb / 1024)
        if config.disk_mb is not None:
            # Daytona SDK expects disk in GiB
            resources_kwargs["disk"] = math.ceil(config.disk_mb / 1024)

        resources = Resources(**resources_kwargs) if resources_kwargs else None
        return CreateSandboxFromImageParams(
            image=image, resources=resources, **common
        )

    if config.snapshot_id:
        return CreateSandboxFromSnapshotParams(
            snapshot=config.snapshot_id, **common
        )

    return CreateSandboxFromSnapshotParams(**common)


class DaytonaSession:
    """One live Daytona sandbox.

    ``workdir`` is the working directory for shell commands, matching the
    Tensorlake backend's meaning of the field.  It does not apply to
    ``execute_code``, whose Daytona endpoint takes no working directory, nor
    to file paths, which Daytona resolves against the sandbox root.
    """

    def __init__(
        self,
        *,
        client: object,
        sandbox: object,
        workdir: str | None = None,
        keepalive_secs: float | None = None,
        metric_tags: dict[str, str] | None = None,
        metric_tag_labels: dict[str, str] | None = None,
    ) -> None:
        self._client = client
        self._sandbox: object = sandbox
        self._workdir = workdir
        # What session_state() persists: the explicit option, else an interval
        # taken from the env var, so a resume in a process with a different
        # (or no) env value keeps this session's interval.  Only the built-in
        # default is left out.
        self._keepalive_option = (
            float(keepalive_secs)
            if keepalive_secs is not None
            else _env_keepalive_secs()
        )
        self._keepalive_secs = _resolve_keepalive_secs(self._keepalive_option)
        self._metric_tags_option = metric_tags
        # Like the keepalive: the explicit mapping, else the env var's, is
        # what session_state() persists, so a resume reads the same labels.
        self._metric_tag_labels = (
            dict(metric_tag_labels)
            if metric_tag_labels is not None
            else _env_metric_tag_labels()
        )
        self._tags = self._build_tags(
            sandbox, metric_tags, self._metric_tag_labels
        )
        # Idle-gap tracking.  The clock starts when this session object is
        # made (just after create, or at resume) and moves on every activity
        # mark: a toolbox call starting or ending, and a successful keepalive.
        self._activity_lock = threading.Lock()
        self._last_activity = time.monotonic()
        self._max_gap = 0.0
        self._max_gap_emitted = False

    @staticmethod
    def _build_tags(
        sandbox: object,
        metric_tags: dict[str, str] | None,
        metric_tag_labels: dict[str, str] | None,
    ) -> dict[str, str]:
        tags = {"backend": "daytona", "sandbox_class": _sandbox_class(sandbox)}
        labels = getattr(sandbox, "labels", None)
        if isinstance(labels, dict):
            for tag, label in (metric_tag_labels or {}).items():
                if labels.get(label):
                    tags[tag] = str(labels[label])
        if "caller" not in tags and os.environ.get(_CALLER_ENV):
            tags["caller"] = os.environ[_CALLER_ENV]
        tags.update(metric_tags or {})
        return tags

    def _mark_activity(self) -> None:
        with self._activity_lock:
            self._last_activity = time.monotonic()

    def _record_gap(self, *, now: float | None = None) -> float:
        """Fold the gap since the last activity mark into the max; reset."""
        with self._activity_lock:
            # Read the clock under the lock, so a concurrent _mark_activity can
            # never store a newer stamp that this call then overwrites with a
            # stale one (which would move _last_activity backwards).
            now = time.monotonic() if now is None else now
            gap = max(0.0, now - self._last_activity)
            self._last_activity = now
            self._max_gap = max(self._max_gap, gap)
        return gap

    def _toolbox(self, op: str, fn, *, keepalive: bool = False):
        """Run one Toolbox API call with idle-gap tracking (and keepalive)."""
        # The gap is measured before the call but emitted after it, so a slow
        # metrics sink can never delay the call (and let the sandbox idle-stop
        # before it reaches Daytona).
        gap = self._record_gap()
        try:
            if keepalive:
                with _Keepalive(
                    self._sandbox,
                    self._keepalive_secs,
                    on_refresh=self._mark_activity,
                ):
                    return fn()
            return fn()
        finally:
            self._mark_activity()
            _metrics.emit(
                IDLE_GAP_METRIC,
                gap,
                {**self._tags, "op": op},
                log_level=logging.DEBUG,
            )

    @property
    def provider_resource_id(self) -> str | None:
        """Return Daytona's durable sandbox identifier when available."""
        value = getattr(self._sandbox, "id", None)
        return str(value) if value is not None else None

    @property
    def native(self) -> Any:
        """Return the Daytona SDK ``Sandbox`` object.

        Not portable: see ``Sandbox.native``.
        """
        return self._sandbox

    def execute_code(
        self, code: str, language: str = "python"
    ) -> SandboxResult:
        del language  # Unused; the Daytona code endpoint executes Python.
        try:
            response = self._toolbox(
                "execute_code",
                lambda: self._sandbox.process.code_run(code),
                keepalive=True,
            )
            raw_exit_code = getattr(response, "exit_code", None)
            return SandboxResult(
                stdout=getattr(response, "result", "") or "",
                stderr="",
                exit_code=_normalize_exit_code(raw_exit_code),
            )
        except Exception as exc:
            raise _classify_daytona_error(exc, op="execute") from exc

    def execute_command(
        self, command: str, args: list[str] | None = None
    ) -> SandboxResult:
        try:
            full_cmd = (
                command
                if not args
                else f"{command} {' '.join(shlex.quote(a) for a in args)}"
            )
            response = self._toolbox(
                "execute_command",
                lambda: self._sandbox.process.exec(full_cmd, cwd=self._workdir),
                keepalive=True,
            )
            raw_exit_code = getattr(response, "exit_code", None)
            return SandboxResult(
                stdout=getattr(response, "result", "") or "",
                stderr="",
                exit_code=_normalize_exit_code(raw_exit_code),
            )
        except Exception as exc:
            raise _classify_daytona_error(exc, op="execute") from exc

    def list_files(self, path: str = "/") -> list[FileInfo]:
        try:
            entries = self._toolbox(
                "list_files", lambda: self._sandbox.fs.list_files(path)
            )
            return [
                FileInfo(
                    path=getattr(e, "name", str(e)),
                    is_dir=getattr(e, "is_dir", False),
                    size=getattr(e, "size", None),
                )
                for e in entries
            ]
        except Exception as exc:
            raise _classify_daytona_error(exc, op="list_files") from exc

    def read_file(self, path: str) -> bytes:
        try:
            content = self._toolbox(
                "read_file", lambda: self._sandbox.fs.download_file(path)
            )
            return content if isinstance(content, bytes) else content.encode()
        except Exception as exc:
            raise _classify_daytona_error(exc, op="read_file") from exc

    def write_file(self, path: str, content: bytes | str) -> None:
        try:
            data = content if isinstance(content, bytes) else content.encode()
            self._toolbox(
                "write_file", lambda: self._sandbox.fs.upload_file(data, path)
            )
        except Exception as exc:
            raise _classify_daytona_error(exc, op="write_file") from exc

    def upload_file(self, local_path: str, remote_path: str) -> None:
        try:
            data = pathlib.Path(local_path).read_bytes()
        except (OSError, ValueError) as exc:
            raise SandboxExecutionError(
                f"Daytona upload_file failed reading local path: {exc}",
                backend="daytona",
                op="upload_file",
            ) from exc
        try:
            self._toolbox(
                "upload_file",
                lambda: self._sandbox.fs.upload_file(data, remote_path),
            )
        except Exception as exc:
            raise _classify_daytona_error(exc, op="upload_file") from exc

    def download_file(self, remote_path: str, local_path: str) -> None:
        try:
            data = self._toolbox(
                "download_file",
                lambda: self._sandbox.fs.download_file(remote_path),
            )
            content = data if isinstance(data, bytes) else data.encode()
        except Exception as exc:
            raise _classify_daytona_error(exc, op="download_file") from exc
        try:
            pathlib.Path(local_path).write_bytes(content)
        except (OSError, ValueError) as exc:
            raise SandboxExecutionError(
                f"Daytona download_file failed writing local path: {exc}",
                backend="daytona",
                op="download_file",
            ) from exc

    def expose_port(self, port: int) -> ExposedPort:
        """Return the port's preview link; the sandbox stays private.

        A private sandbox answers 401 unless the request carries the preview
        token, so the token goes in the returned headers.
        """
        try:
            link = self._sandbox.get_preview_link(port)
        except Exception as exc:
            raise _classify_daytona_error(exc, op="expose_port") from exc
        token = getattr(link, "token", None)
        headers = {"X-Daytona-Preview-Token": token} if token else {}
        return ExposedPort(port=port, url=link.url, headers=headers)

    def set_network(self, policy: NetworkPolicy) -> None:
        params = _network_params(policy, update=True)
        try:
            self._sandbox.update_network_settings(**params)
        except Exception as exc:
            raise _classify_daytona_error(exc, op="set_network") from exc

    def snapshot(self) -> SnapshotInfo:
        raise FeatureNotSupportedError(
            "Snapshots are not supported by the Daytona backend via this SDK"
        )

    def session_state(self) -> dict:
        sandbox_id = getattr(self._sandbox, "id", None)
        if sandbox_id is None:
            raise FeatureNotSupportedError(
                "Daytona sandbox object exposes no id; cannot serialize"
            )
        state = {"sandbox_id": str(sandbox_id)}
        if self._workdir:
            # Carried across resume so the working directory isn't dropped there
            # either.
            state["workdir"] = self._workdir
        if self._keepalive_option is not None:
            state[_KEEPALIVE_OPTION] = self._keepalive_option
        if self._metric_tags_option:
            state[_METRIC_TAGS_OPTION] = dict(self._metric_tags_option)
        # `is not None`, so an explicit empty mapping is carried too and a
        # resume does not fall back to the environment's mapping.
        if self._metric_tag_labels is not None:
            state[_METRIC_TAG_LABELS_OPTION] = dict(self._metric_tag_labels)
        return state

    def destroy(self, *, timeout: float | None = None) -> None:
        max_gap: float | None = None
        if self._sandbox is not None:
            with self._activity_lock:
                if not self._max_gap_emitted:
                    # The time from the last activity to destroy() is idle time
                    # the sandbox really spent, so it counts toward the max.
                    # Emitted once, even if a failed destroy() is retried.
                    self._max_gap_emitted = True
                    now = time.monotonic()
                    gap = max(0.0, now - self._last_activity)
                    self._last_activity = now
                    self._max_gap = max(self._max_gap, gap)
                    max_gap = self._max_gap
        try:
            if self._sandbox and self._client:
                if _accepts_timeout(self._client.delete):
                    self._client.delete(
                        self._sandbox,
                        timeout=0 if timeout is None else timeout,
                    )
                else:
                    self._client.delete(self._sandbox)
        except Exception as exc:
            raise _classify_daytona_error(exc, op="destroy") from exc
        finally:
            # After the delete, so a slow metrics sink cannot hold up cleanup.
            if max_gap is not None:
                _metrics.emit(MAX_IDLE_GAP_METRIC, max_gap, self._tags)
        self._sandbox = None


# -- Bounded control ---------------------------------------------------------

_DAYTONA_RUNNING_STATES = frozenset({"started", "running"})
_DAYTONA_PENDING_STATES = frozenset(
    {
        "creating",
        "starting",
        "pending",
        "resuming",
        "restoring",
        "building_snapshot",
        "pulling_snapshot",
    }
)
_DAYTONA_TRANSITIONAL_STATES = frozenset(
    {
        "stopping",
        "archiving",
        "destroying",
    }
)
_DAYTONA_FAILURE_STATES = frozenset({"error", "build_failed", "failed"})
_DAYTONA_TERMINAL_STATES = _DAYTONA_FAILURE_STATES | frozenset(
    {
        "stopped",
        "archived",
        "destroyed",
        "terminated",
        "deleted",
    }
)
_DAYTONA_OOM_TOKENS = ("oom", "out of memory", "oomkilled", "oom_killed")


def _normalize_exit_code(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return int(value)
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _checked_control_timeout(timeout: object, *, op: str) -> float:
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise SandboxConfigurationError(
            "timeout must be a finite number greater than 0",
            backend="daytona",
            op=op,
        )
    return float(timeout)


def _run_bounded(fn: Callable[[], T], *, timeout: float, op: str) -> T:
    """Run *fn* in a daemon thread and raise ``SandboxTimeoutError`` on timeout.

    Unlike ``ThreadPoolExecutor.__exit__(wait=True)``, this never blocks
    waiting for a hung provider call once *timeout* has elapsed.
    """
    done = threading.Event()
    result: dict[str, Any] = {}

    def _runner() -> None:
        try:
            result["value"] = fn()
        except BaseException as exc:  # noqa: BLE001
            result["error"] = exc
        finally:
            done.set()

    thread = threading.Thread(
        target=_runner, name=f"daytona-control-{op}", daemon=True
    )
    thread.start()
    if not done.wait(timeout=timeout):
        raise SandboxTimeoutError(
            f"Daytona control {op} timed out after {timeout:g}s",
            backend="daytona",
            op=op,
            retryable=True,
            outcome=ErrorOutcome.UNKNOWN,
        )
    if "error" in result:
        raise result["error"]
    return result["value"]


def _normalize_daytona_state(raw_state: Any) -> str | None:
    if raw_state is None:
        return None
    val = getattr(raw_state, "value", None)
    if isinstance(val, str) and val.strip():
        return val.strip().lower()
    name = getattr(raw_state, "name", None)
    if isinstance(name, str) and name.strip():
        return name.strip().lower()
    if isinstance(raw_state, str) and raw_state.strip():
        return raw_state.strip().lower()
    text = str(raw_state).strip().lower()
    return text or None


def _extract_daytona_end(sandbox: Any) -> SandboxEnd | None:
    """Extract normalized termination details from a Daytona sandbox object."""
    state_str = _normalize_daytona_state(getattr(sandbox, "state", None))
    if (
        state_str in _DAYTONA_RUNNING_STATES
        or state_str in _DAYTONA_PENDING_STATES
        or state_str in _DAYTONA_TRANSITIONAL_STATES
        or state_str == "unknown"
    ):
        return None

    exit_code = _normalize_exit_code(getattr(sandbox, "exit_code", None))
    raw_reason = getattr(sandbox, "error_reason", None) or ""
    message = str(raw_reason).strip()

    if state_str is None:
        if exit_code is None and not message:
            return None
        status = (
            "FAILURE"
            if (message or (exit_code is not None and exit_code != 0))
            else "STOPPED"
        )
    elif state_str in _DAYTONA_FAILURE_STATES:
        status = "FAILURE"
    elif state_str in _DAYTONA_TERMINAL_STATES:
        status = state_str.upper()
    else:
        return None

    lower_msg = message.lower()
    oom_suspected = status == "FAILURE" and (
        exit_code == 137 or any(tok in lower_msg for tok in _DAYTONA_OOM_TOKENS)
    )
    return SandboxEnd(
        status=status,
        exit_code=exit_code,
        message=message,
        oom_suspected=oom_suspected,
    )


class DaytonaControl:
    """Synchronous bounded control client for Daytona sandboxes.

    Every call executes in a daemon thread bounded by ``timeout`` so a hung
    SDK call raises :class:`SandboxTimeoutError` promptly without waiting in
    ``ThreadPoolExecutor.__exit__(wait=True)``.
    """

    def __init__(self, daytona_client: DaytonaClient) -> None:
        self._daytona_client = daytona_client
        self._closed = False

    def close(self) -> None:
        """Close this control handle (does not close the parent client)."""
        self._closed = True

    def __enter__(self) -> DaytonaControl:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def _with_sandbox(
        self,
        sandbox_id: str,
        *,
        op: str,
        timeout: float,
        action: Callable[[Any, Any], T],
    ) -> T:
        timeout_val = _checked_control_timeout(timeout, op=op)
        if not isinstance(sandbox_id, str) or not sandbox_id.strip():
            raise SandboxConfigurationError(
                f"{op} requires a non-empty sandbox_id",
                backend="daytona",
                op=op,
            )
        sandbox_ref: list[Any] = []

        def _call() -> T:
            client = self._daytona_client._ensure_client(op=op)
            getter = getattr(client, "get", None) or getattr(
                client, "find_one", None
            )
            if getter is None:
                raise FeatureNotSupportedError(
                    "This Daytona SDK version has no get()/find_one(); "
                    "cannot attach by id",
                    backend="daytona",
                    op=op,
                )
            sandbox = getter(sandbox_id)
            sandbox_ref.append(sandbox)
            return action(client, sandbox)

        try:
            return _run_bounded(_call, timeout=timeout_val, op=op)
        except SandboxError:
            raise
        except Exception as exc:
            err = _classify_daytona_error(
                exc, op=op, sandbox_attached=bool(sandbox_ref)
            )
            if (
                isinstance(err, SandboxNotFoundError)
                and sandbox_ref
                and "end" not in err.context
            ):
                end_info = _extract_daytona_end(sandbox_ref[0])
                if end_info is not None:
                    err.context["end"] = end_info
            raise err from exc

    def read_file(
        self, sandbox_id: str, path: str, *, timeout: float = 30.0
    ) -> bytes:
        def _action(_client: Any, sandbox: Any) -> bytes:
            content = sandbox.fs.download_file(path)
            if isinstance(content, bytes):
                return content
            if isinstance(content, str):
                return content.encode("utf-8")
            return bytes(content)

        return self._with_sandbox(
            sandbox_id, op="read_file", timeout=timeout, action=_action
        )

    def write_file(
        self, sandbox_id: str, path: str, data: bytes, *, timeout: float = 30.0
    ) -> None:
        payload = data if isinstance(data, bytes) else bytes(data)

        def _action(_client: Any, sandbox: Any) -> None:
            sandbox.fs.upload_file(payload, path)

        self._with_sandbox(
            sandbox_id, op="write_file", timeout=timeout, action=_action
        )

    def list_files(
        self, sandbox_id: str, path: str = "/", *, timeout: float = 30.0
    ) -> list[str]:
        def _action(_client: Any, sandbox: Any) -> list[str]:
            entries = sandbox.fs.list_files(path)
            return [
                e if isinstance(e, str) else str(getattr(e, "name", e))
                for e in entries
            ]

        return self._with_sandbox(
            sandbox_id, op="list_files", timeout=timeout, action=_action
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
        del wait  # Daytona process.exec runs synchronously to completion.
        full_cmd = (
            command
            if not args
            else f"{command} {' '.join(shlex.quote(a) for a in args)}"
        )

        def _action(_client: Any, sandbox: Any) -> SandboxResult:
            response = sandbox.process.exec(full_cmd)
            raw_exit_code = getattr(response, "exit_code", None)
            stdout = (
                (getattr(response, "result", "") or "")
                if capture_output
                else ""
            )
            return SandboxResult(
                stdout=stdout,
                stderr="",
                exit_code=_normalize_exit_code(raw_exit_code),
            )

        return self._with_sandbox(
            sandbox_id, op="execute_command", timeout=timeout, action=_action
        )

    def terminate(
        self, sandbox_id: str, *, timeout: float = 30.0, wait: bool = False
    ) -> None:
        del wait  # Daytona client.delete removes the sandbox directly.

        def _action(client: Any, sandbox: Any) -> None:
            client.delete(sandbox)

        self._with_sandbox(
            sandbox_id, op="terminate", timeout=timeout, action=_action
        )

    def poll(self, sandbox_id: str, *, timeout: float = 30.0) -> int | None:
        def _action(_client: Any, sandbox: Any) -> int | None:
            end_info = _extract_daytona_end(sandbox)
            if end_info is None:
                return None
            if end_info.exit_code is not None:
                return end_info.exit_code
            return 1 if end_info.status == "FAILURE" else 0

        return self._with_sandbox(
            sandbox_id, op="poll", timeout=timeout, action=_action
        )

    def end(
        self, sandbox_id: str, *, timeout: float = 5.0
    ) -> SandboxEnd | None:
        def _action(_client: Any, sandbox: Any) -> SandboxEnd | None:
            return _extract_daytona_end(sandbox)

        return self._with_sandbox(
            sandbox_id, op="end", timeout=timeout, action=_action
        )

    def is_scheduled(
        self,
        sandbox_id: str,
        *,
        timeout: float = 40.0,
        probe_timeout: float = 10.0,
    ) -> bool | None:
        timeout_val = _checked_control_timeout(timeout, op="is_scheduled")
        probe_timeout_val = _checked_control_timeout(
            probe_timeout, op="is_scheduled"
        )
        effective_timeout = min(timeout_val, probe_timeout_val)

        def _action(_client: Any, sandbox: Any) -> bool | None:
            state_str = _normalize_daytona_state(
                getattr(sandbox, "state", None)
            )
            if state_str in _DAYTONA_RUNNING_STATES:
                return True
            if (
                state_str in _DAYTONA_PENDING_STATES
                or state_str in _DAYTONA_TRANSITIONAL_STATES
                or state_str in _DAYTONA_TERMINAL_STATES
            ):
                return False
            return None

        return self._with_sandbox(
            sandbox_id,
            op="is_scheduled",
            timeout=effective_timeout,
            action=_action,
        )


class AsyncDaytonaControl:
    """Asynchronous wrapper around :class:`DaytonaControl`."""

    def __init__(self, daytona_client: DaytonaClient) -> None:
        self._sync = DaytonaControl(daytona_client)

    async def aclose(self) -> None:
        """Close this control handle (does not close the parent client)."""
        self._sync.close()

    async def __aenter__(self) -> AsyncDaytonaControl:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self.aclose()

    async def _call(
        self,
        fn: Callable[..., T],
        *args: Any,
        op: str,
        timeout: float,
        **kwargs: Any,
    ) -> T:
        timeout_val = _checked_control_timeout(timeout, op=op)
        try:
            return await asyncio.wait_for(
                asyncio.to_thread(fn, *args, timeout=timeout_val, **kwargs),
                timeout=timeout_val,
            )
        except SandboxError:
            raise
        except asyncio.TimeoutError as exc:
            raise SandboxTimeoutError(
                f"Daytona control {op} timed out after {timeout_val:g}s",
                backend="daytona",
                op=op,
                retryable=True,
                outcome=ErrorOutcome.UNKNOWN,
            ) from exc

    async def read_file(
        self, sandbox_id: str, path: str, *, timeout: float = 30.0
    ) -> bytes:
        return await self._call(
            self._sync.read_file,
            sandbox_id,
            path,
            op="read_file",
            timeout=timeout,
        )

    async def write_file(
        self, sandbox_id: str, path: str, data: bytes, *, timeout: float = 30.0
    ) -> None:
        await self._call(
            self._sync.write_file,
            sandbox_id,
            path,
            data,
            op="write_file",
            timeout=timeout,
        )

    async def list_files(
        self, sandbox_id: str, path: str = "/", *, timeout: float = 30.0
    ) -> list[str]:
        return await self._call(
            self._sync.list_files,
            sandbox_id,
            path,
            op="list_files",
            timeout=timeout,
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
        return await self._call(
            self._sync.execute_command,
            sandbox_id,
            command,
            args=list(args) if args is not None else None,
            capture_output=capture_output,
            wait=wait,
            op="execute_command",
            timeout=timeout,
        )

    async def terminate(
        self, sandbox_id: str, *, timeout: float = 30.0, wait: bool = False
    ) -> None:
        await self._call(
            self._sync.terminate,
            sandbox_id,
            wait=wait,
            op="terminate",
            timeout=timeout,
        )

    async def poll(
        self, sandbox_id: str, *, timeout: float = 30.0
    ) -> int | None:
        return await self._call(
            self._sync.poll,
            sandbox_id,
            op="poll",
            timeout=timeout,
        )

    async def end(
        self, sandbox_id: str, *, timeout: float = 5.0
    ) -> SandboxEnd | None:
        return await self._call(
            self._sync.end,
            sandbox_id,
            op="end",
            timeout=timeout,
        )

    async def is_scheduled(
        self,
        sandbox_id: str,
        *,
        timeout: float = 40.0,
        probe_timeout: float = 10.0,
    ) -> bool | None:
        return await self._call(
            self._sync.is_scheduled,
            sandbox_id,
            probe_timeout=probe_timeout,
            op="is_scheduled",
            timeout=timeout,
        )


def _accepts_timeout(fn: Any) -> bool:
    """Return True if *fn* declares an explicit keyword-capable ``timeout`` parameter."""
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False
    param = params.get("timeout")
    return param is not None and param.kind in (
        inspect.Parameter.POSITIONAL_OR_KEYWORD,
        inspect.Parameter.KEYWORD_ONLY,
    )
