"""Daytona sandbox backend."""

from __future__ import annotations

import ipaddress
import logging
import math
import os
import pathlib
import shlex
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from bespokelabs.sandbox.exceptions import (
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
    SandboxQuotaError,
    SandboxRateLimitError,
    SandboxTimeoutError,
)
from bespokelabs.sandbox.types import (
    BackendCapabilities,
    ExposedPort,
    FileInfo,
    NetworkPolicy,
    SandboxConfig,
    SandboxListing,
    SandboxResult,
    SandboxSessionState,
    SnapshotInfo,
)

logger = logging.getLogger(__name__)

# Label stamped on every sandbox this backend creates, carrying a token unique
# to the create call.  Daytona filters on labels server-side, so this token is
# the only handle we have on a sandbox whose create call failed *after* the
# server had already built it.
_CREATE_TOKEN_LABEL = "bespokelabs.sandbox/create-token"

# backend_options key that overrides the deadline passed to Daytona.create().
_CREATE_TIMEOUT_OPTION = "create_timeout"


@dataclass(frozen=True)
class _CleanupReport:
    status: str
    provider_resource_id: str | None = None


def _classify_daytona_error(
    exc: Exception,
    *,
    op: str,
    cleanup: _CleanupReport | None = None,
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
    common = {
        "backend": "daytona",
        "op": op,
        "context": context,
        "outcome": outcome,
    }
    lower = str(exc).lower()
    if isinstance(
        exc, (DaytonaAuthenticationError, DaytonaForbiddenError)
    ) or provider_status in (401, 403):
        return SandboxAuthenticationError(
            "Daytona authentication failed.", **common
        )
    if (
        provider_status == 409
        or "already exists" in lower
        or "conflict" in lower
    ):
        return SandboxConflictError(
            f"Daytona {op} conflicted with an existing resource.", **common
        )
    if isinstance(exc, DaytonaNotFoundError) or provider_status == 404:
        return SandboxNotFoundError(
            f"Daytona resource was not found during {op}.", **common
        )
    if (
        isinstance(exc, DaytonaRateLimitError)
        or provider_status == 429
        or "rate limit" in lower
        or "too many requests" in lower
    ):
        return SandboxRateLimitError(
            f"Daytona {op} was rate limited.",
            retryable=outcome is ErrorOutcome.FAILED,
            **common,
        )
    if "quota" in lower or "limit exceeded" in lower:
        return SandboxQuotaError(f"Daytona {op} exceeded quota.", **common)
    if provider_status == 503 or "capacity" in lower or "insufficient" in lower:
        return SandboxCapacityError(
            f"Daytona {op} has no available capacity.",
            retryable=outcome is ErrorOutcome.FAILED,
            **common,
        )
    if isinstance(
        exc, (DaytonaTimeoutError, TimeoutError)
    ) or provider_status in (408, 504):
        return SandboxTimeoutError(
            f"Daytona {op} timed out.",
            retryable=outcome is ErrorOutcome.FAILED,
            **common,
        )
    if isinstance(exc, (DaytonaConnectionError, ConnectionError)) or (
        isinstance(provider_status, int) and 500 <= provider_status < 600
    ):
        return SandboxConnectionError(
            f"Daytona {op} connection failed.",
            retryable=outcome is ErrorOutcome.FAILED,
            **common,
        )
    if op == "create":
        # Preserve the historical local-library message for opaque/older SDK
        # failures. The hosted API never serializes this provider text.
        return SandboxCreationError(
            f"Failed to create Daytona sandbox: {exc}", **common
        )
    return SandboxExecutionError(f"Daytona {op} failed.", **common)


class DaytonaClient:
    """Factory for Daytona sandboxes.

    The authenticated SDK client is built on first create() (reading
    DAYTONA_* env vars at that point) and reused for every session
    created through this client.
    """

    capabilities = BackendCapabilities(
        dockerfile=True,
        network_modes=frozenset({"public", "none", "allowlist"}),
        network_option_keys=frozenset(
            {"network_block_all", "network_allow_list", "domain_allow_list"}
        ),
        expose_port=True,
        resource_usage=True,
        image_based=True,
        docker=True,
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
        return DaytonaSession(
            client=client, sandbox=sandbox, workdir=data.get("workdir")
        )

    def list_sandboxes(self, labels: dict[str, str]) -> list[SandboxListing]:
        """Every sandbox, in any state, that carries all of *labels*.

        Daytona filters on labels server-side and the SDK's ``list()`` pages
        through every result.  A sandbox whose own labels do not match is
        dropped rather than trusted, and any failure raises instead of
        returning part of the list.
        """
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
            found = list(client.list(ListSandboxesQuery(labels=dict(labels))))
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
            if any(own.get(key) != value for key, value in labels.items()):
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

    def get_snapshot(self, snapshot_id: str) -> SnapshotInfo:
        """Fetch one Daytona snapshot by name or id."""
        if not isinstance(snapshot_id, str) or not snapshot_id.strip():
            raise SandboxConfigurationError(
                "get_snapshot needs a snapshot id",
                backend="daytona",
                op="get_snapshot",
            )
        client = self._ensure_client(op="get_snapshot")
        snapshot_api = getattr(client, "snapshot", None)
        if snapshot_api is None or not callable(
            getattr(snapshot_api, "get", None)
        ):
            raise FeatureNotSupportedError(
                "This Daytona SDK version cannot get snapshots",
                backend="daytona",
                op="get_snapshot",
            )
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
            client=self._client, sandbox=sandbox, workdir=config.workdir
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

    # _CREATE_TIMEOUT_OPTION targets Daytona.create(), not the params object;
    # leaving it in would be silently swallowed (params ignore extra fields).
    options = {
        k: v
        for k, v in config.backend_options.items()
        if k != _CREATE_TIMEOUT_OPTION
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
        # auto_stop_interval via backend_options.
        common["auto_stop_interval"] = 0

    if config.labels:
        common["labels"] = dict(config.labels)

    if options:
        # backend_options wins, as the documented escape hatch -- except that
        # env_vars and labels are merged rather than replaced, so a caller
        # adding one entry here cannot silently drop everything passed via
        # env_vars= or labels=.
        option_env = options.get("env_vars")
        option_labels = options.get("labels")
        common.update(options)
        if option_env and config.env_vars:
            common["env_vars"] = {**config.env_vars, **option_env}
        if config.labels and isinstance(option_labels, dict):
            common["labels"] = {**config.labels, **option_labels}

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
        self, *, client: object, sandbox: object, workdir: str | None = None
    ) -> None:
        self._client = client
        self._sandbox: object = sandbox
        self._workdir = workdir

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
            response = self._sandbox.process.code_run(code)
            return SandboxResult(
                stdout=getattr(response, "result", "") or "",
                stderr="",
                exit_code=getattr(response, "exit_code", 0) or 0,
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
            response = self._sandbox.process.exec(full_cmd, cwd=self._workdir)
            return SandboxResult(
                stdout=getattr(response, "result", "") or "",
                stderr="",
                exit_code=getattr(response, "exit_code", 0) or 0,
            )
        except Exception as exc:
            raise _classify_daytona_error(exc, op="execute") from exc

    def list_files(self, path: str = "/") -> list[FileInfo]:
        try:
            entries = self._sandbox.fs.list_files(path)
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
            content = self._sandbox.fs.download_file(path)
            return content if isinstance(content, bytes) else content.encode()
        except Exception as exc:
            raise _classify_daytona_error(exc, op="read_file") from exc

    def write_file(self, path: str, content: bytes | str) -> None:
        try:
            data = content if isinstance(content, bytes) else content.encode()
            self._sandbox.fs.upload_file(data, path)
        except Exception as exc:
            raise _classify_daytona_error(exc, op="write_file") from exc

    def upload_file(self, local_path: str, remote_path: str) -> None:
        try:
            data = pathlib.Path(local_path).read_bytes()
            self._sandbox.fs.upload_file(data, remote_path)
        except Exception as exc:
            raise _classify_daytona_error(exc, op="upload_file") from exc

    def download_file(self, remote_path: str, local_path: str) -> None:
        try:
            data = self._sandbox.fs.download_file(remote_path)
            content = data if isinstance(data, bytes) else data.encode()
            pathlib.Path(local_path).write_bytes(content)
        except Exception as exc:
            raise _classify_daytona_error(exc, op="download_file") from exc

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
        return state

    def destroy(self) -> None:
        try:
            if self._sandbox and self._client:
                self._client.delete(self._sandbox)
        except Exception as exc:
            raise _classify_daytona_error(exc, op="destroy") from exc
        self._sandbox = None
