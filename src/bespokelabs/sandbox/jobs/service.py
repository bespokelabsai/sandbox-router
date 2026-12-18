"""Tenant-authorized durable native jobs, independent of HTTP wiring."""

from __future__ import annotations

import copy
import inspect
import json
import logging
import math
import queue
import threading
import time
import uuid
from dataclasses import asdict, replace
from datetime import datetime, timezone
from decimal import Decimal
from typing import (
    Any,
    Callable,
    Collection,
    Iterable,
    Iterator,
    Mapping,
    Sequence,
)

from bespokelabs.sandbox import pricing
from bespokelabs.sandbox.authority.approvals import parse_gpu_spec
from bespokelabs.sandbox.authority.errors import (
    AuthorizationError,
    ConflictError,
    ControlPlaneError,
)
from bespokelabs.sandbox.authority.models import Principal
from bespokelabs.sandbox.common.cost_tracking import extract_shape
from bespokelabs.sandbox.common.filesets import (
    FILE_SETS_ENV_VAR,
    check_no_path_conflicts,
    wrap_command_with_file_set_staging,
)
from bespokelabs.sandbox.common.usage import DEFAULT_USAGE_LIMIT
from bespokelabs.sandbox.exceptions import (
    ErrorOutcome,
    FeatureNotSupportedError,
    SandboxError,
)
from bespokelabs.sandbox.types import JobSpec, JobState

from .interfaces import JobRepository
from .models import (
    DEFAULT_FAILURE_REASONS,
    DEFAULT_LIST_LIMIT,
    DEFAULT_STREAM_MAX_DURATION_SECS,
    MAX_LOG_BYTES,
    MAX_SERVER_WAIT_SECS,
    MAX_STREAM_DURATION_SECS,
    STREAM_CHUNK_BYTES,
    CancellationUnavailable,
    ConfiguredJobBinding,
    HostedJob,
    HostedJobAdapter,
    JobBinding,
    JobCapLimits,
    JobCapReservation,
    JobObservation,
    JobPhase,
    JobPlacement,
    ObservationConfidence,
    OwnershipConflict,
    ProviderMissing,
    adapter_failure_reasons,
    adapter_reserved_options,
    bounded_log_text,
    bounded_tail,
    bounded_task_summary,
)
from .secrets import (
    DEFAULT_EPHEMERAL_SECRET_PREFIX,
    EPHEMERAL_SECRET_ENV_VAR,
    SecretStore,
    adapter_supports_ephemeral_secret,
    normalize_secret_ref,
    secret_name_for_job,
    validate_ephemeral_secret,
    validate_secret_prefix,
)

logger = logging.getLogger(__name__)

_TERMINAL = {JobState.SUCCEEDED, JobState.FAILED, JobState.CANCELLED}
_STREAM_CHUNK = object()
_STREAM_DONE = object()
_STREAM_ERROR = object()
_MAX_CONCURRENT_LOG_STREAMS = 64
_LOG_STREAM_SLOTS = threading.BoundedSemaphore(_MAX_CONCURRENT_LOG_STREAMS)


def _accepts_kwarg(target: object, name: str) -> bool:
    """Return True if *target* accepts a keyword argument named *name*."""
    try:
        params = inspect.signature(target).parameters  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return False
    param = params.get(name)
    if param is not None and param.kind in (
        inspect.Parameter.POSITIONAL_OR_KEYWORD,
        inspect.Parameter.KEYWORD_ONLY,
    ):
        return True
    return any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())


def _accepts_stop_event(streamer: object) -> bool:
    """Return True if *streamer* accepts a ``stop_event`` keyword argument."""
    return _accepts_kwarg(streamer, "stop_event")


def _job_task_count(spec: JobSpec) -> int:
    raw = spec.backend_options.get("task_count")
    if type(raw) is int and raw > 0:
        return raw
    return 1


_EXTERNAL_COST_BACKENDS = frozenset({"kubernetes", "ray"})


def default_job_hourly_rate(
    binding: JobBinding, spec: JobSpec
) -> Decimal | None:
    """Estimate per-task hourly USD rate from bundled pricing, or ``None``.

    Returns ``None`` when the backend is absent from bundled pricing, when the
    backend's bundled rates are zero placeholder entries for externally billed
    clusters (such as ``kubernetes`` or ``ray``), or when GPUs are requested
    without a configured GPU hourly rate, so spend-capped submissions fail
    closed instead of being treated as free.
    """
    info = pricing.get_backend_pricing(binding.backend)
    if info is None:
        return None
    gpu_type, gpus_per_task = parse_gpu_spec(spec.gpu)
    if gpus_per_task > 0:
        unit_gpu_rate = pricing.lookup_gpu_hourly_rate(
            info, gpu_type, tier="sandbox"
        )
        if unit_gpu_rate is None:
            return None
        gpu_rate = unit_gpu_rate * Decimal(gpus_per_task)
    else:
        gpu_rate = Decimal("0")
    raw_vcpu = Decimal(str(info.get("vcpu_per_hour_usd", 0)))
    raw_ram = Decimal(str(info.get("ram_gib_per_hour_usd", 0)))
    if (
        binding.backend in _EXTERNAL_COST_BACKENDS
        and raw_vcpu == 0
        and raw_ram == 0
        and gpu_rate == 0
    ):
        return None
    vcpu_rate = raw_vcpu * Decimal(str(spec.cpu))
    ram_rate = raw_ram * (Decimal(str(spec.memory_mb)) / Decimal("1024"))
    return vcpu_rate + ram_rate + gpu_rate


def _chunk_log_text(
    text: str, max_bytes: int = STREAM_CHUNK_BYTES
) -> Iterator[str]:
    """Split text so each chunk's JSON-encoded SSE payload fits in max_bytes."""
    pos = 0
    length = len(text)
    # Leave headroom for the `{"chunk": ""}` JSON wrapper.
    budget = max(16, max_bytes - 32)
    while pos < length:
        end = min(pos + budget, length)
        piece = text[pos:end]
        # json.dumps() is ASCII by default, so len() equals encoded byte count.
        while len(json.dumps(piece)) > budget and len(piece) > 1:
            end = pos + max(1, (end - pos) // 2)
            piece = text[pos:end]
        yield piece
        pos = end


class JobService:

    def __init__(
        self,
        repository: JobRepository,
        bindings: Iterable[ConfiguredJobBinding],
        *,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
        observation_lease_secs: float = 30,
        submit_timeout_secs: float = 60,
        audit: Callable[..., object] | None = None,
        job_lifetime: Callable[[JobSpec], float | None] | None = None,
        get_policy: Callable[[str], object] | None = None,
        estimate_hourly_rate: (
            Callable[[JobBinding, JobSpec], Decimal | None] | None
        ) = None,
        secret_store: SecretStore | None = None,
        secret_prefix: str = DEFAULT_EPHEMERAL_SECRET_PREFIX,
    ) -> None:
        if not 0 < observation_lease_secs < float("inf"):
            raise ValueError("Observation lease must be positive and finite")
        if not 0 < submit_timeout_secs < float("inf"):
            raise ValueError("Submit timeout must be positive and finite")
        if not isinstance(bindings, (list, tuple, set, frozenset)) or not all(
            isinstance(binding, ConfiguredJobBinding) for binding in bindings
        ):
            raise ValueError(
                "Explicit hosted-job binding containers are required"
            )
        self.repository = repository
        self._submit_timeout_secs = submit_timeout_secs
        self._bindings: dict[tuple[str, int], ConfiguredJobBinding] = {}
        for configured in bindings:
            key = (configured.binding.id, configured.binding.version)
            if key in self._bindings:
                raise ValueError("Duplicate hosted-job binding version")
            self._bindings[key] = configured
        self._clock = clock
        self._sleep = sleep
        self._lease_secs = observation_lease_secs
        # Called like ``AuthorityStore.record_audit``; a failure is logged and
        # never changes the outcome of the job operation that reported it.
        self._audit = audit
        # Seconds after dispatch by which a job with this spec must be over,
        # or None for no deadline. Enforced only by the sweeper.
        self._job_lifetime = job_lifetime
        self._get_policy = get_policy
        self._estimate_hourly_rate = estimate_hourly_rate
        self._secret_store = secret_store
        self._secret_prefix = validate_secret_prefix(secret_prefix)
        self._secret_refs_lock = threading.Lock()
        self._secret_refs: dict[str, str] = {}
        self._reserve_supports_caps = _accepts_kwarg(repository.reserve, "caps")
        self._sweeper: threading.Thread | None = None
        self._sweeper_stop = threading.Event()
        self._sweeper_lock = threading.Lock()

    def _record_audit(
        self, record: HostedJob, action: str, outcome: str, details: dict
    ) -> None:
        if self._audit is None:
            return
        try:
            self._audit(
                record.organization_id,
                action=action,
                outcome=outcome,
                resource_type="hosted_job",
                resource_id=record.id,
                details=details,
                created_at=datetime.fromtimestamp(
                    self._clock(), timezone.utc
                ).isoformat(),
            )
        except Exception as exc:
            logger.warning(
                "hosted-job audit record %s failed: %s",
                action,
                type(exc).__name__,
            )

    def _report_placement(
        self, record: HostedJob, placement: JobPlacement
    ) -> None:
        if not placement.probed:
            return
        details = {
            "region": placement.region,
            "probed": placement.probed,
            "unreadable": placement.unreadable,
            "has_capacity": placement.has_capacity,
        }
        if placement.unreadable or not placement.has_capacity:
            logger.warning(
                "hosted job %s region choice degraded: %s",
                record.id,
                details,
            )
        self._record_audit(
            record,
            "job.place",
            "failure" if placement.unreadable else "success",
            details,
        )

    @staticmethod
    def _authorize(principal: Principal, operation: str) -> None:
        # Explicit job scopes only; no expansion from sandbox legacy scopes.
        if (
            "*" not in principal.scopes
            and f"jobs:{operation}" not in principal.scopes
        ):
            raise AuthorizationError("Hosted-job scope required")

    def _adapter(
        self, principal: Principal, record: HostedJob
    ) -> HostedJobAdapter:
        configured = self._bindings.get(
            (record.binding.id, record.binding.version)
        )
        if (
            configured is None
            or configured.binding != record.binding
            or principal.organization_id not in configured.organizations
        ):
            raise ConflictError("Hosted-job binding is unavailable")
        try:
            return configured.adapter_factory()
        except Exception:
            raise ControlPlaneError(
                "Hosted-job provider is unavailable"
            ) from None

    def failure_reasons_for(
        self, principal: Principal, record: HostedJob
    ) -> frozenset[str]:
        """Return the allowlisted terminal failure reasons for *record*."""
        configured = self._bindings.get(
            (record.binding.id, record.binding.version)
        )
        if (
            configured is None
            or configured.binding != record.binding
            or principal.organization_id not in configured.organizations
        ):
            return DEFAULT_FAILURE_REASONS
        try:
            return adapter_failure_reasons(configured.adapter_factory())
        except Exception:
            return DEFAULT_FAILURE_REASONS

    def _save_secret_ref(self, job_id: str, secret_ref: str) -> None:
        setter = getattr(self.repository, "set_secret_ref", None)
        if callable(setter):
            setter(job_id, secret_ref)
        else:
            with self._secret_refs_lock:
                self._secret_refs[job_id] = secret_ref

    def _get_secret_ref(self, job_id: str) -> str | None:
        getter = getattr(self.repository, "get_secret_ref", None)
        if callable(getter):
            return getter(job_id)
        with self._secret_refs_lock:
            return self._secret_refs.get(job_id)

    def _delete_secret_ref(self, job_id: str) -> None:
        deleter = getattr(self.repository, "delete_secret_ref", None)
        if callable(deleter):
            deleter(job_id)
        else:
            with self._secret_refs_lock:
                self._secret_refs.pop(job_id, None)

    def _active_secret_refs(self) -> set[str]:
        lister = getattr(self.repository, "list_active_secret_refs", None)
        if callable(lister):
            return set(lister())
        with self._secret_refs_lock:
            return set(self._secret_refs.values())

    def _in_flight_secret_job_ids(self) -> set[str]:
        lister = getattr(self.repository, "list_in_flight_secret_job_ids", None)
        if callable(lister):
            return set(lister())
        return set()

    def _cleanup_job_secret(self, job_id: str) -> None:
        """Delete the ephemeral secret associated with *job_id*, if any."""
        if self._secret_store is None:
            return
        ref = self._get_secret_ref(job_id)
        if ref is None:
            return
        try:
            self._secret_store.delete_secret(ref)
        except Exception as exc:
            logger.warning(
                "hosted-job secret cleanup failed for %s: %s",
                job_id,
                type(exc).__name__,
            )
            return
        self._delete_secret_ref(job_id)

    def sweep_orphan_secrets(self, prefix: str | None = None) -> int:
        """Delete secrets under *prefix* that do not belong to an active job."""
        if self._secret_store is None:
            return 0
        effective_prefix = validate_secret_prefix(
            self._secret_prefix if prefix is None else prefix
        )
        # List secrets BEFORE querying active/in-flight rows so a secret
        # created concurrently after listing is not in `refs`, while one created
        # before listing already has its job row committed as `submitting`.
        refs = self._secret_store.list_secrets(effective_prefix)
        active_normalized = {
            normalize_secret_ref(ref) for ref in self._active_secret_refs()
        }
        in_flight_ids = self._in_flight_secret_job_ids()
        in_flight_names = {
            secret_name_for_job(self._secret_prefix, job_id)
            for job_id in in_flight_ids
        }
        if effective_prefix != self._secret_prefix:
            in_flight_names.update(
                secret_name_for_job(effective_prefix, job_id)
                for job_id in in_flight_ids
            )
        deleted = 0
        for ref in refs:
            normalized = normalize_secret_ref(ref)
            short_name = normalized.removeprefix("memory://").rsplit("/", 1)[-1]
            if normalized in active_normalized or short_name in in_flight_names:
                continue
            try:
                self._secret_store.delete_secret(ref)
            except Exception as exc:
                logger.warning(
                    "orphan hosted-job secret deletion failed: %s",
                    type(exc).__name__,
                )
                continue
            deleter = getattr(self.repository, "delete_secret_ref_by_ref", None)
            if callable(deleter):
                deleter(ref)
            deleted += 1
        return deleted

    def submit(
        self,
        principal: Principal,
        spec: JobSpec,
        *,
        idempotency_key: str,
        binding_id: str,
        binding_version: int,
        owner_ref: str | None = None,
        approval_id: str | None = None,
        labels: dict[str, str] | None = None,
        max_lifetime_secs: int | None = None,
        ephemeral_secret: dict[str, str] | None = None,
        file_set_digests: Iterable[tuple[str, str]] | None = None,
        staged_files: Sequence[Mapping[str, Any]] | None = None,
    ) -> HostedJob:
        self._authorize(principal, "submit")
        if (
            not isinstance(idempotency_key, str)
            or not 0 < len(idempotency_key) <= 512
        ):
            raise ValueError("A bounded nonempty idempotency key is required")
        configured = self._bindings.get((binding_id, binding_version))
        if (
            configured is None
            or principal.organization_id not in configured.organizations
        ):
            raise AuthorizationError("Hosted-job binding not allowed")
        validated_secret: dict[str, str] | None = None
        if ephemeral_secret is not None:
            validated_secret = validate_ephemeral_secret(ephemeral_secret)
        # Freeze the runtime request so caller mutation cannot change a dispatch
        # after its canonical HMAC was reserved. Only the HMAC reaches storage.
        try:
            runtime_spec = JobSpec(**copy.deepcopy(asdict(spec)))
            fingerprint_payload: dict[str, Any] = {
                "binding": configured.binding.to_dict(),
                "spec": asdict(runtime_spec),
            }
            if validated_secret is not None:
                # Hash secret values with the repository's keyed HMAC so replays
                # cannot collide and the stored digest cannot reveal values.
                fingerprint_payload["ephemeral_secret_digest"] = (
                    self.repository.digest(
                        "ephemeral-secret",
                        {
                            k: validated_secret[k]
                            for k in sorted(validated_secret)
                        },
                    )
                )
            if file_set_digests:
                fingerprint_payload["file_sets"] = [
                    [fs_id, digest]
                    for fs_id, digest in sorted(file_set_digests)
                ]
            fingerprint = self.repository.digest(
                "submit-payload", fingerprint_payload
            )
        except Exception:
            raise ValueError("Invalid hosted-job request") from None
        # Resource reservation is local. Factories must not perform network I/O.
        try:
            adapter = configured.adapter_factory()
            token = "hosted-" + uuid.uuid4().hex
            resource_name = adapter.resource_name(configured.binding, token)
        except Exception:
            raise ControlPlaneError(
                "Hosted-job provider is unavailable"
            ) from None
        # Invalid routing/ownership options must not burn an idempotency key.
        # Adapter validation is pure and must not construct a provider client.
        if adapter_reserved_options(adapter).intersection(
            runtime_spec.backend_options
        ):
            raise ValueError("Hosted resource routing is server-controlled")
        adapter.validate(runtime_spec, configured.binding)
        if validated_secret is not None:
            if not adapter_supports_ephemeral_secret(adapter):
                raise ValueError(
                    "Backend does not support ephemeral job secrets"
                )
            if self._secret_store is None:
                raise ValueError("Ephemeral job secrets are not configured")
            secret_env_opt = runtime_spec.backend_options.get("secret_env_vars")
            if EPHEMERAL_SECRET_ENV_VAR in runtime_spec.env_vars or (
                isinstance(secret_env_opt, dict)
                and EPHEMERAL_SECRET_ENV_VAR in secret_env_opt
            ):
                raise ValueError(
                    f"{EPHEMERAL_SECRET_ENV_VAR} is reserved for ephemeral "
                    "job secrets"
                )
        if staged_files:
            if FILE_SETS_ENV_VAR in runtime_spec.env_vars:
                raise ValueError(
                    f"Environment variable {FILE_SETS_ENV_VAR} is reserved "
                    "for staged file sets"
                )
            if runtime_spec.allow_internet is False:
                raise ValueError(
                    "Cannot stage file sets when allow_internet is False"
                )
            if getattr(adapter, "supports_file_sets", True) is False:
                raise FeatureNotSupportedError(
                    "Hosted-job adapter does not support staged file sets",
                    backend=configured.binding.backend,
                    op="submit_job",
                )
            check_no_path_conflicts(str(item["path"]) for item in staged_files)
            wrapped_command = wrap_command_with_file_set_staging(
                runtime_spec.command
            )
            adapter.validate(
                replace(runtime_spec, command=wrapped_command),
                configured.binding,
            )
        caps: JobCapLimits | None = None
        if self._get_policy is not None:
            policy = self._get_policy(principal.organization_id)
            if policy is not None:
                candidate = JobCapLimits(
                    max_concurrent_jobs=getattr(
                        policy, "max_concurrent_jobs", None
                    ),
                    max_concurrent_job_gpus=getattr(
                        policy, "max_concurrent_job_gpus", None
                    ),
                    max_job_spend_hourly_usd=getattr(
                        policy, "max_job_spend_hourly_usd", None
                    ),
                    max_job_spend_daily_usd=getattr(
                        policy, "max_job_spend_daily_usd", None
                    ),
                )
                if candidate.is_configured:
                    caps = candidate
        reserve_kwargs: dict[str, Any] = {}
        task_count = _job_task_count(runtime_spec)
        _, gpus_per_task = parse_gpu_spec(runtime_spec.gpu)
        total_gpus = gpus_per_task * task_count
        if caps is not None:
            has_spend_cap = (
                caps.max_job_spend_hourly_usd is not None
                or caps.max_job_spend_daily_usd is not None
            )
            estimated_spend_str: str | None = None
            hourly_rate_str: str | None = None
            if has_spend_cap:
                estimator = (
                    self._estimate_hourly_rate or default_job_hourly_rate
                )
                unit_rate = estimator(configured.binding, runtime_spec)
                if unit_rate is not None:
                    if not isinstance(unit_rate, Decimal):
                        unit_rate = Decimal(str(unit_rate))
                    if not unit_rate.is_finite() or unit_rate < 0:
                        raise ValueError(
                            "Estimated job hourly rate must be finite and non-negative"
                        )
                    total_hourly_rate = unit_rate * Decimal(task_count)
                    max_secs = runtime_spec.timeout_secs
                    if (
                        max_lifetime_secs is not None
                        and not isinstance(max_lifetime_secs, bool)
                        and isinstance(max_lifetime_secs, int)
                        and max_lifetime_secs > 0
                    ):
                        max_secs = min(max_secs, max_lifetime_secs)
                    estimated_spend = (
                        total_hourly_rate * Decimal(max_secs)
                    ) / Decimal("3600")
                    hourly_rate_str = str(total_hourly_rate)
                    estimated_spend_str = str(estimated_spend)
            reserve_kwargs["caps"] = caps
            reserve_kwargs["reservation"] = JobCapReservation(
                gpus=total_gpus,
                estimated_spend_usd=estimated_spend_str,
                hourly_rate_usd=hourly_rate_str,
            )
            reserve_kwargs["now"] = self._clock()
        elif total_gpus > 0 and self._reserve_supports_caps:
            reserve_kwargs["reservation"] = JobCapReservation(gpus=total_gpus)
        if _accepts_kwarg(self.repository.reserve, "machine_shape"):
            shape_input: dict[str, Any] = {
                "cpu": runtime_spec.cpu,
                "memory_mb": runtime_spec.memory_mb,
                "disk_mb": runtime_spec.disk_mb,
                "gpu": runtime_spec.gpu,
            }
            raw_gpu_count = runtime_spec.backend_options.get("gpu_count")
            if isinstance(raw_gpu_count, int) and not isinstance(
                raw_gpu_count, bool
            ):
                shape_input["gpu_count"] = raw_gpu_count
            reserve_kwargs["machine_shape"] = extract_shape(shape_input)
        record = self.repository.reserve(
            principal.organization_id,
            idempotency_key,
            fingerprint,
            configured.binding,
            resource_name,
            uuid.uuid4().hex,
            owner_ref=owner_ref,
            approval_id=approval_id,
            labels=labels,
            **reserve_kwargs,
        )
        placement = None
        if record.phase is JobPhase.RESERVED and not record.cancel_requested:
            # Reads capacity only. A replay racing this one may read it too,
            # but only the winner of the compare-and-swap below is dispatched.
            try:
                placement = adapter.place(record, runtime_spec)
            except Exception:
                raise ControlPlaneError(
                    "Hosted-job provider is unavailable"
                ) from None
        deadline = None
        if record.phase is JobPhase.RESERVED and self._job_lifetime is not None:
            try:
                lifetime = self._job_lifetime(runtime_spec)
                if lifetime is not None:
                    if not 0 < lifetime < math.inf:
                        raise ValueError("Job lifetime must be positive")
                    deadline = self._clock() + lifetime
            except Exception:
                raise ControlPlaneError(
                    "Hosted-job lifetime policy is unavailable"
                ) from None
        if record.phase is JobPhase.RESERVED and max_lifetime_secs is not None:
            if (
                isinstance(max_lifetime_secs, bool)
                or not isinstance(max_lifetime_secs, int)
                or max_lifetime_secs < 1
            ):
                raise ValueError("max_lifetime_secs must be a positive integer")
            approval_deadline = self._clock() + max_lifetime_secs
            deadline = (
                approval_deadline
                if deadline is None
                else min(deadline, approval_deadline)
            )
        if (
            record.phase is JobPhase.RESERVED
            and self.repository.start_dispatch(
                record,
                self._clock(),
                self._submit_timeout_secs,
                placement,
                deadline,
            )
        ):
            if placement is not None:
                self._report_placement(record, placement)
            # No code path ever changes a dispatched job back to reserved. A
            # process death even immediately before this RPC requires observation,
            # not a second attempt. A pre-dispatch reservation needs client replay.
            record = self.repository.get(principal.organization_id, record.id)
            dispatch_spec = runtime_spec
            secret_ref: str | None = None
            provider_submit_attempted = False
            try:
                if staged_files:
                    dispatch_spec = replace(
                        dispatch_spec,
                        command=wrap_command_with_file_set_staging(
                            dispatch_spec.command
                        ),
                        env_vars={
                            **dispatch_spec.env_vars,
                            FILE_SETS_ENV_VAR: json.dumps(
                                [dict(item) for item in staged_files],
                                separators=(",", ":"),
                            ),
                        },
                    )
                if (
                    validated_secret is not None
                    and self._secret_store is not None
                ):
                    secret_name = secret_name_for_job(
                        self._secret_prefix, record.id
                    )
                    reader_identity = configured.reader_identity or getattr(
                        adapter, "reader_identity", None
                    )
                    secret_ref = self._secret_store.create_secret(
                        secret_name,
                        json.dumps(validated_secret, sort_keys=True),
                        reader_identity=reader_identity,
                    )
                    self._save_secret_ref(record.id, secret_ref)
                    dispatch_options = copy.deepcopy(
                        dispatch_spec.backend_options
                    )
                    dispatch_options["ephemeral_secret_ref"] = secret_ref
                    dispatch_options["ephemeral_secret_keys"] = sorted(
                        validated_secret
                    )
                    dispatch_spec = replace(
                        dispatch_spec, backend_options=dispatch_options
                    )
                provider_submit_attempted = True
                accepted = adapter.submit(record, dispatch_spec)
                if accepted != record.resource_name:
                    raise OwnershipConflict()
            except Exception as exc:
                proven_not_created = (not provider_submit_attempted) or (
                    isinstance(exc, SandboxError)
                    and exc.outcome is ErrorOutcome.FAILED
                )
                if proven_not_created:
                    if (
                        secret_ref is not None
                        and self._secret_store is not None
                    ):
                        try:
                            self._secret_store.delete_secret(secret_ref)
                        except Exception as del_exc:
                            logger.warning(
                                "hosted-job secret cleanup failed for %s: %s",
                                record.id,
                                type(del_exc).__name__,
                            )
                    self._delete_secret_ref(record.id)
                if proven_not_created and _accepts_kwarg(
                    self.repository.dispatch_unconfirmed, "release_cap"
                ):
                    self.repository.dispatch_unconfirmed(
                        principal.organization_id, record.id, release_cap=True
                    )
                else:
                    self.repository.dispatch_unconfirmed(
                        principal.organization_id, record.id
                    )
        return self._refresh(
            principal, self.repository.get(principal.organization_id, record.id)
        )

    def get(self, principal: Principal, job_id: str) -> HostedJob:
        self._authorize(principal, "read")
        return self._refresh(
            principal, self.repository.get(principal.organization_id, job_id)
        )

    def find(self, principal: Principal, idempotency_key: str) -> HostedJob:
        """Return the job this organization submitted under a key.

        A read like ``get``: it observes the job but never dispatches it, so
        a job still ``reserved`` needs a replay of its submission to run.
        """
        self._authorize(principal, "read")
        if (
            not isinstance(idempotency_key, str)
            or not 0 < len(idempotency_key) <= 512
        ):
            raise ValueError("A bounded nonempty idempotency key is required")
        return self._refresh(
            principal,
            self.repository.find(principal.organization_id, idempotency_key),
        )

    def list(
        self,
        principal: Principal,
        *,
        phase: JobPhase | None = None,
        state: str | None = None,
        backend: str | None = None,
        limit: int = DEFAULT_LIST_LIMIT,
        cursor: tuple[float, str] | None = None,
    ) -> tuple[list[HostedJob], tuple[float, str] | None]:
        """List durable jobs for the caller's organization without provider RPCs."""
        self._authorize(principal, "read")
        if phase is not None and not isinstance(phase, JobPhase):
            raise ValueError("Invalid hosted-job phase")
        if state is not None and (
            not isinstance(state, str)
            or state not in {s.value for s in JobState}
        ):
            raise ValueError("Invalid hosted-job state")
        if backend is not None and (
            not isinstance(backend, str) or not 1 <= len(backend) <= 255
        ):
            raise ValueError("Invalid hosted-job backend")
        return self.repository.list(
            principal.organization_id,
            phase=phase,
            state=state,
            backend=backend,
            limit=limit,
            cursor=cursor,
        )

    def list_usage_changes(
        self,
        principal: Principal,
        *,
        limit: int = DEFAULT_USAGE_LIMIT,
        cursor: tuple[int, str] | None = None,
    ) -> tuple[list[HostedJob], tuple[int, str] | None, bool]:
        """List durable jobs ordered by monotonic ``(change_seq, id)``."""
        if "*" not in principal.scopes and "usage:read" not in principal.scopes:
            raise AuthorizationError("API key requires scope: usage:read")
        return self.repository.list_changes(
            principal.organization_id, limit=limit, cursor=cursor
        )

    def wait(
        self,
        principal: Principal,
        job_id: str,
        *,
        timeout_secs: float = 30.0,
        poll_interval_secs: float = 1.0,
    ) -> HostedJob:
        """Poll ``_refresh`` until the job reaches TERMINAL or the deadline."""
        self._authorize(principal, "read")
        if (
            isinstance(timeout_secs, bool)
            or not isinstance(timeout_secs, (int, float))
            or not 0 <= timeout_secs < math.inf
        ):
            raise ValueError("Wait timeout must be nonnegative and finite")
        if (
            isinstance(poll_interval_secs, bool)
            or not isinstance(poll_interval_secs, (int, float))
            or not 0 < poll_interval_secs < math.inf
        ):
            raise ValueError("Wait poll interval must be positive and finite")
        effective_timeout = min(float(timeout_secs), MAX_SERVER_WAIT_SECS)
        deadline = self._clock() + effective_timeout
        record = self._refresh(
            principal, self.repository.get(principal.organization_id, job_id)
        )
        while record.phase is not JobPhase.TERMINAL:
            remaining = deadline - self._clock()
            if remaining <= 0:
                break
            self._sleep(min(float(poll_interval_secs), remaining))
            record = self._refresh(
                principal,
                self.repository.get(principal.organization_id, job_id),
            )
        return record

    def cancel(self, principal: Principal, job_id: str) -> HostedJob:
        self._authorize(principal, "cancel")
        # Persist before any provider RPC, even if the binding is unavailable.
        record = self.repository.request_cancel(
            principal.organization_id, job_id
        )
        if record.phase is JobPhase.TERMINAL:
            self._cleanup_job_secret(record.id)
        return self._refresh(principal, record)

    def result(self, principal: Principal, job_id: str) -> dict | None:
        self._authorize(principal, "result")
        record = self.repository.get(principal.organization_id, job_id)
        record = self._refresh(principal, record)
        return (
            copy.deepcopy(record.terminal_result)
            if record.phase is JobPhase.TERMINAL
            else None
        )

    def logs(
        self, principal: Principal, job_id: str, tail: int | None = None
    ) -> str:
        self._authorize(principal, "logs")
        record = self.repository.get(principal.organization_id, job_id)
        tail = bounded_tail(tail)
        record = self._refresh(principal, record)
        if record.uid is None:
            raise ConflictError("Hosted-job identity is not yet verified")
        adapter = self._adapter(principal, record)
        try:
            return bounded_log_text(adapter.logs(record, tail))
        except ProviderMissing:
            self._record_access_error(
                record, ObservationConfidence.MISSING, "provider_missing"
            )
        except OwnershipConflict:
            self._record_access_error(
                record,
                ObservationConfidence.OWNERSHIP_CONFLICT,
                "ownership_conflict",
            )
        except Exception:
            # Log transport/format failures say nothing about job lifecycle.
            # Keep the last verified status; return only a sanitized error.
            pass
        raise ControlPlaneError("Hosted-job logs are unavailable") from None

    def stream_logs(
        self,
        principal: Principal,
        job_id: str,
        *,
        tail: int | None = None,
        follow: bool = False,
        max_bytes: int = MAX_LOG_BYTES,
        max_duration_secs: float = DEFAULT_STREAM_MAX_DURATION_SECS,
        stop_event: threading.Event | None = None,
    ) -> Iterator[str]:
        """Stream log chunks for a verified job, bounded by bytes and duration.

        Preflight authorization, lookup, ownership verification, and adapter
        resolution run synchronously before returning the iterator so callers
        receive 403/404/409/422 errors before any stream headers are sent.
        """
        self._authorize(principal, "logs")
        if type(follow) is not bool:
            raise ValueError("Log follow must be a boolean")
        bounded_tail_val = bounded_tail(tail)
        if (
            isinstance(max_bytes, bool)
            or not isinstance(max_bytes, int)
            or not 1 <= max_bytes <= MAX_LOG_BYTES
        ):
            raise ValueError(
                f"Log max_bytes must be between 1 and {MAX_LOG_BYTES}"
            )
        if (
            isinstance(max_duration_secs, bool)
            or not isinstance(max_duration_secs, (int, float))
            or not 0 < max_duration_secs < math.inf
        ):
            raise ValueError(
                "Log max_duration_secs must be positive and finite"
            )
        effective_duration = min(
            float(max_duration_secs), MAX_STREAM_DURATION_SECS
        )
        record = self.repository.get(principal.organization_id, job_id)
        record = self._refresh(principal, record)
        if record.uid is None:
            raise ConflictError("Hosted-job identity is not yet verified")
        adapter = self._adapter(principal, record)

        def _iter_chunks() -> Iterator[str]:
            if not _LOG_STREAM_SLOTS.acquire(blocking=False):
                raise ControlPlaneError(
                    "Too many concurrent hosted-job log streams"
                )
            started = self._clock()
            deadline = started + effective_duration
            emitted_bytes = 0
            q: queue.Queue[tuple[object, object]] = queue.Queue(maxsize=1)
            request_next = threading.Event()
            stop = stop_event if stop_event is not None else threading.Event()

            def _produce() -> None:
                source: Iterator[str] | None = None
                pending_iter: Iterator[str] | None = None
                produced_bytes = 0
                try:
                    streamer = getattr(adapter, "stream_logs", None)
                    if callable(streamer):
                        kwargs: dict[str, object] = {
                            "tail": bounded_tail_val,
                            "follow": follow,
                        }
                        if _accepts_stop_event(streamer):
                            kwargs["stop_event"] = stop
                        source = iter(streamer(record, **kwargs))
                    else:
                        text = adapter.logs(record, bounded_tail_val)
                        if not isinstance(text, str):
                            raise ControlPlaneError(
                                "Hosted-job logs are unavailable"
                            )
                        source = _chunk_log_text(text)
                    while not stop.is_set():
                        if not request_next.wait(0.05):
                            continue
                        request_next.clear()
                        if stop.is_set() or produced_bytes >= max_bytes:
                            if not stop.is_set():
                                q.put((_STREAM_DONE, None))
                            return
                        piece: str | None = None
                        while piece is None and not stop.is_set():
                            if pending_iter is None:
                                try:
                                    raw_chunk = next(source)
                                except StopIteration:
                                    q.put((_STREAM_DONE, None))
                                    return
                                if not isinstance(raw_chunk, str):
                                    raise ControlPlaneError(
                                        "Hosted-job logs are unavailable"
                                    )
                                if not raw_chunk:
                                    continue
                                pending_iter = _chunk_log_text(raw_chunk)
                            try:
                                piece = next(pending_iter)
                            except StopIteration:
                                pending_iter = None
                        if piece is None or stop.is_set():
                            return
                        produced_bytes += len(piece.encode("utf-8"))
                        q.put((_STREAM_CHUNK, piece))
                except BaseException as exc:
                    while not stop.is_set():
                        try:
                            q.put((_STREAM_ERROR, exc), timeout=0.05)
                            break
                        except queue.Full:
                            continue
                finally:
                    close = getattr(source, "close", None)
                    if callable(close):
                        try:
                            close()
                        except Exception:
                            pass
                    _LOG_STREAM_SLOTS.release()

            producer = threading.Thread(
                target=_produce, name="hosted-job-log-stream", daemon=True
            )
            slot_owned_by_producer = False
            try:
                producer.start()
                slot_owned_by_producer = True
                while not stop.is_set():
                    if deadline - self._clock() <= 0:
                        break
                    request_next.set()
                    item: tuple[object, object] | None = None
                    while not stop.is_set():
                        remaining = deadline - self._clock()
                        if remaining <= 0:
                            break
                        try:
                            item = q.get(timeout=min(remaining, 0.05))
                            break
                        except queue.Empty:
                            continue
                    if item is None:
                        break
                    kind, payload = item
                    if kind is _STREAM_DONE:
                        break
                    if kind is _STREAM_ERROR:
                        assert isinstance(payload, BaseException)
                        raise payload
                    if self._clock() - started >= effective_duration:
                        break
                    chunk = payload
                    if not isinstance(chunk, str):
                        raise ControlPlaneError(
                            "Hosted-job logs are unavailable"
                        )
                    if not chunk:
                        continue
                    remaining_bytes = max_bytes - emitted_bytes
                    if remaining_bytes <= 0:
                        break
                    if len(chunk) > remaining_bytes:
                        encoded = chunk[:remaining_bytes].encode("utf-8")
                        clipped = encoded[:remaining_bytes].decode(
                            "utf-8", errors="ignore"
                        )
                        if clipped:
                            yield clipped
                        break
                    encoded = chunk.encode("utf-8")
                    if len(encoded) > remaining_bytes:
                        clipped = encoded[:remaining_bytes].decode(
                            "utf-8", errors="ignore"
                        )
                        if clipped:
                            yield clipped
                        break
                    emitted_bytes += len(encoded)
                    yield chunk
                    if (
                        emitted_bytes >= max_bytes
                        or self._clock() - started >= effective_duration
                    ):
                        break
            except ProviderMissing:
                self._record_access_error(
                    record, ObservationConfidence.MISSING, "provider_missing"
                )
                raise ControlPlaneError(
                    "Hosted-job logs are unavailable"
                ) from None
            except OwnershipConflict:
                self._record_access_error(
                    record,
                    ObservationConfidence.OWNERSHIP_CONFLICT,
                    "ownership_conflict",
                )
                raise ControlPlaneError(
                    "Hosted-job logs are unavailable"
                ) from None
            except ControlPlaneError:
                raise
            except Exception:
                raise ControlPlaneError(
                    "Hosted-job logs are unavailable"
                ) from None
            finally:
                stop.set()
                request_next.set()
                try:
                    q.get_nowait()
                except queue.Empty:
                    pass
                if not slot_owned_by_producer:
                    _LOG_STREAM_SLOTS.release()

        return _iter_chunks()

    def _record_access_error(
        self,
        record: HostedJob,
        confidence: ObservationConfidence,
        code: str,
    ) -> None:
        # A log RPC can lose the resource after its preflight status read.
        # Publish only if this exact nonterminal row is still current; never
        # invalidate a cached terminal result or a newer provider observation.
        claimed = self.repository.claim_observation(
            record, self._clock(), self._lease_secs
        )
        if claimed is not None:
            self.repository.complete_observation(
                claimed,
                now=self._clock(),
                confidence=confidence,
                error_code=code,
            )

    @staticmethod
    def _verify(record: HostedJob, observation: JobObservation) -> None:
        if (
            observation.status.job_id != record.resource_name
            or not isinstance(observation.uid, str)
            or not observation.uid
            or (record.uid is not None and record.uid != observation.uid)
        ):
            raise OwnershipConflict()
        if observation.status.state is JobState.UNKNOWN:
            raise ProviderMissing()

    def sweep_once(
        self, *, stale_after_secs: float = 60, limit: int = 100
    ) -> dict[str, int]:
        """Advance dispatched jobs that nothing has polled recently.

        Takes up to ``limit`` unfinished jobs not checked for
        ``stale_after_secs``, oldest check first, and observes each one the
        way a status read does: a finished job becomes terminal, a pending
        cancellation is carried out, and a submit whose outcome was lost is
        adopted if the provider has it. A job past its deadline is cancelled
        at the provider first. Nothing is ever dispatched again.

        Each job is leased before it is touched, so several instances may
        sweep at once, and one job's failure does not stop the pass.
        """
        if not 0 <= stale_after_secs < math.inf:
            raise ValueError("Sweep staleness must be nonnegative and finite")
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValueError("Sweep limit must be a positive integer")
        result = {
            "claimed": 0,
            "terminal": 0,
            "active": 0,
            "uncertain": 0,
            "submitting": 0,
            "deadline_cancellations": 0,
            "failed": 0,
        }
        # One cutoff for the whole pass: a job checked during the pass, by
        # this sweep or by a poll, is not due again within it.
        stale_before = self._clock() - stale_after_secs
        seen: set[str] = set()
        for _ in range(limit):
            if (
                threading.current_thread() is self._sweeper
                and self._sweeper_stop.is_set()
            ):
                # Shutdown asked the sweeper thread to stop mid-pass.
                break
            now = self._clock()
            claimed = self.repository.claim_stale(
                now, stale_before, self._lease_secs
            )
            if claimed is None:
                break
            if claimed.id in seen:
                # Only a deadline that could not be acted on makes a job due
                # twice in a pass. It was put behind every other due job, so
                # those have had their turn: leave it for the next pass.
                self.repository.release_observation(claimed)
                break
            seen.add(claimed.id)
            result["claimed"] += 1
            try:
                record = self._sweep(claimed, now, result)
            except Exception as exc:
                result["failed"] += 1
                self._sweep_failed(claimed, exc)
                continue
            # The phase each job was left in; "submitting" is a dispatch
            # still inside its submit window.
            result[record.phase.value] += 1
        logger.info("hosted-job sweep: %s", result)
        return result

    def _sweep(self, claimed: HostedJob, now: float, result: dict) -> HostedJob:
        # No API key acts here: the lease is the authority, and the binding's
        # organization allowlist is still checked before any provider call.
        principal = Principal(claimed.organization_id, "sweeper", frozenset())
        if (
            claimed.deadline is not None
            and claimed.deadline <= now
            and not claimed.cancel_requested
        ):
            # Durable intent first, exactly like a caller's cancel request;
            # it changes the row version but not who holds the lease.
            self.repository.request_cancel(claimed.organization_id, claimed.id)
            leased = self.repository.get(claimed.organization_id, claimed.id)
            if leased.lease_token != claimed.lease_token:
                return leased
            claimed = leased
            result["deadline_cancellations"] += 1
            self._record_audit(
                claimed,
                "job.deadline",
                "success",
                {"deadline": claimed.deadline},
            )
        return self._refresh(principal, claimed, claimed)

    def _sweep_failed(self, claimed: HostedJob, exc: Exception) -> None:
        error = type(exc).__name__
        logger.warning("hosted-job sweep of %s failed: %s", claimed.id, error)
        self._record_audit(claimed, "job.sweep", "failure", {"error": error})
        try:
            # Return the lease so a caller's poll is not held off by it.
            current = self.repository.get(claimed.organization_id, claimed.id)
            if current.lease_token == claimed.lease_token:
                self.repository.release_observation(current)
        except Exception:
            pass

    def start_sweeper(self, interval_secs: float, **options: object) -> None:
        """Run ``sweep_once(**options)`` on a daemon thread every interval."""
        if not 0 < interval_secs < math.inf:
            raise ValueError("Sweep interval must be positive and finite")

        def loop() -> None:
            while not self._sweeper_stop.wait(interval_secs):
                try:
                    self.sweep_once(**options)
                except Exception as exc:
                    logger.warning(
                        "hosted-job sweep failed: %s", type(exc).__name__
                    )

        # One thread per service, however many callers start it at once.
        with self._sweeper_lock:
            if self._sweeper is not None and self._sweeper.is_alive():
                return
            self._sweeper_stop.clear()
            self._sweeper = threading.Thread(
                target=loop, name="hosted-job-sweeper", daemon=True
            )
            self._sweeper.start()

    def stop_sweeper(self) -> None:
        """Stop the sweeper thread and wait for the job it is on to finish."""
        with self._sweeper_lock:
            self._sweeper_stop.set()
            thread = self._sweeper
        # The thread ends its pass after the job it is on, and it is still
        # the sweeper until then. Wait for it, outside the lock and without
        # a time limit: the caller may close the stores it is using next.
        if thread is not None and thread is not threading.current_thread():
            thread.join()
        with self._sweeper_lock:
            if self._sweeper is thread:
                self._sweeper = None

    def _refresh(
        self,
        principal: Principal,
        record: HostedJob,
        claimed: HostedJob | None = None,
    ) -> HostedJob:
        """Observe ``record``; ``claimed`` is a lease on it already held."""
        if record.phase in {JobPhase.RESERVED, JobPhase.TERMINAL}:
            return record
        adapter = self._adapter(principal, record)
        # Retry only a locally invalidated observation, never submission. A
        # cancellation intent arriving during status invalidates that status.
        for _ in range(2):
            claimed = claimed or self.repository.claim_observation(
                record, self._clock(), self._lease_secs
            )
            if claimed is None:
                break
            try:
                observation = adapter.observe(claimed)
                self._verify(claimed, observation)
                safe_reasons = adapter_failure_reasons(adapter)
                # Pin UID before a destructive call, and only with a live lease
                # and unchanged row. The next observation checks it again.
                applied = self._save(
                    claimed, observation, safe_reasons=safe_reasons
                )
                record = self.repository.get(
                    principal.organization_id, record.id
                )
                if (
                    not applied
                    and observation.status.state in _TERMINAL
                    and record.cancel_requested
                    and not claimed.cancel_requested
                    and record.version == claimed.version + 1
                    and replace(
                        record,
                        version=claimed.version,
                        cancel_requested=claimed.cancel_requested,
                    )
                    == claimed
                ):
                    # Intent alone must not erase a verified completion that
                    # raced it. Never rebase over a changed UID, lease, binding,
                    # provider observation, or already terminal snapshot.
                    applied = self._save(
                        record, observation, safe_reasons=safe_reasons
                    )
                    record = self.repository.get(
                        principal.organization_id, record.id
                    )
                if (
                    applied
                    and record.cancel_requested
                    and record.phase is not JobPhase.TERMINAL
                ):
                    return self._cancel_verified(principal, adapter, record)
            except ProviderMissing:
                self.repository.complete_observation(
                    claimed,
                    now=self._clock(),
                    confidence=ObservationConfidence.MISSING,
                    error_code="provider_missing",
                )
            except OwnershipConflict:
                self.repository.complete_observation(
                    claimed,
                    now=self._clock(),
                    confidence=ObservationConfidence.OWNERSHIP_CONFLICT,
                    error_code="ownership_conflict",
                )
            except Exception:
                self.repository.complete_observation(
                    claimed,
                    now=self._clock(),
                    confidence=ObservationConfidence.UNAVAILABLE,
                    error_code="provider_unavailable",
                )
            # Intent changes invalidate the row version but not lease ownership.
            # Release only our own lease using its current row version.
            current = self.repository.get(principal.organization_id, claimed.id)
            if current.lease_token == claimed.lease_token:
                self.repository.release_observation(current)
            record = self.repository.get(principal.organization_id, record.id)
            if (
                record.phase is JobPhase.TERMINAL
                or record.version == claimed.version + 1
            ):
                break
            claimed = None
        final = self.repository.get(principal.organization_id, record.id)
        if final.phase is JobPhase.TERMINAL:
            self._cleanup_job_secret(final.id)
        return final

    def _save(
        self,
        record: HostedJob,
        observation: JobObservation,
        *,
        safe_reasons: Collection[str] | None = None,
    ) -> bool:
        status = observation.status
        result = None
        if status.state in _TERMINAL:
            reasons = (
                DEFAULT_FAILURE_REASONS
                if safe_reasons is None
                else safe_reasons
            )
            provider_reasons = frozenset(reasons) - {
                "cancelled_before_dispatch"
            }
            # No raw provider message, labels, details or output in snapshots.
            result = {
                "state": status.state.value,
                "exit_code": status.exit_code
                if isinstance(status.exit_code, int)
                else None,
                "reason": status.reason
                if status.reason in provider_reasons
                else None,
                "started_at": status.started_at.isoformat()
                if status.started_at
                else None,
                "finished_at": status.finished_at.isoformat()
                if status.finished_at
                else None,
            }
            # Present only for a multi-task job; a single-task result keeps
            # exactly the five keys above.
            tasks = bounded_task_summary(
                status.details.get("tasks"), provider_reasons
            )
            if tasks is not None:
                result["tasks"] = tasks
        now_ts = self._clock()
        observed_started_at: str | None = None
        if status.started_at is not None:
            started_dt = (
                status.started_at.replace(tzinfo=timezone.utc)
                if status.started_at.tzinfo is None
                else status.started_at.astimezone(timezone.utc)
            )
            observed_started_at = started_dt.isoformat()
        elif status.state is JobState.RUNNING and record.started_at is None:
            observed_started_at = datetime.fromtimestamp(
                now_ts, tz=timezone.utc
            ).isoformat()
        complete_kwargs: dict[str, Any] = {
            "now": now_ts,
            "uid": observation.uid,
            "state": status.state.value,
            "result": result,
        }
        if _accepts_kwarg(self.repository.complete_observation, "started_at"):
            complete_kwargs["started_at"] = observed_started_at
        applied = self.repository.complete_observation(
            record,
            **complete_kwargs,
        )
        if applied and status.state in _TERMINAL:
            self._cleanup_job_secret(record.id)
        return applied

    def _cancel_verified(
        self,
        principal: Principal,
        adapter: HostedJobAdapter,
        record: HostedJob,
    ) -> HostedJob:
        claimed = self.repository.claim_observation(
            record, self._clock(), self._lease_secs
        )
        if claimed is None:
            final = self.repository.get(principal.organization_id, record.id)
            if final.phase is JobPhase.TERMINAL:
                self._cleanup_job_secret(final.id)
            return final
        try:
            # Adapters must re-observe actual ownership/UID before cancellation.
            observation = adapter.cancel(claimed)
            self._verify(claimed, observation)
            self._save(
                claimed,
                observation,
                safe_reasons=adapter_failure_reasons(adapter),
            )
        except ProviderMissing:
            self.repository.complete_observation(
                claimed,
                now=self._clock(),
                confidence=ObservationConfidence.MISSING,
                error_code="provider_missing",
            )
        except OwnershipConflict:
            self.repository.complete_observation(
                claimed,
                now=self._clock(),
                confidence=ObservationConfidence.OWNERSHIP_CONFLICT,
                error_code="ownership_conflict",
            )
        except CancellationUnavailable:
            self.repository.complete_observation(
                claimed,
                now=self._clock(),
                confidence=ObservationConfidence.UNAVAILABLE,
                error_code="cancel_unavailable",
            )
        except Exception:
            self.repository.complete_observation(
                claimed,
                now=self._clock(),
                confidence=ObservationConfidence.UNAVAILABLE,
                error_code="cancel_unconfirmed",
            )
        current = self.repository.get(principal.organization_id, record.id)
        if current.lease_token == claimed.lease_token:
            self.repository.release_observation(current)
        final = self.repository.get(principal.organization_id, record.id)
        if final.phase is JobPhase.TERMINAL:
            self._cleanup_job_secret(final.id)
        return final
