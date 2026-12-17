"""Hosted ownership checks around the public native Cloud Batch API.

Credentials are exclusively supplied by a trusted lazy client factory. The
factory must resolve to the configured account; task service accounts are
not credential bindings. Factories own and reuse their clients, including
closing them at host shutdown. This module never falls back to ambient ADC.
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Callable

from bespokelabs.sandbox.backends import gcp_batch_placement
from bespokelabs.sandbox.backends.gcp_batch import (
    secret_env_vars,
    secret_project,
    validate_options,
)
from bespokelabs.sandbox.exceptions import (
    SandboxConfigurationError,
    SandboxNotFoundError,
)
from bespokelabs.sandbox.protocols import SandboxJobBackend
from bespokelabs.sandbox.types import JobSpec, JobState, JobStatus

from ..models import (
    DEFAULT_FAILURE_REASONS,
    MAX_LOG_BYTES,
    MAX_LOG_TAIL,
    CancellationUnavailable,
    HostedJob,
    JobBinding,
    JobObservation,
    JobPlacement,
    OwnershipConflict,
    ProviderMissing,
    bounded_log_text,
    bounded_tail,
)
from ..secrets import EPHEMERAL_SECRET_ENV_VAR

OWNERSHIP_LABEL = "hosted-job-owner"
_RESERVED_OPTIONS = frozenset({"project", "region", "job_id", "job_id_prefix"})
# Empty/partial pages may carry continuation tokens without making progress.
_MAX_LOG_PAGES = 20
_MAX_REGIONS = 32
_MAX_QUOTA = 10**12
_REGION_RE = re.compile(r"[a-zA-Z0-9_.:-]+")


@dataclass(frozen=True)
class RegionCandidate:
    """One region a binding may run jobs in, with its VM network if it has one."""

    region: str
    network: str | None = None
    subnetwork: str | None = None


def _quota(value: object) -> dict[str, float] | None:
    """Copy a quota requirement, or return ``None`` when it is not one."""
    if not isinstance(value, Mapping) or len(value) > _MAX_REGIONS:
        return None
    for metric, amount in value.items():
        if (
            not isinstance(metric, str)
            or not re.fullmatch(r"[A-Za-z0-9_]{1,128}", metric)
            or isinstance(amount, bool)
            or not isinstance(amount, (int, float))
            # Also false for NaN, and safe for an integer too large to be
            # converted to a float.
            or not 0 <= amount <= _MAX_QUOTA
        ):
            return None
    return dict(value)


class GcpBatchHostedAdapter:
    """Hosted adapter for one binding.

    With two or more ``regions`` the binding places each job in one of them:
    the first, in order, with ``region_quota`` free according to the Compute
    client from ``quota_client_factory``, else the first candidate. The first
    candidate must be ``binding.region``. Like the binding itself, the
    candidates of a binding version must not change while its jobs exist: a
    job recorded in a region that is no longer listed fails closed.
    """

    reserved_options: frozenset[str] = _RESERVED_OPTIONS
    known_failure_reasons: frozenset[str] = DEFAULT_FAILURE_REASONS
    supports_ephemeral_job_secret: bool = True

    def __init__(
        self,
        binding: JobBinding,
        client_factory: Callable[[], SandboxJobBackend],
        *,
        cancel_client_factory: Callable[[], object] | None = None,
        logging_client_factory: Callable[[], object] | None = None,
        regions: Sequence[RegionCandidate] = (),
        region_quota: Mapping[str, float] | None = None,
        quota_client_factory: Callable[[], object] | None = None,
    ) -> None:
        if binding.backend != "gcp_batch" or not all(
            isinstance(part, str) and _REGION_RE.fullmatch(part)
            for part in (binding.project, binding.region)
        ):
            raise ValueError("Invalid Cloud Batch binding")
        if not callable(client_factory):
            raise ValueError("An explicit bound client factory is required")
        candidates = tuple(regions)
        names = [c.region for c in candidates if isinstance(c, RegionCandidate)]
        if (
            len(names) != len(candidates)
            or len(set(names)) != len(names)
            or len(names) > _MAX_REGIONS
            or (names and names[0] != binding.region)
            or not all(
                isinstance(c.region, str)
                and _REGION_RE.fullmatch(c.region)
                and all(
                    value is None
                    or (
                        isinstance(value, str)
                        and 0 < len(value) <= 1024
                        and not re.search(r"\s", value)
                    )
                    for value in (c.network, c.subnetwork)
                )
                for c in candidates
            )
        ):
            raise ValueError("Invalid Cloud Batch binding regions")
        if region_quota is not None and (
            _quota(region_quota) is None or not callable(quota_client_factory)
        ):
            raise ValueError(
                "A region quota needs metric amounts and a bound quota factory"
            )
        self.binding = binding
        self._factory = client_factory
        # Separate explicit public SDK handle: never inspect a native client's
        # private attributes or call its delete-capable cancel_job wrapper.
        self._cancel_factory = cancel_client_factory
        self._logging_factory = logging_client_factory
        self._candidates = {c.region: c for c in candidates}
        self._region_quota = _quota(region_quota) or {}
        self._quota_factory = quota_client_factory

    def resource_name(
        self, binding: JobBinding, token: str, region: str | None = None
    ) -> str:
        region = binding.region if region is None else region
        if (
            binding != self.binding
            or (region != binding.region and region not in self._candidates)
            or not re.fullmatch(r"[a-z]([a-z0-9-]{0,61}[a-z0-9])?", token)
        ):
            raise OwnershipConflict()
        return f"projects/{binding.project}/locations/{region}/jobs/{token}"

    def _check_record(self, record: HostedJob) -> None:
        if (
            record.binding != self.binding
            or record.resource_name
            != self.resource_name(
                self.binding,
                record.resource_name.rsplit("/", 1)[-1],
                record.region,
            )
            or not re.fullmatch(r"[a-f0-9]{32}", record.ownership_marker)
        ):
            raise OwnershipConflict()

    def _requested(self, spec: JobSpec) -> tuple[list[str], dict[str, float]]:
        """Return the regions and quota a request asks for, within the binding's."""
        allowed = list(self._candidates) or [self.binding.region]
        regions = spec.backend_options.get("regions")
        if regions is None:
            regions = allowed
        elif (
            not isinstance(regions, list)
            or not regions
            or len(set(map(str, regions))) != len(regions)
            or not all(region in allowed for region in regions)
        ):
            # A request narrows or reorders the candidates; it never adds one.
            raise ValueError("Hosted regions are limited to the binding's")
        quota = spec.backend_options.get("region_quota")
        if quota is None:
            return list(regions), dict(self._region_quota)
        quota = _quota(quota)
        if quota is None:
            raise ValueError("Invalid Cloud Batch region quota")
        return list(regions), quota

    def validate(self, spec: JobSpec, binding: JobBinding) -> None:
        """Validate hosted routing purely, before reserving an operation key."""
        if binding != self.binding:
            raise OwnershipConflict()
        if self.reserved_options.intersection(spec.backend_options):
            raise ValueError("Hosted resource routing is server-controlled")
        self._requested(spec)
        try:
            # Pure checks of the option values; never echo them to a caller.
            validate_options(spec)
            secrets = secret_env_vars(spec)
        except SandboxConfigurationError:
            raise ValueError("Invalid Cloud Batch job options") from None
        # A secret reference names a project; like routing, that is the
        # binding's. Which of its secrets a tenant may read is admission's job.
        if any(
            secret_project(resource) != self.binding.project
            for resource in secrets.values()
        ):
            raise ValueError("Hosted secret references are server-scoped")
        # Match the public backend's label normalization so a differently
        # spelled request label cannot collide with the reserved marker.
        instance_labels = spec.backend_options.get("instance_labels") or {}
        for key in (*spec.labels, *instance_labels):
            normalized = re.sub(r"[^a-z0-9_-]", "_", key.lower())[:63]
            if not normalized or not normalized[0].isalpha():
                normalized = ("l_" + normalized)[:63]
            if normalized == OWNERSHIP_LABEL:
                raise ValueError(
                    "Hosted ownership labels are server-controlled"
                )

    def place(self, record: HostedJob, spec: JobSpec) -> JobPlacement | None:
        self._check_record(record)
        if len(self._candidates) < 2:
            # Nothing to choose: the job stays under its reserved name and
            # its response says nothing about a region.
            return None
        regions, quota = self._requested(spec)
        region, probed, unreadable, has_capacity = regions[0], 0, 0, True
        if quota and len(regions) > 1:
            probed = len(regions)
            try:
                if self._quota_factory is None:
                    raise RuntimeError("No bound quota factory")
                quotas = gcp_batch_placement.probe_region_quotas(
                    self.binding.project,
                    regions,
                    client_factory=self._quota_factory,
                )
                choice = gcp_batch_placement.select_region(quotas, quota)
                region, has_capacity = choice.region, choice.has_capacity
                unreadable = sum(q.available is None for q in quotas)
            except Exception:
                # A probe that cannot run must not fail the submit: the job
                # queues in the first candidate, and the caller is told why.
                unreadable, has_capacity = probed, False
        return JobPlacement(
            region,
            self.resource_name(
                self.binding, record.resource_name.rsplit("/", 1)[-1], region
            ),
            probed,
            unreadable,
            has_capacity,
        )

    def submit(self, record: HostedJob, spec: JobSpec) -> str:
        self._check_record(record)
        options = copy.deepcopy(spec.backend_options)
        ephemeral_secret_ref = options.pop("ephemeral_secret_ref", None)
        options.pop("ephemeral_secret_keys", None)
        # Revalidation after dispatch authorization fails closed if policy
        # changed. It must never reset the consumed authorization for retry.
        self.validate(replace(spec, backend_options=options), record.binding)
        # The region was chosen before dispatch; the native client must not
        # choose again from the request's candidates.
        options.pop("regions", None)
        options.pop("region_quota", None)
        region = record.region or self.binding.region
        candidate = self._candidates.get(region)
        for key in ("network", "subnetwork"):
            # A subnetwork is regional, so the binding's value for the chosen
            # region replaces whatever the request named.
            if candidate is not None and getattr(candidate, key) is not None:
                options[key] = getattr(candidate, key)
        options.update(
            project=self.binding.project,
            region=region,
            job_id=record.resource_name.rsplit("/", 1)[-1],
        )
        if isinstance(ephemeral_secret_ref, str) and ephemeral_secret_ref:
            merged_secrets = dict(options.get("secret_env_vars") or {})
            if (
                EPHEMERAL_SECRET_ENV_VAR in spec.env_vars
                or EPHEMERAL_SECRET_ENV_VAR in merged_secrets
            ):
                raise ValueError(
                    f"{EPHEMERAL_SECRET_ENV_VAR} is reserved for ephemeral job secrets"
                )
            merged_secrets[EPHEMERAL_SECRET_ENV_VAR] = ephemeral_secret_ref
            options["secret_env_vars"] = merged_secrets
        runtime_spec = replace(
            spec,
            backend_options=options,
            labels={**spec.labels, OWNERSHIP_LABEL: record.ownership_marker},
        )
        accepted = self._factory().submit_job(runtime_spec)
        if accepted != record.resource_name:
            raise OwnershipConflict()
        return accepted

    def _verified(self, record: HostedJob, status: JobStatus) -> JobObservation:
        self._check_record(record)
        if status.state is JobState.UNKNOWN:
            raise ProviderMissing()
        uid = status.details.get("uid")
        labels = status.details.get("labels")
        if (
            status.job_id != record.resource_name
            or not isinstance(uid, str)
            or not uid
            or not isinstance(labels, dict)
            or labels.get(OWNERSHIP_LABEL) != record.ownership_marker
            or (record.uid is not None and record.uid != uid)
        ):
            raise OwnershipConflict()
        return JobObservation(status, uid)

    def observe(self, record: HostedJob) -> JobObservation:
        self._check_record(record)
        try:
            status = self._factory().job_status(record.resource_name)
        except SandboxNotFoundError:
            raise ProviderMissing() from None
        return self._verified(record, status)

    def cancel(self, record: HostedJob) -> JobObservation:
        self._check_record(record)
        if record.uid is None or not record.cancel_requested:
            raise OwnershipConflict()
        client = self._factory()
        try:
            before = self._verified(
                record, client.job_status(record.resource_name)
            )
            if before.status.done:
                return before
            if self._cancel_factory is None:
                raise CancellationUnavailable()
            cancel = getattr(self._cancel_factory(), "cancel_job", None)
            if not callable(cancel):
                raise CancellationUnavailable()
            # Only the official CancelJob RPC, never DeleteJob. SDK versions
            # without this method are deliberately unsupported for cancellation.
            try:
                cancel(name=record.resource_name, retry=None, timeout=30)
            except NotImplementedError:
                raise CancellationUnavailable() from None
            except Exception as exc:
                # Import only on a failed SDK RPC. Native fake clients and
                # installations without the optional SDK remain import-safe.
                try:
                    from google.api_core import exceptions as google_errors
                except ImportError:
                    raise exc from None
                if isinstance(exc, google_errors.NotFound):
                    raise ProviderMissing() from None
                if isinstance(exc, google_errors.MethodNotImplemented):
                    raise CancellationUnavailable() from None
                raise
            # An Operation acknowledgement is not a terminal job outcome.
            return self._verified(
                record, client.job_status(record.resource_name)
            )
        except SandboxNotFoundError:
            raise ProviderMissing() from None

    def logs(self, record: HostedJob, tail: int | None) -> str:
        tail = bounded_tail(tail)
        self._check_record(record)
        if record.uid is None:
            raise OwnershipConflict()
        client = self._factory()
        try:
            self._verified(record, client.job_status(record.resource_name))
            if tail == 0:
                return ""
            if self._logging_factory is None:
                raise RuntimeError(
                    "An explicit bound logging factory is required"
                )
            # Use the public GAPIC client, not native job_logs or the high-level
            # Logging iterator: its max_results check can fetch an extra page.
            logging = self._logging_factory()
            remaining = tail
            token = ""
            text = ""
            for _ in range(_MAX_LOG_PAGES):
                pager = logging.list_log_entries(
                    request={
                        "resource_names": [f"projects/{self.binding.project}"],
                        "filter": (
                            f'logName="projects/{self.binding.project}/logs/batch_task_logs" '
                            f"AND labels.job_uid={json.dumps(record.uid)}"
                        ),
                        "order_by": "timestamp desc",
                        "page_size": min(remaining, MAX_LOG_TAIL),
                        "page_token": token,
                    },
                    retry=None,
                    timeout=30,
                )
                # Consume only the already-fetched response. Iterating the
                # pager (even with islice) cannot shrink later page requests
                # after partial pages. Never ask it for the next response.
                page = next(iter(pager.pages))
                if len(page.entries) > remaining:
                    raise RuntimeError(
                        "Logging response exceeds requested budget"
                    )
                for entry in page.entries:
                    if "text_payload" in entry:
                        line = entry.text_payload
                    elif "json_payload" in entry:
                        from google.protobuf.json_format import MessageToDict

                        value = MessageToDict(
                            type(entry).pb(entry).json_payload
                        )
                        line = str(value.get("message", value))
                    else:
                        line = str(entry.proto_payload or "")
                    # Entries arrive newest first; retain only the chronological
                    # prefix that can fit in the final response, not N MiB lines.
                    line = line[:MAX_LOG_BYTES]
                    if not line.endswith("\n"):
                        line += "\n"
                    text = bounded_log_text(line + text)
                remaining -= len(page.entries)
                token = page.next_page_token
                if remaining == 0 or not token:
                    break
            self._verified(record, client.job_status(record.resource_name))
            return text
        except SandboxNotFoundError:
            raise ProviderMissing() from None
