"""Hosted ownership checks around the Kubernetes batch/v1 Jobs backend.

Cluster access is supplied exclusively by a trusted lazy client factory. This
module never loads a kubeconfig on its own and never performs network I/O
during import, resource naming, or ``validate()``. Cancellation suspends and
annotates the verified Job rather than blindly deleting it.
"""

from __future__ import annotations

import copy
import re
from dataclasses import replace
from typing import Callable

from bespokelabs.sandbox.backends import _kubernetes_job as _job
from bespokelabs.sandbox.backends import _kubernetes_pod as _pod
from bespokelabs.sandbox.exceptions import (
    SandboxConfigurationError,
    SandboxError,
    SandboxNotFoundError,
)
from bespokelabs.sandbox.protocols import SandboxJobBackend
from bespokelabs.sandbox.types import JobSpec, JobState, JobStatus

from ..models import (
    COMMON_FAILURE_REASONS,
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

OWNERSHIP_LABEL = "hosted-job-owner"
_NAMESPACE_RE = re.compile(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?")
_JOB_NAME_RE = re.compile(r"[a-z]([a-z0-9-]{0,61}[a-z0-9])?")
_CONTEXT_RE = re.compile(r"[\x21-\x7e]{1,255}")
_RESERVED_OPTIONS = frozenset(
    {"context", "namespace", "job_id", "job_id_prefix"}
)
_RESERVED_LABELS = frozenset(
    {
        OWNERSHIP_LABEL,
        _pod.MANAGED_BY_LABEL,
        _pod.KIND_LABEL,
        _pod.ID_LABEL,
        _job.EGRESS_LABEL,
    }
)
_KNOWN_FAILURE_REASONS = COMMON_FAILURE_REASONS | frozenset(
    {
        "pod_failed",
        "out_of_memory",
        "evicted",
        "preempted",
        "image_pull_failed",
        "job_failed",
    }
)


class KubernetesHostedJobAdapter:
    """HostedJobAdapter for Kubernetes ``batch/v1`` Jobs."""

    reserved_options: frozenset[str] = _RESERVED_OPTIONS
    known_failure_reasons: frozenset[str] = _KNOWN_FAILURE_REASONS

    def __init__(
        self,
        binding: JobBinding,
        client_factory: Callable[[], SandboxJobBackend],
        *,
        context: str | None = None,
    ) -> None:
        if (
            binding.backend != "kubernetes"
            or not isinstance(binding.namespace, str)
            or not _NAMESPACE_RE.fullmatch(binding.namespace)
        ):
            raise ValueError("Invalid Kubernetes job binding")
        if binding.cluster is not None and not _CONTEXT_RE.fullmatch(
            binding.cluster
        ):
            raise ValueError("Invalid Kubernetes job binding")
        if context is not None and (
            not isinstance(context, str) or not _CONTEXT_RE.fullmatch(context)
        ):
            raise ValueError("Invalid Kubernetes context")
        if not callable(client_factory):
            raise ValueError("An explicit bound client factory is required")
        self.binding = binding
        self._factory = client_factory
        self._context = context

    def resource_name(self, binding: JobBinding, token: str) -> str:
        if (
            binding != self.binding
            or not isinstance(token, str)
            or not _JOB_NAME_RE.fullmatch(token)
        ):
            raise OwnershipConflict()
        return f"{binding.namespace}/{token}"

    def _check_record(self, record: HostedJob) -> tuple[str, str]:
        if record.binding != self.binding or not re.fullmatch(
            r"[a-f0-9]{32}", record.ownership_marker
        ):
            raise OwnershipConflict()
        try:
            namespace, name = _job.parse_job_id(record.resource_name)
        except SandboxConfigurationError:
            raise OwnershipConflict() from None
        if (
            namespace != self.binding.namespace
            or record.resource_name != self.resource_name(self.binding, name)
        ):
            raise OwnershipConflict()
        return namespace, name

    def validate(self, spec: JobSpec, binding: JobBinding) -> None:
        """Pure local validation, with no client construction or network I/O."""
        if binding != self.binding:
            raise OwnershipConflict()
        if self.reserved_options.intersection(spec.backend_options):
            raise ValueError("Hosted resource routing is server-controlled")
        try:
            sanitized = _pod.sanitize_labels(spec.labels, op="submit_job")
        except SandboxError:
            raise ValueError("Invalid Kubernetes job options") from None
        for key in sanitized:
            if key in _RESERVED_LABELS or key.lower() == OWNERSHIP_LABEL:
                raise ValueError(
                    "Hosted ownership labels are server-controlled"
                )
        try:
            # Pure manifest construction validates image, resources, pod
            # options, task counts, retries, ttl, and secret references.
            _job.job_manifest("hosted-validation", spec)
        except SandboxError:
            raise ValueError("Invalid Kubernetes job options") from None

    def place(self, record: HostedJob, spec: JobSpec) -> JobPlacement | None:
        self._check_record(record)
        return None

    def submit(self, record: HostedJob, spec: JobSpec) -> str:
        namespace, name = self._check_record(record)
        self.validate(spec, record.binding)
        options = copy.deepcopy(spec.backend_options)
        options.update(namespace=namespace, job_id=name)
        if self._context is not None:
            options["context"] = self._context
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
            cancel_fn = getattr(client, "cancel_job", None)
            if not callable(cancel_fn):
                raise CancellationUnavailable()
            try:
                # Suspends the Job and annotates it cancelled; never deletes.
                cancel_fn(record.resource_name)
            except NotImplementedError:
                raise CancellationUnavailable() from None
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
            raw = client.job_logs(record.resource_name, tail=tail)
            text = bounded_log_text(raw)
            self._verified(record, client.job_status(record.resource_name))
            return text
        except SandboxNotFoundError:
            raise ProviderMissing() from None
