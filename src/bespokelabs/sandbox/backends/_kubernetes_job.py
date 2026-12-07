"""Job manifests and status for detached jobs on the Kubernetes backend.

Pure functions: they build the plain JSON ``batch/v1`` Job a ``JobSpec``
asks for and read a ``JobStatus`` out of plain JSON Job and Pod objects.
Nothing here calls the cluster.

``JobSpec.backend_options`` for a Kubernetes job (unknown keys are an error):

  context / namespace   As for sandboxes.
  service_account, automount_service_account_token, node_selector,
  tolerations, runtime_class, image_pull_secrets, image_pull_policy,
  annotations, privileged, gpu_resource   As for sandboxes, applied to the
                   job's pods.
  secret_env_vars  Environment variables read from Kubernetes Secrets, as
                   ``{"NAME": "<secret name>/<key>"}``.  The Job carries the
                   reference, never the value.
  max_retry_count  The Job's ``backoffLimit``: how many failed pods are
                   retried, across all tasks (default 0).
  ttl_seconds_after_finished  Delete the finished Job and its pods after
                   this many seconds.  By default they are kept.
  task_count       Number of tasks (default 1, at most ``MAX_TASK_COUNT``):
                   an Indexed Job with that many completions.  Every task
                   runs the same command and reads its index from
                   ``BATCH_TASK_INDEX`` (0-based) and the total from
                   ``BATCH_TASK_COUNT``.
  parallelism      How many tasks may run at once (1..``task_count``);
                   by default all of them.
  job_id           Explicit Job name, which makes ``submit_job`` idempotent;
                   else ``<job_id_prefix>-<random>`` (``job_id_prefix``
                   defaults to ``job``).
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import datetime
from typing import Any

from bespokelabs.sandbox.backends import _kubernetes_pod as _pod
from bespokelabs.sandbox.exceptions import (
    SandboxConfigurationError,
    SandboxError,
)
from bespokelabs.sandbox.types import JobSpec, JobState, JobStatus

CONTAINER_NAME = "job"
JOB_KIND = "job"
#: Most tasks one job may ask for: every status read lists the job's pods.
MAX_TASK_COUNT = 10_000
#: Most failed tasks described in ``JobStatus.details["tasks"]["failures"]``.
MAX_TASK_FAILURES = 20

# Annotation holding the digest of the Job this library submitted, so a
# repeated submit under the same job_id can tell "same job" from "conflict".
FINGERPRINT_ANNOTATION = "bespokelabs.sandbox/spec-sha256"
# Annotation cancel_job sets: a suspended Job alone could be someone's pause.
CANCELLED_ANNOTATION = "bespokelabs.sandbox/cancelled"
# Pods of a job that must not reach the network carry this label; one
# NetworkPolicy per namespace, named below, denies egress to all of them.
EGRESS_LABEL = "bespokelabs.sandbox/egress"
DENY_EGRESS_POLICY = "bespokelabs-sandbox-jobs-deny-egress"
# Set by Kubernetes on each pod of an Indexed Job.
_INDEX_ANNOTATION = "batch.kubernetes.io/job-completion-index"

_JOB_OPTION_KEYS = frozenset(
    {
        "secret_env_vars",
        "max_retry_count",
        "ttl_seconds_after_finished",
        "task_count",
        "parallelism",
        "job_id",
        "job_id_prefix",
    }
)
# Sandbox options that a JobSpec field already covers.
_SPEC_FIELDS = {
    "labels": "JobSpec.labels",
    "command": "JobSpec.command",
    "create_timeout": "wait_job(timeout_secs=...)",
}
_JOB_NAME_RE = re.compile(r"[a-z]([a-z0-9-]{0,61}[a-z0-9])?")
_JOB_ID_RE = re.compile(
    r"(?P<namespace>[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?)"
    r"/(?P<name>[a-z]([a-z0-9-]{0,61}[a-z0-9])?)"
)
_ENV_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_SECRET_REF_RE = re.compile(
    r"(?P<secret>[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?)"
    r"/(?P<key>[-._a-zA-Z0-9]{1,253})"
)
# Why a pod was taken off its node, from its DisruptionTarget condition.
_DISRUPTIONS = {
    "PreemptionByScheduler": "preempted",
    "EvictionByEvictionAPI": "evicted",
    "DeletionByTaintManager": "evicted",
    "TerminationByKubelet": "evicted",
}
_EVICTED_POD_REASONS = frozenset(
    {"Evicted", "Preempting", "NodeLost", "Shutdown", "Terminated"}
)
_IMAGE_REASONS = frozenset(
    {
        "ErrImagePull",
        "ImagePullBackOff",
        "InvalidImageName",
        "ErrImageNeverPull",
    }
)


def _invalid(message: str) -> SandboxConfigurationError:
    return SandboxConfigurationError(
        message, backend=_pod.BACKEND, op="submit_job"
    )


def _count(options: dict, key: str, minimum: int, maximum: int | None) -> Any:
    value = options.get(key)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise _invalid(
            f"backend_options[{key!r}] must be an integer >= {minimum}"
        )
    if maximum is not None and value > maximum:
        raise _invalid(f"backend_options[{key!r}] can be at most {maximum}")
    return value


def pod_options(spec: JobSpec) -> _pod.PodOptions:
    """Validate ``backend_options`` and return the pod-level ones."""
    options = dict(spec.backend_options or {})
    for key, field in _SPEC_FIELDS.items():
        if key in options:
            raise _invalid(
                f"backend_options[{key!r}] does not apply to jobs; use {field}"
            )
    for key in _JOB_OPTION_KEYS:
        options.pop(key, None)
    try:
        return _pod.parse_options(options)
    except SandboxError as exc:
        exc.op = "submit_job"
        raise


def secret_env_vars(spec: JobSpec) -> dict[str, dict[str, str]]:
    """Return ``secret_env_vars`` as name -> ``secretKeyRef``."""
    secrets = spec.backend_options.get("secret_env_vars")
    if secrets is None:
        return {}
    if not isinstance(secrets, dict):
        raise _invalid(
            "backend_options['secret_env_vars'] must map variable names to "
            "'<secret name>/<key>'"
        )
    refs = {}
    for name, reference in secrets.items():
        if not isinstance(name, str) or not _ENV_NAME_RE.fullmatch(name):
            raise _invalid(
                f"secret_env_vars name {name!r} is not a valid variable name"
            )
        if name in spec.env_vars:
            raise _invalid(f"{name!r} is in both env_vars and secret_env_vars")
        match = (
            _SECRET_REF_RE.fullmatch(reference)
            if isinstance(reference, str)
            else None
        )
        # The reference is not echoed: a malformed one may be a pasted value.
        if match is None:
            raise _invalid(
                f"secret_env_vars[{name!r}] must look like "
                "'<secret name>/<key>'"
            )
        refs[name] = {"name": match["secret"], "key": match["key"]}
    return refs


def task_counts(spec: JobSpec) -> tuple[int, int]:
    """Return the validated ``(task_count, parallelism)``."""
    options = spec.backend_options
    task_count = _count(options, "task_count", 1, MAX_TASK_COUNT) or 1
    parallelism = _count(options, "parallelism", 1, None) or task_count
    if parallelism > task_count:
        raise _invalid(
            "backend_options['parallelism'] cannot exceed task_count "
            f"({task_count})"
        )
    return task_count, parallelism


def job_name(spec: JobSpec) -> str:
    """Return the Job's name: the caller's ``job_id`` or a random one."""
    options = spec.backend_options
    name = options.get("job_id") or (
        f"{options.get('job_id_prefix', 'job')}-{uuid.uuid4().hex[:16]}"
    )
    if not isinstance(name, str) or not _JOB_NAME_RE.fullmatch(name):
        raise _invalid(
            f"Invalid Kubernetes job id {name!r}: use lowercase letters, "
            "digits and hyphens, starting with a letter (max 63 chars)"
        )
    return name


def parse_job_id(job_id: str) -> tuple[str, str]:
    """Split a job id into ``(namespace, Job name)``."""
    match = _JOB_ID_RE.fullmatch(str(job_id))
    if match is None:
        raise SandboxConfigurationError(
            f"Not a Kubernetes job id ('<namespace>/<name>'): {job_id!r}",
            backend=_pod.BACKEND,
            op="decode_job_id",
        )
    return match["namespace"], match["name"]


def fingerprint(manifest: dict) -> str:
    """Digest of a Job manifest, as canonical sorted-key JSON."""
    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()


def job_manifest(name: str, spec: JobSpec) -> dict:
    """Build the ``batch/v1`` Job for *spec*, stamped with its fingerprint."""
    if not spec.image:
        raise _invalid("JobSpec.image is required on kubernetes")
    options = pod_options(spec)
    task_count, parallelism = task_counts(spec)
    retries = _count(spec.backend_options, "max_retry_count", 0, None) or 0
    ttl = _count(spec.backend_options, "ttl_seconds_after_finished", 0, None)
    command = (
        list(spec.command)
        if isinstance(spec.command, list)
        else ["sh", "-c", spec.command]
    )
    try:
        pod = _pod.pod_spec(
            spec,
            options,
            container_name=CONTAINER_NAME,
            image=spec.image,
            command=command,
        )
        labels = {
            **_pod.sanitize_labels(spec.labels),
            _pod.MANAGED_BY_LABEL: _pod.MANAGED_BY,
            _pod.KIND_LABEL: JOB_KIND,
            _pod.ID_LABEL: name,
        }
    except SandboxError as exc:
        exc.op = "submit_job"
        raise
    env = pod["containers"][0].setdefault("env", [])
    env += [
        {"name": key, "valueFrom": {"secretKeyRef": reference}}
        for key, reference in secret_env_vars(spec).items()
    ]
    # The names Cloud Batch uses, so one command runs on either backend.
    env += [
        {
            "name": "BATCH_TASK_INDEX",
            "valueFrom": {
                "fieldRef": {
                    "fieldPath": f"metadata.annotations['{_INDEX_ANNOTATION}']"
                }
            },
        },
        {"name": "BATCH_TASK_COUNT", "value": str(task_count)},
    ]
    pod_labels = dict(labels)
    if not spec.allow_internet:
        pod_labels[EGRESS_LABEL] = "none"
    template_metadata: dict[str, Any] = {"labels": pod_labels}
    if options.annotations:
        template_metadata["annotations"] = dict(options.annotations)
    job_spec: dict[str, Any] = {
        "completionMode": "Indexed",
        "completions": task_count,
        "parallelism": parallelism,
        "backoffLimit": retries,
        "activeDeadlineSeconds": int(spec.timeout_secs),
        "template": {"metadata": template_metadata, "spec": pod},
    }
    if ttl is not None:
        job_spec["ttlSecondsAfterFinished"] = ttl
    manifest: dict[str, Any] = {
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {"name": name, "labels": labels},
        "spec": job_spec,
    }
    manifest["metadata"]["annotations"] = {
        FINGERPRINT_ANNOTATION: fingerprint(manifest)
    }
    return manifest


def deny_egress_policy() -> dict:
    """Build the namespace's policy that denies egress to labelled job pods."""
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": DENY_EGRESS_POLICY,
            "labels": {_pod.MANAGED_BY_LABEL: _pod.MANAGED_BY},
        },
        "spec": {
            "podSelector": {"matchLabels": {EGRESS_LABEL: "none"}},
            "policyTypes": ["Egress"],
            "egress": [],
        },
    }


def cancel_patch() -> list[dict]:
    """Build the JSON patch that stops a Job's pods and marks it cancelled.

    Suspending a Job deletes its running pods and keeps the Job, so its
    state stays readable.  A JSON patch (a list) is sent the same way by
    every client release, unlike a merge patch.
    """
    annotation = CANCELLED_ANNOTATION.replace("~", "~0").replace("/", "~1")
    return [
        {"op": "add", "path": "/spec/suspend", "value": True},
        {
            "op": "add",
            "path": f"/metadata/annotations/{annotation}",
            "value": "true",
        },
    ]


# -- Status --------------------------------------------------------------------


def _time(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _condition(job: dict, kind: str) -> dict | None:
    for condition in (job.get("status") or {}).get("conditions") or []:
        if condition.get("type") == kind and condition.get("status") == "True":
            return condition
    return None


def _pod_index(pod: dict) -> int:
    annotations = (pod.get("metadata") or {}).get("annotations") or {}
    try:
        return int(annotations.get(_INDEX_ANNOTATION, 0))
    except (TypeError, ValueError):
        return 0


def _terminated(pod: dict) -> dict:
    statuses = (pod.get("status") or {}).get("containerStatuses") or []
    return ((statuses[0].get("state") or {}) if statuses else {}).get(
        "terminated"
    ) or {}


def pod_failure(pod: dict) -> dict[str, Any]:
    """Say why a failed pod failed: its index, exit code, reason and words."""
    status = pod.get("status") or {}
    terminated = _terminated(pod)
    exit_code = terminated.get("exitCode")
    message = terminated.get("message") or status.get("message")
    reason = "exit_code" if exit_code is not None else "pod_failed"
    if terminated.get("reason") == "OOMKilled":
        reason = "out_of_memory"
    if status.get("reason") == "DeadlineExceeded":
        reason = "timeout"
    elif status.get("reason") in _EVICTED_POD_REASONS:
        reason = "evicted"
    for condition in status.get("conditions") or []:
        if (
            condition.get("type") == "DisruptionTarget"
            and condition.get("status") == "True"
        ):
            reason = _DISRUPTIONS.get(condition.get("reason"), "evicted")
            message = condition.get("message") or message
    return {
        "index": _pod_index(pod),
        "exit_code": exit_code,
        "reason": reason,
        "message": message,
    }


def _waiting(pods: list[dict]) -> tuple[str | None, str | None]:
    """Explain a job none of whose pods has started: ``(reason, message)``."""
    for pod in pods:
        state, why = _pod.diagnose(pod)
        if state == "running":
            continue
        kind = why.split(":", 1)[0]
        if kind in _IMAGE_REASONS:
            return "image_pull_failed", why
        if kind == "Unschedulable":
            return "capacity_unavailable", why
    return None, None


def _summarize(pods: list[dict], task_count: int) -> dict[str, Any]:
    """Count a job's tasks by outcome, from its pods."""
    succeeded: set[int] = set()
    active: set[int] = set()
    failures: dict[int, dict[str, Any]] = {}
    # Oldest first within a task, so a retried task keeps its latest failure.
    for pod in order_for_logs(pods):
        phase = _pod.pod_phase(pod)
        index = _pod_index(pod)
        if phase == "Succeeded":
            succeeded.add(index)
        elif phase == "Failed":
            failures[index] = pod_failure(pod)
        else:
            active.add(index)
    # A task that failed and then succeeded, or is being retried, has not
    # failed.
    failed = [
        failures[index]
        for index in sorted(failures)
        if index not in succeeded and index not in active
    ]
    return {
        "first_failure": failed[0] if failed else None,
        "tasks": {
            "count": task_count,
            "succeeded": len(succeeded),
            "failed": len(failed),
            # Pending, running, or never started.
            "other": max(0, task_count - len(succeeded) - len(failed)),
            "failures": [
                {key: failure[key] for key in ("index", "exit_code", "reason")}
                for failure in failed[:MAX_TASK_FAILURES]
            ],
            "truncated": len(failed) > MAX_TASK_FAILURES,
        },
    }


def _quota(events: list[dict]) -> tuple[str | None, str | None]:
    """Explain a job that has no pods, from the Job's warning events."""
    for event in reversed(events):
        message = str(event.get("message") or "")
        if "exceeded quota" in message:
            return "quota_exceeded", message
    return None, None


def job_status(
    job_id: str, job: dict, pods: list[dict], events: list[dict]
) -> JobStatus:
    """Read a ``JobStatus`` out of a Job, its pods and its warning events."""
    metadata = job.get("metadata") or {}
    spec = job.get("spec") or {}
    status = job.get("status") or {}
    annotations = metadata.get("annotations") or {}
    task_count = int(spec.get("completions") or 1)
    summary = _summarize(pods, task_count)
    first = summary["first_failure"]
    details: dict[str, Any] = {
        "backend": _pod.BACKEND,
        "uid": metadata.get("uid"),
        # The job's own labels, as the cluster stored them, so a caller can
        # check a job is one it started before it cancels it.
        "labels": dict(metadata.get("labels") or {}),
        "active": int(status.get("active") or 0),
    }
    if task_count > 1:
        details["tasks"] = summary["tasks"]
    started_at = _time(status.get("startTime"))
    finished_at = None
    exit_code = None
    reason = None
    message = None
    ran = any(_pod.pod_phase(pod) != "Pending" for pod in pods)

    complete = _condition(job, "Complete")
    failed = _condition(job, "Failed")
    if complete is not None:
        state = JobState.SUCCEEDED
        exit_code = 0
        finished_at = _time(status.get("completionTime")) or _time(
            complete.get("lastTransitionTime")
        )
    elif failed is not None:
        state = JobState.FAILED
        finished_at = _time(failed.get("lastTransitionTime"))
        message = failed.get("message")
        if failed.get("reason") == "DeadlineExceeded":
            reason = "timeout"
        elif first is not None:
            exit_code = first["exit_code"]
            reason = first["reason"]
            message = first["message"] or message
        else:
            reason = "job_failed"
    elif annotations.get(CANCELLED_ANNOTATION) == "true":
        stopping = details["active"] > 0 or any(
            _pod.pod_phase(pod) in ("Pending", "Running") for pod in pods
        )
        state = JobState.RUNNING if stopping else JobState.CANCELLED
        reason = "cancelling" if stopping else "cancelled"
    elif metadata.get("deletionTimestamp"):
        state = JobState.RUNNING
        reason = "deleting"
    elif ran:
        state = JobState.RUNNING
    else:
        state = JobState.PENDING
        reason, message = _waiting(pods) if pods else _quota(events)
    if message:
        details["message"] = message
    return JobStatus(
        job_id=job_id,
        state=state,
        exit_code=exit_code,
        started_at=started_at,
        finished_at=finished_at,
        reason=reason,
        details=details,
    )


def order_for_logs(pods: list[dict]) -> list[dict]:
    """Order a job's pods by task index, then by when they were created."""
    return sorted(
        pods,
        key=lambda pod: (
            _pod_index(pod),
            str((pod.get("metadata") or {}).get("creationTimestamp") or ""),
            str((pod.get("metadata") or {}).get("name") or ""),
        ),
    )
