"""Pod and NetworkPolicy manifests for the Kubernetes backend.

Everything here is a pure function of the sandbox configuration: it builds
plain JSON manifests and reads plain JSON pod status, and never calls the
cluster.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any

from bespokelabs.sandbox.exceptions import (
    FeatureNotSupportedError,
    SandboxConfigurationError,
)
from bespokelabs.sandbox.types import JobSpec, NetworkPolicy, SandboxConfig

BACKEND = "kubernetes"
DEFAULT_IMAGE = "python:3.12-slim"
CONTAINER_NAME = "sandbox"
DEFAULT_GPU_RESOURCE = "nvidia.com/gpu"
DEFAULT_CREATE_TIMEOUT = 300.0

# Labels stamped on every pod this backend creates.  The id label is what a
# sandbox's NetworkPolicy selects; the other two scope list_sandboxes() to
# pods this library made.
MANAGED_BY_LABEL = "app.kubernetes.io/managed-by"
MANAGED_BY = "bespokelabs-sandbox"
KIND_LABEL = "bespokelabs.sandbox/kind"
SANDBOX_KIND = "sandbox"
ID_LABEL = "bespokelabs.sandbox/id"
# Pod annotation naming the NetworkPolicy that destroy() must delete.
POLICY_ANNOTATION = "bespokelabs.sandbox/network-policy"

# Keeps the container alive without depending on a shell or on GNU sleep.
KEEPALIVE_COMMAND = ["tail", "-f", "/dev/null"]

OPTION_KEYS = frozenset(
    {
        "context",
        "namespace",
        "labels",
        "annotations",
        "command",
        "service_account",
        "node_selector",
        "tolerations",
        "runtime_class",
        "image_pull_secrets",
        "image_pull_policy",
        "privileged",
        "automount_service_account_token",
        "gpu_resource",
        "create_timeout",
    }
)
_PULL_POLICIES = ("Always", "IfNotPresent", "Never")

# Container waiting reasons that will not fix themselves: fail the create
# instead of waiting out the whole create timeout.
_FATAL_WAITING_REASONS = frozenset(
    {
        "ErrImagePull",
        "ImagePullBackOff",
        "InvalidImageName",
        "ErrImageNeverPull",
        "CreateContainerConfigError",
        "CreateContainerError",
        "RunContainerError",
    }
)

_LABEL_UNSAFE_RE = re.compile(r"[^A-Za-z0-9_.-]")
_LABEL_PREFIX_RE = re.compile(
    r"[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*"
)


@dataclass(frozen=True)
class PodOptions:
    """Validated ``backend_options`` of one sandbox."""

    context: str | None = None
    namespace: str | None = None
    labels: dict[str, str] = field(default_factory=dict)
    annotations: dict[str, str] = field(default_factory=dict)
    command: list[str] | None = None
    service_account: str | None = None
    node_selector: dict[str, str] = field(default_factory=dict)
    tolerations: list[dict] = field(default_factory=list)
    runtime_class: str | None = None
    image_pull_secrets: list[str] = field(default_factory=list)
    image_pull_policy: str | None = None
    privileged: bool = False
    automount_service_account_token: bool = False
    gpu_resource: str = DEFAULT_GPU_RESOURCE
    create_timeout: float = DEFAULT_CREATE_TIMEOUT
    privileged_explicit: bool = False


def _bad(message: str, op: str = "create") -> SandboxConfigurationError:
    return SandboxConfigurationError(message, backend=BACKEND, op=op)


def _text(options: dict, key: str) -> str | None:
    value = options.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise _bad(f"backend_options['{key}'] must be a non-empty string")
    return value.strip()


def _flag(options: dict, key: str) -> bool:
    value = options.get(key, False)
    if not isinstance(value, bool):
        raise _bad(f"backend_options['{key}'] must be True or False")
    return value


def _text_map(options: dict, key: str) -> dict[str, str]:
    value = options.get(key) or {}
    if not isinstance(value, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in value.items()
    ):
        raise _bad(f"backend_options['{key}'] must map strings to strings")
    return dict(value)


def _command(options: dict) -> list[str] | None:
    value = options.get("command")
    if value is None:
        return None
    if isinstance(value, str) and value.strip():
        return ["sh", "-c", value]
    if (
        isinstance(value, (list, tuple))
        and value
        and all(isinstance(part, str) for part in value)
    ):
        return list(value)
    raise _bad(
        "backend_options['command'] must be a shell string or a non-empty "
        "list of strings"
    )


def _create_timeout(options: dict) -> float:
    raw = options.get("create_timeout", DEFAULT_CREATE_TIMEOUT)
    try:
        timeout = float(raw)
    except (TypeError, ValueError):
        timeout = 0.0
    if isinstance(raw, bool) or not 0 < timeout < float("inf"):
        raise _bad(
            "backend_options['create_timeout'] must be a positive number of "
            f"seconds, got {raw!r}"
        )
    return timeout


def parse_options(backend_options: dict) -> PodOptions:
    """Validate ``backend_options``; unknown keys are an error, not ignored."""
    options = dict(backend_options or {})
    if "host_network" in options:
        raise FeatureNotSupportedError(
            "The kubernetes backend does not run sandboxes on the host "
            "network",
            backend=BACKEND,
            op="create",
        )
    unknown = sorted(set(options) - OPTION_KEYS)
    if unknown:
        raise _bad(
            f"Unknown kubernetes backend_options {unknown}; supported: "
            f"{sorted(OPTION_KEYS)}"
        )
    tolerations = options.get("tolerations") or []
    if not isinstance(tolerations, (list, tuple)) or not all(
        isinstance(item, dict) for item in tolerations
    ):
        raise _bad("backend_options['tolerations'] must be a list of dicts")
    secrets = options.get("image_pull_secrets") or []
    if isinstance(secrets, str):
        secrets = [secrets]
    if not isinstance(secrets, (list, tuple)) or not all(
        isinstance(item, str) and item for item in secrets
    ):
        raise _bad(
            "backend_options['image_pull_secrets'] must be a list of Secret "
            "names"
        )
    pull_policy = _text(options, "image_pull_policy")
    if pull_policy is not None and pull_policy not in _PULL_POLICIES:
        raise _bad(
            "backend_options['image_pull_policy'] must be one of "
            f"{list(_PULL_POLICIES)}, got {pull_policy!r}"
        )
    return PodOptions(
        context=_text(options, "context"),
        namespace=_text(options, "namespace"),
        labels=_text_map(options, "labels"),
        annotations=_text_map(options, "annotations"),
        command=_command(options),
        service_account=_text(options, "service_account"),
        node_selector=_text_map(options, "node_selector"),
        tolerations=[dict(item) for item in tolerations],
        runtime_class=_text(options, "runtime_class"),
        image_pull_secrets=list(secrets),
        image_pull_policy=pull_policy,
        privileged=_flag(options, "privileged"),
        automount_service_account_token=_flag(
            options, "automount_service_account_token"
        ),
        gpu_resource=_text(options, "gpu_resource") or DEFAULT_GPU_RESOURCE,
        create_timeout=_create_timeout(options),
        privileged_explicit="privileged" in options,
    )


# -- Labels --------------------------------------------------------------------


def _label_name(text: str) -> str:
    """Fit *text* into a label name or value: 63 chars, alphanumeric ends."""
    return _LABEL_UNSAFE_RE.sub("-", text)[:63].strip("-_.")


def sanitize_labels(labels: dict[str, str], op: str = "create") -> dict:
    """Return *labels* as valid Kubernetes labels.

    Characters a label cannot hold become ``-`` and names and values are cut
    to 63 characters.  ``list_sandboxes`` applies the same mapping, so a
    label finds the pods it was created with.  A key that has nothing valid
    left, or two keys that collapse into one, is an error.
    """
    clean: dict[str, str] = {}
    for key, value in labels.items():
        prefix, slash, name = key.rpartition("/")
        if slash:
            prefix = prefix.lower()
        name = _label_name(name)
        if slash and not _LABEL_PREFIX_RE.fullmatch(prefix):
            raise _bad(f"Label key {key!r} has an invalid prefix", op)
        if not name or len(prefix) > 253:
            raise _bad(f"Label key {key!r} is not a valid label name", op)
        clean_key = f"{prefix}/{name}" if slash else name
        if clean_key in clean:
            raise _bad(
                f"Label keys collide after sanitizing: {clean_key!r}", op
            )
        clean[clean_key] = _label_name(value)
    return clean


def pod_labels(
    name: str,
    options: PodOptions,
    *,
    config_labels: dict[str, str] | None = None,
) -> dict[str, str]:
    """Return the caller's labels plus the ones this backend owns."""
    merged = {**(config_labels or {}), **options.labels}
    return {
        **sanitize_labels(merged),
        MANAGED_BY_LABEL: MANAGED_BY,
        KIND_LABEL: SANDBOX_KIND,
        ID_LABEL: name,
    }


def label_selector(labels: dict[str, str]) -> str:
    """Selector for this backend's sandbox pods carrying all of *labels*."""
    wanted = {
        **sanitize_labels(labels, op="list"),
        MANAGED_BY_LABEL: MANAGED_BY,
        KIND_LABEL: SANDBOX_KIND,
    }
    return ",".join(f"{key}={value}" for key, value in sorted(wanted.items()))


# -- Resources -----------------------------------------------------------------


def gpu_count(gpu: str | None) -> int:
    """Parse ``SandboxConfig.gpu``: a whole number of GPUs, or none."""
    if gpu is None or not str(gpu).strip():
        return 0
    text = str(gpu).strip()
    if not text.isdigit() or int(text) < 1:
        raise _bad(
            f"gpu must be a GPU count such as '1' on kubernetes, got {gpu!r}; "
            "choose a GPU model with backend_options['node_selector'] and "
            "another resource name with backend_options['gpu_resource']"
        )
    return int(text)


def resources(config: SandboxConfig | JobSpec, options: PodOptions) -> dict:
    """Return requests equal to limits: the pod gets what it asked for."""
    if not config.cpu > 0 or not config.memory_mb > 0:
        raise _bad("cpu and memory_mb must be positive")
    amounts = {
        "cpu": f"{max(1, round(config.cpu * 1000))}m",
        "memory": f"{int(config.memory_mb)}Mi",
    }
    if config.disk_mb is not None:
        if not config.disk_mb > 0:
            raise _bad("disk_mb must be positive")
        amounts["ephemeral-storage"] = f"{int(config.disk_mb)}Mi"
    count = gpu_count(config.gpu)
    if count:
        amounts[options.gpu_resource] = str(count)
    return {"requests": dict(amounts), "limits": dict(amounts)}


# -- Manifests -----------------------------------------------------------------


def network_mode(config: SandboxConfig) -> str:
    """Return the egress mode, honouring the legacy allow_internet flag."""
    if config.network is not None:
        return config.network.mode
    return "public" if config.allow_internet else "none"


def network_policy_manifest(
    name: str, policy: NetworkPolicy | None, mode: str
) -> dict | None:
    """Egress NetworkPolicy for one sandbox pod, or ``None`` for ``public``.

    ``none`` selects the pod and allows nothing.  ``allowlist`` allows the
    given CIDRs only; a NetworkPolicy cannot name domains.
    """
    if mode == "public":
        return None
    egress: list[dict] = []
    if mode == "allowlist":
        assert policy is not None
        if policy.domains:
            raise FeatureNotSupportedError(
                "Kubernetes NetworkPolicy cannot allow egress by domain; "
                "use NetworkPolicy(mode='allowlist', cidrs=[...])",
                backend=BACKEND,
                op="create",
            )
        egress = [
            {
                "to": [
                    {
                        "ipBlock": {
                            "cidr": str(
                                ipaddress.ip_network(cidr, strict=False)
                            )
                        }
                    }
                    for cidr in policy.cidrs
                ]
            }
        ]
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": name,
            "labels": {MANAGED_BY_LABEL: MANAGED_BY, ID_LABEL: name},
        },
        "spec": {
            "podSelector": {"matchLabels": {ID_LABEL: name}},
            "policyTypes": ["Egress"],
            "egress": egress,
        },
    }


def pod_spec(
    config: SandboxConfig | JobSpec,
    options: PodOptions,
    *,
    container_name: str,
    image: str,
    command: list[str],
) -> dict:
    """Build the pod spec sandboxes and jobs share: one container, run once."""
    privileged = (
        options.privileged
        if options.privileged_explicit
        else (options.privileged or bool(getattr(config, "docker", False)))
    )
    container: dict[str, Any] = {
        "name": container_name,
        "image": image,
        "command": command,
        "resources": resources(config, options),
        "securityContext": {"privileged": privileged},
    }
    if config.env_vars:
        container["env"] = [
            {"name": str(key), "value": str(value)}
            for key, value in config.env_vars.items()
        ]
    if config.workdir:
        container["workingDir"] = config.workdir
    if options.image_pull_policy:
        container["imagePullPolicy"] = options.image_pull_policy

    spec: dict[str, Any] = {
        "containers": [container],
        "restartPolicy": "Never",
        # The container runs untrusted code: no API credentials and no
        # service discovery variables unless the caller opts in.
        "automountServiceAccountToken": options.automount_service_account_token,
        "enableServiceLinks": False,
    }
    if options.service_account:
        spec["serviceAccountName"] = options.service_account
    if options.node_selector:
        spec["nodeSelector"] = options.node_selector
    if options.tolerations:
        spec["tolerations"] = options.tolerations
    if options.runtime_class:
        spec["runtimeClassName"] = options.runtime_class
    if options.image_pull_secrets:
        spec["imagePullSecrets"] = [
            {"name": secret} for secret in options.image_pull_secrets
        ]
    return spec


def pod_manifest(
    name: str,
    config: SandboxConfig,
    options: PodOptions,
    *,
    policy_name: str | None,
) -> dict:
    """Build the Pod for one sandbox: one container that stays alive."""
    spec = pod_spec(
        config,
        options,
        container_name=CONTAINER_NAME,
        image=config.image or DEFAULT_IMAGE,
        command=options.command or list(KEEPALIVE_COMMAND),
    )
    spec["terminationGracePeriodSeconds"] = 1
    # timeout_secs becomes a hard wall-clock kill, so only a value the caller
    # asked for is applied: a preset or library default must not end a
    # sandbox that is still in use.
    if config.timeout_secs_explicit:
        spec["activeDeadlineSeconds"] = int(config.timeout_secs)

    annotations = dict(options.annotations)
    if policy_name:
        annotations[POLICY_ANNOTATION] = policy_name
    metadata: dict[str, Any] = {
        "name": name,
        "labels": pod_labels(name, options, config_labels=config.labels),
    }
    if annotations:
        metadata["annotations"] = annotations
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": metadata,
        "spec": spec,
    }


# -- Pod status ----------------------------------------------------------------


def _container_state(pod: dict) -> dict:
    statuses = (pod.get("status") or {}).get("containerStatuses") or []
    return (statuses[0].get("state") or {}) if statuses else {}


def pod_phase(pod: dict) -> str:
    return str((pod.get("status") or {}).get("phase") or "Unknown")


def diagnose(pod: dict) -> tuple[str, str]:
    """Classify a pod as ``running``, ``pending`` or ``failed``, with why.

    The message comes from the pod's own status: the container's waiting or
    terminated reason, or the scheduler's ``PodScheduled`` condition.
    """
    status = pod.get("status") or {}
    phase = pod_phase(pod)
    state = _container_state(pod)
    if phase == "Running" and "running" in state:
        return "running", ""
    terminated = state.get("terminated")
    if phase in ("Failed", "Succeeded") or terminated:
        detail = terminated or {}
        reason = detail.get("reason") or status.get("reason") or phase
        message = detail.get("message") or status.get("message") or ""
        if "exitCode" in detail:
            reason = f"{reason} (exit code {detail['exitCode']})"
        return "failed", f"{reason}: {message}" if message else str(reason)
    waiting = state.get("waiting") or {}
    reason = waiting.get("reason") or ""
    if reason:
        text = f"{reason}: {waiting.get('message') or 'no detail reported'}"
        return ("failed" if reason in _FATAL_WAITING_REASONS else "pending"), (
            text
        )
    for condition in status.get("conditions") or []:
        if (
            condition.get("type") == "PodScheduled"
            and condition.get("status") == "False"
        ):
            return "pending", (
                f"{condition.get('reason') or 'Unscheduled'}: "
                f"{condition.get('message') or 'no detail reported'}"
            )
    return "pending", f"phase {phase}"
