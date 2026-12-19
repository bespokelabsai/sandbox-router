"""Pod and NetworkPolicy manifests for the Kubernetes backend.

Everything here is a pure function of the sandbox configuration: it builds
plain JSON manifests and reads plain JSON pod status, and never calls the
cluster.
"""

from __future__ import annotations

import base64
import ipaddress
import math
import re
from dataclasses import dataclass, field
from typing import Any

from bespokelabs.sandbox.exceptions import (
    FeatureNotSupportedError,
    SandboxConfigurationError,
)
from bespokelabs.sandbox.types import (
    JobSpec,
    NetworkPolicy,
    SandboxConfig,
    SandboxEnd,
)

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
# Pod annotation naming the ephemeral env Secret that destroy() may delete.
SECRET_ANNOTATION = "bespokelabs.sandbox/env-secret"
RESERVED_LABELS = frozenset({MANAGED_BY_LABEL, KIND_LABEL, ID_LABEL})

# Keeps the container alive without depending on a shell or on GNU sleep.
KEEPALIVE_COMMAND = ["tail", "-f", "/dev/null"]
# Helper images for shell-free DaemonSet image pre-pulling.
PREPULL_BOOTSTRAP_IMAGE = "busybox:1.36"
PREPULL_PAUSE_IMAGE = "registry.k8s.io/pause:3.10"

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
        "gpu_type",
        "gpu_node_selector_key",
        "gpu_type_node_selectors",
        "network_policy_labels",
        "secret_env_vars",
        "env_from_secrets",
        "secret_env",
        "env_vars_in_secret",
        "create_timeout",
        "exec_timeout",
        "ephemeral_block_volumes",
    }
)
_PULL_POLICIES = ("Always", "IfNotPresent", "Never")
_ACCESS_MODES = frozenset(
    {"ReadWriteOnce", "ReadOnlyMany", "ReadWriteMany", "ReadWriteOncePod"}
)
_BLOCK_VOL_KEYS = frozenset(
    {"name", "device_path", "size_gb", "size", "storage_class", "access_modes"}
)
_STORAGE_QUANTITY_RE = re.compile(
    r"^([0-9]+(?:\.[0-9]+)?|\.[0-9]+)"
    r"(?:(?:[eE][+-]?[0-9]+)|(?:[EPTGMK]i|[EPTGMk]|m))?$"
)
_DEVICE_PATH_RE = re.compile(r"^/dev/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$")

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
ENV_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_DNS_LABEL = r"[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?"
SECRET_NAME_RE = re.compile(rf"(?=.{{1,253}}\Z){_DNS_LABEL}(?:\.{_DNS_LABEL})*")
SECRET_REF_RE = re.compile(
    rf"(?P<secret>(?=.{{1,253}}/){_DNS_LABEL}(?:\.{_DNS_LABEL})*)"
    r"/(?P<key>[-._a-zA-Z0-9]{1,253})"
)
_OOM_RE = re.compile(
    r"\b(?:oom|oomkilled|oom_killed|out of memory)\b", re.IGNORECASE
)
_DISRUPTION_END_STATUS = {
    "PreemptionByScheduler": "PREEMPTED",
    "EvictionByEvictionAPI": "EVICTED",
    "DeletionByTaintManager": "EVICTED",
    "TerminationByKubelet": "EVICTED",
}
_EVICTED_POD_REASONS = frozenset(
    {"Evicted", "Preempting", "NodeLost", "Shutdown", "Terminated"}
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
    gpu_type: str | None = None
    gpu_node_selector_key: str | None = None
    gpu_type_node_selectors: dict[str, dict[str, str]] = field(
        default_factory=dict
    )
    network_policy_labels: dict[str, str] = field(default_factory=dict)
    secret_env_vars: dict[str, dict[str, str]] = field(default_factory=dict)
    env_from_secrets: list[str] = field(default_factory=list)
    secret_env: dict[str, str] = field(default_factory=dict, repr=False)
    env_vars_in_secret: bool = False
    create_timeout: float = DEFAULT_CREATE_TIMEOUT
    exec_timeout: float | None = None
    ephemeral_block_volumes: tuple[dict[str, Any], ...] = ()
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


def parse_secret_env_vars(
    secrets: object,
    env_vars: dict[str, str] | None = None,
    *,
    op: str = "create",
) -> dict[str, dict[str, str]]:
    """Validate ``secret_env_vars`` as name -> ``secretKeyRef``.

    Matches the ``{"NAME": "<secret name>/<key>"}`` convention shared by
    sandboxes and jobs.  Invalid references are never echoed in error messages
    in case a caller accidentally pasted a raw secret value.
    """
    if secrets is None:
        return {}
    if not isinstance(secrets, dict):
        raise _bad(
            "backend_options['secret_env_vars'] must map variable names to "
            "'<secret name>/<key>'",
            op,
        )
    refs: dict[str, dict[str, str]] = {}
    plain = env_vars or {}
    for name, reference in secrets.items():
        if not isinstance(name, str) or not ENV_NAME_RE.fullmatch(name):
            raise _bad(
                f"secret_env_vars name {name!r} is not a valid variable name",
                op,
            )
        if name in plain:
            raise _bad(f"{name!r} is in both env_vars and secret_env_vars", op)
        match = (
            SECRET_REF_RE.fullmatch(reference)
            if isinstance(reference, str)
            else None
        )
        if match is None:
            raise _bad(
                f"secret_env_vars[{name!r}] must look like "
                "'<secret name>/<key>'",
                op,
            )
        refs[name] = {"name": match["secret"], "key": match["key"]}
    return refs


def parse_env_from_secrets(raw: object, *, op: str = "create") -> list[str]:
    """Validate ``env_from_secrets`` as a list of RFC 1123 Secret names."""
    if raw is None:
        return []
    if not isinstance(raw, (list, tuple)) or not all(
        isinstance(item, str) and SECRET_NAME_RE.fullmatch(item) for item in raw
    ):
        raise _bad(
            "backend_options['env_from_secrets'] must be a list of valid "
            "Kubernetes Secret names",
            op,
        )
    return list(raw)


def parse_secret_env(raw: object, *, op: str = "create") -> dict[str, str]:
    """Validate ``secret_env`` without echoing values in error messages."""
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise _bad(
            "backend_options['secret_env'] must map variable names to strings",
            op,
        )
    cleaned: dict[str, str] = {}
    for name, value in raw.items():
        if not isinstance(name, str) or not ENV_NAME_RE.fullmatch(name):
            raise _bad(
                f"secret_env name {name!r} is not a valid variable name", op
            )
        if not isinstance(value, str):
            raise _bad(f"secret_env[{name!r}] must be a string", op)
        cleaned[name] = value
    return cleaned


def parse_gpu_type_node_selectors(
    raw: object, *, op: str = "create"
) -> dict[str, dict[str, str]]:
    """Validate ``gpu_type_node_selectors`` (GPU type -> nodeSelector dict)."""
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise _bad(
            "backend_options['gpu_type_node_selectors'] must map GPU type "
            "names to node selector dicts",
            op,
        )
    result: dict[str, dict[str, str]] = {}
    for gpu_name, selector in raw.items():
        if not isinstance(gpu_name, str) or not gpu_name.strip():
            raise _bad(
                "backend_options['gpu_type_node_selectors'] keys must be "
                "non-empty strings",
                op,
            )
        if not isinstance(selector, dict) or not all(
            isinstance(k, str) and isinstance(v, str)
            for k, v in selector.items()
        ):
            raise _bad(
                f"backend_options['gpu_type_node_selectors'][{gpu_name!r}] "
                "must map strings to strings",
                op,
            )
        result[gpu_name.strip()] = dict(selector)
    return result


def validate_network_policy_labels(
    labels: dict[str, str], *, op: str = "create"
) -> dict[str, str]:
    """Sanitize ``network_policy_labels`` and reject reserved internal keys."""
    clean = sanitize_labels(labels, op=op)
    reserved = sorted(set(clean) & RESERVED_LABELS)
    if reserved:
        raise _bad(
            f"network_policy_labels cannot use reserved label(s): {reserved}",
            op,
        )
    return clean


def parse_ephemeral_block_volumes(
    raw: object, *, op: str = "create"
) -> tuple[dict[str, Any], ...]:
    """Validate ``ephemeral_block_volumes`` for raw block PVC mounts."""
    if raw is None:
        return ()
    if not isinstance(raw, (list, tuple)):
        raise _bad(
            "backend_options['ephemeral_block_volumes'] must be a list of "
            "volume specs",
            op,
        )
    parsed: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    seen_paths: set[str] = set()
    for idx, item in enumerate(raw):
        if not isinstance(item, dict):
            raise _bad(f"ephemeral_block_volumes[{idx}] must be a dict", op)
        unknown = sorted(set(item) - _BLOCK_VOL_KEYS, key=repr)
        if unknown:
            raise _bad(
                f"Unknown ephemeral_block_volumes[{idx}] keys {unknown}; "
                f"supported: {sorted(_BLOCK_VOL_KEYS)}",
                op,
            )
        name = item.get("name")
        if not isinstance(name, str) or not re.fullmatch(_DNS_LABEL, name):
            raise _bad(
                f"ephemeral_block_volumes[{idx}]['name'] must be a valid DNS "
                f"label, got {name!r}",
                op,
            )
        if name in seen_names:
            raise _bad(f"Duplicate ephemeral_block_volumes name {name!r}", op)
        seen_names.add(name)

        device_path = item.get("device_path")
        if (
            not isinstance(device_path, str)
            or not _DEVICE_PATH_RE.fullmatch(device_path)
            or ".." in device_path.split("/")
        ):
            raise _bad(
                f"ephemeral_block_volumes[{idx}]['device_path'] must be a "
                f"valid /dev/... path, got {device_path!r}",
                op,
            )
        if device_path in seen_paths:
            raise _bad(
                f"Duplicate ephemeral_block_volumes device_path "
                f"{device_path!r}",
                op,
            )
        seen_paths.add(device_path)

        has_size_gb = item.get("size_gb") is not None
        has_size = item.get("size") is not None
        if has_size_gb == has_size:
            raise _bad(
                f"ephemeral_block_volumes[{idx}] must specify exactly one of "
                "'size_gb' or 'size'",
                op,
            )
        if has_size_gb:
            size_gb = item["size_gb"]
            if (
                isinstance(size_gb, bool)
                or not isinstance(size_gb, int)
                or (size_gb <= 0)
            ):
                raise _bad(
                    f"ephemeral_block_volumes[{idx}]['size_gb'] must be a "
                    f"positive integer, got {size_gb!r}",
                    op,
                )
            storage = f"{size_gb}Gi"
        else:
            size = item["size"]
            match = (
                _STORAGE_QUANTITY_RE.fullmatch(size.strip())
                if isinstance(size, str)
                else None
            )
            if match is None or float(match.group(1)) <= 0:
                raise _bad(
                    f"ephemeral_block_volumes[{idx}]['size'] must be a valid "
                    f"positive Kubernetes storage quantity (e.g. '50Gi'), "
                    f"got {size!r}",
                    op,
                )
            storage = size.strip()

        storage_class = item.get("storage_class")
        if storage_class is not None:
            if not isinstance(
                storage_class, str
            ) or not SECRET_NAME_RE.fullmatch(storage_class.strip()):
                raise _bad(
                    f"ephemeral_block_volumes[{idx}]['storage_class'] must be "
                    f"a valid Kubernetes name, got {storage_class!r}",
                    op,
                )
            storage_class = storage_class.strip()

        raw_modes = item.get("access_modes")
        if raw_modes is None:
            access_modes = ("ReadWriteOnce",)
        else:
            if (
                not isinstance(raw_modes, (list, tuple))
                or not raw_modes
                or not all(
                    isinstance(m, str) and m in _ACCESS_MODES for m in raw_modes
                )
            ):
                raise _bad(
                    f"ephemeral_block_volumes[{idx}]['access_modes'] must be "
                    f"a non-empty list of {sorted(_ACCESS_MODES)}",
                    op,
                )
            access_modes = tuple(raw_modes)

        entry: dict[str, Any] = {
            "name": name,
            "device_path": device_path,
            "storage": storage,
            "access_modes": access_modes,
        }
        if storage_class is not None:
            entry["storage_class"] = storage_class
        parsed.append(entry)
    return tuple(parsed)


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
    secret_env_vars = parse_secret_env_vars(options.get("secret_env_vars"))
    env_from_secrets = parse_env_from_secrets(options.get("env_from_secrets"))
    secret_env = parse_secret_env(options.get("secret_env"))
    overlap_secret = sorted(set(secret_env) & set(secret_env_vars))
    if overlap_secret:
        raise _bad(
            f"{overlap_secret[0]!r} is in both secret_env and secret_env_vars"
        )
    net_policy_labels = validate_network_policy_labels(
        _text_map(options, "network_policy_labels")
    )
    gpu_type_node_selectors = parse_gpu_type_node_selectors(
        options.get("gpu_type_node_selectors")
    )
    exec_timeout_raw = options.get("exec_timeout")
    exec_timeout: float | None = None
    if exec_timeout_raw is not None:
        if isinstance(exec_timeout_raw, bool) or not isinstance(
            exec_timeout_raw, (int, float)
        ):
            raise _bad(
                "backend_options['exec_timeout'] must be a finite number "
                f"greater than 0, got {exec_timeout_raw!r}"
            )
        try:
            parsed_timeout = float(exec_timeout_raw)
        except (TypeError, ValueError, OverflowError) as exc:
            raise _bad(
                "backend_options['exec_timeout'] must be a finite number "
                f"greater than 0, got {exec_timeout_raw!r}"
            ) from exc
        if not math.isfinite(parsed_timeout) or parsed_timeout <= 0:
            raise _bad(
                "backend_options['exec_timeout'] must be a finite number "
                f"greater than 0, got {exec_timeout_raw!r}"
            )
        exec_timeout = parsed_timeout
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
        gpu_type=_text(options, "gpu_type"),
        gpu_node_selector_key=_text(options, "gpu_node_selector_key"),
        gpu_type_node_selectors=gpu_type_node_selectors,
        network_policy_labels=net_policy_labels,
        secret_env_vars=secret_env_vars,
        env_from_secrets=env_from_secrets,
        secret_env=secret_env,
        env_vars_in_secret=_flag(options, "env_vars_in_secret"),
        create_timeout=_create_timeout(options),
        exec_timeout=exec_timeout,
        ephemeral_block_volumes=parse_ephemeral_block_volumes(
            options.get("ephemeral_block_volumes")
        ),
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
    """Return the caller's labels plus network-policy and backend-owned ones."""
    merged = {**(config_labels or {}), **options.labels}
    return {
        **sanitize_labels(merged),
        **options.network_policy_labels,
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


def resolve_gpu_node_selector(options: PodOptions) -> dict[str, str]:
    """Map ``options.gpu_type`` to a nodeSelector dict, or raise if unmapped."""
    if options.gpu_type is None:
        return {}
    if options.gpu_type in options.gpu_type_node_selectors:
        return dict(options.gpu_type_node_selectors[options.gpu_type])
    if options.gpu_node_selector_key is not None:
        return {options.gpu_node_selector_key: options.gpu_type}
    if options.gpu_type_node_selectors:
        available = sorted(options.gpu_type_node_selectors)
        raise _bad(
            f"Unknown gpu_type {options.gpu_type!r}; configured types: "
            f"{available} (or set 'gpu_node_selector_key')"
        )
    raise _bad(
        f"gpu_type={options.gpu_type!r} cannot be mapped to a node selector on "
        "kubernetes: configure 'gpu_type_node_selectors' or "
        "'gpu_node_selector_key'"
    )


def validate_env_collisions(
    env_vars: dict[str, str], options: PodOptions, *, op: str = "create"
) -> None:
    """Reject duplicate variable names across env_vars and secret options."""
    plain_keys = set(env_vars)
    for key in sorted(plain_keys & set(options.secret_env)):
        raise _bad(f"{key!r} is in both env_vars and secret_env", op)
    for key in sorted(plain_keys & set(options.secret_env_vars)):
        raise _bad(f"{key!r} is in both env_vars and secret_env_vars", op)
    for key in sorted(set(options.secret_env) & set(options.secret_env_vars)):
        raise _bad(f"{key!r} is in both secret_env and secret_env_vars", op)


def ephemeral_secret_data(
    env_vars: dict[str, str], options: PodOptions
) -> dict[str, str]:
    """Return the combined key/value map to store in a pod-owned Secret."""
    validate_env_collisions(env_vars, options)
    data: dict[str, str] = {}
    if options.env_vars_in_secret:
        for key, value in env_vars.items():
            name = str(key)
            if not ENV_NAME_RE.fullmatch(name):
                raise _bad(
                    f"env_vars name {name!r} is not a valid variable name "
                    "for secret injection"
                )
            data[name] = str(value)
    data.update(options.secret_env)
    return data


def ephemeral_secret_name(pod_name: str) -> str:
    """Return the RFC 1123 Secret name paired with *pod_name*."""
    name = f"sandbox-env-{pod_name}"
    if len(name) > 253 or not SECRET_NAME_RE.fullmatch(name):
        raise _bad(f"Derived Secret name {name!r} is not a valid RFC 1123 name")
    return name


def secret_manifest(
    secret_name: str,
    pod_name: str,
    labels: dict[str, str],
    data: dict[str, str],
    *,
    owner_uid: str | None = None,
) -> dict[str, Any]:
    """Build an ``Opaque`` ``v1/Secret`` holding base64-encoded env values.

    When *owner_uid* is provided, ``ownerReferences`` is embedded atomically
    at creation time so the Secret can never be orphaned without a Pod owner.
    """
    metadata: dict[str, Any] = {
        "name": secret_name,
        "labels": {
            **labels,
            MANAGED_BY_LABEL: MANAGED_BY,
            KIND_LABEL: SANDBOX_KIND,
            ID_LABEL: pod_name,
        },
    }
    if owner_uid is not None:
        metadata["ownerReferences"] = [
            {
                "apiVersion": "v1",
                "kind": "Pod",
                "name": pod_name,
                "uid": owner_uid,
                "controller": True,
                "blockOwnerDeletion": False,
            }
        ]
    return {
        "apiVersion": "v1",
        "kind": "Secret",
        "type": "Opaque",
        "metadata": metadata,
        "data": {
            key: base64.b64encode(value.encode("utf-8")).decode("ascii")
            for key, value in data.items()
        },
    }


def pre_pull_daemonset_manifest(
    name: str,
    image: str,
    *,
    node_selector: dict[str, str] | None = None,
    tolerations: list[dict[str, Any]] | None = None,
    image_pull_secrets: list[str] | None = None,
    image_pull_policy: str | None = None,
    service_account: str | None = None,
    runtime_class: str | None = None,
    bootstrap_image: str = PREPULL_BOOTSTRAP_IMAGE,
    pause_image: str = PREPULL_PAUSE_IMAGE,
) -> dict[str, Any]:
    """Build an ``apps/v1`` DaemonSet that pre-pulls *image* onto matching nodes.

    Copies a static ``busybox`` binary into an ``emptyDir`` volume so the
    target *image* can be pulled and exited cleanly even when it is distroless
    or ``FROM scratch`` (no ``sh`` or ``tail`` required), then holds the pod
    ready with a minimal ``pause`` container.
    """
    labels = {
        MANAGED_BY_LABEL: MANAGED_BY,
        KIND_LABEL: "image-prepull",
        ID_LABEL: name,
    }
    helper_resources = {
        "requests": {"cpu": "10m", "memory": "16Mi"},
        "limits": {"cpu": "100m", "memory": "64Mi"},
    }
    bootstrap_container: dict[str, Any] = {
        "name": "bootstrap",
        "image": bootstrap_image,
        "imagePullPolicy": "IfNotPresent",
        "command": ["cp", "/bin/busybox", "/.warm/busybox"],
        "volumeMounts": [{"name": "warm-bin", "mountPath": "/.warm"}],
        "resources": helper_resources,
    }
    pull_container: dict[str, Any] = {
        "name": "prepull",
        "image": image,
        "command": ["/.warm/busybox", "true"],
        "volumeMounts": [
            {"name": "warm-bin", "mountPath": "/.warm", "readOnly": True}
        ],
        "resources": helper_resources,
    }
    if image_pull_policy:
        pull_container["imagePullPolicy"] = image_pull_policy
    keepalive_container: dict[str, Any] = {
        "name": "pause",
        "image": pause_image,
        "imagePullPolicy": "IfNotPresent",
        "resources": helper_resources,
    }
    pod_spec_dict: dict[str, Any] = {
        "automountServiceAccountToken": False,
        "volumes": [{"name": "warm-bin", "emptyDir": {}}],
        "initContainers": [bootstrap_container, pull_container],
        "containers": [keepalive_container],
    }
    if node_selector:
        pod_spec_dict["nodeSelector"] = dict(node_selector)
    if tolerations:
        pod_spec_dict["tolerations"] = [dict(t) for t in tolerations]
    if image_pull_secrets:
        pod_spec_dict["imagePullSecrets"] = [
            {"name": s} for s in image_pull_secrets
        ]
    if service_account:
        pod_spec_dict["serviceAccountName"] = service_account
    if runtime_class:
        pod_spec_dict["runtimeClassName"] = runtime_class
    return {
        "apiVersion": "apps/v1",
        "kind": "DaemonSet",
        "metadata": {
            "name": name,
            "labels": labels,
        },
        "spec": {
            "selector": {"matchLabels": labels},
            "template": {
                "metadata": {"labels": labels},
                "spec": pod_spec_dict,
            },
        },
    }


def owner_reference_patch(pod_name: str, pod_uid: str) -> list[dict[str, Any]]:
    """Build a JSON patch attaching a Pod ownerReference to an object."""
    return [
        {
            "op": "add",
            "path": "/metadata/ownerReferences",
            "value": [
                {
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "name": pod_name,
                    "uid": pod_uid,
                    "controller": True,
                    "blockOwnerDeletion": False,
                }
            ],
        }
    ]


def pod_spec(
    config: SandboxConfig | JobSpec,
    options: PodOptions,
    *,
    container_name: str,
    image: str,
    command: list[str],
    secret_name: str | None = None,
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
    validate_env_collisions(config.env_vars, options)
    env: list[dict[str, Any]] = []
    if config.env_vars and not options.env_vars_in_secret:
        env.extend(
            {"name": str(key), "value": str(value)}
            for key, value in config.env_vars.items()
        )
    if options.secret_env_vars:
        env.extend(
            {"name": key, "valueFrom": {"secretKeyRef": dict(reference)}}
            for key, reference in options.secret_env_vars.items()
        )
    if env:
        container["env"] = env
    env_from: list[dict[str, Any]] = [
        {"secretRef": {"name": name}} for name in options.env_from_secrets
    ]
    if secret_name:
        env_from.append({"secretRef": {"name": secret_name}})
    if env_from:
        container["envFrom"] = env_from
    if config.workdir:
        container["workingDir"] = config.workdir
    if options.image_pull_policy:
        container["imagePullPolicy"] = options.image_pull_policy
    if options.ephemeral_block_volumes:
        container["volumeDevices"] = [
            {"name": vol["name"], "devicePath": vol["device_path"]}
            for vol in options.ephemeral_block_volumes
        ]

    spec: dict[str, Any] = {
        "containers": [container],
        "restartPolicy": "Never",
        # The container runs untrusted code: no API credentials and no
        # service discovery variables unless the caller opts in.
        "automountServiceAccountToken": options.automount_service_account_token,
        "enableServiceLinks": False,
    }
    if options.ephemeral_block_volumes:
        volumes: list[dict[str, Any]] = []
        for vol in options.ephemeral_block_volumes:
            pvc_spec: dict[str, Any] = {
                "accessModes": list(vol["access_modes"]),
                "volumeMode": "Block",
                "resources": {"requests": {"storage": vol["storage"]}},
            }
            if vol.get("storage_class"):
                pvc_spec["storageClassName"] = vol["storage_class"]
            volumes.append(
                {
                    "name": vol["name"],
                    "ephemeral": {
                        "volumeClaimTemplate": {"spec": pvc_spec},
                    },
                }
            )
        spec["volumes"] = volumes
    if options.service_account:
        spec["serviceAccountName"] = options.service_account
    merged_node_selector = {
        **options.node_selector,
        **resolve_gpu_node_selector(options),
    }
    if merged_node_selector:
        spec["nodeSelector"] = merged_node_selector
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
    secret_name: str | None = None,
) -> dict:
    """Build the Pod for one sandbox: one container that stays alive."""
    spec = pod_spec(
        config,
        options,
        container_name=CONTAINER_NAME,
        image=config.image or DEFAULT_IMAGE,
        command=options.command or list(KEEPALIVE_COMMAND),
        secret_name=secret_name,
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
    if secret_name:
        annotations[SECRET_ANNOTATION] = secret_name
    else:
        annotations.pop(SECRET_ANNOTATION, None)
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


def diagnose(
    pod: dict, *, allow_missing_secret: str | None = None
) -> tuple[str, str]:
    """Classify a pod as ``running``, ``pending`` or ``failed``, with why.

    The message comes from the pod's own status: the container's waiting or
    terminated reason, or the scheduler's ``PodScheduled`` condition.

    When *allow_missing_secret* is set, a transient
    ``CreateContainerConfigError`` is treated as ``pending`` rather than
    immediately fatal so kubelet can retry while an atomic Pod-owned Secret
    is being created and synced.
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
        detail_msg = waiting.get("message") or ""
        text = f"{reason}: {detail_msg or 'no detail reported'}"
        if (
            reason == "CreateContainerConfigError"
            and allow_missing_secret is not None
            and (not detail_msg or allow_missing_secret in detail_msg)
        ):
            return "pending", text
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


def _container_status(pod: dict) -> dict:
    statuses = (pod.get("status") or {}).get("containerStatuses") or []
    for entry in statuses:
        if entry.get("name") == CONTAINER_NAME:
            return entry
    return statuses[0] if statuses else {}


def _is_oom(
    *,
    exit_code: int | None,
    term_reason: str,
    term_message: str,
    pod_message: str,
    non_oom_status: bool,
) -> bool:
    if term_reason == "OOMKilled":
        return True
    if _OOM_RE.search(f"{term_reason} {term_message} {pod_message}"):
        return True
    return not non_oom_status and exit_code == 137


def pod_end_status(pod: dict) -> SandboxEnd | None:
    """Extract normalized :class:`SandboxEnd` details from a Pod JSON object.

    Returns ``None`` while the pod is still running or pending with no
    termination reason or deletion timestamp.
    """
    metadata = pod.get("metadata") or {}
    status_dict = pod.get("status") or {}
    phase = pod_phase(pod)
    deletion_ts = metadata.get("deletionTimestamp")
    pod_reason = str(status_dict.get("reason") or "")
    pod_message = str(status_dict.get("message") or "").strip()

    disruption_status: str | None = None
    disruption_message = ""
    for condition in status_dict.get("conditions") or []:
        if (
            condition.get("type") == "DisruptionTarget"
            and condition.get("status") == "True"
        ):
            disruption_status = _DISRUPTION_END_STATUS.get(
                str(condition.get("reason") or ""), "EVICTED"
            )
            disruption_message = str(condition.get("message") or "").strip()
            break

    cs = _container_status(pod)
    state = cs.get("state") or {}
    last_state = cs.get("lastState") or {}
    state_terminated = state.get("terminated") or {}
    last_terminated = last_state.get("terminated") or {}

    is_running = phase == "Running" and "running" in state
    terminated = state_terminated or (last_terminated if not is_running else {})
    raw_exit = terminated.get("exitCode")
    exit_code = (
        int(raw_exit)
        if isinstance(raw_exit, int) and not isinstance(raw_exit, bool)
        else None
    )
    term_reason = str(terminated.get("reason") or "")
    term_message = str(terminated.get("message") or "").strip()
    message = (
        term_message
        or disruption_message
        or pod_message
        or term_reason
        or pod_reason
    )

    if pod_reason == "DeadlineExceeded" or term_reason == "DeadlineExceeded":
        return SandboxEnd(
            status="TIMEOUT",
            exit_code=exit_code,
            message=message or "DeadlineExceeded",
            oom_suspected=False,
        )
    if pod_reason == "Preempted" or disruption_status == "PREEMPTED":
        return SandboxEnd(
            status="PREEMPTED",
            exit_code=exit_code,
            message=message or "Preempted",
            oom_suspected=False,
        )
    if pod_reason in _EVICTED_POD_REASONS or disruption_status == "EVICTED":
        oom = _is_oom(
            exit_code=exit_code,
            term_reason=term_reason,
            term_message=term_message,
            pod_message=pod_message or disruption_message,
            non_oom_status=True,
        )
        return SandboxEnd(
            status="EVICTED",
            exit_code=exit_code,
            message=message or pod_reason or "Evicted",
            oom_suspected=oom,
        )
    if term_reason == "OOMKilled":
        return SandboxEnd(
            status="FAILURE",
            exit_code=exit_code,
            message=message or "OOMKilled",
            oom_suspected=True,
        )
    if phase == "Succeeded" or (
        term_reason == "Completed" and (exit_code is None or exit_code == 0)
    ):
        return SandboxEnd(
            status="SUCCESS",
            exit_code=0 if exit_code is None else exit_code,
            message=message,
            oom_suspected=False,
        )
    if (
        phase == "Failed"
        or state_terminated
        or (last_terminated and not is_running)
    ):
        oom = _is_oom(
            exit_code=exit_code,
            term_reason=term_reason,
            term_message=term_message,
            pod_message=pod_message,
            non_oom_status=bool(deletion_ts),
        )
        return SandboxEnd(
            status="FAILURE",
            exit_code=exit_code,
            message=message or phase,
            oom_suspected=oom,
        )
    if deletion_ts:
        return SandboxEnd(
            status="DELETED",
            exit_code=exit_code,
            message=message or "Pod is marked for deletion",
            oom_suspected=False,
        )
    return None
