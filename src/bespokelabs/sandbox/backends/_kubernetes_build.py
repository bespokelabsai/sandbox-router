"""In-cluster image builds for the Kubernetes backend.

``Sandbox("kubernetes", dockerfile=...)`` builds the image inside the
cluster: a ``batch/v1`` Job runs rootless BuildKit, which builds the
Dockerfile and pushes the result to a registry the caller names.  The build
context travels in a ConfigMap, so no shared volume is needed.

The image tag is a digest of the Dockerfile and the context, and the Job's
name is derived from the image reference.  A finished build Job is therefore
the record that the image exists: creating a sandbox from an unchanged
Dockerfile finds it and builds nothing.

Everything here is a pure function; the client drives the cluster.

``backend_options`` for a build:

  build_registry   Repository the image is pushed to and the sandbox pulls
                   from, e.g. ``registry.example.com/team/sandboxes``.
                   Required with ``dockerfile=``.
  build_push_secret  Name of a ``kubernetes.io/dockerconfigjson`` Secret
                   with push credentials for that repository.
  build_service_account  Service account the build pod runs as, for
                   registries that authenticate the workload itself.
  build_cache_repo  Repository for BuildKit's registry cache, so unchanged
                   layers are not rebuilt.
  build_timeout    Seconds one build may take (default 1800).
  builder_image    BuildKit image to run (default ``BUILDER_IMAGE``); it
                   must be a rootless BuildKit image.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import os
import re
import stat
import tarfile
from dataclasses import dataclass
from typing import Any

from bespokelabs.sandbox.backends import _kubernetes_pod as _pod
from bespokelabs.sandbox.exceptions import SandboxConfigurationError

#: Pinned so a build does not change under an unchanged Dockerfile.
BUILDER_IMAGE = "moby/buildkit:v0.35.1-rootless"
#: Largest compressed build context.  A ConfigMap holds at most 1 MiB.
MAX_CONTEXT_BYTES = 700 * 1024
DEFAULT_BUILD_TIMEOUT = 1800.0
BUILD_KIND = "build"
CONTAINER_NAME = "build"
IMAGE_ANNOTATION = "bespokelabs.sandbox/image"
ARCHIVE_KEY = "context.tar.gz"

OPTION_KEYS = frozenset(
    {
        "build_registry",
        "build_push_secret",
        "build_service_account",
        "build_cache_repo",
        "build_timeout",
        "builder_image",
    }
)

# A repository reference: host[:port]/path, lowercase, without a tag or
# digest.  It is passed to BuildKit inside a comma-separated option, so
# nothing outside this set may appear in it.
_REPOSITORY_RE = re.compile(
    r"[a-z0-9]([a-z0-9._-]*[a-z0-9])?(:[0-9]{1,5})?"
    r"(/[a-z0-9]([a-z0-9._-]*[a-z0-9])?)+"
)
_IMAGE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@-]*")
# The rootless BuildKit image runs as this user, with this home.
_BUILDER_UID = 1000
_BUILDER_HOME = "/home/user"

# Unpacks the context, then hands over to BuildKit with the arguments given.
_BUILD_SCRIPT = (
    "set -e\n"
    "mkdir -p /workspace/src\n"
    f"tar xzf /input/{ARCHIVE_KEY} -C /workspace/src\n"
    'exec buildctl-daemonless.sh build "$@"\n'
)


@dataclass(frozen=True)
class BuildOptions:
    """Validated ``build_*`` options of one sandbox."""

    registry: str | None = None
    push_secret: str | None = None
    service_account: str | None = None
    cache_repo: str | None = None
    timeout: float = DEFAULT_BUILD_TIMEOUT
    builder_image: str = BUILDER_IMAGE


def _bad(message: str) -> SandboxConfigurationError:
    return SandboxConfigurationError(message, backend=_pod.BACKEND, op="create")


def _text(options: dict, key: str) -> str | None:
    value = options.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise _bad(f"backend_options['{key}'] must be a non-empty string")
    return value.strip()


def _repository(options: dict, key: str) -> str | None:
    value = _text(options, key)
    if value is not None and not _REPOSITORY_RE.fullmatch(value):
        raise _bad(
            f"backend_options['{key}'] must be a repository such as "
            "'registry.example.com/team/sandboxes', without a tag"
        )
    return value


def split_options(backend_options: dict) -> tuple[BuildOptions, dict]:
    """Split ``backend_options`` into build options and the pod's own."""
    options = dict(backend_options or {})
    build = {key: options.pop(key) for key in OPTION_KEYS if key in options}
    raw_timeout = build.get("build_timeout", DEFAULT_BUILD_TIMEOUT)
    try:
        timeout = float(raw_timeout)
    except (TypeError, ValueError):
        timeout = 0.0
    if isinstance(raw_timeout, bool) or not 0 < timeout < float("inf"):
        raise _bad(
            "backend_options['build_timeout'] must be a positive number of "
            f"seconds, got {raw_timeout!r}"
        )
    builder_image = _text(build, "builder_image") or BUILDER_IMAGE
    if not _IMAGE_RE.fullmatch(builder_image):
        raise _bad("backend_options['builder_image'] is not an image name")
    return (
        BuildOptions(
            registry=_repository(build, "build_registry"),
            push_secret=_text(build, "build_push_secret"),
            service_account=_text(build, "build_service_account"),
            cache_repo=_repository(build, "build_cache_repo"),
            timeout=timeout,
            builder_image=builder_image,
        ),
        options,
    )


# -- Build context -------------------------------------------------------------


def _add(tar: tarfile.TarFile, path: str, name: str) -> None:
    """Add one file, directory or symlink with reproducible metadata."""
    info = tar.gettarinfo(path, arcname=name)
    if info is None or not (info.isfile() or info.isdir() or info.issym()):
        return
    executable = bool(info.mode & stat.S_IXUSR)
    info.mode = 0o755 if info.isdir() or executable else 0o644
    info.mtime = 0
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    if info.isfile():
        with open(path, "rb") as source:
            tar.addfile(info, source)
    else:
        tar.addfile(info)


def pack_context(dockerfile: str, context_dir: str) -> tuple[bytes, str]:
    """Pack the build inputs; return ``(tar.gz bytes, content digest)``.

    The archive holds the context under ``context/`` and the Dockerfile as
    ``dockerfile/Dockerfile``, so a Dockerfile outside its context works.
    File times and owners are dropped: the same files always give the same
    archive and digest.  Raises when the archive would not fit a ConfigMap.
    """
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for root, directories, files in os.walk(context_dir):
            directories.sort()
            relative = os.path.relpath(root, context_dir)
            base = "context" if relative == "." else f"context/{relative}"
            for entry in sorted(directories + files):
                path = os.path.join(root, entry)
                _add(tar, path, f"{base}/{entry}".replace(os.sep, "/"))
        _add(tar, dockerfile, "dockerfile/Dockerfile")
    content = raw.getvalue()
    packed = io.BytesIO()
    with gzip.GzipFile(fileobj=packed, mode="wb", mtime=0) as archive:
        archive.write(content)
    data = packed.getvalue()
    if len(data) > MAX_CONTEXT_BYTES:
        raise _bad(
            f"The build context '{context_dir}' is {len(data)} bytes "
            f"compressed; the kubernetes backend ships it in a ConfigMap and "
            f"takes at most {MAX_CONTEXT_BYTES}. Pass a smaller context_dir, "
            "or build and push the image yourself and use image="
        )
    return data, hashlib.sha256(content).hexdigest()


def image_ref(build: BuildOptions, digest: str) -> str:
    """Return the content-addressed reference the build pushes."""
    if build.registry is None:
        raise _bad(
            "dockerfile= on kubernetes needs backend_options"
            "['build_registry']: the repository to push the built image to"
        )
    # The builder is part of what the image is made by, so a new builder
    # image builds again instead of reusing an old result.
    key = hashlib.sha256(f"{digest}\n{build.builder_image}".encode())
    return f"{build.registry}:{key.hexdigest()[:32]}"


def job_name(image: str) -> str:
    """Return the build Job's name, which is fixed by the image it builds."""
    return f"sandbox-build-{hashlib.sha256(image.encode()).hexdigest()[:20]}"


# -- Manifests -----------------------------------------------------------------


def _labels(name: str) -> dict[str, str]:
    return {
        _pod.MANAGED_BY_LABEL: _pod.MANAGED_BY,
        _pod.KIND_LABEL: BUILD_KIND,
        _pod.ID_LABEL: name,
    }


def pod_selector(name: str) -> str:
    return f"{_pod.ID_LABEL}={name},{_pod.KIND_LABEL}={BUILD_KIND}"


def build_args(image: str, build: BuildOptions) -> list[str]:
    """Return the ``buildctl build`` arguments for one image."""
    args = [
        "--frontend",
        "dockerfile.v0",
        "--local",
        "context=/workspace/src/context",
        "--local",
        "dockerfile=/workspace/src/dockerfile",
        "--output",
        f"type=image,name={image},push=true",
    ]
    if build.cache_repo:
        args += [
            "--import-cache",
            f"type=registry,ref={build.cache_repo}",
            "--export-cache",
            f"type=registry,ref={build.cache_repo},mode=max",
        ]
    return args


def job_manifest(name: str, image: str, build: BuildOptions) -> dict:
    """Build the Job that runs rootless BuildKit and pushes *image*."""
    volumes: list[dict[str, Any]] = [
        {"name": "input", "configMap": {"name": name}},
        {"name": "workspace", "emptyDir": {}},
        {"name": "buildkit", "emptyDir": {}},
    ]
    mounts = [
        {"name": "input", "mountPath": "/input", "readOnly": True},
        {"name": "workspace", "mountPath": "/workspace"},
        # BuildKit's state; an emptyDir, as the upstream rootless Job does.
        {
            "name": "buildkit",
            "mountPath": f"{_BUILDER_HOME}/.local/share/buildkit",
        },
    ]
    env = [
        # Rootless BuildKit cannot create a PID namespace inside a pod.
        {"name": "BUILDKITD_FLAGS", "value": "--oci-worker-no-process-sandbox"}
    ]
    if build.push_secret:
        volumes.append(
            {
                "name": "registry-auth",
                "secret": {
                    "secretName": build.push_secret,
                    "items": [
                        {"key": ".dockerconfigjson", "path": "config.json"}
                    ],
                },
            }
        )
        mounts.append(
            {
                "name": "registry-auth",
                "mountPath": f"{_BUILDER_HOME}/.docker",
                "readOnly": True,
            }
        )
        env.append(
            {"name": "DOCKER_CONFIG", "value": f"{_BUILDER_HOME}/.docker"}
        )
    container = {
        "name": CONTAINER_NAME,
        "image": build.builder_image,
        "command": ["sh", "-c", _BUILD_SCRIPT, "sh", *build_args(image, build)],
        "env": env,
        "volumeMounts": mounts,
        "securityContext": {
            "privileged": False,
            "runAsUser": _BUILDER_UID,
            "runAsGroup": _BUILDER_UID,
            # Rootless BuildKit sets up a user namespace and mounts inside
            # it, which the default seccomp and AppArmor profiles forbid.
            "seccompProfile": {"type": "Unconfined"},
            "appArmorProfile": {"type": "Unconfined"},
        },
    }
    pod: dict[str, Any] = {
        "containers": [container],
        "volumes": volumes,
        "restartPolicy": "Never",
        "automountServiceAccountToken": False,
        "enableServiceLinks": False,
        "securityContext": {"fsGroup": _BUILDER_UID},
    }
    if build.service_account:
        pod["serviceAccountName"] = build.service_account
    return {
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {
            "name": name,
            "labels": _labels(name),
            "annotations": {IMAGE_ANNOTATION: image},
        },
        "spec": {
            "backoffLimit": 0,
            "activeDeadlineSeconds": int(build.timeout),
            "template": {
                "metadata": {
                    "labels": _labels(name),
                    # Clusters older than 1.30 read the AppArmor profile
                    # from this annotation instead of the field above.
                    "annotations": {
                        "container.apparmor.security.beta.kubernetes.io/"
                        f"{CONTAINER_NAME}": "unconfined"
                    },
                },
                "spec": pod,
            },
        },
    }


def context_configmap(name: str, archive: bytes, job: dict) -> dict:
    """Build the ConfigMap that carries the context to the build pod.

    The build Job owns it, so deleting the Job deletes the ConfigMap.
    """
    return {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": name,
            "labels": _labels(name),
            "ownerReferences": [
                {
                    "apiVersion": "batch/v1",
                    "kind": "Job",
                    "name": name,
                    "uid": (job.get("metadata") or {}).get("uid"),
                }
            ],
        },
        "binaryData": {ARCHIVE_KEY: base64.b64encode(archive).decode()},
    }


def job_state(job: dict) -> str:
    """Classify a build Job as ``complete``, ``failed`` or ``running``."""
    for condition in (job.get("status") or {}).get("conditions") or []:
        if condition.get("status") != "True":
            continue
        if condition.get("type") == "Complete":
            return "complete"
        if condition.get("type") == "Failed":
            return "failed"
    return "running"


def failure_message(job: dict) -> str:
    for condition in (job.get("status") or {}).get("conditions") or []:
        if condition.get("type") == "Failed":
            reason = condition.get("reason") or "Failed"
            return f"{reason}: {condition.get('message') or 'no detail'}"
    return "Failed"
