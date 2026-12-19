"""Kubernetes sandbox backend: one Pod per sandbox on a cluster you run.

A sandbox is a single-container Pod kept alive by an idle command; commands
and file transfers go through the Kubernetes exec API.

Configuration (``backend_options`` wins over the environment):

  context          kubeconfig context; else ``KUBERNETES_CONTEXT``, else the
                   kubeconfig's current context.  Inside a pod, with no
                   context given, the pod's own service account is used.
  namespace        Namespace for the pod; else ``KUBERNETES_NAMESPACE``, else
                   the namespace of the pod or kubeconfig context, else
                   ``default``.
  labels           Pod labels (sanitized), matched by ``list_sandboxes``.
  annotations      Pod annotations.
  command          Container command instead of the idle keep-alive: an argv
                   list, or a shell string run with ``sh -c``.  It must keep
                   running for the sandbox to stay usable.
  service_account  Service account the pod runs as.
  automount_service_account_token  Mount that account's API token in the
                   pod.  Default ``False``.
  node_selector / tolerations / runtime_class  Scheduling and runtime, e.g.
                   ``runtime_class="gvisor"`` for a sandboxed runtime.
  image_pull_secrets / image_pull_policy  Names of pull Secrets; ``Always``,
                   ``IfNotPresent`` or ``Never``.
  privileged       Run the container privileged.  Default ``False``.
  gpu_resource     Extended resource that ``gpu`` counts (default
                   ``nvidia.com/gpu``).
  create_timeout   Seconds to wait for the pod to run (default 300).
"""

from __future__ import annotations

import copy
import hashlib
import io
import json
import logging
import math
import os
import pathlib
import tarfile
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from bespokelabs.sandbox._labels import ALNUM_EDGE_LABEL_VALUE_PATTERN
from bespokelabs.sandbox.backends import _kubernetes_build as _build
from bespokelabs.sandbox.backends import _kubernetes_job as _job
from bespokelabs.sandbox.backends import _kubernetes_pod as _pod
from bespokelabs.sandbox.exceptions import (
    BackendNotInstalledError,
    ErrorOutcome,
    FeatureNotSupportedError,
    SandboxAuthenticationError,
    SandboxConfigurationError,
    SandboxConnectionError,
    SandboxCreationError,
    SandboxError,
    SandboxExecutionError,
    SandboxNotFoundError,
    SandboxPathNotFoundError,
    SandboxTimeoutError,
)
from bespokelabs.sandbox.types import (
    BackendCapabilities,
    ExposedPort,
    FileInfo,
    JobSpec,
    JobState,
    JobStatus,
    SandboxConfig,
    SandboxEnd,
    SandboxListing,
    SandboxResult,
    SandboxSessionState,
    SnapshotInfo,
)

logger = logging.getLogger(__name__)

_BACKEND = _pod.BACKEND
_NAMESPACE_FILE = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"
_POLL_SECS = 1.0
# How long destroy() waits for a pod to stop before removing the
# NetworkPolicy that was blocking its egress.
_DELETE_WAIT_SECS = 60.0
_LIST_PAGE_SIZE = 500
_BUILD_POLL_SECS = 2.0
# How long past its own deadline a build Job is given to report failure.
_BUILD_GRACE_SECS = 60.0
_BUILD_LOG_LINES = 40
_STDIN_CHUNK = 32 * 1024
# Channels of the exec stream, and the websocket opcodes that carry them.
_STDIN, _STDOUT, _STDERR, _STATUS = 0, 1, 2, 3
_OP_TEXT, _OP_BINARY, _OP_CLOSE = 0x1, 0x2, 0x8
_DEFAULT_EXEC_TIMEOUT = 600

# Runs a shell string with bash where the image has it, else with sh.
_SHELL = (
    'if command -v bash >/dev/null 2>&1; then exec bash -c "$0"; '
    'else exec sh -c "$0"; fi'
)
# Unpacks a tar archive of a known size from stdin.  ``head`` ends the input
# at that size, so tar finishes without stdin being closed: the exec API
# cannot half-close stdin on older clusters, and BusyBox tar reads to EOF.
_UNTAR = 'mkdir -p "$1" && head -c "$2" | tar xf - -C "$1"'


@dataclass
class _Cluster:
    """API clients for one kubeconfig context (or the in-cluster account)."""

    core: Any
    networking: Any
    batch: Any
    # stream() swaps the transport of the ApiClient it is given, so exec
    # calls get their own client and connect one at a time.
    exec_core: Any
    stream: Callable[..., Any]
    # Raised by the websocket when a read outlives its timeout.
    ws_timeout: type[BaseException]
    namespace: str
    context: str | None
    exec_lock: threading.Lock
    apps: Any = None

    @staticmethod
    def call(method: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        """Call an API method and return the response body as plain JSON.

        The client's typed models are skipped on purpose: what they accept
        differs between client releases, and a delete can answer with either
        the object or a ``Status``.
        """
        response = method(*args, _preload_content=False, **kwargs)
        data = getattr(response, "data", None)
        return json.loads(data) if data else {}

    def list_all(
        self, method: Callable[..., Any], namespace: str, **kwargs: Any
    ) -> list[dict]:
        """Return every item of a list call, across all of its pages."""
        items: list[dict] = []
        token: str | None = None
        while True:
            page_kwargs = {**kwargs, "limit": _LIST_PAGE_SIZE}
            if token:
                page_kwargs["_continue"] = token
            page = self.call(method, namespace, **page_kwargs)
            items.extend(page.get("items") or [])
            token = (page.get("metadata") or {}).get("continue")
            if not token:
                return items


def _validate_timeout(value: object, *, op: str) -> float | int:
    valid = False
    if not isinstance(value, bool) and isinstance(value, (int, float)):
        try:
            valid = math.isfinite(float(value)) and value > 0
        except OverflowError:
            valid = False
    if not valid:
        raise SandboxConfigurationError(
            "timeout must be a finite number greater than 0, " f"got {value!r}",
            backend=_BACKEND,
            op=op,
        )
    return value


def _is_missing_path_stderr(stderr: bytes) -> bool:
    return (
        "no such file or directory" in stderr.decode(errors="replace").lower()
    )


def _status_of(exc: BaseException) -> int | None:
    status = getattr(exc, "status", None)
    return status if isinstance(status, int) else None


def _api_message(exc: BaseException) -> str:
    """Return the API server's own message for a failed call, if any."""
    body = getattr(exc, "body", None)
    if isinstance(body, bytes):
        body = body.decode(errors="replace")
    if isinstance(body, str) and body:
        try:
            parsed = json.loads(body)
        except ValueError:
            return body
        if isinstance(parsed, dict) and parsed.get("message"):
            return str(parsed["message"])
        return body
    return str(getattr(exc, "reason", None) or exc)


def _classify(
    exc: Exception,
    *,
    op: str,
    what: str,
) -> SandboxError:
    """Translate a Kubernetes client failure into the public error types."""
    common: dict[str, Any] = {
        "backend": _BACKEND,
        "op": op,
    }
    status = _status_of(exc)
    message = _api_message(exc)
    if status in (401, 403):
        return SandboxAuthenticationError(
            f"Kubernetes refused to {what}: {message}", **common
        )
    if status == 404:
        return SandboxNotFoundError(
            f"Kubernetes could not {what}: {message}", **common
        )
    if status is None and (
        isinstance(exc, (ConnectionError, TimeoutError))
        or type(exc).__module__.startswith("urllib3")
    ):
        return SandboxConnectionError(
            f"Could not reach Kubernetes to {what}: {exc}", **common
        )
    error = SandboxCreationError if op == "create" else SandboxExecutionError
    return error(f"Kubernetes failed to {what}: {message}", **common)


def _created_at(pod: dict) -> datetime | None:
    raw = (pod.get("metadata") or {}).get("creationTimestamp")
    if isinstance(raw, datetime):
        return raw
    if not isinstance(raw, str):
        return None
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None


class KubernetesClient:
    """Factory for sandboxes that run as Pods on a Kubernetes cluster.

    Credentials are loaded on first use, once per kubeconfig context, and
    reused for every session created through this client.
    """

    # Built in the cluster and pushed to backend_options["build_registry"].
    # "allowlist" covers CIDRs only; domains raise in create().
    capabilities = BackendCapabilities(
        signed_url_transfer=True,
        dockerfile=True,
        network_modes=frozenset({"public", "none", "allowlist"}),
        expose_port=True,
        image_based=True,
        docker=True,
        disk=True,
        label_value_pattern=ALNUM_EDGE_LABEL_VALUE_PATTERN,
    )

    def __init__(
        self,
        *,
        namespace: str | None = None,
        network_policy_labels: dict[str, str] | None = None,
        gpu_node_selector_key: str | None = None,
        gpu_type_node_selectors: dict[str, dict[str, str]] | None = None,
        exec_timeout: float | int | None = None,
        ephemeral_block_volumes: list[dict[str, Any]] | None = None,
    ) -> None:
        try:
            import kubernetes  # type: ignore[import-untyped]
            import kubernetes.client  # noqa: F401
            import kubernetes.config  # noqa: F401
            import kubernetes.stream  # noqa: F401

            # The exec transport; a dependency of the kubernetes package.
            import websocket  # type: ignore[import-untyped]
        except ImportError as exc:
            raise BackendNotInstalledError(
                "Kubernetes client not installed. Run: "
                "pip install 'bespokelabs-sandbox[kubernetes]'"
            ) from exc
        if namespace is not None and (
            not isinstance(namespace, str) or not namespace.strip()
        ):
            raise SandboxConfigurationError(
                "namespace must be a non-empty string",
                backend=_BACKEND,
                op="init",
            )
        if gpu_node_selector_key is not None and (
            not isinstance(gpu_node_selector_key, str)
            or not gpu_node_selector_key.strip()
        ):
            raise SandboxConfigurationError(
                "gpu_node_selector_key must be a non-empty string",
                backend=_BACKEND,
                op="init",
            )
        self._default_namespace = (
            namespace.strip() if namespace is not None else None
        )
        self._default_network_policy_labels = (
            _pod.validate_network_policy_labels(
                dict(network_policy_labels), op="init"
            )
            if network_policy_labels is not None
            else {}
        )
        self._default_gpu_node_selector_key = (
            gpu_node_selector_key.strip()
            if gpu_node_selector_key is not None
            else None
        )
        self._default_gpu_type_node_selectors = (
            _pod.parse_gpu_type_node_selectors(
                gpu_type_node_selectors, op="init"
            )
            if gpu_type_node_selectors is not None
            else {}
        )
        self._default_exec_timeout = (
            float(_validate_timeout(exec_timeout, op="init"))
            if exec_timeout is not None
            else None
        )
        if ephemeral_block_volumes is not None:
            # Validate up front so bad client config fails fast at init.
            _pod.parse_ephemeral_block_volumes(
                ephemeral_block_volumes, op="init"
            )
        self._default_ephemeral_block_volumes = (
            copy.deepcopy(list(ephemeral_block_volumes))
            if ephemeral_block_volumes is not None
            else None
        )
        self._k8s = kubernetes
        self._websocket = websocket
        self._clusters: dict[str, _Cluster] = {}
        # create() may run concurrently (e.g. via AsyncSandboxClient);
        # guard the one-time credential load.
        self._connect_lock = threading.Lock()

    # -- Connection ---------------------------------------------------------

    def _cluster(self, context: str | None, op: str) -> _Cluster:
        context = context or os.environ.get("KUBERNETES_CONTEXT") or None
        key = context or ""
        cluster = self._clusters.get(key)
        if cluster is None:
            with self._connect_lock:
                cluster = self._clusters.get(key)
                if cluster is None:
                    cluster = self._connect(context, op)
                    self._clusters[key] = cluster
        return cluster

    def _connect(self, context: str | None, op: str) -> _Cluster:
        k8s = self._k8s
        configuration = k8s.client.Configuration()
        namespace = None
        in_cluster = False
        if context is None:
            try:
                k8s.config.load_incluster_config(
                    client_configuration=configuration
                )
                in_cluster = True
            except k8s.config.ConfigException:
                pass
        try:
            if in_cluster:
                namespace = _read_text(_NAMESPACE_FILE)
            else:
                k8s.config.load_kube_config(
                    context=context, client_configuration=configuration
                )
                namespace = _context_namespace(k8s.config, context)
        except Exception as exc:
            raise SandboxAuthenticationError(
                "No usable Kubernetes credentials: not running in a pod and "
                f"the kubeconfig could not be loaded ({exc})",
                backend=_BACKEND,
                op=op,
            ) from exc
        api_client = k8s.client.ApiClient(configuration)
        apps_cls = getattr(k8s.client, "AppsV1Api", None)
        return _Cluster(
            core=k8s.client.CoreV1Api(api_client),
            networking=k8s.client.NetworkingV1Api(api_client),
            batch=k8s.client.BatchV1Api(api_client),
            apps=apps_cls(api_client) if apps_cls is not None else None,
            exec_core=k8s.client.CoreV1Api(k8s.client.ApiClient(configuration)),
            stream=k8s.stream.stream,
            ws_timeout=self._websocket.WebSocketTimeoutException,
            namespace=namespace or "default",
            context=context,
            exec_lock=threading.Lock(),
        )

    def _namespace(self, cluster: _Cluster, namespace: str | None) -> str:
        return (
            namespace
            or self._default_namespace
            or os.environ.get("KUBERNETES_NAMESPACE")
            or cluster.namespace
        )

    def _merge_client_defaults(self, pod_options: dict[str, Any]) -> dict:
        merged = dict(pod_options)
        if self._default_network_policy_labels:
            raw_net = merged.get("network_policy_labels")
            if raw_net is None:
                merged["network_policy_labels"] = dict(
                    self._default_network_policy_labels
                )
            elif isinstance(raw_net, dict):
                merged["network_policy_labels"] = {
                    **self._default_network_policy_labels,
                    **raw_net,
                }
        if (
            self._default_gpu_node_selector_key is not None
            and "gpu_node_selector_key" not in merged
        ):
            merged["gpu_node_selector_key"] = (
                self._default_gpu_node_selector_key
            )
        if self._default_gpu_type_node_selectors:
            raw_map = merged.get("gpu_type_node_selectors")
            if raw_map is None:
                merged["gpu_type_node_selectors"] = {
                    k: dict(v)
                    for k, v in self._default_gpu_type_node_selectors.items()
                }
            elif isinstance(raw_map, dict):
                merged["gpu_type_node_selectors"] = {
                    **{
                        k: dict(v)
                        for k, v in (
                            self._default_gpu_type_node_selectors.items()
                        )
                    },
                    **raw_map,
                }
        if (
            self._default_exec_timeout is not None
            and "exec_timeout" not in merged
        ):
            merged["exec_timeout"] = self._default_exec_timeout
        if (
            self._default_ephemeral_block_volumes is not None
            and "ephemeral_block_volumes" not in merged
        ):
            merged["ephemeral_block_volumes"] = copy.deepcopy(
                self._default_ephemeral_block_volumes
            )
        return merged

    # -- Sessions -----------------------------------------------------------

    def create(self, config: SandboxConfig) -> KubernetesSession:
        build, pod_options = _build.split_options(config.backend_options)
        options = _pod.parse_options(self._merge_client_defaults(pod_options))
        name = f"sandbox-{uuid.uuid4().hex[:16]}"
        policy = _pod.network_policy_manifest(
            name, config.network, _pod.network_mode(config)
        )
        policy_name = name if policy else None
        secret_data = _pod.ephemeral_secret_data(config.env_vars, options)
        secret_name = _pod.ephemeral_secret_name(name) if secret_data else None
        manifest = _pod.pod_manifest(
            name,
            config,
            options,
            policy_name=policy_name,
            secret_name=secret_name,
        )
        archive = image = None
        if config.dockerfile:
            archive, digest = _build.pack_context(
                config.dockerfile,
                config.context_dir or os.path.dirname(config.dockerfile),
            )
            image = _build.image_ref(build, digest)
            manifest["spec"]["containers"][0]["image"] = image
        cluster = self._cluster(options.context, "create")
        namespace = self._namespace(cluster, options.namespace)
        if archive is not None and image is not None:
            self._build_image(cluster, namespace, archive, image, build)
        session = KubernetesSession(
            cluster=cluster,
            namespace=namespace,
            name=name,
            policy_name=policy_name,
            secret_name=secret_name,
            timeout=(
                options.exec_timeout
                if options.exec_timeout is not None
                else config.timeout_secs
            ),
        )
        # The names are ours, so whatever a failed or interrupted create left
        # behind can be deleted even when the create call's reply was lost.
        step_what = f"create pod {namespace}/{name}"
        try:
            if policy:
                # Before the pod, so it never runs with egress open.
                step_what = f"create network policy {namespace}/{name}"
                cluster.call(
                    cluster.networking.create_namespaced_network_policy,
                    namespace,
                    policy,
                )
            step_what = f"create pod {namespace}/{name}"
            created_pod = cluster.call(
                cluster.core.create_namespaced_pod, namespace, manifest
            )
            if secret_name is not None:
                pod_meta = (
                    created_pod.get("metadata")
                    if isinstance(created_pod, dict)
                    else None
                ) or {}
                pod_uid = pod_meta.get("uid")
                pod_name = str(pod_meta.get("name") or name)
                if not pod_uid:
                    raise SandboxCreationError(
                        f"Kubernetes did not return metadata.uid for pod "
                        f"{namespace}/{pod_name}",
                        backend=_BACKEND,
                        op="create",
                    )
                secret_body = _pod.secret_manifest(
                    secret_name,
                    pod_name,
                    manifest["metadata"]["labels"],
                    secret_data,
                    owner_uid=str(pod_uid),
                )
                step_what = f"create secret {namespace}/{secret_name}"
                cluster.call(
                    cluster.core.create_namespaced_secret,
                    namespace,
                    secret_body,
                )
            session.wait_running(options.create_timeout)
        except Exception as exc:
            cleanup = session.cleanup_after_failed_create()
            error = (
                exc
                if isinstance(exc, SandboxError)
                else _classify(exc, op="create", what=step_what)
            )
            error.context.update(pod=f"{namespace}/{name}", cleanup=cleanup)
            if cleanup != "deleted":
                # The pod may still exist: a retry could run a second one.
                error.outcome = ErrorOutcome.UNKNOWN
                error.retryable = False
            if error is exc:
                raise
            raise error from exc
        except BaseException:
            # KeyboardInterrupt / SystemExit: still clean up, then propagate.
            session.cleanup_after_failed_create()
            raise
        return session

    # -- Image builds -------------------------------------------------------

    def _build_image(
        self,
        cluster: _Cluster,
        namespace: str,
        archive: bytes,
        image: str,
        build: _build.BuildOptions,
    ) -> None:
        """Make sure *image* has been built and pushed by a build Job.

        The Job's name is fixed by the image, so a Job that already finished
        means there is nothing to build, and one that is still running
        (started by another create) is waited for rather than duplicated.
        A failed Job is deleted, so the next create builds again.
        """
        name = _build.job_name(image)
        batch = cluster.batch
        try:
            job = self._read_build(cluster, namespace, name)
            if job is not None and _build.job_state(job) == "complete":
                return
            if job is not None and _build.job_state(job) == "failed":
                self._delete_build(cluster, namespace, name, wait=True)
                job = None
            if job is None:
                try:
                    job = cluster.call(
                        batch.create_namespaced_job,
                        namespace,
                        _build.job_manifest(name, image, build),
                    )
                except Exception as exc:
                    if _status_of(exc) != 409:
                        raise
                    job = cluster.call(
                        batch.read_namespaced_job, name, namespace
                    )
            try:
                cluster.call(
                    cluster.core.create_namespaced_config_map,
                    namespace,
                    _build.context_configmap(name, archive, job),
                )
            except Exception as exc:
                # Already there: the context of the same build.
                if _status_of(exc) != 409:
                    raise
            deadline = time.monotonic() + build.timeout + _BUILD_GRACE_SECS
            while _build.job_state(job) != "complete":
                if _build.job_state(job) == "failed":
                    output = self._build_output(cluster, namespace, name)
                    self._delete_build(cluster, namespace, name, wait=False)
                    raise SandboxCreationError(
                        f"Image build for {image} failed "
                        f"({_build.failure_message(job)}){output}",
                        backend=_BACKEND,
                        op="create",
                        context={"image": image},
                    )
                if time.monotonic() >= deadline:
                    self._delete_build(cluster, namespace, name, wait=False)
                    raise SandboxTimeoutError(
                        f"Image build for {image} did not finish within "
                        f"{build.timeout:g}s",
                        backend=_BACKEND,
                        op="create",
                        context={"image": image},
                    )
                time.sleep(_BUILD_POLL_SECS)
                job = cluster.call(batch.read_namespaced_job, name, namespace)
            # The finished Job stays, as the record that the image exists;
            # its context is no longer needed.
            try:
                cluster.call(
                    cluster.core.delete_namespaced_config_map, name, namespace
                )
            except Exception as exc:
                if _status_of(exc) != 404:
                    raise
        except SandboxError:
            raise
        except Exception as exc:
            raise _classify(
                exc, op="create", what=f"build image {image}"
            ) from exc

    @staticmethod
    def _read_build(cluster: _Cluster, namespace: str, name: str) -> Any:
        try:
            return cluster.call(
                cluster.batch.read_namespaced_job, name, namespace
            )
        except Exception as exc:
            if _status_of(exc) != 404:
                raise
            return None

    def _delete_build(
        self, cluster: _Cluster, namespace: str, name: str, *, wait: bool
    ) -> None:
        """Delete a build Job with its pods and context; optionally wait."""
        try:
            cluster.call(
                cluster.batch.delete_namespaced_job,
                name,
                namespace,
                # The API's default for a Job would orphan its pods.
                propagation_policy="Background",
            )
        except Exception as exc:
            if _status_of(exc) != 404:
                raise
        deadline = time.monotonic() + _DELETE_WAIT_SECS
        while wait and self._read_build(cluster, namespace, name) is not None:
            if time.monotonic() >= deadline:
                raise SandboxTimeoutError(
                    f"Failed build job {namespace}/{name} is still being "
                    f"deleted after {_DELETE_WAIT_SECS:g}s",
                    backend=_BACKEND,
                    op="create",
                )
            time.sleep(_POLL_SECS)

    @staticmethod
    def _build_output(cluster: _Cluster, namespace: str, name: str) -> str:
        """Return the end of a build's output, for an error; best effort."""
        try:
            pods = cluster.list_all(
                cluster.core.list_namespaced_pod,
                namespace,
                label_selector=_build.pod_selector(name),
            )
            response = cluster.core.read_namespaced_pod_log(
                pods[-1]["metadata"]["name"],
                namespace,
                container=_build.CONTAINER_NAME,
                tail_lines=_BUILD_LOG_LINES,
                _preload_content=False,
            )
            text = (getattr(response, "data", b"") or b"").decode(
                errors="replace"
            )
        except Exception:
            return ""
        return f"; last output:\n{text.strip()}" if text.strip() else ""

    def resume(
        self, data: dict, *, exec_timeout: float | int | None = None
    ) -> KubernetesSession:
        """Reattach to the pod named by a session's ``session_state()``.

        Raises ``SandboxNotFoundError`` when the pod is gone.  A pod that
        exists but no longer runs (it finished, failed or hit its deadline)
        is still returned so it can be destroyed; commands on it fail with
        the pod's phase.  Pass *exec_timeout* (or include ``"timeout"`` in
        *data*) to override the default 600s per-command timeout.
        """
        try:
            name = str(data["pod_name"])
        except (KeyError, TypeError) as exc:
            raise SandboxCreationError(
                "Kubernetes session state has no 'pod_name'",
                backend=_BACKEND,
                op="resume",
            ) from exc
        if exec_timeout is not None:
            timeout = _validate_timeout(exec_timeout, op="resume")
        elif data.get("timeout") is not None:
            timeout = _validate_timeout(data["timeout"], op="resume")
        else:
            timeout = _DEFAULT_EXEC_TIMEOUT
        cluster = self._cluster(data.get("context"), "resume")
        namespace = self._namespace(cluster, data.get("namespace"))
        try:
            pod = cluster.call(
                cluster.core.read_namespaced_pod, name, namespace
            )
        except Exception as exc:
            raise _classify(
                exc, op="resume", what=f"read pod {namespace}/{name}"
            ) from exc
        return KubernetesSession(
            cluster=cluster,
            namespace=namespace,
            name=name,
            policy_name=_policy_name(pod),
            secret_name=_secret_name(pod),
            timeout=timeout,
        )

    def get_end_status(
        self,
        pod_name: str,
        *,
        namespace: str | None = None,
        context: str | None = None,
    ) -> SandboxEnd | None:
        """Return normalized termination details for a pod, or ``None`` if active.

        Accepts either ``"<namespace>/<pod_name>"`` or a bare pod name with an
        optional *namespace*.  Returns ``SandboxEnd(status="NOT_FOUND", ...)``
        when the pod no longer exists (HTTP 404).
        """
        if "/" in pod_name and namespace is None:
            namespace, pod_name = pod_name.split("/", 1)
        cluster = self._cluster(context, "get_end_status")
        resolved_ns = self._namespace(cluster, namespace)
        return _read_end_status(cluster, resolved_ns, pod_name)

    def cleanup_orphaned_secrets(
        self,
        *,
        namespace: str | None = None,
        context: str | None = None,
    ) -> list[str]:
        """Delete managed ``sandbox-env-*`` Secrets whose pod no longer exists.

        Returns the names of deleted Secrets. Useful for sweeping Secrets left
        behind by older releases or external pod deletion.
        """
        cluster = self._cluster(context, "cleanup_orphaned_secrets")
        resolved_ns = self._namespace(cluster, namespace)
        selector = (
            f"{_pod.MANAGED_BY_LABEL}={_pod.MANAGED_BY},"
            f"{_pod.KIND_LABEL}={_pod.SANDBOX_KIND}"
        )
        try:
            secrets = cluster.list_all(
                cluster.core.list_namespaced_secret,
                resolved_ns,
                label_selector=selector,
            )
            pods = cluster.list_all(
                cluster.core.list_namespaced_pod,
                resolved_ns,
                label_selector=selector,
            )
        except Exception as exc:
            raise _classify(
                exc,
                op="cleanup_orphaned_secrets",
                what=f"list secrets/pods in {resolved_ns}",
            ) from exc
        live_pods = {
            (pod.get("metadata") or {}).get("name")
            for pod in pods
            if isinstance(pod, dict)
        }
        deleted: list[str] = []
        for secret in secrets:
            meta = secret.get("metadata") or {}
            sec_name = str(meta.get("name") or "")
            if not sec_name.startswith("sandbox-env-"):
                continue
            pod_id = (meta.get("labels") or {}).get(_pod.ID_LABEL)
            if pod_id and pod_id in live_pods:
                continue
            try:
                cluster.call(
                    cluster.core.delete_namespaced_secret,
                    sec_name,
                    resolved_ns,
                )
                deleted.append(sec_name)
            except Exception as exc:
                if _status_of(exc) != 404:
                    raise _classify(
                        exc,
                        op="cleanup_orphaned_secrets",
                        what=f"delete orphaned secret {resolved_ns}/{sec_name}",
                    ) from exc
        return deleted

    def warm_image(
        self,
        image: str,
        *,
        namespace: str | None = None,
        context: str | None = None,
        node_selector: dict[str, str] | None = None,
        tolerations: list[dict[str, Any]] | None = None,
        image_pull_secrets: list[str] | None = None,
        image_pull_policy: str | None = None,
        service_account: str | None = None,
        runtime_class: str | None = None,
        bootstrap_image: str = _pod.PREPULL_BOOTSTRAP_IMAGE,
        pause_image: str = _pod.PREPULL_PAUSE_IMAGE,
        timeout: float = 300.0,
        cleanup: bool = True,
    ) -> dict[str, Any]:
        """Pre-pull *image* onto matching sandbox nodes via a managed DaemonSet.

        Creates (or adopts) a deterministic ``sandbox-prepull-<hash>``
        ``apps/v1`` DaemonSet keyed by *image* and effective scheduling / pull
        options, waits until all scheduled nodes report ready (within *timeout*
        seconds), and deletes the DaemonSet when *cleanup* is ``True``. Pass
        ``cleanup=False`` to keep the DaemonSet active so newly scaled nodes
        also pre-pull the image.
        """
        if not isinstance(image, str) or not image.strip():
            raise SandboxConfigurationError(
                "image must be a non-empty string",
                backend=_BACKEND,
                op="warm_image",
            )
        image = image.strip()
        effective_timeout = float(_validate_timeout(timeout, op="warm_image"))
        cluster = self._cluster(context, "warm_image")
        if cluster.apps is None:
            raise FeatureNotSupportedError(
                "Kubernetes AppsV1Api is not available in this cluster client",
                backend=_BACKEND,
                op="warm_image",
            )
        resolved_ns = self._namespace(cluster, namespace)
        key_payload = json.dumps(
            {
                "image": image,
                "node_selector": (
                    dict(sorted(node_selector.items()))
                    if node_selector
                    else None
                ),
                "tolerations": tolerations or None,
                "image_pull_secrets": (
                    list(image_pull_secrets) if image_pull_secrets else None
                ),
                "image_pull_policy": image_pull_policy,
                "service_account": service_account,
                "runtime_class": runtime_class,
                "bootstrap_image": bootstrap_image,
                "pause_image": pause_image,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        digest = hashlib.sha256(key_payload.encode("utf-8")).hexdigest()[:12]
        ds_name = f"sandbox-prepull-{digest}"
        manifest = _pod.pre_pull_daemonset_manifest(
            ds_name,
            image,
            node_selector=node_selector,
            tolerations=tolerations,
            image_pull_secrets=image_pull_secrets,
            image_pull_policy=image_pull_policy,
            service_account=service_account,
            runtime_class=runtime_class,
            bootstrap_image=bootstrap_image,
            pause_image=pause_image,
        )
        try:
            try:
                ds = cluster.call(
                    cluster.apps.create_namespaced_daemon_set,
                    resolved_ns,
                    manifest,
                )
            except Exception as exc:
                if _status_of(exc) != 409:
                    raise
                ds = cluster.call(
                    cluster.apps.read_namespaced_daemon_set,
                    ds_name,
                    resolved_ns,
                )
            deadline = time.monotonic() + effective_timeout
            while True:
                status = ds.get("status") or {}
                desired = int(status.get("desiredNumberScheduled") or 0)
                ready = int(status.get("numberReady") or 0)
                gen = int((ds.get("metadata") or {}).get("generation") or 0)
                obs_gen = int(status.get("observedGeneration") or 0)
                if obs_gen >= gen and ready >= desired:
                    break
                if time.monotonic() >= deadline:
                    raise SandboxTimeoutError(
                        f"Pre-pull DaemonSet {resolved_ns}/{ds_name} for "
                        f"{image!r} did not become ready within "
                        f"{effective_timeout:g}s ({ready}/{desired} nodes)",
                        backend=_BACKEND,
                        op="warm_image",
                        context={
                            "image": image,
                            "daemonset": ds_name,
                            "desired_nodes": desired,
                            "ready_nodes": ready,
                        },
                    )
                time.sleep(_POLL_SECS)
                ds = cluster.call(
                    cluster.apps.read_namespaced_daemon_set,
                    ds_name,
                    resolved_ns,
                )
        except SandboxError:
            if cleanup:
                self._delete_daemonset_best_effort(
                    cluster, resolved_ns, ds_name
                )
            raise
        except Exception as exc:
            if cleanup:
                self._delete_daemonset_best_effort(
                    cluster, resolved_ns, ds_name
                )
            raise _classify(
                exc,
                op="warm_image",
                what=f"pre-pull image {image} in {resolved_ns}",
            ) from exc
        if cleanup:
            self._delete_daemonset_best_effort(cluster, resolved_ns, ds_name)
        return {
            "image": image,
            "daemonset": ds_name,
            "namespace": resolved_ns,
            "desired_nodes": desired,
            "ready_nodes": ready,
            "cleaned_up": cleanup,
        }

    @staticmethod
    def _delete_daemonset_best_effort(
        cluster: _Cluster, namespace: str, name: str
    ) -> None:
        if cluster.apps is None:
            return
        try:
            cluster.call(
                cluster.apps.delete_namespaced_daemon_set,
                name,
                namespace,
                propagation_policy="Background",
            )
        except Exception as exc:
            if _status_of(exc) != 404:
                logger.warning(
                    "Could not delete pre-pull DaemonSet %s/%s: %s",
                    namespace,
                    name,
                    exc,
                )

    def list_sandboxes(
        self, labels: dict[str, str], *, namespace: str | None = None
    ) -> list[SandboxListing]:
        """Every sandbox pod, in any phase, that carries all of *labels*.

        Only pods this backend created are listed, from *namespace* when given
        or else the client default / environment / kubeconfig namespace.  The
        label selector is applied by the API server; every page is read, and a
        failure raises instead of returning part of the list.
        """
        if namespace is not None and (
            not isinstance(namespace, str) or not namespace.strip()
        ):
            raise SandboxConfigurationError(
                "namespace must be a non-empty string",
                backend=_BACKEND,
                op="list",
            )
        selector = _pod.label_selector(labels)
        cluster = self._cluster(None, "list")
        resolved_ns = self._namespace(
            cluster, namespace.strip() if namespace is not None else None
        )
        try:
            pods = cluster.list_all(
                cluster.core.list_namespaced_pod,
                resolved_ns,
                label_selector=selector,
            )
        except Exception as exc:
            raise _classify(
                exc, op="list", what=f"list pods in {resolved_ns}"
            ) from exc
        listings = []
        for pod in pods:
            metadata = pod.get("metadata") or {}
            name = metadata.get("name")
            if not name:
                raise SandboxExecutionError(
                    "Kubernetes listed a pod without a name.",
                    backend=_BACKEND,
                    op="list",
                )
            data = {"namespace": resolved_ns, "pod_name": name}
            if cluster.context:
                data["context"] = cluster.context
            listings.append(
                SandboxListing(
                    provider_resource_id=f"{resolved_ns}/{name}",
                    labels=dict(metadata.get("labels") or {}),
                    state=_pod.pod_phase(pod),
                    created_at=_created_at(pod),
                    session_state=SandboxSessionState(
                        backend=_BACKEND, data=data
                    ),
                )
            )
        return listings

    # -- Jobs ---------------------------------------------------------------

    def submit_job(self, spec: JobSpec) -> str:
        """Create a ``batch/v1`` Job for *spec*; return ``<namespace>/<name>``.

        With ``backend_options["job_id"]`` the submit is idempotent: when a
        Job of that name already exists and was submitted with the same
        spec, its id is returned and nothing new is created; a different
        spec raises ``SandboxConfigurationError``.
        """
        name = _job.job_name(spec)
        manifest = _job.job_manifest(name, spec)
        options = spec.backend_options
        cluster = self._cluster(options.get("context"), "submit_job")
        namespace = self._namespace(cluster, options.get("namespace"))
        job_id = f"{namespace}/{name}"
        try:
            if not spec.allow_internet:
                self._ensure_deny_egress(cluster, namespace)
            cluster.call(
                cluster.batch.create_namespaced_job, namespace, manifest
            )
        except Exception as exc:
            if _status_of(exc) != 409:
                raise _classify(
                    exc, op="submit_job", what=f"create job {job_id}"
                ) from exc
            self._check_same_job(cluster, namespace, name, manifest)
        return job_id

    @staticmethod
    def _ensure_deny_egress(cluster: _Cluster, namespace: str) -> None:
        """Create the namespace's deny-egress policy for jobs, once."""
        try:
            cluster.call(
                cluster.networking.create_namespaced_network_policy,
                namespace,
                _job.deny_egress_policy(),
            )
        except Exception as exc:
            if _status_of(exc) != 409:
                raise

    @staticmethod
    def _check_same_job(
        cluster: _Cluster, namespace: str, name: str, manifest: dict
    ) -> None:
        """Raise unless the existing Job was submitted with this spec."""
        job_id = f"{namespace}/{name}"
        try:
            existing = cluster.call(
                cluster.batch.read_namespaced_job, name, namespace
            )
        except Exception as exc:
            raise _classify(
                exc, op="submit_job", what=f"read job {job_id}"
            ) from exc
        key = _job.FINGERPRINT_ANNOTATION
        stored = (
            (existing.get("metadata") or {}).get("annotations") or {}
        ).get(key)
        if stored != manifest["metadata"]["annotations"][key]:
            raise SandboxConfigurationError(
                f"Kubernetes job {job_id} already exists with a different "
                "spec; use another job_id, or submit the same spec to get "
                "the existing job",
                backend=_BACKEND,
                op="submit_job",
                context={"job_id": job_id},
            )

    def _job(self, job_id: str, op: str) -> tuple[_Cluster, str, str, Any]:
        """Return the cluster, namespace, name and Job (``None`` if gone)."""
        namespace, name = _job.parse_job_id(job_id)
        cluster = self._cluster(None, op)
        try:
            job = cluster.call(
                cluster.batch.read_namespaced_job, name, namespace
            )
        except Exception as exc:
            if _status_of(exc) != 404:
                raise _classify(exc, op=op, what=f"read job {job_id}") from exc
            job = None
        return cluster, namespace, name, job

    @staticmethod
    def _job_pods(cluster: _Cluster, namespace: str, name: str) -> list[dict]:
        return cluster.list_all(
            cluster.core.list_namespaced_pod,
            namespace,
            label_selector=(
                f"{_pod.ID_LABEL}={name},{_pod.KIND_LABEL}={_job.JOB_KIND}"
            ),
        )

    def _job_status(
        self, cluster: _Cluster, namespace: str, name: str, job: dict, op: str
    ) -> JobStatus:
        job_id = f"{namespace}/{name}"
        try:
            pods = self._job_pods(cluster, namespace, name)
            events: list[dict] = []
            if not pods:
                # No pod yet: the Job's own events say why (e.g. quota).
                events = cluster.list_all(
                    cluster.core.list_namespaced_event,
                    namespace,
                    field_selector=(
                        f"involvedObject.kind=Job,"
                        f"involvedObject.name={name},type=Warning"
                    ),
                )
        except Exception as exc:
            raise _classify(
                exc, op=op, what=f"read the pods of job {job_id}"
            ) from exc
        return _job.job_status(job_id, job, pods, events)

    @staticmethod
    def _job_gone(job_id: str) -> JobStatus:
        return JobStatus(
            job_id=job_id,
            state=JobState.UNKNOWN,
            reason="job_not_found",
            details={"backend": _BACKEND},
        )

    def job_status(self, job_id: str) -> JobStatus:
        cluster, namespace, name, job = self._job(job_id, "job_status")
        if job is None:
            return self._job_gone(job_id)
        return self._job_status(cluster, namespace, name, job, "job_status")

    def job_logs(self, job_id: str, tail: int | None = None) -> str:
        """Read the stdout/stderr of the job's pods, oldest task first.

        The logs live with the pods: they are gone once the pods are (after
        a cancel, or when ``ttl_seconds_after_finished`` removes the Job).
        """
        cluster, namespace, name, job = self._job(job_id, "job_logs")
        if job is None:
            raise SandboxNotFoundError(
                f"Kubernetes job {job_id} no longer exists",
                backend=_BACKEND,
                op="job_logs",
            )
        if tail == 0:
            return ""
        kwargs: dict[str, Any] = {"container": _job.CONTAINER_NAME}
        if tail:
            kwargs["tail_lines"] = tail
        lines: list[str] = []
        try:
            pods = _job.order_for_logs(self._job_pods(cluster, namespace, name))
            for pod in pods:
                try:
                    response = cluster.core.read_namespaced_pod_log(
                        pod["metadata"]["name"],
                        namespace,
                        _preload_content=False,
                        **kwargs,
                    )
                except Exception as exc:
                    # 400: the container has not started; 404: pod deleted.
                    if _status_of(exc) in (400, 404):
                        continue
                    raise
                text = (getattr(response, "data", b"") or b"").decode(
                    errors="replace"
                )
                lines.extend(text.splitlines())
        except Exception as exc:
            raise _classify(
                exc, op="job_logs", what=f"read the logs of job {job_id}"
            ) from exc
        if tail:
            lines = lines[-tail:]
        return "".join(f"{line}\n" for line in lines)

    def cancel_job(self, job_id: str) -> JobStatus:
        """Stop a pending or running job; a finished job is left as is.

        The Job is suspended, which deletes its pods, and marked cancelled;
        the Job object stays so the state remains readable.  The pods stop
        asynchronously, so the returned status is ``running`` with
        ``reason="cancelling"`` until they are gone; ``wait_job`` then
        returns ``cancelled``.
        """
        cluster, namespace, name, job = self._job(job_id, "cancel_job")
        if job is None:
            return self._job_gone(job_id)
        status = self._job_status(cluster, namespace, name, job, "cancel_job")
        if status.done or status.reason in ("cancelling", "deleting"):
            return status
        try:
            cluster.call(
                cluster.batch.patch_namespaced_job,
                name,
                namespace,
                _job.cancel_patch(),
            )
        except Exception as exc:
            if _status_of(exc) == 404:
                return self._job_gone(job_id)
            raise _classify(
                exc, op="cancel_job", what=f"cancel job {job_id}"
            ) from exc
        return JobStatus(
            job_id=job_id,
            state=JobState.RUNNING,
            started_at=status.started_at,
            reason="cancelling",
            details=status.details,
        )


def _read_text(path: str) -> str | None:
    try:
        return pathlib.Path(path).read_text().strip() or None
    except OSError:
        return None


def _context_namespace(config: Any, context: str | None) -> str | None:
    """Return the namespace a kubeconfig context sets, if it sets one."""
    contexts, active = config.list_kube_config_contexts()
    chosen = active
    if context is not None:
        chosen = next(
            (item for item in contexts if item.get("name") == context), None
        )
    return ((chosen or {}).get("context") or {}).get("namespace") or None


def _policy_name(pod: dict) -> str | None:
    annotations = (pod.get("metadata") or {}).get("annotations") or {}
    return annotations.get(_pod.POLICY_ANNOTATION) or None


def _secret_name(pod: dict) -> str | None:
    annotations = (pod.get("metadata") or {}).get("annotations") or {}
    return annotations.get(_pod.SECRET_ANNOTATION) or None


def _read_end_status(
    cluster: _Cluster, namespace: str, name: str
) -> SandboxEnd | None:
    try:
        pod = cluster.call(cluster.core.read_namespaced_pod, name, namespace)
    except Exception as exc:
        if _status_of(exc) == 404:
            return SandboxEnd(
                status="NOT_FOUND",
                exit_code=None,
                message=f"Pod {namespace}/{name} not found",
                oom_suspected=False,
            )
        raise _classify(
            exc, op="get_end_status", what=f"read pod {namespace}/{name}"
        ) from exc
    return _pod.pod_end_status(pod)


class KubernetesSession:
    """One sandbox Pod."""

    def __init__(
        self,
        *,
        cluster: _Cluster,
        namespace: str,
        name: str,
        policy_name: str | None,
        timeout: float | int,
        secret_name: str | None = None,
    ) -> None:
        self._cluster = cluster
        self._namespace = namespace
        self._name = name
        self._policy_name = policy_name
        self._secret_name = secret_name
        self._timeout = timeout
        self._destroyed = False

    @property
    def provider_resource_id(self) -> str | None:
        """Return ``<namespace>/<pod name>``."""
        return f"{self._namespace}/{self._name}"

    @property
    def native(self) -> Any:
        """Return the ``kubernetes.client.CoreV1Api`` this session uses.

        Split ``provider_resource_id`` on ``/`` for the namespace and pod
        name its calls take.  Not portable: see ``Sandbox.native``.
        """
        return self._cluster.core

    # -- Lifecycle ----------------------------------------------------------

    def _read_pod(self) -> dict:
        return self._cluster.call(
            self._cluster.core.read_namespaced_pod, self._name, self._namespace
        )

    def wait_running(self, timeout: float) -> None:
        """Block until the pod runs; raise with the pod's own reason if not."""
        deadline = time.monotonic() + timeout
        where = f"Pod {self._namespace}/{self._name}"
        while True:
            state, why = _pod.diagnose(
                self._read_pod(), allow_missing_secret=self._secret_name
            )
            if state == "running":
                return
            if state == "failed":
                raise SandboxCreationError(
                    f"{where} failed to start: {why}",
                    backend=_BACKEND,
                    op="create",
                )
            if time.monotonic() >= deadline:
                raise SandboxTimeoutError(
                    f"{where} was not running after {timeout:g}s: {why}"
                    f"{self._warning_events()}",
                    backend=_BACKEND,
                    op="create",
                )
            time.sleep(_POLL_SECS)

    def _warning_events(self) -> str:
        """Return the pod's latest warning events, best effort."""
        try:
            events = self._cluster.call(
                self._cluster.core.list_namespaced_event,
                self._namespace,
                field_selector=(
                    f"involvedObject.kind=Pod,"
                    f"involvedObject.name={self._name},type=Warning"
                ),
            )
        except Exception:
            return ""
        lines = [
            f"{item.get('reason')}: {item.get('message')}"
            for item in (events.get("items") or [])[-3:]
        ]
        return f" (events: {'; '.join(lines)})" if lines else ""

    def get_end_status(self) -> SandboxEnd | None:
        """Return normalized termination details for the pod, or ``None`` if active.

        Returns ``SandboxEnd(status="NOT_FOUND", ...)`` when the pod is gone
        (HTTP 404).
        """
        return _read_end_status(self._cluster, self._namespace, self._name)

    def _delete_secret_best_effort(self) -> None:
        if self._secret_name is None:
            return
        try:
            self._cluster.call(
                self._cluster.core.delete_namespaced_secret,
                self._secret_name,
                self._namespace,
            )
        except Exception as exc:
            if _status_of(exc) != 404:
                logger.warning(
                    "Could not delete secret %s/%s; Kubernetes garbage "
                    "collection will remove it if owned by the pod.",
                    self._namespace,
                    self._secret_name,
                    exc_info=True,
                )

    def _delete(self) -> None:
        """Delete the pod, its owned Secret (best effort), and NetworkPolicy.

        The policy goes only once the pod is gone, so the container is never
        left running with its egress block lifted.  Something already
        deleted counts as done.
        """
        call, core = self._cluster.call, self._cluster.core
        try:
            try:
                call(core.delete_namespaced_pod, self._name, self._namespace)
            except Exception as exc:
                if _status_of(exc) != 404:
                    raise
            if self._policy_name is None:
                return
            deadline = time.monotonic() + _DELETE_WAIT_SECS
            while True:
                try:
                    call(core.read_namespaced_pod, self._name, self._namespace)
                except Exception as exc:
                    if _status_of(exc) == 404:
                        break
                    raise
                if time.monotonic() >= deadline:
                    raise SandboxTimeoutError(
                        f"Pod {self._namespace}/{self._name} is still stopping "
                        f"after {_DELETE_WAIT_SECS:g}s; NetworkPolicy "
                        f"{self._policy_name} was left in place",
                        backend=_BACKEND,
                        op="destroy",
                    )
                time.sleep(_POLL_SECS)
            try:
                call(
                    self._cluster.networking.delete_namespaced_network_policy,
                    self._policy_name,
                    self._namespace,
                )
            except Exception as exc:
                if _status_of(exc) != 404:
                    raise
        finally:
            self._delete_secret_best_effort()

    def cleanup_after_failed_create(self) -> str:
        """Delete what a failed create left; ``deleted`` or what went wrong."""
        try:
            self._delete()
        except BaseException as exc:
            logger.warning(
                "Could not delete pod %s/%s after a failed create; it may "
                "still be running.",
                self._namespace,
                self._name,
                exc_info=True,
            )
            return f"failed: {exc}"
        return "deleted"

    def destroy(self) -> None:
        """Delete the pod and its NetworkPolicy; a failure raises."""
        if self._destroyed:
            return
        try:
            self._delete()
        except SandboxError:
            raise
        except Exception as exc:
            raise _classify(
                exc,
                op="destroy",
                what=f"delete pod {self._namespace}/{self._name}",
            ) from exc
        self._destroyed = True

    def session_state(self) -> dict:
        state: dict[str, Any] = {
            "namespace": self._namespace,
            "pod_name": self._name,
            "timeout": self._timeout,
        }
        if self._cluster.context:
            state["context"] = self._cluster.context
        return state

    def snapshot(self) -> SnapshotInfo:
        raise FeatureNotSupportedError(
            "The kubernetes backend cannot snapshot a pod",
            backend=_BACKEND,
            op="snapshot",
        )

    def expose_port(self, port: int) -> ExposedPort:
        """Return the pod's own address for *port*.

        The URL is reachable from inside the cluster network only.
        """
        try:
            pod = self._read_pod()
        except Exception as exc:
            raise _classify(
                exc,
                op="expose_port",
                what=f"read pod {self._namespace}/{self._name}",
            ) from exc
        host = (pod.get("status") or {}).get("podIP")
        if not host:
            raise SandboxExecutionError(
                f"Pod {self._namespace}/{self._name} has no IP address "
                f"(phase {_pod.pod_phase(pod)})",
                backend=_BACKEND,
                op="expose_port",
            )
        if ":" in host:
            host = f"[{host}]"
        return ExposedPort(port=port, url=f"http://{host}:{port}")

    # -- Execution ----------------------------------------------------------

    def execute_code(
        self,
        code: str,
        language: str = "python",
        *,
        timeout: float | int | None = None,
    ) -> SandboxResult:
        return self._run([language, "-c", code], timeout=timeout)

    def execute_command(
        self,
        command: str,
        args: list[str] | None = None,
        *,
        timeout: float | int | None = None,
    ) -> SandboxResult:
        if args:
            return self._run([command] + args, timeout=timeout)
        return self._run(["sh", "-c", _SHELL, command], timeout=timeout)

    def _run(
        self, command: list[str], *, timeout: float | int | None = None
    ) -> SandboxResult:
        effective = (
            self._timeout
            if timeout is None
            else _validate_timeout(timeout, op="exec")
        )
        stdout, stderr, exit_code = self._exec(command, timeout=effective)
        if exit_code is None:
            return SandboxResult(
                stdout=stdout.decode(errors="replace"),
                stderr=f"Execution timed out after {effective}s",
                exit_code=124,
                timed_out=True,
            )
        return SandboxResult(
            stdout=stdout.decode(errors="replace"),
            stderr=stderr.decode(errors="replace"),
            exit_code=exit_code,
        )

    def _exec(
        self,
        command: list[str],
        stdin: bytes | None = None,
        *,
        timeout: float | int | None = None,
    ) -> tuple[bytes, bytes, int | None]:
        """Run *command* in the container; ``(stdout, stderr, exit code)``.

        The exit code is ``None`` when the command outlived *timeout* (or the
        session timeout when omitted).  The connection is then dropped;
        Kubernetes does not promise to stop the process, so it may keep
        running in the pod.
        """
        effective = (
            self._timeout
            if timeout is None
            else _validate_timeout(timeout, op="exec")
        )
        cluster = self._cluster
        try:
            with cluster.exec_lock:
                ws = cluster.stream(
                    cluster.exec_core.connect_get_namespaced_pod_exec,
                    self._name,
                    self._namespace,
                    container=_pod.CONTAINER_NAME,
                    command=command,
                    stdin=stdin is not None,
                    stdout=True,
                    stderr=True,
                    tty=False,
                    _preload_content=False,
                )
        except Exception as exc:
            raise self._exec_error(exc) from exc
        # The frames are read off the websocket itself rather than through
        # the client's channel buffers: those decode output as text and, in
        # older releases, can miss frames that share a TLS record.
        sock = ws.sock
        streams = {
            _STDOUT: bytearray(),
            _STDERR: bytearray(),
            _STATUS: bytearray(),
        }
        deadline = time.monotonic() + effective
        timed_out = False
        try:
            if stdin is not None:
                for start in range(0, len(stdin), _STDIN_CHUNK):
                    chunk = stdin[start : start + _STDIN_CHUNK]
                    sock.send(bytes([_STDIN]) + chunk, opcode=_OP_BINARY)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    break
                sock.settimeout(remaining)
                try:
                    opcode, frame = sock.recv_data_frame(True)
                except cluster.ws_timeout:
                    continue
                if opcode == _OP_CLOSE:
                    break
                data = frame.data
                if opcode in (_OP_TEXT, _OP_BINARY) and data:
                    # The first byte names the channel the rest belongs to.
                    target = streams.get(data[0])
                    if target is not None:
                        target += data[1:]
        except Exception as exc:
            raise self._exec_error(exc) from exc
        finally:
            try:
                # Do not wait long for the far end to acknowledge the close.
                ws.close(timeout=1)
            except Exception:
                pass
        stdout, stderr = bytes(streams[_STDOUT]), bytes(streams[_STDERR])
        if timed_out:
            return stdout, stderr, None
        return stdout, stderr, self._exit_code(bytes(streams[_STATUS]))

    def _exit_code(self, status: bytes) -> int:
        """Read the exit code from the exec API's closing status message."""
        try:
            parsed = json.loads(status) if status else None
        except ValueError:
            parsed = None
        if not isinstance(parsed, dict):
            raise self._exec_error(
                RuntimeError("the exec stream ended without an exit status")
            )
        if parsed.get("status") == "Success":
            return 0
        causes = (parsed.get("details") or {}).get("causes") or []
        for cause in causes:
            if cause.get("reason") == "ExitCode":
                try:
                    return int(cause.get("message"))
                except (TypeError, ValueError):
                    break
        raise SandboxExecutionError(
            "Kubernetes could not run the command: "
            f"{parsed.get('message') or parsed}",
            backend=_BACKEND,
            op="exec",
        )

    def _exec_error(self, exc: Exception) -> SandboxError:
        """Explain a failed exec, naming a pod that is gone or not running."""
        where = f"pod {self._namespace}/{self._name}"
        try:
            pod = self._read_pod()
        except Exception as read_exc:
            if _status_of(read_exc) == 404:
                end = SandboxEnd(
                    status="NOT_FOUND",
                    exit_code=None,
                    message=f"Pod {self._namespace}/{self._name} not found",
                    oom_suspected=False,
                )
                return SandboxNotFoundError(
                    f"Kubernetes {where} no longer exists",
                    backend=_BACKEND,
                    op="exec",
                    context={
                        "end_status": end.status,
                        "oom_suspected": end.oom_suspected,
                        "exit_code": end.exit_code,
                        "end_message": end.message,
                        "end": end,
                    },
                )
            return _classify(exc, op="exec", what=f"exec in {where}")
        state, why = _pod.diagnose(pod)
        if state != "running":
            end = _pod.pod_end_status(pod)
            ctx: dict[str, Any] = {"phase": _pod.pod_phase(pod)}
            if end is not None:
                ctx.update(
                    {
                        "end_status": end.status,
                        "oom_suspected": end.oom_suspected,
                        "exit_code": end.exit_code,
                        "end_message": end.message,
                        "end": end,
                    }
                )
            return SandboxExecutionError(
                f"Kubernetes {where} is not running: {why}",
                backend=_BACKEND,
                op="exec",
                context=ctx,
            )
        return _classify(exc, op="exec", what=f"exec in {where}")

    # -- Files --------------------------------------------------------------

    def list_files(
        self, path: str = "/", *, timeout: float | int | None = None
    ) -> list[FileInfo]:
        effective = (
            self._timeout
            if timeout is None
            else _validate_timeout(timeout, op="list_files")
        )
        stdout, stderr, exit_code = self._exec(
            ["find", path, "-maxdepth", "1", "-printf", "%y %s %P\n"],
            timeout=effective,
        )
        if exit_code is None:
            raise SandboxTimeoutError(
                f"Kubernetes list_files timed out after {effective}s",
                backend=_BACKEND,
                op="list_files",
                context={"path": path},
            )
        if exit_code == 0:
            return _parse_find(path, stdout.decode(errors="replace"))
        # find -printf is missing (e.g. BusyBox): fall back to ls.
        stdout, stderr, exit_code = self._exec(
            ["ls", "-1F", path], timeout=effective
        )
        if exit_code is None:
            raise SandboxTimeoutError(
                f"Kubernetes list_files timed out after {effective}s",
                backend=_BACKEND,
                op="list_files",
                context={"path": path},
            )
        if exit_code != 0:
            if _is_missing_path_stderr(stderr):
                raise SandboxPathNotFoundError(
                    f"Kubernetes list_files: '{path}' not found: "
                    f"{_failure(stderr, exit_code)}",
                    backend=_BACKEND,
                    op="list_files",
                    context={"path": path},
                )
            raise SandboxExecutionError(
                f"Kubernetes list_files failed: ls exited {exit_code}\n"
                f"stderr={stderr.decode(errors='replace')}",
                backend=_BACKEND,
                op="list_files",
            )
        return _parse_ls(path, stdout.decode(errors="replace"))

    def read_file(
        self, path: str, *, timeout: float | int | None = None
    ) -> bytes:
        effective = (
            self._timeout
            if timeout is None
            else _validate_timeout(timeout, op="read_file")
        )
        directory, name = os.path.split(path.rstrip("/") or "/")
        # -h follows a symlink, so the archive holds the file it points at.
        stdout, stderr, exit_code = self._exec(
            ["tar", "chf", "-", "-C", directory or ".", "--", name],
            timeout=effective,
        )
        if exit_code is None:
            raise SandboxTimeoutError(
                f"Kubernetes read_file timed out after {effective}s for "
                f"'{path}'",
                backend=_BACKEND,
                op="read_file",
                context={"path": path},
            )
        if exit_code != 0:
            if _is_missing_path_stderr(stderr):
                raise SandboxPathNotFoundError(
                    f"Kubernetes read_file: '{path}' not found: "
                    f"{_failure(stderr, exit_code)}",
                    backend=_BACKEND,
                    op="read_file",
                    context={"path": path},
                )
            raise SandboxExecutionError(
                f"Kubernetes read_file failed for '{path}': "
                f"{_failure(stderr, exit_code)}",
                backend=_BACKEND,
                op="read_file",
            )
        try:
            with tarfile.open(fileobj=io.BytesIO(stdout)) as tar:
                member = tar.next()
                extracted = None if member is None else tar.extractfile(member)
                if member is None or not member.isfile() or extracted is None:
                    raise SandboxExecutionError(
                        f"Kubernetes read_file: '{path}' is not a regular "
                        "file",
                        backend=_BACKEND,
                        op="read_file",
                    )
                return extracted.read()
        except tarfile.TarError as exc:
            raise SandboxExecutionError(
                f"Kubernetes read_file got a damaged archive for '{path}': "
                f"{exc}",
                backend=_BACKEND,
                op="read_file",
            ) from exc

    def write_file(
        self,
        path: str,
        content: bytes | str,
        *,
        timeout: float | int | None = None,
    ) -> None:
        effective = (
            self._timeout
            if timeout is None
            else _validate_timeout(timeout, op="write_file")
        )
        data = content if isinstance(content, bytes) else content.encode()
        directory, name = os.path.split(path)
        if not name:
            raise SandboxExecutionError(
                f"Kubernetes write_file: '{path}' is not a file path",
                backend=_BACKEND,
                op="write_file",
            )
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w") as tar:
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mode = 0o644
            info.mtime = int(time.time())
            tar.addfile(info, io.BytesIO(data))
        archive = buffer.getvalue()
        _, stderr, exit_code = self._exec(
            ["sh", "-c", _UNTAR, "sh", directory or ".", str(len(archive))],
            stdin=archive,
            timeout=effective,
        )
        if exit_code is None:
            raise SandboxTimeoutError(
                f"Kubernetes write_file timed out after {effective}s for "
                f"'{path}'",
                backend=_BACKEND,
                op="write_file",
                context={"path": path},
            )
        if exit_code != 0:
            raise SandboxExecutionError(
                f"Kubernetes write_file failed for '{path}': "
                f"{_failure(stderr, exit_code)}",
                backend=_BACKEND,
                op="write_file",
            )

    def upload_file(
        self,
        local_path: str,
        remote_path: str,
        *,
        timeout: float | int | None = None,
    ) -> None:
        try:
            data = pathlib.Path(local_path).read_bytes()
        except OSError as exc:
            raise SandboxExecutionError(
                f"Kubernetes upload_file failed: {exc}",
                backend=_BACKEND,
                op="upload_file",
            ) from exc
        self.write_file(remote_path, data, timeout=timeout)

    def download_file(
        self,
        remote_path: str,
        local_path: str,
        *,
        timeout: float | int | None = None,
    ) -> None:
        content = self.read_file(remote_path, timeout=timeout)
        try:
            pathlib.Path(local_path).write_bytes(content)
        except OSError as exc:
            raise SandboxExecutionError(
                f"Kubernetes download_file failed: {exc}",
                backend=_BACKEND,
                op="download_file",
            ) from exc


def _failure(stderr: bytes, exit_code: int | None) -> str:
    if exit_code is None:
        return "timed out"
    return f"exit code {exit_code}: {stderr.decode(errors='replace').strip()}"


def _parse_find(path: str, stdout: str) -> list[FileInfo]:
    files: list[FileInfo] = []
    for line in stdout.splitlines():
        parts = line.split(" ", 2)
        if len(parts) < 3 or not parts[2]:
            continue
        file_type, size, name = parts
        files.append(
            FileInfo(
                path=f"{path.rstrip('/')}/{name}",
                is_dir=(file_type == "d"),
                size=int(size) if size.isdigit() else None,
            )
        )
    return files


def _parse_ls(path: str, stdout: str) -> list[FileInfo]:
    files: list[FileInfo] = []
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        files.append(
            FileInfo(
                path=f"{path.rstrip('/')}/{line.rstrip('*/=>@|')}",
                is_dir=line.endswith("/"),
            )
        )
    return files
