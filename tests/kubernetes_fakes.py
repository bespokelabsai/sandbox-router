"""An in-memory stand-in for the ``kubernetes`` client package.

The fake keeps pods and NetworkPolicies as the plain JSON manifests the
backend sends, and never talks to a cluster or reads a kubeconfig.  Exec
calls are answered by a handler; :func:`run_locally` runs the command on the
test machine so file transfers go through a real ``tar``.
"""

from __future__ import annotations

import json
import subprocess
import sys
import types
from collections.abc import Callable
from unittest import mock


class ApiException(Exception):

    def __init__(self, status: int = 0, reason: str = "", body: str = ""):
        super().__init__(reason)
        self.status = status
        self.reason = reason
        self.body = body


class ConfigException(Exception):
    pass


def not_found(kind: str, name: str) -> ApiException:
    body = json.dumps({"message": f'{kind} "{name}" not found'})
    return ApiException(404, "Not Found", body)


def running_status(pod: dict) -> dict:
    del pod
    return {
        "phase": "Running",
        "podIP": "10.0.0.7",
        "containerStatuses": [{"state": {"running": {}}}],
    }


def waiting_status(reason: str, message: str) -> Callable[[dict], dict]:
    return lambda pod: {
        "phase": "Pending",
        "containerStatuses": [
            {"state": {"waiting": {"reason": reason, "message": message}}}
        ],
    }


def unschedulable_status(message: str) -> Callable[[dict], dict]:
    return lambda pod: {
        "phase": "Pending",
        "conditions": [
            {
                "type": "PodScheduled",
                "status": "False",
                "reason": "Unschedulable",
                "message": message,
            }
        ],
    }


def failed_status(reason: str, message: str = "") -> Callable[[dict], dict]:
    return lambda pod: {
        "phase": "Failed",
        "reason": reason,
        "message": message,
    }


class Response:
    """The raw response a call made with ``_preload_content=False`` returns."""

    def __init__(self, body: object):
        self.status = 200
        self.data = json.dumps(body).encode()


def _raw(preload_content: object, body: object) -> Response:
    assert preload_content is False, "the backend must skip typed models"
    return Response(body)


class WebSocketTimeoutException(Exception):
    pass


class _Frame:

    def __init__(self, data: bytes):
        self.data = data


class ExecStream:
    """What ``stream(..., _preload_content=False)`` returns for one exec.

    Only ``sock`` (the websocket) and ``close`` are used by the backend, so
    the stream is its own socket.  The command runs when the first frame is
    read, with whatever was sent on the stdin channel until then.
    """

    def __init__(self, handler: Callable, command: list[str], hang: bool):
        self._handler = handler
        self._command = command
        self._hang = hang
        self._frames: list[tuple[int, _Frame]] | None = None
        self.sock = self
        self.stdin = b""
        self.closed = False

    def send(self, payload: bytes, opcode: int) -> None:
        assert opcode == 0x2 and payload[0] == 0, "stdin goes on channel 0"
        self.stdin += payload[1:]

    def settimeout(self, timeout: float) -> None:
        assert timeout > 0

    def recv_data_frame(self, control_frame: bool) -> tuple[int, _Frame]:
        assert control_frame is True
        if self._hang:
            raise WebSocketTimeoutException
        if self._frames is None:
            stdout, stderr, status = self._handler(self._command, self.stdin)
            half = len(stdout) // 2
            parts = [
                (1, stdout[:half]),
                (2, stderr),
                (1, stdout[half:]),
                (3, status),
            ]
            self._frames = [
                (0x2, _Frame(bytes([channel]) + data))
                for channel, data in parts
                if data
            ]
            # Pings and other control frames must be skipped, not parsed.
            self._frames.insert(0, (0x9, _Frame(b"")))
            self._frames.append((0x8, _Frame(b"")))
        return self._frames.pop(0)

    def close(self, timeout: float = 3) -> None:
        del timeout
        self.closed = True


def exit_status(code: int) -> bytes:
    """Build the exec API's closing status message for an exit code."""
    if code == 0:
        return json.dumps({"status": "Success"}).encode()
    return json.dumps(
        {
            "status": "Failure",
            "reason": "NonZeroExitCode",
            "message": f"command terminated with non-zero exit code: {code}",
            "details": {
                "causes": [{"reason": "ExitCode", "message": str(code)}]
            },
        }
    ).encode()


def run_locally(command: list[str], stdin: bytes) -> tuple[bytes, bytes, bytes]:
    """Exec handler that runs the command on this machine."""
    done = subprocess.run(
        command, input=stdin, capture_output=True, check=False
    )
    return done.stdout, done.stderr, exit_status(done.returncode)


class FakeCluster:
    """The state behind every fake API object, plus a log of calls."""

    def __init__(self) -> None:
        self.pods: dict[tuple[str, str], dict] = {}
        self.policies: dict[tuple[str, str], dict] = {}
        self.secrets: dict[tuple[str, str], dict] = {}
        self.jobs: dict[tuple[str, str], dict] = {}
        self.daemonsets: dict[tuple[str, str], dict] = {}
        self.ds_status_for: Callable[[dict], dict] | None = None
        self.configmaps: dict[tuple[str, str], dict] = {}
        self.omit_pod_uid = False
        # Given a stored Job, the status a read of it reports (default: the
        # status stored on the Job).
        self.job_status_for: Callable[[dict], dict] | None = None
        # Pod name -> the log text its container wrote.
        self.logs: dict[str, str] = {}
        self.calls: list[tuple] = []
        self.events: list[dict] = []
        self.status_for: Callable[[dict], dict] = running_status
        self.exec_handler: Callable = run_locally
        self.exec_hangs = False
        self.exec_commands: list[list[str]] = []
        self.streams: list[ExecStream] = []
        # Call name -> exception to raise instead of doing the call.
        self.failures: dict[str, Exception] = {}
        # Reads of a deleted pod that still find it (it is terminating).
        self.terminating_reads = 0
        self.page_size: int | None = None
        self.in_cluster = False
        self.kubeconfig_contexts = [
            {"name": "dev", "context": {"namespace": "team-a"}},
            {"name": "other", "context": {}},
        ]
        self.loaded: list[tuple] = []

    def record(self, name: str, *args: object) -> None:
        self.calls.append((name, *args))
        if name in self.failures:
            raise self.failures[name]

    def names(self) -> list[str]:
        return [call[0] for call in self.calls]


def _with_status(cluster: "FakeCluster", pod: dict) -> dict:
    """Return *pod* with the status a test gave it, else the cluster's."""
    return {**pod, "status": pod.get("status") or cluster.status_for(pod)}


def conflict(kind: str, name: str) -> ApiException:
    body = json.dumps({"message": f'{kind} "{name}" already exists'})
    return ApiException(409, "Conflict", body)


class _CoreV1Api:

    def __init__(self, cluster: FakeCluster):
        self._cluster = cluster

    def create_namespaced_pod(
        self, namespace: str, body: dict, _preload_content: object = True
    ) -> Response:
        self._cluster.record("create_pod", namespace, body)
        name = body["metadata"]["name"]
        if not self._cluster.omit_pod_uid:
            body = json.loads(json.dumps(body))
            body["metadata"].setdefault("uid", f"uid-{name}")
        self._cluster.pods[(namespace, name)] = body
        return _raw(_preload_content, body)

    def read_namespaced_pod(
        self, name: str, namespace: str, _preload_content: object = True
    ) -> Response:
        cluster = self._cluster
        cluster.record("read_pod", namespace, name)
        pod = cluster.pods.get((namespace, name))
        if pod is None:
            raise not_found("pods", name)
        if pod.get("deleted"):
            if cluster.terminating_reads <= 0:
                del cluster.pods[(namespace, name)]
                raise not_found("pods", name)
            cluster.terminating_reads -= 1
        return _raw(_preload_content, _with_status(cluster, pod))

    def delete_namespaced_pod(
        self, name: str, namespace: str, _preload_content: object = True
    ) -> Response:
        cluster = self._cluster
        cluster.record("delete_pod", namespace, name)
        if (namespace, name) not in cluster.pods:
            raise not_found("pods", name)
        cluster.pods[(namespace, name)]["deleted"] = True
        # A real server answers with the pod or, when it is removed at
        # once, with a Status; the backend must accept either.
        return _raw(_preload_content, {"kind": "Status", "status": "Success"})

    def list_namespaced_pod(
        self,
        namespace: str,
        _preload_content: object = True,
        **kwargs: object,
    ) -> Response:
        cluster = self._cluster
        cluster.record("list_pods", namespace, kwargs)
        wanted = dict(
            pair.split("=", 1)
            for pair in str(kwargs["label_selector"]).split(",")
        )
        found = [
            _with_status(cluster, pod)
            for (pod_namespace, _), pod in sorted(cluster.pods.items())
            if pod_namespace == namespace
            and all(
                pod["metadata"]["labels"].get(key) == value
                for key, value in wanted.items()
            )
        ]
        start = int(str(kwargs.get("_continue") or 0))
        size = cluster.page_size or len(found) or 1
        more = start + size < len(found)
        page = {
            "items": found[start : start + size],
            "metadata": {"continue": str(start + size) if more else ""},
        }
        return _raw(_preload_content, page)

    def list_namespaced_event(
        self,
        namespace: str,
        _preload_content: object = True,
        **kwargs: object,
    ) -> Response:
        self._cluster.record("list_events", namespace, kwargs)
        return _raw(_preload_content, {"items": list(self._cluster.events)})

    def create_namespaced_secret(
        self, namespace: str, body: dict, _preload_content: object = True
    ) -> Response:
        cluster = self._cluster
        cluster.record("create_secret", namespace, body)
        name = body["metadata"]["name"]
        if (namespace, name) in cluster.secrets:
            raise conflict("secrets", name)
        cluster.secrets[(namespace, name)] = json.loads(json.dumps(body))
        return _raw(_preload_content, cluster.secrets[(namespace, name)])

    def list_namespaced_secret(
        self,
        namespace: str,
        _preload_content: object = True,
        **kwargs: object,
    ) -> Response:
        cluster = self._cluster
        cluster.record("list_secrets", namespace, kwargs)
        wanted = dict(
            part.split("=", 1)
            for part in str(kwargs.get("label_selector") or "").split(",")
            if "=" in part
        )
        found = [
            secret
            for (ns, _), secret in sorted(cluster.secrets.items())
            if ns == namespace
            and all(
                (secret.get("metadata") or {}).get("labels", {}).get(k) == v
                for k, v in wanted.items()
            )
        ]
        return _raw(
            _preload_content, {"items": found, "metadata": {"continue": ""}}
        )

    def patch_namespaced_secret(
        self,
        name: str,
        namespace: str,
        body: list,
        _preload_content: object = True,
    ) -> Response:
        cluster = self._cluster
        cluster.record("patch_secret", namespace, name, body)
        secret = cluster.secrets.get((namespace, name))
        if secret is None:
            raise not_found("secrets", name)
        assert isinstance(body, list), "a JSON patch is a list of operations"
        for operation in body:
            op = operation["op"]
            assert op in ("add", "replace")
            keys = [
                key.replace("~1", "/").replace("~0", "~")
                for key in operation["path"].split("/")[1:]
            ]
            target = secret
            for key in keys[:-1]:
                target = target[key]
            if op == "replace" and keys[-1] not in target:
                raise ApiException(
                    422,
                    "Unprocessable Entity",
                    json.dumps(
                        {
                            "message": (
                                f"JSON patch replace target does not exist: "
                                f"{operation['path']}"
                            )
                        }
                    ),
                )
            target[keys[-1]] = operation["value"]
        return _raw(_preload_content, secret)

    def delete_namespaced_secret(
        self, name: str, namespace: str, _preload_content: object = True
    ) -> Response:
        cluster = self._cluster
        cluster.record("delete_secret", namespace, name)
        if cluster.secrets.pop((namespace, name), None) is None:
            raise not_found("secrets", name)
        return _raw(_preload_content, {"kind": "Status", "status": "Success"})

    def create_namespaced_config_map(
        self, namespace: str, body: dict, _preload_content: object = True
    ) -> Response:
        cluster = self._cluster
        cluster.record("create_configmap", namespace, body)
        name = body["metadata"]["name"]
        if (namespace, name) in cluster.configmaps:
            raise conflict("configmaps", name)
        cluster.configmaps[(namespace, name)] = body
        return _raw(_preload_content, body)

    def delete_namespaced_config_map(
        self, name: str, namespace: str, _preload_content: object = True
    ) -> Response:
        cluster = self._cluster
        cluster.record("delete_configmap", namespace, name)
        if cluster.configmaps.pop((namespace, name), None) is None:
            raise not_found("configmaps", name)
        return _raw(_preload_content, {"kind": "Status", "status": "Success"})

    def read_namespaced_pod_log(
        self,
        name: str,
        namespace: str,
        _preload_content: object = True,
        **kwargs: object,
    ) -> Response:
        cluster = self._cluster
        cluster.record("read_log", namespace, name, kwargs)
        assert _preload_content is False
        if name not in cluster.logs:
            raise ApiException(
                400, "Bad Request", '{"message": "container is waiting"}'
            )
        lines = cluster.logs[name].splitlines(keepends=True)
        tail = kwargs.get("tail_lines")
        response = Response(None)
        response.data = "".join(lines[-tail:] if tail else lines).encode()
        return response

    def connect_get_namespaced_pod_exec(self, *args: object, **kwargs: object):
        raise AssertionError("exec must go through kubernetes.stream.stream")


class _NetworkingV1Api:

    def __init__(self, cluster: FakeCluster):
        self._cluster = cluster

    def create_namespaced_network_policy(
        self, namespace: str, body: dict, _preload_content: object = True
    ) -> Response:
        self._cluster.record("create_policy", namespace, body)
        if (namespace, body["metadata"]["name"]) in self._cluster.policies:
            raise conflict("networkpolicies", body["metadata"]["name"])
        self._cluster.policies[(namespace, body["metadata"]["name"])] = body
        return _raw(_preload_content, body)

    def delete_namespaced_network_policy(
        self, name: str, namespace: str, _preload_content: object = True
    ) -> Response:
        self._cluster.record("delete_policy", namespace, name)
        if self._cluster.policies.pop((namespace, name), None) is None:
            raise not_found("networkpolicies", name)
        return _raw(_preload_content, {"kind": "Status", "status": "Success"})


class _BatchV1Api:

    def __init__(self, cluster: FakeCluster):
        self._cluster = cluster

    def create_namespaced_job(
        self, namespace: str, body: dict, _preload_content: object = True
    ) -> Response:
        cluster = self._cluster
        cluster.record("create_job", namespace, body)
        name = body["metadata"]["name"]
        if (namespace, name) in cluster.jobs:
            raise conflict("jobs.batch", name)
        stored = json.loads(json.dumps(body))
        stored["metadata"]["uid"] = f"uid-{name}"
        stored.setdefault("status", {})
        cluster.jobs[(namespace, name)] = stored
        return _raw(_preload_content, stored)

    def read_namespaced_job(
        self, name: str, namespace: str, _preload_content: object = True
    ) -> Response:
        self._cluster.record("read_job", namespace, name)
        job = self._cluster.jobs.get((namespace, name))
        if job is None:
            raise not_found("jobs.batch", name)
        if self._cluster.job_status_for is not None:
            job = {**job, "status": self._cluster.job_status_for(job)}
        return _raw(_preload_content, job)

    def delete_namespaced_job(
        self,
        name: str,
        namespace: str,
        _preload_content: object = True,
        **kwargs: object,
    ) -> Response:
        cluster = self._cluster
        cluster.record("delete_job", namespace, name, kwargs)
        if cluster.jobs.pop((namespace, name), None) is None:
            raise not_found("jobs.batch", name)
        # Background propagation: the garbage collector removes what the
        # Job owned.
        if kwargs.get("propagation_policy") == "Background":
            cluster.configmaps.pop((namespace, name), None)
        return _raw(_preload_content, {"kind": "Status", "status": "Success"})

    def patch_namespaced_job(
        self,
        name: str,
        namespace: str,
        body: list,
        _preload_content: object = True,
    ) -> Response:
        self._cluster.record("patch_job", namespace, name, body)
        job = self._cluster.jobs.get((namespace, name))
        if job is None:
            raise not_found("jobs.batch", name)
        assert isinstance(body, list), "a JSON patch is a list of operations"
        for operation in body:
            op = operation["op"]
            assert op in ("add", "test")
            keys = [
                key.replace("~1", "/").replace("~0", "~")
                for key in operation["path"].split("/")[1:]
            ]
            target = job
            for key in keys[:-1]:
                target = target[key]  # A JSON patch needs the parent to exist.
            if op == "test":
                if target.get(keys[-1]) != operation["value"]:
                    raise ApiException(
                        422,
                        "Unprocessable Entity",
                        json.dumps(
                            {
                                "message": (
                                    f"JSON patch test failed at "
                                    f"{operation['path']}"
                                )
                            }
                        ),
                    )
            else:
                target[keys[-1]] = operation["value"]
        return _raw(_preload_content, job)


class _AppsV1Api:

    def __init__(self, cluster: FakeCluster):
        self._cluster = cluster

    def create_namespaced_daemon_set(
        self, namespace: str, body: dict, _preload_content: object = True
    ) -> Response:
        cluster = self._cluster
        cluster.record("create_daemonset", namespace, body)
        name = body["metadata"]["name"]
        if (namespace, name) in cluster.daemonsets:
            raise conflict("daemonsets.apps", name)
        stored = json.loads(json.dumps(body))
        stored.setdefault("metadata", {})["generation"] = 1
        stored.setdefault(
            "status",
            {
                "observedGeneration": 1,
                "desiredNumberScheduled": 2,
                "numberReady": 2,
            },
        )
        cluster.daemonsets[(namespace, name)] = stored
        if cluster.ds_status_for is not None:
            stored = {**stored, "status": cluster.ds_status_for(stored)}
        return _raw(_preload_content, stored)

    def read_namespaced_daemon_set(
        self, name: str, namespace: str, _preload_content: object = True
    ) -> Response:
        cluster = self._cluster
        cluster.record("read_daemonset", namespace, name)
        ds = cluster.daemonsets.get((namespace, name))
        if ds is None:
            raise not_found("daemonsets.apps", name)
        if cluster.ds_status_for is not None:
            ds = {**ds, "status": cluster.ds_status_for(ds)}
        return _raw(_preload_content, ds)

    def delete_namespaced_daemon_set(
        self,
        name: str,
        namespace: str,
        _preload_content: object = True,
        **kwargs: object,
    ) -> Response:
        cluster = self._cluster
        cluster.record("delete_daemonset", namespace, name, kwargs)
        if cluster.daemonsets.pop((namespace, name), None) is None:
            raise not_found("daemonsets.apps", name)
        return _raw(_preload_content, {"kind": "Status", "status": "Success"})


class _ApiClient:

    def __init__(self, configuration: object = None):
        self.configuration = configuration


def fake_module(cluster: FakeCluster) -> dict[str, types.ModuleType]:
    """``sys.modules`` entries that make ``import kubernetes`` use *cluster*."""

    def load_incluster_config(client_configuration: object = None) -> None:
        del client_configuration
        if not cluster.in_cluster:
            raise ConfigException("Service host/port is not set.")
        cluster.loaded.append(("incluster",))

    def load_kube_config(
        context: str | None = None, client_configuration: object = None
    ) -> None:
        del client_configuration
        names = [item["name"] for item in cluster.kubeconfig_contexts]
        if context is not None and context not in names:
            raise ConfigException(f"context {context!r} not found")
        cluster.loaded.append(("kubeconfig", context))

    def list_kube_config_contexts() -> tuple[list, dict]:
        return cluster.kubeconfig_contexts, cluster.kubeconfig_contexts[0]

    def stream(method: object, name: str, namespace: str, **kwargs):
        cluster.record("exec", namespace, name, kwargs)
        assert kwargs["_preload_content"] is False
        assert getattr(method, "__name__", "") == (
            "connect_get_namespaced_pod_exec"
        )
        cluster.exec_commands.append(list(kwargs["command"]))
        opened = ExecStream(
            cluster.exec_handler, list(kwargs["command"]), cluster.exec_hangs
        )
        cluster.streams.append(opened)
        return opened

    root = types.ModuleType("kubernetes")
    root.client = types.ModuleType("kubernetes.client")
    root.config = types.ModuleType("kubernetes.config")
    root.stream = types.ModuleType("kubernetes.stream")
    root.client.Configuration = mock.Mock
    root.client.ApiClient = _ApiClient
    root.client.CoreV1Api = lambda api_client=None: _CoreV1Api(cluster)
    root.client.NetworkingV1Api = lambda api_client=None: _NetworkingV1Api(
        cluster
    )
    root.client.BatchV1Api = lambda api_client=None: _BatchV1Api(cluster)
    root.client.AppsV1Api = lambda api_client=None: _AppsV1Api(cluster)
    root.config.ConfigException = ConfigException
    root.config.load_incluster_config = load_incluster_config
    root.config.load_kube_config = load_kube_config
    root.config.list_kube_config_contexts = list_kube_config_contexts
    root.stream.stream = stream
    websocket = types.ModuleType("websocket")
    websocket.WebSocketTimeoutException = WebSocketTimeoutException
    return {
        "websocket": websocket,
        "kubernetes": root,
        "kubernetes.client": root.client,
        "kubernetes.config": root.config,
        "kubernetes.stream": root.stream,
    }


def install(test: object) -> FakeCluster:
    """Install the fake package for one ``unittest.TestCase``."""
    cluster = FakeCluster()
    patcher = mock.patch.dict(sys.modules, fake_module(cluster))
    patcher.start()
    test.addCleanup(patcher.stop)  # type: ignore[attr-defined]
    return cluster
