from __future__ import annotations

import contextlib
import hashlib
import http.client
import io
import json
import os
import sqlite3
import sys
import tarfile
import tempfile
import unittest
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

fastapi = pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from bespokelabs.sandbox.common.filesets import (  # noqa: E402
    FILE_SETS_ENV_VAR,
    FileSetLimits,
    FileSetRepository,
    FileSetService,
    wrap_command_with_file_set_staging,
)
from bespokelabs.sandbox.common.object_store import (  # noqa: E402
    GCSObjectStore,
    InMemoryObjectStore,
    ObjectExistsError,
    ObjectStore,
    ObjectStoreError,
    SignedUrlExpiredError,
    SignedUrlMismatchError,
    org_key,
    org_prefix,
    read_object_sha256,
    validate_object_key,
    validate_relative_path,
)
from bespokelabs.sandbox.jobs.adapters.kubernetes import (  # noqa: E402
    KubernetesHostedJobAdapter,
)
from bespokelabs.sandbox.jobs.api import (  # noqa: E402
    HostedJobConfiguration,
)
from bespokelabs.sandbox.jobs.app import create_job_app  # noqa: E402
from bespokelabs.sandbox.jobs.models import (  # noqa: E402
    ConfiguredJobBinding,
    JobBinding,
)
from bespokelabs.sandbox.sandboxes.api import create_app  # noqa: E402
from bespokelabs.sandbox.sandboxes.service import (  # noqa: E402
    SandboxService,
)
from bespokelabs.sandbox.sandboxes.store import SQLiteStore  # noqa: E402
from bespokelabs.sandbox.types import (  # noqa: E402
    BackendCapabilities,
    NetworkPolicy,
    SandboxResult,
)
from tests.test_hosted_jobs import Harness  # noqa: E402


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class _FakeHTTPResponse(io.BytesIO):

    def __init__(self, data: bytes = b"", status: int = 200) -> None:
        super().__init__(data)
        self._status = status

    def getcode(self) -> int:
        return self._status

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, *args) -> None:
        self.close()


class _FakeTransferRuntime:
    """In-process sandbox runtime running transfer scripts against InMemoryObjectStore."""

    def __init__(
        self,
        workdir: str,
        object_store: InMemoryObjectStore,
        *,
        backend: str = "local",
        capabilities: BackendCapabilities | None = None,
        on_command=None,
    ) -> None:
        self.workdir = workdir
        self.object_store = object_store
        self.backend_name = backend
        self.capabilities = (
            capabilities
            if capabilities is not None
            else BackendCapabilities(signed_url_transfer=True)
        )
        self.provider_resource_id = f"fake-{backend}-1"
        self.destroyed = False
        self.on_command = on_command
        self.commands: list[tuple[str, list[str] | None]] = []
        self.upload_chunks: list[int] = []
        self.upload_headers: dict[str, str] = {}

    def _resolve(self, arg: str) -> str:
        if os.path.isabs(arg):
            return os.path.join(self.workdir, arg.lstrip("/"))
        return arg

    def execute_command(
        self, command: str, args: list[str] | None = None
    ) -> SandboxResult:
        self.commands.append((command, args))
        if self.on_command is not None:
            self.on_command(self, command, args)
        assert command == "python3"
        assert args is not None and args[0] == "-c"
        script = args[1]
        script_args = [self._resolve(a) for a in args[2:]]

        def fake_urlopen(req, timeout=300):
            del timeout
            url = req.full_url if hasattr(req, "full_url") else str(req)
            data = self.object_store.fulfill_download(url)
            return _FakeHTTPResponse(data, status=200)

        store = self.object_store
        runtime_self = self

        class _FakeHTTPConnection:

            def __init__(self, host, port=None, timeout=300):
                del port, timeout
                self._host = host
                self._target = ""
                self._chunks: list[bytes] = []

            def putrequest(self, method, url):
                assert method == "PUT"
                self._target = url

            def putheader(self, header, value):
                runtime_self.upload_headers[str(header)] = str(value)

            def endheaders(self):
                pass

            def send(self, data):
                chunk = bytes(data)
                self._chunks.append(chunk)
                runtime_self.upload_chunks.append(len(chunk))

            def getresponse(self):
                full_url = f"memory://{self._host}{self._target}"
                body = b"".join(self._chunks)
                store.fulfill_upload(full_url, body)
                resp = SimpleNamespace(status=200, read=lambda: b"")
                return resp

            def close(self):
                pass

        stdout = io.StringIO()
        stderr = io.StringIO()
        exit_code = 0
        old_argv = sys.argv
        try:
            sys.argv = ["python3", *script_args]
            with (
                patch.object(
                    urllib.request, "urlopen", side_effect=fake_urlopen
                ),
                patch.object(
                    http.client, "HTTPConnection", _FakeHTTPConnection
                ),
                patch.object(
                    http.client, "HTTPSConnection", _FakeHTTPConnection
                ),
                contextlib.redirect_stdout(stdout),
                contextlib.redirect_stderr(stderr),
            ):
                ns = {"__name__": "__main__"}
                exec(compile(script, "<transfer>", "exec"), ns)
        except SystemExit as exc:
            exit_code = int(exc.code) if isinstance(exc.code, int) else 1
        except Exception as exc:
            stderr.write(str(exc))
            exit_code = 1
        finally:
            sys.argv = old_argv
        return SandboxResult(
            stdout=stdout.getvalue(),
            stderr=stderr.getvalue(),
            exit_code=exit_code,
        )

    def execute_code(
        self, code: str, language: str = "python"
    ) -> SandboxResult:
        del code, language
        return SandboxResult(stdout="", stderr="", exit_code=0)

    def read_file(self, path: str) -> bytes:
        with open(self._resolve(path), "rb") as f:
            return f.read()

    def write_file(self, path: str, content: bytes) -> None:
        full = self._resolve(path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as f:
            f.write(content)

    def set_network(self, policy: NetworkPolicy) -> None:
        self.network = policy

    def estimate_compute_cost(self, elapsed_secs: float) -> float:
        del elapsed_secs
        return 0.0

    def destroy(self) -> None:
        self.destroyed = True


class ObjectStoreContractTest(unittest.TestCase):
    """Tests for ObjectStore key isolation, InMemoryObjectStore, and GCSObjectStore."""

    def test_key_isolation_and_traversal_rejection(self) -> None:
        self.assertEqual(
            org_key("org_1", "file-sets", "fs_1", "files", "a/b.txt"),
            "orgs/org_1/file-sets/fs_1/files/a/b.txt",
        )
        self.assertEqual(
            org_prefix("org_1", "jobs", "j1", "outputs"),
            "orgs/org_1/jobs/j1/outputs/",
        )
        for bad in (
            "",
            "/orgs/org_1/a",
            "orgs/org_1/a/",
            "other/org_1/a",
            "orgs/org_1",
            "orgs/org_1/../org_2/a",
            "orgs/org_1/%2e%2e/org_2/a",
            "orgs/org_1/./a",
            "orgs/org_1/a//b",
            "orgs/org_1/a\\b",
            "orgs/org_1/a\x00b",
            "orgs/../a",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject {bad!r}"):
                validate_object_key(bad)

        for bad_rel in ("/abs", "../up", "a/../b", "a/./b", "a//b", "", "a\\b"):
            with self.assertRaises(ValueError):
                validate_relative_path(bad_rel)

    def test_in_memory_store_lifecycle_and_constraints(self) -> None:
        now = [1000.0]
        store = InMemoryObjectStore(clock=lambda: now[0])
        self.assertIsInstance(store, ObjectStore)
        key = org_key("org_a", "data", "hello.bin")
        data = b"hello world"
        digest = _sha256(data)

        upload = store.sign_upload_url(
            key, content_length=len(data), sha256_hex=digest, expires_in_secs=60
        )
        self.assertEqual(upload.method, "PUT")
        self.assertEqual(upload.headers["If-None-Match"], "*")

        # Wrong size / digest rejected.
        with self.assertRaises(SignedUrlMismatchError):
            store.fulfill_upload(upload.url, b"short")
        with self.assertRaises(SignedUrlMismatchError):
            store.fulfill_upload(upload.url, b"HELLO WORLD")

        # Expired rejected and pruned on subsequent access.
        with self.assertRaises(SignedUrlExpiredError):
            store.fulfill_upload(upload.url, data, now=1061.0)
        self.assertEqual(len(store._uploads), 0)

        # Re-issue and fulfill valid upload; consumed grant is removed.
        upload = store.sign_upload_url(
            key, content_length=len(data), sha256_hex=digest, expires_in_secs=60
        )
        stat = store.fulfill_upload(upload.url, data)
        self.assertEqual(stat.size_bytes, len(data))
        self.assertEqual(stat.sha256, digest)
        self.assertEqual(len(store._uploads), 0)

        # Consumed URL cannot be reused; fresh URL for existing key raises ObjectExistsError.
        with self.assertRaises(ObjectStoreError):
            store.fulfill_upload(upload.url, data)
        upload2 = store.sign_upload_url(
            key, content_length=len(data), sha256_hex=digest, expires_in_secs=60
        )
        with self.assertRaises(ObjectExistsError):
            store.fulfill_upload(upload2.url, data)
        self.assertEqual(len(store._uploads), 0)

        # Download URL consumed on use and expired grant pruned.
        dl = store.sign_download_url(key, expires_in_secs=30)
        self.assertEqual(store.fulfill_download(dl), data)
        self.assertEqual(len(store._downloads), 0)
        dl2 = store.sign_download_url(key, expires_in_secs=30)
        with self.assertRaises(SignedUrlExpiredError):
            store.fulfill_download(dl2, now=1031.0)
        self.assertEqual(len(store._downloads), 0)

        # List prefix & delete.
        listed = store.list_prefix(org_prefix("org_a", "data"))
        self.assertEqual([item.key for item in listed], [key])
        self.assertTrue(store.delete(key))
        self.assertFalse(store.delete(key))
        self.assertIsNone(store.stat(key))

    def test_gcs_store_v4_url_contract_mocked(self) -> None:
        blob = MagicMock()
        blob.generate_signed_url.return_value = (
            "https://storage.googleapis.com/b/k?X-Goog-Signature=abc"
        )
        blob.size = 5
        blob.metadata = {"sha256": _sha256(b"hello")}
        blob.etag = '"etag1"'
        blob.content_type = "text/plain"
        blob.name = "pfx/orgs/org_1/file-sets/fs_1/files/a.txt"
        blob.open.side_effect = lambda mode="rb": io.BytesIO(b"hello")

        bucket = MagicMock()
        bucket.blob.return_value = blob
        bucket.get_blob.return_value = blob
        bucket.list_blobs.return_value = [blob]

        gcs = GCSObjectStore(
            "my-bucket",
            prefix="pfx",
            bucket=bucket,
            service_account_email="sa@example.iam.gserviceaccount.com",
        )
        self.assertIsInstance(gcs, ObjectStore)
        key = org_key("org_1", "file-sets", "fs_1", "files", "a.txt")
        digest = _sha256(b"hello")

        upload = gcs.sign_upload_url(
            key,
            content_length=5,
            sha256_hex=digest,
            expires_in_secs=300,
            content_type="text/plain",
        )
        self.assertEqual(upload.method, "PUT")
        self.assertEqual(upload.headers["x-goog-content-length-range"], "5,5")
        self.assertEqual(upload.headers["x-goog-if-generation-match"], "0")
        self.assertEqual(upload.headers["x-goog-meta-sha256"], digest)
        self.assertEqual(upload.headers["Content-Type"], "text/plain")
        bucket.blob.assert_called_with(f"pfx/{key}")
        _, kwargs = blob.generate_signed_url.call_args
        self.assertEqual(kwargs["version"], "v4")
        self.assertEqual(kwargs["method"], "PUT")
        self.assertEqual(
            kwargs["service_account_email"],
            "sa@example.iam.gserviceaccount.com",
        )
        self.assertEqual(
            kwargs["headers"],
            {
                "Content-Type": "text/plain",
                "x-goog-content-length-range": "5,5",
                "x-goog-if-generation-match": "0",
                "x-goog-meta-sha256": digest,
            },
        )

        # Download URL.
        dl = gcs.sign_download_url(key, expires_in_secs=120)
        self.assertTrue(dl.startswith("https://"))
        _, dl_kwargs = blob.generate_signed_url.call_args
        self.assertEqual(dl_kwargs["version"], "v4")
        self.assertEqual(dl_kwargs["method"], "GET")

        # Stat omits custom metadata sha256; compute_sha256 reads actual bytes.
        stat = gcs.stat(key)
        self.assertIsNotNone(stat)
        assert stat is not None
        self.assertEqual(stat.size_bytes, 5)
        self.assertIsNone(stat.sha256)
        self.assertEqual(gcs.compute_sha256(key), digest)

        # Same-length tampered bytes are caught even when custom metadata lies.
        blob.open.side_effect = lambda mode="rb": io.BytesIO(b"HELLO")
        self.assertNotEqual(gcs.compute_sha256(key), digest)
        listed = gcs.list_prefix(org_prefix("org_1", "file-sets"))
        self.assertEqual(len(listed), 1)
        self.assertEqual(listed[0].key, key)
        self.assertTrue(gcs.delete(key))

        # Path traversal rejected before touching bucket.
        with self.assertRaises(ValueError):
            gcs.sign_download_url("orgs/org_1/../org_2/x", expires_in_secs=60)

        # Missing object returns False on delete when 404.
        not_found = RuntimeError("not found")
        not_found.code = 404  # type: ignore[attr-defined]
        blob.delete.side_effect = not_found
        self.assertFalse(gcs.delete(key))

    def test_gcs_store_lazy_import_only_on_access(self) -> None:
        # Constructing GCSObjectStore without client does not import google.cloud.storage.
        with patch.dict(
            sys.modules, {"google.cloud": None, "google.cloud.storage": None}
        ):
            gcs = GCSObjectStore("my-bucket")
            with self.assertRaises(ImportError):
                gcs.stat(org_key("org_1", "a", "b"))

    def test_read_object_sha256_without_compute_method_returns_none(
        self,
    ) -> None:
        store_without_hash = SimpleNamespace()
        self.assertIsNone(
            read_object_sha256(store_without_hash, org_key("org_1", "a", "b"))  # type: ignore[arg-type]
        )


class FileSetsAndHostedJobsTest(unittest.TestCase):
    """Tests for /v1/file-sets, scopes, job submit fingerprint, outputs, and sweep."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.now = [1_700_000_000.0]
        self.db_path = str(Path(self.tmpdir.name) / "shared.db")
        self.harness = Harness(self.db_path)
        self.store = SQLiteStore(self.db_path, key_pepper="pepper")
        self.org_a = self.harness.org
        self.org_b = self.harness.other_org
        self.store.ensure_organization(self.org_a)
        self.store.ensure_organization(self.org_b)
        self.key_a = self.store.issue_api_key(
            self.org_a,
            name="a",
            scopes=(
                "jobs:submit",
                "jobs:read",
                "jobs:result",
                "files:write",
                "files:read",
            ),
        )
        self.key_a_read = self.store.issue_api_key(
            self.org_a, name="a-read", scopes=("files:read",)
        )
        self.key_b = self.store.issue_api_key(
            self.org_b,
            name="b",
            scopes=(
                "jobs:submit",
                "jobs:read",
                "jobs:result",
                "files:write",
                "files:read",
            ),
        )
        self.object_store = InMemoryObjectStore(clock=lambda: self.now[0])
        self.repo = FileSetRepository(self.store.connect)
        self.limits = FileSetLimits(
            max_files_per_set=3,
            max_total_bytes_per_org=100,
        )
        self.fs_service = FileSetService(
            self.repo,
            self.object_store,
            limits=self.limits,
            clock=lambda: self.now[0],
        )
        self.job_config = HostedJobConfiguration(
            bindings=(self.harness.configured(),),
            submit_bindings={
                self.harness.binding.id: self.harness.binding.version
            },
            hmac_secret=self.harness.pepper,
            admit=lambda principal, binding, spec: True,
        )
        self.app = create_job_app(
            authority=self.store,
            repository=self.harness.repository,
            configuration=self.job_config,
            object_store=self.object_store,
            file_set_service=self.fs_service,
        )
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def _hdr(self, secret: str, idem: str | None = None) -> dict[str, str]:
        h = {"Authorization": f"Bearer {secret}"}
        if idem is not None:
            h["Idempotency-Key"] = idem
        return h

    def _create_and_seal(
        self, secret: str, files: dict[str, bytes], ttl_secs: int = 86400
    ) -> str:
        r = self.client.post(
            "/v1/file-sets",
            headers=self._hdr(secret),
            json={"ttl_secs": ttl_secs},
        )
        self.assertEqual(r.status_code, 201, r.text)
        fs_id = r.json()["id"]
        self.assertEqual(r.json()["state"], "open")
        for path, data in files.items():
            reg = self.client.post(
                f"/v1/file-sets/{fs_id}/files",
                headers=self._hdr(secret),
                json={
                    "path": path,
                    "size_bytes": len(data),
                    "sha256": _sha256(data),
                },
            )
            self.assertEqual(reg.status_code, 201, reg.text)
            self.object_store.fulfill_upload(reg.json()["upload_url"], data)
        seal = self.client.post(
            f"/v1/file-sets/{fs_id}/seal", headers=self._hdr(secret)
        )
        self.assertEqual(seal.status_code, 200, seal.text)
        self.assertEqual(seal.json()["state"], "sealed")
        self.assertIsNotNone(seal.json()["content_digest"])
        return fs_id

    def test_separate_migration_table(self) -> None:
        conn = sqlite3.connect(self.db_path)
        try:
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            self.assertIn("filesets_schema_migrations", tables)
            versions = [
                row[0]
                for row in conn.execute(
                    "SELECT version FROM filesets_schema_migrations"
                ).fetchall()
            ]
            self.assertEqual(versions, [1])
        finally:
            conn.close()

    def test_scopes_and_cross_org_refusal(self) -> None:
        # Read-only key cannot create.
        r = self.client.post(
            "/v1/file-sets", headers=self._hdr(self.key_a_read.secret)
        )
        self.assertEqual(r.status_code, 403)

        fs_id = self._create_and_seal(self.key_a.secret, {"a.txt": b"123"})

        # Read-only key can inspect.
        g = self.client.get(
            f"/v1/file-sets/{fs_id}", headers=self._hdr(self.key_a_read.secret)
        )
        self.assertEqual(g.status_code, 200)
        self.assertEqual(len(g.json()["files"]), 1)

        # Cross-org get, delete, seal, register, and submit refused (404).
        self.assertEqual(
            self.client.get(
                f"/v1/file-sets/{fs_id}", headers=self._hdr(self.key_b.secret)
            ).status_code,
            404,
        )
        self.assertEqual(
            self.client.delete(
                f"/v1/file-sets/{fs_id}", headers=self._hdr(self.key_b.secret)
            ).status_code,
            404,
        )
        sub = self.client.post(
            "/v1/jobs",
            headers=self._hdr(self.key_b.secret, "k-cross"),
            json={
                "binding_id": self.harness.binding.id,
                "spec": {"command": "echo hi"},
                "file_set_ids": [fs_id],
            },
        )
        self.assertEqual(sub.status_code, 404)

    def test_unsealed_and_changed_after_seal_refused(self) -> None:
        r = self.client.post(
            "/v1/file-sets", headers=self._hdr(self.key_a.secret)
        )
        fs_id = r.json()["id"]
        data = b"payload"
        reg = self.client.post(
            f"/v1/file-sets/{fs_id}/files",
            headers=self._hdr(self.key_a.secret),
            json={
                "path": "input.txt",
                "size_bytes": len(data),
                "sha256": _sha256(data),
            },
        )
        self.assertEqual(reg.status_code, 201)

        # Duplicate path rejected.
        dup = self.client.post(
            f"/v1/file-sets/{fs_id}/files",
            headers=self._hdr(self.key_a.secret),
            json={
                "path": "input.txt",
                "size_bytes": len(data),
                "sha256": _sha256(data),
            },
        )
        self.assertEqual(dup.status_code, 409)

        # Seal before upload rejected.
        self.assertEqual(
            self.client.post(
                f"/v1/file-sets/{fs_id}/seal",
                headers=self._hdr(self.key_a.secret),
            ).status_code,
            409,
        )

        # Unsealed refused at submit.
        sub_open = self.client.post(
            "/v1/jobs",
            headers=self._hdr(self.key_a.secret, "k-open"),
            json={
                "binding_id": self.harness.binding.id,
                "spec": {"command": "echo hi"},
                "file_set_ids": [fs_id],
            },
        )
        self.assertEqual(sub_open.status_code, 409)

        # Upload and seal.
        self.object_store.fulfill_upload(reg.json()["upload_url"], data)
        seal = self.client.post(
            f"/v1/file-sets/{fs_id}/seal", headers=self._hdr(self.key_a.secret)
        )
        self.assertEqual(seal.status_code, 200)

        # Adding another file after sealing refused (409).
        after = self.client.post(
            f"/v1/file-sets/{fs_id}/files",
            headers=self._hdr(self.key_a.secret),
            json={"path": "b.txt", "size_bytes": 1, "sha256": _sha256(b"x")},
        )
        self.assertEqual(after.status_code, 409)

        # Tampering with object in ObjectStore after sealing refused at submit (409).
        obj_key = org_key(self.org_a, "file-sets", fs_id, "files", "input.txt")
        self.object_store.put(obj_key, b"TAMPER!")
        sub_tampered = self.client.post(
            "/v1/jobs",
            headers=self._hdr(self.key_a.secret, "k-tampered"),
            json={
                "binding_id": self.harness.binding.id,
                "spec": {"command": "echo hi"},
                "file_set_ids": [fs_id],
            },
        )
        self.assertEqual(sub_tampered.status_code, 409)

    def test_idempotent_replay_and_conflict_on_different_files(self) -> None:
        fs1 = self._create_and_seal(self.key_a.secret, {"a.txt": b"one"})
        fs2 = self._create_and_seal(self.key_a.secret, {"a.txt": b"two"})

        payload1 = {
            "binding_id": self.harness.binding.id,
            "spec": {"command": "echo hi"},
            "file_set_ids": [fs1],
        }
        r1 = self.client.post(
            "/v1/jobs",
            headers=self._hdr(self.key_a.secret, "idem-1"),
            json=payload1,
        )
        self.assertEqual(r1.status_code, 202, r1.text)
        job_id = r1.json()["id"]

        # Exact replay returns same job ID.
        r_replay = self.client.post(
            "/v1/jobs",
            headers=self._hdr(self.key_a.secret, "idem-1"),
            json=payload1,
        )
        self.assertEqual(r_replay.status_code, 202)
        self.assertEqual(r_replay.json()["id"], job_id)

        # Same key + different file set -> 409 Conflict.
        payload2 = {**payload1, "file_set_ids": [fs2]}
        r_conflict = self.client.post(
            "/v1/jobs",
            headers=self._hdr(self.key_a.secret, "idem-1"),
            json=payload2,
        )
        self.assertEqual(r_conflict.status_code, 409)

        # Same key + no file sets -> 409 Conflict.
        payload3 = {
            "binding_id": self.harness.binding.id,
            "spec": {"command": "echo hi"},
        }
        r_conflict2 = self.client.post(
            "/v1/jobs",
            headers=self._hdr(self.key_a.secret, "idem-1"),
            json=payload3,
        )
        self.assertEqual(r_conflict2.status_code, 409)

    def test_job_output_files_exposed_on_terminal_result(self) -> None:
        r = self.client.post(
            "/v1/jobs",
            headers=self._hdr(self.key_a.secret, "out-1"),
            json={
                "binding_id": self.harness.binding.id,
                "spec": {"command": "echo hi"},
            },
        )
        self.assertEqual(r.status_code, 202, r.text)
        job_id = r.json()["id"]

        # Place an output file under the job's managed output prefix.
        out_data = b"result-bytes"
        out_key = org_key(self.org_a, "jobs", job_id, "outputs", "model.bin")
        self.object_store.put(out_key, out_data)

        # Mark the native backend job succeeded.
        record = self.harness.repository.get(self.org_a, job_id)
        self.harness.finish(record)

        res = self.client.get(
            f"/v1/jobs/{job_id}/result", headers=self._hdr(self.key_a.secret)
        )
        self.assertEqual(res.status_code, 200, res.text)
        result_body = res.json()["result"]
        self.assertIsNotNone(result_body)
        outputs = result_body["output_files"]
        self.assertEqual(len(outputs), 1)
        self.assertEqual(outputs[0]["path"], "model.bin")
        self.assertEqual(outputs[0]["size_bytes"], len(out_data))
        self.assertEqual(outputs[0]["sha256"], _sha256(out_data))
        self.assertEqual(
            self.object_store.fulfill_download(outputs[0]["download_url"]),
            out_data,
        )

    def test_retention_sweep_and_delete(self) -> None:
        fs_short = self._create_and_seal(
            self.key_a.secret, {"s.txt": b"short"}, ttl_secs=100
        )
        fs_long = self._create_and_seal(
            self.key_a.secret, {"l.txt": b"long"}, ttl_secs=1000
        )
        short_key = org_key(self.org_a, "file-sets", fs_short, "files", "s.txt")
        long_key = org_key(self.org_a, "file-sets", fs_long, "files", "l.txt")

        # Advance clock past short TTL.
        self.now[0] += 200
        swept = self.app.state.file_sets.sweep_expired(self.now[0])
        self.assertEqual(swept, 1)
        self.assertIsNone(self.object_store.stat(short_key))
        self.assertIsNotNone(self.object_store.stat(long_key))
        self.assertEqual(
            self.client.get(
                f"/v1/file-sets/{fs_short}",
                headers=self._hdr(self.key_a.secret),
            ).status_code,
            404,
        )

        # Explicit DELETE removes metadata and object.
        d = self.client.delete(
            f"/v1/file-sets/{fs_long}", headers=self._hdr(self.key_a.secret)
        )
        self.assertEqual(d.status_code, 200)
        self.assertIsNone(self.object_store.stat(long_key))

    def test_org_quota_limits_enforced(self) -> None:
        r = self.client.post(
            "/v1/file-sets", headers=self._hdr(self.key_a.secret)
        )
        fs_id = r.json()["id"]
        # max_total_bytes_per_org is 100.
        big = self.client.post(
            f"/v1/file-sets/{fs_id}/files",
            headers=self._hdr(self.key_a.secret),
            json={
                "path": "big.bin",
                "size_bytes": 101,
                "sha256": _sha256(b"x"),
            },
        )
        self.assertEqual(big.status_code, 403)

    def test_file_set_staged_before_dispatch_gcp_and_k8s(self) -> None:
        fs_id = self._create_and_seal(
            self.key_a.secret, {"data/in.txt": b"staged-bytes"}
        )

        # Rejected when allow_internet=False or reserved env var is supplied.
        self.assertEqual(
            self.client.post(
                "/v1/jobs",
                headers=self._hdr(self.key_a.secret, "stage-nonet"),
                json={
                    "binding_id": self.harness.binding.id,
                    "spec": {
                        "command": "cat data/in.txt",
                        "allow_internet": False,
                    },
                    "file_set_ids": [fs_id],
                },
            ).status_code,
            422,
        )
        self.assertEqual(
            self.client.post(
                "/v1/jobs",
                headers=self._hdr(self.key_a.secret, "stage-env-clash"),
                json={
                    "binding_id": self.harness.binding.id,
                    "spec": {
                        "command": "cat data/in.txt",
                        "env_vars": {FILE_SETS_ENV_VAR: "[]"},
                    },
                    "file_set_ids": [fs_id],
                },
            ).status_code,
            422,
        )

        # GCP Batch adapter receives wrapped command and staging manifest.
        submitted_specs = []
        orig_submit = self.harness.backend.submit_job

        def capture_submit(spec):
            submitted_specs.append(spec)
            return orig_submit(spec)

        with patch.object(
            self.harness.backend, "submit_job", side_effect=capture_submit
        ):
            r = self.client.post(
                "/v1/jobs",
                headers=self._hdr(self.key_a.secret, "stage-gcp"),
                json={
                    "binding_id": self.harness.binding.id,
                    "spec": {"command": ["cat", "data/in.txt"]},
                    "file_set_ids": [fs_id],
                },
            )
        self.assertEqual(r.status_code, 202, r.text)
        self.assertEqual(len(submitted_specs), 1)
        dispatched = submitted_specs[0]
        self.assertIn(FILE_SETS_ENV_VAR, dispatched.env_vars)
        manifest = json.loads(dispatched.env_vars[FILE_SETS_ENV_VAR])
        self.assertEqual(len(manifest), 1)
        self.assertEqual(manifest[0]["path"], "data/in.txt")
        self.assertEqual(manifest[0]["sha256"], _sha256(b"staged-bytes"))
        self.assertIsInstance(dispatched.command, list)
        self.assertEqual(dispatched.command[:2], ["python3", "-c"])

        # Execute the bootstrap script in a temp dir and verify file download & exec.
        exec_calls: list[tuple[str, list[str]]] = []
        stage_dir = tempfile.mkdtemp(dir=self.tmpdir.name)
        old_cwd = os.getcwd()
        old_argv = sys.argv
        try:
            os.chdir(stage_dir)
            sys.argv = ["python3", dispatched.command[3]]
            with (
                patch.dict(
                    os.environ,
                    {FILE_SETS_ENV_VAR: dispatched.env_vars[FILE_SETS_ENV_VAR]},
                ),
                patch.object(
                    urllib.request,
                    "urlopen",
                    side_effect=lambda req, timeout=300: _FakeHTTPResponse(
                        self.object_store.fulfill_download(req.full_url)
                    ),
                ),
                patch.object(
                    os,
                    "execvp",
                    side_effect=lambda prog, argv: exec_calls.append(
                        (prog, argv)
                    ),
                ),
            ):
                exec(
                    compile(dispatched.command[2], "<stage>", "exec"),
                    {"__name__": "__main__"},
                )
                self.assertNotIn(FILE_SETS_ENV_VAR, os.environ)
        finally:
            os.chdir(old_cwd)
            sys.argv = old_argv
        self.assertEqual(
            Path(stage_dir, "data", "in.txt").read_bytes(), b"staged-bytes"
        )
        self.assertEqual(exec_calls, [("cat", ["cat", "data/in.txt"])])

        # Kubernetes adapter also accepts and forwards the staged spec.
        k8s_binding = JobBinding(
            "k8s",
            1,
            "kubernetes",
            "k8s-acct",
            cluster="c1",
            namespace="default",
        )
        k8s_specs = []
        k8s_client = MagicMock()
        k8s_client.submit_job.side_effect = (
            lambda spec: k8s_specs.append(spec)
            or f"default/{spec.backend_options['job_id']}"
        )
        k8s_client.job_status.side_effect = lambda jid: SimpleNamespace(
            job_id=jid, state=None, details={}
        )
        k8s_cfg = ConfiguredJobBinding(
            k8s_binding,
            frozenset({self.org_a}),
            lambda: KubernetesHostedJobAdapter(k8s_binding, lambda: k8s_client),
        )
        # Also test adapter with supports_file_sets=False is rejected with 422.
        no_fs_binding = JobBinding(
            "nofs",
            1,
            "gcp_batch",
            "worker-account",
            "example-project",
            "us-central1",
        )

        class _NoFsAdapter:
            supports_file_sets = False
            reserved_options = frozenset()

            def resource_name(self, binding, token):
                return f"projects/{binding.project}/locations/{binding.region}/jobs/{token}"

            def validate(self, spec, binding):
                pass

            def submit(self, record, spec):
                raise AssertionError("Should not be called")

        no_fs_cfg = ConfiguredJobBinding(
            no_fs_binding, frozenset({self.org_a}), _NoFsAdapter
        )
        app2 = create_job_app(
            authority=self.store,
            repository=self.harness.repository,
            configuration=HostedJobConfiguration(
                bindings=(k8s_cfg, no_fs_cfg),
                submit_bindings={"k8s": 1, "nofs": 1},
                hmac_secret=self.harness.pepper,
                admit=lambda p, b, s: True,
            ),
            object_store=self.object_store,
            file_set_service=self.fs_service,
        )
        c2 = TestClient(app2)
        rk = c2.post(
            "/v1/jobs",
            headers=self._hdr(self.key_a.secret, "stage-k8s"),
            json={
                "binding_id": "k8s",
                "spec": {"command": "echo ok", "image": "python:3.12-slim"},
                "file_set_ids": [fs_id],
            },
        )
        self.assertEqual(rk.status_code, 202, rk.text)
        self.assertEqual(len(k8s_specs), 1)
        self.assertIn(FILE_SETS_ENV_VAR, k8s_specs[0].env_vars)

        rn = c2.post(
            "/v1/jobs",
            headers=self._hdr(self.key_a.secret, "stage-nofs"),
            json={
                "binding_id": "nofs",
                "spec": {"command": "echo ok"},
                "file_set_ids": [fs_id],
            },
        )
        self.assertEqual(rn.status_code, 422)

        # File set expiring before the job staging window completes is rejected (422).
        # 1800s sits strictly between the 900s default download TTL and 4200s staging TTL.
        fs_expiring = self._create_and_seal(
            self.key_a.secret, {"soon.txt": b"x"}, ttl_secs=1800
        )
        r_exp = self.client.post(
            "/v1/jobs",
            headers=self._hdr(self.key_a.secret, "stage-expiring-soon"),
            json={
                "binding_id": self.harness.binding.id,
                "spec": {"command": "echo ok", "timeout_secs": 3600},
                "file_set_ids": [fs_expiring],
            },
        )
        self.assertEqual(r_exp.status_code, 422)
        self.assertIn("file_set_expiring_soon", r_exp.json()["detail"])

        # Exact boundary (expires_at == now + ttl) is also rejected (inclusive sweeper cutoff).
        fs_boundary = self._create_and_seal(
            self.key_a.secret, {"edge.txt": b"x"}, ttl_secs=4200
        )
        r_edge = self.client.post(
            "/v1/jobs",
            headers=self._hdr(self.key_a.secret, "stage-expiring-edge"),
            json={
                "binding_id": self.harness.binding.id,
                "spec": {"command": "echo ok", "timeout_secs": 3600},
                "file_set_ids": [fs_boundary],
            },
        )
        self.assertEqual(r_edge.status_code, 422)
        self.assertIn("file_set_expiring_soon", r_edge.json()["detail"])

    def test_ancestor_descendant_paths_and_script_job_and_output_scope(
        self,
    ) -> None:
        # Ancestor/descendant in the same file set rejected at seal (409).
        r = self.client.post(
            "/v1/file-sets", headers=self._hdr(self.key_a.secret)
        )
        fs_conflict = r.json()["id"]
        for p, d in (("data", b"a"), ("data/input", b"b")):
            reg = self.client.post(
                f"/v1/file-sets/{fs_conflict}/files",
                headers=self._hdr(self.key_a.secret),
                json={"path": p, "size_bytes": 1, "sha256": _sha256(d)},
            )
            self.object_store.fulfill_upload(reg.json()["upload_url"], d)
        self.assertEqual(
            self.client.post(
                f"/v1/file-sets/{fs_conflict}/seal",
                headers=self._hdr(self.key_a.secret),
            ).status_code,
            409,
        )

        # Ancestor/descendant across two sealed file sets rejected at submit (422).
        fs_anc = self._create_and_seal(self.key_a.secret, {"data": b"a"})
        fs_desc = self._create_and_seal(self.key_a.secret, {"data/sub": b"b"})
        self.assertEqual(
            self.client.post(
                "/v1/jobs",
                headers=self._hdr(self.key_a.secret, "anc-desc"),
                json={
                    "binding_id": self.harness.binding.id,
                    "spec": {"command": "echo hi"},
                    "file_set_ids": [fs_anc, fs_desc],
                },
            ).status_code,
            422,
        )

        # String script command stays a string (with shebang preserved) for Cloud Batch script jobs.
        submitted: list = []
        orig_submit = self.harness.backend.submit_job
        with patch.object(
            self.harness.backend,
            "submit_job",
            side_effect=lambda s: submitted.append(s) or orig_submit(s),
        ):
            rs = self.client.post(
                "/v1/jobs",
                headers=self._hdr(self.key_a.secret, "script-job"),
                json={
                    "binding_id": self.harness.binding.id,
                    "spec": {
                        "command": "#!/bin/bash\necho hello\n",
                        "backend_options": {"runnable": "script"},
                    },
                    "file_set_ids": [fs_anc],
                },
            )
        self.assertEqual(rs.status_code, 202, rs.text)
        self.assertIsInstance(submitted[0].command, str)
        self.assertTrue(
            submitted[0].command.startswith("#!/bin/bash\npython3 -c ")
        )
        self.assertIn(f"unset {FILE_SETS_ENV_VAR}\n", submitted[0].command)
        self.assertIn("echo hello", submitted[0].command)
        self.assertLess(
            submitted[0].command.index(f"unset {FILE_SETS_ENV_VAR}\n"),
            submitted[0].command.index("echo hello"),
        )

        # Non-shell shebang (e.g. #!/usr/bin/env python3) is wrapped in #!/bin/sh
        # and executes the original script via a temp file while preserving exit code.
        import subprocess

        py_script = (
            "#!/usr/bin/env python3\n"
            "import os, sys\n"
            "assert 'BESPOKE_FILE_SETS_JSON' not in os.environ\n"
            "print('from-py', sys.argv[1:])\n"
            "sys.exit(7)\n"
        )
        wrapped_py = wrap_command_with_file_set_staging(py_script)
        self.assertIsInstance(wrapped_py, str)
        self.assertTrue(wrapped_py.startswith("#!/bin/sh\n"))
        proc = subprocess.run(
            ["/bin/sh", "-c", wrapped_py, "--", "arg1"],
            env={**os.environ, FILE_SETS_ENV_VAR: "[]"},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 7, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "from-py ['arg1']")

        # jobs:read-only key does NOT receive output_files signed URLs on GET /v1/jobs/{id}.
        job_id = rs.json()["id"]
        self.object_store.put(
            org_key(self.org_a, "jobs", job_id, "outputs", "out.txt"), b"secret"
        )
        self.harness.finish(self.harness.repository.get(self.org_a, job_id))
        read_only_key = self.store.issue_api_key(
            self.org_a, name="jobs-read-only", scopes=("jobs:read",)
        )
        g_ro = self.client.get(
            f"/v1/jobs/{job_id}", headers=self._hdr(read_only_key.secret)
        )
        self.assertEqual(g_ro.status_code, 200)
        self.assertNotIn("output_files", g_ro.json()["result"])
        g_full = self.client.get(
            f"/v1/jobs/{job_id}", headers=self._hdr(self.key_a.secret)
        )
        self.assertIn("output_files", g_full.json()["result"])


class SandboxSignedUrlTransferTest(unittest.TestCase):
    """Tests for sandbox export/import by signed URL and admission checks."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.now = [datetime(2026, 1, 1, tzinfo=timezone.utc)]
        self.store = SQLiteStore(
            str(Path(self.tmpdir.name) / "cp.db"), key_pepper="pepper"
        )
        self.org_a = self.store.create_organization("Org A")["id"]
        self.org_b = self.store.create_organization("Org B")["id"]
        self.key_a = self.store.issue_api_key(
            self.org_a, name="a", scopes=("*",)
        )
        self.key_b = self.store.issue_api_key(
            self.org_b, name="b", scopes=("*",)
        )
        self.object_store = InMemoryObjectStore(
            clock=lambda: self.now[0].timestamp()
        )
        self.runtimes: list[_FakeTransferRuntime] = []
        self.next_caps: BackendCapabilities | None = None
        self.next_on_command = None

        def factory(backend="local", **kwargs):
            del kwargs
            wd = tempfile.mkdtemp(dir=self.tmpdir.name)
            rt = _FakeTransferRuntime(
                wd,
                self.object_store,
                backend=backend,
                capabilities=self.next_caps,
                on_command=self.next_on_command,
            )
            self.runtimes.append(rt)
            return rt

        self.cp = SandboxService(
            self.store,
            sandbox_factory=factory,
            allowed_backends={"local", "monty", "boxd"},
            object_store=self.object_store,
            max_transfer_bytes=1024 * 1024,
            now=lambda: self.now[0],
        )
        self.app = create_app(self.cp)
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        self.cp.close()
        self.tmpdir.cleanup()

    def _hdr(self, secret: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {secret}"}

    def _create_sandbox(
        self,
        secret: str | None = None,
        *,
        backend: str = "local",
        allow_internet: bool | None = None,
        network: dict | None = None,
    ) -> tuple[str, _FakeTransferRuntime]:
        body: dict = {"backend": backend}
        if allow_internet is not None:
            body["allow_internet"] = allow_internet
        if network is not None:
            body["network"] = network
        r = self.client.post(
            "/v1/sandboxes",
            headers=self._hdr(secret or self.key_a.secret),
            json=body,
        )
        self.assertEqual(r.status_code, 201, r.text)
        return r.json()["id"], self.runtimes[-1]

    def test_export_and_import_single_file_and_archive(self) -> None:
        sb_id, rt = self._create_sandbox()
        # Single file export.
        rt.write_file("/work/hello.txt", b"large-ish file data")
        exp = self.client.post(
            f"/v1/sandboxes/{sb_id}/files/export",
            headers=self._hdr(self.key_a.secret),
            json={"path": "/work/hello.txt"},
        )
        self.assertEqual(exp.status_code, 200, exp.text)
        edata = exp.json()
        self.assertFalse(edata["is_archive"])
        self.assertEqual(edata["size_bytes"], len(b"large-ish file data"))
        self.assertEqual(edata["sha256"], _sha256(b"large-ish file data"))
        self.assertEqual(
            self.object_store.fulfill_download(edata["download_url"]),
            b"large-ish file data",
        )
        self.assertEqual(
            rt.upload_headers.get("Content-Type"), "application/octet-stream"
        )
        self.assertEqual(
            rt.upload_headers.get("Content-Length"),
            str(len(b"large-ish file data")),
        )
        self.assertEqual(rt.upload_headers.get("If-None-Match"), "*")
        self.assertEqual(
            rt.upload_headers.get("x-object-sha256"),
            _sha256(b"large-ish file data"),
        )

        # Directory archive export.
        rt.write_file("/dir/a.txt", b"alpha")
        rt.write_file("/dir/sub/b.txt", b"beta")
        exp_dir = self.client.post(
            f"/v1/sandboxes/{sb_id}/files/export",
            headers=self._hdr(self.key_a.secret),
            json={"path": "/dir"},
        )
        self.assertEqual(exp_dir.status_code, 200, exp_dir.text)
        self.assertTrue(exp_dir.json()["is_archive"])
        tar_bytes = self.object_store.fulfill_download(
            exp_dir.json()["download_url"]
        )

        # Single file import.
        payload = b"imported-content"
        imp = self.client.post(
            f"/v1/sandboxes/{sb_id}/files/import",
            headers=self._hdr(self.key_a.secret),
            json={
                "path": "/dst/in.txt",
                "size_bytes": len(payload),
                "sha256": _sha256(payload),
            },
        )
        self.assertEqual(imp.status_code, 201, imp.text)
        tid = imp.json()["transfer_id"]
        self.object_store.fulfill_upload(imp.json()["upload_url"], payload)
        applied = self.client.post(
            f"/v1/sandboxes/{sb_id}/files/import/{tid}/apply",
            headers=self._hdr(self.key_a.secret),
        )
        self.assertEqual(applied.status_code, 200, applied.text)
        self.assertEqual(applied.json()["state"], "applied")
        self.assertEqual(rt.read_file("/dst/in.txt"), payload)

        # Re-applying is rejected (409).
        self.assertEqual(
            self.client.post(
                f"/v1/sandboxes/{sb_id}/files/import/{tid}/apply",
                headers=self._hdr(self.key_a.secret),
            ).status_code,
            409,
        )

        # Archive import (using the exported .tar.gz).
        imp_arc = self.client.post(
            f"/v1/sandboxes/{sb_id}/files/import",
            headers=self._hdr(self.key_a.secret),
            json={
                "path": "/extracted",
                "size_bytes": len(tar_bytes),
                "sha256": _sha256(tar_bytes),
                "is_archive": True,
            },
        )
        self.assertEqual(imp_arc.status_code, 201, imp_arc.text)
        tid_arc = imp_arc.json()["transfer_id"]
        self.object_store.fulfill_upload(
            imp_arc.json()["upload_url"], tar_bytes
        )
        applied_arc = self.client.post(
            f"/v1/sandboxes/{sb_id}/files/import/{tid_arc}/apply",
            headers=self._hdr(self.key_a.secret),
        )
        self.assertEqual(applied_arc.status_code, 200, applied_arc.text)
        self.assertEqual(rt.read_file("/extracted/dir/a.txt"), b"alpha")
        self.assertEqual(rt.read_file("/extracted/dir/sub/b.txt"), b"beta")

    def test_size_limit_and_expired_transfer_and_tarslip(self) -> None:
        sb_id, rt = self._create_sandbox()
        rt.write_file("/big.bin", b"0" * 50)
        too_big = self.client.post(
            f"/v1/sandboxes/{sb_id}/files/export",
            headers=self._hdr(self.key_a.secret),
            json={"path": "/big.bin", "max_bytes": 10},
        )
        self.assertEqual(too_big.status_code, 413)

        # Expired import transfer.
        payload = b"abc"
        imp = self.client.post(
            f"/v1/sandboxes/{sb_id}/files/import",
            headers=self._hdr(self.key_a.secret),
            json={
                "path": "/exp.txt",
                "size_bytes": 3,
                "sha256": _sha256(payload),
                "expires_in_secs": 60,
            },
        )
        tid = imp.json()["transfer_id"]
        self.object_store.fulfill_upload(imp.json()["upload_url"], payload)
        self.now[0] = datetime.fromtimestamp(
            self.now[0].timestamp() + 120, tz=timezone.utc
        )
        self.assertEqual(
            self.client.post(
                f"/v1/sandboxes/{sb_id}/files/import/{tid}/apply",
                headers=self._hdr(self.key_a.secret),
            ).status_code,
            409,
        )

        # TarSlip archive rejected.
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            info = tarfile.TarInfo(name="../escape.txt")
            info.size = 3
            tf.addfile(info, io.BytesIO(b"bad"))
        evil_tar = buf.getvalue()
        imp_evil = self.client.post(
            f"/v1/sandboxes/{sb_id}/files/import",
            headers=self._hdr(self.key_a.secret),
            json={
                "path": "/safe",
                "size_bytes": len(evil_tar),
                "sha256": _sha256(evil_tar),
                "is_archive": True,
            },
        )
        tid_evil = imp_evil.json()["transfer_id"]
        self.object_store.fulfill_upload(
            imp_evil.json()["upload_url"], evil_tar
        )
        res_evil = self.client.post(
            f"/v1/sandboxes/{sb_id}/files/import/{tid_evil}/apply",
            headers=self._hdr(self.key_a.secret),
        )
        self.assertEqual(res_evil.status_code, 409)
        self.assertFalse(os.path.exists(os.path.join(rt.workdir, "escape.txt")))

    def test_capability_network_and_missing_store_refusal(self) -> None:
        # allow_internet=False refused at admission.
        sb_no_net, _ = self._create_sandbox(allow_internet=False)
        r = self.client.post(
            f"/v1/sandboxes/{sb_no_net}/files/export",
            headers=self._hdr(self.key_a.secret),
            json={"path": "/a.txt"},
        )
        self.assertEqual(r.status_code, 422)
        self.assertIn("network", r.json()["detail"].lower())

        # network=allowlist containing only pypi.org blocks object-store host.
        sb_allow_pypi, _ = self._create_sandbox(
            backend="boxd",
            network={"mode": "allowlist", "domains": ["pypi.org"]},
        )
        r_allow = self.client.post(
            f"/v1/sandboxes/{sb_allow_pypi}/files/export",
            headers=self._hdr(self.key_a.secret),
            json={"path": "/a.txt"},
        )
        self.assertEqual(r_allow.status_code, 422)
        self.assertIn("allowlist", r_allow.json()["detail"].lower())
        self.assertFalse(
            self.cp.effective_capabilities(
                "boxd",
                network=NetworkPolicy(mode="allowlist", domains=("pypi.org",)),
            ).signed_url_transfer
        )
        self.assertTrue(
            self.cp.effective_capabilities(
                "boxd",
                network=NetworkPolicy(mode="allowlist", domains=("objects",)),
            ).signed_url_transfer
        )

        # Backend without signed_url_transfer refused.
        self.next_caps = BackendCapabilities(signed_url_transfer=False)
        sb_no_cap, _ = self._create_sandbox()
        self.next_caps = None
        r2 = self.client.post(
            f"/v1/sandboxes/{sb_no_cap}/files/import",
            headers=self._hdr(self.key_a.secret),
            json={"path": "/a.txt", "size_bytes": 1, "sha256": _sha256(b"x")},
        )
        self.assertEqual(r2.status_code, 422)
        self.assertIn("signed-url", r2.json()["detail"].lower())

        # effective_capabilities helper reflects object_store and allow_internet.
        self.assertTrue(
            self.cp.effective_capabilities("local").signed_url_transfer
        )
        self.assertFalse(
            self.cp.effective_capabilities(
                "local", allow_internet=False
            ).signed_url_transfer
        )
        self.assertFalse(
            self.cp.effective_capabilities("monty").signed_url_transfer
        )

        # Cross-org refused.
        sb_ok, _ = self._create_sandbox()
        self.assertEqual(
            self.client.post(
                f"/v1/sandboxes/{sb_ok}/files/export",
                headers=self._hdr(self.key_b.secret),
                json={"path": "/a.txt"},
            ).status_code,
            404,
        )

        # Control plane without ObjectStore refuses with 422.
        cp_no_store = SandboxService(
            self.store,
            sandbox_factory=lambda **kw: _FakeTransferRuntime(
                tempfile.mkdtemp(dir=self.tmpdir.name), self.object_store
            ),
            allowed_backends={"local"},
        )
        try:
            self.assertFalse(
                cp_no_store.effective_capabilities("local").signed_url_transfer
            )
            client2 = TestClient(create_app(cp_no_store))
            r3 = client2.post(
                f"/v1/sandboxes/{sb_ok}/files/export",
                headers=self._hdr(self.key_a.secret),
                json={"path": "/a.txt"},
            )
            self.assertEqual(r3.status_code, 422)
            self.assertIn("object storage", r3.json()["detail"].lower())
        finally:
            cp_no_store.close()

    def test_sandbox_deleted_mid_transfer(self) -> None:
        sb_id_holder: list[str] = []
        call_count = [0]

        def terminate_after_prepare(rt, cmd, args):
            del rt, cmd, args
            call_count[0] += 1
            if call_count[0] == 1 and sb_id_holder:
                # Simulate termination during export between prepare and upload.
                conn = self.store.connect()
                try:
                    conn.execute(
                        "UPDATE sandboxes SET status = 'terminated' WHERE id = ?",
                        (sb_id_holder[0],),
                    )
                    conn.commit()
                finally:
                    conn.close()

        self.next_on_command = terminate_after_prepare
        sb_id, rt = self._create_sandbox()
        self.next_on_command = None
        sb_id_holder.append(sb_id)
        rt.write_file("/mid.txt", b"hello")
        r = self.client.post(
            f"/v1/sandboxes/{sb_id}/files/export",
            headers=self._hdr(self.key_a.secret),
            json={"path": "/mid.txt"},
        )
        self.assertEqual(r.status_code, 409)

    def test_export_deletes_object_when_stat_fails(self) -> None:
        sb_id, rt = self._create_sandbox()
        rt.write_file("/statfail.txt", b"hello")
        deleted_keys: list[str] = []
        orig_delete = self.object_store.delete

        def track_delete(key: str) -> bool:
            deleted_keys.append(key)
            return orig_delete(key)

        no_raise_client = TestClient(self.app, raise_server_exceptions=False)
        with (
            patch.object(
                self.object_store,
                "stat",
                side_effect=RuntimeError("transient stat failure"),
            ),
            patch.object(self.object_store, "delete", side_effect=track_delete),
        ):
            r = no_raise_client.post(
                f"/v1/sandboxes/{sb_id}/files/export",
                headers=self._hdr(self.key_a.secret),
                json={"path": "/statfail.txt"},
            )
        self.assertEqual(r.status_code, 500)
        self.assertEqual(len(deleted_keys), 1)
        self.assertEqual(
            self.object_store.list_prefix(
                org_prefix(self.org_a, "sandboxes", sb_id, "exports")
            ),
            [],
        )

    def test_missing_python3_dir_import_changed_export_and_501_no_transfer_store(
        self,
    ) -> None:
        # 1. Single-file import targeting an existing directory -> 409.
        sb_id, rt = self._create_sandbox()
        os.makedirs(os.path.join(rt.workdir, "existing_dir"), exist_ok=True)
        payload = b"hello"
        imp = self.client.post(
            f"/v1/sandboxes/{sb_id}/files/import",
            headers=self._hdr(self.key_a.secret),
            json={
                "path": "/existing_dir",
                "size_bytes": len(payload),
                "sha256": _sha256(payload),
            },
        )
        self.object_store.fulfill_upload(imp.json()["upload_url"], payload)
        applied = self.client.post(
            f"/v1/sandboxes/{sb_id}/files/import/{imp.json()['transfer_id']}/apply",
            headers=self._hdr(self.key_a.secret),
        )
        self.assertEqual(applied.status_code, 409)
        self.assertEqual(
            os.listdir(os.path.join(rt.workdir, "existing_dir")), []
        )

        # 1b. Symlinked archive target and symlinked parent dir -> 409, nothing written.
        outside_dir = tempfile.mkdtemp(dir=self.tmpdir.name)
        os.symlink(outside_dir, os.path.join(rt.workdir, "link_target"))
        os.symlink(outside_dir, os.path.join(rt.workdir, "link_parent"))
        arc_buf = io.BytesIO()
        with tarfile.open(fileobj=arc_buf, mode="w:gz") as tf:
            info = tarfile.TarInfo(name="pwn.txt")
            info.size = 3
            tf.addfile(info, io.BytesIO(b"bad"))
        arc_bytes = arc_buf.getvalue()
        for sym_path in (
            "/link_target",
            "/link_parent/nested",
            "/link_parent/../escaped",
        ):
            imp_sym = self.client.post(
                f"/v1/sandboxes/{sb_id}/files/import",
                headers=self._hdr(self.key_a.secret),
                json={
                    "path": sym_path,
                    "size_bytes": len(arc_bytes),
                    "sha256": _sha256(arc_bytes),
                    "is_archive": True,
                },
            )
            self.object_store.fulfill_upload(
                imp_sym.json()["upload_url"], arc_bytes
            )
            res_sym = self.client.post(
                f"/v1/sandboxes/{sb_id}/files/import/{imp_sym.json()['transfer_id']}/apply",
                headers=self._hdr(self.key_a.secret),
            )
            self.assertEqual(res_sym.status_code, 409, sym_path)
            self.assertEqual(os.listdir(outside_dir), [], sym_path)
        self.assertFalse(os.path.exists(os.path.join(rt.workdir, "escaped")))

        # 1c. Two-pass archive validation: good.txt followed by ../escape.txt leaves nothing written.
        mixed_buf = io.BytesIO()
        with tarfile.open(fileobj=mixed_buf, mode="w:gz") as tf:
            g_info = tarfile.TarInfo(name="good.txt")
            g_info.size = 2
            tf.addfile(g_info, io.BytesIO(b"ok"))
            b_info = tarfile.TarInfo(name="../escape.txt")
            b_info.size = 3
            tf.addfile(b_info, io.BytesIO(b"bad"))
        mixed_bytes = mixed_buf.getvalue()
        imp_mixed = self.client.post(
            f"/v1/sandboxes/{sb_id}/files/import",
            headers=self._hdr(self.key_a.secret),
            json={
                "path": "/mixed_out",
                "size_bytes": len(mixed_bytes),
                "sha256": _sha256(mixed_bytes),
                "is_archive": True,
            },
        )
        self.object_store.fulfill_upload(
            imp_mixed.json()["upload_url"], mixed_bytes
        )
        res_mixed = self.client.post(
            f"/v1/sandboxes/{sb_id}/files/import/{imp_mixed.json()['transfer_id']}/apply",
            headers=self._hdr(self.key_a.secret),
        )
        self.assertEqual(res_mixed.status_code, 409)
        self.assertFalse(os.path.exists(os.path.join(rt.workdir, "mixed_out")))
        self.assertFalse(os.path.exists(os.path.join(rt.workdir, "escape.txt")))

        # 1d. Existing FIFO rejected with 409 without blocking (single-file and archive member).
        fifo_path = os.path.join(rt.workdir, "pipe")
        os.mkfifo(fifo_path)
        imp_fifo = self.client.post(
            f"/v1/sandboxes/{sb_id}/files/import",
            headers=self._hdr(self.key_a.secret),
            json={
                "path": "/pipe",
                "size_bytes": len(payload),
                "sha256": _sha256(payload),
            },
        )
        self.object_store.fulfill_upload(imp_fifo.json()["upload_url"], payload)
        self.assertEqual(
            self.client.post(
                f"/v1/sandboxes/{sb_id}/files/import/{imp_fifo.json()['transfer_id']}/apply",
                headers=self._hdr(self.key_a.secret),
            ).status_code,
            409,
        )
        arc_fifo_dir = os.path.join(rt.workdir, "fifo_dir")
        os.makedirs(arc_fifo_dir, exist_ok=True)
        os.mkfifo(os.path.join(arc_fifo_dir, "member_pipe"))
        f_buf = io.BytesIO()
        with tarfile.open(fileobj=f_buf, mode="w:gz") as tf:
            m_info = tarfile.TarInfo(name="member_pipe")
            m_info.size = 2
            tf.addfile(m_info, io.BytesIO(b"hi"))
        f_bytes = f_buf.getvalue()
        imp_af = self.client.post(
            f"/v1/sandboxes/{sb_id}/files/import",
            headers=self._hdr(self.key_a.secret),
            json={
                "path": "/fifo_dir",
                "size_bytes": len(f_bytes),
                "sha256": _sha256(f_bytes),
                "is_archive": True,
            },
        )
        self.object_store.fulfill_upload(imp_af.json()["upload_url"], f_bytes)
        self.assertEqual(
            self.client.post(
                f"/v1/sandboxes/{sb_id}/files/import/{imp_af.json()['transfer_id']}/apply",
                headers=self._hdr(self.key_a.secret),
            ).status_code,
            409,
        )

        # 1e. Atomic single-file replace preserves existing file on write failure and cleans temp file.
        import shutil

        rt.write_file("/atomic/keep.txt", b"original")
        imp_at = self.client.post(
            f"/v1/sandboxes/{sb_id}/files/import",
            headers=self._hdr(self.key_a.secret),
            json={
                "path": "/atomic/keep.txt",
                "size_bytes": len(payload),
                "sha256": _sha256(payload),
            },
        )
        self.object_store.fulfill_upload(imp_at.json()["upload_url"], payload)
        with patch.object(
            shutil, "copyfileobj", side_effect=OSError("disk full")
        ):
            r_at = self.client.post(
                f"/v1/sandboxes/{sb_id}/files/import/{imp_at.json()['transfer_id']}/apply",
                headers=self._hdr(self.key_a.secret),
            )
        self.assertEqual(r_at.status_code, 502)
        self.assertEqual(rt.read_file("/atomic/keep.txt"), b"original")
        self.assertEqual(
            os.listdir(os.path.join(rt.workdir, "atomic")), ["keep.txt"]
        )

        # 1f. Archive with a/b followed by regular file a -> 409, nothing extracted.
        desc_buf = io.BytesIO()
        with tarfile.open(fileobj=desc_buf, mode="w:gz") as tf:
            ab = tarfile.TarInfo(name="a/b")
            ab.size = 1
            tf.addfile(ab, io.BytesIO(b"1"))
            a = tarfile.TarInfo(name="a")
            a.size = 1
            tf.addfile(a, io.BytesIO(b"2"))
        desc_bytes = desc_buf.getvalue()
        imp_desc = self.client.post(
            f"/v1/sandboxes/{sb_id}/files/import",
            headers=self._hdr(self.key_a.secret),
            json={
                "path": "/desc_out",
                "size_bytes": len(desc_bytes),
                "sha256": _sha256(desc_bytes),
                "is_archive": True,
            },
        )
        self.object_store.fulfill_upload(
            imp_desc.json()["upload_url"], desc_bytes
        )
        self.assertEqual(
            self.client.post(
                f"/v1/sandboxes/{sb_id}/files/import/{imp_desc.json()['transfer_id']}/apply",
                headers=self._hdr(self.key_a.secret),
            ).status_code,
            409,
        )
        self.assertFalse(os.path.exists(os.path.join(rt.workdir, "desc_out")))

        # 1g. Archive whose unpacked size exceeds max_transfer_bytes -> 413, nothing extracted.
        bomb_data = b"0" * (2 * 1024 * 1024)
        bomb_buf = io.BytesIO()
        with tarfile.open(fileobj=bomb_buf, mode="w:gz") as tf:
            bi = tarfile.TarInfo(name="big.txt")
            bi.size = len(bomb_data)
            tf.addfile(bi, io.BytesIO(bomb_data))
        bomb_bytes = bomb_buf.getvalue()
        self.assertLess(len(bomb_bytes), self.cp.max_transfer_bytes)
        imp_bomb = self.client.post(
            f"/v1/sandboxes/{sb_id}/files/import",
            headers=self._hdr(self.key_a.secret),
            json={
                "path": "/bomb_out",
                "size_bytes": len(bomb_bytes),
                "sha256": _sha256(bomb_bytes),
                "is_archive": True,
            },
        )
        self.object_store.fulfill_upload(
            imp_bomb.json()["upload_url"], bomb_bytes
        )
        bomb_resp = self.client.post(
            f"/v1/sandboxes/{sb_id}/files/import/{imp_bomb.json()['transfer_id']}/apply",
            headers=self._hdr(self.key_a.secret),
        )
        self.assertEqual(bomb_resp.status_code, 413)
        self.assertIn(
            str(self.cp.max_transfer_bytes), str(bomb_resp.json()["detail"])
        )
        self.assertFalse(os.path.exists(os.path.join(rt.workdir, "bomb_out")))

        # 2. Missing python3 (exit code 127) -> 422.
        with patch.object(
            rt,
            "execute_command",
            return_value=SandboxResult(
                stdout="", stderr="python3: not found", exit_code=127
            ),
        ):
            r_nopy = self.client.post(
                f"/v1/sandboxes/{sb_id}/files/export",
                headers=self._hdr(self.key_a.secret),
                json={"path": "/any.txt"},
            )
        self.assertEqual(r_nopy.status_code, 422)
        self.assertIn("python3", r_nopy.json()["detail"].lower())

        # 3. File changed between prepare and upload -> 409 and object deleted.
        call_n = [0]

        def mutate_before_upload(runtime, cmd, args):
            del cmd, args
            call_n[0] += 1
            if call_n[0] == 2:
                runtime.write_file("/mut.txt", b"CHANGED!")

        rt.write_file("/mut.txt", b"initial")
        rt.on_command = mutate_before_upload
        r_mut = self.client.post(
            f"/v1/sandboxes/{sb_id}/files/export",
            headers=self._hdr(self.key_a.secret),
            json={"path": "/mut.txt"},
        )
        rt.on_command = None
        self.assertEqual(r_mut.status_code, 409)
        self.assertEqual(
            self.object_store.list_prefix(
                org_prefix(self.org_a, "sandboxes", sb_id, "exports")
            ),
            [],
        )

        # 4. Non-SQLite store without durable file_set_service / transfer_store -> 501.
        orig_fs = self.cp.file_set_service
        self.cp.file_set_service = None
        try:
            r_501 = self.client.post(
                f"/v1/sandboxes/{sb_id}/files/import",
                headers=self._hdr(self.key_a.secret),
                json={
                    "path": "/x.txt",
                    "size_bytes": 5,
                    "sha256": _sha256(b"hello"),
                },
            )
            self.assertEqual(r_501.status_code, 501)
            self.assertEqual(
                r_501.json()["detail"]["code"], "feature_not_supported"
            )
        finally:
            self.cp.file_set_service = orig_fs
