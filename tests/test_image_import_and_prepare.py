"""Tests for registry credentials, managed image import, reconcile, and prepare."""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import sys
import tempfile
import textwrap
import threading
import unittest
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from unittest import mock

from bespokelabs.sandbox.backends import BACKENDS
from bespokelabs.sandbox.control_plane.images import (
    ImageService,
    PrepareResult,
    SubprocessImageImporter,
    TensorlakeImageAdapter,
    extract_registry,
    registry_allowed,
)
from bespokelabs.sandbox.control_plane.images_store import (
    IMAGES_SCHEMA_VERSION,
    DecryptedRegistryCredential,
    HmacEnvelopeCipher,
    ImageRecord,
    SQLiteImageStore,
)
from bespokelabs.sandbox.control_plane.service import ControlPlane
from bespokelabs.sandbox.control_plane.store import SQLiteStore
from bespokelabs.sandbox.protocols import get_backend_capabilities

try:
    from fastapi.testclient import TestClient

    from bespokelabs.sandbox.control_plane.api import create_app
except ImportError:  # pragma: no cover - server extra is optional
    TestClient = None
    create_app = None


class _FakeSandbox:

    def __init__(self, backend: str, **config: Any) -> None:
        self.backend_name = backend
        self.config = dict(config)
        self.provider_resource_id = f"sbx-{backend}-{len(config)}"

    def estimate_compute_cost(self, elapsed_secs: float) -> float:
        del elapsed_secs
        return 0.1

    def destroy(self) -> None:
        pass


class _FakeFactory:

    def __init__(self) -> None:
        self.created: list[_FakeSandbox] = []

    def __call__(self, backend: str, **config: Any) -> _FakeSandbox:
        sbx = _FakeSandbox(backend, **config)
        self.created.append(sbx)
        return sbx


class _FakeTensorlakeSDKClient:
    """In-memory fake matching TensorlakeImageAdapter expectations."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.images: dict[str, dict[str, Any]] = {}
        self.templates: dict[str, dict[str, Any]] = {}
        self.import_calls: list[dict[str, Any]] = []
        self.delete_image_calls: list[str] = []
        self.prepare_calls: list[dict[str, Any]] = []
        self.delete_artifact_calls: list[str] = []
        self.fail_next_import: str | None = None
        self._counter = 0

    def import_image(
        self,
        source_ref: str,
        *,
        digest: str | None = None,
        env: Mapping[str, str] | None = None,
        shared: bool = False,
    ) -> dict[str, Any]:
        with self.lock:
            captured_env = dict(env or {})
            self.import_calls.append(
                {
                    "source_ref": source_ref,
                    "digest": digest,
                    "env": captured_env,
                    "shared": shared,
                }
            )
            if self.fail_next_import is not None:
                msg = self.fail_next_import
                self.fail_next_import = None
                raise RuntimeError(msg)
            self._counter += 1
            pid = f"tl-img-{self._counter}"
            resolved_digest = digest or f"sha256:resolved{self._counter:04d}"
            self.images[pid] = {
                "provider_image_id": pid,
                "source_ref": source_ref,
                "digest": resolved_digest,
            }
            return {
                "provider_image_id": pid,
                "digest": resolved_digest,
                "logs": f"imported {source_ref}",
            }

    def delete_image(self, provider_image_id: str) -> None:
        with self.lock:
            self.delete_image_calls.append(provider_image_id)
            self.images.pop(provider_image_id, None)

    def list_images(self) -> list[dict[str, Any]]:
        with self.lock:
            return list(self.images.values())

    def prepare_image(
        self,
        ref: str,
        *,
        gpu_variant: bool = False,
        options: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        with self.lock:
            self.prepare_calls.append(
                {
                    "ref": ref,
                    "gpu_variant": gpu_variant,
                    "options": dict(options or {}),
                }
            )
            self._counter += 1
            variant = "gpu" if gpu_variant else "cpu"
            tid = f"tl-tmpl-{variant}-{self._counter}"
            self.templates[tid] = {"ref": ref, "gpu_variant": gpu_variant}
            return {
                "template_id": tid,
                "logs": f"prepared {ref} ({variant})",
            }

    def delete_artifact(self, artifact_id: str) -> None:
        with self.lock:
            self.delete_artifact_calls.append(artifact_id)
            self.templates.pop(artifact_id, None)


class _FakeE2BPreparer:

    def __init__(self) -> None:
        self.calls = 0
        self.deleted: list[str] = []

    def prepare_image(
        self,
        image: ImageRecord,
        *,
        gpu_variant: bool = False,
        options: Mapping[str, Any] | None = None,
    ) -> PrepareResult:
        del options
        self.calls += 1
        suffix = "gpu" if gpu_variant else "cpu"
        return PrepareResult(
            artifact_id=f"e2b-tmpl-{suffix}-{self.calls}",
            target_field="template",
            logs=f"built e2b template from {image.source_ref}",
        )

    def delete_artifact(self, artifact_id: str) -> None:
        self.deleted.append(artifact_id)


def _headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


class ImageHelpersTest(unittest.TestCase):

    def test_backend_capabilities_defaults_and_tensorlake(self) -> None:
        tl_caps = get_backend_capabilities(BACKENDS["tensorlake"])
        self.assertTrue(tl_caps.image_import)
        self.assertTrue(tl_caps.image_prepare)

        docker_caps = get_backend_capabilities(BACKENDS["docker"])
        self.assertFalse(docker_caps.image_import)
        self.assertFalse(docker_caps.image_prepare)
        self.assertTrue(docker_caps.image_based)

        local_caps = get_backend_capabilities(BACKENDS["local"])
        self.assertFalse(local_caps.image_import)
        self.assertFalse(local_caps.image_prepare)

    def test_extract_registry_and_allow_list(self) -> None:
        self.assertEqual(extract_registry("python:3.12"), "docker.io")
        self.assertEqual(extract_registry("library/ubuntu:24.04"), "docker.io")
        self.assertEqual(extract_registry("ghcr.io/acme/app:v1"), "ghcr.io")
        self.assertEqual(
            extract_registry("localhost:5000/test:latest"), "localhost:5000"
        )
        self.assertTrue(registry_allowed("ghcr.io", None))
        self.assertFalse(registry_allowed("ghcr.io", []))
        self.assertTrue(registry_allowed("us.gcr.io", ["*.gcr.io"]))
        self.assertFalse(registry_allowed("evilgcr.io", ["*.gcr.io"]))
        self.assertFalse(registry_allowed("docker.io", ["ghcr.io"]))

    def test_hmac_envelope_cipher_round_trip(self) -> None:
        cipher = HmacEnvelopeCipher("test-key-material")
        secret = "s3cr3t-registry-password!"
        wrapped = cipher.encrypt(secret)
        self.assertTrue(wrapped.startswith("hmacv1:"))
        self.assertNotIn(secret, wrapped)
        self.assertEqual(cipher.decrypt(wrapped), secret)
        with self.assertRaises(ValueError):
            HmacEnvelopeCipher("wrong-key").decrypt(wrapped)

    def test_decrypted_credential_repr_redacts_secret(self) -> None:
        cred = DecryptedRegistryCredential(
            id="regcred_1",
            organization_id="org_1",
            registry="ghcr.io",
            username="bot",
            secret="super-secret-value-999",
        )
        self.assertNotIn("super-secret-value-999", repr(cred))
        self.assertNotIn("super-secret-value-999", str(cred))

    def test_subprocess_importer_isolates_environment(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            script = Path(tmpdir) / "fake_importer.py"
            dump_path = Path(tmpdir) / "env.json"
            script.write_text(
                textwrap.dedent(
                    f"""
                    import json, os
                    with open({str(dump_path)!r}, "w") as fh:
                        json.dump(dict(os.environ), fh)
                    print(json.dumps({{
                        "provider_image_id": "sub-img-1",
                        "digest": "sha256:subdigest",
                    }}))
                    """
                ).strip()
                + "\n"
            )
            importer = SubprocessImageImporter([sys.executable, str(script)])
            with mock.patch.dict(
                os.environ, {"UNRELATED_HOST_SECRET": "must-not-leak"}
            ):
                result = importer.import_image(
                    "ghcr.io/acme/app:1",
                    digest=None,
                    env={
                        "REGISTRY_HOST": "ghcr.io",
                        "REGISTRY_USERNAME": "org-a-user",
                        "REGISTRY_PASSWORD": "org-a-password",
                    },
                )
            self.assertEqual(result.provider_image_id, "sub-img-1")
            self.assertEqual(result.digest, "sha256:subdigest")
            captured = json.loads(dump_path.read_text())
            self.assertEqual(captured["REGISTRY_PASSWORD"], "org-a-password")
            self.assertNotIn("UNRELATED_HOST_SECRET", captured)
            self.assertNotIn("REGISTRY_PASSWORD", os.environ)

    def test_subprocess_importer_redacts_extra_env_secrets_on_error(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            script = Path(tmpdir) / "fail_importer.py"
            script.write_text(
                "import os, sys\n"
                "sys.stderr.write('bad key=' + os.environ['TENSORLAKE_API_KEY'])\n"
                "sys.exit(1)\n"
            )
            api_key = "tl_live_super_secret_key_999"
            importer = SubprocessImageImporter(
                [sys.executable, str(script)],
                extra_env={"TENSORLAKE_API_KEY": api_key},
            )
            with self.assertRaises(RuntimeError) as ctx:
                importer.import_image("ghcr.io/acme/app:1", digest=None, env={})
            self.assertNotIn(api_key, str(ctx.exception))
            self.assertIn("[REDACTED]", str(ctx.exception))

    def test_backend_capabilities_appends_new_fields(self) -> None:
        from dataclasses import fields

        from bespokelabs.sandbox.types import BackendCapabilities

        names = [f.name for f in fields(BackendCapabilities)]
        self.assertGreater(
            names.index("image_import"), names.index("exec_stream_reconnect")
        )
        self.assertEqual(
            names.index("image_prepare"), names.index("image_import") + 1
        )
        self.assertEqual(
            names[-5:],
            [
                "filesystem_snapshot",
                "memory_snapshot",
                "suspend_resume",
                "ephemeral_job_secret",
                "signed_url_transfer",
            ],
        )


@unittest.skipIf(TestClient is None, "fastapi server extra not installed")
class ImagePipelineAPITest(unittest.TestCase):

    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "cp.db"
        self.store = SQLiteStore(self.db_path, key_pepper="test-pepper")
        self.org_a = self.store.create_organization("Org A")
        self.key_a = self.store.issue_api_key(
            self.org_a["id"],
            name="rw",
            scopes=(
                "images:read",
                "images:write",
                "sandboxes:create",
                "sandboxes:read",
            ),
        )
        self.org_b = self.store.create_organization("Org B")
        self.key_b = self.store.issue_api_key(
            self.org_b["id"],
            name="rw",
            scopes=(
                "images:read",
                "images:write",
                "sandboxes:create",
                "sandboxes:read",
            ),
        )
        self.key_a_ro = self.store.issue_api_key(
            self.org_a["id"], name="read-only", scopes=("images:read",)
        )
        self.tl_sdk = _FakeTensorlakeSDKClient()
        self.tl_adapter = TensorlakeImageAdapter(client=self.tl_sdk)
        self.e2b_preparer = _FakeE2BPreparer()
        self.image_store = SQLiteImageStore(
            self.store.connect,
            encryption_key="unit-test-encryption-key",
        )
        self.image_service = ImageService(
            self.image_store,
            importers={"tensorlake": self.tl_adapter},
            preparers={
                "tensorlake": self.tl_adapter,
                "e2b": self.e2b_preparer,
            },
            org_allowed_registries={
                self.org_a["id"]: ("ghcr.io", "*.gcr.io"),
                self.org_b["id"]: ("ghcr.io", "docker.io"),
            },
        )
        self.factory = _FakeFactory()
        self.cp = ControlPlane(
            self.store,
            sandbox_factory=self.factory,
            allowed_backends={"tensorlake", "docker", "e2b", "local"},
            image_service=self.image_service,
            supervision_interval_secs=0,
            resource_sampling_interval_secs=0,
        )
        self.app = create_app(self.cp)
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        self.image_service.close()
        self.cp.close()
        self.tmpdir.cleanup()

    def test_migration_table_initialized(self) -> None:
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT version FROM images_schema_migrations"
            ).fetchone()
        self.assertEqual(row, (IMAGES_SCHEMA_VERSION,))

    def test_credential_crud_encryption_and_scope_checks(self) -> None:
        secret_a = "ghp_org_a_top_secret_12345"
        # Read-only key cannot create credentials.
        denied = self.client.post(
            "/v1/registry-credentials",
            json={
                "name": "ro",
                "registry": "ghcr.io",
                "username": "u",
                "secret": secret_a,
            },
            headers=_headers(self.key_a_ro.secret),
        )
        self.assertEqual(denied.status_code, 403)

        created = self.client.post(
            "/v1/registry-credentials",
            json={
                "name": "ghcr-prod",
                "registry": "https://GHCR.IO/",
                "username": "bot-a",
                "secret": secret_a,
            },
            headers=_headers(self.key_a.secret),
        )
        self.assertEqual(created.status_code, 201, created.text)
        body = created.json()
        self.assertEqual(body["registry"], "ghcr.io")
        self.assertNotIn("secret", body)
        self.assertNotIn(secret_a, created.text)

        # Raw secret must not appear anywhere in the SQLite database file.
        db_bytes = self.db_path.read_bytes()
        self.assertNotIn(secret_a.encode("utf-8"), db_bytes)

        # GET lists only Org A's credentials and never includes secrets.
        listed_a = self.client.get(
            "/v1/registry-credentials", headers=_headers(self.key_a_ro.secret)
        )
        self.assertEqual(listed_a.status_code, 200)
        self.assertEqual(len(listed_a.json()["items"]), 1)
        self.assertNotIn(secret_a, listed_a.text)

        listed_b = self.client.get(
            "/v1/registry-credentials", headers=_headers(self.key_b.secret)
        )
        self.assertEqual(listed_b.status_code, 200)
        self.assertEqual(listed_b.json()["items"], [])

        # Org B cannot delete Org A's credential or import with it.
        cred_id = body["id"]
        del_b = self.client.delete(
            f"/v1/registry-credentials/{cred_id}",
            headers=_headers(self.key_b.secret),
        )
        self.assertEqual(del_b.status_code, 404)

        imp_b = self.client.post(
            "/v1/images/import",
            json={
                "source_ref": "ghcr.io/org-b/img:1",
                "credential_id": cred_id,
            },
            headers=_headers(self.key_b.secret),
        )
        self.assertEqual(imp_b.status_code, 404)

        # Org A deletes its credential.
        del_a = self.client.delete(
            f"/v1/registry-credentials/{cred_id}",
            headers=_headers(self.key_a.secret),
        )
        self.assertEqual(del_a.status_code, 204)

    def test_credential_isolation_across_orgs_and_error_scrubbing(self) -> None:
        secret_a = "org-a-unique-secret-xyz"
        secret_b = "org-b-unique-secret-uvw"
        cred_a = self.client.post(
            "/v1/registry-credentials",
            json={
                "name": "a",
                "registry": "ghcr.io",
                "username": "user-a",
                "secret": secret_a,
            },
            headers=_headers(self.key_a.secret),
        ).json()["id"]
        cred_b = self.client.post(
            "/v1/registry-credentials",
            json={
                "name": "b",
                "registry": "ghcr.io",
                "username": "user-b",
                "secret": secret_b,
            },
            headers=_headers(self.key_b.secret),
        ).json()["id"]

        with mock.patch.dict(os.environ, {"HOST_ONLY_TOKEN": "do-not-pass"}):
            self.client.post(
                "/v1/images/import",
                json={"source_ref": "ghcr.io/a/app:1", "credential_id": cred_a},
                headers=_headers(self.key_a.secret),
            )
            self.client.post(
                "/v1/images/import",
                json={"source_ref": "ghcr.io/b/app:1", "credential_id": cred_b},
                headers=_headers(self.key_b.secret),
            )
            self.image_service.wait_for_pending()

        self.assertNotIn("REGISTRY_PASSWORD", os.environ)
        by_ref = {c["source_ref"]: c["env"] for c in self.tl_sdk.import_calls}
        self.assertEqual(
            by_ref["ghcr.io/a/app:1"]["REGISTRY_PASSWORD"], secret_a
        )
        self.assertNotIn(secret_b, json.dumps(by_ref["ghcr.io/a/app:1"]))
        self.assertNotIn("HOST_ONLY_TOKEN", by_ref["ghcr.io/a/app:1"])
        self.assertEqual(
            by_ref["ghcr.io/b/app:1"]["REGISTRY_PASSWORD"], secret_b
        )
        self.assertNotIn(secret_a, json.dumps(by_ref["ghcr.io/b/app:1"]))

        # Failure error message and logs must scrub the credential secret.
        self.tl_sdk.fail_next_import = f"auth failed for password={secret_a}"
        with self.assertLogs(
            "bespokelabs.sandbox.control_plane.images", level=logging.WARNING
        ) as logs:
            resp = self.client.post(
                "/v1/images/import",
                json={
                    "source_ref": "ghcr.io/a/fail:1",
                    "credential_id": cred_a,
                },
                headers=_headers(self.key_a.secret),
            )
            self.image_service.wait_for_pending()
        self.assertNotIn(secret_a, "\n".join(logs.output))
        failed = self.client.get(
            f"/v1/images/{resp.json()['id']}",
            headers=_headers(self.key_a.secret),
        ).json()
        self.assertEqual(failed["status"], "failed")
        self.assertNotIn(secret_a, failed["error"])
        self.assertIn("[REDACTED]", failed["error"])

    def test_registry_allow_list_and_unsupported_backend(self) -> None:
        # Org A allows ghcr.io and *.gcr.io only; docker.io is rejected.
        denied = self.client.post(
            "/v1/images/import",
            json={"source_ref": "python:3.12"},
            headers=_headers(self.key_a.secret),
        )
        self.assertEqual(denied.status_code, 403)
        self.assertEqual(
            denied.json()["detail"]["policy"], "allowed_registries"
        )

        # Org B allows docker.io.
        allowed_b = self.client.post(
            "/v1/images/import",
            json={"source_ref": "python:3.12"},
            headers=_headers(self.key_b.secret),
        )
        self.assertEqual(allowed_b.status_code, 202)

        # Wildcard match for Org A.
        allowed_a = self.client.post(
            "/v1/images/import",
            json={"source_ref": "us.gcr.io/proj/img:v1"},
            headers=_headers(self.key_a.secret),
        )
        self.assertEqual(allowed_a.status_code, 202)

        # Unsupported backend returns 501 at admission.
        unsupported = self.client.post(
            "/v1/images/import",
            json={"source_ref": "ghcr.io/a/app:1", "backend": "local"},
            headers=_headers(self.key_a.secret),
        )
        self.assertEqual(unsupported.status_code, 501)
        self.assertEqual(
            unsupported.json()["detail"]["code"], "feature_not_supported"
        )
        self.image_service.wait_for_pending()

    def test_idempotent_reimport(self) -> None:
        r1 = self.client.post(
            "/v1/images/import",
            json={
                "source_ref": "ghcr.io/a/app:v1",
                "digest": "sha256:1111",
            },
            headers=_headers(self.key_a.secret),
        )
        self.image_service.wait_for_pending()
        r2 = self.client.post(
            "/v1/images/import",
            json={
                "source_ref": "ghcr.io/a/app:v1",
                "digest": "sha256:1111",
            },
            headers=_headers(self.key_a.secret),
        )
        self.assertEqual(r1.json()["id"], r2.json()["id"])
        self.assertEqual(len(self.tl_sdk.import_calls), 1)

        # Different digest creates a new image.
        r3 = self.client.post(
            "/v1/images/import",
            json={
                "source_ref": "ghcr.io/a/app:v1",
                "digest": "sha256:2222",
            },
            headers=_headers(self.key_a.secret),
        )
        self.image_service.wait_for_pending()
        self.assertNotEqual(r1.json()["id"], r3.json()["id"])
        self.assertEqual(len(self.tl_sdk.import_calls), 2)

        # Different org with same ref + digest gets its own record.
        rb = self.client.post(
            "/v1/images/import",
            json={
                "source_ref": "ghcr.io/a/app:v1",
                "digest": "sha256:1111",
            },
            headers=_headers(self.key_b.secret),
        )
        self.image_service.wait_for_pending()
        self.assertNotEqual(r1.json()["id"], rb.json()["id"])

    def test_prepare_idempotency_gpu_variant_noop_and_cascade_delete(
        self,
    ) -> None:
        img = self.client.post(
            "/v1/images/import",
            json={"source_ref": "ghcr.io/a/ml:v1", "digest": "sha256:abcd"},
            headers=_headers(self.key_a.secret),
        ).json()
        self.image_service.wait_for_pending()
        image_id = img["id"]

        # Direct-container backend (docker) is an immediate no-op.
        docker_art = self.client.post(
            f"/v1/images/{image_id}/prepare",
            json={"backend": "docker"},
            headers=_headers(self.key_a.secret),
        )
        self.assertEqual(docker_art.status_code, 202)
        self.assertEqual(docker_art.json()["state"], "ready")
        self.assertEqual(docker_art.json()["artifact_id"], "ghcr.io/a/ml:v1")

        # Tensorlake async prepare + idempotency with reordered options.
        p1 = self.client.post(
            f"/v1/images/{image_id}/prepare",
            json={"backend": "tensorlake", "options": {"a": 1, "b": 2}},
            headers=_headers(self.key_a.secret),
        ).json()
        self.image_service.wait_for_pending()
        p2 = self.client.post(
            f"/v1/images/{image_id}/prepare",
            json={"backend": "tensorlake", "options": {"b": 2, "a": 1}},
            headers=_headers(self.key_a.secret),
        ).json()
        self.assertEqual(p1["id"], p2["id"])
        self.assertEqual(p2["state"], "ready")
        self.assertEqual(len(self.tl_sdk.prepare_calls), 1)
        self.assertIn("prepared", p2["logs"])

        # GPU variant produces a distinct artifact.
        p_gpu = self.client.post(
            f"/v1/images/{image_id}/prepare",
            json={
                "backend": "tensorlake",
                "gpu_variant": True,
                "options": {"a": 1, "b": 2},
            },
            headers=_headers(self.key_a.secret),
        ).json()
        self.image_service.wait_for_pending()
        self.assertNotEqual(p1["id"], p_gpu["id"])
        self.assertEqual(len(self.tl_sdk.prepare_calls), 2)

        # Unsupported prepare backend returns 501.
        bad_prep = self.client.post(
            f"/v1/images/{image_id}/prepare",
            json={"backend": "local"},
            headers=_headers(self.key_a.secret),
        )
        self.assertEqual(bad_prep.status_code, 501)

        # List artifacts.
        arts = self.client.get(
            f"/v1/images/{image_id}/artifacts",
            headers=_headers(self.key_a.secret),
        ).json()["items"]
        self.assertEqual(len(arts), 3)

        # Delete cascades to artifacts and provider image.
        deleted = self.client.delete(
            f"/v1/images/{image_id}", headers=_headers(self.key_a.secret)
        )
        self.assertEqual(deleted.status_code, 204)
        self.assertEqual(len(self.tl_sdk.delete_image_calls), 1)
        self.assertEqual(len(self.tl_sdk.delete_artifact_calls), 2)
        self.assertEqual(
            self.client.get(
                f"/v1/images/{image_id}", headers=_headers(self.key_a.secret)
            ).status_code,
            404,
        )
        self.assertEqual(self.image_store.list_artifacts(image_id), [])

    def test_reconcile_marks_missing_and_never_deletes_unknown(self) -> None:
        img_keep = self.client.post(
            "/v1/images/import",
            json={"source_ref": "ghcr.io/a/keep:1"},
            headers=_headers(self.key_a.secret),
        ).json()["id"]
        img_gone = self.client.post(
            "/v1/images/import",
            json={"source_ref": "ghcr.io/a/gone:1"},
            headers=_headers(self.key_a.secret),
        ).json()["id"]
        # Org B's image should not be reported as unknown when Org A reconciles.
        self.client.post(
            "/v1/images/import",
            json={"source_ref": "ghcr.io/b/other:1"},
            headers=_headers(self.key_b.secret),
        )
        self.image_service.wait_for_pending()

        gone_rec = self.client.get(
            f"/v1/images/{img_gone}", headers=_headers(self.key_a.secret)
        ).json()
        # Simulate external deletion + an unmanaged provider image.
        self.tl_sdk.images.pop(gone_rec["provider_image_id"])
        self.tl_sdk.images["tl-img-unmanaged-99"] = {
            "provider_image_id": "tl-img-unmanaged-99",
            "source_ref": "ghcr.io/external/unmanaged:1",
            "digest": "sha256:9999",
        }

        rec = self.client.post(
            "/v1/images/reconcile",
            json={"backend": "tensorlake"},
            headers=_headers(self.key_a.secret),
        )
        self.assertEqual(rec.status_code, 200, rec.text)
        data = rec.json()
        self.assertEqual(data["missing"], [img_gone])
        self.assertEqual(
            [u["provider_image_id"] for u in data["unknown"]],
            ["tl-img-unmanaged-99"],
        )
        # Unknown image is NEVER deleted.
        self.assertEqual(self.tl_sdk.delete_image_calls, [])
        self.assertIn("tl-img-unmanaged-99", self.tl_sdk.images)

        # Stored statuses updated accurately.
        self.assertEqual(
            self.client.get(
                f"/v1/images/{img_gone}", headers=_headers(self.key_a.secret)
            ).json()["status"],
            "missing",
        )
        self.assertEqual(
            self.client.get(
                f"/v1/images/{img_keep}", headers=_headers(self.key_a.secret)
            ).json()["status"],
            "ready",
        )

    def test_cross_org_refusal_shared_and_sandbox_artifact_resolution(
        self,
    ) -> None:
        priv_id = self.client.post(
            "/v1/images/import",
            json={"source_ref": "ghcr.io/a/priv:1", "shared": False},
            headers=_headers(self.key_a.secret),
        ).json()["id"]
        shared_id = self.client.post(
            "/v1/images/import",
            json={"source_ref": "ghcr.io/a/shared:1", "shared": True},
            headers=_headers(self.key_a.secret),
        ).json()["id"]
        self.image_service.wait_for_pending()

        # Org B list without include_shared is empty; with include_shared sees shared.
        self.assertEqual(
            self.client.get(
                "/v1/images", headers=_headers(self.key_b.secret)
            ).json()["items"],
            [],
        )
        with_shared = self.client.get(
            "/v1/images?include_shared=true",
            headers=_headers(self.key_b.secret),
        ).json()["items"]
        self.assertEqual([i["id"] for i in with_shared], [shared_id])

        # Org B cannot GET or create sandbox from Org A's private image.
        self.assertEqual(
            self.client.get(
                f"/v1/images/{priv_id}", headers=_headers(self.key_b.secret)
            ).status_code,
            404,
        )
        refused = self.client.post(
            "/v1/sandboxes",
            json={"backend": "docker", "image_id": priv_id},
            headers=_headers(self.key_b.secret),
        )
        self.assertEqual(refused.status_code, 403)

        # Mutual exclusion of image_id and image.
        both = self.client.post(
            "/v1/sandboxes",
            json={
                "backend": "docker",
                "image_id": shared_id,
                "image": "ubuntu",
            },
            headers=_headers(self.key_b.secret),
        )
        self.assertEqual(both.status_code, 422)

        # Tensorlake sandbox create before prepare fails with 409.
        unprepared = self.client.post(
            "/v1/sandboxes",
            json={"backend": "tensorlake", "image_id": shared_id},
            headers=_headers(self.key_b.secret),
        )
        self.assertEqual(unprepared.status_code, 409)

        # Prepare shared image for tensorlake (CPU + GPU) and e2b.
        self.client.post(
            f"/v1/images/{shared_id}/prepare",
            json={"backend": "tensorlake"},
            headers=_headers(self.key_a.secret),
        )
        self.client.post(
            f"/v1/images/{shared_id}/prepare",
            json={"backend": "tensorlake", "gpu_variant": True},
            headers=_headers(self.key_a.secret),
        )
        self.client.post(
            f"/v1/images/{shared_id}/prepare",
            json={"backend": "e2b"},
            headers=_headers(self.key_a.secret),
        )
        self.image_service.wait_for_pending()

        # Org B creates sandboxes across backends using only image_id.
        sbx_tl_cpu = self.client.post(
            "/v1/sandboxes",
            json={"backend": "tensorlake", "image_id": shared_id},
            headers=_headers(self.key_b.secret),
        )
        self.assertEqual(sbx_tl_cpu.status_code, 201, sbx_tl_cpu.text)
        self.assertTrue(
            self.factory.created[-1].config["image"].startswith("tl-tmpl-cpu-")
        )

        sbx_tl_gpu = self.client.post(
            "/v1/sandboxes",
            json={"backend": "tensorlake", "image_id": shared_id, "gpu": "L4"},
            headers=_headers(self.key_b.secret),
        )
        self.assertEqual(sbx_tl_gpu.status_code, 201, sbx_tl_gpu.text)
        self.assertTrue(
            self.factory.created[-1].config["image"].startswith("tl-tmpl-gpu-")
        )

        sbx_e2b = self.client.post(
            "/v1/sandboxes",
            json={"backend": "e2b", "image_id": shared_id},
            headers=_headers(self.key_b.secret),
        )
        self.assertEqual(sbx_e2b.status_code, 201, sbx_e2b.text)
        self.assertTrue(
            self.factory.created[-1]
            .config["template"]
            .startswith("e2b-tmpl-cpu-")
        )

        sbx_docker = self.client.post(
            "/v1/sandboxes",
            json={"backend": "docker", "image_id": shared_id},
            headers=_headers(self.key_b.secret),
        )
        self.assertEqual(sbx_docker.status_code, 201, sbx_docker.text)
        self.assertEqual(
            self.factory.created[-1].config["image"], "ghcr.io/a/shared:1"
        )

        # placement.gpu_count without gpu or approval resolves the GPU variant.
        sbx_tl_placement_gpu = self.client.post(
            "/v1/sandboxes",
            json={
                "backend": "tensorlake",
                "image_id": shared_id,
                "placement": {"gpu_count": 1},
            },
            headers=_headers(self.key_b.secret),
        )
        self.assertEqual(
            sbx_tl_placement_gpu.status_code, 201, sbx_tl_placement_gpu.text
        )
        self.assertTrue(
            self.factory.created[-1].config["image"].startswith("tl-tmpl-gpu-")
        )

    def test_stale_artifact_ignored_after_digest_resolves(self) -> None:
        from bespokelabs.sandbox.authority.models import Principal

        principal_a = Principal(
            organization_id=self.org_a["id"],
            api_key_id=self.key_a.id,
            scopes=frozenset({"images:read", "images:write"}),
        )
        image, _ = self.image_store.create_or_get_image(
            self.org_a["id"],
            backend="tensorlake",
            source_ref="ghcr.io/a/mutable:latest",
            digest=None,
            credential_id=None,
            shared=False,
            timestamp="2026-01-01T00:00:00+00:00",
        )
        # Artifact prepared before digest was resolved.
        self.image_store.create_or_get_artifact(
            image,
            backend="tensorlake",
            gpu_variant=False,
            options=None,
            initial_state="ready",
            artifact_id="tl-tmpl-stale",
            timestamp="2026-01-01T00:00:01+00:00",
        )
        # Import now resolves the digest.
        self.image_store.update_image_status(
            image.id,
            status="ready",
            provider_image_id="tl-img-mutable",
            digest="sha256:newdigest",
            updated_at="2026-01-01T00:00:02+00:00",
        )
        self.assertIsNone(
            self.image_store.find_ready_artifact(
                image.id, "tensorlake", gpu_variant=False
            )
        )
        # Preparing again against the resolved digest succeeds and resolves.
        art = self.image_service.prepare_image(
            principal_a, image.id, backend="tensorlake"
        )
        self.image_service.wait_for_pending()
        self.assertNotEqual(art.artifact_id, "tl-tmpl-stale")
        resolved = self.image_service.resolve_sandbox_image(
            principal_a, image.id, backend="tensorlake"
        )
        self.assertNotEqual(resolved["artifact_id"], "tl-tmpl-stale")

    def test_delete_racing_import_and_prepare_cleans_up_provider(self) -> None:
        started = threading.Event()
        release = threading.Event()
        deleted_images: list[str] = []
        deleted_artifacts: list[str] = []

        class _SlowAdapter:

            def import_image(
                self,
                source_ref: str,
                *,
                digest: str | None,
                env: Mapping[str, str],
                shared: bool = False,
            ):
                del source_ref, digest, env, shared
                from bespokelabs.sandbox.control_plane.images import (
                    ImportResult,
                )

                started.set()
                release.wait(timeout=5.0)
                return ImportResult(provider_image_id="orphan-img-1")

            def delete_image(self, provider_image_id: str) -> None:
                deleted_images.append(provider_image_id)

            def list_images(self):
                return []

            def prepare_image(
                self,
                image: ImageRecord,
                *,
                gpu_variant: bool = False,
                options: Mapping[str, Any] | None = None,
            ) -> PrepareResult:
                del image, gpu_variant, options
                started.set()
                release.wait(timeout=5.0)
                return PrepareResult(artifact_id="orphan-art-1")

            def delete_artifact(self, artifact_id: str) -> None:
                deleted_artifacts.append(artifact_id)

        adapter = _SlowAdapter()
        svc = ImageService(
            self.image_store,
            importers={"tensorlake": adapter},
            preparers={"tensorlake": adapter},
        )
        try:
            from bespokelabs.sandbox.authority.models import Principal

            principal_a = Principal(
                organization_id=self.org_a["id"],
                api_key_id=self.key_a.id,
                scopes=frozenset({"images:read", "images:write"}),
            )
            rec = svc.import_image(
                principal_a, source_ref="ghcr.io/a/race-imp:1"
            )
            self.assertTrue(started.wait(timeout=5.0))
            svc.delete_image(principal_a, rec.id)
            release.set()
            svc.wait_for_pending()
            self.assertEqual(deleted_images, ["orphan-img-1"])

            started.clear()
            release.clear()
            img2, _ = self.image_store.create_or_get_image(
                self.org_a["id"],
                backend="tensorlake",
                source_ref="ghcr.io/a/race-prep:1",
                digest="sha256:rp1",
                credential_id=None,
                shared=False,
                timestamp="2026-01-01T00:00:00+00:00",
            )
            self.image_store.update_image_status(
                img2.id,
                status="ready",
                provider_image_id="tl-race-2",
                updated_at="2026-01-01T00:00:01+00:00",
            )
            svc.prepare_image(principal_a, img2.id, backend="tensorlake")
            self.assertTrue(started.wait(timeout=5.0))
            svc.delete_image(principal_a, img2.id)
            release.set()
            svc.wait_for_pending()
            self.assertEqual(deleted_artifacts, ["orphan-art-1"])
        finally:
            svc.close()

    def test_create_app_shares_injected_image_service_and_rejects_conflict(
        self,
    ) -> None:
        cp_plain = ControlPlane(
            self.store,
            sandbox_factory=self.factory,
            allowed_backends={"docker"},
            supervision_interval_secs=0,
            resource_sampling_interval_secs=0,
        )
        try:
            assert create_app is not None
            create_app(cp_plain, image_service=self.image_service)
            self.assertIs(cp_plain.image_service, self.image_service)
            other_svc = ImageService(self.image_store)
            try:
                with self.assertRaises(ValueError):
                    create_app(cp_plain, image_service=other_svc)
            finally:
                other_svc.close()
        finally:
            cp_plain.close()


if __name__ == "__main__":
    unittest.main()
