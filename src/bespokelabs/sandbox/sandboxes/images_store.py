"""Storage interfaces, encrypted credential envelopes, and SQLite image store.

Uses a dedicated ``images_schema_migrations`` table so image metadata,
prepared artifacts, and encrypted per-organization registry credentials can
live alongside the control-plane database without modifying its core schema.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import sqlite3
import uuid
from collections.abc import Callable, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterator, Protocol, runtime_checkable

from bespokelabs.sandbox.authority.errors import NotFoundError

IMAGES_SCHEMA_VERSION = 1

_MIGRATION_V1 = """
CREATE TABLE IF NOT EXISTS images_schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS registry_credentials (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    name TEXT NOT NULL,
    registry TEXT NOT NULL,
    username TEXT NOT NULL,
    secret_ciphertext TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS registry_credentials_org_idx
    ON registry_credentials(organization_id, created_at);

CREATE TABLE IF NOT EXISTS managed_images (
    id TEXT PRIMARY KEY,
    organization_id TEXT NOT NULL,
    backend TEXT NOT NULL,
    source_ref TEXT NOT NULL,
    digest TEXT,
    digest_key TEXT NOT NULL,
    credential_id TEXT,
    shared INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL CHECK(
        status IN ('pending', 'importing', 'ready', 'failed', 'missing')
    ),
    provider_image_id TEXT,
    error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(organization_id, source_ref, digest_key)
);
CREATE INDEX IF NOT EXISTS managed_images_org_idx
    ON managed_images(organization_id, created_at DESC);
CREATE INDEX IF NOT EXISTS managed_images_backend_provider_idx
    ON managed_images(backend, provider_image_id);

CREATE TABLE IF NOT EXISTS image_artifacts (
    id TEXT PRIMARY KEY,
    image_id TEXT NOT NULL REFERENCES managed_images(id) ON DELETE CASCADE,
    organization_id TEXT NOT NULL,
    image_digest TEXT NOT NULL,
    backend TEXT NOT NULL,
    gpu_variant INTEGER NOT NULL DEFAULT 0,
    canonical_options TEXT NOT NULL,
    state TEXT NOT NULL CHECK(
        state IN ('pending', 'running', 'ready', 'failed')
    ),
    artifact_id TEXT,
    target_field TEXT NOT NULL DEFAULT 'image',
    logs TEXT NOT NULL DEFAULT '',
    error TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(image_id, image_digest, backend, gpu_variant, canonical_options)
);
CREATE INDEX IF NOT EXISTS image_artifacts_image_idx
    ON image_artifacts(image_id, backend, gpu_variant);
"""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex}"


def derive_credential_key(root_key: str | bytes) -> bytes:
    """Derive a dedicated 32-byte key for encrypting registry credentials."""
    raw = root_key.encode("utf-8") if isinstance(root_key, str) else root_key
    if not raw:
        raise ValueError("root_key must not be empty")
    return hmac.new(raw, b"image-registry-credentials", hashlib.sha256).digest()


def canonicalize_options(options: Mapping[str, Any] | None) -> str:
    """Serialize prepare options deterministically for idempotency."""
    if not options:
        return "{}"
    return json.dumps(dict(options), sort_keys=True, separators=(",", ":"))


@dataclass(frozen=True)
class RegistryCredentialRecord:
    """Public metadata for a stored registry credential (never holds secrets)."""

    id: str
    organization_id: str
    name: str
    registry: str
    username: str
    created_at: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "organization_id": self.organization_id,
            "name": self.name,
            "registry": self.registry,
            "username": self.username,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True)
class DecryptedRegistryCredential:
    """Decrypted registry credential held transiently during image import."""

    id: str
    organization_id: str
    registry: str
    username: str
    secret: str = field(repr=False)

    def __repr__(self) -> str:
        return (
            f"DecryptedRegistryCredential(id={self.id!r}, "
            f"organization_id={self.organization_id!r}, "
            f"registry={self.registry!r}, username={self.username!r}, "
            "secret='[REDACTED]')"
        )

    def __str__(self) -> str:
        return self.__repr__()


@dataclass(frozen=True)
class ImageRecord:
    """Tenant-owned managed image record."""

    id: str
    organization_id: str
    backend: str
    source_ref: str
    digest: str | None
    credential_id: str | None
    shared: bool
    status: str
    provider_image_id: str | None
    error: str | None
    created_at: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "organization_id": self.organization_id,
            "backend": self.backend,
            "source_ref": self.source_ref,
            "digest": self.digest,
            "credential_id": self.credential_id,
            "shared": self.shared,
            "status": self.status,
            "provider_image_id": self.provider_image_id,
            "error": self.error,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True)
class ImageArtifactRecord:
    """Prepared per-backend artifact derived from a managed image."""

    id: str
    image_id: str
    organization_id: str
    image_digest: str
    backend: str
    gpu_variant: bool
    options: dict[str, Any]
    state: str
    artifact_id: str | None
    target_field: str
    logs: str
    error: str | None
    created_at: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "image_id": self.image_id,
            "organization_id": self.organization_id,
            "image_digest": self.image_digest,
            "backend": self.backend,
            "gpu_variant": self.gpu_variant,
            "options": dict(self.options),
            "state": self.state,
            "artifact_id": self.artifact_id,
            "target_field": self.target_field,
            "logs": self.logs,
            "error": self.error,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@runtime_checkable
class SecretCipher(Protocol):
    """Pluggable encryption envelope for registry credential secrets."""

    def encrypt(self, plaintext: str) -> str:
        ...

    def decrypt(self, ciphertext: str) -> str:
        ...


class FernetSecretCipher:
    """Encrypt secrets with Fernet (requires ``cryptography``)."""

    _PREFIX = "fernet:"

    def __init__(self, key: str | bytes) -> None:
        from cryptography.fernet import Fernet

        raw = key.encode("utf-8") if isinstance(key, str) else bytes(key)
        if not raw:
            raise ValueError("encryption key must not be empty")
        try:
            self._fernet = Fernet(raw)
        except ValueError:
            derived = base64.urlsafe_b64encode(hashlib.sha256(raw).digest())
            self._fernet = Fernet(derived)

    def encrypt(self, plaintext: str) -> str:
        token = self._fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")
        return f"{self._PREFIX}{token}"

    def decrypt(self, ciphertext: str) -> str:
        if not ciphertext.startswith(self._PREFIX):
            raise ValueError("unexpected ciphertext format")
        token = ciphertext.removeprefix(self._PREFIX).encode("ascii")
        return self._fernet.decrypt(token).decode("utf-8")


class HmacEnvelopeCipher:
    """Stdlib-only authenticated stream cipher (HMAC-SHA256 + SHA-256 CTR)."""

    _PREFIX = "hmacv1:"

    def __init__(self, key: str | bytes) -> None:
        raw = key.encode("utf-8") if isinstance(key, str) else bytes(key)
        if not raw:
            raise ValueError("encryption key must not be empty")
        self._enc_key = hmac.new(raw, b"enc", hashlib.sha256).digest()
        self._mac_key = hmac.new(raw, b"mac", hashlib.sha256).digest()

    @staticmethod
    def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
        out = bytearray()
        counter = 0
        while len(out) < length:
            block = hashlib.sha256(
                enc_key + nonce + counter.to_bytes(4, "big")
            ).digest()
            out.extend(block)
            counter += 1
        return bytes(out[:length])

    def encrypt(self, plaintext: str) -> str:
        data = plaintext.encode("utf-8")
        nonce = secrets.token_bytes(16)
        stream = self._keystream(self._enc_key, nonce, len(data))
        body = bytes(a ^ b for a, b in zip(data, stream, strict=True))
        mac = hmac.new(self._mac_key, nonce + body, hashlib.sha256).digest()
        encoded = base64.urlsafe_b64encode(nonce + mac + body).decode("ascii")
        return f"{self._PREFIX}{encoded}"

    def decrypt(self, ciphertext: str) -> str:
        if not ciphertext.startswith(self._PREFIX):
            raise ValueError("unexpected ciphertext format")
        blob = base64.urlsafe_b64decode(ciphertext.removeprefix(self._PREFIX))
        if len(blob) < 48:
            raise ValueError("truncated ciphertext")
        nonce, mac, body = blob[:16], blob[16:48], blob[48:]
        expected = hmac.new(
            self._mac_key, nonce + body, hashlib.sha256
        ).digest()
        if not hmac.compare_digest(mac, expected):
            raise ValueError("ciphertext authentication failed")
        stream = self._keystream(self._enc_key, nonce, len(body))
        data = bytes(a ^ b for a, b in zip(body, stream, strict=True))
        return data.decode("utf-8")


class PlaintextSecretCipher:
    """No-op cipher used only when no encryption key or cipher is supplied."""

    _PREFIX = "plain:"

    def encrypt(self, plaintext: str) -> str:
        encoded = base64.urlsafe_b64encode(plaintext.encode("utf-8")).decode(
            "ascii"
        )
        return f"{self._PREFIX}{encoded}"

    def decrypt(self, ciphertext: str) -> str:
        if not ciphertext.startswith(self._PREFIX):
            raise ValueError("unexpected ciphertext format")
        raw = base64.urlsafe_b64decode(ciphertext.removeprefix(self._PREFIX))
        return raw.decode("utf-8")


def build_default_cipher(encryption_key: str | bytes | None) -> SecretCipher:
    """Return a ``SecretCipher`` for *encryption_key* (Fernet when installed)."""
    if encryption_key is None:
        return PlaintextSecretCipher()
    try:
        return FernetSecretCipher(encryption_key)
    except ImportError:
        return HmacEnvelopeCipher(encryption_key)


@runtime_checkable
class ImageStore(Protocol):
    """Persistence contract for registry credentials, images, and artifacts."""

    def initialize(self) -> None:
        ...

    def create_credential(
        self,
        organization_id: str,
        *,
        name: str,
        registry: str,
        username: str,
        secret: str,
        timestamp: str,
    ) -> RegistryCredentialRecord:
        ...

    def list_credentials(
        self, organization_id: str
    ) -> list[RegistryCredentialRecord]:
        ...

    def get_credential_secret(
        self, organization_id: str, cred_id: str
    ) -> DecryptedRegistryCredential:
        ...

    def delete_credential(self, organization_id: str, cred_id: str) -> None:
        ...

    def create_or_get_image(
        self,
        organization_id: str,
        *,
        backend: str,
        source_ref: str,
        digest: str | None,
        credential_id: str | None,
        shared: bool,
        timestamp: str,
    ) -> tuple[ImageRecord, bool]:
        ...

    def get_image(self, image_id: str) -> ImageRecord | None:
        ...

    def list_images(
        self,
        organization_id: str,
        *,
        include_shared: bool = False,
        backend: str | None = None,
    ) -> list[ImageRecord]:
        ...

    def list_all_provider_image_ids(self, backend: str) -> set[str]:
        ...

    def update_image_status(
        self,
        image_id: str,
        *,
        status: str,
        provider_image_id: str | None = None,
        digest: str | None = None,
        error: str | None = None,
        updated_at: str,
    ) -> ImageRecord | None:
        ...

    def delete_image(
        self, organization_id: str, image_id: str
    ) -> tuple[ImageRecord, list[ImageArtifactRecord]]:
        ...

    def create_or_get_artifact(
        self,
        image: ImageRecord,
        *,
        backend: str,
        gpu_variant: bool,
        options: Mapping[str, Any] | None,
        initial_state: str = "pending",
        artifact_id: str | None = None,
        target_field: str = "image",
        logs: str = "",
        timestamp: str,
    ) -> tuple[ImageArtifactRecord, bool]:
        ...

    def get_artifact(self, record_id: str) -> ImageArtifactRecord | None:
        ...

    def list_artifacts(self, image_id: str) -> list[ImageArtifactRecord]:
        ...

    def find_ready_artifact(
        self, image_id: str, backend: str, *, gpu_variant: bool
    ) -> ImageArtifactRecord | None:
        ...

    def update_artifact_state(
        self,
        record_id: str,
        *,
        state: str,
        artifact_id: str | None = None,
        target_field: str | None = None,
        logs: str | None = None,
        error: str | None = None,
        updated_at: str,
    ) -> ImageArtifactRecord | None:
        ...


def _cred_from_row(row: sqlite3.Row) -> RegistryCredentialRecord:
    return RegistryCredentialRecord(
        id=row["id"],
        organization_id=row["organization_id"],
        name=row["name"],
        registry=row["registry"],
        username=row["username"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def _image_from_row(row: sqlite3.Row) -> ImageRecord:
    return ImageRecord(
        id=row["id"],
        organization_id=row["organization_id"],
        backend=row["backend"],
        source_ref=row["source_ref"],
        digest=row["digest"],
        credential_id=row["credential_id"],
        shared=bool(row["shared"]),
        status=row["status"],
        provider_image_id=row["provider_image_id"],
        error=row["error"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


def _artifact_from_row(row: sqlite3.Row) -> ImageArtifactRecord:
    return ImageArtifactRecord(
        id=row["id"],
        image_id=row["image_id"],
        organization_id=row["organization_id"],
        image_digest=row["image_digest"],
        backend=row["backend"],
        gpu_variant=bool(row["gpu_variant"]),
        options=json.loads(row["canonical_options"]),
        state=row["state"],
        artifact_id=row["artifact_id"],
        target_field=row["target_field"],
        logs=row["logs"],
        error=row["error"],
        created_at=row["created_at"],
        updated_at=row["updated_at"],
    )


class SQLiteImageStore:
    """SQLite-backed ``ImageStore`` sharing a caller-supplied connection factory."""

    def __init__(
        self,
        connect: Callable[[], sqlite3.Connection],
        *,
        cipher: SecretCipher | None = None,
        encryption_key: str | bytes | None = None,
    ) -> None:
        self._connect = connect
        self._cipher = (
            cipher
            if cipher is not None
            else build_default_cipher(encryption_key)
        )

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        conn = self._connect()
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            yield conn
        finally:
            conn.close()

    @contextmanager
    def _write_tx(self) -> Iterator[sqlite3.Connection]:
        with self._connection() as conn:
            conn.isolation_level = None
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise

    def initialize(self) -> None:
        with self._connection() as conn:
            conn.executescript(_MIGRATION_V1)
            existing = conn.execute(
                "SELECT version FROM images_schema_migrations WHERE version = ?",
                (IMAGES_SCHEMA_VERSION,),
            ).fetchone()
            if existing is None:
                conn.execute(
                    "INSERT INTO images_schema_migrations (version, applied_at) "
                    "VALUES (?, ?)",
                    (IMAGES_SCHEMA_VERSION, _utc_now()),
                )
            conn.commit()

    def create_credential(
        self,
        organization_id: str,
        *,
        name: str,
        registry: str,
        username: str,
        secret: str,
        timestamp: str,
    ) -> RegistryCredentialRecord:
        cred_id = _new_id("regcred")
        ciphertext = self._cipher.encrypt(secret)
        with self._write_tx() as conn:
            conn.execute(
                """
                INSERT INTO registry_credentials (
                    id, organization_id, name, registry, username,
                    secret_ciphertext, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cred_id,
                    organization_id,
                    name,
                    registry,
                    username,
                    ciphertext,
                    timestamp,
                    timestamp,
                ),
            )
            row = conn.execute(
                "SELECT * FROM registry_credentials WHERE id = ?", (cred_id,)
            ).fetchone()
        return _cred_from_row(row)

    def list_credentials(
        self, organization_id: str
    ) -> list[RegistryCredentialRecord]:
        with self._connection() as conn:
            rows = conn.execute(
                "SELECT * FROM registry_credentials "
                "WHERE organization_id = ? ORDER BY created_at ASC, id ASC",
                (organization_id,),
            ).fetchall()
        return [_cred_from_row(row) for row in rows]

    def get_credential_secret(
        self, organization_id: str, cred_id: str
    ) -> DecryptedRegistryCredential:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM registry_credentials "
                "WHERE id = ? AND organization_id = ?",
                (cred_id, organization_id),
            ).fetchone()
        if row is None:
            raise NotFoundError(f"Registry credential not found: {cred_id}")
        secret = self._cipher.decrypt(row["secret_ciphertext"])
        return DecryptedRegistryCredential(
            id=row["id"],
            organization_id=row["organization_id"],
            registry=row["registry"],
            username=row["username"],
            secret=secret,
        )

    def delete_credential(self, organization_id: str, cred_id: str) -> None:
        with self._write_tx() as conn:
            cursor = conn.execute(
                "DELETE FROM registry_credentials "
                "WHERE id = ? AND organization_id = ?",
                (cred_id, organization_id),
            )
        if cursor.rowcount == 0:
            raise NotFoundError(f"Registry credential not found: {cred_id}")

    def create_or_get_image(
        self,
        organization_id: str,
        *,
        backend: str,
        source_ref: str,
        digest: str | None,
        credential_id: str | None,
        shared: bool,
        timestamp: str,
    ) -> tuple[ImageRecord, bool]:
        digest_key = digest or ""
        with self._write_tx() as conn:
            existing = conn.execute(
                """
                SELECT * FROM managed_images
                WHERE organization_id = ? AND source_ref = ? AND digest_key = ?
                """,
                (organization_id, source_ref, digest_key),
            ).fetchone()
            if existing is not None:
                return _image_from_row(existing), False
            image_id = _new_id("img")
            conn.execute(
                """
                INSERT INTO managed_images (
                    id, organization_id, backend, source_ref, digest,
                    digest_key, credential_id, shared, status,
                    provider_image_id, error, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', NULL, NULL, ?, ?)
                """,
                (
                    image_id,
                    organization_id,
                    backend,
                    source_ref,
                    digest,
                    digest_key,
                    credential_id,
                    1 if shared else 0,
                    timestamp,
                    timestamp,
                ),
            )
            row = conn.execute(
                "SELECT * FROM managed_images WHERE id = ?", (image_id,)
            ).fetchone()
        return _image_from_row(row), True

    def get_image(self, image_id: str) -> ImageRecord | None:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM managed_images WHERE id = ?", (image_id,)
            ).fetchone()
        return _image_from_row(row) if row is not None else None

    def list_images(
        self,
        organization_id: str,
        *,
        include_shared: bool = False,
        backend: str | None = None,
    ) -> list[ImageRecord]:
        clauses = [
            "(organization_id = ? OR shared = 1)"
            if include_shared
            else "organization_id = ?"
        ]
        params: list[Any] = [organization_id]
        if backend is not None:
            clauses.append("backend = ?")
            params.append(backend)
        where = " AND ".join(clauses)
        with self._connection() as conn:
            rows = conn.execute(
                f"SELECT * FROM managed_images WHERE {where} "
                "ORDER BY created_at DESC, id DESC",
                params,
            ).fetchall()
        return [_image_from_row(row) for row in rows]

    def list_all_provider_image_ids(self, backend: str) -> set[str]:
        with self._connection() as conn:
            rows = conn.execute(
                "SELECT provider_image_id FROM managed_images "
                "WHERE backend = ? AND provider_image_id IS NOT NULL",
                (backend,),
            ).fetchall()
        return {str(row["provider_image_id"]) for row in rows}

    def update_image_status(
        self,
        image_id: str,
        *,
        status: str,
        provider_image_id: str | None = None,
        digest: str | None = None,
        error: str | None = None,
        updated_at: str,
    ) -> ImageRecord | None:
        with self._write_tx() as conn:
            row = conn.execute(
                "SELECT * FROM managed_images WHERE id = ?", (image_id,)
            ).fetchone()
            if row is None:
                return None
            new_provider_id = (
                provider_image_id
                if provider_image_id is not None
                else row["provider_image_id"]
            )
            new_digest = digest if digest is not None else row["digest"]
            conn.execute(
                """
                UPDATE managed_images
                SET status = ?, provider_image_id = ?, digest = ?,
                    error = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    status,
                    new_provider_id,
                    new_digest,
                    error,
                    updated_at,
                    image_id,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM managed_images WHERE id = ?", (image_id,)
            ).fetchone()
        return _image_from_row(updated) if updated is not None else None

    def delete_image(
        self, organization_id: str, image_id: str
    ) -> tuple[ImageRecord, list[ImageArtifactRecord]]:
        with self._write_tx() as conn:
            row = conn.execute(
                "SELECT * FROM managed_images "
                "WHERE id = ? AND organization_id = ?",
                (image_id, organization_id),
            ).fetchone()
            if row is None:
                raise NotFoundError(f"Image not found: {image_id}")
            artifact_rows = conn.execute(
                "SELECT * FROM image_artifacts WHERE image_id = ?", (image_id,)
            ).fetchall()
            conn.execute(
                "DELETE FROM image_artifacts WHERE image_id = ?", (image_id,)
            )
            conn.execute("DELETE FROM managed_images WHERE id = ?", (image_id,))
        return (
            _image_from_row(row),
            [_artifact_from_row(a) for a in artifact_rows],
        )

    def create_or_get_artifact(
        self,
        image: ImageRecord,
        *,
        backend: str,
        gpu_variant: bool,
        options: Mapping[str, Any] | None,
        initial_state: str = "pending",
        artifact_id: str | None = None,
        target_field: str = "image",
        logs: str = "",
        timestamp: str,
    ) -> tuple[ImageArtifactRecord, bool]:
        image_digest = image.digest or ""
        canonical = canonicalize_options(options)
        gpu_int = 1 if gpu_variant else 0
        with self._write_tx() as conn:
            existing = conn.execute(
                """
                SELECT * FROM image_artifacts
                WHERE image_id = ?
                  AND image_digest = ?
                  AND backend = ?
                  AND gpu_variant = ?
                  AND canonical_options = ?
                """,
                (image.id, image_digest, backend, gpu_int, canonical),
            ).fetchone()
            if existing is not None:
                return _artifact_from_row(existing), False
            record_id = _new_id("art")
            conn.execute(
                """
                INSERT INTO image_artifacts (
                    id, image_id, organization_id, image_digest, backend,
                    gpu_variant, canonical_options, state, artifact_id,
                    target_field, logs, error, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)
                """,
                (
                    record_id,
                    image.id,
                    image.organization_id,
                    image_digest,
                    backend,
                    gpu_int,
                    canonical,
                    initial_state,
                    artifact_id,
                    target_field,
                    logs,
                    timestamp,
                    timestamp,
                ),
            )
            row = conn.execute(
                "SELECT * FROM image_artifacts WHERE id = ?", (record_id,)
            ).fetchone()
        return _artifact_from_row(row), True

    def get_artifact(self, record_id: str) -> ImageArtifactRecord | None:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM image_artifacts WHERE id = ?", (record_id,)
            ).fetchone()
        return _artifact_from_row(row) if row is not None else None

    def list_artifacts(self, image_id: str) -> list[ImageArtifactRecord]:
        with self._connection() as conn:
            rows = conn.execute(
                "SELECT * FROM image_artifacts WHERE image_id = ? "
                "ORDER BY created_at ASC, id ASC",
                (image_id,),
            ).fetchall()
        return [_artifact_from_row(row) for row in rows]

    def find_ready_artifact(
        self, image_id: str, backend: str, *, gpu_variant: bool
    ) -> ImageArtifactRecord | None:
        with self._connection() as conn:
            row = conn.execute(
                """
                SELECT a.* FROM image_artifacts a
                JOIN managed_images m ON m.id = a.image_id
                WHERE a.image_id = ?
                  AND a.backend = ?
                  AND a.gpu_variant = ?
                  AND a.state = 'ready'
                  AND a.artifact_id IS NOT NULL
                  AND a.image_digest = COALESCE(m.digest, '')
                ORDER BY a.updated_at DESC, a.id DESC
                LIMIT 1
                """,
                (image_id, backend, 1 if gpu_variant else 0),
            ).fetchone()
        return _artifact_from_row(row) if row is not None else None

    def update_artifact_state(
        self,
        record_id: str,
        *,
        state: str,
        artifact_id: str | None = None,
        target_field: str | None = None,
        logs: str | None = None,
        error: str | None = None,
        updated_at: str,
    ) -> ImageArtifactRecord | None:
        with self._write_tx() as conn:
            row = conn.execute(
                "SELECT * FROM image_artifacts WHERE id = ?", (record_id,)
            ).fetchone()
            if row is None:
                return None
            conn.execute(
                """
                UPDATE image_artifacts
                SET state = ?, artifact_id = ?, target_field = ?,
                    logs = ?, error = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    state,
                    artifact_id
                    if artifact_id is not None
                    else row["artifact_id"],
                    target_field
                    if target_field is not None
                    else row["target_field"],
                    logs if logs is not None else row["logs"],
                    error,
                    updated_at,
                    record_id,
                ),
            )
            updated = conn.execute(
                "SELECT * FROM image_artifacts WHERE id = ?", (record_id,)
            ).fetchone()
        return _artifact_from_row(updated) if updated is not None else None
