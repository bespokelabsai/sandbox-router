"""Staged file sets and sandbox import-transfer tracking over ``ObjectStore``.

Uses its own SQLite migration table (``filesets_schema_migrations``) so it can
share a database file with the control plane or hosted-jobs store without
bumping their schema versions.
"""

from __future__ import annotations

import base64
import hashlib
import json
import shlex
import sqlite3
import time
import uuid
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field

from bespokelabs.sandbox.authority.errors import (
    ConflictError,
    NotFoundError,
    PolicyDeniedError,
)
from bespokelabs.sandbox.authority.models import Principal

from .object_store import (
    ObjectStore,
    SignedUpload,
    org_key,
    org_prefix,
    read_object_sha256,
    validate_org_id,
    validate_relative_path,
    validate_sha256_hex,
)

try:
    from fastapi import FastAPI, Header, HTTPException, status
except ImportError:  # pragma: no cover - optional server extra
    FastAPI = Any  # type: ignore[misc, assignment]
    Header = None  # type: ignore[assignment]
    HTTPException = Exception  # type: ignore[misc, assignment]
    status = None  # type: ignore[assignment]

_SCHEMA_VERSION = 1
_SCHEMA_STATEMENTS = (
    """CREATE TABLE IF NOT EXISTS filesets_schema_migrations (
        version INTEGER PRIMARY KEY,
        applied_at TEXT NOT NULL
    )""",
    """CREATE TABLE IF NOT EXISTS file_sets (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('open', 'sealed')),
        content_digest TEXT,
        file_count INTEGER NOT NULL DEFAULT 0,
        total_bytes INTEGER NOT NULL DEFAULT 0,
        created_at REAL NOT NULL,
        updated_at REAL NOT NULL,
        expires_at REAL NOT NULL,
        sealed_at REAL
    )""",
    """CREATE TABLE IF NOT EXISTS file_set_files (
        file_set_id TEXT NOT NULL REFERENCES file_sets(id) ON DELETE CASCADE,
        path TEXT NOT NULL,
        object_key TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        sha256 TEXT NOT NULL,
        content_type TEXT NOT NULL,
        created_at REAL NOT NULL,
        PRIMARY KEY (file_set_id, path)
    )""",
    """CREATE TABLE IF NOT EXISTS sandbox_file_transfers (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        sandbox_id TEXT NOT NULL,
        object_key TEXT NOT NULL,
        target_path TEXT NOT NULL,
        size_bytes INTEGER NOT NULL,
        sha256 TEXT NOT NULL,
        is_archive INTEGER NOT NULL DEFAULT 0,
        content_type TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('pending', 'applied', 'expired')),
        created_at REAL NOT NULL,
        expires_at REAL NOT NULL
    )""",
    (
        "CREATE INDEX IF NOT EXISTS idx_file_sets_org_expires "
        "ON file_sets(organization_id, expires_at)"
    ),
    (
        "CREATE INDEX IF NOT EXISTS idx_file_sets_expires "
        "ON file_sets(expires_at)"
    ),
    (
        "CREATE INDEX IF NOT EXISTS idx_sandbox_transfers_org_sandbox "
        "ON sandbox_file_transfers(organization_id, sandbox_id)"
    ),
)

DEFAULT_FILE_SET_TTL_SECS = 24 * 60 * 60
MIN_FILE_SET_TTL_SECS = 60
MAX_FILE_SET_TTL_SECS = 30 * 24 * 60 * 60
DEFAULT_UPLOAD_URL_TTL_SECS = 900
DEFAULT_DOWNLOAD_URL_TTL_SECS = 900
DEFAULT_MAX_FILE_BYTES = 5 * 1024 * 1024 * 1024
DEFAULT_MAX_FILES_PER_SET = 1000
DEFAULT_MAX_FILES_PER_ORG = 10000
DEFAULT_MAX_FILE_SETS_PER_ORG = 1000
DEFAULT_MAX_TOTAL_BYTES_PER_ORG = 50 * 1024 * 1024 * 1024
FILE_SETS_ENV_VAR = "BESPOKE_FILE_SETS_JSON"


def _iso_utc(epoch: float | None) -> str | None:
    if epoch is None:
        return None
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()


@dataclass(frozen=True)
class FileSetLimits:
    """Per-organization and per-set quotas for staged file sets."""

    max_files_per_set: int = DEFAULT_MAX_FILES_PER_SET
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES
    max_files_per_org: int = DEFAULT_MAX_FILES_PER_ORG
    max_file_sets_per_org: int = DEFAULT_MAX_FILE_SETS_PER_ORG
    max_total_bytes_per_org: int = DEFAULT_MAX_TOTAL_BYTES_PER_ORG
    default_ttl_secs: int = DEFAULT_FILE_SET_TTL_SECS
    min_ttl_secs: int = MIN_FILE_SET_TTL_SECS
    max_ttl_secs: int = MAX_FILE_SET_TTL_SECS
    upload_url_ttl_secs: int = DEFAULT_UPLOAD_URL_TTL_SECS
    download_url_ttl_secs: int = DEFAULT_DOWNLOAD_URL_TTL_SECS


@dataclass(frozen=True)
class FileSetFileRecord:
    """One registered file entry inside a file set."""

    file_set_id: str
    path: str
    object_key: str
    size_bytes: int
    sha256: str
    content_type: str
    created_at: float

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "content_type": self.content_type,
            "created_at": _iso_utc(self.created_at),
        }


@dataclass(frozen=True)
class FileSetRecord:
    """Metadata and optional file entries for one staged file set."""

    id: str
    organization_id: str
    state: str
    content_digest: str | None
    file_count: int
    total_bytes: int
    created_at: float
    updated_at: float
    expires_at: float
    sealed_at: float | None = None
    files: tuple[FileSetFileRecord, ...] = field(default_factory=tuple)

    def to_public_dict(self, *, include_files: bool = True) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "id": self.id,
            "state": self.state,
            "content_digest": self.content_digest,
            "file_count": self.file_count,
            "total_bytes": self.total_bytes,
            "created_at": _iso_utc(self.created_at),
            "updated_at": _iso_utc(self.updated_at),
            "expires_at": _iso_utc(self.expires_at),
            "sealed_at": _iso_utc(self.sealed_at),
        }
        if include_files:
            payload["files"] = [item.to_public_dict() for item in self.files]
        return payload


@dataclass(frozen=True)
class RegisteredFileUpload:
    """Result of registering one file in an open file set."""

    file: FileSetFileRecord
    upload: SignedUpload


@dataclass(frozen=True)
class ImportTransferRecord:
    """Pending or completed signed-URL import into a sandbox."""

    id: str
    organization_id: str
    sandbox_id: str
    object_key: str
    target_path: str
    size_bytes: int
    sha256: str
    is_archive: bool
    content_type: str
    state: str
    created_at: float
    expires_at: float


class FileSetRepository:
    """SQLite persistence for file sets and sandbox import transfers."""

    def __init__(
        self, connection_factory: Callable[[], sqlite3.Connection]
    ) -> None:
        self._connect = connection_factory
        self._initialize()

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        conn = self._connect()
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _initialize(self) -> None:
        with self._tx() as conn:
            for stmt in _SCHEMA_STATEMENTS:
                conn.execute(stmt)
            row = conn.execute(
                "SELECT version FROM filesets_schema_migrations "
                "WHERE version = ?",
                (_SCHEMA_VERSION,),
            ).fetchone()
            if row is None:
                conn.execute(
                    "INSERT INTO filesets_schema_migrations "
                    "(version, applied_at) VALUES (?, ?)",
                    (
                        _SCHEMA_VERSION,
                        datetime.now(timezone.utc).isoformat(),
                    ),
                )

    @staticmethod
    def _row_to_file(row: sqlite3.Row) -> FileSetFileRecord:
        return FileSetFileRecord(
            file_set_id=row["file_set_id"],
            path=row["path"],
            object_key=row["object_key"],
            size_bytes=int(row["size_bytes"]),
            sha256=row["sha256"],
            content_type=row["content_type"],
            created_at=float(row["created_at"]),
        )

    @staticmethod
    def _row_to_fileset(
        row: sqlite3.Row, files: tuple[FileSetFileRecord, ...] = ()
    ) -> FileSetRecord:
        return FileSetRecord(
            id=row["id"],
            organization_id=row["organization_id"],
            state=row["state"],
            content_digest=row["content_digest"],
            file_count=int(row["file_count"]),
            total_bytes=int(row["total_bytes"]),
            created_at=float(row["created_at"]),
            updated_at=float(row["updated_at"]),
            expires_at=float(row["expires_at"]),
            sealed_at=(
                float(row["sealed_at"])
                if row["sealed_at"] is not None
                else None
            ),
            files=files,
        )

    @staticmethod
    def _row_to_transfer(row: sqlite3.Row) -> ImportTransferRecord:
        return ImportTransferRecord(
            id=row["id"],
            organization_id=row["organization_id"],
            sandbox_id=row["sandbox_id"],
            object_key=row["object_key"],
            target_path=row["target_path"],
            size_bytes=int(row["size_bytes"]),
            sha256=row["sha256"],
            is_archive=bool(row["is_archive"]),
            content_type=row["content_type"],
            state=row["state"],
            created_at=float(row["created_at"]),
            expires_at=float(row["expires_at"]),
        )

    def create(
        self,
        *,
        file_set_id: str,
        organization_id: str,
        now: float,
        expires_at: float,
        max_file_sets_per_org: int,
    ) -> FileSetRecord:
        with self._tx() as conn:
            count_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM file_sets "
                "WHERE organization_id = ? AND expires_at > ?",
                (organization_id, now),
            ).fetchone()
            current = int(count_row["cnt"])
            if current >= max_file_sets_per_org:
                raise PolicyDeniedError(
                    "Organization file-set count limit exceeded.",
                    policy="max_file_sets_per_org",
                    current=current,
                    limit=max_file_sets_per_org,
                )
            conn.execute(
                "INSERT INTO file_sets "
                "(id, organization_id, state, content_digest, file_count, "
                "total_bytes, created_at, updated_at, expires_at, sealed_at) "
                "VALUES (?, ?, 'open', NULL, 0, 0, ?, ?, ?, NULL)",
                (file_set_id, organization_id, now, now, expires_at),
            )
            return FileSetRecord(
                id=file_set_id,
                organization_id=organization_id,
                state="open",
                content_digest=None,
                file_count=0,
                total_bytes=0,
                created_at=now,
                updated_at=now,
                expires_at=expires_at,
            )

    def get(
        self,
        organization_id: str,
        file_set_id: str,
        *,
        include_files: bool = True,
    ) -> FileSetRecord:
        with self._tx() as conn:
            row = conn.execute(
                "SELECT * FROM file_sets "
                "WHERE id = ? AND organization_id = ?",
                (file_set_id, organization_id),
            ).fetchone()
            if row is None:
                raise NotFoundError("File set not found.")
            files: tuple[FileSetFileRecord, ...] = ()
            if include_files:
                file_rows = conn.execute(
                    "SELECT * FROM file_set_files "
                    "WHERE file_set_id = ? ORDER BY path ASC",
                    (file_set_id,),
                ).fetchall()
                files = tuple(self._row_to_file(r) for r in file_rows)
            return self._row_to_fileset(row, files)

    def add_file(
        self,
        organization_id: str,
        file_set_id: str,
        *,
        path: str,
        object_key: str,
        size_bytes: int,
        sha256: str,
        content_type: str,
        now: float,
        limits: FileSetLimits,
    ) -> FileSetFileRecord:
        with self._tx() as conn:
            row = conn.execute(
                "SELECT * FROM file_sets "
                "WHERE id = ? AND organization_id = ?",
                (file_set_id, organization_id),
            ).fetchone()
            if row is None:
                raise NotFoundError("File set not found.")
            if float(row["expires_at"]) <= now:
                raise ConflictError("File set has expired.")
            if row["state"] != "open":
                raise ConflictError("File set is sealed and immutable.")
            set_count = int(row["file_count"])
            if set_count >= limits.max_files_per_set:
                raise PolicyDeniedError(
                    "File set file-count limit exceeded.",
                    policy="max_files_per_set",
                    current=set_count,
                    limit=limits.max_files_per_set,
                )
            org_row = conn.execute(
                "SELECT COALESCE(SUM(file_count), 0) AS cnt, "
                "COALESCE(SUM(total_bytes), 0) AS total "
                "FROM file_sets WHERE organization_id = ? AND expires_at > ?",
                (organization_id, now),
            ).fetchone()
            org_files = int(org_row["cnt"])
            org_bytes = int(org_row["total"])
            if org_files >= limits.max_files_per_org:
                raise PolicyDeniedError(
                    "Organization file count limit exceeded.",
                    policy="max_files_per_org",
                    current=org_files,
                    limit=limits.max_files_per_org,
                )
            if org_bytes + size_bytes > limits.max_total_bytes_per_org:
                raise PolicyDeniedError(
                    "Organization file storage limit exceeded.",
                    policy="max_total_bytes_per_org",
                    current=org_bytes,
                    limit=limits.max_total_bytes_per_org,
                )
            try:
                conn.execute(
                    "INSERT INTO file_set_files "
                    "(file_set_id, path, object_key, size_bytes, sha256, "
                    "content_type, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        file_set_id,
                        path,
                        object_key,
                        size_bytes,
                        sha256,
                        content_type,
                        now,
                    ),
                )
            except sqlite3.IntegrityError as exc:
                raise ConflictError(
                    f"File path already registered in file set: {path}"
                ) from exc
            conn.execute(
                "UPDATE file_sets "
                "SET file_count = file_count + 1, "
                "total_bytes = total_bytes + ?, updated_at = ? "
                "WHERE id = ? AND organization_id = ?",
                (size_bytes, now, file_set_id, organization_id),
            )
            return FileSetFileRecord(
                file_set_id=file_set_id,
                path=path,
                object_key=object_key,
                size_bytes=size_bytes,
                sha256=sha256,
                content_type=content_type,
                created_at=now,
            )

    def mark_sealed(
        self,
        organization_id: str,
        file_set_id: str,
        *,
        content_digest: str,
        expected_file_count: int,
        now: float,
    ) -> FileSetRecord:
        with self._tx() as conn:
            row = conn.execute(
                "SELECT * FROM file_sets "
                "WHERE id = ? AND organization_id = ?",
                (file_set_id, organization_id),
            ).fetchone()
            if row is None:
                raise NotFoundError("File set not found.")
            if row["state"] == "sealed":
                file_rows = conn.execute(
                    "SELECT * FROM file_set_files "
                    "WHERE file_set_id = ? ORDER BY path ASC",
                    (file_set_id,),
                ).fetchall()
                return self._row_to_fileset(
                    row, tuple(self._row_to_file(r) for r in file_rows)
                )
            if float(row["expires_at"]) <= now:
                raise ConflictError("File set has expired.")
            if int(row["file_count"]) != expected_file_count:
                raise ConflictError(
                    "File set changed while sealing; retry seal."
                )
            conn.execute(
                "UPDATE file_sets "
                "SET state = 'sealed', content_digest = ?, "
                "sealed_at = ?, updated_at = ? "
                "WHERE id = ? AND organization_id = ? AND state = 'open'",
                (content_digest, now, now, file_set_id, organization_id),
            )
            updated = conn.execute(
                "SELECT * FROM file_sets "
                "WHERE id = ? AND organization_id = ?",
                (file_set_id, organization_id),
            ).fetchone()
            file_rows = conn.execute(
                "SELECT * FROM file_set_files "
                "WHERE file_set_id = ? ORDER BY path ASC",
                (file_set_id,),
            ).fetchall()
            return self._row_to_fileset(
                updated, tuple(self._row_to_file(r) for r in file_rows)
            )

    def delete(
        self, organization_id: str, file_set_id: str
    ) -> tuple[FileSetFileRecord, ...]:
        with self._tx() as conn:
            row = conn.execute(
                "SELECT id FROM file_sets "
                "WHERE id = ? AND organization_id = ?",
                (file_set_id, organization_id),
            ).fetchone()
            if row is None:
                raise NotFoundError("File set not found.")
            file_rows = conn.execute(
                "SELECT * FROM file_set_files "
                "WHERE file_set_id = ? ORDER BY path ASC",
                (file_set_id,),
            ).fetchall()
            files = tuple(self._row_to_file(r) for r in file_rows)
            conn.execute(
                "DELETE FROM file_sets WHERE id = ? AND organization_id = ?",
                (file_set_id, organization_id),
            )
            return files

    def list_expired(
        self, now: float
    ) -> list[tuple[str, tuple[FileSetFileRecord, ...]]]:
        with self._tx() as conn:
            rows = conn.execute(
                "SELECT id FROM file_sets WHERE expires_at <= ? "
                "ORDER BY expires_at ASC",
                (now,),
            ).fetchall()
            results: list[tuple[str, tuple[FileSetFileRecord, ...]]] = []
            for row in rows:
                fs_id = row["id"]
                file_rows = conn.execute(
                    "SELECT * FROM file_set_files WHERE file_set_id = ?",
                    (fs_id,),
                ).fetchall()
                results.append(
                    (fs_id, tuple(self._row_to_file(r) for r in file_rows))
                )
            return results

    def delete_by_ids(self, file_set_ids: list[str]) -> int:
        if not file_set_ids:
            return 0
        with self._tx() as conn:
            placeholders = ",".join("?" for _ in file_set_ids)
            cur = conn.execute(
                f"DELETE FROM file_sets WHERE id IN ({placeholders})",
                tuple(file_set_ids),
            )
            return int(cur.rowcount or 0)

    def create_transfer(
        self, record: ImportTransferRecord
    ) -> ImportTransferRecord:
        with self._tx() as conn:
            conn.execute(
                "INSERT INTO sandbox_file_transfers "
                "(id, organization_id, sandbox_id, object_key, target_path, "
                "size_bytes, sha256, is_archive, content_type, state, "
                "created_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    record.id,
                    record.organization_id,
                    record.sandbox_id,
                    record.object_key,
                    record.target_path,
                    record.size_bytes,
                    record.sha256,
                    1 if record.is_archive else 0,
                    record.content_type,
                    record.state,
                    record.created_at,
                    record.expires_at,
                ),
            )
        return record

    def get_transfer(
        self, organization_id: str, sandbox_id: str, transfer_id: str
    ) -> ImportTransferRecord:
        with self._tx() as conn:
            row = conn.execute(
                "SELECT * FROM sandbox_file_transfers "
                "WHERE id = ? AND organization_id = ? AND sandbox_id = ?",
                (transfer_id, organization_id, sandbox_id),
            ).fetchone()
            if row is None:
                raise NotFoundError("Import transfer not found.")
            return self._row_to_transfer(row)

    def update_transfer_state(
        self,
        organization_id: str,
        sandbox_id: str,
        transfer_id: str,
        state: str,
    ) -> None:
        with self._tx() as conn:
            conn.execute(
                "UPDATE sandbox_file_transfers SET state = ? "
                "WHERE id = ? AND organization_id = ? AND sandbox_id = ?",
                (state, transfer_id, organization_id, sandbox_id),
            )

    def sweep_expired_transfers(self, now: float) -> list[str]:
        with self._tx() as conn:
            rows = conn.execute(
                "SELECT id, object_key FROM sandbox_file_transfers "
                "WHERE expires_at <= ?",
                (now,),
            ).fetchall()
            keys = [row["object_key"] for row in rows]
            if rows:
                ids = [row["id"] for row in rows]
                placeholders = ",".join("?" for _ in ids)
                conn.execute(
                    f"DELETE FROM sandbox_file_transfers "
                    f"WHERE id IN ({placeholders})",
                    tuple(ids),
                )
            return keys


def check_no_path_conflicts(paths: Iterable[str]) -> None:
    """Reject duplicate or ancestor/descendant relative path pairs."""
    seen: set[str] = set()
    ancestors: set[str] = set()
    for path in paths:
        if path in seen:
            raise ValueError(f"Duplicate staged file path: {path}")
        if path in ancestors:
            raise ValueError(
                f"Conflicting ancestor/descendant staged path: {path}"
            )
        parts = path.split("/")
        for i in range(1, len(parts)):
            anc = "/".join(parts[:i])
            if anc in seen:
                raise ValueError(
                    f"Conflicting ancestor/descendant staged path: "
                    f"{anc} and {path}"
                )
            ancestors.add(anc)
        seen.add(path)


def compute_content_digest(files: tuple[FileSetFileRecord, ...]) -> str:
    """Compute a deterministic SHA-256 digest over sorted file descriptors."""
    ordered = sorted(files, key=lambda item: item.path)
    payload = json.dumps(
        [[item.path, item.size_bytes, item.sha256] for item in ordered],
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


class FileSetService:
    """Org-scoped file-set lifecycle, verification, and expiration service."""

    def __init__(
        self,
        repository: FileSetRepository,
        object_store: ObjectStore,
        *,
        limits: FileSetLimits | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.repository = repository
        self.object_store = object_store
        self.limits = limits or FileSetLimits()
        self._clock = clock

    def create(
        self, organization_id: str, *, ttl_secs: int | None = None
    ) -> FileSetRecord:
        org = validate_org_id(organization_id)
        ttl = self.limits.default_ttl_secs if ttl_secs is None else ttl_secs
        if (
            isinstance(ttl, bool)
            or not isinstance(ttl, int)
            or not self.limits.min_ttl_secs <= ttl <= self.limits.max_ttl_secs
        ):
            raise ValueError(
                f"ttl_secs must be between {self.limits.min_ttl_secs} and "
                f"{self.limits.max_ttl_secs}."
            )
        now = self._clock()
        return self.repository.create(
            file_set_id=f"fs_{uuid.uuid4().hex}",
            organization_id=org,
            now=now,
            expires_at=now + ttl,
            max_file_sets_per_org=self.limits.max_file_sets_per_org,
        )

    def register_file(
        self,
        organization_id: str,
        file_set_id: str,
        *,
        path: str,
        size_bytes: int,
        sha256: str,
        content_type: str = "application/octet-stream",
    ) -> RegisteredFileUpload:
        org = validate_org_id(organization_id)
        rel_path = validate_relative_path(path)
        if (
            isinstance(size_bytes, bool)
            or not isinstance(size_bytes, int)
            or size_bytes < 0
        ):
            raise ValueError("size_bytes must be a non-negative integer.")
        if size_bytes > self.limits.max_file_bytes:
            raise PolicyDeniedError(
                "File exceeds maximum allowed size.",
                policy="max_file_bytes",
                current=size_bytes,
                limit=self.limits.max_file_bytes,
            )
        digest = validate_sha256_hex(sha256)
        if not isinstance(content_type, str) or not content_type.strip():
            raise ValueError("content_type must be a non-empty string.")
        now = self._clock()
        object_key = org_key(org, "file-sets", file_set_id, "files", rel_path)
        record = self.repository.add_file(
            org,
            file_set_id,
            path=rel_path,
            object_key=object_key,
            size_bytes=size_bytes,
            sha256=digest,
            content_type=content_type,
            now=now,
            limits=self.limits,
        )
        signed = self.object_store.sign_upload_url(
            object_key,
            content_length=size_bytes,
            sha256_hex=digest,
            expires_in_secs=self.limits.upload_url_ttl_secs,
            content_type=content_type,
        )
        return RegisteredFileUpload(file=record, upload=signed)

    def _verify_objects(self, files: tuple[FileSetFileRecord, ...]) -> None:
        for entry in sorted(files, key=lambda item: item.path):
            meta = self.object_store.stat(entry.object_key)
            if meta is None:
                raise ConflictError(
                    f"Missing uploaded object for path: {entry.path}"
                )
            if meta.size_bytes != entry.size_bytes:
                raise ConflictError(
                    f"Object size mismatch for path: {entry.path}"
                )
            actual_sha = read_object_sha256(
                self.object_store, entry.object_key, meta
            )
            if actual_sha is None or actual_sha.lower() != entry.sha256:
                raise ConflictError(
                    f"Object SHA-256 mismatch for path: {entry.path}"
                )

    def seal(self, organization_id: str, file_set_id: str) -> FileSetRecord:
        org = validate_org_id(organization_id)
        now = self._clock()
        current = self.repository.get(org, file_set_id, include_files=True)
        if current.state == "sealed":
            return current
        if current.expires_at <= now:
            raise ConflictError("File set has expired.")
        try:
            check_no_path_conflicts(entry.path for entry in current.files)
        except ValueError as exc:
            raise ConflictError(str(exc)) from None
        self._verify_objects(current.files)
        digest = compute_content_digest(current.files)
        return self.repository.mark_sealed(
            org,
            file_set_id,
            content_digest=digest,
            expected_file_count=len(current.files),
            now=now,
        )

    def get(
        self,
        organization_id: str,
        file_set_id: str,
        *,
        include_files: bool = True,
    ) -> FileSetRecord:
        org = validate_org_id(organization_id)
        return self.repository.get(
            org, file_set_id, include_files=include_files
        )

    def delete(self, organization_id: str, file_set_id: str) -> None:
        org = validate_org_id(organization_id)
        files = self.repository.delete(org, file_set_id)
        for entry in files:
            self.object_store.delete(entry.object_key)

    def resolve_for_job(
        self, organization_id: str, file_set_ids: list[str]
    ) -> list[tuple[str, str]]:
        """Validate file sets for a job submission and return sorted digests."""
        org = validate_org_id(organization_id)
        if not file_set_ids:
            return []
        seen: set[str] = set()
        resolved: list[tuple[str, str]] = []
        now = self._clock()
        for fs_id in file_set_ids:
            if not isinstance(fs_id, str) or not fs_id:
                raise ValueError("file_set_ids must contain non-empty strings.")
            if fs_id in seen:
                raise ValueError(f"Duplicate file_set_id: {fs_id}")
            seen.add(fs_id)
            record = self.repository.get(org, fs_id, include_files=True)
            if record.state != "sealed" or not record.content_digest:
                raise ConflictError(f"File set {fs_id} is not sealed.")
            if record.expires_at <= now:
                raise ConflictError(f"File set {fs_id} has expired.")
            self._verify_objects(record.files)
            resolved.append((record.id, record.content_digest))
        resolved.sort(key=lambda pair: pair[0])
        return resolved

    def build_job_staging_manifest(
        self,
        organization_id: str,
        file_set_ids: list[str],
        *,
        expires_in_secs: int | None = None,
    ) -> list[dict[str, Any]]:
        """Build a signed-URL download manifest for validated job file sets."""
        org = validate_org_id(organization_id)
        if not file_set_ids:
            return []
        ttl = (
            self.limits.download_url_ttl_secs
            if expires_in_secs is None
            else expires_in_secs
        )
        now = self._clock()
        manifest: list[dict[str, Any]] = []
        all_paths: list[str] = []
        for fs_id in sorted(dict.fromkeys(file_set_ids)):
            record = self.repository.get(org, fs_id, include_files=True)
            if record.expires_at <= now + ttl:
                raise ValueError(
                    f"file_set_expiring_soon: file set {record.id} expires "
                    "before job staging window completes."
                )
            for entry in sorted(record.files, key=lambda item: item.path):
                all_paths.append(entry.path)
                url = self.object_store.sign_download_url(
                    entry.object_key, expires_in_secs=ttl
                )
                if self._clock() + ttl >= record.expires_at:
                    raise ValueError(
                        f"file_set_expiring_soon: file set {record.id} expires "
                        "before signed URL deadline completes."
                    )
                manifest.append(
                    {
                        "file_set_id": record.id,
                        "path": entry.path,
                        "size_bytes": entry.size_bytes,
                        "sha256": entry.sha256,
                        "download_url": url,
                    }
                )
        check_no_path_conflicts(all_paths)
        return manifest

    def list_job_output_files(
        self, organization_id: str, job_id: str
    ) -> list[dict[str, Any]]:
        """List managed output objects for a job with signed download URLs."""
        org = validate_org_id(organization_id)
        prefix = org_prefix(org, "jobs", job_id, "outputs")
        objects = self.object_store.list_prefix(prefix)
        results: list[dict[str, Any]] = []
        ttl = self.limits.download_url_ttl_secs
        for obj in objects:
            rel_path = obj.key[len(prefix) :]
            if not rel_path:
                continue
            url = self.object_store.sign_download_url(
                obj.key, expires_in_secs=ttl
            )
            results.append(
                {
                    "path": rel_path,
                    "size_bytes": obj.size_bytes,
                    "sha256": obj.sha256,
                    "download_url": url,
                    "expires_in_secs": ttl,
                }
            )
        return results

    def sweep_expired(self, now: float | None = None) -> int:
        """Delete expired file sets, expired import transfers, and objects."""
        ts = self._clock() if now is None else now
        expired = self.repository.list_expired(ts)
        ids: list[str] = []
        for fs_id, files in expired:
            for entry in files:
                self.object_store.delete(entry.object_key)
            ids.append(fs_id)
        removed = self.repository.delete_by_ids(ids)
        for key in self.repository.sweep_expired_transfers(ts):
            self.object_store.delete(key)
        return removed


def build_sqlite_fileset_service(
    db_store: object | None,
    object_store: ObjectStore,
    *,
    limits: FileSetLimits | None = None,
    clock: Callable[[], float] = time.time,
) -> FileSetService | None:
    """Build a SQLite-backed ``FileSetService`` when *db_store* opens SQLite connections."""
    if db_store is None:
        return None
    connect = getattr(db_store, "connect", None)
    if not callable(connect):
        return None
    return FileSetService(
        FileSetRepository(connect),
        object_store,
        limits=limits,
        clock=clock,
    )


def list_job_outputs_for_store(
    object_store: ObjectStore,
    organization_id: str,
    job_id: str,
    *,
    expires_in_secs: int = DEFAULT_DOWNLOAD_URL_TTL_SECS,
) -> list[dict[str, Any]]:
    """List managed job outputs directly from an ``ObjectStore``."""
    org = validate_org_id(organization_id)
    prefix = org_prefix(org, "jobs", job_id, "outputs")
    objects = object_store.list_prefix(prefix)
    results: list[dict[str, Any]] = []
    for obj in objects:
        rel_path = obj.key[len(prefix) :]
        if not rel_path:
            continue
        results.append(
            {
                "path": rel_path,
                "size_bytes": obj.size_bytes,
                "sha256": obj.sha256,
                "download_url": object_store.sign_download_url(
                    obj.key, expires_in_secs=expires_in_secs
                ),
                "expires_in_secs": expires_in_secs,
            }
        )
    return results


class FileSetCreateRequest(BaseModel):
    """HTTP payload for creating a staged file set."""

    model_config = ConfigDict(extra="forbid", strict=True)
    ttl_secs: int | None = Field(default=None, ge=1)


class FileSetRegisterFileRequest(BaseModel):
    """HTTP payload for registering one file in an open file set."""

    model_config = ConfigDict(extra="forbid", strict=True)
    path: str = Field(min_length=1, max_length=1024)
    size_bytes: int = Field(ge=0)
    sha256: str = Field(min_length=64, max_length=64)
    content_type: str = Field(
        default="application/octet-stream", min_length=1, max_length=255
    )


def install_fileset_routes(
    app: FastAPI,
    authenticate: Callable[[str | None, str], Principal],
    *,
    file_set_service: FileSetService | None = None,
) -> None:
    """Install the five ``/v1/file-sets`` routes once on *app*."""
    if status is None:
        raise ImportError(
            "fastapi is required to install file-set HTTP routes."
        )

    if getattr(app.state, "_fileset_routes_installed", False):
        if file_set_service is not None:
            app.state.file_sets = file_set_service
        return

    app.state.file_sets = file_set_service
    app.state._fileset_routes_installed = True

    def require_service() -> FileSetService:
        svc: FileSetService | None = getattr(app.state, "file_sets", None)
        if svc is None:
            raise HTTPException(
                status_code=422,
                detail="Object storage is not configured.",
            )
        return svc

    @app.post("/v1/file-sets", status_code=status.HTTP_201_CREATED)
    def create_file_set(
        body: FileSetCreateRequest | None = None,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any]:
        principal = authenticate(authorization, "files:write")
        svc = require_service()
        record = svc.create(
            principal.organization_id,
            ttl_secs=body.ttl_secs if body is not None else None,
        )
        return record.to_public_dict(include_files=False)

    @app.post(
        "/v1/file-sets/{file_set_id}/files",
        status_code=status.HTTP_201_CREATED,
    )
    def register_file_set_file(
        file_set_id: str,
        body: FileSetRegisterFileRequest,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any]:
        principal = authenticate(authorization, "files:write")
        svc = require_service()
        result = svc.register_file(
            principal.organization_id,
            file_set_id,
            path=body.path,
            size_bytes=body.size_bytes,
            sha256=body.sha256,
            content_type=body.content_type,
        )
        return {
            **result.file.to_public_dict(),
            "upload_url": result.upload.url,
            "upload_method": result.upload.method,
            "upload_headers": dict(result.upload.headers),
            "expires_at": result.upload.expires_at,
        }

    @app.post("/v1/file-sets/{file_set_id}/seal")
    def seal_file_set(
        file_set_id: str,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any]:
        principal = authenticate(authorization, "files:write")
        svc = require_service()
        record = svc.seal(principal.organization_id, file_set_id)
        return record.to_public_dict(include_files=True)

    @app.get("/v1/file-sets/{file_set_id}")
    def get_file_set(
        file_set_id: str,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any]:
        principal = authenticate(authorization, "files:read")
        svc = require_service()
        record = svc.get(
            principal.organization_id, file_set_id, include_files=True
        )
        return record.to_public_dict(include_files=True)

    @app.delete("/v1/file-sets/{file_set_id}")
    def delete_file_set(
        file_set_id: str,
        authorization: Annotated[str | None, Header()] = None,
    ) -> dict[str, Any]:
        principal = authenticate(authorization, "files:write")
        svc = require_service()
        svc.delete(principal.organization_id, file_set_id)
        return {"deleted": True, "id": file_set_id}


_POSIX_SHELLS = frozenset({"sh", "bash", "dash", "ash", "zsh"})


def _is_posix_shell_shebang(shebang_line: str) -> bool:
    """Return True when *shebang_line* invokes a POSIX-compatible shell."""
    tokens = shebang_line[2:].strip().split()
    if not tokens:
        return False
    interp = tokens[0]
    if interp == "env" or interp.endswith("/env"):
        for token in tokens[1:]:
            if not token.startswith("-"):
                interp = token
                break
        else:
            return False
    return interp.rsplit("/", 1)[-1] in _POSIX_SHELLS


def wrap_command_with_file_set_staging(
    command: str | list[str],
) -> str | list[str]:
    """Wrap *command* so staged file sets are downloaded and verified first.

    String commands remain strings: POSIX shell scripts (or commands without a
    shebang) get a leading staging invocation (placed after any shell ``#!``
    shebang), while non-shell shebang scripts (such as
    ``#!/usr/bin/env python3``) are wrapped in ``#!/bin/sh`` which stages files,
    unsets ``BESPOKE_FILE_SETS_JSON``, writes the original script to a temporary
    executable file, executes it with ``"$@"``, and removes it on exit. Argv
    lists remain argv lists executing the bootstrap before ``os.execvp``.
    """
    if isinstance(command, str):
        script_b64 = base64.b64encode(STAGE_ONLY_SCRIPT.encode("utf-8")).decode(
            "ascii"
        )
        runner = (
            f"import base64; "
            f"exec(base64.b64decode({script_b64!r}).decode('utf-8'))"
        )
        preamble = (
            f"python3 -c {shlex.quote(runner)} || exit $?\n"
            f"unset {FILE_SETS_ENV_VAR}\n"
        )
        if command.startswith("#!"):
            first, sep, rest = command.partition("\n")
            if _is_posix_shell_shebang(first):
                return (
                    f"{first}\n{preamble}{rest}"
                    if sep
                    else f"{first}\n{preamble}"
                )
            cmd_b64 = base64.b64encode(command.encode("utf-8")).decode("ascii")
            return (
                "#!/bin/sh\n"
                f"{preamble}"
                "_bsk_script=$(mktemp) || exit $?\n"
                "trap 'rm -f \"$_bsk_script\"' EXIT INT TERM\n"
                "python3 -c "
                '"import base64, sys; '
                "open(sys.argv[1], 'wb').write(base64.b64decode(sys.argv[2]))\" "
                f'"$_bsk_script" {shlex.quote(cmd_b64)} || exit $?\n'
                'chmod +x "$_bsk_script" || exit $?\n'
                '"$_bsk_script" "$@"\n'
            )
        return preamble + command
    encoded = base64.b64encode(
        json.dumps(command, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")
    return ["python3", "-c", STAGE_AND_EXEC_SCRIPT, encoded]


STAGE_ONLY_SCRIPT = """
import hashlib, json, os, urllib.request
raw = os.environ.pop("BESPOKE_FILE_SETS_JSON", "[]")
manifest = json.loads(raw)
root = os.path.realpath(os.getcwd())
for item in manifest:
    rel = item["path"]
    if (
        not isinstance(rel, str)
        or not rel
        or rel.startswith("/")
        or ".." in rel.split("/")
    ):
        raise SystemExit(f"Invalid staged file path: {rel!r}")
    dest = os.path.realpath(os.path.join(root, rel))
    if dest != root and not dest.startswith(root + os.sep):
        raise SystemExit(f"Staged file escapes workdir: {rel!r}")
    if os.path.isdir(dest):
        raise SystemExit(f"Staged file conflicts with directory: {rel!r}")
    parent = os.path.dirname(dest)
    if parent:
        os.makedirs(parent, exist_ok=True)
    expected_size = int(item["size_bytes"])
    expected_sha = str(item["sha256"]).lower()
    h = hashlib.sha256()
    total = 0
    req = urllib.request.Request(item["download_url"], method="GET")
    with urllib.request.urlopen(req, timeout=300) as resp, open(dest, "wb") as f:
        while True:
            chunk = resp.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > expected_size:
                raise SystemExit(f"Staged file size mismatch: {rel}")
            h.update(chunk)
            f.write(chunk)
    if total != expected_size:
        raise SystemExit(f"Staged file size mismatch: {rel}")
    if h.hexdigest() != expected_sha:
        raise SystemExit(f"Staged file SHA-256 mismatch: {rel}")
""".strip()


STAGE_AND_EXEC_SCRIPT = (
    STAGE_ONLY_SCRIPT
    + "\n"
    + """
import base64, sys
cmd = json.loads(base64.b64decode(sys.argv[1]).decode("utf-8"))
if isinstance(cmd, list):
    os.execvp(cmd[0], cmd)
else:
    os.execvp("sh", ["sh", "-c", str(cmd)])
""".strip()
)


EXPORT_PREPARE_SCRIPT = """
import base64, hashlib, json, os, sys, tarfile, tempfile
target = sys.argv[1]
cfg = json.loads(base64.b64decode(sys.argv[2]).decode("utf-8"))
want_archive = bool(cfg["archive"])
max_bytes = int(cfg["max_bytes"])
if not os.path.exists(target):
    print(json.dumps({"error": "not_found"}))
    sys.exit(0)
is_dir = os.path.isdir(target)
is_archive = want_archive or is_dir
cleanup = False
if is_archive:
    fd, tmp = tempfile.mkstemp(prefix=".bsk-export-", suffix=".tar.gz")
    os.close(fd)
    cleanup = True
    try:
        with tarfile.open(tmp, "w:gz") as tf:
            arcname = os.path.basename(target.rstrip("/")) or "archive"
            tf.add(target, arcname=arcname)
    except Exception as exc:
        if os.path.exists(tmp):
            os.unlink(tmp)
        print(json.dumps({"error": "archive_failed", "detail": str(exc)}))
        sys.exit(0)
    upload_path = tmp
else:
    upload_path = os.path.realpath(target)
size = os.path.getsize(upload_path)
if size > max_bytes:
    if cleanup and os.path.exists(upload_path):
        os.unlink(upload_path)
    print(json.dumps({"error": "too_large", "size_bytes": size}))
    sys.exit(0)
h = hashlib.sha256()
with open(upload_path, "rb") as f:
    for chunk in iter(lambda: f.read(1024 * 1024), b""):
        h.update(chunk)
print(json.dumps({
    "size_bytes": size,
    "sha256": h.hexdigest(),
    "is_archive": is_archive,
    "upload_path": upload_path,
    "cleanup": cleanup,
}))
""".strip()

EXPORT_UPLOAD_SCRIPT = """
import base64, hashlib, http.client, json, os, sys
from urllib.parse import urlsplit
cfg = json.loads(base64.b64decode(sys.argv[1]).decode("utf-8"))
upload_path = cfg["upload_path"]
url = cfg["url"]
headers = dict(cfg.get("headers") or {})
cleanup = bool(cfg.get("cleanup"))
expected_size = cfg.get("expected_size")
timeout = int(cfg.get("timeout_secs", 300))
conn = None
try:
    with open(upload_path, "rb") as f:
        size = os.fstat(f.fileno()).st_size
        if expected_size is not None and size != int(expected_size):
            print(json.dumps({"error": "size_changed", "size_bytes": size}))
            sys.exit(0)
        parsed = urlsplit(url)
        target = parsed.path or "/"
        if parsed.query:
            target = f"{target}?{parsed.query}"
        if parsed.scheme == "https":
            conn = http.client.HTTPSConnection(
                parsed.hostname, parsed.port or 443, timeout=timeout
            )
        else:
            conn = http.client.HTTPConnection(
                parsed.hostname, parsed.port or 80, timeout=timeout
            )
        conn.putrequest("PUT", target)
        has_cl = False
        for k, v in headers.items():
            if k.lower() == "content-length":
                has_cl = True
                conn.putheader(k, str(size))
            else:
                conn.putheader(k, str(v))
        if not has_cl:
            conn.putheader("Content-Length", str(size))
        conn.endheaders()
        h = hashlib.sha256()
        sent = 0
        while sent < size:
            chunk = f.read(min(1024 * 1024, size - sent))
            if not chunk:
                print(json.dumps({"error": "size_changed", "size_bytes": sent}))
                sys.exit(0)
            conn.send(chunk)
            h.update(chunk)
            sent += len(chunk)
        resp = conn.getresponse()
        resp.read()
        code = resp.status
    if code < 200 or code >= 300:
        print(json.dumps({"error": "upload_failed", "status": code}))
        sys.exit(0)
    print(json.dumps({
        "ok": True,
        "status": code,
        "size_bytes": sent,
        "sha256": h.hexdigest(),
    }))
except Exception as exc:
    print(json.dumps({"error": "upload_failed", "detail": str(exc)}))
finally:
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass
    if cleanup and os.path.exists(upload_path):
        try:
            os.unlink(upload_path)
        except OSError:
            pass
""".strip()

IMPORT_APPLY_SCRIPT = """
import base64, errno, hashlib, json, os, secrets, shutil, stat, sys, tarfile, tempfile, urllib.request
target = sys.argv[1]
cfg = json.loads(base64.b64decode(sys.argv[2]).decode("utf-8"))
url = cfg["url"]
expected_size = int(cfg["size_bytes"])
expected_sha = str(cfg["sha256"]).lower()
is_archive = bool(cfg.get("is_archive"))
timeout = int(cfg.get("timeout_secs", 300))
max_unpacked_bytes = int(cfg.get("max_unpacked_bytes", 5 * 1024 * 1024 * 1024))

def _fail(code):
    print(json.dumps({"error": code}))
    sys.exit(0)

def _open_dir_nofollow(base_fd, parts, create=True):
    cur_fd = os.dup(base_fd)
    try:
        for part in parts:
            if not part or part == ".":
                continue
            flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            try:
                nxt = os.open(part, flags, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, 0o755, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                nxt = os.open(part, flags, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt
        return cur_fd
    except BaseException:
        os.close(cur_fd)
        raise

def _write_file_atomic_nofollow(parent_fd, name, src_fp, mode, max_bytes=None):
    try:
        st = os.lstat(name, dir_fd=parent_fd)
    except FileNotFoundError:
        st = None
    if st is not None:
        if stat.S_ISDIR(st.st_mode):
            _fail("target_is_directory")
        if stat.S_ISLNK(st.st_mode):
            _fail("target_is_symlink")
        if not stat.S_ISREG(st.st_mode):
            _fail("unsafe_target")
    tmp_name = None
    tmp_fd = None
    for _ in range(16):
        candidate = f".sandbox-import-tmp-{os.getpid()}-{secrets.token_hex(8)}"
        try:
            tmp_fd = os.open(
                candidate,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                mode,
                dir_fd=parent_fd,
            )
            tmp_name = candidate
            break
        except FileExistsError:
            continue
    if tmp_fd is None or tmp_name is None:
        raise RuntimeError("Could not create temporary sibling file")
    written = 0
    try:
        with os.fdopen(tmp_fd, "wb") as dst:
            tmp_fd = None
            if src_fp is not None:
                if max_bytes is None:
                    shutil.copyfileobj(src_fp, dst, 1024 * 1024)
                else:
                    while True:
                        chunk = src_fp.read(1024 * 1024)
                        if not chunk:
                            break
                        written += len(chunk)
                        if written > max_bytes:
                            _fail("archive_too_large")
                        dst.write(chunk)
        try:
            os.replace(tmp_name, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        except IsADirectoryError:
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
            except OSError:
                pass
            _fail("target_is_directory")
        tmp_name = None
        return written
    except BaseException:
        if tmp_fd is not None:
            try:
                os.close(tmp_fd)
            except OSError:
                pass
        if tmp_name is not None:
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
            except OSError:
                pass
        raise

if "\\\\" in target or any(p == ".." for p in target.split("/") if p):
    _fail("target_is_symlink")
if target.endswith("/") and not is_archive:
    _fail("target_is_directory")

fd, tmp = tempfile.mkstemp(prefix=".bsk-import-")
os.close(fd)
base_fd = None
target_fd = None
parent_fd = None
try:
    h = hashlib.sha256()
    total = 0
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        with open(tmp, "wb") as out:
            while True:
                chunk = resp.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > expected_size:
                    _fail("size_mismatch")
                h.update(chunk)
                out.write(chunk)
    if total != expected_size:
        _fail("size_mismatch")
    if h.hexdigest() != expected_sha:
        _fail("sha256_mismatch")
    parts = [p for p in target.split("/") if p and p != "."]
    base_fd = os.open(
        "/" if target.startswith("/") else ".", os.O_RDONLY | os.O_DIRECTORY
    )
    if is_archive:
        with tarfile.open(tmp, "r:gz") as tf:
            members = tf.getmembers()
            # Pass 1: validate every member before touching the filesystem.
            validated = []
            seen_files = set()
            seen_dirs = set()
            seen_ancestors = set()
            total_unpacked = 0
            for member in members:
                if (
                    member.name.startswith("/")
                    or "\\\\" in member.name
                    or ".." in member.name.split("/")
                ):
                    _fail("unsafe_archive_path")
                if member.issym() or member.islnk():
                    _fail("unsafe_archive_link")
                m_parts = [p for p in member.name.split("/") if p and p != "."]
                if not m_parts:
                    continue
                if not (member.isdir() or member.isfile()):
                    _fail("unsafe_archive_path")
                rel_key = "/".join(m_parts)
                ancs = ["/".join(m_parts[:i]) for i in range(1, len(m_parts))]
                if any(anc in seen_files for anc in ancs):
                    _fail("unsafe_archive_path")
                if member.isdir():
                    if rel_key in seen_files:
                        _fail("unsafe_archive_path")
                    seen_dirs.add(rel_key)
                else:
                    if rel_key in seen_dirs or rel_key in seen_ancestors:
                        _fail("unsafe_archive_path")
                    if member.size < 0:
                        _fail("unsafe_archive_path")
                    total_unpacked += member.size
                    if total_unpacked > max_unpacked_bytes:
                        _fail("archive_too_large")
                    seen_files.add(rel_key)
                seen_ancestors.update(ancs)
                validated.append((member, m_parts))
            # Pass 2: open target dir and extract validated members.
            try:
                target_fd = _open_dir_nofollow(base_fd, parts, create=True)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    _fail("target_is_symlink")
                raise
            extracted_total = 0
            for member, m_parts in validated:
                if member.isdir():
                    try:
                        d_fd = _open_dir_nofollow(target_fd, m_parts, create=True)
                        os.close(d_fd)
                    except OSError as exc:
                        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                            _fail("target_is_symlink")
                        raise
                else:
                    m_parent_fd = None
                    try:
                        m_parent_fd = _open_dir_nofollow(
                            target_fd, m_parts[:-1], create=True
                        )
                        mode = (member.mode & 0o777) or 0o644
                        remaining = max_unpacked_bytes - extracted_total
                        extracted = tf.extractfile(member)
                        try:
                            extracted_total += _write_file_atomic_nofollow(
                                m_parent_fd,
                                m_parts[-1],
                                extracted,
                                mode,
                                max_bytes=remaining,
                            )
                        finally:
                            if extracted is not None:
                                extracted.close()
                    except OSError as exc:
                        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                            _fail("target_is_symlink")
                        raise
                    finally:
                        if m_parent_fd is not None:
                            os.close(m_parent_fd)
    else:
        if not parts:
            _fail("target_is_directory")
        try:
            parent_fd = _open_dir_nofollow(base_fd, parts[:-1], create=True)
            with open(tmp, "rb") as src:
                _write_file_atomic_nofollow(parent_fd, parts[-1], src, 0o644)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                _fail("target_is_symlink")
            raise
    print(json.dumps({"ok": True}))
except Exception as exc:
    print(json.dumps({"error": "import_failed", "detail": str(exc)}))
finally:
    for open_fd in (parent_fd, target_fd, base_fd):
        if open_fd is not None:
            try:
                os.close(open_fd)
            except OSError:
                pass
    if tmp and os.path.exists(tmp):
        try:
            os.unlink(tmp)
        except OSError:
            pass
""".strip()
