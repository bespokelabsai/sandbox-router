"""Pluggable object storage for staged file sets and large file transfers.

All object keys are strictly isolated under ``orgs/{organization_id}/`` and
validated against path traversal before signing or storage access. Optional
cloud SDK dependencies (such as ``google-cloud-storage``) are imported lazily.
"""

from __future__ import annotations

import hashlib
import re
import threading
import time
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Protocol, runtime_checkable
from urllib.parse import unquote, urlsplit

_ORG_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}\Z")
_MAX_KEY_LENGTH = 1024
_MAX_PATH_LENGTH = 1024
_MAX_SIGNED_URL_TTL_SECS = 7 * 24 * 60 * 60  # 7 days (GCS V4 maximum).


class ObjectStoreError(RuntimeError):
    """Base error raised by object-store operations."""


class ObjectExistsError(ObjectStoreError):
    """Raised when a create-only upload targets an already-existing object."""


class SignedUrlExpiredError(ObjectStoreError):
    """Raised when a signed upload or download URL has expired."""


class SignedUrlMismatchError(ObjectStoreError):
    """Raised when an upload violates signed size or digest constraints."""


def _iso_utc(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()


def validate_org_id(organization_id: str) -> str:
    """Validate and return a safe organization identifier for key prefixes."""
    if not isinstance(organization_id, str) or not _ORG_ID_RE.fullmatch(
        organization_id
    ):
        raise ValueError("Invalid organization identifier for object key.")
    return organization_id


def validate_sha256_hex(value: str) -> str:
    """Validate a SHA-256 hex digest and return it normalized to lowercase."""
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        raise ValueError("sha256 must be a 64-character hexadecimal digest.")
    return value.lower()


def _check_segments(raw: str, *, label: str) -> list[str]:
    if not isinstance(raw, str) or not raw:
        raise ValueError(f"{label} must not be empty.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError(f"{label} contains control characters.")
    if "\\" in raw:
        raise ValueError(f"{label} must not contain backslashes.")
    if raw.startswith("/") or raw.endswith("/"):
        raise ValueError(
            f"{label} must be relative without leading/trailing '/'."
        )
    # Reject percent-encoded traversal sequences as well as literal ones.
    decoded = unquote(raw)
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in decoded):
        raise ValueError(f"{label} contains encoded control characters.")
    if "\\" in decoded:
        raise ValueError(f"{label} contains encoded backslashes.")
    segments = raw.split("/")
    for seg in segments:
        if not seg or seg in {".", ".."}:
            raise ValueError(
                f"{label} contains path traversal or empty segment."
            )
    for seg in decoded.split("/"):
        if not seg or seg in {".", ".."}:
            raise ValueError(f"{label} contains encoded path traversal.")
    return segments


def validate_relative_path(path: str) -> str:
    """Validate a relative file path inside a file set."""
    if not isinstance(path, str) or len(path) > _MAX_PATH_LENGTH:
        raise ValueError("File path is invalid or exceeds maximum length.")
    _check_segments(path, label="File path")
    return path


def validate_object_key(key: str) -> str:
    """Validate an org-scoped object key ``orgs/{org_id}/...``."""
    if not isinstance(key, str) or len(key) > _MAX_KEY_LENGTH:
        raise ValueError("Object key is invalid or exceeds maximum length.")
    segments = _check_segments(key, label="Object key")
    if len(segments) < 3 or segments[0] != "orgs":
        raise ValueError(
            "Object key must be scoped under 'orgs/{organization_id}/'."
        )
    validate_org_id(segments[1])
    return key


def validate_object_prefix(prefix: str) -> str:
    """Validate an org-scoped object listing prefix ``orgs/{org_id}/...``."""
    if not isinstance(prefix, str) or len(prefix) > _MAX_KEY_LENGTH:
        raise ValueError("Object prefix is invalid or exceeds maximum length.")
    stripped = prefix[:-1] if prefix.endswith("/") else prefix
    segments = _check_segments(stripped, label="Object prefix")
    if len(segments) < 2 or segments[0] != "orgs":
        raise ValueError(
            "Object prefix must be scoped under 'orgs/{organization_id}/'."
        )
    validate_org_id(segments[1])
    return prefix


def org_key(organization_id: str, *parts: str) -> str:
    """Build and validate an org-scoped object key ``orgs/{org_id}/...``."""
    org = validate_org_id(organization_id)
    if not parts:
        raise ValueError("At least one key component is required.")
    cleaned: list[str] = []
    for part in parts:
        if not isinstance(part, str) or not part:
            raise ValueError("Key components must be non-empty strings.")
        cleaned.append("/".join(_check_segments(part, label="Object key part")))
    key = "/".join(("orgs", org, *cleaned))
    return validate_object_key(key)


def org_prefix(organization_id: str, *parts: str) -> str:
    """Build and validate an org-scoped object prefix ending with ``/``."""
    org = validate_org_id(organization_id)
    cleaned: list[str] = []
    for part in parts:
        if not isinstance(part, str) or not part:
            raise ValueError("Prefix components must be non-empty strings.")
        cleaned.append(
            "/".join(_check_segments(part, label="Object prefix part"))
        )
    prefix = "/".join(("orgs", org, *cleaned)) + "/"
    return validate_object_prefix(prefix)


def _validate_ttl(expires_in_secs: int) -> int:
    if (
        isinstance(expires_in_secs, bool)
        or not isinstance(expires_in_secs, int)
        or not 1 <= expires_in_secs <= _MAX_SIGNED_URL_TTL_SECS
    ):
        raise ValueError(
            "expires_in_secs must be an integer between 1 and "
            f"{_MAX_SIGNED_URL_TTL_SECS}."
        )
    return expires_in_secs


@dataclass(frozen=True)
class SignedUpload:
    """Signed upload URL and required request headers for one object."""

    url: str
    headers: Mapping[str, str] = field(default_factory=dict)
    method: str = "PUT"
    expires_at: str = ""


@dataclass(frozen=True)
class ObjectStat:
    """Metadata returned by ``ObjectStore.stat`` and ``list_prefix``."""

    key: str
    size_bytes: int
    sha256: str | None = None
    etag: str | None = None
    content_type: str | None = None


@runtime_checkable
class ObjectStore(Protocol):
    """Pluggable object-storage contract with org-scoped signed URLs."""

    def sign_upload_url(
        self,
        key: str,
        *,
        content_length: int,
        sha256_hex: str,
        expires_in_secs: int,
        content_type: str = "application/octet-stream",
    ) -> SignedUpload:
        ...

    def sign_download_url(self, key: str, *, expires_in_secs: int) -> str:
        ...

    def stat(self, key: str) -> ObjectStat | None:
        ...

    def delete(self, key: str) -> bool:
        ...

    def list_prefix(self, prefix: str) -> list[ObjectStat]:
        ...

    def compute_sha256(self, key: str) -> str | None:
        ...


@dataclass
class _StoredObject:
    data: bytes
    sha256: str
    etag: str
    content_type: str


@dataclass
class _UploadGrant:
    key: str
    content_length: int
    sha256_hex: str
    content_type: str
    expires_at: float
    used: bool = False


@dataclass
class _DownloadGrant:
    key: str
    expires_at: float


class InMemoryObjectStore:
    """Thread-safe in-memory ``ObjectStore`` for local development and tests.

    When ``base_url`` is provided (for example ``http://127.0.0.1:8080``),
    signed URLs use that prefix so an external HTTP handler can delegate
    directly to :meth:`fulfill_upload` and :meth:`fulfill_download`.
    """

    def __init__(
        self,
        *,
        base_url: str = "memory://objects",
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._clock = clock
        self._lock = threading.RLock()
        self._objects: dict[str, _StoredObject] = {}
        self._uploads: dict[str, _UploadGrant] = {}
        self._downloads: dict[str, _DownloadGrant] = {}

    @property
    def endpoint_host(self) -> str | None:
        """Hostname targeted by signed URLs from this store, if any."""
        return urlsplit(self._base_url).hostname

    def _prune_expired_locked(self, now: float) -> None:
        expired_uploads = [
            tok for tok, g in self._uploads.items() if now > g.expires_at
        ]
        for tok in expired_uploads:
            self._uploads.pop(tok, None)
        expired_downloads = [
            tok for tok, g in self._downloads.items() if now > g.expires_at
        ]
        for tok in expired_downloads:
            self._downloads.pop(tok, None)

    def sign_upload_url(
        self,
        key: str,
        *,
        content_length: int,
        sha256_hex: str,
        expires_in_secs: int,
        content_type: str = "application/octet-stream",
    ) -> SignedUpload:
        validate_object_key(key)
        if (
            isinstance(content_length, bool)
            or not isinstance(content_length, int)
            or content_length < 0
        ):
            raise ValueError("content_length must be a non-negative integer.")
        digest = validate_sha256_hex(sha256_hex)
        ttl = _validate_ttl(expires_in_secs)
        if not isinstance(content_type, str) or not content_type.strip():
            raise ValueError("content_type must be a non-empty string.")
        now = self._clock()
        expires_at = now + ttl
        token = uuid.uuid4().hex
        with self._lock:
            self._prune_expired_locked(now)
            self._uploads[token] = _UploadGrant(
                key=key,
                content_length=content_length,
                sha256_hex=digest,
                content_type=content_type,
                expires_at=expires_at,
            )
        headers = {
            "Content-Type": content_type,
            "Content-Length": str(content_length),
            "If-None-Match": "*",
            "x-object-sha256": digest,
        }
        return SignedUpload(
            url=f"{self._base_url}/upload/{token}",
            headers=headers,
            method="PUT",
            expires_at=_iso_utc(expires_at),
        )

    def sign_download_url(self, key: str, *, expires_in_secs: int) -> str:
        validate_object_key(key)
        ttl = _validate_ttl(expires_in_secs)
        now = self._clock()
        expires_at = now + ttl
        token = uuid.uuid4().hex
        with self._lock:
            self._prune_expired_locked(now)
            self._downloads[token] = _DownloadGrant(
                key=key, expires_at=expires_at
            )
        return f"{self._base_url}/download/{token}"

    def _extract_token(self, url: str, kind: str) -> str:
        marker = f"/{kind}/"
        if marker not in url:
            raise ValueError(f"Invalid signed {kind} URL.")
        return url.rsplit(marker, 1)[1].split("?", 1)[0]

    def fulfill_upload(
        self,
        url: str,
        data: bytes,
        *,
        headers: Mapping[str, str] | None = None,
        now: float | None = None,
    ) -> ObjectStat:
        """Apply a signed upload URL, enforcing create-only and digest rules."""
        del headers  # Headers are advisory on the in-memory store.
        token = self._extract_token(url, "upload")
        ts = self._clock() if now is None else now
        with self._lock:
            grant = self._uploads.get(token)
            if grant is None:
                self._prune_expired_locked(ts)
                raise ObjectStoreError("Unknown signed upload URL.")
            if ts > grant.expires_at:
                self._uploads.pop(token, None)
                self._prune_expired_locked(ts)
                raise SignedUrlExpiredError("Signed upload URL has expired.")
            if grant.used or grant.key in self._objects:
                self._uploads.pop(token, None)
                raise ObjectExistsError(
                    "Object already exists (create-only upload)."
                )
            if len(data) != grant.content_length:
                raise SignedUrlMismatchError(
                    f"Upload size {len(data)} does not match signed "
                    f"content_length {grant.content_length}."
                )
            actual_sha = hashlib.sha256(data).hexdigest()
            if actual_sha != grant.sha256_hex:
                raise SignedUrlMismatchError(
                    "Upload SHA-256 does not match signed digest."
                )
            stored = _StoredObject(
                data=bytes(data),
                sha256=actual_sha,
                etag=f'"{actual_sha[:32]}"',
                content_type=grant.content_type,
            )
            self._objects[grant.key] = stored
            self._uploads.pop(token, None)
            self._prune_expired_locked(ts)
            return ObjectStat(
                key=grant.key,
                size_bytes=len(stored.data),
                sha256=stored.sha256,
                etag=stored.etag,
                content_type=stored.content_type,
            )

    def fulfill_download(self, url: str, *, now: float | None = None) -> bytes:
        """Read bytes for a signed download URL, enforcing expiration."""
        token = self._extract_token(url, "download")
        ts = self._clock() if now is None else now
        with self._lock:
            grant = self._downloads.get(token)
            if grant is None:
                self._prune_expired_locked(ts)
                raise ObjectStoreError("Unknown signed download URL.")
            if ts > grant.expires_at:
                self._downloads.pop(token, None)
                self._prune_expired_locked(ts)
                raise SignedUrlExpiredError("Signed download URL has expired.")
            stored = self._objects.get(grant.key)
            if stored is None:
                raise FileNotFoundError(grant.key)
            self._downloads.pop(token, None)
            self._prune_expired_locked(ts)
            return stored.data

    def put(
        self,
        key: str,
        data: bytes,
        *,
        content_type: str = "application/octet-stream",
    ) -> ObjectStat:
        """Directly store an object (for tests and local fixtures)."""
        validate_object_key(key)
        digest = hashlib.sha256(data).hexdigest()
        stored = _StoredObject(
            data=bytes(data),
            sha256=digest,
            etag=f'"{digest[:32]}"',
            content_type=content_type,
        )
        with self._lock:
            self._objects[key] = stored
        return ObjectStat(
            key=key,
            size_bytes=len(stored.data),
            sha256=stored.sha256,
            etag=stored.etag,
            content_type=stored.content_type,
        )

    def get(self, key: str) -> bytes | None:
        """Directly read an object (for tests and local fixtures)."""
        validate_object_key(key)
        with self._lock:
            stored = self._objects.get(key)
            return stored.data if stored is not None else None

    def stat(self, key: str) -> ObjectStat | None:
        validate_object_key(key)
        with self._lock:
            stored = self._objects.get(key)
            if stored is None:
                return None
            return ObjectStat(
                key=key,
                size_bytes=len(stored.data),
                sha256=stored.sha256,
                etag=stored.etag,
                content_type=stored.content_type,
            )

    def compute_sha256(self, key: str) -> str | None:
        """Compute and return the SHA-256 hex digest of stored bytes."""
        validate_object_key(key)
        with self._lock:
            stored = self._objects.get(key)
            if stored is None:
                return None
            return hashlib.sha256(stored.data).hexdigest()

    def delete(self, key: str) -> bool:
        validate_object_key(key)
        with self._lock:
            return self._objects.pop(key, None) is not None

    def list_prefix(self, prefix: str) -> list[ObjectStat]:
        validate_object_prefix(prefix)
        with self._lock:
            results = [
                ObjectStat(
                    key=k,
                    size_bytes=len(v.data),
                    sha256=v.sha256,
                    etag=v.etag,
                    content_type=v.content_type,
                )
                for k, v in sorted(self._objects.items())
                if k.startswith(prefix)
            ]
        return results


class GCSObjectStore:
    """Google Cloud Storage ``ObjectStore`` using V4 signed URLs.

    ``google-cloud-storage`` is imported lazily on first client access unless
    an explicit ``client`` or ``bucket`` instance is supplied.
    """

    def __init__(
        self,
        bucket_name: str,
        *,
        prefix: str = "",
        client: Any = None,
        bucket: Any = None,
        credentials: Any = None,
        service_account_email: str | None = None,
        access_token: str | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if not isinstance(bucket_name, str) or not bucket_name.strip():
            raise ValueError("bucket_name must be a non-empty string.")
        self.bucket_name = bucket_name.strip()
        if prefix:
            stripped = prefix.strip("/")
            _check_segments(stripped, label="GCS bucket prefix")
            self._prefix = stripped + "/"
        else:
            self._prefix = ""
        self._client = client
        self._bucket = bucket
        self._credentials = credentials
        self._service_account_email = service_account_email
        self._access_token = access_token
        self._clock = clock

    @property
    def endpoint_host(self) -> str:
        """Hostname targeted by GCS V4 signed URLs."""
        return "storage.googleapis.com"

    def _get_bucket(self) -> Any:
        if self._bucket is not None:
            return self._bucket
        if self._client is None:
            try:
                from google.cloud import (  # type: ignore[import-untyped]
                    storage,
                )
            except ImportError as exc:
                raise ImportError(
                    "google-cloud-storage is required for GCSObjectStore. "
                    "Install it with: pip install google-cloud-storage"
                ) from exc
            self._client = storage.Client(credentials=self._credentials)
        self._bucket = self._client.bucket(self.bucket_name)
        return self._bucket

    def _full_key(self, key: str) -> str:
        return f"{self._prefix}{key}"

    def _signing_kwargs(self) -> dict[str, Any]:
        kwargs: dict[str, Any] = {}
        if self._credentials is not None:
            kwargs["credentials"] = self._credentials
        if self._service_account_email is not None:
            kwargs["service_account_email"] = self._service_account_email
        if self._access_token is not None:
            kwargs["access_token"] = self._access_token
        return kwargs

    def sign_upload_url(
        self,
        key: str,
        *,
        content_length: int,
        sha256_hex: str,
        expires_in_secs: int,
        content_type: str = "application/octet-stream",
    ) -> SignedUpload:
        validate_object_key(key)
        if (
            isinstance(content_length, bool)
            or not isinstance(content_length, int)
            or content_length < 0
        ):
            raise ValueError("content_length must be a non-negative integer.")
        digest = validate_sha256_hex(sha256_hex)
        ttl = _validate_ttl(expires_in_secs)
        if not isinstance(content_type, str) or not content_type.strip():
            raise ValueError("content_type must be a non-empty string.")
        headers = {
            "Content-Type": content_type,
            "x-goog-content-length-range": f"{content_length},{content_length}",
            "x-goog-if-generation-match": "0",
            "x-goog-meta-sha256": digest,
        }
        blob = self._get_bucket().blob(self._full_key(key))
        url = blob.generate_signed_url(
            version="v4",
            expiration=timedelta(seconds=ttl),
            method="PUT",
            content_type=content_type,
            headers=headers,
            **self._signing_kwargs(),
        )
        return SignedUpload(
            url=str(url),
            headers=headers,
            method="PUT",
            expires_at=_iso_utc(self._clock() + ttl),
        )

    def sign_download_url(self, key: str, *, expires_in_secs: int) -> str:
        validate_object_key(key)
        ttl = _validate_ttl(expires_in_secs)
        blob = self._get_bucket().blob(self._full_key(key))
        url = blob.generate_signed_url(
            version="v4",
            expiration=timedelta(seconds=ttl),
            method="GET",
            **self._signing_kwargs(),
        )
        return str(url)

    def stat(self, key: str) -> ObjectStat | None:
        validate_object_key(key)
        blob = self._get_bucket().get_blob(self._full_key(key))
        if blob is None:
            return None
        # Do not trust custom user metadata (e.g. x-goog-meta-sha256) as proof
        # of the stored object's digest; callers verify via compute_sha256().
        return ObjectStat(
            key=key,
            size_bytes=int(getattr(blob, "size", 0) or 0),
            sha256=None,
            etag=getattr(blob, "etag", None),
            content_type=getattr(blob, "content_type", None),
        )

    def compute_sha256(self, key: str) -> str | None:
        """Stream stored blob bytes and return their SHA-256 hex digest."""
        validate_object_key(key)
        blob = self._get_bucket().get_blob(self._full_key(key))
        if blob is None:
            return None
        digest = hashlib.sha256()
        with blob.open("rb") as stream:
            while True:
                chunk = stream.read(1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
        return digest.hexdigest()

    def delete(self, key: str) -> bool:
        validate_object_key(key)
        blob = self._get_bucket().blob(self._full_key(key))
        try:
            blob.delete()
            return True
        except Exception as exc:
            code = getattr(exc, "code", None)
            if code == 404 or type(exc).__name__ == "NotFound":
                return False
            raise

    def list_prefix(self, prefix: str) -> list[ObjectStat]:
        validate_object_prefix(prefix)
        full_prefix = self._full_key(prefix)
        items: list[ObjectStat] = []
        for blob in self._get_bucket().list_blobs(prefix=full_prefix):
            name = str(getattr(blob, "name", ""))
            if self._prefix and name.startswith(self._prefix):
                rel_key = name[len(self._prefix) :]
            else:
                rel_key = name
            items.append(
                ObjectStat(
                    key=rel_key,
                    size_bytes=int(getattr(blob, "size", 0) or 0),
                    sha256=None,
                    etag=getattr(blob, "etag", None),
                    content_type=getattr(blob, "content_type", None),
                )
            )
        items.sort(key=lambda item: item.key)
        return items


def read_object_sha256(
    store: ObjectStore, key: str, stat: ObjectStat | None = None
) -> str | None:
    """Return the verified SHA-256 hex digest for *key*, or ``None``.

    ``ObjectStore`` requires ``compute_sha256``; if a non-conforming custom
    store omits it, return ``None`` rather than raising ``AttributeError`` so
    callers fail closed on missing digest verification.
    """
    if stat is not None and stat.sha256 is not None:
        return stat.sha256.lower()
    compute = getattr(store, "compute_sha256", None)
    if callable(compute):
        digest = compute(key)
        return digest.lower() if isinstance(digest, str) else None
    return None
