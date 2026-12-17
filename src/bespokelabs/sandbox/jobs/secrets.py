"""Pluggable short-lived secret store for detached hosted jobs.

Secret values are written only to the configured :class:`SecretStore` and
passed to job adapters by opaque reference. They are never serialized into the
hosted-job database, logs, error messages, ``repr()``, or API responses.
"""

from __future__ import annotations

import hashlib
import re
import threading
from collections.abc import Mapping
from typing import Any, Protocol, runtime_checkable

from bespokelabs.sandbox.types import BackendCapabilities

#: Maximum total UTF-8 byte length (keys + values) for one job's ephemeral secret.
MAX_EPHEMERAL_SECRET_BYTES = 16 * 1024
#: Maximum number of entries in one job's ephemeral secret mapping.
MAX_EPHEMERAL_SECRET_KEYS = 64
#: Default secret name prefix used for hosted-job ephemeral secrets.
DEFAULT_EPHEMERAL_SECRET_PREFIX = "hosted-job-secret-"
#: Reserved environment variable name used by adapters to expose the secret JSON.
EPHEMERAL_SECRET_ENV_VAR = "BESPOKE_EPHEMERAL_SECRET_JSON"

_ENV_VAR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9_-]")
_PREFIX_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
MAX_SECRET_NAME_LEN = 255
MAX_SECRET_PREFIX_LEN = 128


@runtime_checkable
class SecretStore(Protocol):
    """Minimal lifecycle contract for per-job ephemeral secrets."""

    def create_secret(
        self, name: str, value: str, *, reader_identity: str | None = None
    ) -> str:
        """Store *value* under *name*, returning an opaque secret reference."""
        ...

    def delete_secret(self, ref: str) -> None:
        """Delete the secret identified by *ref*. Must be idempotent."""
        ...

    def list_secrets(self, prefix: str) -> list[str]:
        """Return secret references whose secret name starts with *prefix*."""
        ...


class InMemorySecretStore:
    """Thread-safe in-memory :class:`SecretStore` for tests and local runs."""

    _SCHEME = "memory://"

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._secrets: dict[str, str] = {}
        self._readers: dict[str, str | None] = {}

    def create_secret(
        self, name: str, value: str, *, reader_identity: str | None = None
    ) -> str:
        if not isinstance(name, str) or not name:
            raise ValueError("Secret name must be a non-empty string")
        if not isinstance(value, str):
            raise ValueError("Secret value must be a string")
        ref = f"{self._SCHEME}{name}"
        with self._lock:
            self._secrets[ref] = value
            self._readers[ref] = reader_identity
        return ref

    def delete_secret(self, ref: str) -> None:
        with self._lock:
            self._secrets.pop(ref, None)
            self._readers.pop(ref, None)

    def list_secrets(self, prefix: str) -> list[str]:
        with self._lock:
            return sorted(
                ref
                for ref in self._secrets
                if ref.removeprefix(self._SCHEME).startswith(prefix)
            )

    def get_secret(self, ref: str) -> str | None:
        """Return the stored secret value for *ref* (intended for tests)."""
        with self._lock:
            return self._secrets.get(ref)

    def get_reader_identity(self, ref: str) -> str | None:
        """Return the reader identity recorded for *ref* (intended for tests)."""
        with self._lock:
            return self._readers.get(ref)

    def __repr__(self) -> str:
        with self._lock:
            count = len(self._secrets)
        return f"InMemorySecretStore(count={count})"


class GCPSecretManagerStore:
    """Google Cloud Secret Manager implementation of :class:`SecretStore`.

    Lazily imports ``google.cloud.secretmanager`` on first use so the core SDK
    stays free of optional cloud dependencies.
    """

    def __init__(self, project: str, *, client: Any | None = None) -> None:
        cleaned = project.strip() if isinstance(project, str) else ""
        if not cleaned or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", cleaned):
            raise ValueError("A valid GCP project identifier is required")
        self.project = cleaned
        self._client = client
        self._lock = threading.Lock()

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client
        with self._lock:
            if self._client is not None:
                return self._client
            try:
                from google.cloud import (  # type: ignore[import-untyped]
                    secretmanager,
                )
            except ImportError as exc:
                raise ImportError(
                    "google-cloud-secret-manager is required for "
                    "GCPSecretManagerStore"
                ) from exc
            self._client = secretmanager.SecretManagerServiceClient()
            return self._client

    def create_secret(
        self, name: str, value: str, *, reader_identity: str | None = None
    ) -> str:
        if not isinstance(name, str) or not name:
            raise ValueError("Secret name must be a non-empty string")
        if not isinstance(value, str):
            raise ValueError("Secret value must be a string")
        client = self._get_client()
        parent = f"projects/{self.project}"
        secret = client.create_secret(
            request={
                "parent": parent,
                "secret_id": name,
                "secret": {"replication": {"automatic": {}}},
            }
        )
        try:
            version = client.add_secret_version(
                request={
                    "parent": secret.name,
                    "payload": {"data": value.encode("utf-8")},
                }
            )
            if reader_identity:
                policy = client.get_iam_policy(
                    request={"resource": secret.name}
                )
                policy.bindings.add(
                    role="roles/secretmanager.secretAccessor",
                    members=[reader_identity],
                )
                client.set_iam_policy(
                    request={"resource": secret.name, "policy": policy}
                )
        except Exception:
            try:
                client.delete_secret(request={"name": secret.name})
            except Exception:
                pass
            raise
        return str(version.name)

    def delete_secret(self, ref: str) -> None:
        if not isinstance(ref, str) or not ref:
            return
        secret_name = ref.split("/versions/", 1)[0]
        client = self._get_client()
        try:
            client.delete_secret(request={"name": secret_name})
        except Exception as exc:
            if type(exc).__name__ == "NotFound":
                return
            raise

    def list_secrets(self, prefix: str) -> list[str]:
        client = self._get_client()
        parent = f"projects/{self.project}"
        refs: list[str] = []
        for secret in client.list_secrets(request={"parent": parent}):
            short_id = str(secret.name).rsplit("/", 1)[-1]
            if short_id.startswith(prefix):
                refs.append(str(secret.name))
        return sorted(refs)

    def __repr__(self) -> str:
        return f"GCPSecretManagerStore(project={self.project!r})"


def validate_ephemeral_secret(
    secret: object, *, max_bytes: int = MAX_EPHEMERAL_SECRET_BYTES
) -> dict[str, str]:
    """Validate an ephemeral secret mapping without echoing any secret values."""
    if not isinstance(secret, Mapping):
        raise ValueError("ephemeral_secret must be a mapping of name to value")
    if not secret:
        raise ValueError("ephemeral_secret must not be empty")
    if len(secret) > MAX_EPHEMERAL_SECRET_KEYS:
        raise ValueError(
            f"ephemeral_secret may contain at most "
            f"{MAX_EPHEMERAL_SECRET_KEYS} entries"
        )
    total_bytes = 0
    cleaned: dict[str, str] = {}
    for key, value in secret.items():
        if not isinstance(key, str) or not _ENV_VAR_RE.fullmatch(key):
            raise ValueError(
                "ephemeral_secret keys must be valid environment variable names"
            )
        if not isinstance(value, str):
            raise ValueError("ephemeral_secret values must be strings")
        total_bytes += len(key.encode("utf-8")) + len(value.encode("utf-8"))
        if total_bytes > max_bytes:
            raise ValueError(
                f"ephemeral_secret exceeds maximum size of {max_bytes} bytes"
            )
        cleaned[key] = value
    return cleaned


def normalize_secret_ref(ref: str) -> str:
    """Return the canonical secret resource ref (stripping any ``/versions/...``)."""
    return ref.split("/versions/", 1)[0]


def validate_secret_prefix(prefix: object) -> str:
    """Validate that a secret name prefix leaves room for unique job IDs."""
    if not isinstance(prefix, str) or not _PREFIX_RE.fullmatch(prefix):
        raise ValueError(
            f"secret_prefix must be 1 to {MAX_SECRET_PREFIX_LEN} ASCII "
            "alphanumeric, underscore, or hyphen characters"
        )
    return prefix


def secret_name_for_job(prefix: str, job_id: str) -> str:
    """Build a provider-safe, unique secret name for *job_id* under *prefix*."""
    validate_secret_prefix(prefix)
    safe_id = _SAFE_NAME_RE.sub("-", job_id).strip("-")
    if not safe_id:
        raise ValueError("job_id must contain alphanumeric characters")
    max_id_len = MAX_SECRET_NAME_LEN - len(prefix)
    if len(safe_id) > max_id_len:
        digest = hashlib.sha256(job_id.encode("utf-8")).hexdigest()[:16]
        keep = max_id_len - len(digest) - 1
        safe_id = f"{safe_id[:keep]}-{digest}"
    return f"{prefix}{safe_id}"


def adapter_supports_ephemeral_secret(adapter: object) -> bool:
    """Return True only when *adapter* explicitly declares secret support."""
    flag = getattr(adapter, "supports_ephemeral_job_secret", None)
    if flag is not None:
        return bool(flag)
    caps = getattr(adapter, "capabilities", None)
    if isinstance(caps, BackendCapabilities):
        return bool(caps.ephemeral_job_secret)
    return False
