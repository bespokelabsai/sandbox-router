"""Backend-neutral image import, credentials, inventory, reconcile, and prepare.

Credentials are isolated per organization: during import, only the requesting
organization's decrypted credential is placed in a clean environment mapping
passed to an isolated importer or subprocess. ``os.environ`` is never mutated
and raw secrets are never returned in API responses, logs, or exceptions.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import threading
from collections.abc import Callable, Iterable, Mapping, Sequence
from concurrent.futures import Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal, Protocol, runtime_checkable

from bespokelabs.sandbox.authority.errors import (
    AuthorizationError,
    ConflictError,
    NotFoundError,
    PolicyDeniedError,
)
from bespokelabs.sandbox.authority.models import Principal
from bespokelabs.sandbox.backends import BACKENDS
from bespokelabs.sandbox.control_plane.images_store import (
    DecryptedRegistryCredential,
    ImageArtifactRecord,
    ImageRecord,
    ImageStore,
    RegistryCredentialRecord,
)
from bespokelabs.sandbox.control_plane.security import sanitize_stream_text
from bespokelabs.sandbox.exceptions import (
    BackendNotInstalledError,
    FeatureNotSupportedError,
)
from bespokelabs.sandbox.protocols import get_backend_capabilities

logger = logging.getLogger(__name__)

_SAFE_BASE_ENV_KEYS = ("PATH", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT", "LANG")
_TEMPLATE_BACKENDS = frozenset({"e2b", "novita"})
_DEFAULT_IMPORT_BACKEND = "tensorlake"
_DEFAULT_LOG_MAX_BYTES = 256 * 1024


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _require_scope(principal: Principal, scope: str) -> None:
    if not principal.allows(scope):
        raise AuthorizationError(f"API key requires scope: {scope}")


def _scrub_secret(text: str, secret: str | None) -> str:
    cleaned = text
    if secret:
        cleaned = cleaned.replace(secret, "[REDACTED]")
    cleaned, _ = sanitize_stream_text(cleaned, max_bytes=_DEFAULT_LOG_MAX_BYTES)
    return cleaned


def extract_registry(source_ref: str) -> str:
    """Return the lower-case registry host for an OCI image reference.

    Follows Docker/OCI distribution parsing: when the first ``/``-separated
    segment contains ``.`` or ``:`` or equals ``localhost``, it is treated as
    the registry host; otherwise the default ``docker.io`` is returned.
    """
    ref = source_ref.strip()
    if not ref or any(ch.isspace() or ord(ch) < 32 for ch in ref):
        raise ValueError("source_ref must be a non-empty image reference")
    first, sep, _ = ref.partition("/")
    if sep and ("." in first or ":" in first or first.lower() == "localhost"):
        return first.lower()
    return "docker.io"


def normalize_registry(registry: str) -> str:
    """Normalize a registry hostname (strip scheme and trailing slashes)."""
    value = registry.strip().lower()
    for prefix in ("https://", "http://"):
        if value.startswith(prefix):
            value = value.removeprefix(prefix)
    value = value.strip("/")
    if not value or any(ch.isspace() for ch in value):
        raise ValueError("registry must be a valid non-empty host")
    return value


def registry_allowed(
    registry: str, allowed_registries: Iterable[str] | None
) -> bool:
    """Return whether *registry* is permitted by *allowed_registries*.

    ``None`` allows every registry. An empty iterable denies every registry.
    Entries may be exact hostnames or leading-wildcard suffixes such as
    ``*.gcr.io``.
    """
    if allowed_registries is None:
        return True
    target = normalize_registry(registry)
    for raw in allowed_registries:
        pattern = raw.strip().lower()
        if not pattern:
            continue
        if pattern.startswith("*."):
            suffix = pattern[1:]
            if target.endswith(suffix) and len(target) > len(suffix):
                return True
        elif target == pattern:
            return True
    return False


def build_isolated_import_env(
    credential: DecryptedRegistryCredential | None,
    *,
    base_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build a fresh environment dict containing only one org's credential.

    Never mutates ``os.environ`` and never copies arbitrary host variables or
    other organizations' credentials into the returned mapping.
    """
    source = os.environ if base_env is None else base_env
    env: dict[str, str] = {}
    for key in _SAFE_BASE_ENV_KEYS:
        value = source.get(key)
        if value is not None:
            env[key] = value
    if credential is not None:
        env["REGISTRY_CREDENTIAL_ID"] = credential.id
        env["REGISTRY_HOST"] = credential.registry
        env["REGISTRY_USERNAME"] = credential.username
        env["REGISTRY_PASSWORD"] = credential.secret
    return env


@dataclass(frozen=True)
class ImportResult:
    """Result returned by a provider ``ImageImporter``."""

    provider_image_id: str
    digest: str | None = None
    logs: str = ""


@dataclass(frozen=True)
class PrepareResult:
    """Result returned by a provider ``ImagePreparer``."""

    artifact_id: str
    target_field: Literal["image", "template"] = "image"
    logs: str = ""


@dataclass(frozen=True)
class ProviderImage:
    """Image reported by a provider's inventory during reconciliation."""

    provider_image_id: str
    source_ref: str | None = None
    digest: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@runtime_checkable
class ImageImporter(Protocol):
    """Provider adapter for importing, listing, and deleting images."""

    def import_image(
        self,
        source_ref: str,
        *,
        digest: str | None,
        env: Mapping[str, str],
        shared: bool = False,
    ) -> ImportResult:
        ...

    def delete_image(self, provider_image_id: str) -> None:
        ...

    def list_images(self) -> list[ProviderImage]:
        ...


@runtime_checkable
class ImagePreparer(Protocol):
    """Provider adapter for preparing a managed image for a backend."""

    def prepare_image(
        self,
        image: ImageRecord,
        *,
        gpu_variant: bool = False,
        options: Mapping[str, Any] | None = None,
    ) -> PrepareResult:
        ...

    def delete_artifact(self, artifact_id: str) -> None:
        ...


class SubprocessImageImporter:
    """Run an external CLI command in an isolated subprocess to import images.

    The subprocess receives only the clean ``env`` mapping (plus any
    caller-configured ``extra_env``) and never inherits unrelated secrets from
    the parent process. Expected stdout is a JSON object with
    ``provider_image_id`` and optional ``digest``; otherwise the trimmed stdout
    line is used as ``provider_image_id``.
    """

    def __init__(
        self,
        command: Sequence[str],
        *,
        extra_env: Mapping[str, str] | None = None,
        timeout_secs: float = 600.0,
    ) -> None:
        if not command:
            raise ValueError("command must not be empty")
        self._command = tuple(command)
        self._extra_env = dict(extra_env or {})
        self._timeout_secs = timeout_secs

    def _redact_output(self, text: str, env: Mapping[str, str]) -> str:
        cleaned = text
        for value in (
            *self._extra_env.values(),
            env.get("REGISTRY_PASSWORD", ""),
        ):
            if value:
                cleaned = cleaned.replace(value, "[REDACTED]")
        cleaned, _ = sanitize_stream_text(
            cleaned, max_bytes=_DEFAULT_LOG_MAX_BYTES
        )
        return cleaned

    def import_image(
        self,
        source_ref: str,
        *,
        digest: str | None,
        env: Mapping[str, str],
        shared: bool = False,
    ) -> ImportResult:
        cmd = [*self._command, source_ref]
        if digest:
            cmd.extend(["--digest", digest])
        proc_env = dict(self._extra_env)
        proc_env.update(env)
        proc_env["IMAGE_SOURCE_REF"] = source_ref
        if digest:
            proc_env["IMAGE_DIGEST"] = digest
        proc_env["IMAGE_SHARED"] = "1" if shared else "0"
        completed = subprocess.run(
            cmd,
            env=proc_env,
            capture_output=True,
            text=True,
            check=False,
            timeout=self._timeout_secs,
        )
        if completed.returncode != 0:
            raw_detail = (completed.stderr or completed.stdout or "").strip()
            detail = self._redact_output(raw_detail, env) if raw_detail else ""
            raise RuntimeError(
                f"Image import subprocess failed (exit {completed.returncode})"
                + (f": {detail}" if detail else "")
            )
        stdout = (completed.stdout or "").strip()
        provider_id = stdout
        resolved_digest = digest
        if stdout.startswith("{"):
            payload = json.loads(stdout)
            provider_id = str(payload["provider_image_id"])
            if payload.get("digest"):
                resolved_digest = str(payload["digest"])
        if not provider_id:
            raise RuntimeError(
                "Image import subprocess did not emit a provider_image_id"
            )
        return ImportResult(
            provider_image_id=provider_id,
            digest=resolved_digest,
            logs=self._redact_output(completed.stderr or "", env),
        )

    def delete_image(self, provider_image_id: str) -> None:
        del provider_image_id

    def list_images(self) -> list[ProviderImage]:
        return []


class TensorlakeImageAdapter:
    """Image importer and preparer for the Tensorlake backend.

    Supports either a lazy Tensorlake SDK client (matching
    ``bespokelabs.sandbox.backends.tensorlake`` conventions), an injected
    ``client``/``client_factory``, or an isolated ``import_command`` subprocess.
    """

    def __init__(
        self,
        *,
        client: Any | None = None,
        client_factory: Callable[[], Any] | None = None,
        import_command: Sequence[str] | None = None,
        api_key: str | None = None,
        import_timeout_secs: float = 600.0,
    ) -> None:
        self._client = client
        self._client_factory = client_factory
        self._api_key = api_key
        self._subprocess = (
            SubprocessImageImporter(
                import_command,
                extra_env={"TENSORLAKE_API_KEY": api_key} if api_key else None,
                timeout_secs=import_timeout_secs,
            )
            if import_command is not None
            else None
        )
        self._lock = threading.Lock()

    def _ensure_client(self) -> Any:
        if self._client is not None:
            return self._client
        with self._lock:
            if self._client is not None:
                return self._client
            if self._client_factory is not None:
                self._client = self._client_factory()
                return self._client
            try:
                from tensorlake.sandbox import SandboxClient as TClient
            except ImportError as exc:
                raise BackendNotInstalledError(
                    "Tensorlake SDK not installed. "
                    "Run: pip install bespokelabs-sandbox[tensorlake]",
                    backend="tensorlake",
                    op="import_image",
                ) from exc
            self._client = TClient()
            return self._client

    def import_image(
        self,
        source_ref: str,
        *,
        digest: str | None,
        env: Mapping[str, str],
        shared: bool = False,
    ) -> ImportResult:
        if self._subprocess is not None:
            return self._subprocess.import_image(
                source_ref, digest=digest, env=env, shared=shared
            )
        client = self._ensure_client()
        fn = getattr(client, "import_image", None)
        if not callable(fn):
            raise FeatureNotSupportedError(
                "Configured Tensorlake SDK client does not support import_image.",
                backend="tensorlake",
                op="import_image",
            )
        result = fn(source_ref, digest=digest, env=dict(env), shared=shared)
        if isinstance(result, ImportResult):
            return result
        if isinstance(result, Mapping):
            return ImportResult(
                provider_image_id=str(
                    result.get("provider_image_id") or result["image_id"]
                ),
                digest=result.get("digest") or digest,
                logs=str(result.get("logs", "")),
            )
        return ImportResult(
            provider_image_id=str(
                getattr(result, "provider_image_id", None)
                or getattr(result, "image_id", None)
                or result
            ),
            digest=getattr(result, "digest", None) or digest,
            logs=str(getattr(result, "logs", "")),
        )

    def delete_image(self, provider_image_id: str) -> None:
        if self._client is None and self._client_factory is None:
            if self._subprocess is not None:
                return
        client = self._ensure_client()
        fn = getattr(client, "delete_image", None)
        if callable(fn):
            fn(provider_image_id)

    def list_images(self) -> list[ProviderImage]:
        if self._client is None and self._client_factory is None:
            if self._subprocess is not None:
                return []
        client = self._ensure_client()
        fn = getattr(client, "list_images", None)
        if not callable(fn):
            raise FeatureNotSupportedError(
                "Configured Tensorlake SDK client does not support list_images.",
                backend="tensorlake",
                op="list_images",
            )
        items: list[ProviderImage] = []
        for raw in fn():
            if isinstance(raw, ProviderImage):
                items.append(raw)
            elif isinstance(raw, Mapping):
                items.append(
                    ProviderImage(
                        provider_image_id=str(
                            raw.get("provider_image_id") or raw["image_id"]
                        ),
                        source_ref=raw.get("source_ref"),
                        digest=raw.get("digest"),
                        metadata=dict(raw.get("metadata") or {}),
                    )
                )
            else:
                items.append(
                    ProviderImage(
                        provider_image_id=str(
                            getattr(raw, "provider_image_id", None)
                            or raw.image_id
                        ),
                        source_ref=getattr(raw, "source_ref", None),
                        digest=getattr(raw, "digest", None),
                    )
                )
        return items

    def prepare_image(
        self,
        image: ImageRecord,
        *,
        gpu_variant: bool = False,
        options: Mapping[str, Any] | None = None,
    ) -> PrepareResult:
        client = self._ensure_client()
        fn = getattr(client, "prepare_image", None) or getattr(
            client, "create_template", None
        )
        if not callable(fn):
            raise FeatureNotSupportedError(
                "Configured Tensorlake SDK client does not support prepare_image.",
                backend="tensorlake",
                op="prepare_image",
            )
        ref = image.provider_image_id or image.source_ref
        result = fn(
            ref,
            gpu_variant=gpu_variant,
            options=dict(options or {}),
        )
        if isinstance(result, PrepareResult):
            return result
        if isinstance(result, Mapping):
            return PrepareResult(
                artifact_id=str(
                    result.get("artifact_id") or result["template_id"]
                ),
                target_field=result.get("target_field", "image"),
                logs=str(result.get("logs", "")),
            )
        return PrepareResult(
            artifact_id=str(
                getattr(result, "artifact_id", None)
                or getattr(result, "template_id", None)
                or result
            ),
            logs=str(getattr(result, "logs", "")),
        )

    def delete_artifact(self, artifact_id: str) -> None:
        client = self._ensure_client()
        fn = getattr(client, "delete_artifact", None) or getattr(
            client, "delete_template", None
        )
        if callable(fn):
            fn(artifact_id)


def _backend_supports_direct_container(backend: str) -> bool:
    cls = BACKENDS.get(backend)
    if cls is None:
        return False
    caps = get_backend_capabilities(cls)
    return bool(caps.image_based)


def _backend_supports_import(backend: str) -> bool:
    cls = BACKENDS.get(backend)
    if cls is None:
        return False
    caps = get_backend_capabilities(cls)
    return bool(caps.image_import)


class ImageService:
    """Control-plane service for managed images, credentials, and prepare."""

    def __init__(
        self,
        store: ImageStore,
        *,
        importers: Mapping[str, ImageImporter] | None = None,
        preparers: Mapping[str, ImagePreparer] | None = None,
        direct_prepare_backends: Iterable[str] | None = None,
        default_backend: str = _DEFAULT_IMPORT_BACKEND,
        allowed_registries: Iterable[str] | None = None,
        org_allowed_registries: Mapping[str, Iterable[str]] | None = None,
        get_allowed_registries: (
            Callable[[str], Iterable[str] | None] | None
        ) = None,
        base_import_env: Mapping[str, str] | None = None,
        max_workers: int = 4,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        self.store = store
        self.store.initialize()
        self._importers: dict[str, ImageImporter] = {
            k.lower().strip(): v for k, v in (importers or {}).items()
        }
        self._preparers: dict[str, ImagePreparer] = {
            k.lower().strip(): v for k, v in (preparers or {}).items()
        }
        self._direct_prepare_backends: frozenset[str] = frozenset(
            b.lower().strip() for b in (direct_prepare_backends or ())
        )
        self._default_backend = default_backend.lower().strip()
        self._allowed_registries = (
            tuple(allowed_registries)
            if allowed_registries is not None
            else None
        )
        self._org_allowed_registries: dict[str, tuple[str, ...]] = {
            org: tuple(regs)
            for org, regs in (org_allowed_registries or {}).items()
        }
        self._get_allowed_registries = get_allowed_registries
        self._base_import_env = base_import_env
        self._now = now if now is not None else _utc_now
        self._executor = ThreadPoolExecutor(
            max_workers=max(1, int(max_workers)),
            thread_name_prefix="sandbox-images",
        )
        self._adapters_lock = threading.Lock()
        self._futures_lock = threading.Lock()
        self._pending_futures: set[Future[Any]] = set()
        self._closed = False

    def _track_future(self, future: Future[Any]) -> None:
        with self._futures_lock:
            self._pending_futures.add(future)

        def _done(done_future: Future[Any]) -> None:
            with self._futures_lock:
                self._pending_futures.discard(done_future)

        future.add_done_callback(_done)

    def wait_for_pending(self, timeout: float | None = 10.0) -> None:
        """Wait for all currently queued import/prepare tasks to finish."""
        with self._futures_lock:
            pending = set(self._pending_futures)
        if pending:
            wait(pending, timeout=timeout)

    def close(self) -> None:
        """Shut down the background worker pool after queued tasks complete."""
        if self._closed:
            return
        self._closed = True
        self._executor.shutdown(wait=True)

    def _effective_allowed_registries(
        self, organization_id: str
    ) -> Iterable[str] | None:
        if self._get_allowed_registries is not None:
            override = self._get_allowed_registries(organization_id)
            if override is not None:
                return override
        if organization_id in self._org_allowed_registries:
            return self._org_allowed_registries[organization_id]
        return self._allowed_registries

    def _is_direct_backend(self, backend: str) -> bool:
        with self._adapters_lock:
            if backend in self._preparers:
                return False
        return backend in self._direct_prepare_backends or (
            _backend_supports_direct_container(backend)
            and not bool(
                getattr(
                    get_backend_capabilities(BACKENDS[backend]),
                    "image_prepare",
                    False,
                )
            )
            if backend in BACKENDS
            else False
        )

    def _get_importer(self, backend: str, *, op: str) -> ImageImporter:
        with self._adapters_lock:
            importer = self._importers.get(backend)
            if importer is not None:
                return importer
            if backend == "tensorlake" and _backend_supports_import(backend):
                adapter = TensorlakeImageAdapter()
                self._importers[backend] = adapter
                return adapter
        raise FeatureNotSupportedError(
            f"Backend {backend!r} does not support image import.",
            backend=backend,
            op=op,
        )

    def create_credential(
        self,
        principal: Principal,
        *,
        name: str,
        registry: str,
        username: str,
        secret: str,
    ) -> RegistryCredentialRecord:
        _require_scope(principal, "images:write")
        clean_name = name.strip()
        if not clean_name:
            raise ValueError("credential name must not be empty")
        clean_registry = normalize_registry(registry)
        clean_username = username.strip()
        if not clean_username:
            raise ValueError("credential username must not be empty")
        if not secret:
            raise ValueError("credential secret must not be empty")
        return self.store.create_credential(
            principal.organization_id,
            name=clean_name,
            registry=clean_registry,
            username=clean_username,
            secret=secret,
            timestamp=self._now().isoformat(),
        )

    def list_credentials(
        self, principal: Principal
    ) -> list[RegistryCredentialRecord]:
        _require_scope(principal, "images:read")
        return self.store.list_credentials(principal.organization_id)

    def delete_credential(self, principal: Principal, cred_id: str) -> None:
        _require_scope(principal, "images:write")
        self.store.delete_credential(principal.organization_id, cred_id)

    def import_image(
        self,
        principal: Principal,
        *,
        source_ref: str,
        backend: str | None = None,
        digest: str | None = None,
        credential_id: str | None = None,
        shared: bool = False,
    ) -> ImageRecord:
        _require_scope(principal, "images:write")
        clean_ref = source_ref.strip()
        registry = extract_registry(clean_ref)
        clean_digest = digest.strip() if isinstance(digest, str) else None
        if clean_digest == "":
            clean_digest = None
        target_backend = (
            backend.lower().strip() if backend else self._default_backend
        )
        importer = self._get_importer(target_backend, op="import_image")
        allowed = self._effective_allowed_registries(principal.organization_id)
        if not registry_allowed(registry, allowed):
            raise PolicyDeniedError(
                f"Registry {registry!r} is not allowed for this organization.",
                policy="allowed_registries",
                current=registry,
            )
        if credential_id is not None:
            # Verify the credential belongs to the requesting organization.
            self.store.get_credential_secret(
                principal.organization_id, credential_id
            )
        record, created = self.store.create_or_get_image(
            principal.organization_id,
            backend=target_backend,
            source_ref=clean_ref,
            digest=clean_digest,
            credential_id=credential_id,
            shared=bool(shared),
            timestamp=self._now().isoformat(),
        )
        if created:
            future = self._executor.submit(
                self._run_import,
                record.id,
                principal.organization_id,
                importer,
                clean_ref,
                clean_digest,
                credential_id,
                bool(shared),
            )
            self._track_future(future)
        return record

    def _run_import(
        self,
        image_id: str,
        organization_id: str,
        importer: ImageImporter,
        source_ref: str,
        digest: str | None,
        credential_id: str | None,
        shared: bool,
    ) -> None:
        self.store.update_image_status(
            image_id, status="importing", updated_at=self._now().isoformat()
        )
        secret_value: str | None = None
        try:
            credential: DecryptedRegistryCredential | None = None
            if credential_id is not None:
                credential = self.store.get_credential_secret(
                    organization_id, credential_id
                )
                secret_value = credential.secret
            env = build_isolated_import_env(
                credential, base_env=self._base_import_env
            )
            result = importer.import_image(
                source_ref, digest=digest, env=env, shared=shared
            )
            updated = self.store.update_image_status(
                image_id,
                status="ready",
                provider_image_id=result.provider_image_id,
                digest=result.digest or digest,
                error=None,
                updated_at=self._now().isoformat(),
            )
            if updated is None and result.provider_image_id:
                logger.warning(
                    "Image %s was deleted while importing; cleaning up "
                    "provider image %s",
                    image_id,
                    result.provider_image_id,
                )
                try:
                    importer.delete_image(result.provider_image_id)
                except Exception as cleanup_exc:
                    logger.warning(
                        "Failed to clean up orphaned provider image %s: %s",
                        result.provider_image_id,
                        cleanup_exc,
                    )
        except Exception as exc:
            safe_error = _scrub_secret(
                str(exc) or type(exc).__name__, secret_value
            )
            logger.warning(
                "Image import failed for %s: %s", image_id, safe_error
            )
            self.store.update_image_status(
                image_id,
                status="failed",
                error=safe_error,
                updated_at=self._now().isoformat(),
            )

    def _get_accessible_image(
        self, principal: Principal, image_id: str
    ) -> ImageRecord:
        image = self.store.get_image(image_id)
        if image is None:
            raise NotFoundError(f"Image not found: {image_id}")
        if (
            image.organization_id != principal.organization_id
            and not image.shared
        ):
            raise AuthorizationError(
                "Image belongs to another organization and is not shared."
            )
        return image

    def list_images(
        self,
        principal: Principal,
        *,
        include_shared: bool = False,
        backend: str | None = None,
    ) -> list[ImageRecord]:
        _require_scope(principal, "images:read")
        clean_backend = backend.lower().strip() if backend else None
        return self.store.list_images(
            principal.organization_id,
            include_shared=include_shared,
            backend=clean_backend,
        )

    def get_image(self, principal: Principal, image_id: str) -> ImageRecord:
        _require_scope(principal, "images:read")
        image = self.store.get_image(image_id)
        if image is None or (
            image.organization_id != principal.organization_id
            and not image.shared
        ):
            raise NotFoundError(f"Image not found: {image_id}")
        return image

    def delete_image(self, principal: Principal, image_id: str) -> None:
        _require_scope(principal, "images:write")
        image = self.store.get_image(image_id)
        if image is None or image.organization_id != principal.organization_id:
            raise NotFoundError(f"Image not found: {image_id}")
        deleted_image, artifacts = self.store.delete_image(
            principal.organization_id, image_id
        )
        for artifact in artifacts:
            if not artifact.artifact_id:
                continue
            with self._adapters_lock:
                preparer = self._preparers.get(artifact.backend)
            if preparer is not None:
                try:
                    preparer.delete_artifact(artifact.artifact_id)
                except Exception as exc:
                    logger.warning(
                        "Failed to delete provider artifact %s on %s: %s",
                        artifact.artifact_id,
                        artifact.backend,
                        exc,
                    )
        if deleted_image.provider_image_id:
            with self._adapters_lock:
                importer = self._importers.get(deleted_image.backend)
            if importer is not None:
                try:
                    importer.delete_image(deleted_image.provider_image_id)
                except Exception as exc:
                    logger.warning(
                        "Failed to delete provider image %s on %s: %s",
                        deleted_image.provider_image_id,
                        deleted_image.backend,
                        exc,
                    )

    def reconcile(
        self, principal: Principal, *, backend: str | None = None
    ) -> dict[str, Any]:
        """Compare stored images against provider inventory.

        Marks stored records absent from provider inventory as ``missing`` and
        reports unknown provider images without ever deleting them.
        """
        _require_scope(principal, "images:write")
        target_backend = (
            backend.lower().strip() if backend else self._default_backend
        )
        importer = self._get_importer(target_backend, op="list_images")
        provider_images = importer.list_images()
        provider_ids = {item.provider_image_id for item in provider_images}
        known_all_orgs = self.store.list_all_provider_image_ids(target_backend)
        org_images = self.store.list_images(
            principal.organization_id,
            include_shared=False,
            backend=target_backend,
        )
        timestamp = self._now().isoformat()
        missing: list[str] = []
        checked = 0
        for image in org_images:
            if not image.provider_image_id:
                continue
            checked += 1
            if image.provider_image_id not in provider_ids:
                if image.status != "missing":
                    self.store.update_image_status(
                        image.id,
                        status="missing",
                        error="Provider image not found during reconciliation.",
                        updated_at=timestamp,
                    )
                missing.append(image.id)
        unknown = [
            {
                "provider_image_id": item.provider_image_id,
                "source_ref": item.source_ref,
                "digest": item.digest,
            }
            for item in provider_images
            if item.provider_image_id not in known_all_orgs
        ]
        return {
            "backend": target_backend,
            "checked": checked,
            "missing": missing,
            "unknown": unknown,
        }

    def prepare_image(
        self,
        principal: Principal,
        image_id: str,
        *,
        backend: str,
        gpu_variant: bool = False,
        options: Mapping[str, Any] | None = None,
    ) -> ImageArtifactRecord:
        _require_scope(principal, "images:write")
        image = self._get_accessible_image(principal, image_id)
        if image.status not in {"ready", "pending", "importing"}:
            raise ConflictError(
                f"Cannot prepare image {image_id!r} in status {image.status!r}."
            )
        target_backend = backend.lower().strip()
        if not target_backend:
            raise ValueError("backend must not be empty")
        if self._is_direct_backend(target_backend):
            artifact, _ = self.store.create_or_get_artifact(
                image,
                backend=target_backend,
                gpu_variant=bool(gpu_variant),
                options=options,
                initial_state="ready",
                artifact_id=image.source_ref,
                target_field="image",
                logs="Direct container backend; no prepare step required.",
                timestamp=self._now().isoformat(),
            )
            return artifact
        with self._adapters_lock:
            preparer = self._preparers.get(target_backend)
            if preparer is None and target_backend == "tensorlake":
                existing_importer = self._importers.get("tensorlake")
                if isinstance(existing_importer, ImagePreparer):
                    preparer = existing_importer
                    self._preparers["tensorlake"] = preparer
                else:
                    adapter = TensorlakeImageAdapter()
                    self._preparers["tensorlake"] = adapter
                    preparer = adapter
        if preparer is None:
            raise FeatureNotSupportedError(
                f"Backend {target_backend!r} does not support image prepare.",
                backend=target_backend,
                op="prepare_image",
            )
        default_field = (
            "template" if target_backend in _TEMPLATE_BACKENDS else "image"
        )
        artifact, created = self.store.create_or_get_artifact(
            image,
            backend=target_backend,
            gpu_variant=bool(gpu_variant),
            options=options,
            initial_state="pending",
            target_field=default_field,
            timestamp=self._now().isoformat(),
        )
        if created:
            future = self._executor.submit(
                self._run_prepare,
                artifact.id,
                image,
                preparer,
                bool(gpu_variant),
                dict(options or {}),
                default_field,
            )
            self._track_future(future)
        return artifact

    def _run_prepare(
        self,
        record_id: str,
        image: ImageRecord,
        preparer: ImagePreparer,
        gpu_variant: bool,
        options: dict[str, Any],
        default_field: str,
    ) -> None:
        self.store.update_artifact_state(
            record_id, state="running", updated_at=self._now().isoformat()
        )
        try:
            result = preparer.prepare_image(
                image, gpu_variant=gpu_variant, options=options
            )
            clean_logs, _ = sanitize_stream_text(
                result.logs, max_bytes=_DEFAULT_LOG_MAX_BYTES
            )
            updated = self.store.update_artifact_state(
                record_id,
                state="ready",
                artifact_id=result.artifact_id,
                target_field=result.target_field or default_field,
                logs=clean_logs,
                error=None,
                updated_at=self._now().isoformat(),
            )
            if updated is None and result.artifact_id:
                logger.warning(
                    "Artifact %s was deleted while preparing; cleaning up "
                    "provider artifact %s",
                    record_id,
                    result.artifact_id,
                )
                try:
                    preparer.delete_artifact(result.artifact_id)
                except Exception as cleanup_exc:
                    logger.warning(
                        "Failed to clean up orphaned provider artifact %s: %s",
                        result.artifact_id,
                        cleanup_exc,
                    )
        except Exception as exc:
            safe_error = _scrub_secret(str(exc) or type(exc).__name__, None)
            logger.warning(
                "Image prepare failed for artifact %s: %s",
                record_id,
                safe_error,
            )
            self.store.update_artifact_state(
                record_id,
                state="failed",
                error=safe_error,
                logs=safe_error,
                updated_at=self._now().isoformat(),
            )

    def list_artifacts(
        self, principal: Principal, image_id: str
    ) -> list[ImageArtifactRecord]:
        _require_scope(principal, "images:read")
        self._get_accessible_image(principal, image_id)
        return self.store.list_artifacts(image_id)

    def resolve_sandbox_image(
        self,
        principal: Principal,
        image_id: str,
        *,
        backend: str,
        gpu_variant: bool = False,
    ) -> dict[str, str]:
        """Resolve a managed ``image_id`` to a backend-specific artifact.

        Enforces tenant ownership (refusing another organization's non-shared
        image with ``AuthorizationError``). Returns ``{"artifact_id",
        "target_field", "image_id", "source_ref", "backend"}``.
        """
        image = self._get_accessible_image(principal, image_id)
        target_backend = backend.lower().strip()
        artifact = self.store.find_ready_artifact(
            image.id, target_backend, gpu_variant=bool(gpu_variant)
        )
        if artifact is not None and artifact.artifact_id:
            return {
                "artifact_id": artifact.artifact_id,
                "target_field": artifact.target_field,
                "image_id": image.id,
                "source_ref": image.source_ref,
                "backend": target_backend,
            }
        if self._is_direct_backend(target_backend):
            return {
                "artifact_id": image.source_ref,
                "target_field": "image",
                "image_id": image.id,
                "source_ref": image.source_ref,
                "backend": target_backend,
            }
        raise ConflictError(
            f"Image {image_id!r} has no ready prepared artifact for backend "
            f"{target_backend!r} (gpu_variant={bool(gpu_variant)})."
        )
