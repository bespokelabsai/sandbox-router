"""HA-safe periodic reaper for owned snapshots, templates, and storage objects.

Every guard fails closed:
- Only items with a stored ownership record (``sandbox_snapshots``) or complete
  provider-side labels matching ``ownership_labels`` are eligible for deletion.
  Unowned or unknown items are reported in ``StorageReapReport.unowned`` and
  are never deleted.
- Items referenced by any non-terminal sandbox, live image, or active
  organization retention rule / grace period are always kept.
- ``dry_run=True`` reports what would be deleted without calling any deleter or
  modifying store records.
- Every deletion is recorded in the organization's audit log.
- When a ``LeaseCoordinator`` is supplied, only the lease holder runs a pass,
  and the lease is renewed before each deletion.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Iterable, Mapping
from contextlib import AbstractContextManager, contextmanager, nullcontext
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from types import MappingProxyType
from typing import Literal

from bespokelabs.sandbox.common.coordination import Lease, LeaseCoordinator
from bespokelabs.sandbox.exceptions import ErrorOutcome, SandboxNotFoundError

from .interfaces import SandboxStore

StorageResourceKind = Literal["snapshot", "template", "object"]

_EMPTY_LABELS: Mapping[str, str] = MappingProxyType({})
_ERROR_TEXT_LIMIT = 200
DEFAULT_STORAGE_GRACE_PERIOD = timedelta(hours=1)
DEFAULT_STORAGE_MAX_DELETES = 100
DEFAULT_STORAGE_LEASE_NAME = "storage-reaper"
DEFAULT_STORAGE_LEASE_TTL_SECS = 60.0


@dataclass(frozen=True)
class StorageReapCandidate:
    """One snapshot, prepared template, or storage object evaluated for reaping."""

    resource_id: str
    backend: str
    kind: StorageResourceKind = "snapshot"
    organization_id: str | None = None
    created_at: datetime | None = None
    labels: Mapping[str, str] = field(default_factory=lambda: _EMPTY_LABELS)
    labels_complete: bool = True
    size_bytes: int | None = None
    has_ownership_record: bool = False

    __hash__ = None  # type: ignore[assignment]


@dataclass(frozen=True)
class StorageReapReport:
    """Summary of one storage-reaper pass."""

    dry_run: bool
    skipped_not_leader: bool = False
    lease_lost: bool = False
    deleted: tuple[str, ...] = ()
    would_delete: tuple[str, ...] = ()
    kept: tuple[dict[str, str], ...] = ()
    unowned: tuple[dict[str, str], ...] = ()
    failed: tuple[dict[str, str], ...] = ()

    __hash__ = None  # type: ignore[assignment]


def _parse_utc(value: str | datetime | None) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.utcoffset() is not None else None
    if not isinstance(value, str) or not value.strip():
        return None
    raw = f"{value[:-1]}+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if parsed.utcoffset() is None:
        return None
    return parsed.astimezone(timezone.utc)


def _is_already_gone(error: Exception) -> bool:
    return (
        isinstance(error, SandboxNotFoundError)
        and error.outcome is ErrorOutcome.FAILED
    )


def _short_error(error: Exception) -> str:
    msg = str(error)
    text = f"{type(error).__name__}: {msg}" if msg else type(error).__name__
    return text[:_ERROR_TEXT_LIMIT]


class StorageReaper:
    """Find and delete unreferenced, expired, provably owned storage objects."""

    def __init__(
        self,
        store: SandboxStore,
        *,
        deleters: (
            Mapping[str, Callable[[StorageReapCandidate], object]] | None
        ) = None,
        listers: (
            Mapping[str, Callable[[], Iterable[StorageReapCandidate]]] | None
        ) = None,
        referenced_ids: (
            Callable[[], Iterable[str | tuple[str, str]]] | None
        ) = None,
        lock_snapshot: (
            Callable[[str, str], AbstractContextManager[bool]] | None
        ) = None,
        ownership_labels: Mapping[str, str] | None = None,
        grace_period: timedelta = DEFAULT_STORAGE_GRACE_PERIOD,
        default_retention_days: int | None = None,
        max_deletes: int = DEFAULT_STORAGE_MAX_DELETES,
        lease_coordinator: LeaseCoordinator | None = None,
        lease_name: str = DEFAULT_STORAGE_LEASE_NAME,
        owner_id: str | None = None,
        lease_ttl_secs: float = DEFAULT_STORAGE_LEASE_TTL_SECS,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        if grace_period < timedelta(0):
            raise ValueError("grace_period must be non-negative")
        if max_deletes < 0:
            raise ValueError("max_deletes must be non-negative")
        if default_retention_days is not None and default_retention_days < 0:
            raise ValueError("default_retention_days must be non-negative")
        wanted = {
            str(k): str(v) for k, v in dict(ownership_labels or {}).items()
        }
        if any(not k or not v for k, v in wanted.items()):
            raise ValueError(
                "ownership_labels must not contain empty keys or values"
            )
        self._store = store
        self._deleters = dict(deleters or {})
        self._listers = dict(listers or {})
        self._referenced_ids = referenced_ids
        self._lock_snapshot = lock_snapshot
        self._ownership_labels = wanted
        self._grace_period = grace_period
        self._default_retention_days = default_retention_days
        self._max_deletes = max_deletes
        self._lease_coordinator = lease_coordinator
        self._lease_name = lease_name
        self._owner_id = owner_id or f"storage-reaper-{uuid.uuid4().hex[:12]}"
        self._lease_ttl_secs = lease_ttl_secs
        self._now = now or (lambda: datetime.now(timezone.utc))

    def _is_owned(self, candidate: StorageReapCandidate) -> bool:
        if candidate.has_ownership_record:
            return True
        if not self._ownership_labels:
            return False
        if candidate.labels_complete is not True:
            return False
        if not isinstance(candidate.labels, Mapping):
            return False
        return all(
            candidate.labels.get(k) == v
            for k, v in self._ownership_labels.items()
        )

    def _min_age_for(
        self,
        organization_id: str | None,
        cache: dict[str, int | None],
    ) -> tuple[timedelta, str]:
        retention_days = self._default_retention_days
        if organization_id is not None:
            if organization_id not in cache:
                policy = self._store.get_retention_policy(organization_id)
                cache[organization_id] = policy.snapshot_retention_days
            org_days = cache[organization_id]
            if org_days is not None:
                retention_days = org_days
        if retention_days is not None:
            retention_delta = timedelta(days=retention_days)
            if retention_delta > self._grace_period:
                return retention_delta, "within_retention"
        return self._grace_period, "within_grace_period"

    @contextmanager
    def _default_lock_snapshot(self, backend: str, snapshot_id: str):
        if self._lease_coordinator is None:
            with nullcontext(True) as ok:
                yield ok
            return
        lease_name = f"snapshot:{backend}:{snapshot_id}"
        holder = f"{self._owner_id}:{uuid.uuid4().hex[:8]}"
        snap_lease = self._lease_coordinator.try_acquire(
            lease_name, holder, ttl_secs=self._lease_ttl_secs
        )
        if snap_lease is None:
            yield False
            return
        try:
            yield True
        finally:
            try:
                self._lease_coordinator.release(
                    lease_name,
                    holder,
                    fencing_token=snap_lease.fencing_token,
                )
            except Exception:
                pass

    def _gather_candidates(self) -> list[StorageReapCandidate]:
        candidates: list[StorageReapCandidate] = []
        seen_recorded: set[tuple[str, str]] = set()
        for row in self._store.list_all_snapshots():
            backend = str(row["backend"])
            snap_id = str(row["snapshot_id"])
            seen_recorded.add((backend, snap_id))
            candidates.append(
                StorageReapCandidate(
                    resource_id=snap_id,
                    backend=backend,
                    kind="snapshot",
                    organization_id=row.get("organization_id"),
                    created_at=_parse_utc(row.get("created_at")),
                    has_ownership_record=True,
                )
            )
        for backend, lister in sorted(self._listers.items()):
            for item in lister():
                item_backend = item.backend or backend
                if (
                    item.kind == "snapshot"
                    and (item_backend, item.resource_id) in seen_recorded
                ):
                    continue
                candidates.append(
                    item
                    if item.backend
                    else replace(item, backend=item_backend)
                )
        return candidates

    def run_once(self, *, dry_run: bool = True) -> StorageReapReport:
        """Execute one fenced reaping pass."""
        lease: Lease | None = None
        if self._lease_coordinator is not None:
            lease = self._lease_coordinator.try_acquire(
                self._lease_name,
                self._owner_id,
                ttl_secs=self._lease_ttl_secs,
            )
            if lease is None:
                return StorageReapReport(
                    dry_run=dry_run, skipped_not_leader=True
                )
        try:
            return self._run_locked(dry_run=dry_run, lease=lease)
        finally:
            if lease is not None and self._lease_coordinator is not None:
                try:
                    self._lease_coordinator.release(
                        self._lease_name,
                        self._owner_id,
                        fencing_token=lease.fencing_token,
                    )
                except Exception:
                    pass

    def _collect_references(
        self,
    ) -> tuple[set[tuple[str, str]], set[str]]:
        pairs: set[tuple[str, str]] = set()
        bare: set[str] = set()
        for entry in self._store.referenced_snapshot_ids():
            if isinstance(entry, tuple) and len(entry) == 2:
                pairs.add((str(entry[0]), str(entry[1])))
            elif isinstance(entry, str) and entry:
                bare.add(entry)
        if self._referenced_ids is not None:
            for item in self._referenced_ids():
                if isinstance(item, tuple) and len(item) == 2:
                    pairs.add((str(item[0]), str(item[1])))
                elif isinstance(item, str) and item:
                    bare.add(item)
        return pairs, bare

    @staticmethod
    def _is_referenced(
        candidate: StorageReapCandidate,
        pairs: set[tuple[str, str]],
        bare: set[str],
    ) -> bool:
        return (
            candidate.backend,
            candidate.resource_id,
        ) in pairs or candidate.resource_id in bare

    def _run_locked(
        self, *, dry_run: bool, lease: Lease | None
    ) -> StorageReapReport:
        now = _parse_utc(self._now()) or datetime.now(timezone.utc)
        now_iso = now.isoformat()
        ref_pairs, ref_bare = self._collect_references()

        candidates = self._gather_candidates()
        retention_cache: dict[str, int | None] = {}
        kept: list[dict[str, str]] = []
        unowned: list[dict[str, str]] = []
        eligible: list[StorageReapCandidate] = []

        for candidate in candidates:
            entry = {
                "resource_id": candidate.resource_id,
                "backend": candidate.backend,
                "kind": candidate.kind,
            }
            if not isinstance(candidate.resource_id, str) or not (
                candidate.resource_id.strip()
            ):
                kept.append({**entry, "reason": "invalid_id"})
                continue
            if not self._is_owned(candidate):
                unowned.append({**entry, "reason": "unowned"})
                kept.append({**entry, "reason": "unowned"})
                continue
            if self._is_referenced(candidate, ref_pairs, ref_bare):
                kept.append({**entry, "reason": "referenced"})
                continue
            created = _parse_utc(candidate.created_at)
            if created is None:
                kept.append({**entry, "reason": "age_unknown"})
                continue
            min_age, age_reason = self._min_age_for(
                candidate.organization_id, retention_cache
            )
            if now - created < min_age:
                kept.append({**entry, "reason": age_reason})
                continue
            eligible.append(candidate)

        eligible.sort(
            key=lambda c: (
                (_parse_utc(c.created_at) or now).timestamp(),
                c.resource_id,
            )
        )
        chosen = eligible[: self._max_deletes]
        for skipped in eligible[self._max_deletes :]:
            kept.append(
                {
                    "resource_id": skipped.resource_id,
                    "backend": skipped.backend,
                    "kind": skipped.kind,
                    "reason": "delete_cap_reached",
                }
            )

        if dry_run:
            return StorageReapReport(
                dry_run=True,
                would_delete=tuple(c.resource_id for c in chosen),
                kept=tuple(kept),
                unowned=tuple(unowned),
            )

        deleted: list[str] = []
        failed: list[dict[str, str]] = []
        lease_lost = False
        current_lease = lease

        for candidate in chosen:
            if (
                current_lease is not None
                and self._lease_coordinator is not None
            ):
                renewed = self._lease_coordinator.renew(
                    self._lease_name,
                    self._owner_id,
                    fencing_token=current_lease.fencing_token,
                    ttl_secs=self._lease_ttl_secs,
                )
                if renewed is None:
                    lease_lost = True
                    break
                current_lease = renewed

            lock_fn = self._lock_snapshot or self._default_lock_snapshot
            with lock_fn(candidate.backend, candidate.resource_id) as acquired:
                if not acquired:
                    kept.append(
                        {
                            "resource_id": candidate.resource_id,
                            "backend": candidate.backend,
                            "kind": candidate.kind,
                            "reason": "snapshot_busy",
                        }
                    )
                    continue

                # Re-check references right before deletion while holding the
                # per-snapshot lock/lease to serialize with concurrent creates.
                live_pairs, live_bare = self._collect_references()
                if self._is_referenced(candidate, live_pairs, live_bare):
                    kept.append(
                        {
                            "resource_id": candidate.resource_id,
                            "backend": candidate.backend,
                            "kind": candidate.kind,
                            "reason": "referenced",
                        }
                    )
                    continue

                deleter = self._deleters.get(candidate.backend) or (
                    self._deleters.get("*")
                )
                if deleter is None:
                    failed.append(
                        {
                            "resource_id": candidate.resource_id,
                            "backend": candidate.backend,
                            "kind": candidate.kind,
                            "error": "no deleter configured",
                        }
                    )
                    continue
                try:
                    deleter(candidate)
                except Exception as exc:
                    if not _is_already_gone(exc):
                        failed.append(
                            {
                                "resource_id": candidate.resource_id,
                                "backend": candidate.backend,
                                "kind": candidate.kind,
                                "error": _short_error(exc),
                            }
                        )
                        continue
                if (
                    candidate.has_ownership_record
                    and candidate.kind == "snapshot"
                    and candidate.organization_id is not None
                ):
                    self._store.delete_snapshot(
                        candidate.organization_id,
                        candidate.resource_id,
                        backend=candidate.backend,
                    )
            deleted.append(candidate.resource_id)
            if candidate.organization_id is not None:
                self._store.record_audit(
                    candidate.organization_id,
                    action="storage.reap",
                    outcome="success",
                    created_at=now_iso,
                    resource_type=candidate.kind,
                    resource_id=candidate.resource_id,
                    details={
                        "backend": candidate.backend,
                        "kind": candidate.kind,
                        "reason": "unreferenced_expired",
                    },
                )

        return StorageReapReport(
            dry_run=False,
            lease_lost=lease_lost,
            deleted=tuple(deleted),
            kept=tuple(kept),
            unowned=tuple(unowned),
            failed=tuple(failed),
        )
