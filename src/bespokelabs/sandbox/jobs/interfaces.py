"""Storage interfaces the hosted-job path depends on.

The service and HTTP routes are typed against these protocols so the SQLite
and PostgreSQL implementations are interchangeable. Nothing here imports a
database driver.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Protocol, runtime_checkable

from bespokelabs.sandbox.control_plane.models import IssuedAPIKey, Principal

from .models import (
    HostedJob,
    JobBinding,
    JobPlacement,
    ObservationConfidence,
)


@runtime_checkable
class JobRepository(Protocol):
    """Durable hosted-job rows with compare-and-swap transitions.

    Every mutating method takes the caller's snapshot and applies only if the
    stored row still matches its version, lease, UID, binding, and phase.
    """

    def digest(self, domain: str, value: object) -> str:
        ...

    def get(self, organization_id: str, job_id: str) -> HostedJob:
        ...

    def find(self, organization_id: str, key: str) -> HostedJob:
        """Return the job this organization reserved under ``key``.

        Raises ``NotFoundError`` when the organization has none, including
        when another organization used the same key.
        """
        ...

    def reserve(
        self,
        organization_id: str,
        key: str,
        fingerprint: str,
        binding: JobBinding,
        resource_name: str,
        marker: str,
    ) -> HostedJob:
        """Return the one job for this key, or conflict on another request."""
        ...

    def start_dispatch(
        self,
        record: HostedJob,
        now: float,
        duration: float,
        placement: JobPlacement | None = None,
        deadline: float | None = None,
    ) -> bool:
        """Authorize the one dispatch, moving the job to ``placement`` if given."""
        ...

    def request_cancel(self, organization_id: str, job_id: str) -> HostedJob:
        ...

    def claim_observation(
        self, record: HostedJob, now: float, duration: float
    ) -> HostedJob | None:
        ...

    def dispatch_unconfirmed(self, organization_id: str, job_id: str) -> None:
        ...

    def complete_observation(
        self,
        record: HostedJob,
        *,
        now: float,
        uid: str | None = None,
        state: str | None = None,
        result: dict | None = None,
        confidence: ObservationConfidence = ObservationConfidence.VERIFIED,
        error_code: str | None = None,
    ) -> bool:
        ...

    def release_observation(self, record: HostedJob) -> bool:
        ...

    def claim_stale(
        self, now: float, stale_before: float, duration: float
    ) -> HostedJob | None:
        """Lease one dispatched, unfinished job that is due for a sweep.

        A job is due when its last check was before ``stale_before``, or when
        its deadline passed and no cancellation was requested yet. The job
        checked longest ago comes first. Concurrent callers never receive
        the same job, and the claim itself counts as a check.
        """
        ...


@runtime_checkable
class AuthorityStore(Protocol):
    """Organizations, API keys, and the audit trail behind job routes."""

    def create_organization(self, name: str) -> dict[str, str]:
        ...

    def issue_api_key(
        self,
        organization_id: str,
        *,
        name: str,
        scopes: Iterable[str] = ("*",),
        expires_at: str | None = None,
    ) -> IssuedAPIKey:
        ...

    def authenticate(self, secret: str) -> Principal:
        ...

    def record_audit(
        self,
        organization_id: str,
        *,
        action: str,
        outcome: str,
        created_at: str,
        api_key_id: str | None = None,
        session_id: str | None = None,
        resource_type: str | None = None,
        resource_id: str | None = None,
        details: dict | None = None,
    ) -> str:
        ...


@runtime_checkable
class SeedableAuthorityStore(AuthorityStore, Protocol):
    """An authority store an operator can seed without an HTTP admin route."""

    def ensure_organization(self, name: str) -> dict[str, str]:
        """Return the organization with this name, creating it if absent."""
        ...

    def list_api_keys(self, organization_id: str) -> list[dict]:
        ...
