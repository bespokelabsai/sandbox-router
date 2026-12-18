"""Storage interfaces the hosted-job path depends on.

The service and HTTP routes are typed against these protocols so the SQLite
and PostgreSQL implementations are interchangeable. Nothing here imports a
database driver.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Protocol, runtime_checkable

from bespokelabs.sandbox.authority.interfaces import (
    AuthorityStore as AuthorityStore,
)
from bespokelabs.sandbox.authority.interfaces import (
    SeedableAuthorityStore as SeedableAuthorityStore,
)
from bespokelabs.sandbox.authority.models import (
    IssuedAPIKey as IssuedAPIKey,
)
from bespokelabs.sandbox.authority.models import (
    Principal as Principal,
)

from .models import (
    HostedJob,
    JobBinding,
    JobCapLimits,
    JobCapReservation,
    JobPhase,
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

    def list(
        self,
        organization_id: str,
        *,
        phase: JobPhase | None = None,
        state: str | None = None,
        backend: str | None = None,
        limit: int = 50,
        cursor: tuple[float, str] | None = None,
    ) -> tuple[list[HostedJob], tuple[float, str] | None]:
        """Return a keyset-paginated page of durable jobs, newest first."""
        ...

    def list_changes(
        self,
        organization_id: str,
        *,
        limit: int = 100,
        cursor: tuple[int, str] | None = None,
    ) -> tuple[list[HostedJob], tuple[int, str] | None, bool]:
        """Return durable jobs ordered by ``(change_seq ASC, id ASC)``."""
        ...

    def reserve(
        self,
        organization_id: str,
        key: str,
        fingerprint: str,
        binding: JobBinding,
        resource_name: str,
        marker: str,
        *,
        owner_ref: str | None = None,
        approval_id: str | None = None,
        labels: dict[str, str] | None = None,
        machine_shape: Mapping[str, Any] | None = None,
        caps: JobCapLimits | None = None,
        reservation: JobCapReservation | None = None,
        now: float | None = None,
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

    def dispatch_unconfirmed(
        self, organization_id: str, job_id: str, *, release_cap: bool = False
    ) -> None:
        ...

    def complete_observation(
        self,
        record: HostedJob,
        *,
        now: float,
        uid: str | None = None,
        state: str | None = None,
        result: dict | None = None,
        started_at: str | None = None,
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
