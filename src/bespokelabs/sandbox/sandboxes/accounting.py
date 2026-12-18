"""Lifecycle cost and provider-observation rules shared by every store.

``LifecycleAccounting`` holds what is decided when a provider observation or
a cost estimate arrives: which evidence is stale, contradictory or a replay,
how a sandbox's lifecycle follows it, and how cost is posted to the ledger.
A store subclasses it and supplies only the reads and writes, each against
the transaction handle it opened, so SQLite and PostgreSQL share one copy of
the billing rules.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from contextlib import AbstractContextManager
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any

from .errors import ConflictError, NotFoundError
from .reconciliation import (
    ProviderObservation,
    normalize_observation,
    provider_timestamp,
)


class LifecycleAccounting:
    """Provider reconciliation and lifecycle cost, over storage primitives.

    Every ``_tx_*`` method runs in the transaction ``_accounting_transaction``
    yielded. That transaction must keep the sandbox row it reads from being
    changed by anyone else until it ends.
    """

    # -- storage primitives -------------------------------------------------

    def _accounting_transaction(
        self, connection: Any = None, *, immediate: bool = True
    ) -> AbstractContextManager:
        """Yield a transaction handle, joining *connection* when given."""
        raise NotImplementedError

    def _tx_sandbox_row(
        self, tx: Any, organization_id: str, sandbox_id: str
    ) -> Mapping[str, Any] | None:
        """Return the tenant's whole ``sandboxes`` row."""
        raise NotImplementedError

    def _tx_provider_observations(
        self, tx: Any, sandbox_id: str
    ) -> list[tuple[str, str]]:
        """Return ``(status, observed_at)`` of every stored observation."""
        raise NotImplementedError

    def _tx_observation_identity_used(
        self, tx: Any, sandbox_id: str, observation_id: str
    ) -> bool:
        """Whether a provider or lifecycle observation has this identity."""
        raise NotImplementedError

    def _tx_insert_provider_observation(self, tx: Any, values: tuple) -> bool:
        """Insert one observation; ``False`` when its identity is taken.

        *values* are ``(organization_id, sandbox_id, observation_id,
        provider_resource_id, status, observed_at, provider_cost_usd,
        currency, missing)``.
        """
        raise NotImplementedError

    def _tx_update_observed_lifecycle(
        self,
        tx: Any,
        organization_id: str,
        sandbox_id: str,
        *,
        observed_at: str,
        missing: bool,
        normalized: str | None,
        observed_state: str | None = None,
        provider_uid: str | None = None,
    ) -> int:
        """Move the watermark and lifecycle; return the rows changed."""
        raise NotImplementedError

    def _tx_invalidate_attachment(self, tx: Any, sandbox_id: str) -> None:
        raise NotImplementedError

    def _tx_lifecycle_cost_row(
        self, tx: Any, organization_id: str, sandbox_id: str
    ) -> Sequence | None:
        """Return the sandbox's cost row as a sequence, or ``None``.

        In order: ``billable_seconds, estimated_cost_usd,
        provider_reported_cost_usd, effective_cost_usd, customer_cost_usd,
        currency, pricing_source, cost_state, updated_at``.
        """
        raise NotImplementedError

    def _tx_claim_lifecycle_observation(
        self, tx: Any, sandbox_id: str, observation_id: str
    ) -> bool:
        """Reserve a cost observation identity; ``False`` when it is taken."""
        raise NotImplementedError

    def _tx_write_lifecycle_cost(
        self,
        tx: Any,
        *,
        organization_id: str,
        sandbox_id: str,
        entries: list[tuple],
        cost: tuple,
        state: str,
        currency: str,
        pricing_source: str,
    ) -> None:
        """Post ledger *entries*, upsert the *cost* row, stamp the sandbox.

        Each entry is ``(observation_id, provider_delta_usd,
        customer_delta_usd, cost_state, created_at, billable_seconds_delta)``
        and *cost* is the ``lifecycle_costs`` row after ``sandbox_id`` and
        ``organization_id``.
        """
        raise NotImplementedError

    # -- shared rules -------------------------------------------------------

    def record_provider_observation(
        self,
        organization_id: str,
        sandbox_id: str,
        *,
        observation_id: str,
        provider_resource_id: str | None,
        status: str,
        observed_at: str,
        provider_cost_usd: Decimal | None = None,
        currency: str | None = None,
        missing: bool = False,
        _connection: Any = None,
    ) -> bool:
        with self._accounting_transaction(
            _connection, immediate=False
        ) as connection:
            owner = self._tx_sandbox_row(
                connection, organization_id, sandbox_id
            )
            if (
                owner is None
                or owner["provider_resource_id"] != provider_resource_id
            ):
                return False
            return self._tx_insert_provider_observation(
                connection,
                (
                    organization_id,
                    sandbox_id,
                    observation_id,
                    provider_resource_id,
                    status,
                    observed_at,
                    str(provider_cost_usd)
                    if provider_cost_usd is not None
                    else None,
                    currency,
                    int(missing),
                ),
            )

    def reconcile_provider_observation(
        self,
        organization_id: str,
        sandbox_id: str,
        *,
        backend: str,
        observation: ProviderObservation,
        customer_markup: Decimal,
        now: datetime | None = None,
        diagnostics: dict[str, bool] | None = None,
    ) -> bool:
        """Atomically fence identity/order, persist evidence, and meter its window.

        False means no lifecycle/cost update: stale evidence, reused identity
        (including exact replay), or a terminal record. Later terminal evidence
        is retained for investigation but never revives capacity or billing.
        When supplied, diagnostics reports equal-time lifecycle contradictions
        as unknown even when immutable identity replay prevents another insert.
        """
        observation = normalize_observation(
            observation, now=now or datetime.now(timezone.utc)
        )
        if observation is None:
            return False
        status = observation.status
        with self._accounting_transaction() as connection:
            current = self._tx_sandbox_row(
                connection, organization_id, sandbox_id
            )
            if (
                current is None
                or current["backend"] != backend
                or current["provider_resource_id"]
                != observation.provider_resource_id
                or (
                    current["provider_uid"] is not None
                    and observation.provider_uid is not None
                    and current["provider_uid"] != observation.provider_uid
                )
                or not observation.matches(organization_id, backend)
            ):
                return False
            # Compare against committed evidence, not just this listing. A
            # terminal snapshot cannot win a tie against a prior live snapshot
            # from another run. In the opposite order retain the closed state,
            # but surface the contradiction without posting any hidden charges.
            live = {"running", "provisioning", "stopping"}
            terminal = {"terminated", "failed", "missing"}
            opposing = (
                terminal
                if status in live
                else live
                if status in terminal
                else set()
            )
            conflict = any(
                row[0] in opposing
                and provider_timestamp(row[1])
                == provider_timestamp(observation.observed_at)
                for row in self._tx_provider_observations(
                    connection, sandbox_id
                )
            )
            if conflict and diagnostics is not None:
                diagnostics["unknown"] = True
            # Reserve one immutable identity for the entire atomic observation.
            # Check BEFORE touching lifecycle/watermarks. Exact replay is a
            # no-op; different payload under the same identity is rejected too.
            if self._tx_observation_identity_used(
                connection, sandbox_id, observation.observation_id
            ):
                return False
            if conflict:
                if not self.record_provider_observation(
                    organization_id,
                    sandbox_id,
                    observation_id=observation.observation_id,
                    provider_resource_id=observation.provider_resource_id,
                    status=status,
                    observed_at=observation.observed_at,
                    provider_cost_usd=observation.provider_cost_usd,
                    currency=observation.currency,
                    missing=status == "missing",
                    _connection=connection,
                ):
                    raise ConflictError(
                        "provider observation identity conflict"
                    )
                return False
            if (
                current["status"] not in {"creating", "running", "stopping"}
                and not current["resource_hold"]
            ):
                watermark = provider_timestamp(
                    current["last_provider_observed_at"]
                    or current["provisioning_at"]
                    or current["created_at"]
                )
                if (
                    watermark is not None
                    and datetime.fromisoformat(observation.observed_at)
                    >= watermark
                ):
                    # Authoritative absence is irreversible here. Contradictory
                    # later positives need operator investigation, not blind
                    # resurrection or a second billable lifetime.
                    self.record_provider_observation(
                        organization_id,
                        sandbox_id,
                        observation_id=observation.observation_id,
                        provider_resource_id=observation.provider_resource_id,
                        status=status,
                        observed_at=observation.observed_at,
                        provider_cost_usd=observation.provider_cost_usd,
                        currency=observation.currency,
                        missing=status == "missing",
                        _connection=connection,
                    )
                return False
            if not self.apply_provider_observation(
                organization_id,
                sandbox_id,
                status=status,
                observed_at=observation.observed_at,
                missing=status == "missing",
                provider_uid=observation.provider_uid,
                _connection=connection,
            ):
                return False
            recorded = self.record_provider_observation(
                organization_id,
                sandbox_id,
                observation_id=observation.observation_id,
                provider_resource_id=observation.provider_resource_id,
                status=status,
                observed_at=observation.observed_at,
                provider_cost_usd=(
                    observation.provider_cost_usd
                    if status != "unknown"
                    else None
                ),
                currency=observation.currency,
                missing=status == "missing",
                _connection=connection,
            )
            if not recorded:
                # Unexpected uniqueness/identity failures roll back lifecycle
                # state too; never commit a watermark without its evidence.
                raise ConflictError("provider observation identity conflict")
            if status == "unknown":
                return True
            started = current["provisioning_at"] or current["created_at"]
            seconds = max(
                Decimal(0),
                Decimal(
                    str(
                        (
                            datetime.fromisoformat(observation.observed_at)
                            - datetime.fromisoformat(started)
                        ).total_seconds()
                    )
                ),
            )
            rate = Decimal(current["hourly_rate_usd"])
            if rate != 0 or observation.provider_cost_usd is not None:
                self.record_lifecycle_cost(
                    organization_id=organization_id,
                    sandbox_id=sandbox_id,
                    observation_id=observation.observation_id,
                    billable_seconds=seconds,
                    estimated_cost_usd=seconds * rate / Decimal(3600),
                    provider_reported_cost_usd=observation.provider_cost_usd,
                    customer_markup=customer_markup,
                    currency=observation.currency,
                    pricing_source=(
                        "provider"
                        if observation.provider_cost_usd is not None
                        else current["pricing_source"]
                    ),
                    timestamp=observation.observed_at,
                    _connection=connection,
                )
            return True

    def apply_provider_observation(
        self,
        organization_id: str,
        sandbox_id: str,
        *,
        status: str,
        observed_at: str,
        missing: bool = False,
        provider_uid: str | None = None,
        _connection: Any = None,
    ) -> bool:
        lifecycle_status = status.lower().strip()
        normalized = {
            "running": "running",
            "provisioning": "creating",
            "stopping": "stopping",
            "terminated": "destroyed",
            "failed": "failed",
        }.get(lifecycle_status)
        if missing:
            normalized = "failed"
        if normalized is None and lifecycle_status != "unknown":
            raise ValueError(f"unsupported provider lifecycle status: {status}")
        with self._accounting_transaction(_connection) as connection:
            current = self._tx_sandbox_row(
                connection, organization_id, sandbox_id
            )
            if current is None:
                raise NotFoundError("sandbox not found")
            observed = provider_timestamp(observed_at)
            watermark = provider_timestamp(
                current["last_provider_observed_at"]
                or current["provisioning_at"]
                or current["created_at"]
            )
            if observed is None or watermark is None or observed < watermark:
                return False
            # A same-time positive is safer than any terminal evidence, not
            # only direct absence. This guard also protects direct store callers.
            if (
                normalized in {"destroyed", "failed"}
                and observed == watermark
                and (
                    current["status"] in {"creating", "running", "stopping"}
                    or current["resource_hold"]
                )
                and not current["provider_missing"]
            ):
                return False
            if (
                current["status"] in {"destroyed", "failed"}
                and not current["resource_hold"]
            ):
                return False
            if lifecycle_status == "unknown":
                # Local lookup attempts are not provider evidence. Persist the
                # attempt separately, without poisoning the provider watermark.
                return True
            # Positive evidence may extend accounting, never restore an
            # executable failed handle or clear its uncertainty hold.
            if current["resource_hold"] and normalized in {
                "running",
                "creating",
                "stopping",
            }:
                normalized = current["status"]
                if normalized == "failed":
                    normalized = None
            changed = self._tx_update_observed_lifecycle(
                connection,
                organization_id,
                sandbox_id,
                observed_at=observed_at,
                missing=missing,
                normalized=normalized,
                observed_state="missing" if missing else lifecycle_status,
                provider_uid=provider_uid,
            )
            if changed != 1:
                raise NotFoundError("sandbox not found")
            if normalized in {"stopping", "destroyed", "failed"}:
                self._tx_invalidate_attachment(connection, sandbox_id)
            return True

    def record_lifecycle_cost(
        self,
        *,
        organization_id: str,
        sandbox_id: str,
        observation_id: str,
        billable_seconds: Decimal,
        estimated_cost_usd: Decimal,
        provider_reported_cost_usd: Decimal | None,
        customer_markup: Decimal,
        currency: str,
        pricing_source: str,
        timestamp: str,
        _connection: Any = None,
    ) -> bool:
        with self._accounting_transaction(_connection) as connection:
            owner = self._tx_sandbox_row(
                connection, organization_id, sandbox_id
            )
            if owner is None:
                raise NotFoundError("sandbox not found")
            # The caller may have read an active row before another connection
            # closed it. Fence elapsed time AND the estimated provider tail under
            # the billing write lock; finalization must still fill the closed
            # window, and a real provider adjustment may still increase cost.
            if (
                owner["status"] in {"destroyed", "failed"}
                and not owner["resource_hold"]
            ):
                closed_at = (
                    owner["failed_at"]
                    if owner["status"] == "failed"
                    else owner["terminated_at"] or owner["destroyed_at"]
                )
                if closed_at is not None:
                    end = min(
                        datetime.fromisoformat(timestamp),
                        datetime.fromisoformat(closed_at),
                    )
                    timestamp = end.isoformat()
                    started = owner["provisioning_at"] or owner["created_at"]
                    billable_seconds = max(
                        Decimal(0),
                        Decimal(
                            str(
                                (
                                    end - datetime.fromisoformat(started)
                                ).total_seconds()
                            )
                        ),
                    )
                    estimated_cost_usd = (
                        billable_seconds
                        * Decimal(owner["hourly_rate_usd"])
                        / Decimal(3600)
                    )
            existing = self._tx_lifecycle_cost_row(
                connection, organization_id, sandbox_id
            )
            cost_updated_at = timestamp
            if existing and datetime.fromisoformat(
                timestamp
            ) < datetime.fromisoformat(existing[8]):
                if provider_reported_cost_usd is None:
                    return False
                # Local estimates may already extend beyond a delayed provider
                # total. Replace its covered window, retaining the live tail.
                cost_updated_at = existing[8]
            reported_tail = (
                max(Decimal(0), Decimal(existing[1]) - estimated_cost_usd)
                if existing and provider_reported_cost_usd is not None
                else Decimal(0)
            )
            old_seconds = Decimal(existing[0]) if existing else Decimal(0)
            old_effective = Decimal(existing[3]) if existing else Decimal(0)
            old_customer = Decimal(existing[4]) if existing else Decimal(0)
            if (
                existing
                and provider_reported_cost_usd is None
                and billable_seconds <= old_seconds
            ):
                return False
            billable_seconds = max(billable_seconds, old_seconds)
            estimated_cost_usd = max(
                estimated_cost_usd,
                Decimal(existing[1]) if existing else Decimal(0),
            )
            estimated_tail = provider_reported_cost_usd is None
            if (
                estimated_tail
                and existing
                and existing[7] in {"provider_reported", "reconciled"}
            ):
                provider_reported_cost_usd = Decimal(existing[2])
                # A provider total covers only its observed billable window.
                # Keep that baseline and estimate the subsequent live tail;
                # the next cumulative provider total replaces both atomically.
                tail = estimated_cost_usd - Decimal(existing[1])
                effective = old_effective + tail
                customer = old_customer + tail * customer_markup
                currency = existing[5]
                pricing_source = existing[6]
                state = existing[7]
            else:
                state = (
                    "reconciled"
                    if provider_reported_cost_usd is not None
                    else "estimated"
                )
                # Cumulative billing is not a refund protocol. Compare the new
                # total PLUS the already accrued uncovered tail with the entire
                # old effective total, not old total plus tail (double billing).
                # A lower/equal-time report must never reduce posted charges;
                # legitimate refunds require a separate explicit adjustment.
                effective = max(
                    old_effective,
                    provider_reported_cost_usd + reported_tail
                    if provider_reported_cost_usd is not None
                    else estimated_cost_usd,
                )
                customer = max(old_customer, effective * customer_markup)
            if not self._tx_claim_lifecycle_observation(
                connection, sandbox_id, observation_id
            ):
                return False

            seconds_delta = billable_seconds - old_seconds
            provider_delta = effective - old_effective
            customer_delta = customer - old_customer
            entries: list[tuple] = []
            allocated_provider = Decimal(0)
            allocated_customer = Decimal(0)
            if seconds_delta > 0:
                interval_end = datetime.fromisoformat(timestamp)
                interval_start = interval_end - timedelta(
                    microseconds=int(seconds_delta * Decimal(1_000_000))
                )
                cursor = interval_start
                index = 0
                while cursor < interval_end:
                    midnight = cursor.replace(
                        hour=0, minute=0, second=0, microsecond=0
                    ) + timedelta(days=1)
                    segment_end = min(midnight, interval_end)
                    segment_seconds = Decimal(
                        str((segment_end - cursor).total_seconds())
                    )
                    if estimated_tail:
                        segment_provider = (
                            provider_delta * segment_seconds / seconds_delta
                        )
                        segment_customer = (
                            customer_delta * segment_seconds / seconds_delta
                        )
                    else:
                        segment_provider = Decimal(0)
                        segment_customer = Decimal(0)
                    allocated_provider += segment_provider
                    allocated_customer += segment_customer
                    entries.append(
                        (
                            f"{observation_id}:time:{index}",
                            str(segment_provider),
                            str(segment_customer),
                            state,
                            cursor.isoformat(),
                            str(segment_seconds),
                        )
                    )
                    cursor = segment_end
                    index += 1
            remaining_provider = provider_delta - allocated_provider
            remaining_customer = customer_delta - allocated_customer
            if (
                remaining_provider != 0
                or remaining_customer != 0
                or not entries
            ):
                entries.append(
                    (
                        f"{observation_id}:adjustment",
                        str(remaining_provider),
                        str(remaining_customer),
                        state,
                        timestamp,
                        "0",
                    )
                )
            self._tx_write_lifecycle_cost(
                connection,
                organization_id=organization_id,
                sandbox_id=sandbox_id,
                entries=entries,
                cost=(
                    str(billable_seconds),
                    str(estimated_cost_usd),
                    str(provider_reported_cost_usd)
                    if provider_reported_cost_usd is not None
                    else None,
                    str(effective),
                    str(customer),
                    currency,
                    pricing_source,
                    state,
                    cost_updated_at,
                ),
                state=state,
                currency=currency,
                pricing_source=pricing_source,
            )
            return True
