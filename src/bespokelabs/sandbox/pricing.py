"""Pricing data for sandbox backends.

Load pricing from the bundled pricing.json and compute estimated costs.

Usage:
    from bespokelabs.sandbox.pricing import get_pricing, cost_per_second

    pricing = get_pricing()           # full dict
    cps = cost_per_second("modal")    # $/sec for 1 vCPU, 1 GiB RAM (sandbox tier)
"""

from __future__ import annotations

import functools
import json
from collections.abc import Mapping
from decimal import Decimal
from pathlib import Path
from typing import Any

from bespokelabs.sandbox.shapes import estimated_shape, phron_type

_PRICING_PATH = Path(__file__).parent / "pricing.json"
_ZERO = Decimal("0")
_SECONDS_PER_HOUR = Decimal("3600")


@functools.cache
def get_pricing() -> dict[str, Any]:
    """Return the full pricing dict from pricing.json."""
    with _PRICING_PATH.open(encoding="utf-8") as pricing_file:
        return json.load(pricing_file)


def get_backend_pricing(backend: str) -> dict[str, Any] | None:
    """Return pricing info for a single backend, or None if not found."""
    return get_pricing()["backends"].get(backend)


def normalize_gpu_name(gpu: str) -> str:
    """Normalize a GPU label by stripping ``!``/``+`` markers and uppercasing."""
    return gpu.strip().rstrip("!+").strip().upper()


def _parse_gpu_spec(gpu: str | None) -> tuple[str | None, int]:
    """Split a GPU spec such as ``'H100!:2'`` into ``(normalized_name, count)``."""
    if not isinstance(gpu, str) or not gpu.strip():
        return None, 0
    parts = gpu.strip().split(":", 1)
    name = normalize_gpu_name(parts[0])
    if not name:
        return None, 0
    if len(parts) == 2 and parts[1].strip().isdigit():
        return name, int(parts[1].strip())
    return name, 1


def _resolve_tier_pricing(
    info: Mapping[str, Any], tier: str | None
) -> dict[str, Any]:
    """Overlay optional ``tiers[tier]`` fields onto a backend's base pricing."""
    merged = dict(info)
    if tier is None:
        return merged
    tiers = info.get("tiers")
    if isinstance(tiers, Mapping):
        override = tiers.get(tier)
        if isinstance(override, Mapping):
            base_gpus = merged.get("gpu_per_hour_usd")
            merged.update(override)
            if isinstance(base_gpus, Mapping) and isinstance(
                override.get("gpu_per_hour_usd"), Mapping
            ):
                merged["gpu_per_hour_usd"] = {
                    **base_gpus,
                    **override["gpu_per_hour_usd"],
                }
    return merged


def pricing_tier(
    backend: str, template: str | None, tier: str | None = "sandbox"
) -> str | None:
    """Return the ``tiers`` key that prices *template* on *backend*."""
    if (backend or "").strip().lower() == "phron":
        kind = phron_type(template)
        if kind != "sandbox":
            return kind
    return tier


def lookup_gpu_hourly_rate(
    info: Mapping[str, Any], gpu: str | None, *, tier: str | None = "sandbox"
) -> Decimal | None:
    """Return the per-GPU hourly USD rate for *gpu* in *info*, or ``None``."""
    gpu_name, _ = _parse_gpu_spec(gpu)
    if gpu_name is None:
        return None
    effective = _resolve_tier_pricing(info, tier)
    gpu_rates = effective.get("gpu_per_hour_usd")
    if not isinstance(gpu_rates, Mapping):
        return None
    for key, value in gpu_rates.items():
        if isinstance(key, str) and normalize_gpu_name(key) == gpu_name:
            return Decimal(str(value))
    return None


def cost_per_hour_usd(
    backend: str,
    vcpu: float = 1.0,
    ram_gib: float = 1.0,
    *,
    gpu: str | None = None,
    gpu_count: int = 1,
    disk_gib: float | None = None,
    tier: str | None = "sandbox",
    template: str | None = None,
) -> Decimal:
    """Estimated hourly USD cost for a backend using ``Decimal`` arithmetic.

    Returns ``Decimal("0")`` for free/local backends or unknown backends.
    Uses the backend's ``tiers[tier]`` overrides when present (default
    ``"sandbox"``), falling back to base rates otherwise. Pass the *request*
    (not burst limit) for ``vcpu`` and ``ram_gib``; a backend that rounds a
    request up to a fixed size is priced at that size. *template* selects
    the rates where a backend's templates differ in price (Phron).
    """
    info = get_backend_pricing(backend)
    if info is None:
        return _ZERO
    effective = _resolve_tier_pricing(
        info, pricing_tier(backend, template, tier)
    )
    vcpu, memory_mb = estimated_shape(backend, vcpu, ram_gib * 1024, template)
    ram_gib = memory_mb / 1024

    vcpu_rate = Decimal(str(effective.get("vcpu_per_hour_usd", 0.0)))
    ram_rate = Decimal(str(effective.get("ram_gib_per_hour_usd", 0.0)))
    total = vcpu_rate * Decimal(str(vcpu)) + ram_rate * Decimal(str(ram_gib))

    if gpu is not None:
        _, parsed_count = _parse_gpu_spec(gpu)
        effective_count = parsed_count * int(gpu_count)
        if effective_count > 0:
            gpu_rate = lookup_gpu_hourly_rate(effective, gpu, tier=None)
            if gpu_rate is not None:
                total += gpu_rate * Decimal(effective_count)

    if disk_gib is not None:
        free_disk = Decimal(str(effective.get("free_disk_gib", 0.0)))
        free_disk += Decimal(
            str(effective.get("free_disk_gib_per_vcpu", 0.0))
        ) * Decimal(str(vcpu))
        billable_disk = max(_ZERO, Decimal(str(disk_gib)) - free_disk)
        disk_rate = Decimal(str(effective.get("disk_gib_per_hour_usd", 0.0)))
        total += disk_rate * billable_disk

    return total


def cost_per_second(
    backend: str,
    vcpu: float = 1.0,
    ram_gib: float = 1.0,
    *,
    gpu: str | None = None,
    gpu_count: int = 1,
    disk_gib: float | None = None,
    tier: str | None = "sandbox",
) -> float:
    """Estimated cost per second for a backend at the given resource level.

    Returns 0.0 for free/local backends or unknown backends.
    """
    return float(
        cost_per_hour_usd(
            backend,
            vcpu=vcpu,
            ram_gib=ram_gib,
            gpu=gpu,
            gpu_count=gpu_count,
            disk_gib=disk_gib,
            tier=tier,
        )
        / _SECONDS_PER_HOUR
    )


def list_backends() -> list[str]:
    """Return the list of backends with pricing data."""
    return list(get_pricing()["backends"])
