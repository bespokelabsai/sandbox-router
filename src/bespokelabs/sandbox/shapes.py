"""The CPU and memory a backend provisions for a request.

Some providers sell fixed sizes, so a request is rounded up. Approval limits,
placement and cost estimates must all use the rounded values.
"""

from __future__ import annotations

from collections.abc import Callable

from bespokelabs.sandbox.exceptions import SandboxConfigurationError

_PHRON_VCPU_SIZES = (1, 2, 4, 8)


def _phron_shape(cpu: float, memory_mb: float) -> tuple[int, int]:
    """Phron sizes are 1, 2, 4 or 8 vCPUs with 2, 3 or 4 GiB per vCPU."""
    for vcpus in _PHRON_VCPU_SIZES:
        if vcpus < cpu:
            continue
        for gib_per_vcpu in (2, 3, 4):
            size_mb = vcpus * gib_per_vcpu * 1024
            if size_mb >= memory_mb:
                return vcpus, size_mb
    raise SandboxConfigurationError(
        f"No Phron size fits cpu={cpu}, memory_mb={memory_mb}; "
        "the largest is 8 vCPUs with 32768 MiB",
        backend="phron",
        op="create",
    )


_ROUNDING: dict[str, Callable[[float, float], tuple[int, int]]] = {
    "phron": _phron_shape,
}


def provisioned_shape(
    backend: str | None, cpu: float, memory_mb: float
) -> tuple[float, float]:
    """Return the ``(cpu, memory_mb)`` that *backend* provisions.

    A backend without a rounding rule gets the request back unchanged.

    Raises:
        SandboxConfigurationError: No size of the backend fits the request.

    """
    rule = _ROUNDING.get((backend or "").strip().lower())
    if rule is None:
        return cpu, memory_mb
    return rule(cpu, memory_mb)


def estimated_shape(
    backend: str | None, cpu: float, memory_mb: float
) -> tuple[float, float]:
    """Like :func:`provisioned_shape`, keeping a request that cannot fit.

    For limit checks and estimates, which leave the rejection to the create.
    """
    try:
        return provisioned_shape(backend, cpu, memory_mb)
    except SandboxConfigurationError:
        return cpu, memory_mb
