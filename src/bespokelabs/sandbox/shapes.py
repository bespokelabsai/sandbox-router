"""The CPU and memory a backend provisions for a request.

Some providers sell fixed sizes, so a request is rounded up. Approval limits,
placement and cost estimates must all use the rounded values.
"""

from __future__ import annotations

from collections.abc import Callable

from bespokelabs.sandbox.exceptions import SandboxConfigurationError

_PHRON_GIB_PER_VCPU = (2, 3, 4)
# For each Sandbox type: its vCPU sizes, each with its GiB of memory per vCPU.
_PHRON_SIZES = {
    "sandbox": dict.fromkeys(
        (1, 2, 4, 8, 16, 24), _PHRON_GIB_PER_VCPU
    ),  # Standard Sandbox
    "devbox": dict.fromkeys(
        (1, 2, 4, 8), _PHRON_GIB_PER_VCPU
    ),  # Standard Devbox
    "devbox_performance": {
        **dict.fromkeys((1, 2, 4, 8, 16), (2, 3, 4, 6)),
        24: _PHRON_GIB_PER_VCPU,
    },
}
_PHRON_TYPE_NAMES = {
    "sandbox": "Standard Sandbox",
    "devbox": "Standard Devbox",
    "devbox_performance": "Performance Devbox",
}


def phron_type(template: str | None) -> str:
    """Return the Phron Sandbox type that *template* names.

    ``computer`` is a Standard Devbox and ``cpu=performance`` asks for a
    Performance Devbox. Any other name is taken for a Standard Sandbox.
    """
    name, _, options = (template or "").partition("@")
    if "cpu=performance" in options.split(","):
        return "devbox_performance"
    return "devbox" if name == "computer" else "sandbox"


def _phron_shape(
    cpu: float, memory_mb: float, template: str | None
) -> tuple[int, int]:
    """Round a request up to a size of the type *template* names."""
    kind = phron_type(template)
    sizes = _PHRON_SIZES[kind]
    for vcpus, ratios in sizes.items():
        if vcpus < cpu:
            continue
        for gib_per_vcpu in ratios:
            size_mb = vcpus * gib_per_vcpu * 1024
            if size_mb >= memory_mb:
                return vcpus, size_mb
    largest = max(sizes)
    raise SandboxConfigurationError(
        f"No Phron {_PHRON_TYPE_NAMES[kind]} size fits cpu={cpu}, "
        f"memory_mb={memory_mb}; the largest is {largest} vCPUs with "
        f"{largest * sizes[largest][-1] * 1024} MiB",
        backend="phron",
        op="create",
    )


_ROUNDING: dict[str, Callable[[float, float, str | None], tuple[int, int]]] = {
    "phron": _phron_shape,
}


def provisioned_shape(
    backend: str | None,
    cpu: float,
    memory_mb: float,
    template: str | None = None,
) -> tuple[float, float]:
    """Return the ``(cpu, memory_mb)`` that *backend* provisions.

    A backend without a rounding rule gets the request back unchanged.

    Raises:
        SandboxConfigurationError: No size of the backend fits the request.

    """
    rule = _ROUNDING.get((backend or "").strip().lower())
    if rule is None:
        return cpu, memory_mb
    return rule(cpu, memory_mb, template)


def estimated_shape(
    backend: str | None,
    cpu: float,
    memory_mb: float,
    template: str | None = None,
) -> tuple[float, float]:
    """Like :func:`provisioned_shape`, keeping a request that cannot fit.

    For limit checks and estimates, which leave the rejection to the create.
    """
    try:
        return provisioned_shape(backend, cpu, memory_mb, template)
    except SandboxConfigurationError:
        return cpu, memory_mb
