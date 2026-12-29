"""Tenant-free Prometheus text exposition registry for the control plane.

Every label recorded here is restricted to fixed, low-cardinality operational
dimensions (HTTP method, route template, status code, backend name, lifecycle
state, outcome, or normalized failure reason).  Organization IDs, names,
sandbox IDs, job IDs, API keys, and arbitrary caller labels must never be
passed into this module.
"""

from __future__ import annotations

import threading
from collections import defaultdict
from collections.abc import Iterable

PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"

_LATENCY_BUCKETS: tuple[float, ...] = (
    0.005,
    0.01,
    0.025,
    0.05,
    0.1,
    0.25,
    0.5,
    1.0,
    2.5,
    5.0,
    10.0,
)

_ALLOWED_REASON_PREFIXES = (
    "not_allowed",
    "excluded",
    "unhealthy",
    "missing_capability:",
    "unsupported_network_mode:",
    "unsupported_network_allowlist:",
    "unsupported_gpu",
    "shape_unsupported",
    "no_eligible_backend",
)


def _escape_label(value: str) -> str:
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace("\n", "\\n")
        .replace('"', '\\"')
    )


def _format_labels(labels: dict[str, str]) -> str:
    if not labels:
        return ""
    inner = ",".join(
        f'{key}="{_escape_label(val)}"' for key, val in sorted(labels.items())
    )
    return "{" + inner + "}"


def normalize_placement_reason(reason: str) -> str:
    """Collapse a placement rejection reason to a bounded cardinality label."""
    cleaned = reason.strip().lower()
    if cleaned.startswith("unsupported_gpu"):
        return "unsupported_gpu"
    for prefix in _ALLOWED_REASON_PREFIXES:
        if cleaned == prefix or (
            prefix.endswith(":") and cleaned.startswith(prefix)
        ):
            # Keep only the first two colon-separated segments.
            parts = cleaned.split(":", 2)
            return ":".join(parts[:2])[:64]
    return "other"


class MetricsRegistry:
    """Thread-safe in-process counters and histograms for `/metrics`."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # (method, route, status_code) -> count
        self._http_requests: dict[tuple[str, str, str], int] = defaultdict(int)
        # (method, route) -> [bucket_counts..., sum, count]
        self._http_latency_buckets: dict[tuple[str, str], list[int]] = {}
        self._http_latency_sum: dict[tuple[str, str], float] = defaultdict(
            float
        )
        self._http_latency_count: dict[tuple[str, str], int] = defaultdict(int)
        # outcome -> count
        self._watchdog_runs: dict[str, int] = defaultdict(int)
        # kind -> count
        self._watchdog_errors: dict[str, int] = defaultdict(int)
        # outcome -> count
        self._sweeper_runs: dict[str, int] = defaultdict(int)
        self._sweeper_errors: int = 0
        # normalized_reason -> count
        self._placement_failures: dict[str, int] = defaultdict(int)

    def record_http_request(
        self,
        *,
        method: str,
        route: str,
        status_code: int,
        duration_secs: float,
    ) -> None:
        key_count = (method.upper(), route, str(int(status_code)))
        key_lat = (method.upper(), route)
        dur = max(0.0, float(duration_secs))
        with self._lock:
            self._http_requests[key_count] += 1
            buckets = self._http_latency_buckets.get(key_lat)
            if buckets is None:
                buckets = [0] * (len(_LATENCY_BUCKETS) + 1)
                self._http_latency_buckets[key_lat] = buckets
            for idx, bound in enumerate(_LATENCY_BUCKETS):
                if dur <= bound:
                    buckets[idx] += 1
            buckets[-1] += 1
            self._http_latency_sum[key_lat] += dur
            self._http_latency_count[key_lat] += 1

    def record_watchdog_run(
        self, *, outcome: str, errors: dict[str, int] | None = None
    ) -> None:
        with self._lock:
            self._watchdog_runs[outcome] += 1
            if errors:
                for kind, count in errors.items():
                    if count > 0:
                        self._watchdog_errors[kind] += int(count)

    def record_sweeper_run(self, *, outcome: str, errors: int = 0) -> None:
        with self._lock:
            self._sweeper_runs[outcome] += 1
            if errors > 0:
                self._sweeper_errors += int(errors)

    def record_placement_failure(self, reason: str) -> None:
        normalized = normalize_placement_reason(reason)
        with self._lock:
            self._placement_failures[normalized] += 1

    def render(
        self,
        *,
        sandbox_counts: Iterable[tuple[str, str, int]] = (),
        job_counts: Iterable[tuple[str, str, int]] = (),
    ) -> str:
        """Render all metrics in Prometheus text exposition format 0.0.4."""
        lines: list[str] = []

        with self._lock:
            http_requests = sorted(self._http_requests.items())
            latency_keys = sorted(self._http_latency_buckets.keys())
            latency_buckets = {
                k: list(self._http_latency_buckets[k]) for k in latency_keys
            }
            latency_sum = {k: self._http_latency_sum[k] for k in latency_keys}
            latency_count = {
                k: self._http_latency_count[k] for k in latency_keys
            }
            watchdog_runs = sorted(self._watchdog_runs.items())
            watchdog_errors = sorted(self._watchdog_errors.items())
            sweeper_runs = sorted(self._sweeper_runs.items())
            sweeper_errors = self._sweeper_errors
            placement_failures = sorted(self._placement_failures.items())

        lines.append(
            "# HELP sandbox_http_requests_total Total HTTP requests handled "
            "by route template."
        )
        lines.append("# TYPE sandbox_http_requests_total counter")
        for (method, route, status), count in http_requests:
            lbl = _format_labels(
                {"method": method, "route": route, "status": status}
            )
            lines.append(f"sandbox_http_requests_total{lbl} {count}")

        lines.append(
            "# HELP sandbox_http_request_duration_seconds HTTP request latency "
            "in seconds by route template."
        )
        lines.append("# TYPE sandbox_http_request_duration_seconds histogram")
        for method, route in latency_keys:
            buckets = latency_buckets[(method, route)]
            for idx, bound in enumerate(_LATENCY_BUCKETS):
                lbl = _format_labels(
                    {"method": method, "route": route, "le": f"{bound:g}"}
                )
                lines.append(
                    f"sandbox_http_request_duration_seconds_bucket{lbl} "
                    f"{buckets[idx]}"
                )
            inf_lbl = _format_labels(
                {"method": method, "route": route, "le": "+Inf"}
            )
            lines.append(
                f"sandbox_http_request_duration_seconds_bucket{inf_lbl} "
                f"{buckets[-1]}"
            )
            base_lbl = _format_labels({"method": method, "route": route})
            lines.append(
                f"sandbox_http_request_duration_seconds_sum{base_lbl} "
                f"{latency_sum[(method, route)]:.6f}"
            )
            lines.append(
                f"sandbox_http_request_duration_seconds_count{base_lbl} "
                f"{latency_count[(method, route)]}"
            )

        lines.append(
            "# HELP sandbox_instances Current sandbox count by backend and state."
        )
        lines.append("# TYPE sandbox_instances gauge")
        for backend, state, count in sorted(sandbox_counts):
            lbl = _format_labels({"backend": backend, "state": state})
            lines.append(f"sandbox_instances{lbl} {int(count)}")

        lines.append(
            "# HELP sandbox_jobs Current hosted job count by backend and state."
        )
        lines.append("# TYPE sandbox_jobs gauge")
        for backend, state, count in sorted(job_counts):
            lbl = _format_labels({"backend": backend, "state": state})
            lines.append(f"sandbox_jobs{lbl} {int(count)}")

        lines.append(
            "# HELP sandbox_watchdog_runs_total Total watchdog supervision "
            "passes by outcome."
        )
        lines.append("# TYPE sandbox_watchdog_runs_total counter")
        for outcome, count in watchdog_runs:
            lbl = _format_labels({"outcome": outcome})
            lines.append(f"sandbox_watchdog_runs_total{lbl} {count}")

        lines.append(
            "# HELP sandbox_watchdog_errors_total Total watchdog errors by kind."
        )
        lines.append("# TYPE sandbox_watchdog_errors_total counter")
        for kind, count in watchdog_errors:
            lbl = _format_labels({"kind": kind})
            lines.append(f"sandbox_watchdog_errors_total{lbl} {count}")

        lines.append(
            "# HELP sandbox_sweeper_runs_total Total hosted-job sweeper runs "
            "by outcome."
        )
        lines.append("# TYPE sandbox_sweeper_runs_total counter")
        for outcome, count in sweeper_runs:
            lbl = _format_labels({"outcome": outcome})
            lines.append(f"sandbox_sweeper_runs_total{lbl} {count}")

        lines.append(
            "# HELP sandbox_sweeper_errors_total Total hosted-job sweeper errors."
        )
        lines.append("# TYPE sandbox_sweeper_errors_total counter")
        lines.append(f"sandbox_sweeper_errors_total {sweeper_errors}")

        lines.append(
            "# HELP sandbox_placement_failures_total Total backend placement "
            "failures by normalized reason."
        )
        lines.append("# TYPE sandbox_placement_failures_total counter")
        for reason, count in placement_failures:
            lbl = _format_labels({"reason": reason})
            lines.append(f"sandbox_placement_failures_total{lbl} {count}")

        return "\n".join(lines) + "\n"
