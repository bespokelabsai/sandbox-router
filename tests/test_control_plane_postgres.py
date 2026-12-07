"""The control-plane suites, rerun on PostgreSQL (see ``postgres_reuse``)."""

from __future__ import annotations

from tests import (
    test_agent_dashboard,
    test_control_plane,
    test_dashboard,
    test_policies,
    test_reconciliation,
    test_release_readiness,
    test_resource_metrics,
    test_sandbox_labels,
)
from tests.postgres_reuse import reuse_cases

SKIPPED: dict[str, str] = {}

_REUSED = reuse_cases(
    [
        test_control_plane,
        test_policies,
        test_reconciliation,
        test_release_readiness,
        test_sandbox_labels,
        test_dashboard,
        test_agent_dashboard,
        test_resource_metrics,
    ],
    globals(),
    SKIPPED,
)


def test_the_control_plane_suites_are_reused():
    assert len(_REUSED) >= 15
    assert "PostgresTestControlPlaneControlPlaneTest" in _REUSED
