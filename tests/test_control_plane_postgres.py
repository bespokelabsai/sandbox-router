"""The control-plane suites, rerun on PostgreSQL (see ``postgres_reuse``)."""

from __future__ import annotations

import sys
import unittest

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

SUITES = [
    test_control_plane,
    test_policies,
    test_reconciliation,
    test_release_readiness,
    test_sandbox_labels,
    test_dashboard,
    test_agent_dashboard,
    test_resource_metrics,
]

_REUSED = reuse_cases(SUITES, globals(), SKIPPED)


def test_the_control_plane_suites_are_reused():
    # Counted without the tests skipped for inspecting the SQLite file.
    assert len(_REUSED) >= 100
    module = sys.modules[__name__]
    for name in _REUSED:
        case, test = name.split(".")
        twin = getattr(module, case, None)
        assert isinstance(twin, type) and issubclass(twin, unittest.TestCase)
        assert callable(getattr(twin, test, None)), name
    assert any(
        name.startswith("PostgresTestControlPlaneControlPlaneTest.")
        for name in _REUSED
    )
    # Every test case of every suite has a twin here.
    for suite in SUITES:
        for value in vars(suite).values():
            if (
                isinstance(value, type)
                and issubclass(value, unittest.TestCase)
                and value.__module__ == suite.__name__
            ):
                assert any(
                    issubclass(twin, value)
                    for twin in vars(module).values()
                    if isinstance(twin, type) and twin is not value
                ), value.__name__
