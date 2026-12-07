"""``tests/test_hosted_session_operations.py``, rerun on PostgreSQL (see ``postgres_reuse``)."""

from __future__ import annotations

import inspect
import sys

from tests import test_hosted_session_operations as sqlite_suite
from tests.postgres_reuse import reuse_functions

SKIPPED: dict[str, str] = {}
# Tests of this suite that read the SQLite file and cannot be reused.
MAX_SQLITE_ONLY = 0

_REUSED = reuse_functions(sqlite_suite, globals(), SKIPPED)


def test_the_suite_is_reused():
    # Every test of the SQLite suite is here, and all but the ones that
    # inspect the SQLite file will run.
    module = sys.modules[__name__]
    expected = {
        name
        for name, value in vars(sqlite_suite).items()
        if name.startswith("test_") and inspect.isfunction(value)
    }
    assert len(expected) >= 10
    for name in expected:
        assert callable(getattr(module, name, None)), name
    assert len(expected - set(_REUSED)) <= MAX_SQLITE_ONLY
