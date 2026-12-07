"""``tests/test_hosted_session_operations.py``, rerun on PostgreSQL (see ``postgres_reuse``)."""

from __future__ import annotations

from tests import test_hosted_session_operations as sqlite_suite
from tests.postgres_reuse import reuse_functions

SKIPPED: dict[str, str] = {}

_REUSED = reuse_functions(sqlite_suite, globals(), SKIPPED)


def test_the_suite_is_reused():
    assert len(_REUSED) >= 10
