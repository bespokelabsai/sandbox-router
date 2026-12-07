"""Rerun SQLite control-plane suites on ``PostgresStore``.

A suite builds its store with the module-level name ``SQLiteStore``. Here
that name is replaced, for the duration of each test, by a factory returning
a ``PostgresStore`` on a throwaway schema, so the suite's own assertions run
unchanged against PostgreSQL. Reopening the same path reopens the same
schema, which keeps restart tests meaningful. Tests that inspect the SQLite
file itself are skipped, with the reason.

Database tests need ``SANDBOX_TEST_POSTGRES_DSN`` and are skipped without it.
"""

from __future__ import annotations

import functools
import inspect
import os
import re
import secrets
import unittest
from unittest import mock

import pytest

from bespokelabs.sandbox.control_plane.store_postgres import PostgresStore

DSN_VARIABLE = "SANDBOX_TEST_POSTGRES_DSN"
# What only makes sense against the SQLite file or its schema history.
_SQLITE_ONLY = (
    "sqlite3",
    "._path",
    "_SCHEMA",
    "schema_migrations",
    ".connect(",
    "path.read_bytes",
)
# SQLiteStore members that are not part of the storage protocol. A test or
# one of its helpers that reaches for them is about the SQLite file.
_SQLITE_INTERNALS = frozenset({"_connect", "_path", "update_sandbox_status"})


class Schemas:
    """One throwaway schema per database path a test opens."""

    def __init__(self, dsn: str) -> None:
        self.dsn = dsn
        self.by_path: dict[str, str] = {}

    def store(self, path, *, key_pepper: str) -> PostgresStore:
        import psycopg

        key = str(path)
        if key not in self.by_path:
            schema = "control_plane_test_" + secrets.token_hex(8)
            with psycopg.connect(self.dsn, autocommit=True) as connection:
                connection.execute(f"CREATE SCHEMA {schema}")
            self.by_path[key] = schema
        options = f"-c search_path={self.by_path[key]}"
        return PostgresStore(
            lambda: psycopg.connect(self.dsn, options=options),
            key_pepper=key_pepper,
        )

    def close(self) -> None:
        import psycopg

        with psycopg.connect(self.dsn, autocommit=True) as connection:
            for schema in self.by_path.values():
                connection.execute(f"DROP SCHEMA {schema} CASCADE")


def sqlite_only(test, case: type | None = None) -> str | None:
    """Return why a test cannot run on PostgreSQL, or ``None`` if it can.

    A test case's own helper methods are read too: a failure inside
    ``subTest`` is recorded before it could be turned into a skip.
    """
    sources = [inspect.getsource(test)]
    if case is not None:
        for name in set(re.findall(r"self\.(\w+)\(", sources[0])):
            helper = inspect.getattr_static(case, name, None)
            if inspect.isfunction(helper) and not hasattr(
                unittest.TestCase, name
            ):
                sources.append(inspect.getsource(helper))
    for marker in _SQLITE_ONLY:
        if any(marker in source for source in sources):
            return f"inspects SQLite directly ({marker})"
    return None


def skip_sqlite_internals(test):
    """Skip, rather than fail, a test whose helper opens the SQLite file.

    Only the three named non-protocol members count; any other missing
    attribute is a real failure.
    """

    @functools.wraps(test)
    def run(*args, **kwargs):
        try:
            return test(*args, **kwargs)
        except AttributeError as exc:
            if (
                isinstance(exc.obj, PostgresStore)
                and exc.name in _SQLITE_INTERNALS
            ):
                pytest.skip(f"inspects SQLite directly ({exc.name})")
            raise

    return run


def _dsn() -> str:
    dsn = os.environ.get(DSN_VARIABLE)
    if not dsn:
        pytest.skip(f"{DSN_VARIABLE} is not set")
    return dsn


def postgres_case(module, case: type, skip: dict[str, str]) -> type:
    """Return *case* with its store replaced by PostgreSQL for each test."""

    class PostgresCase(case):

        def setUp(self) -> None:
            dsn = os.environ.get(DSN_VARIABLE)
            if not dsn:
                self.skipTest(f"{DSN_VARIABLE} is not set")
            schemas = Schemas(dsn)
            patcher = mock.patch.object(module, "SQLiteStore", schemas.store)
            patcher.start()
            # After the suite's own tearDown: restore the name, then drop.
            self.addCleanup(schemas.close)
            self.addCleanup(patcher.stop)
            super().setUp()

    for name in unittest.TestLoader().getTestCaseNames(case):
        reason = skip.get(f"{case.__name__}.{name}") or sqlite_only(
            getattr(case, name), case
        )
        test = getattr(case, name)
        setattr(
            PostgresCase,
            name,
            unittest.skip(reason)(test)
            if reason
            else skip_sqlite_internals(test),
        )
    PostgresCase.__name__ = PostgresCase.__qualname__ = (
        f"Postgres{module.__name__.rsplit('.', 1)[-1].title().replace('_', '')}"
        f"{case.__name__}"
    )
    return PostgresCase


def runnable(test) -> bool:
    """Whether a reused test will run rather than be skipped up front."""
    if getattr(test, "__unittest_skip__", False):
        return False
    return not any(
        mark.name == "skip" for mark in getattr(test, "pytestmark", [])
    )


def reuse_cases(modules, namespace: dict, skip: dict[str, str]) -> list[str]:
    """Add a PostgreSQL twin of every test case in *modules* to *namespace*.

    Returns ``Class.test`` for every reused test that is not skipped up front.
    """
    added = []
    for module in modules:
        for value in list(vars(module).values()):
            if (
                isinstance(value, type)
                and issubclass(value, unittest.TestCase)
                and value.__module__ == module.__name__
            ):
                twin = postgres_case(module, value, skip)
                twin.__module__ = namespace["__name__"]
                namespace[twin.__name__] = twin
                added.extend(
                    f"{twin.__name__}.{name}"
                    for name in unittest.TestLoader().getTestCaseNames(twin)
                    # A case skipped as a whole runs none of its methods.
                    if not getattr(twin, "__unittest_skip__", False)
                    and runnable(getattr(twin, name))
                )
    return added


def reuse_functions(module, namespace: dict, skip: dict[str, str]) -> list[str]:
    """Add *module*'s test functions and fixtures, run on PostgreSQL.

    Returns the names of the reused tests that are not skipped up front.
    """

    @pytest.fixture(autouse=True)
    def _postgres_store():
        schemas = Schemas(_dsn())
        with mock.patch.object(module, "SQLiteStore", schemas.store):
            yield
        schemas.close()

    namespace["_postgres_store"] = _postgres_store
    added = []
    for name, value in vars(module).items():
        if name.startswith("test_") and inspect.isfunction(value):
            reason = skip.get(name) or sqlite_only(value)
            namespace[name] = (
                pytest.mark.skip(reason)(value)
                if reason
                else skip_sqlite_internals(value)
            )
            if runnable(namespace[name]):
                added.append(name)
        elif (
            not name.startswith("_")
            and getattr(value, "__module__", None) == module.__name__
            and not isinstance(value, type)
        ):
            # Fixtures the tests request by name.
            namespace.setdefault(name, value)
    return added
