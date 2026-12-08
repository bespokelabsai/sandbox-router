"""High-availability lease coordination for multi-replica services.

Provides a storage-agnostic ``LeaseCoordinator`` protocol with fenced leases
(strictly monotonic ``fencing_token`` across acquisitions and failovers) and
three concrete backends:

- ``LocalLeaseCoordinator``: thread-safe in-memory coordinator for single-process
  deployments and deterministic unit tests.
- ``SQLiteLeaseCoordinator``: durable SQLite-backed coordinator using
  ``BEGIN IMMEDIATE`` transactions for single-writer deployments.
- ``PostgresLeaseCoordinator``: multi-replica PostgreSQL-backed coordinator
  using atomic ``INSERT ... ON CONFLICT ... DO UPDATE`` and fenced ``UPDATE`` /
  ``DELETE`` statements.
"""

from __future__ import annotations

import math
import sqlite3
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, Union, runtime_checkable

from bespokelabs.sandbox.common.postgres import (
    ConnectionSource,
    Migration,
    apply_migrations,
    transaction,
)

SQLiteSource = Union[str, Path, Callable[[], sqlite3.Connection]]

_POSTGRES_MIGRATIONS_TABLE = "coordination_schema_migrations"

_POSTGRES_CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS service_leases (
    name TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    fencing_token BIGINT NOT NULL,
    expires_at DOUBLE PRECISION NOT NULL,
    updated_at DOUBLE PRECISION NOT NULL
)
"""

_POSTGRES_CREATE_SEQUENCE = (
    "CREATE SEQUENCE IF NOT EXISTS service_leases_token_seq "
    "START WITH 1 INCREMENT BY 1"
)

_POSTGRES_SYNC_SEQUENCE = """
SELECT setval(
    'service_leases_token_seq',
    GREATEST(
        (SELECT COALESCE(MAX(fencing_token), 0) FROM service_leases),
        1
    ),
    (SELECT COUNT(*) > 0 FROM service_leases)
)
"""

_POSTGRES_MIGRATIONS: tuple[Migration, ...] = (
    (1, (_POSTGRES_CREATE_TABLE,)),
    (2, (_POSTGRES_CREATE_SEQUENCE, _POSTGRES_SYNC_SEQUENCE)),
)

_SQLITE_CREATE_TABLE = """
CREATE TABLE IF NOT EXISTS service_leases (
    name TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    fencing_token INTEGER NOT NULL,
    expires_at REAL NOT NULL,
    updated_at REAL NOT NULL
)
"""

_SQLITE_CREATE_TOKEN_TABLE = """
CREATE TABLE IF NOT EXISTS service_lease_tokens (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    last_token INTEGER NOT NULL
)
"""


@dataclass(frozen=True)
class Lease:
    """A time-bounded, fenced leadership lease held by a service replica."""

    name: str
    owner_id: str
    fencing_token: int
    expires_at: float


@runtime_checkable
class LeaseCoordinator(Protocol):
    """Protocol for acquiring, renewing, releasing, and inspecting leases."""

    def try_acquire(
        self, name: str, owner_id: str, *, ttl_secs: float
    ) -> Lease | None:
        """Attempt to acquire or re-acquire ``name`` for ``owner_id``."""

    def renew(
        self,
        name: str,
        owner_id: str,
        *,
        fencing_token: int,
        ttl_secs: float,
    ) -> Lease | None:
        """Extend an active lease only if owner and fencing token still match."""

    def release(self, name: str, owner_id: str, *, fencing_token: int) -> bool:
        """Release a lease only if owner and fencing token still match."""

    def current(self, name: str) -> Lease | None:
        """Return the active (non-expired) lease for ``name``, if any."""


def _validate_non_empty(value: str, field_name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")


def _validate_ttl(ttl_secs: float) -> float:
    if (
        isinstance(ttl_secs, bool)
        or not isinstance(ttl_secs, (int, float))
        or not math.isfinite(ttl_secs)
        or ttl_secs <= 0
    ):
        raise ValueError("ttl_secs must be a positive finite number")
    return float(ttl_secs)


def _validate_fencing_token(fencing_token: int) -> int:
    if (
        isinstance(fencing_token, bool)
        or not isinstance(fencing_token, int)
        or fencing_token <= 0
    ):
        raise ValueError("fencing_token must be a positive integer")
    return fencing_token


def ensure_postgres_lease_schema(source: ConnectionSource) -> None:
    """Apply the PostgreSQL ``service_leases`` schema migrations."""
    apply_migrations(
        source,
        _POSTGRES_MIGRATIONS_TABLE,
        _POSTGRES_MIGRATIONS,
    )


class LocalLeaseCoordinator:
    """Thread-safe in-memory ``LeaseCoordinator``."""

    def __init__(self, *, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._leases: dict[str, Lease] = {}
        self._last_token = 0

    def try_acquire(
        self, name: str, owner_id: str, *, ttl_secs: float
    ) -> Lease | None:
        _validate_non_empty(name, "name")
        _validate_non_empty(owner_id, "owner_id")
        ttl = _validate_ttl(ttl_secs)
        with self._lock:
            now = float(self._clock())
            existing = self._leases.get(name)
            if existing is None:
                self._last_token += 1
                lease = Lease(
                    name=name,
                    owner_id=owner_id,
                    fencing_token=self._last_token,
                    expires_at=now + ttl,
                )
                self._leases[name] = lease
                return lease
            if existing.expires_at <= now or existing.owner_id == owner_id:
                self._last_token = max(self._last_token, existing.fencing_token)
                self._last_token += 1
                lease = Lease(
                    name=name,
                    owner_id=owner_id,
                    fencing_token=self._last_token,
                    expires_at=now + ttl,
                )
                self._leases[name] = lease
                return lease
            return None

    def renew(
        self,
        name: str,
        owner_id: str,
        *,
        fencing_token: int,
        ttl_secs: float,
    ) -> Lease | None:
        _validate_non_empty(name, "name")
        _validate_non_empty(owner_id, "owner_id")
        token = _validate_fencing_token(fencing_token)
        ttl = _validate_ttl(ttl_secs)
        with self._lock:
            now = float(self._clock())
            existing = self._leases.get(name)
            if (
                existing is None
                or existing.owner_id != owner_id
                or existing.fencing_token != token
                or existing.expires_at <= now
            ):
                return None
            renewed = Lease(
                name=name,
                owner_id=owner_id,
                fencing_token=token,
                expires_at=now + ttl,
            )
            self._leases[name] = renewed
            return renewed

    def release(self, name: str, owner_id: str, *, fencing_token: int) -> bool:
        _validate_non_empty(name, "name")
        _validate_non_empty(owner_id, "owner_id")
        token = _validate_fencing_token(fencing_token)
        with self._lock:
            existing = self._leases.get(name)
            if (
                existing is None
                or existing.owner_id != owner_id
                or existing.fencing_token != token
            ):
                return False
            del self._leases[name]
            return True

    def current(self, name: str) -> Lease | None:
        _validate_non_empty(name, "name")
        with self._lock:
            now = float(self._clock())
            existing = self._leases.get(name)
            if existing is None or existing.expires_at <= now:
                return None
            return existing


class SQLiteLeaseCoordinator:
    """SQLite-backed ``LeaseCoordinator`` using ``BEGIN IMMEDIATE`` locks."""

    def __init__(
        self,
        source: SQLiteSource,
        *,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._clock = clock
        self._path: str | None
        self._connector: Callable[[], sqlite3.Connection] | None
        self._memory_lock: threading.Lock | None = None
        self._memory_conn: sqlite3.Connection | None = None
        self._closed = False
        if callable(source):
            self._path = None
            self._connector = source
        elif isinstance(source, (str, Path)):
            path_str = str(source)
            if not path_str.strip():
                raise ValueError("SQLite database path must not be empty")
            self._path = path_str
            self._connector = None
            if path_str == ":memory:":
                self._memory_lock = threading.Lock()
                self._memory_conn = sqlite3.connect(
                    ":memory:", timeout=30.0, check_same_thread=False
                )
                self._memory_conn.execute("PRAGMA busy_timeout = 30000")
        else:
            raise ValueError("A SQLite path or connection factory is required")
        self._initialize()

    def close(self) -> None:
        """Close the coordinator and any persistent ``:memory:`` connection."""
        if self._memory_lock is not None:
            with self._memory_lock:
                self._closed = True
                if self._memory_conn is not None:
                    self._memory_conn.close()
                    self._memory_conn = None
            return
        self._closed = True

    def _connect(self) -> sqlite3.Connection:
        if self._closed:
            raise RuntimeError("SQLiteLeaseCoordinator is closed")
        if self._connector is not None:
            return self._connector()
        assert self._path is not None
        connection = sqlite3.connect(self._path, timeout=30.0)
        connection.execute("PRAGMA busy_timeout = 30000")
        return connection

    def _init_schema(self, connection: sqlite3.Connection) -> None:
        connection.execute(_SQLITE_CREATE_TABLE)
        connection.execute(_SQLITE_CREATE_TOKEN_TABLE)
        connection.execute(
            "INSERT OR IGNORE INTO service_lease_tokens (id, last_token) "
            "VALUES (1, COALESCE((SELECT MAX(fencing_token) "
            "FROM service_leases), 0))"
        )
        connection.execute(
            "UPDATE service_lease_tokens "
            "SET last_token = MAX(last_token, "
            "COALESCE((SELECT MAX(fencing_token) FROM service_leases), 0)) "
            "WHERE id = 1"
        )

    def _initialize(self) -> None:
        if self._memory_lock is not None:
            with self._immediate_tx() as connection:
                self._init_schema(connection)
            return
        if (
            self._path is not None
            and self._path != ":memory:"
            and not self._path.startswith("file:")
        ):
            Path(self._path).parent.mkdir(parents=True, exist_ok=True)
        connection = self._connect()
        try:
            if self._path is not None and self._path != ":memory:":
                connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("BEGIN IMMEDIATE")
            self._init_schema(connection)
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    @contextmanager
    def _immediate_tx(self) -> Iterator[sqlite3.Connection]:
        if self._memory_lock is not None:
            with self._memory_lock:
                if self._closed or self._memory_conn is None:
                    raise RuntimeError("SQLiteLeaseCoordinator is closed")
                connection = self._memory_conn
                try:
                    connection.execute("BEGIN IMMEDIATE")
                    yield connection
                    connection.commit()
                except BaseException:
                    connection.rollback()
                    raise
            return
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    @staticmethod
    def _allocate_token(
        connection: sqlite3.Connection, existing_token: int = 0
    ) -> int:
        row = connection.execute(
            "SELECT last_token FROM service_lease_tokens WHERE id = 1"
        ).fetchone()
        current_max = int(row[0]) if row is not None else 0
        new_token = max(current_max, existing_token) + 1
        connection.execute(
            "INSERT INTO service_lease_tokens (id, last_token) VALUES (1, ?) "
            "ON CONFLICT(id) DO UPDATE SET last_token = excluded.last_token",
            (new_token,),
        )
        return new_token

    def try_acquire(
        self, name: str, owner_id: str, *, ttl_secs: float
    ) -> Lease | None:
        _validate_non_empty(name, "name")
        _validate_non_empty(owner_id, "owner_id")
        ttl = _validate_ttl(ttl_secs)
        with self._immediate_tx() as connection:
            now = float(self._clock())
            expires_at = now + ttl
            row = connection.execute(
                "SELECT owner_id, fencing_token, expires_at "
                "FROM service_leases WHERE name = ?",
                (name,),
            ).fetchone()
            if row is None:
                new_token = self._allocate_token(connection)
                connection.execute(
                    "INSERT INTO service_leases "
                    "(name, owner_id, fencing_token, expires_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (name, owner_id, new_token, expires_at, now),
                )
                return Lease(
                    name=name,
                    owner_id=owner_id,
                    fencing_token=new_token,
                    expires_at=expires_at,
                )
            existing_owner = str(row[0])
            existing_token = int(row[1])
            existing_expires_at = float(row[2])
            if (
                existing_owner == ""
                or existing_expires_at <= now
                or existing_owner == owner_id
            ):
                new_token = self._allocate_token(connection, existing_token)
                connection.execute(
                    "UPDATE service_leases "
                    "SET owner_id = ?, fencing_token = ?, "
                    "expires_at = ?, updated_at = ? "
                    "WHERE name = ?",
                    (owner_id, new_token, expires_at, now, name),
                )
                return Lease(
                    name=name,
                    owner_id=owner_id,
                    fencing_token=new_token,
                    expires_at=expires_at,
                )
            return None

    def renew(
        self,
        name: str,
        owner_id: str,
        *,
        fencing_token: int,
        ttl_secs: float,
    ) -> Lease | None:
        _validate_non_empty(name, "name")
        _validate_non_empty(owner_id, "owner_id")
        token = _validate_fencing_token(fencing_token)
        ttl = _validate_ttl(ttl_secs)
        with self._immediate_tx() as connection:
            now = float(self._clock())
            expires_at = now + ttl
            cursor = connection.execute(
                "UPDATE service_leases "
                "SET expires_at = ?, updated_at = ? "
                "WHERE name = ? AND owner_id = ? "
                "AND fencing_token = ? AND expires_at > ?",
                (expires_at, now, name, owner_id, token, now),
            )
            if cursor.rowcount != 1:
                return None
            return Lease(
                name=name,
                owner_id=owner_id,
                fencing_token=token,
                expires_at=expires_at,
            )

    def release(self, name: str, owner_id: str, *, fencing_token: int) -> bool:
        _validate_non_empty(name, "name")
        _validate_non_empty(owner_id, "owner_id")
        token = _validate_fencing_token(fencing_token)
        with self._immediate_tx() as connection:
            now = float(self._clock())
            cursor = connection.execute(
                "UPDATE service_leases "
                "SET owner_id = '', expires_at = 0.0, updated_at = ? "
                "WHERE name = ? AND owner_id = ? AND fencing_token = ?",
                (now, name, owner_id, token),
            )
            return bool(cursor.rowcount and cursor.rowcount > 0)

    def current(self, name: str) -> Lease | None:
        _validate_non_empty(name, "name")
        if self._memory_lock is not None:
            with self._memory_lock:
                if self._closed or self._memory_conn is None:
                    raise RuntimeError("SQLiteLeaseCoordinator is closed")
                now = float(self._clock())
                row = self._memory_conn.execute(
                    "SELECT name, owner_id, fencing_token, expires_at "
                    "FROM service_leases "
                    "WHERE name = ? AND owner_id != '' AND expires_at > ?",
                    (name, now),
                ).fetchone()
        else:
            connection = self._connect()
            try:
                now = float(self._clock())
                row = connection.execute(
                    "SELECT name, owner_id, fencing_token, expires_at "
                    "FROM service_leases "
                    "WHERE name = ? AND owner_id != '' AND expires_at > ?",
                    (name, now),
                ).fetchone()
            finally:
                connection.close()
        if row is None:
            return None
        return Lease(
            name=str(row[0]),
            owner_id=str(row[1]),
            fencing_token=int(row[2]),
            expires_at=float(row[3]),
        )


class PostgresLeaseCoordinator:
    """PostgreSQL-backed ``LeaseCoordinator`` for multi-replica deployments."""

    def __init__(
        self,
        source: ConnectionSource,
        *,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._source = source
        self._clock = clock
        ensure_postgres_lease_schema(self._source)

    def try_acquire(
        self, name: str, owner_id: str, *, ttl_secs: float
    ) -> Lease | None:
        _validate_non_empty(name, "name")
        _validate_non_empty(owner_id, "owner_id")
        ttl = _validate_ttl(ttl_secs)
        now = float(self._clock())
        expires_at = now + ttl
        with transaction(self._source) as cursor:
            cursor.execute(
                "INSERT INTO service_leases "
                "(name, owner_id, fencing_token, expires_at, updated_at) "
                "VALUES (%s, %s, nextval('service_leases_token_seq'), %s, %s) "
                "ON CONFLICT (name) DO UPDATE SET "
                "owner_id = EXCLUDED.owner_id, "
                "fencing_token = GREATEST("
                "EXCLUDED.fencing_token, service_leases.fencing_token + 1"
                "), "
                "expires_at = EXCLUDED.expires_at, "
                "updated_at = EXCLUDED.updated_at "
                "WHERE service_leases.owner_id = '' "
                "OR service_leases.expires_at <= %s "
                "OR service_leases.owner_id = %s "
                "RETURNING name, owner_id, fencing_token, expires_at",
                (name, owner_id, expires_at, now, now, owner_id),
            )
            row = cursor.fetchone()
        if row is None:
            return None
        return Lease(
            name=str(row["name"]),
            owner_id=str(row["owner_id"]),
            fencing_token=int(row["fencing_token"]),
            expires_at=float(row["expires_at"]),
        )

    def renew(
        self,
        name: str,
        owner_id: str,
        *,
        fencing_token: int,
        ttl_secs: float,
    ) -> Lease | None:
        _validate_non_empty(name, "name")
        _validate_non_empty(owner_id, "owner_id")
        token = _validate_fencing_token(fencing_token)
        ttl = _validate_ttl(ttl_secs)
        now = float(self._clock())
        expires_at = now + ttl
        with transaction(self._source) as cursor:
            cursor.execute(
                "UPDATE service_leases "
                "SET expires_at = %s, updated_at = %s "
                "WHERE name = %s AND owner_id = %s "
                "AND fencing_token = %s AND expires_at > %s "
                "RETURNING name, owner_id, fencing_token, expires_at",
                (expires_at, now, name, owner_id, token, now),
            )
            row = cursor.fetchone()
        if row is None:
            return None
        return Lease(
            name=str(row["name"]),
            owner_id=str(row["owner_id"]),
            fencing_token=int(row["fencing_token"]),
            expires_at=float(row["expires_at"]),
        )

    def release(self, name: str, owner_id: str, *, fencing_token: int) -> bool:
        _validate_non_empty(name, "name")
        _validate_non_empty(owner_id, "owner_id")
        token = _validate_fencing_token(fencing_token)
        now = float(self._clock())
        with transaction(self._source) as cursor:
            cursor.execute(
                "UPDATE service_leases "
                "SET owner_id = '', expires_at = 0.0, updated_at = %s "
                "WHERE name = %s AND owner_id = %s AND fencing_token = %s",
                (now, name, owner_id, token),
            )
            return bool(cursor.rowcount and cursor.rowcount > 0)

    def current(self, name: str) -> Lease | None:
        _validate_non_empty(name, "name")
        now = float(self._clock())
        with transaction(self._source) as cursor:
            cursor.execute(
                "SELECT name, owner_id, fencing_token, expires_at "
                "FROM service_leases "
                "WHERE name = %s AND owner_id != '' AND expires_at > %s",
                (name, now),
            )
            row = cursor.fetchone()
        if row is None:
            return None
        return Lease(
            name=str(row["name"]),
            owner_id=str(row["owner_id"]),
            fencing_token=int(row["fencing_token"]),
            expires_at=float(row["expires_at"]),
        )
