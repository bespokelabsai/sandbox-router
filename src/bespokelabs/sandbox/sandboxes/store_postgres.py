"""PostgreSQL stores shared by several service instances.

``PostgresAuthorityStore`` holds organizations, API keys, and audit records:
the part of the control-plane store the hosted-job path needs.
``PostgresSandboxRecordStore`` holds sandbox records, their lifecycle
transitions, and the supervision claims instances race for. Key digests and
request fingerprints use the same keyed scheme as the SQLite store, so a
deployment keeps its pepper when it changes databases. Dashboard-session,
policy, attachment, execution, and billing tables are not provided here.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Any

from bespokelabs.sandbox.common.postgres import (
    ConnectionSource,
    apply_migrations,
    sql_module,
    transaction,
)
from bespokelabs.sandbox.common.usage import (
    DEFAULT_USAGE_LIMIT,
    validate_usage_list_args,
)

from .accounting import LifecycleAccounting
from .attachments import (
    AttachmentConflict,
    AttachmentDescriptor,
    AttachmentError,
    AttachmentRecord,
    InvalidDescriptor,
    SandboxAuthority,
)
from .costs import sandbox_detail_from_rows, summarize_cost_rows
from .errors import (
    AuthenticationError,
    ConflictError,
    NotFoundError,
    PolicyDeniedError,
)
from .executions import (
    agent_run_from_row,
    replay_cached_execution,
    replay_claimed_execution,
    summarize_agent_runs,
    validate_agent_grouping,
)
from .labels import labels_match
from .models import (
    AlertConfiguration,
    CostSummary,
    IssuedAPIKey,
    OrganizationPolicy,
    Principal,
    RetentionPolicy,
    SandboxRecord,
)
from .policy import (
    normalized_policy_values,
    policy_from_row,
    policy_violation,
    spend_window_starts,
    sum_amounts,
)
from .security import redact_payload, sanitize_execution_response
from .store import (
    _LIFECYCLE_ISSUE_TYPES,
    SQLiteStore,
    _classify_lifecycle_issues,
    _elapsed_suspended_secs,
    _id,
    _lifecycle_issue_item,
    _normalize_expiration,
    _now,
    _parse_time_bound,
    api_key_digest,
    request_fingerprint,
    session_csrf_value,
    snapshot_from_row,
)

_JOURNAL = "authority_schema_migrations"
# Arbitrary fixed key for the advisory lock that serializes organization seeding.
_ORGANIZATION_LOCK = 0x6F72675F73656564

_MIGRATIONS = (
    (
        1,
        (
            """CREATE TABLE organizations (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                created_at TEXT NOT NULL
            )""",
            """CREATE TABLE api_keys (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                name TEXT NOT NULL,
                key_prefix TEXT NOT NULL,
                key_digest TEXT NOT NULL UNIQUE,
                scopes_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_used_at TEXT,
                expires_at TEXT,
                revoked_at TEXT
            )""",
            "CREATE INDEX api_keys_org_idx ON api_keys(organization_id)",
            # No web-session table exists here, so session_id is not a reference.
            """CREATE TABLE audit_log (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                api_key_id TEXT REFERENCES api_keys(id),
                session_id TEXT,
                action TEXT NOT NULL,
                resource_type TEXT,
                resource_id TEXT,
                outcome TEXT NOT NULL,
                details_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )""",
            "CREATE INDEX audit_log_org_created_idx "
            "ON audit_log(organization_id, created_at DESC)",
        ),
    ),
)


class PostgresAuthorityStore:
    """Organization and API-key authority shared by every service instance."""

    def __init__(
        self, connections: ConnectionSource, *, key_pepper: str
    ) -> None:
        if not key_pepper:
            raise ValueError("key_pepper must not be empty")
        self._connections = connections
        self._pepper = key_pepper.encode()
        apply_migrations(connections, _JOURNAL, _MIGRATIONS)

    def ping(self) -> None:
        """Verify database readiness with a lightweight read query."""
        with transaction(self._connections) as cursor:
            cursor.execute("SELECT 1")
            cursor.fetchone()

    def create_organization(self, name: str) -> dict[str, str]:
        name = name.strip()
        if not name:
            raise ValueError("organization name must not be empty")
        organization_id = _id("org")
        created_at = _now()
        with transaction(self._connections) as cursor:
            cursor.execute(
                "INSERT INTO organizations(id, name, created_at) "
                "VALUES (%s, %s, %s)",
                (organization_id, name, created_at),
            )
        return {
            "id": organization_id,
            "name": name,
            "created_at": created_at,
        }

    def ensure_organization(self, name: str) -> dict[str, str]:
        """Return the oldest organization with this name, creating it if absent."""
        name = name.strip()
        if not name:
            raise ValueError("organization name must not be empty")
        with transaction(self._connections) as cursor:
            # Names are not unique, so serialize concurrent callers explicitly.
            cursor.execute(
                "SELECT pg_advisory_xact_lock(%s)", (_ORGANIZATION_LOCK,)
            )
            cursor.execute(
                "SELECT id, name, created_at FROM organizations "
                "WHERE name = %s ORDER BY created_at, id LIMIT 1",
                (name,),
            )
            row = cursor.fetchone()
            if row is not None:
                return dict(row)
            organization = {
                "id": _id("org"),
                "name": name,
                "created_at": _now(),
            }
            cursor.execute(
                "INSERT INTO organizations(id, name, created_at) "
                "VALUES (%s, %s, %s)",
                tuple(organization.values()),
            )
        return organization

    def issue_api_key(
        self,
        organization_id: str,
        *,
        name: str,
        scopes: Iterable[str] = ("*",),
        expires_at: str | None = None,
    ) -> IssuedAPIKey:
        name = name.strip()
        if not name:
            raise ValueError("API-key name must not be empty")
        normalized_scopes = tuple(sorted(set(scopes)))
        if not normalized_scopes:
            raise ValueError("at least one API-key scope is required")
        secret = "bsk_live_" + secrets.token_urlsafe(32)
        prefix = secret[:17]
        key_id = _id("key")
        created_at = _now()
        expires_at = _normalize_expiration(expires_at)
        from psycopg import IntegrityError

        try:
            with transaction(self._connections) as cursor:
                cursor.execute(
                    """INSERT INTO api_keys(
                        id, organization_id, name, key_prefix, key_digest,
                        scopes_json, created_at, expires_at
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
                    (
                        key_id,
                        organization_id,
                        name,
                        prefix,
                        api_key_digest(self._pepper, secret),
                        json.dumps(normalized_scopes),
                        created_at,
                        expires_at,
                    ),
                )
        except IntegrityError as exc:
            raise NotFoundError("organization not found") from exc
        return IssuedAPIKey(
            id=key_id,
            organization_id=organization_id,
            name=name,
            prefix=prefix,
            scopes=normalized_scopes,
            secret=secret,
            created_at=created_at,
        )

    def list_api_keys(self, organization_id: str) -> list[dict]:
        """List key metadata for one organization; secrets are never stored."""
        with transaction(self._connections) as cursor:
            cursor.execute(
                "SELECT id, name, key_prefix, scopes_json, created_at, "
                "last_used_at, expires_at, revoked_at FROM api_keys "
                "WHERE organization_id = %s ORDER BY created_at",
                (organization_id,),
            )
            rows = cursor.fetchall()
        return [
            {
                "id": row["id"],
                "name": row["name"],
                "prefix": row["key_prefix"],
                "scopes": json.loads(row["scopes_json"]),
                "created_at": row["created_at"],
                "last_used_at": row["last_used_at"],
                "expires_at": row["expires_at"],
                "revoked_at": row["revoked_at"],
            }
            for row in rows
        ]

    def authenticate(
        self, secret: str, *, timestamp: str | None = None
    ) -> Principal:
        if not secret.startswith("bsk_live_"):
            raise AuthenticationError("invalid API key")
        now_iso = _normalize_expiration(timestamp) if timestamp else _now()
        with transaction(self._connections) as cursor:
            cursor.execute(
                "SELECT id, organization_id, scopes_json, expires_at, "
                "revoked_at FROM api_keys WHERE key_digest = %s",
                (api_key_digest(self._pepper, secret),),
            )
            row = cursor.fetchone()
            if row is None or row["revoked_at"] is not None:
                raise AuthenticationError("invalid API key")
            if row["expires_at"] and row["expires_at"] <= now_iso:
                raise AuthenticationError("API key has expired")
            cursor.execute(
                "UPDATE api_keys SET last_used_at = %s WHERE id = %s",
                (now_iso, row["id"]),
            )
        return Principal(
            organization_id=row["organization_id"],
            api_key_id=row["id"],
            scopes=frozenset(json.loads(row["scopes_json"])),
        )

    def record_audit(
        self,
        organization_id: str,
        *,
        action: str,
        outcome: str,
        created_at: str,
        api_key_id: str | None = None,
        session_id: str | None = None,
        resource_type: str | None = None,
        resource_id: str | None = None,
        details: dict | None = None,
    ) -> str:
        """Append a redacted audit record; no update API is exposed."""
        audit_id = _id("aud")
        safe_details = redact_payload(details or {})
        fk_key_id = (
            None
            if api_key_id is None or api_key_id.startswith("tok:")
            else api_key_id
        )
        if api_key_id is not None and fk_key_id is None:
            safe_details = dict(safe_details)
            safe_details.setdefault("actor_token_id", api_key_id)
        with transaction(self._connections) as cursor:
            cursor.execute(
                """INSERT INTO audit_log(
                   id, organization_id, api_key_id, session_id, action,
                   resource_type, resource_id, outcome, details_json,
                   created_at)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                (
                    audit_id,
                    organization_id,
                    fk_key_id,
                    session_id,
                    action,
                    resource_type,
                    resource_id,
                    outcome,
                    json.dumps(safe_details, sort_keys=True),
                    created_at,
                ),
            )
        return audit_id


_ATTACHMENT_JOURNAL = "attachment_schema_migrations"

_ATTACHMENT_MIGRATIONS = (
    (
        1,
        (
            """CREATE TABLE cp_runtime_attachments_v1 (
                organization_id TEXT NOT NULL,
                sandbox_id TEXT NOT NULL,
                generation BIGINT NOT NULL CHECK(generation > 0),
                version BIGINT NOT NULL CHECK(version > 0),
                descriptor_json TEXT,
                PRIMARY KEY (organization_id, sandbox_id)
            )""",
            """CREATE TABLE cp_provider_bindings_v1 (
                id TEXT PRIMARY KEY,
                version BIGINT NOT NULL,
                backend TEXT NOT NULL,
                account_scope TEXT NOT NULL,
                metadata_digest TEXT NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('active', 'revoked'))
            )""",
        ),
    ),
)


class PostgresAttachmentRepository:
    """PostgreSQL ``AttachmentStorage``, on the database that holds sandboxes.

    The transaction handle is a cursor inside one transaction. SQLite gets
    its consistency from a database-wide write lock; here each read takes the
    lock that keeps what it read from changing until the transaction ends:

    - ``load_authority`` share-locks the sandbox row, so no lifecycle
      transition (all of which lock that row) can commit in between;
    - ``load``, ``publish`` and ``invalidate`` take a transaction-scoped
      advisory lock for the sandbox, which serializes them even before an
      attachment row exists;
    - ``load_binding`` share-locks the binding row against revocation and
      replacement.

    Locks are always taken in that order. A deadlock, serialization failure
    or lock timeout is reported as ``AttachmentConflict``, like a busy SQLite
    database.
    """

    def __init__(self, connections: ConnectionSource) -> None:
        self._connections = connections

    def initialize(self) -> None:
        apply_migrations(
            self._connections,
            _ATTACHMENT_JOURNAL,
            _ATTACHMENT_MIGRATIONS,
            requires_table="sandboxes",
            missing_message=(
                "Runtime attachments require the sandbox record database"
            ),
        )

    @contextmanager
    def transaction(self, connection: Any = None) -> Iterator[Any]:
        from psycopg import errors
        from psycopg.pq import TransactionStatus

        retryable = (
            errors.DeadlockDetected,
            errors.SerializationFailure,
            errors.LockNotAvailable,
        )
        try:
            if connection is not None:
                status = connection.connection.info.transaction_status
                if status != TransactionStatus.INTRANS:
                    raise AttachmentError(
                        "Caller connection requires an active transaction."
                    )
                yield connection
                return
            with transaction(self._connections) as cursor:
                yield cursor
        except retryable:
            raise AttachmentConflict(
                "Attachment transaction must be retried."
            ) from None

    @staticmethod
    def _lock(connection: Any, organization_id: str, sandbox_id: str) -> None:
        key = hashlib.sha256(
            f"attachment\0{organization_id}\0{sandbox_id}".encode()
        ).digest()[:8]
        connection.execute(
            "SELECT pg_advisory_xact_lock(%s)",
            (int.from_bytes(key, "big", signed=True),),
        )

    def load_authority(
        self, organization_id: str, sandbox_id: str, *, connection: Any
    ) -> SandboxAuthority:
        """Load the authoritative sandbox row and hold it against transitions."""
        connection.execute(
            """SELECT organization_id, id, backend, status, version,
                      provider_resource_id
               FROM sandboxes WHERE organization_id=%s AND id=%s FOR SHARE""",
            (organization_id, sandbox_id),
        )
        row = connection.fetchone()
        if row is None:
            raise AttachmentError("Sandbox is unavailable for this scope.")
        return SandboxAuthority(
            row["organization_id"],
            row["id"],
            row["backend"],
            row["status"],
            row["version"],
            row["provider_resource_id"],
        )

    def load_binding(self, binding_id: str, *, connection: Any) -> tuple | None:
        """Return ``(version, backend, account_scope, digest, state)``."""
        connection.execute(
            """SELECT version, backend, account_scope, metadata_digest, state
               FROM cp_provider_bindings_v1 WHERE id=%s FOR SHARE""",
            (binding_id,),
        )
        row = connection.fetchone()
        return tuple(row.values()) if row is not None else None

    def save_binding(
        self, binding_id: str, metadata: tuple, *, connection: Any
    ) -> None:
        """Record a binding as active; never accept an older or altered one.

        One statement decides, so instances that configure the same binding
        at the same time cannot replace a newer version with an older one.
        """
        connection.execute(
            """INSERT INTO cp_provider_bindings_v1 AS b
                   (id, version, backend, account_scope, metadata_digest, state)
               VALUES (%s, %s, %s, %s, %s, 'active')
               ON CONFLICT (id) DO UPDATE SET version=excluded.version,
                   backend=excluded.backend,
                   account_scope=excluded.account_scope,
                   metadata_digest=excluded.metadata_digest, state='active'
               WHERE b.version < excluded.version
                  OR (b.version = excluded.version
                      AND b.backend = excluded.backend
                      AND b.account_scope = excluded.account_scope
                      AND b.metadata_digest = excluded.metadata_digest
                      AND b.state = 'active')""",
            (binding_id, *metadata),
        )
        if connection.rowcount != 1:
            raise AttachmentError("Binding authority requires a newer version.")

    def revoke_binding(self, binding_id: str, *, connection: Any) -> None:
        connection.execute(
            "UPDATE cp_provider_bindings_v1 SET state='revoked' WHERE id=%s",
            (binding_id,),
        )

    def load(
        self, organization_id: str, sandbox_id: str, *, connection: Any
    ) -> AttachmentRecord:
        self._lock(connection, organization_id, sandbox_id)
        connection.execute(
            """SELECT generation, version, descriptor_json
               FROM cp_runtime_attachments_v1
               WHERE organization_id=%s AND sandbox_id=%s""",
            (organization_id, sandbox_id),
        )
        row = connection.fetchone()
        if row is None:
            return AttachmentRecord(organization_id, sandbox_id)
        return AttachmentRecord(
            organization_id,
            sandbox_id,
            row["generation"],
            row["version"],
            AttachmentDescriptor.from_json(row["descriptor_json"])
            if row["descriptor_json"] is not None
            else None,
        )

    def _write(
        self,
        connection: Any,
        organization_id: str,
        sandbox_id: str,
        generation: int,
        version: int,
        descriptor_json: str | None,
    ) -> None:
        connection.execute(
            """INSERT INTO cp_runtime_attachments_v1
                   (organization_id, sandbox_id, generation, version,
                    descriptor_json)
               VALUES (%s, %s, %s, %s, %s)
               ON CONFLICT (organization_id, sandbox_id) DO UPDATE SET
                   generation=excluded.generation, version=excluded.version,
                   descriptor_json=excluded.descriptor_json""",
            (organization_id, sandbox_id, generation, version, descriptor_json),
        )

    def publish(
        self,
        organization_id: str,
        sandbox_id: str,
        descriptor: AttachmentDescriptor,
        *,
        expected_generation: int,
        connection: Any = None,
    ) -> AttachmentRecord:
        # Round-trip validation also rejects accidental descriptor subclasses.
        if type(descriptor) is not AttachmentDescriptor:
            raise InvalidDescriptor("Invalid attachment descriptor.")
        if type(expected_generation) is not int or expected_generation < 0:
            raise AttachmentConflict("Invalid expected attachment generation.")
        encoded = descriptor.to_json()
        AttachmentDescriptor.from_json(encoded)
        with self.transaction(connection) as conn:
            current = self.load(organization_id, sandbox_id, connection=conn)
            if current.generation != expected_generation:
                raise AttachmentConflict("Attachment generation changed.")
            if current.descriptor == descriptor:
                return current
            generation, version = current.generation + 1, current.version + 1
            self._write(
                conn, organization_id, sandbox_id, generation, version, encoded
            )
            return AttachmentRecord(
                organization_id, sandbox_id, generation, version, descriptor
            )

    def invalidate(
        self,
        organization_id: str,
        sandbox_id: str,
        *,
        expected_generation: int | None = None,
        connection: Any = None,
    ) -> bool:
        """Tombstone in the lifecycle transaction, optionally generation-CAS."""
        if expected_generation is not None and (
            type(expected_generation) is not int or expected_generation < 0
        ):
            raise AttachmentConflict("Invalid expected attachment generation.")
        with self.transaction(connection) as conn:
            self._lock(conn, organization_id, sandbox_id)
            # Invalidation must work even if a descriptor was corrupted. Read
            # only CAS metadata, never decode a soon-to-be-discarded document.
            conn.execute(
                """SELECT generation, version FROM cp_runtime_attachments_v1
                   WHERE organization_id=%s AND sandbox_id=%s""",
                (organization_id, sandbox_id),
            )
            row = conn.fetchone()
            generation, version = (
                (row["generation"], row["version"]) if row else (0, 0)
            )
            if (
                expected_generation is not None
                and generation != expected_generation
            ):
                return False
            self._write(
                conn,
                organization_id,
                sandbox_id,
                generation + 1,
                version + 1,
                None,
            )
            return True


_SANDBOX_JOURNAL = "sandbox_schema_migrations"

# Timestamps are ISO-8601 text, as in the SQLite store, and are compared as
# text. COLLATE "C" makes that comparison bytewise whatever the database's
# locale, which is what orders them correctly.
_SANDBOX_MIGRATIONS = (
    (
        1,
        (
            """CREATE TABLE sandboxes (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                backend TEXT NOT NULL,
                status TEXT NOT NULL,
                config_json TEXT NOT NULL,
                labels_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT COLLATE "C" NOT NULL,
                destroyed_at TEXT COLLATE "C",
                error TEXT,
                idempotency_key TEXT,
                request_fingerprint TEXT,
                provider_resource_id TEXT,
                latest_error_json TEXT,
                retry_status TEXT NOT NULL DEFAULT 'not_applicable',
                cleanup_status TEXT,
                requested_at TEXT COLLATE "C",
                provisioning_at TEXT COLLATE "C",
                running_at TEXT COLLATE "C",
                stopping_at TEXT COLLATE "C",
                terminated_at TEXT COLLATE "C",
                failed_at TEXT COLLATE "C",
                last_provider_observed_at TEXT COLLATE "C",
                hourly_rate_usd TEXT NOT NULL DEFAULT '0',
                currency TEXT NOT NULL DEFAULT 'USD',
                pricing_source TEXT NOT NULL DEFAULT 'bundled',
                cost_state TEXT NOT NULL DEFAULT 'estimated',
                provider_missing INTEGER NOT NULL DEFAULT 0,
                creator_api_key_id TEXT REFERENCES api_keys(id),
                version BIGINT NOT NULL DEFAULT 1,
                expires_at TEXT COLLATE "C",
                terminated_by_api_key_id TEXT REFERENCES api_keys(id),
                termination_reason TEXT,
                supervision_owner TEXT,
                supervision_claimed_at TEXT COLLATE "C",
                supervision_reason TEXT,
                resource_hold INTEGER NOT NULL DEFAULT 0
                    CHECK(resource_hold IN (0, 1)),
                last_activity_at TEXT COLLATE "C",
                idle_timeout_secs INTEGER,
                UNIQUE(organization_id, idempotency_key)
            )""",
            "CREATE INDEX sandboxes_org_status_idx "
            "ON sandboxes(organization_id, status, created_at)",
            "CREATE INDEX sandboxes_expiry_idx ON sandboxes(expires_at, status)",
            """CREATE TABLE sandbox_creation_attempts (
                id TEXT PRIMARY KEY,
                sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
                attempt_number INTEGER NOT NULL,
                status TEXT NOT NULL,
                error_json TEXT,
                retry_status TEXT NOT NULL,
                cleanup_status TEXT,
                provider_resource_id TEXT,
                started_at TEXT COLLATE "C" NOT NULL,
                completed_at TEXT COLLATE "C",
                UNIQUE(sandbox_id, attempt_number)
            )""",
            """CREATE TABLE orphan_cleanups (
                backend TEXT NOT NULL,
                provider_resource_id TEXT NOT NULL,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                status TEXT NOT NULL,
                observed_at TEXT COLLATE "C" NOT NULL,
                completed_at TEXT COLLATE "C",
                claimed_at TEXT COLLATE "C",
                claim_id TEXT,
                PRIMARY KEY(backend, provider_resource_id)
            )""",
        ),
    ),
    (
        2,
        (
            """CREATE TABLE sandbox_snapshots (
                backend TEXT NOT NULL,
                snapshot_id TEXT NOT NULL,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
                kind TEXT,
                created_at TEXT COLLATE "C" NOT NULL,
                PRIMARY KEY(backend, snapshot_id)
            )""",
            "CREATE INDEX sandbox_snapshots_org_idx "
            "ON sandbox_snapshots(organization_id, created_at)",
        ),
    ),
    (
        3,
        (
            "ALTER TABLE sandboxes ADD COLUMN IF NOT EXISTS provider_uid TEXT",
            "ALTER TABLE sandboxes ADD COLUMN IF NOT EXISTS desired_state TEXT NOT NULL DEFAULT 'running'",
            "UPDATE sandboxes SET desired_state = 'terminated' "
            "WHERE status IN ('stopping', 'destroyed', 'terminated') "
            "OR (status = 'failed' AND stopping_at IS NOT NULL)",
            "ALTER TABLE sandboxes ADD COLUMN IF NOT EXISTS observed_state TEXT",
            "ALTER TABLE sandboxes ADD COLUMN IF NOT EXISTS incarnation_id TEXT",
            "ALTER TABLE sandbox_creation_attempts ADD COLUMN IF NOT EXISTS incarnation_id TEXT",
            "CREATE INDEX IF NOT EXISTS sandbox_creation_attempts_incarnation_idx "
            "ON sandbox_creation_attempts(incarnation_id)",
            """CREATE TABLE IF NOT EXISTS orphan_quarantine (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                backend TEXT NOT NULL,
                provider_resource_id TEXT NOT NULL,
                classification TEXT NOT NULL
                    CHECK(classification IN ('verified_orphan', 'response_loss', 'ambiguous')),
                reason TEXT NOT NULL,
                sandbox_id TEXT,
                incarnation_id TEXT,
                provenance_status TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'quarantined'
                    CHECK(status IN ('quarantined', 'terminating', 'resolved_terminated', 'resolved_dismissed')),
                first_seen_at TEXT COLLATE "C" NOT NULL,
                last_seen_at TEXT COLLATE "C" NOT NULL,
                operator_evidence TEXT,
                resolved_by_api_key_id TEXT REFERENCES api_keys(id),
                resolved_at TEXT COLLATE "C",
                claim_token TEXT,
                UNIQUE(backend, provider_resource_id)
            )""",
            "CREATE INDEX IF NOT EXISTS orphan_quarantine_org_status_idx "
            "ON orphan_quarantine(organization_id, status, last_seen_at)",
        ),
    ),
    (
        4,
        (
            "ALTER TABLE sandboxes "
            "ADD COLUMN IF NOT EXISTS change_seq BIGINT NOT NULL DEFAULT 0",
            "ALTER TABLE sandboxes ADD COLUMN IF NOT EXISTS owner_ref TEXT",
            "ALTER TABLE sandboxes ADD COLUMN IF NOT EXISTS approval_id TEXT",
            "CREATE SEQUENCE IF NOT EXISTS sandbox_change_seq",
            """WITH ranked AS (
                SELECT id, row_number() OVER (ORDER BY created_at, id) AS seq
                FROM sandboxes
                WHERE change_seq = 0
            )
            UPDATE sandboxes s SET change_seq = r.seq
            FROM ranked r WHERE s.id = r.id""",
            """SELECT setval(
                'sandbox_change_seq',
                GREATEST(COALESCE((SELECT MAX(change_seq) FROM sandboxes), 0), 1),
                COALESCE((SELECT MAX(change_seq) FROM sandboxes), 0) > 0
            )""",
            "CREATE INDEX IF NOT EXISTS idx_sandboxes_org_change_seq "
            "ON sandboxes(organization_id, change_seq, id)",
        ),
    ),
    (
        5,
        (
            "CREATE INDEX IF NOT EXISTS sandboxes_approval_idx "
            "ON sandboxes(organization_id, approval_id) "
            "WHERE approval_id IS NOT NULL",
        ),
    ),
    (
        6,
        (
            'ALTER TABLE sandboxes ADD COLUMN IF NOT EXISTS suspended_at TEXT COLLATE "C"',
            "ALTER TABLE sandboxes ADD COLUMN IF NOT EXISTS suspended_secs "
            "DOUBLE PRECISION NOT NULL DEFAULT 0.0",
        ),
    ),
)

# Complete statements, repeated rather than assembled from parts.
_SANDBOX_BY_ID = """
    SELECT s.*,
           (SELECT COUNT(*) FROM sandbox_creation_attempts a
            WHERE a.sandbox_id = s.id) AS attempt_count,
           (SELECT name FROM api_keys k
            WHERE k.id = s.creator_api_key_id) AS creator_api_key_name,
           (SELECT name FROM api_keys k
            WHERE k.id = s.terminated_by_api_key_id) AS terminated_by_api_key_name
    FROM sandboxes s
    WHERE s.id=%s
"""

_SANDBOX_BY_TENANT_AND_ID = """
    SELECT s.*,
           (SELECT COUNT(*) FROM sandbox_creation_attempts a
            WHERE a.sandbox_id = s.id) AS attempt_count,
           (SELECT name FROM api_keys k
            WHERE k.id = s.creator_api_key_id) AS creator_api_key_name,
           (SELECT name FROM api_keys k
            WHERE k.id = s.terminated_by_api_key_id) AS terminated_by_api_key_name
    FROM sandboxes s
    WHERE s.id=%s AND s.organization_id=%s
"""

_SANDBOXES_BY_TENANT = """
    SELECT s.*,
           (SELECT COUNT(*) FROM sandbox_creation_attempts a
            WHERE a.sandbox_id = s.id) AS attempt_count,
           (SELECT name FROM api_keys k
            WHERE k.id = s.creator_api_key_id) AS creator_api_key_name,
           (SELECT name FROM api_keys k
            WHERE k.id = s.terminated_by_api_key_id) AS terminated_by_api_key_name
    FROM sandboxes s
    WHERE s.organization_id=%s ORDER BY s.created_at DESC
"""

_ACCRUABLE_SANDBOXES_BY_TENANT = """
    SELECT s.*,
           (SELECT COUNT(*) FROM sandbox_creation_attempts a
            WHERE a.sandbox_id = s.id) AS attempt_count,
           (SELECT name FROM api_keys k
            WHERE k.id = s.creator_api_key_id) AS creator_api_key_name,
           (SELECT name FROM api_keys k
            WHERE k.id = s.terminated_by_api_key_id) AS terminated_by_api_key_name
    FROM sandboxes s
    WHERE s.organization_id=%s
      AND (
          s.status IN ('creating', 'running', 'stopping')
          OR s.resource_hold = 1
      )
    ORDER BY s.created_at DESC
"""

_UNSUPPORTED = (
    "{} not stored in PostgreSQL yet; see docs/CONTROL_PLANE_OPERATIONS.md"
)


class PostgresSandboxRecordStore:
    """Sandbox records and supervision claims, safe for several instances.

    Build it on the database a ``PostgresAuthorityStore`` owns, with the same
    ``key_pepper``. Every transition is one transaction that locks the
    sandbox's row, so instances never apply conflicting transitions, and a
    claim skips rows another instance is deciding (``FOR UPDATE SKIP
    LOCKED``), so two instances never claim the same sandbox. Connections are
    expected at the default READ COMMITTED level.

    Runtime-attachment descriptors live in ``attachment_repository`` on the
    same database: a descriptor is published in the creation transaction and
    invalidated in the transaction of every transition that stops a sandbox.
    Organization policies are stored by ``PostgresStore``; on its own this
    class refuses ``enforce_policy`` rather than ignoring it.
    """

    _stores_policies = False

    def __init__(
        self, connections: ConnectionSource, *, key_pepper: str
    ) -> None:
        if not key_pepper:
            raise ValueError("key_pepper must not be empty")
        self._connections = connections
        self._pepper = key_pepper.encode()
        apply_migrations(
            connections,
            _SANDBOX_JOURNAL,
            _SANDBOX_MIGRATIONS,
            requires_table="organizations",
            missing_message=(
                "Sandbox records require the organization authority database"
            ),
        )
        self.attachment_repository = PostgresAttachmentRepository(connections)
        self.attachment_repository.initialize()

    def _invalidate_attachment(self, cursor: Any, sandbox_id: str) -> None:
        """Tombstone the descriptor in the transition's own transaction."""
        cursor.execute(
            "SELECT organization_id FROM sandboxes WHERE id=%s", (sandbox_id,)
        )
        row = cursor.fetchone()
        if row is not None:
            self.attachment_repository.invalidate(
                row["organization_id"], sandbox_id, connection=cursor
            )

    @staticmethod
    def _load(
        cursor: Any, sandbox_id: str, organization_id: str | None = None
    ) -> SandboxRecord:
        """Load one record, tenant-scoped when an organization is given."""
        if organization_id is None:
            cursor.execute(_SANDBOX_BY_ID, (sandbox_id,))
        else:
            cursor.execute(
                _SANDBOX_BY_TENANT_AND_ID, (sandbox_id, organization_id)
            )
        row = cursor.fetchone()
        if row is None:
            raise NotFoundError("sandbox not found")
        return SQLiteStore._sandbox_from_row(row)

    def claim_sandbox_creation(
        self,
        organization_id: str,
        backend: str,
        config: dict,
        *,
        idempotency_key: str | None = None,
        request_payload: dict | None = None,
        timestamp: str | None = None,
        hourly_rate_usd: Decimal = Decimal("0"),
        currency: str = "USD",
        pricing_source: str = "bundled",
        creator_api_key_id: str | None = None,
        enforce_policy: bool = False,
        labels: dict[str, str] | None = None,
        incarnation_id: str | None = None,
        owner_ref: str | None = None,
        approval_id: str | None = None,
        account: str | None = None,
        max_total_concurrent_sandboxes: int | None = None,
        max_account_concurrent_sandboxes: int | None = None,
    ) -> tuple[SandboxRecord, bool]:
        """Atomically claim a logical create and its first provider attempt.

        Returns ``(record, claimed)``. A repeated key returns the existing
        record with ``claimed=False`` and never starts another attempt, also
        when two instances send the same key at once.
        """
        if (
            account is not None
            or max_total_concurrent_sandboxes is not None
            or max_account_concurrent_sandboxes is not None
        ):
            raise NotImplementedError(
                "Multi-account and service-wide sandbox capacity caps are not "
                "yet implemented for the PostgreSQL store."
            )
        if enforce_policy and not self._stores_policies:
            # Also for a replayed key: never claim to have enforced a policy.
            raise NotImplementedError(
                _UNSUPPORTED.format("Organization policies are")
            )
        timestamp = timestamp or _now()
        sandbox_id = _id("sbx")
        incarnation_token = incarnation_id or _id("inc")
        fingerprint = request_fingerprint(
            self._pepper,
            request_payload
            if request_payload is not None
            else {"backend": backend, **config},
        )
        idle_timeout_secs = config.get("idle_timeout_secs")
        requested_timeout = config.get("timeout_secs")
        expires_at = None
        if requested_timeout is not None:
            expires_at = (
                datetime.fromisoformat(timestamp)
                + timedelta(seconds=int(requested_timeout))
            ).isoformat()
        with transaction(self._connections) as cursor:
            cursor.execute(
                "SELECT 1 FROM organizations WHERE id=%s", (organization_id,)
            )
            if cursor.fetchone() is None:
                raise NotFoundError("organization not found")
            denied = None
            if enforce_policy:
                # One creation at a time per organization, on every instance:
                # the limits below are checked against a count that cannot
                # change before this transaction ends.
                self._lock_organization_policy(cursor, organization_id)
                replayed = False
                if idempotency_key is not None:
                    cursor.execute(
                        """SELECT 1 FROM sandboxes
                           WHERE organization_id=%s AND idempotency_key=%s""",
                        (organization_id, idempotency_key),
                    )
                    replayed = cursor.fetchone() is not None
                if not replayed:
                    denied = self._policy_denial(
                        cursor,
                        organization_id,
                        backend=backend,
                        gpu=config.get("gpu"),
                        requested_timeout_secs=requested_timeout,
                        timestamp=timestamp,
                        api_key_id=creator_api_key_id,
                    )
            if denied is None:
                # A concurrent claim of this key blocks here until the other
                # transaction ends, then inserts nothing; the read below runs in
                # a new statement snapshot and so sees the winner's committed row.
                change_seq = self._next_sandbox_change_seq(
                    cursor, organization_id
                )
                cursor.execute(
                    """INSERT INTO sandboxes(
                           id, organization_id, backend, status, config_json,
                           created_at, idempotency_key, request_fingerprint,
                           requested_at, provisioning_at, hourly_rate_usd,
                           currency, pricing_source, creator_api_key_id,
                           expires_at, last_activity_at, idle_timeout_secs,
                           labels_json, desired_state, incarnation_id,
                           change_seq, owner_ref, approval_id
                       ) VALUES (%s, %s, %s, 'creating', %s, %s, %s, %s, %s, %s,
                                 %s, %s, %s, %s, %s, %s, %s, %s, 'running', %s,
                                 %s, %s, %s)
                       ON CONFLICT (organization_id, idempotency_key) DO NOTHING""",
                    (
                        sandbox_id,
                        organization_id,
                        backend,
                        json.dumps(config, sort_keys=True),
                        timestamp,
                        idempotency_key,
                        fingerprint,
                        timestamp,
                        timestamp,
                        str(hourly_rate_usd),
                        currency,
                        pricing_source,
                        None
                        if creator_api_key_id is None
                        or creator_api_key_id.startswith("tok:")
                        else creator_api_key_id,
                        expires_at,
                        timestamp,
                        int(idle_timeout_secs)
                        if idle_timeout_secs is not None
                        else None,
                        json.dumps(labels or {}, sort_keys=True),
                        incarnation_token,
                        change_seq,
                        owner_ref,
                        approval_id,
                    ),
                )
                claimed = cursor.rowcount == 1
                if claimed:
                    cursor.execute(
                        """INSERT INTO sandbox_creation_attempts(
                               id, sandbox_id, attempt_number, status,
                               retry_status, started_at, incarnation_id
                           ) VALUES (%s, %s, 1, 'creating', 'not_applicable', %s, %s)""",
                        (_id("att"), sandbox_id, timestamp, incarnation_token),
                    )
                else:
                    cursor.execute(
                        """SELECT id, request_fingerprint FROM sandboxes
                           WHERE organization_id=%s AND idempotency_key=%s""",
                        (organization_id, idempotency_key),
                    )
                    existing = cursor.fetchone()
                    if existing is None:
                        # Only reachable above READ COMMITTED; never invent one.
                        raise ConflictError(
                            "sandbox creation claim is not visible"
                        )
                    if not hmac.compare_digest(
                        existing["request_fingerprint"], fingerprint
                    ):
                        raise ConflictError(
                            "idempotency key was already used with a different request"
                        )
                    sandbox_id = existing["id"]
                record = self._load(cursor, sandbox_id, organization_id)
        if denied is not None:
            # Raised after the transaction, so the denial record is kept.
            raise denied
        return record, claimed

    def find_idempotent_sandbox(
        self,
        organization_id: str,
        idempotency_key: str,
        request_payload: dict,
    ) -> SandboxRecord | None:
        """Return an existing sandbox for *idempotency_key* if one exists."""
        fingerprint = request_fingerprint(self._pepper, request_payload)
        with transaction(self._connections) as cursor:
            cursor.execute(
                """SELECT id, request_fingerprint FROM sandboxes
                   WHERE organization_id=%s AND idempotency_key=%s""",
                (organization_id, idempotency_key),
            )
            existing = cursor.fetchone()
            if existing is None:
                return None
            if not hmac.compare_digest(
                existing["request_fingerprint"], fingerprint
            ):
                raise ConflictError(
                    "idempotency key was already used with a different request"
                )
            return self._load(cursor, existing["id"], organization_id)

    def advance_sandbox_creation_failover(
        self,
        sandbox_id: str,
        *,
        next_backend: str,
        next_hourly_rate_usd: Decimal,
        error: dict | None = None,
        retry_status: str = "safe_to_retry",
        cleanup_status: str | None = None,
        timestamp: str | None = None,
        next_incarnation_id: str | None = None,
        next_account: str | None = None,
        next_max_account_concurrent_sandboxes: int | None = None,
    ) -> None:
        """Record a failed attempt and switch the sandbox to *next_backend*."""
        if (
            next_account is not None
            or next_max_account_concurrent_sandboxes is not None
        ):
            raise NotImplementedError(
                "Multi-account failover is not yet implemented for the "
                "PostgreSQL store."
            )
        now = timestamp or _now()
        incarnation_token = next_incarnation_id or _id("inc")
        error_json = json.dumps(error, sort_keys=True) if error else None
        with transaction(self._connections) as cursor:
            cursor.execute(
                "SELECT status, organization_id FROM sandboxes WHERE id=%s FOR UPDATE",
                (sandbox_id,),
            )
            current = cursor.fetchone()
            if current is None or current["status"] != "creating":
                raise ConflictError("sandbox creation is no longer active")
            cursor.execute(
                """SELECT COALESCE(MAX(attempt_number), 0) AS latest
                   FROM sandbox_creation_attempts WHERE sandbox_id=%s""",
                (sandbox_id,),
            )
            latest = cursor.fetchone()["latest"]
            cursor.execute(
                """
                UPDATE sandbox_creation_attempts
                SET status = 'failed', error_json = %s, retry_status = %s,
                    cleanup_status = %s, completed_at = %s
                WHERE sandbox_id = %s AND attempt_number = %s
                """,
                (
                    error_json,
                    retry_status,
                    cleanup_status,
                    now,
                    sandbox_id,
                    latest,
                ),
            )
            cursor.execute(
                """
                INSERT INTO sandbox_creation_attempts(
                    id, sandbox_id, attempt_number, status,
                    retry_status, started_at, incarnation_id
                ) VALUES (%s, %s, %s, 'creating', 'not_applicable', %s, %s)
                """,
                (_id("att"), sandbox_id, latest + 1, now, incarnation_token),
            )
            change_seq = self._next_sandbox_change_seq(
                cursor, current["organization_id"]
            )
            cursor.execute(
                """
                UPDATE sandboxes
                SET backend = %s, hourly_rate_usd = %s,
                    latest_error_json = %s, retry_status = %s,
                    cleanup_status = %s, incarnation_id = %s,
                    change_seq = %s, version = version + 1
                WHERE id = %s
                """,
                (
                    next_backend,
                    str(next_hourly_rate_usd),
                    error_json,
                    retry_status,
                    cleanup_status,
                    incarnation_token,
                    change_seq,
                    sandbox_id,
                ),
            )

    @staticmethod
    def _next_sandbox_change_seq(cursor: Any, organization_id: str) -> int:
        # Serialize sequence assignment per organization so concurrent
        # transactions commit in the same order as their assigned change_seq.
        key = hashlib.sha256(
            f"sandbox-change-seq\0{organization_id}".encode()
        ).digest()[:8]
        cursor.execute(
            "SELECT pg_advisory_xact_lock(%s)",
            (int.from_bytes(key, "big", signed=True),),
        )
        cursor.execute("SELECT nextval('sandbox_change_seq') AS seq")
        return int(cursor.fetchone()["seq"])

    @staticmethod
    def _lock_organization_policy(cursor: Any, organization_id: str) -> None:
        key = hashlib.sha256(f"policy\0{organization_id}".encode()).digest()[:8]
        cursor.execute(
            "SELECT pg_advisory_xact_lock(%s)",
            (int.from_bytes(key, "big", signed=True),),
        )

    def _policy_denial(
        self,
        cursor: Any,
        organization_id: str,
        *,
        backend: str,
        gpu: object,
        requested_timeout_secs: object,
        timestamp: str,
        api_key_id: str | None,
    ) -> PolicyDeniedError | None:
        """Return why policy denies this creation; the record store has none."""
        raise NotImplementedError(
            _UNSUPPORTED.format("Organization policies are")
        )

    def complete_sandbox_creation(
        self,
        sandbox_id: str,
        *,
        status: str,
        error: dict | None = None,
        retry_status: str = "not_applicable",
        cleanup_status: str | None = None,
        provider_resource_id: str | None = None,
        provider_uid: str | None = None,
        timestamp: str | None = None,
        hourly_rate_usd: Decimal | None = None,
        publish_attachment: Callable[[Any], None] | None = None,
    ) -> None:
        """Finish creation, publishing optional metadata in the same transaction.

        A publication failure rolls back the lifecycle and attempt writes too.
        A stop that happened meanwhile is never reversed.
        """
        completed_at = timestamp or _now()
        error_json = json.dumps(error, sort_keys=True) if error else None
        attempt_status = "succeeded" if status == "running" else status
        with transaction(self._connections) as cursor:
            cursor.execute(
                "SELECT status, organization_id FROM sandboxes WHERE id=%s FOR UPDATE",
                (sandbox_id,),
            )
            current = cursor.fetchone()
            if current is None or (
                current["status"] != "creating"
                and not (
                    status == "failed"
                    and current["status"] in {"stopping", "failed", "destroyed"}
                )
            ):
                raise ConflictError("sandbox creation is no longer active")
            cursor.execute(
                """UPDATE sandbox_creation_attempts
                   SET status=%s, error_json=%s, retry_status=%s,
                       cleanup_status=%s, provider_resource_id=%s,
                       completed_at=%s
                   WHERE sandbox_id=%s
                     AND attempt_number=(
                         SELECT COALESCE(MAX(attempt_number), 1)
                         FROM sandbox_creation_attempts
                         WHERE sandbox_id=%s
                     )""",
                (
                    attempt_status,
                    error_json,
                    retry_status,
                    cleanup_status,
                    provider_resource_id,
                    completed_at,
                    sandbox_id,
                    sandbox_id,
                ),
            )
            if current["status"] != "creating":
                # A late allocation/failure must not reverse a stop or terminal
                # observation, but its known identity still needs durable
                # cleanup metadata. Never overwrite an authoritative identity.
                change_seq = self._next_sandbox_change_seq(
                    cursor, current["organization_id"]
                )
                cursor.execute(
                    """UPDATE sandboxes SET
                       provider_resource_id=COALESCE(provider_resource_id, %s),
                       provider_uid=COALESCE(provider_uid, %s),
                       latest_error_json=%s, retry_status=%s,
                       cleanup_status=%s, change_seq=%s, version=version+1 WHERE id=%s""",
                    (
                        provider_resource_id,
                        provider_uid,
                        error_json,
                        retry_status,
                        cleanup_status,
                        change_seq,
                        sandbox_id,
                    ),
                )
                self._invalidate_attachment(cursor, sandbox_id)
                return
            running_at = completed_at if status == "running" else None
            failed_at = completed_at if status == "failed" else None
            change_seq = self._next_sandbox_change_seq(
                cursor, current["organization_id"]
            )
            cursor.execute(
                """UPDATE sandboxes
                   SET status=%s, latest_error_json=%s, retry_status=%s,
                       cleanup_status=%s, provider_resource_id=%s,
                       provider_uid=COALESCE(%s, provider_uid), error=NULL,
                       hourly_rate_usd=COALESCE(%s, hourly_rate_usd),
                       running_at=COALESCE(%s, running_at),
                       last_activity_at=COALESCE(%s, last_activity_at),
                       failed_at=COALESCE(%s, failed_at),
                       resource_hold=%s, change_seq=%s, version=version+1
                   WHERE id=%s""",
                (
                    status,
                    error_json,
                    retry_status,
                    cleanup_status,
                    provider_resource_id,
                    provider_uid,
                    str(hourly_rate_usd)
                    if hourly_rate_usd is not None
                    else None,
                    running_at,
                    running_at,
                    failed_at,
                    int(
                        status == "failed"
                        and (
                            cleanup_status == "unknown"
                            or retry_status == "blocked_cleanup_unknown"
                            or (
                                provider_resource_id is not None
                                and cleanup_status
                                not in {"deleted", "not_found"}
                            )
                        )
                    ),
                    change_seq,
                    sandbox_id,
                ),
            )
            if status != "running":
                self._invalidate_attachment(cursor, sandbox_id)
            if publish_attachment is not None:
                publish_attachment(cursor)

    def get_sandbox(
        self, organization_id: str, sandbox_id: str
    ) -> SandboxRecord:
        with transaction(self._connections) as cursor:
            return self._load(cursor, sandbox_id, organization_id)

    def get_sandbox_internal(self, sandbox_id: str) -> SandboxRecord:
        """Load a sandbox for trusted lifecycle workers without tenant input."""
        with transaction(self._connections) as cursor:
            return self._load(cursor, sandbox_id)

    def list_sandboxes(
        self, organization_id: str, *, labels: dict[str, str] | None = None
    ) -> list[SandboxRecord]:
        """List a tenant's sandboxes, optionally only those with all *labels*."""
        with transaction(self._connections) as cursor:
            cursor.execute(_SANDBOXES_BY_TENANT, (organization_id,))
            rows = cursor.fetchall()
        records = [SQLiteStore._sandbox_from_row(row) for row in rows]
        if not labels:
            return records
        return [
            record for record in records if labels_match(record.labels, labels)
        ]

    def count_sandboxes_by_backend_and_status(
        self,
    ) -> list[tuple[str, str, int]]:
        with transaction(self._connections) as cursor:
            cursor.execute(
                "SELECT backend, status, COUNT(*) AS cnt "
                "FROM sandboxes GROUP BY backend, status"
            )
            rows = cursor.fetchall()
        return [
            (row["backend"], row["status"], int(row["cnt"])) for row in rows
        ]

    def list_sandbox_changes(
        self,
        organization_id: str,
        *,
        limit: int = DEFAULT_USAGE_LIMIT,
        cursor: tuple[int, str] | None = None,
    ) -> tuple[list[SandboxRecord], tuple[int, str] | None, bool]:
        """Return sandboxes ordered by ``(change_seq ASC, id ASC)``."""
        limit, keyset = validate_usage_list_args(limit=limit, cursor=cursor)
        with transaction(self._connections) as cursor_db:
            if keyset is not None:
                cursor_db.execute(
                    """
                    SELECT s.*,
                           (SELECT COUNT(*) FROM sandbox_creation_attempts a
                            WHERE a.sandbox_id = s.id) AS attempt_count,
                           (SELECT name FROM api_keys k
                            WHERE k.id = s.creator_api_key_id) AS creator_api_key_name,
                           (SELECT name FROM api_keys k
                            WHERE k.id = s.terminated_by_api_key_id) AS terminated_by_api_key_name
                    FROM sandboxes s
                    WHERE s.organization_id = %s
                      AND (s.change_seq, s.id) > (%s, %s)
                    ORDER BY s.change_seq ASC, s.id ASC
                    LIMIT %s
                    """,
                    (organization_id, keyset[0], keyset[1], limit + 1),
                )
            else:
                cursor_db.execute(
                    """
                    SELECT s.*,
                           (SELECT COUNT(*) FROM sandbox_creation_attempts a
                            WHERE a.sandbox_id = s.id) AS attempt_count,
                           (SELECT name FROM api_keys k
                            WHERE k.id = s.creator_api_key_id) AS creator_api_key_name,
                           (SELECT name FROM api_keys k
                            WHERE k.id = s.terminated_by_api_key_id) AS terminated_by_api_key_name
                    FROM sandboxes s
                    WHERE s.organization_id = %s
                    ORDER BY s.change_seq ASC, s.id ASC
                    LIMIT %s
                    """,
                    (organization_id, limit + 1),
                )
            rows = cursor_db.fetchall()
        has_more = len(rows) > limit
        items = [SQLiteStore._sandbox_from_row(row) for row in rows[:limit]]
        next_cursor = (items[-1].change_seq, items[-1].id) if items else keyset
        return items, next_cursor, has_more

    def list_accruable_sandboxes(
        self, organization_id: str
    ) -> list[SandboxRecord]:
        """Return only sandboxes whose lifecycle cost still needs accrual."""
        with transaction(self._connections) as cursor:
            cursor.execute(_ACCRUABLE_SANDBOXES_BY_TENANT, (organization_id,))
            rows = cursor.fetchall()
        return [SQLiteStore._sandbox_from_row(row) for row in rows]

    def update_sandbox_network(
        self, organization_id: str, sandbox_id: str, network: dict
    ) -> None:
        """Persist the last applied policy without changing the create fingerprint."""
        with transaction(self._connections) as cursor:
            cursor.execute(
                "SELECT config_json, status FROM sandboxes "
                "WHERE id=%s AND organization_id=%s FOR UPDATE",
                (sandbox_id, organization_id),
            )
            row = cursor.fetchone()
            if row is None:
                raise NotFoundError("sandbox not found")
            if row["status"] != "running":
                raise ConflictError(f"sandbox is {row['status']}")
            config = json.loads(row["config_json"])
            config["network"] = network
            config.pop("allow_internet", None)
            change_seq = self._next_sandbox_change_seq(cursor, organization_id)
            cursor.execute(
                "UPDATE sandboxes SET config_json=%s, change_seq=%s, version=version+1 "
                "WHERE id=%s AND organization_id=%s",
                (
                    json.dumps(config, sort_keys=True),
                    change_seq,
                    sandbox_id,
                    organization_id,
                ),
            )

    def touch_sandbox_activity(
        self, sandbox_ids: Iterable[str], timestamp: str
    ) -> None:
        """Record that running sandboxes were used at ``timestamp``.

        The clock never moves backwards, and the record version is unchanged so
        activity does not invalidate a client's ``If-Match`` revision.
        """
        with transaction(self._connections) as cursor:
            # One fixed order, so two instances touching the same sandboxes
            # cannot wait on each other's row locks in a cycle.
            for sandbox_id in sorted(set(sandbox_ids)):
                cursor.execute(
                    """UPDATE sandboxes SET last_activity_at=%s
                       WHERE id=%s AND status='running'
                       AND (last_activity_at IS NULL OR last_activity_at < %s)""",
                    (timestamp, sandbox_id, timestamp),
                )

    def extend_sandbox_lifetime(
        self,
        organization_id: str,
        sandbox_id: str,
        *,
        extend_secs: int,
        now: str,
        approval_id: str | None = None,
    ) -> SandboxRecord:
        """Atomically extend ``expires_at`` and optionally consume single-use ``approval_id``."""
        with transaction(self._connections) as cursor:
            cursor.execute(
                """CREATE TABLE IF NOT EXISTS consumed_approval_tokens (
                    organization_id TEXT NOT NULL,
                    approval_id TEXT NOT NULL,
                    resource_id TEXT NOT NULL,
                    consumed_at TEXT NOT NULL,
                    PRIMARY KEY (organization_id, approval_id)
                )"""
            )
            cursor.execute(
                "SELECT status, expires_at FROM sandboxes "
                "WHERE organization_id=%s AND id=%s FOR UPDATE",
                (organization_id, sandbox_id),
            )
            row = cursor.fetchone()
            if row is None:
                raise NotFoundError("sandbox not found")
            if row["status"] not in {"running", "suspended"}:
                raise ConflictError(f"sandbox is {row['status']}")
            if approval_id is not None:
                cursor.execute(
                    """INSERT INTO consumed_approval_tokens(
                       organization_id, approval_id, resource_id, consumed_at
                       ) VALUES (%s, %s, %s, %s)
                       ON CONFLICT (organization_id, approval_id) DO NOTHING
                       RETURNING approval_id""",
                    (organization_id, approval_id, sandbox_id, now),
                )
                if cursor.fetchone() is None:
                    raise ConflictError(
                        "extend approval token has already been used"
                    )
            now_dt = datetime.fromisoformat(now)
            if now_dt.tzinfo is None:
                now_dt = now_dt.replace(tzinfo=timezone.utc)
            cur_exp = row["expires_at"]
            base_dt = now_dt
            if cur_exp:
                try:
                    parsed_exp = datetime.fromisoformat(cur_exp)
                    if parsed_exp.tzinfo is None:
                        parsed_exp = parsed_exp.replace(tzinfo=timezone.utc)
                    if parsed_exp > base_dt:
                        base_dt = parsed_exp
                except ValueError:
                    pass
            new_expires_at = (
                base_dt + timedelta(seconds=extend_secs)
            ).isoformat()
            change_seq = self._next_sandbox_change_seq(cursor, organization_id)
            cursor.execute(
                """UPDATE sandboxes
                   SET expires_at=%s,
                       last_activity_at=CASE
                           WHEN last_activity_at IS NULL OR last_activity_at < %s
                           THEN %s ELSE last_activity_at END,
                       change_seq=%s,
                       version=version+1
                   WHERE id=%s AND organization_id=%s""",
                (
                    new_expires_at,
                    now,
                    now,
                    change_seq,
                    sandbox_id,
                    organization_id,
                ),
            )
        return self.get_sandbox(organization_id, sandbox_id)

    def begin_termination(
        self,
        organization_id: str,
        sandbox_id: str,
        *,
        timestamp: str,
        expected_version: int | None = None,
    ) -> SandboxRecord:
        """Atomically move a sandbox to stopping with optional revision check."""
        with transaction(self._connections) as cursor:
            cursor.execute(
                "SELECT status, version, resource_hold, suspended_at, suspended_secs "
                "FROM sandboxes WHERE id=%s AND organization_id=%s FOR UPDATE",
                (sandbox_id, organization_id),
            )
            row = cursor.fetchone()
            if row is None:
                raise NotFoundError("sandbox not found")
            if row["status"] == "destroyed" or (
                row["status"] == "failed" and not row["resource_hold"]
            ):
                raise ConflictError("sandbox is already terminal")
            if (
                expected_version is not None
                and row["version"] != expected_version
            ):
                raise ConflictError(
                    "sandbox changed; refresh before terminating"
                )
            if row["status"] == "stopping":
                raise ConflictError(
                    "sandbox termination is already in progress"
                )
            total_suspended = (
                _elapsed_suspended_secs(
                    row["suspended_at"], timestamp, row["suspended_secs"]
                )
                if row["status"] == "suspended"
                else float(row["suspended_secs"] or 0.0)
            )
            change_seq = self._next_sandbox_change_seq(cursor, organization_id)
            cursor.execute(
                "UPDATE sandboxes SET status='stopping', desired_state='terminated', "
                "stopping_at=%s, suspended_at=NULL, suspended_secs=%s, "
                "change_seq=%s, version=version+1 WHERE id=%s AND organization_id=%s",
                (
                    timestamp,
                    total_suspended,
                    change_seq,
                    sandbox_id,
                    organization_id,
                ),
            )
            self._invalidate_attachment(cursor, sandbox_id)
            return self._load(cursor, sandbox_id, organization_id)

    def mark_sandbox_suspended(
        self, organization_id: str, sandbox_id: str, *, timestamp: str
    ) -> SandboxRecord:
        """Atomically transition a running sandbox to suspended."""
        with transaction(self._connections) as cursor:
            cursor.execute(
                "SELECT status FROM sandboxes "
                "WHERE id=%s AND organization_id=%s FOR UPDATE",
                (sandbox_id, organization_id),
            )
            row = cursor.fetchone()
            if row is None:
                raise NotFoundError("sandbox not found")
            if row["status"] != "running":
                raise ConflictError(f"sandbox is {row['status']}")
            change_seq = self._next_sandbox_change_seq(cursor, organization_id)
            cursor.execute(
                "UPDATE sandboxes SET status='suspended', desired_state='suspended', "
                "suspended_at=%s, change_seq=%s, version=version+1 "
                "WHERE id=%s AND organization_id=%s",
                (timestamp, change_seq, sandbox_id, organization_id),
            )
            return self._load(cursor, sandbox_id, organization_id)

    def mark_sandbox_resumed(
        self, organization_id: str, sandbox_id: str, *, timestamp: str
    ) -> SandboxRecord:
        """Atomically transition a suspended sandbox back to running."""
        with transaction(self._connections) as cursor:
            cursor.execute(
                "SELECT status, suspended_at, suspended_secs FROM sandboxes "
                "WHERE id=%s AND organization_id=%s FOR UPDATE",
                (sandbox_id, organization_id),
            )
            row = cursor.fetchone()
            if row is None:
                raise NotFoundError("sandbox not found")
            if row["status"] != "suspended":
                raise ConflictError(f"sandbox is {row['status']}")
            total_suspended = _elapsed_suspended_secs(
                row["suspended_at"], timestamp, row["suspended_secs"]
            )
            change_seq = self._next_sandbox_change_seq(cursor, organization_id)
            cursor.execute(
                "UPDATE sandboxes SET status='running', desired_state='running', "
                "suspended_at=NULL, suspended_secs=%s, last_activity_at=%s, "
                "change_seq=%s, version=version+1 WHERE id=%s AND organization_id=%s",
                (
                    total_suspended,
                    timestamp,
                    change_seq,
                    sandbox_id,
                    organization_id,
                ),
            )
            return self._load(cursor, sandbox_id, organization_id)

    def fail_termination(
        self,
        sandbox_id: str,
        *,
        timestamp: str,
        error: dict,
        expected_version: int | None = None,
    ) -> None:
        # An RPC error is not proof of termination, regardless of error code or
        # message. Fence late callbacks against both closure and newer attempts.
        with transaction(self._connections) as cursor:
            cursor.execute(
                "SELECT organization_id FROM sandboxes WHERE id=%s FOR UPDATE",
                (sandbox_id,),
            )
            owner_row = cursor.fetchone()
            if owner_row is None:
                return
            change_seq = self._next_sandbox_change_seq(
                cursor, owner_row["organization_id"]
            )
            cursor.execute(
                """UPDATE sandboxes SET status='failed', failed_at=%s,
                   latest_error_json=%s, retry_status='not_retryable',
                   resource_hold=1, change_seq=%s, version=version+1
                   WHERE id=%s AND (status IN ('creating', 'running', 'stopping')
                                    OR resource_hold=1)
                   AND terminated_at IS NULL AND destroyed_at IS NULL
                   AND (%s::bigint IS NULL OR version=%s)""",
                (
                    timestamp,
                    json.dumps(error, sort_keys=True),
                    change_seq,
                    sandbox_id,
                    expected_version,
                    expected_version,
                ),
            )
            if cursor.rowcount:
                self._invalidate_attachment(cursor, sandbox_id)

    def mark_lifecycle(
        self,
        sandbox_id: str,
        status: str,
        timestamp: str,
        *,
        actor_api_key_id: str | None = None,
        reason: str | None = None,
    ) -> None:
        column = {
            "stopping": "stopping_at",
            "destroyed": "terminated_at",
            "failed": "failed_at",
        }.get(status)
        if column is None:
            raise ValueError("unsupported lifecycle status")
        sql = sql_module()
        terminal = status in {"destroyed", "failed"}
        stopping_or_destroyed = status in {"stopping", "destroyed"}
        destroyed = status == "destroyed"
        with transaction(self._connections) as cursor:
            cursor.execute(
                "SELECT status, resource_hold, organization_id, "
                "suspended_at, suspended_secs FROM sandboxes "
                "WHERE id=%s FOR UPDATE",
                (sandbox_id,),
            )
            current = cursor.fetchone()
            if current is None or (
                current["status"] in {"destroyed", "failed"}
                and not current["resource_hold"]
            ):
                return
            total_suspended = (
                _elapsed_suspended_secs(
                    current["suspended_at"],
                    timestamp,
                    current["suspended_secs"],
                )
                if current["status"] == "suspended"
                else float(current["suspended_secs"] or 0.0)
            )
            change_seq = self._next_sandbox_change_seq(
                cursor, current["organization_id"]
            )
            cursor.execute(
                sql.SQL(
                    """UPDATE sandboxes SET status=%s, {}=%s,
                       suspended_at=NULL, suspended_secs=%s,
                       desired_state=CASE WHEN %s THEN 'terminated' ELSE desired_state END,
                       resource_hold=CASE WHEN %s THEN 0 ELSE resource_hold END,
                       terminated_by_api_key_id=CASE WHEN %s
                           THEN %s ELSE terminated_by_api_key_id END,
                       termination_reason=CASE WHEN %s
                           THEN %s ELSE termination_reason END,
                       supervision_owner=NULL, supervision_claimed_at=NULL,
                       change_seq=%s, version=version+1 WHERE id=%s"""
                ).format(sql.Identifier(column)),
                (
                    status,
                    timestamp,
                    total_suspended,
                    stopping_or_destroyed,
                    terminal,
                    destroyed,
                    None
                    if actor_api_key_id is None
                    or actor_api_key_id.startswith("tok:")
                    else actor_api_key_id,
                    destroyed,
                    reason,
                    change_seq,
                    sandbox_id,
                ),
            )
            self._invalidate_attachment(cursor, sandbox_id)

    def resource_is_held(self, sandbox_id: str) -> bool:
        """Accounting uncertainty, never attachment or cleanup authority."""
        with transaction(self._connections) as cursor:
            cursor.execute(
                "SELECT resource_hold FROM sandboxes WHERE id=%s", (sandbox_id,)
            )
            row = cursor.fetchone()
        return bool(row and row["resource_hold"])

    def _claim(
        self,
        cursor: Any,
        sandbox_ids: list[str],
        *,
        timestamp: str,
        owner: str,
        reason: str | None,
    ) -> list[SandboxRecord]:
        """Mark rows this transaction has locked as claimed by *owner*."""
        cursor.execute(
            "SELECT id, organization_id, status, suspended_at, suspended_secs "
            "FROM sandboxes WHERE id = ANY(%s) ORDER BY organization_id, id",
            (sandbox_ids,),
        )
        # Sorted by organization_id so per-org advisory locks never cycle.
        for row in cursor.fetchall():
            total_suspended = (
                _elapsed_suspended_secs(
                    row["suspended_at"], timestamp, row["suspended_secs"]
                )
                if row["status"] == "suspended"
                else float(row["suspended_secs"] or 0.0)
            )
            change_seq = self._next_sandbox_change_seq(
                cursor, row["organization_id"]
            )
            cursor.execute(
                """UPDATE sandboxes SET status='stopping',
                   desired_state='terminated',
                   stopping_at=COALESCE(stopping_at, %s),
                   suspended_at=NULL, suspended_secs=%s,
                   supervision_owner=%s, supervision_claimed_at=%s,
                   supervision_reason=%s, change_seq=%s, version=version+1
                   WHERE id = %s""",
                (
                    timestamp,
                    total_suspended,
                    owner,
                    timestamp,
                    reason,
                    change_seq,
                    row["id"],
                ),
            )
        # Sorted, so two transactions never take these locks in a cycle.
        for sandbox_id in sorted(sandbox_ids):
            self._invalidate_attachment(cursor, sandbox_id)
        return [self._load(cursor, sandbox_id) for sandbox_id in sandbox_ids]

    def claim_expired_sandboxes(
        self,
        *,
        timestamp: str,
        owner: str,
        stale_before: str,
        exclude_ids: Iterable[str] = (),
    ) -> list[SandboxRecord]:
        """Claim expired resources, deferring active in-process lifecycle work.

        Rows another instance has locked, because it is claiming or changing
        them right now, are skipped and left to that instance.
        """
        with transaction(self._connections) as cursor:
            cursor.execute(
                """SELECT id FROM sandboxes
                   WHERE expires_at IS NOT NULL AND expires_at <= %s
                   AND ((status IN ('creating', 'running', 'suspended')
                         AND (supervision_claimed_at IS NULL
                              OR supervision_claimed_at < %s))
                        OR (status='stopping'
                            AND COALESCE(supervision_claimed_at,
                                         stopping_at, expires_at) < %s))
                   AND NOT (id = ANY(%s))
                   ORDER BY expires_at
                   FOR UPDATE SKIP LOCKED""",
                (timestamp, stale_before, stale_before, list(set(exclude_ids))),
            )
            ids = [row["id"] for row in cursor.fetchall()]
            return self._claim(
                cursor, ids, timestamp=timestamp, owner=owner, reason=None
            )

    def claim_idle_sandboxes(
        self,
        *,
        timestamp: str,
        owner: str,
        stale_before: str,
        default_idle_timeout_secs: float | None,
        exclude_ids: Iterable[str] = (),
    ) -> list[SandboxRecord]:
        """Claim running sandboxes unused for longer than their idle timeout.

        A sandbox's own ``idle_timeout_secs`` wins over the service default;
        with neither it is never claimed, and neither is a row whose last
        activity is unknown or unreadable. An idle claim that stalled, or whose
        provider cleanup was recorded as failed, is claimed again once stale.
        The row lock taken here makes a concurrent activity record wait and
        then see a sandbox that is no longer running.
        """
        now = datetime.fromisoformat(timestamp)
        with transaction(self._connections) as cursor:
            cursor.execute(
                """SELECT id, status, last_activity_at, idle_timeout_secs
                   FROM sandboxes
                   WHERE ((status='running' AND last_activity_at IS NOT NULL)
                   OR (supervision_reason='idle_timeout'
                       AND terminated_at IS NULL AND destroyed_at IS NULL
                       AND ((status='stopping'
                             AND COALESCE(supervision_claimed_at,
                                          stopping_at) < %s)
                            OR (status='failed' AND resource_hold=1
                                AND COALESCE(failed_at,
                                             supervision_claimed_at) < %s))))
                   AND NOT (id = ANY(%s))
                   ORDER BY last_activity_at
                   FOR UPDATE SKIP LOCKED""",
                (stale_before, stale_before, list(set(exclude_ids))),
            )
            ids = []
            for row in cursor.fetchall():
                if row["status"] == "running":
                    timeout = row["idle_timeout_secs"]
                    if timeout is None:
                        timeout = default_idle_timeout_secs
                    if not timeout or timeout <= 0:
                        continue
                    try:
                        idle_for = now - datetime.fromisoformat(
                            row["last_activity_at"]
                        )
                    except (TypeError, ValueError):
                        continue
                    if idle_for < timedelta(seconds=timeout):
                        continue
                ids.append(row["id"])
            return self._claim(
                cursor,
                ids,
                timestamp=timestamp,
                owner=owner,
                reason="idle_timeout",
            )

    def record_snapshot(
        self,
        organization_id: str,
        *,
        backend: str,
        snapshot_id: str,
        sandbox_id: str,
        kind: str | None,
        created_at: str,
    ) -> dict:
        """Record the organization that owns a snapshot; never reassign one."""
        with transaction(self._connections) as cursor:
            # A concurrent record of this snapshot blocks here, then inserts
            # nothing; the read below sees whichever row was committed.
            cursor.execute(
                """INSERT INTO sandbox_snapshots(
                       backend, snapshot_id, organization_id, sandbox_id,
                       kind, created_at)
                   VALUES (%s, %s, %s, %s, %s, %s)
                   ON CONFLICT (backend, snapshot_id) DO NOTHING""",
                (
                    backend,
                    snapshot_id,
                    organization_id,
                    sandbox_id,
                    kind,
                    created_at,
                ),
            )
            cursor.execute(
                """SELECT snapshot_id, backend, organization_id, sandbox_id,
                          kind, created_at
                   FROM sandbox_snapshots WHERE backend=%s AND snapshot_id=%s""",
                (backend, snapshot_id),
            )
            return snapshot_from_row(cursor.fetchone(), organization_id)

    def snapshot_owner(self, backend: str, snapshot_id: str) -> str | None:
        """Return the organization that owns a recorded snapshot, if any."""
        with transaction(self._connections) as cursor:
            cursor.execute(
                """SELECT organization_id FROM sandbox_snapshots
                   WHERE backend=%s AND snapshot_id=%s""",
                (backend, snapshot_id),
            )
            row = cursor.fetchone()
        return row["organization_id"] if row else None

    def list_snapshots(self, organization_id: str) -> list[dict]:
        """List a tenant's recorded snapshots, newest first."""
        with transaction(self._connections) as cursor:
            cursor.execute(
                """SELECT snapshot_id, backend, organization_id, sandbox_id,
                          kind, created_at
                   FROM sandbox_snapshots WHERE organization_id=%s
                   ORDER BY created_at DESC, snapshot_id""",
                (organization_id,),
            )
            return [
                snapshot_from_row(row, organization_id)
                for row in cursor.fetchall()
            ]

    def get_snapshot(
        self,
        organization_id: str,
        snapshot_id: str,
        *,
        backend: str | None = None,
    ) -> dict | None:
        """Return one tenant-owned snapshot record, or ``None`` if absent."""
        with transaction(self._connections) as cursor:
            if backend is not None:
                cursor.execute(
                    """SELECT snapshot_id, backend, organization_id, sandbox_id,
                              kind, created_at
                       FROM sandbox_snapshots
                       WHERE organization_id=%s AND snapshot_id=%s AND backend=%s""",
                    (organization_id, snapshot_id, backend),
                )
            else:
                cursor.execute(
                    """SELECT snapshot_id, backend, organization_id, sandbox_id,
                              kind, created_at
                       FROM sandbox_snapshots
                       WHERE organization_id=%s AND snapshot_id=%s
                       ORDER BY created_at DESC LIMIT 1""",
                    (organization_id, snapshot_id),
                )
            row = cursor.fetchone()
        return snapshot_from_row(row, organization_id) if row else None

    def delete_snapshot(
        self,
        organization_id: str,
        snapshot_id: str,
        *,
        backend: str | None = None,
    ) -> dict | None:
        """Delete one tenant-owned snapshot record and return it, or ``None``."""
        with transaction(self._connections) as cursor:
            if backend is not None:
                cursor.execute(
                    """SELECT snapshot_id, backend, organization_id, sandbox_id,
                              kind, created_at
                       FROM sandbox_snapshots
                       WHERE organization_id=%s AND snapshot_id=%s AND backend=%s
                       FOR UPDATE""",
                    (organization_id, snapshot_id, backend),
                )
            else:
                cursor.execute(
                    """SELECT snapshot_id, backend, organization_id, sandbox_id,
                              kind, created_at
                       FROM sandbox_snapshots
                       WHERE organization_id=%s AND snapshot_id=%s
                       ORDER BY created_at DESC LIMIT 1 FOR UPDATE""",
                    (organization_id, snapshot_id),
                )
            row = cursor.fetchone()
            if row is None:
                return None
            record = snapshot_from_row(row, organization_id)
            cursor.execute(
                """DELETE FROM sandbox_snapshots
                   WHERE organization_id=%s AND backend=%s AND snapshot_id=%s""",
                (organization_id, row["backend"], snapshot_id),
            )
        return record

    def list_all_snapshots(self) -> list[dict]:
        """List all recorded snapshots across organizations."""
        with transaction(self._connections) as cursor:
            cursor.execute(
                """SELECT snapshot_id, backend, organization_id, sandbox_id,
                          kind, created_at
                   FROM sandbox_snapshots
                   ORDER BY created_at ASC, snapshot_id"""
            )
            return [dict(row) for row in cursor.fetchall()]

    def referenced_snapshot_ids(self) -> set[tuple[str, str]]:
        """Return ``(backend, snapshot_id)`` pairs referenced by non-terminal sandboxes."""
        with transaction(self._connections) as cursor:
            cursor.execute(
                """SELECT backend, config_json FROM sandboxes
                   WHERE status IN ('creating', 'running', 'suspended', 'stopping')"""
            )
            rows = cursor.fetchall()
        referenced: set[tuple[str, str]] = set()
        for row in rows:
            try:
                cfg = json.loads(row["config_json"])
            except (TypeError, ValueError):
                continue
            snap_id = cfg.get("snapshot_id") if isinstance(cfg, dict) else None
            if isinstance(snap_id, str) and snap_id:
                referenced.add((str(row["backend"]), snap_id))
        return referenced

    def list_organization_ids(self) -> list[str]:
        with transaction(self._connections) as cursor:
            cursor.execute("SELECT id FROM organizations ORDER BY id")
            return [row["id"] for row in cursor.fetchall()]

    def known_provider_resource_ids(
        self, organization_id: str, backend: str
    ) -> set[str]:
        with transaction(self._connections) as cursor:
            cursor.execute(
                """SELECT provider_resource_id FROM sandboxes
                   WHERE organization_id=%s AND backend=%s
                   AND provider_resource_id IS NOT NULL""",
                (organization_id, backend),
            )
            return {row["provider_resource_id"] for row in cursor.fetchall()}

    def claim_orphan_cleanup(
        self,
        *,
        organization_id: str,
        backend: str,
        provider_resource_id: str,
        observed_at: str,
        claimed_at: str,
        stale_before: str,
    ) -> str | None:
        """Claim one unowned provider resource for deletion, or return None.

        A failed cleanup and a claim older than ``stale_before`` can be
        claimed again. Each statement decides atomically, so of two instances
        that see the same resource exactly one gets a claim.
        """
        claim_id = _id("clm")
        with transaction(self._connections) as cursor:
            cursor.execute(
                """INSERT INTO orphan_cleanups(
                       backend, provider_resource_id, organization_id,
                       status, observed_at, claimed_at, claim_id)
                   VALUES (%s, %s, %s, 'claimed', %s, %s, %s)
                   ON CONFLICT (backend, provider_resource_id) DO NOTHING""",
                (
                    backend,
                    provider_resource_id,
                    organization_id,
                    observed_at,
                    claimed_at,
                    claim_id,
                ),
            )
            if cursor.rowcount == 1:
                return claim_id
            cursor.execute(
                """UPDATE orphan_cleanups SET status='claimed',
                       organization_id=%s, observed_at=%s, claimed_at=%s,
                       claim_id=%s, completed_at=NULL
                   WHERE backend=%s AND provider_resource_id=%s
                   AND (status='failed'
                        OR (status='claimed'
                            AND (claimed_at IS NULL OR claimed_at < %s)))""",
                (
                    organization_id,
                    observed_at,
                    claimed_at,
                    claim_id,
                    backend,
                    provider_resource_id,
                    stale_before,
                ),
            )
            return claim_id if cursor.rowcount == 1 else None

    def renew_orphan_cleanup_claim(
        self,
        backend: str,
        provider_resource_id: str,
        *,
        claim_id: str,
        claimed_at: str,
    ) -> bool:
        """Renew a still-current claim immediately before provider deletion."""
        with transaction(self._connections) as cursor:
            cursor.execute(
                """UPDATE orphan_cleanups SET claimed_at=%s
                   WHERE backend=%s AND provider_resource_id=%s
                   AND status='claimed' AND claim_id=%s""",
                (claimed_at, backend, provider_resource_id, claim_id),
            )
            return cursor.rowcount == 1

    def complete_orphan_cleanup(
        self,
        backend: str,
        provider_resource_id: str,
        *,
        claim_id: str,
        status: str,
        completed_at: str,
    ) -> bool:
        if status not in {"deleted", "failed"}:
            raise ValueError("invalid orphan cleanup status")
        with transaction(self._connections) as cursor:
            cursor.execute(
                """UPDATE orphan_cleanups SET status=%s, completed_at=%s
                   WHERE backend=%s AND provider_resource_id=%s
                   AND status='claimed' AND claim_id=%s""",
                (status, completed_at, backend, provider_resource_id, claim_id),
            )
            return cursor.rowcount == 1

    def find_creation_attempt_by_incarnation(
        self, organization_id: str, incarnation_id: str
    ) -> dict | None:
        """Look up a creation attempt by its incarnation token within a tenant."""
        if not incarnation_id:
            return None
        with transaction(self._connections) as cursor:
            cursor.execute(
                """SELECT a.id, a.sandbox_id, a.attempt_number, a.status,
                          a.provider_resource_id, a.incarnation_id,
                          s.backend, s.status AS sandbox_status
                   FROM sandbox_creation_attempts a
                   JOIN sandboxes s ON s.id = a.sandbox_id
                   WHERE s.organization_id = %s AND a.incarnation_id = %s
                   ORDER BY a.attempt_number DESC
                   LIMIT 1""",
                (organization_id, incarnation_id),
            )
            row = cursor.fetchone()
        return dict(row) if row is not None else None

    def upsert_quarantined_resource(
        self,
        *,
        organization_id: str,
        backend: str,
        provider_resource_id: str,
        classification: str,
        reason: str,
        observed_at: str,
        sandbox_id: str | None = None,
        incarnation_id: str | None = None,
        provenance_status: str = "missing",
    ) -> dict:
        """Record or refresh an ambiguous or response-loss provider resource."""
        if classification not in {
            "verified_orphan",
            "response_loss",
            "ambiguous",
        }:
            raise ValueError(
                f"invalid quarantine classification: {classification}"
            )
        entry_id = _id("qur")
        with transaction(self._connections) as cursor:
            cursor.execute(
                """INSERT INTO orphan_quarantine(
                       id, organization_id, backend, provider_resource_id,
                       classification, reason, sandbox_id, incarnation_id,
                       provenance_status, status, first_seen_at, last_seen_at
                   ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, 'quarantined', %s, %s)
                   ON CONFLICT (backend, provider_resource_id) DO UPDATE SET
                       last_seen_at = CASE
                           WHEN orphan_quarantine.status = 'terminating'
                           THEN orphan_quarantine.last_seen_at
                           ELSE EXCLUDED.last_seen_at
                       END,
                       classification = CASE
                           WHEN orphan_quarantine.status = 'quarantined'
                           THEN EXCLUDED.classification
                           ELSE orphan_quarantine.classification
                       END,
                       reason = CASE
                           WHEN orphan_quarantine.status = 'quarantined'
                           THEN EXCLUDED.reason
                           ELSE orphan_quarantine.reason
                       END,
                       sandbox_id = COALESCE(
                           orphan_quarantine.sandbox_id, EXCLUDED.sandbox_id
                       ),
                       incarnation_id = COALESCE(
                           orphan_quarantine.incarnation_id,
                           EXCLUDED.incarnation_id
                       ),
                       provenance_status = CASE
                           WHEN orphan_quarantine.status = 'quarantined'
                           THEN EXCLUDED.provenance_status
                           ELSE orphan_quarantine.provenance_status
                       END""",
                (
                    entry_id,
                    organization_id,
                    backend,
                    provider_resource_id,
                    classification,
                    reason,
                    sandbox_id,
                    incarnation_id,
                    provenance_status,
                    observed_at,
                    observed_at,
                ),
            )
            cursor.execute(
                """SELECT * FROM orphan_quarantine
                   WHERE backend = %s AND provider_resource_id = %s""",
                (backend, provider_resource_id),
            )
            return dict(cursor.fetchone())

    def list_quarantined_resources(
        self,
        organization_id: str,
        *,
        status: str | None = None,
        backend: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict]:
        """List tenant-scoped quarantined provider resources."""
        clauses = ["organization_id = %s"]
        params: list[Any] = [organization_id]
        if status is not None:
            clauses.append("status = %s")
            params.append(status)
        if backend is not None:
            clauses.append("backend = %s")
            params.append(backend)
        params.extend([limit, offset])
        where = " AND ".join(clauses)
        with transaction(self._connections) as cursor:
            cursor.execute(
                f"""SELECT * FROM orphan_quarantine
                    WHERE {where}
                    ORDER BY last_seen_at DESC, id DESC
                    LIMIT %s OFFSET %s""",
                params,
            )
            return [dict(row) for row in cursor.fetchall()]

    def get_quarantined_resource(
        self, organization_id: str, quarantine_id: str
    ) -> dict:
        """Load one tenant-scoped quarantined resource or raise NotFoundError."""
        with transaction(self._connections) as cursor:
            cursor.execute(
                """SELECT * FROM orphan_quarantine
                   WHERE id = %s AND organization_id = %s""",
                (quarantine_id, organization_id),
            )
            row = cursor.fetchone()
        if row is None:
            raise NotFoundError("quarantined resource not found")
        return dict(row)

    def claim_quarantine_termination(
        self,
        organization_id: str,
        quarantine_id: str,
        *,
        claimed_at: str,
        stale_before: str,
        claim_token: str,
    ) -> dict:
        """Atomically claim a quarantined or stale-terminating entry before RPC."""
        with transaction(self._connections) as cursor:
            cursor.execute(
                """SELECT status, last_seen_at FROM orphan_quarantine
                   WHERE id = %s AND organization_id = %s FOR UPDATE""",
                (quarantine_id, organization_id),
            )
            row = cursor.fetchone()
            if row is None:
                raise NotFoundError("quarantined resource not found")
            is_stale_terminating = (
                row["status"] == "terminating"
                and row["last_seen_at"] <= stale_before
            )
            if row["status"] != "quarantined" and not is_stale_terminating:
                raise ConflictError(
                    "quarantined resource is already resolved or terminating"
                )
            cursor.execute(
                """UPDATE orphan_quarantine
                   SET status = 'terminating', last_seen_at = %s,
                       claim_token = %s
                   WHERE id = %s AND organization_id = %s
                     AND (
                         status = 'quarantined'
                         OR (status = 'terminating' AND last_seen_at <= %s)
                     )""",
                (
                    claimed_at,
                    claim_token,
                    quarantine_id,
                    organization_id,
                    stale_before,
                ),
            )
            cursor.execute(
                """SELECT * FROM orphan_quarantine
                   WHERE id = %s AND organization_id = %s""",
                (quarantine_id, organization_id),
            )
            return dict(cursor.fetchone())

    def release_quarantine_termination(
        self,
        organization_id: str,
        quarantine_id: str,
        *,
        claim_token: str,
    ) -> bool:
        """Return a terminating quarantine entry to quarantined if token matches."""
        with transaction(self._connections) as cursor:
            cursor.execute(
                """UPDATE orphan_quarantine
                   SET status = 'quarantined', claim_token = NULL
                   WHERE id = %s AND organization_id = %s
                     AND status = 'terminating' AND claim_token = %s""",
                (quarantine_id, organization_id, claim_token),
            )
            return cursor.rowcount == 1

    def resolve_quarantined_resource(
        self,
        organization_id: str,
        quarantine_id: str,
        *,
        status: str,
        evidence: str,
        actor_api_key_id: str | None = None,
        resolved_at: str,
        expected_claim_token: str | None = None,
    ) -> dict:
        """Mark a quarantined resource resolved with operator evidence."""
        if status not in {"resolved_terminated", "resolved_dismissed"}:
            raise ValueError(f"invalid quarantine resolution status: {status}")
        cleaned_evidence = evidence.strip() if isinstance(evidence, str) else ""
        if not cleaned_evidence:
            raise ValueError("operator evidence must not be empty")
        allowed_from = (
            {"quarantined", "terminating"}
            if status == "resolved_terminated"
            else {"quarantined"}
        )
        with transaction(self._connections) as cursor:
            cursor.execute(
                """SELECT status, claim_token FROM orphan_quarantine
                   WHERE id = %s AND organization_id = %s FOR UPDATE""",
                (quarantine_id, organization_id),
            )
            row = cursor.fetchone()
            if row is None:
                raise NotFoundError("quarantined resource not found")
            if expected_claim_token is not None:
                if (
                    row["status"] != "terminating"
                    or row["claim_token"] != expected_claim_token
                ):
                    raise ConflictError(
                        "quarantined resource termination claim was superseded"
                    )
            elif row["status"] not in allowed_from:
                raise ConflictError("quarantined resource is already resolved")
            cursor.execute(
                """UPDATE orphan_quarantine
                   SET status = %s, operator_evidence = %s,
                       resolved_by_api_key_id = %s, resolved_at = %s,
                       claim_token = NULL
                   WHERE id = %s AND organization_id = %s""",
                (
                    status,
                    cleaned_evidence,
                    actor_api_key_id,
                    resolved_at,
                    quarantine_id,
                    organization_id,
                ),
            )
            cursor.execute(
                """SELECT * FROM orphan_quarantine
                   WHERE id = %s AND organization_id = %s""",
                (quarantine_id, organization_id),
            )
            return dict(cursor.fetchone())


_CONTROL_PLANE_JOURNAL = "control_plane_schema_migrations"

_CONTROL_PLANE_MIGRATIONS = (
    (
        1,
        (
            """CREATE TABLE web_sessions (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                api_key_id TEXT NOT NULL REFERENCES api_keys(id),
                token_digest TEXT NOT NULL UNIQUE,
                csrf_digest TEXT NOT NULL,
                created_at TEXT COLLATE "C" NOT NULL,
                last_used_at TEXT COLLATE "C" NOT NULL,
                expires_at TEXT COLLATE "C" NOT NULL,
                revoked_at TEXT COLLATE "C"
            )""",
            "CREATE INDEX web_sessions_org_expiry_idx "
            "ON web_sessions(organization_id, expires_at)",
            """CREATE TABLE alert_configurations (
                organization_id TEXT PRIMARY KEY REFERENCES organizations(id),
                budget_threshold_percent INTEGER,
                repeated_failures_count INTEGER,
                repeated_failures_window_minutes INTEGER NOT NULL DEFAULT 60,
                provider_degradation_enabled INTEGER NOT NULL DEFAULT 1,
                long_running_secs INTEGER,
                failed_cleanup_enabled INTEGER NOT NULL DEFAULT 1,
                version BIGINT NOT NULL DEFAULT 1,
                updated_at TEXT COLLATE "C" NOT NULL,
                updated_by_api_key_id TEXT REFERENCES api_keys(id)
            )""",
            """CREATE TABLE alert_events (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                alert_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                message TEXT NOT NULL,
                resource_type TEXT,
                resource_id TEXT,
                dedupe_key TEXT NOT NULL,
                created_at TEXT COLLATE "C" NOT NULL,
                UNIQUE(organization_id, dedupe_key)
            )""",
            "CREATE INDEX alert_events_org_created_idx "
            "ON alert_events(organization_id, created_at DESC)",
            """CREATE TABLE retention_policies (
                organization_id TEXT PRIMARY KEY REFERENCES organizations(id),
                operational_days INTEGER NOT NULL DEFAULT 90,
                audit_days INTEGER NOT NULL DEFAULT 365,
                version BIGINT NOT NULL DEFAULT 1,
                updated_at TEXT COLLATE "C" NOT NULL,
                updated_by_api_key_id TEXT REFERENCES api_keys(id)
            )""",
            """CREATE TABLE provider_health (
                backend TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                checked_at TEXT COLLATE "C" NOT NULL,
                message TEXT NOT NULL,
                checked_by_api_key_id TEXT REFERENCES api_keys(id)
            )""",
            # Written by policy enforcement and by reconciliation, which are
            # not stored here yet; retention already purges both.
            """CREATE TABLE policy_denials (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                api_key_id TEXT REFERENCES api_keys(id),
                policy TEXT NOT NULL,
                message TEXT NOT NULL,
                backend TEXT,
                gpu TEXT,
                requested_timeout_secs INTEGER,
                current_value TEXT,
                limit_value TEXT,
                created_at TEXT COLLATE "C" NOT NULL
            )""",
            "CREATE INDEX policy_denials_org_created_idx "
            "ON policy_denials(organization_id, created_at)",
            """CREATE TABLE provider_observations (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
                observation_id TEXT NOT NULL,
                provider_resource_id TEXT,
                status TEXT NOT NULL,
                observed_at TEXT COLLATE "C" NOT NULL,
                provider_cost_usd TEXT,
                currency TEXT,
                missing INTEGER NOT NULL DEFAULT 0,
                UNIQUE(sandbox_id, observation_id)
            )""",
            "CREATE INDEX provider_observations_sandbox_idx "
            "ON provider_observations(sandbox_id, observed_at)",
        ),
    ),
    (
        2,
        (
            """CREATE TABLE organization_policies (
                organization_id TEXT PRIMARY KEY REFERENCES organizations(id),
                max_concurrent_sandboxes INTEGER,
                hourly_spend_limit_usd TEXT,
                daily_spend_limit_usd TEXT,
                allowed_backends_json TEXT,
                allowed_gpu_types_json TEXT,
                max_sandbox_lifetime_secs INTEGER,
                version BIGINT NOT NULL DEFAULT 1,
                updated_at TEXT COLLATE "C" NOT NULL,
                updated_by_api_key_id TEXT REFERENCES api_keys(id)
            )""",
        ),
    ),
    (
        3,
        (
            """CREATE TABLE executions (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
                request_id TEXT NOT NULL,
                status TEXT NOT NULL,
                response_json TEXT,
                error TEXT,
                created_at TEXT COLLATE "C" NOT NULL,
                completed_at TEXT COLLATE "C",
                request_fingerprint TEXT,
                UNIQUE(organization_id, sandbox_id, request_id)
            )""",
            """CREATE TABLE usage_events (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
                execution_id TEXT REFERENCES executions(id),
                request_id TEXT NOT NULL,
                metric TEXT NOT NULL,
                quantity TEXT NOT NULL,
                unit TEXT NOT NULL,
                provider_cost_usd TEXT NOT NULL,
                customer_cost_usd TEXT NOT NULL,
                created_at TEXT COLLATE "C" NOT NULL,
                UNIQUE(organization_id, sandbox_id, request_id, metric)
            )""",
            "CREATE INDEX usage_events_org_idx "
            "ON usage_events(organization_id, created_at)",
            """CREATE TABLE ledger_entries (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
                usage_event_id TEXT NOT NULL REFERENCES usage_events(id),
                kind TEXT NOT NULL,
                amount_usd TEXT NOT NULL,
                price_version TEXT NOT NULL,
                created_at TEXT COLLATE "C" NOT NULL,
                UNIQUE(usage_event_id, kind)
            )""",
            "CREATE INDEX ledger_entries_org_created_idx "
            "ON ledger_entries(organization_id, created_at)",
            """CREATE TABLE agent_usage (
                execution_id TEXT PRIMARY KEY REFERENCES executions(id),
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
                usage_json TEXT NOT NULL,
                created_at TEXT COLLATE "C" NOT NULL
            )""",
            "CREATE INDEX agent_usage_org_created_idx "
            "ON agent_usage(organization_id, created_at)",
            """CREATE TABLE resource_samples (
                id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
                collected_at TEXT COLLATE "C" NOT NULL,
                sample_json TEXT NOT NULL
            )""",
            "CREATE INDEX resource_samples_sandbox_idx "
            "ON resource_samples(organization_id, sandbox_id, id)",
            "CREATE INDEX resource_samples_time_idx "
            "ON resource_samples(collected_at)",
        ),
    ),
    (
        4,
        (
            """CREATE TABLE lifecycle_costs (
                sandbox_id TEXT PRIMARY KEY REFERENCES sandboxes(id),
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                billable_seconds TEXT NOT NULL,
                estimated_cost_usd TEXT NOT NULL,
                provider_reported_cost_usd TEXT,
                effective_cost_usd TEXT NOT NULL,
                customer_cost_usd TEXT NOT NULL,
                currency TEXT NOT NULL,
                pricing_source TEXT NOT NULL,
                cost_state TEXT NOT NULL,
                updated_at TEXT COLLATE "C" NOT NULL
            )""",
            """CREATE TABLE lifecycle_ledger_entries (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
                observation_id TEXT NOT NULL,
                provider_delta_usd TEXT NOT NULL,
                customer_delta_usd TEXT NOT NULL,
                cost_state TEXT NOT NULL,
                created_at TEXT COLLATE "C" NOT NULL,
                billable_seconds_delta TEXT NOT NULL DEFAULT '0',
                UNIQUE(sandbox_id, observation_id)
            )""",
            "CREATE INDEX lifecycle_ledger_org_idx "
            "ON lifecycle_ledger_entries(organization_id, created_at)",
            """CREATE TABLE lifecycle_observations (
                sandbox_id TEXT NOT NULL REFERENCES sandboxes(id),
                observation_id TEXT NOT NULL,
                PRIMARY KEY(sandbox_id, observation_id)
            )""",
        ),
    ),
    (
        5,
        (
            "ALTER TABLE alert_configurations "
            "ADD COLUMN IF NOT EXISTS unexpected_exit_enabled INTEGER NOT NULL DEFAULT 1",
            "ALTER TABLE alert_configurations "
            "ADD COLUMN IF NOT EXISTS stale_observation_secs INTEGER",
            """CREATE TABLE IF NOT EXISTS webhook_subscriptions (
                id TEXT PRIMARY KEY,
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                url TEXT NOT NULL,
                signing_secret TEXT NOT NULL,
                event_types_json TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT COLLATE "C" NOT NULL,
                created_by_api_key_id TEXT REFERENCES api_keys(id),
                deleted_at TEXT COLLATE "C"
            )""",
            "CREATE INDEX IF NOT EXISTS webhook_subscriptions_org_idx "
            "ON webhook_subscriptions(organization_id, enabled, created_at)",
            """CREATE TABLE IF NOT EXISTS webhook_deliveries (
                id TEXT PRIMARY KEY,
                subscription_id TEXT NOT NULL REFERENCES webhook_subscriptions(id),
                organization_id TEXT NOT NULL REFERENCES organizations(id),
                event_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                status TEXT NOT NULL
                    CHECK(status IN ('pending', 'delivering', 'delivered', 'dead_letter')),
                attempt_count INTEGER NOT NULL DEFAULT 0,
                next_attempt_at TEXT COLLATE "C" NOT NULL,
                claim_token TEXT,
                claimed_at TEXT COLLATE "C",
                lease_expires_at TEXT COLLATE "C",
                last_status_code INTEGER,
                last_error TEXT,
                created_at TEXT COLLATE "C" NOT NULL,
                updated_at TEXT COLLATE "C" NOT NULL,
                UNIQUE(subscription_id, event_id)
            )""",
            "CREATE INDEX IF NOT EXISTS webhook_deliveries_due_idx "
            "ON webhook_deliveries(status, next_attempt_at, created_at)",
            "CREATE INDEX IF NOT EXISTS webhook_deliveries_org_idx "
            "ON webhook_deliveries(organization_id, created_at)",
        ),
    ),
    (
        6,
        (
            "ALTER TABLE organization_policies "
            "ADD COLUMN IF NOT EXISTS create_approval_mode TEXT NOT NULL "
            "DEFAULT 'ignored' "
            "CHECK(create_approval_mode IN ('ignored', 'accepted', 'required'))",
        ),
    ),
    (
        7,
        (
            "ALTER TABLE organization_policies "
            "ADD COLUMN IF NOT EXISTS max_concurrent_jobs INTEGER "
            "CHECK(max_concurrent_jobs IS NULL OR max_concurrent_jobs >= 0)",
            "ALTER TABLE organization_policies "
            "ADD COLUMN IF NOT EXISTS max_concurrent_job_gpus INTEGER "
            "CHECK(max_concurrent_job_gpus IS NULL OR max_concurrent_job_gpus >= 0)",
            "ALTER TABLE organization_policies "
            "ADD COLUMN IF NOT EXISTS max_job_spend_hourly_usd TEXT",
            "ALTER TABLE organization_policies "
            "ADD COLUMN IF NOT EXISTS max_job_spend_daily_usd TEXT",
        ),
    ),
    (
        8,
        (
            "ALTER TABLE retention_policies "
            "ADD COLUMN IF NOT EXISTS snapshot_retention_days INTEGER "
            "CHECK(snapshot_retention_days IS NULL OR snapshot_retention_days >= 1)",
        ),
    ),
)


# The same columns and ordering as the SQLite exports; each statement is a
# complete constant.
_EXPORTS = {
    "usage": (
        (
            "id",
            "sandbox_id",
            "request_id",
            "metric",
            "quantity",
            "unit",
            "provider_cost_usd",
            "customer_cost_usd",
            "created_at",
        ),
        """SELECT id, sandbox_id, request_id, metric, quantity, unit,
                  provider_cost_usd, customer_cost_usd, created_at
           FROM usage_events WHERE organization_id=%s
           ORDER BY created_at, id COLLATE "C" LIMIT %s OFFSET %s""",
    ),
    "costs": (
        (
            "sandbox_id",
            "backend",
            "billable_seconds",
            "estimated_cost_usd",
            "provider_reported_cost_usd",
            "effective_cost_usd",
            "customer_cost_usd",
            "currency",
            "pricing_source",
            "cost_state",
            "updated_at",
        ),
        """SELECT c.sandbox_id, s.backend, c.billable_seconds,
                  c.estimated_cost_usd, c.provider_reported_cost_usd,
                  c.effective_cost_usd, c.customer_cost_usd, c.currency,
                  c.pricing_source, c.cost_state, c.updated_at
           FROM lifecycle_costs c JOIN sandboxes s ON s.id=c.sandbox_id
           WHERE c.organization_id=%s
           ORDER BY c.updated_at, c.sandbox_id COLLATE "C"
           LIMIT %s OFFSET %s""",
    ),
    "ledger": (
        (
            "id",
            "sandbox_id",
            "kind",
            "reference_id",
            "runtime_seconds",
            "provider_delta_usd",
            "customer_delta_usd",
            "cost_state",
            "created_at",
        ),
        """SELECT id, sandbox_id, kind, reference_id, runtime_seconds,
                  provider_delta_usd, customer_delta_usd, cost_state,
                  created_at FROM (
               SELECT id, organization_id, sandbox_id, kind,
                      usage_event_id AS reference_id,
                      '0' AS runtime_seconds,
                      CASE WHEN kind='provider_cost'
                          THEN amount_usd ELSE '0' END AS provider_delta_usd,
                      CASE WHEN kind='customer_cost'
                          THEN amount_usd ELSE '0' END AS customer_delta_usd,
                      'execution' AS cost_state, created_at
               FROM ledger_entries
               UNION ALL
               SELECT id, organization_id, sandbox_id, 'lifecycle' AS kind,
                      observation_id AS reference_id,
                      billable_seconds_delta AS runtime_seconds,
                      provider_delta_usd, customer_delta_usd, cost_state,
                      created_at FROM lifecycle_ledger_entries
           ) AS entries WHERE organization_id=%s
           ORDER BY created_at COLLATE "C", id COLLATE "C"
           LIMIT %s OFFSET %s""",
    ),
}


class PostgresStore(
    PostgresAuthorityStore, PostgresSandboxRecordStore, LifecycleAccounting
):
    """One PostgreSQL database for organizations, keys, audit and sandboxes.

    It shares the ``organizations``, ``api_keys`` and ``audit_log`` tables
    with the hosted-job repository, which can be built on the same
    connections. On top of the authority and sandbox-record stores it holds
    everything else in the ``SandboxStore`` protocol, so ``SandboxService`` runs
    on it unchanged. The rules it applies (policies, execution replay,
    lifecycle cost, reconciliation, cost summaries) are the shared ones SQLite
    uses; only the SQL and the locking are its own.
    """

    _stores_policies = True

    def __init__(
        self, connections: ConnectionSource, *, key_pepper: str
    ) -> None:
        PostgresAuthorityStore.__init__(
            self, connections, key_pepper=key_pepper
        )
        PostgresSandboxRecordStore.__init__(
            self, connections, key_pepper=key_pepper
        )
        apply_migrations(
            connections,
            _CONTROL_PLANE_JOURNAL,
            _CONTROL_PLANE_MIGRATIONS,
            requires_table="sandboxes",
            missing_message="The control plane requires the sandbox records",
        )

    def _digest(self, secret: str) -> str:
        return api_key_digest(self._pepper, secret)

    def get_policy(self, organization_id: str) -> OrganizationPolicy:
        with transaction(self._connections) as cursor:
            cursor.execute(
                "SELECT * FROM organization_policies WHERE organization_id=%s",
                (organization_id,),
            )
            row = cursor.fetchone()
        if row is None:
            return OrganizationPolicy(organization_id=organization_id)
        return policy_from_row(row)

    def set_policy(
        self,
        organization_id: str,
        *,
        actor_api_key_id: str,
        max_concurrent_sandboxes: int | None,
        hourly_spend_limit_usd: Decimal | None,
        daily_spend_limit_usd: Decimal | None,
        allowed_backends: Iterable[str] | None,
        allowed_gpu_types: Iterable[str] | None,
        max_sandbox_lifetime_secs: int | None,
        create_approval_mode: str = "ignored",
        update_create_approval_mode: bool = False,
        max_concurrent_jobs: int | None = None,
        update_max_concurrent_jobs: bool = False,
        max_concurrent_job_gpus: int | None = None,
        update_max_concurrent_job_gpus: bool = False,
        max_job_spend_hourly_usd: Decimal | None = None,
        update_max_job_spend_hourly_usd: bool = False,
        max_job_spend_daily_usd: Decimal | None = None,
        update_max_job_spend_daily_usd: bool = False,
        timestamp: str | None = None,
    ) -> OrganizationPolicy:
        if create_approval_mode not in {"ignored", "accepted", "required"}:
            raise ValueError(
                "create_approval_mode must be one of: ignored, accepted, required"
            )
        backend_values = normalized_policy_values(allowed_backends)
        gpu_values = normalized_policy_values(allowed_gpu_types)
        with transaction(self._connections) as cursor:
            # Not while a creation is being checked against the old policy.
            self._lock_organization_policy(cursor, organization_id)
            cursor.execute(
                """INSERT INTO organization_policies AS p (
                       organization_id, max_concurrent_sandboxes,
                       hourly_spend_limit_usd, daily_spend_limit_usd,
                       allowed_backends_json, allowed_gpu_types_json,
                       max_sandbox_lifetime_secs, create_approval_mode,
                       max_concurrent_jobs, max_concurrent_job_gpus,
                       max_job_spend_hourly_usd, max_job_spend_daily_usd,
                       version, updated_at, updated_by_api_key_id
                   ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 1, %s, %s)
                   ON CONFLICT (organization_id) DO UPDATE SET
                       max_concurrent_sandboxes=excluded.max_concurrent_sandboxes,
                       hourly_spend_limit_usd=excluded.hourly_spend_limit_usd,
                       daily_spend_limit_usd=excluded.daily_spend_limit_usd,
                       allowed_backends_json=excluded.allowed_backends_json,
                       allowed_gpu_types_json=excluded.allowed_gpu_types_json,
                       max_sandbox_lifetime_secs=excluded.max_sandbox_lifetime_secs,
                       create_approval_mode=CASE
                           WHEN %s THEN excluded.create_approval_mode
                           ELSE p.create_approval_mode
                       END,
                       max_concurrent_jobs=CASE
                           WHEN %s THEN excluded.max_concurrent_jobs
                           ELSE p.max_concurrent_jobs
                       END,
                       max_concurrent_job_gpus=CASE
                           WHEN %s THEN excluded.max_concurrent_job_gpus
                           ELSE p.max_concurrent_job_gpus
                       END,
                       max_job_spend_hourly_usd=CASE
                           WHEN %s THEN excluded.max_job_spend_hourly_usd
                           ELSE p.max_job_spend_hourly_usd
                       END,
                       max_job_spend_daily_usd=CASE
                           WHEN %s THEN excluded.max_job_spend_daily_usd
                           ELSE p.max_job_spend_daily_usd
                       END,
                       version=p.version+1,
                       updated_at=excluded.updated_at,
                       updated_by_api_key_id=excluded.updated_by_api_key_id""",
                (
                    organization_id,
                    max_concurrent_sandboxes,
                    str(hourly_spend_limit_usd)
                    if hourly_spend_limit_usd is not None
                    else None,
                    str(daily_spend_limit_usd)
                    if daily_spend_limit_usd is not None
                    else None,
                    json.dumps(backend_values)
                    if backend_values is not None
                    else None,
                    json.dumps(gpu_values) if gpu_values is not None else None,
                    max_sandbox_lifetime_secs,
                    create_approval_mode,
                    max_concurrent_jobs,
                    max_concurrent_job_gpus,
                    str(max_job_spend_hourly_usd)
                    if max_job_spend_hourly_usd is not None
                    else None,
                    str(max_job_spend_daily_usd)
                    if max_job_spend_daily_usd is not None
                    else None,
                    timestamp or _now(),
                    actor_api_key_id,
                    bool(update_create_approval_mode),
                    bool(update_max_concurrent_jobs),
                    bool(update_max_concurrent_job_gpus),
                    bool(update_max_job_spend_hourly_usd),
                    bool(update_max_job_spend_daily_usd),
                ),
            )
        return self.get_policy(organization_id)

    def _policy_denial(
        self,
        cursor: Any,
        organization_id: str,
        *,
        backend: str,
        gpu: object,
        requested_timeout_secs: object,
        timestamp: str,
        api_key_id: str | None,
    ) -> PolicyDeniedError | None:
        """Apply the shared policy rules, recording a denial in the claim."""
        cursor.execute(
            "SELECT * FROM organization_policies WHERE organization_id=%s",
            (organization_id,),
        )
        row = cursor.fetchone()
        if row is None:
            return None

        def count_active() -> int:
            cursor.execute(
                """SELECT COUNT(*) AS active FROM sandboxes
                   WHERE organization_id=%s
                   AND (status IN ('creating', 'running', 'stopping')
                        OR resource_hold=1)""",
                (organization_id,),
            )
            return cursor.fetchone()["active"]

        def spend_between(start: str, end: str) -> Decimal:
            return self._spend_between(cursor, organization_id, start, end)

        denied = policy_violation(
            policy_from_row(row),
            backend=backend,
            gpu=gpu,
            requested_timeout_secs=requested_timeout_secs,
            timestamp=timestamp,
            count_active=count_active,
            spend_between=spend_between,
        )
        if denied is not None:
            cursor.execute(
                """INSERT INTO policy_denials(
                       id, organization_id, api_key_id, policy, message,
                       backend, gpu, requested_timeout_secs, current_value,
                       limit_value, created_at
                   ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                (
                    _id("deny"),
                    organization_id,
                    api_key_id,
                    denied.policy,
                    str(denied),
                    backend,
                    gpu,
                    requested_timeout_secs,
                    str(denied.current) if denied.current is not None else None,
                    str(denied.limit) if denied.limit is not None else None,
                    timestamp,
                ),
            )
        return denied

    def fingerprint_execution_request(self, payload: dict) -> str:
        """Key an ordinary execution's canonical request digest with the store pepper."""
        return request_fingerprint(self._pepper, payload)

    def begin_execution(
        self,
        organization_id: str,
        sandbox_id: str,
        request_id: str,
        *,
        request_fingerprint: str | None = None,
    ) -> tuple[str, dict | None]:
        """Claim a request ID once, whichever instances receive it.

        The first caller gets a new running execution. Anyone repeating the
        key gets the saved response if that execution completed with the
        same request, and a conflict otherwise.
        """
        execution_id = _id("exe")
        with transaction(self._connections) as cursor:
            # A concurrent claim of this key blocks here until the other
            # transaction ends, then inserts nothing.
            cursor.execute(
                """INSERT INTO executions(
                       id, organization_id, sandbox_id, request_id, status,
                       created_at, request_fingerprint
                   ) VALUES (%s, %s, %s, %s, 'running', %s, %s)
                   ON CONFLICT (organization_id, sandbox_id, request_id)
                   DO NOTHING""",
                (
                    execution_id,
                    organization_id,
                    sandbox_id,
                    request_id,
                    _now(),
                    request_fingerprint,
                ),
            )
            if cursor.rowcount == 1:
                return execution_id, None
            cursor.execute(
                """SELECT id, status, response_json, error,
                          request_fingerprint FROM executions
                   WHERE organization_id=%s AND sandbox_id=%s
                         AND request_id=%s""",
                (organization_id, sandbox_id, request_id),
            )
            row = cursor.fetchone()
        if row is None:
            # Only reachable above READ COMMITTED; never invent a result.
            raise ConflictError("execution claim is not visible")
        return row["id"], replay_claimed_execution(row, request_fingerprint)

    def _insert_agent_usage(
        self, cursor: Any, execution_id: str, usage: dict
    ) -> None:
        # Atomic with execution completion; one usage row per execution.
        cursor.execute(
            """INSERT INTO agent_usage(
                   execution_id, organization_id, sandbox_id, usage_json,
                   created_at)
               SELECT id, organization_id, sandbox_id, %s, %s
               FROM executions WHERE id=%s
               ON CONFLICT (execution_id) DO NOTHING""",
            (json.dumps(usage), _now(), execution_id),
        )

    def finish_execution(
        self,
        execution_id: str,
        response: dict,
        *,
        agent_usage: dict | None = None,
    ) -> None:
        persisted_response = sanitize_execution_response(response)
        with transaction(self._connections) as cursor:
            cursor.execute(
                """UPDATE executions
                   SET status='completed', response_json=%s, completed_at=%s
                   WHERE id=%s""",
                (json.dumps(persisted_response), _now(), execution_id),
            )
            if agent_usage is not None:
                self._insert_agent_usage(cursor, execution_id, agent_usage)

    def fail_execution(
        self, execution_id: str, error: str, *, agent_usage: dict | None = None
    ) -> None:
        with transaction(self._connections) as cursor:
            cursor.execute(
                """UPDATE executions
                   SET status='failed', error=%s, completed_at=%s
                   WHERE id=%s""",
                (error, _now(), execution_id),
            )
            if agent_usage is not None:
                self._insert_agent_usage(cursor, execution_id, agent_usage)

    def get_execution(
        self, organization_id: str, sandbox_id: str, execution_id: str
    ) -> dict:
        with transaction(self._connections) as cursor:
            cursor.execute(
                """SELECT id, sandbox_id, request_id, status, response_json,
                          error, created_at, completed_at
                   FROM executions
                   WHERE id=%s AND organization_id=%s AND sandbox_id=%s""",
                (execution_id, organization_id, sandbox_id),
            )
            row = cursor.fetchone()
        if row is None:
            raise NotFoundError("execution not found")
        return {
            "id": row["id"],
            "sandbox_id": row["sandbox_id"],
            "request_id": row["request_id"],
            "status": row["status"],
            "response": (
                json.loads(row["response_json"])
                if row["response_json"]
                else None
            ),
            "error": row["error"],
            "created_at": row["created_at"],
            "completed_at": row["completed_at"],
        }

    def cancel_execution(
        self, organization_id: str, sandbox_id: str, execution_id: str
    ) -> dict:
        with transaction(self._connections) as cursor:
            cursor.execute(
                """SELECT id, status FROM executions
                   WHERE id=%s AND organization_id=%s AND sandbox_id=%s
                   FOR UPDATE""",
                (execution_id, organization_id, sandbox_id),
            )
            row = cursor.fetchone()
            if row is None:
                raise NotFoundError("execution not found")
            if row["status"] == "running":
                cursor.execute(
                    """UPDATE executions
                       SET status='cancelled', completed_at=%s
                       WHERE id=%s AND status='running'""",
                    (_now(), execution_id),
                )
        return self.get_execution(organization_id, sandbox_id, execution_id)

    def _stored_execution(
        self, organization_id: str, sandbox_id: str, request_id: str
    ) -> dict | None:
        with transaction(self._connections) as cursor:
            cursor.execute(
                """SELECT status, response_json, error, request_fingerprint
                   FROM executions
                   WHERE organization_id=%s AND sandbox_id=%s
                         AND request_id=%s""",
                (organization_id, sandbox_id, request_id),
            )
            return cursor.fetchone()

    def cached_execution(
        self,
        organization_id: str,
        sandbox_id: str,
        request_id: str,
        fingerprint: str,
    ) -> dict | None:
        """Replay a verified result without needing a live sandbox runtime."""
        return replay_cached_execution(
            self._stored_execution(organization_id, sandbox_id, request_id),
            fingerprint,
            agent=False,
        )

    def cached_agent_execution(
        self,
        organization_id: str,
        sandbox_id: str,
        request_id: str,
        fingerprint: str,
    ) -> dict | None:
        """Replay completed agent requests even after runtime shutdown/restart."""
        return replay_cached_execution(
            self._stored_execution(organization_id, sandbox_id, request_id),
            fingerprint,
            agent=True,
        )

    def record_runtime_usage(
        self,
        *,
        organization_id: str,
        sandbox_id: str,
        execution_id: str | None,
        request_id: str,
        runtime_seconds: Decimal,
        provider_cost_usd: Decimal,
        customer_cost_usd: Decimal,
        price_version: str,
    ) -> bool:
        """Meter a request once: one usage event and its two ledger entries."""
        from psycopg import IntegrityError

        event_id = _id("use")
        created_at = _now()
        try:
            with transaction(self._connections) as cursor:
                cursor.execute(
                    """INSERT INTO usage_events(
                           id, organization_id, sandbox_id, execution_id,
                           request_id, metric, quantity, unit,
                           provider_cost_usd, customer_cost_usd, created_at
                       ) VALUES (%s, %s, %s, %s, %s, 'runtime_seconds', %s,
                                 'second', %s, %s, %s)
                       ON CONFLICT (organization_id, sandbox_id, request_id,
                                    metric) DO NOTHING""",
                    (
                        event_id,
                        organization_id,
                        sandbox_id,
                        execution_id,
                        request_id,
                        str(runtime_seconds),
                        str(provider_cost_usd),
                        str(customer_cost_usd),
                        created_at,
                    ),
                )
                if cursor.rowcount != 1:
                    return False
                for kind, amount in (
                    ("provider_cost", provider_cost_usd),
                    ("customer_cost", customer_cost_usd),
                ):
                    cursor.execute(
                        """INSERT INTO ledger_entries(
                               id, organization_id, sandbox_id,
                               usage_event_id, kind, amount_usd,
                               price_version, created_at
                           ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
                        (
                            _id("led"),
                            organization_id,
                            sandbox_id,
                            event_id,
                            kind,
                            str(amount),
                            price_version,
                            created_at,
                        ),
                    )
            return True
        except IntegrityError:
            # As in SQLite: usage that cannot be attached is not recorded.
            return False

    def record_resource_sample(
        self, organization_id: str, sandbox_id: str, sample: dict
    ) -> None:
        """Keep the latest 240 observations, excluding terminated sandboxes."""
        with transaction(self._connections) as cursor:
            # One writer per sandbox at a time: two that trimmed from the
            # same snapshot would each leave their own row over the cap.
            key = hashlib.sha256(
                f"samples\0{organization_id}\0{sandbox_id}".encode()
            ).digest()[:8]
            cursor.execute(
                "SELECT pg_advisory_xact_lock(%s)",
                (int.from_bytes(key, "big", signed=True),),
            )
            cursor.execute(
                """INSERT INTO resource_samples(
                       organization_id, sandbox_id, collected_at, sample_json)
                   SELECT organization_id, id, %s, %s FROM sandboxes
                   WHERE organization_id=%s AND id=%s AND status='running'""",
                (
                    sample["collected_at"],
                    json.dumps(sample, allow_nan=False),
                    organization_id,
                    sandbox_id,
                ),
            )
            cursor.execute(
                """DELETE FROM resource_samples
                   WHERE organization_id=%s AND sandbox_id=%s
                   AND id NOT IN (
                       SELECT id FROM resource_samples
                       WHERE organization_id=%s AND sandbox_id=%s
                       ORDER BY id DESC LIMIT 240)""",
                (organization_id, sandbox_id, organization_id, sandbox_id),
            )

    def resource_samples(
        self, organization_id: str, sandbox_id: str
    ) -> list[dict]:
        """Return bounded, tenant-scoped history in chronological order."""
        with transaction(self._connections) as cursor:
            cursor.execute(
                """SELECT sample_json FROM resource_samples
                   WHERE organization_id=%s AND sandbox_id=%s
                   ORDER BY id DESC LIMIT 240""",
                (organization_id, sandbox_id),
            )
            rows = cursor.fetchall()
        return [json.loads(row["sample_json"]) for row in reversed(rows)]

    def prune_resource_samples(self, before: str) -> None:
        """Expire telemetry independently of billing/audit retention."""
        with transaction(self._connections) as cursor:
            cursor.execute(
                "DELETE FROM resource_samples WHERE collected_at < %s",
                (before,),
            )

    def agent_runs(
        self,
        organization_id: str,
        *,
        sandbox_id: str | None = None,
        start: str | None = None,
        end: str | None = None,
    ) -> list[dict]:
        """Read durable, tenant-scoped run usage; timestamps use [start, end)."""
        start_at = _parse_time_bound(start, "start")
        end_at = _parse_time_bound(end, "end")
        if start_at is not None and end_at is not None and start_at >= end_at:
            raise ValueError("start must be before end")
        sandbox = sandbox_id
        lower = start_at.isoformat() if start_at else None
        upper = end_at.isoformat() if end_at else None
        with transaction(self._connections) as cursor:
            cursor.execute(
                """SELECT a.*, s.backend FROM agent_usage a
                   JOIN sandboxes s ON s.id=a.sandbox_id
                   WHERE a.organization_id=%s
                   AND (%s::text IS NULL OR a.sandbox_id=%s)
                   AND (%s::text IS NULL OR a.created_at>=%s)
                   AND (%s::text IS NULL OR a.created_at<%s)
                   ORDER BY a.created_at DESC, a.execution_id""",
                (organization_id, sandbox, sandbox, lower, lower, upper, upper),
            )
            return [agent_run_from_row(row) for row in cursor.fetchall()]

    def summarize_agent_usage(
        self,
        organization_id: str,
        *,
        group_by: str = "sandbox",
        start: str | None = None,
        end: str | None = None,
    ) -> dict[str, dict]:
        # Before the read, so an invalid grouping is reported first.
        validate_agent_grouping(group_by)
        return summarize_agent_runs(
            self.agent_runs(organization_id, start=start, end=end), group_by
        )

    @staticmethod
    def _spend_between(
        cursor: Any, organization_id: str, start: str, end: str
    ) -> Decimal:
        """Return customer spend posted in ``[start, end]``, as SQLite does."""
        cursor.execute(
            """SELECT customer_delta_usd AS amount FROM lifecycle_ledger_entries
               WHERE organization_id=%s AND created_at>=%s AND created_at<=%s""",
            (organization_id, start, end),
        )
        lifecycle = [row["amount"] for row in cursor.fetchall()]
        cursor.execute(
            """SELECT u.customer_cost_usd AS amount FROM usage_events u
               WHERE u.organization_id=%s
               AND u.created_at>=%s AND u.created_at<=%s
               AND NOT EXISTS (SELECT 1 FROM lifecycle_costs lc
                               WHERE lc.sandbox_id=u.sandbox_id)""",
            (organization_id, start, end),
        )
        legacy = [row["amount"] for row in cursor.fetchall()]
        return sum_amounts([*lifecycle, *legacy])

    def policy_summary(
        self, organization_id: str, *, timestamp: str | None = None
    ) -> dict:
        when, hour_start, day_start = spend_window_starts(timestamp or _now())
        policy = self.get_policy(organization_id)
        with transaction(self._connections) as cursor:
            cursor.execute(
                """SELECT COUNT(*) AS active FROM sandboxes
                   WHERE organization_id=%s
                   AND (status IN ('creating', 'running', 'stopping')
                        OR resource_hold=1)""",
                (organization_id,),
            )
            active = cursor.fetchone()["active"]
            hourly = self._spend_between(
                cursor,
                organization_id,
                hour_start.isoformat(),
                when.isoformat(),
            )
            daily = self._spend_between(
                cursor, organization_id, day_start.isoformat(), when.isoformat()
            )
            cursor.execute(
                """SELECT d.policy, d.message, d.backend, d.gpu,
                          d.requested_timeout_secs, d.current_value,
                          d.limit_value, d.created_at, d.api_key_id,
                          (SELECT k.name FROM api_keys k
                           WHERE k.id=d.api_key_id) AS api_key_name
                   FROM policy_denials d WHERE d.organization_id=%s
                   ORDER BY d.created_at DESC LIMIT 20""",
                (organization_id,),
            )
            denials = [dict(row) for row in cursor.fetchall()]
        return {
            "policy": policy,
            "usage": {
                "active_sandboxes": active,
                "hourly_spend_usd": str(hourly),
                "daily_spend_usd": str(daily),
            },
            "denials": denials,
        }

    # -- LifecycleAccounting storage primitives -----------------------------

    @contextmanager
    def _accounting_transaction(
        self, connection: Any = None, *, immediate: bool = True
    ) -> Iterator[Any]:
        if connection is not None:
            yield connection
            return
        with transaction(self._connections) as cursor:
            yield cursor

    def _tx_sandbox_row(self, tx: Any, organization_id: str, sandbox_id: str):
        # The row lock is this store's write lock: every lifecycle
        # transition and every accounting write for the sandbox takes it, so
        # what is decided from this row cannot be overtaken before commit.
        tx.execute(
            "SELECT * FROM sandboxes WHERE id=%s AND organization_id=%s "
            "FOR UPDATE",
            (sandbox_id, organization_id),
        )
        return tx.fetchone()

    def _tx_provider_observations(self, tx: Any, sandbox_id: str):
        tx.execute(
            "SELECT status, observed_at FROM provider_observations "
            "WHERE sandbox_id=%s",
            (sandbox_id,),
        )
        return [(row["status"], row["observed_at"]) for row in tx.fetchall()]

    def _tx_observation_identity_used(
        self, tx: Any, sandbox_id: str, observation_id: str
    ) -> bool:
        tx.execute(
            """SELECT 1 FROM provider_observations
               WHERE sandbox_id=%s AND observation_id=%s
               UNION ALL
               SELECT 1 FROM lifecycle_observations
               WHERE sandbox_id=%s AND observation_id=%s""",
            (sandbox_id, observation_id, sandbox_id, observation_id),
        )
        return tx.fetchone() is not None

    def _tx_insert_provider_observation(self, tx: Any, values: tuple) -> bool:
        from psycopg import IntegrityError

        try:
            # A savepoint: a refused insert must not abort the caller's
            # transaction, which goes on to decide what else to keep.
            with tx.connection.transaction():
                tx.execute(
                    """INSERT INTO provider_observations(
                           id, organization_id, sandbox_id, observation_id,
                           provider_resource_id, status, observed_at,
                           provider_cost_usd, currency, missing
                       ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                    (_id("obs"), *values),
                )
        except IntegrityError:
            return False
        return True

    def _tx_update_observed_lifecycle(
        self,
        tx: Any,
        organization_id: str,
        sandbox_id: str,
        *,
        observed_at: str,
        missing: bool,
        normalized: str | None,
        observed_state: str | None = None,
        provider_uid: str | None = None,
    ) -> int:
        change_seq = self._next_sandbox_change_seq(tx, organization_id)
        tx.execute(
            """UPDATE sandboxes SET last_provider_observed_at=%(at)s,
                   provider_missing=%(missing)s,
                   status=COALESCE(%(to)s::text, status),
                   observed_state=COALESCE(%(obs)s::text, observed_state),
                   provider_uid=COALESCE(provider_uid, %(uid)s::text),
                   resource_hold=CASE
                       WHEN %(to)s::text IN ('destroyed', 'failed') THEN 0
                       ELSE resource_hold END,
                   provisioning_at=CASE WHEN %(to)s::text = 'creating'
                       THEN COALESCE(provisioning_at, %(at)s)
                       ELSE provisioning_at END,
                   running_at=CASE WHEN %(to)s::text = 'running'
                       THEN COALESCE(running_at, %(at)s) ELSE running_at END,
                   stopping_at=CASE WHEN %(to)s::text = 'stopping'
                       THEN COALESCE(stopping_at, %(at)s) ELSE stopping_at END,
                   failed_at=CASE WHEN %(to)s::text = 'failed'
                       THEN %(at)s ELSE failed_at END,
                   terminated_at=CASE WHEN %(to)s::text = 'destroyed'
                       THEN %(at)s ELSE terminated_at END,
                   change_seq=%(seq)s,
                   version=version+1
               WHERE id=%(id)s AND organization_id=%(org)s""",
            {
                "at": observed_at,
                "missing": int(missing),
                "to": normalized,
                "obs": observed_state,
                "uid": provider_uid,
                "seq": change_seq,
                "id": sandbox_id,
                "org": organization_id,
            },
        )
        return tx.rowcount

    def _tx_invalidate_attachment(self, tx: Any, sandbox_id: str) -> None:
        self._invalidate_attachment(tx, sandbox_id)

    def _tx_lifecycle_cost_row(
        self, tx: Any, organization_id: str, sandbox_id: str
    ):
        tx.execute(
            """SELECT billable_seconds, estimated_cost_usd,
                      provider_reported_cost_usd, effective_cost_usd,
                      customer_cost_usd, currency, pricing_source, cost_state,
                      updated_at
               FROM lifecycle_costs
               WHERE sandbox_id=%s AND organization_id=%s""",
            (sandbox_id, organization_id),
        )
        row = tx.fetchone()
        return tuple(row.values()) if row is not None else None

    def _tx_claim_lifecycle_observation(
        self, tx: Any, sandbox_id: str, observation_id: str
    ) -> bool:
        tx.execute(
            """INSERT INTO lifecycle_observations(sandbox_id, observation_id)
               VALUES (%s, %s) ON CONFLICT DO NOTHING""",
            (sandbox_id, observation_id),
        )
        return tx.rowcount == 1

    def _tx_write_lifecycle_cost(
        self,
        tx: Any,
        *,
        organization_id: str,
        sandbox_id: str,
        entries: list[tuple],
        cost: tuple,
        state: str,
        currency: str,
        pricing_source: str,
    ) -> None:
        tx.execute(
            """SELECT billable_seconds, estimated_cost_usd,
                      provider_reported_cost_usd, effective_cost_usd,
                      customer_cost_usd, currency, pricing_source, cost_state,
                      updated_at
               FROM lifecycle_costs WHERE sandbox_id=%s""",
            (sandbox_id,),
        )
        previous = tx.fetchone()
        cost_changed = previous is None or tuple(previous.values())[:8] != (
            tuple(cost[:8])
        )
        persisted_cost = (
            cost if cost_changed else (*cost[:8], previous["updated_at"])
        )
        for entry in entries:
            tx.execute(
                """INSERT INTO lifecycle_ledger_entries(
                       id, organization_id, sandbox_id, observation_id,
                       provider_delta_usd, customer_delta_usd, cost_state,
                       created_at, billable_seconds_delta
                   ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                (_id("lcl"), organization_id, sandbox_id, *entry),
            )
        tx.execute(
            """INSERT INTO lifecycle_costs(
                   sandbox_id, organization_id, billable_seconds,
                   estimated_cost_usd, provider_reported_cost_usd,
                   effective_cost_usd, customer_cost_usd, currency,
                   pricing_source, cost_state, updated_at
               ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
               ON CONFLICT (sandbox_id) DO UPDATE SET
                   billable_seconds=excluded.billable_seconds,
                   estimated_cost_usd=excluded.estimated_cost_usd,
                   provider_reported_cost_usd=excluded.provider_reported_cost_usd,
                   effective_cost_usd=excluded.effective_cost_usd,
                   customer_cost_usd=excluded.customer_cost_usd,
                   currency=excluded.currency,
                   pricing_source=excluded.pricing_source,
                   cost_state=excluded.cost_state,
                   updated_at=excluded.updated_at""",
            (sandbox_id, organization_id, *persisted_cost),
        )
        if cost_changed:
            change_seq = self._next_sandbox_change_seq(tx, organization_id)
            tx.execute(
                "UPDATE sandboxes SET cost_state=%s, currency=%s, "
                "pricing_source=%s, change_seq=%s WHERE id=%s",
                (state, currency, pricing_source, change_seq, sandbox_id),
            )
        else:
            tx.execute(
                "UPDATE sandboxes SET cost_state=%s, currency=%s, "
                "pricing_source=%s WHERE id=%s",
                (state, currency, pricing_source, sandbox_id),
            )

    def sandbox_lifecycle_costs(
        self, organization_id: str, sandbox_ids: Iterable[str]
    ) -> dict[str, dict[str, str | None]]:
        """Return latest lifecycle cost rows keyed by ``sandbox_id``."""
        ids = list(dict.fromkeys(sandbox_ids))
        if not ids:
            return {}
        with transaction(self._connections) as cursor:
            cursor.execute(
                """
                SELECT sandbox_id, billable_seconds, estimated_cost_usd,
                       effective_cost_usd, updated_at
                FROM lifecycle_costs
                WHERE organization_id = %s
                  AND sandbox_id = ANY(%s)
                """,
                (organization_id, ids),
            )
            rows = cursor.fetchall()
        return {
            row["sandbox_id"]: {
                "billable_seconds": row["billable_seconds"],
                "estimated_cost_usd": row["estimated_cost_usd"],
                "effective_cost_usd": row["effective_cost_usd"],
                "updated_at": row["updated_at"],
            }
            for row in rows
        }

    def sandbox_detail(self, organization_id: str, sandbox_id: str) -> dict:
        """Return tenant-scoped operational history for a sandbox."""
        with transaction(self._connections) as cursor:
            sandbox = self._load(cursor, sandbox_id, organization_id)
            cursor.execute(
                """SELECT attempt_number, status, error_json, retry_status,
                          cleanup_status, provider_resource_id, started_at,
                          completed_at
                   FROM sandbox_creation_attempts WHERE sandbox_id=%s
                   ORDER BY attempt_number""",
                (sandbox_id,),
            )
            attempts = cursor.fetchall()
            cursor.execute(
                """SELECT id, request_id, status, response_json, error,
                          created_at, completed_at FROM executions
                   WHERE sandbox_id=%s AND organization_id=%s
                   ORDER BY created_at DESC""",
                (sandbox_id, organization_id),
            )
            executions = cursor.fetchall()
            cursor.execute(
                """SELECT billable_seconds, estimated_cost_usd,
                          provider_reported_cost_usd, effective_cost_usd,
                          customer_cost_usd, currency, pricing_source,
                          cost_state, updated_at FROM lifecycle_costs
                   WHERE sandbox_id=%s AND organization_id=%s""",
                (sandbox_id, organization_id),
            )
            cost = cursor.fetchone()
            cursor.execute(
                """SELECT observation_id, provider_resource_id, status,
                          observed_at, provider_cost_usd, currency, missing
                   FROM provider_observations
                   WHERE sandbox_id=%s AND organization_id=%s
                   ORDER BY observed_at DESC""",
                (sandbox_id, organization_id),
            )
            observations = cursor.fetchall()
        return sandbox_detail_from_rows(
            sandbox, attempts, executions, cost, observations
        )

    def summarize_costs(
        self,
        organization_id: str,
        *,
        group_by: str = "sandbox",
        start: str | None = None,
        end: str | None = None,
    ) -> list[CostSummary]:
        if group_by not in {"sandbox", "backend", "day"}:
            raise ValueError("group_by must be sandbox, backend, or day")
        start_at = _parse_time_bound(start, "start")
        end_at = _parse_time_bound(end, "end")
        if start_at is not None and end_at is not None and start_at >= end_at:
            raise ValueError("start must be before end")
        lower = start_at.isoformat() if start_at else None
        upper = end_at.isoformat() if end_at else None
        with transaction(self._connections) as cursor:
            cursor.execute(
                """SELECT u.sandbox_id, s.backend, u.created_at, u.quantity,
                          u.provider_cost_usd, u.customer_cost_usd
                   FROM usage_events u
                   JOIN sandboxes s ON s.id = u.sandbox_id
                   WHERE u.organization_id=%s
                     AND (%s::text IS NULL OR u.created_at >= %s)
                     AND (%s::text IS NULL OR u.created_at < %s)
                     AND NOT EXISTS (SELECT 1 FROM lifecycle_costs lc
                                     WHERE lc.sandbox_id = u.sandbox_id)
                   ORDER BY u.created_at""",
                (organization_id, lower, lower, upper, upper),
            )
            rows = cursor.fetchall()
            cursor.execute(
                """SELECT l.sandbox_id, s.backend, l.created_at,
                          l.billable_seconds_delta AS quantity,
                          l.provider_delta_usd AS provider_cost_usd,
                          l.customer_delta_usd AS customer_cost_usd
                   FROM lifecycle_ledger_entries l
                   JOIN sandboxes s ON s.id = l.sandbox_id
                   WHERE l.organization_id=%s""",
                (organization_id,),
            )
            lifecycle_rows = cursor.fetchall()
        return summarize_cost_rows(
            rows, lifecycle_rows, group_by, start_at=start_at, end_at=end_at
        )

    def export_rows(
        self,
        organization_id: str,
        *,
        kind: str,
        offset: int,
        limit: int,
    ) -> tuple[list[str], list[dict], int | None]:
        """Read one tenant-scoped page for a stable CSV export contract."""
        if kind not in _EXPORTS:
            raise ValueError("unsupported export kind")
        columns, query = _EXPORTS[kind]
        with transaction(self._connections) as cursor:
            cursor.execute(query, (organization_id, limit + 1, offset))
            rows = cursor.fetchall()
        has_more = len(rows) > limit
        return (
            list(columns),
            [dict(row) for row in rows[:limit]],
            (offset + limit if has_more else None),
        )

    def revoke_api_key(self, organization_id: str, key_id: str) -> None:
        with transaction(self._connections) as cursor:
            cursor.execute(
                """UPDATE api_keys SET revoked_at=%s
                   WHERE id=%s AND organization_id=%s AND revoked_at IS NULL""",
                (_now(), key_id, organization_id),
            )
            if cursor.rowcount == 0:
                raise NotFoundError("API key not found")

    def rotate_api_key(
        self,
        organization_id: str,
        key_id: str,
        *,
        overlap_secs: int = 3600,
        name: str | None = None,
        timestamp: str | None = None,
    ) -> tuple[IssuedAPIKey, str]:
        if overlap_secs < 0:
            raise ValueError("overlap_secs must be non-negative")
        now_iso = _normalize_expiration(timestamp) if timestamp else _now()
        assert now_iso is not None
        now_dt = datetime.fromisoformat(now_iso).astimezone(timezone.utc)
        target_expiry = (now_dt + timedelta(seconds=overlap_secs)).isoformat()
        secret = "bsk_live_" + secrets.token_urlsafe(32)
        prefix = secret[:17]
        new_key_id = _id("key")
        with transaction(self._connections) as cursor:
            cursor.execute(
                """SELECT id, name, scopes_json, expires_at, revoked_at
                   FROM api_keys
                   WHERE id=%s AND organization_id=%s AND revoked_at IS NULL
                   FOR UPDATE""",
                (key_id, organization_id),
            )
            row = cursor.fetchone()
            if row is None:
                raise NotFoundError("API key not found")
            if row["expires_at"] and row["expires_at"] <= now_iso:
                raise ConflictError("API key has expired")
            old_expires_at = target_expiry
            if row["expires_at"] and row["expires_at"] < old_expires_at:
                old_expires_at = row["expires_at"]
            new_name = (
                name.strip() if isinstance(name, str) and name.strip() else None
            ) or row["name"]
            scopes = tuple(sorted(set(json.loads(row["scopes_json"]))))
            cursor.execute(
                """INSERT INTO api_keys(
                       id, organization_id, name, key_prefix, key_digest,
                       scopes_json, created_at, expires_at
                   ) VALUES (%s, %s, %s, %s, %s, %s, %s, NULL)""",
                (
                    new_key_id,
                    organization_id,
                    new_name,
                    prefix,
                    api_key_digest(self._pepper, secret),
                    json.dumps(scopes),
                    now_iso,
                ),
            )
            cursor.execute(
                """UPDATE api_keys SET expires_at=%s
                   WHERE id=%s AND organization_id=%s""",
                (old_expires_at, key_id, organization_id),
            )
        return (
            IssuedAPIKey(
                id=new_key_id,
                organization_id=organization_id,
                name=new_name,
                prefix=prefix,
                scopes=scopes,
                secret=secret,
                created_at=now_iso,
            ),
            old_expires_at,
        )

    def create_web_session(
        self,
        secret: str,
        *,
        ttl_seconds: int,
        timestamp: str | None = None,
    ) -> tuple[str, str, str, Principal]:
        """Exchange an API key for an opaque, hashed browser session."""
        if ttl_seconds < 1:
            raise ValueError("session lifetime must be positive")
        principal = self.authenticate(secret)
        created_at = timestamp or _now()
        expires_at = (
            datetime.fromisoformat(created_at) + timedelta(seconds=ttl_seconds)
        ).isoformat()
        session_id = _id("ses")
        token = "bss_" + secrets.token_urlsafe(32)
        csrf_token = session_csrf_value(self._pepper, session_id)
        with transaction(self._connections) as cursor:
            cursor.execute(
                """INSERT INTO web_sessions(
                       id, organization_id, api_key_id, token_digest,
                       csrf_digest, created_at, last_used_at, expires_at
                   ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
                (
                    session_id,
                    principal.organization_id,
                    principal.api_key_id,
                    self._digest(token),
                    self._digest(csrf_token),
                    created_at,
                    created_at,
                    expires_at,
                ),
            )
        return token, csrf_token, session_id, principal

    def authenticate_web_session(
        self, token: str, *, timestamp: str | None = None
    ) -> tuple[Principal, str]:
        """Authenticate a non-revoked browser session and its source key."""
        when = timestamp or _now()
        with transaction(self._connections) as cursor:
            cursor.execute(
                """SELECT s.id AS session_id, s.organization_id,
                          s.api_key_id, s.expires_at AS session_expires_at,
                          s.revoked_at AS session_revoked_at, k.scopes_json,
                          k.expires_at AS key_expires_at,
                          k.revoked_at AS key_revoked_at
                   FROM web_sessions s JOIN api_keys k ON k.id=s.api_key_id
                   WHERE s.token_digest=%s""",
                (self._digest(token),),
            )
            row = cursor.fetchone()
            if (
                row is None
                or row["session_revoked_at"] is not None
                or row["key_revoked_at"] is not None
                or row["session_expires_at"] <= when
                or (row["key_expires_at"] and row["key_expires_at"] <= when)
            ):
                raise AuthenticationError("invalid dashboard session")
            cursor.execute(
                "UPDATE web_sessions SET last_used_at=%s WHERE id=%s",
                (when, row["session_id"]),
            )
        return (
            Principal(
                organization_id=row["organization_id"],
                api_key_id=row["api_key_id"],
                scopes=frozenset(json.loads(row["scopes_json"])),
            ),
            row["session_id"],
        )

    def validate_session_csrf(self, session_id: str, token: str | None) -> bool:
        if token is None:
            return False
        with transaction(self._connections) as cursor:
            cursor.execute(
                "SELECT csrf_digest FROM web_sessions WHERE id=%s",
                (session_id,),
            )
            row = cursor.fetchone()
        return row is not None and hmac.compare_digest(
            row["csrf_digest"], self._digest(token)
        )

    def session_csrf_token(self, session_id: str) -> str:
        """Return the stable, pepper-derived token for an active session."""
        token = session_csrf_value(self._pepper, session_id)
        with transaction(self._connections) as cursor:
            cursor.execute(
                """UPDATE web_sessions SET csrf_digest=%s
                   WHERE id=%s AND revoked_at IS NULL""",
                (self._digest(token), session_id),
            )
            if cursor.rowcount == 0:
                raise AuthenticationError("invalid dashboard session")
        return token

    def revoke_web_session(
        self, session_id: str, *, timestamp: str | None = None
    ) -> None:
        with transaction(self._connections) as cursor:
            cursor.execute(
                """UPDATE web_sessions SET revoked_at=COALESCE(revoked_at, %s)
                   WHERE id=%s""",
                (timestamp or _now(), session_id),
            )

    def list_audit(
        self, organization_id: str, *, offset: int, limit: int
    ) -> tuple[list[dict], int | None]:
        with transaction(self._connections) as cursor:
            cursor.execute(
                """SELECT a.id, a.action, a.resource_type, a.resource_id,
                          a.outcome, a.details_json, a.created_at,
                          a.api_key_id,
                          (SELECT k.name FROM api_keys k
                           WHERE k.id=a.api_key_id) AS api_key_name
                   FROM audit_log a WHERE a.organization_id=%s
                   ORDER BY a.created_at COLLATE "C" DESC, a.id DESC
                   LIMIT %s OFFSET %s""",
                (organization_id, limit + 1, offset),
            )
            rows = cursor.fetchall()
        has_more = len(rows) > limit
        items = []
        for row in rows[:limit]:
            item = dict(row)
            item["details"] = json.loads(item.pop("details_json"))
            items.append(item)
        return items, offset + limit if has_more else None

    def get_alert_configuration(
        self, organization_id: str
    ) -> AlertConfiguration:
        with transaction(self._connections) as cursor:
            cursor.execute(
                "SELECT * FROM alert_configurations WHERE organization_id=%s",
                (organization_id,),
            )
            row = cursor.fetchone()
        if row is None:
            return AlertConfiguration(organization_id=organization_id)
        return AlertConfiguration(
            organization_id=row["organization_id"],
            budget_threshold_percent=row["budget_threshold_percent"],
            repeated_failures_count=row["repeated_failures_count"],
            repeated_failures_window_minutes=row[
                "repeated_failures_window_minutes"
            ],
            provider_degradation_enabled=bool(
                row["provider_degradation_enabled"]
            ),
            long_running_secs=row["long_running_secs"],
            failed_cleanup_enabled=bool(row["failed_cleanup_enabled"]),
            unexpected_exit_enabled=bool(row["unexpected_exit_enabled"]),
            stale_observation_secs=row["stale_observation_secs"],
            version=row["version"],
            updated_at=row["updated_at"],
            updated_by_api_key_id=row["updated_by_api_key_id"],
        )

    def set_alert_configuration(
        self,
        organization_id: str,
        *,
        actor_api_key_id: str,
        budget_threshold_percent: int | None,
        repeated_failures_count: int | None,
        repeated_failures_window_minutes: int,
        provider_degradation_enabled: bool,
        long_running_secs: int | None,
        failed_cleanup_enabled: bool,
        unexpected_exit_enabled: bool = True,
        stale_observation_secs: int | None = None,
        update_unexpected_exit_enabled: bool = True,
        update_stale_observation_secs: bool = True,
        timestamp: str | None = None,
    ) -> AlertConfiguration:
        with transaction(self._connections) as cursor:
            # One statement: concurrent updates each add one to the version.
            cursor.execute(
                """INSERT INTO alert_configurations AS c (
                       organization_id, budget_threshold_percent,
                       repeated_failures_count,
                       repeated_failures_window_minutes,
                       provider_degradation_enabled, long_running_secs,
                       failed_cleanup_enabled, unexpected_exit_enabled,
                       stale_observation_secs, version, updated_at,
                       updated_by_api_key_id
                   ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, 1, %s, %s)
                   ON CONFLICT (organization_id) DO UPDATE SET
                       budget_threshold_percent=excluded.budget_threshold_percent,
                       repeated_failures_count=excluded.repeated_failures_count,
                       repeated_failures_window_minutes=excluded.repeated_failures_window_minutes,
                       provider_degradation_enabled=excluded.provider_degradation_enabled,
                       long_running_secs=excluded.long_running_secs,
                       failed_cleanup_enabled=excluded.failed_cleanup_enabled,
                       unexpected_exit_enabled=CASE
                           WHEN %s THEN excluded.unexpected_exit_enabled
                           ELSE c.unexpected_exit_enabled
                       END,
                       stale_observation_secs=CASE
                           WHEN %s THEN excluded.stale_observation_secs
                           ELSE c.stale_observation_secs
                       END,
                       version=c.version+1,
                       updated_at=excluded.updated_at,
                       updated_by_api_key_id=excluded.updated_by_api_key_id""",
                (
                    organization_id,
                    budget_threshold_percent,
                    repeated_failures_count,
                    repeated_failures_window_minutes,
                    int(provider_degradation_enabled),
                    long_running_secs,
                    int(failed_cleanup_enabled),
                    int(unexpected_exit_enabled),
                    stale_observation_secs,
                    timestamp or _now(),
                    actor_api_key_id,
                    bool(update_unexpected_exit_enabled),
                    bool(update_stale_observation_secs),
                ),
            )
        return self.get_alert_configuration(organization_id)

    def record_alert(
        self,
        organization_id: str,
        *,
        alert_type: str,
        severity: str,
        message: str,
        dedupe_key: str,
        created_at: str,
        resource_type: str | None = None,
        resource_id: str | None = None,
    ) -> bool:
        """Record an alert once per dedupe key, whichever instance raises it."""
        with transaction(self._connections) as cursor:
            cursor.execute(
                """INSERT INTO alert_events(
                       id, organization_id, alert_type, severity, message,
                       resource_type, resource_id, dedupe_key, created_at
                   ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                   ON CONFLICT (organization_id, dedupe_key) DO NOTHING""",
                (
                    _id("alt"),
                    organization_id,
                    alert_type,
                    severity,
                    message,
                    resource_type,
                    resource_id,
                    dedupe_key,
                    created_at,
                ),
            )
            return cursor.rowcount == 1

    def record_alert_with_webhooks(
        self,
        organization_id: str,
        *,
        alert_type: str,
        severity: str,
        message: str,
        dedupe_key: str,
        created_at: str,
        webhook_payload_json: str,
        resource_type: str | None = None,
        resource_id: str | None = None,
    ) -> bool:
        """Atomically record a deduped alert and enqueue matching webhooks."""
        with transaction(self._connections) as cursor:
            cursor.execute(
                """INSERT INTO alert_events(
                       id, organization_id, alert_type, severity, message,
                       resource_type, resource_id, dedupe_key, created_at
                   ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                   ON CONFLICT (organization_id, dedupe_key) DO NOTHING""",
                (
                    _id("alt"),
                    organization_id,
                    alert_type,
                    severity,
                    message,
                    resource_type,
                    resource_id,
                    dedupe_key,
                    created_at,
                ),
            )
            if cursor.rowcount != 1:
                return False
            cursor.execute(
                """SELECT id, event_types_json FROM webhook_subscriptions
                   WHERE organization_id=%s AND enabled=1
                     AND deleted_at IS NULL""",
                (organization_id,),
            )
            for row in cursor.fetchall():
                subscribed = json.loads(row["event_types_json"])
                if alert_type not in subscribed:
                    continue
                cursor.execute(
                    """INSERT INTO webhook_deliveries(
                           id, subscription_id, organization_id, event_id,
                           event_type, payload_json, status, attempt_count,
                           next_attempt_at, claim_token, claimed_at,
                           lease_expires_at, last_status_code, last_error,
                           created_at, updated_at
                       ) VALUES (%s, %s, %s, %s, %s, %s, 'pending', 0, %s, NULL, NULL, NULL, NULL, NULL, %s, %s)
                       ON CONFLICT (subscription_id, event_id) DO NOTHING""",
                    (
                        _id("whd"),
                        row["id"],
                        organization_id,
                        dedupe_key,
                        alert_type,
                        webhook_payload_json,
                        created_at,
                        created_at,
                        created_at,
                    ),
                )
            return True

    def list_alerts(
        self, organization_id: str, *, offset: int, limit: int
    ) -> tuple[list[dict], int | None]:
        with transaction(self._connections) as cursor:
            cursor.execute(
                """SELECT id, alert_type, severity, message, resource_type,
                          resource_id, created_at FROM alert_events
                   WHERE organization_id=%s ORDER BY created_at DESC, id DESC
                   LIMIT %s OFFSET %s""",
                (organization_id, limit + 1, offset),
            )
            rows = cursor.fetchall()
        has_more = len(rows) > limit
        return [dict(row) for row in rows[:limit]], (
            offset + limit if has_more else None
        )

    def failed_sandbox_count(self, organization_id: str, *, since: str) -> int:
        with transaction(self._connections) as cursor:
            cursor.execute(
                """SELECT COUNT(*) AS failed FROM sandboxes
                   WHERE organization_id=%s
                   AND failed_at IS NOT NULL AND failed_at>=%s""",
                (organization_id, since),
            )
            return cursor.fetchone()["failed"]

    def long_running_sandboxes(
        self, organization_id: str, *, started_before: str
    ) -> list[str]:
        with transaction(self._connections) as cursor:
            cursor.execute(
                """SELECT s.id FROM sandboxes s WHERE s.organization_id=%s
                   AND s.status IN ('creating', 'running', 'stopping')
                   AND s.created_at<=%s ORDER BY s.created_at""",
                (organization_id, started_before),
            )
            return [row["id"] for row in cursor.fetchall()]

    def stale_observation_sandboxes(
        self, organization_id: str, *, observed_before: str
    ) -> list[SandboxRecord]:
        with transaction(self._connections) as cursor:
            cursor.execute(
                """SELECT s.*,
                          (SELECT COUNT(*) FROM sandbox_creation_attempts a
                           WHERE a.sandbox_id = s.id) AS attempt_count,
                          (SELECT name FROM api_keys k
                           WHERE k.id = s.creator_api_key_id) AS creator_api_key_name,
                          (SELECT name FROM api_keys k
                           WHERE k.id = s.terminated_by_api_key_id) AS terminated_by_api_key_name
                   FROM sandboxes s
                   WHERE s.organization_id=%s
                     AND s.status IN ('creating', 'running', 'stopping')
                     AND COALESCE(
                         s.last_provider_observed_at,
                         s.running_at,
                         s.created_at
                     ) < %s
                   ORDER BY COALESCE(
                       s.last_provider_observed_at,
                       s.running_at,
                       s.created_at
                   ), s.id""",
                (organization_id, observed_before),
            )
            rows = cursor.fetchall()
        return [SQLiteStore._sandbox_from_row(row) for row in rows]

    def list_lifecycle_issues(
        self,
        organization_id: str,
        *,
        issue_type: str | None = None,
        backend: str | None = None,
        stale_before: str | None = None,
        offset: int = 0,
        limit: int = 50,
    ) -> tuple[list[dict], int | None]:
        if issue_type is not None and issue_type not in _LIFECYCLE_ISSUE_TYPES:
            raise ValueError(f"unsupported lifecycle issue_type: {issue_type}")
        normalized_backend = backend.lower().strip() if backend else None
        clauses = ["s.organization_id=%s"]
        params: list[object] = [organization_id]
        if normalized_backend is not None:
            clauses.append("s.backend=%s")
            params.append(normalized_backend)
        where = " AND ".join(clauses)
        with transaction(self._connections) as cursor:
            cursor.execute(
                f"""SELECT s.*,
                           (SELECT COUNT(*) FROM sandbox_creation_attempts a
                            WHERE a.sandbox_id = s.id) AS attempt_count,
                           (SELECT name FROM api_keys k
                            WHERE k.id = s.creator_api_key_id) AS creator_api_key_name,
                           (SELECT name FROM api_keys k
                            WHERE k.id = s.terminated_by_api_key_id) AS terminated_by_api_key_name
                    FROM sandboxes s
                    WHERE {where}
                    ORDER BY COALESCE(
                        s.last_provider_observed_at,
                        s.failed_at,
                        s.terminated_at,
                        s.created_at
                    ) DESC, s.id DESC""",
                params,
            )
            rows = cursor.fetchall()
        matched: list[dict] = []
        for row in rows:
            record = SQLiteStore._sandbox_from_row(row)
            issues = _classify_lifecycle_issues(
                record, stale_before=stale_before
            )
            if not issues:
                continue
            if issue_type is not None and issue_type not in issues:
                continue
            matched.append(
                _lifecycle_issue_item(
                    record, issues, selected_issue_type=issue_type
                )
            )
        page = matched[offset : offset + limit]
        next_offset = offset + limit if len(matched) > offset + limit else None
        return page, next_offset

    def create_webhook_subscription(
        self,
        organization_id: str,
        *,
        url: str,
        signing_secret: str,
        event_types: Iterable[str],
        actor_api_key_id: str | None = None,
        created_at: str | None = None,
    ) -> dict:
        webhook_id = _id("whk")
        now = created_at or _now()
        events = sorted(set(event_types))
        with transaction(self._connections) as cursor:
            cursor.execute(
                """INSERT INTO webhook_subscriptions(
                       id, organization_id, url, signing_secret,
                       event_types_json, enabled, created_at,
                       created_by_api_key_id, deleted_at
                   ) VALUES (%s, %s, %s, %s, %s, 1, %s, %s, NULL)""",
                (
                    webhook_id,
                    organization_id,
                    url,
                    signing_secret,
                    json.dumps(events),
                    now,
                    actor_api_key_id,
                ),
            )
        return {
            "id": webhook_id,
            "url": url,
            "event_types": events,
            "enabled": True,
            "signing_secret": signing_secret,
            "created_at": now,
        }

    def list_webhook_subscriptions(self, organization_id: str) -> list[dict]:
        with transaction(self._connections) as cursor:
            cursor.execute(
                """SELECT id, url, event_types_json, enabled, created_at
                   FROM webhook_subscriptions
                   WHERE organization_id=%s AND deleted_at IS NULL
                   ORDER BY created_at DESC, id DESC""",
                (organization_id,),
            )
            rows = cursor.fetchall()
        return [
            {
                "id": row["id"],
                "url": row["url"],
                "event_types": json.loads(row["event_types_json"]),
                "enabled": bool(row["enabled"]),
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    def delete_webhook_subscription(
        self,
        organization_id: str,
        webhook_id: str,
        *,
        deleted_at: str | None = None,
    ) -> bool:
        now = deleted_at or _now()
        with transaction(self._connections) as cursor:
            cursor.execute(
                """UPDATE webhook_subscriptions
                   SET enabled=0, deleted_at=%s
                   WHERE id=%s AND organization_id=%s AND deleted_at IS NULL""",
                (now, webhook_id, organization_id),
            )
            return cursor.rowcount == 1

    def enqueue_webhook_events(
        self,
        organization_id: str,
        *,
        event_id: str,
        event_type: str,
        payload_json: str,
        created_at: str,
    ) -> int:
        inserted = 0
        with transaction(self._connections) as cursor:
            cursor.execute(
                """SELECT id, event_types_json FROM webhook_subscriptions
                   WHERE organization_id=%s AND enabled=1
                     AND deleted_at IS NULL""",
                (organization_id,),
            )
            rows = cursor.fetchall()
            for row in rows:
                subscribed = json.loads(row["event_types_json"])
                if event_type not in subscribed:
                    continue
                cursor.execute(
                    """INSERT INTO webhook_deliveries(
                           id, subscription_id, organization_id, event_id,
                           event_type, payload_json, status, attempt_count,
                           next_attempt_at, last_status_code, last_error,
                           created_at, updated_at
                       ) VALUES (%s, %s, %s, %s, %s, %s, 'pending', 0, %s, NULL, NULL, %s, %s)
                       ON CONFLICT (subscription_id, event_id) DO NOTHING""",
                    (
                        _id("whd"),
                        row["id"],
                        organization_id,
                        event_id,
                        event_type,
                        payload_json,
                        created_at,
                        created_at,
                        created_at,
                    ),
                )
                if cursor.rowcount == 1:
                    inserted += 1
        return inserted

    def claim_due_webhook_deliveries(
        self,
        *,
        now: str,
        claim_token: str,
        lease_expires_at: str,
        max_attempts: int = 5,
        limit: int = 50,
    ) -> list[dict]:
        with transaction(self._connections) as cursor:
            cursor.execute(
                """UPDATE webhook_deliveries
                   SET status='dead_letter',
                       claim_token=NULL,
                       claimed_at=NULL,
                       lease_expires_at=NULL,
                       last_error=COALESCE(
                           last_error,
                           'delivery lease expired after max attempts'
                       ),
                       updated_at=%s
                   WHERE status='delivering'
                     AND (lease_expires_at IS NULL OR lease_expires_at<=%s)
                     AND attempt_count>=%s""",
                (now, now, max_attempts),
            )
            cursor.execute(
                """WITH due AS (
                       SELECT d.id
                       FROM webhook_deliveries d
                       JOIN webhook_subscriptions s ON s.id = d.subscription_id
                       WHERE d.attempt_count<%s
                         AND (
                             (d.status='pending' AND d.next_attempt_at<=%s)
                             OR (
                                 d.status='delivering'
                                 AND (d.lease_expires_at IS NULL OR d.lease_expires_at<=%s)
                             )
                         )
                         AND s.enabled=1
                         AND s.deleted_at IS NULL
                       ORDER BY d.next_attempt_at, d.created_at, d.id
                       FOR UPDATE OF d SKIP LOCKED
                       LIMIT %s
                   )
                   UPDATE webhook_deliveries d
                   SET status='delivering',
                       attempt_count=d.attempt_count+1,
                       claim_token=%s,
                       claimed_at=%s,
                       lease_expires_at=%s,
                       updated_at=%s
                   FROM due, webhook_subscriptions s
                   WHERE d.id = due.id AND s.id = d.subscription_id
                   RETURNING d.id AS delivery_id, d.subscription_id,
                             d.organization_id, d.event_id, d.event_type,
                             d.payload_json, d.attempt_count,
                             d.claim_token, s.url, s.signing_secret""",
                (
                    max_attempts,
                    now,
                    now,
                    limit,
                    claim_token,
                    now,
                    lease_expires_at,
                    now,
                ),
            )
            return [dict(row) for row in cursor.fetchall()]

    def update_webhook_delivery(
        self,
        delivery_id: str,
        *,
        expected_claim_token: str,
        status: str,
        attempt_count: int,
        next_attempt_at: str,
        last_status_code: int | None = None,
        last_error: str | None = None,
        updated_at: str,
    ) -> bool:
        with transaction(self._connections) as cursor:
            cursor.execute(
                """UPDATE webhook_deliveries
                   SET status=%s, attempt_count=%s, next_attempt_at=%s,
                       claim_token=NULL, claimed_at=NULL, lease_expires_at=NULL,
                       last_status_code=%s, last_error=%s, updated_at=%s
                   WHERE id=%s AND status='delivering' AND claim_token=%s""",
                (
                    status,
                    attempt_count,
                    next_attempt_at,
                    last_status_code,
                    last_error,
                    updated_at,
                    delivery_id,
                    expected_claim_token,
                ),
            )
            return cursor.rowcount == 1

    def list_webhook_deliveries(
        self,
        organization_id: str,
        *,
        subscription_id: str | None = None,
        limit: int = 50,
    ) -> list[dict]:
        clauses = ["organization_id=%s"]
        params: list[object] = [organization_id]
        if subscription_id is not None:
            clauses.append("subscription_id=%s")
            params.append(subscription_id)
        params.append(limit)
        where = " AND ".join(clauses)
        with transaction(self._connections) as cursor:
            cursor.execute(
                f"""SELECT id, subscription_id, event_id, event_type, status,
                           attempt_count, next_attempt_at, last_status_code,
                           last_error, created_at, updated_at
                    FROM webhook_deliveries
                    WHERE {where}
                    ORDER BY created_at DESC, id DESC
                    LIMIT %s""",
                params,
            )
            return [dict(row) for row in cursor.fetchall()]

    def get_retention_policy(self, organization_id: str) -> RetentionPolicy:
        with transaction(self._connections) as cursor:
            cursor.execute(
                "SELECT * FROM retention_policies WHERE organization_id=%s",
                (organization_id,),
            )
            row = cursor.fetchone()
        if row is None:
            return RetentionPolicy(organization_id=organization_id)
        return RetentionPolicy(
            organization_id=row["organization_id"],
            operational_days=row["operational_days"],
            audit_days=row["audit_days"],
            snapshot_retention_days=row.get("snapshot_retention_days"),
            version=row["version"],
            updated_at=row["updated_at"],
            updated_by_api_key_id=row["updated_by_api_key_id"],
        )

    def set_retention_policy(
        self,
        organization_id: str,
        *,
        actor_api_key_id: str,
        operational_days: int,
        audit_days: int,
        snapshot_retention_days: int | None = None,
        update_snapshot_retention: bool = True,
        timestamp: str | None = None,
    ) -> RetentionPolicy:
        with transaction(self._connections) as cursor:
            cursor.execute(
                """INSERT INTO retention_policies AS r (
                       organization_id, operational_days, audit_days,
                       snapshot_retention_days, version, updated_at,
                       updated_by_api_key_id
                   ) VALUES (%s, %s, %s, %s, 1, %s, %s)
                   ON CONFLICT (organization_id) DO UPDATE SET
                       operational_days=excluded.operational_days,
                       audit_days=excluded.audit_days,
                       snapshot_retention_days=CASE
                           WHEN %s THEN excluded.snapshot_retention_days
                           ELSE r.snapshot_retention_days
                       END,
                       version=r.version+1,
                       updated_at=excluded.updated_at,
                       updated_by_api_key_id=excluded.updated_by_api_key_id""",
                (
                    organization_id,
                    operational_days,
                    audit_days,
                    snapshot_retention_days
                    if update_snapshot_retention
                    else None,
                    timestamp or _now(),
                    actor_api_key_id,
                    bool(update_snapshot_retention),
                ),
            )
        return self.get_retention_policy(organization_id)

    def apply_retention(
        self, organization_id: str, *, timestamp: str
    ) -> dict[str, int]:
        """Delete one tenant's aged history, all in one transaction."""
        policy = self.get_retention_policy(organization_id)
        when = datetime.fromisoformat(timestamp)
        operational_before = (
            when - timedelta(days=policy.operational_days)
        ).isoformat()
        audit_before = (when - timedelta(days=policy.audit_days)).isoformat()
        deleted: dict[str, int] = {}
        with transaction(self._connections) as cursor:
            cursor.execute(
                "DELETE FROM alert_events "
                "WHERE organization_id=%s AND created_at<%s",
                (organization_id, operational_before),
            )
            deleted["alerts_deleted"] = cursor.rowcount
            cursor.execute(
                "DELETE FROM policy_denials "
                "WHERE organization_id=%s AND created_at<%s",
                (organization_id, operational_before),
            )
            deleted["denials_deleted"] = cursor.rowcount
            cursor.execute(
                "DELETE FROM provider_observations "
                "WHERE organization_id=%s AND observed_at<%s",
                (organization_id, operational_before),
            )
            deleted["observations_deleted"] = cursor.rowcount
            cursor.execute(
                "DELETE FROM audit_log WHERE organization_id=%s "
                'AND created_at COLLATE "C" < %s',
                (organization_id, audit_before),
            )
            deleted["audit_deleted"] = cursor.rowcount
        return deleted

    def record_provider_health(
        self,
        backend: str,
        *,
        status: str,
        checked_at: str,
        message: str,
        actor_api_key_id: str | None,
    ) -> bool:
        if status not in {
            "healthy",
            "degraded",
            "unchecked",
            "unconfigured",
        }:
            raise ValueError("invalid provider health status")
        with transaction(self._connections) as cursor:
            cursor.execute(
                """INSERT INTO provider_health AS h (
                       backend, status, checked_at, message,
                       checked_by_api_key_id) VALUES (%s, %s, %s, %s, %s)
                   ON CONFLICT (backend) DO UPDATE SET
                       status=excluded.status, checked_at=excluded.checked_at,
                       message=excluded.message,
                       checked_by_api_key_id=excluded.checked_by_api_key_id
                   WHERE h.checked_at <= excluded.checked_at""",
                (backend, status, checked_at, message, actor_api_key_id),
            )
            return cursor.rowcount == 1

    def list_provider_health(self) -> dict[str, dict]:
        with transaction(self._connections) as cursor:
            cursor.execute(
                """SELECT backend, status, checked_at, message
                   FROM provider_health ORDER BY backend"""
            )
            return {row["backend"]: dict(row) for row in cursor.fetchall()}
