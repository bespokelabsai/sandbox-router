"""Storage protocols for organizations, API keys, and audit logs."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Protocol, runtime_checkable

from .models import IssuedAPIKey, Principal


@runtime_checkable
class AuthorityStore(Protocol):
    """Organizations, API keys, and the audit trail behind hosted routes."""

    def create_organization(self, name: str) -> dict[str, str]:
        ...

    def issue_api_key(
        self,
        organization_id: str,
        *,
        name: str,
        scopes: Iterable[str] = ("*",),
        expires_at: str | None = None,
    ) -> IssuedAPIKey:
        ...

    def authenticate(
        self, secret: str, *, timestamp: str | None = None
    ) -> Principal:
        ...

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
        ...


@runtime_checkable
class SeedableAuthorityStore(AuthorityStore, Protocol):
    """An authority store an operator can seed without an HTTP admin route."""

    def ensure_organization(self, name: str) -> dict[str, str]:
        """Return the organization with this name, creating it if absent."""
        ...

    def list_api_keys(self, organization_id: str) -> list[dict]:
        ...
