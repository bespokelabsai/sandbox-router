"""Shared authority identity and credential value objects."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Principal:
    """Authenticated organization and API-key identity."""

    organization_id: str
    api_key_id: str
    scopes: frozenset[str]

    def allows(self, scope: str) -> bool:
        if "*" in self.scopes or scope in self.scopes:
            return True
        legacy_write_scopes = {
            "sandboxes:create",
            "sandboxes:execute",
            "sandboxes:terminate",
            "providers:reconcile",
        }
        return scope in legacy_write_scopes and "sandboxes:write" in self.scopes


@dataclass(frozen=True)
class IssuedAPIKey:
    """Newly issued API key. ``secret`` is only available at creation."""

    id: str
    organization_id: str
    name: str
    prefix: str
    scopes: tuple[str, ...]
    secret: str
    created_at: str
