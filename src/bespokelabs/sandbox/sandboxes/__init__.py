"""Sandboxes Service facade under the Control Plane.

The self-hosted Control Plane (``bespokelabs-sandbox-server``) exposes two
sibling workload services that share ``bespokelabs.sandbox.authority`` and
``bespokelabs.sandbox.common``:

- **Sandboxes Service** (``/v1/sandboxes`` — interactive sessions): this
  canonical facade package (``bespokelabs.sandbox.sandboxes``), backed by
  ``bespokelabs.sandbox.control_plane.*`` for full backward compatibility.
- **Jobs Service** (``/v1/jobs`` — detached batch jobs):
  ``bespokelabs.sandbox.jobs`` (``JobService`` / ``HostedJobService``).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from bespokelabs.sandbox.authority.models import Principal
from bespokelabs.sandbox.control_plane.app import create_postgres_app
from bespokelabs.sandbox.control_plane.interfaces import SandboxStore
from bespokelabs.sandbox.control_plane.models import SandboxRecord
from bespokelabs.sandbox.control_plane.provider_ops import (
    ProviderOpsBundle,
    build_provider_ops,
)
from bespokelabs.sandbox.control_plane.router import BackendRouter
from bespokelabs.sandbox.control_plane.service import ControlPlane
from bespokelabs.sandbox.control_plane.store import SQLiteStore
from bespokelabs.sandbox.control_plane.store_postgres import PostgresStore

if TYPE_CHECKING:
    from bespokelabs.sandbox.control_plane.api import create_app

SandboxService = ControlPlane


def __getattr__(name: str) -> Any:
    if name == "create_app":
        from bespokelabs.sandbox.control_plane.api import create_app

        return create_app
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "BackendRouter",
    "ControlPlane",
    "PostgresStore",
    "Principal",
    "ProviderOpsBundle",
    "SQLiteStore",
    "SandboxRecord",
    "SandboxService",
    "SandboxStore",
    "build_provider_ops",
    "create_app",
    "create_postgres_app",
]
