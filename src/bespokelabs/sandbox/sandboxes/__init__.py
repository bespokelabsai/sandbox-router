"""Sandboxes Service under the Control Plane.

The self-hosted Control Plane (``bespokelabs-sandbox-server``) exposes two
sibling workload services that share ``bespokelabs.sandbox.authority`` and
``bespokelabs.sandbox.common``:

- **Sandboxes Service** (``/v1/sandboxes`` — interactive sessions):
  ``bespokelabs.sandbox.sandboxes`` (``SandboxService``).
- **Jobs Service** (``/v1/jobs`` — detached batch jobs):
  ``bespokelabs.sandbox.jobs`` (``JobService``).
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from bespokelabs.sandbox.authority.models import Principal
from bespokelabs.sandbox.sandboxes.app import create_postgres_app
from bespokelabs.sandbox.sandboxes.interfaces import SandboxStore
from bespokelabs.sandbox.sandboxes.models import SandboxRecord
from bespokelabs.sandbox.sandboxes.provider_ops import (
    ProviderOpsBundle,
    build_provider_ops,
)
from bespokelabs.sandbox.sandboxes.reconciliation import (
    ProviderObservation,
    ProviderReconciler,
)
from bespokelabs.sandbox.sandboxes.router import (
    AccountCandidate,
    BackendRouter,
    NoBackendCapacityError,
)
from bespokelabs.sandbox.sandboxes.service import SandboxService
from bespokelabs.sandbox.sandboxes.store import SQLiteStore
from bespokelabs.sandbox.sandboxes.store_postgres import PostgresStore

if TYPE_CHECKING:
    from bespokelabs.sandbox.sandboxes.api import create_app


def __getattr__(name: str) -> Any:
    if name == "create_app":
        from bespokelabs.sandbox.sandboxes.api import create_app

        return create_app
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "AccountCandidate",
    "BackendRouter",
    "NoBackendCapacityError",
    "PostgresStore",
    "Principal",
    "ProviderObservation",
    "ProviderOpsBundle",
    "ProviderReconciler",
    "SQLiteStore",
    "SandboxRecord",
    "SandboxService",
    "SandboxStore",
    "build_provider_ops",
    "create_app",
    "create_postgres_app",
]
