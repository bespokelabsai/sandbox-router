"""One application for a PostgreSQL deployment: sandboxes, and jobs if asked.

``create_app`` in ``api.py`` serves any initialized ``SandboxService``. This
module builds that control plane on one PostgreSQL database, which also holds
the organizations, API keys and audit trail the hosted-job routes use, so one
process serves both APIs from one database. Nothing here is read from the
environment.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from bespokelabs.sandbox.common.postgres import ConnectionSource

from .provenance import derive_provenance_key
from .service import SandboxService
from .store_postgres import PostgresStore

if TYPE_CHECKING:
    from fastapi import FastAPI

    from bespokelabs.sandbox.authority.tokens import TokenVerifier
    from bespokelabs.sandbox.common.coordination import LeaseCoordinator
    from bespokelabs.sandbox.jobs.api import HostedJobConfiguration


def create_postgres_app(
    connections: ConnectionSource,
    *,
    key_pepper: str,
    hosted_job_configuration: HostedJobConfiguration | None = None,
    lease_coordinator: LeaseCoordinator | None = None,
    control_plane_options: dict[str, Any] | None = None,
    on_shutdown: Callable[[], None] | None = None,
    token_verifier: TokenVerifier | None = None,
    **app_options: Any,
) -> FastAPI:
    """Create the sandboxes API, and the jobs API when configured, on PostgreSQL.

    ``connections`` is a ``psycopg_pool`` pool or a zero-argument function
    returning a new ``psycopg`` connection. Every store is built on it: the
    sandbox store, and with ``hosted_job_configuration`` the hosted-job
    repository, keyed with that configuration's HMAC secret. Jobs and
    sandboxes therefore share the ``organizations``, ``api_keys`` and
    ``audit_log`` tables of one database.

    ``control_plane_options`` are passed to ``SandboxService`` (backends,
    provider settings, supervision and idle timeouts) and ``app_options`` to
    ``create_app`` (admin token, cookie and dashboard settings).
    ``on_shutdown`` runs once at server shutdown, for example to close a
    pool the host opened. Several instances may run this on one database.
    """
    from .api import create_app

    store = PostgresStore(connections, key_pepper=key_pepper)
    cp_options = dict(control_plane_options or {})
    cp_options.setdefault("provenance_key", derive_provenance_key(key_pepper))
    if lease_coordinator is not None:
        cp_options.setdefault("lease_coordinator", lease_coordinator)
    control_plane = SandboxService(store, **cp_options)
    job_repository = None
    if hosted_job_configuration is not None:
        from bespokelabs.sandbox.jobs.store import hosted_job_hmac
        from bespokelabs.sandbox.jobs.store_postgres import (
            PostgresHostedJobRepository,
        )

        job_repository = PostgresHostedJobRepository(
            connections, hosted_job_hmac(hosted_job_configuration.hmac_secret)
        )
    return create_app(
        control_plane,
        hosted_job_configuration=hosted_job_configuration,
        job_repository=job_repository,
        on_shutdown=on_shutdown,
        token_verifier=token_verifier,
        **app_options,
    )
