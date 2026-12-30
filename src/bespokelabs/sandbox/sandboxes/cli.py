"""Command-line entry point for the sandbox control plane."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Iterable, Mapping, Sequence
from decimal import Decimal
from typing import Any

from bespokelabs.sandbox.sandboxes.images import ImageService
from bespokelabs.sandbox.sandboxes.images_store import (
    SQLiteImageStore,
    derive_credential_key,
)
from bespokelabs.sandbox.sandboxes.provenance import derive_provenance_key
from bespokelabs.sandbox.sandboxes.provider_ops import (
    DEFAULT_KUBERNETES_NAMESPACE,
    SUPPORTED_PROVIDERS,
    _default_kubernetes_client,
    build_provider_ops,
)
from bespokelabs.sandbox.sandboxes.service import SandboxService
from bespokelabs.sandbox.sandboxes.store import SQLiteStore

_PROVIDER_ENVIRONMENT = {
    "daytona": ("DAYTONA_API_KEY",),
    "e2b": ("E2B_API_KEY",),
    "kubernetes": (
        "KUBECONFIG",
        "KUBERNETES_CONTEXT",
        "KUBERNETES_NAMESPACE",
    ),
    "modal": ("MODAL_TOKEN_ID", "MODAL_TOKEN_SECRET"),
    "runpod": ("RUNPOD_API_KEY",),
    "tensorlake": ("TENSORLAKE_API_KEY",),
    "boxd": ("BOXD_API_KEY",),
    "maritime": ("MARITIME_API_KEY",),
    "phron": ("PHRON_API_KEY",),
}


def _provider_settings_from_environment(
    environ: Mapping[str, str],
) -> dict[str, dict[str, str]]:
    """Copy expected provider settings without persisting their values."""
    return {
        backend: {name: environ.get(name, "") for name in names}
        for backend, names in _PROVIDER_ENVIRONMENT.items()
    }


def _provider_ops_for_backends(
    allowed_backends: Iterable[str],
    environ: Mapping[str, str],
) -> dict[str, Any]:
    """Build lazy provider health checks, reconcilers, and terminators."""
    ops_backends = [
        backend
        for backend in (item.strip().lower() for item in allowed_backends)
        if backend in SUPPORTED_PROVIDERS
    ]
    if not ops_backends:
        return {}
    namespace = (
        environ.get("KUBERNETES_NAMESPACE") or ""
    ).strip() or DEFAULT_KUBERNETES_NAMESPACE
    client_factories: dict[str, Any] = {}
    if "kubernetes" in ops_backends:
        k8s_defaults: dict[str, str] = {}
        kubeconfig = (environ.get("KUBECONFIG") or "").strip()
        if kubeconfig:
            k8s_defaults["KUBECONFIG"] = kubeconfig
        context = (
            environ.get("KUBERNETES_CONTEXT")
            or environ.get("KUBE_CONTEXT")
            or ""
        ).strip()
        if context:
            k8s_defaults["KUBERNETES_CONTEXT"] = context
        if k8s_defaults:

            def _k8s_client_factory(
                settings: Mapping[str, str] | None = None,
            ) -> Any:
                merged = dict(k8s_defaults)
                if settings:
                    for key, value in settings.items():
                        if value:
                            merged[key] = value
                return _default_kubernetes_client(merged)

            client_factories["kubernetes"] = _k8s_client_factory
    return build_provider_ops(
        ops_backends,
        client_factories=client_factories or None,
        namespace=namespace,
    ).as_control_plane_kwargs()


def _allowed_backends_from_environment(
    environ: Mapping[str, str],
) -> list[str]:
    """Parse ``BESPOKE_ALLOWED_BACKENDS`` and fail closed when unset or empty."""
    raw = environ.get("BESPOKE_ALLOWED_BACKENDS", "")
    backends = [item.strip() for item in raw.split(",") if item.strip()]
    if not backends:
        raise SystemExit(
            "BESPOKE_ALLOWED_BACKENDS is required "
            "(comma-separated list of enabled backends)"
        )
    return backends


def _build_parser() -> argparse.ArgumentParser:
    from bespokelabs.sandbox import __version__

    parser = argparse.ArgumentParser(
        prog="bespokelabs-sandbox-api",
        description=(
            "Run the bespokelabs-sandbox HTTP control plane using "
            "environment-based configuration."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Required environment variables:\n"
            "  BESPOKE_API_KEY_PEPPER             Secret pepper for API key hashing\n"
            "  BESPOKE_CONTROL_PLANE_ADMIN_TOKEN  Bearer token for admin routes\n"
            "  BESPOKE_ALLOWED_BACKENDS           Comma-separated enabled backends\n"
            "\n"
            "Common optional environment variables:\n"
            "  BESPOKE_CONTROL_PLANE_DB           SQLite DB path (default: ./bespoke-control-plane.db)\n"
            "  BESPOKE_CONTROL_PLANE_DATABASE_URL PostgreSQL DSN (uses Postgres instead of SQLite)\n"
            "  BESPOKE_CONTROL_PLANE_HOST         Bind host (default: 127.0.0.1)\n"
            "  BESPOKE_CONTROL_PLANE_PORT         Bind port (default: 8000)\n"
            "  BESPOKE_DESTROY_ON_CLOSE           Set to 0 to keep sandboxes on shutdown\n"
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> None:
    """Run the HTTP server using environment-based configuration."""
    if argv is not None:
        _build_parser().parse_args(argv)
    elif any(arg in {"-h", "--help", "--version"} for arg in sys.argv[1:]):
        _build_parser().parse_args(sys.argv[1:])
    try:
        import uvicorn
    except ImportError as exc:
        raise SystemExit(
            "Install server dependencies with: "
            "pip install 'bespokelabs-sandbox[server]'"
        ) from exc

    from bespokelabs.sandbox.sandboxes.api import create_app

    pepper = os.environ.get("BESPOKE_API_KEY_PEPPER")
    admin_token = os.environ.get("BESPOKE_CONTROL_PLANE_ADMIN_TOKEN")
    if not pepper:
        raise SystemExit("BESPOKE_API_KEY_PEPPER is required")
    if not admin_token:
        raise SystemExit("BESPOKE_CONTROL_PLANE_ADMIN_TOKEN is required")

    database_path = os.environ.get(
        "BESPOKE_CONTROL_PLANE_DB", "./bespoke-control-plane.db"
    )
    allowed_backends = _allowed_backends_from_environment(os.environ)
    destroy_on_close = os.environ.get("BESPOKE_DESTROY_ON_CLOSE", "1") != "0"
    provider_settings = _provider_settings_from_environment(os.environ)
    database_url = os.environ.get("BESPOKE_CONTROL_PLANE_DATABASE_URL")
    on_shutdown = None
    if database_url:
        # PostgreSQL: several instances may share this database.
        try:
            from psycopg_pool import ConnectionPool
        except ImportError as exc:
            raise SystemExit(
                "Install PostgreSQL dependencies with: "
                "pip install 'bespokelabs-sandbox[postgres]'"
            ) from exc
        from bespokelabs.sandbox.sandboxes.store_postgres import (
            PostgresStore,
        )

        pool = ConnectionPool(database_url, open=True)
        on_shutdown = pool.close
        store = PostgresStore(pool, key_pepper=pepper)
    else:
        store = SQLiteStore(database_path, key_pepper=pepper)
    provenance_key = derive_provenance_key(pepper)
    image_service: ImageService | None = None
    if isinstance(store, SQLiteStore):
        raw_img_regs = os.environ.get("BESPOKE_IMAGE_ALLOWED_REGISTRIES")
        allowed_registries = (
            [r.strip() for r in raw_img_regs.split(",") if r.strip()]
            if raw_img_regs is not None
            else None
        )
        cred_key: str | bytes = os.environ.get(
            "BESPOKE_IMAGE_CREDENTIAL_KEY"
        ) or derive_credential_key(provenance_key)
        image_service = ImageService(
            SQLiteImageStore(store.connect, encryption_key=cred_key),
            allowed_registries=allowed_registries,
        )
        previous_shutdown = on_shutdown

        def _shutdown() -> None:
            image_service.close()
            if previous_shutdown is not None:
                previous_shutdown()

        on_shutdown = _shutdown
    control_plane = SandboxService(
        store,
        customer_markup=Decimal(os.environ.get("BESPOKE_CUSTOMER_MARKUP", "1")),
        allowed_backends=allowed_backends,
        provider_settings=provider_settings,
        supervision_interval_secs=float(
            os.environ.get("BESPOKE_SUPERVISION_INTERVAL_SECS", "30")
        ),
        resource_sampling_interval_secs=float(
            os.environ.get("BESPOKE_RESOURCE_SAMPLING_INTERVAL_SECS", "15")
        ),
        idle_timeout_secs=float(
            os.environ.get("BESPOKE_IDLE_TIMEOUT_SECS", "0")
        ),
        allow_unrecorded_snapshots=os.environ.get(
            "BESPOKE_ALLOW_UNRECORDED_SNAPSHOTS", "0"
        )
        == "1",
        destroy_on_close=destroy_on_close,
        provenance_key=provenance_key,
        image_service=image_service,
        **_provider_ops_for_backends(allowed_backends, os.environ),
    )
    app = create_app(
        control_plane,
        on_shutdown=on_shutdown,
        admin_token=admin_token,
        session_cookie_secure=os.environ.get(
            "BESPOKE_SESSION_COOKIE_SECURE", "1"
        )
        != "0",
        enable_local_dashboard_login=os.environ.get(
            "BESPOKE_ENABLE_LOCAL_DASHBOARD_LOGIN", "0"
        )
        == "1",
        enable_metrics_endpoint=os.environ.get("SANDBOX_METRICS_ENABLED", "")
        .strip()
        .lower()
        in {"1", "true", "yes"},
        session_ttl_seconds=int(
            os.environ.get("BESPOKE_DASHBOARD_SESSION_TTL_SECS", "28800")
        ),
    )
    uvicorn.run(
        app,
        host=os.environ.get("HOST", "127.0.0.1"),
        port=int(os.environ.get("PORT", "8000")),
    )


if __name__ == "__main__":
    main()
