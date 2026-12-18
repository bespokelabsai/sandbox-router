"""Boundary tests for the shared authority layer."""

from __future__ import annotations

import ast
from pathlib import Path

from bespokelabs.sandbox import (
    JobClient,
    authority,
    jobs,
    remote_jobs,
    sandboxes,
)
from bespokelabs.sandbox.jobs import interfaces as jobs_interfaces
from bespokelabs.sandbox.jobs import service as jobs_service
from bespokelabs.sandbox.sandboxes import (
    api as cp_api,
)
from bespokelabs.sandbox.sandboxes import (
    app as cp_app,
)
from bespokelabs.sandbox.sandboxes import (
    errors as cp_errors,
)
from bespokelabs.sandbox.sandboxes import (
    interfaces as cp_interfaces,
)
from bespokelabs.sandbox.sandboxes import (
    models as cp_models,
)
from bespokelabs.sandbox.sandboxes import (
    provider_ops as cp_provider_ops,
)
from bespokelabs.sandbox.sandboxes import (
    router as cp_router,
)
from bespokelabs.sandbox.sandboxes import (
    service as cp_service,
)
from bespokelabs.sandbox.sandboxes import (
    store as cp_store,
)
from bespokelabs.sandbox.sandboxes import (
    store_postgres as cp_store_postgres,
)

_PACKAGE_ROOT = (
    Path(__file__).resolve().parents[1] / "src" / "bespokelabs" / "sandbox"
)


def _is_type_checking_guard(test: ast.expr) -> bool:
    if isinstance(test, ast.Name) and test.id == "TYPE_CHECKING":
        return True
    if isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING":
        return True
    return False


def _runtime_imported_modules(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    modules: list[str] = []
    import_module_aliases: set[str] = set()
    importlib_aliases: set[str] = {"importlib"}

    def _dynamic_import_target(node: ast.Call) -> str | None:
        if not node.args:
            return None
        first = node.args[0]
        if not isinstance(first, ast.Constant) or not isinstance(
            first.value, str
        ):
            return None
        func = node.func
        if isinstance(func, ast.Name) and (
            func.id == "__import__" or func.id in import_module_aliases
        ):
            return first.value
        if (
            isinstance(func, ast.Attribute)
            and func.attr == "import_module"
            and isinstance(func.value, ast.Name)
            and func.value.id in importlib_aliases
        ):
            return first.value
        return None

    def visit(node: ast.AST) -> None:
        if isinstance(node, ast.If) and _is_type_checking_guard(node.test):
            for child in node.orelse:
                visit(child)
            return
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.append(alias.name)
                if alias.name == "importlib":
                    importlib_aliases.add(alias.asname or alias.name)
            return
        if isinstance(node, ast.ImportFrom):
            if node.module:
                prefix = "." * node.level
                modules.append(f"{prefix}{node.module}")
                if node.level == 0 and node.module == "importlib":
                    for alias in node.names:
                        if alias.name == "import_module":
                            import_module_aliases.add(
                                alias.asname or alias.name
                            )
            elif node.level:
                for alias in node.names:
                    modules.append(f"{'.' * node.level}{alias.name}")
            return
        if isinstance(node, ast.Call):
            target = _dynamic_import_target(node)
            if target is not None:
                modules.append(target)
        for child in ast.iter_child_nodes(node):
            visit(child)

    visit(tree)
    return modules


def _forbidden_imports(
    directory: Path, forbidden_prefixes: tuple[str, ...]
) -> list[str]:
    violations: list[str] = []
    for path in sorted(directory.rglob("*.py")):
        rel = path.relative_to(_PACKAGE_ROOT)
        for mod in _runtime_imported_modules(path):
            stripped = mod.lstrip(".")
            if any(
                stripped == prefix or stripped.startswith(f"{prefix}.")
                for prefix in forbidden_prefixes
            ):
                violations.append(f"{rel}: {mod}")
    return violations


def test_common_has_no_runtime_sandboxes_imports() -> None:
    violations = _forbidden_imports(
        _PACKAGE_ROOT / "common",
        (
            "bespokelabs.sandbox.sandboxes",
            "sandboxes",
            "bespokelabs.sandbox.control_plane",
            "control_plane",
        ),
    )
    assert violations == []


def test_jobs_has_no_runtime_sandboxes_imports() -> None:
    violations = _forbidden_imports(
        _PACKAGE_ROOT / "jobs",
        (
            "bespokelabs.sandbox.sandboxes",
            "sandboxes",
            "bespokelabs.sandbox.control_plane",
            "control_plane",
        ),
    )
    assert violations == []


def test_authority_has_no_upward_package_imports() -> None:
    violations = _forbidden_imports(
        _PACKAGE_ROOT / "authority",
        (
            "bespokelabs.sandbox.sandboxes",
            "bespokelabs.sandbox.control_plane",
            "bespokelabs.sandbox.jobs",
            "bespokelabs.sandbox.common",
            "sandboxes",
            "control_plane",
            "jobs",
            "common",
        ),
    )
    assert violations == []


def test_backward_compatible_reexports_preserve_identity() -> None:
    assert cp_models.Principal is authority.Principal
    assert cp_models.IssuedAPIKey is authority.IssuedAPIKey

    assert cp_errors.ControlPlaneError is authority.ControlPlaneError
    assert cp_errors.AuthenticationError is authority.AuthenticationError
    assert cp_errors.AuthorizationError is authority.AuthorizationError
    assert cp_errors.ConflictError is authority.ConflictError
    assert cp_errors.NotFoundError is authority.NotFoundError
    assert cp_errors.PolicyDeniedError is authority.PolicyDeniedError
    assert cp_errors.FileTooLargeError is authority.FileTooLargeError
    assert cp_errors.provider_error_payload is authority.provider_error_payload

    assert cp_interfaces.AuthorityStore is authority.AuthorityStore
    assert (
        cp_interfaces.SeedableAuthorityStore is authority.SeedableAuthorityStore
    )
    assert jobs_interfaces.AuthorityStore is authority.AuthorityStore
    assert (
        jobs_interfaces.SeedableAuthorityStore
        is authority.SeedableAuthorityStore
    )

    assert cp_store.api_key_digest is authority.api_key_digest


def test_api_key_digest_is_deterministic() -> None:
    digest = authority.api_key_digest(b"pepper", "bsk_live_example")
    assert len(digest) == 64
    assert digest == authority.api_key_digest(b"pepper", "bsk_live_example")
    assert digest != authority.api_key_digest(b"other", "bsk_live_example")


def test_canonical_package_exports_preserve_identity() -> None:
    assert sandboxes.SandboxService is cp_service.SandboxService
    assert sandboxes.SandboxStore is cp_interfaces.SandboxStore
    assert sandboxes.SQLiteStore is cp_store.SQLiteStore
    assert sandboxes.PostgresStore is cp_store_postgres.PostgresStore
    assert sandboxes.BackendRouter is cp_router.BackendRouter
    assert sandboxes.create_app is cp_api.create_app
    assert sandboxes.create_postgres_app is cp_app.create_postgres_app
    assert sandboxes.build_provider_ops is cp_provider_ops.build_provider_ops
    assert sandboxes.ProviderOpsBundle is cp_provider_ops.ProviderOpsBundle
    assert sandboxes.SandboxRecord is cp_models.SandboxRecord
    assert sandboxes.Principal is authority.Principal

    assert jobs.JobService is jobs_service.JobService
    assert JobClient is remote_jobs.JobClient
