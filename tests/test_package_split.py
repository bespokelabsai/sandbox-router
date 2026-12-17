"""Contract tests for the two-package SDK / server split (PDK-469)."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
    try:
        import tomli as tomllib  # type: ignore[import-not-found,no-redef]
    except ModuleNotFoundError:
        tomllib = None  # type: ignore[assignment]

REPO_ROOT = Path(__file__).resolve().parent.parent
ROOT_PYPROJECT = REPO_ROOT / "pyproject.toml"
SERVER_PYPROJECT = REPO_ROOT / "packages" / "server" / "pyproject.toml"

_FORBIDDEN_SDK_IMPORT_PREFIXES = (
    "fastapi",
    "uvicorn",
    "starlette",
    "psycopg",
    "psycopg_pool",
    "jwt",
    "bespokelabs.sandbox.control_plane",
    "bespokelabs.sandbox.sandboxes",
    "bespokelabs.sandbox.jobs",
)

_SERVER_ONLY_DEP_NAMES = {
    "fastapi",
    "uvicorn",
    "starlette",
    "psycopg",
    "psycopg-pool",
    "pyjwt",
}


def _normalize_dep_name(requirement: str) -> str:
    """Extract a normalized PEP 503 package name from a requirement string."""
    match = re.match(r"^\s*([A-Za-z0-9_.-]+)", requirement)
    if not match:
        raise ValueError(f"Unparseable requirement: {requirement!r}")
    return re.sub(r"[-_.]+", "-", match.group(1)).lower()


def _parse_dep_with_extras(requirement: str) -> tuple[str, frozenset[str]]:
    """Extract normalized package name and extras from a requirement string."""
    match = re.match(
        r"^\s*([A-Za-z0-9_.-]+)(?:\[([^\]]+)\])?",
        requirement,
    )
    if not match:
        raise ValueError(f"Unparseable requirement: {requirement!r}")
    name = re.sub(r"[-_.]+", "-", match.group(1)).lower()
    raw_extras = match.group(2) or ""
    extras = frozenset(
        item.strip().lower() for item in raw_extras.split(",") if item.strip()
    )
    return name, extras


class PackageSplitTest(unittest.TestCase):

    def test_sdk_import_does_not_pull_server_modules(self) -> None:
        script = (
            "import json, sys\n"
            "import bespokelabs.sandbox\n"
            "print(json.dumps(sorted(sys.modules.keys())))\n"
        )
        completed = subprocess.run(
            [sys.executable, "-c", script],
            check=True,
            capture_output=True,
            text=True,
        )
        loaded_modules = json.loads(completed.stdout)
        violations = [
            mod
            for mod in loaded_modules
            if any(
                mod == prefix or mod.startswith(f"{prefix}.")
                for prefix in _FORBIDDEN_SDK_IMPORT_PREFIXES
            )
        ]
        self.assertEqual(
            violations,
            [],
            f"Importing bespokelabs.sandbox loaded server modules: {violations}",
        )

    def test_pyproject_metadata_versions_and_partitioning(self) -> None:
        self.assertTrue(ROOT_PYPROJECT.is_file())
        self.assertTrue(SERVER_PYPROJECT.is_file())

        if tomllib is None:
            self.skipTest("tomllib requires Python 3.11+ or tomli")
        root_data = tomllib.loads(ROOT_PYPROJECT.read_text(encoding="utf-8"))
        server_data = tomllib.loads(
            SERVER_PYPROJECT.read_text(encoding="utf-8")
        )

        root_project = root_data["project"]
        server_project = server_data["project"]

        self.assertEqual(root_project["name"], "bespokelabs-sandbox")
        self.assertEqual(server_project["name"], "bespokelabs-sandbox-server")
        self.assertEqual(root_project["version"], server_project["version"])

        root_deps = {
            _normalize_dep_name(req)
            for req in root_project.get("dependencies", [])
        }
        self.assertIn("pydantic", root_deps)
        self.assertTrue(
            root_deps.isdisjoint(_SERVER_ONLY_DEP_NAMES),
            "Root SDK dependencies must not include server-only packages: "
            f"{sorted(root_deps & _SERVER_ONLY_DEP_NAMES)}",
        )

        # Preserve backward-compatible extras in root pyproject.toml.
        root_extras = root_project.get("optional-dependencies", {})
        self.assertIn("server", root_extras)
        parsed_server_extra = dict(
            _parse_dep_with_extras(req) for req in root_extras["server"]
        )
        self.assertIn("pyjwt", parsed_server_extra)
        self.assertIn("crypto", parsed_server_extra["pyjwt"])
        self.assertIn("postgres", root_extras)
        self.assertIn("dev", root_extras)

        # Verify server distribution dependencies.
        server_reqs = server_project.get("dependencies", [])
        parsed_server_deps = dict(
            _parse_dep_with_extras(req) for req in server_reqs
        )
        self.assertIn("bespokelabs-sandbox", parsed_server_deps)
        self.assertIn("fastapi", parsed_server_deps)
        self.assertIn("uvicorn", parsed_server_deps)
        self.assertIn("psycopg", parsed_server_deps)
        self.assertIn("binary", parsed_server_deps["psycopg"])
        self.assertIn("psycopg-pool", parsed_server_deps)
        self.assertIn("pyjwt", parsed_server_deps)
        self.assertIn("crypto", parsed_server_deps["pyjwt"])

        sdk_reqs = [
            req
            for req in server_reqs
            if _normalize_dep_name(req) == "bespokelabs-sandbox"
        ]
        self.assertEqual(
            sdk_reqs,
            [f"bespokelabs-sandbox=={root_project['version']}"],
        )

        # Verify server CLI entrypoints.
        server_scripts = server_project.get("scripts", {})
        self.assertEqual(
            server_scripts.get("bespokelabs-sandbox-api"),
            "bespokelabs.sandbox.control_plane.cli:main",
        )
        self.assertEqual(
            server_scripts.get("bespokelabs-sandbox-jobs-seed"),
            "bespokelabs.sandbox.jobs.seed:main",
        )
