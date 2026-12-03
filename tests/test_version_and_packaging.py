"""Packaging, single-source versioning, and lazy-import isolation tests."""

from __future__ import annotations

import importlib.metadata
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

import genefoundry_core

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_version_matches_pyproject_and_metadata() -> None:
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    expected = pyproject["project"]["version"]
    assert importlib.metadata.version("genefoundry-core") == expected
    assert genefoundry_core.__version__ == expected


def test_no_data_subpackage_exists() -> None:
    pkg_dir = REPO_ROOT / "genefoundry_core"
    forbidden = {
        "data",
        "datasets",
        "dataset",
        "corpus",
        "corpora",
        "runtime-state",
        "runtime_state",
    }
    for path in pkg_dir.rglob("*"):
        rel_parts = {p.lower() for p in path.relative_to(pkg_dir).parts}
        assert rel_parts.isdisjoint(forbidden), f"Forbidden path segment in {path}"


@pytest.mark.parametrize(
    "module_name",
    [
        "genefoundry_core",
        "genefoundry_core.sqlite_pool",
        "genefoundry_core.runtime_data_identity",
        "genefoundry_core.envelope",
        "genefoundry_core.metrics",
    ],
)
def test_stdlib_submodules_do_not_pull_heavy_dependencies(module_name: str) -> None:
    code = (
        f"import sys, {module_name}; "
        "heavy = [m for m in ('pydantic', 'fastmcp', 'structlog', 'httpx', 'starlette') "
        "if m in sys.modules]; "
        "assert not heavy, f'Unexpected heavy imports: {heavy}'"
    )
    res = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
