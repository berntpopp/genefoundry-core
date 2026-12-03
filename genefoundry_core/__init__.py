"""Minimal shared SDK primitives for the GeneFoundry ``*-link`` fleet.

Intentionally keeps top-level imports empty so importing a stdlib-only submodule
(e.g. ``sqlite_pool``, ``runtime_data_identity``, ``envelope``, ``metrics``)
never pulls in Pydantic, FastMCP, structlog, or httpx.
"""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("genefoundry-core")
except PackageNotFoundError:  # pragma: no cover - source checkout without install
    __version__ = "0.0.0"

__all__ = ["__version__"]
