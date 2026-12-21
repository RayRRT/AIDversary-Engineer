"""Console paths, static-content types and data-source resolution.

Single source of truth for the directories the console reads and the derived
simulation store/trace paths. Kept patchable (module-level attributes) so tests
can redirect ``SCOPES_DIR`` et al. with one ``monkeypatch.setattr`` and every
module that reads them through this module sees the change.
"""
from __future__ import annotations

from pathlib import Path

from ..config import Config

# aidversary/web (served static SPA). This file is aidversary/console/settings.py,
# so the package root is two parents up.
WEB_DIR = Path(__file__).resolve().parent.parent / "web"

CATALOG_DIR = "catalog/procedures"
PROFILES_DIR = "catalog/profiles"
SCOPES_DIR = "scopes"

CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
}


def _sibling(path_str: str, tag: str = ".console-sim") -> str:
    p = Path(path_str)
    return str(p.with_name(p.stem + tag + p.suffix)) if p.suffix else str(p) + tag


def sim_db_path(config: Config) -> str:
    """The simulation measurement store (separate from production)."""
    return _sibling(config.db_path)


def sim_trace_path(config: Config) -> str:
    """The simulation audit trace (separate from production)."""
    return _sibling(config.trace_path)


def resolve_db(config: Config, source: str | None) -> str:
    """Pick the store a request targets: 'simulation' -> sim store, else prod."""
    return sim_db_path(config) if source == "simulation" else config.db_path


def usage_path(config: Config) -> str:
    """Append-only ledger (JSONL) of Claude agent calls, for the usage dashboard.
    A sibling of the measurement store so it travels with the deployment."""
    p = Path(config.db_path)
    return str(p.with_name(p.stem + ".console-usage.jsonl")) if p.suffix else str(p) + ".console-usage.jsonl"
