"""Loading of the 'method' rules list (see catalog/method_rules.yaml).

A method rule detects the delivery mechanism, not the technique. The scorer uses
them so coverage is not inflated: if only a method rule fires, the technique is
not covered. Deterministic, no AI.
"""
from __future__ import annotations

from pathlib import Path

import yaml

DEFAULT_PATH = "catalog/method_rules.yaml"


def load_method_rules(path: str | Path = DEFAULT_PATH) -> frozenset[str]:
    """Return the set of method rule names. Empty if there is no file."""
    p = Path(path)
    if not p.is_file():
        return frozenset()
    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    names = data.get("method_rules", []) if isinstance(data, dict) else []
    return frozenset(str(n).strip() for n in names if str(n).strip())
