"""Carga de la lista de reglas 'de metodo' (ver catalog/method_rules.yaml).

Una regla de metodo detecta el mecanismo de entrega, no la tecnica. El scorer las
usa para no inflar la cobertura: si solo salta una de metodo, la tecnica no esta
cubierta. Determinista, sin IA.
"""
from __future__ import annotations

from pathlib import Path

import yaml

DEFAULT_PATH = "catalog/method_rules.yaml"


def load_method_rules(path: str | Path = DEFAULT_PATH) -> frozenset[str]:
    """Devuelve el conjunto de nombres de reglas de metodo. Vacio si no hay fichero."""
    p = Path(path)
    if not p.is_file():
        return frozenset()
    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    names = data.get("method_rules", []) if isinstance(data, dict) else []
    return frozenset(str(n).strip() for n in names if str(n).strip())
