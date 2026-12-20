"""Perfiles de adversario (fase 4).

Un perfil organiza el catalogo como lo haria un grupo real de ATT&CK: un orden
de tacticas y un subconjunto de procedimientos. Sirve para emular "como APTxx"
en vez de recorrer el catalogo entero. El perfil NO amplia el alcance: solo
elige y ordena dentro de lo que el alcance ya permite.

Carga desde YAML (``catalog/profiles/*.yaml``) y ofrece una secuencia ordenada
de procedimientos para que el planificador la siga. Determinista.
"""
from __future__ import annotations

from pathlib import Path

import yaml

from .models import AdversaryProfile, Procedure
from .planner import _TACTIC_ORDER


class ProfileError(Exception):
    pass


def load_profile(path: str | Path) -> AdversaryProfile:
    with open(path, "r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if not isinstance(data, dict):
        raise ProfileError(f"{path}: el YAML debe ser un mapa")
    for key in ("group_id", "name"):
        if key not in data:
            raise ProfileError(f"{path}: falta '{key}'")
    return AdversaryProfile(
        group_id=data["group_id"],
        name=data["name"],
        procedure_ids=tuple(data.get("procedure_ids", [])),
        tactic_order=tuple(data.get("tactic_order", [])),
        intel_sources=tuple(data.get("intel_sources", [])),
    )


def load_profiles(directory: str | Path) -> dict[str, AdversaryProfile]:
    directory = Path(directory)
    if not directory.is_dir():
        return {}
    out: dict[str, AdversaryProfile] = {}
    for path in sorted(directory.glob("*.yaml")):
        prof = load_profile(path)
        out[prof.group_id] = prof
    return out


def _tactic_rank(proc: Procedure, profile: AdversaryProfile) -> int:
    """Rango de tactica segun el perfil (si lo define) o el orden global."""
    tactic = proc.tactics[0] if proc.tactics else ""
    if profile.tactic_order:
        try:
            return profile.tactic_order.index(tactic)
        except ValueError:
            return len(profile.tactic_order) + _TACTIC_ORDER.get(tactic, 99)
    return _TACTIC_ORDER.get(tactic, 99)


def order_procedures(
    profile: AdversaryProfile, procedures: list[Procedure],
) -> list[Procedure]:
    """Ordena/filtra los procedimientos segun el perfil.

    Si el perfil lista ``procedure_ids``, se queda solo con esos (en ese orden).
    Si no, usa todos los dados y los ordena por el orden de tacticas del perfil.
    Siempre determinista.
    """
    by_id = {p.id: p for p in procedures}
    if profile.procedure_ids:
        ordered = [by_id[pid] for pid in profile.procedure_ids if pid in by_id]
        return ordered
    return sorted(
        procedures,
        key=lambda p: (_tactic_rank(p, profile), int(p.risk), p.id),
    )
