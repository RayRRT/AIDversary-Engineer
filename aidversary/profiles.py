"""Adversary profiles (phase 4).

A profile organizes the catalog the way a real ATT&CK group would: an ordering
of tactics and a subset of procedures. It is used to emulate "like APTxx"
instead of walking the whole catalog. The profile does NOT widen the scope: it
only selects and orders within what the scope already allows.

Loads from YAML (``catalog/profiles/*.yaml``) and offers an ordered sequence of
procedures for the planner to follow. Deterministic.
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
        raise ProfileError(f"{path}: the YAML must be a mapping")
    for key in ("group_id", "name"):
        if key not in data:
            raise ProfileError(f"{path}: missing '{key}'")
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
    """Tactic rank according to the profile (if it defines one) or the global order."""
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
    """Order/filter the procedures according to the profile.

    If the profile lists ``procedure_ids``, keep only those (in that order).
    Otherwise, use all the given ones and order them by the profile's tactic
    order. Always deterministic.
    """
    by_id = {p.id: p for p in procedures}
    if profile.procedure_ids:
        ordered = [by_id[pid] for pid in profile.procedure_ids if pid in by_id]
        return ordered
    return sorted(
        procedures,
        key=lambda p: (_tactic_rank(p, profile), int(p.risk), p.id),
    )
