"""Listings of catalog, profiles, scopes and known clients (read-only)."""
from __future__ import annotations

from pathlib import Path

from . import settings
from .measurement import TACTIC_LABELS, tactic_label, tenant_exercises


def profiles() -> list[dict]:
    try:
        from ..profiles import load_profiles
        loaded = load_profiles(settings.PROFILES_DIR)
    except Exception:
        return []
    return [{
        "group_id": p.group_id,
        "name": p.name,
        "tactics": " -> ".join(p.tactic_order),
        "procedures": len(p.procedure_ids) or "all",
    } for p in loaded.values()]


def scopes() -> list[dict]:
    d = Path(settings.SCOPES_DIR)
    if not d.is_dir():
        return []
    return [{"name": f"{settings.SCOPES_DIR}/{f.name}", "signed": ".signed." in f.name}
            for f in sorted(d.glob("*.yaml"))]


def catalog_tactics() -> list[dict]:
    """Catalog techniques grouped by tactic, for the TTP picker."""
    try:
        from ..catalog import load_catalog
        procs = [p for (p, _h) in load_catalog(settings.CATALOG_DIR).values()]
    except Exception:
        return []
    order = list(TACTIC_LABELS.keys())
    lanes: dict[str, list[dict]] = {}
    for p in procs:
        tactic = p.tactics[0] if p.tactics else "other"
        lanes.setdefault(tactic, []).append({
            "technique_id": p.technique_id, "name": p.name,
            "risk": f"R{int(p.risk)}", "risk_level": int(p.risk), "proc_id": p.id,
        })
    out = []
    for tactic in sorted(lanes, key=lambda t: order.index(t) if t in order else 99):
        techs = sorted(lanes[tactic], key=lambda x: (x["risk_level"], x["technique_id"]))
        out.append({"tactic": tactic, "label": tactic_label(tactic), "techniques": techs})
    return out


def client_names(db_path: str) -> list[str]:
    """Known client names: run tenants plus whatever existing scope files declare."""
    import yaml

    names: set[str] = set()
    for tenant_id in tenant_exercises(db_path):
        if tenant_id != "_default":
            names.add(tenant_id)
    d = Path(settings.SCOPES_DIR)
    if d.is_dir():
        for f in d.glob("*.yaml"):
            try:
                data = yaml.safe_load(f.read_text(encoding="utf-8"))
            except Exception:
                continue
            if isinstance(data, dict) and data.get("client"):
                names.add(str(data["client"]))
    return sorted(names)
