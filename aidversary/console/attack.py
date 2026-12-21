"""ATT&CK views: adversary kill-chain board, coverage matrix, drill-down.

All read-only cross-references of the catalog, the adversary profiles and the
measurement store's per-technique status.
"""
from __future__ import annotations

from ..config import Config
from ..store import Store
from . import settings
from .measurement import COVERED_RESULTS, TACTIC_LABELS, tactic_label, technique_status


def adversaries(config: Config, store: Store, db_path: str) -> list[dict]:
    """Each profile as a kill chain: one lane per ATT&CK tactic ("subagent"),
    technique cards with live status + detection-history series."""
    try:
        from ..catalog import load_catalog
        from ..profiles import load_profiles, order_procedures
    except Exception:
        return []
    try:
        profiles = load_profiles(settings.PROFILES_DIR)
        procs_by_id = {p.id: p for (p, _h) in load_catalog(settings.CATALOG_DIR).values()}
    except Exception:
        return []
    if not profiles:
        return []

    status = technique_status(db_path, store)
    all_procs = list(procs_by_id.values())
    out: list[dict] = []
    for prof in profiles.values():
        ordered = order_procedures(prof, all_procs)
        lanes: list[dict] = []
        lane_index: dict[str, dict] = {}
        for p in ordered:
            tactic = p.tactics[0] if p.tactics else "other"
            lane = lane_index.get(tactic)
            if lane is None:
                lane = {"tactic": tactic, "label": tactic_label(tactic), "techniques": []}
                lane_index[tactic] = lane
                lanes.append(lane)
            st = status.get(p.technique_id)
            lane["techniques"].append({
                "proc_id": p.id,
                "technique_id": p.technique_id,
                "name": p.name,
                "description": p.description,
                "tactic": tactic,
                "risk": f"R{int(p.risk)}",
                "risk_level": int(p.risk),
                "status": st["result"] if st else "not_measured",
                "ttd": st["ttd"] if st else None,
                "measured": bool(st),
                "series": st["series"] if st else [],
                "expected_detections": [
                    {"rule_name": d.rule_name, "description": d.description}
                    for d in p.expected_detections
                ],
                "telemetry": [t.description for t in p.telemetry if t.description],
            })
        techs = [t for lane in lanes for t in lane["techniques"]]
        out.append({
            "group_id": prof.group_id,
            "name": prof.name,
            "intel_sources": list(prof.intel_sources),
            "tactic_order": list(prof.tactic_order),
            "total": len(techs),
            "measured": sum(1 for t in techs if t["measured"]),
            "covered": sum(1 for t in techs if t["status"] in COVERED_RESULTS),
            "tactics": lanes,
        })
    return out


def matrix(db_path: str, store: Store) -> list[dict]:
    """The whole catalog as an ATT&CK-style matrix: one column per tactic, one
    cell per technique, colored by its current detection status."""
    try:
        from ..catalog import load_catalog
        procs = [p for (p, _h) in load_catalog(settings.CATALOG_DIR).values()]
    except Exception:
        return []
    status = technique_status(db_path, store)
    order = list(TACTIC_LABELS.keys())
    lanes: dict[str, list[dict]] = {}
    seen: set[str] = set()
    for p in procs:
        if p.technique_id in seen:   # one cell per technique
            continue
        seen.add(p.technique_id)
        tactic = p.tactics[0] if p.tactics else "other"
        st = status.get(p.technique_id)
        lanes.setdefault(tactic, []).append({
            "technique_id": p.technique_id,
            "name": p.name,
            "risk": f"R{int(p.risk)}",
            "status": st["result"] if st else "not_measured",
            "ttd": st["ttd"] if st else None,
            "measured": bool(st),
        })
    out = []
    for tactic in sorted(lanes, key=lambda t: order.index(t) if t in order else 99):
        techs = sorted(lanes[tactic], key=lambda x: x["technique_id"])
        out.append({
            "tactic": tactic,
            "label": tactic_label(tactic),
            "measured": sum(1 for t in techs if t["measured"]),
            "covered": sum(1 for t in techs if t["status"] in COVERED_RESULTS),
            "techniques": techs,
        })
    return out


def technique_detail(db_path: str, technique_id: str) -> dict:
    """Per-technique drill-down: every run across exercises, with its score."""
    store = Store(db_path)
    try:
        runs = store.technique_runs(technique_id)
    finally:
        store.close()
    return {"technique_id": technique_id, "runs": runs}
