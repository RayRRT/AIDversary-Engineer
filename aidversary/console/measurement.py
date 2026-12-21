"""Shared reads over the measurement store.

Low-level helpers used across several views: which exercises each client has,
the ATT&CK tactic vocabulary, and the per-technique current status + history
rolled up across every exercise. Pure reads; no HTTP, no LLM.
"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

from ..store import Store

# ATT&CK tactic order + display labels (kill-chain ordering).
TACTIC_LABELS = {
    "reconnaissance": "Reconnaissance",
    "resource-development": "Resource Development",
    "initial-access": "Initial Access",
    "execution": "Execution",
    "persistence": "Persistence",
    "privilege-escalation": "Privilege Escalation",
    "defense-evasion": "Defense Evasion",
    "credential-access": "Credential Access",
    "discovery": "Discovery",
    "lateral-movement": "Lateral Movement",
    "collection": "Collection",
    "command-and-control": "Command & Control",
    "exfiltration": "Exfiltration",
    "impact": "Impact",
}

# Rubric order (best to worst) for rolling a technique up across exercises.
RESULT_RANK = {
    "blocked": 5, "alerted": 4, "detected": 3, "logged": 2,
    "not_logged": 1, "error": 0, "not_measured": 0,
}
# Operationally covered = an alert fired or the control blocked. Matches
# history._COVERED / coverage so the console counts the same as the burndown.
COVERED_RESULTS = {"blocked", "alerted"}


def tactic_label(tactic: str) -> str:
    if tactic in TACTIC_LABELS:
        return TACTIC_LABELS[tactic]
    return tactic.replace("-", " ").title() if tactic else "Other"


def tenant_exercises(db_path: str) -> dict[str, list[str]]:
    """Map client/tenant -> its exercises, straight from the store (read-only).

    An empty tenant is grouped under the synthetic id ``_default`` so nothing is
    hidden from the console.
    """
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            "SELECT DISTINCT COALESCE(NULLIF(tenant, ''), '_default') AS t, "
            "exercise AS e FROM runs ORDER BY t, e")
        groups: dict[str, list[str]] = {}
        for r in rows:
            groups.setdefault(r["t"], []).append(r["e"])
        return groups
    finally:
        conn.close()


def technique_status(db_path: str, store: Store) -> dict[str, dict]:
    """Map technique_id -> its current status plus a detection-history series.

    Reads the same dated ``History`` events that feed the burndown. For a
    technique measured several times (across exercises/hosts/SIEMs) we roll up by
    measurement instant, keeping the best-ranked result at each instant, in time
    order. ``result`` is the CURRENT state (last instant); ``series`` the whole
    trajectory (per-technique sparkline).
    """
    from ..history import History

    groups = tenant_exercises(db_path)
    exercises = sorted({e for exs in groups.values() for e in exs})

    timelines: dict[str, dict[tuple, tuple]] = {}
    for ex in exercises:
        history = History.from_rows(ex, store.measurements(ex))
        for e in history.events:
            if not e.counts:   # error / not_measured: not part of the trajectory
                continue
            rank = RESULT_RANK.get(e.result.value, 0)
            key = (ex, e.at.isoformat() if e.at else "")
            inst = timelines.setdefault(e.technique_id, {})
            cur = inst.get(key)
            if cur is None or rank > cur[0]:
                inst[key] = (rank, e.result.value, e.ttd, e.at)

    epoch = datetime.min.replace(tzinfo=timezone.utc)
    out: dict[str, dict] = {}
    for tid, inst in timelines.items():
        points = sorted(inst.values(), key=lambda x: (x[3] or epoch))
        last = points[-1]
        out[tid] = {
            "result": last[1],
            "ttd": last[2],
            "covered": last[1] in COVERED_RESULTS,
            "series": [p[1] for p in points],
        }
    return out
