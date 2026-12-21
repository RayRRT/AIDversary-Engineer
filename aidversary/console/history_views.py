"""Coverage-over-time views: per-exercise state and regression alerts.

Both are derived from the ``History`` model (burndown, transitions). The
regression alerts are the continuous-purple-team signal that a control may have
broken; honesty is preserved (covered->not-covered is REVIEW, not asserted as a
regression — the operator decides).
"""
from __future__ import annotations

import statistics

from ..history import History
from ..store import Store
from .measurement import tenant_exercises


def exercise_state(store: Store, exercise: str) -> dict | None:
    history = History.from_rows(exercise, store.measurements(exercise))
    if not history.events:
        return None
    cells = history.current_cells()
    counting = [c for c in cells if c.counts]
    covered = [c for c in counting if c.covered]
    ttds = sorted(c.ttd for c in covered if c.ttd is not None)
    ttd_median = statistics.median(ttds) if ttds else None

    def tx(t) -> dict:
        return {
            "technique_id": t.technique_id, "host": t.host, "siem": t.siem,
            "before": t.before.value, "after": t.after.value,
            "ttd": t.ttd, "kind": t.kind.value,
            "at": t.at.isoformat() if t.at else None,
        }

    return {
        "id": exercise,
        "measured": len(counting),
        "covered": len(covered),
        "gaps": len(counting) - len(covered),
        "ttd_median": ttd_median,
        "closures": len(history.closures()),
        "to_review": len(history.to_review()),
        "cells": [
            {"technique_id": c.technique_id, "host": c.host, "siem": c.siem,
             "result": c.result.value, "ttd": c.ttd}
            for c in cells
        ],
        "snapshots": [
            {"at": s.at.isoformat() if s.at else None, "total": s.total,
             "covered": s.covered, "gaps": s.gaps}
            for s in history.snapshots()
        ],
        "closures_list": [tx(t) for t in history.closures()],
        "review_list": [tx(t) for t in history.to_review()],
    }


def alerts(db_path: str, store: Store) -> list[dict]:
    """Regression alerts: techniques whose detection got WORSE between
    measurements (covered -> not covered, or measurable -> error) — the
    History ``to_review`` transitions. Newest first."""
    groups = tenant_exercises(db_path)
    out: list[dict] = []
    for exs in groups.values():
        for ex in exs:
            h = History.from_rows(ex, store.measurements(ex))
            for t in h.to_review():
                out.append({
                    "exercise": ex, "technique_id": t.technique_id,
                    "host": t.host, "siem": t.siem,
                    "before": t.before.value, "after": t.after.value,
                    "kind": t.kind.value,
                    "at": t.at.isoformat() if t.at else None,
                })
    out.sort(key=lambda a: a["at"] or "", reverse=True)
    return out
