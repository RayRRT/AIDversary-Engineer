"""Downloadable standalone report (the continuous dashboard, dashboard_v2)."""
from __future__ import annotations

from ..config import Config
from ..store import Store
from ..trace import AuditTrace
from . import settings
from .measurement import tenant_exercises


def report_html(config: Config, db_path: str) -> str:
    from ..history import History
    from ..dashboard_v2 import render_dashboard_v2

    store = Store(db_path)
    try:
        groups = tenant_exercises(db_path)
        exercises = sorted({e for exs in groups.values() for e in exs})
        histories = []
        for ex in exercises:
            h = History.from_rows(ex, store.measurements(ex))
            if h.events:
                histories.append(h)
    finally:
        store.close()
    simulation = db_path != config.db_path
    trace_path = settings.sim_trace_path(config) if simulation else config.trace_path
    ok, detail = AuditTrace(trace_path).verify_chain()
    title = "AIDversary &mdash; " + ("simulation" if simulation else "continuous") + " dashboard"
    return render_dashboard_v2(histories, trace_ok=ok, trace_detail=detail, title=title)
