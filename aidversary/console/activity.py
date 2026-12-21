"""Activity feed: the hash-chained audit trace as a who/what/when/where log."""
from __future__ import annotations

from ..trace import AuditTrace

_FIELDS = ("verdict", "reason", "result", "ttd_s", "exit_code", "level", "who",
           "error", "step", "new_facts", "rule", "engine", "model", "risk",
           "catalog_size")


def _detail(data: dict) -> str:
    bits = []
    for k in _FIELDS:
        v = data.get(k)
        if v in (None, "", [], {}):
            continue
        if isinstance(v, (list, tuple)):
            v = ", ".join(str(x) for x in v)
        bits.append(f"{k}={v}")
    return " · ".join(bits)


def activity(trace_path: str, limit: int = 400) -> list[dict]:
    """Read the trace into a readable feed (newest first): actor, event, when,
    technique, host, a compact detail string."""
    try:
        trace = AuditTrace(trace_path)
    except Exception:
        return []
    rows: list[dict] = []
    for e in trace.entries():
        d = e.get("data") or {}
        rows.append({
            "seq": e.get("seq"),
            "at": e.get("at"),
            "actor": e.get("actor", ""),
            "event": e.get("event", ""),
            "priority": e.get("priority", "normal"),
            "exercise": e.get("exercise", ""),
            "technique": d.get("technique") or d.get("technique_id") or "",
            "procedure": d.get("procedure") or "",
            "host": d.get("host") or "",
            "detail": _detail(d),
        })
    rows.reverse()
    return rows[:limit]
