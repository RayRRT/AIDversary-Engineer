"""Continuous-purple-team campaigns register (read-only listing)."""
from __future__ import annotations


def campaigns(db_path: str) -> list[dict]:
    try:
        from ..orchestrator import CampaignStore
    except Exception:
        return []
    try:
        cs = CampaignStore(db_path)
    except Exception:
        return []
    try:
        out = []
        for st in cs.list():
            if st is None:
                continue
            out.append({
                "campaign_id": st.campaign_id,
                "exercise": st.exercise,
                "scope_hash": (st.scope_hash or "")[:12],
                "interval_seconds": st.interval_seconds,
                "max_cycles": st.max_cycles,
                "cycles_done": st.cycles_done,
                "status": st.status,
            })
        return out
    except Exception:
        return []
    finally:
        cs.close()
