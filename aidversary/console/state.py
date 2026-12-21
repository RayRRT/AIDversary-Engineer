"""Assemble the full console state (the single JSON the SPA fetches)."""
from __future__ import annotations

from datetime import datetime, timezone

from ..config import Config
from ..store import Store
from ..trace import AuditTrace
from . import attack, catalog_view, history_views, settings
from .activity import activity
from .agent_api import llm_state
from .alerting import alerting_state
from .campaigns import campaigns
from .measurement import tenant_exercises
from .usage import usage_summary


def build_state(config: Config, db_path: str | None = None, *,
                tenant: str | None = None, is_admin: bool = True,
                viewer: str | None = None) -> dict:
    """Assemble the console state from a measurement store. ``db_path`` selects the
    source (production default / simulation). RBAC: a non-admin (``is_admin`` False,
    ``tenant`` set) gets ONLY their tenant's clients and no cross-tenant aggregates
    — the admin-only tabs are nulled so one tenant can never see another's data."""
    db = db_path or config.db_path
    simulation = bool(db_path) and db_path != config.db_path
    store = Store(db)
    try:
        groups = tenant_exercises(db)
        clients = []
        for tenant_id, exercises in groups.items():
            if not is_admin and tenant_id != tenant:
                continue   # tenant-scoped user: only their own client
            ex_states = [s for s in (history_views.exercise_state(store, e) for e in exercises) if s]
            if not ex_states:
                continue
            clients.append({
                "id": tenant_id,
                "label": _client_label(tenant_id),
                "exercises": ex_states,
            })
        trace_path = settings.sim_trace_path(config) if simulation else config.trace_path
        ok, detail = AuditTrace(trace_path).verify_chain()
        viewer_block = {"user": viewer, "tenant": ("*" if is_admin else tenant), "is_admin": is_admin}
        if not is_admin:
            # Read-only tenant dashboard: clients only, no cross-tenant aggregates.
            return {
                "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ"),
                "source": "simulation" if simulation else "production",
                "trace": {"ok": bool(ok), "detail": "(hidden)"},
                "clients": clients,
                "viewer": viewer_block,
                "adversaries": [], "matrix": [], "profiles": [], "scopes": [],
                "catalog": [], "client_names": [], "activity": [], "campaigns": [],
                "alerts": [], "llm": {"available": False, "models": []},
                "usage": {}, "alerting": {"configured": False},
                "lab": {},
            }
        return {
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ"),
            "source": "simulation" if simulation else "production",
            "trace": {"ok": bool(ok), "detail": detail},
            "clients": clients,
            "viewer": viewer_block,
            "adversaries": attack.adversaries(config, store, db),
            "matrix": attack.matrix(db, store),
            "profiles": catalog_view.profiles(),
            "scopes": catalog_view.scopes(),
            "catalog": catalog_view.catalog_tactics(),
            "client_names": catalog_view.client_names(db),
            "activity": activity(trace_path),
            "campaigns": campaigns(db),
            "alerts": history_views.alerts(db, store),
            "llm": llm_state(config),
            "usage": usage_summary(config),
            "alerting": alerting_state(config),
            "lab": {
                "splunk_configured": config.splunk.configured,
                "winrm_configured": config.winrm.configured,
                "signing_key": bool(config.scope_signing_key),
            },
        }
    finally:
        store.close()


def _client_label(tenant_id: str) -> str:
    if tenant_id == "_default":
        return "Lab (unassigned)"
    return tenant_id[:1].upper() + tenant_id[1:]
