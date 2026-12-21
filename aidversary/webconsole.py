"""Operator console web server (read + safe-compute).

A thin, deterministic HTTP layer over the existing core. It serves a
single-page console (``aidversary/web/``) and a small JSON API. It never
embeds an LLM and never fires live-lab actions on its own: real emulation
and detection deployment stay in the CLI, behind the signed scope and the
console confirmation. The API only reads the measurement store and runs the
deterministic agents, which propose and never apply.

Start it from the CLI::

    python -m aidversary.cli console serve --host 0.0.0.0 --port 8008

Bind to ``0.0.0.0`` to reach it from other hosts on the lab network.
"""
from __future__ import annotations

import json
import re
import sqlite3
import statistics
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

from .config import Config, load_config
from .coverage import DEFAULT_TTL_DAYS, build_report
from .store import Store
from .trace import AuditTrace

WEB_DIR = Path(__file__).resolve().parent / "web"
_CATALOG_DIR = "catalog/procedures"
_PROFILES_DIR = "catalog/profiles"
_SCOPES_DIR = "scopes"

_CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
}


# ---- state assembly -----------------------------------------------------

def _tenant_exercises(db_path: str) -> dict[str, list[str]]:
    """Map client/tenant -> its exercises, straight from the store (read-only).

    An empty tenant is grouped under the synthetic id ``_default`` so that no
    data is ever hidden from the console.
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


def _client_label(tenant_id: str) -> str:
    if tenant_id == "_default":
        return "Lab (unassigned)"
    return tenant_id[:1].upper() + tenant_id[1:]


def _exercise_state(store: Store, exercise: str) -> dict | None:
    from .history import History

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


def _profiles() -> list[dict]:
    try:
        from .profiles import load_profiles
        profiles = load_profiles(_PROFILES_DIR)
    except Exception:
        return []
    out = []
    for p in profiles.values():
        out.append({
            "group_id": p.group_id,
            "name": p.name,
            "tactics": " -> ".join(p.tactic_order),
            "procedures": len(p.procedure_ids) or "all",
        })
    return out


def _scopes() -> list[dict]:
    d = Path(_SCOPES_DIR)
    if not d.is_dir():
        return []
    out = []
    for f in sorted(d.glob("*.yaml")):
        out.append({"name": f"{_SCOPES_DIR}/{f.name}", "signed": ".signed." in f.name})
    return out


# ---- adversary board (spike) --------------------------------------------
# Visualizes a profile as a kill chain: one "subagent" per ATT&CK tactic,
# each running its techniques. Technique cards carry their LIVE detection
# status, rolled up across every measured exercise in the store. Pure read:
# it only cross-references the catalog, the profile and the measurement store.

_TACTIC_LABELS = {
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
_RESULT_RANK = {
    "blocked": 5, "alerted": 4, "detected": 3, "logged": 2,
    "not_logged": 1, "error": 0, "not_measured": 0,
}
# Operationally covered = there was an alert or the control blocked. Matches
# history._COVERED / coverage so the board counts the same as the burndown.
# "detected" (a rule matches on test but never alerted) is NOT covered.
_COVERED_RESULTS = {"blocked", "alerted"}


def _tactic_label(tactic: str) -> str:
    if tactic in _TACTIC_LABELS:
        return _TACTIC_LABELS[tactic]
    return tactic.replace("-", " ").title() if tactic else "Other"


def _technique_status(db_path: str, store: Store) -> dict[str, dict]:
    """Map technique_id -> its current status plus a detection-history series.

    Reads the same dated ``History`` events that feed the burndown. For a
    technique measured several times (across exercises/hosts/SIEMs) we roll up
    by measurement instant, keeping the best-ranked result at each instant, and
    order them in time. ``result`` is the CURRENT state (the last instant);
    ``series`` is the whole trajectory, for a per-technique sparkline.
    """
    from .history import History

    groups = _tenant_exercises(db_path)
    exercises = sorted({e for exs in groups.values() for e in exs})

    # technique_id -> {instant_key: (rank, result, ttd, at)}; best per instant.
    timelines: dict[str, dict[tuple, tuple]] = {}
    for ex in exercises:
        history = History.from_rows(ex, store.measurements(ex))
        for e in history.events:
            if not e.counts:   # error / not_measured: not part of the trajectory
                continue
            rank = _RESULT_RANK.get(e.result.value, 0)
            key = (ex, e.at.isoformat() if e.at else "")
            inst = timelines.setdefault(e.technique_id, {})
            cur = inst.get(key)
            if cur is None or rank > cur[0]:
                inst[key] = (rank, e.result.value, e.ttd, e.at)

    _epoch = datetime.min.replace(tzinfo=timezone.utc)
    out: dict[str, dict] = {}
    for tid, inst in timelines.items():
        points = sorted(inst.values(), key=lambda x: (x[3] or _epoch))
        last = points[-1]
        out[tid] = {
            "result": last[1],
            "ttd": last[2],
            "covered": last[1] in _COVERED_RESULTS,
            "series": [p[1] for p in points],
        }
    return out


def _adversaries(config: Config, store: Store, db_path: str) -> list[dict]:
    try:
        from .catalog import load_catalog
        from .profiles import load_profiles, order_procedures
    except Exception:
        return []
    try:
        profiles = load_profiles(_PROFILES_DIR)
        procs_by_id = {p.id: p for (p, _h) in load_catalog(_CATALOG_DIR).values()}
    except Exception:
        return []
    if not profiles:
        return []

    status = _technique_status(db_path, store)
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
                lane = {"tactic": tactic, "label": _tactic_label(tactic), "techniques": []}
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
            "covered": sum(1 for t in techs if t["status"] in _COVERED_RESULTS),
            "tactics": lanes,
        })
    return out


# ---- engagement authoring (write unsigned draft scopes) -----------------
# The form configures an engagement = a scope (client, window, rules, TTPs).
# It is saved as an UNSIGNED draft YAML. An unsigned scope fails the guardrail's
# require_valid(), so nothing can run until it is signed in the CLI. The console
# never signs and never fires lab actions.

_SLUG_RE = re.compile(r"[^a-z0-9_-]+")


def _slugify(text: str) -> str:
    slug = _SLUG_RE.sub("-", str(text).strip().lower()).strip("-")
    return slug or "engagement"


def _catalog_tactics() -> list[dict]:
    """Catalog techniques grouped by tactic, for the TTP picker."""
    try:
        from .catalog import load_catalog
        procs = [p for (p, _h) in load_catalog(_CATALOG_DIR).values()]
    except Exception:
        return []
    order = list(_TACTIC_LABELS.keys())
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
        out.append({"tactic": tactic, "label": _tactic_label(tactic), "techniques": techs})
    return out


def _client_names(db_path: str) -> list[str]:
    """Known client names: run tenants plus whatever existing scope files declare."""
    names: set[str] = set()
    for tenant_id in _tenant_exercises(db_path):
        if tenant_id != "_default":
            names.add(tenant_id)
    import yaml
    d = Path(_SCOPES_DIR)
    if d.is_dir():
        for f in d.glob("*.yaml"):
            try:
                data = yaml.safe_load(f.read_text(encoding="utf-8"))
            except Exception:
                continue
            if isinstance(data, dict) and data.get("client"):
                names.add(str(data["client"]))
    return sorted(names)


def _write_draft_scope(payload: dict) -> dict:
    """Validate the form payload and write an UNSIGNED draft scope YAML."""
    from .scope import Scope

    name = payload.get("filename") or payload.get("exercise") or "engagement"
    slug = _slugify(name)
    base = Path(_SCOPES_DIR).resolve()
    base.mkdir(parents=True, exist_ok=True)
    target = (base / f"{slug}.yaml").resolve()
    if target.parent != base:
        raise ValueError("invalid engagement name")
    if ".signed." in target.name:
        raise ValueError("drafts are written unsigned")

    data = {
        "client": str(payload.get("client", "")).strip(),
        "exercise": str(payload.get("exercise", "")).strip(),
        "allowed_cidrs": list(payload.get("allowed_cidrs", [])),
        "allowed_hosts": list(payload.get("allowed_hosts", [])),
        "excluded_hosts": list(payload.get("excluded_hosts", [])),
        "allowed_ports": [int(p) for p in payload.get("allowed_ports", []) if str(p).strip()],
        "window_start": payload.get("window_start") or "",
        "window_end": payload.get("window_end") or "",
        "allowed_techniques": list(payload.get("allowed_techniques", [])),
        "allowed_procedures": list(payload.get("allowed_procedures", [])),
        "max_risk": payload.get("max_risk", "R1"),
        "siem_sources": list(payload.get("siem_sources", [])),
        "kill_switch_authority": list(payload.get("kill_switch_authority", [])),
        "seeded_facts": list(payload.get("seeded_facts", [])),
        "approved_by": str(payload.get("approved_by", "")).strip(),
        "signature": "",
    }
    if not data["client"] or not data["exercise"]:
        raise ValueError("client and exercise name are required")
    if not data["window_start"] or not data["window_end"]:
        raise ValueError("window start and end are required")

    scope = Scope.from_dict(data)   # validates dates, risk, CIDRs-as-text, facts
    overwrote = target.exists()
    scope.dump_yaml(str(target))    # unsigned draft (signature: "")
    signed_name = f"{slug}.signed.yaml"
    return {
        "ok": True,
        "path": f"{_SCOPES_DIR}/{target.name}",
        "overwrote": overwrote,
        "signed": False,
        "yaml": target.read_text(encoding="utf-8"),
        "sign_hint": (f"python -m aidversary.cli scope sign {_SCOPES_DIR}/{target.name} "
                      f"-o {_SCOPES_DIR}/{signed_name}"),
    }


# ---- ATT&CK matrix (full-catalog coverage heatmap) ----------------------

def _matrix(db_path: str, store: Store) -> list[dict]:
    """The whole catalog as an ATT&CK-style matrix: one column per tactic, one
    cell per technique, colored by its current detection status."""
    try:
        from .catalog import load_catalog
        procs = [p for (p, _h) in load_catalog(_CATALOG_DIR).values()]
    except Exception:
        return []
    status = _technique_status(db_path, store)
    order = list(_TACTIC_LABELS.keys())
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
            "label": _tactic_label(tactic),
            "measured": sum(1 for t in techs if t["measured"]),
            "covered": sum(1 for t in techs if t["status"] in _COVERED_RESULTS),
            "techniques": techs,
        })
    return out


def _technique_detail(db_path: str, technique_id: str) -> dict:
    """Per-technique drill-down: every run across exercises, with its score."""
    store = Store(db_path)
    try:
        runs = store.technique_runs(technique_id)
    finally:
        store.close()
    return {"technique_id": technique_id, "runs": runs}


# ---- activity log (agent/step telemetry from the hash-chained trace) -----

_ACTIVITY_FIELDS = ("verdict", "reason", "result", "ttd_s", "exit_code",
                    "level", "who", "error", "step", "new_facts", "rule",
                    "engine", "model", "risk", "catalog_size")


def _activity_detail(data: dict) -> str:
    bits = []
    for k in _ACTIVITY_FIELDS:
        v = data.get(k)
        if v in (None, "", [], {}):
            continue
        if isinstance(v, (list, tuple)):
            v = ", ".join(str(x) for x in v)
        bits.append(f"{k}={v}")
    return " · ".join(bits)


def _activity(trace_path: str, limit: int = 400) -> list[dict]:
    """Read the hash-chained trace into a readable activity feed: who (actor)
    did what (event), when (at), where (host/technique). Newest first."""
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
            "detail": _activity_detail(d),
        })
    rows.reverse()
    return rows[:limit]


def _alerts(db_path: str, store: Store) -> list[dict]:
    """Regression alerts: techniques whose detection got WORSE between
    measurements (covered -> not covered, or measurable -> error). These are the
    `to_review` transitions the History flags — the continuous-purple-team signal
    that a control broke. Honest: covered->not-covered is REVIEW, not asserted as
    a regression (could be a measurement correction); the operator decides."""
    from .history import History

    groups = _tenant_exercises(db_path)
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


def _campaigns(db_path: str) -> list[dict]:
    """Continuous-purple-team campaigns and their progress (read-only)."""
    try:
        from .orchestrator import CampaignStore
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


def _report_html(config: Config, db_path: str) -> str:
    """Render the standalone continuous dashboard (dashboard_v2) for download."""
    from .history import History
    from .dashboard_v2 import render_dashboard_v2

    store = Store(db_path)
    try:
        groups = _tenant_exercises(db_path)
        exercises = sorted({e for exs in groups.values() for e in exs})
        histories = []
        for ex in exercises:
            h = History.from_rows(ex, store.measurements(ex))
            if h.events:
                histories.append(h)
    finally:
        store.close()
    simulation = db_path != config.db_path
    trace_path = _sim_trace_path(config) if simulation else config.trace_path
    ok, detail = AuditTrace(trace_path).verify_chain()
    title = "AIDversary &mdash; " + ("simulation" if simulation else "continuous") + " dashboard"
    return render_dashboard_v2(histories, trace_ok=ok, trace_detail=detail, title=title)


def build_state(config: Config, db_path: str | None = None) -> dict:
    """Assemble the console state from a measurement store. ``db_path`` selects
    the source: the production store (default) or the simulation store."""
    db = db_path or config.db_path
    simulation = bool(db_path) and db_path != config.db_path
    store = Store(db)
    try:
        groups = _tenant_exercises(db)
        clients = []
        for tenant_id, exercises in groups.items():
            ex_states = [s for s in (_exercise_state(store, e) for e in exercises) if s]
            if not ex_states:
                continue
            clients.append({
                "id": tenant_id,
                "label": _client_label(tenant_id),
                "exercises": ex_states,
            })
        trace_path = _sim_trace_path(config) if simulation else config.trace_path
        trace = AuditTrace(trace_path)
        ok, detail = trace.verify_chain()
        return {
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ"),
            "source": "simulation" if simulation else "production",
            "trace": {"ok": bool(ok), "detail": detail},
            "clients": clients,
            "adversaries": _adversaries(config, store, db),
            "matrix": _matrix(db, store),
            "profiles": _profiles(),
            "scopes": _scopes(),
            "catalog": _catalog_tactics(),
            "client_names": _client_names(db),
            "activity": _activity(trace_path),
            "campaigns": _campaigns(db),
            "alerts": _alerts(db, store),
            "llm": _llm_state(config),
            "lab": {
                "splunk_configured": config.splunk.configured,
                "winrm_configured": config.winrm.configured,
                "signing_key": bool(config.scope_signing_key),
            },
        }
    finally:
        store.close()


# ---- simulated end-to-end run (no lab) ----------------------------------
# Runs the real deterministic loop with SIMULATED backends: it touches no host
# and no Splunk. Results go to a SEPARATE simulation store so the production
# measurements stay pristine. The scope is signed in-memory only to satisfy the
# engine invariant (require_valid); that signature is never written to disk, and
# this path NEVER runs real backends. Real runs stay in the CLI, behind a scope
# you sign yourself and an explicit confirmation.

def _sim_db_path(config: Config) -> str:
    p = Path(config.db_path)
    return str(p.with_name(p.stem + ".console-sim" + p.suffix)) if p.suffix else str(p) + ".console-sim"


def _sim_trace_path(config: Config) -> str:
    p = Path(config.trace_path)
    return str(p.with_name(p.stem + ".console-sim" + p.suffix)) if p.suffix else str(p) + ".console-sim"


def run_simulated(config: Config, scope_path: str) -> dict:
    from .scope import Scope
    from .catalog import load_catalog
    from .siem.simulated import SimulatedSiem
    from .executors.simulated import SimulatedExecutor
    from .loop import EmulationLoop
    from .killswitch import KillSwitch

    # path must live inside scopes/
    base = Path(_SCOPES_DIR).resolve()
    target = (base / Path(scope_path).name).resolve()
    if target.parent != base or not target.is_file():
        raise ValueError("unknown scope file")

    key = config.scope_signing_key
    scope = Scope.load_yaml(str(target))
    if not scope.verify(key):
        if not key:
            raise ValueError("AIDVERSARY_SCOPE_SIGNING_KEY is not set; cannot run the simulation.")
        scope = scope.sign(key)          # in-memory only, for the simulation
    scope.require_valid(key)             # still enforces the time window

    try:
        from .method_rules import load_method_rules
        method_rules = load_method_rules("catalog/method_rules.yaml")
    except Exception:
        method_rules = frozenset()

    catalog = load_catalog(_CATALOG_DIR)
    siem = SimulatedSiem()
    executor = SimulatedExecutor(siem)
    store = Store(_sim_db_path(config))
    trace = AuditTrace(_sim_trace_path(config))
    try:
        loop = EmulationLoop(
            scope=scope, signing_key=key, catalog=catalog,
            executor=executor, siem=siem, store=store, trace=trace,
            kill_switch=KillSwitch(),
            default_host=(scope.allowed_hosts[0] if scope.allowed_hosts else "evildev"),
            default_user=(config.winrm.user or "jdoe"),
            wait_min_seconds=0.0,
            method_rule_names=method_rules,
        )
        result = loop.run(max_steps=100)
    finally:
        store.close()

    reports = [{
        "technique_id": r.technique_id, "procedure": r.procedure_ref, "host": r.host,
        "result": r.result, "ttd": r.time_to_detection_seconds,
        "denied": r.denied, "explanation": r.explanation,
    } for r in result.reports]
    covered = sum(1 for r in reports if r["result"] in ("alerted", "blocked"))
    return {
        "ok": True, "mode": "simulated", "exercise": scope.exercise, "client": scope.client,
        "runs": len(reports), "covered": covered,
        "stopped_by_kill_switch": result.stopped_by_kill_switch,
        "dirty_hosts": result.dirty_hosts, "reports": reports,
    }


_MAX_SIM_CYCLES = 10


def run_simulated_campaign(config: Config, scope_path: str, cycles: int) -> dict:
    """Run N simulated cycles of an engagement, recording a campaign in the sim
    store so the Campaigns tab and the burndown show continuous progress. No lab,
    no sleeps, capped cycles. Each cycle is a full simulated pass of the loop."""
    from .orchestrator import CampaignStore, CampaignState
    from .scope import Scope

    cycles = max(1, min(int(cycles or 1), _MAX_SIM_CYCLES))
    base = Path(_SCOPES_DIR).resolve()
    target = (base / Path(scope_path).name).resolve()
    if target.parent != base or not target.is_file():
        raise ValueError("unknown scope file")
    scope = Scope.load_yaml(str(target))   # for id/exercise/hash only

    cs = CampaignStore(_sim_db_path(config))
    campaign_id = f"sim-{scope.exercise}"
    now = datetime.now(timezone.utc)
    st = CampaignState(
        campaign_id=campaign_id, exercise=scope.exercise, scope_hash=scope.hash,
        interval_seconds=0.0, max_cycles=cycles, cycles_done=0, status="running",
    )
    try:
        cs.upsert(st, now)
        last = None
        for i in range(cycles):
            started = datetime.now(timezone.utc)
            last = run_simulated(config, scope_path)   # writes measurements to sim store
            ended = datetime.now(timezone.utc)
            cs.record_cycle(campaign_id, i + 1, started, ended,
                            last["runs"], last["stopped_by_kill_switch"])
            st.cycles_done = i + 1
            st.status = "killed" if last["stopped_by_kill_switch"] else "running"
            cs.upsert(st, datetime.now(timezone.utc))
            if last["stopped_by_kill_switch"]:
                break
        if st.status != "killed":
            st.status = "completed"
            cs.upsert(st, datetime.now(timezone.utc))
    finally:
        cs.close()
    return {"ok": True, "campaign_id": campaign_id, "exercise": scope.exercise,
            "cycles_done": st.cycles_done, "status": st.status, "last": last}


# ---- deterministic agents (propose, never apply) ------------------------

def _coverage_report(config: Config, exercise: str, db_path: str | None = None):
    store = Store(db_path or config.db_path)
    rows = store.latest_results(exercise)
    report = build_report(rows, exercise=exercise, ttl_days=DEFAULT_TTL_DAYS)
    return store, report


def agent_narrative(config: Config, exercise: str, db_path: str | None = None) -> str:
    from .agents import DeterministicAnalystAgent
    store, report = _coverage_report(config, exercise, db_path)
    try:
        return DeterministicAnalystAgent().narrative(report)
    finally:
        store.close()


def agent_detect(config: Config, exercise: str, db_path: str | None = None) -> str:
    from .agents import DeterministicDetectionAgent
    from .catalog import load_catalog
    store, report = _coverage_report(config, exercise, db_path)
    try:
        procs = [p for (p, _h) in load_catalog(_CATALOG_DIR).values()]
        proposals = DeterministicDetectionAgent().propose(report, procs, library=None)
        if not proposals:
            return "No gaps to cover: no rules to propose."
        lines = []
        for pr in proposals:
            origin = ("imported public rule" if pr.kind == "imported_rule"
                      else "derived from telemetry")
            lines.append(f"### {pr.title}  [{pr.technique_id}]  ({origin}; requires approval)")
            lines.append(f"because: {pr.rationale}")
            lines.append(f"Proposed SPL:\n  {pr.body}\n")
        return "\n".join(lines)
    finally:
        store.close()


def agent_soc(config: Config, exercise: str, db_path: str | None = None) -> str:
    from .agents import DeterministicSOCAgent
    from .correlate import CorrelationEvent, correlate
    store, _report = _coverage_report(config, exercise, db_path)
    try:
        events = []
        for r in store.correlation_events(exercise):
            t = r.get("started_at")
            if isinstance(t, str) and t:
                events.append(CorrelationEvent(
                    host=r["host"], technique_id=r["technique_id"],
                    time=datetime.fromisoformat(t), result=r["result"],
                    alerted=bool(r["alerted"]), rule=r["rule"],
                    severity=r["severity"], time_to_detection_seconds=r["ttd"]))
        incidents = correlate(events, gap_seconds=900.0)
        return DeterministicSOCAgent().triage(incidents)
    finally:
        store.close()


def agent_nextscope(config: Config, exercise: str, db_path: str | None = None) -> str:
    """Propose the NEXT engagement: prioritize the techniques not currently
    covered (gaps first, then expired). Deterministic; the LLM variant reorders
    and explains. A proposal only — author it in Build and sign before running."""
    store, report = _coverage_report(config, exercise, db_path)
    try:
        stale = report.stale_cells()
        focus: list[str] = []
        for c in stale:
            if c.technique_id not in focus:
                focus.append(c.technique_id)
        lines = [f"# Proposed next engagement — {exercise}", ""]
        if focus:
            lines += [
                f"Focus the next run on the {len(focus)} technique(s) not currently covered "
                "(real gaps first, then expired re-tests):", "",
            ]
            lines += [f"- {t}" for t in focus]
        else:
            lines += ["No open gaps. Rotate techniques, raise difficulty, or re-test for drift.", ""]
        lines += [
            "",
            "Rationale: close measured gaps before widening scope, so each run moves "
            "the burndown. Author this as a scope in **Build**, sign it, then run.",
        ]
        return "\n".join(lines)
    finally:
        store.close()


_AGENTS = {
    "narrative": agent_narrative, "detect": agent_detect,
    "soc": agent_soc, "nextscope": agent_nextscope,
}

# ---- optional Claude backing for the propose-only agents ----------------
# The deterministic agents above are always the default and the ground truth.
# When the operator selects a Claude model, we run the deterministic agent
# first and pass its output to Claude as the ONLY source of facts, so the model
# reformats / prioritizes but cannot invent detections. The core never calls an
# LLM; this stays in the propose layer, behind the signed-scope guardrail.

AVAILABLE_MODELS = ["claude-haiku-5-5", "claude-sonnet-5-5", "claude-opus-5-5"]

_LLM_SYSTEM = {
    "narrative": (
        "You are a senior purple-team analyst. Using ONLY the deterministic findings "
        "provided, write a crisp executive coverage summary with prioritized actions. "
        "Do not invent techniques, rules, numbers or detections. Markdown, concise."
    ),
    "detect": (
        "You are a detection engineer. The deterministic engine already proposed the "
        "candidate rules below. Prioritize them, flag false-positive risk and suggest "
        "tuning. Propose only — never state a rule is deployed. Invent no telemetry. Markdown."
    ),
    "soc": (
        "You are a SOC lead triaging the incidents below. Summarize, prioritize by "
        "severity and recommend next actions, using ONLY what is provided. Markdown, concise."
    ),
    "nextscope": (
        "You are a purple-team lead planning the next engagement. From the gap list "
        "below, propose a focused next scope: which techniques to run next and why, "
        "ordered by impact. Use ONLY the techniques listed; invent none. Make clear it "
        "is a proposal to be signed before running. Markdown, concise."
    ),
}


def _llm_state(config: Config) -> dict:
    return {
        "available": config.llm.available,
        "default_model": config.llm.model,
        "models": AVAILABLE_MODELS,
        "max_tokens": config.llm.max_tokens,
        "max_calls": config.llm.max_calls,
    }


def _make_claude_client(config: Config, model: str):
    from .llm import ClaudeClient
    return ClaudeClient(
        config.llm.api_key, model or config.llm.model,
        max_tokens=config.llm.max_tokens, max_calls=config.llm.max_calls,
        url=config.llm.base_url,
    )


def agent_llm(config: Config, exercise: str, kind: str, model: str, db_path: str | None = None) -> dict:
    """Claude-backed PROPOSE agent, grounded on the deterministic output."""
    from .llm import ClaudeClient
    grounding = _AGENTS[kind](config, exercise, db_path)
    client = _make_claude_client(config, model)
    system = _LLM_SYSTEM.get(kind, _LLM_SYSTEM["narrative"])
    prompt = (
        f"Exercise: {exercise}\n\n"
        f"Deterministic findings (ground truth — do not contradict or extend with invented facts):\n\n"
        f"{grounding}\n\n"
        f"Produce your {kind} output based strictly on the findings above."
    )
    comp = client.complete(prompt, system)
    return {
        "text": comp.text,
        "engine": "claude",
        "model": comp.model,
        "usage": {
            "input_tokens": comp.input_tokens,
            "output_tokens": comp.output_tokens,
            "calls_made": ClaudeClient.calls_made(),
            "max_calls": config.llm.max_calls,
        },
        "grounding": grounding,
    }


# ---- HTTP handler -------------------------------------------------------

def make_handler(config: Config):
    class Handler(BaseHTTPRequestHandler):
        server_version = "AIDversaryConsole/1.0"

        def _json(self, code: int, payload: dict) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _static(self, path: str) -> None:
            name = "index.html" if path in ("/", "") else path.lstrip("/")
            target = (WEB_DIR / name).resolve()
            if WEB_DIR not in target.parents or not target.is_file():
                self._json(404, {"error": "not found"})
                return
            data = target.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type",
                             _CONTENT_TYPES.get(target.suffix, "text/plain; charset=utf-8"))
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path == "/api/state":
                q = parse_qs(parsed.query)
                source = q.get("source", ["production"])[0]
                db = _sim_db_path(config) if source == "simulation" else None
                try:
                    self._json(200, build_state(config, db))
                except Exception as exc:  # deterministic surface, never a stack trace
                    self._json(500, {"error": str(exc)})
                return
            if parsed.path == "/api/technique":
                q = parse_qs(parsed.query)
                tid = (q.get("id", [""])[0]).strip()
                source = q.get("source", ["production"])[0]
                db = _sim_db_path(config) if source == "simulation" else config.db_path
                if not tid:
                    self._json(400, {"error": "id is required"})
                    return
                try:
                    self._json(200, _technique_detail(db, tid))
                except Exception as exc:
                    self._json(500, {"error": str(exc)})
                return
            if parsed.path == "/api/report":
                q = parse_qs(parsed.query)
                source = q.get("source", ["production"])[0]
                db = _sim_db_path(config) if source == "simulation" else config.db_path
                try:
                    html = _report_html(config, db).encode("utf-8")
                except Exception as exc:
                    self._json(500, {"error": str(exc)})
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Disposition",
                                 f'attachment; filename="aidversary-report-{source}.html"')
                self.send_header("Content-Length", str(len(html)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(html)
                return
            if parsed.path.startswith("/api/"):
                self._json(404, {"error": "unknown endpoint"})
                return
            self._static(parsed.path)

        def _read_body(self) -> dict:
            length = int(self.headers.get("Content-Length", "0"))
            return json.loads(self.rfile.read(length) or b"{}")

        def do_POST(self) -> None:
            if self.path == "/api/engagement":
                try:
                    self._json(200, _write_draft_scope(self._read_body()))
                except Exception as exc:
                    self._json(400, {"error": str(exc)})
                return
            if self.path == "/api/run":
                try:
                    scope = str(self._read_body().get("scope", "")).strip()
                    if not scope:
                        raise ValueError("scope file is required")
                    self._json(200, run_simulated(config, scope))
                except Exception as exc:
                    self._json(400, {"error": str(exc)})
                return
            if self.path == "/api/campaign/simulate":
                try:
                    body = self._read_body()
                    scope = str(body.get("scope", "")).strip()
                    if not scope:
                        raise ValueError("scope file is required")
                    self._json(200, run_simulated_campaign(config, scope, body.get("cycles", 3)))
                except Exception as exc:
                    self._json(400, {"error": str(exc)})
                return
            if not self.path.startswith("/api/agent/"):
                self._json(404, {"error": "unknown endpoint"})
                return
            kind = self.path[len("/api/agent/"):]
            fn = _AGENTS.get(kind)
            if fn is None:
                self._json(404, {"error": f"unknown agent '{kind}'"})
                return
            try:
                body = self._read_body()
                exercise = str(body.get("exercise", "")).strip()
                model = str(body.get("model", "")).strip()
                source = str(body.get("source", "")).strip()
                db = _sim_db_path(config) if source == "simulation" else config.db_path
                if not exercise:
                    self._json(400, {"error": "exercise is required"})
                    return
                if model and model.lower() != "deterministic":
                    from .llm import LLMNotConfigured, LLMError
                    try:
                        self._json(200, agent_llm(config, exercise, kind, model, db))
                    except LLMNotConfigured as exc:
                        self._json(200, {
                            "text": fn(config, exercise, db), "engine": "deterministic",
                            "note": (f"Claude not available ({exc}); showing the deterministic "
                                     f"agent. Add ANTHROPIC_API_KEY to .env to enable models."),
                        })
                    except LLMError as exc:
                        self._json(502, {"error": f"LLM error: {exc}"})
                    return
                self._json(200, {"text": fn(config, exercise, db), "engine": "deterministic"})
            except Exception as exc:
                self._json(500, {"error": str(exc)})

        def log_message(self, fmt, *args):  # concise access log
            print(f"[console] {self.address_string()} {fmt % args}", flush=True)

    return Handler


def serve(config: Config, host: str = "0.0.0.0", port: int = 8008) -> None:
    httpd = ThreadingHTTPServer((host, port), make_handler(config))
    shown = "127.0.0.1" if host in ("0.0.0.0", "") else host
    print(f"AIDversary operator console on http://{shown}:{port}/", flush=True)
    if host in ("0.0.0.0", ""):
        print(f"  (reachable on the LAN at http://<this-host-ip>:{port}/)", flush=True)
    print("  Ctrl+C to stop.", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nconsole stopped.", flush=True)
    finally:
        httpd.server_close()
