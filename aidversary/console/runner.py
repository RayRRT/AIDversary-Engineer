"""Simulated end-to-end runs and simulated continuous campaigns.

Runs the REAL deterministic 8-step loop with SIMULATED backends: it touches no
host and no Splunk. Results go to a SEPARATE simulation store so the production
measurements stay pristine. The scope is signed in-memory only to satisfy the
engine invariant (``require_valid``); that signature is never written to disk,
and this path NEVER runs real backends. Real runs stay in the CLI, behind a
scope you sign yourself and an explicit confirmation.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from ..config import Config
from ..store import Store
from ..trace import AuditTrace
from . import settings

MAX_SIM_CYCLES = 10
SIM_BATCH_DEFAULT = 3   # cycles advanced per "resume" step (bounded, operator-driven)


def _resolve_scope_file(scope_path: str) -> Path:
    base = Path(settings.SCOPES_DIR).resolve()
    target = (base / Path(scope_path).name).resolve()
    if target.parent != base or not target.is_file():
        raise ValueError("unknown scope file")
    return target


def run_simulated(config: Config, scope_path: str) -> dict:
    from ..scope import Scope
    from ..catalog import load_catalog
    from ..siem.simulated import SimulatedSiem
    from ..executors.simulated import SimulatedExecutor
    from ..loop import EmulationLoop
    from ..killswitch import KillSwitch

    target = _resolve_scope_file(scope_path)
    key = config.scope_signing_key
    scope = Scope.load_yaml(str(target))
    if not scope.verify(key):
        if not key:
            raise ValueError("AIDVERSARY_SCOPE_SIGNING_KEY is not set; cannot run the simulation.")
        scope = scope.sign(key)          # in-memory only, for the simulation
    scope.require_valid(key)             # still enforces the time window

    try:
        from ..method_rules import load_method_rules
        method_rules = load_method_rules("catalog/method_rules.yaml")
    except Exception:
        method_rules = frozenset()

    catalog = load_catalog(settings.CATALOG_DIR)
    siem = SimulatedSiem()
    executor = SimulatedExecutor(siem)
    store = Store(settings.sim_db_path(config))
    trace = AuditTrace(settings.sim_trace_path(config))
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


def run_simulated_campaign(config: Config, scope_path: str, cycles: int) -> dict:
    """Run N simulated cycles of an engagement, recording a campaign in the sim
    store so the Campaigns tab and the burndown show continuous progress. No lab,
    no sleeps, capped cycles."""
    from ..orchestrator import CampaignStore, CampaignState
    from ..scope import Scope

    cycles = max(1, min(int(cycles or 1), MAX_SIM_CYCLES))
    target = _resolve_scope_file(scope_path)
    scope = Scope.load_yaml(str(target))   # for id/exercise/hash only

    cs = CampaignStore(settings.sim_db_path(config))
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


# ---- pause / resume / schedule (operator-driven, no wall-clock firing) ----
#
# Simulated campaigns run synchronously, so "pause/resume" is honest only at
# BATCH granularity: each advance runs a bounded batch of cycles and leaves the
# campaign `paused` if cycles remain (or `completed` when the target is reached).
# "Schedule" registers a `pending` campaign WITHOUT running it. Nothing here
# fires on a wall clock or unattended — the operator steps it from the console;
# real time-based scheduling stays in the CLI.

def _sim_campaign_store(config: Config):
    from ..orchestrator import CampaignStore
    return CampaignStore(settings.sim_db_path(config))


def _scope_name_for_exercise(exercise: str) -> str | None:
    """Find the scope file in SCOPES_DIR whose exercise matches (to re-run a
    campaign we only know by exercise)."""
    from ..scope import Scope
    base = Path(settings.SCOPES_DIR)
    if not base.is_dir():
        return None
    for f in sorted(base.glob("*.yaml")):
        try:
            if Scope.load_yaml(str(f)).exercise == exercise:
                return f.name
        except Exception:
            continue
    return None


def _campaign_dict(st) -> dict:
    return {"ok": True, "campaign_id": st.campaign_id, "exercise": st.exercise,
            "cycles_done": st.cycles_done, "max_cycles": st.max_cycles,
            "status": st.status}


def schedule_campaign(config: Config, scope_path: str, cycles: int,
                      interval_seconds: float = 0.0) -> dict:
    """Register a `pending` campaign (target cycles + interval) WITHOUT running it."""
    from ..orchestrator import CampaignState
    from ..scope import Scope

    cycles = max(1, min(int(cycles or 1), MAX_SIM_CYCLES))
    target = _resolve_scope_file(scope_path)
    scope = Scope.load_yaml(str(target))
    campaign_id = f"sim-{scope.exercise}"
    cs = _sim_campaign_store(config)
    try:
        cs.delete(campaign_id)   # re-schedule cleanly (reset target + history)
        st = CampaignState(
            campaign_id=campaign_id, exercise=scope.exercise, scope_hash=scope.hash,
            interval_seconds=float(interval_seconds or 0.0), max_cycles=cycles,
            cycles_done=0, status="pending",
        )
        cs.upsert(st, datetime.now(timezone.utc))
        return _campaign_dict(st)
    finally:
        cs.close()


def advance_campaign(config: Config, campaign_id: str,
                     batch: int = SIM_BATCH_DEFAULT) -> dict:
    """Run a bounded batch of cycles for a pending/paused campaign, then leave it
    `paused` (cycles remain) or `completed` (target reached). Resume = call again."""
    batch = max(1, int(batch or 1))
    cs = _sim_campaign_store(config)
    try:
        st = cs.load(campaign_id)
        if st is None:
            raise ValueError(f"unknown campaign: {campaign_id}")
        if st.status in ("completed", "killed", "error"):
            out = _campaign_dict(st)
            out["note"] = "campaign already finished — reset it to run again"
            return out
        scope_name = _scope_name_for_exercise(st.exercise)
        if not scope_name:
            raise ValueError(f"no scope file for exercise '{st.exercise}' in the scopes dir")
        target = st.max_cycles if st.max_cycles is not None else MAX_SIM_CYCLES

        st.status = "running"
        cs.upsert(st, datetime.now(timezone.utc))
        ran = 0
        last = None
        killed = False
        while st.cycles_done < target and ran < batch:
            cyc = st.cycles_done + 1
            started = datetime.now(timezone.utc)
            last = run_simulated(config, scope_name)
            ended = datetime.now(timezone.utc)
            cs.record_cycle(campaign_id, cyc, started, ended,
                            last["runs"], last["stopped_by_kill_switch"])
            st.cycles_done = cyc
            ran += 1
            if last["stopped_by_kill_switch"]:
                killed = True
                break
        st.status = "killed" if killed else ("completed" if st.cycles_done >= target else "paused")
        cs.upsert(st, datetime.now(timezone.utc))
        out = _campaign_dict(st)
        out["ran"] = ran
        out["last"] = last
        return out
    finally:
        cs.close()


def reset_campaign(config: Config, campaign_id: str) -> dict:
    """Return a campaign to `pending` (cycles_done=0), keeping its target."""
    cs = _sim_campaign_store(config)
    try:
        st = cs.load(campaign_id)
        if st is None:
            raise ValueError(f"unknown campaign: {campaign_id}")
        st.cycles_done = 0
        st.status = "pending"
        cs.upsert(st, datetime.now(timezone.utc))
        return _campaign_dict(st)
    finally:
        cs.close()
