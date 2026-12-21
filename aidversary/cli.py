"""AIDversary Engineer console (phase 1).

Subcommands:
  scope sign    Sign a scope (HMAC with the environment key).
  scope show    Show a scope and verify its signature.
  catalog list  List the procedure catalog and its validation.
  run           Run one pass of the loop over the exercise catalog.
                By default uses simulated backends (no lab); with
                --real it uses the configured WinRM and Splunk.
  trace verify  Verify the integrity of the hash-chained trace.

In phase 1 there is no dashboard or AI: the whole flow is via the console.
"""
from __future__ import annotations

import argparse
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .catalog import CatalogError, load_catalog
from .config import load_config
from .coverage import DEFAULT_TTL_DAYS, build_report
from .graph import DesignGraph
from .killswitch import KillSwitch
from .loop import EmulationLoop
from .scope import Scope, ScopeError
from .store import Store
from .trace import AuditTrace

_DEFAULT_CATALOG = "catalog/procedures"
_DEFAULT_DETECTIONS = "catalog/detections"


# --------------------------------------------------------------------------
# Backend construction
# --------------------------------------------------------------------------

def _build_siem(real: bool, config):
    if real:
        from .siem.splunk import SplunkConnector
        return SplunkConnector(config.splunk)
    from .siem.simulated import SimulatedSiem
    return SimulatedSiem()


def _build_executor(real: bool, config, siem):
    if real:
        from .executors.winrm_executor import WinRMExecutor
        return WinRMExecutor(config.winrm)
    from .executors.simulated import SimulatedExecutor
    # The simulated executor emits events to the simulated SIEM.
    return SimulatedExecutor(siem)


# --------------------------------------------------------------------------
# Subcommands
# --------------------------------------------------------------------------

def cmd_scope_sign(args) -> int:
    config = load_config(args.env)
    key = config.scope_signing_key
    if not key:
        print("ERROR: define AIDVERSARY_SCOPE_SIGNING_KEY (in the environment or .env).",
              file=sys.stderr)
        return 2
    scope = Scope.load_yaml(args.file)
    signed = scope.sign(key)
    out = args.output or args.file
    signed.dump_yaml(out)
    print(f"Scope signed: {out}")
    print(f"  exercise  : {signed.exercise}")
    print(f"  hash      : {signed.hash}")
    print(f"  signature : {signed.signature[:16]}...")
    return 0


def cmd_scope_show(args) -> int:
    config = load_config(args.env)
    scope = Scope.load_yaml(args.file)
    ok = scope.verify(config.scope_signing_key) if config.scope_signing_key else False
    print(f"Exercise       : {scope.exercise}  (client: {scope.client})")
    print(f"Scope hash      : {scope.hash}")
    print(f"Signature valid: {'yes' if ok else 'NO (key missing or signature incorrect)'}")
    print(f"Window         : {scope.window_start.isoformat()} -> {scope.window_end.isoformat()}")
    print(f"Max risk       : R{int(scope.max_risk)}")
    print(f"Hosts          : {', '.join(scope.allowed_hosts) or '-'}")
    print(f"Ranges         : {', '.join(scope.allowed_cidrs) or '-'}")
    print(f"Exclusions     : {', '.join(scope.excluded_hosts) or '-'}")
    print(f"Ports          : {', '.join(map(str, scope.allowed_ports)) or '-'}")
    print(f"Techniques     : {', '.join(scope.allowed_techniques) or '(any from the catalog)'}")
    print(f"SIEM           : {', '.join(scope.siem_sources) or '-'}")
    print(f"Seeded facts   : {', '.join(str(f) for f in scope.seeded_facts) or '-'}")
    return 0


def cmd_catalog_list(args) -> int:
    try:
        catalog = load_catalog(args.catalog)
    except CatalogError as exc:
        print(f"catalog ERROR: {exc}", file=sys.stderr)
        return 2
    print(f"{len(catalog)} procedures in {args.catalog}:\n")
    for ref, (proc, phash) in catalog.items():
        print(f"  {proc.technique_id:<12} R{int(proc.risk)}  {proc.name}")
        print(f"      ref={ref}  hash={phash[:12]}")
        if proc.requires:
            print(f"      requires: {', '.join(str(f) for f in proc.requires)}")
        if proc.provides:
            print(f"      provides: {', '.join(str(f) for f in proc.provides)}")
    return 0


def cmd_trace_verify(args) -> int:
    trace = AuditTrace(args.file)
    ok, detail = trace.verify_chain()
    print(("OK  " if ok else "BROKEN ") + detail)
    return 0 if ok else 1


# --------------------------------------------------------------------------
# Phase 2: design graph, coverage with expiry, dashboard, campaigns.
# --------------------------------------------------------------------------

def cmd_graph_export(args) -> int:
    try:
        catalog = load_catalog(args.catalog)
    except CatalogError as exc:
        print(f"catalog ERROR: {exc}", file=sys.stderr)
        return 2
    procs = [p for (p, _h) in catalog.values()]
    graph = DesignGraph(tuple(procs))
    seeded = None
    if args.scope:
        seeded = Scope.load_yaml(args.scope).seeded_facts
    text = graph.to_mermaid(seeded) if args.format == "mermaid" else graph.to_dot(seeded)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"Graph ({args.format}) written to {args.output}")
        if seeded is not None:
            unreachable = graph.unreachable(seeded)
            if unreachable:
                print(f"  WARNING: {len(unreachable)} unreachable procedures: "
                      + ", ".join(p.id for p in unreachable))
            else:
                print(f"  all procedures ({len(procs)}) are reachable "
                      "from the seeded facts")
    else:
        print(text)
    return 0


def _coverage_report(config, exercise: str, ttl_days: int):
    store = Store(config.db_path)
    rows = store.latest_results(exercise)
    report = build_report(rows, exercise=exercise, ttl_days=ttl_days)
    return store, report


def cmd_coverage_show(args) -> int:
    config = load_config(args.env)
    exercise = args.exercise
    if not exercise and args.scope:
        exercise = Scope.load_yaml(args.scope).exercise
    if not exercise:
        print("ERROR: provide --exercise or --scope.", file=sys.stderr)
        return 2
    store, report = _coverage_report(config, exercise, args.ttl)
    print(f"Coverage of {exercise} (TTL {report.ttl_days} d):")
    print(f"  covered: {report.covered}/{report.total}   "
          f"expired: {report.expired}   gaps: {report.gaps}   "
          f"current: {report.coverage_ratio*100:.0f}%\n")
    print(f"  {'Technique':<12} {'Host':<10} {'Status':<12} {'Result':<13} Age")
    for c in report.cells:
        age = f"{c.age_days:.1f}d" if c.age_days is not None else "-"
        print(f"  {c.technique_id:<12} {c.host:<10} {c.status:<12} "
              f"{c.result.value:<13} {age}")
    stale = report.stale_cells()
    if stale:
        print(f"\nPending re-test ({len(stale)}):")
        for c in stale:
            print(f"  - {c.technique_id} on {c.host} ({c.status})")
    store.close()
    return 0


def cmd_report_html(args) -> int:
    from .dashboard import render_dashboard
    config = load_config(args.env)
    exercise = args.exercise
    if not exercise and args.scope:
        exercise = Scope.load_yaml(args.scope).exercise
    if not exercise:
        print("ERROR: provide --exercise or --scope.", file=sys.stderr)
        return 2
    store, report = _coverage_report(config, exercise, args.ttl)
    runs = [
        {"technique_id": r["technique_id"], "host": r["host"],
         "result": r["result"], "ttd": r.get("time_to_detection_seconds"),
         "last_tested": r.get("last_tested")}
        for r in store.latest_results(exercise)
    ]
    trace = AuditTrace(config.trace_path)
    trace_ok, trace_detail = trace.verify_chain()
    html = render_dashboard(report=report, runs=runs,
                            trace_ok=trace_ok, trace_detail=trace_detail)
    Path(args.output).write_text(html, encoding="utf-8")
    print(f"Dashboard written to {args.output} ({len(html)} bytes)")
    store.close()
    return 0


def cmd_report_dashboard(args) -> int:
    from .history import History
    from .dashboard_v2 import render_dashboard_v2
    config = load_config(args.env)
    store = Store(config.db_path)
    exercises = args.exercise or store.exercises()
    histories = [
        History.from_rows(ex, store.measurements(ex)) for ex in exercises
    ]
    histories = [h for h in histories if h.events]
    if not histories:
        print("ERROR: no exercises with measurements in the store.",
              file=sys.stderr)
        store.close()
        return 2
    trace = AuditTrace(config.trace_path)
    trace_ok, trace_detail = trace.verify_chain()
    html = render_dashboard_v2(histories, trace_ok=trace_ok,
                               trace_detail=trace_detail)
    Path(args.output).write_text(html, encoding="utf-8")
    n = sum(len(h.events) for h in histories)
    print(f"Dashboard v2 written to {args.output} ({len(html)} bytes) - "
          f"{len(histories)} exercises, {n} measurements")
    store.close()
    return 0


def cmd_campaign_run(args) -> int:
    from .orchestrator import CampaignStore, ContinuousScheduler
    config = load_config(args.env)
    try:
        scope = Scope.load_yaml(args.scope)
        scope.require_valid(config.scope_signing_key)
    except (ScopeError, FileNotFoundError) as exc:
        print(f"scope ERROR: {exc}", file=sys.stderr)
        return 2
    try:
        catalog = load_catalog(args.catalog)
    except CatalogError as exc:
        print(f"catalog ERROR: {exc}", file=sys.stderr)
        return 2

    real = args.real
    if real and not config.splunk.configured:
        print("ERROR: --real requires Splunk configured in .env.", file=sys.stderr)
        return 2
    host = args.host or (scope.allowed_hosts[0] if scope.allowed_hosts else "evildev")
    user = args.user or config.winrm.user or "jdoe"
    kill = KillSwitch()

    def loop_factory():
        siem = _build_siem(real, config)
        executor = _build_executor(real, config, siem)
        return EmulationLoop(
            scope=scope, signing_key=config.scope_signing_key, catalog=catalog,
            executor=executor, siem=siem, store=Store(config.db_path),
            trace=AuditTrace(config.trace_path), kill_switch=kill,
            default_host=host, default_user=user,
            wait_min_seconds=(0.0 if not real else 5.0),
            campaign=args.campaign_id,
        )

    cstore = CampaignStore(config.db_path)
    sched = ContinuousScheduler(
        store=cstore, loop_factory=loop_factory, kill_switch=kill,
        on_cycle=lambda c: print(f"  cycle {c.cycle}: {c.runs} runs"
                                 f"{' [KILL]' if c.stopped_by_kill_switch else ''}"),
    )
    sched.create_campaign(
        campaign_id=args.campaign_id, exercise=scope.exercise,
        scope_hash=scope.hash, interval_seconds=args.interval,
        max_cycles=args.cycles,
    )
    mode = "REAL" if real else "SIMULATED"
    print(f"Campaign {args.campaign_id} [{mode}]: {args.cycles} cycles, "
          f"interval {args.interval}s")
    st = sched.run_campaign(args.campaign_id)
    print(f"\nCampaign {st.status}: {st.cycles_done} cycles executed.")
    cstore.close()
    return 0


def _exercise_report(args):
    config = load_config(args.env)
    exercise = args.exercise
    if not exercise and args.scope:
        exercise = Scope.load_yaml(args.scope).exercise
    if not exercise:
        print("ERROR: provide --exercise or --scope.", file=sys.stderr)
        return None, None, None
    store, report = _coverage_report(config, exercise, args.ttl)
    return config, store, report


def cmd_agent_detect(args) -> int:
    from .agents import DeterministicDetectionAgent
    config, store, report = _exercise_report(args)
    if report is None:
        return 2
    procs = [p for (p, _h) in load_catalog(args.catalog).values()]
    library = None
    if args.detections:
        from .detections import DetectionLibrary
        from .detections.fieldmap import get_profile
        library = DetectionLibrary.from_dir(args.detections, get_profile(args.profile))
    proposals = DeterministicDetectionAgent().propose(report, procs, library=library)
    if not proposals:
        print("No gaps to cover: no rules to propose.")
    for pr in proposals:
        origen = "imported public rule" if pr.kind == "imported_rule" else "derived from telemetry"
        print(f"\n### {pr.title}  [{pr.technique_id}]  ({origen}; requires approval)")
        print(f"because: {pr.rationale}")
        print(f"Proposed SPL:\n  {pr.body}")
    store.close()
    return 0


def cmd_agent_narrative(args) -> int:
    from .agents import DeterministicAnalystAgent
    config, store, report = _exercise_report(args)
    if report is None:
        return 2
    text = DeterministicAnalystAgent().narrative(report)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"Report written to {args.output}")
    else:
        print(text)
    store.close()
    return 0


def cmd_agent_soc(args) -> int:
    from .agents import DeterministicSOCAgent
    from .correlate import CorrelationEvent, correlate
    from datetime import datetime
    config, store, report = _exercise_report(args)
    if report is None:
        return 2
    rows = store.correlation_events(report.exercise)
    events = []
    for r in rows:
        t = r.get("started_at")
        if isinstance(t, str) and t:
            events.append(CorrelationEvent(
                host=r["host"], technique_id=r["technique_id"],
                time=datetime.fromisoformat(t), result=r["result"],
                alerted=bool(r["alerted"]), rule=r["rule"], severity=r["severity"],
                time_to_detection_seconds=r["ttd"]))
    incidents = correlate(events, gap_seconds=args.gap)
    print(DeterministicSOCAgent().triage(incidents))
    store.close()
    return 0


def cmd_report_campaign(args) -> int:
    from .report import build_campaign_report
    config, store, report = _exercise_report(args)
    if report is None:
        return 2
    procs = [p for (p, _h) in load_catalog(args.catalog).values()]
    rows = store.correlation_events(report.exercise)
    md = build_campaign_report(report=report, correlation_rows=rows,
                               procedures=procs, gap_seconds=args.gap)
    if args.output:
        Path(args.output).write_text(md, encoding="utf-8")
        print(f"Campaign report written to {args.output} ({len(md)} bytes)")
    else:
        print(md)
    store.close()
    return 0


def cmd_console_serve(args) -> int:
    from .console import serve
    config = load_config(args.env)
    serve(config, host=args.host, port=args.port)
    return 0


def cmd_console_hash(args) -> int:
    """Print the sha256 of a password, for AIDVERSARY_CONSOLE_USERS / _PASSWORD_SHA256."""
    import getpass
    import hashlib
    pw = args.password or getpass.getpass("password: ")
    print(hashlib.sha256(pw.encode("utf-8")).hexdigest())
    return 0


def cmd_sync_export(args) -> int:
    """Runner side: export an exercise's measurements as a signed bundle (SaaS Model B)."""
    import json
    from . import sync
    config = load_config(args.env)
    bundle = sync.export_bundle(config.db_path, args.exercise,
                                runner_id=args.runner_id or "",
                                key=config.scope_signing_key)
    data = json.dumps(bundle, indent=2)
    if args.out:
        Path(args.out).write_text(data, encoding="utf-8")
        print(f"exported {bundle['counts']} for {args.exercise!r} -> {args.out}"
              f"{' (signed)' if 'signature' in bundle else ' (UNSIGNED: no signing key set)'}")
    else:
        print(data)
    return 0


def cmd_sync_import(args) -> int:
    """Cloud side: import a runner's signed bundle into the central store (SaaS Model B)."""
    import json
    from . import sync
    config = load_config(args.env)
    bundle = json.loads(Path(args.file).read_text(encoding="utf-8"))
    try:
        res = sync.import_bundle(config.db_path, bundle,
                                 key=config.scope_signing_key,
                                 require_signature=not args.insecure)
    except sync.SyncError as exc:
        print(f"import refused: {exc}")
        return 1
    print(f"imported {res['imported']} for {res['exercise']!r}"
          f"{(' from runner ' + res['runner_id']) if res.get('runner_id') else ''}")
    return 0


def cmd_sync_push(args) -> int:
    """Runner side (network): export an exercise and POST it to the cloud ingest API."""
    import requests
    from . import sync
    config = load_config(args.env)
    bundle = sync.export_bundle(config.db_path, args.exercise,
                                runner_id=args.runner_id or "", key=config.scope_signing_key)
    url = args.url.rstrip("/") + "/api/runner/ingest"
    try:
        r = requests.post(url, json=bundle,
                          headers={"Authorization": f"Bearer {args.token}"},
                          timeout=args.timeout, verify=not args.insecure_tls)
    except requests.RequestException as exc:
        print(f"push failed: {exc}")
        return 1
    if r.status_code != 200:
        print(f"push rejected (HTTP {r.status_code}): {r.text[:300]}")
        return 1
    print(f"pushed {args.exercise!r}: {r.json().get('imported')} (tenant {r.json().get('tenant')})")
    return 0


def cmd_sync_pull(args) -> int:
    """Runner side (network): fetch an assigned signed scope from the cloud."""
    import requests
    config = load_config(args.env)
    url = args.url.rstrip("/") + "/api/runner/scope"
    try:
        r = requests.get(url, params={"name": args.name},
                         headers={"Authorization": f"Bearer {args.token}"},
                         timeout=args.timeout, verify=not args.insecure_tls)
    except requests.RequestException as exc:
        print(f"pull failed: {exc}")
        return 1
    if r.status_code != 200:
        print(f"pull rejected (HTTP {r.status_code}): {r.text[:300]}")
        return 1
    out = args.out or args.name
    Path(out).write_text(r.text, encoding="utf-8")
    print(f"pulled scope {args.name!r} -> {out}")
    return 0


def cmd_profile_list(args) -> int:
    from .profiles import load_profiles
    profiles = load_profiles(args.dir)
    if not profiles:
        print(f"No profiles in {args.dir}.")
        return 0
    print(f"{len(profiles)} adversary profiles in {args.dir}:\n")
    for prof in profiles.values():
        print(f"  {prof.group_id:<8} {prof.name}")
        print(f"      tactics: {' -> '.join(prof.tactic_order) or '(global order)'}")
        print(f"      procedures: {len(prof.procedure_ids) or 'all'}")
    return 0


def cmd_detections_import(args) -> int:
    """Import Sigma rules from a directory and convert them to lab SPL."""
    from .detections import DetectionLibrary
    from .detections.fieldmap import get_profile
    try:
        profile = get_profile(args.profile)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    lib = DetectionLibrary.from_dir(args.dir, profile)
    rules = lib.rules
    if not rules:
        print(f"No convertible rules in {args.dir} "
              f"(profile {profile.name}).")
    for imp in rules:
        techs = ", ".join(imp.techniques) or "(no technique)"
        print(f"\n### {imp.rule.title or imp.rule.id}  [{techs}]  "
              f"level={imp.rule.level or '?'}  source={imp.rule.source}")
        print(f"SPL ({profile.name}):\n  {imp.spl}")
    if lib.errors:
        print(f"\n{len(lib.errors)} rule(s) not converted (honest, not silently):")
        for src, why in lib.errors:
            print(f"  - {src}: {why}")
    return 0


def cmd_detections_coverage(args) -> int:
    """Cross-reference the catalog techniques with the imported public rules."""
    from .detections import DetectionLibrary
    from .detections.fieldmap import get_profile
    try:
        profile = get_profile(args.profile)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    try:
        procs = [p for (p, _h) in load_catalog(args.catalog).values()]
    except CatalogError as exc:
        print(f"catalog ERROR: {exc}", file=sys.stderr)
        return 2
    lib = DetectionLibrary.from_dir(args.dir, profile)
    cov = lib.coverage(procs)
    print(f"Public detection coverage ({args.dir}, profile {profile.name})")
    print(f"  catalog techniques with a public rule: {len(cov.covered)}")
    print(f"  catalog techniques WITHOUT a public rule: {len(cov.uncovered)}")
    print(f"  ratio: {cov.ratio:.0%}\n")
    if cov.covered:
        print("  covered:")
        for t in cov.covered:
            names = ", ".join(r.rule.title or r.rule.id for r in lib.for_technique(t))
            print(f"    {t:<12} {names}")
    if cov.uncovered:
        print("\n  gaps (no public rule, candidates to derive or import):")
        for t in cov.uncovered:
            print(f"    {t}")
    if cov.unused:
        print(f"\n  public rules for techniques outside the catalog: {len(cov.unused)}")
    return 0


def cmd_detections_deploy(args) -> int:
    """Deploy a technique's public rule as a Splunk saved search."""
    from .detections import DetectionLibrary
    from .detections.fieldmap import get_profile
    from .detections.deploy import saved_search_from_rule
    from .siem.base import DetectionRule
    config = load_config(args.env)
    try:
        profile = get_profile(args.profile)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    lib = DetectionLibrary.from_dir(args.dir, profile)
    rules = lib.for_technique(args.technique)
    if not rules:
        print(f"No public rule for {args.technique} in {args.dir}.", file=sys.stderr)
        return 2
    imported = rules[0]
    params = saved_search_from_rule(imported, technique=args.technique,
                                    severity=args.severity)
    print(f"Rule for {args.technique}: {params['name']}")
    print(f"SPL ({profile.name}):\n  {params['search']}\n")
    if args.dry_run:
        print("[dry-run] saved search that would be deployed:")
        for k in ("cron_schedule", "dispatch.earliest_time", "dispatch.latest_time",
                  "action.summary_index._name"):
            print(f"  {k} = {params[k]}")
        print("\nTo deploy for real: drop --dry-run (requires Splunk admin).")
        return 0
    from .siem.splunk import SplunkConnector
    if not config.splunk.can_deploy:
        print("ERROR: missing Splunk admin credentials "
              "(AIDVERSARY_SPLUNK_ADMIN_TOKEN or _ADMIN_USER/_ADMIN_PASSWORD).",
              file=sys.stderr)
        return 2
    conn = SplunkConnector(config.splunk)
    rule = DetectionRule(name=params["name"], techniques=(args.technique,),
                         query=imported.spl)
    try:
        name = conn.deploy_rule(rule)
    except Exception as exc:
        print(f"ERROR while deploying: {exc}", file=sys.stderr)
        return 2
    print(f"Deployed and scheduled: {name!r} -> aidversary_alerts index.")
    return 0


def cmd_run(args) -> int:
    config = load_config(args.env)
    real = args.real

    # 1. Load and verify the signed scope.
    try:
        scope = Scope.load_yaml(args.scope)
        scope.require_valid(config.scope_signing_key)
    except (ScopeError, FileNotFoundError) as exc:
        print(f"scope ERROR: {exc}", file=sys.stderr)
        if not config.scope_signing_key:
            print("Hint: AIDVERSARY_SCOPE_SIGNING_KEY is missing to verify the signature.",
                  file=sys.stderr)
        return 2

    # 2. Load the exercise catalog.
    try:
        catalog = load_catalog(args.catalog)
    except CatalogError as exc:
        print(f"catalog ERROR: {exc}", file=sys.stderr)
        return 2

    # 3. Backends (simulated by default).
    if real and not config.splunk.configured:
        print("ERROR: --real requires Splunk configured in .env.", file=sys.stderr)
        return 2
    siem = _build_siem(real, config)
    executor = _build_executor(real, config, siem)

    store = Store(config.db_path)
    trace = AuditTrace(config.trace_path)
    kill = KillSwitch()

    host = args.host or (scope.allowed_hosts[0] if scope.allowed_hosts else "evildev")
    user = args.user or config.winrm.user or "jdoe"

    default_wait = 0.0 if not real else 5.0
    wait_min = args.wait_min if args.wait_min is not None else default_wait
    from .method_rules import load_method_rules
    loop = EmulationLoop(
        scope=scope, signing_key=config.scope_signing_key, catalog=catalog,
        executor=executor, siem=siem, store=store, trace=trace, kill_switch=kill,
        default_host=host, default_user=user,
        wait_min_seconds=wait_min,
        method_rule_names=load_method_rules(args.method_rules),
    )

    mode = "REAL (WinRM + Splunk)" if real else "SIMULATED (no lab)"
    print(f"AIDversary Engineer {__version__} - emulation loop [{mode}]")
    print(f"Exercise: {scope.exercise}  host: {host}  catalog: {len(catalog)} procs\n")

    # Kill switch demo: stop after N steps (from outside the loop).
    if args.kill_after is not None:
        _schedule_kill(kill, after_runs=args.kill_after, loop=loop)

    result = loop.run(max_steps=args.max_steps)
    _print_result(result, store)
    store.close()
    return 0


# --------------------------------------------------------------------------

def _schedule_kill(kill: KillSwitch, after_runs: int, loop: EmulationLoop) -> None:
    """Hook the kill switch to fire after 'after_runs' executions.

    Simulates the out-of-band press of the stop button. Implemented by
    wrapping the loop's execution method.
    """
    original = loop._run_one
    counter = {"n": 0}

    def wrapped(*a, **kw):
        if counter["n"] >= after_runs:
            kill.engage(reason="demo: stop after N steps", who="demo-operator")
        counter["n"] += 1
        return original(*a, **kw)

    loop._run_one = wrapped  # type: ignore[assignment]


def _print_result(result, store: Store) -> None:
    print("Results by technique:")
    print(f"  {'Technique':<12} {'Result':<14} {'TTD(s)':<8} Explanation")
    for r in result.reports:
        ttd = f"{r.time_to_detection_seconds:.0f}" if r.time_to_detection_seconds else "-"
        print(f"  {r.technique_id:<12} {r.result:<14} {ttd:<8} {r.explanation}")
    print()
    cov = store.coverage(result.exercise)
    covered = sum(1 for c in cov if c["result"] in ("alerted", "blocked"))
    print(f"Coverage (last result by technique x host x SIEM): "
          f"{covered}/{len(cov)} alerted or blocked")
    if result.stopped_by_kill_switch:
        print("\n*** KILL SWITCH ENGAGED: the loop stopped. "
              "Resuming requires an explicit action. ***")
    if result.dirty_hosts:
        print(f"\nDirty hosts (cleanup failed): {', '.join(result.dirty_hosts)}")


# --------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="aidversary", description=__doc__)
    p.add_argument("--version", action="version", version=f"AIDversary Engineer {__version__}")
    p.add_argument("--env", default=".env", help="path to the .env file (default .env)")
    sub = p.add_subparsers(dest="command", required=True)

    sc = sub.add_parser("scope", help="manage the signed scope")
    scsub = sc.add_subparsers(dest="scope_command", required=True)
    s_sign = scsub.add_parser("sign", help="sign a scope")
    s_sign.add_argument("file")
    s_sign.add_argument("-o", "--output", help="output file (by default, overwrites)")
    s_sign.set_defaults(func=cmd_scope_sign)
    s_show = scsub.add_parser("show", help="show and verify a scope")
    s_show.add_argument("file")
    s_show.set_defaults(func=cmd_scope_show)

    cat = sub.add_parser("catalog", help="procedure catalog")
    catsub = cat.add_subparsers(dest="catalog_command", required=True)
    c_list = catsub.add_parser("list", help="list procedures")
    c_list.add_argument("--catalog", default=_DEFAULT_CATALOG)
    c_list.set_defaults(func=cmd_catalog_list)

    tr = sub.add_parser("trace", help="audit trace")
    trsub = tr.add_subparsers(dest="trace_command", required=True)
    t_ver = trsub.add_parser("verify", help="verify the integrity of the chain")
    t_ver.add_argument("file")
    t_ver.set_defaults(func=cmd_trace_verify)

    rn = sub.add_parser("run", help="run one pass of the loop")
    rn.add_argument("--scope", required=True, help="YAML file of the signed scope")
    rn.add_argument("--catalog", default=_DEFAULT_CATALOG)
    rn.add_argument("--real", action="store_true",
                    help="use real WinRM + Splunk (default, simulated)")
    rn.add_argument("--host", help="target host (by default, the first in the scope)")
    rn.add_argument("--user", help="user for the execution")
    rn.add_argument("--max-steps", type=int, default=100)
    rn.add_argument("--wait-min", type=float, default=None,
                    help="minimum seconds to wait before querying the SIEM "
                         "(raises the floor of the adaptive wait; useful to give "
                         "scheduled alerts time to fire)")
    rn.add_argument("--kill-after", type=int, default=None,
                    help="demo: engage the kill switch after N executions")
    rn.add_argument("--method-rules", default="catalog/method_rules.yaml",
                    help="YAML with 'method' rules that do not count as coverage")
    rn.set_defaults(func=cmd_run)

    # -- phase 2 -----------------------------------------------------------
    gr = sub.add_parser("graph", help="design graph of the catalog")
    grsub = gr.add_subparsers(dest="graph_command", required=True)
    g_exp = grsub.add_parser("export", help="export the graph (DOT or Mermaid)")
    g_exp.add_argument("--catalog", default=_DEFAULT_CATALOG)
    g_exp.add_argument("--format", choices=["dot", "mermaid"], default="dot")
    g_exp.add_argument("--scope", help="color what is reachable from its seeded facts")
    g_exp.add_argument("-o", "--output", help="output file (by default, stdout)")
    g_exp.set_defaults(func=cmd_graph_export)

    cv = sub.add_parser("coverage", help="coverage with expiry")
    cvsub = cv.add_subparsers(dest="coverage_command", required=True)
    c_show = cvsub.add_parser("show", help="show coverage of an exercise")
    c_show.add_argument("--exercise", help="exercise name")
    c_show.add_argument("--scope", help="alternative: take the exercise from a scope")
    c_show.add_argument("--ttl", type=int, default=DEFAULT_TTL_DAYS,
                        help=f"days a measurement stays valid (default {DEFAULT_TTL_DAYS})")
    c_show.set_defaults(func=cmd_coverage_show)

    rp = sub.add_parser("report", help="reports")
    rpsub = rp.add_subparsers(dest="report_command", required=True)
    r_html = rpsub.add_parser("html", help="static HTML dashboard (dashboard v1)")
    r_html.add_argument("--exercise")
    r_html.add_argument("--scope")
    r_html.add_argument("--ttl", type=int, default=DEFAULT_TTL_DAYS)
    r_html.add_argument("-o", "--output", default="dashboard.html")
    r_html.set_defaults(func=cmd_report_html)

    r_dash = rpsub.add_parser(
        "dashboard", help="continuous dashboard v2 (evolution, all exercises)")
    r_dash.add_argument("--exercise", action="append",
                        help="limit to these exercises (repeatable); by default, all")
    r_dash.add_argument("-o", "--output", default="dashboard-v2.html")
    r_dash.set_defaults(func=cmd_report_dashboard)

    cp = sub.add_parser("campaign", help="continuous orchestration")
    cpsub = cp.add_subparsers(dest="campaign_command", required=True)
    cp_run = cpsub.add_parser("run", help="run a campaign (N cycles)")
    cp_run.add_argument("--scope", required=True)
    cp_run.add_argument("--catalog", default=_DEFAULT_CATALOG)
    cp_run.add_argument("--campaign-id", required=True)
    cp_run.add_argument("--cycles", type=int, default=1, help="number of cycles (None=infinite not supported in the console)")
    cp_run.add_argument("--interval", type=float, default=0.0, help="seconds between cycles")
    cp_run.add_argument("--real", action="store_true")
    cp_run.add_argument("--host")
    cp_run.add_argument("--user")
    cp_run.set_defaults(func=cmd_campaign_run)

    # -- phase 3: agents (deterministic, no LLM) ---------------------------
    ag = sub.add_parser("agent", help="deterministic agents (propose, do not apply)")
    agsub = ag.add_subparsers(dest="agent_command", required=True)
    a_det = agsub.add_parser("detect", help="propose rules for the coverage gaps")
    a_det.add_argument("--exercise")
    a_det.add_argument("--scope")
    a_det.add_argument("--catalog", default=_DEFAULT_CATALOG)
    a_det.add_argument("--ttl", type=int, default=DEFAULT_TTL_DAYS)
    a_det.add_argument("--detections", default=None,
                       help="directory of public rules (Sigma) to prefer for the gaps")
    a_det.add_argument("--profile", default="rawtext",
                       help="field profile to convert the public rules")
    a_det.set_defaults(func=cmd_agent_detect)
    a_nar = agsub.add_parser("narrative", help="coverage report (analyst)")
    a_nar.add_argument("--exercise")
    a_nar.add_argument("--scope")
    a_nar.add_argument("--ttl", type=int, default=DEFAULT_TTL_DAYS)
    a_nar.add_argument("-o", "--output")
    a_nar.set_defaults(func=cmd_agent_narrative)
    a_soc = agsub.add_parser("soc", help="SOC triage of correlated incidents")
    a_soc.add_argument("--exercise")
    a_soc.add_argument("--scope")
    a_soc.add_argument("--ttl", type=int, default=DEFAULT_TTL_DAYS)
    a_soc.add_argument("--gap", type=float, default=900.0,
                       help="window seconds to group into one incident")
    a_soc.set_defaults(func=cmd_agent_soc)

    # -- phase 4: profiles and campaign report -----------------------------
    r_camp = rpsub.add_parser("campaign", help="campaign report in Markdown")
    r_camp.add_argument("--exercise")
    r_camp.add_argument("--scope")
    r_camp.add_argument("--catalog", default=_DEFAULT_CATALOG)
    r_camp.add_argument("--ttl", type=int, default=DEFAULT_TTL_DAYS)
    r_camp.add_argument("--gap", type=float, default=900.0)
    r_camp.add_argument("-o", "--output")
    r_camp.set_defaults(func=cmd_report_campaign)

    pf = sub.add_parser("profile", help="adversary profiles")
    pfsub = pf.add_subparsers(dest="profile_command", required=True)
    pf_list = pfsub.add_parser("list", help="list profiles")
    pf_list.add_argument("--dir", default="catalog/profiles")

    # Reuse of public detection (Sigma/ESCU) -> lab SPL.
    dt = sub.add_parser("detections",
                        help="import/convert public rules (Sigma) and measure coverage")
    dtsub = dt.add_subparsers(dest="detections_command", required=True)
    d_imp = dtsub.add_parser("import", help="convert Sigma rules from a directory to SPL")
    d_imp.add_argument("--dir", default=_DEFAULT_DETECTIONS)
    d_imp.add_argument("--profile", default="rawtext",
                       help="field profile: rawtext (lab, default) or cim")
    d_imp.set_defaults(func=cmd_detections_import)
    d_cov = dtsub.add_parser("coverage",
                            help="which catalog techniques already have a public rule")
    d_cov.add_argument("--dir", default=_DEFAULT_DETECTIONS)
    d_cov.add_argument("--catalog", default=_DEFAULT_CATALOG)
    d_cov.add_argument("--profile", default="rawtext")
    d_cov.set_defaults(func=cmd_detections_coverage)
    d_dep = dtsub.add_parser("deploy",
                            help="deploy a technique's public rule (requires admin)")
    d_dep.add_argument("--technique", required=True, help="ATT&CK id, e.g. T1016")
    d_dep.add_argument("--dir", default=_DEFAULT_DETECTIONS)
    d_dep.add_argument("--profile", default="rawtext")
    d_dep.add_argument("--severity", default="low")
    d_dep.add_argument("--dry-run", action="store_true",
                       help="show the saved search without deploying it")
    d_dep.set_defaults(func=cmd_detections_deploy)
    pf_list.set_defaults(func=cmd_profile_list)

    # Operator console: a thin web layer over the deterministic core.
    con = sub.add_parser("console", help="operator web console")
    consub = con.add_subparsers(dest="console_command", required=True)
    c_serve = consub.add_parser("serve", help="serve the operator console over HTTP")
    c_serve.add_argument("--host", default="0.0.0.0",
                         help="bind address (0.0.0.0 = reachable on the LAN)")
    c_serve.add_argument("--port", type=int, default=8008)
    c_serve.set_defaults(func=cmd_console_serve)
    c_hash = consub.add_parser("hash-password", help="print sha256 of a password for console auth")
    c_hash.add_argument("--password", help="password (omit to be prompted)")
    c_hash.set_defaults(func=cmd_console_hash)

    # Runner<->cloud sync (SaaS Model B): runner exports a signed results bundle,
    # cloud imports it into the central store. See docs/saas-architecture.md.
    sy = sub.add_parser("sync", help="runner<->cloud result sync (SaaS)")
    sysub = sy.add_subparsers(dest="sync_command", required=True)
    sy_exp = sysub.add_parser("export", help="runner: export an exercise as a signed bundle")
    sy_exp.add_argument("--exercise", required=True, help="exercise to export")
    sy_exp.add_argument("--out", help="output JSON file (default: stdout)")
    sy_exp.add_argument("--runner-id", help="identity of this runner/client")
    sy_exp.set_defaults(func=cmd_sync_export)
    sy_imp = sysub.add_parser("import", help="cloud: import a runner's signed bundle (offline file)")
    sy_imp.add_argument("file", help="bundle JSON file to import")
    sy_imp.add_argument("--insecure", action="store_true",
                        help="allow importing an unsigned bundle (NOT for production)")
    sy_imp.set_defaults(func=cmd_sync_import)
    sy_push = sysub.add_parser("push", help="runner: export + POST an exercise to the cloud")
    sy_push.add_argument("--exercise", required=True)
    sy_push.add_argument("--url", required=True, help="cloud base URL, e.g. https://cloud.example")
    sy_push.add_argument("--token", required=True, help="per-runner bearer token")
    sy_push.add_argument("--runner-id", help="identity of this runner/client")
    sy_push.add_argument("--timeout", type=float, default=30.0)
    sy_push.add_argument("--insecure-tls", action="store_true", help="skip TLS verification (NOT for production)")
    sy_push.set_defaults(func=cmd_sync_push)
    sy_pull = sysub.add_parser("pull", help="runner: fetch an assigned signed scope from the cloud")
    sy_pull.add_argument("--name", required=True, help="scope file name (e.g. phase1_full.signed.yaml)")
    sy_pull.add_argument("--url", required=True)
    sy_pull.add_argument("--token", required=True)
    sy_pull.add_argument("--out", help="output file (default: the scope name)")
    sy_pull.add_argument("--timeout", type=float, default=30.0)
    sy_pull.add_argument("--insecure-tls", action="store_true")
    sy_pull.set_defaults(func=cmd_sync_pull)
    return p


def main(argv: list[str] | None = None) -> int:
    # Robust console: avoid cp1252 failures when printing accents/em dashes.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
