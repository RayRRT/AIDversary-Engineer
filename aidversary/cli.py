"""Consola de AIDversary Engineer (fase 1).

Subcomandos:
  scope sign    Firma un alcance (HMAC con la clave de entorno).
  scope show    Muestra un alcance y verifica su firma.
  catalog list  Lista el catalogo de procedimientos y su validacion.
  run           Ejecuta una vuelta del bucle sobre el catalogo del ejercicio.
                Por defecto usa backends simulados (sin laboratorio); con
                --real usa WinRM y Splunk de la configuracion.
  trace verify  Verifica la integridad de la traza encadenada por hash.

En fase 1 no hay dashboard ni IA: todo el recorrido es por consola.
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
# Construccion de backends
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
    # El ejecutor simulado emite eventos al SIEM simulado.
    return SimulatedExecutor(siem)


# --------------------------------------------------------------------------
# Subcomandos
# --------------------------------------------------------------------------

def cmd_scope_sign(args) -> int:
    config = load_config(args.env)
    key = config.scope_signing_key
    if not key:
        print("ERROR: define AIDVERSARY_SCOPE_SIGNING_KEY (en el entorno o .env).",
              file=sys.stderr)
        return 2
    scope = Scope.load_yaml(args.file)
    signed = scope.sign(key)
    out = args.output or args.file
    signed.dump_yaml(out)
    print(f"Alcance firmado: {out}")
    print(f"  ejercicio : {signed.exercise}")
    print(f"  hash      : {signed.hash}")
    print(f"  firma     : {signed.signature[:16]}...")
    return 0


def cmd_scope_show(args) -> int:
    config = load_config(args.env)
    scope = Scope.load_yaml(args.file)
    ok = scope.verify(config.scope_signing_key) if config.scope_signing_key else False
    print(f"Ejercicio      : {scope.exercise}  (cliente: {scope.client})")
    print(f"Hash del alcance: {scope.hash}")
    print(f"Firma valida   : {'si' if ok else 'NO (clave ausente o firma incorrecta)'}")
    print(f"Ventana        : {scope.window_start.isoformat()} -> {scope.window_end.isoformat()}")
    print(f"Riesgo maximo  : R{int(scope.max_risk)}")
    print(f"Hosts          : {', '.join(scope.allowed_hosts) or '-'}")
    print(f"Rangos         : {', '.join(scope.allowed_cidrs) or '-'}")
    print(f"Exclusiones    : {', '.join(scope.excluded_hosts) or '-'}")
    print(f"Puertos        : {', '.join(map(str, scope.allowed_ports)) or '-'}")
    print(f"Tecnicas       : {', '.join(scope.allowed_techniques) or '(cualquiera del catalogo)'}")
    print(f"SIEM           : {', '.join(scope.siem_sources) or '-'}")
    print(f"Hechos sembrados: {', '.join(str(f) for f in scope.seeded_facts) or '-'}")
    return 0


def cmd_catalog_list(args) -> int:
    try:
        catalog = load_catalog(args.catalog)
    except CatalogError as exc:
        print(f"ERROR de catalogo: {exc}", file=sys.stderr)
        return 2
    print(f"{len(catalog)} procedimientos en {args.catalog}:\n")
    for ref, (proc, phash) in catalog.items():
        print(f"  {proc.technique_id:<12} R{int(proc.risk)}  {proc.name}")
        print(f"      ref={ref}  hash={phash[:12]}")
        if proc.requires:
            print(f"      requiere: {', '.join(str(f) for f in proc.requires)}")
        if proc.provides:
            print(f"      produce : {', '.join(str(f) for f in proc.provides)}")
    return 0


def cmd_trace_verify(args) -> int:
    trace = AuditTrace(args.file)
    ok, detail = trace.verify_chain()
    print(("OK  " if ok else "ROTA ") + detail)
    return 0 if ok else 1


# --------------------------------------------------------------------------
# Fase 2: grafo de diseno, cobertura con caducidad, dashboard, campanas.
# --------------------------------------------------------------------------

def cmd_graph_export(args) -> int:
    try:
        catalog = load_catalog(args.catalog)
    except CatalogError as exc:
        print(f"ERROR de catalogo: {exc}", file=sys.stderr)
        return 2
    procs = [p for (p, _h) in catalog.values()]
    graph = DesignGraph(tuple(procs))
    seeded = None
    if args.scope:
        seeded = Scope.load_yaml(args.scope).seeded_facts
    text = graph.to_mermaid(seeded) if args.format == "mermaid" else graph.to_dot(seeded)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"Grafo ({args.format}) escrito en {args.output}")
        if seeded is not None:
            unreachable = graph.unreachable(seeded)
            if unreachable:
                print(f"  AVISO: {len(unreachable)} procedimientos inalcanzables: "
                      + ", ".join(p.id for p in unreachable))
            else:
                print(f"  todos los procedimientos ({len(procs)}) son alcanzables "
                      "desde los hechos sembrados")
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
        print("ERROR: indica --exercise o --scope.", file=sys.stderr)
        return 2
    store, report = _coverage_report(config, exercise, args.ttl)
    print(f"Cobertura de {exercise} (TTL {report.ttl_days} d):")
    print(f"  cubiertas: {report.covered}/{report.total}   "
          f"expiradas: {report.expired}   gaps: {report.gaps}   "
          f"vigente: {report.coverage_ratio*100:.0f}%\n")
    print(f"  {'Tecnica':<12} {'Host':<10} {'Estado':<12} {'Resultado':<13} Edad")
    for c in report.cells:
        age = f"{c.age_days:.1f}d" if c.age_days is not None else "-"
        print(f"  {c.technique_id:<12} {c.host:<10} {c.status:<12} "
              f"{c.result.value:<13} {age}")
    stale = report.stale_cells()
    if stale:
        print(f"\nPendiente de re-probar ({len(stale)}):")
        for c in stale:
            print(f"  - {c.technique_id} en {c.host} ({c.status})")
    store.close()
    return 0


def cmd_report_html(args) -> int:
    from .dashboard import render_dashboard
    config = load_config(args.env)
    exercise = args.exercise
    if not exercise and args.scope:
        exercise = Scope.load_yaml(args.scope).exercise
    if not exercise:
        print("ERROR: indica --exercise o --scope.", file=sys.stderr)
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
    print(f"Dashboard escrito en {args.output} ({len(html)} bytes)")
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
        print("ERROR: no hay ejercicios con mediciones en el almacen.",
              file=sys.stderr)
        store.close()
        return 2
    trace = AuditTrace(config.trace_path)
    trace_ok, trace_detail = trace.verify_chain()
    html = render_dashboard_v2(histories, trace_ok=trace_ok,
                               trace_detail=trace_detail)
    Path(args.output).write_text(html, encoding="utf-8")
    n = sum(len(h.events) for h in histories)
    print(f"Dashboard v2 escrito en {args.output} ({len(html)} bytes) — "
          f"{len(histories)} ejercicios, {n} mediciones")
    store.close()
    return 0


def cmd_campaign_run(args) -> int:
    from .orchestrator import CampaignStore, ContinuousScheduler
    config = load_config(args.env)
    try:
        scope = Scope.load_yaml(args.scope)
        scope.require_valid(config.scope_signing_key)
    except (ScopeError, FileNotFoundError) as exc:
        print(f"ERROR de alcance: {exc}", file=sys.stderr)
        return 2
    try:
        catalog = load_catalog(args.catalog)
    except CatalogError as exc:
        print(f"ERROR de catalogo: {exc}", file=sys.stderr)
        return 2

    real = args.real
    if real and not config.splunk.configured:
        print("ERROR: --real requiere Splunk configurado en .env.", file=sys.stderr)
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
        on_cycle=lambda c: print(f"  ciclo {c.cycle}: {c.runs} runs"
                                 f"{' [KILL]' if c.stopped_by_kill_switch else ''}"),
    )
    sched.create_campaign(
        campaign_id=args.campaign_id, exercise=scope.exercise,
        scope_hash=scope.hash, interval_seconds=args.interval,
        max_cycles=args.cycles,
    )
    mode = "REAL" if real else "SIMULADO"
    print(f"Campana {args.campaign_id} [{mode}]: {args.cycles} ciclos, "
          f"intervalo {args.interval}s")
    st = sched.run_campaign(args.campaign_id)
    print(f"\nCampana {st.status}: {st.cycles_done} ciclos ejecutados.")
    cstore.close()
    return 0


def _exercise_report(args):
    config = load_config(args.env)
    exercise = args.exercise
    if not exercise and args.scope:
        exercise = Scope.load_yaml(args.scope).exercise
    if not exercise:
        print("ERROR: indica --exercise o --scope.", file=sys.stderr)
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
        print("Sin gaps que cubrir: no hay reglas que proponer.")
    for pr in proposals:
        origen = "regla publica importada" if pr.kind == "imported_rule" else "derivada de telemetria"
        print(f"\n### {pr.title}  [{pr.technique_id}]  ({origen}; requiere aprobacion)")
        print(f"porque: {pr.rationale}")
        print(f"SPL propuesto:\n  {pr.body}")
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
        print(f"Informe escrito en {args.output}")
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
        print(f"Informe de campana escrito en {args.output} ({len(md)} bytes)")
    else:
        print(md)
    store.close()
    return 0


def cmd_profile_list(args) -> int:
    from .profiles import load_profiles
    profiles = load_profiles(args.dir)
    if not profiles:
        print(f"Sin perfiles en {args.dir}.")
        return 0
    print(f"{len(profiles)} perfiles de adversario en {args.dir}:\n")
    for prof in profiles.values():
        print(f"  {prof.group_id:<8} {prof.name}")
        print(f"      tacticas: {' -> '.join(prof.tactic_order) or '(orden global)'}")
        print(f"      procedimientos: {len(prof.procedure_ids) or 'todos'}")
    return 0


def cmd_detections_import(args) -> int:
    """Importa reglas Sigma de un directorio y las convierte a SPL del lab."""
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
        print(f"Sin reglas convertibles en {args.dir} "
              f"(perfil {profile.name}).")
    for imp in rules:
        techs = ", ".join(imp.techniques) or "(sin tecnica)"
        print(f"\n### {imp.rule.title or imp.rule.id}  [{techs}]  "
              f"nivel={imp.rule.level or '?'}  fuente={imp.rule.source}")
        print(f"SPL ({profile.name}):\n  {imp.spl}")
    if lib.errors:
        print(f"\n{len(lib.errors)} regla(s) no convertidas (honesto, no en silencio):")
        for src, why in lib.errors:
            print(f"  - {src}: {why}")
    return 0


def cmd_detections_coverage(args) -> int:
    """Cruza las tecnicas del catalogo con las reglas publicas importadas."""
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
        print(f"ERROR de catalogo: {exc}", file=sys.stderr)
        return 2
    lib = DetectionLibrary.from_dir(args.dir, profile)
    cov = lib.coverage(procs)
    print(f"Cobertura de deteccion publica ({args.dir}, perfil {profile.name})")
    print(f"  tecnicas del catalogo con regla publica: {len(cov.covered)}")
    print(f"  tecnicas del catalogo SIN regla publica : {len(cov.uncovered)}")
    print(f"  ratio: {cov.ratio:.0%}\n")
    if cov.covered:
        print("  cubiertas:")
        for t in cov.covered:
            names = ", ".join(r.rule.title or r.rule.id for r in lib.for_technique(t))
            print(f"    {t:<12} {names}")
    if cov.uncovered:
        print("\n  gaps (sin regla publica, candidatas a derivar o importar):")
        for t in cov.uncovered:
            print(f"    {t}")
    if cov.unused:
        print(f"\n  reglas publicas de tecnicas fuera del catalogo: {len(cov.unused)}")
    return 0


def cmd_detections_deploy(args) -> int:
    """Despliega la regla publica de una tecnica como saved search de Splunk."""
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
        print(f"Sin regla publica para {args.technique} en {args.dir}.", file=sys.stderr)
        return 2
    imported = rules[0]
    params = saved_search_from_rule(imported, technique=args.technique,
                                    severity=args.severity)
    print(f"Regla para {args.technique}: {params['name']}")
    print(f"SPL ({profile.name}):\n  {params['search']}\n")
    if args.dry_run:
        print("[dry-run] saved search que se desplegaria:")
        for k in ("cron_schedule", "dispatch.earliest_time", "dispatch.latest_time",
                  "action.summary_index._name"):
            print(f"  {k} = {params[k]}")
        print("\nPara desplegar de verdad: quita --dry-run (requiere admin de Splunk).")
        return 0
    from .siem.splunk import SplunkConnector
    if not config.splunk.can_deploy:
        print("ERROR: faltan credenciales de admin de Splunk "
              "(AIDVERSARY_SPLUNK_ADMIN_TOKEN o _ADMIN_USER/_ADMIN_PASSWORD).",
              file=sys.stderr)
        return 2
    conn = SplunkConnector(config.splunk)
    rule = DetectionRule(name=params["name"], techniques=(args.technique,),
                         query=imported.spl)
    try:
        name = conn.deploy_rule(rule)
    except Exception as exc:
        print(f"ERROR al desplegar: {exc}", file=sys.stderr)
        return 2
    print(f"Desplegada y programada: {name!r} -> indice aidversary_alerts.")
    return 0


def cmd_run(args) -> int:
    config = load_config(args.env)
    real = args.real

    # 1. Cargar y verificar el alcance firmado.
    try:
        scope = Scope.load_yaml(args.scope)
        scope.require_valid(config.scope_signing_key)
    except (ScopeError, FileNotFoundError) as exc:
        print(f"ERROR de alcance: {exc}", file=sys.stderr)
        if not config.scope_signing_key:
            print("Pista: falta AIDVERSARY_SCOPE_SIGNING_KEY para verificar la firma.",
                  file=sys.stderr)
        return 2

    # 2. Cargar el catalogo del ejercicio.
    try:
        catalog = load_catalog(args.catalog)
    except CatalogError as exc:
        print(f"ERROR de catalogo: {exc}", file=sys.stderr)
        return 2

    # 3. Backends (simulados por defecto).
    if real and not config.splunk.configured:
        print("ERROR: --real requiere Splunk configurado en .env.", file=sys.stderr)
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

    mode = "REAL (WinRM + Splunk)" if real else "SIMULADO (sin laboratorio)"
    print(f"AIDversary Engineer {__version__} - bucle de emulacion [{mode}]")
    print(f"Ejercicio: {scope.exercise}  host: {host}  catalogo: {len(catalog)} procs\n")

    # Demostracion del kill switch: parar tras N pasos (desde fuera del bucle).
    if args.kill_after is not None:
        _schedule_kill(kill, after_runs=args.kill_after, loop=loop)

    result = loop.run(max_steps=args.max_steps)
    _print_result(result, store)
    store.close()
    return 0


# --------------------------------------------------------------------------

def _schedule_kill(kill: KillSwitch, after_runs: int, loop: EmulationLoop) -> None:
    """Engancha el kill switch para dispararse tras 'after_runs' ejecuciones.

    Simula la pulsacion fuera de banda del boton de parada. Se implementa
    envolviendo el metodo de ejecucion del bucle.
    """
    original = loop._run_one
    counter = {"n": 0}

    def wrapped(*a, **kw):
        if counter["n"] >= after_runs:
            kill.engage(reason="demo: parada tras N pasos", who="operador-demo")
        counter["n"] += 1
        return original(*a, **kw)

    loop._run_one = wrapped  # type: ignore[assignment]


def _print_result(result, store: Store) -> None:
    print("Resultados por tecnica:")
    print(f"  {'Tecnica':<12} {'Resultado':<14} {'TTD(s)':<8} Explicacion")
    for r in result.reports:
        ttd = f"{r.time_to_detection_seconds:.0f}" if r.time_to_detection_seconds else "-"
        print(f"  {r.technique_id:<12} {r.result:<14} {ttd:<8} {r.explanation}")
    print()
    cov = store.coverage(result.exercise)
    covered = sum(1 for c in cov if c["result"] in ("alertado", "bloqueado"))
    print(f"Cobertura (ultimo resultado por tecnica x host x SIEM): "
          f"{covered}/{len(cov)} alertadas o bloqueadas")
    if result.stopped_by_kill_switch:
        print("\n*** KILL SWITCH ACTIVADO: el bucle se detuvo. "
              "Reanudar exige una accion explicita. ***")
    if result.dirty_hosts:
        print(f"\nHosts sucios (limpieza fallida): {', '.join(result.dirty_hosts)}")


# --------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="aidversary", description=__doc__)
    p.add_argument("--version", action="version", version=f"AIDversary Engineer {__version__}")
    p.add_argument("--env", default=".env", help="ruta al fichero .env (por defecto .env)")
    sub = p.add_subparsers(dest="command", required=True)

    sc = sub.add_parser("scope", help="gestionar el alcance firmado")
    scsub = sc.add_subparsers(dest="scope_command", required=True)
    s_sign = scsub.add_parser("sign", help="firmar un alcance")
    s_sign.add_argument("file")
    s_sign.add_argument("-o", "--output", help="fichero de salida (por defecto, sobrescribe)")
    s_sign.set_defaults(func=cmd_scope_sign)
    s_show = scsub.add_parser("show", help="mostrar y verificar un alcance")
    s_show.add_argument("file")
    s_show.set_defaults(func=cmd_scope_show)

    cat = sub.add_parser("catalog", help="catalogo de procedimientos")
    catsub = cat.add_subparsers(dest="catalog_command", required=True)
    c_list = catsub.add_parser("list", help="listar procedimientos")
    c_list.add_argument("--catalog", default=_DEFAULT_CATALOG)
    c_list.set_defaults(func=cmd_catalog_list)

    tr = sub.add_parser("trace", help="traza de auditoria")
    trsub = tr.add_subparsers(dest="trace_command", required=True)
    t_ver = trsub.add_parser("verify", help="verificar la integridad de la cadena")
    t_ver.add_argument("file")
    t_ver.set_defaults(func=cmd_trace_verify)

    rn = sub.add_parser("run", help="ejecutar una vuelta del bucle")
    rn.add_argument("--scope", required=True, help="fichero YAML del alcance firmado")
    rn.add_argument("--catalog", default=_DEFAULT_CATALOG)
    rn.add_argument("--real", action="store_true",
                    help="usar WinRM + Splunk reales (por defecto, simulado)")
    rn.add_argument("--host", help="host objetivo (por defecto, el primero del alcance)")
    rn.add_argument("--user", help="usuario para la ejecucion")
    rn.add_argument("--max-steps", type=int, default=100)
    rn.add_argument("--wait-min", type=float, default=None,
                    help="segundos minimos de espera antes de consultar el SIEM "
                         "(sube el suelo de la espera adaptativa; util para dar "
                         "tiempo a que disparen alertas programadas)")
    rn.add_argument("--kill-after", type=int, default=None,
                    help="demo: activar el kill switch tras N ejecuciones")
    rn.add_argument("--method-rules", default="catalog/method_rules.yaml",
                    help="YAML con reglas 'de metodo' que no cuentan como cobertura")
    rn.set_defaults(func=cmd_run)

    # -- fase 2 ------------------------------------------------------------
    gr = sub.add_parser("graph", help="grafo de diseno del catalogo")
    grsub = gr.add_subparsers(dest="graph_command", required=True)
    g_exp = grsub.add_parser("export", help="exportar el grafo (DOT o Mermaid)")
    g_exp.add_argument("--catalog", default=_DEFAULT_CATALOG)
    g_exp.add_argument("--format", choices=["dot", "mermaid"], default="dot")
    g_exp.add_argument("--scope", help="colorea lo alcanzable desde sus hechos sembrados")
    g_exp.add_argument("-o", "--output", help="fichero de salida (por defecto, stdout)")
    g_exp.set_defaults(func=cmd_graph_export)

    cv = sub.add_parser("coverage", help="cobertura con caducidad")
    cvsub = cv.add_subparsers(dest="coverage_command", required=True)
    c_show = cvsub.add_parser("show", help="mostrar cobertura de un ejercicio")
    c_show.add_argument("--exercise", help="nombre del ejercicio")
    c_show.add_argument("--scope", help="alternativa: tomar el ejercicio de un alcance")
    c_show.add_argument("--ttl", type=int, default=DEFAULT_TTL_DAYS,
                        help=f"dias de validez de una medicion (por defecto {DEFAULT_TTL_DAYS})")
    c_show.set_defaults(func=cmd_coverage_show)

    rp = sub.add_parser("report", help="informes")
    rpsub = rp.add_subparsers(dest="report_command", required=True)
    r_html = rpsub.add_parser("html", help="dashboard HTML estatico (dashboard v1)")
    r_html.add_argument("--exercise")
    r_html.add_argument("--scope")
    r_html.add_argument("--ttl", type=int, default=DEFAULT_TTL_DAYS)
    r_html.add_argument("-o", "--output", default="dashboard.html")
    r_html.set_defaults(func=cmd_report_html)

    r_dash = rpsub.add_parser(
        "dashboard", help="dashboard continuo v2 (evolucion, todos los ejercicios)")
    r_dash.add_argument("--exercise", action="append",
                        help="limitar a estos ejercicios (repetible); por defecto, todos")
    r_dash.add_argument("-o", "--output", default="dashboard-v2.html")
    r_dash.set_defaults(func=cmd_report_dashboard)

    cp = sub.add_parser("campaign", help="orquestacion continua")
    cpsub = cp.add_subparsers(dest="campaign_command", required=True)
    cp_run = cpsub.add_parser("run", help="ejecutar una campana (N ciclos)")
    cp_run.add_argument("--scope", required=True)
    cp_run.add_argument("--catalog", default=_DEFAULT_CATALOG)
    cp_run.add_argument("--campaign-id", required=True)
    cp_run.add_argument("--cycles", type=int, default=1, help="numero de ciclos (None=infinito no soportado en consola)")
    cp_run.add_argument("--interval", type=float, default=0.0, help="segundos entre ciclos")
    cp_run.add_argument("--real", action="store_true")
    cp_run.add_argument("--host")
    cp_run.add_argument("--user")
    cp_run.set_defaults(func=cmd_campaign_run)

    # -- fase 3: agentes (deterministas, sin LLM) --------------------------
    ag = sub.add_parser("agent", help="agentes deterministas (proponen, no aplican)")
    agsub = ag.add_subparsers(dest="agent_command", required=True)
    a_det = agsub.add_parser("detect", help="proponer reglas para los gaps de cobertura")
    a_det.add_argument("--exercise")
    a_det.add_argument("--scope")
    a_det.add_argument("--catalog", default=_DEFAULT_CATALOG)
    a_det.add_argument("--ttl", type=int, default=DEFAULT_TTL_DAYS)
    a_det.add_argument("--detections", default=None,
                       help="directorio de reglas publicas (Sigma) a preferir para los gaps")
    a_det.add_argument("--profile", default="rawtext",
                       help="perfil de campos para convertir las reglas publicas")
    a_det.set_defaults(func=cmd_agent_detect)
    a_nar = agsub.add_parser("narrative", help="informe de cobertura (analista)")
    a_nar.add_argument("--exercise")
    a_nar.add_argument("--scope")
    a_nar.add_argument("--ttl", type=int, default=DEFAULT_TTL_DAYS)
    a_nar.add_argument("-o", "--output")
    a_nar.set_defaults(func=cmd_agent_narrative)
    a_soc = agsub.add_parser("soc", help="triaje SOC de incidentes correlacionados")
    a_soc.add_argument("--exercise")
    a_soc.add_argument("--scope")
    a_soc.add_argument("--ttl", type=int, default=DEFAULT_TTL_DAYS)
    a_soc.add_argument("--gap", type=float, default=900.0,
                       help="segundos de ventana para agrupar en un incidente")
    a_soc.set_defaults(func=cmd_agent_soc)

    # -- fase 4: perfiles e informe de campana -----------------------------
    r_camp = rpsub.add_parser("campaign", help="informe de campana en Markdown")
    r_camp.add_argument("--exercise")
    r_camp.add_argument("--scope")
    r_camp.add_argument("--catalog", default=_DEFAULT_CATALOG)
    r_camp.add_argument("--ttl", type=int, default=DEFAULT_TTL_DAYS)
    r_camp.add_argument("--gap", type=float, default=900.0)
    r_camp.add_argument("-o", "--output")
    r_camp.set_defaults(func=cmd_report_campaign)

    pf = sub.add_parser("profile", help="perfiles de adversario")
    pfsub = pf.add_subparsers(dest="profile_command", required=True)
    pf_list = pfsub.add_parser("list", help="listar perfiles")
    pf_list.add_argument("--dir", default="catalog/profiles")

    # Reutilizacion de deteccion publica (Sigma/ESCU) -> SPL del lab.
    dt = sub.add_parser("detections",
                        help="importar/convertir reglas publicas (Sigma) y medir cobertura")
    dtsub = dt.add_subparsers(dest="detections_command", required=True)
    d_imp = dtsub.add_parser("import", help="convertir reglas Sigma de un directorio a SPL")
    d_imp.add_argument("--dir", default=_DEFAULT_DETECTIONS)
    d_imp.add_argument("--profile", default="rawtext",
                       help="perfil de campos: rawtext (lab, por defecto) o cim")
    d_imp.set_defaults(func=cmd_detections_import)
    d_cov = dtsub.add_parser("coverage",
                            help="que tecnicas del catalogo tienen ya regla publica")
    d_cov.add_argument("--dir", default=_DEFAULT_DETECTIONS)
    d_cov.add_argument("--catalog", default=_DEFAULT_CATALOG)
    d_cov.add_argument("--profile", default="rawtext")
    d_cov.set_defaults(func=cmd_detections_coverage)
    d_dep = dtsub.add_parser("deploy",
                            help="desplegar la regla publica de una tecnica (requiere admin)")
    d_dep.add_argument("--technique", required=True, help="id ATT&CK, p. ej. T1016")
    d_dep.add_argument("--dir", default=_DEFAULT_DETECTIONS)
    d_dep.add_argument("--profile", default="rawtext")
    d_dep.add_argument("--severity", default="low")
    d_dep.add_argument("--dry-run", action="store_true",
                       help="mostrar la saved search sin desplegarla")
    d_dep.set_defaults(func=cmd_detections_deploy)
    pf_list.set_defaults(func=cmd_profile_list)
    return p


def main(argv: list[str] | None = None) -> int:
    # Consola robusta: evitar fallos cp1252 al imprimir acentos/guiones largos.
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
