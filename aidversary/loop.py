"""Bucle de emulacion continua: la maquina de estados de ocho pasos.

Cada vuelta recorre: Seleccionar, Pre-vuelo, Ejecutar, Limpiar, Esperar,
Consultar, Puntuar, Decidir. Un ``Run`` avanza por ellos y cada transicion
queda en la traza, de modo que un fallo a mitad no pierde la evidencia.

Los ocho pasos son deterministas. En fase 1 no hay IA: el planificador usa su
formula fija y los agentes no intervienen.
"""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from .guardrail import Action, Verdict, evaluate
from .killswitch import KillSwitch
from .models import DetectionHit, Observation, Procedure, Run, Score
from .planner import Planner, PlannerState
from .scope import Scope
from .scoring import ScoringInput, score as run_scoring
from .siem.base import SiemConnector, TimeWindow
from .store import Store
from .trace import AuditTrace


class KillSwitchEngaged(Exception):
    """Se lanza cuando el bucle se detiene por el kill switch."""


@dataclass
class RunReport:
    run_id: str
    procedure_ref: str
    technique_id: str
    host: str
    result: str
    explanation: str
    time_to_detection_seconds: float | None
    denied: bool = False
    denial_reason: str = ""


@dataclass
class LoopResult:
    exercise: str
    scope_hash: str
    reports: list[RunReport] = field(default_factory=list)
    stopped_by_kill_switch: bool = False
    dirty_hosts: list[str] = field(default_factory=list)


class EmulationLoop:
    def __init__(
        self,
        *,
        scope: Scope,
        signing_key: str,
        catalog: dict[str, tuple[Procedure, str]],
        executor,
        siem: SiemConnector,
        store: Store,
        trace: AuditTrace,
        kill_switch: KillSwitch | None = None,
        default_host: str,
        default_user: str,
        wait_min_seconds: float = 0.0,
        wait_max_seconds: float = 900.0,
        campaign: str = "validacion-fase1",
        method_rule_names: frozenset[str] = frozenset(),
    ) -> None:
        # Reglas de metodo (mecanismo de entrega): el scorer no las cuenta como
        # cobertura de tecnica. Vacio => comportamiento previo.
        self.method_rule_names = frozenset(method_rule_names)
        self.scope = scope
        self.signing_key = signing_key
        self.catalog = catalog
        self.procs = [p for (p, _h) in catalog.values()]
        self.hash_by_ref = {ref: h for ref, (p, h) in catalog.items()}
        self.executor = executor
        self.siem = siem
        self.store = store
        self.trace = trace
        self.kill_switch = kill_switch or KillSwitch()
        self.default_host = default_host
        self.default_user = default_user
        self.wait_min_seconds = wait_min_seconds
        self.wait_max_seconds = wait_max_seconds
        self.campaign = campaign
        self.planner = Planner(self.procs, scope)

    # -- utilidades de traza ----------------------------------------------

    def _trace(self, actor: str, event: str, data: dict, priority: str = "normal") -> None:
        self.trace.append(
            exercise=self.scope.exercise, scope_hash=self.scope.hash,
            actor=actor, event=event, data=data, priority=priority,
        )

    def _check_kill_switch(self, step: str) -> None:
        """Fail-closed: se comprueba ANTES de cada paso. Si esta puesto, para."""
        if self.kill_switch.is_engaged:
            st = self.kill_switch.status()
            self._trace("kill-switch", "kill_switch_stop",
                        {"step": step, "level": st.level, "reason": st.reason,
                         "who": st.who}, priority="high")
            raise KillSwitchEngaged(st.reason)

    # -- el bucle ----------------------------------------------------------

    def run(self, max_steps: int = 100) -> LoopResult:
        result = LoopResult(exercise=self.scope.exercise, scope_hash=self.scope.hash)
        state = PlannerState.from_scope(self.scope)
        dirty: set[str] = set()

        self._trace("sistema", "exercise_start", {
            "client": self.scope.client, "campaign": self.campaign,
            "max_risk": int(self.scope.max_risk),
            "catalog_size": len(self.procs),
            "seeded_facts": sorted(str(f) for f in self.scope.seeded_facts),
        })

        try:
            for _ in range(max_steps):
                # Paso 1: Seleccionar.
                self._check_kill_switch("seleccionar")
                proc = self.planner.select_next(state)
                if proc is None:
                    break
                host = self.default_host
                report = self._run_one(proc, host, state, dirty)
                result.reports.append(report)
        except KillSwitchEngaged:
            result.stopped_by_kill_switch = True

        result.dirty_hosts = sorted(dirty)
        self._trace("sistema", "exercise_end", {
            "runs": len(result.reports),
            "stopped_by_kill_switch": result.stopped_by_kill_switch,
            "dirty_hosts": result.dirty_hosts,
        })
        return result

    def _run_one(self, proc: Procedure, host: str, state: PlannerState,
                 dirty: set[str]) -> RunReport:
        marker = uuid.uuid4().hex
        phash = self.hash_by_ref.get(proc.ref, "")
        host_ip = self._host_ip(host)

        run = Run(
            run_id=marker, procedure_id=proc.id, procedure_version=proc.version,
            procedure_hash=phash, technique_id=proc.technique_id, host=host,
            user=self.default_user, marker=marker, command=proc.command,
            exercise=self.scope.exercise, scope_hash=self.scope.hash,
            campaign=self.campaign, tenant=self.scope.client, status="created",
        )

        # Paso 2: Pre-vuelo. Guardarrail (capa proxy de acciones + re-chequeo).
        self._check_kill_switch("pre-vuelo")
        action = Action.from_procedure(proc, host, host_ip, layer="action_proxy")
        decision = evaluate(
            action, self.scope, signing_key=self.signing_key,
            kill_switch=self.kill_switch, state=state.frozen(), procedure=proc,
        )
        self._trace("guardarrail", "guardrail_decision", {
            "verdict": decision.verdict.value, "reason": decision.reason,
            "procedure": proc.ref, "technique": proc.technique_id,
            "risk": int(proc.risk), "host": host, "layer": action.layer,
        }, priority="high" if decision.denied else "normal")

        if decision.denied:
            run.status = "preflight_denied"
            self.store.save_run(run)
            return RunReport(
                run_id=marker, procedure_ref=proc.ref, technique_id=proc.technique_id,
                host=host, result="rechazado", explanation=decision.reason,
                time_to_detection_seconds=None, denied=True, denial_reason=decision.reason,
            )

        # Paso 3: Ejecutar.
        self._check_kill_switch("ejecutar")
        exec_result = self.executor.run(proc, host, marker, self.default_user)
        run.command = exec_result.command
        run.exit_code = exec_result.exit_code
        run.stdout_hash = exec_result.stdout_hash
        run.pid = exec_result.pid
        run.started_at = exec_result.started_at
        run.ended_at = exec_result.ended_at
        run.clock_offset_seconds = exec_result.clock_offset_seconds
        run.status = "error" if exec_result.failed else "executed"
        self.store.save_run(run)
        self._trace("ejecutor", "execute", {
            "procedure": proc.ref, "host": host, "exit_code": exec_result.exit_code,
            "blocked": exec_result.blocked, "error": exec_result.error,
            "marker": marker,
        })

        # Paso 4: Limpiar.
        clean = self.executor.cleanup(proc, host, marker, self.default_user)
        if clean.failed:
            dirty.add(host)
            run.status = "dirty"
            self.store.save_run(run)
            self._trace("ejecutor", "cleanup_failed",
                        {"procedure": proc.ref, "host": host, "error": clean.error},
                        priority="high")
        else:
            run.status = "cleaned"
            self.store.save_run(run)
            self._trace("ejecutor", "cleanup_ok", {"procedure": proc.ref, "host": host})

        # Paso 5: Esperar (espera adaptativa calibrada con el retraso de ingesta).
        lag = self.siem.ingest_lag(proc.telemetry[0].logsource if proc.telemetry else "main")
        self._wait(lag)

        # Paso 6: Consultar (dos preguntas distintas al SIEM).
        # Ventana ESTRECHA para telemetria (los eventos de proceso se indexan
        # rapido; una ventana amplia abriria la puerta a falsos positivos en la
        # telemetria correlacionada por ventana, p. ej. 4769 sin marcador).
        # Ventana AMPLIA para alertas (una notable puede saltar minutos despues).
        telem_window = self._window(exec_result.started_at, exec_result.ended_at, lag,
                                    forward=min(self.wait_max_seconds, 120.0))
        alert_window = self._window(exec_result.started_at, exec_result.ended_at, lag,
                                    forward=self.wait_max_seconds)
        telem_events, alerts, siem_error = self._query(
            proc, telem_window, alert_window, host, marker, run)

        # Paso 7: Puntuar.
        rule_matches = 0
        if telem_events and not alerts and self.siem.capabilities.supports_rule_test \
                and proc.expected_detections:
            # Llego telemetria pero no alerto: ¿coincidiria una regla CONOCIDA
            # con nuestra actividad? Se prueba la regla REAL por su nombre, no la
            # consulta de telemetria (eso daria un 'detectado' falso).
            for det in proc.expected_detections:
                try:
                    rule_matches += self.siem.test_detection(
                        det.rule_name, telem_window, host, marker)
                except NotImplementedError:
                    pass

        scoring = run_scoring(ScoringInput(
            blocked=exec_result.blocked,
            telemetry_event_count=len(telem_events),
            alerts=alerts,
            rule_matches_on_test=rule_matches,
            execution_error=exec_result.failed,
            siem_error=siem_error,
            run_start=exec_result.started_at,
            method_rule_names=self.method_rule_names,
        ))
        score_obj = Score(
            run_id=marker, siem=self.siem.name, result=scoring.result,
            time_to_detection_seconds=scoring.time_to_detection_seconds,
            rubric_version=scoring.rubric_version, explanation=scoring.explanation,
        )
        self.store.save_score(score_obj)
        run.status = "scored"
        self.store.save_run(run)

        # Paso 8: Decidir (actualizar el estado con evidencia determinista).
        new_facts: list = []
        if not exec_result.failed and not exec_result.blocked:
            new_facts = state.record_success(proc)
        else:
            state.record_failure(proc)

        self._trace("puntuacion", "score", {
            "procedure": proc.ref, "result": scoring.result.value,
            "ttd_s": scoring.time_to_detection_seconds,
            "rubric": scoring.rubric_version,
            "new_facts": [str(f) for f in new_facts],
        })

        return RunReport(
            run_id=marker, procedure_ref=proc.ref, technique_id=proc.technique_id,
            host=host, result=scoring.result.value, explanation=scoring.explanation,
            time_to_detection_seconds=scoring.time_to_detection_seconds,
        )

    # -- helpers -----------------------------------------------------------

    def _query(self, proc: Procedure, telem_window: TimeWindow,
               alert_window: TimeWindow, host: str, marker: str, run: Run):
        siem_error = False
        telem_events = []
        alerts: list[DetectionHit] = []
        try:
            for exp in proc.telemetry or ():
                evs = self.siem.search_telemetry(exp, telem_window, host, marker)
                telem_events.extend(evs)
                self.store.save_observation(Observation(
                    run_id=marker, siem=self.siem.name, question="telemetry",
                    query=exp.native_query.get(self.siem.name, exp.description),
                    event_count=len(evs),
                    evidence_ids=tuple(e.event_id for e in evs),
                    ingest_lag_seconds=self.siem.ingest_lag(exp.logsource),
                ))
            if self.siem.capabilities.supports_alerts:
                alerts = self.siem.fetch_alerts(alert_window, host, marker)
                for hit in alerts:
                    self.store.save_hit(hit)
                self.store.save_observation(Observation(
                    run_id=marker, siem=self.siem.name, question="alerts",
                    query=f"alertas host={host} marcador={marker}",
                    event_count=len(alerts),
                    evidence_ids=tuple(a.rule for a in alerts),
                ))
        except Exception as exc:  # el SIEM no respondio: resultado "no medido"
            siem_error = True
            self._trace("conector", "siem_error",
                        {"procedure": proc.ref, "error": str(exc)[:300]}, priority="high")
        return telem_events, alerts, siem_error

    def _wait(self, lag: float) -> None:
        # Espera adaptativa: minimo fijo, o el retraso de ingesta medido, con tope.
        delay = max(self.wait_min_seconds, min(lag, self.wait_max_seconds))
        if delay > 0:
            time.sleep(delay)

    def _window(self, start: datetime | None, end: datetime | None, lag: float,
                forward: float | None = None) -> TimeWindow:
        start = start or datetime.now(timezone.utc)
        end = end or datetime.now(timezone.utc)
        # La ventana usa el reloj del host y amplia hacia delante por el retraso
        # de ingesta mas un margen (``forward``), distinto para telemetria
        # (estrecho) y alertas (amplio).
        if forward is None:
            forward = self.wait_max_seconds
        return TimeWindow(
            earliest=start - timedelta(seconds=30),
            latest=end + timedelta(seconds=lag + forward),
        )

    def _host_ip(self, host: str) -> str | None:
        # En fase 1 el mapeo host->IP esta en el alcance (allowed_hosts por nombre).
        # Si el nombre es una IP, se usa tal cual.
        import ipaddress
        try:
            ipaddress.ip_address(host)
            return host
        except ValueError:
            return None
