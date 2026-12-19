"""Ejecutor simulado para desarrollo y pruebas sin laboratorio.

La propuesta lo dice explicito: "Desde aqui se puede escribir el codigo y
probarlo contra un Splunk simulado". Este ejecutor no toca ningun host: produce
resultados deterministas y, segun un perfil de desenlace por procedimiento,
"emite" la telemetria y las alertas correspondientes a un SIEM simulado. Asi el
bucle completo (ejecutar -> medir -> puntuar) se recorre de punta a punta y de
forma reproducible.

El perfil de desenlace por defecto esta pensado para que la demo muestre toda la
escala de la rubrica con las cinco tecnicas de fase 1.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from typing import Protocol

from ..models import Procedure
from .base import ExecResult, Executor, render_command


class EventSink(Protocol):
    """Lo que el ejecutor simulado necesita del SIEM simulado para 'emitir'."""

    def emit_telemetry(self, host: str, marker: str, logsource: str,
                       event_id: int | None, fields: dict, event_time: datetime) -> str: ...

    def emit_alert(self, host: str, marker: str, rule: str, severity: str,
                  event_time: datetime, alert_time: datetime) -> None: ...


# Desenlace por tecnica: (se_ejecuta_ok, llega_telemetria, salta_alerta, bloqueado).
# Pensado para que la demo recorra toda la escala de resultados.
_DEFAULT_OUTCOMES: dict[str, dict] = {
    # PowerShell benigno: se registra y ademas tiene regla que alerta.
    "T1059.001": {"telemetry": True, "alert": True, "blocked": False,
                  "rule": "Suspicious PowerShell Download Cradle", "severity": "medium",
                  "detect_delay_s": 45},
    # Enumeracion de cuentas de dominio: se registra, pero nadie alerta.
    "T1087.002": {"telemetry": True, "alert": False, "blocked": False},
    # Enumeracion de grupos de dominio: se registra, pero nadie alerta.
    "T1069.002": {"telemetry": True, "alert": False, "blocked": False},
    # Descubrimiento de sistemas remotos: NO se registra (punto ciego).
    "T1018": {"telemetry": False, "alert": False, "blocked": False},
    # Kerberoasting: se registra (EID 4769) y salta una alerta.
    "T1558.003": {"telemetry": True, "alert": True, "blocked": False,
                  "rule": "Kerberoasting - Anomalous TGS Requests", "severity": "high",
                  "detect_delay_s": 120},
}


class SimulatedExecutor(Executor):
    name = "simulated"

    def __init__(self, sink: EventSink, outcomes: dict | None = None,
                 clock_offset_seconds: float = 1.5) -> None:
        self.sink = sink
        self.outcomes = outcomes or _DEFAULT_OUTCOMES
        self.clock_offset_seconds = clock_offset_seconds

    def _outcome(self, proc: Procedure) -> dict:
        return self.outcomes.get(proc.technique_id, {"telemetry": True, "alert": False, "blocked": False})

    def run(self, proc: Procedure, host: str, marker: str, user: str) -> ExecResult:
        outcome = self._outcome(proc)
        cmd = render_command(proc, marker)
        # Reloj del host = reloj del orquestador menos el desfase simulado.
        now = datetime.now(timezone.utc)
        started = now - timedelta(seconds=self.clock_offset_seconds)
        stdout = f"[sim] {proc.technique_id} ejecutado en {host} con marcador {marker}\n"
        ended = started + timedelta(milliseconds=250)

        if outcome.get("blocked"):
            return ExecResult(
                run_id=marker, command=cmd, user=user, pid=4242, exit_code=1,
                stdout="", stdout_hash=hashlib.sha256(b"").hexdigest(),
                started_at=started, ended_at=ended,
                clock_offset_seconds=self.clock_offset_seconds, blocked=True,
            )

        # Emitir telemetria esperada si corresponde.
        if outcome.get("telemetry", True):
            for exp in proc.telemetry or ():
                self.sink.emit_telemetry(
                    host=host, marker=marker, logsource=exp.logsource,
                    event_id=exp.event_id,
                    fields={"indicators": list(exp.indicators), "command": cmd},
                    event_time=ended,
                )

        # Emitir alerta si corresponde.
        if outcome.get("alert"):
            delay = outcome.get("detect_delay_s", 60)
            rule = outcome.get("rule") or (
                proc.expected_detections[0].rule_name if proc.expected_detections else "Regla generica"
            )
            self.sink.emit_alert(
                host=host, marker=marker, rule=rule,
                severity=outcome.get("severity", "medium"),
                event_time=ended, alert_time=ended + timedelta(seconds=delay),
            )

        return ExecResult(
            run_id=marker, command=cmd, user=user, pid=4242, exit_code=0,
            stdout=stdout, stdout_hash=hashlib.sha256(stdout.encode()).hexdigest(),
            started_at=started, ended_at=ended,
            clock_offset_seconds=self.clock_offset_seconds,
        )

    def cleanup(self, proc: Procedure, host: str, marker: str, user: str) -> ExecResult:
        now = datetime.now(timezone.utc)
        # La limpieza simulada siempre tiene exito (sin residuos).
        return ExecResult(
            run_id=marker,
            command=render_command(proc, marker, script=proc.cleanup) if proc.cleanup else "",
            user=user, pid=4243, exit_code=0, stdout="[sim] limpieza ok\n",
            stdout_hash="", started_at=now, ended_at=now,
        )
