"""Puntuacion: rubrica fija que convierte observaciones en un resultado.

Una rubrica versionada (para poder recalcular el historico) toma lo que vio el
SIEM y decide un resultado de la escala. La nota tiene que ser comparable entre
semanas, asi que esto es 100% determinista.

Entradas (ya recogidas por el conector, no por IA):
  - blocked: el control impidio la ejecucion (p.ej. exit code de bloqueo / EDR).
  - telemetry_events: eventos de telemetria esperada encontrados.
  - alerts: alertas/notables en la ventana del run.
  - rule_matches_on_test: una regla conocida coincide al probarla (sin alertar).
  - execution_error / siem_error: fallos que impiden medir.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from .models import DetectionHit, Result

RUBRIC_VERSION = "1.0.0"

# Escala de mejor a peor (para comparar y para informes).
SCALE = [
    Result.BLOCKED,
    Result.ALERTED,
    Result.DETECTED,
    Result.LOGGED,
    Result.NOT_LOGGED,
]


@dataclass
class ScoringInput:
    blocked: bool
    telemetry_event_count: int
    alerts: list[DetectionHit]
    rule_matches_on_test: int
    execution_error: bool = False
    siem_error: bool = False
    run_start: datetime | None = None   # reloj del host, para tiempo hasta deteccion
    # Reglas "de metodo": detectan el MECANISMO de entrega (p. ej. PowerShell
    # codificado), no la tecnica. Si solo salta una de estas, la tecnica NO esta
    # cubierta y no debe puntuar como 'alertado'. Vacio => comportamiento previo.
    method_rule_names: frozenset[str] = frozenset()


@dataclass
class ScoringOutput:
    result: Result
    time_to_detection_seconds: float | None
    rubric_version: str
    explanation: str


def score(inp: ScoringInput) -> ScoringOutput:
    """Aplica la rubrica. El orden de las comprobaciones es la prioridad de la
    escala: se devuelve el mejor resultado aplicable."""

    # Casos que no se pueden medir: no cuentan como fallo en cobertura.
    if inp.execution_error:
        return ScoringOutput(Result.ERROR, None, RUBRIC_VERSION,
                             "fallo de ejecucion del procedimiento")
    if inp.siem_error:
        return ScoringOutput(Result.NOT_MEASURED, None, RUBRIC_VERSION,
                             "el SIEM no pudo responder a la consulta")

    # Bloqueado: el control impidio la ejecucion.
    if inp.blocked:
        return ScoringOutput(Result.BLOCKED, None, RUBRIC_VERSION,
                             "un control (EDR/AppLocker) impidio la ejecucion")

    # Separar alertas de COMPORTAMIENTO (especificas de la tecnica) de las de
    # METODO (mecanismo de entrega). Solo las de comportamiento cubren la tecnica.
    behavior_alerts = [a for a in inp.alerts
                       if a.rule not in inp.method_rule_names]
    method_only = bool(inp.alerts) and not behavior_alerts

    # Alertado: hay una alerta de COMPORTAMIENTO en la ventana del run.
    if behavior_alerts:
        ttd = _time_to_detection(inp, behavior_alerts)
        rules = ", ".join(sorted({a.rule for a in behavior_alerts if a.rule}))
        return ScoringOutput(Result.ALERTED, ttd, RUBRIC_VERSION,
                             f"alerta(s) de comportamiento en la ventana: {rules or 'sin nombre'}")

    # Detectado: una regla conocida coincide al probarla, pero no genero alerta.
    if inp.rule_matches_on_test > 0:
        return ScoringOutput(Result.DETECTED, None, RUBRIC_VERSION,
                             "una regla coincide al probarla pero no alerto "
                             "(desactivada, programacion o umbral)")

    # Registrado: llego la telemetria esperada pero ninguna regla de comportamiento
    # la cubre. Si salto SOLO una regla de metodo, se dice explicitamente: la
    # tecnica sigue sin cubrir aunque el SIEM haya 'ruido' por el mecanismo.
    if inp.telemetry_event_count > 0 or method_only:
        if method_only:
            rules = ", ".join(sorted({a.rule for a in inp.alerts if a.rule}))
            return ScoringOutput(Result.LOGGED, None, RUBRIC_VERSION,
                                 f"solo alerto una regla de metodo ({rules}); la "
                                 f"tecnica en si no esta cubierta")
        return ScoringOutput(Result.LOGGED, None, RUBRIC_VERSION,
                             "llego la telemetria esperada; ninguna regla la cubre")

    # No registrado: no llego la telemetria esperada.
    return ScoringOutput(Result.NOT_LOGGED, None, RUBRIC_VERSION,
                         "no llego la telemetria esperada")


def _time_to_detection(inp: ScoringInput, alerts: list[DetectionHit] | None = None) -> float | None:
    if inp.run_start is None:
        return None
    src = inp.alerts if alerts is None else alerts
    times = [a.alert_time for a in src if a.alert_time is not None]
    if not times:
        return None
    first = min(times)
    delta = (first - inp.run_start).total_seconds()
    return max(delta, 0.0)


def counts_for_coverage(result: Result) -> bool:
    """True si el resultado cuenta para cobertura (no 'error' ni 'no medido')."""
    return result not in (Result.ERROR, Result.NOT_MEASURED)
