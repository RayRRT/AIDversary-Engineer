"""Modelos de datos del nucleo.

Entidades alineadas con la propuesta de arquitectura (seccion "Modelo de datos
de resultados y cobertura"): Technique, Procedure, Run, Observation,
DetectionHit, Score. Aqui van tambien los tipos auxiliares del bucle: los
hechos del planificador, las expectativas de telemetria y los niveles de riesgo.

Todo es determinista y serializable. Nada de este modulo depende de IA ni de
conectores externos.
"""
from __future__ import annotations

import enum
from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import Any


class RiskLevel(enum.IntEnum):
    """Nivel de riesgo de un procedimiento (R0 a R4).

    Es un IntEnum a proposito: el guardarrail compara con <= contra el maximo
    permitido por el alcance.
    """

    R0 = 0  # Lectura: consultas al SIEM, leer eventos, trabajo del analista.
    R1 = 1  # Bajo: descubrimiento y enumeracion, ejecucion benigna.
    R2 = 2  # Medio: persistencia reversible, tareas programadas, registro.
    R3 = 3  # Alto: volcado de credenciales, movimiento lateral, acciones en DC.
    R4 = 4  # Critico: destructivo o cambios en la identidad del dominio.

    @classmethod
    def parse(cls, value: "str | int | RiskLevel") -> "RiskLevel":
        if isinstance(value, RiskLevel):
            return value
        if isinstance(value, int):
            return cls(value)
        text = str(value).strip().upper()
        if text.startswith("R"):
            text = text[1:]
        return cls(int(text))


class Result(enum.Enum):
    """Escala de resultados de la rubrica, de mejor a peor, mas 'no medido'.

    El orden de la escala esta en ``SCALE`` (scoring.py). ``NOT_MEASURED`` y
    ``ERROR`` no cuentan para cobertura.
    """

    BLOCKED = "bloqueado"        # El control impidio la ejecucion (EDR, AppLocker).
    ALERTED = "alertado"         # Hay alerta o notable en la ventana del run.
    DETECTED = "detectado"       # Una regla coincide al probarla, pero no alerto.
    LOGGED = "registrado"        # Llego la telemetria esperada; ninguna regla la cubre.
    NOT_LOGGED = "no_registrado"  # No llego la telemetria esperada.
    ERROR = "error"              # Fallo de ejecucion o del SIEM; no cuenta.
    NOT_MEASURED = "no_medido"   # No se pudo medir; no cuenta como fallo.


@dataclass(frozen=True)
class Fact:
    """Un hecho del estado del ejercicio para el planificador.

    Ejemplos: ``Fact("acceso_inicial", ("evildev",))``,
    ``Fact("credencial", ("evilcorp", "jdoe"))``. Es inmutable y hashable para
    poder formar el conjunto-estado.
    """

    predicate: str
    args: tuple[str, ...] = ()

    def __str__(self) -> str:
        return f"{self.predicate}({', '.join(self.args)})"

    @classmethod
    def parse(cls, text: str) -> "Fact":
        text = text.strip()
        if "(" not in text:
            return cls(text, ())
        name, _, rest = text.partition("(")
        rest = rest.rstrip(")")
        args = tuple(a.strip() for a in rest.split(",") if a.strip()) if rest.strip() else ()
        return cls(name.strip(), args)


@dataclass(frozen=True)
class TelemetryExpectation:
    """Que telemetria deberia verse si el procedimiento se ejecuto.

    En la arquitectura las expectativas se escriben en Sigma y pySigma las
    traduce. En fase 1 guardamos una forma minima normalizada mas, de forma
    opcional, una consulta nativa por SIEM que tiene prioridad (clave = nombre
    del SIEM, p.ej. "splunk").
    """

    description: str
    logsource: str                       # p.ej. "sysmon" o "security"
    event_id: int | None = None          # p.ej. 1 (Sysmon ProcessCreate), 4688
    # Indicios que deben aparecer en el evento (en CIM o campos normalizados).
    indicators: tuple[str, ...] = ()
    native_query: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class ExpectedDetection:
    """Una deteccion que se espera que exista (regla conocida) para esta tecnica."""

    rule_name: str
    technique_id: str
    description: str = ""


@dataclass(frozen=True)
class Technique:
    """Tecnica de ATT&CK. Se carga del STIX oficial de MITRE; version fijada."""

    attack_id: str              # p.ej. "T1558.003"
    name: str
    tactics: tuple[str, ...]
    attack_version: str = ""


@dataclass(frozen=True)
class Procedure:
    """Un procedimiento del catalogo.

    Compatible en espiritu con Atomic Red Team (YAML) mas los campos propios de
    la arquitectura: precondiciones/efectos para el encadenado, nivel de riesgo,
    limpieza y su verificacion, expectativas de telemetria y detecciones
    esperadas. Versionado en git; cada run guarda id, version y hash.
    """

    id: str                     # id interno del procedimiento (estable)
    version: str                # version semantica
    technique_id: str           # T####[.###]
    tactics: tuple[str, ...]
    name: str
    description: str
    platform: str               # "windows" | "linux" | ...
    executor: str               # "powershell" | "cmd" | "sh" | ...
    command: str                # comando; puede llevar {marker} y parametros {param}
    cleanup: str = ""           # paso de limpieza
    cleanup_verify: str = ""    # verificacion de que la limpieza no dejo residuos
    risk: RiskLevel = RiskLevel.R1
    # Modelo de estados: que hechos necesita y cuales produce.
    requires: tuple[Fact, ...] = ()
    provides: tuple[Fact, ...] = ()
    parameters: dict[str, str] = field(default_factory=dict)
    telemetry: tuple[TelemetryExpectation, ...] = ()
    expected_detections: tuple[ExpectedDetection, ...] = ()
    source: str = ""            # "atomic-red-team" | "propio" | "derivado"
    license: str = ""
    # Puerto/protocolo principal que toca (para validar contra el alcance).
    port: int | None = None

    @property
    def ref(self) -> str:
        return f"{self.id}@{self.version}"


# ---------------------------------------------------------------------------
# Entidades de resultado (persistidas en SQLite en fase 1).
# ---------------------------------------------------------------------------


@dataclass
class Run:
    """Una ejecucion concreta. Inmutable una vez cerrada."""

    run_id: str
    procedure_id: str
    procedure_version: str
    procedure_hash: str
    technique_id: str
    host: str
    user: str
    marker: str                 # el run_id inyectado para correlacionar en el SIEM
    command: str
    exercise: str
    scope_hash: str
    campaign: str = ""
    tenant: str = ""            # cliente/inquilino (multi-tenant, fase 5)
    started_at: datetime | None = None   # reloj del host
    ended_at: datetime | None = None
    clock_offset_seconds: float = 0.0     # desfase host vs orquestador
    exit_code: int | None = None
    stdout_hash: str = ""
    pid: int | None = None
    status: str = "created"      # created|preflight_denied|executed|cleaned|dirty|error|scored

    def to_row(self) -> dict[str, Any]:
        d = asdict(self)
        d["started_at"] = self.started_at.isoformat() if self.started_at else None
        d["ended_at"] = self.ended_at.isoformat() if self.ended_at else None
        return d


@dataclass
class Observation:
    """Una observacion del SIEM para un run. Una por SIEM y por pregunta."""

    run_id: str
    siem: str
    question: str               # "telemetry" | "alerts"
    query: str
    event_count: int
    evidence_ids: tuple[str, ...] = ()
    ingest_lag_seconds: float = 0.0


@dataclass
class DetectionHit:
    """Alerta normalizada desde notables o fired alerts."""

    run_id: str
    siem: str
    rule: str
    severity: str
    event_time: datetime | None
    alert_time: datetime | None
    host: str = ""
    user: str = ""


@dataclass
class Score:
    """Resultado puntuado de un run segun la rubrica."""

    run_id: str
    siem: str
    result: Result
    time_to_detection_seconds: float | None
    rubric_version: str
    explanation: str = ""


@dataclass(frozen=True)
class AdversaryProfile:
    """Perfil de adversario: organiza el catalogo por grupos de ATT&CK."""

    group_id: str               # id del grupo en ATT&CK (p.ej. G0016 APT29)
    name: str
    procedure_ids: tuple[str, ...]
    tactic_order: tuple[str, ...] = ()
    intel_sources: tuple[str, ...] = ()
