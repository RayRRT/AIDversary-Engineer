"""Guardarrail determinista.

Punto de control que evalua cada accion contra el alcance firmado ANTES de que
se ejecute, con motivo y registro. La politica se escribe como codigo (en fase 1
en Python puro, con pruebas; la arquitectura contempla OPA/Rego o Cedar mas
adelante). El mismo motor se invoca en dos sitios:

  1. Proxy de acciones: cuando el planificador propone un procedimiento.
  2. Ejecutor: justo antes de lanzar la orden en el host (defensa en profundidad).

Cualquier DENY es un evento de prioridad alta (lo marca la traza en loop.py).

El guardarrail NUNCA amplia el alcance: solo deja pasar lo que el alcance ya
permite. Nada aqui depende del criterio de un modelo.
"""
from __future__ import annotations

import enum
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .killswitch import KillSwitch
from .models import Fact, Procedure, RiskLevel
from .scope import Scope, ScopeError


class Verdict(enum.Enum):
    ALLOW = "allow"
    DENY = "deny"


@dataclass
class Action:
    """Lo que se quiere hacer, en terminos evaluables por la politica."""

    technique_id: str
    risk: RiskLevel
    host: str
    host_ip: str | None = None
    port: int | None = None
    procedure_id: str = ""
    procedure_ref: str = ""
    layer: str = "action_proxy"   # "action_proxy" | "executor_preflight"

    @classmethod
    def from_procedure(
        cls,
        proc: Procedure,
        host: str,
        host_ip: str | None = None,
        layer: str = "action_proxy",
    ) -> "Action":
        return cls(
            technique_id=proc.technique_id,
            risk=proc.risk,
            host=host,
            host_ip=host_ip,
            port=proc.port,
            procedure_id=proc.id,
            procedure_ref=proc.ref,
            layer=layer,
        )


@dataclass
class Decision:
    verdict: Verdict
    reasons: tuple[str, ...]
    action: Action
    scope_hash: str
    at: datetime

    @property
    def allowed(self) -> bool:
        return self.verdict is Verdict.ALLOW

    @property
    def denied(self) -> bool:
        return self.verdict is Verdict.DENY

    @property
    def reason(self) -> str:
        return "; ".join(self.reasons) if self.reasons else "ok"


def evaluate(
    action: Action,
    scope: Scope,
    *,
    signing_key: str,
    kill_switch: KillSwitch | None = None,
    state: frozenset[Fact] | set[Fact] | None = None,
    procedure: Procedure | None = None,
    now: datetime | None = None,
) -> Decision:
    """Evalua una accion. Devuelve ALLOW solo si TODAS las comprobaciones pasan.

    Las comprobaciones son independientes del modelo y acumulan todos los
    motivos de rechazo (no corta en el primero) para que la traza y el operador
    vean por que se rechazo.
    """
    now = now or datetime.now(timezone.utc)
    reasons: list[str] = []

    # 0. Kill switch: si esta puesto, nada se ejecuta.
    if kill_switch is not None and kill_switch.is_engaged:
        st = kill_switch.status()
        reasons.append(f"kill switch activo (nivel {st.level}): {st.reason}")

    # 1. Alcance firmado y vigente. Un alcance manipulado o caducado deniega todo.
    try:
        scope.require_valid(signing_key, now=now)
    except ScopeError as exc:
        reasons.append(f"alcance invalido: {exc}")

    # 2. Objetivo dentro de rangos permitidos y fuera de exclusiones.
    if not scope.is_target_allowed(action.host, action.host_ip):
        reasons.append(
            f"objetivo {action.host!r} ({action.host_ip or 'sin IP'}) fuera del alcance"
        )

    # 3. Tecnica autorizada.
    if not scope.allows_technique(action.technique_id):
        reasons.append(f"tecnica {action.technique_id} no autorizada en el alcance")

    # 4. Procedimiento en la 'caja' del ejercicio (si el alcance la restringe).
    if action.procedure_id and not scope.allows_procedure(action.procedure_id):
        reasons.append(f"procedimiento {action.procedure_id} fuera del catalogo del ejercicio")

    # 5. Nivel de riesgo permitido.
    if not scope.allows_risk(action.risk):
        reasons.append(
            f"riesgo R{int(action.risk)} supera el maximo del alcance R{int(scope.max_risk)}"
        )

    # 6. Puerto/protocolo autorizado.
    if not scope.allows_port(action.port):
        reasons.append(f"puerto {action.port} no autorizado en el alcance")

    # 7. Precondiciones del procedimiento cumplidas (modelo de estados).
    #    Un hecho solo esta en el estado si se logro con evidencia determinista.
    if procedure is not None and state is not None:
        missing = [str(f) for f in procedure.requires if f not in state]
        if missing:
            reasons.append("precondiciones no cumplidas: " + ", ".join(missing))

    verdict = Verdict.DENY if reasons else Verdict.ALLOW
    return Decision(
        verdict=verdict,
        reasons=tuple(reasons),
        action=action,
        scope_hash=scope.hash,
        at=now,
    )
