"""El seam de agentes (fase 3).

Principio rector del proyecto: *la IA decide QUE y explica POR QUE; el codigo
decide COMO y juzga SI*. Hasta fase 2 no habia agentes. Fase 3 introduce el
*seam*: una interfaz ``Agent`` y agentes DETERMINISTAS (sin LLM) que ocupan su
lugar. Asi el bucle puede invocar "un agente analista" o "un agente de
deteccion" sin que nada del nucleo dependa todavia de un modelo.

Cuando se enchufe un LLM (fase posterior, con tu aprobacion y una clave), sera
un ``LLMAgent`` que implemente la misma interfaz; sus propuestas seguiran pasando
por el guardarrail determinista, que es quien juzga SI. Un agente NUNCA despliega
una regla ni amplia el alcance por si mismo: solo *propone*.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class AgentProposal:
    """Lo que un agente PROPONE. No se aplica solo: requiere aprobacion/guardarrail."""

    kind: str                         # "detection_rule" | "narrative" | ...
    title: str
    body: str                         # SPL propuesto, texto del informe, etc.
    rationale: str                    # el "por que", en claro y auditable
    technique_id: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    requires_approval: bool = True    # siempre: un agente nunca ejecuta su propuesta


class Agent(ABC):
    """Interfaz comun de los agentes. Deterministas en fase 3; un LLMAgent la
    implementaria igual mas adelante."""

    name: str = "agent"
    role: str = "base"

    @abstractmethod
    def propose(self, *args, **kwargs) -> list[AgentProposal]:
        """Devuelve propuestas (nunca las aplica)."""


class LLMAgent(Agent):
    """Seam para un agente respaldado por un LLM (no cableado en esta fase).

    Se inyectaria un ``client`` con ``complete(prompt) -> str``. Sin cliente,
    cualquier uso falla a proposito: no hay IA en el nucleo hasta que se decida
    enchufarla con clave y aprobacion.
    """

    def __init__(self, client: Any = None, model: str = "") -> None:
        self.client = client
        self.model = model

    def complete(self, prompt: str) -> str:  # pragma: no cover - seam
        if self.client is None:
            raise NotImplementedError(
                "LLMAgent es un seam: inyecta un cliente de modelo para usarlo. "
                "El nucleo no depende de ningun LLM todavia."
            )
        return self.client.complete(prompt)

    def propose(self, *args, **kwargs):  # pragma: no cover - seam
        raise NotImplementedError("Implementa propose() al cablear el LLM.")
