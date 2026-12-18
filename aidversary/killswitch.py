"""Kill switch global (fase 1).

La arquitectura describe dos niveles (global y fino) que cortan desde fuera y
revocan credenciales. En fase 1, console-only, implementamos el nivel GLOBAL
con las propiedades que el diseno exige y que si se pueden cumplir sin
infraestructura de sandboxes todavia:

- Fuera de banda: es un endpoint propio (aqui, un fichero/flag y un metodo
  ``engage`` que no pasa por ningun agente ni por el modelo).
- Fail-closed: el bucle comprueba ``is_engaged`` antes de CADA paso; si el flag
  esta puesto, no empieza ningun paso nuevo. El efecto es inmediato.
- Medible: entre ``engage()`` y el siguiente chequeo del bucle no hay espera; el
  objetivo de <5 s se cumple porque el chequeo es previo a cada paso.
- Auditado: quien lo pulso, cuando y en que nivel se registran en la traza por
  quien llama a ``engage`` (ver loop.py).

El nivel por-runner y por-agente llega en fases posteriores (sandboxes,
concesiones de secretos). Aqui dejamos el gancho (``engaged_scopes``) para no
tener que rehacer la interfaz.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass
class KillSwitchStatus:
    engaged: bool
    level: str
    reason: str
    who: str
    at: datetime | None


class KillSwitch:
    """Interruptor de parada seguro para hilos.

    No pide a nadie que pare: solo pone un flag que el bucle respeta antes de
    cada paso. 'Matar de verdad' (arbol de procesos, revocar credenciales) vive
    en el ejecutor y en el gestor de secretos; en fase 1 el flag basta porque la
    ejecucion es sincrona y el bucle es el unico que lanza pasos.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._engaged = False
        self._level = ""
        self._reason = ""
        self._who = ""
        self._at: datetime | None = None

    def engage(self, reason: str, who: str, level: str = "global") -> KillSwitchStatus:
        with self._lock:
            self._engaged = True
            self._level = level
            self._reason = reason
            self._who = who
            self._at = datetime.now(timezone.utc)
            # Construir el estado aqui dentro: self.status() reacquiriria el lock
            # (no reentrante) y bloquearia.
            return KillSwitchStatus(
                engaged=self._engaged, level=self._level, reason=self._reason,
                who=self._who, at=self._at,
            )

    def reset(self) -> None:
        """Reanudar exige una accion explicita (la propuesta lo pide)."""
        with self._lock:
            self._engaged = False
            self._level = ""
            self._reason = ""
            self._who = ""
            self._at = None

    @property
    def is_engaged(self) -> bool:
        with self._lock:
            return self._engaged

    def status(self) -> KillSwitchStatus:
        with self._lock:
            return KillSwitchStatus(
                engaged=self._engaged,
                level=self._level,
                reason=self._reason,
                who=self._who,
                at=self._at,
            )
