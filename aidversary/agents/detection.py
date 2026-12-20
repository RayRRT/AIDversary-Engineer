"""Agente de deteccion determinista (fase 3).

Para cada tecnica que quedo DESCUBIERTA (llego telemetria pero ninguna regla la
cubre) o SIN REGISTRAR, propone una regla de deteccion candidata a partir de la
telemetria esperada del procedimiento. Es la pieza que convierte un gap medido
en una propuesta accionable.

Clave anti-falsos-positivos: la consulta de telemetria lleva el marcador
(``"{marker}"``) para correlacionar un run concreto; una REGLA real no puede
depender de un marcador que en produccion no existe. Por eso el agente ELIMINA
el marcador y deja el comportamiento (EventCode + termino de la tecnica),
anadiendo una agregacion por host/usuario. La propuesta NO se despliega: queda
para revision humana y, en su caso, ``deploy_rule`` con aprobacion.
"""
from __future__ import annotations

import re

from ..coverage import CoverageReport
from ..models import Procedure
from .base import Agent, AgentProposal

# Import perezoso para no acoplar el agente al paquete de detecciones si no se usa.
try:  # pragma: no cover - solo para anotacion de tipos
    from ..detections import DetectionLibrary
except Exception:  # pragma: no cover
    DetectionLibrary = None  # type: ignore

_MARKER_TOKENS = ('"{marker}"', "{marker}", '"{host_ip}"', "{host_ip}")


def _strip_markers(spl: str) -> str:
    """Quita el marcador/host_ip de una consulta de telemetria para convertirla
    en una deteccion de comportamiento (no de un run concreto)."""
    out = spl
    for tok in _MARKER_TOKENS:
        out = out.replace(tok, "")
    # Resolver el indice a un comodin (en produccion lo fija el despliegue).
    out = out.replace("{index}", "*").replace("{host}", "")
    # Colapsar espacios repetidos que deja el borrado.
    return re.sub(r"\s{2,}", " ", out).strip()


def _candidate_spl(proc: Procedure) -> str | None:
    for exp in proc.telemetry or ():
        spl = exp.native_query.get("splunk")
        if spl:
            base = _strip_markers(spl)
            # Agregacion: una deteccion resume por host/usuario y cuenta eventos.
            return (f"{base} | stats count min(_time) as first_seen "
                    f"by host, user | where count > 0")
    return None


class DeterministicDetectionAgent(Agent):
    """Propone reglas SPL para los gaps de cobertura. Sin LLM, reproducible."""

    name = "detection-agent"
    role = "detection"

    def propose(
        self, report: CoverageReport, procedures: list[Procedure],
        library: "DetectionLibrary | None" = None,
    ) -> list[AgentProposal]:
        """Propone reglas para cada gap.

        Si se pasa una ``library`` de detecciones publicas (Sigma/ESCU ya
        convertidas al perfil del lab) y hay una regla publica para la tecnica,
        se prefiere esa (con su procedencia) sobre la auto-derivada, que es
        circular. Sin ``library`` el comportamiento es el de siempre.
        """
        by_tech: dict[str, Procedure] = {p.technique_id: p for p in procedures}
        # Tecnicas a cubrir: gap real (descubierto) o sin registrar.
        wanted = [
            c for c in report.cells
            if c.status == "descubierto" or c.result.value == "no_registrado"
        ]
        proposals: list[AgentProposal] = []
        seen: set[str] = set()
        for cell in sorted(wanted, key=lambda c: c.technique_id):
            if cell.technique_id in seen:
                continue
            seen.add(cell.technique_id)
            proc = by_tech.get(cell.technique_id)
            if proc is None:
                continue

            # Camino preferente: regla publica importada para esta tecnica.
            if library is not None:
                imported = library.for_technique(cell.technique_id)
                if imported:
                    best = imported[0]
                    proposals.append(AgentProposal(
                        kind="imported_rule",
                        title=f"Regla publica: {best.rule.title or best.rule.id}",
                        body=best.spl,
                        rationale=(
                            f"La tecnica {cell.technique_id} quedo '{cell.status}'. "
                            f"Existe una regla publica ({best.rule.source or 'sigma'}, "
                            f"nivel {best.rule.level or '?'}) convertida al perfil "
                            f"'{best.profile}' del lab. Se prefiere a una regla "
                            f"derivada de nuestra propia telemetria (que es circular)."
                        ),
                        technique_id=cell.technique_id,
                        metadata={"rule_name": best.rule.title or best.rule.id,
                                  "source": best.rule.source, "host": cell.host,
                                  "severity": best.rule.level or "medium",
                                  "sigma_id": best.rule.id},
                    ))
                    continue

            spl = _candidate_spl(proc)
            if not spl:
                continue
            existing = proc.expected_detections[0].rule_name if proc.expected_detections \
                else f"AIDV {proc.technique_id} (propuesta)"
            why = (
                f"La tecnica {cell.technique_id} quedo '{cell.status}' "
                f"(ultimo resultado: {cell.result.value}). Hay telemetria "
                f"({proc.telemetry[0].logsource if proc.telemetry else '?'} "
                f"EID {proc.telemetry[0].event_id if proc.telemetry else '?'}) "
                f"pero ninguna regla la convierte en alerta. Propuesta derivada "
                f"de la telemetria esperada, sin el marcador (que no existe en "
                f"produccion)."
            )
            proposals.append(AgentProposal(
                kind="detection_rule",
                title=f"Regla candidata: {existing}",
                body=spl,
                rationale=why,
                technique_id=cell.technique_id,
                metadata={"rule_name": existing, "host": cell.host,
                          "severity": "medium"},
            ))
        return proposals
