"""Agente SOC determinista (fase 4).

Toma los incidentes correlacionados y produce un triaje: que incidentes pasaron
desapercibidos (ninguna tecnica alerto), cuales se detectaron y con que latencia,
y una priorizacion. Determinista; mismo seam ``Agent`` que los demas.
"""
from __future__ import annotations

from ..correlate import Incident
from .base import Agent, AgentProposal


class DeterministicSOCAgent(Agent):
    name = "soc-agent"
    role = "soc"

    def propose(self, incidents: list[Incident]) -> list[AgentProposal]:
        return [AgentProposal(
            kind="soc_summary",
            title="Triaje SOC de incidentes correlacionados",
            body=self.triage(incidents),
            rationale="Correlacion determinista por host y ventana temporal.",
        )]

    def triage(self, incidents: list[Incident]) -> str:
        silent = [i for i in incidents if not i.alerted]
        detected = [i for i in incidents if i.alerted]
        lines = [
            "# Triaje SOC",
            "",
            f"- Incidentes: {len(incidents)}",
            f"- Detectados (alguna alerta): {len(detected)}",
            f"- **Silenciosos (ninguna alerta): {len(silent)}**",
            "",
        ]
        if silent:
            lines += ["## Incidentes silenciosos (prioridad alta)", ""]
            for inc in sorted(silent, key=lambda i: (-i.event_count, i.incident_id)):
                chain = " -> ".join(inc.techniques)
                lines.append(f"- {inc.incident_id} en {inc.host}: {chain} "
                             f"({inc.event_count} acciones, 0 alertas)")
            lines.append("")
        if detected:
            lines += ["## Incidentes detectados", ""]
            for inc in sorted(detected, key=lambda i: i.incident_id):
                ttd = (f"{inc.first_ttd_seconds:.0f}s"
                       if inc.first_ttd_seconds is not None else "-")
                undet = len(inc.undetected_techniques)
                lines.append(
                    f"- {inc.incident_id} en {inc.host}: severidad "
                    f"{inc.severity or '?'}, primera deteccion {ttd}, "
                    f"{undet} tecnicas de la cadena sin alertar "
                    f"({', '.join(inc.rules) or 'sin regla nombrada'})")
            lines.append("")
        return "\n".join(lines)
