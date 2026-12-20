"""Agente analista determinista (fase 3).

Redacta un informe en Markdown a partir de la cobertura y los resultados de una
campana: estado general, mejores/peores tiempos hasta deteccion, gaps y una
recomendacion priorizada. Es determinista (mismas entradas, mismo texto) para
que dos semanas sean comparables. No usa LLM; cuando se enchufe uno, producira
el mismo tipo de ``AgentProposal`` (kind='narrative').
"""
from __future__ import annotations

from ..coverage import CoverageReport
from .base import Agent, AgentProposal


class DeterministicAnalystAgent(Agent):
    name = "analyst-agent"
    role = "analyst"

    def propose(self, report: CoverageReport) -> list[AgentProposal]:
        return [AgentProposal(
            kind="narrative",
            title=f"Informe de cobertura — {report.exercise}",
            body=self.narrative(report),
            rationale="Resumen determinista derivado de los runs y la cobertura.",
        )]

    def narrative(self, report: CoverageReport) -> str:
        pct = round(report.coverage_ratio * 100)
        lines = [
            f"# Informe de cobertura — {report.exercise}",
            "",
            f"- Generado: {report.generated_at.isoformat(timespec='seconds')}",
            f"- Validez (TTL): {report.ttl_days} dias",
            f"- Cobertura vigente: **{pct}%** "
            f"({report.covered}/{report.total} celdas cubiertas)",
            f"- Expiradas (re-probar): {report.expired}",
            f"- Gaps reales (telemetria sin regla): {report.gaps}",
            "",
        ]

        # Tiempos hasta deteccion de lo cubierto.
        ttds = [(c.technique_id, c.time_to_detection_seconds)
                for c in report.cells
                if c.covered and c.time_to_detection_seconds is not None]
        if ttds:
            ttds.sort(key=lambda x: x[1])
            fastest = ttds[0]
            slowest = ttds[-1]
            avg = sum(t for _, t in ttds) / len(ttds)
            lines += [
                "## Tiempos hasta deteccion",
                "",
                f"- Mas rapida: {fastest[0]} en {fastest[1]:.0f}s",
                f"- Mas lenta: {slowest[0]} en {slowest[1]:.0f}s",
                f"- Media: {avg:.0f}s",
                "",
            ]

        # Gaps y expiradas, lo que hay que atacar primero.
        stale = report.stale_cells()
        if stale:
            lines += ["## Pendiente de atencion (prioridad)", ""]
            for c in stale:
                motivo = ("caducada, re-probar" if c.status == "expirado"
                          else "sin deteccion, proponer regla")
                lines.append(f"- **{c.technique_id}** en {c.host}: {motivo} "
                             f"(ultimo: {c.result.value})")
            lines.append("")

        # Recomendacion.
        if report.gaps:
            lines += [
                "## Recomendacion",
                "",
                f"Hay {report.gaps} tecnicas con telemetria pero sin deteccion. "
                "El agente de deteccion puede proponer reglas candidatas (ver "
                "`aidversary detect propose`); revisa y, si procede, despliegalas "
                "con aprobacion. Prioriza por tactica de mayor impacto.",
                "",
            ]
        else:
            lines += ["## Recomendacion", "",
                      "Sin gaps abiertos. Mantener la vigilancia de caducidades.", ""]
        return "\n".join(lines)
