"""Deterministic SOC agent (phase 4).

Takes the correlated incidents and produces a triage: which incidents went
unnoticed (no technique alerted), which were detected and with what latency,
and a prioritization. Deterministic; same ``Agent`` seam as the others.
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
            title="SOC triage of correlated incidents",
            body=self.triage(incidents),
            rationale="Deterministic correlation by host and time window.",
        )]

    def triage(self, incidents: list[Incident]) -> str:
        silent = [i for i in incidents if not i.alerted]
        detected = [i for i in incidents if i.alerted]
        lines = [
            "# SOC triage",
            "",
            f"- Incidents: {len(incidents)}",
            f"- Detected (some alert): {len(detected)}",
            f"- **Silent (no alert): {len(silent)}**",
            "",
        ]
        if silent:
            lines += ["## Silent incidents (high priority)", ""]
            for inc in sorted(silent, key=lambda i: (-i.event_count, i.incident_id)):
                chain = " -> ".join(inc.techniques)
                lines.append(f"- {inc.incident_id} on {inc.host}: {chain} "
                             f"({inc.event_count} actions, 0 alerts)")
            lines.append("")
        if detected:
            lines += ["## Detected incidents", ""]
            for inc in sorted(detected, key=lambda i: i.incident_id):
                ttd = (f"{inc.first_ttd_seconds:.0f}s"
                       if inc.first_ttd_seconds is not None else "-")
                undet = len(inc.undetected_techniques)
                lines.append(
                    f"- {inc.incident_id} on {inc.host}: severity "
                    f"{inc.severity or '?'}, first detection {ttd}, "
                    f"{undet} chain techniques not alerted "
                    f"({', '.join(inc.rules) or 'no named rule'})")
            lines.append("")
        return "\n".join(lines)
