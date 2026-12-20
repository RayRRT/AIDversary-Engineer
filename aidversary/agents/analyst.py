"""Deterministic analyst agent (phase 3).

Writes a Markdown report from the coverage and results of a
campaign: overall status, best/worst times to detection, gaps and a
prioritized recommendation. It is deterministic (same inputs, same text) so
that two weeks are comparable. It uses no LLM; when one is plugged in, it will produce
the same kind of ``AgentProposal`` (kind='narrative').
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
            title=f"Coverage report - {report.exercise}",
            body=self.narrative(report),
            rationale="Deterministic summary derived from the runs and coverage.",
        )]

    def narrative(self, report: CoverageReport) -> str:
        pct = round(report.coverage_ratio * 100)
        lines = [
            f"# Coverage report - {report.exercise}",
            "",
            f"- Generated: {report.generated_at.isoformat(timespec='seconds')}",
            f"- Validity (TTL): {report.ttl_days} days",
            f"- Current coverage: **{pct}%** "
            f"({report.covered}/{report.total} cells covered)",
            f"- Expired (re-test): {report.expired}",
            f"- Real gaps (telemetry without a rule): {report.gaps}",
            "",
        ]

        # Times to detection of what is covered.
        ttds = [(c.technique_id, c.time_to_detection_seconds)
                for c in report.cells
                if c.covered and c.time_to_detection_seconds is not None]
        if ttds:
            ttds.sort(key=lambda x: x[1])
            fastest = ttds[0]
            slowest = ttds[-1]
            avg = sum(t for _, t in ttds) / len(ttds)
            lines += [
                "## Times to detection",
                "",
                f"- Fastest: {fastest[0]} in {fastest[1]:.0f}s",
                f"- Slowest: {slowest[0]} in {slowest[1]:.0f}s",
                f"- Average: {avg:.0f}s",
                "",
            ]

        # Gaps and expired ones, what must be tackled first.
        stale = report.stale_cells()
        if stale:
            lines += ["## Pending attention (priority)", ""]
            for c in stale:
                motivo = ("expired, re-test" if c.status == "expirado"
                          else "no detection, propose a rule")
                lines.append(f"- **{c.technique_id}** on {c.host}: {motivo} "
                             f"(last: {c.result.value})")
            lines.append("")

        # Recommendation.
        if report.gaps:
            lines += [
                "## Recommendation",
                "",
                f"There are {report.gaps} techniques with telemetry but no detection. "
                "The detection agent can propose candidate rules (see "
                "`aidversary detect propose`); review and, if appropriate, deploy them "
                "with approval. Prioritize by the highest-impact tactic.",
                "",
            ]
        else:
            lines += ["## Recommendation", "",
                      "No open gaps. Keep watching for expirations.", ""]
        return "\n".join(lines)
