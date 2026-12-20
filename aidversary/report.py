"""Campaign report (phase 4).

Assembles in Markdown the full picture of an exercise: coverage with expiry
(analyst), correlated incidents (SOC) and rules proposed for the gaps
(detection). Brings together the work of the three deterministic agents in a single
document, ready to attach. The HTML dashboard (phase 2) is the visual version.
"""
from __future__ import annotations

from datetime import datetime

from .agents import (
    DeterministicAnalystAgent,
    DeterministicDetectionAgent,
    DeterministicSOCAgent,
)
from .correlate import CorrelationEvent, correlate
from .coverage import CoverageReport
from .models import Procedure


def _events_from_rows(rows: list[dict]) -> list[CorrelationEvent]:
    out = []
    for r in rows:
        t = r.get("started_at")
        if isinstance(t, str) and t:
            t = datetime.fromisoformat(t)
        if not isinstance(t, datetime):
            continue
        out.append(CorrelationEvent(
            host=r["host"], technique_id=r["technique_id"], time=t,
            result=r.get("result", ""), alerted=bool(r.get("alerted")),
            rule=r.get("rule", ""), severity=r.get("severity", ""),
            time_to_detection_seconds=r.get("ttd"),
        ))
    return out


def build_campaign_report(
    *,
    report: CoverageReport,
    correlation_rows: list[dict],
    procedures: list[Procedure],
    gap_seconds: float = 900.0,
) -> str:
    """Return the campaign report in Markdown."""
    analyst = DeterministicAnalystAgent().narrative(report)
    incidents = correlate(_events_from_rows(correlation_rows), gap_seconds=gap_seconds)
    soc = DeterministicSOCAgent().triage(incidents)
    proposals = DeterministicDetectionAgent().propose(report, procedures)

    parts = [analyst, "", "---", "", soc, "", "---", ""]
    parts.append("# Proposed detection rules (require approval)\n")
    if not proposals:
        parts.append("No gaps: no rules to propose.\n")
    for pr in proposals:
        parts.append(f"## {pr.title} [{pr.technique_id}]")
        parts.append(f"_{pr.rationale}_\n")
        parts.append("```spl")
        parts.append(pr.body)
        parts.append("```\n")
    return "\n".join(parts)
