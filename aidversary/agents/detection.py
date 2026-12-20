"""Deterministic detection agent (phase 3).

For each technique that was left UNCOVERED (telemetry arrived but no rule
covers it) or UNLOGGED, it proposes a candidate detection rule from the
procedure's expected telemetry. It is the piece that turns a measured gap
into an actionable proposal.

Anti-false-positive key: the telemetry query carries the marker
(``"{marker}"``) to correlate a specific run; a real RULE cannot
depend on a marker that does not exist in production. That is why the agent REMOVES
the marker and keeps the behavior (EventCode + the technique's term),
adding an aggregation by host/user. The proposal is NOT deployed: it is left
for human review and, where appropriate, ``deploy_rule`` with approval.
"""
from __future__ import annotations

import re

from ..coverage import CoverageReport
from ..models import Procedure
from .base import Agent, AgentProposal

# Lazy import so as not to couple the agent to the detections package if it is not used.
try:  # pragma: no cover - only for type annotation
    from ..detections import DetectionLibrary
except Exception:  # pragma: no cover
    DetectionLibrary = None  # type: ignore

_MARKER_TOKENS = ('"{marker}"', "{marker}", '"{host_ip}"', "{host_ip}")


def _strip_markers(spl: str) -> str:
    """Remove the marker/host_ip from a telemetry query to turn it
    into a behavior detection (not of a specific run)."""
    out = spl
    for tok in _MARKER_TOKENS:
        out = out.replace(tok, "")
    # Resolve the index to a wildcard (in production the deployment sets it).
    out = out.replace("{index}", "*").replace("{host}", "")
    # Collapse repeated spaces left by the removal.
    return re.sub(r"\s{2,}", " ", out).strip()


def _candidate_spl(proc: Procedure) -> str | None:
    for exp in proc.telemetry or ():
        spl = exp.native_query.get("splunk")
        if spl:
            base = _strip_markers(spl)
            # Aggregation: a detection summarizes by host/user and counts events.
            return (f"{base} | stats count min(_time) as first_seen "
                    f"by host, user | where count > 0")
    return None


class DeterministicDetectionAgent(Agent):
    """Propose SPL rules for coverage gaps. No LLM, reproducible."""

    name = "detection-agent"
    role = "detection"

    def propose(
        self, report: CoverageReport, procedures: list[Procedure],
        library: "DetectionLibrary | None" = None,
    ) -> list[AgentProposal]:
        """Propose rules for each gap.

        If a ``library`` of public detections (Sigma/ESCU already
        converted to the lab profile) is passed and there is a public rule for the technique,
        that one is preferred (with its provenance) over the auto-derived one, which is
        circular. Without ``library`` the behavior is the usual one.
        """
        by_tech: dict[str, Procedure] = {p.technique_id: p for p in procedures}
        # Techniques to cover: real gap (uncovered) or unlogged.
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

            # Preferred path: public rule imported for this technique.
            if library is not None:
                imported = library.for_technique(cell.technique_id)
                if imported:
                    best = imported[0]
                    proposals.append(AgentProposal(
                        kind="imported_rule",
                        title=f"Public rule: {best.rule.title or best.rule.id}",
                        body=best.spl,
                        rationale=(
                            f"Technique {cell.technique_id} was left '{cell.status}'. "
                            f"There is a public rule ({best.rule.source or 'sigma'}, "
                            f"level {best.rule.level or '?'}) converted to the "
                            f"'{best.profile}' lab profile. It is preferred over a rule "
                            f"derived from our own telemetry (which is circular)."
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
                else f"AIDV {proc.technique_id} (proposal)"
            why = (
                f"Technique {cell.technique_id} was left '{cell.status}' "
                f"(last result: {cell.result.value}). There is telemetry "
                f"({proc.telemetry[0].logsource if proc.telemetry else '?'} "
                f"EID {proc.telemetry[0].event_id if proc.telemetry else '?'}) "
                f"but no rule turns it into an alert. Proposal derived "
                f"from the expected telemetry, without the marker (which does not exist in "
                f"production)."
            )
            proposals.append(AgentProposal(
                kind="detection_rule",
                title=f"Candidate rule: {existing}",
                body=spl,
                rationale=why,
                technique_id=cell.technique_id,
                metadata={"rule_name": existing, "host": cell.host,
                          "severity": "medium"},
            ))
        return proposals
