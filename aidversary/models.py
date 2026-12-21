"""Core data models.

Entities aligned with the architecture proposal (section "Results and coverage
data model"): Technique, Procedure, Run, Observation, DetectionHit, Score. The
loop's auxiliary types also live here: the planner's facts, the telemetry
expectations and the risk levels.

Everything is deterministic and serializable. Nothing in this module depends on
AI or external connectors.
"""
from __future__ import annotations

import enum
from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import Any


class RiskLevel(enum.IntEnum):
    """Risk level of a procedure (R0 to R4).

    It is an IntEnum on purpose: the guardrail compares with <= against the
    maximum allowed by the scope.
    """

    R0 = 0  # Read-only: SIEM queries, reading events, analyst work.
    R1 = 1  # Low: discovery and enumeration, benign execution.
    R2 = 2  # Medium: reversible persistence, scheduled tasks, logging.
    R3 = 3  # High: credential dumping, lateral movement, actions on the DC.
    R4 = 4  # Critical: destructive or changes to the domain identity.

    @classmethod
    def parse(cls, value: "str | int | RiskLevel") -> "RiskLevel":
        if isinstance(value, RiskLevel):
            return value
        if isinstance(value, int):
            return cls(value)
        text = str(value).strip().upper()
        if text.startswith("R"):
            text = text[1:]
        return cls(int(text))


class Result(enum.Enum):
    """Rubric result scale, best to worst, plus 'not measured'.

    The scale order is in ``SCALE`` (scoring.py). ``NOT_MEASURED`` and ``ERROR``
    do not count toward coverage.
    """

    BLOCKED = "blocked"        # The control blocked execution (EDR, AppLocker).
    ALERTED = "alerted"         # There is an alert or notable in the run window.
    DETECTED = "detected"       # A rule matches when tested, but it did not alert.
    LOGGED = "logged"        # The expected telemetry arrived; no rule covers it.
    NOT_LOGGED = "not_logged"  # The expected telemetry did not arrive.
    ERROR = "error"              # Execution or SIEM failure; does not count.
    NOT_MEASURED = "not_measured"   # Could not be measured; does not count as a failure.


@dataclass(frozen=True)
class Fact:
    """A fact in the exercise state, for the planner.

    Examples: ``Fact("initial_access", ("evildev",))``,
    ``Fact("credential", ("evilcorp", "jdoe"))``. It is immutable and hashable so
    it can form the state set.
    """

    predicate: str
    args: tuple[str, ...] = ()

    def __str__(self) -> str:
        return f"{self.predicate}({', '.join(self.args)})"

    @classmethod
    def parse(cls, text: str) -> "Fact":
        text = text.strip()
        if "(" not in text:
            return cls(text, ())
        name, _, rest = text.partition("(")
        rest = rest.rstrip(")")
        args = tuple(a.strip() for a in rest.split(",") if a.strip()) if rest.strip() else ()
        return cls(name.strip(), args)


@dataclass(frozen=True)
class TelemetryExpectation:
    """What telemetry should be visible if the procedure ran.

    In the architecture, expectations are written in Sigma and pySigma
    translates them. In phase 1 we store a minimal normalized form plus,
    optionally, a native per-SIEM query that takes priority (key = SIEM name,
    e.g. "splunk").
    """

    description: str
    logsource: str                       # e.g. "sysmon" or "security"
    event_id: int | None = None          # e.g. 1 (Sysmon ProcessCreate), 4688
    # Indicators that must appear in the event (in CIM or normalized fields).
    indicators: tuple[str, ...] = ()
    native_query: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class ExpectedDetection:
    """A detection expected to exist (a known rule) for this technique."""

    rule_name: str
    technique_id: str
    description: str = ""


@dataclass(frozen=True)
class Technique:
    """ATT&CK technique. Loaded from MITRE's official STIX; version pinned."""

    attack_id: str              # e.g. "T1558.003"
    name: str
    tactics: tuple[str, ...]
    attack_version: str = ""


@dataclass(frozen=True)
class Condition:
    """A conditional gate on an earlier technique's detection outcome.

    ``kind`` is 'alerted' (run only if that technique WAS detected: alerted or
    blocked) or 'not_alerted' (run only once it was measured and NOT detected).
    Lets an authored plan branch on coverage — deterministically, no LLM."""

    kind: str          # "alerted" | "not_alerted"
    technique_id: str


@dataclass(frozen=True)
class Procedure:
    """A catalog procedure.

    Compatible in spirit with Atomic Red Team (YAML) plus the architecture's own
    fields: preconditions/effects for chaining, risk level, cleanup and its
    verification, telemetry expectations and expected detections. Versioned in
    git; each run stores id, version and hash.
    """

    id: str                     # internal procedure id (stable)
    version: str                # semantic version
    technique_id: str           # T####[.###]
    tactics: tuple[str, ...]
    name: str
    description: str
    platform: str               # "windows" | "linux" | ...
    executor: str               # "powershell" | "cmd" | "sh" | ...
    command: str                # command; may carry {marker} and {param} parameters
    cleanup: str = ""           # cleanup step
    cleanup_verify: str = ""    # verification that cleanup left no residue
    risk: RiskLevel = RiskLevel.R1
    # State model: which facts it needs and which it produces.
    requires: tuple[Fact, ...] = ()
    provides: tuple[Fact, ...] = ()
    # Optional conditional gates on earlier techniques' detection outcomes.
    conditions: tuple[Condition, ...] = ()
    parameters: dict[str, str] = field(default_factory=dict)
    telemetry: tuple[TelemetryExpectation, ...] = ()
    expected_detections: tuple[ExpectedDetection, ...] = ()
    source: str = ""            # "atomic-red-team" | "own" | "derivado"
    license: str = ""
    # Main port/protocol it touches (to validate against the scope).
    port: int | None = None

    @property
    def ref(self) -> str:
        return f"{self.id}@{self.version}"


# ---------------------------------------------------------------------------
# Result entities (persisted in SQLite in phase 1).
# ---------------------------------------------------------------------------


@dataclass
class Run:
    """A concrete execution. Immutable once closed."""

    run_id: str
    procedure_id: str
    procedure_version: str
    procedure_hash: str
    technique_id: str
    host: str
    user: str
    marker: str                 # the run_id injected to correlate in the SIEM
    command: str
    exercise: str
    scope_hash: str
    campaign: str = ""
    tenant: str = ""            # client/tenant (multi-tenant, phase 5)
    started_at: datetime | None = None   # host clock
    ended_at: datetime | None = None
    clock_offset_seconds: float = 0.0     # host vs orchestrator offset
    exit_code: int | None = None
    stdout_hash: str = ""
    pid: int | None = None
    status: str = "created"      # created|preflight_denied|executed|cleaned|dirty|error|scored

    def to_row(self) -> dict[str, Any]:
        d = asdict(self)
        d["started_at"] = self.started_at.isoformat() if self.started_at else None
        d["ended_at"] = self.ended_at.isoformat() if self.ended_at else None
        return d


@dataclass
class Observation:
    """A SIEM observation for a run. One per SIEM and per question."""

    run_id: str
    siem: str
    question: str               # "telemetry" | "alerts"
    query: str
    event_count: int
    evidence_ids: tuple[str, ...] = ()
    ingest_lag_seconds: float = 0.0


@dataclass
class DetectionHit:
    """Alert normalized from notables or fired alerts."""

    run_id: str
    siem: str
    rule: str
    severity: str
    event_time: datetime | None
    alert_time: datetime | None
    host: str = ""
    user: str = ""


@dataclass
class Score:
    """A run's scored result according to the rubric."""

    run_id: str
    siem: str
    result: Result
    time_to_detection_seconds: float | None
    rubric_version: str
    explanation: str = ""


@dataclass(frozen=True)
class AdversaryProfile:
    """Adversary profile: organizes the catalog by ATT&CK groups."""

    group_id: str               # ATT&CK group id (e.g. G0016 APT29)
    name: str
    procedure_ids: tuple[str, ...]
    tactic_order: tuple[str, ...] = ()
    intel_sources: tuple[str, ...] = ()
