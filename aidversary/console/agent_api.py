"""The propose-only agent layer: deterministic agents + optional Claude backing.

Guiding principle: the deterministic agents are always the default and the
ground truth. When the operator selects a Claude model, the deterministic agent
runs first and its output is handed to Claude as the ONLY source of facts, so
the model reformats / prioritizes but cannot invent detections. The core never
calls an LLM; this stays in the propose layer, behind the signed-scope guardrail.
"""
from __future__ import annotations

from datetime import datetime

from ..config import Config
from ..coverage import DEFAULT_TTL_DAYS, build_report
from ..store import Store
from . import settings

AVAILABLE_MODELS = ["claude-haiku-5-5", "claude-sonnet-5-5", "claude-opus-5-5"]

LLM_SYSTEM = {
    "narrative": (
        "You are a senior purple-team analyst. Using ONLY the deterministic findings "
        "provided, write a crisp executive coverage summary with prioritized actions. "
        "Do not invent techniques, rules, numbers or detections. Markdown, concise."
    ),
    "detect": (
        "You are a detection engineer. The deterministic engine already proposed the "
        "candidate rules below. Prioritize them, flag false-positive risk and suggest "
        "tuning. Propose only — never state a rule is deployed. Invent no telemetry. Markdown."
    ),
    "soc": (
        "You are a SOC lead triaging the incidents below. Summarize, prioritize by "
        "severity and recommend next actions, using ONLY what is provided. Markdown, concise."
    ),
    "nextscope": (
        "You are a purple-team lead planning the next engagement. From the gap list "
        "below, propose a focused next scope: which techniques to run next and why, "
        "ordered by impact. Use ONLY the techniques listed; invent none. Make clear it "
        "is a proposal to be signed before running. Markdown, concise."
    ),
}


def coverage_report(config: Config, exercise: str, db_path: str | None = None):
    store = Store(db_path or config.db_path)
    rows = store.latest_results(exercise)
    report = build_report(rows, exercise=exercise, ttl_days=DEFAULT_TTL_DAYS)
    return store, report


def agent_narrative(config: Config, exercise: str, db_path: str | None = None) -> str:
    from ..agents import DeterministicAnalystAgent
    store, report = coverage_report(config, exercise, db_path)
    try:
        return DeterministicAnalystAgent().narrative(report)
    finally:
        store.close()


def agent_detect(config: Config, exercise: str, db_path: str | None = None) -> str:
    from ..agents import DeterministicDetectionAgent
    from ..catalog import load_catalog
    store, report = coverage_report(config, exercise, db_path)
    try:
        procs = [p for (p, _h) in load_catalog(settings.CATALOG_DIR).values()]
        proposals = DeterministicDetectionAgent().propose(report, procs, library=None)
        if not proposals:
            return "No gaps to cover: no rules to propose."
        lines = []
        for pr in proposals:
            origin = ("imported public rule" if pr.kind == "imported_rule"
                      else "derived from telemetry")
            lines.append(f"### {pr.title}  [{pr.technique_id}]  ({origin}; requires approval)")
            lines.append(f"because: {pr.rationale}")
            lines.append(f"Proposed SPL:\n  {pr.body}\n")
        return "\n".join(lines)
    finally:
        store.close()


def agent_soc(config: Config, exercise: str, db_path: str | None = None) -> str:
    from ..agents import DeterministicSOCAgent
    from ..correlate import CorrelationEvent, correlate
    store, _report = coverage_report(config, exercise, db_path)
    try:
        events = []
        for r in store.correlation_events(exercise):
            t = r.get("started_at")
            if isinstance(t, str) and t:
                events.append(CorrelationEvent(
                    host=r["host"], technique_id=r["technique_id"],
                    time=datetime.fromisoformat(t), result=r["result"],
                    alerted=bool(r["alerted"]), rule=r["rule"],
                    severity=r["severity"], time_to_detection_seconds=r["ttd"]))
        incidents = correlate(events, gap_seconds=900.0)
        return DeterministicSOCAgent().triage(incidents)
    finally:
        store.close()


def agent_nextscope(config: Config, exercise: str, db_path: str | None = None) -> str:
    """Propose the NEXT engagement: prioritize techniques not currently covered
    (gaps first, then expired). A proposal only — author it in Build and sign."""
    store, report = coverage_report(config, exercise, db_path)
    try:
        focus: list[str] = []
        for c in report.stale_cells():
            if c.technique_id not in focus:
                focus.append(c.technique_id)
        lines = [f"# Proposed next engagement — {exercise}", ""]
        if focus:
            lines += [
                f"Focus the next run on the {len(focus)} technique(s) not currently covered "
                "(real gaps first, then expired re-tests):", "",
            ]
            lines += [f"- {t}" for t in focus]
        else:
            lines += ["No open gaps. Rotate techniques, raise difficulty, or re-test for drift.", ""]
        lines += [
            "",
            "Rationale: close measured gaps before widening scope, so each run moves "
            "the burndown. Author this as a scope in **Build**, sign it, then run.",
        ]
        return "\n".join(lines)
    finally:
        store.close()


AGENTS = {
    "narrative": agent_narrative, "detect": agent_detect,
    "soc": agent_soc, "nextscope": agent_nextscope,
}


def llm_state(config: Config) -> dict:
    return {
        "available": config.llm.available,
        "default_model": config.llm.model,
        "models": AVAILABLE_MODELS,
        "max_tokens": config.llm.max_tokens,
        "max_calls": config.llm.max_calls,
    }


def make_claude_client(config: Config, model: str):
    from ..llm import ClaudeClient
    return ClaudeClient(
        config.llm.api_key, model or config.llm.model,
        max_tokens=config.llm.max_tokens, max_calls=config.llm.max_calls,
        url=config.llm.base_url,
    )


def agent_llm(config: Config, exercise: str, kind: str, model: str, db_path: str | None = None) -> dict:
    """Claude-backed PROPOSE agent, grounded on the deterministic output."""
    from ..llm import ClaudeClient
    grounding = AGENTS[kind](config, exercise, db_path)
    client = make_claude_client(config, model)
    system = LLM_SYSTEM.get(kind, LLM_SYSTEM["narrative"])
    prompt = (
        f"Exercise: {exercise}\n\n"
        f"Deterministic findings (ground truth — do not contradict or extend with invented facts):\n\n"
        f"{grounding}\n\n"
        f"Produce your {kind} output based strictly on the findings above."
    )
    comp = client.complete(prompt, system)
    from . import usage
    usage.record_call(config, exercise=exercise, kind=kind, model=comp.model,
                      input_tokens=comp.input_tokens, output_tokens=comp.output_tokens)
    return {
        "text": comp.text,
        "engine": "claude",
        "model": comp.model,
        "usage": {
            "input_tokens": comp.input_tokens,
            "output_tokens": comp.output_tokens,
            "calls_made": ClaudeClient.calls_made(),
            "max_calls": config.llm.max_calls,
        },
        "grounding": grounding,
    }
