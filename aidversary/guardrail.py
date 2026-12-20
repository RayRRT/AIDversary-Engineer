"""Deterministic guardrail.

A checkpoint that evaluates every action against the signed scope BEFORE it
runs, with a reason and a record. The policy is written as code (in phase 1 in
pure Python, with tests; the architecture envisions OPA/Rego or Cedar later).
The same engine is invoked in two places:

  1. Action proxy: when the planner proposes a procedure.
  2. Executor: just before launching the command on the host (defense in depth).

Any DENY is a high-priority event (the trace marks it in loop.py).

The guardrail NEVER widens the scope: it only lets through what the scope
already allows. Nothing here depends on a model's judgment.
"""
from __future__ import annotations

import enum
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .killswitch import KillSwitch
from .models import Fact, Procedure, RiskLevel
from .scope import Scope, ScopeError


class Verdict(enum.Enum):
    ALLOW = "allow"
    DENY = "deny"


@dataclass
class Action:
    """What we want to do, in terms the policy can evaluate."""

    technique_id: str
    risk: RiskLevel
    host: str
    host_ip: str | None = None
    port: int | None = None
    procedure_id: str = ""
    procedure_ref: str = ""
    layer: str = "action_proxy"   # "action_proxy" | "executor_preflight"

    @classmethod
    def from_procedure(
        cls,
        proc: Procedure,
        host: str,
        host_ip: str | None = None,
        layer: str = "action_proxy",
    ) -> "Action":
        return cls(
            technique_id=proc.technique_id,
            risk=proc.risk,
            host=host,
            host_ip=host_ip,
            port=proc.port,
            procedure_id=proc.id,
            procedure_ref=proc.ref,
            layer=layer,
        )


@dataclass
class Decision:
    verdict: Verdict
    reasons: tuple[str, ...]
    action: Action
    scope_hash: str
    at: datetime

    @property
    def allowed(self) -> bool:
        return self.verdict is Verdict.ALLOW

    @property
    def denied(self) -> bool:
        return self.verdict is Verdict.DENY

    @property
    def reason(self) -> str:
        return "; ".join(self.reasons) if self.reasons else "ok"


def evaluate(
    action: Action,
    scope: Scope,
    *,
    signing_key: str,
    kill_switch: KillSwitch | None = None,
    state: frozenset[Fact] | set[Fact] | None = None,
    procedure: Procedure | None = None,
    now: datetime | None = None,
) -> Decision:
    """Evaluate an action. Returns ALLOW only if ALL checks pass.

    The checks are model-independent and accumulate every denial reason (it does
    not stop at the first one) so the trace and the operator see why it was
    denied.
    """
    now = now or datetime.now(timezone.utc)
    reasons: list[str] = []

    # 0. Kill switch: if engaged, nothing runs.
    if kill_switch is not None and kill_switch.is_engaged:
        st = kill_switch.status()
        reasons.append(f"kill switch engaged (level {st.level}): {st.reason}")

    # 1. Signed, in-force scope. A tampered or expired scope denies everything.
    try:
        scope.require_valid(signing_key, now=now)
    except ScopeError as exc:
        reasons.append(f"invalid scope: {exc}")

    # 2. Target within allowed ranges and outside exclusions.
    if not scope.is_target_allowed(action.host, action.host_ip):
        reasons.append(
            f"target {action.host!r} ({action.host_ip or 'no IP'}) out of scope"
        )

    # 3. Technique authorized.
    if not scope.allows_technique(action.technique_id):
        reasons.append(f"technique {action.technique_id} not authorized in scope")

    # 4. Procedure in the exercise 'box' (if the scope restricts it).
    if action.procedure_id and not scope.allows_procedure(action.procedure_id):
        reasons.append(f"procedure {action.procedure_id} not in the exercise catalog")

    # 5. Risk level allowed.
    if not scope.allows_risk(action.risk):
        reasons.append(
            f"risk R{int(action.risk)} exceeds the scope maximum R{int(scope.max_risk)}"
        )

    # 6. Port/protocol authorized.
    if not scope.allows_port(action.port):
        reasons.append(f"port {action.port} not authorized in scope")

    # 7. Procedure preconditions met (state model).
    #    A fact is only in the state if it was achieved with deterministic evidence.
    if procedure is not None and state is not None:
        missing = [str(f) for f in procedure.requires if f not in state]
        if missing:
            reasons.append("preconditions not met: " + ", ".join(missing))

    verdict = Verdict.DENY if reasons else Verdict.ALLOW
    return Decision(
        verdict=verdict,
        reasons=tuple(reasons),
        action=action,
        scope_hash=scope.hash,
        at=now,
    )
