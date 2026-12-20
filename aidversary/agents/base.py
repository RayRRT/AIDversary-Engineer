"""The agents seam (phase 3).

Guiding principle of the project: *the AI decides WHAT and explains WHY; the code
decides HOW and judges WHETHER*. Up to phase 2 there were no agents. Phase 3 introduces the
*seam*: an ``Agent`` interface and DETERMINISTIC agents (no LLM) that take their
place. This way the loop can invoke "an analyst agent" or "a detection
agent" without anything in the core depending on a model yet.

When an LLM is plugged in (a later phase, with your approval and a key), it will be
an ``LLMAgent`` that implements the same interface; its proposals will still go
through the deterministic guardrail, which is the one that judges WHETHER. An agent NEVER deploys
a rule nor widens the scope by itself: it only *proposes*.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class AgentProposal:
    """What an agent PROPOSES. It is not applied by itself: it requires approval/guardrail."""

    kind: str                         # "detection_rule" | "narrative" | ...
    title: str
    body: str                         # proposed SPL, report text, etc.
    rationale: str                    # the "why", in the clear and auditable
    technique_id: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    requires_approval: bool = True    # always: an agent never executes its own proposal


class Agent(ABC):
    """Common interface for agents. Deterministic in phase 3; an LLMAgent would
    implement it the same way later on."""

    name: str = "agent"
    role: str = "base"

    @abstractmethod
    def propose(self, *args, **kwargs) -> list[AgentProposal]:
        """Return proposals (never applies them)."""


class LLMAgent(Agent):
    """Seam for an agent backed by an LLM (not wired in this phase).

    A ``client`` with ``complete(prompt) -> str`` would be injected. Without a client,
    any use fails on purpose: there is no AI in the core until it is decided
    to plug it in with a key and approval.
    """

    def __init__(self, client: Any = None, model: str = "") -> None:
        self.client = client
        self.model = model

    def complete(self, prompt: str) -> str:  # pragma: no cover - seam
        if self.client is None:
            raise NotImplementedError(
                "LLMAgent is a seam: inject a model client to use it. "
                "The core does not depend on any LLM yet."
            )
        return self.client.complete(prompt)

    def propose(self, *args, **kwargs):  # pragma: no cover - seam
        raise NotImplementedError("Implement propose() when wiring up the LLM.")
