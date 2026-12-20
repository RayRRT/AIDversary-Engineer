"""AIDversary agents (phase 3 seam).

Deterministic for now (no LLM). An LLMAgent would implement the same interface
later on; its proposals still go through the deterministic guardrail.
"""
from .analyst import DeterministicAnalystAgent
from .base import Agent, AgentProposal, LLMAgent
from .detection import DeterministicDetectionAgent
from .soc import DeterministicSOCAgent

__all__ = [
    "Agent", "AgentProposal", "LLMAgent",
    "DeterministicDetectionAgent", "DeterministicAnalystAgent",
    "DeterministicSOCAgent",
]
