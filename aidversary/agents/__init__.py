"""Agentes de AIDversary (seam de fase 3).

Deterministas por ahora (sin LLM). Un LLMAgent implementaria la misma interfaz
mas adelante; sus propuestas siguen pasando por el guardarrail determinista.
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
