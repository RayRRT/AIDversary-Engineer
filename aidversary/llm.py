"""Optional LLM client (Anthropic Claude) for the PROPOSE-only agent layer.

Guiding principle of the project: *the AI decides WHAT and explains WHY; the code
decides HOW and judges WHETHER*. The deterministic execution/judgment core NEVER
calls this module. Only the agents that **propose** (analyst narrative, detection
ideas, SOC triage) may use it, when the operator picks a Claude model, and their
output is always a proposal that still passes the deterministic guardrail.

No new dependencies: it speaks the Anthropic Messages API over the standard
library. Cost guards cap the tokens per call and the number of calls per process,
so an unattended session cannot run away with the budget. The API key is read
from the environment (``.env``); it is never written to the repo or the trace.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Callable

ANTHROPIC_URL = "https://api.anthropic.com/v1/messages"
ANTHROPIC_VERSION = "2023-06-01"
_MAX_TOKENS_CEILING = 2048   # hard ceiling regardless of config, to bound cost


class LLMError(Exception):
    """Any failure talking to the model."""


class LLMNotConfigured(LLMError):
    """No API key / model configured: the console falls back to deterministic."""


class LLMBudgetExceeded(LLMError):
    """The per-process call cap was hit; we refuse to spend more."""


@dataclass
class Completion:
    text: str
    model: str
    input_tokens: int = 0
    output_tokens: int = 0


# transport(url, headers, body, timeout) -> parsed JSON dict. Injectable for tests.
Transport = Callable[[str, dict, bytes, float], dict]


def _urllib_transport(url: str, headers: dict, body: bytes, timeout: float) -> dict:
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:500]
        raise LLMError(f"HTTP {exc.code}: {detail}")
    except urllib.error.URLError as exc:
        raise LLMError(f"network error: {exc.reason}")
    except Exception as exc:  # pragma: no cover - defensive
        raise LLMError(str(exc))


class ClaudeClient:
    """Minimal Anthropic Messages client with cost guards.

    ``max_tokens`` is clamped to a hard ceiling. ``max_calls`` is enforced
    process-wide (across every client instance) so repeated agent runs in one
    server process cannot exceed a known budget.
    """

    _calls = 0  # process-wide counter (class attribute on purpose)

    def __init__(
        self,
        api_key: str,
        model: str,
        *,
        max_tokens: int = 800,
        timeout: float = 30.0,
        url: str = ANTHROPIC_URL,
        transport: Transport | None = None,
        max_calls: int = 40,
    ) -> None:
        if not api_key:
            raise LLMNotConfigured("ANTHROPIC_API_KEY is not set")
        if not model:
            raise LLMNotConfigured("no model selected")
        self.api_key = api_key
        self.model = model
        self.max_tokens = max(1, min(int(max_tokens), _MAX_TOKENS_CEILING))
        self.timeout = timeout
        self.url = url
        self.transport = transport or _urllib_transport
        self.max_calls = int(max_calls)

    @classmethod
    def calls_made(cls) -> int:
        return cls._calls

    def complete(self, prompt: str, system: str | None = None) -> Completion:
        if ClaudeClient._calls >= self.max_calls:
            raise LLMBudgetExceeded(
                f"LLM call cap reached ({self.max_calls} calls this run); refusing to spend more. "
                "Raise AIDVERSARY_LLM_MAX_CALLS if this is intended."
            )
        headers = {
            "x-api-key": self.api_key,
            "anthropic-version": ANTHROPIC_VERSION,
            "content-type": "application/json",
        }
        payload: dict = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "messages": [{"role": "user", "content": prompt}],
        }
        if system:
            payload["system"] = system
        body = json.dumps(payload).encode("utf-8")

        ClaudeClient._calls += 1          # count the attempt (a failed call may still bill)
        data = self.transport(self.url, headers, body, self.timeout)

        parts = data.get("content") or []
        text = "".join(
            p.get("text", "") for p in parts if isinstance(p, dict) and p.get("type") == "text"
        ).strip()
        usage = data.get("usage") or {}
        return Completion(
            text=text or "(the model returned no text)",
            model=data.get("model", self.model),
            input_tokens=int(usage.get("input_tokens", 0) or 0),
            output_tokens=int(usage.get("output_tokens", 0) or 0),
        )

    def complete_text(self, prompt: str, system: str | None = None) -> str:
        return self.complete(prompt, system).text
