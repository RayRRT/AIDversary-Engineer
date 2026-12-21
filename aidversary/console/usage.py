"""Claude agent usage ledger + dashboard aggregation.

Every Claude-backed agent run appends one line to an append-only JSONL ledger
(one call = one line, with exact token counts). The dashboard reads it back and
aggregates: totals, per-model and per-kind breakdown, recent calls, and — only
when the operator has set price rates — an estimated cost. We never guess rates;
token counts are exact, money is opt-in. Writing the ledger must never break an
agent run, so ``record_call`` swallows its own I/O errors.

This lives in the propose/console layer, not the core: the deterministic engine
neither writes nor reads it.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from ..config import Config
from . import settings


def record_call(config: Config, *, exercise: str, kind: str, model: str,
                input_tokens: int, output_tokens: int) -> None:
    """Append one Claude call to the ledger. Best-effort: never raises."""
    try:
        entry = {
            "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "exercise": exercise,
            "kind": kind,
            "model": model,
            "input_tokens": int(input_tokens or 0),
            "output_tokens": int(output_tokens or 0),
        }
        path = Path(settings.usage_path(config))
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
    except Exception:  # pragma: no cover - ledger must never break an agent run
        pass


def _read(config: Config) -> list[dict]:
    path = Path(settings.usage_path(config))
    if not path.is_file():
        return []
    rows: list[dict] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows


def _cost(config: Config, in_tok: int, out_tok: int) -> float | None:
    if not config.llm.has_pricing:
        return None
    return round(
        (in_tok / 1_000_000.0) * config.llm.price_in_per_mtok
        + (out_tok / 1_000_000.0) * config.llm.price_out_per_mtok,
        4,
    )


def usage_summary(config: Config, recent: int = 25) -> dict:
    """Aggregate the ledger for the Usage dashboard."""
    rows = _read(config)
    total_in = sum(int(r.get("input_tokens", 0) or 0) for r in rows)
    total_out = sum(int(r.get("output_tokens", 0) or 0) for r in rows)

    def _bucket(key: str) -> list[dict]:
        agg: dict[str, dict] = {}
        for r in rows:
            k = str(r.get(key, "") or "(unknown)")
            b = agg.setdefault(k, {"key": k, "calls": 0, "input_tokens": 0, "output_tokens": 0})
            b["calls"] += 1
            b["input_tokens"] += int(r.get("input_tokens", 0) or 0)
            b["output_tokens"] += int(r.get("output_tokens", 0) or 0)
        out = sorted(agg.values(), key=lambda b: b["calls"], reverse=True)
        for b in out:
            b["cost"] = _cost(config, b["input_tokens"], b["output_tokens"])
        return out

    recent_rows = list(reversed(rows))[:max(0, recent)]
    for r in recent_rows:
        r["cost"] = _cost(config, int(r.get("input_tokens", 0) or 0),
                          int(r.get("output_tokens", 0) or 0))

    pricing = {
        "configured": config.llm.has_pricing,
        "currency": config.llm.currency,
        "in_per_mtok": config.llm.price_in_per_mtok,
        "out_per_mtok": config.llm.price_out_per_mtok,
    }
    return {
        "calls": len(rows),
        "input_tokens": total_in,
        "output_tokens": total_out,
        "total_tokens": total_in + total_out,
        "cost": _cost(config, total_in, total_out),
        "max_calls": config.llm.max_calls,
        "pricing": pricing,
        "by_model": _bucket("model"),
        "by_kind": _bucket("kind"),
        "recent": recent_rows,
    }
