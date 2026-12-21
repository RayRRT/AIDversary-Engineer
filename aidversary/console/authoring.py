"""Engagement authoring: write an UNSIGNED draft scope from the web form.

An unsigned scope fails the guardrail's ``require_valid()``, so nothing can run
until it is signed in the CLI. The console never signs and never fires lab
actions. The engagement name is slugified and confined to ``SCOPES_DIR`` (no
path traversal).
"""
from __future__ import annotations

import re
from pathlib import Path

from . import settings

SLUG_RE = re.compile(r"[^a-z0-9_-]+")


def slugify(text: str) -> str:
    slug = SLUG_RE.sub("-", str(text).strip().lower()).strip("-")
    return slug or "engagement"


def write_draft_scope(payload: dict) -> dict:
    """Validate the form payload and write an UNSIGNED draft scope YAML."""
    from ..scope import Scope

    name = payload.get("filename") or payload.get("exercise") or "engagement"
    slug = slugify(name)
    base = Path(settings.SCOPES_DIR).resolve()
    base.mkdir(parents=True, exist_ok=True)
    target = (base / f"{slug}.yaml").resolve()
    if target.parent != base:
        raise ValueError("invalid engagement name")
    if ".signed." in target.name:
        raise ValueError("drafts are written unsigned")

    data = {
        "client": str(payload.get("client", "")).strip(),
        "exercise": str(payload.get("exercise", "")).strip(),
        "allowed_cidrs": list(payload.get("allowed_cidrs", [])),
        "allowed_hosts": list(payload.get("allowed_hosts", [])),
        "excluded_hosts": list(payload.get("excluded_hosts", [])),
        "allowed_ports": [int(p) for p in payload.get("allowed_ports", []) if str(p).strip()],
        "window_start": payload.get("window_start") or "",
        "window_end": payload.get("window_end") or "",
        "allowed_techniques": list(payload.get("allowed_techniques", [])),
        "allowed_procedures": list(payload.get("allowed_procedures", [])),
        "max_risk": payload.get("max_risk", "R1"),
        "siem_sources": list(payload.get("siem_sources", [])),
        "kill_switch_authority": list(payload.get("kill_switch_authority", [])),
        "seeded_facts": list(payload.get("seeded_facts", [])),
        "approved_by": str(payload.get("approved_by", "")).strip(),
        "signature": "",
    }
    if not data["client"] or not data["exercise"]:
        raise ValueError("client and exercise name are required")
    if not data["window_start"] or not data["window_end"]:
        raise ValueError("window start and end are required")

    scope = Scope.from_dict(data)   # validates dates, risk, CIDRs-as-text, facts
    overwrote = target.exists()
    scope.dump_yaml(str(target))    # unsigned draft (signature: "")
    signed_name = f"{slug}.signed.yaml"
    return {
        "ok": True,
        "path": f"{settings.SCOPES_DIR}/{target.name}",
        "overwrote": overwrote,
        "signed": False,
        "yaml": target.read_text(encoding="utf-8"),
        "sign_hint": (f"python -m aidversary.cli scope sign {settings.SCOPES_DIR}/{target.name} "
                      f"-o {settings.SCOPES_DIR}/{signed_name}"),
    }
