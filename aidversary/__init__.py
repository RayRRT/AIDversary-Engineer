"""AIDversary Engineer - control plane of the emulation loop (phase 1).

The core is deterministic: signed scope, guardrail, catalog, execution,
SIEM connector, scoring, append-only trace and kill switch. The AI does not live
here; in phase 1 the whole flow works end to end without a model.
"""

__version__ = "0.1.0"
