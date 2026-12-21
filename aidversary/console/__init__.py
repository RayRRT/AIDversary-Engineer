"""Operator console: a thin, deterministic HTTP layer over the core.

Serves the single-page console (``aidversary/web/``) and a small JSON API. It
never embeds an LLM in the core and never fires live-lab actions on its own;
real emulation and detection deployment stay in the CLI, behind the signed
scope and the console confirmation.

Professional, modular layout (one concern per module):

  settings        paths, content types, production/simulation resolution
  measurement     shared store reads (tenants, per-technique status, tactics)
  history_views   per-exercise state + regression alerts (burndown/transitions)
  attack          adversary board, ATT&CK matrix, per-technique drill-down
  catalog_view    profiles / scopes / catalog / client listings
  authoring       write unsigned draft scopes from the Build form
  runner          simulated end-to-end runs + simulated continuous campaigns
  campaigns       campaign register listing
  activity        audit-trace activity feed
  report          downloadable dashboard_v2 report
  agent_api       propose-only agents (deterministic + optional Claude)
  state           build_state (the single JSON the SPA fetches)
  server          HTTP routing + static files

Start it from the CLI::

    python -m aidversary.cli console serve --host 0.0.0.0 --port 8008
"""
from .server import make_handler, serve
from .state import build_state

__all__ = ["serve", "make_handler", "build_state"]
