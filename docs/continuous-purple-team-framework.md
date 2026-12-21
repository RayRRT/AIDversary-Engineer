# AIDversary — Continuous Purple-Team Framework

What a serious continuous purple-team platform needs, what AIDversary already
has, and what is next. Written during the autonomous build session of
2026-12-20. Status legend: **✅ done** · **🟡 partial** · **⬜ planned**.

## Guiding principle (unchanged)

> The AI decides WHAT and WHY; the code decides HOW and judges WHETHER.
> **No LLM in the core.**

Execution and judgement (the 8-step loop, the guardrail, the scorer, the signed
scope) stay deterministic and reproducible. LLMs live only in the **propose**
layer (analyst / detection / SOC agents), grounded on deterministic output, and
every proposal still passes the guardrail. This is what makes the measurement
*honest*: a change in the burndown is attributable to detection, not to an
improvising attacker.

## Capability map

### 1. Authorization & safety (the backbone)
- ✅ Signed scope (HMAC), immutable, windowed; `require_valid` gates every run.
- ✅ Risk ceiling R0–R4; Kerberoasting (R3) needs explicit scope allowance.
- ✅ Kill switch, fail-closed, checked before every step.
- ✅ Hash-chained append-only audit trace (tamper-evident).
- 🟡 Engagement authoring from the console → writes an **unsigned draft** scope
  (Build tab). Signing stays a deliberate CLI step (key off the browser).
- 🟡 Live-lab readiness indicator (Control tab): shows signing key, signed
  scopes, Splunk and WinRM status — what a REAL run needs (stays CLI).
- ✅ **Real-run preflight & authorization (new, Control tab):** check whether a
  scope is cleared for a REAL run — genuinely signed with the configured key,
  in-window, Splunk+WinRM ready — and list the procedures it would run with the
  guardrail (risk/port) decision, then get the exact CLI command. **Never fires
  the lab** (`fired` is always false); firing stays in a terminal with the kill
  switch + human confirmation. (`/api/run/preflight`, `runner.preflight_real`.)
- ⬜ Approval workflow (draft → signed → approved → runnable) surfaced in the UI.
  *(Deliberately the LAST item — per the operator.)*
- ⬜ Per-user roles / who-can-sign (RBAC).

### 2. Emulation engine
- ✅ Deterministic planner (facts/requirements, like Caldera), ordered by tactic.
- ✅ Adversary profiles (ATT&CK groups, e.g. APT29/G0016) = ordered TTP subset.
- ✅ Simulated backends (no lab) and real backends (WinRM + Splunk).
- ✅ **Fixed this session:** a preflight-denied step no longer spins to
  `max_steps`; it is recorded as a failure so the planner moves on.
- ✅ **Conditional / stateful plans (new):** a procedure can gate on an earlier
  technique's detection outcome — `conditions: [{not_alerted: T1087.002}]` or
  `{alerted: T1018}` in the catalog YAML. The loop feeds each result back into the
  planner state (`record_outcome`), and a gated step is offered only once its
  dependency is measured and the branch holds. Authored, deterministic, additive
  (procedures without conditions are unchanged). "Run Lateral only if Discovery
  was not alerted" is now expressible.

### 3. Measurement & scoring
- ✅ Rubric (blocked/alerted/detected/logged/not_logged/…); TTD; honest scoring.
- ✅ Coverage derived, never stored; History reconstructs coverage-over-time.
- ✅ Transitions classified honestly (closure / review / regression / repaired).
- 🟡 Separate **production** vs **simulation** stores (console runs never touch
  real measurements).

### 4. Continuous operation
- ✅ Core campaign orchestration (`ContinuousScheduler`, cycles + interval,
  durable state, fail-closed).
- ✅ Campaigns register surfaced in the console (Campaigns tab).
- ✅ Launch a **simulated** campaign (N cycles) from the console; burndown moves.
- ✅ **Regression alerts (new):** `to_review` transitions surfaced as alerts
  (covered→not-covered or measurable→error) in a cross-exercise Overview banner.
- 🟡 **Pause/resume + schedule (new, simulated):** from the Campaigns tab you can
  **Schedule** a campaign (registered `pending`, not run), **Resume** it to advance
  a bounded batch of cycles (it sits `paused` between batches), and **Reset** it to
  `pending`. Honest for synchronous sim runs — pause = stop between batches.
  Nothing fires on a wall clock from the browser; real interval scheduling and
  live campaigns stay in the CLI (`/api/campaign/control`, `runner.schedule_/
  advance_/reset_campaign`, `CampaignStore.delete`).

### 5. Observability (what ran, when, where, by whom)
- ✅ **Activity tab (new):** reads the hash-chained trace into a feed —
  actor, event, technique, host, detail, priority; filter by actor / text /
  high-priority. Append-only, so history cannot be rewritten.
- ✅ Adversary kill-chain board with live per-technique status + sparkline.
- ✅ Overview KPIs + burndown; auto-refresh ("live") toggle.
- ✅ **Per-technique drill-down (new):** click a matrix cell → every run of that
  technique across exercises, with result/TTD/explanation (`/api/technique`).
- ✅ **ATT&CK matrix heatmap (new):** full catalog by tactic, colored by status.

### 6. Agents (propose-only)
- ✅ Deterministic analyst / detection / SOC agents (default, free, auditable).
- ✅ **Model selection (new):** pick `deterministic` or a Claude model per run
  (Agents tab). Claude is grounded on the deterministic output and only
  **proposes**; nothing is auto-applied.
- ✅ Cost guards: hard `max_tokens` ceiling (2048), per-process call cap,
  cheap default model (`claude-haiku-5-5`). Degrades to deterministic with a
  clear note when `ANTHROPIC_API_KEY` is absent.
- ✅ **"Propose next scope" agent (new):** prioritizes uncovered/expired
  techniques as the next engagement (deterministic; Claude variant reorders).
  Advisory only — author it in Build and sign before running.
- ✅ **Usage/cost dashboard (new):** every Claude call is appended to a JSONL
  ledger (exact tokens); the **Usage** tab shows totals, per-model/per-agent
  breakdown and recent calls. Cost in money appears only when price rates are
  set (`AIDVERSARY_LLM_PRICE_IN/OUT`) — rates are never guessed.

### 7. Detection-as-code lifecycle
- ✅ Detection agent proposes rules (imported or derived from telemetry).
- ✅ Deploy to Splunk via CLI (`detections deploy`), admin creds separate.
- ⬜ Rule versioning / library management in the console.

### 8. Reporting & evidence
- ✅ **Report export (new):** `GET /api/report` downloads the standalone
  continuous dashboard (production or simulation). "Download report" in Overview.
- ✅ Trace tab (chain verification + raw detail).
- ⬜ Scheduled report delivery; signed report seals (commercial mode).

### 9. Integrations / notifications
- 🟡 **Alerting (new):** outbound Slack-compatible / generic-JSON webhook for the
  regression alerts (`console/alerting.py`). **Disabled unless
  `AIDVERSARY_ALERT_WEBHOOK_URL` is set** — the console never sends anything on
  its own; sending is an explicit operator action ("Notify webhook" on the
  Overview banner, "send test" in Control). Tested with an injected fake
  transport (no network). Email + kill-switch alerts still ⬜.
- ⬜ Ticketing hand-off for confirmed gaps.

## Enabling Claude for the agents

1. Add the key to `.env` (gitignored) — never to the repo:
   `ANTHROPIC_API_KEY=...`
2. Optional tuning: `AIDVERSARY_LLM_MODEL` (default `claude-haiku-5-5`),
   `AIDVERSARY_LLM_MAX_TOKENS` (800), `AIDVERSARY_LLM_MAX_CALLS` (40).
3. Restart the console. The Agents tab model picker lights up; pick a model and
   run. Deterministic stays free and is always the fallback.

**Budget:** the test key is capped (~€100). The cost guards above bound spend;
treat a key pasted into a chat as compromised and rotate it after testing.

## Next up

Done 2026-12-21 (the "todas" tranche, operator-chosen): Usage/cost dashboard,
campaign pause/resume/schedule (simulated), external alerting webhook (off by
default), and real-run preflight & authorization (never fires the lab). 165
tests green.

Remaining, in order:

1. External email / kill-switch alerts (webhook is done).
2. Rule versioning / library management in the console.
3. Ticketing hand-off for confirmed gaps.
4. Per-user roles / who-can-sign (RBAC).
5. **Approval workflow for drafts (draft → signed → approved → runnable) —
   deliberately LAST, per the operator.**

Earlier this week (A/B/C/D tranche): ATT&CK matrix + per-technique drill-down,
regression alerts + simulated campaigns, "propose next scope" agent, live-lab
readiness indicator; console modular refactor + front-end split.
