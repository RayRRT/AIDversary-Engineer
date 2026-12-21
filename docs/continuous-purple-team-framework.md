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
- ⬜ Approval workflow (draft → signed → approved → runnable) surfaced in the UI.
- ⬜ Per-user roles / who-can-sign (RBAC).

### 2. Emulation engine
- ✅ Deterministic planner (facts/requirements, like Caldera), ordered by tactic.
- ✅ Adversary profiles (ATT&CK groups, e.g. APT29/G0016) = ordered TTP subset.
- ✅ Simulated backends (no lab) and real backends (WinRM + Splunk).
- ✅ **Fixed this session:** a preflight-denied step no longer spins to
  `max_steps`; it is recorded as a failure so the planner moves on.
- ⬜ Conditional / stateful plans ("run Lateral only if Discovery was not
  alerted") — authored branches, still deterministic.

### 3. Measurement & scoring
- ✅ Rubric (blocked/alerted/detected/logged/not_logged/…); TTD; honest scoring.
- ✅ Coverage derived, never stored; History reconstructs coverage-over-time.
- ✅ Transitions classified honestly (closure / review / regression / repaired).
- 🟡 Separate **production** vs **simulation** stores (console runs never touch
  real measurements).

### 4. Continuous operation
- ✅ Core campaign orchestration (`ContinuousScheduler`, cycles + interval,
  durable state, fail-closed).
- ✅ Campaigns register surfaced in the console (Campaigns tab, read-only).
- ⬜ Launch / pause / resume campaigns from the console (simulated first).
- ⬜ Scheduling UI (cron-like), drift alerts between cycles.

### 5. Observability (what ran, when, where, by whom)
- ✅ **Activity tab (new):** reads the hash-chained trace into a feed —
  actor, event, technique, host, detail, priority; filter by actor / text /
  high-priority. Append-only, so history cannot be rewritten.
- ✅ Adversary kill-chain board with live per-technique status + sparkline.
- ✅ Overview KPIs + burndown; auto-refresh ("live") toggle.
- ⬜ Per-run drill-down (full step timeline for one run_id).
- ⬜ Full ATT&CK matrix heatmap view.

### 6. Agents (propose-only)
- ✅ Deterministic analyst / detection / SOC agents (default, free, auditable).
- ✅ **Model selection (new):** pick `deterministic` or a Claude model per run
  (Agents tab). Claude is grounded on the deterministic output and only
  **proposes**; nothing is auto-applied.
- ✅ Cost guards: hard `max_tokens` ceiling (2048), per-process call cap,
  cheap default model (`claude-haiku-5-5`). Degrades to deterministic with a
  clear note when `ANTHROPIC_API_KEY` is absent.
- ⬜ LLM-proposed **next scope** (advisory planner) — proposes, never runs.
- ⬜ Usage/cost dashboard across runs.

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
- ⬜ Alerting (Slack/email/webhook) on regression or kill-switch.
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

## Next up (recommended order)

1. Per-run drill-down + ATT&CK matrix view (observability depth).
2. Launch/pause simulated campaigns from the console (continuous, no lab).
3. Approval workflow for drafts (draft → signed → approved).
4. LLM advisory "next scope" proposer (behind the signature gate).
5. Alerting on regression / kill-switch.
