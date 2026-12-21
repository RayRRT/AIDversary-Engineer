"use strict";

// Usage tab: Claude agent spend from the append-only ledger (STATE.usage).
// Token counts are exact; cost appears only when price rates are configured.
// Shared helpers (kpi, esc, prettyExercise) come from base.js.

function fmtMoney(v, cur) {
  if (v == null) return "—";
  return `${Number(v).toFixed(4)} ${cur || ""}`.trim();
}
function fmtTok(n) {
  const v = Number(n || 0);
  if (v >= 1000) return (v / 1000).toFixed(v >= 10000 ? 0 : 1) + "k";
  return String(v);
}

function renderUsage() {
  const u = STATE.usage || { calls: 0, input_tokens: 0, output_tokens: 0, total_tokens: 0,
    cost: null, max_calls: 0, pricing: { configured: false, currency: "EUR" },
    by_model: [], by_kind: [], recent: [] };
  const cur = (u.pricing && u.pricing.currency) || "EUR";

  $("#usage-kpis").innerHTML = [
    kpi(u.calls, "Claude calls"),
    kpi(fmtTok(u.input_tokens), "input tokens", "accent"),
    kpi(fmtTok(u.output_tokens), "output tokens", "accent"),
    kpi(fmtTok(u.total_tokens), "total tokens"),
    kpi(u.pricing && u.pricing.configured ? fmtMoney(u.cost, cur) : "—",
      u.pricing && u.pricing.configured ? "est. cost" : "cost (set rates)",
      u.cost ? "bad" : ""),
    kpi(u.max_calls, "call cap / process"),
  ].join("");

  const breakdown = (title, rows) => {
    if (!rows || !rows.length) return `<div class="card"><h3>${esc(title)}</h3><div class="empty">no calls yet</div></div>`;
    const body = rows.map((b) => `<tr>
      <td class="mono">${esc(b.key)}</td>
      <td>${b.calls}</td>
      <td class="mono">${fmtTok(b.input_tokens)}</td>
      <td class="mono">${fmtTok(b.output_tokens)}</td>
      <td class="mono">${b.cost == null ? "—" : fmtMoney(b.cost, cur)}</td></tr>`).join("");
    return `<div class="card"><h3>${esc(title)}</h3>
      <table><thead><tr><th>Key</th><th>Calls</th><th>In</th><th>Out</th><th>Cost</th></tr></thead>
      <tbody>${body}</tbody></table></div>`;
  };
  $("#usage-breakdown").innerHTML =
    breakdown("By model", u.by_model) + breakdown("By agent", u.by_kind);

  const host = $("#usage-recent");
  if (!u.recent || !u.recent.length) {
    host.innerHTML = `<div class="empty">No Claude calls logged yet &mdash; deterministic agents are free and
      not tracked. Pick a Claude model in <strong>Agents</strong> to start spending (and logging).</div>`;
    return;
  }
  const rows = u.recent.map((r) => `<tr>
    <td class="mono muted">${esc((r.at || "").replace("T", " ").slice(0, 19))}</td>
    <td class="mono">${esc(r.model)}</td>
    <td>${esc(r.kind)}</td>
    <td>${esc(prettyExercise(r.exercise))}</td>
    <td class="mono">${fmtTok(r.input_tokens)}</td>
    <td class="mono">${fmtTok(r.output_tokens)}</td>
    <td class="mono">${r.cost == null ? "—" : fmtMoney(r.cost, cur)}</td></tr>`).join("");
  host.innerHTML = `<table><thead><tr><th>When (UTC)</th><th>Model</th><th>Agent</th>
    <th>Exercise</th><th>In</th><th>Out</th><th>Cost</th></tr></thead><tbody>${rows}</tbody></table>
    <p class="hint" style="margin-top:8px">showing the ${u.recent.length} most recent of ${u.calls} call(s)</p>`;
}
