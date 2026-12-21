"use strict";

// Trace tab: the raw hash-chained, append-only audit record.
// Shared helpers and global STATE come from base.js.

function renderTrace() {
  const o = $("#trace-out");
  o.innerHTML = `<div class="row" style="margin-bottom:12px">
      <span class="pill"><span class="dot ${STATE.trace.ok ? "ok" : "bad"}"></span>
        ${STATE.trace.ok ? "chain verified" : "chain BROKEN"}</span></div>
    <pre>${esc(STATE.trace.detail || "(no detail)")}</pre>`;
}
