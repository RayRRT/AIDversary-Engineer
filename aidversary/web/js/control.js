"use strict";

// Control tab: live-lab readiness, adversary profiles, signed scopes, and the
// ready-to-run CLI commands. Live-lab actions are shown as commands and are NOT
// fired from the browser (signed scope + console confirmation stay in the loop).
// copyCmd() is also used by inline onclick handlers in generated markup and is
// exposed on window in boot.js. Shared helpers come from base.js.

function renderControl() {
  const lab = STATE.lab || {};
  const al = STATE.alerting || { configured: false, format: "slack", target: "" };
  const ok = (b) => b ? `<span class="chip r-alerted">ready</span>` : `<span class="chip r-not_logged">missing</span>`;
  const signed = (STATE.scopes || []).filter((s) => s.signed).length;
  const alertCell = al.configured
    ? `<span class="chip r-alerted">${esc(al.format)} → ${esc(al.target)}</span>`
    : `<span class="chip r-not_logged">off</span>`;
  $("#lab-readiness").innerHTML = `
    <h3>Live-lab readiness</h3>
    <p class="hint">What a REAL run needs. These stay in the CLI on purpose — the browser never fires live-lab actions.</p>
    <table><tbody>
      <tr><td>Scope signing key</td><td>${ok(lab.signing_key)}</td><td class="muted">AIDVERSARY_SCOPE_SIGNING_KEY</td></tr>
      <tr><td>Signed scopes available</td><td>${signed ? `<span class="chip r-alerted">${signed}</span>` : `<span class="chip r-not_logged">0</span>`}</td><td class="muted">sign a draft from Build via the CLI</td></tr>
      <tr><td>Splunk (SIEM)</td><td>${ok(lab.splunk_configured)}</td><td class="muted">AIDVERSARY_SPLUNK_HOST + token</td></tr>
      <tr><td>WinRM (execution)</td><td>${ok(lab.winrm_configured)}</td><td class="muted">AIDVERSARY_WINRM_USER + password</td></tr>
      <tr><td>Alert webhook</td><td>${alertCell}</td><td class="muted">AIDVERSARY_ALERT_WEBHOOK_URL ${al.configured ? `&middot; <button class="btn ghost" data-alert-action="test">send test</button>` : "(off: regressions are not sent anywhere)"}</td></tr>
    </tbody></table>
    <div class="hint" id="alert-status" style="margin-top:8px"></div>`;

  const p = $("#profiles-out");
  p.innerHTML = STATE.profiles.length ? STATE.profiles.map((pr) => `
    <div style="margin-bottom:10px">
      <div><span class="badge">${esc(pr.group_id)}</span> <strong>${esc(pr.name)}</strong></div>
      <div class="muted mono" style="font-size:12px">${esc(pr.tactics || "(global order)")}</div>
      <div class="muted mono" style="font-size:12px">${esc(pr.procedures)} procedures</div>
    </div>`).join("") : `<div class="empty">no profiles</div>`;

  const s = $("#scopes-out");
  s.innerHTML = STATE.scopes.length ? STATE.scopes.map((f) =>
    `<div class="mono" style="font-size:12px;padding:3px 0">${f.signed ? "&#128274; " : ""}${esc(f.name)}</div>`).join("")
    : `<div class="empty">no scope files</div>`;

  const scopeExample = (STATE.scopes.find((f) => f.signed) || STATE.scopes[0] || { name: "scopes/your_scope.signed.yaml" }).name;
  $("#control-cmds").innerHTML = `
    <h3>Launch &amp; deploy</h3>
    <div class="safe-note">Safe (no lab, deterministic, read-only): agent proposals and dashboard regeneration can be run from the <strong>Agents</strong> tab.</div>
    <p class="hint">Simulated pass (touches nothing):</p>
    ${cmd(`python -m aidversary.cli run --scope ${scopeExample}`)}
    <div class="danger-note"><strong>Live lab.</strong> These run real emulation / write to Splunk. Run them in a console so the signed scope, kill switch and confirmation stay in the loop:</div>
    ${cmd(`python -m aidversary.cli run --scope ${scopeExample} --real --wait-min 75`)}
    ${cmd(`python -m aidversary.cli detections deploy --technique T1057`)}
    ${cmd(`python -m aidversary.cli campaign run --scope ${scopeExample} --campaign-id c1 --cycles 3 --interval 300 --real`)}`;
}

// Outbound alerting (explicit operator action; disabled unless a webhook is set).
// The status line appears in Control; the "Notify webhook" button lives on the
// Overview regression banner. Both are gated on STATE.alerting.configured.
async function runAlert(action) {
  const path = action === "test" ? "/api/alert/test" : "/api/alert/regressions";
  const s = $("#alert-status");
  if (s) s.innerHTML = `<div class="empty">sending ${esc(action)}&hellip;</div>`;
  toast("sending alert…");
  try {
    const r = await fetch(path, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ source: SOURCE }),
    });
    const j = await r.json();
    const msg = r.ok
      ? `Alert sent to ${esc(j.target || "webhook")} (HTTP ${esc(j.status)}${j.count != null ? `, ${esc(j.count)} regression(s)` : ""}).`
      : `error: ${esc(j.error || r.status)}`;
    if (s) s.innerHTML = msg;
    toast(r.ok ? "alert sent" : "alert failed");
  } catch (err) {
    if (s) s.innerHTML = `error: ${esc(err.message)}`;
    toast("alert failed");
  }
}

function cmd(text) {
  return `<div class="cmdline"><code>${esc(text)}</code>
    <button class="btn ghost" onclick="copyCmd(this)" data-cmd="${esc(text)}">copy</button></div>`;
}
function copyCmd(btn) {
  navigator.clipboard.writeText(btn.dataset.cmd).then(() => toast("copied")).catch(() => toast("copy failed"));
}
