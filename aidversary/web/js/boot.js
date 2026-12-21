"use strict";

// Boot: event wiring + the initial data load. Loaded LAST, after base.js and
// every view script, so all render/handler functions are already defined.
// This is the only script that runs code at the top level; the view scripts
// only declare functions.

// Delegated clicks: tab switches, agent buttons, matrix cells, technique cards.
document.addEventListener("click", (e) => {
  const tab = e.target.closest(".tab");
  if (tab) switchView(tab.dataset.view);
  const ab = e.target.closest("[data-agent]");
  if (ab) runAgent(ab.dataset.agent);
  const cc = e.target.closest("[data-camp-action]");
  if (cc) { campaignControl(cc.dataset.campAction, cc.dataset.campId); return; }
  const al = e.target.closest("[data-alert-action]");
  if (al) { runAlert(al.dataset.alertAction); return; }
  const wn = e.target.closest("[data-wiz-nav]");
  if (wn) { wizGoto(WIZ.step + (wn.dataset.wizNav === "next" ? 1 : -1)); return; }
  if (e.target.closest("a")) return;   // let ATT&CK links through without toggling
  const mc = e.target.closest(".mcell");
  if (mc) { showTechnique(mc.dataset.tid); return; }
  const tc = e.target.closest(".tcard");
  if (tc) {
    const k = tc.dataset.tk;
    if (OPEN_TECHS.has(k)) { OPEN_TECHS.delete(k); tc.classList.remove("open"); }
    else { OPEN_TECHS.add(k); tc.classList.add("open"); }
  }
});

$("#adv-select").addEventListener("change", (e) => { CURRENT_ADV = e.target.value; renderAdversaryBoard(); });
$("#refresh").onclick = () => { load(); toast("refreshed"); };
$("#logout-btn").onclick = () => { location.href = "/logout"; };

// auto-refresh (live mode)
function setLive(on) {
  LIVE = on;
  const btn = $("#live-btn");
  btn.classList.toggle("on", on);
  btn.innerHTML = `<span class="dot ${on ? "ok" : ""}"></span> live ${on ? "on" : "off"}`;
  if (LIVE_TIMER) { clearInterval(LIVE_TIMER); LIVE_TIMER = null; }
  if (on) LIVE_TIMER = setInterval(() => { if (!document.hidden) load(); }, LIVE_MS);
}
$("#live-btn").onclick = () => setLive(!LIVE);
$("#src-btn").onclick = () => { SOURCE = (SOURCE === "simulation") ? "production" : "simulation"; load(); };
$("#act-actor").onchange = drawActivity;
$("#act-high").onchange = drawActivity;
$("#act-q").oninput = drawActivity;
$("#camp-run").onclick = runCampaign;
$("#camp-schedule").onclick = scheduleCampaign;
$("#pf-run").onclick = runPreflight;
window.copyCmd = copyCmd;   // for inline onclick handlers in generated markup

load();
