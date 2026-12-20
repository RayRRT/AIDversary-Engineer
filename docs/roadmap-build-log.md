# Roadmap build log (overnight autonomous session)

Honest, running log of what got built, what is tested, and what is a documented
seam (interface + local provider, needs external infra/your decision to be
"production"). See `roadmap-design.md` for the decisions behind each piece.

Legend: ✅ done & tested offline · 🧩 seam (works locally, prod adapter documented)
· ⏭️ not attempted.

---

## Phase 2 — ✅ complete, tested

| Piece | State | Evidence |
|---|---|---|
| Coverage with expiry | ✅ | `aidversary/coverage.py`, `tests/test_coverage.py` (5 tests) |
| ~30 procedures | ✅ | 27 new YAMLs → **32 total**, all load, all reachable from seeds |
| Continuous orchestration | ✅ | `aidversary/orchestrator.py`, `tests/test_orchestrator.py` (5 tests); ran a 2-cycle simulated campaign (32 runs/cycle) |
| Dashboard v1 | ✅ | `aidversary/dashboard.py`, `tests/test_dashboard.py` (3 tests); generated a 15 KB self-contained HTML (no network) |
| Design graph | ✅ | `aidversary/graph.py`, `tests/test_graph.py` (5 tests); DOT + Mermaid, reachability/paths |
| CLI wiring | ✅ | `graph export`, `coverage show`, `report html`, `campaign run` |

Tests after phase 2: **70 passing** (was 52). Phase-1 gate untouched (new
techniques are outside the phase-1 scope, so the 5-result run is unchanged).

Note: `campaign run` picks `allowed_hosts[0]`; because the scope's canonical form
sorts hosts, that is `evildc1` (pre-existing scope-dump behavior). Pass `--host`
to override. Not a regression from this work.

---

## Phase 3 — ✅ working locally, LLM/OpenBao are documented seams

| Piece | State | Evidence |
|---|---|---|
| Per-scope / per-agent kill switch | ✅ | `killswitch.py` (`engage_scope`, `is_engaged_for`, listeners); global still wins |
| Runner supervisor (lifetime + heartbeat) | ✅ | `supervisor.py`; kills over-age / stale, engages the scope's fine kill |
| Ephemeral credentials | ✅ | `secrets.py` `EphemeralSecretsProvider` (TTL, revoke, revoke-on-kill) |
| OpenBao provider | 🧩 | `secrets.py` `OpenBaoProvider` — interface documented, raises until a bao server/token is wired |
| Detection agent (deterministic) | ✅ | `agents/detection.py` — proposes marker-free SPL for coverage gaps; `agent detect` |
| Analyst agent (deterministic) | ✅ | `agents/analyst.py` — deterministic coverage narrative; `agent narrative` |
| LLM agent | 🧩 | `agents/base.py` `LLMAgent` — same interface, raises until a model client is injected (no key, no AI in core) |

Tests after phase 3: **84 passing** (+14). `tests/test_phase3.py`. Agents only
*propose*; nothing is deployed or scope-widened without the guardrail + approval.

---

## Phase 4 — ✅ complete, tested

| Piece | State | Evidence |
|---|---|---|
| Deconfliction | ✅ | `deconflict.py` — no two actions per host, no repeated in-flight technique; `tests/test_phase4.py` |
| Adversary profiles | ✅ | `profiles.py` + `catalog/profiles/G0016_apt29.yaml`; load + order/filter; `profile list` |
| Correlation into incidents | ✅ | `correlate.py` — group by host + time window, chain of techniques, severity, TTD |
| SOC agent (deterministic) | ✅ | `agents/soc.py` — flags silent incidents, triages detected; `agent soc` |
| Campaign report (Markdown) | ✅ | `report.py` — analyst + SOC + proposed rules in one doc; `report campaign` |

Tests after phase 4: **94 passing** (+10). `Store.correlation_events` feeds the SOC.

---

## Phase 5 — ✅ relay (incl. real Rust) + 2nd SIEM + multi-tenant; prod infra documented

| Piece | State | Evidence |
|---|---|---|
| Executor relay protocol | ✅ | `executors/relay.py` (`RelayExecutor`, JSON-line protocol, injectable transport) |
| Python reference relay | ✅ | `executors/relay_reference.py`; real subprocess end-to-end test (benign echo) |
| **Rust relay** | ✅ built & verified | `rust/aidv-relay/` compiles `--release`; the Python `RelayExecutor` drives the Rust binary (cross-language test, skips if not built) |
| Second SIEM (Elastic) | ✅ | `siem/elastic.py` implements `SiemConnector` against the ES `_search` DSL; tested with a faked HTTP transport (no live ES) |
| Multi-tenant | ✅ | `tenant` column on `runs` (= scope.client) with a non-destructive migration; `Store.tenants()` / `exercises_for_tenant()` |

Tests after phase 5: **106 passing** (+12). `tests/test_phase5.py`.

### Honest seams (need your infra/keys, not validated against live services)
- Elastic connector tested against mocked HTTP only — point it at a real
  Elasticsearch to validate end to end.
- Rust relay is a working skeleton (compiles, speaks the protocol); it is not a
  hardened, authenticated production relay — add auth/TLS before deploying.
- The connectors are constructor-injected by design; wiring `--executor relay` /
  `--siem elastic` into the CLI is a thin follow-up when you pick the infra.

---

## Follow-up — ✅ reutilizacion de deteccion publica (Sigma/ESCU)

Decidido contigo despierto: en vez de que un LLM invente SPL, reutilizar material
publico de forma determinista. El agente de deteccion derivaba la regla de
nuestra propia telemetria (circular); ahora hay un camino que trae conocimiento
externo.

| Pieza | Estado | Evidencia |
|---|---|---|
| Parser de un subconjunto de Sigma | ✅ | `aidversary/detections/sigma.py`; tecnicas de los tags `attack.tXXXX` |
| Conversor Sigma -> SPL, consciente del perfil | ✅ | `detections/convert.py`; gramatica `and/or/not/()/N of sel*`; falla claro ante lo no soportado |
| Perfil de campos | ✅ | `detections/fieldmap.py`: `rawtext` (lab, degrada campos a texto pleno sobre `wineventlog`) y `cim` (seam hacia la TA de Sysmon/pySigma) |
| Biblioteca indexada por tecnica + cobertura | ✅ | `detections/library.py`; cruza el catalogo con las reglas publicas |
| Integracion con el agente de deteccion | ✅ | `agents/detection.py` prefiere la regla publica importada (con procedencia) sobre la auto-derivada |
| CLI | ✅ | `detections import`, `detections coverage` |
| Directorio + ejemplos sinteticos | ✅ | `catalog/detections/` (README + 2 ejemplos de autoria propia) |

Tests tras el follow-up: **118 passing** (+12). `tests/test_detections.py`.

Por que el perfil es el nucleo del valor: en el lab Sysmon entra como
`XmlWinEventLog` generico (sin TA), asi que no existen campos (`Image`,
`CommandLine`) y una regla Sigma publica no casaria tal cual. `rawtext` la
degrada a terminos de texto pleno (`search index=wineventlog EventCode=1
"tasklist.exe"`), que es lo que si casa aqui. `cim` queda listo para el dia que
instales la TA.

Honesto: probado contra ejemplos sinteticos y el catalogo (cobertura 2/32); las
reglas publicas reales (Sigma/ESCU, bajo sus licencias) las dejas tu en
`catalog/detections/`. No se ha validado contra Splunk en vivo.

---

## Live Phase-2 validation + closed loop (2026-12-20, con Ray despierto)

Primera validación REAL contra el lab (no simulada). Arreglado el acceso
(`t_emul` reseteado por el DA, grupos en evildev, `requests-credssp`) — ver
memoria `lab-access-winrm`.

| Pieza | Estado | Evidencia |
|---|---|---|
| Fase 2 R1 en vivo (17 técnicas) | ✅ | marcador→Splunk→scoring 100%; `reports/fase2_r1_cobertura.html` |
| Fix catálogo (3 procs `&` cmd en powershell) | ✅ | T1070.004/T1555/T1552.001; commit 10795d6 |
| Scoring honesto método vs comportamiento | ✅ | `scoring.py` + `catalog/method_rules.yaml` + `method_rules.py`; `tests/test_scoring_honesto.py` |
| Despliegue de reglas a Splunk | ✅ (código) | `detections/deploy.py` + `SplunkConnector.deploy_rule` + `detections deploy [--dry-run]`; `docs/closed-loop.md` |
| Bucle cerrado sobre T1016 | ✅ DEMOSTRADO | antes=`registrado` (gap) → desplegada regla pública a Splunk → re-emulado → después=`alertado` por regla de **comportamiento** "Network Configuration Discovery" (TTD 89s). Delta +1 real, certificado por el scorer |

Hallazgo honesto: "11/17 alertadas" era engañoso — 9 alertaban solo por la regla
de método *AIDV PowerShell Encoded Scriptblock Execution*. Ver `docs/scoring-honesto.md`.

Baseline honesto (re-emulado con scoring método-vs-comportamiento y espera 75s):
**5/17 alertadas por comportamiento** = 3 preexistentes (T1087.002, T1069.002,
T1018) + 2 cerradas por el bucle hoy (T1016, T1057). Las otras 12 son gaps reales.

Hallazgo de medición (clave): la espera por técnica debe ser **>= el periodo de la
regla programada** (cron 60s). Con `--wait-min 25` la medición era flaky en ambos
sentidos: sobrecontaba (9 falsos del wrapper) e infracontaba (T1018 tiene regla
real pero su búsqueda programada no había corrido aún → salía `registrado`). Con
`--wait-min 75` T1018 pasó a `alertado` (TTD 50). Usar >= 70s en runs reales.

Tests: **118 → 124**. Nada destructivo; R2/R3 (persistencia, credenciales, LSASS,
Kerberoasting, lateral) NO ejecutado — a la espera de decisión de Ray.

### Dashboard v2 — continuo (evolución, no foto)

| Entregable | Estado | Detalle |
|---|---|---|
| Modelo de historia puro | ✅ | `aidversary/history.py` (sin sqlite/HTML): `snapshots`, `transitions`, `closures`, `to_review`; `tests/test_history.py` (9) |
| Lectura de historia del almacén | ✅ | `Store.measurements(exercise)` — toda la serie fechada, no solo la última |
| Dashboard v2 HTML | ✅ | `aidversary/dashboard_v2.py` + `report dashboard [--exercise ...]`; HTML autocontenido, SVG burndown sin JS |
| Clasificación honesta de transiciones | ✅ | cierre / revisar / reparado — un cambio a peor NO se afirma como regresión; ver `docs/dashboard-v2.md` |

Generado sobre datos reales del almacén (5 ejercicios, 59 mediciones):
**4 cierres del bucle** (T1016 TTD 75s, T1018 50s, T1057 32s+116s) y **7 marcados
"para revisar"** — todos `alertado→registrado`, que son el artefacto de timing
(wait 25s → 75s), no regresiones. El dashboard los expone sin mentir. KPIs
globales: 27 celdas medidas, 10 cubiertas, 17 gaps, 37% vigente, TTD mediana 66s.

Tests: **124 → 133**.

---

## Summary

Phases 2, 3, 4 and 5 built overnight, each committed separately. Test suite grew
**52 → 106**, then **-> 118** with the public-detection reuse follow-up.
Phase-1 gate untouched. Nothing was run against the live lab (no
destructive/outward action without you); everything above is validated in
simulation and by unit/integration tests, as phase 1's core was before you ran
it against the lab.
