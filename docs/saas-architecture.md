# SaaS architecture — cloud control plane + client runners

How AIDversary is deployed as a service: the **control plane** runs in *our*
cloud; lightweight **runners** run *inside each client's* network (like a Splunk
forwarder or an EDR agent). This document is the target design, the two models we
weighed, what already exists, and the phased plan.

Guiding constraint (unchanged): *the AI decides WHAT and WHY; the code decides HOW
and judges WHETHER — no LLM in the core.* The SaaS split does not change that; it
only moves **where** the deterministic loop runs and **how** results travel.

## The two models we weighed

**Model A — thin runner, brain in the cloud.** The cloud runs the emulation loop;
the executor relays each command to the client runner, and the SIEM connector
relays each query too. Requires relaying *both* execution and SIEM, pushes a lot
of traffic/latency through the tunnel, and keeps a live dependency on the link.
The execution relay exists (`executors/relay.py`, a defined JSON protocol, a
Python reference relay, and `rust/aidv-relay`); a **SIEM relay does not**.

**Model B — fat runner, cloud = control plane (CHOSEN).** The runner executes the
**full loop locally** (WinRM + the client's SIEM + a local store); the cloud is
the multi-tenant UI, scope signing, scheduling, reporting and the propose-agents.
The runner **pulls** signed scopes/campaigns and **pushes** signed result bundles.

Why B:
- **Client secrets never leave the client** (WinRM creds, SIEM token live only in
  the runner).
- Low latency/traffic; resilient to link drops (run now, sync later).
- Matches how production BAS SaaS works (AttackIQ / SafeBreach / Prelude).
- Least rewrite: the loop already runs end-to-end; we add a **sync layer** and
  **runner packaging**, not a distributed executor.

## Components

**Cloud (control plane)**
- Multi-tenant console/UI (today: `aidversary/console/`, single-tenant, **no auth
  yet**).
- Scope signing (the authorization boundary) + scope/campaign catalog per tenant.
- Central store (today SQLite; → PostgreSQL for multi-tenant scale).
- Result ingest (verifies runner signatures, applies bundles).
- Propose-agents + reporting (deterministic by default; Claude optional and
  per-tenant-opt-in, since it sends findings out).

**Runner (at the client)**
- The deterministic loop (`aidversary/loop.py`) with real executor + SIEM.
- Client secrets in local env / a local secret store — never sent upstream.
- A local store + audit trace.
- A **sync client**: pull signed scope → run → push signed result bundle.

## Runner ↔ cloud channel (principles)

- **Runner dials OUT** to the cloud (clients rarely allow inbound). The cloud
  never connects into the client.
- **Mutually authenticated** (mTLS or per-runner token); each runner has an
  identity tied to a tenant.
- **Authorization travels as a signed scope.** The runner **re-verifies the
  signature and re-runs the guardrail** before executing — defense in depth, even
  though the cloud already authorized it.
- **Only measurements travel upstream**, in a **signed bundle**; the cloud ingests
  only from a valid signature.
- **Kill switch** reachable from both sides; **fail-closed** on the runner.

## What exists today (the sync seam)

`aidversary/sync.py` + `aidversary sync export|import` (CLI):

- `export_bundle(db_path, exercise, runner_id, key)` — collects the four result
  tables (runs / observations / detection_hits / scores) for an exercise into a
  portable JSON bundle, **HMAC-signed** with the shared key.
- `verify_bundle(bundle, key)` / `import_bundle(db_path, bundle, key,
  require_signature)` — the cloud verifies the signature, then applies the bundle
  **idempotently** (PK upserts; detection_hits de-duped per run). Unsigned or
  tampered bundles are refused.

**Network sync (runner ↔ cloud over HTTP), per-runner token → tenant:**

```
# runner (inside client): export + POST an exercise to the cloud ingest API
aidversary sync push --exercise q1-baseline --runner-id client-A \
    --url https://cloud.example --token <per-runner-token>

# runner: fetch an assigned signed scope from the cloud
aidversary sync pull --name q1.signed.yaml --url https://cloud.example --token <token>
```

Cloud endpoints (on the console server): `POST /api/runner/ingest` (verifies the
runner **bearer token** → tenant, verifies the **bundle signature**, imports and
**stamps the tenant** — never trusting the bundle's own claim) and
`GET /api/runner/scope?name=` (serves an assigned signed scope). These use
runner-token auth, independent of the console session login. The offline file
pair (`sync export` / `sync import`) still exists for air-gapped transfer.

Covered by `tests/test_sync.py` (round-trip, idempotency, tamper/unsigned
rejection, version check, **tenant stamping**) and `tests/test_console_auth.py`
(**runner-token → tenant** parsing); network push/pull verified end to end by
loopback (valid token ingests + stamps tenant; bad token → 401).

## Phased plan

- **S1 — result sync (DONE).** Signed bundle export/import + CLI, tested. This is
  the push half of Model B with no network coupling.
- **S2 — cloud ingest API + auth — DONE.** `POST /api/runner/ingest` (per-runner
  bearer token → tenant; bundle signature verified; tenant stamped on import).
  Console session auth also done (`console/auth.py`). TLS belongs in front (a
  reverse proxy); `--insecure-tls` on the runner is for dev only.
- **S3 — scope pull — DONE.** `GET /api/runner/scope?name=` + `aidversary sync
  pull`. (Campaign-schedule pull: still to do.)
- **S4 — multi-tenant + packaged runner + hardening (next).** Enforce **tenant
  isolation + RBAC** in the console UI/queries (data is already tenant-tagged on
  ingest, but the UI does not yet filter by tenant); containerized runner (or the
  Rust relay); secret management; PostgreSQL central store; TLS; backups.

## Security gaps to close before a real client (tracked)

1. 🟡 Console authentication **done** (session login) + runner-token API; still
   needs **TLS** in front and **tenant isolation + RBAC** in the UI/queries
   (ingest tags tenant, but the console does not yet filter views by tenant).
2. 🟢 Cloud ingest + scope-pull API **done** (per-runner token, signed bundles).
3. 🟡 SIEM coverage: Splunk + Elastic exist; other SIEMs need a connector.
4. 🟡 Runner packaging (container / Rust relay) and formal secret management.
5. 🟡 LLM agents send findings to Anthropic — **off by default**; per-tenant opt-in
   only, for data residency.
