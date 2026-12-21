# Deployment & hardening runbook

How to run AIDversary as a service: the **control plane** in your cloud and
**runners** inside each client. Read `docs/saas-architecture.md` first for the
model; this is the operational checklist. One image, two roles.

> ⚠️ AIDversary runs real attack techniques. Deploy it only with the client's
> written authorization, and keep runs inside the signed scope.

## 0. Secrets — where they live

Secrets are **never** in the repo or the image. Pass them as environment
variables or an `--env-file` (gitignored `.env`). The client's execution/SIEM
credentials live **only on the runner**, inside the client; the cloud never
holds them.

| Secret | Where | Variable |
|--------|-------|----------|
| Scope signing key | cloud + runner (shared) | `AIDVERSARY_SCOPE_SIGNING_KEY` |
| Console users | cloud | `AIDVERSARY_CONSOLE_USERS` |
| Runner tokens → tenant | cloud | `AIDVERSARY_RUNNER_TOKENS` |
| WinRM creds | runner only | `AIDVERSARY_WINRM_USER/PASSWORD` |
| SIEM token | runner only | `AIDVERSARY_SPLUNK_TOKEN` (+ admin for deploys) |

## 1. Build the image

```
docker build -t aidversary:latest .
```

## 2. Cloud control plane

Runs the console/UI + the runner ingest/pull API. Put it **behind TLS** (see §4)
and **enable auth**.

```
# generate a password hash for each console user
docker run --rm aidversary console hash-password --password '<password>'

# .env.cloud (gitignored):
#   AIDVERSARY_SCOPE_SIGNING_KEY=<strong-random>
#   AIDVERSARY_CONSOLE_SECRET=<strong-random>
#   AIDVERSARY_CONSOLE_USERS=boss:<hash>:*, acme:<hash>:acme-corp
#   AIDVERSARY_RUNNER_TOKENS=<token-acme>:acme-corp, <token-globex>:globex

docker run -d --name aidv-cloud --env-file .env.cloud \
  -v aidv-cloud-data:/data -p 127.0.0.1:8008:8008 \
  aidversary console serve --host 0.0.0.0 --port 8008
```

- `*` tenant = admin (sees all). A named tenant user gets a read-only dashboard
  of only their data; every other API is admin-only (verified: cross-tenant
  access returns 403).
- Bind to `127.0.0.1` and front it with the TLS proxy; do not expose 8008 raw.

## 3. Client runner

Runs the full loop locally (its secrets stay here) and syncs to the cloud.

```
# .env.runner (on the client host, gitignored):
#   AIDVERSARY_SCOPE_SIGNING_KEY=<same shared key as the cloud>
#   AIDVERSARY_WINRM_USER=... / AIDVERSARY_WINRM_PASSWORD=...
#   AIDVERSARY_SPLUNK_HOST=... / AIDVERSARY_SPLUNK_TOKEN=...

# pull an assigned signed scope from the cloud
docker run --rm --env-file .env.runner -v aidv-runner-data:/data aidversary \
  sync pull --name acme_q1.signed.yaml --url https://cloud.example --token <token-acme> --out /data/scope.yaml

# run it for real (kill switch + confirmation stay in the loop)
docker run --rm --env-file .env.runner -v aidv-runner-data:/data aidversary \
  run --scope /data/scope.yaml --real --wait-min 75

# push the results back to the cloud (signed bundle; tenant assigned by the token)
docker run --rm --env-file .env.runner -v aidv-runner-data:/data aidversary \
  sync push --exercise acme-q1 --runner-id acme-runner --url https://cloud.example --token <token-acme>
```

The runner **dials out** to the cloud (no inbound ports opened at the client).
Use TLS in production; `--insecure-tls` is dev-only.

## 4. TLS in front (reverse proxy)

Terminate TLS at a proxy and forward to the console. Caddy example:

```
cloud.example {
    reverse_proxy 127.0.0.1:8008
}
```

nginx sketch: `listen 443 ssl;` + `location / { proxy_pass http://127.0.0.1:8008; proxy_set_header Host $host; }`.
Session cookies are already `HttpOnly; SameSite=Strict`; TLS makes them safe over
the network. Consider adding `Secure` once always-HTTPS.

## 5. Hardening checklist

- [ ] Console auth **on** (`AIDVERSARY_CONSOLE_USERS`), strong per-user passwords.
- [ ] TLS in front; 8008 bound to localhost, not the LAN.
- [ ] Strong random `AIDVERSARY_SCOPE_SIGNING_KEY` and `AIDVERSARY_CONSOLE_SECRET`
      in a secret manager; per-runner tokens, rotatable.
- [ ] Client creds (WinRM/SIEM) only on the runner; never sent to the cloud.
- [ ] LLM agents **off** unless the client approves (findings would leave to the
      Anthropic API); deterministic agents are free and local.
- [ ] Back up the cloud `/data` volume (central store + trace).
- [ ] Real runs only from the CLI/runner behind a signed, in-window scope.

## Known gaps (tracked in docs/saas-architecture.md)

- Deeper per-view isolation for admins is full; tenant users get a read-only
  Overview (aggregate tabs are admin-only) — a deliberate RBAC v1.
- Central store is SQLite (→ PostgreSQL for scale); campaign-schedule pull and a
  production Rust relay are still to come.
