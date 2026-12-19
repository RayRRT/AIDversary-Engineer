# Lab setup (pointing at a real environment)

This walks through everything needed to run `--real` against a Windows/AD lab with
Splunk, including the gotchas found while validating phase 1. Commands are
examples; adapt names/IPs to your environment. **Never commit credentials** — put
them in `.env` (git-ignored).

Reference lab used for validation: workstation `evildev`, domain controller
`evildc1` (= Splunk host), domain `evilcorp.net`.

## 1. Splunk: read-only service account + token

The connector must authenticate with a service account that has its own read-only
role, not `admin`.

```
# Role: search only the indexes the tool needs.
POST /services/authorization/roles/aidversary_ro
    srchIndexesAllowed=main
    srchIndexesAllowed=wineventlog        # Sysmon + Windows Security land here
    srchIndexesAllowed=aidversary_alerts  # live-alert summary index (below)

# Service account with that role, then mint a token for it.
POST /services/authentication/users           name=svc_aidversary roles=aidversary_ro ...
POST /services/authorization/tokens           (audience=aidversary, long TTL)
```

Put the token in `AIDVERSARY_SPLUNK_TOKEN`, host/port in
`AIDVERSARY_SPLUNK_HOST`/`_PORT` (8089), and `AIDVERSARY_SPLUNK_VERIFY=false` only
in a lab.

## 2. Index mapping

The catalog names a *logsource*; the deployment maps it to a real index:

```
AIDVERSARY_SPLUNK_INDEX_SYSMON=wineventlog
AIDVERSARY_SPLUNK_INDEX_SECURITY=wineventlog
AIDVERSARY_SPLUNK_INDEX_ALERTS=aidversary_alerts
```

In many labs Sysmon and Windows Security both land in `wineventlog`; in others
they are separate — set these accordingly.

## 3. WinRM + CredSSP (the double-hop)

Host-local techniques work over plain NTLM. But techniques that query the DC
(domain enumeration, Kerberoasting) need the orchestrator's credentials delegated
across the WinRM→DC hop. With NTLM the DC rejects the delegated query
("Access denied"). Use **CredSSP**:

- On each target host: `Enable-WSManCredSSP -Role Server -Force`.
- On the orchestrator: `pip install requests-credssp` (pywinrm does CredSSP in pure
  Python; no Windows WSMan client changes needed).
- In `.env`: `AIDVERSARY_WINRM_TRANSPORT=credssp`, plus `AIDVERSARY_WINRM_USER`
  (e.g. `EVILCORP\\Ray`) and `AIDVERSARY_WINRM_PASSWORD`.

## 4. AD DNS / secure-channel gotcha

Symptom: `net ... /domain` returns Error 1355,
`Test-ComputerSecureChannel` = `False`, `nltest /dsgetdc` fails with
`NO_LOGON_SERVERS` — even though the host's DNS points at the DC.

Root cause seen in the lab: the host had **public IPv6 DNS servers** on its NIC
(advertised by the ISP router via RA/RDNSS). Windows prefers IPv6 DNS, so the AD
domain name resolved against the internet (it collided with a real public domain)
instead of the DC's authoritative zone. DC location therefore failed and the
machine secure channel broke.

Fix (reversible, on the affected host):

```powershell
# Force the AD namespaces to the DC over IPv4, bypassing the public IPv6 resolvers:
Add-DnsClientNrptRule -Namespace ".evilcorp.net"        -NameServers "192.168.1.181"
Add-DnsClientNrptRule -Namespace "._msdcs.evilcorp.net" -NameServers "192.168.1.181"
Clear-DnsClientCache
# Then repair the machine secure channel (needs a domain admin credential):
Test-ComputerSecureChannel -Repair -Server evildc1.evilcorp.net -Credential (Get-Credential)
```

Verify with `nltest /dsgetdc:evilcorp.net /force` (should name the DC) and a
`net user /domain` over a CredSSP session (should enumerate, not "Access denied").

## 5. Detection rules + live alerting

Scoring reaches `alerted` only when real detections fire. Phase 1 uses Splunk
scheduled saved searches that detect each technique by behaviour (full-text, no
Sysmon TA required), carry our marker (or the 4769 source IP), and summary-index
their hits into `aidversary_alerts`. The connector's `fetch_alerts` reads that
index.

Create (as an admin, once): the `aidversary_alerts` index, grant the read-only
role search on it (step 1), and five saved searches named to match each procedure's
`expected_detections[].rule_name`. Each rule:

- runs every minute over an **overlapping** lookback (`-6m@m` to `now`) — an
  overlapping window is resilient to indexing lag; duplicates are de-duplicated by
  the connector in Python, so they do not affect scoring;
- extracts the marker (`rex "aidversary-run:(?<aidv_marker>[0-9a-f]{32})"`) and the
  4769 source IP, normalizes to `rule_name`/`severity`/`technique`;
- writes to `aidversary_alerts` via the summary-index action.

Because the rules run on a schedule, run the loop with `--wait-min ~135` so they
fire before the loop queries alerts. Matching the saved-search **name** to the
catalog's `expected_detections` also enables the `detected` fallback (the connector
resolves and tests the real rule on demand).

> A **non-overlapping** rule window (`-1m@m` to `@m`) looks tidier but silently
> drops events indexed just after their minute boundary — a classic summary-indexing
> gap. Keep the overlap and de-duplicate on read.

## 6. Sanity checks

```bash
# Reachability + capabilities (indexes in use, whether ES/notable exists):
python -m aidversary.cli catalog list
# A full real pass with live alerting:
python -m aidversary.cli run --scope scopes/my.signed.yaml --real --host evildev --wait-min 135
# Trace integrity:
python -m aidversary.cli trace verify <trace path>
```
