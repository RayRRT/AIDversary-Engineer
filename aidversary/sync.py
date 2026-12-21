"""Runner <-> cloud result synchronization (SaaS Model B: fat runner, cloud = control plane).

In the SaaS model the **runner** executes the full emulation loop inside the
client's network — its credentials and live connections never leave the client.
To report upstream it **exports** the measurement rows for an exercise into a
portable, HMAC-**signed** bundle; the **cloud** **verifies** the signature (proof
the bundle came from an authorized runner) and **imports** it into the central,
multi-tenant store. Only measurements travel — never credentials, never a live
connection into the client.

This is pure data movement over the four result tables (runs / observations /
detection_hits / scores). It does NOT touch the emulation core, and it is
offline-testable by loopback: export from one store, import into another.

Transport is out of scope here (an authenticated, runner-dials-out channel lives
in the control plane); this module is the serialize / sign / verify / apply seam
both ends share. See docs/saas-architecture.md.
"""
from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

from .canonical import canonical_json, hmac_sign, hmac_verify
from .store import Store

BUNDLE_VERSION = 1
# Order matters on import: runs first (children reference run_id).
_TABLES = ("runs", "observations", "detection_hits", "scores")


class SyncError(Exception):
    """Any failure exporting or importing a results bundle."""


class SyncSignatureError(SyncError):
    """The bundle signature is missing or does not verify with the given key."""


def _rows(conn: sqlite3.Connection, sql: str, params=()) -> list[dict]:
    return [dict(r) for r in conn.execute(sql, params)]


def _unsigned(bundle: dict) -> dict:
    return {k: v for k, v in bundle.items() if k != "signature"}


def export_bundle(db_path: str, exercise: str, *, runner_id: str = "", key: str = "") -> dict:
    """Collect every result row for ``exercise`` into a portable bundle. If ``key``
    is given the bundle is HMAC-signed so the cloud can prove its origin."""
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    try:
        runs = _rows(conn, "SELECT * FROM runs WHERE exercise=?", (exercise,))
        run_ids = [r["run_id"] for r in runs]

        def children(table: str) -> list[dict]:
            if not run_ids:
                return []
            ph = ",".join("?" * len(run_ids))
            return _rows(conn, f"SELECT * FROM {table} WHERE run_id IN ({ph})", run_ids)

        rows = {
            "runs": runs,
            "observations": children("observations"),
            "detection_hits": children("detection_hits"),
            "scores": children("scores"),
        }
    finally:
        conn.close()

    bundle = {
        "bundle_version": BUNDLE_VERSION,
        "exercise": exercise,
        "runner_id": runner_id,
        "exported_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "counts": {t: len(rows[t]) for t in _TABLES},
        "rows": rows,
    }
    if key:
        bundle["signature"] = hmac_sign(key, canonical_json(_unsigned(bundle)))
    return bundle


def verify_bundle(bundle: dict, key: str) -> bool:
    """True iff the bundle carries a signature that matches its content under ``key``."""
    sig = bundle.get("signature", "")
    if not key or not sig:
        return False
    return hmac_verify(key, canonical_json(_unsigned(bundle)), sig)


def import_bundle(db_path: str, bundle: dict, *, key: str = "",
                  require_signature: bool = False, tenant: str | None = None) -> dict:
    """Apply a bundle into the central store, idempotently. When ``key`` is set (or
    ``require_signature``), the signature must verify first — the cloud only ingests
    from authorized runners. When ``tenant`` is given, every imported run is stamped
    with it (the cloud assigns the tenant from the runner's token, not the bundle)."""
    if bundle.get("bundle_version") != BUNDLE_VERSION:
        raise SyncError(f"unsupported bundle_version: {bundle.get('bundle_version')!r}")
    if key or require_signature:
        if not verify_bundle(bundle, key):
            raise SyncSignatureError("bundle signature is missing or invalid")

    rows = bundle.get("rows", {})
    if tenant is not None:
        for r in rows.get("runs", []):
            r["tenant"] = tenant
    Store(db_path).close()  # ensure the schema/migrations exist in the target
    conn = sqlite3.connect(db_path)
    counts: dict[str, int] = {}
    try:
        run_ids = [r.get("run_id") for r in rows.get("runs", [])]
        with conn:
            # detection_hits has no primary key, so a re-import would duplicate it:
            # clear this exercise's hits first, then insert fresh.
            if run_ids:
                ph = ",".join("?" * len(run_ids))
                conn.execute(f"DELETE FROM detection_hits WHERE run_id IN ({ph})", run_ids)
            for table in _TABLES:
                trows = rows.get(table, [])
                counts[table] = 0
                for row in trows:
                    cols = list(row.keys())
                    placeholders = ",".join("?" * len(cols))
                    # runs/observations/scores have PKs -> REPLACE is idempotent;
                    # detection_hits was cleared above -> plain INSERT.
                    verb = "INSERT INTO" if table == "detection_hits" else "INSERT OR REPLACE INTO"
                    conn.execute(
                        f"{verb} {table} ({','.join(cols)}) VALUES ({placeholders})",
                        [row[c] for c in cols],
                    )
                    counts[table] += 1
    finally:
        conn.close()
    return {"ok": True, "exercise": bundle.get("exercise"),
            "runner_id": bundle.get("runner_id", ""), "imported": counts}
