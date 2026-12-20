"""Persistencia de resultados en SQLite (fase 1).

Guarda runs, observaciones, alertas y puntuaciones. Un Run es inmutable una vez
cerrado: aqui solo se insertan filas, no se actualizan las de un run cerrado. La
cobertura no se guarda a mano, se deriva de los runs (ver ``coverage``).

PostgreSQL con JSONB llega cuando haya ejecucion continua o varios usuarios
(propuesta: "Almacenamiento"). La interfaz se mantiene pequena para poder
cambiar el backend sin tocar el bucle.
"""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Iterator

from .models import DetectionHit, Observation, Run, Score

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    procedure_id TEXT NOT NULL,
    procedure_version TEXT NOT NULL,
    procedure_hash TEXT NOT NULL,
    technique_id TEXT NOT NULL,
    host TEXT NOT NULL,
    user TEXT NOT NULL,
    marker TEXT NOT NULL,
    command TEXT NOT NULL,
    exercise TEXT NOT NULL,
    scope_hash TEXT NOT NULL,
    campaign TEXT,
    tenant TEXT,
    started_at TEXT,
    ended_at TEXT,
    clock_offset_seconds REAL,
    exit_code INTEGER,
    stdout_hash TEXT,
    pid INTEGER,
    status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS observations (
    run_id TEXT NOT NULL,
    siem TEXT NOT NULL,
    question TEXT NOT NULL,
    query TEXT NOT NULL,
    event_count INTEGER NOT NULL,
    evidence_ids TEXT,
    ingest_lag_seconds REAL,
    PRIMARY KEY (run_id, siem, question)
);
CREATE TABLE IF NOT EXISTS detection_hits (
    run_id TEXT NOT NULL,
    siem TEXT NOT NULL,
    rule TEXT NOT NULL,
    severity TEXT,
    event_time TEXT,
    alert_time TEXT,
    host TEXT,
    user TEXT
);
CREATE TABLE IF NOT EXISTS scores (
    run_id TEXT NOT NULL,
    siem TEXT NOT NULL,
    result TEXT NOT NULL,
    time_to_detection_seconds REAL,
    rubric_version TEXT NOT NULL,
    explanation TEXT,
    PRIMARY KEY (run_id, siem)
);
"""


class Store:
    def __init__(self, path: str | Path = "aidversary.sqlite") -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)
        self._migrate()
        self._conn.commit()

    def _migrate(self) -> None:
        """Migraciones aditivas y no destructivas para BDs ya existentes."""
        cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(runs)")}
        if "tenant" not in cols:   # multi-tenant (fase 5): columna anadida despues
            self._conn.execute("ALTER TABLE runs ADD COLUMN tenant TEXT")

    def close(self) -> None:
        self._conn.close()

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        try:
            yield self._conn
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise

    # ---- escritura -------------------------------------------------------

    def save_run(self, run: Run) -> None:
        row = run.to_row()
        cols = ", ".join(row.keys())
        ph = ", ".join(["?"] * len(row))
        with self._tx() as c:
            c.execute(
                f"INSERT INTO runs ({cols}) VALUES ({ph}) "
                f"ON CONFLICT(run_id) DO UPDATE SET status=excluded.status, "
                f"ended_at=excluded.ended_at, exit_code=excluded.exit_code, "
                f"stdout_hash=excluded.stdout_hash, pid=excluded.pid, "
                f"clock_offset_seconds=excluded.clock_offset_seconds",
                list(row.values()),
            )

    def save_observation(self, obs: Observation) -> None:
        with self._tx() as c:
            c.execute(
                "INSERT INTO observations "
                "(run_id, siem, question, query, event_count, evidence_ids, ingest_lag_seconds) "
                "VALUES (?,?,?,?,?,?,?) ON CONFLICT(run_id, siem, question) DO UPDATE SET "
                "event_count=excluded.event_count, query=excluded.query, "
                "evidence_ids=excluded.evidence_ids, ingest_lag_seconds=excluded.ingest_lag_seconds",
                (obs.run_id, obs.siem, obs.question, obs.query, obs.event_count,
                 ",".join(obs.evidence_ids), obs.ingest_lag_seconds),
            )

    def save_hit(self, hit: DetectionHit) -> None:
        with self._tx() as c:
            c.execute(
                "INSERT INTO detection_hits "
                "(run_id, siem, rule, severity, event_time, alert_time, host, user) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (hit.run_id, hit.siem, hit.rule, hit.severity,
                 hit.event_time.isoformat() if hit.event_time else None,
                 hit.alert_time.isoformat() if hit.alert_time else None,
                 hit.host, hit.user),
            )

    def save_score(self, score: Score) -> None:
        with self._tx() as c:
            c.execute(
                "INSERT INTO scores "
                "(run_id, siem, result, time_to_detection_seconds, rubric_version, explanation) "
                "VALUES (?,?,?,?,?,?) ON CONFLICT(run_id, siem) DO UPDATE SET "
                "result=excluded.result, time_to_detection_seconds=excluded.time_to_detection_seconds, "
                "rubric_version=excluded.rubric_version, explanation=excluded.explanation",
                (score.run_id, score.siem, score.result.value,
                 score.time_to_detection_seconds, score.rubric_version, score.explanation),
            )

    # ---- lectura ---------------------------------------------------------

    def runs_for_exercise(self, exercise: str) -> list[sqlite3.Row]:
        return list(self._conn.execute(
            "SELECT * FROM runs WHERE exercise=? ORDER BY started_at", (exercise,)))

    def scores_for_exercise(self, exercise: str) -> list[sqlite3.Row]:
        return list(self._conn.execute(
            "SELECT s.*, r.technique_id, r.host FROM scores s "
            "JOIN runs r ON r.run_id = s.run_id WHERE r.exercise=? "
            "ORDER BY r.started_at", (exercise,)))

    def coverage(self, exercise: str) -> list[dict]:
        """Vista de cobertura derivada de los runs: por tecnica x host x SIEM,
        el ultimo resultado y cuando se probo. La cobertura no se guarda a mano.
        """
        rows = self._conn.execute(
            "SELECT r.technique_id, r.host, s.siem, s.result, r.ended_at "
            "FROM scores s JOIN runs r ON r.run_id = s.run_id "
            "WHERE r.exercise=? ORDER BY r.ended_at", (exercise,))
        latest: dict[tuple, dict] = {}
        for row in rows:
            key = (row["technique_id"], row["host"], row["siem"])
            latest[key] = {
                "technique_id": row["technique_id"],
                "host": row["host"],
                "siem": row["siem"],
                "result": row["result"],
                "last_tested": row["ended_at"],
            }
        return list(latest.values())

    def latest_results(self, exercise: str) -> list[dict]:
        """Como ``coverage`` pero con el tiempo hasta deteccion por celda.

        Es la entrada del informe de cobertura con caducidad (``coverage.py``):
        ultimo resultado por tecnica x host x SIEM, con ``last_tested`` y TTD.
        """
        rows = self._conn.execute(
            "SELECT r.technique_id, r.host, s.siem, s.result, r.ended_at, "
            "s.time_to_detection_seconds AS ttd "
            "FROM scores s JOIN runs r ON r.run_id = s.run_id "
            "WHERE r.exercise=? ORDER BY r.ended_at", (exercise,))
        latest: dict[tuple, dict] = {}
        for row in rows:
            key = (row["technique_id"], row["host"], row["siem"])
            latest[key] = {
                "technique_id": row["technique_id"],
                "host": row["host"],
                "siem": row["siem"],
                "result": row["result"],
                "last_tested": row["ended_at"],
                "time_to_detection_seconds": row["ttd"],
            }
        return list(latest.values())

    def exercises(self) -> list[str]:
        """Ejercicios con al menos un run (para informes y dashboards)."""
        return [r["exercise"] for r in self._conn.execute(
            "SELECT DISTINCT exercise FROM runs ORDER BY exercise")]

    def tenants(self) -> list[str]:
        """Inquilinos (clientes) con al menos un run. Multi-tenant fase 5."""
        return [r["tenant"] for r in self._conn.execute(
            "SELECT DISTINCT tenant FROM runs WHERE tenant IS NOT NULL "
            "AND tenant <> '' ORDER BY tenant")]

    def exercises_for_tenant(self, tenant: str) -> list[str]:
        return [r["exercise"] for r in self._conn.execute(
            "SELECT DISTINCT exercise FROM runs WHERE tenant=? ORDER BY exercise",
            (tenant,))]

    def measurements(self, exercise: str) -> list[dict]:
        """Historia completa de mediciones de un ejercicio, ordenada en el tiempo.

        A diferencia de ``latest_results`` (solo la ultima por celda), devuelve
        TODAS las puntuaciones con su instante (``runs.ended_at``), para poder
        reconstruir la evolucion: burndown de gaps y transiciones (cierres del
        bucle, correcciones de medicion). Un dict por run puntuado:
        ``technique_id, host, siem, result, ttd, at``.
        """
        rows = self._conn.execute(
            "SELECT r.technique_id, r.host, s.siem, s.result, "
            "s.time_to_detection_seconds AS ttd, r.ended_at AS at "
            "FROM scores s JOIN runs r ON r.run_id = s.run_id "
            "WHERE r.exercise=? ORDER BY r.ended_at, r.started_at", (exercise,))
        return [
            {"technique_id": row["technique_id"], "host": row["host"],
             "siem": row["siem"], "result": row["result"],
             "ttd": row["ttd"], "at": row["at"]}
            for row in rows
        ]

    def correlation_events(self, exercise: str) -> list[dict]:
        """Eventos para correlacionar: un dict por run puntuado, con su alerta
        (si la hubo). Determinista, ordenado por tiempo."""
        rows = self._conn.execute(
            "SELECT r.run_id, r.host, r.technique_id, r.started_at, "
            "s.result, s.time_to_detection_seconds AS ttd "
            "FROM runs r JOIN scores s ON s.run_id = r.run_id "
            "WHERE r.exercise=? ORDER BY r.started_at", (exercise,))
        out: list[dict] = []
        for row in rows:
            hit = self._conn.execute(
                "SELECT rule, severity, alert_time FROM detection_hits "
                "WHERE run_id=? ORDER BY alert_time LIMIT 1", (row["run_id"],)).fetchone()
            out.append({
                "host": row["host"], "technique_id": row["technique_id"],
                "started_at": row["started_at"], "result": row["result"],
                "alerted": row["result"] in ("alertado", "bloqueado"),
                "rule": hit["rule"] if hit else "",
                "severity": hit["severity"] if hit else "",
                "ttd": row["ttd"],
            })
        return out
