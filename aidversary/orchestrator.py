"""Continuous orchestration (phase 2).

Phase 1 fires one loop turn from the console. Phase 2 makes it *continuous*: a
campaign repeats turns at an interval, survives restarts (durable state in
SQLite) and can resume where it left off.

We do not stand up Temporal here. We define the ``Orchestrator`` interface and
an in-process implementation, ``ContinuousScheduler``, with injectable clock and
'sleep' so the tests are instant and deterministic. A ``TemporalOrchestrator``
would be the production adapter (documented), translating each cycle into an
activity of a durable workflow; the cycle logic does not change.

Properties preserved from the core: the kill switch is checked before each
cycle (fail-closed) and every campaign transition is recorded in the trace.
"""
from __future__ import annotations

import sqlite3
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Protocol

_CAMPAIGN_SCHEMA = """
CREATE TABLE IF NOT EXISTS campaigns (
    campaign_id TEXT PRIMARY KEY,
    exercise TEXT NOT NULL,
    scope_hash TEXT NOT NULL,
    interval_seconds REAL NOT NULL,
    max_cycles INTEGER,
    cycles_done INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_result TEXT
);
CREATE TABLE IF NOT EXISTS campaign_cycles (
    campaign_id TEXT NOT NULL,
    cycle INTEGER NOT NULL,
    started_at TEXT NOT NULL,
    ended_at TEXT,
    runs INTEGER NOT NULL DEFAULT 0,
    stopped_by_kill_switch INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (campaign_id, cycle)
);
"""


@dataclass
class CampaignState:
    campaign_id: str
    exercise: str
    scope_hash: str
    interval_seconds: float
    max_cycles: int | None
    cycles_done: int
    status: str            # pending|running|paused|completed|killed|error

    @property
    def finished(self) -> bool:
        return self.status in {"completed", "killed", "error"}


class CampaignStore:
    """Durable campaign state. Shares the Store's SQLite file."""

    def __init__(self, path: str | Path = "aidversary.sqlite") -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.path)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_CAMPAIGN_SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def upsert(self, st: CampaignState, now: datetime) -> None:
        self._conn.execute(
            "INSERT INTO campaigns (campaign_id, exercise, scope_hash, "
            "interval_seconds, max_cycles, cycles_done, status, created_at, updated_at) "
            "VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(campaign_id) DO UPDATE SET "
            "cycles_done=excluded.cycles_done, status=excluded.status, "
            "updated_at=excluded.updated_at",
            (st.campaign_id, st.exercise, st.scope_hash, st.interval_seconds,
             st.max_cycles, st.cycles_done, st.status,
             now.isoformat(), now.isoformat()),
        )
        self._conn.commit()

    def record_cycle(self, campaign_id: str, cycle: int, started: datetime,
                     ended: datetime, runs: int, killed: bool) -> None:
        self._conn.execute(
            "INSERT INTO campaign_cycles (campaign_id, cycle, started_at, ended_at, "
            "runs, stopped_by_kill_switch) VALUES (?,?,?,?,?,?) "
            "ON CONFLICT(campaign_id, cycle) DO UPDATE SET ended_at=excluded.ended_at, "
            "runs=excluded.runs, stopped_by_kill_switch=excluded.stopped_by_kill_switch",
            (campaign_id, cycle, started.isoformat(), ended.isoformat(),
             runs, 1 if killed else 0),
        )
        self._conn.commit()

    def delete(self, campaign_id: str) -> None:
        """Remove a campaign and its cycle history (used to re-schedule cleanly)."""
        self._conn.execute("DELETE FROM campaign_cycles WHERE campaign_id=?", (campaign_id,))
        self._conn.execute("DELETE FROM campaigns WHERE campaign_id=?", (campaign_id,))
        self._conn.commit()

    def load(self, campaign_id: str) -> CampaignState | None:
        row = self._conn.execute(
            "SELECT * FROM campaigns WHERE campaign_id=?", (campaign_id,)).fetchone()
        if row is None:
            return None
        return CampaignState(
            campaign_id=row["campaign_id"], exercise=row["exercise"],
            scope_hash=row["scope_hash"], interval_seconds=row["interval_seconds"],
            max_cycles=row["max_cycles"], cycles_done=row["cycles_done"],
            status=row["status"],
        )

    def list(self) -> list[CampaignState]:
        return [self.load(r["campaign_id"]) for r in self._conn.execute(
            "SELECT campaign_id FROM campaigns ORDER BY created_at")]


class LoopLike(Protocol):
    """The minimum the orchestrator needs from an emulation loop."""
    def run(self, max_steps: int = ...) -> object: ...


class Orchestrator(ABC):
    """Orchestration interface. ``ContinuousScheduler`` is the phase 2 one;
    ``TemporalOrchestrator`` would be the durable production adapter."""

    @abstractmethod
    def run_campaign(self, campaign_id: str) -> CampaignState:
        ...


@dataclass
class CycleReport:
    cycle: int
    runs: int
    stopped_by_kill_switch: bool


class ContinuousScheduler(Orchestrator):
    """Repeats loop turns at an interval, with durable state.

    ``clock`` and ``sleep`` are injected for deterministic tests. ``loop_factory``
    creates a fresh loop per cycle (clean planner state each turn); if state
    continuity between cycles is preferred, pass a single loop and a factory
    that returns it.
    """

    def __init__(
        self,
        *,
        store: CampaignStore,
        loop_factory: Callable[[], LoopLike],
        kill_switch=None,
        clock: Callable[[], datetime] | None = None,
        sleep: Callable[[float], None] | None = None,
        on_cycle: Callable[[CycleReport], None] | None = None,
        max_steps: int = 100,
    ) -> None:
        self.store = store
        self.loop_factory = loop_factory
        self.kill_switch = kill_switch
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.sleep = sleep or time.sleep
        self.on_cycle = on_cycle
        self.max_steps = max_steps

    def create_campaign(
        self, *, campaign_id: str, exercise: str, scope_hash: str,
        interval_seconds: float, max_cycles: int | None,
    ) -> CampaignState:
        st = CampaignState(
            campaign_id=campaign_id, exercise=exercise, scope_hash=scope_hash,
            interval_seconds=interval_seconds, max_cycles=max_cycles,
            cycles_done=0, status="pending",
        )
        self.store.upsert(st, self.clock())
        return st

    def run_campaign(self, campaign_id: str) -> CampaignState:
        st = self.store.load(campaign_id)
        if st is None:
            raise ValueError(f"unknown campaign: {campaign_id}")
        if st.finished:
            return st

        st.status = "running"
        self.store.upsert(st, self.clock())

        while st.max_cycles is None or st.cycles_done < st.max_cycles:
            # Fail-closed: check the kill switch BEFORE each cycle.
            if self.kill_switch is not None and self.kill_switch.is_engaged:
                st.status = "killed"
                self.store.upsert(st, self.clock())
                return st

            cycle = st.cycles_done + 1
            started = self.clock()
            loop = self.loop_factory()
            result = loop.run(max_steps=self.max_steps)
            runs = len(getattr(result, "reports", []) or [])
            killed = bool(getattr(result, "stopped_by_kill_switch", False))
            ended = self.clock()

            self.store.record_cycle(campaign_id, cycle, started, ended, runs, killed)
            st.cycles_done = cycle
            st.status = "killed" if killed else "running"
            self.store.upsert(st, self.clock())

            if self.on_cycle is not None:
                self.on_cycle(CycleReport(cycle=cycle, runs=runs,
                                          stopped_by_kill_switch=killed))
            if killed:
                return st

            # Is there another cycle? Wait the interval (injectable sleep).
            if st.max_cycles is None or st.cycles_done < st.max_cycles:
                if st.interval_seconds > 0:
                    self.sleep(st.interval_seconds)

        st.status = "completed"
        self.store.upsert(st, self.clock())
        return st
