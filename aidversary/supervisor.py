"""Runner/agent supervisor (phase 3).

The architecture requires each agent/runner to live in a sandbox with a maximum
lifetime and a heartbeat, and that a hung or overdue one be killed (fine-grained
level of the kill switch), as well as its credentials revoked. Here goes the
supervision logic, independent of the sandbox substrate (container, microVM): it
registers runners, receives heartbeats and decides whom to stop.

Deterministic: the clock is injected; ``check`` does not call ``now()`` on its
own. When killing a runner, it engages the fine-grained kill switch of its scope
(and, through the secrets manager's listener, its leases are revoked).
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum


class RunnerState(str, Enum):
    RUNNING = "running"
    FINISHED = "finished"
    KILLED = "killed"


@dataclass
class Runner:
    runner_id: str
    scope_id: str
    started_at: datetime
    last_heartbeat: datetime
    max_lifetime_seconds: float
    heartbeat_timeout_seconds: float
    state: RunnerState = RunnerState.RUNNING

    def over_age(self, now: datetime) -> bool:
        return (now - self.started_at).total_seconds() > self.max_lifetime_seconds

    def stale(self, now: datetime) -> bool:
        return (now - self.last_heartbeat).total_seconds() > self.heartbeat_timeout_seconds


@dataclass
class KillDecision:
    runner_id: str
    scope_id: str
    reason: str


class Supervisor:
    """Keeps track of live runners and decides whom to stop.

    ``check(now)`` is pure with respect to the clock: it returns the stop
    decisions and applies them (marks the runner and engages the fine-grained
    kill switch of its scope).
    """

    def __init__(self, kill_switch=None) -> None:
        self.kill_switch = kill_switch
        self._runners: dict[str, Runner] = {}

    def register(
        self, *, runner_id: str, scope_id: str, now: datetime,
        max_lifetime_seconds: float, heartbeat_timeout_seconds: float,
    ) -> Runner:
        runner = Runner(
            runner_id=runner_id, scope_id=scope_id, started_at=now,
            last_heartbeat=now, max_lifetime_seconds=max_lifetime_seconds,
            heartbeat_timeout_seconds=heartbeat_timeout_seconds,
        )
        self._runners[runner_id] = runner
        return runner

    def heartbeat(self, runner_id: str, now: datetime) -> bool:
        r = self._runners.get(runner_id)
        if r is None or r.state is not RunnerState.RUNNING:
            return False
        r.last_heartbeat = now
        return True

    def finish(self, runner_id: str) -> None:
        r = self._runners.get(runner_id)
        if r is not None and r.state is RunnerState.RUNNING:
            r.state = RunnerState.FINISHED

    def active(self) -> list[Runner]:
        return [r for r in self._runners.values() if r.state is RunnerState.RUNNING]

    def check(self, now: datetime) -> list[KillDecision]:
        """Kills runners past their lifetime or with an expired heartbeat. Idempotent."""
        decisions: list[KillDecision] = []
        for r in self._runners.values():
            if r.state is not RunnerState.RUNNING:
                continue
            reason = ""
            if r.over_age(now):
                reason = (f"max lifetime exceeded "
                          f"({r.max_lifetime_seconds:.0f}s)")
            elif r.stale(now):
                reason = (f"heartbeat expired "
                          f"(>{r.heartbeat_timeout_seconds:.0f}s without a beat)")
            if reason:
                r.state = RunnerState.KILLED
                if self.kill_switch is not None:
                    self.kill_switch.engage_scope(
                        r.scope_id, reason=reason, who="supervisor")
                decisions.append(KillDecision(
                    runner_id=r.runner_id, scope_id=r.scope_id, reason=reason))
        return sorted(decisions, key=lambda d: d.runner_id)
