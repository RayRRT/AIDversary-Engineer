"""Supervisor de runners/agentes (fase 3).

La arquitectura pide que cada agente/runner viva en un sandbox con vida maxima y
heartbeat, y que uno colgado o pasado de tiempo se mate (nivel fino del kill
switch), ademas de revocar sus credenciales. Aqui va la logica de supervision,
independiente del sustrato de sandbox (contenedor, microVM): registra runners,
recibe latidos y decide a quien parar.

Determinista: el reloj se inyecta; ``check`` no llama a ``now()`` por su cuenta.
Al matar un runner, engancha el kill switch fino de su alcance (y, por el oyente
del gestor de secretos, se revocan sus leases).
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
    """Lleva la cuenta de runners vivos y decide a quien parar.

    ``check(now)`` es puro respecto al reloj: devuelve las decisiones de parada y
    las aplica (marca el runner y engancha el kill switch fino de su alcance).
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
        """Mata runners pasados de vida o con heartbeat vencido. Idempotente."""
        decisions: list[KillDecision] = []
        for r in self._runners.values():
            if r.state is not RunnerState.RUNNING:
                continue
            reason = ""
            if r.over_age(now):
                reason = (f"vida maxima superada "
                          f"({r.max_lifetime_seconds:.0f}s)")
            elif r.stale(now):
                reason = (f"heartbeat vencido "
                          f"(>{r.heartbeat_timeout_seconds:.0f}s sin latido)")
            if reason:
                r.state = RunnerState.KILLED
                if self.kill_switch is not None:
                    self.kill_switch.engage_scope(
                        r.scope_id, reason=reason, who="supervisor")
                decisions.append(KillDecision(
                    runner_id=r.runner_id, scope_id=r.scope_id, reason=reason))
        return sorted(decisions, key=lambda d: d.runner_id)
