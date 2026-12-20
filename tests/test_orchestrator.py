"""Orquestador continuo: ciclos durables, intervalo, reanudacion y kill switch.

Reloj y 'sleep' inyectados -> instantaneo y determinista.
"""
from datetime import datetime, timedelta, timezone

from aidversary.killswitch import KillSwitch
from aidversary.orchestrator import CampaignStore, ContinuousScheduler


class _FakeClock:
    def __init__(self):
        self.t = datetime(2026, 1, 1, tzinfo=timezone.utc)
    def __call__(self):
        self.t += timedelta(seconds=1)
        return self.t


class _Result:
    def __init__(self, reports, killed):
        self.reports = list(range(reports))
        self.stopped_by_kill_switch = killed


class _FakeLoop:
    """Bucle de mentira: devuelve un resultado con N reports."""
    def __init__(self, reports=3, killed=False):
        self._reports = reports
        self._killed = killed
    def run(self, max_steps=100):
        return _Result(self._reports, self._killed)


def _scheduler(tmp_path, loop_factory, kill=None, sleeps=None):
    store = CampaignStore(tmp_path / "c.sqlite")
    return ContinuousScheduler(
        store=store, loop_factory=loop_factory, kill_switch=kill,
        clock=_FakeClock(), sleep=(sleeps.append if sleeps is not None else (lambda s: None)),
    ), store


def test_runs_fixed_number_of_cycles(tmp_path):
    sched, store = _scheduler(tmp_path, lambda: _FakeLoop(reports=2))
    sched.create_campaign(campaign_id="c1", exercise="e", scope_hash="h",
                          interval_seconds=60, max_cycles=3)
    st = sched.run_campaign("c1")
    assert st.status == "completed"
    assert st.cycles_done == 3


def test_sleeps_between_cycles_not_after_last(tmp_path):
    sleeps: list[float] = []
    sched, _ = _scheduler(tmp_path, lambda: _FakeLoop(), sleeps=sleeps)
    sched.create_campaign(campaign_id="c1", exercise="e", scope_hash="h",
                          interval_seconds=60, max_cycles=3)
    sched.run_campaign("c1")
    # 3 ciclos => se duerme 2 veces (entre ciclos, no tras el ultimo).
    assert sleeps == [60, 60]


def test_resume_continues_from_persisted_state(tmp_path):
    sched, store = _scheduler(tmp_path, lambda: _FakeLoop())
    sched.create_campaign(campaign_id="c1", exercise="e", scope_hash="h",
                          interval_seconds=0, max_cycles=5)
    sched.run_campaign("c1")
    # Nuevo scheduler sobre el MISMO store: la campana ya esta completa.
    sched2 = ContinuousScheduler(store=store, loop_factory=lambda: _FakeLoop(),
                                 clock=_FakeClock(), sleep=lambda s: None)
    st = sched2.run_campaign("c1")
    assert st.status == "completed" and st.cycles_done == 5


def test_kill_switch_stops_before_cycle(tmp_path):
    kill = KillSwitch()
    calls = {"n": 0}
    def factory():
        calls["n"] += 1
        return _FakeLoop()
    sched, _ = _scheduler(tmp_path, factory, kill=kill)
    sched.create_campaign(campaign_id="c1", exercise="e", scope_hash="h",
                          interval_seconds=0, max_cycles=10)
    kill.engage(reason="test", who="ray")
    st = sched.run_campaign("c1")
    assert st.status == "killed"
    assert st.cycles_done == 0
    assert calls["n"] == 0   # no se ejecuto ningun ciclo


def test_kill_mid_campaign_via_loop_result(tmp_path):
    # El bucle devuelve stopped_by_kill_switch en el primer ciclo.
    sched, _ = _scheduler(tmp_path, lambda: _FakeLoop(killed=True))
    sched.create_campaign(campaign_id="c1", exercise="e", scope_hash="h",
                          interval_seconds=0, max_cycles=10)
    st = sched.run_campaign("c1")
    assert st.status == "killed"
    assert st.cycles_done == 1
