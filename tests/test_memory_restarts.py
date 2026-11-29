"""A stage ended by signal 9 is started again without using an attempt, up to a cap per shard, and every case is recorded."""
import csv
from pathlib import Path

import pytest

from scanner.internet import campaign, coordinator
from scanner.internet.config import load_config
from tests.test_coordinator import Cluster, seed_state, state_of
from tests.test_limiter_outage_policy import Recorder, WallClock, with_socket, drive as limiter_drive
from tests.helpers import LIMITS_ON
from tests.test_scale import _cfg
from tests.test_watchdog import Rig, drive
from tests.test_watchdog import make_cfg as watchdog_cfg
from tests.test_watchdog import stage as watchdog_stage

pytestmark = pytest.mark.skipif(not coordinator.available(), reason="needs POSIX file locks")


def make_cfg(tmp_path, shards=3, **ops):
    return load_config(_cfg(tmp_path, sample={"fraction": 0.0001, "seed": 4, "shards": shards}, operations={**LIMITS_ON, **ops}))


def run_logged(cfg, cluster, tmp_path, **kw):
    lines = []
    (tmp_path / "proc").mkdir(exist_ok=True)
    kw.update(log=lines.append, proc_root=tmp_path / "proc", sys_root=tmp_path / "sys")
    result = coordinator.run_decoupled(
        cfg, config_path=tmp_path / "scale.yaml", confirm="tok", spawn=cluster.spawn, tick=0, sleep=kw.pop("sleep", lambda _: None),
        egress=lambda c: c.vantage.public_egress_ip, alive=lambda p: False, allow_per_process_limits=True,
        zmap_lock=tmp_path / "zmap.lock", **kw)
    return result, lines


def attempts_of(cfg, shard, stage):
    with (campaign.campaign_dir(cfg) / "attempts.csv").open(encoding="utf-8", newline="") as fh:
        return [r for r in csv.DictReader(fh) if (r["shard"], r["stage"]) == (str(shard), stage)]


def rec(cfg, shard=1, name="network"):
    return state_of(cfg)["shard_states"][str(shard)]["stages"][name]


def test_kills_up_to_the_cap_use_no_attempt_and_each_one_is_recorded(tmp_path):
    cfg = make_cfg(tmp_path)
    cluster = Cluster(cfg, fail={("network", 1): [-9, -9, -9]})
    result, lines = run_logged(cfg, cluster, tmp_path)
    st = rec(cfg)
    assert result["complete"] and st["status"] == "done" and st["attempts"] == 0 and st["memory_restarts"] == 3
    assert cluster.events.count(("start", "network", 1)) == 4
    rows = attempts_of(cfg, 1, "network")
    assert [(r["signal"], r["cause_class"], r["counted"], r["result"], r["memory_restarts"]) for r in rows] == [
        ("9", "memory", "no", "not_counted", "1"), ("9", "memory", "no", "not_counted", "2"), ("9", "memory", "no", "not_counted", "3"),
        ("", "ok", "no", "ok", "3")]
    assert [r["attempt_no"] for r in rows] == ["1", "1", "1", "1"]
    assert [line for line in lines if "killed by signal 9" in line] == [
        f"[coordinator] shard 2/3 network was killed by signal 9 (possibly by the memory limit); not counted (memory restart {n}/3 of this shard)"
        for n in (1, 2, 3)]
    assert "memory_restarts" not in rec(cfg, 0)


def test_the_next_kill_after_the_cap_uses_an_attempt(tmp_path):
    cfg = make_cfg(tmp_path)
    cluster = Cluster(cfg, fail={("network", 1): [-9] * 4})
    result, _ = run_logged(cfg, cluster, tmp_path)
    st = rec(cfg)
    assert result["complete"] and st["status"] == "done" and st["memory_restarts"] == 3 and st["attempts"] == 1
    rows = attempts_of(cfg, 1, "network")
    assert [(r["counted"], r["cause_class"], r["result"]) for r in rows] == [
        ("no", "memory", "not_counted")] * 3 + [("yes", "signal", "retry"), ("no", "ok", "ok")]


def test_kills_without_end_fail_the_stage_after_the_cap_and_the_attempts(tmp_path):
    cfg = make_cfg(tmp_path)
    cluster = Cluster(cfg, fail={("network", 1): -9})
    result, _ = run_logged(cfg, cluster, tmp_path)
    st = rec(cfg)
    assert not result["complete"] and st["status"] == "failed" and st["attempts"] == 3 and st["memory_restarts"] == 3
    assert cluster.events.count(("start", "network", 1)) == 6


def test_the_cap_is_a_knob_and_zero_counts_every_kill(tmp_path):
    cfg = make_cfg(tmp_path, memory_kill_restarts=1)
    cluster = Cluster(cfg, fail={("network", 1): [-9, -9, 0]})
    run_logged(cfg, cluster, tmp_path)
    assert (rec(cfg)["memory_restarts"], rec(cfg)["attempts"]) == (1, 1)
    other = tmp_path / "zero"
    other.mkdir()
    cfg = make_cfg(other, memory_kill_restarts=0)
    cluster = Cluster(cfg, fail={("network", 1): [-9, 0]})
    run_logged(cfg, cluster, other)
    assert (rec(cfg).get("memory_restarts", 0), rec(cfg)["attempts"]) == (0, 1)


def test_the_cap_counts_all_stages_of_a_shard_together(tmp_path):
    cfg = make_cfg(tmp_path, memory_kill_restarts=2)
    cluster = Cluster(cfg, fail={("network", 1): [-9, -9], ("favicon", 1): [-9, 0]})
    run_logged(cfg, cluster, tmp_path)
    assert rec(cfg)["memory_restarts"] == 2 and rec(cfg)["attempts"] == 0
    fav = rec(cfg, 1, "favicon")
    assert fav.get("memory_restarts", 0) == 0 and fav["attempts"] == 1 and fav["status"] == "done"


@pytest.mark.parametrize("rc", [-15, -10, -6, -11])
def test_other_signals_are_ordinary_failed_attempts(tmp_path, rc):
    cfg = make_cfg(tmp_path)
    cluster = Cluster(cfg, fail={("network", 1): [rc, 0]})
    run_logged(cfg, cluster, tmp_path)
    st = rec(cfg)
    assert st["attempts"] == 1 and "memory_restarts" not in st
    first = attempts_of(cfg, 1, "network")[0]
    assert first["signal"] == str(-rc) and first["counted"] == "yes" and first["cause_class"] != "memory"


def test_a_stop_by_the_coordinator_is_not_a_memory_kill(tmp_path, monkeypatch):
    cfg = make_cfg(tmp_path)
    cluster = Cluster(cfg, durations={("network", 0): 10000, ("zmap", 1): 10000})
    monkeypatch.setattr(coordinator, "_kill_tree", lambda proc: proc.kill())      # the escalation ends the tree with signal 9
    monkeypatch.setattr(coordinator, "STOP_GRACE_SECONDS", -1.0)
    switch = Path(cfg.kill_switch_file)
    switch.parent.mkdir(parents=True, exist_ok=True)

    def sleep(_):
        if ("start", "zmap", 1) in cluster.events and ("start", "network", 0) in cluster.events:
            switch.write_text("stop")
    result, lines = run_logged(cfg, cluster, tmp_path, sleep=sleep)
    assert result["stopped"]["reason"] == "kill_switch"
    assert any(p.rc == -9 for p in cluster.procs)
    for entry in state_of(cfg)["shard_states"].values():
        assert all(s["attempts"] == 0 and "memory_restarts" not in s for s in entry["stages"].values())
    assert not [line for line in lines if "signal 9" in line]
    assert not [r for r in attempts_of(cfg, 0, "network") if r["cause_class"] == "memory"]


def test_a_watchdog_kill_is_a_hang_and_never_a_memory_kill(tmp_path, monkeypatch):
    cfg = watchdog_cfg(tmp_path)
    rig = Rig(tmp_path, cfg, freezes={("network", 1): 1})
    _, lines = drive(tmp_path, cfg, rig, monkeypatch)             # the watchdog ends the frozen worker with signal 9
    st = watchdog_stage(cfg, 1, "network")
    assert st["hang_restarts"] == 1 and "memory_restarts" not in st and st["attempts"] == 0
    assert not [line for line in lines if "killed by signal 9" in line]
    rows = attempts_of(cfg, 1, "network")
    assert rows[0]["cause_class"] == "hang" and rows[0]["memory_restarts"] == "0"


def test_a_hang_past_its_cap_that_ends_with_signal_9_is_an_ordinary_failed_attempt(tmp_path, monkeypatch):
    cfg = watchdog_cfg(tmp_path, hung_stage_restarts=0)
    rig = Rig(tmp_path, cfg, freezes={("network", 1): 1})
    drive(tmp_path, cfg, rig, monkeypatch)
    st = watchdog_stage(cfg, 1, "network")
    assert st["attempts"] == 1 and "memory_restarts" not in st


def test_a_kill_past_the_cap_has_no_memory_cause_and_no_counter_change(tmp_path):
    cfg = make_cfg(tmp_path, memory_kill_restarts=1)
    cluster = Cluster(cfg, fail={("network", 1): [-9, -9, 0]})
    run_logged(cfg, cluster, tmp_path)
    rows = attempts_of(cfg, 1, "network")
    assert [(r["cause_class"], r["counted"], r["memory_restarts"]) for r in rows] == [("memory", "no", "1"), ("signal", "yes", "1"), ("ok", "no", "1")]


def test_the_count_survives_a_restart_of_the_coordinator(tmp_path):
    cfg = make_cfg(tmp_path)
    entry = coordinator._entry_for(cfg, 1, None)
    entry["stages"]["zmap"] = {**coordinator._done_stage()}
    entry["stages"]["network"].update(memory_restarts=2)
    entry["status"] = "zmap_done"
    seed_state(cfg, {1: entry})
    cluster = Cluster(cfg, fail={("network", 1): [-9, -9, 0]})
    result, _ = run_logged(cfg, cluster, tmp_path)
    st = rec(cfg)
    assert result["complete"] and st["memory_restarts"] == 3 and st["attempts"] == 1       # kill 3 was free, kill 4 was counted
    assert [r["counted"] for r in attempts_of(cfg, 1, "network")] == ["no", "yes", "no"]


def test_a_killed_favicon_stage_gets_a_free_restart_too(tmp_path):
    cfg = make_cfg(tmp_path)
    cluster = Cluster(cfg, fail={("favicon", 1): [-9, 0]})
    result, lines = run_logged(cfg, cluster, tmp_path)
    fav = rec(cfg, 1, "favicon")
    assert result["complete"] and fav["status"] == "done" and fav["attempts"] == 0 and fav["memory_restarts"] == 1
    assert [(r["cause_class"], r["counted"]) for r in attempts_of(cfg, 1, "favicon")] == [("memory", "no"), ("ok", "no")]
    assert [line for line in lines if "favicon was killed by signal 9" in line]


def test_a_kill_while_the_limiter_does_not_answer_waits_for_it_and_uses_no_attempt(tmp_path, monkeypatch):
    monkeypatch.setattr(coordinator, "LIMITER_PROBE_RETRY", 0.0)
    monkeypatch.setattr(coordinator, "LIMITER_PROBE_FRESH", 0.0)
    cfg = with_socket(make_cfg(tmp_path), tmp_path / "limiter.sock")
    clock = WallClock()
    cluster = Recorder(cfg, clock, fail={("network", 1): [-9, 0]})
    state = {"down": False}
    real = cluster.outcome

    def outcome(proc):
        rc = real(proc)
        if rc == -9:
            state["down"] = True
            state["until"] = clock.t + 120
        return rc
    cluster.outcome = outcome

    def probe(c):
        if state["down"] and clock.t < state["until"]:
            return "down"
        return None
    result, _ = limiter_drive(cfg, cluster, tmp_path, clock, limiter_probe=probe)
    st = rec(cfg)
    assert result["complete"] and st["attempts"] == 0 and st["memory_restarts"] == 1
    starts = [t for t, stage, i in cluster.starts if (stage, i) == ("network", 1)]
    assert len(starts) == 2 and starts[1] >= state["until"]
