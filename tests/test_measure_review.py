"""Measurement streams, second part: what is left out of the samplers, odd files, attempts that never ended, limiter holds."""
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from scanner.internet import campaign, coordinator, measure
from tests.test_coordinator import Cluster, make_cfg
from tests.test_measure import DISKSTATS, make, put_proc, rows, run_with_streams

posix = pytest.mark.skipif(not coordinator.available(), reason="needs POSIX file locks")


def test_a_poll_of_every_sampler_lists_only_the_block_directory_and_never_touches_a_shard_directory(tmp_path, monkeypatch):
    run_dir = tmp_path / "out" / "shard"
    run_dir.mkdir(parents=True)
    (tmp_path / "proc").mkdir()
    (tmp_path / "proc" / "diskstats").write_text(DISKSTATS, encoding="utf-8")
    (tmp_path / "sys" / "block" / "sda").mkdir(parents=True)
    cg = tmp_path / "sys" / "fs" / "cgroup" / "unit"
    cg.mkdir(parents=True)
    (cg / "memory.current").write_text("1\n", encoding="utf-8")
    (cg / "memory.events").write_text("oom 0\n", encoding="utf-8")
    put_proc(tmp_path, 800, "D", cgroup="/unit", wchan="x")
    m, _ = make(tmp_path, mounts={"output": tmp_path / "out"}, usage=lambda p: SimpleNamespace(total=2, used=1, free=1))
    real_listdir, real_stat = os.listdir, os.stat

    def listdir(path=".", *a, **k):
        if Path(path) != tmp_path / "sys" / "block":
            raise AssertionError(f"a listing of {path}")
        return real_listdir(path, *a, **k)

    def stat(path, *a, **k):
        if str(path).startswith(str(run_dir)):
            raise AssertionError(f"a stat of {path}")
        return real_stat(path, *a, **k)

    def refuse(*a, **k):
        raise AssertionError("a directory walk")
    for target in (os, "walk"), (os, "scandir"), (Path, "iterdir"), (Path, "rglob"), (Path, "glob"):
        monkeypatch.setattr(*target, refuse)
    monkeypatch.setattr(os, "listdir", listdir)
    monkeypatch.setattr(os, "stat", stat)
    state = {"shard_states": {"1": {"stages": {"zmap": {"status": "done"}, "network": {"status": "done"}, "favicon": {"status": "running"}},
                                    "run_dir": str(run_dir)}}}
    m.poll({(1, "favicon"): 800}, state)
    monkeypatch.undo()
    for name in ("dstate", "cgroup_10s", "disk_1min", "capacity_5min"):
        c = m.counters()[name]
        assert c["rows"] > 0 and c["write_errors"] == 0 and c["read_errors"] == 0


def test_a_header_is_written_again_when_the_first_line_of_an_existing_file_is_not_the_header(tmp_path):
    path = tmp_path / "campaign" / "moves.csv"
    path.parent.mkdir()
    path.write_text("2026-11-03T00:00:00+00:00,3,archive,a,b,1,2.0,done", encoding="utf-8")      # cut short, no newline
    m, _ = make(tmp_path)
    m.move(4, "archive", "c", "d")
    m.close()
    lines = path.read_text(encoding="utf-8").splitlines()
    header = ",".join(measure.COLUMNS["moves"])
    assert lines[0].startswith("2026-11-03") and lines[1] == header and lines[2].split(",")[1] == "4"
    (tmp_path / "campaign" / "moves.csv").unlink()
    for shard in (5, 6):                                    # a healthy file keeps its one header across reopenings
        m2, _ = make(tmp_path)
        m2.move(shard, "archive", "e", "f")
        m2.close()
    assert path.read_text(encoding="utf-8").count(header) == 1


def test_a_parked_result_needs_a_rise_in_the_limiter_parks_and_a_zero_responsive_shard_has_its_own_cause(tmp_path):
    m, _ = make(tmp_path, codes={77: "limiter"})
    m.attempt_start(1, "network", 1, tmp_path, parks=2)
    m.attempt_end(1, "network", 77, {"status": "pending", "attempts": 0, "limiter_parks": 2}, 0, True, {})       # ended while stopping
    m.attempt_start(1, "network", 1, tmp_path, parks=2)
    m.attempt_end(1, "network", 77, {"status": "pending", "attempts": 0, "limiter_parks": 3}, 0, False, {})
    m.attempt_start(2, "network", 1, tmp_path)
    m.attempt_end(2, "network", 0, {"status": "failed", "attempts": 0, "stop_reason": "zero_responsive"}, 0, False, {})
    a, b, c = rows(tmp_path / "campaign" / "attempts.csv")
    assert (a["result"], a["cause_class"]) == ("not_counted", "limiter")
    assert (b["result"], b["cause_class"]) == ("parked", "limiter")
    assert (c["result"], c["cause_class"]) == ("failed", "zero_responsive")


def test_phases_are_what_the_manifest_gained_since_the_last_attempt_of_the_shard(tmp_path):
    m, _ = make(tmp_path)
    m.attempt_start(1, "network", 1, tmp_path)
    m.attempt_end(1, "network", 0, {"status": "done", "attempts": 0}, 0, False, {"stage_seconds": {"tls": 3.0}})
    m.attempt_start(1, "favicon", 1, tmp_path)
    m.attempt_end(1, "favicon", -9, {"status": "pending", "attempts": 1}, 0, False, {"stage_seconds": {"tls": 3.0, "fetch": 9.0}})
    _, b = rows(tmp_path / "campaign" / "attempts.csv")
    assert (b["phase_reached"], json.loads(b["phase_seconds"])) == ("fetch", {"fetch": 9.0})


@posix
def test_the_coordinator_starts_with_the_streams_off_when_they_cannot_be_set_up(tmp_path, monkeypatch):
    cfg = make_cfg(tmp_path)
    real = measure.Measurements.__init__

    def broken(self, cdir, switches=None, **kw):
        if switches is not None and any(getattr(switches, k) for k in measure.SWITCH.values()):
            raise PermissionError("no access")
        real(self, cdir, switches, **kw)
    monkeypatch.setattr(measure.Measurements, "__init__", broken)
    lines = []
    (tmp_path / "proc").mkdir()
    result = coordinator.run_decoupled(cfg, config_path=tmp_path / "scale.yaml", confirm="tok", log=lines.append, spawn=Cluster(cfg).spawn,
                                       tick=0, sleep=lambda _: None, egress=lambda c: c.vantage.public_egress_ip, alive=lambda p: False,
                                       allow_per_process_limits=True, zmap_lock=tmp_path / "zmap.lock", proc_root=tmp_path / "proc",
                                       sys_root=tmp_path / "proc")
    assert result["complete"]
    assert len([t for t in lines if "measurement streams are off" in t]) == 1
    assert not [p for p in campaign.campaign_dir(cfg).iterdir() if p.name in measure.FILES.values()]


@posix
def test_a_stage_left_running_by_an_earlier_coordinator_gets_an_orphan_attempt_row(tmp_path):
    cfg = make_cfg(tmp_path)
    state = campaign.load_state(cfg)
    stages = {s: coordinator._fresh_stage() for s in coordinator.STAGES}
    stages["zmap"] = coordinator._done_stage()
    stages["network"].update(status="running", owner_pid=4242, attempts=1)
    run_dir = Path(cfg.output_dir) / coordinator.run_id_for(cfg, 0)
    state["shard_states"]["0"] = {"status": "running", "run_id": run_dir.name, "run_dir": str(run_dir), "stages": stages}
    cdir = campaign.campaign_dir(cfg)
    cdir.mkdir(parents=True, exist_ok=True)
    campaign._write_json(cdir / "campaign.json", state)
    assert run_with_streams(cfg, Cluster(cfg), tmp_path)["complete"]
    orphan = [r for r in rows(cdir / "attempts.csv") if r["cause_class"] == "coordinator_stopped"]
    assert [(r["shard"], r["stage"], r["attempt_no"], r["end_utc"], r["exit_code"], r["note"]) for r in orphan] == \
        [("0", "network", "2", "", "", "coordinator gone")]


@posix
def test_a_second_limiter_outage_with_the_same_problem_text_is_written_again_and_each_recovery_has_a_row(tmp_path, monkeypatch):
    from tests.test_limiter_outage_policy import WallClock, drive, with_socket
    monkeypatch.setattr(coordinator, "LIMITER_PROBE_RETRY", 0.0)
    monkeypatch.setattr(coordinator, "LIMITER_PROBE_FRESH", 0.0)
    cfg = with_socket(make_cfg(tmp_path), tmp_path / "limiter.sock")
    calls = []

    def probe(_cfg):
        calls.append(1)
        n = len(calls)
        return "ConnectionRefusedError: no daemon" if n <= 3 or 7 <= n <= 9 else None
    (tmp_path / "fake_proc").mkdir(exist_ok=True)
    result, _ = drive(cfg, Cluster(cfg), tmp_path, WallClock(), limiter_probe=probe, proc_root=tmp_path / "fake_proc",
                      sys_root=tmp_path / "fake_proc")
    assert result["complete"] and len(calls) > 9
    got = [r["decision"] for r in rows(campaign.campaign_dir(cfg) / "decisions.csv") if r["decision"] in ("hold_starts", "release_starts")]
    assert got == ["hold_starts", "release_starts", "hold_starts", "release_starts"]


@posix
def test_no_release_row_is_written_when_the_campaign_halts(tmp_path):
    cfg = make_cfg(tmp_path, shards=2)
    run_with_streams(cfg, Cluster(cfg, fail={("zmap", 0): [1, 1, 1]}), tmp_path)
    dec = rows(campaign.campaign_dir(cfg) / "decisions.csv")
    assert [r for r in dec if r["decision"] == "halt"] and not [r for r in dec if r["decision"] == "release_sweep"]
