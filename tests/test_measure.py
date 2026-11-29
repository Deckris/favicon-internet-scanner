"""Measurement streams: column lists, timers on an injected clock, fake /proc and /sys trees, failure handling, switches."""
import csv
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from scanner.internet import campaign, coordinator, measure
from scanner.internet.config import MEASURE_DEFAULTS, load_config
from tests.test_coordinator import Cluster, make_cfg, run, state_of
from tests.test_scale import _cfg


class Clock:
    def __init__(self, now=1_700_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


def rows(path):
    with open(path, encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def make(tmp_path, clock=None, **kw):
    kw.setdefault("proc_root", tmp_path / "proc")
    kw.setdefault("sys_root", tmp_path / "sys")
    (tmp_path / "proc").mkdir(exist_ok=True)
    (tmp_path / "campaign").mkdir(exist_ok=True)
    lines = []
    m = measure.Measurements(tmp_path / "campaign", kw.pop("switches", None), clock=clock or Clock(), log=lines.append, **kw)
    return m, lines


def stat_line(pid, state, name="stage worker (x)"):
    return f"{pid} ({name}) {state} 1 {pid} {pid} 0 -1 4194560 100 0 0 0 1 1 0 0 20 0 1 0 5000 1000 100 18446744073709551615\n"


def put_proc(tmp_path, pid, state, cgroup=None, wchan=None, name="stage worker (x)"):
    d = tmp_path / "proc" / str(pid)
    d.mkdir(parents=True, exist_ok=True)
    (d / "stat").write_text(stat_line(pid, state, name), encoding="utf-8")
    if cgroup is not None:
        (d / "cgroup").write_text(f"0::{cgroup}\n", encoding="utf-8")
    if wchan is not None:
        (d / "wchan").write_text(wchan, encoding="utf-8")


# ------------------------------------------------------------------ the writer

def test_a_stream_writes_its_header_once_and_counts_rows(tmp_path):
    m, _ = make(tmp_path)
    m.decision(3, "network", "start", "slot free", running=1)
    m.close()
    m2, _ = make(tmp_path)
    m2.decision(4, "favicon", "start", "slot free")
    m2.close()
    got = rows(tmp_path / "campaign" / "decisions.csv")
    assert list(got[0]) == list(measure.COLUMNS["decisions"])
    assert [r["shard"] for r in got] == ["3", "4"]
    assert json.loads(got[0]["inputs"]) == {"running": 1}
    assert m2.counters()["decisions"] == {"enabled": True, "rows": 1, "write_errors": 0, "read_errors": 0}


def test_a_failing_write_is_swallowed_counted_logged_once_and_retried_later(tmp_path):
    clock = Clock()
    m, lines = make(tmp_path, clock)
    (tmp_path / "campaign" / "decisions.csv").mkdir()                       # opening a directory for append fails
    for _ in range(3):
        m.decision(1, "zmap", "start", "x")
    c = m.counters()["decisions"]
    assert c["rows"] == 0 and c["write_errors"] == 3
    assert len([t for t in lines if "decisions.csv" in t]) == 1
    (tmp_path / "campaign" / "decisions.csv").rmdir()
    m.decision(1, "zmap", "start", "dropped inside the retry wait")
    assert m.counters()["decisions"]["rows"] == 0
    clock.now += measure.RETRY_SECONDS
    m.decision(1, "zmap", "start", "written")
    assert m.counters()["decisions"]["rows"] == 1
    assert [r["reason"] for r in rows(tmp_path / "campaign" / "decisions.csv")] == ["written"]


def test_a_switched_off_stream_creates_no_file_and_the_others_still_write(tmp_path):
    m, _ = make(tmp_path, switches=SimpleNamespace(log_decisions=False))
    m.decision(1, "zmap", "start", "x")
    m.move(1, "archive", "a", "b")
    m.close()
    assert not (tmp_path / "campaign" / "decisions.csv").exists()
    assert (tmp_path / "campaign" / "moves.csv").exists()
    assert m.counters()["decisions"] == {"enabled": False, "rows": 0, "write_errors": 0, "read_errors": 0}


def test_every_stream_has_a_switch_a_file_and_a_documented_column_list():
    assert set(measure.SWITCH.values()) == set(MEASURE_DEFAULTS)
    assert set(measure.SWITCH) == set(measure.FILES)
    assert set(measure.COLUMNS) == set(measure.FILES) - {"coord_state"}


# ------------------------------------------------------------------ samplers on fake trees

DISKSTATS = (
    "   8       0 sda 100 1 2000 30 200 2 4000 50 0 60 80 0 0 0 0\n"
    "   8       1 sda1 90 1 1900 29 190 2 3900 49 0 59 79 0 0 0 0\n"
    "   7       0 loop0 5 0 40 1 0 0 0 0 0 1 1\n"
    " 259       0 nvme0n1 7 0 56 2 9 0 72 3 1 4 5 0 0 0 0\n"
    " 259       1 nvme0n1p1 7 0 56 2 9 0 72 3 1 4 5 0 0 0 0\n")


def test_disk_counters_are_written_once_a_minute_for_whole_disks_only(tmp_path):
    (tmp_path / "proc" / "diskstats").parent.mkdir()
    (tmp_path / "proc" / "diskstats").write_text(DISKSTATS, encoding="utf-8")
    for name in ("sda", "nvme0n1", "loop0"):
        (tmp_path / "sys" / "block" / name).mkdir(parents=True)
    clock = Clock()
    m, _ = make(tmp_path, clock)
    m.poll({}, {"shard_states": {}})
    clock.now += 30
    m.poll({}, {"shard_states": {}})
    clock.now += 30
    m.poll({}, {"shard_states": {}})
    got = rows(tmp_path / "campaign" / "disk_1min.csv")
    assert [r["device"] for r in got] == ["sda", "nvme0n1", "sda", "nvme0n1"]
    assert got[0]["reads"] == "100" and got[0]["sectors_written"] == "4000" and got[0]["ms_weighted_io"] == "80"
    assert got[1]["ios_in_progress"] == "1"
    assert got[2]["utc"] != got[0]["utc"]


def test_without_a_block_listing_partitions_and_virtual_disks_are_still_left_out(tmp_path):
    (tmp_path / "proc").mkdir()
    (tmp_path / "proc" / "diskstats").write_text(DISKSTATS, encoding="utf-8")
    m, _ = make(tmp_path)
    m.poll({}, {"shard_states": {}})
    assert [r["device"] for r in rows(tmp_path / "campaign" / "disk_1min.csv")] == ["sda", "nvme0n1"]


def test_an_unreadable_source_is_counted_and_logged_once_without_raising(tmp_path):
    clock = Clock()
    m, lines = make(tmp_path, clock)                                        # /proc exists but has no diskstats
    for _ in range(3):
        m.poll({}, {"shard_states": {}})
        clock.now += 60
    assert m.counters()["disk_1min"]["read_errors"] == 3
    assert len([t for t in lines if "disk_1min" in t]) == 1


def test_a_machine_without_proc_skips_the_proc_samplers_quietly(tmp_path):
    (tmp_path / "campaign").mkdir()
    m = measure.Measurements(tmp_path / "campaign", None, clock=Clock(), proc_root=tmp_path / "none", sys_root=tmp_path / "none")
    m.poll({(0, "network"): 123}, {"shard_states": {}})
    assert {k: v["read_errors"] for k, v in m.counters().items()}["disk_1min"] == 0
    assert not (tmp_path / "campaign" / "disk_1min.csv").exists()


def test_only_workers_in_d_state_are_recorded_and_the_start_of_the_stay_is_kept(tmp_path):
    clock = Clock()
    put_proc(tmp_path, 501, "D", wchan="io_schedule", name="odd) name (x")
    put_proc(tmp_path, 502, "S")
    m, _ = make(tmp_path, clock)
    jobs = {(1, "favicon"): 501, (2, "network"): 502, (3, "network"): 999}      # 999 has just exited
    m.poll(jobs, {"shard_states": {}})
    clock.now += 5
    m.poll(jobs, {"shard_states": {}})                                      # not due yet
    clock.now += 5
    m.poll(jobs, {"shard_states": {}})
    got = rows(tmp_path / "campaign" / "dstate.csv")
    assert [(r["shard"], r["stage"], r["pid"], r["state"], r["wchan"]) for r in got] == [("1", "favicon", "501", "D", "io_schedule")] * 2
    assert got[0]["in_d_since_utc"] == got[1]["in_d_since_utc"] and got[1]["utc"] > got[0]["utc"]
    assert m.counters()["dstate"]["read_errors"] == 0
    put_proc(tmp_path, 501, "S")
    clock.now += 10
    m.poll(jobs, {"shard_states": {}})
    assert len(rows(tmp_path / "campaign" / "dstate.csv")) == 2


def test_cgroup_counters_of_a_stage_with_its_own_cgroup(tmp_path):
    clock = Clock()
    cg = tmp_path / "sys" / "fs" / "cgroup" / "system.slice" / "stage-7.scope"
    cg.mkdir(parents=True)
    (cg / "memory.current").write_text("123456\n", encoding="utf-8")
    (cg / "memory.peak").write_text("234567\n", encoding="utf-8")
    (cg / "memory.events").write_text("low 0\nhigh 2\nmax 5\noom 1\noom_kill 1\n", encoding="utf-8")
    put_proc(tmp_path, 600, "S", cgroup="/system.slice/stage-7.scope")
    put_proc(tmp_path, 601, "S", cgroup="/system.slice/coordinator.service")      # same group as the coordinator
    put_proc(tmp_path, 602, "S", cgroup="/system.slice/other.scope")               # group has no memory files
    put_proc(tmp_path, 700, "S", cgroup="/system.slice/coordinator.service")
    m, _ = make(tmp_path, clock, own_pid=700)
    jobs = {(7, "favicon"): 600, (8, "network"): 601, (9, "network"): 602}
    m.poll(jobs, {"shard_states": {}})
    got = rows(tmp_path / "campaign" / "cgroup_10s.csv")
    assert len(got) == 1
    assert (got[0]["shard"], got[0]["pid"], got[0]["memory_current"], got[0]["memory_peak"], got[0]["high"], got[0]["max"], got[0]["oom_kill"]) == ("7", "600", "123456", "234567", "2", "5", "1")
    assert got[0]["oom_group_kill"] == ""
    assert m.counters()["cgroup_10s"]["read_errors"] == 0
    clock.now += 10
    m.poll(jobs, {"shard_states": {}})
    assert len(rows(tmp_path / "campaign" / "cgroup_10s.csv")) == 2


def test_capacity_uses_known_sizes_and_walks_nothing(tmp_path, monkeypatch):
    out, arch = tmp_path / "out", tmp_path / "arch"
    out.mkdir()
    usage = lambda p: SimpleNamespace(total=1000, used=400, free=600)     # noqa: E731
    state = {"shard_states": {
        "0": {"status": "complete", "stages": {s: {"status": "done"} for s in coordinator.STAGES}, "disk_bytes": 50, "archived_to": "x", "source_removed": True},
        "1": {"status": "complete", "stages": {s: {"status": "done"} for s in coordinator.STAGES}, "disk_bytes": 70},
        "2": {"status": "running", "stages": {"zmap": {"status": "done"}, "network": {"status": "running"}, "favicon": {"status": "pending"}}},
        "3": {"status": "pending", "stages": {s: {"status": "pending", "attempts": 0} for s in coordinator.STAGES}}}}
    m, _ = make(tmp_path, mounts={"output": out, "archive": arch}, usage=usage, archive_configured=True)

    def refuse(*a, **k):
        raise AssertionError("a directory walk")
    for target in (os, "walk"), (os, "scandir"), (Path, "iterdir"), (Path, "rglob"), (Path, "glob"):
        monkeypatch.setattr(*target, refuse)
    m.poll({}, state)
    monkeypatch.undo()
    got = {(r["kind"], r["name"]): r for r in rows(tmp_path / "campaign" / "capacity_5min.csv")}
    assert got[("mount", "output")]["free_bytes"] == "600" and got[("mount", "archive")]["total_bytes"] == "1000"
    assert (got[("finished", "")]["shards"], got[("finished", "")]["bytes"]) == ("1", "50")
    assert (got[("archive_waiting", "")]["shards"], got[("archive_waiting", "")]["bytes"]) == ("1", "70")
    assert (got[("active", "")]["shards"], got[("active", "")]["shards_with_known_size"]) == ("1", "0")


def test_a_recorded_size_of_zero_is_not_a_known_size(tmp_path):
    usage = lambda p: SimpleNamespace(total=1000, used=400, free=600)     # noqa: E731
    done = {s: {"status": "done"} for s in coordinator.STAGES}
    state = {"shard_states": {"0": {"status": "complete", "stages": done, "disk_bytes": 0},
                              "1": {"status": "complete", "stages": done, "disk_bytes": 70}}}
    m, _ = make(tmp_path, mounts={"output": tmp_path}, usage=usage, archive_configured=True)
    m.poll({}, state)
    got = {(r["kind"], r["name"]): r for r in rows(tmp_path / "campaign" / "capacity_5min.csv")}
    row = got[("archive_waiting", "")]
    assert (row["shards"], row["bytes"], row["shards_with_known_size"]) == ("2", "70", "1")


def test_coordinator_state_is_appended_only_when_it_changes(tmp_path):
    m, _ = make(tmp_path)
    shards = {0: {"stages": {"zmap": {"status": "running", "attempts": 0, "heartbeat": "t1"}, "network": {"status": "pending"},
                             "favicon": {"status": "pending"}}}}
    m.coord_state(shards, {(0, "zmap"): object()}, None, None, None, False)
    shards[0]["stages"]["zmap"]["heartbeat"] = "t2"
    m.coord_state(shards, {(0, "zmap"): object()}, None, None, None, False)       # only a heartbeat moved
    shards[0]["stages"]["zmap"].update(status="done")
    m.coord_state(shards, {}, None, None, "disk", False)
    lines = [json.loads(t) for t in (tmp_path / "campaign" / "coord_state.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(lines) == 2 and lines[0]["running"] == ["0:zmap"] and lines[1]["blocked"] == "disk" and lines[1]["running"] == []


def test_attempt_rows_carry_counted_or_free_cause_phases_and_the_restart_counters(tmp_path):
    clock = Clock()
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    m, _ = make(tmp_path, clock, mounts={"output": tmp_path}, codes={75: "recycle", 77: "limiter"})
    rec = {"status": "running", "attempts": 0}
    m.attempt_start(4, "favicon", 1, run_dir)
    clock.now += 90
    rec.update(status="pending", attempts=1)
    m.attempt_end(4, "favicon", -9, rec, 0, False, {"stage_seconds": {"zmap": 5.0, "favicon_fetch": 40.0}})
    m.attempt_start(4, "favicon", 2, run_dir)
    m.set_cause(4, "favicon", "hang")
    clock.now += 10
    rec.update(status="pending", hang_restarts=1, memory_restarts=2)
    m.attempt_end(4, "favicon", -15, rec, 1, False, {})
    m.attempt_start(4, "favicon", 2, run_dir)
    clock.now += 1
    rec.update(status="pending", limiter_parks=1)
    m.attempt_end(4, "favicon", 77, rec, 1, False, {})
    m.attempt_start(4, "favicon", 2, run_dir)
    rec.update(status="done")
    m.attempt_end(4, "favicon", 0, rec, 1, False, {})
    a, b, c, d = rows(tmp_path / "campaign" / "attempts.csv")
    assert list(a) == list(measure.COLUMNS["attempts"])
    assert (a["run_no"], a["attempt_no"], a["seconds"], a["exit_code"], a["signal"], a["result"], a["counted"], a["cause_class"], a["disk"]) == \
        ("1", "1", "90.0", "", "9", "retry", "yes", "signal", "output")
    assert (a["phase_reached"], json.loads(a["phase_seconds"])) == ("favicon_fetch", {"zmap": 5.0, "favicon_fetch": 40.0})
    assert (b["run_no"], b["attempt_no"], b["result"], b["counted"], b["cause_class"], b["hang_restarts"], b["memory_restarts"]) == \
        ("2", "2", "not_counted", "no", "hang", "1", "2")
    assert (c["result"], c["cause_class"], c["exit_code"], c["limiter_parks"]) == ("parked", "limiter", "77", "1")
    assert (d["result"], d["cause_class"], d["counted"]) == ("ok", "ok", "no")
    assert a["start_utc"] < a["end_utc"]


def test_an_attempt_still_open_when_the_coordinator_ends_is_written_with_no_exit(tmp_path):
    m, _ = make(tmp_path)
    m.attempt_start(1, "network", 1, tmp_path)
    m.close(records={1: {"stages": {"network": {"status": "pending", "attempts": 0}}}})
    (row,) = rows(tmp_path / "campaign" / "attempts.csv")
    assert (row["exit_code"], row["signal"], row["cause_class"], row["note"]) == ("", "", "coordinator_stopped", "coordinator ended first")


def test_archive_moves_name_each_shard_exported_during_a_pass(tmp_path):
    clock = Clock()
    m, _ = make(tmp_path, clock)
    state = {"shard_states": {"0": {"run_dir": "/o/a", "archived_to": "/z/a", "disk_bytes": 9, "source_removed": True},
                              "1": {"run_dir": "/o/b", "disk_bytes": 8}}}
    before = m.archived_marks(state)
    state["shard_states"]["1"].update(archived_to="/z/b", source_removed=False)
    clock.now += 12
    m.archive_moves(state, before, clock.now - 12)
    (row,) = rows(tmp_path / "campaign" / "moves.csv")
    assert (row["shard"], row["kind"], row["source"], row["destination"], row["bytes"], row["seconds"], row["note"]) == \
        ("1", "archive", "/o/b", "/z/b", "8", "12.0", "source kept")


# ------------------------------------------------------------------ inside a decoupled campaign

def run_with_streams(cfg, cluster, tmp_path, **kw):
    (tmp_path / "proc").mkdir(exist_ok=True)
    kw.setdefault("proc_root", tmp_path / "proc")
    kw.setdefault("sys_root", tmp_path / "sys")
    kw.setdefault("clock", Clock())
    return run(cfg, cluster, tmp_path, **kw)


@pytest.mark.skipif(not coordinator.available(), reason="needs POSIX file locks")
def test_a_campaign_writes_the_streams_into_the_campaign_directory_only(tmp_path):
    cfg = make_cfg(tmp_path, memory_kill_restarts=3)
    cluster = Cluster(cfg, fail={("network", 1): [-9, 1, 0]})
    assert run_with_streams(cfg, cluster, tmp_path)["complete"]
    cdir = campaign.campaign_dir(cfg)
    att = rows(cdir / "attempts.csv")
    assert len(att) == 9 + 2 and {r["stage"] for r in att} == {"zmap", "network", "favicon"}
    bad = [r for r in att if r["shard"] == "1" and r["stage"] == "network"]
    assert [(r["exit_code"], r["signal"], r["counted"], r["result"]) for r in bad] == [("", "9", "no", "not_counted"), ("1", "", "yes", "retry"), ("0", "", "no", "ok")]
    assert [r["attempt_no"] for r in bad] == ["1", "1", "2"] and [r["run_no"] for r in bad] == ["1", "2", "3"]
    dec = rows(cdir / "decisions.csv")
    assert {r["decision"] for r in dec} >= {"start", "settle"} and all(r["reason"] for r in dec)
    states = (cdir / "coord_state.jsonl").read_text(encoding="utf-8").splitlines()
    assert states and len(states) == len(set(states))
    counters = state_of(cfg)["measure"]
    assert counters["attempts"]["rows"] == len(att) and counters["attempts"]["write_errors"] == 0
    assert counters["decisions"]["rows"] == len(dec)
    run_dirs = [Path(e["run_dir"]) for e in state_of(cfg)["shard_states"].values()]
    assert run_dirs and not [p for d in run_dirs for p in d.rglob("*") if p.name in measure.FILES.values()]


@pytest.mark.skipif(not coordinator.available(), reason="needs POSIX file locks")
def test_a_campaign_with_every_stream_off_writes_no_stream_file(tmp_path):
    cfg = load_config(_cfg(tmp_path, operations={k: False for k in MEASURE_DEFAULTS}))
    assert run_with_streams(cfg, Cluster(cfg), tmp_path)["complete"]
    assert not [p for p in campaign.campaign_dir(cfg).iterdir() if p.name in measure.FILES.values()]
    assert all(not v["enabled"] and v["rows"] == 0 for v in state_of(cfg)["measure"].values())


@pytest.mark.skipif(not coordinator.available(), reason="needs POSIX file locks")
def test_a_stream_that_cannot_be_written_does_not_stop_the_campaign(tmp_path):
    cfg = make_cfg(tmp_path)
    cdir = campaign.campaign_dir(cfg)
    cdir.mkdir(parents=True)
    (cdir / "attempts.csv").mkdir()
    (cdir / "decisions.csv").mkdir()
    assert run_with_streams(cfg, Cluster(cfg), tmp_path)["complete"]
    counters = state_of(cfg)["measure"]
    assert counters["attempts"]["rows"] == 0 and counters["attempts"]["write_errors"] > 0
    assert counters["coord_state"]["rows"] > 0


def test_every_capacity_row_carries_the_one_minute_load_average(tmp_path):
    usage = lambda p: SimpleNamespace(total=1000, used=400, free=600)     # noqa: E731
    (tmp_path / "proc").mkdir()
    (tmp_path / "proc" / "loadavg").write_text("14.52 12.10 9.00 5/700 12345\n", encoding="ascii")
    state = {"shard_states": {"0": {"status": "running", "stages": {"zmap": {"status": "done"}, "network": {"status": "running"}, "favicon": {"status": "pending"}}}}}
    m, _ = make(tmp_path, mounts={"output": tmp_path}, usage=usage)
    m.poll({}, state)
    got = rows(tmp_path / "campaign" / "capacity_5min.csv")
    assert got and {r["loadavg_1min"] for r in got} == {"14.52"}
    assert measure.COLUMNS["capacity_5min"][-1] == "loadavg_1min"


def test_a_missing_loadavg_leaves_the_column_empty_and_does_not_count_as_a_read_error(tmp_path):
    usage = lambda p: SimpleNamespace(total=1000, used=400, free=600)     # noqa: E731
    m, _ = make(tmp_path, mounts={"output": tmp_path}, usage=usage)
    m.poll({}, {"shard_states": {}})
    got = rows(tmp_path / "campaign" / "capacity_5min.csv")
    assert got and all(r["loadavg_1min"] == "" for r in got)
    assert m.counters()["capacity_5min"]["read_errors"] == 0
