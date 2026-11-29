"""Memory limits: the fetch cap, the RAM admission, the store cache setting, the launcher prefix and the derived process counts.

Every clock and /proc tree is injected: the coordinator reads MemAvailable from a fake ``meminfo`` and the fake stage workers
write (or stop writing) their record log by hand, so nothing here depends on the machine or on real time."""
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from scanner.internet import campaign, coordinator, watchdog
from scanner.internet import config as config_mod
from scanner.internet.config import (MEMORY_DEFAULTS, ConfigError, config_checksum, load_config, shared_config_checksum)
from tests.helpers import LIMITS_ON, unwrap_death, write_config
from tests.test_config import _rewrite
from tests.test_coordinator import make_cfg, fake_roots, state_of    # noqa: F401  (fake_roots is a fixture)
from tests.test_space_gate import FLOOR, GIB, Clock, decisions, entry_in, gate, world    # noqa: F401  (world is a fixture)
from tests.test_tuning_knobs import EXISTING, EXISTING_CHECKSUM, EXISTING_SHARED_CHECKSUM

posix = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs Linux (/proc, process groups)")
PREFIX = ["systemd-run", "--scope", "-p", "MemoryHigh=6G", "-p", "MemoryMax=8G"]


def meminfo(tmp_path, gb):
    """The fake /proc/meminfo of the coordinator under test, with ``gb`` GB available."""
    (tmp_path / "fake_proc" / "meminfo").write_text(f"MemTotal:       32000000 kB\nMemAvailable:   {int(gb * 2**20)} kB\n", encoding="ascii")


def fetching_now(cluster):
    return sum(1 for p in cluster.procs if p.stage == "favicon" and p.rc is None)


# ------------------------------------------------------------------ the knobs

def test_the_defaults_and_the_checksum(tmp_path):
    cfg = load_config(write_config(tmp_path))
    assert cfg.tuning.favicon_fetch_max == 0
    knobs = cfg.memory_knobs
    assert (knobs.fetch_min_available_gb, knobs.store_cache_mib) == (0.0, 0)
    assert knobs.launcher_prefix_favicon == () and knobs.launcher_prefix_network == ()
    assert not set(MEMORY_DEFAULTS) & set(cfg.raw["operations"])           # defaults are not written into the stored config
    assert not set(MEMORY_DEFAULTS) & set(vars(cfg.tuning))                # and not into the manifest's tuning block


def test_changed_memory_knobs_keep_the_checksum_and_take_effect(tmp_path):
    changed = {"fetch_min_available_gb": 12, "store_cache_mib": 256, "launcher_prefix_favicon": PREFIX,
               "launcher_prefix_network": ["systemd-run", "--scope"], "favicon_fetch_max": 0}
    with_knobs = {**EXISTING, "operations": {**EXISTING["operations"], **changed}}
    assert config_checksum(with_knobs) == EXISTING_CHECKSUM and shared_config_checksum(with_knobs) == EXISTING_SHARED_CHECKSUM
    base = load_config(write_config(tmp_path))
    cfg = load_config(_rewrite(tmp_path, lambda d: d["operations"].update(changed)))
    assert cfg.checksum == base.checksum
    assert (cfg.memory_knobs.fetch_min_available_gb, cfg.memory_knobs.store_cache_mib) == (12.0, 256)
    assert list(cfg.memory_knobs.launcher_prefix_favicon) == PREFIX and cfg.tuning.favicon_fetch_max == 0


@pytest.mark.parametrize("key, value", [
    ("fetch_min_available_gb", -1), ("fetch_min_available_gb", "14"), ("fetch_min_available_gb", True),
    ("store_cache_mib", -1), ("store_cache_mib", 1), ("store_cache_mib", 15), ("store_cache_mib", 1.5), ("store_cache_mib", "512"), ("store_cache_mib", 10**6),
    ("launcher_prefix_favicon", "systemd-run --scope"), ("launcher_prefix_favicon", [1]), ("launcher_prefix_network", [""]),
    ("launcher_prefix_network", None), ("launcher_prefix_favicon", ["a"] * 65),
])
def test_a_bad_memory_knob_is_refused(tmp_path, key, value):
    with pytest.raises(ConfigError, match=key):
        load_config(_rewrite(tmp_path, lambda d: d["operations"].update({key: value})))


def test_zero_switches_each_part_off(tmp_path):
    cfg = load_config(_rewrite(tmp_path, lambda d: d["operations"].update(
        {"favicon_fetch_max": 0, "fetch_min_available_gb": 0, "store_cache_mib": 0})))
    assert (cfg.tuning.favicon_fetch_max, cfg.memory_knobs.fetch_min_available_gb, cfg.memory_knobs.store_cache_mib) == (0, 0.0, 0)


# ------------------------------------------------------------------ the argv of a stage: one place, favicon and network only

def test_a_favicon_stage_gets_the_cache_setting_and_nothing_else_when_it_is_set(tmp_path):
    cfg = make_cfg(tmp_path, store_cache_mib=512)
    fav = coordinator.stage_command(cfg, tmp_path / "c.yaml", "favicon", 1, tmp_path / "run", "tok")
    assert fav[:2] == ["env", "SCANNER_STORE_CACHE_MIB=512"] and unwrap_death(fav)[:4] == [sys.executable, "-m", "scanner.internet", "stage-worker"]
    for stage in ("zmap", "network"):
        cmd = coordinator.stage_command(cfg, tmp_path / "c.yaml", stage, 1, tmp_path / "run", "tok")
        assert "env" not in cmd[:1] and unwrap_death(cmd)[0] == sys.executable


def test_cache_zero_leaves_the_environment_alone(tmp_path):
    cfg = load_config(_cfg_with(tmp_path, store_cache_mib=0))
    cmd = coordinator.stage_command(cfg, tmp_path / "c.yaml", "favicon", 1, tmp_path / "run", "tok")
    assert "env" not in cmd and unwrap_death(cmd)[0] == sys.executable


def _cfg_with(tmp_path, **ops):
    from tests.test_scale import _cfg
    return _cfg(tmp_path, sample={"fraction": 0.0001, "seed": 4, "shards": 3}, operations={**LIMITS_ON, **ops})


def test_the_prefix_goes_first_and_only_on_its_own_kind(tmp_path):
    cfg = load_config(_cfg_with(tmp_path, launcher_prefix_favicon=PREFIX, launcher_prefix_network=["nice", "-n", "5"]))
    fav = coordinator.stage_command(cfg, tmp_path / "c.yaml", "favicon", 1, tmp_path / "run", "tok", extra_args=("--x",))
    assert fav[:len(PREFIX)] == PREFIX and fav[len(PREFIX):len(PREFIX) + 2] == ["env", "SCANNER_STORE_CACHE_MIB=512"] and fav[-1] == "--x"
    net = coordinator.stage_command(cfg, tmp_path / "c.yaml", "network", 1, tmp_path / "run", "tok")
    assert net[:3] == ["nice", "-n", "5"] and "env" not in net[:4] and unwrap_death(net)[0] == sys.executable
    zmap = coordinator.stage_command(cfg, tmp_path / "c.yaml", "zmap", 1, tmp_path / "run", "tok", 9)
    assert zmap[0] not in ("nice", "env") and zmap[zmap.index("--zmap-lock-fd") + 1] == "9"
    archive = coordinator.archive_command(tmp_path / "r", tmp_path / "d", tmp_path / "res", tmp_path / "ctl", 12.0, True)
    assert archive[0] not in ("nice", "env") and unwrap_death(archive)[0] == sys.executable


def test_the_worker_command_is_wrapped_in_launcher_argv_only(world):
    """The commands the coordinator spawns are the ``stage_command`` results; the archive process is not wrapped."""
    cfg, cluster, ssd, clock, go = world(shards=3, total_gb=400, launcher_prefix_favicon=PREFIX, launcher_prefix_network=["nice"], fetch_min_available_gb=0)
    spawned, original = [], cluster.spawn

    def spawn(cmd, fds):
        spawned.append(list(cmd))
        return original(cmd, fds)
    cluster.spawn = spawn
    result = go(network_workers=1, favicon_workers=1)
    assert result["complete"]
    workers = {c[c.index("--stage") + 1]: c for c in spawned if "stage-worker" in c}
    assert set(workers) == {"zmap", "network", "favicon"}
    assert workers["favicon"][:len(PREFIX)] == PREFIX and workers["favicon"][len(PREFIX):len(PREFIX) + 2] == ["env", "SCANNER_STORE_CACHE_MIB=512"]
    assert workers["network"][0] == "nice" and workers["zmap"][0] not in ("nice", "env")
    archive = [c for c in spawned if "archive-worker" in c]
    assert archive and all(c[0] not in ("nice", "env") and "SCANNER_STORE_CACHE_MIB=512" not in c for c in archive)


# ------------------------------------------------------------------ the RAM window

def test_the_window_keeps_the_lowest_reading_of_the_last_ten_minutes(tmp_path):
    (tmp_path / "proc").mkdir()
    clock = Clock(1000.0)
    w = campaign.RamWindow(tmp_path / "proc", clock)
    assert w.minimum_gb() is None                                          # nothing read yet
    for at, gb in ((0, 20), (60, 9), (120, 20), (180, 20)):
        clock.now = 1000.0 + at
        meminfo_at(tmp_path / "proc", gb)
        w.sample()
    assert w.minimum_gb() == pytest.approx(9.0)
    clock.now = 1000.0 + 60 + 600 + 1                                      # the 9 GB reading is now older than the window
    assert w.minimum_gb() == pytest.approx(20.0)
    clock.now += 10_000
    assert w.minimum_gb() is None                                          # all readings have aged out


def meminfo_at(proc, gb):
    (proc / "meminfo").write_text(f"MemAvailable:   {int(gb * 2**20)} kB\n", encoding="ascii")


def test_sampling_is_throttled_and_the_ring_is_bounded(tmp_path):
    (tmp_path / "proc").mkdir()
    meminfo_at(tmp_path / "proc", 20)
    clock = Clock(0.0)
    w = campaign.RamWindow(tmp_path / "proc", clock)
    for n in range(100):                                                   # 100 calls inside two seconds: one reading
        clock.now = n * 0.02
        w.sample()
    assert len(w.readings) == 1
    for n in range(5000):
        clock.now = 10.0 + n * campaign.RAM_SAMPLE_SECONDS
        w.sample()
    assert len(w.readings) <= int(campaign.RAM_WINDOW_SECONDS / campaign.RAM_SAMPLE_SECONDS) + 8


def test_an_unreadable_meminfo_gives_no_reading_and_no_refusal(tmp_path):
    (tmp_path / "proc").mkdir()
    w = campaign.RamWindow(tmp_path / "proc", Clock())
    w.sample()
    assert w.unreadable and w.failures == 1 and w.minimum_gb() is None
    (tmp_path / "proc" / "meminfo").write_text("MemTotal: 1 kB\nMemAvailable: lots kB\n", encoding="ascii")
    w2 = campaign.RamWindow(tmp_path / "proc", Clock())
    w2.sample()
    assert w2.unreadable and w2.minimum_gb() is None
    meminfo_at(tmp_path / "proc", 5)
    w2.sample = w2.sample                                                    # (the clock has not moved: a fresh window reads at once)
    w3 = campaign.RamWindow(tmp_path / "proc", Clock())
    w3.sample()
    assert not w3.unreadable and w3.minimum_gb() == pytest.approx(5.0)


def test_the_gate_refuses_only_a_favicon_start_and_names_the_reason(tmp_path):
    cfg = make_cfg(tmp_path, shards=8)
    shards = {0: entry_in(cfg, 0, "network_done"), 1: entry_in(cfg, 1, "network_done"), 2: entry_in(cfg, 2, "zmap_done")}
    (tmp_path / "proc").mkdir()
    meminfo_at(tmp_path / "proc", 13.5)
    ram = campaign.RamWindow(tmp_path / "proc", Clock())
    ram.sample()
    g = gate(shards, 500)
    g.ram, g.ram_min_gb = ram, 14.0
    v = g.admit(0, "favicon")
    assert not v.ok and v.reason == "ram" and v.ram_min_gb == pytest.approx(13.5) and v.ram_need_gb == 14.0
    assert "13.5 GiB" in v.message() and "14.0 GiB" in v.message()
    assert g.admit(2, "network").ok and g.admit(2, "zmap").ok               # only the favicon stage is held for RAM
    g.ram_min_gb = 13.5
    assert g.admit(0, "favicon").ok                                         # at the threshold is enough
    g.ram_min_gb = 0.0
    assert g.admit(0, "favicon").ok                                         # switched off


def test_the_floor_is_judged_first_and_the_ram_rule_does_not_need_the_floor_gate(tmp_path):
    cfg = make_cfg(tmp_path, shards=8)
    shards = {0: entry_in(cfg, 0, "network_done")}
    (tmp_path / "proc").mkdir()
    meminfo_at(tmp_path / "proc", 2)
    ram = campaign.RamWindow(tmp_path / "proc", Clock())
    ram.sample()
    poor = gate(shards, 10)                                                  # too little disk and too little RAM: the floor speaks first
    poor.ram, poor.ram_min_gb = ram, 14.0
    assert poor.admit(0, "favicon").reason == "floor"
    off = gate(shards, 10, floor=0)                                          # floor gate off: RAM still counts
    off.ram, off.ram_min_gb = ram, 14.0
    assert off.admit(0, "favicon").reason == "ram"
    unread = gate(shards, 500)
    unread.ram, unread.ram_min_gb = campaign.RamWindow(tmp_path / "nothing", Clock()), 14.0
    unread.ram.sample()
    assert unread.admit(0, "favicon").ok


# ------------------------------------------------------------------ the fetch cap

def decisions_in_order(cfg):
    from tests.test_space_gate import rows
    return rows(cfg, "decisions.csv")


def long_favicons(shards, n=30):
    return {("favicon", i): n for i in range(shards)}


def test_at_most_two_favicon_stages_fetch_at_once_and_a_third_waits(world, tmp_path):
    cfg, cluster, ssd, clock, go = world(shards=5, total_gb=600, durations={**long_favicons(5), **{("network", i): 2 for i in range(5)}},
                                         fetch_min_available_gb=0)
    peak = [0]

    def hook(disk, clk):
        peak[0] = max(peak[0], fetching_now(cluster))
    result = go(hook, network_workers=3, favicon_workers=3)
    assert result["complete"] and peak[0] == 2
    held = decisions(cfg, "hold_start")
    assert held and held[0]["reason"] == "the fetch cap is reached"
    gate_state = state_of(cfg)["memory_gate"]
    assert gate_state["favicon_fetch_max"] == 2 and gate_state["fetch_deferrals"] >= 1 and gate_state["ram_holds"] == 0
    assert len(decisions(cfg, "release_start")) >= 1
    assert all(s["attempts"] == 0 for e in state_of(cfg)["shard_states"].values() for s in e["stages"].values())    # waiting is not an attempt
    assert max(json.loads(r["inputs"])["fetching_now"] for r in decisions(cfg, "start") if r["stage"] == "favicon") <= 2     # counted with the stage just started


def test_with_the_cap_off_all_three_slots_fetch(world):
    cfg, cluster, ssd, clock, go = world(shards=5, total_gb=600, durations={**long_favicons(5), **{("network", i): 2 for i in range(5)}},
                                         favicon_fetch_max=0, fetch_min_available_gb=0)
    peak = [0]
    go(lambda disk, clk: peak.__setitem__(0, max(peak[0], fetching_now(cluster))), network_workers=3, favicon_workers=3)
    assert peak[0] == 3 and state_of(cfg)["memory_gate"]["fetch_deferrals"] == 0


def test_a_stage_whose_record_log_stopped_growing_no_longer_counts_as_fetching(world):
    cfg, cluster, ssd, clock, go = world(shards=4, total_gb=600, durations={**long_favicons(4, 80), **{("network", i): 2 for i in range(4)}},
                                         fetch_min_available_gb=0)
    seen = {}

    def hook(disk, clk):
        for p in cluster.procs:
            if p.stage != "favicon" or p.rc is not None:
                continue
            log = p.run_dir / "raw" / "favicon_records.jsonl"
            age = seen.setdefault(p.shard, clk.now)
            if clk.now - age < 300:                                         # five minutes of records, then silence (the write-out)
                log.parent.mkdir(parents=True, exist_ok=True)
                with log.open("a") as fh:
                    fh.write("{}\n")
        starts = [e for e in cluster.events if e[:2] == ("start", "favicon")]
        hook.third = hook.third or (len(starts) >= 3 and fetching_now(cluster) >= 3 and clk.now)
    hook.third = False
    result = go(hook, network_workers=3, favicon_workers=3)
    assert result["complete"]
    ends = decisions(cfg, "fetch_end")
    assert ends and ends[0]["reason"] == "the record log stopped growing"
    assert float(json.loads(ends[0]["inputs"])["idle_seconds"]) >= campaign.FETCH_IDLE_SECONDS
    assert hook.third                                                       # three stages ran together once two of them had left their fetch
    fetch_logs = [r for r in decisions(cfg, "start") if r["stage"] == "favicon"]
    assert max(json.loads(r["inputs"])["fetching_now"] for r in fetch_logs) <= 2      # a third started only after one had left its fetch


def test_a_log_that_existed_before_the_start_is_not_growth(world):
    cfg, cluster, ssd, clock, go = world(shards=3, total_gb=600, durations={**long_favicons(3, 50), **{("network", i): 2 for i in range(3)}},
                                         fetch_min_available_gb=0)
    for i in range(3):                                                      # what an earlier attempt left behind
        rd = Path(coordinator._entry_for(cfg, i, None)["run_dir"])
        (rd / "raw").mkdir(parents=True, exist_ok=True)
        (rd / "raw" / "favicon_records.jsonl").write_text("{}\n")
    peak = [0]
    go(lambda disk, clk: peak.__setitem__(0, max(peak[0], fetching_now(cluster))), network_workers=3, favicon_workers=3)
    assert peak[0] == 2 and not decisions(cfg, "fetch_end")


# ------------------------------------------------------------------ the RAM hold

def test_a_ram_hold_pauses_the_favicon_starts_and_resumes_without_an_attempt_a_halt_or_an_archive_fault(world, tmp_path):
    cfg, cluster, ssd, clock, go = world(shards=4, total_gb=600, durations={("network", i): 2 for i in range(4)})
    meminfo(tmp_path, 9)
    state = {"passes": 0}

    def hook(disk, clk):
        state["passes"] += 1
        if state["passes"] == 12:
            meminfo(tmp_path, 25)                                           # RAM is back; the window needs ten minutes to forget
        if state["passes"] < 12:
            assert not [e for e in cluster.events if e[:2] == ("start", "favicon")], "a favicon stage started while the RAM was low"
    result = go(hook, network_workers=2, favicon_workers=3)
    assert result["complete"] and result["stopped"] is None
    pauses, resumes = decisions(cfg, "pause"), decisions(cfg, "resume")
    assert [p["reason"] for p in pauses] == ["ram"] and [r["reason"] for r in resumes] == ["was held for ram"]
    assert pauses[0]["utc"] < resumes[0]["utc"]
    inputs = json.loads(pauses[0]["inputs"])
    assert inputs["ram_min_gb"] == pytest.approx(9.0) and inputs["ram_need_gb"] == 14.0
    st = state_of(cfg)
    assert st["memory_gate"]["ram_holds"] == 1 and st["memory_gate"]["ram_hold_seconds"] > 0 and st["memory_gate"]["paused"] is None
    assert st["memory_gate"]["fetch_min_available_gb"] == 14.0 and st["memory_gate"]["store_cache_mib"] == 512
    assert all(s["attempts"] == 0 for e in st["shard_states"].values() for s in e["stages"].values())
    assert not (campaign.campaign_dir(cfg) / "ALERT").exists()
    assert st["space_gate"]["paused"] is None


def test_a_ram_hold_ends_nothing_and_leaves_the_floor_rule_alone(world, tmp_path):
    """On a disk with no spare room the headroom rule keeps room for every favicon stage; a long RAM hold must neither break it nor deadlock."""
    cfg, cluster, ssd, clock, go = world(shards=10, total_gb=110, durations={("favicon", i): 6 for i in range(10)})
    meminfo(tmp_path, 4)
    passes = [0]

    def hook(disk, clk):
        passes[0] += 1
        if passes[0] == 80:
            meminfo(tmp_path, 28)
    result = go(hook, network_workers=3, favicon_workers=2)
    assert result["stopped"] is None, result["stopped"]
    assert result["complete"]
    assert ssd.min_free >= FLOOR * GIB                                      # the floor held through the RAM hold
    reasons = [r["reason"] for r in decisions(cfg, "pause")]
    assert reasons and set(reasons) <= {"ram", "floor"}                     # a floor refusal in the same pass is recorded in place of the RAM one
    assert len(decisions(cfg, "pause")) == len(decisions(cfg, "resume"))   # every pause row has its resume row, whichever reason came first


def test_a_ram_hold_before_a_floor_hold_is_closed_before_the_next_pause(world, tmp_path):
    cfg, cluster, ssd, clock, go = world(shards=6, total_gb=200, durations={**{("network", i): 2 for i in range(5)}, ("network", 5): 90})
    meminfo(tmp_path, 3)                                                    # a long network stage keeps the campaign from halting on the floor
    passes = [0]

    def hook(disk, clk):
        passes[0] += 1
        disk.other = 150 * GIB if 35 <= passes[0] < 60 else 0.0
        if passes[0] == 80:
            meminfo(tmp_path, 30)
    result = go(hook, archive=False, network_workers=2, favicon_workers=2)
    assert result["stopped"] is None, result["stopped"]
    assert result["complete"]
    assert len(decisions(cfg, "pause")) == len(decisions(cfg, "resume")) >= 1
    order = [(r["decision"], r["reason"]) for r in decisions_in_order(cfg) if r["decision"] in ("pause", "resume")]
    assert ("pause", "ram") in order and ("pause", "floor") in order
    assert order.index(("resume", "was held for ram")) < order.index(("pause", "floor"))     # the RAM spell is closed before the floor one opens


def test_low_ram_with_nothing_running_alerts_once_and_goes_on_waiting(world, tmp_path):
    cfg, cluster, ssd, clock, go = world(shards=2, total_gb=600, durations={("network", i): 2 for i in range(2)})
    meminfo(tmp_path, 3)
    kill = tmp_path / "stop-now"
    cfg2 = cfg
    start = clock.now

    def hook(disk, clk):
        if clk.now - start > campaign.RAM_ALERT_SECONDS + 1200:
            Path(cfg2.kill_switch_file).write_text("x")                      # the operator ends the wait
    result = go(hook, network_workers=2, favicon_workers=2)
    assert result["stopped"]["reason"] == "kill_switch" and not result["complete"]
    assert not [e for e in cluster.events if e[:2] == ("start", "favicon")]   # nothing was started, stopped or restarted by the hold
    lines = (campaign.campaign_dir(cfg) / "ALERT").read_text().splitlines()
    assert len(lines) == 1 and "MemAvailable" in lines[0] and "nothing is stopped" in lines[0]
    assert state_of(cfg)["memory_gate"]["ram_alerts"] == 1
    resumes = decisions(cfg, "resume")
    assert resumes and resumes[-1]["reason"] == "campaign ended while held for ram"
    assert len(decisions(cfg, "pause")) == len(resumes) == 1
    assert state_of(cfg)["shard_states"]["0"]["stages"]["favicon"]["status"] == "pending"


def test_no_alert_while_one_of_our_stages_still_runs(world, tmp_path):
    cfg, cluster, ssd, clock, go = world(shards=3, total_gb=600, durations={("network", 0): 400, **{("network", i): 2 for i in (1, 2)}})
    meminfo(tmp_path, 3)
    start = clock.now

    def hook(disk, clk):
        if clk.now - start > campaign.RAM_ALERT_SECONDS + 600:
            meminfo(tmp_path, 30)
    result = go(hook, network_workers=3, favicon_workers=2)
    assert result["complete"]
    assert not (campaign.campaign_dir(cfg) / "ALERT").exists()


def test_an_unreadable_meminfo_holds_nothing_and_is_noted_once(world, tmp_path):
    cfg, cluster, ssd, clock, go = world(shards=4, total_gb=600)
    assert not (tmp_path / "fake_proc" / "meminfo").exists()
    result = go(network_workers=2, favicon_workers=3)
    assert result["complete"]
    assert not [r for r in decisions(cfg, "pause") if r["reason"] == "ram"]
    assert len(decisions(cfg, "ram_unreadable")) == 1
    assert state_of(cfg)["memory_gate"]["meminfo_unreadable"] >= 1


def test_threshold_zero_switches_the_ram_check_off(world, tmp_path):
    cfg, cluster, ssd, clock, go = world(shards=3, total_gb=600, fetch_min_available_gb=0)
    meminfo(tmp_path, 1)
    result = go(network_workers=2, favicon_workers=3)
    assert result["complete"] and not decisions(cfg, "pause") and not decisions(cfg, "ram_unreadable")
    assert state_of(cfg)["memory_gate"]["fetch_min_available_gb"] == 0.0


def test_the_values_in_force_are_recorded_in_the_state_file(world, tmp_path):
    cfg, cluster, ssd, clock, go = world(shards=2, total_gb=600, store_cache_mib=256, launcher_prefix_network=["nice"])
    meminfo(tmp_path, 30)
    go(network_workers=1, favicon_workers=1)
    gate_state = state_of(cfg)["memory_gate"]
    assert gate_state["store_cache_mib"] == 256 and gate_state["launcher_prefix_network"] == ["nice"] and gate_state["launcher_prefix_favicon"] == []
    assert gate_state["favicon_processes"] == cfg.favicon.processes and gate_state["zgrab_parallel_batches"] == cfg.measurement.zgrab_parallel_batches


# ------------------------------------------------------------------ a launcher in front of the worker: the pid stays the worker's own

def _worker(tmp_path, prefix, cache=512):
    """Start a long-lived stand-in worker the way a stage is started (own session, death signal) behind ``prefix``."""
    cfg = load_config(_cfg_with(tmp_path, launcher_prefix_favicon=prefix, store_cache_mib=cache))
    script = "import os, subprocess, sys, time\nc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\nprint(c.pid, flush=True)\ntime.sleep(60)\n"
    argv = coordinator.launcher_argv(cfg, "favicon", [sys.executable, "-c", script])
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, text=True, start_new_session=True)
    child = int(proc.stdout.readline())
    return proc, child


@posix
def test_with_an_exec_prefix_the_pid_is_the_workers_own_and_the_environment_arrives(tmp_path):
    proc, child = _worker(tmp_path, ["env", "FOO=1"])
    try:
        cmdline = Path(f"/proc/{proc.pid}/cmdline").read_bytes().split(b"\0")
        assert os.path.basename(cmdline[0].decode()) .startswith("python") and b"-c" in cmdline        # not `env`: it replaced itself
        environ = Path(f"/proc/{proc.pid}/environ").read_bytes().split(b"\0")
        assert b"FOO=1" in environ and b"SCANNER_STORE_CACHE_MIB=512" in environ
        identity = coordinator.process_identity(proc.pid)
        assert identity and identity["owner_start"]
        record = {"owner_pid": proc.pid, **identity}
        assert coordinator.owner_alive(record, coordinator.pid_alive)                                   # what a restarted coordinator asks of an orphan
        dog = watchdog.Watchdog(network_minutes=20, favicon_minutes=120, ignore_limiter_outage=True, proc_root="/proc", clock=time.time)
        assert set(dog._family(proc.pid)) == {proc.pid, child}                                          # the group the watchdog follows
        assert dog.handler_installed(proc.pid) is False                                                 # no dump signal to a worker without its handler
        assert dog.check({(0, "favicon"): (proc.pid, tmp_path, time.time())}) == []                      # and no verdict of a young stage
        coordinator._kill_tree(proc)
        assert proc.wait(timeout=10) == -signal.SIGKILL
        deadline = time.time() + 5
        while Path(f"/proc/{child}").exists() and time.time() < deadline:
            try:
                os.kill(child, 0)
                if Path(f"/proc/{child}/stat").read_text().split()[2] == "Z":
                    break
            except OSError:
                break
            time.sleep(0.05)
        assert not coordinator.owner_alive(record, coordinator.pid_alive)
    finally:
        for pid in (proc.pid, child):
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        proc.wait()


@posix
def test_a_prefix_that_execs_changes_nothing_in_the_cgroup_reading(tmp_path):
    """The cgroup stream reads the cgroup of the pid it is given; a worker that a scope-style launcher moved reports the scope."""
    from tests.test_measure import make, put_proc, rows as csv_rows
    cg = tmp_path / "sys" / "fs" / "cgroup" / "system.slice" / "run-stage.scope"
    cg.mkdir(parents=True)
    (cg / "memory.current").write_text("1\n")
    (cg / "memory.events").write_text("low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n")
    put_proc(tmp_path, 900, "S", cgroup="/system.slice/run-stage.scope")             # the worker, after the launcher moved it
    put_proc(tmp_path, 901, "S", cgroup="/system.slice/coordinator.service")        # a launcher that stays in the coordinator's group is skipped
    put_proc(tmp_path, 700, "S", cgroup="/system.slice/coordinator.service")
    m, _ = make(tmp_path, own_pid=700)
    m.poll({(1, "favicon"): 900, (2, "network"): 901}, {"shard_states": {}})
    got = csv_rows(tmp_path / "campaign" / "cgroup_10s.csv")
    assert [(r["shard"], r["cgroup"]) for r in got] == [("1", "/system.slice/run-stage.scope")]


# ------------------------------------------------------------------ the derived process counts: host-derived, so the checksum does not move

def test_the_process_counts_are_host_derived_and_keep_the_checksum():
    changed = {**EXISTING, "measurement": {**EXISTING["measurement"], "zgrab_parallel_batches": 3},
               "favicon": {**EXISTING["favicon"], "processes": 4}}
    assert config_checksum(changed) == EXISTING_CHECKSUM and shared_config_checksum(changed) == EXISTING_SHARED_CHECKSUM
    assert "zgrab_parallel_batches" in config_mod.HOST_DERIVED_KEYS["measurement"] and "processes" in config_mod.HOST_DERIVED_KEYS["favicon"]


def test_the_manifest_settings_list_the_process_counts_in_force(tmp_path):
    from scanner.internet import pipeline
    from tests.helpers import FakeFetcher
    from tests.test_pipeline import tools
    cfg = load_config(_rewrite(tmp_path, lambda d: (d["measurement"].update(zgrab_parallel_batches=3), d["favicon"].update(processes=1))))
    run_dir = pipeline.run(cfg, run_id="r", executor=tools(), fetcher=FakeFetcher(), skip_preflight=True, offline_preflight=True)
    settings = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))["parameters"]
    assert settings["zgrab_parallel_batches"] == 3 and settings["favicon"]["processes"] == 1


# ------------------------------------------------------------------ review fixes: restart inside a hold, stalled fetch, hold order, halt re-check

def test_a_coordinator_restarted_inside_a_ram_hold_opens_its_own_pause_and_still_alerts(world, tmp_path):
    cfg, cluster, ssd, clock, go = world(shards=2, total_gb=600, durations={("network", i): 2 for i in range(2)})
    meminfo(tmp_path, 3)
    kill = Path(cfg.kill_switch_file)
    first_end = []

    def stop_early(disk, clk):
        if not first_end and any(r["decision"] == "pause" for r in decisions_in_order(cfg)):
            first_end.append(clk.now)
            kill.write_text("x")
    first = go(stop_early, network_workers=2, favicon_workers=2)
    assert first["stopped"]["reason"] == "kill_switch"
    assert state_of(cfg)["space_gate"]["paused"] is None                    # the stop closed the RAM pause in the state file too
    kill.unlink()
    start = clock.now

    def stop_late(disk, clk):
        if clk.now - start > campaign.RAM_ALERT_SECONDS + 1200:
            kill.write_text("x")
    second = go(stop_late, network_workers=2, favicon_workers=2)
    assert second["stopped"]["reason"] == "kill_switch"
    assert [r["reason"] for r in decisions(cfg, "pause")] == ["ram", "ram"]      # one pause row for each coordinator
    lines = (campaign.campaign_dir(cfg) / "ALERT").read_text().splitlines()
    assert len(lines) == 1 and "MemAvailable" in lines[0]
    assert state_of(cfg)["memory_gate"]["ram_alerts"] == 1 and state_of(cfg)["memory_gate"]["ram_holds"] >= 1


def test_a_stage_that_stalls_leaves_the_count_and_comes_back_when_its_log_grows_again(world):
    cfg, cluster, ssd, clock, go = world(shards=3, total_gb=600, durations={**long_favicons(3, 200), **{("network", i): 2 for i in range(3)}},
                                         fetch_min_available_gb=0)
    born = {}

    def hook(disk, clk):
        for p in cluster.procs:
            if p.stage != "favicon" or p.rc is not None:
                continue
            age = clk.now - born.setdefault(p.shard, clk.now)
            if p.shard == 2 or age < 300 or age >= 1800:                  # shards 0 and 1: records, 25 minutes of silence, records again
                log = p.run_dir / "raw" / "favicon_records.jsonl"
                log.parent.mkdir(parents=True, exist_ok=True)
                with log.open("a") as fh:
                    fh.write("{}\n")
    go(hook, network_workers=3, favicon_workers=3)
    rows_ = decisions_in_order(cfg)
    ends = [r for r in rows_ if r["decision"] == "fetch_end"]
    resumes = [r for r in rows_ if r["decision"] == "fetch_resume"]
    assert ends and resumes
    assert rows_.index(ends[0]) < rows_.index(resumes[0])
    assert json.loads(resumes[0]["inputs"])["fetching_now"] >= 2          # the stage that went on counts again, with the one still writing


def test_a_floor_refusal_replaces_a_ram_hold_seen_earlier_in_the_pass_without_halting_the_campaign(world, tmp_path):
    """Favicon starts are held for RAM and a sweep for the floor in the same pass: the floor reason is recorded (it drives the sweep
    starvation count and the archive escalation), the RAM spell is closed first, and the wait for RAM does not end the campaign."""
    cfg, cluster, ssd, clock, go = world(shards=10, total_gb=110, durations={("favicon", i): 6 for i in range(10)})
    meminfo(tmp_path, 4)
    passes = [0]

    def hook(disk, clk):
        passes[0] += 1
        if passes[0] == 80:
            meminfo(tmp_path, 28)
    result = go(hook, network_workers=3, favicon_workers=2)
    assert result["stopped"] is None, result["stopped"]
    assert result["complete"]
    order = [(r["decision"], r["reason"]) for r in decisions_in_order(cfg) if r["decision"] in ("pause", "resume")]
    assert ("pause", "floor") in order                                      # recorded although the favicon starts were refused for RAM first
    assert not decisions(cfg, "halt")


def test_a_ram_refusal_at_the_floor_halt_check_never_halts_with_reason_disk(world, tmp_path, monkeypatch):
    cfg, cluster, ssd, clock, go = world(shards=2, total_gb=600, durations={("network", i): 2 for i in range(2)})
    original = campaign.SpaceGate.admit
    calls = {"n": 0}

    def admit(self, i, stage):
        verdict = original(self, i, stage)
        if stage != "favicon":
            return verdict
        calls["n"] += 1
        reason = "floor" if calls["n"] % 2 else "ram"                      # the pass refuses for the floor, the halt check finds RAM
        from dataclasses import replace
        return replace(verdict, ok=False, reason=reason, ram_min_gb=3.0, ram_need_gb=14.0)
    monkeypatch.setattr(campaign.SpaceGate, "admit", admit)
    start = clock.now

    def hook(disk, clk):
        if clk.now - start > 3600:
            Path(cfg.kill_switch_file).write_text("x")
    result = go(hook, archive=False, network_workers=2, favicon_workers=2)
    assert result["stopped"]["reason"] == "kill_switch" and calls["n"] >= 2
    assert not [r for r in decisions(cfg, "halt")]


def test_a_floor_refusal_beside_a_ram_refusal_in_one_pass_halts_only_once_the_ram_refusal_is_gone(world, monkeypatch):
    cfg, cluster, ssd, clock, go = world(shards=2, total_gb=600, durations={("network", i): 2 for i in range(2)})
    original = campaign.SpaceGate.admit
    mode = {"state": "open", "ram": True}
    seen = {"ram": 0, "floor": 0}

    def admit(self, i, stage):
        verdict = original(self, i, stage)
        if stage == "favicon" and mode["state"] == "open":
            mode["state"] = "refuse"                                       # from the first favicon start on, every start is refused
        if mode["state"] != "refuse":
            return verdict
        from dataclasses import replace
        if stage == "favicon" and mode["ram"]:
            seen["ram"] += 1
            return replace(verdict, ok=False, reason="ram", ram_min_gb=3.0, ram_need_gb=14.0)
        seen["floor"] += 1
        return replace(verdict, ok=False, reason="floor")
    monkeypatch.setattr(campaign.SpaceGate, "admit", admit)
    cleared = {"at": None}

    def hook(disk, clk):
        if mode["state"] == "refuse" and cleared["at"] is None and not any(p.rc is None for p in cluster.procs):
            cleared["start"] = cleared.get("start", clk.now)
            if clk.now - cleared["start"] > 3600:                          # an hour of passes with both refusals and nothing running
                assert not decisions(cfg, "halt")
                mode["ram"] = False                                        # the RAM refusal is gone: the floor refusal stands alone
                cleared["at"] = clk.now
    result = go(hook, archive=False, network_workers=2, favicon_workers=2)
    assert seen["ram"] and seen["floor"] and cleared["at"] is not None
    assert result["stopped"]["reason"] == "disk"
    assert [r["reason"] for r in decisions(cfg, "halt")] == ["disk"]


def test_the_lowest_valid_store_cache_is_sixteen(tmp_path):
    for value in (0, 16, 16384):
        assert load_config(_rewrite(tmp_path, lambda d: d["operations"].update({"store_cache_mib": value}))).memory_knobs.store_cache_mib == value


@pytest.mark.parametrize("stage", ["favicon", "network"])
def test_an_empty_prefix_and_no_cache_setting_give_exactly_the_plain_command(tmp_path, stage):
    cfg = load_config(_cfg_with(tmp_path, store_cache_mib=0))
    config_path, run_dir = tmp_path / "c.yaml", tmp_path / "run"
    expected = [sys.executable, "-m", "scanner.internet", "stage-worker", "--config", str(config_path), "--stage", stage, "--shard", "1",
                "--run-dir", str(run_dir), "--parent-pid", str(os.getpid()), "--skip-pilot-check", "--confirm", "tok", "--extra"]
    got = coordinator.stage_command(cfg, config_path, stage, 1, run_dir, "tok", extra_args=("--extra",))
    assert unwrap_death(got) == expected and got[len(got) - len(expected):] == expected          # only the parent-death wrapper is in front
