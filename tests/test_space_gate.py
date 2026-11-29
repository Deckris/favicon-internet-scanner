"""The free-space gate of a decoupled campaign: reservation arithmetic, the floor, the anti-stall rule, pause and resume.

The disk is a model (``Ssd``): its used space follows the phase of every shard (sweep 0.4 GB, network up to 12 GB, favicon up
to 26 GB, finished 5 GB, exported 0), the coordinator reads free space and shard sizes through the injected functions, and
the clock is injected, so nothing here depends on the machine or on real time.
"""
import csv
import json
import re
from collections import namedtuple
from pathlib import Path

import pytest

from scanner.internet import campaign, coordinator
from scanner.internet import config as config_mod
from scanner.internet.config import TUNING_DEFAULTS, TUNING_KEYS, config_checksum, load_config
from tests.test_coordinator import Cluster, make_cfg, fake_roots, run, state_of    # noqa: F401  (fake_roots is a fixture)
from tests.test_scale import _cfg

GIB = 1 << 30
FLOOR = 60
Usage = namedtuple("Usage", "total used free")


class Clock:
    def __init__(self, now=1_800_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


def shard_of(run_dir):
    return int(re.search(r"-s(\d+)of", str(run_dir)).group(1))


class Ssd:
    """Free space and shard sizes of a disk that the fake stage workers fill and the fake export empties."""

    def __init__(self, cluster, total_gb, other_gb=0.0, finished_gb=5.0):
        self.cluster, self.total, self.other, self.finished = cluster, total_gb * GIB, other_gb * GIB, finished_gb * GIB
        self.sizes, self.archived = {}, set()
        self.fail_exports = 0
        self.exports, self.min_free = [], total_gb * GIB

    def free(self):
        return self.total - self.other - sum(self.sizes.values())

    def usage(self, _path):
        return Usage(self.total, self.total - self.free(), self.free())

    def size_of(self, run_dir):
        return self.sizes.get(shard_of(run_dir), 0)

    def step(self):
        latest = {}
        for proc in self.cluster.procs:
            latest[proc.shard] = proc
        for shard, proc in latest.items():
            if shard in self.archived or proc.rc not in (None, 0):
                continue
            done = proc.rc == 0
            frac = 1.0 if done else min(1.0, max(0.0, 1 - proc.left / self.cluster.duration(proc.stage, shard)))
            if proc.stage == "zmap":
                gb = 0.4
            elif proc.stage == "network":
                gb = 12.0 if done else 0.4 + 11.6 * frac
            elif done:
                gb = self.finished / GIB
            else:
                gb = 12.0 + 14.0 * min(1.0, frac / 0.75)
            self.sizes[shard] = int(gb * GIB)
        self.min_free = min(self.min_free, self.free())

    def export(self, run_dir, dest, *, remove_source=False, log=None):
        if self.fail_exports > 0:
            self.fail_exports -= 1
            raise OSError("the destination is not available")
        shard = shard_of(run_dir)
        self.exports.append(shard)
        self.archived.add(shard)
        self.sizes[shard] = 0
        return {"destination": str(Path(dest) / Path(run_dir).name), "removed_source": remove_source, "bytes": int(self.finished)}


@pytest.fixture
def world(tmp_path, monkeypatch):
    def build(shards=12, total_gb=110, other_gb=0.0, durations=None, fail_exports=0, **cfg_ops):
        cfg = load_config(_cfg(tmp_path, sample={"fraction": 0.0001, "seed": 4, "shards": shards}, operations=cfg_ops))
        cluster = Cluster(cfg, durations=durations)
        ssd = Ssd(cluster, total_gb, other_gb)
        ssd.fail_exports = fail_exports
        clock = Clock()
        monkeypatch.setattr(campaign.archive_mod, "export_shard", ssd.export)

        def go(hook=None, archive=True, **kw):
            def sleep(_):
                ssd.step()
                if hook:
                    hook(ssd, clock)
                clock.now += 60.0
            policy = campaign.ArchivePolicy(tmp_path / "hdd", remove_source=True) if archive else None
            kw = {"network_workers": 3, "favicon_workers": 3, **kw}
            return run(cfg, cluster, tmp_path, sleep=sleep, archive=policy, clock=clock, disk_usage=ssd.usage, size_of=ssd.size_of, **kw)
        return cfg, cluster, ssd, clock, go
    return build


def rows(cfg, name):
    path = campaign.campaign_dir(cfg) / name
    return list(csv.DictReader(path.open(encoding="utf-8"))) if path.exists() else []


def decisions(cfg, kind):
    return [r for r in rows(cfg, "decisions.csv") if r["decision"] == kind]


# ------------------------------------------------------------------ reservation arithmetic

def entry_in(cfg, i, phase, **extra):
    """A decoupled shard entry whose stages stand in ``phase``."""
    e = coordinator._entry_for(cfg, i, None)
    status = {"zmap": ("running", "pending", "pending"), "zmap_done": ("done", "pending", "pending"),
              "network": ("done", "running", "pending"), "network_done": ("done", "done", "pending"),
              "favicon": ("done", "done", "running"), "finished": ("done", "done", "done")}[phase]
    for name, st in zip(coordinator.STAGES, status):
        e["stages"][name]["status"] = st
    e["run_dir"] = f"/out/run-s{i:03d}of020"
    e.update(extra)
    return e


def gate(shards, free_gb, sizes=None, floor=FLOOR, calls=None, clock=None):
    sizes = sizes or {}

    def size_of(run_dir):
        if calls is not None:
            calls.append(run_dir)
        return int(sizes.get(shard_of(run_dir), 0) * GIB)
    return campaign.SpaceGate(shards, floor_gb=floor, path="/out", usage=lambda _p: Usage(10**13, 0, int(free_gb * GIB)),
                              size_of=size_of, clock=clock or Clock())


def test_the_phases_follow_the_stage_records(tmp_path):
    cfg = make_cfg(tmp_path, shards=8)
    assert campaign.shard_phase(coordinator._entry_for(cfg, 0, None)) == "none"
    assert [campaign.shard_phase(entry_in(cfg, 1, p)) for p in ("zmap", "zmap_done", "network", "network_done", "favicon", "finished")] == [
        "zmap", "zmap", "network", "network_done", "favicon", "finished"]
    assert campaign.shard_phase(entry_in(cfg, 2, "finished", source_removed=True)) == "archived"


def test_a_reservation_is_the_phase_estimate_minus_the_bytes_already_held(tmp_path):
    """Six running shards are not charged 26 GB each: only what each may still add counts."""
    cfg = make_cfg(tmp_path, shards=12)
    shards = {0: entry_in(cfg, 0, "zmap_done"),                         # sweep only: counts as holding its 0.4, adds nothing
              1: entry_in(cfg, 1, "network"),                           # holds 5 of 12: may add 7
              2: entry_in(cfg, 2, "network_done"),                      # holds 12.3 of 12: nothing more
              3: entry_in(cfg, 3, "favicon"),                           # holds 20 of 26: may add 6
              4: entry_in(cfg, 4, "favicon"),                           # holds 3 of 26: may add 23
              5: entry_in(cfg, 5, "favicon")}                           # holds 30 of 26: past its estimate, adds 0
    g = gate(shards, 100, sizes={1: 5, 2: 12.3, 3: 20, 4: 3, 5: 30})
    assert g.reserved() / GIB == pytest.approx(7 + 6 + 23)
    assert g.reserved() / GIB < 6 * 26 / 4                              # nowhere near 6 shards at 26 GB


def test_finished_shards_waiting_for_the_archive_are_counted_with_their_bytes_or_the_largest_estimate(tmp_path):
    cfg = make_cfg(tmp_path, shards=12)
    shards = {0: entry_in(cfg, 0, "finished", disk_bytes=4 * GIB),
              1: entry_in(cfg, 1, "finished"),                                      # no recorded size: 11 GB
              2: entry_in(cfg, 2, "finished", disk_bytes=3 * GIB, archived_to="/hdd/x", source_removed=True),     # exported
              3: entry_in(cfg, 3, "finished", disk_bytes=3 * GIB, archived_to="/hdd/y", source_removed=False)}     # copied, source kept
    g = gate(shards, 100)
    assert g.waiting() == (1 + 1, int(4 * GIB + config_mod.SPACE_FINISHED_MAX_GB * GIB))
    assert g.reserved() == 0                                            # their bytes are already out of the free space
    v = g.admit(0, "favicon")
    assert (v.waiting_archive, v.waiting_bytes) == (2, int(15 * GIB)) and "2 finished shard(s) (15.0 GB) wait for the archive" in v.message()


def test_a_start_needs_the_reservations_the_need_and_the_floor_to_fit_in_the_free_space(tmp_path):
    cfg = make_cfg(tmp_path, shards=12)
    shards = {0: entry_in(cfg, 0, "favicon"), 1: entry_in(cfg, 1, "network_done"), 2: entry_in(cfg, 2, "zmap_done"), 3: coordinator._entry_for(cfg, 3, None)}
    sizes = {0: 10, 1: 12}                                              # shard 0 may add 16, shards 1 and 2 nothing
    reserved = 16
    # favicon start on the network-done shard: adds 26 - 12 = 14, needs only the floor
    assert gate(shards, reserved + 14 + FLOOR + 0.1, sizes).admit(1, "favicon").ok
    assert not gate(shards, reserved + 14 + FLOOR - 0.1, sizes).admit(1, "favicon").ok
    # network start on the sweep-only shard: adds 12 - 0.4 and keeps the favicon headroom (14) on top of the floor
    need = 12 - 0.4
    assert gate(shards, reserved + need + FLOOR + 14 + 0.1, sizes).admit(2, "network").ok
    assert not gate(shards, reserved + need + FLOOR + 14 - 0.1, sizes).admit(2, "network").ok
    # a sweep start for a shard without a directory adds 0.4 and keeps room for the shard's network and favicon stages (25.6)
    assert gate(shards, reserved + 0.4 + FLOOR + 25.6 + 0.1, sizes).admit(3, "zmap").ok
    assert not gate(shards, reserved + 0.4 + FLOOR + 25.6 - 0.1, sizes).admit(3, "zmap").ok
    v = gate(shards, 50, sizes).admit(3, "zmap")
    assert not v.ok and v.floor == FLOOR * GIB and v.headroom == int(25.6 * GIB) and "floor 60.0 GB plus 26 GB kept for the later stages" in v.message()


def test_sizes_are_measured_when_needed_and_not_more_than_every_two_minutes(tmp_path):
    cfg = make_cfg(tmp_path, shards=4)
    clock, calls = Clock(), []
    shards = {0: entry_in(cfg, 0, "favicon"), 1: entry_in(cfg, 1, "network_done"), 2: entry_in(cfg, 2, "zmap_done")}
    g = gate(shards, 200, calls=calls, clock=clock)
    g.reserved()
    assert sorted(shard_of(c) for c in calls) == [0, 1]                 # the sweep-only shard is not measured
    g.reserved()
    assert len(calls) == 2
    clock.now += config_mod.SPACE_SIZE_REFRESH_SECONDS + 1
    g.reserved()
    assert sorted(shard_of(c) for c in calls) == [0, 0, 1]              # the growing shard again; the idle network-done one is kept


def test_sizes_are_measured_for_one_shard_per_pass_when_asked_to(tmp_path):
    cfg = make_cfg(tmp_path, shards=6)
    calls = []
    shards = {i: entry_in(cfg, i, "favicon") for i in range(3)}
    sizes = {0: 10, 1: 20, 2: 5}
    g = gate(shards, 200, sizes, calls=calls)
    g.max_measures = 1
    g.begin_pass()
    assert g.reserved() / GIB == pytest.approx(16 + 26 + 26)               # shard 0 measured, the others count as holding nothing
    assert len(calls) == 1
    g.begin_pass()
    assert g.reserved() / GIB == pytest.approx(16 + 6 + 26)                # the next one; shard 0 keeps its cached size
    g.begin_pass()
    g.reserved()
    assert sorted(shard_of(c) for c in calls) == [0, 1, 2]


def test_floor_zero_switches_the_gate_off_and_an_unreadable_disk_refuses_the_start(tmp_path):
    cfg = make_cfg(tmp_path, shards=4)
    shards = {0: entry_in(cfg, 0, "network_done")}
    calls = []
    assert gate(shards, 0.0, floor=0, calls=calls).admit(0, "favicon").ok and calls == []
    broken = campaign.SpaceGate(shards, floor_gb=60, path="/out", usage=lambda _p: (_ for _ in ()).throw(OSError("gone")))
    v = broken.admit(0, "favicon")
    assert not v.ok and v.free is None and "could not be read" in v.message()
    assert campaign.SpaceGate(shards, floor_gb=0, path="/out", usage=lambda _p: (_ for _ in ()).throw(OSError("gone"))).admit(0, "favicon").ok


# ------------------------------------------------------------------ the anti-stall rule

def test_the_headroom_keeps_network_starts_from_using_the_room_a_favicon_start_needs(tmp_path, monkeypatch):
    """Eleven network-done shards at 12 GB fit a 140 GB budget, but then no favicon start (14 GB more) passes. With the headroom the
    eleventh network start is refused and favicon starts still pass; without it the gate stalls."""
    cfg = make_cfg(tmp_path, shards=20)

    def pile(n_done, headroom):
        monkeypatch.setattr(campaign, "SPACE_HEADROOM_GB", {"zmap": headroom, "network": headroom, "favicon": 0.0})
        shards = {i: entry_in(cfg, i, "network_done") for i in range(n_done)}
        shards[n_done] = entry_in(cfg, n_done, "zmap_done")
        sizes = {i: 12 for i in range(n_done)}
        return gate(shards, 200 - 12 * n_done, sizes), n_done
    g, nxt = pile(10, 14.0)                                             # 80 GB free: usable 20 above the floor
    assert not g.admit(nxt, "network").ok                               # the eleventh would leave 68 < 60 + 14
    assert g.admit(0, "favicon").ok                                     # and a favicon start still passes
    g, nxt = pile(10, 0.0)
    assert g.admit(nxt, "network").ok                                   # without the rule it is admitted ...
    g, _ = pile(11, 0.0)
    assert not g.admit(0, "favicon").ok                                 # ... and then the favicon stage never can start


def test_a_queue_of_network_done_shards_and_running_network_stages_never_deadlocks_and_never_breaks_the_floor(world):
    """One slow favicon slot, fast network stages, a disk with 50 GB above the floor: the network-done queue builds up as far as the
    gate allows, the favicon stages keep starting, and every shard finishes."""
    cfg, cluster, ssd, clock, go = world(shards=14, total_gb=110, durations={**{("network", i): 4 for i in range(14)},
                                                                              **{("favicon", i): 30 for i in range(14)}})
    result = go(favicon_workers=1)
    assert result["complete"] and result["stopped"] is None
    assert ssd.min_free >= FLOOR * GIB
    st = state_of(cfg)["shard_states"]
    assert all(e["status"] == "complete" and e["stages"][s]["attempts"] == 0 for e in st.values() for s in coordinator.STAGES)
    assert decisions(cfg, "pause") and len(decisions(cfg, "pause")) == len(decisions(cfg, "resume"))      # it did have to wait


@pytest.mark.parametrize("seed", range(6))
def test_no_mix_of_stage_lengths_breaks_the_floor_or_stalls_the_gate(world, seed):
    import random
    rng = random.Random(seed)
    shards = 14
    durations = {}
    for i in range(shards):
        durations[("zmap", i)] = rng.randint(1, 4)
        durations[("network", i)] = rng.randint(2, 14)
        durations[("favicon", i)] = rng.randint(3, 40)
    cfg, cluster, ssd, clock, go = world(shards=shards, total_gb=60 + 42 + rng.randint(0, 40), durations=durations)
    result = go(network_workers=rng.randint(1, 4), favicon_workers=rng.randint(1, 3))
    assert result["stopped"] is None, (result["stopped"], ssd.total / GIB)
    assert result["complete"]
    assert ssd.min_free >= FLOOR * GIB


# ------------------------------------------------------------------ pause and resume

def test_a_full_disk_holds_the_starts_while_stages_run_and_they_go_on_when_room_comes_back(world):
    cfg, cluster, ssd, clock, go = world(shards=4, total_gb=200, durations={("network", i): 30 for i in range(4)})

    def hook(disk, clk):
        ticks = hook.n = getattr(hook, "n", 0) + 1
        disk.other = 150 * GIB if 8 <= ticks < 16 else 0.0          # something else takes the disk for a while
    result = go(hook, archive=False)
    assert result["stopped"] is None, result["stopped"]
    assert result["complete"]
    pauses, resumes = decisions(cfg, "pause"), decisions(cfg, "resume")
    assert len(pauses) == 1 and len(resumes) == 1 and pauses[0]["reason"] == "floor" and resumes[0]["reason"] == "was held for floor"
    assert pauses[0]["utc"] < resumes[0]["utc"]
    inputs = json.loads(pauses[0]["inputs"])
    assert inputs["floor_gb"] == FLOOR and inputs["free_gb"] < 200 and "waiting_archive" in inputs
    st = state_of(cfg)["shard_states"]
    assert all(s["attempts"] == 0 for e in st.values() for s in e["stages"].values())      # a pause is not an attempt
    assert st["0"]["stages"]["network"]["status"] == "done"


def test_a_disk_that_stays_full_ends_the_campaign_resumable_and_the_next_run_goes_on(world):
    cfg, cluster, ssd, clock, go = world(shards=4, total_gb=200, other_gb=150)
    result = go(archive=False)
    assert not result["complete"] and result["stopped"]["reason"] == "disk" and "cannot start" in result["stopped"]["detail"]
    assert cluster.events == []                                         # nothing was started, nothing was lost
    assert all(s["attempts"] == 0 for e in state_of(cfg)["shard_states"].values() for s in e["stages"].values())
    ssd.other = 0.0
    again = go(archive=False)
    assert again["complete"]


def test_finished_shards_are_exported_when_a_start_is_held_back_and_the_start_then_goes_ahead(world):
    cfg, cluster, ssd, clock, go = world(shards=8, total_gb=100)
    result = go(network_workers=2, favicon_workers=2)
    assert result["complete"] and ssd.exports and ssd.min_free >= FLOOR * GIB
    moves = rows(cfg, "moves.csv")
    assert [m["outcome"] for m in moves] == ["done"] * len(ssd.exports)
    assert all(m["kind"] == "archive" and m["note"] == "source removed" and m["bytes"] == str(5 * GIB) for m in moves)
    assert all(float(m["seconds"]) == 0.0 for m in moves)             # the injected clock does not move during an export


def test_a_failing_archive_pauses_the_starts_and_they_resume_when_it_works_again(world):
    cfg, cluster, ssd, clock, go = world(shards=8, total_gb=100, fail_exports=4)
    result = go(network_workers=2, favicon_workers=2)
    assert result["complete"] and result["stopped"] is None
    pauses = decisions(cfg, "pause")
    assert "archive_failed" in [p["reason"] for p in pauses]
    assert len(decisions(cfg, "archive_failed")) == 4
    sequence = [r["decision"] for r in rows(cfg, "decisions.csv") if r["decision"] in ("pause", "resume")]
    assert sequence[-1] == "resume" and sequence.count("resume") >= 1       # a change of reason (floor, then a failed export) is a new pause row
    outcomes = [m["outcome"] for m in rows(cfg, "moves.csv")]
    assert outcomes.count("failed") == 4 and outcomes.count("done") == len(ssd.exports) >= 1
    assert ssd.min_free >= FLOOR * GIB
    assert all(s["attempts"] == 0 for e in state_of(cfg)["shard_states"].values() for s in e["stages"].values())
    assert "failed 3 times in a row" in (campaign.campaign_dir(cfg) / "ALERT").read_text()       # the third failure in a row raises an alert


def test_nothing_starts_while_an_export_fails_and_the_retry_waits_five_minutes(world):
    cfg, cluster, ssd, clock, go = world(shards=8, total_gb=100, fail_exports=1)
    seen = {"fail_at": None, "retry_at": None}

    def hook(disk, clk):
        if seen["fail_at"] is None and decisions(cfg, "archive_failed"):
            seen["fail_at"] = clk.now
        if seen["fail_at"] is not None and seen["retry_at"] is None and disk.exports:
            seen["retry_at"] = clk.now
    starts_after_failure = []
    real = cluster.spawn

    def spawn(cmd, fds):
        if seen["fail_at"] is not None and seen["retry_at"] is None:
            starts_after_failure.append(cmd)
        return real(cmd, fds)
    cluster.spawn = spawn
    result = go(hook, network_workers=2, favicon_workers=2)
    assert result["complete"]
    assert starts_after_failure == []
    assert seen["retry_at"] - seen["fail_at"] >= config_mod.ARCHIVE_RETRY_SECONDS


def test_an_export_that_keeps_failing_with_nothing_running_waits_and_does_not_end_the_campaign(world):
    cfg, cluster, ssd, clock, go = world(shards=8, total_gb=100, fail_exports=6)
    result = go()
    assert result["complete"] and len(decisions(cfg, "archive_failed")) == 6


def test_the_gate_state_is_in_the_state_file(world):
    cfg, cluster, ssd, clock, go = world(shards=6, total_gb=100, fail_exports=1)
    assert go()["complete"]
    gate_state = state_of(cfg)["space_gate"]
    assert gate_state["paused"] is None and gate_state["floor_gb"] == FLOOR


def test_an_unreadable_disk_ends_the_campaign_resumable_and_it_goes_on_when_the_disk_answers(world):
    cfg, cluster, ssd, clock, go = world(shards=4, total_gb=200)
    real = ssd.usage

    def usage(path):
        if ssd.broken:
            raise OSError("no answer")
        return real(path)
    ssd.broken = True
    ssd.usage = usage
    first = go(archive=False)
    assert first["stopped"]["reason"] == "disk" and "could not be read" in first["stopped"]["detail"] and cluster.events == []
    ssd.broken = False
    assert go(archive=False)["complete"]


def test_a_stop_request_is_served_between_two_exports(world, monkeypatch):
    cfg, cluster, ssd, clock, go = world(shards=10, total_gb=135, fail_exports=1, durations={**{("favicon", i): 8 for i in range(10)},
                                                                               **{("network", i): 3 for i in range(10)}})
    armed = {"at": None}
    real = ssd.export

    def export(run_dir, dest, **kw):
        waiting = len([e for e in cluster.events if e[:2] == ("done", "favicon")]) - len(ssd.exports)
        if armed["at"] is None and waiting >= 2:                         # two shards wait: ask for a stop during the first export
            armed["at"] = len(ssd.exports)
            Path(cfg.kill_switch_file).parent.mkdir(parents=True, exist_ok=True)
            Path(cfg.kill_switch_file).write_text("stop")
        return real(run_dir, dest, **kw)
    monkeypatch.setattr(campaign.archive_mod, "export_shard", export)
    result = go(network_workers=3, favicon_workers=3)
    assert armed["at"] is not None
    assert result["stopped"]["reason"] == "kill_switch" and len(ssd.exports) == armed["at"] + 1      # the second one waited for the loop


def test_the_older_between_shards_floor_still_triggers_the_export(world, monkeypatch):
    import shutil
    cfg, cluster, ssd, clock, go = world(shards=3, total_gb=100, min_free_gb=10, min_free_gb_between_shards=97)
    monkeypatch.setattr(shutil, "disk_usage", ssd.usage)
    result = go(network_workers=1, favicon_workers=1)
    assert result["complete"] and ssd.exports


def test_a_pause_recorded_by_an_earlier_coordinator_is_closed_at_the_next_start(world):
    cfg, cluster, ssd, clock, go = world(shards=3, total_gb=200)
    state = campaign.load_state(cfg)
    state["space_gate"] = {"paused": "floor", "since": "2026-11-03T00:00:00+00:00"}
    campaign._write_json(campaign.campaign_dir(cfg) / "campaign.json", state)
    assert go(archive=False)["complete"]
    assert [r["reason"] for r in decisions(cfg, "resume")] == ["was held for floor"] and not decisions(cfg, "pause")
    assert state_of(cfg)["space_gate"]["paused"] is None


# ------------------------------------------------------------------ knobs and constants

def test_the_estimates_are_constants_and_not_knobs_so_checksums_and_manifests_stay_as_they_were():
    assert not [k for k in TUNING_KEYS if k.startswith(("space", "archive", "reserve"))]
    assert "min_free_gb" in TUNING_DEFAULTS and TUNING_DEFAULTS["min_free_gb"] == 60
    assert (config_mod.SPACE_ZMAP_ONLY_GB, config_mod.SPACE_NETWORK_DONE_GB, config_mod.SPACE_FAVICON_PEAK_GB) == (0.4, 12.0, 26.0)
    assert (config_mod.SPACE_FINISHED_MIN_GB, config_mod.SPACE_FINISHED_MAX_GB) == (4.0, 11.0)
    assert campaign.SPACE_HEADROOM_GB == pytest.approx({"zmap": 25.6, "network": 14.0, "favicon": 0.0})


def test_changing_the_floor_keeps_the_config_checksum(tmp_path):
    for sub in ("a", "b"):
        (tmp_path / sub).mkdir()
    a = load_config(_cfg(tmp_path / "a", operations={"min_free_gb": 60}))
    b = load_config(_cfg(tmp_path / "b", operations={"min_free_gb": 35.5}))
    assert a.tuning.min_free_gb == 60 and b.tuning.min_free_gb == 35.5
    base = {"sample": {"shards": 3}, "operations": {"stall_minutes": 30}}
    for floor in (0, 35.5, 90):
        assert config_checksum({**base, "operations": {**base["operations"], "min_free_gb": floor}}) == config_checksum(base)
    assert config_checksum({**base, "operations": {**base["operations"], "min_free_mib": 1024}}) != config_checksum(base)      # the older settings stay in it


# ------------------------------------------------------------------ the look-ahead cap next to the floor

def test_the_floor_and_the_lookahead_cap_hold_and_release_separately(world):
    """Both holds are active at once. Each has its own pause row and its own matching resume row; releasing one never writes the
    other's resume, and a hold of the cap never halts the campaign with reason disk."""
    durations = {("network", 0): 40, ("network", 1): 70}
    cfg, cluster, ssd, clock, go = world(shards=8, total_gb=200, durations=durations, lookahead_shards=2)
    seen = {"ticks": 0, "floor_at": None}

    def hook(ssd, clock):
        kinds = [(r["decision"], r["reason"]) for r in rows(cfg, "decisions.csv") if r["decision"] in ("pause", "resume")]
        if ("pause", "lookahead") in kinds and ("pause", "floor") not in kinds:
            ssd.other = 100 * GIB                     # the disk is squeezed while the cap holds: network starts are refused
        if ("pause", "floor") in kinds and seen["floor_at"] is None:
            seen["floor_at"] = seen["ticks"]
        seen["ticks"] += 1
        if seen["floor_at"] is not None and seen["ticks"] - seen["floor_at"] >= 4:
            ssd.other = 0.0                           # the squeeze ends
    result = go(hook, network_workers=2, favicon_workers=2)
    assert result["complete"] and result["stopped"] is None
    seq = [(r["decision"], r["reason"]) for r in rows(cfg, "decisions.csv") if r["decision"] in ("pause", "resume")]
    assert ("pause", "floor") in seq and ("pause", "lookahead") in seq
    both = [reason for _, reason in seq if reason in ("floor", "lookahead", "was held for floor", "was held for lookahead")]
    assert both[:3] == ["lookahead", "floor", "was held for floor"]        # the floor came and went while the cap was holding
    for reason in ("floor", "lookahead"):
        mine = [d for d, r in seq if r == reason or r == f"was held for {reason}"]
        assert mine == ["pause", "resume"] * (len(mine) // 2)           # matched, alternating, none without its pause
    assert not [r for r in rows(cfg, "decisions.csv") if r["decision"] == "halt"]
    assert not [r for r in rows(cfg, "decisions.csv") if r["decision"] == "archive_failed"]


def test_sweeps_starved_counts_a_floor_refusal_while_the_network_stages_could_take_more(world):
    """On a small disk the floor refuses a sweep while fewer shards wait than there are network workers: counted once per spell."""
    cfg, cluster, ssd, clock, go = world(shards=8, total_gb=110, durations={("network", 0): 40, ("network", 1): 70}, lookahead_shards=6)
    result = go(None, network_workers=3, favicon_workers=2)
    assert result["complete"]
    starved = state_of(cfg)["lookahead_gate"]["sweeps_starved"]
    zmap_pauses = [r for r in decisions(cfg, "pause") if r["stage"] == "zmap"]
    assert 1 <= starved <= len(zmap_pauses)


def test_sweeps_starved_stays_zero_when_the_floor_never_refuses_a_sweep(world):
    cfg, cluster, ssd, clock, go = world(shards=6, total_gb=400, lookahead_shards=2)
    assert go(None, network_workers=3, favicon_workers=2)["complete"]
    assert state_of(cfg)["lookahead_gate"]["sweeps_starved"] == 0
