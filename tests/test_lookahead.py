"""The ZMap look-ahead cap: a sweep starts only while fewer than K shards wait for their network stage.

The workers are fake and the clock is injected, so nothing here depends on real time or on the machine.
"""
import csv
import json
from dataclasses import replace

import pytest

from scanner.internet import campaign, coordinator
from scanner.internet.config import load_config
from tests.test_coordinator import Cluster, make_cfg, fake_roots, run, seed_state, state_of    # noqa: F401  (fake_roots is a fixture)
from tests.test_limiter_outage_policy import Recorder, WallClock, drive, with_socket
from tests.test_scale import _cfg

posix = pytest.mark.skipif(not coordinator.available(), reason="needs POSIX file locks")


def k_cfg(tmp_path, k, shards=8):
    return load_config(_cfg(tmp_path, sample={"fraction": 0.0001, "seed": 4, "shards": shards}, operations={"lookahead_shards": k}))


def rows(cfg, name="decisions.csv"):
    path = campaign.campaign_dir(cfg) / name
    return list(csv.DictReader(path.open(encoding="utf-8"))) if path.exists() else []


def held_rows(cfg):
    return [(r["decision"], r["reason"]) for r in rows(cfg) if r["decision"] in ("pause", "resume")]


def waiting_at_each_sweep_start(events):
    """Replay the fake cluster's events: the number of shards waiting for the network stage whenever a sweep starts."""
    waiting, seen = set(), []
    for kind, stage, shard in events:
        if (kind, stage) == ("done", "zmap"):
            waiting.add(shard)
        elif (kind, stage) == ("start", "network"):
            waiting.discard(shard)
        elif (kind, stage) == ("start", "zmap"):
            seen.append(len(waiting))
    return seen


def entry(status_zmap, status_network, status_favicon="pending"):
    stages = {s: coordinator._fresh_stage() for s in coordinator.STAGES}
    for name, status in zip(coordinator.STAGES, (status_zmap, status_network, status_favicon)):
        stages[name]["status"] = status
    return {"status": "pending", "run_dir": "/x", "stages": stages}


# ------------------------------------------------------------------ what counts

def test_a_shard_waits_for_its_network_stage_only_between_a_finished_sweep_and_the_network_start():
    waiting = campaign.waiting_for_network
    assert not waiting(entry("pending", "pending"))                 # not swept yet
    assert not waiting(entry("running", "pending"))                 # the sweep that runs now is not counted
    assert waiting(entry("done", "pending"))
    assert not waiting(entry("done", "running"))
    assert not waiting(entry("done", "done"))
    assert not waiting(entry("done", "done", "running"))
    assert not waiting(entry("done", "failed"))                     # failed: it cannot proceed, so it does not hold anything
    assert not waiting(entry("failed", "pending"))
    assert not waiting(entry("done", "pending", "failed"))


def test_the_cap_counts_waiting_shards_only_and_zero_means_no_cap():
    shards = {0: entry("done", "pending"), 1: entry("done", "pending"), 2: entry("done", "failed"), 3: entry("done", "running"),
              4: entry("running", "pending"), 5: entry("pending", "pending")}
    assert campaign.lookahead_waiting(shards) == 2
    assert campaign.lookahead_full(shards, 2) and not campaign.lookahead_full(shards, 3)
    assert not campaign.lookahead_full(shards, 0) and not campaign.lookahead_full(shards, -1)
    assert not campaign.lookahead_full({}, 1)


def test_shards_that_can_never_proceed_do_not_fill_the_cap():
    failed = {i: entry("done", "failed") for i in range(10)}
    failed.update({10 + i: entry("failed", "pending") for i in range(10)})
    assert campaign.lookahead_waiting(failed) == 0 and not campaign.lookahead_full(failed, 1)


# ------------------------------------------------------------------ the cap at work

@posix
def test_zmap_stalls_at_k_and_resumes_as_the_network_stage_takes_shards(tmp_path):
    cfg = k_cfg(tmp_path, 2)
    cluster = Cluster(cfg, durations={("network", s): 12 for s in range(8)})
    result = run(cfg, cluster, tmp_path, network_workers=1, favicon_workers=2)
    assert result["complete"] and result["stopped"] is None and result["shards_complete"] == 8
    assert [e[2] for e in cluster.events if e[:2] == ("start", "zmap")] == list(range(8))
    seen = waiting_at_each_sweep_start(cluster.events)
    assert max(seen) < 2                                            # a sweep never starts with K shards waiting
    assert max(seen) == 1                                           # and the cap did stall it: the queue did reach K - 1
    pauses = [r for r in rows(cfg) if (r["decision"], r["reason"]) == ("pause", "lookahead")]
    assert pauses and json.loads(pauses[0]["inputs"]) == {"waiting_for_network": 2, "limit": 2}
    seq = held_rows(cfg)
    assert seq == [("pause", "lookahead"), ("resume", "was held for lookahead")] * (len(seq) // 2)
    assert state_of(cfg)["lookahead_gate"]["paused"] is None and state_of(cfg)["lookahead_gate"]["limit"] == 2


@posix
def test_the_cap_never_changes_the_sweep_order_or_the_slices(tmp_path):
    """The shards are disjoint slices of one seeded permutation and each worker derives its slice from the shard index in its
    command: the cap only delays a start, so every sweep command and their order are the same with and without it."""
    runs = {}
    for name, k in (("capped", 1), ("open", 0)):
        sub = tmp_path / name
        sub.mkdir()
        cfg = k_cfg(sub, k)
        commands = []
        cluster = Cluster(cfg, durations={("network", s): 9 for s in range(8)})
        spawn = cluster.spawn

        def recording(cmd, fds, spawn=spawn, commands=commands, sub=sub, cfg=cfg):
            if cmd[cmd.index("--stage") + 1] == "zmap":
                lock = cmd.index("--zmap-lock-fd")             # the descriptor number is the only thing that differs by run
                text = [a for n, a in enumerate(cmd) if n not in (lock, lock + 1)]
                commands.append([a.replace(str(sub), "<root>").replace(cfg.checksum[:8], "<checksum>") for a in text])
            return spawn(cmd, fds)
        cluster.spawn = recording
        run(cfg, cluster, sub, network_workers=1)
        runs[name] = (commands, [e[2] for e in cluster.events if e[:2] == ("start", "zmap")], [r for r in rows(cfg) if r["reason"] == "lookahead"])
    capped, free = runs["capped"], runs["open"]
    assert len(capped[0]) == 8 and capped[0] == free[0]            # the same sweep commands, in the same order
    assert capped[1] == free[1] == list(range(8))                  # the same order of sweeps
    assert capped[2] and not free[2]                               # the cap did act in one run only


@posix
def test_k_zero_is_no_cap(tmp_path):
    cfg = k_cfg(tmp_path, 0)
    cluster = Cluster(cfg, durations={("network", s): 30 for s in range(8)})
    result = run(cfg, cluster, tmp_path, network_workers=1)
    assert result["complete"]
    ev = cluster.events
    assert len([e for e in ev if e[:2] == ("start", "zmap")]) == 8
    assert max(ev.index(("start", "zmap", s)) for s in range(8)) < ev.index(("done", "network", 0))     # every sweep before the first network end
    assert max(waiting_at_each_sweep_start(ev)) >= 6                # the queue grew without a bound
    assert not [r for r in rows(cfg) if r["reason"] == "lookahead"] and state_of(cfg)["lookahead_gate"]["paused"] is None


# ------------------------------------------------------------------ no deadlock, no halt

@posix
def test_idle_network_workers_and_waiting_favicon_work_keep_the_loop_alive(tmp_path):
    """Cap reached, nothing running, a favicon stage and a network stage parked for a later time, no sweep allowed: the loop
    must keep servicing (not take the DRAIN or disk end) and end only when the campaign is done."""
    cfg = k_cfg(tmp_path, 1, shards=3)
    cluster = Cluster(cfg)
    clock = {"now": 1_800_000_000.0}
    later = clock["now"] + 100
    seed_state(cfg, {0: {"status": "network_done", "run_id": coordinator.run_id_for(cfg, 0), "run_dir": str(tmp_path / "out0"),
                         "stages": {"zmap": coordinator._done_stage(), "network": coordinator._done_stage(),
                                    "favicon": {**coordinator._fresh_stage(), "not_before": later}}},
                     1: {"status": "zmap_done", "run_id": coordinator.run_id_for(cfg, 1), "run_dir": str(tmp_path / "out1"),
                         "stages": {"zmap": coordinator._done_stage(), "network": {**coordinator._fresh_stage(), "not_before": later},
                                    "favicon": coordinator._fresh_stage()}}})
    ticks = {"n": 0, "idle_with_cap": 0}

    def sleep(_):
        clock["now"] += 30.0
        ticks["n"] += 1
        if not cluster.procs or all(p.rc is not None for p in cluster.procs):
            ticks["idle_with_cap"] += 1
        assert not (campaign.campaign_dir(cfg) / "DRAIN").exists()
    result = run(cfg, cluster, tmp_path, sleep=sleep, clock=lambda: clock["now"], network_workers=2, favicon_workers=2)
    assert result["complete"] and result["stopped"] is None and result["shards_complete"] == 3
    assert ticks["idle_with_cap"] >= 3                                  # it did sit idle behind the cap for several ticks
    ev = cluster.events
    assert ev.index(("start", "network", 1)) < ev.index(("start", "zmap", 2))     # the sweep waited for the parked shard to take its network stage
    assert ("pause", "lookahead") in held_rows(cfg) and ("resume", "was held for lookahead") in held_rows(cfg)
    assert [r for r in rows(cfg) if r["decision"] == "halt"] == []


@posix
def test_a_cap_held_by_busy_network_workers_ends_only_when_the_campaign_is_done(tmp_path):
    cfg = k_cfg(tmp_path, 1, shards=5)
    cluster = Cluster(cfg, durations={("network", s): 15 for s in range(5)})
    result = run(cfg, cluster, tmp_path, network_workers=1, favicon_workers=1)
    assert result["complete"] and result["stopped"] is None and result["shards_complete"] == 5
    assert not [r for r in rows(cfg) if r["decision"] in ("halt", "stop")]
    assert max(waiting_at_each_sweep_start(cluster.events)) == 0


@posix
def test_a_failed_shard_halts_the_campaign_for_its_own_reason_not_for_the_cap(tmp_path):
    cfg = k_cfg(tmp_path, 1, shards=4)
    cluster = Cluster(cfg, fail={("network", 0): [1, 1, 1]})
    result = run(cfg, cluster, tmp_path, network_workers=1)
    assert result["stopped"]["reason"] == "crashed" and result["stopped"]["shard"] == 0
    assert not [r for r in rows(cfg) if r["decision"] == "halt" and r["reason"] == "disk"]


@posix
def test_a_stop_while_the_cap_holds_ends_the_loop(tmp_path):
    cfg = k_cfg(tmp_path, 1, shards=4)
    cluster = Cluster(cfg, durations={("network", s): 40 for s in range(4)})

    def sleep(_):
        if any(r["reason"] == "lookahead" for r in rows(cfg)):
            cfg.kill_switch_file.write_text("stop")
    result = run(cfg, cluster, tmp_path, sleep=sleep, network_workers=1)
    assert result["stopped"]["reason"] == "kill_switch"


@posix
def test_the_cap_is_not_an_archive_fault_and_does_not_hold_the_stages(tmp_path):
    """Network and favicon stages are never held by the cap; the hold is its own state in campaign.json."""
    cfg = k_cfg(tmp_path, 2, shards=6)
    cluster = Cluster(cfg, durations={("network", s): 14 for s in range(6)})
    seen = {}

    def sleep(_):
        gate = state_of(cfg).get("lookahead_gate", {})
        if gate.get("paused"):
            seen.update(gate)
    result = run(cfg, cluster, tmp_path, sleep=sleep, network_workers=1)
    assert result["complete"]
    assert seen["paused"] == "lookahead" and seen["limit"] == 2 and seen["waiting_for_network"] == 2
    assert not [r for r in rows(cfg) if r["decision"] == "archive_failed"]
    assert not any(r["reason"] in ("floor", "archive_failed") for r in rows(cfg) if r["decision"] in ("pause", "resume"))


# ------------------------------------------------------------------ the timestamps

@posix
def test_every_stage_keeps_its_first_start_and_the_attempt_rows_have_every_start_and_end(tmp_path):
    cfg = k_cfg(tmp_path, 3, shards=3)
    cluster = Cluster(cfg, fail={("zmap", 1): [1], ("network", 2): [1]})
    result = run(cfg, cluster, tmp_path)
    assert result["complete"]
    for entry_ in state_of(cfg)["shard_states"].values():
        for st in entry_["stages"].values():
            assert st["first_started_at"] <= st["started_at"] <= st["finished_at"]
    zmap1 = state_of(cfg)["shard_states"]["1"]["stages"]["zmap"]
    assert zmap1["first_started_at"] < zmap1["started_at"] or zmap1["attempts"] == 1       # a second attempt keeps the first start
    attempts = rows(cfg, "attempts.csv")
    assert len(attempts) == 9 + 2                                       # three stages of three shards, and the two failed attempts
    assert all(r["start_utc"] and r["end_utc"] for r in attempts)


# ------------------------------------------------------------------ order of the checks, limiter down, nothing running

def seed_waiting(cfg, tmp_path):
    """Shard 0 has finished its sweep and waits for its network stage; with K = 1 the cap holds the next sweep."""
    seed_state(cfg, {0: {"status": "zmap_done", "run_id": coordinator.run_id_for(cfg, 0), "run_dir": str(tmp_path / "out0"),
                         "stages": {"zmap": coordinator._done_stage(), "network": coordinator._fresh_stage(), "favicon": coordinator._fresh_stage()}}})


def down_for(n):
    """A limiter probe that fails ``n`` times and then answers."""
    seen = {"n": 0}

    def probe(_cfg):
        seen["n"] += 1
        return "no answer" if seen["n"] <= n else None
    return probe, seen


@posix
def test_the_cap_with_the_limiter_down_and_nothing_running_does_not_end_the_campaign(tmp_path, monkeypatch):
    monkeypatch.setattr(coordinator, "LIMITER_PROBE_RETRY", 0.0)
    cfg = with_socket(k_cfg(tmp_path, 1, shards=3), tmp_path / "limiter.sock")
    seed_waiting(cfg, tmp_path)
    clock = WallClock()
    probe, _ = down_for(5)
    result, _ = drive(cfg, Recorder(cfg, clock), tmp_path, clock, limiter_probe=probe)
    assert result["stopped"] is None and result["complete"]
    assert not [r for r in rows(cfg) if r["decision"] == "halt"]


@posix
def test_a_drain_file_wins_over_the_cap(tmp_path, monkeypatch):
    """DRAIN is checked first: with the limiter down and nothing running the campaign ends as a drain, and the cap never
    records a hold, because the next sweep was never going to start."""
    monkeypatch.setattr(coordinator, "LIMITER_PROBE_RETRY", 0.0)
    cfg = with_socket(k_cfg(tmp_path, 1, shards=3), tmp_path / "limiter.sock")
    seed_waiting(cfg, tmp_path)
    (campaign.campaign_dir(cfg) / "DRAIN").write_text("")
    clock = WallClock()
    probe, _ = down_for(5)
    result, _ = drive(cfg, Recorder(cfg, clock), tmp_path, clock, limiter_probe=probe)
    assert result["stopped"]["reason"] == "drain"
    assert not [r for r in rows(cfg) if r["reason"] == "lookahead"]


@posix
def test_the_cap_is_checked_before_the_between_shards_floor(tmp_path, monkeypatch):
    """The older floor reports a shortfall while the limiter is down and nothing runs. Behind the cap that must not end the
    campaign with reason disk: the sweep was not going to start anyway, and the shortfall is gone when the limiter is back."""
    monkeypatch.setattr(coordinator, "LIMITER_PROBE_RETRY", 0.0)
    cfg = with_socket(k_cfg(tmp_path, 1, shards=3), tmp_path / "limiter.sock")
    seed_waiting(cfg, tmp_path)
    clock = WallClock()
    probe, seen = down_for(5)
    monkeypatch.setattr(campaign, "disk_shortfall", lambda c, st: "short of space" if seen["n"] <= 5 else None)
    result, _ = drive(cfg, Recorder(cfg, clock), tmp_path, clock, limiter_probe=probe)
    assert result["stopped"] is None and result["complete"]
    assert not [r for r in rows(cfg) if r["decision"] == "halt"]


@posix
def test_a_stop_while_the_cap_holds_leaves_no_open_pause_row(tmp_path):
    cfg = k_cfg(tmp_path, 1, shards=4)
    cluster = Cluster(cfg, durations={("network", s): 40 for s in range(4)})

    def sleep(_):
        if any(r["reason"] == "lookahead" for r in rows(cfg)):
            cfg.kill_switch_file.write_text("stop")
    result = run(cfg, cluster, tmp_path, sleep=sleep, network_workers=1)
    assert result["stopped"]["reason"] == "kill_switch"
    seq = [(r["decision"], r["reason"]) for r in rows(cfg) if r["decision"] in ("pause", "resume")]
    assert seq[0] == ("pause", "lookahead") and seq[-1] == ("resume", "campaign ended while held for lookahead")
    assert seq.count(("pause", "lookahead")) == len([x for x in seq if x[0] == "resume"])
    assert state_of(cfg)["lookahead_gate"]["paused"] is None
