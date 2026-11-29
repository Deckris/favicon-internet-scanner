"""The background archive process: copy, read-back and removal in a child of the coordinator, at a bounded rate and low priority.

Two layers. The worker (``archive.run_worker`` and ``export_shard`` with ``staged``) runs on real run directories made by the
pipeline with fake tools; crashes and corruption are injected at the seams of ``archive``. The coordinator runs with fake stage
and archive processes (``test_coordinator.FakeArchive``), an injected clock and a modelled disk, so no test depends on real
time or on a real disk.
"""
import json
import os
import signal
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from scanner.internet import archive, campaign, coordinator, outputs
from scanner.internet.__main__ import main
from scanner.internet.config import ARCHIVE_RETRY_SECONDS, load_config
from tests.helpers import LIMITS_ON
from tests.test_scale import _cfg
from tests import test_coordinator as tc
from tests.test_network_split import _finished
from tests.test_space_gate import GIB, FLOOR, Clock, Ssd, decisions, rows, world      # noqa: F401  (world is a fixture)

MB = 1_000_000


@pytest.fixture(autouse=True)
def no_real_kills(monkeypatch):
    """The fake processes carry pids that may belong to real processes: nothing here may signal a pid."""
    monkeypatch.setattr(coordinator, "_kill_tree", lambda proc: None)


# ------------------------------------------------------------------ rate limiter

class FakeTime:
    def __init__(self):
        self.now, self.sleeps = 1000.0, []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


def test_the_rate_limiter_holds_the_average_rate_on_a_fake_clock():
    t = FakeTime()
    limiter = archive.RateLimiter(2 * MB, clock=t, sleep=t.sleep)
    start = t.now
    for _ in range(40):
        limiter.wait(MB)                                  # 40 MB at 2 MB/s
    assert t.now - start == pytest.approx(20.0) and limiter.waited == pytest.approx(20.0)


def test_work_done_elsewhere_counts_against_the_budget_and_no_burst_is_owed():
    t = FakeTime()
    limiter = archive.RateLimiter(MB, clock=t, sleep=t.sleep)
    limiter.wait(MB)
    t.now += 10.0                                         # the copy was held up by something else for 10 s
    limiter.wait(MB)
    assert t.sleeps[-1] == pytest.approx(1.0)             # no credit for the idle time: the next MB still takes a second


def test_a_rate_of_zero_bounds_nothing():
    t = FakeTime()
    limiter = archive.RateLimiter(0, clock=t, sleep=t.sleep)
    for _ in range(5):
        limiter.wait(10 * MB)
    assert t.sleeps == []


def test_the_control_file_lifts_and_restores_the_bound(tmp_path):
    t = FakeTime()
    control, modes = tmp_path / "control.json", []
    limiter = archive.RateLimiter(MB, clock=t, sleep=t.sleep, control=control, on_mode=modes.append)
    limiter.wait(MB)
    assert limiter.mode == "idle" and len(t.sleeps) == 1
    control.write_text(json.dumps({"mode": "normal"}))
    t.now += 2.0
    before = len(t.sleeps)
    limiter.wait(50 * MB)
    assert limiter.mode == "normal" and len(t.sleeps) == before and modes == ["normal"]       # no bound while escalated
    control.write_text(json.dumps({"mode": "idle"}))
    t.now += 2.0
    limiter.wait(MB)
    assert limiter.mode == "idle" and modes == ["normal", "idle"] and len(t.sleeps) == before + 1
    control.write_text("not json")                        # a torn or unreadable file means the default: bounded
    t.now += 2.0
    limiter.wait(MB)
    assert limiter.mode == "idle"


def test_the_control_file_is_read_at_most_once_a_second(tmp_path):
    t = FakeTime()
    control = tmp_path / "control.json"
    control.write_text(json.dumps({"mode": "normal"}))
    limiter = archive.RateLimiter(MB, clock=t, sleep=t.sleep, control=control)
    limiter.wait(1)
    control.write_text(json.dumps({"mode": "idle"}))
    t.now += 0.5
    limiter.wait(1)
    assert limiter.mode == "normal"                       # not looked at again yet
    t.now += 0.6
    limiter.wait(1)
    assert limiter.mode == "idle"


# ------------------------------------------------------------------ scheduler and priority

def _sys(tmp_path, text, major=8, minor=0):
    node = tmp_path / "sys" / "dev" / "block" / f"{major}:{minor}"
    (node / "queue").mkdir(parents=True)
    (node / "queue" / "scheduler").write_text(text)
    return tmp_path / "sys"


def test_the_scheduler_is_read_from_the_bracketed_name(tmp_path):
    assert archive.scheduler_of("/x", _sys(tmp_path, "[mq-deadline] none bfq\n"), device=(8, 0)) == "mq-deadline"
    assert archive.scheduler_of("/x", _sys(tmp_path / "b", "mq-deadline none [bfq]\n"), device=(8, 0)) == "bfq"
    assert archive.scheduler_of("/x", tmp_path / "nothing", device=(8, 0)) is None
    assert archive.scheduler_of(tmp_path / "does-not-exist", tmp_path) is None


def test_a_partition_takes_the_scheduler_of_its_disk(tmp_path):
    root = _sys(tmp_path, "[bfq] none\n", 8, 0)
    link = root / "dev" / "block" / "8:1"
    try:
        link.symlink_to(root / "dev" / "block" / "8:0" / "p1_does_not_exist")
    except OSError:
        pytest.skip("no symbolic links")
    part = root / "dev" / "block" / "8:0" / "p1"
    part.mkdir()
    link.unlink()
    link.symlink_to(part)
    assert archive.scheduler_of("/x", root, device=(8, 1)) == "bfq"


def test_ionice_is_used_only_under_bfq_and_never_fails_the_copy(tmp_path):
    calls, niced = [], []
    run = lambda cmd, **kw: calls.append(cmd)             # noqa: E731
    info = archive.lower_priority("/x", sys_root=_sys(tmp_path, "[mq-deadline] none bfq"), nice=niced.append, run=run, device=(8, 0))
    assert niced == [19] and calls == [] and info == {"nice": 19, "ionice": "not applied", "scheduler": "mq-deadline"}
    info = archive.lower_priority("/x", sys_root=_sys(tmp_path / "b", "mq-deadline none [bfq]"), nice=niced.append, run=run, device=(8, 0))
    assert calls == [["ionice", "-c", "3", "-p", str(os.getpid())]] and info["ionice"] == "idle"

    def missing(cmd, **kw):
        raise FileNotFoundError("ionice")
    info = archive.lower_priority("/x", sys_root=_sys(tmp_path / "c", "[bfq]"), nice=niced.append, run=missing, device=(8, 0))
    assert info["ionice"] == "unavailable" and info["nice"] == 19
    info = archive.lower_priority("/x", sys_root=tmp_path / "none", nice=lambda n: (_ for _ in ()).throw(PermissionError()), run=run, device=(8, 0))
    assert info == {"nice": None, "ionice": "not applied", "scheduler": None}      # nothing known, nothing allowed, nothing raised


def test_normal_priority_undoes_what_could_be_done():
    calls, set_to = [], []
    info = {"nice": 19, "ionice": "idle", "scheduler": "bfq"}
    now = archive.normal_priority(info, setpriority=set_to.append, run=lambda cmd, **kw: calls.append(cmd))
    assert set_to == [0] and calls == [["ionice", "-c", "2", "-n", "4", "-p", str(os.getpid())]]
    assert now["nice"] == 0 and now["ionice"] == "best-effort"

    def refused(_value):
        raise PermissionError("not allowed to lower a niceness")
    assert archive.normal_priority(info, setpriority=refused, run=lambda *a, **k: None)["nice"] == 19      # only the byte bound is lifted


# ------------------------------------------------------------------ worker on real run directories

def _tree(run_dir):
    return {p.relative_to(run_dir).as_posix(): (p.read_bytes() if p.is_file() else None) for p in sorted(Path(run_dir).rglob("*"))}


def _staged(run_dir, dest, **kw):
    return archive.export_shard(run_dir, dest, remove_source=True, staged=True, **kw)


def test_the_copy_is_built_in_a_partial_directory_and_renamed_only_after_the_read_back(tmp_path):
    _c, run_dir = _finished(tmp_path)
    dest = tmp_path / "disk"
    seen = {"reads": 0}
    real = archive._reread

    def reread(path, limiter):
        seen["reads"] += 1
        assert (dest / (run_dir.name + archive.PARTIAL)).is_dir() and not (dest / run_dir.name).exists()      # not under its final name yet
        assert (run_dir / "normalized").exists()                                                                 # and the source is whole
        return real(path, limiter)
    archive._reread = reread
    try:
        result = _staged(run_dir, dest)
    finally:
        archive._reread = real
    assert seen["reads"] >= 1 and result["verified"] and result["removed_source"]
    assert (dest / run_dir.name / archive.VERIFICATION).is_file() and not (dest / (run_dir.name + archive.PARTIAL)).exists()
    assert sorted(p.name for p in run_dir.iterdir()) == ["archive_record.json", "manifest.json", "report"]
    assert not list(dest.rglob("*.part"))


def test_a_crash_in_the_middle_of_the_copy_leaves_the_original_whole_and_the_next_attempt_finishes(tmp_path, monkeypatch):
    _c, run_dir = _finished(tmp_path)
    dest, before = tmp_path / "disk", _tree(run_dir)
    real, count = archive._copy_bounded, {"n": 0}

    def crashing(src, dst, limiter):
        count["n"] += 1
        if count["n"] == 4:
            raise OSError(28, "No space left on device")      # the destination is full (or the process is killed) in the fourth file
        return real(src, dst, limiter)
    monkeypatch.setattr(archive, "_copy_bounded", crashing)
    with pytest.raises(OSError):
        _staged(run_dir, dest)
    assert _tree(run_dir) == before                           # the original is intact, down to the last byte
    assert not (dest / run_dir.name).exists() and (dest / (run_dir.name + archive.PARTIAL)).is_dir()
    assert not list(dest.rglob("*.part"))                     # the half-written file is not left behind
    kept = len([p for p in (dest / (run_dir.name + archive.PARTIAL)).rglob("*") if p.is_file()])
    assert kept == 3
    copies = []
    monkeypatch.setattr(archive, "_copy_bounded", lambda s, d, lim: copies.append(d.name) or real(s, d, lim))
    result = _staged(run_dir, dest)
    assert result["verified"] and result["removed_source"]
    assert len(copies) == result["files"] - 3                 # the three files that were already there were kept after a read-back
    assert not (dest / (run_dir.name + archive.PARTIAL)).exists() and (dest / run_dir.name / "manifest.json").is_file()


def test_a_killed_copy_leaves_a_part_file_that_is_never_trusted(tmp_path, monkeypatch):
    _c, run_dir = _finished(tmp_path)
    dest = tmp_path / "disk"
    partial = dest / (run_dir.name + archive.PARTIAL)
    (partial / "normalized").mkdir(parents=True)
    (partial / "normalized" / "endpoints.jsonl.part").write_bytes(b"half")       # what a killed process leaves
    (partial / "normalized" / "tool_jobs.jsonl").write_bytes(b"same size?")      # a file of the wrong content under a final name
    result = _staged(run_dir, dest)
    assert result["verified"]
    assert not list(dest.rglob("*.part")) and not partial.exists()
    jobs = outputs.resolve(dest / run_dir.name / "normalized" / "tool_jobs.jsonl")
    assert jobs.read_bytes() != b"same size?"


def test_a_corrupted_destination_byte_fails_the_verification_and_the_source_is_not_removed(tmp_path, monkeypatch):
    _c, run_dir = _finished(tmp_path)
    dest, before = tmp_path / "disk", _tree(run_dir)
    real = archive._copy_bounded

    def corrupting(src, dst, limiter):
        out = real(src, dst, limiter)
        if dst.name == "endpoints.jsonl":
            raw = bytearray(dst.read_bytes())
            raw[len(raw) // 2] ^= 0x01                        # one bit changes on the destination disk after the write
            dst.write_bytes(bytes(raw))
        return out
    monkeypatch.setattr(archive, "_copy_bounded", corrupting)
    with pytest.raises(archive.ArchiveRefused, match="nothing was removed"):
        _staged(run_dir, dest)
    after = _tree(run_dir)
    assert after.pop("archive_record.json", None) is None and after == before          # not removed, not even a record of success
    assert not (dest / run_dir.name).exists()                 # the bad copy never gets its final name
    assert json.loads((dest / (run_dir.name + archive.PARTIAL) / archive.VERIFICATION).read_text())["verified"] is False
    monkeypatch.setattr(archive, "_copy_bounded", real)       # the next attempt reads the damaged file back, finds it wrong and copies it again
    result = _staged(run_dir, dest)
    assert result["verified"] and (dest / run_dir.name / "normalized").is_dir()


def test_a_crash_after_the_rename_and_before_the_removal_is_checked_again_not_trusted(tmp_path, monkeypatch):
    _c, run_dir = _finished(tmp_path)
    dest, before = tmp_path / "disk", _tree(run_dir)
    real = archive._remove

    def dies(_run_dir):
        raise OSError("killed")
    monkeypatch.setattr(archive, "_remove", dies)
    with pytest.raises(OSError):
        _staged(run_dir, dest)
    assert (dest / run_dir.name / archive.VERIFICATION).is_file()          # the copy is under its final name, the source whole
    assert {k: v for k, v in _tree(run_dir).items() if k != "archive_record.json"} == before
    (dest / run_dir.name / "normalized" / "endpoints.jsonl").write_bytes(b"damaged while the coordinator was away")
    monkeypatch.setattr(archive, "_remove", real)
    result = _staged(run_dir, dest)                           # the copy is read back again before anything is removed
    assert result["verified"] and result["removed_source"]
    assert (dest / run_dir.name / "normalized" / "endpoints.jsonl").read_bytes() != b"damaged while the coordinator was away"


def test_a_crash_in_the_middle_of_the_removal_is_finished_by_the_next_attempt(tmp_path, monkeypatch):
    _c, run_dir = _finished(tmp_path)
    dest = tmp_path / "disk"
    real = archive.shutil.rmtree

    def partial_removal(path, *a, **k):
        real(path, *a, **k)
        raise OSError("killed after the first directory")
    monkeypatch.setattr(archive.shutil, "rmtree", partial_removal)
    with pytest.raises(OSError):
        _staged(run_dir, dest)
    monkeypatch.setattr(archive.shutil, "rmtree", real)
    left = {p.name for p in run_dir.iterdir()}
    assert "manifest.json" in left and len(left) > 3          # some of it is gone, the record says a removal began
    assert json.loads((run_dir / archive.RECORD).read_text())["removal_started"] is True
    result = _staged(run_dir, dest)
    assert result["removed_source"] and sorted(p.name for p in run_dir.iterdir()) == ["archive_record.json", "manifest.json", "report"]
    assert (dest / run_dir.name / "normalized").is_dir()


def test_the_worker_writes_one_result_record_and_never_the_campaign_state(tmp_path):
    _c, run_dir = _finished(tmp_path)
    result_file, control = tmp_path / "out" / "result.json", tmp_path / "control.json"
    result_file.parent.mkdir()
    ticks = FakeTime()
    code = archive.run_worker(run_dir, tmp_path / "disk", result_file, control_path=control, rate_mb_per_s=0.5, remove_source=True,
                              clock=ticks, sleep=ticks.sleep, lower=False)
    got = json.loads(result_file.read_text())
    assert code == 0 and got["status"] == "done" and got["removed_source"] is True and got["bytes"] > 0 and got["files"] > 0
    assert got["run_dir"] == str(run_dir) and got["destination"] == str(tmp_path / "disk" / run_dir.name)
    assert got["seconds"] >= got["bytes"] / (0.5 * MB) * 0.99          # the time includes the bound: the write and the read-back each take bytes / rate
    assert not list(tmp_path.rglob("campaign.json")) and got["escalated"] is False


def test_the_worker_reports_a_refusal_and_a_failure_with_their_own_exit_codes(tmp_path):
    _c, run_dir = _finished(tmp_path)
    (run_dir / "work").mkdir()
    refused = tmp_path / "r.json"
    assert archive.run_worker(run_dir, tmp_path / "disk", refused, lower=False) == archive.EXIT_REFUSED
    assert json.loads(refused.read_text())["status"] == "failed" and "work/" in json.loads(refused.read_text())["error"]
    (run_dir / "work").rmdir()
    not_a_dir = tmp_path / "file"
    not_a_dir.write_text("x")
    failed = tmp_path / "f.json"
    assert archive.run_worker(run_dir, not_a_dir / "inside", failed, lower=False) == archive.EXIT_FAILED
    assert json.loads(failed.read_text())["status"] == "failed" and (run_dir / "normalized").exists()


def test_the_worker_lifts_its_bound_when_the_control_file_says_normal(tmp_path):
    _c, run_dir = _finished(tmp_path)
    control = tmp_path / "control.json"
    control.write_text(json.dumps({"mode": "normal"}))
    ticks = FakeTime()
    result_file = tmp_path / "result.json"
    assert archive.run_worker(run_dir, tmp_path / "disk", result_file, control_path=control, rate_mb_per_s=0.001, lower=False,
                              clock=ticks, sleep=ticks.sleep) == 0
    got = json.loads(result_file.read_text())
    assert got["escalated"] is True and got["slept_seconds"] == 0 and got["seconds"] == 0


def test_the_archive_worker_command_line(tmp_path, monkeypatch):
    _c, run_dir = _finished(tmp_path)
    monkeypatch.setattr(archive, "lower_priority", lambda *a, **k: {"nice": None, "ionice": "not applied", "scheduler": None})
    from scanner.internet import supervisor
    monkeypatch.setattr(supervisor, "_die_with_parent", lambda pid: True)
    out = tmp_path / "result.json"
    assert main(["archive-worker", str(run_dir), str(tmp_path / "disk"), "--result", str(out), "--rate-mb-s", "0", "--remove-source",
                 "--parent-pid", str(os.getppid())]) == 0
    assert json.loads(out.read_text())["removed_source"] is True
    assert main(["archive-worker", str(run_dir), str(tmp_path / "disk")]) == 2                       # no --result
    monkeypatch.setattr(supervisor, "_die_with_parent", lambda pid: False)
    assert main(["archive-worker", str(run_dir), str(tmp_path / "disk"), "--result", str(out), "--parent-pid", "1"]) == archive.EXIT_FAILED


# ------------------------------------------------------------------ background size measurement

def test_a_size_is_measured_on_a_thread_and_the_gate_does_not_cache_a_missing_one(tmp_path):
    run_dir = tmp_path / "run-s000of003"
    (run_dir / "work").mkdir(parents=True)
    (run_dir / "work" / "facts.sqlite").write_bytes(b"x" * 1000)
    sizer = campaign.BackgroundSizer()
    with pytest.raises(campaign.SizePending):
        sizer(run_dir)
    assert sizer.wait_idle()
    assert sizer(run_dir) == 1000
    sizer.close()

    stages = {"zmap": {"status": "done"}, "network": {"status": "done"}, "favicon": {"status": "pending"}}
    shards = {0: {"stages": stages, "run_dir": str(run_dir)}}
    pending = campaign.BackgroundSizer()
    gate = campaign.SpaceGate(shards, floor_gb=1, path=tmp_path, usage=lambda _p: SimpleNamespace(free=100 * GIB), size_of=pending)
    first = gate._held(0, shards[0], "network_done")
    assert first == 0 and 0 not in gate._sizes                # nothing measured yet: counted as 0 held and not remembered
    assert pending.wait_idle()
    assert gate._held(0, shards[0], "network_done") == 1000 and gate._sizes[0][2] == 1000
    pending.close()


def test_the_coordinator_walks_no_tree_itself_and_fills_in_the_size_of_a_finished_shard(world, monkeypatch, tmp_path):
    cfg, cluster, ssd, clock, go = world(shards=3, total_gb=300)
    seen, sizers = [], []
    real = campaign.BackgroundSizer

    class Spy(real):
        def __init__(self, measure=outputs.tree_bytes):
            super().__init__(lambda p: seen.append(threading.current_thread().name) or measure(p))
            sizers.append(self)
    monkeypatch.setattr(campaign, "BackgroundSizer", Spy)
    walked = []
    monkeypatch.setattr(outputs, "tree_bytes", lambda p: walked.append(threading.current_thread().name) or 7)

    def hook(_ssd, _clock):
        for sizer in sizers:
            sizer.wait_idle()
    result = tc.run(cfg, cluster, tmp_path, sleep=lambda _: hook(ssd, clock), network_workers=2, favicon_workers=2,
                    disk_usage=ssd.usage, clock=clock, size_of=outputs.tree_bytes)
    assert result["complete"]
    assert sizers and seen and set(seen) == {"size-measure"}
    assert "MainThread" not in walked
    disk_bytes = [e["disk_bytes"] for e in tc.state_of(cfg)["shard_states"].values()]
    assert disk_bytes == [7, 7, 7]                            # recorded as 0 when the shard finished, filled in from the measurement


# ------------------------------------------------------------------ coordinator and the archive child

def test_the_loop_keeps_running_while_a_long_archive_copy_runs(world, monkeypatch):
    cfg, cluster, ssd, clock, go = world(shards=8, total_gb=200, durations={("network", i): 6 for i in range(8)})
    ssd.archive.polls = 40
    monkeypatch.setattr(coordinator, "HEARTBEAT_SECONDS", 0.0)       # every pass writes the state while a stage runs
    passes, mtimes = {"during": 0, "total": 0}, set()
    state_file = campaign.campaign_dir(cfg) / "campaign.json"

    def hook(disk, clk):
        passes["total"] += 1
        if [p for p in ssd.archive.procs if p.rc is None]:
            passes["during"] += 1
            if state_file.exists():
                mtimes.add(state_file.stat().st_mtime_ns)
    result = go(hook, network_workers=2, favicon_workers=2)
    assert result["complete"]
    ev = cluster.events
    first_start, first_done = ev.index(("start", "archive", ssd.archive.procs[0].shard)), ev.index(("done", "archive", ssd.archive.procs[0].shard))
    between = ev[first_start:first_done]
    assert any(e[0] == "start" and e[1] in ("network", "favicon", "zmap") for e in between)        # stages kept starting during the copy
    assert any(e[0] == "done" and e[1] in ("network", "favicon") for e in between)                   # and settling
    assert passes["during"] >= 30                                    # the loop went around at least once per poll of the copy
    assert len(mtimes) >= 5                                          # and wrote its state in between


def test_a_stop_request_is_served_in_the_pass_after_it_arrives_while_a_copy_runs(world):
    cfg, cluster, ssd, clock, go = world(shards=6, total_gb=200)
    ssd.archive.polls = 500
    seen = {"asked": None, "n": 0, "signalled": None}

    def hook(disk, clk):
        seen["n"] += 1
        procs = [p for p in ssd.archive.procs if p.rc is None]
        if procs and seen["asked"] is None:
            seen["asked"] = seen["n"]
            Path(cfg.kill_switch_file).parent.mkdir(parents=True, exist_ok=True)
            Path(cfg.kill_switch_file).write_text("stop")
        if ssd.archive.procs and ssd.archive.procs[0].signals and seen["signalled"] is None:
            seen["signalled"] = seen["n"]
    result = go(hook, network_workers=2, favicon_workers=2)
    assert result["stopped"]["reason"] == "kill_switch"
    assert seen["signalled"] - seen["asked"] <= 1                    # the copy was asked to end one pass after the file appeared
    assert ssd.archive.procs[0].signals == [signal.SIGTERM]


def test_one_archive_process_at_a_time_oldest_shard_first(world):
    cfg, cluster, ssd, clock, go = world(shards=8, total_gb=200, durations={("favicon", i): 1 for i in range(8)})
    ssd.archive.polls = 25                                           # slower than the stages: shards queue up for the archive
    result = go(network_workers=3, favicon_workers=3)
    assert result["complete"]
    started = [p.shard for p in ssd.archive.procs]
    assert started == sorted(started) and len(started) == 8          # the fake asserts that no two ran at once
    waiting_peak = max(len([e for e in cluster.events[:i] if e[:2] == ("done", "favicon")]) - len([e for e in cluster.events[:i] if e[:2] == ("done", "archive")])
                       for i in range(len(cluster.events)))
    assert waiting_peak >= 2                                         # a queue did build up, and still never two copies
    states = tc.state_of(cfg)["shard_states"]
    assert all(e["archived_to"] and e["source_removed"] and e["status"] == "complete" for e in states.values())


def test_the_campaign_waits_for_the_archive_to_finish_before_it_ends(world):
    cfg, cluster, ssd, clock, go = world(shards=3, total_gb=200)
    ssd.archive.polls = 15
    assert go()["complete"]
    assert all(e["archived_to"] for e in tc.state_of(cfg)["shard_states"].values())
    assert cluster.events[-1][:2] == ("done", "archive")


def test_the_coordinator_writes_archived_to_and_the_gate_stops_counting_the_shard(world):
    cfg, cluster, ssd, clock, go = world(shards=4, total_gb=200)
    ssd.archive.polls = 6
    state_file = campaign.campaign_dir(cfg) / "campaign.json"
    seen = {"at_finish": None, "counts": []}
    real_done = ssd.archive.on_done

    def on_done(proc):
        if seen["at_finish"] is None:
            entry = json.loads(state_file.read_text())["shard_states"][str(proc.shard)]
            seen["at_finish"] = ("archived_to" in entry, proc.shard)       # the child has ended; nobody has written the state yet
        real_done(proc)
    ssd.archive.on_done = on_done

    def hook(disk, clk):
        entries = {int(k): e for k, e in json.loads(state_file.read_text())["shard_states"].items()}
        gate = campaign.SpaceGate(entries, floor_gb=FLOOR, path="/x", usage=lambda _p: None)
        seen["counts"].append((gate.waiting()[0], sorted(k for k, e in entries.items() if e.get("archived_to") and campaign.shard_phase(e) == "finished")))
    result = go(hook)
    assert result["complete"]
    assert seen["at_finish"] == (False, ssd.archive.procs[0].shard)
    assert any(waiting for waiting, _ in seen["counts"])
    final = tc.state_of(cfg)["shard_states"]
    assert all(e["archived_to"] for e in final.values())
    done_unremoved = [counts for counts in seen["counts"] if counts[1]]
    for waiting, _archived in done_unremoved:
        assert waiting <= 4
    moves = rows(cfg, "moves.csv")
    assert len(moves) == 4 and all(float(m["seconds"]) > 0 and m["bytes"] == str(5 * GIB) for m in moves)


# ---- priority and escalation

def test_the_child_is_started_with_the_stage_spawn_helper_a_rate_and_the_parent_pid(world, tmp_path):
    cfg, cluster, ssd, clock, go = world(shards=2, total_gb=200, archive_mb_per_s=30)
    commands = []
    real = cluster.archive_spawn

    def spy(cmd, fds):
        commands.append((cmd, fds))
        return real(cmd, fds)
    cluster.archive_spawn = spy
    assert go()["complete"]
    cmd, fds = commands[0]
    assert fds == () and cmd[1:4] == ["-m", "scanner.internet", "archive-worker"]
    assert cmd[cmd.index("--rate-mb-s") + 1] == "30.0" and cmd[cmd.index("--parent-pid") + 1] == str(os.getpid()) and "--remove-source" in cmd
    assert cmd[cmd.index("--control") + 1].endswith(os.path.join("archive", "control.json"))
    import inspect
    assert inspect.signature(coordinator.run_decoupled).parameters["spawn"].default is None          # stages and the archive share one helper


def test_the_default_rate_is_twelve_megabytes_per_second(world):
    cfg, cluster, ssd, clock, go = world(shards=2, total_gb=200)
    commands = []
    real = cluster.archive_spawn
    cluster.archive_spawn = lambda cmd, fds: commands.append(cmd) or real(cmd, fds)
    assert go()["complete"]
    assert commands[0][commands[0].index("--rate-mb-s") + 1] == "12.0"


def _escalation_world(tmp_path, readings, **ops):
    """One finished shard waiting for the archive next to a shard whose sweep never ends (so the campaign is not winding down), a
    fake disk whose free space is set by hand before every pass, and a fake clock. Returns the pairs (free GB, mode in the control
    file after that pass)."""
    cfg = load_config(_cfg(tmp_path, sample={"fraction": 0.0001, "seed": 4, "shards": 2}, operations={**LIMITS_ON, **ops}))
    cluster = tc.Cluster(cfg, durations={("zmap", 1): 10_000})
    clock = Clock()
    fake = tc.FakeArchive(cluster, clock, polls=10_000)
    run_dir = Path(cfg.output_dir) / coordinator.run_id_for(cfg, 0)
    (run_dir / "report").mkdir(parents=True)
    (run_dir / "manifest.json").write_text(json.dumps({"complete": True, "status": "complete"}))
    entry = coordinator._entry_for(cfg, 0, None)
    for st in entry["stages"].values():
        st["status"] = "done"
    entry.update(status="complete", run_dir=str(run_dir), disk_bytes=5 * GIB)
    state = campaign.load_state(cfg)
    state["shard_states"]["0"] = entry
    campaign._write_json(campaign.campaign_dir(cfg) / "campaign.json", state)
    free, seen, queue = {"gb": readings[0]}, [], list(readings)
    control = campaign.campaign_dir(cfg) / coordinator.ARCHIVE_DIR / "control.json"

    def sleep(_):
        clock.now += 60.0
        if not queue:
            return                                                       # stopping: the passes after the last reading change nothing
        if control.exists():
            seen.append((queue[0], json.loads(control.read_text())["mode"]))
        queue.pop(0)
        if queue:
            free["gb"] = queue[0]
        else:
            Path(cfg.kill_switch_file).parent.mkdir(parents=True, exist_ok=True)
            Path(cfg.kill_switch_file).write_text("stop")

    def usage(_path):
        if free["gb"] is None:
            raise OSError("no answer")
        return SimpleNamespace(total=500 * GIB, used=0, free=int(free["gb"] * GIB))
    policy = campaign.ArchivePolicy(tmp_path / "hdd", remove_source=True)
    result = tc.run(cfg, cluster, tmp_path, sleep=sleep, archive=policy, clock=clock, disk_usage=usage, size_of=lambda p: 5 * GIB, network_workers=1)
    return cfg, result, seen


def _rule(readings, line, band=10.0):
    """The escalation rule written out: normal under the line, and until ``band`` GB above it once escalated."""
    out, mode = [], "idle"
    for gb in readings:
        if gb is not None:
            mode = "normal" if gb < line or (mode == "normal" and gb < line + band) else "idle"
        out.append((gb, mode))
    return out


def test_escalation_follows_the_free_space_with_a_fake_clock_and_a_fake_disk(tmp_path):
    """The line is min_free_gb + archive_escalate_gb = 60 + 20 = 80 GB; the child goes back to low priority only 10 GB above it."""
    readings = [200, 150, 81, 79.9, 60, 85, 89.9, 90.1, 120, 80.1, 79, 200]
    cfg, result, seen = _escalation_world(tmp_path, readings)
    assert result["stopped"]["reason"] == "kill_switch"
    assert seen == _rule(readings, 80)[:len(seen)] and len(seen) >= len(readings) - 1
    assert seen[0][1] == "idle" and {m for _, m in seen} == {"idle", "normal"}
    flips = [json.loads(r["inputs"]) for r in decisions(cfg, "archive_mode")]
    assert [f["free_gb"] for f in flips] == [79.9, 90.1, 79, 200]            # a decision row only where the mode changed, with the free space
    assert all(f["floor_gb"] == 60 and f["escalate_gb"] == 20 for f in flips)


def test_the_margin_is_a_knob_and_the_floor_is_the_other_half_of_the_line(tmp_path):
    readings = [100, 100, 99, 105, 109, 111, 120]
    cfg, result, seen = _escalation_world(tmp_path, readings, archive_escalate_gb=40, min_free_gb=60)      # 60 + 40 = 100 GB
    assert seen == _rule(readings, 100)[:len(seen)] and len(seen) >= len(readings) - 1
    assert [m for _, m in seen][:6] == ["idle", "idle", "normal", "normal", "normal", "idle"]


def test_an_unreadable_disk_keeps_the_mode_the_child_has(tmp_path):
    readings = [200, 50, None, None, 200]
    cfg, result, seen = _escalation_world(tmp_path, readings)
    assert [m for _, m in seen][:5] == ["idle", "normal", "normal", "normal", "idle"]


def test_a_campaign_with_every_stage_done_runs_the_remaining_copies_at_normal_priority(world):
    cfg, cluster, ssd, clock, go = world(shards=2, total_gb=300)
    ssd.archive.polls = 6
    assert go()["complete"]
    last = ssd.archive.procs[-1]
    assert last.modes[-1] == "normal"                                 # nothing else uses the disks any more
    assert ssd.archive.procs[0].modes[0] == "idle"


def test_archive_when_free_gb_below_keeps_the_child_idle_until_the_disk_is_low(world):
    cfg, cluster, ssd, clock, go = world(shards=3, total_gb=300)
    assert go(archive=campaign.ArchivePolicy(Path("/unused-archive"), remove_source=True, free_gb_below=1))["complete"]
    assert ssd.archive.procs == []                                   # plenty of room: no copy was started, the campaign ended as before
    again_cfg, again_cluster, again_ssd, _c, again_go = world(shards=3, total_gb=300)
    assert again_go(archive=campaign.ArchivePolicy(Path("/unused-archive"), remove_source=True, free_gb_below=10**6))["complete"]
    assert len(again_ssd.archive.procs) == 3


# ---- faults

def test_a_failed_child_pauses_the_starts_and_a_later_success_resumes_them(world):
    cfg, cluster, ssd, clock, go = world(shards=6, total_gb=200, fail_exports=2)
    result = go(network_workers=2, favicon_workers=2)
    assert result["complete"]
    assert len(decisions(cfg, "archive_failed")) == 2
    reasons = [(r["decision"], r["reason"]) for r in rows(cfg, "decisions.csv") if r["decision"] in ("pause", "resume")]
    assert ("pause", "archive_failed") in reasons and reasons[-1][0] == "resume"
    failed = [m for m in rows(cfg, "moves.csv") if m["outcome"] == "failed"]
    assert len(failed) == 2 and "destination is not available" in failed[0]["note"]


def test_the_retry_waits_for_the_cadence_and_the_third_failure_raises_an_alert(world):
    cfg, cluster, ssd, clock, go = world(shards=4, total_gb=200, fail_exports=3)
    starts = []
    real = cluster.archive_spawn

    def spawn(cmd, fds):
        starts.append(clock.now)
        return real(cmd, fds)
    cluster.archive_spawn = spawn
    assert go()["complete"]
    assert starts[1] - starts[0] >= ARCHIVE_RETRY_SECONDS and starts[2] - starts[1] >= ARCHIVE_RETRY_SECONDS
    assert "failed 3 times in a row" in (campaign.campaign_dir(cfg) / "ALERT").read_text()


@pytest.mark.parametrize("how, text", [("killed", "killed by signal 9"), ("silent", "exited with code 0 without a result"),
                                       ("crash", "exited with code 139")])
def test_a_child_that_ends_without_a_result_is_a_fault_too(world, how, text):
    cfg, cluster, ssd, clock, go = world(shards=3, total_gb=200)
    real = cluster.archive_spawn
    left = {"bad": 1}

    def spawn(cmd, fds):
        proc = real(cmd, fds)
        if left["bad"]:
            left["bad"] -= 1
            rc = {"killed": -9, "silent": 0, "crash": 139}[how]
            proc.poll = lambda rc=rc: setattr(proc, "rc", rc) or rc          # ends at once, writes no result record
        return proc
    cluster.archive_spawn = spawn
    assert go()["complete"]
    assert text in decisions(cfg, "archive_failed")[0]["reason"]


def test_a_failed_shard_is_tried_again_alone_and_the_others_wait(world):
    cfg, cluster, ssd, clock, go = world(shards=4, total_gb=200, fail_exports=1)
    assert go()["complete"]
    started = [p.shard for p in ssd.archive.procs]
    assert started[0] == started[1]                                  # the shard that failed is the next one tried, not a newer one


# ---- restart

def _seed_worker_record(cfg, pid, **extra):
    adir = campaign.campaign_dir(cfg) / coordinator.ARCHIVE_DIR
    adir.mkdir(parents=True, exist_ok=True)
    (adir / "worker.json").write_text(json.dumps({"owner_pid": pid, "shard": 0, "run_dir": "/x", **extra}))
    (adir / "result.json").write_text("{}")
    (adir / "control.json").write_text("{}")
    return adir


def test_a_worker_of_an_earlier_coordinator_is_ended_and_its_shard_is_copied_again(world, monkeypatch):
    cfg, cluster, ssd, clock, go = world(shards=3, total_gb=200)
    adir = _seed_worker_record(cfg, 4242)
    alive_now, killed = {4242}, []
    monkeypatch.setattr(coordinator, "_kill_tree", lambda proc: (killed.append(proc.pid), alive_now.discard(proc.pid)))
    result = go(alive=lambda pid: pid in alive_now)
    assert result["complete"] and killed == [4242]
    assert decisions(cfg, "archive_killed") and all(e["archived_to"] for e in tc.state_of(cfg)["shard_states"].values())
    assert not (adir / "worker.json").exists()                       # the new coordinator keeps its own record only while a child runs


def test_a_recorded_pid_that_now_belongs_to_another_process_is_not_touched(world, monkeypatch):
    cfg, cluster, ssd, clock, go = world(shards=3, total_gb=200)
    _seed_worker_record(cfg, os.getpid(), owner_start="1", owner_boot="not-this-boot")
    monkeypatch.setattr(coordinator, "_kill_tree", lambda proc: pytest.fail("killed a process that is not the archive child"))
    assert go(alive=lambda pid: True)["complete"]                    # the pid is alive but its start time is not the recorded one
    assert not decisions(cfg, "archive_killed")


def test_a_child_that_cannot_be_ended_refuses_the_start(world, monkeypatch):
    cfg, cluster, ssd, clock, go = world(shards=2, total_gb=200)
    _seed_worker_record(cfg, 4242)
    monkeypatch.setattr(coordinator, "_kill_tree", lambda proc: None)
    with pytest.raises(campaign.CampaignLocked, match="did not end"):
        go(alive=lambda pid: pid == 4242)


def test_a_coordinator_that_stops_while_a_copy_runs_leaves_the_state_alone_and_the_next_run_copies_it_again(world, monkeypatch):
    cfg, cluster, ssd, clock, go = world(shards=4, total_gb=200)
    ssd.archive.polls = 300
    killed = []
    monkeypatch.setattr(coordinator, "_kill_tree", lambda proc: killed.append(proc.pid))
    seen = {"n": 0}

    def hook(disk, clk):
        if [p for p in ssd.archive.procs if p.rc is None] and seen["n"] == 0:
            seen["n"] = 1
            Path(cfg.kill_switch_file).parent.mkdir(parents=True, exist_ok=True)
            Path(cfg.kill_switch_file).write_text("stop")
    first = go(hook, network_workers=2, favicon_workers=2)
    assert first["stopped"]["reason"] == "kill_switch"
    assert not any(e.get("archived_to") for e in tc.state_of(cfg)["shard_states"].values())
    assert not (campaign.campaign_dir(cfg) / coordinator.ARCHIVE_DIR / "worker.json").exists()
    Path(cfg.kill_switch_file).unlink()
    ssd.archive.polls = 3
    second = go(network_workers=2, favicon_workers=2)
    assert second["complete"] and all(e["archived_to"] for e in tc.state_of(cfg)["shard_states"].values())
    assert ssd.archive.procs[1].shard == ssd.archive.procs[0].shard  # the interrupted shard is the first one copied again


# ------------------------------------------------------------------ review fixes: a fault pending keeps the campaign open

def test_a_fault_that_is_waiting_for_its_retry_keeps_the_campaign_from_ending_complete(world):
    cfg, cluster, ssd, clock, go = world(shards=2, total_gb=200, fail_exports=1)
    result = go()
    assert result["complete"] and result["stopped"] is None
    assert all(e["archived_to"] and e["source_removed"] for e in tc.state_of(cfg)["shard_states"].values())
    assert len(ssd.archive.procs) == 3                               # two shards and the one retry
    assert len(decisions(cfg, "archive_failed")) == 1 and not (campaign.campaign_dir(cfg) / "ALERT").exists()


def test_three_failures_in_a_row_raise_the_alert_and_both_shards_are_archived_in_the_end(world):
    cfg, cluster, ssd, clock, go = world(shards=2, total_gb=200, fail_exports=3)
    assert go()["complete"]
    assert all(e["archived_to"] for e in tc.state_of(cfg)["shard_states"].values())
    assert "failed 3 times in a row" in (campaign.campaign_dir(cfg) / "ALERT").read_text()


def _stop_when_alerted(cfg):
    alert = campaign.campaign_dir(cfg) / "ALERT"

    def hook(disk, clk):
        if alert.exists():
            Path(cfg.kill_switch_file).parent.mkdir(parents=True, exist_ok=True)
            Path(cfg.kill_switch_file).write_text("stop")
    return alert, hook


def test_a_fault_that_never_clears_does_not_end_the_campaign_but_a_stop_does(world):
    cfg, cluster, ssd, clock, go = world(shards=2, total_gb=200, fail_exports=10_000)
    alert, hook = _stop_when_alerted(cfg)
    result = go(hook)
    assert alert.exists() and result["stopped"]["reason"] == "kill_switch"
    assert not any(e.get("archived_to") for e in tc.state_of(cfg)["shard_states"].values())


def test_a_shard_that_is_not_compacted_is_held_with_an_alert(world):
    cfg, cluster, ssd, clock, go = world(shards=2, total_gb=200, fail_exports=10_000)
    ssd.archive.fail_text = "ArchiveRefused: the run is not compacted (no compaction block in the manifest) and compacting it did not work"
    alert, hook = _stop_when_alerted(cfg)
    go(hook)
    assert "not compacted" in alert.read_text()
    assert not any(e.get("archived_to") or e.get("source_removed") for e in tc.state_of(cfg)["shard_states"].values())      # still on the active disk


def test_the_child_is_told_to_require_compaction_when_the_campaign_compacts(world):
    cfg, cluster, ssd, clock, go = world(shards=1, total_gb=200)
    commands = []
    real = cluster.archive_spawn
    cluster.archive_spawn = lambda cmd, fds: commands.append(cmd) or real(cmd, fds)
    assert go()["complete"]
    assert ("--require-compaction" in commands[0]) is bool(cfg.compact_outputs)
    base = (Path("r"), Path("d"), Path("res"), Path("c"), 12.0, True)
    assert "--require-compaction" in coordinator.archive_command(*base, True)
    assert "--require-compaction" not in coordinator.archive_command(*base, False)


# ------------------------------------------------------------------ review fixes: sizes

def test_a_size_taken_before_the_tree_changed_is_never_stored_after_forget(tmp_path):
    gate, release = threading.Event(), threading.Event()
    calls = []

    def measure(path):
        calls.append(path)
        if len(calls) == 1:
            gate.set()
            release.wait(10)
            return 20 * GIB                                   # the stage was still running when this walk began
        return 4 * GIB                                        # the finished tree
    sizer = campaign.BackgroundSizer(measure)
    sizer.request(tmp_path)
    assert gate.wait(10)
    sizer.forget(tmp_path)                                    # the shard finished while the first walk was under way
    sizer.request(tmp_path)                                   # a new walk is queued although one is in flight
    release.set()
    assert sizer.wait_idle()
    assert len(calls) == 2 and sizer.peek(tmp_path) == 4 * GIB
    sizer.forget(tmp_path)
    assert sizer.peek(tmp_path) is None
    sizer.close()


def test_a_finished_shard_gets_the_size_of_the_finished_tree_not_one_taken_while_its_stage_ran(world, monkeypatch, tmp_path):
    cfg, cluster, ssd, clock, go = world(shards=3, total_gb=300)
    sizers = []
    real = campaign.BackgroundSizer

    class Spy(real):
        def __init__(self, measure=outputs.tree_bytes):
            super().__init__(measure)
            sizers.append(self)
    monkeypatch.setattr(campaign, "BackgroundSizer", Spy)

    def walk(path):
        manifest = Path(path) / "manifest.json"
        done = json.loads(manifest.read_text()).get("complete") if manifest.exists() else False
        return 4 * GIB if done else 20 * GIB
    monkeypatch.setattr(outputs, "tree_bytes", walk)
    result = tc.run(cfg, cluster, tmp_path, sleep=lambda _: [s.wait_idle() for s in sizers], network_workers=2, favicon_workers=2,
                    disk_usage=ssd.usage, clock=clock, size_of=outputs.tree_bytes)
    assert result["complete"]
    sizes = [e["disk_bytes"] for e in tc.state_of(cfg)["shard_states"].values()]
    assert sizes == [4 * GIB] * 3
    assert 20 * GIB not in sizes


def test_the_size_the_child_copied_fills_in_a_missing_disk_bytes(world):
    cfg, cluster, ssd, clock, go = world(shards=2, total_gb=200)
    assert go()["complete"]
    assert all(e["disk_bytes"] for e in tc.state_of(cfg)["shard_states"].values())


# ------------------------------------------------------------------ review fixes: compaction

needs_zstd = pytest.mark.skipif(outputs.COMPRESSION != "zstd", reason="zstandard is not installed")


@needs_zstd
def test_a_compacted_shard_is_exported_as_it_is(tmp_path):
    _c, run_dir = _finished(tmp_path, compact=True)
    result_file = tmp_path / "r.json"
    assert archive.run_worker(run_dir, tmp_path / "disk", result_file, require_compaction=True, lower=False) == 0
    assert json.loads((tmp_path / "disk" / run_dir.name / "manifest.json").read_text())["compaction"]


@needs_zstd
def test_an_uncompacted_shard_is_compacted_by_the_worker_and_then_exported(tmp_path):
    _c, run_dir = _finished(tmp_path, compact=False)
    assert "compaction" not in json.loads((run_dir / "manifest.json").read_text())
    result_file = tmp_path / "r.json"
    assert archive.run_worker(run_dir, tmp_path / "disk", result_file, require_compaction=True, lower=False) == 0
    copy = tmp_path / "disk" / run_dir.name
    assert json.loads((copy / "manifest.json").read_text())["compaction"] and list(copy.rglob("*.zst"))
    assert json.loads(result_file.read_text())["status"] == "done"


def test_a_shard_that_cannot_be_compacted_stays_where_it_is(tmp_path, monkeypatch):
    _c, run_dir = _finished(tmp_path, compact=False)
    monkeypatch.setattr(outputs, "compact_run", lambda *a, **k: {"status": "unavailable", "files": {}})
    before = _tree(run_dir)
    result_file = tmp_path / "r.json"
    assert archive.run_worker(run_dir, tmp_path / "disk", result_file, require_compaction=True, remove_source=True,
                              lower=False) == archive.EXIT_REFUSED
    assert "not compacted" in json.loads(result_file.read_text())["error"]
    assert _tree(run_dir) == before and not (tmp_path / "disk" / run_dir.name).exists()
    monkeypatch.setattr(outputs, "compact_run", lambda *a, **k: (_ for _ in ()).throw(OSError("disk error")))
    assert archive.run_worker(run_dir, tmp_path / "disk", result_file, require_compaction=True, lower=False) == archive.EXIT_REFUSED


def test_compaction_is_not_required_unless_asked_for(tmp_path):
    _c, run_dir = _finished(tmp_path, compact=False)
    assert archive.run_worker(run_dir, tmp_path / "disk", tmp_path / "r.json", lower=False) == 0


# ------------------------------------------------------------------ review fixes: what is checked before the rest of a source is removed

def _half_removed(tmp_path, monkeypatch):
    _c, run_dir = _finished(tmp_path)
    dest = tmp_path / "disk"
    real = archive.shutil.rmtree

    def partial_removal(path, *a, **k):
        real(path, *a, **k)
        raise OSError("killed after the first directory")
    monkeypatch.setattr(archive.shutil, "rmtree", partial_removal)
    with pytest.raises(OSError):
        _staged(run_dir, dest)
    monkeypatch.setattr(archive.shutil, "rmtree", real)
    return run_dir, dest


def test_a_damaged_destination_file_stops_the_removal_that_a_crash_left_unfinished(tmp_path, monkeypatch):
    run_dir, dest = _half_removed(tmp_path, monkeypatch)
    victim = next(p for p in (dest / run_dir.name).rglob("*") if p.is_file() and p.name not in (archive.VERIFICATION, "manifest.json"))
    victim.write_bytes(victim.read_bytes() + b"x")            # same name, different bytes: is_file() alone would not notice
    left = _tree(run_dir)
    with pytest.raises(archive.ArchiveRefused, match="destination no longer matches"):
        _staged(run_dir, dest)
    assert _tree(run_dir) == left                             # nothing more was removed


def test_a_tampered_file_that_is_still_in_the_source_stops_the_removal_too(tmp_path, monkeypatch):
    run_dir, dest = _half_removed(tmp_path, monkeypatch)
    listed = json.loads((dest / run_dir.name / archive.VERIFICATION).read_text())["sha256"]
    remaining = next(rel for rel in sorted(listed) if (run_dir / rel).is_file() and rel != "manifest.json" and not rel.startswith("report/"))
    (run_dir / remaining).write_bytes(b"changed after the copy was checked")
    left = _tree(run_dir)
    with pytest.raises(archive.ArchiveRefused, match="source no longer matches"):
        _staged(run_dir, dest)
    assert _tree(run_dir) == left


def test_an_intact_half_removed_source_is_still_finished(tmp_path, monkeypatch):
    run_dir, dest = _half_removed(tmp_path, monkeypatch)
    assert _staged(run_dir, dest)["removed_source"]
    assert sorted(p.name for p in run_dir.iterdir()) == ["archive_record.json", "manifest.json", "report"]


# ---- cases the review found no test for

def test_a_source_file_that_differs_from_the_manifest_checksum_is_refused(tmp_path):
    _c, run_dir = _finished(tmp_path)
    with open(run_dir / "normalized" / "endpoints.jsonl", "ab") as fh:
        fh.write(b"\n")                                       # no longer what the manifest recorded; the copy is a faithful copy of it
    before = _tree(run_dir)
    with pytest.raises(archive.ArchiveRefused, match="does not match output_checksums"):
        _staged(run_dir, tmp_path / "disk")
    assert _tree(run_dir) == before and not (tmp_path / "disk" / run_dir.name).exists()


def test_a_raw_tool_job_checksum_mismatch_is_refused(tmp_path):
    _c, run_dir = _finished(tmp_path)
    jobs = [json.loads(l) for l in outputs.iter_lines(outputs.resolve(run_dir / "normalized" / "tool_jobs.jsonl")) if l.strip()]
    rel = jobs[0]["raw_path"]
    victim = run_dir / rel
    victim.write_bytes(victim.read_bytes() + b"x")
    manifest = json.loads((run_dir / "manifest.json").read_text())
    if rel in manifest["output_checksums"]:                   # the manifest agrees with the file, only the tool job does not
        manifest["output_checksums"][rel] = archive.sha256_of(victim)
        (run_dir / "manifest.json").write_text(json.dumps(manifest))
    before = _tree(run_dir)
    with pytest.raises(archive.ArchiveRefused, match="raw_sha256"):
        _staged(run_dir, tmp_path / "disk")
    assert _tree(run_dir) == before


def test_a_verification_record_that_says_not_verified_is_not_a_removal_under_way(tmp_path, monkeypatch):
    run_dir, dest = _half_removed(tmp_path, monkeypatch)
    record = dest / run_dir.name / archive.VERIFICATION
    data = json.loads(record.read_text())
    data["verified"] = False
    record.write_text(json.dumps(data))
    assert archive._removal_under_way(run_dir, dest / run_dir.name) is False
    left = _tree(run_dir)
    with pytest.raises(archive.ArchiveRefused):               # the source can no longer be copied whole: nothing is trusted, nothing is removed
        _staged(run_dir, dest)
    assert _tree(run_dir) == left


def test_a_removal_is_under_way_only_when_the_source_lost_a_file_the_copy_holds(tmp_path, monkeypatch):
    _c, run_dir = _finished(tmp_path)
    dest = tmp_path / "disk"
    monkeypatch.setattr(archive, "_remove", lambda _r: (_ for _ in ()).throw(OSError("killed")))
    with pytest.raises(OSError):
        _staged(run_dir, dest)
    assert archive._removal_under_way(run_dir, dest / run_dir.name) is False        # the source is whole


# ------------------------------------------------------------------ hardening

def test_every_file_costs_at_least_a_minimum_on_the_write_and_on_the_read_back(tmp_path):
    t = FakeTime()
    limiter = archive.RateLimiter(archive.FILE_MIN_BYTES, clock=t, sleep=t.sleep)          # one minimum-sized file per second
    files = []
    for i in range(10):
        f = tmp_path / f"small{i}"
        f.write_bytes(b"x" * (i % 3))                      # empty or a few bytes
        files.append(f)
    start = t.now
    for f in files:
        archive._copy_bounded(f, tmp_path / "copy" / f.name, limiter)
    assert t.now - start == pytest.approx(10.0)            # 10 files, 1 s each, whatever their size
    start = t.now
    for f in files:
        archive._reread(tmp_path / "copy" / f.name, limiter)
    assert t.now - start == pytest.approx(10.0)


def test_a_file_larger_than_the_minimum_costs_its_bytes_only(tmp_path):
    t = FakeTime()
    limiter = archive.RateLimiter(MB, clock=t, sleep=t.sleep)
    big = tmp_path / "big"
    big.write_bytes(b"x" * (3 * MB))
    start = t.now
    archive._copy_bounded(big, tmp_path / "copy" / "big", limiter)
    assert t.now - start == pytest.approx(3.0)


def test_a_file_that_the_source_does_not_have_is_removed_from_a_partial_copy_before_the_checks(tmp_path):
    _c, run_dir = _finished(tmp_path)
    dest = tmp_path / "disk"
    partial = dest / (run_dir.name + archive.PARTIAL)
    (partial / "normalized").mkdir(parents=True)
    (partial / "normalized" / "left_over.jsonl").write_text("an earlier attempt")
    (partial / "stray_dir" / "deeper").mkdir(parents=True)
    (partial / "stray_dir" / "deeper" / "x").write_text("x")
    result = _staged(run_dir, dest)
    assert result["verified"]
    names = {p.relative_to(dest / run_dir.name).as_posix() for p in (dest / run_dir.name).rglob("*")}
    assert "normalized/left_over.jsonl" not in names and "stray_dir" not in names and "stray_dir/deeper/x" not in names


def test_the_directories_and_the_verification_file_are_flushed_before_the_rename(tmp_path, monkeypatch):
    _c, run_dir = _finished(tmp_path)
    dest = tmp_path / "disk"
    partial = dest / (run_dir.name + archive.PARTIAL)
    synced_dirs, synced_files, at_rename = [], [], {}
    real_dir, real_file, real_replace = archive._sync_dir, archive._sync_file, os.replace
    monkeypatch.setattr(archive, "_sync_dir", lambda p: (synced_dirs.append(Path(p)), real_dir(p)))
    monkeypatch.setattr(archive, "_sync_file", lambda p: (synced_files.append(Path(p)), real_file(p)))

    def replace(src, dst):
        if Path(src) == partial:
            at_rename["dirs"], at_rename["files"] = list(synced_dirs), list(synced_files)
        return real_replace(src, dst)
    monkeypatch.setattr(archive.os, "replace", replace)
    _staged(run_dir, dest)
    assert at_rename and partial / archive.VERIFICATION in at_rename["files"]
    assert partial in at_rename["dirs"] and any(d != partial and partial in d.parents for d in at_rename["dirs"])
    assert not partial.exists()                                # and the rename has happened


def test_the_scheduler_is_looked_up_on_the_nearest_existing_parent_of_a_destination_that_is_not_there_yet(tmp_path, monkeypatch):
    asked = []
    monkeypatch.setattr(archive, "scheduler_of", lambda path, *a, **k: asked.append(Path(path)) or "bfq")
    archive.lower_priority(tmp_path / "not" / "there" / "yet", nice=lambda n: None, run=lambda *a, **k: None)
    assert asked == [tmp_path]


def test_the_scheduler_is_found_for_a_destination_that_does_not_exist_yet_on_a_real_path(tmp_path):
    root = _sys(tmp_path, "mq-deadline none [bfq]")
    info = archive.lower_priority(tmp_path / "later" / "dir", sys_root=root, nice=lambda n: None, run=lambda *a, **k: None,
                                  device=(8, 0))
    assert info["scheduler"] == "bfq" and info["ionice"] == "idle"


def test_a_refusal_that_arrives_while_the_campaign_stops_is_noted_but_not_counted_as_a_fault(world):
    cfg, cluster, ssd, clock, go = world(shards=4, total_gb=200, fail_exports=1)
    ssd.archive.polls = 3
    real = ssd.archive.spawn

    def spawn(cmd, fds):
        proc = real(cmd, fds)
        Path(cfg.kill_switch_file).parent.mkdir(parents=True, exist_ok=True)
        Path(cfg.kill_switch_file).write_text("stop")
        proc.send_signal = lambda sig: None                    # this child does not take the stop: it ends with a refusal of its own
        proc.result.parent.mkdir(parents=True, exist_ok=True)
        return proc
    cluster.archive_spawn = spawn
    result = go()
    assert result["stopped"]["reason"] == "kill_switch"
    assert decisions(cfg, "archive_refused_during_stop") and not decisions(cfg, "archive_failed")
    assert [m["outcome"] for m in rows(cfg, "moves.csv")] == ["failed"] and not (campaign.campaign_dir(cfg) / "ALERT").exists()
    assert not any(e.get("archived_to") for e in tc.state_of(cfg)["shard_states"].values())


def test_a_child_that_was_ended_by_the_stop_is_still_not_a_fault(world):
    cfg, cluster, ssd, clock, go = world(shards=4, total_gb=200)
    ssd.archive.polls = 500
    real = ssd.archive.spawn

    def spawn(cmd, fds):
        proc = real(cmd, fds)
        Path(cfg.kill_switch_file).parent.mkdir(parents=True, exist_ok=True)
        Path(cfg.kill_switch_file).write_text("stop")
        return proc
    cluster.archive_spawn = spawn
    assert go()["stopped"]["reason"] == "kill_switch"
    assert not decisions(cfg, "archive_refused_during_stop") and not decisions(cfg, "archive_failed")
