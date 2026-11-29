"""The phase marker of a favicon stage: where the worker writes it, how the coordinator reads it, and what the watchdog ignores.

Fake workers write the marker by hand on the injected clock, so nothing depends on the machine or on real time."""
import json
import os
from pathlib import Path

import pytest

from scanner.internet import coordinator, phase, pipeline, watchdog
from scanner.internet.icon_store import IconStore
from scanner.internet.shardstore import ShardStore
from tests.helpers import FakeFetcher
from tests.test_coordinator import state_of
from tests.test_memory_limits import decisions_in_order, fetching_now, long_favicons
from tests.test_network_split import _cfg_at, _network_run
from tests.test_pipeline import tools
from tests.test_space_gate import decisions, world    # noqa: F401  (world is a fixture)


# ------------------------------------------------------------------ the helper

def test_a_write_replaces_the_marker_and_leaves_no_temporary_file(tmp_path):
    (tmp_path / "work").mkdir()
    assert phase.write_phase(tmp_path, "startup", now=10.0) and phase.write_phase(tmp_path, "fetch", now=11.5)
    assert phase.read_phase(tmp_path) == {"phase": "fetch", "t": 11.5}
    assert [p.name for p in phase.marker_path(tmp_path).parent.iterdir()] == ["phase.json"]


def test_a_failed_write_is_swallowed_and_counted(tmp_path, monkeypatch):
    (tmp_path / "work").mkdir()
    before = phase.failures()
    assert phase.write_phase(tmp_path / "missing", "fetch") is False        # no work folder at all
    monkeypatch.setattr(os, "replace", lambda *a, **k: (_ for _ in ()).throw(OSError("disk full")))
    marker = phase.PhaseMarker(tmp_path)
    marker.set("fetch")                                                     # must not raise
    assert phase.failures() == before + 2 and marker.phase is None
    assert not list(phase.marker_path(tmp_path).parent.glob("*.tmp"))       # the temporary file is cleaned up
    assert phase.read_phase(tmp_path) is None


@pytest.mark.parametrize("text", ["", "{", "[]", '{"phase": "fetch"}', '{"phase": "other", "t": 1}', '{"phase": "fetch", "t": "x"}',
                                  '{"phase": "fetch", "t": true}', '{"phase": "fetch", "t": NaN}'])
def test_an_unreadable_marker_reads_as_none(tmp_path, text):
    path = phase.marker_path(tmp_path)
    path.parent.mkdir(parents=True)
    path.write_text(text, encoding="utf-8")
    assert phase.read_phase(tmp_path) is None


# ------------------------------------------------------------------ the worker writes it at three points

def test_the_worker_writes_startup_before_the_store_then_fetch_then_writeout(tmp_path, monkeypatch):
    cfg = _cfg_at(tmp_path, "split")
    run_dir = _network_run(cfg)
    seen = []

    def note(label):
        mark = phase.read_phase(run_dir)
        seen.append((label, mark["phase"] if mark else None))

    class Watching(FakeFetcher):
        def fetch(self, *a, **k):
            if not self.calls:
                note("first_lookup")
            return super().fetch(*a, **k)

    opened = ShardStore.__init__

    def store_init(self, *a, **k):
        note("store_open")
        opened(self, *a, **k)
    index = IconStore.write_index

    def write_index(self, *a, **k):
        note("index")
        return index(self, *a, **k)
    monkeypatch.setattr(ShardStore, "__init__", store_init)
    monkeypatch.setattr(IconStore, "write_index", write_index)
    finished = pipeline.run_favicon_only(cfg, run_dir, executor=tools(), fetcher=Watching())
    labels = [label for label, _ in seen]
    assert seen[0] == ("store_open", "startup")
    assert ("first_lookup", "fetch") in seen and ("index", "writeout") in seen
    assert labels.index("first_lookup") < labels.index("index")
    assert not phase.marker_path(finished).exists()                         # gone with the work folder at the end
    assert json.loads((finished / "manifest.json").read_text())["complete"]


def test_writeout_is_set_as_soon_as_the_lookups_have_returned(tmp_path, monkeypatch):
    cfg = _cfg_at(tmp_path, "split")
    run_dir = _network_run(cfg)
    seen = []
    count = ShardStore.count_favicons

    def count_favicons(self, *a, **k):                  # the first thing the stage does once the lookups are over
        mark = phase.read_phase(run_dir)
        seen.append(mark["phase"] if mark else None)
        return count(self, *a, **k)
    monkeypatch.setattr(ShardStore, "count_favicons", count_favicons)
    pipeline.run_favicon_only(cfg, run_dir, executor=tools(), fetcher=FakeFetcher())
    assert seen and seen[0] == "writeout"


def test_a_stage_that_does_not_finish_removes_its_marker_and_keeps_its_store(tmp_path, monkeypatch):
    cfg = _cfg_at(tmp_path, "split")
    run_dir = _network_run(cfg)
    monkeypatch.setattr(pipeline.fav, "run_favicon_stage", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("stage failed")))
    finished = pipeline.run_favicon_only(cfg, run_dir, executor=tools(), fetcher=FakeFetcher())
    assert not json.loads((finished / "manifest.json").read_text())["complete"]
    assert (run_dir / "work" / "facts.sqlite").is_file() and not phase.marker_path(run_dir).exists()


def test_marker_writes_failing_do_not_stop_the_stage(tmp_path, monkeypatch):
    cfg = _cfg_at(tmp_path, "split")
    run_dir = _network_run(cfg)
    monkeypatch.setattr(phase, "marker_path", lambda r: Path(r) / "absent" / "deeper" / "phase.json")     # the folder cannot be made
    before = phase.failures()
    finished = pipeline.run_favicon_only(cfg, run_dir, executor=tools(), fetcher=FakeFetcher())
    assert json.loads((finished / "manifest.json").read_text())["complete"] and phase.failures() > before


# ------------------------------------------------------------------ the watchdog

def test_marker_writes_are_no_sign_of_life(tmp_path):
    (tmp_path / "work").mkdir()
    (tmp_path / "raw").mkdir()
    phase.write_phase(tmp_path, "startup", now=1.0)
    before = watchdog.run_dir_signature(tmp_path)
    phase.write_phase(tmp_path, "fetch", now=2.0)
    phase.write_phase(tmp_path, "writeout", now=3.0)
    os.utime(phase.marker_path(tmp_path).parent, ns=(5, 5))
    os.utime(phase.marker_path(tmp_path), ns=(7, 7))
    assert watchdog.run_dir_signature(tmp_path) == before
    (tmp_path / "raw" / "favicon_records.jsonl").write_text("{}\n")          # a real write still is one
    assert watchdog.run_dir_signature(tmp_path) != before


# ------------------------------------------------------------------ the coordinator

def put(run_dir, name, t):
    (Path(run_dir) / "work").mkdir(parents=True, exist_ok=True)
    assert phase.write_phase(run_dir, name, now=t)


def favicon_runs(cluster):
    return [p for p in cluster.procs if p.stage == "favicon" and p.rc is None]


def marked(p):
    return (phase.read_phase(p.run_dir) or {}).get("phase")


def test_only_the_fetch_phase_counts_and_a_third_stage_starts_when_one_moves_to_writeout(world):
    cfg, cluster, ssd, clock, go = world(shards=4, total_gb=600, durations={**long_favicons(4, 80), **{("network", i): 2 for i in range(4)}},
                                         fetch_min_available_gb=0)
    born = {}
    peak, together = [0], [0]

    def hook(disk, clk):
        for p in favicon_runs(cluster):
            age = clk.now - born.setdefault(p.shard, clk.now)
            put(p.run_dir, "startup" if age < 120 else "fetch" if age < 1200 + 600 * p.shard else "writeout", clk.now)
        peak[0] = max(peak[0], sum(1 for p in favicon_runs(cluster) if marked(p) == "fetch"))
        together[0] = max(together[0], fetching_now(cluster))
    result = go(hook, network_workers=3, favicon_workers=3)
    assert result["complete"] and peak[0] == 2 and together[0] == 3   # three stages ran at once, two of them in the fetch phase
    rows = decisions_in_order(cfg)
    assert any(r["decision"] == "hold_start" for r in rows)                   # a third was refused while two fetched
    assert any(r["decision"] == "release_start" for r in rows)                # and admitted after one went on to write out
    starts = [r for r in rows if r["decision"] == "start" and r["stage"] == "favicon"]
    assert max(json.loads(r["inputs"])["fetching_now"] for r in starts) <= 2
    assert not [r for r in rows if r["decision"] == "fetch_end" and "record log" in r["reason"]]    # the inference never decided


def test_a_stage_in_startup_does_not_count(world):
    cfg, cluster, ssd, clock, go = world(shards=3, total_gb=600, durations={**long_favicons(3, 30), **{("network", i): 2 for i in range(3)}},
                                         fetch_min_available_gb=0)
    peak = [0]

    def hook(disk, clk):
        for p in favicon_runs(cluster):
            put(p.run_dir, "startup", clk.now)
        peak[0] = max(peak[0], fetching_now(cluster))
    go(hook, network_workers=3, favicon_workers=3)
    assert peak[0] == 3 and state_of(cfg)["memory_gate"]["fetch_deferrals"] == 0


def test_a_silent_slow_fetch_stays_counted_while_the_marker_says_fetch(world):
    cfg, cluster, ssd, clock, go = world(shards=3, total_gb=600, durations={**long_favicons(3, 120), **{("network", i): 2 for i in range(3)}},
                                         fetch_min_available_gb=0)
    peak = [0]

    def hook(disk, clk):
        for p in favicon_runs(cluster):
            put(p.run_dir, "fetch", clk.now)
            log = p.run_dir / "raw" / "favicon_records.jsonl"
            if not log.exists():                                              # one record at the start, then a long silence
                log.parent.mkdir(parents=True, exist_ok=True)
                log.write_text("{}\n")
        peak[0] = max(peak[0], fetching_now(cluster))
    go(hook, network_workers=3, favicon_workers=3)
    assert peak[0] == 2                                                       # the inference alone would have released the slot after 10 minutes
    assert not decisions(cfg, "fetch_end") or all("reports" in r["reason"] for r in decisions(cfg, "fetch_end"))


def test_a_marker_from_an_earlier_attempt_is_ignored(world):
    cfg, cluster, ssd, clock, go = world(shards=3, total_gb=600, durations={**long_favicons(3, 50), **{("network", i): 2 for i in range(3)}},
                                         fetch_min_available_gb=0)
    for i in range(3):                                                        # an earlier attempt said writeout, long before this one
        put(coordinator._entry_for(cfg, i, None)["run_dir"], "writeout", clock.now - 86400)
    peak = [0]
    go(lambda disk, clk: peak.__setitem__(0, max(peak[0], fetching_now(cluster))), network_workers=3, favicon_workers=3)
    assert peak[0] == 2                                                       # the inference applied: all three counted as fetching
    assert not decisions(cfg, "fetch_end")


def test_without_a_marker_the_inference_applies_unchanged(world):
    cfg, cluster, ssd, clock, go = world(shards=4, total_gb=600, durations={**long_favicons(4, 80), **{("network", i): 2 for i in range(4)}},
                                         fetch_min_available_gb=0)
    seen = {}

    def hook(disk, clk):
        for p in favicon_runs(cluster):
            age = seen.setdefault(p.shard, clk.now)
            if clk.now - age < 300:
                log = p.run_dir / "raw" / "favicon_records.jsonl"
                log.parent.mkdir(parents=True, exist_ok=True)
                with log.open("a") as fh:
                    fh.write("{}\n")
    go(hook, network_workers=3, favicon_workers=3)
    ends = decisions(cfg, "fetch_end")
    assert ends and ends[0]["reason"] == "the record log stopped growing"


def test_an_unreadable_marker_falls_back_to_the_inference(world):
    cfg, cluster, ssd, clock, go = world(shards=3, total_gb=600, durations={**long_favicons(3, 50), **{("network", i): 2 for i in range(3)}},
                                         fetch_min_available_gb=0)
    peak = [0]

    def hook(disk, clk):
        for p in favicon_runs(cluster):
            path = phase.marker_path(p.run_dir)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("{ not json", encoding="utf-8")
        peak[0] = max(peak[0], fetching_now(cluster))
    go(hook, network_workers=3, favicon_workers=3)
    assert peak[0] == 2 and not decisions(cfg, "fetch_end")


def test_cap_zero_switches_the_cap_off_whatever_the_markers_say(world):
    cfg, cluster, ssd, clock, go = world(shards=5, total_gb=600, durations={**long_favicons(5, 50), **{("network", i): 2 for i in range(5)}},
                                         favicon_fetch_max=0, fetch_min_available_gb=0)
    peak = [0]

    def hook(disk, clk):
        for p in favicon_runs(cluster):
            put(p.run_dir, "fetch", clk.now)
        peak[0] = max(peak[0], fetching_now(cluster))
    go(hook, network_workers=3, favicon_workers=3)
    assert peak[0] == 3 and state_of(cfg)["memory_gate"]["fetch_deferrals"] == 0


def test_a_stage_that_goes_back_to_fetch_counts_again_and_a_fetch_resume_row_is_written(world):
    cfg, cluster, ssd, clock, go = world(shards=1, total_gb=600, durations={("favicon", 0): 60, ("network", 0): 2}, fetch_min_available_gb=0)
    born = {}

    def hook(disk, clk):
        for p in favicon_runs(cluster):
            age = clk.now - born.setdefault(p.shard, clk.now)
            put(p.run_dir, "fetch" if age < 300 or age >= 900 else "writeout", clk.now)
    go(hook, network_workers=3, favicon_workers=3)
    rows = [r for r in decisions_in_order(cfg) if r["decision"] in ("fetch_end", "fetch_resume")]
    assert [r["decision"] for r in rows] == ["fetch_end", "fetch_resume"]
    assert "writeout" in rows[0]["reason"] and "fetch" in rows[1]["reason"]


def test_a_marker_that_disappears_keeps_the_last_phase(world):
    cfg, cluster, ssd, clock, go = world(shards=1, total_gb=600, durations={("favicon", 0): 60, ("network", 0): 2}, fetch_min_available_gb=0)
    born = {}

    def hook(disk, clk):
        for p in favicon_runs(cluster):
            age = clk.now - born.setdefault(p.shard, clk.now)
            if age < 300:
                put(p.run_dir, "fetch", clk.now)
            elif age < 600:
                put(p.run_dir, "writeout", clk.now)
            else:                                       # the file is gone and the record log grows: the inference would count it again
                phase.PhaseMarker(p.run_dir).clear()
                log = p.run_dir / "raw" / "favicon_records.jsonl"
                log.parent.mkdir(parents=True, exist_ok=True)
                with log.open("a") as fh:
                    fh.write("{}\n")
    go(hook, network_workers=3, favicon_workers=3)
    rows = [r["decision"] for r in decisions_in_order(cfg) if r["decision"] in ("fetch_end", "fetch_resume")]
    assert rows == ["fetch_end"]


def test_a_restarted_stage_ignores_the_marker_of_its_earlier_attempt(world):
    cfg, cluster, ssd, clock, go = world(shards=3, total_gb=600, fetch_min_available_gb=0, durations={
        ("favicon", 0): 20, ("favicon", 1): 150, ("favicon", 2): 20, ("network", 0): 2, ("network", 1): 2, ("network", 2): 60})
    cluster.fail = {("favicon", 0): [-9, 0]}                # the first attempt of shard 0 is killed, the second finishes
    first = {}
    peak = [0]

    def hook(disk, clk):
        for p in favicon_runs(cluster):
            if p.shard == 1:
                put(p.run_dir, "fetch", clk.now)
            elif p.shard == 0 and first.setdefault(0, p) is p:
                put(p.run_dir, "writeout", clk.now)         # the first attempt says writeout; the second writes nothing
        if len(favicon_runs(cluster)) and not [p for p in cluster.procs if p.stage == "favicon" and p.shard == 1 and p.rc is not None]:
            peak[0] = max(peak[0], fetching_now(cluster))
    result = go(hook, network_workers=3, favicon_workers=3)
    assert result["complete"] and ("fail", "favicon", 0) in cluster.events
    assert peak[0] == 2                                     # the second attempt counted as fetching, so shard 2 had to wait
