"""The coordinator's log lines and state file: a flushed, time-stamped default log, a compact campaign.json written on
events and on a timer, and one look at the fact store per waiting network stage."""
import json
from datetime import UTC, datetime

from scanner.internet import campaign, coordinator, resume, status
from tests.test_coordinator import Cluster, fake_roots, _write_store, _zmap_done_entry, make_cfg, run, seed_state, state_of  # noqa: F401
from tests.test_limiter_outage_policy import WallClock, drive, with_socket


def _raw(cfg):
    return (campaign.campaign_dir(cfg) / "campaign.json").read_text(encoding="utf-8")


def test_the_default_log_flushes_each_line_and_starts_with_an_iso_utc_time(monkeypatch):
    calls = []
    monkeypatch.setattr("builtins.print", lambda *a, **kw: calls.append((a, kw)))
    before = datetime.now(UTC).replace(microsecond=0)
    coordinator._stamped_print("[coordinator] shard 1/2 zmap started")
    after = datetime.now(UTC)
    (args, kw), = calls
    assert kw.get("flush") is True
    stamp, _, rest = args[0].partition(" ")
    assert rest == "[coordinator] shard 1/2 zmap started"
    assert before <= datetime.fromisoformat(stamp) <= after


def test_an_injected_log_receives_the_lines_unchanged(tmp_path):
    cfg = make_cfg(tmp_path, shards=1)
    lines = []
    coordinator.run_decoupled(cfg, config_path=tmp_path / "scale.yaml", confirm="tok", log=lines.append, spawn=Cluster(cfg).spawn, tick=0,
                              sleep=lambda _: None, egress=lambda c: c.vantage.public_egress_ip, alive=lambda p: False,
                              allow_per_process_limits=True, zmap_lock=tmp_path / "zmap.lock")
    assert lines and all(line.startswith("[coordinator]") for line in lines)


def test_campaign_json_is_compact_with_sorted_keys(tmp_path):
    cfg = make_cfg(tmp_path)
    run(cfg, Cluster(cfg), tmp_path)
    text = _raw(cfg)
    assert "\n" not in text.strip() and ": " not in text and ", " not in text
    assert text == json.dumps(json.loads(text), sort_keys=True, separators=(",", ":"))


def test_readers_parse_the_compact_file(tmp_path):
    cfg = make_cfg(tmp_path)
    run(cfg, Cluster(cfg), tmp_path)
    assert "\n" not in _raw(cfg).strip()
    state = campaign.load_state(cfg)
    assert {e["status"] for e in state["shard_states"].values()} == {"complete"}
    summary = status.collect(campaign.campaign_dir(cfg), proc_root=tmp_path / "no-proc")
    assert summary["shards_total"] == cfg.shards
    assert state_of(cfg)["shard_states"].keys() == state["shard_states"].keys()
    cluster = Cluster(cfg)                                    # a second run resumes from the compact file
    run(cfg, cluster, tmp_path)
    assert not [e for e in cluster.events if e[0] == "start"]


def test_start_and_settle_write_the_file_at_once(tmp_path):
    cfg = make_cfg(tmp_path, shards=1)
    seen = []

    def sleep(_):
        stages = state_of(cfg)["shard_states"]["0"]["stages"]
        seen.append({n: s["status"] for n, s in stages.items()})

    run(cfg, Cluster(cfg), tmp_path, sleep=sleep)
    assert seen[0]["zmap"] == "running"                       # visible after the first pass, before the worker ends
    assert any(s["zmap"] == "done" for s in seen)


def test_the_periodic_write_waits_for_the_timer(tmp_path, monkeypatch):
    cfg = make_cfg(tmp_path, shards=1)
    now = [1000.0]
    monkeypatch.setattr(coordinator.time, "monotonic", lambda: now[0])
    writes = []
    real = campaign._write_json
    monkeypatch.setattr(campaign, "_write_json", lambda *a, **kw: (writes.append(now[0]), real(*a, **kw)))

    def sleep(_):
        now[0] += 10.0

    run(cfg, Cluster(cfg, durations={("zmap", 0): 40}), tmp_path, sleep=sleep)
    quiet = [t for t in writes if 1001.0 < t < 1000.0 + coordinator.HEARTBEAT_SECONDS]
    assert coordinator.HEARTBEAT_SECONDS == 60.0
    assert not quiet                                          # nothing is rewritten between events inside one timer period
    assert any(t >= 1000.0 + coordinator.HEARTBEAT_SECONDS for t in writes)


def test_a_waiting_network_stage_opens_the_fact_store_once(tmp_path, monkeypatch):
    cfg = with_socket(make_cfg(tmp_path, shards=1), tmp_path / "limiter.sock")
    entry = _zmap_done_entry(cfg, 0)
    _write_store(cfg, 0, entry["run_dir"], list(cfg.measurement.ports))
    seed_state(cfg, {0: entry})
    opens = []
    real = resume.missing_zmap_ports
    monkeypatch.setattr(resume, "missing_zmap_ports", lambda *a, **kw: (opens.append(1), real(*a, **kw))[1])
    monkeypatch.setattr(coordinator, "LIMITER_PROBE_RETRY", 0.0)
    clock = WallClock(step=1.0)
    result, _ = drive(cfg, Cluster(cfg), tmp_path, clock,
                      limiter_probe=lambda c: None if clock.t >= 1_800_000_000.0 + 30 else "FileNotFoundError: no socket")
    assert result["complete"]
    assert len(opens) == 1
