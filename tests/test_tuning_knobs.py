"""The operations tuning knobs: left out of the config checksum, validated, and recorded in each shard's manifest."""
import json

import pytest

from scanner.internet import campaign, pipeline
from scanner.internet.config import (ARCHIVE_DEFAULTS, HOST_DERIVED_KEYS, MEASURE_DEFAULTS, MEMORY_DEFAULTS, TUNING_DEFAULTS, ConfigError, config_checksum, load_config,
                                     shared_config_checksum)
from tests.helpers import FakeFetcher, write_config
from tests.test_config import _rewrite
from tests.test_pipeline import tools
from tests.test_scale import _cfg, _fake_run

CHANGED = {"favicon_fetch_max": 1, "lookahead_shards": 3, "min_free_gb": 120, "network_hang_minutes": 45,
           "favicon_hang_minutes": 240, "hang_ignores_limiter_outage": False, "memory_kill_restarts": 5,
           "hung_stage_restarts": 1}

# A config as written before the knobs existed. The two digests were taken with the checksum code of that time.
EXISTING = {
    "run_label": "pin", "sample": {"fraction": 0.001, "seed": 7, "shards": 4},
    "measurement": {"ports": [80, 443], "zmap_rate": 100, "zgrab_senders": 10, "min_seconds_between_probes_per_ip": 5},
    "dns": {"resolvers": ["9.9.9.9:53"], "threads": 10},
    "favicon": {"enabled": True, "workers": 16, "processes": 2},
    "fetch": {"user_agent": "probe/1.0 (+https://example.org/info)"},
    "operations": {"kill_switch_file": "/run/stop", "egress_check_seconds": 120, "min_free_mib": 512,
                   "stall_minutes": 30, "min_free_gb_between_shards": 80},
}
EXISTING_CHECKSUM = "5cfc0a671d4e4fb1b585e4463afe6b2fec772063299caf205a48585e70bb0831"
EXISTING_SHARED_CHECKSUM = "a972482b8f8d317c073219c57706454321401a871bae84296a74921c4474af8d"


def test_an_existing_config_keeps_its_checksum():
    assert config_checksum(EXISTING) == EXISTING_CHECKSUM
    assert shared_config_checksum(EXISTING) == EXISTING_SHARED_CHECKSUM


def test_the_knobs_are_left_out_of_the_checksum_wherever_they_are_set():
    with_knobs = {**EXISTING, "operations": {**EXISTING["operations"], **CHANGED}}
    assert config_checksum(with_knobs) == EXISTING_CHECKSUM
    assert shared_config_checksum(with_knobs) == EXISTING_SHARED_CHECKSUM
    assert set(CHANGED) == set(TUNING_DEFAULTS)
    assert set(HOST_DERIVED_KEYS["operations"]) - {"stall_minutes"} == (set(TUNING_DEFAULTS) | set(MEASURE_DEFAULTS) | set(ARCHIVE_DEFAULTS)
                                                                         | set(MEMORY_DEFAULTS))


@pytest.mark.parametrize("key", ["min_free_gb_between_shards", "min_free_mib", "egress_check_seconds"])
def test_other_operations_settings_stay_in_the_checksum(key):
    changed = {**EXISTING, "operations": {**EXISTING["operations"], key: EXISTING["operations"][key] + 1}}
    assert config_checksum(changed) != EXISTING_CHECKSUM


def test_defaults_apply_without_entering_the_stored_config(tmp_path):
    cfg = load_config(write_config(tmp_path))
    assert vars(cfg.tuning) == TUNING_DEFAULTS
    assert not set(TUNING_DEFAULTS) & set(cfg.raw["operations"])
    assert (cfg.tuning.favicon_fetch_max, cfg.tuning.lookahead_shards, cfg.tuning.min_free_gb) == (0, 0, 0)
    assert (cfg.tuning.network_hang_minutes, cfg.tuning.favicon_hang_minutes) == (0, 0)
    assert (cfg.tuning.memory_kill_restarts, cfg.tuning.hung_stage_restarts) == (0, 3)


def test_changed_knobs_keep_the_checksum_and_take_effect(tmp_path):
    base = load_config(write_config(tmp_path))
    cfg = load_config(_rewrite(tmp_path, lambda d: d["operations"].update(CHANGED)))
    assert cfg.checksum == base.checksum
    assert vars(cfg.tuning) == CHANGED


@pytest.mark.parametrize("key, value", [
    ("favicon_fetch_max", -1), ("favicon_fetch_max", 65), ("favicon_fetch_max", "two"), ("lookahead_shards", -1), ("min_free_gb", -1),
    ("min_free_gb", True), ("min_free_gb", "60"),
    ("network_hang_minutes", -5), ("favicon_hang_minutes", 1.5), ("hang_ignores_limiter_outage", "yes"),
    ("memory_kill_restarts", -1), ("hung_stage_restarts", True),
])
def test_a_bad_knob_value_is_refused(tmp_path, key, value):
    with pytest.raises(ConfigError, match=key):
        load_config(_rewrite(tmp_path, lambda d: d["operations"].update({key: value})))


def test_a_campaign_resumes_after_a_knob_changed(tmp_path):
    first = load_config(_cfg(tmp_path, sample={"fraction": 0.0001, "seed": 4, "shards": 3}))
    run_fn, calls = _fake_run(tmp_path, {})
    campaign.run_campaign(first, run_fn=run_fn, log=lambda *_: None, shards_from=0, shards_to=2)
    changed = load_config(_cfg(tmp_path, sample={"fraction": 0.0001, "seed": 4, "shards": 3}, operations=CHANGED))
    assert changed.checksum == first.checksum and campaign.campaign_dir(changed) == campaign.campaign_dir(first)
    result = campaign.run_campaign(changed, run_fn=run_fn, log=lambda *_: None)
    assert [s for s, _ in calls] == [0, 1, 2] and result["complete"]


def test_each_shard_manifest_lists_the_values_in_force(tmp_path):
    for operations, expected in (({}, TUNING_DEFAULTS), (CHANGED, CHANGED)):
        out = tmp_path / ("a" if not operations else "b")
        out.mkdir()
        cfg = load_config(_rewrite(out, lambda d: d["operations"].update(operations)))
        run_dir = pipeline.run(cfg, run_id="r", executor=tools(), fetcher=FakeFetcher(), skip_preflight=True, offline_preflight=True)
        assert json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))["tuning"] == expected


SWITCHED = {key: not default for key, default in MEASURE_DEFAULTS.items()}


def test_the_stream_switches_are_left_out_of_the_checksum():
    with_switches = {**EXISTING, "operations": {**EXISTING["operations"], **SWITCHED}}
    assert config_checksum(with_switches) == EXISTING_CHECKSUM
    assert shared_config_checksum(with_switches) == EXISTING_SHARED_CHECKSUM


def test_stream_switches_default_on_without_entering_the_stored_config_or_the_manifest_tuning(tmp_path):
    cfg = load_config(write_config(tmp_path))
    assert vars(cfg.measure) == MEASURE_DEFAULTS and all(MEASURE_DEFAULTS.values())
    assert not set(MEASURE_DEFAULTS) & set(cfg.raw["operations"])
    assert not set(MEASURE_DEFAULTS) & set(vars(cfg.tuning))


def test_changed_stream_switches_keep_the_checksum_and_take_effect(tmp_path):
    base = load_config(write_config(tmp_path))
    cfg = load_config(_rewrite(tmp_path, lambda d: d["operations"].update(SWITCHED)))
    assert cfg.checksum == base.checksum
    assert vars(cfg.measure) == SWITCHED


@pytest.mark.parametrize("key", sorted(MEASURE_DEFAULTS))
@pytest.mark.parametrize("value", ["yes", 1, None])
def test_a_bad_stream_switch_is_refused(tmp_path, key, value):
    with pytest.raises(ConfigError, match=key):
        load_config(_rewrite(tmp_path, lambda d: d["operations"].update({key: value})))


def test_lookahead_zero_switches_the_cap_off_and_keeps_the_checksum(tmp_path):
    base = load_config(write_config(tmp_path))
    cfg = load_config(_rewrite(tmp_path, lambda d: d["operations"].update({"lookahead_shards": 0})))
    assert cfg.tuning.lookahead_shards == 0 and cfg.checksum == base.checksum


ARCHIVE_CHANGED = {"archive_mb_per_s": 30.0, "archive_file_min_kib": 16.0, "archive_escalate_gb": 35.0}


def test_the_archive_knobs_are_left_out_of_the_checksum_wherever_they_are_set():
    with_knobs = {**EXISTING, "operations": {**EXISTING["operations"], **ARCHIVE_CHANGED}}
    assert config_checksum(with_knobs) == EXISTING_CHECKSUM
    assert shared_config_checksum(with_knobs) == EXISTING_SHARED_CHECKSUM
    assert set(ARCHIVE_CHANGED) == set(ARCHIVE_DEFAULTS)


def test_the_archive_knobs_default_without_entering_the_stored_config_or_the_manifest_tuning(tmp_path):
    cfg = load_config(write_config(tmp_path))
    assert vars(cfg.archive_knobs) == ARCHIVE_DEFAULTS and ARCHIVE_DEFAULTS["archive_mb_per_s"] == 12.0
    assert not set(ARCHIVE_DEFAULTS) & set(cfg.raw["operations"])
    assert not set(ARCHIVE_DEFAULTS) & set(vars(cfg.tuning))


def test_changed_archive_knobs_keep_the_checksum_and_take_effect(tmp_path):
    base = load_config(write_config(tmp_path))
    cfg = load_config(_rewrite(tmp_path, lambda d: d["operations"].update(ARCHIVE_CHANGED)))
    assert cfg.checksum == base.checksum and vars(cfg.archive_knobs) == ARCHIVE_CHANGED
    assert vars(cfg.tuning) == TUNING_DEFAULTS


@pytest.mark.parametrize("key, value", [("archive_mb_per_s", -1), ("archive_mb_per_s", "fast"), ("archive_mb_per_s", True),
                                        ("archive_escalate_gb", -5), ("archive_escalate_gb", "20"),
                                        ("archive_file_min_kib", -1), ("archive_file_min_kib", 65537), ("archive_file_min_kib", "64")])
def test_a_bad_archive_knob_value_is_refused(tmp_path, key, value):
    with pytest.raises(ConfigError, match=key):
        load_config(_rewrite(tmp_path, lambda d: d["operations"].update({key: value})))
