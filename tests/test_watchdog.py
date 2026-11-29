"""The hang check of the decoupled coordinator: synthetic timelines on an injected clock and a fake /proc."""
import csv
import dataclasses
import json
import os
import signal
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from scanner.internet import __main__ as cli
from scanner.internet import campaign, coordinator
from scanner.internet import watchdog as wd
from scanner.internet.config import load_config
from tests.test_coordinator import Cluster
from tests.helpers import LIMITS_ON
from tests.test_scale import _cfg

START = 1_800_000_000.0
HZ = 100.0
USR1 = getattr(signal, "SIGUSR1", 10)
HANDLER_BIT = 1 << (int(USR1) - 1)
linux = pytest.mark.skipif(not Path("/proc/self/status").exists() or not hasattr(signal, "SIGUSR1"), reason="needs Linux /proc and SIGUSR1")


def can_link(tmp_path):
    try:
        os.symlink("socket:[1]", tmp_path / "probe-link")
        return True
    except (OSError, NotImplementedError):
        return False


class Clock:
    def __init__(self, step=5.0):
        self.t, self.step = START, step

    def __call__(self):
        return self.t

    def sleep(self, _=None):
        self.t += self.step


class Procfs:
    """A directory shaped like /proc for the fake workers, moved on by the same fake clock."""

    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self.procs = {}

    def add(self, pid, *, state="S", ppid=1, busy=False, io_moves=False, inet=0, unix=0, handler=True):
        self.procs[pid] = dict(state=state, ppid=ppid, busy=busy, io_moves=io_moves, inet=inet, unix=unix, handler=handler, ticks=0, io=0)
        self.write(pid)

    def set(self, pid, **kw):
        self.procs[pid].update(kw)
        self.write(pid)

    def advance(self, seconds):
        for pid, p in self.procs.items():
            if p["busy"]:
                p["ticks"] += int(0.5 * HZ * seconds)
            if p["io_moves"]:
                p["io"] += int(4096 * seconds)
            self.write(pid)

    def write(self, pid):
        p, d = self.procs[pid], self.root / str(pid)
        (d / "fd").mkdir(parents=True, exist_ok=True)
        (d / "net").mkdir(exist_ok=True)
        (d / "stat").write_text(f"{pid} (worker) {p['state']} {p['ppid']} " + "0 " * 9 + f"{p['ticks']} 0 0 0 20 0 1\n")
        (d / "io").write_text(f"rchar: 1\nwchar: 1\nread_bytes: {p['io']}\nwrite_bytes: {p['io']}\n")
        (d / "status").write_text(f"Name:\tworker\nState:\t{p['state']}\nSigCgt:\t{HANDLER_BIT if p['handler'] else 0:016x}\n")
        rows = "".join(f"{n}: 0100007F:0050 0100007F:1F90 01 00000000:00000000 00:00000000 00000000 0 0 {7000 + n} 1\n" for n in range(p["inet"]))
        (d / "net" / "tcp").write_text("  sl  local rem st tx rx tr when retr uid timeout inode\n" + rows)
        for n in range(p["inet"]):
            link = d / "fd" / f"{n + 3}"
            if not os.path.lexists(link):
                os.symlink(f"socket:[{7000 + n}]", link)
        for n in range(p["unix"]):
            link = d / "fd" / f"{n + 50}"
            if not os.path.lexists(link):
                os.symlink(f"socket:[{9000 + n}]", link)


def dog_for(procfs, clock, network=20, favicon=120, ignore=True, signature=None):
    return wd.Watchdog(network_minutes=network, favicon_minutes=favicon, ignore_limiter_outage=ignore, proc_root=procfs.root, clock=clock,
                       signature=signature or (lambda run_dir: None), hz=HZ)


def walk(dog, procfs, clock, jobs, seconds, *, down=lambda t: False, dumps=False):
    """Check every 10 s for ``seconds``; returns [(seconds since the start, action)], dump requests only when ``dumps``."""
    out = []
    t0 = clock.t
    while clock.t - t0 < seconds:
        clock.t += wd.CHECK_SECONDS
        procfs.advance(wd.CHECK_SECONDS)
        for v in dog.check(jobs, down(clock.t - t0)):
            if v.action == "dump" and not dumps:
                continue
            out.append((clock.t - t0, v.action))
    return out


# ------------------------------------------------------------------------------------------------ the check on its own

def test_a_silent_idle_network_stage_is_a_hang_after_twenty_minutes_and_only_one_restart_is_asked_for(tmp_path):
    clock, fs = Clock(), Procfs(tmp_path / "p")
    fs.add(100)
    dog = dog_for(fs, clock)
    seen = walk(dog, fs, clock, {(0, "network"): (100, tmp_path, clock.t)}, 3600)
    assert [a for _, a in seen] == ["restart"]
    assert 1200 <= seen[0][0] <= 1220


def test_a_long_silence_with_an_open_internet_socket_is_not_a_hang(tmp_path):
    if not can_link(tmp_path):
        pytest.skip("needs symbolic links")
    clock, fs = Clock(), Procfs(tmp_path / "p")
    fs.add(100, inet=1)
    assert walk(dog_for(fs, clock), fs, clock, {(0, "network"): (100, tmp_path, clock.t)}, 4 * 3600) == []


def test_a_long_silence_with_the_processor_busy_is_not_a_hang(tmp_path):
    clock, fs = Clock(), Procfs(tmp_path / "p")
    fs.add(100, busy=True)
    assert walk(dog_for(fs, clock), fs, clock, {(0, "network"): (100, tmp_path, clock.t)}, 4 * 3600) == []


def test_a_busy_child_keeps_the_stage_alive_and_an_idle_unix_socket_does_not(tmp_path):
    if not can_link(tmp_path):
        pytest.skip("needs symbolic links")
    clock, fs = Clock(), Procfs(tmp_path / "p")
    fs.add(100, unix=2)
    fs.add(101, ppid=100, busy=True)
    jobs = {(0, "network"): (100, tmp_path, clock.t)}
    assert walk(dog_for(fs, clock), fs, clock, jobs, 3600) == []
    fs.set(101, busy=False)
    assert [a for _, a in walk(dog_for(fs, clock), fs, clock, {(0, "network"): (100, tmp_path, clock.t)}, 3600)] == ["restart"]


def test_a_write_in_the_run_directory_restarts_the_timer(tmp_path):
    clock, fs = Clock(), Procfs(tmp_path / "p")
    fs.add(100)
    mark = {"v": 1}
    dog = dog_for(fs, clock, signature=lambda run_dir: mark["v"])
    jobs = {(0, "network"): (100, tmp_path, clock.t)}
    assert walk(dog, fs, clock, jobs, 1100) == []
    mark["v"] = 2                                     # a write at 1100 s
    assert walk(dog, fs, clock, jobs, 1100) == []     # 2200 s since the start, 1100 since the write
    assert [a for _, a in walk(dog, fs, clock, jobs, 300)] == ["restart"]


def test_favicon_needs_two_hours_without_a_write_and_without_disk_progress(tmp_path):
    clock, fs = Clock(), Procfs(tmp_path / "p")
    fs.add(100, busy=True, inet=0)                    # busy and talking is not enough for a favicon stage
    seen = walk(dog_for(fs, clock), fs, clock, {(0, "favicon"): (100, tmp_path, clock.t)}, 3 * 3600)
    assert [a for _, a in seen] == ["restart"] and 7200 <= seen[0][0] <= 7220
    clock2, fs2 = Clock(), Procfs(tmp_path / "q")
    fs2.add(100, io_moves=True)
    assert walk(dog_for(fs2, clock2), fs2, clock2, {(0, "favicon"): (100, tmp_path, clock2.t)}, 6 * 3600) == []


def test_the_idle_time_does_not_add_up_across_a_limiter_outage(tmp_path):
    clock, fs = Clock(), Procfs(tmp_path / "p")
    fs.add(100)
    dog = dog_for(fs, clock)
    jobs = {(0, "network"): (100, tmp_path, clock.t)}
    seen = walk(dog, fs, clock, jobs, 6000, down=lambda t: 600 <= t < 3000)
    assert [a for _, a in seen] == ["restart"]
    assert 3000 + 1180 <= seen[0][0] <= 3000 + 1230          # twenty minutes after the outage ended, not after the start
    clock, fs = Clock(), Procfs(tmp_path / "q")
    fs.add(100)
    seen = walk(dog_for(fs, clock, ignore=False), fs, clock, {(0, "network"): (100, tmp_path, clock.t)}, 6000, down=lambda t: 600 <= t < 3000)
    assert seen and seen[0][0] <= 1220                          # with the knob off the outage is no excuse


def test_no_proc_means_no_evidence_and_no_verdict(tmp_path):
    clock = Clock()
    for root in (tmp_path / "absent", tmp_path):
        dog = wd.Watchdog(network_minutes=20, favicon_minutes=120, ignore_limiter_outage=True, proc_root=root, clock=clock, hz=HZ)
        for stage in ("network", "favicon"):
            assert walk(dog, SimpleNamespace(advance=lambda s: None), clock, {(0, stage): (4242, tmp_path, clock.t)}, 6 * 3600) == []


def test_zero_minutes_switches_a_stage_off(tmp_path):
    clock, fs = Clock(), Procfs(tmp_path / "p")
    fs.add(100)
    dog = dog_for(fs, clock, network=0)
    assert walk(dog, fs, clock, {(0, "network"): (100, tmp_path, clock.t)}, 3 * 3600) == []


def test_the_check_is_asked_for_at_most_every_ten_seconds(tmp_path):
    clock, fs = Clock(step=1.0), Procfs(tmp_path / "p")
    dog = dog_for(fs, clock)
    due = []
    for _ in range(100):
        clock.sleep()
        due.append(dog.due())
    assert 9 <= sum(due) <= 10


# ------------------------------------------------------------------------------------------------ the stack dump gate

def hung_dog(tmp_path, *, state, handler, d_seconds):
    """A hung network stage whose worker has been in ``state`` for ``d_seconds`` when the idle limit is reached."""
    clock, fs = Clock(), Procfs(tmp_path / "p")
    fs.add(100, handler=handler)
    dog = dog_for(fs, clock)
    jobs = {(0, "network"): (100, tmp_path, clock.t)}
    walk(dog, fs, clock, jobs, 1200 - d_seconds - 10)
    fs.set(100, state=state)
    return [a for _, a in walk(dog, fs, clock, jobs, d_seconds + 60, dumps=True)]


def test_the_dump_is_skipped_only_after_sixty_seconds_in_d_state_and_the_restart_never(tmp_path):
    assert hung_dog(tmp_path / "a", state="D", handler=True, d_seconds=300) == ["restart"]
    assert hung_dog(tmp_path / "b", state="D", handler=True, d_seconds=30) == ["dump", "restart"]
    assert hung_dog(tmp_path / "c", state="S", handler=True, d_seconds=300) == ["dump", "restart"]


def test_no_dump_is_asked_for_of_a_worker_that_has_not_installed_the_handler(tmp_path):
    assert hung_dog(tmp_path / "a", state="D", handler=False, d_seconds=300) == ["restart"]


# ------------------------------------------------------------------------------------------------ SIGUSR1 and a real process

CHILD_WITHOUT = "import sys,time; print('ready', flush=True); time.sleep(60)"
CHILD_WITH = ("import faulthandler,signal,sys,time; faulthandler.register(signal.SIGUSR1, file=sys.stdout, all_threads=True);"
              "print('ready', flush=True); time.sleep(60)")


def spawn_child(code):
    child = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True)
    assert child.stdout.readline().strip() == "ready"
    return child


@linux
def test_sigusr1_before_the_handler_exists_would_end_a_worker_and_the_check_does_not_send_it():
    dog = wd.Watchdog(network_minutes=20, favicon_minutes=120, ignore_limiter_outage=True, proc_root="/proc", clock=Clock())
    bare = spawn_child(CHILD_WITHOUT)
    unsafe = spawn_child(CHILD_WITHOUT)
    try:
        assert dog.handler_installed(bare.pid) is False
        if dog.handler_installed(bare.pid):               # the gate the coordinator uses before it sends the signal
            bare.send_signal(USR1)
        assert bare.poll() is None                        # still running: nothing was sent
        unsafe.send_signal(USR1)                          # the control: the same signal sent blindly ends the process
        assert unsafe.wait(timeout=30) == -int(USR1)
    finally:
        for c in (bare, unsafe):
            c.kill()
            c.wait()
            c.stdout.close()


@linux
def test_sigusr1_after_the_handler_exists_writes_the_stacks_and_the_worker_lives():
    dog = wd.Watchdog(network_minutes=20, favicon_minutes=120, ignore_limiter_outage=True, proc_root="/proc", clock=Clock())
    ready = spawn_child(CHILD_WITH)
    try:
        assert dog.handler_installed(ready.pid) is True
        ready.send_signal(USR1)
        assert "most recent call first" in ready.stdout.readline()
        assert ready.poll() is None
    finally:
        ready.kill()
        ready.wait()
        ready.stdout.close()


@linux
def test_the_worker_entry_installs_the_handler_and_takes_it_away_again(tmp_path):
    cfg = load_config(_cfg(tmp_path))
    args = SimpleNamespace(stage="network", shard=1)
    dog = wd.Watchdog(network_minutes=20, favicon_minutes=120, ignore_limiter_outage=True, proc_root="/proc", clock=Clock())
    release = cli._install_stack_dump(args, cfg)
    try:
        assert dog.handler_installed(os.getpid())
        assert (campaign.campaign_dir(cfg) / "stacks" / "network-1.txt").is_file()
        assert not (Path(cfg.output_dir) / "run").exists()                       # nothing in a shard run directory
    finally:
        release()
    assert not dog.handler_installed(os.getpid())
    assert not (campaign.campaign_dir(cfg) / "stacks").exists()                 # an empty file and folder are removed


def test_the_entry_without_sigusr1_does_nothing(tmp_path, monkeypatch):
    monkeypatch.delattr(signal, "SIGUSR1", raising=False)
    cfg = load_config(_cfg(tmp_path))
    cli._install_stack_dump(SimpleNamespace(stage="network", shard=1), cfg)()


# ------------------------------------------------------------------------------------------------ the coordinator

class Rig:
    def __init__(self, tmp_path, cfg, *, profiles=None, freezes=None, durations=None, register=True, stacks=None):
        self.clock, self.fs = Clock(), Procfs(tmp_path / "fakeproc")
        self.profiles, self.freezes, self.starts = profiles or {}, dict(freezes or {}), []
        rig = self

        class Frozen(Cluster):
            def spawn(self, cmd, pass_fds):
                proc = super().spawn(cmd, pass_fds)
                key = (proc.stage, proc.shard)
                rig.starts.append((rig.clock.t, *key))
                frozen = rig.freezes.get(key, 0) > 0
                if frozen:
                    rig.freezes[key] -= 1
                    proc.left = 10 ** 9
                    if stacks:
                        (proc.run_dir / "raw").mkdir(parents=True, exist_ok=True)
                        (proc.run_dir / "raw" / "stacks.txt").write_text(stacks)
                if register:
                    rig.fs.add(proc.pid, **({"state": "S"} | rig.profiles.get(key, {})))
                return proc
        self.cluster = Frozen(cfg, durations=durations)

    def starts_of(self, stage, shard):
        return [t - START for t, s, i in self.starts if (s, i) == (stage, shard)]

    def sleep(self, _):
        self.clock.sleep()
        self.fs.advance(self.clock.step)


def drive(tmp_path, cfg, rig, monkeypatch, **kw):
    monkeypatch.setattr(coordinator, "_kill_tree", lambda proc: proc.kill())     # fake pids must never reach a real process
    monkeypatch.setattr(coordinator, "LIMITER_PROBE_FRESH", 0.0)
    monkeypatch.setattr(coordinator, "LIMITER_PROBE_RETRY", 0.0)
    lines = []
    result = coordinator.run_decoupled(
        cfg, config_path=tmp_path / "scale.yaml", confirm="tok", log=lines.append, spawn=rig.cluster.spawn, tick=0, sleep=rig.sleep,
        egress=lambda c: c.vantage.public_egress_ip, alive=lambda p: False, allow_per_process_limits=True,
        zmap_lock=tmp_path / "zmap.lock", clock=rig.clock, proc_root=rig.fs.root, sys_root=tmp_path / "fakesys", **kw)
    return result, lines


def make_cfg(tmp_path, shards=2, **ops):
    return load_config(_cfg(tmp_path, sample={"fraction": 0.0001, "seed": 4, "shards": shards}, operations={**LIMITS_ON, **ops}))


def stage(cfg, shard, name):
    return json.loads((campaign.campaign_dir(cfg) / "campaign.json").read_text())["shard_states"][str(shard)]["stages"][name]


def attempts_rows(cfg):
    with (campaign.campaign_dir(cfg) / "attempts.csv").open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def test_a_frozen_network_worker_is_restarted_without_using_an_attempt_and_the_counter_is_recorded(tmp_path, monkeypatch):
    cfg = make_cfg(tmp_path)
    rig = Rig(tmp_path, cfg, freezes={("network", 1): 1})
    result, lines = drive(tmp_path, cfg, rig, monkeypatch)
    st = stage(cfg, 1, "network")
    assert st["status"] == "done" and st["attempts"] == 0 and st["hang_restarts"] == 1
    assert len(rig.starts_of("network", 1)) == 2                           # exactly one restart
    assert 1200 <= rig.starts_of("network", 1)[1] - rig.starts_of("network", 1)[0] <= 1260
    assert stage(cfg, 0, "network")["attempts"] == 0 and "hang_restarts" not in stage(cfg, 0, "network")
    rows = [r for r in attempts_rows(cfg) if (r["shard"], r["stage"]) == ("1", "network")]
    assert [(r["cause_class"], r["counted"], r["hang_restarts"], r["result"]) for r in rows] == [("hang", "no", "1", "not_counted"), ("ok", "no", "1", "ok")]
    assert any("was restarted after it froze" in line for line in lines)
    proc = [p for p in rig.cluster.procs if (p.stage, p.shard) == ("network", 1)][0]
    assert proc.signals == [USR1]                                          # the worker slept in S state: one dump was asked for


def test_the_cap_turns_a_further_hang_into_an_ordinary_failed_attempt(tmp_path, monkeypatch):
    cfg = make_cfg(tmp_path)
    assert cfg.tuning.hung_stage_restarts == 3
    rig = Rig(tmp_path, cfg, freezes={("network", 1): 4})
    drive(tmp_path, cfg, rig, monkeypatch)
    st = stage(cfg, 1, "network")
    assert st["status"] == "done" and st["hang_restarts"] == 3 and st["attempts"] == 1       # the fourth hang used an attempt
    assert len(rig.starts_of("network", 1)) == 5
    rows = [r for r in attempts_rows(cfg) if (r["shard"], r["stage"]) == ("1", "network")]
    assert [r["counted"] for r in rows] == ["no", "no", "no", "yes", "no"] and rows[3]["cause_class"] == "hang" and rows[3]["result"] == "retry"


def test_a_stage_that_keeps_freezing_ends_the_campaign_after_the_cap_and_the_attempts(tmp_path, monkeypatch):
    cfg = make_cfg(tmp_path, hung_stage_restarts=1)
    rig = Rig(tmp_path, cfg, freezes={("network", 1): 99})
    result, lines = drive(tmp_path, cfg, rig, monkeypatch)
    st = stage(cfg, 1, "network")
    assert st["status"] == "failed" and st["attempts"] == 3 and st["hang_restarts"] == 1 and st["stop_reason"] == "crashed"
    assert len(rig.starts_of("network", 1)) == 4
    assert any("ended after it froze" in line for line in lines)


def test_a_cap_of_zero_counts_every_hang(tmp_path, monkeypatch):
    cfg = make_cfg(tmp_path, hung_stage_restarts=0)
    rig = Rig(tmp_path, cfg, freezes={("network", 1): 1})
    drive(tmp_path, cfg, rig, monkeypatch)
    st = stage(cfg, 1, "network")
    assert st["status"] == "done" and st["attempts"] == 1 and st.get("hang_restarts", 0) == 0


def test_a_frozen_worker_in_a_long_d_state_is_restarted_without_a_dump_request(tmp_path, monkeypatch):
    cfg = make_cfg(tmp_path)
    rig = Rig(tmp_path, cfg, freezes={("network", 1): 1}, profiles={("network", 1): {"state": "D"}})
    drive(tmp_path, cfg, rig, monkeypatch)
    first = [p for p in rig.cluster.procs if (p.stage, p.shard) == ("network", 1)][0]
    assert first.signals == []
    assert stage(cfg, 1, "network")["hang_restarts"] == 1 and stage(cfg, 1, "network")["attempts"] == 0
    assert len(rig.starts_of("network", 1)) == 2


def test_a_worker_without_the_handler_is_never_sent_sigusr1(tmp_path, monkeypatch):
    cfg = make_cfg(tmp_path)
    rig = Rig(tmp_path, cfg, freezes={("network", 1): 1}, profiles={("network", 1): {"state": "D", "handler": False}})
    drive(tmp_path, cfg, rig, monkeypatch)
    first = [p for p in rig.cluster.procs if (p.stage, p.shard) == ("network", 1)][0]
    assert first.signals == [] and stage(cfg, 1, "network")["hang_restarts"] == 1


def test_a_healthy_long_silence_gets_no_restart(tmp_path, monkeypatch):
    cfg = make_cfg(tmp_path)
    rig = Rig(tmp_path, cfg, durations={("network", 1): 1500}, profiles={("network", 1): {"busy": True}})      # 2 h with a busy processor
    drive(tmp_path, cfg, rig, monkeypatch)
    assert len(rig.starts_of("network", 1)) == 1 and stage(cfg, 1, "network").get("hang_restarts", 0) == 0


def test_without_proc_a_long_silence_gets_no_restart(tmp_path, monkeypatch):
    cfg = make_cfg(tmp_path)
    rig = Rig(tmp_path, cfg, durations={("network", 1): 1500}, register=False)       # /proc has no entry for any worker
    drive(tmp_path, cfg, rig, monkeypatch)
    assert len(rig.starts_of("network", 1)) == 1 and stage(cfg, 1, "network").get("hang_restarts", 0) == 0


def limiter_cfg(tmp_path, **ops):
    cfg = make_cfg(tmp_path, **ops)
    return dataclasses.replace(cfg, measurement=SimpleNamespace(**{**vars(cfg.measurement), "limiter_socket": str(tmp_path / "lim.sock")}))


def test_a_limiter_outage_gives_no_restart_and_the_timer_starts_again_after_it(tmp_path, monkeypatch):
    outage = (START + 60, START + 60 + 2400)
    cfg = limiter_cfg(tmp_path)
    rig = Rig(tmp_path, cfg, durations={("network", 1): 620})        # the worker finishes about ten minutes after the outage ends
    probe = lambda c: "no answer" if outage[0] <= rig.clock.t < outage[1] else None
    drive(tmp_path, cfg, rig, monkeypatch, limiter_probe=probe)
    assert len(rig.starts_of("network", 1)) == 1 and stage(cfg, 1, "network").get("hang_restarts", 0) == 0


def test_a_frozen_worker_after_a_limiter_outage_is_restarted_once_twenty_minutes_after_it(tmp_path, monkeypatch):
    outage = (START + 60, START + 60 + 2400)
    cfg = limiter_cfg(tmp_path)
    rig = Rig(tmp_path, cfg, freezes={("network", 1): 1})
    probe = lambda c: "no answer" if outage[0] <= rig.clock.t < outage[1] else None
    drive(tmp_path, cfg, rig, monkeypatch, limiter_probe=probe)
    begins = rig.starts_of("network", 1)
    assert len(begins) == 2 and begins[1] >= (outage[1] - START) + 1180
    assert stage(cfg, 1, "network")["attempts"] == 0 and stage(cfg, 1, "network")["hang_restarts"] == 1


def test_with_the_knob_off_a_limiter_outage_is_no_excuse(tmp_path, monkeypatch):
    cfg = limiter_cfg(tmp_path, hang_ignores_limiter_outage=False)
    rig = Rig(tmp_path, cfg, freezes={("network", 1): 1})
    outage = (START + 60, START + 60 + 2400)
    probe = lambda c: "no answer" if outage[0] <= rig.clock.t < outage[1] else None
    drive(tmp_path, cfg, rig, monkeypatch, limiter_probe=probe)
    assert stage(cfg, 1, "network")["hang_restarts"] == 1
    first = [r for r in attempts_rows(cfg) if (r["shard"], r["stage"]) == ("1", "network")][0]
    assert first["cause_class"] == "hang" and float(first["seconds"]) < 1300      # ended during the outage (the new start waits for the limiter)


def test_a_frozen_favicon_worker_restarts_after_two_hours_and_one_with_disk_progress_does_not(tmp_path, monkeypatch):
    cfg = make_cfg(tmp_path)
    rig = Rig(tmp_path, cfg, freezes={("favicon", 1): 1})
    drive(tmp_path, cfg, rig, monkeypatch)
    begins = rig.starts_of("favicon", 1)
    assert len(begins) == 2 and 7200 <= begins[1] - begins[0] <= 7260
    assert stage(cfg, 1, "favicon")["hang_restarts"] == 1 and stage(cfg, 1, "favicon")["attempts"] == 0
    other = tmp_path / "second"
    other.mkdir()
    cfg2 = make_cfg(other)
    rig2 = Rig(other, cfg2, durations={("favicon", 1): 2000}, profiles={("favicon", 1): {"io_moves": True}})
    drive(other, cfg2, rig2, monkeypatch)
    assert len(rig2.starts_of("favicon", 1)) == 1


def test_a_failing_check_never_reaches_the_loop(tmp_path, monkeypatch):
    cfg = make_cfg(tmp_path)
    rig = Rig(tmp_path, cfg, durations={("network", 1): 100})

    def boom(self, jobs, down=False):
        raise RuntimeError("unreadable")
    monkeypatch.setattr(wd.Watchdog, "check", boom)
    result, lines = drive(tmp_path, cfg, rig, monkeypatch)
    assert stage(cfg, 1, "favicon")["status"] == "done"
    assert sum("the hang check failed" in line for line in lines) == 1


def test_a_dump_does_not_reset_the_timer_and_the_stage_is_restarted(tmp_path):
    run = tmp_path / "run"
    (run / "raw").mkdir(parents=True)
    (run / "work").mkdir()
    stacks = run / "raw" / "stacks.txt"
    stacks.write_text("")
    clock, fs = Clock(), Procfs(tmp_path / "p")
    fs.add(100)
    dog = wd.Watchdog(network_minutes=20, favicon_minutes=120, ignore_limiter_outage=True, proc_root=fs.root, clock=clock, hz=HZ)
    jobs = {(0, "network"): (100, run, clock.t)}
    seen = []
    while clock.t - START < 4000 and "restart" not in seen:
        clock.t += wd.CHECK_SECONDS
        for v in dog.check(jobs):
            seen.append(v.action)
            if v.action == "dump":                       # what the dump does to the shard folder
                stacks.write_text("Current thread 0x1 (most recent call first):\n")
                os.utime(stacks, (clock.t + 5, clock.t + 5))
                os.utime(run / "raw", (clock.t + 5, clock.t + 5))
    assert seen == ["dump", "restart"]


def test_the_stack_file_is_not_part_of_the_run_directory_signature(tmp_path):
    (tmp_path / "raw").mkdir()
    (tmp_path / "raw" / "stacks.txt").write_text("")
    before = wd.run_dir_signature(tmp_path)
    os.utime(tmp_path / "raw" / "stacks.txt", (1, 1))
    assert wd.run_dir_signature(tmp_path) == before


def test_the_dump_of_a_hung_stage_is_copied_out_before_the_next_attempt_can_truncate_it(tmp_path, monkeypatch):
    cfg = make_cfg(tmp_path)
    rig = Rig(tmp_path, cfg, freezes={("network", 1): 1}, stacks="Current thread 0x1 (most recent call first):\n")
    drive(tmp_path, cfg, rig, monkeypatch)
    kept = campaign.campaign_dir(cfg) / "stacks" / "network-1-hang1.txt"
    assert kept.read_text().startswith("Current thread")


def test_the_cap_counts_all_stages_of_a_shard_together(tmp_path, monkeypatch):
    cfg = make_cfg(tmp_path)
    rig = Rig(tmp_path, cfg, freezes={("network", 1): 3, ("favicon", 1): 1})
    drive(tmp_path, cfg, rig, monkeypatch)
    assert stage(cfg, 1, "network")["hang_restarts"] == 3
    fav = stage(cfg, 1, "favicon")
    assert fav["status"] == "done" and fav["attempts"] == 1 and fav.get("hang_restarts", 0) == 0     # the shard's three restarts are used up


def test_a_probe_that_raises_counts_as_a_limiter_that_is_down(tmp_path, monkeypatch):
    outage = (START + 60, START + 60 + 2400)
    cfg = limiter_cfg(tmp_path)
    rig = Rig(tmp_path, cfg, freezes={("network", 1): 1})

    def probe(c):
        if outage[0] <= rig.clock.t < outage[1]:
            raise OSError("probe failed")
    drive(tmp_path, cfg, rig, monkeypatch, limiter_probe=probe)
    begins = rig.starts_of("network", 1)
    assert len(begins) == 2 and begins[1] >= (outage[1] - START) + 1180
    assert stage(cfg, 1, "network")["attempts"] == 0
