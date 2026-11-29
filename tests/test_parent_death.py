"""Children die with their parent without ``preexec_fn``: setpriv --pdeathsig, a Python stub when setpriv is missing, the argv shapes,
the long-lived forking thread and the window between fork and exec."""
import os
import shutil
import signal
import subprocess
import sys
import textwrap
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from scanner.internet import coordinator, runner
from scanner.internet.runner import ParentDeath

linux = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs Linux (prctl, /proc)")
ROOT = Path(__file__).resolve().parent.parent
SETPRIV = shutil.which("setpriv")
SH = shutil.which("sh") or "/bin/sh"
FAKE_SETPRIV = ParentDeath("setpriv", "/usr/bin/setpriv", "/bin/sh")
STUB = ParentDeath("stub")
KINDS = [pytest.param("setpriv", marks=pytest.mark.skipif(SETPRIV is None, reason="setpriv not installed")), "stub"]


def _mechanism(kind):
    return ParentDeath("setpriv", SETPRIV, SH) if kind == "setpriv" else ParentDeath("stub")


@pytest.fixture
def forced(monkeypatch):
    """Pin the mechanism of this process."""
    def pin(m):
        monkeypatch.setattr(runner, "_mechanism", m)
    return pin


def _state(pid):
    try:
        text = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return None
    return text[text.rindex(")") + 2:].split()[0]


def _dead(pid):
    return _state(pid) in (None, "Z", "X")


def _wait(cond, seconds=15.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.05)
    return cond()


def _reap(*pids):
    for pid in pids:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


# A parent process that starts a child through the helper and then waits to be killed.
PARENT = textwrap.dedent('''\
    import sys, time
    sys.path.insert(0, sys.argv[1])
    from scanner.internet import runner
    kind, sig, mode = sys.argv[2:5]
    if kind != "auto":
        runner._mechanism = runner.ParentDeath(kind, sys.argv[5] or None, sys.argv[6] or None)
    argv = ["sleep", "60"]
    if mode == "thread":
        import threading
        box = []
        t = threading.Thread(target=lambda: box.append(runner.spawn(runner.parent_death_argv(argv, sig))))
        t.start(); t.join()
        proc = box[0]
    elif mode == "plain-thread":              # the hazard: a short-lived thread forks the child itself
        import subprocess, threading
        box = []
        def fork_and_wait_until_armed():
            p = subprocess.Popen(runner.parent_death_argv(argv, sig))
            box.append(p)
            for _ in range(200):              # the signal is armed once the command runs; a thread that ends earlier is not the parent any more
                try:
                    if open("/proc/%d/cmdline" % p.pid, "rb").read().startswith(b"sleep"):
                        break
                except OSError:
                    pass
                time.sleep(0.05)
        t = threading.Thread(target=fork_and_wait_until_armed)
        t.start(); t.join()
        proc = box[0]
    else:
        proc = runner.spawn(runner.parent_death_argv(argv, sig), start_new_session=True)
    print(proc.pid, flush=True)
    time.sleep(120)
''')


def _start_parent(kind, sig, mode="main"):
    m = _mechanism(kind)
    parent = subprocess.Popen([sys.executable, "-c", PARENT, str(ROOT), kind, sig, mode, m.setpriv or "", m.sh or ""],
                              stdout=subprocess.PIPE, text=True)
    child = 0
    try:
        child = int(parent.stdout.readline())
        if mode != "plain-thread":            # armed once every layer has exec'd: the command itself is running
            assert _wait(lambda: _cmd0(child).endswith(b"sleep")), "the wrapper never reached the command"
    except BaseException:
        parent.kill()
        _reap(child)
        raise
    return parent, child


def _cmd0(pid):
    try:
        return Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")[0]
    except OSError:
        return b""


# ------------------------------------------------------------------ choosing the mechanism

def test_setpriv_is_used_when_the_probe_passes():
    calls = []

    def run(argv, **kw):
        calls.append(argv)
        return SimpleNamespace(returncode=0)
    m = runner.detect_parent_death(which=lambda n: f"/x/{n}", run=run, platform="linux")
    assert (m.kind, m.setpriv, m.sh) == ("setpriv", "/x/setpriv", "/x/sh")
    assert calls[0][:4] == ["/x/setpriv", "--pdeathsig", "KILL", "/x/sh"]            # the probe runs the same chain


@pytest.mark.parametrize("which,run", [
    (lambda n: None, None),                                                              # no setpriv on PATH
    (lambda n: "/x/sh" if n == "sh" else None, None),
    (lambda n: f"/x/{n}", lambda argv, **kw: SimpleNamespace(returncode=1)),             # an old setpriv without --pdeathsig
    (lambda n: f"/x/{n}", lambda argv, **kw: (_ for _ in ()).throw(FileNotFoundError())),
    (lambda n: f"/x/{n}", lambda argv, **kw: (_ for _ in ()).throw(subprocess.TimeoutExpired(argv, 10))),
])
def test_a_missing_or_unusable_setpriv_falls_back_to_the_stub(which, run):
    def refuse(argv, **kw):
        raise AssertionError("the probe must not run without setpriv")
    m = runner.detect_parent_death(which=which, run=run or refuse, platform="linux")
    assert m.kind == "stub"


def test_without_prctl_the_command_runs_as_it_is():
    m = runner.detect_parent_death(platform="win32")
    assert m.kind == "none" and runner.parent_death_argv(["tool", "-x"], "KILL", mechanism=m) == ["tool", "-x"]


def test_the_choice_is_made_once_and_logged_once(monkeypatch, caplog):
    monkeypatch.setattr(runner, "_mechanism", None)
    seen = []
    monkeypatch.setattr(runner, "detect_parent_death", lambda: seen.append(1) or ParentDeath("stub"))
    with caplog.at_level("INFO", logger="scanner.internet.runner"):
        first, second = runner.parent_death(), runner.parent_death()
    assert first is second and len(seen) == 1
    assert [r.getMessage() for r in caplog.records].count("parent death: python stub (setpriv missing or without --pdeathsig)") == 1


def test_an_unknown_signal_is_refused():
    with pytest.raises(ValueError):
        runner.parent_death_argv(["x"], "HUP", mechanism=STUB)


# ------------------------------------------------------------------ argv shapes

GUARD = runner._GUARD


def _wrapped(m, sig, command):
    pid = str(os.getpid())
    if m.kind == "setpriv":
        return [m.setpriv, "--pdeathsig", sig, m.sh, "-c", GUARD, pid, *command]
    return [sys.executable, "-c", runner._STUB, sig, pid, *command]


@pytest.mark.parametrize("m", [FAKE_SETPRIV, STUB], ids=["setpriv", "stub"])
def test_the_wrapper_argv(m):
    assert runner.parent_death_argv(["a", "b"], "KILL", mechanism=m) == _wrapped(m, "KILL", ["a", "b"])
    assert "77" in runner.parent_death_argv(["a"], "TERM", ppid=77, mechanism=m)


def _cfg_with_prefixes(**kw):
    knobs = SimpleNamespace(launcher_prefix_favicon=(), launcher_prefix_network=(), store_cache_mib=0, **kw)
    return SimpleNamespace(memory_knobs=knobs, exclusions_overlay_file=None)


def _worker_cmd(stage, run_dir, lock_fd=None):
    cmd = [sys.executable, "-m", "scanner.internet", "stage-worker", "--config", "c.yaml", "--stage", stage, "--shard", "1",
           "--run-dir", str(run_dir), "--parent-pid", str(os.getpid()), "--skip-pilot-check", "--confirm", "tok"]
    return cmd + (["--zmap-lock-fd", str(lock_fd)] if lock_fd is not None else [])


@pytest.mark.parametrize("m", [FAKE_SETPRIV, STUB], ids=["setpriv", "stub"])
def test_stage_argv_is_prefix_then_env_then_wrapper_then_worker(forced, m, tmp_path):
    forced(m)
    cfg = _cfg_with_prefixes()
    cfg.memory_knobs.launcher_prefix_favicon = ("systemd-run", "--scope", "--quiet")
    cfg.memory_knobs.launcher_prefix_network = ("nice", "-n", "5")
    cfg.memory_knobs.store_cache_mib = 256
    run_dir = tmp_path / "run"
    fav = coordinator.stage_command(cfg, Path("c.yaml"), "favicon", 1, run_dir, "tok")
    assert fav == ["systemd-run", "--scope", "--quiet", "env", "SCANNER_STORE_CACHE_MIB=256",
                   *_wrapped(m, "TERM", _worker_cmd("favicon", run_dir))]
    net = coordinator.stage_command(cfg, Path("c.yaml"), "network", 1, run_dir, "tok")
    assert net == ["nice", "-n", "5", *_wrapped(m, "TERM", _worker_cmd("network", run_dir))]
    zmap = coordinator.stage_command(cfg, Path("c.yaml"), "zmap", 1, run_dir, "tok", 9)
    assert zmap == _wrapped(m, "TERM", _worker_cmd("zmap", run_dir, 9))               # no prefix, no env for a sweep


@pytest.mark.parametrize("m", [FAKE_SETPRIV, STUB], ids=["setpriv", "stub"])
def test_the_archive_child_gets_the_same_rule_and_no_prefix(forced, m, tmp_path):
    forced(m)
    got = coordinator.archive_command(tmp_path / "r", tmp_path / "d", tmp_path / "res", tmp_path / "ctl", 12.0, True, True)
    plain = [sys.executable, "-m", "scanner.internet", "archive-worker", str(tmp_path / "r"), str(tmp_path / "d"), "--result",
             str(tmp_path / "res"), "--control", str(tmp_path / "ctl"), "--rate-mb-s", "12.0", "--parent-pid", str(os.getpid()),
             "--remove-source", "--require-compaction"]
    assert got == _wrapped(m, "TERM", plain)


def test_with_no_mechanism_the_stage_argv_is_the_plain_one(forced, tmp_path):
    forced(ParentDeath("none"))
    cfg = _cfg_with_prefixes()
    cfg.memory_knobs.launcher_prefix_network = ("nice",)
    assert coordinator.stage_command(cfg, Path("c.yaml"), "network", 1, tmp_path, "tok") == ["nice", *_worker_cmd("network", tmp_path)]


def test_no_module_of_the_package_uses_preexec_fn():
    """No launcher runs Python code between fork and exec; every module of the package is scanned."""
    offenders = [p.name for p in sorted((ROOT / "scanner" / "internet").glob("*.py")) if "preexec_fn" in p.read_text(encoding="utf-8")]
    assert offenders == []


def test_the_supervisor_and_the_coordinator_start_children_through_the_helper():
    from scanner.internet import supervisor
    for module in (supervisor, coordinator):
        text = Path(module.__file__).read_text(encoding="utf-8")
        assert "runner.spawn(" in text and "subprocess.Popen(" not in text


# ------------------------------------------------------------------ the spawner thread

def test_children_are_forked_from_one_long_lived_thread(forced, monkeypatch):
    forced(STUB)
    names = []
    real = subprocess.Popen

    def popen(*a, **kw):
        names.append(threading.current_thread().name)
        return real(*a, **kw)
    monkeypatch.setattr(subprocess, "Popen", popen)
    procs = []
    workers = [threading.Thread(target=lambda: procs.append(runner.spawn([sys.executable, "-c", "pass"]))) for _ in range(3)]
    for w in workers:
        w.start()
        w.join()
    procs.append(runner.spawn([sys.executable, "-c", "pass"]))
    for p in procs:
        p.wait()
    assert names == ["spawner"] * 4


def test_a_failed_launch_reaches_the_caller_and_the_thread_goes_on(forced):
    forced(STUB)
    with pytest.raises(FileNotFoundError):
        runner.spawn(["/nonexistent/tool-for-test"])
    assert runner.spawn([sys.executable, "-c", "pass"]).wait() == 0


def test_without_a_mechanism_the_caller_forks_itself(forced, monkeypatch):
    forced(ParentDeath("none"))
    names = []
    real = subprocess.Popen
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **kw: names.append(threading.current_thread().name) or real(*a, **kw))
    runner.spawn([sys.executable, "-c", "pass"]).wait()
    assert names == [threading.current_thread().name]


# ------------------------------------------------------------------ real processes

@linux
@pytest.mark.parametrize("sig", ["KILL", "TERM"])
@pytest.mark.parametrize("kind", KINDS)
def test_the_child_dies_when_its_parent_is_killed(kind, sig):
    parent, child = _start_parent(kind, sig)
    try:
        assert not _dead(child)
        parent.kill()
        parent.wait()
        assert _wait(lambda: _dead(child)), "the child outlived its parent"
    finally:
        parent.kill()
        _reap(child)


@linux
@pytest.mark.parametrize("kind", KINDS)
def test_the_child_keeps_its_own_session_and_pid(kind):
    parent, child = _start_parent(kind, "KILL")
    try:
        assert os.getsid(child) == child and os.getpgid(child) == child               # start_new_session reaches the tool itself
        assert _cmd0(child).endswith(b"sleep")                                         # every layer exec'd
    finally:
        parent.kill()
        _reap(child)


@linux
@pytest.mark.parametrize("kind", KINDS)
def test_a_child_forked_from_a_thread_that_has_exited_lives_on_and_still_dies_with_the_parent(kind):
    parent, child = _start_parent(kind, "KILL", "thread")
    try:
        time.sleep(0.7)
        assert not _dead(child), "the forking thread's exit must not kill the child"
        parent.kill()
        parent.wait()
        assert _wait(lambda: _dead(child))
    finally:
        parent.kill()
        _reap(child)


@linux
@pytest.mark.parametrize("kind", KINDS)
def test_a_child_forked_by_a_short_lived_thread_is_killed_with_it(kind):
    """Why the helper has its own thread: the kernel ties the signal to the forking thread."""
    parent, child = _start_parent(kind, "KILL", "plain-thread")
    try:
        assert _wait(lambda: _dead(child))
    finally:
        parent.kill()
        _reap(child)


# The parent is killed after the fork and before the wrapper has run: a shell that sleeps stands in for the gap between the two.
WINDOW = textwrap.dedent('''\
    import subprocess, sys, time
    sys.path.insert(0, sys.argv[1])
    from scanner.internet import runner
    kind, marker, gap = sys.argv[2], sys.argv[3], sys.argv[4]
    m = runner.ParentDeath(kind, sys.argv[5] or None, sys.argv[6] or None)
    wrapped = runner.parent_death_argv(["touch", marker], "KILL", mechanism=m)
    p = subprocess.Popen(["sh", "-c", 'sleep "$0"; exec "$@"', gap, *wrapped])
    print(p.pid, flush=True)
    time.sleep(120)
''')


@linux
@pytest.mark.parametrize("kill_parent", [False, True], ids=["parent alive: command runs", "parent died in the gap: command does not run"])
@pytest.mark.parametrize("kind", KINDS)
def test_a_parent_that_dies_between_fork_and_exec_leaves_no_running_command(kind, kill_parent, tmp_path):
    marker = tmp_path / "ran"
    m = _mechanism(kind)
    parent = subprocess.Popen([sys.executable, "-c", WINDOW, str(ROOT), kind, str(marker), "1.5", m.setpriv or "", m.sh or ""],
                              stdout=subprocess.PIPE, text=True)
    child = 0
    try:
        child = int(parent.stdout.readline())
        if kill_parent:
            parent.kill()
            parent.wait()
        assert _wait(lambda: _dead(child), 20)
        time.sleep(0.3)
        assert marker.exists() is (not kill_parent)
    finally:
        parent.kill()
        _reap(child)


# ------------------------------------------------------------------ the executor through both mechanisms

@linux
@pytest.mark.parametrize("kind", KINDS)
def test_the_executor_runs_a_tool_and_kills_its_group_through_the_wrapper(kind, forced, tmp_path):
    from tests.helpers import write_config
    from tests.test_hardening import _mx
    from scanner.internet.config import load_config
    forced(_mechanism(kind))
    cfg = load_config(write_config(tmp_path))
    ex = _mx(cfg, tmp_path)
    p = ex(["bash", "-c", "cat; echo oops >&2"], input="hello\n")
    assert p.returncode == 0 and p.stdout == "hello\n"
    tag = f"sleep 77.{40 + len(kind)}"
    t = time.monotonic()
    p = ex(["bash", "-c", f"{tag} & wait"], timeout=2)
    assert time.monotonic() - t < 15 and "hard timeout" in p.stderr
    assert _wait(lambda: subprocess.run(["pgrep", "-f", tag], capture_output=True).returncode != 0, 5)


@linux
def test_a_launch_never_fails_because_setpriv_is_absent(forced):
    """With no setpriv on PATH the detection gives the stub, and the tool still starts and reports its own exit status."""
    m = runner.detect_parent_death(which=lambda n: None if n == "setpriv" else shutil.which(n))
    assert m.kind == "stub"
    forced(m)
    p = runner.spawn(runner.parent_death_argv(["sh", "-c", "echo hi; exit 3"], "KILL"), stdout=subprocess.PIPE, text=True)
    assert p.stdout.read() == "hi\n" and p.wait() == 3


# ------------------------------------------------------------------ operations.parent_death

def _knob_cfg(tmp_path, **ops):
    from scanner.internet.config import load_config
    from tests.test_memory_limits import _cfg_with
    return load_config(_cfg_with(tmp_path, **ops))


def test_the_knob_defaults_to_auto_and_accepts_off(tmp_path):
    assert _knob_cfg(tmp_path).memory_knobs.parent_death == "auto"
    assert _knob_cfg(tmp_path, parent_death="auto").memory_knobs.parent_death == "auto"
    assert _knob_cfg(tmp_path, parent_death="off").memory_knobs.parent_death == "off"


@pytest.mark.parametrize("bad", ["on", "OFF", "", None, True, 0, ["off"]])
def test_an_invalid_knob_value_is_refused(tmp_path, bad):
    from scanner.internet.config import ConfigError
    with pytest.raises(ConfigError, match="parent_death"):
        _knob_cfg(tmp_path, parent_death=bad)


def test_the_knob_is_outside_the_checksums(tmp_path):
    from scanner.internet.config import HOST_DERIVED_KEYS, config_checksum, shared_config_checksum
    assert "parent_death" in HOST_DERIVED_KEYS["operations"]
    plain, off = _knob_cfg(tmp_path), _knob_cfg(tmp_path, parent_death="off")
    assert config_checksum(plain.raw) == config_checksum(off.raw) and shared_config_checksum(plain.raw) == shared_config_checksum(off.raw)
    assert off.checksum == plain.checksum


@pytest.mark.parametrize("m", [FAKE_SETPRIV, STUB], ids=["setpriv", "stub"])
def test_off_gives_the_plain_argv_for_every_launch(forced, m, tmp_path):
    forced(m)
    off = _knob_cfg(tmp_path, parent_death="off", launcher_prefix_network=["nice"])
    run_dir = tmp_path / "run"
    assert runner.mechanism_for(off).kind == "none" and "off" in runner.mechanism_for(off).describe()
    assert coordinator.stage_command(off, Path("c.yaml"), "network", 1, run_dir, "tok") == ["nice", *_worker_cmd("network", run_dir)]
    assert coordinator.stage_command(off, Path("c.yaml"), "zmap", 1, run_dir, "tok", 9) == _worker_cmd("zmap", run_dir, 9)
    archive = coordinator.archive_command(tmp_path / "r", tmp_path / "d", tmp_path / "res", tmp_path / "ctl", 12.0, False, False, off)
    assert archive[:4] == [sys.executable, "-m", "scanner.internet", "archive-worker"]
    on = _knob_cfg(tmp_path)
    assert coordinator.stage_command(on, Path("c.yaml"), "zmap", 1, run_dir, "tok", 9) == _wrapped(m, "TERM", _worker_cmd("zmap", run_dir, 9))


def test_the_coordinator_logs_the_mechanism_and_the_switch(forced, tmp_path):
    forced(FAKE_SETPRIV)
    assert runner.mechanism_for(_knob_cfg(tmp_path)).describe().startswith("setpriv --pdeathsig")
    assert runner.mechanism_for(_knob_cfg(tmp_path, parent_death="off")).describe() == "none (operations.parent_death is off)"


@linux
def test_off_starts_the_tool_plain_and_without_the_spawner_thread(forced, monkeypatch, tmp_path):
    from tests.test_hardening import _mx
    forced(STUB)
    seen = []
    real = subprocess.Popen

    def popen(argv, **kw):
        seen.append((list(argv), threading.current_thread().name))
        return real(argv, **kw)
    monkeypatch.setattr(subprocess, "Popen", popen)
    p = _mx(_knob_cfg(tmp_path, parent_death="off"), tmp_path)(["sh", "-c", "echo x"], input="")
    assert p.returncode == 0 and p.stdout.strip() == "x"
    assert seen[0][0][:3] == ["sh", "-c", "echo x"] and seen[0][1] != "spawner"


# ------------------------------------------------------------------ a missing tool still fails as it did

@linux
@pytest.mark.parametrize("kind", ["setpriv", "stub"])
@pytest.mark.parametrize("off", [False, True], ids=["auto", "off"])
def test_a_missing_tool_raises_file_not_found_through_the_executor(kind, off, forced, tmp_path):
    from tests.test_hardening import _mx
    if kind == "setpriv" and SETPRIV is None:
        pytest.skip("setpriv not installed")
    forced(_mechanism(kind))
    ex = _mx(_knob_cfg(tmp_path, **({"parent_death": "off"} if off else {})), tmp_path)
    with pytest.raises(FileNotFoundError):
        ex(["no-such-tool-for-test", "-x"])
