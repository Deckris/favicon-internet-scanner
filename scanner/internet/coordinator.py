"""Decoupled campaigns: ZMap, network and favicon stages of different shards run side by side.

``campaign --decoupled`` turns the campaign process into a coordinator, the only writer of ``campaign.json``. It starts
worker processes (``python -m scanner.internet stage-worker``), one per stage of a shard:

* **zmap**: sample list and ZMap sweep of a shard (``pipeline.run(stop_after_zmap=True)``). Exactly one at a time,
  machine-wide. It does not wait for downstream work, except for the look-ahead cap below: the next shard's sweep starts as soon
  as this one is done and fewer than ``lookahead_shards`` shards wait for their network stage.
* **network**: TLS, HTTP, PTR, candidates, DNS and SNI from the shard's fact store (``pipeline.run(from_zmap=True)``).
  Up to ``network_workers`` at once, on any shard whose sweep is done. It never sends a ZMap probe.
* **favicon**: ``pipeline.run_favicon_only`` on a shard whose network stages are done. Up to ``favicon_workers`` at once.

Every shard keeps one run directory for all attempts of all its stages. The shard entry in ``campaign.json`` carries a
``stages`` record per stage (status, attempts, owner pid, heartbeat, error); the shard ``status`` is derived from it and
keeps the values of the other campaign modes (``pending``, ``running``, ``zmap_done``, ``network_done``, ``complete``).

``zmap.lock`` is an advisory ``flock`` taken before each sweep starts. It is one file for the whole machine, shared by
every campaign (``zmap_lock_path``). Its file descriptor is handed to the worker, which hands it on to ZMap, so a sweep
still on the wire keeps the lock when the coordinator or the worker dies, and a restarted coordinator waits for it rather
than sending a second sweep.

A worker that exits 0 has its stage verified in the manifest. Any other exit code fails the attempt; a stage is
attempted ``MAX_ATTEMPTS`` times. ``EXIT_RECYCLE`` asks for a fresh process without counting an attempt. ``EXIT_LIMITER`` (the
limiter daemon stayed unreachable for longer than a worker waits) does not count either: the stage is parked for a cooldown
(``LIMITER_COOLDOWNS``), at most ``MAX_LIMITER_PARKS`` times, and no stage starts while the daemon does not answer a probe. A stage whose
worker is gone without a record of its end (the coordinator died, or was stopped) returns to pending with the same attempt
and continues in place from the units already committed to the shard's fact store. A stage that failed stays failed across
restarts of the coordinator, with its attempt count; only ``retry_failed`` (``--retry-failed``) gives it fresh attempts.

A network or favicon stage that shows no sign of life for long (``watchdog.py``, knobs ``network_hang_minutes``, ``favicon_hang_minutes``,
``hang_ignores_limiter_outage``) is ended and started again without using an attempt, ``hung_stage_restarts`` times per shard
(the sum of ``hang_restarts`` over its stage records); a hang after that is an ordinary failed attempt.
The hang timeouts default to 0, which switches the watchdog off.

A worker that the system ended with signal 9 (return code -9, as after a memory-limit kill) is also started again without using an attempt,
``memory_kill_restarts`` times per shard (default 0: no free restart; the sum of ``memory_restarts`` over its stage records); after that a -9 is an ordinary failed
attempt. Signal 9 cannot be told from a manual kill, so every such restart is counted, logged and recorded with the cause ``memory``.
Not mapped: a worker the coordinator is stopping, a worker the watchdog ended, and every other signal (including -15 and -10).

Every start (sweep, network stage, favicon stage) passes the free-space gate first (``campaign.SpaceGate``, floor ``operations.min_free_gb``,
default 0, which switches it off). The floor is the one that counts for the disk holding the active shards: the output root. It is a
start gate for the decoupled coordinator only. ``operations.min_free_gb_between_shards`` stays what it was, the older floor checked before a
sweep starts (and by the sequential and overlapped campaigns); when it is set, a sweep must pass both checks, so the larger requirement
wins. ``operations.min_free_mib`` is neither: it stops a stage that is already running when the disk is nearly full, far below the floor.
The gate reserves by phase estimates minus the bytes a shard already holds (``config.SPACE_*_GB``) and leaves room for the later stages of
the shard it starts (the anti-stall rule, see ``campaign.SpaceGate``). A start that is refused stays pending and uses no attempt; the
refusal is a ``pause`` row in ``decisions.csv`` and a log line, and the matching ``resume`` row follows when starts are admitted again.
With ``--archive-to`` a separate child process (``archive-worker``, ``archive.run_worker``) copies finished shards to the archive disk,
oldest first and one at a time, reads the copy back, renames it into place and only then removes the shard from the active disk; the
coordinator loop never copies, reads back or measures anything for it. The child is started through the same ``spawn`` helper as the stage
workers (own session, death signal tied to the coordinator). It runs at the lowest CPU priority and with its transfers bounded to
``operations.archive_mb_per_s`` (``ionice`` classes act only under the BFQ scheduler, so they cannot be relied on); when the free space of the
disk of the active shards falls below ``min_free_gb`` plus ``operations.archive_escalate_gb``, or every stage is done, the coordinator
writes ``archive/control.json`` and the child runs at normal priority without the bound. The coordinator owns the campaign state: when
the child ends it reads ``archive/result.json`` and writes ``archived_to`` itself, together with the ``moves.csv`` row (real bytes
and seconds). A child that fails (exit code, a copy that does not verify, a full destination) is an archive fault: every start is
held (reason ``archive_failed``) until a retry, every ``ARCHIVE_RETRY_SECONDS``, works; running stages are never interrupted by a pause.
A coordinator that starts and finds a child of an earlier coordinator still running ends it and repeats the shard (the partial copy is
reused, file by file, after it has been read back). With nothing running, nothing to export and the floor still holding the next start
back, the campaign ends resumable with reason ``disk``.

ZMap look-ahead (``operations.lookahead_shards``, K; default 0, 0 or less means no cap). A shard *waits for its network stage* when its
sweep is done, its network stage is pending (not running, not done) and none of its stages has failed (``campaign.waiting_for_network``).
A new sweep starts only while fewer than K shards wait; the sweep that is running does not count, so at most K shards wait at once. A
shard that failed, or that is still sweeping or already in its network stage, is not counted. The cap only delays the next start: the shards
are disjoint slices of one seeded permutation swept in index order, so the order of sweeps and what each one sweeps is the same with or
without it. The hold is not the ``DRAIN`` file and not a space hold: it never ends the loop and never halts the campaign with
reason ``disk`` or counts as an archive fault. The loop keeps polling workers, starting network and favicon stages and writing
state while it holds, and it ends only when the campaign is done (the waiting shards are what release the cap, so it cannot hold
forever). The hold is a ``pause`` row with reason ``lookahead`` in ``decisions.csv`` and a matching ``resume`` row, and ``lookahead_gate`` in
``campaign.json``. Every stage record keeps ``first_started_at`` (the first start of the stage) next to ``started_at`` (the latest attempt)
and ``finished_at``; ``attempts.csv`` has the start and end of every attempt.

Memory limits (each part has its own switch). ``operations.favicon_fetch_max`` (default 0 = no cap) bounds the favicon stages
that are in their fetch phase at once, while ``favicon_workers`` still bounds the stages that run. The worker reports its phase in the marker file
``work/.phase/phase.json`` (``phase`` is ``startup``, ``fetch`` or ``writeout``, ``t`` the epoch time of the write; see ``phase``). When that file
exists, parses and is not older than the start of this attempt, a stage counts as fetching exactly when its phase is ``fetch``, however long its
log stays silent; a stage that has left ``fetch`` and is back in it counts again. A marker older than the attempt is a leftover of an earlier one and
is ignored. The cap covers the lookups only; the memory of start-up and write-out is bounded by the RAM check and the store cache. When there is no
usable marker (missing, unreadable, malformed or from an earlier attempt) the inference applies, unchanged: the
coordinator watches the one file the stage already writes, ``raw/favicon_records.jsonl``, and a favicon stage counts as fetching from its
start until its record log has grown at least once in this attempt and has then not grown for ``campaign.FETCH_IDLE_SECONDS``. A start the cap
refuses stays pending (counter ``fetch_deferrals``). Before a favicon stage starts, ``SpaceGate.admit`` also checks RAM (``operations.fetch_min_available_gb``,
default 0 = off): the lowest MemAvailable of the last 10 minutes, read from ``/proc/meminfo`` on the injected clock, must reach it. A refusal is the
hold reason ``ram``: a pause row and a matching resume row in ``decisions.csv``, the counters in ``memory_gate`` of ``campaign.json``; it never halts the
campaign, uses no attempt and is not an archive fault. With nothing of ours running and the RAM still low after ``campaign.RAM_ALERT_SECONDS`` an ALERT line
is written and the hold goes on; an unreadable meminfo gives no hold (logged once). ``operations.store_cache_mib`` is handed to favicon stages as
``SCANNER_STORE_CACHE_MIB``, and ``operations.launcher_prefix_favicon`` and ``launcher_prefix_network`` put a command (for example ``systemd-run``) in front of a stage
worker; both are applied in ``launcher_argv``, called by ``stage_command``, the one place where the argv of a stage is built. The archive process never gets either.

A ZMap sweep unit that is lost after the zmap stage was marked done (missing from the fact store, or reported by the network
worker with ``EXIT_ZMAP_MISSING``) sends the shard back to a pending zmap stage. The sweep then repeats only the missing
units, because the finished ones are kept in the store. Such a return is counted in ``resweeps`` and capped at ``max_attempts``.
"""
from __future__ import annotations

import contextlib
from dataclasses import replace
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

from scanner.internet import campaign
from scanner.internet import measure as measure_mod
from scanner.internet import outputs
from scanner.internet import phase as phase_mod
from scanner.internet import preflight as pre
from scanner.internet import resume as resume_mod
from scanner.internet import runner
from scanner.internet import watchdog as watchdog_mod
from scanner.internet.config import ARCHIVE_ALERT_FAILURES, ARCHIVE_RETRY_SECONDS

try:
    import fcntl
except ImportError:             # Windows: no machine-wide lock; the coordinator itself still runs one sweep at a time
    fcntl = None                # type: ignore[assignment]

STAGES = ("zmap", "network", "favicon")
MAX_ATTEMPTS = 3
MAX_STALLS = 10                 # stalled stages continued in place per stage before they count as failed (a stall is not an attempt; a long stage may stall several times)
EXIT_STOPPED = 5                # stage-worker: the stage ended without finishing (stalled, killed, interrupted)
DEFAULT_NETWORK_WORKERS = 2
DEFAULT_FAVICON_WORKERS = 3
EXIT_REFUSED = 2                # stage-worker: configuration, approval or preflight refusal; never retried
EXIT_ZMAP_MISSING = 76          # stage-worker (network): sweep units of the fact store are missing; the shard goes back to the zmap stage
EXIT_RECYCLE = 75               # stage-worker: "start me again in a fresh process" (e.g. memory ceiling); restarted without counting an attempt
EXIT_LIMITER = 77               # stage-worker: unfinished, and every failure was the limiter daemon being unreachable; parked, not counted
LIMITER_COOLDOWNS = (30, 60, 120, 300, 600)     # seconds a parked stage waits; the last value repeats
MAX_LIMITER_PARKS = 20          # parks of one stage before the next one counts as an ordinary failed attempt
LIMITER_START_WAIT = 120.0      # how long a stage worker waits for the daemon at its start
LIMITER_OUTAGE_LIMIT = 600.0    # how long a running worker waits for the daemon before it gives the stage up
LIMITER_PROBE_TIMEOUT = 2.0
LIMITER_PROBE_RETRY = 5.0       # a failed probe is not repeated sooner than this
LIMITER_PROBE_FRESH = 2.0       # an answered probe is reused for this long
LIMITER_PROBE_LOG = 60.0        # a failing probe is logged this often
LIMITER_PROBE_ALERT = 600.0     # a probe that has failed this long with nothing running raises an alert
LOCK_NAME = "zmap.lock"
LOCK_ENV = "SCANNER_ZMAP_LOCK"
RUN_DIR = Path("/run/scanner")
HEARTBEAT_SECONDS = 60.0              # stage heartbeats and the periodic write of campaign.json; events write at once
EGRESS_UNKNOWN_LIMIT = 3        # consecutive failed egress lookups tolerated before a sweep start is given up on
STOP_GRACE_SECONDS = 120.0
FETCH_POLL_SECONDS = 10.0             # the record log of a running favicon stage is looked at this often at most
ARCHIVE_DIR = "archive"               # in the campaign directory: worker.json, control.json, result.json of the archive child
ARCHIVE_FILE_MIN_KIB_DEFAULT = 64.0     # operations.archive_file_min_kib default; the worker is told only when the knob differs
ARCHIVE_ESCALATE_RELAX_GB = 10.0      # the child goes back to low priority only when the free space is this much above the line that escalated it


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _stamped_print(text: str) -> None:
    """Default coordinator log: one line with an ISO UTC time in front, flushed at once."""
    print(f"{datetime.now(UTC).isoformat(timespec='seconds')} {text}", flush=True)


def available() -> bool:
    return fcntl is not None


def run_id_for(cfg: Any, i: int) -> str:
    """One run directory per shard, reused by every attempt of every stage."""
    return f"scanner-{cfg.run_label}-{cfg.checksum[:8]}-s{i:03d}of{cfg.shards:03d}"


def _env_seconds(name: str, default: float) -> float:
    try:
        return float(os.environ[name])
    except (KeyError, ValueError):
        return default


def limiter_budget_seconds(start_wait: float = LIMITER_START_WAIT, outage_limit: float = LIMITER_OUTAGE_LIMIT,
                           cooldown: float = max(LIMITER_COOLDOWNS)) -> float:
    """The longest a shard can be held up by the limiter in one go: the start wait, the outage limit and the longest cooldown."""
    return float(start_wait) + float(outage_limit) + float(cooldown)


def limiter_budget_problem(cfg: Any) -> str | None:
    """A note when ``limiter_budget_seconds`` is not below ``operations.stall_minutes``: a shard held for the limiter would
    then look stalled to the stall rule and to a watchdog that goes by output. None when it fits or the rule is off."""
    minutes = getattr(cfg, "stall_minutes", None)
    if minutes is None:
        minutes = getattr(getattr(cfg, "operations", None), "stall_minutes", 0)
    minutes = minutes or 0
    if minutes <= 0:
        return None
    budget = limiter_budget_seconds(_env_seconds("SCANNER_LIMITER_START_WAIT", LIMITER_START_WAIT),
                                    _env_seconds("SCANNER_LIMITER_OUTAGE_LIMIT", LIMITER_OUTAGE_LIMIT))
    if budget < minutes * 60:
        return None
    return (f"a limiter outage can hold a shard for up to {budget:.0f} s (start wait, outage limit and longest cooldown), "
            f"which is not below operations.stall_minutes ({minutes} min = {minutes * 60} s); raise stall_minutes or lower "
            "SCANNER_LIMITER_OUTAGE_LIMIT")


def limiter_socket_of(cfg: Any) -> str | None:
    """The limiter daemon's socket as the stage workers resolve it: the configuration first, then the environment."""
    return getattr(getattr(cfg, "measurement", None), "limiter_socket", None) or os.environ.get("SCANNER_LIMITER_SOCKET") or None


def probe_limiter(cfg: Any, timeout: float = LIMITER_PROBE_TIMEOUT) -> str | None:
    """None when the daemon answers a ``hello`` and a ``ping`` within ``timeout`` seconds on a connection of its own;
    otherwise what went wrong. A daemon that refuses this configuration for good does answer: the stage reports that itself."""
    import socket
    from scanner.internet import limiterd as proto
    path = limiter_socket_of(cfg)
    if not path:
        return None
    if not hasattr(socket, "AF_UNIX"):
        return "Unix domain sockets are not available"
    m = cfg.measurement
    deadline = time.monotonic() + timeout

    def take(s: Any, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            s.settimeout(max(deadline - time.monotonic(), 0.05))
            chunk = s.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("connection closed")
            buf += chunk
        return buf

    def exchange(s: Any, message: dict[str, Any]) -> dict[str, Any]:
        s.settimeout(max(deadline - time.monotonic(), 0.05))
        s.sendall(proto.pack_frame(message))
        return proto.decode_frame(take(s, proto.unpack_length(take(s, 4))))

    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.settimeout(timeout)
        s.connect(str(path))
        hello = exchange(s, {"op": "hello", "protocol": proto.PROTOCOL, "cap": m.max_connections_per_subnet,
                             "gap": m.min_seconds_between_probes_per_ip, "client": f"probe-{os.getpid()}-{os.urandom(6).hex()}",
                             "held": {}, "busy": [], "recent": {}})
        if not hello.get("ok"):
            return None if hello.get("fatal") else f"the daemon answered: {hello.get('error', 'refused')}"
        if not exchange(s, {"op": "ping"}).get("ok"):
            return "the daemon did not answer a ping"
        with contextlib.suppress(OSError, ValueError):
            exchange(s, {"op": "goodbye"})
        return None
    except (OSError, ValueError) as exc:
        return f"{type(exc).__name__}: {exc}"
    finally:
        s.close()


def _fresh_stage() -> dict[str, Any]:
    return {"status": "pending", "attempts": 0, "owner_pid": None, "started_at": None, "heartbeat": None, "finished_at": None, "error": None}


def _done_stage() -> dict[str, Any]:
    return {**_fresh_stage(), "status": "done", "finished_at": _now()}


def derive_status(stages: dict[str, dict[str, Any]]) -> str:
    if stages["favicon"]["status"] == "done":
        return "complete"
    if stages["network"]["status"] == "done":
        return "network_done"
    if stages["zmap"]["status"] == "done":
        return "zmap_done"
    if any(s["status"] == "running" for s in stages.values()):
        return "running"
    return "pending"


def _stalls_of(st: dict[str, Any]) -> int:
    """How many stalls of this stage were continued so far; anything but a whole number of at least 0 reads as none."""
    n = st.get("stalls", 0)
    return n if isinstance(n, int) and not isinstance(n, bool) and n >= 0 else 0


def stage_done_in(stage: str, manifest: dict[str, Any]) -> bool:
    """Does the shard's manifest say that ``stage`` finished? Later stages imply the earlier ones."""
    if manifest.get("complete"):
        return True
    if stage == "favicon":
        return False
    if manifest.get("network_done"):
        return True
    return stage == "zmap" and bool(manifest.get("zmap_done"))


def _entry_for(cfg: Any, i: int, entry: dict[str, Any] | None) -> dict[str, Any]:
    """The decoupled form of shard ``i``'s entry; entries written by the other campaign modes are carried over."""
    if entry is not None and "stages" in entry:
        entry["stages"] = {**{s: _fresh_stage() for s in STAGES}, **entry["stages"]}
        return entry
    entry = entry or {"status": "pending", "attempts": 0}
    old_dir = Path(entry["run_dir"]) if entry.get("run_dir") else (Path(cfg.output_dir) / entry["run_id"] if entry.get("run_id") else None)
    stages = {s: _fresh_stage() for s in STAGES}
    prior = None
    if entry.get("status") not in ("complete", "network_done") and entry.get("attempts", 0) == 0:
        prior = campaign._prior_complete(cfg, i)             # a finished run the state file does not know about is not probed again
    if entry.get("status") == "complete" or prior is not None:
        stages = {s: _done_stage() for s in STAGES}
        old_dir = old_dir if entry.get("status") == "complete" and old_dir is not None else prior
    elif entry.get("status") == "network_done" and old_dir is not None and campaign._network_done(old_dir):
        stages["zmap"], stages["network"] = _done_stage(), _done_stage()
    if all(s["status"] == "pending" for s in stages.values()):
        return {"status": "pending", "run_id": run_id_for(cfg, i), "run_dir": str(Path(cfg.output_dir) / run_id_for(cfg, i)), "stages": stages}
    out = {k: v for k, v in entry.items() if k not in ("stages", "attempts")}
    out.update(run_id=old_dir.name, run_dir=str(old_dir), stages=stages)
    return out


def stage_command(cfg: Any, config_path: Path, stage: str, shard: int, run_dir: Path, confirm: str | None,
                  zmap_lock_fd: int | None = None, extra_args: tuple[str, ...] = ()) -> list[str]:
    cmd = [sys.executable, "-m", "scanner.internet", "stage-worker", "--config", str(config_path), "--stage", stage,
           "--shard", str(shard), "--run-dir", str(run_dir), "--parent-pid", str(os.getpid()),
           "--skip-pilot-check"]                            # the coordinator has applied the pilot rule once for the campaign
    if confirm is not None:
        cmd += ["--confirm", confirm]
    if zmap_lock_fd is not None:
        cmd += ["--zmap-lock-fd", str(zmap_lock_fd)]
    overlay = getattr(cfg, "exclusions_overlay_file", None)
    if overlay:                                             # a command-line overlay is not in the config file the worker loads
        cmd += ["--exclusions-overlay", str(overlay)]
    return launcher_argv(cfg, stage, cmd + list(extra_args))


def launcher_argv(cfg: Any, stage: str, cmd: list[str]) -> list[str]:
    """The argv a stage is started with: the worker command behind its launcher prefix and, for a favicon stage, the cache setting.

    This is the one place where a stage's argv is wrapped. ``operations.launcher_prefix_<stage>`` (network, favicon) goes first; then
    ``env SCANNER_STORE_CACHE_MIB=<n>`` for a favicon stage when ``operations.store_cache_mib`` is above 0. Both are plain argv words that end in
    an exec of the worker, so the pid the coordinator holds stays the worker's own (a launcher that does not exec, such as a service
    that runs the worker elsewhere, is not supported). A ZMap sweep and the archive process are never wrapped by the prefix or the cache setting.

    The parent-death wrapper (``runner.parent_death_argv``, signal TERM) is the innermost layer, directly in front of the worker, for
    every stage: prefix, then ``env``, then ``setpriv ... sh -c <guard> <coordinator pid>`` (or the Python stub), then the worker. It
    sits after the prefix so that it arms the signal on the process that really becomes the worker (a scope or priority prefix
    that execs keeps the pid and the parent), and its guard compares the parent pid with this process's pid, so a prefix that forks
    makes the launch fail loudly with exit code 70 instead of leaving a worker without protection."""
    knobs = getattr(cfg, "memory_knobs", None)
    guarded = runner.parent_death_argv(cmd, "TERM", mechanism=runner.mechanism_for(cfg))
    if knobs is None or stage not in ("network", "favicon"):
        return guarded
    prefix = list(getattr(knobs, f"launcher_prefix_{stage}", ()) or ())
    cache = int(getattr(knobs, "store_cache_mib", 0) or 0)
    env = ["env", f"SCANNER_STORE_CACHE_MIB={cache}"] if stage == "favicon" and cache > 0 else []
    return [*prefix, *env, *guarded]


def record_log_signature(run_dir: Path) -> tuple[int, int] | None:
    """Size and modification time of the favicon record log of a shard, or None when there is none yet. One ``stat``."""
    try:
        st = (run_dir / "raw" / "favicon_records.jsonl").stat()
    except OSError:
        return None
    return st.st_size, st.st_mtime_ns


def archive_command(run_dir: Path, dest: Path, result: Path, control: Path, rate_mb_per_s: float, remove_source: bool,
                    require_compaction: bool = False, cfg: Any = None, file_min_kib: float | None = None) -> list[str]:
    cmd = [sys.executable, "-m", "scanner.internet", "archive-worker", str(run_dir), str(dest), "--result", str(result),
           "--control", str(control), "--rate-mb-s", repr(float(rate_mb_per_s)), "--parent-pid", str(os.getpid())]
    cmd += (["--remove-source"] if remove_source else []) + (["--require-compaction"] if require_compaction else [])
    cmd += ["--file-min-kib", repr(float(file_min_kib))] if file_min_kib is not None else []
    return runner.parent_death_argv(cmd, "TERM", mechanism=runner.mechanism_for(cfg))


def _spawn_process(cmd: list[str], pass_fds: tuple[int, ...]) -> subprocess.Popen:
    kw: dict[str, Any] = {}
    if pass_fds:
        kw["pass_fds"] = pass_fds
    if os.name == "posix":
        kw["start_new_session"] = True                      # its own group, so an escalation reaches the worker and what it started
    return runner.spawn(cmd, mechanism=runner.mechanism_for(None), **kw)                          # cmd already starts with the parent-death wrapper (launcher_argv, archive_command)


def pid_alive(pid: int | None) -> bool:
    if not pid or pid <= 0:
        return False
    try:
        campaign._check_alive(pid)
    except PermissionError:
        return True
    except (ProcessLookupError, OSError):
        return False
    return True


def process_identity(pid: int | None) -> dict[str, str] | None:
    """Start time of ``pid`` (field 22 of ``/proc/<pid>/stat``) and the boot id; ``None`` where /proc does not give them.
    A pid recorded before a reboot, or reused since, has another identity."""
    if not pid or pid <= 0:
        return None
    try:
        stat = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace")
        boot = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="utf-8").strip()
        start = stat[stat.rindex(")") + 2:].split()[19]      # field 22; the fields before it include the parenthesised name
    except (OSError, ValueError, IndexError):
        return None
    return {"owner_start": start, "owner_boot": boot}


def owner_alive(st: dict[str, Any], alive: Callable[[int | None], bool]) -> bool:
    """Is the process that ``st`` records still the same one? A different start time or boot id means the pid was reused."""
    pid = st.get("owner_pid")
    if not alive(pid):
        return False
    now = process_identity(pid)
    if now is None:
        return True
    for key in ("owner_start", "owner_boot"):
        if st.get(key) and st[key] != now[key]:
            return False
    return True


def _descendants(pid: int) -> list[int]:
    """All live descendants of ``pid`` (Linux /proc); empty elsewhere."""
    children: dict[int, list[int]] = {}
    try:
        names = os.listdir("/proc")
    except OSError:
        return []
    for name in names:
        if not name.isdigit():
            continue
        try:
            stat = Path(f"/proc/{name}/stat").read_text(encoding="utf-8", errors="replace")
            ppid = int(stat[stat.rindex(")") + 2:].split()[1])
        except (OSError, ValueError, IndexError):
            continue
        children.setdefault(ppid, []).append(int(name))
    out, todo = [], [pid]
    while todo:
        for child in children.get(todo.pop(), []):
            out.append(child)
            todo.append(child)
    return out


def _kill_tree(proc: Any) -> None:
    """SIGKILL a worker, its process group and everything it started, ZMap included (it runs in a session of its own and
    clears its death signal, so it would keep sending after a plain kill of the worker)."""
    pid = getattr(proc, "pid", None)
    if os.name == "posix" and isinstance(pid, int) and pid > 1:
        pids = [pid, *_descendants(pid)]
        groups = set()
        for p in pids:
            with contextlib.suppress(OSError):
                groups.add(os.getpgid(p))
        groups.discard(os.getpgrp())                        # never the coordinator's own group
        for g in groups:
            with contextlib.suppress(OSError):
                os.killpg(g, signal.SIGKILL)
        for p in pids:
            with contextlib.suppress(OSError):
                os.kill(p, signal.SIGKILL)
    with contextlib.suppress(OSError):
        proc.kill()


def zmap_lock_path(cfg: Any, explicit: Path | str | None = None) -> Path:
    """The one ``zmap.lock`` of this machine: ``explicit`` (``--zmap-lock-file``), else ``$SCANNER_ZMAP_LOCK``, else
    ``/run/scanner/zmap.lock`` when that directory is writable, else ``zmap.lock`` in the output root."""
    chosen = explicit or os.environ.get(LOCK_ENV)
    if chosen:
        return Path(chosen)
    if RUN_DIR.is_dir() and os.access(RUN_DIR, os.W_OK):
        return RUN_DIR / LOCK_NAME
    return Path(cfg.output_dir) / LOCK_NAME


def limiter_refusal(cfg: Any, network_workers: int, favicon_workers: int, allow: bool) -> str | None:
    """Several target-facing workers each enforce the per-network cap and the per-address pause for themselves unless a
    limiter daemon is shared; together they would exceed both."""
    if allow or network_workers + favicon_workers <= 1:
        return None
    if os.environ.get("SCANNER_LIMITER_SOCKET") or getattr(cfg.measurement, "limiter_socket", None):
        return None
    return (f"{network_workers} network and {favicon_workers} favicon workers would each apply the per-network cap and the "
            "per-address pause on their own. Start the limiter daemon and pass --limiter-socket (or set "
            "SCANNER_LIMITER_SOCKET or measurement.limiter_socket), or pass --allow-per-process-limits on purpose")


def _try_zmap_lock(path: Path) -> int | None | bool:
    """A file descriptor holding the ZMap lock file ``path``; ``None`` where there are no file locks; ``False`` when another sweep holds it."""
    if fcntl is None:
        return None
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        return False
    os.set_inheritable(fd, True)
    return fd


class _Job:
    def __init__(self, shard: int, stage: str, proc: Any) -> None:
        self.shard, self.stage, self.proc, self.started = shard, stage, proc, time.monotonic()
        self.born = 0.0             # injected clock at the start; the watchdog's idle timer begins here
        self.hung = False           # the watchdog has ended this worker as hung


def run_decoupled(cfg: Any, *, config_path: Path, confirm: str | None = None, log: Callable[[str], None] = _stamped_print,
                  network_workers: int = DEFAULT_NETWORK_WORKERS, favicon_workers: int = DEFAULT_FAVICON_WORKERS,
                  shards_from: int = 0, shards_to: int | None = None, archive: Any = None,
                  spawn: Callable[[list[str], tuple[int, ...]], Any] | None = None, tick: float = 1.0,
                  sleep: Callable[[float], None] = time.sleep, alive: Callable[[int | None], bool] = pid_alive,
                  egress: Callable[[Any], str | None] | None = None, max_attempts: int = MAX_ATTEMPTS,
                  retry_failed: bool = False, zmap_lock: Path | str | None = None, worker_args: tuple[str, ...] = (),
                  allow_per_process_limits: bool = False, skip_failed: bool = False,
                  limiter_probe: Callable[[Any], str | None] | None = None,
                  clock: Callable[[], float] = time.time, proc_root: Path | str = "/proc",
                  sys_root: Path | str = "/sys", disk_usage: Callable[[Any], Any] = shutil.disk_usage,
                  size_of: Callable[[Any], int] = outputs.tree_bytes) -> dict[str, Any]:
    """Run the campaign with decoupled stages; returns the same result record as the other campaign modes.

    ``retry_failed`` gives stages that failed in an earlier run fresh attempts (and a fresh count of limiter parks); without it
    they stay failed and the campaign ends at once. ``skip_failed`` lets the other shards go on when a stage fails for good: the
    failure is listed, the campaign ends when nothing else can run and reports the failed stages. ``limiter_probe(cfg)``
    (``probe_limiter`` from the command line; none by default) returns None when the limiter daemon answers and is only asked
    when a limiter socket is configured and ``clock`` is the wall clock behind ``not_before``. ``worker_args`` are command-line
    options handed to every stage worker."""
    if network_workers < 1 or favicon_workers < 1:
        raise ValueError("--network-workers and --favicon-workers must be at least 1")
    refusal = limiter_refusal(cfg, network_workers, favicon_workers, allow_per_process_limits)
    if refusal:
        raise ValueError(refusal)
    span = campaign.shard_span(cfg, shards_from, shards_to)
    lock = campaign._acquire_lock(cfg)
    try:
        return _coordinate(cfg, span, Path(config_path), confirm, log, network_workers, favicon_workers, archive,
                           spawn or _spawn_process, tick, sleep, alive, egress or (lambda c: pre.current_egress(c)), max_attempts,
                           retry_failed, zmap_lock_path(cfg, zmap_lock), tuple(worker_args), skip_failed, limiter_probe, clock,
                           proc_root, sys_root, disk_usage, size_of)
    finally:
        lock.unlink(missing_ok=True)


def end_old_archive_worker(adir: Path, alive: Callable[[int | None], bool], sleep: Callable[[float], None], log: Callable[[str], None],
                           meas: Any) -> None:
    """A coordinator that starts may find the archive child of an earlier one still running (the death signal did not arrive, or
    the platform has none). Policy: end it and repeat the shard. A copy is cheap to resume (a file that is already in the partial
    directory is kept only after it was read back and matched), while adopting a child would mean trusting a process that no
    longer reports to anyone. The record, control and result files of the child are removed either way."""
    record_file = adir / "worker.json"
    try:
        record = json.loads(record_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        record = None
    if isinstance(record, dict) and owner_alive(record, alive):
        pid = record.get("owner_pid")
        log(f"[coordinator] the archive process {pid} of an earlier coordinator is still running (shard {record.get('shard')}); "
            "ending it, the copy is repeated")
        _kill_tree(SimpleNamespace(pid=pid, kill=lambda: None))
        for _ in range(100):
            if not alive(pid):
                break
            sleep(0.1)
        else:
            raise campaign.CampaignLocked(f"archive process {pid} of an earlier coordinator did not end")
        meas.decision(record.get("shard"), None, "archive_killed", "an archive process of an earlier coordinator was ended", pid=pid)
    for name in ("worker.json", "control.json", "result.json"):
        (adir / name).unlink(missing_ok=True)


def _coordinate(cfg: Any, span: range, config_path: Path, confirm: str | None, log: Callable[[str], None], n_workers: int, f_workers: int,
                archive: Any, spawn: Callable[[list[str], tuple[int, ...]], Any], tick: float, sleep: Callable[[float], None],
                alive: Callable[[int | None], bool], egress: Callable[[Any], str | None], max_attempts: int,
                retry_failed: bool, lock_path: Path, worker_args: tuple[str, ...], skip_failed: bool = False,
                limiter_probe: Callable[[Any], str | None] | None = None, clock: Callable[[], float] = time.time,
                proc_root: Path | str = "/proc", sys_root: Path | str = "/sys", disk_usage: Callable[[Any], Any] = shutil.disk_usage,
                size_of: Callable[[Any], int] = outputs.tree_bytes) -> dict[str, Any]:
    cdir = campaign.campaign_dir(cfg)
    cdir.mkdir(parents=True, exist_ok=True)
    path = cdir / "campaign.json"
    state = campaign.load_state(cfg)
    log(f"[coordinator] parent death: {runner.mechanism_for(cfg).describe()}")
    if limiter_socket_of(cfg) and (problem := limiter_budget_problem(cfg)):
        log(f"[coordinator] WARNING: {problem}")
    state["decoupled"] = {"network_workers": n_workers, "favicon_workers": f_workers, "max_attempts": max_attempts}
    shards: dict[int, dict[str, Any]] = {}
    for i in span:
        entry = state["shard_states"][str(i)] = _entry_for(cfg, i, state["shard_states"].get(str(i)))
        shards[i] = entry
    # resume: a stage left running by a coordinator that is gone returns to pending, same attempt
    halted: dict[str, Any] | None = None          # a stage failed for good: running children finish, nothing starts
    skipped_failed: list[dict[str, Any]] = []     # with skip_failed: the stages that failed for good while the others went on
    orphans: list[tuple[int, str, int]] = []      # stages left running by an earlier coordinator: attempts whose end was never seen
    for i, entry in shards.items():
        for name, st in entry["stages"].items():
            if st["status"] == "failed":
                if retry_failed:
                    log(f"[coordinator] shard {i + 1}/{cfg.shards} {name}: failed earlier ({st.get('error')}); trying again with fresh attempts")
                    st.update(status="pending", attempts=0, stalls=0, owner_pid=None, stop_reason=None, limiter_parks=0, not_before=None, hang_restarts=0, memory_restarts=0)
                elif skip_failed and st.get("stop_reason") in (None, "crashed"):
                    skipped_failed.append({"shard": i, "stage": name, "detail": str(st.get("error"))})
                    log(f"[coordinator] shard {i + 1}/{cfg.shards} {name}: failed earlier ({st.get('error')}); skipped, the other shards go on")
                elif halted is None:
                    halted = {"shard": i, "reason": st.get("stop_reason") or "crashed", "stage": name,
                              "detail": f"{name} of shard {i} failed earlier ({st.get('error')}); pass --retry-failed to try it again"}
                    log(f"[coordinator] shard {i + 1}/{cfg.shards} {name}: failed earlier ({st.get('error')}); not trying again without --retry-failed")
            if st.get("not_before"):          # a clock set back must not stretch a cooldown
                st["not_before"] = min(st["not_before"], clock() + max(LIMITER_COOLDOWNS))
            if st["status"] != "running":
                continue
            if owner_alive(st, alive):
                raise campaign.CampaignLocked(f"stage worker {st['owner_pid']} ({name} of shard {i}) from an earlier coordinator is still running")
            orphans.append((i, name, st["attempts"] + 1))
            if stage_done_in(name, campaign._manifest(Path(entry["run_dir"]))):
                st.update(status="done", owner_pid=None, finished_at=_now(), error=None)
                log(f"[coordinator] shard {i + 1}/{cfg.shards} {name}: finished before the earlier coordinator ended; not repeating it")
            else:
                st.update(status="pending", owner_pid=None)
                log(f"[coordinator] shard {i + 1}/{cfg.shards} {name}: worker is gone, continuing in place (attempt {st['attempts'] + 1})")
        entry["status"] = derive_status(entry["stages"])
    campaign._write_json(path, state, compact=True)
    mounts = {"output": Path(cfg.output_dir), "campaign": cdir, **({"archive": archive.dest} if archive is not None else {})}
    try:
        meas = measure_mod.Measurements(cdir, getattr(cfg, "measure", None), clock=clock, proc_root=proc_root, sys_root=sys_root,
                                        mounts=mounts, log=log, archive_configured=archive is not None,
                                        codes={EXIT_RECYCLE: "recycle", EXIT_LIMITER: "limiter", EXIT_ZMAP_MISSING: "zmap_missing", EXIT_REFUSED: "refused"})
    except Exception as exc:                        # the streams are optional: carry on with all of them off
        log(f"[coordinator] measurement streams are off: {type(exc).__name__}: {exc}")
        meas = measure_mod.Measurements(cdir, SimpleNamespace(**{k: False for k in measure_mod.SWITCH.values()}), clock=clock,
                                        proc_root=proc_root, sys_root=sys_root)
    for i, name, attempt_no in orphans:
        meas.orphan_attempt(i, name, attempt_no)
    if archive is not None:
        end_old_archive_worker(cdir / ARCHIVE_DIR, alive, sleep, log, meas)
    tuning = getattr(cfg, "tuning", None)
    hang_cap = getattr(tuning, "hung_stage_restarts", 3)
    memory_cap = getattr(tuning, "memory_kill_restarts", 0)
    dog = watchdog_mod.Watchdog(network_minutes=getattr(tuning, "network_hang_minutes", 0), favicon_minutes=getattr(tuning, "favicon_hang_minutes", 0),
                                ignore_limiter_outage=getattr(tuning, "hang_ignores_limiter_outage", True), proc_root=proc_root, clock=clock)
    dog_probe: dict[str, Any] = {"at": float("-inf"), "problem": None}
    dog_failed = False
    # the default size function walks trees: it runs on a background thread, never in this loop (an injected one is called as it is)
    sizer = campaign.BackgroundSizer(size_of) if size_of is outputs.tree_bytes else None
    space = campaign.SpaceGate(shards, floor_gb=getattr(tuning, "min_free_gb", 0), path=cfg.output_dir, usage=disk_usage,
                               size_of=sizer or size_of, clock=clock, max_measures_per_pass=None if sizer else 1)
    knobs = getattr(cfg, "archive_knobs", None)
    archive_rate = float(getattr(knobs, "archive_mb_per_s", 12.0))
    archive_escalate_gb = float(getattr(knobs, "archive_escalate_gb", 20.0))
    archive_file_min_kib = float(getattr(knobs, "archive_file_min_kib", ARCHIVE_FILE_MIN_KIB_DEFAULT))
    adir = cdir / ARCHIVE_DIR
    arch_last: dict[str, Any] = {"shard": None, "run_dir": None}    # the shard the child is working on
    # the one archive child at a time, the mode written for it, and whether a child ended in this pass of the loop (what the
    # sweep gate saw before it ended is out of date, so such a pass never ends the campaign for lack of space)
    arch: dict[str, Any] = {"job": None, "mode": "idle", "ended": False}
    archive_fault: dict[int, dict[str, Any]] = {}      # shard -> failures, last error, retry_at: exports that failed and are tried again
    space_hold: dict[str, Any] = {"reason": None, "start": None, "verdict": None, "ram": False}     # what held a start back in this pass of the loop
    memory = getattr(cfg, "memory_knobs", None)
    fetch_max = int(getattr(tuning, "favicon_fetch_max", 0) or 0)       # favicon stages in their fetch phase at once; 0 = no cap
    ram_min_gb = float(getattr(memory, "fetch_min_available_gb", 0.0) or 0.0)
    ram = campaign.RamWindow(proc_root, clock) if ram_min_gb > 0 else None
    space.ram, space.ram_min_gb = ram, ram_min_gb
    earlier = state.get("memory_gate") or {}
    # what is in force, and the counters (they carry over a restart of the coordinator)
    mem_gate: dict[str, Any] = {
        "favicon_fetch_max": fetch_max, "fetch_min_available_gb": ram_min_gb, "store_cache_mib": int(getattr(memory, "store_cache_mib", 0) or 0),
        "launcher_prefix_favicon": list(getattr(memory, "launcher_prefix_favicon", ()) or ()),
        "launcher_prefix_network": list(getattr(memory, "launcher_prefix_network", ()) or ()),
        "favicon_processes": getattr(getattr(cfg, "favicon", None), "processes", None),
        "zgrab_parallel_batches": getattr(getattr(cfg, "measurement", None), "zgrab_parallel_batches", None),
        "paused": None, "ram_holds": int(earlier.get("ram_holds", 0) or 0), "ram_hold_seconds": float(earlier.get("ram_hold_seconds", 0.0) or 0.0),
        "fetch_deferrals": int(earlier.get("fetch_deferrals", 0) or 0), "ram_alerts": int(earlier.get("ram_alerts", 0) or 0),
        "meminfo_unreadable": 0, "fetching": 0, "ram_min_gb": None}
    state["memory_gate"] = mem_gate
    ram_hold: dict[str, Any] = {"since": None, "alerted": False}      # the RAM hold in force: its start on the clock, and whether it raised an ALERT
    fetch_track: dict[int, dict[str, Any]] = {}         # running favicon stages: record-log signature, last growth on the clock, fetch over
    fetch_held = {"on": False, "now": False}            # a favicon start is refused by the fetch cap right now
    fetch_poll = {"at": float("-inf")}
    # the pause in force: None, "floor" or "archive_failed". A RAM pause is never carried over: the coordinator that held it closed it (or died),
    # and the new one must open its own pause row, count the spell and time the alert from its own start.
    space_state: dict[str, Any] = {"reason": None if (state.get("space_gate") or {}).get("paused") == "ram" else (state.get("space_gate") or {}).get("paused")}
    lookahead = int(getattr(tuning, "lookahead_shards", 0) or 0)      # the ZMap look-ahead cap; 0 or less: no cap
    look_held = {"on": False}                           # a sweep is held back by the cap right now (its own pause, never a space hold)
    look_gate: dict[str, Any] = {"limit": lookahead, "paused": None,       # a restarted coordinator holds nothing yet
                                 "sweeps_starved": int((state.get("lookahead_gate") or {}).get("sweeps_starved", 0) or 0)}
    state["lookahead_gate"] = look_gate
    starved = {"on": False, "now": False}               # a sweep is refused by the floor while the network stages could take more shards

    jobs: dict[tuple[int, str], _Job] = {}
    stopping: dict[str, Any] | None = None        # hard stop: children are asked to end, nothing starts
    notes: set[str] = set()
    egress_unknown = 0
    last_beat = time.monotonic()
    stop_asked = 0.0
    dirty = False
    swept_ok: set[int] = set()                     # shards whose fact store was found complete while their network stage waits

    def note(key: str, text: str) -> None:
        if key not in notes:
            notes.add(key)
            log(f"[coordinator] {text}")

    def ask_stop(reason: str, detail: str) -> None:
        nonlocal stopping, stop_asked
        if stopping is None:
            stopping = {"shard": None, "reason": reason, "detail": detail}
            stop_asked = time.monotonic()
            log(f"[coordinator] stopping: {reason}: {detail}")
            meas.decision(None, None, "stop", reason, detail=detail, running=len(jobs))
            for j in jobs.values():
                with contextlib.suppress(OSError):
                    if j.proc.poll() is None:
                        j.proc.send_signal(signal.SIGTERM)
            if arch["job"] is not None:
                with contextlib.suppress(OSError):
                    if arch["job"].proc.poll() is None:
                        arch["job"].proc.send_signal(signal.SIGTERM)

    def on_signal(signum: int, _frame: Any) -> None:
        ask_stop("interrupt", f"signal {signum}")

    previous: dict[int, Any] = {}
    if threading.current_thread() is threading.main_thread():
        for sig in (signal.SIGTERM, signal.SIGINT, getattr(signal, "SIGHUP", None)):
            if sig is not None:
                previous[sig] = signal.signal(sig, on_signal)

    def start(i: int, name: str, lock_fd: int | None = None) -> None:
        nonlocal dirty
        entry = shards[i]
        cmd = stage_command(cfg, config_path, name, i, Path(entry["run_dir"]), confirm, lock_fd, worker_args)
        launched = clock()                  # before the process exists, so a marker it writes is never older than this
        proc = spawn(cmd, (lock_fd,) if lock_fd is not None else ())
        st = entry["stages"][name]
        now = _now()
        pid = getattr(proc, "pid", None)
        st.setdefault("first_started_at", now)      # started_at is the latest attempt; this one stays the first start of the stage
        st.update(status="running", owner_pid=pid, started_at=now, heartbeat=now, finished_at=None, error=None, not_before=None,
                  **(process_identity(pid) or {"owner_start": None, "owner_boot": None}))
        entry["status"] = derive_status(entry["stages"])
        jobs[(i, name)] = job = _Job(i, name, proc)
        job.born = clock()
        if name == "favicon":
            fetch_track[i] = {"sig": record_log_signature(Path(entry["run_dir"])), "grew": None, "over": False, "born": launched, "phase": None}
        meas.attempt_start(i, name, st["attempts"] + 1, Path(entry["run_dir"]), st.get("limiter_parks", 0))
        meas.decision(i, name, "start", "prerequisite stage done and a slot is free" if name != "zmap" else "no sweep running and nothing holds it back",
                      attempt=st["attempts"] + 1, running_now=count(name), parks=st.get("limiter_parks", 0),
                      **({"fetching_now": fetching(), "fetch_max": fetch_max, "ram_min_gb": ram_min_now()} if name == "favicon" else {}))
        swept_ok.discard(i)
        dirty = True
        log(f"[coordinator] shard {i + 1}/{cfg.shards} {name} started (attempt {st['attempts'] + 1}, pid {st['owner_pid']})")

    def settle(job: _Job, rc: int) -> None:
        if job.stage == "favicon":
            fetch_track.pop(job.shard, None)
        st = shards[job.shard]["stages"][job.stage]
        before = st["attempts"]
        manifest = campaign._manifest(Path(shards[job.shard]["run_dir"]))
        _settle(job, rc, manifest)
        meas.attempt_end(job.shard, job.stage, rc, st, before, stopping is not None, manifest)
        meas.decision(job.shard, job.stage, "settle", f"worker ended with {rc}", status=st["status"], counted=st["attempts"] > before,
                      attempts=st["attempts"], parks=st.get("limiter_parks", 0), not_before=st.get("not_before"))

    def memory_kills(job: _Job, rc: int) -> int | None:
        """The shard's memory restarts so far when this end earns a free one, else None.

        Not a stop by the coordinator, not a watchdog kill, and the shard's cap is not used up."""
        if rc != -9 or job.hung or stopping is not None:
            return None
        kills = sum(s.get("memory_restarts", 0) for s in shards[job.shard]["stages"].values())
        return kills if kills < memory_cap else None

    def _settle(job: _Job, rc: int, manifest: dict[str, Any]) -> None:
        nonlocal halted, dirty, stopping
        i, name = job.shard, job.stage
        entry, st = shards[i], shards[i]["stages"][name]
        dirty = True
        st.update(owner_pid=None, owner_start=None, owner_boot=None, heartbeat=_now())
        if rc == 0 and stage_done_in(name, manifest):
            if name == "network" and manifest.get("zero_responsive"):
                st.update(status="failed", stop_reason="zero_responsive", error="no endpoint answered although every tool ran cleanly")
                entry["status"] = derive_status(entry["stages"])
                _stop_for(i, name, "zero_responsive", st["error"])
                return
            st.update(status="done", finished_at=_now(), error=None)
            entry["status"] = derive_status(entry["stages"])
            log(f"[coordinator] shard {i + 1}/{cfg.shards} {name} done")
            if name == "favicon":
                if sizer is None:
                    stop = campaign.record_finished(entry, i, Path(entry["run_dir"]))
                else:                                   # the size follows from a fresh background measurement of the finished tree
                    stop = campaign.record_finished(entry, i, Path(entry["run_dir"]), size_of=lambda _p: 0)
                    sizer.forget(entry["run_dir"])      # what was measured while the stage ran is out of date
                    sizer.request(entry["run_dir"])
                if stop:
                    _stop_for(i, name, stop["reason"], str(stop.get("detail")))
                else:
                    entry["status"] = derive_status(entry["stages"])
                    campaign.prune_finished(cfg, entry, i, log)
            return
        if rc == EXIT_ZMAP_MISSING and name == "network" and stopping is None:
            reopen_zmap(i, "the network worker found its sweep results missing")
            return
        if rc == EXIT_LIMITER and stopping is None:
            parks = st.get("limiter_parks", 0)
            if parks < MAX_LIMITER_PARKS:
                wait = LIMITER_COOLDOWNS[min(parks, len(LIMITER_COOLDOWNS) - 1)]
                st.update(status="pending", limiter_parks=parks + 1, not_before=clock() + wait, error="the limiter daemon was unreachable")
                entry["status"] = derive_status(entry["stages"])
                log(f"[coordinator] shard {i + 1}/{cfg.shards} {name} ended because the limiter daemon was unreachable; "
                    f"not counted, trying again in {wait} s (park {parks + 1}/{MAX_LIMITER_PARKS})")
                return
            raise_alert(i, name, parks)
        # job.hung must keep winning over any negative-return-code mapping added below: a watchdog SIGKILL is never a memory kill
        hangs = sum(s.get("hang_restarts", 0) for s in entry["stages"].values())
        if job.hung and stopping is None and rc != 0 and hangs < hang_cap:
            st.update(status="pending", hang_restarts=st.get("hang_restarts", 0) + 1, error="the stage was restarted after it froze")
            entry["status"] = derive_status(entry["stages"])
            log(f"[coordinator] shard {i + 1}/{cfg.shards} {name} was restarted after it froze; not counted "
                f"(hang restart {hangs + 1}/{hang_cap} of this shard)")
            return
        kills = memory_kills(job, rc)
        if kills is not None:
            meas.set_cause(i, name, "memory")
            st.update(status="pending", memory_restarts=st.get("memory_restarts", 0) + 1, error="the stage was ended by signal 9 and started again")
            entry["status"] = derive_status(entry["stages"])
            log(f"[coordinator] shard {i + 1}/{cfg.shards} {name} was killed by signal 9 (possibly by the memory limit); not counted "
                f"(memory restart {kills + 1}/{memory_cap} of this shard)")
            return
        if rc == EXIT_RECYCLE or (stopping is not None and rc != 0):
            st.update(status="pending")
            entry["status"] = derive_status(entry["stages"])
            log(f"[coordinator] shard {i + 1}/{cfg.shards} {name} ends without a result ({'recycle' if rc == EXIT_RECYCLE else 'stopped'}); not counted")
            return
        how = (f"exited 0 but the manifest does not show the {name} stage as finished" if rc == 0
               else "ended after it froze (restart cap used up)" if job.hung
               else f"killed by signal {-rc}" if rc < 0 else f"exited with code {rc}")
        st["error"] = how[:500]
        if rc == EXIT_REFUSED:
            st.update(status="failed", stop_reason="preflight_failed", attempts=max(st["attempts"], max_attempts))
            entry["status"] = derive_status(entry["stages"])
            _stop_for(i, name, "preflight_failed", "the stage worker was refused (configuration, approval or preflight)")
            return
        if rc == EXIT_STOPPED and stopping is None and manifest.get("abort_reason") == "stalled" and _stalls_of(st) < MAX_STALLS:
            st["stalls"] = _stalls_of(st) + 1       # the stage's own stall limit fired: continue in place, this is not a crash
            st["status"] = "pending"
            entry["status"] = derive_status(entry["stages"])
            log(f"[coordinator] shard {i + 1}/{cfg.shards} {name} stalled ({st['stalls']}/{MAX_STALLS}); continuing in place, the attempt is not counted")
            return
        st["attempts"] += 1
        if st["attempts"] >= max_attempts:
            if _stalls_of(st) > 0:
                how = f"{how}; after {_stalls_of(st)} stalls continued in place"
            st.update(status="failed", stop_reason="crashed", error=how[:500])
            log(f"[coordinator] shard {i + 1}/{cfg.shards} {name} failed after {st['attempts']} attempts: {how}")
            _stop_for(i, name, "crashed", f"{name} of shard {i} {how}")
        else:
            st["status"] = "pending"
            log(f"[coordinator] shard {i + 1}/{cfg.shards} {name} attempt {st['attempts']} failed ({how}); will retry")
        entry["status"] = derive_status(entry["stages"])

    def raise_alert(i: int, name: str, parks: int) -> None:
        write_alert(f"shard {i + 1}/{cfg.shards} {name}: the limiter daemon was unreachable on {parks} earlier runs of this stage; "
                    "this failure counts as an attempt")

    def write_alert(text: str) -> None:
        log(f"[coordinator] ALERT {text}")
        with contextlib.suppress(OSError):
            with (cdir / "ALERT").open("a", encoding="utf-8") as fh:
                fh.write(f"{_now()} {text}\n")

    probe: dict[str, Any] = {"at": float("-inf"), "problem": None, "logged": float("-inf"), "since": None, "alerted": False}

    def limiter_ready() -> bool:
        """May a stage start? Without a limiter socket always; otherwise only while the daemon answers a probe."""
        if limiter_probe is None or not limiter_socket_of(cfg):
            return True
        now_m = time.monotonic()
        reuse = LIMITER_PROBE_FRESH if probe["problem"] is None else LIMITER_PROBE_RETRY
        if now_m - probe["at"] >= reuse:
            probe["problem"], probe["at"] = limiter_probe(cfg), now_m
        if probe["problem"] is None:
            probe["since"], probe["alerted"] = None, False
            meas.decision_if_changed("limiter", None, None, None, "release_starts", "the limiter daemon answers")
            return True
        if probe["since"] is None:
            probe["since"] = now_m
        meas.decision_if_changed("limiter", probe["problem"], None, None, "hold_starts", "the limiter daemon does not answer", problem=probe["problem"])
        if not probe["alerted"] and not jobs and now_m - probe["since"] >= LIMITER_PROBE_ALERT:
            probe["alerted"] = True
            write_alert(f"the limiter daemon has not answered for {now_m - probe['since']:.0f} s and no stage is running "
                        f"({probe['problem']})")
        if now_m - probe["logged"] >= LIMITER_PROBE_LOG:
            probe["logged"] = now_m
            log(f"[coordinator] the limiter daemon does not answer ({probe['problem']}); no stage starts until it does")
        return False

    def limiter_down() -> bool:
        """Is the limiter daemon away right now? Probed on the injected clock; False when no limiter is in use."""
        if limiter_probe is None or not limiter_socket_of(cfg):
            return False
        wall = clock()
        if wall - dog_probe["at"] >= (LIMITER_PROBE_FRESH if dog_probe["problem"] is None else LIMITER_PROBE_RETRY):
            try:
                dog_probe["problem"] = limiter_probe(cfg)
            except Exception as exc:                # a probe that fails is a limiter that does not answer
                dog_probe["problem"] = f"{type(exc).__name__}: {exc}"
            dog_probe["at"] = wall
        return dog_probe["problem"] is not None

    def keep_stacks(i: int, name: str) -> None:
        """Copy the dump of a hung stage out of its shard folder: the next attempt truncates ``raw/stacks.txt``."""
        try:
            src = Path(shards[i]["run_dir"]) / "raw" / "stacks.txt"
            if src.is_file() and src.stat().st_size > 0:
                folder = cdir / "stacks"
                folder.mkdir(parents=True, exist_ok=True)
                n = sum(s.get("hang_restarts", 0) for s in shards[i]["stages"].values()) + 1
                (folder / f"{name}-{i}-hang{n}.txt").write_bytes(src.read_bytes())
        except OSError:
            pass

    def check_hangs() -> None:
        """Look for frozen stages; a stage with no sign of life is dumped (when it can be) and then ended as hung.
        Never raises: the watchdog is an extra and the loop must go on without it."""
        nonlocal dog_failed
        try:
            down = dog.ignore_outage and limiter_down()
            running = {k: (j.proc.pid, Path(shards[k[0]]["run_dir"]), j.born) for k, j in jobs.items()
                       if isinstance(getattr(j.proc, "pid", None), int)}
            for hang in dog.check(running, down):
                job = jobs.get(hang.key)
                if job is None or job.hung:
                    continue
                i, name = hang.key
                where = f"shard {i + 1}/{cfg.shards} {name}"
                if hang.action == "dump":
                    log(f"[coordinator] {where}: no sign of life for {hang.idle / 60:.0f} min; asking the worker for a stack dump")
                    meas.decision(i, name, "hang_dump", "no sign of life", idle_seconds=round(hang.idle))
                    with contextlib.suppress(OSError, ValueError):
                        job.proc.send_signal(watchdog_mod.USR1)
                    continue
                job.hung = True
                meas.set_cause(i, name, "hang")
                keep_stacks(i, name)
                meas.decision(i, name, "hang_restart", "no sign of life", idle_seconds=round(hang.idle),
                              hang_restarts=shards[i]["stages"][name].get("hang_restarts", 0), cap=hang_cap)
                log(f"[coordinator] {where}: no sign of life for {hang.idle / 60:.0f} min; ending the worker")
                _kill_tree(job.proc)
        except Exception as exc:
            if not dog_failed:
                dog_failed = True
                log(f"[coordinator] the hang check failed and is skipped: {type(exc).__name__}: {exc}")

    def reopen_zmap(i: int, why: str) -> None:
        """Send shard ``i`` back to a pending zmap stage; the sweep repeats the missing units only."""
        nonlocal dirty
        entry = shards[i]
        zst, nst = entry["stages"]["zmap"], entry["stages"]["network"]
        dirty = True
        swept_ok.discard(i)
        zst["resweeps"] = zst.get("resweeps", 0) + 1
        if zst["resweeps"] > max_attempts:
            zst.update(status="failed", stop_reason="crashed", error=f"sweep results lost again after {max_attempts} repeated sweeps: {why}"[:500])
            entry["status"] = derive_status(entry["stages"])
            log(f"[coordinator] shard {i + 1}/{cfg.shards} zmap: {zst['error']}")
            _stop_for(i, "zmap", "crashed", f"zmap of shard {i} {zst['error']}")
            return
        zst.update(status="pending", attempts=0, owner_pid=None, finished_at=None, error=why[:500])
        meas.decision(i, "zmap", "reopen", why, resweeps=zst["resweeps"], cap=max_attempts)
        nst.update(status="pending", owner_pid=None)
        entry["status"] = derive_status(entry["stages"])
        log(f"[coordinator] shard {i + 1}/{cfg.shards} zmap: {why}; sweeping the missing units again ({zst['resweeps']}/{max_attempts})")

    def sweeps_lost(i: int) -> bool:
        """True when the fact store of shard ``i`` exists but lacks finished sweep units of the configured ports.

        A complete store is not opened again while the stage waits; starting the stage or re-sweeping clears that."""
        if i in swept_ok:
            return False
        run_dir = Path(shards[i]["run_dir"])
        if not (run_dir / "work" / "facts.sqlite").is_file():
            return False                       # no store at all: the network worker reports it with EXIT_ZMAP_MISSING
        lost = bool(resume_mod.missing_zmap_ports(run_dir, replace(cfg, shard=i)))
        if not lost:
            swept_ok.add(i)
        return lost

    def _stop_for(i: int, name: str, reason: str, detail: str) -> None:
        nonlocal halted
        if skip_failed and reason == "crashed":
            skipped_failed.append({"shard": i, "stage": name, "detail": detail})
            log(f"[coordinator] shard {i + 1}/{cfg.shards} {name}: {reason}; skipped, the other shards go on")
            return
        if halted is None:
            halted = {"shard": i, "reason": reason, "detail": detail, "stage": name}
            meas.decision(i, name, "halt", reason, detail=detail, running=len(jobs))
            log(f"[coordinator] shard {i + 1}/{cfg.shards} {name}: {reason}; nothing further starts, running stages finish")

    def count(name: str) -> int:
        return sum(1 for (_, n) in jobs if n == name)

    def hold(reason: str, i: int, name: str, verdict: Any) -> None:
        # first refusal wins, except that a floor refusal replaces a RAM one: only the floor can halt or starve a sweep, and a real
        # disk shortage must not wait unseen behind a RAM hold (space_pass closes the RAM spell and opens the floor one)
        if reason == "ram":
            space_hold["ram"] = True            # a favicon start waits for RAM in this pass: what it frees later may still make room
        if space_hold["reason"] is None or (reason == "floor" and space_hold["reason"] == "ram"):
            space_hold.update(reason=reason, start=(i, name), verdict=verdict)

    def admit(i: int, name: str) -> bool:
        """The free-space gate for the start of ``name`` on shard ``i`` (see ``campaign.SpaceGate``). While an export has failed
        and not yet recovered nothing starts either. A refusal consumes no attempt: the stage stays pending."""
        if archive_fault:
            hold("archive_failed", i, name, None)
            return False
        verdict = space.admit(i, name)
        if not verdict.ok:
            hold(verdict.reason, i, name, verdict)
        return verdict.ok

    def ram_min_now() -> float | None:
        low = ram.minimum_gb() if ram is not None else None
        return None if low is None else round(low, 2)

    def fetching() -> int:
        """Favicon stages of ours that count as in their fetch phase: running, and not yet seen to have finished it."""
        return sum(1 for (i, n) in jobs if n == "favicon" and not fetch_track.get(i, {}).get("over"))

    def fetch_pass() -> None:
        """Decide for every running favicon stage whether it is in its fetch phase (at most every ``FETCH_POLL_SECONDS`` of the clock).

        Precedence: the phase marker of the worker (``phase.read_phase``) wins when it parses and was written in this attempt
        (its time is not before the start of the attempt): the stage is fetching exactly when the phase is ``fetch``. Without
        a usable marker the inference applies: the fetch is over when the record log has grown in this attempt and has not
        grown for ``FETCH_IDLE_SECONDS``. A marker seen once in an attempt stays the last word if the file then disappears."""
        nonlocal dirty
        wall = clock()
        if 0 <= wall - fetch_poll["at"] < FETCH_POLL_SECONDS:
            return
        fetch_poll["at"] = wall
        for (i, n) in list(jobs):
            tr = fetch_track.get(i)
            if n != "favicon" or tr is None:
                continue
            mark = phase_mod.read_phase(shards[i]["run_dir"])
            if mark is not None and mark["t"] >= tr["born"]:
                tr["phase"] = mark["phase"]
            if tr["phase"] is not None:
                over = tr["phase"] != "fetch"
                if over != tr["over"]:
                    tr["over"] = over
                    dirty = True
                    log(f"[coordinator] shard {i + 1}/{cfg.shards} favicon: phase {tr['phase']}")
                    meas.decision(i, "favicon", "fetch_end" if over else "fetch_resume", f"the stage reports the phase {tr['phase']}",
                                  fetching_now=fetching())
                continue
            sig = record_log_signature(Path(shards[i]["run_dir"]))
            if sig != tr["sig"]:
                tr["sig"], tr["grew"] = sig, wall
                if tr["over"]:                  # a fetch that stalled and went on: it holds its memory again, so it counts again
                    tr["over"] = False
                    dirty = True
                    meas.decision(i, "favicon", "fetch_resume", "the record log grew again", fetching_now=fetching())
            elif tr["over"]:
                continue
            elif tr["grew"] is not None and wall - tr["grew"] >= campaign.FETCH_IDLE_SECONDS:
                tr["over"] = True
                dirty = True
                log(f"[coordinator] shard {i + 1}/{cfg.shards} favicon: its record log has not grown for {wall - tr['grew']:.0f} s; "
                    "the fetch phase is counted as over")
                meas.decision(i, "favicon", "fetch_end", "the record log stopped growing", idle_seconds=round(wall - tr["grew"]), fetching_now=fetching())

    def export_failed(key: int, error: str, seconds: float | None = None) -> None:
        fault = archive_fault.setdefault(key, {"failures": 0, "alerted": False})
        fault.update(failures=fault["failures"] + 1, error=error[:300], retry_at=clock() + ARCHIVE_RETRY_SECONDS)
        entry = state["shard_states"].get(str(key), {})
        meas.move(key, "archive", entry.get("run_dir"), archive.dest, None, seconds, "failed", fault["error"])
        meas.decision(key, None, "archive_failed", fault["error"], failures=fault["failures"], retry_in_seconds=ARCHIVE_RETRY_SECONDS)
        log(f"[coordinator] the archive of shard {key + 1}/{cfg.shards} failed ({fault['error']}); no stage starts until it works "
            f"(try {fault['failures']}, next try in {ARCHIVE_RETRY_SECONDS:.0f} s)")
        if fault["failures"] >= ARCHIVE_ALERT_FAILURES and not fault["alerted"]:
            fault["alerted"] = True
            write_alert(f"the archive of shard {key + 1}/{cfg.shards} failed {fault['failures']} times in a row ({fault['error']}); "
                        "no stage starts while it fails")

    def exported(key: int, result: dict[str, Any]) -> None:
        """The archive child finished a shard: the coordinator, which holds the campaign lock, records it."""
        nonlocal dirty
        entry = state["shard_states"][str(key)]
        removed = bool(result.get("removed_source"))
        entry.update(archived_to=result["destination"], archived_at=datetime.now(UTC).isoformat(), source_removed=removed)
        if not entry.get("disk_bytes") and result.get("bytes"):
            entry["disk_bytes"] = int(result["bytes"])          # the size the child copied, when no measurement has arrived
        dirty = True
        archive_fault.pop(key, None)
        meas.move(key, "archive", entry.get("run_dir"), result["destination"], result.get("bytes"), result.get("seconds"), "done",
                  ("source removed" if removed else "source kept") + ("; ran at normal priority" if result.get("escalated") else ""))
        log(f"[coordinator] shard {key + 1}/{cfg.shards} archived to {result['destination']}")

    def archive_files() -> tuple[Path, Path, Path]:
        return adir / "worker.json", adir / "control.json", adir / "result.json"

    def write_control(mode: str) -> None:
        control = archive_files()[1]
        tmp = control.with_name(control.name + ".tmp")
        tmp.write_text(json.dumps({"mode": mode, "utc": _now()}), encoding="utf-8")
        os.replace(tmp, control)
        arch["mode"] = mode

    def archive_mode() -> str:
        """``normal`` (no bound, normal priority) when the disk of the active shards is under the floor plus ``archive_escalate_gb``
        (and until it is ``ARCHIVE_ESCALATE_RELAX_GB`` above that line), or when every stage is done; else ``idle``."""
        if all(e["stages"]["favicon"]["status"] == "done" for e in shards.values()):
            return "normal"                               # nothing else uses the disks any more
        free = space.free()
        if free is None:
            return arch["mode"]
        line = (space.floor_gb + archive_escalate_gb) * campaign.GIB
        return "normal" if free < line or (arch["mode"] == "normal" and free < line + ARCHIVE_ESCALATE_RELAX_GB * campaign.GIB) else "idle"

    def archive_wanted() -> bool:
        """With ``--archive-when-free-gb-below`` the child works only below that line (or while the floor holds a start back);
        without it finished shards are moved as soon as they exist."""
        return archive.free_gb_below is None or space_hold["reason"] == "floor" or campaign._low_disk(cfg, state, archive)

    def archive_next() -> int | None:
        candidates = campaign.archive_candidates(state)
        for key in list(archive_fault):
            if key not in candidates:                     # exported by hand, or its directory is gone: nothing to retry
                archive_fault.pop(key)
        if archive_fault:
            due = [k for k in sorted(archive_fault) if archive_fault[k]["retry_at"] <= clock()]
            return due[0] if due else None
        return candidates[0] if candidates and archive_wanted() else None

    def archive_start(key: int) -> None:
        nonlocal dirty
        worker, control, result = archive_files()
        adir.mkdir(parents=True, exist_ok=True)
        result.unlink(missing_ok=True)
        write_control(archive_mode())
        entry = state["shard_states"][str(key)]
        proc = spawn(archive_command(Path(entry["run_dir"]), archive.dest, result, control, archive_rate, archive.remove_source,
                                          bool(getattr(cfg, "compact_outputs", False)), cfg,
                                          None if archive_file_min_kib == ARCHIVE_FILE_MIN_KIB_DEFAULT else archive_file_min_kib), ())
        pid = getattr(proc, "pid", None)
        campaign._write_json(worker, {"owner_pid": pid, "shard": key, "run_dir": entry["run_dir"], "started_at": _now(),
                                      **(process_identity(pid) or {"owner_start": None, "owner_boot": None})}, compact=True)
        arch["job"] = SimpleNamespace(shard=key, proc=proc, born=clock(), run_dir=entry["run_dir"])
        meas.decision(key, None, "archive_start", "finished shard waits for the archive disk", mode=arch["mode"], rate_mb_per_s=archive_rate,
                      retry=key in archive_fault)
        log(f"[coordinator] archiving shard {key + 1}/{cfg.shards} in the background (pid {pid}, {arch['mode']} mode)")
        dirty = True

    def archive_settle(job: Any, rc: int) -> None:
        worker, _, result_file = archive_files()
        worker.unlink(missing_ok=True)
        arch["ended"] = True
        try:
            data = json.loads(result_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        data = data if isinstance(data, dict) else {}
        if rc == 0 and data.get("status") == "done" and data.get("run_dir") == str(job.run_dir) and data.get("destination"):
            exported(job.shard, data)
            return
        if stopping is not None:
            if rc > 0 and data.get("status") == "failed":      # a refusal that is not a result of the stop: kept as a note, not counted as a fault
                note_text = str(data.get("error"))[:300]
                meas.move(job.shard, "archive", job.run_dir, archive.dest, None, data.get("seconds"), "failed", note_text)
                meas.decision(job.shard, None, "archive_refused_during_stop", note_text)
                log(f"[coordinator] the archive of shard {job.shard + 1}/{cfg.shards} was refused while the campaign was stopping ({note_text}); "
                    "the shard stays on the active disk")
                return
            log(f"[coordinator] the archive of shard {job.shard + 1}/{cfg.shards} was interrupted by the stop; it starts again with the next run")
            return
        how = (data.get("error") if data.get("status") == "failed" else None) or (
            f"the archive process was killed by signal {-rc}" if rc < 0
            else f"the archive process exited with code {rc}" + (" without a result" if rc == 0 else ""))
        export_failed(job.shard, str(how), data.get("seconds"))

    def archive_pass() -> None:
        """Poll the archive child, keep its mode in step with the free space, and start the next one when none runs. Nothing
        here waits for the child: a pass costs a poll, a free-space read and, at most, one process start."""
        if archive is None:
            return
        job = arch["job"]
        if job is not None and (rc := job.proc.poll()) is not None:
            arch["job"] = None
            archive_settle(job, rc)
        if arch["job"] is not None:
            want = archive_mode()
            if want != arch["mode"]:
                write_control(want)
                free = space.free()
                meas.decision(arch["job"].shard, None, "archive_mode", f"archive child set to {want} mode",
                              free_gb=None if free is None else round(free / campaign.GIB, 1), floor_gb=space.floor_gb,
                              escalate_gb=archive_escalate_gb)
                log(f"[coordinator] the archive child runs in {want} mode")
            return
        if stopping is None and halted is None and (key := archive_next()) is not None:
            archive_start(key)

    def archive_pending() -> bool:
        """Is an archive child running, waiting for its retry after a fault, or about to be started? The campaign does not end
        as complete while it is: a shard that could not be archived stays on the active disk and is tried again."""
        return archive is not None and (arch["job"] is not None or bool(archive_fault)
                                        or (archive_wanted() and bool(campaign.archive_candidates(state))))

    def finished_sizes() -> None:
        """Take the size of every finished shard from the background measurement (the coordinator never walks the tree itself)."""
        nonlocal dirty
        if sizer is None:
            return
        for entry in shards.values():
            if (campaign.shard_phase(entry) == "finished" and not entry.get("disk_bytes") and not entry.get("archived_to")
                    and entry.get("run_dir") and Path(entry["run_dir"]).is_dir()):
                value = sizer.peek(entry["run_dir"])
                if value is None:
                    sizer.request(entry["run_dir"])
                else:
                    entry["disk_bytes"] = value
                    dirty = True

    def space_pass() -> None:
        """Record each pause and resume of the starts (decisions.csv and a log line); the archive itself runs in ``archive_pass``."""
        nonlocal dirty
        reason = "archive_failed" if archive_fault else space_hold["reason"]
        if reason == space_state["reason"]:
            return
        previous, space_state["reason"] = space_state["reason"], reason
        i, name = space_hold["start"] or (None, None)
        wall = clock()
        if previous == "ram" and ram_hold["since"] is not None:       # a RAM spell ends: add it up
            mem_gate["ram_hold_seconds"] = round(mem_gate["ram_hold_seconds"] + max(0.0, wall - ram_hold["since"]), 1)
        if reason == "ram":
            mem_gate["ram_holds"] += 1
            ram_hold.update(since=wall, alerted=False)
        else:
            ram_hold.update(since=None, alerted=False)
        mem_gate["paused"] = "ram" if reason == "ram" else None
        free, waiting = space.free(), space.waiting()
        inputs = {"free_gb": None if free is None else round(free / campaign.GIB, 1),
                  "reserved_gb": round(space.reserved() / campaign.GIB, 1) if space.enabled else 0.0, "floor_gb": space.floor_gb,
                  "waiting_archive": waiting[0], "waiting_gb": round(waiting[1] / campaign.GIB, 1)}
        dirty = True
        if reason:
            verdict = space_hold["verdict"]
            text = (verdict.message() if reason in ("floor", "ram") and verdict is not None
                    else "; ".join(f"shard {k + 1}: {f['error']}" for k, f in sorted(archive_fault.items())) or "an export failed")
            log(f"[coordinator] no stage starts for now ({reason}): {text}")
            if previous:                    # a hold that turns into another one is closed first: every pause row has its resume row
                meas.decision(None, None, "resume", f"was held for {previous}", **inputs)
            meas.decision(i, name, "pause", reason, **({"ram_min_gb": round(verdict.ram_min_gb, 2), "ram_need_gb": verdict.ram_need_gb}
                                                          if reason == "ram" and verdict is not None else {}), **inputs)
            state["space_gate"] = {"paused": reason, "since": _now(), **inputs}
        else:
            log(f"[coordinator] starts resume (they were held for {previous})")
            meas.decision(None, None, "resume", f"was held for {previous}", **inputs)
            state["space_gate"] = {"paused": None, "since": _now(), **inputs}

    def ram_alert() -> None:
        """A RAM hold that goes on with none of its stages running is reported once per spell; nothing is stopped or restarted."""
        if ram_hold["since"] is None or ram_hold["alerted"] or jobs or clock() - ram_hold["since"] < campaign.RAM_ALERT_SECONDS:
            return
        ram_hold["alerted"] = True
        mem_gate["ram_alerts"] += 1
        write_alert(f"no favicon stage starts: the lowest MemAvailable of the last {campaign.RAM_WINDOW_SECONDS / 60:.0f} minutes is "
                    f"{ram_min_now()} GiB, {ram_min_gb:.1f} GiB needed, and none of the campaign's stages is running for {clock() - ram_hold['since']:.0f} s; "
                    "waiting (nothing is stopped); check what else uses the memory or lower operations.fetch_min_available_gb")

    def starve(i: int) -> bool:
        """A sweep the free-space floor refused: counts as starved when fewer shards wait than there are network workers (the
        network stages could take more). Always False: the sweep did not start."""
        if space_hold["reason"] == "floor" and campaign.lookahead_waiting(shards) < n_workers:
            starved["now"] = True
        return False

    def lookahead_pass(capped: bool, next_shard: int | None) -> None:
        """Record when the look-ahead cap starts and stops holding the next sweep back: a ``pause`` row with reason ``lookahead``
        and the matching ``resume`` row in decisions.csv, a log line, and the gate state in campaign.json. It is kept apart
        from the space gate: its own pause and resume, no export, no halt."""
        nonlocal dirty
        if capped == look_held["on"]:
            return
        look_held["on"] = capped
        waiting = campaign.lookahead_waiting(shards)
        inputs = {"waiting_for_network": waiting, "limit": lookahead}
        dirty = True
        if capped:
            log(f"[coordinator] no sweep starts for now (lookahead): {waiting} shard(s) wait for their network stage, the limit is {lookahead}")
            meas.decision(next_shard, "zmap", "pause", "lookahead", **inputs)
            look_gate.update(paused="lookahead", since=_now(), waiting_for_network=waiting)
        else:
            log("[coordinator] sweeps resume (they were held for lookahead)")
            meas.decision(None, "zmap", "resume", "was held for lookahead", **inputs)
            look_gate.update(paused=None, since=_now(), waiting_for_network=waiting)

    def pending(name: str, needs: str | None) -> list[int]:
        wall = clock()
        latest = wall + max(LIMITER_COOLDOWNS)
        for e in shards.values():
            if (e["stages"][name].get("not_before") or 0) > latest:     # the clock was set back: a park is never longer than a cooldown
                e["stages"][name]["not_before"] = latest
        return [i for i, e in shards.items() if e["stages"][name]["status"] == "pending"
                and (e["stages"][name].get("not_before") or 0) <= wall
                and (needs is None or e["stages"][needs]["status"] == "done")]

    def more_to_do() -> bool:
        """Is any stage still waiting for its turn? A stage behind a skipped failure never gets one."""
        return bool(pending("zmap", None) or pending("network", "zmap") or pending("favicon", "network"))

    try:
        while True:
            for key, job in list(jobs.items()):
                rc = job.proc.poll()
                if rc is None:
                    continue
                del jobs[key]
                settle(job, rc)
            now_m = time.monotonic()
            meas.poll({k: getattr(j.proc, "pid", None) for k, j in jobs.items()}, state)
            if jobs and stopping is None and dog.enabled() and dog.due():
                check_hangs()
            if Path(cfg.kill_switch_file).exists():
                ask_stop("kill_switch", f"{cfg.kill_switch_file} exists")
            if stopping is not None and jobs and now_m - stop_asked > STOP_GRACE_SECONDS:
                for j in jobs.values():
                    _kill_tree(j.proc)
            if now_m - last_beat >= HEARTBEAT_SECONDS:
                last_beat = now_m
                for (i, name) in jobs:
                    shards[i]["stages"][name]["heartbeat"] = _now()
                dirty = True
            arch["ended"] = False
            blocked_zmap: str | None = None
            capped = False                      # the next sweep waits for the look-ahead cap
            starved["now"] = False
            nxt: list[int] = []
            space.begin_pass()
            space_hold.update(reason=None, start=None, verdict=None, ram=False)
            fetch_pass()
            if ram is not None:
                ram.sample()
                if ram.unreadable:
                    if "ram_unreadable" not in notes:
                        note("ram_unreadable", "MemAvailable cannot be read from meminfo: the RAM check admits every favicon start until it can")
                        meas.decision(None, "favicon", "ram_unreadable", "meminfo cannot be read; the RAM check admits")
                    mem_gate["meminfo_unreadable"] = ram.failures
                else:
                    notes.discard("ram_unreadable")
            fetch_held["now"] = False
            if stopping is None and halted is None:
                for name, limit, needs in (("favicon", f_workers, "network"), ("network", n_workers, "zmap")):
                    for i in pending(name, needs):
                        if count(name) >= limit:
                            break
                        if name == "favicon" and fetch_max > 0 and fetching() >= fetch_max:
                            fetch_held["now"] = True        # a slot is free but two stages are still fetching
                            break
                        if name == "network" and sweeps_lost(i):
                            reopen_zmap(i, "sweep units are missing from the fact store")
                            continue
                        if not limiter_ready() or not admit(i, name):
                            break
                        start(i, name)
                nxt = pending("zmap", None)
                if nxt and count("zmap") == 0:
                    if (cdir / "DRAIN").exists():
                        blocked_zmap = "drain"
                    elif campaign.lookahead_full(shards, lookahead):
                        capped = True           # not a floor hold and not blocked_zmap: the campaign must neither halt nor end on it
                    elif (short := campaign.disk_shortfall(cfg, state)) is not None:
                        blocked_zmap = "disk"
                        note("disk", f"not starting the sweep of shard {nxt[0] + 1}/{cfg.shards}: {short}")
                        disk_detail = short
                    elif limiter_ready() and (admit(nxt[0], "zmap") or starve(nxt[0])):
                        lock_fd = _try_zmap_lock(lock_path)       # first: while an earlier sweep runs there is nothing to look up
                        if lock_fd is False:
                            note("lock", f"{lock_path} is held by a sweep that is still running; waiting for it to end")
                        else:
                            notes.discard("lock")
                            try:
                                seen = egress(cfg)
                                if seen is None:
                                    egress_unknown += 1
                                    note(f"egress{egress_unknown}", f"the egress address could not be determined ({egress_unknown}/{EGRESS_UNKNOWN_LIMIT})")
                                    if egress_unknown >= EGRESS_UNKNOWN_LIMIT:
                                        ask_stop("egress_unknown", "the egress address could not be determined before a sweep start")
                                elif seen != cfg.vantage.public_egress_ip:
                                    ask_stop("egress_changed", f"scan traffic would leave from {seen}, not the approved {cfg.vantage.public_egress_ip}")
                                else:
                                    egress_unknown = 0
                                    start(nxt[0], "zmap", lock_fd)
                            finally:
                                if isinstance(lock_fd, int):
                                    os.close(lock_fd)          # a started worker (and ZMap) holds the lock from here on
            if starved["now"] and not starved["on"]:
                look_gate["sweeps_starved"] += 1       # counted once per spell, not once per pass
                dirty = True
            starved["on"] = starved["now"]
            if fetch_held["now"] and not fetch_held["on"]:
                mem_gate["fetch_deferrals"] += 1          # counted once per spell, not once per pass
                dirty = True
                meas.decision(None, "favicon", "hold_start", "the fetch cap is reached", fetching_now=fetching(), fetch_max=fetch_max)
            elif fetch_held["on"] and not fetch_held["now"]:
                meas.decision(None, "favicon", "release_start", "a favicon stage is no longer fetching", fetching_now=fetching(), fetch_max=fetch_max)
            fetch_held["on"] = fetch_held["now"]
            mem_gate["fetching"], mem_gate["ram_min_gb"] = fetching(), ram_min_now()
            archive_pass()
            finished_sizes()
            if stopping is None and halted is None:
                space_pass()
                ram_alert()
                lookahead_pass(capped, nxt[0] if nxt else None)
                meas.decision_if_changed("blocked", blocked_zmap, nxt[0] if blocked_zmap and nxt else None, "zmap",
                                         "hold_sweep" if blocked_zmap else "release_sweep", blocked_zmap or "no hold",
                                         detail=disk_detail if blocked_zmap == "disk" else None)
            meas.coord_state(shards, jobs, stopping, halted, blocked_zmap or space_state["reason"] or ("lookahead" if look_held["on"] else None), probe["problem"] is not None)
            if dirty:
                state["measure"] = meas.counters()
                campaign._write_json(path, state, compact=True)
                dirty = False
            if not jobs:
                if stopping is not None or halted is not None:
                    break
                if all(e["stages"]["favicon"]["status"] == "done" for e in shards.values()) and not archive_pending():
                    break
                if blocked_zmap is not None and not (archive is not None and (archive_fault or arch["job"] is not None or arch["ended"] or campaign.archive_candidates(state))) and not any(
                        st["status"] == "pending" and (st.get("not_before") or 0) > clock()
                        for e in shards.values() for st in e["stages"].values()):
                    # nothing else is running and the sweeps are held back: report why and end resumable
                    if blocked_zmap == "drain":
                        halted = {"shard": None, "reason": "drain", "detail": "stopped between shards on request"}
                    else:
                        halted = {"shard": None, "reason": "disk", "detail": disk_detail}
                    break
                if skipped_failed and not more_to_do():
                    first = skipped_failed[0]
                    halted = {"shard": first["shard"], "reason": "crashed", "stage": first["stage"],
                              "detail": f"{len(skipped_failed)} stage(s) failed and were skipped: "
                                        + "; ".join(f"{f['stage']} of shard {f['shard']}" for f in skipped_failed)[:300]}
                    break
                if (space_hold["reason"] == "floor" and not space_hold["ram"] and not archive_fault and arch["job"] is None and not arch["ended"]
                        and not (archive is not None and campaign.archive_candidates(state))
                        and not any(st["status"] == "pending" and (st.get("not_before") or 0) > clock()
                                    for e in shards.values() for st in e["stages"].values())):
                    # nothing is running, nothing can be exported and the floor still holds the next start back: end resumable
                    i, name = space_hold["start"]
                    verdict = space.admit(i, name)              # looked at again: an export in this pass may have made room
                    if not verdict.ok and verdict.reason == "floor":      # a RAM refusal that appears once the floor cleared never halts
                        halted = {"shard": i, "reason": "disk", "detail": f"the {name} stage of shard {i + 1}/{cfg.shards} cannot start: "
                                  f"{verdict.message()}. Free space (or lower operations.min_free_gb) and run the same command again to resume"}
                        meas.decision(i, name, "halt", "disk", detail=halted["detail"], running=0)
                        log(f"[coordinator] {halted['detail']}")
                        break
            sleep(tick)
    finally:
        if look_held["on"]:                            # a pause row left open by a stop, a halt or an error: close it for readers
            look_held["on"] = False
            meas.decision(None, "zmap", "resume", "campaign ended while held for lookahead", waiting_for_network=campaign.lookahead_waiting(shards), limit=lookahead)
            look_gate.update(paused=None, since=_now())
        if space_state["reason"] == "ram":              # a RAM pause left open by a stop or an error: close it for readers
            meas.decision(None, None, "resume", "campaign ended while held for ram", ram_min_gb=ram_min_now(), ram_need_gb=ram_min_gb)
            if ram_hold["since"] is not None:
                mem_gate["ram_hold_seconds"] = round(mem_gate["ram_hold_seconds"] + max(0.0, clock() - ram_hold["since"]), 1)
            mem_gate["paused"] = None
            state["space_gate"] = {**(state.get("space_gate") or {}), "paused": None}     # so that a restarted coordinator starts its own spell
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        if arch["job"] is not None:                    # a copy under way ends with the coordinator; the next run reuses what it wrote
            if arch["job"].proc.poll() is None:
                _kill_tree(arch["job"].proc)
            with contextlib.suppress(OSError):
                arch["job"].proc.wait()
            archive_files()[0].unlink(missing_ok=True)
        if sizer is not None:
            sizer.wait_idle(2.0)                       # the last finished shard gets its size before the state is written
            finished_sizes()
            sizer.close()
        for j in jobs.values():                        # only reached on an unexpected error: leave nothing running
            _kill_tree(j.proc)
            with contextlib.suppress(OSError):
                j.proc.wait()
        for i, entry in shards.items():
            for st in entry["stages"].values():
                if st["status"] == "running":
                    st.update(status="pending", owner_pid=None, owner_start=None, owner_boot=None)
            if entry["status"] != "zero_responsive":
                entry["status"] = derive_status(entry["stages"])
        state["measure"] = meas.close(records=shards)
        campaign._write_json(path, state, compact=True)
    if skipped_failed:
        names = "; ".join(f"{f['stage']} of shard {f['shard']}" for f in skipped_failed)
        log(f"[coordinator] {len(skipped_failed)} stage(s) failed and were skipped: {names}; --retry-failed gives them fresh attempts")
        if halted is not None and halted.get("reason") != "crashed":
            halted["detail"] = f"{halted.get('detail')} (skipped failures: {names})"[:500]
    stopped = stopping or halted
    run_dirs = {i: Path(e["run_dir"]) for i, e in shards.items() if e["stages"]["favicon"]["status"] == "done"}
    return campaign.end_campaign(cfg, state, run_dirs, stopped, span)
