"""Frozen-stage detection for the decoupled coordinator.

A network or favicon stage that has shown no sign of life for a long time is declared hung. The check reads only what
``proc_root`` (``/proc`` on a scan host) shows and the clock it is given, and decides nothing by itself that kills: it
returns verdicts and the coordinator acts on them.

* **network stage**: no change in the files of its run directory, no open internet socket in the worker and its
  children, and processor use of the whole group under 1 %, for ``network_minutes``.
* **favicon stage**: no change in the files of its run directory and no disk read or write progress in
  ``/proc/PID/io`` of the group, for ``favicon_minutes`` since the later of the start and the last sign.
* while the limiter is down (and ``ignore_limiter_outage`` is set) nothing counts as idle: every timer starts again at
  each check made during the outage, so the idle time never adds up across it.
* a missing or unreadable ``/proc`` is no evidence of a hang: the timer is held back and nothing is returned.

A hung stage gets one stack dump (SIGUSR1 to a worker that has installed its ``faulthandler`` handler, unless it has
sat in uninterruptible sleep for ``D_STATE_SECONDS`` or more, when dumping a swapping process can itself stall), then a
restart verdict ``DUMP_GRACE`` later. A long D state only skips the dump, never the restart. The signal is never sent to a process whose ``SigCgt`` mask lacks the SIGUSR1 bit, because the default action would end it.
"""
from __future__ import annotations

import os
import signal
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

CHECK_SECONDS = 10.0            # the coordinator asks for a check this often at most
D_STATE_SECONDS = 60.0          # a worker in uninterruptible sleep this long is not sent the dump request
DUMP_GRACE = 5.0                # a restart follows a dump no sooner than this
CPU_BUSY = 0.01                 # processor use (fraction of one core) of the group below which it counts as idle
USR1 = getattr(signal, "SIGUSR1", None)
MAX_ENTRIES = 500               # entries looked at per directory when the run directory is checked for writes


@dataclass
class Hang:
    key: tuple[int, str]
    action: str                 # "dump" (send SIGUSR1) or "restart"
    idle: float                 # seconds without a sign of life
    reason: str = ""


@dataclass
class _Track:
    pid: int
    last_sign: float
    last_check: float
    fs: Any = None
    cpu: int | None = None
    io: int | None = None
    d_since: float | None = None
    dumped_at: float | None = None
    fired: bool = False


def run_dir_signature(run_dir: Path | str) -> tuple[int, ...] | None:
    """Modification times of the run directory, its work, raw, report and favicons folders and of the files directly in
    work and raw. A write anywhere in the shard changes one of them. None when nothing can be read."""
    base = Path(run_dir)
    out: list[int] = []
    try:
        for p in (base, base / "work", base / "raw", base / "report", base / "normalized", base / "favicons", base / "manifest.json"):
            try:
                out.append(p.stat().st_mtime_ns)
            except OSError:
                out.append(-1)
        for sub in ("work", "raw"):
            try:
                with os.scandir(base / sub) as it:
                    for n, entry in enumerate(it):
                        if n >= MAX_ENTRIES:
                            break
                        if entry.name in ("stacks.txt", ".phase"):      # written by the dump or the phase marker itself: not a sign of life
                            continue
                        try:
                            out.append(entry.stat().st_mtime_ns)
                        except OSError:
                            out.append(-1)
            except OSError:
                pass
    except Exception:
        return None
    return tuple(out) if any(v >= 0 for v in out) else None


class Watchdog:
    def __init__(self, *, network_minutes: float, favicon_minutes: float, ignore_limiter_outage: bool, proc_root: Path | str,
                 clock: Callable[[], float], signature: Callable[[Path], Any] = run_dir_signature, hz: float | None = None) -> None:
        self.minutes = {"network": float(network_minutes), "favicon": float(favicon_minutes)}
        self.ignore_outage = ignore_limiter_outage
        self.proc = Path(proc_root)
        self.clock = clock
        self.signature = signature
        self.hz = hz or self._clock_ticks()
        self.tracks: dict[tuple[int, str], _Track] = {}
        self._children: dict[int, list[int]] | None = None      # parent map of /proc, built once per check
        self.next_check = clock() + CHECK_SECONDS

    @staticmethod
    def _clock_ticks() -> float:
        try:
            return float(os.sysconf("SC_CLK_TCK"))
        except (AttributeError, ValueError, OSError):
            return 100.0

    def enabled(self) -> bool:
        return any(m > 0 for m in self.minutes.values())

    def due(self) -> bool:
        now = self.clock()
        if now < self.next_check:
            return False
        self.next_check = now + CHECK_SECONDS
        return True

    # ----- /proc readers; every one returns None when the file cannot be read or understood

    def _read(self, pid: int, name: str) -> str | None:
        try:
            return (self.proc / str(pid) / name).read_text(encoding="utf-8", errors="replace")
        except (OSError, ValueError):
            return None

    def _stat(self, pid: int) -> tuple[str, int, int] | None:
        """(state, parent pid, utime + stime in clock ticks)"""
        text = self._read(pid, "stat")
        if not text:
            return None
        try:
            fields = text[text.rindex(")") + 2:].split()
            return fields[0], int(fields[1]), int(fields[11]) + int(fields[12])
        except (ValueError, IndexError):
            return None

    def _family(self, root: int) -> list[int] | None:
        """``root`` and its live descendants by the parent pids in ``proc_root``; None when ``root`` is not there."""
        if self._stat(root) is None:
            return None
        if self._children is None:
            children: dict[int, list[int]] = {}
            try:
                names = os.listdir(self.proc)
            except OSError:
                return [root]
            for name in names:
                if name.isdigit():
                    st = self._stat(int(name))
                    if st is not None:
                        children.setdefault(st[1], []).append(int(name))
            self._children = children
        children = self._children
        out, todo = [root], [root]
        while todo:
            for child in children.get(todo.pop(), []):
                if child not in out:
                    out.append(child)
                    todo.append(child)
        return out

    def _disk_bytes(self, pids: list[int]) -> int | None:
        total, got = 0, False
        for pid in pids:
            text = self._read(pid, "io")
            if text is None:
                continue
            for line in text.splitlines():
                key, _, value = line.partition(":")
                if key in ("read_bytes", "write_bytes"):
                    try:
                        total += int(value)
                        got = True
                    except ValueError:
                        pass
        return total if got else None

    def _inet_inodes(self, root: int) -> set[str] | None:
        found: set[str] = set()
        got = False
        for name in ("tcp", "tcp6", "udp", "udp6"):
            text = self._read(root, f"net/{name}")
            if text is None:
                continue
            got = True
            for line in text.splitlines()[1:]:
                parts = line.split()
                if len(parts) > 9:
                    found.add(parts[9])
        return found if got else None

    def _sockets(self, root: int, pids: list[int]) -> int:
        """Open internet sockets of the group. When the socket tables cannot be read every socket counts."""
        inet = self._inet_inodes(root)
        n = 0
        for pid in pids:
            try:
                names = os.listdir(self.proc / str(pid) / "fd")
            except OSError:
                continue
            for fd in names:
                try:
                    target = os.readlink(self.proc / str(pid) / "fd" / fd)
                except OSError:
                    continue
                if target.startswith("socket:[") and (inet is None or target[8:-1] in inet):
                    n += 1
        return n

    def handler_installed(self, pid: int) -> bool:
        """True when /proc/PID/status shows SIGUSR1 as caught. False when it cannot be shown."""
        if USR1 is None:
            return False
        text = self._read(pid, "status")
        if not text:
            return False
        for line in text.splitlines():
            if line.startswith("SigCgt:"):
                try:
                    return bool(int(line.split(":", 1)[1].strip(), 16) & (1 << (int(USR1) - 1)))
                except ValueError:
                    return False
        return False

    # ----- the check

    def forget(self, key: tuple[int, str]) -> None:
        self.tracks.pop(key, None)

    def check(self, jobs: dict[tuple[int, str], tuple[int, Path, float]], limiter_down: bool = False) -> list[Hang]:
        """``jobs`` maps (shard, stage) to (worker pid, run directory, clock time of the start)."""
        now = self.clock()
        self._children = None
        for key in [k for k in self.tracks if k not in jobs or self.tracks[k].pid != jobs[k][0]]:
            del self.tracks[key]
        verdicts: list[Hang] = []
        for key, (pid, run_dir, started) in jobs.items():
            minutes = self.minutes.get(key[1], 0.0)
            if minutes <= 0 or not isinstance(pid, int) or pid <= 0:
                continue
            tr = self.tracks.get(key)
            if tr is None:
                tr = self.tracks[key] = _Track(pid=pid, last_sign=now if started is None else started, last_check=now)
            verdict = self._one(key, tr, pid, Path(run_dir), key[1], minutes, now, limiter_down)
            if verdict is not None:
                verdicts.append(verdict)
        return verdicts

    def _one(self, key: tuple[int, str], tr: _Track, pid: int, run_dir: Path, stage: str, minutes: float, now: float,
             limiter_down: bool) -> Hang | None:
        dt = now - tr.last_check
        tr.last_check = now
        if limiter_down and self.ignore_outage:
            tr.last_sign, tr.dumped_at = now, None
            tr.cpu = tr.io = tr.fs = None
            return None
        family = self._family(pid)
        if family is None:                       # no /proc, or the worker is not there: no evidence either way
            tr.last_sign, tr.dumped_at = now, None
            return None
        state = (self._stat(pid) or ("?", 0, 0))[0]
        tr.d_since = (tr.d_since if tr.d_since is not None else now) if state == "D" else None
        sign = False
        fs = self.signature(run_dir)
        if fs is not None and tr.fs is not None and fs != tr.fs:
            sign = True
        tr.fs = fs if fs is not None else tr.fs
        if stage == "network":
            ticks = [self._stat(p) for p in family]
            total = sum(t[2] for t in ticks if t is not None)
            if tr.cpu is not None and dt > 0 and (total < tr.cpu or (total - tr.cpu) / self.hz / dt >= CPU_BUSY):
                sign = True
            tr.cpu = total
            if self._sockets(pid, family) > 0:
                sign = True
        else:
            disk = self._disk_bytes(family)
            if disk is not None:
                if tr.io is not None and disk != tr.io:
                    sign = True
                tr.io = disk
            elif tr.io is None:
                tr.last_sign = now               # the byte counters cannot be read: no evidence of a hang
                return None
        if sign and tr.dumped_at is None:
            tr.last_sign, tr.dumped_at = now, None
            return None
        idle = now - tr.last_sign
        if idle < minutes * 60 or tr.fired:
            return None
        if tr.dumped_at is None:
            long_d = tr.d_since is not None and now - tr.d_since >= D_STATE_SECONDS
            if not long_d and self.handler_installed(pid):
                tr.dumped_at = now
                return Hang(key, "dump", idle, "no sign of life")
        elif now - tr.dumped_at < DUMP_GRACE:
            return None
        tr.fired = True
        return Hang(key, "restart", idle, "no sign of life")
