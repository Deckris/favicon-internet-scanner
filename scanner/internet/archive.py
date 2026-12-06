"""Move a finished shard to another disk without losing track of it.

``export_shard`` copies a finished (or compacted) run directory, reads every copy back and checks it against the
manifest (``output_checksums``) and against the ``raw_sha256`` the tool jobs recorded, and writes a verification record
next to the copy. Only with ``remove_source`` set, and only when every check passed, are the files of the source
removed. A small stub stays (the manifest, ``report/`` and ``archive_record.json``): the campaign state keeps the shard
as ``complete``, a repeated campaign still adopts it, and the merged totals still find its summary.

The decoupled coordinator runs ``run_worker`` as a child process (``archive-worker`` on the command line), one shard at a
time, so that no copy or read-back runs inside its loop. The worker copies into ``<run name>.partial`` next to the final
place, bounded to a number of bytes per second (a rotating disk that is also used by other work must not be kept busy by the
archive), reads every copied file back from the disk, checks the whole copy against the manifest, and only then renames the
directory into place and removes the source. A crash before the rename leaves the source whole and a partial directory
that the next attempt reuses file by file; a crash after the rename but before the removal leaves the source whole and a
verified copy that the next attempt checks again. The worker never writes the campaign state: it writes one result file
that the coordinator reads.
"""
from __future__ import annotations

import contextvars
import errno
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable

from scanner.internet import outputs
from scanner.internet.split import BLOCK, _copy, _write_json, sha256_of

RECORD = "archive_record.json"
VERIFICATION = "export_verification.json"
KEEP = ("manifest.json", "report", RECORD)         # what stays in the source directory after the files were removed
PARTIAL = ".partial"                               # suffix of the directory a copy is built in before it is renamed into place
EXIT_REFUSED = 3                                   # archive-worker: the run may not be exported, or the copy did not verify
EXIT_FAILED = 4                                    # archive-worker: any other error (destination missing or full, read error)
CONTROL_POLL_SECONDS = 1.0                         # how often the worker looks at its control file
# Every file costs the rate limiter at least this many bytes of its budget, on the write and again on the read-back. With a rate R
# and a floor F the archive touches at most R / F files per second on average, so the floor is a ceiling on the file operations
# the destination sees, and it spreads the work of a shard of many small files over time. It is not a model of a seek.
FILE_MIN_BYTES = 64 * 1024
LEGACY_FILE_MIN_BYTES = 256 * 1024                 # the floor of the per-file flush method
MIN_SLEEP_SECONDS = 0.05                           # sleeps shorter than this are added up and taken together
BATCH_FILES = 2048                                 # files per batch of the batch method
BATCH_BYTES = 32 * 1024 * 1024                     # bytes per batch of the batch method
WINDOW_READ_RATIO = 0.9                            # share of a window's bytes that the read-back must read from the device
FILE_READ_RATIO = 0.5                              # the same for one file of at least LARGE_FILE_BYTES
LARGE_FILE_BYTES = 1024 * 1024
MIN_WINDOW_BYTES = 1024 * 1024                     # a smaller window is merged into the next one
PROBE_BYTES = 4 * 1024 * 1024                      # size of the file the read counter is tested with
STALE_PROBE_SECONDS = 600                          # a probe file older than this and without a live owner is removed
DEFAULT_METHOD = "auto"                            # "auto", "batch" or "legacy"

_METHOD: contextvars.ContextVar[str] = contextvars.ContextVar("archive_method", default="legacy")   # method of the running staged export
_PHASES: Any = None                                # accumulator of the running export, if any; see _phase_add


class PhaseClock:
    """Seconds and facts of one export, for the caller's records. ``begin`` closes the phase under way and opens the next one,
    so exactly one phase is open at a time; ``failed`` names the phase that was open when an exception left. Time comes from
    ``clock``, the injected clock of the export, so a fake clock gives zeros. Nothing here changes what the export does."""

    SECONDS = ("setup_s", "src_read_s", "dst_write_s", "copy_sleep_s", "reuse_s", "verify_s", "readback_s", "readback_sleep_s",
               "remove_s")

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self.clock = clock
        self.seconds: dict[str, float] = {}
        self.values: dict[str, Any] = {}
        self.current: str | None = None             # the phase under way
        self.failed: str | None = None
        self._key: str | None = None
        self._since = 0.0

    def add(self, name: str, seconds: float) -> None:
        self.seconds[name] = self.seconds.get(name, 0.0) + seconds

    def get(self, name: str) -> float:
        return self.seconds.get(name, 0.0)

    def set(self, **values: Any) -> None:
        self.values.update(values)

    def begin(self, phase: str, key: str | None = None) -> None:
        """Close the open phase and open ``phase``; its time is added to ``key`` when it closes."""
        self.close()
        self.current, self._key, self._since = phase, key, self.clock()

    def close(self) -> None:
        """Close the open phase, keeping its name in ``current`` so that ``fail`` can still report it."""
        if self._key is not None:
            self.add(self._key, max(self.clock() - self._since, 0.0))
            self._key = None

    def fail(self) -> None:
        if self.failed is None:
            self.failed = self.current or "setup"
        self.close()

    def export(self) -> dict[str, Any]:
        """Every field of the record: what was not reached is 0 or None."""
        out: dict[str, Any] = {"method": None, "method_reason": None, "guard": None, "probe_ratio": None, "windows": None,
                               "window_ratio_min": None, "window_ratio_median": None, "window_retries": None,
                               "readback_logical_bytes": None, "readback_device_bytes": None, "sync_mode": None,
                               "sync_fallback": None, "barriers": 0, "barrier_s": 0.0, "barrier_s_max": 0.0,
                               "files_copied": 0, "files_kept": 0}
        out.update({k: v for k, v in self.values.items() if k in out})
        out.update({name: round(self.get(name), 3) for name in self.SECONDS})
        out["barrier_s"], out["barrier_s_max"] = round(out["barrier_s"], 3), round(out["barrier_s_max"], 3)
        out["failed_phase"] = self.failed
        return out


class ArchiveRefused(RuntimeError):
    """The run is not in a state that may be exported, or the copy did not verify. Nothing was removed."""


# ---------------------------------------------------------------- pace and priority of the worker

class RateLimiter:
    """Bound the bytes per second that pass through ``wait``.

    ``wait(n)`` is called before ``n`` bytes are written to or read from the archive disk. The limiter keeps the time at
    which the bytes so far are due (``rate`` bytes per second since the start) and sleeps until then, so the long-run
    average stays at the rate. A ``rate`` of 0 or less bounds nothing. A control file (``{"mode": "normal"}``) lifts the bound
    while it says so and calls ``on_mode`` on every change, so the worker can also raise its priority; the file is looked at
    every ``CONTROL_POLL_SECONDS`` of the injected clock.
    """

    def __init__(self, rate: float, *, clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep,
                 control: Path | str | None = None, on_mode: Callable[[str], None] | None = None,
                 file_min_bytes: int | None = None, min_sleep: float = 0.0) -> None:
        self.rate, self.clock, self.sleep = float(rate), clock, sleep
        self.control, self.on_mode = None if control is None else Path(control), on_mode
        self.file_min_bytes = file_min_bytes       # None: the module's FILE_MIN_BYTES at the time of the call
        self.min_sleep = float(min_sleep)          # above 0, the delays are added up and slept once they reach it
        self.mode = "idle"                         # "idle": bounded and at low priority; "normal": neither
        self.waited = 0.0                          # seconds slept in total
        self.slept_actual = 0.0                    # seconds the sleeps really took (only counted when min_sleep is above 0)
        self.sleeps = 0                            # number of sleeps (only counted when min_sleep is above 0)
        self._pending = 0.0                        # delay asked for but not yet slept
        self._due = clock()
        self._looked = float("-inf")

    def _look(self) -> None:
        now = self.clock()
        if self.control is None or now - self._looked < CONTROL_POLL_SECONDS:
            return
        self._looked = now
        mode = "idle"
        try:
            data = json.loads(self.control.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("mode") == "normal":
                mode = "normal"
        except (OSError, ValueError):
            pass
        if mode != self.mode:
            self.mode = mode
            self._due = now                        # no credit or debt carried across a change of mode
            self._pending = 0.0
            if self.on_mode is not None:
                self.on_mode(mode)

    def floor(self) -> int:
        """The least number of bytes one file costs."""
        return self.file_min_bytes if self.file_min_bytes is not None else FILE_MIN_BYTES

    def _sleep_pending(self) -> None:
        delay, self._pending = self._pending, 0.0
        t0 = self.clock()
        self.sleep(delay)
        self.waited += delay
        self.slept_actual += self.clock() - t0
        self.sleeps += 1

    def settle(self) -> None:
        """Sleep what ``wait`` has added up and not yet slept."""
        if self.mode != "normal" and self._pending > 0:
            self._sleep_pending()

    def wait(self, nbytes: int) -> None:
        self._look()
        if self.mode == "normal" or self.rate <= 0:
            return
        if self.min_sleep > 0:
            self._pending += nbytes / self.rate
            if self._pending >= self.min_sleep:
                self._sleep_pending()
            return
        now = self.clock()
        self._due = max(self._due, now) + nbytes / self.rate
        delay = self._due - now
        if delay > 0:
            self.waited += delay
            self.sleep(delay)


def scheduler_of(path: Path | str, sys_root: Path | str = "/sys", device: tuple[int, int] | None = None) -> str | None:
    """The I/O scheduler of the disk that holds ``path`` (the bracketed name in ``queue/scheduler``), or None when it cannot be
    told. ``ionice`` classes act only under ``bfq``; under any other scheduler they change nothing."""
    try:
        if device is None:
            dev = os.stat(path).st_dev
            device = (os.major(dev), os.minor(dev))
        real = (Path(sys_root) / "dev" / "block" / f"{device[0]}:{device[1]}").resolve()
        for node in (real, real.parent):           # a partition has no queue of its own: its disk has
            file = node / "queue" / "scheduler"
            if file.is_file():
                text = file.read_text(encoding="utf-8")
                found = re.search(r"\[([^\]]+)\]", text)
                return found.group(1) if found else (text.strip() or None)
    except (OSError, ValueError, AttributeError):
        pass
    return None


def lower_priority(dest: Path | str, *, sys_root: Path | str = "/sys", nice: Callable[[int], Any] | None = None,
                   run: Callable[..., Any] = subprocess.run, device: tuple[int, int] | None = None) -> dict[str, Any]:
    """Put this process at the lowest CPU priority and, only when the archive disk uses the ``bfq`` scheduler, in the idle I/O
    class. Nothing here may fail the copy: a missing ``ionice`` or a refused call is recorded and ignored."""
    probe = Path(dest)                                 # the destination may not exist yet: its nearest existing parent is on the same disk
    while not probe.exists() and probe.parent != probe:
        probe = probe.parent
    info: dict[str, Any] = {"nice": None, "ionice": "not applied", "scheduler": scheduler_of(probe, sys_root, device)}
    try:
        (nice or os.nice)(19)
        info["nice"] = 19
    except (OSError, AttributeError):
        pass
    if info["scheduler"] == "bfq":
        try:
            run(["ionice", "-c", "3", "-p", str(os.getpid())], check=True, capture_output=True, timeout=10)
            info["ionice"] = "idle"
        except (OSError, subprocess.SubprocessError):
            info["ionice"] = "unavailable"
    return info


def normal_priority(info: dict[str, Any], *, setpriority: Callable[[int], Any] | None = None,
                    run: Callable[..., Any] = subprocess.run) -> dict[str, Any]:
    """Undo ``lower_priority`` as far as the process is allowed to (raising a priority needs privilege; without it only the
    byte bound is lifted)."""
    now = dict(info)
    if info.get("nice"):
        try:
            (setpriority or (lambda v: os.setpriority(os.PRIO_PROCESS, 0, v)))(0)
            now["nice"] = 0
        except (OSError, AttributeError):
            pass
    if info.get("ionice") == "idle":
        try:
            run(["ionice", "-c", "2", "-n", "4", "-p", str(os.getpid())], check=True, capture_output=True, timeout=10)
            now["ionice"] = "best-effort"
        except (OSError, subprocess.SubprocessError):
            pass
    return now


def _reread(path: Path, limiter: RateLimiter | None) -> str:
    """SHA-256 of ``path`` as read from the disk (pages of the file in the cache are dropped first where the system allows it)."""
    digest, size = hashlib.sha256(), 0
    with open(path, "rb") as fh:
        if hasattr(os, "posix_fadvise"):
            try:
                os.posix_fadvise(fh.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
            except OSError:
                pass
        for block in iter(lambda: fh.read(BLOCK), b""):
            if limiter is not None:
                limiter.wait(len(block))
            digest.update(block)
            size += len(block)
    if limiter is not None:
        limiter.wait(max(0, limiter.floor() - size))     # a small file still costs the disk its share of the file operations
    return digest.hexdigest()


def _phase_time() -> float:
    """Now on the clock of the running export (the monotonic clock when none is running)."""
    return _PHASES.clock() if _PHASES is not None else time.monotonic()


def _phase_add(name: str, seconds: float) -> None:
    """Add ``seconds`` to the phase ``name`` of the running export; nothing happens when no accumulator is installed."""
    if _PHASES is not None:
        _PHASES.add(name, seconds)


def _guard_applies() -> bool:
    """True where the device read counter and the page cache advice of the read-back guard exist."""
    return sys.platform.startswith("linux") and hasattr(os, "posix_fadvise")


def _copy_bounded(src: Path, dst: Path, limiter: RateLimiter | None) -> tuple[str, int]:
    """Copy ``src`` to ``dst`` with the method of the running export (the per-file flush method outside an export)."""
    return (_copy_batch if _METHOD.get() == "batch" else _copy_bounded_legacy)(src, dst, limiter)


def _copy_batch(src: Path, dst: Path, limiter: RateLimiter | None) -> tuple[str, int]:
    """Copy ``src`` to ``dst`` without flushing: the file sits in a partial directory that gets its final name only after the
    whole copy was flushed and read back, so a half-written file is never seen under a name anyone reads. The SHA-256 is taken
    from the bytes read."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    digest, size = hashlib.sha256(), 0
    try:
        with open(src, "rb") as fin, open(dst, "wb") as fout:
            while True:
                t0 = _phase_time()
                block = fin.read(BLOCK)
                _phase_add("src_read_s", max(_phase_time() - t0, 0.0))
                if not block:
                    break
                digest.update(block)
                size += len(block)
                if limiter is not None:
                    limiter.wait(len(block))
                t0 = _phase_time()
                fout.write(block)
                _phase_add("dst_write_s", max(_phase_time() - t0, 0.0))
            if limiter is not None:
                limiter.wait(max(0, limiter.floor() - size))
            if hasattr(os, "posix_fadvise"):
                try:
                    os.posix_fadvise(fin.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
                except OSError:
                    pass
    except BaseException:
        dst.unlink(missing_ok=True)
        raise
    return digest.hexdigest(), size


def _copy_bounded_legacy(src: Path, dst: Path, limiter: RateLimiter | None) -> tuple[str, int]:
    """Copy ``src`` to ``dst`` through ``dst.part``. The SHA-256 is taken from the bytes read, the data is flushed to the disk
    before the rename, and the copy is not read back here (``export_shard`` reads every copied file back once, afterwards)."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_name(dst.name + ".part")
    digest, size = hashlib.sha256(), 0
    try:
        with open(src, "rb") as fin, open(tmp, "wb") as fout:
            for block in iter(lambda: fin.read(BLOCK), b""):
                digest.update(block)
                size += len(block)
                if limiter is not None:
                    limiter.wait(len(block))
                fout.write(block)
            if limiter is not None:
                limiter.wait(max(0, limiter.floor() - size))     # a small file still costs the disk its share of the file operations
            fout.flush()
            os.fsync(fout.fileno())
        os.replace(tmp, dst)
    finally:
        tmp.unlink(missing_ok=True)
    return digest.hexdigest(), size


class SyncError(OSError):
    """Data could not be made durable on the destination disk. The source is left whole and nothing is renamed or removed."""


_SYNC_UNSUPPORTED = (errno.ENOSYS, errno.EOPNOTSUPP, errno.ENOTSUP, errno.EPERM, errno.EACCES, errno.EINVAL)   # syncfs is not available here
_DIR_SYNC_UNSUPPORTED = (errno.EINVAL, errno.EOPNOTSUPP, errno.ENOTSUP, errno.ENOSYS)   # this file system cannot flush a directory
SLOW_BARRIER_SECONDS = 60.0                        # a flush that takes longer than this is logged


def _errno_name(exc: OSError) -> str:
    return errno.errorcode.get(exc.errno, str(exc.errno)) if exc.errno is not None else type(exc).__name__


_SYNCFS: Any = None                                      # the function once it has been found; reset to None to look again


def _load_syncfs() -> Any:
    """The C library's ``syncfs`` function, or None where it does not exist (not Linux, or an old C library)."""
    global _SYNCFS
    if not sys.platform.startswith("linux"):
        return None
    if _SYNCFS is not None:
        return _SYNCFS
    try:
        import ctypes
        func = ctypes.CDLL(None, use_errno=True).syncfs
        func.argtypes = [ctypes.c_int]
        func.restype = ctypes.c_int
        _SYNCFS = func
        return func
    except (AttributeError, OSError, TypeError, ValueError):
        return None


def _syncfs_call(fd: int) -> None:
    """Flush the file system that holds the open descriptor ``fd``; raises ``OSError`` when the call fails or does not exist."""
    func = _load_syncfs()
    if func is None:
        raise OSError(errno.ENOSYS, "syncfs is not available")
    if func(fd) != 0:
        import ctypes
        raise OSError(ctypes.get_errno(), "syncfs")


def _classify_sync_error(exc: OSError, directory: bool = False) -> str:
    """``"unsupported"`` (use another way to flush), ``"retry"`` (an interrupted call) or ``"fatal"``. For a directory only the
    errors of a file system that cannot flush directories are unsupported."""
    code = exc.errno
    if code == errno.EINTR:
        return "retry"
    if code in (_DIR_SYNC_UNSUPPORTED if directory else _SYNC_UNSUPPORTED):
        return "unsupported"
    return "fatal"


def _drop_pages(path: Path | str) -> None:
    """Ask the system to forget the cached pages of ``path`` (they are clean once flushed). Advisory: failures are ignored."""
    if not hasattr(os, "posix_fadvise"):
        return
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    except OSError:
        return
    try:
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
    except OSError:
        pass
    finally:
        os.close(fd)


class _Barrier:
    """Make a batch of written files durable at once. Where ``syncfs`` exists one call flushes the whole destination file
    system; otherwise every file and then every directory that holds one is flushed on its own. The descriptor is opened before
    the first write, so a write-back error that happens after that is, on kernels that support it, reported by the next flush. A failure is never swallowed:
    it raises ``SyncError``."""

    def __init__(self, work: Path, log: Callable[[str], None] = lambda *_: None, clock: Callable[[], float] = time.monotonic) -> None:
        self.log, self.clock = log, clock
        self.mode = "syncfs"                       # "syncfs" or "fsync-batch"
        self.sync_fallback: str | None = None      # name of the error that made the flush fall back to per-file fsync
        self.count = 0                             # flushes done
        self.seconds = 0.0                         # time they took in total
        self.seconds_max = 0.0                     # and the longest of them
        self.fd: int | None = None
        try:
            self.fd = os.open(work, os.O_RDONLY)
        except OSError as exc:
            if _classify_sync_error(exc) != "unsupported":
                raise SyncError(exc.errno, f"cannot open {work} for flushing: {exc.strerror or exc}") from exc
            self._fall_back(exc)

    def _fall_back(self, exc: OSError) -> None:
        self.mode = "fsync-batch"
        self.sync_fallback = _errno_name(exc)
        self.log(f"[archive] syncfs unavailable ({self.sync_fallback}); falling back to per-batch fsync")

    def _flush_syncfs(self) -> bool:
        """True when the flush is done; False when ``syncfs`` is not available (the mode is switched)."""
        retried = False
        while True:
            try:
                _syncfs_call(self.fd)
                return True
            except OSError as exc:
                kind = _classify_sync_error(exc)
                if kind == "retry" and not retried:
                    retried = True
                    continue
                if kind == "unsupported":
                    self._fall_back(exc)
                    return False
                raise SyncError(exc.errno, f"syncfs failed ({_errno_name(exc)})") from exc

    def _flush_files(self, paths: list[Path]) -> None:
        flags = os.O_RDWR | getattr(os, "O_BINARY", 0)
        for path in paths:
            try:
                fd = os.open(path, flags)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
            except OSError as exc:
                raise SyncError(exc.errno, f"cannot flush {path} ({_errno_name(exc)})") from exc
        if os.name != "posix":
            return                                 # no directory descriptors
        for parent in sorted({Path(p).parent for p in paths}):
            try:
                fd = os.open(parent, os.O_RDONLY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
            except OSError as exc:
                if _classify_sync_error(exc, directory=True) != "unsupported":
                    raise SyncError(exc.errno, f"cannot flush directory {parent} ({_errno_name(exc)})") from exc

    def flush(self, paths: Any) -> None:
        """Make the files ``paths`` (and the names in their directories) durable, then drop their cached pages."""
        paths = [Path(p) for p in paths]
        t0 = self.clock()
        if self.mode != "syncfs" or not self._flush_syncfs():
            self._flush_files(paths)
        took = max(self.clock() - t0, 0.0)
        self.count += 1
        self.seconds += took
        self.seconds_max = max(self.seconds_max, took)
        if took > SLOW_BARRIER_SECONDS:
            self.log(f"[archive] warning: flushing {len(paths)} file(s) took {took:.1f} s")
        for path in paths:
            _drop_pages(path)

    def close(self) -> None:
        fd, self.fd = self.fd, None
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def _sync_file(path: Path) -> None:
    """Flush ``path`` to the disk; any failure, including not being able to open it, raises."""
    fd = os.open(path, os.O_RDWR | getattr(os, "O_BINARY", 0))
    try:
        os.fsync(fd)
    except OSError:
        if os.name == "posix":
            raise
    finally:
        os.close(fd)


def _sync_dir(path: Path) -> None:
    """Flush the directory ``path`` to the disk (the names in it); any failure raises, except on a system that has no
    directory descriptors or a file system that cannot flush directories."""
    if os.name != "posix":
        return
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    except OSError as exc:
        if exc.errno not in _DIR_SYNC_UNSUPPORTED:
            raise
    finally:
        os.close(fd)


def _sync_tree(root: Path) -> None:
    """Flush every directory under ``root`` (and ``root`` itself) so that the names of the files in it are on the disk."""
    for here, _dirs, _names in os.walk(root, topdown=False):
        _sync_dir(Path(here))


def _clear_strays(work: Path, keep: set[str]) -> None:
    """Remove from a partial copy what the source does not have (a file of an earlier attempt, a leftover ``.part``) and the
    directories that this leaves empty. Nothing in the final copy may have escaped the checks."""
    for here, dirs, names in os.walk(work, topdown=False):
        base = Path(here)
        for name in names:
            rel = (base / name).relative_to(work).as_posix()
            if rel not in keep and rel != VERIFICATION:
                (base / name).unlink()
        if base != work and not any(base.iterdir()):
            base.rmdir()


# ---------------------------------------------------------------- verification

def _files(run_dir: Path) -> list[str]:
    out = []
    for root, _dirs, names in os.walk(run_dir):
        for name in names:
            rel = (Path(root) / name).relative_to(run_dir).as_posix()
            if rel.split("/")[0] == "work" or rel == RECORD or name.endswith((".tmp", ".part")):
                continue
            out.append(rel)
    return sorted(out)


def _content_sha(path: Path) -> str:
    digest = hashlib.sha256()
    with (outputs.open_zstd(path) if outputs.is_compressed(path) else open(path, "rb")) as fh:
        for block in iter(lambda: fh.read(BLOCK), b""):
            digest.update(block)
    return digest.hexdigest()


def _raw_problems(dest: Path, shas: dict[str, str]) -> list[str]:
    """Raw tool batches whose checksum differs from the ``raw_sha256`` the tool job recorded for them."""
    jobs = dest / "normalized" / "tool_jobs.jsonl"
    if not outputs.exists(jobs):
        return ["normalized/tool_jobs.jsonl is missing"]
    problems = []
    for line in outputs.iter_lines(outputs.resolve(jobs)):
        if not line.strip():
            continue
        job = json.loads(line)
        rel, want = job.get("raw_path"), job.get("raw_sha256")
        if not rel or not want:
            continue
        if not (dest / rel).is_file():
            if not (dest / "raw").exists():
                continue                                   # raw/ was pruned: raw_pruned.json holds what was removed
            problems.append(f"{rel} is missing")
            continue
        got = shas.get(rel) or sha256_of(dest / rel)
        if got != want and (not outputs.is_compressed(rel) or _content_sha(dest / rel) != want):
            problems.append(f"{rel} does not match raw_sha256 of its tool job")
    return problems


def verify_copy(src: Path, dest: Path, copied: dict[str, str]) -> list[str]:
    """Every problem found between the manifest, the source and the copy (empty when the copy can be trusted)."""
    try:
        manifest = json.loads((dest / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return [f"manifest.json: {exc}"]
    problems = []
    for rel, want in sorted((manifest.get("output_checksums") or {}).items()):
        if rel in copied:
            if copied[rel] != want:
                problems.append(f"{rel} does not match output_checksums")
        elif not (rel.startswith("raw/") and (src / "raw_pruned.json").exists()):
            problems.append(f"{rel} is listed in output_checksums but is not in the run")
    return problems + _raw_problems(dest, copied)


def _read(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _remove(run_dir: Path) -> None:
    for child in sorted(run_dir.iterdir()):
        if child.name in KEEP:
            continue
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child)
        else:
            child.unlink()


def _check_before_removal(run_dir: Path, dest: Path, limiter: RateLimiter | None, guard: Any = None, *,
                          max_files: int | None = None, max_bytes: int | None = None) -> None:
    """Before the rest of a partly removed source is deleted: every file the verification record lists must still hash as
    recorded on the destination (read from the disk, it may be the only copy left), and every listed file that is still in the
    source must hash as recorded there too. With a read guard the destination is read in windows and the device must serve
    them. Raises ``ArchiveRefused`` otherwise; nothing is removed."""
    listed = _read(dest / VERIFICATION).get("sha256") or {}
    problems, bad = _read_back(dest, listed, limiter, guard, wording="{rel} on the destination no longer matches the verification record",
                               max_files=max_files, max_bytes=max_bytes)
    for rel, want in sorted(listed.items()):
        if rel not in bad and (run_dir / rel).exists() and sha256_of(run_dir / rel) != want:
            problems.append(f"{rel} in the source no longer matches the verification record")
    if problems:
        raise ArchiveRefused(f"{len(problems)} problem(s) before the removal was finished, nothing was removed: " + "; ".join(problems[:3]))


def _removal_under_way(run_dir: Path, dest: Path) -> bool:
    """True when the source has already lost a file that the verified copy holds: the source can no longer be checked against
    the copy, so the record of the earlier check is what the next attempt goes by. A source that is still whole is checked again."""
    record = _read(dest / VERIFICATION)
    listed = record.get("sha256")
    if not record.get("verified") or not isinstance(listed, dict) or not listed:
        return False
    return any(not (run_dir / rel).exists() for rel in listed) and all((dest / rel).is_file() for rel in listed)


def _raw_allowance(run_dir: Path, prior: dict[str, Any]) -> tuple[int, int] | None:
    """Files and bytes of ``raw/`` that a source whose raw part was pruned may be short of its own record by, or None when that
    cannot be told. Nothing is allowed for a source that was not pruned."""
    if not (run_dir / "raw_pruned.json").exists():
        return 0, 0
    def whole(a: Any, b: Any) -> bool:
        return all(isinstance(v, int) and not isinstance(v, bool) and v >= 0 for v in (a, b))
    copy = prior.get("copy")
    if isinstance(copy, dict) and whole(copy.get("raw_files"), copy.get("raw_bytes")):
        return copy["raw_files"], copy["raw_bytes"]
    pruned = _read(run_dir / "raw_pruned.json")
    if whole(pruned.get("files_removed"), pruned.get("bytes_removed")):
        return pruned["files_removed"], pruned["bytes_removed"]
    return None


def _source_is_whole(run_dir: Path, prior: dict[str, Any]) -> bool | None:
    """Whether the source still holds as many files and bytes as its own archive record counted (less what pruning ``raw/``
    took): True or False, or None when the record cannot say. More files than the record has are no loss."""
    files, size = prior.get("files"), prior.get("bytes")
    if any(not isinstance(v, int) or isinstance(v, bool) for v in (files, size)):
        return None
    allowance = _raw_allowance(run_dir, prior)
    if allowance is None:
        return None
    names = _files(run_dir)
    return len(names) >= files - allowance[0] and sum((run_dir / rel).stat().st_size for rel in names) >= size - allowance[1]


def _source_lost_files(run_dir: Path, record: dict[str, Any], manifest: dict[str, Any]) -> list[str]:
    """Files that the destination's verification record or the manifest's ``output_checksums`` list and the source no longer
    has. Keys under ``raw/`` do not count once the source's ``raw/`` was pruned."""
    pruned = (run_dir / "raw_pruned.json").exists()
    listed: set[str] = set()
    sums = record.get("sha256")
    if isinstance(sums, dict):
        listed.update(sums)
    sums = manifest.get("output_checksums")
    if isinstance(sums, dict):
        listed.update(sums)
    have = set(_files(run_dir))
    return sorted(rel for rel in listed if rel not in have and not (pruned and rel.startswith("raw/")))


def _refuse_if_source_lost(run_dir: Path, dest: Path, work: Path, manifest: dict[str, Any], prior: dict[str, Any]) -> None:
    """Before an earlier copy is moved back and what the source lacks is cleared out of it: that copy may hold the only
    instance of files the source has already lost. Refuses (touching nothing) when the source lost a file, or when a removal
    was begun and the source cannot be shown to be whole."""
    record = _read((dest if dest.exists() else work) / VERIFICATION)
    lost = _source_lost_files(run_dir, record, manifest)
    whole = _source_is_whole(run_dir, prior)
    if lost or whole is False:
        count = len(lost)
        if not count:
            count = max(int(prior.get("files") or 0) - len(_files(run_dir)), 0)
        raise ArchiveRefused(f"the source lost {count} file(s) that its records list ({', '.join(lost[:3]) or 'by the count of its archive record'}); "
                             "the destination could not be confirmed; nothing was moved or deleted")
    if prior.get("removal_started") and whole is not True:
        raise ArchiveRefused("a removal was begun and the source cannot be proven whole by its archive record; "
                             "the destination could not be confirmed; nothing was moved or deleted")


def ensure_compacted(run_dir: Path, log: Callable[[str], None] = lambda *_: None) -> None:
    """Make sure the manifest of ``run_dir`` has a ``compaction`` block, running ``outputs.compact_run`` (safe to repeat) when it
    has none. A run that is still not compacted afterwards raises ``ArchiveRefused``: it stays where it is."""
    def compacted() -> bool:
        return isinstance(_read(run_dir / "manifest.json").get("compaction"), dict)
    if compacted():
        return
    try:
        outputs.compact_run(run_dir, log=log)
    except Exception as exc:
        log(f"[archive] could not compact {run_dir.name}: {type(exc).__name__}: {exc}")
    if not compacted():
        raise ArchiveRefused("the run is not compacted (no compaction block in the manifest) and compacting it did not work")


_PROBE_NAME = re.compile(r"^\.readprobe-(\d+)-[0-9a-f]+\.tmp$")


def _parse_proc_io(text: str) -> int | None:
    """The ``read_bytes`` field of the text of ``/proc/<pid>/io`` (bytes the process caused to be fetched from the storage layer),
    or None when the field is missing or not a number. ``rchar`` counts reads served from the cache and is not used."""
    for line in str(text).splitlines():
        name, _sep, value = line.partition(":")
        if name.strip() == "read_bytes":
            try:
                number = int(value.strip())
            except ValueError:
                return None
            return number if number >= 0 else None
    return None


def _io_read_bytes() -> int | None:
    """Bytes this process has read from the storage layer so far, or None where the system does not say."""
    try:
        with open("/proc/self/io", "r", encoding="ascii") as fh:
            return _parse_proc_io(fh.read())
    except (OSError, ValueError):
        return None


def _pid_alive(pid: int) -> bool:
    """True when a process with this id exists (also when it is not ours). Where signals cannot test for a process the answer
    is yes, so that nothing is removed on a guess."""
    if os.name != "posix":
        return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        return True
    return True


def _self_test_read(dest_root: Path, *, alive: Callable[[int], bool] | None = None) -> dict[str, Any]:
    """Find out whether the device read counter moves for reads of a file on the destination: write a file of ``PROBE_BYTES``
    random bytes, flush it, drop its pages, read it back and compare the rise of the counter with the bytes read. Returns
    ``{"passed", "ratio", "reason"}``. Any error of the file system on the way is a failed test and is not raised."""
    alive = alive or _pid_alive
    dest_root = Path(dest_root)
    probe = dest_root / f".readprobe-{os.getpid()}-{os.urandom(4).hex()}.tmp"
    ratio: float | None = None
    try:
        try:
            dest_root.mkdir(parents=True, exist_ok=True)
            now = time.time()
            with os.scandir(dest_root) as entries:       # leftovers of a worker that died while its probe existed
                for entry in entries:
                    found = _PROBE_NAME.match(entry.name)
                    if not found or int(found.group(1)) == os.getpid():
                        continue
                    try:
                        if now - entry.stat().st_mtime > STALE_PROBE_SECONDS and not alive(int(found.group(1))):
                            os.unlink(entry.path)
                    except FileNotFoundError:
                        pass
            size = PROBE_BYTES
            fd = os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
            try:
                left = size
                while left > 0:
                    left -= os.write(fd, os.urandom(min(BLOCK, left)))
                os.fsync(fd)
                if hasattr(os, "posix_fadvise"):
                    os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
            finally:
                os.close(fd)
            before = _io_read_bytes()
            got = 0
            with open(probe, "rb") as fh:
                for block in iter(lambda: fh.read(1024 * 1024), b""):
                    got += len(block)
            after = _io_read_bytes()
        finally:
            probe.unlink(missing_ok=True)                 # only the file of this attempt
    except OSError as exc:
        return {"passed": False, "ratio": None, "reason": f"probe i/o: {_errno_name(exc)}"}
    if before is None or after is None:
        return {"passed": False, "ratio": None, "reason": "the read counter is not available"}
    ratio = (after - before) / size
    if got != size or ratio < WINDOW_READ_RATIO:
        return {"passed": False, "ratio": ratio, "reason": f"the counter rose by {ratio:.2f} of the bytes read"}
    return {"passed": True, "ratio": ratio, "reason": ""}


class _ReadGuard:
    """Judges the read-back of a copy by the device read counter: a window of files read back must raise the counter by at
    least ``window_ratio`` of its bytes, and each large file by at least ``file_ratio`` of its size. The limits default to the
    module constants, looked up when they are needed."""

    def __init__(self, window_ratio: float | None = None, file_ratio: float | None = None,
                 large_file_bytes: int | None = None, min_window_bytes: int | None = None) -> None:
        self.window_ratio, self.file_ratio = window_ratio, file_ratio
        self.large_file_bytes, self.min_window_bytes = large_file_bytes, min_window_bytes

    def _limit(self, own: Any, name: str) -> Any:
        return own if own is not None else globals()[name]

    def min_window(self) -> int:
        return self._limit(self.min_window_bytes, "MIN_WINDOW_BYTES")

    def read(self, path: Path, limiter: RateLimiter | None) -> tuple[str, int | None]:
        """Digest of ``path`` read from the disk, and what the counter rose by during this one read (None if it is unreadable)."""
        before = _io_read_bytes()
        digest = _reread(path, limiter)
        after = _io_read_bytes()
        return digest, (None if before is None or after is None else after - before)

    def served(self, reads: list[tuple[int, int | None]]) -> tuple[bool, int, int]:
        """``(ok, device bytes, logical bytes)`` for the ``(size, device bytes)`` of the files of one window."""
        logical = sum(size for size, _dev in reads)
        device = sum(dev for _size, dev in reads if dev is not None)
        if any(dev is None for _size, dev in reads):
            return False, device, logical
        if device < self._limit(self.window_ratio, "WINDOW_READ_RATIO") * logical:
            return False, device, logical
        large, ratio = self._limit(self.large_file_bytes, "LARGE_FILE_BYTES"), self._limit(self.file_ratio, "FILE_READ_RATIO")
        return all(size < large or dev >= ratio * size for size, dev in reads), device, logical


def _windows(rels: list[str], sizes: dict[str, int], max_files: int, max_bytes: int, min_bytes: int) -> list[list[str]]:
    """The files in order, closed into windows of ``max_files`` files or ``max_bytes`` bytes. A window under ``min_bytes`` joins
    the next one, and a last one under it joins the one before; a shard that is under it altogether is one window."""
    out: list[list[str]] = []
    cur: list[str] = []
    cur_bytes = 0
    for rel in rels:
        cur.append(rel)
        cur_bytes += sizes[rel]
        if (len(cur) >= max_files or cur_bytes >= max_bytes) and cur_bytes >= min_bytes:
            out.append(cur)
            cur, cur_bytes = [], 0
    if cur:
        if out and cur_bytes < min_bytes:
            out[-1].extend(cur)
        else:
            out.append(cur)
    return out


def _read_back(root: Path, reference: dict[str, str], limiter: RateLimiter | None, guard: Any = None, *,
               sizes: dict[str, int] | None = None, wording: str = "{rel} changed on the destination after it was copied",
               stats: dict[str, Any] | None = None, max_files: int | None = None,
               max_bytes: int | None = None) -> tuple[list[str], set[str]]:
    """Read every file of ``reference`` (relative name to the digest taken on the source side) back from ``root`` and compare.
    Returns ``(problems, names whose digest differed)``. Without a ``guard`` the files are read one by one. With one they are read
    in windows, and a window that the device did not serve is read once more before it counts as a problem; the digests of
    both reads must match the reference. ``stats`` receives what the windows saw."""
    problems: list[str] = []
    bad: set[str] = set()
    rels = sorted(reference)

    def note(rel: str, digest: str) -> None:
        if digest != reference[rel] and rel not in bad:
            bad.add(rel)
            problems.append(wording.format(rel=rel))

    if guard is None:
        for rel in rels:
            note(rel, _reread(root / rel, limiter))
        return problems, bad
    known = dict(sizes or {})
    for rel in rels:
        if rel not in known:
            known[rel] = (root / rel).stat().st_size
    files = max_files if max_files is not None else BATCH_FILES
    nbytes = max_bytes if max_bytes is not None else BATCH_BYTES
    windows = _windows(rels, known, files, nbytes, guard.min_window())
    stats = stats if stats is not None else {}
    total = sum(known[rel] for rel in rels)
    if total < guard.min_window():
        stats["too_small"] = True
        for rel in rels:
            note(rel, _reread(root / rel, limiter))
        return problems, bad
    ratios: list[float] = []
    retries = device_total = 0
    for number, window in enumerate(windows, 1):
        outcome = (False, 0, 0)
        for attempt in (1, 2):
            reads = []
            for rel in window:
                digest, device = guard.read(root / rel, limiter)
                note(rel, digest)
                reads.append((known[rel], device))
            outcome = guard.served(reads)
            if outcome[0]:
                break
            if attempt == 1:
                retries += 1
        ok, device, logical = outcome
        device_total += device
        if logical:
            ratios.append(device / logical)
        if not ok:
            problems.append(f"the read-back served {device} of {logical} bytes from the device in window {number}; "
                            "the copy cannot be confirmed from the disk")
    ratios.sort()
    stats.update(windows=len(windows), window_retries=retries, readback_logical_bytes=total, readback_device_bytes=device_total,
                 window_ratio_min=ratios[0] if ratios else None,
                 window_ratio_median=(ratios[len(ratios) // 2] if len(ratios) % 2 else (ratios[len(ratios) // 2 - 1] + ratios[len(ratios) // 2]) / 2) if ratios else None)
    return problems, bad


def _choose_method(dest_root: Path, requested: str, log: Callable[[str], None], phases: Any) -> tuple[str, Any, dict[str, Any]]:
    """The copy method of an export: ``(method, guard, info)``. The batch method (with a read guard) is used only where the
    device read counter was seen to move for the destination; everywhere else the per-file flush method runs."""
    info: dict[str, Any] = {"method": "legacy", "method_reason": "", "guard": "", "probe_ratio": None}
    if requested == "batch":
        return "batch", None, {**info, "method": "batch", "method_reason": "explicit", "guard": "none (explicit)"}
    if requested == "legacy":
        return "legacy", None, {**info, "method_reason": "sentinel", "guard": "skipped (legacy)"}
    if not _guard_applies():
        return "legacy", None, {**info, "method_reason": "guard not applicable", "guard": "not applicable"}
    test = _self_test_read(dest_root)
    info["probe_ratio"] = test["ratio"]
    if test["passed"]:
        return "batch", _ReadGuard(), {**info, "method": "batch", "method_reason": "self-test passed", "guard": "device_checked"}
    log(f"[archive] read self-test failed ({test['reason']}); the per-file flush method is used")
    return "legacy", None, {**info, "method_reason": "self-test failed", "guard": f"self-test failed ({test['reason']})"}


def _apply_method(limiter: RateLimiter, method: str) -> None:
    """Set the limiter up for ``method`` before its first ``wait``: the per-file flush method keeps its larger floor and
    sleeps every delay on its own."""
    if method == "legacy":
        if limiter.file_min_bytes is None:
            limiter.file_min_bytes = LEGACY_FILE_MIN_BYTES
        limiter.min_sleep = 0.0


def export_shard(run_dir: Path, dest_root: Path, *, remove_source: bool = False,
                 log: Callable[[str], None] = lambda *_: None, limiter: RateLimiter | None = None,
                 staged: bool = False, require_compaction: bool = False,
                 batch_files: int | None = None, batch_bytes: int | None = None,
                 clock: Callable[[], float] = time.monotonic, method: str | None = None,
                 guard: Any = None, phases: Any = None) -> dict[str, Any]:
    """Copy ``run_dir`` to ``dest_root/<run name>``, verify it, and with ``remove_source`` free the space it took.

    Raises ``ArchiveRefused`` (having removed nothing) when the run did not finish cleanly or any check fails.

    ``staged`` builds the copy in ``<run name>.partial`` and renames it to the final name only after every check passed, so the
    final name never holds an unchecked copy; a partial directory left by an earlier attempt is reused file by file (a file
    is kept only when its bytes, read from the disk, hash the same as the source). ``limiter`` bounds the bytes written and
    the bytes read back from the destination (see ``RateLimiter``). Without ``staged`` the copy is made in place and
    read back twice (the original behaviour of ``export-shard``). ``require_compaction`` compacts a run that is not compacted
    yet (``ensure_compacted``) and refuses it when that does not work.
    """
    global _PHASES
    ph = phases if phases is not None else PhaseClock(clock)
    ph.clock = clock
    saved, _PHASES = _PHASES, ph
    try:
        return _export_shard(run_dir, dest_root, remove_source=remove_source, log=log, limiter=limiter, staged=staged,
                             require_compaction=require_compaction, batch_files=batch_files, batch_bytes=batch_bytes,
                             clock=clock, method=method, guard=guard, phases=ph)
    except BaseException:
        ph.fail()
        raise
    finally:
        ph.close()
        _PHASES = saved


def _export_shard(run_dir: Path, dest_root: Path, *, remove_source: bool = False,
                 log: Callable[[str], None] = lambda *_: None, limiter: RateLimiter | None = None,
                 staged: bool = False, require_compaction: bool = False,
                 batch_files: int | None = None, batch_bytes: int | None = None,
                 clock: Callable[[], float] = time.monotonic, method: str | None = None,
                 guard: Any = None, phases: Any = None) -> dict[str, Any]:
    """The body of ``export_shard``; ``phases`` is always a ``PhaseClock`` here."""
    phases.begin("setup", "setup_s")
    run_dir, dest_root = Path(run_dir).resolve(), Path(dest_root)
    try:
        manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ArchiveRefused(f"{run_dir} has no readable manifest ({exc})") from exc
    if not manifest.get("complete") or manifest.get("stage_errors") or manifest.get("status") != "finished":
        raise ArchiveRefused("the manifest does not say the run finished cleanly")
    if (run_dir / "work").exists():
        raise ArchiveRefused("the run still has a work/ directory")
    dest = dest_root / run_dir.name
    prior = _read(run_dir / RECORD)
    max_files = batch_files if batch_files is not None else BATCH_FILES
    max_bytes = batch_bytes if batch_bytes is not None else BATCH_BYTES
    chosen_once: list[tuple[str, Any, dict[str, Any]]] = []

    def _slept() -> float:
        return limiter.waited if limiter is not None else 0.0

    def resolve() -> tuple[str, Any, dict[str, Any]]:
        """The method of this export, chosen the first time it is asked for and the same afterwards."""
        if not chosen_once:
            requested = method if method is not None else DEFAULT_METHOD
            if requested == "batch":
                how = ("batch", guard, {"method": "batch", "method_reason": "explicit", "probe_ratio": None,
                                        "guard": "device_checked" if guard is not None else "none (explicit)"})
            elif requested in ("auto", "legacy"):
                how = _choose_method(dest_root, requested, log, phases)
            else:
                raise ValueError(f"unknown archive method {requested!r}")
            if limiter is not None:
                _apply_method(limiter, how[0])
            if how[2].get("guard") != "device_checked":
                log(f"[archive] WEAK-READBACK {run_dir.name}: guard={how[2].get('guard')} reason={how[2].get('method_reason')}")
            chosen_once.append(how)
            phases.set(**how[2])
        return chosen_once[0]

    if prior.get("verified") and prior.get("removed_source") and not (run_dir / "normalized").exists():
        return {**prior, "status": "unchanged"}             # already exported and emptied
    if prior.get("verified") and prior.get("removal_started") and not prior.get("removed_source") and _removal_under_way(run_dir, dest):
        resume_guard = None
        if staged:
            how = resolve()
            resume_guard = how[1] if how[0] == "batch" else None
        phases.begin("readback", "readback_s")
        _check_before_removal(run_dir, dest, limiter, resume_guard, max_files=max_files, max_bytes=max_bytes)   # what is left of the source is not trusted on the strength of an old record
        phases.begin("remove", "remove_s")
        _remove(run_dir)                                   # an earlier attempt checked the copy and was part way through removing the source
        prior["removed_source"] = True
        phases.begin("finalize")
        _write_json(run_dir / RECORD, prior)
        return {**prior, "status": "unchanged"}
    if dest.resolve() == run_dir or run_dir in dest.resolve().parents:
        raise ArchiveRefused("the destination is inside the run directory")
    work = dest_root / (run_dir.name + PARTIAL) if staged else dest
    if staged and (dest.exists() or work.exists()):
        _refuse_if_source_lost(run_dir, dest, work, manifest, prior)
    if require_compaction:
        ensure_compacted(run_dir, log)
        manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
    token = None
    slept0 = copy_slept = read_slept = None         # what the limiter had slept when each part began
    reuse_slept, kept = 0.0, 0
    copied: dict[str, str] = {}
    barrier: _Barrier | None = None
    barrier_stats: dict[str, Any] = {}             # what the flushes of this export did, for the caller's records
    chosen, chosen_guard = "legacy", None
    method_info: dict[str, Any] = {}               # how the method was chosen, for the caller's records
    readback_stats: dict[str, Any] = {}            # what the windows of the read-back saw
    if staged:
        dest_root.mkdir(parents=True, exist_ok=True)
        chosen, chosen_guard, method_info = resolve()
        method_info = dict(method_info)
        phases.set(**method_info)
        token = _METHOD.set(chosen)
    try:
        if staged and dest.exists():                        # a copy that was renamed into place but whose source is still here: check it again
            if work.exists():
                shutil.rmtree(work)
            os.replace(dest, work)
        reused = staged and work.exists()
        work.mkdir(parents=True, exist_ok=True)
        if staged:
            barrier = _Barrier(work, log, clock)
            if chosen == "legacy" and reused:
                # files an earlier attempt left may not have been flushed (the batch method does not flush each one)
                barrier.flush([Path(here) / name for here, _dirs, names in os.walk(work) for name in names])
        batching = staged and chosen == "batch"
        names = _files(run_dir)
        pending: list[Path] = []                   # files of the batch under way, kept ones included
        pending_bytes = 0
        sizes: dict[str, int] = {}
        slept0 = _slept()
        phases.begin("copy")
        for rel in names:
            src, target = run_dir / rel, work / rel
            want_size = src.stat().st_size
            if target.is_file() and target.stat().st_size == want_size:
                phases.begin("reuse", "reuse_s")
                slept1 = _slept()
                have = _reread(target, limiter) if staged else sha256_of(target)
                same = have == sha256_of(src)
                reuse_slept += _slept() - slept1
                phases.begin("copy")
                if same:
                    copied[rel], sizes[rel] = have, want_size           # a repeated export keeps what is already there
                    kept += 1
                    if batching:
                        pending.append(target)
                        pending_bytes += want_size
                        if len(pending) >= max_files or pending_bytes >= max_bytes:
                            if limiter is not None:
                                limiter.settle()
                            phases.begin("barrier")
                            barrier.flush(pending)
                            phases.begin("copy")
                            pending, pending_bytes = [], 0
                    continue
            copied[rel], sizes[rel] = (_copy_bounded(src, target, limiter) if staged else _copy(src, target))
            if batching:
                pending.append(target)
                pending_bytes += sizes[rel]
                if len(pending) >= max_files or pending_bytes >= max_bytes:
                    if limiter is not None:
                        limiter.settle()
                    phases.begin("barrier")
                    barrier.flush(pending)
                    phases.begin("copy")
                    pending, pending_bytes = [], 0
        if staged and limiter is not None:
            limiter.settle()
        if staged:
            _clear_strays(work, set(copied))
        if batching and pending:
            phases.begin("barrier")
            barrier.flush(pending)
        copy_slept = _slept()
        phases.begin("verify", "verify_s")
        problems = verify_copy(run_dir, work, copied)
        if staged:                                   # one more read of the copy, independent of the copy step
            phases.begin("readback", "readback_s")
            read_slept = _slept()
            found, _bad = _read_back(work, copied, limiter, chosen_guard if chosen == "batch" else None, sizes=sizes,
                                     wording="{rel} changed on the destination after it was copied",
                                     stats=readback_stats, max_files=max_files, max_bytes=max_bytes)
            problems.extend(found)
            if readback_stats.get("too_small") and method_info.get("guard") == "device_checked":
                method_info["guard"] = "too_small"
                phases.set(guard="too_small")
        else:
            for rel, sha in sorted(copied.items()):
                if sha256_of(work / rel) != sha:
                    problems.append(f"{rel} changed on the destination after it was copied")
        if staged and limiter is not None:
            limiter.settle()
        phases.close()
    finally:
        phases.close()
        if slept0 is not None:
            phases.add("copy_sleep_s", (copy_slept if copy_slept is not None else _slept()) - slept0 - reuse_slept)
        if read_slept is not None:
            phases.add("readback_sleep_s", _slept() - read_slept)
        phases.set(files_copied=len(copied) - kept, files_kept=kept, **{k: v for k, v in readback_stats.items() if k != "too_small"})
        if barrier is not None:
            barrier_stats.update(sync_mode=barrier.mode, sync_fallback=barrier.sync_fallback, barriers=barrier.count,
                                 barrier_s=barrier.seconds, barrier_s_max=barrier.seconds_max)
            phases.set(**barrier_stats)
            barrier.close()
        if token is not None:
            _METHOD.reset(token)
    phases.begin("finalize")
    record = {"verified": not problems, "problems": problems[:50], "run_id": manifest.get("run_id"), "source": str(run_dir),
              "destination": str(dest), "files": len(copied), "bytes": sum(sizes.values()), "verified_at": time.time(),
              "checked": "output_checksums, raw_sha256 of the tool jobs, and a second read of every copied file"}
    _write_json(work / VERIFICATION, {**record, "sha256": dict(sorted(copied.items()))})
    if staged:
        _sync_file(work / VERIFICATION)
    if problems:
        phases.begin("verify")
        raise ArchiveRefused(f"{len(problems)} problem(s), nothing was removed: " + "; ".join(problems[:3]))
    if staged:
        _sync_tree(work)                                    # the names of every file are on the disk before the copy gets its final name
        os.replace(work, dest)                              # the one step that makes the copy visible under its final name
        _sync_dir(dest_root)
    extra: dict[str, Any] = {}
    if staged:
        raw = [rel for rel in copied if rel.startswith("raw/")]
        extra["copy"] = {"method": chosen, "sync": barrier_stats.get("sync_mode"), "sync_fallback": barrier_stats.get("sync_fallback"),
                         "guard": method_info.get("guard"), "revision": 2, "raw_files": len(raw),
                         "raw_bytes": sum(sizes[rel] for rel in raw)}
    record["removed_source"] = False
    _write_json(run_dir / RECORD, {**record, **extra})
    if remove_source:
        _write_json(run_dir / RECORD, {**record, "removal_started": True, **extra})
        phases.begin("remove", "remove_s")
        _remove(run_dir)
        phases.begin("finalize")
        record["removed_source"] = True
        _write_json(run_dir / RECORD, {**record, **extra})
        log(f"[archive] {run_dir.name}: {record['bytes']} bytes moved to {dest}")
    return {**record, "status": "exported"}


# ---------------------------------------------------------------- the worker process

KEEP_SOURCE_MAX = 6                                # most archives that one keep_source file can ask to keep
KEEP_SOURCE_SECONDS = 72 * 3600                    # a keep_source file older than this is ignored


def _read_copy_method(sentinels: Path | None) -> str | None:
    """``"legacy"`` when the file ``copy_method`` next to the control file holds exactly that word, else None (the default)."""
    if sentinels is None:
        return None
    try:
        text = (sentinels / "copy_method").read_bytes().decode("utf-8", "replace")
    except OSError:
        return None
    return "legacy" if text.strip() == "legacy" else None


def _read_keep_source(sentinels: Path | None, log: Callable[[str], None]) -> tuple[int, str | None] | None:
    """``(count, run named by the last line or None)`` of a valid ``keep_source`` file, else None. Valid: a whole number from 1 to
    ``KEEP_SOURCE_MAX`` on the first line, optionally ``last=<run>`` on the second, and a file not older than 72 hours."""
    if sentinels is None:
        return None
    path = sentinels / "keep_source"
    try:
        age = time.time() - path.stat().st_mtime
        lines = path.read_bytes().decode("utf-8", "replace").splitlines()
    except OSError:
        return None
    while lines and not lines[-1].strip():
        lines.pop()
    first = lines[0].strip() if lines else ""
    last = None
    if len(lines) == 2 and lines[1].strip().startswith("last="):
        last = lines[1].strip()[len("last="):]
    if not re.fullmatch(r"[0-9]+", first) or len(lines) > 2 or (len(lines) == 2 and last is None):
        log("[archive] keep_source: ignored, the content is not valid")
    elif not 1 <= int(first) <= KEEP_SOURCE_MAX:
        log(f"[archive] keep_source: ignored, {first} is not between 1 and {KEEP_SOURCE_MAX}")
    elif age < 0 or age > KEEP_SOURCE_SECONDS:
        log("[archive] keep_source: ignored, the file is older than 72 hours")
    else:
        return int(first), last
    return None


def _consume_keep_source(sentinels: Path | None, keep: tuple[int, str | None], run_name: str, log: Callable[[str], None]) -> str:
    """Count one archive off the ``keep_source`` file (delete it at 1) unless it already names this run. Returns ``"done"``,
    ``"not needed"`` or ``"failed"``; a failure leaves the count as it was."""
    count, last = keep
    if sentinels is None or last == run_name:
        return "not needed"
    path, tmp = sentinels / "keep_source", sentinels / "keep_source.tmp"
    try:
        if count <= 1:
            path.unlink(missing_ok=True)
        else:
            made = path.stat()                           # the 72 hours run from when the file was made
            tmp.write_text(f"{count - 1}\nlast={run_name}\n", encoding="utf-8")
            os.utime(tmp, ns=(made.st_atime_ns, made.st_mtime_ns))
            os.replace(tmp, path)
    except OSError as exc:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        log(f"[archive] keep_source: the count could not be lowered ({type(exc).__name__}: {exc})")
        return "failed"
    log(f"[archive] keep_source: {count - 1} left")
    return "done"

def run_worker(run_dir: Path | str, dest_root: Path | str, result_path: Path | str, *, control_path: Path | str | None = None,
               rate_mb_per_s: float = 0.0, remove_source: bool = True, require_compaction: bool = False,
               file_min_kib: float | None = None, log: Callable[[str], None] = lambda *_: None,
               clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep,
               sys_root: Path | str = "/sys", lower: bool = True) -> int:
    """Export one shard as the archive worker: low priority, bounded rate, result in ``result_path``. Returns the exit code
    (0 done, ``EXIT_REFUSED``, ``EXIT_FAILED``). The result file is written in every case that the process survives; the
    campaign state is never touched here."""
    started = clock()
    info = lower_priority(dest_root, sys_root=sys_root) if lower else {"nice": None, "ionice": "not applied", "scheduler": None}
    state = {"priority": info, "escalated": False}

    def on_mode(mode: str) -> None:
        if mode == "normal":
            state["escalated"] = True
            state["priority"] = normal_priority(info)
        log(f"[archive] mode {mode}")

    limiter = RateLimiter(rate_mb_per_s * 1_000_000, clock=clock, sleep=sleep, control=control_path, on_mode=on_mode,
                         min_sleep=MIN_SLEEP_SECONDS,
                         file_min_bytes=None if file_min_kib is None else int(file_min_kib * 1024))
    result: dict[str, Any] = {"run_dir": str(run_dir), "destination": str(Path(dest_root) / Path(run_dir).name), "pid": os.getpid()}
    result["keep_decrement"] = "not needed"
    code = 0
    outcome = "done"
    phases = PhaseClock(clock)
    keep = None
    try:
        phases.begin("setup", "setup_s")
        sentinels = Path(control_path).parent if control_path is not None else None
        method = _read_copy_method(sentinels)
        keep = _read_keep_source(sentinels, log)
        if keep is not None:
            remove_source = False
            log("[archive] keep_source: this archive keeps its source")
        done = export_shard(Path(run_dir), Path(dest_root), remove_source=remove_source, log=log, limiter=limiter, staged=True,
                             require_compaction=require_compaction, method=method, clock=clock, phases=phases)
        result.update(status="done", bytes=done.get("bytes"), files=done.get("files"), removed_source=bool(done.get("removed_source")),
                      outcome=done.get("status"), destination=done.get("destination", result["destination"]))
        if keep is not None:
            result["keep_decrement"] = _consume_keep_source(sentinels, keep, Path(run_dir).name, log)
    except ArchiveRefused as exc:
        result.update(status="failed", error=f"ArchiveRefused: {exc}"[:500])
        code, outcome = EXIT_REFUSED, "refused"
    except Exception as exc:                                   # destination missing or full, a read error: nothing was removed
        result.update(status="failed", error=f"{type(exc).__name__}: {exc}"[:500])
        code, outcome = EXIT_FAILED, "failed"
    if code:
        phases.fail()
    phases.close()
    fields = phases.export()
    fields.update(slept_actual=round(limiter.slept_actual, 3), sleeps=limiter.sleeps, file_min_bytes=limiter.floor(),
                  min_sleep=limiter.min_sleep, kept_source=keep is not None)
    result.update(seconds=round(max(clock() - started, 0.0), 3), slept_seconds=round(limiter.waited, 3), **state, **fields)
    log(f"[archive] {Path(run_dir).name}: phases outcome={outcome} method={fields['method']} guard={fields['guard']} "
        f"sync={fields['sync_mode']} barriers={fields['barriers']} barrier_s={fields['barrier_s']} setup_s={fields['setup_s']} "
        f"src_read_s={fields['src_read_s']} dst_write_s={fields['dst_write_s']} copy_sleep_s={fields['copy_sleep_s']} "
        f"readback_s={fields['readback_s']} readback_sleep_s={fields['readback_sleep_s']} remove_s={fields['remove_s']} "
        f"slept={result['slept_seconds']} slept_actual={fields['slept_actual']} windows={fields['windows']} "
        f"ratio_min={fields['window_ratio_min']} failed_phase={fields['failed_phase']}")
    _write_json(Path(result_path), result)
    return code
