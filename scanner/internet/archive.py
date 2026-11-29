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

import hashlib
import json
import os
import re
import shutil
import subprocess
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
# Every file costs the rate limiter at least this many bytes of its budget, on the write and again on the read-back. A rotating
# disk spends several milliseconds per file on seeks, the flush and the rename whatever the size, so a shard of thousands of small
# files would otherwise load the disk far beyond what its bytes suggest. 256 KiB is about 20 ms at 12 MB/s. An estimate of what
# one file costs.
FILE_MIN_BYTES = 256 * 1024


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
                 control: Path | str | None = None, on_mode: Callable[[str], None] | None = None) -> None:
        self.rate, self.clock, self.sleep = float(rate), clock, sleep
        self.control, self.on_mode = None if control is None else Path(control), on_mode
        self.mode = "idle"                         # "idle": bounded and at low priority; "normal": neither
        self.waited = 0.0                          # seconds slept in total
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
            if self.on_mode is not None:
                self.on_mode(mode)

    def wait(self, nbytes: int) -> None:
        self._look()
        if self.mode == "normal" or self.rate <= 0:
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
        limiter.wait(max(0, FILE_MIN_BYTES - size))      # a small file still costs the disk its seeks
    return digest.hexdigest()


def _copy_bounded(src: Path, dst: Path, limiter: RateLimiter | None) -> tuple[str, int]:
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
                limiter.wait(max(0, FILE_MIN_BYTES - size))      # a small file still costs the disk its seeks, its flush and its rename
            fout.flush()
            os.fsync(fout.fileno())
        os.replace(tmp, dst)
    finally:
        tmp.unlink(missing_ok=True)
    return digest.hexdigest(), size


def _sync_file(path: Path) -> None:
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _sync_dir(path: Path) -> None:
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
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


def _check_before_removal(run_dir: Path, dest: Path, limiter: RateLimiter | None) -> None:
    """Before the rest of a partly removed source is deleted: every file the verification record lists must still hash as
    recorded on the destination (read from the disk, it may be the only copy left), and every listed file that is still in the
    source must hash as recorded there too. Raises ``ArchiveRefused`` otherwise; nothing is removed."""
    listed = _read(dest / VERIFICATION).get("sha256") or {}
    problems = []
    for rel, want in sorted(listed.items()):
        if _reread(dest / rel, limiter) != want:
            problems.append(f"{rel} on the destination no longer matches the verification record")
        elif (run_dir / rel).exists() and sha256_of(run_dir / rel) != want:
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


def export_shard(run_dir: Path, dest_root: Path, *, remove_source: bool = False,
                 log: Callable[[str], None] = lambda *_: None, limiter: RateLimiter | None = None,
                 staged: bool = False, require_compaction: bool = False) -> dict[str, Any]:
    """Copy ``run_dir`` to ``dest_root/<run name>``, verify it, and with ``remove_source`` free the space it took.

    Raises ``ArchiveRefused`` (having removed nothing) when the run did not finish cleanly or any check fails.

    ``staged`` builds the copy in ``<run name>.partial`` and renames it to the final name only after every check passed, so the
    final name never holds an unchecked copy; a partial directory left by an earlier attempt is reused file by file (a file
    is kept only when its bytes, read from the disk, hash the same as the source). ``limiter`` bounds the bytes written and
    the bytes read back from the destination (see ``RateLimiter``). Without ``staged`` the copy is made in place and
    read back twice (the original behaviour of ``export-shard``). ``require_compaction`` compacts a run that is not compacted
    yet (``ensure_compacted``) and refuses it when that does not work.
    """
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
    if prior.get("verified") and prior.get("removed_source") and not (run_dir / "normalized").exists():
        return {**prior, "status": "unchanged"}             # already exported and emptied
    if prior.get("verified") and prior.get("removal_started") and not prior.get("removed_source") and _removal_under_way(run_dir, dest):
        _check_before_removal(run_dir, dest, limiter)      # what is left of the source is not trusted on the strength of an old record
        _remove(run_dir)                                   # an earlier attempt checked the copy and was part way through removing the source
        prior["removed_source"] = True
        _write_json(run_dir / RECORD, prior)
        return {**prior, "status": "unchanged"}
    if dest.resolve() == run_dir or run_dir in dest.resolve().parents:
        raise ArchiveRefused("the destination is inside the run directory")
    if require_compaction:
        ensure_compacted(run_dir, log)
        manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
    work = dest_root / (run_dir.name + PARTIAL) if staged else dest
    if staged:
        dest_root.mkdir(parents=True, exist_ok=True)
        if dest.exists():                                   # a copy that was renamed into place but whose source is still here: check it again
            if work.exists():
                shutil.rmtree(work)
            os.replace(dest, work)
    work.mkdir(parents=True, exist_ok=True)
    copied: dict[str, str] = {}
    sizes: dict[str, int] = {}
    for rel in _files(run_dir):
        src, target = run_dir / rel, work / rel
        want_size = src.stat().st_size
        if target.is_file() and target.stat().st_size == want_size:
            have = _reread(target, limiter) if staged else sha256_of(target)
            if have == sha256_of(src):
                copied[rel], sizes[rel] = have, want_size           # a repeated export keeps what is already there
                continue
        copied[rel], sizes[rel] = (_copy_bounded(src, target, limiter) if staged else _copy(src, target))
    if staged:
        _clear_strays(work, set(copied))
    problems = verify_copy(run_dir, work, copied)
    for rel, sha in sorted(copied.items()):      # one more read of the copy, independent of the copy step
        if (_reread(work / rel, limiter) if staged else sha256_of(work / rel)) != sha:
            problems.append(f"{rel} changed on the destination after it was copied")
    record = {"verified": not problems, "problems": problems[:50], "run_id": manifest.get("run_id"), "source": str(run_dir),
              "destination": str(dest), "files": len(copied), "bytes": sum(sizes.values()), "verified_at": time.time(),
              "checked": "output_checksums, raw_sha256 of the tool jobs, and a second read of every copied file"}
    _write_json(work / VERIFICATION, {**record, "sha256": dict(sorted(copied.items()))})
    if staged:
        _sync_file(work / VERIFICATION)
    if problems:
        raise ArchiveRefused(f"{len(problems)} problem(s), nothing was removed: " + "; ".join(problems[:3]))
    if staged:
        _sync_tree(work)                                    # the names of every file are on the disk before the copy gets its final name
        os.replace(work, dest)                              # the one step that makes the copy visible under its final name
        _sync_dir(dest_root)
    record["removed_source"] = False
    _write_json(run_dir / RECORD, record)
    if remove_source:
        _write_json(run_dir / RECORD, {**record, "removal_started": True})
        _remove(run_dir)
        record["removed_source"] = True
        _write_json(run_dir / RECORD, record)
        log(f"[archive] {run_dir.name}: {record['bytes']} bytes moved to {dest}")
    return {**record, "status": "exported"}


# ---------------------------------------------------------------- the worker process

def run_worker(run_dir: Path | str, dest_root: Path | str, result_path: Path | str, *, control_path: Path | str | None = None,
               rate_mb_per_s: float = 0.0, remove_source: bool = True, require_compaction: bool = False,
               log: Callable[[str], None] = lambda *_: None,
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

    limiter = RateLimiter(rate_mb_per_s * 1_000_000, clock=clock, sleep=sleep, control=control_path, on_mode=on_mode)
    result: dict[str, Any] = {"run_dir": str(run_dir), "destination": str(Path(dest_root) / Path(run_dir).name), "pid": os.getpid()}
    code = 0
    try:
        done = export_shard(Path(run_dir), Path(dest_root), remove_source=remove_source, log=log, limiter=limiter, staged=True,
                             require_compaction=require_compaction)
        result.update(status="done", bytes=done.get("bytes"), files=done.get("files"), removed_source=bool(done.get("removed_source")),
                      outcome=done.get("status"), destination=done.get("destination", result["destination"]))
    except ArchiveRefused as exc:
        result.update(status="failed", error=f"ArchiveRefused: {exc}"[:500])
        code = EXIT_REFUSED
    except Exception as exc:                                   # destination missing or full, a read error: nothing was removed
        result.update(status="failed", error=f"{type(exc).__name__}: {exc}"[:500])
        code = EXIT_FAILED
    result.update(seconds=round(max(clock() - started, 0.0), 3), slept_seconds=round(limiter.waited, 3), **state)
    _write_json(Path(result_path), result)
    return code
