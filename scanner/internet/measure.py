"""Measurement streams of the decoupled coordinator.

The coordinator writes a few small files into the campaign directory (never into a shard's run directory) so that a
long campaign can be explained afterwards:

* ``decisions.csv``     each scheduling decision with its inputs and reason
* ``moves.csv``         each move of a shard's files between disks
* ``attempts.csv``      every attempt of every stage
* ``disk_1min.csv``     per-disk counters from ``/proc/diskstats``, once a minute
* ``capacity_5min.csv`` free space per mount and bytes of active, finished and archive-waiting shards, every 5 minutes, each row with the
                        1-minute load average (one small file read per sample)
* ``dstate.csv``        stage workers that are in uninterruptible sleep (state D), every 10 seconds
* ``cgroup_10s.csv``    memory counters of a stage's own cgroup, every 10 seconds
* ``coord_state.jsonl`` the coordinator's scheduling state, one line per change

Nothing here walks a directory tree or samples threads: sizes come from what the campaign state already records, and the
process and cgroup readers touch only the coordinator's own children. A stream that cannot be written or read never stops
or slows the campaign: the error is counted, logged once, and the next attempt waits ``RETRY_SECONDS``.

``proc_root``, ``sys_root``, the clock and the disk-usage function are parameters so that tests can use fake directories
and a fake clock. Every timer runs on that clock.
"""
from __future__ import annotations

import csv
import io
import json
import os
import re
import shutil
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable

RETRY_SECONDS = 30.0                    # a stream whose write failed is tried again no sooner than this
DSTATE_SECONDS = 10.0
CGROUP_SECONDS = 10.0
DISK_SECONDS = 60.0
CAPACITY_SECONDS = 300.0

COLUMNS: dict[str, tuple[str, ...]] = {
    "decisions": ("utc", "shard", "stage", "decision", "reason", "inputs"),
    "moves": ("utc", "shard", "kind", "source", "destination", "bytes", "seconds", "outcome", "note"),
    "attempts": ("shard", "stage", "run_no", "attempt_no", "start_utc", "end_utc", "seconds", "exit_code", "signal", "result",
                 "counted", "cause_class", "disk", "phase_reached", "phase_seconds", "hang_restarts", "memory_restarts",
                 "limiter_parks", "note"),
    "disk_1min": ("utc", "device", "reads", "reads_merged", "sectors_read", "ms_reading", "writes", "writes_merged",
                  "sectors_written", "ms_writing", "ios_in_progress", "ms_io", "ms_weighted_io"),
    "capacity_5min": ("utc", "kind", "name", "path", "total_bytes", "free_bytes", "shards", "bytes", "shards_with_known_size", "loadavg_1min"),
    "dstate": ("utc", "shard", "stage", "pid", "state", "in_d_since_utc", "wchan"),
    "cgroup_10s": ("utc", "shard", "stage", "pid", "cgroup", "memory_current", "memory_peak", "low", "high", "max", "oom",
                   "oom_kill", "oom_group_kill"),
}
FILES = {"decisions": "decisions.csv", "moves": "moves.csv", "attempts": "attempts.csv", "disk_1min": "disk_1min.csv",
         "capacity_5min": "capacity_5min.csv", "dstate": "dstate.csv", "cgroup_10s": "cgroup_10s.csv",
         "coord_state": "coord_state.jsonl"}
SWITCH = {"decisions": "log_decisions", "moves": "log_moves", "attempts": "log_attempts", "disk_1min": "log_disk_1min",
          "capacity_5min": "log_capacity_5min", "dstate": "log_dstate", "cgroup_10s": "log_cgroup_10s",
          "coord_state": "log_coord_state"}
NOT_A_DISK = re.compile(r"^(loop|ram|zram|fd|sr)\d*$")
PARTITION = re.compile(r"^((sd|vd|xvd|hd)[a-z]+|nvme\d+n\d+|mmcblk\d+|md\d+)p?\d+$")   # used only when /sys/block is unreadable
CSV_DEVICE_FIELDS = 11                  # the fields of a /proc/diskstats line that iostat uses


class Stream:
    """One append-only file written line by line. Errors are counted, never raised."""

    def __init__(self, name: str, path: Path, columns: tuple[str, ...] | None, enabled: bool, clock: Callable[[], float],
                 log: Callable[[str], None]) -> None:
        self.name, self.path, self.columns, self.enabled, self.clock, self.log = name, path, columns, enabled, clock, log
        self.rows = 0
        self.errors = 0
        self._fh: Any = None
        self._retry_at: float | None = None
        self._logged = False

    def _fail(self, exc: BaseException) -> None:
        self.errors += 1
        self._retry_at = self.clock() + RETRY_SECONDS
        if self._fh is not None:
            try:
                self._fh.close()
            except Exception:
                pass
            self._fh = None
        if not self._logged:
            self._logged = True
            try:
                self.log(f"[coordinator] measurement stream {self.path.name} cannot be written ({type(exc).__name__}: {exc}); "
                         "rows are dropped and counted, the campaign goes on")
            except Exception:
                pass

    def _header_text(self) -> str:
        """The header line to write on opening: when the file is empty, or its first line is not the header (a file cut short
        by a full disk). A file that does not end in a newline gets one first."""
        if self.columns is None:
            return ""
        buf = io.StringIO()
        csv.writer(buf, lineterminator="\n").writerow(self.columns)
        header = buf.getvalue()
        try:
            with open(self.path, "rb") as fh:
                first = fh.readline()
                if not first:
                    return header
                if first.decode("utf-8", errors="replace") == header:
                    return ""
                fh.seek(-1, os.SEEK_END)
                return ("" if fh.read(1) == b"\n" else "\n") + header
        except FileNotFoundError:
            return header

    def _line(self, row: Any) -> str:
        if self.columns is None:
            return json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n"
        buf = io.StringIO()
        csv.writer(buf, lineterminator="\n").writerow(["" if row.get(c) is None else row.get(c) for c in self.columns])
        return buf.getvalue()

    def write(self, row: Any) -> bool:
        if not self.enabled:
            return False
        try:
            if self._retry_at is not None and self.clock() < self._retry_at:
                self.errors += 1
                return False
            if self._fh is None:
                head = self._header_text()
                self._fh = open(self.path, "a", encoding="utf-8", newline="", buffering=1)
                if head:
                    self._fh.write(head)
                self._retry_at = None
            self._fh.write(self._line(row))
            self._fh.flush()
            self.rows += 1
            return True
        except Exception as exc:                # a measurement must never stop the campaign
            self._fail(exc)
            return False

    def close(self) -> None:
        if self._fh is not None:
            try:
                self._fh.close()
            except Exception:
                pass
            self._fh = None


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _nearest_dir(path: Path) -> Path:
    probe = Path(path)
    while not probe.exists() and probe.parent != probe:
        probe = probe.parent
    return probe


class Measurements:
    """All streams of one coordinator run. Every method is safe to call: none of them raises."""

    def __init__(self, cdir: Path, switches: Any = None, *, clock: Callable[[], float] = time.time,
                 proc_root: Path | str = "/proc", sys_root: Path | str = "/sys", own_pid: int | None = None,
                 usage: Callable[[Any], Any] = shutil.disk_usage, mounts: dict[str, Path | str] | None = None,
                 log: Callable[[str], None] = lambda _text: None, codes: dict[int, str] | None = None,
                 archive_configured: bool = False) -> None:
        self.cdir, self.clock, self.log = Path(cdir), clock, log
        self.proc_root, self.sys_root = Path(proc_root), Path(sys_root)
        self.own_pid = os.getpid() if own_pid is None else own_pid
        self.usage = usage
        self.mounts = {k: Path(v) for k, v in (mounts or {}).items()}
        self.codes = dict(codes or {})
        self.archive_configured = archive_configured
        self.streams: dict[str, Stream] = {}
        for name, filename in FILES.items():
            enabled = bool(getattr(switches, SWITCH[name], True))
            self.streams[name] = Stream(name, self.cdir / filename, COLUMNS.get(name), enabled, clock, log)
        self.read_errors: dict[str, int] = {"disk_1min": 0, "capacity_5min": 0, "dstate": 0, "cgroup_10s": 0}
        self._read_logged: set[str] = set()
        self.has_proc = self.proc_root.is_dir()
        self._due: dict[str, float] = {}
        self._open: dict[tuple[int, str], dict[str, Any]] = {}
        self._runs: dict[tuple[int, str], int] = {}
        self._phases: dict[int, dict[str, Any]] = {}      # stage_seconds of each shard as of the end of its last attempt
        self._d_since: dict[int, float] = {}
        self._last: dict[str, Any] = {}
        self._last_state: str | None = None

    # ----- helpers

    def utc(self, at: float | None = None) -> str:
        try:
            return datetime.fromtimestamp(self.clock() if at is None else at, UTC).isoformat(timespec="seconds")
        except (OverflowError, OSError, ValueError):
            return ""

    def _read_failed(self, name: str, exc: BaseException) -> None:
        self.read_errors[name] = self.read_errors.get(name, 0) + 1
        if name not in self._read_logged:
            self._read_logged.add(name)
            try:
                self.log(f"[coordinator] measurement sampler {name} cannot read its source ({type(exc).__name__}: {exc}); "
                         "failures are counted, the campaign goes on")
            except Exception:
                pass

    def _due_now(self, name: str, every: float) -> bool:
        now = self.clock()
        last = self._due.get(name)
        if last is None or now < last or now - last >= every:      # a clock set back starts a new interval
            self._due[name] = now
            return True
        return False

    def _disk_label(self, run_dir: Path) -> str:
        try:
            dev = os.stat(_nearest_dir(run_dir)).st_dev
            for label, path in self.mounts.items():
                if os.stat(_nearest_dir(path)).st_dev == dev:
                    return label
        except OSError:
            pass
        return ""

    # ----- decisions, moves

    def decision(self, shard: int | None, stage: str | None, decision: str, reason: str, **inputs: Any) -> None:
        try:
            self.streams["decisions"].write({"utc": self.utc(), "shard": shard, "stage": stage, "decision": decision,
                                             "reason": reason, "inputs": _json(inputs) if inputs else ""})
        except Exception:
            pass

    def decision_if_changed(self, key: str, value: Any, shard: int | None, stage: str | None, decision: str, reason: str,
                            **inputs: Any) -> None:
        """Write the decision only when ``value`` differs from the one last seen under ``key``."""
        if self._last.get(key) == value:
            return
        self._last[key] = value
        self.decision(shard, stage, decision, reason, **inputs)

    def move(self, shard: int | None, kind: str, source: Any, destination: Any, nbytes: int | None = None,
             seconds: float | None = None, outcome: str = "done", note: str = "") -> None:
        try:
            self.streams["moves"].write({"utc": self.utc(), "shard": shard, "kind": kind, "source": source,
                                         "destination": destination, "bytes": nbytes,
                                         "seconds": None if seconds is None else round(seconds, 3), "outcome": outcome, "note": note})
        except Exception:
            pass

    @staticmethod
    def archived_marks(state: dict[str, Any]) -> dict[str, Any]:
        """The archive record of every shard, to compare before and after an archive pass."""
        try:
            return {k: e.get("archived_to") for k, e in state["shard_states"].items()}
        except Exception:
            return {}

    def archive_moves(self, state: dict[str, Any], before: dict[str, Any], started: float) -> None:
        """One ``moves.csv`` row for every shard that an archive pass exported since ``before``."""
        try:
            seconds = max(self.clock() - started, 0.0)
            for key, entry in state["shard_states"].items():
                if entry.get("archived_to") and not before.get(key):
                    self.move(int(key), "archive", entry.get("run_dir"), entry.get("archived_to"), entry.get("disk_bytes"),
                              seconds, "done", "source removed" if entry.get("source_removed") else "source kept")
        except Exception:
            pass

    # ----- attempts

    def attempt_start(self, shard: int, stage: str, attempt_no: int, run_dir: Path, parks: int = 0) -> None:
        try:
            run_no = self._runs[(shard, stage)] = self._runs.get((shard, stage), 0) + 1
            self._open[(shard, stage)] = {"t0": self.clock(), "run_no": run_no, "attempt_no": attempt_no,
                                          "disk": self._disk_label(Path(run_dir)),
                                          "parks": parks, "cause": None}
        except Exception:
            pass

    def set_cause(self, shard: int, stage: str, cause: str) -> None:
        """Name the cause of the end of the running attempt (for example ``hang``, ``memory``, ``operator``)."""
        info = self._open.get((shard, stage))
        if info is not None:
            info["cause"] = cause

    def orphan_attempt(self, shard: int, stage: str, attempt_no: int, note: str = "coordinator gone") -> None:
        """A row for an attempt whose end was never seen (the coordinator died while the stage was running)."""
        try:
            self.streams["attempts"].write({"shard": shard, "stage": stage, "attempt_no": attempt_no, "result": "unknown",
                                            "cause_class": "coordinator_stopped", "note": note})
        except Exception:
            pass

    def classify(self, rc: int | None, status: str, stopping: bool, record: dict[str, Any] | None = None) -> str:
        if rc is None:
            return "coordinator_stopped"
        if rc == 0:
            if (record or {}).get("stop_reason") == "zero_responsive":
                return "zero_responsive"
            return "ok" if status == "done" else "not_finished"
        if rc in self.codes:
            return self.codes[rc]
        if stopping:
            return "stopped"
        return "signal" if rc < 0 else "error"

    def attempt_end(self, shard: int, stage: str, rc: int | None, record: dict[str, Any], attempts_before: int,
                    stopping: bool, manifest: dict[str, Any], note: str = "") -> None:
        try:
            info = self._open.pop((shard, stage), None)
            if info is None:
                return
            status = record.get("status")
            counted = record.get("attempts", 0) > attempts_before
            cause = info["cause"] or self.classify(rc, status, stopping, record)
            if status == "done":
                result = "ok"
            elif status == "failed":
                result = "failed"
            elif counted:
                result = "retry"
            elif record.get("limiter_parks", 0) > info["parks"]:
                result = "parked"
            else:
                result = "not_counted"
            now = self.clock()
            seconds_now = manifest.get("stage_seconds") or {}
            seen = self._phases.get(shard, {})
            new = {k: v for k, v in seconds_now.items() if seen.get(k) != v} if isinstance(seconds_now, dict) else {}
            if isinstance(seconds_now, dict) and seconds_now:
                self._phases[shard] = dict(seconds_now)
            self.streams["attempts"].write({
                "shard": shard, "stage": stage, "run_no": info["run_no"], "attempt_no": info["attempt_no"],
                "start_utc": self.utc(info["t0"]), "end_utc": self.utc(now), "seconds": round(max(now - info["t0"], 0.0), 3),
                "exit_code": rc if rc is not None and rc >= 0 else "", "signal": -rc if rc is not None and rc < 0 else "",
                "result": result, "counted": "yes" if counted else "no", "cause_class": cause, "disk": info["disk"],
                "phase_reached": list(new)[-1] if new else "", "phase_seconds": _json(new) if new else "",
                "hang_restarts": record.get("hang_restarts", 0), "memory_restarts": record.get("memory_restarts", 0),
                "limiter_parks": record.get("limiter_parks", 0), "note": note})
        except Exception:
            pass

    # ----- coordinator state

    def coord_state(self, shards: dict[int, dict[str, Any]], jobs: Any, stopping: Any, halted: Any, blocked: str | None,
                    limiter_down: bool) -> None:
        """Append the scheduling state when it differs from the last line written. Heartbeats and times are not part of it."""
        stream = self.streams["coord_state"]
        if not stream.enabled:
            return
        try:
            flight: dict[str, Any] = {}
            done = pending = 0
            for i, entry in shards.items():
                stages = entry["stages"]
                if all(s["status"] == "done" for s in stages.values()):
                    done += 1
                elif all(s["status"] == "pending" and not s.get("attempts") for s in stages.values()):
                    pending += 1
                else:
                    flight[str(i)] = {n: [s["status"], s.get("attempts", 0), s.get("limiter_parks", 0), s.get("hang_restarts", 0),
                                          s.get("memory_restarts", 0), 1 if (s.get("not_before") or 0) > self.clock() else 0]
                                      for n, s in stages.items()}
            snap = {"blocked": blocked, "done": done, "halted": (halted or {}).get("reason") if halted else None,
                    "in_flight": flight, "limiter_down": bool(limiter_down), "pending": pending,
                    "running": sorted(f"{i}:{n}" for (i, n) in jobs), "stopping": (stopping or {}).get("reason") if stopping else None}
            text = _json(snap)
            if text == self._last_state:
                return
            self._last_state = text
            stream.write({"utc": self.utc(), **snap})
        except Exception:
            pass

    # ----- samplers

    def poll(self, jobs: dict[tuple[int, str], int | None], state: dict[str, Any]) -> None:
        """Run the samplers that are due. ``jobs`` maps (shard, stage) to the pid of the running worker."""
        try:
            s = self.streams
            if (s["dstate"].enabled or s["cgroup_10s"].enabled) and self.has_proc and self._due_now("dstate_cgroup", DSTATE_SECONDS):
                if s["dstate"].enabled:
                    self._sample_dstate(jobs)
                if s["cgroup_10s"].enabled:
                    self._sample_cgroup(jobs)
            if s["disk_1min"].enabled and self.has_proc and self._due_now("disk", DISK_SECONDS):
                self._sample_disks()
            if s["capacity_5min"].enabled and self._due_now("capacity", CAPACITY_SECONDS):
                self._sample_capacity(state)
        except Exception:
            pass

    def _sample_dstate(self, jobs: dict[tuple[int, str], int | None]) -> None:
        seen = set()
        for (shard, stage), pid in jobs.items():
            if not isinstance(pid, int) or pid <= 0:
                continue
            try:
                text = (self.proc_root / str(pid) / "stat").read_text(encoding="utf-8", errors="replace")
                st = text[text.rindex(")") + 2:].split()[0]
            except (FileNotFoundError, ProcessLookupError, NotADirectoryError):
                continue                        # the worker has just ended
            except (OSError, ValueError, IndexError) as exc:
                self._read_failed("dstate", exc)
                continue
            if st != "D":
                continue
            seen.add(pid)
            since = self._d_since.setdefault(pid, self.clock())
            try:
                wchan = (self.proc_root / str(pid) / "wchan").read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                wchan = ""
            self.streams["dstate"].write({"utc": self.utc(), "shard": shard, "stage": stage, "pid": pid, "state": st,
                                          "in_d_since_utc": self.utc(since), "wchan": wchan})
        for pid in [p for p in self._d_since if p not in seen]:
            del self._d_since[pid]

    def _cgroup_of(self, pid: int) -> str | None:
        try:
            for line in (self.proc_root / str(pid) / "cgroup").read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("0::"):
                    return line[3:].strip() or None
        except OSError:
            return None
        return None

    def _sample_cgroup(self, jobs: dict[tuple[int, str], int | None]) -> None:
        own = self._cgroup_of(self.own_pid)
        for (shard, stage), pid in jobs.items():
            if not isinstance(pid, int) or pid <= 0:
                continue
            rel = self._cgroup_of(pid)
            if rel is None or rel == "/" or rel == own:
                continue                        # not in a cgroup of its own: nothing to report, and no error
            base = self.sys_root / "fs" / "cgroup" / rel.lstrip("/")
            try:
                current = (base / "memory.current").read_text(encoding="utf-8").strip()
                try:
                    peak = (base / "memory.peak").read_text(encoding="utf-8").strip()
                except OSError:
                    peak = None                 # kernels before 5.19 have no memory.peak
                events = dict(line.split(None, 1) for line in (base / "memory.events").read_text(encoding="utf-8").splitlines()
                              if len(line.split(None, 1)) == 2)
            except (FileNotFoundError, NotADirectoryError):
                continue                        # memory controller not enabled for this group
            except (OSError, ValueError) as exc:
                self._read_failed("cgroup_10s", exc)
                continue
            self.streams["cgroup_10s"].write({
                "utc": self.utc(), "shard": shard, "stage": stage, "pid": pid, "cgroup": rel, "memory_current": current, "memory_peak": peak,
                "low": events.get("low"), "high": events.get("high"), "max": events.get("max"), "oom": events.get("oom"),
                "oom_kill": events.get("oom_kill"), "oom_group_kill": events.get("oom_group_kill")})

    def _whole_disks(self) -> set[str] | None:
        try:
            return set(os.listdir(self.sys_root / "block"))
        except OSError:
            return None

    def _sample_disks(self) -> None:
        try:
            text = (self.proc_root / "diskstats").read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            self._read_failed("disk_1min", exc)
            return
        whole = self._whole_disks()
        stamp = self.utc()
        for line in text.splitlines():
            parts = line.split()
            if len(parts) < 3 + CSV_DEVICE_FIELDS:
                continue
            name = parts[2]
            if NOT_A_DISK.match(name) or (name not in whole if whole is not None else PARTITION.match(name)):
                continue
            values = parts[3:3 + CSV_DEVICE_FIELDS]
            if not all(v.isdigit() for v in values):
                continue
            self.streams["disk_1min"].write(dict(zip(COLUMNS["disk_1min"], [stamp, name, *values])))

    def _loadavg(self) -> str | None:
        """The 1-minute load average from ``proc_root``/loadavg, written on every row of a capacity sample; None where it cannot be read."""
        try:
            return (self.proc_root / "loadavg").read_text(encoding="ascii", errors="replace").split()[0]
        except (OSError, IndexError):
            return None

    def _sample_capacity(self, state: dict[str, Any]) -> None:
        stamp = self.utc()
        load = self._loadavg()
        for label, path in self.mounts.items():
            try:
                u = self.usage(_nearest_dir(path))
                row = {"total_bytes": u.total, "free_bytes": u.free}
            except OSError as exc:
                self._read_failed("capacity_5min", exc)
                continue
            self.streams["capacity_5min"].write({"utc": stamp, "kind": "mount", "name": label, "path": str(path), "loadavg_1min": load, **row})
        groups: dict[str, list[int | None]] = {"active": [], "finished": [], "archive_waiting": []}
        try:
            for entry in state["shard_states"].values():
                stages = entry.get("stages") or {}
                if stages and all(s.get("status") == "done" for s in stages.values()) or entry.get("status") == "complete":
                    kind = ("archive_waiting" if self.archive_configured and not (entry.get("archived_to") and entry.get("source_removed"))
                            else "finished")
                elif any(s.get("status") != "pending" or s.get("attempts") for s in stages.values()):
                    kind = "active"
                else:
                    continue
                size = entry.get("disk_bytes")
                groups[kind].append(int(size) if isinstance(size, (int, float)) and size > 0 else None)      # 0: not measured yet
        except Exception as exc:
            self._read_failed("capacity_5min", exc)
            return
        for kind, sizes in groups.items():
            known = [x for x in sizes if x is not None]
            self.streams["capacity_5min"].write({"utc": stamp, "kind": kind, "shards": len(sizes), "bytes": sum(known),
                                                 "shards_with_known_size": len(known), "loadavg_1min": load})

    # ----- end

    def counters(self) -> dict[str, dict[str, Any]]:
        out = {}
        for name, s in self.streams.items():
            out[name] = {"enabled": s.enabled, "rows": s.rows, "write_errors": s.errors, "read_errors": self.read_errors.get(name, 0)}
        return out

    def close(self, jobs: Any = (), records: dict[int, dict[str, Any]] | None = None) -> dict[str, dict[str, Any]]:
        """Close the open attempts that never ended (the coordinator is stopping), close the files, return the counters."""
        try:
            for (shard, stage) in list(self._open):
                record = ((records or {}).get(shard) or {}).get("stages", {}).get(stage, {})
                self.attempt_end(shard, stage, None, record, record.get("attempts", 0), True, {}, "coordinator ended first")
        except Exception:
            pass
        for s in self.streams.values():
            s.close()
        return self.counters()
