"""The phase marker of a favicon stage: a small file the worker replaces as it moves from start-up to fetch to write-out.

The coordinator reads it to count the stages that are in their fetch phase (``operations.favicon_fetch_max``). The file is
``work/.phase/phase.json`` of the run directory and holds ``{"phase": "startup" | "fetch" | "writeout", "t": <epoch seconds>}``.
It lives in a hidden folder of its own so that replacing it changes neither the modification time of ``work`` nor the name list
of ``work``: the hang watchdog (``watchdog.run_dir_signature``) skips the folder, so a marker write is no sign of life. The
folder goes with ``work`` when a finished run removes it, and a worker that ends removes the marker itself.

Writing never raises into the pipeline: a failed write is counted (``failures``) and the stage goes on, in which case the
coordinator falls back to its inference from the record log. Nothing here sleeps or retries."""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from typing import Any

PHASES = ("startup", "fetch", "writeout")
DIRNAME = ".phase"
FILENAME = "phase.json"

_failed = {"count": 0}


def failures() -> int:
    """How many marker writes have failed in this process."""
    return _failed["count"]


def marker_path(run_dir: Path | str) -> Path:
    return Path(run_dir) / "work" / DIRNAME / FILENAME


def write_phase(run_dir: Path | str, phase: str, now: float | None = None) -> bool:
    """Replace the marker atomically (temporary file in the same folder, then rename). True when it was written."""
    path = marker_path(run_dir)
    tmp = path.with_name(FILENAME + ".tmp")
    try:
        path.parent.mkdir(exist_ok=True)
        tmp.write_text(json.dumps({"phase": phase, "t": time.time() if now is None else now}), encoding="utf-8")
        os.replace(tmp, path)
        return True
    except Exception as exc:
        _failed["count"] += 1
        if _failed["count"] == 1:
            print(f"[phase] could not write the phase marker ({type(exc).__name__}); the coordinator falls back to the record log",
                  file=sys.stderr, flush=True)
        try:
            tmp.unlink()
        except Exception:
            pass
        return False


def read_phase(run_dir: Path | str) -> dict[str, Any] | None:
    """The marker as ``{"phase": str, "t": float}``, or None when it is missing, unreadable or not in the expected form."""
    try:
        data = json.loads(marker_path(run_dir).read_text(encoding="utf-8"))
        phase, t = data["phase"], data["t"]
        if phase not in PHASES or isinstance(t, bool) or not isinstance(t, (int, float)) or t != t or t in (float("inf"), float("-inf")):
            return None
        return {"phase": phase, "t": float(t)}
    except Exception:
        return None


class PhaseMarker:
    """The marker of one run directory. ``set`` writes only when the phase changes; ``clear`` removes the file."""

    def __init__(self, run_dir: Path | str) -> None:
        self.run_dir = Path(run_dir)
        self.phase: str | None = None

    def set(self, phase: str) -> None:
        if phase != self.phase and write_phase(self.run_dir, phase):
            self.phase = phase

    def clear(self) -> None:
        self.phase = None
        for p in (marker_path(self.run_dir), marker_path(self.run_dir).with_name(FILENAME + ".tmp")):
            try:
                p.unlink()
            except Exception:
                pass
