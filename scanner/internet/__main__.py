"""CLI: ``python -m scanner.internet {preflight|plan|run|campaign|favicon-refetch|selftest} --config FILE``
(``stage-worker`` and ``archive-worker`` are started by ``campaign --decoupled``, not by hand)
and ``python -m scanner.internet export-csv RUN_DIR [--out FILE]``; ``status CAMPAIGN_DIR [--json]`` summarises a campaign.

Exit codes: 0 complete, 2 refused (config, approval, preflight, confirmation, or a prior run of this config),
3 run error, 4 run finished but found zero responsive endpoints, 5 run ended early or with stage errors
(outputs are partial and flagged), 6 campaign stopped before a shard for lack of free disk (resume with the same command).
`stage-worker` also exits 75 ("start me again in a fresh process"), which the coordinator restarts without counting an attempt.
`archive-worker` exits 0 when the shard was copied, checked and removed from the active disk, 3 when the shard may not be exported or
the copy did not verify, 4 for any other error; the coordinator reads its result file and treats a non-zero exit as a failed archive.
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from pathlib import Path
from types import SimpleNamespace

from scanner.internet import pipeline
from scanner.internet import preflight as pre
from scanner.internet.config import ConfigError, load_config


def _fmt_seconds(s: float) -> str:
    h, rem = divmod(int(s), 3600)
    return f"{h}h{rem // 60:02d}m"


def _prior_runs(cfg) -> list[str]:
    out = []
    for m in sorted(Path(cfg.output_dir).glob("*/manifest.json")) if Path(cfg.output_dir).is_dir() else []:
        try:
            data = json.loads(m.read_text(encoding="utf-8"))
            shard = data.get("shard")
            index = shard.get("index", 0) if isinstance(shard, dict) else 0
            if data.get("config_checksum") == cfg.checksum and index == cfg.shard:
                out.append(m.parent.name)
        except (OSError, ValueError):
            continue
    return out


PILOT_MAX_TARGETS_PER_PORT = 5000

# Exit codes of an incomplete campaign, by the reason it stopped. Every reason that is not listed (crashed,
# stage_errors, kill_switch, stalled, egress_changed, interrupt, ...) is a stop that needs a look: exit 5, the same as an
# incomplete `run`. `stalled` is listed on purpose: a shard made no progress for operations.stall_minutes.
# run/systemd/scanner-coordinator.service must not restart on 2, 4, 5 and 6 (RestartPreventExitStatus).
EXIT_STOPPED = 5
# `disk` is a stop for lack of free space (operations.min_free_gb_between_shards, or operations.min_free_gb with --decoupled): free space, run again.
EXIT_DISK = 6
CAMPAIGN_EXIT = {"preflight_failed": 2, "zero_responsive": 4, "drain": 0, "stalled": EXIT_STOPPED, "disk": EXIT_DISK}


def _anonymous_refusal(cfg, args) -> str | None:
    if cfg.transparency.anonymous:
        return ("this config has no contact and no information page, so recipients could not identify the scanner "
                "or opt out. Set `contact` and `info_url` in settings.yaml (then run `scanner apply`)")
    return None


def _pilot_refusal(cfg, splan, args) -> str | None:
    """A large sample must follow a completed small one: scale up in steps, not in one go."""
    if args.skip_pilot_check or cfg.target_ips or splan.targets_per_port <= PILOT_MAX_TARGETS_PER_PORT:
        return None
    out = Path(cfg.output_dir)
    for m in sorted(out.glob("*/manifest.json")) if out.is_dir() else []:
        try:
            data = json.loads(m.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        sample = data.get("sample") or {}
        if data.get("complete") and 0 < sample.get("targets_per_port", 0) <= PILOT_MAX_TARGETS_PER_PORT:
            return None
    return (f"this run has {splan.targets_per_port} targets per port and no completed pilot of at most "
            f"{PILOT_MAX_TARGETS_PER_PORT} targets per port exists in {out}. Run a small pilot first "
            "(sample.fraction about 1e-6), check its manifest and report, or pass --skip-pilot-check on purpose")


SETTINGS_COMMANDS = ("init", "apply", "exclusions")


def _settings_command(args) -> int:
    import shutil

    from scanner.internet import settings as st
    workdir = args.workdir
    try:
        if args.command == "init":
            answers = {
                "contact": args.contact, "info_url": args.info_url, "incident_contact": args.incident_contact,
                "public_ip": args.egress_ip, "source_ip": args.source_ip, "interface": args.interface,
                "dns_resolver": args.resolver, "label": args.label,
            }
            if args.exclusions:
                workdir.mkdir(parents=True, exist_ok=True)
                target = workdir / "exclusions.txt"
                if Path(args.exclusions).resolve() != target.resolve():
                    shutil.copyfile(args.exclusions, target)
            answers.update(_profile_flags(args))
            answers.update(_scope_flags(args))
            path = st.write_settings(workdir, answers, force=args.force)
            print(f"wrote {path}\nEdit it (every REPLACE_ME), then run: scanner apply")
            if not args.exclusions and not (workdir / "exclusions.txt").exists():
                print("Also put the exclusion list from the network owner at "
                      f"{workdir / 'exclusions.txt'} (or run `scanner init --force --exclusions FILE`).")
            return 0
        if args.command == "apply":
            result = st.apply(workdir, {**_profile_flags(args), **_scope_flags(args)})
            print(json.dumps(result, indent=2))
            print("config.yaml and approval.yaml are up to date" if not result["written"]
                  else "wrote " + ", ".join(result["written"]))
            return 0
        path, added = st.add_exclusions(workdir, args.add or [], args.from_file)
        print(f"{added} new range(s) added to {path}. Run `scanner apply` so the checksum follows.")
        return 0
    except st.SettingsError as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2


def _positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"`{text}` is not a whole number") from None
    if value <= 0:
        raise argparse.ArgumentTypeError(f"`{text}` must be above zero")
    return value


def _positive_float(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"`{text}` is not a number") from None
    if not value > 0 or value == float("inf"):
        raise argparse.ArgumentTypeError(f"`{text}` must be above zero")
    return value


def _file_min_kib(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"`{text}` is not a number") from None
    if not 0.0 <= value <= 65536.0:                 # also false for nan
        raise argparse.ArgumentTypeError(f"`{text}` must be between 0 and 65536")
    return value


PROFILE_FLAGS = ("cores", "memory_gb", "max_open_files", "zgrab_senders", "zgrab_parallel_batches", "zgrab_batch_size",
                 "dns_threads", "favicon_workers", "favicon_processes", "favicon_max_active_requests",
                 "favicon_stage_max_seconds", "overlap_tls_with_zmap")


def _profile_flags(args) -> dict:
    """The resource flags that were given, with the overlap flag as a boolean (or ``auto``)."""
    out = {name: getattr(args, name) for name in PROFILE_FLAGS if getattr(args, name, None) is not None}
    if "overlap_tls_with_zmap" in out:
        out["overlap_tls_with_zmap"] = {"true": True, "false": False}.get(out["overlap_tls_with_zmap"], "auto")
    return out


SCOPE_FLAGS = ("icon_selection", "max_connections_per_subnet", "retry_after_max_hold_seconds", "subnet_wait_max_seconds", "javascript_enabled", "javascript_max_pages_per_shard",
               "javascript_page_timeout_seconds", "javascript_concurrency", "javascript_wait_ms", "offhost_icons")


def _scope_flags(args) -> dict:
    """The icon, JavaScript, off-host and per-subnet flags that were given, with the true/false ones as booleans."""
    out = {name: getattr(args, name) for name in SCOPE_FLAGS if getattr(args, name, None) is not None}
    for name in ("javascript_enabled", "offhost_icons"):
        if name in out:
            out[name] = out[name] == "true"
    if "javascript_concurrency" in out and out["javascript_concurrency"] != "auto":
        try:
            out["javascript_concurrency"] = int(out["javascript_concurrency"])
        except ValueError:
            pass       # left as given; apply refuses it with the range
    return out


def _resource_plan(cfg, args) -> dict:
    """What the configured concurrency asks of this host, next to what the host offers."""
    from scanner.internet import profile
    flags = _profile_flags(args)
    res = profile.detect(flags.get("cores"), flags.get("memory_gb"), flags.get("max_open_files"))
    m, f = cfg.measurement, cfg.favicon
    plan = {"zgrab_senders": m.zgrab_senders, "zgrab_parallel_batches": m.zgrab_parallel_batches, "zgrab_batch_size": m.zgrab_batch_size,
            "dns_threads": cfg.dns.threads, "favicon_workers": f.workers, "favicon_processes": f.processes,
            "favicon_max_active_requests": f.max_active_requests, "favicon_stage_max_seconds": f.stage_max_seconds,
            "overlap_tls_with_zmap": m.overlap_tls_with_zmap}
    js = f.javascript
    icons = {"icon_selection": f.icon_selection, "offhost_icons": f.offhost.enabled,
             "max_connections_per_subnet": m.max_connections_per_subnet,
             "retry_after_max_hold_seconds": m.retry_after_max_hold_seconds, "subnet_wait_max_seconds": m.subnet_wait_max_seconds,
             "javascript": {"enabled": js.enabled, "max_pages_per_shard": js.max_pages_per_shard,
                            "page_timeout_seconds": js.page_timeout_seconds, "wait_ms": js.wait_ms,
                            "concurrency": js.concurrency or profile.javascript_concurrency(res.cores, res.memory_gb),
                            "concurrency_from": "config" if js.concurrency else "host"}}
    budget = profile.connection_budget(res.cores, res.memory_gb, res.open_files)
    return {"host": {"cores": res.cores, "memory_gb": None if res.memory_gb is None else round(res.memory_gb, 1),
                     "max_open_files": res.open_files},
            "connection_budget": budget, "configured": plan, "favicon_settings": icons, "descriptors_needed": profile.file_demand(plan),
            "fits_open_files": profile.fits_open_files(plan, res.open_files)}


def _favicon_overrides(args, cfg):
    """The favicon sizing flags as runtime overrides of this host's config. They are host-derived keys, outside the checksum."""
    values = {"workers": args.favicon_workers, "processes": args.favicon_processes,
              "max_active_requests": args.favicon_max_active_requests,
              "worker_max_lookups": getattr(args, "favicon_worker_max_lookups", None)}
    values = {key: value for key, value in values.items() if value is not None}
    if not values:
        return cfg
    merged = {**vars(cfg.favicon), **values}
    for key, low, high in (("workers", 1, 8192), ("processes", 1, 64), ("max_active_requests", 1, 8192), ("worker_max_lookups", 0, 10**7)):
        if key in merged and not low <= merged[key] <= high:
            raise ConfigError(f"favicon.{key} must be between {low} and {high}")
    for key in ("workers", "max_active_requests"):
        if merged["processes"] > merged[key]:
            raise ConfigError(f"favicon.processes ({merged['processes']}) cannot exceed favicon.{key} ({merged[key]}); each process needs at least one")
    if merged["processes"] > 1 and cfg.favicon.offhost.enabled:
        raise ConfigError("favicon.processes above 1 is refused when favicon.offhost_icons is enabled")
    raw = {**cfg.raw, "favicon": {**(cfg.raw.get("favicon") or {}), **values}}
    return dataclasses.replace(cfg, favicon=SimpleNamespace(**merged), raw=raw)


def _favicon_stage(args, cfg) -> int:
    """Run the favicon stage of a network-only shard (this host's copy or the original) and finish the shard."""
    if args.run_dir is None:
        print("REFUSED: favicon-stage needs RUN_DIR", file=sys.stderr)
        return 2
    from scanner.internet import split
    problems = split.verify_export(args.run_dir)
    if problems:
        print("REFUSED: the exported run does not match its checksums: " + "; ".join(problems[:5]), file=sys.stderr)
        return 2
    try:
        cfg = _favicon_overrides(args, cfg)
    except ConfigError as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2
    token = pipeline.confirm_token(cfg, pipeline.build_policy(cfg)[1])
    if args.confirm != token:
        print("REFUSED: favicon-stage requires --confirm with the token printed by `plan` for this config", file=sys.stderr)
        return 2
    refusal = _anonymous_refusal(cfg, args)
    if refusal:
        print(f"REFUSED: {refusal}", file=sys.stderr)
        return 2
    try:
        run_dir = pipeline.run_favicon_only(cfg, args.run_dir)
    except (ConfigError, pre.PreflightFailed) as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:   # pragma: no cover - last-resort report
        print(f"RUN ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 3
    manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
    print(f"done: {run_dir}  (elapsed {manifest['elapsed_seconds']} s)")
    if not manifest.get("complete"):
        print(f"WARNING: favicon stage incomplete (abort_reason={manifest.get('abort_reason')}, errors={manifest.get('stage_errors')}). "
              "The shard stays network-only; run favicon-stage again to continue.", file=sys.stderr)
        return 5
    try:
        from scanner.internet import campaign
        campaign.record_finished_shard(cfg, run_dir)
    except Exception as exc:
        print(f"note: the campaign state was not updated ({exc}); a repeated campaign adopts the finished run", file=sys.stderr)
    return 0


def _limiterd(args, ap) -> int:
    """Run the connection limiter daemon until SIGTERM or SIGINT."""
    import logging
    from scanner.internet.limiterd import run_daemon

    request_time = None
    cap, gap, hold, path = args.max_connections_per_subnet, args.min_seconds_between_probes, args.retry_after_max_hold_seconds, args.socket
    if args.config is not None:
        try:
            loaded = load_config(args.config, require_approval=False)
        except ConfigError as exc:
            print(f"REFUSED: {exc}", file=sys.stderr)
            return 2
        m = loaded.measurement
        cap = m.max_connections_per_subnet if cap is None else cap
        gap = m.min_seconds_between_probes_per_ip if gap is None else gap
        hold = m.retry_after_max_hold_seconds if hold is None else hold
        path = Path(m.limiter_socket) if path is None and m.limiter_socket else path
        request_time = loaded.fetch.total_timeout
    if path is None:
        ap.error("limiterd needs --socket (or measurement.limiter_socket in --config)")
    if not hasattr(__import__("socket"), "AF_UNIX"):
        print("REFUSED: limiterd needs Unix domain sockets", file=sys.stderr)
        return 2
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    kwargs = {} if hold is None else {"retry_after_max_hold": hold}
    gap = 5.0 if gap is None else gap
    start_hold = args.startup_hold_seconds
    if start_hold is None:
        start_hold = gap + (30.0 if request_time is None else request_time)
    try:
        run_daemon(path, 4 if cap is None else cap, gap, lease_ttl=args.lease_ttl_seconds, bucket=args.bucket_seconds,
                   grace=args.grace_seconds, startup_hold=start_hold, **kwargs)
    except RuntimeError as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2
    return 0


def _limiter_failure_only(manifest: dict) -> bool:
    """True when the stage ended unfinished and every failure it recorded is the limiter daemon being unreachable."""
    from scanner.internet import limiterclient
    try:
        kinds = set(limiterclient.failure_kinds())
    except AttributeError:
        kinds = set()
    if kinds - {"limiter"} or manifest.get("abort_reason") or manifest.get("stages_skipped"):
        return False
    texts = [str(v) for v in (manifest.get("stage_errors") or {}).values()]
    named = [t for t in texts if limiterclient.names_limiter_stop(t)]
    if manifest.get("tool_job_errors"):
        return False
    return len(named) == len(texts) and bool(named or kinds)


def _install_stack_dump(args, cfg):
    """SIGUSR1 writes every thread's stack to ``stacks/<stage>-<shard>.txt`` in the campaign directory (POSIX), so that the
    coordinator's hang check can ask for a dump. Returns the function that undoes it; does nothing where there is no SIGUSR1."""
    try:
        import faulthandler
        import signal
        usr1 = getattr(signal, "SIGUSR1", None)
        if usr1 is None or not hasattr(faulthandler, "register") or args.stage is None or args.shard is None:
            return lambda: None
        from scanner.internet import campaign
        folder = campaign.campaign_dir(cfg) / "stacks"
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / f"{args.stage}-{args.shard}.txt"
        fh = open(path, "a", encoding="utf-8")
        faulthandler.register(usr1, file=fh, all_threads=True)
    except Exception:
        return lambda: None

    def release() -> None:
        try:
            faulthandler.unregister(usr1)
        except Exception:
            pass
        try:
            fh.close()
            if path.stat().st_size == 0:
                path.unlink()
            folder.rmdir()                      # only while it is empty; another stage's file keeps it
        except OSError:
            pass
    return release


def _stage_worker(args, cfg) -> int:
    """``_run_stage_worker`` with the start wait of the limiter client defaulted for this call only."""
    release_stacks = _install_stack_dump(args, cfg)
    import os
    key = "SCANNER_LIMITER_START_WAIT"
    was_set = key in os.environ
    try:
        return _run_stage_worker(args, cfg)
    finally:
        release_stacks()
        if not was_set:
            os.environ.pop(key, None)


def _run_stage_worker(args, cfg) -> int:
    """One stage of one shard for the decoupled coordinator. Exit 0 only when the manifest shows the stage finished;
    ``coordinator.EXIT_RECYCLE`` asks for a fresh process, ``coordinator.EXIT_LIMITER`` says the limiter daemon was
    unreachable and nothing else went wrong, 2 is a refusal, anything else a failed attempt."""
    import os
    from dataclasses import replace
    from scanner.internet import coordinator, supervisor
    if args.stage is None or args.stage_run_dir is None or args.shard is None or not 0 <= args.shard < cfg.shards:
        print("REFUSED: stage-worker needs --stage, --shard (within the config's shards) and --run-dir", file=sys.stderr)
        return 2
    run_dir = Path(args.stage_run_dir)
    if run_dir.parent.resolve() != Path(cfg.output_dir).resolve():
        print("REFUSED: --run-dir must be a directory of the configured output", file=sys.stderr)
        return 2
    if not supervisor._die_with_parent(args.parent_pid):
        print("the coordinator is gone; not starting", file=sys.stderr)
        return coordinator.EXIT_RECYCLE
    shard_cfg = replace(cfg, shard=args.shard)
    os.environ.setdefault("SCANNER_LIMITER_START_WAIT", f"{coordinator.LIMITER_START_WAIT:g}")
    try:
        shard_cfg = _favicon_overrides(args, shard_cfg)       # --favicon-processes and --favicon-max-active-requests of the coordinator
        if args.stage == "zmap":
            pipeline.run(shard_cfg, run_id=run_dir.name, stop_after_zmap=True, continue_in_place=True, zmap_lock_fd=args.zmap_lock_fd)
        elif args.stage == "network":
            pipeline.run(shard_cfg, run_id=run_dir.name, from_zmap=True)
        else:
            pipeline.run_favicon_only(shard_cfg, run_dir)
    except pipeline.ZmapResultsMissing as exc:
        print(f"ZMAP RESULTS MISSING: {exc}", file=sys.stderr)
        return coordinator.EXIT_ZMAP_MISSING
    except (ConfigError, pre.PreflightFailed) as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return coordinator.EXIT_REFUSED
    except MemoryError:
        print("out of memory; asking to be restarted", file=sys.stderr)
        return coordinator.EXIT_RECYCLE
    except Exception as exc:
        print(f"RUN ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        from scanner.internet import limiterclient
        limiter_name = limiterclient.limiter_stop_name(exc)
        if limiter_name and _limiter_failure_only({"stage_errors": {"run": limiter_name}}):
            return coordinator.EXIT_LIMITER
        return 3
    manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8")) if (run_dir / "manifest.json").is_file() else {}
    if not coordinator.stage_done_in(args.stage, manifest):
        print(f"WARNING: the {args.stage} stage did not finish (abort_reason={manifest.get('abort_reason')}, "
              f"errors={manifest.get('stage_errors')})", file=sys.stderr)
        return coordinator.EXIT_LIMITER if _limiter_failure_only(manifest) else 5
    print(f"done: {args.stage} {run_dir}", flush=True)
    return 0


def main(argv: list[str] | None = None) -> int:
    from scanner.internet import profile as _profile
    _profile.raise_open_file_limit()
    ap = argparse.ArgumentParser(prog="scanner.internet")
    ap.add_argument("command", choices=("preflight", "plan", "run", "campaign", "favicon-refetch", "selftest", "export-csv", "compact", "prune-raw",
                                    "favicon-stage", "export-network", "import-favicons", "export-shard", "limiterd", "status",
                                    "stage-worker", "archive-worker") + SETTINGS_COMMANDS)
    ap.add_argument("run_dir", nargs="?", type=Path, help="export-csv, compact, prune-raw, export-shard: the finished run; "
                    "favicon-stage, export-network, import-favicons: a network-only run; status: the campaign directory")
    ap.add_argument("dest", nargs="?", type=Path, help="export-network: new directory for the copy; import-favicons: the favicon run "
                    "to take the outputs from; export-shard: directory to copy the run into")
    ap.add_argument("--json", action="store_true", help="status: print the summary as JSON")
    ap.add_argument("--out", type=Path, help="export-csv: output file (default: normalized/hostname_resolution.csv in the run)")
    ap.add_argument("--config", type=Path)
    ap.add_argument("--workdir", type=Path, default=Path("."), help="init, apply, exclusions: folder holding settings.yaml")
    ap.add_argument("--contact", help="init: opt-out and abuse e-mail")
    ap.add_argument("--info-url", help="init: public information page")
    ap.add_argument("--incident-contact", help="init: who is called if something goes wrong")
    ap.add_argument("--egress-ip", help="init: the public address the scan leaves from")
    ap.add_argument("--source-ip", help="init: the host's own address, when it differs from --egress-ip (NAT)")
    ap.add_argument("--interface", help="init: network interface of the scanner host")
    ap.add_argument("--resolver", help="init: DNS resolver for PTR and name checks")
    ap.add_argument("--label", help="init: run label")
    ap.add_argument("--exclusions", type=Path, help="init: exclusion list file (copied into the work folder)")
    ap.add_argument("--force", action="store_true", help="init: overwrite an existing settings.yaml")
    ap.add_argument("--exclusions-overlay", type=Path, metavar="FILE",
                    help="run, plan, favicon-stage: live opt-out file (one CIDR per line), re-read while the run goes; "
                         "overrides target_policy.exclusions_overlay_file and is not part of the config checksum")
    ap.add_argument("--add", nargs="+", metavar="CIDR", help="exclusions: ranges to add")
    ap.add_argument("--from-file", type=Path, help="exclusions: file of ranges to add")
    ap.add_argument("--offline", action="store_true", help="preflight: skip the DNS canary (no network)")
    ap.add_argument("--confirm", help="run: confirmation token printed by `plan`")
    ap.add_argument("--run-id")
    ap.add_argument("--source-run", type=Path, help="favicon-refetch: the finished run whose favicon lookups are repeated")
    ap.add_argument("--all-jobs", action="store_true",
                    help="favicon-refetch: repeat every favicon lookup, not only those that returned an image")
    ap.add_argument("--shard", type=int, help="run: which shard of a sharded config (0-based); `campaign` runs them all")
    ap.add_argument("--skip-pilot-check", action="store_true",
                    help="run: skip the requirement that a small completed pilot precedes a larger sample")
    ap.add_argument("--pipeline", type=int, choices=(1, 2), default=1,
                    help="campaign: 2 runs the next shard's network stages while the previous shard works through its favicon stage")
    ap.add_argument("--no-resume", action="store_true",
                    help="run, campaign: start an interrupted shard from nothing; reuse no finished ZMap sweep, ZGrab2 or DNS batch "
                         "and no favicon lookup of the earlier attempt")
    ap.add_argument("--allow-rerun", action="store_true",
                    help="run: permit a second run of an identical config (it re-probes the same sample)")

    # Resource profile: what the host offers, and explicit concurrency settings. An explicit value always wins over
    # the one derived from the host. init and apply use them to write config.yaml; plan and preflight check against them.
    ap.add_argument("--cores", type=_positive_int, help="init, apply, plan, preflight: CPU cores to plan for (default: detected)")
    ap.add_argument("--memory-gb", type=_positive_float, help="init, apply, plan, preflight: RAM to plan for, in GiB (default: detected)")
    ap.add_argument("--max-open-files", type=_positive_int, help="init, apply, plan, preflight: open-file limit to plan for (default: detected)")
    ap.add_argument("--zgrab-senders", type=int, help="init, apply: ZGrab2 connections per process (1-1000)")
    ap.add_argument("--zgrab-parallel-batches", type=int, help="init, apply: ZGrab2 processes at once (1-64)")
    ap.add_argument("--zgrab-batch-size", type=int, help="init, apply: addresses per ZGrab2 batch (1-100000)")
    ap.add_argument("--dns-threads", type=int, help="init, apply: zdns threads (1-1000)")
    ap.add_argument("--favicon-workers", type=int, help="init, apply, favicon-stage: favicon worker threads in all (1-8192); campaign --decoupled: favicon stages at once (default 3)")
    ap.add_argument("--favicon-processes", type=int, help="init, apply, favicon-stage: favicon worker processes (1-64)")
    ap.add_argument("--favicon-max-active-requests", type=int, help="init, apply, favicon-stage: favicon requests on the wire at once (1-8192)")
    ap.add_argument("--favicon-worker-max-lookups", type=int, help="favicon-stage: lookups after which a favicon worker process is replaced by a fresh one (default 50000, 0 never)")
    ap.add_argument("--favicon-stage-max-seconds", type=int, help="init, apply: time limit of the favicon stage (1-86400)")
    ap.add_argument("--overlap-tls-with-zmap", choices=("true", "false", "auto"),
                    help="init, apply: start TLS while ZMap sweeps later ports (auto: on from 4 cores)")
    ap.add_argument("--max-connections-per-subnet", type=int,
                    help="init, apply, limiterd: connections open at once to one /24 (1-64; limiterd default: the config's, else 4)")
    ap.add_argument("--retry-after-max-hold-seconds", type=float,
                    help="init, apply, limiterd: longest a network is left alone after a 429/503 with Retry-After (0-900)")
    ap.add_argument("--subnet-wait-max-seconds", type=float,
                    help="init, apply: longest a request waits for room in its network before it is skipped (1-3600)")
    ap.add_argument("--icon-selection", choices=("first_image", "browser_models"), help="init, apply: which declared icons the favicon stage fetches")
    ap.add_argument("--offhost-icons", choices=("true", "false"), help="apply: fetch icons hosted elsewhere (the approval must allow it)")
    ap.add_argument("--javascript-enabled", choices=("true", "false"), help="init, apply: render pages in a headless browser to find script-added icons")
    ap.add_argument("--javascript-max-pages-per-shard", type=int, help="init, apply: pages rendered per shard (1-10000000)")
    ap.add_argument("--javascript-page-timeout-seconds", type=float, help="init, apply: time limit per rendered page (1-120)")
    ap.add_argument("--javascript-concurrency", help="init, apply: browsers at once (1-64 or auto)")
    ap.add_argument("--javascript-wait-ms", type=int, help="init, apply: wait after page load for scripts, in ms (0-30000)")

    # machine-wide connection limiter, for processes that run stages side by side
    ap.add_argument("--socket", type=Path, help="limiterd: Unix socket to listen on (default: measurement.limiter_socket of --config)")
    ap.add_argument("--min-seconds-between-probes", type=float, metavar="S",
                    help="limiterd: pause between two requests to one address (default: the config's, else 5)")
    ap.add_argument("--lease-ttl-seconds", type=float, default=300.0,
                    help="limiterd: a client silent for this long loses the slots it holds (default 300)")
    ap.add_argument("--grace-seconds", type=float, default=30.0,
                    help="limiterd: a client whose connection broke keeps its slots this long so that it can reconnect (default 30)")
    ap.add_argument("--startup-hold-seconds", type=float,
                    help="limiterd: refuse every claim for this long after the start, while clients report what they hold "
                         "(default: the pause plus fetch.total_timeout of --config, else plus 30)")
    ap.add_argument("--bucket-seconds", type=float, default=1.0,
                    help="limiterd: width of the time buckets of the per-address ledger (default 1; the pause can run this much longer)")
    ap.add_argument("--limiter-socket", type=Path,
                    help="run, campaign, favicon-stage: take the per-network cap and the per-address pause from the limiter daemon "
                         "at this socket, shared with other processes on this host (also measurement.limiter_socket)")

    # campaign: which shards this invocation covers (several hosts can share one campaign definition)
    ap.add_argument("--shards-from", type=int, default=0, metavar="N",
                    help="campaign: first shard to run, 0-based, inclusive (default 0)")
    ap.add_argument("--shards-to", type=int, default=None, metavar="N",
                    help="campaign: end of the shard range, exclusive (default: all shards). "
                         "`--shards-from 0 --shards-to 50` runs shards 0 to 49, `--shards-from 50` the rest")

    # decoupled campaign: ZMap, network and favicon stages of different shards at once
    ap.add_argument("--decoupled", action="store_true",
                    help="campaign: one ZMap stage at a time, network and favicon stages of earlier shards alongside it, as worker processes")
    ap.add_argument("--network-workers", type=_positive_int, default=2, metavar="N",
                    help="campaign --decoupled: network stages at once (default 2)")
    ap.add_argument("--stage", choices=("zmap", "network", "favicon"), help="stage-worker: the stage to run (started by the coordinator)")
    ap.add_argument("--stage-run-dir", "--run-dir", dest="stage_run_dir", type=Path, help="stage-worker: the shard's run directory")
    ap.add_argument("--zmap-lock-fd", type=int, help="stage-worker: inherited descriptor of zmap.lock, held by ZMap while it sweeps")
    ap.add_argument("--parent-pid", type=int, help="stage-worker, archive-worker: pid of the coordinator; the worker ends with it")
    ap.add_argument("--result", type=Path, metavar="FILE", help="archive-worker: file the worker writes its result record to")
    ap.add_argument("--control", type=Path, metavar="FILE",
                    help="archive-worker: file the coordinator writes {\"mode\": \"normal\"} to when the worker must run at full speed")
    ap.add_argument("--require-compaction", action="store_true",
                    help="archive-worker: compact a shard that is not compacted yet, and refuse it when that does not work")
    ap.add_argument("--rate-mb-s", type=float, default=0.0, metavar="MB",
                    help="archive-worker: bound on the MB per second written to and read back from the destination (0 = no bound)")
    ap.add_argument("--file-min-kib", type=_file_min_kib, default=None, metavar="KIB",
                    help="archive-worker: floor in KiB charged against the rate bound for every file copied or read back (default: the built-in floor)")
    ap.add_argument("--retry-failed", action="store_true",
                    help="campaign --decoupled: give stages that failed in an earlier run fresh attempts (without it they stay failed "
                         "and the campaign ends at once)")
    ap.add_argument("--skip-failed", action="store_true",
                    help="campaign --decoupled: when a stage fails for good, go on with the other shards instead of stopping; the failed "
                         "stages are listed at the end and need --retry-failed")
    ap.add_argument("--allow-per-process-limits", action="store_true",
                    help="campaign --decoupled: start several target-facing workers without a limiter socket, so that each applies "
                         "the per-network cap and the per-address pause on its own")
    ap.add_argument("--zmap-lock-file", type=Path, metavar="FILE",
                    help="campaign --decoupled: the machine-wide ZMap lock shared by all campaigns (default: $SCANNER_ZMAP_LOCK, "
                         "else /run/scanner/zmap.lock if writable, else zmap.lock in the output directory)")

    # network-only shards and the favicon stage on a second machine
    ap.add_argument("--stop-after-network", action="store_true",
                    help="run, campaign: stop after the network stages and keep work/facts.sqlite (state network_done); "
                         "finish with favicon-stage, here or on another machine")

    # export of finished shards to another disk
    ap.add_argument("--remove-source", action="store_true",
                    help="export-shard: after every check passed, remove the exported files from the source (a stub stays)")
    ap.add_argument("--archive-to", type=Path, metavar="DIR",
                    help="campaign: when the output disk runs low, export finished shards to DIR (verified before any removal). With --decoupled "
                         "the output root is the fast disk, DIR the slow one: a background process (archive-worker) copies finished shards, one at a time, at low priority and a bounded rate "
                         "(operations.archive_mb_per_s), and an archive that fails pauses the starts until it works again")
    ap.add_argument("--archive-remove-source", action="store_true",
                    help="campaign: with --archive-to, remove the exported files from the output disk once verified")
    ap.add_argument("--archive-when-free-gb-below", type=float, default=None, metavar="GB",
                    help="campaign: with --archive-to, export when less than this is free (default: less than a shard start needs; with --decoupled "
                         "the default is to archive every finished shard at once, and this option limits it to the times when less than this "
                         "is free or the min_free_gb floor holds a start back)")
    args = ap.parse_args(argv)

    if args.command in SETTINGS_COMMANDS:
        return _settings_command(args)
    if args.command == "limiterd":
        return _limiterd(args, ap)
    if args.limiter_socket is not None:       # child processes of a campaign inherit it
        import os
        os.environ["SCANNER_LIMITER_SOCKET"] = str(args.limiter_socket)
    if args.command == "status":
        from scanner.internet import status as _status
        if args.run_dir is None:
            print("REFUSED: status needs the campaign directory (<output dir>/campaign-<checksum prefix>)", file=sys.stderr)
            return 2
        try:
            summary = _status.collect(args.run_dir)
        except ValueError as exc:
            print(f"REFUSED: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(summary, indent=2) if args.json else _status.render(summary))
        return 0
    if args.command == "export-csv":
        if args.run_dir is None:
            ap.error("export-csv needs RUN_DIR")
        from scanner.internet import outputs
        print(outputs.export_csv(args.run_dir, args.out))
        return 0
    if args.command == "compact":
        if args.run_dir is None:
            ap.error("compact needs RUN_DIR")
        from scanner.internet import outputs
        result = outputs.compact_run(args.run_dir)
        print(json.dumps(result, indent=2))
        if result["status"] in ("skipped", "unavailable") or result.get("failed"):
            print(f"REFUSED: nothing was compacted ({result.get('reason') or result.get('failed') or 'zstandard is not installed'})", file=sys.stderr)
            return 2
        return 0
    if args.command == "prune-raw":
        if args.run_dir is None:
            ap.error("prune-raw needs RUN_DIR")
        from scanner.internet import outputs
        result = outputs.prune_raw(args.run_dir)
        print(json.dumps(result, indent=2))
        if result["status"] in ("refused", "failed"):
            print(f"REFUSED: raw/ was not removed ({result['reason']})", file=sys.stderr)
            return 2
        return 0
    if args.command == "archive-worker":
        if args.run_dir is None or args.dest is None or args.result is None:
            print("REFUSED: archive-worker needs RUN_DIR, DEST and --result", file=sys.stderr)
            return 2
        from scanner.internet import archive, supervisor
        if not supervisor._die_with_parent(args.parent_pid):
            print("the coordinator is gone; not starting", file=sys.stderr)
            return archive.EXIT_FAILED
        return archive.run_worker(args.run_dir, args.dest, args.result, control_path=args.control, rate_mb_per_s=args.rate_mb_s,
                                  remove_source=args.remove_source, require_compaction=args.require_compaction,
                                  file_min_kib=args.file_min_kib,
                                  log=lambda text: print(text, flush=True))
    if args.command == "export-network":
        if args.run_dir is None or args.dest is None:
            ap.error("export-network needs RUN_DIR and OUT_DIR")
        from scanner.internet import split
        try:
            record = split.export_network(args.run_dir, args.dest)
        except ConfigError as exc:
            print(f"REFUSED: {exc}", file=sys.stderr)
            return 2
        print(json.dumps({**record, "files": sorted(record["files"])}, indent=2))
        return 0
    if args.command == "import-favicons":
        if args.run_dir is None or args.dest is None:
            ap.error("import-favicons needs RUN_DIR and the favicon run directory")
        from scanner.internet import split
        try:
            record = split.import_favicons(args.run_dir, args.dest)
        except ConfigError as exc:
            print(f"REFUSED: {exc}", file=sys.stderr)
            return 2
        print(json.dumps({"imported_files": len(record["files"]), "run_id": record["run_id"]}, indent=2))
        print(f"\nFinish the shard without sending anything: python -m scanner.internet favicon-stage {args.run_dir} --config <file>")
        return 0
    if args.command == "export-shard":
        if args.run_dir is None or args.dest is None:
            ap.error("export-shard needs RUN_DIR and DEST")
        from scanner.internet import archive
        try:
            result = archive.export_shard(args.run_dir, args.dest, remove_source=args.remove_source, log=print)
        except archive.ArchiveRefused as exc:
            print(f"REFUSED: {exc}", file=sys.stderr)
            return 2
        print(json.dumps({k: v for k, v in result.items() if k != "problems"}, indent=2))
        if args.config is not None:
            try:
                from scanner.internet import campaign
                if not campaign.record_archived(load_config(args.config), args.run_dir, result):
                    print("note: the campaign state does not list this run; it was not updated", file=sys.stderr)
            except (ConfigError, ValueError, RuntimeError) as exc:
                print(f"note: the campaign state was not updated ({exc})", file=sys.stderr)
        return 0
    if args.config is None:
        ap.error("--config is required for this command")
    if args.command == "selftest":     # loopback only: needs no approval and sends nothing external
        from scanner.internet.selftest import run_selftest
        try:
            result = run_selftest(load_config(args.config, require_approval=False))
        except ConfigError as exc:
            print(f"REFUSED: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(result, indent=2))
        return 0 if result["ok"] else 3
    try:
        cfg = load_config(args.config)
        if args.exclusions_overlay:
            cfg = dataclasses.replace(cfg, exclusions_overlay_file=args.exclusions_overlay)
    except ConfigError as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2

    if args.command == "favicon-stage":
        return _favicon_stage(args, cfg)
    if args.command == "favicon-refetch":
        from scanner.internet import refetch
        if args.source_run is None:
            print("REFUSED: favicon-refetch needs --source-run", file=sys.stderr)
            return 2
        try:
            plan = refetch.plan(cfg, args.source_run, all_jobs=args.all_jobs)
            if args.confirm is None:
                print(json.dumps(plan, indent=2))
                print("\nNothing was sent. To run: python -m scanner.internet favicon-refetch --config <file> "
                      f"--source-run {args.source_run} {'--all-jobs ' if args.all_jobs else ''}--confirm " + plan["confirm_token"])
                return 0
            if args.confirm != plan["confirm_token"]:
                print("REFUSED: --confirm does not match the token printed for this exact source run and job list", file=sys.stderr)
                return 2
            refusal = _anonymous_refusal(cfg, args)
            if refusal:
                print(f"REFUSED: {refusal}", file=sys.stderr)
                return 2
            run_dir = refetch.run_refetch(cfg, args.source_run, all_jobs=args.all_jobs, run_id=args.run_id)
        except (ConfigError, pre.PreflightFailed) as exc:
            print(f"REFUSED: {exc}", file=sys.stderr)
            return 2
        manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
        print(f"done: {run_dir}")
        print(json.dumps(manifest["summary"], indent=2))
        if not manifest.get("complete"):
            print(f"WARNING: re-fetch incomplete (abort_reason={manifest.get('abort_reason')}, errors={manifest.get('stage_errors')})",
                  file=sys.stderr)
            return 5
        return 0

    policy, splan, exclusions = pipeline.build_policy(cfg)
    token = pipeline.confirm_token(cfg, splan)

    if args.command == "plan":
        print(json.dumps({
            "approval_reference": cfg.approval.approval_reference,
            "approval_valid_until": cfg.approval.valid_until.isoformat(),
            "allowed_addresses": splan.allowed_addresses,
            "sample_fraction": splan.fraction,
            "approved_max_sample_fraction": cfg.max_sample_fraction,
            "targets_per_port": splan.targets_per_port,
            "shards": splan.shards,
            "targets_total_per_port": splan.total_targets,
            "ports": list(splan.ports),
            "zmap_rate_pps": splan.rate,
            "zmap_probes": splan.probes,
            "estimated_zmap_time_per_port": _fmt_seconds(splan.seconds_per_port),
            "estimated_zmap_time_per_shard": _fmt_seconds(splan.seconds_per_port * len(splan.ports)),
            "estimated_zmap_time_total": _fmt_seconds(splan.seconds_per_port * len(splan.ports) * splan.shards),
            "exclusion_entries": len(exclusions),
            "dns_resolvers": list(cfg.dns.resolvers),
            "favicon_enabled": cfg.favicon.enabled,
            "sni_confirm_enabled": cfg.sni_confirm.enabled,
            "output_dir": str(cfg.output_dir),
            "resource_plan": _resource_plan(cfg, args),
            "confirm_token": token,
        }, indent=2))
        verb = "campaign" if splan.shards > 1 else "run"
        print(f"\nNothing was sent. To run: python -m scanner.internet {verb} --config <file> --confirm " + token)
        return 0

    if args.command == "preflight":
        (Path(cfg.output_dir) / "doctor").mkdir(parents=True, exist_ok=True)
        report = pre.run_preflight(cfg, splan, run_dir=Path(cfg.output_dir) / "doctor", offline=args.offline,
                                   resources=_profile.detect(args.cores, args.memory_gb, args.max_open_files))
        print(json.dumps(report, indent=2, default=str))
        return 0 if report["ok"] else 2

    if args.confirm != token:
        print("REFUSED: run requires --confirm with the token printed by `plan` for this exact config", file=sys.stderr)
        return 2
    for refusal in (_anonymous_refusal(cfg, args), _pilot_refusal(cfg, splan, args)):
        if refusal:
            print(f"REFUSED: {refusal}", file=sys.stderr)
            return 2
    if args.command == "stage-worker":
        return _stage_worker(args, cfg)
    if args.command == "campaign":
        if args.decoupled and (args.pipeline > 1 or args.stop_after_network or args.no_resume):
            print("REFUSED: --decoupled does not combine with --pipeline, --stop-after-network or --no-resume", file=sys.stderr)
            return 2
        if cfg.shards < 2 or cfg.target_ips:
            print("REFUSED: campaign needs a random sample split into 2 or more shards (sample.shards)", file=sys.stderr)
            return 2
        from scanner.internet.campaign import CampaignLocked, run_campaign
        try:
            span = {"shards_from": args.shards_from, "shards_to": args.shards_to}
            if args.stop_after_network:
                span["network_only"] = True
            if args.no_resume:
                span["resume"] = False
            if args.archive_to is not None:
                from scanner.internet.campaign import ArchivePolicy
                span["archive"] = ArchivePolicy(args.archive_to, args.archive_remove_source, args.archive_when_free_gb_below)
            if args.decoupled:
                from scanner.internet import coordinator
                worker_args: list[str] = []                   # runtime overrides that change what the workers do; the coordinator's own
                for flag, value in (("--favicon-processes", args.favicon_processes),     # --favicon-workers counts stages, not threads
                                    ("--favicon-max-active-requests", args.favicon_max_active_requests)):
                    if value is not None:
                        worker_args += [flag, str(value)]
                try:
                    _favicon_overrides(argparse.Namespace(favicon_workers=None, favicon_processes=args.favicon_processes,
                                                          favicon_max_active_requests=args.favicon_max_active_requests), cfg)
                except ConfigError as exc:
                    print(f"REFUSED: {exc}", file=sys.stderr)
                    return 2
                result = coordinator.run_decoupled(cfg, config_path=args.config, confirm=args.confirm, network_workers=args.network_workers,
                                                   favicon_workers=args.favicon_workers or coordinator.DEFAULT_FAVICON_WORKERS,
                                                   retry_failed=args.retry_failed, skip_failed=args.skip_failed, zmap_lock=args.zmap_lock_file,
                                                   worker_args=tuple(worker_args), allow_per_process_limits=args.allow_per_process_limits,
                                                   limiter_probe=coordinator.probe_limiter, **span)
            else:
                result = (run_campaign(cfg, pipeline_depth=args.pipeline, config_path=args.config, **span) if args.pipeline > 1
                          else run_campaign(cfg, **span))
        except (CampaignLocked, ValueError) as exc:
            print(f"REFUSED: {exc}", file=sys.stderr)
            return 2
        print(json.dumps(result, indent=2, default=str))
        if result["complete"] or (args.stop_after_network and result.get("network_complete") and not result["stopped"]):
            return 0
        stopped = result["stopped"] or {}
        if stopped.get("reason") == "disk":
            print(f"WARNING: campaign stopped for lack of disk space: {stopped.get('detail')}", file=sys.stderr)
        return CAMPAIGN_EXIT.get(stopped.get("reason"), EXIT_STOPPED)
    if cfg.shards > 1:
        if args.shard is None or not 0 <= args.shard < cfg.shards:
            print(f"REFUSED: this config has {cfg.shards} shards; use `campaign`, or `run --shard N` with 0 <= N < {cfg.shards}", file=sys.stderr)
            return 2
        from dataclasses import replace
        cfg = replace(cfg, shard=args.shard)
    elif args.shard not in (None, 0):
        print("REFUSED: --shard needs a sharded config", file=sys.stderr)
        return 2
    prior = _prior_runs(cfg)
    if prior and not args.allow_rerun:
        print(f"REFUSED: this exact config already ran ({prior[0]}). A rerun re-probes the same hosts; "
              "pass --allow-rerun only if that is intended.", file=sys.stderr)
        return 2
    try:
        run_dir = pipeline.run(cfg, run_id=args.run_id, **({"network_only": True} if args.stop_after_network else {}),
                               **({"resume": False} if args.no_resume else {}))
    except pre.PreflightFailed as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:   # pragma: no cover - last-resort report
        print(f"RUN ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 3
    manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
    print(f"done: {run_dir}  (elapsed {manifest['elapsed_seconds']} s)")
    if manifest.get("network_done"):
        print(f"network stages finished; favicon stage still to run: python -m scanner.internet favicon-stage {run_dir} --config <file> --confirm <token>")
        return 0
    if manifest.get("stage_errors") or not manifest.get("complete"):
        print(f"WARNING: run incomplete (abort_reason={manifest.get('abort_reason')}, "
              f"errors={manifest.get('stage_errors')}). Outputs are partial; see raw/stderr/.", file=sys.stderr)
        return 5
    if manifest.get("zero_responsive"):
        print("WARNING: zero responsive endpoints although every tool ran cleanly. Treat as an egress/NAT problem, "
              "not as an empty Internet (see report/summary.md and raw/stderr/). Typical causes: a host firewall or "
              "rp_filter dropping the SYN-ACK replies (check `sysctl net.ipv4.conf.all.rp_filter`, `iptables -S`, `nft list ruleset`), "
              "a wrong gateway MAC or interface, or upstream filtering of scan traffic.", file=sys.stderr)
        return 4
    return 0


if __name__ == "__main__":
    sys.exit(main())
