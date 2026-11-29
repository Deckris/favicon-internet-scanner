# favicon-internet-scanner

A scanner for Internet-wide favicon measurements. It takes a seeded random sample of IPv4 addresses and, for each address that answers on a web port, collects what the host says about itself and fetches its favicon. It stops there: no matching and no verdicts.

> **Running it against the Internet needs the approvals your institution requires.** This repository does not grant any. The program refuses to send anything without an approval file that matches its config.

## If this scanner contacted your network

The traffic is a research measurement of which favicons web servers serve. Each address receives one SYN per web port; an address that answers receives a TLS handshake or a plain HTTP request, a second handshake under a hostname from its certificate when that name resolves to the address, and requests for its home page and its favicon, with at least 5 s between any two requests to the same address. Nothing else is requested, no credentials are tried and no vulnerability is probed.

To have an address or range left out, write to the e-mail address in the user agent of the requests you saw, or open an issue in this repository with the address or CIDR range. The range is added to the exclusion list, which every sweep applies, and is not contacted again.

## What it does

```
ZMap          which sampled addresses answer on the web ports (80, 443, 8080, 8090, 8443 by default)
  -> ZGrab2   TLS handshake first; plain HTTP only where TLS is not spoken
  -> ZDNS     reverse DNS (PTR) and certificate names (SAN/CN), checked with forward lookups
  -> ZGrab2   SNI confirmation for names that verified
  -> favicons fetched over HTTP and HTTPS, from the scanned address only
```

Each result row says how a hostname was established (`final_hostname_status`: verified, resolved elsewhere, and so on). A name on a certificate does not prove the site is on that IP.

Built-in safeguards: identifiable traffic (contact and information page in the user agent), an exclusion list, a rate cap, a pause between requests to one address (at least 5 s between any two requests to one address, across ports and stages), a kill switch, a pilot-first rule for larger samples, and no further probing of suspected tarpits.

## Before you run it

Do these first; the scanner enforces some of them and cannot check the rest.

1. **Get approval** from your institution (network or security team, and ethics or data protection where required). Record the reference and the expiry date.
2. **Use an address your institution owns** and has approved. Do not scan from a VPN or a rented address.
3. **Publish an information page** that says what the scan is, which ports and tools it uses, the contact, and how to opt out. Monitor the contact address for the whole run.
4. **Get an exclusion list** from the network owner, and add every opt-out you receive.
5. **Start with a pilot** (the default is about 3,700 targets per port). Larger samples are refused until a completed pilot exists.
6. Decide where the output lives and when it is deleted. IP addresses, host names and certificate names are personal data.

## Ways to run it

| | Docker | Native |
|---|---|---|
| Host | Linux x86-64 (or Windows with Docker Desktop and Git Bash) with Docker 24+ | Ubuntu 24.04 or Debian 13 (including WSL2), Python 3.11+, root once for the installer |
| Install | `bash run/scanner --docker build` | `sudo bash run/setup-wsl.sh` |
| Tools | Pinned inside the image | Pinned by the installer, built on the host |
| Privileges | Your user, only the raw-socket capability | `setcap` on ZMap, the pipeline runs unprivileged |

Both run the same Python program. Without any Internet traffic you can always run the offline test suite (`verify`).

## Quick start

On Windows run these in Git Bash, or use `run\scanner.cmd` in place of `bash run/scanner`. On Windows the Docker network is the Docker Desktop VM's, so run the `doctor` check and look at its egress lines before a real run.

```bash
git clone https://github.com/Deckris/favicon-internet-scanner.git scanner && cd scanner
S="bash $PWD/run/scanner"

$S help                                # all commands
$S --docker build                      # or: sudo bash run/setup-wsl.sh
$S --docker verify                     # offline tests, sends nothing (drop --docker for native)

E="$S --docker --workdir $HOME/scanner-work"      # the work folder: settings, exclusions, output
$E init --contact scan-optout@example.org --info-url https://example.org/scan \
        --egress-ip <public address of the scanner> --interface <nic> --resolver <resolver> \
        --exclusions <list from the network owner>
# edit ~/scanner-work/settings.yaml, set approval.status to approved when you really have approval
$E doctor                              # checks the host, the address, the tools and the approval
$E plan                                # shows the plan and a confirmation token; sends nothing
$E run --confirm <TOKEN>               # sends traffic; run it inside tmux or screen
```

The full walk-through, including opt-outs, stopping a run and packing results, is in [`run/QUICKSTART.md`](run/QUICKSTART.md).

## Long campaigns

A full-Internet `campaign` runs for days on a small host. Run it inside tmux, in a systemd scope that caps memory, and start the watchdog beside it:

```bash
tmux new -s campaign
ulimit -n 65536
MALLOC_ARENA_MAX=2 systemd-run --scope -p MemoryHigh=2800M -p MemoryMax=3200M -p MemorySwapMax=1G \
  python -m scanner.internet campaign --config config.yaml --confirm <TOKEN>
```

In a second tmux window, give [`run/watchdog.sh`](run/watchdog.sh) the kill-switch file from `operations.kill_switch_file` and the files that should keep changing while the campaign works:

```bash
bash run/watchdog.sh -k <kill-switch file> -m 700 -s 30 -i 30 -l watchdog.log \
  -w 'campaign.log' -w 'runs/*/raw/favicon_records.jsonl' -p <campaign pid>
```

It touches the kill-switch file when `MemAvailable + SwapFree` drops below `-m` MiB, or when none of the `-w` paths (globs allowed) changed for `-s` minutes while no `zmap`, `zgrab2` or `zdns` is running. It writes a heartbeat line every few checks and exits when the kill switch exists or the campaign process is gone. The same file stops the campaign by hand: `bash run/scanner stop`, or `touch` it.

To stop between shards instead of mid-shard, create a file named `DRAIN` in the campaign directory (`<output dir>/campaign-<checksum prefix>/`): the shard in progress finishes, no further shard starts, and the command exits 0. Remove the file before resuming. A run that makes no progress for `operations.stall_minutes` (default 30, 0 = off) while no tool is running is aborted with `abort_reason: stalled`. Progress is a finished tool job or record, and, in steps that run no external tool (building hostname candidates, the target list of the SNI step, forward-DNS preparation, the PTR fill, the favicon job list and record counts, the write-out, hashing and closing the store), a tick every 1000 addresses in a loop or, around a single blocking call, CPU time or I/O of the step's thread (on Linux read from `/proc/self/task/<tid>/stat` and `io`; elsewhere the CPU time of the whole process). A step that is blocked on a lock or a dead peer shows neither and runs into the limit. `operations.stall_minutes` is left out of the config checksum (see below); `kill -USR1 <pid>` writes every thread's stack to `raw/stacks.txt` in the run directory.

Before it starts a shard, a campaign compares the free space on the output disk with `operations.min_free_gb_between_shards`. The default is twice the on-disk size of the largest finished shard plus 15 GB, or 20 GB before any shard has finished; a number in the config replaces it (GB are 2^30 bytes) and 0 turns the check off. If the space is not there, the shard does not start: the shards already running finish (with `--pipeline 2` as well), the message names the shortfall, and the command exits with code 6. Free space and run the same command again to resume. `operations.min_free_mib` still aborts a shard in progress as the last resort.

On a host with two CPUs the favicon stage (Python, hours per shard) leaves the network tools idle. `campaign --pipeline 2` runs each shard in its own process and starts the next shard's network stages while the previous shard is still in its favicon stage. Two lock files in the campaign directory keep the load per target unchanged: `phase-a.lock` is held from the start of a shard to the end of its network stages, so at most one ZMap sweep is on the wire and the packet rate never exceeds the approved rate; `phase-b.lock` is held from the start of the favicon stage to the end of the write-out, so at most one favicon stage runs at a time. Shards are disjoint slices of one seeded ZMap permutation (same seed, shard count and configuration, one sender thread), so two shards never contact the same address and the 5 s spacing per address holds across processes. For the same reason `--pipeline 2` is refused when `favicon.offhost_icons` is enabled, because an off-host fetch can reach an address in another shard's slice. At most two shards are in flight, the favicon stage runs at a lower priority, and the option is recorded in `campaign.json` and in each manifest. A kill switch, `DRAIN` or SIGTERM is passed on to both shards, a shard that fails stops further launches while the other one finishes, and resuming works as before. It needs POSIX file locks; elsewhere the shards run one after another.

The favicon stage can use several processes: `favicon.processes` (`scope.favicon_processes` in `settings.yaml`, default 1, at most 64) splits the favicon lookups by address into disjoint partitions, one worker process each. Every address belongs to one process, which has its own pacer, so the pause per address holds; the favicon workers and `max_active_requests` are divided between the processes (rounded down), so the total never exceeds the configured values. A process may only contact the endpoints of its own addresses, so a redirect to an address that another process owns is refused before any connection. The setting is refused above 1 when `favicon.offhost_icons` is enabled, and it cannot exceed `favicon.workers` or `favicon.max_active_requests`. Outputs are the same as with one process, except for those refused redirects. A worker process that has made `favicon.worker_max_lookups` lookups (`scope.favicon_worker_max_lookups` in `settings.yaml`, `--favicon-worker-max-lookups` for `favicon-stage`; default 50000, 0 never) is replaced by a fresh one: the remaining jobs of its partition are cut into segments at /24 network boundaries and each segment runs in a new process, started after the previous one has exited, so an address is never contacted by two processes and the pause per address holds. A long-lived worker with hundreds of threads grows with every lookup (allocator arenas and fragmentation), so this keeps its memory bounded by the segment. Workers start with `MALLOC_ARENA_MAX=2` unless the environment sets it, get only the jobs and stored pages of their own segment, and lookups that an earlier attempt completed are read back from the record log by the parent and never sent to a worker. The setting is host-local like the other favicon sizing keys: it is left out of the config checksum and, when not set, out of the stored config, and it does not change any output.

For a plain-HTTP request to a bare address the favicon stage takes the page the HTTP stage already fetched instead of requesting it again (`favicon.reuse_http_document`, on by default). Pages that redirected, were compressed, were not 200 HTML or are close to the read limit are fetched as before, and HTTPS and name-based requests always fetch the page. Each row records `document_source` (`reused` or `fetched`) and, for a reused page, `direct_document_age_seconds`, counted from the time ZGrab2 made its request.

A stopped campaign is marked partial. To resume, delete the kill-switch file and run the same `campaign` command again with the same config and token; finished shards are kept and the rest are run. A shard that was interrupted is continued, not repeated: its next attempt reuses every ZMap port sweep, ZGrab2 batch and DNS batch the earlier attempt finished (recorded in `work/facts.sqlite` with the run identity and a hash of the batch's targets, and listed under `stage_counts.resume` in the manifest), runs the unit that was in flight again from scratch, and waits one full per-address pause before it contacts anything. `--no-resume` starts the shard from nothing instead. The campaign is identified by the checksum of the whole config, so any edit to the config (including `output` settings and `operations` settings other than `operations.stall_minutes`) starts a new campaign instead of resuming; `operations.stall_minutes` is host-local and left out of the checksum, so a stopped campaign resumes with the new value; after a stop for disk space, free space and rerun the unchanged command.

### Several hosts, a second machine for the favicon stage, and an external disk

**Shard ranges.** `campaign --shards-from A --shards-to B` runs shards A up to, but not including, B (0-based; `--shards-from 50` alone runs 50 to the end). The configuration, its checksum, the confirmation token and the campaign directory name stay the same, so hosts that each take a disjoint range work on one campaign definition. The ranges must not overlap: each host keeps its own state file, and two hosts scanning the same shard would contact the same addresses twice. A range counts as complete when its own shards are.

**Network first, favicons elsewhere.** `campaign --stop-after-network` (or `run --stop-after-network`) ends each shard where the favicon stage would start. It writes the network-stage outputs and `normalized/http_documents.jsonl` as usual, keeps `work/facts.sqlite`, and records `network_done` in the manifest and in `campaign.json`. Such a shard is neither finished nor repeated by a later campaign. It does not combine with `--pipeline 2`. To run the favicon stage on a second machine:

1. `python -m scanner.internet export-network RUN_DIR OUT_DIR` copies the fact store, the stored pages, the tool job list, the manifest and the config snapshot, and writes `export_manifest.json` with a SHA-256 for each file.
2. Move `OUT_DIR` to the second machine and run `python -m scanner.internet favicon-stage OUT_DIR --config its-config.yaml --confirm TOKEN`. The config must match the campaign's apart from the vantage, output, operations and binaries sections and the locations of the exclusion and approval files; the second machine's source address has to be an approved one. The checksums are verified first, then the favicon lookups run (with `favicon.processes` as configured) without any network-stage traffic, and the shard is written out.
3. Back on the first machine, `python -m scanner.internet import-favicons RUN_DIR OUT_DIR` checks `raw/favicon_records.jsonl` and `favicons/` against the manifest of the second machine's run and copies them in (nothing is copied if one file fails), then `favicon-stage RUN_DIR --config config.yaml --confirm TOKEN` finishes the shard from the imported records. No request is sent, because every lookup is already recorded. `favicon-stage` on the original directory without the import runs the lookups from there. A favicon stage that is interrupted leaves the shard network-only and can be repeated. When `campaign.json` lists the shard, it is marked complete.

**Stage time limit.** `favicon.stage_max_seconds`, when the config does not set it, is derived from the number of lookups of the shard (at 180 lookups per second), at least 7200 s and at most 86400 s. A value in the config is used as written.

**External disk.** `python -m scanner.internet export-shard RUN_DIR DEST [--remove-source] [--config FILE]` copies a finished or compacted run into `DEST/<run name>`, reads every copy back, compares each file with `output_checksums` and the raw batches with the `raw_sha256` of the tool jobs, and writes `export_verification.json` beside the copy. Without `--remove-source` nothing is deleted. With it, the source files are deleted only after every check passed; the manifest, `report/` and `archive_record.json` stay, so the shard remains `complete`, a repeated campaign adopts it, and the merged totals still include it. Any failed check refuses the export and leaves the source untouched. `campaign --archive-to DEST [--archive-remove-source] [--archive-when-free-gb-below GB]` does this automatically for the oldest finished shards before a shard starts while the output disk is low (below the stated free space, or below what a shard start needs); the state entry gains `archived_to`. These options are not part of the config, so they do not change the campaign checksum.

To record CPU per core, per-process and per-thread CPU, memory (including the scope's cgroup counters), network and disk figures for tuning, run [`run/measure.sh`](run/measure.sh) next to the campaign, for example `bash run/measure.sh -o measure -m 'scanner.internet campaign' -u <scope name> -l campaign.log -i 10`. It writes CSV files that are sampled every `-i` seconds until the process exits or `measure/stop` appears, and logs the stage transitions found in the log. With `py-spy` installed, `--pyspy 30` also records a flame graph and a stack dump in the background at the start of each stage.

**One limit for several processes.** The cap on simultaneous connections per /24 (`max_connections_per_subnet`) and the pause between two requests to one address (`min_seconds_between_probes_per_ip`) are enforced inside each process. When the stages run as separate processes on one host, start a limiter daemon and point every process at it, so that both limits hold for the host as a whole:

```
python -m scanner.internet limiterd --config config.yaml --socket /run/scanner/limiter.sock
python -m scanner.internet run --config config.yaml --limiter-socket /run/scanner/limiter.sock ...
```

`--limiter-socket` (or `measurement.limiter_socket`, which is host-local and not part of the config checksum; the variable `SCANNER_LIMITER_SOCKET` also works) makes the process ask the daemon for its connection slots and for the pause of each address, and report timeouts, 429 and 503 to it, so back-off applies to every process at once. The daemon takes the cap, the pause and the Retry-After hold from `--config` or from `--max-connections-per-subnet`, `--min-seconds-between-probes` and `--retry-after-max-hold-seconds`; it refuses a client whose own limits are stricter than the daemon's. The socket is created with mode 0660 and only one daemon can listen on a path (it holds a lock on `<socket>.lock`, and removes only a socket that nobody answers on). Under systemd give the unit `RuntimeDirectory=scanner` and `RuntimeDirectoryMode=0750`, run it as a user whose group (`Group=`) the client users share, so that `/run/scanner` and the socket are open to that group only. Slots belong to the client: they are freed when it says goodbye, `--grace-seconds` (30) after its connection broke, or after `--lease-ttl-seconds` (300) of silence. A client that reconnects reports what it holds and which addresses it contacted within the last pause, so a daemon that was restarted counts them again; for `--startup-hold-seconds` after its start (default the pause plus `fetch.total_timeout`) it refuses every claim, so no limit is exceeded while it learns this; the daemon remembers contacts only for the length of the pause, in `--bucket-seconds` buckets (1 s; a pause can run up to one bucket longer, never shorter). A process refuses to start when the daemon cannot be reached or when its limits are looser than the daemon's. If the daemon goes away during a run, requests wait for it and nothing is sent without a slot; after 600 s without an answer (`SCANNER_LIMITER_OUTAGE_LIMIT`) the stage stops with an error in `stage_errors` instead of recording the remaining requests as `skipped_network_busy`; this holds for the favicon stage as well, where the outage ends the stage with a limiter error. Time spent waiting for an unreachable daemon does not count against the wait for a busy network. A stage worker started by the coordinator keeps trying to reach the daemon for 120 s at its start (`SCANNER_LIMITER_START_WAIT`) before it gives up; a process started by hand still fails at once when no daemon answers. After a failed call a client retries after a growing, randomised delay (0.5 s up to 4 s), and its timeouts grow with the size of the message. The daemon writes a `heartbeat` line every 10 s (`SCANNER_LIMITER_HEARTBEAT_EVERY`), logs requests that take over 100 ms or arrive in frames over 256 KiB, logs a warning when its event loop wakes more than 0.75 s late (`SCANNER_LIMITER_LAG_WARN`), and writes the stacks of all its threads to `<socket>.stall` when the loop is away for 3 s (`SCANNER_LIMITER_STALL_DUMP_AFTER`, 0 turns it off). `python -m scanner.internet.limiterd probe --socket PATH` prints the round-trip time of a ping. Without the option each process limits on its own, as before. The daemon needs Unix domain sockets.

## Opt-outs during a campaign

The exclusions file is bound into the config checksum and the approval, so adding a range to it starts a new campaign. To stop contacting a range at once without that, use the live overlay: a second file with one CIDR (or single address) per line and `#` comments. Name it in `settings.yaml` as `scope.exclusions_overlay_file`, or in `config.yaml` as `target_policy.exclusions_overlay_file`, or give `--exclusions-overlay FILE` to `plan`, `run` or `favicon-stage`. The path is a host-local setting and is not part of the config checksum, so the campaign and its run ids do not change. Add the same range to the base exclusions file as well, so that the next campaign starts with it.

- The file is checked before every ZMap sweep, every ZGrab2 batch (and every chunk of one) and, at most once a second, before each favicon request, and is read again when its modification time or size changed. Write it elsewhere and rename it into place, so that a reader never sees half a file.
- A sweep that starts after the change has the range in its ZMap blocklist. A sweep already running keeps the blocklist it started with; answers from a range opted out meanwhile are discarded and no further request is sent to it.
- An excluded address is dropped before ZGrab2 (direct and with SNI), the favicon fetchers (including redirect targets and the third-party icon fetcher) and the HTTP fetch are given it. DNS queries go to the resolvers, not to the target, and are not filtered; the addresses the answers name are checked before anything is sent to them.
- A file with a malformed line is rejected as a whole: the last good overlay stays in force and the error is logged. A malformed file at the start of a run stops the run.
- Each run records what happened. `manifest.json` has `exclusion_overlay` (checksum, entry count, reloads, rejections, addresses dropped by stage), and `normalized/exclusion_overlay.jsonl` lists every load and rejection with its time, the SHA-256 and entry count, and for each batch or sweep its size, the number of addresses dropped and the overlay checksum in force. `normalized/policy_refusals.jsonl` shows each dropped address with reason `excluded_overlay`.
- Favicon worker processes read the file themselves and enforce it, but their drop counts are not added to the manifest.

### Running the campaign as systemd services

[`run/systemd/`](run/systemd) holds templates for a decoupled campaign on one Linux host as two services: `scanner-limiterd.service` (the limiter daemon, `Restart=always`, protected from the OOM killer) and `scanner-coordinator.service` (`campaign --decoupled`, which starts the ZMap, network and favicon worker processes itself). `scanner.target` groups them. The coordinator wants and starts after the limiter but does not require it, so a limiter restart does not stop the campaign; the workers find the limiter through `SCANNER_LIMITER_SOCKET`. `KillMode=control-group` makes a stop signal every process of the coordinator, so no sender outlives it.

Install (or run [`run/bootstrap-host.sh`](run/bootstrap-host.sh), below):

1. Create the user the units run as (`User=scanner` in each unit) and the directories named in the env file.
2. `sudo cp run/systemd/*.service run/systemd/scanner.target /etc/systemd/system/`
3. `sudo install -D -m 0600 run/systemd/scanner.env.example /etc/scanner/scanner.env`, then replace every placeholder (paths, confirmation token, worker counts). systemd reads the file as root, so it can stay `root:root` and unreadable for the operator.
4. `sudo systemctl daemon-reload && sudo systemctl enable --now scanner.target`

Check with `systemctl status 'scanner-*'` and `python -m scanner.internet status <campaign dir> [--json]`. `status` prints shards per state and per stage, the queue per stage, the last heartbeat of each worker, the ZMap send rate when the state records one, free disk and the RSS of the scanner processes (read from `/proc`, so only on Linux; ZMap, ZGrab2 and ZDNS are matched by program name, and the value after `--confirm` is masked). It reads `campaign.json` and tolerates a per-shard `stages` mapping (`{stage: {status, attempts, owner_pid, heartbeat}}`).

To stop everything, either create the kill-switch file named in the config (`operations.kill_switch_file`; the workers stop, and remove the file before starting again), or run `sudo systemctl stop scanner.target`. A `DRAIN` file in the campaign directory stops between shards. Stopping the target does not disable it; `systemctl disable scanner.target` keeps it from starting at boot. The coordinator unit has `Restart=on-failure` with `RestartPreventExitStatus=2 4 5 6`: it comes back after an unexpected error or a signal, but not after a finished campaign or a `DRAIN` stop (exit 0), nor after a stop that needs an operator: a refused stage (2), no responsive endpoint (4), a crashed stage (also at the end of a `--skip-failed` campaign that skipped one), the kill switch, a changed egress address or an interrupt (5), or a full disk (6). Stages that failed stay failed across restarts and are not probed again; start the coordinator by hand with `--retry-failed` to give them fresh attempts. A stage whose worker ended on the stall rule is continued in place by the coordinator, up to 10 times, before it counts as failed.

`MemoryHigh` and `MemoryMax` sit on the coordinator unit and cover it and all its workers together; `run/bootstrap-host.sh` computes them from the host's RAM when it installs the unit (`MemoryHigh` about 78 %, `MemoryMax` about 85 %), which leaves headroom for the kernel, unbound and the limiter; the values in the template suit 16 GiB when the unit is copied by hand. A worker can bound its own growth with `scanner.internet.recycle.Recycler(max_shards, max_rss_mib)`: `after_shard()` after each shard (or `check()` at any time) exits the worker with code 75 once the shard count or the resident memory is over its limit, and the coordinator restarts that worker. A worker has to be given its thresholds in its own code; the sum for all workers must stay below the cgroup limits.

[`run/logrotate/scanner.example`](run/logrotate/scanner.example) rotates the campaign logs (`copytruncate`, so no restart is needed).

Certificates with a zero or negative serial number no longer flood the log with `CryptographyDeprecationWarning`; only that message is filtered, other warnings still appear, and `scanner.certificates.nonpositive_serial_count()` returns how many were parsed.

### Host bootstrap

One command turns a fresh Ubuntu 24.04+ or Debian 13 x86-64 host into a scanner host. Run it from a checkout of this repository, as root, naming the unprivileged user that will run the scan:

    sudo bash run/bootstrap-host.sh <user>

[`run/bootstrap-host.sh`](run/bootstrap-host.sh) is idempotent and can be repeated. `--dry-run` prints what it would change and changes nothing. `--no-upgrade`, `--no-toolchain`, `--no-sysctl`, `--no-unbound`, `--no-systemd` and `--no-logrotate` skip the matching parts. It never reboots the host and never enables or starts the campaign.

| Step | What it changes | How to undo |
| --- | --- | --- |
| Upgrade | `apt-get update` and `full-upgrade` keeping existing config files, then installs packages that only phased updates were holding back. Prints whether a reboot is required. | Not reversible; use `--no-upgrade` to skip. |
| Unattended reboots | `/etc/apt/apt.conf.d/52scanner-no-reboot` sets `Unattended-Upgrade::Automatic-Reboot "false"`. | Delete the file. |
| Toolchain | Runs `run/setup-wsl.sh`: pinned ZMap, ZGrab2, ZDNS and Go under `/opt`, `/usr/local/bin`, and the venv and `BUILD_INFO` in the user's home. | Remove `/opt/scanner`, `/opt/src`, `/usr/local/bin/zgrab2`, `/usr/local/bin/zdns` and the user's `scanner-venv` and `.scanner`. |
| Network sysctl | `/etc/sysctl.d/90-scanner.conf`: `ip_local_port_range = 10000 59999`, `tcp_tw_reuse = 1`, `tcp_fin_timeout = 15`. Ports 60000-65535 are left to the local resolver. | Delete the file and run `sysctl --system` or reboot. |
| Open files | `/etc/security/limits.d/90-scanner.conf` sets the user's soft and hard `nofile` to 65536; every unit also has `LimitNOFILE=65536`. | Delete the file. |
| Resolver | Installs `unbound` and writes [`run/unbound/scanner.conf`](run/unbound/scanner.conf) to `/etc/unbound/unbound.conf.d/scanner.conf`, with threads and slabs set to the largest power of two that is at most 8 and at most half the cores, the message cache at RAM / 32 (16m to 1g), the rrset cache at twice that (up to 2g) and `outgoing-range` at 5536 divided by the threads, so all threads fit the permitted source ports. Listens on 127.0.0.1:53 only, uses source ports 60000-65535 and runs `unbound-checkconf` before the restart. It stops with a message if another process listens on 0.0.0.0:53, [::]:53 or 127.0.0.1:53; the systemd-resolved stub on 127.0.0.53 and 127.0.0.54 does not conflict. `/etc/resolv.conf` is not changed. | Delete the file, `systemctl restart unbound`, or `systemctl disable --now unbound`. |
| systemd | Copies the two units and `scanner.target` to `/etc/systemd/system` with `User=` set to the operator (a unit edited locally is kept with a warning, and checksums of installed units are in `/etc/scanner/unit-checksums.sha256`; use `systemctl edit` drop-ins for changes), writes `/etc/scanner/scanner.env` as `root:root` 0600 from `scanner.env.example` (an existing env file is never overwritten), `/etc/tmpfiles.d/scanner.conf` for `/run/scanner`, and creates `/var/lib/scanner/work` and `/var/log/scanner`. Runs `daemon-reload`. | Delete the unit files, `/etc/scanner` and `/etc/tmpfiles.d/scanner.conf`, then `systemctl daemon-reload`. |
| Log rotation | Installs [`run/logrotate/scanner.example`](run/logrotate/scanner.example) as `/etc/logrotate.d/scanner` with the operator's user and group on the `su` line. | Delete the file. |

The summary at the end lists the toolchain versions, the sysctl values, the resolver status and whether a reboot is needed. Still to do by hand: write `settings.yaml` and `config.yaml`, record the approval, run a small pilot, put the confirmation token from `plan` into `/etc/scanner/scanner.env`, and only then `sudo systemctl enable --now scanner.target`.

ZMap picks its SYN source ports from its own range (32768-61000 in 4.4.0), which overlaps the kernel's ephemeral range and so lets the kernel answer ZMap's SYN-ACKs with a RST or mix them with real connections. `measurement.zmap_source_ports` (`host.zmap_source_ports` in `settings.yaml`) sets the range as `start-end`; it is passed to ZMap as `--source-port=start-end` (2.1.x and 4.4.0), is host-local and not part of the config checksum, and is recorded in the manifest under `parameters.zmap_source_ports` when set. Unset, ZMap keeps its default. With the sysctl above, choose a range outside both the ephemeral range (10000-59999) and the resolver's slice (60000-65535), for example `1024-9999`.

### Decoupled campaign

`campaign --decoupled [--network-workers N] [--favicon-workers M]` (defaults 2 and 3) separates the three parts of a shard so that the ZMap sweep of one shard never waits for the downstream work of another. It takes the same `--config`, `--confirm` and `--shards-from/--shards-to` as `campaign`, and it is refused together with `--pipeline`, `--stop-after-network` and `--no-resume`. The campaign process becomes a coordinator, the only writer of `campaign.json`, and starts worker processes (`python -m scanner.internet stage-worker --stage {zmap|network|favicon} --shard I --run-dir DIR`, not meant to be run by hand):

* **zmap**: the sample list and the ZMap sweep of one shard (and the early PTR pool that overlaps it). Exactly one at a time. It ends with `zmap_done` in the manifest and keeps `work/facts.sqlite`; the coordinator then starts the next shard's sweep at once, whatever backlog is waiting downstream.
* **network**: TLS, HTTP, PTR, candidates, DNS and SNI confirmation from the shard's fact store, up to N at once, on any shard whose sweep is done (a later shard may overtake an earlier one). It reuses the committed ZMap units and never sends a ZMap probe; it ends like `--stop-after-network` (`network_done`).
* **favicon**: `run_favicon_only` on a shard with `network_done`, up to M at once. It writes the shard out as complete.

All attempts of all stages of a shard use one run directory, `scanner-<label>-<checksum>-sNNNofMMM` (no `-aN` suffix), and continue in place from the units already committed to its fact store. Each shard entry in `campaign.json` gets a `stages` record with `zmap`, `network` and `favicon`, each holding `status` (`pending`, `running`, `done`, `failed`), `attempts`, `stalls`, `owner_pid`, `started_at`, `heartbeat`, `finished_at` and `error`. The shard `status` is derived from it with the values the other modes use: `complete` (favicon done), `network_done`, `zmap_done`, `running`, `pending`. Entries written by other modes are carried over: a complete shard stays complete, a `network_done` shard keeps its run directory and only its favicon stage is left.

**One sweep machine-wide.** Before each sweep the coordinator takes an exclusive `flock` on one `zmap.lock` shared by every campaign on the host and passes the open descriptor to the sweep worker, which hands it on to ZMap. The lock therefore stays held for as long as a ZMap process lives, even when the worker or the coordinator has died. A restarted coordinator waits for it instead of starting a second sweep, and the lock is tried before the egress lookup, so nothing is looked up while a sweep is still running. The file is `--zmap-lock-file`, else `$SCANNER_ZMAP_LOCK`, else `/run/scanner/zmap.lock` when that directory is writable, else `zmap.lock` in the output directory. Where there are no file locks (Windows) the coordinator still runs one sweep at a time, but a leftover sweep is not detected.

**Outcome of a worker.** Exit code 0 counts only after the manifest shows the stage finished (`zmap_done`, `network_done`, complete). Any other code fails the attempt; a stage gets 3 attempts and then stays `failed`, which stops further starts (running stages finish) and ends the campaign with reason `crashed`. A worker that ends with exit code 5 and `abort_reason: stalled` in the shard manifest (the stall rule above) is continued in place and does not count as an attempt, up to 10 times per stage (the `stalls` field of its record in `campaign.json`); after that a stall counts like any failed attempt. Exit code 2 (a refusal by configuration, approval or preflight) is never retried. Exit code 77 (`coordinator.EXIT_LIMITER`) means that the stage did not finish and every failure was the limiter daemon being unreachable or a client the daemon refused (a worker decides this from the exception class or, for an error reported from another process, its name; a client closed by its own process is an ordinary error): the attempt is not counted, the stage waits 30, 60, 120, 300 and then 600 s before it is started again, and after 20 such waits the next one counts as an ordinary failed attempt. The code is 77 only when every failure of the stage was a limiter failure and no tool job had an error. A stop for `DRAIN` or for disk space waits for waiting stages. With `campaign --decoupled` and a limiter socket, no stage is started while the daemon does not answer a probe, and an `ALERT` file is written in the campaign directory when the probe has failed for 600 s and nothing is running. Exit code 75 (`coordinator.EXIT_RECYCLE`) means "start me again in a fresh process", for example after an out-of-memory condition; the stage is restarted without counting an attempt. A shard whose network stage found no responsive endpoint at all stops the campaign with reason `zero_responsive`.

**Hard stops.** The kill-switch file and SIGTERM/SIGINT send SIGTERM to every worker and leave the state resumable; a worker that has not ended after two minutes is killed together with its process group and everything it started, ZMap included; the interrupted stages return to `pending` with the same attempt. Too little free disk (`operations.min_free_gb_between_shards`) and a `DRAIN` file block new sweeps only: network and favicon stages go on, and the campaign ends (reason `disk`, exit code 6, or `drain`) when nothing is running. Before each sweep starts the egress address is checked as in a preflight; a changed address ends the campaign (`egress_changed`), and so do three failed lookups in a row (`egress_unknown`).

**Operating limits.** `operations.*` keys of the config (see `run/config.example.yaml`; none of them changes the config checksum, and all that limit anything are off by default) tune a decoupled campaign. `min_free_gb` holds every start back while the disk of the active shards has less free space than the floor (the estimate of what a shard still needs per phase is added to it), and the campaign ends with reason `disk` when nothing is running and the floor still holds the next start back. `favicon_fetch_max` bounds the favicon stages that are fetching at once (a stage reports its phase in `work/.phase/phase.json`, which the coordinator reads; without a usable marker it infers the phase from the record log; the cap counts lookups only, and the memory of start-up and write-out is bounded by the RAM check and the store cache, not by the cap), `lookahead_shards` stops ZMap from sweeping further while that many shards wait for their network stage, and `fetch_min_available_gb` starts a favicon stage only while enough memory is available; a start that one of these refuses stays pending and uses no attempt. `store_cache_mib` sets the page cache of a favicon stage's store, and `launcher_prefix_favicon` / `launcher_prefix_network` put a command such as `systemd-run` in front of a worker. The watchdog (`network_hang_minutes`, `favicon_hang_minutes`) ends a stage that shows no sign of life for that long and starts it again, up to `hung_stage_restarts` times per shard without using an attempt; `memory_kill_restarts` does the same for a stage ended by signal 9. With `--archive-to`, a separate process copies finished shards to the archive disk, at most `archive_mb_per_s` MB/s unless free space is short (`archive_escalate_gb`). Unless `operations.parent_death` is `off`, tools and workers are started through a small wrapper that makes them end when their parent ends. The coordinator also writes small measurement files into the campaign directory (`decisions.csv`, `moves.csv`, `attempts.csv`, `disk_1min.csv`, `capacity_5min.csv`, `dstate.csv`, `cgroup_10s.csv`, `coord_state.jsonl`); each is switched by its `log_*` key. The values in force are recorded in the `tuning` block of every shard manifest.

**Resume.** Running the same command again reads `campaign.json`. A stage recorded as `running` whose `owner_pid` is gone goes back to `pending` with the same attempt (or to `done` when its manifest already shows it finished), and its next run continues in place. A stage whose owner is still alive is refused; an owner counts as alive only when its pid exists and its start time and the boot id recorded with it (`owner_start`, `owner_boot`, from `/proc`) still match, so a pid left over from before a reboot or reused since is not mistaken for a worker. Stages that were `failed` stay failed with their attempt count and the campaign ends at once with the reason of the failure; `--retry-failed` gives them fresh attempts and resets their stall count. With `--skip-failed` a stage that fails for good (`crashed`) does not stop the campaign: the other shards go on, the failed stages are logged, and when nothing else can run the campaign ends with the reason `crashed` (exit code 5) and names them; stages behind a skipped one are not started. The next run skips them again unless `--retry-failed` is given. A refused stage (`preflight_failed`) and `zero_responsive` still stop the campaign, and so do `DRAIN`, a full disk, the kill switch and an egress change.

**Limits shared by the workers.** More than one network or favicon worker needs the limiter daemon (`--limiter-socket`, `SCANNER_LIMITER_SOCKET` or `measurement.limiter_socket`), because otherwise every process applies the per-network cap and the per-address pause for itself. Without it the coordinator refuses to start unless `--allow-per-process-limits` is given. Every worker gets the coordinator's `--exclusions-overlay`, `--favicon-processes` and `--favicon-max-active-requests`; the limiter socket reaches them through the environment.

#### Pipeline flags of the decoupled stages

The ZMap stage of a shard can run apart from its network stages, so that the one ZMap sweep running on a host never waits for the TLS, HTTP, DNS and favicon work of earlier shards. At the pipeline level this is three flags of `run`, all working in one run directory per shard:

- `stop_after_zmap` runs the sample and ZMap stages and the PTR lookups that overlap them, keeps `work/facts.sqlite` and `scanned_ips.txt`, and writes the manifest with `status` `zmap_done`, `zmap_done: true`, `zmap_started_at` and `zmap_finished_at` (UTC). Overlapped TLS is off in this mode. If a sweep fails or the run is stopped, the status is `zmap_incomplete` and the fact store stays for the next attempt.
- `from_zmap` takes such a directory and runs everything after ZMap up to the SNI confirmation, then ends like `network_only` (manifest `network_done`). It never sends ZMap: the sweeps come from the fact store, and a missing sweep unit for a configured port is a `ConfigError` (`zmap results missing`) before any traffic. The preflight does not refuse it because another ZMap process is running. The favicon stage is then run by `favicon-stage`.
- `continue_in_place` allows `run` in a directory that already holds the manifest or fact store of this shard, provided the run identity (configuration checksum, shard, seeds, ports) is the same and the run is not finished. Finished units are reused from the same store and only the missing ones are sent. The pause before an address is contacted again after a lost attempt still applies. `from_zmap` implies it; `stop_after_zmap` together with `from_zmap` is an error.

`zmap_lock_fd` hands the descriptor of an advisory lock to the ZMap child, so that the lock stays held for as long as the sweep runs, even if the parent process is killed.

## Choosing how much of the Internet to scan

The share of the Internet is not a command-line argument. It is one line in the work folder's `settings.yaml`:

```yaml
scope:
  sample_fraction: 0.000001    # share of routable IPv4 addresses to scan
approval:
  max_sample_fraction: 0.000001   # the most your approval allows
```

`sample_fraction` is a fraction, not a percentage. There are about 3.7 billion routable IPv4 addresses, and every port is scanned on the same sample:

| `sample_fraction` | Share of the Internet | Targets per port |
|---|---|---|
| `0.000001` (default) | 0.0001% | about 3,700 (the pilot) |
| `0.00001` | 0.001% | about 37,000 |
| `0.0001` | 0.01% | about 370,000 |
| `0.001` | 0.1% | about 3.7 million |

- `approval.max_sample_fraction` is copied from your real approval. A `sample_fraction` above it is rejected by `apply`, and so by `doctor`, `plan` and `run`.
- A sample larger than a pilot is refused until a completed pilot exists in the output folder (`--skip-pilot-check` overrides this on purpose).
- `seed` picks which addresses are in the sample. The same seed and fraction give the same addresses.
- `plan` prints the fraction, the number of targets per port and the ZMap time estimate before it gives you the confirmation token. Nothing is sent until you run with that token.

[`run/settings.example.yaml`](run/settings.example.yaml) is a copy of the file `init` writes, with every setting and its comment.

## Ports that are scanned

By default five TCP ports are scanned, all on the same sample of addresses:

| Port | Usually |
|---|---|
| 80 | HTTP |
| 443 | HTTPS |
| 8080 | alternative HTTP |
| 8090 | alternative HTTP |
| 8443 | alternative HTTPS |

ZMap sends one SYN to each sampled address on each port. Only addresses that answer are contacted further: a TLS handshake (or a plain HTTP request where TLS is not spoken), then the page and its favicon on that address and port.

To change the list, edit `scope.ports` in `settings.yaml` (for example `ports: [80, 443]`). The list goes into the generated approval, so make sure your approval covers the ports you scan. If you change it, also change the port line in [`INFO.md`](INFO.md), because network owners read that page to learn what touched their servers.

## Repository layout

| Path | What is in it |
|---|---|
| `run/` | The launcher `scanner`, the Dockerfile, the native installer `setup-wsl.sh`, `QUICKSTART.md` and example config files |
| `scanner/internet/` | The pipeline, the command-line program, settings handling, pacing and preflight checks |
| `scanner/` | Shared code: ZMap/ZGrab2/ZDNS wrappers, safe web fetching, certificate parsing, target safety policy |
| `pipeline/` | Approval-file loading and favicon hashing |
| `tests/` | The offline test suite; it uses loopback servers and fake tools and sends nothing |

You edit one file, `settings.yaml`, in your work folder. `config.yaml` and `approval.yaml` are generated from it and overwritten on every run.

## Output

Each run writes a folder under `runs/` in the work folder: `manifest.json` (settings, checksums, whether the run completed), `report/summary.md`, per-address results (`ip_results.csv`, `normalized/`), any stored favicons, and the raw tool output. `pack` makes an archive of the manifest and report only; per-address files and raw output are added only on request.

The manifest records `output_schema` (3; a run without it is schema 1) and `compression`. Schema 3 only adds the measurement-context fields described below; schemas 1 and 2 are read as before. In schema 2 and later, `normalized/hostname_resolution.jsonl` holds only the key (`target_ip`, `port`, `hostname`) and the fields that belong to the name; the rest of each row is the endpoint's record in `normalized/endpoints.jsonl`, which `scanner.internet.outputs.iter_hostname_rows(run_dir)` joins back (it reads schema 1 runs as they are). The raw ZGrab2 and ZDNS files are stored as `.jsonl.zst` (zstd) and their checksums are over the compressed file; without the `zstandard` package they stay plain and the manifest says so. `hostname_resolution.csv` is no longer written: `scanner export-csv RUN_DIR [--out FILE]` produces it from the stored rows.

Every row says when each of its measurements was made, so that the age of the data and the load a stage ran under can be judged per row. All times are UTC ISO 8601 and null when the stage did not run or the tool gave no time. The sweep, the handshakes and the lookups run at different times, and with a long campaign the gap between a SYN-ACK and the request that follows can be hours or days.

| Field | Row | Taken from |
|---|---|---|
| `l4_seen_at` | endpoint | ZMap's receive-time output field (`timestamp_str` in 4.4.0, `timestamp-str` in 2.1.x): when the SYN-ACK arrived |
| `tls_at` | endpoint | ZGrab2's own timestamp of the direct-IP handshake (the time the target was started, not the end of the batch) |
| `http_at` | endpoint | ZGrab2's timestamp of the plain HTTP request; null when TLS answered and no HTTP request was made |
| `dns_at` | hostname | ZDNS's timestamp of the forward (A) lookup of the name |
| `sni_at` | hostname | ZGrab2's timestamp of the SNI confirmation handshake |
| `direct_favicon_at`, `hostname_favicon_at` | endpoint, hostname | the clock, just before the first icon request of the attempt |
| `direct_document_captured_at`, `hostname_document_captured_at` | endpoint, hostname | when the page behind the favicon attempt was fetched |

For a page reused from the HTTP stage (`direct_document_source: reused`) the capture time is that of the HTTP request, so it can be long before `direct_favicon_at`; `direct_document_age_seconds` still gives the difference at the time of use. A page fetched by the favicon stage is dated just before its request. If a tool prints no timestamp the field stays null; it is never filled with the end of the batch. Runs of schema 1 and 2 have none of these fields, and `export-csv` leaves the cells empty for them.

Each record in `normalized/tool_jobs.jsonl` has a `stats` object (null when the tool reported none). For a ZGrab2 batch it counts `targets`, `success`, `timeout` (connect or I/O timeout), `connection_error` (refused or closed) and `other` (protocol or application errors, missing or unparseable output). For a ZMap sweep it holds `sent`, `received`, `dropped` and, when the status file has them, `received_success` and `send_failed`. The counts come from the last row of ZMap's status file when one is written (overlapped runs) and otherwise from the final status line on stderr. ZDNS jobs have no counts.

The manifest has `epoch_id`, the first 12 characters of `config_checksum` (the same prefix as the campaign directory), so that runs made under different configurations can be told apart, and `resolvers`, a list with the `address` of each resolver. With `dns.query_resolver_version: true` (settings: `run.query_resolver_version: true`; off by default) each resolver is also asked for `version.bind` (CHAOS TXT) once at the end of the run and the answer is stored as `version` (null if it does not answer). The option does not change the config checksum.

A shard that finished cleanly has its record files (`normalized/*.jsonl`, `raw/favicon_records.jsonl`, `ip_results.csv`) compressed to `.zst` (zstd level 12), which makes them roughly ten to twenty times smaller; set `output.compact: false` to keep them plain. Each copy is written under a temporary name, flushed, decompressed again and compared by SHA-256 with the original before the original is removed, so an interruption leaves the plain or the verified compressed file, and a resumed campaign finishes the job (`python -m scanner.internet compact RUN_DIR` does it for one run). An incomplete or aborted shard keeps its plain files, so a resume can use them. `output_checksums` in the manifest then lists the `.zst` files by the checksum of the stored bytes, and `compaction.files` holds for each one that checksum (`sha256`), the SHA-256 of the content (`content_sha256`) and both sizes (`bytes`, `content_bytes`). `export-csv`, `favicon-refetch --source-run` and the resume of a shard read either form; for other uses open the file with `zstd -d` or `scanner.internet.outputs.open_text(path)`, which accepts the plain name of a compacted file too.

To fit a long campaign on a smaller disk, `output.prune_raw_keep_every: N` (default 0, off) deletes the `raw/` directory (the raw tool output, about 260 MB per shard) of every compacted shard whose index is not a multiple of N, so N = 50 keeps `raw/` for shards 0, 50, 100 and so on as a sample. `raw/` is removed only when the manifest says the run is complete without stage errors, every file of its `compaction` block is on disk with the recorded SHA-256 (re-hashed), and `ip_results.csv`, `normalized/endpoints.jsonl`, `hostname_resolution.jsonl`, `tool_jobs.jsonl` and `policy_refusals.jsonl` are present; otherwise the campaign logs why it kept `raw/` and carries on. `python -m scanner.internet prune-raw RUN_DIR` does the same for one run (exit code 2 and `REFUSED` on stderr when it refuses). The manifest is not changed, so its checksum stays valid; `raw_pruned.json` in the run records when `raw/` was removed, how many files and bytes, and the checksums the manifest holds for them. This includes `raw/favicon_records.jsonl.zst`, which `favicon-refetch --source-run` reads, so keep `raw/` of runs you may want to refetch from. The key is part of the config, so adding it to a config that has already started a campaign starts a new campaign (see above); a config without it keeps its checksum.

## Certificate Transparency hostnames (optional)

Reverse DNS and certificate names are what the scanner knows about an address. `python -m scanner.ct` collects further hostnames from public Certificate Transparency data into a local table, and writes a plain names file the scanner can read. It sends nothing to the scanned addresses. It is off by default, and a run without it produces the same output as before.

Install the extra packages once (the live and database sources need them; the offline subcommands do not):

```bash
pip install -r requirements-ct.txt
```

Every subcommand writes an observation table (`--out`, JSON Lines) and can also write the distinct names (`--names-out`). A short summary goes to stderr; exit code 0 is success, 1 a runtime error, 2 a usage error.

```bash
# crt.sh over a time window [start, end), one minute at a time (UTC when no zone is given)
python -m scanner.ct crtsh --start 2026-01-01T00:00 --end 2026-01-01T06:00 --user-agent "ct-collector (mailto:ops@example.com)" --terms terms.txt --out obs.jsonl

# live feeds; there is no default URL, pass the feed you chose to use
python -m scanner.ct certstream  --url wss://certstream.example.com/ --max-messages 10000 --max-seconds 3600 --out obs.jsonl
python -m scanner.ct zonestream  --url wss://zonestream.example.com/ --max-messages 10000 --out obs.jsonl

# a crt.sh export you already have (no network)
python -m scanner.ct import --crtsh-export export.csv --out obs.jsonl

# keep only observations whose name contains a term (--label-boundary: whole labels or hyphen parts)
python -m scanner.ct filter --in obs.jsonl --terms terms.txt --out filtered.jsonl

# the names file for the scanner
python -m scanner.ct names --in filtered.jsonl --out ct_names.txt

# which of the logs you watch are in the published log list (--log-list FILE instead of --fetch works offline)
python -m scanner.ct log-coverage --watched logs.txt --fetch --json
```

`terms.txt` has one term per line (for example `example`); with no `--terms` every name is kept. `logs.txt` has one log URL per line.

`--user-agent` is an identifying string with a contact e-mail address or an http(s) URL, sent as the PostgreSQL `application_name` (63 bytes at most; the tool part is shortened first, and a contact longer than 62 bytes is truncated). crt.sh is a PostgreSQL database, so no HTTP User-Agent is involved. Window bounds are half-open, and a window close to the present may be incomplete because entries reach the database with a delay. Wildcard names are skipped.

Limits that an option cannot switch off:

- crt.sh is a shared public database. At least 1 s passes between two statements (`--min-gap` can only raise it) and a run sends at most `--statement-cap` statements (default 5000, retries included). These limits are per process, so parallel runs add up: run one at a time. Statements that fail on the connection are retried with exponential back-off. A statement the server cancels for taking too long is not repeated unchanged: the window, or the batch of certificates, is split in half. A window that still times out at one second is skipped. A run that reaches the cap, a statement that fails after its retries or a skipped window ends with exit code 1.
- Live feeds reconnect with a back-off that resets only after a connection that lasted a minute or delivered 100 messages, and give up after a fixed number of attempts. `--max-messages` and `--max-seconds` bound a collection.
- A crt.sh or feed run writes its table again every 5000 new rows or 60 s, and on SIGTERM, Ctrl-C or an error, so what was read is kept.

To use the names, add a `ct_names` section to the config (it is ignored when absent or `enabled: false`):

```yaml
ct_names:
  enabled: true
  names_file: ct_names.txt
  max_names_per_domain: 20
  max_domains_per_endpoint: 8
```

The `ct_names` section adds hostname candidates from a local list of Certificate Transparency names: one name per line, or JSON lines with a `name` key when the file name ends in `.jsonl`. It is off by default and never contacts a CT log; the list is a file you provide. A listed name is added to an endpoint only when its registrable domain matches a name already found for that endpoint through PTR or a certificate SAN/CN. Such names are labelled `ct` in `hostname_sources`, rank below names with PTR or certificate evidence, pass the same hostname policy as every other candidate, and are reported as `ct_only_evidence` when DNS gives no IPv4 answer. The manifest records the list's file name, SHA-256, the number of names and domains read, and how many names the limits left out. The path of `names_file` is not part of the config checksum, so hosts of one campaign may keep the list in different places; the recorded SHA-256 shows which list a run used. A name that links to an endpoint is resolved through DNS and used as Host/SNI on that endpoint's address, like any other candidate; a name that links to no endpoint is never used. The list does not add endpoints. Registrable domains come from a Public Suffix List snapshot shipped in `scanner/ct/public_suffix_list.dat` (Mozilla Public Suffix List, MPL-2.0).

`ct_names.max_names_per_domain` (1 to 1000, default 50): names kept per registrable domain; the rest are counted, not used. `ct_names.max_domains_per_endpoint` (1 to 64, default 8): registrable domains of one endpoint that may link CT names, taken alphabetically. Per endpoint at most as many CT names are taken as still fit under `hostnames.max_candidates_per_ip`. Names left out by these limits are counted in the manifest as `ct_names.names_skipped_endpoint_cap`, not listed as refusals. `ct_names.names_sha256` (optional, 64 hex digits): the run refuses to start when the list's SHA-256 differs, so a multi-shard campaign can pin one list. The file is hashed while it is parsed. A name that is itself a public suffix links nothing; a wildcard certificate name links through its base name. CT hits do not count as corroboration: a name known from PTR and CT ranks and is labelled like a PTR-only name. An empty list, or one without a name that has a registrable domain, is an error. A disabled `ct_names` section does not change the config checksum.

With the settings file, the same section goes under `scope`:

```yaml
scope:
  ct_names:
    enabled: true
    names_file: ct-names.jsonl
    max_names_per_domain: 50
    max_domains_per_endpoint: 8
```

## Limits

- Tested offline and on loopback; it has not been run from an institutional scanner host.
- IPv4 only.
- ZMap 4.4.0 divides the target count across shards, so with 4.4.0 sharding is allowed only for a full scan (`sample_fraction: 1.0`, plus `shards: N` under `scope` in `settings.yaml`, then `campaign`); each shard then covers a disjoint slice of the allowed space.
- Results describe one vantage point at one time.

Licensed under the MIT License (see `LICENSE`). Security reports: see `SECURITY.md`.
