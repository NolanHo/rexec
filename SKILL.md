---
name: rexec
description: "Remote code execution + folder sync over SSH. Use when the user wants to run commands on a remote server, sync local folders/files to remote, or execute scripts remotely with SSH disconnect resilience. Activates on keywords: rexec, remote exec, remote sync, sync and run."
---

# rexec — Remote Execution + Folder Sync over SSH

Sync local files/folders and run commands on a remote host over SSH. Commands survive SSH disconnects: the remote worker keeps running, and the CLI auto-reconnects and resumes output.

## Binary

```
rexec   # ~/.local/bin/rexec   (source: /root/Code/rexec)
```

Run `rexec <host> init` once per new host to check/install remote deps (rsync, sh, tar).

## Usage

```bash
# Sync a folder + run a command
rexec <host> run --sync ./project:/home/user/project -- "python main.py"

# Mirror instead of copy: also remove host files the folder no longer has
rexec <host> run --sync ./project:/home/user/project --delete -- "python main.py"

# Run only (no sync)
rexec <host> run -- "bash deploy.sh"

# ssh-config alias or user@host:port both work (for run AND --sync)
rexec prod run -- "systemctl status nginx"
rexec root@1.2.3.4:2222 run --sync ./deploy.sh:/opt/deploy.sh -- "bash /opt/deploy.sh"
# A name that is not a configured alias is an error (with near-miss suggestions):
# literal targets need an explicit user@host, IP or dotted hostname.

# Override port globally (applies to SSH and rsync)
rexec -p 2222 root@1.2.3.4 run -- "df -h"

# Sync + run a local script in one step
rexec <host> script ./deploy.sh -- arg1 arg2

# Run a local .py script with the rexec-managed CPython (Linux remotes; no remote python3 needed)
rexec <host> script --python ./train.py -- --epochs 10

# Pre-warm / inspect the managed Python runtime on a host
rexec <host> python install
rexec <host> python status

# Zero-deploy direct SSH execution (no remote worker upload; default on Windows remotes)
rexec <host> run --direct -- "hostname"

# Windows remote: runs pwsh -EncodedCommand with UTF-8 output & auto-retry (zero files written)
rexec nolan-win run -- "Get-ComputerInfo | Select-Object CsName"
rexec nolan-win script ./check.ps1 -- --verbose

# Control initial SSH handshake retries (default 5 for transient Modern Standby banner stalls)
rexec --connect-retries 12 nolan-win run -- "hostname"

# List hosts from ~/.ssh/config (with optional jump/SOCKS5 route column)
rexec list
rexec list --route

# Concurrent read-only SSH reachability, latency, and OS probe
rexec ping
rexec ping nolan-lab nolan-debian mini-pc

# Single-file SFTP transfer (no rsync needed; Linux/macOS/Windows; ~/ supported)
rexec <host> push ./local.file ~/remote.file
rexec <host> pull ~/remote.file ./local.file

# Inspect past runs (local record: command, env, output, exit, trace)
rexec history list -n 10 --failed
rexec history show 20260922T041533Z-921501 --stderr | tail -20
rexec history grep sk-live --output

# Dry run: what a run WOULD do (resolution, deploy decision, launch command)
rexec <host> plan -- "python main.py"

# Why did it do that? -v prints the decision trace (resolution, auth, deploy)
rexec -v <host> run -- "df -h"

# Machine-readable summary on stderr (stdout stays pure command output)
rexec --json <host> run -- "uname -a"

# Quiet: only errors/warnings remain (errors are never suppressed)
rexec -q <host> run -- "echo hi"
```

### Output contract

> **Never pass `-v` to get error information.** A failure already prints the error
> plus the FULL decision trace (resolved target, route, every auth attempt, connect
> timings, the worker launch command) in one shot — `-v`/`-vv` only change what a
> *successful* run prints. Read the error and continue; use `-v` at most to see a
> successful run's route, `-vv` only to debug a successful run.

- **Success is silent**: stdout/stderr carry the command's own output and nothing else — except the first-connect known-hosts notice (`⚠ Accepting new host key for …`, as `ssh` prints) and the non-zero-exit warning. `-v/--verbose` adds the decision trace — decisions only (resolved target, route, platform/deploy, remote PID, reconnects); `-vv` adds plumbing (auth attempts, connect timings, worker launch). Failures always print the full trace.
- **Errors/warnings carry full context in one shot** — never re-run with `-v` to get it: failures render every trace entry regardless of verbosity (including the `-vv` plumbing), and `-q` does not suppress them either. An unknown host alias fails listing near-miss suggestions from the configured aliases (prefix/substring matches) plus the hint to use `user@host` for a literal host (an alias is never silently treated as a raw hostname). A worker that dies before starting reports its own stderr and the launch command.
- **Non-zero remote exit** prints exactly one warning line to stderr: `⚠ remote exit <code> (log: ~/.rexec/logs/<pid>.log)`; exit code 0 prints nothing. rexec's own exit status **mirrors the remote code** (ssh semantics) — a signal-killed remote process (reported as `-1`) exits `255`; piping stdout into an early-exiting reader (`| head`) ends the process on SIGPIPE (141) instead.
- **`--json`** writes one JSON line to stderr, last (after the trace/warning): `host`, `resolved`, `pid`, `exit_code`, `duration_ms`, `deployed`, `stdout_bytes`, `stderr_bytes`, `log_path` (`null` for now — the warning line carries the remote log path), `error` (failure only), always in that order. stdout is never polluted. `deployed` means any payload was deployed to the remote during this invocation — the worker or the managed Python runtime — and the history record stores the same meaning.
- **`ProxyJump` is honoured**: jump chains from the ssh config (chained jumps included) are tunnelled hop by hop, each hop authenticating with its own `User`/`IdentityFile`. Every `IdentityFile` a host matches is offered in config order (the `Host *` default first, then the host's own blocks), so a host whose accepted key is the second entry connects here exactly as it does under `ssh`. `plan` prints `route: via …`; `-v` traces every hop. `--sync` passes the alias (or `-J` for a literal target) to rsync's ssh so it takes the same route.
- **`ProxyCommand` is honored when it is a SOCKS5 proxy**: `nc -X 5 -x HOST[:PORT] %h %p`, `nc -x HOST[:PORT] %h %p`, `ncat --proxy HOST[:PORT] --proxy-type socks5 %h %p`, `connect [-5] -S HOST[:PORT] %h %p` (default port 1080) are used as a real SOCKS5 CONNECT (no-auth only) for the first hop and appear in the route (`route: via socks5 127.0.0.1:1080`) and trace. Other shapes (a `ssh -W` jump — the warning points at `ProxyJump` — SOCKS4/HTTP, `socat`) keep one warning line naming the route actually used. Unsupported directives (`SendEnv`, `StrictHostKeyChecking`, …) stay silent.

### `run` options

| Option | Description |
|--------|-------------|
| `--sync LOCAL:REMOTE` | rsync a local **file or folder** to the remote before running. Folders sync *contents*; a single file is sent as-is. |
| `--delete` | With `--sync` on a folder: remove host files the local tree does not have. Off by default, because deleting on the host is not recoverable and a mistyped path would do it. |
| `--direct` | Run directly over SSH without deploying/launching the remote worker (zero remote disk writes; default on Windows remotes via `pwsh -EncodedCommand` with UTF-8 output). |
| `--worker` | Force worker mode (including on Windows remotes where `--direct` is the default). |
| `--shell SHELL` | Shell override for direct mode (`pwsh`, `powershell`, `cmd`, `sh`, `bash`). |
| `-e KEY=VALUE` / `--env KEY=VALUE` | Set an env var on the remote command. Repeatable. Secrets never appear in the remote `ps`. |
| `--env-file PATH` | Read `KEY=VALUE` lines from a local file (supports `#` comments and `export ` prefix). Repeatable. |
| `-- <command...>` | Command to run on the remote (joined; executed by the worker from a private script file). |

### Global options

| Option | Description |
|--------|-------------|
| `-p PORT` / `--port PORT` | SSH port (overrides `host:port` and ssh-config `Port`) |
| `-v` / `--verbose` | Decision trace on SUCCESS runs only (resolution, route, deploy, reconnect); `-vv` adds plumbing (auth attempts, timings, worker launch). Never needed for errors — failures always print the full trace |
| `--json` | Emit one machine-readable result summary line on stderr (`run`/`script`/`plan`/`init`/`list`; `history` ignores it) |
| `--no-history` | Do not record this run in the local execution history (same as `REXEC_HISTORY=0`) |
| `--reveal-secrets` | Print secret values (env vars) instead of `***`; they are recorded locally either way |
| `--socks5 HOST:PORT` | Route the first hop through this SOCKS5 proxy (no-auth); overrides ssh-config `ProxyCommand`, and is passed to rsync's ssh for `--sync`. Also `REXEC_SOCKS5` |
| `--connect-retries N` | Max attempts when the initial SSH handshake stalls/drops after TCP connect (e.g. Windows Modern Standby banner timeouts). Default `5` (`1` disables retries; also `REXEC_CONNECT_RETRIES`). Never retries auth or host-key failures. |
| `-q` / `--quiet` | Suppress remaining warning/progress lines (errors are never suppressed) |

### `plan` — dry run (no execution, no deploy)

```bash
rexec <host> plan -- "<command>"
```

Connects, resolves the host, probes the remote platform and installed worker, then prints the resolution, deploy decision (`nothing — up-to-date` / `upload self` / `download <asset> from <url>`), the exact launch command and the script-file indirection note; exits 0. Use it to check what a run would do — including why a worker would be re-uploaded — without touching the remote state. The bundled Python runtime does not change `plan`: it never downloads or deploys it.


### `script` — sync and run a local script

```bash
rexec <host> script [--interpreter CMD] [--python] [--sync-to REMOTE_DIR] [-e K=V] [--env-file F] <local_script> [-- args...]
```

Syncs the script to `~/.rexec/scripts/` (or `--sync-to`), then runs it. Interpreter auto-detected: `#!` shebang runs directly; `.py` → `python3`; else `sh`. Override with `--interpreter`.

**`--python`** runs the script with the rexec-managed CPython runtime (Linux remotes only), so no remote Python is needed. Without `--interpreter`/`--python`, a `.py` script is resolved by a read-only probe of the remote (`command -v python3`): a system `python3` present → unchanged behaviour; absent → the managed runtime runs it. Precedence `--interpreter` > `--python` > auto-detect; `--python` with `--interpreter` is a usage error.

### `python` — managed CPython runtime (Linux remotes)

```bash
rexec <host> python install [--reinstall]   # pre-warm/repair the runtime (idempotent)
rexec <host> python status                  # read-only: ready? which payload? how big?
```

`python install` installs the runtime if missing and is a no-op when it is already in place; `--reinstall` forces the full install again. `python status` never downloads, never uploads and never writes on the remote.

Pinned CPython 3.13.16 (python-build-standalone release 20261001) matched to the remote arch/libc. Local cache `~/.rexec/cache/<asset>`; remote `~/.rexec/py/<key>/` with the interpreter at `<key>/python/bin/python3` (example `<key>`: `cpython-3.13.16+20261001-x86_64-unknown-linux-gnu`). The payload is verified by sha256 + byte count before upload and unpacked with the remote's `tar`; `~/.rexec/py/<key>/.stamp` is written only after the interpreter has actually run, so it proves the runtime works, not just that files exist. A hard-killed install (Ctrl-C, `kill -9`, a dropped connection) can leave a `<key>.tar.gz.<nonce>` or `<key>.tmp.<nonce>` entry under `~/.rexec/py/`, or — when the kill lands between the swap's `mv` and the nested-copy guard — a `<key>.tmp.<nonce>` entry *inside* `~/.rexec/py/<key>/`; none of these is the runtime directory or the stamp path, so they are inert — clean them up manually with `rm -rf ~/.rexec/py/<key>.tmp.* ~/.rexec/py/<key>.tar.gz.* ~/.rexec/py/<key>/<key>.tmp.*`. The local cache is disposable: `~/.rexec/cache/<asset>` holds one file per payload variant — the worker assets and the Python payloads — and deleting it is safe, because the next run re-downloads whatever it needs.

First run per host (x86_64 glibc): ~33 MiB download, ~33 MiB upload, ~105 MiB unpacked. Cached by **Python** version, so a rexec upgrade does not re-transfer it; readiness itself is a single read-only probe (stamp plus executable marker in one round trip), and selecting the payload adds one more read-only libc/arch probe. Out of scope: pip/third-party packages, venv management, multiple Python versions, macOS/Windows remotes, runtime auto-update.

**Concurrent installs are not locked**: two simultaneous `rexec … script --python` runs against the same host both install, and the guarantee is only last-writer-wins — each install extracts into a random-suffixed temp directory and then replaces the runtime directory, so they do not nest and do not corrupt each other. Replacing the runtime directory while a script is running does not break the already-running interpreter, but that process's later attempts to start a *new* interpreter from the same path may fail.

### `list`, `ping`, `push` / `pull`

```bash
rexec list [alias] [--route] [--long] [-f PATTERN] [--json]
rexec ping [TARGETS...] [--timeout 5] [-j 8] [--json]
rexec <host> push <LOCAL> <REMOTE> [--json]
rexec <host> pull <REMOTE> <LOCAL> [--json]
```

- **`list`**: Reads `~/.ssh/config` (Include-expanded) and prints `ALIAS  HOST:PORT  DESCRIPTION`; `--route` adds the resolved jump/SOCKS5 path (`direct`, `via socks5 ...`, `via jump → ...`); `--long` adds user/identity; passing an alias shows full resolved details (including `route`); `--json` prints an array including `route`.
  - Descriptions: `# rexec: <text>` comment above a `Host` line (works in `Include`d files) or `~/.rexec/hosts.conf` (`alias = description` per line), sidecar winning.
  - Filters: `-f/--filter PATTERN` (case-insensitive substring over alias/host:port/user/description; `*`/`?` glob over alias+hostname+host:port), repeatable; `--user NAME`, `--port PORT` exact.
- **`ping`**: Concurrently probes configured non-wildcard aliases (or explicit targets/filters) via read-only SSH connect + OS probe (zero remote writes, default 1 connect attempt per host unless `--connect-retries` is passed explicitly). Exits `0` if all succeed, `1` if any fail/timeout.
- **`push` / `pull`**: Built-in single-file SFTP upload/download with `~/` expansion, directory destination auto-append, atomic `.tmp` rename swap, and size verification — works across Linux, macOS, and Windows without `rsync`.

### `history` — recorded runs

**Secrets**: env values are stored verbatim in the owner-only history tree but masked (`***`) in every printed surface — `history show`/`--meta`/`grep` match lines and the `-e`/env-file parse warnings. `--reveal-secrets` prints them. Command text is shown as-is, so pass secrets via `-e`/`--env-file` (which never appear in `ps`), not inline.

Every `run`/`script` is recorded locally (nothing leaves the machine):

```text
~/.rexec/history/index.jsonl           append-only, one JSON record per run
~/.rexec/history/runs/<id>/meta.json   the same record, pretty-printed
~/.rexec/history/runs/<id>/stdout.log  captured stdout (capped, head+tail)
~/.rexec/history/runs/<id>/stderr.log  captured stderr (capped, head+tail)
```

`<id>` is `<UTC timestamp>-<pid>`, e.g. `20260922T041533Z-921501`. stdout is pure data (pipe it); notes go to stderr.

```bash
rexec history list -n 5 --failed           # id, start, host, exit, duration_ms, command
rexec history show <id>                    # summary: header, command, env, trace, artifact paths
rexec history show <id> --stderr | tail -50  # raw bytes of one artifact only (--stdout/--stderr/--trace/--meta)
rexec history grep sk-live --output        # case-insensitive substring over command + env VALUES (+ captured output)
rexec history stats                        # runs, failures, per-host, p50/p95 duration, captured bytes, tree size
rexec history fetch <id> --out /tmp/worker.log  # FULL remote log, read-only over SSH (raw frame stream, not decoded)
rexec history prune --keep-days 7 --max-mb 500  # keep the tree small (the newest run is always kept)
rexec history path                         # where the tree lives
```

- Each stream is capped at **1 MiB**: head + tail kept, middle replaced by `… [N bytes omitted] …`. The record's `stdout_bytes`/`stderr_bytes` are the true totals.
- **Auto-prune**: runs opportunistically after recording (at most once per 24h, or immediately if `index.jsonl` ≥ 16 MiB), defaulting to 30 days / 200 MiB (`REXEC_HISTORY_KEEP_DAYS`, `REXEC_HISTORY_MAX_MB`; set either to `0` to disable).
- `--no-history` (one invocation) or `REXEC_HISTORY=0` (environment) disables recording; reading and pruning still work.
- **Commands and env VALUES are stored verbatim — no redaction, by product decision** (an `-e API_KEY=…` value is in `index.jsonl` in clear text). Owner-only tree: dirs 0700, files 0600. Use `--no-history` for runs whose arguments must not be persisted.


### Environment variables

Pass secrets or config without inline `export`/escaping pain:

```bash
rexec <host> run -e API_KEY=sk-xxx -e DEBUG=1 -- "python app.py"

# Or load many from a local file (KEY=VALUE per line):
rexec <host> run --env-file ./secrets.env -- "python app.py"
```

Env vars are sent to the remote over the SSH channel and applied to the command — they are **not** exposed in the remote process's command line (`ps`).

### Syncing files vs folders

```bash
# Folder: syncs directory contents (trailing slash optional on LOCAL)
rexec dev run --sync ./src:/opt/app/src -- "make build"

# Single file: send one script and run it
rexec dev run --sync ./deploy.sh:/opt/app/deploy.sh -- "bash /opt/app/deploy.sh"
```

- Folders copy **without** deleting remote-only files by default; pass `--delete` explicitly if you want a destructive mirror.
- **When `--delete` is passed on a folder**, remote files absent locally are removed — including `~/.rexec/**` if you target `$HOME` — so keep mirror targets dedicated to your project.
- For a single file, the remote **parent directory must exist** (rsync does not create it).

## Tips

- **Long-running jobs: run rexec in the background.** rexec streams until the remote process exits, which may outlast a foreground shell's timeout (and get killed mid-stream). Launch long jobs with a background command — `&`, `nohup`, or your agent's background-task tool — so the remote worker isn't cut off. If interrupted, rexec prints the remote PID; the worker keeps running (see Disconnect behavior to resume).
- **Output not streaming?** When stdout is not a TTY (pipes, `cmd | tail`, docker build), programs block-buffer their output, so rexec shows nothing until they flush or exit. Avoid `| tail`/`| head`; stream the command directly, or force line buffering with `stdbuf -oL -eL <cmd>` / `PYTHONUNBUFFERED=1` (pass via `-e`).
- **Local edit → sync → remote run** is the recommended loop: edit locally, then `rexec <host> run --sync ./dir:/remote/dir -- "..."` pushes and executes in one step.
- **Output is silent on success — nothing to filter.** stdout/stderr hold only the command's own output (exceptions: the first-connect known-hosts notice and the non-zero-exit warning), so `rexec <host> run -- "..." | ...` needs no `grep -v`. Add `-v` for the decision trace, `--json` for a one-line machine-readable summary on stderr (never on stdout), and `-q` to also drop the remaining warning/progress lines. Failures never lose context: the error always carries the trace, and a non-zero remote exit prints a one-line warning with the remote log path.
- **`pkill -f`/`pgrep -f` won't match the worker or its shell by command text.** The command and env vars are sent over stdin, not argv, and the command runs from a private script file (`sh ~/.rexec/run/<pid>.sh`, mode 0600, deleted on exit) instead of `sh -c <cmd>` — no process in the chain exposes the command text in its cmdline, so the classic `sh -c "pkill -f foo"` self-kill cannot happen. Target processes still match `pkill -f` normally (their cmdlines are their own). Caveat: a pattern that matches the chain's fixed strings (`rexec`, `.sh`, `run/`) still hits — scope patterns to command content. Also note `$0` inside the command is now the script path, not `sh`.

## Disconnect behavior

On Unix, worker mode ignores both SIGHUP and SIGPIPE. A closed SSH output pipe
therefore disables streaming while the worker continues logging and waiting for
its child. Ordinary CLI pipelines retain the default SIGPIPE behavior.

- **SSH drops:** the remote worker keeps running and writing to a log; the CLI reconnects (backoff 1s→30s, up to 10 tries) and resumes output from the last byte — no data lost. (Linux/macOS remotes; Windows remotes are experimental and do not guarantee survival.) Reconnect progress lines are verbose-only (`-v`); a recovered run stays silent, and a failed reconnect reports the remote PID plus the decision trace.
- **CLI killed (Ctrl+C / SIGTERM):** prints the remote PID; the remote process continues. Re-attach later with `ssh <host> "~/.rexec/rexec attach --pid <PID> --offset 0"` (Linux/macOS remotes; on a Windows remote use the full `%USERPROFILE%\.rexec\rexec.exe` path under cmd).

## Prerequisites

- Local (macOS/Linux/Windows): `curl`, SSH keys (Windows locals: identity-file/default-key auth only — agent auth is unix-socket only). `rsync` too — on Windows get it from MSYS2 (`pacman -S rsync`) or WSL; without it `--sync`/folder sync are unavailable.
- Remote: Linux/macOS supported for full worker mode + `--sync`/`script` (`rsync`, `sh`, `tar`). **Windows remotes work out of the box in zero-deploy direct mode** (`run` and `script` use `pwsh -NoProfile -NonInteractive -EncodedCommand` with UTF-8 output and automatic fallback to `powershell`, writing zero files to Windows; pass `--worker` only if you explicitly want experimental `rexec.exe` deployment).
- Managed Python runtime (`script --python`, or the `.py` auto-fallback on a host without `python3`): Linux remotes only. First use per host downloads ~33 MiB locally, uploads ~33 MiB and unpacks ~105 MiB on the remote (x86_64 glibc); it is cached by Python version under `~/.rexec/py/<key>/`, with the local copy in `~/.rexec/cache/<asset>`.
- Windows locals: use MSYS2/WSL-style `--sync` paths (`/c/proj:/remote/dir`). A drive path (`C:\proj:...`) is rejected, because `LOCAL:REMOTE` splitting would read `C` as the host.
- Cross-platform (e.g. macOS local → Linux remote) works out of the box: the worker is downloaded from GitHub Releases (needs a released tag matching the rexec version; cached in `~/.rexec/cache/`). Same-platform pairs deploy the running binary directly.
