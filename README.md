# portctl

[![PyPI](https://img.shields.io/pypi/v/portctl)](https://pypi.org/project/portctl/)
[![Python](https://img.shields.io/pypi/pyversions/portctl)](https://pypi.org/project/portctl/)
[![CI](https://github.com/mubbie/portctl/actions/workflows/ci.yml/badge.svg)](https://github.com/mubbie/portctl/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/mubbie/portctl/blob/main/LICENSE)

> Manage your ports.

A cross-platform Python CLI tool for viewing, managing, and killing processes on TCP ports.

Inspired by [port-whisperer](https://github.com/LarsenCundric/port-whisperer) by [Larsen Cundric](https://x.com/larsencc).

## What it looks like

```bash
$ portctl

 ┌──────────────────────────────────────────┐
 │ portctl                                  │
 │ scanning your ports...                   │
 └──────────────────────────────────────────┘

  PORT    PROCESS      PID     PROJECT       FRAMEWORK      UPTIME   MEM        BIND     STATUS
 ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  :8000   python.exe   14320   payments-api  FastAPI        3h 12m   48.7 MB   public   ● healthy
  :5173   node         52981   dashboard     Vite           22m      112.4 MB  local    ● healthy
  :8080   go           8734    gateway       Go             6d 1h    23.1 MB   public   ● healthy
  :5432   docker       7712    —             Docker (PG)    14d 8h   67.0 MB   local    ● healthy

  4 ports active  ·  Run portctl <port> for details  ·  --all to show everything
```

```bash
$ portctl 5173

 ┌─────────────────────── Port :5173 ───────────────────────┐
 │                                                          │
 │  Process     node                                        │
 │  PID         52981                                       │
 │  Status      ● healthy                                   │
 │  Framework   Vite                                        │
 │  Memory      112.4 MB                                    │
 │  Uptime      22m                                         │
 │  Started     2026-04-04 10:15:42                         │
 │  Bind        local (127.0.0.1)                           │
 │  Command     node node_modules/.bin/vite --port 5173     │
 │                                                          │
 │  Directory   /home/mubarak/projects/dashboard            │
 │  Project     dashboard                                   │
 │  Git Branch  feat/charts                                 │
 │                                                          │
 │  Process Tree                                            │
 │    → node (52981)                                        │
 │      └─ bash (52900)                                     │
 │        └─ tmux: server (1120)                            │
 │                                                          │
 └──────────────────────────────────────────────────────────┘

  Run portctl kill 5173 to stop  ·  portctl cmd 5173 to see startup command
```

```bash
$ portctl 8000-8100

  :8000 python.exe (PID 14320) [FastAPI]
  :8001 free
  :8002 free
  ...
  :8080 go (PID 8734) [Go]
  :8081 free
  ...
  :8100 free
```

```bash
$ portctl free 5173 -- npm run dev

  ✓ Killed node (PID 52981) on port 5173
  Running: npm run dev
```

```bash
$ portctl kill 8000 8080

  ✓ Killed python.exe (PID 14320) on port 8000
  ✓ Killed go (PID 8734) on port 8080
```

## Install

```bash
pip install portctl
# or
pipx install portctl
```

> **Alias:** `pctl` is available as a shorthand for `portctl`.

## Quick Start

```bash
portctl                    # Show dev server ports
portctl 3000               # Inspect what's on port 3000
portctl kill 3000           # Kill it
portctl --version          # Show installed version
portctl update             # Update to latest version
```

## Commands

### List ports

```bash
portctl                    # Dev server ports only
portctl --all              # All listening ports
portctl --sort mem         # Sort by memory (also: uptime)
portctl -f django          # Filter by process, framework, or project
portctl -n 5               # Limit to top N rows
```

### Inspect a port

```bash
portctl 3000               # Detail view if occupied, "available" if free
```

Shows process info, framework, memory, uptime, bind address, working directory, git branch, and process tree.

### Scan a range

```bash
portctl 8000-9000          # Show which ports are in use
```

### Kill processes

```bash
portctl kill 3000            # Graceful SIGTERM (waits 3s)
portctl kill 3000 8080       # Kill multiple ports
portctl kill 3000 --escalate # SIGTERM first, then SIGKILL if it does not exit
portctl kill 3000 --timeout 5  # Wait up to 5s before timing out or escalating
portctl kill 3000 --force    # Force kill immediately (SIGKILL)
portctl kill 3000 --confirm  # Prompt before killing
portctl kill 3000 --yes      # Confirm risky targets (container proxies, other users) non-interactively
portctl kill 3000 --dry-run  # Preview without killing
```

### Free a port and run a command

```bash
portctl free 3000 -- npm start               # Kill port 3000, then run npm start
portctl free 3000 5432 -- docker compose up  # Free multiple, then run
portctl free 3000 --escalate -- npm start    # Escalate to SIGKILL if needed
```

If any requested port cannot be freed (including ports held by uninspectable processes or refused confirmations), the trailing command is not run and `portctl` exits with its own error code. Once all ports are freed, the command runs and its exit code is passed through verbatim (see [Exit Codes](#exit-codes)).

### Show startup command

```bash
portctl cmd 3000           # Print the command that started the process
portctl cmd 3000 --copy    # Copy it to clipboard
```

When stdout is a terminal, `portctl cmd` strips ANSI escape sequences and control characters to prevent terminal injection; when piped (or copied with `--copy`), the exact command text is preserved.

### Update & version

```bash
portctl update             # Update portctl to the latest version
portctl --version          # Show installed version
```

### Utilities

```bash
portctl open 3000          # Open http://localhost:3000 in browser
portctl copy 3000          # Copy http://localhost:3000 to clipboard
portctl clean              # Preview and prompt to kill orphaned/zombie dev processes
portctl clean --dry-run    # Preview without killing
portctl clean --yes        # Kill without interactive confirmation (preview with --dry-run first)
```

`clean` uses conservative positive-evidence orphan detection: on POSIX, it only flags a dev runtime or framework process as orphaned when it has been reparented (or lost its parent), is not managed by `launchd` (session 1), `systemd` (`.service` unit), or `setsid()` (its own session leader), and its original process-group or session leader has exited. Having `ppid == 1` alone (such as Homebrew/`launchd` agents or `systemd` services) never marks a process as orphaned. On Windows, `clean` only targets zombie processes.

### Exit Codes

| Code | Meaning |
|------|---------|
| `0`  | Success (including targets that had already exited after scanning) |
| `1`  | Failure (kill timeout, invalid input, command launch or clipboard error) |
| `2`  | CLI usage error |
| `3`  | No listening process found on requested port(s) at scan time (`kill`, `cmd`) |
| `4`  | Permission denied (scan blocked, port held by an uninspectable process, or OS signal denied) |
| `5`  | Refused or cancelled (protected/ancestor/zombie process, or confirmation declined / missing `--yes` in non-interactive mode, including `--dry-run`) |

**`free -- <cmd>` exit codes:** If freeing any port fails, `portctl free` skips `<cmd>` and exits with portctl's own code (`1`, `4`, or `5`). Once all ports are freed (or already free), `portctl free` executes `<cmd>` and passes through `<cmd>`'s exit code directly (or exits `1` if `<cmd>` cannot be launched). A non-zero exit code such as `3`, `4`, or `5` after `Running: ...` therefore comes from `<cmd>`, not `portctl`.

### Changes in the next release

Notable breaking changes compared to `0.2.1`:

- `portctl kill` on a free port now exits `3` instead of `0`.
- Permission errors (including uninspectable ports) now exit `4` and refused or cancelled kills now exit `5` instead of `1`.
- Non-interactive kills of other users' processes or container proxies, as well as non-interactive `portctl clean`, now refuse with exit `5` unless `--yes` is passed (`--dry-run` mirrors the refusal).
- Diagnostic notices, privilege hints, warnings, and errors moved from `stdout` to `stderr`.

## Features

- **Cross-platform** - works on macOS, Linux, and Windows
- **Framework detection** - identifies Next.js, Vite, Django, FastAPI, Flask, Express, and 20+ others
- **Project detection** - finds project root and name from package.json, pyproject.toml, Cargo.toml, etc.
- **Smart filtering** - shows only dev processes by default, use `--all` for everything
- **Process safety** - verifies PID creation time against PID reuse, refuses to kill platform-specific system processes or verified ancestor processes, and requires confirmation for container proxies, foreign-owned processes, and `clean`
- **Git branch** - shows which branch each process is running from

Framework, project, and protected processes detection can be expanded to cover more cases.

## Platform Support

| Platform | Status |
|----------|--------|
| macOS    | Supported (inspects your own processes without `sudo` and detects uninspectable ports; use `sudo` for full visibility across all users) |
| Linux    | Supported (detects all listening ports; use `sudo` to resolve and signal PIDs owned by other users) |
| Windows  | Supported (run as Administrator for full PID visibility and elevated process control) |

## License

MIT
