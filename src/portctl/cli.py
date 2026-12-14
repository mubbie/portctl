"""Typer CLI entry point for portctl."""

from __future__ import annotations

import math
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from enum import Enum
from types import ModuleType
from typing import TYPE_CHECKING, Any, Optional

import typer
from rich.console import Console
from rich.markup import escape

import portctl
from portctl.display import (
    render_banner,
    render_check_result,
    render_inspect,
    render_kill_result,
    render_privilege_hint,
    render_table,
    render_uninspectable_port,
    sanitize_terminal_text,
    uninspectable_port_reason,
)
from portctl.killer import (
    _get_ancestor_pids,
    _is_protected,
    _is_protected_pid,
    is_foreign_owner,
    kill_process,
    kill_risk_reasons,
)
from portctl.scanner import (
    ProcessInfo,
    ScanAccessDenied,
    get_git_branch,
    get_process_tree,
    probe_port_in_use,
    scan_ports,
)
from portctl.utils import copy_to_clipboard, format_command

if TYPE_CHECKING:
    import webbrowser as webbrowser

# Documented exit codes so scripts can distinguish outcomes reliably.
# (Exit code 2 is reserved by Click/Typer for CLI argument/usage errors.)
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_NOT_FOUND = 3
EXIT_PERMISSION_DENIED = 4
EXIT_REFUSED = 5

_HELP_EPILOG = (
    "Exit codes: 0 ok, 1 error, 2 usage, 3 not found, "
    "4 permission denied / uninspectable port, 5 refused or cancelled.\n\n"
    "Non-interactive kills of container proxies or other users' processes, "
    "and non-interactive `clean`, refuse with exit code 5 unless --yes is passed."
)

app = typer.Typer(
    name="portctl",
    help="Manage your ports.",
    epilog=_HELP_EPILOG,
    add_completion=False,
    no_args_is_help=False,
)
stdout_console = Console()
stderr_console = Console(stderr=True)

_PORT_SINGLE_RE = re.compile(r"^[0-9]+$", re.ASCII)
_PORT_RANGE_RE = re.compile(r"^([0-9]+)-([0-9]+)$", re.ASCII)
_PORT_LIKE_RE = re.compile(r"^(?:-[0-9]+|[0-9]+-[0-9-]*|\d+(?:-\d+)?)$")


def __getattr__(name: str) -> Any:
    if name == "webbrowser":
        import webbrowser as _webbrowser

        globals()["webbrowser"] = _webbrowser
        return _webbrowser
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _get_webbrowser() -> ModuleType:
    wb = globals().get("webbrowser")
    if isinstance(wb, ModuleType):
        return wb
    import webbrowser as _webbrowser

    globals()["webbrowser"] = _webbrowser
    return _webbrowser


class SortKey(str, Enum):
    port = "port"
    mem = "mem"
    uptime = "uptime"


SORT_FUNCTIONS: dict[str, tuple] = {
    "port": (lambda p: (p.port, p.pid, p.bind_address), False),
    "mem": (lambda p: (p.memory_bytes or 0, -p.port, -p.pid), True),
    "uptime": (lambda p: (p.uptime_seconds or 0, -p.port, -p.pid), True),
}


def _matches_filter(proc: ProcessInfo, filters: list[str]) -> bool:
    if not filters:
        return True
    searchable = " ".join([
        proc.process_name or "",
        proc.framework or "",
        proc.project_name or "",
        " ".join(proc.cmdline) if proc.cmdline else "",
    ]).lower()
    return any(f.lower() in searchable for f in filters)


def _validate_port(port: int) -> None:
    if not (1 <= port <= 65535):
        stderr_console.print(f"[red]Invalid port: {port} (must be between 1 and 65535)[/]")
        raise typer.Exit(EXIT_ERROR)


def _validate_timeout(timeout: float) -> None:
    if not math.isfinite(timeout) or timeout <= 0:
        stderr_console.print("[red]--timeout must be a positive number.[/]")
        raise typer.Exit(EXIT_ERROR)


def _parse_port_target(s: str) -> tuple[str, int, int] | None:
    s = s.strip()
    m = _PORT_RANGE_RE.match(s)
    if m:
        start, end = int(m.group(1)), int(m.group(2))
        if 1 <= start <= end <= 65535:
            return ("range", start, end)
        return None
    if _PORT_SINGLE_RE.match(s):
        port = int(s)
        if 1 <= port <= 65535:
            return ("single", port, port)
    return None


# Probing a port takes ~50 us, so even the full 1-65535 range verifies in a few seconds.
_MAX_RANGE_PROBE_PORTS = 65535


def _owner_unknown(infos: list[ProcessInfo]) -> bool:
    """True when the OS reports a listener but hides which process owns it (PID 0)."""
    return bool(infos) and all(info.pid == 0 for info in infos)


@dataclass
class _PortScan:
    """Mapped port scan output along with scan completeness flags."""

    port_map: dict[int, list[ProcessInfo]]
    pids_missing: bool = False
    sockets_incomplete: bool = False


def _scan_and_build_map(
    ports: Optional[set[int]] = None,
    port_range: Optional[tuple[int, int]] = None,
) -> _PortScan:
    """Scan listening ports once and return a port -> list of ProcessInfo map.

    Multiple processes can listen on the same port with different bind addresses.
    Exits with EXIT_PERMISSION_DENIED if the OS denies connection enumeration entirely.
    """
    try:
        if ports is not None or port_range is not None:
            result = scan_ports(show_all=True, ports=ports, port_range=port_range)
        else:
            result = scan_ports(show_all=True)
    except ScanAccessDenied:
        render_privilege_hint(stderr_console)
        stderr_console.print("[red]Cannot enumerate connections. Aborting.[/]")
        raise typer.Exit(EXIT_PERMISSION_DENIED)
    if result.pids_missing:
        render_privilege_hint(stderr_console)
    port_map: dict[int, list[ProcessInfo]] = {}
    for p in result.processes:
        port_map.setdefault(p.port, []).append(p)
    return _PortScan(
        port_map=port_map,
        pids_missing=result.pids_missing,
        sockets_incomplete=result.sockets_incomplete,
    )


def _is_uninspectable_in_use(scan: _PortScan, port: int) -> bool:
    """Probe *port* when the scan lacked full visibility to catch invisible listeners."""
    if not (scan.sockets_incomplete or scan.pids_missing):
        return False
    return probe_port_in_use(port)


def _render_port_range(
    port_map: dict[int, list[ProcessInfo]],
    start: int,
    end: int,
    *,
    uninspectable_ports: Optional[set[int]] = None,
    unverified_range: bool = False,
) -> None:
    """Render a port range in batched chunks to stay fast even on large ranges."""
    use_color = stdout_console.color_system is not None and not stdout_console.no_color
    chunk_size = 1000
    uninspectable_msg = uninspectable_port_reason()
    elevate_hint = "try running as Administrator" if sys.platform == "win32" else "try sudo"

    if not use_color:
        lines: list[str] = []
        for port in range(start, end + 1):
            infos = port_map.get(port)
            if infos:
                multi = len(infos) > 1
                for info in infos:
                    proc_label = sanitize_terminal_text(info.process_name or "-")
                    bind_part = f" ({sanitize_terminal_text(info.bind_address)})" if multi and info.bind_address else ""
                    fw_part = f" [{sanitize_terminal_text(info.framework)}]" if info.framework else ""
                    lines.append(f"  :{port} {proc_label} (PID {info.pid}){bind_part}{fw_part}\n")
            elif uninspectable_ports and port in uninspectable_ports:
                lines.append(f"  :{port} {uninspectable_msg}\n")
            elif unverified_range:
                lines.append(f"  :{port} unverified ({elevate_hint})\n")
            else:
                lines.append(f"  :{port} free\n")
            if len(lines) >= chunk_size:
                stdout_console.file.write("".join(lines))
                lines.clear()
        if lines:
            stdout_console.file.write("".join(lines))
        return

    from rich.text import Text

    chunk = Text()
    lines_in_chunk = 0

    for port in range(start, end + 1):
        infos = port_map.get(port)
        if infos:
            multi = len(infos) > 1
            for info in infos:
                if lines_in_chunk:
                    chunk.append("\n")
                chunk.append("  ")
                chunk.append(f":{port}", style="red")
                proc_label = sanitize_terminal_text(info.process_name or "-")
                chunk.append(f" {proc_label} (PID {info.pid})")
                if multi and info.bind_address:
                    chunk.append(f" ({sanitize_terminal_text(info.bind_address)})", style="dim")
                if info.framework:
                    chunk.append(f" [{sanitize_terminal_text(info.framework)}]")
                lines_in_chunk += 1
        elif uninspectable_ports and port in uninspectable_ports:
            if lines_in_chunk:
                chunk.append("\n")
            chunk.append("  ")
            chunk.append(f":{port}", style="red")
            chunk.append(f" {uninspectable_msg}", style="yellow")
            lines_in_chunk += 1
        elif unverified_range:
            if lines_in_chunk:
                chunk.append("\n")
            chunk.append("  ")
            chunk.append(f":{port}", style="yellow")
            chunk.append(f" unverified ({elevate_hint})", style="dim")
            lines_in_chunk += 1
        else:
            if lines_in_chunk:
                chunk.append("\n")
            chunk.append("  ")
            chunk.append(f":{port}", style="green")
            chunk.append(" free")
            lines_in_chunk += 1

        if lines_in_chunk >= chunk_size:
            stdout_console.print(chunk, highlight=False, soft_wrap=True)
            chunk = Text()
            lines_in_chunk = 0

    if lines_in_chunk:
        stdout_console.print(chunk, highlight=False, soft_wrap=True)


def _handle_port_target(target: str) -> None:
    parsed = _parse_port_target(target)
    if parsed is None:
        stderr_console.print(f"[red]Invalid port or range: {escape(sanitize_terminal_text(target))}[/]")
        raise typer.Exit(EXIT_ERROR)

    kind, start, end = parsed

    with stdout_console.status("Scanning...", spinner="dots"):
        if kind == "single":
            scan = _scan_and_build_map(ports={start})
        else:
            scan = _scan_and_build_map(port_range=(start, end))

    port_map = scan.port_map
    if kind == "single":
        infos = port_map.get(start)
        if infos and _owner_unknown(infos):
            render_uninspectable_port(stdout_console, start)
            raise typer.Exit(EXIT_PERMISSION_DENIED)
        if not infos:
            if _is_uninspectable_in_use(scan, start):
                render_uninspectable_port(stdout_console, start)
                raise typer.Exit(EXIT_PERMISSION_DENIED)
            render_check_result(stdout_console, start, None)
        else:
            git_cache: dict[Optional[str], Optional[str]] = {}
            tree_cache: dict[int, list[tuple[int, str]]] = {}
            for info in infos:
                if info.cwd not in git_cache:
                    git_cache[info.cwd] = get_git_branch(info.cwd)
                if info.pid not in tree_cache:
                    tree_cache[info.pid] = get_process_tree(info.pid)
                render_inspect(stdout_console, info, git_cache[info.cwd], tree_cache[info.pid])
    else:
        uninspectable_ports: set[int] = {port for port, infos in port_map.items() if _owner_unknown(infos)}
        for port in uninspectable_ports:
            del port_map[port]
        unverified_range = False
        if scan.sockets_incomplete:
            range_len = end - start + 1
            if range_len <= _MAX_RANGE_PROBE_PORTS:
                with stdout_console.status("Checking unowned ports...", spinner="dots"):
                    for port in range(start, end + 1):
                        if port not in port_map and probe_port_in_use(port):
                            uninspectable_ports.add(port)
            else:
                unverified_range = True
                elevate = "as Administrator" if sys.platform == "win32" else "with sudo"
                stderr_console.print(
                    f"[yellow]Range exceeds {_MAX_RANGE_PROBE_PORTS} ports; "
                    f"run {elevate} to verify unowned ports.[/]"
                )
        _render_port_range(
            port_map,
            start,
            end,
            uninspectable_ports=uninspectable_ports,
            unverified_range=unverified_range,
        )
        if uninspectable_ports or unverified_range:
            raise typer.Exit(EXIT_PERMISSION_DENIED)


def _version_callback(value: bool) -> None:
    if value:
        print(f"portctl {portctl.__version__}")
        raise typer.Exit(EXIT_OK)


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    all_ports: bool = typer.Option(False, "--all", "-a", help="Show all listening ports, not just dev processes"),
    sort: SortKey = typer.Option(SortKey.port, "--sort", "-s", help="Sort by: port, mem, uptime"),
    filter_terms: Optional[list[str]] = typer.Option(
        None, "--filter", "-f", help="Filter by process, framework, or project",
    ),
    limit: Optional[int] = typer.Option(
        None, "--limit", "-n", help="Limit to top N rows",
    ),
    version: Optional[bool] = typer.Option(
        None, "--version", "-v", callback=_version_callback, is_eager=True, help="Show version",
    ),
) -> None:
    """List listening ports, inspect a port, or scan a range.

    \b
    Examples:
      portctl              List dev server ports
      portctl 3000         Inspect port 3000 (or check availability)
      portctl 8000-9000    Scan a port range
      portctl --all        Show all listening ports
    """
    if ctx.invoked_subcommand is not None:
        return

    if limit is not None and limit < 1:
        stderr_console.print("[red]--limit must be a positive integer.[/]")
        raise typer.Exit(EXIT_ERROR)

    render_banner(stdout_console)

    with stdout_console.status("Scanning ports...", spinner="dots"):
        try:
            result = scan_ports(show_all=all_ports)
        except ScanAccessDenied:
            render_privilege_hint(stderr_console)
            stderr_console.print("[red]Cannot enumerate connections. Aborting.[/]")
            raise typer.Exit(EXIT_PERMISSION_DENIED)
        processes = result.processes

        if result.pids_missing:
            render_privilege_hint(stderr_console)

        if filter_terms:
            processes = [p for p in processes if _matches_filter(p, filter_terms)]

        key_func, reverse = SORT_FUNCTIONS[sort.value]
        processes.sort(key=key_func, reverse=reverse)

        total = len(processes)
        if limit is not None and limit > 0:
            processes = processes[:limit]

    render_table(
        stdout_console,
        processes,
        total_before_limit=total if limit else None,
        show_all=all_ports,
    )


def _is_interactive_stdin() -> bool:
    return sys.stdin is not None and bool(getattr(sys.stdin, "isatty", lambda: False)())


def _is_interactive_stdout() -> bool:
    return sys.stdout is not None and bool(getattr(sys.stdout, "isatty", lambda: False)())


def _is_unconditionally_refused(info: ProcessInfo) -> bool:
    """Return True when kill_process will immediately refuse without signalling."""
    if info.pid <= 0 or info.pid == os.getpid() or _is_protected_pid(info.pid):
        return True
    if _is_protected(info.process_name):
        return True
    if info.pid in _get_ancestor_pids():
        return True
    if info.status_label == "zombie":
        return True
    return False


def _will_fail_posix_permission(info: ProcessInfo) -> bool:
    """Return True on POSIX when a non-root user targets a process owned by another user."""
    if sys.platform == "win32":
        return False
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None:
        return False
    euid = geteuid()
    if euid == 0:
        return False
    if info.uid is not None:
        return bool(info.uid != euid)
    return is_foreign_owner(info.user, uid=info.uid)


def _confirm_kill_target(
    info: ProcessInfo,
    reasons: list[str],
    *,
    yes: bool,
) -> tuple[bool, Optional[str]]:
    """Confirm killing a target when confirmation is requested or risk signals fire."""
    if yes:
        return (True, None)

    proc_name = sanitize_terminal_text(info.process_name or "[unknown]")
    if reasons:
        for reason in reasons:
            stderr_console.print(f"  [yellow]Warning ({proc_name}, PID {info.pid}): {escape(reason)}[/]")

    if not _is_interactive_stdin():
        return (
            False,
            f"Port {info.port} - confirmation required to kill {info.process_name} "
            f"(PID {info.pid}) in non-interactive mode (pass --yes to confirm)",
        )

    try:
        approved = typer.confirm(
            f"Kill {proc_name} (PID {info.pid}) on port {info.port}?",
            default=False,
        )
    except (typer.Abort, EOFError, KeyboardInterrupt):
        approved = False

    if not approved:
        return (
            False,
            f"Port {info.port} - skipped {info.process_name} (PID {info.pid}) (cancelled)",
        )
    return (True, None)


def _status_exit_code(statuses: list[str], *, not_found_is_error: bool = True) -> int:
    """Map kill/clean/free outcome statuses to a deterministic script exit code."""
    if "failed" in statuses:
        return EXIT_ERROR
    if "permission_denied" in statuses:
        return EXIT_PERMISSION_DENIED
    if "skipped" in statuses:
        return EXIT_REFUSED
    if not_found_is_error and "not_found" in statuses:
        return EXIT_NOT_FOUND
    return EXIT_OK


def _order_kill_targets(infos: list[ProcessInfo]) -> list[ProcessInfo]:
    """Order targets so parents/ancestors are signalled before their children.

    Prevents pre-forking masters (Gunicorn, nginx, uWSGI, Puma) from respawning
    workers or leaving unreaped zombies when a worker is signalled first.
    """
    if len(infos) <= 1:
        return infos

    ppid_by_pid: dict[int, Optional[int]] = {}
    for info in infos:
        if info.pid > 0 and info.pid not in ppid_by_pid:
            ppid_by_pid[info.pid] = info.ppid

    def _ancestor_depth(info: ProcessInfo) -> int:
        if info.pid <= 0:
            return 0
        depth = 0
        seen: set[int] = {info.pid}
        cur = info.ppid
        while cur is not None and cur in ppid_by_pid and cur not in seen:
            seen.add(cur)
            depth += 1
            cur = ppid_by_pid[cur]
        return depth

    return sorted(infos, key=_ancestor_depth)


def _kill_all_on_port(
    infos: list[ProcessInfo],
    *,
    force: bool = False,
    dry_run: bool = False,
    timeout: float = 3.0,
    escalate: bool = False,
    yes: bool = False,
    confirm: bool = False,
    handled_pids: Optional[set[int]] = None,
    treat_recycled_as_failed: bool = False,
) -> list[str]:
    """Kill all unique PIDs listening on a port. Returns the list of outcome statuses."""
    statuses: list[str] = []
    seen_pids = handled_pids if handled_pids is not None else set()

    for info in _order_kill_targets(infos):
        if info.pid > 0:
            if info.pid in seen_pids:
                continue
            seen_pids.add(info.pid)

        if not _is_unconditionally_refused(info) and not _will_fail_posix_permission(info):
            risks = kill_risk_reasons(info)
            if confirm or risks:
                if dry_run:
                    if not yes:
                        proc_name = sanitize_terminal_text(info.process_name or "[unknown]")
                        for reason in risks:
                            stderr_console.print(
                                f"  [yellow]Warning ({proc_name}, PID {info.pid}): {escape(reason)}[/]"
                            )
                        if not _is_interactive_stdin():
                            msg = (
                                f"Port {info.port} - would require confirmation to kill {info.process_name} "
                                f"(PID {info.pid}) in non-interactive mode (pass --yes to confirm)"
                            )
                            render_kill_result(stdout_console, "skipped", msg)
                            statuses.append("skipped")
                            continue
                        msg = (
                            f"Would prompt to confirm killing {info.process_name} "
                            f"(PID {info.pid}) on port {info.port} (pass --yes to skip prompt)"
                        )
                        render_kill_result(stdout_console, "dry_run", msg)
                        statuses.append("dry_run")
                        continue
                else:
                    approved, cancel_msg = _confirm_kill_target(info, risks, yes=yes)
                    if not approved:
                        render_kill_result(stdout_console, "skipped", cancel_msg or "Skipped")
                        statuses.append("skipped")
                        continue

        status, message = kill_process(
            info, force=force, dry_run=dry_run, timeout=timeout, escalate=escalate,
        )
        render_kill_result(stdout_console, status, message)
        if treat_recycled_as_failed and status in ("already_gone", "not_found") and "recycled" in message.lower():
            statuses.append("failed")
        else:
            statuses.append(status)
    return statuses


@app.command(epilog=_HELP_EPILOG)
def kill(
    ports: list[int] = typer.Argument(..., help="Port number(s) to kill"),
    force: bool = typer.Option(False, "--force", help="Force kill immediately (SIGKILL)"),
    escalate: bool = typer.Option(
        False, "--escalate", help="Send SIGTERM, then escalate to SIGKILL if the process does not exit",
    ),
    timeout: float = typer.Option(3.0, "--timeout", "-t", help="Seconds to wait for process exit"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview without killing"),
    yes: bool = typer.Option(False, "--yes", "-y", help="Confirm risky kills without prompting"),
    confirm: bool = typer.Option(False, "--confirm", "-i", help="Prompt before killing each process"),
) -> None:
    """Kill process(es) listening on the given port(s)."""
    for port in ports:
        _validate_port(port)
    _validate_timeout(timeout)

    unique_ports = list(dict.fromkeys(ports))

    with stdout_console.status("Scanning...", spinner="dots"):
        scan = _scan_and_build_map(ports=set(unique_ports))

    statuses: list[str] = []
    handled_pids: set[int] = set()
    for port in unique_ports:
        infos = scan.port_map.get(port)
        if not infos:
            if _is_uninspectable_in_use(scan, port):
                render_kill_result(
                    stdout_console,
                    "permission_denied",
                    f"Port {port} - {uninspectable_port_reason()}",
                )
                statuses.append("permission_denied")
                continue
            render_kill_result(stdout_console, "not_found", f"Port {port} - no process found")
            statuses.append("not_found")
            continue
        statuses.extend(
            _kill_all_on_port(
                infos,
                force=force,
                dry_run=dry_run,
                timeout=timeout,
                escalate=escalate,
                yes=yes,
                confirm=confirm,
                handled_pids=handled_pids,
            )
        )

    code = _status_exit_code(statuses, not_found_is_error=True)
    if code != EXIT_OK:
        raise typer.Exit(code)


@app.command(epilog=_HELP_EPILOG)
def free(
    ports: list[int] = typer.Argument(..., help="Port(s) to free"),
    force: bool = typer.Option(False, "--force", help="Force kill immediately (SIGKILL)"),
    escalate: bool = typer.Option(
        False, "--escalate", help="Send SIGTERM, then escalate to SIGKILL if needed",
    ),
    timeout: float = typer.Option(3.0, "--timeout", "-t", help="Seconds to wait for process exit"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview without killing or running command"),
    yes: bool = typer.Option(False, "--yes", "-y", help="Confirm risky kills without prompting"),
) -> None:
    """Free port(s) by killing their processes, then optionally run a command.

    \b
    Usage: portctl free 3000 -- npm start
    """
    for port in ports:
        _validate_port(port)
    _validate_timeout(timeout)

    remaining = _consume_remaining_args()
    unique_ports = list(dict.fromkeys(ports))

    with stdout_console.status("Scanning...", spinner="dots"):
        scan = _scan_and_build_map(ports=set(unique_ports))

    statuses: list[str] = []
    handled_pids: set[int] = set()
    for port in unique_ports:
        infos = scan.port_map.get(port)
        if not infos:
            if _is_uninspectable_in_use(scan, port):
                render_kill_result(
                    stdout_console,
                    "permission_denied",
                    f"Port {port} - {uninspectable_port_reason()}",
                )
                statuses.append("permission_denied")
                continue
            stdout_console.print(f"  [dim]Port {port} is already free[/]")
            continue
        statuses.extend(
            _kill_all_on_port(
                infos,
                force=force,
                dry_run=dry_run,
                timeout=timeout,
                escalate=escalate,
                yes=yes,
                handled_pids=handled_pids,
                treat_recycled_as_failed=True,
            )
        )

    free_code = _status_exit_code(statuses, not_found_is_error=False)

    if remaining:
        if dry_run:
            if free_code != EXIT_OK:
                stderr_console.print("[yellow]  Not all ports would be freed. Would skip command.[/]")
                raise typer.Exit(free_code)
            cmd_display = format_command(remaining) or " ".join(remaining)
            stdout_console.print(f"  [cyan]~[/] Would run: {escape(sanitize_terminal_text(cmd_display))}")
            return
        if free_code != EXIT_OK:
            stderr_console.print("[yellow]  Not all ports were freed. Skipping command.[/]")
            raise typer.Exit(free_code)
        cmd_display = format_command(remaining) or " ".join(remaining)
        stdout_console.print(f"  [dim]Running: {escape(sanitize_terminal_text(cmd_display))}[/]")
        try:
            result = subprocess.run(remaining)
        except OSError as e:
            stderr_console.print(f"  [red]Failed to run command: {escape(sanitize_terminal_text(str(e)))}[/]")
            raise typer.Exit(EXIT_ERROR)
        if result.returncode != 0:
            stderr_console.print(f"  [yellow]Command exited with code {result.returncode}[/]")
            raise typer.Exit(result.returncode)
    elif free_code != EXIT_OK:
        raise typer.Exit(free_code)


@app.command()
def cmd(
    port: int = typer.Argument(..., help="Port number"),
    copy: bool = typer.Option(False, "--copy", help="Copy command to clipboard"),
) -> None:
    """Show the startup command for a port's process."""
    _validate_port(port)

    with stdout_console.status("Scanning...", spinner="dots"):
        scan = _scan_and_build_map(ports={port})
        infos = scan.port_map.get(port)

    if not infos:
        if _is_uninspectable_in_use(scan, port):
            stderr_console.print(f"[red]Port {port} is {uninspectable_port_reason()}.[/]")
            raise typer.Exit(EXIT_PERMISSION_DENIED)
        stderr_console.print(f"[dim]No process found on port {port}.[/]")
        raise typer.Exit(EXIT_NOT_FOUND)

    commands: list[str] = []
    seen_pids: set[int] = set()
    saw_inaccessible = False
    for info in infos:
        if info.pid > 0:
            if info.pid in seen_pids:
                continue
            seen_pids.add(info.pid)
        command = format_command(info.cmdline)
        if command:
            commands.append(command)
        elif info.pid == 0 or info.process_name == "[access denied]" or info.access_denied:
            saw_inaccessible = True

    if not commands:
        if saw_inaccessible:
            stderr_console.print(f"[red]Permission denied reading command on port {port}.[/]")
            raise typer.Exit(EXIT_PERMISSION_DENIED)
        stderr_console.print(f"[dim]Could not read command for PID {infos[0].pid}.[/]")
        raise typer.Exit(EXIT_ERROR)

    raw_output = "\n".join(commands)
    if _is_interactive_stdout():
        display_output = "\n".join(sanitize_terminal_text(c) for c in commands)
    else:
        display_output = raw_output
    print(display_output)

    if copy:
        if copy_to_clipboard(raw_output):
            stderr_console.print("[dim]Copied to clipboard.[/]")
        else:
            stderr_console.print("[yellow]Clipboard not available.[/]")
            raise typer.Exit(EXIT_ERROR)


@app.command(name="open")
def open_port(
    port: int = typer.Argument(..., help="Port number to open in browser"),
) -> None:
    """Open localhost:<port> in the default browser."""
    _validate_port(port)
    url = f"http://localhost:{port}"
    wb = _get_webbrowser()
    try:
        opened = wb.open(url)
    except Exception as e:
        stderr_console.print(f"  [red]Failed to open browser: {escape(sanitize_terminal_text(str(e)))}[/]")
        raise typer.Exit(EXIT_ERROR)
    if not opened:
        stderr_console.print(f"  [yellow]Could not open browser for {url}.[/]")
        raise typer.Exit(EXIT_ERROR)
    stdout_console.print(f"  Opened {url}")


@app.command(name="copy")
def copy_url(
    port: int = typer.Argument(..., help="Port number"),
) -> None:
    """Copy localhost:<port> URL to clipboard."""
    _validate_port(port)
    url = f"http://localhost:{port}"
    if copy_to_clipboard(url):
        stdout_console.print(f"  Copied {url}")
    else:
        stdout_console.print(f"  {url}")
        stderr_console.print("  [yellow]Clipboard not available.[/]")
        raise typer.Exit(EXIT_ERROR)


@app.command(epilog=_HELP_EPILOG)
def clean(
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview without killing"),
    yes: bool = typer.Option(False, "--yes", "-y", help="Confirm killing targets without prompting"),
    force: bool = typer.Option(False, "--force", help="Force kill immediately (SIGKILL)"),
    escalate: bool = typer.Option(
        False, "--escalate", help="Send SIGTERM, then escalate to SIGKILL if needed",
    ),
    timeout: float = typer.Option(3.0, "--timeout", "-t", help="Seconds to wait for process exit"),
) -> None:
    """Kill orphaned and zombie dev processes."""
    _validate_timeout(timeout)

    with stdout_console.status("Scanning...", spinner="dots"):
        try:
            result = scan_ports(show_all=False)
        except ScanAccessDenied:
            render_privilege_hint(stderr_console)
            stderr_console.print("[red]Cannot enumerate connections. Aborting.[/]")
            raise typer.Exit(EXIT_PERMISSION_DENIED)
        if result.pids_missing:
            render_privilege_hint(stderr_console)

        # Deduplicate targets by PID while collecting all ports per PID for display
        raw_targets = [p for p in result.processes if p.status_label in ("orphaned", "zombie")]
        targets: list[ProcessInfo] = []
        ports_by_pid: dict[int, list[int]] = {}
        for p in raw_targets:
            if p.pid > 0:
                if p.pid not in ports_by_pid:
                    ports_by_pid[p.pid] = [p.port]
                    targets.append(p)
                elif p.port not in ports_by_pid[p.pid]:
                    ports_by_pid[p.pid].append(p.port)
            else:
                targets.append(p)

    if not targets:
        stdout_console.print("[dim]No orphaned or zombie processes found.[/]")
        return

    if not dry_run and not yes:
        stderr_console.print(f"[yellow]Found {len(targets)} orphaned/zombie process(es):[/]")
        for info in targets:
            port_list = ", ".join(f":{p}" for p in ports_by_pid.get(info.pid, [info.port]))
            owner = f", user {sanitize_terminal_text(info.user)}" if info.user else ""
            name = sanitize_terminal_text(info.process_name or "[unknown]")
            stderr_console.print(
                f"  {port_list}  {escape(name)} (PID {info.pid}, {escape(info.status_label)}{escape(owner)})"
            )
        if not _is_interactive_stdin():
            stderr_console.print(
                "[yellow]Refusing to kill without confirmation in non-interactive mode. "
                "Pass --yes to proceed or --dry-run to preview.[/]"
            )
            raise typer.Exit(EXIT_REFUSED)
        try:
            approved = typer.confirm(f"Kill {len(targets)} process(es)?", default=False)
        except (typer.Abort, EOFError, KeyboardInterrupt):
            approved = False
        if not approved:
            stderr_console.print("[dim]Aborted.[/]")
            raise typer.Exit(EXIT_REFUSED)

    statuses: list[str] = []
    for info in targets:
        status, message = kill_process(
            info, force=force, dry_run=dry_run, timeout=timeout, escalate=escalate,
        )
        render_kill_result(stdout_console, status, message)
        statuses.append(status)

    if dry_run and not yes:
        if not _is_interactive_stdin():
            stderr_console.print(
                "[yellow]Would require confirmation in non-interactive mode. "
                "Pass --yes to proceed.[/]"
            )
            statuses.append("skipped")
        else:
            stderr_console.print(
                "[dim]Would prompt for confirmation before killing (pass --yes to skip prompt).[/]"
            )

    code = _status_exit_code(statuses, not_found_is_error=False)
    if code != EXIT_OK:
        raise typer.Exit(code)


@app.command()
def update() -> None:
    """Update portctl to the latest version."""
    current_version = portctl.__version__
    stderr_console.print(f"[dim]Current version: {current_version}[/dim]")
    stderr_console.print("[dim]Checking for updates...[/dim]")

    try:
        result = subprocess.run(
            [sys.executable, "-m", "pip", "install", "--upgrade", "portctl"],
            capture_output=True,
            text=True,
            timeout=120,
        )
    except Exception as e:
        stderr_console.print(f"[red]Update failed: {escape(sanitize_terminal_text(str(e)))}[/red]")
        raise typer.Exit(EXIT_ERROR)

    if result.returncode != 0:
        err_text = result.stderr.strip() or result.stdout.strip()
        stderr_console.print(f"[red]Update failed:[/red]\n{escape(sanitize_terminal_text(err_text))}")
        raise typer.Exit(EXIT_ERROR)

    if (
        "successfully installed" not in result.stdout.lower()
        and "already satisfied" in result.stdout.lower()
    ):
        stdout_console.print(f"[green]Already up to date ({current_version}).[/green]")
    else:
        try:
            ver_result = subprocess.run(
                [sys.executable, "-c", "from portctl import __version__; print(__version__)"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            new_ver = ver_result.stdout.strip() or "unknown"
        except Exception:
            new_ver = "unknown"
        if new_ver == current_version:
            stdout_console.print(f"[green]Already up to date ({current_version}).[/green]")
        else:
            stdout_console.print(f"[green]Updated: {current_version} -> {new_ver}[/green]")


def _consume_remaining_args() -> list[str]:
    global _trailing_command
    args = list(_trailing_command)
    _trailing_command = []
    return args


def _get_remaining_args() -> list[str]:
    return _trailing_command


_SUBCOMMANDS = {"kill", "free", "cmd", "open", "copy", "clean", "update", "--help", "-h", "--version", "-v"}

# Stores args after "--" stripped before typer parses (for `free` command only)
_trailing_command: list[str] = []


def _cli_entry() -> None:
    """Entry point — intercept port/range args and strip trailing commands for `free`."""
    global _trailing_command

    # Only strip "--" trailing commands for `portctl free ... -- <cmd>`
    if len(sys.argv) >= 2 and sys.argv[1] == "free" and "--" in sys.argv:
        idx = sys.argv.index("--")
        _trailing_command = sys.argv[idx + 1:]
        sys.argv = sys.argv[:idx]
    else:
        _trailing_command = []

    args = sys.argv[1:]
    if len(args) == 1:
        first = args[0]
        if first not in _SUBCOMMANDS and _PORT_LIKE_RE.match(first):
            parsed = _parse_port_target(first)
            if parsed is not None:
                try:
                    _handle_port_target(first)
                except typer.Exit as exc:
                    raise SystemExit(exc.exit_code) from None
                return
            stderr_console.print(f"[red]Invalid port or range: {escape(sanitize_terminal_text(first))}[/]")
            raise SystemExit(EXIT_ERROR)

    try:
        app()
    finally:
        _trailing_command = []


if __name__ == "__main__":
    _cli_entry()
