"""Rich TUI rendering — tables, panels, detail views."""

from __future__ import annotations

import math
import re
import sys
from typing import TYPE_CHECKING, Optional

from rich.console import Console
from rich.markup import escape

from portctl.utils import format_command, format_memory, format_uptime

if TYPE_CHECKING:
    from portctl.scanner import ProcessInfo

# ASCII-safe symbols for Windows legacy consoles (guard sys.stdout is None in pythonw)
_STDOUT_ENCODING = (getattr(sys.stdout, "encoding", None) or "").lower()
_USE_ASCII = sys.platform == "win32" and not _STDOUT_ENCODING.startswith("utf")
_BULLET = "*" if _USE_ASCII else "\u25cf"
_DASH = "-" if _USE_ASCII else "\u2014"
_CHECK = "+" if _USE_ASCII else "\u2713"
_CROSS = "x" if _USE_ASCII else "\u2717"
_WARN = "!" if _USE_ASCII else "\u26a0"
_DOT = "." if _USE_ASCII else "\u00b7"

# Strip ANSI CSI, OSC, DCS/APC/PM, 2-byte ESC sequences, and C0/DEL/C1 control characters
_ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:\][^\x07\x1b]*(?:\x07|\x1b\\)|\[[0-?]*[ -/]*[@-~]|[PX^_][^\x1b]*\x1b\\|[@-Z\\-_])"
)
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")


def sanitize_terminal_text(text: str) -> str:
    """Strip ANSI escape sequences and replace control chars to prevent terminal injection."""
    cleaned = _ANSI_ESCAPE_RE.sub("", text)
    return _CONTROL_CHARS_RE.sub(" ", cleaned)


def safe_markup(text: str) -> str:
    """Sanitize control/ANSI sequences and escape Rich markup tags."""
    return escape(sanitize_terminal_text(text))


FRAMEWORK_STYLES: dict[str, str] = {
    "Next.js": "bold white",
    "Vite": "yellow",
    "React": "cyan",
    "Vue": "green",
    "Angular": "red",
    "Svelte": "rgb(255,62,0)",
    "Express": "dim",
    "Django": "green",
    "Flask": "white",
    "FastAPI": "cyan",
    "Rails": "red",
    "Go": "cyan",
    "Rust": "rgb(222,165,93)",
    "Python": "yellow",
    "Node.js": "green",
    "Docker": "blue",
    "Bun": "white",
    "Deno": "white",
    "Gunicorn": "green",
    "Fastify": "white",
    "Koa": "white",
    "Hapi": "yellow",
    "Nuxt": "green",
    "Remix": "white",
    "Astro": "rgb(255,93,0)",
    "Gatsby": "magenta",
    "Webpack": "cyan",
    "PHP": "blue",
    ".NET": "magenta",
    "Elixir": "magenta",
    "Erlang": "red",
    "Starlette": "cyan",
    "Tornado": "white",
    "Sanic": "yellow",
    "aiohttp": "cyan",
}

STATUS_MARKUP: dict[str, str] = {
    "healthy": f"[green]{_BULLET} healthy[/]",
    "orphaned": f"[yellow]{_BULLET} orphaned[/]",
    "zombie": f"[red]{_BULLET} zombie[/]",
}


def _styled_framework(name: Optional[str]) -> str:
    if not name:
        return f"[dim]{_DASH}[/]"
    style = FRAMEWORK_STYLES.get(name)
    if not style:
        base = name.split("(")[0].strip() if "(" in name else name
        style = FRAMEWORK_STYLES.get(base, "white")
    return f"[{style}]{safe_markup(name)}[/]"


def _styled_bind(scope: str, suffix: str = "") -> str:
    label = f"{scope}{suffix}"
    if scope == "local":
        return f"[dim green]{safe_markup(label)}[/]"
    if scope == "public":
        return f"[yellow]{safe_markup(label)}[/]"
    return f"[dim]{safe_markup(label)}[/]"


def render_banner(console: Console) -> None:
    from rich.panel import Panel

    console.print(
        Panel(
            "[bold]portctl[/]\n[dim]scanning your ports...[/]",
            border_style="cyan",
            width=44,
        )
    )


def render_privilege_hint(console: Console) -> None:
    if sys.platform == "win32":
        console.print("[yellow]! Run as Administrator for full process details.[/]")
    elif sys.platform == "darwin":
        console.print("[yellow]! Run with sudo for full visibility across all users.[/]")
    else:
        console.print("[yellow]! Run with sudo for full visibility.[/]")


def _wide_non_tty_console(console: Console) -> Console:
    """Return a wide console when stdout is not a TTY so piped output is never truncated."""
    if console.is_terminal:
        return console
    return Console(
        file=console.file,
        force_terminal=False,
        color_system=None,
        no_color=console.no_color,
        width=max(console.width, 10_000),
        soft_wrap=True,
        legacy_windows=console.legacy_windows,
    )


def render_table(
    console: Console,
    processes: list[ProcessInfo],
    total_before_limit: Optional[int] = None,
    show_all: bool = False,
) -> None:
    if not processes:
        console.print("[dim]No listening ports found.[/]")
        if not show_all:
            console.print()
            console.print("[dim]  Run [bold]portctl --all[/bold] to include system ports[/dim]")
        return

    from rich import box
    from rich.table import Table

    has_project = any(p.project_name for p in processes)
    has_framework = any(p.framework for p in processes)

    # Disambiguate dual-stack/multi-bind listeners sharing a (port, bind_scope)
    scope_counts: dict[tuple[int, str], int] = {}
    for p in processes:
        k = (p.port, p.bind_scope)
        scope_counts[k] = scope_counts.get(k, 0) + 1

    table = Table(box=box.SIMPLE_HEAVY, border_style="dim", header_style="bold cyan")
    table.add_column("PORT", justify="right", style="bold", no_wrap=True)
    table.add_column("PROCESS", no_wrap=True)
    table.add_column("PID", justify="right", style="dim", no_wrap=True)
    if has_project:
        table.add_column("PROJECT", no_wrap=True)
    if has_framework:
        table.add_column("FRAMEWORK", no_wrap=True)
    table.add_column("UPTIME", justify="right", no_wrap=True)
    table.add_column("MEM", justify="right", no_wrap=True)
    table.add_column("BIND", no_wrap=True)
    table.add_column("STATUS", no_wrap=True)

    for p in processes:
        bind_suffix = ""
        if p.bind_scope in ("local", "public") and scope_counts.get((p.port, p.bind_scope), 0) > 1:
            bind_suffix = " (v6)" if ":" in p.bind_address else " (v4)"
        row: list[str] = [
            f":{p.port}",
            safe_markup(p.process_name) if p.process_name else f"[dim]{_DASH}[/]",
            str(p.pid),
        ]
        if has_project:
            row.append(safe_markup(p.project_name) if p.project_name else f"[dim]{_DASH}[/]")
        if has_framework:
            row.append(_styled_framework(p.framework))
        row.extend([
            format_uptime(p.uptime_seconds),
            format_memory(p.memory_bytes),
            _styled_bind(p.bind_scope, bind_suffix),
            STATUS_MARKUP.get(p.status_label, safe_markup(p.status_label)),
        ])
        table.add_row(*row)

    target_console = _wide_non_tty_console(console)
    target_console.print(table)

    # Footer hints
    count = len(processes)
    total = total_before_limit if total_before_limit is not None else count
    parts: list[str] = []

    if total_before_limit is not None and total_before_limit > count:
        parts.append(f"{count} of {total} ports")
    else:
        parts.append(f"{count} port{'s' if count != 1 else ''} active")

    parts.append("Run [bold]portctl <port>[/bold] for details")
    if not show_all:
        parts.append("[bold]--all[/bold] to show everything")

    target_console.print(f"\n[dim]  {f'  {_DOT}  '.join(parts)}[/]")


def render_inspect(
    console: Console,
    info: ProcessInfo,
    git_branch: str | None,
    process_tree: list[tuple[int, str]],
) -> None:
    from datetime import datetime

    from rich.panel import Panel

    d = _DASH
    started = d
    if info.create_time is not None and math.isfinite(info.create_time) and info.create_time > 0:
        try:
            started = datetime.fromtimestamp(info.create_time).strftime("%Y-%m-%d %H:%M:%S")
        except (OSError, OverflowError, ValueError):
            started = d

    cmd_str = safe_markup(format_command(info.cmdline) or d)

    lines = [
        f"[bold]Process[/]     {safe_markup(info.process_name) if info.process_name else d}",
        f"[bold]PID[/]         {info.pid}",
        f"[bold]Status[/]      {STATUS_MARKUP.get(info.status_label, safe_markup(info.status_label))}",
        f"[bold]Framework[/]   {_styled_framework(info.framework)}",
        f"[bold]Memory[/]      {format_memory(info.memory_bytes)}",
        f"[bold]Uptime[/]      {format_uptime(info.uptime_seconds)}",
        f"[bold]Started[/]     {started}",
        f"[bold]Bind[/]        {_styled_bind(info.bind_scope)} [dim]({safe_markup(info.bind_address)})[/]",
    ]
    if info.user:
        lines.append(f"[bold]User[/]        {safe_markup(info.user)}")
    lines.append(f"[bold]Command[/]     {cmd_str}")

    lines.append("")
    lines.append(f"[bold]Directory[/]   {safe_markup(info.cwd) if info.cwd else d}")
    lines.append(f"[bold]Project[/]     {safe_markup(info.project_name) if info.project_name else d}")
    lines.append(f"[bold]Git Branch[/]  {safe_markup(git_branch) if git_branch else d}")

    if process_tree:
        lines.append("")
        lines.append("[bold]Process Tree[/]")
        for i, (pid, name) in enumerate(process_tree):
            arrow = "->" if _USE_ASCII else "\u2192"
            branch = "+-" if _USE_ASCII else "\u2514\u2500"
            prefix = arrow if i == 0 else f"{'  ' * (i - 1)}  {branch}"
            lines.append(f"  {prefix} {safe_markup(name)} ({pid})")

    target_console = _wide_non_tty_console(console)
    target_console.print(Panel(
        "\n".join(lines),
        title=f"Port :{info.port}",
        border_style="cyan",
        expand=False,
        padding=(1, 2),
    ))

    # Hint footer
    target_console.print(
        f"\n[dim]  Run [bold]portctl kill {info.port}[/bold] to stop"
        f"  {_DOT}  [bold]portctl cmd {info.port}[/bold] to see startup command[/]"
    )


def uninspectable_port_reason() -> str:
    """Platform-appropriate description for a port held by an uninspectable process."""
    if sys.platform == "win32":
        return "in use by a process portctl cannot inspect (try running as Administrator)"
    return "in use by a process portctl cannot inspect (try sudo)"


def render_uninspectable_port(console: Console, port: int) -> None:
    console.print(f"  [red]{_CROSS}[/] Port {port} is {uninspectable_port_reason()}")


def render_check_result(console: Console, port: int, info: ProcessInfo | None) -> None:
    if info is None:
        console.print(f"  [green]{_CHECK}[/] Port {port} is available")
    else:
        console.print(f"  [red]{_CROSS}[/] Port {port} is in use")
        console.print(f"    Process: {safe_markup(info.process_name or _DASH)} (PID {info.pid})")
        if info.project_name:
            console.print(f"    Project: {safe_markup(info.project_name)}")
        if info.framework:
            console.print(f"    Framework: {safe_markup(info.framework)}")
        console.print(f"    Uptime: {format_uptime(info.uptime_seconds)}")
        console.print(f"    Run [bold]portctl kill {port}[/] to free it")


def render_kill_result(console: Console, status: str, message: str) -> None:
    icons = {
        "killed": f"[green]{_CHECK}[/]",
        "already_gone": f"[green]{_CHECK}[/]",
        "dry_run": "[cyan]~[/]",
        "skipped": f"[yellow]{_WARN}[/]",
        "not_found": f"[red]{_CROSS}[/]",
        "permission_denied": f"[red]{_CROSS}[/]",
        "failed": f"[red]{_CROSS}[/]",
    }
    icon = icons.get(status, " ")
    console.print(f"  {icon} {safe_markup(message)}")
