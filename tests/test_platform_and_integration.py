"""Cross-platform (Windows/Linux/macOS) mock tests, fuzzing, and real-socket integration tests.

Integration tests only ever spawn and signal their own disposable child processes
and temporary loopback sockets, cleaning everything up in finally blocks.
"""

from __future__ import annotations

import os
import random
import socket
import string
import subprocess
import sys
import time
from io import StringIO
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import psutil
import pytest
from rich.console import Console

from portctl import __version__, _entry
from portctl.cli import _parse_port_target
from portctl.display import render_privilege_hint, sanitize_terminal_text
from portctl.frameworks import detect_framework
from portctl.killer import is_foreign_owner, kill_process, kill_risk_reasons
from portctl.scanner import ProcessInfo, bind_label, get_process_info, probe_port_in_use, scan_ports
from portctl.utils import copy_to_clipboard, format_command, format_memory, format_uptime

# ---------------------------------------------------------------------------
# Cross-platform mocked tests: Windows
# ---------------------------------------------------------------------------


def test_windows_platform_code_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("portctl.utils.sys.platform", "win32")
    monkeypatch.setattr("portctl.display.sys.platform", "win32")
    monkeypatch.setattr("portctl.killer.sys.platform", "win32")
    monkeypatch.setattr("portctl.scanner.sys.platform", "win32")

    # 1. Windows command quoting uses list2cmdline
    assert format_command(["python.exe", "C:\\My App\\server.py", "--msg", "hello world"]) == (
        'python.exe "C:\\My App\\server.py" --msg "hello world"'
    )

    # 2. Windows clipboard uses clip
    with patch("portctl.utils.subprocess.run") as mock_run:
        assert copy_to_clipboard("http://localhost:3000") is True
        assert mock_run.call_args.args[0] == ["clip"]

    # 3. Windows privilege hint recommends Administrator
    buf = StringIO()
    render_privilege_hint(Console(file=buf, force_terminal=False))
    assert "Administrator" in buf.getvalue()

    # 4. PID 4 (System) and Windows critical executables are protected
    assert kill_process(ProcessInfo(port=445, pid=4, process_name="System", create_time=1.0))[0] == "skipped"
    assert kill_process(ProcessInfo(port=135, pid=800, process_name="svchost.exe", create_time=1.0))[0] == "skipped"
    assert kill_process(ProcessInfo(port=49664, pid=801, process_name="LSASS.EXE", create_time=1.0))[0] == "skipped"

    # 5. NT AUTHORITY\SYSTEM and other Windows users are flagged as foreign owners
    with patch("portctl.killer._get_invoking_user", return_value="mubbie"):
        assert is_foreign_owner("NT AUTHORITY\\SYSTEM") is True
        assert is_foreign_owner("NT AUTHORITY\\LOCAL SERVICE") is True
        assert is_foreign_owner("DESKTOP-PC\\otheruser") is True
        assert is_foreign_owner("DESKTOP-PC\\Mubbie") is False
        reasons = kill_risk_reasons(
            ProcessInfo(port=80, pid=900, process_name="httpd.exe", user="NT AUTHORITY\\SYSTEM")
        )
        assert any("NT AUTHORITY\\SYSTEM" in r for r in reasons)

    # 6. Windows timeout error does not mention POSIX SIGTERM
    win_proc = MagicMock()
    win_proc.create_time.return_value = 1000.0
    win_proc.name.return_value = "node.exe"
    win_proc.status.return_value = psutil.STATUS_RUNNING
    win_proc.wait.side_effect = psutil.TimeoutExpired(0.5)
    info = ProcessInfo(port=3000, pid=55555, process_name="node.exe", create_time=1000.0)
    with patch("portctl.killer.psutil.Process", return_value=win_proc):
        status, msg = kill_process(info, timeout=0.5, escalate=False)
        assert status == "failed"
        assert "SIGTERM" not in msg

    # 7. Windows ppid == 1 is NOT classified as orphaned, and AccessDenied on Process sets pids_missing
    win_child = MagicMock()
    win_child.name.return_value = "node.exe"
    win_child.cmdline.return_value = ["node.exe", "server.js"]
    win_child.cwd.return_value = None
    win_child.create_time.return_value = 1000.0
    win_child.memory_info.return_value = SimpleNamespace(rss=4096)
    win_child.ppid.return_value = 1
    win_child.status.return_value = psutil.STATUS_RUNNING
    win_child.username.return_value = "DESKTOP\\dev"
    with patch("portctl.scanner.psutil.Process", return_value=win_child):
        winfo = get_process_info(1234, 3000, "127.0.0.1")
        assert winfo is not None
        assert winfo.status_label == "healthy"

    conn_denied = SimpleNamespace(
        status="LISTEN", type=socket.SOCK_STREAM, laddr=SimpleNamespace(ip="0.0.0.0", port=135), pid=999
    )
    with (
        patch("portctl.scanner.psutil.net_connections", return_value=[conn_denied]),
        patch("portctl.scanner.psutil.Process", side_effect=psutil.AccessDenied(999)),
    ):
        res = scan_ports(show_all=True)
        assert res.pids_missing is True
        assert res.processes[0].process_name == "[access denied]"


# ---------------------------------------------------------------------------
# Cross-platform mocked tests: Linux
# ---------------------------------------------------------------------------


def test_linux_platform_code_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("portctl.utils.sys.platform", "linux")
    monkeypatch.setattr("portctl.display.sys.platform", "linux")
    monkeypatch.setattr("portctl.scanner.sys.platform", "linux")
    monkeypatch.setattr("portctl.killer.sys.platform", "linux")

    # 1. Wayland session prefers wl-copy first
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-0")
    with patch("portctl.utils.subprocess.run", return_value=subprocess.CompletedProcess([], 0)) as mock_run:
        assert copy_to_clipboard("hi") is True
        assert mock_run.call_args.args[0] == ["wl-copy"]

    # 2. X11 session falls through when xclip exits non-zero (e.g. missing DISPLAY)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    with patch(
        "portctl.utils.subprocess.run",
        side_effect=[
            subprocess.CalledProcessError(1, ["xclip"]),
            subprocess.CalledProcessError(1, ["xsel"]),
            subprocess.CompletedProcess([], 0),
        ],
    ) as mock_run:
        assert copy_to_clipboard("hi") is True
        assert mock_run.call_count == 3
        assert mock_run.call_args_list[2].args[0] == ["wl-copy"]

    # 3. Linux privilege hint
    buf = StringIO()
    render_privilege_hint(Console(file=buf, force_terminal=False))
    assert "Run with sudo for full visibility." in buf.getvalue()

    # 4. Linux net_connections with pid=None for root sockets marks pids_missing=True
    conn_root = SimpleNamespace(
        status="LISTEN", type=socket.SOCK_STREAM, laddr=SimpleNamespace(ip="0.0.0.0", port=22), pid=None
    )
    with patch("portctl.scanner.psutil.net_connections", return_value=[conn_root]):
        res = scan_ports(show_all=True)
        assert res.pids_missing is True
        assert res.processes[0].pid == 0
        assert res.processes[0].process_name == "[unknown]"

    # 5. Linux sudo user risk detection (euid=0, SUDO_USER=alice, target owned by root)
    monkeypatch.setenv("SUDO_USER", "alice")
    monkeypatch.delenv("SUDO_UID", raising=False)
    with patch("portctl.killer.os.geteuid", return_value=0, create=True):
        reasons = kill_risk_reasons(ProcessInfo(port=80, pid=400, process_name="nginx", user="root"))
        assert any("owned by root" in r for r in reasons)
        # Alice's own process under `sudo` is not flagged as foreign (even without pwd module)
        assert kill_risk_reasons(ProcessInfo(port=3000, pid=401, process_name="node", user="alice")) == []
        with patch("portctl.killer.pwd", None):
            assert kill_risk_reasons(ProcessInfo(port=3000, pid=401, process_name="node", user="alice")) == []
            reasons_no_pwd = kill_risk_reasons(ProcessInfo(port=80, pid=400, process_name="nginx", user="root"))
            assert any("owned by root" in r for r in reasons_no_pwd)


# ---------------------------------------------------------------------------
# Real local-socket & disposable child-process integration tests
# ---------------------------------------------------------------------------


def test_real_sockets_ipv4_ipv6_dual_stack_tcp_only_and_exclude_est_udp() -> None:
    """Spawn real loopback TCP/UDP sockets in this process and verify live scan_ports()."""
    tcp_v4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    client_sock: socket.socket | None = None
    accepted_sock: socket.socket | None = None
    tcp_v6: socket.socket | None = None
    dual_v4: socket.socket | None = None
    dual_v6: socket.socket | None = None

    try:
        tcp_v4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp_v4.bind(("127.0.0.1", 0))
        tcp_v4.listen(5)
        v4_port = tcp_v4.getsockname()[1]

        # Open an ESTABLISHED connection to our listener (client ephemeral port must NOT appear)
        client_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        client_sock.connect(("127.0.0.1", v4_port))
        accepted_sock, _ = tcp_v4.accept()
        client_ephemeral_port = client_sock.getsockname()[1]

        # Open and actively close a second connection to produce a TIME_WAIT socket
        tw_client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tw_client.connect(("127.0.0.1", v4_port))
        tw_server, _ = tcp_v4.accept()
        tw_ephemeral_port = tw_client.getsockname()[1]
        tw_client.close()
        tw_server.close()

        # Bind a UDP socket (must NOT appear in TCP scan)
        udp_sock.bind(("127.0.0.1", 0))
        udp_port = udp_sock.getsockname()[1]

        # Optional IPv6 + dual-stack on same port (skip gracefully if IPv6 loopback unavailable)
        v6_port: int | None = None
        dual_port: int | None = None
        try:
            tcp_v6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            tcp_v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            tcp_v6.bind(("::1", 0))
            tcp_v6.listen(5)
            v6_port = tcp_v6.getsockname()[1]

            # Bind BOTH 127.0.0.1 and ::1 to the same port
            dual_v4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            dual_v4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            dual_v4.bind(("127.0.0.1", 0))
            dual_v4.listen(5)
            cand_port = dual_v4.getsockname()[1]

            dual_v6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            dual_v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            dual_v6.bind(("::1", cand_port))
            dual_v6.listen(5)
            dual_port = cand_port
        except OSError:
            pass

        watched = {v4_port, client_ephemeral_port, tw_ephemeral_port, udp_port}
        if v6_port:
            watched.add(v6_port)
        if dual_port:
            watched.add(dual_port)

        res = scan_ports(show_all=True, ports=watched)
        found_ports = {p.port for p in res.processes}

        assert v4_port in found_ports
        assert client_ephemeral_port not in found_ports
        assert tw_ephemeral_port not in found_ports
        assert udp_port not in found_ports

        v4_entries = [p for p in res.processes if p.port == v4_port]
        assert any(p.pid == os.getpid() and p.bind_scope == "local" for p in v4_entries)

        if v6_port:
            v6_entries = [p for p in res.processes if p.port == v6_port]
            assert any(p.bind_address == "::1" and p.bind_scope == "local" for p in v6_entries)

        if dual_port:
            dual_entries = [p for p in res.processes if p.port == dual_port]
            assert {p.bind_address for p in dual_entries} == {"127.0.0.1", "::1"}
    finally:
        for s in (client_sock, accepted_sock, tcp_v4, udp_sock, tcp_v6, dual_v4, dual_v6):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass


def test_real_probe_port_in_use_listener_free_and_time_wait() -> None:
    """Verify probe_port_in_use detects active IPv4/IPv6 listeners without TIME_WAIT false positives."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]
    try:
        assert probe_port_in_use(port) is True

        # Create a real TIME_WAIT socket on this port by having the server close first
        cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            cli.connect(("127.0.0.1", port))
            acc, _ = srv.accept()
            srv.close()
            acc.close()
        finally:
            cli.close()

        # On POSIX (SO_REUSEADDR=1), TIME_WAIT must NOT trigger a false positive
        if sys.platform != "win32":
            assert probe_port_in_use(port) is False
    finally:
        try:
            srv.close()
        except OSError:
            pass

    # Also test IPv6-only loopback listener when IPv6 is available
    v6: socket.socket | None = None
    try:
        v6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        v6.bind(("::1", 0))
        v6.listen(1)
        v6_port = v6.getsockname()[1]
    except OSError:
        if v6 is not None:
            v6.close()
        return

    try:
        assert probe_port_in_use(v6_port) is True
    finally:
        v6.close()
    assert probe_port_in_use(v6_port) is False


def test_real_graceful_kill_of_spawned_child() -> None:
    """Spawn our own temporary TCP listener child, discover it via scan_ports, and terminate it."""
    code = (
        "import socket, sys, time; "
        "s = socket.socket(); s.bind(('127.0.0.1', 0)); s.listen(1); "
        "print(s.getsockname()[1], flush=True); "
        "time.sleep(30)"
    )
    child = subprocess.Popen(
        [sys.executable, "-c", code],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert child.stdout is not None
        port = int(child.stdout.readline().strip())
        res = scan_ports(show_all=True, ports={port})
        matches = [p for p in res.processes if p.pid == child.pid and p.port == port]
        assert len(matches) == 1
        assert matches[0].create_time is not None

        status, msg = kill_process(matches[0], force=False, timeout=3.0)
        assert status == "killed", msg
        assert child.wait(timeout=3) is not None
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=3)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX fork shared-socket parent/child semantics")
def test_real_shared_socket_parent_and_child_kill_exits_0() -> None:
    """Spawn a parent and forked worker sharing a listening socket; killing port exits 0, not 3."""
    from typer.testing import CliRunner

    from portctl.cli import EXIT_OK, app

    code = (
        "import os, signal, socket, sys, time\n"
        "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
        "s.bind(('127.0.0.1', 0))\n"
        "s.listen(5)\n"
        "port = s.getsockname()[1]\n"
        "child_pid = os.fork()\n"
        "if child_pid == 0:\n"
        "    time.sleep(30)\n"
        "    os._exit(0)\n"
        "def _on_term(_signum, _frame):\n"
        "    try:\n"
        "        os.kill(child_pid, signal.SIGKILL)\n"
        "        os.waitpid(child_pid, 0)\n"
        "    except OSError:\n"
        "        pass\n"
        "    os._exit(0)\n"
        "signal.signal(signal.SIGTERM, _on_term)\n"
        "print(f'{port} {os.getpid()} {child_pid}', flush=True)\n"
        "time.sleep(30)\n"
    )
    parent = subprocess.Popen(
        [sys.executable, "-c", code],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    child_pid: int | None = None
    try:
        assert parent.stdout is not None
        line = parent.stdout.readline().strip()
        port_str, parent_pid_str, child_pid_str = line.split()
        port = int(port_str)
        parent_pid = int(parent_pid_str)
        child_pid = int(child_pid_str)

        scanned = scan_ports(show_all=True, ports={port})
        scanned_pids = {p.pid for p in scanned.processes}
        assert {parent_pid, child_pid}.issubset(scanned_pids)

        res = CliRunner().invoke(app, ["kill", str(port)])
        assert res.exit_code == EXIT_OK, res.output
        assert parent.wait(timeout=3) is not None
        assert not probe_port_in_use(port)
    finally:
        if parent.poll() is None:
            parent.kill()
            parent.wait(timeout=3)
        if child_pid is not None:
            try:
                os.kill(child_pid, 9)
            except OSError:
                pass


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX SIGTERM handling and escalation")
def test_real_sigterm_ignore_timeout_and_sigkill_escalation() -> None:
    """Spawn our own child ignoring SIGTERM; verify timeout then --escalate SIGKILL."""
    code = (
        "import signal, socket, time; "
        "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
        "s = socket.socket(); s.bind(('127.0.0.1', 0)); s.listen(1); "
        "print(s.getsockname()[1], flush=True); "
        "time.sleep(30)"
    )
    child = subprocess.Popen(
        [sys.executable, "-c", code],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert child.stdout is not None
        port = int(child.stdout.readline().strip())
        res = scan_ports(show_all=True, ports={port})
        matches = [p for p in res.processes if p.pid == child.pid]
        assert len(matches) == 1
        target = matches[0]

        # Without escalation, SIGTERM times out and returns failed
        status1, msg1 = kill_process(target, force=False, timeout=0.25, escalate=False)
        assert status1 == "failed"
        assert "SIGTERM" in msg1
        assert child.poll() is None

        # With escalation, SIGTERM times out and escalates to SIGKILL
        status2, msg2 = kill_process(target, force=False, timeout=0.25, escalate=True)
        assert status2 == "killed", msg2
        assert "Escalated" in msg2
        assert child.wait(timeout=3) is not None
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=3)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX zombie process semantics")
def test_real_non_child_zombie_skipped_immediately() -> None:
    """Spawn a parent that leaves an unreaped zombie; verify kill_process skips immediately."""
    code = (
        "import os, time; "
        "pid = os.fork()\n"
        "if pid == 0:\n"
        "    os._exit(0)\n"
        "time.sleep(0.1)\n"
        "print(pid, flush=True)\n"
        "time.sleep(10)\n"
        "os.waitpid(pid, 0)\n"
    )
    parent = subprocess.Popen(
        [sys.executable, "-c", code],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert parent.stdout is not None
        zpid = int(parent.stdout.readline().strip())
        zproc = psutil.Process(zpid)
        zinfo = ProcessInfo(port=9999, pid=zpid, process_name="python", create_time=zproc.create_time())

        t0 = time.perf_counter()
        status, msg = kill_process(zinfo, timeout=5.0)
        elapsed = time.perf_counter() - t0
        assert status == "skipped"
        assert "zombie" in msg
        assert elapsed < 1.0  # must not sit waiting for timeout!
    finally:
        parent.terminate()
        try:
            parent.wait(timeout=3)
        except subprocess.TimeoutExpired:
            parent.kill()
            parent.wait(timeout=2)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX orphan vs setsid session semantics")
def test_real_orphan_vs_detached_setsid_classification() -> None:
    """Verify scan_ports flags a truly orphaned dev child but NOT a detached setsid() process."""
    listener_code = (
        "import socket, time; "
        "s = socket.socket(); s.bind(('127.0.0.1', 0)); s.listen(1); "
        "print(s.getsockname()[1], flush=True); "
        "time.sleep(30)"
    )

    def _spawn_via_exiting_parent(*, child_new_session: bool) -> tuple[int, int]:
        launcher = (
            "import os, subprocess, sys\n"
            f"c = subprocess.Popen([sys.executable, '-c', {listener_code!r}], "
            f"stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, "
            f"start_new_session={child_new_session!r})\n"
            "port = c.stdout.readline().strip()\n"
            "print(f'{c.pid} {port}', flush=True)\n"
            "os._exit(0)\n"
        )
        mid = subprocess.Popen(
            [sys.executable, "-c", launcher],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        assert mid.stdout is not None
        out = mid.stdout.readline().strip()
        mid.wait(timeout=5)
        pid_s, port_s = out.split()
        return int(pid_s), int(port_s)

    orphan_pid: int | None = None
    detached_pid: int | None = None
    try:
        orphan_pid, orphan_port = _spawn_via_exiting_parent(child_new_session=False)
        detached_pid, detached_port = _spawn_via_exiting_parent(child_new_session=True)
        # Allow kernel a brief moment to complete reparenting after mid exited
        time.sleep(0.1)

        res = scan_ports(show_all=False, ports={orphan_port, detached_port})
        by_pid = {p.pid: p for p in res.processes}

        assert orphan_pid in by_pid
        assert by_pid[orphan_pid].status_label == "orphaned"

        assert detached_pid in by_pid
        assert by_pid[detached_pid].status_label == "healthy"
    finally:
        for pid in (orphan_pid, detached_pid):
            if pid is not None:
                try:
                    os.kill(pid, 9)
                except OSError:
                    pass


# ---------------------------------------------------------------------------
# Seeded adversarial / fuzzing property tests
# ---------------------------------------------------------------------------


def test_fuzz_parsers_formatters_and_sanitizers() -> None:
    rng = random.Random(20261214)
    alphabet = (
        string.ascii_letters
        + string.digits
        + "-_:./\\[]() \t\r\n\x00\x07\x1b"
        + "٣٠٠٠３０００🔥é"
    )

    for _ in range(300):
        n = rng.randint(0, 40)
        s = "".join(rng.choice(alphabet) for _ in range(n))

        parsed = _parse_port_target(s)
        if parsed is not None:
            kind, start, end = parsed
            assert kind in ("single", "range")
            assert 1 <= start <= end <= 65535

        label = bind_label(s)
        assert isinstance(label, str)

        cleaned = sanitize_terminal_text(s)
        assert "\x1b" not in cleaned
        assert "\r" not in cleaned
        assert "\n" not in cleaned
        assert "\x00" not in cleaned

        fw = detect_framework([s, f"/dir/{s}"], s, None, port=rng.randint(0, 70000))
        assert fw is None or isinstance(fw, str)

    for val in (-1e18, -1.0, 0.0, 0.4, 59.9, 60.0, 3600.0, 86400.0, 1e9, float("nan"), float("inf"), float("-inf")):
        assert isinstance(format_uptime(val), str)

    for mem in (-100, 0, 1, 1023, 1024, 1024**2, 1024**3, 1024**4):
        assert isinstance(format_memory(mem), str)


def test_fast_entry_version_and_delegation(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(sys, "argv", ["portctl", "--version"])
    _entry.main()
    assert capsys.readouterr().out.strip() == f"portctl {__version__}"

    monkeypatch.setattr(sys, "argv", ["portctl", "-v"])
    _entry.main()
    assert capsys.readouterr().out.strip() == f"portctl {__version__}"

    monkeypatch.setattr(sys, "argv", ["portctl", "kill", "3000"])
    with patch("portctl.cli._cli_entry") as mock_cli:
        _entry.main()
        mock_cli.assert_called_once()
