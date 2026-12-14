"""Isolated tests for scanner and killer using mocks only."""

from __future__ import annotations

import os
import time
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import psutil
import pytest

from portctl.killer import kill_process
from portctl.scanner import (
    ProcessInfo,
    ScanAccessDenied,
    bind_label,
    get_process_info,
    get_process_tree,
    scan_ports,
)


def test_bind_label() -> None:
    assert bind_label("127.0.0.1") == "local"
    assert bind_label("::1") == "local"
    assert bind_label("0.0.0.0") == "public"
    assert bind_label("::") == "public"
    assert bind_label("10.0.0.5") == "10.0.0.5"


def test_get_process_info_edge_cases() -> None:
    p0 = get_process_info(0, 8080, "127.0.0.1")
    assert p0 is not None
    assert p0.process_name == "[unknown]"

    with patch("portctl.scanner.psutil.Process", side_effect=psutil.NoSuchProcess(999)):
        assert get_process_info(999, 8080, "127.0.0.1") is None

    with patch("portctl.scanner.psutil.Process", side_effect=psutil.AccessDenied(999)):
        denied = get_process_info(999, 8080, "0.0.0.0")
        assert denied is not None
        assert denied.process_name == "[access denied]"
        assert denied.bind_scope == "public"

    # Negative clock skew clamped to 0
    fake_proc = MagicMock()
    fake_proc.name.return_value = "node"
    fake_proc.cmdline.return_value = ["node", "app.js"]
    fake_proc.cwd.return_value = None
    fake_proc.create_time.return_value = time.time() + 120.0
    fake_proc.memory_info.return_value = SimpleNamespace(rss=1024)
    fake_proc.ppid.return_value = 500
    fake_proc.status.return_value = psutil.STATUS_RUNNING
    fake_proc.username.return_value = "tester"

    with (
        patch("portctl.scanner.psutil.Process", return_value=fake_proc),
        patch("portctl.scanner.psutil.pid_exists", return_value=True),
    ):
        info = get_process_info(1234, 3000, "127.0.0.1")
        assert info is not None
        assert info.uptime_seconds == 0.0
        assert info.status_label == "healthy"


def test_scan_ports_mocked() -> None:
    conn_dev = SimpleNamespace(
        status="LISTEN",
        laddr=SimpleNamespace(ip="127.0.0.1", port=3000),
        pid=101,
    )
    conn_dup = SimpleNamespace(
        status="LISTEN",
        laddr=SimpleNamespace(ip="127.0.0.1", port=3000),
        pid=101,
    )
    conn_missing_pid = SimpleNamespace(
        status="LISTEN",
        laddr=SimpleNamespace(ip="0.0.0.0", port=22),
        pid=None,
    )
    conn_est = SimpleNamespace(
        status="ESTABLISHED",
        laddr=SimpleNamespace(ip="127.0.0.1", port=50000),
        pid=101,
    )
    conn_empty_laddr = SimpleNamespace(status="LISTEN", laddr=(), pid=102)

    dev_info = ProcessInfo(port=3000, pid=101, process_name="node", normalized_name="node")
    unk_info = ProcessInfo(port=22, pid=0, process_name="[unknown]")

    def fake_get_info(pid: int, port: int, bind_ip: str) -> ProcessInfo:
        return dev_info if pid == 101 else unk_info

    with (
        patch(
            "portctl.scanner.psutil.net_connections",
            return_value=[conn_dev, conn_dup, conn_missing_pid, conn_est, conn_empty_laddr],
        ),
        patch("portctl.scanner.get_process_info", side_effect=fake_get_info),
    ):
        res_dev = scan_ports(show_all=False)
        assert res_dev.pids_missing is True
        assert [p.port for p in res_dev.processes] == [3000]

        res_all = scan_ports(show_all=True)
        assert [p.port for p in res_all.processes] == [3000, 22]

    with patch("portctl.scanner.psutil.net_connections", side_effect=psutil.AccessDenied()):
        with pytest.raises(ScanAccessDenied):
            scan_ports()


def test_get_process_tree_guards() -> None:
    assert get_process_tree(0) == []
    assert get_process_tree(-1) == []

    # Cycle protection
    p1 = MagicMock()
    p1.name.return_value = "a"
    p1.ppid.return_value = 2
    p2 = MagicMock()
    p2.name.return_value = "b"
    p2.ppid.return_value = 1

    with patch("portctl.scanner.psutil.Process", side_effect=lambda pid: p1 if pid == 1 else p2):
        assert get_process_tree(1, max_depth=10) == [(1, "a"), (2, "b")]


def test_kill_process_safety_and_mocked_signals() -> None:
    # PID 0 / negative
    status, _ = kill_process(ProcessInfo(port=3000, pid=0, process_name="[unknown]"))
    assert status == "not_found"

    # Self PID guard
    status, msg = kill_process(ProcessInfo(port=3000, pid=os.getpid(), process_name="python"))
    assert status == "skipped"
    assert "itself" in msg

    # Protected process guard
    status, msg = kill_process(ProcessInfo(port=22, pid=42, process_name="sshd"))
    assert status == "skipped"
    assert "protected" in msg

    # Dry run never touches psutil.Process
    info = ProcessInfo(port=3000, pid=999999, process_name="node", create_time=1000.0)
    with patch("portctl.killer.psutil.Process") as mock_proc_cls:
        status, msg = kill_process(info, dry_run=True)
        assert status == "dry_run"
        assert "Would kill" in msg
        mock_proc_cls.assert_not_called()

    # Recycled PID guard
    recycled = MagicMock()
    recycled.create_time.return_value = 1000.1
    with patch("portctl.killer.psutil.Process", return_value=recycled):
        status, msg = kill_process(info)
        assert status == "not_found"
        assert "recycled" in msg
        recycled.terminate.assert_not_called()

    # Graceful SIGTERM
    graceful = MagicMock()
    graceful.create_time.return_value = 1000.0
    with patch("portctl.killer.psutil.Process", return_value=graceful):
        status, _ = kill_process(info, force=False)
        assert status == "killed"
        graceful.terminate.assert_called_once()
        graceful.kill.assert_not_called()

    # Force SIGKILL goes directly to proc.kill()
    forced = MagicMock()
    forced.create_time.return_value = 1000.0
    with patch("portctl.killer.psutil.Process", return_value=forced):
        status, msg = kill_process(info, force=True)
        assert status == "killed"
        assert "Force killed" in msg
        forced.kill.assert_called_once()
        forced.terminate.assert_not_called()

    # Race condition: process already exited before terminate()
    raced = MagicMock()
    raced.create_time.return_value = 1000.0
    raced.terminate.side_effect = psutil.NoSuchProcess(999999)
    with patch("portctl.killer.psutil.Process", return_value=raced):
        status, _ = kill_process(info, force=False)
        assert status == "not_found"

    # AccessDenied returns failed
    denied = MagicMock()
    denied.create_time.return_value = 1000.0
    denied.terminate.side_effect = psutil.AccessDenied(999999)
    with patch("portctl.killer.psutil.Process", return_value=denied):
        status, _ = kill_process(info, force=False)
        assert status == "failed"


def test_unverifiable_process_is_never_signalled() -> None:
    info = ProcessInfo(port=3000, pid=999999, process_name="node", create_time=1000.0)
    with patch("portctl.killer.psutil.Process") as process:
        process.return_value.create_time.side_effect = psutil.AccessDenied(999999)
        assert kill_process(info, force=True)[0] == "failed"
        process.return_value.kill.assert_not_called()
        process.return_value.terminate.assert_not_called()
