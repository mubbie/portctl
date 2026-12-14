"""Isolated tests for scanner and killer using mocks only."""

from __future__ import annotations

import errno
import math
import os
import socket
import struct
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import psutil
import pytest

from portctl.killer import (
    _is_protected,
    _walk_ancestor_pids,
    is_foreign_owner,
    kill_process,
    kill_risk_reasons,
)
from portctl.scanner import (
    ProcessInfo,
    ScanAccessDenied,
    _collect_linux_proc_sockets,
    _decode_linux_proc_addr,
    _is_linux_systemd_service,
    _parse_linux_proc_net_tcp,
    _parse_macos_netstat_output,
    bind_label,
    get_process_info,
    get_process_tree,
    probe_port_in_use,
    scan_ports,
)


def test_bind_label() -> None:
    assert bind_label("127.0.0.1") == "local"
    assert bind_label("127.0.0.2") == "local"
    assert bind_label("127.0.1.1") == "local"
    assert bind_label("::1") == "local"
    assert bind_label("::1%lo0") == "local"
    assert bind_label("::ffff:127.0.0.1") == "local"
    assert bind_label("0.0.0.0") == "public"
    assert bind_label("::") == "public"
    assert bind_label("0:0:0:0:0:0:0:0") == "public"
    assert bind_label("::ffff:0.0.0.0") == "public"
    assert bind_label("10.0.0.5") == "10.0.0.5"
    assert bind_label("fe80::1%en0") == "fe80::1%en0"
    assert bind_label("") == ""
    assert bind_label("not-an-ip") == "not-an-ip"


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

    # Partial fallback when net_connections raises AccessDenied (e.g. macOS without sudo)
    ok_proc = MagicMock()
    ok_proc.pid = 101
    ok_proc.net_connections.return_value = [
        SimpleNamespace(
            status="LISTEN",
            type=socket.SOCK_STREAM,
            laddr=SimpleNamespace(ip="127.0.0.1", port=3000),
        )
    ]
    denied_proc = MagicMock()
    denied_proc.pid = 1
    denied_proc.net_connections.side_effect = psutil.AccessDenied(1)

    with (
        patch("portctl.scanner.psutil.net_connections", side_effect=psutil.AccessDenied()),
        patch("portctl.scanner.psutil.process_iter", return_value=[denied_proc, ok_proc]),
        patch("portctl.scanner._collect_macos_netstat_sockets", return_value=([], False, False)),
        patch("portctl.scanner.get_process_info", side_effect=fake_get_info),
    ):
        res_fallback = scan_ports(show_all=False)
        assert res_fallback.pids_missing is True
        assert res_fallback.sockets_incomplete is True
        assert [p.port for p in res_fallback.processes] == [3000]

    # Total access denial raises ScanAccessDenied
    with (
        patch("portctl.scanner.psutil.net_connections", side_effect=psutil.AccessDenied()),
        patch("portctl.scanner.psutil.process_iter", return_value=[denied_proc]),
    ):
        with pytest.raises(ScanAccessDenied):
            scan_ports()

    with (
        patch("portctl.scanner.psutil.net_connections", side_effect=psutil.AccessDenied()),
        patch("portctl.scanner.psutil.process_iter", side_effect=psutil.AccessDenied()),
    ):
        with pytest.raises(ScanAccessDenied):
            scan_ports()


def test_scan_ports_filtering_caching_udp_and_mid_scan_exit() -> None:
    # UDP and non-LISTEN connections are ignored; 2-tuple laddr and invalid port handled
    conns = [
        SimpleNamespace(status="LISTEN", type=socket.SOCK_STREAM, laddr=("127.0.0.1", 3000), pid=500),
        SimpleNamespace(status="LISTEN", type=socket.SOCK_STREAM, laddr=("::1", 3000), pid=500),
        SimpleNamespace(status="LISTEN", type=socket.SOCK_STREAM, laddr=("127.0.0.1", 4000), pid=501),
        SimpleNamespace(status="LISTEN", type=socket.SOCK_DGRAM, laddr=("127.0.0.1", 5353), pid=500),
        SimpleNamespace(status="TIME_WAIT", type=socket.SOCK_STREAM, laddr=("127.0.0.1", 5000), pid=500),
        SimpleNamespace(status="LISTEN", type=socket.SOCK_STREAM, laddr=("127.0.0.1", 0), pid=500),
    ]

    fake_p500 = MagicMock()
    fake_p500.name.return_value = "node"
    fake_p500.cmdline.return_value = ["node", "server.js"]
    fake_p500.cwd.return_value = None
    fake_p500.create_time.return_value = 1000.0
    fake_p500.memory_info.return_value = SimpleNamespace(rss=2048)
    fake_p500.ppid.return_value = 400
    fake_p500.status.return_value = psutil.STATUS_RUNNING
    fake_p500.username.return_value = "dev"

    # Process 501 exits mid-scan while reading cmdline
    fake_p501 = MagicMock()
    fake_p501.name.return_value = "python"
    fake_p501.cmdline.side_effect = psutil.NoSuchProcess(501)

    with (
        patch("portctl.scanner.psutil.net_connections", return_value=conns),
        patch(
            "portctl.scanner.psutil.Process",
            side_effect=lambda pid: fake_p500 if pid == 500 else fake_p501,
        ) as mock_proc,
        patch("portctl.scanner.psutil.pid_exists", return_value=True),
    ):
        # Full scan: PID 500 instantiated only ONCE despite two sockets; PID 501 skipped cleanly (no ghost!)
        res = scan_ports(show_all=True)
        assert len(res.processes) == 2
        assert {p.bind_address for p in res.processes} == {"127.0.0.1", "::1"}
        assert [c.args[0] for c in mock_proc.call_args_list].count(500) == 1

        # Targeted scan by port never touches unrelated PID 501
        mock_proc.reset_mock()
        res_targeted = scan_ports(show_all=True, ports={3000})
        assert len(res_targeted.processes) == 2
        assert all(c.args[0] == 500 for c in mock_proc.call_args_list)


def test_docker_proxy_not_marked_orphaned_and_zombie_preserved() -> None:
    docker_proc = MagicMock()
    docker_proc.name.return_value = "com.docker.backend"
    docker_proc.cmdline.return_value = ["com.docker.backend"]
    docker_proc.cwd.return_value = None
    docker_proc.create_time.return_value = 1000.0
    docker_proc.memory_info.return_value = SimpleNamespace(rss=4096)
    docker_proc.ppid.return_value = 1
    docker_proc.status.return_value = psutil.STATUS_RUNNING
    docker_proc.username.return_value = "dev"

    with patch("portctl.scanner.psutil.Process", return_value=docker_proc):
        info = get_process_info(200, 5432, "127.0.0.1")
        assert info is not None
        assert info.framework == "Docker (PostgreSQL)"
        assert info.status_label == "healthy"

    # ZombieProcess during attribute read keeps status_label="zombie" instead of dropping process
    zombie_proc = MagicMock()
    zombie_proc.name.return_value = "node"
    zombie_proc.cmdline.side_effect = psutil.ZombieProcess(201)
    zombie_proc.cwd.side_effect = psutil.ZombieProcess(201)
    zombie_proc.create_time.return_value = 1000.0
    zombie_proc.memory_info.side_effect = psutil.ZombieProcess(201)
    zombie_proc.ppid.return_value = 100
    zombie_proc.status.return_value = psutil.STATUS_ZOMBIE
    zombie_proc.username.return_value = "dev"

    with patch("portctl.scanner.psutil.Process", return_value=zombie_proc):
        zinfo = get_process_info(201, 3000, "127.0.0.1")
        assert zinfo is not None
        assert zinfo.status_label == "zombie"


def test_orphan_detection_ignores_launchd_systemd_and_setsid_daemons(monkeypatch: pytest.MonkeyPatch) -> None:
    def _make_proc(name: str, cmd: list[str], ppid: int) -> MagicMock:
        p = MagicMock()
        p.name.return_value = name
        p.cmdline.return_value = cmd
        p.cwd.return_value = None
        p.create_time.return_value = 1000.0
        p.memory_info.return_value = SimpleNamespace(rss=4096)
        p.ppid.return_value = ppid
        p.status.return_value = psutil.STATUS_RUNNING
        p.username.return_value = "dev"
        p.uids.return_value = SimpleNamespace(real=501)
        return p

    # 1. macOS launchd Homebrew redis-server and launchd-started node agent (sid == 1) -> healthy
    monkeypatch.setattr("portctl.scanner.sys.platform", "darwin")
    redis_proc = _make_proc("redis-server", ["redis-server"], ppid=1)
    with (
        patch("portctl.scanner.psutil.Process", return_value=redis_proc),
        patch("portctl.scanner._get_pgid", return_value=1766),
        patch("portctl.scanner._get_sid", return_value=1),
    ):
        info = get_process_info(1766, 6379, "127.0.0.1")
        assert info is not None
        assert info.status_label == "healthy"

    launchd_node = _make_proc("node", ["node", "server.js"], ppid=1)
    with (
        patch("portctl.scanner.psutil.Process", return_value=launchd_node),
        patch("portctl.scanner._get_pgid", return_value=2000),
        patch("portctl.scanner._get_sid", return_value=1),
    ):
        info = get_process_info(2000, 3000, "127.0.0.1")
        assert info is not None
        assert info.status_label == "healthy"

    # 2. Detached setsid() daemon (sid == pid) -> healthy
    detached_py = _make_proc("python3", ["python3", "worker.py"], ppid=1)
    with (
        patch("portctl.scanner.psutil.Process", return_value=detached_py),
        patch("portctl.scanner._get_pgid", return_value=2001),
        patch("portctl.scanner._get_sid", return_value=2001),
    ):
        info = get_process_info(2001, 8000, "127.0.0.1")
        assert info is not None
        assert info.status_label == "healthy"

    # 3. Linux systemd Type=forking .service unit (even with dead starter pgid/sid) -> healthy
    monkeypatch.setattr("portctl.scanner.sys.platform", "linux")
    systemd_py = _make_proc("python3", ["python3", "app.py"], ppid=1)
    with (
        patch("portctl.scanner.psutil.Process", return_value=systemd_py),
        patch("portctl.scanner._is_linux_systemd_service", return_value=True),
        patch("portctl.scanner._get_pgid", return_value=99999),
        patch("portctl.scanner._get_sid", return_value=99999),
        patch("portctl.scanner.psutil.pid_exists", return_value=False),
    ):
        info = get_process_info(2002, 8000, "127.0.0.1")
        assert info is not None
        assert info.status_label == "healthy"


def test_orphan_detection_flags_only_genuine_orphaned_dev_processes(monkeypatch: pytest.MonkeyPatch) -> None:
    def _make_proc(name: str, cmd: list[str], ppid: int) -> MagicMock:
        p = MagicMock()
        p.name.return_value = name
        p.cmdline.return_value = cmd
        p.cwd.return_value = None
        p.create_time.return_value = 1000.0
        p.memory_info.return_value = SimpleNamespace(rss=4096)
        p.ppid.return_value = ppid
        p.status.return_value = psutil.STATUS_RUNNING
        p.username.return_value = "dev"
        p.uids.return_value = SimpleNamespace(real=501)
        return p

    # 1. macOS orphaned python dev server (ppid=1, dead shell sid/pgid) -> orphaned
    monkeypatch.setattr("portctl.scanner.sys.platform", "darwin")
    orphan_py = _make_proc("python3.12", ["python3", "-m", "http.server", "8871"], ppid=1)
    with (
        patch("portctl.scanner.psutil.Process", return_value=orphan_py),
        patch("portctl.scanner._get_pgid", return_value=90297),
        patch("portctl.scanner._get_sid", return_value=90297),
        patch("portctl.scanner.psutil.pid_exists", side_effect=lambda p: p == 1),
    ):
        info = get_process_info(90490, 8871, "127.0.0.1")
        assert info is not None
        assert info.status_label == "orphaned"

    # 2. Non-dev daemon (redis-server) is NOT marked orphaned even if pgid/sid exited
    non_dev = _make_proc("redis-server", ["redis-server"], ppid=1)
    with (
        patch("portctl.scanner.psutil.Process", return_value=non_dev),
        patch("portctl.scanner._get_pgid", return_value=90297),
        patch("portctl.scanner._get_sid", return_value=90297),
        patch("portctl.scanner.psutil.pid_exists", return_value=False),
    ):
        info = get_process_info(90491, 6379, "127.0.0.1")
        assert info is not None
        assert info.status_label == "healthy"

    # 3. Linux dev server reparented to systemd --user subreaper with dead session -> orphaned
    monkeypatch.setattr("portctl.scanner.sys.platform", "linux")
    orphan_node = _make_proc("node", ["node", "vite"], ppid=1500)
    with (
        patch("portctl.scanner.psutil.Process", return_value=orphan_node),
        patch("portctl.scanner._is_linux_systemd_subreaper", return_value=True),
        patch("portctl.scanner._is_linux_systemd_service", return_value=False),
        patch("portctl.scanner._get_pgid", return_value=8000),
        patch("portctl.scanner._get_sid", return_value=8000),
        patch("portctl.scanner.psutil.pid_exists", side_effect=lambda p: p == 1500),
    ):
        info = get_process_info(8050, 5173, "127.0.0.1")
        assert info is not None
        assert info.status_label == "orphaned"

    # 4. _is_linux_systemd_service protects distinct .service cgroups but allows same-session/runner orphans
    with patch(
        "portctl.scanner._read_linux_cgroup_paths",
        side_effect=lambda p: (
            {"/system.slice/myapi.service"} if p == 100 else {"/user.slice/user-1000.slice/session-1.scope"}
        ),
    ):
        assert _is_linux_systemd_service(100) is True

    with patch(
        "portctl.scanner._read_linux_cgroup_paths",
        side_effect=lambda p: {"/system.slice/actions.runner.demo.service"},
    ):
        assert _is_linux_systemd_service(100) is False


def test_psutil_59_connections_fallback() -> None:
    legacy_proc = MagicMock(spec=["pid", "connections"])
    legacy_proc.pid = 777
    legacy_proc.connections.return_value = [
        SimpleNamespace(status="LISTEN", type=socket.SOCK_STREAM, laddr=("127.0.0.1", 8080)),
    ]
    fake_info = ProcessInfo(port=8080, pid=777, process_name="node", normalized_name="node")
    with (
        patch("portctl.scanner.psutil.net_connections", side_effect=psutil.AccessDenied()),
        patch("portctl.scanner.psutil.process_iter", return_value=[legacy_proc]),
        patch("portctl.scanner.get_process_info", return_value=fake_info),
    ):
        res = scan_ports(show_all=True)
        assert [p.port for p in res.processes] == [8080]
        legacy_proc.connections.assert_called_once_with(kind="tcp")


def test_macos_netstat_parser_modern_and_legacy() -> None:
    modern = "\n".join([
        "Active Internet connections (including servers)",
        (
            "Proto Recv-Q Send-Q Local Address Foreign Address (state) "
            "rxbytes txbytes rhiwat shiwat process:pid state options gencnt flags flags1 usecnt rtncnt fltrs"
        ),
        (
            "tcp4 0 0 127.0.0.1.8021 *.* LISTEN 0 0 131072 131072 "
            "launchd:1 00180 00000006 0000000000001766 00000000 00000800 1 0 000000"
        ),
        (
            "tcp6 0 0 ::1.8021 *.* LISTEN 0 0 131072 131072 "
            "launchd:1 00180 00000006 0000000000001765 00000000 00000800 1 0 000000"
        ),
        (
            "tcp4 0 0 *.5000 *.* LISTEN 0 0 131072 131072 "
            "T3 Code (Beta):29209 00100 00000106 0000000000380d44 00000001 00000800 1 0 000000"
        ),
        (
            "tcp46 0 0 *.63439 *.* LISTEN 0 0 131072 131072 "
            "Python:58325 00000 00000002 0000000000591cd8 00000000 00000800 1 0 000000"
        ),
        (
            "tcp4 0 0 127.0.0.1.51234 127.0.0.1.8021 ESTABLISHED 0 0 131072 131072 "
            "curl:42 00102 00000008 0000000000001767 00000000 00000800 1 0 000000"
        ),
    ])
    entries, parsed_table, saw_unknown = _parse_macos_netstat_output(modern)
    assert parsed_table is True
    assert saw_unknown is False
    assert [(p, pid, ip) for p, pid, ip, _ in entries] == [
        (8021, 1, "127.0.0.1"),
        (8021, 1, "::1"),
        (5000, 29209, "0.0.0.0"),
        (63439, 58325, "::"),
    ]

    filtered, _, _ = _parse_macos_netstat_output(modern, ports={8021})
    assert [(p, pid, ip) for p, pid, ip, _ in filtered] == [
        (8021, 1, "127.0.0.1"),
        (8021, 1, "::1"),
    ]

    legacy = "\n".join([
        "Active Internet connections (including servers)",
        "Proto Recv-Q Send-Q Local Address Foreign Address (state) rhiwat shiwat pid epid state options",
        "tcp4 0 0 127.0.0.1.8021 *.* LISTEN 131072 131072 1 0 0x0180 0x0006",
        "tcp6 0 0 *.7000 *.* LISTEN 131072 131072 766 0 0x0100 0x0006",
    ])
    legacy_entries, legacy_parsed, _ = _parse_macos_netstat_output(legacy)
    assert legacy_parsed is True
    assert [(p, pid, ip) for p, pid, ip, _ in legacy_entries] == [
        (8021, 1, "127.0.0.1"),
        (7000, 766, "::"),
    ]


def test_macos_partial_scan_supplements_with_netstat(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("portctl.scanner.sys.platform", "darwin")
    ok_proc = MagicMock()
    ok_proc.pid = 101
    ok_proc.net_connections.return_value = []
    denied_proc = MagicMock()
    denied_proc.pid = 1
    denied_proc.net_connections.side_effect = psutil.AccessDenied(1)

    launchd_info = ProcessInfo(
        port=8021, pid=1, process_name="launchd", normalized_name="launchd",
        bind_address="127.0.0.1", bind_scope="local", access_denied=True,
    )
    with (
        patch("portctl.scanner.psutil.net_connections", side_effect=psutil.AccessDenied()),
        patch("portctl.scanner.psutil.process_iter", return_value=[denied_proc, ok_proc]),
        patch(
            "portctl.scanner._collect_macos_netstat_sockets",
            return_value=([(8021, 1, "127.0.0.1", None)], True, False),
        ),
        patch("portctl.scanner.get_process_info", return_value=launchd_info),
    ):
        res = scan_ports(show_all=True, ports={8021})
        assert res.sockets_incomplete is False
        assert res.pids_missing is True
        assert [(p.port, p.pid) for p in res.processes] == [(8021, 1)]


def _encode_linux_proc_ip(ip: str, family: int) -> str:
    packed = socket.inet_pton(family, ip)
    if family == socket.AF_INET:
        host_order = struct.pack("=I", *struct.unpack(">I", packed))
    else:
        host_order = struct.pack("=4I", *struct.unpack(">4I", packed))
    return host_order.hex().upper()


def test_linux_proc_net_tcp_parser_and_multi_pid_shared_socket(tmp_path: Path) -> None:
    lo_v4 = _encode_linux_proc_ip("127.0.0.1", socket.AF_INET)
    any_v4 = _encode_linux_proc_ip("0.0.0.0", socket.AF_INET)
    lo_v6 = _encode_linux_proc_ip("::1", socket.AF_INET6)
    mapped_v6 = _encode_linux_proc_ip("::ffff:127.0.0.1", socket.AF_INET6)

    assert _decode_linux_proc_addr(f"{lo_v4}:1F40", socket.AF_INET) == ("127.0.0.1", 8000)
    assert _decode_linux_proc_addr(f"{lo_v6}:0BB8", socket.AF_INET6) == ("::1", 3000)
    assert _decode_linux_proc_addr(f"{mapped_v6}:0BB8", socket.AF_INET6) == ("::ffff:127.0.0.1", 3000)
    assert _decode_linux_proc_addr("bad", socket.AF_INET) is None
    assert _decode_linux_proc_addr(f"{lo_v4}:0000", socket.AF_INET) is None

    tcp_text = "\n".join([
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
        f"   0: {lo_v4}:1F40 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000 0 11111 1 0",
        f"   1: {any_v4}:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0 0 22222 1 0",
        f"   2: {lo_v4}:9C40 {lo_v4}:1F40 01 00000000:00000000 00:00000000 00000000  1000 0 33333 1 0",
    ])
    tcp6_text = "\n".join([
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode",
        (
            f"   0: {lo_v6}:0BB8 {'0' * 32}:0000 0A "
            "00000000:00000000 00:00000000 00000000 1000 0 44444 1 0"
        ),
    ])

    parsed_v4 = _parse_linux_proc_net_tcp(tcp_text, socket.AF_INET)
    assert parsed_v4 == [(8000, "127.0.0.1", "11111"), (22, "0.0.0.0", "22222")]
    assert _parse_linux_proc_net_tcp(tcp_text, socket.AF_INET, ports={8000}) == [(8000, "127.0.0.1", "11111")]

    # Build a synthetic procfs where parent (1000) and forked child (1001) share inode 11111,
    # pid 2000 holds IPv6 inode 44444, and root inode 22222 has no readable fd entry.
    net_dir = tmp_path / "net"
    net_dir.mkdir()
    (net_dir / "tcp").write_text(tcp_text, encoding="utf-8")
    (net_dir / "tcp6").write_text(tcp6_text, encoding="utf-8")
    for pid_dir in ("1000", "1001", "2000", "1"):
        (tmp_path / pid_dir / "fd").mkdir(parents=True)

    fake_fds: dict[str, list[SimpleNamespace]] = {
        os.path.join(str(tmp_path), "1000", "fd"): [
            SimpleNamespace(path="/fake/1000/fd/3"),
            SimpleNamespace(path="/fake/1000/fd/4"),
        ],
        os.path.join(str(tmp_path), "1001", "fd"): [SimpleNamespace(path="/fake/1001/fd/3")],
        os.path.join(str(tmp_path), "2000", "fd"): [SimpleNamespace(path="/fake/2000/fd/5")],
    }
    fake_links: dict[str, str] = {
        "/fake/1000/fd/3": "socket:[11111]",
        "/fake/1000/fd/4": "socket:[11111]",  # duplicate fd in same PID deduplicated
        "/fake/1001/fd/3": "socket:[11111]",
        "/fake/2000/fd/5": "socket:[44444]",
    }

    class _FakeScanDir:
        def __init__(self, items: list[SimpleNamespace]) -> None:
            self._items = items

        def __enter__(self) -> list[SimpleNamespace]:
            return self._items

        def __exit__(self, *args: object) -> None:
            return None

    def _fake_scandir(path: str) -> _FakeScanDir:
        if path == os.path.join(str(tmp_path), "1", "fd"):
            raise PermissionError("root fd denied")
        return _FakeScanDir(fake_fds.get(path, []))

    with (
        patch("portctl.scanner.os.scandir", side_effect=_fake_scandir),
        patch("portctl.scanner.os.readlink", side_effect=lambda p: fake_links[p]),
    ):
        res_all = _collect_linux_proc_sockets(procfs=str(tmp_path))
        assert res_all is not None
        entries, pids_missing, sockets_incomplete = res_all
        assert pids_missing is True
        assert sockets_incomplete is False
        assert [(p, pid, ip) for p, pid, ip, _ in entries] == [
            (8000, 1000, "127.0.0.1"),
            (8000, 1001, "127.0.0.1"),
            (22, 0, "0.0.0.0"),
            (3000, 2000, "::1"),
        ]

        # Targeted scan for port 8000 returns both parent and child with pids_missing=False
        res_8000 = _collect_linux_proc_sockets(ports={8000}, procfs=str(tmp_path))
        assert res_8000 is not None
        entries_8000, missing_8000, _ = res_8000
        assert missing_8000 is False
        assert [(p, pid, ip) for p, pid, ip, _ in entries_8000] == [
            (8000, 1000, "127.0.0.1"),
            (8000, 1001, "127.0.0.1"),
        ]

    # Missing /proc/net/tcp cleanly returns None to allow psutil fallback
    assert _collect_linux_proc_sockets(procfs=str(tmp_path / "missing")) is None


def test_probe_port_in_use_posix_and_windows_semantics(monkeypatch: pytest.MonkeyPatch) -> None:
    # POSIX: sets SO_REUSEADDR, returns True on EADDRINUSE
    monkeypatch.setattr("portctl.scanner.sys.platform", "darwin")
    fake_sock = MagicMock()
    fake_sock.bind.side_effect = OSError(errno.EADDRINUSE, "Address already in use")
    with patch("portctl.scanner.socket.socket", return_value=fake_sock):
        assert probe_port_in_use(8021) is True
        fake_sock.setsockopt.assert_any_call(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    # POSIX: EACCES on privileged port falls back to loopback connect()
    eacces_sock = MagicMock()
    eacces_sock.bind.side_effect = OSError(errno.EACCES, "Permission denied")
    with (
        patch("portctl.scanner.socket.socket", return_value=eacces_sock),
        patch("portctl.scanner._probe_connect_loopback", return_value=True) as mock_connect,
    ):
        assert probe_port_in_use(80) is True
        mock_connect.assert_called_once_with(80)

    # Windows: must NOT set SO_REUSEADDR, returns True on WSAEACCES (10013)
    monkeypatch.setattr("portctl.scanner.sys.platform", "win32")
    win_sock = MagicMock()
    win_sock.bind.side_effect = OSError(10013, "WSAEACCES")
    with patch("portctl.scanner.socket.socket", return_value=win_sock):
        assert probe_port_in_use(8080) is True
        for call in win_sock.setsockopt.call_args_list:
            assert call.args[:2] != (socket.SOL_SOCKET, socket.SO_REUSEADDR)


def test_get_process_tree_guards() -> None:
    assert get_process_tree(0) == []
    assert get_process_tree(-1) == []

    # Cycle protection
    p1 = MagicMock()
    p1.name.return_value = "a"
    p1.ppid.return_value = 2
    p1.create_time.return_value = 200.0
    p2 = MagicMock()
    p2.name.return_value = "b"
    p2.ppid.return_value = 1
    p2.create_time.return_value = 100.0

    with patch("portctl.scanner.psutil.Process", side_effect=lambda pid: p1 if pid == 1 else p2):
        assert get_process_tree(1, max_depth=10) == [(1, "a"), (2, "b")]

    # Reused parent PID with newer create_time stops walk (Windows stale ppid protection)
    child = MagicMock()
    child.name.return_value = "python"
    child.ppid.return_value = 500
    child.create_time.return_value = 1000.0
    reused = MagicMock()
    reused.name.return_value = "node"
    reused.ppid.return_value = 1
    reused.create_time.return_value = 2000.0
    with patch("portctl.scanner.psutil.Process", side_effect=lambda pid: child if pid == 400 else reused):
        assert get_process_tree(400) == [(400, "python")]


def test_kill_process_unknown_access_denied_and_basic_guards(monkeypatch: pytest.MonkeyPatch) -> None:
    # Negative PID -> not_found; PID 0 unknown owner -> permission_denied (Linux /proc/net/tcp)
    assert kill_process(ProcessInfo(port=3000, pid=-1, process_name="node"))[0] == "not_found"

    monkeypatch.setattr("portctl.killer.sys.platform", "linux")
    status_p0, msg_p0 = kill_process(ProcessInfo(port=80, pid=0, process_name="[unknown]"))
    assert status_p0 == "permission_denied"
    assert "cannot inspect" in msg_p0

    # [access denied] with missing create_time returns permission_denied (not failed)
    status_ad, msg_ad = kill_process(
        ProcessInfo(port=80, pid=42, process_name="[access denied]", create_time=None, access_denied=True)
    )
    assert status_ad == "permission_denied"
    assert "permission denied" in msg_ad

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


def test_kill_process_signals_races_and_already_gone() -> None:
    info = ProcessInfo(port=3000, pid=999999, process_name="node", create_time=1000.0)

    # Recycled PID guard returns already_gone (never signals recycled PID)
    recycled = MagicMock()
    recycled.create_time.return_value = 1000.1
    with patch("portctl.killer.psutil.Process", return_value=recycled):
        status, msg = kill_process(info)
        assert status == "already_gone"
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

    # Process disappearing after scan at every NoSuchProcess point returns already_gone (not not_found)
    with patch("portctl.killer.psutil.Process", side_effect=psutil.NoSuchProcess(999999)):
        assert kill_process(info)[0] == "already_gone"

    gone_ctime = MagicMock()
    gone_ctime.create_time.side_effect = psutil.NoSuchProcess(999999)
    with patch("portctl.killer.psutil.Process", return_value=gone_ctime):
        assert kill_process(info)[0] == "already_gone"

    gone_name = MagicMock()
    gone_name.create_time.return_value = 1000.0
    gone_name.name.side_effect = psutil.NoSuchProcess(999999)
    with patch("portctl.killer.psutil.Process", return_value=gone_name):
        assert kill_process(info)[0] == "already_gone"

    gone_term = MagicMock()
    gone_term.create_time.return_value = 1000.0
    gone_term.name.return_value = "node"
    gone_term.terminate.side_effect = psutil.NoSuchProcess(999999)
    with patch("portctl.killer.psutil.Process", return_value=gone_term):
        assert kill_process(info, force=False)[0] == "already_gone"

    gone_kill = MagicMock()
    gone_kill.create_time.return_value = 1000.0
    gone_kill.name.return_value = "node"
    gone_kill.kill.side_effect = psutil.NoSuchProcess(999999)
    with patch("portctl.killer.psutil.Process", return_value=gone_kill):
        assert kill_process(info, force=True)[0] == "already_gone"

    # AccessDenied returns permission_denied
    denied = MagicMock()
    denied.create_time.return_value = 1000.0
    denied.terminate.side_effect = psutil.AccessDenied(999999)
    with patch("portctl.killer.psutil.Process", return_value=denied):
        status, _ = kill_process(info, force=False)
        assert status == "permission_denied"


def test_unverifiable_process_is_never_signalled() -> None:
    # Missing or non-finite create_time refuses to signal even with force=True
    for bad_ctime in (None, math.nan, math.inf):
        missing = ProcessInfo(port=3000, pid=999999, process_name="node", create_time=bad_ctime)
        with patch("portctl.killer.psutil.Process") as process:
            status, msg = kill_process(missing, force=True)
            assert status == "failed"
            assert "identity" in msg
            process.assert_not_called()

    info = ProcessInfo(port=3000, pid=999999, process_name="node", create_time=1000.0)
    with patch("portctl.killer.psutil.Process") as process:
        process.return_value.create_time.side_effect = psutil.AccessDenied(999999)
        assert kill_process(info, force=True)[0] == "permission_denied"
        process.return_value.kill.assert_not_called()
        process.return_value.terminate.assert_not_called()


def test_protected_process_lists_are_per_platform(monkeypatch: pytest.MonkeyPatch) -> None:
    # macOS: Windows-only names like registry/services/system/explorer/svchost must NOT block kills
    monkeypatch.setattr("portctl.killer.sys.platform", "darwin")
    for name in ("registry", "services", "system", "explorer", "svchost", "systemd"):
        assert _is_protected(name) is False
    for name in ("launchd", "WindowServer", "mDNSResponder", "sshd"):
        assert _is_protected(name) is True

    # Linux: Windows and macOS names must NOT block kills
    monkeypatch.setattr("portctl.killer.sys.platform", "linux")
    for name in ("registry", "services", "system", "explorer", "svchost", "launchd", "windowserver"):
        assert _is_protected(name) is False
    for name in ("systemd", "init", "sshd", "dbus-daemon"):
        assert _is_protected(name) is True

    # Windows: Windows OS names ARE protected; macOS/Linux names are not
    monkeypatch.setattr("portctl.killer.sys.platform", "win32")
    for name in ("registry", "services.exe", "System", "explorer.exe", "svchost.exe", "LSASS.EXE"):
        assert _is_protected(name) is True
    for name in ("launchd", "systemd"):
        assert _is_protected(name) is False


def test_ancestor_protection_and_windows_reused_ppid_safety(monkeypatch: pytest.MonkeyPatch) -> None:
    # Parent shell and deeper ancestor processes are refused even with force=True or dry_run=True
    parent_info = ProcessInfo(port=3000, pid=os.getppid(), process_name="zsh", create_time=1000.0)
    status, msg = kill_process(parent_info, force=True)
    assert status == "skipped"
    assert "ancestor" in msg

    with patch("portctl.killer._get_ancestor_pids", return_value={44444, 1}):
        anc = ProcessInfo(port=3773, pid=44444, process_name="tmux", create_time=1000.0)
        assert kill_process(anc, dry_run=True)[0] == "skipped"
        assert kill_process(anc, force=True)[0] == "skipped"

    # Protected PID 1 (POSIX) refused even with unknown name
    monkeypatch.setattr("portctl.killer.sys.platform", "darwin")
    p1 = ProcessInfo(port=8021, pid=1, process_name="unknown", create_time=1.0)
    assert kill_process(p1, force=True)[0] == "skipped"

    # Windows: _walk_ancestor_pids rejects a reused PID whose create_time is newer than child's
    monkeypatch.setattr("portctl.killer.sys.platform", "win32")
    reused_dev = MagicMock()
    reused_dev.pid = 5000
    reused_dev.create_time.return_value = 2000.0
    self_proc = MagicMock()
    self_proc.pid = 6000
    self_proc.create_time.return_value = 1000.0
    self_proc.parent.return_value = reused_dev
    assert _walk_ancestor_pids(self_proc) == set()

    # Valid older Windows parent IS included
    real_parent = MagicMock()
    real_parent.pid = 5000
    real_parent.create_time.return_value = 500.0
    real_parent.parent.return_value = None
    self_proc.parent.return_value = real_parent
    assert _walk_ancestor_pids(self_proc) == {5000}

    # On Windows, a target sharing os.getppid() is NOT falsely refused when _get_ancestor_pids() excludes it
    reused_target = ProcessInfo(port=3000, pid=os.getppid(), process_name="node.exe", create_time=2000.0)
    with patch("portctl.killer._get_ancestor_pids", return_value=set()):
        assert kill_process(reused_target, dry_run=True)[0] == "dry_run"


def test_live_protected_check_zombies_and_escalation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("portctl.killer.sys.platform", "darwin")
    stale = ProcessInfo(port=22, pid=88888, process_name="node", create_time=1000.0)

    # Stale scan name caught by live proc.name() protected check
    live_sshd = MagicMock()
    live_sshd.create_time.return_value = 1000.0
    live_sshd.name.return_value = "sshd"
    with patch("portctl.killer.psutil.Process", return_value=live_sshd):
        status, msg = kill_process(stale, force=True)
        assert status == "skipped"
        assert "protected" in msg
        live_sshd.kill.assert_not_called()

    # Zombie process skipped immediately without signalling or waiting
    zombie = MagicMock()
    zombie.create_time.return_value = 1000.0
    zombie.name.return_value = "node"
    zombie.status.return_value = psutil.STATUS_ZOMBIE
    zombie.ppid.return_value = 1234
    with patch("portctl.killer.psutil.Process", return_value=zombie):
        status, msg = kill_process(stale)
        assert status == "skipped"
        assert "zombie" in msg
        assert "1234" in msg
        zombie.terminate.assert_not_called()
        zombie.wait.assert_not_called()

    # Escalation: SIGTERM times out -> re-verifies create_time -> SIGKILL succeeds
    stubborn = MagicMock()
    stubborn.create_time.return_value = 1000.0
    stubborn.name.return_value = "node"
    stubborn.status.return_value = psutil.STATUS_RUNNING
    stubborn.wait.side_effect = [psutil.TimeoutExpired(1.0), None]
    with patch("portctl.killer.psutil.Process", return_value=stubborn):
        status, msg = kill_process(stale, timeout=1.0, escalate=True)
        assert status == "killed"
        assert "Escalated" in msg
        stubborn.terminate.assert_called_once()
        stubborn.kill.assert_called_once()

    # Escalation with PID reuse during SIGTERM wait MUST NOT send SIGKILL; returns already_gone
    recycled_mid_wait = MagicMock()
    recycled_mid_wait.create_time.side_effect = [1000.0, 2000.0]
    recycled_mid_wait.name.return_value = "node"
    recycled_mid_wait.status.return_value = psutil.STATUS_RUNNING
    recycled_mid_wait.wait.side_effect = psutil.TimeoutExpired(1.0)
    with patch("portctl.killer.psutil.Process", return_value=recycled_mid_wait):
        status, msg = kill_process(stale, timeout=1.0, escalate=True)
        assert status == "already_gone"
        assert "recycled" in msg
        recycled_mid_wait.terminate.assert_called_once()
        recycled_mid_wait.kill.assert_not_called()

    # Escalation where target exits just before SIGKILL re-check returns already_gone
    exited_mid_wait = MagicMock()
    exited_mid_wait.create_time.side_effect = [1000.0, psutil.NoSuchProcess(88888)]
    exited_mid_wait.name.return_value = "node"
    exited_mid_wait.status.return_value = psutil.STATUS_RUNNING
    exited_mid_wait.wait.side_effect = psutil.TimeoutExpired(1.0)
    with patch("portctl.killer.psutil.Process", return_value=exited_mid_wait):
        status, _ = kill_process(stale, timeout=1.0, escalate=True)
        assert status == "already_gone"
        exited_mid_wait.kill.assert_not_called()

    # Process turning zombie after SIGTERM returns killed without futile SIGKILL
    turned_zombie = MagicMock()
    turned_zombie.create_time.return_value = 1000.0
    turned_zombie.name.return_value = "node"
    turned_zombie.status.side_effect = [psutil.STATUS_RUNNING, psutil.STATUS_ZOMBIE]
    turned_zombie.wait.side_effect = psutil.TimeoutExpired(1.0)
    with patch("portctl.killer.psutil.Process", return_value=turned_zombie):
        status, msg = kill_process(stale, timeout=1.0, escalate=True)
        assert status == "killed"
        assert "zombie" in msg
        turned_zombie.kill.assert_not_called()

    # Invalid timeout rejected
    for bad_timeout in (0, -2.0, float("nan")):
        with pytest.raises(ValueError):
            kill_process(stale, timeout=bad_timeout)


def test_foreign_owner_uses_numeric_uids_and_ignores_spoofed_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("portctl.killer.sys.platform", "linux")
    monkeypatch.setenv("LOGNAME", "root")
    monkeypatch.setenv("USER", "root")

    # Non-root UID 501 targeting UID 0 is foreign even when LOGNAME/USER are spoofed to root
    with patch("portctl.killer.os.geteuid", return_value=501, create=True):
        assert is_foreign_owner("root", uid=0) is True
        assert is_foreign_owner("root") is True
        assert is_foreign_owner(None, uid=501) is False

    # Under sudo (euid=0, SUDO_UID=501), UID 0 is foreign and UID 501 is own process despite USER=root
    monkeypatch.setenv("SUDO_UID", "501")
    monkeypatch.delenv("SUDO_USER", raising=False)
    with patch("portctl.killer.os.geteuid", return_value=0, create=True):
        assert is_foreign_owner("root", uid=0) is True
        assert is_foreign_owner(None, uid=501) is False

    # Non-root POSIX fails fast on foreign UID without signalling
    foreign = MagicMock()
    foreign.create_time.return_value = 1000.0
    foreign.name.return_value = "nginx"
    foreign.status.return_value = psutil.STATUS_RUNNING
    foreign.uids.return_value = SimpleNamespace(real=0, effective=0, saved=0)
    foreign.username.return_value = "root"
    foreign_info = ProcessInfo(port=80, pid=88889, process_name="nginx", create_time=1000.0, user="root", uid=0)
    with (
        patch("portctl.killer.psutil.Process", return_value=foreign),
        patch("portctl.killer.os.geteuid", return_value=501, create=True),
    ):
        status, msg = kill_process(foreign_info)
        assert status == "permission_denied"
        assert "owned by root" in msg
        foreign.terminate.assert_not_called()

    # Risk assessment flags container proxies and foreign owners
    docker_info = ProcessInfo(port=5432, pid=700, process_name="com.docker.backend", user="alice", uid=501)
    with patch("portctl.killer.os.geteuid", return_value=501, create=True):
        reasons = kill_risk_reasons(docker_info)
        assert any("container proxy" in r for r in reasons)
        assert not any("owned by" in r for r in reasons)

    root_info = ProcessInfo(port=80, pid=701, process_name="nginx", user="root", uid=0)
    with patch("portctl.killer.os.geteuid", return_value=501, create=True):
        reasons = kill_risk_reasons(root_info)
        assert any("owned by root" in r for r in reasons)

    # Windows: uses psutil current-process username (never USERNAME env) and compares domains
    monkeypatch.setattr("portctl.killer.sys.platform", "win32")
    monkeypatch.setenv("USERNAME", "SYSTEM")
    with patch("portctl.killer._get_current_process_username", return_value="DESKTOP-PC\\mubbie"):
        assert is_foreign_owner("NT AUTHORITY\\SYSTEM") is True
        assert is_foreign_owner("CORP\\mubbie") is True
        assert is_foreign_owner("DESKTOP-PC\\Mubbie") is False
