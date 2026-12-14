"""Port scanning and process enrichment using psutil."""

from __future__ import annotations

import errno
import ipaddress
import os
import socket
import struct
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

import psutil

from portctl.classifier import is_dev_process
from portctl.frameworks import (
    detect_framework,
    find_project_root,
    is_docker_process,
    is_known_runtime,
    project_name_from_root,
)
from portctl.utils import normalize_process_name


@dataclass
class ProcessInfo:
    """All known info about a process listening on a port."""

    port: int
    pid: int
    process_name: Optional[str] = None
    normalized_name: Optional[str] = None
    cmdline: Optional[list[str]] = None
    cwd: Optional[str] = None
    project_name: Optional[str] = None
    project_root: Optional[Path] = None
    framework: Optional[str] = None
    bind_address: str = ""
    bind_scope: str = ""
    uptime_seconds: float = 0
    memory_bytes: int = 0
    ppid: Optional[int] = None
    status_label: str = "healthy"
    user: Optional[str] = None
    uid: Optional[int] = None
    create_time: Optional[float] = None
    access_denied: bool = False


@dataclass
class _PidSnapshot:
    """Cached process metadata shared across multiple sockets of the same PID."""

    pid: int
    process_name: Optional[str]
    normalized_name: Optional[str]
    cmdline: Optional[list[str]]
    cwd: Optional[str]
    project_root: Optional[Path]
    project_name: Optional[str]
    framework: Optional[str]
    is_docker: bool
    uptime_seconds: float
    memory_bytes: int
    ppid: Optional[int]
    status_label: str
    user: Optional[str]
    uid: Optional[int]
    create_time: Optional[float]
    access_denied: bool = False


def bind_label(ip: str) -> str:
    """Classify a bind address: 'local' for loopback, 'public' for wildcard, or the raw IP."""
    if not ip:
        return ""
    raw = ip.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return ip
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if addr.is_loopback:
        return "local"
    if addr.is_unspecified:
        return "public"
    return ip


def _read_proc_attr(proc: psutil.Process, attr: str) -> tuple[Any, str]:
    """Read a psutil.Process attribute, distinguishing gone vs zombie vs access denied."""
    try:
        val = getattr(proc, attr)
        return (val() if callable(val) else val, "ok")
    except psutil.ZombieProcess:
        return (None, "zombie")
    except psutil.NoSuchProcess:
        return (None, "gone")
    except psutil.AccessDenied:
        return (None, "denied")
    except OSError:
        return (None, "error")


def _pid_exists_cached(pid: int, cache: Optional[dict[int, bool]]) -> bool:
    if cache is None:
        return bool(psutil.pid_exists(pid))
    cached = cache.get(pid)
    if cached is None:
        cached = bool(psutil.pid_exists(pid))
        cache[pid] = cached
    return cached


def _get_pgid(pid: int) -> Optional[int]:
    """Return the POSIX process group ID for *pid*, or None if unavailable."""
    getpgid = getattr(os, "getpgid", None)
    if getpgid is None or sys.platform == "win32":
        return None
    try:
        pgid = getpgid(pid)
        return int(pgid) if isinstance(pgid, int) else None
    except OSError:
        return None


def _get_sid(pid: int) -> Optional[int]:
    """Return the POSIX session ID for *pid*, or None if unavailable."""
    getsid = getattr(os, "getsid", None)
    if getsid is None or sys.platform == "win32":
        return None
    try:
        sid = getsid(pid)
        return int(sid) if isinstance(sid, int) else None
    except OSError:
        return None


def _read_linux_cgroup_paths(pid: int | str) -> set[str]:
    """Read cgroup paths from /proc/<pid>/cgroup on Linux."""
    try:
        content = Path(f"/proc/{pid}/cgroup").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return set()
    paths: set[str] = set()
    for line in content.splitlines():
        parts = line.split(":", 2)
        if len(parts) < 3:
            continue
        cg_path = parts[2].strip()
        if cg_path:
            paths.add(cg_path)
    return paths


def _is_linux_systemd_service(pid: int) -> bool:
    """Return True on Linux if *pid* runs in a systemd .service/system.slice distinct from portctl's own."""
    if not sys.platform.startswith("linux"):
        return False
    target_paths = _read_linux_cgroup_paths(pid)
    if not target_paths:
        return False
    self_paths = _read_linux_cgroup_paths("self")
    for cg_path in target_paths:
        if cg_path in self_paths:
            continue
        if "/system.slice/" in cg_path or cg_path.endswith(".service"):
            return True
    return False


def _is_linux_systemd_subreaper(ppid: int, cache: Optional[dict[int, bool]] = None) -> bool:
    """Return True on Linux if *ppid* is a user systemd instance acting as a subreaper."""
    if not sys.platform.startswith("linux") or ppid <= 1:
        return False
    if cache is not None and ppid in cache:
        return cache[ppid]
    is_systemd = False
    if isinstance(psutil.Process, type):
        try:
            name = psutil.Process(ppid).name()
            is_systemd = isinstance(name, str) and normalize_process_name(name) == "systemd"
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            is_systemd = False
    if cache is not None:
        cache[ppid] = is_systemd
    return is_systemd


def _is_orphaned_dev_process(
    pid: int,
    ppid: Optional[int],
    norm_name: Optional[str],
    framework: Optional[str],
    docker_proc: bool,
    pid_exists_cache: Optional[dict[int, bool]] = None,
    systemd_parent_cache: Optional[dict[int, bool]] = None,
) -> bool:
    """Conservatively classify a POSIX dev process as orphaned only on positive evidence.

    Never marks a process orphaned merely for having ppid == 1 (which includes macOS
    launchd/Homebrew agents and Linux systemd services). Requires ALL of:
    1. POSIX platform, non-Docker, and a known dev runtime or detected dev framework.
    2. Reparented (ppid == 1, Linux systemd --user subreaper, or missing parent PID).
    3. Not running inside a Linux systemd .service cgroup.
    4. Not in session 1 (launchd/init) and not its own session leader (setsid/systemd).
    5. Its original session leader or process-group leader (> 1, != pid) has exited.
    """
    if sys.platform == "win32" or docker_proc or ppid is None or ppid <= 0:
        return False
    if framework is None and not is_known_runtime(norm_name):
        return False

    reparented = (
        ppid == 1
        or _is_linux_systemd_subreaper(ppid, systemd_parent_cache)
        or not _pid_exists_cached(ppid, pid_exists_cache)
    )
    if not reparented:
        return False

    if _is_linux_systemd_service(pid):
        return False

    pgid = _get_pgid(pid)
    sid = _get_sid(pid)
    if pgid is None or sid is None:
        return False

    # Exclude launchd jobs (sid == 1) and intentionally detached / service sessions (sid == pid)
    if sid == 1 or sid == pid:
        return False

    dead_session = sid > 1 and not _pid_exists_cached(sid, pid_exists_cache)
    dead_pgrp = pgid > 1 and pgid != pid and not _pid_exists_cached(pgid, pid_exists_cache)
    return dead_session or dead_pgrp


def _read_pid_snapshot(
    pid: int,
    proc: Optional[psutil.Process] = None,
    pid_exists_cache: Optional[dict[int, bool]] = None,
    systemd_parent_cache: Optional[dict[int, bool]] = None,
) -> Optional[_PidSnapshot]:
    """Collect process metadata for *pid* using oneshot() batching.

    Returns None if the process exited mid-scan.
    """
    if pid == 0:
        return _PidSnapshot(
            pid=0,
            process_name="[unknown]",
            normalized_name=None,
            cmdline=None,
            cwd=None,
            project_root=None,
            project_name=None,
            framework=None,
            is_docker=False,
            uptime_seconds=0.0,
            memory_bytes=0,
            ppid=None,
            status_label="healthy",
            user=None,
            uid=None,
            create_time=None,
            access_denied=True,
        )

    if proc is None:
        try:
            proc = psutil.Process(pid)
        except psutil.ZombieProcess:
            return _PidSnapshot(
                pid=pid,
                process_name=None,
                normalized_name=None,
                cmdline=None,
                cwd=None,
                project_root=None,
                project_name=None,
                framework=None,
                is_docker=False,
                uptime_seconds=0.0,
                memory_bytes=0,
                ppid=None,
                status_label="zombie",
                user=None,
                uid=None,
                create_time=None,
            )
        except psutil.NoSuchProcess:
            return None
        except psutil.AccessDenied:
            return _PidSnapshot(
                pid=pid,
                process_name="[access denied]",
                normalized_name=None,
                cmdline=None,
                cwd=None,
                project_root=None,
                project_name=None,
                framework=None,
                is_docker=False,
                uptime_seconds=0.0,
                memory_bytes=0,
                ppid=None,
                status_label="healthy",
                user=None,
                uid=None,
                create_time=None,
                access_denied=True,
            )

    saw_zombie = False
    saw_denied = False
    values: dict[str, Any] = {}

    attrs: tuple[str, ...] = (
        "name", "cmdline", "cwd", "create_time", "memory_info", "ppid", "status", "username",
    )
    if sys.platform != "win32":
        attrs = (*attrs, "uids")

    with proc.oneshot():
        for attr in attrs:
            val, state = _read_proc_attr(proc, attr)
            if state == "gone":
                return None
            if state == "zombie":
                saw_zombie = True
            elif state == "denied":
                saw_denied = True
            values[attr] = val

    name: Optional[str] = values["name"]
    if name is None and saw_denied:
        name = "[access denied]"
    cmdline: Optional[list[str]] = values["cmdline"]
    cwd: Optional[str] = values["cwd"]
    create_time: Optional[float] = values["create_time"]
    memory_info = values["memory_info"]
    ppid: Optional[int] = values["ppid"]
    proc_status = values["status"]
    username: Optional[str] = values["username"]
    uids_val = values.get("uids")
    real_uid = getattr(uids_val, "real", None) if uids_val is not None else None
    uid: Optional[int] = real_uid if isinstance(real_uid, int) else None

    memory_bytes = memory_info.rss if memory_info else 0
    uptime = max(0.0, time.time() - create_time) if create_time else 0.0

    project_root = find_project_root(cwd)
    project_name = project_name_from_root(project_root)
    docker_proc = is_docker_process(name)
    framework = None if docker_proc else detect_framework(cmdline, name, project_root, port=None)

    norm_name = normalize_process_name(name) if name and name not in ("[unknown]", "[access denied]") else None

    status_label = "healthy"
    if saw_zombie or (proc_status and proc_status == psutil.STATUS_ZOMBIE):
        status_label = "zombie"
    elif _is_orphaned_dev_process(
        pid=pid,
        ppid=ppid,
        norm_name=norm_name,
        framework=framework,
        docker_proc=docker_proc,
        pid_exists_cache=pid_exists_cache,
        systemd_parent_cache=systemd_parent_cache,
    ):
        status_label = "orphaned"

    return _PidSnapshot(
        pid=pid,
        process_name=name,
        normalized_name=norm_name,
        cmdline=cmdline,
        cwd=cwd,
        project_root=project_root,
        project_name=project_name,
        framework=framework,
        is_docker=docker_proc,
        uptime_seconds=uptime,
        memory_bytes=memory_bytes,
        ppid=ppid,
        status_label=status_label,
        user=username,
        uid=uid,
        create_time=create_time,
        access_denied=saw_denied,
    )


def _snapshot_to_process_info(snapshot: _PidSnapshot, port: int, bind_ip: str) -> ProcessInfo:
    framework = (
        detect_framework(snapshot.cmdline, snapshot.process_name, snapshot.project_root, port=port)
        if snapshot.is_docker
        else snapshot.framework
    )
    return ProcessInfo(
        port=port,
        pid=snapshot.pid,
        process_name=snapshot.process_name,
        normalized_name=snapshot.normalized_name,
        cmdline=snapshot.cmdline,
        cwd=snapshot.cwd,
        project_name=snapshot.project_name,
        project_root=snapshot.project_root,
        framework=framework,
        bind_address=bind_ip,
        bind_scope=bind_label(bind_ip),
        uptime_seconds=snapshot.uptime_seconds,
        memory_bytes=snapshot.memory_bytes,
        ppid=snapshot.ppid,
        status_label=snapshot.status_label,
        user=snapshot.user,
        uid=snapshot.uid,
        create_time=snapshot.create_time,
        access_denied=snapshot.access_denied,
    )


def get_process_info(pid: int, port: int, bind_ip: str) -> Optional[ProcessInfo]:
    """Build a ProcessInfo for a given PID and port."""
    snapshot = _read_pid_snapshot(pid)
    if snapshot is None:
        return None
    return _snapshot_to_process_info(snapshot, port, bind_ip)


_DEFAULT_GET_PROCESS_INFO = get_process_info
_DEFAULT_NET_CONNECTIONS = psutil.net_connections


class ScanAccessDenied(Exception):
    """Raised when the OS denies access to enumerate network connections."""
    pass


@dataclass
class ScanResult:
    """Result of a port scan, including metadata about the scan itself."""
    processes: list[ProcessInfo]
    pids_missing: bool = False
    sockets_incomplete: bool = False


def _proc_net_connections(proc: psutil.Process, kind: str = "tcp") -> list[Any]:
    """Call proc.net_connections (psutil >= 6) or proc.connections (psutil 5.9)."""
    fn = getattr(proc, "net_connections", None) or proc.connections
    return list(fn(kind=kind))


def _extract_laddr(conn: Any) -> Optional[tuple[str, int]]:
    laddr = getattr(conn, "laddr", None)
    if not laddr:
        return None
    if hasattr(laddr, "ip") and hasattr(laddr, "port"):
        ip, port = laddr.ip, laddr.port
    elif isinstance(laddr, tuple) and len(laddr) >= 2:
        ip, port = laddr[0], laddr[1]
    else:
        return None
    if not isinstance(port, int) or not (1 <= port <= 65535):
        return None
    return (str(ip), port)


def _is_tcp_listening(conn: Any) -> bool:
    if getattr(conn, "status", None) != psutil.CONN_LISTEN:
        return False
    sock_type = getattr(conn, "type", socket.SOCK_STREAM)
    return sock_type == socket.SOCK_STREAM


def _port_matches(
    port: int,
    ports: Optional[set[int]],
    port_range: Optional[tuple[int, int]],
) -> bool:
    if ports is not None and port not in ports:
        return False
    if port_range is not None and not (port_range[0] <= port <= port_range[1]):
        return False
    return True


def _parse_macos_netstat_local_addr(proto: str, local_addr: str) -> Optional[tuple[str, int]]:
    """Parse macOS netstat local address like '127.0.0.1.8021', '::1.8021', or '*.5000'."""
    if "." not in local_addr:
        return None
    host_part, port_str = local_addr.rsplit(".", 1)
    if not port_str.isascii() or not port_str.isdigit():
        return None
    port = int(port_str)
    if not (1 <= port <= 65535):
        return None
    if host_part == "*":
        bind_ip = "0.0.0.0" if proto == "tcp4" else "::"
    else:
        bind_ip = host_part
    return (bind_ip, port)


def _parse_macos_netstat_output(
    output: str,
    ports: Optional[set[int]] = None,
    port_range: Optional[tuple[int, int]] = None,
) -> tuple[list[tuple[int, int, str, Optional[psutil.Process]]], bool, bool]:
    """Parse `netstat -anv -p tcp` output on macOS.

    Supports both modern macOS (`process:pid`, including spaces in process names)
    and older macOS (`pid` column). Returns (entries, parsed_table, saw_unknown_pid).
    """
    entries: list[tuple[int, int, str, Optional[psutil.Process]]] = []
    parsed_table = False
    saw_unknown_pid = False
    mode: Optional[str] = None
    num_before_proc = 0
    num_after_proc = 0
    pid_offset = 0

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if not parsed_table:
            cols = line.split()
            if len(cols) >= 8 and cols[0] == "Proto" and "(state)" in cols:
                state_idx = cols.index("(state)")
                if "process:pid" in cols:
                    proc_idx = cols.index("process:pid")
                    mode = "process_pid"
                    num_before_proc = proc_idx - state_idx - 1
                    num_after_proc = len(cols) - 1 - proc_idx
                    parsed_table = True
                elif "pid" in cols:
                    mode = "pid"
                    pid_offset = cols.index("pid") - state_idx
                    parsed_table = True
            continue

        tokens = line.split()
        if len(tokens) < 6:
            continue
        proto = tokens[0]
        if not proto.startswith("tcp"):
            continue
        if tokens[5] != "LISTEN":
            continue

        parsed_addr = _parse_macos_netstat_local_addr(proto, tokens[3])
        if parsed_addr is None:
            continue
        bind_ip, port = parsed_addr
        if not _port_matches(port, ports, port_range):
            continue

        pid = 0
        if mode == "process_pid":
            start_idx = 6 + num_before_proc
            end_idx = len(tokens) - num_after_proc
            if start_idx < end_idx:
                proc_token = tokens[end_idx - 1]
                if ":" in proc_token:
                    pid_str = proc_token.rsplit(":", 1)[1]
                    if pid_str.isascii() and pid_str.isdigit():
                        pid = int(pid_str)
        elif mode == "pid":
            pid_idx = 5 + pid_offset
            if pid_idx < len(tokens) and tokens[pid_idx].isascii() and tokens[pid_idx].isdigit():
                pid = int(tokens[pid_idx])

        if pid <= 0:
            pid = 0
            saw_unknown_pid = True
        entries.append((port, pid, bind_ip, None))

    return entries, parsed_table, saw_unknown_pid


def _collect_macos_netstat_sockets(
    ports: Optional[set[int]] = None,
    port_range: Optional[tuple[int, int]] = None,
) -> tuple[list[tuple[int, int, str, Optional[psutil.Process]]], bool, bool]:
    """Query macOS `netstat -anv -p tcp` to discover listeners inaccessible via psutil."""
    try:
        result = subprocess.run(
            ["netstat", "-anv", "-p", "tcp"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return [], False, False

    if result.returncode != 0 or not result.stdout:
        return [], False, False
    return _parse_macos_netstat_output(result.stdout, ports=ports, port_range=port_range)


def _probe_connect_loopback(port: int, timeout: float = 0.1) -> bool:
    """Fallback loopback TCP connect probe when bind() is blocked by EACCES (ports < 1024)."""
    for family, addr in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
        try:
            sock = socket.socket(family, socket.SOCK_STREAM)
        except OSError:
            continue
        try:
            sock.settimeout(timeout)
            sock.connect((addr, port))
            return True
        except OSError:
            continue
        finally:
            try:
                sock.close()
            except OSError:
                pass
    return False


def probe_port_in_use(port: int) -> bool:
    """Return True if *port* appears to have an active TCP listener on IPv4 or IPv6.

    Uses passive bind() probes on loopback and wildcard addresses so it does not
    trigger connection side effects or launchd socket activation:
    - POSIX (macOS/Linux): sets SO_REUSEADDR (not SO_REUSEPORT) to avoid TIME_WAIT
      false positives while still getting EADDRINUSE against active listeners on
      loopback or wildcard. Falls back to loopback connect() only if bind() gets
      EACCES/EPERM (privileged ports < 1024 without root).
    - Windows: omits SO_REUSEADDR (which permits hijacking active listeners on
      Windows) and sets SO_EXCLUSIVEADDRUSE when available.
    """
    if not (1 <= port <= 65535):
        return False

    saw_eacces = False
    is_windows = sys.platform == "win32"
    targets = (
        (socket.AF_INET, "127.0.0.1"),
        (socket.AF_INET, "0.0.0.0"),
        (socket.AF_INET6, "::1"),
        (socket.AF_INET6, "::"),
    )

    for family, addr in targets:
        try:
            sock = socket.socket(family, socket.SOCK_STREAM)
        except OSError:
            continue
        try:
            if is_windows:
                exclusive_opt = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
                if exclusive_opt is not None:
                    try:
                        sock.setsockopt(socket.SOL_SOCKET, exclusive_opt, 1)
                    except OSError:
                        pass
            else:
                try:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                except OSError:
                    pass

            if family == socket.AF_INET6:
                try:
                    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                except OSError:
                    pass

            sock.bind((addr, port))
        except OSError as exc:
            err = exc.errno
            if err in (errno.EADDRINUSE, 10048):
                return True
            if is_windows and err in (errno.EACCES, 10013):
                return True
            if not is_windows and err in (errno.EACCES, errno.EPERM):
                saw_eacces = True
        finally:
            try:
                sock.close()
            except OSError:
                pass

    if saw_eacces:
        return _probe_connect_loopback(port)
    return False


def _decode_linux_proc_addr(raw_addr: str, family: int) -> Optional[tuple[str, int]]:
    """Decode a Linux /proc/net/tcp{,6} hex 'IP:PORT' address into (ip_str, port)."""
    if ":" not in raw_addr:
        return None
    ip_hex, port_hex = raw_addr.split(":", 1)
    try:
        port = int(port_hex, 16)
    except ValueError:
        return None
    if not (1 <= port <= 65535):
        return None

    try:
        if family == socket.AF_INET:
            if len(ip_hex) != 8:
                return None
            raw = bytes.fromhex(ip_hex)
            ip = socket.inet_ntop(socket.AF_INET, struct.pack(">I", *struct.unpack("=I", raw)))
        elif family == socket.AF_INET6:
            if len(ip_hex) != 32:
                return None
            raw = bytes.fromhex(ip_hex)
            ip = socket.inet_ntop(socket.AF_INET6, struct.pack(">4I", *struct.unpack("=4I", raw)))
        else:
            return None
    except (ValueError, OSError, struct.error):
        return None
    return (ip, port)


def _parse_linux_proc_net_tcp(
    content: str,
    family: int,
    ports: Optional[set[int]] = None,
    port_range: Optional[tuple[int, int]] = None,
) -> list[tuple[int, str, str]]:
    """Parse listening TCP sockets from Linux /proc/net/tcp or /proc/net/tcp6 text.

    Returns a list of (port, bind_ip, inode) tuples for TCP_LISTEN (state 0A) rows.
    """
    sockets: list[tuple[int, str, str]] = []
    lines = content.splitlines()
    for line in lines[1:]:
        fields = line.split()
        if len(fields) < 10:
            continue
        if fields[3].upper() != "0A":  # TCP_LISTEN
            continue
        decoded = _decode_linux_proc_addr(fields[1], family)
        if decoded is None:
            continue
        bind_ip, port = decoded
        if not _port_matches(port, ports, port_range):
            continue
        sockets.append((port, bind_ip, fields[9]))
    return sockets


def _collect_linux_proc_sockets(
    ports: Optional[set[int]] = None,
    port_range: Optional[tuple[int, int]] = None,
    procfs: Optional[str] = None,
) -> Optional[tuple[list[tuple[int, int, str, Optional[psutil.Process]]], bool, bool]]:
    """Collect listening TCP sockets directly from Linux /proc so shared sockets report all PIDs.

    psutil.net_connections() on Linux maps each socket inode to only a single PID,
    dropping parent or sibling processes sharing a listening socket (e.g. pre-forking
    servers like Gunicorn, nginx, uWSGI, and Puma). Reading /proc/net/tcp{,6} and
    /proc/<pid>/fd preserves every PID holding a shared listening socket inode.

    Returns None if /proc is unavailable so callers can fall back to psutil.
    """
    raw_root = procfs if procfs is not None else getattr(psutil, "PROCFS_PATH", "/proc")
    root = str(raw_root) if raw_root else "/proc"
    tcp_path = os.path.join(root, "net", "tcp")
    tcp6_path = os.path.join(root, "net", "tcp6")

    try:
        with open(tcp_path, encoding="utf-8", errors="replace") as f:
            tcp_text = f.read()
    except OSError:
        return None

    listening = _parse_linux_proc_net_tcp(
        tcp_text, socket.AF_INET, ports=ports, port_range=port_range,
    )

    try:
        with open(tcp6_path, encoding="utf-8", errors="replace") as f:
            tcp6_text = f.read()
    except OSError:
        tcp6_text = ""
    if tcp6_text:
        listening.extend(
            _parse_linux_proc_net_tcp(
                tcp6_text, socket.AF_INET6, ports=ports, port_range=port_range,
            )
        )

    if not listening:
        return [], False, False

    wanted_inodes = {inode for _, _, inode in listening if inode and inode != "0"}
    inode_to_pids: dict[str, set[int]] = {}

    if wanted_inodes:
        try:
            proc_entries = os.listdir(root)
        except OSError:
            return None

        for entry in proc_entries:
            if not (entry.isascii() and entry.isdigit()):
                continue
            pid = int(entry)
            fd_dir = os.path.join(root, entry, "fd")
            try:
                with os.scandir(fd_dir) as fd_iter:
                    for fd_entry in fd_iter:
                        try:
                            target = os.readlink(fd_entry.path)
                        except OSError:
                            continue
                        if target.startswith("socket:[") and target.endswith("]"):
                            inode = target[8:-1]
                            if inode in wanted_inodes:
                                inode_to_pids.setdefault(inode, set()).add(pid)
            except OSError:
                continue

    entries: list[tuple[int, int, str, Optional[psutil.Process]]] = []
    pids_missing = False
    for port, bind_ip, inode in listening:
        owner_pids = inode_to_pids.get(inode)
        if owner_pids:
            for pid in sorted(owner_pids):
                entries.append((port, pid, bind_ip, None))
        else:
            pids_missing = True
            entries.append((port, 0, bind_ip, None))

    return entries, pids_missing, False


def _collect_listening_sockets(
    ports: Optional[set[int]] = None,
    port_range: Optional[tuple[int, int]] = None,
) -> tuple[list[tuple[int, int, str, Optional[psutil.Process]]], bool, bool]:
    """Collect listening TCP sockets as (port, pid, bind_ip, optional_proc).

    On Linux, prefers direct /proc scanning when psutil.net_connections is not
    patched so all PIDs sharing a forked listening socket are reported.
    Falls back to per-process enumeration (and macOS netstat supplementation) when
    system-wide net_connections raises AccessDenied. Returns:
    (entries, pids_missing, sockets_incomplete).
    """
    if sys.platform.startswith("linux") and psutil.net_connections is _DEFAULT_NET_CONNECTIONS:
        linux_result = _collect_linux_proc_sockets(ports=ports, port_range=port_range)
        if linux_result is not None:
            return linux_result

    pids_missing = False
    sockets_incomplete = False
    entries: list[tuple[int, int, str, Optional[psutil.Process]]] = []

    try:
        connections = psutil.net_connections(kind="tcp")
    except psutil.AccessDenied:
        inspected = 0
        denied = 0
        try:
            proc_iter = psutil.process_iter()
            for proc in proc_iter:
                try:
                    proc_conns = _proc_net_connections(proc, kind="tcp")
                except psutil.AccessDenied:
                    denied += 1
                    continue
                except (psutil.ZombieProcess, psutil.NoSuchProcess, OSError):
                    continue
                inspected += 1
                pid = proc.pid
                for conn in proc_conns:
                    if not _is_tcp_listening(conn):
                        continue
                    extracted = _extract_laddr(conn)
                    if extracted is None:
                        continue
                    bind_ip, port = extracted
                    if not _port_matches(port, ports, port_range):
                        continue
                    entries.append((port, pid, bind_ip, proc))
        except (psutil.AccessDenied, PermissionError):
            raise ScanAccessDenied()

        if inspected == 0 and denied > 0:
            raise ScanAccessDenied()
        if denied > 0:
            pids_missing = True
            if sys.platform == "darwin":
                netstat_entries, parsed_table, _ = _collect_macos_netstat_sockets(
                    ports=ports, port_range=port_range,
                )
                if parsed_table:
                    existing_keys = {(p, pid_val, ip) for p, pid_val, ip, _ in entries}
                    for entry in netstat_entries:
                        key = (entry[0], entry[1], entry[2])
                        if key not in existing_keys:
                            entries.append(entry)
                            existing_keys.add(key)
                else:
                    sockets_incomplete = True
            else:
                sockets_incomplete = True
        return entries, pids_missing, sockets_incomplete

    for conn in connections:
        if not _is_tcp_listening(conn):
            continue
        extracted = _extract_laddr(conn)
        if extracted is None:
            continue
        bind_ip, port = extracted
        if not _port_matches(port, ports, port_range):
            continue
        raw_pid: Optional[int] = conn.pid
        if raw_pid is None:
            pids_missing = True
            pid = 0
        else:
            pid = raw_pid
        entries.append((port, pid, bind_ip, None))

    return entries, pids_missing, sockets_incomplete


def scan_ports(
    show_all: bool = False,
    ports: Optional[set[int]] = None,
    port_range: Optional[tuple[int, int]] = None,
) -> ScanResult:
    """Scan listening TCP ports and return enriched process info.

    Optionally restrict enrichment to specific *ports* or an inclusive *port_range*.
    Raises ScanAccessDenied if the OS blocks connection enumeration entirely.
    """
    entries, pids_missing, sockets_incomplete = _collect_listening_sockets(
        ports=ports, port_range=port_range,
    )

    seen: set[tuple[int, int, str]] = set()
    results: list[ProcessInfo] = []
    use_cached_path = get_process_info is _DEFAULT_GET_PROCESS_INFO
    snapshot_cache: dict[int, Optional[_PidSnapshot]] = {}
    pid_exists_cache: dict[int, bool] = {}
    systemd_parent_cache: dict[int, bool] = {}

    for port, pid, bind_ip, proc in entries:
        key = (port, pid, bind_ip)
        if key in seen:
            continue
        seen.add(key)

        if use_cached_path:
            if pid not in snapshot_cache:
                snapshot_cache[pid] = _read_pid_snapshot(
                    pid,
                    proc=proc,
                    pid_exists_cache=pid_exists_cache,
                    systemd_parent_cache=systemd_parent_cache,
                )
            snapshot = snapshot_cache[pid]
            if snapshot is None:
                continue
            if snapshot.access_denied:
                pids_missing = True
            info = _snapshot_to_process_info(snapshot, port, bind_ip)
        else:
            info_opt = get_process_info(pid, port, bind_ip)
            if info_opt is None:
                continue
            info = info_opt

        if show_all or is_dev_process(info):
            results.append(info)

    return ScanResult(
        processes=results,
        pids_missing=pids_missing,
        sockets_incomplete=sockets_incomplete,
    )


def get_git_branch(cwd: Optional[str]) -> Optional[str]:
    """Get the current git branch for a directory. Returns None if git is unavailable or not a repo."""
    if not cwd:
        return None
    try:
        result = subprocess.run(
            ["git", "-C", cwd, "rev-parse", "--abbrev-ref", "HEAD"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=3,
        )
        if result.returncode == 0:
            branch = result.stdout.strip()
            return branch or None
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        pass
    return None


def get_process_tree(pid: int, max_depth: int = 8) -> list[tuple[int, str]]:
    """Walk up the parent chain. Returns [(pid, name), ...] from child to root."""
    if pid <= 0:
        return []
    tree: list[tuple[int, str]] = []
    seen: set[int] = set()
    current_pid = pid
    prev_ctime: Optional[float] = None
    for _ in range(max_depth):
        if current_pid in seen:
            break
        seen.add(current_pid)
        try:
            proc = psutil.Process(current_pid)
            raw_ctime = proc.create_time()
            cur_ctime = float(raw_ctime) if isinstance(raw_ctime, (int, float)) else None
            if prev_ctime is not None and cur_ctime is not None and cur_ctime > prev_ctime:
                # Stale ppid was recycled after child started (Windows)
                break
            tree.append((current_pid, proc.name()))
            parent_pid = proc.ppid()
            if not isinstance(parent_pid, int) or parent_pid <= 0 or parent_pid == current_pid:
                break
            prev_ctime = cur_ctime
            current_pid = parent_pid
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            break
    return tree
