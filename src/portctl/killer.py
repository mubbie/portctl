"""Process termination logic with safety guards."""

from __future__ import annotations

import getpass
import math
import os
import sys
from typing import Optional

import psutil

from portctl.frameworks import is_docker_process
from portctl.scanner import ProcessInfo
from portctl.utils import normalize_process_name

_ancestor_cache: dict[tuple[int, int], set[int]] = {}

PROTECTED_PROCESSES: set[str] = {
    # macOS
    "launchd", "kernel_task", "loginwindow", "windowserver",
    "configd", "mdnsresponder", "securityd", "opendirectoryd",
    "syslogd", "diskarbitrationd", "fseventsd", "notifyd", "distnoted",
    # Linux / POSIX
    "systemd", "init", "sshd",
    "systemd-journald", "systemd-udevd", "systemd-logind",
    "systemd-resolved", "systemd-networkd",
    "dbus-daemon", "dbus-broker", "networkmanager",
    "udevd", "journald", "rsyslogd",
    # Windows
    "csrss", "wininit", "winlogon", "services",
    "lsass", "lsaiso", "smss", "system", "system idle process",
    "registry", "svchost", "explorer", "dwm",
    "fontdrvhost", "spoolsv", "memcompression",
}

_WINDOWS_SYSTEM_ACCOUNT_PREFIXES = (
    "nt authority\\",
    "nt service\\",
    "window manager\\",
    "font driver host\\",
)


def _is_protected(process_name: Optional[str]) -> bool:
    if not process_name:
        return False
    return normalize_process_name(process_name) in PROTECTED_PROCESSES


def _is_protected_pid(pid: int) -> bool:
    if sys.platform == "win32":
        return pid in (0, 4)
    return pid == 1


def _get_ancestor_pids(max_depth: int = 64) -> set[int]:
    """Return ancestor PIDs of the current process (parent shell, terminal, etc.)."""
    self_pid = os.getpid()
    try:
        ppid = os.getppid()
    except OSError:
        return set()
    if ppid <= 0 or ppid == self_pid:
        return set()

    # If psutil.Process has been replaced with a test mock, avoid calling into it
    if not isinstance(psutil.Process, type):
        return {ppid}

    cache_key = (self_pid, ppid)
    cached = _ancestor_cache.get(cache_key)
    if cached is not None:
        return cached

    ancestors: set[int] = set()
    seen: set[int] = {self_pid}
    current = ppid
    for _ in range(max_depth):
        if current in seen:
            break
        ancestors.add(current)
        seen.add(current)
        try:
            parent = psutil.Process(current).ppid()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            break
        if not isinstance(parent, int) or parent <= 0 or parent == current:
            break
        current = parent

    _ancestor_cache[cache_key] = ancestors
    return ancestors


def _get_invoking_user() -> Optional[str]:
    """Return the invoking username (respecting SUDO_USER on POSIX)."""
    if sys.platform != "win32":
        geteuid = getattr(os, "geteuid", None)
        if geteuid is not None and geteuid() == 0:
            sudo_user = os.environ.get("SUDO_USER")
            if sudo_user:
                return sudo_user
    try:
        return getpass.getuser()
    except Exception:
        return os.environ.get("USER") or os.environ.get("USERNAME")


def _normalize_windows_user(username: str) -> str:
    return username.rsplit("\\", 1)[-1].lower()


def is_foreign_owner(username: Optional[str]) -> bool:
    """Return True if *username* belongs to a different user or system account."""
    if not username:
        return False
    if sys.platform == "win32":
        lowered = username.lower()
        if any(lowered.startswith(prefix) for prefix in _WINDOWS_SYSTEM_ACCOUNT_PREFIXES):
            return True
        invoking = _get_invoking_user()
        if not invoking:
            return False
        return _normalize_windows_user(username) != _normalize_windows_user(invoking)

    invoking = _get_invoking_user()
    if not invoking:
        return False
    return username != invoking


def kill_risk_reasons(info: ProcessInfo) -> list[str]:
    """Return human-readable risk reasons that warrant confirmation before killing."""
    reasons: list[str] = []
    if is_docker_process(info.process_name):
        reasons.append(
            "container proxy (stopping it may disrupt running containers; prefer docker/podman stop)"
        )
    if is_foreign_owner(info.user):
        invoking = _get_invoking_user()
        if invoking:
            reasons.append(f"owned by {info.user} (current user: {invoking})")
        else:
            reasons.append(f"owned by {info.user}")
    return reasons


def _is_zombie(proc: psutil.Process) -> bool:
    try:
        return bool(proc.status() == psutil.STATUS_ZOMBIE)
    except psutil.ZombieProcess:
        return True
    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
        return False


def _safe_ppid(proc: psutil.Process) -> Optional[int]:
    try:
        ppid = proc.ppid()
        return ppid if isinstance(ppid, int) and ppid > 0 else None
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
        return None


def _verify_process_identity(
    proc: psutil.Process, info: ProcessInfo, label: str,
) -> Optional[tuple[str, str]]:
    """Verify live process start time matches the scanned ProcessInfo."""
    try:
        live_ctime = proc.create_time()
    except psutil.ZombieProcess:
        return ("skipped", f"{label} is already a zombie process")
    except psutil.NoSuchProcess:
        return ("not_found", f"{label} - already exited")
    except psutil.AccessDenied:
        return ("permission_denied", f"Cannot verify {label} (permission denied)")

    if live_ctime != info.create_time:
        return ("not_found", f"{label} - PID was recycled, skipping")
    return None


def _check_posix_signal_permission(
    proc: psutil.Process, info: ProcessInfo,
) -> Optional[tuple[str, str]]:
    """Fail fast on POSIX when a non-root user targets another user's process."""
    if sys.platform == "win32":
        return None
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None:
        return None
    euid = geteuid()
    if euid == 0:
        return None
    try:
        uids = proc.uids()
    except (AttributeError, psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
        return None
    real_uid = getattr(uids, "real", None)
    if isinstance(real_uid, int) and real_uid != euid:
        owner = info.user
        if not owner:
            try:
                live_user = proc.username()
                if isinstance(live_user, str) and live_user:
                    owner = live_user
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                pass
        owner_label = owner or f"UID {real_uid}"
        return (
            "permission_denied",
            f"Port {info.port} - permission denied: {info.process_name} (PID {info.pid}) "
            f"is owned by {owner_label} (try sudo)",
        )
    return None


def kill_process(
    info: ProcessInfo,
    force: bool = False,
    dry_run: bool = False,
    timeout: float = 3.0,
    escalate: bool = False,
) -> tuple[str, str]:
    """Kill a process. Accepts a ProcessInfo directly (no re-scanning).

    Returns (status, message) where status is one of:
    "killed", "skipped", "not_found", "permission_denied", "failed", "dry_run".
    """
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a positive finite number")

    if info.pid <= 0:
        return ("not_found", f"Port {info.port} - no process found")

    if info.pid == os.getpid():
        return ("skipped", f"Port {info.port} - refusing to kill portctl itself")

    if _is_protected_pid(info.pid):
        return (
            "skipped",
            f"Port {info.port} - PID {info.pid} is a protected system process, skipping",
        )

    if info.pid == os.getppid() or info.pid in _get_ancestor_pids():
        proc_desc = f"{info.process_name} (PID {info.pid})" if info.process_name else f"PID {info.pid}"
        return (
            "skipped",
            f"Port {info.port} - refusing to kill ancestor process {proc_desc}",
        )

    if _is_protected(info.process_name):
        return (
            "skipped",
            f"Port {info.port} - {info.process_name} is a protected process, skipping",
        )

    label = f"{info.process_name} (PID {info.pid}) on port {info.port}"

    if info.create_time is None or not math.isfinite(info.create_time):
        return ("failed", f"Cannot verify identity of {label} (missing start time)")

    if dry_run:
        return ("dry_run", f"Would kill {label}")

    try:
        proc = psutil.Process(info.pid)
    except psutil.ZombieProcess:
        return ("skipped", f"{label} is already a zombie process")
    except psutil.NoSuchProcess:
        return ("not_found", f"{label} - already exited")
    except psutil.AccessDenied:
        return ("permission_denied", f"Cannot verify {label} (permission denied)")

    identity_err = _verify_process_identity(proc, info, label)
    if identity_err is not None:
        return identity_err

    # Re-check protected status against the live process name (guards against stale/missing scan metadata)
    try:
        live_name = proc.name()
    except psutil.ZombieProcess:
        return ("skipped", f"{label} is already a zombie process")
    except psutil.NoSuchProcess:
        return ("not_found", f"{label} - already exited")
    except psutil.AccessDenied:
        live_name = None

    if isinstance(live_name, str) and _is_protected(live_name):
        return (
            "skipped",
            f"Port {info.port} - {live_name} is a protected process, skipping",
        )

    if _is_zombie(proc):
        ppid = _safe_ppid(proc)
        hint = f" (reap or restart parent PID {ppid})" if ppid else ""
        return ("skipped", f"{label} is already a zombie{hint}")

    perm_err = _check_posix_signal_permission(proc, info)
    if perm_err is not None:
        return perm_err

    if force:
        return _force_kill(proc, info, label, timeout=timeout)

    try:
        proc.terminate()
    except psutil.ZombieProcess:
        return ("skipped", f"{label} is already a zombie process")
    except psutil.NoSuchProcess:
        return ("not_found", f"{label} - already exited")
    except psutil.AccessDenied:
        return (
            "permission_denied",
            f"Port {info.port} - permission denied killing {info.process_name} (PID {info.pid})",
        )

    try:
        proc.wait(timeout=timeout)
        return ("killed", f"Killed {label}")
    except psutil.NoSuchProcess:
        return ("killed", f"Killed {label}")
    except psutil.AccessDenied:
        return ("permission_denied", f"Cannot confirm exit of {label} (permission denied)")
    except psutil.TimeoutExpired:
        if _is_zombie(proc):
            return ("killed", f"Killed {label} (zombie awaiting parent reap)")

    if escalate:
        # Re-verify PID identity before escalating to SIGKILL
        identity_err = _verify_process_identity(proc, info, label)
        if identity_err is not None:
            return identity_err
        kill_wait = min(max(timeout, 1.0), 5.0)
        return _force_kill(proc, info, label, timeout=kill_wait, escalated=True)

    if sys.platform == "win32":
        return (
            "failed",
            f"Port {info.port} - {info.process_name} did not exit within {timeout:g}s",
        )
    return (
        "failed",
        f"Port {info.port} - {info.process_name} did not exit within {timeout:g}s "
        f"after SIGTERM (try --force or --escalate)",
    )


def _force_kill(
    proc: psutil.Process,
    info: ProcessInfo,
    label: str,
    timeout: float = 2.0,
    escalated: bool = False,
) -> tuple[str, str]:
    try:
        proc.kill()
    except psutil.ZombieProcess:
        if escalated:
            return ("killed", f"Killed {label} (zombie awaiting parent reap)")
        return ("skipped", f"{label} is already a zombie process")
    except psutil.NoSuchProcess:
        if escalated:
            return ("killed", f"Killed {label}")
        return ("not_found", f"{label} - already exited")
    except psutil.AccessDenied:
        return (
            "permission_denied",
            f"Port {info.port} - permission denied force killing {info.process_name} (PID {info.pid})",
        )

    try:
        proc.wait(timeout=timeout)
        if escalated:
            return ("killed", f"Escalated to SIGKILL and killed {label}")
        return ("killed", f"Force killed {label}")
    except psutil.NoSuchProcess:
        if escalated:
            return ("killed", f"Escalated to SIGKILL and killed {label}")
        return ("killed", f"Force killed {label}")
    except psutil.AccessDenied:
        return ("permission_denied", f"Cannot confirm exit of {label} (permission denied)")
    except psutil.TimeoutExpired:
        if _is_zombie(proc):
            return ("killed", f"Killed {label} (zombie awaiting parent reap)")
        return ("failed", f"Port {info.port} - {info.process_name} resisted SIGKILL")
