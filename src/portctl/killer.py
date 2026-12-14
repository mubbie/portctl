"""Process termination logic with safety guards."""

from __future__ import annotations

import math
import os
import sys
from typing import Optional

import psutil

from portctl.frameworks import is_docker_process
from portctl.scanner import ProcessInfo
from portctl.utils import normalize_process_name

try:
    import pwd
except ImportError:  # pragma: no cover - Windows
    pwd = None  # type: ignore[assignment]

_ancestor_cache: dict[tuple[int, int, str], set[int]] = {}

PROTECTED_PROCESSES_MACOS: frozenset[str] = frozenset({
    "launchd", "kernel_task", "loginwindow", "windowserver",
    "configd", "mdnsresponder", "securityd", "opendirectoryd",
    "syslogd", "diskarbitrationd", "fseventsd", "notifyd", "distnoted",
    "sshd",
})

PROTECTED_PROCESSES_LINUX: frozenset[str] = frozenset({
    "systemd", "init", "sshd",
    "systemd-journald", "systemd-udevd", "systemd-logind",
    "systemd-resolved", "systemd-networkd",
    "dbus-daemon", "dbus-broker", "networkmanager",
    "udevd", "journald", "rsyslogd",
})

PROTECTED_PROCESSES_WINDOWS: frozenset[str] = frozenset({
    "csrss", "wininit", "winlogon", "services",
    "lsass", "lsaiso", "smss", "system", "system idle process",
    "registry", "svchost", "explorer", "dwm",
    "fontdrvhost", "spoolsv", "memcompression",
})

PROTECTED_PROCESSES_POSIX_FALLBACK: frozenset[str] = frozenset({
    "init", "sshd",
})


def _protected_processes_for_platform(platform: Optional[str] = None) -> frozenset[str]:
    plat = sys.platform if platform is None else platform
    if plat == "darwin":
        return PROTECTED_PROCESSES_MACOS
    if plat == "win32":
        return PROTECTED_PROCESSES_WINDOWS
    if plat.startswith("linux"):
        return PROTECTED_PROCESSES_LINUX
    return PROTECTED_PROCESSES_POSIX_FALLBACK


PROTECTED_PROCESSES: set[str] = set(_protected_processes_for_platform())

_WINDOWS_SYSTEM_ACCOUNT_PREFIXES = (
    "nt authority\\",
    "nt service\\",
    "window manager\\",
    "font driver host\\",
)


def _elevate_hint() -> str:
    return "try running as Administrator" if sys.platform == "win32" else "try sudo"


def _is_protected(process_name: Optional[str]) -> bool:
    if not process_name:
        return False
    return normalize_process_name(process_name) in _protected_processes_for_platform()


def _is_protected_pid(pid: int) -> bool:
    if sys.platform == "win32":
        return pid in (0, 4)
    return pid == 1


def _safe_create_time(proc: psutil.Process) -> Optional[float]:
    try:
        ctime = proc.create_time()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
        return None
    if isinstance(ctime, (int, float)) and math.isfinite(ctime):
        return float(ctime)
    return None


def _walk_ancestor_pids(start_proc: psutil.Process, max_depth: int = 64) -> set[int]:
    """Walk up ancestors using proc.parent() and creation-time checks (prevents Windows PID-reuse false positives)."""
    ancestors: set[int] = set()
    self_pid = start_proc.pid
    seen: set[int] = {self_pid}
    current = start_proc
    current_ctime = _safe_create_time(current)

    for _ in range(max_depth):
        try:
            parent = current.parent()
        except psutil.AccessDenied:
            # On POSIX, the kernel reparents orphans so raw ppid remains trustworthy;
            # on Windows, stale ppids are never reparented so do not trust without create_time.
            if sys.platform != "win32":
                raw_ppid = _safe_ppid(current)
                if raw_ppid is not None and raw_ppid not in seen:
                    ancestors.add(raw_ppid)
            break
        except (psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
            break

        if parent is None:
            break

        parent_pid = parent.pid
        if not isinstance(parent_pid, int) or parent_pid <= 0 or parent_pid in seen:
            break

        parent_ctime = _safe_create_time(parent)
        if current_ctime is not None and parent_ctime is not None and parent_ctime > current_ctime:
            break
        if sys.platform == "win32" and (current_ctime is None or parent_ctime is None):
            break

        ancestors.add(parent_pid)
        seen.add(parent_pid)
        current = parent
        current_ctime = parent_ctime

    return ancestors


def _get_ancestor_pids(max_depth: int = 64) -> set[int]:
    """Return verified ancestor PIDs of the current process (parent shell, terminal, etc.)."""
    self_pid = os.getpid()
    try:
        ppid = os.getppid()
    except OSError:
        ppid = 0

    # If psutil.Process has been replaced with a test mock, avoid calling into it
    if not isinstance(psutil.Process, type):
        if sys.platform != "win32" and ppid > 0 and ppid != self_pid:
            return {ppid}
        return set()

    cache_key = (self_pid, ppid, sys.platform)
    cached = _ancestor_cache.get(cache_key)
    if cached is not None:
        return cached

    try:
        self_proc = psutil.Process(self_pid)
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
        return set()

    ancestors = _walk_ancestor_pids(self_proc, max_depth=max_depth)
    _ancestor_cache[cache_key] = ancestors
    return ancestors


def _get_invoking_uid() -> Optional[int]:
    """Return the invoking numeric UID on POSIX (respecting SUDO_UID under sudo)."""
    if sys.platform == "win32":
        return None
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None:
        return None
    euid = geteuid()
    if euid == 0:
        sudo_uid = os.environ.get("SUDO_UID")
        if sudo_uid and sudo_uid.isascii() and sudo_uid.isdigit():
            return int(sudo_uid)
        sudo_user = os.environ.get("SUDO_USER")
        if sudo_user:
            if pwd is None:
                return None
            try:
                return int(pwd.getpwnam(sudo_user).pw_uid)
            except KeyError:
                return None
        getuid = getattr(os, "getuid", None)
        return int(getuid()) if getuid is not None else 0
    return int(euid)


def _get_current_process_username() -> Optional[str]:
    """Read the OS-verified username of the current process via psutil (never trusts env vars)."""
    if not isinstance(psutil.Process, type):
        return None
    try:
        name = psutil.Process(os.getpid()).username()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
        return None
    return name if isinstance(name, str) and name else None


def _get_invoking_user() -> Optional[str]:
    """Return the OS-verified invoking username (never trusting LOGNAME/USER/USERNAME env vars)."""
    if sys.platform == "win32":
        return _get_current_process_username()

    invoking_uid = _get_invoking_uid()
    if invoking_uid is not None:
        if pwd is not None:
            try:
                return str(pwd.getpwuid(invoking_uid).pw_name)
            except KeyError:
                pass
        return f"UID {invoking_uid}"

    geteuid = getattr(os, "geteuid", None)
    if geteuid is not None and geteuid() == 0:
        sudo_user = os.environ.get("SUDO_USER")
        if sudo_user:
            return sudo_user
    return None


def _normalize_windows_user(username: str) -> str:
    return username.rsplit("\\", 1)[-1].lower()


def is_foreign_owner(username: Optional[str], uid: Optional[int] = None) -> bool:
    """Return True if the target owner belongs to a different user or system account."""
    if sys.platform == "win32":
        if not username:
            return False
        lowered = username.lower()
        if any(lowered.startswith(prefix) for prefix in _WINDOWS_SYSTEM_ACCOUNT_PREFIXES):
            return True
        invoking = _get_invoking_user()
        if not invoking:
            return False
        if "\\" in username and "\\" in invoking:
            return lowered != invoking.lower()
        return _normalize_windows_user(username) != _normalize_windows_user(invoking)

    invoking_uid = _get_invoking_uid()
    if uid is not None and invoking_uid is not None:
        return uid != invoking_uid

    if not username:
        return False

    if invoking_uid is not None and pwd is not None:
        try:
            target_uid = int(pwd.getpwnam(username).pw_uid)
        except KeyError:
            target_uid = None
        if target_uid is not None:
            return target_uid != invoking_uid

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
    if is_foreign_owner(info.user, uid=info.uid):
        owner = info.user or (f"UID {info.uid}" if info.uid is not None else "another user")
        invoking = _get_invoking_user()
        if invoking:
            reasons.append(f"owned by {owner} (current user: {invoking})")
        else:
            reasons.append(f"owned by {owner}")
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
        return ("already_gone", f"{label} - already exited")
    except psutil.AccessDenied:
        return ("permission_denied", f"Cannot verify {label} (permission denied)")

    if live_ctime != info.create_time:
        return ("already_gone", f"{label} - PID was recycled, skipping")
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
    "killed", "already_gone", "skipped", "not_found", "permission_denied", "failed", "dry_run".
    """
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a positive finite number")

    if info.pid < 0:
        return ("not_found", f"Port {info.port} - no process found")

    if info.pid == 0:
        if sys.platform == "win32" and info.process_name != "[unknown]":
            return (
                "skipped",
                f"Port {info.port} - PID 0 is a protected system process, skipping",
            )
        return (
            "permission_denied",
            f"Port {info.port} - in use by a process portctl cannot inspect ({_elevate_hint()})",
        )

    if info.pid == os.getpid():
        return ("skipped", f"Port {info.port} - refusing to kill portctl itself")

    if _is_protected_pid(info.pid):
        return (
            "skipped",
            f"Port {info.port} - PID {info.pid} is a protected system process, skipping",
        )

    if info.pid in _get_ancestor_pids():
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
        if info.access_denied or info.process_name == "[access denied]":
            return (
                "permission_denied",
                f"Port {info.port} - permission denied inspecting {label} ({_elevate_hint()})",
            )
        return ("failed", f"Cannot verify identity of {label} (missing start time)")

    if info.status_label == "zombie":
        return ("skipped", f"{label} is already a zombie process")

    if sys.platform != "win32":
        geteuid = getattr(os, "geteuid", None)
        if geteuid is not None:
            euid = geteuid()
            if euid != 0 and (
                (info.uid is not None and info.uid != euid)
                or (info.uid is None and info.user is not None and is_foreign_owner(info.user))
            ):
                owner_label = info.user or f"UID {info.uid}"
                return (
                    "permission_denied",
                    f"Port {info.port} - permission denied: {info.process_name} (PID {info.pid}) "
                    f"is owned by {owner_label} (try sudo)",
                )

    if dry_run:
        return ("dry_run", f"Would kill {label}")

    try:
        proc = psutil.Process(info.pid)
    except psutil.ZombieProcess:
        return ("skipped", f"{label} is already a zombie process")
    except psutil.NoSuchProcess:
        return ("already_gone", f"{label} - already exited")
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
        return ("already_gone", f"{label} - already exited")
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
        return ("already_gone", f"{label} - already exited")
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
        return ("already_gone", f"{label} - already exited")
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
