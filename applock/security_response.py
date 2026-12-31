"""OS-level Intrusion Escalation, Process Priority Hardening, and Malware-Resistant Shutdown.

Uses native Windows Win32/NT APIs:
- SetPriorityClass(HIGH_PRIORITY_CLASS / REALTIME_PRIORITY_CLASS)
- user32.LockWorkStation() -> immediate Winlogon Secure Desktop switch
- MpCmdRun.exe quick scan / Windows Security launch
- AdjustTokenPrivileges(SE_SHUTDOWN_NAME) + InitiateSystemShutdownExW(timeout=0, bForceAppsClosed=True)
  + ExitWindowsEx(EWX_POWEROFF | EWX_FORCE | EWX_FORCEIFHUNG) + ntdll.NtShutdownSystem(2) fallback.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
import subprocess
from pathlib import Path

HIGH_PRIORITY_CLASS = 0x00000080
ABOVE_NORMAL_PRIORITY_CLASS = 0x00008000
REALTIME_PRIORITY_CLASS = 0x00000100

TOKEN_ADJUST_PRIVILEGES = 0x0020
TOKEN_QUERY = 0x0008
SE_PRIVILEGE_ENABLED = 0x00000002

EWX_POWEROFF = 0x00000008
EWX_FORCE = 0x00000004
EWX_FORCEIFHUNG = 0x00000010

SHTDN_REASON_MAJOR_SECURITY = 0x00030000
SHTDN_REASON_MINOR_SECURITYFIX = 0x00000012
SHTDN_REASON_FLAG_PLANNED = 0x80000000

SHUTDOWN_POWER_OFF = 2


class _LUID(ctypes.Structure):
    _fields_ = [("LowPart", wt.DWORD), ("HighPart", wt.LONG)]


class _LUID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Luid", _LUID), ("Attributes", wt.DWORD)]


class _TOKEN_PRIVILEGES(ctypes.Structure):
    _fields_ = [("PrivilegeCount", wt.DWORD), ("Privileges", _LUID_AND_ATTRIBUTES * 1)]


def boost_process_priority(realtime: bool = False) -> bool:
    """Elevate AppLock Guard scheduling priority so malware CPU load cannot starve security checks."""
    if os.name != "nt":
        return False
    try:
        kernel32 = ctypes.windll.kernel32
        kernel32.GetCurrentProcess.restype = wt.HANDLE
        kernel32.SetPriorityClass.argtypes = [wt.HANDLE, wt.DWORD]
        kernel32.SetPriorityClass.restype = wt.BOOL
        hproc = kernel32.GetCurrentProcess()
        order = (
            [REALTIME_PRIORITY_CLASS, HIGH_PRIORITY_CLASS, ABOVE_NORMAL_PRIORITY_CLASS]
            if realtime
            else [HIGH_PRIORITY_CLASS, ABOVE_NORMAL_PRIORITY_CLASS]
        )
        for prio in order:
            if kernel32.SetPriorityClass(hproc, prio):
                return True
        return False
    except Exception:
        return False


def _enable_shutdown_privilege() -> bool:
    if os.name != "nt":
        return False
    try:
        kernel32 = ctypes.windll.kernel32
        advapi32 = ctypes.windll.advapi32
        htoken = wt.HANDLE()
        if not advapi32.OpenProcessToken(
            kernel32.GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            ctypes.byref(htoken),
        ):
            return False
        try:
            luid = _LUID()
            if not advapi32.LookupPrivilegeValueW(None, "SeShutdownPrivilege", ctypes.byref(luid)):
                return False
            tp = _TOKEN_PRIVILEGES()
            tp.PrivilegeCount = 1
            tp.Privileges[0].Luid = luid
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED
            ok = bool(advapi32.AdjustTokenPrivileges(htoken, False, ctypes.byref(tp), 0, None, None))
            return ok and kernel32.GetLastError() == 0
        finally:
            kernel32.CloseHandle(htoken)
    except Exception:
        return False


def invoke_windows_security_and_lock(run_defender_quick_scan: bool = True) -> bool:
    """Immediately lock Windows (Winlogon Secure Desktop) and invoke Windows Security."""
    if os.name != "nt":
        return False
    boost_process_priority(realtime=False)
    locked = False
    try:
        locked = bool(ctypes.windll.user32.LockWorkStation())
    except Exception:
        locked = False

    if run_defender_quick_scan:
        try:
            mp = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Windows Defender" / "MpCmdRun.exe"
            if mp.is_file():
                subprocess.Popen(
                    [str(mp), "-Scan", "-ScanType", "1"],
                    close_fds=True,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "DETACHED_PROCESS", 0),
                )
        except Exception:
            pass
        try:
            os.startfile("windowsdefender://threat/")  # type: ignore[attr-defined]
        except Exception:
            pass
    return locked


def force_os_emergency_shutdown(reason: str = "AppLock Guard Critical Security Breach") -> bool:
    """Execute highest-priority forced OS power-off using native Win32/NT shutdown APIs.

    Tries InitiateSystemShutdownExW(timeout=0, bForceAppsClosed=True), then ExitWindowsEx
    with EWX_FORCE | EWX_FORCEIFHUNG, and finally ntdll.NtShutdownSystem(2) if needed.
    """
    if os.name != "nt":
        return False

    boost_process_priority(realtime=True)
    _enable_shutdown_privilege()

    # 1) InitiateSystemShutdownExW with 0s timeout & force-close hung/malware apps
    try:
        advapi32 = ctypes.windll.advapi32
        ok = bool(
            advapi32.InitiateSystemShutdownExW(
                None,
                reason,
                0,
                True,   # bForceAppsClosed
                False,  # bRebootAfterShutdown -> power off
                SHTDN_REASON_MAJOR_SECURITY | SHTDN_REASON_MINOR_SECURITYFIX | SHTDN_REASON_FLAG_PLANNED,
            )
        )
        if ok:
            return True
    except Exception:
        pass

    # 2) ExitWindowsEx with EWX_FORCE | EWX_FORCEIFHUNG
    try:
        ok = bool(
            ctypes.windll.user32.ExitWindowsEx(
                EWX_POWEROFF | EWX_FORCE | EWX_FORCEIFHUNG,
                SHTDN_REASON_MAJOR_SECURITY | SHTDN_REASON_MINOR_SECURITYFIX | SHTDN_REASON_FLAG_PLANNED,
            )
        )
        if ok:
            return True
    except Exception:
        pass

    # 3) Direct NT native kernel power manager call (NtShutdownSystem(ShutdownPowerOff=2))
    try:
        status = int(ctypes.windll.ntdll.NtShutdownSystem(SHUTDOWN_POWER_OFF))
        if status == 0:
            return True
    except Exception:
        pass

    return False


def handle_failed_auth_escalation(store, rate_key: str, target_name: str) -> str:
    """Escalate repeated failed unlock attempts to Windows Security Lock and Emergency OS Shutdown.

    Returns one of: "none", "windows_locked", "critical_shutdown".
    """
    session_fails = store.get_session_fail_total()
    lock_thresh = max(3, int(store.get_setting("lock_on_breakin_threshold", 5)))
    shutdown_on_crit = bool(store.get_setting("shutdown_on_critical_breach", True))
    crit_thresh = max(lock_thresh + 2, int(store.get_setting("critical_breach_threshold", 10)))

    if shutdown_on_crit and session_fails >= crit_thresh:
        store.record_breach_alert(
            "CRITICAL",
            target_name,
            session_fails,
            "Forced OS Emergency Shutdown",
        )
        store.log_event("critical_breach_shutdown", "security", target_name, f"{session_fails}_fails")
        force_os_emergency_shutdown(
            f"AppLock Guard: {session_fails} failed unlock attempts on {target_name}."
        )
        return "critical_shutdown"

    if session_fails >= lock_thresh and (session_fails == lock_thresh or session_fails % lock_thresh == 0):
        store.record_breach_alert(
            "HIGH",
            target_name,
            session_fails,
            "Windows Locked + Windows Security Invoked",
        )
        store.log_event("breakin_windows_locked", "security", target_name, f"{session_fails}_fails")
        invoke_windows_security_and_lock(run_defender_quick_scan=True)
        return "windows_locked"

    return "none"
