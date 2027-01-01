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

SEM_FAILCRITICALERRORS = 0x0001
SEM_NOGPFAULTERRORBOX = 0x0002
SEM_NOOPENFILEERRORBOX = 0x8000
WER_FAULT_REPORTING_NO_UI = 0x0020
WER_FAULT_REPORTING_DISABLE_SNAPSHOT_THREAD = 0x0008

TOKEN_QUERY = 0x0008
TOKEN_USER_CLASS = 1
DACL_SECURITY_INFORMATION = 0x00000004
PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
SE_KERNEL_OBJECT = 6

TOKEN_ADJUST_PRIVILEGES = 0x0020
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


def harden_process_memory_access() -> dict[str, bool]:
    """Protect AppLock Guard RAM against crash dumps, WER snapshots, and non-SYSTEM VM_READ/VM_WRITE."""
    status = {"error_mode": False, "wer_disabled": False, "dep": False, "dacl_hardened": False}
    if os.name != "nt":
        return status

    kernel32 = ctypes.windll.kernel32
    advapi32 = ctypes.windll.advapi32

    try:
        kernel32.SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX)
        status["error_mode"] = True
    except Exception:
        pass

    try:
        wer_flags = getattr(kernel32, "WerSetFlags", None)
        if wer_flags is not None:
            status["wer_disabled"] = (wer_flags(WER_FAULT_REPORTING_NO_UI | WER_FAULT_REPORTING_DISABLE_SNAPSHOT_THREAD) == 0)
    except Exception:
        pass

    try:
        set_dep = getattr(kernel32, "SetProcessDEPPolicy", None)
        if set_dep is not None:
            status["dep"] = bool(set_dep(1))
    except Exception:
        pass

    # Lock Process DACL: SYSTEM & Builtin Admins retain full access; User SID loses PROCESS_VM_READ/WRITE/TERMINATE/DUP_HANDLE
    try:
        kernel32.GetCurrentProcess.restype = wt.HANDLE
        hproc = kernel32.GetCurrentProcess()
        htok = wt.HANDLE()
        if advapi32.OpenProcessToken(hproc, TOKEN_QUERY, ctypes.byref(htok)):
            try:
                needed = wt.DWORD(0)
                advapi32.GetTokenInformation(htok, TOKEN_USER_CLASS, None, 0, ctypes.byref(needed))
                if needed.value > 0:
                    buf = ctypes.create_string_buffer(needed.value)
                    if advapi32.GetTokenInformation(htok, TOKEN_USER_CLASS, buf, needed.value, ctypes.byref(needed)):
                        sid_ptr = ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p)).contents
                        sid_str = wt.LPWSTR()
                        if advapi32.ConvertSidToStringSidW(sid_ptr, ctypes.byref(sid_str)):
                            try:
                                user_sid = sid_str.value
                            finally:
                                kernel32.LocalFree(sid_str)
                            # Grant SYSTEM + Admins full control, User SID only SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION (0x101000)
                            sddl = f"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x101000;;;{user_sid})"
                            psd = ctypes.c_void_p()
                            if advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                                sddl, 1, ctypes.byref(psd), None
                            ):
                                try:
                                    dacl_present = wt.BOOL(0)
                                    pdacl = ctypes.c_void_p()
                                    dacl_defaulted = wt.BOOL(0)
                                    if advapi32.GetSecurityDescriptorDacl(
                                        psd, ctypes.byref(dacl_present), ctypes.byref(pdacl), ctypes.byref(dacl_defaulted)
                                    ) and dacl_present.value:
                                        rc = advapi32.SetSecurityInfo(
                                            hproc,
                                            SE_KERNEL_OBJECT,
                                            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                            None,
                                            None,
                                            pdacl,
                                            None,
                                        )
                                        status["dacl_hardened"] = (rc == 0)
                                finally:
                                    kernel32.LocalFree(psd)
            finally:
                kernel32.CloseHandle(htok)
    except Exception:
        pass

    return status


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


def handle_malware_tamper_escalation(
    store,
    target_name: str,
    detail: str,
    tamper_count: int = 1,
) -> str:
    """Escalate malware / unauthorized AppLock tampering ONLY (never wrong friend passwords).

    - 1st tamper/kill attack: invokes Windows Security + locks Workstation & saves breach alert.
    - Repeated/severe tamper (>= tamper_shutdown_threshold): forces immediate OS shutdown & persists boot alert.
    Returns: "none" | "security_invoked" | "critical_shutdown".
    """
    invoke_sec = bool(store.get_setting("invoke_security_on_tamper", True))
    shutdown_burst = bool(store.get_setting("shutdown_on_tamper_burst", True))
    crit_thresh = max(2, int(store.get_setting("tamper_shutdown_threshold", 2)))

    if shutdown_burst and tamper_count >= crit_thresh:
        store.record_breach_alert(
            "CRITICAL",
            target_name,
            tamper_count,
            f"Emergency OS Shutdown ({detail})",
        )
        store.log_event("malware_tamper_shutdown", "security", target_name, f"{tamper_count}_tamper_hits")
        force_os_emergency_shutdown(
            f"AppLock Guard Malware Defense: {detail} ({tamper_count} hits)."
        )
        return "critical_shutdown"

    if invoke_sec:
        store.record_breach_alert(
            "HIGH",
            target_name,
            tamper_count,
            f"Windows Security Invoked + Workstation Locked ({detail})",
        )
        store.log_event("malware_tamper_security", "security", target_name, detail)
        invoke_windows_security_and_lock(run_defender_quick_scan=True)
        return "security_invoked"

    return "none"
