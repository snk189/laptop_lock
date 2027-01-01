"""Process protection helpers: authorized-exit Watchdog token + Elevated Scheduled Task.

Note on Windows 11 Kernel Drivers:
Windows 11 64-bit enforces Driver Signature Enforcement (DSE) and restricts kernel-mode
ObRegisterCallbacks anti-termination drivers (.sys) to WDK-built drivers signed with an
EV/Microsoft WHQL attestation certificate. Without DSE signing, unsigned kernel drivers
cannot be loaded. This module instead uses official Windows mechanisms:
- Elevated Scheduled Task (RL HIGHEST) so standard-level Task Manager cannot kill the guard
- Dual-process Watchdog with HMAC-signed authorized exit token (respawns on unauthorized kill)
"""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from .config_store import DATA_DIR

TASK_NAME = "AppLockGuard_Protected"
STOP_TOKEN_FILE = DATA_DIR / "stop.token"
REOPEN_TOKEN_FILE = DATA_DIR / "reopen.token"
RUNTIME_DIR = DATA_DIR / "runtime"

FILE_ATTRIBUTE_HIDDEN = 0x02
FILE_ATTRIBUTE_SYSTEM = 0x04

TAMPER_TOOL_CANDIDATES: tuple[tuple[str, str], ...] = (
    ("Task Manager", r"%SystemRoot%\System32\Taskmgr.exe"),
    ("Registry Editor", r"%SystemRoot%\regedit.exe"),
    ("MMC (Task Scheduler / Services)", r"%SystemRoot%\System32\mmc.exe"),
    ("System Configuration", r"%SystemRoot%\System32\msconfig.exe"),
    ("Process Explorer", "procexp.exe"),
    ("Process Explorer 64", "procexp64.exe"),
    ("System Informer", "SystemInformer.exe"),
    ("Process Hacker", "ProcessHacker.exe"),
)


def _find_windows_terminal_exe() -> str | None:
    """Locate WindowsTerminal.exe via Windows AppModel package registry (no ACL glob error)."""
    if os.name == "nt":
        try:
            import winreg
            pkg_root = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, pkg_root) as k:
                candidates: list[str] = []
                idx = 0
                while True:
                    try:
                        sub = winreg.EnumKey(k, idx)
                        idx += 1
                    except OSError:
                        break
                    if sub.startswith("Microsoft.WindowsTerminal_"):
                        try:
                            with winreg.OpenKey(k, sub) as sk:
                                folder, _ = winreg.QueryValueEx(sk, "PackageRootFolder")
                                wt_exe = os.path.join(str(folder), "WindowsTerminal.exe")
                                if os.path.isfile(wt_exe):
                                    candidates.append(os.path.abspath(wt_exe))
                        except OSError:
                            continue
                if candidates:
                    candidates.sort(reverse=True)
                    return candidates[0]
        except Exception:
            pass
    return None


def _set_hidden_system_attr(path: Path) -> None:
    if os.name != "nt":
        return
    try:
        ctypes.windll.kernel32.SetFileAttributesW(
            str(path), FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM
        )
    except Exception:
        pass


def discover_system_tamper_tools() -> list[tuple[str, str]]:
    """Return existing system GUI admin tools + Windows Terminal."""
    found: list[tuple[str, str]] = []
    seen: set[str] = set()
    for label, raw in TAMPER_TOOL_CANDIDATES:
        expanded = os.path.expandvars(raw)
        path: str | None = None
        if os.path.isabs(expanded):
            if os.path.isfile(expanded):
                path = os.path.abspath(expanded)
        else:
            resolved = shutil.which(expanded)
            if resolved and os.path.isfile(resolved):
                path = os.path.abspath(resolved)
        if path:
            norm = os.path.normcase(path)
            if norm not in seen:
                seen.add(norm)
                found.append((label, path))

    wt_exe = _find_windows_terminal_exe()
    if wt_exe:
        norm = os.path.normcase(wt_exe)
        if norm not in seen:
            seen.add(norm)
            found.append(("Windows Terminal", wt_exe))
    return found


def is_protected_runtime_installed() -> bool:
    return (RUNTIME_DIR / "app_lock.py").is_file() and (RUNTIME_DIR / "applock" / "config_store.py").is_file()


def sync_protected_runtime(source_root: Path) -> Path:
    """Copy AppLock runtime into Hidden+System %LOCALAPPDATA%\\AppLockGuard\\runtime so Desktop deletion cannot remove it."""
    src = source_root.resolve()
    dst = RUNTIME_DIR.resolve()
    dst.mkdir(parents=True, exist_ok=True)
    if src != dst:
        for fname in ("app_lock.py", "start_applock.vbs"):
            fsrc = src / fname
            if fsrc.is_file():
                shutil.copy2(fsrc, dst / fname)
        pkg_src = src / "applock"
        pkg_dst = dst / "applock"
        if pkg_src.is_dir():
            pkg_dst.mkdir(parents=True, exist_ok=True)
            for pyf in pkg_src.glob("*.py"):
                shutil.copy2(pyf, pkg_dst / pyf.name)
        mod_src = src / "models"
        mod_dst = dst / "models"
        if mod_src.is_dir():
            mod_dst.mkdir(parents=True, exist_ok=True)
            for mf in mod_src.iterdir():
                if mf.is_file():
                    target_m = mod_dst / mf.name
                    if not target_m.exists() or target_m.stat().st_size != mf.stat().st_size:
                        shutil.copy2(mf, target_m)
    _set_hidden_system_attr(dst)
    for sub in (dst / "applock", dst / "models"):
        if sub.exists():
            _set_hidden_system_attr(sub)
    return (dst / "app_lock.py").resolve()


def _pythonw_exe() -> str:
    exe = Path(sys.executable)
    pw = exe.with_name("pythonw.exe")
    return str(pw if pw.is_file() else exe)


def write_authorized_stop_token(secret: str) -> None:
    """Create an HMAC-signed short-lived stop token so Watchdog allows clean password-verified exit."""
    ts = f"{time.time():.3f}"
    sig = hmac.new(secret.encode("utf-8"), f"STOP:{ts}".encode("utf-8"), hashlib.sha256).hexdigest()
    STOP_TOKEN_FILE.parent.mkdir(parents=True, exist_ok=True)
    STOP_TOKEN_FILE.write_text(f"{ts}\n{sig}", encoding="utf-8")


def has_valid_stop_token(secret: str, max_age_sec: float = 20.0) -> bool:
    if not STOP_TOKEN_FILE.is_file():
        return False
    try:
        lines = STOP_TOKEN_FILE.read_text(encoding="utf-8").splitlines()
        if len(lines) < 2:
            return False
        ts_str, sig = lines[0].strip(), lines[1].strip()
        if abs(time.time() - float(ts_str)) > max_age_sec:
            return False
        expected = hmac.new(secret.encode("utf-8"), f"STOP:{ts_str}".encode("utf-8"), hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig, expected)
    except Exception:
        return False


def clear_stop_token() -> None:
    try:
        STOP_TOKEN_FILE.unlink(missing_ok=True)
    except Exception:
        pass


def write_reopen_token(secret: str) -> None:
    """Write a short-lived HMAC token after password-verified restart so Dashboard reopens immediately."""
    ts = f"{time.time():.3f}"
    sig = hmac.new(secret.encode("utf-8"), f"REOPEN:{ts}".encode("utf-8"), hashlib.sha256).hexdigest()
    REOPEN_TOKEN_FILE.parent.mkdir(parents=True, exist_ok=True)
    REOPEN_TOKEN_FILE.write_text(f"{ts}\n{sig}", encoding="utf-8")


def consume_reopen_token(secret: str, max_age_sec: float = 20.0) -> bool:
    if not REOPEN_TOKEN_FILE.is_file():
        return False
    try:
        lines = REOPEN_TOKEN_FILE.read_text(encoding="utf-8").splitlines()
        REOPEN_TOKEN_FILE.unlink(missing_ok=True)
        if len(lines) < 2:
            return False
        ts_str, sig = lines[0].strip(), lines[1].strip()
        if abs(time.time() - float(ts_str)) > max_age_sec:
            return False
        expected = hmac.new(secret.encode("utf-8"), f"REOPEN:{ts_str}".encode("utf-8"), hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig, expected)
    except Exception:
        return False


def is_elevated_task_installed() -> bool:
    if os.name != "nt":
        return False
    # Query Task Scheduler via COM first so locking schtasks.exe never blocks status checks
    try:
        import pythoncom
        import win32com.client

        pythoncom.CoInitialize()
        try:
            svc = win32com.client.Dispatch("Schedule.Service")
            svc.Connect()
            folder = svc.GetFolder("\\")
            folder.GetTask(TASK_NAME)
            return True
        finally:
            try:
                pythoncom.CoUninitialize()
            except Exception:
                pass
    except Exception:
        pass
    try:
        r = subprocess.run(
            ["schtasks", "/Query", "/TN", TASK_NAME],
            capture_output=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return r.returncode == 0
    except Exception:
        return False


from xml.sax.saxutils import escape as _xml_escape


def build_elevated_task_xml(
    app_entry: Path,
    *,
    elevated: bool = True,
    logon_trigger: bool = True,
) -> str:
    """Build valid Windows Task Scheduler XML (2004/02/mit/task)."""
    pw = _xml_escape(_pythonw_exe())
    args = _xml_escape(f'"{app_entry}" --daemon')
    workdir = _xml_escape(str(app_entry.parent))
    trigger_xml = (
        "<LogonTrigger>\n      <Enabled>true</Enabled>\n    </LogonTrigger>"
        if logon_trigger
        else "<TimeTrigger>\n      <StartBoundary>2099-01-01T00:00:00</StartBoundary>\n      <Enabled>false</Enabled>\n    </TimeTrigger>"
    )
    run_level_xml = "\n      <RunLevel>HighestAvailable</RunLevel>" if elevated else ""
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Principals>
    <Principal id="Author">
      <LogonType>InteractiveToken</LogonType>{run_level_xml}
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>999</Count>
    </RestartOnFailure>
  </Settings>
  <Triggers>
    {trigger_xml}
  </Triggers>
  <Actions Context="Author">
    <Exec>
      <Command>{pw}</Command>
      <Arguments>{args}</Arguments>
      <WorkingDirectory>{workdir}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"""


def _run_elevated_schtasks(args: str, workdir: str | None = None, timeout_ms: int = 30000) -> int | None:
    """Launch schtasks.exe elevated via UAC and wait for its exit code."""
    import ctypes.wintypes as wt

    class _SHELLEXECUTEINFOW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wt.DWORD),
            ("fMask", ctypes.c_ulong),
            ("hwnd", wt.HWND),
            ("lpVerb", wt.LPCWSTR),
            ("lpFile", wt.LPCWSTR),
            ("lpParameters", wt.LPCWSTR),
            ("lpDirectory", wt.LPCWSTR),
            ("nShow", ctypes.c_int),
            ("hInstApp", wt.HINSTANCE),
            ("lpIDList", ctypes.c_void_p),
            ("lpClass", wt.LPCWSTR),
            ("hkeyClass", wt.HKEY),
            ("dwHotKey", wt.DWORD),
            ("hIconOrMonitor", wt.HANDLE),
            ("hProcess", wt.HANDLE),
        ]

    SEE_MASK_NOCLOSEPROCESS = 0x00000040
    sei = _SHELLEXECUTEINFOW()
    sei.cbSize = ctypes.sizeof(sei)
    sei.fMask = SEE_MASK_NOCLOSEPROCESS
    sei.lpVerb = "runas"
    sei.lpFile = "schtasks.exe"
    sei.lpParameters = args
    sei.lpDirectory = workdir
    sei.nShow = 0
    if not ctypes.windll.shell32.ShellExecuteExW(ctypes.byref(sei)):
        return None
    if not sei.hProcess:
        return None
    try:
        ctypes.windll.kernel32.WaitForSingleObject(sei.hProcess, timeout_ms)
        exit_code = wt.DWORD(1)
        ctypes.windll.kernel32.GetExitCodeProcess(sei.hProcess, ctypes.byref(exit_code))
        return int(exit_code.value)
    finally:
        ctypes.windll.kernel32.CloseHandle(sei.hProcess)


def install_elevated_task(app_entry: Path) -> bool:
    """Register an elevated logon Scheduled Task (RL HIGHEST) via UAC prompt."""
    if os.name != "nt":
        return False
    xml_content = build_elevated_task_xml(app_entry, elevated=True, logon_trigger=True)
    xml_path = Path(tempfile.gettempdir()) / "applock_task.xml"
    xml_path.write_text(xml_content, encoding="utf-16")

    args = f'/Create /TN "{TASK_NAME}" /XML "{xml_path}" /F'
    rc = _run_elevated_schtasks(args, workdir=str(app_entry.parent))
    try:
        xml_path.unlink(missing_ok=True)
    except Exception:
        pass
    return rc == 0 and is_elevated_task_installed()


def uninstall_elevated_task() -> bool:
    if os.name != "nt":
        return False
    rc = _run_elevated_schtasks(f'/Delete /TN "{TASK_NAME}" /F')
    return rc == 0 and not is_elevated_task_installed()
