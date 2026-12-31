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
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from .config_store import DATA_DIR

TASK_NAME = "AppLockGuard_Protected"
STOP_TOKEN_FILE = DATA_DIR / "stop.token"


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


def is_elevated_task_installed() -> bool:
    if os.name != "nt":
        return False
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
