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


def install_elevated_task(app_entry: Path) -> bool:
    """Register an elevated logon Scheduled Task (RL HIGHEST) via UAC prompt."""
    if os.name != "nt":
        return False
    pw = _pythonw_exe()
    tr = f'"{pw}" "{app_entry}" --daemon'
    xml_content = f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mitigation/task">
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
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
  <Actions Context="Author">
    <Exec>
      <Command>{pw}</Command>
      <Arguments>"{app_entry}" --daemon</Arguments>
      <WorkingDirectory>{app_entry.parent}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"""
    xml_path = Path(tempfile.gettempdir()) / "applock_task.xml"
    xml_path.write_text(xml_content, encoding="utf-16")

    args = f'/Create /TN "{TASK_NAME}" /XML "{xml_path}" /F'
    res = ctypes.windll.shell32.ShellExecuteW(None, "runas", "schtasks.exe", args, str(app_entry.parent), 0)
    if res <= 32:
        return False
    for _ in range(25):
        time.sleep(0.2)
        if is_elevated_task_installed():
            return True
    return is_elevated_task_installed()


def uninstall_elevated_task() -> bool:
    if os.name != "nt":
        return False
    res = ctypes.windll.shell32.ShellExecuteW(
        None, "runas", "schtasks.exe", f'/Delete /TN "{TASK_NAME}" /F', None, 0
    )
    if res <= 32:
        return False
    for _ in range(25):
        time.sleep(0.2)
        if not is_elevated_task_installed():
            return True
    return not is_elevated_task_installed()
