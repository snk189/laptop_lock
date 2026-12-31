"""Windows Image File Execution Options (IFEO) kernel-level pre-execution hook.

Registers AppLock Guard as the Debugger for standalone locked .exe apps so Windows
refuses to start the target executable until unlocked. After unlocking, launches the
target cleanly via CreateProcessW(DEBUG_ONLY_THIS_PROCESS) + DebugActiveProcessStop.

NOTE: Never applied to chrome.exe (Chrome's sandboxed renderer Mojo handles break
under IFEO); Chrome uses pre-launch shortcut wrapping + 15ms browser-process suspend +
WinEvent cloaking instead.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Iterable

IFEO_ROOT = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
DEBUG_ONLY_THIS_PROCESS = 0x00000002

# Never put IFEO on system processes or multi-process sandboxed browsers
IFEO_BLOCKLIST = {
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "python.exe",
    "pythonw.exe",
    "explorer.exe",
    "taskmgr.exe",
    "regedit.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "conhost.exe",
    "svchost.exe",
    "winlogon.exe",
    "csrss.exe",
    "lsass.exe",
    "services.exe",
    "dwm.exe",
}


class _STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", wt.DWORD),
        ("lpReserved", wt.LPWSTR),
        ("lpDesktop", wt.LPWSTR),
        ("lpTitle", wt.LPWSTR),
        ("dwX", wt.DWORD),
        ("dwY", wt.DWORD),
        ("dwXSize", wt.DWORD),
        ("dwYSize", wt.DWORD),
        ("dwXCountChars", wt.DWORD),
        ("dwYCountChars", wt.DWORD),
        ("dwFillAttribute", wt.DWORD),
        ("dwFlags", wt.DWORD),
        ("wShowWindow", wt.WORD),
        ("cbReserved2", wt.WORD),
        ("lpReserved2", ctypes.POINTER(ctypes.c_byte)),
        ("hStdInput", wt.HANDLE),
        ("hStdOutput", wt.HANDLE),
        ("hStdError", wt.HANDLE),
    ]


class _PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", wt.HANDLE),
        ("hThread", wt.HANDLE),
        ("dwProcessId", wt.DWORD),
        ("dwThreadId", wt.DWORD),
    ]


def _pythonw_exe() -> str:
    exe = Path(sys.executable)
    pw = exe.with_name("pythonw.exe")
    return str(pw if pw.is_file() else exe)


def is_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def launch_bypassing_ifeo(exe_path: str, extra_args: Iterable[str] = ()) -> int:
    """Spawn exe_path directly while bypassing IFEO Debugger via DEBUG_ONLY_THIS_PROCESS."""
    if os.name != "nt":
        p = subprocess.Popen([exe_path, *extra_args], close_fds=True)
        return p.pid

    kernel32 = ctypes.windll.kernel32
    cmd = subprocess.list2cmdline([exe_path, *extra_args])
    si = _STARTUPINFOW()
    si.cb = ctypes.sizeof(si)
    pi = _PROCESS_INFORMATION()

    ok = kernel32.CreateProcessW(
        exe_path,
        cmd,
        None,
        None,
        False,
        DEBUG_ONLY_THIS_PROCESS,
        None,
        str(Path(exe_path).parent),
        ctypes.byref(si),
        ctypes.byref(pi),
    )
    if not ok:
        raise OSError(f"CreateProcessW failed with error {ctypes.get_last_error()}")

    pid = int(pi.dwProcessId)
    try:
        kernel32.DebugActiveProcessStop(pid)
    finally:
        kernel32.CloseHandle(pi.hThread)
        kernel32.CloseHandle(pi.hProcess)
    return pid


def build_ifeo_debugger_cmd(app_entry: Path) -> str:
    return f'"{_pythonw_exe()}" "{app_entry}" --ifeo-gate'


def is_ifeo_enabled_for_exe(exe_name: str, app_entry: Path) -> bool:
    if os.name != "nt":
        return False
    import winreg
    base = os.path.basename(exe_name).lower()
    if not base or base in IFEO_BLOCKLIST:
        return False
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, f"{IFEO_ROOT}\\{base}", 0, winreg.KEY_READ) as k:
            val, _ = winreg.QueryValueEx(k, "Debugger")
            return str(app_entry).lower() in str(val).lower()
    except OSError:
        return False


def list_active_ifeo_hooks(app_entry: Path) -> list[str]:
    if os.name != "nt":
        return []
    import winreg
    found: list[str] = []
    marker = str(app_entry).lower()
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, IFEO_ROOT, 0, winreg.KEY_READ) as root:
            idx = 0
            while True:
                try:
                    sub = winreg.EnumKey(root, idx)
                    idx += 1
                except OSError:
                    break
                try:
                    with winreg.OpenKey(root, sub, 0, winreg.KEY_READ) as sk:
                        val, _ = winreg.QueryValueEx(sk, "Debugger")
                        if marker in str(val).lower():
                            found.append(sub)
                except OSError:
                    continue
    except OSError:
        pass
    return found


def apply_ifeo_changes_elevated(enable_exes: list[str], disable_exes: list[str], app_entry: Path) -> bool:
    """Apply HKLM IFEO Debugger keys via UAC elevation if not already admin."""
    if os.name != "nt":
        return False
    enable_clean = sorted({os.path.basename(e).lower() for e in enable_exes if os.path.basename(e).lower() not in IFEO_BLOCKLIST})
    disable_clean = sorted({os.path.basename(e).lower() for e in disable_exes})
    dbg_cmd = build_ifeo_debugger_cmd(app_entry)

    if is_admin():
        _apply_ifeo_direct(enable_clean, disable_clean, dbg_cmd)
        return True

    payload = json.dumps({
        "enable": enable_clean,
        "disable": disable_clean,
        "debugger": dbg_cmd,
    })
    tmp_json = Path(tempfile.gettempdir()) / "applock_ifeo_ops.json"
    tmp_json.write_text(payload, encoding="utf-8")

    script = (
        "import json, winreg\n"
        f"data = json.loads(open(r'{tmp_json}', 'r', encoding='utf-8').read())\n"
        f"root = r'{IFEO_ROOT}'\n"
        "for name in data['enable']:\n"
        "    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, root + '\\\\' + name, 0, winreg.KEY_SET_VALUE) as k:\n"
        "        winreg.SetValueEx(k, 'Debugger', 0, winreg.REG_SZ, data['debugger'])\n"
        "for name in data['disable']:\n"
        "    try:\n"
        "        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, root + '\\\\' + name, 0, winreg.KEY_SET_VALUE) as k:\n"
        "            winreg.DeleteValue(k, 'Debugger')\n"
        "    except OSError: pass\n"
    )
    tmp_py = Path(tempfile.gettempdir()) / "applock_ifeo_apply.py"
    tmp_py.write_text(script, encoding="utf-8")

    # ShellExecuteW with "runas" triggers native Windows UAC elevation prompt
    res = ctypes.windll.shell32.ShellExecuteW(
        None, "runas", _pythonw_exe(), f'"{tmp_py}"', str(app_entry.parent), 0
    )
    if res <= 32:
        return False
    # Briefly wait for elevated script to commit registry writes
    import time
    for _ in range(30):
        time.sleep(0.15)
        if all(is_ifeo_enabled_for_exe(e, app_entry) for e in enable_clean) and not any(
            is_ifeo_enabled_for_exe(e, app_entry) for e in disable_clean
        ):
            break
    return True


def _apply_ifeo_direct(enable_exes: list[str], disable_exes: list[str], dbg_cmd: str) -> None:
    import winreg
    for name in enable_exes:
        with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, f"{IFEO_ROOT}\\{name}", 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, "Debugger", 0, winreg.REG_SZ, dbg_cmd)
    for name in disable_exes:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, f"{IFEO_ROOT}\\{name}", 0, winreg.KEY_SET_VALUE) as k:
                winreg.DeleteValue(k, "Debugger")
        except OSError:
            pass
