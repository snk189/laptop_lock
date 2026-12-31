"""Create and restore pre-launch gate shortcuts for Chrome profiles, Taskbar Chrome, and Windows apps.

Clicking a wrapped shortcut (Desktop, Start Menu, or Taskbar Pinned) launches AppLock
BEFORE Chrome or the target app even starts executing.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import Optional

from .chrome_utils import chrome_user_data_dir, find_chrome_exe, parse_profile_dir_from_command
from .config_store import ConfigStore, normalize_exe_path


def _pythonw_exe() -> str:
    exe = Path(sys.executable)
    pw = exe.with_name("pythonw.exe")
    return str(pw if pw.is_file() else exe)


def _safe_filename(name: str) -> str:
    cleaned = re.sub(r'[<>:"/\\|?*]+', "_", name).strip(" .")
    return cleaned or "LockedItem"


def _desktop_dir() -> Path:
    if os.name == "nt":
        try:
            import win32com.client
            shell = win32com.client.Dispatch("WScript.Shell")
            return Path(shell.SpecialFolders("Desktop"))
        except Exception:
            pass
    return Path.home() / "Desktop"


def _user_shortcut_roots() -> list[Path]:
    appdata = Path(os.environ.get("APPDATA", ""))
    return [
        appdata / r"Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar",
        _desktop_dir(),
        appdata / r"Microsoft\Windows\Start Menu\Programs",
    ]


def _create_lnk(
    lnk_path: Path,
    target_exe: str,
    arguments: str,
    working_dir: str,
    icon_location: str = "",
    description: str = "",
) -> None:
    import win32com.client
    lnk_path.parent.mkdir(parents=True, exist_ok=True)
    shell = win32com.client.Dispatch("WScript.Shell")
    sc = shell.CreateShortCut(str(lnk_path))
    sc.TargetPath = target_exe
    sc.Arguments = arguments
    sc.WorkingDirectory = working_dir
    if icon_location:
        sc.IconLocation = icon_location
    if description:
        sc.Description = description
    sc.Save()


def _read_lnk(lnk_path: Path) -> Optional[dict[str, str]]:
    try:
        import win32com.client
        shell = win32com.client.Dispatch("WScript.Shell")
        sc = shell.CreateShortCut(str(lnk_path))
        return {
            "target": sc.TargetPath or "",
            "arguments": sc.Arguments or "",
            "working_dir": sc.WorkingDirectory or "",
            "icon": sc.IconLocation or "",
            "description": sc.Description or "",
        }
    except Exception:
        return None


def create_chrome_gate_shortcut(
    app_entry: Path,
    profile_dir: str,
    display_name: str,
    folder: Optional[Path] = None,
) -> Path:
    """Create a Desktop gate shortcut that prompts AppLock BEFORE launching Chrome."""
    out_dir = folder or _desktop_dir()
    lnk_path = out_dir / f"{_safe_filename(display_name)} (Locked Chrome).lnk"
    icon_file = chrome_user_data_dir() / profile_dir / "Google Profile.ico"
    chrome_exe = find_chrome_exe() or ""
    icon_loc = f"{icon_file},0" if icon_file.is_file() else (f"{chrome_exe},0" if chrome_exe else "")
    _create_lnk(
        lnk_path=lnk_path,
        target_exe=_pythonw_exe(),
        arguments=f'"{app_entry}" --launch-chrome "{profile_dir}"',
        working_dir=str(app_entry.parent),
        icon_location=icon_loc,
        description=f"AppLock Guard - {display_name}",
    )
    return lnk_path


def create_all_locked_chrome_shortcuts(
    store: ConfigStore,
    app_entry: Path,
    folder: Optional[Path] = None,
) -> list[Path]:
    """Create Desktop pre-launch gate shortcuts for every enabled locked Chrome profile."""
    created: list[Path] = []
    for r in store.list_chrome_rules():
        if r.enabled:
            created.append(create_chrome_gate_shortcut(app_entry, r.key, r.display_name, folder=folder))
    return created


def create_app_gate_shortcut(
    app_entry: Path,
    exe_path: str,
    display_name: str,
    folder: Optional[Path] = None,
) -> Path:
    """Create a Desktop gate shortcut that prompts AppLock BEFORE launching the app."""
    out_dir = folder or _desktop_dir()
    lnk_path = out_dir / f"{_safe_filename(display_name)} (Locked).lnk"
    _create_lnk(
        lnk_path=lnk_path,
        target_exe=_pythonw_exe(),
        arguments=f'"{app_entry}" --launch-app "{exe_path}"',
        working_dir=str(app_entry.parent),
        icon_location=f"{exe_path},0",
        description=f"AppLock Guard - {display_name}",
    )
    return lnk_path


def is_taskbar_chrome_wrapped(app_entry: Path) -> bool:
    """Return True if the Taskbar pinned Chrome shortcut routes through AppLock."""
    tb = Path(os.environ.get("APPDATA", "")) / r"Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar"
    if not tb.is_dir():
        return False
    marker = str(app_entry).lower()
    for lnk in tb.glob("*.lnk"):
        info = _read_lnk(lnk)
        if info and marker in info.get("arguments", "").lower():
            return True
    return False


def patch_existing_chrome_shortcuts(store: ConfigStore, app_entry: Path) -> list[str]:
    """Wrap Taskbar, Desktop, and Start Menu Chrome shortcuts so AppLock runs BEFORE Chrome."""
    locked_dirs = {r.key for r in store.list_chrome_rules() if r.enabled}
    if not locked_dirs:
        return []

    patched: list[str] = []
    pw = _pythonw_exe()
    backups = store.get_shortcut_backups()
    chrome_exe = find_chrome_exe() or ""

    for root in _user_shortcut_roots():
        if not root.is_dir():
            continue
        for lnk in root.rglob("*.lnk"):
            lnk_str = str(lnk)
            if lnk_str in backups:
                continue
            info = _read_lnk(lnk)
            if not info:
                continue
            target = info["target"].lower()
            if not target.endswith("chrome.exe"):
                continue

            pdir = parse_profile_dir_from_command(info["arguments"])
            if not pdir or pdir not in locked_dirs:
                # Leave generic Chrome.lnk unwrapped so Chrome's own normal window / native profile picker opens!
                continue
            new_args = f'"{app_entry}" --launch-chrome "{pdir}"'

            store.save_shortcut_backup(lnk_str, info)
            icon = info["icon"] or (f"{chrome_exe},0" if chrome_exe else "")
            _create_lnk(
                lnk_path=lnk,
                target_exe=pw,
                arguments=new_args,
                working_dir=str(app_entry.parent),
                icon_location=icon,
                description=info["description"] or "AppLock Guard - Google Chrome",
            )
            patched.append(lnk_str)
    return patched


def patch_existing_app_shortcuts(store: ConfigStore, app_entry: Path) -> list[str]:
    """Wrap Taskbar, Desktop, and Start Menu shortcuts pointing to locked .exe apps."""
    locked_apps = {r.key: r for r in store.list_app_rules() if r.enabled}
    if not locked_apps:
        return []

    patched: list[str] = []
    pw = _pythonw_exe()
    backups = store.get_shortcut_backups()

    for root in _user_shortcut_roots():
        if not root.is_dir():
            continue
        for lnk in root.rglob("*.lnk"):
            lnk_str = str(lnk)
            if lnk_str in backups:
                continue
            info = _read_lnk(lnk)
            if not info or not info["target"]:
                continue
            norm = normalize_exe_path(info["target"])
            if norm not in locked_apps:
                continue
            rule = locked_apps[norm]
            store.save_shortcut_backup(lnk_str, info)
            _create_lnk(
                lnk_path=lnk,
                target_exe=pw,
                arguments=f'"{app_entry}" --launch-app "{rule.exe_path}"',
                working_dir=str(app_entry.parent),
                icon_location=info["icon"] or f"{rule.exe_path},0",
                description=info["description"] or f"AppLock Guard - {rule.display_name}",
            )
            patched.append(lnk_str)
    return patched


def create_control_shortcuts(app_entry: Path, folder: Optional[Path] = None) -> tuple[Path, Path]:
    """Create Desktop shortcuts for AppLock Dashboard and Lock All Open Now (Ctrl+Alt+L)."""
    out_dir = folder or _desktop_dir()
    pw = _pythonw_exe()
    dash_lnk = out_dir / "AppLock Guard.lnk"
    lock_lnk = out_dir / "Lock All Open Now (AppLock).lnk"

    _create_lnk(
        lnk_path=dash_lnk,
        target_exe=pw,
        arguments=f'"{app_entry}"',
        working_dir=str(app_entry.parent),
        icon_location=r"%SystemRoot%\System32\shell32.dll,47",
        description="Open AppLock Guard Dashboard",
    )
    _create_lnk(
        lnk_path=lock_lnk,
        target_exe=pw,
        arguments=f'"{app_entry}" --lock-all',
        working_dir=str(app_entry.parent),
        icon_location=r"%SystemRoot%\System32\shell32.dll,44",
        description="Lock All Open Protected Apps & Chrome Profiles (Ctrl+Alt+L)",
    )
    return dash_lnk, lock_lnk


def restore_all_patched_shortcuts(store: ConfigStore) -> int:
    backups = store.get_shortcut_backups()
    restored = 0
    for lnk_str, info in list(backups.items()):
        lnk = Path(lnk_str)
        if lnk.parent.is_dir() and info.get("target"):
            try:
                _create_lnk(
                    lnk_path=lnk,
                    target_exe=info["target"],
                    arguments=info.get("arguments", ""),
                    working_dir=info.get("working_dir", ""),
                    icon_location=info.get("icon", ""),
                    description=info.get("description", ""),
                )
                restored += 1
            except Exception:
                pass
        store.remove_shortcut_backup(lnk_str)
    return restored
