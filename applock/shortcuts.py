"""Create and restore pre-launch gate shortcuts for Chrome profiles and Windows apps.

Clicking a gate shortcut opens AppLock BEFORE Chrome or the app even launches.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import Optional

from .chrome_utils import find_chrome_exe, chrome_user_data_dir, parse_profile_dir_from_command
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


def patch_existing_chrome_shortcuts(store: ConfigStore, app_entry: Path) -> list[str]:
    """Wrap existing Desktop/Start Menu Chrome profile shortcuts so they launch through AppLock.

    Originals are backed up in DPAPI-encrypted config and can be restored anytime.
    """
    locked_dirs = {r.key for r in store.list_chrome_rules() if r.enabled}
    if not locked_dirs:
        return []

    search_roots = [
        _desktop_dir(),
        Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs",
    ]
    patched: list[str] = []
    pw = _pythonw_exe()
    backups = store.get_shortcut_backups()

    for root in search_roots:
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
            if not pdir:
                continue
            if pdir not in locked_dirs:
                continue
            store.save_shortcut_backup(lnk_str, info)
            _create_lnk(
                lnk_path=lnk,
                target_exe=pw,
                arguments=f'"{app_entry}" --launch-chrome "{pdir}"',
                working_dir=str(app_entry.parent),
                icon_location=info["icon"],
                description=info["description"] or f"AppLock Guard - {pdir}",
            )
            patched.append(lnk_str)
    return patched


def patch_existing_app_shortcuts(store: ConfigStore, app_entry: Path) -> list[str]:
    """Wrap existing Desktop/Start Menu shortcuts pointing to locked .exe apps."""
    locked_apps = {r.key: r for r in store.list_app_rules() if r.enabled}
    if not locked_apps:
        return []

    search_roots = [
        _desktop_dir(),
        Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs",
    ]
    patched: list[str] = []
    pw = _pythonw_exe()
    backups = store.get_shortcut_backups()

    for root in search_roots:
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
