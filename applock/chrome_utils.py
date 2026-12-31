"""Chrome profile discovery and ultra-fast HWND -> profile mapping."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import json
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

_PROFILE_FLAG_RE = re.compile(
    r'--profile-directory=(?:"([^"]+)"|([^\s"]+))',
    re.IGNORECASE,
)


@dataclass
class ChromeProfileInfo:
    profile_dir: str      # e.g. "Default", "Profile 12", "__guest__"
    name: str             # e.g. "Personal", "RVCE"
    gaia_name: str = ""
    user_name: str = ""
    avatar_path: str = ""

    @property
    def label(self) -> str:
        if self.name and self.gaia_name and self.gaia_name.lower() not in self.name.lower():
            return f"{self.name} ({self.gaia_name})"
        return self.name or self.profile_dir


def find_chrome_exe() -> Optional[str]:
    candidates = [
        os.path.join(os.environ.get("PROGRAMFILES", r"C:\Program Files"), r"Google\Chrome\Application\chrome.exe"),
        os.path.join(os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)"), r"Google\Chrome\Application\chrome.exe"),
        os.path.join(os.environ.get("LOCALAPPDATA", ""), r"Google\Chrome\Application\chrome.exe"),
    ]
    for path in candidates:
        if path and os.path.isfile(path):
            return path
    return None


def chrome_user_data_dir() -> Path:
    return Path(os.environ.get("LOCALAPPDATA", "")) / "Google" / "Chrome" / "User Data"


def get_last_used_chrome_profile() -> Optional[str]:
    """Return Chrome's last_used profile folder from Local State (e.g. 'Default' or 'Profile 11')."""
    local_state = chrome_user_data_dir() / "Local State"
    if not local_state.is_file():
        return None
    try:
        data = json.loads(local_state.read_text(encoding="utf-8"))
        val = data.get("profile", {}).get("last_used")
        return str(val) if val else None
    except Exception:
        return None


def discover_chrome_profiles() -> list[ChromeProfileInfo]:
    """Read Chrome's Local State to enumerate all Chrome profiles (no cookies/tabs/passwords touched)."""
    ud = chrome_user_data_dir()
    local_state = ud / "Local State"
    if not local_state.is_file():
        return []
    try:
        data = json.loads(local_state.read_text(encoding="utf-8"))
    except Exception:
        return []
    cache = data.get("profile", {}).get("info_cache", {})
    profiles: list[ChromeProfileInfo] = []
    for pdir, info in cache.items():
        if not isinstance(info, dict):
            continue
        pic = ud / pdir / "Google Profile Picture.png"
        ico = ud / pdir / "Google Profile.ico"
        avatar = str(pic) if pic.is_file() else (str(ico) if ico.is_file() else "")
        profiles.append(
            ChromeProfileInfo(
                profile_dir=pdir,
                name=str(info.get("name") or pdir),
                gaia_name=str(info.get("gaia_given_name") or info.get("gaia_name") or ""),
                user_name=str(info.get("user_name") or ""),
                avatar_path=avatar,
            )
        )
    profiles.sort(key=lambda p: (0 if p.profile_dir == "Default" else 1, p.label.lower()))
    return profiles


def parse_profile_dir_from_command(cmd: str) -> Optional[str]:
    if not cmd:
        return None
    if re.search(r'(?:^|\s)--guest(?:\s|$)', cmd, re.IGNORECASE):
        return "__guest__"
    m = _PROFILE_FLAG_RE.search(cmd)
    if not m:
        return None
    return (m.group(1) or m.group(2) or "").strip() or None


def launch_chrome_profile(profile_dir: str, chrome_exe: Optional[str] = None) -> bool:
    exe = chrome_exe or find_chrome_exe()
    if not exe:
        return False
    flag = "--guest" if profile_dir == "__guest__" else f"--profile-directory={profile_dir}"
    subprocess.Popen(
        [exe, flag],
        close_fds=True,
        creationflags=getattr(subprocess, "DETACHED_PROCESS", 0),
    )
    return True


# ---------------------------------------------------------------------------
# Ultra-fast HWND -> IPropertyStore -> PKEY_AppUserModel_RelaunchCommand
# ---------------------------------------------------------------------------

class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wt.DWORD),
        ("Data2", wt.WORD),
        ("Data3", wt.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class _PROPERTYKEY(ctypes.Structure):
    _fields_ = [("fmtid", _GUID), ("pid", wt.DWORD)]


class _PROPVARIANT(ctypes.Structure):
    _fields_ = [
        ("vt", wt.USHORT),
        ("wReserved1", wt.WORD),
        ("wReserved2", wt.WORD),
        ("wReserved3", wt.WORD),
        ("ptr", ctypes.c_void_p),
        ("pad", ctypes.c_ulonglong),
    ]


def _make_guid(d1: int, d2: int, d3: int, tail: bytes) -> _GUID:
    return _GUID(d1, d2, d3, (ctypes.c_ubyte * 8)(*tail))


_IID_IPropertyStore = _make_guid(0x886D8EEB, 0x8CF2, 0x4446, bytes([0x8D, 0x02, 0xCD, 0xBA, 0x1D, 0xBD, 0xCF, 0x99]))
_FMTID_APPUSERMODEL = _make_guid(0x9F4C2855, 0x9F79, 0x4B39, bytes([0xA8, 0xD0, 0xE1, 0xD4, 0x2D, 0xE1, 0xD5, 0xF3]))
_PKEY_RELAUNCH_COMMAND = _PROPERTYKEY(_FMTID_APPUSERMODEL, 2)
_PKEY_APPUSERMODEL_ID = _PROPERTYKEY(_FMTID_APPUSERMODEL, 5)
_PKEY_RELAUNCH_DISPLAY_NAME = _PROPERTYKEY(_FMTID_APPUSERMODEL, 4)

_VT_LPWSTR = 31

if os.name == "nt":
    _SHGetPropertyStoreForWindow = ctypes.windll.shell32.SHGetPropertyStoreForWindow
    _SHGetPropertyStoreForWindow.argtypes = [wt.HWND, ctypes.POINTER(_GUID), ctypes.POINTER(ctypes.c_void_p)]
    _SHGetPropertyStoreForWindow.restype = ctypes.HRESULT
    _PropVariantClear = ctypes.windll.ole32.PropVariantClear
    _PropVariantClear.argtypes = [ctypes.POINTER(_PROPVARIANT)]
    _PropVariantClear.restype = ctypes.HRESULT
else:
    _SHGetPropertyStoreForWindow = None
    _PropVariantClear = None


def get_window_app_user_model_props(hwnd: int) -> dict[str, str]:
    """Read AppUserModel RelaunchCommand, ID, and DisplayName from a window handle."""
    if _SHGetPropertyStoreForWindow is None or not hwnd:
        return {}
    store = ctypes.c_void_p()
    try:
        hr = _SHGetPropertyStoreForWindow(hwnd, ctypes.byref(_IID_IPropertyStore), ctypes.byref(store))
    except Exception:
        return {}
    if hr != 0 or not store.value:
        return {}

    result: dict[str, str] = {}
    try:
        vtbl = ctypes.cast(store.value, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p))).contents
        GetValue = ctypes.WINFUNCTYPE(
            ctypes.HRESULT, ctypes.c_void_p, ctypes.POINTER(_PROPERTYKEY), ctypes.POINTER(_PROPVARIANT)
        )(vtbl[5])
        Release = ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)(vtbl[2])

        for label, key in (
            ("relaunch_command", _PKEY_RELAUNCH_COMMAND),
            ("aumid", _PKEY_APPUSERMODEL_ID),
            ("display_name", _PKEY_RELAUNCH_DISPLAY_NAME),
        ):
            pv = _PROPVARIANT()
            try:
                hr_val = GetValue(store.value, ctypes.byref(key), ctypes.byref(pv))
            except OSError:
                continue
            if hr_val >= 0:
                try:
                    if pv.vt == _VT_LPWSTR and pv.ptr:
                        result[label] = ctypes.wstring_at(pv.ptr)
                finally:
                    _PropVariantClear(ctypes.byref(pv))
        Release(store.value)
    except Exception:
        pass
    return result


def is_chrome_relaunch_command(cmd: str) -> bool:
    """Return True if relaunch_command executes chrome.exe (handling spaces like 'Program Files')."""
    if not cmd:
        return False
    cmd_s = cmd.strip()
    if cmd_s.startswith('"'):
        exe_part = cmd_s[1:].split('"', 1)[0].lower()
    else:
        exe_part = cmd_s.split(" ", 1)[0].lower()
    return os.path.basename(exe_part) == "chrome.exe"


def get_chrome_profile_for_hwnd(hwnd: int, known_profiles: Optional[set[str]] = None) -> Optional[str]:
    """Determine the exact Google Chrome profile directory (e.g. 'Default', 'Profile 12').

    Rejects other Chromium browsers (e.g. Comet, Edge, Brave) that also use Chrome_WidgetWin_1.
    """
    props = get_window_app_user_model_props(hwnd)
    cmd = props.get("relaunch_command", "")
    aumid = props.get("aumid", "")

    if cmd:
        if not is_chrome_relaunch_command(cmd):
            return None
        pdir = parse_profile_dir_from_command(cmd)
        if pdir:
            return pdir

    if aumid == "Chrome":
        return "Default"
    if aumid.startswith("Chrome.UserData."):
        suffix = aumid[len("Chrome.UserData."):]
        if known_profiles:
            for kp in known_profiles:
                if kp.replace(" ", "") == suffix or kp == suffix:
                    return kp
        m = re.match(r"^(Profile)(\d+)$", suffix)
        if m:
            return f"{m.group(1)} {m.group(2)}"
        return suffix

    return None
