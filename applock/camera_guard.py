"""Camera Privacy Guard: monitors Windows webcam access and prompts permission for any other app."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

import psutil

from .config_store import ConfigStore, normalize_exe_path
from .face_auth import is_applock_using_camera
from .guard import _query_cmdline_fast, _resume_pid, _suspend_pid

CONSENT_WEBCAM_SUBKEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam"

SYSTEM_CAMERA_EXEMPT_EXES = {
    "svchost.exe",
    "shellhost.exe",
    "lockapp.exe",
    "searchhost.exe",
    "startmenuexperiencehost.exe",
}
SYSTEM_CAMERA_EXEMPT_UWP_PREFIXES = (
    "microsoft.bioenrollment",
    "windows.immersivecontrolpanel",
    "microsoft.lockapp",
    "microsoftwindows.client",
)

BROWSER_EXE_BASES = {
    "chrome.exe",
    "msedge.exe",
    "brave.exe",
    "comet.exe",
    "opera.exe",
    "vivaldi.exe",
}

_kernel32 = ctypes.windll.kernel32 if os.name == "nt" else None


@dataclass
class CameraAccessEvent:
    app_key: str
    display_name: str
    exe_path: str
    is_packaged: bool
    pids: set[int] = field(default_factory=set)
    capture_pids: set[int] = field(default_factory=set)
    suspended_pids: set[int] = field(default_factory=set)


def _get_process_package_family_name(pid: int) -> str:
    if _kernel32 is None or pid <= 4:
        return ""
    GetPackageFamilyName = getattr(_kernel32, "GetPackageFamilyName", None)
    if GetPackageFamilyName is None:
        return ""
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    h = _kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return ""
    try:
        length = wt.UINT(256)
        buf = ctypes.create_unicode_buffer(256)
        rc = GetPackageFamilyName(h, ctypes.byref(length), buf)
        if rc == 0:
            return buf.value.lower()
        return ""
    except Exception:
        return ""
    finally:
        _kernel32.CloseHandle(h)


def _friendly_camera_name(app_key: str, exe_path: str, is_packaged: bool) -> str:
    if is_packaged:
        pkg = app_key.split("_", 1)[0]
        if "." in pkg:
            pkg = pkg.split(".", 1)[1]
        return pkg or app_key
    stem = Path(exe_path).stem
    known = {
        "chrome": "Google Chrome",
        "msedge": "Microsoft Edge",
        "brave": "Brave Browser",
        "comet": "Perplexity Comet",
        "zoom": "Zoom",
        "obs64": "OBS Studio",
        "teams": "Microsoft Teams",
        "ms-teams": "Microsoft Teams",
        "python": "Python Script",
        "pythonw": "Python Windowless App",
    }
    return known.get(stem.lower(), stem or exe_path)


def scan_active_webcam_consumers() -> list[tuple[str, str, str, bool]]:
    """Return active [(app_key, display_name, exe_path, is_packaged)] from Windows Webcam ConsentStore."""
    if os.name != "nt":
        return []
    import winreg

    active: list[tuple[str, str, str, bool]] = []
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, CONSENT_WEBCAM_SUBKEY) as root:
            idx = 0
            while True:
                try:
                    sub = winreg.EnumKey(root, idx)
                    idx += 1
                except OSError:
                    break
                if sub == "NonPackaged":
                    try:
                        with winreg.OpenKey(root, sub) as nk:
                            j = 0
                            while True:
                                try:
                                    nsub = winreg.EnumKey(nk, j)
                                    j += 1
                                except OSError:
                                    break
                                try:
                                    with winreg.OpenKey(nk, nsub) as ek:
                                        start_v, _ = winreg.QueryValueEx(ek, "LastUsedTimeStart")
                                        stop_v, _ = winreg.QueryValueEx(ek, "LastUsedTimeStop")
                                except OSError:
                                    continue
                                if int(start_v or 0) > 0 and int(stop_v or 0) == 0:
                                    exe_path = nsub.replace("#", "\\")
                                    app_key = normalize_exe_path(exe_path)
                                    active.append((app_key, _friendly_camera_name(app_key, exe_path, False), exe_path, False))
                    except OSError:
                        pass
                else:
                    try:
                        with winreg.OpenKey(root, sub) as sk:
                            start_v, _ = winreg.QueryValueEx(sk, "LastUsedTimeStart")
                            stop_v, _ = winreg.QueryValueEx(sk, "LastUsedTimeStop")
                    except OSError:
                        continue
                    if int(start_v or 0) > 0 and int(stop_v or 0) == 0:
                        app_key = sub.strip().lower()
                        active.append((app_key, _friendly_camera_name(sub, sub, True), sub, True))
    except OSError:
        pass
    return active


def _find_pids_for_consumer(
    app_key: str,
    exe_path: str,
    is_packaged: bool,
    own_pid: int,
) -> tuple[set[int], set[int]]:
    """Find live (all_matching_pids, video_capture_utility_pids) excluding AppLock itself."""
    all_pids: set[int] = set()
    capture_pids: set[int] = set()
    norm_target = normalize_exe_path(exe_path) if not is_packaged else ""
    base_target = os.path.basename(norm_target) if norm_target else ""

    for proc in psutil.process_iter(["pid", "exe"]):
        pid = int(proc.info.get("pid") or 0)
        if pid <= 4 or pid == own_pid:
            continue
        p_exe = proc.info.get("exe") or ""
        matched = False
        if is_packaged:
            pfn = _get_process_package_family_name(pid)
            if pfn and pfn == app_key:
                matched = True
            elif p_exe and app_key.split("_", 1)[0] in p_exe.lower():
                matched = True
        else:
            if p_exe and normalize_exe_path(p_exe) == norm_target:
                matched = True
        if not matched:
            continue

        all_pids.add(pid)
        if base_target in BROWSER_EXE_BASES:
            cmd = (_query_cmdline_fast(pid) or "").lower()
            if "video_capture" in cmd or "audioservice" in cmd or "--type=utility" in cmd and "capture" in cmd:
                capture_pids.add(pid)

    return all_pids, capture_pids


class CameraPrivacyGuard:
    """Watches Windows webcam consent activity and requires user permission for other apps."""

    def __init__(
        self,
        store: ConfigStore,
        is_guard_enabled: Callable[[], bool],
        on_permission_required: Callable[[CameraAccessEvent], None],
    ):
        self.store = store
        self.is_guard_enabled = is_guard_enabled
        self.on_permission_required = on_permission_required
        self._own_pid = os.getpid()
        self._lock = threading.RLock()
        self._running = False
        self._thread: Optional[threading.Thread] = None

        # app_key -> last seen active monotonic timestamp (keeps session-allowed active until app exits camera)
        self._session_allowed: dict[str, float] = {}
        self._pending: dict[str, CameraAccessEvent] = {}

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._poll_loop, name="AppLockCamPrivacy", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._running = False
        self.release_all()

    def release_all(self) -> None:
        with self._lock:
            pends = list(self._pending.values())
            self._pending.clear()
        for evt in pends:
            for pid in evt.suspended_pids:
                _resume_pid(pid)

    def resolve_allow(self, app_key: str, trust_always: bool = False) -> None:
        with self._lock:
            evt = self._pending.pop(app_key, None)
            self._session_allowed[app_key] = time.monotonic()
        if trust_always:
            self.store.add_camera_trusted_app(app_key)
        if evt is not None:
            for pid in evt.suspended_pids:
                _resume_pid(pid)
            self.store.log_event(
                "camera_trusted_always" if trust_always else "camera_allowed_session",
                "camera",
                evt.display_name,
                "master_password",
            )

    def resolve_deny(self, app_key: str) -> None:
        with self._lock:
            evt = self._pending.pop(app_key, None)
        if evt is None:
            return
        # For browsers, kill ONLY video capture utility PIDs when found so open tabs stay alive;
        # for standalone camera apps, kill all matching PIDs.
        kill_pids = evt.capture_pids if evt.capture_pids else evt.pids
        for pid in evt.suspended_pids:
            if pid not in kill_pids:
                _resume_pid(pid)
        for pid in kill_pids:
            if pid <= 4 or pid == self._own_pid:
                continue
            try:
                _resume_pid(pid)
                psutil.Process(pid).kill()
            except Exception:
                pass
        self.store.log_event("camera_denied", "camera", evt.display_name, "blocked")

    def _is_exempt(self, app_key: str, exe_path: str, is_packaged: bool) -> bool:
        if is_packaged:
            return app_key.startswith(SYSTEM_CAMERA_EXEMPT_UWP_PREFIXES)
        base = os.path.basename(exe_path).lower()
        if base in SYSTEM_CAMERA_EXEMPT_EXES:
            return True
        if base in ("python.exe", "pythonw.exe"):
            # Ignore AppLock's own process or whenever AppLock Face ID is scanning
            if is_applock_using_camera():
                return True
            pids, _ = _find_pids_for_consumer(app_key, exe_path, False, self._own_pid)
            # Filter out sibling --watchdog / --ifeo-gate AppLock processes
            non_applock = set()
            for pid in pids:
                cmd = (_query_cmdline_fast(pid) or "").lower()
                if "app_lock.py" not in cmd:
                    non_applock.add(pid)
            return len(non_applock) == 0
        return False

    def _poll_once(self) -> None:
        if not self.is_guard_enabled() or not bool(self.store.get_setting("camera_privacy_guard", True)):
            return
        consumers = scan_active_webcam_consumers()
        now = time.monotonic()
        active_keys = {c[0] for c in consumers}

        with self._lock:
            for k in list(self._session_allowed):
                if k in active_keys:
                    self._session_allowed[k] = now
                elif now - self._session_allowed[k] > 3.5:
                    # Wait 3.5s after camera stops before requiring fresh permission on next camera use
                    self._session_allowed.pop(k, None)

        to_prompt: list[CameraAccessEvent] = []
        for app_key, display_name, exe_path, is_packaged in consumers:
            if self._is_exempt(app_key, exe_path, is_packaged):
                continue
            if self.store.is_camera_trusted(app_key):
                continue
            with self._lock:
                if app_key in self._session_allowed or app_key in self._pending:
                    continue

            pids, cap_pids = _find_pids_for_consumer(app_key, exe_path, is_packaged, self._own_pid)
            if not is_packaged and os.path.basename(exe_path).lower() in ("python.exe", "pythonw.exe"):
                pids = {
                    p for p in pids
                    if "app_lock.py" not in (_query_cmdline_fast(p) or "").lower()
                }
            if not pids:
                continue

            evt = CameraAccessEvent(
                app_key=app_key,
                display_name=display_name,
                exe_path=exe_path,
                is_packaged=is_packaged,
                pids=pids,
                capture_pids=cap_pids,
            )
            targets = cap_pids if cap_pids else pids
            for pid in targets:
                if _suspend_pid(pid):
                    evt.suspended_pids.add(pid)

            with self._lock:
                self._pending[app_key] = evt
            to_prompt.append(evt)

        for evt in to_prompt:
            self.store.log_event("camera_prompted", "camera", evt.display_name, "awaiting_permission")
            try:
                self.on_permission_required(evt)
            except Exception:
                self.resolve_deny(evt.app_key)

    def _poll_loop(self) -> None:
        while self._running:
            try:
                self._poll_once()
            except Exception:
                pass
            time.sleep(0.15)
