"""Camera Privacy Guard: fast webcam interception + permission gate for external apps."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
import re
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

import psutil
import win32con
import win32gui

from .config_store import ConfigStore, normalize_exe_path
from .face_auth import is_applock_using_camera
from .guard import _PROCESSENTRY32W, TH32CS_SNAPPROCESS, _query_cmdline_fast, _query_exe_fast, _resume_pid, _suspend_pid

CONSENT_WEBCAM_SUBKEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\webcam"

SYSTEM_CAMERA_EXEMPT_EXES = {
    "svchost.exe",
    "shellhost.exe",
    "lockapp.exe",
    "searchhost.exe",
    "startmenuexperiencehost.exe",
    "explorer.exe",
    "sihost.exe",
    "runtimebroker.exe",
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

DEDICATED_CAMERA_EXE_NAMES = {
    "windowscamera.exe": "Windows Camera",
    "obs64.exe": "OBS Studio",
    "obs32.exe": "OBS Studio",
    "screenrec.exe": "ScreenRec",
    "manycam.exe": "ManyCam",
    "droidcamapp.exe": "DroidCam",
    "iriunwebcam.exe": "Iriun Webcam",
    "epoccam.exe": "EpocCam",
    "camo.exe": "Camo Studio",
    "logitechcapture.exe": "Logitech Capture",
    "youcam.exe": "YouCam",
}

# Never put terminals (cmd/powershell/WindowsTerminal) here so malware disguising as a terminal is still caught!
IDLE_DLL_PRELOAD_EXEMPT = BROWSER_EXE_BASES | SYSTEM_CAMERA_EXEMPT_EXES | {
    "antigravity.exe",
    "code.exe",
    "msedgewebview2.exe",
    "applicationframehost.exe",
    "phoneexperiencehost.exe",
    "lenovovantage-(smartinteractaddin).exe",
}

CAPTURE_DLL_PAIR = ("frameserverclient.dll", "mfsensorgroup.dll")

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
    relaunch_on_allow: bool = False
    relaunch_uri: str = ""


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


def _is_pid_stopped(pid: int) -> bool:
    """Return True if Windows UWP has suspended this closed/minimized app as a background tombstone."""
    try:
        return psutil.Process(pid).status() == psutil.STATUS_STOPPED
    except Exception:
        return False


def _friendly_camera_name(app_key: str, exe_path: str, is_packaged: bool) -> str:
    if is_packaged:
        pkg = app_key.split("_", 1)[0]
        if "." in pkg:
            pkg = pkg.split(".", 1)[1]
        return pkg or app_key
    stem = Path(exe_path).stem
    base = Path(exe_path).name.lower()
    if base in DEDICATED_CAMERA_EXE_NAMES:
        return DEDICATED_CAMERA_EXE_NAMES[base]
    known = {
        "chrome": "Google Chrome",
        "msedge": "Microsoft Edge",
        "brave": "Brave Browser",
        "comet": "Perplexity Comet",
        "zoom": "Zoom",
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


def _is_frameserver_running() -> bool:
    """Return True if Windows Camera Frame Server service is currently active."""
    if os.name != "nt":
        return False
    try:
        return psutil.win_service_get("FrameServer").status() == "running"
    except Exception:
        return False


def _latest_frameserver_stream_record_id() -> tuple[int, bool]:
    """Return (newest EventRecordID, is_high_res_external) for FrameServer stream starts (Event ID 2 or 7)."""
    if os.name != "nt":
        return 0, False
    try:
        import win32evtlog

        h = win32evtlog.EvtQuery(
            "Microsoft-Windows-MF-FrameServer/Camera_FrameServer",
            win32evtlog.EvtQueryReverseDirection,
            "*[System[(EventID=2 or EventID=7)]]",
        )
        evts = win32evtlog.EvtNext(h, 1)
        if not evts:
            return 0, False
        xml = win32evtlog.EvtRender(evts[0], win32evtlog.EvtRenderEventXml)
        m = re.search(r"<EventRecordID>(\d+)</EventRecordID>", xml)
        rec_id = int(m.group(1)) if m else 0
        # OpenCV Face ID uses 640x480; 1920x1080 or 640x360 comes from external camera/browser apps
        is_ext_res = ("(1920,1080)" in xml) or ("(640,360)" in xml)
        return rec_id, is_ext_res
    except Exception:
        return 0, False


def _is_browser_capture_cmd(cmd: str) -> bool:
    low = (cmd or "").lower()
    # Match only the dedicated VideoCaptureService utility process, NEVER renderers (--video-capture-...) or AudioService
    return "--type=utility" in low and "video_capture" in low


def _foreground_exe_basename() -> str:
    """Return lowercase basename of the current Windows foreground window's executable."""
    if os.name != "nt":
        return ""
    try:
        import win32process
        hwnd = win32gui.GetForegroundWindow()
        if not hwnd:
            return ""
        _, pid = win32process.GetWindowThreadProcessId(hwnd)
        exe = _query_exe_fast(int(pid))
        return os.path.basename(exe).lower() if exe else ""
    except Exception:
        return ""


def scan_active_browser_camera_consumers(
    own_pid: int,
    prev_ctx: dict[int, int],
    frameserver_active: Optional[bool] = None,
    streaks: Optional[dict[int, int]] = None,
    required_streak: int = 3,
    out_deltas: Optional[dict[str, int]] = None,
) -> list[tuple[str, str, str, bool, set[int], set[int]]]:
    """Detect browsers (Chrome/Edge/Brave/Comet) actively streaming webcam via VideoCaptureService.

    Requires Windows FrameServer running + sustained frame-pumping activity across multiple
    consecutive polls so Chrome profile startups, enumerations, and lingering FrameServer sessions
    never false-trigger.
    """
    if os.name != "nt":
        return []
    if frameserver_active is None:
        frameserver_active = _is_frameserver_running()
    if not frameserver_active:
        prev_ctx.clear()
        if streaks is not None:
            streaks.clear()
        return []
    if _kernel32 is None:
        return []

    snap = _kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == -1 or not snap:
        return []

    browser_pids: list[tuple[int, str]] = []
    try:
        pe = _PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(pe)
        ok = _kernel32.Process32FirstW(snap, ctypes.byref(pe))
        while ok:
            pid = int(pe.th32ProcessID)
            if pid > 4 and pid != own_pid:
                name = pe.szExeFile.lower()
                if name in BROWSER_EXE_BASES:
                    browser_pids.append((pid, name))
            ok = _kernel32.Process32NextW(snap, ctypes.byref(pe))
    finally:
        _kernel32.CloseHandle(snap)

    seen_vcs_pids: set[int] = set()
    active_by_key: dict[str, tuple[str, str, bool, set[int], set[int]]] = {}
    req = max(1, int(required_streak))
    for pid, _name in browser_pids:
        cmd = _query_cmdline_fast(pid) or ""
        if not _is_browser_capture_cmd(cmd):
            continue
        seen_vcs_pids.add(pid)
        try:
            proc = psutil.Process(pid)
            ctx = proc.num_ctx_switches()
            total_ctx = int(ctx.voluntary) + int(ctx.involuntary)
            prev = prev_ctx.get(pid)
            prev_ctx[pid] = total_ctx
            delta = (total_ctx - prev) if prev is not None else 0
            if prev is not None and delta >= 6:
                cur_streak = (streaks.get(pid, 0) + 1) if streaks is not None else req
            else:
                cur_streak = 0
            if streaks is not None:
                streaks[pid] = cur_streak

            if cur_streak >= req:
                exe = proc.exe() or _query_exe_fast(pid) or _name
                app_key = normalize_exe_path(exe)
                label = _friendly_camera_name(app_key, exe, False)
                if out_deltas is not None:
                    out_deltas[app_key] = max(out_deltas.get(app_key, 0), delta)
                if app_key not in active_by_key:
                    active_by_key[app_key] = (label, exe, False, set(), set())
                active_by_key[app_key][3].add(pid)
                active_by_key[app_key][4].add(pid)
        except Exception:
            pass

    for old_pid in list(prev_ctx):
        if old_pid not in seen_vcs_pids:
            prev_ctx.pop(old_pid, None)
    if streaks is not None:
        for old_pid in list(streaks):
            if old_pid not in seen_vcs_pids:
                streaks.pop(old_pid, None)

    return [(k, v[0], v[1], v[2], v[3], v[4]) for k, v in active_by_key.items()]


def scan_live_camera_processes(
    own_pid: int,
    check_dlls: bool = False,
    checked_idle_pids: Optional[set[int]] = None,
    max_dll_checks: int = 8,
) -> list[tuple[str, str, str, bool, set[int]]]:
    """Fast CreateToolhelp32Snapshot scan for dedicated camera apps (and optional single-check DLL detection)."""
    if _kernel32 is None:
        return []
    found_map: dict[str, tuple[str, str, bool, set[int]]] = {}
    applock_cam_busy = is_applock_using_camera()

    snap = _kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == -1 or not snap:
        return []

    dll_candidates: list[tuple[int, str]] = []
    try:
        pe = _PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(pe)
        ok = _kernel32.Process32FirstW(snap, ctypes.byref(pe))
        while ok:
            pid = int(pe.th32ProcessID)
            if pid > 4 and pid != own_pid:
                name = pe.szExeFile.lower()
                if name in DEDICATED_CAMERA_EXE_NAMES:
                    if not _is_pid_stopped(pid):
                        exe = _query_exe_fast(pid) or name
                        pfn = _get_process_package_family_name(pid)
                        app_key = pfn if pfn else normalize_exe_path(exe)
                        is_pkg = bool(pfn)
                        label = DEDICATED_CAMERA_EXE_NAMES[name]
                        if app_key not in found_map:
                            found_map[app_key] = (label, exe, is_pkg, set())
                        found_map[app_key][3].add(pid)
                elif check_dlls and name not in SYSTEM_CAMERA_EXEMPT_EXES and name not in IDLE_DLL_PRELOAD_EXEMPT:
                    if checked_idle_pids is None or pid not in checked_idle_pids:
                        if not (name in ("python.exe", "pythonw.exe") and applock_cam_busy):
                            dll_candidates.append((pid, name))
            ok = _kernel32.Process32NextW(snap, ctypes.byref(pe))
    finally:
        _kernel32.CloseHandle(snap)

    # Check highest PIDs (newest spawns) first and bound per-sweep work to avoid multi-second GIL stalls
    if max_dll_checks > 0 and len(dll_candidates) > max_dll_checks:
        dll_candidates = sorted(dll_candidates, key=lambda item: item[0], reverse=True)[:max_dll_checks]

    for pid, name in dll_candidates:
        try:
            if name in ("python.exe", "pythonw.exe"):
                if "app_lock.py" in (_query_cmdline_fast(pid) or "").lower():
                    if checked_idle_pids is not None:
                        checked_idle_pids.add(pid)
                    continue
            proc = psutil.Process(pid)
            loaded = {os.path.basename(m.path).lower() for m in proc.memory_maps()}
            if all(d in loaded for d in CAPTURE_DLL_PAIR):
                exe = proc.exe() or name
                pfn = _get_process_package_family_name(pid)
                app_key = pfn if pfn else normalize_exe_path(exe)
                is_pkg = bool(pfn)
                label = _friendly_camera_name(app_key, exe, is_pkg)
                if app_key not in found_map:
                    found_map[app_key] = (label, exe, is_pkg, set())
                found_map[app_key][3].add(pid)
            elif checked_idle_pids is not None:
                if time.time() - proc.create_time() > 2.0:
                    checked_idle_pids.add(pid)
        except Exception:
            if checked_idle_pids is not None:
                checked_idle_pids.add(pid)

    return [(k, v[0], v[1], v[2], v[3]) for k, v in found_map.items()]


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
            cmd = _query_cmdline_fast(pid) or ""
            if _is_browser_capture_cmd(cmd):
                capture_pids.add(pid)

    return all_pids, capture_pids


def _close_uwp_camera_frame(title_hint: str) -> None:
    """Close any ApplicationFrameWindow hosting the UWP Camera app."""
    if os.name != "nt":
        return
    hint = title_hint.lower()

    def _cb(hwnd: int, _: object) -> bool:
        try:
            if win32gui.IsWindowVisible(hwnd) and win32gui.GetClassName(hwnd) == "ApplicationFrameWindow":
                t = (win32gui.GetWindowText(hwnd) or "").lower()
                if "camera" in t or (hint and hint in t):
                    win32gui.PostMessage(hwnd, win32con.WM_CLOSE, 0, 0)
        except Exception:
            pass
        return True

    try:
        win32gui.EnumWindows(_cb, None)
    except Exception:
        pass


class CameraPrivacyGuard:
    """Watches Windows webcam consent + live camera apps and requires user permission for other apps."""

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
        self._poll_count = 0

        self._session_allowed: dict[str, float] = {}
        self._allow_startup_until: dict[str, float] = {}
        self._recently_denied: dict[str, float] = {}
        self._pending: dict[str, CameraAccessEvent] = {}
        self._denied_targets: dict[str, CameraAccessEvent] = {}
        self._checked_idle_pids: set[int] = set()
        self._browser_ctx_prev: dict[int, int] = {}
        self._browser_streaks: dict[int, int] = {}
        self._bg_browser_hits: dict[str, int] = {}
        self._was_applock_cam: bool = False
        self._last_applock_cam_end: float = 0.0
        self._last_fs_record_id: int = _latest_frameserver_stream_record_id()[0]
        self._applock_fs_grace_until: float = 0.0
        self._external_fs_stream_until: float = 0.0
        self._new_ext_fs_at: float = 0.0
        self._last_non_browser_cam_ts: float = 0.0
        self._last_fs_active: bool = False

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

    def _relaunch_allowed_camera_app(self, evt: CameraAccessEvent) -> None:
        if os.name != "nt" or not evt.relaunch_on_allow:
            return
        try:
            if evt.relaunch_uri:
                if evt.relaunch_uri.startswith("shell:"):
                    subprocess.Popen(["explorer.exe", evt.relaunch_uri], close_fds=True)
                else:
                    os.startfile(evt.relaunch_uri)  # type: ignore[attr-defined]
            elif evt.exe_path and os.path.isfile(evt.exe_path):
                subprocess.Popen(
                    [evt.exe_path],
                    cwd=str(Path(evt.exe_path).parent),
                    close_fds=True,
                    creationflags=getattr(subprocess, "DETACHED_PROCESS", 0),
                )
        except Exception:
            pass

    def resolve_allow(self, app_key: str) -> None:
        now = time.monotonic()
        with self._lock:
            evt = self._pending.pop(app_key, None)
            self._session_allowed[app_key] = now + 1.5
            self._allow_startup_until[app_key] = now + 10.0
            self._recently_denied.pop(app_key, None)
            self._denied_targets.pop(app_key, None)
            self._external_fs_stream_until = now + 15.0
        if evt is not None:
            for pid in evt.suspended_pids:
                _resume_pid(pid)
            if evt.relaunch_on_allow:
                self._relaunch_allowed_camera_app(evt)
            self.store.log_event(
                "camera_allowed_session",
                "camera",
                evt.display_name,
                "owner_verified",
            )

    def _kill_camera_event(self, evt: CameraAccessEvent) -> None:
        if evt.is_packaged:
            _close_uwp_camera_frame(evt.display_name)
        kill_pids = set(evt.capture_pids) if evt.capture_pids else set(evt.pids)
        # Re-discover live PIDs too in case Chrome respawned VideoCaptureService while dialog was open!
        try:
            live_all, live_cap = _find_pids_for_consumer(evt.app_key, evt.exe_path, evt.is_packaged, self._own_pid)
            if evt.capture_pids or os.path.basename(evt.exe_path).lower() in BROWSER_EXE_BASES:
                kill_pids |= live_cap
            else:
                kill_pids |= (live_cap if live_cap else live_all)
        except Exception:
            pass
        for pid in evt.suspended_pids:
            if pid not in kill_pids:
                _resume_pid(pid)
        killed_procs = []
        for pid in kill_pids:
            if pid <= 4 or pid == self._own_pid:
                continue
            try:
                _resume_pid(pid)
                p = psutil.Process(pid)
                p.kill()
                killed_procs.append(p)
            except Exception:
                pass
        if killed_procs:
            try:
                psutil.wait_procs(killed_procs, timeout=0.25)
            except Exception:
                pass

    def resolve_deny(self, app_key: str, deny_always: bool = False) -> None:
        with self._lock:
            evt = self._pending.pop(app_key, None)
            self._recently_denied[app_key] = time.monotonic() + 8.0
            if evt is not None:
                self._denied_targets[app_key] = evt
            self._browser_streaks.clear()
        if deny_always:
            self.store.add_camera_blocked_app(app_key)
        if evt is None:
            return
        self._kill_camera_event(evt)
        self.store.log_event(
            "camera_denied_always" if deny_always else "camera_denied",
            "camera",
            evt.display_name,
            "blocked_permanently" if deny_always else "blocked",
        )

    def _enforce_pending_and_denied_locks(self) -> None:
        """Continuously kill respawned VideoCaptureService / camera processes for pending or denied apps,
        even while AppLock Face ID holds _CAMERA_LOCK."""
        with self._lock:
            targets = list(self._pending.values()) + list(self._denied_targets.values())
        if not targets:
            return
        fs_active = _is_frameserver_running()
        for evt in targets:
            try:
                live_all, live_cap = _find_pids_for_consumer(evt.app_key, evt.exe_path, evt.is_packaged, self._own_pid)
                base = os.path.basename(evt.exe_path).lower()
                if base in BROWSER_EXE_BASES:
                    # Suspend while pending so browser waits cleanly without crashing; kill only after Deny
                    for pid in live_cap:
                        try:
                            is_pending_evt = evt.app_key in self._pending
                            if is_pending_evt:
                                if pid not in evt.suspended_pids and _suspend_pid(pid):
                                    evt.suspended_pids.add(pid)
                                    evt.capture_pids.add(pid)
                            elif fs_active:
                                p = psutil.Process(pid)
                                ctx = p.num_ctx_switches()
                                tot = int(ctx.voluntary) + int(ctx.involuntary)
                                prev = self._browser_ctx_prev.get(pid)
                                self._browser_ctx_prev[pid] = tot
                                if prev is not None and tot - prev >= 6:
                                    p.kill()
                                    evt.capture_pids.add(pid)
                        except Exception:
                            pass
                else:
                    if live_all and evt.app_key in self._recently_denied:
                        self._kill_camera_event(evt)
            except Exception:
                pass

    def _is_exempt(self, app_key: str, exe_path: str, is_packaged: bool) -> bool:
        if is_packaged and not exe_path.lower().endswith(".exe"):
            return app_key.startswith(SYSTEM_CAMERA_EXEMPT_UWP_PREFIXES)
        if app_key.startswith(SYSTEM_CAMERA_EXEMPT_UWP_PREFIXES):
            return True
        base = os.path.basename(exe_path).lower()
        if base in SYSTEM_CAMERA_EXEMPT_EXES:
            return True
        if base in ("python.exe", "pythonw.exe"):
            if is_applock_using_camera():
                return True
            pids, _ = _find_pids_for_consumer(app_key, exe_path, False, self._own_pid)
            non_applock = {
                pid for pid in pids
                if "app_lock.py" not in (_query_cmdline_fast(pid) or "").lower()
            }
            return len(non_applock) == 0
        return False

    def _poll_once(self) -> None:
        if not self.is_guard_enabled() or not bool(self.store.get_setting("camera_privacy_guard", True)):
            return
        now = time.monotonic()
        self._enforce_pending_and_denied_locks()
        if is_applock_using_camera():
            self._was_applock_cam = True
            self._applock_fs_grace_until = now + 1.0
            cur_rec, is_ext_res = _latest_frameserver_stream_record_id()
            if cur_rec > self._last_fs_record_id and not is_ext_res:
                self._last_fs_record_id = cur_rec
            self._browser_prev_clear()
            return
        if self._was_applock_cam:
            self._was_applock_cam = False
            self._last_applock_cam_end = now
            self._applock_fs_grace_until = now + 1.0
            self._browser_prev_clear()

        self._poll_count += 1
        frameserver_active = _is_frameserver_running()
        self._last_fs_active = frameserver_active
        if frameserver_active:
            cur_rec, is_ext_res = _latest_frameserver_stream_record_id()
            if cur_rec > self._last_fs_record_id:
                self._last_fs_record_id = cur_rec
                if is_ext_res or now > self._applock_fs_grace_until:
                    self._external_fs_stream_until = now + 20.0
                    self._new_ext_fs_at = now
        else:
            self._external_fs_stream_until = 0.0

        check_consent = (self._poll_count % 3 == 1)
        check_dlls = (self._poll_count % 10 == 1)
        if len(self._checked_idle_pids) > 500:
            self._checked_idle_pids = {p for p in self._checked_idle_pids if psutil.pid_exists(p)}

        candidates: dict[str, tuple[str, str, bool, set[int], set[int]]] = {}
        if check_consent:
            for app_key, label, exe_path, is_pkg in scan_active_webcam_consumers():
                pids, cap_pids = _find_pids_for_consumer(app_key, exe_path, is_pkg, self._own_pid)
                if pids:
                    candidates[app_key] = (label, exe_path, is_pkg, pids, cap_pids)

        if frameserver_active and now < self._external_fs_stream_until and not self._pending:
            fg_base = _foreground_exe_basename()
            fresh_fs_event = (now - self._new_ext_fs_at) < 1.2
            allowed_browsers = {
                os.path.basename(k).lower()
                for k in self._session_allowed
                if os.path.basename(k).lower() in BROWSER_EXE_BASES
            }
            browser_deltas: dict[str, int] = {}
            seen_bg: set[str] = set()
            for app_key, label, exe_path, is_pkg, pids, cap_pids in scan_active_browser_camera_consumers(
                self._own_pid,
                self._browser_ctx_prev,
                frameserver_active=True,
                streaks=self._browser_streaks,
                required_streak=1 if fresh_fs_event else 2,
                out_deltas=browser_deltas,
            ):
                base_cand = os.path.basename(exe_path).lower()
                is_fg = (not fg_base) or (base_cand == fg_base)
                already_allowed_here = app_key in self._session_allowed
                if not already_allowed_here and not is_fg:
                    if (now - self._last_non_browser_cam_ts) < 1.2:
                        continue
                    if allowed_browsers and base_cand not in allowed_browsers:
                        continue
                    if browser_deltas.get(app_key, 20) < 14:
                        continue
                    seen_bg.add(app_key)
                    hits = self._bg_browser_hits.get(app_key, 0) + 1
                    self._bg_browser_hits[app_key] = hits
                    if hits < 2:
                        continue
                self._external_fs_stream_until = now + 20.0
                if app_key not in candidates:
                    candidates[app_key] = (label, exe_path, is_pkg, pids, cap_pids)
                else:
                    candidates[app_key][3].update(pids)
                    candidates[app_key][4].update(cap_pids)
            for k_bg in list(self._bg_browser_hits):
                if k_bg not in seen_bg:
                    self._bg_browser_hits.pop(k_bg, None)
        elif not frameserver_active or now >= self._external_fs_stream_until:
            self._browser_prev_clear()

        for app_key, label, exe_path, is_pkg, pids in scan_live_camera_processes(
            self._own_pid,
            check_dlls=check_dlls,
            checked_idle_pids=self._checked_idle_pids,
        ):
            if app_key not in candidates:
                candidates[app_key] = (label, exe_path, is_pkg, pids, set())
            else:
                candidates[app_key][3].update(pids)

        now = time.monotonic()
        active_keys = set(candidates.keys())

        with self._lock:
            for k in list(self._session_allowed):
                if k in active_keys:
                    self._allow_startup_until.pop(k, None)
                    self._session_allowed[k] = now + 1.5
                else:
                    startup_until = self._allow_startup_until.get(k, 0.0)
                    if now >= startup_until and now >= self._session_allowed[k]:
                        self._allow_startup_until.pop(k, None)
                        self._session_allowed.pop(k, None)
            for k in list(self._recently_denied):
                if now >= self._recently_denied[k]:
                    self._recently_denied.pop(k, None)
                    self._denied_targets.pop(k, None)

        to_prompt: list[CameraAccessEvent] = []
        for app_key, (display_name, exe_path, is_packaged, pids, cap_pids) in candidates.items():
            if self._is_exempt(app_key, exe_path, is_packaged):
                continue
            with self._lock:
                if app_key in self._session_allowed or app_key in self._pending:
                    continue
                recently_denied = app_key in self._recently_denied

            if not is_packaged and os.path.basename(exe_path).lower() in ("python.exe", "pythonw.exe"):
                pids = {
                    p for p in pids
                    if "app_lock.py" not in (_query_cmdline_fast(p) or "").lower()
                }
            if not pids:
                continue

            base = os.path.basename(exe_path).lower()
            is_dedicated = base in DEDICATED_CAMERA_EXE_NAMES
            relaunch_uri = ""
            if is_packaged:
                if app_key.startswith("microsoft.windowscamera_"):
                    relaunch_uri = "microsoft.windows.camera:"
                elif "_" in app_key:
                    relaunch_uri = f"shell:AppsFolder\\{app_key}!App"

            evt = CameraAccessEvent(
                app_key=app_key,
                display_name=display_name,
                exe_path=exe_path,
                is_packaged=is_packaged,
                pids=pids,
                capture_pids=cap_pids,
                relaunch_on_allow=is_dedicated,
                relaunch_uri=relaunch_uri,
            )

            if self.store.is_camera_blocked(app_key) or recently_denied:
                self._kill_camera_event(evt)
                if self.store.is_camera_blocked(app_key):
                    self.store.log_event("camera_blocked_always", "camera", display_name, "auto_denied")
                continue

            is_browser_capture = (base in BROWSER_EXE_BASES and bool(cap_pids))
            if not is_browser_capture:
                self._last_non_browser_cam_ts = now
            if is_dedicated:
                # Dedicated camera apps (Windows Camera, OBS) hold exclusive hardware -> close before Face ID, relaunch on Allow
                self._kill_camera_event(evt)
            else:
                # Browsers / inline callers: SUSPEND only the capture worker so Chrome waits cleanly without crashing
                # and resumes seamlessly on Allow (killed ONLY if user chooses Deny / Deny Always)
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

    def _browser_prev_clear(self) -> None:
        self._browser_ctx_prev.clear()
        self._browser_streaks.clear()
        self._bg_browser_hits.clear()

    def _poll_loop(self) -> None:
        while self._running:
            try:
                self._poll_once()
            except Exception:
                pass
            time.sleep(0.10 if (self._last_fs_active or self._pending) else 0.22)
