"""Real-time Windows Guard: 20ms process-spawn suspend + WinEvent Chrome profile cloaking.

How it prevents locked apps/profiles from ever opening before unlock:
1. 20ms CreateToolhelp32Snapshot process watcher catches newly spawned locked .exe processes
   and immediately suspends them (NtSuspendProcess) BEFORE they create a window (0ms flash!).
2. WinEvent hooks (CREATE / SHOW / FOREGROUND / NAMECHANGE) + 50ms window poller catch
   Chrome profile windows (via IPropertyStore RelaunchCommand) even when Chrome is already
   running, and immediately cloak + SW_HIDE them before interaction.
3. Unlocks last ONLY for that open session; closing all windows of that app/profile (or clicking
   Lock All Now) clears the session so the very next open prompts again.
4. On Cancel/Close: closes the Chrome profile window (WM_CLOSE) or terminates the app process.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

import psutil
import win32con
import win32gui
import win32process

from .chrome_utils import (
    get_chrome_profile_for_hwnd,
    parse_profile_dir_from_command,
)
from .config_store import ConfigStore, LockRule, normalize_exe_path

EVENT_SYSTEM_FOREGROUND = 0x0003
EVENT_OBJECT_CREATE = 0x8000
EVENT_OBJECT_SHOW = 0x8002
EVENT_OBJECT_NAMECHANGE = 0x800C
WINEVENT_OUTOFCONTEXT = 0x0000
WINEVENT_SKIPOWNPROCESS = 0x0002

TH32CS_SNAPPROCESS = 0x00000002
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_SUSPEND_RESUME = 0x0800
PROCESS_TERMINATE = 0x0001
DWMWA_CLOAK = 13
DWMWA_CLOAKED = 14

PROTECTED_EXE_NAMES = {
    "winlogon.exe",
    "csrss.exe",
    "smss.exe",
    "services.exe",
    "lsass.exe",
    "dwm.exe",
    "svchost.exe",
    "explorer.exe",
    "sihost.exe",
    "fontdrvhost.exe",
}

# Console/CLI interpreters & UWP prelaunch hosts: NEVER suspend headless/prelaunch PIDs in _scan_processes;
# only intercept interactive visible windows in _check_hwnd.
HEADLESS_CLI_NAMES = {
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "windowsterminal.exe",
    "wt.exe",
    "taskkill.exe",
    "schtasks.exe",
    "sc.exe",
    "reg.exe",
    "wmic.exe",
}


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wt.DWORD),
        ("cntUsage", wt.DWORD),
        ("th32ProcessID", wt.DWORD),
        ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
        ("th32ModuleID", wt.DWORD),
        ("cntThreads", wt.DWORD),
        ("th32ParentProcessID", wt.DWORD),
        ("pcPriClassBase", wt.LONG),
        ("dwFlags", wt.DWORD),
        ("szExeFile", wt.WCHAR * 260),
    ]


_ntdll = ctypes.windll.ntdll if os.name == "nt" else None
_kernel32 = ctypes.windll.kernel32 if os.name == "nt" else None
_dwmapi = getattr(ctypes.windll, "dwmapi", None) if os.name == "nt" else None

if _kernel32 is not None:
    _kernel32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
    _kernel32.CreateToolhelp32Snapshot.restype = wt.HANDLE
    _kernel32.Process32FirstW.argtypes = [wt.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    _kernel32.Process32FirstW.restype = wt.BOOL
    _kernel32.Process32NextW.argtypes = [wt.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    _kernel32.Process32NextW.restype = wt.BOOL
    _kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    _kernel32.OpenProcess.restype = wt.HANDLE
    _kernel32.CloseHandle.argtypes = [wt.HANDLE]
    _kernel32.CloseHandle.restype = wt.BOOL
    _kernel32.QueryFullProcessImageNameW.argtypes = [
        wt.HANDLE, wt.DWORD, wt.LPWSTR, ctypes.POINTER(wt.DWORD),
    ]
    _kernel32.QueryFullProcessImageNameW.restype = wt.BOOL


def _cloak_hwnd(hwnd: int, cloak: bool) -> None:
    if _dwmapi is None or not hwnd:
        return
    try:
        val = ctypes.c_int(1 if cloak else 0)
        _dwmapi.DwmSetWindowAttribute(
            wt.HWND(hwnd), DWMWA_CLOAK, ctypes.byref(val), ctypes.sizeof(val)
        )
    except Exception:
        pass


def _hide_hwnd(hwnd: int) -> None:
    """Cloak via DWM (zero target-thread wait) and hide asynchronously (never deadlocks suspended PIDs!)."""
    _cloak_hwnd(hwnd, True)
    try:
        ctypes.windll.user32.ShowWindowAsync(wt.HWND(hwnd), win32con.SW_HIDE)
    except Exception:
        pass


def _show_hwnd(hwnd: int) -> None:
    _cloak_hwnd(hwnd, False)
    try:
        user32 = ctypes.windll.user32
        user32.ShowWindowAsync(wt.HWND(hwnd), win32con.SW_SHOW)
        if win32gui.IsIconic(hwnd):
            user32.ShowWindowAsync(wt.HWND(hwnd), win32con.SW_RESTORE)
    except Exception:
        pass


def _suspend_pid(pid: int) -> bool:
    if _ntdll is None or _kernel32 is None or pid <= 4 or pid == os.getpid():
        return False
    h = _kernel32.OpenProcess(PROCESS_SUSPEND_RESUME, False, pid)
    if not h:
        return False
    try:
        return _ntdll.NtSuspendProcess(h) == 0
    finally:
        _kernel32.CloseHandle(h)


def _resume_pid(pid: int) -> bool:
    if _ntdll is None or _kernel32 is None or pid <= 4 or pid == os.getpid():
        return False
    h = _kernel32.OpenProcess(PROCESS_SUSPEND_RESUME, False, pid)
    if not h:
        return False
    try:
        return _ntdll.NtResumeProcess(h) == 0
    finally:
        _kernel32.CloseHandle(h)


class _UNICODE_STRING(ctypes.Structure):
    _fields_ = [
        ("Length", wt.USHORT),
        ("MaximumLength", wt.USHORT),
        ("Buffer", wt.LPWSTR),
    ]


_ProcessCommandLineInformation = 60


def _query_cmdline_fast(pid: int) -> Optional[str]:
    if _ntdll is None or _kernel32 is None or pid <= 4:
        return None
    h = _kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return None
    try:
        sz = wt.ULONG(0)
        _ntdll.NtQueryInformationProcess(h, _ProcessCommandLineInformation, None, 0, ctypes.byref(sz))
        if sz.value == 0:
            return None
        buf = ctypes.create_string_buffer(sz.value)
        if _ntdll.NtQueryInformationProcess(h, _ProcessCommandLineInformation, buf, sz.value, ctypes.byref(sz)) != 0:
            return None
        us = ctypes.cast(buf, ctypes.POINTER(_UNICODE_STRING)).contents
        return us.Buffer[:us.Length // 2] if us.Buffer else ""
    except Exception:
        return None
    finally:
        _kernel32.CloseHandle(h)


def _query_exe_fast(pid: int) -> Optional[str]:
    if _kernel32 is None or pid <= 4:
        return None
    h = _kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        return None
    try:
        buf = ctypes.create_unicode_buffer(512)
        sz = wt.DWORD(512)
        if _kernel32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(sz)):
            return buf.value
        return None
    finally:
        _kernel32.CloseHandle(h)


def get_process_exe_path(pid: int) -> Optional[str]:
    p = _query_exe_fast(pid)
    if p:
        return p
    if pid <= 4:
        return None
    try:
        return psutil.Process(pid).exe()
    except Exception:
        return None


def _is_chrome_widget_hwnd(hwnd: int) -> bool:
    try:
        return win32gui.GetClassName(hwnd) == "Chrome_WidgetWin_1"
    except Exception:
        return False


def _is_dwm_cloaked(hwnd: int) -> bool:
    if _dwmapi is None or not hwnd:
        return False
    try:
        val = ctypes.c_int(0)
        hr = _dwmapi.DwmGetWindowAttribute(
            wt.HWND(hwnd), DWMWA_CLOAKED, ctypes.byref(val), ctypes.sizeof(val)
        )
        return hr == 0 and val.value != 0
    except Exception:
        return False


def _is_real_toplevel_window(hwnd: int, is_chrome: bool = False) -> bool:
    if not hwnd or not win32gui.IsWindow(hwnd):
        return False
    try:
        owner = win32gui.GetWindow(hwnd, win32con.GW_OWNER)
        if owner:
            return False
        style = win32gui.GetWindowLong(hwnd, win32con.GWL_STYLE)
        if not (style & win32con.WS_VISIBLE):
            return False
        ex_style = win32gui.GetWindowLong(hwnd, win32con.GWL_EXSTYLE)
        if ex_style & win32con.WS_EX_TOOLWINDOW:
            return False
        if _is_dwm_cloaked(hwnd):
            return False
        # Require real visible window dimensions even for Chrome (ignores 0x0/1x1 ghost helper windows!)
        if not win32gui.IsIconic(hwnd):
            rect = win32gui.GetWindowRect(hwnd)
            w = rect[2] - rect[0]
            h = rect[3] - rect[1]
            if w < 150 or h < 100:
                return False
        return True
    except Exception:
        return False


@dataclass
class PendingLock:
    session_id: str  # "chrome:<profile_dir>" or "app:<norm_exe>"
    rule: LockRule
    hwnds: set[int] = field(default_factory=set)
    pids: set[int] = field(default_factory=set)
    suspended_pids: set[int] = field(default_factory=set)
    was_resting: bool = False  # True if restored from Lock All (cancel re-minimizes instead of killing!)
    window_only: bool = False  # Shared host process (WindowsTerminal/conhost): hide/WM_CLOSE HWND without killing host PID
    created_ts: float = field(default_factory=time.monotonic)


class AppLockGuard:
    """Monitors process creation + top-level windows to block locked apps & Chrome profiles."""

    def __init__(
        self,
        store: ConfigStore,
        on_lock_required: Callable[[LockRule, str], None],
    ):
        self.store = store
        self.on_lock_required = on_lock_required
        self._own_pid = os.getpid()
        self._lock = threading.RLock()
        self._running = False
        # Always start active after every restart / reboot; temporary pause is session-only.
        self._enabled = True

        self._poll_thread: Optional[threading.Thread] = None
        self._proc_thread: Optional[threading.Thread] = None
        self._hook_thread: Optional[threading.Thread] = None
        self._hook_thread_id: int = 0

        # Cached rules (auto-refreshed whenever ConfigStore saves)
        self._chrome_rules: dict[str, LockRule] = {}
        self._app_rules: dict[str, LockRule] = {}
        self._app_basenames: set[str] = set()
        self._refresh_rule_cache()
        self.store.add_change_listener(self._refresh_rule_cache)

        # Active unlocked sessions:
        #   chrome -> set of hwnds
        #   app    -> {"hwnds": set[int], "pids": set[int]}
        self._unlocked_chrome: dict[str, set[int]] = {}
        self._unlocked_apps: dict[str, dict[str, set[int]]] = {}

        # Pre-authorized tickets (session_id -> expiry monotonic timestamp)
        self._allow_tickets: dict[str, float] = {}
        # Grace window after resolve_unlock while ShowWindowAsync completes (session_id -> expiry)
        self._show_grace: dict[str, float] = {}
        # Currently blocked & awaiting unlock (session_id -> PendingLock)
        self._pending: dict[str, PendingLock] = {}
        # Windows minimized by "Lock All Open Now": sit quietly until user restores/focuses them
        # hwnd -> (rule, session_id, grace_until_ts)
        self._locked_resting_hwnds: dict[int, tuple[LockRule, str, float]] = {}
        # Brief ignore while WM_CLOSE finishes (hwnd -> expiry)
        self._closing_hwnds: dict[int, float] = {}
        # Brief ignore while terminated PIDs exit (pid -> expiry)
        self._terminating_pids: dict[int, float] = {}
        # Pid -> (exe_path, norm_exe, expiry)
        self._pid_cache: dict[int, tuple[str, str, float]] = {}
        # Already-running Chrome browser PIDs (never suspend an active browser host serving unlocked profiles)
        self._known_chrome_browser_pids: set[int] = set()
        self._seed_existing_chrome_pids()
        self._seed_existing_chrome_sessions()

    def _seed_existing_chrome_sessions(self) -> None:
        """Keep already-open Google Chrome profile windows uninterrupted on guard startup;
        strictly ignores non-Chrome Chromium browsers like Comet/Edge."""
        if os.name != "nt" or not self._chrome_rules:
            return
        known = set(self._chrome_rules.keys())

        def _cb(hwnd, _):
            if _is_chrome_widget_hwnd(hwnd) and _is_real_toplevel_window(hwnd, is_chrome=True):
                try:
                    _, pid = win32process.GetWindowThreadProcessId(hwnd)
                    exe_path, _ = self._get_exe_cached(pid)
                    if not exe_path or os.path.basename(exe_path).lower() != "chrome.exe":
                        return True
                except Exception:
                    return True
                pdir = get_chrome_profile_for_hwnd(hwnd, known)
                if pdir and pdir in self._chrome_rules:
                    sid = f"chrome:{pdir}"
                    self._unlocked_chrome.setdefault(sid, set()).add(hwnd)
            return True

        try:
            win32gui.EnumWindows(_cb, None)
        except Exception:
            pass

    def _seed_existing_chrome_pids(self) -> None:
        if _kernel32 is None:
            return
        snap = _kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if snap == -1 or not snap:
            return
        try:
            pe = _PROCESSENTRY32W()
            pe.dwSize = ctypes.sizeof(pe)
            ok = _kernel32.Process32FirstW(snap, ctypes.byref(pe))
            while ok:
                if pe.szExeFile.lower() == "chrome.exe":
                    cmd = _query_cmdline_fast(int(pe.th32ProcessID))
                    if cmd and "--type=" not in cmd.lower():
                        self._known_chrome_browser_pids.add(int(pe.th32ProcessID))
                ok = _kernel32.Process32NextW(snap, ctypes.byref(pe))
        finally:
            _kernel32.CloseHandle(snap)

    def _refresh_rule_cache(self) -> None:
        chrome = {r.key: r for r in self.store.list_chrome_rules() if r.enabled}
        apps = {r.key: r for r in self.store.list_app_rules() if r.enabled}
        bases = {os.path.basename(r.exe_path or r.key).lower() for r in apps.values()}
        with self._lock:
            self._chrome_rules = chrome
            self._app_rules = apps
            self._app_basenames = bases

    @property
    def is_enabled(self) -> bool:
        with self._lock:
            return self._enabled

    def set_enabled(self, enabled: bool) -> None:
        """Temporarily pause or resume all locks in memory (auto-resumes on restart)."""
        with self._lock:
            self._enabled = bool(enabled)
            if not enabled:
                self._release_all_pending_unlocked()
        self.store.log_event("guard_resumed" if enabled else "guard_paused_temp", "system", "AppLock Guard", "memory_only")

    def is_session_unlocked(self, kind: str, key: str) -> bool:
        norm = normalize_exe_path(key) if kind == "app" else key
        sid = f"{kind}:{norm}"
        with self._lock:
            if kind == "chrome":
                return sid in self._unlocked_chrome
            return sid in self._unlocked_apps

    def debug_snapshot(self) -> dict:
        with self._lock:
            return {
                "enabled": self._enabled,
                "strict_background_guard": bool(self.store.get_setting("strict_background_guard", True)),
                "relock_on_minimize": bool(self.store.get_setting("relock_on_minimize", False)),
                "unlocked_chrome": {k: len(v) for k, v in self._unlocked_chrome.items()},
                "unlocked_apps": {k: len(v.get("hwnds", set())) for k, v in self._unlocked_apps.items()},
                "pending": list(self._pending.keys()),
                "resting": len(self._locked_resting_hwnds),
                "poll_alive": bool(self._poll_thread and self._poll_thread.is_alive()),
                "proc_alive": bool(self._proc_thread and self._proc_thread.is_alive()),
                "hook_alive": bool(self._hook_thread and self._hook_thread.is_alive()),
            }

    def has_allow_ticket(self, kind: str, key: str) -> bool:
        norm = normalize_exe_path(key) if kind == "app" else key
        sid = f"{kind}:{norm}"
        now = time.monotonic()
        with self._lock:
            return self._allow_tickets.get(sid, 0.0) > now

    def grant_allow_ticket(self, kind: str, key: str, ttl_seconds: float = 20.0) -> None:
        norm = normalize_exe_path(key) if kind == "app" else key
        sid = f"{kind}:{norm}"
        with self._lock:
            self._allow_tickets[sid] = time.monotonic() + ttl_seconds

    def lock_all_now(self) -> int:
        """Clear all unlocked sessions and minimize open locked windows without stopping background processes.

        Minimized locked windows stay quiet until someone tries to restore/focus them,
        at which point AppLock hides them and requires Password / Camera Face ID.
        """
        to_minimize: list[tuple[int, LockRule, str]] = []
        with self._lock:
            count = len(self._unlocked_chrome) + len(self._unlocked_apps)
            chrome_rules = dict(self._chrome_rules)
            app_rules = dict(self._app_rules)
            known_chrome_profs = set(chrome_rules.keys())

            # Scan all currently visible windows matching any enabled locked Chrome profile or app
            found_hwnds: list[int] = []
            try:
                win32gui.EnumWindows(lambda h, _: (found_hwnds.append(h), True)[1], None)
            except Exception:
                pass

            seen_h: set[int] = set()
            for h in found_hwnds:
                if not _is_real_toplevel_window(h) or win32gui.IsIconic(h):
                    continue
                try:
                    _, wpid = win32process.GetWindowThreadProcessId(h)
                except Exception:
                    continue
                if not wpid or wpid == self._own_pid:
                    continue
                exe_path, norm_exe = self._get_exe_cached(wpid)
                if not exe_path:
                    continue
                exe_base = os.path.basename(exe_path).lower()
                if exe_base == "chrome.exe" and chrome_rules and _is_chrome_widget_hwnd(h):
                    pdir = get_chrome_profile_for_hwnd(h, known_chrome_profs)
                    if pdir and pdir in chrome_rules:
                        to_minimize.append((h, chrome_rules[pdir], f"chrome:{pdir}"))
                        seen_h.add(h)
                elif norm_exe in app_rules:
                    to_minimize.append((h, app_rules[norm_exe], f"app:{norm_exe}"))
                    seen_h.add(h)

            self._unlocked_chrome.clear()
            self._unlocked_apps.clear()
            self._allow_tickets.clear()
            grace_until = time.monotonic() + 0.6
            for h, rule, sid in to_minimize:
                self._locked_resting_hwnds[h] = (rule, sid, grace_until)
            count = max(count, len(seen_h))

        for h, _rule, _sid in to_minimize:
            try:
                ctypes.windll.user32.ShowWindowAsync(wt.HWND(h), win32con.SW_MINIMIZE)
            except Exception:
                pass
        return count

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._proc_thread = threading.Thread(target=self._proc_loop, name="AppLockProc", daemon=True)
        self._proc_thread.start()
        self._poll_thread = threading.Thread(target=self._poll_loop, name="AppLockPoll", daemon=True)
        self._poll_thread.start()
        if os.name == "nt":
            self._hook_thread = threading.Thread(target=self._hook_loop, name="AppLockWinHook", daemon=True)
            self._hook_thread.start()

    def stop(self) -> None:
        self._running = False
        with self._lock:
            self._release_all_pending_unlocked()
        if self._hook_thread_id and os.name == "nt":
            try:
                ctypes.windll.user32.PostThreadMessageW(self._hook_thread_id, win32con.WM_QUIT, 0, 0)
            except Exception:
                pass

    def _release_all_pending_unlocked(self) -> None:
        for pend in list(self._pending.values()):
            for pid in list(pend.suspended_pids):
                _resume_pid(pid)
            for hwnd in list(pend.hwnds):
                if win32gui.IsWindow(hwnd):
                    _show_hwnd(hwnd)
        self._pending.clear()

    def resolve_unlock(self, session_id: str, method: str) -> None:
        """Called after successful Password or strict Camera Face ID authentication."""
        with self._lock:
            pend = self._pending.pop(session_id, None)
            if not pend:
                self._allow_tickets[session_id] = time.monotonic() + 15.0
                return
            hwnds = set(pend.hwnds)
            all_pids = set(pend.pids)
            susp_pids = set(pend.suspended_pids)
            rule = pend.rule
            if rule.kind == "chrome":
                if hwnds:
                    self._unlocked_chrome[session_id] = hwnds
                    self._allow_tickets.pop(session_id, None)
                    self._show_grace[session_id] = time.monotonic() + 1.0
                else:
                    # Launcher PID only — short one-shot ticket until window appears
                    self._allow_tickets[session_id] = time.monotonic() + 8.0
            else:
                self._unlocked_apps[session_id] = {
                    "hwnds": hwnds,
                    "pids": all_pids,
                    "window_only": pend.window_only,
                }
                self._allow_tickets.pop(session_id, None)
                self._show_grace[session_id] = time.monotonic() + (1.0 if hwnds else 0.8)

        for pid in susp_pids:
            _resume_pid(pid)

        last_hwnd = 0
        for hwnd in hwnds:
            if win32gui.IsWindow(hwnd):
                _show_hwnd(hwnd)
                last_hwnd = hwnd
        if last_hwnd:
            try:
                win32gui.SetForegroundWindow(last_hwnd)
            except Exception:
                pass

        self.store.log_event("unlocked", rule.kind, rule.display_name, method)

    def resolve_cancel(self, session_id: str, reason: str = "cancelled") -> None:
        """Called when user cancels or closes lock prompt.

        For fresh launches: closes/terminates so it never opens.
        For windows locked via Lock All (was_resting=True): re-minimizes safely without killing background work.
        """
        with self._lock:
            pend = self._pending.pop(session_id, None)
            if not pend:
                return
            hwnds = set(pend.hwnds)
            pids = set(pend.pids)
            susp = set(pend.suspended_pids)
            rule = pend.rule
            was_resting = pend.was_resting
            window_only = pend.window_only
            now = time.monotonic()
            if was_resting:
                grace_until = now + 0.6
                for h in hwnds:
                    if win32gui.IsWindow(h):
                        self._locked_resting_hwnds[h] = (rule, session_id, grace_until)
            else:
                for h in hwnds:
                    self._closing_hwnds[h] = now + 4.0
                for p in pids:
                    self._terminating_pids[p] = now + 4.0

        if was_resting:
            for pid in susp:
                _resume_pid(pid)
            for hwnd in hwnds:
                if win32gui.IsWindow(hwnd):
                    _cloak_hwnd(hwnd, False)
                    try:
                        ctypes.windll.user32.ShowWindowAsync(wt.HWND(hwnd), win32con.SW_SHOWMINNOACTIVE)
                    except Exception:
                        pass
            self.store.log_event(reason, rule.kind, rule.display_name, "reminimized")
            return

        if rule.kind == "app" and not window_only and pids:
            for pid in pids:
                self._kill_pid_fast(pid)
        else:
            for pid in susp:
                self._kill_pid_fast(pid)
            for hwnd in hwnds:
                if win32gui.IsWindow(hwnd):
                    _cloak_hwnd(hwnd, False)
                    try:
                        win32gui.PostMessage(hwnd, win32con.WM_CLOSE, 0, 0)
                    except Exception:
                        pass
            if hwnds:
                threading.Thread(
                    target=self._ensure_chrome_hwnd_closed,
                    args=(hwnds,),
                    daemon=True,
                ).start()

        self.store.log_event(reason, rule.kind, rule.display_name, "")

    @staticmethod
    def _kill_pid_fast(pid: int) -> None:
        if pid <= 4 or pid == os.getpid():
            return
        if _kernel32 is not None:
            h = _kernel32.OpenProcess(PROCESS_TERMINATE, False, pid)
            if h:
                try:
                    if _kernel32.TerminateProcess(h, 1):
                        return
                finally:
                    _kernel32.CloseHandle(h)
        try:
            _resume_pid(pid)
            psutil.Process(pid).kill()
        except Exception:
            pass

    @staticmethod
    def _ensure_chrome_hwnd_closed(hwnds: set[int]) -> None:
        for _ in range(3):
            time.sleep(0.4)
            still = False
            for hwnd in hwnds:
                if win32gui.IsWindow(hwnd):
                    still = True
                    try:
                        win32gui.PostMessage(hwnd, win32con.WM_CLOSE, 0, 0)
                    except Exception:
                        pass
            if not still:
                break

    def _get_exe_cached(self, pid: int) -> tuple[str, str]:
        now = time.monotonic()
        cached = self._pid_cache.get(pid)
        if cached and cached[2] > now:
            return cached[0], cached[1]
        exe = get_process_exe_path(pid) or ""
        norm = normalize_exe_path(exe) if exe else ""
        self._pid_cache[pid] = (exe, norm, now + 5.0)
        if len(self._pid_cache) > 500:
            self._pid_cache = {k: v for k, v in self._pid_cache.items() if v[2] > now}
        return exe, norm

    # --- 15ms Process-Creation Blocker (prevents app & Chrome launcher flash!) ---
    def _scan_processes(self) -> None:
        if _kernel32 is None:
            return
        with self._lock:
            if not self._enabled or (not self._app_rules and not self._chrome_rules):
                return
            app_rules = dict(self._app_rules)
            chrome_rules = dict(self._chrome_rules)
            basenames = set(self._app_basenames)
            known_chrome = set(self._known_chrome_browser_pids)

        snap = _kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if snap == -1 or not snap:
            return

        app_matches: list[tuple[int, str, LockRule]] = []
        chrome_launches: list[tuple[int, LockRule]] = []
        seen_chrome_pids: set[int] = set()

        try:
            pe = _PROCESSENTRY32W()
            pe.dwSize = ctypes.sizeof(pe)
            ok = _kernel32.Process32FirstW(snap, ctypes.byref(pe))
            while ok:
                pid = int(pe.th32ProcessID)
                if pid > 4 and pid != self._own_pid:
                    base = pe.szExeFile.lower()
                    if base == "chrome.exe" and chrome_rules:
                        if pid not in known_chrome:
                            cmd = _query_cmdline_fast(pid) or ""
                            if "--type=" not in cmd.lower():
                                seen_chrome_pids.add(pid)
                                # ONLY intercept launcher processes explicitly targeting a profile (never block normal Chrome picker!)
                                pdir = parse_profile_dir_from_command(cmd)
                                if pdir and pdir in chrome_rules:
                                    chrome_launches.append((pid, chrome_rules[pdir]))
                                else:
                                    with self._lock:
                                        self._known_chrome_browser_pids.add(pid)
                        else:
                            seen_chrome_pids.add(pid)
                    elif base in basenames and base not in PROTECTED_EXE_NAMES and base not in HEADLESS_CLI_NAMES:
                        exe, norm = self._get_exe_cached(pid)
                        rule = app_rules.get(norm)
                        if rule is None and base == "windowsterminal.exe":
                            rule = next((r for r in app_rules.values() if os.path.basename(r.exe_path or r.key).lower() == "windowsterminal.exe"), None)
                            if rule is not None:
                                norm = rule.key
                        if rule and rule.enabled:
                            app_matches.append((pid, norm, rule))
                ok = _kernel32.Process32NextW(snap, ctypes.byref(pe))
        finally:
            _kernel32.CloseHandle(snap)

        # Prune exited Chrome browser pids
        with self._lock:
            self._known_chrome_browser_pids &= seen_chrome_pids

        if not app_matches and not chrome_launches:
            return

        now = time.monotonic()
        prompts_to_fire: list[tuple[LockRule, str]] = []

        suspended_now: list[int] = []
        with self._lock:
            for pid, norm, rule in app_matches:
                term_until = self._terminating_pids.get(pid, 0.0)
                if term_until > now:
                    continue
                self._terminating_pids.pop(pid, None)

                sid = f"app:{norm}"
                sess = self._unlocked_apps.get(sid)
                if sess is not None:
                    sess["pids"].add(pid)
                    continue

                # Do not suspend a process whose window is simply minimized-resting from Lock All
                if any(r_sid == sid for (_r, r_sid, _g) in self._locked_resting_hwnds.values()):
                    continue

                ticket_exp = self._allow_tickets.get(sid, 0.0)
                if ticket_exp > now:
                    self._allow_tickets.pop(sid, None)
                    self._unlocked_apps[sid] = {"hwnds": set(), "pids": {pid}}
                    continue
                elif ticket_exp > 0.0:
                    self._allow_tickets.pop(sid, None)

                pend = self._pending.get(sid)
                if pend is None:
                    pend = PendingLock(session_id=sid, rule=rule)
                    self._pending[sid] = pend
                    prompts_to_fire.append((rule, sid))

                pend.pids.add(pid)
                if not pend.was_resting and pid not in pend.suspended_pids:
                    if _suspend_pid(pid):
                        pend.suspended_pids.add(pid)
                        suspended_now.append(pid)

            for pid, rule in chrome_launches:
                term_until = self._terminating_pids.get(pid, 0.0)
                if term_until > now:
                    continue
                self._terminating_pids.pop(pid, None)

                sid = f"chrome:{rule.key}"
                if sid in self._unlocked_chrome:
                    self._known_chrome_browser_pids.add(pid)
                    continue

                ticket_exp = self._allow_tickets.get(sid, 0.0)
                if ticket_exp > now:
                    # Keep ticket alive until _check_hwnd binds the actual Chrome window (launcher PID has no HWND!)
                    self._known_chrome_browser_pids.add(pid)
                    continue
                elif ticket_exp > 0.0:
                    self._allow_tickets.pop(sid, None)

                pend = self._pending.get(sid)
                if pend is None:
                    pend = PendingLock(session_id=sid, rule=rule)
                    self._pending[sid] = pend
                    prompts_to_fire.append((rule, sid))

                pend.pids.add(pid)
                if not pend.was_resting and pid not in pend.suspended_pids:
                    if _suspend_pid(pid):
                        pend.suspended_pids.add(pid)
                self._known_chrome_browser_pids.add(pid)

        if suspended_now:
            susp_set = set(suspended_now)
            def _hide_susp(h: int, _: object) -> bool:
                try:
                    _, wpid = win32process.GetWindowThreadProcessId(h)
                    if wpid in susp_set and win32gui.IsWindowVisible(h):
                        _cloak_hwnd(h, True)
                        ctypes.windll.user32.ShowWindowAsync(wt.HWND(h), win32con.SW_HIDE)
                except Exception:
                    pass
                return True
            try:
                win32gui.EnumWindows(_hide_susp, None)
            except Exception:
                pass

        for rule, sid in prompts_to_fire:
            self.store.log_event("blocked", rule.kind, rule.display_name, "awaiting_auth")
            try:
                self.on_lock_required(rule, sid)
            except Exception:
                self.resolve_cancel(sid, reason="error")

    def _proc_loop(self) -> None:
        while self._running:
            try:
                if self.is_enabled and bool(self.store.get_setting("strict_background_guard", False)):
                    self._scan_processes()
            except Exception:
                pass
            interval_ms = max(50, min(150, int(self.store.get_setting("process_poll_ms", 50))))
            time.sleep(interval_ms / 1000.0)

    # --- Window / Chrome-Profile Blocker ---
    def _check_hwnd(self, hwnd: int) -> None:
        if not hwnd or not win32gui.IsWindow(hwnd):
            return
        now = time.monotonic()
        with self._lock:
            if not self._enabled:
                return
            chrome_rules = self._chrome_rules
            app_rules = self._app_rules
            if not chrome_rules and not app_rules:
                return
            # Check if this HWND was minimized by Lock All
            resting_entry = self._locked_resting_hwnds.get(hwnd)
            if resting_entry is not None:
                rest_rule, rest_sid, grace_until = resting_entry
                if now < grace_until or win32gui.IsIconic(hwnd):
                    return  # Still minimizing / minimized quietly in taskbar — do not interrupt!
                # User restored/focused it! Pop from resting & immediately require unlock!
                self._locked_resting_hwnds.pop(hwnd, None)
                pend = self._pending.get(rest_sid)
                trigger = False
                if pend is None:
                    pend = PendingLock(session_id=rest_sid, rule=rest_rule, was_resting=True)
                    self._pending[rest_sid] = pend
                    trigger = True
                pend.hwnds.add(hwnd)
                # Hide synchronously outside lock below
                need_hide_resting = True
            else:
                need_hide_resting = False

            closing_until = self._closing_hwnds.get(hwnd)
            if closing_until:
                if now < closing_until:
                    _hide_hwnd(hwnd)
                    return
                self._closing_hwnds.pop(hwnd, None)

        if need_hide_resting:
            _hide_hwnd(hwnd)
            if trigger:
                self.store.log_event("blocked", rest_rule.kind, rest_rule.display_name, "restored_from_lock_all")
                try:
                    self.on_lock_required(rest_rule, rest_sid)
                except Exception:
                    self.resolve_cancel(rest_sid, reason="error")
            return

        # In Shortcut-Only mode (strict_background_guard=False), do NOT intercept normal opens/reopens!
        if not bool(self.store.get_setting("strict_background_guard", False)):
            return

        is_chrome_cls = _is_chrome_widget_hwnd(hwnd)
        if not _is_real_toplevel_window(hwnd, is_chrome=is_chrome_cls):
            return
        # Never pop a lock prompt just because an unrelated minimized window exists (e.g., Win+D Show Desktop)
        if win32gui.IsIconic(hwnd):
            return

        try:
            _, pid = win32process.GetWindowThreadProcessId(hwnd)
        except Exception:
            return
        if not pid or pid == self._own_pid:
            return

        exe_path, norm_exe = self._get_exe_cached(pid)
        if not exe_path:
            return
        exe_base = os.path.basename(exe_path).lower()
        if exe_base in PROTECTED_EXE_NAMES:
            return

        rule: Optional[LockRule] = None
        session_id: Optional[str] = None

        if exe_base == "chrome.exe" and chrome_rules and is_chrome_cls:
            pdir = get_chrome_profile_for_hwnd(hwnd, set(chrome_rules.keys()))
            if pdir and pdir in chrome_rules:
                rule = chrome_rules[pdir]
                session_id = f"chrome:{pdir}"
            elif not pdir:
                return

        if rule is None and app_rules and norm_exe in app_rules:
            rule = app_rules[norm_exe]
            session_id = f"app:{norm_exe}"

        # Match WindowsTerminal.exe directly by basename (survives Store version updates) or conhost/WT host rules.
        if rule is None and app_rules and exe_base in ("windowsterminal.exe", "conhost.exe"):
            try:
                cls_name = win32gui.GetClassName(hwnd)
            except Exception:
                cls_name = ""
            if cls_name in ("CASCADIA_HOSTING_WINDOW_CLASS", "ConsoleWindowClass"):
                by_base = {os.path.basename(r.exe_path or r.key).lower(): (k, r) for k, r in app_rules.items() if r.enabled}
                cand: Optional[tuple[str, LockRule]] = None
                if exe_base == "windowsterminal.exe":
                    cand = by_base.get("windowsterminal.exe") or by_base.get("wt.exe")
                if cand is None:
                    try:
                        wtitle = (win32gui.GetWindowText(hwnd) or "").lower()
                    except Exception:
                        wtitle = ""
                    if "powershell" in wtitle or "pwsh" in wtitle:
                        cand = by_base.get("powershell.exe") or by_base.get("pwsh.exe")
                    elif "cmd.exe" in wtitle or "command prompt" in wtitle:
                        cand = by_base.get("cmd.exe")
                    if cand is None and exe_base == "conhost.exe":
                        cand = by_base.get("cmd.exe") or by_base.get("powershell.exe") or by_base.get("windowsterminal.exe")
                if cand is not None:
                    session_id = f"app:{cand[0]}"
                    rule = cand[1]

        if rule is None or not rule.enabled or session_id is None:
            return

        is_shared_host = exe_base in ("windowsterminal.exe", "conhost.exe")
        trigger_prompt = False
        need_hide = False
        with self._lock:
            if rule.kind == "chrome":
                if session_id in self._unlocked_chrome:
                    self._unlocked_chrome[session_id].add(hwnd)
                    return
            else:
                sess = self._unlocked_apps.get(session_id)
                if sess is not None:
                    sess["hwnds"].add(hwnd)
                    sess["pids"].add(pid)
                    return

            ticket_exp = self._allow_tickets.get(session_id, 0.0)
            if ticket_exp > now:
                self._allow_tickets.pop(session_id, None)
                if rule.kind == "chrome":
                    self._unlocked_chrome[session_id] = {hwnd}
                else:
                    self._unlocked_apps[session_id] = {"hwnds": {hwnd}, "pids": {pid}, "window_only": is_shared_host}
                return
            elif ticket_exp > 0.0:
                self._allow_tickets.pop(session_id, None)

            need_hide = True
            pend = self._pending.get(session_id)
            if pend is None:
                pend = PendingLock(session_id=session_id, rule=rule, window_only=is_shared_host)
                self._pending[session_id] = pend
                trigger_prompt = True

            pend.hwnds.add(hwnd)
            pend.pids.add(pid)
            if rule.kind == "app" and not is_shared_host and pid not in pend.suspended_pids:
                if _suspend_pid(pid):
                    pend.suspended_pids.add(pid)

        if need_hide:
            _hide_hwnd(hwnd)

        if trigger_prompt:
            self.store.log_event("blocked", rule.kind, rule.display_name, "awaiting_auth")
            try:
                self.on_lock_required(rule, session_id)
            except Exception:
                self.resolve_cancel(session_id, reason="error")

    def _prune_sessions(self) -> None:
        relock_on_min = bool(self.store.get_setting("relock_on_minimize", False))
        now = time.monotonic()
        with self._lock:
            for sid, hwnds in list(self._unlocked_chrome.items()):
                in_grace = now < self._show_grace.get(sid, 0.0)
                if not in_grace:
                    self._show_grace.pop(sid, None)
                # While in ShowWindowAsync grace, keep existing handles (IsWindow); after grace require IsWindowVisible!
                alive = {
                    h for h in hwnds
                    if win32gui.IsWindow(h) and (in_grace or win32gui.IsWindowVisible(h))
                }
                if not alive:
                    self._unlocked_chrome.pop(sid, None)
                    self._show_grace.pop(sid, None)
                    continue
                if relock_on_min and not in_grace and all(win32gui.IsIconic(h) for h in alive):
                    self._unlocked_chrome.pop(sid, None)
                    continue
                self._unlocked_chrome[sid] = alive

            for sid, sess in list(self._unlocked_apps.items()):
                in_grace = now < self._show_grace.get(sid, 0.0)
                if not in_grace:
                    self._show_grace.pop(sid, None)
                alive_h = {
                    h for h in sess["hwnds"]
                    if win32gui.IsWindow(h) and (in_grace or win32gui.IsWindowVisible(h))
                }
                alive_p = {p for p in sess["pids"] if psutil.pid_exists(p)}
                if not in_grace and ((sess.get("window_only") and not alive_h) or (not alive_p and not alive_h)):
                    self._unlocked_apps.pop(sid, None)
                    self._show_grace.pop(sid, None)
                    continue
                if relock_on_min and not in_grace and alive_h and all(win32gui.IsIconic(h) for h in alive_h):
                    self._unlocked_apps.pop(sid, None)
                    continue
                sess["hwnds"] = alive_h
                sess["pids"] = alive_p

            for h in list(self._locked_resting_hwnds):
                if not win32gui.IsWindow(h):
                    self._locked_resting_hwnds.pop(h, None)

    def _scan_windows(self) -> None:
        with self._lock:
            has_rules = bool(self._chrome_rules or self._app_rules)
        if not has_rules:
            self._prune_sessions()
            return

        hwnds: list[int] = []

        def _enum_cb(hwnd, _):
            hwnds.append(hwnd)
            return True

        try:
            win32gui.EnumWindows(_enum_cb, None)
        except Exception:
            return

        for hwnd in hwnds:
            self._check_hwnd(hwnd)

        self._prune_sessions()

    def _poll_loop(self) -> None:
        if os.name == "nt":
            try:
                ctypes.windll.ole32.CoInitializeEx(None, 0x2)  # COINIT_APARTMENTTHREADED
            except Exception:
                pass
        while self._running:
            try:
                if self.is_enabled:
                    self._scan_windows()
            except Exception:
                pass
            interval_ms = max(80, min(250, int(self.store.get_setting("poll_interval_ms", 100))))
            time.sleep(interval_ms / 1000.0)

    def _hook_loop(self) -> None:
        if os.name == "nt":
            try:
                ctypes.windll.ole32.CoInitializeEx(None, 0x2)  # COINIT_APARTMENTTHREADED
            except Exception:
                pass
        self._hook_thread_id = ctypes.windll.kernel32.GetCurrentThreadId()
        user32 = ctypes.windll.user32

        WinEventProcType = ctypes.WINFUNCTYPE(
            None,
            wt.HANDLE,
            wt.DWORD,
            wt.HWND,
            wt.LONG,
            wt.LONG,
            wt.DWORD,
            wt.DWORD,
        )

        def _win_event_cb(hWinEventHook, event, hwnd, idObject, idChild, dwEventThread, dwmsEventTime):
            if not self._running or not self.is_enabled:
                return
            if idObject != 0 or not hwnd:
                return
            try:
                self._check_hwnd(int(hwnd))
            except Exception:
                pass

        self._win_event_cb_ref = WinEventProcType(_win_event_cb)
        flags = WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS
        # Hook only FOREGROUND and SHOW (avoid NAMECHANGE/CREATE flood that causes Windows desktop lag!)
        hooks = [
            user32.SetWinEventHook(EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_FOREGROUND, 0, self._win_event_cb_ref, 0, 0, flags),
            user32.SetWinEventHook(EVENT_OBJECT_SHOW, EVENT_OBJECT_SHOW, 0, self._win_event_cb_ref, 0, 0, flags),
        ]

        msg = wt.MSG()
        while self._running and user32.GetMessageW(ctypes.byref(msg), 0, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))

        for h in hooks:
            if h:
                try:
                    user32.UnhookWinEvent(h)
                except Exception:
                    pass
