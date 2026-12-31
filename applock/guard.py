"""Real-time Windows Guard for locking Chrome profiles (per profile!) and laptop apps.

How it works:
1. Installs WinEvent hooks (CREATE / SHOW / FOREGROUND / NAMECHANGE) + fast fallback polling.
2. Uses IPropertyStore RelaunchCommand to identify the exact Chrome profile directory in <0.5 ms
   even when Chrome is already running and the user switches profiles internally.
3. Immediately hides (SW_HIDE) any unauthorized window before content can be used.
   For standalone apps (not Chrome's shared browser process), also suspends threads while locked.
4. On Unlock: resumes/shows windows and keeps session unlocked ONLY while those windows stay open.
   Closing the app/profile (or Lock All Now) immediately clears the session so next open prompts again.
5. On Cancel/Close: closes that specific Chrome profile window (WM_CLOSE) or terminates the app so
   it never opens without unlocking.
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

from .chrome_utils import get_chrome_profile_for_hwnd
from .config_store import ConfigStore, LockRule, normalize_exe_path

# WinEvent constants
EVENT_SYSTEM_FOREGROUND = 0x0003
EVENT_OBJECT_CREATE = 0x8000
EVENT_OBJECT_SHOW = 0x8002
EVENT_OBJECT_NAMECHANGE = 0x800C
WINEVENT_OUTOFCONTEXT = 0x0000
WINEVENT_SKIPOWNPROCESS = 0x0002

# Safety blocklist: never lock critical Windows core processes or ourselves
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

_ntdll = ctypes.windll.ntdll if os.name == "nt" else None
_kernel32 = ctypes.windll.kernel32 if os.name == "nt" else None
PROCESS_SUSPEND_RESUME = 0x0800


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


def get_process_exe_path(pid: int) -> Optional[str]:
    if pid <= 4:
        return None
    try:
        return psutil.Process(pid).exe()
    except Exception:
        return None


def _is_real_toplevel_window(hwnd: int) -> bool:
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
        rect = win32gui.GetWindowRect(hwnd)
        w = rect[2] - rect[0]
        h = rect[3] - rect[1]
        # Skip tiny invisible helper windows (keep minimized windows which report small coords!)
        if not win32gui.IsIconic(hwnd) and (w < 120 or h < 80):
            return False
        return True
    except Exception:
        return False


def _is_cloaked_chrome_window(hwnd: int) -> bool:
    try:
        return win32gui.GetClassName(hwnd) == "Chrome_WidgetWin_1"
    except Exception:
        return False


@dataclass
class PendingLock:
    session_id: str  # "chrome:<profile_dir>" or "app:<norm_exe>"
    rule: LockRule
    hwnds: set[int] = field(default_factory=set)
    pids: set[int] = field(default_factory=set)
    suspended_pids: set[int] = field(default_factory=set)
    created_ts: float = field(default_factory=time.monotonic)


class AppLockGuard:
    """Monitors top-level windows and enforces per-Chrome-profile and per-app locking."""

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
        self._enabled = bool(store.get_setting("guard_enabled", True))
        self._poll_thread: Optional[threading.Thread] = None
        self._hook_thread: Optional[threading.Thread] = None
        self._hook_thread_id: int = 0

        # Active unlocked sessions: session_id -> set of hwnds belonging to that unlocked open
        self._unlocked_sessions: dict[str, set[int]] = {}
        # Pre-authorized launch tickets from gate shortcuts: session_id -> expiry monotonic timestamp
        self._allow_tickets: dict[str, float] = {}
        # Currently hidden & awaiting password/face unlock: session_id -> PendingLock
        self._pending: dict[str, PendingLock] = {}
        # Windows we closed/cancelled briefly ignored while WM_CLOSE finishes (hwnd -> expiry)
        self._closing_hwnds: dict[int, float] = {}
        # Pid -> (exe_path, norm_exe, expiry) cache to keep scanning sub-millisecond
        self._pid_cache: dict[int, tuple[str, str, float]] = {}

    @property
    def is_enabled(self) -> bool:
        with self._lock:
            return self._enabled

    def set_enabled(self, enabled: bool) -> None:
        with self._lock:
            self._enabled = bool(enabled)
            if not enabled:
                # Safely restore anything currently hidden/suspended when guard is paused
                self._release_all_pending_unlocked()
        self.store.update_settings({"guard_enabled": bool(enabled)})

    def grant_allow_ticket(self, kind: str, key: str, ttl_seconds: float = 20.0) -> None:
        norm_key = normalize_exe_path(key) if kind == "app" else key
        sid = f"{kind}:{norm_key}"
        with self._lock:
            self._allow_tickets[sid] = time.monotonic() + ttl_seconds

    def lock_all_now(self) -> int:
        """Clear all unlocked sessions and re-scan so open locked windows hide immediately."""
        with self._lock:
            count = len(self._unlocked_sessions)
            self._unlocked_sessions.clear()
            self._allow_tickets.clear()
        self._scan_windows()
        return count

    def get_open_unlocked_count(self) -> int:
        with self._lock:
            return len(self._unlocked_sessions)

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._poll_thread = threading.Thread(target=self._poll_loop, name="AppLockPoll", daemon=True)
        self._poll_thread.start()
        if os.name == "nt":
            self._hook_thread = threading.Thread(target=self._hook_loop, name="AppLockWinHook", daemon=True)
            self._hook_thread.start()

    def stop(self) -> None:
        self._running = False
        # Always resume & show anything pending on clean shutdown so nothing gets stuck frozen!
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
                    try:
                        win32gui.ShowWindow(hwnd, win32con.SW_SHOW)
                    except Exception:
                        pass
        self._pending.clear()

    def resolve_unlock(self, session_id: str, method: str) -> None:
        """Called by the UI after successful Password or Face ID authentication."""
        with self._lock:
            pend = self._pending.pop(session_id, None)
            if not pend:
                self._allow_tickets[session_id] = time.monotonic() + 15.0
                return
            hwnds = set(pend.hwnds)
            pids = set(pend.suspended_pids)
            # Mark unlocked session BEFORE showing so the hook doesn't re-hide it!
            self._unlocked_sessions[session_id] = hwnds
            self._allow_tickets[session_id] = time.monotonic() + 8.0
            rule = pend.rule

        for pid in pids:
            _resume_pid(pid)

        # Bring all windows of this unlocked item back cleanly
        last_hwnd = 0
        for hwnd in hwnds:
            if win32gui.IsWindow(hwnd):
                try:
                    win32gui.ShowWindow(hwnd, win32con.SW_SHOW)
                    if win32gui.IsIconic(hwnd):
                        win32gui.ShowWindow(hwnd, win32con.SW_RESTORE)
                    last_hwnd = hwnd
                except Exception:
                    pass
        if last_hwnd:
            try:
                win32gui.SetForegroundWindow(last_hwnd)
            except Exception:
                pass

        self.store.log_event("unlocked", rule.kind, rule.display_name, method)

    def resolve_cancel(self, session_id: str, reason: str = "cancelled") -> None:
        """Called by the UI when user cancels or closes the lock prompt. Prevents opening!"""
        with self._lock:
            pend = self._pending.pop(session_id, None)
            if not pend:
                return
            hwnds = set(pend.hwnds)
            pids = set(pend.pids)
            suspended = set(pend.suspended_pids)
            rule = pend.rule
            now = time.monotonic()
            for h in hwnds:
                self._closing_hwnds[h] = now + 3.0

        # Resume first so WM_CLOSE can be processed
        for pid in suspended:
            _resume_pid(pid)

        for hwnd in hwnds:
            if win32gui.IsWindow(hwnd):
                try:
                    win32gui.PostMessage(hwnd, win32con.WM_CLOSE, 0, 0)
                except Exception:
                    pass

        # For standalone apps (NOT Chrome's shared browser process), enforce termination if still alive
        if rule.kind == "app" and pids:
            threading.Thread(
                target=self._ensure_app_closed,
                args=(pids, hwnds),
                daemon=True,
            ).start()
        elif rule.kind == "chrome" and hwnds:
            # Ensure stubborn Chrome window closes without harming other profiles
            threading.Thread(
                target=self._ensure_chrome_hwnd_closed,
                args=(hwnds,),
                daemon=True,
            ).start()

        self.store.log_event(reason, rule.kind, rule.display_name, "")

    @staticmethod
    def _ensure_app_closed(pids: set[int], hwnds: set[int]) -> None:
        time.sleep(0.8)
        for pid in pids:
            if pid <= 4 or pid == os.getpid():
                continue
            try:
                p = psutil.Process(pid)
                if p.is_running():
                    p.terminate()
            except Exception:
                pass
        time.sleep(0.5)
        for pid in pids:
            if pid <= 4 or pid == os.getpid():
                continue
            try:
                p = psutil.Process(pid)
                if p.is_running():
                    p.kill()
            except Exception:
                pass

    @staticmethod
    def _ensure_chrome_hwnd_closed(hwnds: set[int]) -> None:
        time.sleep(1.0)
        for hwnd in hwnds:
            if win32gui.IsWindow(hwnd):
                try:
                    win32gui.PostMessage(hwnd, win32con.WM_CLOSE, 0, 0)
                except Exception:
                    pass

    def _get_exe_cached(self, pid: int) -> tuple[str, str]:
        now = time.monotonic()
        cached = self._pid_cache.get(pid)
        if cached and cached[2] > now:
            return cached[0], cached[1]
        exe = get_process_exe_path(pid) or ""
        norm = normalize_exe_path(exe) if exe else ""
        self._pid_cache[pid] = (exe, norm, now + 5.0)
        if len(self._pid_cache) > 400:
            self._pid_cache = {k: v for k, v in self._pid_cache.items() if v[2] > now}
        return exe, norm

    def _check_hwnd(self, hwnd: int, chrome_rules: dict[str, LockRule], app_rules: dict[str, LockRule]) -> None:
        if not hwnd or not win32gui.IsWindow(hwnd):
            return
        now = time.monotonic()
        with self._lock:
            if not self._enabled:
                return
            closing_until = self._closing_hwnds.get(hwnd)
            if closing_until:
                if now < closing_until:
                    try:
                        win32gui.ShowWindow(hwnd, win32con.SW_HIDE)
                    except Exception:
                        pass
                    return
                self._closing_hwnds.pop(hwnd, None)

        if not _is_real_toplevel_window(hwnd):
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

        # 1. Chrome profile-level lock check (works even if Chrome is already running!)
        if exe_base == "chrome.exe" and chrome_rules and _is_cloaked_chrome_window(hwnd):
            pdir = get_chrome_profile_for_hwnd(hwnd, set(chrome_rules.keys()))
            if pdir and pdir in chrome_rules:
                rule = chrome_rules[pdir]
                session_id = f"chrome:{pdir}"
            elif not pdir:
                return  # Chrome profile picker or popup without profile dir

        # 2. Normal Windows app lock check
        if rule is None and app_rules and norm_exe in app_rules:
            rule = app_rules[norm_exe]
            session_id = f"app:{norm_exe}"

        if rule is None or not rule.enabled or session_id is None:
            return

        # Check active unlocked session or pre-launch allow ticket
        trigger_prompt = False
        with self._lock:
            if session_id in self._unlocked_sessions:
                self._unlocked_sessions[session_id].add(hwnd)
                return

            ticket_exp = self._allow_tickets.get(session_id, 0.0)
            if ticket_exp > now:
                self._unlocked_sessions[session_id] = {hwnd}
                return
            elif ticket_exp > 0.0:
                self._allow_tickets.pop(session_id, None)

            # UNAUTHORIZED! Immediately hide BEFORE returning!
            try:
                win32gui.ShowWindow(hwnd, win32con.SW_HIDE)
            except Exception:
                pass

            pend = self._pending.get(session_id)
            if pend is None:
                pend = PendingLock(session_id=session_id, rule=rule)
                self._pending[session_id] = pend
                trigger_prompt = True

            pend.hwnds.add(hwnd)
            pend.pids.add(pid)
            if rule.kind == "app" and pid not in pend.suspended_pids:
                if _suspend_pid(pid):
                    pend.suspended_pids.add(pid)

        if trigger_prompt:
            self.store.log_event("blocked", rule.kind, rule.display_name, "awaiting_auth")
            try:
                self.on_lock_required(rule, session_id)
            except Exception:
                # Never leave an app stuck suspended/hidden if callback errors
                self.resolve_cancel(session_id, reason="error")

    def _prune_sessions(self) -> None:
        relock_on_min = bool(self.store.get_setting("relock_on_minimize", False))
        to_relock: list[tuple[str, set[int]]] = []
        with self._lock:
            for sid, hwnds in list(self._unlocked_sessions.items()):
                alive = {h for h in hwnds if win32gui.IsWindow(h)}
                if not alive:
                    # Every window of this profile/app closed -> MUST unlock again next time!
                    self._unlocked_sessions.pop(sid, None)
                    continue
                if relock_on_min:
                    all_min = all(win32gui.IsIconic(h) for h in alive)
                    if all_min:
                        self._unlocked_sessions.pop(sid, None)
                        to_relock.append((sid, alive))
                        continue
                self._unlocked_sessions[sid] = alive

        # If minimized & relock_on_minimize is enabled, keep hidden until next focus?
        # Leaving minimized means the moment the user clicks to restore it, SW_HIDE + prompt fires!
        for sid, _ in to_relock:
            pass

    def _scan_windows(self) -> None:
        chrome_rules = {r.key: r for r in self.store.list_chrome_rules() if r.enabled}
        app_rules = {r.key: r for r in self.store.list_app_rules() if r.enabled}
        if not chrome_rules and not app_rules:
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
            self._check_hwnd(hwnd, chrome_rules, app_rules)

        self._prune_sessions()

    def _poll_loop(self) -> None:
        while self._running:
            try:
                if self.is_enabled:
                    self._scan_windows()
            except Exception:
                pass
            interval_ms = max(35, min(250, int(self.store.get_setting("poll_interval_ms", 60))))
            time.sleep(interval_ms / 1000.0)

    def _hook_loop(self) -> None:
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
            if idObject != 0 or not hwnd:  # OBJID_WINDOW == 0
                return
            try:
                chrome_rules = {r.key: r for r in self.store.list_chrome_rules() if r.enabled}
                app_rules = {r.key: r for r in self.store.list_app_rules() if r.enabled}
                if chrome_rules or app_rules:
                    self._check_hwnd(int(hwnd), chrome_rules, app_rules)
            except Exception:
                pass

        # Keep strong ref to callback so GC never frees it!
        self._win_event_cb_ref = WinEventProcType(_win_event_cb)
        flags = WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS
        hooks = [
            user32.SetWinEventHook(EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_FOREGROUND, 0, self._win_event_cb_ref, 0, 0, flags),
            user32.SetWinEventHook(EVENT_OBJECT_SHOW, EVENT_OBJECT_SHOW, 0, self._win_event_cb_ref, 0, 0, flags),
            user32.SetWinEventHook(EVENT_OBJECT_CREATE, EVENT_OBJECT_CREATE, 0, self._win_event_cb_ref, 0, 0, flags),
            user32.SetWinEventHook(EVENT_OBJECT_NAMECHANGE, EVENT_OBJECT_NAMECHANGE, 0, self._win_event_cb_ref, 0, 0, flags),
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
