"""Pure Win32 system tray icon using pywin32 (no extra third-party tray package needed)."""

from __future__ import annotations

import ctypes
import threading
from typing import Callable

import win32api
import win32con
import win32gui

WM_TRAY_CALLBACK = win32con.WM_USER + 20
ID_OPEN_DASHBOARD = 1001
ID_LOCK_ALL = 1002
ID_TOGGLE_GUARD = 1003
ID_EXIT = 1004
ID_HOTKEY_LOCK_ALL = 1
ID_HOTKEY_DASHBOARD = 2
ID_HOTKEY_PAUSE_TOGGLE = 3
MOD_ALT = 0x0001
MOD_CONTROL = 0x0002
MOD_SHIFT = 0x0004
MOD_WIN = 0x0008
WM_REBIND_HOTKEY = win32con.WM_USER + 21
WM_TOGGLE_TRAY_ICON = win32con.WM_USER + 22
IDI_SHIELD = getattr(win32con, "IDI_SHIELD", 32518)

HOTKEY_OPTIONS = {
    "Ctrl+Alt+L": (MOD_CONTROL | MOD_ALT, ord("L")),
    "Ctrl+Shift+L": (MOD_CONTROL | MOD_SHIFT, ord("L")),
    "Ctrl+Alt+K": (MOD_CONTROL | MOD_ALT, ord("K")),
    "Alt+Shift+L": (MOD_ALT | MOD_SHIFT, ord("L")),
}

PAUSE_HOTKEY_OPTIONS = {
    "Ctrl+Shift+P": (MOD_CONTROL | MOD_SHIFT, ord("P")),
    "Ctrl+Alt+P": (MOD_CONTROL | MOD_ALT, ord("P")),
    "Alt+Shift+P": (MOD_ALT | MOD_SHIFT, ord("P")),
    "Ctrl+Alt+U": (MOD_CONTROL | MOD_ALT, ord("U")),
}


class TrayIcon:
    """Runs a Windows notification area icon + global Lock All hotkey in its own daemon thread."""

    def __init__(
        self,
        tooltip: str,
        on_open_dashboard: Callable[[], None],
        on_lock_all: Callable[[], None],
        on_toggle_guard: Callable[[], None],
        is_guard_enabled: Callable[[], bool],
        on_exit: Callable[[], None],
        hotkey_name: str = "Ctrl+Alt+L",
        pause_hotkey_name: str = "Ctrl+Shift+P",
        hide_icon: bool = False,
    ):
        self.tooltip = tooltip
        self.on_open_dashboard = on_open_dashboard
        self.on_lock_all = on_lock_all
        self.on_toggle_guard = on_toggle_guard
        self.is_guard_enabled = is_guard_enabled
        self.on_exit = on_exit
        self.hotkey_name = hotkey_name if hotkey_name in HOTKEY_OPTIONS else "Ctrl+Alt+L"
        self.pause_hotkey_name = pause_hotkey_name if pause_hotkey_name in PAUSE_HOTKEY_OPTIONS else "Ctrl+Shift+P"
        self.hide_icon = bool(hide_icon)
        self.hotkey_active = False
        self.pause_hotkey_active = False
        self._hwnd: int = 0
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._stopped = False

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stopped = False
        self._thread = threading.Thread(target=self._run, name="AppLockTray", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=3.0)

    def stop(self) -> None:
        self._stopped = True
        if self._hwnd:
            try:
                win32gui.PostMessage(self._hwnd, win32con.WM_CLOSE, 0, 0)
            except Exception:
                pass

    def _update_icon(self) -> None:
        if not self._hwnd or self.hide_icon:
            return
        enabled = self.is_guard_enabled()
        icon_id = IDI_SHIELD if enabled else win32con.IDI_WARNING
        try:
            hicon = win32gui.LoadIcon(0, icon_id)
        except Exception:
            hicon = win32gui.LoadIcon(0, win32con.IDI_APPLICATION)
        tip = f"{self.tooltip} ({'Active' if enabled else 'Paused'})"
        nid = (
            self._hwnd,
            1,
            win32gui.NIF_ICON | win32gui.NIF_TIP | win32gui.NIF_MESSAGE,
            WM_TRAY_CALLBACK,
            hicon,
            tip[:127],
        )
        try:
            win32gui.Shell_NotifyIcon(win32gui.NIM_MODIFY, nid)
        except Exception:
            pass

    def set_hide_icon(self, hide: bool) -> None:
        self.hide_icon = bool(hide)
        if self._hwnd:
            try:
                win32gui.PostMessage(self._hwnd, WM_TOGGLE_TRAY_ICON, 0, 0)
            except Exception:
                pass

    def refresh_status(self) -> None:
        self._update_icon()

    def show_notification(self, title: str, message: str) -> None:
        """Display a Windows system-tray balloon notification."""
        if not self._hwnd:
            return
        try:
            hicon = win32gui.LoadIcon(0, win32con.IDI_WARNING)
            nid = (
                self._hwnd,
                1,
                win32gui.NIF_INFO,
                0,
                hicon,
                "",
                message[:255],
                10,
                title[:63],
                win32gui.NIIF_WARNING,
            )
            win32gui.Shell_NotifyIcon(win32gui.NIM_MODIFY, nid)
        except Exception:
            pass

    def set_hotkey(self, hotkey_name: str) -> None:
        if hotkey_name in HOTKEY_OPTIONS:
            self.hotkey_name = hotkey_name
            if self._hwnd:
                try:
                    win32gui.PostMessage(self._hwnd, WM_REBIND_HOTKEY, 0, 0)
                except Exception:
                    pass

    def set_pause_hotkey(self, hotkey_name: str) -> None:
        if hotkey_name in PAUSE_HOTKEY_OPTIONS:
            self.pause_hotkey_name = hotkey_name
            if self._hwnd:
                try:
                    win32gui.PostMessage(self._hwnd, WM_REBIND_HOTKEY, 0, 0)
                except Exception:
                    pass

    def _register_hotkey(self) -> None:
        if not self._hwnd:
            return
        user32 = ctypes.windll.user32
        for hk_id in (ID_HOTKEY_LOCK_ALL, ID_HOTKEY_PAUSE_TOGGLE):
            try:
                user32.UnregisterHotKey(self._hwnd, hk_id)
            except Exception:
                pass
        mod, vk = HOTKEY_OPTIONS.get(self.hotkey_name, (MOD_CONTROL | MOD_ALT, ord("L")))
        try:
            self.hotkey_active = bool(user32.RegisterHotKey(self._hwnd, ID_HOTKEY_LOCK_ALL, mod, vk))
        except Exception:
            self.hotkey_active = False
        pmod, pvk = PAUSE_HOTKEY_OPTIONS.get(self.pause_hotkey_name, (MOD_CONTROL | MOD_SHIFT, ord("P")))
        try:
            self.pause_hotkey_active = bool(user32.RegisterHotKey(self._hwnd, ID_HOTKEY_PAUSE_TOGGLE, pmod, pvk))
        except Exception:
            self.pause_hotkey_active = False
        try:
            # Global Ctrl+Alt+D opens Dashboard (even when tray icon is hidden in Stealth Mode!)
            user32.RegisterHotKey(self._hwnd, ID_HOTKEY_DASHBOARD, MOD_CONTROL | MOD_ALT, ord("D"))
        except Exception:
            pass

    def _show_menu(self) -> None:
        menu = win32gui.CreatePopupMenu()
        enabled = self.is_guard_enabled()
        win32gui.AppendMenu(menu, win32con.MF_STRING, ID_OPEN_DASHBOARD, "Open AppLock Dashboard...")
        win32gui.AppendMenu(menu, win32con.MF_STRING, ID_LOCK_ALL, f"Lock All Open Now  ({self.hotkey_name})")
        win32gui.AppendMenu(
            menu,
            win32con.MF_STRING,
            ID_TOGGLE_GUARD,
            f"Pause Temporarily  ({self.pause_hotkey_name})" if enabled else f"Resume Protection  ({self.pause_hotkey_name})",
        )
        win32gui.AppendMenu(menu, win32con.MF_SEPARATOR, 0, "")
        win32gui.AppendMenu(menu, win32con.MF_STRING, ID_EXIT, "Exit AppLock (Password)")

        pos = win32gui.GetCursorPos()
        win32gui.SetForegroundWindow(self._hwnd)
        win32gui.TrackPopupMenu(
            menu,
            win32con.TPM_LEFTALIGN | win32con.TPM_RIGHTBUTTON,
            pos[0],
            pos[1],
            0,
            self._hwnd,
            None,
        )
        win32gui.PostMessage(self._hwnd, win32con.WM_NULL, 0, 0)
        win32gui.DestroyMenu(menu)

    def _wnd_proc(self, hwnd, msg, wparam, lparam):
        if msg == WM_TRAY_CALLBACK:
            if lparam == win32con.WM_LBUTTONDBLCLK or lparam == win32con.WM_LBUTTONUP:
                threading.Thread(target=self.on_open_dashboard, daemon=True).start()
            elif lparam == win32con.WM_RBUTTONUP:
                self._show_menu()
            return 0
        elif msg == win32con.WM_COMMAND:
            cmd = win32api.LOWORD(wparam)
            if cmd == ID_OPEN_DASHBOARD:
                threading.Thread(target=self.on_open_dashboard, daemon=True).start()
            elif cmd == ID_LOCK_ALL:
                threading.Thread(target=self.on_lock_all, daemon=True).start()
            elif cmd == ID_TOGGLE_GUARD:
                threading.Thread(target=self.on_toggle_guard, daemon=True).start()
            elif cmd == ID_EXIT:
                threading.Thread(target=self.on_exit, daemon=True).start()
            return 0
        elif msg == WM_REBIND_HOTKEY:
            self._register_hotkey()
            return 0
        elif msg == WM_TOGGLE_TRAY_ICON:
            if self.hide_icon:
                try:
                    win32gui.Shell_NotifyIcon(win32gui.NIM_DELETE, (hwnd, 1))
                except Exception:
                    pass
            else:
                self._add_tray_icon()
            return 0
        elif msg == win32con.WM_HOTKEY:
            if wparam == ID_HOTKEY_LOCK_ALL:
                threading.Thread(target=self.on_lock_all, daemon=True).start()
            elif wparam == ID_HOTKEY_DASHBOARD:
                threading.Thread(target=self.on_open_dashboard, daemon=True).start()
            elif wparam == ID_HOTKEY_PAUSE_TOGGLE:
                threading.Thread(target=self.on_toggle_guard, daemon=True).start()
            return 0
        elif msg == win32con.WM_CLOSE:
            win32gui.DestroyWindow(hwnd)
            return 0
        elif msg == win32con.WM_DESTROY:
            try:
                ctypes.windll.user32.UnregisterHotKey(hwnd, ID_HOTKEY_LOCK_ALL)
                ctypes.windll.user32.UnregisterHotKey(hwnd, ID_HOTKEY_DASHBOARD)
                ctypes.windll.user32.UnregisterHotKey(hwnd, ID_HOTKEY_PAUSE_TOGGLE)
            except Exception:
                pass
            try:
                win32gui.Shell_NotifyIcon(win32gui.NIM_DELETE, (hwnd, 1))
            except Exception:
                pass
            win32gui.PostQuitMessage(0)
            return 0
        return win32gui.DefWindowProc(hwnd, msg, wparam, lparam)

    def _add_tray_icon(self) -> None:
        if not self._hwnd:
            return
        enabled = self.is_guard_enabled()
        try:
            hicon = win32gui.LoadIcon(0, IDI_SHIELD if enabled else win32con.IDI_WARNING)
        except Exception:
            hicon = win32gui.LoadIcon(0, win32con.IDI_APPLICATION)
        nid = (
            self._hwnd,
            1,
            win32gui.NIF_ICON | win32gui.NIF_MESSAGE | win32gui.NIF_TIP,
            WM_TRAY_CALLBACK,
            hicon,
            f"{self.tooltip} ({'Active' if enabled else 'Paused'})"[:127],
        )
        try:
            win32gui.Shell_NotifyIcon(win32gui.NIM_ADD, nid)
        except Exception:
            pass

    def _run(self) -> None:
        wc = win32gui.WNDCLASS()
        wc.hInstance = win32api.GetModuleHandle(None)
        wc.lpszClassName = "AppLockGuardTrayClass"
        wc.lpfnWndProc = self._wnd_proc
        try:
            class_atom = win32gui.RegisterClass(wc)
        except Exception:
            class_atom = wc.lpszClassName

        self._hwnd = win32gui.CreateWindow(
            class_atom, "AppLockGuardTray", 0, 0, 0, 0, 0, 0, 0, wc.hInstance, None
        )
        if not self.hide_icon:
            self._add_tray_icon()
        self._register_hotkey()
        self._ready.set()
        win32gui.PumpMessages()
