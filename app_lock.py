"""AppLock Guard - Main entry point.

Modes:
  python app_lock.py                               Start background guard + open Dashboard
  python app_lock.py --daemon                      Start background guard + tray icon silently
  python app_lock.py --launch-chrome "Profile 12"  Pre-launch gate for a Chrome profile
  python app_lock.py --launch-chrome-picker        Profile picker + lock gate before Chrome starts
  python app_lock.py --launch-app "C:\\..."        Pre-launch gate for a Windows app (.exe)
  python app_lock.py --ifeo-gate "C:\\..." [args]  Windows IFEO kernel pre-execution gate
"""

from __future__ import annotations

import argparse
import ctypes
import os
import queue
import subprocess
import sys
import threading
import time
from collections import deque
from pathlib import Path
from typing import Callable, Optional

APP_ENTRY = Path(__file__).resolve()
if str(APP_ENTRY.parent) not in sys.path:
    sys.path.insert(0, str(APP_ENTRY.parent))

from applock import APP_NAME
from applock.config_store import ConfigStore, LockRule, normalize_exe_path
from applock.ipc import IPCServer, send_ipc_command


def _pythonw_exe() -> str:
    exe = Path(sys.executable)
    pw = exe.with_name("pythonw.exe")
    return str(pw if pw.is_file() else exe)


def _start_background_daemon() -> None:
    subprocess.Popen(
        [_pythonw_exe(), str(APP_ENTRY), "--daemon"],
        cwd=str(APP_ENTRY.parent),
        close_fds=True,
        creationflags=getattr(subprocess, "DETACHED_PROCESS", 0),
    )


def _grant_allow_with_daemon(store: ConfigStore, kind: str, key: str) -> None:
    resp = send_ipc_command(store.ipc_secret, {"cmd": "allow", "kind": kind, "key": key})
    if resp is None:
        _start_background_daemon()
        for _ in range(20):
            time.sleep(0.1)
            resp = send_ipc_command(store.ipc_secret, {"cmd": "allow", "kind": kind, "key": key})
            if resp is not None:
                break


def _make_rule_reset_cb(store: ConfigStore, rule: LockRule) -> Callable[[str], None]:
    def _reset(new_pw: str) -> None:
        if rule.kind == "chrome":
            store.set_chrome_lock(
                profile_dir=rule.key,
                display_name=rule.display_name,
                password=new_pw,
                enabled=rule.enabled,
                allow_face_id=rule.allow_face_id,
                allow_master_fallback=rule.allow_master_fallback,
            )
        else:
            store.set_app_lock(
                exe_path=rule.exe_path or rule.key,
                display_name=rule.display_name,
                password=new_pw,
                enabled=rule.enabled,
                allow_face_id=rule.allow_face_id,
                allow_master_fallback=rule.allow_master_fallback,
            )
    return _reset


def _run_chrome_picker_gate(store: ConfigStore) -> int:
    import tkinter as tk
    from applock.ui import ChromeProfileGateDialog, FirstRunWizard, enable_dpi_awareness
    enable_dpi_awareness()
    root = tk.Tk()
    root.withdraw()

    if not store.is_initialized:
        wiz = FirstRunWizard(root, store)
        if not wiz.completed:
            root.destroy()
            return 1

    picker = ChromeProfileGateDialog(root, store)
    pdir = picker.selected_profile_dir
    root.destroy()
    if not pdir:
        return 1
    return _run_prelaunch_gate(store, "chrome", pdir)


def _run_prelaunch_gate(store: ConfigStore, kind: str, target: str) -> int:
    """Prompt BEFORE launching Chrome profile or app executable."""
    import tkinter as tk
    from applock.ui import FirstRunWizard, LockPromptDialog, enable_dpi_awareness
    enable_dpi_awareness()
    root = tk.Tk()
    root.withdraw()

    if not store.is_initialized:
        wiz = FirstRunWizard(root, store)
        if not wiz.completed:
            root.destroy()
            return 1

    rule: Optional[LockRule] = (
        store.get_chrome_rule(target) if kind == "chrome" else store.get_app_rule(target)
    )

    if rule is None or not rule.enabled:
        root.destroy()
        _grant_allow_with_daemon(store, kind, target)
        _launch_target(kind, target)
        return 0

    title = f"Chrome: {rule.display_name}" if kind == "chrome" else rule.display_name
    subtitle = (
        f"Profile [{rule.key}] — Camera Face ID or password (no Windows Hello PIN)."
        if kind == "chrome"
        else "Camera Face ID or password (no Windows Hello PIN)."
    )

    dlg = LockPromptDialog(
        parent=root,
        store=store,
        title_label=title,
        subtitle=subtitle,
        rate_key=f"{kind}:{rule.key}",
        verify_password_fn=lambda pw: store.verify_rule_password(rule, pw),
        allow_face_id=rule.allow_face_id,
        auto_start_camera=bool(store.get_setting("auto_start_camera", True)),
        on_reset_password=_make_rule_reset_cb(store, rule),
        use_shield=False,
        target_kind=kind,
    )
    method = dlg.wait_modal()
    if method and store.count_unseen_intruders() > 0:
        from applock.ui import IntruderAlertDialog
        send_ipc_command(store.ipc_secret, {"cmd": "notify_intruders"})
        IntruderAlertDialog(root, store, unseen_only=True, modal=True)
    root.destroy()

    if not method:
        store.log_event("cancelled_prelaunch", kind, rule.display_name, "")
        return 1

    store.log_event("unlocked_prelaunch", kind, rule.display_name, method)
    _grant_allow_with_daemon(store, kind, rule.key)
    _launch_target(kind, rule.exe_path if kind == "app" else rule.key)
    return 0


def _run_ifeo_gate(store: ConfigStore, target_exe: str, extra_args: list[str]) -> int:
    """Called directly by Windows kernel via IFEO Debugger BEFORE target_exe starts executing."""
    from applock.ifeo import launch_bypassing_ifeo
    norm = normalize_exe_path(target_exe)
    rule = store.get_app_rule(norm)

    # Also check if guard isn't paused and rule is actually enabled
    guard_on = bool(store.get_setting("guard_enabled", True))
    if not guard_on or rule is None or not rule.enabled:
        launch_bypassing_ifeo(os.path.abspath(target_exe), extra_args)
        return 0

    import tkinter as tk
    from applock.ui import LockPromptDialog, enable_dpi_awareness
    enable_dpi_awareness()
    root = tk.Tk()
    root.withdraw()

    dlg = LockPromptDialog(
        parent=root,
        store=store,
        title_label=rule.display_name,
        subtitle="Blocked before launch — Camera Face ID or password (no Windows Hello PIN).",
        rate_key=f"app:{rule.key}",
        verify_password_fn=lambda pw: store.verify_rule_password(rule, pw),
        allow_face_id=rule.allow_face_id,
        auto_start_camera=bool(store.get_setting("auto_start_camera", True)),
        on_reset_password=_make_rule_reset_cb(store, rule),
        use_shield=False,
        target_kind="app",
    )
    method = dlg.wait_modal()
    if method and store.count_unseen_intruders() > 0:
        from applock.ui import IntruderAlertDialog
        send_ipc_command(store.ipc_secret, {"cmd": "notify_intruders"})
        IntruderAlertDialog(root, store, unseen_only=True, modal=True)
    root.destroy()

    if not method:
        store.log_event("cancelled_ifeo", "app", rule.display_name, "")
        return 1

    store.log_event("unlocked_ifeo", "app", rule.display_name, method)
    _grant_allow_with_daemon(store, "app", rule.key)
    launch_bypassing_ifeo(rule.exe_path or os.path.abspath(target_exe), extra_args)
    return 0


def _launch_target(kind: str, target: str) -> None:
    if kind == "chrome":
        from applock.chrome_utils import launch_chrome_profile
        launch_chrome_profile(target)
    else:
        from applock.ifeo import launch_bypassing_ifeo
        exe = os.path.abspath(target.strip().strip('"'))
        if os.path.isfile(exe):
            try:
                launch_bypassing_ifeo(exe)
            except Exception:
                subprocess.Popen(
                    [exe],
                    cwd=str(Path(exe).parent),
                    close_fds=True,
                    creationflags=getattr(subprocess, "DETACHED_PROCESS", 0),
                )


class AppLockController:
    """Owns the Tkinter main loop, background Guard, serial prompt queue, IPC, and tray icon."""

    def __init__(self, store: ConfigStore, open_dashboard_on_start: bool = True):
        import tkinter as tk
        from applock.camera_guard import CameraPrivacyGuard
        from applock.guard import AppLockGuard
        from applock.threat_monitor import SystemThreatMonitor
        from applock.tray import TrayIcon
        from applock.ui import enable_dpi_awareness

        self.store = store
        self._open_on_start = open_dashboard_on_start
        self._ui_queue: queue.Queue = queue.Queue()
        self._prompt_queue: deque[tuple[LockRule, str]] = deque()
        self._queued_sids: set[str] = set()
        self._active_prompt_sid: Optional[str] = None
        self._active_prompt_dlg = None
        self._ifeo_open_keys: set[str] = set()
        self._dashboard: Optional[DashboardWindow] = None
        self._intruder_dlg = None
        self._breach_dlg = None
        self._master_prompt_open = False
        self._master_prompt_dlg = None
        self._cam_perm_open = False
        self._exiting = False

        enable_dpi_awareness()
        self.root = tk.Tk()
        self.root.withdraw()
        self.root.title(APP_NAME)

        self.guard = AppLockGuard(store=self.store, on_lock_required=self._on_lock_required)
        self.camera_guard = CameraPrivacyGuard(
            store=self.store,
            is_guard_enabled=lambda: self.guard.is_enabled,
            on_permission_required=lambda evt: self._ui_queue.put(("camera_perm", evt)),
        )
        self.threat_monitor = SystemThreatMonitor(
            store=self.store,
            on_threat_detected=lambda tgt, det, act: self._ui_queue.put(("system_threat", tgt, det, act)),
        )
        self.ipc = IPCServer(secret=self.store.ipc_secret, handler=self._handle_ipc)
        self.tray = TrayIcon(
            tooltip=APP_NAME,
            on_open_dashboard=lambda: self._ui_queue.put(("open_dashboard",)),
            on_lock_all=lambda: self._ui_queue.put(("lock_all",)),
            on_toggle_guard=lambda: self._ui_queue.put(("toggle_guard_tray",)),
            is_guard_enabled=lambda: self.guard.is_enabled,
            on_exit=lambda: self._ui_queue.put(("request_exit",)),
            hotkey_name=str(self.store.get_setting("lock_all_hotkey", "Ctrl+Alt+L")),
            pause_hotkey_name=str(self.store.get_setting("pause_hotkey", "Ctrl+Shift+P")),
            hide_icon=bool(self.store.get_setting("hide_tray_icon", False)),
        )
        self._watchdog_proc: Optional[subprocess.Popen] = None

    def _on_lock_required(self, rule: LockRule, session_id: str) -> None:
        self._ui_queue.put(("lock_prompt", rule, session_id))

    def _handle_ipc(self, payload: dict) -> dict:
        cmd = str(payload.get("cmd", ""))
        if cmd == "ping":
            snap = self.guard.debug_snapshot()
            snap["hotkey_active"] = self.tray.hotkey_active
            snap["pause_hotkey_active"] = self.tray.pause_hotkey_active
            snap["ok"] = True
            return snap
        if cmd == "allow":
            kind = str(payload.get("kind", ""))
            key = str(payload.get("key", ""))
            if kind in ("chrome", "app") and key:
                self.guard.grant_allow_ticket(kind, key, ttl_seconds=20.0)
                return {"ok": True}
            return {"ok": False, "error": "bad_args"}
        if cmd == "dashboard":
            self._ui_queue.put(("open_dashboard",))
            return {"ok": True}
        if cmd == "restart_reopen":
            self._ui_queue.put(("restart_reopen",))
            return {"ok": True}
        if cmd == "lock_all":
            self._ui_queue.put(("lock_all",))
            return {"ok": True}
        if cmd == "toggle_guard":
            self._ui_queue.put(("toggle_guard_tray",))
            return {"ok": True}
        if cmd == "launch_chrome_picker":
            self._ui_queue.put(("launch_chrome_picker",))
            return {"ok": True}
        if cmd == "launch_chrome":
            key = str(payload.get("key", ""))
            if key:
                self._ui_queue.put(("launch_chrome", key))
                return {"ok": True}
            return {"ok": False, "error": "bad_args"}
        if cmd == "launch_app":
            key = str(payload.get("key", ""))
            if key:
                self._ui_queue.put(("launch_app", key))
                return {"ok": True}
            return {"ok": False, "error": "bad_args"}
        if cmd == "ifeo_gate":
            exe = str(payload.get("exe", ""))
            extra_args = list(payload.get("args", []) or [])
            if not exe:
                return {"ok": False, "error": "bad_args"}
            norm = normalize_exe_path(exe)
            rule = self.store.get_app_rule(norm)
            if not self.guard.is_enabled or rule is None or not rule.enabled:
                return {"ok": True, "allow": True}
            if self.guard.is_session_unlocked("app", rule.key) or self.guard.has_allow_ticket("app", rule.key):
                return {"ok": True, "allow": True}
            self._ui_queue.put(("ifeo_gate", exe, extra_args))
            return {"ok": True, "handed_off": True}
        if cmd == "notify_intruders":
            self._ui_queue.put(("notify_intruders_balloon",))
            return {"ok": True}
        return {"ok": False, "error": "unknown_cmd"}

    def _require_master_auth(self, action_label: str) -> bool:
        from applock.ui import LockPromptDialog, bring_window_to_front
        if self._master_prompt_open:
            if self._master_prompt_dlg is not None and self._master_prompt_dlg.win.winfo_exists():
                bring_window_to_front(self._master_prompt_dlg.win, keep_topmost=True)
            return False
        self._master_prompt_open = True
        try:
            dlg = LockPromptDialog(
                parent=self.root,
                store=self.store,
                title_label="Master Password Required",
                subtitle=f"Authenticate to {action_label}.",
                rate_key="master",
                verify_password_fn=self.store.verify_master_password,
                allow_face_id=True,
                auto_start_camera=bool(self.store.get_setting("auto_start_camera", True)),
                on_reset_password=self.store.set_master_password,
                use_shield=False,
            )
            self._master_prompt_dlg = dlg
            res = dlg.wait_modal()
            if res:
                self.root.after(200, self._maybe_notify_intruders)
            return bool(res)
        finally:
            self._master_prompt_dlg = None
            self._master_prompt_open = False

    def _open_dashboard(self, skip_auth: bool = False) -> None:
        from applock.ui import DashboardWindow, bring_window_to_front
        if self._dashboard and self._dashboard.win.winfo_exists():
            bring_window_to_front(self._dashboard.win, keep_topmost=False)
            self._dashboard.refresh_all()
            return
        if not skip_auth and not self._require_master_auth("open AppLock Dashboard"):
            return
        self._dashboard = DashboardWindow(
            parent=self.root,
            store=self.store,
            app_entry=APP_ENTRY,
            guard_is_enabled=lambda: self.guard.is_enabled,
            is_session_unlocked=self.guard.is_session_unlocked,
            on_toggle_guard=self._set_guard_enabled,
            on_lock_all=self._lock_all_now,
            on_exit_app=self._request_exit,
            on_hotkey_change=self._update_hotkey,
            on_pause_hotkey_change=self._update_pause_hotkey,
            on_stealth_change=self._update_stealth,
            on_watchdog_change=self._update_watchdog,
            on_runtime_deployed=self._relaunch_from_runtime,
        )

    def _update_hotkey(self, hk: str) -> bool:
        self.tray.set_hotkey(hk)
        return True

    def _update_pause_hotkey(self, hk: str) -> bool:
        self.tray.set_pause_hotkey(hk)
        return True

    def _update_stealth(self, hide: bool) -> None:
        self.tray.set_hide_icon(hide)

    def _update_watchdog(self, enabled: bool) -> None:
        if enabled:
            self._ensure_watchdog_running()
        else:
            from applock.protection import write_authorized_stop_token
            write_authorized_stop_token(self.store.ipc_secret)
            if self._watchdog_proc and self._watchdog_proc.poll() is None:
                try:
                    self._watchdog_proc.terminate()
                except Exception:
                    pass
                self._watchdog_proc = None

    def _set_guard_enabled(self, enabled: bool) -> None:
        self.guard.set_enabled(enabled)
        if not enabled:
            self.camera_guard.release_all()
            self._prompt_queue.clear()
            self._queued_sids.clear()
            if self._active_prompt_dlg is not None:
                try:
                    self._active_prompt_dlg._finish("paused_temp")
                except Exception:
                    pass
                self._active_prompt_dlg = None
        self.tray.refresh_status()
        if self._dashboard and self._dashboard.win.winfo_exists():
            self._dashboard.refresh_all()

    def _toggle_guard_from_tray(self) -> None:
        if self.guard.is_enabled:
            active_dlg = self._active_prompt_dlg
            if active_dlg is not None:
                try:
                    active_dlg._stop_camera()
                except Exception:
                    pass
            if not self._require_master_auth("temporarily pause all AppLock locks (auto-resumes on restart)"):
                if active_dlg is not None and not getattr(active_dlg, "_closed", True):
                    try:
                        active_dlg._start_camera()
                    except Exception:
                        pass
                return
            self._set_guard_enabled(False)
            phk = str(self.store.get_setting("pause_hotkey", "Ctrl+Shift+P"))
            self.tray.show_notification(
                "AppLock Paused Temporarily",
                f"All locks stopped for this session. Press {phk} to resume, or restart Windows/AppLock to auto-enable.",
            )
        else:
            self._set_guard_enabled(True)
            self.tray.show_notification(
                "AppLock Active",
                "All AppLock protections are enabled again.",
            )

    def _lock_all_now(self) -> None:
        self.guard.lock_all_now()
        if self._dashboard and self._dashboard.win.winfo_exists():
            self._dashboard.refresh_all()

    def _request_exit(self) -> None:
        if self._exiting:
            return
        if not self._require_master_auth("exit AppLock Guard"):
            return
        self._exiting = True
        from applock.protection import write_authorized_stop_token
        write_authorized_stop_token(self.store.ipc_secret)
        if self._watchdog_proc and self._watchdog_proc.poll() is None:
            try:
                self._watchdog_proc.terminate()
            except Exception:
                pass
        self.guard.stop()
        self.camera_guard.stop()
        self.threat_monitor.stop()
        self.ipc.stop()
        self.tray.stop()
        try:
            self.root.quit()
            self.root.destroy()
        except Exception:
            pass

    def _restart_and_reopen(self) -> None:
        """Verify Master Password/Face ID, cleanly quit the running instance, and reopen fresh with Dashboard."""
        global _SINGLETON_MUTEX_HANDLE
        if self._exiting:
            return
        if not self._require_master_auth("quit and reopen AppLock Guard"):
            return
        self._exiting = True
        from applock.protection import write_authorized_stop_token, write_reopen_token
        write_authorized_stop_token(self.store.ipc_secret)
        write_reopen_token(self.store.ipc_secret)
        if self._watchdog_proc and self._watchdog_proc.poll() is None:
            try:
                self._watchdog_proc.terminate()
            except Exception:
                pass
        self.guard.stop()
        self.camera_guard.stop()
        self.threat_monitor.stop()
        self.ipc.stop()
        self.tray.stop()
        if _SINGLETON_MUTEX_HANDLE:
            try:
                ctypes.windll.kernel32.CloseHandle(_SINGLETON_MUTEX_HANDLE)
                _SINGLETON_MUTEX_HANDLE = None
            except Exception:
                pass
        try:
            subprocess.Popen(
                [_pythonw_exe(), str(APP_ENTRY)],
                cwd=str(APP_ENTRY.parent),
                close_fds=True,
                creationflags=getattr(subprocess, "DETACHED_PROCESS", 0),
            )
        except Exception:
            pass
        try:
            self.root.quit()
            self.root.destroy()
        except Exception:
            pass

    def _relaunch_from_runtime(self, runtime_entry: Path) -> None:
        """Cleanly hand off the active guard daemon to the Hidden+System protected runtime copy."""
        global _SINGLETON_MUTEX_HANDLE
        if self._exiting or runtime_entry.resolve() == APP_ENTRY.resolve():
            return
        self._exiting = True
        from applock.protection import write_authorized_stop_token
        write_authorized_stop_token(self.store.ipc_secret)
        if self._watchdog_proc and self._watchdog_proc.poll() is None:
            try:
                self._watchdog_proc.terminate()
            except Exception:
                pass
        self.guard.stop()
        self.camera_guard.stop()
        self.threat_monitor.stop()
        self.ipc.stop()
        self.tray.stop()
        if _SINGLETON_MUTEX_HANDLE:
            try:
                ctypes.windll.kernel32.CloseHandle(_SINGLETON_MUTEX_HANDLE)
                _SINGLETON_MUTEX_HANDLE = None
            except Exception:
                pass
        try:
            subprocess.Popen(
                [_pythonw_exe(), str(runtime_entry)],
                cwd=str(runtime_entry.parent),
                close_fds=True,
                creationflags=getattr(subprocess, "DETACHED_PROCESS", 0),
            )
        except Exception:
            pass
        try:
            self.root.quit()
            self.root.destroy()
        except Exception:
            pass

    def _enqueue_lock_prompt(self, rule: LockRule, session_id: str) -> None:
        if session_id == self._active_prompt_sid or session_id in self._queued_sids:
            return
        self._prompt_queue.append((rule, session_id))
        self._queued_sids.add(session_id)
        self._show_next_prompt()

    def _show_next_prompt(self) -> None:
        if self._active_prompt_sid is not None or not self._prompt_queue or self._exiting:
            return
        if self._master_prompt_open:
            self.root.after(150, self._show_next_prompt)
            return

        rule, session_id = self._prompt_queue.popleft()
        self._queued_sids.discard(session_id)
        self._active_prompt_sid = session_id

        title = f"Chrome: {rule.display_name}" if rule.kind == "chrome" else rule.display_name
        subtitle = (
            f"Profile [{rule.key}] — Camera Face ID or password (no Windows Hello PIN)."
            if rule.kind == "chrome"
            else "Camera Face ID or password (no Windows Hello PIN)."
        )

        def _done(method: Optional[str]) -> None:
            self._active_prompt_sid = None
            self._active_prompt_dlg = None
            if method:
                self.guard.resolve_unlock(session_id, method)
                self.root.after(220, self._maybe_notify_intruders)
            else:
                self.guard.resolve_cancel(session_id, "cancelled")
            if self._dashboard and self._dashboard.win.winfo_exists():
                self._dashboard.refresh_all()
            self.root.after(60, self._show_next_prompt)

        from applock.ui import LockPromptDialog
        self._active_prompt_dlg = LockPromptDialog(
            parent=self.root,
            store=self.store,
            title_label=title,
            subtitle=subtitle,
            rate_key=session_id,
            verify_password_fn=lambda pw: self.store.verify_rule_password(rule, pw),
            allow_face_id=rule.allow_face_id,
            auto_start_camera=bool(self.store.get_setting("auto_start_camera", True)),
            on_reset_password=_make_rule_reset_cb(self.store, rule),
            on_done=_done,
            use_shield=False,
            target_kind=rule.kind,
        )

    def _warm_launch_chrome_picker(self) -> None:
        from applock.ui import ChromeProfileGateDialog
        picker = ChromeProfileGateDialog(self.root, self.store, is_session_unlocked=self.guard.is_session_unlocked)
        pdir = picker.selected_profile_dir
        if pdir:
            self._warm_launch_gate("chrome", pdir)

    def _warm_launch_gate(self, kind: str, target: str) -> None:
        from applock.ui import LockPromptDialog
        rule: Optional[LockRule] = (
            self.store.get_chrome_rule(target) if kind == "chrome" else self.store.get_app_rule(target)
        )
        if rule is None or not rule.enabled or self.guard.is_session_unlocked(kind, target):
            self.guard.grant_allow_ticket(kind, target, ttl_seconds=15.0)
            _launch_target(kind, rule.exe_path if (rule and kind == "app") else target)
            return

        title = f"Chrome: {rule.display_name}" if kind == "chrome" else rule.display_name
        subtitle = (
            f"Profile [{rule.key}] — Camera Face ID or password (no Windows Hello PIN)."
            if kind == "chrome"
            else "Camera Face ID or password (no Windows Hello PIN)."
        )

        def _done(method: Optional[str]) -> None:
            if not method:
                self.store.log_event("cancelled_prelaunch", kind, rule.display_name, "")
                return
            self.store.log_event("unlocked_prelaunch", kind, rule.display_name, method)
            self.guard.grant_allow_ticket(kind, rule.key, ttl_seconds=15.0)
            _launch_target(kind, rule.exe_path if kind == "app" else rule.key)
            self.root.after(220, self._maybe_notify_intruders)

        LockPromptDialog(
            parent=self.root,
            store=self.store,
            title_label=title,
            subtitle=subtitle,
            rate_key=f"{kind}:{rule.key}",
            verify_password_fn=lambda pw: self.store.verify_rule_password(rule, pw),
            allow_face_id=rule.allow_face_id,
            auto_start_camera=bool(self.store.get_setting("auto_start_camera", True)),
            on_reset_password=_make_rule_reset_cb(self.store, rule),
            on_done=_done,
            use_shield=False,
            target_kind=kind,
        )

    def _warm_ifeo_gate(self, target_exe: str, extra_args: list[str]) -> None:
        """Show instant pre-warmed LockPromptDialog for an IFEO-intercepted .exe and launch via DEBUG_ONLY_THIS_PROCESS."""
        from applock.ifeo import launch_bypassing_ifeo
        from applock.ui import LockPromptDialog

        norm = normalize_exe_path(target_exe)
        rule = self.store.get_app_rule(norm)
        if (
            not self.guard.is_enabled
            or rule is None
            or not rule.enabled
            or self.guard.is_session_unlocked("app", rule.key)
            or self.guard.has_allow_ticket("app", rule.key)
        ):
            try:
                launch_bypassing_ifeo(os.path.abspath(target_exe), extra_args)
            except Exception:
                pass
            return

        if rule.key in self._ifeo_open_keys:
            return
        self._ifeo_open_keys.add(rule.key)

        def _done(method: Optional[str]) -> None:
            self._ifeo_open_keys.discard(rule.key)
            if self._active_prompt_dlg is dlg:
                self._active_prompt_dlg = None
            if not method:
                self.store.log_event("cancelled_ifeo", "app", rule.display_name, "")
                return
            self.store.log_event("unlocked_ifeo", "app", rule.display_name, method)
            self.guard.grant_allow_ticket("app", rule.key, ttl_seconds=20.0)
            try:
                launch_bypassing_ifeo(rule.exe_path or os.path.abspath(target_exe), extra_args)
            except Exception as exc:
                from tkinter import messagebox
                messagebox.showerror("Launch Failed", str(exc), parent=self.root)
            self.root.after(220, self._maybe_notify_intruders)

        dlg = LockPromptDialog(
            parent=self.root,
            store=self.store,
            title_label=rule.display_name,
            subtitle="Blocked before execution — Camera Face ID or password (no Windows Hello PIN).",
            rate_key=f"app:{rule.key}",
            verify_password_fn=lambda pw: self.store.verify_rule_password(rule, pw),
            allow_face_id=rule.allow_face_id,
            auto_start_camera=bool(self.store.get_setting("auto_start_camera", True)),
            on_reset_password=_make_rule_reset_cb(self.store, rule),
            on_done=_done,
            use_shield=False,
            target_kind="app",
        )
        self._active_prompt_dlg = dlg

    def _maybe_notify_breaches(self) -> None:
        self.store.reload()
        alerts = self.store.list_unseen_breach_alerts()
        if not alerts:
            return
        top = alerts[0]
        self.tray.show_notification(
            "CRITICAL APPLOCK BREACH ALERT",
            f"[{top.get('severity', 'HIGH')}] {top.get('target', '')}: {top.get('action_taken', '')}",
        )
        from applock.ui import BreachAlertDialog, IntruderAlertDialog
        if self._breach_dlg is None or not self._breach_dlg.win.winfo_exists():
            self._breach_dlg = BreachAlertDialog(
                self.root,
                self.store,
                on_view_intruders=lambda: IntruderAlertDialog(self.root, self.store, unseen_only=False, modal=False),
            )
        else:
            self._breach_dlg.win.lift()

    def _maybe_notify_intruders(self) -> None:
        self._maybe_notify_breaches()
        self.store.reload()
        cnt = self.store.count_unseen_intruders()
        if cnt <= 0:
            return
        self.tray.show_notification(
            "AppLock Intruder Alert",
            f"{cnt} unrecognized unlock attempt(s) captured while camera was open.",
        )
        from applock.ui import IntruderAlertDialog
        if self._intruder_dlg is None or not self._intruder_dlg.win.winfo_exists():
            self._intruder_dlg = IntruderAlertDialog(self.root, self.store, unseen_only=True, modal=False)
        else:
            self._intruder_dlg.win.lift()
        if self._dashboard and self._dashboard.win.winfo_exists():
            self._dashboard.refresh_all()

    def _handle_camera_permission(self, evt) -> None:
        if self._cam_perm_open or self._master_prompt_open:
            self.root.after(150, lambda: self._handle_camera_permission(evt))
            return
        from applock.ui import CameraPermissionDialog

        self._cam_perm_open = True
        try:
            detail = f"Executable / Package: {evt.exe_path}"
            dlg = CameraPermissionDialog(
                parent=self.root,
                store=self.store,
                app_name=evt.display_name,
                app_detail=detail,
                rate_key=f"cam:{evt.app_key}",
            )
            if dlg.decision == "allow_session":
                self.camera_guard.resolve_allow(evt.app_key)
            elif dlg.decision == "deny_always":
                self.camera_guard.resolve_deny(evt.app_key, deny_always=True)
            else:
                self.camera_guard.resolve_deny(evt.app_key, deny_always=False)
            if self._dashboard and self._dashboard.win.winfo_exists():
                self._dashboard.refresh_all()
        finally:
            self._cam_perm_open = False

    def _process_queue(self) -> None:
        if self._exiting:
            return
        try:
            while True:
                item = self._ui_queue.get_nowait()
                kind = item[0]
                if kind == "lock_prompt":
                    self._enqueue_lock_prompt(item[1], item[2])
                elif kind == "open_dashboard":
                    self.root.after(5, self._open_dashboard)
                elif kind == "lock_all":
                    self._lock_all_now()
                elif kind == "launch_chrome_picker":
                    self.root.after(5, self._warm_launch_chrome_picker)
                elif kind == "launch_chrome":
                    self._warm_launch_gate("chrome", item[1])
                elif kind == "launch_app":
                    self._warm_launch_gate("app", item[1])
                elif kind == "ifeo_gate":
                    self._warm_ifeo_gate(item[1], item[2])
                elif kind == "camera_perm":
                    self.root.after(5, lambda e=item[1]: self._handle_camera_permission(e))
                elif kind == "system_threat":
                    _, tgt, det, act = item
                    self.tray.show_notification(
                        "SYSTEM THREAT DETECTED",
                        f"{tgt}: {det[:90]} ({act})",
                    )
                    self.root.after(100, self._maybe_notify_breaches)
                elif kind == "notify_intruders_balloon":
                    cnt = self.store.count_unseen_intruders()
                    if cnt > 0:
                        self.tray.show_notification(
                            "AppLock Intruder Alert",
                            f"{cnt} unrecognized unlock attempt(s) captured.",
                        )
                elif kind == "toggle_guard_tray":
                    self.root.after(5, self._toggle_guard_from_tray)
                elif kind == "request_exit":
                    self.root.after(5, self._request_exit)
                    return
                elif kind == "restart_reopen":
                    self.root.after(5, self._restart_and_reopen)
                    return
        except queue.Empty:
            pass
        finally:
            if not self._exiting:
                self.root.after(20, self._process_queue)

    def _ensure_watchdog_running(self) -> None:
        if self._exiting or not bool(self.store.get_setting("watchdog_enabled", True)):
            return
        if self._watchdog_proc is not None and self._watchdog_proc.poll() is None:
            return
        try:
            self._watchdog_proc = subprocess.Popen(
                [_pythonw_exe(), str(APP_ENTRY), "--watchdog", str(os.getpid())],
                cwd=str(APP_ENTRY.parent),
                close_fds=True,
                creationflags=getattr(subprocess, "DETACHED_PROCESS", 0),
            )
        except Exception:
            pass

    def _watchdog_monitor_loop(self) -> None:
        from applock.ipc import PORT_FILE
        while not self._exiting:
            if bool(self.store.get_setting("watchdog_enabled", True)):
                self._ensure_watchdog_running()
            if self.ipc.port and not PORT_FILE.is_file():
                try:
                    PORT_FILE.write_text(str(self.ipc.port), encoding="utf-8")
                except Exception:
                    pass
            time.sleep(1.2)

    def run(self) -> int:
        from applock.face_auth import get_face_engine, models_available
        from applock.protection import clear_stop_token, consume_reopen_token
        from applock.ui import FirstRunWizard
        if not self.store.is_initialized:
            wiz = FirstRunWizard(self.root, self.store)
            if not wiz.completed:
                self.root.destroy()
                return 0
            self.ipc.secret = self.store.ipc_secret

        clear_stop_token()
        reopen_verified = consume_reopen_token(self.store.ipc_secret)
        from applock.security_response import harden_process_memory_access
        harden_process_memory_access()
        # Keep normal idle guard at NORMAL_PRIORITY_CLASS so background polling never starves Windows FrameServer / camera.
        # High/Realtime priority boost is reserved for active tamper/malware escalation in security_response.py.
        # Ensure persisted flag cannot keep AppLock paused across restarts
        if not bool(self.store.get_setting("guard_enabled", True)):
            self.store.update_settings({"guard_enabled": True})
        self.ipc.start()
        self.guard.start()
        self.camera_guard.start()
        self.threat_monitor.start()
        self.tray.start()

        # Notify immediately on Windows sign-in / startup if any serious breach or intruder occurred!
        self.root.after(700, self._maybe_notify_intruders)

        threading.Thread(
            target=self._watchdog_monitor_loop,
            name="AppLockWatchdogMgr",
            daemon=True,
        ).start()

        # Pre-warm ONNX face engine in background so lock prompts open camera instantaneously
        threading.Thread(
            target=lambda: get_face_engine() if models_available()[0] else None,
            name="AppLockFaceWarmup",
            daemon=True,
        ).start()

        if self._open_on_start:
            self.root.after(150, lambda: self._open_dashboard(skip_auth=reopen_verified))

        self.root.after(35, self._process_queue)
        self.root.mainloop()
        return 0


_SINGLETON_MUTEX_HANDLE = None


def _acquire_single_instance_mutex() -> bool:
    """Ensure only ONE AppLock Guard daemon runs per Windows user session."""
    global _SINGLETON_MUTEX_HANDLE
    if os.name != "nt":
        return True
    kernel32 = ctypes.windll.kernel32
    handle = kernel32.CreateMutexW(None, False, "Local\\AppLockGuard_Singleton_v1")
    last_err = kernel32.GetLastError()
    _SINGLETON_MUTEX_HANDLE = handle
    ERROR_ALREADY_EXISTS = 183
    return last_err != ERROR_ALREADY_EXISTS


def _run_watchdog(store: ConfigStore, target_pid: int) -> int:
    """Monitors the main AppLock daemon; invokes malware defense & respawns on unauthorized kill."""
    import psutil
    from applock.protection import has_valid_stop_token
    from applock.security_response import boost_process_priority, handle_malware_tamper_escalation

    boost_process_priority(realtime=False)
    pid = target_pid
    tamper_hits: list[float] = []
    while True:
        time.sleep(0.75)
        store.reload()
        if has_valid_stop_token(store.ipc_secret) or not bool(store.get_setting("watchdog_enabled", True)):
            return 0
        file_missing = not APP_ENTRY.is_file()
        if file_missing or not psutil.pid_exists(pid):
            now = time.monotonic()
            tamper_hits = [t for t in tamper_hits if now - t < 90.0]
            tamper_hits.append(now)
            detail = "Runtime files deleted" if file_missing else "Unauthorized process termination without password"
            try:
                handle_malware_tamper_escalation(
                    store,
                    "AppLock Guard Process",
                    detail,
                    tamper_count=len(tamper_hits),
                )
            except Exception:
                pass
            if file_missing:
                time.sleep(1.5)
                continue
            try:
                p = subprocess.Popen(
                    [_pythonw_exe(), str(APP_ENTRY), "--daemon"],
                    cwd=str(APP_ENTRY.parent),
                    close_fds=True,
                    creationflags=getattr(subprocess, "DETACHED_PROCESS", 0),
                )
                pid = p.pid
                time.sleep(1.5)
            except Exception:
                time.sleep(1.5)


def main() -> int:
    parser = argparse.ArgumentParser(description="AppLock Guard for Windows Apps & Chrome Profiles")
    parser.add_argument("--daemon", action="store_true", help="Run silently in system tray")
    parser.add_argument("--watchdog", type=int, metavar="PID", help="Authorized-exit watchdog for daemon")
    parser.add_argument("--lock-all", action="store_true", help="Lock and minimize all currently open locked sessions")
    parser.add_argument("--toggle-pause", action="store_true", help="Temporarily pause or resume all locks (auto-resumes on restart)")
    parser.add_argument("--launch-chrome", metavar="PROFILE_DIR", help="Pre-launch lock gate for a Chrome profile")
    parser.add_argument("--launch-chrome-picker", action="store_true", help="Profile picker + lock gate before Chrome starts")
    parser.add_argument("--launch-app", metavar="EXE_PATH", help="Pre-launch lock gate for a Windows app")
    parser.add_argument("--ifeo-gate", nargs=argparse.REMAINDER, help="Windows IFEO kernel pre-execution gate")
    parser.add_argument("--ifeo-elevated-exec", nargs=argparse.REMAINDER, help="Internal UAC-elevated IFEO bypass exec")
    args = parser.parse_args()

    store = ConfigStore()

    if args.watchdog:
        return _run_watchdog(store, args.watchdog)
    if args.ifeo_elevated_exec:
        from applock.ifeo import launch_bypassing_ifeo
        launch_bypassing_ifeo(args.ifeo_elevated_exec[0], args.ifeo_elevated_exec[1:])
        return 0
    if args.lock_all:
        send_ipc_command(store.ipc_secret, {"cmd": "lock_all"})
        return 0
    if args.toggle_pause:
        send_ipc_command(store.ipc_secret, {"cmd": "toggle_guard"})
        return 0
    if os.name == "nt":
        try:
            # Transfer foreground activation permission from this clicked shortcut to the background daemon
            ctypes.windll.user32.AllowSetForegroundWindow(-1)
        except Exception:
            pass
    if args.ifeo_gate:
        target = args.ifeo_gate[0]
        extra = args.ifeo_gate[1:]
        resp = send_ipc_command(store.ipc_secret, {"cmd": "ifeo_gate", "exe": target, "args": extra})
        if resp and resp.get("ok"):
            if resp.get("allow"):
                from applock.ifeo import launch_bypassing_ifeo
                launch_bypassing_ifeo(os.path.abspath(target), extra)
            return 0
        return _run_ifeo_gate(store, target, extra)
    if args.launch_chrome_picker:
        resp = send_ipc_command(store.ipc_secret, {"cmd": "launch_chrome_picker"})
        if resp and resp.get("ok"):
            return 0
        return _run_chrome_picker_gate(store)
    if args.launch_chrome:
        resp = send_ipc_command(store.ipc_secret, {"cmd": "launch_chrome", "key": args.launch_chrome})
        if resp and resp.get("ok"):
            return 0
        return _run_prelaunch_gate(store, "chrome", args.launch_chrome)
    if args.launch_app:
        norm_app = normalize_exe_path(args.launch_app)
        resp = send_ipc_command(store.ipc_secret, {"cmd": "launch_app", "key": norm_app})
        if resp and resp.get("ok"):
            return 0
        return _run_prelaunch_gate(store, "app", norm_app)

    if not _acquire_single_instance_mutex():
        if not args.daemon:
            send_ipc_command(store.ipc_secret, {"cmd": "restart_reopen"})
        return 0

    ping = send_ipc_command(store.ipc_secret, {"cmd": "ping"})
    if ping is not None and ping.get("ok"):
        if not args.daemon:
            send_ipc_command(store.ipc_secret, {"cmd": "restart_reopen"})
        return 0

    ctrl = AppLockController(store=store, open_dashboard_on_start=not args.daemon)
    return ctrl.run()


if __name__ == "__main__":
    raise SystemExit(main())
