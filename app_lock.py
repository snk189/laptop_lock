"""AppLock Guard - Main entry point.

Modes:
  python app_lock.py                         Start background guard + open Dashboard
  python app_lock.py --daemon                Start background guard + tray icon silently
  python app_lock.py --launch-chrome "Prof"  Pre-launch gate for a Chrome profile
  python app_lock.py --launch-app "C:\\..."  Pre-launch gate for a Windows app (.exe)
"""

from __future__ import annotations

import argparse
import os
import queue
import subprocess
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import messagebox
from typing import Optional

APP_ENTRY = Path(__file__).resolve()
if str(APP_ENTRY.parent) not in sys.path:
    sys.path.insert(0, str(APP_ENTRY.parent))

from applock import APP_NAME
from applock.chrome_utils import launch_chrome_profile
from applock.config_store import ConfigStore, LockRule, normalize_exe_path
from applock.guard import AppLockGuard
from applock.ipc import IPCServer, send_ipc_command
from applock.tray import TrayIcon
from applock.ui import DashboardWindow, FirstRunWizard, LockPromptDialog, enable_dpi_awareness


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


def _run_prelaunch_gate(store: ConfigStore, kind: str, target: str) -> int:
    """Prompt BEFORE launching Chrome profile or app executable."""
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

    # If unlocked/unconfigured in AppLock, just launch normally
    if rule is None or not rule.enabled:
        root.destroy()
        _launch_target(kind, target)
        return 0

    title = f"Chrome: {rule.display_name}" if kind == "chrome" else rule.display_name
    subtitle = (
        f"Profile [{rule.key}] — enter profile password or use Camera Face ID (no Windows Hello PIN)."
        if kind == "chrome"
        else "Enter app password or use Camera Face ID (no Windows Hello PIN)."
    )

    dlg = LockPromptDialog(
        parent=root,
        store=store,
        title_label=title,
        subtitle=subtitle,
        rate_key=f"{kind}:{rule.key}",
        verify_password_fn=lambda pw: store.verify_rule_password(rule, pw),
        allow_face_id=rule.allow_face_id,
        auto_start_camera=False,
    )
    method = dlg.wait_modal()
    root.destroy()

    if not method:
        store.log_event("cancelled_prelaunch", kind, rule.display_name, "")
        return 1

    store.log_event("unlocked_prelaunch", kind, rule.display_name, method)

    # Ensure background guard is running and whitelist this single launch ticket
    resp = send_ipc_command(store.ipc_secret, {"cmd": "allow", "kind": kind, "key": rule.key})
    if resp is None:
        _start_background_daemon()
        # Give daemon a brief moment to boot IPC, then send ticket
        import time
        for _ in range(20):
            time.sleep(0.1)
            resp = send_ipc_command(store.ipc_secret, {"cmd": "allow", "kind": kind, "key": rule.key})
            if resp is not None:
                break

    _launch_target(kind, rule.exe_path if kind == "app" else rule.key)
    return 0


def _launch_target(kind: str, target: str) -> None:
    if kind == "chrome":
        launch_chrome_profile(target)
    else:
        exe = os.path.abspath(target.strip().strip('"'))
        if os.path.isfile(exe):
            subprocess.Popen(
                [exe],
                cwd=str(Path(exe).parent),
                close_fds=True,
                creationflags=getattr(subprocess, "DETACHED_PROCESS", 0),
            )


class AppLockController:
    """Owns the Tkinter main loop, background Guard, IPC server, and Win32 tray icon."""

    def __init__(self, store: ConfigStore, open_dashboard_on_start: bool = True):
        self.store = store
        self._open_on_start = open_dashboard_on_start
        self._ui_queue: queue.Queue = queue.Queue()
        self._active_prompts: dict[str, LockPromptDialog] = {}
        self._dashboard: Optional[DashboardWindow] = None
        self._master_prompt_open = False
        self._exiting = False

        enable_dpi_awareness()
        self.root = tk.Tk()
        self.root.withdraw()
        self.root.title(APP_NAME)

        self.guard = AppLockGuard(store=self.store, on_lock_required=self._on_lock_required)
        self.ipc = IPCServer(secret=self.store.ipc_secret, handler=self._handle_ipc)
        self.tray = TrayIcon(
            tooltip=APP_NAME,
            on_open_dashboard=lambda: self._ui_queue.put(("open_dashboard",)),
            on_lock_all=lambda: self._ui_queue.put(("lock_all",)),
            on_toggle_guard=lambda: self._ui_queue.put(("toggle_guard_tray",)),
            is_guard_enabled=lambda: self.guard.is_enabled,
            on_exit=lambda: self._ui_queue.put(("request_exit",)),
        )

    def _on_lock_required(self, rule: LockRule, session_id: str) -> None:
        self._ui_queue.put(("lock_prompt", rule, session_id))

    def _handle_ipc(self, payload: dict) -> dict:
        cmd = str(payload.get("cmd", ""))
        if cmd == "ping":
            return {"ok": True, "enabled": self.guard.is_enabled}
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
        if cmd == "lock_all":
            self._ui_queue.put(("lock_all",))
            return {"ok": True}
        return {"ok": False, "error": "unknown_cmd"}

    def _require_master_auth(self, action_label: str) -> bool:
        if self._master_prompt_open:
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
                auto_start_camera=False,
            )
            res = dlg.wait_modal()
            return bool(res)
        finally:
            self._master_prompt_open = False

    def _open_dashboard(self) -> None:
        if self._dashboard and self._dashboard.win.winfo_exists():
            self._dashboard.win.deiconify()
            self._dashboard.win.lift()
            self._dashboard.win.focus_force()
            self._dashboard.refresh_all()
            return
        if not self._require_master_auth("open AppLock Dashboard"):
            return
        self._dashboard = DashboardWindow(
            parent=self.root,
            store=self.store,
            app_entry=APP_ENTRY,
            guard_is_enabled=lambda: self.guard.is_enabled,
            on_toggle_guard=self._set_guard_enabled,
            on_lock_all=self._lock_all_now,
            on_exit_app=self._request_exit,
        )

    def _set_guard_enabled(self, enabled: bool) -> None:
        self.guard.set_enabled(enabled)
        self.tray.refresh_status()
        if self._dashboard and self._dashboard.win.winfo_exists():
            self._dashboard.refresh_all()

    def _toggle_guard_from_tray(self) -> None:
        if self.guard.is_enabled:
            if not self._require_master_auth("pause AppLock protection"):
                return
            self._set_guard_enabled(False)
        else:
            self._set_guard_enabled(True)

    def _lock_all_now(self) -> None:
        self.guard.lock_all_now()

    def _request_exit(self) -> None:
        if self._exiting:
            return
        if not self._require_master_auth("exit AppLock Guard"):
            return
        self._exiting = True
        self.guard.stop()
        self.ipc.stop()
        self.tray.stop()
        try:
            self.root.quit()
            self.root.destroy()
        except Exception:
            pass

    def _show_lock_prompt(self, rule: LockRule, session_id: str) -> None:
        if session_id in self._active_prompts:
            return

        title = f"Chrome: {rule.display_name}" if rule.kind == "chrome" else rule.display_name
        subtitle = (
            f"Profile [{rule.key}] — enter profile password or use Camera Face ID (no Windows Hello PIN)."
            if rule.kind == "chrome"
            else "Enter app password or use Camera Face ID (no Windows Hello PIN)."
        )

        def _done(method: Optional[str]) -> None:
            self._active_prompts.pop(session_id, None)
            if method:
                self.guard.resolve_unlock(session_id, method)
            else:
                self.guard.resolve_cancel(session_id, "cancelled")

        dlg = LockPromptDialog(
            parent=self.root,
            store=self.store,
            title_label=title,
            subtitle=subtitle,
            rate_key=session_id,
            verify_password_fn=lambda pw: self.store.verify_rule_password(rule, pw),
            allow_face_id=rule.allow_face_id,
            auto_start_camera=False,
            on_done=_done,
        )
        self._active_prompts[session_id] = dlg

    def _process_queue(self) -> None:
        if self._exiting:
            return
        try:
            while True:
                item = self._ui_queue.get_nowait()
                kind = item[0]
                if kind == "lock_prompt":
                    self._show_lock_prompt(item[1], item[2])
                elif kind == "open_dashboard":
                    self._open_dashboard()
                elif kind == "lock_all":
                    self._lock_all_now()
                elif kind == "toggle_guard_tray":
                    self._toggle_guard_from_tray()
                elif kind == "request_exit":
                    self._request_exit()
                    return
        except queue.Empty:
            pass
        self.root.after(40, self._process_queue)

    def run(self) -> int:
        if not self.store.is_initialized:
            wiz = FirstRunWizard(self.root, self.store)
            if not wiz.completed:
                self.root.destroy()
                return 0
            # Recreate IPC secret ref if initialized fresh
            self.ipc.secret = self.store.ipc_secret

        self.ipc.start()
        self.guard.start()
        self.tray.start()

        if self._open_on_start:
            self.root.after(150, self._open_dashboard)

        self.root.after(40, self._process_queue)
        self.root.mainloop()
        return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="AppLock Guard for Windows Apps & Chrome Profiles")
    parser.add_argument("--daemon", action="store_true", help="Run silently in system tray")
    parser.add_argument("--launch-chrome", metavar="PROFILE_DIR", help="Pre-launch lock gate for a Chrome profile")
    parser.add_argument("--launch-app", metavar="EXE_PATH", help="Pre-launch lock gate for a Windows app")
    args = parser.parse_args()

    store = ConfigStore()

    if args.launch_chrome:
        return _run_prelaunch_gate(store, "chrome", args.launch_chrome)
    if args.launch_app:
        return _run_prelaunch_gate(store, "app", normalize_exe_path(args.launch_app))

    # Single-instance check: if guard is already running, tell it to open dashboard
    ping = send_ipc_command(store.ipc_secret, {"cmd": "ping"})
    if ping is not None and ping.get("ok"):
        if not args.daemon:
            send_ipc_command(store.ipc_secret, {"cmd": "dashboard"})
        return 0

    ctrl = AppLockController(store=store, open_dashboard_on_start=not args.daemon)
    return ctrl.run()


if __name__ == "__main__":
    raise SystemExit(main())
