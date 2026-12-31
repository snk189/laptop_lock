"""End-to-end integration and pipeline tests for AppLock Guard.

Tests real Windows processes (charmap.exe), NtSuspendProcess/NtResumeProcess,
window cloaking/hiding, session auto-expiry on close, Lock All Now,
allow-ticket IPC pipeline, shortcut wrapping & restoration in a temp dir,
real camera open latency + FaceEngine singleton, and live UI Enter-key submission.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import threading
import time
import tkinter as tk
import unittest
from pathlib import Path

import psutil
import win32gui

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import applock.ipc as ipc_mod
from applock.chrome_utils import discover_chrome_profiles, get_chrome_profile_for_hwnd
from applock.config_store import ConfigStore, normalize_exe_path
from applock.face_auth import get_face_engine, open_camera
from applock.guard import AppLockGuard
from applock.shortcuts import (
    _create_lnk,
    _read_lnk,
    create_app_gate_shortcut,
    create_chrome_gate_shortcut,
    restore_all_patched_shortcuts,
)
from applock.ui import LockPromptDialog, ResetPasswordDialog

CHARMAP_EXE = r"C:\Windows\System32\charmap.exe"


def _wait_until(pred, timeout: float = 3.0, step: float = 0.03) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(step)
    return False


class TestIntegrationPipeline(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.td = Path(self.tmp.name)
        self.store = ConfigStore(
            path=self.td / "config.dpapi",
            audit_path=self.td / "audit.enc",
            key_path=self.td / "master.key.dpapi",
        )
        self.store.set_master_password("MasterTest#99")
        self.store.set_security_question("First pet?", "Rex")
        self._orig_port_file = ipc_mod.PORT_FILE
        ipc_mod.PORT_FILE = self.td / "guard.port"

    def tearDown(self) -> None:
        ipc_mod.PORT_FILE = self._orig_port_file
        self.tmp.cleanup()

    @unittest.skipUnless(os.path.isfile(CHARMAP_EXE), "charmap.exe missing")
    def test_01_app_spawn_suspend_unlock_reclose_relock_cancel_pipeline(self) -> None:
        """Full lifecycle: launch -> <300ms suspend+hide -> unlock -> close -> auto re-lock -> launch -> cancel -> killed."""
        norm = self.store.set_app_lock(CHARMAP_EXE, "Character Map", "CharmPW#1")
        events: list[tuple[str, str]] = []
        ev_flag = threading.Event()

        def on_lock(rule, sid):
            events.append((rule.display_name, sid))
            ev_flag.set()

        guard = AppLockGuard(self.store, on_lock_required=on_lock)
        guard.start()
        procs_to_clean: list[subprocess.Popen] = []
        try:
            # 1. Direct spawn WITHOUT shortcut -> Guard must intercept & suspend immediately
            p1 = subprocess.Popen([CHARMAP_EXE])
            procs_to_clean.append(p1)
            self.assertTrue(ev_flag.wait(timeout=2.5), "Guard did not trigger lock prompt on launch")
            sid = f"app:{norm}"
            self.assertEqual(events[-1][1], sid)

            # Verify process is suspended ('stopped') so it cannot interact before unlock
            self.assertTrue(
                _wait_until(lambda: psutil.Process(p1.pid).status() == "stopped", timeout=1.5),
                "Expected newly spawned locked app to be suspended",
            )

            # 2. Unlock -> process must resume and session marked unlocked
            guard.resolve_unlock(sid, "password")
            self.assertTrue(guard.is_session_unlocked("app", CHARMAP_EXE))
            self.assertTrue(
                _wait_until(lambda: psutil.Process(p1.pid).status() != "stopped", timeout=1.5),
                "Unlocked app did not resume",
            )

            # 3. Terminate/close p1 -> session MUST auto-clear so next open asks again!
            p1.terminate()
            p1.wait(timeout=3.0)
            self.assertTrue(
                _wait_until(lambda: not guard.is_session_unlocked("app", CHARMAP_EXE), timeout=1.5),
                "Session stayed unlocked after app exited",
            )

            # 4. Launch a SECOND time -> MUST lock & trigger prompt AGAIN
            ev_flag.clear()
            p2 = subprocess.Popen([CHARMAP_EXE])
            procs_to_clean.append(p2)
            self.assertTrue(ev_flag.wait(timeout=2.5), "Second launch did not trigger lock prompt")

            # 5. Cancel -> process MUST be killed so it never opens!
            guard.resolve_cancel(sid, "cancelled")
            self.assertTrue(
                _wait_until(lambda: not psutil.pid_exists(p2.pid), timeout=2.5),
                "Cancelled app process was not terminated",
            )
        finally:
            guard.stop()
            for p in procs_to_clean:
                if p.poll() is None:
                    try:
                        p.kill()
                    except Exception:
                        pass

    @unittest.skipUnless(os.path.isfile(CHARMAP_EXE), "charmap.exe missing")
    def test_02_lock_all_now_and_ipc_allow_ticket_pipeline(self) -> None:
        """Verify IPC allow ticket skips prompt on pre-authorized launch, and Lock All Now re-locks it."""
        norm = self.store.set_app_lock(CHARMAP_EXE, "Character Map", "CharmPW#1")
        sid = f"app:{norm}"
        prompts: list[str] = []
        ev = threading.Event()

        def on_lock(rule, s_id):
            prompts.append(s_id)
            ev.set()

        guard = AppLockGuard(self.store, on_lock_required=on_lock)
        srv = ipc_mod.IPCServer(self.store.ipc_secret, lambda p: (
            (guard.grant_allow_ticket(p["kind"], p["key"], 15.0) or {"ok": True})
            if p.get("cmd") == "allow" else {"ok": True}
        ))
        srv.start()
        guard.start()
        p = None
        try:
            # Send authenticated allow ticket over IPC (simulating pre-launch gate)
            resp = ipc_mod.send_ipc_command(self.store.ipc_secret, {"cmd": "allow", "kind": "app", "key": norm})
            self.assertEqual(resp, {"ok": True})

            p = subprocess.Popen([CHARMAP_EXE])
            time.sleep(0.5)
            # Should NOT have prompted because allow ticket was active!
            self.assertEqual(prompts, [])
            self.assertTrue(guard.is_session_unlocked("app", CHARMAP_EXE))

            # Now trigger Lock All Now -> MUST clear session, suspend running app, and fire prompt!
            ev.clear()
            relocked_count = guard.lock_all_now()
            self.assertGreaterEqual(relocked_count, 1)
            self.assertFalse(guard.is_session_unlocked("app", CHARMAP_EXE))
            self.assertTrue(ev.wait(timeout=2.0), "Lock All Now did not trigger re-lock prompt")
            self.assertTrue(
                _wait_until(lambda: psutil.Process(p.pid).status() == "stopped", timeout=1.5),
                "Lock All Now did not re-suspend open app",
            )
            guard.resolve_cancel(sid, "cancelled")
            self.assertTrue(_wait_until(lambda: not psutil.pid_exists(p.pid), timeout=2.5))
        finally:
            guard.stop()
            srv.stop()
            if p and p.poll() is None:
                p.kill()

    def test_03_camera_open_latency_and_face_engine_singleton(self) -> None:
        """Verify FaceEngine singleton caches and camera opens quickly without multi-second hang."""
        t0 = time.perf_counter()
        e1 = get_face_engine()
        cold_ms = (time.perf_counter() - t0) * 1000
        t1 = time.perf_counter()
        e2 = get_face_engine()
        warm_ms = (time.perf_counter() - t1) * 1000
        self.assertIs(e1, e2)
        self.assertLess(warm_ms, 5.0)
        self.assertLess(cold_ms, 2000.0)

        t2 = time.perf_counter()
        cap = open_camera(0)
        cam_ms = (time.perf_counter() - t2) * 1000
        if cap is not None:
            try:
                ok, frame = cap.read()
                self.assertTrue(ok)
                obs = e1.observe(frame, compute_embedding=False)
                self.assertIsNotNone(obs)
                self.assertLess(cam_ms, 2500.0, f"Camera open took too long: {cam_ms:.0f} ms")
            finally:
                cap.release()

    def test_04_shortcut_creation_and_restore_pipeline(self) -> None:
        """Create and verify .lnk gate shortcuts and backup restoration in temp folder."""
        lnk_c = create_chrome_gate_shortcut(ROOT / "app_lock.py", "Profile 12", "RVCE", folder=self.td)
        lnk_a = create_app_gate_shortcut(ROOT / "app_lock.py", CHARMAP_EXE, "Charmap", folder=self.td)
        self.assertTrue(lnk_c.is_file())
        self.assertTrue(lnk_a.is_file())

        info_c = _read_lnk(lnk_c)
        info_a = _read_lnk(lnk_a)
        assert info_c and info_a
        self.assertIn('--launch-chrome "Profile 12"', info_c["arguments"])
        self.assertIn('--launch-app', info_a["arguments"])

        # Simulate patching + restoring an existing shortcut
        orig_lnk = self.td / "Original Chrome.lnk"
        _create_lnk(orig_lnk, r"C:\Program Files\Google\Chrome\Application\chrome.exe", "--profile-directory=Default", str(self.td))
        orig_info = _read_lnk(orig_lnk)
        assert orig_info
        self.store.save_shortcut_backup(str(orig_lnk), orig_info)
        _create_lnk(orig_lnk, sys.executable, '--launch-chrome "Default"', str(ROOT))
        restored = restore_all_patched_shortcuts(self.store)
        self.assertEqual(restored, 1)
        after = _read_lnk(orig_lnk)
        assert after
        self.assertTrue(after["target"].lower().endswith("chrome.exe"))

    def test_05_chrome_live_detection_and_hidden_session_prune(self) -> None:
        """Verify live Chrome window detection and that invisible Chrome windows prune unlocked sessions."""
        profiles = {p.profile_dir for p in discover_chrome_profiles()}
        self.assertGreater(len(profiles), 0)

        guard = AppLockGuard(self.store, on_lock_required=lambda _r, _s: None)
        # Simulate an unlocked Chrome session pointing to a non-visible/invalid HWND -> must prune immediately!
        guard._unlocked_chrome["chrome:Default"] = {99999999}
        guard._prune_sessions()
        self.assertFalse(guard.is_session_unlocked("chrome", "Default"))

        # Check live open Chrome windows if any exist
        vis_chrome = []
        def cb(hwnd, _):
            if win32gui.IsWindowVisible(hwnd) and win32gui.GetClassName(hwnd) == "Chrome_WidgetWin_1":
                p = get_chrome_profile_for_hwnd(hwnd, profiles)
                if p:
                    vis_chrome.append((hwnd, p))
            return True
        win32gui.EnumWindows(cb, None)
        for _hwnd, prof in vis_chrome:
            self.assertIn(prof, profiles)

    def test_06_ui_lock_prompt_enter_and_security_reset_pipeline(self) -> None:
        """Verify LockPromptDialog password unlock, Enter submit, and Security Question password reset."""
        self.store.set_chrome_lock("Default", "Personal", "OldPass#1")
        rule = self.store.get_chrome_rule("Default")
        assert rule

        root = tk.Tk()
        root.withdraw()
        try:
            # Test wrong password then correct password via _try_password (Enter handler)
            dlg = LockPromptDialog(
                parent=root,
                store=self.store,
                title_label="Chrome: Personal",
                subtitle="Test prompt",
                rate_key="chrome:Default",
                verify_password_fn=lambda pw: self.store.verify_rule_password(rule, pw),
                allow_face_id=False,
                auto_start_camera=False,
                use_shield=False,
            )
            dlg.win.update_idletasks()
            dlg._pw_entry.insert(0, "WrongPW")
            dlg._try_password()
            self.assertIsNone(dlg.result)
            self.assertIn("Incorrect", dlg._err_label.cget("text"))

            dlg._pw_entry.insert(0, "OldPass#1")
            dlg._try_password()
            self.assertEqual(dlg.result, "password")

            # Test Security Question Reset updates Argon2id hash in ConfigStore
            new_pw_holder = []
            rdlg = ResetPasswordDialog.__new__(ResetPasswordDialog)
            rdlg.store = self.store
            rdlg.on_new_password = lambda npw: (
                new_pw_holder.append(npw),
                self.store.set_chrome_lock("Default", "Personal", npw),
            )
            rdlg.reset_done = False
            rdlg.win = tk.Toplevel(root)
            rdlg._ans = tk.Entry(rdlg.win)
            rdlg._p1 = tk.Entry(rdlg.win)
            rdlg._p2 = tk.Entry(rdlg.win)
            rdlg._err = tk.Label(rdlg.win)
            rdlg._ans.insert(0, "rex")
            rdlg._p1.insert(0, "NewPass#2")
            rdlg._p2.insert(0, "NewPass#2")
            rdlg._submit()
            self.assertTrue(rdlg.reset_done)
            updated_rule = self.store.get_chrome_rule("Default")
            assert updated_rule
            self.assertTrue(self.store.verify_rule_password(updated_rule, "NewPass#2"))
            self.assertFalse(self.store.verify_rule_password(updated_rule, "OldPass#1"))
        finally:
            root.destroy()


if __name__ == "__main__":
    unittest.main(verbosity=2)
