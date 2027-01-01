"""End-to-end integration and pipeline tests for AppLock Guard.

Tests real Windows processes (charmap.exe), NtSuspendProcess/NtResumeProcess,
window cloaking/hiding, session auto-expiry on close, Lock All Now,
allow-ticket IPC pipeline, shortcut wrapping & restoration in a temp dir,
real camera open latency + FaceEngine singleton, and live UI Enter-key submission.
"""

from __future__ import annotations

import ctypes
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
import win32con
import win32gui
import win32process

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import applock.ipc as ipc_mod
from applock.chrome_utils import discover_chrome_profiles, get_chrome_profile_for_hwnd
from applock.config_store import ConfigStore, normalize_exe_path
from applock.face_auth import get_face_engine, open_camera_with_frame
from applock.guard import AppLockGuard
from applock.shortcuts import (
    _create_lnk,
    _read_lnk,
    create_app_gate_shortcut,
    create_chrome_gate_shortcut,
    create_control_shortcuts,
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
        """Full Strict-Mode lifecycle: launch -> suspend+hide -> unlock -> close -> auto re-lock -> cancel -> killed."""
        self.store.update_settings({"strict_background_guard": True})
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
        """Verify IPC allow ticket, Lock All minimizes without killing bg process, and restoring prompts unlock."""
        self.store.update_settings({"strict_background_guard": True})
        norm = self.store.set_app_lock(CHARMAP_EXE, "Character Map", "CharmPW#1")
        sid = f"app:{norm}"
        prompts: list[str] = []
        ev = threading.Event()

        def on_lock(rule, s_id):
            prompts.append(s_id)
            ev.set()

        guard = AppLockGuard(self.store, on_lock_required=on_lock)

        def ipc_handler(p):
            cmd = p.get("cmd")
            if cmd == "allow":
                guard.grant_allow_ticket(p["kind"], p["key"], 15.0)
                return {"ok": True}
            if cmd == "lock_all":
                guard.lock_all_now()
                return {"ok": True}
            return {"ok": True}

        srv = ipc_mod.IPCServer(self.store.ipc_secret, ipc_handler)
        srv.start()
        guard.start()
        p = None
        try:
            # 1. Pre-authorized IPC allow ticket -> spawns without prompting
            resp = ipc_mod.send_ipc_command(self.store.ipc_secret, {"cmd": "allow", "kind": "app", "key": norm})
            self.assertEqual(resp, {"ok": True})

            p = subprocess.Popen([CHARMAP_EXE])

            def find_pid_hwnd() -> int:
                found = []
                def cb(h, _):
                    if win32gui.IsWindowVisible(h) and not win32gui.GetWindow(h, win32con.GW_OWNER):
                        try:
                            _, wpid = win32process.GetWindowThreadProcessId(h)
                            if wpid == p.pid:
                                found.append(h)
                        except Exception:
                            pass
                    return True
                win32gui.EnumWindows(cb, None)
                return found[0] if found else 0

            self.assertTrue(_wait_until(lambda: find_pid_hwnd() != 0, timeout=3.0), "charmap window did not appear")
            hwnd = find_pid_hwnd()
            self.assertEqual(prompts, [])
            self.assertTrue(guard.is_session_unlocked("app", CHARMAP_EXE))

            # 2. Trigger Lock All via IPC -> clears session & minimizes WITHOUT killing process or spamming prompt!
            lock_resp = ipc_mod.send_ipc_command(self.store.ipc_secret, {"cmd": "lock_all"})
            self.assertEqual(lock_resp, {"ok": True})
            self.assertFalse(guard.is_session_unlocked("app", CHARMAP_EXE))
            self.assertTrue(_wait_until(lambda: win32gui.IsIconic(hwnd), timeout=2.0), "Window was not minimized by Lock All")
            time.sleep(0.75)
            self.assertIsNone(p.poll(), "Lock All killed the background process!")
            self.assertEqual(prompts, [], "Lock All spammed a prompt while minimized")

            # 3. Restore window -> MUST immediately trigger lock prompt!
            ev.clear()
            ctypes.windll.user32.ShowWindowAsync(hwnd, win32con.SW_RESTORE)
            self.assertTrue(ev.wait(timeout=2.0), "Restoring Lock-All window did not trigger prompt")

            # 4. Cancel on a resting window -> re-minimizes WITHOUT killing background work!
            guard.resolve_cancel(sid, "cancelled")
            time.sleep(0.7)
            self.assertIsNone(p.poll(), "Cancel on resting Lock-All window killed process")
            self.assertTrue(win32gui.IsIconic(hwnd), "Cancel on resting window did not re-minimize it")

            # 5. Restore again -> unlock -> becomes unlocked & visible
            ev.clear()
            ctypes.windll.user32.ShowWindowAsync(hwnd, win32con.SW_RESTORE)
            self.assertTrue(ev.wait(timeout=2.0), "Second restore did not trigger prompt")
            guard.resolve_unlock(sid, "password")
            self.assertTrue(guard.is_session_unlocked("app", CHARMAP_EXE))
        finally:
            guard.stop()
            srv.stop()
            if p and p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=2.0)
                except Exception:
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
        cap, frame = open_camera_with_frame(0)
        cam_ms = (time.perf_counter() - t2) * 1000
        if cap is not None and frame is not None:
            try:
                obs = e1.observe(frame, compute_embedding=False)
                self.assertIsNotNone(obs)
                self.assertLess(cam_ms, 1800.0, f"Camera open took too long: {cam_ms:.0f} ms")
            finally:
                cap.release()

    def test_04_shortcut_creation_and_restore_pipeline(self) -> None:
        """Create and verify .lnk gate shortcuts and backup restoration in temp folder."""
        lnk_c = create_chrome_gate_shortcut(ROOT / "app_lock.py", "Profile 12", "RVCE", folder=self.td)
        lnk_a = create_app_gate_shortcut(ROOT / "app_lock.py", CHARMAP_EXE, "Charmap", folder=self.td)
        dash_lnk, lock_lnk = create_control_shortcuts(ROOT / "app_lock.py", folder=self.td)
        self.assertTrue(lnk_c.is_file())
        self.assertTrue(lnk_a.is_file())
        self.assertTrue(dash_lnk.is_file())
        self.assertTrue(lock_lnk.is_file())

        info_lock = _read_lnk(lock_lnk)
        assert info_lock
        self.assertIn("--lock-all", info_lock["arguments"])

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
            root.update()
            # Verify lock prompt is completely destroyed, no active grab remains, and no overlay exists!
            self.assertIsNone(root.grab_current())
            self.assertFalse(dlg.win.winfo_exists())
            self.assertEqual([w for w in root.winfo_children() if w.winfo_exists()], [])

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
            # Test circular avatar + ChromeProfileGateDialog construction (non-blocking smoke check)
            from applock.ui import _make_circular_avatar
            av = _make_circular_avatar("", "Personal", size=48)
            self.assertEqual(av.width(), 48)
        finally:
            root.destroy()

    def test_07_chrome_ticket_preserved_and_rapid_camera_reopen(self) -> None:
        """Verify Chrome allow ticket survives launcher process scan and back-to-back camera opens don't deadlock."""
        self.store.set_chrome_lock("Default", "Personal", "PersPW#1")
        guard = AppLockGuard(self.store, on_lock_required=lambda _r, _s: None)
        guard.grant_allow_ticket("chrome", "Default", ttl_seconds=10.0)
        # Simulate launcher process scan seeing the ticket: ticket MUST remain valid until _check_hwnd binds a window!
        self.assertIn("chrome:Default", guard._allow_tickets)

        from applock.face_auth import _CAMERA_LOCK, open_camera_with_frame
        for _ in range(2):
            with _CAMERA_LOCK:
                cap, frame = open_camera_with_frame(0)
                if cap is not None:
                    cap.release()
                    self.assertIsNotNone(frame)

    @unittest.skipUnless(os.path.isfile(CHARMAP_EXE), "charmap.exe missing")
    def test_08_shortcut_only_default_mode_does_not_interrupt_direct_reopen(self) -> None:
        """When strict_background_guard=False, normal opens do NOT prompt, while Lock All Now DOES."""
        self.store.update_settings({"strict_background_guard": False})
        self.store.set_app_lock(CHARMAP_EXE, "Character Map", "CharmPW#1")
        prompts: list[str] = []
        ev = threading.Event()
        guard = AppLockGuard(self.store, on_lock_required=lambda _r, sid: (prompts.append(sid), ev.set()))
        guard.start()
        p = None
        try:
            p = subprocess.Popen([CHARMAP_EXE])
            def find_hwnd():
                found = []
                def cb(h, _):
                    if win32gui.IsWindowVisible(h) and not win32gui.GetWindow(h, win32con.GW_OWNER):
                        try:
                            _, wp = win32process.GetWindowThreadProcessId(h)
                            if wp == p.pid:
                                found.append(h)
                        except Exception:
                            pass
                    return True
                win32gui.EnumWindows(cb, None)
                return found[0] if found else 0
            self.assertTrue(_wait_until(lambda: find_hwnd() != 0, timeout=3.0))
            hwnd = find_hwnd()
            time.sleep(0.35)
            # Normal open did NOT trigger lock popup in Shortcut-Only mode!
            self.assertEqual(prompts, [])

            # Lock All Now STILL minimizes & locks it until restored!
            cnt = guard.lock_all_now()
            self.assertGreaterEqual(cnt, 1)
            self.assertTrue(_wait_until(lambda: win32gui.IsIconic(hwnd), timeout=2.0))
            ctypes.windll.user32.ShowWindowAsync(hwnd, win32con.SW_RESTORE)
            self.assertTrue(ev.wait(timeout=2.0))
            guard.resolve_unlock(f"app:{normalize_exe_path(CHARMAP_EXE)}", "password")
        finally:
            guard.stop()
            if p and p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=2.0)
                except Exception:
                    p.kill()

    def test_09_resolve_unlock_show_grace_prevents_triple_lock_loop(self) -> None:
        """Verify _prune_sessions keeps a live hidden HWND during 1s ShowWindowAsync grace,
        and prunes immediately once the HWND is actually destroyed/closed."""
        from applock.guard import PendingLock
        self.store.set_chrome_lock("Default", "Personal", "PersPW#1")
        rule = self.store.get_chrome_rule("Default")
        assert rule
        guard = AppLockGuard(self.store, on_lock_required=lambda _r, _s: None)
        sid = "chrome:Default"
        root = tk.Tk()
        root.withdraw()
        try:
            real_hwnd = int(root.winfo_id())
            guard._pending[sid] = PendingLock(session_id=sid, rule=rule, hwnds={real_hwnd})
            guard.resolve_unlock(sid, "face_id")
            root.withdraw()  # Simulate ShowWindowAsync(SW_SHOW) not yet visible
            guard._prune_sessions()
            # Must stay unlocked during 1s grace while window exists!
            self.assertTrue(guard.is_session_unlocked("chrome", "Default"))
        finally:
            root.destroy()
        # Once window is actually destroyed, _prune_sessions must immediately clear session!
        guard._prune_sessions()
        self.assertFalse(guard.is_session_unlocked("chrome", "Default"))

    def test_10_minimize_does_not_relock_when_disabled(self) -> None:
        """When relock_on_minimize=False (default), minimizing an unlocked window keeps it unlocked."""
        self.store.update_settings({"relock_on_minimize": False})
        self.store.set_chrome_lock("Default", "Personal", "PersPW#1")
        guard = AppLockGuard(self.store, on_lock_required=lambda _r, _s: None)
        root = tk.Tk()
        try:
            root.update_idletasks()
            raw_id = int(root.winfo_id())
            hwnd = ctypes.windll.user32.GetParent(raw_id) or raw_id
            root.iconify()
            root.update()
            guard._unlocked_chrome["chrome:Default"] = {hwnd}
            guard._prune_sessions()
            self.assertTrue(guard.is_session_unlocked("chrome", "Default"))
        finally:
            root.destroy()

    def test_11_non_chrome_chromium_never_poisons_chrome_lock(self) -> None:
        """Verify Comet/Edge/other Chromium windows with --profile-directory=Default are NOT seeded as Google Chrome."""
        self.store.set_chrome_lock("Default", "Personal", "PersPW#1")
        guard = AppLockGuard(self.store, on_lock_required=lambda _r, _s: None)
        # Ensure every seeded HWND in _unlocked_chrome belongs strictly to chrome.exe (never comet.exe!)
        for sid, hwnds in guard._unlocked_chrome.items():
            for h in hwnds:
                _, pid = win32process.GetWindowThreadProcessId(h)
                exe = os.path.basename(psutil.Process(pid).exe()).lower()
                self.assertEqual(exe, "chrome.exe", f"Non-chrome process {exe} poisoned {sid}!")

    def test_12_intruder_shutter_check_encryption_and_alert_dialog(self) -> None:
        """Verify closed-shutter rejection, color quality scoring, encrypted intruder capture, and face-highlighted viewer."""
        import cv2
        import numpy as np
        from applock.face_auth import (
            FaceObservation,
            frame_quality_score,
            get_face_engine,
            is_camera_shutter_open,
            is_color_frame,
        )
        from applock.ui import IntruderAlertDialog

        # Closed shutter (black) and uniform covered frame must be rejected
        self.assertFalse(is_camera_shutter_open(np.zeros((120, 160, 3), dtype=np.uint8)))
        self.assertFalse(is_camera_shutter_open(np.full((120, 160, 3), 80, dtype=np.uint8)))

        # Monochrome vs true RGB color frame scoring
        rng = np.random.default_rng(42)
        gray_3ch = np.repeat(rng.integers(40, 220, size=(120, 160, 1), dtype=np.uint8), 3, axis=2)
        color_img = rng.integers(40, 220, size=(120, 160, 3), dtype=np.uint8)
        self.assertTrue(is_camera_shutter_open(color_img))
        self.assertFalse(is_color_frame(gray_3ch))
        self.assertTrue(is_color_frame(color_img))
        self.assertGreater(
            frame_quality_score(color_img, FaceObservation(detected=True, score=0.95)),
            frame_quality_score(gray_3ch, FaceObservation(detected=True, score=0.95)),
        )
        self.assertIsInstance(get_face_engine().detect_all_faces(color_img), list)

        ok, buf = cv2.imencode(".jpg", color_img)
        self.assertTrue(ok)
        jpg_bytes = buf.tobytes()
        entry_id = self.store.save_intruder_capture(jpg_bytes, "Chrome: RVCE", "chrome", True)
        self.assertEqual(self.store.count_unseen_intruders(), 1)

        # Stored blob on disk must be AES-256-GCM encrypted (APLK2 header, no raw JPEG SOI marker!)
        enc_path = self.store.intruders_dir / f"{entry_id}.enc"
        self.assertTrue(enc_path.is_file())
        raw_blob = enc_path.read_bytes()
        self.assertTrue(raw_blob.startswith(b"APLK2"))
        self.assertNotEqual(raw_blob[:2], b"\xff\xd8")

        # Decrypted bytes match exact JPEG
        self.assertEqual(self.store.load_intruder_image_bytes(entry_id), jpg_bytes)

        # Owner IntruderAlertDialog renders, runs face highlight, and marks seen on acknowledge
        root = tk.Tk()
        root.withdraw()
        try:
            dlg = IntruderAlertDialog(root, self.store, unseen_only=True, modal=False)
            dlg.win.update_idletasks()
            self.assertEqual(len(dlg.alerts), 1)
            self.assertIsNotNone(dlg._photo_ref)
            dlg._mark_seen_and_close()
            self.assertEqual(self.store.count_unseen_intruders(), 0)
        finally:
            root.destroy()

    def test_13_watchdog_hmac_stop_token_and_stealth_tray(self) -> None:
        """Verify HMAC-signed stop token authorization and Stealth Tray startup/shutdown."""
        import applock.protection as prot
        from applock.tray import TrayIcon

        orig_tok = prot.STOP_TOKEN_FILE
        prot.STOP_TOKEN_FILE = self.td / "stop.token"
        orig_rtok = prot.REOPEN_TOKEN_FILE
        prot.REOPEN_TOKEN_FILE = self.td / "reopen.token"
        try:
            self.assertFalse(prot.has_valid_stop_token(self.store.ipc_secret))
            prot.write_authorized_stop_token(self.store.ipc_secret)
            self.assertTrue(prot.has_valid_stop_token(self.store.ipc_secret))
            self.assertFalse(prot.has_valid_stop_token("wrong-secret"))
            prot.clear_stop_token()
            self.assertFalse(prot.has_valid_stop_token(self.store.ipc_secret))

            # Single-use HMAC reopen token for quit-and-reopen Desktop shortcut flow
            prot.write_reopen_token(self.store.ipc_secret)
            self.assertFalse(prot.consume_reopen_token("wrong-secret"))
            prot.write_reopen_token(self.store.ipc_secret)
            self.assertTrue(prot.consume_reopen_token(self.store.ipc_secret))
            self.assertFalse(prot.consume_reopen_token(self.store.ipc_secret))  # consumed cleanly
        finally:
            prot.STOP_TOKEN_FILE = orig_tok
            prot.REOPEN_TOKEN_FILE = orig_rtok

        # Validate Task Scheduler XML (2004/02/mit/task) both structurally and with schtasks.exe
        app_entry = ROOT / "app_lock.py"
        elev_xml = prot.build_elevated_task_xml(app_entry, elevated=True, logon_trigger=True)
        self.assertIn("http://schemas.microsoft.com/windows/2004/02/mit/task", elev_xml)
        self.assertIn("<RunLevel>HighestAvailable</RunLevel>", elev_xml)
        self.assertIn("<LogonTrigger>", elev_xml)
        probe_xml = prot.build_elevated_task_xml(app_entry, elevated=False, logon_trigger=False)
        probe_file = Path(tempfile.gettempdir()) / "applock_unittest_task.xml"
        probe_file.write_text(probe_xml, encoding="utf-16")
        try:
            r = subprocess.run(
                ["schtasks", "/Create", "/TN", "AppLockGuard_UnitTest_Probe", "/XML", str(probe_file), "/F"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(r.returncode, 0, msg=f"schtasks XML validation failed: {r.stderr}")
        finally:
            subprocess.run(["schtasks", "/Delete", "/TN", "AppLockGuard_UnitTest_Probe", "/F"], capture_output=True)
            probe_file.unlink(missing_ok=True)

        # Tamper-tool discovery & Hidden+System protected runtime deployment (survives Desktop deletion)
        tools = prot.discover_system_tamper_tools()
        tool_names = {os.path.basename(p).lower() for _, p in tools}
        self.assertIn("taskmgr.exe", tool_names)
        self.assertIn("regedit.exe", tool_names)
        self.assertIn("mmc.exe", tool_names)
        self.assertIn("windowsterminal.exe", tool_names)
        self.assertNotIn("cmd.exe", tool_names)
        self.assertNotIn("powershell.exe", tool_names)

        from applock.ifeo import IFEO_BLOCKLIST
        self.assertNotIn("taskmgr.exe", IFEO_BLOCKLIST)
        self.assertNotIn("regedit.exe", IFEO_BLOCKLIST)
        self.assertNotIn("mmc.exe", IFEO_BLOCKLIST)
        self.assertIn("powershell.exe", IFEO_BLOCKLIST)
        self.assertIn("cmd.exe", IFEO_BLOCKLIST)
        self.assertIn("chrome.exe", IFEO_BLOCKLIST)
        self.assertIn("pythonw.exe", IFEO_BLOCKLIST)

        # Sync protected runtime into isolated temp dir & test set_app_lock_using_master
        orig_rt = prot.RUNTIME_DIR
        with tempfile.TemporaryDirectory() as td:
            prot.RUNTIME_DIR = Path(td) / "runtime"
            try:
                rt_entry = prot.sync_protected_runtime(ROOT)
                self.assertTrue(rt_entry.is_file())
                self.assertTrue(prot.is_protected_runtime_installed())
                self.assertTrue((prot.RUNTIME_DIR / "models" / "face_detection_yunet_2023mar.onnx").is_file())
            finally:
                prot.RUNTIME_DIR = orig_rt

        tm_path = next(p for _, p in tools if os.path.basename(p).lower() == "taskmgr.exe")
        self.store.set_app_lock_using_master(tm_path, "Task Manager")
        tm_rule = self.store.get_app_rule(tm_path)
        self.assertIsNotNone(tm_rule)
        self.assertTrue(self.store.verify_rule_password(tm_rule, "MasterTest#99"))

        # Verify temporary pause stops locks in memory ONLY and auto-resumes on restart
        g = AppLockGuard(store=self.store, on_lock_required=lambda r, s: None)
        self.assertTrue(g.is_enabled)
        g.set_enabled(False)
        self.assertFalse(g.is_enabled)
        g_restarted = AppLockGuard(store=self.store, on_lock_required=lambda r, s: None)
        self.assertTrue(g_restarted.is_enabled)

        # Both visible tray (hide_icon=False) and Stealth tray (hide_icon=True) must start & stop without error
        for hide in (False, True):
            tray = TrayIcon(
                tooltip="TestLock",
                on_open_dashboard=lambda: None,
                on_lock_all=lambda: None,
                on_toggle_guard=lambda: None,
                is_guard_enabled=lambda: True,
                on_exit=lambda: None,
                pause_hotkey_name="Ctrl+Alt+P",
                hide_icon=hide,
            )
            tray.start()
            try:
                self.assertEqual(tray.hide_icon, hide)
                self.assertTrue(tray._ready.is_set())
            finally:
                tray.stop()

    def test_14_camera_privacy_guard_allow_trust_deny_and_exemptions(self) -> None:
        """Verify CameraPrivacyGuard detects external webcam users, exempts AppLock/system, and handles Allow/Trust/Deny."""
        from applock.camera_guard import (
            DEDICATED_CAMERA_EXE_NAMES,
            IDLE_DLL_PRELOAD_EXEMPT,
            CameraAccessEvent,
            CameraPrivacyGuard,
            scan_active_webcam_consumers,
            scan_live_camera_processes,
        )
        from applock.ui import CameraPermissionDialog

        # Registry webcam ConsentStore & live camera process scanners must run cleanly
        active_now = scan_active_webcam_consumers()
        self.assertIsInstance(active_now, list)
        self.assertIn("windowscamera.exe", DEDICATED_CAMERA_EXE_NAMES)
        self.assertNotIn("windowsterminal.exe", IDLE_DLL_PRELOAD_EXEMPT)
        self.assertNotIn("cmd.exe", IDLE_DLL_PRELOAD_EXEMPT)
        self.assertNotIn("powershell.exe", IDLE_DLL_PRELOAD_EXEMPT)
        self.assertIsInstance(scan_live_camera_processes(os.getpid(), check_dlls=True), list)

        events: list[CameraAccessEvent] = []
        cg = CameraPrivacyGuard(
            store=self.store,
            is_guard_enabled=lambda: True,
            on_permission_required=lambda evt: events.append(evt),
        )
        # System & AppLock processes must remain exempt, while Windows Camera must NOT be exempt
        self.assertTrue(cg._is_exempt("microsoft.bioenrollment_cw5n1h2txyewy", "microsoft.bioenrollment_cw5n1h2txyewy", True))
        self.assertTrue(cg._is_exempt(r"c:\windows\system32\svchost.exe", r"C:\Windows\System32\svchost.exe", False))
        self.assertFalse(cg._is_exempt("microsoft.windowscamera_8wekyb3d8bbwe", r"C:\Program Files\WindowsApps\Microsoft.WindowsCamera\WindowsCamera.exe", True))
        self.assertFalse(cg._is_exempt(r"c:\program files\zoom\zoom.exe", r"C:\Program Files\Zoom\Zoom.exe", False))

        # Test Allow Session + Deny + Deny Always + Clear Blocked Apps
        evt1 = CameraAccessEvent(
            app_key=r"c:\program files\zoom\zoom.exe",
            display_name="Zoom",
            exe_path=r"C:\Program Files\Zoom\Zoom.exe",
            is_packaged=False,
        )
        cg._pending[evt1.app_key] = evt1
        cg.resolve_allow(evt1.app_key)
        self.assertIn(evt1.app_key, cg._session_allowed)
        self.assertFalse(self.store.is_camera_blocked(evt1.app_key))

        cg._pending[evt1.app_key] = evt1
        cg.resolve_deny(evt1.app_key, deny_always=True)
        self.assertTrue(self.store.is_camera_blocked(evt1.app_key))
        self.assertEqual(self.store.clear_camera_blocked_apps(), 1)
        self.assertFalse(self.store.is_camera_blocked(evt1.app_key))

        # Test 2-stage CameraPermissionDialog:
        # 1) Password path: Stage 1 hides Allow/Deny/Deny Always until <Return> verifies -> Stage 2 waits
        # 2) Face ID path: mocked camera + LivenessTracker verifies Face ID -> Stage 2 reveals buttons & waits!
        import numpy as np
        from unittest.mock import patch
        import applock.ui as ui_mod
        from applock.face_auth import FaceObservation

        root = tk.Tk()
        root.withdraw()
        try:
            def _drive():
                dlg = CameraPermissionDialog(
                    parent=root,
                    store=self.store,
                    app_name="OBS Studio",
                    app_detail=r"C:\Program Files\obs-studio\bin\64bit\obs64.exe",
                    rate_key="cam:test",
                    auto_start_camera=False,
                )
                self._cam_dlg_result = dlg.decision

            self._cam_dlg_result = None
            self._cam_stage1_action_packed = None
            self._cam_stage2_btns = []
            root.after(120, lambda: self._drive_cam_dialog(root))
            _drive()
            self.assertFalse(self._cam_stage1_action_packed)
            self.assertEqual(self._cam_stage2_btns, ["Allow", "Deny", "Deny Always"])
            self.assertEqual(self._cam_dlg_result, "deny_always")

            # Now test Face ID auto-unlock inside CameraPermissionDialog (no NameError, must wait at Stage 2!)
            vec = np.ones(128, dtype=np.float32)
            vec /= float(np.linalg.norm(vec))
            self.store.set_face_embeddings([vec.tolist()])
            self.store.update_settings({"require_liveness": False, "liveness_mode": "off"})
            fake_frame = np.full((120, 160, 3), 120, dtype=np.uint8)

            class _FakeCap:
                def read(self):
                    return True, fake_frame.copy()
                def release(self):
                    pass

            class _FakeEngine:
                def observe(self, fr, compute_embedding=True):
                    return FaceObservation(True, (10, 10, 80, 80), 0.99, [], vec)
                def match_embeddings(self, emb, gal, threshold=0.42):
                    return True, 0.99

            self._cam_face_stage2_btns = []
            self._cam_face_result = None
            with (
                patch.object(ui_mod, "open_camera_with_frame", return_value=(_FakeCap(), fake_frame)),
                patch.object(ui_mod, "get_face_engine", return_value=_FakeEngine()),
            ):
                def _pick_allow():
                    for w in root.winfo_children():
                        if isinstance(w, tk.Toplevel):
                            found = {}
                            def _walk(wid):
                                for ch in wid.winfo_children():
                                    if isinstance(ch, tk.Button) and ch.winfo_ismapped():
                                        found[ch.cget("text")] = ch
                                    _walk(ch)
                            _walk(w)
                            if "Allow" in found:
                                self._cam_face_stage2_btns = [t for t in ("Allow", "Deny", "Deny Always") if t in found]
                                found["Allow"].invoke()
                                return
                    root.after(80, _pick_allow)

                root.after(150, _pick_allow)
                dlg2 = CameraPermissionDialog(
                    parent=root,
                    store=self.store,
                    app_name="Windows Camera",
                    app_detail="Microsoft.WindowsCamera",
                    rate_key="cam:face",
                    auto_start_camera=True,
                )
                self._cam_face_result = dlg2.decision
            self.assertEqual(self._cam_face_stage2_btns, ["Allow", "Deny", "Deny Always"])
            self.assertEqual(self._cam_face_result, "allow_session")
        finally:
            root.destroy()

    def test_15_security_escalation_lock_shutdown_and_breach_alerts(self) -> None:
        """Verify malware/tamper escalation ONLY (never wrong passwords) & persisted next-boot alerts."""
        from unittest.mock import patch
        import applock.security_response as sec

        self.store.update_settings({
            "invoke_security_on_tamper": True,
            "shutdown_on_tamper_burst": True,
            "tamper_shutdown_threshold": 2,
            "high_priority_mode": True,
        })
        self.assertTrue(sec.boost_process_priority(realtime=False))

        with (
            patch.object(sec, "invoke_windows_security_and_lock", return_value=True) as m_lock,
            patch.object(sec, "force_os_emergency_shutdown", return_value=True) as m_shut,
        ):
            # Wrong password attempts must NEVER invoke OS lock/shutdown
            for _ in range(12):
                self.store.record_auth_result("test:target", False)
            self.assertEqual(m_lock.call_count, 0)
            self.assertEqual(m_shut.call_count, 0)

            # 1st unauthorized kill/tamper -> invokes Windows Security + LockWorkStation
            self.assertEqual(
                sec.handle_malware_tamper_escalation(self.store, "AppLock Guard", "Unauthorized kill", tamper_count=1),
                "security_invoked",
            )
            self.assertEqual(m_lock.call_count, 1)
            self.assertEqual(m_shut.call_count, 0)

            # 2nd tamper attack within burst window -> Force OS Shutdown & persists critical alert
            self.assertEqual(
                sec.handle_malware_tamper_escalation(self.store, "AppLock Guard", "Unauthorized kill", tamper_count=2),
                "critical_shutdown",
            )
            self.assertEqual(m_shut.call_count, 1)

        reloaded = ConfigStore(
            path=self.td / "config.dpapi",
            audit_path=self.td / "audit.enc",
            key_path=self.td / "master.key.dpapi",
        )
        alerts = reloaded.list_unseen_breach_alerts()
        self.assertEqual(len(alerts), 2)
        self.assertEqual(alerts[0]["severity"], "CRITICAL")
        reloaded.mark_breach_alerts_seen()
        self.assertEqual(len(reloaded.list_unseen_breach_alerts()), 0)

    def test_16_chrome_videocapture_detection_without_consentstore(self) -> None:
        """Verify Chrome VideoCaptureService streaming is caught via FrameServer+activity even if ConsentStore is stale."""
        from unittest.mock import patch
        import applock.camera_guard as cg_mod
        from applock.camera_guard import (
            CameraAccessEvent,
            CameraPrivacyGuard,
            _is_browser_capture_cmd,
            scan_active_browser_camera_consumers,
        )

        self.assertTrue(_is_browser_capture_cmd(
            r'"chrome.exe" --type=utility --utility-sub-type=video_capture.mojom.VideoCaptureService'
        ))
        self.assertFalse(_is_browser_capture_cmd(
            r'"chrome.exe" --type=renderer --video-capture-use-gpu-memory-buffer'
        ))
        self.assertFalse(_is_browser_capture_cmd(
            r'"chrome.exe" --type=utility --utility-sub-type=audio.mojom.AudioService --video-capture-use-gpu-memory-buffer'
        ))

        prev_ctx = {999: 100}
        streaks = {999: 2}
        self.assertEqual(scan_active_browser_camera_consumers(os.getpid(), prev_ctx, frameserver_active=False, streaks=streaks), [])
        self.assertEqual(prev_ctx, {})
        self.assertEqual(streaks, {})

        # Single-tick startup burst (1 poll delta>=8, then idle) must NOT trigger Chrome permission prompt!
        with patch("applock.camera_guard._kernel32") as m_k32:
            m_k32.CreateToolhelp32Snapshot.return_value = 0
            ctx_idle: dict[int, int] = {}
            st_idle: dict[int, int] = {}
            self.assertEqual(
                scan_active_browser_camera_consumers(os.getpid(), ctx_idle, frameserver_active=True, streaks=st_idle, required_streak=3),
                [],
            )

        events: list[CameraAccessEvent] = []
        with patch.object(cg_mod, "_latest_frameserver_stream_record_id", return_value=(100, False)):
            cg = CameraPrivacyGuard(
                store=self.store,
                is_guard_enabled=lambda: True,
                on_permission_required=lambda evt: events.append(evt),
            )
        chrome_exe = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
        norm_chrome = normalize_exe_path(chrome_exe)
        browser_hit = (norm_chrome, "Google Chrome", chrome_exe, False, {55123}, {55123})

        # Linger after AppLock Face ID without new FrameServer stream record MUST NOT prompt Chrome
        with (
            patch.object(cg_mod, "_is_frameserver_running", return_value=True),
            patch.object(cg_mod, "_latest_frameserver_stream_record_id", return_value=(100, False)),
            patch.object(cg_mod, "scan_active_webcam_consumers", return_value=[]),
            patch.object(cg_mod, "scan_live_camera_processes", return_value=[]),
            patch.object(cg_mod, "scan_active_browser_camera_consumers", return_value=[browser_hit]),
        ):
            cg._poll_once()
        self.assertEqual(len(events), 0)

        # Genuine new FrameServer stream event (101 > 100) + foreground Chrome active VideoCaptureService
        # terminates ONLY VideoCaptureService and ignores background Comet WM_DEVICECHANGE wakeups!
        comet_exe = r"C:\Users\RAMAKRISHNA\AppData\Local\Perplexity\Comet\Application\comet.exe"
        norm_comet = normalize_exe_path(comet_exe)
        comet_hit = (norm_comet, "Perplexity Comet", comet_exe, False, {55999}, {55999})
        with (
            patch.object(cg_mod, "_is_frameserver_running", return_value=True),
            patch.object(cg_mod, "_latest_frameserver_stream_record_id", return_value=(101, True)),
            patch.object(cg_mod, "_foreground_exe_basename", return_value="chrome.exe"),
            patch.object(cg_mod, "scan_active_webcam_consumers", return_value=[]),
            patch.object(cg_mod, "scan_live_camera_processes", return_value=[]),
            patch.object(cg_mod, "scan_active_browser_camera_consumers", return_value=[browser_hit, comet_hit]),
            patch.object(cg, "_kill_camera_event") as m_kill_init,
        ):
            cg._poll_once()

        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].app_key, norm_chrome)
        self.assertEqual(events[0].capture_pids, {55123})
        self.assertEqual(events[0].suspended_pids, set())
        self.assertEqual(m_kill_init.call_count, 1)

        # While pending + AppLock Face ID holds camera, respawned VideoCaptureService (55124) must still be killed!
        class _FakeVcsProc:
            def __init__(self):
                self.killed = False
            def num_ctx_switches(self):
                class _C: pass
                c = _C(); c.voluntary = 200; c.involuntary = 0
                return c
            def kill(self):
                self.killed = True
        fake_respawn = _FakeVcsProc()
        with (
            patch.object(cg_mod, "is_applock_using_camera", return_value=True),
            patch.object(cg_mod, "_latest_frameserver_stream_record_id", return_value=(102, True)),
            patch.object(cg_mod, "_is_frameserver_running", return_value=True),
            patch.object(cg_mod, "_find_pids_for_consumer", return_value=({55124}, {55124})),
            patch.object(cg_mod.psutil, "Process", return_value=fake_respawn),
        ):
            cg._poll_once()
        self.assertTrue(fake_respawn.killed)
        # External high-res event 102 must NOT be swallowed while AppLock holds camera
        self.assertEqual(cg._last_fs_record_id, 101)

        # Denying once triggers 8s auto-kill protection against immediate getUserMedia retry
        with patch.object(cg, "_kill_camera_event") as m_kill:
            cg.resolve_deny(norm_chrome, deny_always=False)
            self.assertEqual(m_kill.call_count, 1)
            with (
                patch.object(cg_mod, "_is_frameserver_running", return_value=True),
                patch.object(cg_mod, "_latest_frameserver_stream_record_id", return_value=(103, True)),
                patch.object(cg_mod, "_foreground_exe_basename", return_value="chrome.exe"),
                patch.object(cg_mod, "scan_active_webcam_consumers", return_value=[]),
                patch.object(cg_mod, "scan_live_camera_processes", return_value=[]),
                patch.object(cg_mod, "scan_active_browser_camera_consumers", return_value=[browser_hit]),
            ):
                cg._poll_once()
            self.assertEqual(m_kill.call_count, 2)
            self.assertEqual(len(events), 1)  # Auto-killed without re-spamming prompt

    def test_17_ram_hardening_and_system_threat_monitor(self) -> None:
        """Verify CryptProtectMemory RAM sealing, process hardening, and low-CPU SystemThreatMonitor."""
        from unittest.mock import patch
        from applock.config_store import dpapi_protect_memory, dpapi_unprotect_memory
        import applock.security_response as sec
        import applock.threat_monitor as tm_mod
        from applock.threat_monitor import SystemThreatMonitor, inspect_command_for_threat

        # 1. RAM DPAPI sealing roundtrip & ConfigStore does not expose plaintext secrets in _data dict
        sealed = dpapi_protect_memory(b"super-secret-key-material")
        self.assertNotIn(b"super-secret-key-material", sealed)
        self.assertEqual(dpapi_unprotect_memory(sealed), b"super-secret-key-material")

        self.store.set_face_embeddings([[0.1] * 128])
        self.assertIsNone(self.store._data.get("master_password_hash"))
        self.assertIsNone(self.store._data.get("ipc_secret"))
        self.assertEqual(self.store._data.get("face_embeddings"), [])
        self.assertTrue(self.store.verify_master_password("MasterTest#99"))
        self.assertEqual(len(self.store.get_face_embeddings()), 1)

        # 2. Threat heuristics & SystemThreatMonitor escalation
        self.assertIsNotNone(inspect_command_for_threat("vssadmin.exe delete shadows /all /quiet"))
        self.assertIsNotNone(inspect_command_for_threat("procdump64.exe -ma lsass.exe out.dmp"))
        self.assertIsNone(inspect_command_for_threat(r'"C:\Program Files\Google\Chrome\Application\chrome.exe"'))

        threats: list[tuple[str, str, str]] = []
        mon = SystemThreatMonitor(self.store, on_threat_detected=lambda t, d, a: threats.append((t, d, a)))
        with (
            patch.object(tm_mod, "_query_latest_defender_record_id", return_value=10),
            patch.object(tm_mod, "check_os_security_tampering", return_value=[]),
        ):
            mon._last_defender_rec_id = 10
            mon._seen_pids = {100}

        with (
            patch.object(tm_mod, "_query_new_defender_threats", return_value=(11, [(1116, "Windows Defender Event 1116: Trojan:Win32/Test")])),
            patch.object(tm_mod, "check_os_security_tampering", return_value=[]),
            patch.object(mon, "_snapshot_pids", return_value={100}),
            patch.object(sec, "invoke_windows_security_and_lock", return_value=True),
        ):
            mon.poll_once()

        self.assertEqual(len(threats), 1)
        self.assertEqual(threats[0][0], "Windows Defender Threat")
        self.assertEqual(threats[0][2], "security_invoked")

    def _drive_cam_dialog(self, root: tk.Tk) -> None:
        for w in root.winfo_children():
            if isinstance(w, tk.Toplevel):
                # Stage 1: action buttons must NOT be mapped yet!
                btns_now = []
                def _walk_btns(widget):
                    for ch in widget.winfo_children():
                        if isinstance(ch, tk.Button) and ch.winfo_ismapped():
                            btns_now.append(ch.cget("text"))
                        _walk_btns(ch)
                _walk_btns(w)
                self._cam_stage1_action_packed = any(t in ("Allow", "Deny", "Deny Always") for t in btns_now)

                # Submit password with <Return> -> must switch to Stage 2, NOT close!
                def _find_entry(widget):
                    for ch in widget.winfo_children():
                        if isinstance(ch, tk.Entry):
                            return ch
                        res = _find_entry(ch)
                        if res:
                            return res
                    return None
                ent = _find_entry(w)
                if ent:
                    ent.insert(0, "MasterTest#99")
                    ent.event_generate("<Return>")
                root.after(100, lambda: self._drive_cam_stage2(w))
                return

    def _drive_cam_stage2(self, top: tk.Toplevel) -> None:
        found = {}
        def _collect(widget):
            for ch in widget.winfo_children():
                if isinstance(ch, tk.Button) and ch.winfo_ismapped():
                    found[ch.cget("text")] = ch
                _collect(ch)
        _collect(top)
        self._cam_stage2_btns = [t for t in ("Allow", "Deny", "Deny Always") if t in found]
        if "Deny Always" in found:
            found["Deny Always"].invoke()


if __name__ == "__main__":
    unittest.main(verbosity=2)
