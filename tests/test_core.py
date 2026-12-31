"""Automated verification tests for AppLock Guard (crypto, security question, guard, and UI layout)."""

from __future__ import annotations

import os
import sys
import tempfile
import tkinter as tk
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from applock.chrome_utils import (
    discover_chrome_profiles,
    get_last_used_chrome_profile,
    is_chrome_relaunch_command,
    parse_profile_dir_from_command,
)
from applock.ifeo import IFEO_BLOCKLIST, build_ifeo_debugger_cmd, launch_bypassing_ifeo
from applock.config_store import (
    ConfigStore,
    dpapi_decrypt,
    dpapi_encrypt,
    hash_password,
    verify_password,
)
from applock.face_auth import FaceEngine, models_available
from applock.ipc import IPCServer, send_ipc_command
from applock.ui import _autosize_and_center


class TestAppLockCore(unittest.TestCase):
    def test_dpapi_roundtrip(self) -> None:
        secret = b'{"hello":"applock","vec":[0.1,0.2,0.3]}'
        enc = dpapi_encrypt(secret)
        self.assertNotEqual(enc, secret)
        self.assertEqual(dpapi_decrypt(enc), secret)

    def test_argon2_password_hashing(self) -> None:
        h = hash_password("MySecret#123")
        self.assertTrue(verify_password("MySecret#123", h))
        self.assertFalse(verify_password("wrong", h))
        self.assertFalse(verify_password("", h))

    def test_config_v2_aesgcm_security_question_and_encrypted_audit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "config.dpapi"
            aud = Path(td) / "audit.enc"
            keyf = Path(td) / "master.key.dpapi"
            s = ConfigStore(path=cfg, audit_path=aud, key_path=keyf)
            self.assertFalse(s.is_initialized)
            s.set_master_password("MasterPass1!")
            s.set_security_question("What city were you born in?", "  Bengaluru  ")
            self.assertTrue(s.is_initialized)
            self.assertTrue(s.has_security_question)
            self.assertTrue(s.verify_security_answer("bengaluru"))
            self.assertTrue(s.verify_security_answer("BENGALURU"))
            self.assertFalse(s.verify_security_answer("mumbai"))

            s.set_chrome_lock("Default", "Personal", "PersonalPW!", allow_master_fallback=False)
            s.set_chrome_lock("Profile 12", "RVCE", "CollegePW!", allow_master_fallback=True)
            s.set_app_lock(r"C:\Tools\demo.exe", "Demo App", "DemoAppPW!", allow_master_fallback=False)
            s.log_event("blocked", "chrome", "Personal", "awaiting_auth")

            # Reload from AES-256-GCM + DPAPI disk
            s2 = ConfigStore(path=cfg, audit_path=aud, key_path=keyf)
            self.assertEqual(s2.get_security_question(), "What city were you born in?")
            self.assertTrue(s2.verify_security_answer("Bengaluru"))

            r_def = s2.get_chrome_rule("Default")
            r_rvce = s2.get_chrome_rule("Profile 12")
            r_app = s2.get_app_rule(r"C:\Tools\demo.exe")
            assert r_def and r_rvce and r_app

            self.assertTrue(s2.verify_rule_password(r_def, "PersonalPW!"))
            self.assertFalse(s2.verify_rule_password(r_def, "CollegePW!"))
            self.assertFalse(s2.verify_rule_password(r_def, "MasterPass1!"))
            self.assertTrue(s2.verify_rule_password(r_rvce, "CollegePW!"))
            self.assertTrue(s2.verify_rule_password(r_rvce, "MasterPass1!"))
            self.assertTrue(s2.verify_rule_password(r_app, "DemoAppPW!"))

            # Verify AES-256-GCM magic header & no plaintext leakage in config OR audit log
            raw_cfg = cfg.read_bytes()
            self.assertTrue(raw_cfg.startswith(b"APLK2"))
            self.assertNotIn(b"PersonalPW", raw_cfg)
            self.assertNotIn(b"Bengaluru", raw_cfg)
            self.assertNotIn(b"Profile 12", raw_cfg)

            raw_aud = aud.read_bytes()
            self.assertTrue(raw_aud.startswith(b"APLK2"))
            self.assertNotIn(b"Personal", raw_aud)
            logs = s2.read_audit_log()
            self.assertEqual(len(logs), 1)
            self.assertEqual(logs[0]["target"], "Personal")

    def test_chrome_command_parser_and_discovery(self) -> None:
        self.assertEqual(
            parse_profile_dir_from_command(r'"C:\Program Files\Google\Chrome\Application\chrome.exe" --profile-directory=Default'),
            "Default",
        )
        self.assertEqual(
            parse_profile_dir_from_command(r'"C:\Program Files\Google\Chrome\Application\chrome.exe" --profile-directory="Profile 12"'),
            "Profile 12",
        )
        self.assertEqual(
            parse_profile_dir_from_command(r'"C:\Program Files\Google\Chrome\Application\chrome.exe" --guest'),
            "__guest__",
        )
        self.assertTrue(is_chrome_relaunch_command(r'"C:\Program Files\Google\Chrome\Application\chrome.exe" --profile-directory=Default'))
        self.assertFalse(is_chrome_relaunch_command(r'"C:\Users\X\AppData\Local\Perplexity\Comet\Application\comet.exe" --profile-directory=Default'))
        self.assertFalse(is_chrome_relaunch_command(r'"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --profile-directory=Default'))
        profiles = discover_chrome_profiles()
        self.assertGreater(len(profiles), 0)
        last_used = get_last_used_chrome_profile()
        self.assertIsNotNone(last_used)

    def test_ifeo_safety_and_bypass_launch(self) -> None:
        self.assertIn("chrome.exe", IFEO_BLOCKLIST)
        self.assertIn("explorer.exe", IFEO_BLOCKLIST)
        cmd = build_ifeo_debugger_cmd(ROOT / "app_lock.py")
        self.assertIn("--ifeo-gate", cmd)
        pid = launch_bypassing_ifeo(r"C:\Windows\System32\cmd.exe", ["/c", "exit", "0"])
        self.assertGreater(pid, 0)

    def test_face_models_load(self) -> None:
        ok, msg = models_available()
        self.assertTrue(ok, msg)
        engine = FaceEngine()
        import numpy as np
        obs = engine.observe(np.zeros((240, 320, 3), dtype=np.uint8), compute_embedding=False)
        self.assertFalse(obs.detected)
        v1 = np.ones(128, dtype=np.float32) / np.sqrt(128.0)
        v2 = -v1
        ok_same, sim_same = FaceEngine.match_embeddings(v1, [v1.tolist()], threshold=0.42)
        ok_diff, _ = FaceEngine.match_embeddings(v1, [v2.tolist()], threshold=0.42)
        self.assertTrue(ok_same)
        self.assertGreater(sim_same, 0.99)
        self.assertFalse(ok_diff)

    def test_ipc_hmac_auth(self) -> None:
        import applock.ipc as ipc_mod
        orig_port = ipc_mod.PORT_FILE
        with tempfile.TemporaryDirectory() as td:
            ipc_mod.PORT_FILE = Path(td) / "guard.port"
            srv = IPCServer("test-secret-123", lambda p: {"ok": True, "echo": p.get("cmd")})
            srv.start()
            try:
                res = send_ipc_command("test-secret-123", {"cmd": "ping"})
                self.assertEqual(res, {"ok": True, "echo": "ping"})
                bad = send_ipc_command("wrong-secret", {"cmd": "ping"})
                self.assertIsNotNone(bad)
                self.assertFalse(bad["ok"])
            finally:
                srv.stop()
                ipc_mod.PORT_FILE = orig_port

    def test_ui_bottom_buttons_always_fit_inside_window(self) -> None:
        """Verify bottom-packed action buttons fit completely inside auto-sized dialogs."""
        root = tk.Tk()
        root.withdraw()
        try:
            win = tk.Toplevel(root)
            card = tk.Frame(win)
            card.pack(fill="both", expand=True, padx=16, pady=16)
            brow = tk.Frame(card)
            brow.pack(side="bottom", fill="x", padx=24, pady=(8, 16))
            cap_btn = tk.Button(brow, text="Capture Sample (1/6)")
            cap_btn.pack(fill="x")
            preview = tk.Frame(card, width=360, height=220)
            preview.pack(pady=10)
            preview.pack_propagate(False)
            for i in range(4):
                tk.Label(card, text=f"Prompt line {i}").pack()
            _autosize_and_center(win, 480, 460)
            win.update_idletasks()
            win_h = win.winfo_height()
            btn_bottom = brow.winfo_y() + brow.winfo_height() + 16
            self.assertLessEqual(btn_bottom, win_h)
            win.destroy()
        finally:
            root.destroy()


if __name__ == "__main__":
    unittest.main(verbosity=2)
