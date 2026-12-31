"""Automated core verification tests for AppLock Guard (no camera capture needed)."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from applock.chrome_utils import (
    discover_chrome_profiles,
    parse_profile_dir_from_command,
)
from applock.config_store import (
    ConfigStore,
    dpapi_decrypt,
    dpapi_encrypt,
    hash_password,
    verify_password,
)
from applock.face_auth import FaceEngine, LivenessTracker, models_available
from applock.ipc import IPCServer, send_ipc_command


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

    def test_config_store_per_profile_passwords(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "config.dpapi"
            aud = Path(td) / "audit.jsonl"
            s = ConfigStore(path=cfg, audit_path=aud)
            self.assertFalse(s.is_initialized)
            s.set_master_password("MasterPass1!")
            self.assertTrue(s.is_initialized)
            self.assertTrue(s.verify_master_password("MasterPass1!"))
            self.assertFalse(s.verify_master_password("OtherPass"))

            s.set_chrome_lock("Default", "Personal", "PersonalPW!", allow_master_fallback=False)
            s.set_chrome_lock("Profile 12", "RVCE", "CollegePW!", allow_master_fallback=True)
            s.set_app_lock(r"C:\Tools\demo.exe", "Demo App", "DemoAppPW!", allow_master_fallback=False)

            # Reload from DPAPI-encrypted disk
            s2 = ConfigStore(path=cfg, audit_path=aud)
            r_def = s2.get_chrome_rule("Default")
            r_rvce = s2.get_chrome_rule("Profile 12")
            r_app = s2.get_app_rule(r"C:\Tools\demo.exe")
            assert r_def and r_rvce and r_app

            self.assertTrue(s2.verify_rule_password(r_def, "PersonalPW!"))
            self.assertFalse(s2.verify_rule_password(r_def, "CollegePW!"))
            self.assertFalse(s2.verify_rule_password(r_def, "MasterPass1!"))  # fallback OFF

            self.assertTrue(s2.verify_rule_password(r_rvce, "CollegePW!"))
            self.assertTrue(s2.verify_rule_password(r_rvce, "MasterPass1!"))  # fallback ON

            self.assertTrue(s2.verify_rule_password(r_app, "DemoAppPW!"))
            self.assertFalse(s2.verify_rule_password(r_app, "PersonalPW!"))

            # Raw file must NOT contain plaintext passwords or profile names
            raw = cfg.read_bytes()
            self.assertNotIn(b"PersonalPW", raw)
            self.assertNotIn(b"Profile 12", raw)

            # Rate limiting
            for _ in range(5):
                cd = s2.record_auth_result("chrome:Default", False)
            self.assertGreater(cd, 0)
            self.assertGreater(s2.check_cooldown("chrome:Default"), 0)
            s2.record_auth_result("chrome:Default", True)
            self.assertEqual(s2.check_cooldown("chrome:Default"), 0.0)

    def test_chrome_command_parser(self) -> None:
        self.assertEqual(
            parse_profile_dir_from_command(r'"C:\Program Files\Google\Chrome\Application\chrome.exe" --profile-directory=Default'),
            "Default",
        )
        self.assertEqual(
            parse_profile_dir_from_command(r'"C:\Program Files\Google\Chrome\Application\chrome.exe" --profile-directory="Profile 12"'),
            "Profile 12",
        )
        self.assertIsNone(parse_profile_dir_from_command(r'"C:\Program Files\Google\Chrome\Application\chrome.exe"'))

    def test_chrome_discovery_on_machine(self) -> None:
        profiles = discover_chrome_profiles()
        self.assertGreater(len(profiles), 0)

    def test_face_models_load(self) -> None:
        ok, msg = models_available()
        self.assertTrue(ok, msg)
        engine = FaceEngine()
        # Blank frame should safely report no face detected
        import numpy as np
        obs = engine.observe(np.zeros((240, 320, 3), dtype=np.uint8), compute_embedding=False)
        self.assertFalse(obs.detected)
        # Matching with dummy normalized vectors
        v1 = np.ones(128, dtype=np.float32) / np.sqrt(128.0)
        v2 = -v1
        ok_same, sim_same = FaceEngine.match_embeddings(v1, [v1.tolist()], threshold=0.42)
        ok_diff, sim_diff = FaceEngine.match_embeddings(v1, [v2.tolist()], threshold=0.42)
        self.assertTrue(ok_same)
        self.assertGreater(sim_same, 0.99)
        self.assertFalse(ok_diff)
        self.assertLess(sim_diff, 0.0)

    def test_ipc_hmac_auth(self) -> None:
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
