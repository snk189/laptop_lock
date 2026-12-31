"""Encrypted configuration, Argon2id password hashing, DPAPI storage, and audit log."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import json
import os
import secrets
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError, InvalidHashError

_PH = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=2)

DATA_DIR = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "AppLockGuard"
CONFIG_FILE = DATA_DIR / "config.dpapi"
AUDIT_FILE = DATA_DIR / "audit.jsonl"

DEFAULT_CONFIG: dict[str, Any] = {
    "version": 1,
    "master_password_hash": None,
    "ipc_secret": None,
    "settings": {
        "camera_index": 0,
        "camera_preference": "auto",  # auto | index
        "face_threshold": 0.42,       # SFace cosine similarity threshold (higher = stricter, typical 0.36-0.45)
        "require_liveness": True,     # Require blink or subtle head motion during Face ID
        "liveness_mode": "blink_or_turn",  # blink_or_turn | motion | off
        "poll_interval_ms": 60,
        "relock_on_minimize": False,  # Also re-lock when an unlocked window is minimized
        "start_with_windows": False,
        "guard_enabled": True,
        "max_failed_attempts": 5,
    },
    # Encoded SFace 128-d L2-normalized embeddings (no raw photos stored)
    "face_embeddings": [],
    # profile_dir -> {display_name, password_hash, enabled, allow_face_id, allow_master_fallback, mode}
    "chrome_profiles": {},
    # normalized_exe_path -> {display_name, exe_path, password_hash, enabled, allow_face_id, allow_master_fallback, mode}
    "apps": {},
    # Shortcut backup metadata so originals can always be restored
    "shortcut_backups": {},
}


# ---------------------------------------------------------------------------
# Windows DPAPI encryption helpers (CryptProtectData / CryptUnprotectData)
# ---------------------------------------------------------------------------

class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wt.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


_crypt32 = ctypes.windll.crypt32 if os.name == "nt" else None
_kernel32 = ctypes.windll.kernel32 if os.name == "nt" else None

if _crypt32 is not None:
    _crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB), wt.LPCWSTR, ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptProtectData.restype = wt.BOOL

    _crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB), ctypes.POINTER(wt.LPWSTR), ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(_DATA_BLOB),
    ]
    _crypt32.CryptUnprotectData.restype = wt.BOOL

    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p

CRYPTPROTECT_UI_FORBIDDEN = 0x1
_ENTROPY = b"AppLockGuard::v1::DPAPI::Entropy"


def dpapi_encrypt(plaintext: bytes) -> bytes:
    """Encrypt bytes bound to the current Windows user via DPAPI."""
    if _crypt32 is None:
        return plaintext
    in_buf = ctypes.create_string_buffer(plaintext, len(plaintext))
    ent_buf = ctypes.create_string_buffer(_ENTROPY, len(_ENTROPY))
    in_blob = _DATA_BLOB(len(plaintext), ctypes.cast(in_buf, ctypes.POINTER(ctypes.c_char)))
    ent_blob = _DATA_BLOB(len(_ENTROPY), ctypes.cast(ent_buf, ctypes.POINTER(ctypes.c_char)))
    out_blob = _DATA_BLOB()
    ok = _crypt32.CryptProtectData(
        ctypes.byref(in_blob), "AppLockGuard Config", ctypes.byref(ent_blob),
        None, None, CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out_blob),
    )
    if not ok:
        raise OSError(f"CryptProtectData failed (error {ctypes.get_last_error()})")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        _kernel32.LocalFree(out_blob.pbData)


def dpapi_decrypt(ciphertext: bytes) -> bytes:
    """Decrypt bytes previously encrypted by dpapi_encrypt."""
    if _crypt32 is None:
        return ciphertext
    in_buf = ctypes.create_string_buffer(ciphertext, len(ciphertext))
    ent_buf = ctypes.create_string_buffer(_ENTROPY, len(_ENTROPY))
    in_blob = _DATA_BLOB(len(ciphertext), ctypes.cast(in_buf, ctypes.POINTER(ctypes.c_char)))
    ent_blob = _DATA_BLOB(len(_ENTROPY), ctypes.cast(ent_buf, ctypes.POINTER(ctypes.c_char)))
    out_blob = _DATA_BLOB()
    ok = _crypt32.CryptUnprotectData(
        ctypes.byref(in_blob), None, ctypes.byref(ent_blob),
        None, None, CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out_blob),
    )
    if not ok:
        raise OSError(f"CryptUnprotectData failed (error {ctypes.get_last_error()})")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        _kernel32.LocalFree(out_blob.pbData)


# ---------------------------------------------------------------------------
# Password hashing helpers (Argon2id)
# ---------------------------------------------------------------------------

def hash_password(password: str) -> str:
    if not password:
        raise ValueError("Password cannot be empty.")
    return _PH.hash(password)


def verify_password(password: str, password_hash: Optional[str]) -> bool:
    if not password or not password_hash:
        return False
    try:
        return _PH.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def normalize_exe_path(path: str) -> str:
    return os.path.normcase(os.path.abspath(path.strip().strip('"')))


@dataclass
class LockRule:
    kind: str  # "chrome" or "app"
    key: str   # profile_dir or normalized_exe_path
    display_name: str
    password_hash: str
    enabled: bool = True
    allow_face_id: bool = True
    allow_master_fallback: bool = False
    exe_path: str = ""


class ConfigStore:
    """Thread-safe DPAPI-encrypted configuration manager."""

    def __init__(self, path: Path = CONFIG_FILE, audit_path: Path = AUDIT_FILE):
        self.path = Path(path)
        self.audit_path = Path(audit_path)
        self._lock = threading.RLock()
        self._data: dict[str, Any] = self._load_unlocked()
        self._fail_state: dict[str, tuple[int, float]] = {}  # key -> (fails, locked_until_ts)

    def _deep_copy_default(self) -> dict[str, Any]:
        return json.loads(json.dumps(DEFAULT_CONFIG))

    def _load_unlocked(self) -> dict[str, Any]:
        if not self.path.exists():
            data = self._deep_copy_default()
            data["ipc_secret"] = secrets.token_hex(24)
            return data
        raw = self.path.read_bytes()
        try:
            decrypted = dpapi_decrypt(raw)
            parsed = json.loads(decrypted.decode("utf-8"))
        except Exception as exc:
            raise RuntimeError(
                f"Failed to decrypt AppLock config at {self.path}. "
                f"Ensure you are running under the same Windows account. ({exc})"
            ) from exc
        merged = self._deep_copy_default()
        for k, v in parsed.items():
            if k == "settings" and isinstance(v, dict):
                merged["settings"].update(v)
            else:
                merged[k] = v
        if not merged.get("ipc_secret"):
            merged["ipc_secret"] = secrets.token_hex(24)
        return merged

    def reload(self) -> None:
        with self._lock:
            self._data = self._load_unlocked()

    def save(self) -> None:
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            payload = json.dumps(self._data, indent=2).encode("utf-8")
            encrypted = dpapi_encrypt(payload)
            tmp = self.path.with_suffix(".dpapi.tmp")
            tmp.write_bytes(encrypted)
            os.replace(tmp, self.path)

    # --- Master setup ---
    @property
    def is_initialized(self) -> bool:
        with self._lock:
            return bool(self._data.get("master_password_hash"))

    @property
    def ipc_secret(self) -> str:
        with self._lock:
            return str(self._data.get("ipc_secret") or "")

    def set_master_password(self, password: str) -> None:
        with self._lock:
            self._data["master_password_hash"] = hash_password(password)
            if not self._data.get("ipc_secret"):
                self._data["ipc_secret"] = secrets.token_hex(24)
            self.save()

    def verify_master_password(self, password: str) -> bool:
        with self._lock:
            return verify_password(password, self._data.get("master_password_hash"))

    # --- Settings ---
    def get_setting(self, key: str, default: Any = None) -> Any:
        with self._lock:
            return self._data["settings"].get(key, default)

    def get_all_settings(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._data["settings"])

    def update_settings(self, updates: dict[str, Any]) -> None:
        with self._lock:
            self._data["settings"].update(updates)
            self.save()

    # --- Face embeddings ---
    def get_face_embeddings(self) -> list[list[float]]:
        with self._lock:
            return [list(e) for e in self._data.get("face_embeddings", [])]

    def set_face_embeddings(self, embeddings: list[list[float]]) -> None:
        with self._lock:
            self._data["face_embeddings"] = [[float(x) for x in e] for e in embeddings]
            self.save()

    @property
    def has_face_enrolled(self) -> bool:
        with self._lock:
            return len(self._data.get("face_embeddings", [])) > 0

    # --- Chrome profile locks ---
    def set_chrome_lock(
        self,
        profile_dir: str,
        display_name: str,
        password: Optional[str] = None,
        enabled: bool = True,
        allow_face_id: bool = True,
        allow_master_fallback: bool = False,
    ) -> None:
        with self._lock:
            existing = self._data["chrome_profiles"].get(profile_dir)
            if password:
                pw_hash = hash_password(password)
            elif existing and existing.get("password_hash"):
                pw_hash = existing["password_hash"]
            else:
                raise ValueError("A password is required when adding a Chrome profile lock.")
            self._data["chrome_profiles"][profile_dir] = {
                "display_name": display_name,
                "password_hash": pw_hash,
                "enabled": bool(enabled),
                "allow_face_id": bool(allow_face_id),
                "allow_master_fallback": bool(allow_master_fallback),
            }
            self.save()

    def remove_chrome_lock(self, profile_dir: str) -> None:
        with self._lock:
            self._data["chrome_profiles"].pop(profile_dir, None)
            self.save()

    def get_chrome_rule(self, profile_dir: str) -> Optional[LockRule]:
        with self._lock:
            item = self._data["chrome_profiles"].get(profile_dir)
            if not item:
                return None
            return LockRule(
                kind="chrome",
                key=profile_dir,
                display_name=item.get("display_name", profile_dir),
                password_hash=item.get("password_hash", ""),
                enabled=bool(item.get("enabled", True)),
                allow_face_id=bool(item.get("allow_face_id", True)),
                allow_master_fallback=bool(item.get("allow_master_fallback", False)),
            )

    def list_chrome_rules(self) -> list[LockRule]:
        with self._lock:
            out = []
            for pdir, item in sorted(self._data["chrome_profiles"].items()):
                out.append(LockRule(
                    kind="chrome",
                    key=pdir,
                    display_name=item.get("display_name", pdir),
                    password_hash=item.get("password_hash", ""),
                    enabled=bool(item.get("enabled", True)),
                    allow_face_id=bool(item.get("allow_face_id", True)),
                    allow_master_fallback=bool(item.get("allow_master_fallback", False)),
                ))
            return out

    # --- App locks ---
    def set_app_lock(
        self,
        exe_path: str,
        display_name: str,
        password: Optional[str] = None,
        enabled: bool = True,
        allow_face_id: bool = True,
        allow_master_fallback: bool = False,
    ) -> str:
        norm = normalize_exe_path(exe_path)
        with self._lock:
            existing = self._data["apps"].get(norm)
            if password:
                pw_hash = hash_password(password)
            elif existing and existing.get("password_hash"):
                pw_hash = existing["password_hash"]
            else:
                raise ValueError("A password is required when adding an app lock.")
            self._data["apps"][norm] = {
                "display_name": display_name,
                "exe_path": os.path.abspath(exe_path.strip().strip('"')),
                "password_hash": pw_hash,
                "enabled": bool(enabled),
                "allow_face_id": bool(allow_face_id),
                "allow_master_fallback": bool(allow_master_fallback),
            }
            self.save()
            return norm

    def remove_app_lock(self, exe_path_or_key: str) -> None:
        norm = normalize_exe_path(exe_path_or_key)
        with self._lock:
            self._data["apps"].pop(norm, None)
            self._data["apps"].pop(exe_path_or_key, None)
            self.save()

    def get_app_rule(self, exe_path: str) -> Optional[LockRule]:
        norm = normalize_exe_path(exe_path)
        with self._lock:
            item = self._data["apps"].get(norm)
            if not item:
                return None
            return LockRule(
                kind="app",
                key=norm,
                display_name=item.get("display_name", Path(exe_path).stem),
                password_hash=item.get("password_hash", ""),
                enabled=bool(item.get("enabled", True)),
                allow_face_id=bool(item.get("allow_face_id", True)),
                allow_master_fallback=bool(item.get("allow_master_fallback", False)),
                exe_path=item.get("exe_path", exe_path),
            )

    def list_app_rules(self) -> list[LockRule]:
        with self._lock:
            out = []
            for key, item in sorted(self._data["apps"].items(), key=lambda kv: kv[1].get("display_name", "").lower()):
                out.append(LockRule(
                    kind="app",
                    key=key,
                    display_name=item.get("display_name", Path(key).stem),
                    password_hash=item.get("password_hash", ""),
                    enabled=bool(item.get("enabled", True)),
                    allow_face_id=bool(item.get("allow_face_id", True)),
                    allow_master_fallback=bool(item.get("allow_master_fallback", False)),
                    exe_path=item.get("exe_path", key),
                ))
            return out

    # --- Verification + rate limiting ---
    def check_cooldown(self, key: str) -> float:
        """Returns remaining cooldown seconds (0 if allowed to try)."""
        with self._lock:
            _, locked_until = self._fail_state.get(key, (0, 0.0))
            rem = locked_until - time.monotonic()
            return max(0.0, rem)

    def record_auth_result(self, key: str, success: bool) -> float:
        with self._lock:
            if success:
                self._fail_state.pop(key, None)
                return 0.0
            fails, _ = self._fail_state.get(key, (0, 0.0))
            fails += 1
            max_fails = int(self._data["settings"].get("max_failed_attempts", 5))
            cooldown = 0.0
            if fails >= max_fails:
                step = fails - max_fails
                cooldown = float(min(60, 5 * (2 ** min(step, 4))))
            self._fail_state[key] = (fails, time.monotonic() + cooldown)
            return cooldown

    def verify_rule_password(self, rule: LockRule, password: str) -> bool:
        if verify_password(password, rule.password_hash):
            return True
        if rule.allow_master_fallback and self.verify_master_password(password):
            return True
        return False

    # --- Shortcut backups ---
    def get_shortcut_backups(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._data.get("shortcut_backups", {}))

    def save_shortcut_backup(self, lnk_path: str, info: dict[str, Any]) -> None:
        with self._lock:
            self._data.setdefault("shortcut_backups", {})[lnk_path] = info
            self.save()

    def remove_shortcut_backup(self, lnk_path: str) -> None:
        with self._lock:
            self._data.get("shortcut_backups", {}).pop(lnk_path, None)
            self.save()

    # --- Audit log ---
    def log_event(self, event: str, target_kind: str, target_name: str, method: str = "") -> None:
        entry = {
            "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
            "event": event,
            "kind": target_kind,
            "target": target_name,
            "method": method,
        }
        try:
            self.audit_path.parent.mkdir(parents=True, exist_ok=True)
            with self._lock:
                with self.audit_path.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(entry) + "\n")
        except Exception:
            pass

    def read_audit_log(self, limit: int = 120) -> list[dict[str, str]]:
        if not self.audit_path.exists():
            return []
        try:
            lines = self.audit_path.read_text(encoding="utf-8").splitlines()
            out = []
            for line in lines[-limit:]:
                try:
                    out.append(json.loads(line))
                except Exception:
                    continue
            return list(reversed(out))
        except Exception:
            return []

    def clear_audit_log(self) -> None:
        try:
            if self.audit_path.exists():
                self.audit_path.unlink()
        except Exception:
            pass
