"""Encrypted configuration (AES-256-GCM + Windows DPAPI), Argon2id password & security-answer hashing."""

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
from typing import Any, Callable, Optional

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_PH = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=2)

DATA_DIR = Path(os.environ.get("LOCALAPPDATA", Path.home())) / "AppLockGuard"
CONFIG_FILE = DATA_DIR / "config.dpapi"
KEY_FILE = DATA_DIR / "master.key.dpapi"
AUDIT_FILE = DATA_DIR / "audit.enc"

_MAGIC_V2 = b"APLK2"
_AAD_CONFIG = b"AppLockGuard::Config::v2"
_AAD_AUDIT = b"AppLockGuard::Audit::v2"
_AAD_INTRUDER = b"AppLockGuard::Intruder::v2"

DEFAULT_SECURITY_QUESTIONS = [
    "What was the name of your first pet?",
    "What city were you born in?",
    "What was your childhood nickname?",
    "What is your favorite teacher's last name?",
    "What was the model of your first phone?",
]

DEFAULT_CONFIG: dict[str, Any] = {
    "version": 2,
    "master_password_hash": None,
    "security_question": "",
    "security_answer_hash": None,
    "ipc_secret": None,
    "settings": {
        "camera_index": 0,
        "auto_start_camera": True,
        "face_threshold": 0.42,
        "require_liveness": True,
        "liveness_mode": "motion",  # motion (fast) | blink_or_turn (strict) | off
        "poll_interval_ms": 50,
        "process_poll_ms": 15,
        "relock_on_minimize": False,
        "start_with_windows": False,
        "guard_enabled": True,
        "strict_background_guard": True,  # True = lock when opening/reopening after exit; False = shortcuts & Lock All only
        "max_failed_attempts": 5,
        "lock_all_hotkey": "Ctrl+Alt+L",
        "pause_hotkey": "Ctrl+Shift+P",
        "camera_privacy_guard": True,
        "intruder_capture_enabled": True,
        "intruder_delay_seconds": 5.0,
        "hide_tray_icon": False,
        "watchdog_enabled": True,
        "invoke_security_on_tamper": True,
        "shutdown_on_tamper_burst": True,
        "tamper_shutdown_threshold": 2,
        "high_priority_mode": True,
        "system_threat_monitor": True,
    },
    # Encoded SFace 128-d L2-normalized embeddings (no raw photos stored)
    "face_embeddings": [],
    # Encrypted intruder alert metadata (images stored as AES-256-GCM .enc blobs)
    "intruder_alerts": [],
    # Encrypted malware/tamper escalation history (shown immediately on next boot/startup)
    "breach_alerts": [],
    # Permanently blocked camera apps ("Deny Always")
    "camera_blocked_apps": [],
    # profile_dir -> {display_name, password_hash, enabled, allow_face_id, allow_master_fallback}
    "chrome_profiles": {},
    # normalized_exe_path -> {display_name, exe_path, password_hash, enabled, allow_face_id, allow_master_fallback}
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
_ENTROPY = b"AppLockGuard::v2::DPAPI::Entropy"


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
        ctypes.byref(in_blob), "AppLockGuard", ctypes.byref(ent_blob),
        None, None, CRYPTPROTECT_UI_FORBIDDEN, ctypes.byref(out_blob),
    )
    if not ok:
        raise OSError(f"CryptProtectData failed (error {ctypes.get_last_error()})")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        _kernel32.LocalFree(out_blob.pbData)


def dpapi_protect_memory(raw: bytes) -> bytes:
    """Encrypt secret bytes in RAM using Windows CryptProtectMemory (SAME_PROCESS scope)."""
    if os.name != "nt" or _crypt32 is None:
        return raw
    header = len(raw).to_bytes(4, "big")
    rem = (4 + len(raw)) % 16
    total_pad = (16 - rem) if rem else 0
    buf = ctypes.create_string_buffer(header + raw + (b"\x00" * total_pad), 4 + len(raw) + total_pad)
    if not _crypt32.CryptProtectMemory(buf, len(buf), 0):  # CRYPTPROTECTMEMORY_SAME_PROCESS = 0
        return raw
    sealed = bytes(buf)
    ctypes.memset(buf, 0, len(buf))
    return sealed


def dpapi_unprotect_memory(sealed: bytes) -> bytes:
    """Decrypt secret bytes previously sealed in RAM with dpapi_protect_memory."""
    if os.name != "nt" or _crypt32 is None or not sealed:
        return sealed
    if len(sealed) % 16 != 0:
        return sealed
    buf = ctypes.create_string_buffer(sealed, len(sealed))
    if not _crypt32.CryptUnprotectMemory(buf, len(buf), 0):
        raise ctypes.WinError()
    try:
        raw_len = int.from_bytes(buf.raw[:4], "big")
        return bytes(buf.raw[4:4 + raw_len])
    finally:
        ctypes.memset(buf, 0, len(buf))


def dpapi_decrypt(ciphertext: bytes, entropy: bytes = _ENTROPY) -> bytes:
    """Decrypt bytes previously encrypted by dpapi_encrypt."""
    if _crypt32 is None:
        return ciphertext
    in_buf = ctypes.create_string_buffer(ciphertext, len(ciphertext))
    ent_buf = ctypes.create_string_buffer(entropy, len(entropy))
    in_blob = _DATA_BLOB(len(ciphertext), ctypes.cast(in_buf, ctypes.POINTER(ctypes.c_char)))
    ent_blob = _DATA_BLOB(len(entropy), ctypes.cast(ent_buf, ctypes.POINTER(ctypes.c_char)))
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


def dpapi_protect_memory(raw: bytes) -> bytes:
    """Encrypt secret bytes in RAM using Windows CryptProtectMemory (SAME_PROCESS scope)."""
    if os.name != "nt" or _crypt32 is None:
        return raw
    header = len(raw).to_bytes(4, "big")
    rem = (4 + len(raw)) % 16
    total_pad = (16 - rem) if rem else 0
    buf = ctypes.create_string_buffer(header + raw + (b"\x00" * total_pad), 4 + len(raw) + total_pad)
    if not _crypt32.CryptProtectMemory(buf, len(buf), 0):  # CRYPTPROTECTMEMORY_SAME_PROCESS = 0
        return raw
    sealed = bytes(buf)
    ctypes.memset(buf, 0, len(buf))
    return sealed


def dpapi_unprotect_memory(sealed: bytes) -> bytes:
    """Decrypt secret bytes previously sealed in RAM with dpapi_protect_memory."""
    if os.name != "nt" or _crypt32 is None or not sealed:
        return sealed
    if len(sealed) % 16 != 0:
        return sealed
    buf = ctypes.create_string_buffer(sealed, len(sealed))
    if not _crypt32.CryptUnprotectMemory(buf, len(buf), 0):
        raise ctypes.WinError()
    try:
        raw_len = int.from_bytes(buf.raw[:4], "big")
        return bytes(buf.raw[4:4 + raw_len])
    finally:
        ctypes.memset(buf, 0, len(buf))


def _aead_encrypt(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    return _MAGIC_V2 + nonce + ct


def _aead_decrypt(key: bytes, blob: bytes, aad: bytes) -> bytes:
    if not blob.startswith(_MAGIC_V2) or len(blob) < len(_MAGIC_V2) + 12 + 16:
        raise ValueError("Invalid AES-256-GCM envelope")
    nonce_start = len(_MAGIC_V2)
    nonce = blob[nonce_start:nonce_start + 12]
    ct = blob[nonce_start + 12:]
    return AESGCM(key).decrypt(nonce, ct, aad)


# ---------------------------------------------------------------------------
# Password & security-answer hashing helpers (Argon2id)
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


def _normalize_answer(answer: str) -> str:
    return " ".join(answer.strip().lower().split())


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
    """Thread-safe AES-256-GCM + DPAPI-encrypted configuration manager."""

    def __init__(
        self,
        path: Path = CONFIG_FILE,
        audit_path: Path = AUDIT_FILE,
        key_path: Optional[Path] = None,
    ):
        self.path = Path(path)
        self.audit_path = Path(audit_path)
        self.key_path = Path(key_path) if key_path else (self.path.parent / "master.key.dpapi")
        self._lock = threading.RLock()
        self._aes_key_sealed: bytes = dpapi_protect_memory(self._load_or_create_key())
        self._sealed_mem: dict[str, bytes] = {}
        self._data: dict[str, Any] = self._load_unlocked()
        self._seal_sensitive_ram_fields()
        self._fail_state: dict[str, tuple[int, float]] = {}  # key -> (fails, locked_until_ts)
        self._generation: int = 0
        self._change_callbacks: list[Callable[[], None]] = []

    def _seal_sensitive_ram_fields(self) -> None:
        """Encrypt master hash, security answer hash, IPC secret, and face vectors in RAM."""
        for field_name in ("master_password_hash", "security_answer_hash", "ipc_secret", "face_embeddings"):
            val = self._data.get(field_name)
            if val:
                raw = json.dumps(val).encode("utf-8")
                self._sealed_mem[field_name] = dpapi_protect_memory(raw)
                self._data[field_name] = [] if field_name == "face_embeddings" else None
            else:
                self._sealed_mem.pop(field_name, None)

    def _unseal_field(self, field_name: str, default: Any = None) -> Any:
        blob = self._sealed_mem.get(field_name)
        if not blob:
            return self._data.get(field_name, default)
        raw = dpapi_unprotect_memory(blob)
        return json.loads(raw.decode("utf-8"))

    def _set_sealed_field(self, field_name: str, value: Any) -> None:
        if value:
            self._sealed_mem[field_name] = dpapi_protect_memory(json.dumps(value).encode("utf-8"))
        else:
            self._sealed_mem.pop(field_name, None)
        self._data[field_name] = [] if field_name == "face_embeddings" else None

    def _load_or_create_key(self) -> bytes:
        if self.key_path.is_file():
            raw = self.key_path.read_bytes()
            key = dpapi_decrypt(raw)
            if len(key) == 32:
                return key
        key = AESGCM.generate_key(bit_length=256)
        self.key_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.key_path.with_suffix(".tmp")
        tmp.write_bytes(dpapi_encrypt(key))
        os.replace(tmp, self.key_path)
        return key

    def add_change_listener(self, cb: Callable[[], None]) -> None:
        with self._lock:
            self._change_callbacks.append(cb)

    @property
    def generation(self) -> int:
        with self._lock:
            return self._generation

    def _notify_changed(self) -> None:
        self._generation += 1
        cbs = list(self._change_callbacks)
        for cb in cbs:
            try:
                cb()
            except Exception:
                pass

    def _deep_copy_default(self) -> dict[str, Any]:
        return json.loads(json.dumps(DEFAULT_CONFIG))

    def _load_unlocked(self) -> dict[str, Any]:
        if not self.path.exists():
            data = self._deep_copy_default()
            data["ipc_secret"] = secrets.token_hex(24)
            return data
        raw = self.path.read_bytes()
        parsed: dict[str, Any]
        if raw.startswith(_MAGIC_V2):
            plaintext = _aead_decrypt(dpapi_unprotect_memory(self._aes_key_sealed), raw, _AAD_CONFIG)
            parsed = json.loads(plaintext.decode("utf-8"))
        else:
            # Backward compatibility for v1 DPAPI-only configs (auto-upgrades on save)
            try:
                decrypted = dpapi_decrypt(raw, entropy=b"AppLockGuard::v1::DPAPI::Entropy")
            except Exception:
                decrypted = dpapi_decrypt(raw)
            parsed = json.loads(decrypted.decode("utf-8"))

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
            self._seal_sensitive_ram_fields()
            self._generation += 1

    def save(self) -> None:
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            export_data = dict(self._data)
            export_data["version"] = 2
            for field_name in ("master_password_hash", "security_answer_hash", "ipc_secret", "face_embeddings"):
                if field_name in self._sealed_mem:
                    export_data[field_name] = self._unseal_field(
                        field_name, [] if field_name == "face_embeddings" else None
                    )
            payload = json.dumps(export_data, indent=2).encode("utf-8")
            encrypted = _aead_encrypt(dpapi_unprotect_memory(self._aes_key_sealed), payload, _AAD_CONFIG)
            tmp = self.path.with_suffix(".dpapi.tmp")
            tmp.write_bytes(encrypted)
            os.replace(tmp, self.path)
            self._notify_changed()

    # --- Master setup & Security Reset Question ---
    @property
    def is_initialized(self) -> bool:
        with self._lock:
            return bool(self._sealed_mem.get("master_password_hash") or self._data.get("master_password_hash"))

    @property
    def ipc_secret(self) -> str:
        with self._lock:
            return str(self._unseal_field("ipc_secret", "") or "")

    def set_master_password(self, password: str) -> None:
        with self._lock:
            self._set_sealed_field("master_password_hash", hash_password(password))
            if not self._unseal_field("ipc_secret", ""):
                self._set_sealed_field("ipc_secret", secrets.token_hex(24))
            self.save()

    def verify_master_password(self, password: str) -> bool:
        with self._lock:
            return verify_password(password, self._unseal_field("master_password_hash", None))

    @property
    def has_security_question(self) -> bool:
        with self._lock:
            return bool(
                self._data.get("security_question")
                and (self._sealed_mem.get("security_answer_hash") or self._data.get("security_answer_hash"))
            )

    def get_security_question(self) -> str:
        with self._lock:
            return str(self._data.get("security_question") or "")

    def set_security_question(self, question: str, answer: str) -> None:
        q = question.strip()
        norm_a = _normalize_answer(answer)
        if not q:
            raise ValueError("Security question cannot be empty.")
        if len(norm_a) < 2:
            raise ValueError("Security answer must be at least 2 characters.")
        with self._lock:
            self._data["security_question"] = q
            self._set_sealed_field("security_answer_hash", hash_password(norm_a))
            self.save()

    def verify_security_answer(self, answer: str) -> bool:
        norm_a = _normalize_answer(answer)
        with self._lock:
            return verify_password(norm_a, self._unseal_field("security_answer_hash", None))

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
            vecs = self._unseal_field("face_embeddings", [])
            return [list(e) for e in (vecs or [])]

    def set_face_embeddings(self, embeddings: list[list[float]]) -> None:
        with self._lock:
            self._set_sealed_field("face_embeddings", [[float(x) for x in e] for e in embeddings])
            self.save()

    @property
    def has_face_enrolled(self) -> bool:
        with self._lock:
            return bool(self._sealed_mem.get("face_embeddings")) or len(self._data.get("face_embeddings", [])) > 0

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

    # --- Camera Privacy Blocked Apps ("Deny Always") ---
    def list_camera_blocked_apps(self) -> list[str]:
        with self._lock:
            return list(self._data.get("camera_blocked_apps", []))

    def is_camera_blocked(self, app_key: str) -> bool:
        norm = app_key.strip().lower()
        with self._lock:
            return norm in {x.strip().lower() for x in self._data.get("camera_blocked_apps", [])}

    def add_camera_blocked_app(self, app_key: str) -> None:
        norm = app_key.strip().lower()
        if not norm:
            return
        with self._lock:
            blocked = [x for x in self._data.get("camera_blocked_apps", []) if x.strip().lower() != norm]
            blocked.append(norm)
            self._data["camera_blocked_apps"] = blocked
            self.save()

    def clear_camera_blocked_apps(self) -> int:
        with self._lock:
            n = len(self._data.get("camera_blocked_apps", []))
            self._data["camera_blocked_apps"] = []
            self.save()
            return n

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

    def set_app_lock_using_master(
        self,
        exe_path: str,
        display_name: str,
        allow_face_id: bool = True,
    ) -> str:
        """Lock exe_path using the existing Argon2id master password hash + Face ID."""
        norm = normalize_exe_path(exe_path)
        with self._lock:
            pw_hash = self._unseal_field("master_password_hash", "")
            if not pw_hash:
                raise ValueError("Master password must be set first.")
            self._data["apps"][norm] = {
                "display_name": display_name,
                "exe_path": os.path.abspath(exe_path.strip().strip('"')),
                "password_hash": pw_hash,
                "enabled": True,
                "allow_face_id": bool(allow_face_id),
                "allow_master_fallback": True,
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

    # --- Camera Privacy Blocked Apps ("Deny Always") ---
    def list_camera_blocked_apps(self) -> list[str]:
        with self._lock:
            return list(self._data.get("camera_blocked_apps", []))

    def is_camera_blocked(self, app_key: str) -> bool:
        norm = app_key.strip().lower()
        with self._lock:
            return norm in {x.strip().lower() for x in self._data.get("camera_blocked_apps", [])}

    def add_camera_blocked_app(self, app_key: str) -> None:
        norm = app_key.strip().lower()
        if not norm:
            return
        with self._lock:
            blocked = [x for x in self._data.get("camera_blocked_apps", []) if x.strip().lower() != norm]
            blocked.append(norm)
            self._data["camera_blocked_apps"] = blocked
            self.save()

    def clear_camera_blocked_apps(self) -> int:
        with self._lock:
            n = len(self._data.get("camera_blocked_apps", []))
            self._data["camera_blocked_apps"] = []
            self.save()
            return n

    # --- Verification + rate limiting + intrusion escalation ---
    def check_cooldown(self, key: str) -> float:
        with self._lock:
            _, locked_until = self._fail_state.get(key, (0, 0.0))
            return max(0.0, locked_until - time.monotonic())

    def record_auth_result(self, key: str, success: bool) -> float:
        with self._lock:
            if success:
                self._fail_state.pop(key, None)
                self._session_fail_total = 0
                return 0.0
            fails, _ = self._fail_state.get(key, (0, 0.0))
            fails += 1
            self._session_fail_total = getattr(self, "_session_fail_total", 0) + 1
            max_fails = int(self._data["settings"].get("max_failed_attempts", 5))
            cooldown = 0.0
            if fails >= max_fails:
                step = fails - max_fails
                cooldown = float(min(60, 5 * (2 ** min(step, 4))))
            self._fail_state[key] = (fails, time.monotonic() + cooldown)
            return cooldown

    def get_session_fail_total(self) -> int:
        with self._lock:
            return int(getattr(self, "_session_fail_total", 0))

    def get_key_fail_count(self, key: str) -> int:
        with self._lock:
            return int(self._fail_state.get(key, (0, 0.0))[0])

    # --- Persisted Encrypted Security Breach Alerts (shown immediately on next startup) ---
    def record_breach_alert(
        self,
        severity: str,
        target: str,
        fail_count: int,
        action_taken: str,
    ) -> dict[str, Any]:
        entry = {
            "id": f"breach_{int(time.time() * 1000)}_{secrets.token_hex(3)}",
            "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
            "severity": severity,
            "target": target,
            "fail_count": int(fail_count),
            "action_taken": action_taken,
            "seen": False,
        }
        with self._lock:
            alerts = list(self._data.get("breach_alerts", []))
            alerts.insert(0, entry)
            self._data["breach_alerts"] = alerts[:50]
            self.save()
        return entry

    def list_unseen_breach_alerts(self) -> list[dict[str, Any]]:
        with self._lock:
            return [a for a in self._data.get("breach_alerts", []) if not a.get("seen", False)]

    def mark_breach_alerts_seen(self) -> None:
        with self._lock:
            changed = False
            for a in self._data.get("breach_alerts", []):
                if not a.get("seen", False):
                    a["seen"] = True
                    changed = True
            if changed:
                self.save()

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

    # --- Encrypted Audit Log (AES-256-GCM) ---
    def _read_audit_list_unlocked(self) -> list[dict[str, str]]:
        if not self.audit_path.exists():
            return []
        try:
            raw = self.audit_path.read_bytes()
            plain = _aead_decrypt(dpapi_unprotect_memory(self._aes_key_sealed), raw, _AAD_AUDIT)
            data = json.loads(plain.decode("utf-8"))
            return data if isinstance(data, list) else []
        except Exception:
            return []

    def _write_audit_list_unlocked(self, entries: list[dict[str, str]]) -> None:
        self.audit_path.parent.mkdir(parents=True, exist_ok=True)
        trimmed = entries[-300:]
        enc = _aead_encrypt(dpapi_unprotect_memory(self._aes_key_sealed), json.dumps(trimmed).encode("utf-8"), _AAD_AUDIT)
        tmp = self.audit_path.with_suffix(".enc.tmp")
        tmp.write_bytes(enc)
        os.replace(tmp, self.audit_path)

    def log_event(self, event: str, target_kind: str, target_name: str, method: str = "") -> None:
        entry = {
            "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
            "event": event,
            "kind": target_kind,
            "target": target_name,
            "method": method,
        }
        try:
            with self._lock:
                entries = self._read_audit_list_unlocked()
                entries.append(entry)
                self._write_audit_list_unlocked(entries)
        except Exception:
            pass

    def read_audit_log(self, limit: int = 120) -> list[dict[str, str]]:
        with self._lock:
            entries = self._read_audit_list_unlocked()
            return list(reversed(entries[-limit:]))

    def clear_audit_log(self) -> None:
        with self._lock:
            try:
                if self.audit_path.exists():
                    self.audit_path.unlink()
            except Exception:
                pass

    # --- Encrypted Intruder Snapshots (AES-256-GCM) ---
    @property
    def intruders_dir(self) -> Path:
        return self.path.parent / "intruders"

    def save_intruder_capture(
        self,
        jpg_bytes: bytes,
        target_name: str,
        target_kind: str,
        face_detected: bool,
    ) -> str:
        """Encrypt and store an intruder JPEG snapshot without touching plaintext disk."""
        entry_id = f"{time.strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(4)}"
        enc_file = self.intruders_dir / f"{entry_id}.enc"
        with self._lock:
            self.intruders_dir.mkdir(parents=True, exist_ok=True)
            enc_blob = _aead_encrypt(dpapi_unprotect_memory(self._aes_key_sealed), jpg_bytes, _AAD_INTRUDER)
            tmp = enc_file.with_suffix(".enc.tmp")
            tmp.write_bytes(enc_blob)
            os.replace(tmp, enc_file)

            alerts = list(self._data.get("intruder_alerts", []))
            alerts.append({
                "id": entry_id,
                "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
                "target": target_name,
                "kind": target_kind,
                "face_detected": bool(face_detected),
                "seen": False,
                "file": enc_file.name,
            })
            # Cap stored alerts at 30 and delete older encrypted blobs
            while len(alerts) > 30:
                old = alerts.pop(0)
                try:
                    (self.intruders_dir / old.get("file", "")).unlink(missing_ok=True)
                except Exception:
                    pass
            self._data["intruder_alerts"] = alerts
            self.save()
        return entry_id

    def load_intruder_image_bytes(self, entry_id: str) -> Optional[bytes]:
        with self._lock:
            alerts = self._data.get("intruder_alerts", [])
            item = next((a for a in alerts if a.get("id") == entry_id), None)
            if not item:
                return None
            fpath = self.intruders_dir / str(item.get("file", ""))
        if not fpath.is_file():
            return None
        try:
            return _aead_decrypt(dpapi_unprotect_memory(self._aes_key_sealed), fpath.read_bytes(), _AAD_INTRUDER)
        except Exception:
            return None

    def list_intruder_alerts(self, unseen_only: bool = False) -> list[dict[str, Any]]:
        with self._lock:
            alerts = [dict(a) for a in self._data.get("intruder_alerts", [])]
        if unseen_only:
            alerts = [a for a in alerts if not a.get("seen", False)]
        return list(reversed(alerts))

    def count_unseen_intruders(self) -> int:
        with self._lock:
            return sum(1 for a in self._data.get("intruder_alerts", []) if not a.get("seen", False))

    def mark_all_intruders_seen(self) -> None:
        with self._lock:
            alerts = self._data.get("intruder_alerts", [])
            changed = False
            for a in alerts:
                if not a.get("seen", False):
                    a["seen"] = True
                    changed = True
            if changed:
                self.save()

    def delete_intruder_alert(self, entry_id: str) -> None:
        with self._lock:
            alerts = list(self._data.get("intruder_alerts", []))
            kept = []
            for a in alerts:
                if a.get("id") == entry_id:
                    try:
                        (self.intruders_dir / str(a.get("file", ""))).unlink(missing_ok=True)
                    except Exception:
                        pass
                else:
                    kept.append(a)
            self._data["intruder_alerts"] = kept
            self.save()

    def clear_all_intruders(self) -> None:
        with self._lock:
            for a in self._data.get("intruder_alerts", []):
                try:
                    (self.intruders_dir / str(a.get("file", ""))).unlink(missing_ok=True)
                except Exception:
                    pass
            self._data["intruder_alerts"] = []
            self.save()
