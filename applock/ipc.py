"""Authenticated loopback IPC between the background guard and gate launchers."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import socket
import threading
import time
from pathlib import Path
from typing import Callable, Optional

from .config_store import DATA_DIR

PORT_FILE = DATA_DIR / "guard.port"


def _sign(secret: str, payload: str, ts: str) -> str:
    msg = f"{ts}:{payload}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()


class IPCServer:
    """Listens strictly on 127.0.0.1 with HMAC-SHA256 authenticated JSON commands."""

    def __init__(self, secret: str, handler: Callable[[dict], dict]):
        self.secret = secret
        self.handler = handler
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._running = False
        self.port: int = 0

    def start(self) -> int:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(8)
        self._sock.settimeout(0.5)
        self.port = self._sock.getsockname()[1]
        PORT_FILE.parent.mkdir(parents=True, exist_ok=True)
        PORT_FILE.write_text(str(self.port), encoding="utf-8")
        self._running = True
        self._thread = threading.Thread(target=self._serve, name="AppLockIPC", daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        self._running = False
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
        try:
            if PORT_FILE.exists() and PORT_FILE.read_text(encoding="utf-8").strip() == str(self.port):
                PORT_FILE.unlink()
        except Exception:
            pass

    def _serve(self) -> None:
        assert self._sock is not None
        while self._running:
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(2.0)
                raw = b""
                while len(raw) < 65536:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    raw += chunk
                    if b"\n" in raw:
                        break
                line = raw.split(b"\n", 1)[0].decode("utf-8", errors="replace")
                msg = json.loads(line)
                ts = str(msg.get("ts", ""))
                sig = str(msg.get("sig", ""))
                payload_obj = msg.get("payload", {})
                payload_str = json.dumps(payload_obj, sort_keys=True)
                # Reject stale or tampered packets
                if abs(time.time() - float(ts or 0)) > 15.0:
                    resp = {"ok": False, "error": "expired"}
                elif not hmac.compare_digest(sig, _sign(self.secret, payload_str, ts)):
                    resp = {"ok": False, "error": "unauthorized"}
                else:
                    resp = self.handler(payload_obj)
            except Exception as exc:
                resp = {"ok": False, "error": str(exc)}
            try:
                conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
            except Exception:
                pass
            finally:
                try:
                    conn.close()
                except Exception:
                    pass


def send_ipc_command(secret: str, payload: dict, timeout: float = 1.5) -> Optional[dict]:
    """Send an authenticated command to the running guard. Returns None if guard isn't running."""
    if not PORT_FILE.is_file():
        return None
    try:
        port = int(PORT_FILE.read_text(encoding="utf-8").strip())
    except Exception:
        return None

    ts = f"{time.time():.3f}"
    payload_str = json.dumps(payload, sort_keys=True)
    packet = json.dumps({
        "ts": ts,
        "sig": _sign(secret, payload_str, ts),
        "payload": payload,
    }) + "\n"

    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(packet.encode("utf-8"))
            raw = b""
            while len(raw) < 65536:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                raw += chunk
                if b"\n" in raw:
                    break
            if not raw:
                return None
            return json.loads(raw.split(b"\n", 1)[0].decode("utf-8", errors="replace"))
    except Exception:
        return None
