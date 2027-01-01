"""Low-CPU System-Wide Threat & Malware Monitor (Defender feed, tamper watch, ransomware/dumper heuristics)."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
import re
import threading
import time
from typing import Callable, Optional

from .config_store import ConfigStore
from .guard import _PROCESSENTRY32W, TH32CS_SNAPPROCESS, _query_cmdline_fast
from .security_response import handle_malware_tamper_escalation

_DEFENDER_CHANNEL = "Microsoft-Windows-Windows Defender/Operational"
_DEFENDER_EVENT_IDS = {1006, 1007, 1116, 1117, 1118}

_CRITICAL_SECURITY_EXES = (
    "MsMpEng.exe",
    "MpCmdRun.exe",
    "SecurityHealthService.exe",
    "SecurityHealthSystray.exe",
    "explorer.exe",
    "winlogon.exe",
    "svchost.exe",
)

_RUN_LOCATIONS = (
    ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
)

_RANSOM_PATTERNS = (
    re.compile(r"\bvssadmin(?:\.exe)?\s+delete\s+shadows\b", re.I),
    re.compile(r"\bwmic(?:\.exe)?\s+shadowcopy\s+delete\b", re.I),
    re.compile(r"\bwbadmin(?:\.exe)?\s+delete\s+(?:catalog|systemstatebackup)\b", re.I),
    re.compile(r"\bbcdedit(?:\.exe)?\b.*\brecoveryenabled\s+no\b", re.I),
    re.compile(r"\bwevtutil(?:\.exe)?\s+cl\s+(?:security|system|application)\b", re.I),
)

_DUMPER_PATTERNS = (
    re.compile(r"\b(?:mimikatz|nanodump|pypykatz)\b", re.I),
    re.compile(r"\bprocdump(?:64)?\.exe\b", re.I),
    re.compile(r"comsvcs\.dll\s*,\s*minidump\b", re.I),
)

_DROPPER_CMD_PATTERNS = (
    re.compile(r"\bpowershell(?:\.exe)?\b.*(?:-e|-enc|-encodedcommand)\b.*(?:-w\s+hidden|-windowstyle\s+hidden)", re.I),
    re.compile(r"\bmshta(?:\.exe)?\s+https?://", re.I),
    re.compile(r"\bcertutil(?:\.exe)?\b.*-urlcache.*https?://", re.I),
)

_SUSPICIOUS_RUN_VALUE = re.compile(
    r"(?:\\temp\\|\\users\\public\\|mshta(?:\.exe)?\s+https?://|powershell(?:\.exe)?\s+.*(?:-enc|-encodedcommand|frombase64string))",
    re.I,
)

_kernel32 = ctypes.windll.kernel32 if os.name == "nt" else None


def inspect_command_for_threat(cmdline: str, own_pid: int = 0) -> Optional[tuple[str, str]]:
    """Return (threat_target, detail) if command line matches high-confidence malware/ransomware behavior."""
    if not cmdline:
        return None
    for pat in _RANSOM_PATTERNS:
        if pat.search(cmdline):
            return ("Ransomware Behavior Blocked", f"Shadow/backup wipe command detected: {cmdline[:140]}")
    for pat in _DUMPER_PATTERNS:
        if pat.search(cmdline):
            return ("Credential / RAM Dumper Detected", f"Memory dumping tool command detected: {cmdline[:140]}")
    if own_pid > 0 and str(own_pid) in cmdline and "minidump" in cmdline.lower():
        return ("AppLock RAM Dump Attempt", f"Memory dump targeting AppLock PID {own_pid}")
    for pat in _DROPPER_CMD_PATTERNS:
        if pat.search(cmdline):
            return ("Suspicious Encoded Dropper", f"Obfuscated remote/hidden launcher: {cmdline[:140]}")
    return None


def _query_latest_defender_record_id() -> int:
    if os.name != "nt":
        return 0
    try:
        import win32evtlog

        q = "*[System[(EventID=1006 or EventID=1007 or EventID=1116 or EventID=1117 or EventID=1118)]]"
        h = win32evtlog.EvtQuery(_DEFENDER_CHANNEL, win32evtlog.EvtQueryReverseDirection, q)
        evts = win32evtlog.EvtNext(h, 1)
        if not evts:
            return 0
        xml = win32evtlog.EvtRender(evts[0], win32evtlog.EvtRenderEventXml)
        m = re.search(r"<EventRecordID>(\d+)</EventRecordID>", xml)
        return int(m.group(1)) if m else 0
    except Exception:
        return 0


def _query_new_defender_threats(after_record_id: int) -> tuple[int, list[tuple[int, str]]]:
    """Return (max_record_id_seen, [(event_id, summary), ...]) strictly newer than after_record_id."""
    if os.name != "nt":
        return after_record_id, []
    try:
        import win32evtlog

        q = (
            f"*[System[(EventID=1006 or EventID=1007 or EventID=1116 or EventID=1117 or EventID=1118) "
            f"and EventRecordID>{int(after_record_id)}]]"
        )
        h = win32evtlog.EvtQuery(_DEFENDER_CHANNEL, win32evtlog.EvtQueryForwardDirection, q)
        evts = win32evtlog.EvtNext(h, 8)
        if not evts:
            return after_record_id, []
        max_id = after_record_id
        findings: list[tuple[int, str]] = []
        for ev in evts:
            xml = win32evtlog.EvtRender(ev, win32evtlog.EvtRenderEventXml)
            m_rec = re.search(r"<EventRecordID>(\d+)</EventRecordID>", xml)
            rec_id = int(m_rec.group(1)) if m_rec else max_id
            if rec_id > max_id:
                max_id = rec_id
            m_eid = re.search(r"<EventID[^>]*>(\d+)</EventID>", xml)
            eid = int(m_eid.group(1)) if m_eid else 1116
            m_name = re.search(r"Name=['\"]Threat Name['\"][^>]*>([^<]+)<", xml)
            m_path = re.search(r"Name=['\"]Path['\"][^>]*>([^<]+)<", xml)
            tname = (m_name.group(1) if m_name else "Malware").strip()
            tpath = (m_path.group(1) if m_path else "").strip()
            detail = f"Windows Defender Event {eid}: {tname}" + (f" ({tpath[:90]})" if tpath else "")
            findings.append((eid, detail))
        return max_id, findings
    except Exception:
        return after_record_id, []


def check_os_security_tampering() -> list[tuple[str, str]]:
    """Fast registry check (<1.5ms) for Defender disable, critical IFEO hijacks, and temp Run persistence."""
    if os.name != "nt":
        return []
    import winreg

    findings: list[tuple[str, str]] = []

    # 1. Check if Windows Defender real-time protection was tampered with / disabled
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
        ) as k:
            val, _ = winreg.QueryValueEx(k, "DisableRealtimeMonitoring")
            if int(val or 0) == 1:
                findings.append(("Defender Real-Time Disabled", "DisableRealtimeMonitoring=1 detected in registry"))
    except OSError:
        pass

    # 2. Check critical Windows / Defender executables for unauthorized IFEO Debugger hijack
    ifeo_root = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
    for exe in _CRITICAL_SECURITY_EXES:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, f"{ifeo_root}\\{exe}") as k:
                dbg, _ = winreg.QueryValueEx(k, "Debugger")
                if dbg and "app_lock.py" not in str(dbg).lower():
                    findings.append((f"Security Hijack ({exe})", f"Unauthorized IFEO Debugger: {str(dbg)[:100]}"))
        except OSError:
            pass

    # 3. Check HKCU/HKLM Run/RunOnce for suspicious Temp/Public/encoded persistence
    for hive_name, subkey in _RUN_LOCATIONS:
        hive = winreg.HKEY_CURRENT_USER if hive_name == "HKCU" else winreg.HKEY_LOCAL_MACHINE
        try:
            with winreg.OpenKey(hive, subkey) as k:
                idx = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(k, idx)
                        idx += 1
                    except OSError:
                        break
                    sval = str(val or "")
                    if "applockguard" in sval.lower() or "app_lock.py" in sval.lower():
                        continue
                    if _SUSPICIOUS_RUN_VALUE.search(sval):
                        findings.append(
                            ("Suspicious Startup Persistence", f"{hive_name}\\{subkey}\\{name}: {sval[:100]}")
                        )
        except OSError:
            pass

    return findings


class SystemThreatMonitor:
    """Monitors system-wide Defender alerts, security tampering, and suspicious spawns at <0.5% CPU."""

    def __init__(
        self,
        store: ConfigStore,
        on_threat_detected: Optional[Callable[[str, str, str], None]] = None,
        poll_interval_sec: float = 3.0,
    ):
        self.store = store
        self.on_threat_detected = on_threat_detected
        self.poll_interval_sec = max(1.5, float(poll_interval_sec))
        self._own_pid = os.getpid()
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._seen_pids: set[int] = set()
        self._seen_threat_keys: dict[str, float] = {}
        self._threat_hits: list[float] = []
        self._last_defender_rec_id: int = 0
        self._baseline_registry_keys: set[str] = set()

    def start(self) -> None:
        if self._running:
            return
        self._last_defender_rec_id = _query_latest_defender_record_id()
        self._seen_pids = self._snapshot_pids()
        # Snapshot pre-existing Run anomalies on start so existing software isn't falsely treated as a new attack
        self._baseline_registry_keys = {f"{t}|{d}" for t, d in check_os_security_tampering()}
        self._running = True
        self._thread = threading.Thread(target=self._loop, name="AppLockThreatMon", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._running = False

    def _snapshot_pids(self) -> set[int]:
        if _kernel32 is None:
            return set()
        out: set[int] = set()
        snap = _kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if snap == -1 or not snap:
            return out
        try:
            pe = _PROCESSENTRY32W()
            pe.dwSize = ctypes.sizeof(pe)
            ok = _kernel32.Process32FirstW(snap, ctypes.byref(pe))
            while ok:
                out.add(int(pe.th32ProcessID))
                ok = _kernel32.Process32NextW(snap, ctypes.byref(pe))
        finally:
            _kernel32.CloseHandle(snap)
        return out

    def _emit_threat(self, target: str, detail: str) -> None:
        now = time.monotonic()
        dedup_key = f"{target}:{detail[:80]}"
        if now < self._seen_threat_keys.get(dedup_key, 0.0):
            return
        self._seen_threat_keys[dedup_key] = now + 60.0
        self._threat_hits = [t for t in self._threat_hits if now - t < 180.0]
        self._threat_hits.append(now)

        action = handle_malware_tamper_escalation(
            self.store,
            target_name=target,
            detail=detail,
            tamper_count=len(self._threat_hits),
        )
        if self.on_threat_detected is not None:
            try:
                self.on_threat_detected(target, detail, action)
            except Exception:
                pass

    def poll_once(self) -> None:
        if not bool(self.store.get_setting("system_threat_monitor", True)):
            return

        # 1. Incremental Windows Defender threat log
        new_max, def_findings = _query_new_defender_threats(self._last_defender_rec_id)
        self._last_defender_rec_id = new_max
        for _eid, detail in def_findings:
            self._emit_threat("Windows Defender Threat", detail)

        # 2. Newly introduced OS security tampering / persistence anomalies
        cur_tamper = check_os_security_tampering()
        cur_keys = {f"{t}|{d}" for t, d in cur_tamper}
        for tgt, det in cur_tamper:
            if f"{tgt}|{det}" not in self._baseline_registry_keys:
                self._emit_threat(tgt, det)
        self._baseline_registry_keys &= cur_keys

        # 3. Inspect ONLY newly spawned PIDs since last 3s sweep
        current_pids = self._snapshot_pids()
        new_pids = current_pids - self._seen_pids
        self._seen_pids = current_pids
        for pid in new_pids:
            if pid <= 4 or pid == self._own_pid:
                continue
            cmd = _query_cmdline_fast(pid)
            if not cmd:
                continue
            hit = inspect_command_for_threat(cmd, own_pid=self._own_pid)
            if hit:
                self._emit_threat(hit[0], hit[1])

    def _loop(self) -> None:
        while self._running:
            try:
                self.poll_once()
            except Exception:
                pass
            time.sleep(self.poll_interval_sec)
