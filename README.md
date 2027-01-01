# AppLock Guard

A Windows security suite for locking **desktop applications (`.exe`)**, **individual Google Chrome profiles** (each with its own password) and **external webcam access**, powered by **strict local Camera Face ID** (no Windows Hello PIN fallback) and OS-level process/memory hardening.

## Key Features

### 1. Per-Chrome-Profile & Application Locking
- **Individual Chrome Profile Passwords:** Automatically discovers all Chrome profiles from Chrome's `Local State` and lets you assign a separate password per profile, while allowing a **Chrome Profile Picker** gate (`--launch-chrome-picker`) when launching Chrome.
- **Pre-Launch Shortcut Wrapping (`shortcuts.py`):** Wraps Desktop, Start Menu and Taskbar Pinned shortcuts (with backup & restore) so AppLock prompts **before `chrome.exe` or the target `.exe` starts executing**.
- **IFEO OS Pre-Launch Gate (`ifeo.py`):** Optional Administrator-enabled **Image File Execution Options** debugger hooks block protected `.exe` tools (`Taskmgr.exe`, `regedit.exe`, `WindowsTerminal.exe`, `mmc.exe`, `msconfig.exe`, Process Explorer, etc., plus custom apps) before a single instruction runs.
- **Real-Time Process & Window Guard (`guard.py`):**
  - Newly launched locked executables are suspended immediately via `NtSuspendProcess` before creating a visible window.
  - Chrome profile windows are matched cleanly across Chromium siblings (preventing Edge/Comet/Brave from cross-triggering Chrome profile locks), cloaked via `DWMWA_CLOAK` + `SW_HIDE` and uncovered only after unlock (with focus/show grace to prevent lock-looping).
  - Supports **Strict Background Guard** vs **Shortcut-Only** mode, optional re-lock on minimize and safe **Lock All Open Now** (`Ctrl+Alt+L`).

### 2. Strict Local Camera Face ID (No Windows Hello PIN)
- **Why not native Windows Hello?** Windows `UserConsentVerifier` does not allow third-party apps to disable the PIN fallback. AppLock uses its own local OpenCV **YuNet** + **SFace** ONNX pipeline (`models/`) so **only your enrolled face or password** can unlock.
- **Fast Background Startup:** Caches the `FaceEngine` singleton, warms up in parallel and sets `OPENCV_VIDEOIO_MSMF_ENABLE_HW_TRANSFORMS=0` to minimize camera open delay.
- **Liveness Detection:** Supports fast motion liveness (`motion`), strict `blink_or_turn`, or `off`.
- **Zero Plaintext Photos Saved:** Stores only encrypted 128-d L2-normalized face embeddings on disk.
- **Silent Encrypted Intruder Capture:** When an unrecognized face persists past the configurable delay (default `5.0s`) with the camera shutter open, captures a best-quality color snapshot with detected faces highlighted, encrypted at rest with AES-256-GCM and viewable inside the Activity Log.

### 3. Camera Privacy Guard (`camera_guard.py`)
- Monitors external applications and browser capture services (`chrome.exe`, `msedge.exe`, `brave.exe`, `comet.exe`, `opera.exe`, `vivaldi.exe`, Windows Camera, OBS, etc.) via Windows CapabilityAccessManager `ConsentStore\webcam`, FrameServer event correlation (`EventRecordID`) and live process inspection.
- **Two-Stage Authentication Prompt:** When an unapproved app attempts to access the webcam, `CameraPermissionDialog` requires Face ID or Master Password verification **before** revealing **Deny**, **Deny Always**, or **Allow** controls.
- Uses clean process/service pause & resume gating for browser `VideoCaptureService` rather than crash-looping active browser tabs, while keeping AppLock's own verification camera frames isolated in RAM.

### 4. Encryption, RAM Sealing & System Protection
- **Cryptography (`config_store.py`):**
  - Passwords and **Security Reset Question** answers are hashed with **Argon2id** (`argon2-cffi`).
  - Configuration (`config.dpapi`), face vectors, activity logs (`audit.enc`) and intruder captures are encrypted with **AES-256-GCM** using a 256-bit master key protected by **Windows DPAPI** under `%LOCALAPPDATA%\AppLockGuard\`.
  - Sensitive in-memory secrets are sealed via Windows **`CryptProtectMemory`** (`SAME_PROCESS` scope).
- **Process & Tamper Defense (`protection.py`, `security_response.py`, `threat_monitor.py`):**
  - **Hardened Process & DACL:** Raises priority class (`HIGH_PRIORITY_CLASS`), disables Windows Error Reporting (`WerSetFlags`), disables crash-dump UI (`SetErrorMode`), enables DEP and restricts non-SYSTEM `VM_READ` memory dumping access.
  - **Anti-Kill Runtime & Watchdog:** Syncs protected runtime copies into `%LOCALAPPDATA%\AppLockGuard\runtime\` with `Hidden + System` file attributes, uses an **HMAC-signed exit/reopen token** (`stop.token` / `reopen.token`) paired with a dual-process watchdog and optionally registers an **Elevated Scheduled Task** (`AppLockGuard_Protected`).
  - **Low-CPU System Threat Monitor:** Watches the Windows Defender Operational event log (`EventID` `1006, 1007, 1116, 1117, 1118`), ransomware/shadow-copy wipe commands (`vssadmin delete shadows`, etc.), credential/RAM dumpers, suspicious `Run`/`RunOnce` persistence entries and critical security processes (`MsMpEng.exe`, `SecurityHealthService.exe`).
  - **Malware-Only Escalation:** Wrong passwords or failed Face ID **never** trigger OS escalation; confirmed malware/tamper bursts can invoke Windows Security / `LockWorkStation()` / emergency `InitiateSystemShutdownExW` + `NtShutdownSystem` fallback and surface a persisted alert on next startup.

### 5. Global Hotkeys & Tray Controls (`tray.py`)
| Default Shortcut | Action |
|---|---|
| `Ctrl+Alt+L` | Lock all open protected apps & Chrome profiles immediately (configurable) |
| `Ctrl+Shift+P` | Toggle temporary protection pause/resume (requires password/Face ID; auto-re-enables on restart; configurable) |
| `Ctrl+Alt+D` | Open AppLock Dashboard (works even in **Stealth Mode** with hidden tray icon) |

## Project Structure

```text
ll/
├── app_lock.py                  # Main CLI, IPC launcher, pre-launch gates and daemon entry point
├── start_applock.vbs            # Windowless VBScript daemon launcher
├── install_dependencies.bat     # One-click pip dependency installer (Python 3.11+ recommended)
├── requirements.txt             # Python dependencies
├── README.md                    # Documentation
├── .gitignore                   # Excludes __pycache__, runtime secrets (*.dpapi, *.enc, *.token), etc.
├── models/
│   ├── face_detection_yunet_2023mar.onnx   # OpenCV YuNet face detector
│   └── face_recognition_sface_2021dec.onnx # OpenCV SFace embedding model
├── applock/
│   ├── __init__.py
│   ├── camera_guard.py          # External & browser webcam access interception & policy store
│   ├── chrome_utils.py          # Chrome Local State profile discovery & cmdline matching
│   ├── config_store.py          # Argon2id + DPAPI + AES-256-GCM + CryptProtectMemory RAM sealing
│   ├── face_auth.py             # YuNet + SFace verification, liveness checks, & shutter detection
│   ├── guard.py                 # Process/window monitor, NtSuspendProcess, DWM cloaking, & sessions
│   ├── ifeo.py                  # Windows IFEO registry pre-launch debugger gate helpers
│   ├── ipc.py                   # HMAC-authenticated localhost IPC between launchers and daemon
│   ├── protection.py            # Protected runtime sync, HMAC stop/reopen tokens, & Elevated Task
│   ├── security_response.py     # Process DACL/WER hardening, workstation lock, & emergency shutdown
│   ├── shortcuts.py             # Chrome & app .lnk shortcut wrapping, picker creation, & restore
│   ├── startup.py               # Windows user Run-key autostart helper
│   ├── threat_monitor.py        # Low-CPU Defender/ransomware/dumper/autorun threat monitor
│   ├── tray.py                  # Pure pywin32 notification tray & global RegisterHotKey bindings
│   └── ui.py                    # Tkinter Dashboard, First-Run Wizard, Lock Prompt, & Camera Dialogs
└── tests/
    ├── test_core.py             # Unit tests for crypto, DPAPI, Face models, IFEO, IPC, UI layout
    └── test_integration.py      # End-to-end integration & pipeline tests (17 pipelines)
```

## Quick Start

1. **Install Python dependencies** (Python 3.11+ on Windows):
   ```powershell
   .\install_dependencies.bat
   ```
   Or manually via pip:
   ```powershell
   pip install -r requirements.txt
   ```
2. **Launch AppLock Guard:**
   - Double-click **`start_applock.vbs`** for silent background startup, or run:
     ```powershell
     python app_lock.py
     ```
3. **First-Run Setup:**
   - Create your **Master Password** and **Security Reset Question**.
   - Enroll your **Camera Face ID** (stored strictly as encrypted vectors).
4. **Configure Protection:**
   - **Chrome Profiles tab:** Assign passwords per Chrome profile and click **Wrap Chrome Shortcuts** to gate Taskbar, Desktop and Start Menu launches before Chrome starts.
   - **Apps tab:** Add any `.exe` to lock (and create gate shortcuts if desired).
   - **Camera Privacy tab / Settings:** Review app webcam permissions and toggle **Camera Privacy Guard**.
   - **Face ID & Security tab:** Enable **Start AppLock Guard automatically when Windows starts**, **Stealth Mode**, **Auto-Respawn Watchdog**, **OS Kernel Pre-Launch Lock (IFEO - Admin)**, or **Install Admin Background Task (Anti-Kill)**.

### CLI Modes (`app_lock.py`)
```text
python app_lock.py                               Start guard + open Dashboard
python app_lock.py --daemon                      Start background guard + tray silently
python app_lock.py --launch-chrome "Profile 1"   Pre-launch gate for a Chrome profile
python app_lock.py --launch-chrome-picker        Show Chrome Profile Picker before launch
python app_lock.py --launch-app "C:\path\app.exe" Pre-launch gate for an executable
python app_lock.py --ifeo-gate "C:\path\app.exe" Windows IFEO pre-execution gate handler
```

## Sharing on Another Windows PC
Do **not** send `start_applock.vbs` by itself, as it only invokes `app_lock.py` in the same folder.
1. Share the **entire project folder** (including `app_lock.py`, `applock/`, `models/`, `requirements.txt`, `install_dependencies.bat` and `start_applock.vbs`).
2. Run `install_dependencies.bat` once on the destination Windows PC, then start `start_applock.vbs` or `python app_lock.py`.
3. Passwords, DPAPI keys, logs and Face ID vectors remain strictly local to each machine's Windows user account.

## Running Tests
Run the full unit and integration test suite (`tests/test_core.py` + `tests/test_integration.py`, **25 tests**):
```powershell
python -m unittest discover -s tests -v
```

## Honest Security Note
Windows 11 64-bit enforces **Driver Signature Enforcement (DSE)**, which blocks loading unsigned kernel `.sys` drivers. AppLock Guard maximizes user-mode & elevated Windows protections (IFEO pre-launch locks, `NtSuspendProcess`, Process DACL anti-dumping, `CryptProtectMemory`, Admin Scheduled Task `RL HIGHEST` and HMAC watchdog). However, anyone else who already holds full **Windows Administrator** credentials on the machine can override user-mode controls; for complete OS account separation, use a non-Administrator Windows user account for shared users.
