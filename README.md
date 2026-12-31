# AppLock Guard

A Windows AppLock for locking **laptop apps (`.exe`)** and **individual Google Chrome profiles** with **different passwords per profile/app** — plus **strict local Camera Face ID** (no Windows Hello PIN fallback).

## Key Features
- **Per-Chrome-profile locking:** Discovers all Chrome profiles from Chrome's `Local State` and lets you assign a **separate password** to each profile.
- **Pre-launch blocking + live guard:**
  - **Gate Shortcuts:** Create Desktop shortcuts or wrap existing Chrome profile / app shortcuts with backup & restore so AppLock prompts **before** Chrome or the app even launches.
  - **20 ms Process-Spawn Suspend:** Newly launched locked `.exe` apps are suspended via `NtSuspendProcess` in `<20 ms` before creating a window — preventing the 1-second app flash.
  - **Real-Time Chrome Guard + Click-Shield:** Detects exact Chrome profile windows via `IPropertyStore`, cloaks + hides them immediately (`DWMWA_CLOAK` + `SW_HIDE`), and displays a full-screen dark shield with Win32 `AttachThreadInput` foreground focus so keystrokes never leak to background Chrome.
  - **Every open requires unlocking:** Unlocking lasts only while that app/profile window stays open. Closing it or clicking **Lock All Open Now** clears sessions immediately.
- **Strict Camera Face ID (NO Windows Hello PIN):**
  - Uses local OpenCV **YuNet** (face detection) + **SFace** (face recognition) ONNX models in `models/`.
  - Includes lightweight landmark-based liveness checking (blink or subtle head turn/nod + frame motion) to resist static photos.
  - Stores **only** encrypted 128-d face embeddings — **zero photos** are saved on disk.
- **Strong local encryption + Password Recovery:**
  - Passwords and **Security Reset Question** answers are hashed with **Argon2id**.
  - Config, face embeddings, and the activity log (`audit.enc`) are encrypted with **AES-256-GCM** using a 256-bit key protected by **Windows DPAPI** (`%LOCALAPPDATA%\AppLockGuard\`).
  - Forgot-password recovery via your Security Question lets you reset passwords right from the lock screen.
- **System Tray + Optional Auto-Start:** Runs quietly in the Windows tray (`Open Dashboard`, `Lock All Now`, `Pause Protection`, `Exit`).

## Why not native Windows Hello Face?
Windows does **not** allow third-party apps to disable the **PIN** fallback inside the native Windows Hello prompt (`UserConsentVerifier`). To strictly enforce **password OR camera only (never PIN)**, AppLock uses its own local camera Face ID engine instead.

## How to Run
Double-click **`start_applock.vbs`** (windowless), or run:
```powershell
python app_lock.py
```
1. On first launch, set your **Master Password** (protects AppLock settings, pausing, and exiting).
2. Optionally enroll your **Camera Face ID** (6 live poses — no photos saved).
3. In **Chrome Profiles**, select each profile you want locked and set its own password.
4. Click **Create Desktop Shortcut** or **Wrap Existing Chrome Shortcuts** so clicking them asks for your lock **before** Chrome starts.
5. In **Apps**, click **+ Lock App (.exe)** or **Pick Running App...** to lock any Windows app.
6. Enable **Start AppLock Guard automatically when Windows starts** under **Face ID & Security** so protection is active after every reboot.

## Honest Security Note
AppLock Guard is a user-mode Windows application. It blocks casual and everyday access cleanly, including per-profile Chrome switching, without storing raw photos or plaintext passwords. However, a technically knowledgeable user with Task Manager or terminal access could kill the background guard process; for OS-level isolation, separate Windows user accounts are required.

## Running Tests
```powershell
python -m unittest discover -s tests -v
```
