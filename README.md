# AppLock Guard

A Windows AppLock for locking **laptop apps (`.exe`)** and **individual Google Chrome profiles** with **different passwords per profile/app** — plus **strict local Camera Face ID** (no Windows Hello PIN fallback).

## Key Features
- **Per-Chrome-profile locking:** Discovers all Chrome profiles from Chrome's `Local State` and lets you assign a **separate password** to each profile.
- **Pre-launch blocking + live guard:**
  - **Gate Shortcuts:** Create Desktop shortcuts (or wrap existing Chrome profile shortcuts with automatic backup & restore) so AppLock prompts **before** Chrome or the app even launches.
  - **Real-Time Guard:** Even if you open Chrome directly or switch profiles inside Chrome's profile picker, AppLock detects the exact profile window via Windows `IPropertyStore` (`RelaunchCommand`), immediately hides it (`SW_HIDE`), and closes it (`WM_CLOSE`) if cancelled. For standalone apps, it also pauses/suspends the process while locked and terminates it on cancel.
  - **Every open requires unlocking:** Unlocking lasts only while that app/profile window stays open. Closing it (or clicking **Lock All Now**, or enabling **Re-lock on minimize**) clears the session immediately.
- **Strict Camera Face ID (NO Windows Hello PIN):**
  - Uses local OpenCV **YuNet** (face detection) + **SFace** (face recognition) ONNX models in `models/`.
  - Includes lightweight landmark-based liveness checking (blink or subtle head turn/nod + frame motion) to resist static photos.
  - Stores **only** DPAPI-encrypted 128-d face embeddings — **zero photos** are saved on disk.
- **Strong local storage:**
  - Passwords hashed with **Argon2id**.
  - Entire configuration and face embeddings encrypted with **Windows DPAPI** bound to your Windows account (`%LOCALAPPDATA%\AppLockGuard\config.dpapi`).
  - Failed-attempt cooldown backoff.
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
