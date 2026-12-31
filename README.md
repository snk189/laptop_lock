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
1. On first launch, set your **Master Password** + **Security Reset Question**, and enroll your **Camera Face ID**.
2. In **Chrome Profiles**, lock the profiles you want (each with its own password) and click **Wrap Chrome Shortcuts** — this wraps your **Taskbar, Desktop, and Start Menu** Chrome shortcuts so clicking Chrome opens AppLock's gate **before `chrome.exe` even starts executing**!
3. In **Apps**, add any `.exe`. Optionally open **Face ID & Security → Enable OS Kernel Pre-Launch Lock (IFEO - Admin)** so Windows blocks those `.exe` apps at the kernel level before a single instruction runs.
4. By default, **Camera Face ID starts automatically in the background** whenever a lock prompt opens — if your face matches, it unlocks hands-free; otherwise the password box is ready immediately.
5. Enable **Start AppLock Guard automatically when Windows starts** under **Face ID & Security**.

## Sharing with Someone Else
Sending **only** `start_applock.vbs` is **not enough** — `start_applock.vbs` is just a 4-line launcher for `app_lock.py`. To share AppLock Guard with another Windows PC:
1. Zip and send the **entire `ll` folder** (including `app_lock.py`, `applock/`, `models/`, `requirements.txt`, `install_dependencies.bat`, and `start_applock.vbs`).
2. On the new PC (with Python 3 installed), run **`install_dependencies.bat`** once, then double-click **`start_applock.vbs`**. (Passwords and face data stay local to each PC's Windows account via DPAPI.)

## Honest Security Note
AppLock Guard is a user-mode Windows application. It blocks casual and everyday access cleanly, including per-profile Chrome switching, without storing raw photos or plaintext passwords. However, a technically knowledgeable user with Task Manager or terminal access could kill the background guard process; for OS-level isolation, separate Windows user accounts are required.

## Running Tests
```powershell
python -m unittest discover -s tests -v
```
