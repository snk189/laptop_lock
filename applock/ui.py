"""Modern dark-mode Tkinter UI: LockPromptDialog, ShieldOverlay, FaceEnrollDialog, Security Reset, Dashboard."""

from __future__ import annotations

import ctypes
import io
import os
import queue
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Callable, Optional

import cv2
import numpy as np
import psutil
from PIL import Image, ImageDraw, ImageTk

from .chrome_utils import ChromeProfileInfo, discover_chrome_profiles
from .config_store import (
    DEFAULT_SECURITY_QUESTIONS,
    ConfigStore,
    LockRule,
    normalize_exe_path,
)
from .face_auth import (
    _CAMERA_LOCK,
    FaceEngine,
    LivenessTracker,
    frame_quality_score,
    get_face_engine,
    is_camera_shutter_open,
    list_cameras,
    models_available,
    open_camera,
    open_camera_with_frame,
)
from .guard import PROTECTED_EXE_NAMES
from .ifeo import (
    IFEO_BLOCKLIST,
    apply_ifeo_changes_elevated,
    is_ifeo_enabled_for_exe,
    list_active_ifeo_hooks,
)
from .protection import (
    discover_system_tamper_tools,
    install_elevated_task,
    is_elevated_task_installed,
    is_protected_runtime_installed,
    sync_protected_runtime,
    uninstall_elevated_task,
)
from .security_response import boost_process_priority
from .shortcuts import (
    create_all_locked_chrome_shortcuts,
    create_app_gate_shortcut,
    create_chrome_gate_shortcut,
    create_control_shortcuts,
    is_taskbar_chrome_wrapped,
    patch_existing_app_shortcuts,
    patch_existing_chrome_shortcuts,
    restore_all_patched_shortcuts,
)
from .startup import is_autostart_enabled, set_autostart_enabled
from .tray import HOTKEY_OPTIONS, PAUSE_HOTKEY_OPTIONS

# ---------------------------------------------------------------------------
# Color Palette
# ---------------------------------------------------------------------------
BG = "#0f141e"
SURFACE = "#161d2b"
SURFACE_ALT = "#1e293b"
BORDER = "#2a3548"
ACCENT = "#3b82f6"
ACCENT_HOVER = "#2563eb"
SUCCESS = "#10b981"
DANGER = "#ef4444"
WARNING = "#f59e0b"
TEXT = "#f1f5f9"
TEXT_MUTED = "#94a3b8"
FONT = "Segoe UI"


def enable_dpi_awareness() -> None:
    if os.name == "nt":
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            try:
                ctypes.windll.user32.SetProcessDPIAware()
            except Exception:
                pass


def _autosize_and_center(win: tk.Toplevel | tk.Tk, min_w: int, min_h: int = 200) -> None:
    win.update_idletasks()
    sw = win.winfo_screenwidth()
    sh = win.winfo_screenheight()
    w = min(max(min_w, win.winfo_reqwidth()), int(sw * 0.92))
    h = min(max(min_h, win.winfo_reqheight()), int(sh * 0.90))
    x = max(0, (sw - w) // 2)
    y = max(0, (sh - h) // 2)
    win.geometry(f"{w}x{h}+{x}+{y}")


def bring_window_to_front(
    win: tk.Toplevel,
    focus_widget: Optional[tk.Widget] = None,
    keep_topmost: bool = False,
) -> None:
    """Restore if minimized and reliably raise window above Explorer/Desktop/other windows."""
    try:
        win.deiconify()
        win.update_idletasks()
        win.lift()
        if os.name == "nt":
            user32 = ctypes.windll.user32
            hwnd = win.winfo_id()
            parent_hwnd = user32.GetParent(hwnd)
            target_hwnd = parent_hwnd if parent_hwnd else hwnd
            SW_SHOW = 5
            SW_RESTORE = 9
            HWND_TOPMOST = -1
            HWND_NOTOPMOST = -2
            SWP_NOMOVE = 0x0002
            SWP_NOSIZE = 0x0001
            SWP_SHOWWINDOW = 0x0040
            if win32gui.IsIconic(target_hwnd):
                user32.ShowWindow(target_hwnd, SW_RESTORE)
            else:
                user32.ShowWindow(target_hwnd, SW_SHOW)
            user32.SetWindowPos(target_hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW)
            if not keep_topmost:
                user32.SetWindowPos(target_hwnd, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW)
            user32.BringWindowToTop(target_hwnd)
            user32.SetForegroundWindow(target_hwnd)
        if keep_topmost:
            win.attributes("-topmost", True)
        win.focus_force()
        if focus_widget is not None:
            focus_widget.focus_force()
            if isinstance(focus_widget, tk.Entry):
                focus_widget.icursor("end")
    except Exception:
        try:
            win.focus_force()
            if focus_widget is not None:
                focus_widget.focus_set()
        except Exception:
            pass


def _force_foreground_focus(win: tk.Toplevel, focus_widget: Optional[tk.Widget] = None) -> None:
    """Safely bring prompt to front & focus entry WITHOUT AttachThreadInput (never deadlocks)."""
    bring_window_to_front(win, focus_widget=focus_widget, keep_topmost=True)


def _bind_submit(win: tk.Misc, fn: Callable[[], None], extra_widgets: tuple[tk.Widget, ...] = ()) -> None:
    def _handler(_e=None):
        fn()
        return "break"

    win.bind("<Return>", _handler)
    win.bind("<KP_Enter>", _handler)
    for w in extra_widgets:
        w.bind("<Return>", _handler)
        w.bind("<KP_Enter>", _handler)


def _btn(
    parent: tk.Widget,
    text: str,
    command: Callable[[], None],
    bg: str = SURFACE_ALT,
    fg: str = TEXT,
    hover: Optional[str] = None,
    padx: int = 14,
    pady: int = 8,
    font_size: int = 9,
    bold: bool = False,
) -> tk.Button:
    weight = "bold" if bold else "normal"
    b = tk.Button(
        parent,
        text=text,
        command=command,
        bg=bg,
        fg=fg,
        activebackground=hover or bg,
        activeforeground=fg,
        relief="flat",
        bd=0,
        cursor="hand2",
        padx=padx,
        pady=pady,
        font=(FONT, font_size, weight),
    )
    if hover:
        b.bind("<Enter>", lambda _e: b.config(bg=hover))
        b.bind("<Leave>", lambda _e: b.config(bg=bg))
    return b


def _entry(parent: tk.Widget, show: str = "", width: int = 32) -> tk.Entry:
    return tk.Entry(
        parent,
        show=show,
        width=width,
        bg=SURFACE_ALT,
        fg=TEXT,
        insertbackground=TEXT,
        relief="flat",
        bd=0,
        highlightthickness=1,
        highlightbackground=BORDER,
        highlightcolor=ACCENT,
        font=(FONT, 10),
    )


def _apply_ttk_theme(root: tk.Misc) -> None:
    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except Exception:
        pass
    style.configure("TNotebook", background=BG, borderwidth=0)
    style.configure(
        "TNotebook.Tab",
        background=SURFACE,
        foreground=TEXT_MUTED,
        padding=(16, 8),
        font=(FONT, 9, "bold"),
        borderwidth=0,
    )
    style.map(
        "TNotebook.Tab",
        background=[("selected", SURFACE_ALT)],
        foreground=[("selected", TEXT)],
    )
    style.configure(
        "Treeview",
        background=SURFACE,
        fieldbackground=SURFACE,
        foreground=TEXT,
        rowheight=30,
        borderwidth=0,
        font=(FONT, 9),
    )
    style.configure(
        "Treeview.Heading",
        background=SURFACE_ALT,
        foreground=TEXT_MUTED,
        relief="flat",
        font=(FONT, 9, "bold"),
        padding=(6, 6),
    )
    style.map("Treeview", background=[("selected", "#24344d")], foreground=[("selected", TEXT)])
    style.configure(
        "TCombobox",
        fieldbackground=SURFACE_ALT,
        background=SURFACE_ALT,
        foreground=TEXT,
        arrowcolor=TEXT,
        bordercolor=BORDER,
        lightcolor=BORDER,
        darkcolor=BORDER,
    )
    style.map(
        "TCombobox",
        fieldbackground=[("readonly", SURFACE_ALT), ("disabled", SURFACE)],
        foreground=[("readonly", TEXT), ("disabled", TEXT_MUTED)],
        selectbackground=[("readonly", SURFACE_ALT)],
        selectforeground=[("readonly", TEXT)],
    )
    try:
        root.option_add("*TCombobox*Listbox.background", SURFACE_ALT)
        root.option_add("*TCombobox*Listbox.foreground", TEXT)
        root.option_add("*TCombobox*Listbox.selectBackground", ACCENT)
        root.option_add("*TCombobox*Listbox.selectForeground", TEXT)
    except Exception:
        pass
    style.configure("Vertical.TScrollbar", background=SURFACE_ALT, troughcolor=BG, borderwidth=0, arrowcolor=TEXT_MUTED)


def _draw_frame_to_photo(frame_bgr: np.ndarray, obs, target_w: int, target_h: int) -> ImageTk.PhotoImage:
    if frame_bgr.ndim == 2:
        disp = cv2.cvtColor(frame_bgr, cv2.COLOR_GRAY2BGR)
    else:
        disp = frame_bgr.copy()
    disp = cv2.flip(disp, 1)
    fh, fw = disp.shape[:2]
    if obs is not None and obs.detected and obs.bbox is not None:
        x, y, bw, bh = obs.bbox
        mx = fw - (x + bw)
        cv2.rectangle(disp, (mx, y), (mx + bw, y + bh), (129, 185, 16), 2)
    rgb = cv2.cvtColor(disp, cv2.COLOR_BGR2RGB)
    img = Image.fromarray(rgb)
    img.thumbnail((target_w, target_h), Image.Resampling.LANCZOS)
    return ImageTk.PhotoImage(img)


# ---------------------------------------------------------------------------
# Full-screen click-shield backdrop behind LockPromptDialog
# ---------------------------------------------------------------------------

class ShieldOverlay:
    """Covers the desktop behind LockPromptDialog so clicks/keys cannot hit locked background windows."""

    def __init__(self, parent: tk.Misc):
        self.win = tk.Toplevel(parent)
        self.win.overrideredirect(True)
        self.win.configure(bg="#060910")
        self.win.attributes("-topmost", True)
        try:
            self.win.attributes("-alpha", 0.82)
        except Exception:
            pass

        # Cover full virtual screen (multi-monitor aware on Windows)
        if os.name == "nt":
            user32 = ctypes.windll.user32
            vx = user32.GetSystemMetrics(76)  # SM_XVIRTUALSCREEN
            vy = user32.GetSystemMetrics(77)  # SM_YVIRTUALSCREEN
            vw = user32.GetSystemMetrics(78)  # SM_CXVIRTUALSCREEN
            vh = user32.GetSystemMetrics(79)  # SM_CYVIRTUALSCREEN
            self.win.geometry(f"{vw}x{vh}+{vx}+{vy}")
        else:
            self.win.geometry(f"{self.win.winfo_screenwidth()}x{self.win.winfo_screenheight()}+0+0")

        tk.Label(
            self.win,
            text="AppLock Guard",
            bg="#060910",
            fg="#1e293b",
            font=(FONT, 24, "bold"),
        ).place(relx=0.5, rely=0.08, anchor="center")

    def close(self) -> None:
        try:
            self.win.destroy()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Security Question Setup & Reset Dialogs
# ---------------------------------------------------------------------------

class SecurityQuestionDialog:
    """Configure or update the Security Reset Question & Answer."""

    def __init__(self, parent: tk.Misc, store: ConfigStore):
        self.store = store
        self.saved = False
        self.win = tk.Toplevel(parent)
        self.win.title("Security Reset Question")
        self.win.configure(bg=BG)
        self.win.resizable(False, False)
        self.win.attributes("-topmost", True)

        card = tk.Frame(self.win, bg=SURFACE, highlightthickness=1, highlightbackground=BORDER)
        card.pack(fill="both", expand=True, padx=16, pady=16)

        # Bottom button bar packed FIRST so it is NEVER clipped!
        brow = tk.Frame(card, bg=SURFACE)
        brow.pack(side="bottom", fill="x", padx=24, pady=(8, 16))
        _btn(brow, "Cancel", self.win.destroy, bg=SURFACE_ALT, hover="#283548").pack(side="left", expand=True, fill="x", padx=(0, 6))
        _btn(brow, "Save Security Question", self._save, bg=SUCCESS, hover="#059669", bold=True).pack(side="right", expand=True, fill="x", padx=(6, 0))

        tk.Label(card, text="Security Reset Question", bg=SURFACE, fg=TEXT, font=(FONT, 13, "bold")).pack(pady=(16, 4))
        tk.Label(
            card,
            text="Used to reset forgotten passwords. Answer is Argon2id-hashed & encrypted (case-insensitive).",
            bg=SURFACE,
            fg=TEXT_MUTED,
            font=(FONT, 8),
            wraplength=390,
            justify="center",
        ).pack(pady=(0, 12), padx=20)

        tk.Label(card, text="Question (pick or type your own):", bg=SURFACE, fg=TEXT_MUTED, font=(FONT, 9)).pack(anchor="w", padx=24)
        cur_q = store.get_security_question() or DEFAULT_SECURITY_QUESTIONS[0]
        self._q_var = tk.StringVar(value=cur_q)
        self._q_box = ttk.Combobox(card, textvariable=self._q_var, values=DEFAULT_SECURITY_QUESTIONS, width=42)
        self._q_box.pack(fill="x", padx=24, pady=(4, 10))

        tk.Label(card, text="Answer:", bg=SURFACE, fg=TEXT_MUTED, font=(FONT, 9)).pack(anchor="w", padx=24)
        self._a1 = _entry(card, show="•", width=36)
        self._a1.pack(fill="x", padx=24, pady=(4, 8), ipady=6)

        tk.Label(card, text="Confirm Answer:", bg=SURFACE, fg=TEXT_MUTED, font=(FONT, 9)).pack(anchor="w", padx=24)
        self._a2 = _entry(card, show="•", width=36)
        self._a2.pack(fill="x", padx=24, pady=(4, 6), ipady=6)

        self._err = tk.Label(card, text="", bg=SURFACE, fg=DANGER, font=(FONT, 9))
        self._err.pack(pady=(2, 4))

        _bind_submit(self.win, self._save, (self._a1, self._a2, self._q_box))
        _autosize_and_center(self.win, 450, 340)
        self.win.after(40, lambda: _force_foreground_focus(self.win, self._a1))
        self.win.grab_set()
        parent.wait_window(self.win)

    def _save(self) -> None:
        q = self._q_var.get().strip()
        a1 = self._a1.get()
        a2 = self._a2.get()
        if len(q) < 4:
            self._err.config(text="Enter a clear security question.")
            return
        if len(a1.strip()) < 2:
            self._err.config(text="Answer must be at least 2 characters.")
            return
        if a1.strip().lower() != a2.strip().lower():
            self._err.config(text="Answers do not match.")
            return
        self.store.set_security_question(q, a1)
        self.store.log_event("security_q_updated", "system", "Security reset question updated", "argon2id")
        self.saved = True
        self.win.destroy()


class ResetPasswordDialog:
    """Verify Security Question answer and reset Master Password or a specific lock password."""

    def __init__(self, parent: tk.Misc, store: ConfigStore, target_label: str, on_new_password: Callable[[str], None]):
        self.store = store
        self.on_new_password = on_new_password
        self.reset_done = False

        self.win = tk.Toplevel(parent)
        self.win.title("Reset Password via Security Question")
        self.win.configure(bg=BG)
        self.win.resizable(False, False)
        self.win.attributes("-topmost", True)

        card = tk.Frame(self.win, bg=SURFACE, highlightthickness=1, highlightbackground=BORDER)
        card.pack(fill="both", expand=True, padx=16, pady=16)

        brow = tk.Frame(card, bg=SURFACE)
        brow.pack(side="bottom", fill="x", padx=24, pady=(8, 16))
        _btn(brow, "Cancel", self.win.destroy, bg=SURFACE_ALT, hover="#283548").pack(side="left", expand=True, fill="x", padx=(0, 6))
        _btn(brow, "Reset & Unlock", self._submit, bg=ACCENT, hover=ACCENT_HOVER, bold=True).pack(side="right", expand=True, fill="x", padx=(6, 0))

        tk.Label(card, text="Reset Password", bg=SURFACE, fg=TEXT, font=(FONT, 13, "bold")).pack(pady=(16, 2))
        tk.Label(card, text=target_label, bg=SURFACE, fg=ACCENT, font=(FONT, 9, "bold"), wraplength=380).pack(pady=(0, 10))

        tk.Label(card, text="Security Question:", bg=SURFACE, fg=TEXT_MUTED, font=(FONT, 8)).pack(anchor="w", padx=24)
        tk.Label(
            card,
            text=store.get_security_question(),
            bg=SURFACE_ALT,
            fg=TEXT,
            font=(FONT, 9, "bold"),
            wraplength=360,
            justify="left",
            padx=10,
            pady=8,
        ).pack(fill="x", padx=24, pady=(4, 10))

        tk.Label(card, text="Your Answer (case-insensitive):", bg=SURFACE, fg=TEXT_MUTED, font=(FONT, 9)).pack(anchor="w", padx=24)
        self._ans = _entry(card, show="•")
        self._ans.pack(fill="x", padx=24, pady=(4, 10), ipady=6)

        tk.Label(card, text="New Password:", bg=SURFACE, fg=TEXT_MUTED, font=(FONT, 9)).pack(anchor="w", padx=24)
        self._p1 = _entry(card, show="•")
        self._p1.pack(fill="x", padx=24, pady=(4, 8), ipady=6)

        tk.Label(card, text="Confirm New Password:", bg=SURFACE, fg=TEXT_MUTED, font=(FONT, 9)).pack(anchor="w", padx=24)
        self._p2 = _entry(card, show="•")
        self._p2.pack(fill="x", padx=24, pady=(4, 6), ipady=6)

        self._err = tk.Label(card, text="", bg=SURFACE, fg=DANGER, font=(FONT, 9))
        self._err.pack(pady=(2, 4))

        _bind_submit(self.win, self._submit, (self._ans, self._p1, self._p2))
        _autosize_and_center(self.win, 440, 380)
        self.win.after(40, lambda: _force_foreground_focus(self.win, self._ans))
        self.win.grab_set()
        parent.wait_window(self.win)

    def _submit(self) -> None:
        rem = self.store.check_cooldown("security_reset")
        if rem > 0.1:
            self._err.config(text=f"Too many wrong answers. Wait {int(rem) + 1}s.")
            return
        ans = self._ans.get()
        if not self.store.verify_security_answer(ans):
            cd = self.store.record_auth_result("security_reset", False)
            self._ans.delete(0, "end")
            self._err.config(text=f"Wrong answer. Wait {int(cd)}s." if cd > 0 else "Incorrect security answer.")
            return
        self.store.record_auth_result("security_reset", True)

        p1 = self._p1.get()
        p2 = self._p2.get()
        if len(p1) < 4:
            self._err.config(text="New password must be at least 4 characters.")
            return
        if p1 != p2:
            self._err.config(text="New passwords do not match.")
            return

        self.on_new_password(p1)
        self.reset_done = True
        self.win.destroy()


# ---------------------------------------------------------------------------
# Lock Prompt Dialog (Password OR Strict Camera Face ID ONLY — no Hello PIN!)
# ---------------------------------------------------------------------------

class IntruderAlertDialog:
    """Shown ONLY to the owner after successful unlock when unrecognized attempt(s) were captured."""

    def __init__(self, parent: tk.Misc, store: ConfigStore, unseen_only: bool = True, modal: bool = False):
        self.store = store
        self.alerts = store.list_intruder_alerts(unseen_only=unseen_only)
        if not self.alerts and unseen_only:
            self.alerts = store.list_intruder_alerts(unseen_only=False)
        self.idx = 0
        self._photo_ref = None

        self.win = tk.Toplevel(parent)
        self.win.title("AppLock Guard — Intruder Alert")
        self.win.configure(bg=BG)
        self.win.resizable(False, False)
        self.win.attributes("-topmost", True)
        self.win.protocol("WM_DELETE_WINDOW", self._mark_seen_and_close)

        card = tk.Frame(self.win, bg=SURFACE, highlightthickness=1, highlightbackground=DANGER)
        card.pack(fill="both", expand=True, padx=14, pady=14)

        brow = tk.Frame(card, bg=SURFACE)
        brow.pack(side="bottom", fill="x", padx=18, pady=(8, 14))
        _btn(brow, "< Prev", self._prev, bg=SURFACE_ALT, hover="#283548").pack(side="left", padx=(0, 6))
        _btn(brow, "Next >", self._next, bg=SURFACE_ALT, hover="#283548").pack(side="left", padx=(0, 6))
        _btn(brow, "Delete", self._delete_cur, bg=DANGER, hover="#dc2626").pack(side="left", padx=(0, 6))
        _btn(brow, "Acknowledge & Close", self._mark_seen_and_close, bg=SUCCESS, hover="#059669", bold=True).pack(side="right")

        unseen_cnt = store.count_unseen_intruders()
        hdr_txt = f"INTRUDER ALERT — {unseen_cnt} Unrecognized Attempt(s)" if unseen_cnt else "Captured Intruder History"
        tk.Label(card, text=hdr_txt, bg=SURFACE, fg=DANGER if unseen_cnt else WARNING, font=(FONT, 12, "bold")).pack(pady=(14, 2))
        self._meta_lbl = tk.Label(card, text="", bg=SURFACE, fg=TEXT_MUTED, font=(FONT, 9), wraplength=440)
        self._meta_lbl.pack(pady=(0, 8), padx=16)

        self._img_box = tk.Frame(card, bg="#0a0e17", width=400, height=280, highlightthickness=1, highlightbackground=BORDER)
        self._img_box.pack(padx=18, pady=(0, 8))
        self._img_box.pack_propagate(False)
        self._img_lbl = tk.Label(self._img_box, text="No intruder captures stored.", bg="#0a0e17", fg=TEXT_MUTED, font=(FONT, 9))
        self._img_lbl.pack(fill="both", expand=True)

        self._render_current()
        _autosize_and_center(self.win, 480, 460)
        self.win.after(40, lambda: _force_foreground_focus(self.win))
        if modal:
            self.win.grab_set()
            parent.wait_window(self.win)

    def _render_current(self) -> None:
        if not self.alerts:
            self._meta_lbl.config(text="No intruder snapshots.")
            self._img_lbl.config(image="", text="No intruder captures stored.")
            return
        self.idx = max(0, min(self.idx, len(self.alerts) - 1))
        a = self.alerts[self.idx]
        face_txt = "Unrecognized face detected" if a.get("face_detected") else "Camera unobstructed (no match in 5s)"
        new_txt = "NEW • " if not a.get("seen") else ""
        self._meta_lbl.config(
            text=f"[{self.idx + 1}/{len(self.alerts)}] {new_txt}{a.get('ts', '')}\nTarget: {a.get('target', '')} ({face_txt})"
        )
        raw = self.store.load_intruder_image_bytes(a.get("id", ""))
        if raw:
            try:
                arr = np.frombuffer(raw, dtype=np.uint8)
                bgr = cv2.imdecode(arr, cv2.IMREAD_COLOR)
                if bgr is not None and bgr.size > 0:
                    # Highlight all detected faces cleanly on the viewer image
                    try:
                        faces = get_face_engine().detect_all_faces(bgr)
                        for fi, (fx, fy, fw, fh, fsc) in enumerate(faces, start=1):
                            # Crisp red/amber highlight box + label
                            cv2.rectangle(bgr, (fx, fy), (fx + fw, fy + fh), (68, 68, 239), 3)
                            lbl = f"INTRUDER #{fi} ({int(fsc * 100)}%)"
                            ty = max(22, fy - 8)
                            (tw, th), _ = cv2.getTextSize(lbl, cv2.FONT_HERSHEY_SIMPLEX, 0.55, 2)
                            cv2.rectangle(bgr, (fx, ty - th - 6), (fx + tw + 10, ty + 4), (68, 68, 239), -1)
                            cv2.putText(bgr, lbl, (fx + 5, ty - 2), cv2.FONT_HERSHEY_SIMPLEX, 0.55, (255, 255, 255), 2, cv2.LINE_AA)
                    except Exception:
                        pass
                    rgb = cv2.cvtColor(bgr, cv2.COLOR_BGR2RGB)
                    im = Image.fromarray(rgb)
                else:
                    im = Image.open(io.BytesIO(raw))
                im.thumbnail((400, 280), Image.Resampling.LANCZOS)
                self._photo_ref = ImageTk.PhotoImage(im)
                self._img_lbl.config(image=self._photo_ref, text="")
                return
            except Exception:
                pass
        self._img_lbl.config(image="", text="(Could not decrypt snapshot)")

    def _prev(self) -> None:
        if self.alerts:
            self.idx = (self.idx - 1) % len(self.alerts)
            self._render_current()

    def _next(self) -> None:
        if self.alerts:
            self.idx = (self.idx + 1) % len(self.alerts)
            self._render_current()

    def _delete_cur(self) -> None:
        if not self.alerts:
            return
        cur = self.alerts.pop(self.idx)
        self.store.delete_intruder_alert(cur.get("id", ""))
        if self.idx >= len(self.alerts):
            self.idx = max(0, len(self.alerts) - 1)
        self._render_current()

    def _mark_seen_and_close(self) -> None:
        self.store.mark_all_intruders_seen()
        try:
            self.win.grab_release()
        except Exception:
            pass
        try:
            self.win.destroy()
        except Exception:
            pass


class LockPromptDialog:
    """Topmost unlock prompt with full-screen ShieldOverlay & Win32 OS focus locking."""

    def __init__(
        self,
        parent: tk.Misc,
        store: ConfigStore,
        title_label: str,
        subtitle: str,
        rate_key: str,
        verify_password_fn: Callable[[str], bool],
        allow_face_id: bool = True,
        auto_start_camera: bool = False,
        on_reset_password: Optional[Callable[[str], None]] = None,
        on_done: Optional[Callable[[Optional[str]], None]] = None,
        use_shield: bool = True,
        target_kind: str = "app",
    ):
        self.parent = parent
        self.store = store
        self.title_label = title_label
        self.target_kind = target_kind
        self.rate_key = rate_key
        self.verify_password_fn = verify_password_fn
        self.on_reset_password = on_reset_password
        self.on_done = on_done
        self.result: Optional[str] = None
        self._closed = False
        self._show_pw = False

        ok_models, _ = models_available()
        self.face_available = allow_face_id and store.has_face_enrolled and ok_models

        self._cam_stop = threading.Event()
        self._cam_thread: Optional[threading.Thread] = None
        self._cam_queue: queue.Queue = queue.Queue(maxsize=4)
        self._photo_ref = None

        self._shield = None  # Never block desktop with a full-screen overlay window

        self.win = tk.Toplevel(parent)
        self.win.title("AppLock Guard")
        self.win.configure(bg=BG)
        self.win.resizable(False, False)
        self.win.attributes("-topmost", True)
        self.win.protocol("WM_DELETE_WINDOW", self._cancel)
        self.win.bind("<Escape>", lambda _e: self._cancel())

        card = tk.Frame(self.win, bg=SURFACE, highlightthickness=1, highlightbackground=BORDER)
        card.pack(fill="both", expand=True, padx=16, pady=16)

        # Bottom button bar packed FIRST so Unlock/Cancel NEVER disappear!
        btn_row = tk.Frame(card, bg=SURFACE)
        btn_row.pack(side="bottom", fill="x", padx=28, pady=(6, 16))
        _btn(btn_row, "Cancel", self._cancel, bg=SURFACE_ALT, hover="#283548").pack(side="left", expand=True, fill="x", padx=(0, 6))
        _btn(btn_row, "Unlock", self._try_password, bg=SUCCESS, hover="#059669", bold=True).pack(side="right", expand=True, fill="x", padx=(6, 0))

        # Header
        tk.Label(card, text="LOCKED", bg=SURFACE, fg=ACCENT, font=(FONT, 9, "bold")).pack(pady=(16, 2))
        tk.Label(card, text=title_label, bg=SURFACE, fg=TEXT, font=(FONT, 15, "bold"), wraplength=380).pack(padx=16)
        tk.Label(card, text=subtitle, bg=SURFACE, fg=TEXT_MUTED, font=(FONT, 9), wraplength=370).pack(pady=(4, 10), padx=16)

        # Strict Camera Face ID area
        if self.face_available:
            self._cam_frame = tk.Frame(card, bg="#0a0e17", width=320, height=190, highlightthickness=1, highlightbackground=BORDER)
            self._cam_frame.pack(pady=(0, 6))
            self._cam_frame.pack_propagate(False)
            self._cam_label = tk.Label(
                self._cam_frame,
                text="Camera Face ID Ready\n(No Windows Hello PIN)",
                bg="#0a0e17",
                fg=TEXT_MUTED,
                font=(FONT, 9),
                justify="center",
            )
            self._cam_label.pack(fill="both", expand=True)

            self._cam_status = tk.Label(card, text="Use Camera Face ID or type password below", bg=SURFACE, fg=TEXT_MUTED, font=(FONT, 9))
            self._cam_status.pack(pady=(0, 6))

            self._face_btn = _btn(
                card,
                "Unlock with Camera Face ID",
                self._toggle_camera,
                bg=ACCENT,
                hover=ACCENT_HOVER,
                bold=True,
                pady=7,
            )
            self._face_btn.pack(fill="x", padx=28, pady=(0, 10))
        else:
            self._cam_label = None
            self._cam_status = None
            self._face_btn = None

        # Password field
        pw_hdr = tk.Frame(card, bg=SURFACE)
        pw_hdr.pack(fill="x", padx=28)
        tk.Label(pw_hdr, text="Password", bg=SURFACE, fg=TEXT_MUTED, font=(FONT, 9)).pack(side="left")
        self._eye_btn = tk.Label(pw_hdr, text="Show", bg=SURFACE, fg=ACCENT, font=(FONT, 8, "bold"), cursor="hand2")
        self._eye_btn.pack(side="right")
        self._eye_btn.bind("<Button-1>", lambda _e: self._toggle_pw_visibility())

        self._pw_entry = _entry(card, show="•", width=32)
        self._pw_entry.pack(fill="x", padx=28, pady=(4, 6), ipady=7)

        if self.on_reset_password is not None and self.store.has_security_question:
            forgot = tk.Label(
                card,
                text="Forgot password? Reset via Security Question",
                bg=SURFACE,
                fg=ACCENT,
                font=(FONT, 8, "underline"),
                cursor="hand2",
            )
            forgot.pack(anchor="e", padx=28, pady=(0, 4))
            forgot.bind("<Button-1>", lambda _e: self._open_reset())

        self._err_label = tk.Label(card, text="", bg=SURFACE, fg=DANGER, font=(FONT, 9), wraplength=360)
        self._err_label.pack(pady=(0, 4))

        _bind_submit(self.win, self._try_password, (self._pw_entry,))
        if self.face_available and auto_start_camera:
            self._start_camera()
        _autosize_and_center(self.win, 450, 320)

        # Bring to front & focus entry cleanly (no repeated focus-steal timer loops)
        self.win.after(20, self._focus_prompt)
        self.win.after(25, self._poll_camera_queue)
        self.win.after(250, self._refresh_cooldown)

    def _focus_prompt(self) -> None:
        if self._closed:
            return
        _force_foreground_focus(self.win, self._pw_entry)

    def _open_reset(self) -> None:
        if self._closed or self.on_reset_password is None:
            return
        self._stop_camera()
        dlg = ResetPasswordDialog(self.win, self.store, self.title_label, self.on_reset_password)
        if dlg.reset_done:
            self.store.log_event("password_reset", "security", self.title_label, "security_question")
            self._finish("security_reset")
        else:
            self._focus_prompt()

    def _toggle_pw_visibility(self) -> None:
        self._show_pw = not self._show_pw
        self._pw_entry.config(show="" if self._show_pw else "•")
        self._eye_btn.config(text="Hide" if self._show_pw else "Show")

    def _refresh_cooldown(self) -> None:
        if self._closed:
            return
        rem = self.store.check_cooldown(self.rate_key)
        if rem > 0.1:
            self._err_label.config(text=f"Too many failed attempts. Wait {int(rem) + 1}s...")
        self.win.after(300, self._refresh_cooldown)

    def _try_password(self) -> None:
        if self._closed:
            return
        rem = self.store.check_cooldown(self.rate_key)
        if rem > 0.1:
            self._err_label.config(text=f"Locked out briefly. Wait {int(rem) + 1}s.")
            return
        pw = self._pw_entry.get()
        if not pw:
            self._err_label.config(text="Enter password or use Camera Face ID.")
            return
        if self.verify_password_fn(pw):
            self.store.record_auth_result(self.rate_key, True)
            self._finish("password")
        else:
            cooldown = self.store.record_auth_result(self.rate_key, False)
            self._pw_entry.delete(0, "end")
            if cooldown > 0:
                self._err_label.config(text=f"Incorrect password. Wait {int(cooldown)}s before retrying.")
            else:
                self._err_label.config(text="Incorrect password. Try again.")

    def _toggle_camera(self) -> None:
        if self._cam_thread and self._cam_thread.is_alive():
            self._stop_camera()
            if self._face_btn:
                self._face_btn.config(text="Unlock with Camera Face ID", bg=ACCENT)
            if self._cam_status:
                self._cam_status.config(text="Camera stopped", fg=TEXT_MUTED)
        else:
            self._start_camera()

    def _start_camera(self) -> None:
        if not self.face_available or self._closed:
            return
        if self._cam_thread and self._cam_thread.is_alive():
            return
        self._cam_stop.clear()
        if self._face_btn:
            self._face_btn.config(text="Stop Camera", bg=SURFACE_ALT)
        if self._cam_status:
            self._cam_status.config(text="Opening camera...", fg=WARNING)
        self._cam_thread = threading.Thread(target=self._camera_worker, daemon=True)
        self._cam_thread.start()

    def _stop_camera(self) -> None:
        self._cam_stop.set()

    def _camera_worker(self) -> None:
        cam_idx = int(self.store.get_setting("camera_index", 0))
        threshold = float(self.store.get_setting("face_threshold", 0.42))
        require_live = bool(self.store.get_setting("require_liveness", True))
        live_mode = str(self.store.get_setting("liveness_mode", "motion")) if require_live else "off"
        gallery = self.store.get_face_embeddings()

        # Load/fetch cached FaceEngine while opening camera fast!
        engine_holder: list = []
        engine_err: list = []

        def _load_eng():
            try:
                engine_holder.append(get_face_engine())
            except Exception as exc:
                engine_err.append(str(exc))

        t_eng = threading.Thread(target=_load_eng, daemon=True)
        t_eng.start()

        with _CAMERA_LOCK:
            if self._cam_stop.is_set():
                return
            cap, first_frame = open_camera_with_frame(cam_idx)
            if cap is None and cam_idx != 0:
                cap, first_frame = open_camera_with_frame(0)
            if cap is None:
                self._push_cam(("error", "Could not access camera. Check permissions or use password."))
                return

            if first_frame is not None:
                self._push_cam(("frame", first_frame, None, "Scanning face...", 0.0, False))

            t_eng.join(timeout=5.0)
            if engine_err or not engine_holder:
                cap.release()
                self._push_cam(("error", engine_err[0] if engine_err else "Face engine load failed"))
                return
            engine = engine_holder[0]

            tracker = LivenessTracker(mode=live_mode)
            start = time.monotonic()
            pending_frame = first_frame
            intruder_enabled = bool(self.store.get_setting("intruder_capture_enabled", True))
            intruder_delay = max(2.0, float(self.store.get_setting("intruder_delay_seconds", 5.0)))
            intruder_saved = False
            open_shutter_streak = 0
            open_shutter_since: Optional[float] = None
            best_intruder_frame: Optional[np.ndarray] = None
            best_intruder_score: float = -1.0
            best_face_detected = False
            try:
                while not self._cam_stop.is_set() and (time.monotonic() - start) < 35.0:
                    if pending_frame is not None:
                        frame = pending_frame
                        pending_frame = None
                    else:
                        ok, frame = cap.read()
                        if not ok or frame is None:
                            time.sleep(0.02)
                            continue
                    obs = engine.observe(frame, compute_embedding=True)
                    is_match, sim = (False, 0.0)
                    if obs.detected and obs.embedding is not None:
                        is_match, sim = engine.match_embeddings(obs.embedding, gallery, threshold=threshold)
                    verified, msg = tracker.update(frame, obs, is_match)
                    self._push_cam(("frame", frame, obs, msg, sim, is_match))
                    if verified:
                        self._push_cam(("verified",))
                        return

                    # 5s open-shutter timer: only starts AFTER shutter is genuinely open, skipping 0.6s warmup!
                    if intruder_enabled and not intruder_saved:
                        now_t = time.monotonic()
                        if is_camera_shutter_open(frame):
                            open_shutter_streak += 1
                            if open_shutter_streak >= 3:
                                if open_shutter_since is None:
                                    open_shutter_since = now_t
                                elapsed_open = now_t - open_shutter_since
                                # Skip initial 0.6s auto-exposure/white-balance warmup frames
                                if elapsed_open >= 0.6:
                                    qscore = frame_quality_score(frame, obs)
                                    if qscore > best_intruder_score:
                                        best_intruder_score = qscore
                                        best_intruder_frame = frame.copy()
                                        best_face_detected = bool(obs.detected)

                                if elapsed_open >= intruder_delay and best_intruder_frame is not None:
                                    try:
                                        ok_enc, buf = cv2.imencode(
                                            ".jpg", best_intruder_frame, [int(cv2.IMWRITE_JPEG_QUALITY), 90]
                                        )
                                        if ok_enc:
                                            self.store.save_intruder_capture(
                                                buf.tobytes(),
                                                self.title_label,
                                                self.target_kind,
                                                best_face_detected,
                                            )
                                            self.store.log_event(
                                                "intruder_captured",
                                                self.target_kind,
                                                self.title_label,
                                                "face" if best_face_detected else "camera_open",
                                            )
                                    except Exception:
                                        pass
                                    intruder_saved = True
                        else:
                            # Shutter closed / covered -> reset 5s timer!
                            open_shutter_streak = 0
                            open_shutter_since = None
                            best_intruder_frame = None
                            best_intruder_score = -1.0
                            best_face_detected = False

                    time.sleep(0.015)
                if not self._cam_stop.is_set():
                    self._push_cam(("timeout", "Camera scan timed out. Try again or enter password."))
            finally:
                try:
                    cap.release()
                except Exception:
                    pass
                try:
                    if first_frame is not None:
                        first_frame.fill(0)
                    if best_intruder_frame is not None:
                        best_intruder_frame.fill(0)
                except Exception:
                    pass
                first_frame = None
                best_intruder_frame = None

    def _push_cam(self, item: tuple) -> None:
        try:
            while self._cam_queue.full():
                self._cam_queue.get_nowait()
            self._cam_queue.put_nowait(item)
        except Exception:
            pass

    def _poll_camera_queue(self) -> None:
        if self._closed:
            return
        try:
            while True:
                item = self._cam_queue.get_nowait()
                kind = item[0]
                if kind == "frame" and self._cam_label is not None:
                    _, frame, obs, msg, sim, is_match = item
                    photo = _draw_frame_to_photo(frame, obs, 320, 190)
                    self._photo_ref = photo
                    self._cam_label.config(image=photo, text="")
                    color = SUCCESS if is_match else TEXT_MUTED
                    if self._cam_status:
                        self._cam_status.config(text=msg, fg=color)
                elif kind == "verified":
                    self.store.record_auth_result(self.rate_key, True)
                    self._finish("face_id")
                    return
                elif kind == "error":
                    if self._cam_status:
                        self._cam_status.config(text=item[1], fg=DANGER)
                    if self._face_btn:
                        self._face_btn.config(text="Retry Camera Face ID", bg=ACCENT)
                elif kind == "timeout":
                    if self._cam_status:
                        self._cam_status.config(text=item[1], fg=WARNING)
                    if self._face_btn:
                        self._face_btn.config(text="Retry Camera Face ID", bg=ACCENT)
        except queue.Empty:
            pass
        self.win.after(25, self._poll_camera_queue)

    def _cancel(self) -> None:
        self._finish(None)

    def _finish(self, method: Optional[str]) -> None:
        if self._closed:
            return
        self._closed = True
        self.result = method
        self._stop_camera()
        # Hide & release grab IMMEDIATELY so the lock window never lingers on screen!
        try:
            self.win.grab_release()
        except Exception:
            pass
        try:
            self.win.withdraw()
        except Exception:
            pass
        if self._shield is not None:
            self._shield.close()
        try:
            self.win.update_idletasks()
        except Exception:
            pass
        try:
            self.win.destroy()
        except Exception:
            pass
        if self.on_done:
            self.on_done(method)

    def wait_modal(self) -> Optional[str]:
        self.win.grab_set()
        self.parent.wait_window(self.win)
        return self.result


# ---------------------------------------------------------------------------
# Face ID Enrollment Dialog (with ALWAYS-VISIBLE Capture Button + Enter/Space)
# ---------------------------------------------------------------------------

_ENROLL_PROMPTS = [
    "Look straight at the camera",
    "Turn your head slightly LEFT",
    "Turn your head slightly RIGHT",
    "Tilt your head slightly UP",
    "Tilt your head slightly DOWN",
    "Natural straight look (final)",
]


class FaceEnrollDialog:
    """Captures 6 live face embeddings and stores them encrypted (NO photos saved)."""

    def __init__(self, parent: tk.Misc, store: ConfigStore):
        self.parent = parent
        self.store = store
        self.saved = False
        self._stop = threading.Event()
        self._q: queue.Queue = queue.Queue(maxsize=4)
        self._embeddings: list[list[float]] = []
        self._capture_requested = False
        self._photo_ref = None
        self._closed = False

        self.win = tk.Toplevel(parent)
        self.win.title("Enroll Camera Face ID")
        self.win.configure(bg=BG)
        self.win.resizable(False, False)
        self.win.attributes("-topmost", True)
        self.win.protocol("WM_DELETE_WINDOW", self._close)

        card = tk.Frame(self.win, bg=SURFACE, highlightthickness=1, highlightbackground=BORDER)
        card.pack(fill="both", expand=True, padx=16, pady=16)

        # Bottom action bar packed FIRST so Capture button is ALWAYS visible!
        row = tk.Frame(card, bg=SURFACE)
        row.pack(side="bottom", fill="x", padx=24, pady=(8, 16))
        _btn(row, "Cancel", self._close, bg=SURFACE_ALT, hover="#283548").pack(side="left", padx=(0, 8))
        self._cap_btn = _btn(
            row,
            f"Capture Sample (1/{len(_ENROLL_PROMPTS)})  [Enter / Space]",
            self._request_capture,
            bg=ACCENT,
            hover=ACCENT_HOVER,
            bold=True,
            pady=9,
        )
        self._cap_btn.pack(side="right", expand=True, fill="x")

        tk.Label(card, text="Enroll Local Camera Face ID", bg=SURFACE, fg=TEXT, font=(FONT, 14, "bold")).pack(pady=(14, 2))
        tk.Label(
            card,
            text="Only encrypted math vectors are stored — zero photos are saved.\nStrictly camera Face ID (never Windows Hello PIN).",
            bg=SURFACE,
            fg=TEXT_MUTED,
            font=(FONT, 8),
            justify="center",
        ).pack(pady=(0, 8))

        cam_row = tk.Frame(card, bg=SURFACE)
        cam_row.pack(pady=(0, 6))
        tk.Label(cam_row, text="Camera:", bg=SURFACE, fg=TEXT_MUTED, font=(FONT, 9)).pack(side="left", padx=(0, 6))
        self._cam_var = tk.StringVar(value=str(store.get_setting("camera_index", 0)))
        self._cam_menu = ttk.Combobox(cam_row, textvariable=self._cam_var, values=["0", "1", "2"], width=6, state="readonly")
        self._cam_menu.pack(side="left")
        self._cam_menu.bind("<<ComboboxSelected>>", lambda _e: self._restart_camera())
        # Populate available cameras asynchronously so dialog opens instantaneously!
        threading.Thread(target=self._probe_cameras_async, daemon=True).start()

        self._preview_box = tk.Frame(card, bg="#0a0e17", width=360, height=220, highlightthickness=1, highlightbackground=BORDER)
        self._preview_box.pack(pady=(4, 8))
        self._preview_box.pack_propagate(False)
        self._preview = tk.Label(self._preview_box, text="Starting camera...", bg="#0a0e17", fg=TEXT_MUTED, font=(FONT, 9))
        self._preview.pack(fill="both", expand=True)

        self._step_lbl = tk.Label(card, text=f"Step 1/{len(_ENROLL_PROMPTS)}: {_ENROLL_PROMPTS[0]}", bg=SURFACE, fg=ACCENT, font=(FONT, 10, "bold"))
        self._step_lbl.pack(pady=(2, 2))
        self._status_lbl = tk.Label(card, text="Center your face, then click Capture (or press Enter / Space).", bg=SURFACE, fg=TEXT_MUTED, font=(FONT, 9))
        self._status_lbl.pack(pady=(0, 4))

        self.win.bind("<Return>", lambda _e: self._request_capture())
        self.win.bind("<KP_Enter>", lambda _e: self._request_capture())
        self.win.bind("<space>", lambda _e: self._request_capture())
        self.win.bind("<Escape>", lambda _e: self._close())

        _autosize_and_center(self.win, 480, 460)
        self.win.after(40, lambda: _force_foreground_focus(self.win))

        self._thread: Optional[threading.Thread] = None
        self._start_camera()
        self.win.after(40, self._poll)

    def _request_capture(self) -> None:
        self._capture_requested = True

    def _probe_cameras_async(self) -> None:
        cams = [str(i) for i in list_cameras(3)] or ["0"]
        if not self._closed:
            try:
                self.win.after(0, lambda: self._cam_menu.config(values=cams))
            except Exception:
                pass

    def _restart_camera(self) -> None:
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self.win.after(200, self._start_camera)
        else:
            self._start_camera()

    def _start_camera(self) -> None:
        self._stop.clear()
        cam_idx = int(self._cam_var.get())
        self.store.update_settings({"camera_index": cam_idx})
        self._thread = threading.Thread(target=self._worker, args=(cam_idx,), daemon=True)
        self._thread.start()

    def _worker(self, cam_idx: int) -> None:
        try:
            engine = get_face_engine()
        except Exception as exc:
            self._q.put(("error", str(exc)))
            return
        cap = open_camera(cam_idx)
        if cap is None:
            self._q.put(("error", f"Could not open Camera {cam_idx}."))
            return
        try:
            while not self._stop.is_set():
                ok, frame = cap.read()
                if not ok or frame is None:
                    time.sleep(0.03)
                    continue
                obs = engine.observe(frame, compute_embedding=self._capture_requested)
                captured = False
                if self._capture_requested:
                    self._capture_requested = False
                    if obs.detected and obs.face_count == 1 and obs.embedding is not None:
                        self._q.put(("sample", obs.embedding.tolist()))
                        captured = True
                    else:
                        msg = "Only 1 clear face should be visible — try again." if obs.face_count > 1 else "No clear face detected — move closer/brighter."
                        self._q.put(("warn", msg))
                if not captured:
                    try:
                        while self._q.full():
                            self._q.get_nowait()
                        self._q.put_nowait(("frame", frame, obs))
                    except Exception:
                        pass
                time.sleep(0.035)
        finally:
            cap.release()

    def _poll(self) -> None:
        if self._closed:
            return
        try:
            while True:
                item = self._q.get_nowait()
                kind = item[0]
                if kind == "frame":
                    _, frame, obs = item
                    photo = _draw_frame_to_photo(frame, obs, 360, 220)
                    self._photo_ref = photo
                    self._preview.config(image=photo, text="")
                elif kind == "sample":
                    self._embeddings.append(item[1])
                    idx = len(self._embeddings)
                    if idx >= len(_ENROLL_PROMPTS):
                        self.store.set_face_embeddings(self._embeddings)
                        self.store.log_event("face_enrolled", "system", f"{idx} samples", "camera")
                        self.saved = True
                        messagebox.showinfo("Face ID Enrolled", "Your camera Face ID is ready!\nNo photos were saved — only encrypted embeddings.", parent=self.win)
                        self._close()
                        return
                    self._step_lbl.config(text=f"Step {idx + 1}/{len(_ENROLL_PROMPTS)}: {_ENROLL_PROMPTS[idx]}")
                    self._status_lbl.config(text=f"Sample {idx} captured!", fg=SUCCESS)
                    self._cap_btn.config(text=f"Capture Sample ({idx + 1}/{len(_ENROLL_PROMPTS)})  [Enter / Space]")
                elif kind == "warn":
                    self._status_lbl.config(text=item[1], fg=WARNING)
                elif kind == "error":
                    self._status_lbl.config(text=item[1], fg=DANGER)
        except queue.Empty:
            pass
        self.win.after(35, self._poll)

    def _close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._stop.set()
        try:
            self.win.destroy()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Rule Edit Dialog (Dedicated Password per Profile/App)
# ---------------------------------------------------------------------------

class RuleEditDialog:
    def __init__(
        self,
        parent: tk.Misc,
        title: str,
        display_name: str,
        is_existing: bool = False,
        allow_face_id: bool = True,
        allow_master_fallback: bool = False,
        enabled: bool = True,
    ):
        self.result: Optional[dict] = None
        self.win = tk.Toplevel(parent)
        self.win.title(title)
        self.win.configure(bg=BG)
        self.win.resizable(False, False)
        self.win.attributes("-topmost", True)

        card = tk.Frame(self.win, bg=SURFACE, highlightthickness=1, highlightbackground=BORDER)
        card.pack(fill="both", expand=True, padx=14, pady=14)

        row = tk.Frame(card, bg=SURFACE)
        row.pack(side="bottom", fill="x", padx=24, pady=(8, 16))
        _btn(row, "Cancel", self.win.destroy, bg=SURFACE_ALT, hover="#283548").pack(side="left", expand=True, fill="x", padx=(0, 6))
        _btn(row, "Save Lock", lambda: self._save(is_existing), bg=SUCCESS, hover="#059669", bold=True).pack(side="right", expand=True, fill="x", padx=(6, 0))

        tk.Label(card, text=title, bg=SURFACE, fg=TEXT, font=(FONT, 13, "bold")).pack(pady=(14, 2))
        tk.Label(card, text=display_name, bg=SURFACE, fg=ACCENT, font=(FONT, 10, "bold"), wraplength=360).pack(pady=(0, 12))

        lbl = "New Password (leave blank to keep current):" if is_existing else "Dedicated Password:"
        tk.Label(card, text=lbl, bg=SURFACE, fg=TEXT_MUTED, font=(FONT, 9)).pack(anchor="w", padx=24)
        self._pw1 = _entry(card, show="•")
        self._pw1.pack(fill="x", padx=24, pady=(4, 10), ipady=6)

        tk.Label(card, text="Confirm Password:", bg=SURFACE, fg=TEXT_MUTED, font=(FONT, 9)).pack(anchor="w", padx=24)
        self._pw2 = _entry(card, show="•")
        self._pw2.pack(fill="x", padx=24, pady=(4, 10), ipady=6)

        self._face_var = tk.BooleanVar(value=allow_face_id)
        self._master_var = tk.BooleanVar(value=allow_master_fallback)
        self._enabled_var = tk.BooleanVar(value=enabled)

        for var, text in (
            (self._face_var, "Allow strict Camera Face ID unlock (no Hello PIN)"),
            (self._master_var, "Also allow Master Password as backup"),
            (self._enabled_var, "Lock enabled"),
        ):
            tk.Checkbutton(
                card,
                text=text,
                variable=var,
                bg=SURFACE,
                fg=TEXT,
                selectcolor=SURFACE_ALT,
                activebackground=SURFACE,
                activeforeground=TEXT,
                font=(FONT, 9),
            ).pack(anchor="w", padx=22, pady=1)

        self._err = tk.Label(card, text="", bg=SURFACE, fg=DANGER, font=(FONT, 9))
        self._err.pack(pady=(6, 4))

        _bind_submit(self.win, lambda: self._save(is_existing), (self._pw1, self._pw2))
        _autosize_and_center(self.win, 430, 340)
        self.win.after(40, lambda: _force_foreground_focus(self.win, self._pw1))
        self.win.grab_set()
        parent.wait_window(self.win)

    def _save(self, is_existing: bool) -> None:
        p1 = self._pw1.get()
        p2 = self._pw2.get()
        if not is_existing and not p1:
            self._err.config(text="Please enter a password for this lock.")
            return
        if p1 and len(p1) < 4:
            self._err.config(text="Password must be at least 4 characters.")
            return
        if p1 != p2:
            self._err.config(text="Passwords do not match.")
            return
        self.result = {
            "password": p1 or None,
            "allow_face_id": bool(self._face_var.get()),
            "allow_master_fallback": bool(self._master_var.get()),
            "enabled": bool(self._enabled_var.get()),
        }
        self.win.destroy()


# ---------------------------------------------------------------------------
# First-Run Setup Wizard (Master Password + Security Question + Face ID)
# ---------------------------------------------------------------------------

class FirstRunWizard:
    def __init__(self, parent: tk.Misc, store: ConfigStore):
        self.store = store
        self.completed = False
        self.win = tk.Toplevel(parent)
        self.win.title("AppLock Guard — Initial Setup")
        self.win.configure(bg=BG)
        self.win.resizable(False, False)
        self.win.attributes("-topmost", True)

        card = tk.Frame(self.win, bg=SURFACE, highlightthickness=1, highlightbackground=BORDER)
        card.pack(fill="both", expand=True, padx=16, pady=16)

        # Bottom submit button packed FIRST so it is ALWAYS visible!
        brow = tk.Frame(card, bg=SURFACE)
        brow.pack(side="bottom", fill="x", padx=28, pady=(8, 16))
        _btn(brow, "Complete Setup", self._submit, bg=ACCENT, hover=ACCENT_HOVER, bold=True, pady=10).pack(fill="x")

        tk.Label(card, text="Welcome to AppLock Guard", bg=SURFACE, fg=TEXT, font=(FONT, 15, "bold")).pack(pady=(16, 4))
        tk.Label(
            card,
            text="Lock Windows apps & individual Chrome profiles with separate passwords\nor strict local Camera Face ID (never Windows Hello PIN).",
            bg=SURFACE,
            fg=TEXT_MUTED,
            font=(FONT, 9),
            justify="center",
        ).pack(pady=(0, 12), padx=16)

        tk.Label(card, text="1. Master Password (protects AppLock & Exit):", bg=SURFACE, fg=TEXT_MUTED, font=(FONT, 9)).pack(anchor="w", padx=28)
        self._pw1 = _entry(card, show="•")
        self._pw1.pack(fill="x", padx=28, pady=(3, 8), ipady=6)

        tk.Label(card, text="Confirm Master Password:", bg=SURFACE, fg=TEXT_MUTED, font=(FONT, 9)).pack(anchor="w", padx=28)
        self._pw2 = _entry(card, show="•")
        self._pw2.pack(fill="x", padx=28, pady=(3, 10), ipady=6)

        tk.Label(card, text="2. Security Reset Question (for password recovery):", bg=SURFACE, fg=TEXT_MUTED, font=(FONT, 9)).pack(anchor="w", padx=28)
        self._q_var = tk.StringVar(value=DEFAULT_SECURITY_QUESTIONS[0])
        self._q_box = ttk.Combobox(card, textvariable=self._q_var, values=DEFAULT_SECURITY_QUESTIONS, width=40)
        self._q_box.pack(fill="x", padx=28, pady=(3, 8))

        tk.Label(card, text="Security Answer (case-insensitive, encrypted):", bg=SURFACE, fg=TEXT_MUTED, font=(FONT, 9)).pack(anchor="w", padx=28)
        self._ans = _entry(card, show="•")
        self._ans.pack(fill="x", padx=28, pady=(3, 8), ipady=6)

        self._enroll_var = tk.BooleanVar(value=True)
        tk.Checkbutton(
            card,
            text="Enroll Camera Face ID right after setup",
            variable=self._enroll_var,
            bg=SURFACE,
            fg=TEXT,
            selectcolor=SURFACE_ALT,
            activebackground=SURFACE,
            activeforeground=TEXT,
            font=(FONT, 9),
        ).pack(anchor="w", padx=26, pady=(2, 4))

        self._err = tk.Label(card, text="", bg=SURFACE, fg=DANGER, font=(FONT, 9))
        self._err.pack(pady=(2, 2))

        _bind_submit(self.win, self._submit, (self._pw1, self._pw2, self._q_box, self._ans))
        _autosize_and_center(self.win, 480, 460)
        self.win.after(40, lambda: _force_foreground_focus(self.win, self._pw1))
        self.win.grab_set()
        parent.wait_window(self.win)

    def _submit(self) -> None:
        p1 = self._pw1.get()
        p2 = self._pw2.get()
        q = self._q_var.get().strip()
        ans = self._ans.get()
        if len(p1) < 4:
            self._err.config(text="Master password must be at least 4 characters.")
            return
        if p1 != p2:
            self._err.config(text="Passwords do not match.")
            return
        if len(q) < 4:
            self._err.config(text="Enter a security reset question.")
            return
        if len(ans.strip()) < 2:
            self._err.config(text="Enter a security answer (at least 2 characters).")
            return

        self.store.set_master_password(p1)
        self.store.set_security_question(q, ans)
        self.store.log_event("initialized", "system", "Master password & security question set", "argon2id")
        self.completed = True
        want_enroll = bool(self._enroll_var.get())
        parent_win = self.win.master
        self.win.destroy()
        if want_enroll:
            ok, _ = models_available()
            if ok:
                dlg = FaceEnrollDialog(parent_win, self.store)
                parent_win.wait_window(dlg.win)


# ---------------------------------------------------------------------------
# Running App Picker Dialog
# ---------------------------------------------------------------------------

class RunningAppPicker:
    def __init__(self, parent: tk.Misc):
        self.selected: Optional[tuple[str, str]] = None
        self.win = tk.Toplevel(parent)
        self.win.title("Pick a Running App to Lock")
        self.win.configure(bg=BG)

        card = tk.Frame(self.win, bg=SURFACE, highlightthickness=1, highlightbackground=BORDER)
        card.pack(fill="both", expand=True, padx=12, pady=12)

        row = tk.Frame(card, bg=SURFACE)
        row.pack(side="bottom", fill="x", padx=14, pady=(8, 12))
        _btn(row, "Cancel", self.win.destroy, bg=SURFACE_ALT).pack(side="left")
        _btn(row, "Lock Selected App", self._choose, bg=ACCENT, hover=ACCENT_HOVER, bold=True).pack(side="right")

        tk.Label(card, text="Select an app currently running:", bg=SURFACE, fg=TEXT, font=(FONT, 11, "bold")).pack(anchor="w", padx=14, pady=(12, 8))

        cols = ("name", "path")
        self._tree = ttk.Treeview(card, columns=cols, show="headings", height=12)
        self._tree.heading("name", text="App")
        self._tree.heading("path", text="Executable Path")
        self._tree.column("name", width=150)
        self._tree.column("path", width=360)
        self._tree.pack(fill="both", expand=True, padx=14, pady=(0, 6))
        self._tree.bind("<Double-1>", lambda _e: self._choose())

        seen: dict[str, tuple[str, str]] = {}
        own = os.getpid()
        for p in psutil.process_iter(["pid", "name", "exe"]):
            try:
                if p.info["pid"] == own:
                    continue
                exe = p.info.get("exe") or ""
                name = p.info.get("name") or ""
                if not exe or name.lower() in PROTECTED_EXE_NAMES:
                    continue
                norm = normalize_exe_path(exe)
                if norm not in seen:
                    seen[norm] = (Path(exe).stem, exe)
            except Exception:
                continue

        for name, exe in sorted(seen.values(), key=lambda x: x[0].lower()):
            self._tree.insert("", "end", values=(name, exe))

        _bind_submit(self.win, self._choose, (self._tree,))
        _autosize_and_center(self.win, 560, 420)
        self.win.grab_set()
        parent.wait_window(self.win)

    def _choose(self) -> None:
        sel = self._tree.selection()
        if not sel:
            return
        vals = self._tree.item(sel[0], "values")
        self.selected = (str(vals[0]), str(vals[1]))
        self.win.destroy()


def _make_circular_avatar(avatar_path: str, label: str, size: int = 58, bg_hex: str = "#3b82f6") -> ImageTk.PhotoImage:
    """Load Chrome's profile picture into a crisp anti-aliased circle, or draw a clean initial monogram."""
    base = None
    if avatar_path and os.path.isfile(avatar_path):
        try:
            im = Image.open(avatar_path).convert("RGBA")
            im = im.resize((size, size), Image.Resampling.LANCZOS)
            base = im
        except Exception:
            base = None
    if base is None:
        base = Image.new("RGBA", (size, size), bg_hex)
        draw = ImageDraw.Draw(base)
        ch = (label.strip()[:1] or "U").upper()
        # Center a clean monogram character using default/scalable PIL font
        try:
            from PIL import ImageFont
            fnt = ImageFont.truetype("segoeuib.ttf", int(size * 0.44))
        except Exception:
            fnt = None
        bbox = draw.textbbox((0, 0), ch, font=fnt)
        tw, th = bbox[2] - bbox[0], bbox[3] - bbox[1]
        draw.text(((size - tw) / 2 - bbox[0], (size - th) / 2 - bbox[1]), ch, fill="#ffffff", font=fnt)

    mask = Image.new("L", (size * 2, size * 2), 0)
    ImageDraw.Draw(mask).ellipse((0, 0, size * 2 - 1, size * 2 - 1), fill=255)
    mask = mask.resize((size, size), Image.Resampling.LANCZOS)
    out = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    out.paste(base, (0, 0), mask)
    return ImageTk.PhotoImage(out)


class ChromeProfileGateDialog:
    """Chrome-style 'Who's using Chrome?' visual card grid with Guest mode, shown BEFORE Chrome executes."""

    _AVATAR_COLORS = ["#3b82f6", "#10b981", "#8b5cf6", "#f59e0b", "#ec4899", "#06b6d4", "#ef4444"]

    def __init__(
        self,
        parent: tk.Misc,
        store: ConfigStore,
        is_session_unlocked: Optional[Callable[[str, str], bool]] = None,
    ):
        self.store = store
        self.selected_profile_dir: Optional[str] = None
        self._avatar_refs: list[ImageTk.PhotoImage] = []

        self.win = tk.Toplevel(parent)
        self.win.title("Who's using Chrome? — AppLock Guard")
        self.win.configure(bg=BG)
        _apply_ttk_theme(self.win)
        self.win.bind("<Escape>", lambda _e: self.win.destroy())

        # Footer bar packed FIRST so Guest & Cancel are always visible
        footer = tk.Frame(self.win, bg=SURFACE, highlightthickness=1, highlightbackground=BORDER)
        footer.pack(side="bottom", fill="x")
        f_inner = tk.Frame(footer, bg=SURFACE)
        f_inner.pack(fill="x", padx=22, pady=12)

        guest_rule = store.get_chrome_rule("__guest__")
        guest_lbl = "Guest (Locked)" if (guest_rule and guest_rule.enabled) else "Guest Mode"
        _btn(f_inner, f"👤  {guest_lbl}", lambda: self._pick("__guest__"), bg=SURFACE_ALT, hover="#283548", bold=True).pack(side="left")
        _btn(f_inner, "Cancel", self.win.destroy, bg=SURFACE_ALT, hover="#283548").pack(side="right")

        # Header
        hdr = tk.Frame(self.win, bg=BG)
        hdr.pack(fill="x", padx=26, pady=(20, 12))
        tk.Label(hdr, text="Who's using Chrome?", bg=BG, fg=TEXT, font=(FONT, 19, "bold")).pack()
        tk.Label(
            hdr,
            text="Select a profile to launch — locked profiles verify Camera Face ID or Password before Chrome opens.",
            bg=BG,
            fg=TEXT_MUTED,
            font=(FONT, 9),
        ).pack(pady=(4, 0))

        # Scrollable grid area
        body = tk.Frame(self.win, bg=BG)
        body.pack(fill="both", expand=True, padx=18, pady=(4, 10))
        canvas = tk.Canvas(body, bg=BG, highlightthickness=0, bd=0)
        vbar = ttk.Scrollbar(body, orient="vertical", command=canvas.yview)
        grid_frame = tk.Frame(canvas, bg=BG)
        win_id = canvas.create_window((0, 0), window=grid_frame, anchor="nw")
        canvas.configure(yscrollcommand=vbar.set)
        vbar.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)

        grid_frame.bind("<Configure>", lambda _e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: canvas.itemconfig(win_id, width=e.width))
        canvas.bind_all("<MouseWheel>", lambda e: canvas.yview_scroll(int(-1 * (e.delta / 120)), "units") if canvas.winfo_exists() else None)

        rules = {r.key: r for r in store.list_chrome_rules()}
        profiles = discover_chrome_profiles()
        cols = 3
        for idx, p in enumerate(profiles):
            r = rules.get(p.profile_dir)
            is_locked = bool(r and r.enabled)
            is_open = bool(is_session_unlocked and is_session_unlocked("chrome", p.profile_dir))

            row_i, col_i = divmod(idx, cols)
            grid_frame.columnconfigure(col_i, weight=1, uniform="profcol")

            card = tk.Frame(
                grid_frame,
                bg=SURFACE,
                highlightthickness=1,
                highlightbackground=BORDER,
                cursor="hand2",
            )
            card.grid(row=row_i, column=col_i, padx=8, pady=8, sticky="nsew")

            photo = _make_circular_avatar(
                p.avatar_path,
                p.name or p.profile_dir,
                size=60,
                bg_hex=self._AVATAR_COLORS[idx % len(self._AVATAR_COLORS)],
            )
            self._avatar_refs.append(photo)

            av_lbl = tk.Label(card, image=photo, bg=SURFACE, cursor="hand2")
            av_lbl.pack(pady=(16, 8))

            name_lbl = tk.Label(card, text=p.name or p.profile_dir, bg=SURFACE, fg=TEXT, font=(FONT, 11, "bold"), wraplength=180, cursor="hand2")
            name_lbl.pack(padx=10)

            sub_txt = p.user_name or p.gaia_name or p.profile_dir
            sub_lbl = tk.Label(card, text=sub_txt, bg=SURFACE, fg=TEXT_MUTED, font=(FONT, 8), wraplength=180, cursor="hand2")
            sub_lbl.pack(padx=10, pady=(1, 8))

            if is_open:
                badge_txt, badge_bg, badge_fg = "OPEN", SUCCESS, TEXT
            elif is_locked:
                badge_txt, badge_bg, badge_fg = "LOCKED", ACCENT, TEXT
            else:
                badge_txt, badge_bg, badge_fg = "Unlocked", SURFACE_ALT, TEXT_MUTED

            badge = tk.Label(card, text=badge_txt, bg=badge_bg, fg=badge_fg, font=(FONT, 8, "bold"), padx=10, pady=2, cursor="hand2")
            badge.pack(pady=(0, 14))

            def _bind_card(widget, pdir=p.profile_dir, c=card, widgets=(card, av_lbl, name_lbl, sub_lbl)):
                widget.bind("<Button-1>", lambda _e: self._pick(pdir))
                widget.bind("<Enter>", lambda _e: (c.config(highlightbackground=ACCENT, bg="#1b2436"), [w.config(bg="#1b2436") for w in widgets[1:]]))
                widget.bind("<Leave>", lambda _e: (c.config(highlightbackground=BORDER, bg=SURFACE), [w.config(bg=SURFACE) for w in widgets[1:]]))

            for w in (card, av_lbl, name_lbl, sub_lbl, badge):
                _bind_card(w)

        _autosize_and_center(self.win, 760, 560)
        self.win.after(40, lambda: _force_foreground_focus(self.win))
        self.win.grab_set()
        parent.wait_window(self.win)

    def _pick(self, pdir: str) -> None:
        self.selected_profile_dir = pdir
        try:
            self.win.grab_release()
        except Exception:
            pass
        self.win.destroy()


class CameraPermissionDialog:
    """Two-stage Camera Privacy Gate:
    Stage 1: Authenticate via Camera Face ID or Master Password (Enter submits password; NO action buttons shown yet).
    Stage 2: After verification, reveals Allow / Deny / Deny Always and waits for explicit user choice.
    """

    def __init__(
        self,
        parent: tk.Misc,
        store: ConfigStore,
        app_name: str,
        app_detail: str,
        rate_key: str = "camera_perm",
        auto_start_camera: Optional[bool] = None,
    ):
        self.store = store
        self.app_name = app_name
        self.rate_key = rate_key
        self.decision: str = "deny"  # "deny" | "deny_always" | "allow_session"
        self.authenticated: bool = False
        self._closed = False
        self._cam_stop = threading.Event()
        self._cam_queue: queue.Queue = queue.Queue(maxsize=4)
        self._cam_thread: Optional[threading.Thread] = None
        self._photo_ref = None

        self.win = tk.Toplevel(parent)
        self.win.title("AppLock Guard — Camera Permission Request")
        self.win.configure(bg=BG)
        self.win.attributes("-topmost", True)
        self.win.resizable(False, False)

        hdr = tk.Frame(self.win, bg=SURFACE, highlightthickness=1, highlightbackground=WARNING)
        hdr.pack(fill="x", padx=18, pady=(16, 10))
        tk.Label(
            hdr,
            text="Camera Access Request",
            bg=SURFACE,
            fg=WARNING,
            font=(FONT, 14, "bold"),
        ).pack(anchor="w", padx=16, pady=(10, 2))
        tk.Label(
            hdr,
            text=f"'{app_name}' is trying to access your camera.",
            bg=SURFACE,
            fg=TEXT,
            font=(FONT, 10, "bold"),
        ).pack(anchor="w", padx=16)
        tk.Label(
            hdr,
            text=app_detail,
            bg=SURFACE,
            fg=TEXT_MUTED,
            font=(FONT, 8),
            wraplength=460,
            justify="left",
        ).pack(anchor="w", padx=16, pady=(2, 4))
        tk.Label(
            hdr,
            text="Privacy: AppLock camera frames stay strictly in RAM (never saved unencrypted or sent over network).",
            bg=SURFACE,
            fg=SUCCESS,
            font=(FONT, 8),
            wraplength=460,
            justify="left",
        ).pack(anchor="w", padx=16, pady=(0, 10))

        # --- Stage 1: Authentication Gate (NO Allow/Deny buttons shown yet!) ---
        self._auth_frame = tk.Frame(self.win, bg=SURFACE, highlightthickness=1, highlightbackground=BORDER)
        self._auth_frame.pack(fill="x", padx=18, pady=(0, 16))

        self._face_ok = self.store.has_face_enrolled and models_available()[0]
        self._cam_label = None
        self._cam_status = None
        if self._face_ok:
            cam_box = tk.Frame(self._auth_frame, bg="#0a0e17", width=320, height=190, highlightthickness=1, highlightbackground=BORDER)
            cam_box.pack(pady=(12, 6))
            cam_box.pack_propagate(False)
            self._cam_label = tk.Label(
                cam_box,
                text="Opening Camera Face ID...",
                bg="#0a0e17",
                fg=TEXT_MUTED,
                font=(FONT, 9),
                justify="center",
            )
            self._cam_label.pack(fill="both", expand=True)
            self._cam_status = tk.Label(
                self._auth_frame,
                text="Verifying owner with Face ID..." if bool(self.store.get_setting("auto_start_camera", True)) else "Enter Master Password to unlock options",
                bg=SURFACE,
                fg=TEXT_MUTED,
                font=(FONT, 9),
            )
            self._cam_status.pack(pady=(0, 6))

        tk.Label(
            self._auth_frame,
            text="Verify with Camera Face ID or Master Password first to choose Allow / Deny:",
            bg=SURFACE,
            fg=TEXT_MUTED,
            font=(FONT, 9),
            wraplength=460,
            justify="left",
        ).pack(anchor="w", padx=16, pady=(8, 4))

        self._pw_entry = _entry(self._auth_frame, show="•", width=36)
        self._pw_entry.pack(fill="x", padx=16, pady=(0, 6), ipady=7)
        self._pw_entry.bind("<Return>", lambda _e: self._verify_password())

        self._err = tk.Label(self._auth_frame, text="", bg=SURFACE, fg=DANGER, font=(FONT, 9), wraplength=460)
        self._err.pack(anchor="w", padx=16, pady=(0, 6))

        self._unlock_btn = _btn(self._auth_frame, "Unlock Options (Enter)", self._verify_password, bg=ACCENT, hover=ACCENT_HOVER, bold=True)
        self._unlock_btn.pack(fill="x", padx=16, pady=(0, 14))

        # --- Stage 2: Hidden until authenticated! ---
        self._action_frame = tk.Frame(self.win, bg=SURFACE, highlightthickness=1, highlightbackground=SUCCESS)
        self._verified_lbl = tk.Label(
            self._action_frame,
            text="",
            bg=SURFACE,
            fg=SUCCESS,
            font=(FONT, 10, "bold"),
        )
        self._verified_lbl.pack(anchor="w", padx=16, pady=(14, 4))
        tk.Label(
            self._action_frame,
            text=f"Choose what AppLock Guard should do for '{app_name}':",
            bg=SURFACE,
            fg=TEXT,
            font=(FONT, 9),
            wraplength=460,
            justify="left",
        ).pack(anchor="w", padx=16, pady=(0, 12))

        btns = tk.Frame(self._action_frame, bg=SURFACE)
        btns.pack(fill="x", padx=16, pady=(0, 16))
        self._allow_btn = _btn(btns, "Allow", lambda: self._choose("allow_session"), bg=SUCCESS, hover="#059669", bold=True)
        self._allow_btn.pack(side="left", padx=(0, 8))
        self._deny_btn = _btn(btns, "Deny", lambda: self._choose("deny"), bg=WARNING, fg="#0b1120", hover="#d97706", bold=True)
        self._deny_btn.pack(side="left", padx=(0, 8))
        self._deny_always_btn = _btn(btns, "Deny Always", lambda: self._choose("deny_always"), bg=DANGER, hover="#dc2626", bold=True)
        self._deny_always_btn.pack(side="right")

        self.win.protocol("WM_DELETE_WINDOW", lambda: self._choose("deny"))
        if auto_start_camera is None:
            auto_start_camera = bool(self.store.get_setting("auto_start_camera", True))
        if self._face_ok and auto_start_camera:
            self._start_camera()
        _autosize_and_center(self.win, 530, 500 if self._face_ok else 310)
        self.win.after(20, lambda: _force_foreground_focus(self.win, self._pw_entry))
        self.win.after(25, self._poll_cam)
        self.win.grab_set()
        parent.wait_window(self.win)

    def _start_camera(self) -> None:
        if self._closed or not self._face_ok or self.authenticated:
            return
        self._cam_stop.clear()
        self._cam_thread = threading.Thread(target=self._cam_worker, daemon=True)
        self._cam_thread.start()

    def _cam_worker(self) -> None:
        cam_idx = int(self.store.get_setting("camera_index", 0))
        threshold = float(self.store.get_setting("face_threshold", 0.42))
        require_live = bool(self.store.get_setting("require_liveness", True))
        live_mode = str(self.store.get_setting("liveness_mode", "motion")) if require_live else "off"
        gallery = self.store.get_face_embeddings()

        engine_holder: list = []
        engine_err: list = []

        def _load_eng():
            try:
                engine_holder.append(get_face_engine())
            except Exception as exc:
                engine_err.append(str(exc))

        t_eng = threading.Thread(target=_load_eng, daemon=True)
        t_eng.start()

        with _CAMERA_LOCK:
            if self._cam_stop.is_set():
                return
            cap, first_frame = None, None
            for attempt in range(3):
                if self._cam_stop.is_set():
                    return
                cap, first_frame = open_camera_with_frame(cam_idx)
                if cap is not None:
                    # Wait briefly if FrameServer just released a killed requester and emitted a dead black frame
                    for _ in range(4):
                        if first_frame is not None and float(first_frame.mean()) >= 2.0:
                            break
                        time.sleep(0.05)
                        ok_r, fr_r = cap.read()
                        if ok_r and fr_r is not None and fr_r.size > 0:
                            first_frame = fr_r
                    if first_frame is not None and float(first_frame.mean()) >= 2.0:
                        break
                    try:
                        cap.release()
                    except Exception:
                        pass
                    cap, first_frame = None, None
                if attempt < 2:
                    time.sleep(0.20)
            if cap is None:
                try:
                    self._cam_queue.put_nowait(("busy", "Camera held by requesting app — enter Master Password to unlock options."))
                except Exception:
                    pass
                return
            if first_frame is not None:
                try:
                    self._cam_queue.put_nowait(("frame", first_frame, None, "Scanning face..."))
                except Exception:
                    pass
            t_eng.join(timeout=5.0)
            if engine_err or not engine_holder:
                cap.release()
                try:
                    self._cam_queue.put_nowait(("busy", "Face engine unavailable — enter Master Password to unlock options."))
                except Exception:
                    pass
                return
            engine = engine_holder[0]
            tracker = LivenessTracker(mode=live_mode)
            start_ts = time.monotonic()
            try:
                frame = first_frame
                while not self._cam_stop.is_set() and (time.monotonic() - start_ts) < 15.0:
                    if frame is None:
                        ok, frame = cap.read()
                        if not ok or frame is None:
                            time.sleep(0.02)
                            continue
                    obs = engine.observe(frame, compute_embedding=True)
                    is_match, sim = (False, 0.0)
                    if obs.detected and obs.embedding is not None:
                        is_match, sim = engine.match_embeddings(obs.embedding, gallery, threshold=threshold)
                    verified, status = tracker.update(frame, obs, is_match)
                    try:
                        while self._cam_queue.full():
                            self._cam_queue.get_nowait()
                        self._cam_queue.put_nowait(("frame", frame, obs, status))
                    except Exception:
                        pass
                    frame = None
                    if verified:
                        try:
                            self._cam_queue.put_nowait(("verified", sim))
                        except Exception:
                            pass
                        return
                    time.sleep(0.015)
                if not self._cam_stop.is_set():
                    try:
                        self._cam_queue.put_nowait(("busy", "Face ID timed out — enter Master Password to unlock options."))
                    except Exception:
                        pass
            except Exception as exc:
                try:
                    self._cam_queue.put_nowait(("busy", f"Camera unavailable ({exc}) — enter Master Password."))
                except Exception:
                    pass
            finally:
                try:
                    cap.release()
                except Exception:
                    pass
                try:
                    if frame is not None:
                        frame.fill(0)
                    if first_frame is not None:
                        first_frame.fill(0)
                except Exception:
                    pass
                frame = None
                first_frame = None

    def _poll_cam(self) -> None:
        if self._closed or self.authenticated:
            return
        try:
            while True:
                item = self._cam_queue.get_nowait()
                kind = item[0]
                if kind == "frame" and self._cam_label is not None:
                    _, fr, obs, msg = item
                    photo = _draw_frame_to_photo(fr, obs, 320, 190)
                    self._photo_ref = photo
                    self._cam_label.config(image=photo, text="")
                    if self._cam_status:
                        self._cam_status.config(text=msg, fg=TEXT_MUTED)
                elif kind == "busy" and self._cam_status:
                    self._cam_status.config(text=item[1], fg=WARNING)
                elif kind == "verified":
                    self.store.record_auth_result(self.rate_key, True)
                    self._enter_decision_stage("Camera Face ID")
                    return
        except queue.Empty:
            pass
        self.win.after(25, self._poll_cam)

    def _verify_password(self) -> None:
        if self.authenticated or self._closed:
            return
        rem = self.store.check_cooldown(self.rate_key)
        if rem > 0.1:
            self._err.config(text=f"Too many failed attempts. Wait {int(rem) + 1}s...")
            return
        pw = self._pw_entry.get()
        if not pw:
            self._err.config(text="Enter Master Password or use Camera Face ID.")
            return
        if self.store.verify_master_password(pw):
            self.store.record_auth_result(self.rate_key, True)
            self._enter_decision_stage("Master Password")
        else:
            cooldown = self.store.record_auth_result(self.rate_key, False)
            self._pw_entry.delete(0, "end")
            self._err.config(
                text=f"Incorrect password. Wait {int(cooldown)}s..." if cooldown > 0 else "Incorrect password. Try again."
            )

    def _enter_decision_stage(self, verified_by: str) -> None:
        if self.authenticated or self._closed:
            return
        self.authenticated = True
        self._cam_stop.set()
        self._auth_frame.pack_forget()
        self._verified_lbl.config(text=f"Verified via {verified_by}")
        self._action_frame.pack(fill="x", padx=18, pady=(0, 18))
        _autosize_and_center(self.win, 530, 260)
        _force_foreground_focus(self.win, self._allow_btn)

    def _choose(self, decision: str) -> None:
        if not self.authenticated and decision != "deny":
            return
        self.decision = decision
        self._close()

    def _close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._cam_stop.set()
        try:
            self.win.grab_release()
        except Exception:
            pass
        try:
            self.win.destroy()
        except Exception:
            pass


class BreachAlertDialog:
    """High-priority security breach report shown immediately after OS lock/shutdown or unauthorized kill."""

    def __init__(self, parent: tk.Misc, store: ConfigStore, on_view_intruders: Optional[Callable[[], None]] = None):
        self.store = store
        self.on_view_intruders = on_view_intruders
        alerts = store.list_unseen_breach_alerts()
        self.win = tk.Toplevel(parent)
        self.win.title("AppLock Guard — CRITICAL SECURITY ALERT")
        self.win.configure(bg=BG)
        self.win.attributes("-topmost", True)
        self.win.resizable(False, False)

        hdr = tk.Frame(self.win, bg="#3b1018", highlightthickness=1, highlightbackground=DANGER)
        hdr.pack(fill="x", padx=18, pady=(18, 10))
        tk.Label(
            hdr,
            text="SECURITY BREACH ALERT",
            bg="#3b1018",
            fg="#fca5a5",
            font=(FONT, 14, "bold"),
        ).pack(anchor="w", padx=16, pady=(12, 2))
        tk.Label(
            hdr,
            text=f"{len(alerts)} serious break-in / tamper event(s) occurred while you were away:",
            bg="#3b1018",
            fg=TEXT,
            font=(FONT, 10),
        ).pack(anchor="w", padx=16, pady=(0, 12))

        body = tk.Frame(self.win, bg=SURFACE, highlightthickness=1, highlightbackground=BORDER)
        body.pack(fill="both", expand=True, padx=18, pady=(0, 12))
        for a in alerts[:6]:
            row = tk.Frame(body, bg=SURFACE_ALT, highlightthickness=1, highlightbackground=BORDER)
            row.pack(fill="x", padx=12, pady=5)
            tk.Label(
                row,
                text=f"[{a.get('severity', 'HIGH')}] {a.get('ts', '')} — {a.get('target', '')}",
                bg=SURFACE_ALT,
                fg=DANGER if a.get("severity") == "CRITICAL" else WARNING,
                font=(FONT, 9, "bold"),
            ).pack(anchor="w", padx=10, pady=(6, 1))
            tk.Label(
                row,
                text=f"Failed attempts: {a.get('fail_count', 0)}   |   Action: {a.get('action_taken', '')}",
                bg=SURFACE_ALT,
                fg=TEXT,
                font=(FONT, 9),
            ).pack(anchor="w", padx=10, pady=(0, 6))

        btns = tk.Frame(self.win, bg=BG)
        btns.pack(fill="x", padx=18, pady=(0, 18))
        if self.on_view_intruders and store.list_intruder_alerts():
            _btn(btns, "View Intruder Photos", self._view_intruders, bg=WARNING, fg="#0b1120", hover="#d97706", bold=True).pack(side="left")
        _btn(btns, "Acknowledge & Dismiss", self._dismiss, bg=ACCENT, hover=ACCENT_HOVER, bold=True).pack(side="right")

        self.win.protocol("WM_DELETE_WINDOW", self._dismiss)
        _autosize_and_center(self.win, 580, 380)
        self.win.after(40, lambda: _force_foreground_focus(self.win))

    def _view_intruders(self) -> None:
        self._dismiss()
        if self.on_view_intruders:
            self.on_view_intruders()

    def _dismiss(self) -> None:
        self.store.mark_breach_alerts_seen()
        try:
            self.win.destroy()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Main Dashboard Window
# ---------------------------------------------------------------------------

class DashboardWindow:
    def __init__(
        self,
        parent: tk.Misc,
        store: ConfigStore,
        app_entry: Path,
        guard_is_enabled: Callable[[], bool],
        is_session_unlocked: Callable[[str, str], bool],
        on_toggle_guard: Callable[[bool], None],
        on_lock_all: Callable[[], None],
        on_exit_app: Callable[[], None],
        on_hotkey_change: Optional[Callable[[str], bool]] = None,
        on_pause_hotkey_change: Optional[Callable[[str], bool]] = None,
        on_stealth_change: Optional[Callable[[bool], None]] = None,
        on_watchdog_change: Optional[Callable[[bool], None]] = None,
        on_runtime_deployed: Optional[Callable[[Path], None]] = None,
    ):
        self.parent = parent
        self.store = store
        self.app_entry = app_entry
        self.guard_is_enabled = guard_is_enabled
        self.is_session_unlocked = is_session_unlocked
        self.on_toggle_guard = on_toggle_guard
        self.on_lock_all = on_lock_all
        self.on_exit_app = on_exit_app
        self.on_hotkey_change = on_hotkey_change
        self.on_pause_hotkey_change = on_pause_hotkey_change
        self.on_stealth_change = on_stealth_change
        self.on_watchdog_change = on_watchdog_change
        self.on_runtime_deployed = on_runtime_deployed

        self._profiles: list[ChromeProfileInfo] = []

        self.win = tk.Toplevel(parent)
        self.win.title("AppLock Guard — Dashboard")
        self.win.configure(bg=BG)
        _apply_ttk_theme(self.win)
        _autosize_and_center(self.win, 960, 690)
        self.win.minsize(840, 580)

        self._build_header()

        nb = ttk.Notebook(self.win)
        nb.pack(fill="both", expand=True, padx=16, pady=(6, 14))

        self._tab_chrome = tk.Frame(nb, bg=BG)
        self._tab_apps = tk.Frame(nb, bg=BG)
        self._tab_face = tk.Frame(nb, bg=BG)
        self._tab_log = tk.Frame(nb, bg=BG)

        nb.add(self._tab_chrome, text="  Chrome Profiles  ")
        nb.add(self._tab_apps, text="  Apps  ")
        nb.add(self._tab_face, text="  Face ID & Security  ")
        nb.add(self._tab_log, text="  Activity Log  ")

        self._build_chrome_tab()
        self._build_apps_tab()
        self._build_face_tab()
        self._build_log_tab()

        self.refresh_all()
        self.win.after(20, lambda: bring_window_to_front(self.win, keep_topmost=False))

    def _build_header(self) -> None:
        hdr = tk.Frame(self.win, bg=SURFACE, highlightthickness=1, highlightbackground=BORDER)
        hdr.pack(fill="x", padx=16, pady=(14, 6))

        left = tk.Frame(hdr, bg=SURFACE)
        left.pack(side="left", padx=16, pady=12)
        tk.Label(left, text="AppLock Guard", bg=SURFACE, fg=TEXT, font=(FONT, 15, "bold")).pack(side="left")
        self._status_pill = tk.Label(left, text="ACTIVE", bg=SUCCESS, fg=TEXT, font=(FONT, 8, "bold"), padx=9, pady=2)
        self._status_pill.pack(side="left", padx=(10, 0))
        self._banner_lbl = tk.Label(left, text="", bg=SURFACE, fg=TEXT_MUTED, font=(FONT, 9))
        self._banner_lbl.pack(side="left", padx=(12, 0))

        right = tk.Frame(hdr, bg=SURFACE)
        right.pack(side="right", padx=16, pady=10)
        hk = str(self.store.get_setting("lock_all_hotkey", "Ctrl+Alt+L"))
        self._lock_all_btn = _btn(right, f"Lock All Open Now ({hk})", self._do_lock_all, bg=WARNING, fg="#0b1120", hover="#d97706", bold=True)
        self._lock_all_btn.pack(side="left", padx=4)
        self._toggle_btn = _btn(right, "Pause", self._do_toggle_guard, bg=SURFACE_ALT, hover="#283548")
        self._toggle_btn.pack(side="left", padx=4)
        _btn(right, "Quit Guard", self.on_exit_app, bg=DANGER, hover="#dc2626").pack(side="left", padx=(4, 0))

    # --- Chrome Profiles Tab ---
    def _build_chrome_tab(self) -> None:
        top = tk.Frame(self._tab_chrome, bg=BG)
        top.pack(fill="x", padx=4, pady=(12, 4))
        tk.Label(
            top,
            text="Lock individual Chrome profiles with separate passwords + automatic Camera Face ID.",
            bg=BG,
            fg=TEXT_MUTED,
            font=(FONT, 9),
        ).pack(side="left")
        _btn(top, "Refresh Profiles", self._refresh_chrome, bg=SURFACE_ALT, hover="#283548").pack(side="right")

        self._tb_status_lbl = tk.Label(self._tab_chrome, text="", bg=BG, fg=TEXT_MUTED, font=(FONT, 8, "bold"))
        self._tb_status_lbl.pack(anchor="w", padx=4, pady=(0, 6))

        btns = tk.Frame(self._tab_chrome, bg=BG)
        btns.pack(side="bottom", fill="x", padx=4, pady=(6, 8))
        _btn(btns, "Lock / Edit Password", self._chrome_lock_edit, bg=ACCENT, hover=ACCENT_HOVER, bold=True).pack(side="left", padx=(0, 5))
        _btn(btns, "Lock ALL Profiles...", self._chrome_lock_all_profiles, bg=SURFACE_ALT, hover="#283548").pack(side="left", padx=5)
        _btn(btns, "Remove Lock", self._chrome_remove, bg=DANGER, hover="#dc2626").pack(side="left", padx=5)
        _btn(btns, "Desktop Shortcut", self._chrome_create_shortcut, bg=SURFACE_ALT, hover="#283548").pack(side="left", padx=5)
        _btn(btns, "Create All Shortcuts", self._chrome_create_all_shortcuts, bg=SUCCESS, hover="#059669", bold=True).pack(side="left", padx=5)
        _btn(btns, "Wrap Profile Shortcuts", self._chrome_patch_shortcuts, bg=SURFACE_ALT, hover="#283548").pack(side="right")

        cols = ("profile_dir", "name", "status", "face", "master")
        self._chrome_tree = ttk.Treeview(self._tab_chrome, columns=cols, show="headings", height=13)
        self._chrome_tree.heading("profile_dir", text="Folder")
        self._chrome_tree.heading("name", text="Profile Name")
        self._chrome_tree.heading("status", text="Lock Status")
        self._chrome_tree.heading("face", text="Camera Face ID")
        self._chrome_tree.heading("master", text="Master Backup")
        self._chrome_tree.column("profile_dir", width=105)
        self._chrome_tree.column("name", width=250)
        self._chrome_tree.column("status", width=165)
        self._chrome_tree.column("face", width=115)
        self._chrome_tree.column("master", width=115)
        self._chrome_tree.pack(fill="both", expand=True, padx=4, pady=(0, 4))
        self._chrome_tree.bind("<Double-1>", lambda _e: self._chrome_lock_edit())

    # --- Apps Tab ---
    def _build_apps_tab(self) -> None:
        top = tk.Frame(self._tab_apps, bg=BG)
        top.pack(fill="x", padx=4, pady=(12, 8))
        tk.Label(
            top,
            text="Lock any laptop app (.exe). New spawns are suspended in <20ms before opening!",
            bg=BG,
            fg=TEXT_MUTED,
            font=(FONT, 9),
        ).pack(side="left")

        btns = tk.Frame(self._tab_apps, bg=BG)
        btns.pack(side="bottom", fill="x", padx=4, pady=(6, 8))
        _btn(btns, "+ Lock App (.exe)", self._app_add_browse, bg=ACCENT, hover=ACCENT_HOVER, bold=True).pack(side="left", padx=(0, 6))
        _btn(btns, "Pick Running App...", self._app_add_running, bg=SURFACE_ALT, hover="#283548").pack(side="left", padx=6)
        _btn(btns, "Edit Password", self._app_edit, bg=SURFACE_ALT, hover="#283548").pack(side="left", padx=6)
        _btn(btns, "Desktop Shortcut", self._app_create_shortcut, bg=SURFACE_ALT, hover="#283548").pack(side="left", padx=6)
        _btn(btns, "Wrap App Shortcuts", self._app_patch_shortcuts, bg=SURFACE_ALT, hover="#283548").pack(side="left", padx=6)
        _btn(btns, "Remove Lock", self._app_remove, bg=DANGER, hover="#dc2626").pack(side="right")

        cols = ("name", "status", "face", "path")
        self._app_tree = ttk.Treeview(self._tab_apps, columns=cols, show="headings", height=13)
        self._app_tree.heading("name", text="App Name")
        self._app_tree.heading("status", text="Lock Status")
        self._app_tree.heading("face", text="Camera Face ID")
        self._app_tree.heading("path", text="Executable Path")
        self._app_tree.column("name", width=155)
        self._app_tree.column("status", width=155)
        self._app_tree.column("face", width=110)
        self._app_tree.column("path", width=360)
        self._app_tree.pack(fill="both", expand=True, padx=4, pady=(0, 4))
        self._app_tree.bind("<Double-1>", lambda _e: self._app_edit())

    # --- Face ID & Security Tab (Scrollable!) ---
    def _build_face_tab(self) -> None:
        outer = tk.Frame(self._tab_face, bg=BG)
        outer.pack(fill="both", expand=True)

        canvas = tk.Canvas(outer, bg=BG, highlightthickness=0, bd=0)
        vbar = ttk.Scrollbar(outer, orient="vertical", command=canvas.yview)
        container = tk.Frame(canvas, bg=BG)
        win_id = canvas.create_window((0, 0), window=container, anchor="nw")
        canvas.configure(yscrollcommand=vbar.set)

        vbar.pack(side="right", fill="y", pady=8)
        canvas.pack(side="left", fill="both", expand=True, padx=(6, 0), pady=8)

        container.bind("<Configure>", lambda _e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: canvas.itemconfig(win_id, width=e.width - 8))

        def _on_wheel(event):
            if canvas.winfo_exists():
                canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")

        canvas.bind("<Enter>", lambda _e: canvas.bind_all("<MouseWheel>", _on_wheel))
        canvas.bind("<Leave>", lambda _e: canvas.unbind_all("<MouseWheel>"))

        fcard = tk.Frame(container, bg=SURFACE, highlightthickness=1, highlightbackground=BORDER)
        fcard.pack(fill="x", pady=(4, 10), padx=(0, 6))
        tk.Label(fcard, text="Strict Camera Face ID (No Windows Hello PIN)", bg=SURFACE, fg=TEXT, font=(FONT, 11, "bold")).pack(anchor="w", padx=16, pady=(12, 2))
        self._face_info = tk.Label(fcard, text="", bg=SURFACE, fg=TEXT_MUTED, font=(FONT, 9))
        self._face_info.pack(anchor="w", padx=16, pady=(0, 10))

        frow = tk.Frame(fcard, bg=SURFACE)
        frow.pack(fill="x", padx=16, pady=(0, 12))
        _btn(frow, "Enroll / Re-enroll Face ID", self._enroll_face, bg=ACCENT, hover=ACCENT_HOVER, bold=True).pack(side="left", padx=(0, 8))
        _btn(frow, "Clear Face Data", self._clear_face, bg=DANGER, hover="#dc2626").pack(side="left", padx=(0, 16))
        tk.Label(frow, text="Camera Index:", bg=SURFACE, fg=TEXT_MUTED, font=(FONT, 9)).pack(side="left", padx=(0, 6))
        self._cam_idx_var = tk.StringVar(value=str(self.store.get_setting("camera_index", 0)))
        cam_cb = ttk.Combobox(frow, textvariable=self._cam_idx_var, values=[str(i) for i in range(4)], width=4, state="readonly")
        cam_cb.pack(side="left")
        cam_cb.bind("<<ComboboxSelected>>", lambda _e: self.store.update_settings({"camera_index": int(self._cam_idx_var.get())}))

        scard = tk.Frame(container, bg=SURFACE, highlightthickness=1, highlightbackground=BORDER)
        scard.pack(fill="x", pady=(0, 10), padx=(0, 6))
        tk.Label(scard, text="Security & Protection Settings", bg=SURFACE, fg=TEXT, font=(FONT, 11, "bold")).pack(anchor="w", padx=16, pady=(12, 6))

        srow1 = tk.Frame(scard, bg=SURFACE)
        srow1.pack(fill="x", padx=16, pady=4)
        tk.Label(srow1, text="Face Match Strictness (SFace):", bg=SURFACE, fg=TEXT_MUTED, font=(FONT, 9)).pack(side="left")
        self._thresh_var = tk.DoubleVar(value=float(self.store.get_setting("face_threshold", 0.42)))
        tk.Scale(
            srow1,
            from_=0.34,
            to=0.55,
            resolution=0.01,
            orient="horizontal",
            variable=self._thresh_var,
            bg=SURFACE,
            fg=TEXT,
            troughcolor=SURFACE_ALT,
            highlightthickness=0,
            length=190,
            command=lambda v: self.store.update_settings({"face_threshold": float(v)}),
        ).pack(side="left", padx=10)
        tk.Label(srow1, text="Liveness:", bg=SURFACE, fg=TEXT_MUTED, font=(FONT, 9)).pack(side="left", padx=(14, 6))
        self._live_var = tk.StringVar(value=str(self.store.get_setting("liveness_mode", "motion")))
        live_cb = ttk.Combobox(srow1, textvariable=self._live_var, values=["motion", "blink_or_turn", "off"], width=14, state="readonly")
        live_cb.pack(side="left")
        live_cb.bind("<<ComboboxSelected>>", lambda _e: self.store.update_settings({
            "liveness_mode": self._live_var.get(),
            "require_liveness": self._live_var.get() != "off",
        }))

        hk_row = tk.Frame(scard, bg=SURFACE)
        hk_row.pack(fill="x", padx=16, pady=(6, 4))
        tk.Label(hk_row, text="Lock All Keyboard Shortcut:", bg=SURFACE, fg=TEXT_MUTED, font=(FONT, 9)).pack(side="left")
        self._hk_var = tk.StringVar(value=str(self.store.get_setting("lock_all_hotkey", "Ctrl+Alt+L")))
        hk_cb = ttk.Combobox(hk_row, textvariable=self._hk_var, values=list(HOTKEY_OPTIONS.keys()), width=14, state="readonly")
        hk_cb.pack(side="left", padx=10)
        self._hk_status = tk.Label(hk_row, text="(Active globally)", bg=SURFACE, fg=SUCCESS, font=(FONT, 8, "bold"))
        self._hk_status.pack(side="left")
        hk_cb.bind("<<ComboboxSelected>>", lambda _e: self._change_hotkey())

        phk_row = tk.Frame(scard, bg=SURFACE)
        phk_row.pack(fill="x", padx=16, pady=(2, 4))
        tk.Label(phk_row, text="Temp Pause Locks Shortcut:", bg=SURFACE, fg=TEXT_MUTED, font=(FONT, 9)).pack(side="left")
        self._phk_var = tk.StringVar(value=str(self.store.get_setting("pause_hotkey", "Ctrl+Shift+P")))
        phk_cb = ttk.Combobox(phk_row, textvariable=self._phk_var, values=list(PAUSE_HOTKEY_OPTIONS.keys()), width=14, state="readonly")
        phk_cb.pack(side="left", padx=10)
        self._phk_status = tk.Label(phk_row, text="(Stops all locks temporarily; auto-turns ON after restart)", bg=SURFACE, fg=SUCCESS, font=(FONT, 8, "bold"))
        self._phk_status.pack(side="left")
        phk_cb.bind("<<ComboboxSelected>>", lambda _e: self._change_pause_hotkey())

        self._strict_bg_var = tk.BooleanVar(value=bool(self.store.get_setting("strict_background_guard", True)))
        tk.Checkbutton(
            scard,
            text="Strict Mode: Also block direct opens & internal Chrome switches (OFF = shortcuts & Lock All only)",
            variable=self._strict_bg_var,
            command=lambda: self.store.update_settings({"strict_background_guard": bool(self._strict_bg_var.get())}),
            bg=SURFACE,
            fg=TEXT,
            selectcolor=SURFACE_ALT,
            activebackground=SURFACE,
            activeforeground=TEXT,
            font=(FONT, 9),
        ).pack(anchor="w", padx=14, pady=2)

        self._stealth_var = tk.BooleanVar(value=bool(self.store.get_setting("hide_tray_icon", False)))
        tk.Checkbutton(
            scard,
            text="Stealth Mode: Hide system tray icon (press Ctrl+Alt+D anytime to open Dashboard)",
            variable=self._stealth_var,
            command=self._toggle_stealth,
            bg=SURFACE,
            fg=TEXT,
            selectcolor=SURFACE_ALT,
            activebackground=SURFACE,
            activeforeground=TEXT,
            font=(FONT, 9),
        ).pack(anchor="w", padx=14, pady=2)

        self._watchdog_var = tk.BooleanVar(value=bool(self.store.get_setting("watchdog_enabled", True)))
        tk.Checkbutton(
            scard,
            text="Auto-Respawn Watchdog (restarts background guard if terminated without password)",
            variable=self._watchdog_var,
            command=self._toggle_watchdog,
            bg=SURFACE,
            fg=TEXT,
            selectcolor=SURFACE_ALT,
            activebackground=SURFACE,
            activeforeground=TEXT,
            font=(FONT, 9),
        ).pack(anchor="w", padx=14, pady=2)

        self._min_relock_var = tk.BooleanVar(value=bool(self.store.get_setting("relock_on_minimize", False)))
        tk.Checkbutton(
            scard,
            text="Also re-lock open apps/profiles when minimized",
            variable=self._min_relock_var,
            command=lambda: self.store.update_settings({"relock_on_minimize": bool(self._min_relock_var.get())}),
            bg=SURFACE,
            fg=TEXT,
            selectcolor=SURFACE_ALT,
            activebackground=SURFACE,
            activeforeground=TEXT,
            font=(FONT, 9),
        ).pack(anchor="w", padx=14, pady=2)

        self._auto_cam_var = tk.BooleanVar(value=bool(self.store.get_setting("auto_start_camera", True)))
        tk.Checkbutton(
            scard,
            text="Automatically open Camera Face ID in background on every lock prompt",
            variable=self._auto_cam_var,
            command=lambda: self.store.update_settings({"auto_start_camera": bool(self._auto_cam_var.get())}),
            bg=SURFACE,
            fg=TEXT,
            selectcolor=SURFACE_ALT,
            activebackground=SURFACE,
            activeforeground=TEXT,
            font=(FONT, 9),
        ).pack(anchor="w", padx=14, pady=2)

        self._intruder_var = tk.BooleanVar(value=bool(self.store.get_setting("intruder_capture_enabled", True)))
        tk.Checkbutton(
            scard,
            text="Silently capture encrypted intruder snapshot if unrecognized after 5s (when camera shutter is open)",
            variable=self._intruder_var,
            command=lambda: self.store.update_settings({"intruder_capture_enabled": bool(self._intruder_var.get())}),
            bg=SURFACE,
            fg=TEXT,
            selectcolor=SURFACE_ALT,
            activebackground=SURFACE,
            activeforeground=TEXT,
            font=(FONT, 9),
        ).pack(anchor="w", padx=14, pady=2)

        self._cam_priv_var = tk.BooleanVar(value=bool(self.store.get_setting("camera_privacy_guard", True)))
        tk.Checkbutton(
            scard,
            text="Camera Privacy Guard: Ask my permission whenever any other app tries to use the camera",
            variable=self._cam_priv_var,
            command=lambda: self.store.update_settings({"camera_privacy_guard": bool(self._cam_priv_var.get())}),
            bg=SURFACE,
            fg=TEXT,
            selectcolor=SURFACE_ALT,
            activebackground=SURFACE,
            activeforeground=TEXT,
            font=(FONT, 9),
        ).pack(anchor="w", padx=14, pady=2)

        self._autostart_var = tk.BooleanVar(value=is_autostart_enabled())
        tk.Checkbutton(
            scard,
            text="Start AppLock Guard automatically when Windows starts",
            variable=self._autostart_var,
            command=self._toggle_autostart,
            bg=SURFACE,
            fg=TEXT,
            selectcolor=SURFACE_ALT,
            activebackground=SURFACE,
            activeforeground=TEXT,
            font=(FONT, 9),
        ).pack(anchor="w", padx=14, pady=2)

        self._high_prio_var = tk.BooleanVar(value=bool(self.store.get_setting("high_priority_mode", True)))
        tk.Checkbutton(
            scard,
            text="High OS Priority Defense (protects AppLock & emergency shutdown from heavy load / tampering)",
            variable=self._high_prio_var,
            command=lambda: (
                self.store.update_settings({"high_priority_mode": bool(self._high_prio_var.get())}),
                boost_process_priority(False) if self._high_prio_var.get() else None,
            ),
            bg=SURFACE,
            fg=TEXT,
            selectcolor=SURFACE_ALT,
            activebackground=SURFACE,
            activeforeground=TEXT,
            font=(FONT, 9),
        ).pack(anchor="w", padx=14, pady=2)

        self._sec_tamper_var = tk.BooleanVar(value=bool(self.store.get_setting("invoke_security_on_tamper", True)))
        tk.Checkbutton(
            scard,
            text="Invoke Windows Security & Lock Windows if malware tries to kill/tamper with AppLock",
            variable=self._sec_tamper_var,
            command=lambda: self.store.update_settings({"invoke_security_on_tamper": bool(self._sec_tamper_var.get())}),
            bg=SURFACE,
            fg=TEXT,
            selectcolor=SURFACE_ALT,
            activebackground=SURFACE,
            activeforeground=TEXT,
            font=(FONT, 9),
        ).pack(anchor="w", padx=14, pady=2)

        self._threat_mon_var = tk.BooleanVar(value=bool(self.store.get_setting("system_threat_monitor", True)))
        tk.Checkbutton(
            scard,
            text="System-Wide Threat & Malware Monitor (Defender alerts, ransomware/dumper & persistence watch)",
            variable=self._threat_mon_var,
            command=lambda: self.store.update_settings({"system_threat_monitor": bool(self._threat_mon_var.get())}),
            bg=SURFACE,
            fg=TEXT,
            selectcolor=SURFACE_ALT,
            activebackground=SURFACE,
            activeforeground=TEXT,
            font=(FONT, 9),
        ).pack(anchor="w", padx=14, pady=2)

        esc_row = tk.Frame(scard, bg=SURFACE)
        esc_row.pack(fill="x", padx=16, pady=(4, 8))
        self._crit_sd_var = tk.BooleanVar(value=bool(self.store.get_setting("shutdown_on_tamper_burst", True)))
        tk.Checkbutton(
            esc_row,
            text="Force Emergency OS Shutdown if malware attacks repeatedly (>=",
            variable=self._crit_sd_var,
            command=lambda: self.store.update_settings({"shutdown_on_tamper_burst": bool(self._crit_sd_var.get())}),
            bg=SURFACE,
            fg=DANGER,
            selectcolor=SURFACE_ALT,
            activebackground=SURFACE,
            activeforeground=DANGER,
            font=(FONT, 9, "bold"),
        ).pack(side="left")
        self._crit_thresh_var = tk.StringVar(value=str(int(self.store.get_setting("tamper_shutdown_threshold", 2))))
        cth_cb = ttk.Combobox(esc_row, textvariable=self._crit_thresh_var, values=["2", "3", "5"], width=3, state="readonly")
        cth_cb.pack(side="left", padx=(4, 4))
        cth_cb.bind("<<ComboboxSelected>>", lambda _e: self.store.update_settings({"tamper_shutdown_threshold": int(self._crit_thresh_var.get())}))
        tk.Label(esc_row, text="tamper/kill hits; alerts immediately on next boot)", bg=SURFACE, fg=TEXT_MUTED, font=(FONT, 9)).pack(side="left")

        self._sec_q_lbl = tk.Label(scard, text="", bg=SURFACE, fg=TEXT_MUTED, font=(FONT, 9))
        self._sec_q_lbl.pack(anchor="w", padx=16, pady=(0, 8))

        brow = tk.Frame(scard, bg=SURFACE)
        brow.pack(fill="x", padx=16, pady=(0, 10))
        _btn(brow, "Change Master Password", self._change_master_password, bg=SURFACE_ALT, hover="#283548").pack(side="left", padx=(0, 6))
        _btn(brow, "Set / Edit Security Question", self._edit_security_question, bg=SURFACE_ALT, hover="#283548").pack(side="left", padx=(0, 6))
        _btn(brow, "Restore Wrapped Shortcuts", self._restore_shortcuts, bg=SURFACE_ALT, hover="#283548").pack(side="left")

        brow2 = tk.Frame(scard, bg=SURFACE)
        brow2.pack(fill="x", padx=16, pady=(0, 8))
        _btn(brow2, "Enable OS Kernel Pre-Launch Lock (IFEO - Admin)", self._enable_ifeo_all, bg=ACCENT, hover=ACCENT_HOVER, bold=True).pack(side="left", padx=(0, 6))
        _btn(brow2, "Remove OS Kernel Hooks", self._disable_ifeo_all, bg=DANGER, hover="#dc2626").pack(side="left", padx=(0, 6))
        _btn(brow2, "Create Desktop Shortcuts", self._create_desktop_controls, bg=SURFACE_ALT, hover="#283548").pack(side="left")

        brow3 = tk.Frame(scard, bg=SURFACE)
        brow3.pack(fill="x", padx=16, pady=(0, 8))
        self._admin_task_btn = _btn(brow3, "Install Admin Background Task (Anti-Kill)", self._toggle_admin_task, bg=SURFACE_ALT, hover="#283548")
        self._admin_task_btn.pack(side="left", padx=(0, 6))
        _btn(brow3, "Lock All Tamper & Admin Tools", self._lock_all_tamper_tools, bg=WARNING, fg="#0b1120", hover="#d97706", bold=True).pack(side="left")

        brow4 = tk.Frame(scard, bg=SURFACE)
        brow4.pack(fill="x", padx=16, pady=(0, 12))
        self._runtime_btn = _btn(brow4, "Deploy Hidden Copy (Survives Desktop Delete)", self._deploy_protected_runtime, bg=SURFACE_ALT, hover="#283548")
        self._runtime_btn.pack(side="left", padx=(0, 6))
        _btn(brow4, "Lock Task Manager (taskmgr.exe)", self._lock_taskmgr, bg=SURFACE_ALT, hover="#283548").pack(side="left", padx=(0, 6))
        self._cam_blocked_btn = _btn(brow4, "Clear Blocked Camera Apps", self._clear_blocked_cameras, bg=SURFACE_ALT, hover="#283548")
        self._cam_blocked_btn.pack(side="left")

        ncard = tk.Frame(container, bg="#172033", highlightthickness=1, highlightbackground=BORDER)
        ncard.pack(fill="x", padx=(0, 6), pady=(0, 8))
        tk.Label(
            ncard,
            text=(
                "Encryption & RAM Protection: Passwords & security answers are Argon2id-hashed; config, face vectors, activity log, "
                "and intruder snapshots are AES-256-GCM encrypted with a DPAPI key. Live RAM secrets are sealed with Windows "
                "CryptProtectMemory, crash dumps are disabled, and the Process DACL blocks non-SYSTEM VM_READ/dumping."
            ),
            bg="#172033",
            fg=TEXT_MUTED,
            font=(FONT, 8),
            wraplength=820,
            justify="left",
        ).pack(padx=14, pady=10, anchor="w")

    # --- Activity Log Tab ---
    def _build_log_tab(self) -> None:
        top = tk.Frame(self._tab_log, bg=BG)
        top.pack(fill="x", padx=4, pady=(12, 8))
        tk.Label(top, text="Encrypted activity log (recent lock, unlock, reset, and intruder events)", bg=BG, fg=TEXT_MUTED, font=(FONT, 9)).pack(side="left")
        _btn(top, "Clear Log", self._clear_log, bg=SURFACE_ALT, hover="#283548").pack(side="right", padx=(6, 0))
        _btn(top, "Refresh", self._refresh_log, bg=SURFACE_ALT, hover="#283548").pack(side="right", padx=(6, 0))
        self._intruder_tab_btn = _btn(top, "Intruder Captures", self._open_intruder_viewer, bg=WARNING, fg="#0b1120", hover="#d97706", bold=True)
        self._intruder_tab_btn.pack(side="right")

        cols = ("ts", "event", "kind", "target", "method")
        self._log_tree = ttk.Treeview(self._tab_log, columns=cols, show="headings", height=16)
        self._log_tree.heading("ts", text="Time")
        self._log_tree.heading("event", text="Event")
        self._log_tree.heading("kind", text="Type")
        self._log_tree.heading("target", text="Target")
        self._log_tree.heading("method", text="Method")
        self._log_tree.column("ts", width=155)
        self._log_tree.column("event", width=130)
        self._log_tree.column("kind", width=85)
        self._log_tree.column("target", width=290)
        self._log_tree.column("method", width=130)
        self._log_tree.pack(fill="both", expand=True, padx=4, pady=(0, 8))

    # --- Refresh & Actions ---
    def refresh_all(self) -> None:
        enabled = self.guard_is_enabled()
        self._status_pill.config(text="ACTIVE" if enabled else "PAUSED (TEMP)", bg=SUCCESS if enabled else WARNING, fg=TEXT if enabled else "#0b1120")
        self._toggle_btn.config(text="Pause" if enabled else "Resume")
        self._refresh_chrome()
        self._refresh_apps()
        self._refresh_face_info()
        self._refresh_log()

    def _refresh_chrome(self) -> None:
        if hasattr(self, "_tb_status_lbl"):
            if is_taskbar_chrome_wrapped(self.app_entry):
                self._tb_status_lbl.config(text="Taskbar Chrome Shortcut: WRAPPED (prompts AppLock before Chrome runs)", fg=SUCCESS)
            else:
                self._tb_status_lbl.config(text="Taskbar Chrome Shortcut: NOT WRAPPED — click 'Wrap Chrome Shortcuts' below for pre-launch lock", fg=WARNING)
        for i in self._chrome_tree.get_children():
            self._chrome_tree.delete(i)
        self._profiles = discover_chrome_profiles() + [
            ChromeProfileInfo(profile_dir="__guest__", name="Guest Mode", gaia_name="Optional lock for Chrome Guest")
        ]
        rules = {r.key: r for r in self.store.list_chrome_rules()}
        seen = set()
        for p in self._profiles:
            seen.add(p.profile_dir)
            r = rules.get(p.profile_dir)
            if r and r.enabled:
                status = "LOCKED (Session Open)" if self.is_session_unlocked("chrome", p.profile_dir) else "LOCKED"
            elif r:
                status = "Disabled"
            else:
                status = "Not Locked"
            face = "Yes" if (r and r.allow_face_id) else ("No" if r else "-")
            master = "Yes" if (r and r.allow_master_fallback) else ("No" if r else "-")
            self._chrome_tree.insert("", "end", iid=p.profile_dir, values=(p.profile_dir, p.label, status, face, master))
        for pdir, r in rules.items():
            if pdir not in seen:
                status = "LOCKED (Session Open)" if (r.enabled and self.is_session_unlocked("chrome", pdir)) else ("LOCKED" if r.enabled else "Disabled")
                self._chrome_tree.insert("", "end", iid=pdir, values=(pdir, r.display_name, status, "Yes" if r.allow_face_id else "No", "Yes" if r.allow_master_fallback else "No"))

    def _refresh_apps(self) -> None:
        for i in self._app_tree.get_children():
            self._app_tree.delete(i)
        for r in self.store.list_app_rules():
            if r.enabled:
                status = "LOCKED (Session Open)" if self.is_session_unlocked("app", r.key) else "LOCKED"
            else:
                status = "Disabled"
            self._app_tree.insert("", "end", iid=r.key, values=(r.display_name, status, "Yes" if r.allow_face_id else "No", r.exe_path))

    def _refresh_face_info(self) -> None:
        count = len(self.store.get_face_embeddings())
        ok_m, msg_m = models_available()
        if not ok_m:
            self._face_info.config(text=f"Models missing: {msg_m}", fg=DANGER)
        elif count > 0:
            self._face_info.config(text=f"Enrolled ({count} encrypted vectors stored — 0 photos saved).", fg=SUCCESS)
        else:
            self._face_info.config(text="Not enrolled yet — click 'Enroll / Re-enroll Face ID' to enable camera unlock.", fg=WARNING)

        if self.store.has_security_question:
            self._sec_q_lbl.config(text=f"Security Question: {self.store.get_security_question()}", fg=SUCCESS)
        else:
            self._sec_q_lbl.config(text="Security Question: Not configured yet (recommended for password recovery)", fg=WARNING)
        if hasattr(self, "_admin_task_btn"):
            installed = is_elevated_task_installed()
            self._admin_task_btn.config(
                text="Uninstall Admin Background Task" if installed else "Install Admin Background Task (Anti-Kill)",
                bg=SUCCESS if installed else SURFACE_ALT,
            )
        if hasattr(self, "_runtime_btn"):
            rt_ok = is_protected_runtime_installed()
            self._runtime_btn.config(
                text="Sync Hidden Copy (Protected in AppData)" if rt_ok else "Deploy Hidden Copy (Survives Desktop Delete)",
                bg=SUCCESS if rt_ok else SURFACE_ALT,
            )
        if hasattr(self, "_cam_blocked_btn"):
            n_cam = len(self.store.list_camera_blocked_apps())
            self._cam_blocked_btn.config(text=f"Clear Blocked Camera Apps ({n_cam})")

    def _refresh_log(self) -> None:
        if hasattr(self, "_intruder_tab_btn"):
            unseen = self.store.count_unseen_intruders()
            total = len(self.store.list_intruder_alerts())
            txt = f"Intruder Captures ({unseen} new / {total})" if unseen else f"Intruder Captures ({total})"
            self._intruder_tab_btn.config(text=txt)
        for i in self._log_tree.get_children():
            self._log_tree.delete(i)
        for row in self.store.read_audit_log(120):
            self._log_tree.insert("", "end", values=(row.get("ts", ""), row.get("event", ""), row.get("kind", ""), row.get("target", ""), row.get("method", "")))

    def _open_intruder_viewer(self) -> None:
        IntruderAlertDialog(self.win, self.store, unseen_only=False)
        self._refresh_log()

    def _do_lock_all(self) -> None:
        self.on_lock_all()
        self._banner_lbl.config(text="All open locked sessions cleared & re-locked.", fg=WARNING)
        self.refresh_all()

    def _do_toggle_guard(self) -> None:
        self.on_toggle_guard(not self.guard_is_enabled())
        self.refresh_all()

    def _chrome_selected(self) -> Optional[tuple[str, str]]:
        sel = self._chrome_tree.selection()
        if not sel:
            messagebox.showinfo("Select Profile", "Select a Chrome profile first.", parent=self.win)
            return None
        pdir = sel[0]
        vals = self._chrome_tree.item(pdir, "values")
        return pdir, str(vals[1])

    def _chrome_lock_edit(self) -> None:
        item = self._chrome_selected()
        if not item:
            return
        pdir, label = item
        existing = self.store.get_chrome_rule(pdir)
        dlg = RuleEditDialog(
            self.win,
            "Edit Chrome Profile Lock" if existing else "Lock Chrome Profile",
            f"Chrome: {label} [{pdir}]",
            is_existing=existing is not None,
            allow_face_id=existing.allow_face_id if existing else True,
            allow_master_fallback=existing.allow_master_fallback if existing else False,
            enabled=existing.enabled if existing else True,
        )
        if dlg.result:
            self.store.set_chrome_lock(
                profile_dir=pdir,
                display_name=label,
                password=dlg.result["password"],
                enabled=dlg.result["enabled"],
                allow_face_id=dlg.result["allow_face_id"],
                allow_master_fallback=dlg.result["allow_master_fallback"],
            )
            self._refresh_chrome()

    def _chrome_lock_all_profiles(self) -> None:
        profiles = discover_chrome_profiles()
        if not profiles:
            messagebox.showinfo("No Profiles", "No Chrome profiles were found.", parent=self.win)
            return
        dlg = RuleEditDialog(
            self.win,
            "Lock ALL Chrome Profiles",
            f"Apply a lock password to all {len(profiles)} discovered Chrome profiles (you can change individual passwords later).",
            is_existing=False,
            allow_face_id=True,
            allow_master_fallback=False,
            enabled=True,
        )
        if dlg.result and dlg.result["password"]:
            for p in profiles:
                self.store.set_chrome_lock(
                    profile_dir=p.profile_dir,
                    display_name=p.label,
                    password=dlg.result["password"],
                    enabled=dlg.result["enabled"],
                    allow_face_id=dlg.result["allow_face_id"],
                    allow_master_fallback=dlg.result["allow_master_fallback"],
                )
            self._refresh_chrome()
            self._banner_lbl.config(text=f"Locked all {len(profiles)} Chrome profiles.", fg=SUCCESS)

    def _chrome_remove(self) -> None:
        item = self._chrome_selected()
        if not item:
            return
        pdir, label = item
        if not self.store.get_chrome_rule(pdir):
            return
        if messagebox.askyesno("Remove Lock", f"Remove lock from Chrome profile '{label}'?", parent=self.win):
            self.store.remove_chrome_lock(pdir)
            self._refresh_chrome()

    def _chrome_create_shortcut(self) -> None:
        item = self._chrome_selected()
        if not item:
            return
        pdir, label = item
        if not self.store.get_chrome_rule(pdir):
            messagebox.showinfo("Lock First", "Lock this Chrome profile first, then create its shortcut.", parent=self.win)
            return
        lnk = create_chrome_gate_shortcut(self.app_entry, pdir, label)
        messagebox.showinfo("Shortcut Created", f"Created pre-launch shortcut:\n{lnk}\n\nClicking it prompts AppLock BEFORE Chrome starts.", parent=self.win)

    def _chrome_create_all_shortcuts(self) -> None:
        created = create_all_locked_chrome_shortcuts(self.store, self.app_entry)
        if created:
            messagebox.showinfo(
                "Shortcuts Created",
                f"Created {len(created)} Desktop shortcut(s) for all locked Chrome profiles!\n"
                "Each shortcut prompts Camera Face ID / Password BEFORE Chrome starts.",
                parent=self.win,
            )
        else:
            messagebox.showinfo("No Locked Profiles", "Lock at least one Chrome profile first.", parent=self.win)

    def _chrome_patch_shortcuts(self) -> None:
        patched = patch_existing_chrome_shortcuts(self.store, self.app_entry)
        self._refresh_chrome()
        if patched:
            messagebox.showinfo("Shortcuts Wrapped", f"Wrapped {len(patched)} Chrome shortcut(s):\n" + "\n".join(patched), parent=self.win)
        else:
            messagebox.showinfo("No Matching Shortcuts", "No new Desktop/Taskbar/Start Menu Chrome shortcuts needed wrapping.\n(Either already wrapped, or lock at least one Chrome profile first.)", parent=self.win)

    def _app_add_browse(self) -> None:
        path = filedialog.askopenfilename(
            parent=self.win,
            title="Select Application Executable (.exe)",
            filetypes=[("Executables", "*.exe"), ("All files", "*.*")],
        )
        if not path:
            return
        self._lock_exe(Path(path).stem, path)

    def _app_add_running(self) -> None:
        picker = RunningAppPicker(self.win)
        if picker.selected:
            name, path = picker.selected
            self._lock_exe(name, path)

    def _lock_exe(self, display_name: str, exe_path: str) -> None:
        if os.path.basename(exe_path).lower() in PROTECTED_EXE_NAMES:
            messagebox.showerror("Protected Process", "Cannot lock critical Windows system processes.", parent=self.win)
            return
        existing = self.store.get_app_rule(exe_path)
        dlg = RuleEditDialog(
            self.win,
            "Edit App Lock" if existing else "Lock Application",
            f"{display_name}\n{exe_path}",
            is_existing=existing is not None,
            allow_face_id=existing.allow_face_id if existing else True,
            allow_master_fallback=existing.allow_master_fallback if existing else False,
            enabled=existing.enabled if existing else True,
        )
        if dlg.result:
            self.store.set_app_lock(
                exe_path=exe_path,
                display_name=display_name,
                password=dlg.result["password"],
                enabled=dlg.result["enabled"],
                allow_face_id=dlg.result["allow_face_id"],
                allow_master_fallback=dlg.result["allow_master_fallback"],
            )
            self._refresh_apps()

    def _app_edit(self) -> None:
        sel = self._app_tree.selection()
        if not sel:
            return
        vals = self._app_tree.item(sel[0], "values")
        self._lock_exe(str(vals[0]), str(vals[3]))

    def _app_remove(self) -> None:
        sel = self._app_tree.selection()
        if not sel:
            return
        vals = self._app_tree.item(sel[0], "values")
        if messagebox.askyesno("Remove Lock", f"Remove lock from '{vals[0]}'?", parent=self.win):
            self.store.remove_app_lock(str(vals[3]))
            self._refresh_apps()

    def _app_create_shortcut(self) -> None:
        sel = self._app_tree.selection()
        if not sel:
            messagebox.showinfo("Select App", "Select a locked app first.", parent=self.win)
            return
        vals = self._app_tree.item(sel[0], "values")
        lnk = create_app_gate_shortcut(self.app_entry, str(vals[3]), str(vals[0]))
        messagebox.showinfo("Shortcut Created", f"Created pre-launch shortcut:\n{lnk}\n\nClicking it prompts AppLock BEFORE the app launches.", parent=self.win)

    def _app_patch_shortcuts(self) -> None:
        patched = patch_existing_app_shortcuts(self.store, self.app_entry)
        if patched:
            messagebox.showinfo("Shortcuts Wrapped", f"Wrapped {len(patched)} existing app shortcut(s)!", parent=self.win)
        else:
            messagebox.showinfo("No Matching Shortcuts", "No Desktop/Start Menu shortcuts matched your locked apps.", parent=self.win)

    def _enroll_face(self) -> None:
        ok, msg = models_available()
        if not ok:
            messagebox.showerror("Missing Models", msg, parent=self.win)
            return
        dlg = FaceEnrollDialog(self.win, self.store)
        self.win.wait_window(dlg.win)
        self._refresh_face_info()

    def _clear_face(self) -> None:
        if not self.store.has_face_enrolled:
            return
        if messagebox.askyesno("Clear Face Data", "Delete all enrolled Face ID vectors?", parent=self.win):
            self.store.set_face_embeddings([])
            self._refresh_face_info()

    def _toggle_autostart(self) -> None:
        try:
            set_autostart_enabled(bool(self._autostart_var.get()), self.app_entry)
            self.store.update_settings({"start_with_windows": bool(self._autostart_var.get())})
        except Exception as exc:
            messagebox.showerror("Auto-Start Error", str(exc), parent=self.win)

    def _change_master_password(self) -> None:
        dlg = RuleEditDialog(self.win, "Change Master Password", "AppLock Guard Master Password", is_existing=False, allow_face_id=False, allow_master_fallback=False)
        if dlg.result and dlg.result["password"]:
            self.store.set_master_password(dlg.result["password"])
            self.store.log_event("master_changed", "system", "Master password updated", "password")
            messagebox.showinfo("Updated", "Master password has been updated.", parent=self.win)

    def _edit_security_question(self) -> None:
        SecurityQuestionDialog(self.win, self.store)
        self._refresh_face_info()

    def _restore_shortcuts(self) -> None:
        n = restore_all_patched_shortcuts(self.store)
        messagebox.showinfo("Shortcuts Restored", f"Restored {n} original shortcut(s).", parent=self.win)

    def _change_hotkey(self) -> None:
        hk = self._hk_var.get()
        self.store.update_settings({"lock_all_hotkey": hk})
        self._lock_all_btn.config(text=f"Lock All Open Now ({hk})")
        if self.on_hotkey_change:
            ok = self.on_hotkey_change(hk)
            self._hk_status.config(
                text="(Active globally)" if ok else "(Conflict — try another)",
                fg=SUCCESS if ok else WARNING,
            )

    def _change_pause_hotkey(self) -> None:
        hk = self._phk_var.get()
        self.store.update_settings({"pause_hotkey": hk})
        if self.on_pause_hotkey_change:
            ok = self.on_pause_hotkey_change(hk)
            self._phk_status.config(
                text="(Active globally; auto-turns ON after restart)" if ok else "(Conflict — try another)",
                fg=SUCCESS if ok else WARNING,
            )

    def _create_desktop_controls(self) -> None:
        dash_lnk, lock_lnk = create_control_shortcuts(self.app_entry)
        messagebox.showinfo(
            "Desktop Shortcuts Created",
            f"Created:\n• {dash_lnk}\n• {lock_lnk}\n\nGlobal Hotkey: Ctrl+Alt+L also triggers Lock All Open Now.\nCtrl+Alt+D opens Dashboard.",
            parent=self.win,
        )

    def _toggle_stealth(self) -> None:
        val = bool(self._stealth_var.get())
        self.store.update_settings({"hide_tray_icon": val})
        if self.on_stealth_change:
            self.on_stealth_change(val)
        if val:
            messagebox.showinfo(
                "Stealth Mode Enabled",
                "Tray icon is now hidden.\nPress Ctrl+Alt+D (or open AppLock Guard shortcut) anytime to open Dashboard.",
                parent=self.win,
            )

    def _toggle_watchdog(self) -> None:
        val = bool(self._watchdog_var.get())
        self.store.update_settings({"watchdog_enabled": val})
        if self.on_watchdog_change:
            self.on_watchdog_change(val)

    def _toggle_admin_task(self) -> None:
        if is_elevated_task_installed():
            ok = uninstall_elevated_task()
            if ok:
                messagebox.showinfo("Admin Task Removed", "Removed the elevated AppLock Guard Scheduled Task.", parent=self.win)
        else:
            ok = install_elevated_task(self.app_entry)
            if ok:
                messagebox.showinfo(
                    "Admin Task Installed",
                    "AppLock Guard will now start elevated at Windows logon.\nStandard Task Manager users cannot terminate an elevated guard.",
                    parent=self.win,
                )
            else:
                messagebox.showwarning("Cancelled", "Administrator UAC permission was cancelled or failed.", parent=self.win)
        self._refresh_face_info()

    def _clear_blocked_cameras(self) -> None:
        n = self.store.clear_camera_blocked_apps()
        self._refresh_face_info()
        messagebox.showinfo(
            "Blocked Cameras Cleared",
            f"Removed {n} permanently blocked camera app(s). They will ask permission again next time.",
            parent=self.win,
        )

    def _lock_taskmgr(self) -> None:
        tm = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "Taskmgr.exe")
        if not os.path.isfile(tm):
            messagebox.showerror("Not Found", f"Could not find {tm}", parent=self.win)
            return
        self._lock_exe("Task Manager", tm)

    def _lock_all_tamper_tools(self) -> None:
        tools = discover_system_tamper_tools()
        if not tools:
            messagebox.showinfo("None Found", "No system admin tools were detected.", parent=self.win)
            return
        names = ", ".join(os.path.basename(p) for _, p in tools)
        if not messagebox.askyesno(
            "Lock All Tamper & Admin Tools",
            f"Lock {len(tools)} admin tools behind your Master Password & Face ID?\n\n"
            f"{names}\n\n"
            "Anyone trying to open Task Manager, Windows Terminal, Registry Editor, "
            "MMC / Task Scheduler, or System Configuration will be blocked immediately.",
            parent=self.win,
        ):
            return
        for label, exe_path in tools:
            self.store.set_app_lock_using_master(exe_path, label, allow_face_id=True)
        self.store.log_event("tamper_tools_locked", "system", f"{len(tools)} tools", "master+face")
        self._refresh_apps()

        if messagebox.askyesno(
            "Zero-Delay Kernel Block (IFEO)?",
            "Also enable 0ms OS Kernel Pre-Launch Lock (IFEO) on these tools?\n\n"
            "Recommended: blocks them BEFORE they even flash a window or run a single command line "
            "(requires one Administrator UAC prompt).",
            parent=self.win,
        ):
            exes = [
                os.path.basename(p).lower()
                for _, p in tools
                if os.path.basename(p).lower() not in IFEO_BLOCKLIST
            ]
            ok = apply_ifeo_changes_elevated(exes, [], self.app_entry)
            if ok:
                self.store.log_event("ifeo_enabled", "system", f"{len(exes)} tamper tools", "admin_uac")
                messagebox.showinfo("Locked (0ms Kernel Block)", f"All {len(tools)} tools are now blocked before execution.", parent=self.win)
            else:
                messagebox.showwarning("IFEO Cancelled", "Tools are still protected by 10ms background Guard, but IFEO UAC was cancelled.", parent=self.win)
        else:
            messagebox.showinfo("Tamper Tools Locked", f"Locked {len(tools)} tools behind Master Password & Face ID.", parent=self.win)

    def _deploy_protected_runtime(self) -> None:
        try:
            rt_entry = sync_protected_runtime(self.app_entry.parent)
            if is_autostart_enabled():
                set_autostart_enabled(True, rt_entry)
            create_control_shortcuts(rt_entry)
            patch_existing_chrome_shortcuts(self.store, rt_entry)
            patch_existing_app_shortcuts(self.store, rt_entry)
            if is_elevated_task_installed():
                install_elevated_task(rt_entry)
            active_ifeo = list_active_ifeo_hooks(self.app_entry)
            if active_ifeo and rt_entry.resolve() != self.app_entry.resolve():
                apply_ifeo_changes_elevated(active_ifeo, [], rt_entry)
            self.app_entry = rt_entry
            self._refresh_face_info()
            self._refresh_chrome()
            self.store.log_event("runtime_deployed", "system", str(rt_entry.parent), "hidden_system")
            messagebox.showinfo(
                "Hidden Copy Deployed",
                f"AppLock Guard runtime is now installed in a Hidden+System folder:\n{rt_entry.parent}\n\n"
                "Deleting the Desktop folder will NOT remove AppLock Guard or stop Windows auto-start.",
                parent=self.win,
            )
            if self.on_runtime_deployed:
                self.on_runtime_deployed(rt_entry)
        except Exception as exc:
            messagebox.showerror("Deploy Failed", str(exc), parent=self.win)

    def _enable_ifeo_all(self) -> None:
        exes = [
            os.path.basename(r.exe_path or r.key).lower()
            for r in self.store.list_app_rules()
            if r.enabled and os.path.basename(r.exe_path or r.key).lower() not in IFEO_BLOCKLIST
        ]
        if not exes:
            messagebox.showinfo(
                "No Eligible Apps",
                "Lock at least one standalone app (.exe) under the Apps tab first.\n"
                "(Note: Chrome uses Taskbar/Shortcut Gate + 15ms launcher suspend instead of IFEO so tabs never break.)",
                parent=self.win,
            )
            return
        if not messagebox.askyesno(
            "Enable OS Kernel Lock (IFEO)",
            f"Windows will block {len(exes)} app(s) at kernel launch BEFORE they start executing:\n"
            f"{', '.join(exes)}\n\n"
            "Requires Administrator UAC approval. Always click 'Remove All OS Kernel Hooks' before deleting AppLock.",
            parent=self.win,
        ):
            return
        ok = apply_ifeo_changes_elevated(exes, [], self.app_entry)
        if ok:
            self.store.log_event("ifeo_enabled", "system", ", ".join(exes), "admin_uac")
            messagebox.showinfo("OS Kernel Lock Enabled", f"Kernel pre-launch lock active for: {', '.join(exes)}", parent=self.win)
        else:
            messagebox.showwarning("Cancelled", "Administrator permission was cancelled or failed.", parent=self.win)

    def _disable_ifeo_all(self) -> None:
        active = list_active_ifeo_hooks(self.app_entry)
        if not active:
            messagebox.showinfo("No Hooks Active", "No AppLock OS Kernel (IFEO) hooks are currently installed.", parent=self.win)
            return
        ok = apply_ifeo_changes_elevated([], active, self.app_entry)
        if ok:
            self.store.log_event("ifeo_disabled", "system", ", ".join(active), "admin_uac")
            messagebox.showinfo("OS Kernel Hooks Removed", f"Removed hooks for: {', '.join(active)}", parent=self.win)
        else:
            messagebox.showwarning("Cancelled", "Administrator permission was cancelled.", parent=self.win)

    def _clear_log(self) -> None:
        self.store.clear_audit_log()
        self._refresh_log()
