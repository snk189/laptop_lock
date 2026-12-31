"""Strict local camera Face ID engine using OpenCV YuNet + SFace ONNX models.

- NO Windows Hello PIN fallback — strictly camera face verification only.
- Saves ONLY 128-d L2-normalized face embeddings (no raw photos stored on disk).
- Includes lightweight landmark-based liveness detection (head-turn / blink + frame dynamics)
  to resist static photos held up to the camera.
"""

from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import cv2
import numpy as np

APP_ROOT = Path(__file__).resolve().parent.parent
MODELS_DIR = APP_ROOT / "models"
YUNET_MODEL = MODELS_DIR / "face_detection_yunet_2023mar.onnx"
SFACE_MODEL = MODELS_DIR / "face_recognition_sface_2021dec.onnx"


def models_available() -> tuple[bool, str]:
    missing = []
    if not YUNET_MODEL.is_file():
        missing.append(str(YUNET_MODEL))
    if not SFACE_MODEL.is_file():
        missing.append(str(SFACE_MODEL))
    if missing:
        return False, f"Missing face model file(s): {', '.join(missing)}"
    return True, "OK"


def _normalize_frame_bgr(frame: np.ndarray) -> np.ndarray:
    """Ensure camera frames (including grayscale/IR frames) are 3-channel uint8 BGR."""
    if frame is None:
        return frame
    if frame.ndim == 2:
        return cv2.cvtColor(frame, cv2.COLOR_GRAY2BGR)
    if frame.shape[2] == 1:
        return cv2.cvtColor(frame, cv2.COLOR_GRAY2BGR)
    if frame.shape[2] == 4:
        return cv2.cvtColor(frame, cv2.COLOR_BGRA2BGR)
    return frame


def is_camera_shutter_open(frame: Optional[np.ndarray]) -> bool:
    """Return False if camera privacy shutter is closed, covered, or returning a dead uniform frame."""
    if frame is None or frame.size == 0:
        return False
    bgr = _normalize_frame_bgr(frame)
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    mean_val = float(np.mean(gray))
    std_val = float(np.std(gray))
    # Closed shutter / covered lens is dark and uniform (low mean & low contrast)
    return mean_val >= 20.0 and std_val >= 10.0


def is_color_frame(frame: Optional[np.ndarray]) -> bool:
    """Return True if frame has real RGB chromaticity rather than monochrome/IR."""
    if frame is None or frame.ndim != 3 or frame.shape[2] < 3:
        return False
    b = frame[:, :, 0].astype(np.int16)
    g = frame[:, :, 1].astype(np.int16)
    r = frame[:, :, 2].astype(np.int16)
    rg = float(np.mean(np.abs(r - g)))
    rb = float(np.mean(np.abs(r - b)))
    return rg > 2.5 or rb > 2.5


def frame_quality_score(frame: np.ndarray, obs: Optional["FaceObservation"] = None) -> float:
    """Score frame quality for intruder capture: prefers real RGB color + detected face + sharpness + good exposure."""
    bgr = _normalize_frame_bgr(frame)
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    sharpness = float(cv2.Laplacian(gray, cv2.CV_64F).var())
    mean_b = float(np.mean(gray))
    # Ideal brightness around 90-170
    exposure_score = max(0.0, 100.0 - abs(mean_b - 125.0))
    color_bonus = 2000.0 if is_color_frame(bgr) else 0.0
    face_bonus = 0.0
    if obs is not None and obs.detected:
        face_bonus = 1000.0 + float(obs.score) * 300.0
    return color_bonus + face_bonus + min(sharpness, 400.0) + exposure_score


_CAMERA_LOCK = threading.Lock()


def is_applock_using_camera() -> bool:
    """Return True while AppLock Face ID / enrollment holds the local webcam."""
    return _CAMERA_LOCK.locked()


def open_camera_with_frame(index: int = 0) -> tuple[Optional[cv2.VideoCapture], Optional[np.ndarray]]:
    """Open camera as fast as possible (MSMF MJPG -> MSMF -> DSHOW) and return (cap, first_frame)."""
    attempts = (
        [
            (cv2.CAP_MSMF, True),
            (cv2.CAP_MSMF, False),
            (cv2.CAP_DSHOW, False),
            (cv2.CAP_ANY, False),
        ]
        if os.name == "nt"
        else [(cv2.CAP_ANY, False)]
    )
    mjpg = cv2.VideoWriter_fourcc(*"MJPG")
    for backend, use_mjpg in attempts:
        cap = None
        try:
            cap = cv2.VideoCapture(index, backend)
            if cap is not None and cap.isOpened():
                if use_mjpg:
                    cap.set(cv2.CAP_PROP_FOURCC, mjpg)
                ok, frame = cap.read()
                if ok and frame is not None and frame.size > 0:
                    return cap, frame
        except Exception:
            pass
        if cap is not None:
            try:
                cap.release()
            except Exception:
                pass
    return None, None


def open_camera(index: int = 0) -> Optional[cv2.VideoCapture]:
    """Open a camera device and verify it produces frames."""
    cap, _ = open_camera_with_frame(index)
    return cap


def list_cameras(max_index: int = 4) -> list[int]:
    """Return indices of working cameras."""
    found = []
    for idx in range(max_index):
        cap = open_camera(idx)
        if cap is not None:
            found.append(idx)
            cap.release()
    return found


@dataclass
class FaceObservation:
    detected: bool
    bbox: Optional[tuple[int, int, int, int]] = None  # x, y, w, h
    score: float = 0.0
    landmarks: Optional[np.ndarray] = None  # shape (5, 2)
    embedding: Optional[np.ndarray] = None  # shape (128,) L2-normalized
    yaw_ratio: float = 0.0                  # nose position relative to eye midpoint / inter-eye dist
    pitch_ratio: float = 0.0
    eye_brightness: float = 0.0
    face_count: int = 0


def cosine_similarity(a: np.ndarray, b: np.ndarray) -> float:
    na = float(np.linalg.norm(a))
    nb = float(np.linalg.norm(b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return float(np.dot(a, b) / (na * nb))


class FaceEngine:
    """Thread-safe OpenCV YuNet detector + SFace recognizer."""

    def __init__(self, score_threshold: float = 0.72, nms_threshold: float = 0.3):
        ok, msg = models_available()
        if not ok:
            raise FileNotFoundError(msg)
        self.score_threshold = score_threshold
        self.nms_threshold = nms_threshold
        self._lock = threading.Lock()
        self._input_size = (320, 320)
        self._detector = cv2.FaceDetectorYN_create(
            str(YUNET_MODEL), "", self._input_size, score_threshold, nms_threshold, 5000
        )
        self._recognizer = cv2.FaceRecognizerSF_create(str(SFACE_MODEL), "")

    def observe(self, frame: np.ndarray, compute_embedding: bool = True) -> FaceObservation:
        frame = _normalize_frame_bgr(frame)
        if frame is None or frame.size == 0:
            return FaceObservation(detected=False)

        h, w = frame.shape[:2]
        with self._lock:
            if (w, h) != self._input_size:
                self._detector.setInputSize((w, h))
                self._input_size = (w, h)

            _, faces = self._detector.detect(frame)
            if faces is None or len(faces) == 0:
                return FaceObservation(detected=False, face_count=0)

            best_idx = int(np.argmax(faces[:, 2] * faces[:, 3]))
            face = faces[best_idx]
            x, y, bw, bh = [int(v) for v in face[:4]]
            score = float(face[14])

            if bh < max(48, int(h * 0.12)) or bw < 48:
                return FaceObservation(detected=False, face_count=len(faces))

            landmarks = face[4:14].reshape(5, 2).astype(np.float32)
            r_eye, l_eye, nose, r_mouth, l_mouth = landmarks
            eye_dist = max(1.0, float(np.linalg.norm(l_eye - r_eye)))
            eye_mid = (r_eye + l_eye) * 0.5
            mouth_mid = (r_mouth + l_mouth) * 0.5
            eye_to_mouth = max(1.0, float(np.linalg.norm(mouth_mid - eye_mid)))

            yaw_ratio = float((nose[0] - eye_mid[0]) / eye_dist)
            pitch_ratio = float((nose[1] - eye_mid[1]) / eye_to_mouth)

            gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
            ey_vals = []
            r = max(4, int(eye_dist * 0.16))
            for ex, ey in (r_eye, l_eye):
                ix, iy = int(ex), int(ey)
                x1, x2 = max(0, ix - r), min(w, ix + r)
                y1, y2 = max(0, iy - r), min(h, iy + r)
                if x2 > x1 and y2 > y1:
                    patch = gray[y1:y2, x1:x2]
                    ey_vals.append(float(np.std(patch)))
            eye_metric = float(np.mean(ey_vals)) if ey_vals else 0.0

            emb = None
            if compute_embedding:
                aligned = self._recognizer.alignCrop(frame, face)
                feat = self._recognizer.feature(aligned).flatten().astype(np.float32)
                norm = float(np.linalg.norm(feat))
                if norm > 0:
                    emb = feat / norm

        return FaceObservation(
            detected=True,
            bbox=(x, y, bw, bh),
            score=score,
            landmarks=landmarks,
            embedding=emb,
            yaw_ratio=yaw_ratio,
            pitch_ratio=pitch_ratio,
            eye_brightness=eye_metric,
            face_count=len(faces),
        )

    def detect_all_faces(self, frame: np.ndarray) -> list[tuple[int, int, int, int, float]]:
        """Return all detected faces as [(x, y, w, h, score), ...] for highlighting alerts."""
        bgr = _normalize_frame_bgr(frame)
        if bgr is None or bgr.size == 0:
            return []
        h, w = bgr.shape[:2]
        with self._lock:
            if (w, h) != self._input_size:
                self._detector.setInputSize((w, h))
                self._input_size = (w, h)
            _, faces = self._detector.detect(bgr)
        if faces is None or len(faces) == 0:
            return []
        out = []
        for f in faces:
            x, y, bw, bh = [int(v) for v in f[:4]]
            sc = float(f[14])
            if bw >= 32 and bh >= 32:
                out.append((x, y, bw, bh, sc))
        return out

    @staticmethod
    def match_embeddings(
        probe: np.ndarray,
        gallery: list[list[float]],
        threshold: float = 0.42,
    ) -> tuple[bool, float]:
        if probe is None or not gallery:
            return False, 0.0
        scores = [cosine_similarity(probe, np.asarray(g, dtype=np.float32)) for g in gallery]
        best = max(scores)
        if len(scores) >= 3:
            # Require best >= threshold AND second-best reasonably close to suppress single outlier matches
            top2 = sorted(scores, reverse=True)[:2]
            ok = top2[0] >= threshold and top2[1] >= (threshold - 0.07)
            return ok, best
        return best >= threshold, best


_ENGINE_LOCK = threading.Lock()
_CACHED_ENGINE: Optional[FaceEngine] = None


def get_face_engine() -> FaceEngine:
    """Return a cached FaceEngine singleton so prompts don't reload 38MB ONNX each time."""
    global _CACHED_ENGINE
    if _CACHED_ENGINE is not None:
        return _CACHED_ENGINE
    with _ENGINE_LOCK:
        if _CACHED_ENGINE is None:
            _CACHED_ENGINE = FaceEngine()
        return _CACHED_ENGINE


class LivenessTracker:
    """Tracks live facial movement (subtle micro-motion or blink/head turn) across frames."""

    def __init__(self, mode: str = "motion"):
        self.mode = mode
        self.reset()

    def reset(self) -> None:
        self._yaws: list[float] = []
        self._pitches: list[float] = []
        self._eye_metrics: list[float] = []
        self._matched_frames: int = 0
        self._last_gray_crop: Optional[np.ndarray] = None
        self._motion_hits: int = 0
        self._start_ts = time.monotonic()

    @property
    def matched_frames(self) -> int:
        return self._matched_frames

    def update(self, frame: np.ndarray, obs: FaceObservation, is_match: bool) -> tuple[bool, str]:
        if not obs.detected or obs.bbox is None:
            return False, "Position your face in the camera frame"
        if obs.face_count > 1:
            return False, "Only one face should be visible"
        if not is_match:
            self._matched_frames = max(0, self._matched_frames - 1)
            return False, "Face not recognized — look directly at camera"

        self._matched_frames += 1
        self._yaws.append(obs.yaw_ratio)
        self._pitches.append(obs.pitch_ratio)
        self._eye_metrics.append(obs.eye_brightness)

        # Keep recent sliding window
        if len(self._yaws) > 45:
            self._yaws.pop(0)
            self._pitches.pop(0)
            self._eye_metrics.pop(0)

        # Track subtle pixel dynamics inside the face box to reject frozen stills
        x, y, bw, bh = obs.bbox
        frame_bgr = _normalize_frame_bgr(frame)
        fh, fw = frame_bgr.shape[:2]
        x1, y1 = max(0, x), max(0, y)
        x2, y2 = min(fw, x + bw), min(fh, y + bh)
        if x2 > x1 and y2 > y1:
            crop = cv2.cvtColor(frame_bgr[y1:y2, x1:x2], cv2.COLOR_BGR2GRAY)
            crop = cv2.resize(crop, (64, 64))
            if self._last_gray_crop is not None:
                diff = float(np.mean(cv2.absdiff(crop, self._last_gray_crop)))
                if 0.35 <= diff <= 42.0:
                    self._motion_hits += 1
            self._last_gray_crop = crop

        if self.mode == "off":
            if self._matched_frames >= 2:
                return True, "Face verified!"
            return False, "Verifying..."

        if self.mode == "motion":
            if self._matched_frames >= 2 and self._motion_hits >= 1:
                return True, "Face verified!"
            return False, "Face matched — verifying live..."

        # Default: blink_or_turn
        yaw_span = (max(self._yaws) - min(self._yaws)) if self._yaws else 0.0
        pitch_span = (max(self._pitches) - min(self._pitches)) if self._pitches else 0.0
        eye_drop = False
        if len(self._eye_metrics) >= 6:
            baseline = float(np.percentile(self._eye_metrics, 80))
            trough = float(np.min(self._eye_metrics))
            if baseline > 6.0 and (baseline - trough) / baseline >= 0.22:
                eye_drop = True

        liveness_ok = (yaw_span >= 0.055) or (pitch_span >= 0.055) or (eye_drop and self._motion_hits >= 1)
        if liveness_ok and self._matched_frames >= 3:
            return True, "Face + liveness verified!"

        if self._matched_frames < 2:
            return False, "Face matched — blink or slightly turn head"
        return False, "Almost there — blink or slightly turn/nod head"
