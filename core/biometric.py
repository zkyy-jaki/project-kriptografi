"""Biometrik wajah pakai OpenCV (Haar cascade buat deteksi, LBPH buat pengenalan).
Dipilih karena instalasinya simpel (tanpa dlib). Template wajah disimpan terenkripsi pakai token dongle."""
import os
import tempfile
import time

import cv2
import numpy as np

SIZE = (120, 120)
WARMUP_FRAMES = 10  # Lewati frame awal agar auto-exposure webcam stabil
DEFAULT_TIMEOUT_SEC = 30.0
CONF_THRESHOLD = float(os.environ.get("SV_FACE_THRESHOLD", "85.0"))  # LBPH: makin KECIL makin mirip.
_cascade = None
_clahe = cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8))


CASCADE_FILE = "haarcascade_frontalface_default.xml"


def _new_recognizer():
    """Buat instance LBPH standar (grid 8x8) agar skala threshold konsisten dan pemisahan tetap kuat."""
    return cv2.face.LBPHFaceRecognizer_create(radius=1, neighbors=8, grid_x=8, grid_y=8)


def _get_cascade():
    """Pakai file cascade yang dibundel di folder core/ (OpenCV 5.x tidak lagi menyertakannya)."""
    global _cascade
    if _cascade is None:
        candidates = [os.path.join(os.path.dirname(os.path.abspath(__file__)), CASCADE_FILE)]
        if hasattr(cv2, "data"):
            candidates.append(os.path.join(cv2.data.haarcascades, CASCADE_FILE))
        for path in candidates:
            if os.path.exists(path):
                c = cv2.CascadeClassifier(path)
                if not c.empty():
                    _cascade = c
                    break
        if _cascade is None:
            raise RuntimeError("File haarcascade_frontalface_default.xml tidak ditemukan / gagal dimuat")
    return _cascade


def _face_crop(frame):
    gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
    faces = _get_cascade().detectMultiScale(gray, 1.2, 5, minSize=(80, 80))
    if len(faces) == 0:
        return None, None
    x, y, w, h = max(faces, key=lambda f: f[2] * f[3])
    mx, my = int(w * 0.10), int(h * 0.05)
    roi = gray[y + my:y + h - my, x + mx:x + w - mx]
    if roi.size == 0:
        roi = gray[y:y + h, x:x + w]
    resized = cv2.resize(roi, SIZE)
    blurred = cv2.GaussianBlur(resized, (5, 5), 0)
    return _clahe.apply(blurred), (x, y, w, h)


def capture_faces(
    n=30,
    title="SecureVault - Kamera (ESC = batal)",
    camera=0,
    hint="",
    timeout_sec: float = DEFAULT_TIMEOUT_SEC,
):
    cap = cv2.VideoCapture(camera)
    if not cap.isOpened():
        raise RuntimeError("Kamera tidak bisa dibuka")
    faces, frame_idx = [], 0
    deadline = time.monotonic() + max(5.0, float(timeout_sec))
    try:
        while len(faces) < n:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"Waktu habis ({int(timeout_sec)} detik): wajah tidak terdeteksi cukup ({len(faces)}/{n})"
                )
            ok, frame = cap.read()
            if not ok:
                raise RuntimeError("Gagal membaca kamera")
            if frame_idx < WARMUP_FRAMES:
                cv2.putText(frame, "Menyiapkan kamera...", (10, 30), cv2.FONT_HERSHEY_SIMPLEX, 0.8, (0, 220, 255), 2)
            else:
                crop, box = _face_crop(frame)
                if crop is not None:
                    x, y, w, h = box
                    cv2.rectangle(frame, (x, y), (x + w, y + h), (0, 255, 0), 2)
                    if (frame_idx - WARMUP_FRAMES) % 4 == 0:
                        faces.append(crop)
                cv2.putText(
                    frame,
                    f"{len(faces)}/{n}  ({int(remaining)}s)",
                    (10, 30),
                    cv2.FONT_HERSHEY_SIMPLEX,
                    0.9,
                    (0, 255, 0),
                    2,
                )
                if hint:
                    cv2.putText(frame, hint, (10, 62), cv2.FONT_HERSHEY_SIMPLEX, 0.6, (255, 255, 255), 2)
            frame_idx += 1
            cv2.imshow(title, frame)
            if cv2.waitKey(30) & 0xFF == 27:
                raise RuntimeError("Dibatalkan")
            if cv2.getWindowProperty(title, cv2.WND_PROP_VISIBLE) < 1:
                raise RuntimeError("Dibatalkan")
    finally:
        cap.release()
        cv2.destroyAllWindows()
        cv2.waitKey(1)
    return faces


def train_model(faces) -> bytes:
    if not faces:
        raise ValueError("Tidak ada data wajah yang direkam")
    rec = _new_recognizer()
    rec.train(faces, np.zeros(len(faces), dtype=np.int32))
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "m.yml")
        rec.write(p)
        with open(p, "rb") as f:
            return f.read()


def score_model(model_bytes: bytes, faces) -> float:
    if not faces:
        raise ValueError("Tidak ada data wajah untuk diverifikasi")
    rec = _new_recognizer()
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "m.yml")
        with open(p, "wb") as f:
            f.write(model_bytes)
        rec.read(p)
    scores = [rec.predict(f)[1] for f in faces]
    return float(np.percentile(scores, 25))


def verify_face(model_bytes: bytes, timeout_sec: float = DEFAULT_TIMEOUT_SEC):
    """Buka kamera, ambil 12 frame wajah, return (cocok?, skor)."""
    score = score_model(model_bytes, capture_faces(12, hint="Hadap kamera sebentar", timeout_sec=timeout_sec))
    return score <= CONF_THRESHOLD, score
