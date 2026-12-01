"""Biometrik wajah pakai OpenCV (Haar cascade buat deteksi, LBPH buat pengenalan).
Dipilih karena instalasinya simpel (tanpa dlib). Template wajah disimpan terenkripsi pakai token dongle."""
import os
import tempfile

import cv2
import numpy as np

SIZE = (100, 100)
CONF_THRESHOLD = 70.0  # LBPH: makin KECIL makin mirip. Naikkan kalau sering gagal, turunkan kalau terlalu longgar.
_cascade = None


CASCADE_FILE = "haarcascade_frontalface_default.xml"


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
    faces = _get_cascade().detectMultiScale(gray, 1.3, 5, minSize=(80, 80))
    if len(faces) == 0:
        return None, None
    x, y, w, h = max(faces, key=lambda f: f[2] * f[3])
    crop = cv2.equalizeHist(cv2.resize(gray[y:y + h, x:x + w], SIZE))
    return crop, (x, y, w, h)


def capture_faces(n=30, title="SecureVault - Kamera (ESC = batal)", camera=0):
    cap = cv2.VideoCapture(camera)
    if not cap.isOpened():
        raise RuntimeError("Kamera tidak bisa dibuka")
    faces, i = [], 0
    try:
        while len(faces) < n:
            ok, frame = cap.read()
            if not ok:
                raise RuntimeError("Gagal membaca kamera")
            crop, box = _face_crop(frame)
            if crop is not None:
                x, y, w, h = box
                cv2.rectangle(frame, (x, y), (x + w, y + h), (0, 255, 0), 2)
                if i % 3 == 0:
                    faces.append(crop)
            i += 1
            cv2.putText(frame, f"{len(faces)}/{n}", (10, 30), cv2.FONT_HERSHEY_SIMPLEX, 1, (0, 255, 0), 2)
            cv2.imshow(title, frame)
            if cv2.waitKey(30) & 0xFF == 27:
                raise RuntimeError("Dibatalkan")
            if cv2.getWindowProperty(title, cv2.WND_PROP_VISIBLE) < 1:
                raise RuntimeError("Dibatalkan")
    finally:
        cap.release()
        cv2.destroyAllWindows()
    return faces


def train_model(faces) -> bytes:
    if not faces:
        raise ValueError("Tidak ada data wajah yang direkam")
    rec = cv2.face.LBPHFaceRecognizer_create()
    rec.train(faces, np.zeros(len(faces), dtype=np.int32))
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "m.yml")
        rec.write(p)
        with open(p, "rb") as f:
            return f.read()


def score_model(model_bytes: bytes, faces) -> float:
    if not faces:
        raise ValueError("Tidak ada data wajah untuk diverifikasi")
    rec = cv2.face.LBPHFaceRecognizer_create()
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "m.yml")
        with open(p, "wb") as f:
            f.write(model_bytes)
        rec.read(p)
    return float(np.median([rec.predict(f)[1] for f in faces]))


def verify_face(model_bytes: bytes):
    """Buka kamera, ambil 10 frame wajah, return (cocok?, skor)."""
    score = score_model(model_bytes, capture_faces(10))
    return score <= CONF_THRESHOLD, score
