"""SecureVault Web Workbench — FastAPI bridge wrapping core/ cryptographic modules."""
import base64
import copy
import hashlib
import io
import os
import secrets
import shutil
import sqlite3
import tempfile
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import List, Optional

import cv2
import numpy as np
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import Body, Cookie, FastAPI, File, Form, HTTPException, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from PIL import Image, ImageDraw
from pydantic import BaseModel

from core import auth, biometric, blockchain, db, dongle, file_crypto, stego, text_crypto

BASE_DIR = Path(__file__).resolve().parent
WEB_DIR = BASE_DIR / "web"
SESSION_COOKIE = "sv_session"
MAX_UPLOAD_BYTES = 100 * 1024 * 1024  # 100 MiB
MAX_IMAGE_BYTES = 20 * 1024 * 1024  # 20 MiB
STREAM_CHUNK_BYTES = 64 * 1024

# Vault key tetap di RAM server (sama seperti app.py), tidak pernah dikirim ke browser.
SESSIONS: dict[str, auth.Session] = {}
DOWNLOAD_DIR = Path(tempfile.mkdtemp(prefix="sv_downloads_"))
DOWNLOADS: dict[str, tuple[Path, str, str, float]] = {}  # id -> (path, filename, media_type, ts)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    db.init_db()
    yield
    try:
        shutil.rmtree(DOWNLOAD_DIR, ignore_errors=True)
    except OSError:
        pass


app = FastAPI(title="SecureVault Workbench", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")


def _cleanup_downloads():
    now = time.time()
    stale = [k for k, v in DOWNLOADS.items() if now - v[3] > 1800]
    for k in stale:
        item = DOWNLOADS.pop(k, None)
        if item:
            try:
                item[0].unlink(missing_ok=True)
            except OSError:
                pass


def _store_download_file(src_path: Path, filename: str, media_type: str = "application/octet-stream") -> str:
    _cleanup_downloads()
    DOWNLOAD_DIR.mkdir(parents=True, exist_ok=True)
    fid = uuid.uuid4().hex[:12]
    dst = DOWNLOAD_DIR / fid
    shutil.copyfile(src_path, dst)
    DOWNLOADS[fid] = (dst, filename, media_type, time.time())
    return fid


def _store_download_bytes(data: bytes, filename: str, media_type: str = "application/octet-stream") -> str:
    _cleanup_downloads()
    DOWNLOAD_DIR.mkdir(parents=True, exist_ok=True)
    fid = uuid.uuid4().hex[:12]
    dst = DOWNLOAD_DIR / fid
    dst.write_bytes(data)
    DOWNLOADS[fid] = (dst, filename, media_type, time.time())
    return fid


async def _save_upload_stream(upload: UploadFile, dst: Path, max_bytes: int = MAX_UPLOAD_BYTES) -> int:
    total = 0
    with open(dst, "wb") as fout:
        while True:
            chunk = await upload.read(STREAM_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                fout.close()
                dst.unlink(missing_ok=True)
                raise HTTPException(
                    status_code=413,
                    detail=f"Ukuran file melebihi batas maksimal ({max_bytes // (1024 * 1024)} MB)",
                )
            fout.write(chunk)
    return total


async def _hash_upload_stream(upload: UploadFile, max_bytes: int = MAX_UPLOAD_BYTES) -> str:
    h = hashlib.sha256()
    total = 0
    while True:
        chunk = await upload.read(STREAM_CHUNK_BYTES)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Ukuran file melebihi batas maksimal ({max_bytes // (1024 * 1024)} MB)",
            )
        h.update(chunk)
    return h.hexdigest()


def _read_file_head(path: Path, offset: int = 0, limit: int = 48) -> tuple[bytes, int]:
    size = path.stat().st_size
    with open(path, "rb") as f:
        if offset:
            f.seek(offset)
        data = f.read(limit + 1)
    return data, size


def _require_session(sv_session: Optional[str]) -> auth.Session:
    if not sv_session or sv_session not in SESSIONS:
        raise HTTPException(status_code=401, detail="Sesi tidak aktif, silakan login ulang")
    return SESSIONS[sv_session]


def _key_fingerprint(key: bytes) -> str:
    return hashlib.sha256(key).hexdigest()[:12]


def _hex_preview(data: bytes, limit: int = 48, total_len: Optional[int] = None) -> str:
    chunk = data[:limit]
    hex_str = " ".join(f"{b:02x}" for b in chunk)
    full = total_len if total_len is not None else len(data)
    return hex_str + (" …" if full > limit else "")


def _dongle_snapshot(user_id: Optional[int] = None) -> dict:
    all_found = dongle.list_valid_dongles()
    valid_dongles = []
    for user, _tok, mount in all_found:
        is_virt = dongle.is_virtual_mount(mount)
        try:
            drec = db.get_dongle(user["id"])
        except sqlite3.Error:
            drec = None
        valid_dongles.append(
            {
                "username": user["username"],
                "user_id": user["id"],
                "kind": "Virtual" if is_virt else "USB",
                "media_label": "Dongle Virtual" if is_virt else "USB Removable",
                "has_face": bool(drec and drec["face_model"]),
            }
        )

    valid = None
    if user_id is not None:
        valid = next((d for d in valid_dongles if d["user_id"] == user_id), None)
    if valid is None and valid_dongles:
        valid = valid_dongles[0]

    return {
        "virtual_plugged": dongle.is_virtual_plugged(),
        "has_virtual_key": dongle.has_virtual_key(user_id=user_id),
        "valid_dongle": valid,
        "valid_dongles": valid_dongles,
        "mounts": [
            {
                "path": m,
                "label": "Dongle Virtual" if dongle.is_virtual_mount(m) else m,
                "is_virtual": dongle.is_virtual_mount(m),
            }
            for m in dongle.list_removable()
        ],
    }


def _extract_crops_from_data_urls(frames: List[str]) -> list:
    crops = []
    for item in frames[:40]:
        raw_b64 = item.split(",", 1)[1] if "," in item else item
        try:
            arr = np.frombuffer(base64.b64decode(raw_b64), dtype=np.uint8)
        except Exception:
            continue
        img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
        if img is None:
            continue
        crop, _box = biometric._face_crop(img)
        if crop is not None:
            crops.append(crop)
    return crops


# ---------------- Models ----------------
class AuthPayload(BaseModel):
    username: str
    password: str


class VirtualDonglePayload(BaseModel):
    plugged: bool


class TextCryptoPayload(BaseModel):
    text: str
    passphrase: str


class NotePayload(BaseModel):
    title: str
    body: str


class TamperPayload(BaseModel):
    block_index: int = 1
    fake_owner: str = "hacker"


class EnrollDonglePayload(BaseModel):
    mount: str


class FramesPayload(BaseModel):
    frames: List[str]
    user_id: Optional[int] = None


class BiometricPayload(BaseModel):
    user_id: Optional[int] = None


# ---------------- Root & Status ----------------
@app.get("/", response_class=HTMLResponse)
def index():
    return HTMLResponse((WEB_DIR / "index.html").read_text(encoding="utf-8"))


@app.get("/api/status")
def api_status(sv_session: Optional[str] = Cookie(default=None)):
    sess = SESSIONS.get(sv_session) if sv_session else None
    user_info = None
    if sess:
        try:
            drec = db.get_dongle(sess.user_id)
        except sqlite3.Error:
            drec = None
        user_info = {
            "user_id": sess.user_id,
            "username": sess.username,
            "key_fingerprint": _key_fingerprint(sess.vault_key),
            "has_dongle": bool(drec),
            "has_face": bool(drec and drec["face_model"]),
        }
    return {
        "session": user_info,
        "dongle": _dongle_snapshot(user_id=sess.user_id if sess else None),
        "limits": {
            "max_plaintext_chars": text_crypto.MAX_PLAINTEXT_CHARS,
            "max_token_chars": text_crypto.MAX_TOKEN_CHARS,
            "max_note_title_chars": db.MAX_NOTE_TITLE_CHARS,
            "max_note_body_chars": db.MAX_NOTE_BODY_CHARS,
            "max_upload_mb": MAX_UPLOAD_BYTES // (1024 * 1024),
        },
    }


@app.get("/api/users")
def api_users(sv_session: Optional[str] = Cookie(default=None)):
    _require_session(sv_session)
    try:
        with db._db() as c:
            rows = c.execute("SELECT id, username FROM users ORDER BY username ASC").fetchall()
        return {"users": [r["username"] for r in rows]}
    except sqlite3.Error as e:
        raise HTTPException(status_code=500, detail=f"Gagal memuat daftar user: {e}")


@app.get("/api/download/{fid}")
def api_download(fid: str):
    item = DOWNLOADS.get(fid)
    if not item or not item[0].is_file():
        raise HTTPException(status_code=404, detail="File hasil sudah kedaluwarsa")
    file_path, filename, media_type, _ts = item
    return FileResponse(path=str(file_path), filename=filename, media_type=media_type)


# ---------------- Auth & Dongle ----------------
@app.post("/api/auth/register")
def api_register(payload: AuthPayload):
    try:
        auth.register(payload.username, payload.password)
        return {"ok": True, "message": "Akun terdaftar, silakan masuk"}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Gagal mendaftarkan akun: {e}")


@app.post("/api/auth/login")
def api_login(payload: AuthPayload):
    try:
        session = auth.login(payload.username, payload.password)
        if db.get_dongle(session.user_id):
            found = dongle.find_valid_dongle(user_id=session.user_id)
            if not found:
                raise ValueError(
                    "Akun terkunci dongle: colokkan USB dongle atau aktifkan Dongle Virtual"
                )
    except ValueError as e:
        raise HTTPException(status_code=401, detail=str(e))
    except sqlite3.Error as e:
        raise HTTPException(status_code=500, detail=f"Kesalahan database: {e}")

    sid = secrets.token_urlsafe(32)
    SESSIONS[sid] = session
    resp = JSONResponse({"ok": True, "username": session.username})
    resp.set_cookie(SESSION_COOKIE, sid, httponly=True, samesite="lax")
    return resp


@app.post("/api/auth/logout")
def api_logout(sv_session: Optional[str] = Cookie(default=None)):
    if sv_session:
        SESSIONS.pop(sv_session, None)
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(SESSION_COOKIE)
    return resp


@app.post("/api/dongle/virtual")
def api_virtual_dongle(payload: VirtualDonglePayload, sv_session: Optional[str] = Cookie(default=None)):
    sess = SESSIONS.get(sv_session) if sv_session else None
    dongle.set_virtual_plugged(payload.plugged)
    return {"ok": True, "dongle": _dongle_snapshot(user_id=sess.user_id if sess else None)}


def _finish_biometric_login(user, token, rec, ok: bool, score: float):
    if not ok:
        raise HTTPException(
            status_code=401,
            detail=f"Wajah tidak cocok (jarak {score:.1f}, batas {biometric.CONF_THRESHOLD:.0f})",
        )
    try:
        vault_key = dongle.decrypt_blob(token, "wrap", rec["wrapped_key"])
    except InvalidTag:
        raise HTTPException(status_code=401, detail="Kunci vault gagal dibuka dengan dongle ini")

    sid = secrets.token_urlsafe(32)
    sess = auth.Session(user["id"], user["username"], vault_key)
    try:
        auth.ensure_signing_keys(sess)
    except Exception:
        pass
    SESSIONS[sid] = sess
    resp = JSONResponse({"ok": True, "username": user["username"], "score": round(score, 2)})
    resp.set_cookie(SESSION_COOKIE, sid, httponly=True, samesite="lax")
    return resp


@app.post("/api/auth/biometric")
async def api_biometric_opencv(payload: Optional[BiometricPayload] = Body(default=None)):
    target_uid = payload.user_id if payload else None
    found = await run_in_threadpool(dongle.find_valid_dongle, target_uid)
    if not found:
        raise HTTPException(status_code=400, detail="Dongle tidak valid atau belum tercolok")
    user, token = found
    rec = db.get_dongle(user["id"])
    if not rec or not rec["face_model"]:
        raise HTTPException(status_code=400, detail="Wajah belum didaftarkan di menu Keamanan")
    try:
        model = dongle.decrypt_blob(token, "face", rec["face_model"])
        ok, score = await run_in_threadpool(biometric.verify_face, model)
    except InvalidTag:
        raise HTTPException(status_code=401, detail="Token dongle tidak cocok dengan template wajah")
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Biometrik gagal: {e or type(e).__name__}")
    return _finish_biometric_login(user, token, rec, ok, score)


@app.post("/api/auth/biometric-frames")
async def api_biometric_frames(payload: FramesPayload):
    found = await run_in_threadpool(dongle.find_valid_dongle, payload.user_id)
    if not found:
        raise HTTPException(status_code=400, detail="Dongle tidak valid atau belum tercolok")
    user, token = found
    rec = db.get_dongle(user["id"])
    if not rec or not rec["face_model"]:
        raise HTTPException(status_code=400, detail="Wajah belum didaftarkan di menu Keamanan")
    try:
        model = dongle.decrypt_blob(token, "face", rec["face_model"])
        crops = await run_in_threadpool(_extract_crops_from_data_urls, payload.frames)
        if len(crops) < 3:
            raise ValueError("Wajah tidak terdeteksi jelas di kamera (posisikan wajah ke tengah)")
        score = await run_in_threadpool(biometric.score_model, model, crops)
        ok = score <= biometric.CONF_THRESHOLD
    except InvalidTag:
        raise HTTPException(status_code=401, detail="Token dongle tidak cocok dengan template wajah")
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e) or type(e).__name__)
    return _finish_biometric_login(user, token, rec, ok, score)


# ---------------- Teks: Super Enkripsi ----------------
@app.post("/api/text/encrypt")
def api_text_encrypt(payload: TextCryptoPayload, sv_session: Optional[str] = Cookie(default=None)):
    _require_session(sv_session)
    if not payload.passphrase:
        raise HTTPException(status_code=400, detail="Passphrase tidak boleh kosong")
    if len(payload.passphrase) > text_crypto.MAX_PASSPHRASE_CHARS:
        raise HTTPException(status_code=400, detail=f"Passphrase maksimal {text_crypto.MAX_PASSPHRASE_CHARS} karakter")
    if len(payload.text) > text_crypto.MAX_PLAINTEXT_CHARS:
        raise HTTPException(
            status_code=400,
            detail=f"Teks terlalu panjang ({len(payload.text)} karakter). Maksimal {text_crypto.MAX_PLAINTEXT_CHARS} karakter.",
        )

    raw_bytes = payload.text.encode("utf-8")
    salt, nonce = os.urandom(16), os.urandom(12)
    aes_key, vkey, tkey = text_crypto._derive(payload.passphrase, salt)
    step1 = text_crypto.vigenere(raw_bytes, vkey)
    step2 = text_crypto.transpose_enc(step1, tkey)
    ct = AESGCM(aes_key).encrypt(nonce, step2, None)
    token = base64.b64encode(salt + nonce + ct).decode()
    return {
        "result": token,
        "xray": {
            "mode": "encrypt",
            "plaintext_bytes": len(raw_bytes),
            "salt_hex": salt.hex(),
            "nonce_hex": nonce.hex(),
            "vkey_hex": vkey.hex(),
            "tkey_order": text_crypto._order(tkey),
            "stage1_hex": _hex_preview(step1),
            "stage2_hex": _hex_preview(step2),
            "stage3_hex": _hex_preview(ct),
            "ciphertext_bytes": len(ct),
            "token_chars": len(token),
        },
    }


@app.post("/api/text/decrypt")
def api_text_decrypt(payload: TextCryptoPayload, sv_session: Optional[str] = Cookie(default=None)):
    _require_session(sv_session)
    if not payload.passphrase:
        raise HTTPException(status_code=400, detail="Passphrase tidak boleh kosong")
    if len(payload.passphrase) > text_crypto.MAX_PASSPHRASE_CHARS:
        raise HTTPException(status_code=400, detail=f"Passphrase maksimal {text_crypto.MAX_PASSPHRASE_CHARS} karakter")
    cleaned = payload.text.strip()
    if len(cleaned) > text_crypto.MAX_TOKEN_CHARS:
        raise HTTPException(
            status_code=400,
            detail=f"Token terlalu panjang ({len(cleaned)} karakter). Maksimal {text_crypto.MAX_TOKEN_CHARS} karakter.",
        )
    try:
        raw = base64.b64decode(cleaned, validate=True)
        if len(raw) < 44:
            raise ValueError("Token terlalu pendek")
        salt, nonce, ct = raw[:16], raw[16:28], raw[28:]
        aes_key, vkey, tkey = text_crypto._derive(payload.passphrase, salt)
        step2 = AESGCM(aes_key).decrypt(nonce, ct, None)
        step1 = text_crypto.transpose_dec(step2, tkey)
        plain_bytes = text_crypto.vigenere(step1, vkey, decrypt=True)
        plaintext = plain_bytes.decode("utf-8")
    except Exception:
        raise HTTPException(status_code=400, detail="Gagal dekripsi: passphrase salah atau token telah diubah")

    return {
        "result": plaintext,
        "xray": {
            "mode": "decrypt",
            "plaintext_bytes": len(plain_bytes),
            "salt_hex": salt.hex(),
            "nonce_hex": nonce.hex(),
            "vkey_hex": vkey.hex(),
            "tkey_order": text_crypto._order(tkey),
            "stage3_hex": _hex_preview(ct),
            "stage2_hex": _hex_preview(step2),
            "stage1_hex": _hex_preview(step1),
            "ciphertext_bytes": len(ct),
            "token_chars": len(cleaned),
        },
    }


# ---------------- File: ChaCha20-Poly1305 (Streaming) ----------------
@app.post("/api/file/encrypt")
async def api_file_encrypt(
    passphrase: str = Form(...),
    file: UploadFile = File(...),
    sv_session: Optional[str] = Cookie(default=None),
):
    _require_session(sv_session)
    if not passphrase:
        raise HTTPException(status_code=400, detail="Passphrase tidak boleh kosong")
    fname = os.path.basename(file.filename or "file.bin")
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        src = Path(d) / "input.bin"
        dst = Path(d) / "output.svf"
        orig_size = await _save_upload_stream(file, src, MAX_UPLOAD_BYTES)
        try:
            await run_in_threadpool(file_crypto.encrypt_file, str(src), str(dst), passphrase)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Gagal mengenkripsi file: {e}")

        orig_head, _ = _read_file_head(src, 0, 48)
        enc_hdr, enc_size = _read_file_head(dst, 0, 36)
        enc_body_head, _ = _read_file_head(dst, 36, 48)
        fid = _store_download_file(dst, fname + ".svf")

    return {
        "download_url": f"/api/download/{fid}",
        "out_name": fname + ".svf",
        "anatomy": {
            "orig_name": fname,
            "orig_size": orig_size,
            "enc_size": enc_size,
            "magic": enc_hdr[:4].decode("ascii", errors="replace"),
            "salt_hex": enc_hdr[4:20].hex(),
            "nonce_hex": enc_hdr[20:32].hex(),
            "ct_size": max(0, enc_size - 36),
            "orig_hex": _hex_preview(orig_head, 48, orig_size),
            "enc_hex": _hex_preview(enc_body_head, 48, max(0, enc_size - 36)),
        },
    }


@app.post("/api/file/decrypt")
async def api_file_decrypt(
    passphrase: str = Form(...),
    file: UploadFile = File(...),
    sv_session: Optional[str] = Cookie(default=None),
):
    _require_session(sv_session)
    if not passphrase:
        raise HTTPException(status_code=400, detail="Passphrase tidak boleh kosong")
    fname = os.path.basename(file.filename or "file.svf")
    out_name = fname[:-4] if fname.lower().endswith(".svf") else f"decrypted_{fname}"
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        src = Path(d) / "in.svf"
        dst = Path(d) / "out.bin"
        enc_size = await _save_upload_stream(file, src, MAX_UPLOAD_BYTES)
        try:
            await run_in_threadpool(file_crypto.decrypt_file, str(src), str(dst), passphrase)
        except Exception:
            raise HTTPException(status_code=400, detail="Gagal dekripsi: passphrase salah atau file .svf dimodifikasi")

        enc_hdr, _ = _read_file_head(src, 0, 36)
        magic_str = enc_hdr[:4].decode("ascii", errors="replace")
        hdr_len = 36 if magic_str == "SVF2" else 32
        enc_body_head, _ = _read_file_head(src, hdr_len, 48)
        dec_head, dec_size = _read_file_head(dst, 0, 48)
        fid = _store_download_file(dst, out_name)

    return {
        "download_url": f"/api/download/{fid}",
        "out_name": out_name,
        "anatomy": {
            "orig_name": fname,
            "orig_size": enc_size,
            "enc_size": dec_size,
            "magic": magic_str,
            "salt_hex": enc_hdr[4:20].hex(),
            "nonce_hex": enc_hdr[20:32].hex(),
            "ct_size": max(0, enc_size - hdr_len),
            "orig_hex": _hex_preview(enc_body_head, 48, max(0, enc_size - hdr_len)),
            "enc_hex": _hex_preview(dec_head, 48, dec_size),
        },
    }


# ---------------- Catatan (SQLite AES-256-GCM + AAD) ----------------
@app.get("/api/notes")
def api_list_notes(sv_session: Optional[str] = Cookie(default=None)):
    sess = _require_session(sv_session)
    try:
        decrypted = db.list_notes(sess.user_id, sess.vault_key)
        with db._db() as c:
            raw_rows = c.execute(
                "SELECT id, title, body, created FROM notes WHERE user_id=? ORDER BY id DESC",
                (sess.user_id,),
            ).fetchall()
    except sqlite3.Error as e:
        raise HTTPException(status_code=500, detail=f"Gagal membaca catatan: {e}")

    raw_map = {r["id"]: r for r in raw_rows}
    notes = []
    for nid, title, body, created in decrypted:
        rr = raw_map.get(nid)
        t_blob = bytes(rr["title"]) if rr else b""
        b_blob = bytes(rr["body"]) if rr else b""
        notes.append(
            {
                "id": nid,
                "title": title,
                "body": body,
                "created": created,
                "raw": {
                    "title_nonce": t_blob[:12].hex(),
                    "title_ct": _hex_preview(t_blob[12:], 24),
                    "body_nonce": b_blob[:12].hex(),
                    "body_ct": _hex_preview(b_blob[12:], 36),
                    "total_blob_bytes": len(t_blob) + len(b_blob),
                },
            }
        )
    return {"notes": notes}


@app.post("/api/notes")
def api_add_note(payload: NotePayload, sv_session: Optional[str] = Cookie(default=None)):
    sess = _require_session(sv_session)
    title = payload.title.strip()
    if not title:
        raise HTTPException(status_code=400, detail="Judul catatan tidak boleh kosong")
    try:
        db.add_note(sess.user_id, sess.vault_key, title, payload.body.strip())
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except sqlite3.Error as e:
        raise HTTPException(status_code=500, detail=f"Gagal menyimpan catatan: {e}")
    return {"ok": True}


# ---------------- Gambar (Steganografi LSB) ----------------
def _make_sample_png() -> bytes:
    w, h = 480, 320
    img = Image.new("RGB", (w, h), (15, 22, 34))
    draw = ImageDraw.Draw(img)
    for y in range(0, h, 32):
        draw.line([(0, y), (w, y)], fill=(28, 38, 56), width=1)
    for x in range(0, w, 32):
        draw.line([(x, 0), (x, h)], fill=(28, 38, 56), width=1)
    draw.rounded_rectangle([40, 48, 440, 272], radius=14, outline=(56, 189, 248), width=2, fill=(20, 29, 44))
    draw.rectangle([72, 92, 168, 188], fill=(32, 48, 72), outline=(76, 195, 138), width=2)
    draw.line([(72, 188), (112, 128), (138, 154), (168, 112)], fill=(238, 240, 245), width=2)
    draw.rectangle([198, 98, 404, 116], fill=(238, 240, 245))
    draw.rectangle([198, 132, 356, 144], fill=(122, 130, 150))
    draw.rectangle([198, 156, 316, 168], fill=(122, 130, 150))
    draw.rectangle([72, 220, 404, 240], fill=(17, 20, 28), outline=(56, 189, 248), width=1)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


@app.post("/api/stego/sample")
def api_stego_sample(sv_session: Optional[str] = Cookie(default=None)):
    _require_session(sv_session)
    png_bytes = _make_sample_png()
    with Image.open(io.BytesIO(png_bytes)) as im:
        w, h = im.size
    cap = (w * h * 3 - stego.HEADER_BITS) // 8
    return {
        "filename": "calibration_sample.png",
        "width": w,
        "height": h,
        "capacity_bytes": cap,
        "data_url": "data:image/png;base64," + base64.b64encode(png_bytes).decode(),
    }


def _inspect_image_file(path: Path) -> tuple[int, int, int, str]:
    with Image.open(path) as im:
        rgb = im.convert("RGB")
        w, h = rgb.size
        cap = max(0, (w * h * 3 - stego.HEADER_BITS) // 8)
        buf = io.BytesIO()
        rgb.save(buf, format="PNG")
    return w, h, cap, "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()


@app.post("/api/stego/inspect")
async def api_stego_inspect(
    file: UploadFile = File(...),
    sv_session: Optional[str] = Cookie(default=None),
):
    _require_session(sv_session)
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        src = Path(d) / "inspect.img"
        await _save_upload_stream(file, src, MAX_IMAGE_BYTES)
        try:
            w, h, cap, data_url = await run_in_threadpool(_inspect_image_file, src)
        except Exception:
            raise HTTPException(status_code=400, detail="File bukan gambar valid")
    return {"filename": file.filename, "width": w, "height": h, "capacity_bytes": cap, "data_url": data_url}


def _do_stego_embed(src: Path, dst: Path, message: str, passphrase: str) -> dict:
    cap = stego.capacity_bytes(str(src))
    stego.embed(str(src), str(dst), message, passphrase)
    stego_bytes = dst.read_bytes()

    with Image.open(src) as im_o, Image.open(dst) as im_s:
        orig_arr = np.array(im_o.convert("RGB"), dtype=np.uint8)
        stego_arr = np.array(im_s.convert("RGB"), dtype=np.uint8)
    flat_o = orig_arr.reshape(-1)
    flat_s = stego_arr.reshape(-1)
    header = np.packbits(flat_s[:stego.HEADER_BITS] & 1).tobytes()
    payload_len = int.from_bytes(header[4:8], "big")
    bits_written = stego.HEADER_BITS + payload_len * 8
    changed_channels = int(np.sum(flat_o[:bits_written] != flat_s[:bits_written]))

    orig_png = io.BytesIO()
    Image.fromarray(orig_arr, "RGB").save(orig_png, format="PNG")
    fid = _store_download_bytes(stego_bytes, "stego.png", "image/png")
    return {
        "download_url": f"/api/download/{fid}",
        "orig_data_url": "data:image/png;base64," + base64.b64encode(orig_png.getvalue()).decode(),
        "stego_data_url": "data:image/png;base64," + base64.b64encode(stego_bytes).decode(),
        "xray": {
            "width": int(orig_arr.shape[1]),
            "height": int(orig_arr.shape[0]),
            "capacity_bytes": cap,
            "payload_bytes": payload_len,
            "bits_written": bits_written,
            "changed_channels": changed_channels,
            "magic": header[:4].decode("ascii", errors="replace"),
            "lsb_sample_before": "".join(str(int(b & 1)) for b in flat_o[:32]),
            "lsb_sample_after": "".join(str(int(b & 1)) for b in flat_s[:32]),
        },
    }


@app.post("/api/stego/embed")
async def api_stego_embed(
    message: str = Form(...),
    passphrase: str = Form(...),
    file: Optional[UploadFile] = File(default=None),
    use_sample: bool = Form(default=False),
    sv_session: Optional[str] = Cookie(default=None),
):
    _require_session(sv_session)
    if not passphrase:
        raise HTTPException(status_code=400, detail="Passphrase tidak boleh kosong")
    cleaned = message.strip()
    if not cleaned:
        raise HTTPException(status_code=400, detail="Pesan rahasia tidak boleh kosong")
    if len(cleaned) > text_crypto.MAX_PLAINTEXT_CHARS:
        raise HTTPException(
            status_code=400,
            detail=f"Pesan terlalu panjang (maksimal {text_crypto.MAX_PLAINTEXT_CHARS} karakter)",
        )

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        src = Path(d) / "src.png"
        dst = Path(d) / "stego.png"
        if use_sample or file is None:
            src.write_bytes(_make_sample_png())
        else:
            await _save_upload_stream(file, src, MAX_IMAGE_BYTES)
        try:
            return await run_in_threadpool(_do_stego_embed, src, dst, cleaned, passphrase)
        except Exception as e:
            raise HTTPException(status_code=400, detail=str(e))


def _do_stego_extract(src: Path, passphrase: str) -> dict:
    msg = stego.extract(str(src), passphrase)
    with Image.open(src) as im:
        flat = np.array(im.convert("RGB"), dtype=np.uint8).reshape(-1)
    header = np.packbits(flat[:stego.HEADER_BITS] & 1).tobytes()
    payload_len = int.from_bytes(header[4:8], "big")
    return {
        "message": msg,
        "xray": {
            "magic": header[:4].decode("ascii", errors="replace"),
            "payload_bytes": payload_len,
            "bits_read": stego.HEADER_BITS + payload_len * 8,
        },
    }


@app.post("/api/stego/extract")
async def api_stego_extract(
    passphrase: str = Form(...),
    file: UploadFile = File(...),
    sv_session: Optional[str] = Cookie(default=None),
):
    _require_session(sv_session)
    if not passphrase:
        raise HTTPException(status_code=400, detail="Passphrase tidak boleh kosong")
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        src = Path(d) / "in.png"
        await _save_upload_stream(file, src, MAX_IMAGE_BYTES)
        try:
            return await run_in_threadpool(_do_stego_extract, src, passphrase)
        except InvalidTag:
            raise HTTPException(status_code=400, detail="Passphrase salah atau gambar telah dimodifikasi")
        except Exception as e:
            raise HTTPException(status_code=400, detail=str(e))


# ---------------- Aset: Blockchain ----------------
def _annotate_chain(chain: list) -> list:
    out = []
    owners: dict[str, str] = {}
    for i, b in enumerate(chain):
        item = dict(b)
        hash_ok = blockchain.block_hash(b) == b.get("hash")
        pow_ok = isinstance(b.get("hash"), str) and b["hash"].startswith("0" * blockchain.DIFFICULTY)
        expected_prev = "0" * 64 if i == 0 else chain[i - 1].get("hash")
        prev_ok = b.get("prev_hash") == expected_prev
        sig_ok = True
        sig_msg = ""
        if i > 0:
            action = b.get("action")
            expected_signer = b.get("owner", "") if action == "REGISTER" else owners.get(b.get("asset_hash", ""), "")
            sig_ok, sig_msg = blockchain._verify_block_signature(b, expected_signer, pubkey_lookup=db.get_user_pubkey)
            if action in ("REGISTER", "TRANSFER") and b.get("asset_hash"):
                owners[b["asset_hash"]] = b.get("owner", "")
        item["checks"] = {
            "hash_ok": hash_ok,
            "pow_ok": pow_ok,
            "prev_ok": prev_ok,
            "sig_ok": sig_ok,
            "sig_msg": sig_msg,
            "signed": bool(b.get("signature")),
            "valid": hash_ok and pow_ok and prev_ok and sig_ok and (b.get("index") == i),
        }
        out.append(item)
    return out


@app.get("/api/chain")
def api_chain(sv_session: Optional[str] = Cookie(default=None)):
    _require_session(sv_session)
    try:
        chain = blockchain.load()
        ok, msg = blockchain.validate(chain, pubkey_lookup=db.get_user_pubkey)
        return {"valid": ok, "message": msg, "difficulty": blockchain.DIFFICULTY, "chain": _annotate_chain(chain)}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/chain/register")
async def api_chain_register(
    name: str = Form(default=""),
    file: Optional[UploadFile] = File(default=None),
    sample_text: str = Form(default=""),
    sv_session: Optional[str] = Cookie(default=None),
):
    sess = _require_session(sv_session)
    if file is not None:
        asset_hash = await _hash_upload_stream(file, MAX_UPLOAD_BYTES)
        asset_name = name.strip() or (os.path.basename(file.filename or "asset.bin"))
    elif sample_text.strip():
        asset_hash = blockchain.hash_asset(sample_text.encode("utf-8"))
        asset_name = name.strip() or "dokumen_demo.txt"
    else:
        raise HTTPException(status_code=400, detail="Pilih file aset atau gunakan sampel dokumen")

    try:
        chain = blockchain.load()
        sign_key, sign_pub = await run_in_threadpool(auth.ensure_signing_keys, sess)
        await run_in_threadpool(
            blockchain.register_asset,
            chain,
            asset_name,
            sess.username,
            asset_hash,
            sign_key=sign_key,
            sign_pub=sign_pub,
            pubkey_lookup=db.get_user_pubkey,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    ok, msg = blockchain.validate(chain, pubkey_lookup=db.get_user_pubkey)
    return {"valid": ok, "message": msg, "asset_hash": asset_hash, "chain": _annotate_chain(chain)}


@app.post("/api/chain/transfer")
async def api_chain_transfer(
    to_owner: str = Form(...),
    file: Optional[UploadFile] = File(default=None),
    asset_hash_input: str = Form(default=""),
    sv_session: Optional[str] = Cookie(default=None),
):
    sess = _require_session(sv_session)
    target = to_owner.strip()
    if not target:
        raise HTTPException(status_code=400, detail="Pilih pemilik tujuan")
    if not db.get_user(target):
        raise HTTPException(status_code=400, detail="Username tujuan tidak ditemukan")

    if file is not None:
        asset_hash = await _hash_upload_stream(file, MAX_UPLOAD_BYTES)
    elif asset_hash_input.strip():
        asset_hash = asset_hash_input.strip()
    else:
        raise HTTPException(status_code=400, detail="Pilih file aset atau pilih aset dari daftar")

    try:
        chain = blockchain.load()
        sign_key, sign_pub = await run_in_threadpool(auth.ensure_signing_keys, sess)
        await run_in_threadpool(
            blockchain.transfer_asset,
            chain,
            asset_hash,
            sess.username,
            target,
            sign_key=sign_key,
            sign_pub=sign_pub,
            pubkey_lookup=db.get_user_pubkey,
        )
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    ok, msg = blockchain.validate(chain, pubkey_lookup=db.get_user_pubkey)
    return {"valid": ok, "message": msg, "chain": _annotate_chain(chain)}


@app.post("/api/chain/check")
async def api_chain_check(
    file: UploadFile = File(...),
    sv_session: Optional[str] = Cookie(default=None),
):
    _require_session(sv_session)
    asset_hash = await _hash_upload_stream(file, MAX_UPLOAD_BYTES)
    try:
        last = blockchain.current_owner(blockchain.load(), asset_hash)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    return {"found": bool(last), "asset_hash": asset_hash, "record": last}


@app.post("/api/chain/tamper-sim")
def api_chain_tamper(payload: TamperPayload, sv_session: Optional[str] = Cookie(default=None)):
    _require_session(sv_session)
    try:
        chain = copy.deepcopy(blockchain.load())
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    if len(chain) < 2:
        raise HTTPException(status_code=400, detail="Daftarkan minimal satu aset terlebih dahulu")
    idx = max(1, min(payload.block_index, len(chain) - 1))
    chain[idx]["owner"] = payload.fake_owner.strip() or "hacker"
    ok, msg = blockchain.validate(chain, pubkey_lookup=db.get_user_pubkey)
    return {
        "valid": ok,
        "message": msg,
        "tampered_index": idx,
        "chain": _annotate_chain(chain),
    }


# ---------------- Keamanan: Dongle & Wajah ----------------
@app.post("/api/security/enroll-dongle")
def api_enroll_dongle(payload: EnrollDonglePayload, sv_session: Optional[str] = Cookie(default=None)):
    sess = _require_session(sv_session)
    if not os.path.isdir(payload.mount):
        raise HTTPException(status_code=400, detail="Direktori dongle tidak ditemukan / belum tercolok")
    try:
        dongle.enroll(payload.mount, sess.user_id, sess.username, sess.vault_key)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Gagal mendaftarkan dongle: {e or type(e).__name__}")
    return {"ok": True, "dongle": _dongle_snapshot(user_id=sess.user_id)}


@app.post("/api/security/enroll-face")
async def api_enroll_face_opencv(sv_session: Optional[str] = Cookie(default=None)):
    sess = _require_session(sv_session)
    found = await run_in_threadpool(dongle.find_valid_dongle, sess.user_id)
    if not found:
        raise HTTPException(status_code=400, detail="Colok dan daftarkan dongle milik akun ini terlebih dahulu")
    try:
        faces = await run_in_threadpool(biometric.capture_faces, 30, hint="Gerakkan kepala sedikit (kiri/kanan)")
        model = await run_in_threadpool(biometric.train_model, faces)
        db.save_face(sess.user_id, dongle.encrypt_blob(found[1], "face", model))
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Gagal mendaftarkan wajah: {e or type(e).__name__}")
    return {"ok": True, "samples": len(faces)}


@app.post("/api/security/enroll-face-frames")
async def api_enroll_face_frames(payload: FramesPayload, sv_session: Optional[str] = Cookie(default=None)):
    sess = _require_session(sv_session)
    found = await run_in_threadpool(dongle.find_valid_dongle, sess.user_id)
    if not found:
        raise HTTPException(status_code=400, detail="Colok dan daftarkan dongle milik akun ini terlebih dahulu")
    try:
        crops = await run_in_threadpool(_extract_crops_from_data_urls, payload.frames)
        if len(crops) < 6:
            raise ValueError(f"Hanya {len(crops)} frame wajah terbaca jelas, pastikan wajah menghadap kamera")
        model = await run_in_threadpool(biometric.train_model, crops)
        db.save_face(sess.user_id, dongle.encrypt_blob(found[1], "face", model))
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e) or type(e).__name__)
    return {"ok": True, "samples": len(crops)}


if __name__ == "__main__":
    import threading
    import uvicorn
    import webbrowser

    port = int(os.environ.get("PORT", "8000"))
    if os.environ.get("SV_NO_BROWSER") != "1":
        threading.Timer(1.2, lambda: webbrowser.open(f"http://127.0.0.1:{port}")).start()
    uvicorn.run(app, host="127.0.0.1", port=port)
