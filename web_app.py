"""SecureVault Web Workbench — FastAPI bridge wrapping core/ cryptographic modules."""
import base64
import copy
import hashlib
import io
import os
import secrets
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
from fastapi import Cookie, FastAPI, File, Form, HTTPException, Response, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from PIL import Image, ImageDraw
from pydantic import BaseModel

from core import auth, biometric, blockchain, db, dongle, file_crypto, stego, text_crypto

BASE_DIR = Path(__file__).resolve().parent
WEB_DIR = BASE_DIR / "web"
SESSION_COOKIE = "sv_session"

# Vault key tetap di RAM server (sama seperti app.py), tidak pernah dikirim ke browser.
SESSIONS: dict[str, auth.Session] = {}
DOWNLOADS: dict[str, tuple[bytes, str, str, float]] = {}  # id -> (bytes, filename, media_type, ts)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    db.init_db()
    yield


app = FastAPI(title="SecureVault Workbench", lifespan=lifespan)
app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")


def _store_download(data: bytes, filename: str, media_type: str = "application/octet-stream") -> str:
    now = time.time()
    stale = [k for k, v in DOWNLOADS.items() if now - v[3] > 1800]
    for k in stale:
        DOWNLOADS.pop(k, None)
    fid = uuid.uuid4().hex[:12]
    DOWNLOADS[fid] = (data, filename, media_type, now)
    return fid


def _require_session(sv_session: Optional[str]) -> auth.Session:
    if not sv_session or sv_session not in SESSIONS:
        raise HTTPException(status_code=401, detail="Sesi tidak aktif, silakan login ulang")
    return SESSIONS[sv_session]


def _key_fingerprint(key: bytes) -> str:
    return hashlib.sha256(key).hexdigest()[:12]


def _hex_preview(data: bytes, limit: int = 48) -> str:
    chunk = data[:limit]
    hex_str = " ".join(f"{b:02x}" for b in chunk)
    return hex_str + (" …" if len(data) > limit else "")


def _dongle_snapshot() -> dict:
    found = dongle.find_valid_dongle_detail()
    valid = None
    if found:
        user, _tok, mount = found
        valid = {
            "username": user["username"],
            "user_id": user["id"],
            "kind": "Virtual" if dongle.is_virtual_mount(mount) else "USB",
            "mount": mount,
        }
    return {
        "virtual_plugged": dongle.is_virtual_plugged(),
        "has_virtual_key": dongle.has_virtual_key(),
        "valid_dongle": valid,
        "mounts": [
            {
                "path": m,
                "label": f"Virtual Dongle ({os.path.basename(m)})" if dongle.is_virtual_mount(m) else m,
                "is_virtual": dongle.is_virtual_mount(m),
            }
            for m in dongle.list_removable()
        ],
    }


def _extract_crops_from_data_urls(frames: List[str]) -> list:
    crops = []
    for item in frames:
        raw_b64 = item.split(",", 1)[1] if "," in item else item
        arr = np.frombuffer(base64.b64decode(raw_b64), dtype=np.uint8)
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


# ---------------- Root & Status ----------------
@app.get("/", response_class=HTMLResponse)
def index():
    return HTMLResponse((WEB_DIR / "index.html").read_text(encoding="utf-8"))


@app.get("/api/status")
def api_status(sv_session: Optional[str] = Cookie(default=None)):
    sess = SESSIONS.get(sv_session) if sv_session else None
    user_info = None
    if sess:
        drec = db.get_dongle(sess.user_id)
        user_info = {
            "user_id": sess.user_id,
            "username": sess.username,
            "key_fingerprint": _key_fingerprint(sess.vault_key),
            "has_dongle": bool(drec),
            "has_face": bool(drec and drec["face_model"]),
        }
    return {"session": user_info, "dongle": _dongle_snapshot()}


@app.get("/api/users")
def api_users(sv_session: Optional[str] = Cookie(default=None)):
    _require_session(sv_session)
    with db._db() as c:
        rows = c.execute("SELECT id, username FROM users ORDER BY username ASC").fetchall()
    return {"users": [r["username"] for r in rows]}


@app.get("/api/download/{fid}")
def api_download(fid: str):
    item = DOWNLOADS.get(fid)
    if not item:
        raise HTTPException(status_code=404, detail="File hasil sudah kedaluwarsa")
    data, filename, media_type, _ts = item
    return Response(
        content=data,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# ---------------- Auth & Dongle ----------------
@app.post("/api/auth/register")
def api_register(payload: AuthPayload):
    try:
        auth.register(payload.username, payload.password)
        return {"ok": True, "message": "Akun terdaftar, silakan masuk"}
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/auth/login")
def api_login(payload: AuthPayload):
    try:
        session = auth.login(payload.username, payload.password)
        if db.get_dongle(session.user_id):
            found = dongle.find_valid_dongle()
            if not found or found[0]["id"] != session.user_id:
                raise ValueError(
                    "Akun terkunci dongle: colokkan USB dongle atau aktifkan Dongle Virtual"
                )
    except ValueError as e:
        raise HTTPException(status_code=401, detail=str(e))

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
def api_virtual_dongle(payload: VirtualDonglePayload):
    dongle.set_virtual_plugged(payload.plugged)
    return {"ok": True, "dongle": _dongle_snapshot()}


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
    SESSIONS[sid] = auth.Session(user["id"], user["username"], vault_key)
    resp = JSONResponse({"ok": True, "username": user["username"], "score": round(score, 2)})
    resp.set_cookie(SESSION_COOKIE, sid, httponly=True, samesite="lax")
    return resp


@app.post("/api/auth/biometric")
async def api_biometric_opencv():
    found = dongle.find_valid_dongle()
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
    found = dongle.find_valid_dongle()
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
    try:
        raw = base64.b64decode(payload.text.strip(), validate=True)
        if len(raw) < 29:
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
            "token_chars": len(payload.text.strip()),
        },
    }


# ---------------- File: ChaCha20-Poly1305 ----------------
@app.post("/api/file/encrypt")
async def api_file_encrypt(
    passphrase: str = Form(...),
    file: UploadFile = File(...),
    sv_session: Optional[str] = Cookie(default=None),
):
    _require_session(sv_session)
    if not passphrase:
        raise HTTPException(status_code=400, detail="Passphrase tidak boleh kosong")
    orig_bytes = await file.read()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        src = os.path.join(d, file.filename or "sample.bin")
        dst = src + ".svf"
        Path(src).write_bytes(orig_bytes)
        await run_in_threadpool(file_crypto.encrypt_file, src, dst, passphrase)
        enc_bytes = Path(dst).read_bytes()

    fid = _store_download(enc_bytes, (file.filename or "file") + ".svf")
    return {
        "download_url": f"/api/download/{fid}",
        "out_name": (file.filename or "file") + ".svf",
        "anatomy": {
            "orig_name": file.filename or "file",
            "orig_size": len(orig_bytes),
            "enc_size": len(enc_bytes),
            "magic": enc_bytes[:4].decode("ascii", errors="replace"),
            "salt_hex": enc_bytes[4:20].hex(),
            "nonce_hex": enc_bytes[20:32].hex(),
            "ct_size": len(enc_bytes) - 32,
            "orig_hex": _hex_preview(orig_bytes),
            "enc_hex": _hex_preview(enc_bytes[32:]),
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
    enc_bytes = await file.read()
    fname = file.filename or "file.svf"
    out_name = fname[:-4] if fname.lower().endswith(".svf") else f"decrypted_{fname}"
    try:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            src = os.path.join(d, "in.svf")
            dst = os.path.join(d, "out.bin")
            Path(src).write_bytes(enc_bytes)
            await run_in_threadpool(file_crypto.decrypt_file, src, dst, passphrase)
            dec_bytes = Path(dst).read_bytes()
    except Exception:
        raise HTTPException(status_code=400, detail="Gagal dekripsi: passphrase salah atau file .svf dimodifikasi")

    fid = _store_download(dec_bytes, out_name)
    return {
        "download_url": f"/api/download/{fid}",
        "out_name": out_name,
        "anatomy": {
            "orig_name": fname,
            "orig_size": len(enc_bytes),
            "enc_size": len(dec_bytes),
            "magic": enc_bytes[:4].decode("ascii", errors="replace"),
            "salt_hex": enc_bytes[4:20].hex(),
            "nonce_hex": enc_bytes[20:32].hex(),
            "ct_size": max(0, len(enc_bytes) - 32),
            "orig_hex": _hex_preview(enc_bytes[32:]),
            "enc_hex": _hex_preview(dec_bytes),
        },
    }


# ---------------- Catatan (SQLite AES-256-GCM) ----------------
@app.get("/api/notes")
def api_list_notes(sv_session: Optional[str] = Cookie(default=None)):
    sess = _require_session(sv_session)
    decrypted = db.list_notes(sess.user_id, sess.vault_key)
    with db._db() as c:
        raw_rows = c.execute(
            "SELECT id, title, body, created FROM notes WHERE user_id=? ORDER BY id DESC",
            (sess.user_id,),
        ).fetchall()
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
    db.add_note(sess.user_id, sess.vault_key, title, payload.body.strip())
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


@app.post("/api/stego/inspect")
async def api_stego_inspect(
    file: UploadFile = File(...),
    sv_session: Optional[str] = Cookie(default=None),
):
    _require_session(sv_session)
    raw = await file.read()
    try:
        im = Image.open(io.BytesIO(raw)).convert("RGB")
        w, h = im.size
        cap = (w * h * 3 - stego.HEADER_BITS) // 8
        buf = io.BytesIO()
        im.save(buf, format="PNG")
        data_url = "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()
    except Exception:
        raise HTTPException(status_code=400, detail="File bukan gambar valid")
    return {"filename": file.filename, "width": w, "height": h, "capacity_bytes": cap, "data_url": data_url}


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
    if not message.strip():
        raise HTTPException(status_code=400, detail="Pesan rahasia tidak boleh kosong")

    orig_bytes = _make_sample_png() if (use_sample or file is None) else await file.read()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        src = os.path.join(d, "src.png")
        dst = os.path.join(d, "stego.png")
        Path(src).write_bytes(orig_bytes)
        try:
            cap = stego.capacity_bytes(src)
            stego.embed(src, dst, message.strip(), passphrase)
        except Exception as e:
            raise HTTPException(status_code=400, detail=str(e))
        stego_bytes = Path(dst).read_bytes()

        orig_arr = np.array(Image.open(src).convert("RGB"), dtype=np.uint8)
        stego_arr = np.array(Image.open(dst).convert("RGB"), dtype=np.uint8)
        flat_o = orig_arr.reshape(-1)
        flat_s = stego_arr.reshape(-1)
        header = np.packbits(flat_s[:stego.HEADER_BITS] & 1).tobytes()
        payload_len = int.from_bytes(header[4:8], "big")
        bits_written = stego.HEADER_BITS + payload_len * 8
        changed_channels = int(np.sum(flat_o[:bits_written] != flat_s[:bits_written]))

        orig_png = io.BytesIO()
        Image.fromarray(orig_arr, "RGB").save(orig_png, format="PNG")

    fid = _store_download(stego_bytes, "stego.png", "image/png")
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


@app.post("/api/stego/extract")
async def api_stego_extract(
    passphrase: str = Form(...),
    file: UploadFile = File(...),
    sv_session: Optional[str] = Cookie(default=None),
):
    _require_session(sv_session)
    if not passphrase:
        raise HTTPException(status_code=400, detail="Passphrase tidak boleh kosong")
    raw = await file.read()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        src = os.path.join(d, "in.png")
        Path(src).write_bytes(raw)
        try:
            msg = stego.extract(src, passphrase)
            flat = np.array(Image.open(src).convert("RGB"), dtype=np.uint8).reshape(-1)
            header = np.packbits(flat[:stego.HEADER_BITS] & 1).tobytes()
            payload_len = int.from_bytes(header[4:8], "big")
        except InvalidTag:
            raise HTTPException(status_code=400, detail="Passphrase salah atau gambar telah dimodifikasi")
        except Exception as e:
            raise HTTPException(status_code=400, detail=str(e))
    return {
        "message": msg,
        "xray": {
            "magic": header[:4].decode("ascii", errors="replace"),
            "payload_bytes": payload_len,
            "bits_read": stego.HEADER_BITS + payload_len * 8,
        },
    }


# ---------------- Aset: Blockchain ----------------
def _annotate_chain(chain: list) -> list:
    out = []
    for i, b in enumerate(chain):
        item = dict(b)
        hash_ok = blockchain.block_hash(b) == b["hash"]
        pow_ok = b["hash"].startswith("0" * blockchain.DIFFICULTY)
        expected_prev = "0" * 64 if i == 0 else chain[i - 1]["hash"]
        prev_ok = b["prev_hash"] == expected_prev
        item["checks"] = {
            "hash_ok": hash_ok,
            "pow_ok": pow_ok,
            "prev_ok": prev_ok,
            "valid": hash_ok and pow_ok and prev_ok and (b["index"] == i),
        }
        out.append(item)
    return out


@app.get("/api/chain")
def api_chain(sv_session: Optional[str] = Cookie(default=None)):
    _require_session(sv_session)
    chain = blockchain.load()
    ok, msg = blockchain.validate(chain)
    return {"valid": ok, "message": msg, "difficulty": blockchain.DIFFICULTY, "chain": _annotate_chain(chain)}


@app.post("/api/chain/register")
async def api_chain_register(
    name: str = Form(default=""),
    file: Optional[UploadFile] = File(default=None),
    sample_text: str = Form(default=""),
    sv_session: Optional[str] = Cookie(default=None),
):
    sess = _require_session(sv_session)
    if file is not None:
        raw = await file.read()
        asset_name = name.strip() or (file.filename or "asset.bin")
    elif sample_text.strip():
        raw = sample_text.encode("utf-8")
        asset_name = name.strip() or "dokumen_demo.txt"
    else:
        raise HTTPException(status_code=400, detail="Pilih file aset atau gunakan sampel dokumen")

    asset_hash = blockchain.hash_asset(raw)
    try:
        chain = blockchain.load()
        await run_in_threadpool(blockchain.register_asset, chain, asset_name, sess.username, asset_hash)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    ok, msg = blockchain.validate(chain)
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
        asset_hash = blockchain.hash_asset(await file.read())
    elif asset_hash_input.strip():
        asset_hash = asset_hash_input.strip()
    else:
        raise HTTPException(status_code=400, detail="Pilih file aset atau pilih aset dari daftar")

    try:
        chain = blockchain.load()
        await run_in_threadpool(blockchain.transfer_asset, chain, asset_hash, sess.username, target)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    ok, msg = blockchain.validate(chain)
    return {"valid": ok, "message": msg, "chain": _annotate_chain(chain)}


@app.post("/api/chain/check")
async def api_chain_check(
    file: UploadFile = File(...),
    sv_session: Optional[str] = Cookie(default=None),
):
    _require_session(sv_session)
    asset_hash = blockchain.hash_asset(await file.read())
    last = blockchain.current_owner(blockchain.load(), asset_hash)
    return {"found": bool(last), "asset_hash": asset_hash, "record": last}


@app.post("/api/chain/tamper-sim")
def api_chain_tamper(payload: TamperPayload, sv_session: Optional[str] = Cookie(default=None)):
    _require_session(sv_session)
    chain = copy.deepcopy(blockchain.load())
    if len(chain) < 2:
        raise HTTPException(status_code=400, detail="Daftarkan minimal satu aset terlebih dahulu")
    idx = max(1, min(payload.block_index, len(chain) - 1))
    chain[idx]["owner"] = payload.fake_owner.strip() or "hacker"
    ok, msg = blockchain.validate(chain)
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
    return {"ok": True, "dongle": _dongle_snapshot()}


@app.post("/api/security/enroll-face")
async def api_enroll_face_opencv(sv_session: Optional[str] = Cookie(default=None)):
    sess = _require_session(sv_session)
    found = dongle.find_valid_dongle()
    if not found or found[0]["id"] != sess.user_id:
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
    found = dongle.find_valid_dongle()
    if not found or found[0]["id"] != sess.user_id:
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
