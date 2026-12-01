"""Dongle = flashdisk (atau dongle virtual) berisi file key rahasia (.securevault.key).
Token di file itu dipakai untuk: (1) bukti dongle asli, (2) membuka vault key, (3) membuka template wajah.
Tanpa dongle, login biometrik secara kriptografis tidak mungkin jalan.

Buat testing tanpa flashdisk: pakai tombol Dongle Virtual di aplikasi atau set env SV_DONGLE_DIRS."""
import base64
import hmac
import json
import os
from pathlib import Path
from typing import Optional

import psutil
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import db
from .fs_utils import atomic_write_text

KEYFILE = ".securevault.key"
MAX_KEYFILE_BYTES = 4096
VIRTUAL_DIR = Path(__file__).resolve().parent.parent / "data" / "virtual_dongle"
_virtual_plugged = False


def virtual_dir() -> str:
    return str(VIRTUAL_DIR)


def is_virtual_plugged() -> bool:
    return _virtual_plugged


def set_virtual_plugged(plugged: bool) -> bool:
    """Simulasi colok / cabut dongle virtual ke folder data/virtual_dongle."""
    global _virtual_plugged
    if plugged:
        VIRTUAL_DIR.mkdir(parents=True, exist_ok=True)
        _virtual_plugged = True
    else:
        _virtual_plugged = False
    return _virtual_plugged


def is_virtual_mount(mount: str) -> bool:
    return os.path.normcase(os.path.abspath(mount)) == os.path.normcase(os.path.abspath(VIRTUAL_DIR))


def _virtual_keyfile_name(user_id: int) -> str:
    return f".securevault.{int(user_id)}.key"


def _candidate_keyfiles(mount: str, user_id: Optional[int] = None) -> list[Path]:
    base = Path(mount)
    files: list[Path] = []
    if is_virtual_mount(mount):
        if user_id is not None:
            per_user = base / _virtual_keyfile_name(user_id)
            if per_user.is_file():
                files.append(per_user)
        else:
            try:
                for p in sorted(base.glob(".securevault.*.key")):
                    if p.is_file():
                        files.append(p)
            except OSError:
                pass
    legacy = base / KEYFILE
    if legacy.is_file():
        files.append(legacy)
    return files


def has_virtual_key(user_id: Optional[int] = None) -> bool:
    if not VIRTUAL_DIR.is_dir():
        return False
    return bool(_candidate_keyfiles(str(VIRTUAL_DIR), user_id=user_id))


def list_removable() -> list:
    mounts = []
    dev = os.environ.get("SV_DONGLE_DIRS")
    if dev:
        mounts.extend(d for d in dev.split(os.pathsep) if d and os.path.isdir(d))
    else:
        try:
            for p in psutil.disk_partitions(all=False):
                removable = "removable" in p.opts.lower()
                usb_path = p.mountpoint.startswith(("/media/", "/run/media/", "/Volumes/"))
                if removable or usb_path:
                    mounts.append(p.mountpoint)
        except Exception:
            pass
    if _virtual_plugged and VIRTUAL_DIR.is_dir():
        vpath = str(VIRTUAL_DIR)
        if not any(os.path.normcase(os.path.abspath(m)) == os.path.normcase(os.path.abspath(vpath)) for m in mounts):
            mounts.append(vpath)
    return mounts


def _key(token: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(token)


def auth_tag(token: bytes) -> bytes:
    return _key(token, b"sv-auth")


def encrypt_blob(token: bytes, purpose: str, data: bytes) -> bytes:
    nonce = os.urandom(12)
    aad = b"sv-" + purpose.encode("utf-8")
    return nonce + AESGCM(_key(token, aad)).encrypt(nonce, data, aad)


def decrypt_blob(token: bytes, purpose: str, blob: bytes) -> bytes:
    if not blob or len(blob) < 28:
        raise ValueError("Blob dongle tidak valid")
    aad = b"sv-" + purpose.encode("utf-8")
    aes = AESGCM(_key(token, aad))
    try:
        return aes.decrypt(blob[:12], blob[12:], aad)
    except InvalidTag:
        # Kompatibilitas mundur untuk blob dongle yang dibuat sebelum AAD diterapkan
        return aes.decrypt(blob[:12], blob[12:], None)


def _read_keyfile(key_path: Path) -> Optional[dict]:
    try:
        if not key_path.is_file():
            return None
        if key_path.stat().st_size > MAX_KEYFILE_BYTES:
            return None
        raw = key_path.read_text(encoding="utf-8")
        data = json.loads(raw)
        if not isinstance(data, dict):
            return None
        return data
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None


def enroll(mount: str, user_id: int, username: str, vault_key: bytes):
    """Tulis key file ke dongle (atomik + 0600) + simpan bukti & vault key (terbungkus token) di database."""
    mount_path = Path(mount)
    if not mount_path.is_dir():
        raise ValueError("Direktori dongle tidak ditemukan / belum tercolok")

    if is_virtual_mount(mount):
        target = mount_path / _virtual_keyfile_name(user_id)
    else:
        target = mount_path / KEYFILE
        # Cegah menimpa keyfile dongle milik user lain pada USB fisik
        existing = _read_keyfile(target)
        if existing:
            existing_user = existing.get("username", "")
            if existing_user and existing_user != username:
                other = db.get_user(existing_user)
                if other and db.get_dongle(other["id"]):
                    raise ValueError(
                        f"Dongle ini sudah terdaftar untuk user lain ({existing_user}). Gunakan media lain."
                    )

    token = os.urandom(32)
    payload = json.dumps(
        {"v": 1, "user_id": user_id, "username": username, "token": base64.b64encode(token).decode("ascii")}
    )
    atomic_write_text(target, payload, mode=0o600)
    db.save_dongle(user_id, auth_tag(token), encrypt_blob(token, "wrap", vault_key))


def list_valid_dongles() -> list:
    """Kembalikan semua dongle valid yang tercolok sebagai list of (user_row, token, mount),
    dideduplikasi per user_id dan diurutkan berdasarkan username."""
    found_by_uid: dict[int, tuple] = {}
    for m in list_removable():
        for key_path in _candidate_keyfiles(m, user_id=None):
            d = _read_keyfile(key_path)
            if not d:
                continue
            try:
                token_b64 = d.get("token")
                if not isinstance(token_b64, str) or len(token_b64) > 128:
                    continue
                token = base64.b64decode(token_b64, validate=True)
                if len(token) != 32:
                    continue
                user = db.get_user(str(d.get("username", "")))
                if not user:
                    continue
                uid = user["id"]
                if uid in found_by_uid:
                    continue
                rec = db.get_dongle(uid)
                if rec and hmac.compare_digest(rec["auth_tag"], auth_tag(token)):
                    found_by_uid[uid] = (user, token, m)
            except Exception:
                continue
    return sorted(found_by_uid.values(), key=lambda item: item[0]["username"].lower())


def find_valid_dongle_detail(user_id: Optional[int] = None):
    """Cari dongle yang tercolok dan valid. Bisa difilter berdasarkan user_id tertentu.
    Return (user_row, token, mount) atau None."""
    if user_id is None:
        all_valid = list_valid_dongles()
        return all_valid[0] if all_valid else None
    for m in list_removable():
        for key_path in _candidate_keyfiles(m, user_id=user_id):
            d = _read_keyfile(key_path)
            if not d:
                continue
            try:
                token_b64 = d.get("token")
                if not isinstance(token_b64, str) or len(token_b64) > 128:
                    continue
                token = base64.b64decode(token_b64, validate=True)
                if len(token) != 32:
                    continue
                user = db.get_user(str(d.get("username", "")))
                if not user or user["id"] != user_id:
                    continue
                rec = db.get_dongle(user["id"])
                if rec and hmac.compare_digest(rec["auth_tag"], auth_tag(token)):
                    return user, token, m
            except Exception:
                continue
    return None


def find_valid_dongle(user_id: Optional[int] = None):
    """Cari dongle yang tercolok dan valid. Return (user_row, token) atau None."""
    found = find_valid_dongle_detail(user_id=user_id)
    return (found[0], found[1]) if found else None
