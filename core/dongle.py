"""Dongle = flashdisk (atau dongle virtual) berisi file key rahasia (.securevault.key).
Token di file itu dipakai untuk: (1) bukti dongle asli, (2) membuka vault key, (3) membuka template wajah.
Tanpa dongle, login biometrik secara kriptografis tidak mungkin jalan.

Buat testing tanpa flashdisk: pakai tombol Dongle Virtual di aplikasi atau set env SV_DONGLE_DIRS."""
import base64
import hmac
import json
import os
from pathlib import Path

import psutil
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import db

KEYFILE = ".securevault.key"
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


def has_virtual_key() -> bool:
    return (VIRTUAL_DIR / KEYFILE).is_file()


def list_removable() -> list:
    mounts = []
    dev = os.environ.get("SV_DONGLE_DIRS")
    if dev:
        mounts.extend(d for d in dev.split(os.pathsep) if d and os.path.isdir(d))
    else:
        for p in psutil.disk_partitions(all=False):
            removable = "removable" in p.opts.lower()
            usb_path = p.mountpoint.startswith(("/media/", "/run/media/", "/Volumes/"))
            if removable or usb_path:
                mounts.append(p.mountpoint)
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
    return nonce + AESGCM(_key(token, b"sv-" + purpose.encode())).encrypt(nonce, data, None)


def decrypt_blob(token: bytes, purpose: str, blob: bytes) -> bytes:
    return AESGCM(_key(token, b"sv-" + purpose.encode())).decrypt(blob[:12], blob[12:], None)


def enroll(mount: str, user_id: int, username: str, vault_key: bytes):
    """Tulis key file ke dongle + simpan bukti & vault key (terbungkus token) di database."""
    token = os.urandom(32)
    with open(os.path.join(mount, KEYFILE), "w") as f:
        json.dump({"v": 1, "username": username, "token": base64.b64encode(token).decode()}, f)
    db.save_dongle(user_id, auth_tag(token), encrypt_blob(token, "wrap", vault_key))


def find_valid_dongle_detail():
    """Cari dongle yang tercolok dan valid. Return (user_row, token, mount) atau None."""
    for m in list_removable():
        try:
            with open(os.path.join(m, KEYFILE)) as f:
                d = json.load(f)
            token = base64.b64decode(d["token"])
            user = db.get_user(d.get("username", ""))
            rec = db.get_dongle(user["id"]) if user else None
            if rec and hmac.compare_digest(rec["auth_tag"], auth_tag(token)):
                return user, token, m
        except Exception:
            continue
    return None


def find_valid_dongle():
    """Cari dongle yang tercolok dan valid. Return (user_row, token) atau None."""
    found = find_valid_dongle_detail()
    return (found[0], found[1]) if found else None
