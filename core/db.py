"""SQLite + enkripsi field (AES-256-GCM dengan AAD). Kolom sensitif disimpan sebagai ciphertext."""
from contextlib import contextmanager
import os
import sqlite3
from pathlib import Path
from typing import Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .fs_utils import restrict_permissions

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "vault.db"

MAX_NOTE_TITLE_CHARS = 200
MAX_NOTE_BODY_CHARS = 4000


def get_conn():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
    except sqlite3.Error:
        pass
    return conn


@contextmanager
def _db():
    """Buka koneksi SQLite, commit/rollback otomatis, dan pastikan koneksi ditutup."""
    conn = get_conn()
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def init_db():
    with _db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS users(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                pw_hash TEXT NOT NULL,
                kdf_salt BLOB NOT NULL,
                sign_pub BLOB,
                sign_priv_enc BLOB
            );
            CREATE TABLE IF NOT EXISTS notes(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                title BLOB NOT NULL,
                body BLOB NOT NULL,
                created TEXT DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS dongles(
                user_id INTEGER PRIMARY KEY,
                auth_tag BLOB NOT NULL,
                wrapped_key BLOB NOT NULL,
                face_model BLOB
            );
            """
        )
        # Migrasi aman untuk database lama sebelum kolom kunci tanda tangan Ed25519 ditambahkan
        cols = {row["name"] for row in c.execute("PRAGMA table_info(users)").fetchall()}
        if "sign_pub" not in cols:
            c.execute("ALTER TABLE users ADD COLUMN sign_pub BLOB")
        if "sign_priv_enc" not in cols:
            c.execute("ALTER TABLE users ADD COLUMN sign_priv_enc BLOB")
    restrict_permissions(DB_PATH, 0o600)


# ---------- enkripsi field (AES-256-GCM + AAD) ----------
def encrypt_bytes(key: bytes, data: bytes, aad: Optional[bytes] = None) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, data, aad)


def decrypt_bytes(key: bytes, blob: bytes, aad: Optional[bytes] = None) -> bytes:
    if not blob or len(blob) < 28:
        raise ValueError("Ciphertext tidak valid atau terlalu pendek")
    return AESGCM(key).decrypt(blob[:12], blob[12:], aad)


def encrypt_field(key: bytes, text: str, aad: Optional[bytes] = None) -> bytes:
    return encrypt_bytes(key, text.encode("utf-8"), aad=aad)


def decrypt_field(key: bytes, blob: bytes, aad: Optional[bytes] = None) -> str:
    return decrypt_bytes(key, blob, aad=aad).decode("utf-8")


def _note_aad(user_id: int, column: str) -> bytes:
    return f"notes:{user_id}:{column}".encode("utf-8")


# ---------- users ----------
def create_user(username, pw_hash, kdf_salt, sign_pub=None, sign_priv_enc=None):
    with _db() as c:
        cur = c.execute(
            "INSERT INTO users(username, pw_hash, kdf_salt, sign_pub, sign_priv_enc) VALUES(?,?,?,?,?)",
            (username, pw_hash, kdf_salt, sign_pub, sign_priv_enc),
        )
        return cur.lastrowid


def get_user(username):
    with _db() as c:
        return c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()


def get_user_by_id(user_id: int):
    with _db() as c:
        return c.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()


def save_user_signing_keys(user_id: int, sign_pub: bytes, sign_priv_enc: bytes):
    with _db() as c:
        c.execute(
            "UPDATE users SET sign_pub=?, sign_priv_enc=? WHERE id=?",
            (sign_pub, sign_priv_enc, user_id),
        )


def get_user_pubkey(username: str) -> Optional[bytes]:
    row = get_user(username)
    if row and row["sign_pub"]:
        return bytes(row["sign_pub"])
    return None


# ---------- notes (pesan penting, terenkripsi) ----------
def add_note(user_id, key, title, body):
    if len(title) > MAX_NOTE_TITLE_CHARS:
        raise ValueError(f"Judul catatan maksimal {MAX_NOTE_TITLE_CHARS} karakter")
    if len(body) > MAX_NOTE_BODY_CHARS:
        raise ValueError(f"Isi catatan maksimal {MAX_NOTE_BODY_CHARS} karakter")
    with _db() as c:
        c.execute(
            "INSERT INTO notes(user_id, title, body) VALUES(?,?,?)",
            (
                user_id,
                encrypt_field(key, title, aad=_note_aad(user_id, "title")),
                encrypt_field(key, body, aad=_note_aad(user_id, "body")),
            ),
        )


def _decrypt_note_col(key: bytes, blob: bytes, user_id: int, column: str) -> str:
    try:
        return decrypt_field(key, blob, aad=_note_aad(user_id, column))
    except InvalidTag:
        # Fallback khusus baris legacy yang dibuat sebelum AAD diterapkan
        return decrypt_field(key, blob, aad=None)


def list_notes(user_id, key):
    with _db() as c:
        rows = c.execute("SELECT * FROM notes WHERE user_id=? ORDER BY id DESC", (user_id,)).fetchall()
    out = []
    for r in rows:
        try:
            title = _decrypt_note_col(key, r["title"], user_id, "title")
            body = _decrypt_note_col(key, r["body"], user_id, "body")
            out.append((r["id"], title, body, r["created"]))
        except Exception:
            out.append((r["id"], "[GAGAL DEKRIPSI - data diubah?]", "", r["created"]))
    return out


# ---------- dongle & biometrik ----------
def save_dongle(user_id, auth_tag, wrapped_key):
    """Daftar/ganti dongle. face_model di-reset karena terenkripsi dengan token lama."""
    with _db() as c:
        c.execute(
            "INSERT OR REPLACE INTO dongles(user_id, auth_tag, wrapped_key, face_model) VALUES(?,?,?,NULL)",
            (user_id, auth_tag, wrapped_key),
        )


def get_dongle(user_id):
    with _db() as c:
        return c.execute("SELECT * FROM dongles WHERE user_id=?", (user_id,)).fetchone()


def save_face(user_id, blob):
    with _db() as c:
        c.execute("UPDATE dongles SET face_model=? WHERE user_id=?", (blob, user_id))
