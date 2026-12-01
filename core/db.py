"""SQLite + enkripsi field (AES-256-GCM). Kolom sensitif disimpan sebagai ciphertext."""
from contextlib import contextmanager
import os
import sqlite3
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "vault.db"


def get_conn():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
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
                kdf_salt BLOB NOT NULL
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


# ---------- enkripsi field ----------
def encrypt_field(key: bytes, text: str) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, text.encode("utf-8"), None)


def decrypt_field(key: bytes, blob: bytes) -> str:
    return AESGCM(key).decrypt(blob[:12], blob[12:], None).decode("utf-8")


# ---------- users ----------
def create_user(username, pw_hash, kdf_salt):
    with _db() as c:
        c.execute("INSERT INTO users(username, pw_hash, kdf_salt) VALUES(?,?,?)",
                  (username, pw_hash, kdf_salt))


def get_user(username):
    with _db() as c:
        return c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()


# ---------- notes (pesan penting, terenkripsi) ----------
def add_note(user_id, key, title, body):
    with _db() as c:
        c.execute("INSERT INTO notes(user_id, title, body) VALUES(?,?,?)",
                  (user_id, encrypt_field(key, title), encrypt_field(key, body)))


def list_notes(user_id, key):
    with _db() as c:
        rows = c.execute("SELECT * FROM notes WHERE user_id=? ORDER BY id DESC", (user_id,)).fetchall()
    out = []
    for r in rows:
        try:
            out.append((r["id"], decrypt_field(key, r["title"]), decrypt_field(key, r["body"]), r["created"]))
        except Exception:
            out.append((r["id"], "[GAGAL DEKRIPSI - data diubah?]", "", r["created"]))
    return out


# ---------- dongle & biometrik ----------
def save_dongle(user_id, auth_tag, wrapped_key):
    """Daftar/ganti dongle. face_model di-reset karena terenkripsi dengan token lama."""
    with _db() as c:
        c.execute("INSERT OR REPLACE INTO dongles(user_id, auth_tag, wrapped_key, face_model) VALUES(?,?,?,NULL)",
                  (user_id, auth_tag, wrapped_key))


def get_dongle(user_id):
    with _db() as c:
        return c.execute("SELECT * FROM dongles WHERE user_id=?", (user_id,)).fetchone()


def save_face(user_id, blob):
    with _db() as c:
        c.execute("UPDATE dongles SET face_model=? WHERE user_id=?", (blob, user_id))
