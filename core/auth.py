"""Login: password di-hash pakai Argon2id (salt otomatis).
Vault key (buat enkripsi database) diturunkan dari password pakai scrypt, tidak pernah disimpan.
Setiap user juga punya pasangan kunci Ed25519 (kunci privat dienkripsi dengan vault key) untuk tanda tangan blockchain."""
import os
import sqlite3
from dataclasses import dataclass

from argon2 import PasswordHasher
from argon2.exceptions import Argon2Error
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from . import db

_ph = PasswordHasher()

MAX_USERNAME_CHARS = 64
MAX_PASSWORD_CHARS = 128


@dataclass
class Session:
    user_id: int
    username: str
    vault_key: bytes


def _sign_priv_aad(user_id: int) -> bytes:
    return f"users:{user_id}:sign_priv".encode("utf-8")


def derive_vault_key(password: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode("utf-8"))


def _generate_signing_keys(user_id: int, vault_key: bytes) -> tuple[bytes, bytes]:
    priv = Ed25519PrivateKey.generate()
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    priv_bytes = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    priv_enc = db.encrypt_bytes(vault_key, priv_bytes, aad=_sign_priv_aad(user_id))
    return pub_bytes, priv_enc


def ensure_signing_keys(session: Session) -> tuple[Ed25519PrivateKey, bytes]:
    """Pastikan user punya kunci Ed25519 dan kembalikan (private_key, public_bytes)."""
    try:
        user = db.get_user_by_id(session.user_id)
    except sqlite3.Error as e:
        raise RuntimeError(f"Gagal membaca database user: {e}") from e
    if not user:
        raise ValueError("Akun user tidak ditemukan")

    if user["sign_pub"] and user["sign_priv_enc"]:
        priv_bytes = db.decrypt_bytes(
            session.vault_key,
            bytes(user["sign_priv_enc"]),
            aad=_sign_priv_aad(session.user_id),
        )
        return Ed25519PrivateKey.from_private_bytes(priv_bytes), bytes(user["sign_pub"])

    pub_bytes, priv_enc = _generate_signing_keys(session.user_id, session.vault_key)
    db.save_user_signing_keys(session.user_id, pub_bytes, priv_enc)
    priv_bytes = db.decrypt_bytes(session.vault_key, priv_enc, aad=_sign_priv_aad(session.user_id))
    return Ed25519PrivateKey.from_private_bytes(priv_bytes), pub_bytes


def register(username: str, password: str):
    username = username.strip()
    if len(username) < 3:
        raise ValueError("Username minimal 3 karakter")
    if len(username) > MAX_USERNAME_CHARS:
        raise ValueError(f"Username maksimal {MAX_USERNAME_CHARS} karakter")
    if len(password) < 8:
        raise ValueError("Password minimal 8 karakter")
    if len(password) > MAX_PASSWORD_CHARS:
        raise ValueError(f"Password maksimal {MAX_PASSWORD_CHARS} karakter")
    try:
        if db.get_user(username):
            raise ValueError("Username sudah dipakai")
        salt = os.urandom(16)
        pw_hash = _ph.hash(password)
        user_id = db.create_user(username, pw_hash, salt)
        vault_key = derive_vault_key(password, salt)
        pub_bytes, priv_enc = _generate_signing_keys(user_id, vault_key)
        db.save_user_signing_keys(user_id, pub_bytes, priv_enc)
    except sqlite3.IntegrityError:
        raise ValueError("Username sudah dipakai")
    except sqlite3.Error as e:
        raise ValueError(f"Gagal menyimpan akun ke database: {e}") from e


def login(username: str, password: str) -> Session:
    username = username.strip()
    if not username or len(username) > MAX_USERNAME_CHARS or len(password) > MAX_PASSWORD_CHARS:
        raise ValueError("Username atau password salah")
    try:
        user = db.get_user(username)
    except sqlite3.Error as e:
        raise ValueError(f"Gagal mengakses database: {e}") from e
    if not user:
        raise ValueError("Username atau password salah")
    try:
        _ph.verify(user["pw_hash"], password)
    except Argon2Error:
        raise ValueError("Username atau password salah")
    session = Session(user["id"], user["username"], derive_vault_key(password, user["kdf_salt"]))
    # Migrasi otomatis kunci tanda tangan Ed25519 untuk akun lama
    try:
        if not user["sign_pub"] or not user["sign_priv_enc"]:
            ensure_signing_keys(session)
    except Exception:
        pass
    return session
