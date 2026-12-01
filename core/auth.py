"""Login: password di-hash pakai Argon2id (salt otomatis).
Vault key (buat enkripsi database) diturunkan dari password pakai scrypt, tidak pernah disimpan."""
import os
from dataclasses import dataclass

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from . import db

_ph = PasswordHasher()


@dataclass
class Session:
    user_id: int
    username: str
    vault_key: bytes


def derive_vault_key(password: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode("utf-8"))


def register(username: str, password: str):
    username = username.strip()
    if len(username) < 3:
        raise ValueError("Username minimal 3 karakter")
    if len(password) < 8:
        raise ValueError("Password minimal 8 karakter")
    if db.get_user(username):
        raise ValueError("Username sudah dipakai")
    db.create_user(username, _ph.hash(password), os.urandom(16))


def login(username: str, password: str) -> Session:
    user = db.get_user(username.strip())
    if not user:
        raise ValueError("Username atau password salah")
    try:
        _ph.verify(user["pw_hash"], password)
    except VerifyMismatchError:
        raise ValueError("Username atau password salah")
    return Session(user["id"], user["username"], derive_vault_key(password, user["kdf_salt"]))
