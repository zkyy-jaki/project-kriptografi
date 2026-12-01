"""Enkripsi file pakai ChaCha20-Poly1305 (beda dari AES yang dipakai untuk teks)."""
import os

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"SVF1"


def _key(passphrase: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(passphrase.encode("utf-8"))


def encrypt_file(src: str, dst: str, passphrase: str):
    salt, nonce = os.urandom(16), os.urandom(12)
    with open(src, "rb") as f:
        data = f.read()
    ct = ChaCha20Poly1305(_key(passphrase, salt)).encrypt(nonce, data, MAGIC)
    with open(dst, "wb") as f:
        f.write(MAGIC + salt + nonce + ct)


def decrypt_file(src: str, dst: str, passphrase: str):
    with open(src, "rb") as f:
        raw = f.read()
    if raw[:4] != MAGIC:
        raise ValueError("Bukan file SecureVault")
    salt, nonce, ct = raw[4:20], raw[20:32], raw[32:]
    data = ChaCha20Poly1305(_key(passphrase, salt)).decrypt(nonce, ct, MAGIC)
    with open(dst, "wb") as f:
        f.write(data)
