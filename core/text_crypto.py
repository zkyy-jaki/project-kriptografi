"""Super enkripsi teks: Vigenere (byte) -> Transposisi Kolom -> AES-256-GCM.
Klasik dulu, modern terakhir. Semua key diturunkan dari passphrase pakai scrypt."""
import base64
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAX_PLAINTEXT_CHARS = 1000
MAX_TOKEN_CHARS = 6000
MAX_PASSPHRASE_CHARS = 256


def _validate_passphrase(passphrase: str):
    if not passphrase:
        raise ValueError("Passphrase tidak boleh kosong")
    if len(passphrase) > MAX_PASSPHRASE_CHARS:
        raise ValueError(f"Passphrase maksimal {MAX_PASSPHRASE_CHARS} karakter")


def _derive(passphrase: str, salt: bytes):
    _validate_passphrase(passphrase)
    km = Scrypt(salt=salt, length=48, n=2**14, r=8, p=1).derive(passphrase.encode("utf-8"))
    return km[:32], km[32:40], km[40:48]  # aes key, vigenere key, transposition key


def vigenere(data: bytes, key: bytes, decrypt=False) -> bytes:
    s = -1 if decrypt else 1
    return bytes((b + s * key[i % len(key)]) % 256 for i, b in enumerate(data))


def _order(key: bytes):
    return sorted(range(len(key)), key=lambda i: (key[i], i))


def transpose_enc(data: bytes, key: bytes) -> bytes:
    n = len(key)
    return b"".join(data[j::n] for j in _order(key))


def transpose_dec(data: bytes, key: bytes) -> bytes:
    n, total = len(key), len(data)
    lens = [total // n + (1 if j < total % n else 0) for j in range(n)]
    cols, pos = {}, 0
    for j in _order(key):
        cols[j] = data[pos:pos + lens[j]]
        pos += lens[j]
    out = bytearray(total)
    for j in range(n):
        out[j::n] = cols[j]
    return bytes(out)


def encrypt_text(plaintext: str, passphrase: str) -> str:
    _validate_passphrase(passphrase)
    if len(plaintext) > MAX_PLAINTEXT_CHARS:
        raise ValueError(f"Teks terlalu panjang (maksimal {MAX_PLAINTEXT_CHARS} karakter)")
    salt, nonce = os.urandom(16), os.urandom(12)
    aes_key, vkey, tkey = _derive(passphrase, salt)
    step1 = vigenere(plaintext.encode("utf-8"), vkey)
    step2 = transpose_enc(step1, tkey)
    ct = AESGCM(aes_key).encrypt(nonce, step2, None)
    return base64.b64encode(salt + nonce + ct).decode()


def decrypt_text(token: str, passphrase: str) -> str:
    _validate_passphrase(passphrase)
    cleaned = token.strip()
    if not cleaned:
        raise ValueError("Token tidak boleh kosong")
    if len(cleaned) > MAX_TOKEN_CHARS:
        raise ValueError(f"Token terlalu panjang (maksimal {MAX_TOKEN_CHARS} karakter)")
    raw = base64.b64decode(cleaned, validate=True)
    if len(raw) < 44:  # 16B salt + 12B nonce + 16B GCM tag
        raise ValueError("Token tidak valid atau terlalu pendek")
    salt, nonce, ct = raw[:16], raw[16:28], raw[28:]
    aes_key, vkey, tkey = _derive(passphrase, salt)
    step2 = AESGCM(aes_key).decrypt(nonce, ct, None)  # error kalau key salah / data diubah
    step1 = transpose_dec(step2, tkey)
    return vigenere(step1, vkey, decrypt=True).decode("utf-8")
