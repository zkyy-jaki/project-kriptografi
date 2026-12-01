"""Enkripsi file streaming berbasis chunk pakai ChaCha20-Poly1305 (beda dari AES untuk teks).
Format SVF2: MAGIC(4B) + salt(16B) + base_nonce(12B) + chunk_size(4B) + [ct_len(4B) + ct]...
Tetap mendukung dekripsi format lama SVF1."""
import os
import struct
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"SVF1"
MAGIC_V2 = b"SVF2"
DEFAULT_CHUNK_SIZE = 64 * 1024  # 64 KiB
MAX_CHUNK_SIZE = 16 * 1024 * 1024  # 16 MiB
MAX_PASSPHRASE_CHARS = 256


def _key(passphrase: str, salt: bytes) -> bytes:
    if not passphrase:
        raise ValueError("Passphrase tidak boleh kosong")
    if len(passphrase) > MAX_PASSPHRASE_CHARS:
        raise ValueError(f"Passphrase maksimal {MAX_PASSPHRASE_CHARS} karakter")
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(passphrase.encode("utf-8"))


def _chunk_nonce(base_nonce: bytes, index: int) -> bytes:
    idx_bytes = index.to_bytes(12, "big")
    return bytes(a ^ b for a, b in zip(base_nonce, idx_bytes))


def _chunk_aad(index: int, is_final: bool) -> bytes:
    return MAGIC_V2 + struct.pack(">QB", index, 1 if is_final else 0)


def encrypt_file(src: str, dst: str, passphrase: str, chunk_size: int = DEFAULT_CHUNK_SIZE):
    if chunk_size <= 0 or chunk_size > MAX_CHUNK_SIZE:
        raise ValueError("Ukuran chunk tidak valid")
    salt, base_nonce = os.urandom(16), os.urandom(12)
    aead = ChaCha20Poly1305(_key(passphrase, salt))

    dst_path = Path(dst)
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(dst_path.parent), prefix=".svf_enc_", suffix=".tmp")
    try:
        with open(src, "rb") as fin, os.fdopen(fd, "wb") as fout:
            fout.write(MAGIC_V2 + salt + base_nonce + struct.pack(">I", chunk_size))
            idx = 0
            current = fin.read(chunk_size)
            while True:
                nxt = fin.read(chunk_size)
                is_final = len(nxt) == 0
                ct = aead.encrypt(_chunk_nonce(base_nonce, idx), current, _chunk_aad(idx, is_final))
                fout.write(struct.pack(">I", len(ct)))
                fout.write(ct)
                if is_final:
                    break
                current = nxt
                idx += 1
            fout.flush()
        os.replace(tmp_name, dst_path)
    except Exception:
        try:
            if os.path.exists(tmp_name):
                os.remove(tmp_name)
        except OSError:
            pass
        raise


def decrypt_file(src: str, dst: str, passphrase: str):
    dst_path = Path(dst)
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(dst_path.parent), prefix=".svf_dec_", suffix=".tmp")
    try:
        with open(src, "rb") as fin, os.fdopen(fd, "wb") as fout:
            magic = fin.read(4)
            if magic == MAGIC_V2:
                header = fin.read(32)  # 16B salt + 12B base_nonce + 4B chunk_size
                if len(header) < 32:
                    raise ValueError("Header file SVF2 tidak lengkap")
                salt = header[:16]
                base_nonce = header[16:28]
                (chunk_size,) = struct.unpack(">I", header[28:32])
                if chunk_size <= 0 or chunk_size > MAX_CHUNK_SIZE:
                    raise ValueError("Ukuran chunk pada header tidak valid")

                aead = ChaCha20Poly1305(_key(passphrase, salt))
                idx = 0
                saw_final = False
                while True:
                    len_raw = fin.read(4)
                    if not len_raw:
                        break
                    if len(len_raw) < 4:
                        raise ValueError("File terpotong (chunk length tidak lengkap)")
                    (ct_len,) = struct.unpack(">I", len_raw)
                    if ct_len < 16 or ct_len > chunk_size + 16:
                        raise ValueError("Panjang chunk tidak valid")
                    ct = fin.read(ct_len)
                    if len(ct) != ct_len:
                        raise ValueError("File terpotong (isi chunk tidak lengkap)")

                    peek = fin.read(1)
                    is_final = len(peek) == 0
                    if not is_final:
                        fin.seek(-1, os.SEEK_CUR)

                    pt = aead.decrypt(_chunk_nonce(base_nonce, idx), ct, _chunk_aad(idx, is_final))
                    fout.write(pt)
                    idx += 1
                    if is_final:
                        saw_final = True
                        break
                if not saw_final:
                    raise ValueError("File SVF2 tidak lengkap atau kosong")
            elif magic == MAGIC:
                # Kompatibilitas mundur untuk file lama SVF1
                rest = fin.read()
                if len(rest) < 16 + 12 + 16:
                    raise ValueError("File SVF1 rusak atau terlalu pendek")
                salt, nonce, ct = rest[:16], rest[16:28], rest[28:]
                data = ChaCha20Poly1305(_key(passphrase, salt)).decrypt(nonce, ct, MAGIC)
                fout.write(data)
            else:
                raise ValueError("Bukan file SecureVault")
            fout.flush()
        os.replace(tmp_name, dst_path)
    except Exception:
        try:
            if os.path.exists(tmp_name):
                os.remove(tmp_name)
        except OSError:
            pass
        raise
