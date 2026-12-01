"""Steganografi LSB untuk gambar. Pesan dienkripsi dulu (super enkripsi teks),
baru disisipkan ke bit paling rendah tiap channel piksel. Output WAJIB PNG (lossless)."""
import numpy as np
from PIL import Image, UnidentifiedImageError

from . import text_crypto

MAGIC = b"SVST"
HEADER_BITS = 64  # 4 byte magic + 4 byte panjang payload


def capacity_bytes(path: str) -> int:
    try:
        with Image.open(path) as im:
            rgb = im.convert("RGB")
            return max(0, (rgb.width * rgb.height * 3 - HEADER_BITS) // 8)
    except (OSError, UnidentifiedImageError) as e:
        raise ValueError("File bukan gambar yang valid atau gagal dibaca") from e


def embed(src: str, dst: str, message: str, passphrase: str):
    if len(message) > text_crypto.MAX_PLAINTEXT_CHARS:
        raise ValueError(f"Pesan terlalu panjang (maksimal {text_crypto.MAX_PLAINTEXT_CHARS} karakter)")
    payload = text_crypto.encrypt_text(message, passphrase).encode("ascii")
    data = MAGIC + len(payload).to_bytes(4, "big") + payload
    bits = np.unpackbits(np.frombuffer(data, dtype=np.uint8))

    try:
        with Image.open(src) as im:
            arr = np.array(im.convert("RGB"), dtype=np.uint8)
    except (OSError, UnidentifiedImageError) as e:
        raise ValueError("File sumber bukan gambar valid") from e

    flat = arr.reshape(-1)
    if bits.size > flat.size:
        cap = max(0, (flat.size - HEADER_BITS) // 8)
        raise ValueError(f"Pesan terlalu panjang. Kapasitas gambar ~{cap} byte (setelah enkripsi).")
    flat[:bits.size] = (flat[:bits.size] & 0xFE) | bits
    Image.fromarray(flat.reshape(arr.shape), "RGB").save(dst, format="PNG")


def extract(path: str, passphrase: str) -> str:
    try:
        with Image.open(path) as im:
            flat = np.array(im.convert("RGB"), dtype=np.uint8).reshape(-1)
    except (OSError, UnidentifiedImageError) as e:
        raise ValueError("File bukan gambar valid") from e

    if flat.size < HEADER_BITS:
        raise ValueError("Gambar terlalu kecil untuk menyimpan pesan SecureVault")
    header = np.packbits(flat[:HEADER_BITS] & 1).tobytes()
    if header[:4] != MAGIC:
        raise ValueError("Tidak ada pesan SecureVault di gambar ini (atau gambar sudah dikompres/diubah)")
    length = int.from_bytes(header[4:8], "big")
    if length == 0 or length > text_crypto.MAX_TOKEN_CHARS or HEADER_BITS + length * 8 > flat.size:
        raise ValueError("Header rusak")
    payload = np.packbits(flat[HEADER_BITS:HEADER_BITS + length * 8] & 1).tobytes()
    return text_crypto.decrypt_text(payload.decode("ascii"), passphrase)
