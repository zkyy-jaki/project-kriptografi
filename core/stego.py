"""Steganografi LSB untuk gambar. Pesan dienkripsi dulu (super enkripsi teks),
baru disisipkan ke bit paling rendah tiap channel piksel. Output WAJIB PNG (lossless)."""
import numpy as np
from PIL import Image

from . import text_crypto

MAGIC = b"SVST"
HEADER_BITS = 64  # 4 byte magic + 4 byte panjang payload


def capacity_bytes(path: str) -> int:
    img = Image.open(path).convert("RGB")
    return (img.width * img.height * 3 - HEADER_BITS) // 8


def embed(src: str, dst: str, message: str, passphrase: str):
    payload = text_crypto.encrypt_text(message, passphrase).encode()
    data = MAGIC + len(payload).to_bytes(4, "big") + payload
    bits = np.unpackbits(np.frombuffer(data, dtype=np.uint8))

    arr = np.array(Image.open(src).convert("RGB"), dtype=np.uint8)
    flat = arr.reshape(-1)
    if bits.size > flat.size:
        raise ValueError(f"Pesan terlalu panjang. Kapasitas gambar ~{capacity_bytes(src)} byte (setelah enkripsi).")
    flat[:bits.size] = (flat[:bits.size] & 0xFE) | bits
    Image.fromarray(flat.reshape(arr.shape), "RGB").save(dst, format="PNG")


def extract(path: str, passphrase: str) -> str:
    flat = np.array(Image.open(path).convert("RGB"), dtype=np.uint8).reshape(-1)
    header = np.packbits(flat[:HEADER_BITS] & 1).tobytes()
    if header[:4] != MAGIC:
        raise ValueError("Tidak ada pesan SecureVault di gambar ini (atau gambar sudah dikompres/diubah)")
    length = int.from_bytes(header[4:8], "big")
    if HEADER_BITS + length * 8 > flat.size:
        raise ValueError("Header rusak")
    payload = np.packbits(flat[HEADER_BITS:HEADER_BITS + length * 8] & 1).tobytes()
    return text_crypto.decrypt_text(payload.decode(), passphrase)
