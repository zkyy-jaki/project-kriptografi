"""Blockchain untuk aset penting: hash chain SHA-256 + proof of work ringan + validasi lengkap
+ tanda tangan digital Ed25519 per-user.
Tiap block mencatat aksi (REGISTER / TRANSFER), hash aset, owner, hash block sebelumnya, nonce,
dan tanda tangan kriptografis dari pelaku transaksi."""
import hashlib
import json
import re
import time
from pathlib import Path
from typing import Callable, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .fs_utils import atomic_write_text

CHAIN_PATH = Path(__file__).resolve().parent.parent / "data" / "chain.json"
DIFFICULTY = 4  # hash block harus diawali "0000"
FIELDS = ["index", "timestamp", "action", "asset_name", "asset_hash", "owner", "prev_hash", "nonce"]
EXTRA_HASH_FIELDS = ["from_owner", "signer", "signer_pub", "signature"]
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def hash_asset(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_file(path: str | Path, chunk_size: int = 65536) -> str:
    """Hash SHA-256 file berbasis chunk agar aman untuk file besar."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _sign_payload(block: dict) -> bytes:
    """Payload kanonik yang ditandatangani oleh Ed25519 (tidak menyertakan nonce/hash/signature)."""
    data = {
        "index": block["index"],
        "timestamp": block["timestamp"],
        "action": block["action"],
        "asset_name": block["asset_name"],
        "asset_hash": block["asset_hash"],
        "owner": block["owner"],
        "prev_hash": block["prev_hash"],
        "signer": block.get("signer", ""),
    }
    if "from_owner" in block:
        data["from_owner"] = block["from_owner"]
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")


def block_hash(block: dict) -> str:
    obj = {k: block[k] for k in FIELDS}
    for k in EXTRA_HASH_FIELDS:
        if k in block:
            obj[k] = block[k]
    payload = json.dumps(obj, sort_keys=True).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _mine(block: dict) -> dict:
    block["nonce"] = 0
    while True:
        h = block_hash(block)
        if h.startswith("0" * DIFFICULTY):
            block["hash"] = h
            return block
        block["nonce"] += 1


def _new_block(
    chain: list,
    action: str,
    asset_name: str,
    asset_hash: str,
    owner: str,
    *,
    from_owner: Optional[str] = None,
    signer: Optional[str] = None,
    sign_key: Optional[Ed25519PrivateKey] = None,
    sign_pub: Optional[bytes] = None,
) -> dict:
    prev = chain[-1]
    blk = {
        "index": prev["index"] + 1,
        "timestamp": time.time(),
        "action": action,
        "asset_name": asset_name,
        "asset_hash": asset_hash,
        "owner": owner,
        "prev_hash": prev["hash"],
        "nonce": 0,
    }
    if from_owner is not None:
        blk["from_owner"] = from_owner
    if sign_key is not None and sign_pub is not None and signer:
        blk["signer"] = signer
        blk["signer_pub"] = sign_pub.hex()
        blk["signature"] = sign_key.sign(_sign_payload(blk)).hex()
    return _mine(blk)


def load() -> list:
    if not CHAIN_PATH.exists():
        genesis = _mine(
            {
                "index": 0,
                "timestamp": time.time(),
                "action": "GENESIS",
                "asset_name": "-",
                "asset_hash": "-",
                "owner": "-",
                "prev_hash": "0" * 64,
                "nonce": 0,
            }
        )
        save([genesis])
        return [genesis]
    try:
        raw = CHAIN_PATH.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
        raise ValueError(f"File blockchain (chain.json) rusak atau gagal dibaca: {e}") from e
    if not isinstance(data, list):
        raise ValueError("Format chain.json tidak valid (harus berupa list block)")
    return data


def save(chain: list):
    CHAIN_PATH.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(CHAIN_PATH, json.dumps(chain, indent=2))


def current_owner(chain: list, asset_hash: str):
    owner = None
    for b in chain:
        if isinstance(b, dict) and b.get("asset_hash") == asset_hash and b.get("action") in ("REGISTER", "TRANSFER"):
            owner = b
    return owner  # block terakhir untuk aset itu (atau None)


def _ensure_valid_before_mutation(chain: list, pubkey_lookup: Optional[Callable[[str], Optional[bytes]]] = None):
    ok, msg = validate(chain, pubkey_lookup=pubkey_lookup)
    if not ok:
        raise ValueError(f"Chain tidak valid, mutasi dibatalkan: {msg}")


def register_asset(
    chain: list,
    name: str,
    owner: str,
    asset_hash: str,
    *,
    sign_key: Optional[Ed25519PrivateKey] = None,
    sign_pub: Optional[bytes] = None,
    pubkey_lookup: Optional[Callable[[str], Optional[bytes]]] = None,
):
    _ensure_valid_before_mutation(chain, pubkey_lookup=pubkey_lookup)
    name = name.strip()
    owner = owner.strip()
    if not name:
        raise ValueError("Nama aset tidak boleh kosong")
    if not owner:
        raise ValueError("Pemilik aset tidak boleh kosong")
    if not _HEX64_RE.match(asset_hash):
        raise ValueError("Hash aset tidak valid (harus SHA-256 64 karakter hex)")
    if current_owner(chain, asset_hash):
        raise ValueError("Aset ini sudah terdaftar di blockchain")
    chain.append(
        _new_block(
            chain,
            "REGISTER",
            name,
            asset_hash,
            owner,
            signer=owner,
            sign_key=sign_key,
            sign_pub=sign_pub,
        )
    )
    save(chain)


def transfer_asset(
    chain: list,
    asset_hash: str,
    from_owner: str,
    to_owner: str,
    *,
    sign_key: Optional[Ed25519PrivateKey] = None,
    sign_pub: Optional[bytes] = None,
    pubkey_lookup: Optional[Callable[[str], Optional[bytes]]] = None,
):
    _ensure_valid_before_mutation(chain, pubkey_lookup=pubkey_lookup)
    from_owner = from_owner.strip()
    to_owner = to_owner.strip()
    if not to_owner:
        raise ValueError("Pemilik tujuan tidak boleh kosong")
    if from_owner == to_owner:
        raise ValueError("Tidak bisa mentransfer aset ke diri sendiri")
    last = current_owner(chain, asset_hash)
    if not last:
        raise ValueError("Aset belum terdaftar")
    if last["owner"] != from_owner:
        raise ValueError(f"Kamu bukan pemilik aset ini (pemilik: {last['owner']})")
    chain.append(
        _new_block(
            chain,
            "TRANSFER",
            last["asset_name"],
            asset_hash,
            to_owner,
            from_owner=from_owner,
            signer=from_owner,
            sign_key=sign_key,
            sign_pub=sign_pub,
        )
    )
    save(chain)


def _verify_block_signature(
    b: dict,
    expected_signer: str,
    pubkey_lookup: Optional[Callable[[str], Optional[bytes]]] = None,
) -> tuple[bool, str]:
    sig_fields = ("signer", "signer_pub", "signature")
    present = [k for k in sig_fields if k in b]
    if not present:
        return True, ""  # Block legacy tanpa tanda tangan
    if len(present) != len(sig_fields):
        return False, "field tanda tangan tidak lengkap"

    signer = b["signer"]
    signer_pub_hex = b["signer_pub"]
    sig_hex = b["signature"]
    if not all(isinstance(v, str) and v for v in (signer, signer_pub_hex, sig_hex)):
        return False, "format tanda tangan tidak valid"
    if signer != expected_signer:
        return False, f"penanda tangan ({signer}) tidak sesuai pelaku sah ({expected_signer})"
    try:
        pub_bytes = bytes.fromhex(signer_pub_hex)
        sig_bytes = bytes.fromhex(sig_hex)
        if pubkey_lookup is not None:
            registered_pub = pubkey_lookup(signer)
            if registered_pub is not None and registered_pub != pub_bytes:
                return False, f"kunci publik tidak cocok dengan akun {signer}"
        Ed25519PublicKey.from_public_bytes(pub_bytes).verify(sig_bytes, _sign_payload(b))
    except (ValueError, InvalidSignature):
        return False, "tanda tangan digital Ed25519 tidak valid"
    return True, ""


def validate(chain: list, pubkey_lookup: Optional[Callable[[str], Optional[bytes]]] = None):
    """Validasi struktur, hash, PoW, rantai prev_hash, aturan bisnis, dan tanda tangan Ed25519.
    Return (valid, pesan)."""
    if not isinstance(chain, list) or not chain:
        return False, "Chain kosong atau bukan list"

    owners: dict[str, str] = {}
    for i, b in enumerate(chain):
        if not isinstance(b, dict):
            return False, f"Block #{i}: format block bukan objek"

        # 1. Validasi kelengkapan field & tipe data
        for k in FIELDS + ["hash"]:
            if k not in b:
                return False, f"Block #{i}: field '{k}' hilang"
        if isinstance(b["index"], bool) or not isinstance(b["index"], int):
            return False, f"Block #{i}: tipe index tidak valid"
        if isinstance(b["nonce"], bool) or not isinstance(b["nonce"], int) or b["nonce"] < 0:
            return False, f"Block #{i}: tipe nonce tidak valid"
        if isinstance(b["timestamp"], bool) or not isinstance(b["timestamp"], (int, float)) or b["timestamp"] < 0:
            return False, f"Block #{i}: tipe timestamp tidak valid"
        for sk in ("action", "asset_name", "asset_hash", "owner", "prev_hash", "hash"):
            if not isinstance(b[sk], str):
                return False, f"Block #{i}: tipe '{sk}' harus string"

        # 2. Validasi urutan index, hash isi, PoW, dan tautan prev_hash
        if b["index"] != i:
            return False, f"Block #{i}: index tidak berurutan"
        if block_hash(b) != b["hash"]:
            return False, f"Block #{i}: isi block diubah (hash tidak cocok)"
        if not b["hash"].startswith("0" * DIFFICULTY):
            return False, f"Block #{i}: proof of work tidak valid"
        expected_prev = "0" * 64 if i == 0 else chain[i - 1]["hash"]
        if b["prev_hash"] != expected_prev:
            return False, f"Block #{i}: rantai ke block sebelumnya putus"

        # 3. Validasi aturan bisnis & tanda tangan digital
        action = b["action"]
        if i == 0:
            if action != "GENESIS":
                return False, "Block #0 harus berupa GENESIS"
            continue

        if action == "GENESIS":
            return False, f"Block #{i}: GENESIS hanya boleh di index 0"
        if action not in ("REGISTER", "TRANSFER"):
            return False, f"Block #{i}: aksi '{action}' tidak dikenal"

        ah = b["asset_hash"]
        if not _HEX64_RE.match(ah):
            return False, f"Block #{i}: format asset_hash tidak valid"
        if not b["owner"].strip() or not b["asset_name"].strip():
            return False, f"Block #{i}: nama aset dan pemilik wajib diisi"

        if action == "REGISTER":
            if ah in owners:
                return False, f"Block #{i}: duplikat registrasi aset"
            sig_ok, sig_msg = _verify_block_signature(b, b["owner"], pubkey_lookup=pubkey_lookup)
            if not sig_ok:
                return False, f"Block #{i}: {sig_msg}"
            owners[ah] = b["owner"]
        elif action == "TRANSFER":
            if ah not in owners:
                return False, f"Block #{i}: transfer aset yang belum terdaftar"
            prev_owner = owners[ah]
            if b["owner"] == prev_owner:
                return False, f"Block #{i}: transfer ke pemilik yang sama"
            if "from_owner" in b and b["from_owner"] != prev_owner:
                return False, f"Block #{i}: from_owner tidak cocok dengan pemilik sebelumnya"
            sig_ok, sig_msg = _verify_block_signature(b, prev_owner, pubkey_lookup=pubkey_lookup)
            if not sig_ok:
                return False, f"Block #{i}: {sig_msg}"
            owners[ah] = b["owner"]

    return True, f"Chain valid ({len(chain)} block)"
