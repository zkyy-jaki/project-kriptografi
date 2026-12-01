"""Blockchain sederhana untuk aset penting: hash chain SHA-256 + proof of work ringan + validasi.
Tiap block mencatat aksi (REGISTER / TRANSFER), hash aset, owner, hash block sebelumnya, nonce."""
import hashlib
import json
import time
from pathlib import Path

CHAIN_PATH = Path(__file__).resolve().parent.parent / "data" / "chain.json"
DIFFICULTY = 4  # hash block harus diawali "0000"
FIELDS = ["index", "timestamp", "action", "asset_name", "asset_hash", "owner", "prev_hash", "nonce"]


def hash_asset(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def block_hash(block: dict) -> str:
    payload = json.dumps({k: block[k] for k in FIELDS}, sort_keys=True).encode()
    return hashlib.sha256(payload).hexdigest()


def _mine(block: dict) -> dict:
    block["nonce"] = 0
    while True:
        h = block_hash(block)
        if h.startswith("0" * DIFFICULTY):
            block["hash"] = h
            return block
        block["nonce"] += 1


def _new_block(chain, action, asset_name, asset_hash, owner):
    prev = chain[-1]
    return _mine({
        "index": prev["index"] + 1, "timestamp": time.time(), "action": action,
        "asset_name": asset_name, "asset_hash": asset_hash, "owner": owner,
        "prev_hash": prev["hash"], "nonce": 0,
    })


def load() -> list:
    if not CHAIN_PATH.exists():
        genesis = _mine({"index": 0, "timestamp": time.time(), "action": "GENESIS", "asset_name": "-",
                         "asset_hash": "-", "owner": "-", "prev_hash": "0" * 64, "nonce": 0})
        save([genesis])
    return json.loads(CHAIN_PATH.read_text())


def save(chain: list):
    CHAIN_PATH.parent.mkdir(exist_ok=True)
    CHAIN_PATH.write_text(json.dumps(chain, indent=2))


def current_owner(chain, asset_hash):
    owner = None
    for b in chain:
        if b["asset_hash"] == asset_hash and b["action"] in ("REGISTER", "TRANSFER"):
            owner = b
    return owner  # block terakhir untuk aset itu (atau None)


def register_asset(chain, name, owner, asset_hash):
    if current_owner(chain, asset_hash):
        raise ValueError("Aset ini sudah terdaftar di blockchain")
    chain.append(_new_block(chain, "REGISTER", name, asset_hash, owner))
    save(chain)


def transfer_asset(chain, asset_hash, from_owner, to_owner):
    last = current_owner(chain, asset_hash)
    if not last:
        raise ValueError("Aset belum terdaftar")
    if last["owner"] != from_owner:
        raise ValueError(f"Kamu bukan pemilik aset ini (pemilik: {last['owner']})")
    chain.append(_new_block(chain, "TRANSFER", last["asset_name"], asset_hash, to_owner))
    save(chain)


def validate(chain: list):
    """Return (valid, pesan)."""
    if not chain:
        return False, "Chain kosong"
    for i, b in enumerate(chain):
        if b["index"] != i:
            return False, f"Block #{i}: index tidak berurutan"
        if block_hash(b) != b["hash"]:
            return False, f"Block #{i}: isi block diubah (hash tidak cocok)"
        if not b["hash"].startswith("0" * DIFFICULTY):
            return False, f"Block #{i}: proof of work tidak valid"
        expected_prev = "0" * 64 if i == 0 else chain[i - 1]["hash"]
        if b["prev_hash"] != expected_prev:
            return False, f"Block #{i}: rantai ke block sebelumnya putus"
    return True, f"Chain valid ({len(chain)} block)"
