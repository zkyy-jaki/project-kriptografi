"""Utilitas filesystem aman: atomic write (temp + fsync + os.replace) dan permission 0600."""
import os
import tempfile
from pathlib import Path
from typing import Optional


def restrict_permissions(path: Path | str, mode: int = 0o600) -> None:
    """Set permission file (default 0600). Best-effort agar tidak crash di FAT32/Windows."""
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def atomic_write_bytes(path: Path | str, data: bytes, mode: Optional[int] = None) -> None:
    """Tulis data secara atomik via temp file di direktori yang sama + os.replace."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(target.parent),
        prefix=f".{target.name}.",
        suffix=".tmp",
    )
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            try:
                os.fsync(f.fileno())
            except OSError:
                pass
        if mode is not None:
            restrict_permissions(tmp_name, mode)
        os.replace(tmp_name, target)
        if mode is not None:
            restrict_permissions(target, mode)
    except Exception:
        try:
            if os.path.exists(tmp_name):
                os.remove(tmp_name)
        except OSError:
            pass
        raise


def atomic_write_text(path: Path | str, text: str, mode: Optional[int] = None, encoding: str = "utf-8") -> None:
    """Tulis teks UTF-8 secara atomik."""
    atomic_write_bytes(path, text.encode(encoding), mode=mode)
