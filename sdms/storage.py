"""
Encrypted blob store.

Ciphertext files live in their own directory, separate from the database.
File names are random (they reveal nothing about the document, its owner or
its version), and contents are AES-256-GCM ciphertext: nonce || ct || tag.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

from . import crypto

NAME_RE = re.compile(r"^[0-9a-f]{32}\.bin$")


class BlobStore:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.root, 0o700)
        except OSError:
            pass

    def path(self, name: str) -> Path:
        # Names come from the database, but validate anyway so a tampered row
        # can never point outside the blob directory (path traversal).
        if not NAME_RE.match(name or ""):
            raise crypto.IntegrityError("invalid blob reference")
        return self.root / name

    def write(self, data: bytes) -> str:
        name = crypto.new_blob_name()
        final = self.path(name)
        tmp = final.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, final)
        return name

    def read(self, name: str) -> bytes:
        try:
            return self.path(name).read_bytes()
        except FileNotFoundError as exc:
            raise crypto.IntegrityError("stored ciphertext is missing") from exc

    def exists(self, name: str) -> bool:
        try:
            return self.path(name).exists()
        except crypto.IntegrityError:
            return False

    def secure_delete(self, name: str) -> None:
        """Overwrite then unlink. On SSDs, copy-on-write filesystems and backups the
        old bytes may survive; the real guarantee is crypto-shredding (every wrapped
        copy of the document key is deleted, so leftover ciphertext is useless)."""
        try:
            p = self.path(name)
        except crypto.IntegrityError:
            return
        if not p.exists():
            return
        size = p.stat().st_size
        with open(p, "r+b") as fh:
            fh.write(crypto.random_bytes(size))
            fh.flush()
            os.fsync(fh.fileno())
        p.unlink()
