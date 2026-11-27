"""
Server-side secrets, kept apart from the database and the document store.

The key directory holds:
  server_keys.json  - pepper (mixed into every user's key-encryption key) and
                      the HMAC key that protects the audit chain
  audit_anchor.json - the latest audit-chain head, written after every append,
                      so deleting rows from the end of the log is detectable

In production this directory would be replaced by a KMS/HSM or a secrets
manager, and the anchor by write-once (WORM) storage. Values can also be
supplied through environment variables (SDMS_PEPPER, SDMS_AUDIT_KEY, base64).
"""
from __future__ import annotations

import json
import os
import secrets
import threading
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import crypto


def _write_private(path: Path, data: bytes) -> None:
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


class ServerKeys:
    def __init__(self, key_dir: Path):
        self.key_dir = Path(key_dir)
        self.key_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.key_dir, 0o700)
        except OSError:
            pass
        self.path = self.key_dir / "server_keys.json"
        self.anchor_path = self.key_dir / "audit_anchor.json"
        self._anchor_lock = threading.Lock()

        env_pepper = os.environ.get("SDMS_PEPPER")
        env_audit = os.environ.get("SDMS_AUDIT_KEY")
        if env_pepper and env_audit:
            self.pepper = crypto.b64d(env_pepper)
            self.audit_key = crypto.b64d(env_audit)
        else:
            if not self.path.exists():
                material = {
                    "format": 1,
                    "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "pepper": crypto.b64e(crypto.random_bytes(32)),
                    "audit_hmac_key": crypto.b64e(crypto.random_bytes(32)),
                }
                _write_private(self.path, json.dumps(material, indent=2).encode())
            material = json.loads(self.path.read_text())
            self.pepper = crypto.b64d(material["pepper"])
            self.audit_key = crypto.b64d(material["audit_hmac_key"])

        if len(self.pepper) < 32 or len(self.audit_key) < 32:
            raise RuntimeError("server keys must be at least 256 bits")

    def flask_secret(self) -> bytes:
        """Key for Flask's signed cookie (only ever holds flash messages)."""
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                    info=b"sdms/v1/flask-secret").derive(self.audit_key + self.pepper)

    # ---- audit anchor -----------------------------------------------------
    def write_anchor(self, seq: int, entry_hmac: str) -> None:
        # Monotonic: a slower thread can never move the anchor backwards.
        with self._anchor_lock:
            current = self.read_anchor()
            if current is not None and current.get("seq", -1) >= seq:
                return
            body = json.dumps({"seq": seq, "entry_hmac": entry_hmac,
                               "written_at": datetime.now(timezone.utc).isoformat(timespec="seconds")})
            _write_private(self.anchor_path, body.encode())

    def read_anchor(self) -> dict | None:
        if not self.anchor_path.exists():
            return None
        try:
            return json.loads(self.anchor_path.read_text())
        except (OSError, ValueError):
            return {"seq": -1, "entry_hmac": "unreadable"}
