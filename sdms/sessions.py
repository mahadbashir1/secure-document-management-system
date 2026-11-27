"""
Server-side session store.

The browser only receives a random 256-bit token (HttpOnly, SameSite=Strict
cookie). Unlocked private keys stay in server memory, indexed by the SHA-256
of the token, and are wiped on logout, timeout, password change or when an
administrator disables the account.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field

from . import crypto


@dataclass
class Session:
    user_id: str
    username: str
    csrf_token: str
    enc_private: bytearray
    sign_private: bytearray
    created: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    token_hash: str = ""

    def wipe(self) -> None:
        crypto.wipe(self.enc_private)
        crypto.wipe(self.sign_private)


class SessionStore:
    def __init__(self, idle_timeout: int = 15 * 60, absolute_timeout: int = 8 * 3600):
        self.idle_timeout = idle_timeout
        self.absolute_timeout = absolute_timeout
        self._lock = threading.Lock()
        self._sessions: dict[str, Session] = {}

    @staticmethod
    def _key(token: str) -> str:
        return crypto.sha256_hex(token.encode())

    def create(self, user_id: str, username: str, enc_private: bytes, sign_private: bytes) -> str:
        token = crypto.random_token()
        sess = Session(user_id=user_id, username=username, csrf_token=crypto.random_token(),
                       enc_private=bytearray(enc_private), sign_private=bytearray(sign_private))
        sess.token_hash = self._key(token)
        with self._lock:
            self._sessions[sess.token_hash] = sess
        return token

    def get(self, token: str | None) -> Session | None:
        if not token:
            return None
        key = self._key(token)
        now = time.time()
        with self._lock:
            sess = self._sessions.get(key)
            if sess is None:
                return None
            if now - sess.last_seen > self.idle_timeout or now - sess.created > self.absolute_timeout:
                sess.wipe()
                del self._sessions[key]
                return None
            sess.last_seen = now
            return sess

    def destroy(self, token: str | None) -> None:
        if not token:
            return
        with self._lock:
            sess = self._sessions.pop(self._key(token), None)
        if sess:
            sess.wipe()

    def destroy_user(self, user_id: str, keep_token_hash: str | None = None) -> int:
        with self._lock:
            victims = [k for k, s in self._sessions.items()
                       if s.user_id == user_id and k != keep_token_hash]
            removed = [self._sessions.pop(k) for k in victims]
        for s in removed:
            s.wipe()
        return len(removed)

    def active_count(self) -> int:
        with self._lock:
            return len(self._sessions)
