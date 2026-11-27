"""SQLite access with explicit, re-entrant transactions."""
from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = (Path(__file__).parent / "schema.sql").read_text()


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def now_iso() -> str:
    return utcnow().isoformat()


def parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value)


class Database:
    def __init__(self, path: Path):
        self.conn = sqlite3.connect(str(path), isolation_level=None, timeout=15,
                                    check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.execute("PRAGMA busy_timeout = 15000")
        self._depth = 0
        self._after_commit: list = []

    def execute(self, sql: str, params=()):
        return self.conn.execute(sql, params)

    def one(self, sql: str, params=()):
        return self.conn.execute(sql, params).fetchone()

    def all(self, sql: str, params=()):
        return self.conn.execute(sql, params).fetchall()

    @property
    def in_transaction(self) -> bool:
        return self._depth > 0

    def after_commit(self, fn) -> None:
        if self._depth == 0:
            fn()
        else:
            self._after_commit.append(fn)

    @contextmanager
    def transaction(self):
        outermost = self._depth == 0
        if outermost:
            self.conn.execute("BEGIN IMMEDIATE")
        self._depth += 1
        try:
            yield self
        except BaseException:
            self._depth -= 1
            if outermost:
                self.conn.execute("ROLLBACK")
                self._after_commit.clear()
            raise
        else:
            self._depth -= 1
            if outermost:
                self.conn.execute("COMMIT")
                callbacks, self._after_commit = self._after_commit, []
                for fn in callbacks:
                    fn()

    def close(self) -> None:
        self.conn.close()


def init_db(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(SCHEMA)
        conn.commit()
    finally:
        conn.close()
    try:
        os.chmod(path, 0o600)          # database readable by the service account only
    except OSError:
        pass
