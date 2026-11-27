import io
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sdms import create_app  # noqa: E402
from sdms.accounts import create_user  # noqa: E402
from sdms.db import Database  # noqa: E402

CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')

PASSWORDS = {
    "admin": "Orbit-Lantern-42",
    "alice": "Maple-Harbor-77",
    "bob": "Copper-Violet-19",
    "charlie": "Quartz-Meadow-63",
    "mallory": "Ember-Glacier-88",
}


class Browser:
    """Test client that behaves like a browser: keeps cookies and sends the CSRF token."""

    def __init__(self, app):
        self.app = app
        self.c = app.test_client()
        self.csrf = None

    def _grab(self, resp):
        if resp.mimetype == "text/html":
            m = CSRF_RE.search(resp.get_data(as_text=True))
            if m:
                self.csrf = m.group(1)
        return resp

    def get(self, url, **kw):
        return self._grab(self.c.get(url, **kw))

    def post(self, url, data=None, csrf=True, **kw):
        data = dict(data or {})
        if csrf and "csrf_token" not in data:
            data["csrf_token"] = self.csrf or ""
        return self._grab(self.c.post(url, data=data, **kw))

    def login(self, username, password=None):
        self.get("/login")
        resp = self.post("/login", {"username": username, "password": password or PASSWORDS[username]})
        if resp.status_code == 302:
            self.get("/dashboard")
        return resp

    def upload(self, content: bytes, filename="note.txt", title=""):
        self.get("/documents/upload")
        resp = self.post("/documents/upload", {"file": (io.BytesIO(content), filename), "title": title},
                         content_type="multipart/form-data")
        assert resp.status_code == 302, resp.get_data(as_text=True)
        return resp.headers["Location"].rstrip("/").rsplit("/", 1)[-1]

    def share(self, doc_id, username, role="viewer", days=""):
        self.get(f"/documents/{doc_id}")
        return self.post(f"/documents/{doc_id}/share", {"username": username, "role": role, "expires_days": days})


@pytest.fixture
def app(tmp_path):
    return create_app({"DATA_DIR": tmp_path / "data", "KEY_DIR": tmp_path / "keys",
                       "KDF_PROFILE": "test", "TESTING": True})


@pytest.fixture
def db(app):
    d = Database(app.extensions["sdms"].db_path)
    yield d
    d.close()


@pytest.fixture
def users(app, db):
    ids = {}
    for name, pw in PASSWORDS.items():
        ids[name], _ = create_user(db, app.extensions["sdms"].keys, name, pw,
                                   role="admin" if name == "admin" else "user")
    return ids


@pytest.fixture
def browser(app):
    def make(username=None):
        b = Browser(app)
        if username:
            resp = b.login(username)
            assert resp.status_code == 302, f"login failed for {username}"
        return b
    return make
