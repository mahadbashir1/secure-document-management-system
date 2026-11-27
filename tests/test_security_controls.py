"""Authentication, session, CSRF, key-management and header controls."""
import io
import json

from sdms import audit, crypto
from sdms.db import Database

from conftest import PASSWORDS, Browser


def test_password_hash_is_argon2id_and_keys_are_wrapped(users, db):
    row = db.one("SELECT * FROM users WHERE username = 'alice'")
    assert row["password_hash"].startswith("$argon2id$")
    assert PASSWORDS["alice"].encode() not in row["key_bundle_pw"]
    assert len(row["enc_public_key"]) == 32 and len(row["sign_public_key"]) == 32


def test_generic_login_error_no_user_enumeration(browser, users, db):
    b = browser()
    unknown = b.login("nobody_here", "Whatever-Pass-1")
    wrong = b.login("alice", "Not-The-Password-1")
    assert unknown.status_code == wrong.status_code == 401
    assert b"Invalid username or password" in unknown.data and b"Invalid username or password" in wrong.data
    reasons = [json.loads(r["details"])["reason"] for r in db.all("SELECT details FROM audit_log WHERE action='login'")]
    assert reasons == ["unknown_user", "bad_password"]
    # The attempted password is never written to the log.
    assert all("Not-The-Password-1" not in r["details"] for r in db.all("SELECT details FROM audit_log"))


def test_account_lockout_after_repeated_failures(browser, users, db):
    b = browser()
    for _ in range(5):
        b.login("alice", "Wrong-Password-99")
    assert db.one("SELECT locked_until FROM users WHERE username='alice'")["locked_until"]
    # Even the correct password is refused while locked.
    assert b.login("alice").status_code == 401
    assert db.one("SELECT COUNT(*) AS n FROM audit_log WHERE action='account_locked' AND outcome='alert'")["n"] == 1
    admin = browser("admin")
    assert b"Repeated failed logins" in admin.get("/admin/alerts").data


def test_csrf_token_required(browser, users, db):
    alice = browser("alice")
    doc = alice.upload(b"data", "a.txt")
    resp = alice.post(f"/documents/{doc}/delete", {"confirm": "yes"}, csrf=False)
    assert resp.status_code == 400
    resp = alice.post(f"/documents/{doc}/delete", {"confirm": "yes", "csrf_token": "forged"})
    assert resp.status_code == 400
    assert db.one("SELECT COUNT(*) AS n FROM documents")["n"] == 1


def test_session_cookie_flags_and_logout(app, users):
    b = Browser(app)
    b.get("/login")
    resp = b.post("/login", {"username": "alice", "password": PASSWORDS["alice"]})
    cookie = [h for h in resp.headers.getlist("Set-Cookie") if h.startswith("sdms_session=")][0]
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie
    assert app.extensions["sdms"].sessions.active_count() == 1
    b.get("/dashboard")
    b.post("/logout")
    assert app.extensions["sdms"].sessions.active_count() == 0
    assert b.get("/dashboard").status_code == 302


def test_disabled_account_sessions_terminated(browser, users, db, app):
    bob = browser("bob")
    assert bob.get("/dashboard").status_code == 200
    admin = browser("admin")
    admin.get("/admin/users")
    admin.post(f"/admin/users/{users['bob']}/active")
    assert bob.get("/dashboard").status_code == 302          # kicked out immediately
    assert bob.login("bob").status_code == 401                # and cannot sign in


def test_password_change_rewraps_keys_and_keeps_access(browser, users, db):
    alice = browser("alice")
    doc = alice.upload(b"still readable", "a.txt")
    other = browser("alice")                                   # second session
    alice.get("/account")
    resp = alice.post("/account", {"current_password": PASSWORDS["alice"],
                                   "new_password": "Brand-New-Secret-55", "confirm": "Brand-New-Secret-55"})
    assert resp.status_code == 302
    assert other.get("/dashboard").status_code == 302          # other session ended
    fresh = Browser(alice.app)
    assert fresh.login("alice", PASSWORDS["alice"]).status_code == 401
    assert fresh.login("alice", "Brand-New-Secret-55").status_code == 302
    assert fresh.get(f"/documents/{doc}/download").data == b"still readable"


def test_recovery_code_restores_access(app, browser, db):
    from sdms.accounts import create_user
    _uid, code = create_user(db, app.extensions["sdms"].keys, "dana", "Lilac-Summit-31")
    dana = browser()
    dana.login("dana", "Lilac-Summit-31")
    dana.get("/dashboard")
    doc = dana.upload(b"dana's file", "d.txt")
    anon = Browser(app)
    anon.get("/recover")
    bad = anon.post("/recover", {"username": "dana", "recovery_code": "AAAA-BBBB", "new_password": "Fresh-Orchid-44",
                                 "confirm": "Fresh-Orchid-44"})
    assert bad.status_code == 400
    ok = anon.post("/recover", {"username": "dana", "recovery_code": code, "new_password": "Fresh-Orchid-44",
                                "confirm": "Fresh-Orchid-44"})
    assert ok.status_code == 200 and b"Password reset" in ok.data
    b = Browser(app)
    assert b.login("dana", "Fresh-Orchid-44").status_code == 302
    assert b.get(f"/documents/{doc}/download").data == b"dana's file"
    # The used recovery code is single-use.
    again = Browser(app)
    again.get("/recover")
    assert again.post("/recover", {"username": "dana", "recovery_code": code, "new_password": "Other-Orchid-45",
                                   "confirm": "Other-Orchid-45"}).status_code == 400


def test_weak_passwords_rejected(app, db):
    from sdms.accounts import AccountError, create_user
    keys = app.extensions["sdms"].keys
    for pw in ("short", "password123", "erin-is-great-2026", "aaaaaaaaaaaa"):
        try:
            create_user(db, keys, "erin", pw)
            raise AssertionError(f"accepted weak password {pw}")
        except AccountError:
            pass


def test_security_headers(browser, users):
    resp = browser("alice").get("/dashboard")
    h = resp.headers
    assert "default-src 'self'" in h["Content-Security-Policy"] and "frame-ancestors 'none'" in h["Content-Security-Policy"]
    assert h["X-Content-Type-Options"] == "nosniff"
    assert h["X-Frame-Options"] == "DENY"
    assert h["Cache-Control"] == "no-store"


def test_download_headers_force_attachment(browser, users):
    alice = browser("alice")
    doc = alice.upload(b"<script>alert(1)</script>", "evil.html")
    resp = alice.get(f"/documents/{doc}/download")
    assert resp.headers["Content-Type"] == "application/octet-stream"
    assert resp.headers["Content-Disposition"].startswith("attachment;")
    assert "no-store" in resp.headers["Cache-Control"]


def test_open_redirect_blocked(app, users):
    b = Browser(app)
    b.get("/login")
    resp = b.post("/login", {"username": "alice", "password": PASSWORDS["alice"], "next": "//evil.example/x"})
    assert resp.headers["Location"].endswith("/dashboard")


def test_editor_version_signed_by_editor_and_verified(browser, users, db):
    alice = browser("alice")
    doc = alice.upload(b"v1", "a.txt")
    alice.share(doc, "charlie", "editor")
    charlie = browser("charlie")
    charlie.get(f"/documents/{doc}")
    charlie.post(f"/documents/{doc}/versions", {"file": (io.BytesIO(b"v2"), "a.txt")},
                 content_type="multipart/form-data")
    v2 = db.one("SELECT * FROM document_versions WHERE doc_id = ? AND version = 2", (doc,))
    assert v2["signer_id"] == users["charlie"] and v2["author_id"] == users["charlie"]
    assert b"All 2 version(s) are intact" in alice.get(f"/documents/{doc}/verify").data
    assert alice.get(f"/documents/{doc}/download?version=1").data == b"v1"


def test_delete_crypto_shreds(app, browser, users, db):
    alice = browser("alice")
    doc = alice.upload(b"to be destroyed", "a.txt")
    blob = db.one("SELECT blob_name FROM document_versions WHERE doc_id = ?", (doc,))["blob_name"]
    alice.get(f"/documents/{doc}")
    assert alice.post(f"/documents/{doc}/delete", {"confirm": "yes"}).status_code == 302
    assert not (app.config["DATA_DIR"] / "blobs" / blob).exists()
    for table in ("documents", "document_versions", "document_keys", "permissions"):
        assert db.one(f"SELECT COUNT(*) AS n FROM {table}")["n"] == 0
    assert db.one("SELECT COUNT(*) AS n FROM audit_log WHERE action = 'delete'")["n"] == 1


def test_audit_never_contains_secrets(app, browser, users, db):
    alice = browser("alice")
    alice.upload(b"PLAINTEXT-CANARY-123", "canary.txt")
    dump = json.dumps([dict(r) for r in db.all("SELECT * FROM audit_log")], default=str)
    for secret in ("PLAINTEXT-CANARY-123", PASSWORDS["alice"], "canary.txt"):
        assert secret not in dump
    assert audit.verify_chain(db, app.extensions["sdms"].keys)["ok"]


def test_crypto_primitives_roundtrip():
    dek = crypto.generate_dek()
    blob = crypto.aead_encrypt(dek, b"hello", "aad-1")
    assert crypto.aead_decrypt(dek, blob, "aad-1") == b"hello"
    try:
        crypto.aead_decrypt(dek, blob, "aad-2")
        raise AssertionError("AAD mismatch not detected")
    except crypto.IntegrityError:
        pass
    k = crypto.generate_user_keys()
    assert crypto.unwrap_key(crypto.wrap_key_for_user(dek, k.enc_public), k.enc_private) == dek
    sig = crypto.sign(k.sign_private, b"m")
    assert crypto.verify_signature(k.sign_public, b"m", sig)
    assert not crypto.verify_signature(k.sign_public, b"n", sig)
    # Two encryptions of the same data never repeat a nonce / ciphertext.
    assert crypto.aead_encrypt(dek, b"x", "a") != crypto.aead_encrypt(dek, b"x", "a")


def test_concurrent_audit_chain_stays_valid(app, users):
    import threading
    keys = app.extensions["sdms"].keys

    def worker(n):
        d = Database(app.extensions["sdms"].db_path)
        for i in range(10):
            audit.append(d, keys, action="test_event", outcome="success", details={"w": n, "i": i})
        d.close()
    threads = [threading.Thread(target=worker, args=(n,)) for n in range(5)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    d = Database(app.extensions["sdms"].db_path)
    report = audit.verify_chain(d, keys)
    d.close()
    assert report["ok"], report["problems"]
