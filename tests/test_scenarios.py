"""
Part 3 of the project brief: the seven adversarial scenarios, as automated tests.
Each test is a controlled attack against our own application with test accounts.
"""
import json
import sqlite3

import pytest

from sdms import audit, crypto
from sdms.accounts import unlock_private_keys
from sdms.db import Database

SECRET = b"CONFIDENTIAL: Q3 salary bands - grade 18: PKR 410,000"


def audit_rows(db, action=None, outcome=None):
    sql, params = "SELECT * FROM audit_log WHERE 1=1", []
    if action:
        sql += " AND action = ?"
        params.append(action)
    if outcome:
        sql += " AND outcome = ?"
        params.append(outcome)
    return db.all(sql + " ORDER BY seq", params)


# ---------------------------------------------------------------- Scenario 1
def test_s1_unauthorized_document_access(browser, users, db):
    alice = browser("alice")
    doc = alice.upload(SECRET, "salaries.txt", "Salary bands")
    mallory = browser("mallory")
    for path in ("", "/download", "/preview", "/verify"):
        resp = mallory.get(f"/documents/{doc}{path}")
        assert resp.status_code == 404
        assert SECRET not in resp.data
    denied = audit_rows(db, outcome="denied")
    assert len(denied) == 4
    assert all(r["actor_name"] == "mallory" and r["target_id"] == doc for r in denied)
    assert all(json.loads(r["details"])["reason"] == "no_permission" for r in denied)
    # The document does not appear in Mallory's listing either.
    assert b"Salary bands" not in mallory.get("/dashboard").data


def test_s1_admin_has_no_implicit_read_access(browser, users, db):
    alice = browser("alice")
    doc = alice.upload(SECRET, "salaries.txt")
    admin = browser("admin")
    assert admin.get(f"/documents/{doc}/download").status_code == 404
    # The integrity scan works for the admin but never shows the title or content.
    scan = admin.get("/admin/integrity")
    assert scan.status_code == 200 and doc.encode() in scan.data
    assert b"salaries.txt" not in scan.data and SECRET not in scan.data


# ---------------------------------------------------------------- Scenario 2
def test_s2_identifier_manipulation(browser, users, db):
    alice = browser("alice")
    alice_doc = alice.upload(SECRET, "salaries.txt")
    mallory = browser("mallory")
    own_doc = mallory.upload(b"mallory's own notes", "mine.txt")
    assert mallory.get(f"/documents/{own_doc}/download").status_code == 200

    # Swap her own id for Alice's id in every GET and POST endpoint.
    assert mallory.get(f"/documents/{alice_doc}/download").status_code == 404
    mallory.get(f"/documents/{own_doc}")  # fresh CSRF token from a page she may see
    for action, data in (("share", {"username": "mallory", "role": "editor"}),
                         ("revoke", {"user_id": users["alice"]}),
                         ("rotate", {}), ("delete", {"confirm": "yes"})):
        assert mallory.post(f"/documents/{alice_doc}/{action}", data).status_code == 404

    # Guessed, malformed and injection-style identifiers are refused the same way.
    for bogus in ("1", "00000000-0000-4000-8000-000000000000", "..%2F..%2Fsdms.db",
                  "' OR '1'='1", alice_doc.upper()):
        assert mallory.get(f"/documents/{bogus}/download").status_code == 404

    # Alice's document is untouched and still readable by her.
    resp = alice.get(f"/documents/{alice_doc}/download")
    assert resp.status_code == 200 and resp.data == SECRET
    assert db.one("SELECT COUNT(*) AS n FROM permissions")["n"] == 0


# ---------------------------------------------------------------- Scenario 3
def test_s3_storage_exposure(app, browser, users, db):
    alice = browser("alice")
    doc = alice.upload(SECRET, "q3-salary-bands.txt", "Q3 salary bands")
    ext = app.extensions["sdms"]

    # The attacker copies the database file and the blob directory (not the key directory).
    db_bytes = (app.config["DATA_DIR"] / "sdms.db").read_bytes()
    wal = app.config["DATA_DIR"] / "sdms.db-wal"
    if wal.exists():
        db_bytes += wal.read_bytes()
    blobs = list((app.config["DATA_DIR"] / "blobs").glob("*.bin"))
    assert len(blobs) == 1

    # Neither contents nor title/file name are present in plaintext anywhere.
    for needle in (SECRET, b"salary", b"q3-salary-bands", b"Q3 salary bands"):
        assert needle not in db_bytes
        assert all(needle not in b.read_bytes() for b in blobs)
    # Blob names do not reveal which document they belong to.
    assert doc not in blobs[0].name

    # What IS visible: usernames, roles, Argon2id hashes, document ids, owner, sizes, times.
    row = db.one("SELECT * FROM users WHERE username = 'alice'")
    assert row["password_hash"].startswith("$argon2id$")

    # Even with Alice's real password, her private keys cannot be unlocked without the
    # server pepper held in the separate key directory -> offline guessing is impossible.
    class StolenKeys:
        pepper = b"\x00" * 32
    with pytest.raises(crypto.IntegrityError):
        unlock_private_keys(row, "Maple-Harbor-77", StolenKeys.pepper)
    # With the pepper as well (full server compromise), the password is still required.
    with pytest.raises(crypto.IntegrityError):
        unlock_private_keys(row, "wrong-guess-123", ext.keys.pepper)
    enc_sk, _ = unlock_private_keys(row, "Maple-Harbor-77", ext.keys.pepper)
    assert len(enc_sk) == 32


# ---------------------------------------------------------------- Scenario 4
def test_s4_document_modified_on_disk(app, browser, users, db):
    alice = browser("alice")
    doc = alice.upload(SECRET, "salaries.txt")
    blob = db.one("SELECT blob_name FROM document_versions WHERE doc_id = ?", (doc,))["blob_name"]
    path = app.config["DATA_DIR"] / "blobs" / blob
    data = bytearray(path.read_bytes())
    data[20] ^= 0x01                      # flip one bit of the ciphertext
    path.write_bytes(bytes(data))

    resp = alice.get(f"/documents/{doc}/download")
    assert resp.status_code == 409 and SECRET not in resp.data
    verify = alice.get(f"/documents/{doc}/verify")
    assert b"Tampering detected" in verify.data
    alerts = audit_rows(db, action="integrity_failure", outcome="alert")
    assert alerts and "SHA-256" in alerts[-1]["details"]

    admin = browser("admin")
    assert b"failed verification" in admin.get("/admin/integrity").data


def test_s4_hash_updated_by_attacker_still_detected(app, browser, users, db):
    """Attacker modifies the blob AND updates the recorded hash in the database."""
    alice = browser("alice")
    doc = alice.upload(SECRET, "salaries.txt")
    ver = db.one("SELECT * FROM document_versions WHERE doc_id = ?", (doc,))
    path = app.config["DATA_DIR"] / "blobs" / ver["blob_name"]
    forged = bytearray(path.read_bytes())
    forged[-1] ^= 0xFF
    path.write_bytes(bytes(forged))
    db.execute("UPDATE document_versions SET ct_sha256 = ? WHERE doc_id = ?",
               (crypto.sha256_hex(bytes(forged)), doc))
    reports = alice.get(f"/documents/{doc}/verify").data
    assert b"signature invalid" in reports and b"AES-GCM authentication failed" in reports
    assert alice.get(f"/documents/{doc}/download").status_code == 409


def test_s4_blob_swap_between_documents_detected(app, browser, users, db):
    """Attacker replaces Alice's ciphertext with Mallory's validly signed ciphertext
    and copies Mallory's hash and signature into Alice's version record."""
    alice = browser("alice")
    a_doc = alice.upload(SECRET, "salaries.txt")
    mallory = browser("mallory")
    m_doc = mallory.upload(b"harmless", "x.txt")
    m_ver = db.one("SELECT * FROM document_versions WHERE doc_id = ?", (m_doc,))
    a_ver = db.one("SELECT * FROM document_versions WHERE doc_id = ?", (a_doc,))
    blob_dir = app.config["DATA_DIR"] / "blobs"
    (blob_dir / a_ver["blob_name"]).write_bytes((blob_dir / m_ver["blob_name"]).read_bytes())
    db.execute("UPDATE document_versions SET ct_sha256 = ?, signature = ?, signer_id = ?"
               " WHERE doc_id = ?", (m_ver["ct_sha256"], m_ver["signature"], m_ver["signer_id"], a_doc))
    body = alice.get(f"/documents/{a_doc}/verify").data
    # The signature covers the document id, so a signature made for another document fails.
    assert b"signature invalid" in body
    assert alice.get(f"/documents/{a_doc}/download").status_code == 409


# ---------------------------------------------------------------- Scenario 5
def test_s5_privilege_misuse(browser, users, db):
    alice = browser("alice")
    doc = alice.upload(SECRET, "salaries.txt")
    alice.share(doc, "bob", "viewer")
    alice.share(doc, "charlie", "editor")

    bob = browser("bob")
    assert bob.get(f"/documents/{doc}/download").status_code == 200
    bob.get(f"/documents/{doc}")
    import io
    attempts = {
        "share": {"username": "mallory", "role": "editor"},
        "revoke": {"user_id": users["charlie"]},
        "rotate": {},
        "delete": {"confirm": "yes"},
    }
    for action, data in attempts.items():
        resp = bob.post(f"/documents/{doc}/{action}", data)
        assert resp.status_code == 403, action
    resp = bob.post(f"/documents/{doc}/versions", {"file": (io.BytesIO(b"overwrite"), "x.txt")},
                    content_type="multipart/form-data")
    assert resp.status_code == 403

    charlie = browser("charlie")
    charlie.get(f"/documents/{doc}")
    resp = charlie.post(f"/documents/{doc}/versions", {"file": (io.BytesIO(b"v2 by charlie"), "v2.txt")},
                        content_type="multipart/form-data")
    assert resp.status_code == 302                      # editors may add versions
    assert charlie.post(f"/documents/{doc}/share", {"username": "mallory", "role": "viewer"}).status_code == 403
    assert charlie.post(f"/documents/{doc}/delete", {"confirm": "yes"}).status_code == 403

    # Ordinary users cannot reach the admin console.
    for path in ("/admin/users", "/admin/audit", "/admin/audit/verify", "/admin/integrity"):
        assert bob.get(path).status_code == 403
    assert bob.post(f"/admin/users/{users['bob']}/role", {"role": "admin"}).status_code == 403
    assert db.one("SELECT system_role FROM users WHERE username = 'bob'")["system_role"] == "user"

    denied = [json.loads(r["details"]).get("reason") for r in audit_rows(db, outcome="denied")]
    assert denied.count("insufficient_role") == 7
    assert db.one("SELECT COUNT(*) AS n FROM permissions WHERE doc_id = ?", (doc,))["n"] == 2


# ---------------------------------------------------------------- Scenario 6
def test_s6_permission_revocation(app, browser, users, db):
    alice = browser("alice")
    doc = alice.upload(SECRET, "salaries.txt")
    alice.share(doc, "bob", "viewer")
    bob = browser("bob")
    assert bob.get(f"/documents/{doc}/download").data == SECRET

    # Bob (malicious insider) secretly keeps a copy of the document key while authorized.
    bob_row = db.one("SELECT * FROM users WHERE username = 'bob'")
    bob_sk, _ = unlock_private_keys(bob_row, "Copper-Violet-19", app.extensions["sdms"].keys.pepper)
    wrapped = db.one("SELECT wrapped_dek FROM document_keys WHERE doc_id = ? AND user_id = ?",
                     (doc, users["bob"]))["wrapped_dek"]
    stolen_dek = crypto.unwrap_key(wrapped, bob_sk)

    alice.get(f"/documents/{doc}")
    assert alice.post(f"/documents/{doc}/revoke", {"user_id": users["bob"]}).status_code == 302

    # Server-side: every request is refused immediately, even in Bob's existing session.
    for path in ("", "/download", "/preview"):
        assert bob.get(f"/documents/{doc}{path}").status_code == 404
    denial = audit_rows(db, outcome="denied")[-1]
    assert json.loads(denial["details"])["reason"] == "revoked"
    assert db.one("SELECT COUNT(*) AS n FROM document_keys WHERE doc_id = ? AND user_id = ?",
                  (doc, users["bob"]))["n"] == 0

    # Cryptographic: the document was re-encrypted, so the stolen key is useless on new ciphertext.
    d = db.one("SELECT * FROM documents WHERE id = ?", (doc,))
    ver = db.one("SELECT * FROM document_versions WHERE doc_id = ?", (doc,))
    assert d["key_version"] == 2 and d["rekey_pending"] == 0
    blob = (app.config["DATA_DIR"] / "blobs" / ver["blob_name"]).read_bytes()
    with pytest.raises(crypto.IntegrityError):
        crypto.aead_decrypt(stolen_dek, blob, crypto.content_aad(doc, 1, 2))
    assert alice.get(f"/documents/{doc}/download").data == SECRET

    # The suspicious-activity view flags the post-revocation attempt.
    admin = browser("admin")
    assert b"Access attempt after permission was revoked" in admin.get("/admin/alerts").data


def test_s6_expired_share_is_refused_and_rekeyed(app, browser, users, db):
    alice = browser("alice")
    doc = alice.upload(SECRET, "salaries.txt")
    alice.share(doc, "bob", "viewer", days="1")
    db.execute("UPDATE permissions SET expires_at = '2000-01-01T00:00:00+00:00' WHERE doc_id = ?", (doc,))
    bob = browser("bob")
    assert bob.get(f"/documents/{doc}/download").status_code == 404
    assert db.one("SELECT rekey_pending FROM documents WHERE id = ?", (doc,))["rekey_pending"] == 1
    browser("alice")   # owner's next sign-in performs the deferred re-key
    assert db.one("SELECT key_version, rekey_pending FROM documents WHERE id = ?", (doc,))["rekey_pending"] == 0


# ---------------------------------------------------------------- Scenario 7
def _seed_activity(browser):
    alice = browser("alice")
    alice.upload(SECRET, "salaries.txt")
    browser("mallory").get("/dashboard")


def test_s7_audit_update_and_delete_blocked_by_database(app, browser, users, db):
    _seed_activity(browser)
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        db.execute("UPDATE audit_log SET outcome = 'success' WHERE seq = 1")
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        db.execute("DELETE FROM audit_log WHERE seq = 1")
    assert audit.verify_chain(db, app.extensions["sdms"].keys)["ok"]


def test_s7_audit_edit_detected_after_trigger_bypass(app, browser, users, db):
    _seed_activity(browser)
    keys = app.extensions["sdms"].keys
    target = db.one("SELECT seq FROM audit_log WHERE action = 'upload'")["seq"]
    # Attacker with raw file access drops the trigger and rewrites history.
    db.execute("DROP TRIGGER audit_log_no_update")
    db.execute("UPDATE audit_log SET actor_name = 'bob' WHERE seq = ?", (target,))
    report = audit.verify_chain(db, keys)
    assert not report["ok"]
    assert any(p["seq"] == target and "HMAC mismatch" in p["issue"] for p in report["problems"])


def test_s7_attacker_recomputes_hashes_without_key(app, browser, users, db):
    _seed_activity(browser)
    keys = app.extensions["sdms"].keys
    db.execute("DROP TRIGGER audit_log_no_update")
    row = db.one("SELECT * FROM audit_log WHERE action = 'upload'")
    entry = {k: row[k] for k in audit.FIELDS}
    entry["actor_name"] = "bob"
    guessed_key = b"attacker-does-not-know-the-key!!"
    forged = audit.compute_mac(guessed_key, row["prev_hmac"], entry)
    db.execute("UPDATE audit_log SET actor_name = 'bob', entry_hmac = ? WHERE seq = ?", (forged, row["seq"]))
    report = audit.verify_chain(db, keys)
    issues = " ".join(p["issue"] for p in report["problems"])
    assert not report["ok"] and "HMAC mismatch" in issues and "broken link" in issues


def test_s7_audit_row_deletion_and_truncation_detected(app, browser, users, db):
    _seed_activity(browser)
    keys = app.extensions["sdms"].keys
    db.execute("DROP TRIGGER audit_log_no_delete")
    head = db.one("SELECT MAX(seq) AS m FROM audit_log")["m"]
    db.execute("DELETE FROM audit_log WHERE seq = 3")             # remove one record in the middle
    report = audit.verify_chain(db, keys)
    assert any("sequence gap" in p["issue"] for p in report["problems"])

    fresh = Database(app.extensions["sdms"].db_path)
    fresh.execute("DELETE FROM audit_log WHERE seq >= ?", (head - 1,))   # cut the newest records
    report = audit.verify_chain(fresh, keys)
    assert any("truncation" in p["issue"] for p in report["problems"])
    fresh.close()


def test_s7_admin_ui_reports_tampering(app, browser, users, db):
    _seed_activity(browser)
    db.execute("DROP TRIGGER audit_log_no_update")
    db.execute("UPDATE audit_log SET outcome = 'failure' WHERE seq = 2")
    page = browser("admin").get("/admin/audit/verify")
    assert b"Audit trail TAMPERED" in page.data and b"#2" in page.data
