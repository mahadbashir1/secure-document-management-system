"""
Document service: upload, read, versioning, sharing, revocation, key rotation,
deletion and integrity verification. Callers must have passed
access.authorize() for the relevant action before calling these functions.
"""
from __future__ import annotations

import json
import uuid
from datetime import timedelta

from . import audit, crypto
from .access import NOT_FOUND_MESSAGE, AccessDenied, _expire_grant
from .db import Database, now_iso, parse_iso, utcnow
from .storage import BlobStore

MAX_TITLE = 120
MAX_DESCRIPTION = 500


class ShareError(ValueError):
    pass


# --------------------------------------------------------------------------
# Keys and metadata
# --------------------------------------------------------------------------
def get_dek(db: Database, doc_id: str, user_id: str, sess) -> bytes:
    row = db.one("SELECT wrapped_dek FROM document_keys WHERE doc_id = ? AND user_id = ?",
                 (doc_id, user_id))
    if row is None:
        # Authorization passed but no key is held: fail closed.
        raise AccessDenied(404, NOT_FOUND_MESSAGE)
    return crypto.unwrap_key(row["wrapped_dek"], bytes(sess.enc_private))


def decrypt_metadata(doc, dek: bytes) -> dict:
    raw = crypto.aead_decrypt(dek, doc["enc_metadata"], crypto.metadata_aad(doc["id"], doc["key_version"]))
    return json.loads(raw)


def _encrypt_metadata(doc_id: str, key_version: int, meta: dict, dek: bytes) -> bytes:
    return crypto.aead_encrypt(dek, json.dumps(meta).encode(), crypto.metadata_aad(doc_id, key_version))


def _user(db: Database, user_id: str):
    return db.one("SELECT * FROM users WHERE id = ?", (user_id,))


# --------------------------------------------------------------------------
# Integrity checking
# --------------------------------------------------------------------------
def check_version(db: Database, blobs: BlobStore, doc, ver, dek: bytes | None = None):
    """Verify one stored version. Without a DEK (e.g. an administrator) the check
    covers the ciphertext hash and the signature; with a DEK it also performs
    authenticated decryption. Returns (report, plaintext or None)."""
    issues: list[str] = []
    report = {"version": ver["version"], "blob_present": False, "hash_ok": False,
              "signature_ok": False, "key_pinned": False, "aead_ok": None,
              "signer": None, "author": None, "key_version": ver["key_version"]}
    ct = None
    try:
        ct = blobs.read(ver["blob_name"])
        report["blob_present"] = True
    except crypto.IntegrityError as exc:
        issues.append(str(exc))

    if ct is not None:
        report["hash_ok"] = crypto.constant_time_equal(crypto.sha256_hex(ct), ver["ct_sha256"])
        if not report["hash_ok"]:
            issues.append("ciphertext SHA-256 does not match the recorded value "
                          "(file modified outside the application)")

    signer = _user(db, ver["signer_id"])
    author = _user(db, ver["author_id"])
    report["signer"] = signer["username"] if signer else "?"
    report["author"] = author["username"] if author else "?"
    if signer is not None:
        manifest = crypto.version_manifest(doc["id"], ver["version"], ver["key_version"], ver["ct_sha256"])
        report["signature_ok"] = crypto.verify_signature(signer["sign_public_key"], manifest, ver["signature"])
        if not report["signature_ok"]:
            issues.append("Ed25519 signature invalid (record or signature altered)")
        pinned = audit.last_registration_fingerprint(db, signer["id"])
        report["key_pinned"] = pinned is not None and pinned == crypto.fingerprint(signer["sign_public_key"])
        if not report["key_pinned"]:
            issues.append("signer's public key does not match the key recorded in the audit trail")
    else:
        issues.append("signer account not found")

    if ver["key_version"] != doc["key_version"]:
        issues.append("version encrypted under a stale key generation")

    plaintext = None
    if dek is not None and ct is not None:
        try:
            plaintext = crypto.aead_decrypt(dek, ct, crypto.content_aad(doc["id"], ver["version"],
                                                                         ver["key_version"]))
            report["aead_ok"] = True
        except crypto.IntegrityError:
            report["aead_ok"] = False
            issues.append("AES-GCM authentication failed (content or binding altered)")

    report["issues"] = issues
    report["ok"] = not issues
    return report, plaintext


def verify_document(db: Database, blobs: BlobStore, doc, dek: bytes | None) -> list[dict]:
    versions = db.all("SELECT * FROM document_versions WHERE doc_id = ? ORDER BY version", (doc["id"],))
    return [check_version(db, blobs, doc, v, dek)[0] for v in versions]


def _integrity_alert(db, keys, user, doc_id, version, report, ip, ua):
    audit.append(db, keys, action="integrity_failure", outcome="alert", actor_id=user["id"],
                 actor_name=user["username"], target_type="document", target_id=doc_id,
                 details={"version": version, "issues": report["issues"]}, ip=ip, user_agent=ua)


# --------------------------------------------------------------------------
# Create / read / new version
# --------------------------------------------------------------------------
def create_document(db: Database, keys, blobs: BlobStore, user, sess, data: bytes, filename: str,
                    mime: str, title: str = "", description: str = "", ip=None, ua=None) -> str:
    doc_id = str(uuid.uuid4())
    key_version, version = 1, 1
    dek = crypto.generate_dek()
    meta = {"title": (title or filename)[:MAX_TITLE], "filename": filename, "mime": mime,
            "description": description[:MAX_DESCRIPTION], "size": len(data)}

    ct = crypto.aead_encrypt(dek, data, crypto.content_aad(doc_id, version, key_version))
    blob_name = blobs.write(ct)
    ct_hash = crypto.sha256_hex(ct)
    signature = crypto.sign(bytes(sess.sign_private),
                            crypto.version_manifest(doc_id, version, key_version, ct_hash))
    try:
        with db.transaction():
            ts = now_iso()
            db.execute("INSERT INTO documents (id, owner_id, enc_metadata, current_version, key_version,"
                       " created_at, updated_at) VALUES (?,?,?,?,?,?,?)",
                       (doc_id, user["id"], _encrypt_metadata(doc_id, key_version, meta, dek),
                        version, key_version, ts, ts))
            db.execute("INSERT INTO document_versions (doc_id, version, blob_name, ct_size, ct_sha256,"
                       " key_version, author_id, signer_id, signature, created_at)"
                       " VALUES (?,?,?,?,?,?,?,?,?,?)",
                       (doc_id, version, blob_name, len(ct), ct_hash, key_version, user["id"],
                        user["id"], signature, ts))
            db.execute("INSERT INTO document_keys (doc_id, user_id, wrapped_dek, key_version)"
                       " VALUES (?,?,?,?)",
                       (doc_id, user["id"], crypto.wrap_key_for_user(dek, user["enc_public_key"]),
                        key_version))
            audit.append(db, keys, action="upload", outcome="success", actor_id=user["id"],
                         actor_name=user["username"], target_type="document", target_id=doc_id,
                         details={"version": version, "ciphertext_sha256": ct_hash,
                                  "ciphertext_bytes": len(ct)}, ip=ip, user_agent=ua)
    except Exception:
        blobs.secure_delete(blob_name)
        raise
    return doc_id


def read_version(db: Database, keys, blobs: BlobStore, ctx, user, sess, version: int | None = None,
                 ip=None, ua=None):
    doc = ctx.doc
    version = version or doc["current_version"]
    ver = db.one("SELECT * FROM document_versions WHERE doc_id = ? AND version = ?", (doc["id"], version))
    if ver is None:
        raise AccessDenied(404, "That version does not exist.")
    dek = get_dek(db, doc["id"], user["id"], sess)
    report, plaintext = check_version(db, blobs, doc, ver, dek)
    if not report["ok"] or plaintext is None:
        _integrity_alert(db, keys, user, doc["id"], version, report, ip, ua)
        raise crypto.IntegrityError("; ".join(report["issues"]) or "integrity check failed")
    meta = decrypt_metadata(doc, dek)
    return plaintext, meta, ver


def add_version(db: Database, keys, blobs: BlobStore, ctx, user, sess, data: bytes, filename: str,
                mime: str, ip=None, ua=None) -> int:
    doc_id = ctx.doc["id"]
    dek = get_dek(db, doc_id, user["id"], sess)
    blob_name = None
    try:
        with db.transaction():
            doc = db.one("SELECT * FROM documents WHERE id = ?", (doc_id,))
            version, key_version = doc["current_version"] + 1, doc["key_version"]
            ct = crypto.aead_encrypt(dek, data, crypto.content_aad(doc_id, version, key_version))
            blob_name = blobs.write(ct)
            ct_hash = crypto.sha256_hex(ct)
            signature = crypto.sign(bytes(sess.sign_private),
                                    crypto.version_manifest(doc_id, version, key_version, ct_hash))
            meta = decrypt_metadata(doc, dek)
            meta.update({"filename": filename, "mime": mime, "size": len(data)})
            ts = now_iso()
            db.execute("INSERT INTO document_versions (doc_id, version, blob_name, ct_size, ct_sha256,"
                       " key_version, author_id, signer_id, signature, created_at)"
                       " VALUES (?,?,?,?,?,?,?,?,?,?)",
                       (doc_id, version, blob_name, len(ct), ct_hash, key_version, user["id"],
                        user["id"], signature, ts))
            db.execute("UPDATE documents SET current_version = ?, enc_metadata = ?, updated_at = ?"
                       " WHERE id = ?",
                       (version, _encrypt_metadata(doc_id, key_version, meta, dek), ts, doc_id))
            audit.append(db, keys, action="upload_version", outcome="success", actor_id=user["id"],
                         actor_name=user["username"], target_type="document", target_id=doc_id,
                         details={"version": version, "role": ctx.role, "ciphertext_sha256": ct_hash},
                         ip=ip, user_agent=ua)
    except Exception:
        if blob_name:
            blobs.secure_delete(blob_name)
        raise
    return version


# --------------------------------------------------------------------------
# Sharing, revocation and key rotation
# --------------------------------------------------------------------------
def list_grants(db: Database, doc_id: str):
    return db.all("SELECT p.*, u.username FROM permissions p JOIN users u ON u.id = p.user_id"
                  " WHERE p.doc_id = ? ORDER BY u.username", (doc_id,))


def share(db: Database, keys, ctx, owner, sess, recipient_name: str, role: str,
          expires_days: int | None, ip=None, ua=None) -> None:
    doc = ctx.doc
    if role not in ("viewer", "editor"):
        raise ShareError("Role must be viewer or editor.")
    recipient = db.one("SELECT * FROM users WHERE username = ? COLLATE NOCASE AND is_active = 1",
                       (recipient_name.strip(),))
    if recipient is None:
        raise ShareError("No active user with that username.")
    if recipient["id"] == owner["id"]:
        raise ShareError("You already own this document.")
    expires_at = None
    if expires_days:
        if not 1 <= expires_days <= 365:
            raise ShareError("Expiry must be between 1 and 365 days.")
        expires_at = (utcnow() + timedelta(days=expires_days)).isoformat()

    dek = get_dek(db, doc["id"], owner["id"], sess)
    wrapped = crypto.wrap_key_for_user(dek, recipient["enc_public_key"])
    with db.transaction():
        db.execute("INSERT OR REPLACE INTO permissions (doc_id, user_id, role, granted_by, granted_at,"
                   " expires_at) VALUES (?,?,?,?,?,?)",
                   (doc["id"], recipient["id"], role, owner["id"], now_iso(), expires_at))
        db.execute("INSERT OR REPLACE INTO document_keys (doc_id, user_id, wrapped_dek, key_version)"
                   " VALUES (?,?,?,?)", (doc["id"], recipient["id"], wrapped, doc["key_version"]))
        audit.append(db, keys, action="share", outcome="success", actor_id=owner["id"],
                     actor_name=owner["username"], target_type="document", target_id=doc["id"],
                     details={"recipient": recipient["username"], "recipient_id": recipient["id"],
                              "role": role, "expires_at": expires_at}, ip=ip, user_agent=ua)


def purge_expired(db: Database, keys, doc_id: str) -> None:
    for perm in db.all("SELECT * FROM permissions WHERE doc_id = ? AND expires_at IS NOT NULL", (doc_id,)):
        if utcnow() >= parse_iso(perm["expires_at"]):
            _expire_grant(db, keys, doc_id, perm)


def rotate_key(db: Database, keys, blobs: BlobStore, doc_id: str, owner, sess, reason: str,
               ip=None, ua=None) -> int:
    """Re-encrypt every version and the metadata under a brand-new DEK and re-wrap
    it only for the users who still hold a grant. Afterwards any copy of the old
    DEK (e.g. cached by a revoked user) no longer decrypts what is stored."""
    purge_expired(db, keys, doc_id)
    doc = db.one("SELECT * FROM documents WHERE id = ?", (doc_id,))
    old_dek = get_dek(db, doc_id, owner["id"], sess)
    versions = db.all("SELECT * FROM document_versions WHERE doc_id = ? ORDER BY version", (doc_id,))

    plaintexts = []
    for ver in versions:
        report, pt = check_version(db, blobs, doc, ver, old_dek)
        if not report["ok"]:
            _integrity_alert(db, keys, owner, doc_id, ver["version"], report, ip, ua)
            raise crypto.IntegrityError(f"version {ver['version']} failed verification; "
                                        "refusing to re-encrypt tampered content")
        plaintexts.append((ver, pt))
    meta = decrypt_metadata(doc, old_dek)

    new_dek = crypto.generate_dek()
    new_kv = doc["key_version"] + 1
    written: list[str] = []
    try:
        updates = []
        for ver, pt in plaintexts:
            ct = crypto.aead_encrypt(new_dek, pt, crypto.content_aad(doc_id, ver["version"], new_kv))
            name = blobs.write(ct)
            written.append(name)
            ct_hash = crypto.sha256_hex(ct)
            sig = crypto.sign(bytes(sess.sign_private),
                              crypto.version_manifest(doc_id, ver["version"], new_kv, ct_hash))
            updates.append((name, len(ct), ct_hash, new_kv, owner["id"], sig, doc_id, ver["version"]))
        holders = [owner] + db.all("SELECT u.* FROM permissions p JOIN users u ON u.id = p.user_id"
                                   " WHERE p.doc_id = ?", (doc_id,))
        with db.transaction():
            for u in updates:
                db.execute("UPDATE document_versions SET blob_name = ?, ct_size = ?, ct_sha256 = ?,"
                           " key_version = ?, signer_id = ?, signature = ? WHERE doc_id = ? AND version = ?", u)
            db.execute("UPDATE documents SET enc_metadata = ?, key_version = ?, rekey_pending = 0,"
                       " updated_at = ? WHERE id = ?",
                       (_encrypt_metadata(doc_id, new_kv, meta, new_dek), new_kv, now_iso(), doc_id))
            db.execute("DELETE FROM document_keys WHERE doc_id = ?", (doc_id,))
            for h in holders:
                db.execute("INSERT INTO document_keys (doc_id, user_id, wrapped_dek, key_version)"
                           " VALUES (?,?,?,?)",
                           (doc_id, h["id"], crypto.wrap_key_for_user(new_dek, h["enc_public_key"]), new_kv))
            audit.append(db, keys, action="key_rotation", outcome="success", actor_id=owner["id"],
                         actor_name=owner["username"], target_type="document", target_id=doc_id,
                         details={"reason": reason, "key_version": new_kv, "versions": len(updates),
                                  "key_holders": len(holders)}, ip=ip, user_agent=ua)
    except Exception:
        for name in written:
            blobs.secure_delete(name)
        raise
    for ver, _ in plaintexts:
        blobs.secure_delete(ver["blob_name"])
    return new_kv


def revoke(db: Database, keys, blobs: BlobStore, ctx, owner, sess, target_user_id: str,
           ip=None, ua=None) -> None:
    doc_id = ctx.doc["id"]
    perm = db.one("SELECT p.*, u.username FROM permissions p JOIN users u ON u.id = p.user_id"
                  " WHERE p.doc_id = ? AND p.user_id = ?", (doc_id, target_user_id))
    if perm is None:
        raise ShareError("That user does not currently have access.")
    with db.transaction():
        db.execute("DELETE FROM permissions WHERE doc_id = ? AND user_id = ?", (doc_id, target_user_id))
        db.execute("DELETE FROM document_keys WHERE doc_id = ? AND user_id = ?", (doc_id, target_user_id))
        db.execute("INSERT INTO revoked_grants (doc_id, user_id, role, revoked_at, revoked_by, reason)"
                   " VALUES (?,?,?,?,?,?)", (doc_id, target_user_id, perm["role"], now_iso(), owner["id"], "revoked"))
        db.execute("UPDATE documents SET rekey_pending = 1 WHERE id = ?", (doc_id,))
        audit.append(db, keys, action="revoke", outcome="success", actor_id=owner["id"],
                     actor_name=owner["username"], target_type="document", target_id=doc_id,
                     details={"revoked_user": perm["username"], "revoked_user_id": target_user_id,
                              "role": perm["role"]}, ip=ip, user_agent=ua)
    # Eager re-keying: a revoked user who kept a copy of the old document key
    # cannot decrypt the re-encrypted ciphertext.
    rotate_key(db, keys, blobs, doc_id, owner, sess, reason=f"revocation of {perm['username']}", ip=ip, ua=ua)


def process_pending_rekeys(db: Database, keys, blobs: BlobStore, owner, sess, ip=None, ua=None) -> int:
    done = 0
    for doc in db.all("SELECT id FROM documents WHERE owner_id = ? AND rekey_pending = 1", (owner["id"],)):
        try:
            rotate_key(db, keys, blobs, doc["id"], owner, sess, reason="deferred re-key after grant expiry",
                       ip=ip, ua=ua)
            done += 1
        except crypto.IntegrityError:
            pass  # stays pending; alert already logged
    return done


# --------------------------------------------------------------------------
# Deletion
# --------------------------------------------------------------------------
def delete_document(db: Database, keys, blobs: BlobStore, ctx, owner, ip=None, ua=None) -> None:
    doc_id = ctx.doc["id"]
    names = [r["blob_name"] for r in db.all("SELECT blob_name FROM document_versions WHERE doc_id = ?", (doc_id,))]
    with db.transaction():
        # Deleting every wrapped DEK is crypto-shredding: any surviving copy of the
        # ciphertext (backups, SSD remnants) can no longer be decrypted.
        db.execute("DELETE FROM document_keys WHERE doc_id = ?", (doc_id,))
        db.execute("DELETE FROM permissions WHERE doc_id = ?", (doc_id,))
        db.execute("DELETE FROM document_versions WHERE doc_id = ?", (doc_id,))
        db.execute("DELETE FROM documents WHERE id = ?", (doc_id,))
        audit.append(db, keys, action="delete", outcome="success", actor_id=owner["id"],
                     actor_name=owner["username"], target_type="document", target_id=doc_id,
                     details={"versions_destroyed": len(names)}, ip=ip, user_agent=ua)
    for name in names:
        blobs.secure_delete(name)


# --------------------------------------------------------------------------
# Listing
# --------------------------------------------------------------------------
def _safe_meta(db, doc, user, sess) -> dict:
    try:
        return decrypt_metadata(doc, get_dek(db, doc["id"], user["id"], sess))
    except (crypto.IntegrityError, AccessDenied):
        return {"title": "(metadata unreadable - integrity alert)", "filename": "?", "mime": "?",
                "description": "", "size": 0, "error": True}


def list_for_user(db: Database, keys, user, sess):
    owned = []
    for doc in db.all("SELECT * FROM documents WHERE owner_id = ? ORDER BY updated_at DESC", (user["id"],)):
        shares = db.one("SELECT COUNT(*) AS n FROM permissions WHERE doc_id = ?", (doc["id"],))["n"]
        owned.append({"doc": doc, "meta": _safe_meta(db, doc, user, sess), "shares": shares})
    shared = []
    for row in db.all("SELECT p.role, p.expires_at, p.user_id, p.doc_id FROM permissions p"
                      " WHERE p.user_id = ?", (user["id"],)):
        if row["expires_at"] and utcnow() >= parse_iso(row["expires_at"]):
            _expire_grant(db, keys, row["doc_id"], row)
            continue
        doc = db.one("SELECT d.*, u.username AS owner_name FROM documents d JOIN users u"
                     " ON u.id = d.owner_id WHERE d.id = ?", (row["doc_id"],))
        shared.append({"doc": doc, "meta": _safe_meta(db, doc, user, sess), "role": row["role"],
                       "expires_at": row["expires_at"]})
    shared.sort(key=lambda x: x["doc"]["updated_at"], reverse=True)
    return owned, shared


def integrity_scan(db: Database, blobs: BlobStore) -> list[dict]:
    """Administrator scan of every stored version. Uses hashes and signatures
    only, so it works without any document key (admins cannot decrypt)."""
    results = []
    for doc in db.all("SELECT d.*, u.username AS owner_name FROM documents d JOIN users u"
                      " ON u.id = d.owner_id ORDER BY d.created_at"):
        for rep in verify_document(db, blobs, doc, None):
            rep["doc_id"] = doc["id"]
            rep["owner"] = doc["owner_name"]
            results.append(rep)
    return results
