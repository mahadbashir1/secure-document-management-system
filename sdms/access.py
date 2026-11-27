"""
Authorization policy: the single decision point for every document operation.

Model: discretionary access control (the owner decides who may access a
document) expressed through three per-document roles, plus a separate system
role ('admin' / 'user') for account and audit administration. The system admin
role grants NO implicit access to document contents.

Every route that touches a document calls authorize(); nothing relies on the
user interface hiding a button.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from . import audit
from .db import Database, now_iso, parse_iso, utcnow

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    "owner":  frozenset({"read", "download", "upload_version", "share", "revoke", "delete",
                         "verify", "history", "rotate_key"}),
    "editor": frozenset({"read", "download", "upload_version", "verify", "history"}),
    "viewer": frozenset({"read", "download", "verify", "history"}),
}
ALL_ACTIONS = frozenset().union(*ROLE_PERMISSIONS.values())

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


class AccessDenied(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


NOT_FOUND_MESSAGE = "Document not found, or you do not have access to it."


@dataclass
class AccessContext:
    doc: object          # sqlite3.Row of the documents table
    role: str


def _expire_grant(db: Database, keys, doc_id: str, perm) -> None:
    """A grant passed its expiry: remove it and its wrapped key, and flag the
    document so the owner's next session rotates the document key."""
    with db.transaction():
        db.execute("DELETE FROM permissions WHERE doc_id = ? AND user_id = ?", (doc_id, perm["user_id"]))
        db.execute("DELETE FROM document_keys WHERE doc_id = ? AND user_id = ?", (doc_id, perm["user_id"]))
        db.execute("INSERT INTO revoked_grants (doc_id, user_id, role, revoked_at, revoked_by, reason)"
                   " VALUES (?,?,?,?,?,?)", (doc_id, perm["user_id"], perm["role"], now_iso(), None, "expired"))
        db.execute("UPDATE documents SET rekey_pending = 1 WHERE id = ?", (doc_id,))
        audit.append(db, keys, action="grant_expired", outcome="success", actor_id=None,
                     actor_name="system", target_type="document", target_id=doc_id,
                     details={"user_id": perm["user_id"], "role": perm["role"]})


def effective_role(db: Database, keys, user_id: str, doc_id: str) -> tuple[object, str | None, str]:
    """Returns (document row or None, role or None, reason)."""
    doc = db.one("SELECT * FROM documents WHERE id = ?", (doc_id,))
    if doc is None:
        return None, None, "no_such_document"
    if doc["owner_id"] == user_id:
        return doc, "owner", "owner"
    perm = db.one("SELECT * FROM permissions WHERE doc_id = ? AND user_id = ?", (doc_id, user_id))
    if perm is None:
        was_revoked = db.one("SELECT reason FROM revoked_grants WHERE doc_id = ? AND user_id = ?"
                             " ORDER BY revoked_at DESC LIMIT 1", (doc_id, user_id))
        return doc, None, (was_revoked["reason"] if was_revoked else "no_permission")
    expires = parse_iso(perm["expires_at"])
    if expires is not None and utcnow() >= expires:
        _expire_grant(db, keys, doc_id, perm)
        return doc, None, "expired"
    return doc, perm["role"], "granted"


def authorize(db: Database, keys, user, doc_id: str, action: str, *, ip=None, ua=None) -> AccessContext:
    if action not in ALL_ACTIONS:
        raise ValueError(f"unknown action {action}")

    def deny(status: int, reason: str, message: str, role: str | None = None):
        audit.append(db, keys, action=action, outcome="denied", actor_id=user["id"],
                     actor_name=user["username"], target_type="document", target_id=doc_id[:64],
                     details={"reason": reason, "role": role}, ip=ip, user_agent=ua)
        raise AccessDenied(status, message)

    if not UUID_RE.match(doc_id or ""):
        deny(404, "malformed_identifier", NOT_FOUND_MESSAGE)

    doc, role, reason = effective_role(db, keys, user["id"], doc_id)
    if doc is None or role is None:
        # Same response whether the document does not exist or belongs to someone
        # else, so identifiers cannot be used to probe for existence.
        deny(404, reason, NOT_FOUND_MESSAGE)
    if action not in ROLE_PERMISSIONS[role]:
        deny(403, "insufficient_role",
             f"Your role on this document ({role}) does not allow the '{action}' operation.", role)
    return AccessContext(doc=doc, role=role)
