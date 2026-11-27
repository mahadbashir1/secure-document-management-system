"""User accounts: creation, credential checks, password change and recovery."""
from __future__ import annotations

import re
import uuid
from datetime import timedelta

from . import audit, crypto
from .db import Database, now_iso, parse_iso, utcnow

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
MIN_PASSWORD = 10
MAX_PASSWORD = 128

# Small local blocklist in the spirit of NIST SP 800-63B section 5.1.1.2
# (check against commonly used passwords; no arbitrary composition rules).
COMMON_PASSWORDS = {
    "password", "password1", "password12", "password123", "password1234", "passw0rd123",
    "1234567890", "12345678910", "123456789a", "qwertyuiop", "qwerty12345", "1q2w3e4r5t",
    "iloveyou12", "letmein123", "welcome123", "admin12345", "administrator", "changeme123",
    "football123", "monkey12345", "abcdefghij", "abc1234567", "pakistan123", "secret1234",
    "trustno1234", "superman123", "1qaz2wsx3edc", "zaq12wsxcde", "aaaaaaaaaa", "0000000000",
}


class AccountError(ValueError):
    pass


def password_problems(password: str, username: str) -> list[str]:
    problems = []
    if len(password) < MIN_PASSWORD:
        problems.append(f"Password must be at least {MIN_PASSWORD} characters.")
    if len(password) > MAX_PASSWORD:
        problems.append(f"Password must be at most {MAX_PASSWORD} characters.")
    if password.lower() in COMMON_PASSWORDS:
        problems.append("That password is too common.")
    if username and username.lower() in password.lower():
        problems.append("Password must not contain the username.")
    if len(set(password)) < 4:
        problems.append("Password is too repetitive.")
    return problems


def create_user(db: Database, keys, username: str, password: str, role: str = "user",
                actor=None, ip=None, ua=None) -> tuple[str, str]:
    """Creates the account and its key pairs. Returns (user_id, recovery_code)."""
    if not USERNAME_RE.match(username or ""):
        raise AccountError("Username must be 3-32 characters: letters, digits, '.', '_' or '-'.")
    problems = password_problems(password, username)
    if problems:
        raise AccountError(" ".join(problems))
    if db.one("SELECT 1 FROM users WHERE username = ? COLLATE NOCASE", (username,)):
        raise AccountError("That username is not available.")

    user_id = str(uuid.uuid4())
    user_keys = crypto.generate_user_keys()
    bundle = crypto.pack_private_bundle(user_keys)
    salt = crypto.new_salt()
    kek = crypto.derive_password_kek(password, salt, keys.pepper)
    recovery_code = crypto.generate_recovery_code()
    rkek = crypto.derive_recovery_kek(recovery_code, user_id, keys.pepper)

    with db.transaction():
        db.execute(
            "INSERT INTO users (id, username, password_hash, kdf_salt, enc_public_key, sign_public_key,"
            " key_bundle_pw, key_bundle_recovery, system_role, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (user_id, username, crypto.hash_password(password), salt, user_keys.enc_public,
             user_keys.sign_public,
             crypto.aead_encrypt(kek, bundle, crypto.bundle_aad(user_id, "password")),
             crypto.aead_encrypt(rkek, bundle, crypto.bundle_aad(user_id, "recovery")),
             role, now_iso()))
        audit.append(db, keys, action="register", outcome="success",
                     actor_id=actor["id"] if actor else user_id,
                     actor_name=actor["username"] if actor else username,
                     target_type="user", target_id=user_id,
                     details={"username": username, "system_role": role,
                              "enc_key_fp": crypto.fingerprint(user_keys.enc_public),
                              "sign_key_fp": crypto.fingerprint(user_keys.sign_public)},
                     ip=ip, user_agent=ua)
    return user_id, recovery_code


def unlock_private_keys(user, password: str, pepper: bytes) -> tuple[bytes, bytes]:
    kek = crypto.derive_password_kek(password, user["kdf_salt"], pepper)
    bundle = crypto.aead_decrypt(kek, user["key_bundle_pw"], crypto.bundle_aad(user["id"], "password"))
    return crypto.unpack_private_bundle(bundle)


def is_locked(user) -> bool:
    until = parse_iso(user["locked_until"])
    return until is not None and utcnow() < until


def register_failed_login(db: Database, keys, user, threshold: int, minutes: int, ip, ua) -> bool:
    """Returns True if this failure locked the account."""
    failures = user["failed_logins"] + 1
    with db.transaction():
        if failures >= threshold:
            until = (utcnow() + timedelta(minutes=minutes)).isoformat()
            db.execute("UPDATE users SET failed_logins = 0, locked_until = ? WHERE id = ?", (until, user["id"]))
            audit.append(db, keys, action="account_locked", outcome="alert", actor_id=user["id"],
                         actor_name=user["username"], target_type="user", target_id=user["id"],
                         details={"failed_attempts": failures, "locked_until": until}, ip=ip, user_agent=ua)
            return True
        db.execute("UPDATE users SET failed_logins = ? WHERE id = ?", (failures, user["id"]))
    return False


def change_password(db: Database, keys, user, sess, current: str, new: str, ip=None, ua=None) -> None:
    if not crypto.verify_password(user["password_hash"], current):
        audit.append(db, keys, action="password_change", outcome="failure", actor_id=user["id"],
                     actor_name=user["username"], target_type="user", target_id=user["id"],
                     details={"reason": "wrong_current_password"}, ip=ip, user_agent=ua)
        raise AccountError("Current password is incorrect.")
    problems = password_problems(new, user["username"])
    if problems:
        raise AccountError(" ".join(problems))
    bundle = crypto.pack_private_bundle(crypto.UserKeys(bytes(sess.enc_private), user["enc_public_key"],
                                                        bytes(sess.sign_private), user["sign_public_key"]))
    salt = crypto.new_salt()
    kek = crypto.derive_password_kek(new, salt, keys.pepper)
    with db.transaction():
        db.execute("UPDATE users SET password_hash = ?, kdf_salt = ?, key_bundle_pw = ? WHERE id = ?",
                   (crypto.hash_password(new), salt,
                    crypto.aead_encrypt(kek, bundle, crypto.bundle_aad(user["id"], "password")), user["id"]))
        audit.append(db, keys, action="password_change", outcome="success", actor_id=user["id"],
                     actor_name=user["username"], target_type="user", target_id=user["id"],
                     ip=ip, user_agent=ua)


def recover_account(db: Database, keys, username: str, recovery_code: str, new_password: str,
                    threshold: int, minutes: int, ip=None, ua=None) -> str:
    """Resets the password with the one-time recovery code and issues a new code."""
    user = db.one("SELECT * FROM users WHERE username = ? COLLATE NOCASE", (username,))
    generic = AccountError("Recovery failed: check the username and recovery code.")
    if user is None:
        audit.append(db, keys, action="account_recovery", outcome="failure", actor_name=username[:64],
                     details={"username": username[:64], "reason": "unknown_user"}, ip=ip, user_agent=ua)
        raise generic
    if is_locked(user) or not user["is_active"]:
        audit.append(db, keys, action="account_recovery", outcome="denied", actor_id=user["id"],
                     actor_name=user["username"], target_type="user", target_id=user["id"],
                     details={"reason": "locked" if is_locked(user) else "disabled"}, ip=ip, user_agent=ua)
        raise generic
    try:
        rkek = crypto.derive_recovery_kek(recovery_code, user["id"], keys.pepper)
        bundle = crypto.aead_decrypt(rkek, user["key_bundle_recovery"], crypto.bundle_aad(user["id"], "recovery"))
    except crypto.IntegrityError:
        register_failed_login(db, keys, user, threshold, minutes, ip, ua)
        audit.append(db, keys, action="account_recovery", outcome="failure", actor_id=user["id"],
                     actor_name=user["username"], target_type="user", target_id=user["id"],
                     details={"reason": "bad_recovery_code"}, ip=ip, user_agent=ua)
        raise generic
    problems = password_problems(new_password, user["username"])
    if problems:
        raise AccountError(" ".join(problems))
    salt = crypto.new_salt()
    kek = crypto.derive_password_kek(new_password, salt, keys.pepper)
    new_code = crypto.generate_recovery_code()
    new_rkek = crypto.derive_recovery_kek(new_code, user["id"], keys.pepper)
    with db.transaction():
        db.execute("UPDATE users SET password_hash = ?, kdf_salt = ?, key_bundle_pw = ?,"
                   " key_bundle_recovery = ?, failed_logins = 0, locked_until = NULL WHERE id = ?",
                   (crypto.hash_password(new_password), salt,
                    crypto.aead_encrypt(kek, bundle, crypto.bundle_aad(user["id"], "password")),
                    crypto.aead_encrypt(new_rkek, bundle, crypto.bundle_aad(user["id"], "recovery")),
                    user["id"]))
        audit.append(db, keys, action="account_recovery", outcome="success", actor_id=user["id"],
                     actor_name=user["username"], target_type="user", target_id=user["id"],
                     details={"recovery_code_rotated": True}, ip=ip, user_agent=ua)
    return new_code
