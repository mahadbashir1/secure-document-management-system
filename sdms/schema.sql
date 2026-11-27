-- SDMS database schema (SQLite).
-- The database holds identities, access-control state, wrapped keys and
-- metadata. Document contents live in the separate blob store, encrypted.
-- File names, MIME types and descriptions are stored encrypted (enc_metadata).

CREATE TABLE IF NOT EXISTS users (
    id                  TEXT PRIMARY KEY,                 -- random UUIDv4
    username            TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash       TEXT NOT NULL,                    -- Argon2id PHC string
    kdf_salt            BLOB NOT NULL,                    -- salt for the key-encryption key
    enc_public_key      BLOB NOT NULL,                    -- X25519 public key
    sign_public_key     BLOB NOT NULL,                    -- Ed25519 public key
    key_bundle_pw       BLOB NOT NULL,                    -- private keys, AES-GCM under password KEK
    key_bundle_recovery BLOB NOT NULL,                    -- private keys, AES-GCM under recovery KEK
    system_role         TEXT NOT NULL DEFAULT 'user' CHECK (system_role IN ('admin', 'user')),
    is_active           INTEGER NOT NULL DEFAULT 1,
    failed_logins       INTEGER NOT NULL DEFAULT 0,
    locked_until        TEXT,
    last_login_at       TEXT,
    created_at          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS documents (
    id              TEXT PRIMARY KEY,                     -- random UUIDv4
    owner_id        TEXT NOT NULL REFERENCES users(id),
    enc_metadata    BLOB NOT NULL,                        -- {title, filename, mime, description} under the DEK
    current_version INTEGER NOT NULL,
    key_version     INTEGER NOT NULL DEFAULT 1,           -- increments on every key rotation
    rekey_pending   INTEGER NOT NULL DEFAULT 0,           -- set when a grant expired; owner re-keys at next login
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS document_versions (
    doc_id      TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    version     INTEGER NOT NULL,
    blob_name   TEXT NOT NULL UNIQUE,                     -- random name, unrelated to doc id
    ct_size     INTEGER NOT NULL,
    ct_sha256   TEXT NOT NULL,                            -- hash of the stored ciphertext
    key_version INTEGER NOT NULL,
    author_id   TEXT NOT NULL REFERENCES users(id),       -- who uploaded this content
    signer_id   TEXT NOT NULL REFERENCES users(id),       -- whose Ed25519 key signed the manifest
    signature   BLOB NOT NULL,
    created_at  TEXT NOT NULL,
    PRIMARY KEY (doc_id, version)
);

CREATE TABLE IF NOT EXISTS document_keys (
    doc_id      TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    user_id     TEXT NOT NULL REFERENCES users(id),
    wrapped_dek BLOB NOT NULL,                            -- DEK sealed to the user's X25519 key
    key_version INTEGER NOT NULL,
    PRIMARY KEY (doc_id, user_id)
);

CREATE TABLE IF NOT EXISTS permissions (
    doc_id     TEXT NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    user_id    TEXT NOT NULL REFERENCES users(id),
    role       TEXT NOT NULL CHECK (role IN ('viewer', 'editor')),
    granted_by TEXT NOT NULL REFERENCES users(id),
    granted_at TEXT NOT NULL,
    expires_at TEXT,
    PRIMARY KEY (doc_id, user_id)
);

CREATE TABLE IF NOT EXISTS revoked_grants (
    doc_id     TEXT NOT NULL,
    user_id    TEXT NOT NULL,
    role       TEXT NOT NULL,
    revoked_at TEXT NOT NULL,
    revoked_by TEXT,
    reason     TEXT NOT NULL                              -- 'revoked' | 'expired'
);
CREATE INDEX IF NOT EXISTS idx_revoked ON revoked_grants(doc_id, user_id);

CREATE TABLE IF NOT EXISTS audit_log (
    seq         INTEGER PRIMARY KEY,
    ts          TEXT NOT NULL,
    actor_id    TEXT,
    actor_name  TEXT,
    action      TEXT NOT NULL,
    target_type TEXT,
    target_id   TEXT,
    outcome     TEXT NOT NULL CHECK (outcome IN ('success', 'denied', 'failure', 'alert')),
    ip          TEXT,
    user_agent  TEXT,
    details     TEXT NOT NULL DEFAULT '{}',
    prev_hmac   TEXT NOT NULL,
    entry_hmac  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_actor  ON audit_log(actor_id);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_log(action);
CREATE INDEX IF NOT EXISTS idx_audit_target ON audit_log(target_id);

-- Append-only enforcement inside the database (first line of defence).
-- Someone with raw file access can drop these triggers, which is why every
-- row is also HMAC-chained with a key that is not stored in the database.
CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only: UPDATE rejected');
END;

CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only: DELETE rejected');
END;
