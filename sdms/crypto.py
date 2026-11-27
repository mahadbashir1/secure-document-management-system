"""
Cryptographic operations used by SDMS.

Every primitive comes from an established, audited library. Nothing in this
module implements a cipher, hash, KDF or signature scheme itself; it only
chooses parameters and combines library calls.

  * pyca/cryptography  -> AES-256-GCM (AEAD), Ed25519 signatures, HKDF-SHA256
  * PyNaCl (libsodium) -> crypto_box_seal ("sealed box": X25519 + XSalsa20-Poly1305)
                          used to wrap a document key to a user's public key
  * argon2-cffi        -> Argon2id password hashing and password-based key derivation
  * Python stdlib      -> SHA-256, HMAC-SHA256, CSPRNG (secrets / os.urandom)
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from dataclasses import dataclass

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from nacl.exceptions import CryptoError
from nacl.public import PrivateKey as X25519PrivateKey
from nacl.public import PublicKey as X25519PublicKey
from nacl.public import SealedBox

KEY_LEN = 32          # 256-bit symmetric keys
NONCE_LEN = 12        # 96-bit GCM nonce (NIST SP 800-38D recommendation)
SALT_LEN = 16


class IntegrityError(Exception):
    """Raised when authenticated decryption or a signature/hash check fails."""


# --------------------------------------------------------------------------
# Argon2id parameters
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class KdfProfile:
    time_cost: int
    memory_kib: int
    parallelism: int


# RFC 9106 section 4 "second recommended option" (t=3, m=64 MiB, p=4).
PRODUCTION_KDF = KdfProfile(time_cost=3, memory_kib=64 * 1024, parallelism=4)
# Only for the automated test-suite, so tests run quickly. Never used by run.py.
TEST_KDF = KdfProfile(time_cost=1, memory_kib=8 * 1024, parallelism=1)

_profile = PRODUCTION_KDF
_hasher = PasswordHasher(time_cost=_profile.time_cost, memory_cost=_profile.memory_kib,
                         parallelism=_profile.parallelism, hash_len=32, salt_len=16)
_dummy_hash = None


def set_kdf_profile(profile: KdfProfile) -> None:
    global _profile, _hasher, _dummy_hash
    _profile = profile
    _hasher = PasswordHasher(time_cost=profile.time_cost, memory_cost=profile.memory_kib,
                             parallelism=profile.parallelism, hash_len=32, salt_len=16)
    _dummy_hash = None


def kdf_profile() -> KdfProfile:
    return _profile


# --------------------------------------------------------------------------
# Randomness and hashing helpers
# --------------------------------------------------------------------------
def random_bytes(n: int) -> bytes:
    return secrets.token_bytes(n)


def new_salt() -> bytes:
    return random_bytes(SALT_LEN)


def generate_dek() -> bytes:
    """A fresh 256-bit data-encryption key (one per document)."""
    return AESGCM.generate_key(bit_length=256)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hmac_sha256_hex(key: bytes, data: bytes) -> str:
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def constant_time_equal(a: str | bytes, b: str | bytes) -> bool:
    if isinstance(a, str):
        a = a.encode()
    if isinstance(b, str):
        b = b.encode()
    return hmac.compare_digest(a, b)


def fingerprint(public_key: bytes) -> str:
    """Short human-comparable fingerprint of a public key (first 128 bits of SHA-256)."""
    digest = hashlib.sha256(public_key).hexdigest()[:32]
    return ":".join(digest[i:i + 4] for i in range(0, 32, 4))


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode()


def b64d(data: str) -> bytes:
    return base64.b64decode(data.encode())


# --------------------------------------------------------------------------
# Passwords: authentication hash and key-encryption-key derivation
# --------------------------------------------------------------------------
def hash_password(password: str) -> str:
    """Argon2id PHC-format hash (contains its own random salt and parameters)."""
    return _hasher.hash(password)


def verify_password(stored_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(stored_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def password_needs_rehash(stored_hash: str) -> bool:
    try:
        return _hasher.check_needs_rehash(stored_hash)
    except InvalidHashError:
        return True


def burn_password_check(password: str) -> None:
    """Spend the same time as a real verification when the username does not exist,
    so response timing does not reveal which usernames are registered."""
    global _dummy_hash
    if _dummy_hash is None:
        _dummy_hash = _hasher.hash("timing-equaliser-not-a-real-password")
    verify_password(_dummy_hash, password)


def derive_password_kek(password: str, salt: bytes, pepper: bytes) -> bytes:
    """Key-encryption key that protects a user's private keys.

    Argon2id makes guessing expensive; HKDF then mixes in the server-side pepper,
    so a stolen database alone is not enough to test password guesses offline.
    The salt here is independent of the salt inside the authentication hash.
    """
    stretched = hash_secret_raw(password.encode("utf-8"), salt,
                                time_cost=_profile.time_cost, memory_cost=_profile.memory_kib,
                                parallelism=_profile.parallelism, hash_len=KEY_LEN, type=Type.ID)
    return HKDF(algorithm=hashes.SHA256(), length=KEY_LEN, salt=pepper,
                info=b"sdms/v1/password-kek").derive(stretched)


def generate_recovery_code() -> str:
    """160-bit random recovery code shown to the user exactly once."""
    raw = base64.b32encode(random_bytes(20)).decode().rstrip("=")
    return "-".join(raw[i:i + 4] for i in range(0, len(raw), 4))


def normalise_recovery_code(code: str) -> str:
    return "".join(ch for ch in code.upper() if ch.isalnum())


def derive_recovery_kek(recovery_code: str, user_id: str, pepper: bytes) -> bytes:
    # The code already carries 160 bits of entropy, so no slow KDF is required.
    ikm = normalise_recovery_code(recovery_code).encode()
    return HKDF(algorithm=hashes.SHA256(), length=KEY_LEN, salt=pepper,
                info=b"sdms/v1/recovery-kek/" + user_id.encode()).derive(ikm)


# --------------------------------------------------------------------------
# Authenticated encryption (AES-256-GCM)
# --------------------------------------------------------------------------
def aead_encrypt(key: bytes, plaintext: bytes, aad: str) -> bytes:
    """Returns nonce || ciphertext || tag. A fresh random nonce is used every call."""
    nonce = random_bytes(NONCE_LEN)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad.encode())


def aead_decrypt(key: bytes, blob: bytes, aad: str) -> bytes:
    if len(blob) < NONCE_LEN + 16:
        raise IntegrityError("ciphertext too short")
    try:
        return AESGCM(key).decrypt(blob[:NONCE_LEN], blob[NONCE_LEN:], aad.encode())
    except InvalidTag as exc:
        raise IntegrityError("authentication tag mismatch") from exc


def content_aad(doc_id: str, version: int, key_version: int) -> str:
    # Binds a ciphertext to exactly one document/version/key generation, so a
    # blob cannot be swapped into another record without detection.
    return f"sdms/v1/content/{doc_id}/v{version}/k{key_version}"


def metadata_aad(doc_id: str, key_version: int) -> str:
    return f"sdms/v1/metadata/{doc_id}/k{key_version}"


def bundle_aad(user_id: str, kind: str) -> str:
    return f"sdms/v1/key-bundle/{user_id}/{kind}"


# --------------------------------------------------------------------------
# User key pairs
# --------------------------------------------------------------------------
@dataclass
class UserKeys:
    enc_private: bytes    # X25519 (libsodium) - used to unwrap document keys
    enc_public: bytes
    sign_private: bytes   # Ed25519 - used to sign document versions
    sign_public: bytes


def generate_user_keys() -> UserKeys:
    enc_sk = X25519PrivateKey.generate()
    sign_sk = Ed25519PrivateKey.generate()
    return UserKeys(
        enc_private=bytes(enc_sk),
        enc_public=bytes(enc_sk.public_key),
        sign_private=sign_sk.private_bytes(serialization.Encoding.Raw,
                                           serialization.PrivateFormat.Raw,
                                           serialization.NoEncryption()),
        sign_public=sign_sk.public_key().public_bytes(serialization.Encoding.Raw,
                                                      serialization.PublicFormat.Raw),
    )


def pack_private_bundle(keys: UserKeys) -> bytes:
    return json.dumps({"enc": b64e(keys.enc_private), "sign": b64e(keys.sign_private)}).encode()


def unpack_private_bundle(data: bytes) -> tuple[bytes, bytes]:
    obj = json.loads(data)
    return b64d(obj["enc"]), b64d(obj["sign"])


# --------------------------------------------------------------------------
# Wrapping document keys to users (libsodium sealed box)
# --------------------------------------------------------------------------
def wrap_key_for_user(dek: bytes, recipient_enc_public: bytes) -> bytes:
    return SealedBox(X25519PublicKey(recipient_enc_public)).encrypt(dek)


def unwrap_key(wrapped: bytes, enc_private: bytes) -> bytes:
    try:
        return SealedBox(X25519PrivateKey(enc_private)).decrypt(wrapped)
    except CryptoError as exc:
        raise IntegrityError("could not unwrap document key") from exc


# --------------------------------------------------------------------------
# Signatures (Ed25519)
# --------------------------------------------------------------------------
def version_manifest(doc_id: str, version: int, key_version: int, ct_sha256: str) -> bytes:
    """Canonical byte string that a version signature covers."""
    return json.dumps({"scheme": "sdms-version-v1", "doc": doc_id, "version": version,
                       "key_version": key_version, "ciphertext_sha256": ct_sha256},
                      sort_keys=True, separators=(",", ":")).encode()


def sign(sign_private: bytes, message: bytes) -> bytes:
    return Ed25519PrivateKey.from_private_bytes(sign_private).sign(message)


def verify_signature(sign_public: bytes, message: bytes, signature: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(sign_public).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def wipe(buf: bytearray | None) -> None:
    """Best-effort overwrite of key material held in a mutable buffer.
    (CPython may still hold copies elsewhere; see report, section on limitations.)"""
    if buf is None:
        return
    for i in range(len(buf)):
        buf[i] = 0


def random_token() -> str:
    return secrets.token_urlsafe(32)


def new_blob_name() -> str:
    return secrets.token_hex(16) + ".bin"
