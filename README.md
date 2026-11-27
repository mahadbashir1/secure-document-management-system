# SDMS — Secure Document Management System

CS3002 Information Security · Semester Project · FAST-NUCES Chiniot–Faisalabad

| Member | Roll number |
|---|---|
| Mahad | 23F3011 |
| Taha | 23F3040 |
| Haseeb | 23F3096 |

A web application for storing, sharing and auditing confidential documents. The focus is
not the feature count but a design that can be defended: every document is encrypted
under its own key, access is enforced by the server *and* by cryptography, tampering
with stored files or audit records is detected, and administrators cannot read
documents they were not given.

![Owner view of a document](docs/screenshots/05_document_owner_view.png)

## Security design in one page

| Concern | What SDMS does |
|---|---|
| Passwords | Argon2id (RFC 9106 parameters: t=3, m=64 MiB, p=4), length + blocklist policy (NIST SP 800-63B), account lockout after 5 failures, generic error messages, timing-equalised unknown-user path |
| Document confidentiality | One random 256-bit key (DEK) per document. Content **and** title / file name / type are encrypted with AES-256-GCM. Ciphertext lives in a separate blob store under random file names |
| Key management | Each user has an X25519 key pair (encryption) and an Ed25519 key pair (signing). Private keys are stored only encrypted under a key derived from the password (Argon2id → HKDF with a server-side pepper). The DEK is wrapped to each authorised user's public key with libsodium's sealed box. A one-time 160-bit recovery code holds a second encrypted copy of the private keys |
| Access control | Discretionary model with per-document roles **owner / editor / viewer**; system roles **admin / user** grant no document access. One policy decision point (`access.authorize`) is called by every document route; non-owners get the same 404 for "not yours" and "does not exist" |
| Sharing & revocation | Sharing wraps the DEK for the recipient. Revocation deletes the grant and the recipient's wrapped key, **re-encrypts every version under a new DEK** and re-wraps it only for remaining users. Optional expiry; expired grants are purged on access and the owner's next sign-in re-keys |
| Integrity | AES-GCM tag (AAD binds ciphertext to document, version and key generation) + SHA-256 of the stored ciphertext + Ed25519 signature by the uploader over the version manifest + signer key pinned to the audit trail. Tampered versions are never decrypted or served |
| Audit | Append-only table (SQLite triggers) where every record is HMAC-SHA256-chained with a key kept outside the database, plus an external head anchor to detect truncation. Passwords, keys and contents are never logged. Rule-based suspicious-activity view for investigators |
| Web | Server-side sessions (random 256-bit token, HttpOnly, SameSite=Strict, idle 15 min / absolute 8 h), CSRF tokens on every POST, strict CSP, `nosniff`, `X-Frame-Options: DENY`, `no-store`, downloads forced to `attachment`, no plaintext temp files |

The full analysis — alternatives, threat model, design decision records and test
evidence — is in the project report: [`docs/report/23F3011_23F3040_23F3096_IS_Project.docx`](docs/report/23F3011_23F3040_23F3096_IS_Project.docx).

## Running it

Requires Python 3.10+.

```bash
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python scripts/seed_demo.py --reset  # optional: demo users + fictional documents
python run.py                        # http://127.0.0.1:5000
```

Without the seed script, register at `/register` and create an administrator with
`python manage.py create-admin <username>`.

### Demo accounts (created by `seed_demo.py` — test credentials only)

| User | Password | Role | Notes |
|---|---|---|---|
| admin | `Orbit-Lantern-42` | admin | manages users and audit; cannot read documents |
| alice | `Maple-Harbor-77` | user | owns "Q3 salary bands" (shared with bob as viewer, charlie as editor) |
| bob | `Copper-Violet-19` | user | owns a proposal shared with alice |
| charlie | `Quartz-Meadow-63` | user | editor on alice's salary document |
| mallory | `Ember-Glacier-88` | user | no grants — use her for attack demos |

All sample documents in `sample_data/` are fictional.

### Configuration

| Variable | Default | Purpose |
|---|---|---|
| `SDMS_DATA_DIR` | `./data` | database and blob store |
| `SDMS_KEY_DIR` | `./keys` | pepper, audit HMAC key, audit anchor — **keep on a different volume / secret store** |
| `SDMS_PEPPER`, `SDMS_AUDIT_KEY` | – | base64 keys from a secret manager instead of the key directory |
| `SDMS_SECURE_COOKIES` | `0` | set to `1` behind HTTPS (adds `Secure` cookies and HSTS); `python run.py --tls` does this with an ad-hoc certificate |
| `SDMS_IDLE_TIMEOUT` | `900` | session idle timeout in seconds |

`data/` and `keys/` are created on first run and are git-ignored.

## Testing and the attack demonstration

```bash
python -m pytest -q                       # 32 tests, incl. all 7 attack scenarios
python scripts/attack_demo.py             # live HTTP demo of the 7 scenarios on a throw-away instance
python manage.py verify-audit             # recompute the audit HMAC chain
python manage.py integrity-scan           # hash + signature check of every stored version
python scripts/capture_screenshots.py     # regenerate docs/screenshots (needs playwright + Chrome)
```

The attack demo only touches a temporary instance it creates itself. Its transcript is in
[`docs/evidence/attack_demo_output.txt`](docs/evidence/attack_demo_output.txt) and the
pytest output in [`docs/evidence/pytest_output.txt`](docs/evidence/pytest_output.txt).

| # | Scenario | Result |
|---|---|---|
| 1 | Unauthorized document access | 404, logged as `denied / no_permission`; admin also refused |
| 2 | Identifier manipulation | every swapped / guessed / malformed id → identical 404; no state change |
| 3 | Storage exposure | DB + blobs reveal usernames, roles, ids, sizes, times, sharing graph — not contents, titles, file names or keys |
| 4 | Document modification | download refused (409), verify and admin scan report tampering; forging the stored hash fails the signature and GCM tag |
| 5 | Privilege misuse | 9/9 out-of-role requests refused with 403 and logged |
| 6 | Revocation | immediate 404 in an open session; document re-keyed so a retained key is useless; alert raised |
| 7 | Audit tampering | UPDATE/DELETE blocked by triggers; after bypass, edits, deletions and truncation detected |

## Editing the diagrams

Every diagram in the report has an editable Graphviz source next to its PNG in
`docs/diagrams/` (`architecture`, `trust_boundaries`, `key_hierarchy`, `er_diagram`,
`upload_flow`, `revocation_flow`). Edit the `.dot` text file, then re-render:

```bash
dot -Tpng -Gdpi=170 docs/diagrams/architecture.dot -o docs/diagrams/architecture.png
```

Graphviz is available from graphviz.org (or `apt install graphviz` / `brew install graphviz`);
the `.dot` files can also be pasted into any online Graphviz viewer for a live preview.

## Project layout

```
sdms/                 application package
  crypto.py           all cryptographic operations (library wrappers only)
  access.py           authorization policy (single decision point)
  documents.py        upload, versions, sharing, revocation, key rotation, deletion, verification
  accounts.py         registration, password change, recovery
  audit.py            HMAC-chained audit log, chain verification, alert rules
  sessions.py         server-side session store
  storage.py          encrypted blob store
  keystore.py         server secrets and audit anchor
  *_routes.py         Flask blueprints (auth, documents, admin)
  schema.sql          database schema with append-only triggers
scripts/              seed_demo.py, attack_demo.py, capture_screenshots.py
tests/                pytest suite (test_scenarios.py = Part 3 scenarios)
docs/diagrams/        architecture, trust boundaries, key hierarchy, ER, flows (Graphviz sources + PNG)
docs/screenshots/     demonstration screenshots
docs/evidence/        test and attack-demo transcripts
sample_data/          fictional test documents
```

## Known limitations

* The server sees plaintext while handling a request; a compromised running server can read
  documents of signed-in users (client-side end-to-end encryption was considered and rejected
  for this prototype — see the report).
* Sessions live in one process's memory (single-process deployment; restart signs everyone out).
* Metadata such as sizes, timestamps and who-shares-with-whom is visible to anyone holding the database.
* A revoked user keeps any copy downloaded before revocation.
* The audit trail is tamper-evident, not tamper-proof: someone holding both the audit key and the
  anchor could rebuild it. Production would stream records to WORM storage / a SIEM.
* User key-pair rotation is not implemented (document-key rotation is).

## Libraries and acknowledgements

* [Flask](https://flask.palletsprojects.com/) and Werkzeug — web framework (BSD-3-Clause)
* [pyca/cryptography](https://cryptography.io/) — AES-GCM, Ed25519, HKDF (Apache-2.0 / BSD)
* [PyNaCl](https://pynacl.readthedocs.io/) / libsodium — sealed boxes (Apache-2.0 / ISC)
* [argon2-cffi](https://argon2-cffi.readthedocs.io/) — Argon2id (MIT)
* [pytest](https://pytest.org/), [requests](https://requests.readthedocs.io/), [Playwright](https://playwright.dev/python/), Graphviz — testing, demo and documentation tooling

No cryptographic algorithm is implemented in this repository; `sdms/crypto.py` only selects
parameters and calls the libraries above.
