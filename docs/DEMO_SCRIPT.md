# Live demonstration script (about 10 minutes)

Preparation: `python scripts/seed_demo.py --reset && python run.py`, then open three
browser profiles (or one normal + two private windows) for **alice**, **bob** and **admin**.
Passwords are in the README.

## 1. Normal use (2 min)
1. alice → Documents: titles are decrypted for her; mention the server stores them encrypted.
2. Open "Q3 salary bands" → show role badge, versions, sharing panel (bob viewer, charlie editor).
3. Preview → then **Verify integrity**: five green checks (blob, SHA-256, Ed25519, key pinned, GCM).
4. Upload any small file → explain the six upload steps listed on the upload page.

## 2. Attacks (6 min)
| Scenario | What to do | What to point out |
|---|---|---|
| 1 Unauthorized access | sign in as **mallory**, paste alice's document URL | 404 "not found or no access"; same reply as a random id |
| 2 IDOR | as mallory, change the id in `/documents/<id>/download` to `1`, a random UUID, `../sdms.db` | always 404, nothing leaks |
| 5 Privilege misuse | as **bob** (viewer) open the doc: no owner controls. Then explain the forged POST (screenshot 13) or run `python scripts/attack_demo.py` | server returns 403 — hiding buttons is not the control |
| 6 Revocation | alice → Revoke bob. bob refreshes in his open session | 404 immediately; key generation 1 → 2; admin → Suspicious activity shows "Access attempt after permission was revoked" |
| 4 Modification | in a terminal flip a byte: `python -c "import pathlib;p=sorted(pathlib.Path('data/blobs').glob('*.bin'))[0];b=bytearray(p.read_bytes());b[40]^=1;p.write_bytes(b)"` then admin → Storage integrity scan | the scan flags it without any key; owner's download returns 409 |
| 3 Storage exposure | `sqlite3 data/sdms.db "select username,system_role from users; select hex(enc_metadata) from documents limit 1;"` and `xxd data/blobs/*.bin | head` | metadata visible, content/titles not; pepper is not in the DB |
| 7 Audit tampering | `sqlite3 data/sdms.db "update audit_log set actor_name='x' where seq=5"` → rejected by trigger. Then `drop trigger audit_log_no_update;` and repeat → admin → Verify audit chain | "record content altered: HMAC mismatch" at #5 |

## 3. Close (2 min)
* `python -m pytest -q` → 32 passed.
* Admin cannot read documents (open alice's URL as admin → 404).
* Limitations: server sees plaintext at runtime; downloaded copies cannot be recalled; metadata leakage.
