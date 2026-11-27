"""
Controlled adversarial demonstration (Part 3 of the brief).

Starts a throw-away SDMS instance on 127.0.0.1, creates test accounts and test
documents, then runs the seven attack scenarios over real HTTP requests and by
manipulating the instance's own files. Nothing outside this temporary instance
is touched.

    python scripts/attack_demo.py                       # prints the transcript
    python scripts/attack_demo.py --out docs/evidence/attack_demo_output.txt
    python scripts/attack_demo.py --keep                # keep the instance directory
"""
from __future__ import annotations

import argparse
import io
import logging
import math
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import threading
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import requests  # noqa: E402
from werkzeug.serving import make_server  # noqa: E402

from sdms import audit, create_app, crypto  # noqa: E402
from sdms.accounts import create_user, unlock_private_keys  # noqa: E402
from sdms.db import Database  # noqa: E402

CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')
PASSWORDS = {"admin": "Orbit-Lantern-42", "alice": "Maple-Harbor-77", "bob": "Copper-Violet-19",
             "charlie": "Quartz-Meadow-63", "mallory": "Ember-Glacier-88"}
SECRET = (b"FAST-NUCES CFD - CONFIDENTIAL\nQ3 salary bands (test data, not real)\n"
          b"Grade 17: PKR 310,000\nGrade 18: PKR 410,000\nGrade 19: PKR 560,000\n")

out_lines: list[str] = []
results: list[tuple[str, bool]] = []


def say(text: str = "") -> None:
    print(text)
    out_lines.append(text)


def header(n: int, title: str, threat: str, asset: str) -> None:
    say()
    say("=" * 78)
    say(f"SCENARIO {n}: {title}")
    say("=" * 78)
    say(f"Threat : {threat}")
    say(f"Asset  : {asset}")
    say("Steps  :")


def step(text: str) -> None:
    say(f"  - {text}")


def outcome(expected: str, actual: str, passed: bool) -> None:
    say(f"Expected: {expected}")
    say(f"Actual  : {actual}")
    say(f"RESULT  : {'PASS - attack blocked/detected' if passed else 'FAIL'}")


class User:
    def __init__(self, base: str, name: str):
        self.base, self.name = base, name
        self.s = requests.Session()
        self.s.trust_env = False          # never route localhost through any proxy
        self.csrf = ""

    def _grab(self, r):
        m = CSRF_RE.search(r.text) if "text/html" in r.headers.get("Content-Type", "") else None
        if m:
            self.csrf = m.group(1)
        return r

    def get(self, path, **kw):
        return self._grab(self.s.get(self.base + path, allow_redirects=False, **kw))

    def post(self, path, data=None, files=None, csrf=True):
        data = dict(data or {})
        if csrf:
            data.setdefault("csrf_token", self.csrf)
        return self._grab(self.s.post(self.base + path, data=data, files=files, allow_redirects=False))

    def login(self, password=None):
        self.get("/login")
        r = self.post("/login", {"username": self.name, "password": password or PASSWORDS[self.name]})
        if r.status_code == 302:
            self.get("/dashboard")
        return r

    def register(self):
        self.get("/register")
        pw = PASSWORDS[self.name]
        return self.post("/register", {"username": self.name, "password": pw, "confirm": pw})

    def upload(self, content: bytes, filename: str, title: str) -> str:
        self.get("/documents/upload")
        r = self.post("/documents/upload", {"title": title}, files={"file": (filename, io.BytesIO(content))})
        return r.headers["Location"].rstrip("/").rsplit("/", 1)[-1]


def entropy(data: bytes) -> float:
    counts = Counter(data)
    return -sum(c / len(data) * math.log2(c / len(data)) for c in counts.values())


def last_audit(db, n=3, **where):
    sql, params = "SELECT seq, actor_name, action, outcome, details FROM audit_log WHERE 1=1", []
    for k, v in where.items():
        sql += f" AND {k} = ?"
        params.append(v)
    rows = db.all(sql + " ORDER BY seq DESC LIMIT ?", params + [n])
    return [f"#{r['seq']} {r['actor_name']} {r['action']} {r['outcome']} {r['details']}" for r in reversed(rows)]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", help="write the transcript to this file")
    parser.add_argument("--keep", action="store_true", help="keep the temporary instance")
    args = parser.parse_args()

    logging.getLogger("werkzeug").setLevel(logging.ERROR)   # keep the transcript readable
    workdir = Path(tempfile.mkdtemp(prefix="sdms-demo-"))
    app = create_app({"DATA_DIR": workdir / "data", "KEY_DIR": workdir / "keys"})
    ext = app.extensions["sdms"]
    server = make_server("127.0.0.1", 0, app, threaded=True)
    base = f"http://127.0.0.1:{server.server_port}"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    db = Database(ext.db_path)

    say("SDMS controlled security test - transcript")
    say(f"Instance : {base}  (temporary, data in {workdir})")
    say(f"KDF      : Argon2id t={crypto.kdf_profile().time_cost} m={crypto.kdf_profile().memory_kib} KiB "
        f"p={crypto.kdf_profile().parallelism}")
    try:
        # ---------------------------------------------------------- setup
        create_user(db, ext.keys, "admin", PASSWORDS["admin"], role="admin")
        users = {n: User(base, n) for n in ("alice", "bob", "charlie", "mallory")}
        for u in users.values():
            assert u.register().status_code == 200
            assert u.login().status_code == 302
        admin = User(base, "admin")
        admin.login()
        alice, bob, charlie, mallory = (users[n] for n in ("alice", "bob", "charlie", "mallory"))
        ids = {r["username"]: r["id"] for r in db.all("SELECT id, username FROM users")}
        doc = alice.upload(SECRET, "q3-salary-bands.txt", "Q3 salary bands")
        alice.get(f"/documents/{doc}")
        alice.post(f"/documents/{doc}/share", {"username": "bob", "role": "viewer"})
        alice.post(f"/documents/{doc}/share", {"username": "charlie", "role": "editor"})
        m_doc = mallory.upload(b"Mallory's shopping list\n", "list.txt", "My list")
        say(f"Setup    : test users admin, alice, bob, charlie, mallory registered.")
        say(f"           alice uploaded 'Q3 salary bands' id={doc}")
        say(f"           shared with bob (viewer) and charlie (editor); mallory has no access.")

        # ---------------------------------------------------------- 1
        header(1, "Unauthorized document access",
               "an authenticated user with no grant tries to read someone else's document",
               "confidentiality of alice's document")
        codes = {}
        for p in ("", "/download", "/preview", "/verify"):
            r = mallory.get(f"/documents/{doc}{p}")
            codes[p or "/ (details)"] = r.status_code
            step(f"mallory GET /documents/<alice-doc>{p or ''} -> HTTP {r.status_code}")
        leaked = SECRET[:20] in r.content
        r_admin = admin.get(f"/documents/{doc}/download")
        step(f"admin (system administrator) GET /documents/<alice-doc>/download -> HTTP {r_admin.status_code}")
        for line in last_audit(db, 5, outcome="denied"):
            say(f"    audit {line}")
        ok = set(codes.values()) == {404} and not leaked and r_admin.status_code == 404
        outcome("404 for every request, no content, each attempt logged as 'denied'; admin also refused",
                f"status codes {sorted(set(codes.values()))}, content leaked={leaked}, admin={r_admin.status_code}", ok)
        results.append(("1 Unauthorized access", ok))

        # ---------------------------------------------------------- 2
        header(2, "Identifier manipulation (IDOR)",
               "a user edits the document id in a URL / form to reach another user's document",
               "alice's document and its sharing settings")
        r = mallory.get(f"/documents/{m_doc}/download")
        step(f"mallory downloads her OWN document /documents/{m_doc}/download -> HTTP {r.status_code}")
        r1 = mallory.get(f"/documents/{doc}/download")
        step(f"mallory swaps in alice's id /documents/{doc}/download -> HTTP {r1.status_code}")
        mallory.get(f"/documents/{m_doc}")
        posts = {}
        for action, data in (("share", {"username": "mallory", "role": "editor"}),
                             ("delete", {"confirm": "yes"}), ("rotate", {})):
            rr = mallory.post(f"/documents/{doc}/{action}", data)
            posts[action] = rr.status_code
            step(f"mallory POST /documents/<alice-doc>/{action} (valid CSRF token) -> HTTP {rr.status_code}")
        probes = {}
        for bogus in ("1", "2", "00000000-0000-4000-8000-000000000000", "..%2f..%2fsdms.db", "x' OR '1'='1"):
            probes[bogus] = mallory.get(f"/documents/{bogus}/download").status_code
        step(f"mallory probes guessed / malformed ids {list(probes)} -> {sorted(set(probes.values()))}")
        still = alice.get(f"/documents/{doc}/download")
        step(f"alice re-downloads her document -> HTTP {still.status_code}, intact={still.content == SECRET}")
        ok = (r.status_code == 200 and r1.status_code == 404 and set(posts.values()) == {404}
              and set(probes.values()) == {404} and still.content == SECRET)
        outcome("own document 200; every manipulated id 404 (same reply as a non-existent id); no change",
                f"own={r.status_code}, swapped={r1.status_code}, POSTs={posts}, probes all 404="
                f"{set(probes.values()) == {404}}, alice copy intact={still.content == SECRET}", ok)
        results.append(("2 Identifier manipulation", ok))

        # ---------------------------------------------------------- 3
        header(3, "Storage exposure",
               "an attacker copies the database file and the blob directory (e.g. stolen backup)",
               "document contents, file names, credentials, keys")
        db_file = ext.db_path
        stolen = workdir / "stolen"
        stolen.mkdir()
        db.execute("PRAGMA wal_checkpoint(FULL)")
        shutil.copy(db_file, stolen / "sdms.db")
        shutil.copytree(app.config["DATA_DIR"] / "blobs", stolen / "blobs")
        step(f"copied sdms.db and {len(list((stolen / 'blobs').iterdir()))} blob files (key directory NOT copied)")
        con = sqlite3.connect(stolen / "sdms.db")
        con.row_factory = sqlite3.Row
        say("  What the attacker CAN read:")
        for r in con.execute("SELECT username, system_role, substr(password_hash,1,30) AS h FROM users"):
            say(f"    users      : {r['username']:<8} role={r['system_role']:<5} hash={r['h']}...")
        for r in con.execute("SELECT d.id, u.username AS owner, d.current_version, d.created_at,"
                             " hex(substr(d.enc_metadata,1,16)) AS m FROM documents d JOIN users u ON u.id=d.owner_id"):
            say(f"    documents  : {r['id']} owner={r['owner']} v{r['current_version']} {r['created_at']}"
                f" enc_metadata={r['m'][:24]}...")
        for r in con.execute("SELECT u.username, p.role FROM permissions p JOIN users u ON u.id=p.user_id"):
            say(f"    permissions: {r['username']} has {r['role']} on a document (sharing graph is visible)")
        raw = (stolen / "sdms.db").read_bytes()
        blob_bytes = b"".join(p.read_bytes() for p in (stolen / "blobs").iterdir())
        first_blob = sorted((stolen / "blobs").iterdir())[0]
        say("  What the attacker CANNOT read:")
        say(f"    blob {first_blob.name[:12]}... first 32 bytes: {first_blob.read_bytes()[:32].hex()}")
        rand_ref = sum(entropy(os.urandom(len(blob_bytes))) for _ in range(20)) / 20
        say(f"    byte entropy: plaintext {entropy(SECRET):.2f} bits/byte -> stored blobs {entropy(blob_bytes):.2f} "
            f"bits/byte (truly random data of the same length: {rand_ref:.2f})")
        hits = {needle.decode(): (needle in raw) or (needle in blob_bytes)
                for needle in (b"salary", b"q3-salary-bands.txt", b"Q3 salary bands", b"PKR 410,000")}
        say(f"    plaintext search in DB + blobs: {hits}")
        row = con.execute("SELECT * FROM users WHERE username='alice'").fetchone()
        guesses = ["password123", "Alice2026!", "Maple-Harbor-77"]  # last one is the real password
        cracked = False
        for g in guesses:
            try:
                unlock_private_keys(row, g, b"\x00" * 32)       # attacker does not have the pepper
                cracked = True
            except crypto.IntegrityError:
                pass
        say(f"    offline guessing of alice's key bundle without the pepper, {len(guesses)} guesses "
            f"(incl. the real password): unlocked={cracked}")
        con.close()
        ok = not any(hits.values()) and not cracked
        outcome("metadata visible (usernames, roles, ids, sizes, times, sharing graph); contents, titles, "
                "file names and private keys not recoverable",
                f"plaintext found={any(hits.values())}, keys unlocked={cracked}", ok)
        say("Limitation: an attacker who ALSO steals the key directory can run Argon2id-rate guessing "
            "against weak passwords; sizes, timestamps and the sharing graph leak regardless.")
        results.append(("3 Storage exposure", ok))

        # ---------------------------------------------------------- 4
        header(4, "Document modification outside the application",
               "an attacker with file-system access alters a stored document",
               "integrity of alice's document")
        ver = db.one("SELECT * FROM document_versions WHERE doc_id = ?", (doc,))
        path = app.config["DATA_DIR"] / "blobs" / ver["blob_name"]
        backup = path.read_bytes()
        data = bytearray(backup)
        data[40] ^= 0x01
        path.write_bytes(bytes(data))
        step(f"flipped 1 bit at offset 40 of blob {ver['blob_name'][:12]}... directly on disk")
        r = bob.get(f"/documents/{doc}/download")
        step(f"bob (authorised viewer) downloads -> HTTP {r.status_code}; plaintext delivered="
             f"{SECRET[:20] in r.content}")
        v = alice.get(f"/documents/{doc}/verify")
        step(f"alice runs Verify integrity -> {'Tampering detected' if 'Tampering detected' in v.text else 'intact'}")
        s = admin.get("/admin/integrity")
        step(f"admin storage scan (no keys) -> {'flags the version' if 'failed verification' in s.text else 'clean'}")
        for line in last_audit(db, 2, action="integrity_failure"):
            say(f"    audit {line}")
        detected_1 = r.status_code == 409 and "Tampering detected" in v.text and "failed verification" in s.text
        # Stronger attacker: also updates the recorded hash in the database.
        db.execute("UPDATE document_versions SET ct_sha256 = ? WHERE doc_id = ?",
                   (crypto.sha256_hex(bytes(data)), doc))
        step("attacker ALSO overwrites ct_sha256 in the database so the hash matches the altered file")
        v2 = alice.get(f"/documents/{doc}/verify")
        sig_fail = "signature invalid" in v2.text
        gcm_fail = "AES-GCM authentication failed" in v2.text
        step(f"verify again -> signature invalid={sig_fail}, AES-GCM tag failed={gcm_fail}")
        path.write_bytes(backup)
        db.execute("UPDATE document_versions SET ct_sha256 = ? WHERE doc_id = ?", (ver["ct_sha256"], doc))
        restored = alice.get(f"/documents/{doc}/download").content == SECRET
        step(f"original bytes and hash restored -> document verifies and downloads again: {restored}")
        ok = detected_1 and sig_fail and gcm_fail and restored
        outcome("download refused (409), verify reports tampering, admin scan flags it, alert logged; "
                "forging the stored hash is caught by the Ed25519 signature and the GCM tag",
                f"blocked={r.status_code == 409}, verify/scan detected={detected_1}, "
                f"hash-forgery detected={sig_fail and gcm_fail}", ok)
        say("Limitation: detection, not prevention - the modified version is lost unless a backup exists.")
        results.append(("4 Document modification", ok))

        # ---------------------------------------------------------- 5
        header(5, "Privilege misuse",
               "users attempt operations beyond their assigned roles",
               "sharing settings, document existence, administrator functions")
        bob.get(f"/documents/{doc}")
        attempts = {}
        for action, d in (("share", {"username": "mallory", "role": "editor"}),
                          ("revoke", {"user_id": ids["charlie"]}),
                          ("delete", {"confirm": "yes"}), ("rotate", {})):
            attempts[f"viewer bob -> {action}"] = bob.post(f"/documents/{doc}/{action}", d).status_code
        attempts["viewer bob -> upload version"] = bob.post(
            f"/documents/{doc}/versions", files={"file": ("x.txt", io.BytesIO(b"overwrite"))}).status_code
        charlie.get(f"/documents/{doc}")
        attempts["editor charlie -> share"] = charlie.post(f"/documents/{doc}/share",
                                                          {"username": "mallory", "role": "viewer"}).status_code
        attempts["editor charlie -> delete"] = charlie.post(f"/documents/{doc}/delete", {"confirm": "yes"}).status_code
        attempts["user bob -> /admin/users"] = bob.get("/admin/users").status_code
        attempts["user bob -> make himself admin"] = bob.post(f"/admin/users/{ids['bob']}/role",
                                                             {"role": "admin"}).status_code
        for k, v in attempts.items():
            step(f"{k:<34} -> HTTP {v}")
        legit = charlie.post(f"/documents/{doc}/versions",
                             files={"file": ("q3-salary-bands.txt", io.BytesIO(SECRET + b"Grade 20: PKR 700,000\n"))})
        step(f"{'editor charlie -> upload version':<34} -> HTTP {legit.status_code} (allowed for editors)")
        still_user = db.one("SELECT system_role FROM users WHERE username='bob'")["system_role"]
        ok = set(attempts.values()) == {403} and legit.status_code == 302 and still_user == "user"
        outcome("every out-of-role request refused with 403 and logged; only the permitted operation succeeds",
                f"refused={sum(v == 403 for v in attempts.values())}/{len(attempts)}, bob role still "
                f"'{still_user}', editor upload={legit.status_code}", ok)
        results.append(("5 Privilege misuse", ok))

        # ---------------------------------------------------------- 6
        header(6, "Access after permission revocation",
               "a previously authorised user keeps using the document after the owner revokes access",
               "confidentiality of alice's document after revocation")
        r = bob.get(f"/documents/{doc}/download")
        step(f"bob downloads while authorised -> HTTP {r.status_code} (he now holds a local copy)")
        bob_row = db.one("SELECT * FROM users WHERE username='bob'")
        bob_sk, _ = unlock_private_keys(bob_row, PASSWORDS["bob"], ext.keys.pepper)
        wrapped = db.one("SELECT wrapped_dek FROM document_keys WHERE doc_id=? AND user_id=?",
                         (doc, ids["bob"]))["wrapped_dek"]
        stolen_dek = crypto.unwrap_key(wrapped, bob_sk)
        step("malicious bob also extracts and keeps the document key (DEK) from his wrapped copy")
        kv_before = db.one("SELECT key_version FROM documents WHERE id=?", (doc,))["key_version"]
        alice.get(f"/documents/{doc}")
        alice.post(f"/documents/{doc}/revoke", {"user_id": ids["bob"]})
        kv_after = db.one("SELECT key_version FROM documents WHERE id=?", (doc,))["key_version"]
        step(f"alice revokes bob -> key generation {kv_before} -> {kv_after}; all versions re-encrypted")
        after = {p or "/": bob.get(f"/documents/{doc}{p}").status_code for p in ("", "/download", "/preview")}
        step(f"bob, same still-open session, retries {list(after)} -> {sorted(set(after.values()))}")
        ver = db.one("SELECT * FROM document_versions WHERE doc_id=? AND version=1", (doc,))
        blob = (app.config["DATA_DIR"] / "blobs" / ver["blob_name"]).read_bytes()
        try:
            crypto.aead_decrypt(stolen_dek, blob, crypto.content_aad(doc, 1, kv_after))
            stale_key_works = True
        except crypto.IntegrityError:
            stale_key_works = False
        step(f"bob tries his kept DEK on the newly stored ciphertext -> decrypts={stale_key_works}")
        for line in last_audit(db, 1, action="key_rotation") + last_audit(db, 1, outcome="denied"):
            say(f"    audit {line}")
        alerted = "Access attempt after permission was revoked" in admin.get("/admin/alerts").text
        step(f"admin 'Suspicious activity' view flags the attempt -> {alerted}")
        ok = set(after.values()) == {404} and kv_after == kv_before + 1 and not stale_key_works and alerted
        outcome("immediate 404 even in an existing session; document re-keyed so a retained key is useless; "
                "attempt logged with reason 'revoked' and raised as an alert",
                f"refused={set(after.values()) == {404}}, re-keyed={kv_after > kv_before}, "
                f"old key works={stale_key_works}, alert={alerted}", ok)
        say("Limitation: the plaintext bob downloaded before revocation stays with him; no system can "
            "recall it (would need DRM / watermarking / view-only access).")
        results.append(("6 Permission revocation", ok))

        # ---------------------------------------------------------- 7
        header(7, "Audit tampering",
               "someone tries to change or remove audit records to hide activity",
               "integrity and completeness of the audit trail")
        con = sqlite3.connect(ext.db_path)
        target = con.execute("SELECT seq FROM audit_log WHERE action='revoke' ORDER BY seq DESC LIMIT 1").fetchone()[0]
        try:
            con.execute("UPDATE audit_log SET actor_name='bob' WHERE seq=?", (target,))
            con.commit()
            trig = "UPDATE succeeded"
        except sqlite3.DatabaseError as exc:
            trig = f"rejected: {exc}"
        step(f"UPDATE audit_log SET actor_name='bob' WHERE seq={target} -> {trig}")
        try:
            con.execute("DELETE FROM audit_log WHERE seq=?", (target,))
            con.commit()
            trig_d = "DELETE succeeded"
        except sqlite3.DatabaseError as exc:
            trig_d = f"rejected: {exc}"
        step(f"DELETE FROM audit_log WHERE seq={target} -> {trig_d}")
        con.execute("DROP TRIGGER audit_log_no_update")
        con.execute("DROP TRIGGER audit_log_no_delete")
        con.execute("UPDATE audit_log SET actor_name='bob' WHERE seq=?", (target,))
        con.commit()
        step(f"attacker with raw DB access drops both triggers and rewrites record #{target}")
        rep1 = audit.verify_chain(db, ext.keys)
        step(f"chain verification -> ok={rep1['ok']}: " + "; ".join(f"#{p['seq']} {p['issue']}" for p in rep1["problems"]))
        mid = target - 3
        con.execute("DELETE FROM audit_log WHERE seq=?", (mid,))
        con.commit()
        rep2 = audit.verify_chain(db, ext.keys)
        step(f"attacker deletes record #{mid} -> " + "; ".join(f"#{p['seq']} {p['issue']}" for p in rep2["problems"]
                                                             if p["seq"] in (mid, mid + 1)))
        head = con.execute("SELECT MAX(seq) FROM audit_log").fetchone()[0]
        con.execute("DELETE FROM audit_log WHERE seq > ?", (head - 2,))
        con.commit()
        rep3 = audit.verify_chain(db, ext.keys)
        trunc = [p["issue"] for p in rep3["problems"] if "truncation" in p["issue"]]
        step(f"attacker deletes the two newest records -> {trunc[0] if trunc else 'not detected'}")
        con.close()
        page = admin.get("/admin/audit/verify")
        step(f"admin opens 'Verify audit chain' -> {'Audit trail TAMPERED' if 'TAMPERED' in page.text else 'intact'}")
        ok = ("rejected" in trig and "rejected" in trig_d and not rep1["ok"] and
              any("gap" in p["issue"] for p in rep2["problems"]) and bool(trunc) and "TAMPERED" in page.text)
        outcome("direct UPDATE/DELETE rejected by triggers; after bypassing them, edits, deletions and "
                "truncation are each detected by the HMAC chain and the external anchor",
                f"triggers blocked={'rejected' in trig}, edit detected={not rep1['ok']}, "
                f"deletion detected={any('gap' in p['issue'] for p in rep2['problems'])}, truncation detected={bool(trunc)}", ok)
        say("Limitation: tamper-EVIDENT, not tamper-proof. Someone holding the audit HMAC key and the anchor "
            "could rebuild the chain; production would stream records to a separate WORM/SIEM store.")
        results.append(("7 Audit tampering", ok))

        say()
        say("=" * 78)
        say("SUMMARY")
        for name, passed in results:
            say(f"  {'PASS' if passed else 'FAIL'}  {name}")
        say("=" * 78)
    finally:
        server.shutdown()
        db.close()
        if args.out:
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            Path(args.out).write_text("\n".join(out_lines) + "\n")
        if not args.keep:
            shutil.rmtree(workdir, ignore_errors=True)
    return 0 if results and all(p for _, p in results) else 1


if __name__ == "__main__":
    sys.exit(main())
