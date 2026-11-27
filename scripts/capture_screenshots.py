"""
Reproduce the demonstration screenshots in docs/screenshots/.

Starts a temporary seeded instance, drives it with headless Chrome via
Playwright, performs the controlled attacks, and saves each screen with a
strip showing the exact URL that was requested.

    pip install playwright pillow
    python scripts/capture_screenshots.py [--chrome /path/to/chrome]
"""
from __future__ import annotations

import argparse
import html
import logging
import shutil
import sqlite3
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from PIL import Image, ImageDraw, ImageFont  # noqa: E402
from playwright.sync_api import sync_playwright  # noqa: E402
from werkzeug.serving import make_server  # noqa: E402

from sdms import create_app  # noqa: E402
from seed_demo import DEMO_USERS, seed  # noqa: E402

OUT = ROOT / "docs" / "screenshots"
PW = {n: p for n, p, _ in DEMO_USERS}
SCALE = 1.5
FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"


def add_url_bar(png: Path, url: str, label: str) -> None:
    img = Image.open(png).convert("RGB")
    bar_h = int(46 * SCALE)
    out = Image.new("RGB", (img.width, img.height + bar_h), (232, 235, 241))
    out.paste(img, (0, bar_h))
    d = ImageDraw.Draw(out)
    try:
        font = ImageFont.truetype(FONT, int(14 * SCALE))
        small = ImageFont.truetype(FONT, int(12 * SCALE))
    except OSError:
        font = small = ImageFont.load_default()
    pad = int(10 * SCALE)
    for i, c in enumerate([(237, 106, 94), (245, 191, 79), (98, 197, 84)]):
        cx = pad + i * int(18 * SCALE) + int(6 * SCALE)
        d.ellipse([cx - 6 * SCALE, bar_h / 2 - 6 * SCALE, cx + 6 * SCALE, bar_h / 2 + 6 * SCALE], fill=c)
    x0 = pad + int(70 * SCALE)
    d.rounded_rectangle([x0, int(8 * SCALE), img.width - int(290 * SCALE), bar_h - int(8 * SCALE)],
                        radius=int(8 * SCALE), fill=(255, 255, 255), outline=(205, 210, 220))
    d.text((x0 + pad, bar_h / 2), url, fill=(40, 48, 60), font=font, anchor="lm")
    d.text((img.width - pad, bar_h / 2), label, fill=(90, 98, 112), font=small, anchor="rm")
    out.save(png, optimize=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--chrome", default="/usr/bin/google-chrome")
    args = parser.parse_args()
    logging.getLogger("werkzeug").setLevel(logging.ERROR)

    work = Path(tempfile.mkdtemp(prefix="sdms-shots-"))
    app = create_app({"DATA_DIR": work / "data", "KEY_DIR": work / "keys"})
    ids = seed(app, verbose=False)
    salary, minutes = ids["Q3 salary bands"], ids["Finance committee minutes - Nov"]
    try:
        server = make_server("127.0.0.1", 5000, app, threaded=True)
    except OSError:
        server = make_server("127.0.0.1", 0, app, threaded=True)
    base = f"http://127.0.0.1:{server.server_port}"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    OUT.mkdir(parents=True, exist_ok=True)
    db_path = app.extensions["sdms"].db_path

    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=args.chrome, args=["--no-sandbox"])

        def context():
            return browser.new_context(viewport={"width": 1280, "height": 800}, device_scale_factor=SCALE)

        def shot(page, name, who):
            path = OUT / f"{name}.png"
            page.screenshot(path=str(path), full_page=True)
            add_url_bar(path, page.url, f"signed in as: {who}")
            print("saved", path.name)

        def login(page, user):
            page.goto(base + "/login")
            page.fill("#username", user)
            page.fill("#password", PW[user])
            page.click("button[type=submit]")
            page.wait_for_load_state()

        def forge_post(page, path, fields):
            """Submit a POST the UI does not offer (attacker crafting a request)."""
            page.evaluate("""([path, fields]) => {
                const f = document.createElement('form'); f.method = 'post'; f.action = path;
                const token = document.querySelector('input[name=csrf_token]').value;
                fields.csrf_token = token;
                for (const [k, v] of Object.entries(fields)) {
                    const i = document.createElement('input'); i.type = 'hidden'; i.name = k; i.value = v; f.appendChild(i);
                }
                document.body.appendChild(f); f.submit(); }""", [path, fields])
            page.wait_for_load_state()

        anon = context().new_page()
        anon.goto(base + "/login")
        shot(anon, "01_login", "nobody")
        anon.goto(base + "/register")
        anon.fill("#username", "dana")
        anon.fill("#password", "Lilac-Summit-31")
        anon.fill("#confirm", "Lilac-Summit-31")
        anon.click("button[type=submit]")
        anon.wait_for_load_state()
        shot(anon, "02_register_recovery_code", "nobody (new account dana)")

        alice = context().new_page()
        login(alice, "alice")
        shot(alice, "03_dashboard_alice", "alice")
        alice.goto(base + "/documents/upload")
        shot(alice, "04_upload", "alice")
        alice.goto(f"{base}/documents/{salary}")
        shot(alice, "05_document_owner_view", "alice (owner)")
        alice.goto(f"{base}/documents/{salary}/preview")
        shot(alice, "06_preview_decrypted", "alice (owner)")
        alice.goto(f"{base}/documents/{salary}/verify")
        shot(alice, "07_verify_intact", "alice (owner)")
        alice.goto(base + "/account")
        shot(alice, "08_account_keys", "alice")

        bob = context().new_page()
        login(bob, "bob")
        shot(bob, "09_dashboard_bob_shared", "bob")
        bob.goto(f"{base}/documents/{salary}")
        shot(bob, "10_document_viewer_view", "bob (viewer)")

        mallory = context().new_page()
        login(mallory, "mallory")
        mallory.goto(f"{base}/documents/{salary}")
        shot(mallory, "11_s1_unauthorized_access", "mallory (no grant)")
        mallory.goto(f"{base}/documents/{salary}/download")
        shot(mallory, "12_s2_identifier_manipulation", "mallory (no grant)")

        # Scenario 5: viewer crafts a delete request; ordinary user opens the admin console.
        forge_post(bob, f"/documents/{salary}/delete", {"confirm": "yes"})
        shot(bob, "13_s5_viewer_forged_delete_403", "bob (viewer)")
        mallory.goto(base + "/admin/users")
        shot(mallory, "14_s5_user_opens_admin_403", "mallory (user)")

        # Scenario 6: owner revokes bob; bob retries in his open session.
        alice.goto(f"{base}/documents/{salary}")
        alice.locator("tr", has_text="bob").locator("button", has_text="Revoke").click()
        alice.wait_for_load_state()
        shot(alice, "15_s6_owner_revokes_bob", "alice (owner)")
        bob.goto(f"{base}/documents/{salary}")
        shot(bob, "16_s6_bob_after_revocation", "bob (revoked)")

        # Scenario 4: flip one bit of a stored ciphertext on disk.
        con = sqlite3.connect(db_path)
        blob = con.execute("SELECT blob_name FROM document_versions WHERE doc_id=?", (minutes,)).fetchone()[0]
        con.close()
        bpath = work / "data" / "blobs" / blob
        data = bytearray(bpath.read_bytes())
        data[40] ^= 0x01
        bpath.write_bytes(bytes(data))
        alice.goto(f"{base}/documents/{minutes}/download")
        shot(alice, "17_s4_tampered_download_blocked", "alice (owner)")
        alice.goto(f"{base}/documents/{minutes}/verify")
        shot(alice, "18_s4_verify_tampered", "alice (owner)")

        admin = context().new_page()
        login(admin, "admin")
        admin.goto(base + "/admin/integrity")
        shot(admin, "19_s4_admin_integrity_scan", "admin")
        admin.goto(base + "/admin/users")
        shot(admin, "20_admin_users", "admin")
        admin.goto(f"{base}/documents/{salary}")
        shot(admin, "21_admin_cannot_read_documents", "admin")
        admin.goto(base + "/admin/alerts")
        shot(admin, "22_admin_suspicious_activity", "admin")
        admin.goto(base + "/admin/audit")
        shot(admin, "23_admin_audit_log", "admin")
        admin.goto(base + "/admin/audit/verify")
        shot(admin, "24_audit_chain_intact", "admin")

        # Scenario 7: bypass the triggers and rewrite an audit record.
        con = sqlite3.connect(db_path)
        try:
            con.execute("UPDATE audit_log SET actor_name='bob' WHERE action='revoke'")
            trigger = "UPDATE succeeded"
        except sqlite3.DatabaseError as exc:
            trigger = str(exc)
        con.execute("DROP TRIGGER audit_log_no_update")
        seq = con.execute("SELECT seq FROM audit_log WHERE action='revoke' ORDER BY seq DESC LIMIT 1").fetchone()[0]
        con.execute("UPDATE audit_log SET actor_name='bob', details='{}' WHERE seq=?", (seq,))
        con.commit()
        con.close()
        admin.goto(base + "/admin/audit/verify")
        shot(admin, "25_s7_audit_tampering_detected", "admin")

        # Terminal-style renders of the scripted evidence.
        term = browser.new_context(viewport={"width": 1280, "height": 120}, device_scale_factor=SCALE).new_page()
        transcript = (ROOT / "docs" / "evidence" / "attack_demo_output.txt").read_text()
        blocks = {
            "26_s3_storage_exposure_terminal": transcript.split("SCENARIO 3:")[1].split("=" * 78 + "\nSCENARIO 4")[0],
            "27_attack_demo_summary_terminal": transcript.split("SUMMARY")[1],
        }
        trig_text = f"$ sqlite3 data/sdms.db \"UPDATE audit_log SET actor_name='bob' WHERE action='revoke'\"\n{trigger}\n"
        blocks["28_s7_trigger_blocks_update_terminal"] = trig_text
        for name, text in blocks.items():
            prefix = {"26_s3_storage_exposure_terminal": "$ python scripts/attack_demo.py   # scenario 3\nSCENARIO 3:",
                      "27_attack_demo_summary_terminal": "$ python scripts/attack_demo.py   # summary\nSUMMARY"}.get(name, "")
            term.set_content(
                "<html><body style='margin:0;background:#0f1724'>"
                "<pre style='margin:0;padding:22px 26px;color:#d7e3f4;font:13px/1.5 DejaVu Sans Mono,monospace;"
                f"white-space:pre-wrap'>{html.escape(prefix + text.rstrip())}</pre></body></html>")
            path = OUT / f"{name}.png"
            term.screenshot(path=str(path), full_page=True)
            print("saved", path.name)
        browser.close()

    server.shutdown()
    shutil.rmtree(work, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
