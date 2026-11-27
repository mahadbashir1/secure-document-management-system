"""
Populate a local SDMS instance with test accounts and the fictional documents
in sample_data/, so the application can be demonstrated immediately.

    python scripts/seed_demo.py           # refuses if users already exist
    python scripts/seed_demo.py --reset   # wipes ./data and ./keys first

All passwords below are TEST credentials for a local demo only.
"""
from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sdms import create_app, documents  # noqa: E402
from sdms.accounts import create_user, unlock_private_keys  # noqa: E402
from sdms.db import Database  # noqa: E402
from sdms.sessions import Session  # noqa: E402

DEMO_USERS = [
    ("admin", "Orbit-Lantern-42", "admin"),
    ("alice", "Maple-Harbor-77", "user"),
    ("bob", "Copper-Violet-19", "user"),
    ("charlie", "Quartz-Meadow-63", "user"),
    ("mallory", "Ember-Glacier-88", "user"),
]

# (owner, file, title, description, [(recipient, role, expires_days)])
DEMO_DOCS = [
    ("alice", "q3-salary-bands.txt", "Q3 salary bands", "HR leadership only",
     [("bob", "viewer", None), ("charlie", "editor", 30)]),
    ("alice", "board-meeting-minutes.txt", "Finance committee minutes - Nov", "", [("charlie", "viewer", 7)]),
    ("bob", "project-proposal.md", "Research data vault proposal", "Draft for review", [("alice", "editor", None)]),
    ("charlie", "vendor-contracts.csv", "Vendor contracts 2027", "", []),
]

MIME = {".txt": "text/plain", ".md": "text/markdown", ".csv": "text/csv"}


def seed(app, verbose: bool = True) -> dict:
    """Create the demo users and documents in the given app instance.
    Returns {title: doc_id}."""
    ext = app.extensions["sdms"]
    db = Database(ext.db_path)

    doc_ids = {}
    for name, pw, role in DEMO_USERS:
        create_user(db, ext.keys, name, pw, role=role, ip="127.0.0.1", ua="seed_demo.py")

    def session_for(name):
        row = db.one("SELECT * FROM users WHERE username = ?", (name,))
        pw = dict((n, p) for n, p, _ in DEMO_USERS)[name]
        enc, sign = unlock_private_keys(row, pw, ext.keys.pepper)
        return row, Session(row["id"], name, "seed", bytearray(enc), bytearray(sign))

    class Ctx:
        def __init__(self, doc, role):
            self.doc, self.role = doc, role

    for owner, fname, title, desc, grants in DEMO_DOCS:
        user, sess = session_for(owner)
        data = (ROOT / "sample_data" / fname).read_bytes()
        doc_id = documents.create_document(db, ext.keys, ext.blobs, user, sess, data, fname,
                                           MIME.get(Path(fname).suffix, "application/octet-stream"),
                                           title=title, description=desc, ip="127.0.0.1", ua="seed_demo.py")
        for recipient, role, days in grants:
            doc = db.one("SELECT * FROM documents WHERE id = ?", (doc_id,))
            documents.share(db, ext.keys, Ctx(doc, "owner"), user, sess, recipient, role, days,
                            ip="127.0.0.1", ua="seed_demo.py")
        doc_ids[title] = doc_id
        if verbose:
            print(f"  {owner:<8} uploaded {title!r:<40} shared with {[g[0] for g in grants] or 'nobody'}")
    db.close()
    return doc_ids


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--reset", action="store_true", help="delete ./data and ./keys before seeding")
    args = parser.parse_args()
    if args.reset:
        for d in ("data", "keys"):
            shutil.rmtree(ROOT / d, ignore_errors=True)

    app = create_app()
    db = Database(app.extensions["sdms"].db_path)
    existing = db.one("SELECT COUNT(*) AS n FROM users")["n"]
    db.close()
    if existing:
        print("Users already exist. Run with --reset to start from a clean demo instance.")
        return 1
    seed(app)
    print("\nDemo accounts (TEST CREDENTIALS ONLY):")
    for name, pw, role in DEMO_USERS:
        print(f"  {name:<8} {pw:<18} {role}")
    print("\nStart the server with:  python run.py   then open http://127.0.0.1:5000")
    return 0


if __name__ == "__main__":
    sys.exit(main())
