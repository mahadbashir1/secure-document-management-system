"""Administrative command line.

    python manage.py create-admin <username>   # prompts for a password
    python manage.py verify-audit              # recompute the audit HMAC chain
    python manage.py integrity-scan            # hash + signature check of every stored version
"""
import argparse
import getpass
import sys

from sdms import audit, create_app, documents
from sdms.accounts import AccountError, create_user
from sdms.db import Database


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("create-admin")
    p.add_argument("username")
    sub.add_parser("verify-audit")
    sub.add_parser("integrity-scan")
    args = parser.parse_args()

    app = create_app()
    ext = app.extensions["sdms"]
    db = Database(ext.db_path)
    try:
        if args.cmd == "create-admin":
            pw = getpass.getpass("Password: ")
            if pw != getpass.getpass("Confirm:  "):
                print("Passwords do not match.")
                return 1
            try:
                _uid, code = create_user(db, ext.keys, args.username, pw, role="admin")
            except AccountError as exc:
                print(f"Error: {exc}")
                return 1
            print(f"Administrator '{args.username}' created.")
            print(f"Recovery code (store offline, shown once): {code}")
        elif args.cmd == "verify-audit":
            report = audit.verify_chain(db, ext.keys)
            print(f"records={report['records']} head=#{report['head_seq']} anchor={report['anchor']}")
            for prob in report["problems"]:
                print(f"  #{prob['seq']}: {prob['issue']}")
            print("RESULT:", "INTACT" if report["ok"] else "TAMPERED")
            return 0 if report["ok"] else 2
        elif args.cmd == "integrity-scan":
            results = documents.integrity_scan(db, ext.blobs)
            bad = [r for r in results if not r["ok"]]
            for r in results:
                status = "OK " if r["ok"] else "BAD"
                print(f"  [{status}] {r['doc_id']} v{r['version']} owner={r['owner']} "
                      f"{'; '.join(r['issues'])}")
            print(f"RESULT: {len(results) - len(bad)}/{len(results)} versions intact")
            return 0 if not bad else 2
    finally:
        db.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
