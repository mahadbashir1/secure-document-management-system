"""
Tamper-evident audit trail.

Each row stores prev_hmac (the previous row's MAC) and
    entry_hmac = HMAC-SHA256(audit_key, prev_hmac || canonical_json(row fields))
so editing, deleting or re-ordering any row breaks the chain from that point
on. The HMAC key lives in the key directory, not in the database, so someone
who can write to the database cannot recompute valid MACs. After every append
the newest (seq, entry_hmac) is written to an anchor file outside the database,
which makes truncation of the newest rows detectable too.

Passwords, keys, recovery codes and document contents are never logged.
"""
from __future__ import annotations

import json
from datetime import timedelta

from . import crypto
from .db import Database, now_iso, parse_iso, utcnow

GENESIS = "0" * 64
FORBIDDEN_DETAIL_KEYS = {"password", "new_password", "current_password", "recovery_code",
                         "key", "dek", "private_key", "content", "plaintext", "token", "csrf"}

FIELDS = ("seq", "ts", "actor_id", "actor_name", "action", "target_type", "target_id",
          "outcome", "ip", "user_agent", "details")


def _canonical(entry: dict) -> bytes:
    return json.dumps({k: entry[k] for k in FIELDS}, sort_keys=True,
                      separators=(",", ":"), ensure_ascii=False).encode()


def compute_mac(audit_key: bytes, prev_hmac: str, entry: dict) -> str:
    return crypto.hmac_sha256_hex(audit_key, prev_hmac.encode() + b"|" + _canonical(entry))


def _clean_details(details: dict | None) -> str:
    details = dict(details or {})
    for key in list(details):
        if key.lower() in FORBIDDEN_DETAIL_KEYS:
            details[key] = "[redacted]"
    return json.dumps(details, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def append(db: Database, keys, *, action: str, outcome: str, actor_id: str | None = None,
           actor_name: str | None = None, target_type: str | None = None,
           target_id: str | None = None, details: dict | None = None,
           ip: str | None = None, user_agent: str | None = None) -> int:
    with db.transaction():
        last = db.one("SELECT seq, entry_hmac FROM audit_log ORDER BY seq DESC LIMIT 1")
        seq = (last["seq"] + 1) if last else 1
        prev = last["entry_hmac"] if last else GENESIS
        entry = {
            "seq": seq, "ts": now_iso(), "actor_id": actor_id, "actor_name": actor_name,
            "action": action, "target_type": target_type, "target_id": target_id,
            "outcome": outcome, "ip": ip, "user_agent": (user_agent or "")[:200] or None,
            "details": _clean_details(details),
        }
        mac = compute_mac(keys.audit_key, prev, entry)
        db.execute(
            "INSERT INTO audit_log (seq, ts, actor_id, actor_name, action, target_type, target_id,"
            " outcome, ip, user_agent, details, prev_hmac, entry_hmac)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (seq, entry["ts"], actor_id, actor_name, action, target_type, target_id, outcome,
             ip, entry["user_agent"], entry["details"], prev, mac))
        db.after_commit(lambda: keys.write_anchor(seq, mac))
    return seq


def verify_chain(db: Database, keys) -> dict:
    """Recompute the whole chain. Returns a report with every problem found."""
    rows = db.all("SELECT * FROM audit_log ORDER BY seq ASC")
    problems: list[dict] = []
    prev = GENESIS
    expected_seq = 1
    by_seq = {}
    for row in rows:
        entry = {k: row[k] for k in FIELDS}
        if row["seq"] != expected_seq:
            problems.append({"seq": row["seq"], "issue":
                             f"sequence gap: expected #{expected_seq}, found #{row['seq']} "
                             f"({row['seq'] - expected_seq} record(s) missing)"})
        if not crypto.constant_time_equal(row["prev_hmac"], prev):
            problems.append({"seq": row["seq"], "issue": "broken link: prev_hmac does not match "
                                                         "the preceding record"})
        recomputed = compute_mac(keys.audit_key, row["prev_hmac"], entry)
        if not crypto.constant_time_equal(recomputed, row["entry_hmac"]):
            problems.append({"seq": row["seq"], "issue": "record content altered: HMAC mismatch"})
        prev = row["entry_hmac"]
        expected_seq = row["seq"] + 1
        by_seq[row["seq"]] = row["entry_hmac"]

    head_seq = rows[-1]["seq"] if rows else 0
    anchor = keys.read_anchor()
    anchor_status = "no anchor written yet"
    if anchor is not None:
        a_seq = anchor.get("seq", -1)
        if a_seq > head_seq:
            problems.append({"seq": a_seq, "issue": f"truncation: anchor records #{a_seq} but the "
                                                    f"log ends at #{head_seq}"})
            anchor_status = "MISMATCH (records removed from the end)"
        elif a_seq in by_seq and not crypto.constant_time_equal(by_seq[a_seq], anchor["entry_hmac"]):
            problems.append({"seq": a_seq, "issue": "anchored record differs from the anchor"})
            anchor_status = "MISMATCH"
        elif a_seq not in by_seq:
            problems.append({"seq": a_seq, "issue": "anchored record is missing"})
            anchor_status = "MISMATCH"
        else:
            anchor_status = f"matches record #{a_seq}"

    return {"ok": not problems, "records": len(rows), "head_seq": head_seq,
            "anchor": anchor_status, "problems": problems}


def fetch(db: Database, *, actor: str = "", action: str = "", outcome: str = "",
          target: str = "", limit: int = 200, offset: int = 0):
    sql = "SELECT * FROM audit_log WHERE 1=1"
    params: list = []
    if actor:
        sql += " AND actor_name = ? COLLATE NOCASE"
        params.append(actor)
    if action:
        sql += " AND action = ?"
        params.append(action)
    if outcome:
        sql += " AND outcome = ?"
        params.append(outcome)
    if target:
        sql += " AND target_id = ?"
        params.append(target)
    sql += " ORDER BY seq DESC LIMIT ? OFFSET ?"
    params += [limit, offset]
    return db.all(sql, params)


# --------------------------------------------------------------------------
# Rule-based detection of suspicious activity (for investigators)
# --------------------------------------------------------------------------
def suspicious_activity(db: Database, window_minutes: int = 60) -> list[dict]:
    since = (utcnow() - timedelta(minutes=window_minutes)).isoformat()
    rows = db.all("SELECT * FROM audit_log WHERE ts >= ? ORDER BY seq ASC", (since,))
    alerts: list[dict] = []

    def add(severity, rule, who, count, evidence):
        alerts.append({"severity": severity, "rule": rule, "who": who, "count": count,
                       "evidence": evidence})

    failed_logins: dict[str, list[int]] = {}
    denied: dict[str, list[int]] = {}
    downloads: dict[str, list[int]] = {}
    for r in rows:
        det = json.loads(r["details"] or "{}")
        if r["action"] == "login" and r["outcome"] in ("failure", "denied"):
            failed_logins.setdefault(det.get("username") or r["actor_name"] or "?", []).append(r["seq"])
        if r["outcome"] == "denied" and r["action"] != "login":
            denied.setdefault(r["actor_name"] or "?", []).append(r["seq"])
            if det.get("reason") == "revoked":
                add("high", "Access attempt after permission was revoked", r["actor_name"], 1, [r["seq"]])
        if r["action"] == "download" and r["outcome"] == "success":
            downloads.setdefault(r["actor_name"] or "?", []).append(r["seq"])
        if r["outcome"] == "alert":
            add("critical", f"Security alert: {r['action']}", r["actor_name"] or "system", 1, [r["seq"]])
        if r["action"] in ("admin_role_change", "admin_disable_user"):
            add("info", f"Privileged change: {r['action']}", r["actor_name"], 1, [r["seq"]])

    for who, seqs in failed_logins.items():
        if len(seqs) >= 3:
            add("high", "Repeated failed logins (possible password guessing)", who, len(seqs), seqs)
    for who, seqs in denied.items():
        if len(seqs) >= 3:
            add("high", "Repeated authorization failures (possible ID enumeration / probing)",
                who, len(seqs), seqs)
    for who, seqs in downloads.items():
        if len(seqs) >= 10:
            add("medium", "Bulk downloading (possible exfiltration)", who, len(seqs), seqs)

    order = {"critical": 0, "high": 1, "medium": 2, "info": 3}
    alerts.sort(key=lambda a: (order[a["severity"]], -max(a["evidence"])))
    return alerts


def last_registration_fingerprint(db: Database, user_id: str) -> str | None:
    """Signing-key fingerprint recorded (HMAC-protected) when the account was created."""
    row = db.one("SELECT details FROM audit_log WHERE action = 'register' AND target_id = ?"
                 " AND outcome = 'success' ORDER BY seq DESC LIMIT 1", (user_id,))
    if not row:
        return None
    return json.loads(row["details"]).get("sign_key_fp")


def parse_ts(value):
    return parse_iso(value)
