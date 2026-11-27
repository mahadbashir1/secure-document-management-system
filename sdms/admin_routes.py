"""
Administrator console: account administration, audit investigation, audit
chain verification, suspicious-activity rules and a storage integrity scan.

Least privilege: nothing here decrypts documents. Administrators see document
identifiers, owners, sizes and timestamps, never titles, file names or content.
"""
from __future__ import annotations

import json

from flask import Blueprint, Response, abort, flash, g, redirect, render_template, request, url_for

from . import audit, documents
from .db import now_iso
from .web import admin_required, log, svc

bp = Blueprint("admin", __name__, url_prefix="/admin")


def _target_user(user_id: str):
    user = g.db.one("SELECT * FROM users WHERE id = ?", (user_id,))
    if user is None:
        abort(404)
    return user


@bp.route("/")
@admin_required
def index():
    return redirect(url_for("admin.users"))


@bp.route("/users")
@admin_required
def users():
    rows = g.db.all("SELECT u.*, (SELECT COUNT(*) FROM documents d WHERE d.owner_id = u.id) AS owned"
                    " FROM users u ORDER BY u.created_at")
    log("admin_view_users", "success")
    return render_template("admin/users.html", users=rows, active_sessions=svc().sessions.active_count(),
                           now=now_iso())


@bp.route("/users/<user_id>/active", methods=["POST"])
@admin_required
def toggle_active(user_id):
    user = _target_user(user_id)
    if user["id"] == g.user["id"]:
        flash("You cannot disable your own account.", "error")
        return redirect(url_for("admin.users"))
    new_state = 0 if user["is_active"] else 1
    with g.db.transaction():
        g.db.execute("UPDATE users SET is_active = ? WHERE id = ?", (new_state, user_id))
        log("admin_disable_user" if new_state == 0 else "admin_enable_user", "success",
            target_type="user", target_id=user_id, details={"username": user["username"]})
    if new_state == 0:
        ended = svc().sessions.destroy_user(user_id)
        flash(f"{user['username']} disabled; {ended} active session(s) terminated.", "success")
    else:
        flash(f"{user['username']} enabled.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/users/<user_id>/role", methods=["POST"])
@admin_required
def change_role(user_id):
    user = _target_user(user_id)
    role = request.form.get("role")
    if role not in ("admin", "user"):
        abort(400)
    if user["system_role"] == "admin" and role == "user":
        admins = g.db.one("SELECT COUNT(*) AS n FROM users WHERE system_role = 'admin' AND is_active = 1")["n"]
        if admins <= 1:
            flash("At least one active administrator must remain.", "error")
            return redirect(url_for("admin.users"))
    with g.db.transaction():
        g.db.execute("UPDATE users SET system_role = ? WHERE id = ?", (role, user_id))
        log("admin_role_change", "success", target_type="user", target_id=user_id,
            details={"username": user["username"], "from": user["system_role"], "to": role})
    flash(f"{user['username']} is now '{role}'.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/users/<user_id>/unlock", methods=["POST"])
@admin_required
def unlock(user_id):
    user = _target_user(user_id)
    with g.db.transaction():
        g.db.execute("UPDATE users SET locked_until = NULL, failed_logins = 0 WHERE id = ?", (user_id,))
        log("admin_unlock_user", "success", target_type="user", target_id=user_id,
            details={"username": user["username"]})
    flash(f"{user['username']} unlocked.", "success")
    return redirect(url_for("admin.users"))


@bp.route("/audit")
@admin_required
def audit_log():
    filters = {k: request.args.get(k, "").strip() for k in ("actor", "action", "outcome", "target")}
    raw_page = request.args.get("page", "1")
    page = int(raw_page) if raw_page.isdigit() and int(raw_page) > 0 else 1
    rows = audit.fetch(g.db, **filters, limit=100, offset=(page - 1) * 100)
    actions = [r["action"] for r in g.db.all("SELECT DISTINCT action FROM audit_log ORDER BY action")]
    return render_template("admin/audit.html", rows=rows, filters=filters, page=page, actions=actions,
                           json=json)


@bp.route("/audit/verify")
@admin_required
def audit_verify():
    report = audit.verify_chain(g.db, svc().keys)
    log("audit_verify", "success" if report["ok"] else "alert",
        details={"result": "intact" if report["ok"] else "TAMPERED", "records": report["records"],
                 "problems": len(report["problems"])})
    return render_template("admin/audit_verify.html", report=report)


@bp.route("/audit/export")
@admin_required
def audit_export():
    log("audit_export", "success")
    rows = g.db.all("SELECT * FROM audit_log ORDER BY seq")
    body = "\n".join(json.dumps(dict(r), ensure_ascii=False) for r in rows) + "\n"
    return Response(body, headers={"Content-Type": "application/x-ndjson",
                                   "Content-Disposition": 'attachment; filename="sdms-audit.jsonl"'})


@bp.route("/alerts")
@admin_required
def alerts():
    window = request.args.get("window", "1440")
    minutes = int(window) if window.isdigit() else 1440
    found = audit.suspicious_activity(g.db, window_minutes=minutes)
    log("admin_view_alerts", "success", details={"window_minutes": minutes, "alerts": len(found)})
    return render_template("admin/alerts.html", alerts=found, window=minutes)


@bp.route("/integrity")
@admin_required
def integrity():
    results = documents.integrity_scan(g.db, svc().blobs)
    bad = [r for r in results if not r["ok"]]
    log("integrity_scan", "success" if not bad else "alert",
        details={"versions_checked": len(results), "failed": len(bad),
                 "failed_docs": sorted({r["doc_id"] for r in bad})})
    return render_template("admin/integrity.html", results=results, bad=bad)
