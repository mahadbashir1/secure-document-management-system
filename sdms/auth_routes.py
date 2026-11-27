"""Registration, login, logout, password change and account recovery."""
from __future__ import annotations

from flask import (Blueprint, current_app, flash, g, make_response, redirect, render_template,
                   request, session, url_for)

from . import accounts, audit, crypto, documents
from .db import now_iso
from .web import SESSION_COOKIE, client_ip, client_ua, log, login_required, svc

bp = Blueprint("auth", __name__)

GENERIC_LOGIN_ERROR = "Invalid username or password, or the account is temporarily locked."


def _safe_next(target: str | None) -> str:
    # Only allow local paths, to avoid an open redirect after login.
    if target and target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return target
    return url_for("docs.dashboard")


@bp.route("/register", methods=["GET", "POST"])
def register():
    if g.user:
        return redirect(url_for("docs.dashboard"))
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if password != request.form.get("confirm", ""):
            return render_template("register.html", error="Passwords do not match.", username=username), 400
        try:
            _uid, code = accounts.create_user(g.db, svc().keys, username, password,
                                              ip=client_ip(), ua=client_ua())
        except accounts.AccountError as exc:
            return render_template("register.html", error=str(exc), username=username), 400
        return render_template("recovery_code.html", code=code, username=username)
    return render_template("register.html")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("docs.dashboard"))
    if request.method == "GET":
        return render_template("login.html", next=request.args.get("next", ""))

    ext, cfg = svc(), current_app.config
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    ip, ua = client_ip(), client_ua()
    user = g.db.one("SELECT * FROM users WHERE username = ? COLLATE NOCASE", (username,))

    def fail(outcome: str, reason: str, who=None):
        audit.append(g.db, ext.keys, action="login", outcome=outcome,
                     actor_id=who["id"] if who else None,
                     actor_name=who["username"] if who else None,
                     target_type="user", target_id=who["id"] if who else None,
                     details={"username": username[:64], "reason": reason}, ip=ip, user_agent=ua)
        return render_template("login.html", error=GENERIC_LOGIN_ERROR, username=username,
                               next=request.form.get("next", "")), 401

    if user is None:
        crypto.burn_password_check(password)
        return fail("failure", "unknown_user")
    if accounts.is_locked(user):
        crypto.burn_password_check(password)
        return fail("denied", "locked", user)
    if not crypto.verify_password(user["password_hash"], password):
        accounts.register_failed_login(g.db, ext.keys, user, cfg["LOCKOUT_THRESHOLD"],
                                       cfg["LOCKOUT_MINUTES"], ip, ua)
        return fail("failure", "bad_password", user)
    if not user["is_active"]:
        return fail("denied", "disabled", user)

    try:
        enc_sk, sign_sk = accounts.unlock_private_keys(user, password, ext.keys.pepper)
    except crypto.IntegrityError:
        log("key_unlock", "alert", target_type="user", target_id=user["id"], actor=user,
            details={"reason": "private key bundle failed authentication"})
        return render_template("error.html", code=500, title="Key store error",
                               message="Your private keys could not be unlocked. "
                                       "This has been logged for the administrator."), 500

    with g.db.transaction():
        new_hash = crypto.hash_password(password) if crypto.password_needs_rehash(user["password_hash"]) else user["password_hash"]
        g.db.execute("UPDATE users SET failed_logins = 0, locked_until = NULL, last_login_at = ?,"
                     " password_hash = ? WHERE id = ?", (now_iso(), new_hash, user["id"]))
        audit.append(g.db, ext.keys, action="login", outcome="success", actor_id=user["id"],
                     actor_name=user["username"], target_type="user", target_id=user["id"],
                     details={"username": user["username"]}, ip=ip, user_agent=ua)

    # New random session identifier on every login (prevents session fixation).
    ext.sessions.destroy(request.cookies.get(SESSION_COOKIE))
    token = ext.sessions.create(user["id"], user["username"], enc_sk, sign_sk)
    g.sess, g.user = ext.sessions.get(token), user
    rekeyed = documents.process_pending_rekeys(g.db, ext.keys, ext.blobs, user, g.sess, ip, ua)
    if rekeyed:
        flash(f"{rekeyed} document(s) were re-keyed because a share expired.", "info")
    session.pop("anon_csrf", None)

    resp = make_response(redirect(_safe_next(request.form.get("next"))))
    resp.set_cookie(SESSION_COOKIE, token, httponly=True, samesite="Strict",
                    secure=cfg["SECURE_COOKIES"], path="/")
    return resp


@bp.route("/logout", methods=["POST"])
@login_required
def logout():
    log("logout", "success", target_type="user", target_id=g.user["id"])
    svc().sessions.destroy(request.cookies.get(SESSION_COOKIE))
    resp = make_response(redirect(url_for("auth.login")))
    resp.delete_cookie(SESSION_COOKIE, path="/")
    flash("You have been signed out and your keys were removed from server memory.", "info")
    return resp


@bp.route("/account", methods=["GET", "POST"])
@login_required
def account():
    error = None
    if request.method == "POST":
        new = request.form.get("new_password", "")
        if new != request.form.get("confirm", ""):
            error = "New passwords do not match."
        else:
            try:
                accounts.change_password(g.db, svc().keys, g.user, g.sess,
                                         request.form.get("current_password", ""), new,
                                         ip=client_ip(), ua=client_ua())
                ended = svc().sessions.destroy_user(g.user["id"], keep_token_hash=g.sess.token_hash)
                flash(f"Password changed. {ended} other session(s) were signed out.", "success")
                return redirect(url_for("auth.account"))
            except accounts.AccountError as exc:
                error = str(exc)
    return render_template("account.html", error=error,
                           enc_fp=crypto.fingerprint(g.user["enc_public_key"]),
                           sign_fp=crypto.fingerprint(g.user["sign_public_key"]))


@bp.route("/recover", methods=["GET", "POST"])
def recover():
    if request.method == "POST":
        cfg = current_app.config
        username = request.form.get("username", "").strip()
        new = request.form.get("new_password", "")
        if new != request.form.get("confirm", ""):
            return render_template("recover.html", error="New passwords do not match.", username=username), 400
        try:
            code = accounts.recover_account(g.db, svc().keys, username, request.form.get("recovery_code", ""),
                                            new, cfg["LOCKOUT_THRESHOLD"], cfg["LOCKOUT_MINUTES"],
                                            ip=client_ip(), ua=client_ua())
        except accounts.AccountError as exc:
            return render_template("recover.html", error=str(exc), username=username), 400
        user = g.db.one("SELECT id FROM users WHERE username = ? COLLATE NOCASE", (username,))
        svc().sessions.destroy_user(user["id"])
        return render_template("recovery_code.html", code=code, username=username, recovered=True)
    return render_template("recover.html")
