"""Request-scoped helpers shared by the blueprints."""
from __future__ import annotations

from functools import wraps

from flask import abort, current_app, g, redirect, request, session, url_for

from . import audit, crypto

SESSION_COOKIE = "sdms_session"


def svc():
    return current_app.extensions["sdms"]


def client_ip() -> str | None:
    # Deliberately ignores X-Forwarded-For: a client could forge it. Behind a
    # reverse proxy, configure werkzeug's ProxyFix with the exact proxy count.
    return request.remote_addr


def client_ua() -> str | None:
    return request.headers.get("User-Agent", "")[:200]


def log(action: str, outcome: str, *, target_type=None, target_id=None, details=None,
        actor=None) -> int:
    user = actor or g.get("user")
    return audit.append(g.db, svc().keys, action=action, outcome=outcome,
                        actor_id=user["id"] if user else None,
                        actor_name=user["username"] if user else None,
                        target_type=target_type, target_id=target_id, details=details,
                        ip=client_ip(), user_agent=client_ua())


def csrf_token() -> str:
    if g.get("sess") is not None:
        return g.sess.csrf_token
    token = session.get("anon_csrf")
    if not token:
        token = crypto.random_token()
        session["anon_csrf"] = token
    return token


def check_csrf() -> None:
    if request.method != "POST":
        return
    sent = request.form.get("csrf_token", "")
    expected = g.sess.csrf_token if g.get("sess") is not None else session.get("anon_csrf", "")
    if not sent or not expected or not crypto.constant_time_equal(sent, expected):
        log("csrf_check", "denied", details={"path": request.path})
        abort(400, description="Invalid or missing CSRF token. Reload the page and try again.")


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if g.get("user") is None:
            return redirect(url_for("auth.login", next=request.path))
        return view(*args, **kwargs)
    return wrapper


def admin_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if g.get("user") is None:
            return redirect(url_for("auth.login", next=request.path))
        # Role is read from the database on every request, never from the client.
        if g.user["system_role"] != "admin":
            log("admin_access", "denied", details={"path": request.path, "reason": "not_admin"})
            abort(403, description="Administrator privileges are required for this page.")
        return view(*args, **kwargs)
    return wrapper
