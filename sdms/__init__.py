"""SDMS - Secure Document Management System (CS3002 Information Security project)."""
from __future__ import annotations

import os
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

from flask import Flask, g, render_template, request

from . import crypto
from .db import Database, init_db
from .keystore import ServerKeys
from .sessions import SessionStore
from .storage import BlobStore
from .web import SESSION_COOKIE, check_csrf, csrf_token

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def create_app(overrides: dict | None = None) -> Flask:
    app = Flask(__name__)
    home = Path(os.environ.get("SDMS_HOME", PROJECT_ROOT))
    cfg = {
        "DATA_DIR": Path(os.environ.get("SDMS_DATA_DIR", home / "data")),
        "KEY_DIR": Path(os.environ.get("SDMS_KEY_DIR", home / "keys")),
        "SECURE_COOKIES": os.environ.get("SDMS_SECURE_COOKIES", "0") == "1",
        "IDLE_TIMEOUT": int(os.environ.get("SDMS_IDLE_TIMEOUT", 15 * 60)),
        "ABSOLUTE_TIMEOUT": 8 * 3600,
        "MAX_CONTENT_LENGTH": 10 * 1024 * 1024,
        "LOCKOUT_THRESHOLD": 5,
        "LOCKOUT_MINUTES": 15,
        "KDF_PROFILE": os.environ.get("SDMS_KDF_PROFILE", "production"),
    }
    cfg.update(overrides or {})
    cfg["DATA_DIR"], cfg["KEY_DIR"] = Path(cfg["DATA_DIR"]), Path(cfg["KEY_DIR"])
    app.config.update(cfg)

    crypto.set_kdf_profile(crypto.TEST_KDF if cfg["KDF_PROFILE"] == "test" else crypto.PRODUCTION_KDF)

    db_path = cfg["DATA_DIR"] / "sdms.db"
    init_db(db_path)
    keys = ServerKeys(cfg["KEY_DIR"])
    app.extensions["sdms"] = SimpleNamespace(
        keys=keys, blobs=BlobStore(cfg["DATA_DIR"] / "blobs"), db_path=db_path,
        sessions=SessionStore(cfg["IDLE_TIMEOUT"], cfg["ABSOLUTE_TIMEOUT"]))

    # Flask's own signed cookie is used only for flash messages and the
    # pre-login CSRF token; it never carries identity or key material.
    app.secret_key = keys.flask_secret()
    app.config.update(SESSION_COOKIE_NAME="sdms_flash", SESSION_COOKIE_HTTPONLY=True,
                      SESSION_COOKIE_SAMESITE="Strict", SESSION_COOKIE_SECURE=cfg["SECURE_COOKIES"])

    from .auth_routes import bp as auth_bp
    from .doc_routes import bp as doc_bp
    from .admin_routes import bp as admin_bp
    app.register_blueprint(auth_bp)
    app.register_blueprint(doc_bp)
    app.register_blueprint(admin_bp)

    @app.before_request
    def load_context():
        ext = app.extensions["sdms"]
        g.db = Database(ext.db_path)
        g.sess, g.user = None, None
        sess = ext.sessions.get(request.cookies.get(SESSION_COOKIE))
        if sess is not None:
            user = g.db.one("SELECT * FROM users WHERE id = ?", (sess.user_id,))
            if user is None or not user["is_active"]:
                ext.sessions.destroy(request.cookies.get(SESSION_COOKIE))
            else:
                g.sess, g.user = sess, user
        if request.endpoint != "static":
            check_csrf()

    @app.teardown_request
    def close_db(_exc):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    @app.after_request
    def security_headers(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
            "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if request.endpoint != "static":
            resp.headers["Cache-Control"] = "no-store"
            resp.headers["Pragma"] = "no-cache"
        if cfg["SECURE_COOKIES"]:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return resp

    def render_error(code, title, message):
        return render_template("error.html", code=code, title=title, message=message), code

    @app.errorhandler(400)
    def bad_request(e):
        return render_error(400, "Bad request", e.description or "The request could not be processed.")

    @app.errorhandler(403)
    def forbidden(e):
        return render_error(403, "Access denied", e.description or "You are not allowed to do that.")

    @app.errorhandler(404)
    def not_found(e):
        return render_error(404, "Not found", e.description or "That page does not exist.")

    @app.errorhandler(405)
    def not_allowed(_e):
        return render_error(405, "Method not allowed", "That method is not allowed here.")

    @app.errorhandler(413)
    def too_large(_e):
        return render_error(413, "File too large", "Uploads are limited to 10 MB.")

    @app.errorhandler(500)
    def server_error(_e):
        return render_error(500, "Something went wrong", "The request failed. No details are shown "
                                                          "to avoid leaking internal information.")

    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.template_filter("filesize")
    def filesize(n):
        n = int(n or 0)
        for unit in ("B", "KB", "MB"):
            if n < 1024:
                return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
            n /= 1024
        return f"{n:.1f} GB"

    @app.template_filter("dt")
    def dt(value):
        if not value:
            return "-"
        try:
            return datetime.fromisoformat(value).strftime("%d %b %Y, %H:%M UTC")
        except ValueError:
            return value

    @app.template_filter("short")
    def short(value, n=8):
        return (value or "")[:n]

    return app
