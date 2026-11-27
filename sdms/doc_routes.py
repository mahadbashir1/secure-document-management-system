"""Document routes. Every handler calls access.authorize() before doing anything."""
from __future__ import annotations

from flask import Blueprint, Response, abort, flash, g, redirect, render_template, request, url_for
from werkzeug.utils import secure_filename

from . import access, crypto, documents
from .access import AccessDenied
from .web import client_ip, client_ua, log, login_required, svc

bp = Blueprint("docs", __name__)

TEXT_EXTENSIONS = {"txt", "md", "csv", "json", "log", "xml", "yaml", "yml", "ini"}
PREVIEW_LIMIT = 256 * 1024


@bp.app_errorhandler(AccessDenied)
def handle_denied(exc: AccessDenied):
    title = "Access denied" if exc.status == 403 else "Not found"
    return render_template("error.html", code=exc.status, title=title, message=exc.message), exc.status


@bp.app_errorhandler(crypto.IntegrityError)
def handle_integrity(exc: crypto.IntegrityError):
    return render_template("error.html", code=409, title="Integrity check failed",
                           message="This document failed its integrity check, so it was not "
                                   "decrypted or delivered. The event has been recorded as a "
                                   f"security alert. Details: {exc}"), 409


def _authorize(doc_id: str, action: str) -> access.AccessContext:
    return access.authorize(g.db, svc().keys, g.user, doc_id, action, ip=client_ip(), ua=client_ua())


def _version_arg() -> int | None:
    raw = request.args.get("version") or request.form.get("version")
    if not raw:
        return None
    if not raw.isdigit() or int(raw) < 1:
        abort(404)
    return int(raw)


def _read_upload():
    f = request.files.get("file")
    if f is None or not f.filename:
        return None, None, None
    data = f.read()
    filename = secure_filename(f.filename) or "document"
    mime = (f.mimetype or "application/octet-stream")[:100]
    return data, filename, mime


@bp.route("/")
def index():
    return redirect(url_for("docs.dashboard") if g.user else url_for("auth.login"))


@bp.route("/dashboard")
@login_required
def dashboard():
    owned, shared = documents.list_for_user(g.db, svc().keys, g.user, g.sess)
    return render_template("dashboard.html", owned=owned, shared=shared)


@bp.route("/documents/upload", methods=["GET", "POST"])
@login_required
def upload():
    if request.method == "POST":
        data, filename, mime = _read_upload()
        if data is None:
            return render_template("upload.html", error="Choose a file to upload."), 400
        if len(data) == 0:
            return render_template("upload.html", error="The file is empty."), 400
        doc_id = documents.create_document(
            g.db, svc().keys, svc().blobs, g.user, g.sess, data, filename, mime,
            title=request.form.get("title", "").strip(),
            description=request.form.get("description", "").strip(),
            ip=client_ip(), ua=client_ua())
        flash("Document encrypted, signed and stored.", "success")
        return redirect(url_for("docs.detail", doc_id=doc_id))
    return render_template("upload.html")


@bp.route("/documents/<doc_id>")
@login_required
def detail(doc_id):
    ctx = _authorize(doc_id, "read")
    dek = documents.get_dek(g.db, doc_id, g.user["id"], g.sess)
    meta = documents.decrypt_metadata(ctx.doc, dek)
    versions = g.db.all("SELECT v.*, a.username AS author_name, s.username AS signer_name"
                        " FROM document_versions v JOIN users a ON a.id = v.author_id"
                        " JOIN users s ON s.id = v.signer_id WHERE v.doc_id = ? ORDER BY v.version DESC",
                        (doc_id,))
    grants = documents.list_grants(g.db, doc_id) if ctx.role == "owner" else []
    revoked = []
    if ctx.role == "owner":
        revoked = g.db.all("SELECT r.*, u.username FROM revoked_grants r JOIN users u ON u.id = r.user_id"
                           " WHERE r.doc_id = ? ORDER BY r.revoked_at DESC LIMIT 10", (doc_id,))
    owner = g.db.one("SELECT username FROM users WHERE id = ?", (ctx.doc["owner_id"],))
    log("read", "success", target_type="document", target_id=doc_id, details={"role": ctx.role})
    previewable = (meta.get("mime", "").startswith("text/") or
                   meta.get("filename", "").rsplit(".", 1)[-1].lower() in TEXT_EXTENSIONS)
    return render_template("document.html", doc=ctx.doc, meta=meta, role=ctx.role,
                           allowed=access.ROLE_PERMISSIONS[ctx.role], versions=versions,
                           grants=grants, revoked=revoked, owner_name=owner["username"],
                           previewable=previewable)


@bp.route("/documents/<doc_id>/preview")
@login_required
def preview(doc_id):
    ctx = _authorize(doc_id, "read")
    plaintext, meta, ver = documents.read_version(g.db, svc().keys, svc().blobs, ctx, g.user, g.sess,
                                                  _version_arg(), ip=client_ip(), ua=client_ua())
    log("preview", "success", target_type="document", target_id=doc_id,
        details={"version": ver["version"], "role": ctx.role})
    text = plaintext[:PREVIEW_LIMIT].decode("utf-8", errors="replace")
    return render_template("preview.html", doc=ctx.doc, meta=meta, version=ver["version"], text=text,
                           truncated=len(plaintext) > PREVIEW_LIMIT, role=ctx.role)


@bp.route("/documents/<doc_id>/download")
@login_required
def download(doc_id):
    ctx = _authorize(doc_id, "download")
    plaintext, meta, ver = documents.read_version(g.db, svc().keys, svc().blobs, ctx, g.user, g.sess,
                                                  _version_arg(), ip=client_ip(), ua=client_ua())
    log("download", "success", target_type="document", target_id=doc_id,
        details={"version": ver["version"], "role": ctx.role, "bytes": len(plaintext)})
    name = secure_filename(meta.get("filename", "document")) or "document"
    if ver["version"] != ctx.doc["current_version"]:
        stem, dot, ext = name.rpartition(".")
        name = f"{stem}_v{ver['version']}.{ext}" if dot else f"{name}_v{ver['version']}"
    # Decrypted bytes go straight from memory to the response: no temporary
    # plaintext file is ever written on the server, and caches are told not to keep it.
    return Response(plaintext, headers={
        "Content-Type": "application/octet-stream",
        "Content-Disposition": f'attachment; filename="{name}"',
        "Cache-Control": "no-store, private",
        "X-Content-Type-Options": "nosniff",
    })


@bp.route("/documents/<doc_id>/versions", methods=["POST"])
@login_required
def new_version(doc_id):
    ctx = _authorize(doc_id, "upload_version")
    data, filename, mime = _read_upload()
    if not data:
        flash("Choose a non-empty file for the new version.", "error")
        return redirect(url_for("docs.detail", doc_id=doc_id))
    version = documents.add_version(g.db, svc().keys, svc().blobs, ctx, g.user, g.sess, data, filename,
                                    mime, ip=client_ip(), ua=client_ua())
    flash(f"Version {version} encrypted, signed and stored.", "success")
    return redirect(url_for("docs.detail", doc_id=doc_id))


@bp.route("/documents/<doc_id>/share", methods=["POST"])
@login_required
def share(doc_id):
    ctx = _authorize(doc_id, "share")
    days_raw = request.form.get("expires_days", "").strip()
    try:
        days = int(days_raw) if days_raw else None
        documents.share(g.db, svc().keys, ctx, g.user, g.sess, request.form.get("username", ""),
                        request.form.get("role", ""), days, ip=client_ip(), ua=client_ua())
        flash("Access granted. The document key was wrapped for the recipient's public key.", "success")
    except ValueError as exc:
        msg = str(exc) if isinstance(exc, documents.ShareError) else "Expiry must be a whole number of days."
        log("share", "failure", target_type="document", target_id=doc_id, details={"reason": msg})
        flash(msg, "error")
    return redirect(url_for("docs.detail", doc_id=doc_id))


@bp.route("/documents/<doc_id>/revoke", methods=["POST"])
@login_required
def revoke(doc_id):
    ctx = _authorize(doc_id, "revoke")
    try:
        documents.revoke(g.db, svc().keys, svc().blobs, ctx, g.user, g.sess,
                         request.form.get("user_id", ""), ip=client_ip(), ua=client_ua())
        flash("Access revoked and the document was re-encrypted under a new key.", "success")
    except documents.ShareError as exc:
        flash(str(exc), "error")
    return redirect(url_for("docs.detail", doc_id=doc_id))


@bp.route("/documents/<doc_id>/rotate", methods=["POST"])
@login_required
def rotate(doc_id):
    _authorize(doc_id, "rotate_key")
    kv = documents.rotate_key(g.db, svc().keys, svc().blobs, doc_id, g.user, g.sess,
                              reason="manual rotation by owner", ip=client_ip(), ua=client_ua())
    flash(f"Document key rotated (key generation {kv}).", "success")
    return redirect(url_for("docs.detail", doc_id=doc_id))


@bp.route("/documents/<doc_id>/delete", methods=["POST"])
@login_required
def delete(doc_id):
    ctx = _authorize(doc_id, "delete")
    if request.form.get("confirm") != "yes":
        flash("Tick the confirmation box to delete the document.", "error")
        return redirect(url_for("docs.detail", doc_id=doc_id))
    documents.delete_document(g.db, svc().keys, svc().blobs, ctx, g.user, ip=client_ip(), ua=client_ua())
    flash("Document deleted. All wrapped keys were destroyed and ciphertext overwritten.", "success")
    return redirect(url_for("docs.dashboard"))


@bp.route("/documents/<doc_id>/verify")
@login_required
def verify(doc_id):
    ctx = _authorize(doc_id, "verify")
    dek = documents.get_dek(g.db, doc_id, g.user["id"], g.sess)
    try:
        meta = documents.decrypt_metadata(ctx.doc, dek)
    except crypto.IntegrityError:
        meta = {"title": "(metadata failed authentication)"}
    reports = documents.verify_document(g.db, svc().blobs, ctx.doc, dek)
    ok = all(r["ok"] for r in reports)
    log("verify", "success" if ok else "alert", target_type="document", target_id=doc_id,
        details={"result": "intact" if ok else "TAMPERED",
                 "failed_versions": [r["version"] for r in reports if not r["ok"]]})
    return render_template("verify.html", doc=ctx.doc, meta=meta, reports=reports, ok=ok, role=ctx.role)
