"""
Secure Vault V2 — application factory.

Wires together: configuration, security headers (Talisman), CSRF protection
(Flask-WTF), audit logging, the in-memory key store, the login guard, and the
encrypted storage layer.
"""

from __future__ import annotations

import logging
import sys
import time
from collections import deque
from logging.handlers import RotatingFileHandler
from pathlib import Path

from flask import Flask, jsonify, render_template, request
from flask_talisman import Talisman
from flask_wtf.csrf import CSRFError, CSRFProtect

from config import Config

from .auth import LoginGuard, SessionKeyStore
from .vault import VaultStore

csrf = CSRFProtect()


# ═════════════════════════════════════════════════════════════════════════════
# Content Security Policy
# ═════════════════════════════════════════════════════════════════════════════
# CSP is the single most effective mitigation against XSS: even if an attacker
# injects a <script> tag, the browser refuses to execute it unless the source
# is on this list.
#
#   default-src 'self'   — deny everything by default, then allow deliberately
#   script-src           — our own JS plus the Tailwind CDN, nothing else
#   style-src            — 'unsafe-inline' is required because the Tailwind Play
#                          CDN generates a <style> block at runtime. This is a
#                          real weakening of the policy and the reason you
#                          should compile Tailwind ahead of time for a genuine
#                          production deployment; then drop 'unsafe-inline'
#                          and the CDN origin entirely.
#   connect-src 'self'   — fetch()/XHR can only talk to this origin, which
#                          blocks the classic "exfiltrate to attacker.com" step
#   object-src 'none'    — no Flash/applets/embeds
#   base-uri 'none'      — stops <base href> hijacking of relative URLs
#   form-action 'self'   — a form can never POST your CSRF token off-site
#   frame-ancestors      — clickjacking defence (the modern X-Frame-Options)
CSP = {
    "default-src": "'self'",
    "script-src": ["'self'", "https://cdn.tailwindcss.com"],
    "style-src": ["'self'", "'unsafe-inline'", "https://cdn.tailwindcss.com"],
    "img-src": ["'self'", "data:"],
    "font-src": ["'self'", "data:"],
    "connect-src": "'self'",
    "object-src": "'none'",
    "base-uri": "'none'",
    "form-action": "'self'",
    "frame-ancestors": "'none'",
}


def _configure_logging(app: Flask) -> None:
    """Audit log: rotating, append-only in practice, no secrets ever written."""
    log_dir = Path(app.config["LOG_DIR"])
    log_dir.mkdir(parents=True, exist_ok=True)
    try:
        log_dir.chmod(0o700)
    except OSError:
        pass

    fmt = logging.Formatter(
        "%(asctime)s %(levelname)-8s [%(name)s] %(message)s", datefmt="%Y-%m-%dT%H:%M:%S%z"
    )

    # 5 files × 2 MiB keeps a bounded amount of history without a cron job.
    file_handler = RotatingFileHandler(
        log_dir / "security.log", maxBytes=2 * 1024 * 1024, backupCount=5, encoding="utf-8"
    )
    file_handler.setFormatter(fmt)
    file_handler.setLevel(logging.INFO)

    console = logging.StreamHandler(sys.stdout)
    console.setFormatter(fmt)
    console.setLevel(logging.INFO)

    for name in ("vault.security", "vault.storage", "vault.app"):
        logger = logging.getLogger(name)
        logger.setLevel(logging.INFO)
        logger.handlers.clear()
        logger.addHandler(file_handler)
        logger.addHandler(console)
        logger.propagate = False

    app.logger.handlers.clear()
    app.logger.addHandler(file_handler)
    app.logger.setLevel(logging.INFO)

    try:
        (log_dir / "security.log").chmod(0o600)
    except OSError:
        pass


def create_app(config_object: type = Config) -> Flask:
    app = Flask(__name__)
    app.config.from_object(config_object)

    _configure_logging(app)
    startup_log = logging.getLogger("vault.app")

    if not app.config.get("SECRET_KEY_FROM_ENV"):
        startup_log.warning(
            "VAULT_SECRET_KEY is not set — using an ephemeral key. "
            "All sessions will be invalidated on restart. Set it in .env for real use."
        )

    # ── CSRF ──────────────────────────────────────────────────────────────────
    # CSRFProtect intercepts every POST/PUT/PATCH/DELETE and requires a token
    # that matches the one bound to the session. Without it, any page on the
    # internet could make your logged-in browser POST /api/delete/<id>, because
    # the browser attaches your cookie automatically. The token breaks that:
    # the attacker's page cannot read it (same-origin policy forbids it).
    csrf.init_app(app)

    # ── Security headers ──────────────────────────────────────────────────────
    Talisman(
        app,
        content_security_policy=CSP,
        content_security_policy_nonce_in=None,
        force_https=app.config["FORCE_HTTPS"],
        strict_transport_security=app.config["FORCE_HTTPS"],
        strict_transport_security_max_age=app.config["HSTS_MAX_AGE"],
        strict_transport_security_include_subdomains=True,
        session_cookie_secure=app.config["SESSION_COOKIE_SECURE"],
        session_cookie_http_only=True,
        frame_options="DENY",
        referrer_policy="no-referrer",
    )

    # ── Shared singletons (process-local state) ──────────────────────────────
    app.extensions["vault_keys"] = SessionKeyStore(
        idle_timeout=app.config["SESSION_IDLE_TIMEOUT"],
        absolute_timeout=app.config["SESSION_ABSOLUTE_TIMEOUT"],
    )
    app.extensions["vault_guard"] = LoginGuard(
        max_attempts=app.config["LOCKOUT_MAX_ATTEMPTS"],
        window=app.config["LOCKOUT_WINDOW"],
        ban_duration=app.config["LOCKOUT_DURATION"],
        rate_limit=app.config["RATE_LIMIT_REQUESTS"],
        rate_window=app.config["RATE_LIMIT_WINDOW"],
    )
    app.extensions["vault_store"] = VaultStore(
        app.config["STORAGE_DIR"],
        chunk_size=app.config["CRYPTO_CHUNK_SIZE"],
        shred_passes=app.config["SHRED_PASSES"],
        max_file_bytes=app.config["MAX_FILE_BYTES"],
        upload_ttl=app.config["UPLOAD_SESSION_TTL"],
        max_uploads=app.config["MAX_CONCURRENT_UPLOADS"],
    )

    from .routes import bp as main_bp

    app.register_blueprint(main_bp)

    # ── Housekeeping ─────────────────────────────────────────────────────────
    # Real telemetry, not a simulation. The dashboard HUD reads these values,
    # so what it displays is the actual state of this process.
    app.extensions["vault_started_at"] = time.time()
    app.extensions["vault_request_times"] = deque(maxlen=4096)

    @app.before_request
    def _housekeeping():
        # Cheap opportunistic GC of expired sessions, bans and dead uploads.
        # A background thread would be tidier; this keeps the process count at
        # one and has no failure mode of its own.
        app.extensions["vault_keys"].purge_expired()
        app.extensions["vault_guard"].purge_expired()
        app.extensions["vault_request_times"].append(time.time())

    @app.context_processor
    def _inject_chrome():
        return {"classification_banner": app.config["CLASSIFICATION_BANNER"]}

    # ── Error handling ───────────────────────────────────────────────────────
    # Errors reply in the client's own language: JSON for the API, HTML for
    # pages. Messages say what happened and what to do, and never echo internal
    # paths or stack traces.
    def _wants_json() -> bool:
        return request.path.startswith("/api/") or request.accept_mimetypes.best == "application/json"

    @app.errorhandler(CSRFError)
    def _csrf_error(exc):
        logging.getLogger("vault.security").warning(
            "CSRF rejection path=%s ip=%s", request.path, request.remote_addr
        )
        if _wants_json():
            return jsonify({"error": "csrf", "message": "Security token expired. Reload the page."}), 400
        return render_template("error.html", code=400, message="Security token expired. Reload the page."), 400

    @app.errorhandler(413)
    def _too_large(exc):
        limit = app.config["MAX_CONTENT_LENGTH"] // (1024 * 1024)
        msg = f"That request was larger than the {limit} MB per-part limit."
        if _wants_json():
            return jsonify({"error": "too_large", "message": msg}), 413
        return render_template("error.html", code=413, message=msg), 413

    @app.errorhandler(404)
    def _not_found(exc):
        if _wants_json():
            return jsonify({"error": "not_found", "message": "No such resource."}), 404
        return render_template("error.html", code=404, message="That page does not exist."), 404

    @app.errorhandler(500)
    def _server_error(exc):
        app.logger.exception("unhandled error at %s", request.path)
        msg = "Something went wrong. The details were written to the audit log."
        if _wants_json():
            return jsonify({"error": "server_error", "message": msg}), 500
        return render_template("error.html", code=500, message=msg), 500

    startup_log.info(
        "Secure Vault V2 ready — storage=%s argon2(t=%s, m=%sKiB, p=%s) chunk=%sB",
        app.config["STORAGE_DIR"],
        app.config["ARGON2_TIME_COST"],
        app.config["ARGON2_MEMORY_COST"],
        app.config["ARGON2_PARALLELISM"],
        app.config["CRYPTO_CHUNK_SIZE"],
    )
    return app
