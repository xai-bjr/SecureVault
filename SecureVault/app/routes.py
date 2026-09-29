"""
Secure Vault V2 — HTTP and API routes.

Route map
─────────────────────────────────────────────────────────────────────────────
  GET  /                        → redirect to dashboard or unlock screen
  GET  /unlock                  → unlock (or first-run "create vault") page
  POST /unlock                  → derive key, open a session
  POST /lock                    → wipe the key from memory, clear the cookie
  GET  /dashboard               → the vault UI
  GET  /api/files               → JSON file listing (decrypted headers)
  POST /api/uploads             → open an upload session
  POST /api/uploads/<id>/part   → append one encrypted part (raw octet-stream)
  POST /api/uploads/<id>/finish → seal the container
  POST /api/uploads/<id>/abort  → cancel and shred the partial container
  GET  /api/files/<fid>/download→ streamed decryption
  POST /api/files/<fid>/delete  → secure shred
"""

from __future__ import annotations

import logging
import mimetypes
import time
from datetime import datetime, timezone
from urllib.parse import quote

from flask import (
    Blueprint,
    Response,
    current_app,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    stream_with_context,
    url_for,
)

from .auth import (
    SESSION_HANDLE_KEY,
    check_password_policy,
    api_login_required,
    client_ip,
    current_key,
    lock_session,
    log_event,
    login_required,
)
from .crypto_utils import (
    CryptoError,
    IntegrityError,
    KdfParams,
    create_vault_metadata,
    iter_decrypted,
    unlock_vault,
)
from .vault import VaultError, VaultStore, sanitize_filename

bp = Blueprint("main", __name__)
log = logging.getLogger("vault.security")


# ── shorthand accessors ──────────────────────────────────────────────────────
def _store() -> VaultStore:
    return current_app.extensions["vault_store"]


def _guard():
    return current_app.extensions["vault_guard"]


def _keys():
    return current_app.extensions["vault_keys"]


def _kdf_params() -> KdfParams:
    """Read the vault's stored KDF parameters (salt included)."""
    return KdfParams.from_dict(_store().load_meta()["kdf"])


def _err(message: str, status: int, code: str = "error"):
    return jsonify({"error": code, "message": message}), status


def _login_context(first_run: bool, lockout_seconds: int) -> dict:
    """Everything login.html needs, including the *real* KDF cost.

    The crack-time readout is computed in the browser from these numbers, not
    from a hard-coded fantasy figure. Raise ARGON2_MEMORY_COST in .env and the
    estimate on screen moves accordingly, because the attacker's cost per
    guess genuinely moved.
    """
    cfg = current_app.config
    return {
        "first_run": first_run,
        "lockout_seconds": lockout_seconds,
        "min_length": cfg["MIN_PASSWORD_LENGTH"],
        "min_bits": cfg["MIN_PASSWORD_ENTROPY_BITS"],
        "waiver_length": cfg["PASSPHRASE_WAIVER_LENGTH"],
        "lockout_attempts": cfg["LOCKOUT_MAX_ATTEMPTS"],
        "kdf": {
            "alg": "Argon2id",
            "time_cost": cfg["ARGON2_TIME_COST"],
            "memory_kib": cfg["ARGON2_MEMORY_COST"],
            "parallelism": cfg["ARGON2_PARALLELISM"],
        },
    }


# ═════════════════════════════════════════════════════════════════════════════
# Session lifecycle
# ═════════════════════════════════════════════════════════════════════════════
@bp.route("/")
def index():
    if current_key() is not None:
        return redirect(url_for("main.dashboard"))
    return redirect(url_for("main.unlock"))


@bp.route("/unlock", methods=["GET", "POST"])
def unlock():
    store = _store()
    guard = _guard()
    ip = client_ip()
    first_run = not store.is_initialized()

    if request.method == "GET":
        if current_key() is not None:
            return redirect(url_for("main.dashboard"))
        return render_template("login.html", **_login_context(first_run, guard.ban_remaining(ip)))

    # ── POST ─────────────────────────────────────────────────────────────────
    # Order matters: check the ban *before* doing any Argon2 work. Otherwise a
    # banned attacker can still force 256 MiB of memory allocation per request
    # and turn the lockout into a denial-of-service amplifier against us.
    remaining_ban = guard.ban_remaining(ip)
    if remaining_ban:
        log_event(logging.WARNING, "UNLOCK_BLOCKED", reason="locked_out", seconds=remaining_ban)
        return render_template(
            "login.html",
            **_login_context(first_run, remaining_ban),
            error=f"Authentication lockout active. Retry in {remaining_ban // 60 + 1} minute(s).",
        ), 429

    if guard.rate_limited(ip):
        log_event(logging.WARNING, "UNLOCK_BLOCKED", reason="rate_limited")
        return render_template(
            "login.html",
            **_login_context(first_run, 0),
            error="Request rate exceeded for this address. Slow down.",
        ), 429

    password = request.form.get("password", "")
    min_len = current_app.config["MIN_PASSWORD_LENGTH"]

    def _render_error(message: str, status: int = 400):
        return render_template(
            "login.html", **_login_context(first_run, guard.ban_remaining(ip)), error=message
        ), status

    # ── First run: create the vault ──────────────────────────────────────────
    if first_run:
        confirm = request.form.get("confirm", "")
        if password != confirm:
            return _render_error("The two passwords do not match.")
        # The browser already ran this check and greyed out the button. We run
        # it again because the browser is not a trust boundary.
        problem = check_password_policy(
            password,
            min_length=min_len,
            min_bits=current_app.config["MIN_PASSWORD_ENTROPY_BITS"],
            waiver_length=current_app.config["PASSPHRASE_WAIVER_LENGTH"],
        )
        if problem:
            return _render_error(problem)

        params = KdfParams.generate(
            time_cost=current_app.config["ARGON2_TIME_COST"],
            memory_cost=current_app.config["ARGON2_MEMORY_COST"],
            parallelism=current_app.config["ARGON2_PARALLELISM"],
        )
        metadata, kek = create_vault_metadata(password, params)
        store.save_meta(metadata)
        log_event(logging.INFO, "VAULT_CREATED", argon2_m=params.memory_cost)
    else:
        # ── Normal unlock ────────────────────────────────────────────────────
        try:
            metadata = store.load_meta()
        except (OSError, ValueError):
            log.error("vault.meta is unreadable")
            return _render_error("Vault metadata is unreadable. Restore it from backup.", 500)

        kek = unlock_vault(metadata, password)
        if kek is None:
            left = guard.register_failure(ip)
            log_event(logging.WARNING, "UNLOCK_FAILED", attempts_left=left)
            if left == 0:
                mins = current_app.config["LOCKOUT_DURATION"] // 60
                return _render_error(
                    f"Too many failed attempts. This address is locked out for {mins} minutes.", 429
                )
            # Deliberately vague: never reveal whether a vault exists, how long
            # the password should be, or which part was wrong.
            return _render_error(f"Incorrect master password. {left} attempt(s) remaining.", 401)

    guard.register_success(ip)
    # Rotate the session identifier on privilege change — this is what stops
    # session fixation, where an attacker pre-seeds a victim's cookie value and
    # inherits the session once the victim signs in.
    session.clear()
    handle = _keys().create(kek, ip, request.headers.get("User-Agent", "")[:120])
    session[SESSION_HANDLE_KEY] = handle
    session.permanent = False
    log_event(logging.INFO, "UNLOCK_OK")
    return redirect(url_for("main.dashboard"))


@bp.route("/lock", methods=["POST"])
def lock():
    handle = session.get(SESSION_HANDLE_KEY)
    if handle:
        # Cancel in-flight uploads first; their encryptors hold open file
        # handles and a DEK that is about to become unreachable.
        _store().abort_uploads_for(handle)
    lock_session("user locked vault")
    log_event(logging.INFO, "VAULT_LOCKED")
    return redirect(url_for("main.unlock"))


@bp.route("/dashboard")
@login_required
def dashboard():
    return render_template(
        "dashboard.html",
        part_bytes=current_app.config["UPLOAD_PART_BYTES"],
        max_file_bytes=current_app.config["MAX_FILE_BYTES"],
        idle_timeout=current_app.config["SESSION_IDLE_TIMEOUT"],
    )


# ═════════════════════════════════════════════════════════════════════════════
# File listing
# ═════════════════════════════════════════════════════════════════════════════
@bp.route("/api/files")
@api_login_required
def api_files():
    key = current_key()
    try:
        files = _store().list_files(key)
    except OSError as exc:
        log.error("listing failed: %s", exc)
        return _err("Could not read the storage directory.", 500)
    return jsonify({"files": files, "count": len(files)})


# ═════════════════════════════════════════════════════════════════════════════
# Upload — three-phase, streaming, never plaintext on disk
# ═════════════════════════════════════════════════════════════════════════════
@bp.route("/api/uploads", methods=["POST"])
@api_login_required
def api_upload_begin():
    key = current_key()
    payload = request.get_json(silent=True) or {}

    raw_name = str(payload.get("name", ""))
    name = sanitize_filename(raw_name, current_app.config["MAX_FILENAME_LEN"])
    try:
        size = int(payload.get("size", -1))
    except (TypeError, ValueError):
        return _err("Size must be a number.", 400, "bad_request")

    if size < 0:
        return _err("Size must be zero or greater.", 400, "bad_request")
    if size > current_app.config["MAX_FILE_BYTES"]:
        gb = current_app.config["MAX_FILE_BYTES"] / (1024**3)
        return _err(f"That file is larger than the {gb:.0f} GB limit.", 413, "too_large")

    # Never trust a client-supplied MIME type — guess it from the sanitized
    # name instead. It is only used to label the download, but a client-set
    # value would be an easy content-sniffing lever.
    mime = mimetypes.guess_type(name)[0] or "application/octet-stream"

    try:
        sess = _store().begin_upload(
            key,
            filename=name,
            size=size,
            mime=mime,
            kdf_params=_kdf_params(),
            owner=session.get(SESSION_HANDLE_KEY, ""),
        )
    except (VaultError, CryptoError) as exc:
        return _err(str(exc), 400, "upload_rejected")
    except OSError as exc:
        log.error("cannot open container: %s", exc)
        return _err("Could not create the encrypted container.", 500)

    log_event(logging.INFO, "UPLOAD_BEGIN", file_id=sess.file_id, size=size)
    return jsonify(
        {
            "upload_id": sess.upload_id,
            "file_id": sess.file_id,
            "part_bytes": current_app.config["UPLOAD_PART_BYTES"],
        }
    ), 201


@bp.route("/api/uploads/<upload_id>/part", methods=["POST"])
@api_login_required
def api_upload_part(upload_id: str):
    """Accept one raw part and encrypt it straight into the container.

    The body is read from request.stream in 64 KiB slices and fed directly to
    the AES-GCM encryptor. There is no intermediate buffer holding the whole
    part, and — crucially — no temporary file. Werkzeug's MAX_CONTENT_LENGTH
    has already rejected anything oversized before this function runs.
    """
    try:
        sess = _store().get_upload(upload_id, owner=session.get(SESSION_HANDLE_KEY, ""))
    except VaultError as exc:
        return _err(str(exc), 404, "unknown_upload")

    try:
        index = int(request.headers.get("X-Part-Index", "-1"))
    except ValueError:
        return _err("Missing or malformed part index.", 400, "bad_request")

    read_size = current_app.config["CRYPTO_CHUNK_SIZE"]

    # Read-and-encrypt loop (kept explicit for auditability).
    try:
        total = 0
        first = True
        stream = request.stream
        while True:
            block = stream.read(read_size)
            if not block:
                break
            if first:
                _store().write_part(sess, index, block)
                first = False
            else:
                # Subsequent slices of the *same* part: append without
                # re-checking ordering (the part index was already validated).
                with sess.lock:
                    if sess.received + len(block) > sess.declared_size:
                        raise VaultError("upload exceeds declared size")
                    sess.encryptor.update(block)
                    sess.received += len(block)
            total += len(block)
        if first:
            # Zero-length part (legitimate only for a zero-byte file).
            _store().write_part(sess, index, b"")
    except VaultError as exc:
        _store().abort_upload(sess)
        log_event(logging.WARNING, "UPLOAD_REJECTED", file_id=sess.file_id, reason=str(exc))
        return _err(str(exc), 409, "upload_rejected")
    except CryptoError as exc:
        _store().abort_upload(sess)
        log_event(logging.ERROR, "UPLOAD_CRYPTO_ERROR", file_id=sess.file_id)
        return _err(str(exc), 400, "crypto_error")
    except OSError as exc:
        _store().abort_upload(sess)
        log.error("write failed: %s", exc)
        return _err("Could not write to storage.", 500)

    return jsonify({"received": sess.received, "declared": sess.declared_size})


@bp.route("/api/uploads/<upload_id>/finish", methods=["POST"])
@api_login_required
def api_upload_finish(upload_id: str):
    try:
        sess = _store().get_upload(upload_id, owner=session.get(SESSION_HANDLE_KEY, ""))
    except VaultError as exc:
        return _err(str(exc), 404, "unknown_upload")

    try:
        result = _store().finish_upload(sess)
    except CryptoError as exc:
        log_event(logging.WARNING, "UPLOAD_FAILED", file_id=sess.file_id, reason=str(exc))
        return _err(f"Upload did not complete: {exc}", 400, "incomplete")

    log_event(logging.INFO, "UPLOAD_OK", file_id=result["file_id"], size=result["size"])
    return jsonify(result), 201


@bp.route("/api/uploads/<upload_id>/abort", methods=["POST"])
@api_login_required
def api_upload_abort(upload_id: str):
    try:
        sess = _store().get_upload(upload_id, owner=session.get(SESSION_HANDLE_KEY, ""))
    except VaultError:
        return jsonify({"status": "gone"})
    _store().abort_upload(sess)
    log_event(logging.INFO, "UPLOAD_ABORTED", file_id=sess.file_id)
    return jsonify({"status": "aborted"})


# ═════════════════════════════════════════════════════════════════════════════
# Download — streamed decryption
# ═════════════════════════════════════════════════════════════════════════════
@bp.route("/api/files/<file_id>/download")
@login_required
def api_download(file_id: str):
    key = current_key()
    store = _store()
    try:
        path = store.container_path_checked(file_id)
    except VaultError as exc:
        log_event(logging.WARNING, "DOWNLOAD_REJECTED", reason=str(exc))
        return _err("No such file.", 404, "not_found")

    try:
        from .crypto_utils import read_metadata

        meta = read_metadata(path, key)
    except IntegrityError:
        log_event(logging.ERROR, "INTEGRITY_FAILURE", file_id=file_id, stage="header")
        return _err("This file failed its integrity check and was not served.", 409, "tampered")
    except (CryptoError, OSError):
        return _err("Could not open that container.", 500)

    name = sanitize_filename(meta.get("name", "download"))
    size = int(meta.get("size", 0))

    def generate():
        try:
            for block in iter_decrypted(path, key):
                yield block
        except IntegrityError:
            # The response has already begun, so we cannot change the status
            # code. Aborting the generator truncates the body, and the
            # Content-Length mismatch makes the browser report a failed
            # download rather than silently saving corrupted data.
            log_event(logging.ERROR, "INTEGRITY_FAILURE", file_id=file_id, stage="body")
            return

    # RFC 6266 / RFC 5987: an ASCII fallback plus a UTF-8 encoded filename*,
    # so names in any script survive the trip. Quotes and backslashes are
    # stripped from the fallback to prevent header injection.
    ascii_name = name.encode("ascii", "ignore").decode("ascii").replace('"', "").replace("\\", "")
    disposition = f'attachment; filename="{ascii_name or "download"}"; filename*=UTF-8\'\'{quote(name)}'

    headers = {
        "Content-Disposition": disposition,
        "Content-Length": str(size),
        # Always octet-stream, never the stored MIME type. If a user uploads
        # evil.html and we serve it as text/html from this origin, the browser
        # executes it as same-origin script — stored XSS with full access to
        # the session. Forcing a download plus nosniff closes that path.
        "Content-Type": "application/octet-stream",
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store, no-cache, must-revalidate, private",
    }
    log_event(logging.INFO, "DOWNLOAD", file_id=file_id, size=size)
    return Response(stream_with_context(generate()), headers=headers)


# ═════════════════════════════════════════════════════════════════════════════
# Secure delete
# ═════════════════════════════════════════════════════════════════════════════
@bp.route("/api/files/<file_id>/delete", methods=["POST"])
@api_login_required
def api_delete(file_id: str):
    try:
        _store().delete_file(file_id)
    except VaultError as exc:
        log_event(logging.WARNING, "DELETE_REJECTED", reason=str(exc))
        return _err("No such file.", 404, "not_found")
    except OSError as exc:
        log.error("shred failed: %s", exc)
        return _err("Could not delete that file.", 500)

    log_event(logging.INFO, "SHRED_OK", file_id=file_id)
    return jsonify({"status": "shredded", "file_id": file_id})


# ═════════════════════════════════════════════════════════════════════════════
# Telemetry — real numbers only
# ═════════════════════════════════════════════════════════════════════════════
# Every value below is measured from this running process. Nothing here is
# simulated, and that is a deliberate design rule: an operator glancing at a
# HUD cannot tell invented data from measured data, so a security tool that
# mixes the two trains its user to distrust the whole panel. If a widget
# cannot be backed by a real measurement, it does not ship.


def _tail_audit_log(limit: int) -> list[dict]:
    """Read the last few audit lines for the live event feed.

    Only the tail is read (8 KiB), so this stays cheap regardless of log size.
    The log by construction contains no secrets — no passwords, no keys, no
    plaintext filenames.
    """
    path = current_app.config["LOG_DIR"] / "security.log"
    try:
        size = path.stat().st_size
        with open(path, "rb") as fh:
            fh.seek(max(0, size - 8192))
            lines = fh.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return []

    events = []
    for line in lines[-limit:]:
        parts = line.split(None, 3)
        if len(parts) < 4:
            continue
        events.append({"ts": parts[0][11:19], "level": parts[1], "text": parts[3][:160]})
    return events


@bp.route("/api/telemetry")
@api_login_required
def api_telemetry():
    cfg = current_app.config
    store = _store()
    now = time.time()
    started = current_app.extensions["vault_started_at"]

    # Request throughput over the last 60 seconds, bucketed per second.
    stamps = list(current_app.extensions["vault_request_times"])
    buckets = [0] * 60
    for ts in stamps:
        age = int(now - ts)
        if 0 <= age < 60:
            buckets[59 - age] += 1

    try:
        files = store.list_files(current_key())
        plaintext = sum(f["size"] for f in files)
        ciphertext = sum(f["stored_size"] for f in files)
    except OSError:
        files, plaintext, ciphertext = [], 0, 0

    return jsonify(
        {
            "uptime_seconds": int(now - started),
            "server_time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "cipher": {
                "aead": "AES-256-GCM",
                "chunk_bytes": cfg["CRYPTO_CHUNK_SIZE"],
                "kdf": "Argon2id",
                "memory_kib": cfg["ARGON2_MEMORY_COST"],
                "time_cost": cfg["ARGON2_TIME_COST"],
                "parallelism": cfg["ARGON2_PARALLELISM"],
                # AES-256-GCM is on the CNSA (the successor to Suite B) list.
                # This badge describes the cipher, which is a true statement —
                # unlike a "compliant" badge on a password field.
                "suite": "CNSA-class symmetric suite",
            },
            "sessions": {
                "active": _keys().active_count,
                "idle_timeout": cfg["SESSION_IDLE_TIMEOUT"],
                "absolute_timeout": cfg["SESSION_ABSOLUTE_TIMEOUT"],
            },
            "storage": {
                "files": len(files),
                "plaintext_bytes": plaintext,
                "ciphertext_bytes": ciphertext,
                "overhead_bytes": max(0, ciphertext - plaintext),
                "uploads_in_flight": len(store._uploads),  # noqa: SLF001 - own module
            },
            "defence": {
                "lockout_attempts": cfg["LOCKOUT_MAX_ATTEMPTS"],
                "lockout_duration": cfg["LOCKOUT_DURATION"],
                "tracked_addresses": len(_guard()._records),  # noqa: SLF001
                "quarantined": sum(
                    1 for r in _guard()._records.values() if r.banned_until > now  # noqa: SLF001
                ),
            },
            "throughput": buckets,
            "events": _tail_audit_log(cfg["TELEMETRY_EVENT_COUNT"]),
        }
    )


@bp.route("/api/session")
def api_session():
    unlocked = current_key() is not None
    return jsonify(
        {
            "unlocked": unlocked,
            "idle_timeout": current_app.config["SESSION_IDLE_TIMEOUT"],
            "server_time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
    )
