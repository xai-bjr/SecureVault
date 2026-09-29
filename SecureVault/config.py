"""
Secure Vault V2 — central configuration.

Every security-relevant knob lives here so an auditor can review the whole
threat-model surface in one file. Values are read from the environment (.env)
with safe defaults; nothing secret is ever hard-coded.
"""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent

# Load .env from the project root. override=False means real environment
# variables (e.g. from systemd or Docker secrets) always win over the file.
load_dotenv(BASE_DIR / ".env", override=False)


def _env_int(name: str, default: int) -> int:
    """Read an integer from the environment, falling back to a safe default."""
    raw = os.environ.get(name)
    try:
        return int(raw) if raw is not None else default
    except ValueError:
        return default


def _env_bool(name: str, default: bool) -> bool:
    """Read a boolean from the environment ('1', 'true', 'yes' are truthy)."""
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


class Config:
    # ── Flask core ────────────────────────────────────────────────────────────
    # SECRET_KEY signs the session cookie. If it is missing we generate an
    # ephemeral one, which invalidates all sessions on restart. That is the
    # *safe* failure mode: a predictable fallback key would let anyone forge a
    # session cookie. Production deployments must set VAULT_SECRET_KEY.
    SECRET_KEY = os.environ.get("VAULT_SECRET_KEY") or secrets.token_hex(32)
    SECRET_KEY_FROM_ENV = bool(os.environ.get("VAULT_SECRET_KEY"))

    # ── Paths ─────────────────────────────────────────────────────────────────
    STORAGE_DIR = Path(os.environ.get("VAULT_STORAGE_DIR", BASE_DIR / "storage")).resolve()
    LOG_DIR = Path(os.environ.get("VAULT_LOG_DIR", BASE_DIR / "logs")).resolve()

    # ── Upload limits ─────────────────────────────────────────────────────────
    # The browser slices every file into parts, so MAX_CONTENT_LENGTH caps a
    # single *part*, not the whole file. Werkzeug enforces this before reading
    # the body, which is our first line of defence against memory exhaustion.
    UPLOAD_PART_BYTES = _env_int("VAULT_UPLOAD_PART_BYTES", 4 * 1024 * 1024)   # 4 MiB
    MAX_CONTENT_LENGTH = UPLOAD_PART_BYTES + (1 * 1024 * 1024)                 # + slack
    MAX_FILE_BYTES = _env_int("VAULT_MAX_FILE_BYTES", 5 * 1024 * 1024 * 1024)  # 5 GiB
    MAX_FILENAME_LEN = 200
    MAX_CONCURRENT_UPLOADS = _env_int("VAULT_MAX_CONCURRENT_UPLOADS", 8)
    UPLOAD_SESSION_TTL = _env_int("VAULT_UPLOAD_SESSION_TTL", 3600)            # seconds

    # ── Cryptography ──────────────────────────────────────────────────────────
    # 64 KiB plaintext per AES-GCM chunk. Small enough to stream a 5 GiB file in
    # constant memory; large enough that the 16-byte tag overhead is ~0.02%.
    CRYPTO_CHUNK_SIZE = _env_int("VAULT_CRYPTO_CHUNK_SIZE", 64 * 1024)

    # Argon2id parameters. memory_cost is in KiB: 262144 KiB = 256 MiB.
    # Memory-hardness is what defeats GPU/ASIC cracking rigs — a GPU has
    # thousands of cores but only a few GB of RAM, so 256 MiB per guess
    # collapses its parallelism advantage.
    ARGON2_TIME_COST = _env_int("VAULT_ARGON2_TIME_COST", 3)
    ARGON2_MEMORY_COST = _env_int("VAULT_ARGON2_MEMORY_COST", 256 * 1024)
    ARGON2_PARALLELISM = _env_int("VAULT_ARGON2_PARALLELISM", 4)

    # Secure-delete overwrite passes before unlinking.
    SHRED_PASSES = _env_int("VAULT_SHRED_PASSES", 3)

    # ── Session handling ──────────────────────────────────────────────────────
    # The master key never enters the cookie. The cookie holds only a random
    # handle pointing at a key held in server RAM.
    SESSION_COOKIE_NAME = "vault_session"
    SESSION_COOKIE_HTTPONLY = True          # JavaScript cannot read the cookie
    SESSION_COOKIE_SAMESITE = "Strict"      # blocks cross-site cookie delivery
    SESSION_COOKIE_SECURE = _env_bool("VAULT_COOKIE_SECURE", False)  # True behind TLS
    SESSION_ABSOLUTE_TIMEOUT = _env_int("VAULT_SESSION_ABSOLUTE_TIMEOUT", 8 * 3600)
    SESSION_IDLE_TIMEOUT = _env_int("VAULT_SESSION_IDLE_TIMEOUT", 15 * 60)

    # ── Brute-force defence ───────────────────────────────────────────────────
    LOCKOUT_MAX_ATTEMPTS = _env_int("VAULT_LOCKOUT_MAX_ATTEMPTS", 3)
    LOCKOUT_WINDOW = _env_int("VAULT_LOCKOUT_WINDOW", 900)      # count failures over 15 min
    LOCKOUT_DURATION = _env_int("VAULT_LOCKOUT_DURATION", 900)  # ban for 15 min
    RATE_LIMIT_REQUESTS = _env_int("VAULT_RATE_LIMIT_REQUESTS", 60)
    RATE_LIMIT_WINDOW = _env_int("VAULT_RATE_LIMIT_WINDOW", 60)

    # ── Transport security ────────────────────────────────────────────────────
    # force_https is OFF by default because the reference deployment is
    # 127.0.0.1. Turn it on (with HSTS) the moment this is exposed beyond
    # loopback, and terminate TLS in front of waitress.
    FORCE_HTTPS = _env_bool("VAULT_FORCE_HTTPS", False)
    HSTS_MAX_AGE = _env_int("VAULT_HSTS_MAX_AGE", 31536000)

    # Trust X-Forwarded-For only when a reverse proxy you control sets it.
    # Left on, an attacker can spoof their IP and walk straight past the
    # lockout table.
    TRUST_PROXY_HEADERS = _env_bool("VAULT_TRUST_PROXY_HEADERS", False)

    # ── Server ────────────────────────────────────────────────────────────────
    HOST = os.environ.get("VAULT_HOST", "127.0.0.1")
    PORT = _env_int("VAULT_PORT", 8443)
    THREADS = _env_int("VAULT_THREADS", 8)

    # ── Password policy (enforced server-side at vault creation) ──────────────
    # The browser's entropy meter is a teaching aid, not a control: anything a
    # user can see, a user can bypass with curl. These are the values the
    # server actually enforces.
    MIN_PASSWORD_LENGTH = _env_int("VAULT_MIN_PASSWORD_LENGTH", 14)
    # Estimated-entropy floor, in bits. 70 bits against a 256 MiB Argon2id KDF
    # puts a million-GPU cluster well past geological timescales. NIST SP
    # 800-63B deliberately favours length over composition rules, so a long
    # passphrase clears this without needing symbols.
    MIN_PASSWORD_ENTROPY_BITS = _env_int("VAULT_MIN_PASSWORD_ENTROPY_BITS", 70)
    # Length at which composition requirements are waived entirely — a 20+
    # character passphrase beats a 14-character symbol soup every time.
    PASSPHRASE_WAIVER_LENGTH = _env_int("VAULT_PASSPHRASE_WAIVER_LENGTH", 20)

    # ── Interface ─────────────────────────────────────────────────────────────
    # Header/footer marking shown in the UI. NOTE: this is a self-assigned
    # handling label for your own operational hygiene. It is NOT a government
    # classification, and this system holds no accreditation to process
    # classified material. Do not let the banner imply otherwise.
    CLASSIFICATION_BANNER = os.environ.get(
        "VAULT_CLASSIFICATION_BANNER", "RESTRICTED // EYES ONLY // SECURE VAULT NET-OPS"
    )
    TELEMETRY_EVENT_COUNT = _env_int("VAULT_TELEMETRY_EVENT_COUNT", 14)
