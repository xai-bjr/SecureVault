"""
Secure Vault V2 — authentication, session key custody, and intrusion defence.

Three responsibilities live here:

  1. SessionKeyStore — holds derived master keys in RAM, keyed by a random
     handle. The key itself never leaves the process and never enters a cookie,
     a log, or the disk.
  2. LoginGuard — failed-attempt tracking, IP lockout, and request rate
     limiting.
  3. Decorators + helpers used by the routes.

WHY KEYS LIVE IN RAM
────────────────────────────────────────────────────────────────────────────────
Deriving the KEK costs a full Argon2id evaluation (~0.5 s at 256 MiB). We
cannot redo that per request, and we obviously cannot put the key in the
cookie. So the unlocked key sits in a process-local dict and the browser only
carries a 256-bit random handle. Consequences worth stating plainly:

  • The vault is only "zero-knowledge at rest". While it is unlocked, anyone
    with root on the host (or a core dump, or swap access) can read the key
    out of memory. Lock the vault when you are done; run with swap disabled or
    encrypted.
  • State is per-process, so this design assumes a single application process
    (waitress with threads — see run.py). Do not run multiple workers without
    moving this state into a shared, authenticated store.
"""

from __future__ import annotations

import logging
import secrets
import threading
import time
from dataclasses import dataclass, field
from functools import wraps

from flask import current_app, jsonify, redirect, request, session, url_for

security_log = logging.getLogger("vault.security")

SESSION_HANDLE_KEY = "handle"


# ═════════════════════════════════════════════════════════════════════════════
# Session key custody
# ═════════════════════════════════════════════════════════════════════════════
@dataclass
class VaultSession:
    key: bytearray            # mutable so we can zero it on lock
    created_at: float
    last_seen: float
    ip: str
    user_agent: str = ""


class SessionKeyStore:
    """Thread-safe map of {random handle -> unlocked master key}."""

    def __init__(self, idle_timeout: int, absolute_timeout: int) -> None:
        self._sessions: dict[str, VaultSession] = {}
        self._lock = threading.RLock()
        self.idle_timeout = idle_timeout
        self.absolute_timeout = absolute_timeout

    def create(self, key: bytes, ip: str, user_agent: str = "") -> str:
        """Store a key and return an opaque 256-bit handle for the cookie."""
        handle = secrets.token_urlsafe(32)
        now = time.time()
        with self._lock:
            self._sessions[handle] = VaultSession(
                key=bytearray(key), created_at=now, last_seen=now, ip=ip, user_agent=user_agent
            )
        return handle

    def get(self, handle: str | None, ip: str) -> bytes | None:
        """Return the key for a handle, enforcing both timeouts and IP pinning."""
        if not handle:
            return None
        now = time.time()
        with self._lock:
            entry = self._sessions.get(handle)
            if entry is None:
                return None
            if now - entry.last_seen > self.idle_timeout:
                self._destroy(handle, "idle timeout")
                return None
            if now - entry.created_at > self.absolute_timeout:
                self._destroy(handle, "absolute timeout")
                return None
            # Pin the session to the IP that unlocked it. This turns a stolen
            # cookie into a useless string unless the attacker also occupies
            # the same source address.
            if entry.ip != ip:
                security_log.warning(
                    "session handle presented from unexpected address (bound=%s, seen=%s)",
                    entry.ip,
                    ip,
                )
                self._destroy(handle, "ip mismatch")
                return None
            entry.last_seen = now
            return bytes(entry.key)

    def destroy(self, handle: str | None, reason: str = "logout") -> None:
        if not handle:
            return
        with self._lock:
            self._destroy(handle, reason)

    def _destroy(self, handle: str, reason: str) -> None:
        """Zero the key buffer, then drop the entry. Caller must hold the lock.

        Zeroing a bytearray in CPython is best-effort hygiene, not a guarantee:
        the garbage collector may already have copied the value elsewhere, and
        `bytes` objects are immutable so any copy we made is unreachable. It
        still shrinks the window in which a core dump contains the key.
        """
        entry = self._sessions.pop(handle, None)
        if entry is not None:
            for i in range(len(entry.key)):
                entry.key[i] = 0
            security_log.info("vault session closed (%s)", reason)

    def purge_expired(self) -> None:
        now = time.time()
        with self._lock:
            stale = [
                h
                for h, e in self._sessions.items()
                if now - e.last_seen > self.idle_timeout
                or now - e.created_at > self.absolute_timeout
            ]
            for handle in stale:
                self._destroy(handle, "expired")

    @property
    def active_count(self) -> int:
        with self._lock:
            return len(self._sessions)


# ═════════════════════════════════════════════════════════════════════════════
# Brute-force defence
# ═════════════════════════════════════════════════════════════════════════════
@dataclass
class _IpRecord:
    failures: list[float] = field(default_factory=list)
    banned_until: float = 0.0
    hits: list[float] = field(default_factory=list)


class LoginGuard:
    """Sliding-window failed-login lockout plus a generic request rate limiter.

    Both counters are in-memory and per-process — which is fine for a
    single-process local vault, and is exactly the thing to replace with Redis
    if this is ever horizontally scaled.
    """

    def __init__(
        self,
        *,
        max_attempts: int,
        window: int,
        ban_duration: int,
        rate_limit: int,
        rate_window: int,
    ) -> None:
        self._records: dict[str, _IpRecord] = {}
        self._lock = threading.RLock()
        self.max_attempts = max_attempts
        self.window = window
        self.ban_duration = ban_duration
        self.rate_limit = rate_limit
        self.rate_window = rate_window

    def _record(self, ip: str) -> _IpRecord:
        return self._records.setdefault(ip, _IpRecord())

    def ban_remaining(self, ip: str) -> int:
        """Seconds left on an active ban, or 0 if the address is clear."""
        with self._lock:
            rec = self._records.get(ip)
            if rec is None:
                return 0
            remaining = rec.banned_until - time.time()
            return int(remaining) if remaining > 0 else 0

    def register_failure(self, ip: str) -> int:
        """Record a failed unlock. Returns attempts remaining before a ban."""
        now = time.time()
        with self._lock:
            rec = self._record(ip)
            # Drop failures older than the window — this is what makes it a
            # *sliding window* rather than a counter that never forgets.
            rec.failures = [t for t in rec.failures if now - t < self.window]
            rec.failures.append(now)
            if len(rec.failures) >= self.max_attempts:
                rec.banned_until = now + self.ban_duration
                rec.failures.clear()
                security_log.warning(
                    "LOCKOUT ip=%s duration=%ss after %s failed attempts",
                    ip,
                    self.ban_duration,
                    self.max_attempts,
                )
                return 0
            return self.max_attempts - len(rec.failures)

    def register_success(self, ip: str) -> None:
        with self._lock:
            self._records.pop(ip, None)

    def rate_limited(self, ip: str) -> bool:
        """Generic per-IP request throttle for sensitive endpoints."""
        now = time.time()
        with self._lock:
            rec = self._record(ip)
            rec.hits = [t for t in rec.hits if now - t < self.rate_window]
            if len(rec.hits) >= self.rate_limit:
                return True
            rec.hits.append(now)
            return False

    def purge_expired(self) -> None:
        now = time.time()
        horizon = max(self.window, self.ban_duration, self.rate_window)
        with self._lock:
            for ip in [
                ip
                for ip, rec in self._records.items()
                if rec.banned_until < now
                and not rec.failures
                and all(now - t > horizon for t in rec.hits)
            ]:
                self._records.pop(ip, None)


# ═════════════════════════════════════════════════════════════════════════════
# Request helpers
# ═════════════════════════════════════════════════════════════════════════════
def client_ip() -> str:
    """Resolve the client address, honouring proxies only when configured.

    Blindly trusting X-Forwarded-For is a classic lockout bypass: the attacker
    sends a fresh fake IP with every guess and the ban list never bites. We
    only read it when the operator has explicitly declared a trusted proxy.
    """
    if current_app.config.get("TRUST_PROXY_HEADERS"):
        forwarded = request.headers.get("X-Forwarded-For", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"


def current_key() -> bytes | None:
    """Return the unlocked master key for this request, or None."""
    store: SessionKeyStore = current_app.extensions["vault_keys"]
    return store.get(session.get(SESSION_HANDLE_KEY), client_ip())


def lock_session(reason: str = "logout") -> None:
    store: SessionKeyStore = current_app.extensions["vault_keys"]
    store.destroy(session.get(SESSION_HANDLE_KEY), reason)
    session.clear()


def login_required(view):
    """Guard HTML routes: redirect to the unlock screen when locked."""

    @wraps(view)
    def wrapper(*args, **kwargs):
        if current_key() is None:
            session.clear()
            return redirect(url_for("main.unlock"))
        return view(*args, **kwargs)

    return wrapper


def api_login_required(view):
    """Guard JSON routes: return 401 rather than an HTML redirect.

    Separating these matters — a fetch() that silently follows a redirect to
    the login page and parses HTML as JSON produces a confusing client bug.
    """

    @wraps(view)
    def wrapper(*args, **kwargs):
        if current_key() is None:
            return jsonify({"error": "locked", "message": "Vault is locked. Sign in again."}), 401
        return view(*args, **kwargs)

    return wrapper


def log_event(level: int, event: str, **fields) -> None:
    """Structured security logging.

    Never log: passwords, derived keys, plaintext filenames, session handles.
    Filenames are considered secret in this design — the whole point of the
    encrypted metadata blob is that they never touch the disk in clear.
    """
    detail = " ".join(f"{k}={v}" for k, v in fields.items())
    security_log.log(level, "%s ip=%s %s", event, client_ip(), detail)


# ═════════════════════════════════════════════════════════════════════════════
# Password policy — the server-side twin of the browser's entropy meter
# ═════════════════════════════════════════════════════════════════════════════
# The HUD meter in main.js exists to teach and to give feedback. It is NOT the
# control. A disabled submit button stops nobody with curl, so the same
# estimate is recomputed here and the result is what actually decides.
#
# The estimator takes the MINIMUM across several attack models, because a real
# attacker picks the cheapest one. "Tr0ub4dor&3" looks like 72 bits of charset
# entropy and is worth about 28 once you model leetspeak over a dictionary.

COMMON_TOKENS = {
    "password", "passwd", "letmein", "welcome", "admin", "administrator", "root",
    "qwerty", "qwertyuiop", "asdfgh", "zxcvbn", "monkey", "dragon", "master",
    "sunshine", "princess", "football", "baseball", "iloveyou", "trustno",
    "secret", "secure", "vault", "login", "abc", "test", "guest", "user",
    "shadow", "michael", "jennifer", "superman", "batman", "hunter", "freedom",
    "whatever", "computer", "internet", "server", "system", "access", "changeme",
    "summer", "winter", "spring", "autumn", "january", "december", "hello",
}
_LEET = str.maketrans({"4": "a", "@": "a", "3": "e", "1": "i", "!": "i", "0": "o",
                       "$": "s", "5": "s", "7": "t", "+": "t", "8": "b"})


def estimate_entropy_bits(password: str) -> float:
    """Conservative entropy estimate in bits. Deliberately pessimistic."""
    if not password:
        return 0.0

    # Model A — charset search, discounted for low character variety.
    pool = 0
    if any(c.islower() for c in password):
        pool += 26
    if any(c.isupper() for c in password):
        pool += 26
    if any(c.isdigit() for c in password):
        pool += 10
    if any(not c.isalnum() for c in password):
        pool += 33
    import math

    charset_bits = len(password) * math.log2(pool or 1)

    # Model D — low-variety / repeated pattern. An attacker enumerating short
    # patterns and their repetitions cracks "aaaaaaaaaaaaaaaa" in single-digit
    # bits, no matter how long it is. Charge for the distinct characters plus
    # the length, not for every position.
    unique = len(set(password))
    pattern_bits = unique * math.log2(pool or 1) + math.log2(len(password))

    # Model B — dictionary: strip leetspeak, then charge a flat ~11 bits for
    # any span that is a known common token.
    flat = password.lower().translate(_LEET)
    dict_bits = charset_bits
    for token in COMMON_TOKENS:
        if len(token) >= 4 and token in flat:
            saved = len(token) * math.log2(pool or 1) - 11.0
            if saved > 0:
                dict_bits = min(dict_bits, charset_bits - saved)

    # Model C — passphrase: separated alphabetic words priced at ~12.9 bits
    # each (a 7776-word list), which is usually cheaper than charset search.
    import re

    words = [w for w in re.split(r"[\s\-_.,/]+", password) if len(w) >= 3 and w.isalpha()]
    phrase_bits = charset_bits
    if len(words) >= 3:
        phrase_bits = len(words) * 12.9 + max(0, len(password) - sum(len(w) for w in words)) * 2

    return max(0.0, min(charset_bits, dict_bits, phrase_bits, pattern_bits))


def check_password_policy(
    password: str, *, min_length: int, min_bits: int, waiver_length: int
) -> str | None:
    """Return an error message, or None if the password is acceptable."""
    if len(password) < min_length:
        return f"Master password must be at least {min_length} characters."

    bits = estimate_entropy_bits(password)
    if bits < min_bits:
        return (
            f"That password estimates at {bits:.0f} bits of entropy; "
            f"{min_bits} is the minimum. Add length or unpredictability."
        )

    # Composition is advisory above the passphrase waiver length. Forcing
    # symbols onto a 25-character passphrase makes it harder to remember
    # without making it meaningfully harder to guess — which is precisely why
    # NIST SP 800-63B dropped composition mandates.
    if len(password) < waiver_length:
        classes = sum(
            [
                any(c.islower() for c in password),
                any(c.isupper() for c in password),
                any(c.isdigit() for c in password),
                any(not c.isalnum() for c in password),
            ]
        )
        if classes < 3:
            return (
                "Use at least three of: lowercase, uppercase, digits, symbols — "
                f"or simply make it {waiver_length}+ characters."
            )
    return None
