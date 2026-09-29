"""
Secure Vault V2 — production entry point.

Run with:  python run.py

Why waitress and not `flask run`?
────────────────────────────────────────────────────────────────────────────────
Flask's built-in server is a development convenience: single-threaded by
default, no request limits, and its own documentation tells you not to expose
it. Waitress is a pure-Python, production-grade WSGI server with proper thread
pooling, request buffering limits, and slow-client protection — and unlike
gunicorn it runs identically on Linux, macOS and Windows.

BUFFERING AND THE "NO PLAINTEXT ON DISK" GUARANTEE
────────────────────────────────────────────────────────────────────────────────
Waitress reads a request fully before invoking the application, and spills to a
temporary file once the body exceeds `inbuf_overflow`. That temp file would
contain *plaintext*. Two settings keep us honest:

  inbuf_overflow  — set above the client's upload part size, so a part is
                    always held in memory and never spilled to disk.
  outbuf_overflow — the matching limit for responses. A slow client pulling a
                    large download could otherwise make waitress buffer
                    decrypted plaintext to a temp file.

If you put a reverse proxy in front of this (recommended for anything beyond
loopback), check its buffering settings too — nginx's `proxy_buffering` and
`client_body_buffer_size` have exactly the same property.
"""

from __future__ import annotations

import sys

from waitress import serve

from app import create_app
from config import Config

app = create_app()


def main() -> int:
    part = Config.UPLOAD_PART_BYTES
    # Headroom over the part size so a part never touches the spill file.
    inbuf = max(part * 2, 8 * 1024 * 1024)

    banner = f"""
  Secure Vault V2
  ───────────────────────────────────────────────
  listening   http://{Config.HOST}:{Config.PORT}
  storage     {Config.STORAGE_DIR}
  audit log   {Config.LOG_DIR / 'security.log'}
  argon2id    t={Config.ARGON2_TIME_COST} m={Config.ARGON2_MEMORY_COST // 1024}MiB p={Config.ARGON2_PARALLELISM}
  threads     {Config.THREADS}
  https       {'enforced' if Config.FORCE_HTTPS else 'off (loopback only)'}
"""
    print(banner)

    if Config.HOST not in {"127.0.0.1", "localhost", "::1"} and not Config.FORCE_HTTPS:
        print(
            "  WARNING: bound to a non-loopback address without HTTPS.\n"
            "  Set VAULT_FORCE_HTTPS=1 and terminate TLS in front of this server,\n"
            "  or your master password crosses the network in the clear.\n"
        )

    serve(
        app,
        host=Config.HOST,
        port=Config.PORT,
        threads=Config.THREADS,
        inbuf_overflow=inbuf,
        outbuf_overflow=inbuf,
        max_request_body_size=Config.MAX_CONTENT_LENGTH + 1024,
        # Drop clients that dribble bytes to hold a thread open (Slowloris).
        channel_timeout=120,
        cleanup_interval=30,
        # Do not advertise the server version to anyone probing the port.
        ident="vault",
        # X-Forwarded-* is only honoured when you explicitly configure a
        # trusted proxy; see config.TRUST_PROXY_HEADERS.
        clear_untrusted_proxy_headers=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
