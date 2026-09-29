"""
Secure Vault V2 — storage orchestration.

crypto_utils.py knows how to encrypt a stream; this module knows where the
containers live, how to enumerate them safely, and how to hold a multi-part
upload open across several HTTP requests.

WHY UPLOADS ARE CHUNKED BY THE BROWSER
────────────────────────────────────────────────────────────────────────────────
The requirement is "no plaintext on disk, ever". A normal multipart upload
breaks that promise twice before your code runs:

  1. Waitress buffers the whole request body before calling the WSGI app, and
     spills to a temporary file once it exceeds `inbuf_overflow`.
  2. Werkzeug's multipart parser spools large file parts to a SpooledTemporaryFile,
     which also lands on disk past its threshold.

Both write *plaintext*. So the browser slices the file into small parts
(4 MiB by default) and POSTs them sequentially as raw octet-streams. Each part
stays under both buffering thresholds, the server encrypts it the moment it
arrives, and the open StreamEncryptor carries state between requests. As a
bonus this gives honest progress reporting and a natural abort path.
"""

from __future__ import annotations

import logging
import re
import secrets
import threading
import time
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import BinaryIO

from .crypto_utils import (
    CryptoError,
    KdfParams,
    StreamEncryptor,
    read_metadata,
    secure_shred,
)

log = logging.getLogger("vault.storage")

CONTAINER_SUFFIX = ".svlt"
VAULT_META_NAME = "vault.meta"
# A container ID is exactly 32 lowercase hex characters. Anything else is
# rejected before it is ever concatenated into a path.
FILE_ID_RE = re.compile(r"^[0-9a-f]{32}$")


class VaultError(Exception):
    """Storage-layer failure that is safe to surface to the user."""


# ═════════════════════════════════════════════════════════════════════════════
# Filename hygiene
# ═════════════════════════════════════════════════════════════════════════════
def sanitize_filename(raw: str, max_len: int = 200) -> str:
    """Normalise a client-supplied filename for safe storage and display.

    The name is only ever stored *inside* the encrypted metadata blob and is
    never used to build a path, so this is display hygiene rather than the
    path-traversal defence (that is `resolve_container` below). We still strip
    directory components and control characters, because a name like
    `../../etc/passwd` or one containing a right-to-left override character is
    a social-engineering vector in the file table.
    """
    name = unicodedata.normalize("NFKC", raw or "").strip()
    name = name.replace("\\", "/").split("/")[-1]           # drop any path parts
    name = "".join(ch for ch in name if ch.isprintable())   # drop control/RTL-override
    name = name.replace("\u202e", "").replace("\u200f", "")
    if name in {"", ".", ".."}:
        name = "unnamed"
    if len(name) > max_len:
        stem, dot, ext = name.rpartition(".")
        if dot and len(ext) <= 10:
            name = stem[: max_len - len(ext) - 1] + "." + ext
        else:
            name = name[:max_len]
    return name


# ═════════════════════════════════════════════════════════════════════════════
# Upload sessions
# ═════════════════════════════════════════════════════════════════════════════
@dataclass
class UploadSession:
    upload_id: str
    file_id: str
    path: Path
    encryptor: StreamEncryptor
    handle: BinaryIO
    declared_size: int
    filename: str
    received: int = 0
    next_part: int = 0
    started_at: float = field(default_factory=time.time)
    owner: str = ""
    lock: threading.Lock = field(default_factory=threading.Lock)


class VaultStore:
    """Everything the application does with the encrypted storage directory."""

    def __init__(
        self,
        storage_dir: Path,
        *,
        chunk_size: int,
        shred_passes: int,
        max_file_bytes: int,
        upload_ttl: int,
        max_uploads: int,
    ) -> None:
        self.storage_dir = Path(storage_dir).resolve()
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        # 0o700: owner-only. Defence in depth for the multi-user host case.
        try:
            self.storage_dir.chmod(0o700)
        except OSError:
            pass
        self.chunk_size = chunk_size
        self.shred_passes = shred_passes
        self.max_file_bytes = max_file_bytes
        self.upload_ttl = upload_ttl
        self.max_uploads = max_uploads
        self._uploads: dict[str, UploadSession] = {}
        self._lock = threading.RLock()

    # ── vault metadata ───────────────────────────────────────────────────────
    @property
    def meta_path(self) -> Path:
        return self.storage_dir / VAULT_META_NAME

    def is_initialized(self) -> bool:
        return self.meta_path.is_file()

    def load_meta(self) -> dict:
        import json

        with open(self.meta_path, "r", encoding="utf-8") as fh:
            return json.load(fh)

    def save_meta(self, metadata: dict) -> None:
        """Write vault.meta atomically so a crash cannot leave it half-written.

        A truncated vault.meta means the salt is gone, which means every file
        in the vault is permanently unrecoverable. Atomic replace is not
        optional here.
        """
        import json

        tmp = self.meta_path.with_suffix(".tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(metadata, fh, indent=2)
            fh.flush()
            import os

            os.fsync(fh.fileno())
        tmp.replace(self.meta_path)
        try:
            self.meta_path.chmod(0o600)
        except OSError:
            pass

    # ── path safety ──────────────────────────────────────────────────────────
    def resolve_container(self, file_id: str) -> Path:
        """Turn a client-supplied ID into a path — or refuse.

        Two independent checks, because defence in depth on path handling is
        cheap and traversal bugs are catastrophic:

          1. Whitelist the ID against a strict regex. `..`, `/`, NUL bytes,
             absolute paths and URL-encoded tricks all fail this immediately.
          2. Resolve the final path and confirm its parent really is the
             storage directory. This catches symlinks planted inside storage/
             that would otherwise redirect a read outside the vault.
        """
        if not isinstance(file_id, str) or not FILE_ID_RE.match(file_id):
            raise VaultError("invalid file id")
        candidate = (self.storage_dir / f"{file_id}{CONTAINER_SUFFIX}").resolve()
        if candidate.parent != self.storage_dir:
            raise VaultError("path escapes storage directory")
        if candidate.is_symlink():
            raise VaultError("refusing to follow symlink")
        return candidate

    def container_path_checked(self, file_id: str) -> Path:
        path = self.resolve_container(file_id)
        if not path.is_file():
            raise VaultError("file not found")
        return path

    # ── listing ──────────────────────────────────────────────────────────────
    def list_files(self, kek: bytes) -> list[dict]:
        """Decrypt every container's header to build the file table.

        Cost is one AES-GCM unwrap plus one small decrypt per file — microseconds.
        The expensive Argon2 step happened once at unlock. We deliberately keep
        no plaintext index file: an index would reintroduce exactly the metadata
        leak the encrypted headers exist to prevent.
        """
        rows: list[dict] = []
        for path in sorted(self.storage_dir.glob(f"*{CONTAINER_SUFFIX}")):
            if path.is_symlink() or not path.is_file():
                continue
            try:
                meta = read_metadata(path, kek)
            except (CryptoError, OSError, KeyError, ValueError) as exc:
                log.warning("skipping unreadable container %s: %s", path.name, exc)
                continue
            rows.append(
                {
                    "file_id": meta["file_id"],
                    "name": meta.get("name", "unnamed"),
                    "size": int(meta.get("size", 0)),
                    "mime": meta.get("mime", "application/octet-stream"),
                    "created": meta.get("created", ""),
                    "stored_size": path.stat().st_size,
                }
            )
        rows.sort(key=lambda r: r["created"], reverse=True)
        return rows

    # ── upload lifecycle ─────────────────────────────────────────────────────
    def begin_upload(
        self,
        kek: bytes,
        *,
        filename: str,
        size: int,
        mime: str,
        kdf_params: KdfParams,
        owner: str = "",
    ) -> UploadSession:
        if size < 0 or size > self.max_file_bytes:
            raise VaultError("file exceeds the configured size limit")

        self.purge_stale_uploads()
        with self._lock:
            if len(self._uploads) >= self.max_uploads:
                raise VaultError("too many uploads in flight; try again shortly")

        upload_id = secrets.token_urlsafe(24)
        created = datetime.now(timezone.utc).isoformat(timespec="seconds")

        # Open the destination exclusively ('xb'): if the random ID somehow
        # collided with an existing container we fail instead of overwriting it.
        file_id = secrets.token_hex(16)
        path = self.resolve_container(file_id)
        handle = open(path, "xb")
        try:
            path.chmod(0o600)
        except OSError:
            pass

        try:
            encryptor = StreamEncryptor(
                handle,
                kek,
                filename=filename,
                size=size,
                mime=mime,
                created=created,
                kdf_params=kdf_params,
                chunk_size=self.chunk_size,
                file_id=file_id,
            )
        except Exception:
            handle.close()
            secure_shred(path, passes=1)
            raise

        sess = UploadSession(
            upload_id=upload_id,
            file_id=file_id,
            path=path,
            encryptor=encryptor,
            handle=handle,
            declared_size=size,
            filename=filename,
            owner=owner,
        )
        with self._lock:
            self._uploads[upload_id] = sess
        return sess

    def get_upload(self, upload_id: str, owner: str = "") -> UploadSession:
        with self._lock:
            sess = self._uploads.get(upload_id)
        if sess is None:
            raise VaultError("unknown or expired upload session")
        # Bind the session to the handle that created it, so one signed-in
        # client cannot feed bytes into another's in-flight upload.
        if sess.owner and owner and sess.owner != owner:
            raise VaultError("upload session does not belong to this session")
        return sess

    def write_part(self, sess: UploadSession, index: int, data: bytes) -> int:
        """Encrypt and append one upload part. Parts must arrive in order."""
        with sess.lock:
            if index != sess.next_part:
                raise VaultError(
                    f"out-of-order part: expected {sess.next_part}, received {index}"
                )
            if sess.received + len(data) > sess.declared_size:
                raise VaultError("upload exceeds declared size")
            sess.encryptor.update(data)
            sess.received += len(data)
            sess.next_part += 1
            return sess.received

    def finish_upload(self, sess: UploadSession) -> dict:
        with sess.lock:
            try:
                result = sess.encryptor.finalize()
            except CryptoError:
                self.abort_upload(sess, locked=True)
                raise
            finally:
                if not sess.handle.closed:
                    sess.handle.close()
        with self._lock:
            self._uploads.pop(sess.upload_id, None)
        return {
            "file_id": result["file_id"],
            "name": sess.filename,
            "size": sess.declared_size,
        }

    def abort_upload(self, sess: UploadSession, locked: bool = False) -> None:
        """Cancel an upload and shred the partial ciphertext."""

        def _cleanup() -> None:
            try:
                if not sess.handle.closed:
                    sess.handle.close()
            except OSError:
                pass
            # One overwrite pass is enough: the partial container's DEK exists
            # only in this process's RAM and dies with the session.
            secure_shred(sess.path, passes=1)

        if locked:
            _cleanup()
        else:
            with sess.lock:
                _cleanup()
        with self._lock:
            self._uploads.pop(sess.upload_id, None)

    def purge_stale_uploads(self) -> None:
        """Drop abandoned sessions so a client that vanishes cannot leak disk."""
        now = time.time()
        with self._lock:
            stale = [s for s in self._uploads.values() if now - s.started_at > self.upload_ttl]
        for sess in stale:
            log.info("purging stale upload session")
            self.abort_upload(sess)

    def abort_uploads_for(self, owner: str) -> None:
        """Cancel every in-flight upload belonging to a session being locked."""
        with self._lock:
            owned = [s for s in self._uploads.values() if s.owner == owner]
        for sess in owned:
            self.abort_upload(sess)

    # ── deletion ─────────────────────────────────────────────────────────────
    def delete_file(self, file_id: str) -> None:
        path = self.container_path_checked(file_id)
        secure_shred(path, passes=self.shred_passes)
