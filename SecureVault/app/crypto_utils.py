"""
Secure Vault V2 — cryptographic core.

This module is deliberately framework-free: it has no idea Flask exists. That
makes it independently testable and independently auditable, which is how
crypto code should be structured.

═══════════════════════════════════════════════════════════════════════════════
THE DESIGN IN ONE PARAGRAPH
═══════════════════════════════════════════════════════════════════════════════
The master password is stretched with **Argon2id** into a 256-bit Key
Encryption Key (KEK). The KEK never encrypts file data directly. Instead every
file gets its own random 256-bit Data Encryption Key (DEK); the DEK is wrapped
(encrypted) with the KEK and stored in the file's header. File bytes are then
encrypted with the DEK in 64 KiB chunks using AES-256-GCM.

Why the two-level (envelope) scheme?
  1. Key rotation: changing the master password only requires re-wrapping a
     few hundred bytes per file, not re-encrypting terabytes.
  2. Nonce hygiene: AES-GCM catastrophically fails if a (key, nonce) pair is
     ever reused. A fresh random DEK per file means the nonce counter can
     safely restart at zero for every file.
  3. Blast radius: compromising one DEK exposes exactly one file.

ON-DISK FILE LAYOUT
───────────────────────────────────────────────────────────────────────────────
  offset  size   field
  0       8      MAGIC        b"SVLTv2\\x00\\x00"
  8       1      VERSION      0x02
  9       4      HEADER_LEN   uint32 big-endian
  13      N      HEADER       UTF-8 JSON (see _build_header)
  13+N    ...    CHUNKS       repeated: [uint32 ct_len][ciphertext || 16-byte tag]

The JSON header is *cleartext* and contains: KDF parameters, the KEK-wrapped
DEK, the nonce prefix, the chunk size, and the DEK-encrypted metadata blob
(original filename, size, MIME type). So an attacker holding the disk learns
the approximate size of each object and nothing else — not even the filenames.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterator

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ── Format constants ─────────────────────────────────────────────────────────
MAGIC = b"SVLTv2\x00\x00"        # 8 bytes, identifies the container format
FORMAT_VERSION = 2
KEY_LEN = 32                     # 32 bytes = AES-256
NONCE_LEN = 12                   # 96 bits: the *only* nonce size GCM is proven for
TAG_LEN = 16                     # 128-bit authentication tag (never truncate this)
NONCE_PREFIX_LEN = 8             # 8 random bytes + 4-byte counter = 12-byte nonce
SALT_LEN = 16                    # 128-bit Argon2 salt
DEFAULT_CHUNK_SIZE = 64 * 1024
MAX_HEADER_BYTES = 64 * 1024     # DoS guard: refuse absurd header lengths
HEADER_PREFIX_LEN = len(MAGIC) + 1 + 4

# Domain-separation tags. Every distinct use of a key gets a distinct AAD
# prefix so a ciphertext produced for one purpose can never be replayed into
# another context (e.g. a wrapped DEK cannot be fed in as a metadata blob).
AAD_DEK_WRAP = b"SVLT2|dek-wrap"
AAD_METADATA = b"SVLT2|metadata"
AAD_CHUNK = b"SVLT2|chunk"
AAD_VERIFIER = b"SVLT2|verifier"

VERIFIER_PLAINTEXT = b"secure-vault-v2::unlock-check"


class CryptoError(Exception):
    """Raised for any cryptographic or container-format failure."""


class IntegrityError(CryptoError):
    """Raised when authentication fails — i.e. the data was tampered with."""


# ── small helpers ────────────────────────────────────────────────────────────
def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


# ═════════════════════════════════════════════════════════════════════════════
# 1. KEY DERIVATION — Argon2id
# ═════════════════════════════════════════════════════════════════════════════
@dataclass(frozen=True)
class KdfParams:
    """Argon2id cost parameters plus the per-vault salt.

    time_cost     — number of passes over memory (raises CPU cost linearly)
    memory_cost   — KiB of RAM required per guess (this is the GPU killer)
    parallelism   — independent lanes; match to available cores
    salt          — random per vault, stops precomputed rainbow tables and
                    ensures two vaults with the same password get different keys
    """

    time_cost: int
    memory_cost: int
    parallelism: int
    salt: bytes

    def to_dict(self) -> dict:
        return {
            "alg": "argon2id",
            "t": self.time_cost,
            "m": self.memory_cost,
            "p": self.parallelism,
            "salt": _b64e(self.salt),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "KdfParams":
        if data.get("alg") != "argon2id":
            raise CryptoError(f"unsupported KDF: {data.get('alg')!r}")
        return cls(
            time_cost=int(data["t"]),
            memory_cost=int(data["m"]),
            parallelism=int(data["p"]),
            salt=_b64d(data["salt"]),
        )

    @classmethod
    def generate(cls, *, time_cost: int, memory_cost: int, parallelism: int) -> "KdfParams":
        return cls(time_cost, memory_cost, parallelism, secrets.token_bytes(SALT_LEN))


def derive_key(password: str, params: KdfParams) -> bytes:
    """Stretch a human password into a 256-bit AES key with Argon2id.

    Why Argon2id and not PBKDF2 or bcrypt?
      • PBKDF2 is pure CPU work — a GPU runs ~10^9 guesses/sec against it.
      • bcrypt uses only 4 KiB of memory, which fits in GPU cache.
      • Argon2id is *memory-hard*: at 256 MiB per guess, a 24 GB GPU can only
        run ~90 guesses in parallel instead of ~10,000. The 'id' variant mixes
        Argon2i's side-channel resistance with Argon2d's GPU resistance, and is
        the variant RFC 9106 recommends when you have no reason to choose
        otherwise.

    hash_secret_raw returns raw key bytes (not the encoded `$argon2id$...`
    string) — exactly what we need to feed straight into AES-256.
    """
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=params.salt,
        time_cost=params.time_cost,
        memory_cost=params.memory_cost,
        parallelism=params.parallelism,
        hash_len=KEY_LEN,
        type=Type.ID,
    )


# ═════════════════════════════════════════════════════════════════════════════
# 2. VAULT METADATA — create / unlock
# ═════════════════════════════════════════════════════════════════════════════
def create_vault_metadata(password: str, params: KdfParams) -> tuple[dict, bytes]:
    """Initialise a new vault. Returns (metadata_to_store, derived KEK).

    The metadata contains a *verifier*: a known constant encrypted under the
    KEK. To check a password we try to decrypt it — if the GCM tag validates,
    the key (and therefore the password) is correct. Note that we never store
    a password hash the attacker could crack independently of the KDF; the
    verifier costs a full Argon2id evaluation to test, exactly like the real
    key derivation does.
    """
    kek = derive_key(password, params)
    nonce = secrets.token_bytes(NONCE_LEN)
    verifier_ct = AESGCM(kek).encrypt(nonce, VERIFIER_PLAINTEXT, AAD_VERIFIER)
    metadata = {
        "version": FORMAT_VERSION,
        "kdf": params.to_dict(),
        "verifier": {"nonce": _b64e(nonce), "ct": _b64e(verifier_ct)},
    }
    return metadata, kek


def unlock_vault(metadata: dict, password: str) -> bytes | None:
    """Return the KEK if the password is correct, else None.

    The InvalidTag exception *is* the authentication check. We never compare
    bytes ourselves, so there is no timing side channel to leak: AES-GCM tag
    comparison inside OpenSSL is constant-time.
    """
    params = KdfParams.from_dict(metadata["kdf"])
    candidate = derive_key(password, params)
    try:
        plaintext = AESGCM(candidate).decrypt(
            _b64d(metadata["verifier"]["nonce"]),
            _b64d(metadata["verifier"]["ct"]),
            AAD_VERIFIER,
        )
    except InvalidTag:
        return None
    return candidate if plaintext == VERIFIER_PLAINTEXT else None


# ═════════════════════════════════════════════════════════════════════════════
# 3. NONCE CONSTRUCTION
# ═════════════════════════════════════════════════════════════════════════════
def _chunk_nonce(prefix: bytes, index: int) -> bytes:
    """Build a 96-bit nonce as [8 random bytes][4-byte big-endian counter].

    THE CARDINAL RULE OF GCM: never reuse a (key, nonce) pair. Reuse leaks the
    XOR of two plaintexts *and* allows forging the authentication tag for that
    key forever.

    We get uniqueness two ways at once:
      • the DEK is freshly random for every file, and
      • the counter is strictly monotonic within a file.
    The random prefix is belt-and-braces: even if a DEK were somehow reused,
    the 64-bit prefix makes a collision vanishingly unlikely.

    A 32-bit counter caps a file at 2^32 chunks × 64 KiB = 256 TiB, which the
    explicit bound below enforces rather than silently wrapping.
    """
    if not 0 <= index < 2**32:
        raise CryptoError("chunk counter overflow")
    return prefix + struct.pack(">I", index)


def _chunk_aad(file_id: str, header_digest: bytes, index: int, is_final: bool) -> bytes:
    """Additional Authenticated Data bound into every chunk's GCM tag.

    AAD is authenticated but not encrypted. By binding these four values we
    defeat four distinct rearrangement attacks that raw per-chunk encryption
    would otherwise allow:

      file_id       → chunks cannot be moved between files ("splicing")
      header_digest → the header cannot be swapped or edited ("header substitution")
      index         → chunks cannot be reordered ("permutation")
      is_final      → the tail cannot be cut off ("truncation")

    That last flag is the subtle one. Without it, an attacker could delete the
    final 40 chunks of your file and every remaining chunk would still verify
    perfectly, because each chunk is independently authenticated. Marking the
    last chunk means a truncated file fails at the point where the expected
    final chunk is missing.
    """
    return b"|".join(
        [
            AAD_CHUNK,
            file_id.encode("ascii"),
            header_digest,
            struct.pack(">Q", index),
            b"\x01" if is_final else b"\x00",
        ]
    )


def chunk_count_for(size: int, chunk_size: int) -> int:
    """Number of chunks a plaintext of `size` bytes produces.

    An empty file still produces one (empty, final) chunk so that even a
    zero-byte file carries an authentication tag.
    """
    if size <= 0:
        return 1
    return (size + chunk_size - 1) // chunk_size


# ═════════════════════════════════════════════════════════════════════════════
# 4. HEADER
# ═════════════════════════════════════════════════════════════════════════════
@dataclass
class FileHeader:
    """Parsed, authenticated view of an encrypted container's header."""

    file_id: str
    dek: bytes
    nonce_prefix: bytes
    chunk_size: int
    metadata: dict          # {'name', 'size', 'mime', 'created'}
    header_digest: bytes
    data_offset: int        # byte offset where chunk framing begins


def _build_header(
    *,
    file_id: str,
    kek: bytes,
    dek: bytes,
    nonce_prefix: bytes,
    chunk_size: int,
    kdf_params: KdfParams,
    metadata: dict,
) -> bytes:
    """Serialise the cleartext JSON header containing the wrapped DEK."""
    # (a) Wrap the DEK under the KEK. AAD binds the wrap to this file_id, so a
    #     wrapped key lifted from one container cannot be pasted into another.
    wrap_nonce = secrets.token_bytes(NONCE_LEN)
    wrapped_dek = AESGCM(kek).encrypt(
        wrap_nonce, dek, AAD_DEK_WRAP + b"|" + file_id.encode("ascii")
    )

    # (b) Encrypt the metadata under the DEK. This is what keeps *filenames*
    #     off the disk — the container is named after a random ID, and the real
    #     name only exists inside this ciphertext.
    meta_nonce = secrets.token_bytes(NONCE_LEN)
    meta_ct = AESGCM(dek).encrypt(
        meta_nonce,
        json.dumps(metadata, separators=(",", ":"), sort_keys=True).encode("utf-8"),
        AAD_METADATA + b"|" + file_id.encode("ascii"),
    )

    header = {
        "v": FORMAT_VERSION,
        "file_id": file_id,
        "kdf": kdf_params.to_dict(),
        "dek": {"nonce": _b64e(wrap_nonce), "ct": _b64e(wrapped_dek)},
        "np": _b64e(nonce_prefix),
        "cs": chunk_size,
        "meta": {"nonce": _b64e(meta_nonce), "ct": _b64e(meta_ct)},
    }
    # sort_keys + compact separators make the serialisation deterministic,
    # which matters because we hash these exact bytes into every chunk's AAD.
    return json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")


def read_header(fh: BinaryIO, kek: bytes) -> FileHeader:
    """Parse and authenticate a container header. Leaves fh at the first chunk."""
    fh.seek(0)
    prefix = fh.read(HEADER_PREFIX_LEN)
    if len(prefix) < HEADER_PREFIX_LEN or prefix[:8] != MAGIC:
        raise CryptoError("not a Secure Vault container")
    version = prefix[8]
    if version != FORMAT_VERSION:
        raise CryptoError(f"unsupported container version {version}")
    (header_len,) = struct.unpack(">I", prefix[9:13])
    if not 0 < header_len <= MAX_HEADER_BYTES:
        raise CryptoError("header length out of range")

    header_bytes = fh.read(header_len)
    if len(header_bytes) != header_len:
        raise CryptoError("truncated header")

    # The digest covers the *raw bytes* we just read, so any edit to the header
    # — even one that still parses as valid JSON — invalidates every chunk tag.
    header_digest = hashlib.sha256(header_bytes).digest()

    try:
        header = json.loads(header_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CryptoError("malformed header JSON") from exc

    file_id = str(header["file_id"])
    chunk_size = int(header["cs"])
    if not 0 < chunk_size <= 1024 * 1024:
        raise CryptoError("implausible chunk size")

    # Unwrap the DEK. A wrong master password fails right here with InvalidTag.
    try:
        dek = AESGCM(kek).decrypt(
            _b64d(header["dek"]["nonce"]),
            _b64d(header["dek"]["ct"]),
            AAD_DEK_WRAP + b"|" + file_id.encode("ascii"),
        )
    except InvalidTag as exc:
        raise IntegrityError("cannot unwrap file key (wrong password or tampering)") from exc

    try:
        meta_raw = AESGCM(dek).decrypt(
            _b64d(header["meta"]["nonce"]),
            _b64d(header["meta"]["ct"]),
            AAD_METADATA + b"|" + file_id.encode("ascii"),
        )
    except InvalidTag as exc:
        raise IntegrityError("metadata failed authentication") from exc

    return FileHeader(
        file_id=file_id,
        dek=dek,
        nonce_prefix=_b64d(header["np"]),
        chunk_size=chunk_size,
        metadata=json.loads(meta_raw.decode("utf-8")),
        header_digest=header_digest,
        data_offset=HEADER_PREFIX_LEN + header_len,
    )


# ═════════════════════════════════════════════════════════════════════════════
# 5. STREAMING ENCRYPTION
# ═════════════════════════════════════════════════════════════════════════════
class StreamEncryptor:
    """Encrypts an arbitrarily large stream into a container, chunk by chunk.

    Usage:
        enc = StreamEncryptor(fh, kek, filename="x.zip", size=n, ...)
        enc.update(b"...")   # call as many times as you like
        enc.finalize()

    Memory usage is bounded by `chunk_size` regardless of file size, so a 5 GiB
    upload costs ~64 KiB of RAM. Plaintext is never written anywhere: bytes go
    straight from the socket into this object and out as ciphertext.
    """

    def __init__(
        self,
        dest: BinaryIO,
        kek: bytes,
        *,
        filename: str,
        size: int,
        mime: str,
        created: str,
        kdf_params: KdfParams,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        file_id: str | None = None,
    ) -> None:
        if size < 0:
            raise CryptoError("negative size")

        self.file_id = file_id or secrets.token_hex(16)
        self.declared_size = size
        self.chunk_size = chunk_size
        self._dest = dest
        self._buffer = bytearray()
        self._index = 0
        self._plain_len = 0
        self._finalized = False

        # Fresh random DEK — this is the per-file key described at the top.
        self._dek = secrets.token_bytes(KEY_LEN)
        self._aesgcm = AESGCM(self._dek)
        self._nonce_prefix = secrets.token_bytes(NONCE_PREFIX_LEN)
        self._last_index = chunk_count_for(size, chunk_size) - 1

        metadata = {"name": filename, "size": size, "mime": mime, "created": created}
        header_bytes = _build_header(
            file_id=self.file_id,
            kek=kek,
            dek=self._dek,
            nonce_prefix=self._nonce_prefix,
            chunk_size=chunk_size,
            kdf_params=kdf_params,
            metadata=metadata,
        )
        self._header_digest = hashlib.sha256(header_bytes).digest()

        dest.write(MAGIC)
        dest.write(bytes([FORMAT_VERSION]))
        dest.write(struct.pack(">I", len(header_bytes)))
        dest.write(header_bytes)

    # ── internal ─────────────────────────────────────────────────────────────
    def _emit(self, plaintext: bytes, is_final: bool) -> None:
        """Seal one chunk and write it with a 4-byte length prefix."""
        nonce = _chunk_nonce(self._nonce_prefix, self._index)
        aad = _chunk_aad(self.file_id, self._header_digest, self._index, is_final)
        ciphertext = self._aesgcm.encrypt(nonce, plaintext, aad)
        self._dest.write(struct.pack(">I", len(ciphertext)))
        self._dest.write(ciphertext)
        self._index += 1

    # ── public ───────────────────────────────────────────────────────────────
    def update(self, data: bytes) -> None:
        """Feed plaintext in. Emits full chunks as soon as enough data arrives."""
        if self._finalized:
            raise CryptoError("encryptor already finalized")
        self._plain_len += len(data)
        if self._plain_len > self.declared_size:
            # The client said N bytes and sent more. Refuse: the chunk plan
            # (and therefore the final-chunk marker) was computed from N.
            raise CryptoError("stream longer than declared size")
        self._buffer.extend(data)

        # Stop one chunk short: the last chunk must be emitted by finalize()
        # so it can carry the is_final marker.
        while self._index < self._last_index and len(self._buffer) >= self.chunk_size:
            block = bytes(self._buffer[: self.chunk_size])
            del self._buffer[: self.chunk_size]
            self._emit(block, is_final=False)

    def finalize(self) -> dict:
        """Emit the final chunk and return the plaintext metadata."""
        if self._finalized:
            raise CryptoError("encryptor already finalized")
        if self._plain_len != self.declared_size:
            raise CryptoError(
                f"size mismatch: declared {self.declared_size}, received {self._plain_len}"
            )
        self._emit(bytes(self._buffer), is_final=True)
        self._buffer.clear()
        self._finalized = True
        self._dest.flush()
        # fsync so the ciphertext is durable before we report success.
        try:
            os.fsync(self._dest.fileno())
        except (OSError, AttributeError):
            pass
        return {"file_id": self.file_id, "size": self.declared_size}


# ═════════════════════════════════════════════════════════════════════════════
# 6. STREAMING DECRYPTION
# ═════════════════════════════════════════════════════════════════════════════
def iter_decrypted(path: Path, kek: bytes) -> Iterator[bytes]:
    """Yield plaintext chunks from a container.

    This is a generator, so Flask can stream a multi-gigabyte download straight
    to the socket without ever materialising the plaintext in RAM or on disk.

    Every chunk is authenticated *before* it is yielded, so a caller can never
    be handed a byte that failed verification. (The classic mistake here is
    "decrypt then verify" — we rely on AESGCM.decrypt, which verifies the tag
    and only then returns plaintext.)
    """
    with open(path, "rb") as fh:
        header = read_header(fh, kek)
        expected = chunk_count_for(int(header.metadata["size"]), header.chunk_size)
        aesgcm = AESGCM(header.dek)

        for index in range(expected):
            raw_len = fh.read(4)
            if len(raw_len) != 4:
                raise IntegrityError(f"container truncated at chunk {index}")
            (ct_len,) = struct.unpack(">I", raw_len)
            if not TAG_LEN <= ct_len <= header.chunk_size + TAG_LEN:
                raise IntegrityError("chunk length out of range")
            ciphertext = fh.read(ct_len)
            if len(ciphertext) != ct_len:
                raise IntegrityError(f"container truncated inside chunk {index}")

            is_final = index == expected - 1
            nonce = _chunk_nonce(header.nonce_prefix, index)
            aad = _chunk_aad(header.file_id, header.header_digest, index, is_final)
            try:
                yield aesgcm.decrypt(nonce, ciphertext, aad)
            except InvalidTag as exc:
                raise IntegrityError(f"chunk {index} failed authentication") from exc

        # Trailing bytes mean somebody appended data. Fail loudly.
        if fh.read(1):
            raise IntegrityError("unexpected trailing data after final chunk")


def read_metadata(path: Path, kek: bytes) -> dict:
    """Cheaply read one container's decrypted metadata (for the file listing)."""
    with open(path, "rb") as fh:
        header = read_header(fh, kek)
        meta = dict(header.metadata)
        meta["file_id"] = header.file_id
        return meta


# ═════════════════════════════════════════════════════════════════════════════
# 7. SECURE DELETION
# ═════════════════════════════════════════════════════════════════════════════
def secure_shred(path: Path, passes: int = 3, block: int = 1024 * 1024) -> None:
    """Overwrite a file's bytes, then unlink it.

    Passes: random, random, …, then a final pass of zeros so the residual
    on-disk pattern carries no information at all.

    ── HONEST LIMITATIONS (know these before you claim this in an interview) ──
    Overwrite-in-place assumes the filesystem writes new bytes to the *same
    physical sectors*. That assumption holds for a traditional journalled FS on
    a spinning disk. It does NOT hold for:
      • SSDs / NVMe — the FTL's wear-levelling silently relocates writes, so
        the original NAND pages survive until garbage collection.
      • Copy-on-write filesystems (Btrfs, ZFS, APFS) and any snapshot.
      • Journalled metadata, RAID rebuilds, VM/host-level thin provisioning.

    On such media the only reliable erasure is **crypto-shredding**, which this
    design already gives you for free: destroy the key and the ciphertext is
    noise. Overwriting is defence in depth on top of that, not the primary
    control. For whole-device erasure on SSDs, use ATA Secure Erase or
    `nvme format --ses=1`.
    """
    if not path.is_file():
        return
    size = path.stat().st_size

    try:
        # buffering=0 → writes go to the OS immediately, not into Python's
        # userspace buffer where they could be coalesced or reordered.
        with open(path, "r+b", buffering=0) as fh:
            for pass_no in range(max(1, passes)):
                fh.seek(0)
                remaining = size
                use_zeros = pass_no == passes - 1
                while remaining > 0:
                    n = min(block, remaining)
                    fh.write(b"\x00" * n if use_zeros else os.urandom(n))
                    remaining -= n
                fh.flush()
                os.fsync(fh.fileno())  # force the platter/NAND write, not just page cache
            fh.seek(0)
            fh.truncate(0)
            os.fsync(fh.fileno())
    except OSError:
        # Even if overwriting fails we still unlink — a partially shredded
        # ciphertext with a destroyed key is already unrecoverable.
        pass

    # Rename to a random name before unlinking so the old directory entry
    # (which may persist in the journal) reveals nothing about the container.
    try:
        decoy = path.with_name(secrets.token_hex(16) + ".tmp")
        path.rename(decoy)
        decoy.unlink()
    except OSError:
        path.unlink(missing_ok=True)
