"""
Secure Vault V2 — verification suite.

Run:  python -m pytest tests/ -v     (or simply: python tests/test_vault.py)

These are the tests that matter for a crypto application: not "does the button
work" but "does tampering get caught", "does truncation get caught", "is the
path traversal blocked", "does the lockout actually lock".

The Argon2 cost is dialled down here so the suite runs in seconds. Never do
that outside tests.
"""

from __future__ import annotations

import io
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest  # noqa: E402

from app.crypto_utils import (  # noqa: E402
    IntegrityError,
    KdfParams,
    StreamEncryptor,
    create_vault_metadata,
    iter_decrypted,
    read_metadata,
    secure_shred,
    unlock_vault,
)

FAST_KDF = dict(time_cost=1, memory_cost=8, parallelism=1)


def _params() -> KdfParams:
    return KdfParams.generate(**FAST_KDF)


def _write(path: Path, kek: bytes, params: KdfParams, data: bytes, chunk_size: int = 1024) -> str:
    with open(path, "wb") as fh:
        enc = StreamEncryptor(
            fh, kek, filename="secret.bin", size=len(data), mime="application/octet-stream",
            created="2026-01-01T00:00:00+00:00", kdf_params=params, chunk_size=chunk_size,
        )
        for i in range(0, max(1, len(data)), 500):
            enc.update(data[i : i + 500])
        if not data:
            enc.update(b"")
        enc.finalize()
        return enc.file_id


# ── Key derivation ───────────────────────────────────────────────────────────
def test_unlock_accepts_correct_password_and_rejects_wrong():
    params = _params()
    meta, kek = create_vault_metadata("correct horse battery staple", params)
    assert unlock_vault(meta, "correct horse battery staple") == kek
    assert unlock_vault(meta, "correct horse battery stapl") is None


def test_same_password_different_salt_gives_different_key():
    meta_a, key_a = create_vault_metadata("same password", _params())
    meta_b, key_b = create_vault_metadata("same password", _params())
    assert key_a != key_b  # the salt is doing its job


# ── Round trip ───────────────────────────────────────────────────────────────
@pytest.mark.parametrize("size", [0, 1, 1023, 1024, 1025, 4096, 70000])
def test_round_trip_across_chunk_boundaries(tmp_path, size):
    params = _params()
    _, kek = create_vault_metadata("pw", params)
    data = os.urandom(size)
    path = tmp_path / "c.svlt"
    _write(path, kek, params, data)
    assert b"".join(iter_decrypted(path, kek)) == data


def test_plaintext_never_appears_in_container(tmp_path):
    params = _params()
    _, kek = create_vault_metadata("pw", params)
    marker = b"TOP-SECRET-MARKER-STRING" * 40
    path = tmp_path / "c.svlt"
    _write(path, kek, params, marker)
    blob = path.read_bytes()
    assert b"TOP-SECRET-MARKER-STRING" not in blob
    assert b"secret.bin" not in blob  # the filename is encrypted too


def test_metadata_requires_the_key(tmp_path):
    params = _params()
    _, kek = create_vault_metadata("pw", params)
    path = tmp_path / "c.svlt"
    _write(path, kek, params, b"hello")
    assert read_metadata(path, kek)["name"] == "secret.bin"
    with pytest.raises(IntegrityError):
        read_metadata(path, os.urandom(32))


# ── Tamper resistance ────────────────────────────────────────────────────────
def test_flipped_ciphertext_bit_is_detected(tmp_path):
    params = _params()
    _, kek = create_vault_metadata("pw", params)
    path = tmp_path / "c.svlt"
    _write(path, kek, params, os.urandom(4096))
    blob = bytearray(path.read_bytes())
    blob[-20] ^= 0x01
    path.write_bytes(blob)
    with pytest.raises(IntegrityError):
        b"".join(iter_decrypted(path, kek))


def test_truncation_is_detected(tmp_path):
    """The is_final AAD flag is what makes this fail instead of silently
    returning a shorter file."""
    params = _params()
    _, kek = create_vault_metadata("pw", params)
    path = tmp_path / "c.svlt"
    _write(path, kek, params, os.urandom(8192), chunk_size=1024)
    blob = path.read_bytes()
    path.write_bytes(blob[: len(blob) - 1100])
    with pytest.raises(IntegrityError):
        b"".join(iter_decrypted(path, kek))


def test_appended_data_is_detected(tmp_path):
    params = _params()
    _, kek = create_vault_metadata("pw", params)
    path = tmp_path / "c.svlt"
    _write(path, kek, params, b"x" * 2048, chunk_size=1024)
    with open(path, "ab") as fh:
        fh.write(b"\x00\x00\x00\x10" + os.urandom(16))
    with pytest.raises(IntegrityError):
        b"".join(iter_decrypted(path, kek))


def test_header_edit_is_detected(tmp_path):
    """Header bytes are hashed into every chunk's AAD, so editing the header
    breaks the body even though the header itself is cleartext."""
    params = _params()
    _, kek = create_vault_metadata("pw", params)
    path = tmp_path / "c.svlt"
    _write(path, kek, params, os.urandom(3000), chunk_size=1024)
    blob = bytearray(path.read_bytes())
    idx = blob.index(b'"cs"')
    blob[idx + 1] = ord("C")  # "cs" -> "Cs": same length, different bytes
    path.write_bytes(blob)
    with pytest.raises(Exception):
        b"".join(iter_decrypted(path, kek))


def test_chunk_swap_between_files_is_detected(tmp_path):
    """Splicing: chunks are bound to their file_id, so a chunk lifted from one
    container cannot be pasted into another."""
    params = _params()
    _, kek = create_vault_metadata("pw", params)
    a, b = tmp_path / "a.svlt", tmp_path / "b.svlt"
    _write(a, kek, params, b"A" * 3000, chunk_size=1024)
    _write(b, kek, params, b"B" * 3000, chunk_size=1024)
    blob_a, blob_b = bytearray(a.read_bytes()), b.read_bytes()
    # Splice the final 1044 bytes (one framed chunk) of b into a.
    blob_a[-1044:] = blob_b[-1044:]
    a.write_bytes(bytes(blob_a))
    with pytest.raises(IntegrityError):
        b"".join(iter_decrypted(a, kek))


# ── Shredding ────────────────────────────────────────────────────────────────
def test_secure_shred_removes_file_and_content(tmp_path):
    path = tmp_path / "victim.bin"
    path.write_bytes(b"RECOVER-ME" * 1000)
    secure_shred(path, passes=2)
    assert not path.exists()
    assert not list(tmp_path.iterdir())


# ── HTTP layer ───────────────────────────────────────────────────────────────
@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("VAULT_SECRET_KEY", "a" * 64)
    monkeypatch.setenv("VAULT_STORAGE_DIR", str(tmp_path / "storage"))
    monkeypatch.setenv("VAULT_LOG_DIR", str(tmp_path / "logs"))
    monkeypatch.setenv("VAULT_ARGON2_TIME_COST", "1")
    monkeypatch.setenv("VAULT_ARGON2_MEMORY_COST", "8")
    monkeypatch.setenv("VAULT_ARGON2_PARALLELISM", "1")

    for mod in [m for m in list(sys.modules) if m == "config" or m.startswith("app")]:
        sys.modules.pop(mod, None)

    from app import create_app
    from config import Config

    app = create_app(Config)
    app.config.update(TESTING=True, WTF_CSRF_ENABLED=False)
    with app.test_client() as c:
        yield c


STRONG_PW = "Correct-Horse9-Battery-Staple-Lantern"


def _create_and_unlock(client, password=STRONG_PW):
    return client.post("/unlock", data={"password": password, "confirm": password})


def test_first_run_creates_vault_then_unlocks(client):
    assert b"KEY GENERATION" in client.get("/unlock").data
    assert _create_and_unlock(client).status_code == 302
    assert b"DROP FILES TO ENCRYPT" in client.get("/dashboard").data


def test_dashboard_requires_unlock(client):
    assert client.get("/dashboard").status_code == 302
    assert client.get("/api/files").status_code == 401


def test_upload_download_delete_cycle(client):
    _create_and_unlock(client)
    payload = os.urandom(150_000)

    begin = client.post("/api/uploads", json={"name": "report.pdf", "size": len(payload)})
    assert begin.status_code == 201
    upload_id = begin.get_json()["upload_id"]

    part = client.post(
        f"/api/uploads/{upload_id}/part",
        data=payload,
        headers={"X-Part-Index": "0", "Content-Type": "application/octet-stream"},
    )
    assert part.status_code == 200
    assert client.post(f"/api/uploads/{upload_id}/finish").status_code == 201

    listing = client.get("/api/files").get_json()
    assert listing["count"] == 1
    file_id = listing["files"][0]["file_id"]
    assert listing["files"][0]["name"] == "report.pdf"

    dl = client.get(f"/api/files/{file_id}/download")
    assert dl.status_code == 200
    assert dl.data == payload
    assert "attachment" in dl.headers["Content-Disposition"]
    assert dl.headers["Content-Type"] == "application/octet-stream"

    assert client.post(f"/api/files/{file_id}/delete").status_code == 200
    assert client.get("/api/files").get_json()["count"] == 0


def test_multipart_upload_reassembles(client):
    _create_and_unlock(client)
    payload = os.urandom(300_000)
    begin = client.post("/api/uploads", json={"name": "big.bin", "size": len(payload)}).get_json()
    upload_id = begin["upload_id"]
    part_size = 100_000
    for i in range(3):
        client.post(
            f"/api/uploads/{upload_id}/part",
            data=payload[i * part_size : (i + 1) * part_size],
            headers={"X-Part-Index": str(i), "Content-Type": "application/octet-stream"},
        )
    client.post(f"/api/uploads/{upload_id}/finish")
    file_id = client.get("/api/files").get_json()["files"][0]["file_id"]
    assert client.get(f"/api/files/{file_id}/download").data == payload


def test_short_upload_is_rejected_not_silently_accepted(client):
    _create_and_unlock(client)
    begin = client.post("/api/uploads", json={"name": "short.bin", "size": 5000}).get_json()
    client.post(
        f"/api/uploads/{begin['upload_id']}/part",
        data=b"x" * 100,
        headers={"X-Part-Index": "0", "Content-Type": "application/octet-stream"},
    )
    assert client.post(f"/api/uploads/{begin['upload_id']}/finish").status_code == 400
    assert client.get("/api/files").get_json()["count"] == 0


def test_path_traversal_is_blocked(client):
    _create_and_unlock(client)
    for probe in ["../vault.meta", "..%2fvault", "a" * 31, "A" * 32, "../../etc/passwd"]:
        assert client.get(f"/api/files/{probe}/download").status_code in (404, 308)
        assert client.post(f"/api/files/{probe}/delete").status_code in (404, 308)


def test_lockout_after_three_failures(client):
    _create_and_unlock(client)
    client.post("/lock")
    for _ in range(2):
        assert client.post("/unlock", data={"password": "wrong-key-guess"}).status_code == 401
    third = client.post("/unlock", data={"password": "wrong-key-guess"})
    assert third.status_code == 429
    # Even the correct password is refused while the ban is active.
    assert client.post("/unlock", data={"password": STRONG_PW}).status_code == 429


def test_security_headers_present(client):
    res = client.get("/unlock")
    assert "default-src 'self'" in res.headers["Content-Security-Policy"]
    assert res.headers["X-Frame-Options"] == "DENY"
    assert res.headers["X-Content-Type-Options"] == "nosniff"
    assert res.headers["Referrer-Policy"] == "no-referrer"


def test_csrf_rejects_unsigned_post(tmp_path, monkeypatch):
    """Same as the client fixture but with CSRF left ON."""
    monkeypatch.setenv("VAULT_SECRET_KEY", "b" * 64)
    monkeypatch.setenv("VAULT_STORAGE_DIR", str(tmp_path / "s"))
    monkeypatch.setenv("VAULT_LOG_DIR", str(tmp_path / "l"))
    monkeypatch.setenv("VAULT_ARGON2_MEMORY_COST", "8")
    monkeypatch.setenv("VAULT_ARGON2_TIME_COST", "1")
    monkeypatch.setenv("VAULT_ARGON2_PARALLELISM", "1")
    for mod in [m for m in list(sys.modules) if m == "config" or m.startswith("app")]:
        sys.modules.pop(mod, None)
    from app import create_app
    from config import Config

    app = create_app(Config)
    with app.test_client() as c:
        assert c.post("/unlock", data={"password": STRONG_PW, "confirm": STRONG_PW}).status_code == 400


# ── Password policy (the server-side twin of the browser meter) ─────────────
def test_entropy_estimator_takes_the_cheapest_attack_model():
    from app.auth import estimate_entropy_bits

    # Naive charset maths says 18 * log2(26) = 85 bits. A pattern enumerator
    # breaks it in single digits, and the estimate must reflect that.
    assert estimate_entropy_bits("a" * 18) < 15
    # Leetspeak over a dictionary word is not real entropy.
    assert estimate_entropy_bits("P4ssw0rd!P4ssw0rd") < 60
    # A five-word passphrase with no dictionary hits should clear the bar.
    assert estimate_entropy_bits("glacier-tundra-kestrel-oblique-brazen") > 70


@pytest.mark.parametrize(
    "weak",
    [
        "short",                       # under the length floor
        "aaaaaaaaaaaaaaaaaaaa",        # long but no variety
        "passwordpassword123",         # dictionary
        "lowercaseonlyphrase",         # fails composition under the waiver length
    ],
)
def test_weak_passwords_rejected_even_when_the_button_is_bypassed(client, weak):
    """The disabled submit button stops nobody with curl. This is the control."""
    res = client.post("/unlock", data={"password": weak, "confirm": weak})
    assert res.status_code == 400
    assert not client.get("/api/files").status_code == 200


def test_telemetry_reports_measured_values_not_placeholders(client):
    _create_and_unlock(client)
    payload = os.urandom(50_000)
    begin = client.post("/api/uploads", json={"name": "t.bin", "size": len(payload)}).get_json()
    client.post(
        f"/api/uploads/{begin['upload_id']}/part",
        data=payload,
        headers={"X-Part-Index": "0", "Content-Type": "application/octet-stream"},
    )
    client.post(f"/api/uploads/{begin['upload_id']}/finish")

    t = client.get("/api/telemetry").get_json()
    assert t["storage"]["files"] == 1
    assert t["storage"]["plaintext_bytes"] == len(payload)
    # Ciphertext is larger by exactly the header plus one tag per chunk.
    assert t["storage"]["ciphertext_bytes"] > len(payload)
    assert t["sessions"]["active"] == 1
    assert t["cipher"]["aead"] == "AES-256-GCM"
    assert sum(t["throughput"]) > 0          # real requests, counted
    assert any("UPLOAD_OK" in e["text"] for e in t["events"])


def test_telemetry_requires_unlock(client):
    assert client.get("/api/telemetry").status_code == 401


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-v", "--tb=short"]))
