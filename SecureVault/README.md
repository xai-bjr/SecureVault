# Secure Vault V2

A locally hosted encrypted file server. Files are encrypted in memory with
**AES-256-GCM** before they touch the disk, using a key stretched from your
master password with **Argon2id**.

---

## Quickstart

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env
chmod 600 .env
python -c "import secrets; print(secrets.token_hex(32))"   # paste into VAULT_SECRET_KEY

python run.py            # http://127.0.0.1:8443
```

The first visit asks you to create the vault by choosing a master password.
It is never written to disk in any form — not hashed, not in `.env`.
**If you lose it, every file in the vault is permanently unrecoverable.**

Run the test suite:

```bash
pip install pytest && python -m pytest tests/ -v
```

---

## What protects what

| Control | Implementation | Attack it stops |
|---|---|---|
| Content confidentiality | AES-256-GCM, 64 KiB chunks | Reading `storage/` from a stolen disk |
| Content integrity | 128-bit GCM tag per chunk | Silent modification of ciphertext |
| Anti-reorder / anti-truncate | chunk index + `is_final` flag in AAD | Cutting or shuffling chunks |
| Anti-splice | `file_id` + header digest in AAD | Moving chunks between containers |
| Metadata privacy | filename/size/MIME encrypted in the header | Learning what you store from filenames |
| Key stretching | Argon2id, 256 MiB, t=3, p=4 | GPU/ASIC password cracking |
| Envelope encryption | per-file random DEK wrapped by the KEK | One key compromise exposing everything |
| Brute force | 3 failures → 15-minute IP lockout, sliding window | Online password guessing |
| Password strength | 14-char floor + 70-bit entropy estimate, enforced in `auth.py` | Guessable master keys |
| CSRF | Flask-WTF token on every state-changing request | A malicious page acting as your browser |
| XSS | strict CSP, `textContent` rendering, forced `octet-stream` downloads | Script injection via filename or uploaded HTML |
| Path traversal | strict hex-ID whitelist + resolved-parent check + symlink refusal | `../../etc/passwd` style reads |
| Session theft | random handle only in the cookie, IP-pinned, idle + absolute timeouts | Replaying a stolen cookie |
| Deletion | 3-pass overwrite, rename, unlink | Trivial undelete |

---

## Honest limitations

A security tool that oversells itself is worse than one that doesn't, and
these are the answers an interviewer will probe for.

1. **This is zero-knowledge at rest, not end-to-end.** Encryption happens on
   the server. While the vault is unlocked, the master key sits in process
   memory, so an attacker with root, a core dump, or swap access on the
   *running* host can extract it. Files are mathematically unreadable when the
   vault is locked or the machine is powered off — that is the real guarantee.
   True zero-knowledge would require encrypting in the browser with WebCrypto
   and never sending the key.
2. **Overwrite-based shredding is unreliable on modern storage.** SSD
   wear-levelling, copy-on-write filesystems, and snapshots all break the
   assumption that writing to a file replaces the original sectors. The
   dependable erasure here is *crypto-shredding*: the key is gone, so the
   ciphertext is noise. Treat the overwrite as defence in depth.
3. **State is per-process.** Session keys, lockout counters and upload
   sessions live in RAM. Running multiple worker processes silently breaks all
   three. Waitress with threads (the default in `run.py`) is correct; adding
   workers is not, unless you move that state into Redis with authentication.
4. **The Tailwind Play CDN forces `'unsafe-inline'` in `style-src`.** Compile
   Tailwind ahead of time for real production use and tighten the policy.
5. **No multi-user model.** One vault, one password, no per-file access
   control or sharing.
6. **The entropy meter is an estimate, and estimates from a string are guesses.**
   Entropy is a property of how a password was *generated*, not of the
   characters themselves. The meter takes the minimum across four attack
   models (charset, dictionary-with-leetspeak, passphrase, repeated pattern)
   because a real attacker picks the cheapest one — but a password produced by
   a process the meter doesn't model can still score high and be weak. It is a
   teaching aid; the floor in `config.py` is the control.
7. **The crack-time readout is a bandwidth model, not a benchmark.** It divides
   1 TB/s of accelerator memory bandwidth by the traffic Argon2id must move per
   guess. Real hashrates vary with implementation and hardware. The figure is
   the right order of magnitude and moves correctly when you change the KDF
   parameters, which is what it is there to show.
8. **The handling banner is self-assigned.** `RESTRICTED // EYES ONLY` is an
   operational label you chose, not a government classification. This system
   holds no accreditation to process classified material, and a badge that
   implies otherwise is a liability rather than a feature.
9. **Response buffering.** Waitress buffers a response to a temp file if it
   exceeds `outbuf_overflow`; `run.py` raises that limit, but check any
   reverse proxy in front of it too.


---

## Interface

Amber-phosphor tactical HUD: near-black field, corner-bracket panels,
monospace readouts, and a handling banner top and bottom.

**Telemetry is measured, never simulated.** `/api/telemetry` reports actual
process uptime, actual unlocked session count, actual container count and
byte totals, actual per-second HTTP request counts, actual quarantined
addresses, and the real tail of `security.log`. An operator cannot tell
invented data from measured data at a glance, so a panel that mixes the two
teaches its user to distrust all of it. If a widget cannot be backed by a
measurement, it does not ship.

**Colour carries meaning and nothing else:** amber is the interface, green is
a verified good state, red is an active alert. Nothing is amber for
decoration, which is what keeps green and red legible at a glance.

**Accessibility floors held:** the quarantine overlay flashes at 1.4 Hz, well
under the 3 Hz photosensitive-seizure threshold in WCAG 2.3.1, and stops
entirely under `prefers-reduced-motion`. The overlay and the disabled fields
are rendered server-side, so a banned address sees the quarantine state even
with JavaScript off.

---

## How a file is stored

```
  password ──Argon2id(salt, 256 MiB)──► KEK (256-bit, RAM only)
                                          │
  random DEK (256-bit, per file) ◄────wrapped by KEK──► stored in header
                                          │
  plaintext ──64 KiB chunks──► AES-256-GCM(DEK, nonce=prefix‖counter, AAD) ──► disk
```

On-disk container:

```
  MAGIC(8) VERSION(1) HEADER_LEN(4) HEADER(JSON) [LEN(4) CIPHERTEXT+TAG] × N
```

The JSON header is cleartext and holds the wrapped DEK, the nonce prefix, the
KDF parameters, and the DEK-encrypted metadata blob. Its SHA-256 is bound into
every chunk's AAD, so editing the header invalidates the entire body.

## Layout

```
secure_vault/
├── app/
│   ├── __init__.py       Flask factory, Talisman/CSP, CSRF, audit logging
│   ├── routes.py         HTTP + API endpoints, traversal defence
│   ├── crypto_utils.py   Argon2id, streaming AES-GCM, secure shredding
│   ├── auth.py           Session key custody, lockout, rate limiting
│   ├── vault.py          Storage layer, chunked upload sessions
│   ├── static/           main.js (auth meter + ops HUD), style.css, tailwind-config.js
│   └── templates/        base, login, dashboard, error
├── tests/test_vault.py   33 tests incl. tamper/truncation/traversal/policy
├── storage/              encrypted containers + vault.meta
├── logs/                 security.log (rotating)
├── config.py  run.py  requirements.txt  .env.example
```

## Before exposing this beyond localhost

- Put TLS in front of it, then set `VAULT_FORCE_HTTPS=1` and `VAULT_COOKIE_SECURE=1`.
- Set `VAULT_TRUST_PROXY_HEADERS=1` **only** if a proxy you control sets `X-Forwarded-For`.
- Back up `storage/vault.meta` — losing the salt destroys the vault.
- Ship `logs/security.log` somewhere append-only.
