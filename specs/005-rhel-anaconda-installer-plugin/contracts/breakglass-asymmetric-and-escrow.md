# Contract: Asymmetric Break-Glass Sealing (`LANLOCKBG2`), HTTPS Escrow & CLI FD Handoff

**Feature**: `005-rhel-anaconda-installer-plugin`  
**Date**: 2026-12-28

---

## 1. Break-Glass Envelope Versions (`crates/lanlock-enroll/src/breakglass.rs`)

### 1.1 `LANLOCKBG1` (Existing Symmetric Passphrase Envelope — Unchanged)
- Magic: `b"LANLOCKBG1"` (10 bytes)
- Salt: 16 random bytes
- Nonce: 12 random bytes
- Key derivation: `HKDF-SHA256(salt, ikm = passphrase, info = "lanlock-breakglass-v1-aead-key")`
- Cipher: `ChaCha20-Poly1305` (AAD = `b"LANLOCKBG1" || salt`)
- Plaintext: gzipped tar archive (`manifest.json`, `recovery-key.txt`, `RECOVERY-INSTRUCTIONS.txt`, `headers/<uuid>.luks.hdr`)

### 1.2 `LANLOCKBG2` (New Asymmetric Public-Key Sealed Envelope — `FR-036`)
- **Key Serialization**:
  - Public Key (`escrow.pub`): `LLBGPK1:<64-lowercase-hex>` (32-byte X25519 public key)
  - Private Key (`escrow.key`, `0600`): `LLBGSK1:<64-lowercase-hex>` (32-byte X25519 static secret)
- **Envelope Wire Layout**:
  - Bytes `0..10`: Magic `b"LANLOCKBG2"` (10 bytes)
  - Bytes `10..42`: Ephemeral X25519 public key `ephemeral_pk` (32 bytes)
  - Bytes `42..54`: Random AEAD nonce (12 bytes)
  - Bytes `54..`: `ChaCha20-Poly1305` ciphertext + 16-byte Poly1305 tag
- **Key Agreement & AAD**:
  - `shared = X25519(ephemeral_sk, recipient_pk)` (reject all-zero shared secret)
  - `salt = ephemeral_pk || recipient_pk` (64 bytes)
  - `aead_key = HKDF-SHA256(salt = salt, ikm = shared, info = "lanlock-breakglass-v2-x25519-key")`
  - `aad = b"LANLOCKBG2" || ephemeral_pk || recipient_pk` (74 bytes)
  - `ephemeral_sk`, `shared`, and `aead_key` are wrapped in `Zeroizing<...>` and cleared immediately.
- **Verification**:
  - Pre-seal: verify recovery key against every enrolled LUKS volume AND verify tar.gz manifest + LUKS header SHA-256 checksums before sealing.
  - Post-seal: verify `LANLOCKBG2` magic, minimum length (`>= 10 + 32 + 12 + 16`), and non-degenerate ephemeral key on disk; offline decryption verified via `lanlock breakglass-decrypt --private-key escrow.key`.

---

## 2. Authenticated HTTPS Break-Glass Escrow Upload (`crates/lanlock-enroll/src/escrow.rs`)

- **Transport**: HTTPS (`https://...`) mandatory in production (plaintext `http://` unconditionally rejected unless explicitly allowed by an internal loopback test flag). Optional custom PEM CA bundle (`--breakglass-escrow-ca-bundle`).
- **HTTP Request**:
  - Method: `PUT` to `<escrow_url>` (or `<escrow_url>/<client_id>-<fingerprint>.llbg` when URL ends with `/`)
  - Headers:
    - `Content-Type: application/octet-stream`
    - `X-LanLock-Client-Id: <client_uuid>`
    - `X-LanLock-Recovery-Fingerprint: <6-char-hex>`
    - `X-LanLock-Archive-Sha256: <64-hex>`
    - `X-LanLock-Envelope-Format: LANLOCKBG1 | LANLOCKBG2`
    - `Authorization: Bearer <escrow_token>` (when provided via `--breakglass-escrow-token-fd`)
  - Body: Raw encrypted `.llbg` archive bytes (NEVER unencrypted tar.gz over network!)
- **Success Criterion**: Response status MUST be `2xx` (`200`, `201`, or `204`). Any non-2xx status, TLS verification failure, or network timeout returns `EscrowError` and triggers enrollment rollback (`FR-034`, `FR-036`).

---

## 3. Installer-Safe `lanlock` CLI Extensions (`crates/lanlock-enroll/src/main.rs`)

### 3.1 Secret File-Descriptor Flags on `lanlock enroll` (`FR-035`)
To prevent Anaconda subprocess logs and `/proc/<pid>/cmdline` from ever seeing secrets, `lanlock enroll` adds secret-from-FD flags (Unix pipe / inherited FD numbers, reading UTF-8/bytes up to EOF and immediately zeroizing):
- `--luks-passphrase-fd <u32>` (mutually exclusive with interactive prompt)
- `--server-enroll-token-fd <u32>`
- `--descriptor-fd <u32>` (reads `LLDESC1:...` and populates server admin URL, unlock addr, pinned server PK, enroll token, optional policy ID)
- `--breakglass-passphrase-fd <u32>`
- `--breakglass-pubkey <LLBGPK1:...>` (mutually exclusive with `--breakglass-passphrase-fd`)
- `--breakglass-escrow-url <https://...>`
- `--breakglass-escrow-token-fd <u32>`
- `--breakglass-escrow-ca-bundle <path>`
- `--json-summary` (prints machine-readable JSON outcome including `client_id`, `recovery_fingerprint`, `enrolled_volumes`, and optional `recovery_sheet` for interactive Anaconda display — never echoing input passphrases or tokens!)

### 3.2 New Keygen & Decrypt Subcommand Options
- `lanlock breakglass-keygen --pub <escrow.pub> --priv <escrow.key>`
  - Generates an offline X25519 keypair (`LLBGPK1:...` in `escrow.pub` `0644`, `LLBGSK1:...` in `escrow.key` `0600`).
- `lanlock breakglass-decrypt --in <archive.llbg> --out <decrypted.tar.gz> [--passphrase-fd <fd> | --private-key <escrow.key>]`
  - Auto-detects `LANLOCKBG1` (passphrase) vs `LANLOCKBG2` (X25519 private key `LLBGSK1:...`), decrypts, verifies inner `manifest.json` + header SHA-256 hashes, and writes `0600` output.
