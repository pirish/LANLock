# Research & Architecture Decisions: LAN Lock Server Appliance (Pi Zero), Management Web UI & Encrypted Backup/Export

**Feature**: `004-server-appliance-webui-backup`  
**Date**: 2026-12-27  
**Spec**: [spec.md](./spec.md)

---

## Decision 1: Pure-Rust Argon2id + RFC 6238 TOTP for Pi Zero-Safe Authentication

- **Decision**: Add `argon2 = "0.5"` (pure Rust, `unsafe_code = "forbid"` compatible) for both administrator password hashing and encrypted backup archive key derivation, tuned to OWASP low-memory Argon2id parameters (`m = 19_456 KiB` ~19 MiB, `t = 2`, `p = 1`) so authentication and backup derivation run comfortably within a 512 MB Raspberry Pi Zero's RAM without triggering OOM. Implement RFC 6238 TOTP 2FA (6-digit SHA-1, 30-second step, ±1 step skew window, Base32 secret + `otpauth://` provisioning URI) using `hmac = "0.12"` and `sha1 = "0.10"`.
- **Rationale**: Pure-Rust crates require zero C toolchains when cross-compiling for ARMv6/ARMv7/ARM64 Raspberry Pi Zero targets, keep idle memory far below `100 MiB` (`SC-010`), and give complete control over clock-skew tolerance and offline unit testing (`FR-025`).
- **Alternatives considered**:
  - *scrypt or PBKDF2*: Rejected because Argon2id is the modern OWASP-recommended memory-hard KDF for both password storage and passphrase-encrypted backups.
  - *Heavy third-party OAuth/OIDC or PAM daemon integration*: Rejected as out of v1 scope and overly complex for a standalone micro-appliance.

---

## Decision 2: Self-Contained Server-Rendered HTTPS Web UI (Zero CDN, Zero JS Build Chain)

- **Decision**: Serve a lightweight, self-contained HTML + embedded CSS (~4 KB) + minimal progressive-enhancement vanilla JS Web UI directly from `crates/lanlock-server/src/webui.rs` over `axum` + `axum-server` (`rustls` TLS) on a dedicated `--webui-bind` address strictly separated from the `:7443` `CORE_UNLOCK_V1` TCP unlock port (`FR-029`). Use CSPRNG `HttpOnly; SameSite=Strict; Secure` session cookies (stored as SHA-256 hashes in memory), per-session CSRF tokens on every state-changing `POST`, strict default timeouts (`15m` idle / `1h` max, `3` failed logins → `30m` lockout, with configurable `strict` / `balanced` / `relaxed` presets and custom overrides per `FR-031`).
- **Rationale**: Works 100% offline in air-gapped or isolated LANs, avoids Node/npm build chains and large SPA memory overhead, runs comfortably under `30 MiB` idle RAM on Pi Zero (`SC-010`), and lets administrators disable or VLAN-isolate the Web UI without affecting early-boot unlocks.
- **Alternatives considered**:
  - *React/Vue SPA bundled into the binary*: Rejected due to unnecessary build complexity, larger binary footprint, and zero benefit for a focused micro-appliance admin panel.
  - *Serving HTTP with reverse proxy required*: Rejected because Constitution Prohibited Pattern #5 forbids unencrypted management interfaces by default; native `rustls` TLS with `rcgen` self-signed or operator-supplied certs ensures HTTPS out of the box.

---

## Decision 3: Dual First-Run Initialization (`init` CLI Default + Optional `--allow-web-init`)

- **Decision**: Store durable appliance metadata (`appliance_config` table/file in `--data-dir`, `0600` permissions) containing the Ed25519 identity keypair, storage vault key, TLS cert/key PEMs, admin account record, session/lockout config, and audit retention cap. `lanlock-server run` refuses to start if `--data-dir` is uninitialized unless `--allow-web-init` is explicitly passed, in which case it prints a single-use 256-bit CSPRNG setup token to stderr/console and serves an HTTPS `/setup` wizard that permanently locks as soon as initialization completes (`FR-025`, Clarifications Q2).
- **Rationale**: Eliminates LAN hijack windows during headless unattended boot while giving homelab users an ergonomic browser-based setup option when explicitly requested.
- **Alternatives considered**:
  - *Unauthenticated first-boot web wizard enabled by default*: Rejected because any device on the LAN could claim admin ownership before the owner connects.

---

## Decision 4: Authenticated Encrypted Backup Archive (`.llbak`) with Staging Verification

- **Decision**: Define a versioned, self-contained binary/JSON envelope (`LANLOCK_BACKUP_V1`, extension `.llbak`):
  - Plaintext authenticated header (magic `LLBK`, `version = 1`, `kdf = "argon2id"`, 16-byte random salt, Argon2id `m/t/p`, 12-byte random ChaCha20-Poly1305 nonce, `created_at_utc`, `server_id`, `client_count`).
  - Ciphertext: `ChaCha20-Poly1305(key = Argon2id(passphrase, salt), nonce, aad = canonical_header_bytes, plaintext = gzip(canonical_json(ServerBackupPayload)))`.
  - `ServerBackupPayload` carries the server Ed25519 signing seed, local share vault storage key, policies, clients, local shares (still encrypted-at-rest under vault key), beacon relays, panic states, audit checkpoint + audit events, admin credential hash + optional encrypted TOTP secret, and TLS cert/key PEMs — **strictly zero complete client LUKS keys** (`FR-027`, Clarifications Q3).
  - Both `verify` (dry-run) and `restore` fully decrypt, decompress, parse, and validate schema + cryptographic keys in memory/staging BEFORE touching live SQLite or config files (`FR-028`, `SC-012`). CLI restore supports `--keep-local-admin`, `--keep-local-tls`, and requires `--force` when overwriting an already-populated server.
- **Rationale**: Single-pass AEAD authentication with header AAD guarantees 100% rejection of truncated, bit-flipped, metadata-tampered, or wrong-passphrase archives before any live state mutation.
- **Alternatives considered**:
  - *Raw SQLite file copy encrypted with GPG*: Rejected because it couples recovery to external `gpg` binaries and cannot cleanly support `--keep-local-admin` / `--keep-local-tls` or schema-level dry-run verification.

---

## Decision 5: SD-Card-Friendly Bounded Audit Retention with Node-Signed Checkpoints

- **Decision**: Add `AuditCheckpoint { pruned_through_seq, anchor_hash_hex, pruned_at_utc, node_signature_hex }` to `crates/lanlock-core/src/audit.rs` and `ServerStore`. Configure `audit_max_entries` (default `10_000`) and prune in batches (triggered only when retained count exceeds `max + max / 10`, minimizing SQLite write amplification on SD cards). Before deleting entries `1..=K`, sign `b"lanlock-audit-checkpoint-v1" || K || entry_hash(K)` with the server's Ed25519 identity key and atomically store the checkpoint + delete rows in one SQLite transaction (`WAL`, `synchronous = FULL`). Extend offline verification (`verify_audit_chain_with_checkpoint`) to validate the checkpoint signature and anchor `events[0].prev_hash_hex == checkpoint.anchor_hash_hex` and `events[0].seq == checkpoint.pruned_through_seq + 1`.
- **Rationale**: Keeps SQLite database size bounded indefinitely on a small Pi Zero SD card, avoids per-insert vacuum/pruning churn, and preserves 100% offline cryptographic tamper-evidence across rotations (`FR-031`, Clarifications Q4).
- **Alternatives considered**:
  - *Deleting oldest rows without a checkpoint*: Rejected because offline `verify_audit_chain()` would report a false `SequenceMismatch` at `seq != 1`.
