# Phase 1 Data Model: Post-v1 Ecosystem Expansion (`007`)

**Date**: 2026-12-28  
**Feature**: [spec.md](spec.md)

---

## 1. ESP32 Companion Export Bundle (`LANLOCK_ESP32_V1`)

Serialized binary/JSON-framed encrypted file (`.llesp32`) exported by `lanlock-server esp32-export` and loaded atomically by `esp32/lanlock_bundle.py`:

| Field (Outer Cleartext Envelope) | Type | Constraints |
| :--- | :--- | :--- |
| `magic` | `String` | Fixed `"LANLOCK_ESP32_V1"` |
| `version` | `u16` | Fixed `1` |
| `kdf` | `String` | `"pbkdf2-hmac-sha256"` |
| `kdf_iterations` | `u32` | Default `100_000` (min `10_000` in test mode, `>= 100_000` production) |
| `salt_hex` | `String` | 32-byte CSPRNG salt (64 hex chars) |
| `nonce_hex` | `String` | 12-byte ChaCha20-Poly1305 nonce (24 hex chars) |
| `aad_hex` | `String` | Canonical envelope header metadata bound as AEAD AAD |
| `ciphertext_hex` | `String` | ChaCha20-Poly1305 ciphertext + 16-byte Poly1305 tag over `Esp32CompanionPayload` JSON |

### Decrypted `Esp32CompanionPayload`

| Field | Type | Description |
| :--- | :--- | :--- |
| `exported_at_utc` | `String` | RFC 3339 export timestamp |
| `server_id` | `String` | Companion server identifier |
| `server_ed25519_sk_hex` | `String` | 32-byte Ed25519 signing seed (never logged) |
| `beacons` | `Vec<Esp32BeaconTrust>` | Pinned off-site beacon IDs + 32-byte Ed25519 verifying keys |
| `clients` | `Vec<Esp32ClientProfile>` | Enrolled client profiles & local shares (NEVER standalone LUKS keys!) |

### `Esp32ClientProfile`

| Field | Type | Description |
| :--- | :--- | :--- |
| `client_id` | `String` | 32-hex UUID bytes |
| `hostname` | `String` | Operator-readable label |
| `client_ed25519_pk_hex` | `String` | 32-byte client Ed25519 public key |
| `share_epoch` | `u64` | Active rotation epoch |
| `local_share_hex` | `String` | 32-byte local server share only (Principle 1) |
| `status` | `String` | `"active" \| "locked_out" \| "revoked"` |
| `strike_count` | `u32` | Persisted mismatch strike counter |
| `policy` | `Esp32PolicySubset` | Compact on-device attestation rules: `expected_hw_hash_hex`, `expected_gateway_mac`, `expected_subnet_cidr`, `expected_neighbor_macs`, `min_neighbor_quorum`, `beacon_threshold_m`, `max_receipt_age_secs`, `lockout_threshold`, `duress_mode` (`fail_closed_only` default), `hostile_rules` |

### On-Device Runtime State (`esp32/lanlock_policy.py`)
- **Volatile `ChallengeCache`**: Bounded FIFO/dict (default max 16 entries, 30s monotonic TTL), single-use consumption on `AttestationSubmit`.
- **Bounded Audit Ring Buffer**: Max 64 entries in RAM (configurable), each entry chained via SHA-256 `prev_hash` and signed by `server_ed25519_sk` matching `AuditEvent` fields (`seq`, `client_id`, `outcome`, `reason_code`, `monotonic_ms`, `prev_hash`, `sig`).
- **Atomic State Mutation**: Only durable status/strike mutations (`locked_out`, `revoked`) rewrite the encrypted bundle via temp file + atomic `os.rename()` to protect SPI flash endurance and survive power loss.

---

## 2. Shared Server Management & TUI Session Model (`crates/lanlock-server/src/management.rs` & `crates/lanlock-tui`)

### `ManagementConnectionMode`
- `LocalDirect { data_dir: PathBuf }` (default) — directly instantiates `LocalManagementService` backed by `SqliteServerStore` WAL + `AuthManager` + `WatchdogClientTracker` + `JsonlFileAuditSink`.
- `RemoteHttps { base_url: String, tls_pin_sha256: Option<String>, ca_bundle_pem: Option<PathBuf> }` — communicates over rustls HTTPS to `/api/v1/mgmt/*`.

### `TuiSessionState`
| Field | Type | Constraints |
| :--- | :--- | :--- |
| `authenticated` | `bool` | Must authenticate via Argon2id password (+ TOTP if enabled) before any mutating/sensitive view renders |
| `username` | `Option<String>` | Authenticated admin username |
| `active_tab` | `TuiTab` | `Dashboard \| Clients \| Policies \| Audit \| BeaconsWatchdog \| BackupExport \| Panic` |
| `selected_index` | `usize` | Active row cursor in current list view |
| `modal` | `Option<TuiModal>` | Masked passphrase entry, policy editor, enrollment token display, or typed confirmation (`CONFIRM DURESS` / `CONFIRM PANIC`) |
| `snapshot` | `DashboardSnapshot` | Aggregated server meta, beacon health, read-only `WatchdogStatusSnapshot`, client counts, panic flags, recent audit entries |
| `status_banner` | `Option<String>` | Non-sensitive transient feedback message |

### Security Invariants
- Passwords, TOTP codes, and backup passphrases are stored in `Zeroizing<String>`, rendered strictly as `*` masks, never written to logs, and cleared immediately on submit or cancel.
- Alternate terminal screen (`EnterAlternateScreen` / `LeaveAlternateScreen`) is restored cleanly via RAII guard + panic hook so sensitive enrollment tokens or audit details never persist in scrollback.

---

## 3. Distro Initramfs Adapter Configurations (`crates/lanlock-enroll/src/initramfs.rs`)

### `InitramfsBackendKind`
- `Dracut` (RHEL / Rocky / Alma / Fedora — existing v1)
- `InitramfsTools` (Debian 12/13 / Ubuntu LTS — `update-initramfs -u`, `/etc/lanlock/initramfs-net.conf`, `/etc/crypttab` keyscript drop-in)
- `MkinitcpioBusyBox` (Arch Linux classic `encrypt` hook — `/etc/mkinitcpio.conf.d/90-lanlock.conf` adding `lanlock` hook before `encrypt`, `mkinitcpio -P`)
- `MkinitcpioSystemd` (Arch Linux `sd-encrypt` hook — `/etc/mkinitcpio.conf.d/90-lanlock.conf` adding `sd-lanlock` hook alongside `sd-encrypt`, `mkinitcpio -P`)

### Rollback Record (per adapter)
- Captures prior contents (or non-existence) of `/etc/lanlock/client.json` plus all distro-specific drop-in/config files before staging; `rollback()` atomically restores all files if initramfs rebuild fails (`FR-048`).

---

## 4. Split-Secret KEK Envelope, Clevis JWE & `systemd-cryptsetup` LUKS2 Token

### `AdapterWrappedEnvelope` (JSON — non-secret metadata + AEAD ciphertext ONLY!)

| Field | Type | Constraints |
| :--- | :--- | :--- |
| `version` | `u8` | Fixed `1` |
| `adapter` | `String` | `"clevis" \| "systemd-cryptsetup"` |
| `client_id` | `Uuid` | Enrolled client UUID |
| `volume_uuid` | `String` | Target LUKS2 volume UUID |
| `config_path` | `String` | Path to non-secret `/etc/lanlock/client.json` |
| `server_pk_hex` | `String` | Pinned 32-byte server Ed25519 fingerprint (64 hex) |
| `beacon_pks_hex` | `Vec<String>` | Pinned 32-byte off-site beacon Ed25519 fingerprints |
| `share_epoch` | `u64` | Share epoch active when wrapped |
| `nonce_hex` | `String` | 12-byte ChaCha20-Poly1305 nonce (24 hex) |
| `ciphertext_b64` | `String` | Base64url AEAD ciphertext + 16-byte tag over wrapped secret (Clevis CEK or LUKS2 token passphrase) |

- **KEK Derivation**: `HKDF-SHA256(ikm = reconstructed_luks_unlock_key, salt = volume_uuid.as_bytes(), info = b"lanlock-adapter-kek-v1:" || adapter.as_bytes())` -> 32-byte `Secret32` (zeroized immediately on drop).
- **AEAD AAD**: Canonical string `"lanlock-adapter-v1|{adapter}|{client_id}|{volume_uuid}|{share_epoch}"` so a wrapped envelope cannot be replayed across adapters, volumes, or epochs.

### Clevis Compact JWE Layout (`adapters/clevis/`)
- Protected header (base64url JSON):
  ```json
  {
    "alg": "dir",
    "enc": "A256GCM",
    "clevis": {
      "pin": "lanlock",
      "lanlock": { /* AdapterWrappedEnvelope wrapping the 32-byte A256GCM CEK */ }
    }
  }
  ```
- Compact serialization: `<protected_b64>..<iv_b64>.<ciphertext_b64>.<tag_b64>` (standard RFC 7516 `alg: "dir"` + `enc: "A256GCM"`, directly composable as a leaf pin inside Clevis `sss` policies such as `{"t":2,"pins":{"tpm2":[...],"lanlock":[...]}}`).

### `systemd-cryptsetup` LUKS2 Token JSON (`type: "lanlock"`)
```json
{
  "type": "lanlock",
  "keyslots": ["1"],
  "lanlock": {
    /* AdapterWrappedEnvelope wrapping the keyslot passphrase */
  }
}
```
- Contains **zero** plaintext passphrases, **zero** local shares, and **zero** recovery keys (`FR-049`, `SC-022`).
