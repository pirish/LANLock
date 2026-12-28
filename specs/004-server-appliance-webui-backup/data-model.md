# Data Model: LAN Lock Server Appliance (Pi Zero), Management Web UI & Encrypted Backup/Export

**Feature**: `004-server-appliance-webui-backup`  
**Date**: 2026-12-27  
**Spec**: [spec.md](./spec.md)

---

## 1. Appliance State & Authentication Models (`crates/lanlock-core/src/appliance.rs`)

### `SessionSecurityPreset` & `SessionSecurityConfig` (`FR-031`, Clarifications Q5)

| Preset | `idle_timeout_secs` | `max_lifetime_secs` | `max_failed_logins` | `lockout_duration_secs` |
| --- | --- | --- | --- | --- |
| `Strict` *(default)* | `900` (15m) | `3_600` (1h) | `3` | `1_800` (30m) |
| `Balanced` | `1_800` (30m) | `28_800` (8h) | `5` | `900` (15m) |
| `Relaxed` | `7_200` (2h) | `86_400` (24h) | `10` | `300` (5m) |

Operators may pick any preset or customize individual positive fields.

### `AdminAccountRecord` (`FR-025`, `FR-030`)

| Field | Type | Notes |
| --- | --- | --- |
| `username` | `String` | Non-empty operator-chosen username (never hardcoded default password) |
| `password_hash` | `String` | PHC-formatted Argon2id salted hash (`$argon2id$v=19$m=19456,t=2,p=1$...`) |
| `totp_enabled` | `bool` | `false` by default; toggleable in Web UI settings (`FR-025`) |
| `totp_secret_encrypted` | `Option<Vec<u8>>` | ChaCha20-Poly1305 encrypted 20-byte TOTP secret under server vault `storage_key` |
| `totp_nonce` | `Option<[u8; 12]>` | Nonce for `totp_secret_encrypted` |
| `updated_at_utc` | `String` | RFC-3339 timestamp |

### `ApplianceConfigRecord` (Persisted in `SqliteServerStore` `appliance_meta` + `0600` key material)

| Field | Type | Constraints |
| --- | --- | --- |
| `schema_version` | `u8` | `1` |
| `server_id` | `String` | Node display/protocol ID |
| `initialized` | `bool` | Must be `true` before normal daemon startup |
| `server_ed25519_seed_hex` | `String` *(stored in `0600` keystore / encrypted backup only)* | 32-byte Ed25519 seed |
| `storage_key_hex` | `String` *(stored in `0600` keystore / encrypted backup only)* | 32-byte ChaCha20-Poly1305 share-vault key |
| `tls_cert_pem` | `String` | X.509 certificate PEM for HTTPS Web UI |
| `tls_key_pem` | `String` | Private key PEM for HTTPS Web UI (`0600` on disk) |
| `admin` | `AdminAccountRecord` | Single v1 administrator account |
| `session_security` | `SessionSecurityConfig` | Defaults to `SessionSecurityConfig::strict()` |
| `audit_max_entries` | `usize` | Default `10_000`; minimum `100` (`FR-031`) |

### `WebSession` (In-Memory Only — Zero SD-Card Churn on Requests)

| Field | Type | Notes |
| --- | --- | --- |
| `token_hash` | `[u8; 32]` | SHA-256 of 32-byte CSPRNG cookie value |
| `username` | `String` | Authenticated admin username |
| `csrf_token` | `String` | 32-byte hex CSRF token bound to session, verified on every `POST` |
| `created_at` | `Instant` | Monotonic creation instant (immune to RTC jumps on Pi Zero) |
| `last_seen_at` | `Instant` | Monotonic last-activity instant for idle timeout enforcement |

### `LoginThrottleState` (In-Memory Monotonic Lockout Tracker)

- Tracks `(consecutive_failures: u32, locked_until: Option<Instant>)` per source IP key AND global account key.
- Reaching `max_failed_logins` sets `locked_until = Some(now + lockout_duration)`.
- Successful login resets `consecutive_failures = 0`.
- Clearable immediately via local CLI (`lanlock-server reset-admin`) or Web UI unlock.

---

## 2. Signed Audit Pruning Checkpoint (`crates/lanlock-core/src/audit.rs`)

### `AuditCheckpoint`

| Field | Type | Description |
| --- | --- | --- |
| `pruned_through_seq` | `u64` | Highest sequence number pruned from active SQLite table |
| `anchor_hash_hex` | `String` | `entry_hash_hex` of entry `seq == pruned_through_seq` |
| `pruned_at_utc` | `String` | RFC-3339 timestamp of pruning batch |
| `node_signature_hex` | `String` | Ed25519 signature by server identity key over `b"lanlock-audit-checkpoint-v1" || seq_be || anchor_hash_bytes` |

### Pruning & Verification Invariants
- Pruning runs only when `total_events > audit_max_entries + (audit_max_entries / 10)` (10% hysteresis batching protects SD card endurance).
- Oldest entries are removed down to `audit_max_entries` newest entries in a single atomic SQLite transaction updating `audit_checkpoint`.
- `verify_audit_chain_with_checkpoint(events, checkpoint, &node_pk)`:
  - If `checkpoint == None`: requires `events[0].seq == 1` and `prev_hash_hex == genesis_hash_hex()`.
  - If `checkpoint == Some(cp)`: verifies `cp.node_signature_hex` against `node_pk`, then requires `events[0].seq == cp.pruned_through_seq + 1` and `events[0].prev_hash_hex == cp.anchor_hash_hex`.

---

## 3. Encrypted Backup Archive Model (`crates/lanlock-server/src/backup.rs`)

### `BackupEnvelopeHeader` (Authenticated via AEAD AAD)

| Field | Type | Description |
| --- | --- | --- |
| `magic` | `String` | `"LANLOCK_BACKUP_V1"` |
| `format_version` | `u8` | `1` |
| `server_id` | `String` | Originating server ID |
| `created_at_utc` | `String` | RFC-3339 export timestamp |
| `client_count` | `usize` | Informational count for dry-run verification summary |
| `policy_count` | `usize` | Informational count |
| `beacon_count` | `usize` | Informational count |
| `kdf` | `String` | `"argon2id"` |
| `kdf_m_kib` | `u32` | `19_456` |
| `kdf_t_cost` | `u32` | `2` |
| `kdf_p_cost` | `u32` | `1` |
| `salt_hex` | `String` | 16-byte CSPRNG salt (32 hex chars) |
| `nonce_hex` | `String` | 12-byte CSPRNG ChaCha20-Poly1305 nonce (24 hex chars) |

### `EncryptedBackupFile` (Serialized JSON `.llbak` Container)
- `header: BackupEnvelopeHeader`
- `ciphertext_b64: String` (`ChaCha20-Poly1305` ciphertext + 16-byte Poly1305 tag over `gzip(canonical_json(ServerBackupPayload))`, with `AAD = canonical_json(header)`)

### `ServerBackupPayload` (Decrypted Interior — Never Persisted Plaintext)
- `server_id: String`
- `server_ed25519_seed_hex: String` (wrapped in `Zeroizing` during processing)
- `storage_key_hex: String` (wrapped in `Zeroizing` during processing)
- `admin: AdminAccountRecord` (hashed password + encrypted TOTP secret; optional skip via `--keep-local-admin`)
- `tls_cert_pem: String`, `tls_key_pem: String` (optional skip via `--keep-local-tls`)
- `session_security: SessionSecurityConfig`
- `audit_max_entries: usize`
- `policies: Vec<AttestationPolicy>`
- `clients: Vec<ClientIdentity>`
- `local_shares: Vec<LocalSecretShare>` (still encrypted at rest under `storage_key`; **zero complete LUKS keys!**)
- `beacon_relays: Vec<RegisteredBeaconRelay>`
- `panic_states: Vec<PanicStateRecord>`
- `audit_checkpoint: Option<AuditCheckpoint>`
- `audit_events: Vec<AuditEvent>`

---

## 4. Beacon Health Status (`crates/lanlock-server/src/health.rs`)

| Field | Type | Description |
| --- | --- | --- |
| `beacon_id` | `String` | Configured beacon identifier |
| `exchange_url` | `String` | Target beacon exchange endpoint |
| `reachable` | `bool` | `true` if TCP/TLS/HTTP probe succeeded within bounded timeout |
| `latency_ms` | `Option<u64>` | Measured round-trip latency |
| `status_detail` | `String` | Concise diagnostic (`"HTTP 400 (protocol endpoint reachable)"`, `"connection refused"`, `"timeout"`) |
| `checked_at_utc` | `String` | RFC-3339 probe timestamp |
