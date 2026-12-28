# Data Model: Lock-Server Verification Watchdog & Automated Dead-Man Switch

**Feature**: `006-watchdog-dead-man-switch`  
**Date**: 2026-12-28

---

## 1. Watchdog Standalone Entities (`crates/lanlock-watchdog`)

### 1.1 `WatchdogMetaRecord` (`watchdog_meta` table)

| Field | Type | Constraints / Semantics |
|-------|------|-------------------------|
| `schema_version` | `u8` | `1` |
| `watchdog_id` | `String` | Unique Watchdog instance identifier (e.g., `"watchdog-vps-eu1"`) |
| `admin_token_hash` | `String` | Salted Argon2id PHC hash of independent admin credential (never plaintext) |
| `test_mode` | `bool` | `false` by default; `true` allows silence floors `< 60s` for automated tests |
| `created_at_utc` | `String` | RFC 3339 timestamp |
| `updated_at_utc` | `String` | RFC 3339 timestamp |

*Note*: `watchdog_ed25519.seed`, `storage.key` (32-byte ChaCha20-Poly1305 key for encrypting target credentials at rest), and optional `tls.crt`/`tls.key` live in `0600` files in `data_dir`.

### 1.2 `WatchdogState` & `WatchdogVerdict`

- **`WatchdogState`**: `Armed` | `Warning` | `Maintenance` | `Tripped`
- **`WatchdogVerdict`** (returned in signed check-in response): `ArmedOk` | `Maintenance` | `LockedDown`

**State Machine Transitions (per Monitored Server)**:
- `Armed` → `Armed` (valid check-in resets `remaining_secs = silence_timeout_secs`)
- `Armed` → `Warning` (elapsed >= `warning_threshold_pct%`; emits pre-trip alert webhook once per cycle)
- `Warning` → `Armed` (valid check-in arrives before expiry; resets countdown & `warning_emitted_for_cycle = false`)
- `Armed` | `Warning` → `Maintenance` (authenticated admin starts time-bounded window `duration_secs`)
- `Maintenance` → `Armed` (window expires automatically OR admin cancels; restores fresh `silence_timeout_secs`)
- `Armed` | `Warning` → `Tripped` (monotonic countdown reaches `0`; latches immediately in SQLite, increments `canary_epoch`, queues independent `LockedDown` deliveries for all targets)
- `Tripped` → `Tripped` (late server check-ins OR Watchdog restarts NEVER un-trip; returns signed `LockedDown`)
- `Tripped` → `Armed` (**ONLY** via authenticated admin `reset_and_rearm`; increments `canary_epoch`, queues independent `Active` revert deliveries for all targets, resets countdown)

### 1.3 `MonitoredServerRecord` (`monitored_servers` table)

| Field | Type | Constraints / Semantics |
|-------|------|-------------------------|
| `server_id` | `String` (PK) | Unique paired LAN Lock server identifier |
| `server_ed25519_pk` | `[u8; 32]` | Pinned Ed25519 public verifying key of paired LAN Lock server |
| `allowed_cidrs` | `Vec<IpNet>` | Optional source IP CIDR allowlist (empty = any IP) |
| `allowed_asns` | `Vec<u32>` | Optional source ASN allowlist (empty = any ASN) |
| `silence_timeout_secs` | `u64` | `>= 60` in production (`>= 1` in `test_mode`) |
| `warning_threshold_pct` | `u8` | `1..=99` (default `75`) |
| `escalate_to_duress` | `bool` | Default `false` (`FR-042` non-destructive default; opt-in only) |
| `state` | `WatchdogState` | Durable persisted state (`Armed`, `Warning`, `Maintenance`, `Tripped`) |
| `remaining_secs_checkpoint` | `u64` | Conservative remaining countdown persisted every 10s + on transitions |
| `last_checkpoint_utc` | `String` | RFC 3339 timestamp of last durable checkpoint (used conservatively across restarts) |
| `last_checkin_utc` | `Option<String>` | RFC 3339 timestamp of last valid authenticated server check-in |
| `last_source_ip` | `Option<String>` | Last verified source IP |
| `canary_epoch` | `u64` | Monotonically incremented on every trip and admin reset (anti-replay for DNS/HTTPS canaries) |
| `warning_emitted_for_cycle` | `bool` | Prevents duplicate warning spam within one silence cycle |
| `maintenance` | `Option<MaintenanceWindowRecord>` | Active time-bounded maintenance window (if `state == Maintenance`) |
| `tripped_at_utc` | `Option<String>` | Set when latched `Tripped` |
| `tripped_reason` | `Option<String>` | Human-readable reason (e.g., `"silence_timeout_expired"`) |

### 1.4 `MaintenanceWindowRecord`

| Field | Type | Description |
|-------|------|-------------|
| `started_at_utc` | `String` | RFC 3339 start timestamp |
| `expires_at_utc` | `String` | RFC 3339 strict expiration deadline |
| `duration_secs` | `u64` | Bounded duration (`60..=604800` in prod; `>= 1` in test mode) |
| `remaining_secs_checkpoint` | `u64` | Monotonic remaining pause seconds persisted durably |
| `reason` | `String` | Operator-supplied maintenance reason |
| `activated_by` | `String` | Admin actor identity (e.g., `"local-cli"` or `"remote-admin"`) |

### 1.5 `DeadManTargetRecord` & `TargetDeliveryRecord`

- **`DeadManTargetRecord`** (`deadman_targets` table):
  - `target_id: Uuid` (PK), `server_id: String` (FK), `name: String`, `kind: DeadManTargetKind`, `encrypted_secret: Vec<u8>`, `secret_nonce: [u8; 12]`, `enabled: bool`
  - `DeadManTargetKind` variants:
    - `DnsCloudflare { api_base_url, zone_id, record_id, record_name, canary_id, ttl }`
    - `DnsWebhook { endpoint_url, record_name, canary_id, verify_url }`
    - `DnsRfc2136 { server_addr, zone, record_name, canary_id, tsig_key_name, ttl, use_tcp }`
    - `HttpsBeacon { admin_base_url, scope: PanicScope, allow_duress_escalation: bool }`
    - `HttpsWebhook { endpoint_url, verify_url }`
- **`TargetDeliveryRecord`** (`target_deliveries` table):
  - `target_id: Uuid` (PK), `server_id: String`, `desired_state: DesiredTargetState` (`Active` | `LockedDown`), `desired_epoch: u64`, `status: DeliveryStatus` (`Synced` | `PendingRetry` | `Failed`), `attempt_count: u32`, `verified_readback: bool`, `next_retry_after_secs: u64`, `last_error: Option<String>`, `updated_at_utc: String`

### 1.6 `AlertWebhookRecord` (`alert_webhooks` table)

- `alert_id: Uuid` (PK), `name: String`, `endpoint_url: String`, `format: AlertWebhookFormat` (`GenericJson` | `Ntfy` | `Gotify` | `SlackDiscord`), `encrypted_secret: Option<Vec<u8>>`, `secret_nonce: Option<[u8; 12]>`, `enabled: bool`

---

## 2. LAN Lock Server Pairing & Web UI Telemetry (`crates/lanlock-core`, `crates/lanlock-server`)

### 2.1 `WatchdogPairingConfig` (optional field on `ApplianceMetaRecord`)

| Field | Type | Default | Semantics |
|-------|------|---------|-----------|
| `enabled` | `bool` | `false` | Opt-in Watchdog participation |
| `watchdog_url` | `String` | `""` | Base HTTPS/HTTP URL of standalone Watchdog |
| `watchdog_ed25519_pk_hex` | `String` | `""` | Pinned 64-hex Ed25519 public key of Watchdog |
| `heartbeat_interval_secs` | `u64` | `300` | Periodic liveness check-in interval (well inside Watchdog timeout) |
| `cached_grace_secs` | `u64` | `0` | Optional short cached-grace on unreachable Watchdog (`0` = strict fail-closed; NEVER overrides `LOCKED_DOWN`) |
| `request_timeout_ms` | `u64` | `2000` | Per-query timeout preserving `< 1s` nominal unlock latency (`SC-018`) |
| `ca_bundle_pem_path` | `Option<String>` | `None` | Optional custom CA bundle for self-signed Watchdog TLS |

### 2.2 `WatchdogStatusSnapshot` (in-memory telemetry surfaced read-only in Server Web UI, `FR-044`)

| Field | Type | Description |
|-------|------|-------------|
| `paired` | `bool` | Whether Watchdog pairing is enabled |
| `watchdog_url` | `String` | Configured Watchdog endpoint |
| `state` | `Option<String>` | Last verified state (`ARMED`, `WARNING`, `MAINTENANCE`, `TRIPPED`, `UNREACHABLE`) |
| `last_verified_utc` | `Option<String>` | RFC 3339 timestamp of last valid signed response |
| `remaining_secs` | `Option<u64>` | Reported remaining silence countdown seconds at last check-in |
| `canary_epoch` | `Option<u64>` | Last observed Watchdog canary epoch |
| `last_error` | `Option<String>` | Most recent connectivity or signature error (if any) |
