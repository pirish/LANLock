# Data Model: RHEL Anaconda Installer Plugin for Day-Zero Enrollment

**Feature**: `005-rhel-anaconda-installer-plugin`  
**Date**: 2026-12-28

## 1. Rust Core & Server Entities

### 1.1 `TokenSummary` & Bounded `StoredToken` (`crates/lanlock-core/src/tokens.rs`)

| Field | Type | Constraints / Semantics |
|-------|------|-------------------------|
| `token_id` | `Uuid` | Unique identifier for auditing, listing, and manual revocation |
| `scope` | `TokenScope` | `Enroll`, `Rotate(Uuid)`, `Revoke(Uuid)`, `PanicAdmin`, `PolicyAdmin`, `AuditRead` |
| `label` | `Option<String>` | Optional human-readable tag (e.g., `"rack-a-kickstart-batch"`, max 128 chars) |
| `max_uses` | `Option<u32>` | `Some(1)` default for single-use; `Some(2..=100)` for bounded multi-use Kickstart batches; `None` for TTL-only admin tokens |
| `remaining_uses` | `Option<u32>` | Atomically decremented on `consume()`; token evicted immediately when reaching `0` |
| `created_at_utc` | `String` | RFC 3339 timestamp for display/audit |
| `expires_in_secs` | `u64` | Computed remaining monotonic TTL (never relies on wall-clock for enforcement) |

**State Transitions**:
- `Issued` (`remaining_uses = Some(N)`) → `Peeked` (via `GET /v1/admin/bootstrap`, `remaining_uses` unchanged) → `Consumed` (`remaining_uses -= 1`) → `Exhausted` (removed when `remaining_uses == 0`), OR `Expired` (pruned when `elapsed > ttl`), OR `Revoked` (removed via `revoke_by_id(token_id)`).

### 1.2 `EnrollmentDescriptor` (`crates/lanlock-core/src/appliance.rs` & Python `model.py`)

Serialized as `LLDESC1:<base64url_no_pad(JSON)>`. Treated as sensitive (embeds `enroll_token`).

| Field | Type | Required | Validation Rules |
|-------|------|----------|------------------|
| `v` | `u8` | Yes | Must equal `1` |
| `server_admin_url` | `String` | Yes | Valid `https://` (or `http://` in loopback/LAN tests) base URL |
| `server_unlock_addr` | `String` | Yes | `host:port` (default port `7443`) |
| `server_pk_hex` | `String` | Yes | 64 lowercase hex chars (32-byte Ed25519 verifying key) |
| `server_fp_sha256` | `String` | Yes | `"SHA256:" + hex(SHA-256(ed25519_pk_bytes))`; MUST match `server_pk_hex` |
| `enroll_token` | `String` | Yes | 64 hex chars (32-byte CSPRNG token) |
| `policy_id` | `Option<Uuid>` | No | Optional policy hint pre-selected in interactive spoke |

### 1.3 `ServerIdentityInfo` & `InstallerBootstrapResponse` (`crates/lanlock-server/src/admin.rs`)

- **`ServerIdentityInfo`** (`GET /v1/admin/identity`):
  - `server_ed25519_pk_hex: String`
  - `fingerprint_sha256: String` (`"SHA256:<64-hex>"`)
  - `fingerprint_short: String` (formatted colon-separated prefix for human visual verification)
  - `unlock_port: u16`
  - `protocol_version: u16` (`1`)
- **`InstallerBootstrapResponse`** (`GET /v1/admin/bootstrap`):
  - `identity: ServerIdentityInfo`
  - `default_policy_id: Option<Uuid>`
  - `policies: Vec<BootstrapPolicySummary>` (`policy_id`, `name`, `duress_mode`, `beacon_threshold_m`, `beacon_total_n`)
  - `beacons: Vec<BootstrapBeaconSummary>` (`beacon_id`, `exchange_url`, `beacon_ed25519_pk_hex`)
  - `token_id: Uuid`
  - `token_remaining_uses: Option<u32>`
  - `token_expires_in_secs: u64`

### 1.4 `BreakGlassEnvelope` (`LANLOCKBG1` & `LANLOCKBG2`, `crates/lanlock-enroll/src/breakglass.rs`)

- **`LANLOCKBG1`** (existing symmetric passphrase envelope): `b"LANLOCKBG1" || salt[16] || nonce[12] || chacha20poly1305_ct` (HKDF-SHA256 from passphrase).
- **`LANLOCKBG2`** (new asymmetric X25519 recipient-sealed envelope):
  - Public key string: `LLBGPK1:<64-hex>` (32-byte X25519 public key, safe to place in Kickstart `%addon`).
  - Private key string: `LLBGSK1:<64-hex>` (32-byte X25519 static secret, stored offline `0600` by administrator).
  - Binary layout: `b"LANLOCKBG2" || ephemeral_x25519_pk[32] || nonce[12] || chacha20poly1305_ct` with AAD `b"LANLOCKBG2" || ephemeral_pk || recipient_pk`.

### 1.5 `EscrowUploadReceipt` (`crates/lanlock-enroll/src/escrow.rs`)

| Field | Type | Description |
|-------|------|-------------|
| `endpoint_url` | `String` | Sanitized HTTPS destination URL |
| `http_status` | `u16` | Verified 2xx HTTP status |
| `archive_sha256` | `String` | SHA-256 hex of uploaded encrypted `.llbg` archive |
| `recovery_fingerprint` | `String` | 6-char uppercase break-glass manifest fingerprint |
| `bytes_uploaded` | `usize` | Exact uploaded byte count |

---

## 2. Anaconda Addon Domain Entities (`anaconda/org_lanlock_enrollment/`)

### 2.1 `LanLockAddonConfig` (`model.py`)

| Field | Type | Default | Persisted to `/root/anaconda-ks.cfg`? |
|-------|------|---------|---------------------------------------|
| `enabled` | `bool` | `False` | Yes (`--enabled` when true) |
| `server_admin_url` | `str` | `""` | Yes |
| `server_unlock_addr` | `str` | `""` | Yes |
| `server_fingerprint` | `str` | `""` | Yes (pinned `SHA256:...` or 64-hex pk) |
| `server_pk_hex` | `str` | `""` | Yes |
| `fingerprint_confirmed` | `bool` | `False` | No (runtime guard) |
| `enroll_token` | `str` | `""` | **NEVER** (scrubbed/omitted) |
| `descriptor_raw` | `str` | `""` | **NEVER** (scrubbed/omitted) |
| `beacons` | `list[BeaconRef]` | `[]` | Yes (non-secret URL + pk) |
| `beacon_threshold_m` | `int` | `1` | Yes |
| `policy_id` | `Optional[str]` | `None` | Yes |
| `devices` | `list[str]` | `[]` (all detected LUKS) | Yes (if explicit) |
| `failure_mode` | `FailureMode` | `continue_with_manual_luks` | Yes (`continue_with_manual_luks` \| `abort`) |
| `breakglass_mode` | `BreakGlassMode` | `removable_media` | Yes (`removable_media` \| `local_path` \| `https_escrow` \| `interactive_printable`) |
| `breakglass_dest` | `str` | `""` | Yes (path or sanitized HTTPS URL) |
| `breakglass_pubkey` | `str` | `""` | Yes (`LLBGPK1:...`, public key only!) |
| `breakglass_passphrase` | `str` | `""` | **NEVER** (scrubbed/omitted) |
| `escrow_token` | `str` | `""` | **NEVER** (scrubbed/omitted) |
| `escrow_ca_bundle` | `str` | `""` | Yes (path) |
| `interactive_recovery_confirmed` | `bool` | `False` | No (runtime confirmation gate) |
| `retry_budget_secs` | `int` | `120` | Yes |

### 2.2 `InstallationEnrollmentResult` (`installer_task.py`)

| Field | Type | Description |
|-------|------|-------------|
| `status` | `enum` | `skipped` \| `enrolled` \| `rolled_back_continue` \| `aborted` |
| `client_id` | `Optional[str]` | Enrolled client UUID on success |
| `enrolled_volumes` | `list[str]` | Volume UUIDs bound to dedicated auto-unlock slots |
| `provisioning_source` | `enum` | `preinstalled` \| `rpm_repo` \| `bundled_payload` |
| `breakglass_destination` | `Optional[str]` | Verified export path, HTTPS escrow receipt URL, or `interactive_confirmed` |
| `recovery_fingerprint` | `Optional[str]` | 6-char recovery fingerprint for operator verification |
| `recovery_sheet_text` | `Optional[str]` | Printable/scannable sheet (memory-only for interactive display; never written to logs) |
| `scrubbed_files` | `list[str]` | Paths scrubbed during mandatory `finally` cleanup |
| `warnings` | `list[str]` | Non-fatal warnings or post-boot remediation instructions |
| `error` | `Optional[str]` | Root cause when status is `rolled_back_continue` or `aborted` |

**Transaction State Machine**:
`INIT` → `PREFLIGHT_VALIDATED` → `CLIENT_PROVISIONED` → `ROLLBACK_CHECKPOINTED` → `ENROLLING` → `BREAKGLASS_VERIFIED_AND_EXPORTED` → `SCRUBBED` → `ENROLLED`.
Any failure in `PREFLIGHT_VALIDATED..BREAKGLASS_VERIFIED_AND_EXPORTED` transitions to `ROLLING_BACK` → `REMEDIATION_NOTED` → `SCRUBBED` → (`ROLLED_BACK_CONTINUE` if `continue_with_manual_luks` else `ABORTED`). Scrubbing executes unconditionally on every exit path.
