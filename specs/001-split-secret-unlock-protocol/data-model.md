# Phase 1 Data Model: Split-Secret Unlock, Environmental Attestation & Off-Site Beacon Protocol

**Feature**: `001-split-secret-unlock-protocol`  
**Date**: 2026-12-26  
**Spec Reference**: [spec.md](./spec.md)

## Entity Overview & Relationships

```text
AttestationPolicy (1) <---- (N) ClientIdentity (1) ---- (1) LocalSecretShare [Server]
                                      |
                                      +---- (N) BeaconShareAssignment (M-of-N) ---> OffSiteBeacon
                                      |
                                      +---- (N) HandshakeChallenge [Ephemeral, Monotonic TTL]
                                      |
                                      +---- (N) AuditEvent [Append-only, Redacted]
```

All cryptographic keys and shares listed below are strictly segregated by trust boundary:
- **LAN Lock Server** persists: `ServerIdentity`, `AttestationPolicy`, `ClientIdentity`, `LocalSecretShare`, `RegisteredBeaconRelay` (optional), `AuditEvent`. Never stores `RemoteBeaconShare` or `ReconstructedUnlockKey`.
- **Off-Site Beacon** persists: `BeaconIdentity`, `BeaconClientRecord`, `RemoteBeaconShare`, `DeadManState`, `AuditEvent`. Never stores `LocalSecretShare` or `ReconstructedUnlockKey`.
- **Client (`/boot` enrollment config)** persists: `ClientEnrollmentConfig` (client ID, pinned server/beacon/canary Ed25519 public keys, enrolled interface/volume IDs, M-of-N beacon endpoints, client Ed25519 identity key or TPM-sealed handle). Never stores `LocalSecretShare`, `RemoteBeaconShare`, or `ReconstructedUnlockKey`.

---

## 1. ClientIdentity (Server-Side Record)

Represents an enrolled host managed by the LAN Lock server.

| Field | Type | Constraints / Validation |
|-------|------|--------------------------|
| `client_id` | UUID / 16-byte ID | Primary key; globally unique per enrolled machine. |
| `display_name` | String (1..64 chars) | Human-readable hostname/label; UTF-8, no control chars. |
| `client_ed25519_pk` | `[u8; 32]` | Required; pinned Ed25519 public key used to verify `ATTESTATION_SUBMIT`. |
| `tpm_ak_pk` | `Option<Vec<u8>>` | Optional TPM 2.0 Attestation Key public blob (if TPM quote required/enabled). |
| `expected_hardware` | `ExpectedHardwareProfile` | Bound DMI UUID/serial, enrolled NIC MAC(s), target LUKS volume UUID(s) (at least 1). |
| `policy_id` | UUID | Foreign key referencing `AttestationPolicy`. |
| `status` | `ClientStatus` | Enum: `active`, `locked_out`, `duress_armed`, `revoked`. |
| `strike_count` | `u32` | Default `0`; incremented only on `AuthFailure` or `ActiveSignalMismatch` (never on transient missing signals). |
| `locked_out_at_monotonic_ms` | `Option<u64>` | Set when transitioning to `locked_out`; evaluated against monotonic clock for optional cooldown. |
| `share_epoch` | `u64` | Monotonically increasing key-rotation epoch (`>= 1`); must match beacon shares and client config. |
| `duress_panic_armed` | `bool` | Default `false`; explicit administrator panic flag (only actionable if client policy opts into duress). |
| `created_at_utc` | RFC 3339 String | Informational metadata (never used for replay security). |
| `updated_at_utc` | RFC 3339 String | Informational metadata. |

### State Transitions (`ClientStatus`)

| From | To | Trigger | Side Effects |
|------|----|---------|--------------|
| `active` | `locked_out` | `strike_count >= policy.lockout_threshold`, manual admin lock, or Watchdog lockdown | Refuse local share non-destructively; emit `AuditEvent`. |
| `active` | `duress_armed` | Explicit administrator opt-in when attaching a duress-enabled policy | Enables signed duress token issuance on confirmed hostile match or explicit panic. |
| `duress_armed` | `locked_out` | Repeated auth failures (non-hostile) or Watchdog non-destructive lockdown | Refuse local share non-destructively unless admin explicitly escalated Watchdog lockdown. |
| `locked_out` | `active` / `duress_armed` | Explicit admin reset OR `policy.lockout_cooldown_secs > 0` elapsed on monotonic clock | Resets `strike_count = 0`, clears `locked_out_at_monotonic_ms`. |
| Any | `revoked` | Explicit admin revocation / decommission | Permanent non-destructive refusal (`CLIENT_REVOKED`); local share zeroized/deleted. |

---

## 2. LocalSecretShare & RemoteBeaconShare

Independent split-secret components (`FR-001`, `FR-008`).

### LocalSecretShare (LAN Lock Server)

| Field | Type | Constraints / Validation |
|-------|------|--------------------------|
| `client_id` | UUID | Primary key / FK to `ClientIdentity`. |
| `share_epoch` | `u64` | Must equal `ClientIdentity.share_epoch`. |
| `encrypted_share` | `Vec<u8>` (48 bytes) | ChaCha20-Poly1305 ciphertext (32-byte `S_local` + 16-byte tag) encrypted under server storage key with AAD `(client_id || share_epoch)`. |
| `storage_nonce` | `[u8; 12]` | Unique CSPRNG nonce per encryption/rotation. |

### RemoteBeaconShare (Off-Site Beacon)

| Field | Type | Constraints / Validation |
|-------|------|--------------------------|
| `client_id` | UUID | Primary key / FK to `BeaconClientRecord`. |
| `beacon_id` | String (1..64 chars) | Unique identifier for this off-site beacon instance. |
| `share_index` | `u8` | Shamir evaluation x-coordinate (`1..=16`), unique per beacon for a given client. |
| `threshold_m` | `u8` | Threshold `M` (`1 <= M <= total_n <= 16`). |
| `total_n` | `u8` | Total beacons `N` (`1 <= N <= 16`). |
| `share_epoch` | `u64` | Must match `ClientIdentity.share_epoch` and client request. |
| `encrypted_share` | `Vec<u8>` (48 bytes) | ChaCha20-Poly1305 ciphertext (32-byte Shamir `y_i` + 16-byte tag) under beacon storage key. |
| `storage_nonce` | `[u8; 12]` | Unique CSPRNG nonce. |

### Reconstruction Invariant (Client Volatile Memory Only)

- Client holds `Zeroizing<[u8; 32]>` for `S_local` and `M` distinct `(share_index, Zeroizing<[u8; 32]>)` pairs from beacons at matching `share_epoch`.
- Client computes `R_beacon = ShamirGF256::reconstruct([(i_1, y_1), ..., (i_M, y_M)])` inside `Zeroizing<[u8; 32]>`.
- Client derives `K_luks = HKDF-SHA256(ikm = S_local || R_beacon, salt = client_id || volume_uuid || share_epoch_be, info = "lanlock-v1-luks-unlock")` inside `Zeroizing<[u8; 32]>`.
- All intermediate buffers (`S_local`, `y_i`, `R_beacon`, `K_luks`) are zeroized immediately after passing `K_luks` to the LUKS unlock seam or on any failure/interrupt.

---

## 3. AttestationPolicy

Configurable per-client or shared rule set (`FR-005`, `FR-012`, `FR-013`).

| Field | Type | Constraints / Validation |
|-------|------|--------------------------|
| `policy_id` | UUID | Primary key. |
| `name` | String (1..64 chars) | Unique policy name. |
| `signal_rules` | `Vec<SignalRule>` | Rules for individual signals across the 4 categories (`hardware`, `local_lan`, `external_net`, `offsite_canary`). |
| `group_quorums` | `Vec<CategoryQuorum>` | Optional K-of-N thresholds per category (`1 <= min_matches <= signal_keys.len()`). |
| `beacon_threshold_m` | `u8` | Required off-site beacon shares `M` (`1 <= M <= beacon_total_n <= 16`). |
| `beacon_total_n` | `u8` | Configured off-site beacons `N`. |
| `retry_budget_secs` | `u32` | Default `180`; range `10..=900`. |
| `lockout_threshold` | `u32` | Default `5`; consecutive `AuthFailure` or `ActiveSignalMismatch` count before `locked_out` (`>= 1`). |
| `lockout_cooldown_secs` | `Option<u32>` | Default `None` (admin manual reset required); if `Some(s)`, auto-recovers after `s` monotonic seconds. |
| `duress_config` | `DuressPolicyConfig` | Strictly opt-in (`enabled: false` by default). |

### SignalRule

| Field | Type | Constraints / Validation |
|-------|------|--------------------------|
| `category` | `SignalCategory` | Enum: `hardware`, `local_lan`, `external_net`, `offsite_canary`. |
| `signal_key` | `SignalKey` | Enum: `tpm_quote`, `dmi_product_uuid`, `dmi_board_serial`, `luks_volume_uuid`, `nic_mac`, `lan_subnet`, `gateway_ip`, `gateway_mac`, `ntp_server`, `dns_resolver`, `lan_peer_mac`, `public_ip_cidr`, `public_asn`, `canary_state`. |
| `mode` | `RuleMode` | Enum: `required`, `optional`, `quorum_member`, `hostile_indicator`. |
| `allowed_values` | `Vec<String>` | Allowed exact values, CIDRs (IPv4/IPv6), or ASN integers (e.g., `AS7922`). |
| `hostile_values` | `Vec<String>` | Non-empty only when `mode == hostile_indicator` (or paired with explicit confirmed hostile predicate); missing values NEVER match `hostile_values`. |

### CategoryQuorum

| Field | Type | Constraints / Validation |
|-------|------|--------------------------|
| `category` | `SignalCategory` | Target signal category. |
| `signal_keys` | `Vec<SignalKey>` | Subset of `quorum_member` signals in this category (length `N >= 1`). |
| `min_matches` | `u8` | Required passing signals `K` (`1 <= K <= N`). |

### DuressPolicyConfig

| Field | Type | Constraints / Validation |
|-------|------|--------------------------|
| `enabled` | `bool` | Default `false` (strictly opt-in per Principle 3). |
| `action` | `DuressAction` | Enum: `revoke_auto_slot`, `wipe_all_keyslots`. |
| `trigger_on_hostile_indicator` | `bool` | Default `false`; requires explicit `hostile_indicator` rule match (never missing signals). |
| `trigger_on_admin_panic` | `bool` | Default `true` (when `enabled == true`). |
| `trigger_on_deadman_escalation` | `bool` | Default `false`; Watchdog silence defaults to non-destructive lockdown unless explicitly opted in. |

---

## 4. AttestationBundle (Wire Entity Submitted by Client)

Signed, nonce-bound snapshot collected during early boot (`FR-004`, `FR-011`).

| Field | Type | Description |
|-------|------|-------------|
| `client_id` | UUID | Enrolled client identifier. |
| `server_nonce` | `[u8; 32]` | Exact nonce issued in `SERVER_CHALLENGE` (prevents replay). |
| `enrolled_interface` | String | Deterministic NIC name bound at enrollment (e.g., `enp1s0`, `bond0`). |
| `hardware` | `HardwareSignals` | `dmi_product_uuid`, `dmi_board_serial`, `luks_volume_uuids: Vec<String>`, `nic_mac`, `tpm_quote: Option<TpmQuotePayload>`. |
| `local_lan` | `LocalLanSignals` | `ipv4_cidrs`, `ipv6_cidrs`, `gateway_ip`, `gateway_mac`, `ntp_probes: Vec<NtpProbeResult>`, `dns_resolvers: Vec<DnsResolverInfo>`, `lan_peers: Vec<LanPeerObservation>`. |
| `external_net` | `Vec<SignedBeaconContextReceipt>` | One or more Ed25519-signed receipts from off-site beacons containing `{beacon_id, observed_source_ip, observed_asn, client_nonce, beacon_nonce, sig}`. |
| `offsite_canaries` | `Vec<SignedCanaryObservation>` | Optional signed HTTPS or DNS-TXT canary payloads verified against pinned administrator/Watchdog public key. |

---

## 5. OffSiteBeacon & BeaconClientRecord (Beacon-Side Entity)

Independent off-site service holding one threshold share per client (`FR-006`).

| Field | Type | Constraints / Validation |
|-------|------|--------------------------|
| `beacon_id` | String (1..64 chars) | Unique beacon identifier. |
| `beacon_ed25519_pk` | `[u8; 32]` | Public key pinned in client enrollment config and LAN Lock server (for verifying external context receipts). |
| `client_id` | UUID | Enrolled client identifier. |
| `client_ed25519_pk` | `[u8; 32]` | Pinned client public key for verifying `BEACON_SHARE_REQUEST`. |
| `allowed_asns` | `Vec<u32>` | Optional BGP ASN allowlist (if non-empty, `observed_asn` MUST match). |
| `allowed_cidrs` | `Vec<IpNet>` | Optional IPv4/IPv6 CIDR allowlist (if non-empty, `observed_source_ip` MUST match). |
| `deadman_state` | `DeadManState` | Enum: `armed_ok`, `lockdown` (non-destructive share refusal), `panic_duress` (explicit admin panic only). |
| `client_status` | `BeaconClientStatus` | Enum: `active`, `locked_out`, `revoked`. |
| `strike_count` | `u32` | Monotonic failure counter for auth/origin-mismatch lockout (`FR-013`). |
| `lockout_threshold` | `u32` | Default `5`. |
| `lockout_cooldown_secs` | `Option<u32>` | Optional auto-clear cooldown. |

---

## 6. HandshakeChallenge (Ephemeral In-Memory State)

Prevents replay without relying on wall-clock time (`FR-003`).

| Field | Type | Constraints / Validation |
|-------|------|--------------------------|
| `nonce` | `[u8; 32]` | CSPRNG single-use challenge nonce. |
| `client_id` | UUID | Bound client identity. |
| `ephemeral_x25519_sk` | `Zeroizing<[u8; 32]>` | Ephemeral keypair secret; zeroized immediately after key agreement or expiry. |
| `transcript_hash` | `[u8; 32]` | Running SHA-256 transcript digest. |
| `created_monotonic` | `Instant` | Monotonic creation instant; invalidated after `30s` TTL or upon single use (consumed immediately on submission). |

---

## 7. AuditEvent (Server & Beacon Append-Only Log)

Structured, redacted security record (`FR-008`, `FR-010`).

| Field | Type | Description |
|-------|------|-------------|
| `event_id` | UUID | Unique audit record ID. |
| `recorded_at_utc` | RFC 3339 String | Best-effort wall-clock timestamp (marked `clock_synced: bool` when Pi Zero RTC is unsynced). |
| `monotonic_ms` | `u64` | Monotonic uptime milliseconds for strict ordering across unsynced boots. |
| `component` | Enum | `lan_lock_server` or `offsite_beacon`. |
| `client_id` | `Option<UUID>` | Target client ID (if parseable). |
| `protocol_version` | String | Negotiated wire version (e.g., `"1.0"`). |
| `outcome` | `AuditOutcome` | Enum: `allow`, `deny_transient_missing`, `deny_policy_mismatch`, `deny_auth_failed`, `deny_locked_out`, `deny_revoked`, `deny_rate_limited`, `deny_deadman_lockdown`, `deny_version_incompatible`, `duress_issued`. |
| `signal_results` | `Vec<SignalEvalSummary>` | Per-signal `{category, signal_key, status: pass|missing|mismatch|hostile_match}` — strictly NO secret shares, keys, or passphrases. |
| `quorum_results` | `Vec<QuorumEvalSummary>` | Per-category `{category, matched, required_k, total_n, passed}`. |
| `duress_action` | `Option<DuressAction>` | Present only when `outcome == duress_issued`. |
