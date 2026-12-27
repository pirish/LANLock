# Attestation Bundle, Policy & Audit Contract

**Feature**: `001-split-secret-unlock-protocol`  
**References**: [spec.md](../spec.md) (`FR-004`, `FR-005`, `FR-010`, `FR-011`, `FR-012`, `FR-013`), [data-model.md](../data-model.md)

---

## 1. Attestation Bundle Structure (`ATTESTATION_SUBMIT` Key `1`)

Canonical CBOR map submitted by the client inside the encrypted `ATTESTATION_SUBMIT` frame:

| CBOR Key | Field | Type | Required? | Notes |
|----------|-------|------|-----------|-------|
| `1` | `client_id` | `bstr(16)` | Yes | Must match `CLIENT_HELLO.client_id`. |
| `2` | `server_nonce` | `bstr(32)` | Yes | Must match `SERVER_CHALLENGE.server_nonce`. |
| `3` | `enrolled_interface` | `tstr(1..32)` | Yes | Deterministic NIC identifier bound at enrollment. |
| `4` | `hardware` | `map` | Yes | Category 1 signals. |
| `5` | `local_lan` | `map` | Yes | Category 2 signals. |
| `6` | `external_net` | `array<map>` | Yes (may be empty) | Category 3 signed beacon context receipts. |
| `7` | `offsite_canaries` | `array<map>` | Yes (may be empty) | Category 4 signed HTTPS / DNS-TXT canary payloads. |

### Category 1: `hardware` Sub-Map

| Key | Signal | Type | Description |
|-----|--------|------|-------------|
| `1` | `dmi_product_uuid` | `Option<tstr>` | Normalized lowercase UUID from `/sys/class/dmi/id/product_uuid`. |
| `2` | `dmi_board_serial` | `Option<tstr>` | Trimmed string from `/sys/class/dmi/id/board_serial`. |
| `3` | `luks_volume_uuids` | `array<tstr>` | Sorted lowercase target LUKS volume UUID(s). |
| `4` | `nic_mac` | `Option<tstr>` | Normalized lowercase colon-separated MAC of `enrolled_interface`. |
| `5` | `tpm_quote` | `Option<map>` | `{quoted_bytes: bstr, signature: bstr, pcr_digest: bstr(32)}` quoting `server_nonce`. |

### Category 2: `local_lan` Sub-Map

| Key | Signal | Type | Description |
|-----|--------|------|-------------|
| `1` | `ipv4_cidrs` | `array<tstr>` | Assigned IPv4 CIDR(s) on `enrolled_interface`. |
| `2` | `ipv6_cidrs` | `array<tstr>` | Assigned IPv6 CIDR(s) on `enrolled_interface`. |
| `3` | `gateway_ip` | `Option<tstr>` | Default gateway IP (IPv4 or IPv6). |
| `4` | `gateway_mac` | `Option<tstr>` | Normalized lowercase L2 MAC address of default gateway from neighbor/ARP table. |
| `5` | `ntp_probes` | `array<map>` | `[{server_ip: tstr, reachable: bool, stratum: uint8, ref_id: tstr}]`. |
| `6` | `dns_resolvers` | `array<map>` | `[{resolver_ip: tstr, reachable: bool, fingerprint: Option<tstr>}]`. |
| `7` | `lan_peers` | `array<map>` | `[{peer_ip: tstr, peer_mac: tstr}]` optional neighbor observations. |

### Category 3: `external_net` Array Elements (`SignedBeaconContextReceipt`)

| Key | Field | Type | Description |
|-----|-------|------|-------------|
| `1` | `beacon_id` | `tstr` | Registered beacon identifier. |
| `2` | `client_nonce` | `bstr(32)` | Client nonce bound to beacon challenge. |
| `3` | `beacon_nonce` | `bstr(32)` | Beacon nonce. |
| `4` | `observed_source_ip` | `tstr` | IPv4 or IPv6 address observed by beacon. |
| `5` | `observed_asn` | `uint32` | BGP ASN observed by beacon. |
| `6` | `deadman_state` | `uint8` | `1 = ARMED_OK`, `2 = LOCKDOWN`, `3 = PANIC_DURESS`. |
| `7` | `context_receipt_sig` | `bstr(64)` | Ed25519 signature verified against beacon's pinned public key. |

### Category 4: `offsite_canaries` Array Elements (`SignedCanaryObservation`)

| Key | Field | Type | Description |
|-----|-------|------|-------------|
| `1` | `canary_id` | `tstr` | Configured canary identifier. |
| `2` | `transport` | `uint8` | `1 = HTTPS`, `2 = DNS_TXT`. |
| `3` | `state` | `uint8` | `1 = OK`, `2 = LOCKDOWN`. |
| `4` | `epoch` | `uint64` | Monotonic canary epoch. |
| `5` | `canary_sig` | `bstr(64)` | Ed25519 signature verified against pinned canary public key. |

---

## 2. Deterministic Policy Evaluation Contract (`FR-005`, `FR-012`, `FR-013`)

Given `(client_identity, attestation_policy, attestation_bundle)`:

1. **Pre-Evaluation Lifecycle Checks**:
   - If `client.status == revoked` → return `DENY(CLIENT_REVOKED)`.
   - If `client.status == locked_out` (and cooldown not expired) → return `DENY(CLIENT_LOCKED_OUT)`.
   - If `client.duress_panic_armed && client.status == duress_armed && policy.duress_config.enabled && policy.duress_config.trigger_on_admin_panic` → return `DURESS(ADMIN_PANIC_ACTIVE, signed_duress_token)`.

2. **Signal Classification**:
   For each configured `SignalRule`:
   - Extract observed value(s) from `attestation_bundle` (after verifying cryptographic signatures on `tpm_quote`, `external_net` receipts, and `offsite_canaries`; invalid signatures produce `AuthFailure` immediately).
   - If no observation is present (e.g., NTP unreachable, DNS canary timed out, gateway ARP not yet populated): classify as `Missing`.
   - Else if rule has `hostile_values` and observed value matches a `hostile_value`: classify as `HostileMatch`.
   - Else if observed value satisfies `allowed_values` (exact match, CIDR containment, ASN match, or `state == OK`): classify as `Pass`.
   - Else: classify as `Mismatch`.

3. **Decision Precedence (Deterministic & Fail-Closed)**:
   - **Step A (Confirmed Hostile Duress)**: If `client.status == duress_armed && policy.duress_config.enabled && policy.duress_config.trigger_on_hostile_indicator` AND at least one `hostile_indicator` rule evaluated to `HostileMatch` → return `DURESS(HOSTILE_INDICATOR_CONFIRMED, signed_duress_token)`.
   - **Step B (Active Required Mismatch)**: If any `required` rule evaluated to `Mismatch` → increment `strike_count`, possibly transition to `locked_out`, return `DENY(POLICY_SIGNAL_MISMATCH)`.
   - **Step C (Active Quorum Mismatch)**: For each `CategoryQuorum(K, N)`: if `(count(Pass) + count(Missing)) < K` (meaning even if missing signals appeared, active mismatches prevent reaching `K`) → increment `strike_count`, possibly transition to `locked_out`, return `DENY(POLICY_QUORUM_NOT_MET_MISMATCH)`.
   - **Step D (Transient Missing Required or Quorum)**: If any `required` rule is `Missing` OR any `CategoryQuorum` has `count(Pass) < K` due to `Missing` signals → do **NOT** increment `strike_count`, return `DENY(POLICY_MISSING_SIGNAL or POLICY_QUORUM_NOT_MET_MISSING, retry_after_secs)`.
   - **Step E (Allow)**: All `required` rules passed and all `CategoryQuorum` thresholds met → reset `strike_count = 0`, decrypt `LocalSecretShare`, return `ALLOW(local_share, share_epoch)`.

---

## 3. Audit Event JSONL Contract (`FR-010`)

Every unlock attempt on both the LAN Lock server and off-site beacon appends one single-line JSON record:

```json
{
  "event_id": "0194058e-7a21-7000-8000-000000000001",
  "recorded_at_utc": "2026-12-26T23:05:00Z",
  "clock_synced": true,
  "monotonic_ms": 48210,
  "component": "lan_lock_server",
  "client_id": "550e8400-e29b-41d4-a716-446655440000",
  "protocol_version": "1.0",
  "outcome": "deny_policy_mismatch",
  "reason_code": 301,
  "signal_results": [
    {"category": "hardware", "signal_key": "dmi_product_uuid", "status": "pass"},
    {"category": "local_lan", "signal_key": "gateway_mac", "status": "mismatch"},
    {"category": "external_net", "signal_key": "public_asn", "status": "pass"}
  ],
  "quorum_results": [
    {"category": "local_lan", "matched": 1, "required_k": 2, "total_n": 3, "passed": false}
  ]
}
```

**Redaction Guarantee**: Audit records MUST NEVER contain `local_share`, `remote_share`, `R_beacon`, `K_luks`, private keys, ephemeral shared secrets, or raw passphrases.
