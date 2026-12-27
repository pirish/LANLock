# Wire Protocol Contract: Client ↔ LAN Lock Server & Opaque Beacon Relay

**Protocol Version**: `1.0` (`version_major = 1`, `version_minor = 0`)  
**Default Transport**: TCP port `7443` (binary framed)  
**Target Compatibility**: Full Raspberry Pi Zero Linux appliance (v1) AND constrained ESP32 / MicroPython companions (v2)

---

## 1. Binary Frame Header (8 Bytes, Big-Endian)

Every message on the wire (both plaintext handshake frames and AEAD-encrypted session frames) MUST begin with this exact 8-byte header:

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   MAGIC[0]=0x4C ('L') |   MAGIC[1]=0x4C ('L') | VER_MAJ | VER_MIN |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|    MSG_TYPE   |     FLAGS     |          PAYLOAD_LEN          |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   PAYLOAD (0..16384 bytes)                    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- `MAGIC`: Fixed `[0x4C, 0x4C]` (`"LL"`). Any mismatch closes connection immediately.
- `VER_MAJ`: `u8` (`1`). Major mismatch MUST fail closed with `ERROR` (`VERSION_INCOMPATIBLE`) and connection close.
- `VER_MIN`: `u8` (`0`). Minor differences negotiate to `min(client_minor, server_minor)`.
- `MSG_TYPE`: `u8` message discriminator (see table below).
- `FLAGS`: `u8` bitmask:
  - `0x01`: `FLAG_ENCRYPTED` — payload is `ChaCha20-Poly1305(key, nonce_counter, plaintext_cbor, aad = 8-byte header)`.
- `PAYLOAD_LEN`: `u16` big-endian. Maximum allowed payload size is **`16384` bytes (16 KiB)**. Frames exceeding `16384` bytes MUST be rejected and connection closed before allocation.

### Message Types

| Code | Name | Direction | Encrypted (`FLAGS & 0x01`) | Profile |
|------|------|-----------|----------------------------|---------|
| `0x01` | `CLIENT_HELLO` | Client → Server | No | `CORE_UNLOCK_V1` |
| `0x02` | `SERVER_CHALLENGE` | Server → Client | No | `CORE_UNLOCK_V1` |
| `0x03` | `ATTESTATION_SUBMIT` | Client → Server | Yes (`K_c2s`) | `CORE_UNLOCK_V1` |
| `0x04` | `UNLOCK_DECISION` | Server → Client | Yes (`K_s2c`) | `CORE_UNLOCK_V1` |
| `0x10` | `RELAY_REQUEST` | Client → Server | Yes (`K_c2s`) | `BEACON_RELAY` (optional) |
| `0x11` | `RELAY_RESPONSE` | Server → Client | Yes (`K_s2c`) | `BEACON_RELAY` (optional) |
| `0x7F` | `PROTOCOL_ERROR` | Either | Optional | `CORE_UNLOCK_V1` |

### Capability Bitmask (`u32`)

| Bit | Name | Required on Constrained Server (ESP32)? |
|-----|------|-----------------------------------------|
| `0x0000_0001` | `CORE_UNLOCK_V1` | **Yes** (mandatory) |
| `0x0000_0002` | `BEACON_RELAY` | No (full-featured appliance only) |
| `0x0000_0004` | `DURESS_TOKENS` | No (opt-in) |

Negotiated capabilities = `client_caps & server_caps`. If `(negotiated_caps & CORE_UNLOCK_V1) == 0`, both peers MUST abort with `CAPABILITY_MISMATCH`.

---

## 2. Canonical CBOR Payloads (RFC 8949 Section 4.2)

All payloads use deterministic canonical CBOR maps with small integer keys to minimize byte size and simplify MicroPython/ESP32 parsing.

### `0x01` `CLIENT_HELLO` (Plaintext)

| CBOR Key | Field | Type | Validation |
|----------|-------|------|------------|
| `1` | `client_id` | `bstr(16)` | 16-byte client UUID |
| `2` | `client_ephemeral_pk` | `bstr(32)` | Fresh X25519 ephemeral public key |
| `3` | `client_nonce` | `bstr(32)` | Fresh 32-byte CSPRNG nonce |
| `4` | `requested_caps` | `uint32` | Capability bitmask (`CORE_UNLOCK_V1` MUST be set) |
| `5` | `share_epoch` | `uint64` | Client's expected share rotation epoch |

### `0x02` `SERVER_CHALLENGE` (Plaintext)

| CBOR Key | Field | Type | Validation |
|----------|-------|------|------------|
| `1` | `server_id` | `tstr(1..64)` | Server identifier |
| `2` | `server_ephemeral_pk` | `bstr(32)` | Fresh X25519 ephemeral public key |
| `3` | `server_nonce` | `bstr(32)` | Fresh 32-byte CSPRNG single-use nonce (30s monotonic TTL) |
| `4` | `negotiated_caps` | `uint32` | `client_caps & server_caps` |
| `5` | `server_sig` | `bstr(64)` | Ed25519 signature over `SHA-256("lanlock-v1-s-chal" || raw_frame(CLIENT_HELLO) || canonical_cbor(keys 1..4))` |

#### Session Key Derivation (After `SERVER_CHALLENGE` Verified)

1. `shared_secret = X25519(ephemeral_sk, peer_ephemeral_pk)` (MUST reject all-zero output).
2. `transcript_1 = SHA-256(raw_frame(CLIENT_HELLO) || raw_frame(SERVER_CHALLENGE))`.
3. `prk = HKDF-Extract(salt = transcript_1, ikm = shared_secret)`.
4. `K_c2s = HKDF-Expand(prk, info = "lanlock-v1-c2s", len = 32)`.
5. `K_s2c = HKDF-Expand(prk, info = "lanlock-v1-s2c", len = 32)`.
6. Per-direction 12-byte AEAD nonce = `[0x00, 0x00, 0x00, 0x00] || u64_be(seq_counter)` starting at `0` and incrementing by `1` per encrypted frame.

### `0x03` `ATTESTATION_SUBMIT` (Encrypted under `K_c2s`)

| CBOR Key | Field | Type | Validation |
|----------|-------|------|------------|
| `1` | `attestation_bundle` | `map` | Canonical CBOR attestation bundle (see [attestation-policy-schema.md](./attestation-policy-schema.md)) |
| `2` | `client_sig` | `bstr(64)` | Ed25519 signature by client's identity key over `SHA-256("lanlock-v1-c-attest" || transcript_1 || canonical_cbor(attestation_bundle))` |

### `0x04` `UNLOCK_DECISION` (Encrypted under `K_s2c`)

| CBOR Key | Field | Type | Presence |
|----------|-------|------|----------|
| `1` | `decision` | `uint8` | Always: `1 = ALLOW`, `2 = DENY`, `3 = DURESS` |
| `2` | `reason_code` | `uint16` | Always (`0 = OK`, or error/denial code below) |
| `3` | `local_share` | `bstr(32)` | Present **ONLY** when `decision == ALLOW` |
| `4` | `share_epoch` | `uint64` | Present when `decision == ALLOW` |
| `5` | `retry_after_secs` | `uint16` | Present on transient `DENY` or rate limiting |
| `6` | `failed_categories` | `array<uint8>` | Optional non-sensitive category codes (`1=hardware, 2=local_lan, 3=external_net, 4=canary`) on `DENY` |
| `7` | `duress_token` | `map` | Present **ONLY** when `decision == DURESS` and `DURESS_TOKENS` negotiated |

#### `duress_token` Sub-Map (Replay-Protected, Principle 3)

| CBOR Key | Field | Type | Description |
|----------|-------|------|-------------|
| `1` | `duress_action` | `uint8` | `1 = REVOKE_AUTO_SLOT`, `2 = WIPE_ALL_KEYSLOTS` |
| `2` | `client_id` | `bstr(16)` | Target client UUID |
| `3` | `client_nonce` | `bstr(32)` | Echo of `CLIENT_HELLO.client_nonce` |
| `4` | `server_nonce` | `bstr(32)` | Echo of `SERVER_CHALLENGE.server_nonce` |
| `5` | `token_epoch` | `uint64` | Monotonic duress counter |
| `6` | `duress_sig` | `bstr(64)` | Ed25519 signature by server key over `SHA-256("lanlock-v1-duress" || canonical_cbor(keys 1..5))` |

Client MUST reject any `duress_token` whose `client_id`, `client_nonce`, `server_nonce`, or Ed25519 signature fails verification, or if the client is not locally configured to permit duress execution.

### `0x10` `RELAY_REQUEST` & `0x11` `RELAY_RESPONSE` (Encrypted under `K_c2s` / `K_s2c`, Optional `BEACON_RELAY`)

Permits isolated-VLAN clients to tunnel end-to-end encrypted off-site beacon frames (`0x21`–`0x24`) through a full-featured LAN Lock server after `SERVER_CHALLENGE` completes (before or during attestation so beacon external-context receipts can be collected before `ATTESTATION_SUBMIT`).

- **`RELAY_REQUEST` (`0x10`)**:
  - `1`: `beacon_id` (`tstr(1..64)`) — must match a beacon endpoint pre-registered on the server (prevents open SSRF proxy abuse!).
  - `2`: `opaque_beacon_frame` (`bstr(8..14336)`) — complete client↔beacon binary frame.
- **`RELAY_RESPONSE` (`0x11`)**:
  - `1`: `beacon_id` (`tstr(1..64)`)
  - `2`: `status` (`uint16`: `0 = OK`, `401 = UNKNOWN_BEACON`, `502 = BEACON_UNREACHABLE`, `504 = BEACON_TIMEOUT`)
  - `3`: `opaque_beacon_reply` (`bstr(8..14336)`, present when `status == 0`)

---

## 3. Reason & Error Codes (`u16`)

| Code | Name | Transient (Retryable)? | Increments `strike_count`? |
|------|------|------------------------|----------------------------|
| `0` | `OK` | No | No |
| `100` | `VERSION_INCOMPATIBLE` | No | No |
| `101` | `CAPABILITY_MISMATCH` | No | No |
| `102` | `MALFORMED_FRAME` | No | Yes |
| `200` | `AUTH_FAILED` | No | Yes |
| `201` | `NONCE_EXPIRED_OR_REPLAYED` | Yes (new handshake) | Yes |
| `202` | `UNKNOWN_CLIENT` | No | No (IP rate-limited) |
| `203` | `EPOCH_MISMATCH` | No | No |
| `300` | `POLICY_MISSING_SIGNAL` | Yes (retry with backoff) | **No** (`FR-013`) |
| `301` | `POLICY_SIGNAL_MISMATCH` | No | **Yes** (`FR-013`) |
| `302` | `POLICY_QUORUM_NOT_MET_MISSING` | Yes (retry with backoff) | **No** (`FR-013`) |
| `303` | `POLICY_QUORUM_NOT_MET_MISMATCH` | No | **Yes** (`FR-013`) |
| `310` | `CLIENT_LOCKED_OUT` | No (unless cooldown set) | No |
| `311` | `CLIENT_REVOKED` | No | No |
| `312` | `RATE_LIMITED` | Yes (honor `retry_after_secs`) | No |
| `320` | `DEADMAN_LOCKDOWN` | Yes (until admin restores) | No |
| `330` | `HOSTILE_INDICATOR_CONFIRMED` | No | No (triggers opt-in duress) |
| `331` | `ADMIN_PANIC_ACTIVE` | No | No (triggers opt-in duress) |
