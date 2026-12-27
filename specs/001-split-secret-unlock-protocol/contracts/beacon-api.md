# Off-Site Beacon & Canary Contract

**Protocol Version**: `1.0`  
**Transports**:
1. **Direct (Default)**: HTTPS `POST /v1/beacon/exchange` with `Content-Type: application/octet-stream` carrying exact 8-byte-framed binary messages (`0x21`–`0x24`).
2. **Opaque Server Relay (Optional)**: Same binary frames tunneled verbatim inside LAN Lock Server `RELAY_REQUEST` (`0x10`) / `RELAY_RESPONSE` (`0x11`).

Regardless of transport (even behind HTTPS reverse proxies or through a compromised LAN Lock server relay), all share-bearing messages (`0x23`, `0x24`) are end-to-end encrypted and authenticated between the enrolled client and the off-site beacon using Ed25519 + ephemeral X25519 + ChaCha20-Poly1305.

---

## 1. Beacon Binary Message Types

Uses the identical 8-byte binary header defined in [wire-protocol.md](./wire-protocol.md).

| Code | Name | Direction | Encrypted (`FLAGS & 0x01`) |
|------|------|-----------|----------------------------|
| `0x21` | `BEACON_HELLO` | Client → Beacon | No |
| `0x22` | `BEACON_CHALLENGE` | Beacon → Client | No |
| `0x23` | `BEACON_SHARE_REQUEST` | Client → Beacon | Yes (`K_cb`) |
| `0x24` | `BEACON_SHARE_RESPONSE` | Beacon → Client | Yes (`K_bc`) |

---

## 2. Message Schemas (Canonical CBOR)

### `0x21` `BEACON_HELLO` (Plaintext)

| CBOR Key | Field | Type | Validation |
|----------|-------|------|------------|
| `1` | `client_id` | `bstr(16)` | Enrolled client UUID |
| `2` | `beacon_id` | `tstr(1..64)` | Target beacon identifier |
| `3` | `client_beacon_ephemeral_pk` | `bstr(32)` | Fresh X25519 ephemeral public key |
| `4` | `client_nonce` | `bstr(32)` | Fresh 32-byte CSPRNG nonce |
| `5` | `share_epoch` | `uint64` | Expected share epoch |

### `0x22` `BEACON_CHALLENGE` (Plaintext)

The beacon observes the client's (or LAN site's) source public IP (`observed_source_ip`) and resolves its BGP ASN (`observed_asn`) via its authoritative ASN database.

| CBOR Key | Field | Type | Validation |
|----------|-------|------|------------|
| `1` | `beacon_id` | `tstr(1..64)` | Beacon identifier |
| `2` | `beacon_ephemeral_pk` | `bstr(32)` | Fresh X25519 ephemeral public key |
| `3` | `beacon_nonce` | `bstr(32)` | Fresh 32-byte single-use nonce (30s monotonic TTL) |
| `4` | `observed_source_ip` | `tstr` | Canonical IPv4 or IPv6 address string observed by beacon |
| `5` | `observed_asn` | `uint32` | Observed BGP ASN (`0` if unresolvable) |
| `6` | `deadman_state` | `uint8` | `1 = ARMED_OK`, `2 = LOCKDOWN`, `3 = PANIC_DURESS` |
| `7` | `context_receipt_sig` | `bstr(64)` | Ed25519 signature by beacon key over `SHA-256("lanlock-v1-ext-ctx" || client_id || client_nonce || beacon_nonce || beacon_id || observed_source_ip || u32_be(observed_asn) || u8(deadman_state))` |
| `8` | `beacon_sig` | `bstr(64)` | Ed25519 signature by beacon key over `SHA-256("lanlock-v1-b-chal" || raw_frame(BEACON_HELLO) || canonical_cbor(keys 1..7))` |

> **Design Note**: Separating `context_receipt_sig` (key `7`) allows the client to forward `{beacon_id, client_nonce, beacon_nonce, observed_source_ip, observed_asn, deadman_state, context_receipt_sig}` inside `ATTESTATION_SUBMIT` to the LAN Lock server, proving external IP/ASN context cryptographically without revealing beacon ephemeral keys or share data.

#### Client ↔ Beacon Session Key Derivation

1. `shared_secret = X25519(ephemeral_sk, peer_ephemeral_pk)` (reject all-zero).
2. `beacon_transcript_1 = SHA-256(raw_frame(BEACON_HELLO) || raw_frame(BEACON_CHALLENGE))`.
3. `prk = HKDF-Extract(salt = beacon_transcript_1, ikm = shared_secret)`.
4. `K_cb = HKDF-Expand(prk, info = "lanlock-v1-cb", len = 32)`.
5. `K_bc = HKDF-Expand(prk, info = "lanlock-v1-bc", len = 32)`.

### `0x23` `BEACON_SHARE_REQUEST` (Encrypted under `K_cb`)

| CBOR Key | Field | Type | Validation |
|----------|-------|------|------------|
| `1` | `client_id` | `bstr(16)` | Enrolled client UUID |
| `2` | `beacon_nonce` | `bstr(32)` | Echo of `BEACON_CHALLENGE.beacon_nonce` (single-use lookup) |
| `3` | `share_epoch` | `uint64` | Expected share epoch |
| `4` | `client_sig` | `bstr(64)` | Ed25519 signature by client key over `SHA-256("lanlock-v1-b-req" || beacon_transcript_1 || canonical_cbor(keys 1..3))` |

### `0x24` `BEACON_SHARE_RESPONSE` (Encrypted under `K_bc`)

Before issuing `ALLOW`, the beacon MUST verify in order:
1. Single-use `beacon_nonce` exists, matches `client_id`, and is within its 30-second monotonic TTL (immediately consumed).
2. Client is not rate-limited (`FR-013`).
3. `client_sig` verifies against the client's pinned `client_ed25519_pk`.
4. `client_status == active` (not `locked_out` or `revoked`).
5. `deadman_state == ARMED_OK` (not `LOCKDOWN` or `PANIC_DURESS`).
6. If `allowed_asns` is non-empty, `observed_asn` is in `allowed_asns`; if `allowed_cidrs` is non-empty, `observed_source_ip` matches at least one CIDR.
7. `share_epoch` matches the stored remote share's epoch.

| CBOR Key | Field | Type | Presence |
|----------|-------|------|----------|
| `1` | `decision` | `uint8` | Always: `1 = ALLOW`, `2 = DENY`, `3 = DURESS` |
| `2` | `reason_code` | `uint16` | Always (codes from [wire-protocol.md](./wire-protocol.md)) |
| `3` | `share_index` | `uint8` | Present **ONLY** when `decision == ALLOW` (`1..=16`) |
| `4` | `remote_share` | `bstr(32)` | Present **ONLY** when `decision == ALLOW` (Shamir share `y_i`) |
| `5` | `share_epoch` | `uint64` | Present when `decision == ALLOW` |
| `6` | `retry_after_secs` | `uint16` | Present on `RATE_LIMITED` or temporary `DENY` |
| `7` | `duress_token` | `map` | Present **ONLY** when `decision == DURESS` (explicit admin beacon panic; signed by beacon key over `client_nonce` and `beacon_nonce`) |

---

## 3. Multi-Beacon M-of-N Client Orchestration

Given `N` configured beacons (`1 <= M <= N <= 16`):
1. Client initiates `BEACON_HELLO` → `BEACON_CHALLENGE` concurrently to all `N` configured beacons (using direct HTTPS by default, or `RELAY_REQUEST` if configured for relayed mode and negotiated with the LAN Lock server).
2. As soon as `>= 1` signed `context_receipt_sig` is obtained (or all required beacons respond), the client proceeds with `ATTESTATION_SUBMIT` to the LAN Lock server and concurrently executes `BEACON_SHARE_REQUEST` → `BEACON_SHARE_RESPONSE` against reachable beacons until either:
   - `M` distinct valid remote shares `(share_index, remote_share)` at matching `share_epoch` are collected AND the LAN Lock server returns `ALLOW` with `local_share` → reconstruct `R_beacon` via GF(2^8) Lagrange interpolation, derive `K_luks`, zeroize shares, return success.
   - Fewer than `M` beacons can succeed (e.g., `N - M + 1` beacons return permanent denial) or the client's monotonic retry budget (`default 180s`) expires or the local operator triggers console interrupt → zeroize all partial shares, fail closed to console passphrase prompt.

---

## 4. Signed DNS-TXT / HTTPS Dead-Man Canary Contract (`FR-004`)

Canary endpoints serve as optional off-site attestation signals (separate from interactive share-holding beacons) and MUST be cryptographically signed so spoofed DNS/HTTP responses are rejected.

### DNS-TXT Format (`_lanlock.<canary-domain>`)

Single TXT record (<= 255 bytes) with semicolon-delimited key-value fields:

```text
v=1;id=<canary_id>;state=<ok|lockdown>;epoch=<uint64>;sig=<base64url_ed25519_sig>
```

- Signature input: exact ASCII bytes of `"lanlock-v1-canary:"` concatenated with `"v=1;id=<canary_id>;state=<ok|lockdown>;epoch=<uint64>"`.
- Verification: Verified against the pinned `canary_ed25519_pk` configured on the client and/or LAN Lock server.
- Missing DNS record / timeout → `SignalStatus::Missing` (non-destructive).
- Valid signature with `state=lockdown` → `SignalStatus::Mismatch` (refuses auto-unlock non-destructively; never triggers destructive duress unless admin explicitly configured Watchdog duress escalation).
- Invalid signature or malformed TXT → rejected and logged as `AUTH_FAILED` / untrusted canary.

### HTTPS Canary Format (`GET /v1/canary/<canary_id>`)

Returns the exact same canonical payload (`text/plain` or CBOR equivalent) signed with `canary_ed25519_pk`.
