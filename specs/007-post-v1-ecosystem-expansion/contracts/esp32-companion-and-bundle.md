# Contract: ESP32 MicroPython Companion & Provisioning Bundle (`US1`)

**Scope**: `FR-045`, `FR-046`, `FR-051`, `SC-019`

---

## 1. Wire Protocol Contract (`CORE_UNLOCK_V1`)

The ESP32 companion listens on TCP `:7443` (configurable) and speaks the exact v1 wire protocol from `specs/001-split-secret-unlock-protocol/contracts/wire-protocol.md` with **zero client changes**:

- **Magic / Version**: `b"LL"`, `major = 1`, `minor = 0`, max payload `16384` bytes.
- **Capabilities Advertised**: `CAP_CORE_UNLOCK_V1` (`0x0000_0001`) only (`CAP_BEACON_RELAY` is strictly `0`; unmodified v1 clients automatically contact off-site beacons directly).
- **Concurrency Bound**: Maximum `max_concurrent_sessions` active handshakes (default `4`). Excess simultaneous connections receive `ProtocolError { reason_code: RateLimited (312) }` so the client backs off and retries cleanly instead of exhausting ESP32 RAM.
- **On-Device Attestation Evaluation**:
  1. Verify client exists in companion bundle and is not `Revoked` or `LockedOut`.
  2. Consume single-use challenge from bounded monotonic `ChallengeCache` (rejects replays with `NonceExpiredOrReplayed (201)`).
  3. Verify client Ed25519 signature over `transcript_1 || attestation_bundle` (invalid increments `strike_count`, rejects `AuthFailed (200)`).
  4. Verify `share_epoch` matches enrolled epoch (`EpochMismatch (203)`).
  5. Verify hardware identity hash, LAN gateway MAC, LAN subnet CIDR, and neighbor MAC quorum per client policy.
  6. Verify `>= beacon_threshold_m` signed `SignedBeaconContextReceipt` objects against pinned `beacons[].ed25519_pk`, freshness (`<= max_receipt_age_secs`), and non-lockdown state (`ARMED_OK`).
  7. Missing/transient signals return `SOFT_FAIL` (`PolicyMissingSignal (300)` / `PolicyQuorumNotMetMissing (302)`) with **zero** strike increment and **zero** duress.
  8. Confirmed mismatches increment `strike_count` and transition to `LockedOut` when `strike_count >= lockout_threshold` (atomic flash save).
  9. Confirmed hostile rules (only if explicitly opted in) or beacon-signed panic return signed `DuressToken` bound to session nonce.
  10. On `ALLOW`, reset `strike_count` (if non-zero), append signed ring-buffer audit entry, and release ONLY `local_share` (never a complete LUKS key).

---

## 2. Companion Provisioning CLI Contract

### Host-Side Server CLI (`lanlock-server`)
- `lanlock-server esp32-export --data-dir <dir> --output <bundle.llesp32> [--client-id <uuid>...] [--passphrase-env <VAR>]`
  - Reads server Ed25519 key, pinned beacon keys, and selected (or all) active clients + policies + local shares from SQLite.
  - Encrypts `Esp32CompanionPayload` into `LANLOCK_ESP32_V1` using PBKDF2-HMAC-SHA256 + ChaCha20-Poly1305.
- `lanlock-server esp32-verify --input <bundle.llesp32> [--passphrase-env <VAR>]`
  - Dry-run decrypts and validates AEAD tag, JSON schema, and key/share lengths without mutating any server state.
- `lanlock-server esp32-import --data-dir <dir> --input <bundle.llesp32> [--passphrase-env <VAR>]`
  - Verifies integrity before atomically importing server/client records into a replacement server or companion archive.

### USB/Serial Provisioning CLI (`esp32/provision.py`)
- `python3 esp32/provision.py push --port </dev/ttyUSB0|mock://...> --bundle <bundle.llesp32>`
  - Streams `LANLOCK_ESP32_V1` chunks over framed line-delimited JSON-RPC serial protocol (`PUT_BUNDLE`, `VERIFY_BUNDLE`, `GET_STATUS`, `GET_AUDIT`, `WIPE_BUNDLE`) with SHA-256 digest confirmation before atomic rename on device flash.
- `python3 esp32/provision.py pull --port <port> --output <backup.llesp32>`
- `python3 esp32/provision.py status --port <port>`
- `python3 esp32/provision.py audit --port <port> [--verify-pk <hex>]`
- No Wi-Fi captive portal or unauthenticated network provisioning endpoint exists (`FR-046`).
