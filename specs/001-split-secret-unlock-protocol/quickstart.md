# Quickstart Validation Guide: Split-Secret Unlock, Environmental Attestation & Off-Site Beacon Protocol

**Feature**: `001-split-secret-unlock-protocol`  
**References**: [spec.md](./spec.md) · [plan.md](./plan.md) · [data-model.md](./data-model.md) · [contracts/wire-protocol.md](./contracts/wire-protocol.md) · [contracts/beacon-api.md](./contracts/beacon-api.md)

This guide defines the end-to-end validation scenarios that prove `SC-001` through `SC-006` after implementation.

---

## Prerequisites

- **Rust toolchain**: `rustc >= 1.86` and `cargo >= 1.86`
- **Python 3**: `python3 >= 3.11` (for the constrained ESP32/MicroPython-subset reference server interoperability test)
- **Workspace root**: Repository root containing `Cargo.toml`

Verify prerequisites:

```bash
rustc --version && cargo --version && python3 --version
```

---

## 1. Full Automated Verification Suite (`SC-001` – `SC-006`)

Run the complete workspace test suite (unit, cryptographic, policy, negative-security, seizure simulation, boot-race, and interop tests):

```bash
cargo test --workspace
```

Expected result:
- All unit and integration tests pass with exit code `0`.
- Zero compiler warnings in protocol/crypto crates.

---

## 2. Targeted Scenario Validation

### Scenario A — Legitimate Unattended LAN Unlock & Latency (`US1`, `SC-001`)

Validates direct and relayed unlock across local LAN Lock server + 1-of-2 off-site beacons with in-memory reconstruction and share zeroization.

```bash
cargo test --workspace --test integration_unlock -- --nocapture
```

Expected outcomes:
- Client completes attestation collection, mutual auth, local + beacon share retrieval, and key derivation in `< 10s` (typically `< 100ms` in loopback fixture).
- Reconstructed key matches the enrolled test LUKS unlock key byte-for-byte.
- Neither server audit log nor beacon audit log contains any share or key bytes.
- Both direct beacon mode and optional `BEACON_RELAY` mode pass identically.

### Scenario B — Joint Client + Server Seizure Defense (`US2`, `SC-002`)

Copies the server SQLite database and client enrollment config into an isolated foreign network fixture with a disallowed BGP ASN and with locked-down/revoked beacons.

```bash
cargo test --workspace --test integration_seizure -- --nocapture
```

Expected outcomes:
- 100% of unlock attempts from the unauthorized ASN fail with beacon `DENY`.
- 100% of offline reconstruction attempts using server DB + `/boot` artifacts (without `M` live beacon shares) fail.
- Compromised-server relay MitM test confirms the server cannot decrypt `BEACON_SHARE_RESPONSE`.

### Scenario C — Replay, Tampering & Protocol Negative Security (`US1`, `SC-003`)

```bash
cargo test --workspace --test integration_security -- --nocapture
```

Expected outcomes:
- 100% of replayed `CLIENT_HELLO`, `ATTESTATION_SUBMIT`, and `BEACON_SHARE_REQUEST` frames are rejected (`NONCE_EXPIRED_OR_REPLAYED`).
- 100% of tampered CBOR payloads, altered 8-byte frame headers, oversized frames (`> 16 KiB`), forged unsigned DNS-TXT canaries, and forged duress tokens are rejected.
- Cold-boot RTC skew test (unsynced wall clock set to epoch `1970`) completes challenge-response cleanly via monotonic challenge TTLs.

### Scenario D — Power-Outage Boot Races, WAN Outages & Rate-Limit Lockout (`US1`, `US3`, `SC-004`)

```bash
cargo test --workspace --test integration_outage -- --nocapture
```

Expected outcomes:
- Delayed server startup inside retry window succeeds automatically once online.
- 1-of-2 beacon outage succeeds seamlessly using the surviving beacon.
- Full WAN/beacon outage exhausts the retry budget (accelerated in test fixture) and fails closed cleanly to console fallback exit code (`10`) with 0% duress triggers and 0 `strike_count` increments.
- Operator console interrupt aborts waiting immediately (`< 200ms`) and exits cleanly to console fallback.
- Repeated invalid signatures / active gateway MAC mismatches increment `strike_count` and transition the client to `locked_out` at threshold.

### Scenario E — Configurable Multi-Signal & K-of-N Quorum Policy (`US3`, `SC-006`)

```bash
cargo test --workspace --test integration_policy -- --nocapture
```

Expected outcomes:
- Public IP rotation within an allowed ASN passes when `public_ip_cidr` is optional and `public_asn` is required.
- Local LAN `2-of-3` quorum passes when NTP is temporarily down but gateway MAC and DNS resolver match; fails with `POLICY_QUORUM_NOT_MET_MISMATCH` and structured audit reason when active signals contradict policy.
- Confirmed hostile indicator triggers signed, nonce-bound `DURESS` token ONLY when client is `duress_armed` and policy opts in.

### Scenario F — Constrained ESP32 / MicroPython Reference Interoperability (`US4`, `SC-005`)

Starts the minimal standalone Python 3 reference responder (`interop/esp32_sim_server.py`, implementing only `CORE_UNLOCK_V1` without Web UI, management endpoints, or `BEACON_RELAY`) and executes the standard Rust `lanlock-client` against it:

```bash
cargo test --workspace --test integration_esp32_interop -- --nocapture
```

Expected outcomes:
- Standard `lanlock-client` negotiates `CORE_UNLOCK_V1` (`0x0001`), submits attestation, retrieves `local_share` from the minimal responder, retrieves remote beacon share(s) directly, and reconstructs the exact unlock secret with zero client configuration changes.
- Major version mismatch (`version_major = 2`) is rejected deterministically and fails closed.

---

## 3. Verified Release Build Footprint (`T047`)

Recorded on `2026-12-26` (`rustc 1.86.0`, `x86_64-unknown-linux-gnu`, `cargo build --workspace --release`):

- `target/release/lanlock-client`: `9.4 MiB` (unstripped native binary; zero scripting runtime required in `dracut` initramfs)
- `target/release/lanlock-server`: `13 MiB` (unstripped standalone TCP daemon + bundled SQLite 3 WAL engine)
- `target/release/lanlock-beacon`: `12 MiB` (unstripped standalone native `rustls` HTTPS + HTTP beacon + bundled SQLite 3 WAL engine)
- `RUSTFLAGS="-D warnings" cargo test --workspace`: **37/37 tests passed** (19 unit tests + 18 integration tests across `SC-001`–`SC-006`).

