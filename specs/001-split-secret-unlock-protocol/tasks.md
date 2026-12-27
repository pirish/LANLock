---

description: "Actionable, dependency-ordered task breakdown for Split-Secret Unlock, Environmental Attestation & Off-Site Beacon Protocol"
---

# Tasks: Split-Secret Unlock, Environmental Attestation & Off-Site Beacon Protocol

**Input**: Design documents from `/specs/001-split-secret-unlock-protocol/`  
**Prerequisites**: `plan.md`, `spec.md`, `research.md`, `data-model.md`, `contracts/`, `quickstart.md`

**Tests**: Automated unit, security, seizure-simulation, outage, policy, and constrained-server interoperability tests are explicitly mandated by Constitution Principle 7 and `quickstart.md`, and are included per user story below.

**Organization**: Tasks are grouped by user story (`US1`–`US4`) in priority order so each story is independently implementable and testable.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependencies on incomplete tasks)
- **[Story]**: Which user story this task belongs to (`[US1]`, `[US2]`, `[US3]`, `[US4]`)
- Exact file paths are included in every task description

## Path Conventions

- Rust workspace root: `Cargo.toml`
- Workspace crates: `crates/lanlock-proto/`, `crates/lanlock-core/`, `crates/lanlock-server/`, `crates/lanlock-beacon/`, `crates/lanlock-client/`
- Constrained-server interop responder: `interop/esp32_sim_server.py`
- End-to-end integration test suite: `tests/`

---

## Phase 1: Setup (Shared Infrastructure)

**Purpose**: Initialize the 5-crate Rust workspace, interop directory, and formatting/lint configuration.

- [X] T001 Create Cargo workspace manifest (`Cargo.toml`) and directory skeleton (`crates/lanlock-proto`, `crates/lanlock-core`, `crates/lanlock-server`, `crates/lanlock-beacon`, `crates/lanlock-client`, `interop`, `tests`) per `plan.md`
- [X] T002 [P] Initialize `crates/lanlock-proto/Cargo.toml` and `crates/lanlock-core/Cargo.toml` with cryptographic (`ed25519-dalek`, `x25519-dalek`, `chacha20poly1305`, `hkdf`, `sha2`, `zeroize`, `rand`), CBOR (`ciborium`, `serde`), `ipnet`, and SQLite (`rusqlite`) dependencies
- [X] T003 [P] Initialize `crates/lanlock-server/Cargo.toml`, `crates/lanlock-beacon/Cargo.toml`, and `crates/lanlock-client/Cargo.toml` with workspace, `tokio`, `axum`, `axum-server` (`tls-rustls`), `reqwest` (`rustls-tls`), and `tracing` dependencies
- [X] T004 [P] Configure Rust formatting and lint policy in `rustfmt.toml` and workspace lints in `Cargo.toml`

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: Core wire framing, cryptography, split-secret reconstruction, domain models, encrypted persistence, rate-limiting, and redacted audit logging that MUST be complete before any user story begins.

**⚠️ CRITICAL**: No user story work can begin until this phase is complete.

- [X] T005 [P] Implement protocol reason codes (`u16`), capability bitmasks (`CORE_UNLOCK_V1`, `BEACON_RELAY`, `DURESS_TOKENS`), and error types in `crates/lanlock-proto/src/error.rs`
- [X] T006 [P] Implement Ed25519 signing/verification, ephemeral X25519 ECDH (rejecting all-zero shared secrets), HKDF-SHA256 session key schedule, ChaCha20-Poly1305 AEAD, and compile-time redacted `Zeroizing<SecretBytes>` wrappers in `crates/lanlock-proto/src/crypto.rs`
- [X] T007 [P] Implement GF(2^8) Shamir M-of-N threshold secret sharing (`1 <= M <= N <= 16`) and HKDF-SHA256 outer split reconstruction (`S_local || R_beacon -> K_luks`) with unit tests in `crates/lanlock-proto/src/shamir.rs`
- [X] T008 Implement 8-byte binary frame header (`magic`, `ver_maj`, `ver_min`, `msg_type`, `flags`, `payload_len <= 16384`) and AEAD frame seal/open with 8-byte header AAD in `crates/lanlock-proto/src/frame.rs`
- [X] T009 Implement deterministic canonical CBOR (RFC 8949 Section 4.2) message schemas (`0x01`–`0x04`, `0x10`–`0x11`, `0x21`–`0x24`, `0x7F`, `DuressToken`) in `crates/lanlock-proto/src/messages.rs`
- [X] T010 Implement Client↔Server and Client↔Beacon transcript-bound handshake state machines with 32-byte CSPRNG single-use nonces and 30-second monotonic challenge TTLs in `crates/lanlock-proto/src/handshake.rs` and export crate modules in `crates/lanlock-proto/src/lib.rs`
- [X] T011 [P] Implement Ed25519-signed DNS-TXT and HTTPS dead-man canary parser/verifier in `crates/lanlock-proto/src/canary.rs`
- [X] T012 [P] Implement core domain models (`ClientIdentity`, `ClientStatus`, `LocalSecretShare`, `RemoteBeaconShare`, `AttestationPolicy`, `SignalRule`, `CategoryQuorum`, `DuressPolicyConfig`, `BeaconClientRecord`, `DeadManState`) in `crates/lanlock-core/src/model.rs`
- [X] T013 [P] Implement compile-time redacted `AuditEvent` structures and append-only JSONL/SQLite writer in `crates/lanlock-core/src/audit.rs`
- [X] T014 Implement `StateStore` trait, ChaCha20-Poly1305 at-rest share encryption, in-memory store, and SQLite 3 WAL-mode (`0600`) storage backend in `crates/lanlock-core/src/store.rs`
- [X] T015 [P] Implement monotonic per-client rate limiter and transient vs. auth/mismatch strike-count lockout engine (`FR-013`) in `crates/lanlock-core/src/ratelimit.rs` and export crate modules in `crates/lanlock-core/src/lib.rs`

**Checkpoint**: Foundation ready — `lanlock-proto` and `lanlock-core` compile and pass unit tests; user story implementation can begin.

---

## Phase 3: User Story 1 - Unattended Legitimate LAN Unlock (Priority: P1) 🎯 MVP

**Goal**: Deliver end-to-end unattended LAN unlock where an enrolled client collects environmental signals, completes mutual cryptographic handshakes with the LAN Lock server and M-of-N off-site beacons, reconstructs the LUKS unlock secret strictly in volatile memory, and fails closed cleanly to console passphrase entry on outage or interrupt.

**Independent Test**: Boot/run an enrolled client fixture in a simulated trusted LAN with an active LAN Lock server and reachable off-site beacon(s); verify unlock succeeds in `< 10s` only when local + M remote shares and required checks pass, replayed/tampered frames are 100% rejected, and outages fail closed cleanly within the retry budget or on immediate console skip.

### Implementation for User Story 1

- [X] T016 [P] [US1] Create distro-agnostic collector trait abstractions (`HardwareCollector`, `LanCollector`, `ExternalContextCollector`, `CanaryCollector`, `TpmProvider`) and deterministic mock collectors in `crates/lanlock-core/src/collectors/mod.rs`
- [X] T017 [P] [US1] Implement pure Linux early-boot hardware and LAN collectors (DMI sysfs, enrolled NIC MAC/CIDR, gateway IP/MAC via procfs/netlink, minimal 48-byte SNTP probe, DNS resolver info, LUKS volume UUID(s), optional TPM quote hook) in `crates/lanlock-core/src/collectors/linux.rs`
- [X] T018 [P] [US1] Implement live HTTPS and minimal UDP DNS-TXT off-site canary fetcher wired to `lanlock-proto::canary` Ed25519 signature verification (`FR-004`) in `crates/lanlock-core/src/collectors/canary.rs`
- [X] T019 [US1] Implement `CORE_UNLOCK_V1` TCP session handler (challenge issuance, signature verification, local share decryption, structured audit emission) in `crates/lanlock-server/src/session.rs`
- [X] T020 [US1] Implement LAN Lock TCP server daemon (`:7443`), monotonic challenge cache, and configuration loader in `crates/lanlock-server/src/main.rs`
- [X] T021 [P] [US1] Implement interactive off-site beacon exchange handler (`BEACON_HELLO` → `BEACON_CHALLENGE` with signed external context receipt → `BEACON_SHARE_REQUEST` → `BEACON_SHARE_RESPONSE`) in `crates/lanlock-beacon/src/handler.rs`
- [X] T022 [US1] Implement off-site beacon `/v1/beacon/exchange` daemon supporting native `rustls` HTTPS termination (`axum-server`) plus optional reverse-proxy/loopback HTTP bind mode and monotonic challenge cache in `crates/lanlock-beacon/src/main.rs`
- [X] T023 [US1] Implement client TCP server transport and direct HTTPS off-site beacon transport in `crates/lanlock-client/src/transport.rs`
- [X] T024 [US1] Implement concurrent local-server + M-of-N off-site beacon unlock orchestrator with per-volume HKDF key derivation (`Zeroizing<[u8; 32]>` per enrolled `volume_uuid`), volatile share zeroization, configurable 180-second exponential backoff retry loop, and immediate cancellation support in `crates/lanlock-client/src/orchestrator.rs`
- [X] T025 [US1] Implement native `lanlock-client` CLI entrypoint with non-blocking local console skip watcher, deterministic `EXIT_FALLBACK_CONSOLE` (`10`) fail-closed exit code, and single-volume raw / multi-volume structured key-output seam in `crates/lanlock-client/src/main.rs`

### Tests for User Story 1

- [X] T026 [P] [US1] Write end-to-end integration tests for legitimate direct unlock (single and multi-volume derivation), latency `< 10s`, volatile share zeroization, live canary verification, and zero-secret audit log checks (`SC-001`) in `tests/integration_unlock.rs`
- [X] T027 [P] [US1] Write negative security integration tests for replay, tampering, truncation, oversized frame (`> 16 KiB`), forged unsigned DNS-TXT canary, and cold-boot 1970 RTC skew (`SC-003`) in `tests/integration_security.rs`
- [X] T028 [P] [US1] Write outage and boot-race integration tests for delayed server startup, 1-of-2 beacon failover, full WAN outage retry expiry, and immediate console interrupt (`SC-004`) in `tests/integration_outage.rs`

**Checkpoint**: User Story 1 (MVP) is complete and independently verifiable via `cargo test --test integration_unlock --test integration_security --test integration_outage`.

---

## Phase 4: User Story 2 - Joint Seizure Defense via Off-Site Beacon (Priority: P1)

**Goal**: Guarantee that physically seizing both client boot artifacts and the LAN Lock server's persistent storage—or compromising the local server during an opaque relay—cannot recover the LUKS unlock secret on a foreign network or locked-down beacon.

**Independent Test**: Copy the LAN Lock server's SQLite database and client enrollment artifacts into an isolated foreign-ASN fixture and against locked-down/revoked beacons; verify 100% of online unlock, offline reconstruction, and compromised-relay MitM attempts fail.

### Implementation for User Story 2

- [X] T029 [P] [US2] Implement IPv4/IPv6 CIDR matching, trusted reverse-proxy source IP extraction, and BGP ASN lookup adapter (with deterministic fixture table) in `crates/lanlock-beacon/src/asn.rs`
- [X] T030 [US2] Enforce source IP/CIDR allowlists, BGP ASN allowlists, `DeadManState` (`armed_ok`/`lockdown`/`panic_duress` emitting beacon-signed nonce-bound `duress_token` on opt-in explicit panic), `BeaconClientStatus` (`active`/`locked_out`/`revoked`), and `crates/lanlock-core/src/ratelimit.rs` per-client rate limiting & auth/origin-mismatch lockout strikes (`FR-012`, `FR-013`) in `crates/lanlock-beacon/src/handler.rs`
- [X] T031 [P] [US2] Implement optional `BEACON_RELAY` handler (`0x10`/`0x11`) with pre-registered beacon allowlist (preventing SSRF) and opaque byte forwarding in `crates/lanlock-server/src/relay.rs` and advertise/negotiate `BEACON_RELAY` in `crates/lanlock-server/src/session.rs`
- [X] T032 [US2] Add capability-negotiated opaque `BEACON_RELAY` transport path for isolated-VLAN clients in `crates/lanlock-client/src/transport.rs` and `crates/lanlock-client/src/orchestrator.rs`
- [X] T033 [US2] Enforce client-side end-to-end beacon authentication, `share_epoch` consistency, and duplicate `share_index` rejection across M-of-N beacons in `crates/lanlock-client/src/orchestrator.rs`

### Tests for User Story 2

- [X] T034 [P] [US2] Write joint-seizure simulation tests (foreign ASN refusal, beacon rate-limit & lockout transition, dead-man lockdown/revocation refusal, offline server DB + client `/boot` extraction reconstruction failure, compromised-server opaque relay MitM confidentiality test; `SC-002`) in `tests/integration_seizure.rs`

**Checkpoint**: User Stories 1 and 2 pass independently; joint client+server seizure defense and E2E relayed unlock are verified.

---

## Phase 5: User Story 3 - Configurable Multi-Signal Attestation Policy (Priority: P2)

**Goal**: Enable administrators to configure per-client policies across all four attestation categories using deterministic `required`, `optional`, `hostile_indicator`, and K-of-N group quorum rules, with safe transient-vs-mismatch lockout separation and opt-in replay-protected duress tokens.

**Independent Test**: Enroll clients with custom policies (e.g., Hardware ID + Public ASN required, IP optional, 2-of-3 local LAN quorum); verify dynamic IP rotation and single missing quorum signal pass, active mismatches refuse with signal-level audit reasons and increment `strike_count`, and confirmed hostile indicators or admin panic issue verified duress tokens only when explicitly opted in.

### Implementation for User Story 3

- [X] T035 [US3] Implement deterministic 4-category policy evaluator (`required`, `optional`, `hostile_indicator`, and `K-of-N` `CategoryQuorum`) separating `Missing` from `Mismatch` and `HostileMatch` in `crates/lanlock-core/src/policy.rs`
- [X] T036 [US3] Integrate cryptographic verification of signed beacon `external_net` receipts, signed `offsite_canaries` (HTTPS/DNS-TXT), and optional TPM quotes into `crates/lanlock-core/src/policy.rs`
- [X] T037 [US3] Wire full policy evaluation, per-signal and per-quorum audit summaries, transient vs. active-mismatch `strike_count` lockout transitions (`FR-013`), and opt-in Ed25519-signed nonce-bound duress token issuance (`FR-012`) into `crates/lanlock-server/src/session.rs`
- [X] T038 [US3] Implement client-side verification of both server-signed and beacon-signed duress tokens (signature, active-nonce binding, client-ID, and local opt-in guard; rejecting forged or unrequested duress commands) in `crates/lanlock-client/src/orchestrator.rs`

### Tests for User Story 3

- [X] T039 [P] [US3] Write configurable policy, quorum, lockout, and duress integration tests (dynamic IP rotation within allowed ASN, 2-of-3 local LAN quorum with NTP down, active mismatch `locked_out` vs. transient missing-signal non-lockout, opt-in confirmed hostile server duress, opt-in beacon `PanicDuress`, and forged duress token rejection; `SC-006`) in `tests/integration_policy.rs`

**Checkpoint**: User Story 3 passes independently via `cargo test --test integration_policy`.

---

## Phase 6: User Story 4 - Constrained-Server Protocol Interoperability (Priority: P2)

**Goal**: Prove wire compatibility between the standard Rust v1 client and a minimal constrained-hardware-style server implementing only `CORE_UNLOCK_V1` (no Web UI, no management APIs, no `BEACON_RELAY`), plus deterministic rejection of incompatible protocol versions.

**Independent Test**: Launch `interop/esp32_sim_server.py` advertising only `CORE_UNLOCK_V1` (`0x0001`) and execute an unmodified `lanlock-client` unlock handshake against it (paired with an off-site beacon); verify full secret reconstruction and verify major version mismatch fails closed cleanly.

### Implementation for User Story 4

- [X] T040 [P] [US4] Implement self-contained zero-dependency pure-Python canonical CBOR codec, 8-byte binary frame seal/open helper (`<= 16 KiB` cap), and RFC 8032 (Ed25519), RFC 7748 (X25519), and RFC 8439 (ChaCha20-Poly1305) primitives (MicroPython-portable) in `interop/esp32_sim_server.py`
- [X] T041 [US4] Implement standalone `CORE_UNLOCK_V1`-only TCP responder (`0x01`–`0x04` only, advertising capability `0x0001`, zero management/relay endpoints) in `interop/esp32_sim_server.py`
- [X] T042 [US4] Enforce strict `version_major` and mandatory `CORE_UNLOCK_V1` capability validation (`VERSION_INCOMPATIBLE`, `CAPABILITY_MISMATCH`) with deterministic fail-closed fallback in `crates/lanlock-proto/src/handshake.rs` and `crates/lanlock-client/src/orchestrator.rs`

### Tests for User Story 4

- [X] T043 [P] [US4] Write cross-language constrained-server interoperability test running unmodified `lanlock-client` against `interop/esp32_sim_server.py` and verifying major version mismatch rejection (`SC-005`) in `tests/integration_esp32_interop.rs`

**Checkpoint**: All 4 user stories are independently implemented and verified.

---

## Phase 7: Polish & Cross-Cutting Concerns

**Purpose**: Edge-case hardening, secret-leak audit, full lint/test verification, and release footprint check.

- [X] T044 [P] Add exhaustive unit tests for wire boundary conditions (exact 16 KiB max frame, 16 KiB + 1 rejection, truncated frames, all-zero X25519 key rejection, Shamir GF(2^8) edge thresholds `1-of-1`, `1-of-2`, `3-of-5`, `16-of-16`) in `crates/lanlock-proto/src/lib.rs`
- [X] T045 [P] Audit all `Debug`, `Display`, `Serialize`, and `tracing` call sites across `crates/lanlock-proto/src/crypto.rs`, `crates/lanlock-core/src/audit.rs`, `crates/lanlock-server/src/session.rs`, `crates/lanlock-beacon/src/handler.rs`, and `crates/lanlock-client/src/orchestrator.rs` to verify zero secret share, private key, or reconstructed LUKS key leakage (`FR-008`, `FR-010`)
- [X] T046 Run `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` to validate all quickstart scenarios (`SC-001`–`SC-006`) in `specs/001-split-secret-unlock-protocol/quickstart.md`
- [X] T047 Build release binaries (`cargo build --workspace --release`) and record `lanlock-client` / `lanlock-server` binary sizes and memory footprint verification against Pi Zero and early-boot initramfs constraints in `specs/001-split-secret-unlock-protocol/quickstart.md`

---

## Dependencies & Execution Order

### Phase Dependencies

- **Phase 1 (Setup)**: No dependencies — start immediately.
- **Phase 2 (Foundational)**: Depends on Phase 1 completion — **BLOCKS** all user stories (`US1`–`US4`).
- **Phase 3 (`US1` - P1 MVP)**: Depends on Phase 2 — delivers core unlock path, collectors (hardware, LAN, live canary), server/beacon daemons, and client orchestrator.
- **Phase 4 (`US2` - P1)**: Depends on Phase 2 (and wires into `lanlock-beacon`, `lanlock-server`, and `lanlock-client` created in `US1` for relay, ASN/dead-man/panic-duress, and beacon rate-limit checks).
- **Phase 5 (`US3` - P2)**: Depends on Phase 2 (policy evaluator `T035`–`T036` can start in parallel with `US1`/`US2`; server/client wiring `T037`–`T038` integrates after `T019`/`T024`).
- **Phase 6 (`US4` - P2)**: Depends on Phase 2 (Python responder `T040`–`T041` can be built in parallel with `US1`–`US3`; interop test `T043` runs once `lanlock-client` from `US1` is ready).
- **Phase 7 (Polish)**: Depends on all desired user stories (`US1`–`US4`) completing.

### User Story Dependencies

- **User Story 1 (P1 — MVP)**: Independent after Phase 2.
- **User Story 2 (P1)**: Extends `US1` beacon/server/client components with ASN/CIDR origin gating, dead-man/panic enforcement, beacon rate-limiting, and optional opaque `BEACON_RELAY`; independently testable via `tests/integration_seizure.rs`.
- **User Story 3 (P2)**: Policy evaluator (`crates/lanlock-core/src/policy.rs`) is independent after Phase 2 and plugs cleanly into `US1` server/client; independently testable via `tests/integration_policy.rs`.
- **User Story 4 (P2)**: Standalone `interop/esp32_sim_server.py` depends only on `contracts/wire-protocol.md` and tests against `US1`'s `lanlock-client`; independently testable via `tests/integration_esp32_interop.rs`.

### Parallel Opportunities

- **Setup**: `T002`, `T003`, `T004` run in parallel after `T001`.
- **Foundational**: `T005`, `T006`, `T007`, `T011`, `T012`, `T013`, `T015` can run in parallel across independent files before `T008`–`T010` and `T014` wire them together.
- **User Story 1**: `T016`, `T017`, `T018`, `T021` run in parallel; `T026`, `T027`, `T028` run in parallel once daemons/client compile.
- **User Story 2**: `T029` and `T031` run in parallel.
- **Cross-Story Parallelism**: After Phase 2, `T035` (`US3` policy engine) and `T040`–`T041` (`US4` Python ESP32 responder) have zero file conflicts with `US1` and can be built concurrently.

---

## Parallel Example: Foundational & User Story 1

```bash
# Phase 2 parallel cryptographic & model primitives:
Task: "T005 Implement reason codes & caps in crates/lanlock-proto/src/error.rs"
Task: "T006 Implement Ed25519/X25519/HKDF/ChaCha20 in crates/lanlock-proto/src/crypto.rs"
Task: "T007 Implement GF(2^8) Shamir M-of-N in crates/lanlock-proto/src/shamir.rs"
Task: "T011 Implement signed canary verifier in crates/lanlock-proto/src/canary.rs"
Task: "T012 Implement domain models in crates/lanlock-core/src/model.rs"
Task: "T013 Implement redacted AuditEvent in crates/lanlock-core/src/audit.rs"

# Phase 3 (US1) parallel collectors & beacon handler:
Task: "T016 Create collector traits & mocks in crates/lanlock-core/src/collectors/mod.rs"
Task: "T017 Implement Linux collectors in crates/lanlock-core/src/collectors/linux.rs"
Task: "T018 Implement live HTTPS & DNS-TXT canary fetcher in crates/lanlock-core/src/collectors/canary.rs"
Task: "T021 Implement beacon exchange handler in crates/lanlock-beacon/src/handler.rs"
```

---

## Implementation Strategy

### MVP First (User Story 1 Only)

1. Complete **Phase 1: Setup** (`T001`–`T004`).
2. Complete **Phase 2: Foundational** (`T005`–`T015`) — blocks all stories.
3. Complete **Phase 3: User Story 1** (`T016`–`T028`).
4. **STOP and VALIDATE**: Run `cargo test --workspace` to verify legitimate split-secret unlock, negative security, and outage/boot-race behavior (`SC-001`, `SC-003`, `SC-004`).

### Incremental Delivery

1. **MVP (`US1`)**: End-to-end unattended LAN unlock with M-of-N beacons, replay protection, and 180s fail-closed fallback.
2. **Seizure Hardening (`US2`)**: Add BGP ASN/CIDR origin gating, dead-man state checks, and optional opaque `BEACON_RELAY` (`SC-002`).
3. **Policy & Duress (`US3`)**: Add K-of-N signal group quorums, signed external context/canary verification, lockout strike separation, and opt-in signed duress tokens (`SC-006`).
4. **Constrained Interop (`US4`)**: Add minimal Python/MicroPython-subset responder and cross-language protocol compatibility tests (`SC-005`).
5. **Polish**: Boundary unit tests, secret-redaction audit, Clippy/fmt gate, and release footprint check.

---

## Notes

- `[P]` tasks operate on distinct files with no unresolved dependencies.
- Every task includes an exact target file path for direct execution via `/speckit-implement`.
- Never log or persist `S_local`, `y_i`, `R_beacon`, or `K_luks` in plaintext; enforce `Zeroizing<SecretBytes>` across every crate.
- Commit after each completed phase or checkpoint.
