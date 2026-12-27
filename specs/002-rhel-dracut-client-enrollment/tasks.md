---

description: "Actionable, dependency-ordered task breakdown for RHEL Dracut Early-Boot Client, Enrollment CLI & Break-Glass Recovery Package"
---

# Tasks: RHEL Dracut Early-Boot Client, Enrollment CLI & Break-Glass Recovery Package

**Input**: Design documents from `/specs/002-rhel-dracut-client-enrollment/`  
**Prerequisites**: `plan.md`, `spec.md`, `research.md`, `data-model.md`, `contracts/`, `quickstart.md`

**Tests**: Automated unit, ask-password socket, enrollment/rollback, break-glass offline recovery, Day-2 lifecycle, and opt-in duress safety tests are explicitly mandated by Constitution Principle 7 and `quickstart.md`, and are included per user story below.

**Organization**: Tasks are grouped by user story (`US1`–`US4`) in priority order so each story is independently implementable and testable.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependencies on incomplete tasks)
- **[Story]**: Which user story this task belongs to (`[US1]`, `[US2]`, `[US3]`, `[US4]`)
- Exact file paths are included in every task description

## Path Conventions

- Rust workspace root: `Cargo.toml`
- New enrollment/CLI crate: `crates/lanlock-enroll/`
- Extended crates: `crates/lanlock-core/`, `crates/lanlock-server/`, `crates/lanlock-beacon/`, `crates/lanlock-client/`
- RHEL early-boot dracut module: `dracut/90lanlock/`
- End-to-end integration tests: `tests/`

---

## Phase 1: Setup (Shared Infrastructure)

**Purpose**: Extend the Rust workspace with `crates/lanlock-enroll`, archive dependencies (`tar`, `flate2`), and the `dracut/90lanlock` directory structure.

- [X] T001 Add `crates/lanlock-enroll` workspace member and `tar` / `flate2` workspace dependencies in `Cargo.toml` and re-export `lanlock_enroll` in `src/lib.rs`
- [X] T002 [P] Initialize `crates/lanlock-enroll/Cargo.toml` with workspace dependencies (`lanlock-proto`, `lanlock-core`, `lanlock-client`, `clap`, `tar`, `flate2`, `chacha20poly1305`, `hkdf`, `sha2`, `zeroize`, `reqwest`, `rustls`, `tokio`, `tokio-util`, `uuid`, `chrono`, `serde`, `serde_json`, `hex`, `thiserror`)
- [X] T003 [P] Create `dracut/90lanlock/` directory structure and add `axum.workspace = true` to `crates/lanlock-server/Cargo.toml` for the isolated enrollment admin router

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: Distro-agnostic config models, LUKS backend & mock, TPM 2.0 / file key protection, single-use enrollment token store, server/beacon admin endpoints, initramfs adapter, and registration clients that MUST be complete before user story implementation begins.

**⚠️ CRITICAL**: No user story work can begin until this phase is complete.

- [X] T004 [P] Implement `ClientConfigBundle`, `NetworkBootConfig`, `LuksKeyslotBinding`, `IdentityKeyMode`, and strict zero-secret serialization checks in `crates/lanlock-core/src/config.rs` and export in `crates/lanlock-core/src/lib.rs`
- [X] T005 [P] Implement `LuksBackend` trait (`inspect_volume`, `free_keyslots`, `add_keyslot`, `verify_key`, `kill_slot`, `erase_all`, `backup_header`), production `CryptsetupLuksBackend`, and deterministic `MockLuksBackend` in `crates/lanlock-core/src/luks.rs`
- [X] T006 [P] Implement `KeyProtectionProvider` trait, auto-detecting `Tpm2KeyProvider` (`/dev/tpmrm0` + `tpm2-tools` sealing/unsealing), and `0600` `FileKeyProvider` with explicit non-TPM warning in `crates/lanlock-core/src/keyprotect.rs`
- [X] T007 [P] Implement monotonic SHA-256 single-use `EnrollmentTokenStore` (`TokenScope::Enroll`, `Rotate`, `Revoke`) with unit tests in `crates/lanlock-core/src/tokens.rs` and export in `crates/lanlock-core/src/lib.rs`
- [X] T008 [P] Implement token-authenticated server enrollment admin HTTP/HTTPS router (`POST /v1/admin/{enroll,rotate,revoke}`, strictly isolated from `:7443` `CORE_UNLOCK_V1` TCP) in `crates/lanlock-server/src/admin.rs` and wire into `crates/lanlock-server/src/lib.rs` and `crates/lanlock-server/src/main.rs`
- [X] T009 [P] Implement token-authenticated beacon enrollment admin routes (`POST /v1/admin/{enroll,rotate,revoke}`) in `crates/lanlock-beacon/src/admin.rs` and mount in `crates/lanlock-beacon/src/lib.rs`
- [X] T010 [P] Implement `InitramfsAdapter` trait, RHEL `DracutAdapter` (`/etc/dracut.conf.d/90-lanlock.conf` DHCP/static drop-in, staged config backup/rollback, `dracut --force`), and `MockInitramfsAdapter` in `crates/lanlock-enroll/src/initramfs.rs`
- [X] T011 [P] Implement `RegistrationClient` trait, `OnlineTokenRegistrationClient` (single-use Bearer tokens), and segregated `0600` `OfflineBundleRegistrationClient` (`--offline-bundle`) in `crates/lanlock-enroll/src/registration.rs`

**Checkpoint**: Foundation ready — distro-agnostic adapters, token stores, and admin registration endpoints compile and pass unit tests; user story implementation can begin.

---

## Phase 3: User Story 1 - Cold-Boot Unattended Unlock on RHEL via Dracut (Priority: P1) 🎯 MVP

**Goal**: Deliver the minimal early-boot `systemd-ask-password` agent (`lanlock-client askpass`) and RHEL `dracut/90lanlock` module that unlock root and secondary LUKS volumes automatically on cold start with zero residual post-boot daemon and optional verified opt-in duress execution.

**Independent Test**: Simulate `systemd-cryptsetup` by creating UNIX `SOCK_DGRAM` ask-password sockets and `ask.*` INI files for root + secondary volumes; verify `lanlock-client askpass` unlocks all enrolled volumes, zeroizes volatile memory, exits `0`, and `dracut/90lanlock` passes shell/unit validation with conditional TPM2 inclusion.

### Implementation for User Story 1

- [X] T012 [P] [US1] Implement `systemd-ask-password` INI file parser (`ask.*`), enrolled LUKS volume UUID matcher, and UNIX `SOCK_DGRAM` (`+<passphrase>`) responder in `crates/lanlock-client/src/askpass.rs`
- [X] T013 [P] [US1] Implement verified opt-in early-boot LUKS duress executor (`RevokeAutoSlot` via `kill_slot` and `WipeAllKeyslots` via `erase_all`, strictly gated by local `allow_duress_execution`) in `crates/lanlock-client/src/duress.rs`
- [X] T014 [US1] Wire `askpass` subcommand alongside preserved `unlock` direct mode, multi-volume prompt answering loop, TPM2/file identity key loading, and volatile key zeroization into `crates/lanlock-client/src/askpass.rs`, `crates/lanlock-client/src/lib.rs`, and `crates/lanlock-client/src/main.rs`
- [X] T015 [P] [US1] Create RHEL `dracut` module hook (`check`, `depends` outputting `network crypt systemd`, installing `lanlock-client` deterministically to `/usr/libexec/lanlock/lanlock-client`, conditional TPM2 unseal inclusion only when `identity_key_mode == "tpm2"`, zero secret share copying) in `dracut/90lanlock/module-setup.sh`
- [X] T016 [P] [US1] Create minimal early-boot systemd units (`Conflicts=initrd-switch-root.target`, `Before=initrd-switch-root.target`, zero residual post-boot daemon) in `dracut/90lanlock/lanlock-luks-askpass.path` and `dracut/90lanlock/lanlock-luks-askpass.service`

### Tests for User Story 1

- [X] T017 [P] [US1] Write integration tests for single- and multi-volume `systemd-ask-password` UNIX `SOCK_DGRAM` unlock, memory zeroization, and TPM2/file identity key loading (`SC-004`) in `tests/integration_askpass.rs`
- [X] T018 [P] [US1] Add automated validation checks for `dracut/90lanlock/module-setup.sh` and systemd unit switch-root termination directives in `tests/integration_askpass.rs`

**Checkpoint**: User Story 1 (MVP) is complete and independently verifiable via `cargo test --test integration_askpass`.

---

## Phase 4: User Story 2 - Power-Outage Boot-Race Resilience & Clean Console Fallback (Priority: P1)

**Goal**: Ensure early-boot unlock survives staggered 60-second infrastructure startups after power outages via bounded retries, exits `0` cleanly leaving the console prompt active on permanent outages/network failures, and immediately aborts waiting when an operator enters the passphrase at the console/IPMI/Plymouth.

**Independent Test**: Delay server startup during `askpass` execution and verify automatic unlock once online; keep server/beacons offline and verify clean exit `0` within timeout; delete the `ask.*` file mid-retry (simulating operator manual entry) and verify immediate `< 200ms` cancellation.

### Implementation for User Story 2

- [X] T019 [US2] Implement concurrent `ask.*` disappearance watcher in `crates/lanlock-client/src/askpass.rs` to trigger `CancellationToken` immediately when an operator unlocks manually at the console/IPMI/Plymouth
- [X] T020 [US2] Guarantee clean non-failing exit (`0`), partial-share zeroization, and untouched interactive console prompt handoff on network/DHCP/static link failure or retry budget expiry in `crates/lanlock-client/src/askpass.rs` and `crates/lanlock-client/src/main.rs`

### Tests for User Story 2

- [X] T021 [P] [US2] Add staggered-power-outage boot-race test (delayed server startup), offline timeout fallback test (clean exit `0`), and concurrent manual console override test (`ask.*` deleted mid-retry aborting in `< 200ms`; `SC-005`) in `tests/integration_askpass.rs`
- [X] T022 [P] [US2] Add unit tests verifying DHCP and static IPv4/IPv6 `dracut` drop-in generation and NIC-failure fallback behavior in `crates/lanlock-enroll/src/initramfs.rs`

**Checkpoint**: User Stories 1 and 2 pass independently; power-outage boot races and concurrent console fallback are verified.

---

## Phase 5: User Story 3 - Guided Client Enrollment & Mandatory Break-Glass Package Generation (Priority: P1)

**Goal**: Deliver a single guided `lanlock enroll` workflow with pre-flight LUKS slot checks, baseline signal discovery, TPM 2.0/file key sealing, dedicated auto-unlock + random break-glass keyslots (or `--use-existing-passphrase`), verified offline break-glass `.tar.gz` generation with mandatory confirmation/escrow, online token or `--offline-bundle` peer registration, and automatic rollback on failure.

**Independent Test**: Run `lanlock enroll` against live server/beacon token endpoints and `MockLuksBackend`; verify dedicated slots are bound (preserving original admin slot), single-use tokens cannot be reused, unconfirmed break-glass aborts and rolls back, extracted break-glass archive unlocks every volume offline with zero network access, and simulated `dracut` failure rolls back cleanly.

### Implementation for User Story 3

- [X] T023 [P] [US3] Implement 160-bit Crockford Base32 recovery key generator, LUKS header backup + SHA-256 `manifest.json` builder, default `0600` unencrypted `.tar.gz` plus optional ChaCha20-Poly1305 encrypted envelope & decrypt helper, plain-text `RECOVERY-INSTRUCTIONS.txt` generator, and offline recovery package verifier in `crates/lanlock-enroll/src/breakglass.rs`
- [X] T024 [US3] Implement transactional rollback-safe `enroll_client` workflow (pre-flight slot & admin passphrase validation, baseline hardware/LAN discovery, TPM2/file key sealing, split-secret & LUKS keyslot binding, break-glass verification + 6-char fingerprint confirmation / `--confirm-escrow` gate, online token or `--offline-bundle` registration, initramfs rebuild, and automatic rollback on error) in `crates/lanlock-enroll/src/workflow.rs`
- [X] T025 [US3] Implement `lanlock` CLI binary entrypoint and `enroll` subcommand (all flags per `contracts/cli-contract.md`) in `crates/lanlock-enroll/src/main.rs` and export library API in `crates/lanlock-enroll/src/lib.rs`

### Tests for User Story 3

- [X] T026 [P] [US3] Write integration tests for guided online enrollment (consuming single-use tokens and rejecting reuse), mandatory break-glass confirmation/escrow gate, offline break-glass tarball extraction & LUKS unlock verification (`SC-006`), and zero-secret `client.json` validation in `tests/integration_enroll.rs`
- [X] T027 [P] [US3] Write integration tests for full-keyslot pre-flight refusal (2-slot default and 1-slot `--use-existing-passphrase`), simulated `dracut` rebuild failure automatic rollback preserving original admin passphrase, and `--offline-bundle` segregated registration export in `tests/integration_enroll.rs`
- [X] T028 [P] [US3] Add unit tests for break-glass archive encryption/decryption roundtrip and `RECOVERY-INSTRUCTIONS.txt` completeness in `crates/lanlock-enroll/src/breakglass.rs`

**Checkpoint**: User Story 3 passes independently via `cargo test --test integration_enroll`.

---

## Phase 6: User Story 4 - Client Health Check, Re-Keying & Unenrollment (Priority: P2)

**Goal**: Deliver Day-2 CLI operations (`verify`, `rotate`, `breakglass-export`, `unenroll`) with non-destructive dry-run attestation reporting, safe add-verify-remove keyslot rotation, online break-glass regeneration, last-slot unenrollment protection, and verified opt-in early-boot duress tests.

**Independent Test**: Run `verify`, `rotate`, `breakglass-export`, and `unenroll` on an enrolled test host; verify dry-run never mutates LUKS, rotation verifies the new slot before removing the old one, regenerated break-glass unlocks offline, `unenroll` blocks last-slot removal and otherwise cleanly revokes slots/dracut/peers, and early-boot duress obeys default-off and opt-in rules.

### Implementation for User Story 4

- [X] T029 [US4] Implement non-destructive `verify_client` (per-category attestation & server/beacon reachability dry-run report) and `export_breakglass` (fresh verified recovery package regeneration on unlocked host) in `crates/lanlock-enroll/src/workflow.rs`
- [X] T030 [US4] Implement safe add-verify-remove `rotate_client` (pre-flight free-slot check, epoch `N+1` split-secret & new LUKS keyslot binding/verification, server & beacon rotation, initramfs rebuild, old auto-unlock slot kill with rollback on failure) in `crates/lanlock-enroll/src/workflow.rs`
- [X] T031 [US4] Implement `unenroll_client` with last-remaining-keyslot safety guard (`FR-019`), auto-unlock slot removal, `/etc/lanlock` & `dracut` cleanup/rebuild, and server/beacon client revocation in `crates/lanlock-enroll/src/workflow.rs`
- [X] T032 [US4] Wire `verify`, `rotate`, `breakglass-export`, and `unenroll` subcommands into `crates/lanlock-enroll/src/main.rs`

### Tests for User Story 4

- [X] T033 [P] [US4] Write Day-2 lifecycle integration tests covering `verify` dry-run, `rotate` add-verify-remove + rollback, `breakglass-export` regeneration, and `unenroll` last-slot safety guard + full revocation (`SC-007`) in `tests/integration_lifecycle.rs`
- [X] T034 [P] [US4] Write early-boot duress safety integration tests covering default `allow_duress_execution = false` (zero destructive ops), opted-in `RevokeAutoSlot` (preserving recovery slots), opted-in `WipeAllKeyslots` (verified active-nonce token only), and missing-signal zero-duress guarantee (`FR-021`, `SC-007`) in `tests/integration_lifecycle.rs`

**Checkpoint**: All 4 user stories are independently implemented and verified.

---

## Phase 7: Polish & Cross-Cutting Concerns

**Purpose**: Secret-redaction audit, `dracut` shellcheck verification, full lint/test verification, and release binary footprint check.

- [X] T035 [P] Audit all `Debug`, `Display`, `Serialize`, and stderr/logging paths across `crates/lanlock-enroll/src/` and `crates/lanlock-client/src/askpass.rs` to verify zero leakage of LUKS keys, recovery keys, enrollment tokens, or secret shares (`FR-016`)
- [X] T036 [P] Validate `dracut/90lanlock/module-setup.sh` with `bash -n` and `shellcheck` with zero warnings
- [X] T037 Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` to verify all Feature 001 + Feature 002 scenarios in `specs/002-rhel-dracut-client-enrollment/quickstart.md` pass cleanly (`SC-001`–`SC-007`)
- [X] T038 Build release binaries (`cargo build --workspace --release`) and record verified `lanlock` and `lanlock-client` sizes and test counts in `specs/002-rhel-dracut-client-enrollment/quickstart.md`

---

## Dependencies & Execution Order

### Phase Dependencies

- **Phase 1 (Setup)**: No dependencies — start immediately.
- **Phase 2 (Foundational)**: Depends on Phase 1 — **BLOCKS** all user stories (`US1`–`US4`).
- **Phase 3 (`US1` - P1 MVP)**: Depends on Phase 2 — delivers `lanlock-client askpass`, opt-in duress executor, and `dracut/90lanlock` module.
- **Phase 4 (`US2` - P1)**: Depends on Phase 3 (`askpass.rs`) — adds concurrent manual-override cancellation and power-outage boot-race verification.
- **Phase 5 (`US3` - P1)**: Depends on Phase 2 — can run in parallel with `US1`/`US2` (different crates: `lanlock-enroll` vs. `lanlock-client` + `dracut/`).
- **Phase 6 (`US4` - P2)**: Depends on Phase 5 (`workflow.rs` & `main.rs`) and Phase 3 (`duress.rs` for duress safety tests).
- **Phase 7 (Polish)**: Depends on all desired user stories (`US1`–`US4`) completing.

### Parallel Opportunities

- **Setup**: `T002` and `T003` run in parallel after `T001`.
- **Foundational**: `T004`, `T005`, `T006`, `T007`, `T008`, `T009`, `T010`, `T011` all touch distinct files and run in parallel!
- **Cross-Story Parallelism**: After Phase 2, `US1` (`T012`–`T016` in `lanlock-client` & `dracut/`) and `US3` (`T023`–`T025` in `lanlock-enroll`) have zero file conflicts and can be built concurrently!

---

## Parallel Example: Foundational Phase

```bash
# Launch all Foundational trait & endpoint modules concurrently:
Task: "T004 Implement ClientConfigBundle & bindings in crates/lanlock-core/src/config.rs"
Task: "T005 Implement LuksBackend + Cryptsetup/Mock in crates/lanlock-core/src/luks.rs"
Task: "T006 Implement Tpm2/File KeyProtectionProvider in crates/lanlock-core/src/keyprotect.rs"
Task: "T007 Implement EnrollmentTokenStore in crates/lanlock-core/src/tokens.rs"
Task: "T008 Implement server /v1/admin/* routes in crates/lanlock-server/src/admin.rs"
Task: "T009 Implement beacon /v1/admin/* routes in crates/lanlock-beacon/src/admin.rs"
Task: "T010 Implement Dracut/Mock InitramfsAdapter in crates/lanlock-enroll/src/initramfs.rs"
Task: "T011 Implement Online/Offline RegistrationClient in crates/lanlock-enroll/src/registration.rs"
```

---

## Implementation Strategy

### MVP First (User Stories 1 & 2)

1. Complete **Phase 1: Setup** (`T001`–`T003`).
2. Complete **Phase 2: Foundational** (`T004`–`T011`).
3. Complete **Phase 3 (`US1`)** & **Phase 4 (`US2`)** (`T012`–`T022`) — early-boot `dracut` + `systemd-ask-password` unlock with boot-race resilience and console override.
4. **STOP and VALIDATE**: Run `cargo test --test integration_askpass` and `shellcheck dracut/90lanlock/module-setup.sh`.

### Full v1 Delivery (`US3` + `US4` + Polish)

5. Complete **Phase 5 (`US3`)** (`T023`–`T028`) — guided enrollment, rollback safety, and verified offline break-glass recovery package.
6. Complete **Phase 6 (`US4`)** (`T029`–`T034`) — `verify`, `rotate`, `breakglass-export`, `unenroll`, and opt-in duress safety suite.
7. Complete **Phase 7 (Polish)** (`T035`–`T038`) — secret-leak audit, `fmt`/`clippy`, full `cargo test --workspace`, and release build verification.

---

## Notes

- `[P]` tasks operate on distinct files with no unresolved dependencies.
- Every task includes an exact target file path for direct execution via `/speckit-implement`.
- Keep all LUKS keys, recovery keys, enrollment tokens, and secret shares inside `Zeroizing` wrappers and strictly excluded from `/etc/lanlock/client.json` and logs.
