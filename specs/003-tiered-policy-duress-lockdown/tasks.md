---

description: "Actionable, dependency-ordered task breakdown for Tiered Foreign-Network Policy, Active Lockdown & Duress Handling"
---

# Tasks: Tiered Foreign-Network Policy, Active Lockdown & Duress Handling

**Input**: Design documents from `/specs/003-tiered-policy-duress-lockdown/`  
**Prerequisites**: `plan.md`, `spec.md`, `research.md`, `data-model.md`, `contracts/`, `quickstart.md`

**Tests**: Automated unit, 100-scenario outage/ISP-drift (`SC-007`), multi-factor hostile & forged-directive (`SC-008`, `SC-009`), scoped panic/quorum/re-authorization (`SC-010`), and offline tamper-evident audit chain verification tests are explicitly mandated by Constitution Principle 7 and `quickstart.md`, and are included per user story below.

**Organization**: Tasks are grouped by user story (`US1`–`US3`) so each story is independently implementable and testable, followed by mandatory operator documentation (Constitution Principle 8 / `FR-025`) and verification gates.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependencies on incomplete tasks)
- **[Story]**: Which user story this task belongs to (`[US1]`, `[US2]`, `[US3]`)
- Exact file paths are included in every task description

## Path Conventions

- Rust workspace crates: `crates/lanlock-core/`, `crates/lanlock-server/`, `crates/lanlock-beacon/`, `crates/lanlock-client/`, `crates/lanlock-enroll/`
- Integration tests: `tests/`
- Operator documentation: `docs/`

---

## Phase 1: Setup (Shared Infrastructure)

**Purpose**: Prepare documentation directory and verify workspace baseline before modifying shared core models.

- [X] T001 Create `docs/` directory structure for operational documentation (`FR-025`, Constitution Principle 8) in `docs/README.md`
- [X] T002 [P] Verify clean baseline build and test pass across existing workspace (`cargo test --workspace`) prior to Feature 003 extensions in `Cargo.toml`

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: Core domain models, hash-chained + Ed25519 node-signed audit log, extended admin token scopes, client duress config fields, and server/beacon panic & audit persistence that MUST be complete before user story implementation begins.

**⚠️ CRITICAL**: No user story work can begin until this phase is complete.

- [X] T003 [P] Add `PolicyVerdict` (ordered `Allow < SoftFail < Lockout < Duress`), `DuressMode` (`FailClosedOnly`, `WipeAutounlockSlot`, `WipeAllSlots`), `PostDuressAction` (`ConsoleFallback`, `Halt`, `Poweroff`), `PanicScope` (`Global`, `Group`, `Client`), `PanicStateRecord`, and extend `DuressPolicyConfig` (including `effective_mode()` backward-compatibility helper), `AttestationPolicy`, `ClientIdentity`, and `BeaconClientRecord` with backward-compatible defaults in `crates/lanlock-core/src/model.rs`
- [X] T004 [P] Extend `AuditEvent` and `AuditOutcome` (`PanicArmed`, `PanicCleared`, `ClientReauthorized`, `DuressPolicyChanged`) with monotonic `seq`, `prev_hash_hex`, `entry_hash_hex`, `node_signature_hex`, `verdict`, and `trigger_source`, and implement `ChainedAuditSigner` plus offline `verify_audit_chain()` with unit tests in `crates/lanlock-core/src/audit.rs`
- [X] T005 [P] Add `TokenScope::PanicAdmin`, `TokenScope::PolicyAdmin`, and `TokenScope::AuditRead` (supporting bounded reusable or single-use admin tokens) with unit tests in `crates/lanlock-core/src/tokens.rs`
- [X] T006 [P] Extend `ClientConfigBundle` with `duress_mode` (default `FailClosedOnly`) and `post_duress_action` (default `None`) while preserving zero-secret validation in `crates/lanlock-core/src/config.rs`
- [X] T007 Extend `ServerStore` and `BeaconStore` traits plus `InMemory*` and `Sqlite*` implementations with `list_clients()`, `delete_remote_share()` on `BeaconStore`, `upsert_panic_state()`, `get_panic_state()`, `list_panic_states()`, and `list_audits()` (including backward-compatible `panic_states` SQLite table) in `crates/lanlock-core/src/store.rs`
- [X] T008 Wire `ChainedAuditSigner` (signing every emitted audit entry with the node's Ed25519 identity key) into `ServerRuntimeState` in `crates/lanlock-server/src/lib.rs` and `BeaconRuntimeState` in `crates/lanlock-beacon/src/lib.rs`

**Checkpoint**: Foundation ready — all 4-tier verdict types, panic storage, extended token scopes, and hash-chained/signed audit logging compile cleanly; user story implementation can begin.

---

## Phase 3: User Story 1 - Soft-Fail Protection Against Power-Outage & ISP Noise (Priority: P1) 🎯 MVP

**Goal**: Guarantee that missing or unreachable signals (NTP, DNS, LAN neighbor, off-site beacon) and routine ISP IP drift within an authorized ASN always classify as `SOFT_FAIL`, fall back cleanly to console with 0% destructive LUKS mutations, and support optional boot-deduplicated non-destructive `LOCKOUT` that resets on `ALLOW`.

**Independent Test**: Run 100 simulated outage & ISP-drift combinations against clients with `wipe_all_slots` enabled; verify 0% LUKS keyslot mutations, 100% `SOFT_FAIL` / console fallback, deduplicated soft-fail `LOCKOUT` only when opted in, and counter reset on `ALLOW`.

### Implementation for User Story 1

- [X] T009 [US1] Emit explicit `PolicyVerdict` (`Allow`, `SoftFail`, `Lockout`, `Duress`) on `PolicyEvalResult`, implement `apply_soft_fail_dedup()` (disabled by default when `soft_fail_lockout_threshold == None`, deduplicated per `soft_fail_dedup_window_secs` when enabled, strictly non-destructive), and ensure missing signals never trigger `HostileMatch` or `Duress` in `crates/lanlock-core/src/policy.rs`
- [X] T010 [US1] Persist deduplicated `soft_fail_count` and `last_soft_fail_monotonic_ms` transitions (transitioning to non-destructive `ClientStatus::LockedOut` at threshold, resetting to `0` on `Allow`) and attach `PolicyVerdict` + `trigger_source` to signed audit entries in `crates/lanlock-server/src/session.rs`

### Tests for User Story 1

- [X] T011 [P] [US1] Add unit tests verifying default `soft_fail_lockout_threshold == None` never locks out, opt-in boot-window deduplication counts retries within a boot as 1 strike, crossing threshold produces non-destructive `PolicyVerdict::Lockout`, and `Allow` resets `soft_fail_count` to `0` in `crates/lanlock-core/src/policy.rs`
- [X] T012 [P] [US1] Write 100-scenario outage and ISP-drift integration test (`SC-007`: slow gateway, missing NTP, rotated public IP within authorized ISP ASN, unreachable beacon, missing LAN neighbor) verifying 0% destructive LUKS modifications and clean console fallback in `tests/integration_duress_policy.rs`
- [X] T013 [P] [US1] Add integration test verifying opt-in `soft_fail_lockout_threshold` transitions to non-destructive `LOCKOUT` with signed audit alert (zero LUKS slot modification) and resets on `ALLOW` in `tests/integration_duress_policy.rs`

**Checkpoint**: User Story 1 (MVP) is complete and independently verifiable via `cargo test --test integration_duress_policy`.

---

## Phase 4: User Story 2 - Confirmed Hostile Indicator Lockdown & Opt-In Duress (Priority: P1)

**Goal**: Enforce verified-hardware-gated Confirmed Hostile Rules (`≥ 1` active hostile signal for `wipe_autounlock_slot`; `≥ 2` independent active hostile signals across distinct signal categories for automated `wipe_all_slots`), immediate server share revocation on `DURESS`, double-confirmed opt-in policy administration, atomic LUKS erasure prior to configurable post-duress host actions (`console_fallback`, `halt`, `poweroff`), and 100% rejection of forged or replayed duress directives.

**Independent Test**: Boot an enrolled client with valid hardware identity against single-signal and dual-category hostile indicators, unverified spoofed hardware, and forged/replayed duress tokens; verify deterministic share revocation, exact LUKS slot/header erasure ordering before post-duress host action, double-confirmation enforcement, and 0% LUKS modification on forged directives.

### Implementation for User Story 2

- [X] T014 [US2] Implement verified-hardware identity gate (`hardware_identity_verified`) and distinct-category hostile counting (`≥ 1` for `WipeAutounlockSlot`; `≥ 2` distinct `SignalCategory` matches for automated `WipeAllSlots`, safely downgrading single-signal hits to non-destructive `Lockout`) in `crates/lanlock-core/src/policy.rs`
- [X] T015 [US2] Enforce immediate local share deletion (`delete_local_share`), `ClientStatus::Revoked` persistence, and high-severity signed `AuditOutcome::DuressIssued` recording upon `PolicyDecision::Duress` (and `LockedOut` suspension on `Lockout`) in `crates/lanlock-server/src/session.rs`
- [X] T016 [P] [US2] Implement `POST /v1/admin/policy/duress` (auth-before-JSON Bearer `PolicyAdmin`, accepting optional `client_group` on both `/v1/admin/enroll` and `/v1/admin/policy/duress`, enforcing `breakglass_confirmed: true` and exact double-confirmation phrases `CONFIRM-WIPE-AUTOUNLOCK-SLOT` / `CONFIRM-WIPE-ALL-SLOTS`) in `crates/lanlock-server/src/admin.rs` and `crates/lanlock-beacon/src/admin.rs`
- [X] T017 [P] [US2] Implement `HostPowerController` trait (`LinuxPowerController` with `poweroff` → `halt` fallback + `MockPowerController`), atomic LUKS keyslot/header erasure FIRST across all enrolled volumes, and resolved `PostDuressAction` execution (`ConsoleFallback` default for `RevokeAutoSlot`, `Poweroff` default for `WipeAllKeyslots`, plus per-client override) in `crates/lanlock-client/src/duress.rs`
- [X] T018 [US2] Wire `duress_mode`, `post_duress_action`, and `HostPowerController` into early-boot ask-password execution in `crates/lanlock-client/src/askpass.rs` and `crates/lanlock-client/src/main.rs`
- [X] T019 [P] [US2] Implement `duress-policy` management helper and `lanlock duress-policy` CLI subcommand with explicit risk warning, `--breakglass-confirmed` check, and interactive / `--confirm-phrase` double confirmation in `crates/lanlock-enroll/src/admin_ops.rs`, `crates/lanlock-enroll/src/lib.rs`, and `crates/lanlock-enroll/src/main.rs`

### Tests for User Story 2

- [X] T020 [P] [US2] Add integration tests for single-signal `wipe_autounlock_slot` (preserving recovery slots + `ConsoleFallback`), single-signal safe downgrade on `wipe_all_slots`, dual-category hostile `wipe_all_slots` (atomic LUKS wipe BEFORE `Poweroff`/`Halt` override), immediate server share deletion, and unverified-hardware refusal (`SC-008`) in `tests/integration_duress_policy.rs`
- [X] T021 [P] [US2] Add integration tests verifying 100% rejection of unsigned, mis-signed, wrong-authority, and replayed duress directives with zero LUKS keyslot modifications (`SC-009`), plus `POST /v1/admin/policy/duress` double-confirmation & break-glass rejection checks in `tests/integration_duress_policy.rs`

**Checkpoint**: User Stories 1 and 2 pass independently via `cargo test --test integration_duress_policy`.

---

## Phase 5: User Story 3 - Explicit Administrator Panic / Dead-Man Trigger (Priority: P1)

**Goal**: Provide scoped authenticated panic controls (`Global`, `Group`, `Client`) on both the off-site beacon and LAN Lock server, enforce seized-server precedence (`DURESS > LOCKOUT > SOFT_FAIL > ALLOW`) and M-of-N issuer quorum for `wipe_all_slots` on the client, support erroneous-panic clearing into non-destructive suspension followed by explicit client re-authorization, and expose offline tamper-evident audit chain export and verification.

**Independent Test**: Arm panic on an off-site beacon while a seized LAN Lock server returns `ALLOW`; verify immediate unlock block, 2-of-3 quorum gating for `wipe_all_slots`, clean panic-clear + explicit re-authorization restoring unattended unlock, and offline audit-chain tamper detection.

### Implementation for User Story 3

- [X] T022 [P] [US3] Enforce active scoped `PanicStateRecord` lookup (`Global`, `Group`, `Client`) during handshake evaluation in `crates/lanlock-server/src/session.rs` (blocking share release for `FailClosedOnly` and emitting signed `DuressToken` + revoking share for opted-in clients)
- [X] T023 [P] [US3] Enforce active scoped `PanicStateRecord` lookup (`Global`, `Group`, `Client`), immediate share denial, signed `DuressToken` emission, and `delete_remote_share()` + `BeaconClientStatus::Revoked` persistence on `DURESS` in `crates/lanlock-beacon/src/handler.rs`
- [X] T024 [P] [US3] Implement auth-first `POST /v1/admin/panic/arm`, `POST /v1/admin/panic/clear` (suspending affected non-revoked clients into `LockedOut`), `POST /v1/admin/clients/reauthorize` (rejecting while panic active, resetting counters on restore), and `GET /v1/admin/audit/export` on the isolated admin router in `crates/lanlock-server/src/admin.rs`
- [X] T025 [P] [US3] Implement auth-first `POST /v1/admin/panic/arm`, `POST /v1/admin/panic/clear`, `POST /v1/admin/clients/reauthorize`, and `GET /v1/admin/audit/export` on the beacon HTTP router in `crates/lanlock-beacon/src/admin.rs` and `crates/lanlock-beacon/src/lib.rs`
- [X] T026 [US3] Implement multi-issuer verified duress token collection (continuing to poll remaining configured beacons and server verdict whenever `wipe_all_issuers < required_quorum` instead of short-circuiting on issuer #1), strict verdict precedence (`DURESS > LOCKOUT > SOFT_FAIL > ALLOW`, overriding a seized server's `ALLOW` and zeroizing partial shares), and M-of-N distinct-issuer quorum gating for `WipeAllKeyslots` (while allowing `≥ 1` issuer to block unlock or trigger `RevokeAutoSlot`) in `crates/lanlock-client/src/orchestrator.rs`
- [X] T027 [US3] Implement `panic arm`, `panic clear`, `reauthorize`, and `audit-verify` client helpers and CLI subcommands in `crates/lanlock-enroll/src/admin_ops.rs` and `crates/lanlock-enroll/src/main.rs`

### Tests for User Story 3

- [X] T028 [P] [US3] Write integration tests for `Global`, `Group`, and `Client` panic arming on an off-site beacon while a seized LAN Lock server returns `ALLOW`, verifying strict verdict precedence (`DURESS > LOCKOUT > SOFT_FAIL > ALLOW`) and immediate share denial (`SC-008`) in `tests/integration_panic_audit.rs`
- [X] T029 [P] [US3] Write integration tests for 2-of-3 multi-beacon quorum (`1` panicked beacon blocks unlock / allows `wipe_autounlock_slot` but NEVER executes `wipe_all_slots`; `2` distinct verified issuers execute `wipe_all_slots` + `Poweroff`) and erroneous panic clear → `LockedOut` suspension → explicit `reauthorize` recovery (`SC-010`) in `tests/integration_panic_audit.rs`
- [X] T030 [P] [US3] Write integration tests for `GET /v1/admin/audit/export` and offline `verify_audit_chain()` proving clean verification of server & beacon chains and exact failure detection on entry tampering, deletion/sequence gap, reordering, or wrong signing key (`FR-022`) in `tests/integration_panic_audit.rs`

**Checkpoint**: All 3 user stories are independently implemented and verified.

---

## Phase 6: Polish, Documentation & Verification Gates

**Purpose**: Mandatory user-facing operational documentation (Constitution Principle 8 / `FR-025`), security redaction audit, full lint/test regression verification, and release build verification.

- [X] T031 [P] Author comprehensive operator manual covering the 4-tier verdict matrix, policy JSON configuration, Confirmed Hostile Rule authoring, double-confirmation opt-in safeguards, post-duress host actions, M-of-N quorum rules, `< 2 minute` panic arm/clear/re-authorize runbook (`SC-010`), air-gapped lab behavior, and offline audit verification in `docs/tiered-policy-and-duress.md` and link from `docs/README.md`
- [X] T032 [P] Audit all new admin endpoints, audit entries, CLI stderr/stdout paths, and `ClientConfigBundle` serialization across `crates/` to verify auth-before-JSON ordering and zero leakage of shares, keys, passphrases, or Bearer tokens
- [X] T033 Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` confirming 100% pass across Feature 001, Feature 002, and Feature 003 suites (`SC-001`–`SC-010`) including `interop/esp32_sim_server.py` compatibility
- [X] T034 Build release binaries (`cargo build --workspace --release`) and verify `lanlock panic --help`, `lanlock duress-policy --help`, `lanlock reauthorize --help`, and `lanlock audit-verify --help`
- [X] T035 Record verified test counts, lint results, and release binary sizes in `specs/003-tiered-policy-duress-lockdown/quickstart.md`

---

## Dependencies & Execution Order

### Phase Dependencies

- **Phase 1 (Setup)**: No dependencies — start immediately.
- **Phase 2 (Foundational)**: Depends on Phase 1 — **BLOCKS** all user stories (`US1`–`US3`).
- **Phase 3 (`US1` - P1 MVP)**: Depends on Phase 2 — delivers 4-tier verdicts and boot-deduplicated soft-fail protection (`SC-007`).
- **Phase 4 (`US2` - P1)**: Depends on Phase 2 and `T009`/`T010` (`policy.rs`/`session.rs` verdict scaffold) — delivers multi-factor Confirmed Hostile Rules, share revocation, double-confirmed opt-in, and post-duress host actions (`SC-008`, `SC-009`).
- **Phase 5 (`US3` - P1)**: Depends on Phase 2 (and coordinates with `T015`/`T016` on `session.rs`/`admin.rs`) — delivers scoped panic controls, M-of-N quorum, re-authorization, and tamper-evident audit export/verify (`SC-008`, `SC-010`).
- **Phase 6 (Polish & Docs)**: Depends on all user stories (`US1`–`US3`) completing (`docs/tiered-policy-and-duress.md` can be drafted in parallel once CLI & API contracts stabilize).

### Parallel Opportunities

- **Foundational**: `T003`, `T004`, `T005`, and `T006` touch four separate files in `lanlock-core` and run in parallel before `T007` and `T008`.
- **US2**: `T016` (server/beacon `admin.rs`), `T017` (client `duress.rs`), and `T019` (`lanlock-enroll` CLI) run in parallel once `T014` completes.
- **US3**: `T022` (server `session.rs`), `T023` (beacon `handler.rs`), `T024` (server `admin.rs`), `T025` (beacon `admin.rs`), and `T026` (client `orchestrator.rs`) touch distinct files and run in parallel!
- **Tests**: All integration test tasks (`T012`/`T013`, `T020`/`T021`, `T028`/`T029`/`T030`) run cleanly in parallel once their story implementations land.

---

## Parallel Example: User Story 3

```bash
# Implement server, beacon, and client panic/quorum paths concurrently:
Task: "T022 [P] [US3] Scoped panic lookup in crates/lanlock-server/src/session.rs"
Task: "T023 [P] [US3] Scoped panic lookup in crates/lanlock-beacon/src/handler.rs"
Task: "T024 [P] [US3] Server panic/reauthorize/audit endpoints in crates/lanlock-server/src/admin.rs"
Task: "T025 [P] [US3] Beacon panic/reauthorize/audit endpoints in crates/lanlock-beacon/src/admin.rs"
Task: "T026 [US3] Multi-issuer quorum & verdict precedence in crates/lanlock-client/src/orchestrator.rs"
```

---

## Implementation Strategy

### MVP First (User Story 1 Only)

1. Complete **Phase 1 (Setup)** (`T001`–`T002`) and **Phase 2 (Foundational)** (`T003`–`T008`).
2. Complete **Phase 3 (`US1`)** (`T009`–`T013`) — 4-tier verdict engine + 100-scenario outage/ISP-drift safety net (`SC-007`).
3. **STOP and VALIDATE**: Run `cargo test --test integration_duress_policy` and confirm 100% pass with 0% false-positive destruction.

### Incremental Full Delivery (`US2` + `US3` + Docs & Gates)

4. Complete **Phase 4 (`US2`)** (`T014`–`T021`) — verified-hardware multi-factor Confirmed Hostile Rules, share revocation, double-confirmed opt-in, atomic LUKS erasure + post-duress host actions (`SC-008`, `SC-009`).
5. Complete **Phase 5 (`US3`)** (`T022`–`T030`) — scoped panic arm/clear/re-authorize, seized-server precedence, 2-of-3 quorum, and offline tamper-evident audit chain verification (`SC-008`, `SC-010`).
6. Complete **Phase 6 (Polish & Docs)** (`T031`–`T035`) — `docs/tiered-policy-and-duress.md`, security audit, full workspace lint/test pass, and release binary validation.

---

## Notes

- `[P]` tasks operate on distinct files with no unresolved dependencies.
- Keep all Feature 001 & Feature 002 tests (`48/48`) and `interop/esp32_sim_server.py` green throughout.
- Never allow missing/unreachable signals to increment hostile counts or emit `PolicyVerdict::Duress`.
- Every `/v1/admin/*` handler MUST authenticate its Bearer token before deserializing JSON request bodies.
