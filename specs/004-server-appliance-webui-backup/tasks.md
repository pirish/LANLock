---

description: "Actionable, dependency-ordered task breakdown for LAN Lock Server Appliance (Pi Zero), Management Web UI & Encrypted Backup/Export"
---

# Tasks: LAN Lock Server Appliance (Pi Zero), Management Web UI & Encrypted Backup/Export

**Input**: Design documents from `/specs/004-server-appliance-webui-backup/`  
**Prerequisites**: `plan.md`, `spec.md`, `research.md`, `data-model.md`, `contracts/`, `quickstart.md`

**Tests**: Automated unit, Pi Zero concurrency/crash-reopen (`SC-010`), hardware migration backup/restore (`SC-011`), tampered/wrong-passphrase backup rejection (`SC-012`), and HTTPS Web UI authentication/CSRF/TOTP/lockout (`SC-013`) tests are explicitly mandated by Constitution Principle 7 and `quickstart.md`, and are included per user story below.

**Organization**: Tasks are grouped by user story (`US1`–`US3`) so each story is independently implementable and testable, followed by mandatory operator documentation (Constitution Principle 8 / `FR-032`) and verification gates.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependencies on incomplete tasks)
- **[Story]**: Which user story this task belongs to (`[US1]`, `[US2]`, `[US3]`)
- Exact file paths are included in every task description

## Path Conventions

- Rust workspace root: `Cargo.toml`
- Core & server crates: `crates/lanlock-core/`, `crates/lanlock-server/`, `crates/lanlock-enroll/`
- Pi Zero deployment files: `deploy/pi-zero/`
- Integration tests: `tests/`
- Operator documentation: `docs/`

---

## Phase 1: Setup (Shared Infrastructure)

**Purpose**: Add pure-Rust Pi Zero-safe Argon2id & TOTP crypto dependencies strictly to `lanlock-server` (keeping `lanlock-client` and `lanlock-proto` lean), update `.gitignore`, and prepare `deploy/pi-zero/`.

- [X] T001 Add `argon2 = "0.5"`, `hmac = "0.12"`, and `sha1 = "0.10"` workspace dependencies in `Cargo.toml` and add server-only dependencies (`argon2`, `axum-server`, `base64`, `chacha20poly1305`, `flate2`, `hmac`, `rand_core`, `rcgen`, `sha1`, `sha2`) to `crates/lanlock-server/Cargo.toml`
- [X] T002 [P] Add `*.llbak` encrypted backup artifact pattern to `.gitignore`
- [X] T003 [P] Verify clean workspace dependency resolution (`cargo check --workspace`) after adding pure-Rust Argon2id and TOTP dependencies in `Cargo.toml`

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: Core appliance state models, signed audit pruning checkpoints, extended `ServerStore` persistence, Argon2id/TOTP/session/throttle authentication engine, runtime wiring, and live beacon health probes that MUST be complete before user story implementation begins.

**⚠️ CRITICAL**: No user story work can begin until this phase is complete.

- [X] T004 [P] Implement `SessionSecurityPreset` (`Strict`, `Balanced`, `Relaxed`), `SessionSecurityConfig` (strict defaults `15m/1h/3→30m`), `AdminAccountRecord`, and `ApplianceConfigRecord` in `crates/lanlock-core/src/appliance.rs` and export in `crates/lanlock-core/src/lib.rs`
- [X] T005 [P] Add `AuditOutcome` management variants (`UnauthorizedAdminAccess`, `AdminLoginSuccess`, `AdminLoginFailed`, `AdminCredentialReset`, `BackupExported`, `BackupRestored`), `AuditCheckpoint`, `sign_audit_checkpoint()`, and `verify_audit_chain_with_checkpoint()` with unit tests verifying pruned-chain continuity and tampered-checkpoint rejection in `crates/lanlock-core/src/audit.rs`
- [X] T006 Extend `ServerStore` trait, `InMemoryServerStore`, and `SqliteServerStore` with `list_policies()`, `list_local_shares()`, `delete_beacon_relay()`, `get_audit_checkpoint()`, `upsert_audit_checkpoint()`, `prune_audits_keep_newest()`, `get_appliance_meta()`, `upsert_appliance_meta()`, and atomic `replace_all_state()` in `crates/lanlock-core/src/store.rs`
- [X] T007 [P] Implement Argon2id password hashing (`m=19456, t=2, p=1`), RFC 6238 TOTP 2FA (Base32 secret, `otpauth://` URI, ±1 step verification), `WebSessionStore` (SHA-256 session hash, per-session CSRF token, monotonic idle/max timeout), and `LoginThrottleState` (strict default `3` failures → `30m` lockout, configurable presets/overrides) with unit tests in `crates/lanlock-server/src/auth.rs`
- [X] T008 Wire hot-swappable `RwLock`-protected `server_sk`/`storage_key`/`audit_signer` (with `reload_identity_and_keys()` for live `/setup` and `/backup/restore`), `audit_max_entries` automatic 10%-hysteresis batch pruning with signed `AuditCheckpoint`, `WebSessionStore`, `LoginThrottleState`, `AdminAccountRecord`/config state, and `audit_checkpoint` export field into `crates/lanlock-server/src/lib.rs` and `crates/lanlock-server/src/admin.rs`
- [X] T009 [P] Implement `BeaconHealthStatus` and bounded-timeout live off-site beacon reachability/latency probe helper in `crates/lanlock-server/src/health.rs`

**Checkpoint**: Foundation ready — appliance auth, TOTP, checkpointed audit pruning, store snapshot/replace, and beacon health probes compile and pass unit tests; user story implementation can begin.

---

## Phase 3: User Story 1 - Lightweight Deployment on Raspberry Pi Zero (Priority: P1) 🎯 MVP

**Goal**: Deliver secure-by-default appliance initialization (`init` CLI, refusing uninitialized startup), local console recovery (`reset-admin`), crash-safe SD-card-friendly SQLite state with bounded checkpointed audit logs, Pi Zero `systemd` auto-start deployment files, and verified 10-concurrent-client Pi Zero resource safety.

**Independent Test**: Initialize a fresh `--data-dir`, verify uninitialized startup is refused, simulate crash/reopen of SQLite store, run 10 concurrent booting clients simultaneously (`SC-010`), verify automatic batch audit pruning + signed checkpoint offline verification, and confirm local `reset-admin` recovers credentials and clears lockouts.

### Implementation for User Story 1

- [X] T010 [US1] Implement `ApplianceDataDir` (`init_appliance`, `load_appliance`, `save_appliance_config`, `reset_admin_credentials`, `generate_self_signed_lan_tls` via `rcgen` with IP/DNS SANs, `0700`/`0600` atomic writes, strict rejection of weak/default passwords `< 12` chars and uninitialized dirs) in `crates/lanlock-server/src/appliance.rs`
- [X] T011 [US1] Refactor `crates/lanlock-server/src/main.rs` into subcommands `init`, `run` (`--data-dir`, `--bind`, `--webui-bind`, `--admin-bind`, `--allow-web-init`), and `reset-admin` while refusing uninitialized startup unless `--allow-web-init` is explicitly set
- [X] T012 [P] [US1] Write hardened Raspberry Pi Zero systemd service unit (`Restart=on-failure`, `MemoryMax=256M`, `StateDirectory=lanlock-server`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, auto-start on boot after power loss) in `deploy/pi-zero/lanlock-server.service`
- [X] T013 [P] [US1] Write Raspberry Pi Zero Linux installation helper script (installing binary, `0700` state directory, systemd unit, and guiding `lanlock-server init`) in `deploy/pi-zero/install-pi-zero.sh`

### Tests for User Story 1

- [X] T014 [P] [US1] Write integration tests covering uninitialized startup refusal, `init_appliance` unique key/TLS generation, crash-safe SQLite reopen, and **10 concurrent booting clients** completing split-secret unlock simultaneously without error (`SC-010`) in `tests/integration_appliance_backup.rs`
- [X] T015 [P] [US1] Write integration tests covering automatic batch audit pruning with node-signed `AuditCheckpoint` offline verification (`FR-031`) and local `reset-admin` password/TOTP/lockout recovery (`FR-030`) in `tests/integration_appliance_backup.rs`

**Checkpoint**: User Story 1 (MVP) is complete and independently verifiable via `cargo test --test integration_appliance_backup`.

---

## Phase 4: User Story 2 - Authenticated Web UI for Client, Policy & Beacon Management (Priority: P1)

**Goal**: Deliver a lightweight, zero-CDN, HTTPS-only management Web UI strictly isolated from `:7443`, supporting optional `--allow-web-init` one-time console-token setup, Argon2id + optional TOTP 2FA login with strict lockout defaults, CSRF-protected sessions, dashboard health, client lifecycle & enrollment tokens, per-signal audit mismatch diagnostics, policy/duress editing with double confirmation, live beacon health checks, panic controls, and session/TOTP settings.

**Independent Test**: Boot server with `--allow-web-init` over HTTPS; complete one-time setup token flow and verify `/setup` locks permanently to `404`; verify unauthenticated rejection + audit logging (`SC-013`), strict 3-failure lockout, CSRF enforcement, optional TOTP 2FA, live client/policy/audit/beacon/panic operations taking immediate effect on `:7443`, and clean operation when Web UI is disabled (`FR-029`).

### Implementation for User Story 2

- [X] T016 [US2] Implement HTTPS Web UI listener (`spawn_server_webui_https` via `axum-server` `tls-rustls`), HTML escaping helpers, embedded zero-CDN CSS (`/assets/style.css`), one-time console-token `/setup` wizard (`--allow-web-init`, permanent `404` lock once initialized), `/login` (password + optional TOTP 2FA + `LoginThrottleState` + unauthenticated access audit logging), and CSRF-checked `/logout` in `crates/lanlock-server/src/webui.rs` and `crates/lanlock-server/src/lib.rs`
- [X] T017 [US2] Implement authenticated Web UI dashboard (`/`), client registry (`/clients`, single-use enrollment token generator, lockout/reauthorize/revoke actions), per-client attestation & duress policy editor (`/clients/{id}/policy`), and default policy template editor (`/policies/default`, applied on enrollment when `policy_id` is omitted; both enforcing `breakglass_confirmed` + exact confirmation phrase for destructive modes) in `crates/lanlock-server/src/webui.rs`
- [X] T018 [US2] Implement authenticated Web UI audit viewer (`/audit` with per-signal pass/missing/mismatch/hostile diagnostics & `/audit/export` with checkpoint), off-site beacon manager + live health checks (`/beacons`, `/beacons/health`), scoped panic controls (`/panic`, `/panic/arm`, `/panic/clear`), and security/TOTP settings (`/settings`, `/settings/security`, `/settings/totp`) in `crates/lanlock-server/src/webui.rs`
- [X] T019 [P] [US2] Extend `AuditExportBundle` and `verify_audit_export_file()` to accept and validate optional `audit_checkpoint` so `lanlock audit-verify` verifies pruned server audit exports offline in `crates/lanlock-enroll/src/admin_ops.rs`

### Tests for User Story 2

- [X] T020 [P] [US2] Write integration tests for `--allow-web-init` one-time console-token HTTPS setup (rejecting invalid token, succeeding once, returning permanent `404` afterward) and 100% unauthenticated route rejection + audit logging (`SC-013`) in `tests/integration_webui.rs`
- [X] T021 [P] [US2] Write integration tests for strict 3-failure login lockout (`429`/`423`), CSRF mismatch rejection (`403`), optional TOTP 2FA enrollment + login enforcement, and local `reset-admin` TOTP/lockout recovery (`FR-025`, `FR-030`, `FR-031`) in `tests/integration_webui.rs`
- [X] T022 [P] [US2] Write integration tests for authenticated Web UI management flows (dashboard, enrollment token issuance, `/audit` per-signal mismatch diagnostics, policy baseline update, lockout/reauthorize, live beacon health probe, panic arm/clear) confirming immediate effect on `:7443` and zero impact when Web UI is disabled (`FR-026`, `FR-029`) in `tests/integration_webui.rs`

**Checkpoint**: User Stories 1 and 2 pass independently via `cargo test --test integration_webui`.

---

## Phase 5: User Story 3 - Dedicated Encrypted Backup, Export & Verified Restore (Priority: P1)

**Goal**: Deliver an authenticated, Argon2id + ChaCha20-Poly1305 encrypted `.llbak` server backup/export, non-destructive dry-run verify, and staging-validated atomic drop-in restore workflow (accessible via both CLI and Web UI) enabling `< 5 minute` replacement Pi Zero hardware migration with zero client re-enrollment and 100% tamper/wrong-passphrase rejection.

**Independent Test**: Export `.llbak` from Server A, run dry-run verify, confirm 100% rejection of wrong-passphrase/header-tampered/ciphertext-tampered/truncated archives without touching live state (`SC-012`), restore onto fresh Server B (full drop-in and `--keep-local-admin`/`--keep-local-tls`), and verify Server A's previously enrolled client unlocks seamlessly against Server B on first boot (`SC-011`).

### Implementation for User Story 3

- [X] T023 [US3] Implement `LANLOCK_BACKUP_V1` (`.llbak`) encrypted backup engine (`export_encrypted_backup`, `verify_encrypted_backup`, `restore_encrypted_backup` with Argon2id `19 MiB` KDF, ChaCha20-Poly1305 + gzip + header AAD, full staging validation before live state mutation, `--keep-local-admin`/`--keep-local-tls`, and overwrite protection) with unit tests in `crates/lanlock-server/src/backup.rs`
- [X] T024 [US3] Wire `lanlock-server backup {export, verify, restore}` CLI subcommands into `crates/lanlock-server/src/main.rs`
- [X] T025 [US3] Wire authenticated Web UI `/backup`, `/backup/export`, `/backup/verify`, and `/backup/restore` (requiring explicit overwrite confirmation checkbox when live state exists, atomically hot-reloading `ServerRuntimeState` keys/signer and invalidating sessions if admin credentials changed) into `crates/lanlock-server/src/webui.rs`

### Tests for User Story 3

- [X] T026 [P] [US3] Write integration tests verifying `.llbak` export contains zero complete LUKS keys, dry-run `verify` passes on valid archives, and 100% of wrong-passphrase, header-tampered, ciphertext-tampered, and truncated archives are rejected before modifying any live server state (`FR-028`, `SC-012`) in `tests/integration_appliance_backup.rs`
- [X] T027 [P] [US3] Write integration test for full hardware migration (Server A export → fresh Server B restore, both full drop-in and `--keep-local-admin`/`--keep-local-tls`) verifying Server A's previously enrolled client unlocks on first boot against Server B (`SC-011`) in `tests/integration_appliance_backup.rs`
- [X] T028 [P] [US3] Add Web UI `/backup/export`, `/backup/verify`, and `/backup/restore` integration tests (including wrong-passphrase and missing-confirmation rejection) in `tests/integration_webui.rs`

**Checkpoint**: All 3 user stories are independently implemented and verified.

---

## Phase 6: Polish, Documentation & Verification Gates

**Purpose**: Mandatory operator documentation (Constitution Principle 8 / `FR-032`), security/XSS/secret-leak audit, shell syntax & workspace lint/test verification, and release build verification.

- [X] T029 [P] Author comprehensive operator manual covering Raspberry Pi Zero deployment, systemd auto-start, `init` vs. `--allow-web-init`, TLS certificate provisioning, Web UI management & TOTP 2FA, local `reset-admin` recovery, SD-card audit retention, and `< 5 minute` `.llbak` backup/verify/restore hardware migration in `docs/server-appliance-and-webui.md` and link from `docs/README.md`
- [X] T030 [P] Audit all new auth, backup, Web UI HTML escaping, and CLI paths in `crates/lanlock-server/` and `crates/lanlock-core/` to verify zero secret/passphrase logging, `0600` file permissions, CSRF validation on every `POST`, and zero dependency bloat added to `lanlock-client`
- [X] T031 Validate `deploy/pi-zero/install-pi-zero.sh` (`bash -n`), `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` confirming 100% pass across Features 001–004 (`SC-001`–`SC-013`)
- [X] T032 Build release binaries (`cargo build --workspace --release`) and verify `lanlock-server --help`, `lanlock-server init --help`, `lanlock-server backup --help`, and `lanlock-server reset-admin --help`
- [X] T033 Record verified test counts, lint results, and release binary sizes in `specs/004-server-appliance-webui-backup/quickstart.md`

---

## Dependencies & Execution Order

### Phase Dependencies

- **Phase 1 (Setup)**: No dependencies — start immediately.
- **Phase 2 (Foundational)**: Depends on Phase 1 — **BLOCKS** all user stories (`US1`–`US3`).
- **Phase 3 (`US1` - P1 MVP)**: Depends on Phase 2 — delivers Pi Zero appliance init, crash-safe storage, 10-client concurrency, audit pruning, `reset-admin`, and systemd packaging (`SC-010`).
- **Phase 4 (`US2` - P1)**: Depends on Phase 2 and `T010` (`appliance.rs`) — delivers zero-CDN HTTPS Web UI, `--allow-web-init`, TOTP 2FA, lockout, CSRF, and live management (`SC-013`).
- **Phase 5 (`US3` - P1)**: Depends on Phase 2 and `T010` (`appliance.rs`) — can build `backup.rs` (`T023`) in parallel with `webui.rs` (`T016`–`T018`), then wire CLI (`T024`) and Web UI (`T025`) routes (`SC-011`, `SC-012`).
- **Phase 6 (Polish & Docs)**: Depends on all user stories (`US1`–`US3`) completing.

### Parallel Opportunities

- **Foundational**: `T004`, `T005`, `T007`, and `T009` touch four separate files and run in parallel before `T006` and `T008`.
- **Cross-Story Parallelism**: After `T010`, `deploy/pi-zero/*` (`T012`–`T013`), `webui.rs` (`T016`–`T018`), `backup.rs` (`T023`), and `admin_ops.rs` (`T019`) touch distinct files and can be built concurrently!
- **Tests**: `tests/integration_appliance_backup.rs` (`T014`–`T015`, `T026`–`T027`) and `tests/integration_webui.rs` (`T020`–`T022`, `T028`) run independently in parallel.

---

## Parallel Example: Foundational Phase

```bash
# Launch independent foundational modules concurrently:
Task: "T004 [P] SessionSecurityConfig & ApplianceConfigRecord in crates/lanlock-core/src/appliance.rs"
Task: "T005 [P] AuditCheckpoint & checkpointed chain verification in crates/lanlock-core/src/audit.rs"
Task: "T007 [P] Argon2id, RFC 6238 TOTP, WebSessionStore & LoginThrottleState in crates/lanlock-server/src/auth.rs"
Task: "T009 [P] Live off-site beacon health probes in crates/lanlock-server/src/health.rs"
```

---

## Implementation Strategy

### MVP First (User Story 1 Only)

1. Complete **Phase 1 (Setup)** (`T001`–`T003`) and **Phase 2 (Foundational)** (`T004`–`T009`).
2. Complete **Phase 3 (`US1`)** (`T010`–`T015`) — Pi Zero appliance init, crash-safe reopen, 10-client concurrency, bounded checkpointed audit pruning, `reset-admin`, and systemd packaging.
3. **STOP and VALIDATE**: Run `cargo test --test integration_appliance_backup` and `bash -n deploy/pi-zero/install-pi-zero.sh`.

### Full v1 Delivery (`US2` + `US3` + Docs & Gates)

4. Complete **Phase 4 (`US2`)** (`T016`–`T022`) — zero-CDN HTTPS Web UI with `--allow-web-init`, TOTP 2FA, strict lockout, CSRF, and live client/policy/audit/beacon/panic management.
5. Complete **Phase 5 (`US3`)** (`T023`–`T028`) — Argon2id + ChaCha20-Poly1305 `.llbak` backup export, dry-run verify, tamper rejection, and drop-in hardware migration restore.
6. Complete **Phase 6 (Polish & Docs)** (`T029`–`T033`) — `docs/server-appliance-and-webui.md`, security/XSS audit, full workspace lint/test pass, and release build verification.

---

## Notes

- `[P]` tasks operate on distinct files with no unresolved dependencies.
- Keep `lanlock-client` and `lanlock-proto` free of Argon2/TOTP/Web UI dependencies (`Principle 5`).
- Keep all Feature 001–003 tests (`58/58`) and `interop/esp32_sim_server.py` green throughout.
- Escape all dynamic strings rendered in HTML templates to prevent reflected/stored XSS in the Web UI.
