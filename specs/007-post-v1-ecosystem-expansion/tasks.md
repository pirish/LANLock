---
description: "Dependency-ordered task list for Post-v1 Ecosystem Expansion (Roadmap Specifications)"
---

# Tasks: Post-v1 Ecosystem Expansion (Roadmap Specifications)

**Input**: Design documents from `/specs/007-post-v1-ecosystem-expansion/`  
**Prerequisites**: [plan.md](plan.md), [spec.md](spec.md), [research.md](research.md), [data-model.md](data-model.md), [contracts/esp32-companion-and-bundle.md](contracts/esp32-companion-and-bundle.md), [contracts/tui-and-management-api.md](contracts/tui-and-management-api.md), [contracts/distro-initramfs-and-host-adapters.md](contracts/distro-initramfs-and-host-adapters.md), [quickstart.md](quickstart.md)

**Tests**: Automated unit and end-to-end integration tests are included per Constitution Principle 7 and `SC-019`–`SC-022`.

**Organization**: Tasks are grouped by user story (`US1` ESP32 Companion → `US2` Server TUI → `US3` Debian & Arch Clients → `US4` Clevis & `systemd-cryptsetup` Adapters) so each expansion track is independently implementable and testable.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependencies on incomplete tasks)
- **[Story]**: User story label (`[US1]`, `[US2]`, `[US3]`, `[US4]`) — used only in user story phases
- Exact repository file paths are included in every task

---

## Phase 1: Setup (Shared Infrastructure)

**Purpose**: Register the standalone `lanlock-tui` crate (isolating `ratatui`/`crossterm` so zero bytes are added to `lanlock-client`, `lanlock-server`, `lanlock-beacon`, or `lanlock-watchdog`) and establish workspace lints (`#![forbid(unsafe_code)]`).

- [X] T001 Register `crates/lanlock-tui` workspace member and `ratatui` / `crossterm` workspace dependencies in `Cargo.toml`
- [X] T002 Create `crates/lanlock-tui/Cargo.toml` with `#![forbid(unsafe_code)]` workspace lints and binary target `lanlock-tui`

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: Build shared server-side and client-side core abstractions reused across multiple user stories (`US1`+`US2` share `LANLOCK_ESP32_V1` export; `US2` Web UI + TUI share `ServerManagementService`; `US3`+`US4` share `lanlock-client` `keyscript` and split-secret KEK `wrap-key`/`unwrap-key`).

**⚠️ CRITICAL**: Complete before user story phases begin.

- [X] T003 Implement `LANLOCK_ESP32_V1` encrypted companion bundle export, dry-run verification, and import (`PBKDF2-HMAC-SHA256` + `ChaCha20-Poly1305` with canonical AAD, never exporting standalone LUKS keys) with unit tests in `crates/lanlock-server/src/esp32.rs` and export module in `crates/lanlock-server/src/lib.rs`
- [X] T004 [P] Extract shared `ServerManagementService` trait and `LocalManagementService` (wrapping `ServerRuntimeState`, `SqliteServerStore` WAL with `busy_timeout` for concurrent Web UI + TUI edits, `AuthManager`, `backup::*`, `esp32::*`, and read-only `WatchdogClientTracker` with identical validation, confirmation safeguards, and tamper-evident audit logging) in `crates/lanlock-server/src/management.rs` and export module in `crates/lanlock-server/src/lib.rs`
- [X] T005 [P] Implement domain-separated HKDF-SHA256 KEK `AdapterWrappedEnvelope` (`wrap_secret` / `unwrap_secret`) and RFC 7516 compact `A256GCM` JWE (`clevis_encrypt` / `clevis_decrypt` using `aws-lc-rs` already linked via `rustls`, zeroing KEK/CEK/plaintext) with unit tests in `crates/lanlock-client/src/adapters.rs`, export in `crates/lanlock-client/src/lib.rs`, and wire `keyscript`, `wrap-key`, `unwrap-key`, `clevis-encrypt`, and `clevis-decrypt` subcommands in `crates/lanlock-client/src/main.rs`

**Checkpoint**: Shared ESP32 bundle codec, server management service boundary, and shared `lanlock-client` keyscript/KEK-wrapping subcommands are complete and unit-tested.

---

## Phase 3: User Story 1 - Stripped-Down ESP32 / MicroPython Server Companion (Priority: P3 / v2.0) 🎯 MVP

**Goal**: Deliver zero-external-dependency MicroPython 1.22+ (and CPython 3.11+ runnable) ESP32 companion firmware speaking the exact unmodified v1 `CORE_UNLOCK_V1` wire protocol with full core on-device attestation, lockout, ring-buffered signed audit, bounded concurrency, atomic encrypted bundle persistence, and USB/serial provisioning.

**Independent Test**: Run `python3 -m unittest discover -s esp32/tests -v` and `cargo test --test integration_esp32_companion -- --nocapture` verifying an unmodified v1 Rust client unlocks cleanly against the ESP32 companion + off-site beacon (`SC-019`), replay/mismatch/foreign-network/lockout rules enforce cleanly, concurrency stays bounded, and `.llesp32` bundles round-trip safely.

- [X] T006 [P] [US1] Implement pure MicroPython/CPython cryptographic primitives (RFC 7748 X25519, RFC 8032 Ed25519, RFC 8439 ChaCha20-Poly1305, RFC 5869 HKDF-SHA256, PBKDF2-HMAC-SHA256) in `esp32/lanlock_crypto.py` and canonical CBOR (RFC 8949 §4.2) + 8-byte `LL` binary framing in `esp32/lanlock_cbor.py`
- [X] T007 [P] [US1] Implement atomic `LANLOCK_ESP32_V1` encrypted bundle loader/writer in `esp32/lanlock_bundle.py` and full core on-device policy evaluator (mutual Ed25519 auth, bounded single-use `ChallengeCache`, hardware/LAN gateway/subnet/neighbor quorum, signed off-site beacon receipt verification, tiered lockout strikes, and bounded Ed25519-signed ring-buffer audit) in `esp32/lanlock_policy.py`
- [X] T008 [US1] Implement bounded-concurrency `CORE_UNLOCK_V1` TCP server (`CAP_CORE_UNLOCK_V1` only, `RateLimited` backpressure on overflow) and framed serial JSON-RPC provisioning handler in `esp32/lanlock_server.py`, plus ESP32 station network bring-up/reconnect entrypoints in `esp32/boot.py` and `esp32/main.py`
- [X] T009 [P] [US1] Implement USB/serial provisioning CLI (`push`, `pull`, `status`, `audit`, `wipe` with SHA-256 verification and mock transport for automated tests, zero Wi-Fi captive portal) in `esp32/provision.py` and ESP32 flashing / hardware flash-encryption helper script in `esp32/flash_and_provision.sh`
- [X] T010 [US1] Wire `esp32-export`, `esp32-verify`, and `esp32-import` CLI subcommands into `crates/lanlock-server/src/main.rs`
- [X] T011 [P] [US1] Write standalone Python unit tests covering ESP32 crypto, canonical CBOR, `.llesp32` AEAD tamper/wrong-passphrase rejection, on-device policy/lockout/signed ring-audit, and mock serial provisioning in `esp32/tests/test_esp32_companion.py`
- [X] T012 [US1] Write Rust ↔ ESP32 end-to-end integration tests verifying unmodified v1 client unlock against ESP32 + off-site beacon (`SC-019`), replay/mismatch/foreign-network denial, concurrency cap, and `.llesp32` export/verify/import migration in `tests/integration_esp32_companion.rs`

**Checkpoint**: Unmodified v1 clients unlock cleanly against the MicroPython ESP32 companion with full on-device policy enforcement and encrypted USB/serial provisioning.

---

## Phase 4: User Story 2 - Server Terminal User Interface (TUI) (Priority: P3 / v2.0)

**Goal**: Deliver a keyboard-driven `lanlock-tui` binary supporting local-direct mode by default (working over SSH/serial even when Web UI is completely disabled) plus optional remote TLS/HTTPS mode, reusing the exact same server management core, authentication, confirmation safeguards, and tamper-evident audit pipeline as the Web UI.

**Independent Test**: Run `cargo test -p lanlock-tui -- --nocapture` and `cargo test --test integration_tui -- --nocapture` verifying 80x24 rendering, admin login + TOTP + lockout throttling, all 7 management tabs (including read-only Watchdog telemetry, masked backup/ESP32 export, and typed confirmation for destructive duress & panic) in both local-direct (Web UI disabled) and remote HTTPS modes with identical audit chain coverage (`SC-021`).

- [X] T013 [US2] Expose authenticated JSON management API (`/api/v1/mgmt/*`) and route shared Web UI mutation workflows through `LocalManagementService` (reusing TLS, Argon2id+TOTP auth, strict lockout rate-limiting, session TTL, confirmation checks, SQLite WAL concurrency, and audit logging; zero Watchdog reset/snooze routes) in `crates/lanlock-server/src/webui.rs`
- [X] T014 [P] [US2] Implement `RemoteManagementService` (rustls HTTPS client using a custom safe-Rust `rustls::client::danger::ServerCertVerifier` verifying exact leaf cert SHA-256 DER digest via `reqwest::ClientBuilder::use_preconfigured_tls`, plus CA bundle and Bearer session auth) in `crates/lanlock-tui/src/lib.rs`
- [X] T015 [US2] Implement stateful 7-tab TUI controller (`Dashboard` with read-only Watchdog status, `Clients` + enrollment token issuance, `Policies` with destructive duress double-confirmation, `Audit` with per-signal mismatch diagnostics & chain verification, `Beacons & Watchdog`, `Backup & Export` for `.llbak`/`.llesp32` with `Zeroizing<String>` masked passphrase, `Panic` with `CONFIRM PANIC` modal) and headless `TestBackend` unit tests in `crates/lanlock-tui/src/app.rs`
- [X] T016 [US2] Implement responsive `80x24` `ratatui` renderer in `crates/lanlock-tui/src/ui.rs` and `lanlock-tui` CLI entrypoint (`--data-dir` local-direct default, `--remote-url` optional HTTPS, RAII alternate-screen restore on exit/panic so secrets never leak to scrollback) in `crates/lanlock-tui/src/main.rs`
- [X] T017 [US2] Write end-to-end integration tests verifying local-direct TUI (Web UI disabled) and remote-HTTPS TUI workflows (login/throttle, token issuance, mismatch audit diagnosis, policy edit, backup/ESP32 export, panic activate/clear, identical signed audit chain) in `tests/integration_tui.rs`

**Checkpoint**: Full browser-free Server TUI works over SSH/serial (local-direct) and over remote HTTPS with complete Web UI behavioral and audit parity.

---

## Phase 5: User Story 3 - Debian (`initramfs-tools`) & Arch (`mkinitcpio`) Client Modules (Priority: P3 / v2.0)

**Goal**: Deliver native Debian/Ubuntu (`initramfs-tools` with `cryptsetup-initramfs` keyscript + console fallback) and Arch Linux (`mkinitcpio` supporting both classic BusyBox `encrypt` and systemd `sd-encrypt`) early-boot modules wrapping the shared `lanlock-client` binary and integrated into the `lanlock` enrollment CLI with automatic rollback and kernel-upgrade survival.

**Independent Test**: Run `cargo test --test integration_distro_adapters -- --nocapture` and `shellcheck`/`bash -n` verifying Debian and Arch hooks, `InitramfsToolsAdapter` and `MkinitcpioAdapter` staging/rebuild/rollback/cleanup, `lanlock-client keyscript` cold-boot unlock, staggered power-outage retry, immediate console override, offline fail-closed fallback, and offline break-glass recovery (`SC-020`).

- [X] T018 [P] [US3] Create Debian/Ubuntu `initramfs-tools` early-boot module (`initramfs-tools/hooks/lanlock`, `initramfs-tools/scripts/init-premount/lanlock-net`, `initramfs-tools/scripts/local-bottom/lanlock-cleanup`, and `initramfs-tools/lib/lanlock-keyscript` with `/lib/cryptsetup/askpass` fallback, all carrying valid POSIX `#!/bin/sh` shebangs and executable bits passing `shellcheck` and `pre-commit`)
- [X] T019 [P] [US3] Create Arch Linux `mkinitcpio` early-boot modules for classic BusyBox `encrypt` (`mkinitcpio/install/lanlock`, `mkinitcpio/hooks/lanlock`) and systemd `sd-encrypt` (`mkinitcpio/install/sd-lanlock`, `mkinitcpio/systemd/lanlock-askpass.service`), with valid shebangs/permissions passing `shellcheck` and `pre-commit`
- [X] T020 [US3] Implement `InitramfsBackendKind`, `InitramfsToolsAdapter`, `MkinitcpioAdapter` (BusyBox & systemd modes), and `detect_initramfs_backend()` with atomic backup/rollback and cleanup plus unit tests in `crates/lanlock-enroll/src/initramfs.rs`
- [X] T021 [US3] Wire `--initramfs auto|dracut|initramfs-tools|mkinitcpio|mkinitcpio-sd` selection into `enroll` and `unenroll` commands in `crates/lanlock-enroll/src/main.rs`
- [X] T022 [US3] Write Debian & Arch end-to-end integration tests covering `keyscript` cold boot, staggered outage retry, immediate console interrupt, offline fail-closed fallback, rebuild rollback, break-glass offline unlock, and script lint/syntax validation (`SC-020`) in `tests/integration_distro_adapters.rs`

**Checkpoint**: Debian/Ubuntu and Arch Linux early-boot adapters pass the full RHEL parity test matrix without duplicating client protocol logic.

---

## Phase 6: User Story 4 - Optional Clevis Pin & `systemd-cryptsetup` Adapters (Priority: P3 / v2.1)

**Goal**: Deliver optional Clevis pin (`clevis-encrypt-lanlock` / `clevis-decrypt-lanlock`, composable in Clevis SSS `tpm2` + `lanlock` policies) and `systemd-cryptsetup` LUKS2 external token plugin (`libcryptsetup-token-lanlock.so` + `lanlock token` CLI), using live split-secret HKDF-SHA256 KEK wrapping with zero plaintext secrets in LUKS2 headers and full verified duress/fail-closed enforcement via the shared `lanlock-client` core.

**Independent Test**: Run `cargo test --test integration_host_adapters -- --nocapture` verifying standalone Clevis JWE + 2-of-2 Clevis SSS (`tpm2` + `lanlock`) round-trips, `lanlock token bind|validate|status|unbind`, compiled `libcryptsetup-token-lanlock.so` C ABI execution against mock `libcryptsetup`, fail-closed outage fallback, verified opt-in duress enforcement, and zero leaked secrets in LUKS2/JWE headers (`SC-022`).

- [X] T023 [P] [US4] Implement thin zero-dependency POSIX `/bin/sh` Clevis pins (`adapters/clevis/clevis-encrypt-lanlock` and `adapters/clevis/clevis-decrypt-lanlock`, executable with `#!/bin/sh` shebangs delegating RFC 7516 `A256GCM` JWE + KEK wrapping/unwrapping and verified duress strictly to `lanlock-client clevis-encrypt|clevis-decrypt`) and SSS/recovery-safe helper script (`adapters/clevis/clevis-luks-lanlock-setup.sh`)
- [X] T024 [P] [US4] Implement auditable C99 `libcryptsetup` v2 external token plugin (`adapters/systemd-cryptsetup/libcryptsetup-token-lanlock.c`, `adapters/systemd-cryptsetup/Makefile`, and CI ABI mock header `adapters/systemd-cryptsetup/mock_libcryptsetup.h`) delegating `cryptsetup_token_open` exclusively to `lanlock-client unwrap-key` with `explicit_bzero` cleanup
- [X] T025 [US4] Implement safe-Rust LUKS2 `type: "lanlock"` token & Clevis binding lifecycle manager (preserving recovery keyslots, verifying break-glass, validating zero plaintext secrets in token JSON) with unit tests in `crates/lanlock-enroll/src/adapters.rs` and export module in `crates/lanlock-enroll/src/lib.rs`
- [X] T026 [US4] Wire `lanlock token bind|validate|status|unbind` subcommands into `crates/lanlock-enroll/src/main.rs`
- [X] T027 [US4] Write end-to-end host-adapter integration tests covering standalone Clevis JWE, 2-of-2 Clevis SSS (`tpm2` + `lanlock`) composition, compiled `libcryptsetup-token-lanlock.so` C ABI test harness, fail-closed outage fallback, verified opt-in duress enforcement, and LUKS2/JWE header secret-hygiene checks (`SC-022`) in `tests/integration_host_adapters.rs`

**Checkpoint**: Clevis pin and `systemd-cryptsetup` token plugin integrate cleanly with existing Linux decryption workflows while upholding Principles 1–3 & 6.

---

## Phase 7: Polish, CI/Release Packaging & Operator Documentation

**Purpose**: Wire all post-v1 components into CI and multi-arch release tarballs, write comprehensive operator documentation (`FR-052` / Constitution Principle 8), and pass all workspace quality and footprint gates.

- [X] T028 [P] Update `.github/workflows/ci.yml` (add `esp32/tests` unittest run, C99 `libcryptsetup-token-lanlock.so` mock-ABI compile check, and shellcheck/ruff coverage for new scripts) and `.github/workflows/release.yml` (build and package `lanlock-tui`, `esp32/`, `initramfs-tools/`, `mkinitcpio/`, and `adapters/` into release archives)
- [X] T029 [P] Write comprehensive operator documentation (`FR-052` / Constitution Principle 8) in `docs/esp32-companion.md`, `docs/server-tui.md`, `docs/debian-arch-clients.md`, and `docs/clevis-systemd-cryptsetup.md`, and update the documentation index in `docs/README.md`
- [X] T030 Run full validation gate per `specs/007-post-v1-ecosystem-expansion/quickstart.md` (`cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `python3 -m unittest discover -s esp32/tests -v`, `pre-commit run`, `cargo build --workspace --release`, and verify `target/release/lanlock-client <= 10 MiB`)

---

## Dependencies & Execution Order

### Phase Dependencies

- **Phase 1 (Setup)**: Starts immediately (`T001` → `T002`).
- **Phase 2 (Foundational)**: Depends on Phase 1 (`T003`, `T004`, `T005` in parallel). Blocks Phases 3–6.
- **Phase 3 (`US1` — ESP32 Companion, MVP)**: Depends on `T003` (`T006`, `T007`, `T009`, `T011` parallelizable → `T008`, `T010` → `T012`).
- **Phase 4 (`US2` — Server TUI)**: Depends on `T002`, `T003`, `T004` (`T013`, `T014` in parallel → `T015` → `T016` → `T017`).
- **Phase 5 (`US3` — Debian & Arch Clients)**: Depends on `T005` (`T018`, `T019` in parallel → `T020` → `T021` → `T022`).
- **Phase 6 (`US4` — Clevis & `systemd-cryptsetup`)**: Depends on `T005` (`T023`, `T024` in parallel → `T025` → `T026` → `T027`).
- **Phase 7 (Polish, CI & Docs)**: Depends on Phases 3–6 (`T028`, `T029` in parallel → `T030`).

### Parallel Opportunities

```bash
# Phase 2 foundational core (all separate files):
T003 (crates/lanlock-server/src/esp32.rs)
T004 (crates/lanlock-server/src/management.rs)
T005 (crates/lanlock-client/src/adapters.rs + main.rs)

# After Phase 2, all 4 User Story tracks are largely independent and can proceed cleanly in order or in parallel:
US1: T006 (esp32/lanlock_{crypto,cbor}.py) + T007 (esp32/lanlock_{bundle,policy}.py) + T009 (esp32/provision.py)
US2: T013 (webui.rs /api/v1/mgmt/*) + T014 (lanlock-tui/src/lib.rs RemoteManagementService)
US3: T018 (initramfs-tools/*) + T019 (mkinitcpio/*)
US4: T023 (adapters/clevis/*) + T024 (adapters/systemd-cryptsetup/*)
Polish: T028 (.github/workflows/*) + T029 (docs/*.md)
```

### Implementation Strategy

1. **MVP Increment (Phases 1–3)**: Completes shared foundations plus the MicroPython ESP32 companion (`US1`) speaking unmodified `CORE_UNLOCK_V1` with encrypted USB/serial provisioning.
2. **Headless Server Operations (Phase 4)**: Adds the hybrid local-direct + remote-HTTPS Server TUI (`US2`) sharing `ServerManagementService` with the Web UI.
3. **Multi-Distro Linux Expansion (Phase 5)**: Adds native Debian/Ubuntu (`initramfs-tools`) and Arch (`mkinitcpio` BusyBox + systemd) early-boot adapters (`US3`) reusing `lanlock-client`.
4. **Enterprise Host-Framework Adapters (Phase 6)**: Adds RFC 7516 JWE Clevis pin (SSS `tpm2` + `lanlock` composable) and C99 `libcryptsetup` token plugin (`US4`).
5. **Release & Docs (Phase 7)**: Updates CI/release workflows, writes all four operator guides (`FR-052`), and passes the full workspace verification gate (`T030`).
