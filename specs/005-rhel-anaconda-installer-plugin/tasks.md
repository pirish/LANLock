---
description: "Dependency-ordered task list for RHEL Anaconda Installer Plugin for Day-Zero Enrollment"
---

# Tasks: RHEL Anaconda Installer Plugin for Day-Zero Enrollment

**Input**: Design documents from `/specs/005-rhel-anaconda-installer-plugin/`  
**Prerequisites**: [plan.md](plan.md), [spec.md](spec.md), [research.md](research.md), [data-model.md](data-model.md), [contracts/anaconda-kickstart-and-bootstrap-api.md](contracts/anaconda-kickstart-and-bootstrap-api.md), [contracts/breakglass-asymmetric-and-escrow.md](contracts/breakglass-asymmetric-and-escrow.md), [quickstart.md](quickstart.md)

**Tests**: Automated unit and integration tests (Rust + Python `unittest`) are included per Constitution Principle 7 and `SC-013`–`SC-016`.

**Organization**: Tasks are grouped by user story in priority order (`US1` P1 → `US3` P1 → `US2` P2) so each increment is independently implementable and testable.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependencies on incomplete tasks)
- **[Story]**: User story label (`[US1]`, `[US2]`, `[US3]`) — used only in user story phases
- Exact repository file paths are included in every task

---

## Phase 1: Setup (Shared Infrastructure)

**Purpose**: Initialize the Anaconda modular addon package layout, D-Bus service files, and core Python data models.

- [X] T001 Create Anaconda addon directory and Python package layout (`anaconda/org_lanlock_enrollment/__init__.py`, `anaconda/org_lanlock_enrollment/service/__init__.py`, `anaconda/org_lanlock_enrollment/gui/__init__.py`, `anaconda/org_lanlock_enrollment/gui/spokes/__init__.py`, `anaconda/org_lanlock_enrollment/tui/__init__.py`, `anaconda/org_lanlock_enrollment/tui/spokes/__init__.py`, `anaconda/dbus/`, `anaconda/tests/`, `deploy/anaconda/`)
- [X] T002 [P] Create Anaconda D-Bus service activation and policy files in `anaconda/dbus/org.fedoraproject.Anaconda.Addons.LanLock.service` and `anaconda/dbus/org.fedoraproject.Anaconda.Addons.LanLock.conf`
- [X] T003 [P] Implement `LanLockAddonConfig`, `FailureMode`, `BreakGlassMode`, `BeaconRef`, fingerprint normalization, and `LLDESC1:` Enrollment Descriptor parser/validator in `anaconda/org_lanlock_enrollment/model.py`

---

## Phase 2: Foundational (Blocking Prerequisites — Rust Backend Extensions)

**Purpose**: Extend LAN Lock server and enrollment CLI with bounded multi-use tokens, non-consuming discovery endpoints, `LLDESC1:` descriptors, `LANLOCKBG2` asymmetric break-glass sealing, authenticated HTTPS escrow upload, and FD-based secret handoff. Zero new Rust crate dependencies; `:7443` `CORE_UNLOCK_V1` and `lanlock-client` remain untouched.

**⚠️ CRITICAL**: Complete before finalizing end-to-end integration across user stories.

- [X] T004 [P] Extend `EnrollmentTokenStore` with bounded multi-use enrollment tokens (`token_id`, `label`, `max_uses`, `remaining_uses`), non-consuming `peek()`, `list_active()`, `revoke_by_id()`, and unit tests in `crates/lanlock-core/src/tokens.rs`
- [X] T005 [P] Implement `EnrollmentDescriptor` (`LLDESC1:` encode/decode/verify) and `format_server_fingerprint_sha256` / `format_fingerprint_short` helpers with unit tests in `crates/lanlock-core/src/appliance.rs`
- [X] T006 Add `GET /v1/admin/identity` (unauthenticated fingerprint verification) and `GET /v1/admin/bootstrap` (token-authenticated non-consuming `peek()` returning beacons, policies, default policy, and remaining token uses) in `crates/lanlock-server/src/admin.rs`
- [X] T007 Upgrade server Web UI token issuance (`POST /clients/enrollment-token`) to support `max_uses` (1..=100), `label`, optional `policy_id`, copyable `LLDESC1:` Enrollment Descriptor display, active tokens table, CSRF-protected `POST /clients/enrollment-token/:id/revoke`, and signed server audit logging (token_id/scope/max_uses only, zero raw token bytes) in `crates/lanlock-server/src/webui.rs`, and add `lanlock-server descriptor` helper subcommand in `crates/lanlock-server/src/main.rs`
- [X] T008 [P] Implement `LANLOCKBG2` X25519 asymmetric public-key break-glass sealing (`LLBGPK1:`/`LLBGSK1:` keypair generation, ephemeral-static X25519 + HKDF-SHA256 + ChaCha20-Poly1305 seal/decrypt, auto-detect `LANLOCKBG1`/`LANLOCKBG2` decrypt, pre-seal + post-seal verification) with unit tests in `crates/lanlock-enroll/src/breakglass.rs`
- [X] T009 [P] Implement authenticated HTTPS break-glass escrow uploader (`escrow_upload_https`, HTTPS-only enforcement, optional custom PEM CA bundle, Bearer auth, metadata headers, `EscrowUploadReceipt`) with unit tests in `crates/lanlock-enroll/src/escrow.rs` and export module in `crates/lanlock-enroll/src/lib.rs`
- [X] T010 Wire optional `breakglass_pubkey` (`LANLOCKBG2`) and `escrow` upload into `enroll_client` in `crates/lanlock-enroll/src/workflow.rs`, and add installer-safe FD secret handoff flags (`--luks-passphrase-fd`, `--server-enroll-token-fd`, `--descriptor-fd`, `--breakglass-passphrase-fd`, `--breakglass-pubkey`, `--breakglass-escrow-url`, `--breakglass-escrow-token-fd`, `--breakglass-escrow-ca-bundle`, `--json-summary`), `breakglass-keygen`, and `breakglass-decrypt --private-key` in `crates/lanlock-enroll/src/main.rs`

**Checkpoint**: Rust server discovery, bounded multi-use tokens, `LLDESC1:`, `LANLOCKBG2`, HTTPS escrow, and FD-safe `lanlock enroll` are complete and unit-tested.

---

## Phase 3: User Story 1 - Interactive Day-Zero Setup During RHEL Installation (Priority: P1) 🎯 MVP

**Goal**: Enable interactive RHEL-family Anaconda installations (GTK3 GUI & Simpleline TUI) with LUKS presence gating, `LLDESC1:` descriptor import or explicit server fingerprint verification (zero blind TOFU), live connectivity & beacon/policy discovery, hybrid client provisioning, and interactive break-glass export/printable confirmation.

**Independent Test**: Run `python3 -m unittest anaconda/tests/test_discovery_and_spokes.py -v` verifying LUKS-inactive guard, `LLDESC1:` import, explicit fingerprint mismatch rejection and confirmation, live `/v1/admin/bootstrap` beacon/policy discovery, GUI & TUI spoke state parity, and interactive printable break-glass confirmation gate.

- [X] T011 [P] [US1] Implement server identity inspection (`fetch_server_identity`, explicit fingerprint comparison with zero blind TOFU) and non-consuming bootstrap client (`fetch_bootstrap`) in `anaconda/org_lanlock_enrollment/discovery.py`
- [X] T012 [P] [US1] Implement Anaconda Storage / `crypttab` LUKS target volume discovery (`detect_luks_volumes`, LUKS presence guard, installer network-online check `is_network_connected`, and removable media mount discovery) in `anaconda/org_lanlock_enrollment/luks_probe.py`
- [X] T013 [P] [US1] Implement hybrid target-sysroot client provisioning (`provision_lanlock_client`: detect preinstalled binaries, attempt `dnf --installroot` RPM repo install first, fall back automatically to bundled installer payload with SHA-256 verification) in `anaconda/org_lanlock_enrollment/payload.py`
- [X] T014 [US1] Implement interactive GTK3 GUI spoke (`LanLockSpokeController` + `LanLockSpoke(NormalSpoke)` with LUKS guard, network-offline warning banner, `LLDESC1:` import, explicit fingerprint verify dialog, Test Connectivity & Fetch Beacons/Policies action, policy selector, break-glass destination & printable/scannable recovery sheet confirmation dialog) in `anaconda/org_lanlock_enrollment/gui/spokes/lanlock_spoke.py` and `anaconda/org_lanlock_enrollment/gui/spokes/lanlock_spoke.glade`
- [X] T015 [P] [US1] Implement interactive Simpleline text-mode TUI spoke (`LanLockTUISpoke(NormalTUISpoke)` sharing `LanLockSpokeController` including LUKS and network-offline guards for full serial/IPMI console parity) in `anaconda/org_lanlock_enrollment/tui/spokes/lanlock_spoke.py`
- [X] T016 [US1] Implement Anaconda Modular D-Bus service (`LanLockService` for `org.fedoraproject.Anaconda.Addons.LanLock` exposing configuration properties, `ImportDescriptor`, `TestAndDiscover`, and `InstallWithTasks`) in `anaconda/org_lanlock_enrollment/service/lanlock_service.py`
- [X] T017 [P] [US1] Write Python unit & simulated integration tests covering discovery, anti-TOFU fingerprint verification, LUKS-absent guard, network-offline warning guard, GUI & TUI spoke parity, `LLDESC1:` import, and printable recovery confirmation in `anaconda/tests/test_discovery_and_spokes.py`

**Checkpoint**: Interactive GUI and TUI day-zero installation flows work and pass independent automated verification.

---

## Phase 4: User Story 3 - Safe Failure Isolation & Break-Glass Recovery Guarantee (Priority: P1)

**Goal**: Guarantee that any post-install enrollment failure rolls back partial LAN Lock state leaving the Anaconda manual LUKS passphrase 100% bootable, never silently discards break-glass recovery material, and unconditionally scrubs all enrollment tokens and transient passphrases from `/root/anaconda-ks.cfg` and installer logs.

**Independent Test**: Run `python3 -m unittest anaconda/tests/test_scrubber_and_payload.py anaconda/tests/test_installer_task_and_rollback.py -v` and `cargo test --test integration_anaconda_backend` verifying rollback safety across unreachable server / expired token / fingerprint mismatch / initramfs failure / escrow failure, offline LUKS recovery from `LANLOCKBG2`, and zero leaked secrets in installed artifacts.

- [X] T018 [P] [US3] Implement deterministic secret scrubber (`scrub_text`, `scrub_file`, `scrub_installed_artifacts` targeting `/mnt/sysroot/root/anaconda-ks.cfg`, `/mnt/sysroot/var/log/anaconda/*`, and addon logs for exact runtime secret values, both bare `key=value`/`key value` and `--`-prefixed secret flags (`enroll-token`, `descriptor`, `breakglass-passphrase`, `escrow-token`), `LLDESC1:` tokens, and `Authorization: Bearer ...`) in `anaconda/org_lanlock_enrollment/scrubber.py`
- [X] T019 [US3] Implement transactional post-install enrollment task (`LanLockEnrollmentTask`: pre-flight checks, hybrid provisioning, rollback checkpointing, private-FD `lanlock enroll` invocation, break-glass verification/delivery across removable/local/HTTPS/interactive-printable modes, full rollback on failure preserving Anaconda manual LUKS passphrase, `/etc/motd.d/90-lanlock-remediation` notice, and unconditional `finally` artifact scrubbing) in `anaconda/org_lanlock_enrollment/installer_task.py`
- [X] T020 [P] [US3] Write Python unit tests for artifact secret scrubbing (exact runtime values, bare Kickstart `key=value`, `--`-prefixed flags, `LLDESC1:`, and Bearer headers) and hybrid repo/bundled payload provisioning (including SHA-256 verification and fallback paths) in `anaconda/tests/test_scrubber_and_payload.py`
- [X] T021 [P] [US3] Write Python integration tests for transactional post-install execution, failure rollback (unreachable server, invalid token, fingerprint mismatch, initramfs failure, escrow upload failure), manual LUKS preservation, media-free interactive recovery confirmation, and post-install zero-leak scrubbing verification in `anaconda/tests/test_installer_task_and_rollback.py`
- [X] T022 [P] [US3] Write Rust end-to-end integration test suite validating bounded multi-use tokens (use cap + exhaustion + revocation + signed audit events with zero raw token leakage), `/v1/admin/identity` + non-consuming `/v1/admin/bootstrap`, `LLDESC1:` descriptor round-trip & tamper rejection, `LANLOCKBG2` asymmetric seal + offline decrypt + offline LUKS unlock, authenticated HTTPS escrow upload (success + failure rejection), and FD-based enrollment in `tests/integration_anaconda_backend.rs`

**Checkpoint**: Failure isolation, rollback safety, break-glass recovery (`LANLOCKBG1` & `LANLOCKBG2`), and secret scrubbing are fully verified end-to-end.

---

## Phase 5: User Story 2 - Unattended Kickstart Provisioning (Priority: P2)

**Goal**: Provide a declarative `%addon org_lanlock_enrollment` Kickstart parser, strict unattended validation (mandatory pinned fingerprint and escrow destination, `continue_with_manual_luks` default with `abort` opt-in), scrubbed Kickstart output generation, and end-to-end Kickstart integration.

**Independent Test**: Run `python3 -m unittest anaconda/tests/test_kickstart_and_model.py -v` verifying valid `%addon` parsing, strict rejection of missing pinned fingerprint or unencrypted HTTPS escrow or `interactive_printable`, `continue_with_manual_luks` default vs `abort` execution, and zero secret retention in generated `/root/anaconda-ks.cfg`.

- [X] T023 [US2] Implement `%addon org_lanlock_enrollment` Kickstart parser, strict unattended validation rules (pinned fingerprint required, valid escrow target required, `https_escrow` requires HTTPS + `breakglass-pubkey` or `breakglass-passphrase`, `failure-mode` defaults to `continue_with_manual_luks`), and redacted `generate_kickstart()` serializer in `anaconda/org_lanlock_enrollment/kickstart.py`
- [X] T024 [US2] Connect Kickstart parsing, redacted serialization, and `abort` vs `continue_with_manual_luks` execution into `anaconda/org_lanlock_enrollment/service/lanlock_service.py` and `anaconda/org_lanlock_enrollment/installer_task.py`
- [X] T025 [P] [US2] Write Python unit & integration tests for `%addon org_lanlock_enrollment` parsing, validation rejections, `abort` vs `continue_with_manual_luks` failure handling, and scrubbed Kickstart serialization in `anaconda/tests/test_kickstart_and_model.py`
- [X] T026 [P] [US2] Create annotated unattended Kickstart template demonstrating LUKS storage + `%addon org_lanlock_enrollment` + `LLBGPK1:` public-key-sealed HTTPS escrow in `deploy/anaconda/kickstart-example.ks`

**Checkpoint**: Both interactive (GUI/TUI) and unattended Kickstart day-zero enrollment flows are complete and independently verified.

---

## Phase 6: Polish, Installer Packaging & Operator Documentation

**Purpose**: Package the Anaconda addon for stock RHEL-family ISOs (`updates.img`) and RPM repositories, write comprehensive operator documentation (Constitution Principle 8 / `FR-038`), and pass all quality/security gates.

- [X] T027 [P] Create bootable `updates.img` overlay build script (gzip-compressed cpio image bundling `org_lanlock_enrollment`, D-Bus descriptors, and optional compiled `lanlock`, `lanlock-client`, and `dracut/90lanlock/` fallback payload with SHA-256 manifest) in `deploy/anaconda/build-updates-img.sh`
- [X] T028 [P] Create RPM packaging spec file covering `lanlock-client`, `lanlock-dracut`, and `lanlock-anaconda-addon` in `deploy/anaconda/lanlock-anaconda-addon.spec`
- [X] T029 [P] Write complete operator documentation covering `updates.img`/RPM delivery, interactive GUI/TUI walkthroughs, `LLDESC1:` descriptors, Kickstart `%addon org_lanlock_enrollment` reference, bounded multi-use tokens, `LANLOCKBG1`/`LANLOCKBG2` escrow & offline decryption, token scrubbing verification, and post-install failure recovery in `docs/anaconda-installer-plugin.md`, and update index in `docs/README.md`
- [X] T030 Run full validation gate (`cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `python3 -m unittest discover -s anaconda/tests -v`, `bash -n deploy/anaconda/build-updates-img.sh`, dry-run `updates.img` build check, and verify `lanlock-client` release binary footprint remains unchanged) per `specs/005-rhel-anaconda-installer-plugin/quickstart.md`

---

## Dependencies & Execution Order

### Phase Dependencies

- **Phase 1 (Setup)**: Starts immediately (`T001` → `T002`, `T003` in parallel).
- **Phase 2 (Foundational Rust Extensions)**: Can run in parallel with Phase 1 (`T004`, `T005`, `T008`, `T009` in parallel → `T006`, `T007`, `T010`). Blocks Rust integration verification (`T022`) and live server bootstrap testing.
- **Phase 3 (US1 — Interactive Day-Zero Setup, P1 MVP)**: Depends on `T001`–`T003`, `T006` (`T011`, `T012`, `T013` in parallel → `T014`, `T015`, `T016`, `T017`).
- **Phase 4 (US3 — Failure Isolation & Break-Glass Guarantee, P1)**: Depends on `T003`, `T008`–`T010`, `T011`–`T013` (`T018` → `T019` → `T020`, `T021`, `T022` in parallel).
- **Phase 5 (US2 — Unattended Kickstart Provisioning, P2)**: Depends on `T003`, `T016`, `T019` (`T023` → `T024` → `T025`, `T026` in parallel).
- **Phase 6 (Polish, Packaging & Docs)**: Depends on Phases 2–5 (`T027`, `T028`, `T029` in parallel → `T030`).

### Parallel Opportunities

```bash
# Phase 2 parallel Rust foundations:
T004 (lanlock-core/src/tokens.rs)
T005 (lanlock-core/src/appliance.rs)
T008 (lanlock-enroll/src/breakglass.rs)
T009 (lanlock-enroll/src/escrow.rs)

# Phase 3 parallel Python US1 core modules:
T011 (anaconda/org_lanlock_enrollment/discovery.py)
T012 (anaconda/org_lanlock_enrollment/luks_probe.py)
T013 (anaconda/org_lanlock_enrollment/payload.py)

# Phase 4 parallel verification suites:
T020 (anaconda/tests/test_scrubber_and_payload.py)
T021 (anaconda/tests/test_installer_task_and_rollback.py)
T022 (tests/integration_anaconda_backend.rs)

# Phase 6 parallel packaging & docs:
T027 (deploy/anaconda/build-updates-img.sh)
T028 (deploy/anaconda/lanlock-anaconda-addon.spec)
T029 (docs/anaconda-installer-plugin.md + docs/README.md)
```

### Implementation Strategy

1. **MVP Slice (Phases 1–3)**: Delivers interactive GUI/TUI Anaconda setup with anti-TOFU fingerprint verification, `LLDESC1:` descriptors, live bootstrap discovery, and hybrid provisioning.
2. **Safety & Recovery Hardening (Phase 4)**: Adds transactional rollback, unconditional secret scrubbing, `LANLOCKBG2` asymmetric break-glass sealing, HTTPS escrow upload, and end-to-end Rust + Python safety verification.
3. **Fleet Automation (Phase 5)**: Completes declarative `%addon org_lanlock_enrollment` Kickstart provisioning with bounded multi-use tokens and `abort` / `continue_with_manual_luks` policies.
4. **Release Packaging & Docs (Phase 6)**: Delivers bootable `updates.img` builder, RPM spec, complete operator documentation (`FR-038`), and full verification gate (`T030`).
