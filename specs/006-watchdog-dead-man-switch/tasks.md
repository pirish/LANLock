---
description: "Dependency-ordered task list for Lock-Server Verification Watchdog & Automated Dead-Man Switch"
---

# Tasks: Lock-Server Verification Watchdog & Automated Dead-Man Switch

**Input**: Design documents from `/specs/006-watchdog-dead-man-switch/`  
**Prerequisites**: [plan.md](plan.md), [spec.md](spec.md), [research.md](research.md), [data-model.md](data-model.md), [contracts/watchdog-verification-and-admin-api.md](contracts/watchdog-verification-and-admin-api.md), [contracts/deadman-actuators-and-alerts.md](contracts/deadman-actuators-and-alerts.md), [quickstart.md](quickstart.md)

**Tests**: Automated unit and end-to-end integration tests are included per Constitution Principle 7 and `SC-015`–`SC-018`.

**Organization**: Tasks are grouped by user story in priority order (`US1` P1 → `US2` P1 → `US3` P1 → `US4` P2) so each increment is independently implementable and testable.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependencies on incomplete tasks)
- **[Story]**: User story label (`[US1]`, `[US2]`, `[US3]`, `[US4]`) — used only in user story phases
- Exact repository file paths are included in every task

---

## Phase 1: Setup (Shared Infrastructure)

**Purpose**: Scaffold the standalone `lanlock-watchdog` workspace crate and shared core types (zero new external Cargo dependencies; `:7443` `CORE_UNLOCK_V1` and `lanlock-client` remain untouched).

- [X] T001 Register `crates/lanlock-watchdog` workspace member and dependency in `Cargo.toml` and create `crates/lanlock-watchdog/Cargo.toml` with `#![forbid(unsafe_code)]` workspace lints
- [X] T002 [P] Add `WatchdogPairingConfig` and `WatchdogStatusSnapshot` (`#[serde(default)]` optional field on `ApplianceMetaRecord`) in `crates/lanlock-core/src/appliance.rs`, `AuditComponent::Watchdog` plus Watchdog audit outcomes in `crates/lanlock-core/src/audit.rs`, and `TokenScope::DeadmanAdmin` in `crates/lanlock-core/src/tokens.rs`
- [X] T003 [P] Implement Watchdog domain entities (`WatchdogMetaRecord`, `WatchdogState`, `WatchdogVerdict`, `MonitoredServerRecord`, `MaintenanceWindowRecord`, `DeadManTargetRecord`, `DeadManTargetKind`, `TargetDeliveryRecord`, `DesiredTargetState`, `DeliveryStatus`, `AlertWebhookRecord`, `AlertWebhookFormat`) in `crates/lanlock-watchdog/src/model.rs`

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: Build crash-safe Watchdog persistence, beacon dead-man lockdown API, and mutual challenge-response check-in protocol codecs.

**⚠️ CRITICAL**: Complete before user story phases begin.

- [X] T004 Implement crash-safe SQLite WAL (`synchronous = FULL`, `0600`) `SqliteWatchdogStore`, `InMemoryWatchdogStore`, and ChaCha20-Poly1305 at-rest credential encryption with unit tests in `crates/lanlock-watchdog/src/store.rs`
- [X] T005 [P] Add `POST /v1/admin/deadman/set` (non-consuming `peek` auth for `TokenScope::DeadmanAdmin` or `PanicAdmin` so retries/read-back never exhaust credentials; strictly non-destructive `DeadManState::Lockdown` by default; `PanicDuress` only if `escalate_to_duress && rec.duress_opt_in`; `ArmedOk` on admin reset) and `GET /v1/admin/deadman/status` read-back endpoint in `crates/lanlock-beacon/src/admin.rs` and register routes in `crates/lanlock-beacon/src/lib.rs`
- [X] T006 [P] Implement mutual Ed25519 challenge-response verification check-in request/response codecs, canonical signing/verification helpers, and single-use `ChallengeCache` logic with unit tests in `crates/lanlock-watchdog/src/protocol.rs`

**Checkpoint**: Watchdog storage, beacon dead-man endpoint, and check-in crypto protocol are complete and unit-tested.

---

## Phase 3: User Story 1 - Authenticated Query Participation in Lock-Server Verification (Priority: P1) 🎯 MVP

**Goal**: Pair the LAN Lock server with the standalone Watchdog so both on-demand client unlock verification (`< 1s` nominal) and periodic server heartbeats authenticate via Ed25519 + single-use nonce, reset the countdown when armed, fail closed strictly by default on unreachable Watchdog (with optional short cached-grace window), and display read-only Watchdog status in the Server Web UI.

**Independent Test**: Run `cargo test --test integration_watchdog test_us1_` verifying signed `ARMED_OK` unlock verification (`< 1s`), periodic heartbeat reset, rejection of unauthenticated/replayed/bad-signature/unauthorized-CIDR check-ins without timer reset, fail-closed unreachable behavior + optional cached grace, and read-only Web UI Watchdog telemetry.

- [X] T007 [US1] Implement `WatchdogRuntimeState`, zero-dependency `AsnResolver` / `TableAsnResolver`, verification check-in evaluator (signature verification, single-use nonce replay rejection, optional CIDR & ASN allowlists, countdown reset only in `Armed`/`Warning`, latched `LockedDown` response in `Tripped`), and HTTP/HTTPS spawners in `crates/lanlock-watchdog/src/lib.rs` and `crates/lanlock-watchdog/src/http.rs`
- [X] T008 [US1] Implement LAN Lock server `WatchdogClient` (2-step Ed25519 challenge/verify, Watchdog signature & nonce validation, background periodic heartbeat loop, strict fail-closed `SOFT_FAIL` default on unreachable + optional `cached_grace_secs` never bypassing `LOCKED_DOWN`, and read-only telemetry snapshot) in `crates/lanlock-server/src/watchdog_client.rs`
- [X] T009 [US1] Wire `WatchdogClient` into `ServerRuntimeState` in `crates/lanlock-server/src/lib.rs`, on-demand client unlock verification in `crates/lanlock-server/src/session.rs`, and periodic heartbeat loop startup (plus optional `--watchdog-url` / `--watchdog-pk-hex` runtime overrides) in `crates/lanlock-server/src/main.rs`
- [X] T010 [US1] Add read-only Watchdog status card (paired status, state badge `ARMED`/`WARNING`/`MAINTENANCE`/`TRIPPED`, last verified UTC, remaining countdown margin, zero reset/snooze controls) to the Server Web UI dashboard and CSRF-protected pairing configuration (`POST /settings/watchdog` for URL, pinned Watchdog PK, heartbeat interval, and optional cached grace) in `crates/lanlock-server/src/webui.rs`
- [X] T011 [P] [US1] Write US1 integration tests covering authenticated unlock verification (`< 1s`), heartbeat timer reset, unauthenticated/replayed/unauthorized-CIDR/unauthorized-ASN rejection, fail-closed unreachable vs. cached-grace behavior, and read-only Web UI Watchdog display in `tests/integration_watchdog.rs`

**Checkpoint**: Lock-server ↔ Watchdog authenticated verification loop and Server Web UI visibility work end-to-end.

---

## Phase 4: User Story 2 - Automated Dead-Man Switch Trip on Silence (DNS & HTTPS) (Priority: P1)

**Goal**: Automatically latch `TRIPPED` within `< 5s` of silence timeframe expiration and independently update all configured DNS (`Cloudflare`, `DnsWebhook`, pure-Rust `RFC 2136 TSIG`) and HTTPS (`HttpsBeacon`, `HttpsWebhook`) targets to `LOCKED_DOWN` with persistent retry-until-confirmed and read-back verification, enforcing strictly non-destructive lockdown by default.

**Independent Test**: Run `cargo test --test integration_watchdog test_us2_` verifying `< 5s` silence trip, simultaneous DNS (Cloudflare mock, DNS webhook mock, live local RFC 2136 TSIG mock server with TXT read-back) and HTTPS (`lanlock-beacon` + webhook) lockdown updates including transient 503 retry recovery, zero LUKS destruction, and client unlock denial (`DenyDeadmanLockdown`).

- [X] T012 [P] [US2] Implement pure-Rust `#![forbid(unsafe_code)]` RFC 2136 DNS UPDATE wire encoder/sender (DELETE TXT RRset + ADD signed `LANLOCK_CANARY_V1` TXT RR) with RFC 2845/4635 HMAC-SHA256 TSIG authentication and DNS TXT QUERY read-back verification (with unit tests against a local mock DNS server) in `crates/lanlock-watchdog/src/rfc2136.rs`
- [X] T013 [US2] Implement independent dead-man switch actuators (`DnsCloudflare`, `DnsWebhook`, `DnsRfc2136`, `HttpsBeacon`, `HttpsWebhook`) signing `LANLOCK_CANARY_V1` payloads, enforcing non-destructive `DeadManState::Lockdown` by default, and performing channel read-back verification in `crates/lanlock-watchdog/src/actuators.rs`
- [X] T014 [US2] Implement monotonic 1-second countdown tick engine, conservative SQLite checkpointing, immediate latched `Tripped` state transition, concurrent independent target dispatch, and persistent exponential-backoff retry processing in `crates/lanlock-watchdog/src/engine.rs`
- [X] T015 [US2] Add US2 integration tests covering silence timeout trip (`< 5s`), Cloudflare + DNS webhook + RFC 2136 TSIG + HTTPS beacon & webhook updates, transient 503 retry recovery, independent channel isolation, non-destructive default lockdown (`SC-017`), and late server query refusal after trip in `tests/integration_watchdog.rs`

**Checkpoint**: Automated silence trips reliably lock down all configured DNS and HTTPS dead-man endpoints non-destructively.

---

## Phase 5: User Story 3 - Safe Outage Tolerance, Pre-Trip Warnings & Maintenance Snooze (Priority: P1)

**Goal**: Deliver configurable pre-trip warning alerts and delivery-failure alerts via authenticated HTTPS webhooks (`generic_json`, `ntfy`, `gotify`, `slack_discord`), plus strictly time-bounded authenticated maintenance/snooze windows that suspend tripping and auto-re-arm upon expiration.

**Independent Test**: Run `cargo test --test integration_watchdog test_us3_` verifying pre-trip warning webhook emission at threshold without tripping, delivery-failure alert webhook on failing target, authenticated maintenance window preventing trip and automatically re-arming upon expiry, and opt-in vs. default non-destructive duress gating.

- [X] T016 [P] [US3] Implement authenticated HTTPS alert webhook notifier (`GenericJson`, `Ntfy`, `Gotify`, `SlackDiscord`) for pre-trip warnings, trip notices, delivery-failure alerts, and admin resets with unit tests in `crates/lanlock-watchdog/src/alerts.rs`
- [X] T017 [US3] Wire pre-trip `WARNING` threshold evaluation (once per silence cycle), delivery-failure alerting, and strictly time-bounded `MAINTENANCE` window activation, cancellation, and automatic expiration re-arming into `crates/lanlock-watchdog/src/engine.rs`
- [X] T018 [US3] Add US3 integration tests covering pre-trip warning webhook delivery, delivery-failure webhook alerts, authenticated maintenance pause & automatic re-arm expiration, and explicit opt-in duress escalation gating in `tests/integration_watchdog.rs`

**Checkpoint**: Pre-trip warnings, delivery-failure alerts, and time-bounded maintenance windows prevent false-positive outages.

---

## Phase 6: User Story 4 - Authenticated Reset, Re-Arming & Crash-Safe Persistence (Priority: P2)

**Goal**: Persist latched `TRIPPED` state and conservative countdown checkpoints across Watchdog restarts, expose independent Argon2id-authenticated remote admin endpoints alongside local root-shell CLI commands, and cleanly revert DNS & HTTPS targets back to `ACTIVE` upon explicit administrator reset.

**Independent Test**: Run `cargo test --test integration_watchdog test_us4_` verifying crash/restart reload of latched `TRIPPED` state, rejection of paired server key on admin reset, conservative downtime accounting across restarts, and authenticated admin reset reverting DNS + HTTPS beacon targets to `ACTIVE`/`ArmedOk` and restoring normal client unlocks.

- [X] T019 [US4] Implement independent Argon2id-authenticated remote admin endpoints (`/v1/admin/status`, `/v1/admin/maintenance/start`, `/v1/admin/maintenance/cancel`, `/v1/admin/reset`, `/v1/admin/audit/export`) strictly isolated from paired server keys in `crates/lanlock-watchdog/src/http.rs` and `crates/lanlock-watchdog/src/engine.rs`
- [X] T020 [US4] Implement crash-safe startup state recovery (`recover_state_on_startup`: unconditionally preserves latched `Tripped`, deducts conservative elapsed downtime from `Armed`/`Warning`/`Maintenance` checkpoints, and resumes pending target retries) in `crates/lanlock-watchdog/src/engine.rs`
- [X] T021 [US4] Implement standalone `lanlock-watchdog` CLI (`init`, `server add|list|remove`, `target add-cloudflare|add-dns-webhook|add-rfc2136|add-beacon|add-https-webhook|list|remove`, `alert add|list|remove`, `run`, `status`, `maintenance start|cancel`, `reset` supporting both local `--data-dir` and remote `--remote-url` + `--admin-token-env`) in `crates/lanlock-watchdog/src/main.rs`
- [X] T022 [US4] Add US4 integration tests verifying Watchdog crash/restart latched `TRIPPED` persistence, paired-server-key rejection on admin endpoints, authenticated admin reset reverting DNS + HTTPS beacon targets to `ACTIVE`/`ArmedOk`, signed audit chain verification, and resumed unattended client unlock in `tests/integration_watchdog.rs`

**Checkpoint**: Crash-safe persistence and authenticated reset/re-arm recovery are complete and independently verified.

---

## Phase 7: Polish, Deployment Packaging, CI Release & Operator Documentation

**Purpose**: Package the standalone Watchdog for off-site VPS hosting, integrate `lanlock-watchdog` into GitHub Actions release builds, write comprehensive operator documentation (`FR-045` / Constitution Principle 8), and pass all workspace verification gates.

- [X] T023 [P] Create hardened off-site systemd unit in `deploy/watchdog/lanlock-watchdog.service` and include `lanlock-watchdog` binary in multi-arch release tarballs in `.github/workflows/release.yml`
- [X] T024 [P] Write comprehensive operator guide covering off-site VPS hosting guidance, server pairing, heartbeat/silence timeout sizing, Cloudflare/webhook/RFC 2136 DNS & HTTPS beacon target setup, pre-trip alert webhooks, maintenance snooze, and latched-trip recovery in `docs/watchdog-dead-man-switch.md`, and update index in `docs/README.md`
- [X] T025 Run full validation gate (`cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `pre-commit run --all-files`, `cargo build --workspace --release`, and verify `lanlock-client` release footprint remains `<= 10 MiB`) per `specs/006-watchdog-dead-man-switch/quickstart.md`

---

## Dependencies & Execution Order

### Phase Dependencies

- **Phase 1 (Setup)**: Starts immediately (`T001` → `T002`, `T003` in parallel).
- **Phase 2 (Foundational)**: Depends on Phase 1 (`T004`, `T005`, `T006` in parallel). Blocks Phases 3–6.
- **Phase 3 (US1 — Authenticated Check-In Loop, P1 MVP)**: Depends on `T004`, `T006` (`T007` → `T008` → `T009`, `T010` → `T011`).
- **Phase 4 (US2 — Automated DNS & HTTPS Dead-Man Trip, P1)**: Depends on `T004`, `T005`, `T007` (`T012` → `T013` → `T014` → `T015`).
- **Phase 5 (US3 — Pre-Trip Alerts & Maintenance Snooze, P1)**: Depends on `T014` (`T016` → `T017` → `T018`).
- **Phase 6 (US4 — Authenticated Reset, CLI & Crash-Safe Persistence, P2)**: Depends on `T014`, `T017` (`T019`, `T020` → `T021` → `T022`).
- **Phase 7 (Polish, Packaging & Docs)**: Depends on Phases 3–6 (`T023`, `T024` in parallel → `T025`).

### Parallel Opportunities

```bash
# Phase 1 & 2 parallel core modules:
T002 (crates/lanlock-core/src/{appliance,audit,tokens}.rs)
T003 (crates/lanlock-watchdog/src/model.rs)
T005 (crates/lanlock-beacon/src/{admin,lib}.rs)
T006 (crates/lanlock-watchdog/src/protocol.rs)

# Phase 4 & 5 independent modules:
T012 (crates/lanlock-watchdog/src/rfc2136.rs)
T016 (crates/lanlock-watchdog/src/alerts.rs)

# Phase 7 packaging & documentation:
T023 (deploy/watchdog/lanlock-watchdog.service + .github/workflows/release.yml)
T024 (docs/watchdog-dead-man-switch.md + docs/README.md)
```

### Implementation Strategy

1. **MVP Slice (Phases 1–3)**: Delivers standalone `lanlock-watchdog` mutual challenge-response check-ins, LAN Lock server on-demand unlock verification + periodic heartbeat, fail-closed unreachable handling, and read-only Server Web UI telemetry.
2. **Dead-Man Automation (Phase 4)**: Adds Cloudflare, generic DNS webhook, pure-Rust RFC 2136 TSIG, off-site beacon `/v1/admin/deadman/set`, and HTTPS webhook actuators with independent persistent retry and non-destructive default lockdown.
3. **Operational Safety (Phases 5–6)**: Adds HTTPS pre-trip & delivery-failure alert webhooks, time-bounded maintenance windows, crash-safe restart latch persistence, independent admin API/CLI, and full admin reset recovery.
4. **Release & Docs (Phase 7)**: Delivers hardened off-site systemd packaging, release workflow artifacts, complete operator documentation (`FR-045`), and full workspace verification gate (`T025`).
