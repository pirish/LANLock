# Tasks: Cloudflare Workers Deployment for Off-Site Beacon & Verification Watchdog

**Input**: Design documents from `/specs/009-cloudflare-workers-deployment/`
**Prerequisites**: [plan.md](plan.md), [spec.md](spec.md), [research.md](research.md), [data-model.md](data-model.md), [contracts/workers-api-and-deployment.md](contracts/workers-api-and-deployment.md), [quickstart.md](quickstart.md)

**Tests**: Automated unit, cross-protocol Rust integration, `wasm32-unknown-unknown` build, and local Wrangler/Miniflare smoke tests are explicitly required by `spec.md` (`SC-028`–`SC-033`) and Constitution Principle 7.

**Organization**: Tasks are grouped by user story so each serverless target and verification tier can be built and validated cleanly.

## Format: `[ID] [P?] [Story] Description`

- **[P]**: Can run in parallel (different files, no dependencies on incomplete tasks)
- **[Story]**: User story label (`[US1]`, `[US2]`, `[US3]`, `[US4]`) for user story phases only
- Exact repository-relative file paths are included in every task description

---

## Phase 1: Setup (Shared Infrastructure)

**Purpose**: Create crate and Worker directory scaffolds, register workspace members, and configure ignore rules

- [X] T001 Create directory scaffolds `crates/lanlock-workers-core/src/`, `crates/lanlock-workers-wasm/src/`, `workers/beacon/src/`, `workers/watchdog/src/`, and `workers/scripts/`, and update `.gitignore` to ignore `workers/*/node_modules/`, `workers/*/.wrangler/`, and compiled `workers/*/src/lanlock_workers_wasm.wasm`
- [X] T002 Register `crates/lanlock-workers-core` in workspace `members`, `[workspace.dependencies]`, and root `[dev-dependencies]` and add `crates/lanlock-workers-wasm` to workspace `exclude` in `Cargo.toml`
- [X] T003 Create `crates/lanlock-workers-core/Cargo.toml` (inheriting workspace `unsafe_code = "forbid"`, depending on `lanlock-proto` and `lanlock-core` with `default-features = false`) and `crates/lanlock-workers-wasm/Cargo.toml` (`crate-type = ["cdylib"]`, `getrandom` `custom` feature on `wasm32`)

---

## Phase 2: Foundational (Blocking Prerequisites)

**Purpose**: Make `lanlock-proto` and `lanlock-core` cleanly `wasm32-unknown-unknown` compatible, build the shared dispatch envelope, and create the zero-tooling WASM ABI bridge

**⚠️ CRITICAL**: No user story implementation can begin until this phase is complete

- [X] T004 Gate `std::time::Instant`-backed `ChallengeCache` under `#[cfg(not(target_arch = "wasm32"))]` in `crates/lanlock-proto/src/handshake.rs` so `lanlock-proto` compiles cleanly to `wasm32-unknown-unknown`
- [X] T005 Add `[features] default = ["native"]` gating optional `rusqlite`, `reqwest`, and `tokio` in `crates/lanlock-core/Cargo.toml`, gate native-only modules/items in `crates/lanlock-core/src/{lib.rs,audit.rs,metrics.rs,ratelimit.rs,store.rs,tokens.rs}`, and add deterministic `AuditEvent::new_at(...)` so `lanlock-core --no-default-features` compiles cleanly to `wasm32-unknown-unknown` (`FR-070`)
- [X] T006 Implement shared WASM dispatch envelopes (`WorkerDispatchInput`, `WorkerDispatchOutput`, `HttpRequestInput`, `HttpResponseOutput`, `OutboundHttpRequest`, `OutboundHttpResult`), constant-time SHA-256 token helpers, and serializable Beacon/Watchdog Durable Object state structs in `crates/lanlock-workers-core/src/state.rs` and `crates/lanlock-workers-core/src/lib.rs`
- [X] T007 Implement the minimal linear-memory WebAssembly FFI shim (`alloc`, `dealloc`, `beacon_dispatch`, `watchdog_dispatch`) and `register_custom_getrandom!` host import (`env.fill_random`) in `crates/lanlock-workers-wasm/src/lib.rs`
- [X] T008 [P] Create reusable WebAssembly loader (`env.fill_random` backed by `crypto.getRandomValues`) in `workers/beacon/src/wasm-bridge.mjs` and `workers/watchdog/src/wasm-bridge.mjs`
- [X] T009 [P] Create WASM build and staging script `workers/scripts/build-workers.sh` compiling `crates/lanlock-workers-wasm` for `wasm32-unknown-unknown --release` and copying `lanlock_workers_wasm.wasm` into both `workers/beacon/src/` and `workers/watchdog/src/`

**Checkpoint**: Shared Rust core compiles natively and for `wasm32-unknown-unknown` with zero external WASM build tools — Beacon and Watchdog Workers can now be implemented in parallel.

---

## Phase 3: User Story 1 - Serverless Off-Site Beacon on Cloudflare Workers (Priority: P1) 🎯 MVP

**Goal**: Deliver a standalone, independently deployable Cloudflare Workers Off-Site Beacon backed by a SQLite Durable Object (`new_sqlite_classes`) with 100% v1 wire-protocol compatibility, live edge IP/BGP ASN receipts, master + durable scoped token auth, hash-chained audit logging, `/livez`/`/readyz`, and mandatory-Bearer `/metrics`.

**Independent Test**: Run `BeaconEngine` directly in Rust against unmodified `lanlock-client` and run `workers/beacon` in local Miniflare; verify split-secret unlock, edge ASN denial, replay rejection, instant panic lockdown, durable scoped tokens, and Bearer-protected `/metrics`.

### Implementation for User Story 1

- [X] T010 [US1] Implement `BeaconEngine` in `crates/lanlock-workers-core/src/beacon.rs` covering 100% of v1 `/v1/beacon/exchange` (CBOR/X25519/Ed25519/AEAD, edge IP & live BGP ASN receipts, strikes/cooldown, panic & dead-man lockdown, opt-in signed duress directives), master admin secret + durable SHA-256-hashed scoped tokens (`/v1/admin/tokens` CRUD + `/v1/admin/{identity,enroll,rotate,revoke,panic/*,deadman/*,clients/reauthorize,policy/duress,audit/export}`), `/livez`, `/readyz`, and mandatory-Bearer `/metrics` (`FR-062`, `FR-063`, `FR-068`, `FR-069`)
- [X] T011 [US1] Wire `beacon_dispatch` entry point in `crates/lanlock-workers-core/src/lib.rs` and `crates/lanlock-workers-wasm/src/lib.rs`
- [X] T012 [US1] Implement Cloudflare Worker edge router (`CF-Connecting-IP`, `request.cf.asn`, opt-in `ALLOW_TEST_EDGE_HEADERS` test override) and `LanLockBeaconDO` SQLite-backed Durable Object (`beacon_core` + `beacon_audits` transactional tables) in `workers/beacon/src/index.mjs`
- [X] T013 [P] [US1] Create standalone Beacon deployment manifest `workers/beacon/wrangler.toml` (`new_sqlite_classes = ["LanLockBeaconDO"]`, `METRICS_ENABLED = "false"`, zero inline secrets) and `workers/beacon/package.json`

**Checkpoint**: Standalone Cloudflare Workers Off-Site Beacon is fully functional, strongly consistent, and wire-compatible with unmodified LAN Lock clients.

---

## Phase 4: User Story 2 - Serverless Verification Watchdog & Remote CLI Parity (Priority: P1)

**Goal**: Deliver a standalone, independently deployable Cloudflare Workers Verification Watchdog backed by a SQLite Durable Object + Durable Object Alarms (`new_sqlite_classes`) supporting all HTTPS dead-man actuators and alert webhooks, explicit `DnsRfc2136` rejection, and unified remote-admin CRUD endpoints + `--remote-url` CLI parity in `lanlock-watchdog`.

**Independent Test**: Pair `WatchdogEngine` / `workers/watchdog` with `lanlock-server` and mock HTTPS dead-man + alert webhooks; exercise valid/replayed check-ins, remote CRUD via `lanlock-watchdog --remote-url`, `DnsRfc2136` rejection, alarm-driven warning -> latched `TRIPPED` lockdown -> 5xx retry recovery, maintenance window auto-rearm, and authenticated reset.

### Implementation for User Story 2

- [X] T014 [US2] Implement `WatchdogEngine` in `crates/lanlock-workers-core/src/watchdog.rs` covering `/v1/watchdog/{challenge,verify}` (edge IP/ASN allowlists, single-use replay rejection, latched `TRIPPED` enforcement), authenticated remote-admin CRUD (`/v1/admin/{status,servers,targets,alerts,maintenance/start,maintenance/cancel,reset,audit/export}`), explicit `400 Bad Request` (`unsupported_target_kind`) rejection of `DnsRfc2136`, durable alarm deadline planner (`tick_alarm` & `apply_delivery_results`), HTTPS actuator/alert request builders (`DnsCloudflare`, `DnsWebhook`, `HttpsBeacon`, `HttpsWebhook`, all 4 alert formats), `/livez`, `/readyz`, and mandatory-Bearer `/metrics` (`FR-064`–`FR-069`)
- [X] T015 [US2] Wire `watchdog_dispatch` entry point in `crates/lanlock-workers-core/src/lib.rs` and `crates/lanlock-workers-wasm/src/lib.rs`
- [X] T016 [US2] Implement Cloudflare Worker edge router and `LanLockWatchdogDO` SQLite-backed Durable Object (`watchdog_core` + `watchdog_audits` tables, `ctx.storage.setAlarm`, shared outbound HTTPS `fetch()` + `delivery_results` loop executed on both HTTP dispatches such as `POST /v1/admin/reset` and `alarm()` ticks) in `workers/watchdog/src/index.mjs`
- [X] T017 [P] [US2] Create standalone Watchdog deployment manifest `workers/watchdog/wrangler.toml` (`new_sqlite_classes = ["LanLockWatchdogDO"]`, `METRICS_ENABLED = "false"`, zero inline secrets) and `workers/watchdog/package.json`
- [X] T018 [P] [US2] Add authenticated remote-admin CRUD endpoints (`GET/POST /v1/admin/servers`, `DELETE /v1/admin/servers/:server_id`, `GET/POST /v1/admin/targets`, `DELETE /v1/admin/targets/:target_id`, `GET/POST /v1/admin/alerts`, `DELETE /v1/admin/alerts/:alert_id`) to native `crates/lanlock-watchdog/src/http.rs`
- [X] T019 [US2] Add `--remote-url` and `--admin-token-env` remote management support to `server`, `target`, and `alert` subcommands in `crates/lanlock-watchdog/src/main.rs` (`FR-064`)

**Checkpoint**: Both standalone Cloudflare Workers (`beacon` and `watchdog`) and unified `lanlock-watchdog --remote-url` CLI management are complete.

---

## Phase 5: User Story 3 - Security, Consistency, Monitoring & Miniflare Verification (Priority: P1)

**Goal**: Prove end-to-end compliance with wire-protocol parity, strong consistency, durable alarm tripping & retry recovery, `DnsRfc2136` rejection, mandatory Bearer `/metrics`, zero secret leakage, and real local Wrangler/Miniflare Durable Object execution (`SC-028`–`SC-033`).

**Independent Test**: Run `cargo test --test integration_workers` and `node workers/scripts/smoke-test-workers.mjs` verifying all security, protocol, alarm, and monitoring criteria.

### Tests & Verification for User Story 3

- [X] T020 [US3] Write pure-Rust end-to-end integration tests in `tests/integration_workers.rs` proving unmodified `lanlock-client` completes split-secret unlock against `BeaconEngine` with edge IP/ASN receipts, foreign-ASN joint-seizure denial, single-use replay rejection, instant panic lockdown, opt-in signed duress, and durable scoped token least-privilege enforcement (`SC-028`, `SC-030`)
- [X] T021 [US3] Add integration tests in `tests/integration_workers.rs` proving `WatchdogEngine` paired with `lanlock-server` check-ins, alarm-driven pre-trip warnings, latched `TRIPPED` state across simulated idle eviction, exponential-backoff retry recovery from 5xx target failures, maintenance auto-rearm, `DnsRfc2136` rejection, authenticated reset, and native `lanlock-watchdog` remote CRUD API parity (`SC-029`, `SC-031`)
- [X] T022 [US3] Add integration tests in `tests/integration_workers.rs` proving default disabled `/metrics` (`404`), fail-closed misconfigured `METRICS_ENABLED=true` without token (`503`), mandatory Bearer auth enforcement (`401` on missing/wrong token, `200` valid Prometheus 0.0.4 output matching `008` catalog), `/livez` + `/readyz` probes, and exhaustive zero-secret leakage checks across both Workers (`SC-032`)
- [X] T023 [US3] Create local Wrangler/Miniflare smoke test harness `workers/scripts/smoke-test-workers.mjs` running both compiled WASM Workers against real SQLite Durable Objects and Alarms (verifying `/livez`, `/readyz`, mandatory Bearer `/metrics`, Beacon identity/scoped token/panic/audit flows, and Watchdog server/target registration, `DnsRfc2136` rejection, check-in, and alarm trip) (`SC-033`)

**Checkpoint**: All protocol, consistency, alarm, monitoring, and Miniflare smoke tests pass (`SC-028`–`SC-033`).

---

## Phase 6: User Story 4 - CI, Release Packaging & Operator Documentation (Priority: P2)

**Goal**: Automate `wasm32` build + Miniflare smoke tests in CI, package ready-to-deploy pre-built Worker bundles in GitHub Releases, and ship comprehensive Cloudflare Workers operator and threat-model documentation.

**Independent Test**: Validate CI/Release workflow YAML syntax, test release bundle packaging locally, and review documentation completeness against `FR-071` and Constitution Principle 8.

### Implementation for User Story 4

- [X] T024 [P] [US4] Write comprehensive operator guide in `docs/cloudflare-workers.md` covering build/deploy walkthrough, secret provisioning, Free vs. Paid tier sizing (`new_sqlite_classes`), single-account threat-model trade-offs & `M`-of-`N` multi-provider beacon quorum recommendations, `DnsRfc2136` exclusion & HTTPS DNS alternatives, `lanlock-watchdog --remote-url` CLI usage, and mandatory Bearer `/metrics` scraping, and add cross-links in `README.md` and `docs/README.md` (`FR-071`, Constitution Principle 8)
- [X] T025 [P] [US4] Extend `.github/workflows/ci.yml` with a `test-cloudflare-workers` job (installing `wasm32-unknown-unknown`, verifying `lanlock-core --no-default-features`, compiling `lanlock-workers-wasm`, and running `workers/scripts/smoke-test-workers.mjs`) and add `workers/scripts/build-workers.sh` to ShellCheck & `bash -n` checks (`SC-033`)
- [X] T026 [P] [US4] Extend `.github/workflows/release.yml` with a `build-cloudflare-workers` job compiling `lanlock-workers-wasm`, packaging `lanlock-cloudflare-workers-${REL_TAG}.tar.gz` (including pre-compiled `.wasm`, `wrangler.toml`, `index.mjs`, `wasm-bridge.mjs`, and docs), uploading it under artifact name `artifacts-cloudflare-workers` (matching `pattern: artifacts-*`), and adding `build-cloudflare-workers` to `publish.needs` (`FR-071`, `SC-033`)

**Checkpoint**: CI, Release automation, and operator documentation are complete and validated.

---

## Phase 7: Polish & Cross-Cutting Concerns

**Purpose**: Final formatting, static analysis, full workspace tests, real WASM build + Miniflare smoke validation, and pre-commit hygiene

- [X] T027 Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` across the repository
- [X] T028 Run `cargo check -p lanlock-core --no-default-features --target wasm32-unknown-unknown`, `cargo clippy --manifest-path crates/lanlock-workers-wasm/Cargo.toml --target wasm32-unknown-unknown -- -D warnings`, `./workers/scripts/build-workers.sh`, and `node workers/scripts/smoke-test-workers.mjs` (verifying real Wrangler/Miniflare SQLite Durable Objects & Alarms)
- [X] T029 Run `pre-commit run` across all added/modified files and verify `specs/009-cloudflare-workers-deployment/quickstart.md` scenarios end-to-end

---

## Dependencies & Execution Order

### Phase Dependencies

- **Phase 1 (Setup)**: Starts immediately (`T001`–`T003`)
- **Phase 2 (Foundational)**: Depends on Phase 1 — BLOCKS all user stories (`T004`–`T009`)
- **Phase 3 (US1 — Beacon Worker)** and **Phase 4 (US2 — Watchdog Worker + CLI)**: Both depend only on Phase 2 and can proceed in parallel
- **Phase 5 (US3 — E2E & Miniflare Verification)**: Depends on Phases 3 and 4 (`T020`–`T023`)
- **Phase 6 (US4 — Docs, CI & Release)**: Depends on Phases 3–5 (`T024`–`T026`, all parallelizable)
- **Phase 7 (Polish)**: Depends on Phase 6 (`T027`–`T029`)

### Parallel Opportunities

- **Phase 2**: `T008` (`wasm-bridge.mjs`) and `T009` (`build-workers.sh`) can run in parallel alongside `T006`–`T007`.
- **Phases 3 & 4**: Beacon Worker (`T010`–`T013`), Watchdog Worker (`T014`–`T017`), and native Watchdog remote CRUD (`T018`–`T019`) touch independent files and can proceed in parallel once Phase 2 finishes.
- **Phase 6**: Operator documentation (`T024`), CI workflow (`T025`), and Release workflow (`T026`) touch independent files and run in parallel.

### Parallel Example: Phases 3 & 4

```text
# Implement Beacon and Watchdog engines and manifests concurrently after Phase 2:
T010 [US1] Implement BeaconEngine in crates/lanlock-workers-core/src/beacon.rs
T014 [US2] Implement WatchdogEngine in crates/lanlock-workers-core/src/watchdog.rs
T018 [P] [US2] Add remote-admin CRUD endpoints in crates/lanlock-watchdog/src/http.rs
```

---

## Implementation Strategy

### MVP First (User Story 1 — Beacon Worker)
1. Complete Phase 1 (Setup) + Phase 2 (Foundational `wasm32` core & ABI bridge).
2. Complete Phase 3 (US1 — Cloudflare Workers Off-Site Beacon).
3. Validate unmodified `lanlock-client` unlocks against `BeaconEngine` and `workers/beacon` independently.

### Full Incremental Delivery
1. Phases 1–2 → `wasm32`-compatible `lanlock-proto` + `lanlock-core` + `lanlock-workers-core` + zero-tooling `lanlock-workers-wasm`.
2. Phase 3 (US1) → Standalone Cloudflare Workers Off-Site Beacon (MVP).
3. Phase 4 (US2) → Standalone Cloudflare Workers Verification Watchdog + native `lanlock-watchdog --remote-url` CRUD parity.
4. Phase 5 (US3) → Full cross-protocol Rust E2E suite (`tests/integration_workers.rs`) + real local Wrangler/Miniflare smoke tests.
5. Phase 6 (US4) → CI WASM + Miniflare job, Release bundle archive, and comprehensive operator + threat-model docs.
6. Phase 7 → Full `fmt`, `clippy`, `cargo test`, `build-workers.sh`, Miniflare smoke tests, and `pre-commit` verification.
