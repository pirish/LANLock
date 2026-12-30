# Implementation Plan: Cloudflare Workers Deployment for Off-Site Beacon & Verification Watchdog

**Branch**: `009-cloudflare-workers-deployment` | **Date**: 2026-12-29 | **Spec**: [spec.md](spec.md)
**Input**: Feature specification from `/specs/009-cloudflare-workers-deployment/spec.md`

## Summary

Deliver two standalone, independently deployable **Cloudflare Workers** targets—**`workers/beacon`** (Off-Site Beacon) and **`workers/watchdog`** (Verification Watchdog & Automated Dead-Man Switch)—powered by a shared pure-Rust WebAssembly engine compiled directly from the workspace's existing `lanlock-proto` and `lanlock-core` crates. Both Workers store all security-critical mutable state in **SQLite-backed Cloudflare Durable Objects (`new_sqlite_classes`)**—providing linearizable single-writer consistency on both Cloudflare Workers Free and Paid plans—and the Watchdog Worker drives pre-trip warnings, silence trips, maintenance expirations, and exponential-backoff HTTPS target retries via **Durable Object Alarms**. Native `lanlock-watchdog` HTTP/CLI tooling gains matching authenticated remote-admin CRUD endpoints (`/v1/admin/servers`, `/v1/admin/targets`, `/v1/admin/alerts`) and `--remote-url` subcommand support so operators manage Linux VPS and Cloudflare Workers Watchdogs with the exact same CLI. GitHub Actions CI verifies `wasm32-unknown-unknown` builds, full Rust tests, and local Wrangler/Miniflare smoke tests on every push/PR, while the Release workflow packages pre-compiled, ready-to-deploy Worker bundles alongside Linux/Docker/Helm artifacts.

## Technical Context

**Language/Version**: Rust 1.86+ (2021 edition, `wasm32-unknown-unknown` + native Linux) + minimal ES Module JavaScript (`workers/{beacon,watchdog}/src/index.mjs`) for Cloudflare Durable Objects runtime bindings (`ctx.storage.sql`, `ctx.storage.setAlarm`, `fetch`, `crypto.getRandomValues`).
**Primary Dependencies**:
- **Shared Rust Core (`lanlock-proto`, `lanlock-core` with `--no-default-features`, `lanlock-workers-core`)**: Pure safe Rust (`unsafe_code = "forbid"`) — `ed25519-dalek`, `x25519-dalek`, `chacha20poly1305`, `hkdf`, `sha2`, `ciborium`, `serde`, `serde_json`, `chrono` (no-clock), `ipnet`, `hex`, `base64`, `uuid`, `zeroize`.
- **WASM ABI Crate (`lanlock-workers-wasm`)**: Thin ~60-line C-ABI linear-memory bridge (`alloc`, `dealloc`, `beacon_dispatch`, `watchdog_dispatch`) + `getrandom` custom host import backed by WebCrypto `crypto.getRandomValues`. Zero external WASM build tools required (`cargo build --target wasm32-unknown-unknown --release` produces the `.wasm` directly).
- **Cloudflare Workers Runtime**: `cloudflare:workers` (`DurableObject`), `ctx.storage.sql` (`new_sqlite_classes`), `ctx.storage.setAlarm`, `wrangler` v3/v4 for local Miniflare smoke tests and operator deployment.
**Storage**: Strongly consistent SQLite-backed Cloudflare Durable Objects (`new_sqlite_classes`) inside each Worker (separate isolated DO namespaces: `LanLockBeaconDO` and `LanLockWatchdogDO`). Zero use of eventually consistent Workers KV for security-critical state.
**Testing**:
- Pure-Rust unit & end-to-end integration tests (`tests/integration_workers.rs`) exercising `BeaconEngine`, `WatchdogEngine`, unmodified `lanlock-client` split-secret unlock, unmodified `lanlock-server` Watchdog check-in, replay/panic-race consistency, alarm-driven silence trips & 5xx retry recovery, `DnsRfc2136` rejection, mandatory Bearer `/metrics`, and `lanlock-watchdog` CLI `--remote-url` CRUD.
- `wasm32-unknown-unknown` compilation check (`cargo build -p lanlock-workers-wasm --target wasm32-unknown-unknown --release`).
- Local Wrangler/Miniflare smoke test script (`workers/scripts/smoke-test-workers.mjs`) booting both `workers/beacon` and `workers/watchdog` with the compiled `.wasm` binary against real Miniflare SQLite Durable Objects & Alarms, executed in CI on every push/PR (`SC-033`).
**Target Platform**: Cloudflare Workers Free & Paid plans (`compatibility_date = "2025-01-01"`+, `new_sqlite_classes`), plus Linux CLI (`lanlock-watchdog --remote-url`).
**Project Type**: Multi-crate Rust workspace + two standalone Cloudflare Workers deployment packages + CI/Release automation + operator docs.
**Performance Goals**: `< 5 ms` CPU per Beacon handshake / Watchdog check-in (well inside Cloudflare Free-tier 10 ms CPU budget); `< 5 s` alarm trip accuracy (`SC-029`); 0 eventual-consistency replay/panic leaks (`SC-030`).
**Constraints**:
- `lanlock-proto`, `lanlock-core`, and `lanlock-workers-core` remain `unsafe_code = "forbid"`; minimal documented `unsafe` strictly isolated to the ~60-line linear-memory FFI shim in `lanlock-workers-wasm`.
- All secrets injected solely via Cloudflare Worker Secrets (`wrangler secret put`), never in `wrangler.toml`.
- Raw UDP/TCP port 53 (`DnsRfc2136`) explicitly rejected on Workers Watchdog with clear actionable error (`FR-067`).
- `/metrics` disabled by default on Workers and requires mandatory non-empty Bearer token secret whenever enabled (`FR-069`).
**Scale/Scope**: 2 standalone Workers (`workers/beacon`, `workers/watchdog`), 2 new workspace crates (`crates/lanlock-workers-core`, `crates/lanlock-workers-wasm`), `lanlock-core` `default = ["native"]` feature gating, `lanlock-watchdog` remote-admin CRUD API + CLI `--remote-url`, CI WASM + Miniflare job, Release bundle packaging, and operator guide (`docs/cloudflare-workers.md`).

## Constitution Check

*GATE: Must pass before Phase 0 research. Re-check after Phase 1 design.*

| Principle | Compliance Assessment | Status |
|-----------|-----------------------|--------|
| **Principle 1: Cryptographic Joint-Seizure Defense** | Cloudflare Workers hosts only the off-site remote share (Beacon) and independent dead-man monitor (Watchdog) outside the physical premises; neither Worker ever receives or holds the local server share or reconstructed LUKS key. Docs warn against single-account concentration and recommend `M`-of-`N` multi-provider quorums. | PASS |
| **Principle 2: Secure by Default & Fail-Closed Boot Safety** | All cryptographic identities, storage keys, admin tokens, and metrics Bearer tokens live exclusively in encrypted Worker Secrets; remote shares and actuator secrets remain ChaCha20-Poly1305 encrypted at rest inside Durable Object SQLite; `/metrics` is disabled by default and requires mandatory Bearer auth; Cloudflare unavailability fails clients closed safely to console passphrase. | PASS |
| **Principle 3: Tiered Duress Discipline** | Beacon and Watchdog Workers preserve non-destructive default lockdowns, strictly opt-in signed duress directives bound to single-use nonces, and explicit confirmation safeguards. | PASS |
| **Principle 4: Minimal, Constrained-Hardware-Ready Wire Protocol** | 100% unmodified v1 Beacon (`BEACON_HELLO`/`BEACON_SHARE_REQUEST`) and Watchdog (`challenge`/`verify`) wire protocols; zero changes required on clients, Pi Zero servers, or ESP32 companions. | PASS |
| **Principle 5: Minimal Early-Boot Footprint & Distro-Agnostic Core** | Feature-gating `lanlock-core` (`default = ["native"]`) actually improves modularity while adding zero bytes or dependencies to `lanlock-client` / initramfs binaries. | PASS |
| **Principle 6: Mandatory Recoverability & Break-Glass** | Break-glass offline recovery remains unaffected; Beacon/Watchdog audit logs remain hash-chained and exportable via authenticated admin API. | PASS |
| **Principle 7: Spec-Driven Boundaries & Verification Gates** | Automated pure-Rust E2E tests, `wasm32` compilation checks, and real Wrangler/Miniflare Durable Object + Alarm smoke tests run in CI on every push and PR. | PASS |
| **Principle 8: Documentation Required** | Dedicated operator guide (`docs/cloudflare-workers.md`) covering deployment, secret provisioning, Free vs. Paid tier sizing, single-account threat model, `DnsRfc2136` exclusion, and Prometheus scraping, cross-linked from `README.md` and `docs/README.md`. | PASS |

**Post-Design Re-Check**: All 8 principles remain satisfied after Phase 1 data-model and contract design. No Constitution exemptions required.

## Project Structure

### Documentation (this feature)

```text
specs/009-cloudflare-workers-deployment/
├── plan.md                                 # This file
├── research.md                             # Phase 0 architectural & WASM/DO decisions
├── data-model.md                           # Phase 1 Durable Object SQLite schemas & WASM envelope
├── quickstart.md                           # Phase 1 end-to-end validation & deployment guide
├── contracts/
│   └── workers-api-and-deployment.md       # Phase 1 endpoints, CLI --remote-url, wrangler & secrets contracts
└── checklists/
    └── requirements.md                     # Spec quality validation checklist
```

### Source Code & Deployment Packaging (repository root)

```text
Cargo.toml                                  # Add lanlock-workers-core (and exclude/include lanlock-workers-wasm cleanly)

crates/
├── lanlock-proto/src/
│   └── handshake.rs                        # Gate std::time::Instant ChallengeCache under #[cfg(not(target_arch = "wasm32"))]
├── lanlock-core/
│   ├── Cargo.toml                          # Add `default = ["native"]` feature gating rusqlite/reqwest/tokio
│   └── src/
│       ├── lib.rs                          # Gate native-only modules (appliance, collectors, config, keyprotect, luks)
│       ├── audit.rs                        # Add deterministic `AuditEvent::new_at(...)`; gate JsonlFileAuditSink
│       ├── metrics.rs                      # Gate `unix_now_seconds`/`from_cli_args` file IO under native/non-wasm32
│       ├── ratelimit.rs                    # Keep pure-Rust strike/cooldown helpers wasm32-compatible; gate Instant limiter
│       ├── store.rs                        # Keep AEAD share crypto, active_panic_for_client, BeaconStore trait wasm32-ready; gate Sqlite*
│       └── tokens.rs                       # Gate Instant-backed in-memory EnrollmentTokenStore under non-wasm32
├── lanlock-workers-core/                   # Pure-Rust (`unsafe_code = "forbid"`), wasm32 + native testable!
│   ├── Cargo.toml
│   └── src/
│       ├── lib.rs                          # Shared HTTP envelope types, edge IP/ASN extraction, SHA-256 constant-time admin auth
│       ├── beacon.rs                       # BeaconEngine (100% v1 protocol, durable scoped tokens, audit chain, /livez, /readyz, /metrics)
│       ├── watchdog.rs                     # WatchdogEngine (check-in, remote CRUD, DnsRfc2136 rejection, alarm planner, HTTP actuators/alerts, /metrics)
│       └── state.rs                        # Serializable state snapshots & SQLite Durable Object persistence bridge types
├── lanlock-workers-wasm/                   # Thin wasm32-unknown-unknown cdylib wrapping lanlock-workers-core
│   ├── Cargo.toml                          # `crate-type = ["cdylib"]`, custom getrandom host import
│   └── src/lib.rs                          # ~60-line linear-memory FFI (`alloc`, `dealloc`, `beacon_dispatch`, `watchdog_dispatch`)
└── lanlock-watchdog/src/
    ├── http.rs                             # Add remote-admin CRUD endpoints: /v1/admin/{servers,targets,alerts}
    └── main.rs                             # Add `--remote-url` + `--admin-token-env` to `server`, `target`, `alert` CLI subcommands

workers/
├── beacon/
│   ├── wrangler.toml                       # Standalone Beacon Worker manifest (`new_sqlite_classes = ["LanLockBeaconDO"]`)
│   ├── package.json                        # Dev dependency on wrangler for local dev/test
│   └── src/
│       ├── index.mjs                       # Edge router (CF-Connecting-IP + request.cf.asn) + LanLockBeaconDO (SQLite + WASM)
│       └── wasm-bridge.mjs                 # Zero-dep WebAssembly.Instance wrapper with crypto.getRandomValues
├── watchdog/
│   ├── wrangler.toml                       # Standalone Watchdog Worker manifest (`new_sqlite_classes = ["LanLockWatchdogDO"]`)
│   ├── package.json                        # Dev dependency on wrangler for local dev/test
│   └── src/
│       ├── index.mjs                       # Edge router + LanLockWatchdogDO (SQLite + Alarms + outbound fetch + WASM)
│       └── wasm-bridge.mjs                 # Zero-dep WebAssembly.Instance wrapper with crypto.getRandomValues
└── scripts/
    ├── build-workers.sh                    # Compiles lanlock-workers-wasm (`wasm32-unknown-unknown`) & copies `.wasm` into both Workers
    └── smoke-test-workers.mjs              # Local Wrangler/Miniflare smoke test exercising both Workers end-to-end (used in CI)

tests/
└── integration_workers.rs                  # Full Rust E2E tests (unmodified client/server vs BeaconEngine/WatchdogEngine, CLI --remote-url)

docs/
├── cloudflare-workers.md                   # Complete Cloudflare Workers operator, cost, secret & threat-model guide
├── README.md                               # Cross-link docs/cloudflare-workers.md & spec 009
└── README.md (repo root)                   # Cross-link docs/cloudflare-workers.md & spec 009

.github/workflows/
├── ci.yml                                  # Add `test-cloudflare-workers` job (wasm32 build + Wrangler/Miniflare smoke tests)
└── release.yml                             # Add `build-cloudflare-workers` job attaching pre-built Worker bundles to GitHub Release
```

**Structure Decision**: Separating `lanlock-workers-core` (100% safe Rust, testable natively via `cargo test` AND compiled into WASM) from `lanlock-workers-wasm` (thin ~60-line C-ABI WASM export) and thin ES Module Durable Object shells (`workers/beacon`, `workers/watchdog`) avoids fragile `worker-build`/`wasm-bindgen-cli` toolchains, unlocks native Cloudflare `ctx.storage.sql` (`new_sqlite_classes`) on Free & Paid plans, keeps 99.9% of code under `unsafe_code = "forbid"`, and guarantees zero protocol duplication with Linux services.

## Complexity Tracking

| Item | Why Needed | Simpler Alternative Rejected Because |
|------|------------|--------------------------------------|
| Dedicated `lanlock-workers-wasm` crate with ~60-line C-ABI FFI shim (`unsafe_code = "warn"` with `// SAFETY:` proofs) | Exports linear-memory byte buffers and `register_custom_getrandom!` so `cargo build --target wasm32-unknown-unknown --release` produces a standalone `.wasm` directly without external `worker-build`/`wasm-bindgen-cli` tools. | `workers-rs` (`worker` crate) still relies on `unsafe` inside `wasm-bindgen` macros, requires installing `worker-build`, breaks frequently across Rust releases, and lags Cloudflare's native JS `ctx.storage.sql` Durable Object API. |
