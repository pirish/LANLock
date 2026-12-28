# Implementation Plan: Lock-Server Verification Watchdog & Automated Dead-Man Switch

**Branch**: `006-watchdog-dead-man-switch` | **Date**: 2026-12-28 | **Spec**: [spec.md](spec.md)

**Input**: Feature specification from `/specs/006-watchdog-dead-man-switch/spec.md`

## Summary

Deliver the standalone **LAN Lock Watchdog & Automated Dead-Man Switch** (`crates/lanlock-watchdog`, binary `lanlock-watchdog`) plus seamless LAN Lock server and off-site beacon integration. The Watchdog monitors one or more paired LAN Lock servers via a replay-proof Ed25519 challenge-response verification protocol (queried both during client unlock verification and on a periodic server heartbeat), tracks silence monotonically with crash-safe SQLite WAL checkpoints, emits pre-trip HTTPS alert webhooks, supports authenticated time-bounded maintenance windows, and—upon silence expiration—latches permanently `TRIPPED` and independently updates all configured DNS (`Cloudflare`, `DnsWebhook`, pure-Rust `RFC 2136 TSIG`) and HTTPS (`lanlock-beacon /v1/admin/deadman/set`, generic webhook) dead-man targets with persistent retry and read-back verification. Default timeout trips enforce strictly non-destructive lockdown (`DeadManState::Lockdown`, zero LUKS destruction), and recovery requires independent Watchdog administrator authentication via local CLI or optional TLS remote admin API.

## Technical Context

**Language/Version**: Rust 1.86+ (workspace `edition = "2021"`, `unsafe_code = "forbid"`).

**Primary Dependencies**: Zero new external Cargo crates! Reuses existing workspace crates: `axum`, `axum-server` (rustls TLS), `reqwest` (rustls), `rusqlite` (bundled SQLite WAL), `ed25519-dalek`, `chacha20poly1305`, `argon2`, `hmac`, `sha2`, `base64`, `hex`, `ipnet`, `clap`, `tokio`, `chrono`, `uuid`, `zeroize`, `rcgen`, `thiserror`, `tracing`.

**Storage**: Standalone crash-safe SQLite (`WAL`, `synchronous = FULL`, `0600`) for `lanlock-watchdog` storing `watchdog_meta`, `monitored_servers`, `deadman_targets` (credentials encrypted at rest via ChaCha20-Poly1305), `target_deliveries`, `alert_webhooks`, and Ed25519-signed SHA-256 hash-chained `audit_events`. LAN Lock server extends existing `ApplianceMetaRecord` with optional `#[serde(default)] watchdog: Option<WatchdogPairingConfig>` (100% backward compatible).

**Testing**: `cargo test --workspace` including new `tests/integration_watchdog.rs` (testing full server + beacon + watchdog + Cloudflare mock + DNS webhook mock + live UDP/TCP RFC 2136 TSIG mock server + alert webhooks + crash/restart latch persistence + admin reset + Web UI read-only visibility) plus unit tests in `lanlock-watchdog` (`rfc2136`, `store`, `engine`, `actuators`), `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, and `pre-commit run --all-files`.

**Target Platform**: Linux x86_64 & ARM64/ARMv6 (off-site VPS or secondary site for `lanlock-watchdog`; Raspberry Pi Zero for `lanlock-server`).

**Project Type**: Standalone Rust daemon & CLI crate (`crates/lanlock-watchdog`) integrated cleanly into existing `lanlock-core`, `lanlock-server`, and `lanlock-beacon` crates.

**Performance Goals**: On-demand Watchdog verification during client unlock adds `< 1 second` latency under nominal conditions (`SC-018`); silence timeout trips within `< 5 seconds` of expiry (`SC-015`, 1s monotonic tick loop); idle Watchdog RAM `< 40 MiB`.

**Constraints**: Zero new Cargo crates; zero changes to `:7443` `CORE_UNLOCK_V1` wire protocol or `lanlock-client` binary footprint; strictly non-destructive default lockdown on silence timeout (`FR-042`); independent Watchdog admin auth isolated from paired server keys (`FR-041`, `FR-044`); `#![forbid(unsafe_code)]`.

**Scale/Scope**: Single Watchdog instance monitoring `1..N` independent LAN Lock servers; `1..M` independent DNS & HTTPS dead-man targets per server; `>= 60s` production silence floor (`>= 1s` test-mode override).

## Constitution Check

*GATE: Evaluated before Phase 0 and re-verified after Phase 1 design.*

| Principle | Compliance Status | Verification Notes |
|-----------|-------------------|--------------------|
| **Principle 1: Cryptographic Joint-Seizure Defense** | PASS | Watchdog never holds any LUKS key or secret share; strengthens seizure defense by automatically locking down off-site beacons and signed DNS/HTTPS canaries on prolonged silence. |
| **Principle 2: Secure by Default & Fail-Closed Boot Safety** | PASS | Mutual Ed25519 + single-use nonce authentication; fail-closed (`SOFT_FAIL`) default when Watchdog is unreachable; Watchdog target credentials encrypted at rest (`0600`); zero default credentials. |
| **Principle 3: Tiered Duress Discipline** | PASS | Silence timeout trips default strictly to non-destructive `DeadManState::Lockdown` (beacon share denial + console fallback, zero LUKS wipe); destructive escalation requires explicit opt-in on BOTH Watchdog target/server config AND client policy (`FR-042`). |
| **Principle 4: Minimal, Constrained-Hardware Wire Protocol** | PASS | `:7443` `CORE_UNLOCK_V1` client-to-server wire protocol is 100% untouched. |
| **Principle 5: Minimal Early-Boot Footprint & Distro-Agnostic Core** | PASS | `lanlock-client` receives zero code or dependency changes; binary size remains unchanged (`10 MiB`). |
| **Principle 6: Mandatory Recoverability & Break-Glass** | PASS | Default non-destructive lockdown preserves manual LUKS console recovery; explicit authenticated admin reset restores DNS/HTTPS targets to `ACTIVE` cleanly (`FR-041`). |
| **Principle 7: Spec-Driven Boundaries & Verification Gates** | PASS | `spec.md` remains technology-agnostic; `plan.md`/`contracts/` define wire/actuator details; comprehensive unit + integration tests cover all 4 user stories and `SC-015`–`SC-018`. |
| **Principle 8: Documentation Required** | PASS | Dedicated guide `docs/watchdog-dead-man-switch.md`, systemd service `deploy/watchdog/lanlock-watchdog.service`, and `docs/README.md` update included (`FR-045`). |

## Project Structure

### Documentation (this feature)

```text
specs/006-watchdog-dead-man-switch/
├── plan.md                                              # This file
├── research.md                                          # Phase 0 architecture decisions
├── data-model.md                                        # Phase 1 entities & state machine
├── quickstart.md                                        # Phase 1 validation guide
├── contracts/
│   ├── watchdog-verification-and-admin-api.md           # Check-in protocol, beacon dead-man & admin APIs
│   └── deadman-actuators-and-alerts.md                  # Cloudflare, Webhook, RFC 2136 TSIG & alerts
├── checklists/
│   └── requirements.md                                  # Spec quality checklist (16/16 PASS)
└── tasks.md                                             # Phase 2 (/speckit-tasks)
```

### Source Code (repository root)

```text
Cargo.toml                                               # Add crates/lanlock-watchdog workspace member

crates/
├── lanlock-core/src/
│   ├── appliance.rs                                     # Add WatchdogPairingConfig & WatchdogStatusSnapshot (optional #[serde(default)])
│   ├── audit.rs                                         # Add AuditComponent::Watchdog & Watchdog audit outcomes
│   └── tokens.rs                                        # Add TokenScope::DeadmanAdmin for scoped beacon dead-man updates
├── lanlock-beacon/src/
│   ├── admin.rs                                         # POST /v1/admin/deadman/set & GET /v1/admin/deadman/status
│   └── lib.rs                                           # Wire /v1/admin/deadman/{set,status} routes
├── lanlock-server/src/
│   ├── watchdog_client.rs                               # NEW: Challenge/verify client, heartbeat loop, fail-closed + optional grace cache
│   ├── lib.rs                                           # Attach optional WatchdogClientState to ServerRuntimeState
│   ├── session.rs                                       # On-demand Watchdog verification during unlock evaluation (< 1s)
│   ├── webui.rs                                         # Read-only Watchdog status card on `/` & CSRF-protected `/settings/watchdog` pairing config (FR-044; zero reset/snooze controls!)
│   └── main.rs                                          # Start periodic Watchdog heartbeat loop when paired (plus optional `--watchdog-*` runtime overrides)
└── lanlock-watchdog/                                    # NEW standalone crate (binary: lanlock-watchdog)
    ├── Cargo.toml
    └── src/
        ├── lib.rs                                       # Runtime state, `AsnResolver` / `TableAsnResolver`, builders, server spawners
        ├── model.rs                                     # State machine, MonitoredServer, DeadManTarget, Delivery, Maintenance, Alerts
        ├── store.rs                                     # Crash-safe SQLite WAL + InMemory stores, ChaCha20-Poly1305 secret-at-rest
        ├── rfc2136.rs                                   # Pure-Rust RFC 2136 DNS UPDATE + HMAC-SHA256 TSIG + TXT QUERY read-back
        ├── actuators.rs                                 # Cloudflare, DNS Webhook, RFC 2136, HTTPS Beacon, HTTPS Webhook + read-back
        ├── alerts.rs                                    # HTTPS pre-trip & delivery-failure notifiers (generic, ntfy, Gotify, Slack/Discord)
        ├── protocol.rs                                  # Mutual challenge/nonce Ed25519 check-in & signed response codec
        ├── engine.rs                                    # Monotonic 1s tick loop, checkpoint persistence, latched trip, retries, admin ops
        ├── http.rs                                      # Axum verification router + independent-auth optional admin router
        └── main.rs                                      # Standalone CLI (init, server, target, alert, run, status, maintenance, reset)

deploy/watchdog/
└── lanlock-watchdog.service                             # Hardened systemd unit for off-site VPS hosting

docs/
├── README.md                                            # Updated documentation index
└── watchdog-dead-man-switch.md                          # NEW: Complete Watchdog deployment, actuator & recovery guide

.github/workflows/
└── release.yml                                          # Include lanlock-watchdog in release artifacts

tests/
└── integration_watchdog.rs                              # NEW: End-to-end tests covering US1–US4 & SC-015–SC-018
```

**Structure Decision**: Create a dedicated standalone crate `crates/lanlock-watchdog` (binary `lanlock-watchdog`) cleanly separated from `lanlock-server`, `lanlock-beacon`, and `lanlock-client`, reusing `lanlock-proto` (`LANLOCK_CANARY_V1`, Ed25519) and `lanlock-core` (audit chain, CIDR/ASN, `PanicScope`, `DeadManState`) with zero new workspace dependencies and zero changes to `lanlock-client` or `:7443` `CORE_UNLOCK_V1`.

## Complexity Tracking

No Constitution violations — all 8 principles pass cleanly without exceptions.
