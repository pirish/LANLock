# Quickstart Validation Guide: Watchdog & Automated Dead-Man Switch

**Feature**: `006-watchdog-dead-man-switch`  
**Date**: 2026-12-28

This guide validates every requirement (`FR-036`–`FR-045`) and success criterion (`SC-015`–`SC-018`) end-to-end.

## Prerequisites

- Rust toolchain (`source "$HOME/.cargo/env"`) and workspace built (`cargo build --workspace`).

## Validation 1: Automated Integration Suite (End-to-End Watchdog + Server + Beacon + DNS + Alerts)

```bash
source "$HOME/.cargo/env"
cargo test --test integration_watchdog -- --nocapture
```

**Expected outcomes**:
- **US1 (`SC-016`, `SC-018`)**: Authenticated challenge/nonce check-ins from the paired LAN Lock server (both periodic heartbeats and on-demand unlock verification) reset the countdown, return signed `ARMED_OK`, and add `< 1s` latency to client unlock; unauthenticated, replayed, bad-signature, or unauthorized-CIDR check-ins are rejected and NEVER reset the timer.
- **US2 (`SC-015`, `SC-017`)**: On silence timeout, Watchdog trips within `< 5s`, updates Cloudflare DNS mock, generic DNS webhook mock, RFC 2136 TSIG UDP/TCP mock DNS server (with TXT read-back!), and off-site `lanlock-beacon` `/v1/admin/deadman/set` (including recovery from simulated transient 503 errors!). Protected client unlock is denied cleanly (`DenyDeadmanLockdown`) with **zero LUKS keyslot destruction** under default configuration.
- **US3 (`FR-043`)**: Pre-trip warning webhook fires at configured threshold without tripping; authenticated maintenance window suspends tripping and auto-re-arms on expiry; unreachable Watchdog fails closed strictly (`SOFT_FAIL`) when `cached_grace_secs == 0` and honors short cached grace when configured (never bypassing `LOCKED_DOWN`).
- **US4 (`SC-016`)**: Watchdog restarts reload latched `TRIPPED` state from SQLite WAL; late server check-ins return signed `LOCKED_DOWN` and NEVER clear lockdown; authenticated Watchdog admin reset reverts DNS & HTTPS beacon targets back to `ACTIVE` / `ArmedOk`, re-arms monitoring, and restores unattended client unlocks.
- **Web UI (`FR-044`)**: LAN Lock Server Web UI dashboard displays read-only Watchdog pairing status, state, last verified timestamp, and remaining countdown margin with zero reset/snooze endpoints exposed on the server UI.

## Validation 2: Full Workspace Gate & Release Binary Footprint Check

```bash
source "$HOME/.cargo/env"
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --workspace --release
ls -lh target/release/lanlock*
```

**Expected outcomes**:
- Zero compiler/clippy warnings (`unsafe_code = "forbid"`), all Rust + Python tests pass, and `lanlock-client` release binary size remains unchanged (`<= 10 MiB`).

## Reference Contracts

- Verification Protocol, Beacon Dead-Man API & Admin CLI: [contracts/watchdog-verification-and-admin-api.md](contracts/watchdog-verification-and-admin-api.md)
- DNS & HTTPS Actuators & Pre-Trip Alerts: [contracts/deadman-actuators-and-alerts.md](contracts/deadman-actuators-and-alerts.md)
- Data Model: [data-model.md](data-model.md)
