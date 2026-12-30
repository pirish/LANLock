# Quickstart Validation Guide: Cloudflare Workers Beacon & Watchdog

**Feature**: `009-cloudflare-workers-deployment` | **Date**: 2026-12-29

## Prerequisites

- Rust 1.86+ with `wasm32-unknown-unknown` target (`rustup target add wasm32-unknown-unknown`)
- Node.js 20+ and `npx` / `wrangler` (for local Miniflare smoke tests and production deploys)

## Scenario 1: Pure-Rust Cross-Protocol Integration Suite (`SC-028`–`SC-032`)

```bash
source "$HOME/.cargo/env"
cargo test --test integration_workers -- --nocapture
cargo test --workspace
```

**Expected outcomes**:
- Unmodified `lanlock-client` completes full split-secret unlock against `BeaconEngine` (using edge-provided IP/ASN), fails closed on foreign ASN, rejects replayed single-use challenges, enforces instant panic lockdown, and handles opt-in duress directives (`SC-028`, `SC-030`).
- Durable scoped Beacon tokens (`Enroll`, `Deadman`, `Rotate`, `Revoke`) enforce least-privilege scoping and atomic use decrements.
- `WatchdogEngine` verifies paired `lanlock-server` check-ins, drives alarm-based pre-trip warning -> latched `TRIPPED` lockdown -> exponential-backoff retry recovery from simulated 5xx target failures -> authenticated reset (`SC-029`).
- `DnsRfc2136` target registration is rejected cleanly with `400 Bad Request` (`unsupported_target_kind`) (`SC-031`).
- `/metrics` returns `404` when disabled, `401` when unauthenticated, and valid Prometheus 0.0.4 output with zero leaked secrets when Bearer-authenticated (`SC-032`).
- `lanlock-watchdog` remote-admin CRUD routes (`/v1/admin/servers`, `/v1/admin/targets`, `/v1/admin/alerts`) work end-to-end.

## Scenario 2: WebAssembly Build & Local Wrangler/Miniflare Smoke Tests (`SC-033`)

```bash
# 1. Build the shared WASM binary and stage into workers/beacon & workers/watchdog
./workers/scripts/build-workers.sh

# 2. Run local Miniflare/Wrangler smoke tests (real SQLite Durable Objects + Alarms!)
node workers/scripts/smoke-test-workers.mjs
```

**Expected outcomes**:
- `lanlock_workers_wasm.wasm` compiles cleanly for `wasm32-unknown-unknown` with zero external `worker-build` or `wasm-bindgen-cli` tools.
- Both `workers/beacon` and `workers/watchdog` start under Miniflare with SQLite-backed Durable Objects (`new_sqlite_classes`), pass `/livez`, `/readyz`, mandatory Bearer `/metrics`, Beacon identity/token minting/panic/audit flows, and Watchdog server/target registration, `DnsRfc2136` rejection, check-in, and alarm-driven trip verification.

## Scenario 3: Production Cloudflare Workers Deployment (< 10 Minutes, `SC-033`)

```bash
# Deploy Off-Site Beacon Worker
cd workers/beacon
openssl rand -hex 32 | npx wrangler secret put LANLOCK_BEACON_KEY_HEX
openssl rand -hex 32 | npx wrangler secret put LANLOCK_BEACON_STORAGE_KEY_HEX
openssl rand -hex 32 | npx wrangler secret put LANLOCK_BEACON_ADMIN_TOKEN
npx wrangler deploy

# Deploy Verification Watchdog Worker (ideally in a separate Cloudflare account!)
cd ../watchdog
openssl rand -hex 32 | npx wrangler secret put LANLOCK_WATCHDOG_KEY_HEX
openssl rand -hex 32 | npx wrangler secret put LANLOCK_WATCHDOG_STORAGE_KEY_HEX
openssl rand -hex 32 | npx wrangler secret put LANLOCK_WATCHDOG_ADMIN_TOKEN
npx wrangler deploy
```
