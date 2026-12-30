# Phase 0 Research: Cloudflare Workers Deployment for Beacon & Watchdog

**Feature**: `009-cloudflare-workers-deployment` | **Date**: 2026-12-29

## Research Decisions

### 1. Rust-on-Cloudflare-Workers Architecture (Zero-Tooling Pure WASM Core + Thin ESM Durable Objects)

- **Decision**: Compile shared pure-Rust protocol/crypto/engine logic (`lanlock-proto` + `lanlock-core --no-default-features` + `lanlock-workers-core`) via a minimal ~60-line `cdylib` (`crates/lanlock-workers-wasm`) directly with `cargo build --target wasm32-unknown-unknown --release`, imported as an ES WebAssembly module (`import wasmModule from "./lanlock_workers_wasm.wasm"`) inside thin ES Module Cloudflare Durable Object classes (`workers/beacon/src/index.mjs` and `workers/watchdog/src/index.mjs`).
- **Rationale**:
  - **Zero external WASM toolchains**: No `worker-build`, no `wasm-pack`, no `wasm-bindgen-cli` version pinning issues in developer environments or GitHub Actions CI.
  - **Native Cloudflare SQLite Durable Objects & Alarms**: Uses Cloudflare's first-class JS `ctx.storage.sql` (`new_sqlite_classes`, Free & Paid plans) and `ctx.storage.setAlarm(ms)` directly without waiting for Rust SDK bindings to catch up.
  - **100% protocol/crypto reuse (`FR-070`)**: Exact same `lanlock-proto` CBOR framing, Ed25519, X25519, ChaCha20-Poly1305, HKDF, duress-token signing, `lanlock-core::audit` hash-chaining, and `lanlock-core::metrics` Prometheus 0.0.4 encoder execute inside the `.wasm` binary.
  - **Native Rust testability**: `lanlock-workers-core` is 100% pure synchronous Rust (`unsafe_code = "forbid"`), allowing full end-to-end tests against unmodified `lanlock-client` and `lanlock-server` in `cargo test`, plus real Miniflare Durable Object + Alarm smoke tests via Wrangler!
  - **Pre-built Release bundles**: Operators downloading a GitHub Release tarball get the pre-compiled `.wasm` ready for `wrangler deploy` without needing a Rust toolchain installed locally.
- **Alternatives considered**:
  - `workers-rs` (`worker` crate + `worker-build`): Requires extra CLI installation, pins brittle `wasm-bindgen` versions, generates `unsafe` proc-macro glue, and has incomplete SQLite DO ergonomics.
  - Re-implementing Beacon & Watchdog in TypeScript: Violates `FR-070` (duplicates security-critical CBOR/X25519/Ed25519/duress cryptography and risks subtle protocol drift).

### 2. Custom Cryptographic RNG in WASM (`getrandom` 0.2)

- **Decision**: Enable `getrandom = { version = "0.2", features = ["custom"] }` in `crates/lanlock-workers-wasm` and register a 6-line custom `getrandom` handler calling a single WASM host import `env.fill_random(ptr, len)`, implemented in JS as `crypto.getRandomValues(new Uint8Array(memory.buffer, ptr, len))`.
- **Rationale**:
  - Uses Cloudflare Workers' CSPRNG (`crypto.getRandomValues`) natively with zero `wasm-bindgen` dependency.
  - Works identically across Cloudflare Workers production runtime, Wrangler/Miniflare, and Node.js WebAssembly tests.
- **Alternatives considered**:
  - `getrandom` `js` feature: Forces pulling in `wasm-bindgen` and generating JS glue via `wasm-bindgen-cli`.

### 3. Feature-Gating `lanlock-core` for `wasm32-unknown-unknown`

- **Decision**: Add `[features] default = ["native"]` to `crates/lanlock-core/Cargo.toml`, making `rusqlite`, `reqwest`, and `tokio` optional under `native`. Gate OS/filesystem/clock-dependent items (`appliance`, `collectors`, `config`, `keyprotect`, `luks`, `Sqlite*`, `JsonlFileAuditSink`, `Instant`-based `MonotonicRateLimiter`/`EnrollmentTokenStore`) under `#[cfg(feature = "native")]` (or `#[cfg(not(target_arch = "wasm32"))]`), and add explicit-timestamp constructors (`AuditEvent::new_at(...)`) for deterministic WASM and unit-test execution.
- **Rationale**:
  - Zero breaking changes for any existing native crate (because `native` is in `default`).
  - Zero extra bytes added to `lanlock-client` (initramfs binary).
  - Unlocks 100% reuse of `model`, `audit`, `metrics`, `store` AEAD helpers, and `ratelimit` strike/cooldown math on `wasm32`.
- **Alternatives considered**:
  - Splitting a separate `lanlock-models` crate: Much higher refactor churn across 8 existing crates for identical benefit.

### 4. Durable Object Consistency, Storage & Alarms (`FR-065`, `FR-066`)

- **Decision**:
  - Use a single named SQLite-backed Durable Object instance per Worker (`idFromName("primary")`) declared with `new_sqlite_classes` in `wrangler.toml` (`compatibility_date = "2025-01-01"`).
  - Persist a normalized SQLite schema (`kv_state` / entity tables) inside `ctx.storage.sql` with transactional writes on every mutating dispatch.
  - In `LanLockWatchdogDO`, whenever a check-in, admin CRUD mutation, maintenance change, reset, or alarm tick completes, the Rust `WatchdogEngine` returns `next_alarm_ms: Option<i64>` (the earliest upcoming pre-trip warning, silence deadline, maintenance expiration, or target delivery retry time). The DO sets `await ctx.storage.setAlarm(nextAlarmMs)` (or deletes the alarm if `None`).
  - On `alarm()`, the DO invokes `watchdog_dispatch("alarm_tick", ...)`, receives any outbound HTTPS requests to execute (`DnsCloudflare`, `DnsWebhook`, `HttpsBeacon`, `HttpsWebhook`, and alert webhooks), executes them concurrently via `fetch()`, feeds the outcomes back into `watchdog_dispatch("delivery_results", ...)`, persists updated statuses/retry backoffs atomically, and schedules the next retry alarm if any target remains unconfirmed!
- **Rationale**:
  - Strong linearizable single-writer consistency eliminates all cross-POP replay and panic-propagation races (`SC-030`).
  - SQLite-backed Durable Objects (`new_sqlite_classes`) run on both Cloudflare Free and Paid plans!
  - Command/effect-driven alarm loop keeps all state transitions and retry backoff math 100% in testable pure Rust while letting JS handle async `fetch()` cleanly.
- **Alternatives considered**:
  - Workers KV + Cron Triggers: KV is eventually consistent (breaks replay/panic security) and Cron Triggers have 1-minute minimum resolution (violates 5-second `SC-029` trip accuracy).

### 5. Edge IP/ASN Extraction & Admin Authentication (`FR-063`, `FR-068`, `FR-069`)

- **Decision**:
  - Edge router reads `request.headers.get("CF-Connecting-IP")` (falling back to `"127.0.0.1"` in local Miniflare dev) and `Number(request.cf?.asn ?? 0)`. Only when the non-default env var `ALLOW_TEST_EDGE_HEADERS=true` is explicitly set (for local Miniflare/CI testing) may `X-Test-Client-Ip` and `X-Test-Client-Asn` headers override edge metadata.
  - Watchdog admin token and Beacon master admin token are verified via constant-time comparison against their configured Cloudflare Worker Secrets (`LANLOCK_WATCHDOG_ADMIN_TOKEN`, `LANLOCK_BEACON_ADMIN_TOKEN`) using `lanlock_core::metrics::constant_time_eq` (`< 0.01 ms` CPU — zero Argon2id CPU/RAM exhaustion in WASM!).
  - Beacon scoped tokens (`POST /v1/admin/tokens`) store only their SHA-256 hash (`token_hash_hex`), scope (`Enroll`/`Deadman`/`Rotate`/`Revoke`), `remaining_uses`, and `expires_at_ms` inside Durable Object SQLite — never plaintext tokens!
  - Prometheus `/metrics` is disabled unless `METRICS_ENABLED=true` AND a non-empty `LANLOCK_METRICS_TOKEN` Worker Secret is bound; otherwise `/metrics` returns `404` (or `503` if misconfigured without token), and any request missing or mismatching `Authorization: Bearer <token>` returns `401 Unauthorized`.
- **Rationale**:
  - Prevents accidental unauthenticated `/metrics` exposure on a public `*.workers.dev` or custom domain (`FR-069`).
  - Stays well under Cloudflare's 10 ms Free-tier CPU limit on every request.

### 6. Native `lanlock-watchdog` Remote CRUD Parity (`FR-064`)

- **Decision**: Add authenticated remote-admin CRUD routes (`GET/POST /v1/admin/servers`, `DELETE /v1/admin/servers/:server_id`, `GET/POST /v1/admin/targets`, `DELETE /v1/admin/targets/:target_id`, `GET/POST /v1/admin/alerts`, `DELETE /v1/admin/alerts/:alert_id`) to BOTH native `crates/lanlock-watchdog/src/http.rs` AND `WatchdogEngine`, and add optional `--remote-url` + `--admin-token-env` flags to `lanlock-watchdog server`, `target`, and `alert` CLI subcommands.
- **Rationale**:
  - Gives operators one unified `lanlock-watchdog` CLI workflow whether managing a local VPS, a remote VPS (`--enable-remote-admin`), or a serverless Cloudflare Workers Watchdog!
  - When a `DnsRfc2136` target is submitted to `WatchdogEngine` (Cloudflare Workers), it returns HTTP `400 Bad Request` with JSON `{"error":"unsupported_target_kind","message":"DnsRfc2136 requires raw UDP/TCP port 53 sockets which are unavailable on Cloudflare Workers; use DnsCloudflare (HTTPS API) or DnsWebhook instead."}` (`FR-067`, `SC-031`).
