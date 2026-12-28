# Research & Architecture Decisions: Lock-Server Verification Watchdog & Automated Dead-Man Switch

**Feature**: `006-watchdog-dead-man-switch`  
**Date**: 2026-12-28

## Decision 1: Standalone Rust Crate (`crates/lanlock-watchdog`) With Zero New Dependencies

- **Decision**: Implement the standalone Watchdog application as a new Rust workspace crate `crates/lanlock-watchdog` (binary: `lanlock-watchdog`) reusing the workspace's existing pure-Rust / audited crates (`axum`, `axum-server`, `reqwest` rustls, `rusqlite` WAL, `ed25519-dalek`, `chacha20poly1305`, `hmac`, `sha2`, `argon2`, `ipnet`, `clap`, `tokio`, `uuid`, `zeroize`, `rcgen`).
- **Rationale**: Keeps the off-site Watchdog binary self-contained, tiny (`< 15 MiB` static-like Linux binary suitable for any $4/mo VPS or secondary Pi), memory-safe (`unsafe_code = "forbid"`), and 100% consistent with LAN Lock's existing Ed25519 signing, `LANLOCK_CANARY_V1` record format (`lanlock-proto/src/canary.rs`), and SQLite WAL persistence — while leaving `lanlock-client` and `:7443` `CORE_UNLOCK_V1` completely untouched (Constitution Principles 4 & 5).
- **Alternatives Considered**:
  - *Python or Go separate service*: Duplicates Ed25519 canary signing, tamper-evident audit hashing, and release build toolchains.
  - *Embedding Watchdog inside `lanlock-beacon`*: Violates `FR-036` (standalone application independently deployable from both the LAN Lock server and any individual off-site beacon).

## Decision 2: Challenge-Response Mutual Check-In Protocol (Zero Wall-Clock Trust)

- **Decision**: Implement a two-step replay-proof check-in protocol over HTTPS (or loopback HTTP in tests):
  1. `POST /v1/watchdog/challenge` `{ server_id }` → Watchdog issues a single-use 32-byte `watchdog_nonce` + `challenge_id` cached in a monotonic `ChallengeCache` (30-second TTL).
  2. `POST /v1/watchdog/verify` `{ server_id, challenge_id, server_nonce_hex, reason, client_id?, server_sig_hex }` → Server signs `"lanlock-watchdog-checkin-v1" || server_id || challenge_id || watchdog_nonce || server_nonce || reason` using its Ed25519 identity key. Watchdog verifies single-use challenge, Ed25519 signature, and optional source IP CIDR/ASN allowlist, updates monotonic countdown only if `state ∈ {Armed, Warning}`, and returns an Ed25519-signed `WatchdogVerifyResponse` bound to both `server_nonce` and `watchdog_nonce`.
- **Rationale**: Directly mirrors LAN Lock's non-RTC-dependent nonce security model (Raspberry Pi Zero has no battery-backed RTC). Neither attacker replays nor forged responses can spoof a healthy check-in or fake a reset, and round-trip latency on nominal networks is `< 100 ms` (well below `SC-018`'s `< 1 second` budget).
- **Alternatives Considered**:
  - *Static bearer token heartbeat*: Vulnerable to replay and lacks server-verifiable signed response proving the Watchdog itself is authentic and non-tripped.
  - *Timestamp-only HMAC*: Fails on cold-booted Pi Zero servers before NTP sync completes.

## Decision 3: Monotonic Countdown With Conservative Disk Checkpoints & Latched `TRIPPED` State

- **Decision**: While running, the Watchdog's tick loop tracks elapsed time strictly via `std::time::Instant` (monotonic clock) and persists `remaining_secs_checkpoint` + `last_checkpoint_utc` into SQLite (`WAL`, `synchronous = FULL`) every 10 seconds and on every state transition. On restart:
  - If persisted state is `Tripped`, it reloads as `Tripped` immediately and resumes any pending target delivery retries (`FR-041`).
  - If persisted state is `Armed` or `Warning`, it deducts conservative wall-clock downtime (`max(0, now_utc - last_checkpoint_utc)`) from `remaining_secs_checkpoint` (so downtime while powered off counts against silence and backward clock jumps cannot add time back!).
  - If persisted state is `Maintenance`, it checks `remaining_secs_checkpoint` / `expires_at_utc` and automatically re-arms to `Armed` once expired.
- **Rationale**: Prevents both crash/reboot bypasses and NTP/clock-rollback attacks from indefinitely deferring a dead-man trip (`Edge Cases`, `SC-016`).
- **Alternatives Considered**:
  - *Wall-clock `deadline_utc` only*: Vulnerable to NTP backward jumps postponing a trip indefinitely.
  - *In-memory timer only*: Loses latched `TRIPPED` state and elapsed silence on Watchdog host reboot.

## Decision 4: Three Native v1 DNS Actuators + Two HTTPS Actuators With Independent Persistent Retry

- **Decision**: Support five concrete `DeadManTargetKind` actuators behind one clean `DeadManActuator` dispatch layer:
  1. **`DnsCloudflare`**: HTTPS `PUT /zones/{zone_id}/dns_records/{record_id}` (Bearer token) writing signed `LANLOCK_CANARY_V1` TXT record (`v=1;id=...;state=lockdown|ok;epoch=...;sig=...`), followed by `GET` read-back verification.
  2. **`DnsWebhook`**: Generic authenticated HTTPS `PUT`/`POST` JSON payload `{ record_name, canary_id, state, txt_value, epoch, watchdog_pk_hex }` for Route 53, Hetzner, Porkbun, or custom bridges, plus optional read-back URL verification.
  3. **`DnsRfc2136`**: Pure-Rust, zero-dependency, `#![forbid(unsafe_code)]` RFC 2136 Dynamic DNS UPDATE wire encoder/sender (DELETE existing TXT RRset + ADD signed `LANLOCK_CANARY_V1` TXT RR) authenticated with RFC 2845 / RFC 4635 HMAC-SHA256 TSIG (`hmac-sha256.`) over TCP/UDP, followed by standard DNS TXT `QUERY` read-back verification.
  4. **`HttpsBeacon`**: Authenticated HTTPS `POST /v1/admin/deadman/set` on `lanlock-beacon` setting `DeadManState::Lockdown` by default (non-destructive share denial!) — or `DeadManState::PanicDuress` ONLY if both target `allow_duress_escalation == true` AND client `duress_opt_in == true` — plus `GET /v1/admin/deadman/status` read-back verification (`FR-040`, `FR-042`).
  5. **`HttpsWebhook`**: Authenticated HTTPS `POST` JSON payload `{ server_id, state, canary_record, epoch, escalate_to_duress, watchdog_pk_hex, signature_hex }` for arbitrary downstream lockdown automation.
  Each target has an independent `TargetDeliveryRecord` row in SQLite with exponential backoff retries (`2s → 60s`) until confirmed `Synced`, so one failing provider never blocks another (`FR-040`).
- **Rationale**: Satisfies Clarification Q1 (Option A), `FR-039`, `FR-040`, `FR-042`, and `SC-015` with zero external DNS/C library bloat and 100% deterministic in-process mock testing (including a real local UDP/TCP RFC 2136 TSIG mock DNS server in Rust tests!).
- **Alternatives Considered**:
  - *Shelling out to `nsupdate`*: Requires external `bind-utils` installation and breaks hermetic testing.
  - *Pulling `hickory-proto` crate*: Adds ~40 transitive dependencies for a single RFC 2136 TXT UPDATE + TSIG packet (~220 LOC in pure safe Rust using our existing `hmac` + `sha2` crates).

## Decision 5: Independent Watchdog Admin Auth & Strict Server Seizure Isolation

- **Decision**: Provision an independent Watchdog administrator credential during `lanlock-watchdog init` (32-byte CSPRNG admin token stored only as an Argon2id PHC hash in `watchdog_meta`, completely distinct from every paired LAN Lock server's Ed25519 identity key). Support both:
  - Local root-shell CLI (`lanlock-watchdog --data-dir ... reset|maintenance|status`) reading/updating SQLite directly when executed locally on the Watchdog host.
  - Optional TLS-protected remote admin HTTP endpoints (`/v1/admin/*`) gated by `Authorization: Bearer <watchdog_admin_token>` (rate-limited).
  The LAN Lock server Web UI (`FR-044`) displays ONLY read-only Watchdog pairing/state telemetry cached from recent signed check-ins and NEVER holds the Watchdog admin token or exposes any reset/snooze action.
- **Rationale**: Satisfies Clarification Q4 (Option A), `FR-041`, and `FR-044`: physical seizure of the local LAN Lock server yields zero authority to snooze or un-trip the off-site Watchdog.
- **Alternatives Considered**:
  - *Letting the paired LAN Lock server authenticate reset calls*: Catastrophic seizure bypass.
  - *Local CLI only*: Inconvenient when administrators want to trigger a maintenance window from a workstation or automation tool without SSHing in.

## Decision 6: Fail-Closed Unlock Verification With Optional Short Cached-Grace Window

- **Decision**: Extend `ApplianceMetaRecord` in `crates/lanlock-core/src/appliance.rs` with an optional `watchdog: Option<WatchdogPairingConfig>` (`#[serde(default)]`, 100% backward compatible with existing SQLite DBs & `.llbak` backups) containing `enabled`, `watchdog_url`, `watchdog_ed25519_pk_hex`, `heartbeat_interval_secs` (default `300s`), `cached_grace_secs` (default `0s` = strict fail-closed), and `ca_bundle_pem_path`.
  - During `handle_tcp_session` (`crates/lanlock-server/src/session.rs`), when Watchdog pairing is enabled:
    - Query Watchdog on demand (`reason = "unlock_verify"`, 3s timeout, `< 1s` nominal).
    - Signed `ArmedOk` or `Maintenance` → proceed to normal policy evaluation & cache `(ArmedOk, Instant::now())`.
    - Signed `LockedDown` → immediately clear any cached grace, record `AuditOutcome::DenyDeadmanLockdown`, and deny unlock (`ReasonCode::DeadmanLockdown`).
    - Unreachable / timeout / bad signature → if `cached_grace_secs > 0` AND a verified `ArmedOk` was received within `cached_grace_secs` AND last known state was not `LockedDown`, allow policy evaluation to proceed; otherwise fail closed strictly (`SOFT_FAIL` / `ReasonCode::TransientSignalMissing`, zero destruction, zero lockout strikes!).
- **Rationale**: Directly implements Clarification Q2 (Option A), `FR-037`, `SC-017`, and `SC-018`.
- **Alternatives Considered**:
  - *Heartbeat-only without on-demand unlock query*: Violates `FR-036` ("queried as part of the LAN Lock server verification process") and risks a stale window up to the full heartbeat interval after a trip.
