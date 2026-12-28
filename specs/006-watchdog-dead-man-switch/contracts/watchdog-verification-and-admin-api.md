# Contract: Watchdog Verification Protocol, Beacon Dead-Man API & Admin Interfaces

**Feature**: `006-watchdog-dead-man-switch`  
**Date**: 2026-12-28

---

## 1. Watchdog Verification Check-In Protocol (`FR-036`, `FR-037`, `SC-016`, `SC-018`)

All verification endpoints are exposed on `lanlock-watchdog`'s verification listener (TLS HTTPS recommended in production).

### 1.1 `POST /v1/watchdog/challenge`
- **Request JSON**:
```json
{ "server_id": "lanlock-server-1" }
```
- **Response `200 OK`**:
```json
{
  "challenge_id": "550e8400-e29b-41d4-a716-446655440000",
  "watchdog_nonce_hex": "<64-hex>",
  "expires_in_secs": 30
}
```
- **Errors**: `404 Not Found` if `server_id` is unknown; `429 Too Many Requests` on flood.

### 1.2 `POST /v1/watchdog/verify`
- **Request JSON**:
```json
{
  "server_id": "lanlock-server-1",
  "challenge_id": "550e8400-e29b-41d4-a716-446655440000",
  "server_nonce_hex": "<64-hex>",
  "reason": "unlock_verify",
  "client_id": "11111111-2222-3333-4444-555555555555",
  "server_sig_hex": "<128-hex-ed25519-sig>"
}
```
- **Canonical Request Signing Input**:
  `"lanlock-watchdog-checkin-v1:" || server_id || ":" || challenge_id || ":" || watchdog_nonce_hex || ":" || server_nonce_hex || ":" || reason`
- **Server Verification Rules**:
  1. Single-use `challenge_id` lookup & atomic consumption (replayed `challenge_id` → `401 Unauthorized`, does NOT reset timer).
  2. Ed25519 signature verification against paired `server_ed25519_pk` (bad sig → `401 Unauthorized`, audit anomaly, does NOT reset timer).
  3. Optional source IP CIDR & ASN allowlist validation (unauthorized origin → `403 Forbidden`, audit anomaly, does NOT reset timer).
  4. State handling:
     - `Armed` / `Warning` → resets countdown to `silence_timeout_secs`, sets state `Armed`, returns `verdict = "armed_ok"`.
     - `Maintenance` → returns `verdict = "maintenance"`.
     - `Tripped` → **NEVER un-trips**, logs anomaly, returns `verdict = "locked_down"`.
- **Response `200 OK`**:
```json
{
  "server_id": "lanlock-server-1",
  "server_nonce_hex": "<64-hex>",
  "watchdog_nonce_hex": "<64-hex>",
  "verdict": "armed_ok",
  "state": "armed",
  "remaining_secs": 3600,
  "canary_epoch": 1,
  "checked_at_utc": "2026-12-28T17:00:00Z",
  "watchdog_sig_hex": "<128-hex-ed25519-sig>"
}
```
- **Canonical Response Signing Input**:
  `"lanlock-watchdog-resp-v1:" || server_id || ":" || server_nonce_hex || ":" || watchdog_nonce_hex || ":" || verdict || ":" || state || ":" || remaining_secs || ":" || canary_epoch`
- The LAN Lock server MUST verify `watchdog_sig_hex` against pinned `watchdog_ed25519_pk` AND verify `server_nonce_hex` matches its fresh nonce before trusting any response.

---

## 2. Off-Site Beacon Dead-Man Lockdown API (`crates/lanlock-beacon/src/admin.rs`, `FR-039`, `FR-042`)

### 2.1 `POST /v1/admin/deadman/set`
- **Auth**: `Authorization: Bearer <beacon_deadman_or_panic_token>` (validated non-consumingly via `token_store.peek` for `TokenScope::DeadmanAdmin` or `TokenScope::PanicAdmin` BEFORE JSON parsing so retries, read-back probes, and admin resets never exhaust the Watchdog's beacon credential).
- **Request JSON**:
```json
{
  "scope": "global",
  "state": "lockdown",
  "escalate_to_duress": false,
  "reason": "watchdog_silence_timeout",
  "triggered_by": "watchdog:watchdog-vps-eu1"
}
```
- **Behavior**:
  - `state = "lockdown"`: Sets every matching non-revoked client's `deadman_state` to `DeadManState::Lockdown` (strictly non-destructive share denial, forcing local console passphrase fallback). ONLY if `escalate_to_duress == true` AND `rec.duress_opt_in == true` does it set `DeadManState::PanicDuress` (`FR-042`, Principle 3).
  - `state = "armed_ok"`: Reverts matching non-revoked clients' `deadman_state` back to `DeadManState::ArmedOk` (used on authenticated Watchdog admin reset).
- **Response `200 OK`**:
```json
{
  "status": "deadman_updated",
  "state": "lockdown",
  "scope_key": "global",
  "affected_clients": 3
}
```

### 2.2 `GET /v1/admin/deadman/status` (Read-Back Verification, `FR-040`)
- **Auth**: `Authorization: Bearer <beacon_deadman_or_panic_token>` (validated non-consumingly via `token_store.peek` for `TokenScope::DeadmanAdmin` or `TokenScope::PanicAdmin`).
- **Response `200 OK`**:
```json
{
  "beacon_id": "beacon-1",
  "total_clients": 3,
  "armed_ok_count": 0,
  "lockdown_count": 3,
  "panic_duress_count": 0
}
```

---

## 3. Watchdog Independent Admin API & Local CLI (`FR-041`, `FR-043`)

All remote admin endpoints require `Authorization: Bearer <watchdog_admin_token>` verified against the Argon2id hash in `watchdog_meta` (strictly isolated from paired server Ed25519 keys!).

- `GET /v1/admin/status` — Lists all monitored servers, states, remaining countdowns, active maintenance windows, and per-target delivery statuses.
- `POST /v1/admin/maintenance/start` `{ server_id, duration_secs, reason, activated_by }` — Starts strictly time-bounded maintenance pause (`60..=604800s` in prod; `>= 1s` in test mode). Refuses if already `Tripped`.
- `POST /v1/admin/maintenance/cancel` `{ server_id, actor }` — Cancels active maintenance window and immediately re-arms.
- `POST /v1/admin/reset` `{ server_id, reason, actor }` — Unlatches `Tripped` → `Armed`, increments `canary_epoch`, dispatches `Active` revert updates across all configured DNS & HTTPS dead-man targets, resets silence timer, and records a signed audit entry.
- `GET /v1/admin/audit/export` — Exports the Watchdog's Ed25519-signed SHA-256 hash-chained audit log.

### Local Root-Shell CLI (`lanlock-watchdog`)
- `lanlock-watchdog init --data-dir <dir> --watchdog-id <id> [--admin-token-env ENV] [--test-mode]`
- `lanlock-watchdog server add --data-dir <dir> --server-id <id> --server-pk-hex <64-hex> --silence-timeout-secs <secs> [--warning-pct 75] [--allowed-cidr ...] [--allowed-asn ...] [--escalate-to-duress]`
- `lanlock-watchdog target add-cloudflare|add-dns-webhook|add-rfc2136|add-beacon|add-https-webhook ...`
- `lanlock-watchdog alert add --data-dir <dir> --name <n> --url <https://...> --format <generic_json|ntfy|gotify|slack_discord>`
- `lanlock-watchdog run --data-dir <dir> --bind <addr> [--admin-bind <addr>] [--tls-cert ... --tls-key ...]`
- `lanlock-watchdog status [--data-dir <dir> | --remote-url <url> --admin-token-env ENV]`
- `lanlock-watchdog maintenance start|cancel ...`
- `lanlock-watchdog reset --server-id <id> --reason <msg> [--data-dir <dir> | --remote-url <url> --admin-token-env ENV]`
