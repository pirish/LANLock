# Interface Contracts: Cloudflare Workers Endpoints, CLI `--remote-url`, Secrets & `wrangler.toml`

**Feature**: `009-cloudflare-workers-deployment` | **Date**: 2026-12-29

## 1. Cloudflare Workers Off-Site Beacon (`workers/beacon`)

### 1.1 HTTP Endpoints
| Method & Path | Auth | Behavior |
|---------------|------|----------|
| `POST /v1/beacon/exchange` | Client Ed25519 + X25519 (wire v1) | Identical to native `lanlock-beacon`. Extracts `CF-Connecting-IP` & `request.cf.asn` for signed context receipt and ASN/CIDR checks. |
| `GET /livez` | None | Returns `200 OK` JSON `ProbeResponse` (`status: "alive"`, zero secrets). |
| `GET /readyz` | None | Verifies required Worker Secrets + DO SQLite health; returns `200 OK` (`ready`) or `503` (`not_ready`). |
| `GET /metrics` | **Mandatory Bearer** (when enabled) | Disabled (`404`) by default. If `METRICS_ENABLED=true` without a non-empty `LANLOCK_METRICS_TOKEN` secret, fails closed with `503 Service Unavailable`. When properly configured, enforces constant-time Bearer token (`401` on mismatch) and serves Prometheus 0.0.4 `lanlock_beacon_*` metrics. |
| `GET /v1/admin/identity` | Master Admin Bearer | Returns public `{ beacon_id, beacon_ed25519_pk_hex }` for easy client/server pairing. |
| `POST /v1/admin/tokens` | Master Admin Bearer | Mints a durable scoped token (`scope: "enroll"\|"deadman"\|"rotate"\|"revoke"`, `max_uses`, `ttl_secs`); returns plaintext token once + metadata. |
| `GET /v1/admin/tokens` | Master Admin Bearer | Lists active scoped token metadata (never plaintext values or hashes). |
| `DELETE /v1/admin/tokens/:id` | Master Admin Bearer | Revokes a durable scoped token immediately. |
| `POST /v1/admin/enroll` | Master or `Enroll` token | Identical request/response schema to native `lanlock-beacon`. |
| `POST /v1/admin/rotate` | Master or `Rotate` token | Identical to native `lanlock-beacon`. |
| `POST /v1/admin/revoke` | Master or `Revoke` token | Identical to native `lanlock-beacon`. |
| `POST /v1/admin/panic/arm` | Master Admin Bearer | Arms scoped panic (`Global`, `Group`, `Client`) atomically. |
| `POST /v1/admin/panic/clear` | Master Admin Bearer | Clears scoped panic atomically. |
| `POST /v1/admin/deadman/set` | Master or `Deadman` token | Sets dead-man state (`armed_ok`, `lockdown`, `panic_duress`) atomically. |
| `GET /v1/admin/deadman/status` | Master or `Deadman` token | Returns dead-man state for read-back verification by Watchdog. |
| `POST /v1/admin/clients/reauthorize` | Master Admin Bearer | Re-authorizes a locked-out/revoked client. |
| `POST /v1/admin/policy/duress` | Master Admin Bearer | Updates opt-in duress policy. |
| `GET /v1/admin/audit/export` | Master Admin Bearer | Exports hash-chained Ed25519-signed audit log. |

### 1.2 Required Secrets & Vars (`workers/beacon/wrangler.toml`)
- **Non-secret `[vars]`**:
  - `BEACON_ID = "cf-beacon-1"`
  - `METRICS_ENABLED = "false"` (default disabled)
  - `AUDIT_MAX_ENTRIES = "2000"`
- **Encrypted Secrets (`wrangler secret put ...`, NEVER in `wrangler.toml`)**:
  - `LANLOCK_BEACON_KEY_HEX` — 64-hex (32-byte) Ed25519 signing seed
  - `LANLOCK_BEACON_STORAGE_KEY_HEX` — 64-hex (32-byte) ChaCha20-Poly1305 at-rest encryption key
  - `LANLOCK_BEACON_ADMIN_TOKEN` — High-entropy (>= 32 chars) master admin Bearer token
  - `LANLOCK_METRICS_TOKEN` — Required ONLY when `METRICS_ENABLED = "true"`

---

## 2. Cloudflare Workers Verification Watchdog (`workers/watchdog`)

### 2.1 HTTP Endpoints (Shared Parity with Native `lanlock-watchdog`)
| Method & Path | Auth | Behavior |
|---------------|------|----------|
| `POST /v1/watchdog/challenge` | Paired server_id + rate limit | Issues single-use challenge with 30s TTL persisted in DO SQLite. |
| `POST /v1/watchdog/verify` | Server Ed25519 sig + IP/ASN allowlist | Validates check-in, resets deadline + schedules DO alarm, returns signed verdict (`ARMED_OK` / `MAINTENANCE` / `LOCKED_DOWN`). |
| `GET /livez` | None | Returns `200 OK` JSON `ProbeResponse` (`status: "alive"`). |
| `GET /readyz` | None | Verifies secrets + DO SQLite health; returns `200 OK` or `503`. |
| `GET /metrics` | **Mandatory Bearer** (when enabled) | Disabled (`404`) by default. If `METRICS_ENABLED=true` without a non-empty `LANLOCK_METRICS_TOKEN` secret, fails closed with `503 Service Unavailable`. When properly configured, enforces constant-time Bearer token (`401` on mismatch) and serves Prometheus 0.0.4 `lanlock_watchdog_*` metrics. |
| `GET /v1/admin/status` | Watchdog Admin Bearer | Returns `watchdog_id`, `watchdog_ed25519_pk_hex`, `servers`, `deliveries`. |
| `GET /v1/admin/servers` | Watchdog Admin Bearer | Lists all monitored `MonitoredServerRecord`s. |
| `POST /v1/admin/servers` | Watchdog Admin Bearer | Registers or updates a monitored LAN Lock server (`server_id`, `server_ed25519_pk_hex`, `silence_timeout_secs`, `warning_threshold_pct`, `allowed_cidrs`, `allowed_asns`, `escalate_to_duress`) and schedules initial DO alarm. |
| `DELETE /v1/admin/servers/:server_id` | Watchdog Admin Bearer | Removes a monitored server and associated deliveries. |
| `GET /v1/admin/targets` | Watchdog Admin Bearer | Lists configured dead-man targets (redacted metadata, never decrypted credentials). |
| `POST /v1/admin/targets` | Watchdog Admin Bearer | Adds/updates a dead-man target (`DnsCloudflare`, `DnsWebhook`, `HttpsBeacon`, `HttpsWebhook`) encrypting its credential at rest. **On Workers, `DnsRfc2136` returns `400 Bad Request` (`unsupported_target_kind`) with clear guidance.** |
| `DELETE /v1/admin/targets/:target_id` | Watchdog Admin Bearer | Removes a dead-man target. |
| `GET /v1/admin/alerts` | Watchdog Admin Bearer | Lists configured alert webhooks (redacted metadata, never decrypted secrets). |
| `POST /v1/admin/alerts` | Watchdog Admin Bearer | Adds/updates an alert webhook (`GenericJson`, `Ntfy`, `Gotify`, `SlackDiscord`). |
| `DELETE /v1/admin/alerts/:alert_id` | Watchdog Admin Bearer | Removes an alert webhook. |
| `POST /v1/admin/maintenance/start` | Watchdog Admin Bearer | Starts strictly time-bounded maintenance window and schedules auto-rearm DO alarm. |
| `POST /v1/admin/maintenance/cancel` | Watchdog Admin Bearer | Cancels maintenance and resumes `Armed` countdown + DO alarm. |
| `POST /v1/admin/reset` | Watchdog Admin Bearer | Clears latched `TRIPPED` state, dispatches `ACTIVE` updates to all targets, re-arms monitoring. |
| `GET /v1/admin/audit/export` | Watchdog Admin Bearer | Exports hash-chained Ed25519-signed audit log. |

### 2.2 `lanlock-watchdog` CLI `--remote-url` Extensions (`FR-064`)
All `server` (`add`, `list`, `remove`), `target` (`add-cloudflare`, `add-dns-webhook`, `add-rfc2136`, `add-beacon`, `add-webhook`, `list`, `remove`), and `alert` (`add`, `list`, `remove`) subcommands accept:
- `--remote-url <HTTPS_URL>` — Target a remote Linux VPS or Cloudflare Workers Watchdog over HTTPS instead of local `--data-dir`.
- `--admin-token-env <ENV_VAR>` — Env var holding the Watchdog admin Bearer token (prompts securely if omitted).

### 2.3 Required Secrets & Vars (`workers/watchdog/wrangler.toml`)
- **Non-secret `[vars]`**:
  - `WATCHDOG_ID = "cf-watchdog-1"`
  - `METRICS_ENABLED = "false"`
  - `TEST_MODE = "false"`
  - `AUDIT_MAX_ENTRIES = "2000"`
- **Encrypted Secrets (`wrangler secret put ...`, NEVER in `wrangler.toml`)**:
  - `LANLOCK_WATCHDOG_KEY_HEX` — 64-hex (32-byte) Ed25519 signing seed
  - `LANLOCK_WATCHDOG_STORAGE_KEY_HEX` — 64-hex (32-byte) ChaCha20-Poly1305 at-rest encryption key
  - `LANLOCK_WATCHDOG_ADMIN_TOKEN` — High-entropy (>= 32 chars) Watchdog admin Bearer token
  - `LANLOCK_METRICS_TOKEN` — Required ONLY when `METRICS_ENABLED = "true"`

---

## 3. Release Bundle Contract (`release.yml`)

Each GitHub Release attaches `lanlock-cloudflare-workers-${REL_TAG}.tar.gz` containing:
```text
lanlock-cloudflare-workers-${REL_TAG}/
├── beacon/
│   ├── wrangler.toml
│   ├── package.json
│   └── src/{index.mjs, wasm-bridge.mjs, lanlock_workers_wasm.wasm}
├── watchdog/
│   ├── wrangler.toml
│   ├── package.json
│   └── src/{index.mjs, wasm-bridge.mjs, lanlock_workers_wasm.wasm}
└── docs/cloudflare-workers.md
```
Operators unpack the archive, set secrets with `wrangler secret put`, and run `wrangler deploy` with zero Rust build step required.
