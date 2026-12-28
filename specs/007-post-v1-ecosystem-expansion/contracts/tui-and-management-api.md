# Contract: Server TUI & Shared Management API (`US2`)

**Scope**: `FR-047`, `FR-051`, `SC-021`

---

## 1. Shared `ServerManagementService` Trait (`crates/lanlock-server/src/management.rs`)

Both the HTTPS Web UI (`webui.rs` HTML handlers and `/api/v1/mgmt/*` JSON API) and `lanlock-tui` (local-direct and remote-HTTPS modes) execute mutating and inspection workflows through the same `LocalManagementService` / `ServerManagementService` contract (backed by SQLite WAL with `busy_timeout` for safe concurrent Web UI + TUI access) so validation, confirmation safeguards, rate-limiting, and tamper-evident audit entries are 100% identical:

| Operation | Description | Confirmation / Auth Requirement |
| :--- | :--- | :--- |
| `authenticate(username, password, totp)` | Verifies Argon2id password + optional TOTP with strict brute-force lockout & audit logging | Required before any operation |
| `dashboard_snapshot()` | Returns server metadata, client summary, beacon list, **read-only** `WatchdogStatusSnapshot`, active panics, recent audit events | Authenticated |
| `list_clients()` / `get_client(id)` | Lists enrolled clients & baselines | Authenticated |
| `issue_enrollment_token(scope, ttl, max_uses, policy_id)` | Issues single-use or bounded multi-use enrollment token + `LLDESC1:` descriptor | Authenticated + Audited |
| `set_client_status(id, active\|locked_out\|revoked)` | Locks out, re-enables, or revokes a client | Authenticated + Audited |
| `update_client_baseline(id, patch)` | Approves updated hardware/LAN baseline from mismatch audit | Authenticated + Audited |
| `list_policies()` / `upsert_policy(policy, destructive_confirmed)` | Creates/edits attestation & duress policy | Explicit double-confirmation required for destructive duress modes |
| `list_audits(limit)` / `verify_audit_chain()` | Returns structured audit events with per-signal mismatch diagnostics & offline Ed25519 chain check | Authenticated |
| `list_beacons()` / `upsert_beacon(...)` / `remove_beacon(id)` / `probe_beacon(id)` | Manages off-site beacon relays & runs live connectivity check | Authenticated + Audited |
| `update_watchdog_pairing(cfg)` | Configures server-side Watchdog URL/PK/heartbeat/grace (strictly NO Watchdog reset or snooze!) | Authenticated + Audited |
| `export_backup(passphrase)` / `verify_backup(bytes, passphrase)` | Exports/verifies encrypted `.llbak` archive | Authenticated + Audited; passphrase zeroized |
| `export_esp32_bundle(passphrase, client_ids)` | Exports encrypted `LANLOCK_ESP32_V1` companion bundle | Authenticated + Audited; passphrase zeroized |
| `activate_panic(scope, reason, confirmed)` / `clear_panic(scope)` | Activates/clears global, group, or per-client panic | Explicit typed confirmation (`CONFIRM PANIC`) + Audited |

---

## 2. Remote HTTPS Management JSON API (`/api/v1/mgmt/*`)

Hosted ONLY when `--webui-bind` is enabled on `lanlock-server run`, reusing the exact TLS configuration, Argon2id+TOTP auth, rate-limiting, and session expiry as the HTML Web UI:

- `POST /api/v1/mgmt/login` — `{ "username", "password", "totp_code" }` -> `200 OK` `{ "session_token", "expires_at_utc" }` (or `401` / `429` on lockout).
- `POST /api/v1/mgmt/logout` — invalidates session token.
- `GET /api/v1/mgmt/dashboard` — returns `DashboardSnapshot`.
- `GET /api/v1/mgmt/clients` / `POST /api/v1/mgmt/clients/:id/status` / `POST /api/v1/mgmt/clients/:id/baseline`.
- `POST /api/v1/mgmt/tokens` — issues enrollment token + `LLDESC1:`.
- `GET /api/v1/mgmt/policies` / `POST /api/v1/mgmt/policies`.
- `GET /api/v1/mgmt/audit` — returns audit events + chain verification status.
- `GET /api/v1/mgmt/beacons` / `POST /api/v1/mgmt/beacons` / `DELETE /api/v1/mgmt/beacons/:id` / `POST /api/v1/mgmt/beacons/:id/probe`.
- `POST /api/v1/mgmt/watchdog/pairing` — updates pairing config only (no reset/snooze endpoint exists).
- `POST /api/v1/mgmt/backup/export` / `POST /api/v1/mgmt/backup/verify` / `POST /api/v1/mgmt/esp32/export`.
- `POST /api/v1/mgmt/panic/activate` / `POST /api/v1/mgmt/panic/clear`.

All `/api/v1/mgmt/*` routes (except `/login`) require `Authorization: Bearer <session_token>`.

---

## 3. Server TUI CLI & Keyboard Contract (`lanlock-tui`)

- **Local-direct (default, Web UI can be disabled)**: `lanlock-tui --data-dir /var/lib/lanlock-server`
- **Remote HTTPS (optional)**: `lanlock-tui --remote-url https://<lan-ip>:8443 --server-fingerprint <sha256-hex>` (enforces strict leaf certificate SHA-256 DER digest pinning via a custom safe-Rust `rustls::client::danger::ServerCertVerifier` passed to `reqwest::ClientBuilder::use_preconfigured_tls`, or `--ca-bundle`; never disables TLS verification).
- **Keyboard Controls** (usable in `80x24` terminals, zero mouse dependency):
  - `1`–`7` / `Tab` / `Shift+Tab`: Switch between Dashboard, Clients, Policies, Audit, Beacons/Watchdog, Backup/Export, Panic.
  - `Up`/`Down` or `j`/`k`: Navigate rows; `Enter`: Inspect/Edit; `r`: Refresh; `?`: Help; `q` / `Ctrl+C`: Cleanly exit & restore terminal screen.
  - Masked input modals for password, TOTP, and backup passphrases; explicit typed confirmation modal (`CONFIRM DURESS` / `CONFIRM PANIC`) for high-risk actions.
