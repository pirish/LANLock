# Contract: Server Appliance CLI & Authenticated Management Web UI

**Feature**: `004-server-appliance-webui-backup`  
**Covers**: `FR-024`, `FR-025`, `FR-026`, `FR-028`, `FR-029`, `FR-030`, `FR-031`, `SC-010`, `SC-013`

---

## 1. Server Appliance CLI (`lanlock-server` binary)

All operational subcommands read/write durable state inside `--data-dir` (default `/var/lib/lanlock-server`, permissions `0700` dir / `0600` files):

| Command | Behavior & Safeguards |
| --- | --- |
| `lanlock-server init --data-dir <DIR> [--server-id <ID>] [--admin-user <USER>] [--admin-password-env <VAR>] [--tls-cert <PEM> --tls-key <PEM>] [--tls-san <HOST/IP>...] [--session-profile strict\|balanced\|relaxed] [--audit-max-entries 10000] [--force]` | Generates unique Ed25519 identity keypair + 32-byte vault `storage_key`, hashes operator-supplied strong password (`>= 12` chars, Argon2id), generates self-signed LAN TLS cert/key if custom PEMs omitted, initializes SQLite store. Refuses to overwrite existing state unless `--force`. |
| `lanlock-server run --data-dir <DIR> [--bind 0.0.0.0:7443] [--webui-bind <LAN_IP:8443>] [--admin-bind <LAN_IP:8444>] [--allow-web-init]` | Starts `:7443` `CORE_UNLOCK_V1` TCP unlock listener + optional HTTPS Web UI (`--webui-bind`) + optional token admin API (`--admin-bind`). Refuses startup if `--data-dir` is uninitialized unless `--allow-web-init` is passed (which prints a single-use console setup token for HTTPS `/setup` and permanently locks `/setup` after completion). Omitting `--webui-bind` disables Web UI completely without impacting `:7443` unlocks (`FR-029`). |
| `lanlock-server reset-admin --data-dir <DIR> [--admin-user <USER>] [--admin-password-env <VAR>] [--disable-totp]` | Local console/root recovery: sets a new strong admin password (Argon2id), optionally disables/resets TOTP 2FA, and clears active login lockouts (`FR-030`). |
| `lanlock-server backup export --data-dir <DIR> --out <FILE.llbak> [--passphrase-env <VAR>]` | Exports authenticated encrypted `.llbak` backup (`0600` file mode) protected by operator passphrase (`>= 12` chars). |
| `lanlock-server backup verify --in <FILE.llbak> [--passphrase-env <VAR>]` | Non-destructive dry-run decrypt + AEAD/schema/key validation; prints summary (`server_id`, `client_count`, `policy_count`, `beacon_count`) and exits `0` on valid or non-zero on tamper/wrong passphrase (`FR-028`, `SC-012`). |
| `lanlock-server backup restore --data-dir <DIR> --in <FILE.llbak> [--passphrase-env <VAR>] [--keep-local-admin] [--keep-local-tls] [--force]` | Validates entire archive in staging BEFORE modifying live state; requires `--force` if `--data-dir` already contains initialized state; atomically replaces state (`FR-027`, `FR-028`, `SC-011`). |

---

## 2. Authenticated HTTPS Management Web UI Routes (`--webui-bind`)

All routes below run strictly on the dedicated HTTPS management listener (never on `:7443`). Every route except `/login`, `/setup` (only when uninitialized + `--allow-web-init`), and static `/assets/style.css` MUST require a valid authenticated `HttpOnly; SameSite=Strict; Secure` session cookie; unauthenticated requests return `303 See Other` → `/login` (HTML) or `401 Unauthorized` (API/JSON) and record an audit event (`SC-013`). Every state-changing `POST` MUST verify the session-bound `csrf_token` (`403 Forbidden` on mismatch).

| Method & Path | Purpose | Security Controls |
| --- | --- | --- |
| `GET /setup`, `POST /setup` | First-run one-time-token HTTPS initialization wizard | Active ONLY when uninitialized AND `--allow-web-init`; requires exact 256-bit console setup token; returns `404` permanently once initialized |
| `GET /login`, `POST /login` | Administrator sign-in (username + password + TOTP code when enabled) | Enforces `LoginThrottleState` (strict default: 3 failures → 30m lockout); logs failed logins; issues `HttpOnly; SameSite=Strict; Secure` cookie |
| `POST /logout` | Destroys active session cookie & server-side session entry | CSRF-checked |
| `GET /` | Dashboard: server ID/uptime/RAM summary, active panic banner, client status counts, live beacon health summary, recent audit/mismatch events | Auth required |
| `GET /clients` | Client registry table (`active`, `locked_out`, `duress_armed`, `revoked`), group, epoch, last verdict | Auth required |
| `POST /clients/enrollment-token` | Issues single-use SHA-256-hashed enrollment token (`Enroll` / `Rotate` / `Revoke` / `PanicAdmin` / `PolicyAdmin` / `AuditRead`) and displays once | Auth + CSRF |
| `POST /clients/{id}/lockout`, `POST /clients/{id}/reauthorize`, `POST /clients/{id}/revoke` | Suspend, re-enable/re-authorize, or permanently revoke a client (takes effect immediately on `:7443`) | Auth + CSRF; audited |
| `GET /clients/{id}/policy`, `POST /clients/{id}/policy` | View/edit per-client attestation rules (e.g., approve updated gateway MAC baseline), `soft_fail_lockout_threshold`, and tiered duress mode | Auth + CSRF; destructive duress modes require `breakglass_confirmed` + exact confirmation phrase (`FR-018`, `FR-026`) |
| `GET /policies/default`, `POST /policies/default` | View/edit the server's default attestation & duress policy template applied when new clients enroll without an explicit `policy_id` (`FR-026(b)`) | Auth + CSRF; enforces the same destructive duress double-confirmation gate |
| `GET /audit` | Structured tamper-evident audit viewer showing `seq`, timestamp, verdict, outcome, trigger source, and **per-signal pass/missing/mismatch/hostile diagnostics** | Auth required |
| `GET /audit/export` | Downloads full signed audit JSON (including `audit_checkpoint` & `node_ed25519_pk_hex`) for offline `lanlock audit-verify` | Auth required |
| `GET /beacons`, `POST /beacons`, `POST /beacons/health` | Add/update/delete off-site beacon relay endpoints & trigger live reachability/latency health probes | Auth + CSRF |
| `GET /panic`, `POST /panic/arm`, `POST /panic/clear` | Scoped (`global`, `group`, `client`) panic activation & clearing with confirmation safeguard | Auth + CSRF; audited |
| `GET /backup`, `POST /backup/export`, `POST /backup/verify`, `POST /backup/restore` | Export encrypted `.llbak` download, dry-run verify uploaded `.llbak`, or restore uploaded `.llbak` (requires explicit overwrite confirmation checkbox when live state exists) | Auth + CSRF; validates archive completely before touching live state (`SC-012`) |
| `GET /settings`, `POST /settings/security`, `POST /settings/totp` | Configure session timeout/lockout preset (`strict`/`balanced`/`relaxed` or custom), `audit_max_entries`, and enable/verify/disable optional TOTP 2FA | Auth + CSRF; enabling TOTP requires verifying a live 6-digit code first |
