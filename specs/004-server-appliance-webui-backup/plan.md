# Implementation Plan: LAN Lock Server Appliance (Pi Zero), Management Web UI & Encrypted Backup/Export

**Branch**: `004-server-appliance-webui-backup` | **Date**: 2026-12-27 | **Spec**: [spec.md](./spec.md)

**Input**: Feature specification from `/specs/004-server-appliance-webui-backup/spec.md`

---

## Summary

Deliver a production-ready Raspberry Pi Zero Linux server appliance (`lanlock-server`) featuring secure-by-default initialization (`init` CLI + optional `--allow-web-init` one-time-token HTTPS wizard), local console recovery (`reset-admin`), crash-safe SD-card-friendly SQLite persistence with node-signed bounded audit checkpoints (`10,000` default cap), a zero-CDN server-rendered HTTPS management Web UI (Argon2id passwords, optional RFC 6238 TOTP 2FA, CSRF-protected `HttpOnly; SameSite=Strict; Secure` sessions, strict default `15m/1h/3→30m` lockout with configurable presets, client/policy/duress/audit/beacon-health/panic/backup management strictly isolated from `:7443`), an authenticated Argon2id + ChaCha20-Poly1305 encrypted backup/export, dry-run verify, and atomic drop-in restore workflow (`.llbak`), Pi Zero `systemd` deployment files, and comprehensive operator documentation under `docs/`.

---

## Technical Context

**Language/Version**: Rust 2021 (`rustc >= 1.86`, verified on `1.101.0`, `unsafe_code = "forbid"`)

**Primary Dependencies**: Existing workspace crates (`lanlock-proto`, `lanlock-core`, `lanlock-server`, `axum`, `axum-server` `tls-rustls`, `rcgen`, `chacha20poly1305`, `rusqlite`, `flate2`, `base64`, `sha2`, `ed25519-dalek`, `zeroize`, `reqwest`, `clap`, `tokio`) + 3 tiny pure-Rust crypto crates (`argon2 = "0.5"`, `hmac = "0.12"`, `sha1 = "0.10"`) for Pi Zero-safe Argon2id password/backup KDF and RFC 6238 TOTP 2FA

**Storage**: `SqliteServerStore` (`WAL`, `synchronous = FULL`, `0600` files) inside `--data-dir` (default `/var/lib/lanlock-server`) extended with `appliance_meta` and `audit_checkpoint` tables + atomic batch audit pruning

**Testing**: `cargo test --workspace` (`tests/integration_appliance_backup.rs`, `tests/integration_webui.rs`, unit tests in `lanlock-core::{appliance,audit}` and `lanlock-server::{auth,backup}`, plus all 58 existing Feature 001–003 tests), `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `bash -n deploy/pi-zero/install-pi-zero.sh`

**Target Platform**: Raspberry Pi Zero / Zero 2 W (Linux ARM, `<= 512 MB` RAM, SD/flash storage) and x86_64 Linux servers; `:7443` `CORE_UNLOCK_V1` wire protocol preserved untouched for v2 ESP32 companions

**Project Type**: Multi-crate Rust workspace (`server appliance binary` + `core library` + `embedded HTTPS Web UI` + `systemd deployment` + `docs/`)

**Performance Goals**: Idle RSS `< 100 MB` (target `< 30 MB`); `>= 10` concurrent booting clients without timeout or OOM (`SC-010`); full backup export + restore hardware migration `< 5 minutes` (`SC-011`)

**Constraints**: Zero hardcoded/default credentials; HTTPS-only management Web UI; zero external CDN/JS dependencies; 100% rejection of tampered/wrong-passphrase backups before live state mutation (`SC-012`); 100% unauthenticated management route rejection + audit logging (`SC-013`); Web UI completely optional/isolatable from `:7443` (`FR-029`)

**Scale/Scope**: Single-administrator v1 micro-appliance managing 1–500 enrolled clients, 1–5 off-site beacons, and bounded 10,000-entry signed audit logs

---

## Constitution Check

*GATE: Evaluated before Phase 0 research and re-checked post-Phase 1 design.*

| Principle | Compliance | Verification Plan |
| --- | --- | --- |
| **1. Split-Secret Mandate** | **PASS** | Server appliance state and `.llbak` backup archives contain ONLY encrypted local shares (`S_local`) — never beacon shares or reconstructed client LUKS keys. |
| **2. Secure by Default & Fail-Closed** | **PASS** | Refuses uninitialized startup by default; no default passwords; native `rustls` HTTPS on `--webui-bind`; strict session/lockout defaults (`15m/1h/3→30m`); `0600` key/backup files. |
| **3. Tiered Duress Discipline** | **PASS** | Web UI duress policy editing enforces the same `breakglass_confirmed` + exact double-confirmation phrase gate as the CLI/API; panic arm/clear requires authenticated session + CSRF + explicit confirmation. |
| **4. Constrained-Hardware Wire Protocol** | **PASS** | `:7443` `CORE_UNLOCK_V1` TCP unlock protocol is untouched (`esp32_sim_server.py` stays green); Web UI runs strictly on separate `--webui-bind` and can be disabled cleanly (`FR-029`). |
| **5. Minimal Early-Boot Footprint & Distro-Agnostic Core** | **PASS** | All appliance/Web UI/Argon2/TOTP/backup dependencies stay in `lanlock-core`/`lanlock-server` (zero bloat added to early-boot `lanlock-client` initramfs binary!). |
| **6. Mandatory Recoverability & Break-Glass** | **PASS** | Dedicated Argon2id + ChaCha20-Poly1305 `.llbak` backup export, non-destructive dry-run verify, atomic drop-in restore (`--keep-local-admin`/`--keep-local-tls`), plus local root `reset-admin` CLI. |
| **7. Spec-Driven Boundaries & Verification Gates** | **PASS** | `spec.md` stays technology-agnostic; automated tests cover 10-client concurrency, crash reopen, audit checkpoint pruning, HTTPS Web UI auth/TOTP/CSRF/lockout, and backup tamper/migration (`SC-010`–`SC-013`). |
| **8. Documentation Required** | **PASS** | Complete Pi Zero appliance, Web UI, TLS, password/TOTP reset, and backup migration manual added in `docs/server-appliance-and-webui.md` and linked from `docs/README.md` (`FR-032`). |

*Post-Design Gate Result*: **ALL 8 PRINCIPLES PASS — ZERO VIOLATIONS.**

---

## Project Structure

### Documentation (this feature)

```text
specs/004-server-appliance-webui-backup/
├── plan.md                                  # This file
├── research.md                              # Phase 0 decisions (Argon2id, TOTP, zero-CDN UI, .llbak, checkpoints)
├── data-model.md                            # Phase 1 entities & schemas
├── quickstart.md                            # Phase 1 runnable validation guide
├── contracts/
│   ├── webui-and-appliance-cli.md           # lanlock-server CLI & HTTPS Web UI route/security contracts
│   └── encrypted-backup-format.md           # .llbak Argon2id + ChaCha20-Poly1305 envelope specification
└── tasks.md                                 # Phase 2 output (/speckit-tasks)

docs/
├── README.md                                # Updated index linking Feature 004 manual
└── server-appliance-and-webui.md            # Pi Zero install, Web UI, TLS, reset-admin & backup runbook (FR-032)

deploy/pi-zero/
├── lanlock-server.service                   # Hardened systemd unit (MemoryMax=256M, auto-restart after power loss)
└── install-pi-zero.sh                       # Pi Zero ARM Linux installer script
```

### Source Code (repository root)

```text
crates/
├── lanlock-core/src/
│   ├── audit.rs          # Add AuditCheckpoint, sign_audit_checkpoint(), verify_audit_chain_with_checkpoint()
│   ├── appliance.rs      # SessionSecurityPreset, SessionSecurityConfig, AdminAccountRecord, ApplianceConfigRecord
│   ├── store.rs          # Add list_policies, list_local_shares, delete_beacon_relay, appliance_meta, audit_checkpoint, prune_audits_keep_newest(), replace_all_state()
│   └── lib.rs            # Export appliance module
└── lanlock-server/src/
    ├── auth.rs           # Argon2id password hashing/verify, RFC 6238 TOTP gen/verify/URI, WebSessionStore (CSRF + idle/max timeout), LoginThrottleState
    ├── appliance.rs      # DataDir init/load/reset-admin, self-signed rcgen LAN TLS cert generation, atomic 0600 file persistence
    ├── backup.rs         # .llbak export (Argon2id + ChaCha20-Poly1305 + gzip + AAD), dry-run verify(), staging-validated atomic restore()
    ├── health.rs         # Live off-site beacon reachability & latency probes (BeaconHealthStatus)
    ├── webui.rs          # Zero-CDN HTTPS axum Web UI (/setup, /login, /, /clients, /clients/{id}/policy, /audit, /beacons, /panic, /backup, /settings)
    ├── lib.rs            # Wire auth/session/backup/checkpoint/prune into ServerRuntimeState + spawn_server_webui_https()
    └── main.rs           # Subcommands: init, run (--webui-bind, --allow-web-init), reset-admin, backup {export,verify,restore}

tests/
├── integration_appliance_backup.rs   # US1 & US3: init, crash reopen, 10 concurrent clients (SC-010), audit pruning+checkpoint, .llbak export/verify/tamper/drop-in restore (SC-011, SC-012)
└── integration_webui.rs              # US2: --allow-web-init one-time setup, unauth denial+audit (SC-013), strict 3-fail lockout, CSRF, TOTP 2FA, live policy/client/beacon/panic/backup UI flows, UI-disabled isolation
```

**Structure Decision**: Keep all server appliance, authentication, Web UI, and backup logic inside `lanlock-server` (with shared storage/audit/config structs in `lanlock-core`) so the early-boot `lanlock-client` initramfs binary and `lanlock-proto` wire crate incur **zero** additional dependencies or size growth.

---

## Complexity Tracking

> No Constitution violations or unjustified complexity — all 8 principles pass cleanly.
