# Quickstart Validation Guide: LAN Lock Server Appliance (Pi Zero), Management Web UI & Encrypted Backup/Export

**Feature**: `004-server-appliance-webui-backup`  
**References**: [spec.md](./spec.md) · [plan.md](./plan.md) · [data-model.md](./data-model.md) · [contracts/webui-and-appliance-cli.md](./contracts/webui-and-appliance-cli.md) · [contracts/encrypted-backup-format.md](./contracts/encrypted-backup-format.md)

---

## Prerequisites

- **Rust toolchain**: `rustc >= 1.86` (verified on `1.101.0`), `cargo`, `rustfmt`, `clippy`
- **Operator manual**: [docs/server-appliance-and-webui.md](../../docs/server-appliance-and-webui.md)
- **Pi Zero deployment files**: [deploy/pi-zero/lanlock-server.service](../../deploy/pi-zero/lanlock-server.service), [deploy/pi-zero/install-pi-zero.sh](../../deploy/pi-zero/install-pi-zero.sh)

---

## 1. Automated Verification Suite (`SC-010` – `SC-013`)

```bash
source "$HOME/.cargo/env"
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
bash -n deploy/pi-zero/install-pi-zero.sh
cargo test --workspace
```

---

## 2. Targeted Feature 004 Validation Scenarios

### Scenario A — Appliance Init, Crash-Safe Reopen, Concurrent 10-Client Load & Audit Pruning (`US1`, `FR-024`, `FR-025`, `FR-031`, `SC-010`)

```bash
source "$HOME/.cargo/env"
cargo test --workspace --test integration_appliance_backup test_appliance_init_crash_reopen_10_concurrent_clients_and_audit_pruning -- --nocapture
```

Expected outcomes:
- Uninitialized `data_dir` refuses startup by default; `init` generates unique Ed25519 identity, 32-byte vault key, Argon2id admin hash, and LAN TLS cert/key (`0600`).
- Dropping and reopening the SQLite store simulates sudden power loss with zero corruption.
- **10 concurrent booting clients** complete split-secret unlock simultaneously without timeout or error (`SC-010`), while server RSS stays well under `100 MiB`.
- Bounded audit pruning trims entries above cap, writes a node-signed `AuditCheckpoint`, and passes `verify_audit_chain_with_checkpoint` offline.

### Scenario B — Authenticated HTTPS Web UI, TOTP 2FA, CSRF, Lockout & Live Management (`US2`, `FR-026`, `FR-031`, `SC-013`)

```bash
source "$HOME/.cargo/env"
cargo test --workspace --test integration_webui -- --nocapture
```

Expected outcomes:
- `--allow-web-init` one-time console setup token initializes a fresh server over HTTPS and permanently returns `404` on `/setup` afterward.
- Unauthenticated requests to `/`, `/clients`, `/audit`, `/beacons`, `/panic`, `/backup`, `/settings` are rejected (`303`/`401`) and logged (`SC-013`).
- Strict default lockout triggers after **3** consecutive failed logins (`429`/`423`), and local `reset-admin` clears lockout + resets password/TOTP.
- Authenticated session enforces CSRF token on all `POST` routes, supports enabling/verifying optional TOTP 2FA, generates enrollment tokens, views per-signal mismatch diagnostics in `/audit`, updates policy baseline, probes live beacon health, and triggers/clears panic mode—with changes taking immediate effect on `:7443`.
- Disabling the Web UI (omitting `--webui-bind`) leaves `:7443` client unlocks 100% unaffected (`FR-029`).

### Scenario C — Encrypted Backup Export, Tamper Rejection & Drop-In Hardware Migration (`US3`, `FR-027`, `FR-028`, `SC-011`, `SC-012`)

```bash
source "$HOME/.cargo/env"
cargo test --workspace --test integration_appliance_backup test_encrypted_backup_tamper_rejection_and_drop_in_hardware_migration -- --nocapture
```

Expected outcomes:
- Server A exports a `.llbak` archive encrypted with Argon2id + ChaCha20-Poly1305 (`0600`), containing zero plaintext LUKS keys.
- Dry-run `verify` passes on valid archive and rejects 100% of wrong-passphrase, header-tampered, ciphertext-tampered, and truncated archives without touching live server state (`SC-012`).
- Restoring onto brand-new Server B (both full drop-in and `--keep-local-admin`/`--keep-local-tls`) unlocks Server A's previously enrolled client on its very first boot against Server B with zero re-enrollment (`SC-011`).

---

## 3. Verified Release Build Footprint & Test Summary (`2026-12-27`)

- **Toolchain**: `rustc 1.101.0`, `cargo 1.101.0`, `rustfmt 1.12.0`, `clippy 0.1.101` (`unsafe_code = "forbid"` workspace-wide)
- **Lint & Format**:
  - `cargo fmt --all -- --check`: **PASS**
  - `cargo clippy --workspace --all-targets -- -D warnings`: **PASS (0 warnings)**
  - `bash -n deploy/pi-zero/install-pi-zero.sh`: **PASS**
- **Automated Test Suite (`cargo test --workspace`)**: **66/66 PASS (0 failed, 0 ignored)**
  - Feature 004 suites: `integration_appliance_backup` (2, incl. 10 concurrent clients, crash reopen, checkpointed audit pruning, tamper rejection & Server A→B hardware migration), `integration_webui` (2, incl. `--allow-web-init`, unauth audit, strict 3-fail lockout, CSRF, TOTP 2FA, live management, Web UI backup & UI-disabled isolation), `lanlock-server::{auth,backup}` (4 unit tests) — **8/8 PASS**
  - Feature 001–003 regression suites: **58/58 PASS** (incl. 100-scenario `SC-007` and `interop/esp32_sim_server.py`)
- **Release Binary Sizes (`cargo build --workspace --release`, unstripped)**:
  - `target/release/lanlock-client`: `10 MiB` (unchanged — zero server/Web UI dependency bloat)
  - `target/release/lanlock`: `12 MiB`
  - `target/release/lanlock-beacon`: `13 MiB`
  - `target/release/lanlock-server`: `18 MiB` (Pi Zero server appliance + embedded zero-CDN HTTPS Web UI + Argon2id/TOTP + `.llbak` backup engine)
