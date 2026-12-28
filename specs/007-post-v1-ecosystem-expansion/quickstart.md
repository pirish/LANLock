# Quickstart Validation Guide: Post-v1 Ecosystem Expansion (`007`)

**Feature**: [spec.md](spec.md) | **Plan**: [plan.md](plan.md)

This guide defines end-to-end verification commands proving all four post-v1 tracks (`US1`–`US4`, `SC-019`–`SC-022`) work cleanly with zero regressions on v1 (`001`–`006`).

---

## Prerequisites

```bash
source "$HOME/.cargo/env"
```

- Rust toolchain (`rustc` / `cargo` / `rustfmt` / `clippy` >= 1.86)
- Python 3.11+ (runs `esp32/` MicroPython-compatible companion & `clevis` pin integration tests)
- `gcc` (compiles and ABI-tests `adapters/systemd-cryptsetup/libcryptsetup-token-lanlock.c`)
- `pre-commit` (runs `shellcheck`, `bash -n`, `ruff`, `cargo fmt`, `cargo clippy`)

---

## Validation 1: ESP32 MicroPython Companion & Provisioning Bundle (`US1`, `SC-019`)

1. Run standalone Python unit tests for `esp32/` crypto, CBOR, bundle AEAD encryption, policy evaluation, lockout, ring-buffered signed audit, and mock USB/serial provisioning:
   ```bash
   python3 -m unittest discover -s esp32/tests -v
   ```
2. Run Rust ↔ ESP32 MicroPython end-to-end integration tests (exporting a `LANLOCK_ESP32_V1` bundle from `lanlock-server`, booting the `esp32/lanlock_server.py` companion, unlocking with an unmodified v1 `lanlock-client` + off-site beacon, verifying replay/tamper/foreign-network denial, concurrency cap, and bundle migration):
   ```bash
   cargo test --test integration_esp32_companion -- --nocapture
   ```
3. **Expected Outcome**: 100% pass; unmodified v1 Rust client unlocks cleanly against the ESP32 companion with zero client protocol changes; tampered/wrong-passphrase `.llesp32` bundles are rejected cleanly.

---

## Validation 2: Server TUI (Local-Direct & Remote HTTPS Modes) (`US2`, `SC-021`)

1. Run headless `ratatui::backend::TestBackend` unit tests and end-to-end TUI + shared `ServerManagementService` integration tests (both local-direct mode with Web UI completely disabled AND remote HTTPS mode with pinned fingerprint):
   ```bash
   cargo test -p lanlock-tui -- --nocapture
   cargo test --test integration_tui -- --nocapture
   ```
2. **Expected Outcome**:
   - Admin login (Argon2id + optional TOTP + strict lockout throttling) succeeds in both local-direct and remote HTTPS modes.
   - All 7 views render cleanly inside `80x24` terminals: Dashboard (including read-only Watchdog telemetry with zero reset/snooze controls), Clients (token issuance, lockout, re-enable, baseline update), Policies (double-confirmation for destructive duress), Audit (per-signal mismatch diagnostics + chain verification), Beacons/Watchdog, Backup/Export (`.llbak` + `.llesp32` with masked passphrase), and Panic Control (`CONFIRM PANIC`).
   - Every mutation emits identical signed audit events to the Web UI.

---

## Validation 3: Debian (`initramfs-tools`) & Arch (`mkinitcpio`) Client Modules (`US3`, `SC-020`)

1. Lint and syntax-check all distro shell hooks and scripts (`initramfs-tools/`, `mkinitcpio/`):
   ```bash
   pre-commit run shellcheck --files initramfs-tools/hooks/lanlock initramfs-tools/scripts/init-premount/lanlock-net initramfs-tools/scripts/local-bottom/lanlock-cleanup initramfs-tools/lib/lanlock-keyscript mkinitcpio/install/lanlock mkinitcpio/hooks/lanlock mkinitcpio/install/sd-lanlock
   ```
2. Run Rust integration tests covering `InitramfsToolsAdapter`, `MkinitcpioAdapter` (both BusyBox `encrypt` and systemd `sd-encrypt`), `lanlock-client keyscript` cold-boot unlock, staggered power-outage retry, immediate console override, offline fail-closed fallback, rollback on rebuild failure, and offline break-glass recovery:
   ```bash
   cargo test --test integration_distro_adapters -- --nocapture
   ```
3. **Expected Outcome**: 100% pass across Debian and Arch adapter matrices matching RHEL `dracut` behavior (`SC-020`).

---

## Validation 4: Clevis Pin & `systemd-cryptsetup` Token Plugin (`US4`, `SC-022`)

1. Run Rust + Clevis + C99 `libcryptsetup` token plugin integration tests (covering `lanlock-client wrap-key`/`unwrap-key`, standalone Clevis `lanlock` JWE round-trip, simulated 2-of-2 Clevis SSS `tpm2` + `lanlock` policy composition, `lanlock` LUKS2 token bind/validate/dump/open/unbind, compiled `libcryptsetup-token-lanlock.so` C ABI execution against mock `libcryptsetup`, fail-closed outage fallback, verified opt-in duress enforcement, and zero plaintext secret inspection of LUKS2 headers):
   ```bash
   cargo test --test integration_host_adapters -- --nocapture
   ```
2. **Expected Outcome**: 100% pass; LUKS2 token JSON and Clevis JWE headers contain zero plaintext keys/shares; fail-closed and verified duress guarantees remain 100% intact.

---

## Full Workspace Gate

```bash
source "$HOME/.cargo/env" \
  && cargo fmt --all -- --check \
  && cargo clippy --workspace --all-targets -- -D warnings \
  && cargo test --workspace \
  && python3 -m unittest discover -s esp32/tests -v \
  && cargo build --workspace --release \
  && ls -lh target/release/lanlock target/release/lanlock-client target/release/lanlock-server target/release/lanlock-beacon target/release/lanlock-watchdog target/release/lanlock-tui
```

Verify `target/release/lanlock-client` remains `<= 10 MiB` and all `pre-commit` hooks pass cleanly.
