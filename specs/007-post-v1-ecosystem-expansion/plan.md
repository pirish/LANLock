# Implementation Plan: Post-v1 Ecosystem Expansion (Roadmap Specifications)

**Branch**: `007-post-v1-ecosystem-expansion` | **Date**: 2026-12-28 | **Spec**: [spec.md](spec.md)

**Input**: Feature specification from `specs/007-post-v1-ecosystem-expansion/spec.md`

---

## Summary

Deliver all four post-v1 LAN Lock ecosystem expansion tracks cleanly atop the existing v1 foundation (`001`–`006`) without modifying the `:7443` `CORE_UNLOCK_V1` wire protocol or bloating `lanlock-client`:

1. **ESP32 / MicroPython Companion (`US1`)**: Modular, zero-external-dependency MicroPython 1.22+ (and CPython 3.11+ runnable) firmware (`esp32/`) implementing full on-device `CORE_UNLOCK_V1` policy verification, bounded concurrency, ring-buffered signed audit, and atomic `LANLOCK_ESP32_V1` encrypted bundle persistence; paired with `lanlock-server esp32-export|esp32-verify|esp32-import` and USB/serial provisioning CLI (`esp32/provision.py`).
2. **Server TUI (`US2`)**: Shared `ServerManagementService` trait (`crates/lanlock-server/src/management.rs`) backing Web UI HTML, a new `/api/v1/mgmt/*` HTTPS JSON API, and a dedicated `#![forbid(unsafe_code)]` Rust crate `crates/lanlock-tui` (`ratatui` + `crossterm`) supporting **hybrid local-direct** (default, works over SSH/serial with Web UI disabled) and **optional remote HTTPS** modes with 100% behavioral & audit parity.
3. **Debian (`initramfs-tools`) & Arch (`mkinitcpio`) Client Modules (`US3`)**: Native distro hooks (`initramfs-tools/`, `mkinitcpio/` for both BusyBox `encrypt` and systemd `sd-encrypt`), a lightweight `lanlock-client keyscript` subcommand, and `InitramfsToolsAdapter` / `MkinitcpioAdapter` in `crates/lanlock-enroll/src/initramfs.rs` with auto-detection and atomic rollback.
4. **Optional Clevis Pin & `systemd-cryptsetup` Adapters (`US4`)**: Domain-separated split-secret KEK wrapping (`lanlock-client wrap-key` / `unwrap-key`) and built-in RFC 7516 compact `A256GCM` JWE (`lanlock-client clevis-encrypt` / `clevis-decrypt` using `aws-lc-rs` already linked via `rustls`), wrapped by thin zero-dependency POSIX shell Clevis pins (`adapters/clevis/clevis-encrypt-lanlock` & `clevis-decrypt-lanlock`, directly composable with Clevis SSS `tpm2` + `lanlock`), safe-Rust `lanlock token` CLI (`crates/lanlock-enroll/src/adapters.rs`), and an auditable C99 `libcryptsetup-token-lanlock.c` plugin (`adapters/systemd-cryptsetup/`) delegating exclusively to `lanlock-client unwrap-key`.

---

## Technical Context

**Language/Version**:
- Rust `1.86+` (Edition 2021, workspace `#![forbid(unsafe_code)]`, `unused_must_use = "deny"`, `clippy::all = "warn"`)
- MicroPython `1.22+` / CPython `3.11+` stdlib-only (`esp32/`)
- POSIX `/bin/sh` & Bash (`initramfs-tools/`, `mkinitcpio/`, `adapters/clevis/`)
- C99 (`adapters/systemd-cryptsetup/libcryptsetup-token-lanlock.c` thin `libcryptsetup` ABI shim)

**Primary Dependencies**:
- Existing workspace crates (`lanlock-proto`, `lanlock-core`, `lanlock-server`, `lanlock-client`, `lanlock-enroll`, `axum`, `reqwest`, `rusqlite`, `chacha20poly1305`, `ed25519-dalek`, `hkdf`, `hmac`, `sha2`, `clap`, `zeroize`)
- Only 2 new Cargo dependencies, isolated strictly to the new `crates/lanlock-tui` crate: `ratatui = "0.29"` and `crossterm = "0.28"` (0 bytes added to `lanlock-client`, `lanlock-server`, `lanlock-beacon`, or `lanlock-watchdog`)
- Zero third-party Python dependencies for `esp32/` (stdlib only) and zero Python/`jose`/`openssl` dependencies for `adapters/clevis/` (thin POSIX shell pins invoke `lanlock-client clevis-encrypt` / `clevis-decrypt`, using `aws-lc-rs` AES-256-GCM already in `lanlock-client`'s `rustls` tree!)
- Remote HTTPS TUI TLS pinning uses a safe-Rust custom `rustls::client::danger::ServerCertVerifier` verifying leaf certificate SHA-256 DER digest via `reqwest::ClientBuilder::use_preconfigured_tls` (never disabling TLS verification)

**Storage**:
- ESP32: Atomic LittleFS/POSIX encrypted `LANLOCK_ESP32_V1` bundle (`.llesp32`) + volatile RAM challenge cache & ring-buffered signed audit
- Server TUI: Shared SQLite WAL (`SqliteServerStore`) in local-direct mode; zero local persistent state in remote HTTPS mode
- Distro & Host Adapters: Non-secret `/etc/lanlock/client.json`, distro initramfs drop-ins, and non-secret LUKS2 token metadata + AEAD-wrapped ciphertext only

**Testing**:
- `cargo test --workspace` (unit tests + 4 new integration test suites: `integration_esp32_companion.rs`, `integration_tui.rs`, `integration_distro_adapters.rs`, `integration_host_adapters.rs`)
- `python3 -m unittest discover -s esp32/tests -v`
- `gcc` compile & mock `libcryptsetup` ABI test inside `integration_host_adapters.rs`
- `pre-commit` (`ruff`, `shellcheck`, `bash -n`, `cargo fmt`, `cargo clippy -D warnings`)

**Target Platform**:
- ESP32 / ESP32-S3 / ESP32-C3 (MicroPython 1.22+)
- Linux `x86_64`, `aarch64`, `armv6` (Raspberry Pi Zero) for `lanlock-tui` & server CLI
- Debian 12/13, Ubuntu 22.04/24.04 LTS (`initramfs-tools`), Arch Linux (`mkinitcpio` BusyBox & systemd), RHEL 9+/Fedora (Clevis & `systemd-cryptsetup`)

**Project Type**: Multi-crate Rust workspace + MicroPython companion firmware + Linux initramfs & LUKS2 host-framework adapters

**Performance Goals**:
- ESP32 companion unlock handshake completes well within v1 client IO timeout with bounded concurrency (default 4 active sessions) and `< 128 KiB` working heap
- `lanlock-tui` idles `< 25 MiB` RAM on Pi Zero and renders cleanly at `80x24`
- `lanlock-client` release binary footprint remains `<= 10 MiB` after adding `keyscript`, `wrap-key`, and `unwrap-key`

**Constraints**:
- Zero changes to `:7443` `CORE_UNLOCK_V1` wire protocol
- Zero `unsafe` Rust code across the entire Cargo workspace
- Zero plaintext secrets in ESP32 cleartext headers, LUKS2 token JSON, Clevis JWE headers, or TUI terminal scrollback
- Strictly fail-closed defaults and zero false-positive LUKS destruction across all 4 tracks

**Scale/Scope**:
- 1 new Rust workspace crate (`crates/lanlock-tui`)
- 1 MicroPython firmware package (`esp32/`)
- 2 Linux initramfs adapter directories (`initramfs-tools/`, `mkinitcpio/`)
- 2 host decryption adapter directories (`adapters/clevis/`, `adapters/systemd-cryptsetup/`)
- 4 operator documentation guides + `docs/README.md` index update + release packaging updates

---

## Constitution Check

*Pre-Design Gate (before Phase 0) & Post-Design Gate (after Phase 1):*

| Principle | Pre-Design | Post-Design | Verification Basis |
| :--- | :---: | :---: | :--- |
| **1. Cryptographic Joint-Seizure Defense** | PASS | PASS | ESP32 companion stores ONLY `local_share` (never standalone LUKS keys); Clevis & `systemd-cryptsetup` derive KEK solely from live server + off-site beacon split shares. |
| **2. Secure by Default & Fail-Closed Boot Safety** | PASS | PASS | No Wi-Fi captive portal on ESP32; no default credentials in TUI; alternate screen + `Zeroizing<String>` masks; zero plaintext secrets in LUKS2/JWE headers; Debian/Arch/Clevis/`systemd-cryptsetup` all fail closed to manual passphrase. |
| **3. Tiered Duress Discipline** | PASS | PASS | ESP32 soft-fail never increments strikes or wipes; Clevis & `systemd-cryptsetup` delegate verified opt-in duress (default `fail_closed_only`) to shared `lanlock-client` core; TUI enforces explicit typed confirmation for destructive duress & panic. |
| **4. Constrained-Hardware Wire Protocol** | PASS | PASS | ESP32 implements exact `CORE_UNLOCK_V1` (`0x0001`), tested live against unmodified v1 Rust client (`SC-019`). |
| **5. Minimal Early-Boot & Distro-Agnostic Core** | PASS | PASS | Debian `initramfs-tools`, Arch `mkinitcpio`, Clevis, and `systemd-cryptsetup` all wrap the single `lanlock-client` binary (`<= 10 MiB`), with zero duplicated protocol logic and zero residual post-boot daemons. |
| **6. Mandatory Recoverability & Break-Glass** | PASS | PASS | `lanlock-server esp32-export|verify|import` provides authenticated encrypted migration; Debian/Arch enrollment & `lanlock token bind` preserve manual recovery keyslots and verified break-glass packages. |
| **7. Spec-Driven Boundaries & Verification Gates** | PASS | PASS | Every track has unit + end-to-end integration tests covering nominal boot, power-outage fallback, tamper/replay rejection, and foreign-network denial. |
| **8. Documentation Required** | PASS | PASS | Dedicated operator guides (`docs/esp32-companion.md`, `docs/server-tui.md`, `docs/debian-arch-clients.md`, `docs/clevis-systemd-cryptsetup.md`) linked from `docs/README.md`. |
| **Prohibited Patterns** | PASS | PASS | Zero hardcoded credentials, zero plaintext secrets on disk/flash/headers, zero unauthenticated triggers, zero unsafe Rust. |

No Constitution violations require justification.

---

## Project Structure

### Documentation (this feature)

```text
specs/007-post-v1-ecosystem-expansion/
├── plan.md
├── research.md
├── data-model.md
├── quickstart.md
├── contracts/
│   ├── esp32-companion-and-bundle.md
│   ├── tui-and-management-api.md
│   └── distro-initramfs-and-host-adapters.md
├── checklists/
│   └── requirements.md
└── tasks.md                 # Created by /speckit-tasks
```

### Source Code (repository root)

```text
Cargo.toml                                     # Add crates/lanlock-tui member + ratatui/crossterm workspace deps

crates/lanlock-server/src/
├── esp32.rs                                   # LANLOCK_ESP32_V1 PBKDF2+ChaCha20-Poly1305 export/verify/import
├── management.rs                              # Shared ServerManagementService trait + LocalManagementService
├── webui.rs                                   # Add /api/v1/mgmt/* JSON API backed by LocalManagementService
├── lib.rs                                     # Export esp32 & management modules
└── main.rs                                    # Add esp32-export, esp32-verify, esp32-import subcommands

crates/lanlock-tui/
├── Cargo.toml                                 # Standalone lanlock-tui binary (ratatui + crossterm, #![forbid(unsafe_code)])
└── src/
    ├── lib.rs                                 # RemoteManagementService (HTTPS + TLS pin) & TUI exports
    ├── app.rs                                 # Stateful 7-tab TUI controller, auth flow, confirmation modals
    ├── ui.rs                                  # Responsive 80x24 ratatui renderer (zero scrollback leaks)
    └── main.rs                                # lanlock-tui CLI (--data-dir local default / --remote-url optional)

crates/lanlock-client/src/
├── adapters.rs                                # Domain-separated HKDF-SHA256 KEK wrap/unwrap + RFC 7516 A256GCM JWE
├── lib.rs                                     # Export adapters module
└── main.rs                                    # Add keyscript, wrap-key, unwrap-key, clevis-encrypt, clevis-decrypt subcommands

crates/lanlock-enroll/src/
├── initramfs.rs                               # Add InitramfsToolsAdapter & MkinitcpioAdapter + auto-detection
├── adapters.rs                                # LUKS2 type="lanlock" token & Clevis binding lifecycle manager
├── lib.rs                                     # Export adapters module
└── main.rs                                    # Add --initramfs selector + `lanlock token bind|validate|status|unbind`

esp32/
├── lanlock_crypto.py                          # MicroPython/CPython pure RFC 7748/8032/8439/5869 + PBKDF2-HMAC-SHA256
├── lanlock_cbor.py                            # Deterministic canonical CBOR + 8-byte LL framing
├── lanlock_bundle.py                          # Atomic LANLOCK_ESP32_V1 encrypted bundle loader/writer
├── lanlock_policy.py                          # Full core on-device policy evaluator, lockout & signed ring audit
├── lanlock_server.py                          # Bounded-concurrency CORE_UNLOCK_V1 TCP responder + serial RPC handler
├── boot.py                                    # ESP32 station Wi-Fi/Ethernet bring-up with exponential reconnect
├── main.py                                    # ESP32 MicroPython entrypoint
├── provision.py                               # USB/serial CLI (push/pull/status/audit) + mock transport for tests
├── flash_and_provision.sh                     # Helper script for MicroPython flashing & ESP32 flash encryption
└── tests/
    └── test_esp32_companion.py                # Standalone Python unit tests

initramfs-tools/
├── hooks/lanlock                              # Debian/Ubuntu initramfs-tools hook (survives kernel upgrades)
├── scripts/init-premount/lanlock-net          # Early-boot DHCP/static networking
├── scripts/local-bottom/lanlock-cleanup       # Pre-switch-root teardown
└── lib/lanlock-keyscript                      # crypttab keyscript wrapping lanlock-client + askpass fallback

mkinitcpio/
├── install/lanlock                            # Arch BusyBox encrypt build hook
├── hooks/lanlock                              # Arch BusyBox encrypt runtime & cleanup hook
├── install/sd-lanlock                         # Arch systemd sd-encrypt build hook
└── systemd/lanlock-askpass.service            # Transient systemd-ask-password agent unit

adapters/
├── clevis/
│   ├── clevis-encrypt-lanlock                 # RFC 7516 compact JWE pin wrapping CEK via lanlock-client wrap-key
│   ├── clevis-decrypt-lanlock                 # JWE decrypt pin calling lanlock-client unwrap-key
│   └── clevis-luks-lanlock-setup.sh           # Helper preserving recovery slots & SSS tpm2+lanlock composition
└── systemd-cryptsetup/
    ├── libcryptsetup-token-lanlock.c          # Auditable C99 libcryptsetup v2 token plugin delegating to lanlock-client
    ├── Makefile                               # Builds libcryptsetup-token-lanlock.so
    └── mock_libcryptsetup.h                   # Minimal ABI test header for CI validation without root LUKS devices

tests/
├── integration_esp32_companion.rs             # US1 / SC-019 end-to-end Rust client <-> ESP32 companion + bundle tests
├── integration_tui.rs                         # US2 / SC-021 local-direct + remote-HTTPS TUI & management parity tests
├── integration_distro_adapters.rs             # US3 / SC-020 Debian initramfs-tools & Arch mkinitcpio adapter/keyscript tests
└── integration_host_adapters.rs               # US4 / SC-022 Clevis JWE/SSS + libcryptsetup C ABI token integration tests

docs/
├── esp32-companion.md                         # FR-052(a)
├── server-tui.md                              # FR-052(b)
├── debian-arch-clients.md                     # FR-052(c)
├── clevis-systemd-cryptsetup.md               # FR-052(d)
└── README.md                                  # Updated documentation index

.github/workflows/
├── ci.yml                                     # Add esp32/tests unittest run & shellcheck coverage for new scripts
└── release.yml                                # Package lanlock-tui, esp32/, initramfs-tools/, mkinitcpio/, adapters/
```

---

## Complexity Tracking

No Constitution violations; all additions isolate optional dependencies (`ratatui`/`crossterm` confined to `crates/lanlock-tui`, C99 `libcryptsetup` ABI shim confined to `adapters/systemd-cryptsetup/`) while keeping the core protocol, `lanlock-client` footprint (`<= 10 MiB`), and `#![forbid(unsafe_code)]` workspace invariant intact.
