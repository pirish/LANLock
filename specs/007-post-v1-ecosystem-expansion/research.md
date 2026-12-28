# Phase 0 Research: Post-v1 Ecosystem Expansion (`007`)

**Date**: 2026-12-28  
**Feature**: [spec.md](spec.md)

---

## R1: ESP32 MicroPython Companion Firmware & Provisioning Format

- **Decision**: Implement the ESP32 companion as modular, zero-external-dependency MicroPython 1.22+ (and CPython 3.11+ runnable) firmware under `esp32/` speaking the exact v1 `CORE_UNLOCK_V1` (`0x0001`) wire protocol over TCP `:7443`, provisioned over USB/serial via a compact authenticated encrypted bundle format (`LANLOCK_ESP32_V1`: PBKDF2-HMAC-SHA256 + ChaCha20-Poly1305) exported and verified by `lanlock-server esp32-export|esp32-verify|esp32-import` and pushed via `esp32/provision.py`.
- **Rationale**:
  - Reuses and hardens the pure-Python RFC 7748 (X25519), RFC 8032 (Ed25519), RFC 8439 (ChaCha20-Poly1305), RFC 5869 (HKDF-SHA256), and RFC 8949 canonical CBOR primitives already proven against unmodified v1 Rust clients in `interop/esp32_sim_server.py`.
  - Runs identically on MicroPython ESP32 boards (ESP32, ESP32-S3, ESP32-C3) and under host CPython 3.11+ in automated CI tests without requiring physical microcontroller hardware or cross-compilers.
  - PBKDF2-HMAC-SHA256 (100,000 iterations by default, parameterized in header) + ChaCha20-Poly1305 uses only `hashlib.sha256` / `hmac` on MicroPython (where Argon2id is unavailable in RAM) and existing `hmac` + `sha2` + `chacha20poly1305` crates in `lanlock-server` (zero new Rust crates for ESP32 bundle support).
  - Atomic LittleFS/POSIX write-to-temp + rename protects companion bundle persistence against sudden power loss; ESP32 hardware Flash Encryption + Secure Boot v2 provisioning is documented and scripted via `esptool`/`espsecure`.
- **Alternatives Considered**:
  - *Compiled Rust `esp-idf` / `esp-rs`*: Adds heavy Xtensa/RISC-V LLVM toolchain setup and slows auditability; rejected per Clarification Q1.
  - *Wi-Fi captive-portal provisioning*: Introduces an unauthenticated RF onboarding surface violating Principle 2; rejected per Clarification Q1.
  - *Using Argon2id directly on ESP32*: Exceeds typical ESP32 heap budgets (19+ MiB) for MicroPython; PBKDF2-HMAC-SHA256 + high-entropy passphrase / device key achieves strong at-rest protection within < 4 KiB RAM.

## R2: On-Device ESP32 Attestation, Concurrency & Flash-Wear Controls

- **Decision**: Evaluate full core policy verification on-device (`mutual Ed25519 auth`, single-use bounded `ChallengeCache`, `hardware_id_hash`, LAN `gateway_mac` / `subnet_cidr` / `neighbor_macs` quorum, signed off-site beacon receipt signature + freshness + `ARMED_OK`/`LOCKDOWN`/`PANIC_DURESS`, client `strike_count` / `lockout_threshold` / `status`, and bounded ring-buffered Ed25519-signed audit entries). Advertise ONLY `CAP_CORE_UNLOCK_V1` (no `CAP_BEACON_RELAY`, no Watchdog client loop) and cap active TCP sessions (default `max_concurrent_sessions = 4`, returning transient `RateLimited` on overflow).
- **Rationale**:
  - Satisfies Clarification Q2 and Principles 1–4: an unmodified v1 client automatically contacts off-site beacons directly when `CAP_BEACON_RELAY` is not negotiated, while the ESP32 enforces complete attestation and lockout policy without risking OOM or flash exhaustion.
  - Keeping volatile challenge caches and bounded ring-buffered audit logs in RAM (flushing only state transitions like lockout/revocation via atomic rename) minimizes SPI flash erase cycles.
- **Alternatives Considered**:
  - *Share-release-only without local policy checks*: Weakens LAN topology attestation if a beacon receipt is reused within its TTL; rejected per Clarification Q2.
  - *Full HTTPS beacon relay + Watchdog loop on ESP32*: TLS certificate bundles + concurrent HTTP sockets exhaust ESP32 SRAM; rejected per Clarification Q2.

## R3: Server TUI Crate, Shared Management Boundary & Hybrid Local/Remote Modes

- **Decision**:
  1. Extract a shared `ServerManagementService` trait and `LocalManagementService` inside `crates/lanlock-server/src/management.rs` wrapping the existing `ServerRuntimeState`, `SqliteServerStore`, `AuthManager`, `backup::*`, `esp32::*`, and `WatchdogClientTracker`.
  2. Expose a JSON management API (`/api/v1/mgmt/*`) on the existing HTTPS Web UI router (`crates/lanlock-server/src/webui.rs`) backed by the exact same `LocalManagementService`, session cookie/token auth, Argon2id+TOTP verification, rate-limiting, and audit logging.
  3. Build a dedicated workspace crate `crates/lanlock-tui` (`lanlock-tui` binary, `#![forbid(unsafe_code)]`) using `ratatui` + `crossterm`, supporting:
     - **Default Local-Direct Mode** (`lanlock-tui --data-dir /var/lib/lanlock-server`): talks directly to `LocalManagementService` over SQLite WAL so it works over SSH or serial console even when `--webui-bind` is omitted (Web UI disabled).
     - **Optional Remote HTTPS Mode** (`lanlock-tui --remote-url https://... --server-fingerprint <sha256>`): connects via `RemoteManagementService` over `reqwest` + `rustls` with pinned TLS certificate / SHA-256 fingerprint verification.
- **Rationale**:
  - Placing `ratatui` + `crossterm` in a dedicated `lanlock-tui` crate adds **0 bytes** to `lanlock-client`, `lanlock-server`, `lanlock-beacon`, and `lanlock-watchdog` while giving first-class `80x24` terminal layout, `SIGWINCH` resize handling, alternate-screen cleanup on drop/panic (zero secrets leaked to terminal scrollback), and deterministic headless UI testing via `ratatui::backend::TestBackend`.
  - Sharing `ServerManagementService` across Web UI, local TUI, and remote TUI guarantees identical validation, destructive-duress double-confirmation, panic safeguards, and tamper-evident audit logging (`FR-047`, `SC-021`).
- **Alternatives Considered**:
  - *Remote HTTPS-only TUI*: Fails when operators disable the Web UI listener on hardened appliances; rejected per Clarification Q3.
  - *Raw ANSI escape sequences with `libc::tcsetattr`*: Violates workspace `#![forbid(unsafe_code)]` and is fragile across terminal emulators.

## R4: Debian (`initramfs-tools`) & Arch (`mkinitcpio`) Early-Boot Integration

- **Decision**: Reuse the unmodified `lanlock-client` binary across all three Linux families by adding a lightweight `lanlock-client keyscript` subcommand (outputs raw unlock key bytes to stdout for BusyBox `cryptsetup-initramfs` / `encrypt` hooks while monitoring stdin/console interrupt for immediate manual passphrase fallback) alongside the existing `lanlock-client askpass` subcommand (used by RHEL `dracut` and Arch `sd-encrypt`). Provide:
  - `initramfs-tools/` (`hooks/lanlock`, `scripts/init-premount/lanlock-net`, `scripts/local-bottom/lanlock-cleanup`, `lib/lanlock-keyscript`) + `InitramfsToolsAdapter` in `crates/lanlock-enroll/src/initramfs.rs`.
  - `mkinitcpio/` (`install/lanlock`, `hooks/lanlock` for BusyBox `encrypt`; `install/sd-lanlock` + `systemd/lanlock-askpass.service` for systemd `sd-encrypt`) + `MkinitcpioAdapter` in `crates/lanlock-enroll/src/initramfs.rs`.
  - Auto-detection plus explicit `--initramfs dracut|initramfs-tools|mkinitcpio|mkinitcpio-sd` CLI selector on `lanlock enroll` and `lanlock unenroll`.
- **Rationale**:
  - Satisfies Clarification Q4 and Constitution Principle 5 with zero protocol duplication and `< 15 KiB` added to `lanlock-client` (keeping release binary `<= 10 MiB`).
  - Native Debian `initramfs-tools` hooks and Arch `mkinitcpio` hooks automatically survive kernel package upgrades (`update-initramfs -u`, `mkinitcpio -P`), clean up early-boot network/temp artifacts before `switch-root`, and preserve interactive console passphrase fallback on outage or Ctrl+C.
- **Alternatives Considered**:
  - *Forcing `systemd-initrd` on Debian/Arch*: Breaks out-of-the-box Debian 12/13, Ubuntu LTS, and default BusyBox Arch installations; rejected per Clarification Q4.
  - *Separate distro-specific client binaries*: Duplicates protocol and crypto logic, violating Principle 5.

## R5: Clevis Pin & `systemd-cryptsetup` Token Plugin Architecture

- **Decision**:
  1. Add domain-separated split-secret KEK wrapping subcommands directly to the shared `lanlock-client` core:
     - `lanlock-client wrap-key --config <path> --volume <uuid> --adapter <clevis|systemd-cryptsetup>` — performs live split-secret server + off-site beacon unlock via `run_unlock_orchestrator`, derives `kek = HKDF-SHA256(ikm = unlock_key, salt = volume_uuid, info = "lanlock-adapter-kek-v1||" + adapter)`, AEAD-encrypts stdin payload using ChaCha20-Poly1305 with AAD binding `(adapter, client_id, volume_uuid)`, zeroizes KEK and plaintext immediately, and emits a compact JSON envelope containing ONLY non-secret binding metadata + AEAD ciphertext + nonce.
     - `lanlock-client unwrap-key --config <path>` — reads the JSON envelope from stdin, validates binding metadata, runs live `run_unlock_orchestrator` (enforcing verified opt-in duress BEFORE any key unwrap; failing closed on outage/mismatch), derives the KEK, AEAD-decrypts the payload, writes raw unwrapped bytes to stdout, and immediately zeroizes sensitive memory.
  2. **Clevis Pin (`adapters/clevis/`)**:
     - `lanlock-client clevis-encrypt --config <path> --volume <uuid>` and `lanlock-client clevis-decrypt --config <path>` perform RFC 7516 compact JWE (`alg: "dir"`, `enc: "A256GCM"`, `clevis: { "pin": "lanlock", "lanlock": <AdapterWrappedEnvelope> }`) directly in safe Rust using `aws-lc-rs` AES-256-GCM (already compiled into `lanlock-client` via `rustls`, zero new crates).
     - Thin POSIX shell pins `clevis-encrypt-lanlock` and `clevis-decrypt-lanlock` delegate strictly to `lanlock-client clevis-encrypt` / `clevis-decrypt` with zero Python, `jose`, or `openssl` runtime dependencies! Because the JWE Content Encryption Key (CEK) is wrapped by LAN Lock's live split-secret KEK, arbitrary payloads (including Clevis Shamir Secret Sharing `sss` shares combined with `tpm2`) encrypt and decrypt cleanly with zero plaintext secrets in LUKS2 headers.
  3. **`systemd-cryptsetup` LUKS2 Token Plugin (`adapters/systemd-cryptsetup/` + `crates/lanlock-enroll/src/adapters.rs`)**:
     - Define LUKS2 external token schema `type: "lanlock"` storing only non-secret binding metadata + AEAD-wrapped volume passphrase (managed via `lanlock token bind|validate|status|unbind` in safe Rust).
     - Provide a minimal, auditable ~160-line C99 `libcryptsetup-token-lanlock.c` (`cryptsetup_token_version`, `cryptsetup_token_validate`, `cryptsetup_token_dump`, `cryptsetup_token_open`, `cryptsetup_token_open_pin`, `cryptsetup_token_buffer_free`) that strictly `fork`/`exec`s `/usr/bin/lanlock-client unwrap-key` over pipes and scrubs buffers with `explicit_bzero`, keeping 100% of the Rust workspace `#![forbid(unsafe_code)]` with zero crypto/protocol duplication!
- **Rationale**:
  - Satisfies Clarification Q5, `FR-049`, `FR-050`, and Principles 1–3 & 6 while supporting real upstream Clevis SSS (`tpm2` + `lanlock`) and real `cryptsetup open --token-type lanlock` / `systemd-cryptsetup` workflows.
- **Alternatives Considered**:
  - *Rust `cdylib` implementing `libcryptsetup` C ABI*: Requires `unsafe` raw pointer dereferencing, conflicting with workspace `#![forbid(unsafe_code)]`.
  - *Storing raw unlock key or static key in LUKS2 token JSON*: Violates Principles 1 and 2; unconditionally prohibited.
