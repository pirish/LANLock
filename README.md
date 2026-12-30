# LAN Lock

[![CI](https://github.com/pirish/LANLock/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/pirish/LANLock/actions/workflows/ci.yml)
[![Release](https://github.com/pirish/LANLock/actions/workflows/release.yml/badge.svg?branch=main)](https://github.com/pirish/LANLock/actions/workflows/release.yml)
[![Version](https://img.shields.io/github/v/release/pirish/LANLock?include_prereleases&sort=semver&label=version)](https://github.com/pirish/LANLock/releases)
[![Rust](https://img.shields.io/badge/rust-1.86%2B-orange.svg)](Cargo.toml)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](Cargo.toml)

**LAN Lock** provides unattended, environment-attested split-secret LUKS disk decryption on a trusted local network—surviving power outages and cold reboots automatically—while preventing decryption (and optionally enforcing controlled lockdown or opt-in duress) if both client hosts and the local key server are physically seized and booted on a foreign or spoofed network.

---

## Why LAN Lock?

Traditional Network-Bound Disk Encryption (NBDE) tools such as Tang/Clevis release unlock material to any machine on the local segment: if an attacker physically seizes both your servers **and** your local key server together, the disks unlock automatically in a forensic lab.

LAN Lock eliminates single-premises seizure failure through four core guarantees:

1. **Cryptographic Split-Secret Joint-Seizure Defense**: The local LAN Lock server **never** holds a complete standalone LUKS unlock key. Key reconstruction requires combining a local server share with at least `M`-of-`N` off-site beacon shares outside the physical premises (`HKDF-SHA256` + GF(2⁸) Shamir Secret Sharing).
2. **Multi-Signal Environmental Attestation & Fail-Closed Boot Safety**: Evaluates hardware identity (DMI/TPM2/NIC), local LAN topology (gateway MAC, subnet, neighbors, NTP/DNS), signed external IP/ASN beacon context receipts, and off-site signed canaries. Transient outages or missing signals fail closed safely to the local console LUKS passphrase prompt—never hanging and never destroying keys.
3. **Tiered Duress & Automated Dead-Man Switch**: Destructive LUKS actions are strictly opt-in, require explicit confirmation, and only execute on cryptographically signed, session-nonce-bound directives from confirmed hostile indicators or an authenticated panic trigger. An optional off-site **Verification Watchdog** trips DNS/HTTPS dead-man targets into non-destructive lockdown automatically if the local lock server goes silent.
4. **Mandatory Offline Recoverability**: Every enrollment requires a verified **Break-Glass Emergency Recovery Package** (supporting offline rescue unlock with zero network access), and the server appliance provides encrypted, tamper-evident `.llbak` backup/export & hardware migration.

---

## Architecture Overview

```text
  ┌──────────────────────────┐        TCP :7443 (CORE_UNLOCK_V1)        ┌─────────────────────────────┐
  │   Early-Boot Linux Host  │ ◄──────────────────────────────────────► │  Local LAN Lock Server      │
  │  dracut / initramfs-tools│  Mutual Ed25519 + X25519 + ChaCha20-AEAD │  Raspberry Pi Zero (Linux)  │
  │  mkinitcpio / Clevis /   │                                          │  or ESP32 (MicroPython)     │
  │  systemd-cryptsetup      │                                          │  (Holds LOCAL share only)   │
  └────────────┬─────────────┘                                          └──────────────┬──────────────┘
               │ HTTPS (direct or opaque relay)                                        │ Ed25519 check-ins
               ▼                                                                       ▼
  ┌──────────────────────────┐        Dead-Man Lockdown (HTTPS/DNS)     ┌─────────────────────────────┐
  │   Off-Site Beacon(s)     │ ◄─────────────────────────────────────── │  Verification Watchdog      │
  │   (Holds M-of-N REMOTE   │                                          │  (Standalone Off-Site VPS)  │
  │    shares + ASN/Panic)   │                                          │  Cloudflare / Webhook /     │
  └──────────────────────────┘                                          │  RFC 2136 TSIG DNS + Alerts │
                                                                        └─────────────────────────────┘
```

---

## Components

| Component | Path | Description |
| :--- | :--- | :--- |
| **Early-Boot Client** | [`crates/lanlock-client`](crates/lanlock-client) | Minimal initramfs binary (`lanlock-client`, `~8 MiB` stripped, `#![forbid(unsafe_code)]`) supporting `askpass`, `keyscript`, `unlock`, `wrap-key`/`unwrap-key`, and `clevis-encrypt`/`clevis-decrypt`. |
| **Enrollment & Lifecycle CLI** | [`crates/lanlock-enroll`](crates/lanlock-enroll) | `lanlock` CLI for `enroll`, `verify`, `rotate`, `breakglass-export`, `unenroll`, `panic`, `reauthorize`, `duress-policy`, `audit-verify`, and `token`. |
| **Server Appliance & Web UI** | [`crates/lanlock-server`](crates/lanlock-server) | Raspberry Pi Zero-class server (`lanlock-server`), HTTPS Management Web UI (Argon2id + optional TOTP 2FA), encrypted `.llbak` backup/restore, and `.llesp32` companion export. |
| **Server TUI** | [`crates/lanlock-tui`](crates/lanlock-tui) | Headless keyboard-driven Terminal UI (`lanlock-tui`) with local-direct mode (works with Web UI disabled) and optional remote HTTPS mode with leaf TLS SHA-256 pinning. |
| **Off-Site Beacon** | [`crates/lanlock-beacon`](crates/lanlock-beacon) | Lightweight external share & ASN/CIDR context receipt service (`lanlock-beacon`) with scoped panic and dead-man lockdown endpoints. |
| **Verification Watchdog** | [`crates/lanlock-watchdog`](crates/lanlock-watchdog) | Standalone off-site dead-man switch (`lanlock-watchdog`) monitoring `1..N` lock servers with Cloudflare/webhook/RFC 2136 TSIG DNS & HTTPS beacon actuators and alert webhooks. |
| **ESP32 Companion** | [`esp32/`](esp32) | Zero-dependency MicroPython 1.22+ companion speaking unmodified `CORE_UNLOCK_V1` with USB/serial encrypted bundle provisioning. |
| **Linux Distro Boot Modules** | [`dracut/`](dracut), [`initramfs-tools/`](initramfs-tools), [`mkinitcpio/`](mkinitcpio) | Native early-boot integrations for RHEL/Rocky/Alma/Fedora (`dracut`), Debian/Ubuntu (`initramfs-tools`), and Arch Linux (`mkinitcpio` BusyBox `encrypt` & systemd `sd-encrypt`). |
| **RHEL Anaconda Plugin** | [`anaconda/`](anaconda), [`deploy/anaconda/`](deploy/anaconda) | Modular D-Bus Anaconda installer addon (GUI/TUI spokes + Kickstart `%addon`) for day-zero enrollment and `LANLOCKBG2` asymmetric HTTPS break-glass escrow. |
| **Host Framework Adapters** | [`adapters/clevis/`](adapters/clevis), [`adapters/systemd-cryptsetup/`](adapters/systemd-cryptsetup) | Optional Clevis `lanlock` pin (composable in SSS `tpm2` + `lanlock` policies) and C99 `libcryptsetup-token-lanlock.so` LUKS2 token plugin. |
| **Containers & Helm Charts** | [`Dockerfile`](Dockerfile), [`charts/`](charts) | Multi-arch (`amd64`/`arm64`) GHCR images and hardened Kubernetes Helm v3 charts for `lanlock-server`, `lanlock-beacon`, and `lanlock-watchdog`. |
| **Cloudflare Workers** | [`workers/`](workers), [`crates/lanlock-workers-core`](crates/lanlock-workers-core) | Independently deployable Cloudflare Workers (`lanlock-beacon` and `lanlock-watchdog`) compiled to Rust WASM with SQLite Durable Objects (`new_sqlite_classes`). |

---

## Documentation

Start with the full documentation index at **[docs/README.md](docs/README.md)** or jump directly to a guide:

### Operational Guides
- **[Cloudflare Workers Deployment (Beacon & Watchdog)](docs/cloudflare-workers.md)** — Serverless Rust WASM + SQLite Durable Object deployments for `lanlock-beacon` and `lanlock-watchdog`, scoped tokens, remote Watchdog CLI provisioning, blast-radius guidance, and Bearer-protected `/metrics`.
- **[Prometheus Metrics & Service Monitoring](docs/monitoring-prometheus.md)** — Dedicated opt-in `/metrics` listeners, `/livez` + `/readyz` health probes, Kubernetes `ServiceMonitor`/`PrometheusRule` integration, metric catalog, and starter alerting rules.
- **[Container Images & Kubernetes Helm Charts](docs/containers-and-helm.md)** — Multi-arch GHCR Docker images (`lanlock-server`, `lanlock-beacon`, `lanlock-watchdog`) and Kubernetes Helm v3 deployments.
- **[Server Appliance (Pi Zero), Management Web UI & Encrypted Backup](docs/server-appliance-and-webui.md)** — Pi Zero setup, TLS/TOTP hardening, local admin recovery, and `< 5 minute` `.llbak` migration.
- **[Tiered Foreign-Network Policy, Active Lockdown & Duress Handling](docs/tiered-policy-and-duress.md)** — Four-tier verdicts (`ALLOW`, `SOFT_FAIL`, `LOCKOUT`, `DURESS`), confirmed hostile rules, panic runbook, and audit chain verification.
- **[Lock-Server Verification Watchdog & Automated Dead-Man Switch](docs/watchdog-dead-man-switch.md)** — Off-site VPS hosting, heartbeat/timeout sizing, DNS (Cloudflare, webhook, RFC 2136 TSIG) & beacon lockdown targets, alert webhooks, maintenance snooze, and latched-trip reset.
- **[RHEL Anaconda Installer Plugin (Day-Zero Enrollment)](docs/anaconda-installer-plugin.md)** — Bootable `updates.img`, RPM spec, `LLDESC1:` enrollment descriptors, Kickstart reference, and secret scrubbing.
- **[ESP32 / MicroPython Companion Server](docs/esp32-companion.md)** — Flashing, USB/serial `.llesp32` provisioning, migration, and ESP32 Flash Encryption / Secure Boot v2.
- **[Server Terminal User Interface (TUI)](docs/server-tui.md)** — SSH/serial local-direct administration, remote TLS-pinned mode, and keyboard shortcuts.
- **[Debian (`initramfs-tools`) & Arch (`mkinitcpio`) Clients](docs/debian-arch-clients.md)** — Early-boot hooks, `/etc/crypttab` keyscript, Arch BusyBox & systemd `sd-encrypt` setup, and lifecycle CLI.
- **[Optional Clevis Pin & `systemd-cryptsetup` Adapters](docs/clevis-systemd-cryptsetup.md)** — Standalone and 2-of-2 SSS (`tpm2` + `lanlock`) Clevis bindings and `libcryptsetup-token-lanlock.so` LUKS2 tokens.

### Specifications & Design Artifacts
- [001 — Split-Secret Unlock, Environmental Attestation & Off-Site Beacon Protocol](specs/001-split-secret-unlock-protocol/spec.md)
- [002 — RHEL Dracut Early-Boot Client, Enrollment CLI & Break-Glass Recovery Package](specs/002-rhel-dracut-client-enrollment/spec.md)
- [003 — Tiered Foreign-Network Policy, Active Lockdown & Duress Handling](specs/003-tiered-policy-duress-lockdown/spec.md)
- [004 — LAN Lock Server Appliance (Pi Zero), Management Web UI & Encrypted Backup/Export](specs/004-server-appliance-webui-backup/spec.md)
- [005 — RHEL Anaconda Installer Plugin for Day-Zero Enrollment](specs/005-rhel-anaconda-installer-plugin/spec.md)
- [006 — Lock-Server Verification Watchdog & Automated Dead-Man Switch](specs/006-watchdog-dead-man-switch/spec.md)
- [007 — Post-v1 Ecosystem Expansion (ESP32, Server TUI, Debian/Arch, Clevis & `systemd-cryptsetup`)](specs/007-post-v1-ecosystem-expansion/spec.md)
- [008 — Prometheus Metrics & Service Monitoring](specs/008-prometheus-metrics-monitoring/spec.md)
- [009 — Cloudflare Workers Deployment (Off-Site Beacon & Watchdog)](specs/009-cloudflare-workers-deployment/spec.md)

---

## Building & Testing from Source

Requires Rust `1.86+`, Python `3.11+`, and `gcc` (for the optional `libcryptsetup` C99 token plugin):

```bash
# Build all release binaries (stripped)
cargo build --workspace --release

# Run full Rust workspace test suite
cargo test --workspace

# Run Python test suites (ESP32 companion + RHEL Anaconda addon)
python3 -m unittest discover -s esp32/tests -v
PYTHONPATH=anaconda python3 -m unittest discover -s anaconda/tests -v

# Run repository linters & pre-commit checks
pre-commit install
pre-commit run --all-files
```

---

## License

Dual-licensed under **MIT** or **Apache-2.0** (see [Cargo.toml](Cargo.toml)).
