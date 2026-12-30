# LAN Lock Documentation

Operational guides, architecture references, and runbooks for **LAN Lock** — unattended, environment-attested split-secret LUKS decryption with joint-seizure defense.

## Guides

- **[Cloudflare Workers Deployment Guide (Off-Site Beacon & Watchdog)](./cloudflare-workers.md)**: Deploy `lanlock-beacon` and `lanlock-watchdog` as separate Rust WASM Cloudflare Workers with SQLite Durable Objects (`new_sqlite_classes`), scoped Beacon admin tokens, `lanlock-watchdog --remote-url` provisioning, blast-radius guidance, and mandatory-Bearer `/metrics`.
- **[Prometheus Metrics & Service Monitoring Guide](./monitoring-prometheus.md)**: Dedicated opt-in `/metrics` listeners (`lanlock-server`, `lanlock-beacon`, `lanlock-watchdog`), `/livez` + `/readyz` probes, Bearer/TLS hardening, Kubernetes `ServiceMonitor` & `PrometheusRule` integration, metric catalog, and starter alerting rules.
- **[Container Images & Kubernetes Helm Charts Guide](./containers-and-helm.md)**: Multi-arch GHCR Docker images (`lanlock-server`, `lanlock-beacon`, `lanlock-watchdog`) and hardened Kubernetes Helm charts (`charts/`) with off-site separation, PVC persistence, and OCI publishing.
- **[ESP32 / MicroPython Companion Server Guide](./esp32-companion.md)**: Sub-watt MicroPython `CORE_UNLOCK_V1` server companion, encrypted `LANLOCK_ESP32_V1` bundle export/migration, USB/serial provisioning, and ESP32 Flash Encryption / Secure Boot v2 hardening.
- **[Server Terminal User Interface (TUI) Guide](./server-tui.md)**: Headless keyboard-driven `lanlock-tui` (local-direct mode working with Web UI disabled, plus optional remote HTTPS mode with strict leaf TLS SHA-256 pinning).
- **[Debian (`initramfs-tools`) & Arch (`mkinitcpio`) Client Guide](./debian-arch-clients.md)**: Native Debian/Ubuntu `cryptsetup-initramfs` keyscript + console fallback and Arch BusyBox `encrypt` & systemd `sd-encrypt` modules reusing the shared `lanlock-client` core.
- **[Optional Clevis Pin & `systemd-cryptsetup` Adapter Guide](./clevis-systemd-cryptsetup.md)**: RFC 7516 JWE Clevis `lanlock` pin (standalone and 2-of-2 SSS `tpm2` + `lanlock`) and `libcryptsetup-token-lanlock.so` LUKS2 token plugin preserving split-secret, fail-closed, and duress guarantees.
- **[Lock-Server Verification Watchdog & Automated Dead-Man Switch](./watchdog-dead-man-switch.md)**: Off-site VPS deployment, Ed25519 challenge-response pairing, heartbeat/timeout sizing, Cloudflare/webhook/RFC 2136 TSIG DNS & off-site beacon lockdown actuators, HTTPS pre-trip alert webhooks, time-bounded maintenance snooze, and latched-trip recovery runbook.
- **[RHEL Anaconda Installer Plugin (Day-Zero Enrollment)](./anaconda-installer-plugin.md)**: Bootable `updates.img` and RPM packaging, interactive GUI/TUI day-zero walkthrough, `LLDESC1:` Enrollment Descriptors, complete Kickstart `%addon org_lanlock_enrollment` reference, bounded multi-use tokens, `LANLOCKBG2` asymmetric HTTPS escrow & offline recovery, token scrubbing verification, and install-failure recovery.
- **[LAN Lock Server Appliance (Pi Zero), Management Web UI & Encrypted Backup Guide](./server-appliance-and-webui.md)**: Pi Zero installation, hardened systemd setup, `init` vs. `--allow-web-init`, HTTPS Web UI & optional TOTP 2FA, local `reset-admin` recovery, SD-card checkpointed audit retention, and `< 5 minute` encrypted `.llbak` hardware migration.
- **[Tiered Foreign-Network Policy, Active Lockdown & Duress Handling](./tiered-policy-and-duress.md)**: Complete guide to the four-tier verdict engine (`ALLOW`, `SOFT_FAIL`, `LOCKOUT`, `DURESS`), Confirmed Hostile Rules, opt-in destructive duress safeguards, `< 2 minute` panic arm/clear/re-authorize runbook, M-of-N beacon quorum behavior, post-duress host actions, and offline tamper-evident audit chain verification.

## Feature Specifications & Contracts

- [Feature 001 — Split-Secret Unlock, Environmental Attestation & Off-Site Beacon Protocol](../specs/001-split-secret-unlock-protocol/spec.md)
- [Feature 002 — RHEL Dracut Early-Boot Client, Enrollment CLI & Break-Glass Recovery Package](../specs/002-rhel-dracut-client-enrollment/spec.md)
- [Feature 003 — Tiered Foreign-Network Policy, Active Lockdown & Duress Handling](../specs/003-tiered-policy-duress-lockdown/spec.md)
- [Feature 004 — LAN Lock Server Appliance (Pi Zero), Management Web UI & Encrypted Backup/Export](../specs/004-server-appliance-webui-backup/spec.md)
- [Feature 005 — RHEL Anaconda Installer Plugin for Day-Zero Enrollment](../specs/005-rhel-anaconda-installer-plugin/spec.md)
- [Feature 006 — Lock-Server Verification Watchdog & Automated Dead-Man Switch](../specs/006-watchdog-dead-man-switch/spec.md)
- [Feature 007 — Post-v1 Ecosystem Expansion (ESP32 Companion, Server TUI, Debian/Arch Clients, Clevis & `systemd-cryptsetup`)](../specs/007-post-v1-ecosystem-expansion/spec.md)
- [Feature 008 — Prometheus Metrics & Service Monitoring](../specs/008-prometheus-metrics-monitoring/spec.md)
- [Feature 009 — Cloudflare Workers Deployment (Off-Site Beacon & Watchdog)](../specs/009-cloudflare-workers-deployment/spec.md)

## Development & Pre-Commit Checks

Install and run the repository pre-commit hooks (Rust `rustfmt` + `clippy -D warnings`, Python `ruff` lint/security/format, Shell `shellcheck` + `bash -n`, TOML/YAML/JSON/XML validation, and private-key leak detection):

```bash
pre-commit install
pre-commit run --all-files
```

## CI/CD & Automatic Semantic Releases (GitHub Actions)

- **[CI Workflow](../.github/workflows/ci.yml)**: Runs on every push and pull request — Rust `fmt`/`clippy`/`cargo test --workspace`, Python `ruff` + `anaconda/tests`, `shellcheck`/`bash -n`, XML/TOML validation, and Anaconda `updates.img` build check.
- **[Release Workflow](../.github/workflows/release.yml)**: Runs on merge/push to `main` (and manual `workflow_dispatch`). After passing CI, [.github/scripts/calc-semver.py](../.github/scripts/calc-semver.py) computes the next semantic version from Conventional Commits (`!:` / `BREAKING CHANGE:` → major, `feat` → minor, `fix`/`perf`/`refactor` → patch; skips non-releasable `docs`/`chore`/`ci` commits unless forced), builds `linux-x86_64`, `linux-aarch64` (Pi Zero 2 W / ARM64 RHEL), `linux-armv6-pizero` (Pi Zero / Zero W server), and Anaconda `updates.img` overlays, generates `SHA256SUMS.txt`, pushes the annotated `vX.Y.Z` tag, and publishes a GitHub Release.
