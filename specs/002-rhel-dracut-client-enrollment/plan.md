# Implementation Plan: RHEL Dracut Early-Boot Client, Enrollment CLI & Break-Glass Recovery Package

**Branch**: `002-rhel-dracut-client-enrollment` | **Date**: 2026-12-27 | **Spec**: [spec.md](./spec.md)

**Input**: Feature specification from `/specs/002-rhel-dracut-client-enrollment/spec.md`

## Summary

Extend the LAN Lock Rust workspace with RHEL-family early-boot `dracut` integration, a guided Day-1/Day-2 enrollment and lifecycle CLI (`crates/lanlock-enroll` → `lanlock` binary), and verified offline Break-Glass Emergency Recovery Package generation. The early-boot `dracut/90lanlock` module runs `lanlock-client askpass` as a minimal `systemd-ask-password` agent (terminating before `initrd-switch-root.target` with zero post-boot daemon), allowing automatic split-secret unlock across root and secondary LUKS volumes while keeping the native console/IPMI/Plymouth passphrase prompt concurrently active. Core LUKS, initramfs, TPM 2.0/keyfile identity protection, and online-token/offline-bundle registration logic sit behind distro-agnostic traits so future Debian (`initramfs-tools`), Arch (`mkinitcpio`), and Clevis/`systemd-cryptsetup` adapters plug in cleanly, while rollback transactions, full-keyslot pre-flight checks, last-slot unenrollment guards, and strictly opt-in verified early-boot duress (`RevokeAutoSlot`/`WipeAllKeyslots`) guarantee zero accidental lockouts or false-positive data loss.

## Technical Context

**Language/Version**: Rust 1.86+ (Edition 2021, verified on 1.101.0) for `lanlock-enroll`, `lanlock-client`, `lanlock-server`, and `lanlock-beacon`; POSIX/Bash shell (`shellcheck`-clean) for `dracut/90lanlock/module-setup.sh` and systemd unit files.

**Primary Dependencies**: Existing workspace crates (`lanlock-proto`, `lanlock-core`, `lanlock-client`, `lanlock-server`, `lanlock-beacon`) plus `tar` & `flate2` (portable `.tar.gz` break-glass archives usable from any clean Linux rescue ISO with standard `tar`/`gzip`), `chacha20poly1305` + `hkdf` + `sha2` (optional break-glass archive encryption & header checksums), `zeroize` (memory scrubbing), `clap` (CLI subcommands), `axum` / `reqwest` (authenticated single-use enrollment token endpoints), `tokio` / `tokio-util` (async ask-password socket loop & cancellation).

**Storage**: Non-secret `/etc/lanlock/client.json` (Client Configuration Bundle), `/etc/lanlock/identity.tpm2.json` or `0600` `/etc/lanlock/identity.key`, `/etc/dracut.conf.d/90-lanlock.conf`, portable offline break-glass `.tar.gz` archives, and monotonic single-use SHA-256-hashed enrollment token stores on server & beacons. Zero LUKS unlock keys or split secret shares persisted in `/boot`, initramfs, or logs.

**Testing**: `cargo test --workspace`, `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `bash -n` + `shellcheck` on `dracut/90lanlock/module-setup.sh`, plus 3 dedicated integration test suites (`integration_askpass.rs`, `integration_enroll.rs`, `integration_lifecycle.rs`) exercising real UNIX `SOCK_DGRAM` ask-password sockets, live token-authenticated server/beacon enrollment, rollback, break-glass offline extraction/unlock, and opt-in duress.

**Target Platform**: RHEL 9+, Rocky Linux 9+, AlmaLinux 9+, Fedora (`dracut` + `systemd-cryptsetup` + LUKS1/LUKS2 via `cryptsetup`, optional TPM 2.0 via `tpm2-tools`), with distro-agnostic internal adapter traits for future Debian/Arch/Clevis support.

**Project Type**: Multi-crate Rust workspace extension (`crates/lanlock-enroll` + extensions to `lanlock-client`, `lanlock-server`, `lanlock-beacon`) + RHEL `dracut` early-boot module (`dracut/90lanlock/`).

**Performance Goals**: Unattended unlock completes in `< 10s` after link-up (`SC-001`/`SC-004`); staggered 60s power-outage recovery unlocks automatically within the 180s default retry budget; offline fallback reaches interactive console prompt within timeout `+ 5s` (`SC-005`, immediately on manual entry); offline break-glass rescue takes `< 5 minutes` (`SC-006`).

**Constraints**: Minimal `dracut` dependencies (`network crypt systemd`, conditional TPM2 tools only when `identity_key_mode == "tpm2"`); zero persistent post-boot daemon; zero hardcoded credentials; `unsafe_code = "forbid"`; strict secret zeroization on unlock/error/timeout.

**Scale/Scope**: Single- and multi-volume RHEL hosts (1–16 LUKS volumes per host, 1–16 off-site beacons), 5 CLI lifecycle subcommands (`enroll`, `verify`, `rotate`, `breakglass-export`, `unenroll`), 13 functional requirements (`FR-009`–`FR-021`), 4 success criteria (`SC-004`–`SC-007`).

## Constitution Check

*GATE: Evaluated before Phase 0 research and re-verified after Phase 1 design.*

| Principle / Rule | Pre-Design Gate | Post-Design Verification | Evidence in Plan & Artifacts |
|------------------|-----------------|--------------------------|------------------------------|
| **P1: Cryptographic Joint-Seizure Defense** | PASS | **PASS** | `ClientConfigBundle` (`/etc/lanlock/client.json` in initramfs) holds zero split shares and zero LUKS keys ([data-model.md](./data-model.md)). Online registration and `--offline-bundle` segregate `S_local` (server only) from `y_i` (beacons only). |
| **P2: Secure by Default & Fail-Closed Boot Safety** | PASS | **PASS** | `systemd-ask-password` agent leaves native console/IPMI prompt live concurrently and exits `0` on failure/timeout so boot never hangs or enters emergency mode ([contracts/dracut-askpass-contract.md](./contracts/dracut-askpass-contract.md)). All keys/passphrases wrapped in `Zeroizing`. |
| **P3: Tiered Duress Discipline** | PASS | **PASS** | `allow_duress_execution` defaults to `false`; early-boot LUKS duress (`RevokeAutoSlot` / `WipeAllKeyslots`) executes ONLY after local opt-in + verified active-nonce Ed25519 signature; missing/delayed signals never trigger duress ([research.md](./research.md)). |
| **P4: Minimal, Constrained-Hardware-Ready Wire Protocol** | PASS | **PASS** | Online enrollment management endpoints live on a separate HTTP/HTTPS admin router (never touching `:7443` `CORE_UNLOCK_V1`); `--offline-bundle` supports constrained ESP32 servers cleanly ([contracts/breakglass-and-enrollment-contract.md](./contracts/breakglass-and-enrollment-contract.md)). |
| **P5: Minimal Early-Boot Footprint & Distro-Agnostic Core** | PASS | **PASS** | `LuksBackend`, `InitramfsAdapter`, `KeyProtectionProvider`, and `RegistrationClient` traits isolate core logic in `crates/lanlock-enroll`; `dracut/90lanlock` pulls only minimal native binary and conditionally bundles TPM2 tools only when TPM sealing is active. |
| **P6: Mandatory Recoverability & Break-Glass Support** | PASS | **PASS** | Dedicated high-entropy random break-glass recovery key + LUKS header backup + plain-text rescue instructions verified against target volumes; enrollment refuses finalization without fingerprint confirmation or explicit `--confirm-escrow`; `unenroll` enforces last-slot safety guard. |
| **P7: Spec-Driven Boundaries & Verification Gates** | PASS | **PASS** | `spec.md` remains technology-agnostic; `plan.md`/contracts define concrete formats; [quickstart.md](./quickstart.md) mandates automated ask-password, enrollment, rollback, offline break-glass, rotation, unenroll, and duress-safety test suites. |
| **Prohibited Patterns ("Must-Never")** | PASS | **PASS** | Single-use CSPRNG SHA-256-hashed enrollment tokens (no hardcoded credentials); zero full unlock keys on server/beacon/`/boot`; zero destructive actions on transient outages; zero GUI/RHEL-only coupling in core crates. |

**Gate Result**: **ALL GATES PASSED** — zero Constitution violations.

## Project Structure

### Documentation (this feature)

```text
specs/002-rhel-dracut-client-enrollment/
├── plan.md                                             # This implementation plan
├── research.md                                         # Phase 0 architectural & security decisions
├── data-model.md                                       # Phase 1 config bundle, LUKS binding, break-glass & token models
├── quickstart.md                                       # Phase 1 validation guide (SC-004..SC-007)
├── contracts/
│   ├── cli-contract.md                                 # lanlock CLI subcommands & lanlock-client askpass exit codes
│   ├── dracut-askpass-contract.md                      # dracut/90lanlock hooks, systemd units & ask-password socket wire spec
│   └── breakglass-and-enrollment-contract.md           # Break-glass tarball layout, admin token API & --offline-bundle
├── checklists/
│   └── requirements.md                                 # Spec quality checklist (16/16 passed)
└── tasks.md                                            # Phase 2 output (/speckit-tasks — not created here)
```

### Source Code (repository root)

```text
Cargo.toml                                              # Add crates/lanlock-enroll + tar/flate2 workspace deps
crates/
├── lanlock-core/                                       # EXTENDED: Shared config, LUKS backend, TPM2/file key protection & token store
│   └── src/
│       ├── config.rs                                   # NEW: ClientConfigBundle, NetworkBootConfig, LuksKeyslotBinding
│       ├── luks.rs                                     # NEW: LuksBackend trait, CryptsetupLuksBackend, MockLuksBackend
│       ├── keyprotect.rs                               # NEW: KeyProtectionProvider trait, Tpm2KeyProvider, FileKeyProvider
│       └── tokens.rs                                   # NEW: Monotonic SHA-256 single-use EnrollmentTokenStore
├── lanlock-enroll/                                     # NEW: Distro-agnostic enrollment, break-glass, initramfs & CLI (depends on lanlock-core + lanlock-client)
│   ├── Cargo.toml
│   └── src/
│       ├── lib.rs                                      # Public library exports (reusable by future Anaconda plugin)
│       ├── breakglass.rs                               # Crockford Base32 recovery keygen, tar.gz/enc builder, verifier & instructions
│       ├── initramfs.rs                                # InitramfsAdapter trait, DracutAdapter, MockInitramfsAdapter
│       ├── registration.rs                             # RegistrationClient trait, OnlineTokenRegistrationClient, OfflineBundleWriter
│       ├── workflow.rs                                 # Atomic rollback-safe enroll, verify, rotate, breakglass-export, unenroll engines
│       └── main.rs                                     # `lanlock` CLI binary (enroll, verify, rotate, breakglass-export, unenroll)
├── lanlock-client/                                     # EXTENDED: Early-boot systemd-ask-password agent + duress execution (depends on lanlock-core only)
│   └── src/
│       ├── askpass.rs                                  # NEW: /run/systemd/ask-password INI parser, SOCK_DGRAM responder, watch/cancel loop
│       ├── duress.rs                                   # NEW: Verified opt-in LUKS duress executor (RevokeAutoSlot / WipeAllKeyslots)
│       ├── lib.rs                                      # Export askpass & duress modules
│       └── main.rs                                     # Subcommands: `unlock` (Feature 001 direct mode) + `askpass` (dracut agent) + TPM2/file unsealing
├── lanlock-server/                                     # EXTENDED: Separate token-authenticated enrollment admin HTTP/HTTPS router (`axum`)
│   ├── Cargo.toml                                      # Add `axum.workspace = true`
│   └── src/
│       ├── admin.rs                                    # NEW: POST /v1/admin/{enroll,rotate,revoke} (isolated from :7443 unlock TCP)
│       └── lib.rs                                      # Export admin router + token store
└── lanlock-beacon/                                     # EXTENDED: Token-authenticated beacon enrollment admin routes
    └── src/
        ├── admin.rs                                    # NEW: POST /v1/admin/{enroll,rotate,revoke}
        └── lib.rs                                      # Mount /v1/admin/* routes alongside /v1/beacon/exchange

dracut/
└── 90lanlock/                                          # NEW: Minimal RHEL 9+/Fedora dracut early-boot module
    ├── module-setup.sh                                 # Conditional TPM2 inclusion, minimal deps (network crypt systemd)
    ├── lanlock-luks-askpass.path                       # Triggers on /run/systemd/ask-password; conflicts switch-root
    └── lanlock-luks-askpass.service                    # Oneshot early-boot agent; zero post-boot daemon

tests/
├── integration_askpass.rs                              # US1/US2/SC-004/SC-005: Real UNIX SOCK_DGRAM askpass, multi-volume, boot race, manual override
├── integration_enroll.rs                               # US3/SC-006/SC-007: Guided enroll, token reuse rejection, break-glass offline unlock, rollback, offline-bundle
└── integration_lifecycle.rs                            # US4/SC-007: verify dry-run, rotate, breakglass-export, unenroll last-slot guard, opt-in duress
```

**Structure Decision**: Isolating Day-1/Day-2 enrollment, LUKS management, TPM/file key protection, break-glass archive packaging, and initramfs adapters inside `crates/lanlock-enroll` keeps `crates/lanlock-client` lean for early-boot initramfs deployment (zero `tar`/`flate2`/enrollment bloat inside the initramfs binary!) while making `lanlock-enroll` directly importable by the upcoming v1 Anaconda installer plugin without code duplication.

## Complexity Tracking

No Constitution violations requiring justification. Adding `crates/lanlock-enroll` specifically enforces Principle 5 (keeping the early-boot `lanlock-client` binary minimal) and Principle 6 (first-class break-glass and transactional enrollment safety).
