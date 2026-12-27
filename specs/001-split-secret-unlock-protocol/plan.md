# Implementation Plan: Split-Secret Unlock, Environmental Attestation & Off-Site Beacon Protocol

**Branch**: `001-split-secret-unlock-protocol` | **Date**: 2026-12-26 | **Spec**: [spec.md](./spec.md)

**Input**: Feature specification from `/specs/001-split-secret-unlock-protocol/spec.md`

## Summary

Implement LAN Lock's standalone split-secret unlock, environmental attestation, and off-site beacon protocol as a modular Rust workspace (`lanlock-proto`, `lanlock-core`, `lanlock-server`, `lanlock-beacon`, `lanlock-client`) plus a minimal MicroPython-compatible Python reference responder for constrained-hardware interoperability validation. The protocol combines a local LAN Lock server share (`S_local`) with an M-of-N Shamir GF(2^8) threshold quorum across independent interactive off-site beacons (`R_beacon`) via HKDF-SHA256 strictly in client volatile memory, uses pinned Ed25519 + ephemeral X25519 + ChaCha20-Poly1305 with monotonic-clock single-use nonces (immune to cold-boot RTC loss), supports deterministic `required`/`optional`/`hostile_indicator` and K-of-N group quorum attestation policies, provides direct-by-default beacon transport with optional capability-negotiated opaque server relay, enforces non-destructive fail-closed fallback (180s default retry budget with immediate console skip), and isolates a compact 8-byte-framed canonical CBOR `CORE_UNLOCK_V1` profile for future ESP32/MicroPython servers.

## Technical Context

**Language/Version**: Rust 1.86+ (Edition 2021) for core protocol, client, server, and beacon crates; Python 3.11+ with self-contained pure-Python RFC 8032 (Ed25519), RFC 7748 (X25519), and RFC 8439 (ChaCha20-Poly1305) primitives (zero third-party pip dependencies, directly MicroPython-portable) for the constrained-server interoperability reference responder.

**Primary Dependencies**: `ed25519-dalek` (Ed25519 identity/duress/canary signatures), `x25519-dalek` (ephemeral ECDH), `chacha20poly1305` (AEAD), `hkdf` & `sha2` (key schedule & transcript hashing), `zeroize` (volatile memory scrubbing), `rand` / `rand_core` (CSPRNG nonces/shares), `ciborium` & `serde` (canonical CBOR & audit JSONL), `tokio` (async TCP/HTTPS networking & cancellation), `axum`, `axum-server` (`tls-rustls` for native beacon HTTPS termination, with optional HTTP mode for TLS-terminating reverse proxies and loopback tests), `reqwest` (`rustls-tls` for beacon HTTPS client & HTTPS canary fetch), `rusqlite` (`bundled` SQLite 3 persistence), `ipnet` (IPv4/IPv6 CIDR matching), `thiserror` & `tracing` (structured error/event handling).

**Storage**: Embedded SQLite 3 (WAL mode, `0600` permissions) behind a `StateStore` trait for LAN Lock Server and Off-Site Beacon persistent identities, policies, audit events, and ChaCha20-Poly1305 encrypted shares; in-memory/flat-file store for tests and constrained reference responder. Zero secret persistence on client `/boot` or plaintext logs.

**Testing**: `cargo test --workspace` covering unit tests, cryptographic split-secret & negative security tests, joint-seizure simulation tests, power-outage/WAN-outage boot-race tests, K-of-N policy tests, and live cross-language Rust-client ↔ Python-minimal-server interoperability tests.

**Target Platform**: Linux x86_64 & ARM (`arm-unknown-linux-gnueabihf` / `aarch64-unknown-linux-gnu`) covering RHEL-family early-boot initramfs clients, Raspberry Pi Zero appliance server, and cloud/VPS Linux off-site beacons; wire-compatible with v2 ESP32/MicroPython companion servers.

**Project Type**: Multi-crate Rust protocol library + standalone network daemons (server & beacon) + early-boot client binary + constrained-server interoperability harness.

**Performance Goals**: End-to-end healthy-LAN unlock handshake `< 10 seconds` after link-up (`SC-001`; target `< 200 ms` on LAN + WAN RTT); immediate local console interrupt response `< 200 ms`.

**Constraints**: Max wire frame size `16 KiB`; server RSS `< 15 MB` on Raspberry Pi Zero (512 MB RAM); zero dependency on battery-backed RTC wall clocks for replay protection; zero secret bytes in logs, swap, or `/boot`; minimal native initramfs client footprint with no scripting runtime required at boot.

**Scale/Scope**: Homelab to small-office deployments (1–250 enrolled clients per LAN Lock server, 1–16 off-site beacons per client M-of-N quorum, 4 attestation signal categories, 13 functional requirements).

## Constitution Check

*GATE: Evaluated before Phase 0 research and re-verified after Phase 1 design.*

| Principle / Rule | Pre-Design Gate | Post-Design Verification | Evidence in Plan & Artifacts |
|------------------|-----------------|--------------------------|------------------------------|
| **P1: Cryptographic Joint-Seizure Defense** | PASS | **PASS** | Two-layer split (`S_local` on server + M-of-N GF(2^8) Shamir shares on off-site beacons) combined via HKDF-SHA256 only in client `Zeroizing` RAM ([research.md](./research.md), [data-model.md](./data-model.md)). E2E client↔beacon ChaCha20-Poly1305 protects shares even over `BEACON_RELAY`. |
| **P2: Secure by Default & Fail-Closed Boot Safety** | PASS | **PASS** | Mutual Ed25519 + ephemeral X25519 + ChaCha20-Poly1305 + 32-byte monotonic-TTL nonces ([contracts/wire-protocol.md](./contracts/wire-protocol.md)). Default 180s retry budget with immediate console skip exits cleanly to LUKS passphrase prompt; `SecretBytes` redacts all logs at compile time. |
| **P3: Tiered Duress Discipline** | PASS | **PASS** | Missing/delayed signals strictly classify as `Missing` (non-destructive retry, zero `strike_count`, zero duress). Duress tokens require opt-in `duress_armed` status + confirmed `hostile_indicator` or admin panic and are Ed25519-signed over both active handshake nonces ([contracts/attestation-policy-schema.md](./contracts/attestation-policy-schema.md)). |
| **P4: Minimal, Constrained-Hardware-Ready Wire Protocol** | PASS | **PASS** | Fixed 8-byte binary header with explicit `version_major`/`version_minor` + canonical integer-key CBOR (`<= 16 KiB`), capability bitmask separating `CORE_UNLOCK_V1` from optional `BEACON_RELAY`, validated against `interop/esp32_sim_server.py`. |
| **P5: Minimal Early-Boot Footprint & Distro-Agnostic Core** | PASS | **PASS** | Pure Rust `lanlock-proto` & `lanlock-core` behind collector/LUKS traits with zero RHEL/`dracut`/GUI coupling; compiles to a single compact native binary for initramfs. |
| **P6: Mandatory Recoverability & Break-Glass Support** | PASS | **PASS** | Protocol outputs only the dedicated auto-unlock key material via a clean seam without altering or touching administrator recovery keyslots; `StateStore` schema cleanly supports encrypted export/restore and enrollment escrow in sibling specs. |
| **P7: Spec-Driven Boundaries & Verification Gates** | PASS | **PASS** | `spec.md` stays technology-agnostic; `plan.md`/contracts specify all primitives; [quickstart.md](./quickstart.md) mandates automated unit, negative-security, joint-seizure, boot-race, policy, and constrained-interop test suites. |
| **Prohibited Patterns ("Must-Never")** | PASS | **PASS** | No full unlock keys stored on server/beacon/`/boot`; all DNS-TXT canaries and external IP/ASN receipts are Ed25519-signed; no duress on transient timeouts; no default credentials or unencrypted management interfaces. |

**Gate Result**: **ALL GATES PASSED** — zero Constitution violations.

## Project Structure

### Documentation (this feature)

```text
specs/001-split-secret-unlock-protocol/
├── plan.md                                  # This implementation plan
├── research.md                              # Phase 0 architecture & cryptographic decisions
├── data-model.md                            # Phase 1 domain entities, shares, state transitions
├── quickstart.md                            # Phase 1 end-to-end validation scenarios (SC-001..SC-006)
├── contracts/
│   ├── wire-protocol.md                     # 8-byte binary framing, CBOR payloads, relay & error codes
│   ├── beacon-api.md                        # Off-site beacon HTTPS/relay frames & signed DNS-TXT canary
│   └── attestation-policy-schema.md         # 4-category attestation bundle, K-of-N evaluator & JSONL audit
├── checklists/
│   └── requirements.md                      # Spec quality checklist (16/16 passed)
└── tasks.md                                 # Phase 2 output (/speckit-tasks — not created here)
```

### Source Code (repository root)

```text
Cargo.toml                                   # Rust workspace manifest
crates/
├── lanlock-proto/                           # Pure no-IO wire protocol, framing, CBOR, crypto & Shamir GF(2^8)
│   ├── Cargo.toml
│   └── src/
│       ├── lib.rs
│       ├── frame.rs                         # 8-byte binary header, 16 KiB limit, AEAD frame seal/open
│       ├── messages.rs                      # Canonical CBOR messages (0x01..0x04, 0x10..0x11, 0x21..0x24)
│       ├── crypto.rs                        # Ed25519, X25519, HKDF-SHA256, ChaCha20-Poly1305, SecretBytes
│       ├── shamir.rs                        # GF(2^8) M-of-N Shamir split/reconstruct + HKDF outer split
│       ├── handshake.rs                     # Client/Server & Client/Beacon transcript state machines
│       ├── canary.rs                        # Signed DNS-TXT & HTTPS canary parser/verifier
│       └── error.rs                         # Reason codes (u16) and protocol errors
├── lanlock-core/                            # Distro-agnostic policy engine, collectors, rate-limiter, audit
│   ├── Cargo.toml
│   └── src/
│       ├── lib.rs
│       ├── model.rs                         # ClientIdentity, AttestationPolicy, SignalRule, CategoryQuorum
│       ├── policy.rs                        # Deterministic required/optional/hostile + K-of-N evaluator
│       ├── ratelimit.rs                     # Monotonic rate limiter & transient vs. auth/mismatch strike logic
│       ├── store.rs                         # StateStore trait, encrypted share wrapper, SQLite & in-memory impls
│       ├── audit.rs                         # Compile-time redacted JSONL + SQLite AuditEvent writer
│       └── collectors/
│           ├── mod.rs                       # HardwareCollector, LanCollector, ExternalContext, Canary traits
│           ├── linux.rs                     # Pure Linux sysfs/procfs/netlink/SNTP collectors (no heavy tools)
│           └── canary.rs                    # Live HTTPS & minimal UDP DNS-TXT canary fetcher + verifier
├── lanlock-server/                          # Standalone LAN Lock protocol server daemon (Pi Zero target)
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs                          # TCP listener (:7443), monotonic challenge store, config loader
│       ├── session.rs                       # CORE_UNLOCK_V1 session handler + audit emission
│       └── relay.rs                         # Optional BEACON_RELAY handler (pre-registered beacon allowlist)
├── lanlock-beacon/                          # Standalone off-site interactive beacon daemon
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs                          # Native rustls HTTPS /v1/beacon/exchange listener (axum-server) + optional reverse-proxy/loopback HTTP mode
│       ├── asn.rs                           # IPv4/IPv6 CIDR + BGP ASN lookup adapter & test fixture table
│       └── handler.rs                       # Challenge/receipt signing, origin/dead-man/rate-limit checks, panic duress, share release
└── lanlock-client/                          # Early-boot protocol client library + native CLI binary
    ├── Cargo.toml
    └── src/
        ├── main.rs                          # CLI entrypoint, EXIT_FALLBACK_CONSOLE (10), console interrupt, single/multi-volume key output
        ├── orchestrator.rs                  # Concurrent server + M-of-N beacon unlock, per-volume HKDF derivation & 180s backoff loop
        └── transport.rs                     # TCP server client, direct HTTPS beacon client, relay adapter

interop/
└── esp32_sim_server.py                      # Minimal zero-dependency pure-Python MicroPython-portable responder (CORE_UNLOCK_V1 only)

tests/
├── integration_unlock.rs                    # US1 / SC-001: Direct + relayed unlock, latency, share redaction
├── integration_seizure.rs                   # US2 / SC-002: Foreign ASN, offline DB+/boot theft, relay MitM
├── integration_security.rs                  # US1 / SC-003: Replay, tampering, truncation, RTC skew, forged duress
├── integration_outage.rs                    # US1 / SC-004: Boot races, 1-of-2 failover, console skip, lockout
├── integration_policy.rs                    # US3 / SC-006: Dynamic IP/ASN, K-of-N quorum, opt-in duress
└── integration_esp32_interop.rs             # US4 / SC-005: Rust client vs. esp32_sim_server.py + version check
```

**Structure Decision**: A 5-crate Rust workspace cleanly isolates pure wire/crypto primitives (`lanlock-proto`) and distro-agnostic policy/storage/collector logic (`lanlock-core`) from the three runtime binaries (`lanlock-server`, `lanlock-beacon`, `lanlock-client`). This guarantees strict separation between the core unlock protocol and future management UIs/installers (Principles 4 & 5), enables clean unit and integration testing across trust boundaries (Principle 7), and allows sibling features (Pi Zero Web UI, Watchdog, RHEL `dracut` & Anaconda integration) to import `lanlock-proto` and `lanlock-core` directly without duplication.

## Complexity Tracking

No Constitution violations requiring justification. All five workspace crates map directly to distinct trust boundaries or constitutional separation mandates (wire/crypto, distro-agnostic core, local server, off-site beacon, early-boot client).
