# Phase 0 Research: Split-Secret Unlock, Environmental Attestation & Off-Site Beacon Protocol

**Feature**: `001-split-secret-unlock-protocol`  
**Date**: 2026-12-26  
**Status**: Complete (all technical unknowns resolved)

## 1. Implementation Language & Workspace Architecture

- **Decision**: Use **Rust (1.86+, Edition 2021)** organized as a modular Cargo workspace (`lanlock-proto`, `lanlock-core`, `lanlock-server`, `lanlock-beacon`, `lanlock-client`) paired with a minimal **Python 3** (MicroPython-compatible subset) reference responder (`interop/esp32_sim_server.py`) for `US4` / `SC-005` constrained-server interoperability validation.
- **Rationale**:
  - Satisfies **Principle 5** (minimal early-boot footprint): compiles to a compact standalone native binary suitable for RHEL `dracut` initramfs without pulling Python, Node, or JVM runtimes into early boot.
  - Satisfies **Principle 2** (no secret persistence / volatile memory safety): deterministic ownership plus `zeroize` (`Zeroizing<T>`, `ZeroizeOnDrop`) reliably scrubs cryptographic shares, ephemeral secrets, and reconstructed LUKS keys on scope exit or error without garbage-collector heap retention.
  - Satisfies **Principle 4** (Raspberry Pi Zero target): small RSS footprint (<15 MB) and clean cross-compilation to ARMv6/ARMv7/ARM64 Linux.
  - Confirmed available on the target development host (`rustc 1.86.0`, `cargo 1.86.0`, `python3 3.13.2`).
- **Alternatives considered**:
  - *Go*: Fast compilation and static binaries, but garbage collection complicates deterministic secret scrubbing from RAM, binaries are larger for initramfs, and Go is not installed on this host.
  - *Python*: Too heavy for early-boot `dracut` initramfs, though ideal for a lightweight MicroPython-subset reference responder to validate v2 ESP32 wire compatibility.
  - *C / C++*: Minimal footprint, but significantly higher memory-safety risk for an early-boot network protocol parser.

## 2. Split-Secret Cryptographic Scheme (Local Share + M-of-N Off-Site Beacons)

- **Decision**: Use a **Two-Layer Split-Secret Construction**:
  1. **Outer 2-of-2 Split**: Combine a 32-byte local share `S_local` (held solely by the LAN Lock server) with a 32-byte remote master share `R_beacon` (split across off-site beacons) via domain-separated key derivation:
     `K_luks = HKDF-SHA256(ikm = S_local || R_beacon, salt = client_id || volume_uuid || share_epoch, info = "lanlock-v1-luks-unlock")`
  2. **Inner M-of-N Threshold Split**: Split `R_beacon` into `N` shares `(i, y_i)` (`1 <= M <= N <= 16`) using **Shamir's Secret Sharing over GF(2^8)** (AES irreducible polynomial `x^8 + x^4 + x^3 + x + 1`, `0x11b`), evaluated byte-wise with deterministic Lagrange interpolation at `x = 0`.
     - For `M = 1` (e.g., 1-of-1 single beacon or 1-of-2 HA failover), degree-0 Shamir sets `y_i = R_beacon` on each independent beacon; still requires `S_local` from the local server.
     - For `M >= 2` (e.g., 2-of-3 quorum), any `M` beacon shares reconstruct `R_beacon`, while fewer than `M` shares leak zero information (information-theoretic security).
  3. **Zero-Knowledge & Joint-Seizure Defense**:
     - The LAN Lock server holds only `S_local` (encrypted at rest).
     - Each off-site beacon `i` holds only `(i, y_i)` (encrypted at rest).
     - Client `/boot` holds no copy of `S_local`, `R_beacon`, or `K_luks`.
     - No hash or commitment of `K_luks` is stored on the server, beacons, or `/boot`; share integrity is guaranteed by authenticated AEAD transport and per-share `share_epoch` binding.
- **Rationale**: Directly enforces `FR-001`, `FR-008`, and Principle 1: local-only, beacons-only, or local + `< M` beacons are all cryptographically insufficient to reconstruct `K_luks` (full 256-bit security margin). Keeps the LAN Lock server's storage and logic completely independent of the beacon threshold `M`/`N`, preserving ESP32 simplicity.
- **Alternatives considered**:
  - *Single unified (M+1)-of-(N+1) Shamir split across server + beacons*: Violates Principle 1 if `M+1 <= N` because compromising `M+1` beacons alone (without the local LAN Lock server) could reconstruct `K_luks`.
  - *Tang / McCallum-Relyea (ECDH blinding) alone*: Stateless and elegant for single-server NBDE, but cannot resist joint client+server physical seizure without an off-site split share anyway.

## 3. Mutual Authentication, End-to-End Relay Confidentiality & Clock-Skew-Safe Replay Protection

- **Decision**: Use **Ed25519** (long-term identity keys) + **X25519** (per-session ephemeral ECDH) + **ChaCha20-Poly1305** (AEAD) + **HKDF-SHA256** (key schedule) + **32-byte CSPRNG single-use nonces** with **monotonic-clock challenge TTLs (`CLOCK_MONOTONIC`)**.
- **Rationale**:
  - Cold-booted Raspberry Pi Zero appliances and initramfs clients often lack battery-backed RTCs (Edge Case #2). Standard X.509 certificate validation fails when the wall clock resets to 1970. Pinned Ed25519 public keys + ephemeral X25519 + fresh single-use nonces with server-local monotonic TTLs (default 30s) provide mutual authentication, forward secrecy, and strict replay protection with zero wall-clock dependency.
  - Running the same inner Ed25519 + X25519 + ChaCha20-Poly1305 handshake between client and each off-site beacon guarantees end-to-end confidentiality and authenticity of remote shares even when traffic traverses HTTPS reverse proxies or an optional opaque `BEACON_RELAY` on the local LAN Lock server (`FR-002`, `FR-008`).
  - Primitives are compact, constant-time in Rust (`ed25519-dalek`, `x25519-dalek`, `chacha20poly1305`, `hkdf`, `sha2`), and feasible on ESP32 / MicroPython.
- **Alternatives considered**:
  - *Mutual TLS (mTLS) with X.509*: Breaks under cold-boot RTC loss without disabling certificate time checks, drags ASN.1/X.509 parsing into initramfs and ESP32, and terminates encryption at intermediate relays/proxies unless double-wrapped anyway.
  - *AES-256-GCM*: Fast on x86 with AES-NI, slower/harder to keep constant-time on ARMv6 (Pi Zero) and ESP32 without hardware crypto bindings compared to ChaCha20-Poly1305.

## 4. Wire Framing & Serialization (Constrained-Hardware Ready)

- **Decision**:
  - **Client ↔ LAN Lock Server Transport**: Raw TCP (default port `7443`) using a fixed **8-byte binary header** (`magic: [0x4C, 0x4C]`, `version_major: u8`, `version_minor: u8`, `msg_type: u8`, `flags: u8`, `payload_len: u16` big-endian; strict max frame length `16384` bytes) followed by a **deterministic canonical CBOR (RFC 8949 Section 4.2)** payload (or AEAD ciphertext + 16-byte Poly1305 tag whose AAD is the 8-byte header).
  - **Capability Negotiation**: `CLIENT_HELLO` and `SERVER_CHALLENGE` carry a 32-bit capability bitmask (`CORE_UNLOCK_V1 = 0x0001`, `BEACON_RELAY = 0x0002`, `DURESS_TOKENS = 0x0004`). Constrained servers (ESP32) implement only `CORE_UNLOCK_V1` (and optionally `DURESS_TOKENS`).
  - **Client ↔ Off-Site Beacon Transport**: HTTPS (`POST /v1/beacon/exchange`) carrying the exact same binary-framed message bytes (`application/octet-stream`), OR tunneled verbatim inside `RELAY_REQUEST`/`RELAY_RESPONSE` frames over the authenticated client-server TCP session.
- **Rationale**:
  - One unified wire parser handles direct TCP, HTTPS beacon calls, and opaque relayed frames.
  - Canonical CBOR with integer keys in core unlock messages keeps frame sizes tiny (~150–700 bytes), avoids JSON canonicalization signature bugs, and requires ~120 lines of pure Python/MicroPython to encode/decode on constrained targets (`FR-007`, `US4`, `SC-005`).
  - Strict 16 KiB frame cap protects 512 KB RAM microcontrollers and Pi Zero from memory exhaustion DoS.
- **Alternatives considered**:
  - *JSON over HTTP/REST*: Higher overhead, requires HTTP server parsing on ESP32, non-canonical serialization complicates deterministic transcript signing.
  - *Protobuf / gRPC*: Requires HTTP/2 + schema codegen, incompatible with minimal MicroPython/ESP32 footprint.

## 5. External Network Context & DNS-TXT Canary Trust Model

- **Decision**:
  - **Signed External Context Receipts**: During `BEACON_CHALLENGE`, each interactive off-site beacon observes the incoming public IP (direct socket peer or trusted reverse-proxy header), resolves its BGP ASN (via local MMDB/prefix table or injected provider), and signs `{observed_source_ip, observed_asn, beacon_id, client_nonce, beacon_nonce}` with its Ed25519 key. The client includes one or more signed beacon receipts inside `ATTESTATION_SUBMIT` to the LAN Lock server.
  - **Signed DNS-TXT & HTTPS Canaries**: Any DNS-TXT dead-man canary record (`_lanlock.<domain>`) MUST carry an Ed25519 signature over `v=1;canary_id=<id>;state=<ok|lockdown>;epoch=<n>;expires_epoch=<m>` verified against a pinned administrator/Watchdog public key. Unsigned or unverified DNS responses are rejected (Prohibited Pattern #2).
- **Rationale**: Eliminates all reliance on unauthenticated third-party IP-echo APIs or spoofable plaintext DNS responses, works seamlessly across IPv4, IPv6, dual-stack, NAT, and CGNAT (`FR-004`, `FR-011`), and ensures the LAN Lock server verifies external ASN context cryptographically.
- **Alternatives considered**:
  - *Plaintext IP/ASN lookup via public HTTP APIs*: Violates Prohibited Pattern #2 (unverified HTTP responses can be trivially spoofed on a seized lab LAN).
  - *DNSSEC-only validation in initramfs*: Frequently broken behind consumer/ISP resolvers and adds significant complexity to minimal initramfs resolvers.

## 6. Attestation Collection & Policy Evaluation Architecture

- **Decision**:
  - **Trait-Abstracted Linux Collectors** (`lanlock-core::attest`):
    - `HardwareCollector`: reads `/sys/class/dmi/id/*`, enrolled NIC MAC (`/sys/class/net/<iface>/address`), target LUKS volume UUID(s), and optional TPM 2.0 quote over `server_nonce` via `TpmProvider` trait.
    - `LanCollector`: reads enrolled NIC IPv4/IPv6 CIDR and default gateway IP/L2 MAC via Linux `/proc/net` + netlink neighbor queries, probes configured NTP servers via minimal 48-byte SNTP UDP packets, verifies local DNS resolver address/fingerprint, and checks optional LAN peer neighbor MACs.
    - `ExternalContextCollector`: extracts signed `observed_source_ip` + `observed_asn` receipts from beacon challenges.
    - `CanaryCollector`: fetches and verifies Ed25519-signed HTTPS or DNS-TXT canary payloads.
  - **Deterministic Policy Engine** (`lanlock-core::policy`):
    - Evaluates each configured signal as `Required`, `Optional`, or `HostileIndicator`, plus optional per-category `K-of-N` group quorums (`min_matches <= group_signals.len()`).
    - Separates `SignalStatus::Missing` (timeout/unreachable during power-outage startup) from `SignalStatus::Mismatch` (observed value explicitly contradicts policy) and `SignalStatus::HostileMatch` (matches an explicit confirmed hostile indicator rule).
    - Guarantees Principle 3: `Missing` NEVER triggers `HostileMatch` or `locked_out` strikes.
- **Rationale**: Keeps core protocol and policy logic 100% distro-agnostic (Principle 5), trivially testable with deterministic fixtures (Principle 7), and compact enough to mirror on constrained servers.

## 7. Storage, Rate Limiting & Audit Logging

- **Decision**:
  - **Persistence Trait (`StateStore`)**: Production server and beacon use **SQLite 3** (`rusqlite` with `bundled` feature, WAL mode, strict file permissions `0600`) with ChaCha20-Poly1305 encrypted share blobs; constrained reference responder and unit tests use an in-memory / encrypted JSON-or-CBOR flat store implementing the same contract.
  - **Monotonic Per-Client Rate Limiter & Lockout Engine (`FR-013`)**:
    - Tracks per-client token bucket and `strike_count` using `std::time::Instant` (monotonic).
    - `TransientMissingSignal` applies backoff (`retry_after_secs`) without incrementing `strike_count`.
    - `AuthFailure` and `ActiveSignalMismatch` increment `strike_count`; reaching `policy.lockout_threshold` (default `5`) transitions `ClientIdentity.status` to `locked_out` until admin reset or optional `lockout_cooldown_secs` expiry.
  - **Compile-Time Secret Redaction (`FR-008`, `FR-010`)**:
    - Wrap all shares, private keys, and reconstructed unlock keys in `Zeroizing<SecretBytes>` whose `Debug`/`Display` implementations always render `"[REDACTED]"` and which do not implement `serde::Serialize` for audit log types.
    - Emit structured JSON Lines (`AuditEvent`) capturing timestamp/monotonic tick, `client_id`, `decision`, `reason_code`, and per-signal pass/missing/mismatch results.
- **Rationale**: Eliminates accidental secret logging by construction, requires zero external database daemon on Raspberry Pi Zero, and handles cold-boot clock skew safely.

## 8. Early-Boot Retry Loop & Console Interrupt (`FR-009`, `SC-004`)

- **Decision**:
  - Client unlock runner tracks a monotonic deadline (`default_retry_budget_secs = 180`, configurable per client) with capped exponential backoff (`1s → 2s → 4s → 8s → 10s`, respecting `retry_after_secs`).
  - Uses a `CancellationToken` driven by a non-blocking console watcher (stdin/TTY keypress) or POSIX signal (`SIGINT`/`SIGUSR1`).
  - On permanent refusal (`CLIENT_REVOKED`, `CLIENT_LOCKED_OUT`, `VERSION_INCOMPATIBLE`), retry expiry, or operator console interrupt, the client immediately drops and zeroizes all partial shares and exits with deterministic exit code (`EXIT_FALLBACK_CONSOLE = 10`), signaling early-boot glue to invoke the standard LUKS passphrase prompt cleanly.
- **Rationale**: Balances unattended recovery during slow 1–3 minute router/modem/Pi Zero cold starts against instant operator takeover at the console and zero risk of indefinite boot hangs.
