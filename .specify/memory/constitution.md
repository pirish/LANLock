<!--
Sync Impact Report
- Version change: uninitialized template -> 1.0.0
- Modified principles:
  - Template Principle 1 -> Principle 1: Cryptographic Joint-Seizure Defense (Split-Secret Mandate)
  - Template Principle 2 -> Principle 2: Secure by Default & Fail-Closed Boot Safety
  - Template Principle 3 -> Principle 3: Tiered Duress Discipline (Zero False-Positive Destruction)
  - Template Principle 4 -> Principle 4: Minimal, Constrained-Hardware-Ready Wire Protocol
  - Template Principle 5 -> Principle 5: Minimal Early-Boot Footprint & Distro-Agnostic Core
  - Added: Principle 6: Mandatory Recoverability & Break-Glass First-Class Support
  - Added: Principle 7: Spec-Driven Boundaries & Verification Gates
- Added sections:
  - Project Identity & Scope
  - Prohibited Patterns ("Must-Never")
- Removed sections: None
- Follow-up TODOs: None
-->

# LAN Lock Constitution

## Core Principles

### Principle 1: Cryptographic Joint-Seizure Defense (Split-Secret Mandate)

- The local LAN Lock server MUST NEVER store a complete, standalone LUKS unlock secret for any client.
- Automatic key reconstruction MUST require combining at least one locally held cryptographic share (from the LAN Lock server) with at least one unseized off-site cryptographic share or key-derivation contribution (from an external beacon endpoint outside the physical premises).
- Offline forensic extraction of the LAN Lock server's storage media together with a client's unencrypted `/boot` partition MUST be cryptographically insufficient to reconstruct a client's LUKS unlock key without active participation of the off-site beacon.

*Rationale*: Seizing both client and local server defeats stateless NBDE (such as Tang) and local-database lookup servers. Cryptographic splitting ensures physical possession of the LAN does not yield decryption keys.

### Principle 2: Secure by Default & Fail-Closed Boot Safety

- All network communications between client, LAN Lock server, and off-site beacon MUST use authenticated encryption with mutual identity verification and replay protection.
- Any failure, timeout, unreachable dependency, or attestation ambiguity during early boot MUST fail closed: automated unlock MUST be refused and the client MUST fall back cleanly to the standard local console LUKS passphrase prompt without hanging indefinitely.
- No sensitive key material, passphrase, or reconstructed unlock key MAY be persisted to unencrypted disk, swap, boot partitions, or plaintext logs at any time.

*Rationale*: Availability after outages must never weaken confidentiality, and failed automation must never brick a host.

### Principle 3: Tiered Duress Discipline (Zero False-Positive Destruction)

- Missing, delayed, or temporarily unavailable network signals (such as slow gateway/NTP recovery after a power outage or routine ISP DHCP changes) MUST NEVER trigger destructive LUKS keyslot modifications.
- Destructive duress actions (revoking the auto-unlock keyslot or wiping all LUKS keyslots) MUST be strictly opt-in per client policy and MUST ONLY fire when either: (a) a pre-configured, explicit **confirmed hostile indicator** policy condition is satisfied, or (b) an administrator activates an authenticated **explicit panic/duress trigger** via the server or off-site beacon. Automated dead-man switch expirations (such as Watchdog silence timeouts) MUST default to non-destructive lockdown (denying unlock shares and falling back to console passphrase) unless an administrator explicitly opts in to destructive escalation.
- Duress tokens MUST be cryptographically signed and replay-protected so an attacker on the LAN cannot forge a denial-of-service wipe command against a healthy client.

*Rationale*: A false-positive wipe after a power outage causes catastrophic self-inflicted data loss; a spoofable wipe creates a trivial LAN denial-of-service weapon.

### Principle 4: Minimal, Constrained-Hardware-Ready Wire Protocol

- The client-to-server unlock protocol MUST be minimal, compact, deterministic, and independent of heavy OS runtimes so that a Raspberry Pi Zero (Linux) serves as the full-featured v1 primary appliance while a stripped-down ESP32 / MicroPython server companion can implement the exact same unlock wire protocol in v2 without modifying deployed clients.
- Protocol versioning MUST be explicit in every message so constrained servers and full-featured servers interoperate cleanly.

*Rationale*: Designing the protocol for resource-constrained targets up front avoids breaking changes when adding microcontroller support.

### Principle 5: Minimal Early-Boot Footprint & Distro-Agnostic Core

- Client-side early-boot execution MUST run inside the initramfs with the minimal set of Linux services and dependencies required to bring up networking, collect attestation signals, execute the unlock protocol, and invoke LUKS unlock.
- Core client attestation, protocol, and LUKS lifecycle logic MUST be cleanly decoupled from distro-specific initramfs glue (`dracut` in v1; `initramfs-tools`, `mkinitcpio`, Clevis, and `systemd-cryptsetup` later).

*Rationale*: Keeping initramfs dependencies minimal improves boot reliability, shrinks attack surface, and enables straightforward multi-distro expansion.

### Principle 6: Mandatory Recoverability & Break-Glass First-Class Support

- Client enrollment MUST NOT complete unless an emergency break-glass recovery package has been generated and confirmed by the operator (or explicitly escrowed in unattended installer workflows).
- Server administration MUST provide an authenticated, encrypted backup/export and verified restore workflow covering server identity, client registry, policies, and local secret shares.
- Automated unlock MUST occupy a dedicated LUKS keyslot and MUST preserve an independent administrator recovery keyslot unless an explicit, confirmed full-nuke duress event executes.

*Rationale*: Strong security defaults are only sustainable when legitimate owners can reliably recover from hardware loss, beacon outages, or misconfiguration.

### Principle 7: Spec-Driven Boundaries & Verification Gates

- **Documentation Boundaries**:
  - `spec.md` files MUST remain technology-agnostic and describe user value, workflows, functional requirements (`FR-###`), domain entities, edge cases, and measurable success criteria (`SC-###`).
  - `plan.md` files define concrete tech stacks, cryptographic primitives, storage engines, wire encodings, and architecture decisions, and MUST include an explicit **Constitution Check** verifying compliance with Principles 1–7.
- **Security & Testing Gates**:
  - All protocol state machines, attestation evaluators, split-secret reconstruction paths, duress authorization checks, and backup/restore round-trips MUST have automated unit and integration tests—including simulated power-outage boot races and hostile foreign-network test fixtures—before release.

### Princile 8: Documentation required

- Documentation is just as important, if not more so, than tests.

- Documtation should be added or updated for each new feature or development covering options, configuration, and intended workflows.

**Rationale**: An application isn't useful if the user does not know how to use it.  The more complex the application, the more important the documentation.



## Project Identity & Scope

- **Project Name**: LAN Lock
- **Core Purpose**: Provide unattended, environment-attested automatic LUKS disk decryption on a trusted local network after power outages or cold starts, while preventing decryption—and optionally triggering controlled lockdown—if both client machines and the local LAN Lock server are physically seized and operated on a foreign or spoofed network.
- **Architectural Model**: Hybrid standalone client/server/beacon protocol and micro-appliance server designed for independent operation first, with clean adapter seams for optional future Clevis and `systemd-cryptsetup` integration.
- **v1 Scope (In-Scope)**:
  - Split-secret unlock architecture combining a local LAN Lock server share with an off-site beacon share.
  - Multi-signal environmental attestation (hardware identity, local LAN topology, external network/ASN context, and off-site canary/dead-man verification).
  - Tiered foreign-network policy (fail-closed console fallback on missing/ambiguous signals; destructive duress strictly gated to confirmed hostile indicators or explicit panic trigger).
  - Primary server target: Raspberry Pi Zero (Linux) with authenticated Web UI and encrypted backup/export & restore.
  - Standalone Verification Watchdog & Automated Dead-Man Switch application queried during lock-server verification that trips DNS/HTTPS dead-man endpoints into lockdown if no valid check-in arrives within a configurable timeframe.
  - Primary client target: RHEL-based distributions (`dracut` early-boot module), enrollment CLI, mandatory break-glass emergency recovery package, and Anaconda installer plugin.
- **Post-v1 Roadmap (Explicitly Deferred from v1)**:
  - Stripped-down ESP32 / MicroPython server companion (wire protocol compatibility MUST be preserved in v1).
  - Server Terminal User Interface (TUI).
  - Debian (`initramfs-tools`) and Arch (`mkinitcpio`) client boot modules.
  - Optional Clevis pin and `systemd-cryptsetup` integration adapters.

## Prohibited Patterns ("Must-Never")

- **MUST NOT** store reconstructed LUKS master keys, full unlock keys, or unencrypted client passphrases on the LAN Lock server, the off-site beacon, or the client's `/boot` partition.
- **MUST NOT** trust unauthenticated LAN broadcasts, unverified DNS/NTP responses, or unauthenticated HTTP responses for granting unlock keys or triggering duress wipes.
- **MUST NOT** trigger destructive duress wipes on transient network timeouts, unreachable NTP/beacon endpoints, or single ambiguous signal drift.
- **MUST NOT** couple core protocol logic to RHEL-only tools, desktop GUI frameworks, or heavy runtime dependencies that preclude Pi Zero operation or future ESP32 protocol compatibility.
- **MUST NOT** allow enrollment or server initialization with default hardcoded credentials or unencrypted management interfaces.

## Governance

- This Constitution supersedes conflicting design choices in feature specs, implementation plans, or task lists.
- Any exception to a `MUST` or `MUST NOT` rule requires a documented Constitution amendment incrementing the semantic version (MAJOR for backward-incompatible principle changes or removals, MINOR for added principles or sections, PATCH for clarifications and non-semantic refinements) with explicit threat-model justification.
- Every `/speckit.plan` execution MUST pass a Constitution Compliance Gate across Principles 1 through 7 before implementation begins.

**Version**: 1.0.0 | **Ratified**: 2026-12-26 | **Last Amended**: 2026-12-26
