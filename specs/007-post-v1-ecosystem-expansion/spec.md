# Feature Specification: Post-v1 Ecosystem Expansion (Roadmap Specifications)

**Feature Branch**: `007-post-v1-ecosystem-expansion`

**Created**: 2026-12-28

**Status**: Draft

**Input**: User description: "Post-v1 Ecosystem Expansion (Roadmap Specifications) — Explicitly deferred capabilities from refinement: ESP32/MicroPython stripped-down server companion, Server TUI, Debian (`initramfs-tools`) & Arch (`mkinitcpio`) early-boot client modules, and optional Clevis / `systemd-cryptsetup` integration adapters."

## Clarifications

### Session 2026-12-28

- Q: Which runtime and provisioning model should the ESP32 companion server target? → A: MicroPython companion firmware with USB/serial CLI provisioning (exporting encrypted companion bundles from the primary server/CLI and pushing over USB/serial) and ESP32 hardware flash-encryption support/documentation (no Wi-Fi captive portal).
- Q: Which attestation signals and local state enforcement should the stripped-down ESP32 companion evaluate on-device? → A: Full core verification on-device (mutual Ed25519 auth, single-use challenge anti-replay, hardware identity, LAN gateway/subnet/neighbors, signed off-site beacon receipt verification, tiered lockout strikes, and bounded ring-buffered audit), with clients contacting off-site beacons directly and omitting on-device beacon relay proxying and Watchdog client loops.
- Q: How should the Server TUI connect to and authenticate with the LAN Lock server? → A: Hybrid mode: local-direct on the server host against the shared core management service and SQLite WAL store by default (requiring admin authentication at launch and working even when the Web UI HTTPS listener is disabled), plus an optional remote HTTPS mode targeting a server management URL over TLS with server fingerprint/certificate verification and identical admin authentication.
- Q: Which early-boot initramfs unlock flows should the Debian (`initramfs-tools`) and Arch (`mkinitcpio`) modules support? → A: Native default flows on both distributions: Debian/Ubuntu `initramfs-tools` (`cryptsetup-initramfs` hook with `askpass`/keyscript and immediate console passphrase fallback) and Arch `mkinitcpio` supporting both classic BusyBox (`encrypt`) and systemd (`sd-encrypt`) hooks.
- Q: How should the Clevis pin and `systemd-cryptsetup` token plugin wrap LUKS key material and handle verified duress directives? → A: Split-secret KEK wrapping via the shared core client: both adapters store only non-secret binding metadata plus an AEAD-wrapped payload in LUKS2 token headers, derive the unwrapping key solely from live server and off-site beacon shares, and delegate verified opt-in duress enforcement (defaulting strictly to fail-closed only) to the shared core client before returning any unwrapped secret.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Stripped-Down ESP32 / MicroPython Server Companion (Priority: P3 / v2.0)

As a user who wants an ultra-low-cost, ultra-low-power, hidden-in-plain-sight key server without running a full Linux OS, I want a stripped-down LAN Lock server running on an ESP32 (MicroPython or lightweight firmware) that speaks the exact v1 unlock wire protocol and imports client configurations and local shares exported from the primary server or CLI.

**Why this priority**: Fulfils Constitution Principle 4's constrained-hardware design promise, allowing homelab and physical-security operators to deploy discreet, sub-watt, Linux-free unlock servers without re-enrolling or modifying existing v1 clients.

**Independent Test**: Flash the ESP32 companion, provision an exported client profile and local share bundle from the primary server/CLI, and verify an unmodified v1 RHEL client completes split-secret unlock against the ESP32 companion plus an off-site beacon, and fails closed when the off-site beacon is unreachable or foreign-network policy denies unlock.

**Acceptance Scenarios**:

1. **Given** an ESP32 running the stripped-down LAN Lock server configured with an exported client bundle, **When** an unmodified v1 client boots on the authorized LAN, **Then** the ESP32 performs mutual cryptographic authentication, evaluates supported attestation rules, and releases its local share cleanly within microcontroller memory limits so the client unlocks automatically without any client-side protocol changes.
2. **Given** an administrator wants to provision, back up, or migrate the ESP32 companion server, **When** they use the provisioning CLI to export from the primary server (or export/import a companion bundle), **Then** server identity, client policies, and encrypted local shares transfer cleanly using an authenticated, encrypted bundle compatible with the v1 backup/export model (or a documented lightweight subset).
3. **Given** an ESP32 companion server is physically seized alongside a client machine and booted on an unauthorized network without the off-site beacon, **When** an attacker extracts the ESP32 flash storage or replays captured boot traffic, **Then** flash protection and the split-secret architecture ensure the LUKS unlock key cannot be reconstructed offline and replayed unlock sessions are rejected.

---

### User Story 2 - Server Terminal User Interface (TUI) (Priority: P3 / v2.0)

As a terminal-first or SSH-only administrator managing a headless Raspberry Pi Zero, I want a keyboard-driven Terminal User Interface (TUI) mirroring the Web UI's core management capabilities—client registry, audit inspection, policy editing, off-site beacon and Watchdog visibility, encrypted backup/export, and panic control—without needing a web browser.

**Why this priority**: Enables full day-to-day server administration over SSH, serial console, or restricted management VLANs where browsers are unavailable or the Web UI listener is intentionally disabled.

**Independent Test**: Connect over SSH to a Raspberry Pi Zero (or Linux) LAN Lock server with the Web UI disabled, launch the Server TUI, authenticate, approve/enroll a client, inspect a per-signal attestation mismatch in the audit view, edit a client policy, trigger a verified encrypted backup export, and verify every change takes effect immediately and is recorded in the tamper-evident audit log.

**Acceptance Scenarios**:

1. **Given** an authenticated administrator connected over SSH or local serial console, **When** they launch the LAN Lock Server TUI, **Then** they can view server health, off-site beacon status, read-only Watchdog status, client statuses, and recent audit events with per-signal mismatch diagnostics using keyboard navigation.
2. **Given** an administrator operating inside the TUI, **When** they generate an enrollment token, lock out or re-enable a client, edit attestation or duress policies (with explicit confirmation safeguards for destructive modes), export/verify an encrypted backup, or activate/clear panic mode, **Then** the TUI executes through the same underlying server management logic and audit pipeline as the Web UI with identical validation and confirmation safeguards.
3. **Given** an unauthenticated or unauthorized user launches or attempts to connect the TUI remotely, **When** valid administrator credentials are not supplied, **Then** administrative actions are denied and failed authentication attempts are audited and rate-limited identically to the Web UI.

---

### User Story 3 - Debian (`initramfs-tools`) & Arch (`mkinitcpio`) Client Modules (Priority: P3 / v2.0)

As a user running a mixed-distro homelab with Debian/Ubuntu and Arch Linux machines alongside RHEL, I want native `initramfs-tools` and `mkinitcpio` early-boot adapters wrapping the shared LAN Lock core client so every Linux machine on my LAN uses the exact same server, off-site beacon, enrollment CLI, tiered duress policy, and offline break-glass recovery workflow.

**Why this priority**: Expands LAN Lock from RHEL-only hosts to the three largest Linux homelab and server families while validating Constitution Principle 5's distro-agnostic core architecture without duplicating protocol or cryptography logic.

**Independent Test**: Enroll a LUKS-encrypted Debian 12/13 (or Ubuntu LTS) host using `initramfs-tools` and an Arch Linux host using `mkinitcpio` against an existing v1 LAN Lock server and off-site beacon; verify unattended cold boot, staggered power-outage retry with immediate console passphrase override, offline fail-closed fallback, foreign-network joint-seizure denial, and offline break-glass recovery on both distributions.

**Acceptance Scenarios**:

1. **Given** a LUKS-encrypted Debian/Ubuntu host (`initramfs-tools`) or Arch Linux host (`mkinitcpio`) enrolled with the LAN Lock CLI, **When** the host cold-boots on the authorized LAN, **Then** early-boot networking initializes, the shared core client executes attestation and split-secret unlock across all enrolled LUKS volumes, sensitive memory is zeroized, no residual initramfs daemon remains post-boot, and the system reaches multi-user boot unattended.
2. **Given** a Debian or Arch host booting during a power-outage boot race or complete server/beacon outage, **When** infrastructure recovers within the retry window (or remains offline past the timeout), **Then** staggered recovery succeeds automatically, permanent outage falls back cleanly to the native interactive LUKS console passphrase prompt without hanging, and an operator at the console can interrupt retries to enter the passphrase immediately.
3. **Given** an administrator runs `enroll`, `verify`, `rotate`, `breakglass-export`, or `unenroll` on Debian or Arch, **When** the CLI updates the host's initramfs (`update-initramfs` on Debian/Ubuntu or `mkinitcpio` on Arch), **Then** enrollment enforces mandatory verified break-glass recovery generation, rolls back safely if initramfs rebuild fails, and cleanly removes early-boot artifacts on unenrollment without risking the manual recovery passphrase.

---

### User Story 4 - Optional Clevis Pin & `systemd-cryptsetup` Adapters (Priority: P3 / v2.1)

As an enterprise or Cockpit user who already manages LUKS policies through Clevis (for example, Shamir Secret Sharing combining a local `tpm2` pin with the `lanlock` pin) or `systemd-cryptsetup` token plugins, I want optional adapter plugins so LAN Lock can participate cleanly in existing Linux disk-decryption workflows.

**Why this priority**: Lowers adoption friction in environments standardized on Clevis/Tang/Cockpit or native `systemd-cryptsetup` token workflows while preserving LAN Lock's stronger split-secret and tiered-duress security guarantees.

**Independent Test**: Bind a LUKS2 volume using a Clevis Shamir Secret Sharing (SSS) policy combining `tpm2` + `lanlock` (and separately bind a LUKS2 volume via a `systemd-cryptsetup` token plugin); verify unattended early-boot unlock on the authorized LAN, fail-closed console fallback when the LAN Lock server or off-site beacon is unreachable, and intact enforcement of verified duress directives.

**Acceptance Scenarios**:

1. **Given** a LUKS2 volume bound via the Clevis `lanlock` pin (standalone or composed inside a Clevis SSS threshold policy such as `tpm2` + `lanlock`), **When** the host boots on the authorized LAN, **Then** the Clevis pin invokes the shared LAN Lock core client, verifies attestation and split-secret reconstruction with the off-site beacon, and returns the unwrapped secret to Clevis without duplicating protocol logic.
2. **Given** a LUKS2 volume bound via the `systemd-cryptsetup` LAN Lock token plugin, **When** `systemd-cryptsetup` processes the volume during early boot or runtime activation, **Then** the token plugin delegates attestation and split-secret retrieval to the shared LAN Lock core client, passes the unlocked key material securely in memory, and immediately zeroizes sensitive buffers afterward.
3. **Given** either adapter encounters an unreachable off-site beacon, network outage, attestation mismatch, or verified hostile/panic duress directive, **When** decryption is attempted, **Then** missing/ambiguous signals fail closed cleanly to the host framework's fallback passphrase prompt with zero keyslot destruction, and signed duress directives enforce the configured policy without bypassing cryptographic signature or replay verification.

---

### Edge Cases

- **ESP32 memory exhaustion or concurrent boot burst**: When multiple clients boot simultaneously after a power outage against a resource-constrained ESP32 companion, the companion MUST bound active session concurrency gracefully (queuing or issuing bounded transient busy responses) rather than crashing, reboot-looping, or corrupting flash state.
- **ESP32 sudden power loss or Wi-Fi/Ethernet link recovery**: If power drops on the ESP32 or its network link initializes slowly after a building-wide outage, stored client state and flash keys MUST remain uncorrupted and the companion MUST automatically reconnect and begin serving unlock requests without manual reset.
- **ESP32 capability subset mismatch**: Features intentionally omitted from the stripped-down ESP32 companion (such as Web UI hosting or heavy beacon proxying) MUST be cleanly negotiated via v1 protocol capability advertisement so unmodified v1 clients automatically adapt (e.g., contacting off-site beacons directly) without errors.
- **TUI narrow terminals, SSH disconnects, and concurrent Web UI edits**: If an SSH session disconnects mid-operation, a terminal window is resized to standard 80x24 dimensions, or another administrator edits state concurrently via the Web UI, the TUI MUST never leave server state partially mutated, expose raw secrets in terminal scrollback, or silently overwrite newer state.
- **Debian/Arch kernel upgrades and initramfs regeneration**: When a Debian/Ubuntu or Arch host installs a new kernel package or updates `cryptsetup`, the distro-native hook/packaging integration MUST automatically preserve LAN Lock early-boot files in newly generated initramfs images without requiring manual re-enrollment.
- **Clevis / `systemd-cryptsetup` metadata leakage**: LUKS2 token metadata written by the Clevis pin or `systemd-cryptsetup` plugin MUST store only non-secret configuration/binding metadata (server/beacon endpoints, pinned public fingerprints, client ID, policy reference) and MUST NEVER embed raw unlock secrets, local shares, or plaintext recovery keys in LUKS2 header JSON areas.

## Requirements *(mandatory)*

### Functional Requirements

> *Note*: Requirement IDs in this specification follow the original roadmap numbering (`007:FR-045`–`007:FR-052`); Feature `006` independently added `006:FR-045` for Watchdog documentation.

- **FR-045**: The ESP32 companion server MUST be implemented as lightweight MicroPython companion firmware speaking the exact v1 core unlock wire protocol (`001-split-secret-unlock-protocol`) with explicit version and capability negotiation (advertising core unlock only, with clients contacting off-site beacons directly and no on-device beacon relay proxy or Watchdog check-in loop) so unmodified v1 clients unlock cleanly without client-side protocol changes. On-device evaluation MUST enforce mutual cryptographic authentication, single-use challenge anti-replay, hardware identity, LAN gateway/subnet/neighbor attestation rules, signed off-site beacon receipt verification, tiered lockout strikes, and bounded ring-buffered audit logging, and MUST support hardware flash encryption where available on the target SoC.
- **FR-046**: The ESP32 companion MUST support authenticated, encrypted provisioning, backup export, and migration of server identity, client policies, and local shares via a USB/serial provisioning workflow driven by the LAN Lock CLI (with no unauthenticated Wi-Fi captive portal), maintaining compatibility with the v1 encrypted backup model (or an explicitly versioned, documented lightweight subset) and upholding Principle 1 (never storing standalone full LUKS keys).
- **FR-047**: The Server TUI MUST reuse the same server management core service logic, admin authentication (password and optional TOTP), rate-limiting, confirmation safeguards, and tamper-evident audit pipeline as the Web UI (`004-server-appliance-webui-backup`) to guarantee behavioral parity. It MUST support a hybrid connection model—operating local-direct against the server's shared core service and crash-safe local store by default (functioning fully over SSH or serial console even when the Web UI HTTPS listener is disabled), plus an optional remote TLS/HTTPS mode connecting to a server management URL with server trust verification—and MUST provide full client lifecycle, policy editing, per-signal audit inspection, off-site beacon health, read-only Watchdog status visibility (`006-watchdog-dead-man-switch`), encrypted backup/export/verify, and panic control via keyboard navigation.
- **FR-048**: Debian (`initramfs-tools`) and Arch (`mkinitcpio`) early-boot client modules MUST wrap and reuse the distro-agnostic core client binary/library defined in `002-rhel-dracut-client-enrollment`, supporting native out-of-the-box initramfs flows on both distributions—Debian/Ubuntu `initramfs-tools` (`cryptsetup-initramfs` hook with `askpass`/keyscript integration) and Arch Linux `mkinitcpio` (supporting both classic BusyBox `encrypt` and systemd `sd-encrypt` hooks). Both modules MUST provide early-boot network bring-up (DHCP and static), bounded power-outage retry with immediate console passphrase interrupt/fallback, multi-volume LUKS unlock, automatic survival across kernel upgrades, zero residual post-boot daemons, and full integration with the `enroll`, `verify`, `rotate`, `breakglass-export`, and `unenroll` CLI workflows (including safe rollback on initramfs rebuild failure).
- **FR-049**: Optional Clevis pin (`clevis-encrypt-lanlock` / `clevis-decrypt-lanlock`) and `systemd-cryptsetup` token plugin adapters MUST delegate attestation, protocol execution, split-secret reconstruction, and verified opt-in duress enforcement (defaulting strictly to fail-closed only) to the shared LAN Lock core client without duplicating cryptographic or protocol logic. Both adapters MUST use the live reconstructed split-secret key exclusively as a key-encryption key (KEK) to AEAD-wrap/unwrap the framework payload (enabling standalone and Clevis SSS composability such as `tpm2` + `lanlock`), storing ONLY non-secret binding metadata and the AEAD-encrypted ciphertext in LUKS2 token headers, and strictly preserving Principle 1 (off-site beacon split-secret requirement), Principle 2 (fail-closed fallback and zero plaintext secret persistence), Principle 3 (tiered duress safety and signed anti-replay verification), and Principle 6 (preserving manual recovery keyslots).
- **FR-050**: Both the Clevis pin and `systemd-cryptsetup` token adapter MUST support clean enrollment/binding, status inspection, unbinding, and composability (including Clevis Shamir Secret Sharing policies combining LAN Lock with local pins such as `tpm2`) while gracefully failing closed to manual passphrase prompts on any timeout, missing signal, or offline beacon.
- **FR-051**: All four post-v1 ecosystem components MUST enforce Constitution Principle 2 and Prohibited Patterns: no hardcoded default credentials, no plaintext key persistence on disk/flash/headers/scrollback, replay-protected authenticated channels, and zero false-positive destructive LUKS modifications on transient outages.
- **FR-052**: Comprehensive operator documentation MUST be added and linked from the project documentation index covering: (a) ESP32 companion flashing, hardware flash encryption setup, provisioning, and migration; (b) Server TUI installation, SSH/console usage, and keyboard workflows; (c) Debian/Ubuntu (`initramfs-tools`) and Arch (`mkinitcpio`) enrollment, early-boot troubleshooting, and break-glass recovery; and (d) Clevis pin (including SSS `tpm2` + `lanlock` composition) and `systemd-cryptsetup` token setup and threat-model considerations (Constitution Principle 8).

### Key Entities

- **Companion Server Profile & Export Bundle**: Compact, encrypted, integrity-checked provisioning bundle exported from a primary LAN Lock server or CLI containing companion server identity, enrolled client public identities, supported attestation rules, and encrypted local shares sized for microcontroller storage.
- **Terminal Management Session**: Authenticated, keyboard-driven operator session interacting with the server's core management service over local console or SSH, enforcing identical authorization, confirmation, and tamper-evident audit logging as the Web UI.
- **Distro Early-Boot Adapter Package**: Distribution-specific initramfs integration package (`initramfs-tools` hook/scripts for Debian/Ubuntu; `mkinitcpio` install/runtime hook for Arch Linux) bundling the shared LAN Lock core client and non-secret early-boot configuration without duplicating protocol logic.
- **Host Decryption Framework Adapter**: Thin plugin wrapper exposing LAN Lock as a Clevis encryption/decryption pin or a `systemd-cryptsetup` LUKS2 token provider, storing only non-secret binding metadata plus an AEAD-wrapped payload in LUKS2 headers, deriving the unwrapping key exclusively from live server + off-site beacon split shares, and delegating unlock and verified opt-in duress execution to the shared core client.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-019**: Unmodified v1 clients unlock cleanly against the v2 ESP32 companion server (plus off-site beacon) in 100% of nominal and staggered-boot test runs with zero client configuration changes beyond server endpoint and pinned server fingerprint.
- **SC-020**: Debian (`initramfs-tools`) and Arch (`mkinitcpio`) clients pass 100% of the same end-to-end integration test matrix as RHEL (`dracut`) clients—unattended cold boot, 60-second staggered power-outage recovery, immediate console passphrase override, offline fail-closed fallback within configured timeout + 5 seconds, foreign-network joint-seizure denial, and under-5-minute offline break-glass recovery.
- **SC-021**: An administrator connected exclusively via SSH or serial console (with the Web UI disabled) completes 100% of core server management workflows (client enrollment token issuance, mismatch audit diagnosis, policy modification, encrypted backup export/verification, and panic activation/clearing) through the Server TUI with zero browser interaction and identical audit-log coverage.
- **SC-022**: LUKS2 volumes bound via the Clevis `lanlock` pin (standalone and composed in a Clevis SSS `tpm2` + `lanlock` policy) and via the `systemd-cryptsetup` token plugin achieve 100% unattended unlock on the authorized LAN and 100% fail-closed fallback (with zero LUKS keyslot corruption and zero leaked secrets in LUKS2 token metadata) across simulated outage and foreign-network tests.

## Assumptions

- **Roadmap Sequencing & Independent Delivery**: Per the LAN Lock Constitution, these four capabilities represent post-v1 expansion tracks (`v2.0`: ESP32 companion, Server TUI, Debian & Arch client adapters; `v2.1`: Clevis pin & `systemd-cryptsetup` token plugin) that build incrementally on the completed v1 core (`001`–`006`) without breaking v1 wire compatibility.
- **ESP32 Supported Signal Subset**: Because microcontroller companions lack full Linux management stacks, the ESP32 companion implements the mandatory core unlock wire protocol, mutual authentication, replay protection, local share release, and compact attestation rule verification; off-site beacon communication is performed directly by clients (capability negotiation advertises core unlock without heavy beacon-relay proxying), and day-2 fleet administration is handled via the provisioning CLI rather than an on-device Web UI.
- **Server TUI Deployment Model**: The Server TUI defaults to local-direct execution on the server appliance (e.g., over SSH or serial console to the Pi Zero with the Web UI completely disabled) while also supporting an optional remote HTTPS mode over TLS targeting a server management URL; both modes share the exact same admin credentials, confirmation safeguards, and tamper-evident audit pipeline as the Web UI.
- **Debian & Arch Target Baselines**: Distro early-boot adapters target standard modern LTS/rolling releases (Debian 12/13, Ubuntu 22.04/24.04 LTS with `initramfs-tools` + `cryptsetup-initramfs`, and current Arch Linux with `mkinitcpio` supporting both BusyBox-based `encrypt` and systemd-based `sd-encrypt` early-boot hooks).
- **Clevis & `systemd-cryptsetup` Compatibility**: Both optional host adapters target LUKS2 volumes with standard upstream Clevis pin conventions and `systemd-cryptsetup` token plugin interfaces, preserving offline break-glass recovery packages alongside framework-managed slots.
