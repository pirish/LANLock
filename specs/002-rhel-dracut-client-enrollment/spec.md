# Feature Specification: RHEL Dracut Early-Boot Client, Enrollment CLI & Break-Glass Recovery Package

**Feature Branch**: `002-rhel-dracut-client-enrollment`

**Created**: 2026-12-27

**Status**: Draft

**Input**: User description: "RHEL Dracut Early-Boot Client, Enrollment CLI & Break-Glass Recovery Package: Minimal-service early-boot dracut client for RHEL-based systems, enrollment CLI, power-outage boot-race resilience, and mandatory offline break-glass emergency recovery package."

## Clarifications

### Session 2026-12-27

- Q: How should the `dracut` early-boot module supply reconstructed LUKS unlock keys to the RHEL boot sequence so automatic unlock and immediate manual console passphrase entry coexist cleanly? → A: Integrate as a lightweight early-boot `systemd-ask-password` agent in initramfs that answers `systemd-cryptsetup` password requests concurrently with the standard console/IPMI/Plymouth prompt, exiting cleanly on unlock, retry expiry, or manual entry.
- Q: What recovery key material should the mandatory Break-Glass Emergency Recovery Package contain, and how should it map to LUKS keyslots during enrollment? → A: Generate a dedicated high-entropy random break-glass recovery key bound to its own LUKS recovery keyslot by default (verifying it against each target volume while keeping the personal console passphrase separate), with an optional `--use-existing-passphrase` flag for tight-slot hosts.
- Q: How should the enrollment CLI register the client's public identity, baseline attestation signals, and split secret shares with the LAN Lock server and off-site beacon(s)? → A: Online registration using single-use, time-bounded enrollment tokens by default, with an optional `--offline-bundle` export fallback producing signed per-peer registration bundles for air-gapped provisioning or constrained servers without management endpoints.
- Q: How should the client's authentication private key inside the early-boot initramfs (`/boot`) be protected on systems with and without a TPM 2.0 chip? → A: Automatically seal the client authentication private key to TPM 2.0 when present (including TPM dependencies in initramfs only when enabled), and fall back with an explicit enrollment notice to an `0600` initramfs keyfile on non-TPM hosts.
- Q: When an enrolled client that explicitly opted into duress receives a cryptographically verified duress token during early boot, should the Feature 002 `dracut` agent execute the LUKS duress action directly or defer destructive LUKS keyslot execution to a separate feature? → A: Execute both verified opt-in LUKS duress actions (`RevokeAutoSlot` and `WipeAllKeyslots`) directly inside the early-boot agent, strictly disabled by default and gated by local client opt-in plus active-nonce cryptographic verification.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Cold-Boot Unattended Unlock on RHEL via Dracut (Priority: P1)

As a RHEL-family system administrator (RHEL, Rocky Linux, AlmaLinux, Fedora), when my server boots from cold power-off on my authorized local network, the early-boot initramfs acquires local networking, executes the LAN Lock client with minimal services, unlocks the LUKS root and configured secondary data volumes automatically, and proceeds cleanly to normal multi-user boot.

**Why this priority**: Delivers the primary client-side user experience on the v1 target OS family while honoring minimal initramfs footprint and zero post-boot daemon principles.

**Independent Test**: Reboot an enrolled LUKS-encrypted RHEL-family host or VM from cold power-off on a test LAN; verify all enrolled LUKS volumes unlock automatically with zero console interaction, all reconstructed unlock material is zeroized from memory, and no residual initramfs daemon remains running after switch-root.

**Acceptance Scenarios**:

1. **Given** an enrolled RHEL-family host with a LUKS-encrypted root volume, **When** it powers on in the authorized LAN, **Then** the `dracut` module brings up the configured network interface, obtains the unlock secret via the LAN Lock split-secret protocol, unlocks the LUKS volume, clears sensitive memory, and boots into the OS automatically.
2. **Given** a multi-volume system (root plus one or more secondary LUKS volumes), **When** the host boots, **Then** all enrolled LUKS volumes unlock according to their bindings without duplicate manual console prompts.
3. **Given** a completed early-boot unlock, **When** the system switches root to normal multi-user operation, **Then** zero persistent LAN Lock early-boot daemons remain running and zero unlock key material is left on `/boot`, unencrypted storage, or plaintext logs.

---

### User Story 2 - Power-Outage Boot-Race Resilience & Clean Console Fallback (Priority: P1)

As an administrator recovering from a building-wide power outage where client servers boot faster than the router, switch, NTP server, or Raspberry Pi Zero LAN Lock server, I want the early-boot client to retry gracefully with bounded backoff—and fall back cleanly to the standard console passphrase prompt if unlock still cannot succeed.

**Why this priority**: Power outages are the #1 real-world operational scenario; without boot-race resilience and guaranteed console fallback, cold recovery would either fail unnecessarily or hang hosts during outages.

**Independent Test**: Boot an enrolled client while delaying startup of the LAN Lock server and gateway by 45–60 seconds; verify the client waits/retries and unlocks automatically once infrastructure comes up. Repeat with the server/beacons permanently offline and verify clean handoff to the standard interactive LUKS console prompt within the configured timeout, and verify manual console override interrupts waiting immediately.

**Acceptance Scenarios**:

1. **Given** the LAN Lock server, gateway, or off-site beacon path comes online 45–60 seconds after the client starts booting, **When** the client executes its bounded retry schedule within the configured timeout window, **Then** the client unlocks automatically without operator intervention.
2. **Given** the LAN Lock server or required off-site beacons remain unreachable past the configured retry window, **When** the retry budget expires, **Then** the client exits cleanly, zeroizes any partial shares, and hands off to the standard interactive LUKS passphrase prompt with zero kernel panic, infinite hang, or destructive duress action.
3. **Given** an administrator is present at the physical or IPMI/serial console while the client is retrying, **When** the administrator interrupts auto-unlock or enters the manual passphrase, **Then** manual unlock proceeds immediately without waiting for retries to exhaust.

---

### User Story 3 - Guided Client Enrollment & Mandatory Break-Glass Package Generation (Priority: P1)

As an administrator enrolling a machine into LAN Lock, I want a single enrollment CLI workflow that discovers local hardware and LAN signals, binds a dedicated LUKS keyslot, registers the client with the LAN Lock server and off-site beacon(s), rebuilds the `dracut` initramfs, and generates a verifiable offline break-glass emergency recovery package.

**Why this priority**: Enrollment errors can permanently lock owners out of encrypted systems; baking pre-flight checks, rollback safety, and verified offline break-glass recovery into enrollment guarantees safe operations (Constitution Principle 6).

**Independent Test**: Run enrollment on a freshly LUKS-encrypted RHEL-family system; verify a dedicated LUKS keyslot is added (preserving the existing manual passphrase slot), `dracut` initramfs updates cleanly, an offline break-glass recovery package is generated and verified against the target volume, and the break-glass package actually unlocks the drive offline with zero network connectivity.

**Acceptance Scenarios**:

1. **Given** an un-enrolled RHEL-family system with an existing LUKS volume and at least one free keyslot, **When** the administrator runs the enrollment CLI, **Then** the CLI captures baseline hardware and LAN signals, provisions split shares with the LAN Lock server and off-site beacon(s), binds a dedicated LUKS keyslot, rebuilds initramfs, and generates a verified offline break-glass recovery package.
2. **Given** an enrolled system whose LAN Lock server and off-site beacons are completely destroyed or unreachable, **When** the administrator uses the break-glass recovery package offline at the console or Linux rescue shell, **Then** the administrator unlocks the LUKS volume and recovers all data by following only the bundled instructions.
3. **Given** an administrator attempts to finalize enrollment without exporting and confirming the break-glass recovery package (and without configuring an explicit unattended escrow target), **When** enrollment reaches finalization, **Then** enrollment refuses to complete until break-glass generation and verification succeed.

---

### User Story 4 - Client Health Check, Re-Keying & Unenrollment (Priority: P2)

As an administrator, I want Day-2 CLI commands to dry-run attestation against the live network, rotate unlock keys, regenerate a lost break-glass recovery package on an unlocked host, and cleanly unenroll a machine (removing its LUKS auto-unlock slot and `dracut` artifacts) without risking data loss.

**Why this priority**: Essential Day-2 lifecycle management for production homelab and small-office deployments.

**Independent Test**: On an enrolled host, run `verify` (dry-run attestation), `rotate` (re-keying), `breakglass-export`, and `unenroll`; verify dry-run reports per-signal results without mutating LUKS, key rotation validates the new slot before removing the old one, regenerated break-glass material unlocks offline, and after unenrollment the host boots cleanly via its preserved manual passphrase with server/beacon records revoked.

**Acceptance Scenarios**:

1. **Given** an enrolled running host, **When** the administrator executes `verify` (dry-run attestation), **Then** the CLI reports pass/fail/missing status for each configured signal category (hardware, local LAN, external ASN/IP, off-site canary/beacons) without modifying LUKS keyslots or rebooting.
2. **Given** an enrolled host, **When** the administrator executes `rotate`, **Then** a new split unlock secret is provisioned across server and beacons, bound to a new LUKS keyslot, and verified before the old auto-unlock LUKS keyslot is removed—while never touching the administrator recovery passphrase slot.
3. **Given** an enrolled host whose administrator executes `unenroll`, **When** unenrollment completes, **Then** the dedicated auto-unlock LUKS keyslot is revoked (preserving the administrator recovery slot), `dracut` LAN Lock artifacts are removed and initramfs is rebuilt, and local/beacon identities are marked revoked.

---

### Edge Cases

- **Initramfs rebuild failure mid-enrollment**: If `dracut` initramfs regeneration fails after LUKS binding or share provisioning, enrollment MUST roll back staged client configuration and newly added auto-unlock slot (or leave the original manual LUKS passphrase completely untouched) and report a clear actionable error so the host remains 100% bootable.
- **Full LUKS keyslots**: If all LUKS keyslots on any target volume are already occupied (or insufficient free slots exist for safe rotation), `enroll` and `rotate` MUST detect this pre-flight before making any mutations and exit cleanly with an actionable error.
- **Early-boot networking failures (DHCP failure, static IP, NIC renaming)**: The `dracut` module MUST support both DHCP and static IP early-boot configurations, bind deterministically to the enrolled interface (e.g., by MAC/persistent name), and fall back cleanly to the interactive console passphrase prompt on link or interface setup failure.
- **Lost break-glass package on an online unlocked host**: When an administrator loses a previously exported break-glass package while the host is online and unlocked, `breakglass-export` MUST allow generating and verifying a fresh offline break-glass recovery package from an authenticated administrative session.
- **Unenrollment safety guard (last remaining keyslot)**: `unenroll` MUST refuse to remove the auto-unlock keyslot if no independent administrator recovery passphrase slot remains active on the LUKS volume, preventing self-inflicted lockout.
- **Multi-volume partial failure during early boot**: If unlocking one secondary volume fails after root succeeds (or vice versa), the client MUST clear sensitive memory and cleanly hand off any remaining locked volume to the standard console passphrase prompt without hanging boot.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-009**: The client MUST provide a RHEL-compatible `dracut` early-boot module that executes prior to root filesystem mount as a lightweight `systemd-ask-password` agent answering `systemd-cryptsetup` volume unlock requests with minimal Linux service dependencies, and MUST exit cleanly with zero persistent LAN Lock daemon remaining after switch-root.
- **FR-010**: The early-boot client MUST implement configurable bounded retry with exponential backoff to survive staggered infrastructure startup after power outages, while keeping the standard interactive console/IPMI/Plymouth LUKS passphrase prompt concurrently active so an operator can unlock manually at any instant without waiting for retries to exhaust.
- **FR-011**: The client MUST bind its automated unlock secret to a dedicated LUKS keyslot and MUST NEVER overwrite, modify, or remove the administrator's independent recovery passphrase keyslot during enrollment, rotation, unenrollment, or `RevokeAutoSlot` duress (only an explicitly opted-in, cryptographically verified `WipeAllKeyslots` duress event MAY erase all LUKS keyslots).
- **FR-012**: Client enrollment MUST generate a self-contained **Break-Glass Emergency Recovery Package** containing: (a) a freshly generated dedicated high-entropy random recovery key bound to its own dedicated LUKS recovery keyslot by default (or the verified existing administrator recovery passphrase when `--use-existing-passphrase` is explicitly requested on tight-slot hosts), (b) a verified LUKS header backup for each enrolled volume, (c) target volume metadata (volume UUID, device mapping, cipher/header parameters, keyslot indices, enrollment timestamp), and (d) plain-text step-by-step offline recovery instructions usable from a standard Linux rescue shell with zero network connectivity.
- **FR-013**: Enrollment MUST verify that the generated break-glass recovery material is valid for the target LUKS volume(s) and MUST require explicit operator confirmation (or an explicitly configured unattended escrow destination) before marking enrollment complete.
- **FR-014**: Core client logic (attestation signal collection, split-secret protocol client, LUKS keyslot lifecycle management, and break-glass package creation/verification) MUST be isolated behind clean distro-agnostic internal interfaces separate from `dracut`-specific hooks, enabling future Debian (`initramfs-tools`), Arch (`mkinitcpio`), and optional Clevis / `systemd-cryptsetup` adapters without duplicating core logic.
- **FR-015**: The client CLI MUST provide `enroll`, `verify` (dry-run attestation), `rotate` (safe add-verify-remove keyslot rotation), `breakglass-export` (offline recovery package generation/regeneration), and `unenroll` (safe auto-slot revocation and initramfs cleanup) subcommands. Online registration, rotation, and revocation MUST authenticate to server and beacon management endpoints using single-use, time-bounded enrollment tokens by default, and `enroll` MUST additionally support an `--offline-bundle` mode that exports signed per-peer registration bundles for air-gapped hosts and constrained servers.
- **FR-016**: All reconstructed unlock secrets, split shares, and recovery passphrases handled in client volatile memory MUST be explicitly zeroized immediately after LUKS unlock or upon any error, timeout, or operator interrupt, and MUST NEVER be persisted to `/boot`, initramfs images, swap, or plaintext logs.
- **FR-017**: `enroll` and `rotate` MUST perform pre-flight checks confirming sufficient free LUKS keyslots (at least 2 free slots for default `enroll` with a dedicated break-glass recovery slot, or 1 free slot with `--use-existing-passphrase` and for `rotate`) and active recovery keyslot presence before mutating disk headers, and MUST roll back staged changes cleanly if initramfs rebuild or remote share registration fails so the host always remains bootable via its manual passphrase.
- **FR-018**: The `dracut` early-boot configuration MUST support both DHCP and static IPv4/IPv6 network setups bound deterministically to the enrolled network interface(s), failing closed cleanly to the local console LUKS prompt if interface bring-up or network configuration fails.
- **FR-019**: `unenroll` MUST verify that at least one independent administrator recovery keyslot remains valid before removing the dedicated auto-unlock keyslot, rebuild initramfs without LAN Lock artifacts, and notify/revoke the client record cleanly.
- **FR-020**: When TPM 2.0 hardware is present during enrollment, the client MUST automatically seal its early-boot authentication private key to the TPM 2.0 device and include TPM unseal support in the `dracut` initramfs; on hosts without TPM 2.0, enrollment MUST emit a clear warning and fall back to storing the authentication key as an `0600` keyfile inside the initramfs without pulling unnecessary TPM dependencies into the initramfs image.
- **FR-021**: Early-boot duress execution MUST be disabled by default in client configuration; ONLY when a client is explicitly opted in locally AND receives a cryptographically verified, active-nonce-bound duress token from the LAN Lock server or an off-site beacon MAY the early-boot agent execute the authorized LUKS duress action (`RevokeAutoSlot` removing only the dedicated LAN Lock auto-unlock keyslot, or `WipeAllKeyslots` erasing all LUKS keyslots on enrolled target volumes) and then transition cleanly to a non-booting fallback state. Missing, delayed, or ambiguous signals MUST NEVER trigger any duress action.

### Key Entities *(include if feature involves data)*

- **Early-Boot Client Agent**: Minimal initramfs `systemd-ask-password` agent invoked by `dracut` before root mount to bring up enrolled networking, execute the LAN Lock split-secret unlock protocol, answer `systemd-cryptsetup` unlock prompts for target LUKS volume(s), zeroize memory, and exit cleanly on unlock, retry expiry, or manual operator entry.
- **Client Configuration Bundle**: Non-secret early-boot configuration embedded in initramfs containing LAN Lock server address and pinned public key, off-site beacon endpoint(s) and pinned public keys, M-of-N threshold, client identity and TPM-sealed handle (or `0600` fallback authentication keyfile on non-TPM hosts), enrolled interface/network settings (DHCP or static), target LUKS volume UUID(s), and retry/backoff policy — strictly never containing any secret share or LUKS unlock key.
- **Break-Glass Emergency Recovery Package**: Self-contained offline recovery bundle (optionally operator-passphrase-encrypted archive plus printable recovery sheet) holding verified recovery key material, LUKS header backup(s), volume metadata, and plain-text Linux rescue-shell instructions for 100% network-independent data recovery.
- **LUKS Keyslot Binding**: Persistent metadata mapping each enrolled target volume UUID to its dedicated LAN Lock auto-unlock keyslot index, optional dedicated break-glass recovery keyslot index, current `share_epoch`, and verified presence of a separate preserved administrator recovery keyslot.
- **Enrollment Transaction**: Atomic/rollback-capable workflow state tracking baseline discovery, pre-flight slot checks, server/beacon registration, LUKS slot binding, break-glass verification, and `dracut` initramfs regeneration so partial failures never leave a host unbootable.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-004**: On RHEL 9, Rocky Linux 9, AlmaLinux 9, and Fedora test targets, an enrolled host boots unattended from cold power-off in 100% of nominal test runs and 100% of 60-second staggered-power-recovery test runs, with zero residual LAN Lock daemon running post-boot.
- **SC-005**: When the LAN Lock server or required off-site beacons are offline (or early-boot networking fails), 100% of test boots reach a working interactive console LUKS passphrase prompt within the configured retry timeout plus 5 seconds (and immediately on operator console interrupt).
- **SC-006**: A freshly generated or regenerated break-glass recovery package unlocks the encrypted volume(s) offline in a clean Linux rescue environment with zero network access in under 5 minutes by following only its bundled plain-text instructions.
- **SC-007**: 100% of Day-2 lifecycle and duress-safety tests (`verify` dry-run, `rotate` keyslot rotation, `breakglass-export`, failed-initramfs enrollment rollback, full-keyslot pre-flight refusal, `unenroll` last-slot safety guard, opt-in verified `RevokeAutoSlot`/`WipeAllKeyslots` duress execution, and 0% destructive action when duress is not opted in or signals are merely missing) complete with expected outcomes and zero unintended data loss.

## Assumptions

- **Protocol Dependency**: This feature builds directly on the split-secret unlock, environmental attestation, and off-site beacon protocol specified and implemented in `001-split-secret-unlock-protocol` (including `lanlock-proto`, `lanlock-core`, and `lanlock-client`).
- **Target Distribution Scope**: v1 targets RHEL 9+, Rocky Linux 9+, AlmaLinux 9+, and Fedora (`dracut` + LUKS2/LUKS1 via standard Linux `cryptsetup`). Debian (`initramfs-tools`), Arch (`mkinitcpio`), and optional Clevis / `systemd-cryptsetup` adapters are deferred post-v1 per the project Constitution, though clean internal adapter seams are established in this feature (`FR-014`).
- **Unattended Installer Integration**: The Anaconda installer plugin is governed by a sibling feature specification that reuses this feature's enrollment library and unattended break-glass escrow seam (`FR-013`).
- **Administrative Enrollment Privileges**: Running `enroll`, `rotate`, `breakglass-export`, and `unenroll` requires root/administrative privileges on the target client host to read/bind LUKS keyslots, back up LUKS headers, and rebuild `dracut` initramfs images, while `verify` can report attestation readiness without mutating LUKS.
- **Server & Beacon Enrollment Endpoint**: During online `enroll`, `rotate`, and `unenroll`, the CLI authenticates to the LAN Lock server and off-site beacon(s) using single-use, time-bounded administrator-issued enrollment tokens (no hardcoded default credentials per Constitution Prohibited Pattern #5); `--offline-bundle` provides an equivalent air-gapped and constrained-server registration path without requiring live management APIs.
