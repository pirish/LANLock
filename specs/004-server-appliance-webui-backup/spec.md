# Feature Specification: LAN Lock Server Appliance (Pi Zero), Management Web UI & Encrypted Backup/Export

**Feature Branch**: `004-server-appliance-webui-backup`

**Created**: 2026-12-27

**Status**: Draft

**Input**: User description: "LAN Lock Server Appliance (Pi Zero), Management Web UI & Encrypted Backup/Export — Lightweight Linux server appliance targeting Raspberry Pi Zero, authenticated management Web UI, audit visibility, off-site beacon configuration, and dedicated encrypted backup/export & restore."

## Clarifications

### Session 2026-12-27

- Q: What authentication mechanism should the management Web UI require for the administrator account in v1? → A: Option B — Operator-defined strong password required by default, with optional TOTP authenticator-app 2FA toggleable in Web UI settings and resettable via the local root CLI if lost or if clock drifts.
- Q: How should first-run initialization (generating unique server identity keys, TLS certificates, and the operator-defined administrator password) work on a newly installed Raspberry Pi Zero? → A: Option C — Local `init` CLI (interactive + headless provisioning) as the default where the daemon refuses to start uninitialized, plus an optional one-time-token HTTPS Web setup wizard enabled only when explicitly started uninitialized with `--allow-web-init` (locking permanently once initialized).
- Q: When restoring an encrypted backup onto a replacement LAN Lock server, how should the replacement server handle administrator login credentials and Web UI TLS certificates? → A: Option A — Full drop-in restore by default (archive includes server identity, share vault, clients, policies, beacons, panic state, hashed admin credentials/TOTP, and TLS cert/key), with optional CLI `--keep-local-admin` and `--keep-local-tls` override flags when migrating to a host with different local credentials or hostname certificates.
- Q: How should the server bound persistent audit log growth on a Raspberry Pi Zero SD card while keeping the tamper-evident hash chain verifiable? → A: Option B — Automatic bounded retention with a configurable cap (default 10,000 newest entries) pruned in periodic batches, recording a node-signed checkpoint (`pruned_through_seq`, `anchor_hash`) so offline audit verification remains valid from the checkpoint forward.
- Q: What default Web UI session timeout and failed-login lockout policy should protect the management interface? → A: Strict security defaults (15-minute idle timeout, 1-hour max session lifetime, 3 consecutive failed logins → 30-minute lockout, immediately clearable via local root CLI), with operator-configurable timeout and lockout settings (including balanced `30m/8h/5→15m` and relaxed `2h/24h/10→5m` profiles).

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Lightweight Deployment on Raspberry Pi Zero (Priority: P1)

As a homelab or small-office administrator, I want to deploy the LAN Lock server on a low-power Raspberry Pi Zero (512 MB RAM, ARM) with minimal resource consumption, automated service startup after power loss, and secure-by-default initialization with no default credentials.

**Why this priority**: The Raspberry Pi Zero is the primary v1 target appliance; if the server is too heavy, fails to initialize securely, or corrupts its state after power loss, it fails the core use case.

**Independent Test**: Install and run the LAN Lock server on a Raspberry Pi Zero-class environment (or resource-constrained 512 MB RAM Linux environment), complete first-run initialization, simulate a sudden power cut and reboot, and verify the server starts automatically without state corruption and serves concurrent unlock requests within memory limits.

**Acceptance Scenarios**:

1. **Given** a fresh installation on a Pi Zero-class Linux device, **When** first-run initialization completes via either the local `init` CLI or the explicit `--allow-web-init` one-time-token HTTPS setup wizard, **Then** unique server cryptographic identity keys, TLS credentials, and an operator-chosen administrator credential are generated, the setup wizard permanently locks, the unlock service starts automatically on boot, and no default or hardcoded passwords exist (running uninitialized without `--allow-web-init` refuses startup).
2. **Given** an unexpected power loss while the server is idle or handling unlock traffic, **When** power returns and the device boots, **Then** the server starts cleanly without storage corruption and resumes serving enrolled clients automatically.

---

### User Story 2 - Authenticated Web UI for Client, Policy & Beacon Management (Priority: P1)

As an administrator, I want a clean, lightweight, TLS-protected Web UI to view enrolled clients, inspect recent unlock attempts and per-signal attestation mismatches, generate enrollment tokens, approve/suspend/re-enable/revoke clients, edit attestation and duress policies, monitor off-site beacon health, and trigger emergency panic mode with confirmation safeguards.

**Why this priority**: Makes day-to-day administration, diagnosing failed unlocks, and managing security policies accessible without hand-editing raw files or memorizing complex commands.

**Independent Test**: Log into the Web UI over HTTPS from a LAN browser; verify dashboard status, generate an enrollment token, inspect a failed attestation audit entry showing the exact mismatched signal, update a policy rule, suspend and re-enable a client, test live beacon health, and verify every state change takes effect immediately on the unlock service.

**Acceptance Scenarios**:

1. **Given** an authenticated administrator in the Web UI, **When** they open the dashboard, **Then** they see server health, off-site beacon connectivity status, enrolled client statuses (`active`, `locked_out`, `duress_armed`, `revoked`), active panic state, and recent unlock/mismatch audit events.
2. **Given** a client failed automatic unlock due to a changed local signal (such as a replaced gateway MAC), **When** the administrator inspects the client's audit entry in the Web UI, **Then** the UI clearly identifies which specific signal mismatched and lets the administrator update the policy baseline or keep the client locked out.
3. **Given** an unauthenticated user attempts to access any management page or administrative route, **When** they send a request, **Then** access is denied, the attempt is logged, and repeated failed logins are rate-limited/locked out.

---

### User Story 3 - Dedicated Encrypted Backup, Export & Verified Restore (Priority: P1)

As an administrator, I want a dedicated backup and export feature (available in both the Web UI and the server CLI) that exports the server's cryptographic identity, client registry, policies, beacon configuration, and local encrypted secret shares into a strongly encrypted, integrity-checked archive so I can migrate or recover onto replacement Pi Zero hardware in minutes without re-enrolling every machine.

**Why this priority**: Hardware failure of a $15 Raspberry Pi Zero or its SD card must never force an administrator to re-enroll an entire fleet of encrypted hosts.

**Independent Test**: Export an encrypted backup from Server A using a strong passphrase, run dry-run backup verification, provision a fresh Server B, restore the backup onto Server B, confirm a tampered or wrong-passphrase archive is rejected without altering existing state, and verify an existing enrolled client unlocks seamlessly against Server B on first boot.

**Acceptance Scenarios**:

1. **Given** a populated LAN Lock server, **When** the administrator triggers a backup export protected by an operator-supplied backup passphrase (or recovery key), **Then** the server produces an encrypted, authenticated backup archive containing server identity, local share vault, client registry, policies, beacon configuration, panic state, hashed administrator credentials (with optional TOTP), and TLS certificate/key—never any complete LUKS unlock keys.
2. **Given** a freshly installed replacement server, **When** the administrator restores a valid backup archive with the correct passphrase, **Then** the complete server state is restored for immediate drop-in operation (with optional `--keep-local-admin` and `--keep-local-tls` CLI overrides) and existing enrolled clients unlock without re-enrollment.
3. **Given** a corrupted, truncated, or tampered backup archive (or wrong passphrase), **When** verification or restore is attempted, **Then** the server rejects the archive cleanly without altering any live server state.

---

### Edge Cases

- **SD card write endurance**: What happens over months or years of operation on a Raspberry Pi Zero SD card? Persistent writes and audit logging MUST minimize unnecessary flash wear via crash-safe atomic storage writes and automatic bounded audit retention (configurable cap defaulting to 10,000 entries) pruned in batches with a node-signed checkpoint (`pruned_through_seq`, `anchor_hash`) so offline chain verification remains intact.
- **Accidental network exposure of the Web UI**: What happens if the server sits on a dual-homed or semi-trusted LAN? The management Web UI MUST bind only to explicitly configured trusted interface(s)/address(es), enforce TLS encryption, protect sessions against forgery, and enforce login rate-limiting and temporary lockout after repeated failed authentication attempts.
- **Forgotten Web UI administrator password**: What happens if the administrator forgets their Web UI password? The server CLI MUST provide a local physical-console/root-shell credential reset mechanism that requires local system privilege and never weakens remote authentication.
- **Disabling or isolating the Web UI**: What happens if an administrator disables the Web UI or restricts it to a dedicated management VLAN? The minimal client early-boot unlock service MUST remain completely unaffected and continue serving enrolled clients normally.
- **Restore onto a non-empty server**: What happens if an administrator accidentally starts a restore onto a server that already holds enrolled clients? Restore MUST validate the archive completely in a dry-run/staging step before replacing live state, and MUST require explicit overwrite confirmation when live state already exists.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-024**: The LAN Lock server MUST operate reliably within Raspberry Pi Zero-class resource constraints (<= 512 MB RAM, low-power ARM CPU, crash-safe storage on SD/flash media) and start automatically on boot after unexpected power loss without state corruption.
- **FR-025**: The server MUST enforce secure-by-default initialization: unique server identity keypair generation, mandatory operator-defined administrator credentials with a strong password (prohibiting default or hardcoded passwords), optional TOTP authenticator-app 2FA toggleable after setup, and TLS-encrypted management access bound strictly to explicitly configured LAN interfaces/addresses. The server MUST support local `init` CLI initialization (interactive and headless) and refuse uninitialized startup by default, while optionally supporting a temporary one-time-console-token HTTPS setup wizard when explicitly launched with `--allow-web-init` that permanently disables itself once initialized.
- **FR-026**: The authenticated Web UI MUST support: (a) client registry viewing, single-use enrollment token generation, suspension/lockout, re-enabling/re-authorization, and revocation; (b) per-client and default attestation & duress policy editing (including double-confirmation safeguards for destructive duress modes); (c) structured, tamper-evident audit log viewing with per-signal mismatch diagnostics and offline export; (d) off-site beacon configuration and live reachability/health checks; and (e) explicit panic activation and clearing with confirmation safeguards.
- **FR-027**: The server MUST provide a dedicated backup/export and restore capability (accessible via both the Web UI and server CLI) that produces a versioned, encrypted, authenticated archive containing server identity keys, local share vault, client registry, policies, beacon configuration, panic state, hashed administrator credentials (and optional TOTP secret), and TLS certificate/key, protected by an operator-supplied backup passphrase or recovery key (never containing complete LUKS unlock keys). CLI restore MUST support optional `--keep-local-admin` and `--keep-local-tls` flags for replacement hosts that retain local credentials or certificates.
- **FR-028**: The backup facility MUST include a non-destructive verification / dry-run check mode (in both Web UI and CLI) that validates archive decryptability, cryptographic authenticity, and schema compatibility without modifying live server state; full restore MUST validate the entire archive before atomically replacing live state and require explicit confirmation if existing state is present.
- **FR-029**: Management Web UI and administrative endpoints MUST be strictly isolated from the minimal client unlock service so the Web UI can be disabled or bound to a separate management interface/VLAN without disrupting client early-boot unlocks or constrained-hardware wire protocol compatibility.
- **FR-030**: The server MUST provide a local recovery procedure accessible from physical console or root shell covering administrator password reset, TOTP 2FA reset/disable, encrypted backup export, dry-run backup verification, and full restore.
- **FR-031**: The server MUST enforce Web UI session expiration and failed-login rate-limiting/lockout—defaulting to a strict security profile (`15-minute` idle timeout, `1-hour` max session lifetime, and `3` consecutive failed logins triggering a `30-minute` temporary lockout clearable via local root CLI) while allowing operators to configure custom or preset (`strict`, `balanced`, `relaxed`) timeout and lockout thresholds—log all unauthorized management access attempts, and protect SD card write endurance via crash-safe atomic writes and automatic bounded audit retention (configurable cap defaulting to 10,000 entries, pruned in batches with a node-signed checkpoint preserving offline hash-chain verification from the checkpoint forward).
- **FR-032**: Comprehensive operator documentation MUST be added covering Pi Zero appliance deployment and service auto-start, first-run initialization, TLS certificate setup, Web UI workflows, local admin password reset, and encrypted backup/verify/restore hardware migration.

### Key Entities *(include if feature involves data)*

- **Server Appliance State**: Complete durable state of a LAN Lock server node comprising its unique cryptographic identity, encrypted local share vault, client registry, attestation & duress policy store, off-site beacon configurations, panic state, administrator credential record, and bounded tamper-evident audit log.
- **Administrator Account & Session**: Operator-defined management credentials (stored only as salted, memory-hard password hashes plus optional encrypted TOTP 2FA secret) and authenticated, forgery-protected Web UI sessions enforcing configurable idle/absolute timeouts and failed-login lockouts (strict defaults: 15m idle / 1h max / 3 failures → 30m lockout).
- **Encrypted Backup Archive**: Self-contained, versioned, integrity-protected encrypted export bundle containing the full Server Appliance State—including hashed administrator credentials, optional TOTP secret, and TLS certificate/key, while strictly excluding plaintext passphrases and complete client LUKS keys—for verified disaster recovery and drop-in hardware migration.
- **Beacon Health Status**: Live connectivity, latency, and reachability diagnostic snapshot for each configured off-site beacon displayed in the Web UI.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-010**: On a 512 MB RAM Pi Zero-class environment, the server idles under 100 MB RAM and handles at least 10 concurrent booting clients simultaneously without timeout or out-of-memory errors.
- **SC-011**: Full hardware migration via encrypted backup export and restore onto a fresh replacement server completes in under 5 minutes and unlocks previously enrolled clients on the first boot with 100% success.
- **SC-012**: 100% of corrupted, truncated, tampered, or wrong-passphrase backup archives are rejected during both dry-run verification and restore before any live server state is modified.
- **SC-013**: 100% of unauthenticated requests to management Web UI pages and administrative actions are rejected and recorded in the audit log, and repeated brute-force login attempts are throttled/locked out automatically.

## Assumptions

- **Existing Protocol & Policy Foundation**: This feature builds directly on the split-secret unlock server (`001-split-secret-unlock-protocol`), enrollment token APIs (`002-rhel-dracut-client-enrollment`), and four-tier policy/panic/tamper-evident audit engine (`003-tiered-policy-duress-lockdown`), keeping the `:7443` client unlock protocol untouched for v2 ESP32 compatibility.
- **Single-Administrator v1 Scope**: v1 targets homelab and small-office deployments with a single operator-defined administrator credential (multi-user RBAC and external SSO/OIDC are deferred to post-v1).
- **Self-Contained Lightweight Web UI**: The Web UI is served directly by the LAN Lock server with zero external CDN dependencies so it functions 100% offline inside isolated LANs and fits comfortably inside Raspberry Pi Zero RAM/CPU budgets.
- **TLS Provisioning**: First-run initialization supports both operator-supplied TLS certificates and auto-generated self-signed LAN TLS certificates so HTTPS is always enforced out of the box without blocking initial setup.
- **Excluded Post-v1 Items**: Server Terminal User Interface (TUI) and ESP32 MicroPython server implementation remain explicitly deferred to post-v1 per the LAN Lock Constitution.
