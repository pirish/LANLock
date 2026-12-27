# Phase 0 Research: RHEL Dracut Early-Boot Client, Enrollment CLI & Break-Glass Recovery Package

**Feature**: `002-rhel-dracut-client-enrollment`  
**Date**: 2026-12-27  
**Status**: Complete (all technical unknowns resolved)

## 1. Early-Boot Dracut & `systemd-ask-password` Integration (`FR-009`, `FR-010`)

- **Decision**: Implement a native Rust `systemd-ask-password` early-boot agent (`lanlock-client askpass`) packaged as a RHEL-compatible `dracut` module (`dracut/90lanlock/`) activated via `lanlock-luks-askpass.path` (`DirectoryNotEmpty=/run/systemd/ask-password`) and `lanlock-luks-askpass.service`.
- **Rationale**:
  - On RHEL 9+, Rocky Linux 9+, AlmaLinux 9+, and Fedora, `systemd-cryptsetup@.service` emits standard INI ask-password files (`/run/systemd/ask-password/ask.*`) containing `Id=cryptsetup:...`, `Message=...`, `Socket=/run/systemd/ask-password/sck.*`, and `NotAfter=<monotonic_usec>`.
  - Answering over the UNIX `SOCK_DGRAM` socket (`+<passphrase_bytes>`) per the systemd Password Agents Specification allows the native console, serial, IPMI, and Plymouth passphrase prompt to stay live concurrently. If an administrator types their manual passphrase at any point during retry backoff, `systemd-cryptsetup` unlocks immediately and deletes the `ask.*` file; our agent detects file disappearance, cancels retries, zeroizes memory, and exits cleanly.
  - Adding `Conflicts=initrd-switch-root.target` and `Before=initrd-switch-root.target` guarantees systemd terminates the agent prior to `switch-root`, leaving zero residual post-boot daemon (`US1` AC #3).
  - Returning exit code `0` on retry exhaustion or network failure prevents systemd from dropping into emergency mode and leaves the interactive LUKS prompt ready (`SC-005`).
- **Alternatives considered**:
  - *Custom pre-crypt hook calling `cryptsetup open` directly*: Fights with `systemd-cryptsetup` and Plymouth over `/dev/console` TTY control and complicates concurrent IPMI/serial console manual override.
  - *Shell-only dracut script invoking `curl`/Python*: Violates Principle 5 (initramfs bloat and runtime attack surface) and makes deterministic memory zeroization impossible.

## 2. Distro-Agnostic Core & Adapter Seam Architecture (`FR-014`, Principle 5)

- **Decision**: Add a new crate `crates/lanlock-enroll` (library + `lanlock` CLI binary) defining four clean trait abstractions:
  1. `LuksBackend` (`inspect_volume`, `free_keyslots`, `add_keyslot`, `verify_key`, `kill_slot`, `erase_all`, `backup_header`) — backed by `CryptsetupLuksBackend` (real Linux `cryptsetup`) in production and `MockLuksBackend` (in-memory/file LUKS simulator) in automated tests.
  2. `InitramfsAdapter` (`stage_config`, `rebuild`, `cleanup`, `rollback`) — backed by `DracutAdapter` in v1 (generating `/etc/dracut.conf.d/90-lanlock.conf` and running `dracut --force`), ready for future Debian `initramfs-tools`, Arch `mkinitcpio`, and Clevis/`systemd-cryptsetup` adapters.
  3. `KeyProtectionProvider` (`seal_identity_key`, `unseal_identity_key`) — backed by `Tpm2KeyProvider` (auto-detected via `/dev/tpmrm0` using `tpm2_createprimary`/`tpm2_create`/`tpm2_load`/`tpm2_unseal`) and `FileKeyProvider` (`0600` keyfile fallback with explicit warning on non-TPM hosts).
  4. `RegistrationClient` (`register_server`, `register_beacon`, `rotate_server`, `rotate_beacon`, `revoke_server`, `revoke_beacon`) — backed by `OnlineTokenRegistrationClient` (authenticated HTTP/HTTPS using single-use enrollment tokens) and `OfflineBundleRegistrationClient` (`--offline-bundle` signed export files).
- **Rationale**: Keeps all core enrollment, transaction rollback, LUKS slot safety, and break-glass packaging logic 100% independent of RHEL/`dracut` shell glue and fully testable without root privileges or physical block devices in CI.
- **Alternatives considered**:
  - *Coupling `cryptsetup` and `dracut` shell commands directly inside CLI handlers*: Untestable in non-root/WSL CI environments and blocks v2 Debian/Arch/Clevis expansion.

## 3. Break-Glass Emergency Recovery Package Design (`FR-012`, `FR-013`, `SC-006`)

- **Decision**:
  - **Recovery Key Generation**: Default `enroll` and `breakglass-export` generate a fresh 160-bit CSPRNG recovery key formatted as 8 groups of 4 Crockford Base32 characters (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`, excluding ambiguous `I`, `L`, `O`, `U`), bind it to a dedicated LUKS recovery keyslot, and immediately verify it via `LuksBackend::verify_key`. `--use-existing-passphrase` skips creating the extra slot and verifies the administrator's existing passphrase instead.
  - **Self-Contained Archive**: Produce a portable archive (`tar.gz`, optionally AEAD-encrypted as `.tar.gz.lanlock-enc` with Argon2id/PBKDF2-derived ChaCha20-Poly1305 when operator requests archive encryption, OR plain `0600` `.tar.gz` for offline vault/USB storage) containing:
    - `manifest.json` (volume UUIDs, device paths, cipher info, keyslot indices, SHA-256 digests of header backups, 6-char recovery confirmation fingerprint)
    - `headers/<volume_uuid>.luks.hdr` (verified LUKS header backup per volume)
    - `recovery-key.txt` (human-typable recovery key + QR-friendly single line)
    - `RECOVERY-INSTRUCTIONS.txt` (plain-text rescue-shell commands requiring only standard Linux `cryptsetup`, zero LAN Lock binaries, and zero network access)
  - **Confirmation / Escrow Gate**: Interactive enrollment requires the operator to type back the 6-character manifest confirmation code (`recovery_fingerprint`) before enrollment finalizes; unattended installer (Anaconda) workflows may pass `--escrow-output <path> --confirm-escrow` to satisfy `FR-013` non-interactively.
- **Rationale**: Directly fulfills Principle 6 and `SC-006` (offline rescue in `< 5 minutes` with standard Linux tools only) while preventing silent skipping of recovery generation.
- **Alternatives considered**:
  - *Proprietary binary-only recovery format requiring a LAN Lock CLI tool to read*: Fails `SC-006` because a clean Linux rescue ISO does not include LAN Lock binaries.

## 4. TPM 2.0 Identity Key Auto-Sealing & Conditional Initramfs Inclusion (`FR-020`)

- **Decision**:
  - During `enroll`, check whether `/dev/tpmrm0` (and `tpm2_createprimary`/`tpm2_create`/`tpm2_load`/`tpm2_unseal`) is accessible.
  - If present: seal the 32-byte Ed25519 client identity private key seed under the TPM 2.0 storage primary key, write the sealed `.pub`/`.priv` blobs to `/etc/lanlock/identity.tpm2.json`, set `identity_key_mode = "tpm2"` in `/etc/lanlock/client.json`, and instruct `dracut/90lanlock/module-setup.sh` to include TPM unseal helpers and kernel module `tpm_tis`/`tpm_crb`.
  - If absent (e.g., VMs or older homelab servers): log a clear warning, write the key seed as `0600` `/etc/lanlock/identity.key`, set `identity_key_mode = "file"`, and omit TPM2 tools from the initramfs image to keep initramfs minimal.
- **Rationale**: Maximizes hardware-bound security where TPM 2.0 exists while preserving zero-friction compatibility and small initramfs size on non-TPM hosts.
- **Alternatives considered**:
  - *Mandatory TPM 2.0*: Excludes many homelab VMs and older bare-metal servers.
  - *Always bundling TPM2 stack in initramfs*: Unnecessarily bloats initramfs on non-TPM hosts (Principle 5).

## 5. Online Single-Use Enrollment Tokens & Offline Registration Bundles (`FR-015`)

- **Decision**:
  - Add dedicated authenticated enrollment management endpoints (`/v1/admin/enroll`, `/v1/admin/rotate`, `/v1/admin/revoke`) on `lanlock-beacon` and on a separate management listener in `lanlock-server` (strictly separate from the minimal `:7443` `CORE_UNLOCK_V1` TCP protocol, preserving Principle 4).
  - Authenticate requests via single-use, monotonic-TTL (default 15 minutes) 32-byte CSPRNG enrollment tokens stored as SHA-256 digests (`EnrollmentTokenStore`), consumed atomically on first use — zero default or hardcoded credentials (Prohibited Pattern #5).
  - Support `--offline-bundle <dir>` in `lanlock enroll` to emit signed, `0600`-permissioned per-peer registration bundles (`server-registration.json` and `beacon-<id>-registration.json`) so administrators can enroll hosts against air-gapped servers or future ESP32 servers with no management API.
- **Rationale**: Delivers single-command guided enrollment (`US3`) while keeping the core unlock wire protocol completely uncluttered and ESP32-compatible.
- **Alternatives considered**:
  - *Adding management opcodes to the `:7443` core unlock TCP protocol*: Violates Principle 4 and `FR-007` (strict separation of unlock protocol from management APIs).

## 6. Opt-In Early-Boot LUKS Duress Execution (`FR-021`)

- **Decision**:
  - Client Configuration Bundle defaults `allow_duress_execution = false`.
  - When `allow_duress_execution == true` AND `run_unlock_orchestrator` returns `UnlockOutcome::DuressVerified { action, .. }` (already cryptographically verified against the pinned server or beacon Ed25519 key and active handshake nonces):
    - `DuressAction::RevokeAutoSlot`: calls `LuksBackend::kill_slot(volume, auto_unlock_keyslot)` on each enrolled target volume, preserving the administrator's manual recovery and break-glass keyslots.
    - `DuressAction::WipeAllKeyslots`: calls `LuksBackend::erase_all(volume)` (`cryptsetup erase --batch-mode`) on each enrolled target volume.
  - Zeroizes all memory immediately and transitions cleanly to non-booting fallback. Missing, delayed, or ambiguous signals NEVER reach `DuressVerified`.
- **Rationale**: Satisfies Principle 3 (zero false-positive destruction, strictly opt-in, replay-protected) and Principle 6 (recovery slot preserved unless explicit confirmed full-nuke executes).
- **Alternatives considered**:
  - *Executing duress without local `allow_duress_execution` opt-in*: Violates Principle 3's strict opt-in mandate.
