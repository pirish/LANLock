# LAN Lock Documentation

Operational guides, architecture references, and runbooks for **LAN Lock** — unattended, environment-attested split-secret LUKS decryption with joint-seizure defense.

## Guides

- **[LAN Lock Server Appliance (Pi Zero), Management Web UI & Encrypted Backup Guide](./server-appliance-and-webui.md)**: Pi Zero installation, hardened systemd setup, `init` vs. `--allow-web-init`, HTTPS Web UI & optional TOTP 2FA, local `reset-admin` recovery, SD-card checkpointed audit retention, and `< 5 minute` encrypted `.llbak` hardware migration.
- **[Tiered Foreign-Network Policy, Active Lockdown & Duress Handling](./tiered-policy-and-duress.md)**: Complete guide to the four-tier verdict engine (`ALLOW`, `SOFT_FAIL`, `LOCKOUT`, `DURESS`), Confirmed Hostile Rules, opt-in destructive duress safeguards, `< 2 minute` panic arm/clear/re-authorize runbook, M-of-N beacon quorum behavior, post-duress host actions, and offline tamper-evident audit chain verification.

## Feature Specifications & Contracts

- [Feature 001 — Split-Secret Unlock, Environmental Attestation & Off-Site Beacon Protocol](../specs/001-split-secret-unlock-protocol/spec.md)
- [Feature 002 — RHEL Dracut Early-Boot Client, Enrollment CLI & Break-Glass Recovery Package](../specs/002-rhel-dracut-client-enrollment/spec.md)
- [Feature 003 — Tiered Foreign-Network Policy, Active Lockdown & Duress Handling](../specs/003-tiered-policy-duress-lockdown/spec.md)
- [Feature 004 — LAN Lock Server Appliance (Pi Zero), Management Web UI & Encrypted Backup/Export](../specs/004-server-appliance-webui-backup/spec.md)
