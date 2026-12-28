# LAN Lock Documentation

Operational guides, architecture references, and runbooks for **LAN Lock** — unattended, environment-attested split-secret LUKS decryption with joint-seizure defense.

## Guides

- **[Tiered Foreign-Network Policy, Active Lockdown & Duress Handling](./tiered-policy-and-duress.md)**: Complete guide to the four-tier verdict engine (`ALLOW`, `SOFT_FAIL`, `LOCKOUT`, `DURESS`), Confirmed Hostile Rules, opt-in destructive duress safeguards, `< 2 minute` panic arm/clear/re-authorize runbook, M-of-N beacon quorum behavior, post-duress host actions, and offline tamper-evident audit chain verification.

## Feature Specifications & Contracts

- [Feature 001 — Split-Secret Unlock, Environmental Attestation & Off-Site Beacon Protocol](../specs/001-split-secret-unlock-protocol/spec.md)
- [Feature 002 — RHEL Dracut Early-Boot Client, Enrollment CLI & Break-Glass Recovery Package](../specs/002-rhel-dracut-client-enrollment/spec.md)
- [Feature 003 — Tiered Foreign-Network Policy, Active Lockdown & Duress Handling](../specs/003-tiered-policy-duress-lockdown/spec.md)
