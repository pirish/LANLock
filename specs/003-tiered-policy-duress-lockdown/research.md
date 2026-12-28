# Research & Architecture Decisions: Tiered Foreign-Network Policy, Active Lockdown & Duress Handling

**Feature**: `003-tiered-policy-duress-lockdown`  
**Date**: 2026-12-27  
**Spec**: [spec.md](./spec.md)

---

## Decision 1: Four-Tier Verdict Engine & Multi-Factor Confirmed Hostile Rules

- **Decision**: Introduce an explicit `PolicyVerdict` (`Allow`, `SoftFail`, `Lockout`, `Duress`) with strict precedence (`Duress > Lockout > SoftFail > Allow`) in `crates/lanlock-core/src/policy.rs`. Automated `Duress` execution requires verified client hardware identity (all required hardware signals passing, zero hardware mismatches or missing required hardware) plus confirmed active `HostileIndicator` matches: `≥ 1` active hostile indicator for `wipe_autounlock_slot`, and `≥ 2` independent active hostile indicators across distinct signal classes (distinct `SignalCategory`, e.g., `ExternalNet::PublicAsn` + `LocalLan::GatewayMac`) for automated `wipe_all_slots`. If an automated rule matches only 1 hostile indicator while the client's configured action is `wipe_all_slots`, the evaluator MUST NOT emit `WipeAllKeyslots` — it downgrades to non-destructive `Lockout` (revoking/suspending share release) unless `fallback_to_revoke_auto_slot` is explicitly configured.
- **Rationale**: Protects against single-point infrastructure churn (ISP BGP ASN re-homing, router replacement) causing permanent data destruction while preserving immediate single-switch administrator panic response (`FR-020`, Clarifications Q1).
- **Alternatives considered**:
  - *Single hostile indicator triggers `wipe_all_slots`*: Rejected due to unacceptable false-positive risk when a router is replaced or an ISP merges ASNs.
  - *Manual panic only for `wipe_all_slots`*: Rejected because users explicitly requested automated multi-factor hostile triggers in high-security deployments where the owner may be unable to press the panic button immediately.

---

## Decision 2: Opt-In Boot-Deduplicated Soft-Fail Lockout

- **Decision**: Add `soft_fail_lockout_threshold: Option<u32>` (default `None`) and `soft_fail_dedup_window_secs: u32` (default `300`) to `AttestationPolicy`, and track `soft_fail_count: u32` + `last_soft_fail_monotonic_ms: Option<u64>` on `ClientIdentity`. When `soft_fail_lockout_threshold` is `None`, missing/unreachable signals (`SOFT_FAIL`) NEVER increment strikes or lock out a client (preserving 100% backward compatibility with Feature 001's zero-strike outage model). When explicitly opted in (`Some(N)`), `SOFT_FAIL` attempts occurring within `soft_fail_dedup_window_secs` of `last_soft_fail_monotonic_ms` are deduplicated as a single boot attempt; once `soft_fail_count >= N`, the server transitions the client to non-destructive `ClientStatus::LockedOut` (`PolicyVerdict::Lockout`) without touching LUKS keyslots. Any `Allow` resets both `soft_fail_count` and `strike_count` to `0`.
- **Rationale**: Eliminates self-lockout during 3-minute power-outage retry loops (where a booting client may send 10–15 retries) while delivering an alertable, non-destructive soft-fail lockout tripwire for administrators who want it (`FR-019`, Clarifications Q3).
- **Alternatives considered**:
  - *Counting every retry attempt individually*: Rejected because a single 180-second power-outage boot race would immediately trip a 5-strike lockout threshold.
  - *Enabling soft-fail lockout by default*: Rejected because recurring rural ISP outages could needlessly lock out unattended homelab servers.

---

## Decision 3: Scoped Panic State & Multi-Beacon M-of-N Issuer Quorum for Full Wipe

- **Decision**: Add optional `client_group: Option<String>` to `ClientIdentity` and `BeaconClientRecord`, and persist `PanicStateRecord` entries scoped to `Global`, `Group(String)`, or `Client(Uuid)` in `ServerStore` and `BeaconStore` (InMemory + SQLite). Expose isolated token-authenticated admin endpoints (`/v1/admin/panic/arm`, `/v1/admin/panic/clear`, `/v1/admin/clients/reauthorize`, `/v1/admin/policy/duress`, `/v1/admin/audit/export`) strictly separate from the `:7443` `CORE_UNLOCK_V1` TCP port (preserving full v2 ESP32 wire compatibility).
  - On the client (`crates/lanlock-client/src/orchestrator.rs`), collect all cryptographically verified, active-nonce-bound duress tokens across the LAN Lock server and all contacted off-site beacons. Enforce strict precedence (`DURESS > LOCKOUT > SOFT_FAIL > ALLOW`) so a seized server returning `ALLOW` cannot override a panicked off-site beacon.
  - Enforce M-of-N issuer quorum (Clarifications Q4): any `≥ 1` distinct verified issuer immediately blocks unlock (`LOCKOUT`) and authorizes `wipe_autounlock_slot`, whereas `wipe_all_slots` requires `≥ M` (`beacon_threshold_m.max(1)`) distinct verified issuers returning `WipeAllKeyslots` in the active session (e.g., 2 distinct beacons in a 2-of-3 setup, or 1 beacon + authorized server when M=2 and server is also armed). If fewer than M issuers return `WipeAllKeyslots`, the client refuses unlock and never wipes all keyslots.
  - Clearing panic mode transitions targeted non-revoked clients to `LockedOut` so they stay safely suspended until explicitly re-authorized via `/v1/admin/clients/reauthorize` (US3 AS2).
- **Rationale**: Prevents a single compromised cloud VPS hosting one beacon from unilaterally executing `wipe_all_slots` in an M-of-N deployment while still blocking unlock immediately on 1-of-N panic (`FR-023`).
- **Alternatives considered**:
  - *1-of-N triggers `wipe_all_slots`*: Rejected by user in Clarification Q4 due to single-beacon compromise blast radius.
  - *Auto-resuming clients immediately upon clearing panic*: Rejected because US3 AS2 explicitly requires explicit client re-authorization after clearing an erroneous panic.

---

## Decision 4: Atomic LUKS Erasure First + Configurable Post-Duress Host Action

- **Decision**: Add `DuressMode` (`FailClosedOnly`, `WipeAutounlockSlot`, `WipeAllSlots`) and `PostDuressAction` (`ConsoleFallback`, `Halt`, `Poweroff`) to `ClientConfigBundle` (defaulting to `FailClosedOnly`, `allow_duress_execution = false`, and `post_duress_action = None` which resolves to `ConsoleFallback` for `wipe_autounlock_slot` and `Poweroff` with `Halt` fallback for `wipe_all_slots`). Introduce a `HostPowerController` trait (`halt()`, `poweroff()`) with `LinuxPowerController` (invoking `/sbin/poweroff -f` / `/sbin/halt -f` or Linux `systemctl --force`) and `MockPowerController` for deterministic integration testing. Execution strictly runs `LuksBackend` atomic keyslot/header erasure (`luksKillSlot` / `luksErase`) across all enrolled volumes FIRST, syncs block buffers, and only THEN executes the resolved `PostDuressAction`.
- **Rationale**: Prioritizing LUKS header/keyslot erasure before poweroff minimizes exposure if power is pulled mid-wipe, while the `HostPowerController` seam enables 100% automated verification of `console_fallback`, `halt`, and `poweroff` paths without killing CI/test hosts (`FR-024`, Clarifications Q2).
- **Alternatives considered**:
  - *Shelling out directly to `poweroff` inside `duress.rs` without a trait*: Rejected because it cannot be safely tested in automated suites.
  - *Overwriting full disk partitions instead of LUKS header/keyslots*: Rejected because multi-terabyte overwrites take hours and fail mid-wipe power-loss resilience; LUKS2 keyslot/header erasure (`luksErase`) destroys the volume master key material atomically in milliseconds.

---

## Decision 5: Hash-Chained & Ed25519 Node-Signed Tamper-Evident Audit Log

- **Decision**: Extend `AuditEvent` in `crates/lanlock-core/src/audit.rs` with backward-compatible fields (`seq: u64`, `prev_hash_hex: String`, `entry_hash_hex: String`, `node_signature_hex: Option<String>`, `verdict: Option<PolicyVerdict>`, `trigger_source: Option<String>`). Compute `entry_hash = SHA-256(canonical_json(event_without_hash_and_sig))` where `prev_hash_hex` chains the previous entry's `entry_hash_hex` (64 zero hex chars for genesis `seq == 1`). Sign `b"lanlock-audit-v1" || entry_hash_bytes` with the issuing server or beacon's existing Ed25519 identity key (`SigningKey`). Provide `ChainedAuditLog` and pure offline `verify_audit_chain(events, &verifying_key)` exposed via `lanlock audit-verify`.
- **Rationale**: Detects entry deletion, modification, reordering, truncation, and unauthorized forgery offline using cryptographic primitives already in the workspace (`sha2`, `ed25519-dalek`) with zero new crate dependencies (`FR-022`, Clarifications Q5).
- **Alternatives considered**:
  - *Hash-chain only without Ed25519 signature*: Rejected because an adversary with disk access could rewrite the entire chain from genesis without detection.
  - *External syslog/SIEM forwarding only*: Rejected because offline Pi Zero and standalone beacon audits must remain self-verifiable with zero external infrastructure.

---

## Decision 6: Operational Documentation Structure (Constitution Principle 8 / `FR-025`)

- **Decision**: Create `docs/README.md` (project documentation index) and `docs/tiered-policy-and-duress.md` (complete operator manual covering tiered verdicts, policy JSON schema, hostile-indicator authoring, double-confirmation safeguards, panic arm/clear/re-authorize `< 2 minute` runbook, M-of-N beacon quorum behavior, post-duress host actions, and offline audit chain verification).
- **Rationale**: Satisfies Constitution Principle 8 ("Documentation required") and `FR-025`/`SC-010` directly in the repository alongside tests and code.
- **Alternatives considered**:
  - *Keeping documentation only inside `specs/`*: Rejected because end-users and operators look in `docs/` for runtime configuration and operational runbooks.
