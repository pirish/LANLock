# Feature Specification: Tiered Foreign-Network Policy, Active Lockdown & Duress Handling

**Feature Branch**: `003-tiered-policy-duress-lockdown`

**Created**: 2026-12-27

**Status**: Draft

**Input**: User description: "Tiered Foreign-Network Policy, Active Lockdown & Duress Handling — Tiered policy differentiating missing/ambiguous network signals (fail-closed to console) from confirmed hostile indicators or explicit panic triggers (active server lockout and opt-in destructive LUKS duress)."

## Clarifications

### Session 2026-12-27

- Q: How many independent hostile network signals must be confirmed before an automated rule can trigger a full disk key wipe (`wipe_all_slots`) without a manual administrator panic command? → A: Option B — `wipe_autounlock_slot` may fire on ≥1 active hostile signal plus verified hardware identity, whereas automated `wipe_all_slots` requires ≥2 independent active hostile signals (e.g., foreign ASN and alien gateway MAC) or an explicit authenticated administrator panic command.
- Q: After a client finishes executing a verified destructive duress action during early boot, what should the machine do next? → A: Option C — Per-client configurable post-duress action (`console_fallback`, `halt`, or `poweroff`), defaulting to `console_fallback` for `wipe_autounlock_slot` and `poweroff` (with `halt` fallback if poweroff is unavailable) for `wipe_all_slots`.
- Q: When optional soft-fail lockout is enabled on a client policy, which repeated soft-fail events should count toward the non-destructive `LOCKOUT` threshold? → A: Option B — Opt-in `soft_fail_lockout_threshold` disabled (`null`) by default; when configured, consecutive `SOFT_FAIL` evaluations (deduplicated within a configurable boot-retry window so retries during a single boot count as 1) transition the client to non-destructive `LOCKOUT` requiring manual re-enable, and any `ALLOW` resets the counter to 0.
- Q: When a client is enrolled with multiple off-site beacons (for example, 2-of-3), how many beacons must issue a verified signed panic directive before the client executes a destructive duress wipe? → A: Option B — Any single authorized beacon immediately blocks unlock (`LOCKOUT`) and may execute `wipe_autounlock_slot`, while `wipe_all_slots` requires matching verified signed duress directives from at least M independent authorities (M enrolled beacons, or beacon + server when M=1/configured).
- Q: What level of cryptographic tamper-evidence should high-severity audit entries (`LOCKOUT`, `DURESS`, panic arm/clear, share revocation) provide? → A: Option B — Each audit entry cryptographically hash-chains the previous entry's digest and carries a signature from the issuing server or off-site beacon identity key, verifiable offline via an audit verification command.

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Soft-Fail Protection Against Power-Outage & ISP Noise (Priority: P1)

As an administrator, when a power outage leaves my local NTP server offline or my ISP temporarily changes my external IP, I want LAN Lock to refuse automatic unlock and fall back safely to my console passphrase—never wiping my LUKS keys on transient infrastructure glitches.

**Why this priority**: Prevents catastrophic accidental data loss and makes the tiered policy and duress system safe enough to enable in real environments.

**Independent Test**: Simulate (a) unreachable NTP, (b) unreachable off-site beacon, and (c) missing LAN neighbor during boot on a client with tiered duress enabled; verify auto-unlock is denied and falls back to console, while all LUKS keyslots remain 100% intact.

**Acceptance Scenarios**:

1. **Given** a client with tiered duress enabled boots when local NTP, DNS, LAN neighbor, or the off-site beacon is unreachable, **When** attestation is evaluated, **Then** the outcome is classified as `SOFT_FAIL`, auto-unlock is refused, the client falls back cleanly to the console passphrase prompt, and NO LUKS keyslots are modified.
2. **Given** a client policy explicitly opts in to a `soft_fail_lockout_threshold` and experiences repeated `SOFT_FAIL` boots exceeding that threshold (with retries during a single boot deduplicated within a configurable window), **When** the threshold is crossed, **Then** the server places the client into non-destructive `LOCKOUT` state (requiring manual administrator re-enable) and records an administrator-visible alert without destroying any LUKS keyslots; any successful `ALLOW` resets the soft-fail counter to zero.

---

### User Story 2 - Confirmed Hostile Indicator Lockdown & Opt-In Duress (Priority: P1)

As a high-security owner, when a client's hardware identity checks out **and** explicitly configured hostile-environment indicators are confirmed (for example, the client boots on an explicitly unauthorized foreign ASN/subnet with an alien gateway MAC while reporting valid hardware IDs, or the off-site beacon returns a signed panic directive), I want the system to execute my pre-configured lockdown response—either disabling auto-unlock permanently on the server and wiping the client's dedicated auto-unlock LUKS slot, or executing a full LUKS keyslot wipe.

**Why this priority**: Implements the anti-forensic joint-seizure duress requirement from the core LAN Lock vision while eliminating false-positive risk.

**Independent Test**: Boot an enrolled client with valid hardware identity in a simulated foreign network triggering a confirmed hostile policy rule (and separately via an explicit signed panic trigger); verify the configured duress action executes deterministically, revokes server/beacon unlock authority, and records a tamper-evident audit entry.

**Acceptance Scenarios**:

1. **Given** a client policy explicitly opted in to `wipe_autounlock_slot` and a confirmed hostile indicator (or signed panic directive), **When** the client requests unlock, **Then** the server permanently revokes or disables the client's local share, issues a signed `wipe_autounlock_slot` duress directive, and the client wipes only its dedicated LAN Lock LUKS keyslot (leaving manual administrator/break-glass recovery intact) before executing the configured post-duress action (defaulting to `console_fallback`).
2. **Given** a client policy explicitly opted in to `wipe_all_slots` (with deliberate double confirmation) and a verified signed panic directive from the administrator/beacon (or confirmed multi-factor hostile trigger), **When** the client receives and cryptographically verifies the signed duress directive, **Then** the client destroys all LUKS keyslots/headers per policy and executes the configured post-duress action (defaulting to `poweroff` with `halt` fallback).
3. **Given** an attacker on a hostile network injects an unsigned, mis-signed, or replayed duress directive without a valid cryptographic signature from the authorized server or beacon bound to the active session, **When** the client receives the forged directive, **Then** the client unconditionally rejects it, refuses unlock, and leaves all LUKS keyslots untouched.

---

### User Story 3 - Explicit Administrator Panic / Dead-Man Trigger (Priority: P1)

As an administrator who knows my home or office has been burglarized or hardware has been seized, I want a single authenticated panic switch (available via the off-site beacon or server management interface) that immediately disables all auto-unlocks and arms signed duress directives for affected clients (globally, per client group, or per client).

**Why this priority**: Gives the owner immediate, unambiguous human-in-the-loop control during an actual physical seizure event—even when the local LAN Lock server has also been seized.

**Independent Test**: Activate the panic trigger on the off-site beacon (simulating a seized local LAN and server); boot an enrolled client and verify the off-site beacon refuses share release and returns the signed duress directive matching the client's configured policy.

**Acceptance Scenarios**:

1. **Given** an administrator triggers panic mode on the off-site beacon (or server), **When** any targeted client subsequently attempts to boot (even alongside a seized local LAN Lock server), **Then** the off-site beacon denies its share and returns the signed policy-configured lockdown/duress directive.
2. **Given** panic mode was triggered by mistake before any affected client booted, **When** the administrator authenticates and clears panic mode, **Then** affected clients remain non-destructively suspended until explicitly re-authorized, after which they return to normal unattended unlock operation.

---

### Edge Cases

- **Air-gapped forensic lab**: What happens if a client configured with `wipe_all_slots` is booted completely offline (no network/internet connectivity at all) in a forensic lab? Because the off-site beacon is unreachable, the client cannot reconstruct the LUKS unlock key (fail-closed confidentiality holds). Destructive wipe requires receiving a valid signed directive from the authorized server or off-site beacon, preventing an air-gap or ISP outage from triggering accidental self-destruction.
- **Unsafe activation of destructive duress**: What happens if an administrator attempts to enable `wipe_autounlock_slot` or `wipe_all_slots` without having confirmed a break-glass backup or understanding the irreversible data-loss risk? Management interfaces (CLI and server/beacon administration) MUST present an explicit risk warning, verify break-glass acknowledgment, and require deliberate double confirmation before activating destructive modes; the default policy MUST always remain `fail_closed_only`.
- **Mid-wipe power loss**: What happens if a client loses power mid-duress wipe? The destructive wipe sequence MUST prioritize overwriting/erasing LUKS keyslot metadata and header key material first in the fastest atomic sequence supported by the target disk encryption tooling before halting or powering off.
- **Conflicting verdicts between server and off-site beacon**: What happens when a seized local LAN Lock server returns `ALLOW` while an off-site beacon returns `DURESS` (panic armed) or `LOCKOUT`? The most restrictive verified verdict (`DURESS` > `LOCKOUT` > `SOFT_FAIL` > `ALLOW`) MUST take precedence; unlock MUST be refused, `wipe_autounlock_slot` may execute on a single verified issuer, and `wipe_all_slots` requires meeting the M-of-N issuer quorum (downgrading strictly to non-destructive refusal/`LOCKOUT` without erasing any keyslot if quorum for full wipe is not yet reached).
- **Unverified hardware identity on foreign network**: What happens if an unrecognized machine spoofs a client identifier on a foreign network? Without valid cryptographic client authentication and matching hardware identity, the server/beacon MUST reject authentication (`SOFT_FAIL` or auth failure) and MUST NOT emit a destructive duress directive for an unverified host.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-017**: The attestation policy engine MUST classify every unlock evaluation into exactly one of four deterministic verdicts: `ALLOW`, `SOFT_FAIL` (missing or ambiguous signals), `LOCKOUT` (non-destructive server/beacon-side suspension), or `DURESS` (confirmed hostile indicator or explicit administrator panic trigger).
- **FR-018**: The default policy for every newly enrolled client MUST be `fail_closed_only` (zero destructive LUKS modification); destructive duress modes (`wipe_autounlock_slot`, `wipe_all_slots`) MUST require explicit per-client opt-in, break-glass awareness confirmation, and deliberate double confirmation before activation.
- **FR-019**: A `SOFT_FAIL` verdict MUST NEVER escalate directly to a destructive duress action; missing or unreachable NTP, DNS, LAN neighbor, or off-site beacon signals MUST be classified as `SOFT_FAIL` unless an explicit verified signed panic directive is received. Optional soft-fail `LOCKOUT` MUST be disabled by default; when explicitly configured per policy, repeated `SOFT_FAIL` evaluations MUST be deduplicated within a configurable boot-retry window so retries during a single boot count as one strike, MUST reset to zero upon any `ALLOW` verdict, and MUST remain strictly non-destructive.
- **FR-020**: A `DURESS` verdict MUST only trigger on: (a) an explicitly authenticated panic or administrator-opted-in dead-man command issued via the off-site beacon or server, OR (b) an explicitly configured **Confirmed Hostile Rule** requiring verified client hardware identity plus active hostile-environment indicators—where `wipe_autounlock_slot` requires at least 1 confirmed active hostile signal, and automated `wipe_all_slots` MUST require at least 2 independent confirmed active hostile signals across distinct signal classes (for example, an unauthorized external ASN and an alien local gateway MAC).
- **FR-021**: Every duress directive sent to a client MUST be cryptographically signed by an authorized server or off-site beacon identity and bound to the client's active single-use session challenge so unsigned, mis-signed, or replayed duress directives are unconditionally rejected.
- **FR-022**: Upon evaluating or enforcing a `LOCKOUT` or `DURESS` verdict, panic arm/clear, or share revocation, the server (and off-site beacon when applicable) MUST immediately suspend or revoke the affected client's unlock share and record a high-severity, tamper-evident audit entry containing the verdict, matched signal evidence, and trigger source. Each audit entry MUST hash-chain the preceding entry's cryptographic digest and carry a cryptographic signature from the issuing node's identity key so sequence continuity and authenticity can be verified offline.
- **FR-023**: The off-site beacon and LAN Lock server MUST support an authenticated panic/dead-man control—scoped globally, per client group, or per client—that independently blocks share release and emits policy-configured signed duress directives even when the local LAN Lock server has been physically seized, and supports authenticated clearing and explicit client re-authorization if triggered erroneously. In multi-beacon deployments (M-of-N), a single verified beacon panic directive MUST immediately block unlock (`LOCKOUT`) and MAY execute `wipe_autounlock_slot`, whereas `wipe_all_slots` MUST require matching verified signed duress directives from at least M independent authorized issuers (M enrolled beacons, or beacon + server when authorized) before erasing all keyslots.
- **FR-024**: When executing an authorized `wipe_autounlock_slot` or `wipe_all_slots` directive, the client MUST prioritize atomic erasure of the targeted LUKS keyslot(s) or LUKS header key material first, then execute the per-client configured post-duress host action (`console_fallback`, `halt`, or `poweroff` — defaulting to `console_fallback` for `wipe_autounlock_slot` and `poweroff` with `halt` fallback for `wipe_all_slots`), and MUST apply the most restrictive verified verdict (`DURESS` > `LOCKOUT` > `SOFT_FAIL` > `ALLOW`) when server and beacon verdicts differ.
- **FR-025**: User-facing operational documentation MUST be added or updated alongside this feature covering all tiered verdict classifications, policy configuration options, hostile-indicator rule authoring, panic activation/clearing workflows, and destructive duress opt-in safeguards.

### Key Entities *(include if feature involves data)*

- **Policy Verdict**: Deterministic evaluation record classifying an unlock attempt as `ALLOW`, `SOFT_FAIL`, `LOCKOUT`, or `DURESS`, accompanied by structured reason codes, matched signal evidence, and timestamp/sequence metadata.
- **Confirmed Hostile Rule**: Explicit per-client or per-group rule specifying the combination of verified hardware identity and active foreign-network indicators (≥1 active hostile signal for `wipe_autounlock_slot`; ≥2 independent active hostile signals for automated `wipe_all_slots`) required to emit a `DURESS` verdict without triggering on absent/unreachable signals.
- **Duress Directive**: Cryptographically signed, session-nonce-bound instruction specifying the exact authorized lockdown action (`lockout_notice`, `wipe_autounlock_slot`, or `wipe_all_slots`) and its issuing authority.
- **Panic State**: Authenticated emergency control flag stored on the LAN Lock server and/or off-site beacon, scoped globally, to a client group, or to an individual client, recording armed/cleared status, trigger reason, and audit history.
- **Tamper-Evident Audit Entry**: High-severity, sequence-numbered record chained to the previous entry's cryptographic digest and signed by the issuing server or off-site beacon identity key, capturing every `LOCKOUT`, `DURESS`, panic arm/clear, and share-revocation event with offline chain verification and zero leakage of secret keys or passphrases.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-007**: Across 100 simulated outage and ISP-drift scenarios (slow gateway recovery, missing NTP, rotated public IP within an authorized ISP, unreachable off-site beacon, missing LAN neighbors), 0% result in destructive LUKS keyslot modification and 100% fall back cleanly to the console passphrase prompt (or non-destructive `LOCKOUT` when configured).
- **SC-008**: Across 100% of confirmed hostile-trigger and explicit administrator panic-trigger test scenarios, the server and/or off-site beacon immediately block future share release, record a verifiable tamper-evident audit entry, and the client executes the exact opted-in lockdown/duress action so subsequent automated decryption is permanently prevented.
- **SC-009**: 100% of unsigned, mis-signed, wrong-authority, or replayed duress directives are rejected by the client without altering any LUKS keyslot.
- **SC-010**: An administrator can arm panic mode, verify affected clients are immediately blocked from unlocking, and (when triggered in error before client wipe) clear panic mode and re-authorize a client to resume normal unattended unlock in under 2 minutes following only the bundled documentation.

## Assumptions

- **Existing Split-Secret & Enrollment Foundation**: This feature builds directly on the split-secret unlock protocol (`001-split-secret-unlock-protocol`) and RHEL early-boot client/enrollment workflows (`002-rhel-dracut-client-enrollment`), preserving full compatibility with constrained-hardware wire profiles and mandatory break-glass recovery packages.
- **Default Policy & Thresholds**: Every newly enrolled client defaults to `fail_closed_only` with local duress execution disabled and optional soft-fail lockout disabled (`null`) so transient outages never cause self-lockout; when opted in, `soft_fail_lockout_threshold` is strictly non-destructive and deduplicated per boot-retry window.
- **Dead-Man Default**: Consistent with Constitution Principle 3, automated dead-man switch expirations default to non-destructive lockdown (`LOCKOUT` / share denial with console passphrase fallback) unless an administrator explicitly opts a client or group into destructive duress escalation.
- **No Unattended Wipe Without Verified Signal**: Air-gapped or fully offline boots never self-destruct; confidentiality relies on split-secret refusal (`fail_closed_only`), while destructive erasure requires a cryptographically verified directive from an authorized server or off-site beacon.
- **Management Surface Scope**: This feature covers the policy engine, verdict/directive handling, server/beacon panic & re-authorization controls, client duress execution, tamper-evident audit trail, and CLI/documentation controls; full Raspberry Pi Zero Web UI visualizations will consume these controls in the subsequent server appliance feature.
