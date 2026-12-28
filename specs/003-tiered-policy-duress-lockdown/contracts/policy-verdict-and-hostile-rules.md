# Contract: Four-Tier Policy Verdict Engine & Confirmed Hostile Rules

**Feature**: `003-tiered-policy-duress-lockdown`  
**Covers**: `FR-017`, `FR-018`, `FR-019`, `FR-020`, `FR-024`, `SC-007`, `SC-008`, `SC-009`

---

## 1. Deterministic Evaluation Precedence

Every server-side unlock evaluation MUST return a `PolicyEvalResult` containing an explicit `PolicyVerdict` in this exact precedence order:

1. **Client Revoked (`ClientStatus::Revoked`)** → `PolicyVerdict::Lockout` (`ReasonCode::ClientRevoked`, `AuditOutcome::DenyRevoked`). Zero LUKS wipe unless an active panic rule explicitly targets the client.
2. **Active Panic State (`Global` / `Group` / `Client` panic armed)** →
   - If `policy.duress_config.mode != FailClosedOnly && policy.duress_config.trigger_on_admin_panic` → `PolicyVerdict::Duress` (`ReasonCode::AdminPanicActive`, `action` from policy).
   - Otherwise (`FailClosedOnly`) → `PolicyVerdict::Lockout` (`ReasonCode::AdminPanicActive`, `AuditOutcome::DenyLockedOut`). Share release is unconditionally blocked.
3. **Client Locked Out (`ClientStatus::LockedOut`)** →
   - If cooldown has NOT elapsed → `PolicyVerdict::Lockout` (`ReasonCode::ClientLockedOut`, `AuditOutcome::DenyLockedOut`).
   - If cooldown elapsed → clear lockout & continue evaluation.
4. **Cryptographic Verification (Beacon Receipts, Canaries, Optional TPM Quote)** →
   - Any invalid signature or unknown key → `PolicyVerdict::SoftFail` (`ReasonCode::AuthFailed`, `AuditOutcome::DenyAuthFailed`, increments active-failure `strike_count`, which transitions to `PolicyVerdict::Lockout` at `lockout_threshold`).
5. **Hardware Identity Verification Check** →
   - Compute `hardware_identity_verified`: `true` iff all `SignalCategory::Hardware` rules with `mode == Required` (or `QuorumMember` hardware quorums) evaluate to `SignalStatus::Pass`, AND zero hardware rules evaluate to `Mismatch` or `Missing`.
   - **Rule**: Automated Confirmed Hostile Rules MUST NOT fire `PolicyVerdict::Duress` if `hardware_identity_verified == false` (prevents spoofed/unverified hosts from triggering duress).
6. **Confirmed Hostile Rule Evaluation (`RuleMode::HostileIndicator`)** →
   - Count `hostile_signal_count` = number of rules where `rule.mode == RuleMode::HostileIndicator` AND `status == SignalStatus::HostileMatch`.
   - Count `distinct_hostile_categories` = number of distinct `SignalCategory` values among those matched `HostileIndicator` rules.
   - Missing/unreachable signals ALWAYS evaluate to `SignalStatus::Missing` and NEVER to `SignalStatus::HostileMatch`.
   - Trigger conditions (only when `hardware_identity_verified == true` AND `client.status == ClientStatus::DuressArmed` AND `policy.duress_config.trigger_on_hostile_indicator == true`):
     - If `policy.duress_config.mode == WipeAllSlots`:
       - Requires `distinct_hostile_categories >= policy.duress_config.min_hostile_signals_for_wipe_all.max(2)` (i.e. **≥ 2 independent hostile signals across distinct categories**).
       - If met → `PolicyVerdict::Duress` (`ReasonCode::HostileIndicatorDuress`, `DuressAction::WipeAllKeyslots`).
       - If `hostile_signal_count >= 1` but `< 2` distinct categories → downgrade safely to `PolicyVerdict::Lockout` (`ReasonCode::PolicySignalMismatch`, non-destructive lockout + alert; NEVER wipes all keyslots on a single indicator!).
     - If `policy.duress_config.mode == WipeAutounlockSlot`:
       - Requires `hostile_signal_count >= 1`.
       - If met → `PolicyVerdict::Duress` (`ReasonCode::HostileIndicatorDuress`, `DuressAction::RevokeAutoSlot`).
     - If `policy.duress_config.mode == FailClosedOnly`:
       - If `hostile_signal_count >= 1` → `PolicyVerdict::Lockout` or `PolicyVerdict::SoftFail` (zero LUKS wipe).
7. **Active Required / Quorum Signal Mismatch** →
   - `PolicyVerdict::SoftFail` (`ReasonCode::PolicySignalMismatch`, `AuditOutcome::DenyPolicyMismatch`); increments `strike_count` → transitions to `PolicyVerdict::Lockout` at `lockout_threshold`.
8. **Transient Missing Required / Quorum Signals** →
   - `PolicyVerdict::SoftFail` (`ReasonCode::TransientSignalMissing`, `AuditOutcome::DenyTransientMissing`).
   - **NEVER** triggers `PolicyVerdict::Duress`.
   - If `policy.soft_fail_lockout_threshold == None` (default): `soft_fail_count` and `strike_count` remain unchanged (0 strikes).
   - If `policy.soft_fail_lockout_threshold == Some(max_sf)`: if `last_soft_fail_monotonic_ms` is `None` or `(now_ms - last_ms) >= soft_fail_dedup_window_secs * 1000`, increment `soft_fail_count += 1` and update `last_soft_fail_monotonic_ms = Some(now_ms)`. If `soft_fail_count >= max_sf`, transition client to `ClientStatus::LockedOut` and return `PolicyVerdict::Lockout` (strictly non-destructive).
9. **All Checks Pass** →
   - `PolicyVerdict::Allow` (`ReasonCode::Ok`, `AuditOutcome::Allow`); resets `strike_count = 0`, `soft_fail_count = 0`, `last_soft_fail_monotonic_ms = None`.

---

## 2. Client Verdict Merge & M-of-N Issuer Quorum Rules

During an unlock attempt, the client may receive verdicts/directives from the LAN Lock server and up to `N` off-site beacons.

| Server Result | Beacon(s) Result | Merged Client Verdict | Client Action |
| --- | --- | --- | --- |
| `ALLOW` | All reachable beacons `ALLOW` (≥ M shares) | `ALLOW` | Reconstruct LUKS key in RAM, unlock, zeroize |
| `ALLOW` | ≥1 beacon `LOCKOUT` or `PANIC`/`DURESS` | `LOCKOUT` or `DURESS` | **Refuse unlock immediately**; zeroize server share; evaluate duress quorum below |
| Any | `SOFT_FAIL` / unreachable / timeout | `SOFT_FAIL` | Retry within budget, then clean exit `0` (`console_fallback`); **0 LUKS mutations** |
| `DURESS` / `ALLOW` | `RevokeAutoSlot` from ≥1 verified issuer | `DURESS` (`RevokeAutoSlot`) | If local `allow_duress_execution && duress_mode != FailClosedOnly`: `kill_slot(auto)` → `PostDuressAction` (default `ConsoleFallback`) |
| `DURESS` / `ALLOW` | `WipeAllKeyslots` from `< M` verified issuers | `LOCKOUT` (downgraded) | **Refuse unlock, DO NOT wipe all slots** → `ConsoleFallback` |
| `DURESS` / `ALLOW` | `WipeAllKeyslots` from `≥ M` distinct verified issuers | `DURESS` (`WipeAllKeyslots`) | If local `allow_duress_execution && duress_mode == WipeAllSlots`: `erase_all()` on all volumes FIRST → `PostDuressAction` (default `Poweroff` with `Halt` fallback) |
| Any | Unsigned, mis-signed, unknown-issuer, or wrong-nonce duress token | Rejected | Unconditionally ignore directive, refuse unlock, **0 LUKS mutations** (`SC-009`) |
