# Data Model: Tiered Foreign-Network Policy, Active Lockdown & Duress Handling

**Feature**: `003-tiered-policy-duress-lockdown`  
**Date**: 2026-12-27  
**Spec**: [spec.md](./spec.md)

---

## 1. Core Policy & Verdict Types (`crates/lanlock-core/src/model.rs`, `policy.rs`)

### `PolicyVerdict` (Enum — Ordered by Restrictiveness)

| Variant | Precedence Rank | Semantics | LUKS Mutation Allowed? |
| --- | --- | --- | --- |
| `Allow` | `0` | All required/quorum signals verified, no active panic/lockout | No |
| `SoftFail` | `1` | Missing/unreachable or ambiguous non-hostile signals (`console_fallback`) | **NEVER** |
| `Lockout` | `2` | Non-destructive server/beacon share suspension requiring manual re-enable | **NEVER** |
| `Duress` | `3` | Verified panic trigger OR confirmed multi-signal hostile rule (opt-in only) | Only per opted-in `DuressMode` + quorum |

### `DuressMode` (Enum — Per-Client Policy & Config)

| Variant | Wire/JSON | Description |
| --- | --- | --- |
| `FailClosedOnly` *(default)* | `"fail_closed_only"` | Never emits or executes destructive LUKS wipes; fails closed to console / `LOCKOUT`. |
| `WipeAutounlockSlot` | `"wipe_autounlock_slot"` | Permanently revokes server share & wipes ONLY the dedicated LAN Lock LUKS keyslot (preserves admin & break-glass slots). Requires ≥1 active hostile signal + verified hardware ID, or ≥1 verified panic issuer. |
| `WipeAllSlots` | `"wipe_all_slots"` | Permanently revokes server share & atomically erases ALL LUKS keyslots/headers. Requires deliberate double confirmation, break-glass awareness, AND either ≥2 independent active hostile signals across distinct categories OR ≥M verified panic issuers. |

### `PostDuressAction` (Enum)

| Variant | Wire/JSON | Default For |
| --- | --- | --- |
| `ConsoleFallback` | `"console_fallback"` | `WipeAutounlockSlot` |
| `Halt` | `"halt"` | Fallback when `Poweroff` is unavailable |
| `Poweroff` | `"poweroff"` | `WipeAllSlots` |

### Extended `DuressPolicyConfig`

| Field | Type | Default | Constraints |
| --- | --- | --- | --- |
| `mode` | `DuressMode` | `FailClosedOnly` | Canonical mode; `effective_mode()` resolves legacy Feature 001/002 structs where `enabled == true && mode == FailClosedOnly` into `WipeAutounlockSlot`/`WipeAllSlots` based on `action` so existing fixtures remain backward-compatible |
| `enabled` | `bool` | `false` | Must be `false` when `mode == FailClosedOnly` |
| `action` | `DuressAction` | `RevokeAutoSlot` | Mapped cleanly to `DuressMode` |
| `trigger_on_hostile_indicator` | `bool` | `false` | Opt-in automated Confirmed Hostile Rule evaluation |
| `trigger_on_admin_panic` | `bool` | `true` | Applies only when `mode != FailClosedOnly` |
| `trigger_on_deadman_escalation` | `bool` | `false` | Constitution Principle 3: dead-man defaults to non-destructive `LOCKOUT` |
| `min_hostile_signals_for_wipe_all` | `u8` | `2` | **Invariant**: MUST be `>= 2` across distinct signal categories (`FR-020`) |
| `post_duress_action` | `Option<PostDuressAction>` | `None` | `None` resolves to mode-appropriate default (`ConsoleFallback` / `Poweroff`) |
| `breakglass_confirmed` | `bool` | `false` | Must be `true` before `mode != FailClosedOnly` can be activated (`FR-018`) |
| `double_confirmed_at_utc` | `Option<String>` | `None` | Populated only after explicit double-confirmation flow (`FR-018`) |

### Extended `AttestationPolicy`

| New Field | Type | Default | Constraints |
| --- | --- | --- | --- |
| `soft_fail_lockout_threshold` | `Option<u32>` | `None` | `None` = disabled (outages never lock out); `Some(n)` requires `n >= 1` |
| `soft_fail_dedup_window_secs` | `u32` | `300` | Retries within this window count as 1 boot attempt (`FR-019`) |

### Extended `ClientIdentity` & `BeaconClientRecord`

| New Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `client_group` | `Option<String>` | `None` | Enables per-group panic targeting (`FR-023`) |
| `soft_fail_count` *(ClientIdentity)* | `u32` | `0` | Reset to `0` on `Allow` or explicit admin re-authorization |
| `last_soft_fail_monotonic_ms` *(ClientIdentity)* | `Option<u64>` | `None` | Monotonic timestamp for deduplicating retries during a single boot |

---

## 2. Panic State Model (`crates/lanlock-core/src/model.rs`, `store.rs`)

### `PanicScope` (Enum)

```text
Global
Group(String)      // matches clients where client_group == Some(name)
Client(Uuid)       // matches single client_id
```

### `PanicStateRecord`

| Field | Type | Description |
| --- | --- | --- |
| `scope_key` | `String` | Canonical primary key: `"global"`, `"group:<name>"`, or `"client:<uuid>"` |
| `scope` | `PanicScope` | Structured target scope |
| `armed` | `bool` | `true` when panic is active; `false` after authenticated clear |
| `reason` | `String` | Operator-supplied incident note (redacted of secrets) |
| `armed_at_utc` | `String` | RFC-3339 timestamp when armed |
| `cleared_at_utc` | `Option<String>` | RFC-3339 timestamp when cleared |
| `triggered_by` | `String` | Non-secret operator/actor identifier (e.g., `"admin-cli"`) |

### Panic Lifecycle State Transitions

```text
Normal (Active / DuressArmed)
   │
   ├──[admin POST /v1/admin/panic/arm (Global/Group/Client)]──▶ PanicArmed
   │     • Share release IMMEDIATELY blocked for all targeted clients
   │     • Targeted clients with opted-in DuressMode emit signed DuressToken on boot
   │     • Targeted clients with FailClosedOnly receive LOCKOUT (zero LUKS wipe)
   │     • Hash-chained + node-signed AuditEvent(PanicArmed) recorded
   │
   ├──[client boots while PanicArmed + opted-in DuressMode]──▶ Revoked (share deleted)
   │     • Signed nonce-bound DuressToken returned
   │     • Server/beacon revokes share permanently + records AuditEvent(DuressIssued)
   │
   └──[admin POST /v1/admin/panic/clear (before wipe)]──▶ LockedOut (Suspended)
         • Panic flag set armed=false
         • Affected non-revoked clients moved to ClientStatus::LockedOut (never auto-unlocked!)
         • Hash-chained + node-signed AuditEvent(PanicCleared) recorded
         │
         └──[admin POST /v1/admin/clients/reauthorize]──▶ Active / DuressArmed
               • Resets strike_count=0, soft_fail_count=0, status restored per policy
               • Hash-chained + node-signed AuditEvent(ClientReauthorized) recorded
```

---

## 3. Tamper-Evident Audit Chain Model (`crates/lanlock-core/src/audit.rs`)

### Extended `AuditEvent`

| New Field | Type | Constraints |
| --- | --- | --- |
| `seq` | `u64` | Strictly monotonic per node (`1, 2, 3, ...`; `0` for legacy unchained unit-test events) |
| `prev_hash_hex` | `String` | 64-char lowercase hex SHA-256 of previous entry (`"0000...0000"` for `seq == 1`) |
| `entry_hash_hex` | `String` | 64-char lowercase hex SHA-256 over canonical JSON payload (excluding `entry_hash_hex` & `node_signature_hex`) |
| `node_signature_hex` | `Option<String>` | 128-char lowercase hex Ed25519 signature over `b"lanlock-audit-v1" || sha256_bytes` by issuing server/beacon key |
| `verdict` | `Option<PolicyVerdict>` | Explicit 4-tier verdict (`Allow`, `SoftFail`, `Lockout`, `Duress`) |
| `trigger_source` | `Option<String>` | E.g. `"hostile_rule"`, `"admin_panic:global"`, `"soft_fail_threshold"`, `"deadman_lockdown"` |

### New `AuditOutcome` Variants
- `PanicArmed`
- `PanicCleared`
- `ClientReauthorized`
- `DuressPolicyChanged`

### Offline Verification Rules (`verify_audit_chain`)
1. Empty log verifies cleanly (`entries_verified = 0`).
2. First entry MUST have `seq == 1` and `prev_hash_hex == "00".repeat(32)`.
3. For every subsequent entry `i`: `events[i].seq == events[i-1].seq + 1` and `events[i].prev_hash_hex == events[i-1].entry_hash_hex`.
4. Recomputed `SHA-256(canonical_body(event))` MUST match `event.entry_hash_hex`.
5. `node_signature_hex` MUST be present and verify under the issuing node's pinned Ed25519 `VerifyingKey` over `b"lanlock-audit-v1" || entry_hash_bytes`.

---

## 4. Client Early-Boot Config Extensions (`crates/lanlock-core/src/config.rs`)

| Field on `ClientConfigBundle` | Type | Default | Purpose |
| --- | --- | --- | --- |
| `duress_mode` | `DuressMode` | `FailClosedOnly` | Local authoritative ceiling on what duress actions the early-boot client will ever execute |
| `post_duress_action` | `Option<PostDuressAction>` | `None` | Optional override (`console_fallback`, `halt`, `poweroff`); `None` uses mode-appropriate default |
| `allow_duress_execution` | `bool` | `false` | Retained & must be `true` AND `duress_mode != FailClosedOnly` for any destructive LUKS mutation |

### Multi-Issuer Quorum Evaluation Model (`crates/lanlock-client/src/orchestrator.rs`)

- **Collected Verified Directives**: `Vec<VerifiedDuressDirective>` containing `(issuer_id: String, issuer_kind: IssuerKind, action: DuressAction, reason: ReasonCode)`.
- **Deduplication**: Keyed by unique `issuer_id` so one issuer cannot be counted twice.
- **Quorum Decision Table**:
  - `required_quorum = config.beacon_threshold_m.max(1)`
  - Count `wipe_all_issuers` = distinct verified issuers returning `WipeAllKeyslots`
  - Count `any_duress_issuers` = distinct verified issuers returning `RevokeAutoSlot` or `WipeAllKeyslots`
  - If `wipe_all_issuers >= required_quorum` AND client local `duress_mode == WipeAllSlots` AND `allow_duress_execution == true` → execute `WipeAllKeyslots` + `PostDuressAction` (default `Poweroff`).
  - Else if `any_duress_issuers >= 1` AND client local `duress_mode` allows `WipeAutounlockSlot` (or `WipeAllSlots` downgrading safely when quorum < M? Wait: if local mode is `WipeAutounlockSlot`, execute `RevokeAutoSlot`; if local mode is `WipeAllSlots` and `wipe_all_issuers < required_quorum`, refuse unlock and fall back to console without erasing all slots — or execute `RevokeAutoSlot` ONLY if explicitly configured!) → cleanest & safest rule: `WipeAllSlots` below M-of-N quorum NEVER wipes all keyslots; it strictly refuses unlock (`LOCKOUT` / `FallbackConsole`) so a single compromised beacon cannot wipe all slots! If the directive itself is `RevokeAutoSlot` (and client opted into `WipeAutounlockSlot` or `WipeAllSlots`), 1 verified issuer executes `RevokeAutoSlot`.
  - Any verified `LOCKOUT` or `DURESS` verdict from ANY beacon ALWAYS overrides a server `ALLOW` (`DURESS > LOCKOUT > SOFT_FAIL > ALLOW`) and zeroizes any received local share immediately.
