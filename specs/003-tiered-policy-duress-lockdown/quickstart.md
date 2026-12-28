# Quickstart Validation Guide: Tiered Foreign-Network Policy, Active Lockdown & Duress Handling

**Feature**: `003-tiered-policy-duress-lockdown`  
**References**: [spec.md](./spec.md) · [plan.md](./plan.md) · [data-model.md](./data-model.md) · [contracts/policy-verdict-and-hostile-rules.md](./contracts/policy-verdict-and-hostile-rules.md) · [contracts/panic-and-audit-api.md](./contracts/panic-and-audit-api.md)

---

## Prerequisites

- **Rust toolchain**: `rustc >= 1.86` (verified on `1.101.0`), `cargo`, `rustfmt`, `clippy`
- **Operator documentation**: [docs/tiered-policy-and-duress.md](../../docs/tiered-policy-and-duress.md)

---

## 1. Automated Verification Suite (`SC-007` – `SC-010`)

Run full workspace formatting, strict linting, and all unit + integration tests:

```bash
source "$HOME/.cargo/env"
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

---

## 2. Targeted Feature 003 Validation Scenarios

### Scenario A — 100 Outage & ISP-Drift Scenarios (`US1`, `SC-007`)

```bash
source "$HOME/.cargo/env"
cargo test --workspace --test integration_duress_policy test_100_outage_and_isp_drift_scenarios_zero_destruction -- --nocapture
```

Expected outcomes:
- Evaluates 100 outage & ISP-drift combinations (slow gateway, missing NTP, rotated public IP within authorized ISP ASN, unreachable off-site beacon, missing LAN neighbor) against clients with `wipe_all_slots` enabled.
- **0%** produce `PolicyVerdict::Duress` or modify any LUKS keyslot.
- **100%** classify as `PolicyVerdict::SoftFail` (falling back to console) or non-destructive `PolicyVerdict::Lockout` when `soft_fail_lockout_threshold` is explicitly opted in and deduplicated across boot windows.
- Verifies any subsequent `ALLOW` resets `soft_fail_count` to `0`.

### Scenario B — Confirmed Hostile Multi-Factor Rules, Post-Duress Actions & Forged Directive Rejection (`US2`, `SC-008`, `SC-009`)

```bash
source "$HOME/.cargo/env"
cargo test --workspace --test integration_duress_policy test_confirmed_hostile_multifactor_post_action_and_forged_rejection -- --nocapture
```

Expected outcomes:
- Verified hardware identity + **1** active hostile signal triggers `wipe_autounlock_slot` (preserving admin/break-glass keyslots) and invokes default `ConsoleFallback` post-action, while revoking the server's local share.
- Verified hardware identity + **1** active hostile signal on a `wipe_all_slots` client MUST NOT wipe all keyslots (downgrades to non-destructive `Lockout`).
- Verified hardware identity + **2** independent active hostile signals across distinct categories (e.g., foreign ASN + alien gateway MAC) triggers `wipe_all_slots`, atomically erases all LUKS keyslots FIRST, and THEN invokes `Poweroff` (or `Halt` fallback / configured override).
- Unverified/spoofed hardware identity on a foreign network NEVER triggers `Duress`.
- Unsigned, mis-signed, wrong-authority, and replayed duress directives are **100%** rejected with zero LUKS keyslot changes (`SC-009`).

### Scenario C — Scoped Panic Arm/Clear/Re-Authorize, Seized-Server Precedence & M-of-N Beacon Quorum (`US3`, `SC-008`, `SC-010`)

```bash
source "$HOME/.cargo/env"
cargo test --workspace --test integration_panic_audit -- --nocapture
```

Expected outcomes:
- Arming panic (`Global`, `Group`, or `Client`) on an off-site beacon immediately blocks share release even when a seized local LAN Lock server returns `ALLOW` (`DURESS > LOCKOUT > SOFT_FAIL > ALLOW`).
- In a 2-of-3 beacon deployment: 1 panicked beacon immediately blocks unlock (`LOCKOUT`) or executes `wipe_autounlock_slot`, while `wipe_all_slots` executes ONLY once ≥2 distinct verified issuers emit matching `WipeAllKeyslots` directives.
- Erroneous panic cleared before boot leaves targeted clients safely suspended in `LOCKOUT`; explicit `/v1/admin/clients/reauthorize` (blocked while panic is armed) restores unattended `ALLOW` unlock (`SC-010`).
- Double-confirmation & break-glass gate rejects `POST /v1/admin/policy/duress` without explicit phrase and `breakglass_confirmed: true`.
- Exported server and beacon audit logs pass offline `verify_audit_chain`; mutating, deleting, or re-signing any entry causes verification to fail with the exact tampered sequence number.

---

## 3. Verified Release Build Footprint & Test Summary (`2026-12-27`)

- **Toolchain**: `rustc 1.101.0`, `cargo 1.101.0`, `rustfmt 1.12.0`, `clippy 0.1.101` (`unsafe_code = "forbid"` workspace-wide)
- **Lint & Format**:
  - `cargo fmt --all -- --check`: **PASS**
  - `cargo clippy --workspace --all-targets -- -D warnings`: **PASS (0 warnings)**
- **Automated Test Suite (`cargo test --workspace`)**: **58/58 PASS (0 failed, 0 ignored)**
  - Feature 003 suites: `integration_duress_policy` (3, incl. 100-scenario `SC-007`), `integration_panic_audit` (3, incl. 2-of-3 quorum & offline audit verification), `lanlock-core::{policy,audit,tokens}` (4 new unit tests) — **10/10 PASS**
  - Feature 002 regression suites: `integration_askpass` (3), `integration_enroll` (2), `integration_lifecycle` (2), `lanlock-core::tokens` (2), `lanlock-enroll` (2) — **11/11 PASS**
  - Feature 001 regression suites: `integration_unlock` (2), `integration_security` (3), `integration_outage` (4), `integration_seizure` (4), `integration_policy` (3), `integration_esp32_interop` (2, incl. `interop/esp32_sim_server.py`), `lanlock-proto` (13), `lanlock-core` (4), `lanlock-beacon` (2) — **37/37 PASS**
- **Release Binary Sizes (`cargo build --workspace --release`, unstripped)**:
  - `target/release/lanlock-client`: `10 MiB`
  - `target/release/lanlock`: `12 MiB`
  - `target/release/lanlock-beacon`: `13 MiB`
  - `target/release/lanlock-server`: `15 MiB`
