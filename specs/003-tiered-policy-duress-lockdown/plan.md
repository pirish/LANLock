# Implementation Plan: Tiered Foreign-Network Policy, Active Lockdown & Duress Handling

**Branch**: `003-tiered-policy-duress-lockdown` | **Date**: 2026-12-27 | **Spec**: [spec.md](./spec.md)

**Input**: Feature specification from `/specs/003-tiered-policy-duress-lockdown/spec.md`

---

## Summary

Extend the LAN Lock workspace with a deterministic four-tier foreign-network policy engine (`ALLOW`, `SOFT_FAIL`, `LOCKOUT`, `DURESS`), multi-factor Confirmed Hostile Rules (`≥ 1` active hostile signal for `wipe_autounlock_slot`; `≥ 2` independent active hostile signals across distinct categories for automated `wipe_all_slots`), boot-deduplicated opt-in soft-fail lockout, scoped authenticated panic/clear/re-authorize controls across both the LAN Lock server and off-site beacons, M-of-N issuer quorum and strict verdict precedence (`DURESS > LOCKOUT > SOFT_FAIL > ALLOW`) on the client, atomic LUKS keyslot/header erasure followed by configurable post-duress host actions (`console_fallback`, `halt`, `poweroff`), hash-chained + Ed25519 node-signed tamper-evident audit logs with offline verification, and complete operator documentation under `docs/`.

---

## Technical Context

**Language/Version**: Rust 2021 (`rustc >= 1.86`, verified on `1.101.0`, `unsafe_code = "forbid"`)

**Primary Dependencies**: Existing workspace crates (`lanlock-proto`, `lanlock-core`, `lanlock-server`, `lanlock-beacon`, `lanlock-client`, `lanlock-enroll`), `ed25519-dalek`, `sha2`, `chacha20poly1305`, `axum`, `rusqlite`, `tokio`, `reqwest`, `clap`, `serde`, `serde_json`, `zeroize` (**zero new third-party dependencies required**)

**Storage**: `InMemoryServerStore` / `SqliteServerStore` and `InMemoryBeaconStore` / `SqliteBeaconStore` in `crates/lanlock-core/src/store.rs` (extending tables with backward-compatible `panic_states` table + hash-chained/signed audit entries)

**Testing**: `cargo test --workspace` (`tests/integration_duress_policy.rs`, `tests/integration_panic_audit.rs`, unit tests in `lanlock-core`, `lanlock-client`, `lanlock-enroll`, plus full Feature 001 + Feature 002 regression suites), `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`

**Target Platform**: Linux (RHEL 9+/Fedora client early-boot initramfs, Raspberry Pi Zero Linux server, standalone off-site beacon host); full `:7443` `CORE_UNLOCK_V1` wire protocol compatibility preserved for v2 ESP32 companions

**Project Type**: Multi-crate Rust workspace (`library` + `cli` + `network services`) + Markdown operator documentation (`docs/`)

**Performance Goals**: Policy evaluation & hash-chained/signed audit append `< 2ms` per handshake; atomic LUKS keyslot/header erasure prior to post-duress host action; panic arm/clear/re-authorize workflow executable in `< 2 minutes` (`SC-010`)

**Constraints**: Zero false-positive destructive wipes across 100 simulated outage/ISP-drift scenarios (`SC-007`); 100% rejection of unsigned/mis-signed/replayed duress directives (`SC-009`); zero secret key or passphrase leakage in audit logs or `/etc/lanlock/client.json`; strictly isolated admin HTTP endpoints separate from `:7443` `CORE_UNLOCK_V1`

**Scale/Scope**: Homelab to small-office fleets (1–500 enrolled clients, 1–5 off-site beacons with M-of-N thresholds, global/group/client panic scopes, thousands of tamper-evident audit entries verifiable offline in milliseconds)

---

## Constitution Check

*GATE: Evaluated before Phase 0 research and re-checked post-Phase 1 design.*

| Principle | Compliance | Verification Plan |
| --- | --- | --- |
| **1. Split-Secret Mandate** | **PASS** | Panic, lockout, policy, and audit paths never receive, store, or reconstruct full LUKS unlock secrets; `DURESS` immediately revokes/deletes local & beacon shares. |
| **2. Secure by Default & Fail-Closed** | **PASS** | Default client policy is `fail_closed_only` with `allow_duress_execution = false`; all admin endpoints authenticate Bearer tokens before parsing JSON; air-gapped boots fail closed to console. |
| **3. Tiered Duress Discipline** | **PASS** | Missing/unreachable signals ALWAYS evaluate to `SOFT_FAIL` (never `DURESS`); automated `wipe_all_slots` requires `≥ 2` distinct active hostile categories + verified hardware ID; `wipe_all_slots` panic requires `≥ M` verified issuers; every duress token is Ed25519-signed and active-session-nonce-bound; dead-man defaults to non-destructive `LOCKOUT`. |
| **4. Constrained-Hardware Wire Protocol** | **PASS** | Zero breaking changes to `:7443` `CORE_UNLOCK_V1` binary frames (`esp32_sim_server.py` continues passing untouched); all new panic/policy/audit endpoints live strictly on the isolated `/v1/admin/*` management listener. |
| **5. Minimal Early-Boot Footprint & Distro-Agnostic Core** | **PASS** | Policy verdicts, audit chaining, and `HostPowerController` live in `lanlock-core` and `lanlock-client` with zero new dependencies; CLI management commands stay in `lanlock-enroll` (`lanlock`), keeping `lanlock-client` minimal. |
| **6. Mandatory Recoverability & Break-Glass** | **PASS** | Activating `wipe_autounlock_slot` or `wipe_all_slots` requires explicit `breakglass_confirmed: true` AND deliberate double-confirmation phrase; `wipe_autounlock_slot` preserves admin/break-glass LUKS slots. |
| **7. Spec-Driven Boundaries & Verification Gates** | **PASS** | `spec.md` remains technology-agnostic; comprehensive unit & integration suites cover 100 outage/ISP-drift scenarios (`SC-007`), hostile & panic flows (`SC-008`), forged directive rejection (`SC-009`), and panic recovery (`SC-010`). |
| **8. Documentation Required** | **PASS** | Feature ships complete operational documentation in `docs/README.md` and `docs/tiered-policy-and-duress.md` covering all verdicts, policy options, hostile-rule authoring, panic arm/clear/re-authorize runbook, and audit verification (`FR-025`, `SC-010`). |

*Post-Design Gate Result*: **ALL 8 PRINCIPLES PASS — ZERO VIOLATIONS.**

---

## Project Structure

### Documentation (this feature)

```text
specs/003-tiered-policy-duress-lockdown/
├── plan.md                                      # This file
├── research.md                                  # Phase 0 architecture & tradeoff decisions
├── data-model.md                                # Phase 1 entities, state transitions, quorum & audit schemas
├── quickstart.md                                # Phase 1 runnable validation guide
├── contracts/
│   ├── policy-verdict-and-hostile-rules.md      # 4-tier verdict precedence, hostile rules, client quorum table
│   └── panic-and-audit-api.md                   # /v1/admin/{panic,clients,policy,audit} HTTP + CLI contracts
└── tasks.md                                     # Phase 2 output (/speckit-tasks)

docs/
├── README.md                                    # Top-level LAN Lock documentation index
└── tiered-policy-and-duress.md                  # Operator manual & <2-min panic runbook (FR-025, Principle 8)
```

### Source Code (repository root)

```text
crates/
├── lanlock-core/src/
│   ├── model.rs         # PolicyVerdict, DuressMode, PostDuressAction, PanicScope, PanicStateRecord, extended policy/client records
│   ├── policy.rs        # 4-tier deterministic evaluator, verified-hardware gate, >=2 distinct-category hostile rule, soft-fail dedup
│   ├── audit.rs         # Hash-chained + Ed25519 node-signed AuditEvent, ChainedAuditSink, offline verify_audit_chain()
│   ├── tokens.rs        # Extended TokenScope (PanicAdmin, PolicyAdmin, AuditRead)
│   ├── config.rs        # ClientConfigBundle duress_mode + post_duress_action fields & validation
│   └── store.rs         # ServerStore & BeaconStore panic_states + list_clients + list_audits (InMemory + SQLite)
├── lanlock-server/src/
│   ├── lib.rs           # ServerRuntimeState chained audit signing using server Ed25519 key
│   ├── session.rs       # Active panic lookup, soft-fail dedup persistence, immediate share revocation on DURESS, 4-tier audit recording
│   └── admin.rs         # /v1/admin/panic/{arm,clear}, /v1/admin/clients/reauthorize, /v1/admin/policy/duress, /v1/admin/audit/export
├── lanlock-beacon/src/
│   ├── lib.rs           # BeaconRuntimeState chained audit signing using beacon Ed25519 key
│   ├── handler.rs       # Scoped panic (Global/Group/Client) enforcement & share block/revocation on DURESS/LOCKOUT
│   └── admin.rs         # /v1/admin/panic/{arm,clear}, /v1/admin/clients/reauthorize, /v1/admin/policy/duress, /v1/admin/audit/export
├── lanlock-client/src/
│   ├── orchestrator.rs  # Multi-issuer verified duress collector, M-of-N WipeAllKeyslots quorum, DURESS>LOCKOUT>SOFT_FAIL>ALLOW precedence
│   ├── duress.rs        # Atomic LUKS erasure first + HostPowerController (LinuxPowerController + MockPowerController) + PostDuressAction
│   └── askpass.rs       # Pass local duress_mode, post_duress_action, and HostPowerController through askpass execution
└── lanlock-enroll/src/
    ├── admin_ops.rs     # Client helpers for panic arm/clear, reauthorize, double-confirmed duress-policy update, offline audit-verify
    ├── lib.rs           # Export admin_ops
    └── main.rs          # CLI subcommands: panic {arm,clear}, reauthorize, duress-policy, audit-verify

tests/
├── integration_duress_policy.rs   # SC-007 (100 outage/ISP-drift scenarios), SC-008 (multi-factor hostile + post-actions), SC-009 (forged/replayed)
└── integration_panic_audit.rs     # US3 scoped panic arm/clear/reauthorize, seized-server precedence, 2-of-3 quorum, double-confirm, audit tamper tests
```

**Structure Decision**: Reuse the existing 6-crate Rust workspace DAG (`lanlock-proto` ← `lanlock-core` ← `lanlock-client`/`lanlock-server`/`lanlock-beacon`; `lanlock-enroll` ← `lanlock-core` + `lanlock-client`) with zero new crates and zero new external dependencies, plus a dedicated `docs/` directory for user-facing operational guides per Constitution Principle 8.

---

## Complexity Tracking

> No Constitution violations or extra complexity tiers required — all 8 principles pass with the existing workspace layout.
