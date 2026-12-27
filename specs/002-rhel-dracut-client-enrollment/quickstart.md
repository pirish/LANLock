# Quickstart Validation Guide: RHEL Dracut Early-Boot Client, Enrollment CLI & Break-Glass Recovery Package

**Feature**: `002-rhel-dracut-client-enrollment`  
**References**: [spec.md](./spec.md) · [plan.md](./plan.md) · [data-model.md](./data-model.md) · [contracts/cli-contract.md](./contracts/cli-contract.md) · [contracts/dracut-askpass-contract.md](./contracts/dracut-askpass-contract.md) · [contracts/breakglass-and-enrollment-contract.md](./contracts/breakglass-and-enrollment-contract.md)

---

## Prerequisites

- **Rust toolchain**: `rustc >= 1.86` (verified on `1.101.0`), `cargo`, `rustfmt`, `clippy`
- **Shell linter**: `bash` + `shellcheck` (for `dracut/90lanlock/module-setup.sh`)
- **Optional bare-metal / VM RHEL 9+ validation**: `dracut`, `cryptsetup`, `tpm2-tools` (`tpm2_createprimary`, `tpm2_create`, `tpm2_load`, `tpm2_unseal`)

---

## 1. Automated Verification Suite (`SC-004` – `SC-007`)

Run all workspace unit, contract, and integration tests plus lint checks:

```bash
source "$HOME/.cargo/env"
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Validate `dracut` module shell syntax and unit files:

```bash
bash -n dracut/90lanlock/module-setup.sh
shellcheck dracut/90lanlock/module-setup.sh
```

---

## 2. Targeted Feature 002 Validation Scenarios

### Scenario A — Early-Boot `systemd-ask-password` Unlock & Multi-Volume Handoff (`US1`, `US2`, `SC-004`, `SC-005`)

```bash
cargo test --workspace --test integration_askpass -- --nocapture
```

Expected outcomes:
- Simulates `systemd-cryptsetup` by creating real UNIX `SOCK_DGRAM` sockets + INI `ask.*` files in a temporary ask-password directory for root + secondary LUKS volumes.
- `lanlock-client askpass` completes split-secret unlock, replies `+<hex_key>` to every enrolled volume socket, zeroizes keys in RAM, and exits `0`.
- Staggered-power-outage test delays LAN Lock server startup inside the retry window and verifies automatic unlock once online.
- Offline server/beacon test exhausts bounded retry window and exits `0` cleanly (leaving console prompt active with zero hang).
- Concurrent manual-override test deletes the `ask.*` file mid-retry (simulating operator typing passphrase at console/IPMI) and verifies the agent aborts retries immediately (`< 200ms`) and exits `0`.

### Scenario B — Guided Enrollment, Break-Glass Package Verification & Rollback (`US3`, `SC-006`, `SC-007`)

```bash
cargo test --workspace --test integration_enroll -- --nocapture
```

Expected outcomes:
- Online token-authenticated `enroll` discovers baseline hardware/LAN signals, binds dedicated auto-unlock + break-glass LUKS keyslots (preserving the existing admin passphrase slot), registers split shares on live server & beacons (consuming single-use enrollment tokens and rejecting token reuse!), writes non-secret `client.json`, and builds + verifies the offline break-glass `.tar.gz` package.
- Refuses finalization when operator confirmation / `--confirm-escrow` is absent and rolls back cleanly.
- Extracting the break-glass tarball verifies `manifest.json`, header backup SHA-256, `RECOVERY-INSTRUCTIONS.txt`, and confirms the recovery key unlocks every enrolled LUKS volume offline with zero network access (`SC-006`).
- `--offline-bundle` writes segregated `server-registration.json` and `beacon-*.json` with zero cross-share leakage.
- Full-keyslot pre-flight check rejects enrollment before any disk write; simulated `dracut` rebuild failure triggers automatic rollback of newly added keyslots and staged files, keeping the original admin passphrase intact.

### Scenario C — Day-2 Lifecycle (`verify`, `rotate`, `breakglass-export`, `unenroll`) & Opt-In Duress (`US4`, `SC-007`)

```bash
cargo test --workspace --test integration_lifecycle -- --nocapture
```

Expected outcomes:
- `verify` dry-run reports per-category attestation results without mutating LUKS keyslots.
- `rotate` binds and verifies epoch `N+1` on a new keyslot, registers rotated shares on server & beacons, rebuilds initramfs, and removes the old auto-unlock slot while keeping admin & break-glass slots intact.
- `breakglass-export` regenerates a fresh verified recovery package on an unlocked host.
- `unenroll` refuses to remove the auto-unlock slot if no independent recovery slot exists (`FR-019`), and when safe, revokes the auto-unlock slot, removes dracut config, and revokes server/beacon identities.
- Early-boot opt-in duress tests confirm: (1) default `allow_duress_execution = false` executes 0 destructive actions; (2) opted-in `RevokeAutoSlot` removes only the auto-unlock slot (preserving recovery slots); (3) opted-in `WipeAllKeyslots` erases all slots only on a verified active-nonce duress token.

### Scenario D — Bare-Metal / VM RHEL 9 / Rocky 9 / Alma 9 / Fedora End-to-End Check

On a LUKS-encrypted RHEL-family VM with `dracut` and `cryptsetup` installed:
1. Install binaries (`/usr/libexec/lanlock/lanlock-client`, `/usr/local/bin/lanlock`) and copy `dracut/90lanlock` to `/usr/lib/dracut/modules.d/90lanlock`.
2. Run `sudo lanlock enroll ... --breakglass-out /root/lanlock-breakglass.tar.gz`.
3. Cold power-off and boot on authorized LAN → unattended unlock with zero residual `lanlock-client` process post-boot (`SC-004`).
4. Boot offline / rescue ISO with `/root/lanlock-breakglass.tar.gz` and follow `RECOVERY-INSTRUCTIONS.txt` → offline unlock in `< 5 minutes` (`SC-006`).

---

## 3. Verified Release Build Footprint & Test Summary (`2026-12-27`)

- **Toolchain**: `rustc 1.101.0`, `cargo 1.101.0`, `rustfmt 1.12.0`, `clippy 0.1.101` (`unsafe_code = "forbid"` workspace-wide)
- **Lint & Format**:
  - `cargo fmt --all -- --check`: **PASS**
  - `cargo clippy --workspace --all-targets -- -D warnings`: **PASS (0 warnings)**
  - `bash -n dracut/90lanlock/module-setup.sh`: **PASS** (note: `shellcheck` binary not installed in container; script manually audited for quoting & SC2154 dracut globals)
- **Automated Test Suite (`cargo test --workspace`)**: **48/48 PASS (0 failed, 0 ignored)**
  - Feature 002 integration & unit suites: `integration_askpass` (3), `integration_enroll` (2), `integration_lifecycle` (2), `lanlock-core::tokens` (2), `lanlock-enroll` (2) — **11/11 PASS**
  - Feature 001 regression suites: `integration_unlock` (2), `integration_security` (3), `integration_outage` (4), `integration_seizure` (4), `integration_policy` (3), `integration_esp32_interop` (2), `lanlock-proto` (13), `lanlock-core` (4), `lanlock-beacon` (2) — **37/37 PASS**
- **Release Binary Sizes (`cargo build --workspace --release`, unstripped)**:
  - `target/release/lanlock-client`: `9.9 MiB` (initramfs early-boot agent, zero enrollment/tar bloat)
  - `target/release/lanlock`: `11 MiB` (enrollment & Day-2 lifecycle CLI)
  - `target/release/lanlock-beacon`: `13 MiB`
  - `target/release/lanlock-server`: `15 MiB`
