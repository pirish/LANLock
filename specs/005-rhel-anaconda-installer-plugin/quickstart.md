# Quickstart Validation Guide: RHEL Anaconda Installer Plugin

**Feature**: `005-rhel-anaconda-installer-plugin`  
**Date**: 2026-12-28

This guide validates every requirement (`FR-031`–`FR-038`) and success criterion (`SC-013`–`SC-016`) end-to-end on a development host and on a RHEL 9 / Rocky 9 / Alma 9 / Fedora VM.

## Prerequisites

- Rust toolchain (`source "$HOME/.cargo/env"`) and Python 3.9+ (`python3 --version`).
- Existing workspace binaries built (`cargo build --workspace`).
- For live VM smoke test (optional): QEMU/KVM + stock Rocky Linux 9 / Fedora Server ISO.

## Validation 1: Rust Backend Integration Suite (Bounded Tokens, Bootstrap API, `LLDESC1:`, `LANLOCKBG2`, HTTPS Escrow)

```bash
source "$HOME/.cargo/env"
cargo test --workspace
```

**Expected outcomes**:
- Bounded multi-use enrollment tokens (`max_uses = 3`) allow non-consuming `GET /v1/admin/bootstrap` peeks, allow exactly 3 enrollments, reject the 4th, and honor instant `revoke_by_id`.
- `LLDESC1:` Enrollment Descriptor round-trips cleanly and rejects tampered `server_fp_sha256` / `server_pk_hex` mismatches.
- `LANLOCKBG2` asymmetric X25519 break-glass archive encrypts with `LLBGPK1:...`, uploads over authenticated HTTPS escrow (`PUT` returning `201`), decrypts offline with `LLBGSK1:...`, and unlocks the target LUKS volume offline (`SC-015`).
- Secret FD handoff flags (`--luks-passphrase-fd`, `--descriptor-fd`, `--server-enroll-token-fd`) enroll end-to-end without placing secrets on command-line argv.

## Validation 2: Python Anaconda Addon Unit & Simulated End-to-End Suite

```bash
python3 -m unittest discover -s anaconda/tests -v
```

**Expected outcomes**:
- Kickstart `%addon org_lanlock_enrollment` parses valid configs, rejects missing pinned fingerprint (no blind TOFU), rejects `interactive_printable` in Kickstart, defaults omitted `failure-mode` to `continue_with_manual_luks`, and emits redacted Kickstart output with zero tokens/passphrases (`FR-031`, `FR-032`, `FR-034`, `FR-035`).
- Interactive GUI & TUI spoke controllers stay inactive when Storage reports zero LUKS volumes, support `LLDESC1:` import and explicit fingerprint confirmation, fetch beacons/policies via `/v1/admin/bootstrap`, and enforce printable recovery confirmation when no removable media is attached (`FR-032`, `FR-036`).
- Simulated post-install execution exercises repo-first + bundled-payload fallback provisioning (`FR-033`), rollback safety on unreachable server / bad token / initramfs failure preserving manual LUKS bootability (`SC-014`), and unconditional scrubbing of `/root/anaconda-ks.cfg` and installer logs (`FR-035`, `SC-014`).

## Validation 3: Build Bootable Anaconda `updates.img` Overlay & Lint Check

```bash
bash -n deploy/anaconda/build-updates-img.sh
./deploy/anaconda/build-updates-img.sh --out /tmp/lanlock-anaconda-updates.img --no-binaries
```

**Expected outcomes**:
- Produces a valid gzip-compressed cpio image containing `/usr/share/anaconda/addons/org_lanlock_enrollment/` and `/usr/share/anaconda/dbus/{services,confs}/org.fedoraproject.Anaconda.Addons.LanLock.*`.
- Booting a RHEL 9 / Rocky 9 / Fedora ISO with `inst.updates=http://<lan-host>/lanlock-anaconda-updates.img` exposes the **LAN Lock Disk Encryption** spoke in Anaconda GUI and TUI, and activates `%addon org_lanlock_enrollment` in Kickstart (`SC-013`, `SC-016`).

## Reference Contracts

- Kickstart `%addon`, D-Bus, and Server Bootstrap API: [contracts/anaconda-kickstart-and-bootstrap-api.md](contracts/anaconda-kickstart-and-bootstrap-api.md)
- Asymmetric Break-Glass (`LANLOCKBG2`), HTTPS Escrow, and FD Handoff: [contracts/breakglass-asymmetric-and-escrow.md](contracts/breakglass-asymmetric-and-escrow.md)
- Data Model: [data-model.md](data-model.md)
