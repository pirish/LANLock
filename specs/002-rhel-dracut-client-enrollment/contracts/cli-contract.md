# CLI Contract: `lanlock` Administration CLI & `lanlock-client askpass`

**Feature**: `002-rhel-dracut-client-enrollment`  
**References**: [spec.md](../spec.md) (`FR-009`–`FR-021`), [data-model.md](../data-model.md)

---

## 1. `lanlock` Management CLI (`crates/lanlock-enroll`)

All mutating commands (`enroll`, `rotate`, `breakglass-export`, `unenroll`) validate prerequisites up front, zeroize all passphrases/shares/keys in memory, and never log sensitive material.

### `lanlock enroll`

Guided client enrollment with pre-flight checks, rollback safety, and mandatory break-glass confirmation.

```text
lanlock enroll \
  --device <PATH> [--device <PATH>...] \
  --interface <IFACE> \
  --server-addr <HOST:PORT> \
  --server-pk-hex <64-HEX> \
  [--server-admin-url <URL> --server-enroll-token <TOKEN>] \
  --beacon <ID=EXCHANGE_URL,ADMIN_URL,PK_HEX,TOKEN> [--beacon ...] \
  --beacon-threshold <M> \
  [--net-mode dhcp|static --static-ip <CIDR> --static-gw <IP> [--static-dns <IP>]] \
  [--use-relay] \
  [--allow-duress] \
  [--retry-budget-secs <180>] \
  [--use-existing-passphrase] \
  [--offline-bundle <DIR>] \
  --breakglass-out <PATH> \
  [--breakglass-encrypt-passphrase-fd <FD>] \
  [--confirm-escrow] \
  [--skip-initramfs]
```

**Mandatory Behavioral Guarantees**:
- Pre-flight fails with exit code `2` before any disk write if free LUKS keyslots `< 2` (default) or `< 1` (`--use-existing-passphrase`), or if the existing administrator passphrase fails verification.
- Automatically detects TPM 2.0 (`/dev/tpmrm0`); if absent, emits a clear stderr warning and falls back to an `0600` keyfile (`FR-020`).
- Verifies generated break-glass recovery material against every target LUKS volume (`FR-013`).
- Refuses to finalize (exit code `3`, triggering clean rollback) unless the operator confirms the 6-char `recovery_fingerprint` interactively OR `--confirm-escrow` is explicitly supplied for unattended installer workflows.
- On `dracut` initramfs rebuild failure or online registration failure, rolls back newly added LUKS keyslot(s) and staged config files so the host remains 100% bootable (`FR-017`).

### `lanlock verify`

Non-destructive dry-run attestation and split-secret reachability check (`US4`, `FR-015`).

```text
lanlock verify [--config /etc/lanlock/client.json] [--json]
```

**Output**: Per-category report (`hardware`, `local_lan`, `external_net`, `offsite_canaries`, `beacons_reachable/M_of_N`, `server_handshake`) with pass/missing/mismatch details. Never modifies LUKS keyslots, never outputs reconstructed keys, exits `0` when unlock would succeed and `1` when attestation/reachability fails.

### `lanlock rotate`

Safe add-verify-remove split-secret and LUKS auto-unlock keyslot rotation (`US4`, `FR-011`, `FR-017`).

```text
lanlock rotate \
  [--config /etc/lanlock/client.json] \
  [--server-rotate-token <TOKEN>] \
  [--beacon-rotate-token <ID=TOKEN>...] \
  [--offline-bundle <DIR>] \
  [--skip-initramfs]
```

**Mandatory Sequence**:
1. Verify `>= 1` free LUKS keyslot on every enrolled volume and verify existing admin passphrase.
2. Generate new `share_epoch + 1` split shares (`S_local'`, `R_beacon'` M-of-N) and derive new per-volume `K_luks'`.
3. Add `K_luks'` to a NEW free LUKS keyslot on each volume and verify it via `LuksBackend::verify_key`.
4. Register rotated shares on server & beacons (or write `--offline-bundle`), update `/etc/lanlock/client.json`, and rebuild initramfs.
5. ONLY after steps 3–4 succeed: kill the previous `auto_unlock_keyslot` (NEVER touching `preserved_admin_keyslot` or `breakglass_keyslot`). Roll back new slot on any earlier error.

### `lanlock breakglass-export`

Regenerates and verifies a fresh offline break-glass recovery package on an unlocked online host (`Edge Case #4`, `FR-012`).

```text
lanlock breakglass-export \
  [--config /etc/lanlock/client.json] \
  --breakglass-out <PATH> \
  [--use-existing-passphrase] \
  [--breakglass-encrypt-passphrase-fd <FD>]
```

### `lanlock unenroll`

Cleanly removes LAN Lock auto-unlock slot, dracut config, and remote registrations (`US4`, `FR-019`).

```text
lanlock unenroll \
  [--config /etc/lanlock/client.json] \
  [--server-revoke-token <TOKEN>] \
  [--beacon-revoke-token <ID=TOKEN>...] \
  [--skip-initramfs]
```

**Safety Guard (`FR-019`)**: MUST verify that at least one independent recovery passphrase slot (`preserved_admin_keyslot` or `breakglass_keyslot`) remains active and valid on EVERY enrolled volume before killing `auto_unlock_keyslot`. Exits with code `4` and refuses mutation if removing the auto-unlock slot would leave zero working keyslots.

---

## 2. `lanlock-client` Subcommands (`crates/lanlock-client`)

### `lanlock-client unlock` (Preserved Direct Mode)

Preserves Feature 001's direct unlock stdout output mode for scripts and non-`systemd` harnesses:

```text
lanlock-client unlock \
  --config /etc/lanlock/client.json \
  [--no-console-watch]
```

### `lanlock-client askpass` (Early-Boot `dracut` Agent)

Early-boot `systemd-ask-password` agent invoked by `dracut/90lanlock`.

```text
lanlock-client askpass \
  --config /etc/lanlock/client.json \
  [--ask-dir /run/systemd/ask-password]
```

**Exit Codes**:
- `0`: Completed cleanly (either unlocked all matching pending volumes via `systemd-ask-password` sockets, operator unlocked manually at console, or retry budget expired cleanly leaving console prompt live).
- `10` (`EXIT_FALLBACK_CONSOLE`, `unlock` mode only): Failed closed to local console passphrase prompt.
- `20` (`EXIT_DURESS_VERIFIED`): Verified opt-in duress action executed (`RevokeAutoSlot` or `WipeAllKeyslots`).
