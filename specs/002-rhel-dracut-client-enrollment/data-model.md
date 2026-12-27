# Phase 1 Data Model: RHEL Dracut Early-Boot Client, Enrollment CLI & Break-Glass Recovery Package

**Feature**: `002-rhel-dracut-client-enrollment`  
**Date**: 2026-12-27  
**Spec Reference**: [spec.md](./spec.md)

## Entity Overview & Relationships

```text
ClientConfigBundle (/etc/lanlock/client.json + initramfs)
  ├── IdentityKeyRef (TPM2 sealed blob OR 0600 keyfile — NEVER LUKS key or secret shares)
  ├── NetworkBootConfig (DHCP or Static IPv4/IPv6 bound to enrolled interface + MAC)
  ├── RetryPolicyConfig (default 180s budget, backoff bounds, allow_duress_execution=false)
  └── LuksKeyslotBinding (1..N target LUKS volumes)
        ├── auto_unlock_keyslot (dedicated LAN Lock slot)
        ├── breakglass_keyslot (Option<u8>, dedicated random recovery slot by default)
        └── preserved_admin_keyslot (verified active manual recovery slot)

BreakGlassRecoveryPackage (Offline Archive + Printable Sheet)
  ├── BreakGlassManifest (manifest.json + 6-char confirmation fingerprint + header SHA-256s)
  ├── LuksHeaderBackup (headers/<uuid>.luks.hdr per volume)
  ├── RecoveryKeyMaterial (dedicated Crockford Base32 key OR existing-passphrase reference)
  └── PlaintextRescueInstructions (RECOVERY-INSTRUCTIONS.txt)

EnrollmentTransaction (Rollback-Safe State Machine)
  └── EnrollmentToken (Single-use SHA-256 hashed bearer token, monotonic TTL)
```

---

## 1. ClientConfigBundle (`/etc/lanlock/client.json`, Embedded in Initramfs)

Non-secret early-boot configuration bundle (`FR-009`, `FR-016`, `FR-018`, `FR-020`).

| Field | Type | Constraints / Validation |
|-------|------|--------------------------|
| `schema_version` | `u8` | Fixed `1`. |
| `client_id` | UUID | Enrolled client identifier matching server & beacons. |
| `identity_key_mode` | `IdentityKeyMode` | Enum: `tpm2` (sealed blob path) or `file` (`0600` keyfile path). |
| `identity_key_path` | String | Path inside `/etc/lanlock/` (e.g., `/etc/lanlock/identity.tpm2.json` or `/etc/lanlock/identity.key`). |
| `server_addr` | `SocketAddr` | LAN Lock server TCP endpoint (default port `7443`). |
| `server_pk_hex` | String (64 hex) | Pinned Ed25519 public key of LAN Lock server. |
| `server_admin_url` | `Option<String>` | Optional LAN Lock server management URL for `rotate`/`unenroll`. |
| `beacons` | `Vec<ClientBeaconConfig>` | 1..=16 configured off-site beacons (`beacon_id`, `exchange_url`, `admin_url`, `beacon_pk_hex`). |
| `beacon_threshold_m` | `u8` | `1 <= beacon_threshold_m <= beacons.len() <= 16`. |
| `canaries` | `Vec<ClientCanaryConfig>` | Optional pinned HTTPS / DNS-TXT canary endpoints + `canary_pk_hex`. |
| `share_epoch` | `u64` | Current split-secret rotation epoch (`>= 1`). |
| `network` | `NetworkBootConfig` | Enrolled interface name, MAC address, DHCP or static IPv4/IPv6 CIDR/gateway/DNS, optional NTP servers. |
| `volumes` | `Vec<LuksKeyslotBinding>` | At least 1 enrolled LUKS volume. |
| `use_beacon_relay` | `bool` | Default `false` (direct beacon access); `true` for isolated VLANs. |
| `allow_duress_execution` | `bool` | Default `false` (strictly opt-in per `FR-021` & Principle 3). |
| `retry_budget_secs` | `u32` | Default `180`; range `10..=900`. |
| `backoff_initial_ms` | `u64` | Default `1000`. |
| `backoff_max_ms` | `u64` | Default `10000`. |

**Zero-Secret Invariant**: `ClientConfigBundle` MUST NEVER contain `S_local`, `y_i`, `R_beacon`, `K_luks`, or any LUKS recovery passphrase.

---

## 2. NetworkBootConfig

Deterministic early-boot interface configuration (`FR-018`).

| Field | Type | Constraints / Validation |
|-------|------|--------------------------|
| `interface` | String (1..32 chars) | Persistent Linux NIC name (e.g., `enp1s0`, `bond0`). |
| `mac_address` | String | Normalized lowercase colon-separated MAC (`aa:bb:cc:dd:ee:ff`). |
| `mode` | `NetMode` | Enum: `dhcp` or `static`. |
| `static_ip_cidr` | `Option<String>` | Required when `mode == static` (IPv4 or IPv6 CIDR). |
| `static_gateway` | `Option<String>` | Required when `mode == static`. |
| `static_dns` | `Vec<String>` | Optional static DNS servers for early-boot resolution. |
| `ntp_servers` | `Vec<String>` | Configured local NTP server IPs for attestation probes. |

---

## 3. LuksKeyslotBinding

Tracks LUKS volume keyslots without storing any secret material (`FR-011`, `FR-017`, `FR-019`).

| Field | Type | Constraints / Validation |
|-------|------|--------------------------|
| `volume_uuid` | String | Normalized lowercase LUKS volume UUID (`cryptsetup luksUUID`). |
| `device_path` | String | Block device path (e.g., `/dev/disk/by-uuid/<uuid>` or `/dev/nvme0n1p3`). |
| `luks_version` | `u8` | `1` (LUKS1, 8 slots) or `2` (LUKS2, 32 slots). |
| `cipher` | String | Reported LUKS cipher spec (e.g., `aes-xts-plain64`). |
| `auto_unlock_keyslot` | `u8` | Dedicated keyslot holding LAN Lock auto-unlock secret `K_luks`. |
| `breakglass_keyslot` | `Option<u8>` | Dedicated keyslot holding random break-glass key (`Some(slot)` by default; `None` with `--use-existing-passphrase`). |
| `preserved_admin_keyslot` | `u8` | Verified independent administrator passphrase slot (NEVER overwritten or removed by `enroll`, `rotate`, `unenroll`, or `RevokeAutoSlot`). |
| `share_epoch` | `u64` | Current epoch bound into `auto_unlock_keyslot`. |

---

## 4. BreakGlassManifest & BreakGlassRecoveryPackage

Self-contained offline recovery bundle (`FR-012`, `FR-013`, `SC-006`).

| Field | Type | Description |
|-------|------|-------------|
| `schema_version` | `u8` | Fixed `1`. |
| `recovery_fingerprint` | String (6 uppercase chars) | First 6 hex/Base32 chars of SHA-256 over manifest + header digests; used for operator enrollment confirmation (`FR-013`). |
| `client_id` | UUID | Enrolled host UUID. |
| `hostname` | String | Hostname at enrollment/export time. |
| `generated_at_utc` | RFC 3339 String | Generation timestamp. |
| `key_mode` | `BreakGlassKeyMode` | `dedicated_random_key` (default) or `existing_admin_passphrase`. |
| `volumes` | `Vec<BreakGlassVolumeEntry>` | `{volume_uuid, device_path, luks_version, cipher, auto_unlock_keyslot, breakglass_keyslot, header_backup_file, header_sha256}`. |

Archive layout:
- `manifest.json`
- `headers/<volume_uuid>.luks.hdr` (1 file per enrolled volume)
- `recovery-key.txt` (human-typable 8-group Crockford Base32 recovery key, or reference notice in `--use-existing-passphrase` mode)
- `RECOVERY-INSTRUCTIONS.txt` (step-by-step offline rescue-shell commands)

---

## 5. EnrollmentTransaction & Rollback State

Tracks reversible mutations during `enroll` and `rotate` (`FR-017`).

| State | Mutated Resources Tracked for Rollback |
|-------|----------------------------------------|
| `PreflightValidated` | None (read-only slot, passphrase, and tool checks). |
| `SlotsBound` | `Vec<(device_path, newly_added_slot_index)>` — rolled back via `LuksBackend::kill_slot` (NEVER touching `preserved_admin_keyslot`). |
| `BreakGlassVerified` | Temporary recovery package path + confirmation status. |
| `PeersRegistered` | Registered server/beacon client records (best-effort revoke on rollback) or exported offline bundle directory. |
| `InitramfsStaged` | Previous `/etc/lanlock/client.json` & `/etc/dracut.conf.d/90-lanlock.conf` backups restored on `dracut` failure. |
| `Committed` | Transaction finalized; rollback list cleared; all temporary secret material zeroized. |

---

## 6. EnrollmentToken (Server & Beacon Admin Registration)

Single-use time-bounded registration credential (`FR-015`, Prohibited Pattern #5).

| Field | Type | Constraints / Validation |
|-------|------|--------------------------|
| `token_hash` | `[u8; 32]` | SHA-256 of 32-byte CSPRNG bearer token (raw token never stored after issuance). |
| `scope` | `TokenScope` | Enum: `enroll`, `rotate(client_id)`, `revoke(client_id)`. |
| `created_monotonic` | `Instant` | Monotonic issuance time; expires after configurable TTL (default `900s`). |
| `consumed` | `bool` | Atomically removed/marked consumed on first valid use. |
