# Break-Glass Package & Enrollment Registration Contract

**Feature**: `002-rhel-dracut-client-enrollment`  
**References**: [spec.md](../spec.md) (`FR-012`, `FR-013`, `FR-015`, `FR-017`), [data-model.md](../data-model.md)

---

## 1. Break-Glass Emergency Recovery Package Layout (`FR-012`, `SC-006`)

Output file: `<breakglass-out>` (default `0600` standard `.tar.gz` readable on any clean Linux rescue ISO using only `tar` + `gzip` with zero LAN Lock binaries required; optionally ChaCha20-Poly1305 encrypted envelope when `--breakglass-encrypt-passphrase-fd` is explicitly passed, decryptable offline via `lanlock breakglass-decrypt` alongside a printable `RECOVERY-SHEET.txt`).

Contents of the tarball:

```text
lanlock-breakglass-<hostname>/
├── manifest.json
├── recovery-key.txt
├── RECOVERY-INSTRUCTIONS.txt
└── headers/
    └── <volume_uuid>.luks.hdr
```

### `manifest.json` Schema

```json
{
  "schema_version": 1,
  "recovery_fingerprint": "A7F3C2",
  "client_id": "550e8400-e29b-41d4-a716-446655440000",
  "hostname": "server01.home.lan",
  "generated_at_utc": "2026-12-27T00:25:00Z",
  "key_mode": "dedicated_random_key",
  "volumes": [
    {
      "volume_uuid": "11111111-2222-3333-4444-555555555555",
      "device_path": "/dev/nvme0n1p3",
      "luks_version": 2,
      "cipher": "aes-xts-plain64",
      "auto_unlock_keyslot": 1,
      "breakglass_keyslot": 2,
      "preserved_admin_keyslot": 0,
      "header_backup_file": "headers/11111111-2222-3333-4444-555555555555.luks.hdr",
      "header_sha256": "<64-char-hex>"
    }
  ]
}
```

### `recovery-key.txt`

- When `key_mode == "dedicated_random_key"`: contains the verified 32-character Crockford Base32 recovery key formatted in 8 hyphen-separated groups (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`, 160 bits entropy).
- When `key_mode == "existing_admin_passphrase"`: states that the verified administrator recovery passphrase in `preserved_admin_keyslot` unlocks the volume(s) and is not duplicated in plaintext.

### `RECOVERY-INSTRUCTIONS.txt`

Plain-text instructions executable from any standard Linux rescue ISO with zero network access:
1. Identify target device via `blkid` / `lsblk -f` matching `volume_uuid`.
2. Unlock directly via `cryptsetup open /dev/disk/by-uuid/<volume_uuid> recovery_root` using the recovery key in `recovery-key.txt`.
3. If the on-disk LUKS header is damaged, restore via `cryptsetup luksHeaderRestore <device> --header-backup-file headers/<volume_uuid>.luks.hdr` after verifying `sha256sum`.
4. Mount unlocked root, optionally remove `/etc/dracut.conf.d/90-lanlock.conf` and rebuild initramfs via `dracut --force`.

---

## 2. Online Token-Authenticated Registration API (`FR-015`)

Exposed on `lanlock-beacon`'s router (`/v1/admin/*`) and on `lanlock-server`'s optional management HTTP/HTTPS listener (separate from the `:7443` `CORE_UNLOCK_V1` TCP protocol).

All endpoints require `Authorization: Bearer <64-hex-single-use-token>`. Tokens are hashed via SHA-256, checked against monotonic TTL (default 15 minutes), and consumed atomically on first valid use. Invalid/reused/expired tokens return `401 Unauthorized`.

### LAN Lock Server Management Endpoints

- `POST /v1/admin/enroll`
  - Request JSON: `{client_id, display_name, client_ed25519_pk_hex, expected_hardware, policy_id (optional), share_epoch, local_share_hex, beacons: [{beacon_id, exchange_url, beacon_pk_hex}]}`
  - Action: Encrypts `local_share` at rest under server storage key, creates `ClientIdentity`, registers beacon relays, emits `AuditEvent`. Never stores remote shares or `K_luks`.
  - Response: `200 OK` `{status: "enrolled", client_id, share_epoch}`.
- `POST /v1/admin/rotate`
  - Request JSON: `{client_id, new_share_epoch, new_local_share_hex}`
  - Action: Validates `new_share_epoch == current + 1`, replaces encrypted `LocalSecretShare`, updates `ClientIdentity.share_epoch`, resets `strike_count = 0`.
- `POST /v1/admin/revoke`
  - Request JSON: `{client_id}`
  - Action: Sets `ClientStatus::Revoked`, deletes `LocalSecretShare`, emits `AuditEvent`.

### Off-Site Beacon Management Endpoints

- `POST /v1/admin/enroll`
  - Request JSON: `{client_id, client_ed25519_pk_hex, share_index, threshold_m, total_n, share_epoch, remote_share_hex, allowed_asns, allowed_cidrs, duress_opt_in}`
  - Action: Encrypts `remote_share` at rest under beacon storage key, creates `BeaconClientRecord`, emits `AuditEvent`.
- `POST /v1/admin/rotate`
  - Request JSON: `{client_id, share_index, new_share_epoch, new_remote_share_hex}`
- `POST /v1/admin/revoke`
  - Request JSON: `{client_id}`
  - Action: Sets `BeaconClientStatus::Revoked`, emits `AuditEvent`.

---

## 3. Offline Registration Bundle Contract (`--offline-bundle <DIR>`)

Written with `0600` file permissions when enrolling against air-gapped or constrained ESP32 servers:
- `<DIR>/server-registration.json`: exact payload for LAN Lock server (including `client_id`, `client_ed25519_pk_hex`, `expected_hardware`, `share_epoch`, `local_share_hex`, signed with the client's Ed25519 key for integrity verification).
- `<DIR>/beacon-<beacon_id>-registration.json`: exact payload for each configured off-site beacon (`share_index`, `threshold_m`, `total_n`, `share_epoch`, `remote_share_hex`, signed with the client's Ed25519 key).
- Strictly segregated: `server-registration.json` NEVER contains any remote beacon share, and `beacon-*.json` NEVER contains `local_share`!
