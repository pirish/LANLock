# Contract: Anaconda Kickstart `%addon`, D-Bus Service & Server Bootstrap API

**Feature**: `005-rhel-anaconda-installer-plugin`  
**Date**: 2026-12-28

---

## 1. Kickstart `%addon org_lanlock_enrollment` Grammar (`FR-031`, `FR-034`, `FR-035`, `FR-036`)

```kickstart
%addon org_lanlock_enrollment
    enabled
    server-admin-url=https://192.168.10.50:8443
    server-unlock-addr=192.168.10.50:7443
    server-fingerprint=SHA256:0123456789abcdef...
    enroll-token=<single-use-or-bounded-multi-use-64-hex-token>
    # OR instead of server-admin-url + server-unlock-addr + server-fingerprint + enroll-token:
    # descriptor=LLDESC1:<base64url>
    policy-id=<optional-uuid>
    beacon=primary,https://beacon1.example.net/v1/exchange,<64-hex-ed25519-pk>
    beacon-threshold=1
    device=/dev/vda3
    retry-budget=120
    breakglass-mode=https_escrow
    breakglass-dest=https://escrow.internal.lan/lanlock/uploads
    breakglass-pubkey=LLBGPK1:<64-hex-x25519-public-key>
    # OR passphrase sealing (scrubbed post-install):
    # breakglass-passphrase=<strong-passphrase>
    # Optional bearer auth & CA for HTTPS escrow (token scrubbed post-install):
    escrow-token=<escrow-bearer-token>
    escrow-ca-bundle=/etc/pki/ca-trust/source/anchors/lan-ca.crt
    failure-mode=continue_with_manual_luks
%end
```

### Kickstart Validation Rules
1. `enabled` (or presence of `server-admin-url` / `descriptor`) activates the addon. If absent, addon is inactive and does nothing.
2. In Kickstart (unattended) mode:
   - `server-fingerprint` (pinned `SHA256:...` or 64-hex Ed25519 public key) is **MANDATORY** (either directly or inside `descriptor=LLDESC1:...`). Blind TOFU is unconditionally rejected (`FR-032`).
   - `enroll-token` (or `descriptor`) is **MANDATORY**.
   - `breakglass-mode` MUST be `local_path`, `removable_media`, or `https_escrow` (unattended Kickstart rejects `interactive_printable`) with a non-empty `breakglass-dest` (`FR-036`).
   - When `breakglass-mode=https_escrow`, `breakglass-dest` MUST start with `https://` AND either `breakglass-pubkey` (`LLBGPK1:...`) OR `breakglass-passphrase` MUST be supplied (plaintext HTTP or unencrypted remote upload is forbidden).
   - `failure-mode` accepts `continue_with_manual_luks` (default when omitted) or `abort` (`FR-034`). Any unknown value fails Kickstart parsing immediately.
3. **Scrubbed Output Contract (`generate_kickstart()` & `scrubber.py`)**:
   - The serialized `%addon org_lanlock_enrollment` block written to `/root/anaconda-ks.cfg` MUST omit `enroll-token`, `descriptor`, `breakglass-passphrase`, and `escrow-token`, emitting comment `# Sensitive enrollment credentials omitted by org_lanlock_enrollment` instead (`FR-035`).
   - Additionally, `scrubber.py` MUST redact both bare (`enroll-token=...`, `descriptor=...`, `breakglass-passphrase=...`, `escrow-token=...`) and `--`-prefixed (`--enroll-token=...`, etc.) forms, exact runtime secret values, `LLDESC1:[A-Za-z0-9_-]+`, and `Authorization: Bearer ...` across `/root/anaconda-ks.cfg` and installer logs.

---

## 2. Server Management Discovery & Bounded Token APIs (`crates/lanlock-server`)

All endpoints reside strictly on the isolated management/admin listener (never on `:7443` `CORE_UNLOCK_V1`).

### 2.1 `GET /v1/admin/identity` (Unauthenticated Fingerprint Inspection)
- **Response `200 OK`**:
```json
{
  "server_ed25519_pk_hex": "<64-hex>",
  "fingerprint_sha256": "SHA256:<64-hex>",
  "fingerprint_short": "AB:CD:EF:12:34:56:78:90",
  "unlock_port": 7443,
  "protocol_version": 1
}
```

### 2.2 `GET /v1/admin/bootstrap` (Authenticated Non-Consuming Discovery)
- **Headers**: `Authorization: Bearer <enroll_token>`
- **Auth behavior**: Calls `EnrollmentTokenStore::peek(bearer, TokenScope::Enroll)` — verifies token scope, TTL, and `remaining_uses > 0` **without consuming a use**.
- **Responses**:
  - `401 Unauthorized` if missing, invalid, wrong scope, expired, or exhausted.
  - `200 OK`:
```json
{
  "identity": {
    "server_ed25519_pk_hex": "<64-hex>",
    "fingerprint_sha256": "SHA256:<64-hex>",
    "fingerprint_short": "AB:CD:EF:12:34:56:78:90",
    "unlock_port": 7443,
    "protocol_version": 1
  },
  "default_policy_id": "<uuid-or-null>",
  "policies": [
    {
      "policy_id": "<uuid>",
      "name": "default-homelab",
      "duress_mode": "fail_closed_only",
      "beacon_threshold_m": 1,
      "beacon_total_n": 1
    }
  ],
  "beacons": [
    {
      "beacon_id": "primary",
      "exchange_url": "https://beacon.example.net/v1/exchange",
      "beacon_ed25519_pk_hex": "<64-hex>"
    }
  ],
  "token_id": "<uuid>",
  "token_remaining_uses": 5,
  "token_expires_in_secs": 842
}
```

### 2.3 Web UI & CLI Bounded Token + Enrollment Descriptor Contract (`FR-032`, `FR-037`)
- **Web UI `POST /clients/enrollment-token`**:
  - Form fields: `scope` (`enroll` default), `ttl_secs` (default `900`, `60..=86400`), `max_uses` (default `1`, `1..=100` for `enroll`), `label` (optional), `policy_id` (optional), `server_admin_url` (optional override for descriptor), `server_unlock_addr` (optional override for descriptor).
  - Displays the newly generated raw token ONCE plus (for `enroll` scope) the copyable `LLDESC1:<base64url>` **Enrollment Descriptor**.
  - Renders active tokens table showing `token_id`, `scope`, `label`, `remaining_uses / max_uses`, `expires_in_secs`, and a CSRF-protected `POST /clients/enrollment-token/:id/revoke` button.
- **Server CLI**:
  - `lanlock-server descriptor --data-dir <dir> --server-admin-url https://... --server-unlock-addr <host:port> --enroll-token <64-hex> [--policy-id <uuid>]`
  - Note: Online bounded-token issuance and manual revocation on a running daemon are exposed via the authenticated Web UI (`/clients/enrollment-token` and `/clients/enrollment-token/:id/revoke`), emitting signed server audit entries without ever logging raw token bytes; the local `lanlock-server descriptor` CLI helper formats and verifies `LLDESC1:` descriptors from the server's persisted Ed25519 identity.

---

## 3. Anaconda Modular D-Bus & Spoke Interface Contract

- **D-Bus Service Name**: `org.fedoraproject.Anaconda.Addons.LanLock`
- **D-Bus Object Path**: `/org/fedoraproject/Anaconda/Addons/LanLock`
- **D-Bus Properties / Methods**:
  - `Enabled` (`b`), `ServerAdminUrl` (`s`), `ServerUnlockAddr` (`s`), `ServerFingerprint` (`s`), `PolicyId` (`s`), `FailureMode` (`s`), `BreakGlassMode` (`s`), `BreakGlassDest` (`s`), `BreakGlassPubkey` (`s`)
  - `ImportDescriptor(descriptor: s) -> (ok: b, message: s)` (parses `LLDESC1:...` in memory without persisting secret token to D-Bus properties exported into Kickstart)
  - `TestAndDiscover() -> (ok: b, json_summary: s)` (verifies server fingerprint + non-consuming bootstrap fetch)
  - `InstallWithTasks() -> ao` (returns `LanLockInstallTask` D-Bus task executing inside `sysroot`)
- **Interactive GUI (`NormalSpoke`) & TUI (`NormalTUISpoke`) Guards**:
  - Spoke inspects Storage LUKS state before allowing enablement; when zero LUKS volumes exist, `status` reports `"Disabled — enable LUKS disk encryption in Storage first"` and enrollment controls remain inactive (`FR-032`).
  - Interactive break-glass confirmation dialog displays 6-char recovery fingerprint + Crockford recovery key / QR-ASCII block when `breakglass_mode == interactive_printable`, blocking enrollment finalization until operator explicitly confirms (`FR-036`).
