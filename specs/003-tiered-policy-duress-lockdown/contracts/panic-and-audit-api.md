# Contract: Authenticated Panic, Duress Policy, Re-Authorization & Audit API + CLI

**Feature**: `003-tiered-policy-duress-lockdown`  
**Covers**: `FR-018`, `FR-021`, `FR-022`, `FR-023`, `FR-025`, `SC-008`, `SC-010`

All HTTP endpoints below run strictly on the isolated management listener (LAN Lock server `--admin-bind` and off-site beacon HTTPS router), NEVER on the `:7443` `CORE_UNLOCK_V1` TCP port. Every handler MUST authenticate its Bearer token BEFORE parsing JSON request bodies (returning `401 Unauthorized` on missing, invalid, expired, or wrong-scope tokens).

---

## 1. Extended Token Scopes (`crates/lanlock-core/src/tokens.rs`)

| `TokenScope` Variant | Authorized Operations | Reusable? |
| --- | --- | --- |
| `Enroll` | `POST /v1/admin/enroll` | Single-use |
| `Rotate(Uuid)` | `POST /v1/admin/rotate` | Single-use |
| `Revoke(Uuid)` | `POST /v1/admin/revoke` | Single-use |
| `PanicAdmin` | `POST /v1/admin/panic/arm`, `POST /v1/admin/panic/clear`, `POST /v1/admin/clients/reauthorize` | Bounded TTL (single-use or session-scoped per issue call) |
| `PolicyAdmin` | `POST /v1/admin/policy/duress` | Single-use |
| `AuditRead` | `GET /v1/admin/audit/export` | Bounded TTL |

---

## 2. Server & Off-Site Beacon Admin Endpoints

### `POST /v1/admin/panic/arm` (`TokenScope::PanicAdmin`)

**Request JSON**:
```json
{
  "scope": { "type": "global" },
  "reason": "physical seizure reported",
  "triggered_by": "admin-cli"
}
```
(`scope` variants: `{"type": "global"}`, `{"type": "group", "group": "rack-a"}`, `{"type": "client", "client_id": "<uuid>"}`)

**Response `200 OK`**:
```json
{
  "status": "panic_armed",
  "scope_key": "global",
  "affected_clients": 3
}
```
- **Side effects**: Persists `PanicStateRecord(armed=true)`, immediately blocks share release for all targeted clients, updates eligible opted-in clients to `DuressArmed`, and appends a hash-chained + Ed25519-signed `AuditOutcome::PanicArmed` audit entry.

### `POST /v1/admin/panic/clear` (`TokenScope::PanicAdmin`)

**Request JSON**:
```json
{
  "scope": { "type": "global" },
  "reason": "false alarm verified",
  "triggered_by": "admin-cli"
}
```

**Response `200 OK`**:
```json
{
  "status": "panic_cleared",
  "scope_key": "global",
  "suspended_clients": 3
}
```
- **Side effects**: Sets `PanicStateRecord(armed=false)`, transitions all targeted non-revoked clients to non-destructive `LockedOut` (suspended until explicit re-authorization per US3 AS2), and appends a hash-chained + Ed25519-signed `AuditOutcome::PanicCleared` audit entry.

### `POST /v1/admin/clients/reauthorize` (`TokenScope::PanicAdmin`)

**Request JSON**:
```json
{
  "client_id": "<uuid>",
  "triggered_by": "admin-cli"
}
```

**Response `200 OK`**:
```json
{
  "status": "reauthorized",
  "client_id": "<uuid>",
  "client_status": "active"
}
```
- **Errors**: `409 Conflict` if an active `PanicStateRecord` still covers this client (must clear panic first!). `404 Not Found` if unknown client. `409 Conflict` if client is permanently `Revoked` (requires re-enrollment / key rotation).
- **Side effects**: Resets `strike_count = 0`, `soft_fail_count = 0`, `locked_out_at_monotonic_ms = None`, restores status to `DuressArmed` (if opted-in duress enabled) or `Active`, and appends `AuditOutcome::ClientReauthorized`.

### `POST /v1/admin/policy/duress` (`TokenScope::PolicyAdmin`)

**Request JSON**:
```json
{
  "client_id": "<uuid>",
  "client_group": "rack-a",
  "duress_mode": "wipe_all_slots",
  "trigger_on_hostile_indicator": true,
  "trigger_on_admin_panic": true,
  "trigger_on_deadman_escalation": false,
  "post_duress_action": "poweroff",
  "soft_fail_lockout_threshold": 5,
  "soft_fail_dedup_window_secs": 300,
  "breakglass_confirmed": true,
  "double_confirmation_phrase": "CONFIRM-WIPE-ALL-SLOTS"
}
```
- **Optional `client_group`**: Both `POST /v1/admin/enroll` (`ServerEnrollRequest` / `BeaconEnrollRequest`) and `POST /v1/admin/policy/duress` accept optional `client_group: Option<String>` (`#[serde(default)]`) so enrolled clients can be assigned to or reassigned across groups for `PanicScope::Group`.
- **Validation (`FR-018`)**:
  - `duress_mode == "fail_closed_only"` always succeeds without extra confirmation.
  - `duress_mode == "wipe_autounlock_slot"` requires `breakglass_confirmed == true` and `double_confirmation_phrase == "CONFIRM-WIPE-AUTOUNLOCK-SLOT"`, otherwise returns `400 Bad Request`.
  - `duress_mode == "wipe_all_slots"` requires `breakglass_confirmed == true` and `double_confirmation_phrase == "CONFIRM-WIPE-ALL-SLOTS"`, otherwise returns `400 Bad Request`.
  - `soft_fail_lockout_threshold == Some(0)` returns `400 Bad Request`.
- **Side effects**: Updates client policy + status (`DuressArmed` when enabled, `Active` when `fail_closed_only`) and appends `AuditOutcome::DuressPolicyChanged`.

### `GET /v1/admin/audit/export` (`TokenScope::AuditRead`)

**Response `200 OK`**:
```json
{
  "node_ed25519_pk_hex": "<64-hex>",
  "event_count": 42,
  "events": [ ... ]
}
```

---

## 3. CLI Subcommands (`lanlock` binary in `crates/lanlock-enroll`)

| Command | Purpose | Safeguards |
| --- | --- | --- |
| `lanlock panic arm --target <URL> --token <TOK> --scope <global\|group:NAME\|client:UUID> --reason <TEXT>` | Arms panic mode on server or off-site beacon | Requires authenticated Bearer token; prints affected client count |
| `lanlock panic clear --target <URL> --token <TOK> --scope <...> --reason <TEXT>` | Clears panic mode (keeps clients suspended in `LOCKOUT`) | Requires authenticated Bearer token; prints reminder to run `reauthorize` |
| `lanlock reauthorize --target <URL> --token <TOK> --client-id <UUID>` | Explicitly re-authorizes a suspended client after panic clear or soft-fail lockout | Refuses if active panic still covers the client |
| `lanlock duress-policy --target <URL> --token <TOK> --client-id <UUID> --mode <fail_closed_only\|wipe_autounlock_slot\|wipe_all_slots> [--config /etc/lanlock/client.json]` | Configures per-client duress mode, post-duress host action, and soft-fail lockout threshold | Displays explicit data-loss warning, verifies break-glass awareness (`--breakglass-confirmed`), and requires interactive double-confirmation phrase (or `--confirm-phrase`) before enabling destructive modes (`FR-018`) |
| `lanlock audit-verify --input <audit-export.json> [--node-pk-hex <HEX>]` | Verifies hash chain continuity and Ed25519 node signatures offline | Exits `0` if 100% valid; exits non-zero with exact first tampered sequence number & reason on any modification, deletion, gap, or bad signature |
