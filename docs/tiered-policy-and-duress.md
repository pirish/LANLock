# Tiered Foreign-Network Policy, Active Lockdown & Duress Handling

**Applies to**: LAN Lock v1 (`lanlock-server`, `lanlock-beacon`, `lanlock-client`, `lanlock`)  
**Specification**: [specs/003-tiered-policy-duress-lockdown/spec.md](../specs/003-tiered-policy-duress-lockdown/spec.md)

---

## 1. Overview & Safety Philosophy

LAN Lock strictly separates **transient infrastructure noise** (power-outage boot races, unreachable local NTP/DNS, routine ISP IP rotation, temporary WAN loss) from **confirmed physical seizure events** (verified hardware identity operating on an explicitly hostile foreign network, or an authenticated administrator panic switch).

- **Default posture**: Every newly enrolled client defaults to `fail_closed_only` (`allow_duress_execution = false`) and `soft_fail_lockout_threshold = null`.
- **Zero false-positive destruction**: Missing or unreachable signals ALWAYS evaluate to `SOFT_FAIL` and fall back cleanly to the interactive console LUKS passphrase prompt — they NEVER mutate LUKS keyslots.
- **Air-gapped forensic lab safety**: A client booted with zero network access cannot reach the off-site beacon, so split-secret key reconstruction is cryptographically impossible (`fail_closed_only` confidentiality holds) without risking self-destruction on an ordinary ISP outage.

---

## 2. Four-Tier Verdict Matrix (`FR-017`)

Every unlock evaluation yields exactly one deterministic `PolicyVerdict`, ordered by restrictiveness:

**`DURESS` > `LOCKOUT` > `SOFT_FAIL` > `ALLOW`**

When a client receives conflicting verdicts from the local LAN Lock server and one or more off-site beacons (for example, a seized LAN Lock server returns `ALLOW` while an off-site beacon has panic armed), the **most restrictive verified verdict wins** and any partial share is immediately zeroized in memory.

| Verdict | Trigger Conditions | Server / Beacon Share Action | Client LUKS Action |
| --- | --- | --- | --- |
| `ALLOW` | All required & quorum signals pass; no active panic or lockout | Releases split share; resets `strike_count` and `soft_fail_count` to `0` | Reconstructs key in RAM, unlocks LUKS, zeroizes RAM |
| `SOFT_FAIL` | Missing/unreachable NTP, DNS, neighbor, beacon, or ambiguous non-hostile mismatch | Refuses share; optional boot-deduplicated `soft_fail_count` increment if opted in | Retries within budget, then clean console passphrase fallback (**0 LUKS mutations**) |
| `LOCKOUT` | Active panic on `fail_closed_only` client, `soft_fail_lockout_threshold` crossed, strike threshold crossed, dead-man lockdown, or single-category hostile match on `wipe_all_slots` | Immediately blocks/suspends share release until explicit admin re-authorization (or cooldown) | Clean console passphrase fallback (**0 LUKS mutations**) |
| `DURESS` | Authenticated administrator panic OR verified-hardware Confirmed Hostile Rule (strictly opt-in) | **Immediately revokes & deletes share**, marks client `revoked`, records hash-chained + signed audit entry, emits nonce-bound Ed25519 `DuressToken` | Executes opted-in `wipe_autounlock_slot` or `wipe_all_slots` (subject to local ceiling & M-of-N quorum) |

---

## 3. Duress Modes & Double-Confirmation Opt-In Safeguards (`FR-018`)

| Mode (`--mode`) | Destructive? | Required Safeguards | Preserves Admin / Break-Glass Slots? | Default Post-Duress Host Action |
| --- | --- | --- | --- | --- |
| `fail-closed-only` *(default)* | No | None | Yes (all slots untouched) | `console_fallback` |
| `wipe-autounlock-slot` | Yes (auto slot only) | `--breakglass-confirmed` + exact phrase `CONFIRM-WIPE-AUTOUNLOCK-SLOT` | **Yes** | `console_fallback` |
| `wipe-all-slots` | **Irreversible full erase** | `--breakglass-confirmed` + exact phrase `CONFIRM-WIPE-ALL-SLOTS` | **No** (atomically erases all LUKS keyslots/headers) | `poweroff` (with `halt` fallback) |

### Configuring a Client's Duress Policy (`lanlock duress-policy`)

Enable `wipe-autounlock-slot` (wipes ONLY the dedicated auto-unlock slot, leaving break-glass & admin slots intact):

```bash
lanlock duress-policy \
  --target https://lanlock-server.lan:8443 \
  --token "$POLICY_ADMIN_TOKEN" \
  --client-id "$CLIENT_UUID" \
  --client-group rack-a \
  --mode wipe-autounlock-slot \
  --trigger-on-hostile-indicator \
  --soft-fail-lockout-threshold 5 \
  --soft-fail-dedup-window-secs 300 \
  --breakglass-confirmed \
  --config /etc/lanlock/client.json
```

When run interactively without `--confirm-phrase`, `lanlock duress-policy` prints a data-loss warning and prompts you to type the exact confirmation phrase (`CONFIRM-WIPE-AUTOUNLOCK-SLOT` or `CONFIRM-WIPE-ALL-SLOTS`). For scripted/automated deployment, pass `--confirm-phrase CONFIRM-WIPE-ALL-SLOTS` explicitly alongside `--breakglass-confirmed`.

Repeat against each off-site beacon's management URL (`--target https://beacon1.example.net:8443`) so the beacon's `duress_opt_in`, `duress_action`, and `client_group` match your server policy.

### Optional Post-Duress Host Action Override (`--post-action`)

Every client defaults to:
- `console-fallback` after `wipe-autounlock-slot` (so an on-site owner can still enter the break-glass/admin passphrase immediately), and
- `poweroff` (falling back to `halt` if poweroff is unavailable) after `wipe-all-slots`.

You can override per client with `--post-action console-fallback|halt|poweroff`. Atomic LUKS keyslot/header erasure (`luksKillSlot` / `luksErase`) ALWAYS runs across all enrolled volumes **before** invoking `halt` or `poweroff` to minimize exposure if power is pulled mid-wipe (`FR-024`).

---

## 4. Authoring Confirmed Hostile Rules (`FR-020`)

Automated Confirmed Hostile Rules require **both**:
1. **Verified client hardware identity**: All required `hardware` signals (TPM quote when configured, DMI UUID, enrolled NIC MAC, target LUKS UUID) MUST pass with zero mismatches or missing required hardware signals. Unverified or spoofed hardware on a foreign network NEVER triggers `DURESS`.
2. **Active hostile-environment signal matches** (`mode: "hostile_indicator"` with explicit `hostile_values`; missing/unreachable signals NEVER match):
   - **`wipe_autounlock_slot`**: Fires on `≥ 1` confirmed active hostile indicator.
   - **`wipe_all_slots`**: Fires automatically ONLY on `≥ 2` independent confirmed active hostile indicators across **distinct signal categories** (for example, `local_lan::gateway_mac` **and** `external_net::public_asn`). A single hostile category match on a `wipe_all_slots` client safely downgrades to non-destructive `LOCKOUT` so a router replacement or ISP BGP merger can never wipe your disks.

Example dual-category hostile rule excerpt inside `AttestationPolicy.signal_rules`:

```json
[
  {
    "category": "local_lan",
    "signal_key": "gateway_mac",
    "mode": "hostile_indicator",
    "allowed_values": [],
    "hostile_values": ["66:66:66:66:66:66"]
  },
  {
    "category": "external_net",
    "signal_key": "public_asn",
    "mode": "hostile_indicator",
    "allowed_values": [],
    "hostile_values": ["AS64512"]
  }
]
```

### Opt-In Soft-Fail Lockout (`FR-019`)

- Default: `soft_fail_lockout_threshold: null` (outages never lock out clients).
- Opt-in: Set `soft_fail_lockout_threshold: 5` and `soft_fail_dedup_window_secs: 300`. Multiple retries during one cold-boot attempt (within 300 seconds) count as **1** soft-fail strike. Crossing 5 distinct failed boots transitions the client to non-destructive `LOCKOUT` (console passphrase still works; zero LUKS mutations). Any subsequent `ALLOW` or `lanlock reauthorize` resets `soft_fail_count` to `0`.

---

## 5. Multi-Beacon Panic Quorum (`FR-023`)

In M-of-N off-site beacon deployments (for example, 2-of-3 beacons):
- **Immediate Unlock Block (1-of-N)**: A verified signed panic or lockout directive from **any single** enrolled off-site beacon immediately blocks unlock (`LOCKOUT`) even if the seized local LAN Lock server returns `ALLOW`.
- **`wipe_autounlock_slot` (1-of-N)**: Executes on `≥ 1` verified signed `RevokeAutoSlot` directive from an authorized beacon or server.
- **`wipe_all_slots` (M-of-N Quorum)**: Requires matching verified signed `WipeAllKeyslots` directives from at least **M distinct authorized issuers** (for example, 2 distinct off-site beacons, or 1 off-site beacon + the authorized LAN Lock server) in the active session. Below quorum, the client strictly refuses unlock without erasing any LUKS keyslots—preventing a single compromised cloud VPS from wiping your drives.
- **Anti-Forgery (`SC-009`)**: Every duress directive is Ed25519-signed by the issuing server or beacon and bound to `(client_id, client_nonce, server_or_beacon_nonce, token_epoch)`. Unsigned, mis-signed, wrong-authority, or replayed directives are unconditionally rejected.

---

## 6. Emergency Panic Runbook (< 2 Minutes, `SC-010`)

### Step A — Arm Panic Immediately (Physical Seizure Suspected)

Target all hosts (`global`), a rack/group (`group:<name>`), or a single host (`client:<uuid>`) on your off-site beacon(s) (and local server if reachable):

```bash
lanlock panic arm \
  --target https://beacon1.example.net:8443 \
  --token "$PANIC_ADMIN_TOKEN" \
  --scope global \
  --reason "physical burglary reported"
```

Immediate effect:
1. Share release is blocked instantly for every targeted client.
2. Targeted clients opted into `wipe_autounlock_slot` or `wipe_all_slots` receive signed nonce-bound duress tokens on their next boot attempt (and their shares are permanently revoked upon emission).
3. Targeted `fail_closed_only` clients receive non-destructive `LOCKOUT` (zero LUKS wipe).
4. A hash-chained + Ed25519-signed `panic_armed` audit entry is recorded.

### Step B — Recover From an Erroneous Panic (Before Any Client Booted/Wiped)

1. **Clear the panic flag** (this moves all affected non-revoked clients into safe `LOCKOUT` suspension — they will NOT immediately auto-unlock until you verify them):

```bash
lanlock panic clear \
  --target https://beacon1.example.net:8443 \
  --token "$PANIC_ADMIN_TOKEN" \
  --scope global \
  --reason "false alarm confirmed on-site"
```

2. **Explicitly re-authorize each verified client** (refused with `HTTP 409` if any active panic still covers the client):

```bash
lanlock reauthorize \
  --target https://beacon1.example.net:8443 \
  --token "$PANIC_ADMIN_TOKEN" \
  --client-id "$CLIENT_UUID"
```

If panic was also armed on the local LAN Lock server (or additional beacons), run `panic clear` + `reauthorize` against each node. Once re-authorized, clients immediately resume unattended cold-boot unlock (`ALLOW`).

---

## 7. Offline Tamper-Evident Audit Verification (`FR-022`)

Every audit entry written by `lanlock-server` or `lanlock-beacon` carries:
- A strictly monotonic sequence number (`seq = 1, 2, 3, ...`)
- `prev_hash_hex` chaining the previous entry's SHA-256 digest (`00..00` at genesis)
- `entry_hash_hex` (SHA-256 over the canonical event body)
- `node_signature_hex` (Ed25519 signature over `lanlock-audit-v1 || entry_hash` by the issuing node's identity key)

### Export and Verify Offline

```bash
curl -sS -H "Authorization: Bearer $AUDIT_READ_TOKEN" \
  https://lanlock-server.lan:8443/v1/admin/audit/export \
  -o server-audit-export.json

lanlock audit-verify \
  --input server-audit-export.json \
  --node-pk-hex "$PINNED_SERVER_ED25519_PK_HEX"
```

- Exit code `0`: 100% of entries verified (contiguous sequence, intact SHA-256 chain, valid Ed25519 signatures).
- Non-zero exit: Reports the exact first sequence number where tampering, entry deletion/gap, reordering, or a mismatched signing key occurred.
