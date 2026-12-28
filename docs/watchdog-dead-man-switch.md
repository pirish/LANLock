# Lock-Server Verification Watchdog & Automated Dead-Man Switch

This guide covers deploying, pairing, configuring, operating, and recovering the standalone **`lanlock-watchdog`** service (`FR-036`–`FR-045`).

---

## 1. Threat Model & Off-Site Hosting Guidance

> **IMPORTANT — Host Off-Site**: Deploy `lanlock-watchdog` **outside your physical premises** (for example, on an independent VPS, secondary home/office site, or cloud VM). If the Watchdog is co-located on the same physical LAN as your LAN Lock server, seizing the premises disables the Watchdog too, defeating automated silence detection.

Key security invariants:
- **Zero LUKS Secrets**: The Watchdog never holds any LUKS key or split share.
- **Independent Admin Credential**: Watchdog maintenance and trip resets require an independent Argon2id-hashed Watchdog admin token (or root shell on the Watchdog host), completely separate from any paired LAN Lock server's Ed25519 key. Seizing the LAN Lock server never grants reset or snooze capability.
- **Non-Destructive Default Lockdown (Constitution Principle 3)**: Silence-timeout trips default strictly to non-destructive `LOCKED_DOWN` (`DeadManState::Lockdown` on off-site beacons + signed `state=lockdown` DNS-TXT canaries), forcing local console passphrase fallback with **zero LUKS keyslot destruction**. Destructive escalation requires explicit opt-in on the Watchdog server record, target record, AND client policy.
- **Monotonic Crash-Safe Latch**: Countdown tracking uses monotonic elapsed time with conservative SQLite WAL checkpoints. Once `TRIPPED`, lockdown survives Watchdog reboots and never clears on late automated server queries.

---

## 2. Initializing & Running the Standalone Watchdog

```bash
# 1. Initialize unique Ed25519 identity, 0600 storage.key, SQLite WAL DB, and independent admin token
sudo lanlock-watchdog init \
  --data-dir /var/lib/lanlock-watchdog \
  --watchdog-id watchdog-vps-1
# Record the Watchdog Ed25519 Public Key and store the Independent Admin Token offline!

# 2. Pair your LAN Lock Server (use the server's 64-hex Ed25519 PK from `lanlock-server init`)
sudo lanlock-watchdog server add \
  --data-dir /var/lib/lanlock-watchdog \
  --server-id lanlock-server-1 \
  --server-pk-hex <64-hex-server-ed25519-pk> \
  --silence-timeout-secs 3600 \
  --warning-pct 75 \
  --allowed-cidr 203.0.113.0/24

# 3. Install hardened systemd service (recommended with TLS cert/key)
sudo cp deploy/watchdog/lanlock-watchdog.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now lanlock-watchdog.service
```

### Recommended Timeout & Heartbeat Sizing

| Deployment | Watchdog Silence Timeout | Pre-Trip Warning (`warning-pct`) | Server Heartbeat Interval |
|------------|--------------------------|----------------------------------|---------------------------|
| High-security office | `1800s` (30 min) | `75%` (alerts at 22.5 min) | `120s` (2 min) |
| Typical homelab (residential ISP) | `3600s`–`14400s` (1–4 hr) | `75%` | `300s` (5 min) |
| Extended outage tolerance | `86400s` (24 hr) | `75%` (alerts at 18 hr) | `600s` (10 min) |

Production enforces a **60-second minimum silence floor** (only overridable in automated tests via `init --test-mode`).

---

## 3. Configuring DNS & HTTPS Dead-Man Switch Targets

Each configured target runs independently with persistent exponential-backoff retry-until-confirmed and read-back verification (`FR-040`). All DNS-TXT targets publish canonical Ed25519-signed `LANLOCK_CANARY_V1` records (`v=1;id=...;state=ok|lockdown;epoch=...;sig=...`).

### DNS Target 1: Cloudflare DNS API
```bash
export CF_API_TOKEN="<cloudflare-zone-dns-edit-token>"
sudo -E lanlock-watchdog target add-cloudflare \
  --data-dir /var/lib/lanlock-watchdog \
  --server-id lanlock-server-1 \
  --name cloudflare-canary \
  --zone-id <zone-id> \
  --record-id <record-id> \
  --record-name _lanlock.example.com \
  --canary-id home-canary \
  --api-token-env CF_API_TOKEN
```

### DNS Target 2: Generic Authenticated HTTPS DNS Webhook
```bash
export DNS_HOOK_TOKEN="<bearer-token>"
sudo -E lanlock-watchdog target add-dns-webhook \
  --data-dir /var/lib/lanlock-watchdog \
  --server-id lanlock-server-1 \
  --name dns-bridge \
  --endpoint-url https://dns-bridge.example.com/update \
  --verify-url https://dns-bridge.example.com/txt \
  --record-name _lanlock.example.com \
  --canary-id home-canary \
  --token-env DNS_HOOK_TOKEN
```

### DNS Target 3: RFC 2136 Dynamic DNS (HMAC-SHA256 TSIG)
```bash
export TSIG_SECRET_B64="<base64-shared-secret>"
sudo -E lanlock-watchdog target add-rfc2136 \
  --data-dir /var/lib/lanlock-watchdog \
  --server-id lanlock-server-1 \
  --name bind9-tsig \
  --server-addr 198.51.100.10:53 \
  --zone example.com. \
  --record-name _lanlock.example.com. \
  --canary-id home-canary \
  --tsig-key-name lanlock-tsig.example.com. \
  --tsig-secret-b64-env TSIG_SECRET_B64
```

### HTTPS Target 1: LAN Lock Off-Site Beacon Lockdown
```bash
export BEACON_DEADMAN_TOKEN="<reusable-deadman-admin-token>"
sudo -E lanlock-watchdog target add-beacon \
  --data-dir /var/lib/lanlock-watchdog \
  --server-id lanlock-server-1 \
  --name primary-beacon \
  --admin-base-url https://beacon.example.net:9443 \
  --token-env BEACON_DEADMAN_TOKEN
```

### HTTPS Target 2: Generic Authenticated Lockdown Webhook
```bash
export HOOK_TOKEN="<bearer-token>"
sudo -E lanlock-watchdog target add-https-webhook \
  --data-dir /var/lib/lanlock-watchdog \
  --server-id lanlock-server-1 \
  --name custom-lockdown-hook \
  --endpoint-url https://automation.example.net/lanlock/lockdown \
  --token-env HOOK_TOKEN
```

---

## 4. Pre-Trip Warning & Delivery-Failure Alert Webhooks

Add one or more HTTPS alert webhooks (`generic-json`, `ntfy`, `gotify`, or `slack-discord`):

```bash
export NTFY_TOKEN="<optional-bearer-token>"
sudo -E lanlock-watchdog alert add \
  --data-dir /var/lib/lanlock-watchdog \
  --name phone-ntfy \
  --url https://ntfy.example.com/lanlock-alerts \
  --format ntfy \
  --token-env NTFY_TOKEN
```

---

## 5. Pairing the LAN Lock Server & Monitoring Status

Configure pairing on the LAN Lock Server either via the authenticated HTTPS Web UI (**Settings → Verification Watchdog Pairing**) or runtime flags on `lanlock-server run`:

```bash
lanlock-server run \
  --data-dir /var/lib/lanlock-server \
  --bind 0.0.0.0:7443 \
  --webui-bind 192.168.10.50:8443 \
  --watchdog-url https://watchdog.example.net:8553 \
  --watchdog-pk-hex <64-hex-watchdog-ed25519-pk> \
  --watchdog-heartbeat-secs 300 \
  --watchdog-cached-grace-secs 0
```

- **Fail-Closed Default (`cached_grace_secs = 0`)**: If the Watchdog is unreachable during a client unlock attempt, the LAN Lock server fails closed (`SOFT_FAIL` → console passphrase fallback, zero LUKS destruction).
- **Optional Cached Grace (`cached_grace_secs > 0`)**: On high-jitter WAN links, operators may allow a brief cached grace for recent verified `ARMED_OK` responses; a received `LOCKED_DOWN` verdict immediately clears cached grace and can never be bypassed.
- **Web UI Dashboard**: Displays read-only Watchdog state (`ARMED`, `WARNING`, `MAINTENANCE`, `TRIPPED`), last verified timestamp, and remaining countdown margin — with zero reset or snooze controls.

---

## 6. Maintenance Snooze & Latched-Trip Recovery Runbook

### Planned Maintenance (Time-Bounded Snooze)
```bash
# Local on Watchdog VPS (or pass --remote-url https://... --admin-token-env WD_ADMIN_TOKEN):
sudo lanlock-watchdog maintenance start \
  --data-dir /var/lib/lanlock-watchdog \
  --server-id lanlock-server-1 \
  --duration-secs 7200 \
  --reason "ISP fiber cutover"

# Cancel early once work finishes (otherwise auto-rearms at expiry):
sudo lanlock-watchdog maintenance cancel \
  --data-dir /var/lib/lanlock-watchdog \
  --server-id lanlock-server-1
```

### Resetting After a Latched `TRIPPED` Lockdown
1. Physically verify the security of your premises and confirm your LAN Lock server was NOT compromised or relocated.
2. Inspect Watchdog status & target delivery state:
   ```bash
   sudo lanlock-watchdog status --data-dir /var/lib/lanlock-watchdog
   ```
3. Run authenticated reset (unlatches `TRIPPED` → `ARMED`, increments `canary_epoch`, reverts all DNS & HTTPS beacon targets to `ACTIVE`/`ArmedOk`, and logs a signed audit entry):
   ```bash
   sudo lanlock-watchdog reset \
     --data-dir /var/lib/lanlock-watchdog \
     --server-id lanlock-server-1 \
     --reason "verified-extended-power-outage-resolved"
   ```
4. Confirm normal check-ins resume on the LAN Lock Server Web UI Dashboard and run `sudo lanlock verify` on a client host.
