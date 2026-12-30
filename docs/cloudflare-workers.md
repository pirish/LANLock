# Cloudflare Workers Deployment Guide (Off-Site Beacon & Watchdog)

LAN Lock supports deploying the **Off-Site Beacon** (`workers/beacon`) and the **Verification Watchdog** (`workers/watchdog`) as two **separate, independently deployable Cloudflare Workers** backed by **SQLite-enabled Durable Objects** (`new_sqlite_classes`) and compiled Rust WebAssembly (`lanlock-workers-wasm`).

Both Workers speak 100% unmodified LAN Lock wire protocols:
- Unmodified early-boot clients (`dracut`, `initramfs-tools`, `mkinitcpio`, `lanlock-client`, Clevis, `systemd-cryptsetup`) unlock seamlessly against a Cloudflare Workers Beacon.
- Unmodified local LAN Lock servers (`lanlock-server`, Raspberry Pi Zero, Linux hosts) verify and heartbeat seamlessly against a Cloudflare Workers Watchdog.
- Unmodified `lanlock` and `lanlock-watchdog` CLIs manage both Workers remotely over HTTPS.

> **Scope Boundary**: The local **LAN Lock Server** (`lanlock-server`, raw TCP `:7443`), early-boot clients, and local CLI/TUI tools remain on-premises (Raspberry Pi Zero, Linux server, or ESP32 companion) and are intentionally **not** deployed on Cloudflare Workers.

---

## Architecture

```text
  ┌──────────────────────────┐        HTTPS (WSS/POST)                  ┌───────────────────────────────────┐
  │ Early-Boot Linux Client  │ ───────────────────────────────────────► │ Cloudflare Worker: lanlock-beacon │
  │ (Unmodified v1 client)   │   CF-Connecting-IP + request.cf.asn      │  └─ LanLockBeaconDO (SQLite DO)   │
  └──────────────────────────┘                                          │     + lanlock_workers_wasm.wasm   │
                                                                        └───────────────────────────────────┘
                                                                                         ▲
                                                                   Dead-Man Lockdown     │ (HTTPS Beacon Target)
                                                                                         │
  ┌──────────────────────────┐        HTTPS Ed25519 Check-In            ┌───────────────────────────────────┐
  │ Local LAN Lock Server    │ ───────────────────────────────────────► │ Cloudflare Worker: lanlock-watchdog│
  │ (Pi Zero / Linux host)   │   CF-Connecting-IP + request.cf.asn      │  └─ LanLockWatchdogDO (SQLite DO) │
  └──────────────────────────┘                                          │     + DO Alarms + HTTPS Retries   │
                                                                        └───────────────────────────────────┘
```

### Key Design Properties
- **Separate Blast-Radius Boundaries**: `workers/beacon` and `workers/watchdog` have separate `wrangler.toml` manifests, separate Durable Object namespaces (`LANLOCK_BEACON` vs. `LANLOCK_WATCHDOG`), and independent encrypted secrets.
- **Strong Consistency (`new_sqlite_classes`)**: All security-critical state (encrypted remote shares, single-use challenges, lockout strikes, panic/dead-man latches, SHA-256-hashed scoped tokens, silence deadlines, retry queues, and hash-chained Ed25519-signed audits) lives inside single-writer SQLite-backed Durable Objects—never eventually-consistent Workers KV.
- **Zero External WASM Toolchains**: `workers/scripts/build-workers.sh` compiles `crates/lanlock-workers-wasm` directly via `cargo build --target wasm32-unknown-unknown --release` (`~925 KiB` raw / `~320 KiB` gzipped) with no `worker-build` or `wasm-bindgen-cli` required.
- **Live Edge IP & ASN Attestation**: Cloudflare's trusted `CF-Connecting-IP` header and `request.cf.asn` metadata supply real-time IP/ASN observations directly into signed `SignedBeaconContextReceipt` and Watchdog CIDR/ASN allowlist checks (no local GeoIP/ASN database needed).

---

## Security Considerations & Blast-Radius Warning

> [!WARNING]
> **Avoid Single-Account Single-Point-of-Failure**: Deploying *both* your only Off-Site Beacon and your Verification Watchdog inside the same Cloudflare account means an account compromise, billing suspension, or Cloudflare outage affects both simultaneously.
>
> **Recommended Production Topologies**:
> 1. **Multi-Provider `M`-of-`N` Beacon Quorum** (e.g., `2-of-3` or `1-of-2`): Combine a Cloudflare Workers Beacon with an independent VPS or Kubernetes `lanlock-beacon` so no single cloud provider can block unlocks or unilaterally reconstruct keys.
> 2. **Separate Accounts / Providers for Beacon vs. Watchdog**: Host the Watchdog in a separate Cloudflare account or on a separate off-site VPS/Kubernetes cluster from your primary Beacon.
> 3. **Custom Domains with Strict TLS**: Bind both Workers to dedicated custom subdomains (e.g., `beacon.example.com`, `watchdog.example.com`) with Cloudflare TLS 1.3 enabled.

### Protocol & Platform Differences (`DnsRfc2136` Exclusion)
Because Cloudflare Workers do not expose raw outbound UDP/TCP port 53 sockets, **`DnsRfc2136` dead-man targets are unsupported on Workers Watchdog** and are explicitly rejected with `HTTP 400` (`{"error": "unsupported_target_kind"}`).

Supported Workers Watchdog actuators:
- **`DnsCloudflare`**: Cloudflare DNS v4 HTTPS API (`PUT` + `GET` read-back verification).
- **`DnsWebhook`**: Custom HTTPS DNS-TXT webhook (`PUT` + optional `GET` read-back verification).
- **`HttpsBeacon`**: LAN Lock Off-Site Beacon `/v1/admin/deadman/set` + `/v1/admin/deadman/status` read-back verification (works against both native `lanlock-beacon` and Cloudflare Workers Beacon).
- **`HttpsWebhook`**: Generic HTTPS lockdown webhook with optional read-back verification.
- **Alerts**: All four alert webhook formats (`generic_json`, `ntfy`, `gotify`, `slack_discord`).

If you require RFC 2136 TSIG DNS updates against a self-hosted BIND/Knot/PowerDNS server, deploy the native `lanlock-watchdog` binary, Docker image, or Helm chart instead.

---

## Plan Compatibility & Sizing (Free vs. Paid)

Both Workers use `new_sqlite_classes` Durable Objects, which are supported on **both Cloudflare Workers Free and Paid plans**:

| Resource | Typical LAN Lock Usage (1–20 hosts) | Workers Free Plan | Workers Paid Plan |
| :--- | :--- | :--- | :--- |
| WASM Bundle Size | `~925 KiB` raw (`~320 KiB` gzipped) | `3 MiB` compressed limit | `10 MiB` compressed limit |
| Daily Requests | `< 10,000 / day` (check-ins + boots) | `100,000 / day` | Included + metered |
| SQLite DO Storage | `< 5 MiB` (audit window capped by `AUDIT_MAX_ENTRIES`) | Included SQLite DO quota | Included + metered |
| CPU Time per Request | `< 5 ms` (Ed25519 + X25519 + ChaCha20) | `10 ms` CPU limit | Up to `30 s` CPU limit |

> **Tip**: Keep `AUDIT_MAX_ENTRIES` bounded (default `2000`) and periodically archive signed audits via `GET /v1/admin/audit/export` verified offline with `lanlock audit-verify`.

---

## Prerequisites

- Rust `1.86+` with `wasm32-unknown-unknown` target (`rustup target add wasm32-unknown-unknown`) — or download the pre-compiled `lanlock-cloudflare-workers-vX.Y.Z.tar.gz` bundle from GitHub Releases.
- Node.js `20+` and Wrangler v4 (`npm install` inside each worker directory or `npx wrangler`).
- A Cloudflare account authenticated via `npx wrangler login` (or `CLOUDFLARE_API_TOKEN`).

---

## Step 1: Build (or Unpack Release Bundle)

From a source checkout:

```bash
rustup target add wasm32-unknown-unknown
./workers/scripts/build-workers.sh
```

This compiles `crates/lanlock-workers-wasm` for `wasm32-unknown-unknown --release` and stages `lanlock_workers_wasm.wasm` into both `workers/beacon/src/` and `workers/watchdog/src/`.

Alternatively, download and extract `lanlock-cloudflare-workers-vX.Y.Z.tar.gz` from [GitHub Releases](https://github.com/pirish/LANLock/releases) — the release tarball already includes pre-compiled `.wasm` binaries ready for immediate `wrangler deploy`.

---

## Step 2: Deploy the Off-Site Beacon Worker (`workers/beacon`)

Generate three independent 32-byte random hex secrets locally (store offline in your password manager — **never** commit secrets to `wrangler.toml`):

```bash
openssl rand -hex 32   # LANLOCK_BEACON_KEY_HEX (Ed25519 private signing key)
openssl rand -hex 32   # LANLOCK_BEACON_STORAGE_KEY_HEX (ChaCha20-Poly1305 share encryption key)
openssl rand -hex 32   # LANLOCK_BEACON_ADMIN_TOKEN (Master admin bearer token)
```

Provision secrets and deploy:

```bash
cd workers/beacon
npm install
npx wrangler secret put LANLOCK_BEACON_KEY_HEX
npx wrangler secret put LANLOCK_BEACON_STORAGE_KEY_HEX
npx wrangler secret put LANLOCK_BEACON_ADMIN_TOKEN
npx wrangler deploy
```

Verify probes and fetch the Beacon's public Ed25519 key (needed for client enrollment):

```bash
BEACON_URL="https://lanlock-beacon.<your-subdomain>.workers.dev"
curl -fsS "${BEACON_URL}/livez"
curl -fsS "${BEACON_URL}/readyz"
curl -fsS -H "Authorization: Bearer ${LANLOCK_BEACON_ADMIN_TOKEN}" \
  "${BEACON_URL}/v1/admin/identity"
```

### Minting Least-Privilege Scoped Tokens (`POST /v1/admin/tokens`)

Instead of giving your Watchdog or enrollment scripts the master admin token, mint durable SHA-256-hashed scoped tokens (`enroll`, `deadman`, `rotate`, `revoke`):

```bash
# 1. Mint a dedicated `deadman` token for the Watchdog (unlimited uses, 365-day TTL)
curl -fsS -X POST "${BEACON_URL}/v1/admin/tokens" \
  -H "Authorization: Bearer ${LANLOCK_BEACON_ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"scope":"deadman","ttl_secs":31536000,"max_uses":0,"label":"watchdog-deadman"}'

# 2. Mint a single-use `enroll` token (expires in 15 minutes)
curl -fsS -X POST "${BEACON_URL}/v1/admin/tokens" \
  -H "Authorization: Bearer ${LANLOCK_BEACON_ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"scope":"enroll","ttl_secs":900,"max_uses":1,"label":"enroll-host-01"}'

# 3. List active tokens (never returns plaintext tokens) or revoke by token_id
curl -fsS -H "Authorization: Bearer ${LANLOCK_BEACON_ADMIN_TOKEN}" "${BEACON_URL}/v1/admin/tokens"
curl -fsS -X DELETE -H "Authorization: Bearer ${LANLOCK_BEACON_ADMIN_TOKEN}" \
  "${BEACON_URL}/v1/admin/tokens/<token-uuid>"
```

---

## Step 3: Deploy the Verification Watchdog Worker (`workers/watchdog`)

Generate independent secrets for the Watchdog (never reuse Beacon secrets):

```bash
openssl rand -hex 32   # LANLOCK_WATCHDOG_KEY_HEX (Ed25519 private signing key)
openssl rand -hex 32   # LANLOCK_WATCHDOG_STORAGE_KEY_HEX (ChaCha20-Poly1305 target/alert secret key)
openssl rand -hex 32   # LANLOCK_WATCHDOG_ADMIN_TOKEN (Watchdog remote admin bearer token)
```

Provision secrets and deploy:

```bash
cd workers/watchdog
npm install
npx wrangler secret put LANLOCK_WATCHDOG_KEY_HEX
npx wrangler secret put LANLOCK_WATCHDOG_STORAGE_KEY_HEX
npx wrangler secret put LANLOCK_WATCHDOG_ADMIN_TOKEN
npx wrangler deploy
```

### Remote Provisioning with `lanlock-watchdog` CLI

Because Workers have no local SQLite filesystem, provision monitored servers, dead-man targets, alert webhooks, maintenance windows, and resets remotely using `lanlock-watchdog --remote-url`:

```bash
export WD_URL="https://lanlock-watchdog.<your-subdomain>.workers.dev"
export WD_ADMIN_TOKEN="<your-watchdog-admin-token>"
export CF_DNS_TOKEN="<your-cloudflare-dns-edit-token>"
export BEACON_DEADMAN_TOKEN="<scoped-deadman-token-from-step-2>"

# 1. Inspect Watchdog status & get watchdog_ed25519_pk_hex for lanlock-server pairing
lanlock-watchdog status --remote-url "$WD_URL" --admin-token-env WD_ADMIN_TOKEN

# 2. Pair your on-prem LAN Lock Server (4-hour silence timeout, 75% warning alert)
lanlock-watchdog server add \
  --remote-url "$WD_URL" --admin-token-env WD_ADMIN_TOKEN \
  --server-id home-pi-zero \
  --server-pk-hex "<64-hex-server-ed25519-pk>" \
  --silence-timeout-secs 14400 \
  --warning-pct 75 \
  --allowed-asn 7922

# 3. Add a Cloudflare DNS-TXT dead-man target (with automatic read-back verification)
lanlock-watchdog target add-cloudflare \
  --remote-url "$WD_URL" --admin-token-env WD_ADMIN_TOKEN \
  --server-id home-pi-zero \
  --name cf-canary-txt \
  --zone-id "<cf-zone-id>" \
  --record-id "<cf-txt-record-id>" \
  --record-name "_lanlock.example.com" \
  --canary-id "home-canary-1" \
  --api-token-env CF_DNS_TOKEN

# 4. Add your Off-Site Beacon as a second independent HTTPS dead-man target
lanlock-watchdog target add-beacon \
  --remote-url "$WD_URL" --admin-token-env WD_ADMIN_TOKEN \
  --server-id home-pi-zero \
  --name cf-beacon-lockdown \
  --admin-base-url "$BEACON_URL" \
  --token-env BEACON_DEADMAN_TOKEN

# 5. Add a pre-trip warning & delivery-failure alert webhook (ntfy, Gotify, Slack/Discord, or JSON)
lanlock-watchdog alert add \
  --remote-url "$WD_URL" --admin-token-env WD_ADMIN_TOKEN \
  --name ops-ntfy \
  --format ntfy \
  --url "https://ntfy.sh/my-private-lanlock-topic"

# 6. Schedule maintenance before planned ISP/server downtime, or reset after a latched trip
lanlock-watchdog maintenance start \
  --remote-url "$WD_URL" --admin-token-env WD_ADMIN_TOKEN \
  --server-id home-pi-zero --duration-secs 3600 --reason "router firmware upgrade"

lanlock-watchdog reset \
  --remote-url "$WD_URL" --admin-token-env WD_ADMIN_TOKEN \
  --server-id home-pi-zero --reason "premises verified physically secure"
```

---

## Step 4: Opt-In Prometheus `/metrics` Monitoring

Because Cloudflare Workers expose a single public HTTPS route per Worker, `/metrics` follows strict fail-closed semantics:

- **Default (`METRICS_ENABLED = "false"`)**: `GET /metrics` returns `404 Not Found`.
- **Misconfigured (`METRICS_ENABLED = "true"` without `LANLOCK_METRICS_TOKEN`)**: `GET /metrics` fails closed with `503 Service Unavailable` (`metrics_token_required`). Unauthenticated `/metrics` is **never** permitted on Cloudflare Workers.
- **Enabled with `LANLOCK_METRICS_TOKEN`**: Requires `Authorization: Bearer <token>` (constant-time verified; returns `401 Unauthorized` + `WWW-Authenticate: Bearer` on failure and increments `*_admin_auth_failures_total{surface="metrics"}`).

Enable scraping:

```bash
# In workers/beacon/wrangler.toml (or workers/watchdog/wrangler.toml):
#   METRICS_ENABLED = "true"
npx wrangler secret put LANLOCK_METRICS_TOKEN
npx wrangler deploy
```

Example Prometheus `scrape_configs`:

```yaml
scrape_configs:
  - job_name: lanlock-cf-beacon
    scheme: https
    metrics_path: /metrics
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/secrets/cf-beacon-metrics.token
    static_configs:
      - targets: ["beacon.example.com"]

  - job_name: lanlock-cf-watchdog
    scheme: https
    metrics_path: /metrics
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/secrets/cf-watchdog-metrics.token
    static_configs:
      - targets: ["watchdog.example.com"]
```

All emitted metric names, labels, and starter Prometheus alerting rules match the [Prometheus Metrics & Service Monitoring Guide](./monitoring-prometheus.md) (`deploy/monitoring/lanlock-alerts.yml`).

---

## Local Verification (Wrangler / Miniflare)

Test both Workers locally with real SQLite Durable Objects and zero Cloudflare account login:

```bash
./workers/scripts/build-workers.sh
node workers/scripts/smoke-test-workers.mjs
```
