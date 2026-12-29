# Prometheus Metrics & Service Monitoring Guide

All three long-running LAN Lock services—**LAN Lock Server** (`lanlock-server`), **Off-Site Beacon** (`lanlock-beacon`), and **Verification Watchdog** (`lanlock-watchdog`)—expose standardized **Prometheus / OpenMetrics text format 0.0.4** telemetry and lightweight **`/livez` + `/readyz`** health probes.

> [!IMPORTANT]
> **Secure by Default**: Prometheus `/metrics` listeners are **disabled by default** on every service so upgrading never opens an unexpected port. Always bind `--metrics-bind` to loopback, a management VLAN, or an isolated cluster-internal port—and always enable **TLS + Bearer token authentication** whenever scraping off-site Beacon or Watchdog instances across untrusted networks.

---

## Architecture & Security Guarantees

1. **Dedicated Opt-In Monitoring Listener**: `/metrics` is served **exclusively** on `--metrics-bind <ip:port>` (never on `:7443` client unlock, Web UI, public Ingress, or primary Beacon/Watchdog routes). Disabling the Management Web UI does not affect monitoring.
2. **Optional Constant-Time Bearer Auth & Native TLS**: Pass `--metrics-auth-token-env <ENV_VAR>` (never an inline CLI argument, preventing `/proc/<pid>/cmdline` leaks) and `--metrics-tls-cert` + `--metrics-tls-key` for native rustls HTTPS termination.
3. **Unauthenticated `/livez` & `/readyz` Probes**: Lightweight JSON probes exposing zero secrets or telemetry (`{"status":"alive|ready|not_ready","service":"...","version":"...","uptime_seconds":...}`):
   - Always mounted on `lanlock-beacon` (`:8443`), `lanlock-watchdog` (`:8553`), and `lanlock-server` Web UI (`--webui-bind`) / Admin API (`--admin-bind`).
   - Mirrored unauthenticated on `--metrics-bind` when enabled (even when `/metrics` requires a Bearer token, so Kubernetes kubelets probe cleanly).
   - For headless `lanlock-server` deployments with both Web UI and metrics disabled, `--health-bind <ip:port>` exposes `/livez` and `/readyz` while keeping `:7443` raw binary TCP untouched.
4. **Zero Secret Leakage & Pi Zero Cardinality Bounds**: Metric names, labels, and probes never include keys, shares, passphrases, tokens, session nonces, or hardware serials. Labels use strictly bounded enumerations so a 10,000-ID probe flood causes zero unbounded memory growth on 512 MB RAM Raspberry Pi Zero hardware.
5. **Immediate Post-Restart Accuracy**: Persisted state gauges (enrolled client counts, active panic flags, Beacon dead-man state, Watchdog latched `TRIPPED` state and remaining countdown) are read live from storage/trackers on scrape—accurate on the very first scrape after any restart or power cut.
6. **Non-Blocking Scrapes**: Off-site Beacon reachability and latency metrics on `lanlock-server` are served strictly from a background-refreshed cache (`--metrics-beacon-probe-secs`, default `60s`), never performing outbound network I/O inside `/metrics`.

---

## CLI Configuration

### Recommended Dedicated Ports

| Service | Recommended `--metrics-bind` | Notes |
| :--- | :--- | :--- |
| `lanlock-server` | `127.0.0.1:9108` (or mgmt VLAN IP) | Supports optional `--metrics-per-client-labels` & `--health-bind` |
| `lanlock-beacon` | `127.0.0.1:9109` (or TLS+Bearer on VPS) | Always pair with TLS + Bearer token if scraped remotely |
| `lanlock-watchdog` | `127.0.0.1:9110` (or TLS+Bearer on VPS) | Always pair with TLS + Bearer token if scraped remotely |

### Bare-Metal / Raspberry Pi Zero Example (`lanlock-server`)

```bash
export LANLOCK_METRICS_TOKEN="$(openssl rand -hex 32)"

lanlock-server run \
  --data-dir /var/lib/lanlock-server \
  --bind 0.0.0.0:7443 \
  --webui-bind 192.168.10.5:8443 \
  --metrics-bind 192.168.10.5:9108 \
  --metrics-auth-token-env LANLOCK_METRICS_TOKEN \
  --metrics-tls-cert /var/lib/lanlock-server/tls.crt \
  --metrics-tls-key /var/lib/lanlock-server/tls.key
```

To also emit per-enrolled-client unlock counters and status gauges (bucketing any unrecognized/unregistered caller strictly as `client_id="unknown"`):

```bash
lanlock-server run ... --metrics-bind 127.0.0.1:9108 --metrics-per-client-labels
```

### Off-Site Beacon & Verification Watchdog Examples

```bash
# Off-Site Beacon
export LANLOCK_METRICS_TOKEN="$(openssl rand -hex 32)"
lanlock-beacon \
  --bind 0.0.0.0:8443 \
  --metrics-bind 0.0.0.0:9109 \
  --metrics-auth-token-env LANLOCK_METRICS_TOKEN \
  --metrics-tls-cert /etc/lanlock-beacon/metrics.crt \
  --metrics-tls-key /etc/lanlock-beacon/metrics.key

# Verification Watchdog
export LANLOCK_METRICS_TOKEN="$(openssl rand -hex 32)"
lanlock-watchdog run \
  --data-dir /var/lib/lanlock-watchdog \
  --bind 0.0.0.0:8553 \
  --metrics-bind 0.0.0.0:9110 \
  --metrics-auth-token-env LANLOCK_METRICS_TOKEN \
  --metrics-tls-cert /etc/lanlock-watchdog/metrics.crt \
  --metrics-tls-key /etc/lanlock-watchdog/metrics.key
```

---

## Kubernetes Helm Integration

All three charts (`charts/lanlock-server`, `charts/lanlock-beacon`, `charts/lanlock-watchdog`) include a uniform opt-in `metrics` values block (disabled by default so plain clusters without Prometheus Operator CRDs install with zero errors):

```bash
# Enable dedicated metrics Service + Prometheus Operator ServiceMonitor & PrometheusRule
kubectl -n lanlock create secret generic lanlock-metrics-auth \
  --from-literal=token="$(openssl rand -hex 32)"

helm upgrade --install lanlock-server oci://ghcr.io/pirish/charts/lanlock-server \
  --namespace lanlock \
  --set metrics.enabled=true \
  --set metrics.authTokenSecretName=lanlock-metrics-auth \
  --set metrics.serviceMonitor.enabled=true \
  --set metrics.prometheusRule.enabled=true
```

For vanilla Prometheus using pod scrape annotations instead of Prometheus Operator CRDs:

```bash
helm upgrade --install lanlock-server oci://ghcr.io/pirish/charts/lanlock-server \
  --namespace lanlock \
  --set metrics.enabled=true \
  --set metrics.annotations.enabled=true
```

The metrics port is exposed only via a dedicated internal ClusterIP `<release>-metrics` Service and is never exposed through any `Ingress` template.

---

## Metric Catalog

### Common Metrics (All Three Services)

| Metric | Type | Labels | Description |
| :--- | :--- | :--- | :--- |
| `lanlock_build_info` | `gauge` | `service`, `version` | Build & version metadata (always `1`). |
| `lanlock_process_start_time_seconds` | `gauge` | — | Process start Unix epoch timestamp in seconds. |

### LAN Lock Server (`lanlock-server`)

| Metric | Type | Labels | Description |
| :--- | :--- | :--- | :--- |
| `lanlock_server_unlock_requests_total` | `counter` | `verdict` (`allow`, `soft_fail`, `lockout`, `duress`, `error`) | Total unlock evaluations by verdict. |
| `lanlock_server_unlock_duration_seconds` | `histogram` | `verdict` | Unlock evaluation latency histogram (11 buckets `0.005s`–`10s` + `+Inf`). |
| `lanlock_server_signal_mismatches_total` | `counter` | `signal_class` (`hardware_identity`, `lan_topology`, `subnet`, `ntp_time`, `external_network`, `beacon_canary`, `watchdog`, `other`) | Attestation signal mismatches by bounded signal class. |
| `lanlock_server_duress_directives_total` | `counter` | `action` (`lockout_notice`, `wipe_autounlock_slot`, `wipe_all_slots`) | Signed duress directives issued by server. |
| `lanlock_server_clients` | `gauge` | `status` (`active`, `locked_out`, `duress_armed`, `revoked`) | Enrolled client counts by lifecycle status (live from store). |
| `lanlock_server_panic_active` | `gauge` | `scope` (`global`, `client_group`) | Active panic indicator (`1` = active, `0` = inactive). |
| `lanlock_server_beacon_reachable` | `gauge` | `beacon_id` | Cached off-site beacon reachability (`1` = reachable, `0` = unreachable). |
| `lanlock_server_beacon_probe_latency_seconds` | `gauge` | `beacon_id` | Cached probe latency in seconds (omitted when unreachable/timeout). |
| `lanlock_server_watchdog_paired` | `gauge` | — | Whether server is paired with a Watchdog (`1`/`0`). |
| `lanlock_server_watchdog_state` | `gauge` | `state` (`armed`, `warning`, `maintenance`, `tripped`, `unknown`) | Last reported Watchdog state (one-hot gauge). |
| `lanlock_server_watchdog_remaining_seconds` | `gauge` | — | Last reported remaining Watchdog silence countdown seconds. |
| `lanlock_server_backup_operations_total` | `counter` | `operation` (`export`, `verify`, `restore`), `result` (`success`, `error`) | Encrypted `.llbak` backup operation counts. |
| `lanlock_server_admin_auth_failures_total` | `counter` | `surface` (`webui`, `admin_api`, `metrics`) | Rejected authentication attempts per management/metrics surface. |
| `lanlock_server_client_unlock_requests_total` *(opt-in)* | `counter` | `client_id` (enrolled UUID or `unknown`), `verdict` | Emitted only with `--metrics-per-client-labels`. |
| `lanlock_server_client_status` *(opt-in)* | `gauge` | `client_id` (enrolled UUID), `status` | Emitted only with `--metrics-per-client-labels` (one-hot gauge). |

### Off-Site Beacon (`lanlock-beacon`)

| Metric | Type | Labels | Description |
| :--- | :--- | :--- | :--- |
| `lanlock_beacon_share_requests_total` | `counter` | `outcome` (`granted`, `denied_panic`, `denied_deadman`, `denied_unauthorized`, `replay_rejected`, `rate_limited`, `error`) | Off-site share-release requests by outcome. |
| `lanlock_beacon_share_request_duration_seconds` | `histogram` | `outcome` | Share-release processing latency histogram. |
| `lanlock_beacon_panic_active` | `gauge` | `scope` (`global`, `client_group`) | Active panic indicator (`1`/`0`, live from store). |
| `lanlock_beacon_deadman_lockdown_active` | `gauge` | — | Active dead-man lockdown indicator (`1`/`0`, live from store). |
| `lanlock_beacon_duress_directives_total` | `counter` | `action` | Signed duress directives emitted by beacon. |
| `lanlock_beacon_admin_auth_failures_total` | `counter` | `surface` (`admin_api`, `metrics`) | Rejected beacon admin or metrics auth attempts. |

### Verification Watchdog (`lanlock-watchdog`)

| Metric | Type | Labels | Description |
| :--- | :--- | :--- | :--- |
| `lanlock_watchdog_state` | `gauge` | `server_id`, `state` (`armed`, `warning`, `maintenance`, `tripped`) | Current state machine status per monitored server (one-hot). |
| `lanlock_watchdog_silence_remaining_seconds` | `gauge` | `server_id` | Live monotonic remaining silence countdown seconds. |
| `lanlock_watchdog_last_checkin_age_seconds` | `gauge` | `server_id` | Elapsed seconds since last verified check-in. |
| `lanlock_watchdog_maintenance_active` | `gauge` | `server_id` | Active authenticated maintenance snooze indicator (`1`/`0`). |
| `lanlock_watchdog_maintenance_remaining_seconds` | `gauge` | `server_id` | Remaining seconds in active maintenance window. |
| `lanlock_watchdog_checkins_total` | `counter` | `outcome` (`accepted`, `rejected_auth`, `rejected_replay`, `rejected_source`, `rejected_while_tripped`, `rate_limited`, `error`) | Server check-in totals by outcome. |
| `lanlock_watchdog_target_delivery_status` | `gauge` | `server_id`, `target_id`, `kind` (`dns_txt`, `https_beacon`, `https_webhook`), `status` (`pending`, `confirmed`, `failed`) | Dead-man target delivery status (one-hot). |
| `lanlock_watchdog_target_delivery_attempts_total` | `counter` | `kind`, `result` (`success`, `error`) | Dead-man target update attempt counts. |
| `lanlock_watchdog_target_pending_retries` | `gauge` | `server_id`, `target_id`, `kind` | Whether target has pending retry delivery (`1`/`0`). |
| `lanlock_watchdog_alerts_total` | `counter` | `kind` (`pre_trip_warning`, `delivery_failure`), `result` (`success`, `error`) | Pre-trip and delivery-failure alert webhook counts. |
| `lanlock_watchdog_admin_auth_failures_total` | `counter` | `surface` (`admin_api`, `metrics`) | Rejected Watchdog remote admin or metrics auth attempts. |

---

## Starter Alerting Rules & Scrape Config

- **Starter Prometheus Alerting Rules**: [`deploy/monitoring/lanlock-alerts.yml`](../deploy/monitoring/lanlock-alerts.yml)
- **Reference Prometheus Scrape Config**: [`deploy/monitoring/prometheus-scrape-example.yml`](../deploy/monitoring/prometheus-scrape-example.yml)

> [!NOTE]
> The optional ESP32/MicroPython companion (`esp32/`) and ephemeral early-boot clients (`lanlock-client`) do not host a Prometheus scrape server due to microcontroller/initramfs constraints. Monitor ESP32 health via standard network probes and observe client unlock activity centrally on `lanlock-server` and `lanlock-beacon`.
