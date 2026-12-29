# Interface Contracts: Metrics Endpoints, Health Probes, CLI Flags & Helm Values

**Feature**: `008-prometheus-metrics-monitoring` | **Date**: 2026-12-28

## 1. HTTP/HTTPS Endpoint Contracts

### 1.1 `GET /metrics` (Dedicated Monitoring Listener Only)

- **Listener**: Dedicated `--metrics-bind <ip:port>` per service (disabled by default). Never served on public unlock, Web UI, or primary beacon/watchdog ports.
- **Recommended default ports (when operator enables metrics)**:
  - `lanlock-server`: `9108` (e.g., `127.0.0.1:9108`)
  - `lanlock-beacon`: `9109` (e.g., `127.0.0.1:9109`)
  - `lanlock-watchdog`: `9110` (e.g., `127.0.0.1:9110`)
- **Authentication (Optional)**:
  - When `--metrics-auth-token-env <VAR>` is set: requires `Authorization: Bearer <token>` matching the configured secret via constant-time comparison.
  - Failure response: `401 Unauthorized`, header `WWW-Authenticate: Bearer realm="lanlock-metrics"`, empty/minimal body (`unauthorized`), increments `*_admin_auth_failures_total{surface="metrics"}`.
- **Transport (Optional)**:
  - Plain HTTP when `--metrics-tls-cert`/`--metrics-tls-key` are omitted; native rustls HTTPS when both are provided.
- **Success Response**:
  - Status: `200 OK`
  - Header: `Content-Type: text/plain; version=0.0.4; charset=utf-8`
  - Header: `Cache-Control: no-store`
  - Body: Valid Prometheus text format 0.0.4 ending with a trailing newline.

### 1.2 `GET /livez` (Liveness Probe)

- **Listeners**:
  - Always mounted on `lanlock-beacon` primary listener, `lanlock-watchdog` primary listener, `lanlock-server` Web UI (`--webui-bind`) & Admin API (`--admin-bind`) & optional `--health-bind`.
  - Mirrored on each service's dedicated `--metrics-bind` listener when enabled.
- **Authentication**: Always unauthenticated (returns zero secrets or internal metrics).
- **Success Response**:
  - Status: `200 OK`
  - Header: `Content-Type: application/json`
  - Body: `{"status":"alive","service":"lanlock-server","version":"0.1.0","uptime_seconds":42}`

### 1.3 `GET /readyz` (Readiness Probe)

- **Listeners**: Same listeners as `GET /livez`.
- **Authentication**: Always unauthenticated (returns zero secrets or internal metrics).
- **Ready Response (`200 OK`)**:
  - `{"status":"ready","service":"lanlock-beacon","version":"0.1.0","uptime_seconds":42}`
- **Not-Ready Response (`503 Service Unavailable`)**:
  - `{"status":"not_ready","service":"lanlock-server","version":"0.1.0","uptime_seconds":5,"reason":"uninitialized"}` (or `"store_unavailable"`).

---

## 2. CLI Flag Contracts

### `lanlock-server run`
| Flag | Env Var | Default | Description |
|------|---------|---------|-------------|
| `--metrics-bind <ADDR>` | `LANLOCK_METRICS_BIND` | *(disabled)* | Dedicated HTTP/HTTPS listen address for `/metrics` (plus `/livez`, `/readyz`). |
| `--metrics-auth-token-env <ENV>` | — | *(none)* | Name of env var holding static Bearer token required on `/metrics`. |
| `--metrics-tls-cert <PATH>` | `LANLOCK_METRICS_TLS_CERT` | *(none)* | Optional PEM cert path for native TLS on the metrics listener. |
| `--metrics-tls-key <PATH>` | `LANLOCK_METRICS_TLS_KEY` | *(none)* | Optional PEM private key path for native TLS on the metrics listener. |
| `--metrics-per-client-labels` | `LANLOCK_METRICS_PER_CLIENT_LABELS` | `false` | Opt-in per-enrolled-client unlock/status labels (unknown callers bucketed as `unknown`). |
| `--metrics-beacon-probe-secs <SECS>` | `LANLOCK_METRICS_BEACON_PROBE_SECS` | `60` | Background interval for updating cached beacon reachability/latency gauges (`0` disables background probing). |
| `--health-bind <ADDR>` | `LANLOCK_HEALTH_BIND` | *(none)* | Optional lightweight HTTP bind address serving only `/livez` and `/readyz` for headless deployments without Web UI or metrics. |

### `lanlock-beacon`
| Flag | Env Var | Default | Description |
|------|---------|---------|-------------|
| `--metrics-bind <ADDR>` | `LANLOCK_METRICS_BIND` | *(disabled)* | Dedicated HTTP/HTTPS listen address for `/metrics` (plus `/livez`, `/readyz`). |
| `--metrics-auth-token-env <ENV>` | — | *(none)* | Name of env var holding static Bearer token required on `/metrics`. |
| `--metrics-tls-cert <PATH>` | `LANLOCK_METRICS_TLS_CERT` | *(none)* | Optional PEM cert path for native TLS on the metrics listener. |
| `--metrics-tls-key <PATH>` | `LANLOCK_METRICS_TLS_KEY` | *(none)* | Optional PEM private key path for native TLS on the metrics listener. |

### `lanlock-watchdog run`
| Flag | Env Var | Default | Description |
|------|---------|---------|-------------|
| `--metrics-bind <ADDR>` | `LANLOCK_METRICS_BIND` | *(disabled)* | Dedicated HTTP/HTTPS listen address for `/metrics` (plus `/livez`, `/readyz`). |
| `--metrics-auth-token-env <ENV>` | — | *(none)* | Name of env var holding static Bearer token required on `/metrics`. |
| `--metrics-tls-cert <PATH>` | `LANLOCK_METRICS_TLS_CERT` | *(none)* | Optional PEM cert path for native TLS on the metrics listener. |
| `--metrics-tls-key <PATH>` | `LANLOCK_METRICS_TLS_KEY` | *(none)* | Optional PEM private key path for native TLS on the metrics listener. |

---

## 3. Helm Values Contract (All Three Charts)

```yaml
metrics:
  enabled: false
  port: 9108 # 9108=server, 9109=beacon, 9110=watchdog
  # Optional Secret holding the static Bearer token for /metrics scraping
  authTokenSecretName: ""
  authTokenSecretKey: "token"
  # Optional TLS Secret (tls.crt / tls.key) for native HTTPS on the metrics port
  tlsSecretName: ""
  # (lanlock-server only) Opt-in per-enrolled-client metric labels
  perClientLabels: false
  # Add prometheus.io/scrape, prometheus.io/port, prometheus.io/path, prometheus.io/scheme pod annotations
  annotations:
    enabled: false
  # Opt-in Prometheus Operator ServiceMonitor CRD (requires monitoring.coreos.com/v1)
  serviceMonitor:
    enabled: false
    interval: 30s
    scrapeTimeout: 10s
    labels: {}
  # Opt-in Prometheus Operator PrometheusRule CRD (requires monitoring.coreos.com/v1)
  prometheusRule:
    enabled: false
    labels: {}
```

**Invariants**:
- When `metrics.enabled: false` (default), no metrics container port, no metrics Service port, no `prometheus.io/*` annotations, no `ServiceMonitor`, and no `PrometheusRule` are rendered.
- `ServiceMonitor` and `PrometheusRule` require BOTH `metrics.enabled: true` AND their own `enabled: true`.
- The metrics port is NEVER exposed on any `Ingress` template.

---

## 4. Starter Alerting Rules Contract (`deploy/monitoring/lanlock-alerts.yml`)

| Alert Name | Severity | Condition Summary |
|------------|----------|-------------------|
| `LanLockWatchdogTripped` | `critical` | `lanlock_watchdog_state{state="tripped"} == 1` |
| `LanLockWatchdogWarning` | `warning` | `lanlock_watchdog_state{state="warning"} == 1` |
| `LanLockWatchdogTargetDeliveryFailed` | `critical` | `lanlock_watchdog_target_delivery_status{status="failed"} == 1` or `lanlock_watchdog_target_pending_retries > 0` |
| `LanLockPanicArmed` | `critical` | `lanlock_server_panic_active == 1` or `lanlock_beacon_panic_active == 1` |
| `LanLockBeaconDeadManLockdown` | `critical` | `lanlock_beacon_deadman_lockdown_active == 1` |
| `LanLockDuressDirectiveIssued` | `critical` | `increase(lanlock_server_duress_directives_total[15m]) > 0` or `increase(lanlock_beacon_duress_directives_total[15m]) > 0` |
| `LanLockBeaconUnreachable` | `warning` | `lanlock_server_beacon_reachable == 0` for `2m` |
| `LanLockServerClientLockouts` | `warning` | `lanlock_server_clients{status="locked_out"} > 0` for `5m` |
| `LanLockAdminAuthFailureSpike` | `warning` | `increase(lanlock_server_admin_auth_failures_total[10m]) >= 5` or Beacon/Watchdog equivalents |
| `LanLockBackupExportFailed` | `warning` | `increase(lanlock_server_backup_operations_total{operation="export",result="error"}[1h]) > 0` |
