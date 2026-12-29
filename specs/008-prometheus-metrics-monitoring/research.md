# Phase 0 Research: Prometheus Metrics & Service Monitoring

**Feature**: `008-prometheus-metrics-monitoring` | **Date**: 2026-12-28

## Research Decisions

### 1. Prometheus Exposition Engine (Zero-Dependency Pure Rust vs. External Crates)

- **Decision**: Implement a compact, 100% safe-Rust (`unsafe_code = "forbid"`) Prometheus text exposition format 0.0.4 encoder and atomic metric primitives (`AtomicCounter`, `AtomicHistogram`, `PromWriter`) inside `crates/lanlock-core/src/metrics.rs`, with zero new external Cargo dependencies.
- **Rationale**:
  - Preserves Raspberry Pi Zero (`arm-unknown-linux-gnueabihf`, 512 MB RAM) binary size and compilation speed without adding C/protobuf or `quanta`/`hyper-util` dependency trees.
  - Strictly complies with workspace `unsafe_code = "forbid"` (many high-throughput Rust metrics crates rely on `unsafe` thread-local storage or raw pointer registries).
  - Guarantees deterministic, sorted output and structurally enforces bounded label cardinality at compile time via enum-keyed atomic arrays (plus an explicit `RwLock<BTreeMap>` capped exclusively to enrolled clients / operator-configured Watchdog targets).
  - Prometheus text format 0.0.4 (`Content-Type: text/plain; version=0.0.4; charset=utf-8`) is universally supported by Prometheus, VictoriaMetrics, Grafana Alloy, OpenTelemetry Collector Prometheus Receiver, and Datadog/Sysdig scrapers.
- **Alternatives considered**:
  - `prometheus` crate: Pulls protobuf/process collectors and uses `lazy_static`/global registries that complicate multi-instance in-process integration tests.
  - `prometheus-client` crate: Clean pure-Rust OpenMetrics library, but adds external dependency churn and still requires custom wrappers for live-on-scrape persisted SQLite gauges and strict `unknown`-bucketing cardinality guards.

### 2. Persisted State Gauges on Service Restart (`FR-060`)

- **Decision**: Compute persisted state gauges dynamically during `/metrics` scrape rendering by reading current snapshots from each service's store and monotonic trackers (e.g., `ServerStore::list_clients()`, `ServerStore::list_panics()`, `BeaconStore::list_panics()`, `WatchdogStore::list_servers()`, `WatchdogStore::list_target_deliveries()`, and `WatchdogRuntimeState::trackers`).
- **Rationale**:
  - Guarantees 100% accurate persisted gauges on the very first scrape immediately after startup or crash recovery—even before any client unlock, beacon request, or Watchdog check-in arrives.
  - Eliminates state-sync bugs where an in-memory gauge drifts out of sync with SQLite after backup restore, TUI edit, CLI mutation, or Watchdog startup recovery.
  - Store reads for homelab/small-fleet state (tens to hundreds of clients, handful of Watchdog servers/targets) take sub-millisecond time in SQLite WAL mode and never block unlock/check-in write paths.
- **Alternatives considered**:
  - Caching mirrored gauges updated on every mutation path: Prone to drift across CLI/TUI/WebUI/backup-restore paths and requires explicit startup hydration hooks in multiple places.

### 3. Non-Blocking Off-Site Beacon Reachability Metrics (`FR-054`, `FR-059`)

- **Decision**: Add an in-memory `BeaconHealthCache` (`RwLock<Vec<BeaconHealthStatus>>`) on `ServerRuntimeState`, populated both whenever an operator triggers a live beacon check in Web UI/TUI and via a lightweight background probe task (default interval 60 seconds, bounded 5-second timeout) started automatically when `lanlock-server` runs with registered beacons and metrics enabled. `/metrics` reads strictly from this cache and NEVER performs outbound network I/O during a scrape.
- **Rationale**:
  - A stalled or unreachable off-site beacon could otherwise block a Prometheus scrape for 5+ seconds or trigger repeated outbound probe storms if multiple Prometheus instances scrape every 5 seconds.
  - Keeps `/metrics` response latency sub-millisecond and completely isolated from external network conditions (`SC-026`).
- **Alternatives considered**:
  - Probing beacons synchronously inside `/metrics`: Violates `FR-059` (blocking network I/O in scrape path) and enables scrape-amplification against the off-site beacon.

### 4. Dedicated Monitoring Listener, Auth, TLS & `/livez` + `/readyz` Topology (`FR-053`, `FR-057`)

- **Decision**:
  - Each service exposes `/metrics` exclusively on a dedicated, opt-in Axum monitoring server bound to `--metrics-bind <ip:port>` (disabled unless provided).
  - Recommended conventional ports when enabled: `lanlock-server` `9108`, `lanlock-beacon` `9109`, `lanlock-watchdog` `9110`.
  - Optional Bearer token authentication via `--metrics-auth-token-env <ENV_VAR>` (never passed inline on CLI process args to avoid `/proc/<pid>/cmdline` leaks; verified via constant-time byte comparison on `Authorization: Bearer <token>`, returning `401 Unauthorized` with `WWW-Authenticate: Bearer` on failure).
  - Optional native rustls TLS via `--metrics-tls-cert <PATH>` and `--metrics-tls-key <PATH>` (reusing `axum_server::tls_rustls::RustlsConfig` already in workspace).
  - `/livez` (HTTP 200 JSON) and `/readyz` (HTTP 200 JSON when store health check succeeds, HTTP 503 JSON otherwise) are always unauthenticated (they expose zero secrets and zero telemetry) and are mounted on:
    - `lanlock-beacon`: primary HTTP/HTTPS router (`:8443`) + mirrored on `--metrics-bind` when enabled.
    - `lanlock-watchdog`: primary HTTP/HTTPS router (`:8553`) + mirrored on `--metrics-bind` when enabled.
    - `lanlock-server`: Web UI HTTPS router (`--webui-bind`), optional Admin HTTP router (`--admin-bind`), dedicated Metrics router (`--metrics-bind`), AND an optional lightweight `--health-bind <ip:port>` for headless deployments that disable both Web UI and metrics (leaving raw binary TCP `:7443` untouched per Principle 4).
- **Rationale**:
  - Prevents secret leaks via process command lines (`--metrics-auth-token-env` mirrors existing `--admin-password-env` / `--admin-token-env` conventions).
  - Lets Kubernetes kubelets probe `/livez` and `/readyz` over HTTP even when `/metrics` requires a Bearer token.
  - Preserves raw binary TCP framing on `lanlock-server` `:7443`.
- **Alternatives considered**:
  - Passing raw token via `--metrics-auth-token <literal>`: Leaks credentials in `ps aux` and systemd unit status.
  - Requiring Bearer auth on `/livez` and `/readyz`: Breaks standard Kubernetes kubelet `httpGet` probes (kubelet does not easily rotate secret headers).

### 5. Bounded Cardinality & Opt-In Per-Client Labels (`FR-054`, `FR-058`)

- **Decision**:
  - By default (`--metrics-per-client-labels=false`), `lanlock-server` emits zero client identifier labels.
  - When `--metrics-per-client-labels=true` is explicitly enabled, `lanlock-server` additionally emits `lanlock_server_client_unlock_requests_total{client_id="...",verdict="..."}` and `lanlock_server_client_status{client_id="...",status="..."}` where `client_id` is formatted as canonical UUID ONLY when the client exists in the enrolled client store; any unrecognized/unregistered caller is strictly mapped to `client_id="unknown"`.
  - When a client is deleted/unenrolled, its status gauge disappears automatically on the next scrape (since status gauges are rendered live from `store.list_clients()`).
- **Rationale**:
  - Satisfies operators wanting per-host failure alerting without exposing client inventory by default, while mathematically bounding time series to `O(N_enrolled + 1)` even under a 10,000-ID spoofed flood (`SC-025`).
- **Alternatives considered**:
  - Tracking every observed `client_id` in an LRU cache: Still lets an attacker evict legitimate hosts and consume unnecessary RAM on Pi Zero.

### 6. Latency Histogram Buckets

- **Decision**: Use fixed, Prometheus-conventional millisecond-to-second latency buckets tailored to LAN unlock and off-site HTTPS beacon latencies:
  `[0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0]` seconds (11 finite buckets + `+Inf`).
- **Rationale**:
  - Captures sub-10ms local LAN operations, 50–500ms off-site beacon/Watchdog round trips, and multi-second timeout/degradation tails accurately for `histogram_quantile(0.95, ...)` without excessive series count.
- **Alternatives considered**:
  - High-resolution exponential/native histograms: Not universally supported across all Prometheus 2.x scrapers without feature flags.

### 7. Helm Chart Prometheus Integration (`FR-061`)

- **Decision**: Add a uniform `metrics` values block to all three Helm charts (`charts/lanlock-server`, `charts/lanlock-beacon`, `charts/lanlock-watchdog`):
  - `metrics.enabled: false` (default disabled)
  - `metrics.port`: `9108` (server), `9109` (beacon), `9110` (watchdog)
  - `metrics.authTokenSecretName: ""`, `metrics.authTokenSecretKey: "token"`
  - `metrics.tlsSecretName: ""`
  - `metrics.perClientLabels: false` (`lanlock-server` only)
  - `metrics.annotations.enabled: false` (adds `prometheus.io/scrape`, `prometheus.io/port`, `prometheus.io/path`, `prometheus.io/scheme` to Pod template)
  - `metrics.serviceMonitor.enabled: false` (renders `monitoring.coreos.com/v1` `ServiceMonitor` with optional `bearerTokenSecret` and TLS config)
  - `metrics.prometheusRule.enabled: false` (renders `monitoring.coreos.com/v1` `PrometheusRule` with component-specific alerts matching `deploy/monitoring/lanlock-alerts.yml`)
  - Dedicated `metrics` port exposed on the pod and ClusterIP `Service` ONLY when `metrics.enabled: true` (never exposed on Ingress!).
  - Upgrade `livenessProbe` / `readinessProbe` in `lanlock-beacon` and `lanlock-watchdog` to `httpGet` `/livez` and `/readyz`; in `lanlock-server`, use `httpGet` `/livez` & `/readyz` on `metrics` port when `metrics.enabled`, or HTTPS `webui` port when `webui.enabled`, else `tcpSocket` on `unlock` `:7443`.
- **Rationale**:
  - Plain clusters without Prometheus Operator CRDs install with zero errors by default.
  - Clusters with `kube-prometheus-stack` get one-flag turnkey scraping and alerting.
- **Alternatives considered**:
  - Checking `.Capabilities.APIVersions.Has "monitoring.coreos.com/v1"`: Unpredictable with `helm template` and GitOps tools (ArgoCD/Flux) where capabilities aren't populated; explicit opt-in booleans are deterministic and GitOps-friendly.
