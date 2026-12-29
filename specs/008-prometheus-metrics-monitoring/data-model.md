# Phase 1 Data Model: Prometheus Metrics & Service Monitoring

**Feature**: `008-prometheus-metrics-monitoring` | **Date**: 2026-12-28

## 1. Shared Primitives (`lanlock-core::metrics`)

### `MetricsListenerConfig`
Configuration record shared across `lanlock-server`, `lanlock-beacon`, and `lanlock-watchdog`:
- `bind_addr: SocketAddr` — Dedicated listen address/port (required to enable metrics; listener is disabled when `None`).
- `auth_token: Option<Zeroizing<String>>` — Optional static Bearer token loaded from environment variable (`--metrics-auth-token-env`); zeroized on drop.
- `tls_cert_pem: Option<Vec<u8>>` — Optional PEM certificate chain for native rustls TLS.
- `tls_key_pem: Option<Zeroizing<Vec<u8>>>` — Optional PEM private key for native rustls TLS (must be paired with `tls_cert_pem`).

**Validation Rules**:
- `tls_cert_pem` and `tls_key_pem` MUST either both be `Some` or both be `None` (partial TLS config rejected at startup).
- If `auth_token` is configured via env var name, empty or whitespace-only token values MUST be rejected at startup so an operator never accidentally runs unauthenticated thinking auth was enabled.

### `ProbeResponse`
Lightweight JSON payload returned by `/livez` and `/readyz`:
- `status: &'static str` — `"alive"`, `"ready"`, or `"not_ready"`.
- `service: &'static str` — `"lanlock-server"`, `"lanlock-beacon"`, or `"lanlock-watchdog"`.
- `version: &'static str` — Package version from `CARGO_PKG_VERSION`.
- `uptime_seconds: u64` — Monotonic uptime since process start.
- `reason: Option<String>` — Present ONLY when `status == "not_ready"` with a generic operational category (e.g., `"store_unavailable"`, `"uninitialized"`) — never raw secrets or internal stack traces.

### Atomic Metric Primitives
- `AtomicCounter`: Lock-free `AtomicU64` monotonically incremented (`Ordering::Relaxed`).
- `AtomicHistogram`: Fixed 11-bucket upper-bound table `[0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0]` seconds with `[AtomicU64; 12]` cumulative/per-bucket counters, `count: AtomicU64`, and `sum_micros: AtomicU64` (rendered as `sum_micros as f64 / 1_000_000.0` so updates remain 100% lock-free).
- `PromWriter`: Deterministic Prometheus text format 0.0.4 serializer enforcing:
  - Proper `# HELP <name> <escaped_help>` and `# TYPE <name> <counter|gauge|histogram>` headers once per family;
  - Strict label value escaping (`\` -> `\\`, `"` -> `\"`, `\n` -> `\n`);
  - Finite float validation (never emitting invalid bare NaN/syntax errors).

---

## 2. Service Metric Registries & Cardinality Bounds

### 2.1 `ServerMetrics` (`lanlock-server`)

| Metric Family | Type | Bounded Labels | Source | Max Cardinality |
|---------------|------|----------------|--------|-----------------|
| `lanlock_build_info` | gauge | `service`, `version` | Static | 1 |
| `lanlock_process_start_time_seconds` | gauge | — | Startup wall clock | 1 |
| `lanlock_server_unlock_requests_total` | counter | `verdict` (`allow`, `soft_fail`, `lockout`, `duress`, `error`) | Atomic array | 5 |
| `lanlock_server_unlock_duration_seconds` | histogram | `verdict` (`allow`, `soft_fail`, `lockout`, `duress`, `error`) | Atomic histograms | 5 × 13 = 65 |
| `lanlock_server_signal_mismatches_total` | counter | `signal_class` (`hardware_identity`, `lan_topology`, `subnet`, `ntp_time`, `external_network`, `beacon_canary`, `watchdog`, `other`) | Atomic array | 8 |
| `lanlock_server_duress_directives_total` | counter | `action` (`lockout_notice`, `wipe_autounlock_slot`, `wipe_all_slots`) | Atomic array | 3 |
| `lanlock_server_clients` | gauge | `status` (`active`, `locked_out`, `duress_armed`, `revoked`) | Live from `ServerStore` on scrape | 4 |
| `lanlock_server_panic_active` | gauge | `scope` (`global`, `client_group`) | Live from `ServerStore` on scrape | 2 |
| `lanlock_server_beacon_reachable` | gauge | `beacon_id` | Cached `BeaconHealthCache` (immediate initial pass on startup + periodic background refresh) | `N_beacons` |
| `lanlock_server_beacon_probe_latency_seconds` | gauge | `beacon_id` | Cached `BeaconHealthCache` (emitted only when `latency_ms` is `Some`; omitted on unreachable/timeout) | `N_beacons` |
| `lanlock_server_watchdog_paired` | gauge | — | Live from `WatchdogClientTracker` | 1 |
| `lanlock_server_watchdog_state` | gauge | `state` (`armed`, `warning`, `maintenance`, `tripped`, `unknown`) | Live from `WatchdogClientTracker` | 5 |
| `lanlock_server_watchdog_remaining_seconds` | gauge | — | Live from `WatchdogClientTracker` | 1 |
| `lanlock_server_backup_operations_total` | counter | `operation` (`export`, `verify`, `restore`), `result` (`success`, `error`) | Atomic array | 6 |
| `lanlock_server_admin_auth_failures_total` | counter | `surface` (`webui`, `admin_api`, `metrics`) | Atomic array | 3 |
| *(Opt-in only)* `lanlock_server_client_unlock_requests_total` | counter | `client_id` (enrolled UUID or `unknown`), `verdict` | Bounded `RwLock<BTreeMap>` | `(N_enrolled + 1) × 5` |
| *(Opt-in only)* `lanlock_server_client_status` | gauge | `client_id` (enrolled UUID), `status` | Live from `ServerStore` on scrape | `N_enrolled × 4` |

**Deterministic `SignalKey -> signal_class` Mapping** (for `lanlock_server_signal_mismatches_total`):
- `hardware_identity`: `TpmQuote`, `DmiProductUuid`, `DmiBoardSerial`, `LuksVolumeUuid`, `NicMac`
- `lan_topology`: `GatewayIp`, `GatewayMac`, `DnsResolver`, `LanPeerMac`
- `subnet`: `LanSubnet`
- `ntp_time`: `NtpServer`
- `external_network`: `PublicIpCidr`, `PublicAsn`
- `beacon_canary`: `CanaryState`
- `watchdog`: Watchdog verification failure/rejection during unlock evaluation
- `other`: Reserved fallback for any uncategorized/future signal class

**Beacon Health Cache Behavior**:
- When `lanlock-server` runs with registered beacons and `--metrics-beacon-probe-secs > 0`, the background prober executes an immediate initial probe pass at startup and refreshes periodically thereafter.
- If a registered beacon has not been probed yet, `lanlock_server_beacon_reachable` is not emitted until the first probe completes (avoiding false-unreachable alerts during the first millisecond of boot); once probed, `lanlock_server_beacon_reachable` emits `1` (reachable) or `0` (unreachable), and `lanlock_server_beacon_probe_latency_seconds` is emitted only when `latency_ms` is `Some(...)`.

### 2.2 `BeaconMetrics` (`lanlock-beacon`)

| Metric Family | Type | Bounded Labels | Source | Max Cardinality |
|---------------|------|----------------|--------|-----------------|
| `lanlock_build_info` | gauge | `service`, `version` | Static | 1 |
| `lanlock_process_start_time_seconds` | gauge | — | Startup wall clock | 1 |
| `lanlock_beacon_share_requests_total` | counter | `outcome` (`granted`, `denied_panic`, `denied_deadman`, `denied_unauthorized`, `replay_rejected`, `rate_limited`, `error`) | Atomic array | 7 |
| `lanlock_beacon_share_request_duration_seconds` | histogram | `outcome` | Atomic histograms | 7 × 13 = 91 |
| `lanlock_beacon_panic_active` | gauge | `scope` (`global`, `client_group`) | Live from `BeaconStore` on scrape | 2 |
| `lanlock_beacon_deadman_lockdown_active` | gauge | — | Live from `BeaconStore` on scrape | 1 |
| `lanlock_beacon_duress_directives_total` | counter | `action` (`lockout_notice`, `wipe_autounlock_slot`, `wipe_all_slots`) | Atomic array | 3 |
| `lanlock_beacon_admin_auth_failures_total` | counter | `surface` (`admin_api`, `metrics`) | Atomic array | 2 |

### 2.3 `WatchdogMetrics` (`lanlock-watchdog`)

| Metric Family | Type | Bounded Labels | Source | Max Cardinality |
|---------------|------|----------------|--------|-----------------|
| `lanlock_build_info` | gauge | `service`, `version` | Static | 1 |
| `lanlock_process_start_time_seconds` | gauge | — | Startup wall clock | 1 |
| `lanlock_watchdog_state` | gauge | `server_id`, `state` (`armed`, `warning`, `maintenance`, `tripped`) | Live from `WatchdogStore` | `N_servers × 4` |
| `lanlock_watchdog_silence_remaining_seconds` | gauge | `server_id` | Live from monotonic `trackers` / store | `N_servers` |
| `lanlock_watchdog_last_checkin_age_seconds` | gauge | `server_id` | Live from `WatchdogStore` (`last_checkin_utc`) | `N_servers` |
| `lanlock_watchdog_maintenance_active` | gauge | `server_id` | Live from `WatchdogStore` + `trackers` | `N_servers` |
| `lanlock_watchdog_maintenance_remaining_seconds` | gauge | `server_id` | Live from monotonic `trackers` | `N_servers` |
| `lanlock_watchdog_checkins_total` | counter | `outcome` (`accepted`, `rejected_auth`, `rejected_replay`, `rejected_source`, `rejected_while_tripped`, `rate_limited`, `error`) | Atomic array | 7 |
| `lanlock_watchdog_target_delivery_status` | gauge | `server_id`, `target_id`, `kind` (`dns_txt`, `https_beacon`, `https_webhook`), `status` (`pending`, `confirmed`, `failed`) | Live from `WatchdogStore` | `N_targets × 3` |
| `lanlock_watchdog_target_delivery_attempts_total` | counter | `kind` (`dns_txt`, `https_beacon`, `https_webhook`), `result` (`success`, `error`) | Atomic array | 6 |
| `lanlock_watchdog_target_pending_retries` | gauge | `server_id`, `target_id`, `kind` | Live from `WatchdogStore` | `N_targets` |
| `lanlock_watchdog_alerts_total` | counter | `kind` (`pre_trip_warning`, `delivery_failure`), `result` (`success`, `error`) | Atomic array | 4 |
| `lanlock_watchdog_admin_auth_failures_total` | counter | `surface` (`admin_api`, `metrics`) | Atomic array | 2 |

---

## 3. Security & Zero-Secret Invariants

- **Forbidden values in all metrics & probes**: Ed25519 private keys, X25519 secrets, local/beacon key shares, LUKS passphrases, enrollment tokens, admin passwords/hashes, TOTP secrets, Bearer tokens, session nonces, raw hardware serial numbers/DMI UUIDs, raw client IP addresses.
- **Readiness probe checks**:
  - `lanlock-server`: `store.list_clients().is_ok()` AND server initialized (`pending_web_init_token` is `None`).
  - `lanlock-beacon`: `store.list_panics().is_ok()`.
  - `lanlock-watchdog`: `store.list_servers().is_ok()`.
- **State transitions**:
  - `ServerMetrics::clients` reflects `Active`, `LockedOut`, `DuressArmed`, `Revoked` immediately on scrape.
  - `WatchdogMetrics::state` reflects `Armed -> Warning -> Tripped -> Armed (on reset)` and `Armed <-> Maintenance` immediately on scrape, including across restarts via `recover_state_on_startup`.
