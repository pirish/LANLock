//! LAN Lock Server Prometheus `/metrics` registry, dedicated HTTP/HTTPS monitoring listener,
//! and lightweight unauthenticated `/livez` + `/readyz` health probes (`FR-053`, `FR-054`,
//! `FR-057`–`FR-060`).

use std::{
    collections::{BTreeMap, HashSet},
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, RwLock,
    },
    time::Duration,
};

use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use lanlock_core::{
    metrics::{
        unix_now_seconds, verify_metrics_bearer_token, AtomicCounter, AtomicHistogram,
        MetricsListenerConfig, ProbeResponse, PromWriter, SignalClass, PROMETHEUS_CONTENT_TYPE,
    },
    model::{ClientStatus, DuressAction, PanicScope},
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{health::BeaconHealthStatus, ServerRuntimeState};

const SERVICE_NAME: &str = "lanlock-server";
const SERVICE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum ServerUnlockVerdict {
    Allow = 0,
    SoftFail = 1,
    Lockout = 2,
    Duress = 3,
    Error = 4,
}

impl ServerUnlockVerdict {
    pub const ALL: [ServerUnlockVerdict; 5] = [
        ServerUnlockVerdict::Allow,
        ServerUnlockVerdict::SoftFail,
        ServerUnlockVerdict::Lockout,
        ServerUnlockVerdict::Duress,
        ServerUnlockVerdict::Error,
    ];

    pub const fn as_label(self) -> &'static str {
        match self {
            ServerUnlockVerdict::Allow => "allow",
            ServerUnlockVerdict::SoftFail => "soft_fail",
            ServerUnlockVerdict::Lockout => "lockout",
            ServerUnlockVerdict::Duress => "duress",
            ServerUnlockVerdict::Error => "error",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum ServerAuthSurface {
    WebUi = 0,
    AdminApi = 1,
    Metrics = 2,
}

impl ServerAuthSurface {
    pub const ALL: [ServerAuthSurface; 3] = [
        ServerAuthSurface::WebUi,
        ServerAuthSurface::AdminApi,
        ServerAuthSurface::Metrics,
    ];

    pub const fn as_label(self) -> &'static str {
        match self {
            ServerAuthSurface::WebUi => "webui",
            ServerAuthSurface::AdminApi => "admin_api",
            ServerAuthSurface::Metrics => "metrics",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum ServerBackupOp {
    Export = 0,
    Verify = 1,
    Restore = 2,
}

impl ServerBackupOp {
    pub const ALL: [ServerBackupOp; 3] = [
        ServerBackupOp::Export,
        ServerBackupOp::Verify,
        ServerBackupOp::Restore,
    ];

    pub const fn as_label(self) -> &'static str {
        match self {
            ServerBackupOp::Export => "export",
            ServerBackupOp::Verify => "verify",
            ServerBackupOp::Restore => "restore",
        }
    }
}

fn duress_action_index(action: DuressAction) -> usize {
    match action {
        DuressAction::RevokeAutoSlot => 1,
        DuressAction::WipeAllKeyslots => 2,
    }
}

const DURESS_ACTION_LABELS: [&str; 3] =
    ["lockout_notice", "wipe_autounlock_slot", "wipe_all_slots"];

/// Bounded-cardinality, non-blocking Prometheus metrics registry for `lanlock-server`.
pub struct ServerMetrics {
    start_time_unix_secs: u64,
    per_client_labels: AtomicBool,
    unlock_requests: [AtomicCounter; 5],
    unlock_durations: [AtomicHistogram; 5],
    signal_mismatches: [AtomicCounter; 8],
    duress_directives: [AtomicCounter; 3],
    /// `[op][0 = success, 1 = error]`
    backup_ops: [[AtomicCounter; 2]; 3],
    admin_auth_failures: [AtomicCounter; 3],
    /// Opt-in per-enrolled-client unlock counters (`client_id` or `"unknown"` -> `[verdict; 5]`).
    per_client_unlocks: RwLock<BTreeMap<String, [u64; 5]>>,
    /// Cached background off-site beacon probe results (never blocks `/metrics` scrape).
    beacon_health_cache: RwLock<Vec<BeaconHealthStatus>>,
}

impl Default for ServerMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerMetrics {
    pub fn new() -> Self {
        Self {
            start_time_unix_secs: unix_now_seconds(),
            per_client_labels: AtomicBool::new(false),
            unlock_requests: std::array::from_fn(|_| AtomicCounter::new()),
            unlock_durations: std::array::from_fn(|_| AtomicHistogram::new()),
            signal_mismatches: std::array::from_fn(|_| AtomicCounter::new()),
            duress_directives: std::array::from_fn(|_| AtomicCounter::new()),
            backup_ops: std::array::from_fn(|_| [AtomicCounter::new(), AtomicCounter::new()]),
            admin_auth_failures: std::array::from_fn(|_| AtomicCounter::new()),
            per_client_unlocks: RwLock::new(BTreeMap::new()),
            beacon_health_cache: RwLock::new(Vec::new()),
        }
    }

    /// Enable or disable opt-in per-enrolled-client metric labels (`FR-054`, `FR-058`).
    pub fn set_per_client_labels(&self, enabled: bool) {
        self.per_client_labels.store(enabled, Ordering::Relaxed);
    }

    pub fn per_client_labels_enabled(&self) -> bool {
        self.per_client_labels.load(Ordering::Relaxed)
    }

    /// Record an unlock evaluation verdict and its elapsed duration.
    /// When `per_client_labels` is enabled, `enrolled_client_id` MUST be `Some(uuid)` ONLY if the
    /// client exists in `ServerStore`; any unknown/unregistered caller MUST pass `None` so it is
    /// bucketed strictly under `client_id="unknown"`.
    pub fn record_unlock(
        &self,
        verdict: ServerUnlockVerdict,
        duration: Duration,
        enrolled_client_id: Option<Uuid>,
    ) {
        let idx = verdict as usize;
        self.unlock_requests[idx].inc();
        self.unlock_durations[idx].observe_duration(duration);

        if self.per_client_labels.load(Ordering::Relaxed) {
            let label = match enrolled_client_id {
                Some(id) => id.to_string(),
                None => "unknown".to_string(),
            };
            if let Ok(mut map) = self.per_client_unlocks.write() {
                let entry = map.entry(label).or_insert([0u64; 5]);
                entry[idx] = entry[idx].saturating_add(1);
            }
        }
    }

    pub fn record_signal_mismatch(&self, class: SignalClass) {
        self.signal_mismatches[class as usize].inc();
    }

    pub fn record_duress_directive(&self, action: DuressAction) {
        self.duress_directives[duress_action_index(action)].inc();
    }

    pub fn record_backup_op(&self, op: ServerBackupOp, success: bool) {
        let result_idx = if success { 0 } else { 1 };
        self.backup_ops[op as usize][result_idx].inc();
    }

    pub fn record_admin_auth_failure(&self, surface: ServerAuthSurface) {
        self.admin_auth_failures[surface as usize].inc();
    }

    pub fn update_beacon_health(&self, statuses: Vec<BeaconHealthStatus>) {
        if let Ok(mut cache) = self.beacon_health_cache.write() {
            *cache = statuses;
        }
    }

    pub fn cached_beacon_health(&self) -> Vec<BeaconHealthStatus> {
        self.beacon_health_cache
            .read()
            .map(|c| c.clone())
            .unwrap_or_default()
    }

    /// Render the complete Prometheus text format 0.0.4 exposition payload (`FR-054`, `FR-060`).
    /// Persisted state gauges (enrolled clients, panic flags, Watchdog status) are read live from
    /// storage/trackers so they are accurate immediately on the first scrape after restart.
    pub fn render(&self, state: &ServerRuntimeState) -> String {
        let mut w = PromWriter::new();
        w.write_common_service_info(SERVICE_NAME, SERVICE_VERSION, self.start_time_unix_secs);

        // 1. Unlock request totals & latency histograms
        w.family(
            "lanlock_server_unlock_requests_total",
            "Total client unlock requests handled by the LAN Lock server, by verdict.",
            "counter",
        );
        for v in ServerUnlockVerdict::ALL {
            w.sample_u64(
                "lanlock_server_unlock_requests_total",
                &[("verdict", v.as_label())],
                self.unlock_requests[v as usize].get(),
            );
        }

        w.family(
            "lanlock_server_unlock_duration_seconds",
            "Client unlock evaluation duration in seconds, by verdict.",
            "histogram",
        );
        for v in ServerUnlockVerdict::ALL {
            let snap = self.unlock_durations[v as usize].snapshot();
            w.histogram_series(
                "lanlock_server_unlock_duration_seconds",
                &[("verdict", v.as_label())],
                &snap,
            );
        }

        // 2. Attestation signal mismatches
        w.family(
            "lanlock_server_signal_mismatches_total",
            "Total attestation signal mismatches observed during unlock evaluation, by signal class.",
            "counter",
        );
        for sc in SignalClass::ALL {
            w.sample_u64(
                "lanlock_server_signal_mismatches_total",
                &[("signal_class", sc.as_label())],
                self.signal_mismatches[sc as usize].get(),
            );
        }

        // 3. Duress directives issued
        w.family(
            "lanlock_server_duress_directives_total",
            "Total signed duress directives issued by the LAN Lock server, by action.",
            "counter",
        );
        for (i, label) in DURESS_ACTION_LABELS.iter().enumerate() {
            w.sample_u64(
                "lanlock_server_duress_directives_total",
                &[("action", label)],
                self.duress_directives[i].get(),
            );
        }

        // 4. Enrolled clients by status (live from persisted ServerStore -> FR-060)
        let clients = state.store.list_clients().unwrap_or_default();
        let mut active_cnt = 0u64;
        let mut locked_out_cnt = 0u64;
        let mut duress_armed_cnt = 0u64;
        let mut revoked_cnt = 0u64;
        for c in &clients {
            match c.status {
                ClientStatus::Active => active_cnt += 1,
                ClientStatus::LockedOut => locked_out_cnt += 1,
                ClientStatus::DuressArmed => duress_armed_cnt += 1,
                ClientStatus::Revoked => revoked_cnt += 1,
            }
        }
        w.family(
            "lanlock_server_clients",
            "Current number of enrolled clients grouped by lifecycle status.",
            "gauge",
        );
        w.sample_u64(
            "lanlock_server_clients",
            &[("status", "active")],
            active_cnt,
        );
        w.sample_u64(
            "lanlock_server_clients",
            &[("status", "locked_out")],
            locked_out_cnt,
        );
        w.sample_u64(
            "lanlock_server_clients",
            &[("status", "duress_armed")],
            duress_armed_cnt,
        );
        w.sample_u64(
            "lanlock_server_clients",
            &[("status", "revoked")],
            revoked_cnt,
        );

        // 5. Active panic flags (live from persisted ServerStore -> FR-060)
        let panics = state.store.list_panic_states().unwrap_or_default();
        let global_panic = panics
            .iter()
            .any(|p| p.armed && matches!(p.scope, PanicScope::Global));
        let group_panic = panics.iter().any(|p| {
            p.armed
                && matches!(
                    p.scope,
                    PanicScope::Group { .. } | PanicScope::Client { .. }
                )
        });
        w.family(
            "lanlock_server_panic_active",
            "Whether panic mode is currently active on the LAN Lock server (1 = active, 0 = inactive).",
            "gauge",
        );
        w.sample_u64(
            "lanlock_server_panic_active",
            &[("scope", "global")],
            u64::from(global_panic),
        );
        w.sample_u64(
            "lanlock_server_panic_active",
            &[("scope", "client_group")],
            u64::from(group_panic),
        );

        // 6. Off-site Beacon reachability & latency (cached, non-blocking -> FR-059)
        let beacons = self.cached_beacon_health();
        if !beacons.is_empty() {
            w.family(
                "lanlock_server_beacon_reachable",
                "Whether each configured off-site beacon was reachable on the last probe (1 = reachable, 0 = unreachable).",
                "gauge",
            );
            for b in &beacons {
                w.sample_u64(
                    "lanlock_server_beacon_reachable",
                    &[("beacon_id", &b.beacon_id)],
                    u64::from(b.reachable),
                );
            }
            let with_latency: Vec<&BeaconHealthStatus> =
                beacons.iter().filter(|b| b.latency_ms.is_some()).collect();
            if !with_latency.is_empty() {
                w.family(
                    "lanlock_server_beacon_probe_latency_seconds",
                    "Last measured probe latency to each reachable off-site beacon in seconds.",
                    "gauge",
                );
                for b in with_latency {
                    if let Some(ms) = b.latency_ms {
                        w.sample_f64(
                            "lanlock_server_beacon_probe_latency_seconds",
                            &[("beacon_id", &b.beacon_id)],
                            ms as f64 / 1000.0,
                        );
                    }
                }
            }
        }

        // 7. Watchdog pairing status, reported state, and remaining countdown
        let wd = state.watchdog.snapshot(state);
        w.family(
            "lanlock_server_watchdog_paired",
            "Whether the LAN Lock server is paired with a standalone Verification Watchdog (1 = paired, 0 = unpaired).",
            "gauge",
        );
        w.sample_u64("lanlock_server_watchdog_paired", &[], u64::from(wd.paired));

        let normalized_wd_state = match wd.state.as_deref().map(|s| s.to_ascii_lowercase()) {
            Some(ref s) if s == "armed" => "armed",
            Some(ref s) if s == "warning" => "warning",
            Some(ref s) if s == "maintenance" => "maintenance",
            Some(ref s) if s == "tripped" || s == "locked_down" => "tripped",
            _ => "unknown",
        };
        w.family(
            "lanlock_server_watchdog_state",
            "Last reported Verification Watchdog state (one-hot gauge).",
            "gauge",
        );
        for st_label in ["armed", "warning", "maintenance", "tripped", "unknown"] {
            w.sample_u64(
                "lanlock_server_watchdog_state",
                &[("state", st_label)],
                u64::from(wd.paired && normalized_wd_state == st_label),
            );
        }

        w.family(
            "lanlock_server_watchdog_remaining_seconds",
            "Last reported remaining Watchdog silence countdown seconds before trip.",
            "gauge",
        );
        w.sample_u64(
            "lanlock_server_watchdog_remaining_seconds",
            &[],
            if wd.paired {
                wd.remaining_secs.unwrap_or(0)
            } else {
                0
            },
        );

        // 8. Backup operations
        w.family(
            "lanlock_server_backup_operations_total",
            "Total encrypted server backup export, verify, and restore operations by result.",
            "counter",
        );
        for op in ServerBackupOp::ALL {
            w.sample_u64(
                "lanlock_server_backup_operations_total",
                &[("operation", op.as_label()), ("result", "success")],
                self.backup_ops[op as usize][0].get(),
            );
            w.sample_u64(
                "lanlock_server_backup_operations_total",
                &[("operation", op.as_label()), ("result", "error")],
                self.backup_ops[op as usize][1].get(),
            );
        }

        // 9. Admin authentication failures
        w.family(
            "lanlock_server_admin_auth_failures_total",
            "Total rejected authentication attempts across server management surfaces.",
            "counter",
        );
        for s in ServerAuthSurface::ALL {
            w.sample_u64(
                "lanlock_server_admin_auth_failures_total",
                &[("surface", s.as_label())],
                self.admin_auth_failures[s as usize].get(),
            );
        }

        // 10. Opt-in per-enrolled-client metrics (`FR-054`, `FR-058`)
        if self.per_client_labels.load(Ordering::Relaxed) {
            let enrolled_ids: HashSet<String> =
                clients.iter().map(|c| c.client_id.to_string()).collect();

            // Prune any unenrolled client IDs except the fixed `"unknown"` bucket
            if let Ok(mut map) = self.per_client_unlocks.write() {
                map.retain(|k, _| k == "unknown" || enrolled_ids.contains(k));
                if !map.is_empty() {
                    w.family(
                        "lanlock_server_client_unlock_requests_total",
                        "Opt-in per-enrolled-client unlock request totals (unknown callers bucketed as 'unknown').",
                        "counter",
                    );
                    for (cid, counts) in map.iter() {
                        for v in ServerUnlockVerdict::ALL {
                            let val = counts[v as usize];
                            if val > 0 {
                                w.sample_u64(
                                    "lanlock_server_client_unlock_requests_total",
                                    &[("client_id", cid), ("verdict", v.as_label())],
                                    val,
                                );
                            }
                        }
                    }
                }
            }

            if !clients.is_empty() {
                w.family(
                    "lanlock_server_client_status",
                    "Opt-in per-enrolled-client lifecycle status (one-hot gauge).",
                    "gauge",
                );
                for c in &clients {
                    let cid = c.client_id.to_string();
                    for (st_label, matches) in [
                        ("active", c.status == ClientStatus::Active),
                        ("locked_out", c.status == ClientStatus::LockedOut),
                        ("duress_armed", c.status == ClientStatus::DuressArmed),
                        ("revoked", c.status == ClientStatus::Revoked),
                    ] {
                        w.sample_u64(
                            "lanlock_server_client_status",
                            &[("client_id", &cid), ("status", st_label)],
                            u64::from(matches),
                        );
                    }
                }
            }
        }

        w.finish()
    }
}

/// Unauthenticated liveness probe (`GET /livez`, `FR-053`).
pub async fn livez_handler(State(state): State<Arc<ServerRuntimeState>>) -> impl IntoResponse {
    let body = ProbeResponse::alive(
        SERVICE_NAME,
        SERVICE_VERSION,
        state.started_at.elapsed().as_secs(),
    );
    (StatusCode::OK, Json(body))
}

/// Unauthenticated readiness probe (`GET /readyz`, `FR-053`).
/// Returns `503 Service Unavailable` when uninitialized (`--allow-web-init` pending) or when
/// SQLite backing storage is unavailable.
pub async fn readyz_handler(State(state): State<Arc<ServerRuntimeState>>) -> impl IntoResponse {
    let uptime = state.started_at.elapsed().as_secs();
    if state.is_uninitialized() {
        let body = ProbeResponse::not_ready(SERVICE_NAME, SERVICE_VERSION, uptime, "uninitialized");
        return (StatusCode::SERVICE_UNAVAILABLE, Json(body));
    }
    if state.store.list_clients().is_err() {
        let body =
            ProbeResponse::not_ready(SERVICE_NAME, SERVICE_VERSION, uptime, "store_unavailable");
        return (StatusCode::SERVICE_UNAVAILABLE, Json(body));
    }
    let body = ProbeResponse::ready(SERVICE_NAME, SERVICE_VERSION, uptime);
    (StatusCode::OK, Json(body))
}

#[derive(Clone)]
struct ServerMetricsRouterState {
    runtime: Arc<ServerRuntimeState>,
    auth_token: Option<Arc<Zeroizing<String>>>,
}

async fn server_metrics_handler(
    State(mstate): State<ServerMetricsRouterState>,
    headers: HeaderMap,
) -> Response {
    let expected = mstate.auth_token.as_deref().map(|z| z.as_str());
    let auth_hdr = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    if !verify_metrics_bearer_token(expected, auth_hdr) {
        mstate
            .runtime
            .metrics
            .record_admin_auth_failure(ServerAuthSurface::Metrics);
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer realm=\"lanlock-metrics\"")],
            "unauthorized\n",
        )
            .into_response();
    }

    let payload = mstate.runtime.metrics.render(&mstate.runtime);
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, PROMETHEUS_CONTENT_TYPE),
            (header::CACHE_CONTROL, "no-store"),
        ],
        payload,
    )
        .into_response()
}

async fn metrics_livez_handler(
    State(mstate): State<ServerMetricsRouterState>,
) -> impl IntoResponse {
    livez_handler(State(mstate.runtime)).await
}

async fn metrics_readyz_handler(
    State(mstate): State<ServerMetricsRouterState>,
) -> impl IntoResponse {
    readyz_handler(State(mstate.runtime)).await
}

/// Build the dedicated `lanlock-server` monitoring Axum router (`/metrics`, `/livez`, `/readyz`).
pub fn build_server_metrics_router(
    state: Arc<ServerRuntimeState>,
    auth_token: Option<Zeroizing<String>>,
) -> Router {
    let mstate = ServerMetricsRouterState {
        runtime: state,
        auth_token: auth_token.map(Arc::new),
    };
    Router::new()
        .route("/metrics", get(server_metrics_handler))
        .route("/livez", get(metrics_livez_handler))
        .route("/readyz", get(metrics_readyz_handler))
        .with_state(mstate)
}

/// Spawn the dedicated, opt-in HTTP or HTTPS Prometheus metrics listener (`FR-057`).
pub async fn spawn_server_metrics_listener(
    cfg: MetricsListenerConfig,
    state: Arc<ServerRuntimeState>,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let app = build_server_metrics_router(state, cfg.auth_token);
    if let (Some(cert_pem), Some(key_pem)) = (cfg.tls_cert_pem, cfg.tls_key_pem) {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let tls_config =
            axum_server::tls_rustls::RustlsConfig::from_pem(cert_pem, key_pem.to_vec()).await?;
        let std_listener = std::net::TcpListener::bind(cfg.bind_addr)?;
        std_listener.set_nonblocking(true)?;
        let local_addr = std_listener.local_addr()?;
        let handle = tokio::spawn(async move {
            let _ = axum_server::from_tcp_rustls(std_listener, tls_config)
                .serve(app.into_make_service())
                .await;
        });
        Ok((local_addr, handle))
    } else {
        let listener = tokio::net::TcpListener::bind(cfg.bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok((local_addr, handle))
    }
}

/// Spawn an optional lightweight HTTP health-only listener (`/livez` and `/readyz` only) for
/// headless deployments that disable both Web UI and Prometheus metrics (`FR-053`).
pub async fn spawn_server_health_http(
    bind_addr: SocketAddr,
    state: Arc<ServerRuntimeState>,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let app = Router::new()
        .route("/livez", get(livez_handler))
        .route("/readyz", get(readyz_handler))
        .with_state(state);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((local_addr, handle))
}
