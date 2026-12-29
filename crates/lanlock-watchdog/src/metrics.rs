//! Verification Watchdog Prometheus `/metrics` registry, dedicated HTTP/HTTPS monitoring
//! listener, and lightweight unauthenticated `/livez` + `/readyz` health probes (`FR-053`,
//! `FR-056`–`FR-060`).

use std::{collections::HashMap, net::SocketAddr, sync::Arc};

use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use chrono::{DateTime, Utc};
use lanlock_core::metrics::{
    unix_now_seconds, verify_metrics_bearer_token, AtomicCounter, MetricsListenerConfig,
    ProbeResponse, PromWriter, PROMETHEUS_CONTENT_TYPE,
};
use zeroize::Zeroizing;

use crate::{
    alerts::AlertEventKind,
    model::{DeadManTargetKind, DeliveryStatus, WatchdogState},
    WatchdogRuntimeState,
};

const SERVICE_NAME: &str = "lanlock-watchdog";
const SERVICE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum WatchdogCheckinOutcome {
    Accepted = 0,
    RejectedAuth = 1,
    RejectedReplay = 2,
    RejectedSource = 3,
    RejectedWhileTripped = 4,
    RateLimited = 5,
    Error = 6,
}

impl WatchdogCheckinOutcome {
    pub const ALL: [WatchdogCheckinOutcome; 7] = [
        WatchdogCheckinOutcome::Accepted,
        WatchdogCheckinOutcome::RejectedAuth,
        WatchdogCheckinOutcome::RejectedReplay,
        WatchdogCheckinOutcome::RejectedSource,
        WatchdogCheckinOutcome::RejectedWhileTripped,
        WatchdogCheckinOutcome::RateLimited,
        WatchdogCheckinOutcome::Error,
    ];

    pub const fn as_label(self) -> &'static str {
        match self {
            WatchdogCheckinOutcome::Accepted => "accepted",
            WatchdogCheckinOutcome::RejectedAuth => "rejected_auth",
            WatchdogCheckinOutcome::RejectedReplay => "rejected_replay",
            WatchdogCheckinOutcome::RejectedSource => "rejected_source",
            WatchdogCheckinOutcome::RejectedWhileTripped => "rejected_while_tripped",
            WatchdogCheckinOutcome::RateLimited => "rate_limited",
            WatchdogCheckinOutcome::Error => "error",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum WatchdogTargetKindClass {
    DnsTxt = 0,
    HttpsBeacon = 1,
    HttpsWebhook = 2,
}

impl WatchdogTargetKindClass {
    pub const ALL: [WatchdogTargetKindClass; 3] = [
        WatchdogTargetKindClass::DnsTxt,
        WatchdogTargetKindClass::HttpsBeacon,
        WatchdogTargetKindClass::HttpsWebhook,
    ];

    pub const fn as_label(self) -> &'static str {
        match self {
            WatchdogTargetKindClass::DnsTxt => "dns_txt",
            WatchdogTargetKindClass::HttpsBeacon => "https_beacon",
            WatchdogTargetKindClass::HttpsWebhook => "https_webhook",
        }
    }

    pub fn from_target_kind(kind: &DeadManTargetKind) -> Self {
        match kind {
            DeadManTargetKind::DnsCloudflare { .. }
            | DeadManTargetKind::DnsWebhook { .. }
            | DeadManTargetKind::DnsRfc2136 { .. } => WatchdogTargetKindClass::DnsTxt,
            DeadManTargetKind::HttpsBeacon { .. } => WatchdogTargetKindClass::HttpsBeacon,
            DeadManTargetKind::HttpsWebhook { .. } => WatchdogTargetKindClass::HttpsWebhook,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum WatchdogAuthSurface {
    AdminApi = 0,
    Metrics = 1,
}

impl WatchdogAuthSurface {
    pub const ALL: [WatchdogAuthSurface; 2] =
        [WatchdogAuthSurface::AdminApi, WatchdogAuthSurface::Metrics];

    pub const fn as_label(self) -> &'static str {
        match self {
            WatchdogAuthSurface::AdminApi => "admin_api",
            WatchdogAuthSurface::Metrics => "metrics",
        }
    }
}

/// Bounded-cardinality, non-blocking Prometheus metrics registry for `lanlock-watchdog`.
pub struct WatchdogMetrics {
    start_time_unix_secs: u64,
    checkins: [AtomicCounter; 7],
    /// `[kind][0 = success, 1 = error]`
    target_delivery_attempts: [[AtomicCounter; 2]; 3],
    /// `[0 = pre_trip_warning, 1 = delivery_failure][0 = success, 1 = error]`
    alerts: [[AtomicCounter; 2]; 2],
    admin_auth_failures: [AtomicCounter; 2],
}

impl Default for WatchdogMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl WatchdogMetrics {
    pub fn new() -> Self {
        Self {
            start_time_unix_secs: unix_now_seconds(),
            checkins: std::array::from_fn(|_| AtomicCounter::new()),
            target_delivery_attempts: std::array::from_fn(|_| {
                [AtomicCounter::new(), AtomicCounter::new()]
            }),
            alerts: std::array::from_fn(|_| [AtomicCounter::new(), AtomicCounter::new()]),
            admin_auth_failures: std::array::from_fn(|_| AtomicCounter::new()),
        }
    }

    pub fn record_checkin(&self, outcome: WatchdogCheckinOutcome) {
        self.checkins[outcome as usize].inc();
    }

    pub fn record_target_delivery_attempt(&self, kind: &DeadManTargetKind, success: bool) {
        let k = WatchdogTargetKindClass::from_target_kind(kind) as usize;
        let r = if success { 0 } else { 1 };
        self.target_delivery_attempts[k][r].inc();
    }

    pub fn record_alert_dispatch(&self, kind: AlertEventKind, delivered: usize, failed: usize) {
        let idx = match kind {
            AlertEventKind::PreTripWarning => Some(0),
            AlertEventKind::DeliveryFailure => Some(1),
            AlertEventKind::DeadmanTripped | AlertEventKind::AdminReset => None,
        };
        if let Some(i) = idx {
            if delivered > 0 {
                self.alerts[i][0].inc_by(delivered as u64);
            }
            if failed > 0 {
                self.alerts[i][1].inc_by(failed as u64);
            }
        }
    }

    pub fn record_admin_auth_failure(&self, surface: WatchdogAuthSurface) {
        self.admin_auth_failures[surface as usize].inc();
    }

    /// Render the complete Prometheus text format 0.0.4 exposition payload (`FR-056`, `FR-060`).
    /// Server states, monotonic silence countdowns, maintenance status, and target deliveries are
    /// read live from persisted SQLite + in-memory trackers so the very first scrape after restart
    /// is immediately accurate.
    pub fn render(&self, state: &WatchdogRuntimeState) -> String {
        let mut w = PromWriter::new();
        w.write_common_service_info(SERVICE_NAME, SERVICE_VERSION, self.start_time_unix_secs);

        let servers = state.store.list_servers().unwrap_or_default();
        let trackers_snap: HashMap<String, (u64, u64)> = state
            .trackers
            .lock()
            .map(|t| {
                t.iter()
                    .map(|(k, v)| (k.clone(), (v.remaining_secs, v.maintenance_remaining_secs)))
                    .collect()
            })
            .unwrap_or_default();
        let now = Utc::now();

        // 1. State machine one-hot gauge per monitored server (`FR-056`, `FR-060`)
        w.family(
            "lanlock_watchdog_state",
            "Current Watchdog state machine status for each monitored LAN Lock server (one-hot gauge).",
            "gauge",
        );
        for srv in &servers {
            for (st_label, matches) in [
                ("armed", srv.state == WatchdogState::Armed),
                ("warning", srv.state == WatchdogState::Warning),
                ("maintenance", srv.state == WatchdogState::Maintenance),
                ("tripped", srv.state == WatchdogState::Tripped),
            ] {
                w.sample_u64(
                    "lanlock_watchdog_state",
                    &[("server_id", &srv.server_id), ("state", st_label)],
                    u64::from(matches),
                );
            }
        }

        // 2. Remaining silence countdown seconds
        w.family(
            "lanlock_watchdog_silence_remaining_seconds",
            "Remaining silence countdown seconds before automatic dead-man trip for each monitored server.",
            "gauge",
        );
        for srv in &servers {
            let rem = if srv.state == WatchdogState::Tripped {
                0
            } else {
                trackers_snap
                    .get(&srv.server_id)
                    .map(|(r, _)| *r)
                    .unwrap_or(srv.remaining_secs_checkpoint)
            };
            w.sample_u64(
                "lanlock_watchdog_silence_remaining_seconds",
                &[("server_id", &srv.server_id)],
                rem,
            );
        }

        // 3. Elapsed seconds since last verified check-in
        w.family(
            "lanlock_watchdog_last_checkin_age_seconds",
            "Elapsed seconds since the last verified check-in from each monitored server.",
            "gauge",
        );
        for srv in &servers {
            let age_secs = srv
                .last_checkin_utc
                .as_deref()
                .and_then(|ts| DateTime::parse_from_rfc3339(ts).ok())
                .map(|dt| {
                    now.signed_duration_since(dt.with_timezone(&Utc))
                        .num_seconds()
                        .max(0) as u64
                })
                .unwrap_or(0);
            w.sample_u64(
                "lanlock_watchdog_last_checkin_age_seconds",
                &[("server_id", &srv.server_id)],
                age_secs,
            );
        }

        // 4. Maintenance active & remaining seconds
        w.family(
            "lanlock_watchdog_maintenance_active",
            "Whether an authenticated maintenance snooze window is currently active (1 = active, 0 = inactive).",
            "gauge",
        );
        for srv in &servers {
            w.sample_u64(
                "lanlock_watchdog_maintenance_active",
                &[("server_id", &srv.server_id)],
                u64::from(srv.state == WatchdogState::Maintenance),
            );
        }

        w.family(
            "lanlock_watchdog_maintenance_remaining_seconds",
            "Remaining seconds in the active maintenance snooze window for each monitored server.",
            "gauge",
        );
        for srv in &servers {
            let rem = if srv.state == WatchdogState::Maintenance {
                trackers_snap
                    .get(&srv.server_id)
                    .map(|(_, m)| *m)
                    .or_else(|| {
                        srv.maintenance
                            .as_ref()
                            .map(|m| m.remaining_secs_checkpoint)
                    })
                    .unwrap_or(0)
            } else {
                0
            };
            w.sample_u64(
                "lanlock_watchdog_maintenance_remaining_seconds",
                &[("server_id", &srv.server_id)],
                rem,
            );
        }

        // 5. Check-in request totals
        w.family(
            "lanlock_watchdog_checkins_total",
            "Total LAN Lock server verification check-ins processed by the Watchdog, by outcome.",
            "counter",
        );
        for o in WatchdogCheckinOutcome::ALL {
            w.sample_u64(
                "lanlock_watchdog_checkins_total",
                &[("outcome", o.as_label())],
                self.checkins[o as usize].get(),
            );
        }

        // 6. Per-configured dead-man target delivery status & pending retries
        let targets = state.store.list_all_targets().unwrap_or_default();
        let deliveries = state.store.list_deliveries().unwrap_or_default();
        let delivery_map: HashMap<uuid::Uuid, &crate::model::TargetDeliveryRecord> =
            deliveries.iter().map(|d| (d.target_id, d)).collect();

        w.family(
            "lanlock_watchdog_target_delivery_status",
            "Current delivery confirmation status for each configured dead-man switch target (one-hot gauge).",
            "gauge",
        );
        for t in &targets {
            let tid = t.target_id.to_string();
            let kind_label = WatchdogTargetKindClass::from_target_kind(&t.kind).as_label();
            let (is_pending, is_confirmed, is_failed) = match delivery_map.get(&t.target_id) {
                Some(d) => match d.status {
                    DeliveryStatus::Synced => (false, true, false),
                    DeliveryStatus::PendingRetry => {
                        if d.last_error.is_some() {
                            (true, false, true)
                        } else {
                            (true, false, false)
                        }
                    }
                    DeliveryStatus::Failed => (false, false, true),
                },
                None => (false, true, false),
            };
            for (st_label, active) in [
                ("pending", is_pending),
                ("confirmed", is_confirmed),
                ("failed", is_failed),
            ] {
                w.sample_u64(
                    "lanlock_watchdog_target_delivery_status",
                    &[
                        ("server_id", &t.server_id),
                        ("target_id", &tid),
                        ("kind", kind_label),
                        ("status", st_label),
                    ],
                    u64::from(active),
                );
            }
        }

        w.family(
            "lanlock_watchdog_target_delivery_attempts_total",
            "Total dead-man switch target update attempts by target channel class and result.",
            "counter",
        );
        for k in WatchdogTargetKindClass::ALL {
            w.sample_u64(
                "lanlock_watchdog_target_delivery_attempts_total",
                &[("kind", k.as_label()), ("result", "success")],
                self.target_delivery_attempts[k as usize][0].get(),
            );
            w.sample_u64(
                "lanlock_watchdog_target_delivery_attempts_total",
                &[("kind", k.as_label()), ("result", "error")],
                self.target_delivery_attempts[k as usize][1].get(),
            );
        }

        w.family(
            "lanlock_watchdog_target_pending_retries",
            "Number of pending retry attempts queued for each configured dead-man switch target (1 if retrying, 0 if synced).",
            "gauge",
        );
        for t in &targets {
            let tid = t.target_id.to_string();
            let kind_label = WatchdogTargetKindClass::from_target_kind(&t.kind).as_label();
            let pending = delivery_map
                .get(&t.target_id)
                .map(|d| u64::from(d.status != DeliveryStatus::Synced))
                .unwrap_or(0);
            w.sample_u64(
                "lanlock_watchdog_target_pending_retries",
                &[
                    ("server_id", &t.server_id),
                    ("target_id", &tid),
                    ("kind", kind_label),
                ],
                pending,
            );
        }

        // 7. Alert webhook delivery totals
        w.family(
            "lanlock_watchdog_alerts_total",
            "Total pre-trip warning and delivery-failure alert webhook dispatches by result.",
            "counter",
        );
        for (i, kind_label) in [(0usize, "pre_trip_warning"), (1usize, "delivery_failure")] {
            w.sample_u64(
                "lanlock_watchdog_alerts_total",
                &[("kind", kind_label), ("result", "success")],
                self.alerts[i][0].get(),
            );
            w.sample_u64(
                "lanlock_watchdog_alerts_total",
                &[("kind", kind_label), ("result", "error")],
                self.alerts[i][1].get(),
            );
        }

        // 8. Admin & metrics auth failures
        w.family(
            "lanlock_watchdog_admin_auth_failures_total",
            "Total rejected authentication attempts across Watchdog remote admin and metrics surfaces.",
            "counter",
        );
        for s in WatchdogAuthSurface::ALL {
            w.sample_u64(
                "lanlock_watchdog_admin_auth_failures_total",
                &[("surface", s.as_label())],
                self.admin_auth_failures[s as usize].get(),
            );
        }

        w.finish()
    }
}

/// Unauthenticated liveness probe (`GET /livez`, `FR-053`).
pub async fn livez_handler(State(state): State<Arc<WatchdogRuntimeState>>) -> impl IntoResponse {
    let body = ProbeResponse::alive(
        SERVICE_NAME,
        SERVICE_VERSION,
        state.started_at.elapsed().as_secs(),
    );
    (StatusCode::OK, Json(body))
}

/// Unauthenticated readiness probe (`GET /readyz`, `FR-053`).
pub async fn readyz_handler(State(state): State<Arc<WatchdogRuntimeState>>) -> impl IntoResponse {
    let uptime = state.started_at.elapsed().as_secs();
    if state.store.list_servers().is_err() {
        let body =
            ProbeResponse::not_ready(SERVICE_NAME, SERVICE_VERSION, uptime, "store_unavailable");
        return (StatusCode::SERVICE_UNAVAILABLE, Json(body));
    }
    let body = ProbeResponse::ready(SERVICE_NAME, SERVICE_VERSION, uptime);
    (StatusCode::OK, Json(body))
}

#[derive(Clone)]
struct WatchdogMetricsRouterState {
    runtime: Arc<WatchdogRuntimeState>,
    auth_token: Option<Arc<Zeroizing<String>>>,
}

async fn watchdog_metrics_handler(
    State(mstate): State<WatchdogMetricsRouterState>,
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
            .record_admin_auth_failure(WatchdogAuthSurface::Metrics);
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
    State(mstate): State<WatchdogMetricsRouterState>,
) -> impl IntoResponse {
    livez_handler(State(mstate.runtime)).await
}

async fn metrics_readyz_handler(
    State(mstate): State<WatchdogMetricsRouterState>,
) -> impl IntoResponse {
    readyz_handler(State(mstate.runtime)).await
}

/// Build the dedicated `lanlock-watchdog` monitoring Axum router (`/metrics`, `/livez`, `/readyz`).
pub fn build_watchdog_metrics_router(
    state: Arc<WatchdogRuntimeState>,
    auth_token: Option<Zeroizing<String>>,
) -> Router {
    let mstate = WatchdogMetricsRouterState {
        runtime: state,
        auth_token: auth_token.map(Arc::new),
    };
    Router::new()
        .route("/metrics", get(watchdog_metrics_handler))
        .route("/livez", get(metrics_livez_handler))
        .route("/readyz", get(metrics_readyz_handler))
        .with_state(mstate)
}

/// Spawn the dedicated, opt-in HTTP or HTTPS Prometheus metrics listener for `lanlock-watchdog`.
pub async fn spawn_watchdog_metrics_listener(
    cfg: MetricsListenerConfig,
    state: Arc<WatchdogRuntimeState>,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let app = build_watchdog_metrics_router(state, cfg.auth_token);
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
