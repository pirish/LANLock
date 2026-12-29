//! Off-Site Beacon Prometheus `/metrics` registry, dedicated HTTP/HTTPS monitoring listener,
//! and lightweight unauthenticated `/livez` + `/readyz` health probes (`FR-053`, `FR-055`,
//! `FR-057`–`FR-060`).

use std::{net::SocketAddr, sync::Arc, time::Duration};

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
        MetricsListenerConfig, ProbeResponse, PromWriter, PROMETHEUS_CONTENT_TYPE,
    },
    model::{DeadManState, DuressAction, PanicScope},
};
use zeroize::Zeroizing;

use crate::BeaconRuntimeState;

const SERVICE_NAME: &str = "lanlock-beacon";
const SERVICE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum BeaconShareOutcome {
    Granted = 0,
    DeniedPanic = 1,
    DeniedDeadman = 2,
    DeniedUnauthorized = 3,
    ReplayRejected = 4,
    RateLimited = 5,
    Error = 6,
}

impl BeaconShareOutcome {
    pub const ALL: [BeaconShareOutcome; 7] = [
        BeaconShareOutcome::Granted,
        BeaconShareOutcome::DeniedPanic,
        BeaconShareOutcome::DeniedDeadman,
        BeaconShareOutcome::DeniedUnauthorized,
        BeaconShareOutcome::ReplayRejected,
        BeaconShareOutcome::RateLimited,
        BeaconShareOutcome::Error,
    ];

    pub const fn as_label(self) -> &'static str {
        match self {
            BeaconShareOutcome::Granted => "granted",
            BeaconShareOutcome::DeniedPanic => "denied_panic",
            BeaconShareOutcome::DeniedDeadman => "denied_deadman",
            BeaconShareOutcome::DeniedUnauthorized => "denied_unauthorized",
            BeaconShareOutcome::ReplayRejected => "replay_rejected",
            BeaconShareOutcome::RateLimited => "rate_limited",
            BeaconShareOutcome::Error => "error",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum BeaconAuthSurface {
    AdminApi = 0,
    Metrics = 1,
}

impl BeaconAuthSurface {
    pub const ALL: [BeaconAuthSurface; 2] =
        [BeaconAuthSurface::AdminApi, BeaconAuthSurface::Metrics];

    pub const fn as_label(self) -> &'static str {
        match self {
            BeaconAuthSurface::AdminApi => "admin_api",
            BeaconAuthSurface::Metrics => "metrics",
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

/// Bounded-cardinality, non-blocking Prometheus metrics registry for `lanlock-beacon`.
pub struct BeaconMetrics {
    start_time_unix_secs: u64,
    share_requests: [AtomicCounter; 7],
    share_durations: [AtomicHistogram; 7],
    duress_directives: [AtomicCounter; 3],
    admin_auth_failures: [AtomicCounter; 2],
}

impl Default for BeaconMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl BeaconMetrics {
    pub fn new() -> Self {
        Self {
            start_time_unix_secs: unix_now_seconds(),
            share_requests: std::array::from_fn(|_| AtomicCounter::new()),
            share_durations: std::array::from_fn(|_| AtomicHistogram::new()),
            duress_directives: std::array::from_fn(|_| AtomicCounter::new()),
            admin_auth_failures: std::array::from_fn(|_| AtomicCounter::new()),
        }
    }

    pub fn record_share_request(&self, outcome: BeaconShareOutcome, duration: Duration) {
        let idx = outcome as usize;
        self.share_requests[idx].inc();
        self.share_durations[idx].observe_duration(duration);
    }

    pub fn record_duress_directive(&self, action: DuressAction) {
        self.duress_directives[duress_action_index(action)].inc();
    }

    pub fn record_admin_auth_failure(&self, surface: BeaconAuthSurface) {
        self.admin_auth_failures[surface as usize].inc();
    }

    /// Render the complete Prometheus text format 0.0.4 exposition payload (`FR-055`, `FR-060`).
    /// Active panic and dead-man lockdown indicators are read live from `BeaconStore` on scrape.
    pub fn render(&self, state: &BeaconRuntimeState) -> String {
        let mut w = PromWriter::new();
        w.write_common_service_info(SERVICE_NAME, SERVICE_VERSION, self.start_time_unix_secs);

        w.family(
            "lanlock_beacon_share_requests_total",
            "Total off-site beacon share-release requests handled, by outcome.",
            "counter",
        );
        for o in BeaconShareOutcome::ALL {
            w.sample_u64(
                "lanlock_beacon_share_requests_total",
                &[("outcome", o.as_label())],
                self.share_requests[o as usize].get(),
            );
        }

        w.family(
            "lanlock_beacon_share_request_duration_seconds",
            "Off-site beacon share-release processing duration in seconds, by outcome.",
            "histogram",
        );
        for o in BeaconShareOutcome::ALL {
            let snap = self.share_durations[o as usize].snapshot();
            w.histogram_series(
                "lanlock_beacon_share_request_duration_seconds",
                &[("outcome", o.as_label())],
                &snap,
            );
        }

        // Live persisted panic & dead-man lockdown gauges (`FR-060`)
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
            "lanlock_beacon_panic_active",
            "Whether panic mode is currently active on the off-site beacon (1 = active, 0 = inactive).",
            "gauge",
        );
        w.sample_u64(
            "lanlock_beacon_panic_active",
            &[("scope", "global")],
            u64::from(global_panic),
        );
        w.sample_u64(
            "lanlock_beacon_panic_active",
            &[("scope", "client_group")],
            u64::from(group_panic),
        );

        let clients = state.store.list_clients().unwrap_or_default();
        let deadman_active = clients.iter().any(|c| {
            matches!(
                c.deadman_state,
                DeadManState::Lockdown | DeadManState::PanicDuress
            )
        });
        w.family(
            "lanlock_beacon_deadman_lockdown_active",
            "Whether any dead-man switch lockdown is currently active on the off-site beacon (1 = active, 0 = inactive).",
            "gauge",
        );
        w.sample_u64(
            "lanlock_beacon_deadman_lockdown_active",
            &[],
            u64::from(deadman_active),
        );

        w.family(
            "lanlock_beacon_duress_directives_total",
            "Total signed duress directives emitted by the off-site beacon, by action.",
            "counter",
        );
        for (i, label) in DURESS_ACTION_LABELS.iter().enumerate() {
            w.sample_u64(
                "lanlock_beacon_duress_directives_total",
                &[("action", label)],
                self.duress_directives[i].get(),
            );
        }

        w.family(
            "lanlock_beacon_admin_auth_failures_total",
            "Total rejected authentication attempts across off-site beacon admin and metrics surfaces.",
            "counter",
        );
        for s in BeaconAuthSurface::ALL {
            w.sample_u64(
                "lanlock_beacon_admin_auth_failures_total",
                &[("surface", s.as_label())],
                self.admin_auth_failures[s as usize].get(),
            );
        }

        w.finish()
    }
}

/// Unauthenticated liveness probe (`GET /livez`, `FR-053`).
pub async fn livez_handler(State(state): State<Arc<BeaconRuntimeState>>) -> impl IntoResponse {
    let body = ProbeResponse::alive(
        SERVICE_NAME,
        SERVICE_VERSION,
        state.started_at.elapsed().as_secs(),
    );
    (StatusCode::OK, Json(body))
}

/// Unauthenticated readiness probe (`GET /readyz`, `FR-053`).
pub async fn readyz_handler(State(state): State<Arc<BeaconRuntimeState>>) -> impl IntoResponse {
    let uptime = state.started_at.elapsed().as_secs();
    if state.store.list_panic_states().is_err() {
        let body =
            ProbeResponse::not_ready(SERVICE_NAME, SERVICE_VERSION, uptime, "store_unavailable");
        return (StatusCode::SERVICE_UNAVAILABLE, Json(body));
    }
    let body = ProbeResponse::ready(SERVICE_NAME, SERVICE_VERSION, uptime);
    (StatusCode::OK, Json(body))
}

#[derive(Clone)]
struct BeaconMetricsRouterState {
    runtime: Arc<BeaconRuntimeState>,
    auth_token: Option<Arc<Zeroizing<String>>>,
}

async fn beacon_metrics_handler(
    State(mstate): State<BeaconMetricsRouterState>,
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
            .record_admin_auth_failure(BeaconAuthSurface::Metrics);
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
    State(mstate): State<BeaconMetricsRouterState>,
) -> impl IntoResponse {
    livez_handler(State(mstate.runtime)).await
}

async fn metrics_readyz_handler(
    State(mstate): State<BeaconMetricsRouterState>,
) -> impl IntoResponse {
    readyz_handler(State(mstate.runtime)).await
}

/// Build the dedicated `lanlock-beacon` monitoring Axum router (`/metrics`, `/livez`, `/readyz`).
pub fn build_beacon_metrics_router(
    state: Arc<BeaconRuntimeState>,
    auth_token: Option<Zeroizing<String>>,
) -> Router {
    let mstate = BeaconMetricsRouterState {
        runtime: state,
        auth_token: auth_token.map(Arc::new),
    };
    Router::new()
        .route("/metrics", get(beacon_metrics_handler))
        .route("/livez", get(metrics_livez_handler))
        .route("/readyz", get(metrics_readyz_handler))
        .with_state(mstate)
}

/// Spawn the dedicated, opt-in HTTP or HTTPS Prometheus metrics listener for `lanlock-beacon`.
pub async fn spawn_beacon_metrics_listener(
    cfg: MetricsListenerConfig,
    state: Arc<BeaconRuntimeState>,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let app = build_beacon_metrics_router(state, cfg.auth_token);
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
