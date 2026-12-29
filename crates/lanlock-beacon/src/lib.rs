pub mod admin;
pub mod asn;
pub mod handler;
pub mod metrics;

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    extract::{Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
    Router,
};
use ed25519_dalek::SigningKey;
use ipnet::IpNet;
use lanlock_core::{
    audit::{AuditEvent, AuditSink, ChainedAuditSigner},
    ratelimit::MonotonicRateLimiter,
    store::BeaconStore,
    tokens::EnrollmentTokenStore,
};
use lanlock_proto::{
    crypto::Secret32,
    handshake::{SessionCipher, DEFAULT_CHALLENGE_TTL},
};

use crate::{
    asn::AsnResolver,
    metrics::{livez_handler, readyz_handler, BeaconAuthSurface, BeaconMetrics},
};

pub struct PendingBeaconChallenge {
    pub client_id: [u8; 16],
    pub client_nonce: [u8; 32],
    pub observed_source_ip: IpAddr,
    pub observed_asn: u32,
    pub beacon_transcript_1: [u8; 32],
    pub cipher: SessionCipher,
}

/// Monotonic-TTL single-use challenge table supporting both O(1) hint lookup and AEAD trial match.
pub struct BeaconChallengeTable {
    ttl: Duration,
    entries: HashMap<[u8; 32], (Instant, PendingBeaconChallenge)>,
}

impl BeaconChallengeTable {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: HashMap::new(),
        }
    }

    pub fn prune_expired(&mut self) {
        let now = Instant::now();
        self.entries
            .retain(|_, (created, _)| now.saturating_duration_since(*created) <= self.ttl);
    }

    pub fn insert(&mut self, nonce: [u8; 32], pending: PendingBeaconChallenge) {
        self.prune_expired();
        self.entries.insert(nonce, (Instant::now(), pending));
    }

    pub fn consume_matching<F, R>(
        &mut self,
        hint: Option<[u8; 32]>,
        mut matcher: F,
    ) -> Option<([u8; 32], PendingBeaconChallenge, R)>
    where
        F: FnMut(&mut PendingBeaconChallenge) -> Option<R>,
    {
        self.prune_expired();
        if let Some(nonce) = hint {
            if let Some((_, mut pending)) = self.entries.remove(&nonce) {
                if let Some(res) = matcher(&mut pending) {
                    return Some((nonce, pending, res));
                }
                // Wrong/tampered ciphertext against hinted challenge: keep consumed (single-use)
                return None;
            }
            return None;
        }

        let mut matched_key = None;
        let mut matched_res = None;
        for (&nonce, (_, pending)) in self.entries.iter_mut() {
            if let Some(res) = matcher(pending) {
                matched_key = Some(nonce);
                matched_res = Some(res);
                break;
            }
        }
        if let (Some(k), Some(res)) = (matched_key, matched_res) {
            if let Some((_, pending)) = self.entries.remove(&k) {
                return Some((k, pending, res));
            }
        }
        None
    }
}

pub struct BeaconRuntimeState {
    pub beacon_id: String,
    pub beacon_sk: SigningKey,
    pub storage_key: Secret32,
    pub store: Arc<dyn BeaconStore>,
    pub audit: Arc<dyn AuditSink>,
    pub audit_signer: Arc<ChainedAuditSigner>,
    pub asn_resolver: Arc<dyn AsnResolver>,
    pub rate_limiter: Arc<MonotonicRateLimiter>,
    pub challenges: Arc<Mutex<BeaconChallengeTable>>,
    pub trusted_proxies: Vec<IpNet>,
    pub started_at: Instant,
    pub token_store: Arc<EnrollmentTokenStore>,
    pub metrics: Arc<BeaconMetrics>,
}

impl BeaconRuntimeState {
    pub fn new(
        beacon_id: String,
        beacon_sk: SigningKey,
        storage_key: Secret32,
        store: Arc<dyn BeaconStore>,
        audit: Arc<dyn AuditSink>,
        asn_resolver: Arc<dyn AsnResolver>,
    ) -> Self {
        let existing_audits = store.list_audits().unwrap_or_default();
        let audit_signer = Arc::new(ChainedAuditSigner::from_existing(
            beacon_sk.clone(),
            &existing_audits,
        ));
        Self {
            beacon_id,
            beacon_sk,
            storage_key,
            store,
            audit,
            audit_signer,
            asn_resolver,
            rate_limiter: Arc::new(MonotonicRateLimiter::new(Duration::from_secs(60), 120)),
            challenges: Arc::new(Mutex::new(BeaconChallengeTable::new(DEFAULT_CHALLENGE_TTL))),
            trusted_proxies: Vec::new(),
            started_at: Instant::now(),
            token_store: Arc::new(EnrollmentTokenStore::new()),
            metrics: Arc::new(BeaconMetrics::new()),
        }
    }

    pub fn monotonic_ms(&self) -> u64 {
        self.started_at.elapsed().as_millis() as u64
    }

    pub fn record_audit(&self, event: AuditEvent) {
        let sealed = self.audit_signer.seal(event);
        let _ = self.store.append_audit(&sealed);
        self.audit.record(sealed);
    }
}

async fn beacon_admin_auth_metrics_middleware(
    State(state): State<Arc<BeaconRuntimeState>>,
    req: Request,
    next: Next,
) -> Response {
    let is_admin_path = req.uri().path().starts_with("/v1/admin/");
    let resp = next.run(req).await;
    if is_admin_path && resp.status() == StatusCode::UNAUTHORIZED {
        state
            .metrics
            .record_admin_auth_failure(BeaconAuthSurface::AdminApi);
    }
    resp
}

pub fn build_router(state: Arc<BeaconRuntimeState>) -> Router {
    Router::new()
        .route("/livez", get(livez_handler))
        .route("/readyz", get(readyz_handler))
        .route("/v1/beacon/exchange", post(handler::exchange_handler))
        .route("/v1/admin/enroll", post(admin::enroll_handler))
        .route("/v1/admin/rotate", post(admin::rotate_handler))
        .route("/v1/admin/revoke", post(admin::revoke_handler))
        .route("/v1/admin/panic/arm", post(admin::panic_arm_handler))
        .route("/v1/admin/panic/clear", post(admin::panic_clear_handler))
        .route("/v1/admin/deadman/set", post(admin::deadman_set_handler))
        .route(
            "/v1/admin/deadman/status",
            get(admin::deadman_status_handler),
        )
        .route(
            "/v1/admin/clients/reauthorize",
            post(admin::reauthorize_handler),
        )
        .route(
            "/v1/admin/policy/duress",
            post(admin::duress_policy_handler),
        )
        .route("/v1/admin/audit/export", get(admin::audit_export_handler))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            beacon_admin_auth_metrics_middleware,
        ))
        .with_state(state)
}

/// Spawn beacon HTTP server (for TLS-terminating reverse proxies or local integration tests).
pub async fn spawn_beacon_http(
    bind_addr: SocketAddr,
    state: Arc<BeaconRuntimeState>,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let app = build_router(state).into_make_service_with_connect_info::<SocketAddr>();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((local_addr, handle))
}

/// Spawn beacon HTTPS server with native `rustls` TLS termination (`axum-server`).
pub async fn spawn_beacon_https_pem(
    bind_addr: SocketAddr,
    cert_pem: Vec<u8>,
    key_pem: Vec<u8>,
    state: Arc<BeaconRuntimeState>,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let tls_config = axum_server::tls_rustls::RustlsConfig::from_pem(cert_pem, key_pem).await?;
    let std_listener = std::net::TcpListener::bind(bind_addr)?;
    std_listener.set_nonblocking(true)?;
    let local_addr = std_listener.local_addr()?;
    let app = build_router(state).into_make_service_with_connect_info::<SocketAddr>();
    let handle = tokio::spawn(async move {
        let _ = axum_server::from_tcp_rustls(std_listener, tls_config)
            .serve(app)
            .await;
    });
    Ok((local_addr, handle))
}
