pub mod admin;
pub mod relay;
pub mod session;

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{atomic::AtomicU64, Arc, Mutex},
    time::{Duration, Instant},
};

use ed25519_dalek::{SigningKey, VerifyingKey};
use lanlock_core::{
    audit::{AuditEvent, AuditSink, ChainedAuditSigner},
    ratelimit::MonotonicRateLimiter,
    store::ServerStore,
    tokens::EnrollmentTokenStore,
};
use lanlock_proto::{
    crypto::Secret32,
    error::{CAP_BEACON_RELAY, CAP_CORE_UNLOCK_V1, CAP_DURESS_TOKENS},
    handshake::{ChallengeCache, DEFAULT_CHALLENGE_TTL},
};
use tokio::net::TcpListener;

pub struct PendingServerChallenge {
    pub client_id: [u8; 16],
    pub client_nonce: [u8; 32],
    pub transcript_1: [u8; 32],
}

pub struct ServerRuntimeState {
    pub server_id: String,
    pub server_sk: SigningKey,
    pub storage_key: Secret32,
    pub capabilities: u32,
    pub store: Arc<dyn ServerStore>,
    pub audit: Arc<dyn AuditSink>,
    pub audit_signer: Arc<ChainedAuditSigner>,
    pub rate_limiter: Arc<MonotonicRateLimiter>,
    pub challenges: Arc<Mutex<ChallengeCache<PendingServerChallenge>>>,
    pub extra_beacon_pks: HashMap<String, VerifyingKey>,
    pub canary_pks: HashMap<String, VerifyingKey>,
    pub http_client: reqwest::Client,
    pub started_at: Instant,
    pub token_epoch: AtomicU64,
    pub token_store: Arc<EnrollmentTokenStore>,
}

impl ServerRuntimeState {
    pub fn new(
        server_id: String,
        server_sk: SigningKey,
        storage_key: Secret32,
        store: Arc<dyn ServerStore>,
        audit: Arc<dyn AuditSink>,
    ) -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let existing_audits = store.list_audits().unwrap_or_default();
        let audit_signer = Arc::new(ChainedAuditSigner::from_existing(
            server_sk.clone(),
            &existing_audits,
        ));
        Self {
            server_id,
            server_sk,
            storage_key,
            capabilities: CAP_CORE_UNLOCK_V1 | CAP_BEACON_RELAY | CAP_DURESS_TOKENS,
            store,
            audit,
            audit_signer,
            rate_limiter: Arc::new(MonotonicRateLimiter::new(Duration::from_secs(60), 120)),
            challenges: Arc::new(Mutex::new(ChallengeCache::new(DEFAULT_CHALLENGE_TTL))),
            extra_beacon_pks: HashMap::new(),
            canary_pks: HashMap::new(),
            http_client: reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .build()
                .expect("failed to build reqwest client"),
            started_at: Instant::now(),
            token_epoch: AtomicU64::new(0),
            token_store: Arc::new(EnrollmentTokenStore::new()),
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

/// Bind and spawn the LAN Lock TCP server, returning the bound address and join handle.
pub async fn spawn_server(
    bind_addr: SocketAddr,
    state: Arc<ServerRuntimeState>,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        while let Ok((stream, _peer)) = listener.accept().await {
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                session::handle_tcp_session(stream, st).await;
            });
        }
    });
    Ok((local_addr, handle))
}
