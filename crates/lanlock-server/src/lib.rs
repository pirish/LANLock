pub mod admin;
pub mod appliance;
pub mod auth;
pub mod backup;
pub mod esp32;
pub mod health;
pub mod management;
pub mod metrics;
pub mod relay;
pub mod session;
pub mod watchdog_client;
pub mod webui;

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{atomic::AtomicU64, Arc, Mutex, RwLock},
    time::{Duration, Instant},
};

use ed25519_dalek::{SigningKey, VerifyingKey};
use lanlock_core::{
    appliance::{ApplianceMetaRecord, SessionSecurityConfig, DEFAULT_AUDIT_MAX_ENTRIES},
    audit::{sign_audit_checkpoint, AuditEvent, AuditSink, ChainedAuditSigner},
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
use zeroize::Zeroizing;

use crate::{
    appliance::AppliancePaths,
    auth::{LoginThrottleState, WebSessionStore},
    metrics::ServerMetrics,
    watchdog_client::WatchdogClientTracker,
};

pub struct PendingServerChallenge {
    pub client_id: [u8; 16],
    pub client_nonce: [u8; 32],
    pub transcript_1: [u8; 32],
}

struct RuntimeKeyMaterial {
    server_id: String,
    server_sk: SigningKey,
    storage_key: Secret32,
    audit_signer: Arc<ChainedAuditSigner>,
    tls_cert_pem: Vec<u8>,
    tls_key_pem: Vec<u8>,
}

pub struct ServerRuntimeState {
    keys: RwLock<RuntimeKeyMaterial>,
    pub capabilities: u32,
    pub store: Arc<dyn ServerStore>,
    pub audit: Arc<dyn AuditSink>,
    pub rate_limiter: Arc<MonotonicRateLimiter>,
    pub challenges: Arc<Mutex<ChallengeCache<PendingServerChallenge>>>,
    pub extra_beacon_pks: HashMap<String, VerifyingKey>,
    pub canary_pks: HashMap<String, VerifyingKey>,
    pub http_client: reqwest::Client,
    pub started_at: Instant,
    pub token_epoch: AtomicU64,
    pub token_store: Arc<EnrollmentTokenStore>,
    pub sessions: Arc<WebSessionStore>,
    pub login_throttle: Arc<LoginThrottleState>,
    pub data_paths: Option<AppliancePaths>,
    /// Single-use console setup token active ONLY when started uninitialized with `--allow-web-init`.
    pub pending_web_init_token: Mutex<Option<Zeroizing<String>>>,
    /// Optional Watchdog pairing, heartbeat client, and read-only Web UI telemetry (`FR-036`, `FR-044`).
    pub watchdog: Arc<WatchdogClientTracker>,
    /// Bounded-cardinality Prometheus metrics registry (`FR-053`, `FR-054`).
    pub metrics: Arc<ServerMetrics>,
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
            keys: RwLock::new(RuntimeKeyMaterial {
                server_id,
                server_sk,
                storage_key,
                audit_signer,
                tls_cert_pem: Vec::new(),
                tls_key_pem: Vec::new(),
            }),
            capabilities: CAP_CORE_UNLOCK_V1 | CAP_BEACON_RELAY | CAP_DURESS_TOKENS,
            store,
            audit,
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
            sessions: Arc::new(WebSessionStore::new()),
            login_throttle: Arc::new(LoginThrottleState::new()),
            data_paths: None,
            pending_web_init_token: Mutex::new(None),
            watchdog: Arc::new(WatchdogClientTracker::new()),
            metrics: Arc::new(ServerMetrics::new()),
        }
    }

    pub fn with_appliance_context(
        mut self,
        paths: AppliancePaths,
        tls_cert_pem: Vec<u8>,
        tls_key_pem: Vec<u8>,
        pending_web_init_token: Option<Zeroizing<String>>,
    ) -> Self {
        {
            let mut k = self.keys.write().expect("keys rwlock poisoned");
            k.tls_cert_pem = tls_cert_pem;
            k.tls_key_pem = tls_key_pem;
        }
        self.data_paths = Some(paths);
        self.pending_web_init_token = Mutex::new(pending_web_init_token);
        self
    }

    /// Returns `true` when the server is waiting for first-run `--allow-web-init` setup completion.
    pub fn is_uninitialized(&self) -> bool {
        self.pending_web_init_token
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(false)
    }

    pub fn server_id(&self) -> String {
        self.keys
            .read()
            .expect("keys rwlock poisoned")
            .server_id
            .clone()
    }

    pub fn server_sk(&self) -> SigningKey {
        self.keys
            .read()
            .expect("keys rwlock poisoned")
            .server_sk
            .clone()
    }

    pub fn storage_key(&self) -> Secret32 {
        self.keys
            .read()
            .expect("keys rwlock poisoned")
            .storage_key
            .clone()
    }

    pub fn tls_pems(&self) -> (Vec<u8>, Vec<u8>) {
        let k = self.keys.read().expect("keys rwlock poisoned");
        (k.tls_cert_pem.clone(), k.tls_key_pem.clone())
    }

    /// Atomically hot-swap identity key, vault key, TLS PEMs, and re-anchored audit signer
    /// after live `/setup` or `/backup/restore` (`U1`).
    pub fn reload_identity_and_keys(
        &self,
        server_id: String,
        server_sk: SigningKey,
        storage_key: Secret32,
        tls_cert_pem: Vec<u8>,
        tls_key_pem: Vec<u8>,
        invalidate_sessions: bool,
    ) {
        let existing_audits = self.store.list_audits().unwrap_or_default();
        let new_signer = Arc::new(ChainedAuditSigner::from_existing(
            server_sk.clone(),
            &existing_audits,
        ));
        {
            let mut k = self.keys.write().expect("keys rwlock poisoned");
            k.server_id = server_id;
            k.server_sk = server_sk;
            k.storage_key = storage_key;
            k.audit_signer = new_signer;
            k.tls_cert_pem = tls_cert_pem;
            k.tls_key_pem = tls_key_pem;
        }
        if invalidate_sessions {
            self.sessions.revoke_all();
        }
    }

    pub fn is_initialized(&self) -> bool {
        self.store
            .get_appliance_meta()
            .ok()
            .flatten()
            .is_some_and(|m| m.initialized)
    }

    pub fn appliance_meta(&self) -> Option<ApplianceMetaRecord> {
        self.store.get_appliance_meta().ok().flatten()
    }

    pub fn session_security(&self) -> SessionSecurityConfig {
        self.appliance_meta()
            .map(|m| m.session_security)
            .unwrap_or_else(SessionSecurityConfig::strict)
    }

    pub fn audit_max_entries(&self) -> usize {
        self.appliance_meta()
            .map(|m| m.audit_max_entries)
            .unwrap_or(DEFAULT_AUDIT_MAX_ENTRIES)
    }

    pub fn monotonic_ms(&self) -> u64 {
        self.started_at.elapsed().as_millis() as u64
    }

    /// Seal an audit entry into the hash-chained + Ed25519-signed log and enforce SD-card-friendly
    /// bounded retention (10% hysteresis batch pruning with node-signed `AuditCheckpoint`, `FR-031`).
    pub fn record_audit(&self, event: AuditEvent) {
        let (signer, sk) = {
            let k = self.keys.read().expect("keys rwlock poisoned");
            (Arc::clone(&k.audit_signer), k.server_sk.clone())
        };
        let sealed = signer.seal(event);
        let _ = self.store.append_audit(&sealed);
        self.audit.record(sealed);

        let max_entries = self.audit_max_entries();
        if max_entries > 0 {
            let trigger_at = max_entries.saturating_add((max_entries / 10).max(1));
            if let Ok(all) = self.store.list_audits() {
                if all.len() >= trigger_at {
                    let drop_cnt = all.len().saturating_sub(max_entries);
                    if drop_cnt > 0 {
                        let last_pruned = &all[drop_cnt - 1];
                        if let Ok(cp) =
                            sign_audit_checkpoint(&sk, last_pruned.seq, &last_pruned.entry_hash_hex)
                        {
                            let _ = self.store.prune_audits_keep_newest(max_entries, cp);
                        }
                    }
                }
            }
        }
    }
}

/// Bind and spawn the LAN Lock `:7443` `CORE_UNLOCK_V1` TCP server (strictly isolated from Web UI).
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

/// Bind and spawn the dedicated HTTPS Management Web UI (`--webui-bind`, strictly isolated from `:7443`).
pub async fn spawn_server_webui_https(
    bind_addr: SocketAddr,
    cert_pem: Vec<u8>,
    key_pem: Vec<u8>,
    state: Arc<ServerRuntimeState>,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let tls_config = axum_server::tls_rustls::RustlsConfig::from_pem(cert_pem, key_pem).await?;
    let std_listener = std::net::TcpListener::bind(bind_addr)?;
    std_listener.set_nonblocking(true)?;
    let local_addr = std_listener.local_addr()?;
    let app = webui::build_webui_router(state).into_make_service_with_connect_info::<SocketAddr>();
    let handle = tokio::spawn(async move {
        let _ = axum_server::from_tcp_rustls(std_listener, tls_config)
            .serve(app)
            .await;
    });
    Ok((local_addr, handle))
}
