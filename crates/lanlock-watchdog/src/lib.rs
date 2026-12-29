pub mod actuators;
pub mod alerts;
pub mod engine;
pub mod http;
pub mod metrics;
pub mod model;
pub mod protocol;
pub mod rfc2136;
pub mod store;

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Algorithm, Argon2, Params, Version,
};
use chrono::Utc;
use ed25519_dalek::SigningKey;
use ipnet::IpNet;
use lanlock_core::{
    audit::{AuditEvent, AuditSink, ChainedAuditSigner, MemoryAuditSink},
    ratelimit::MonotonicRateLimiter,
};
use lanlock_proto::{
    crypto::{generate_ed25519_keypair, generate_secret32, Secret32},
    handshake::ChallengeCache,
};
use rand_core::{OsRng, RngCore};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    engine::recover_state_on_startup,
    metrics::WatchdogMetrics,
    model::WatchdogMetaRecord,
    store::{SqliteWatchdogStore, WatchdogStore},
};

pub const DEFAULT_WATCHDOG_CHALLENGE_TTL: Duration = Duration::from_secs(30);

/// Zero-dependency source-IP-to-ASN resolver trait (`U2`, mirroring `lanlock-beacon`).
pub trait AsnResolver: Send + Sync {
    fn lookup_asn(&self, ip: IpAddr) -> u32;
}

#[derive(Default)]
pub struct TableAsnResolver {
    entries: Vec<(IpNet, u32)>,
}

impl TableAsnResolver {
    pub fn new(entries: Vec<(IpNet, u32)>) -> Self {
        Self { entries }
    }

    pub fn add_mapping(&mut self, net: IpNet, asn: u32) {
        self.entries.push((net, asn));
    }
}

impl AsnResolver for TableAsnResolver {
    fn lookup_asn(&self, ip: IpAddr) -> u32 {
        self.entries
            .iter()
            .find(|(net, _)| net.contains(&ip))
            .map(|(_, asn)| *asn)
            .unwrap_or(0)
    }
}

pub struct PendingWatchdogChallenge {
    pub server_id: String,
    pub watchdog_nonce_hex: String,
}

pub struct ServerMonotonicTracker {
    pub last_tick: Instant,
    pub last_checkpoint: Instant,
    pub remaining_secs: u64,
    pub maintenance_remaining_secs: u64,
}

pub struct WatchdogRuntimeState {
    pub watchdog_id: String,
    pub watchdog_sk: SigningKey,
    pub storage_key: Secret32,
    pub admin_token_hash: String,
    pub test_mode: bool,
    pub store: Arc<dyn WatchdogStore>,
    pub audit: Arc<dyn AuditSink>,
    pub audit_signer: Arc<ChainedAuditSigner>,
    pub asn_resolver: Arc<dyn AsnResolver>,
    pub rate_limiter: Arc<MonotonicRateLimiter>,
    pub challenges: Arc<Mutex<ChallengeCache<PendingWatchdogChallenge>>>,
    pub trackers: Arc<Mutex<HashMap<String, ServerMonotonicTracker>>>,
    pub http_client: reqwest::Client,
    pub started_at: Instant,
    pub metrics: Arc<WatchdogMetrics>,
}

impl WatchdogRuntimeState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        watchdog_id: String,
        watchdog_sk: SigningKey,
        storage_key: Secret32,
        admin_token_hash: String,
        test_mode: bool,
        store: Arc<dyn WatchdogStore>,
        audit: Arc<dyn AuditSink>,
        asn_resolver: Arc<dyn AsnResolver>,
    ) -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let existing = store.list_audits().unwrap_or_default();
        let audit_signer = Arc::new(ChainedAuditSigner::from_existing(
            watchdog_sk.clone(),
            &existing,
        ));
        let state = Self {
            watchdog_id,
            watchdog_sk,
            storage_key,
            admin_token_hash,
            test_mode,
            store,
            audit,
            audit_signer,
            asn_resolver,
            rate_limiter: Arc::new(MonotonicRateLimiter::new(Duration::from_secs(60), 240)),
            challenges: Arc::new(Mutex::new(ChallengeCache::new(
                DEFAULT_WATCHDOG_CHALLENGE_TTL,
            ))),
            trackers: Arc::new(Mutex::new(HashMap::new())),
            http_client: reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .expect("failed to build watchdog reqwest client"),
            started_at: Instant::now(),
            metrics: Arc::new(WatchdogMetrics::new()),
        };
        recover_state_on_startup(&state);
        state
    }

    pub fn monotonic_ms(&self) -> u64 {
        self.started_at.elapsed().as_millis() as u64
    }

    pub fn record_audit(&self, event: AuditEvent) {
        let sealed = self.audit_signer.seal(event);
        let _ = self.store.append_audit(sealed.clone());
        self.audit.record(sealed);
    }

    pub fn verify_admin_token(&self, candidate: &str) -> bool {
        verify_watchdog_admin_token(candidate, &self.admin_token_hash)
    }
}

fn watchdog_argon2() -> Argon2<'static> {
    let params = Params::new(19_456, 2, 1, None).expect("valid argon2 params");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

pub fn hash_watchdog_admin_token(token: &str) -> Result<String, String> {
    if token.trim().len() < 16 {
        return Err("watchdog admin token must be at least 16 characters".to_string());
    }
    let salt = SaltString::generate(&mut OsRng);
    watchdog_argon2()
        .hash_password(token.trim().as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| format!("argon2 hash error: {e}"))
}

pub fn verify_watchdog_admin_token(candidate: &str, stored_phc: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(stored_phc) else {
        return false;
    };
    watchdog_argon2()
        .verify_password(candidate.trim().as_bytes(), &parsed)
        .is_ok()
}

pub fn generate_random_admin_token() -> Zeroizing<String> {
    let mut raw = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(raw.as_mut());
    Zeroizing::new(hex::encode(raw.as_ref()))
}

#[derive(Debug, Clone)]
pub struct WatchdogPaths {
    pub data_dir: PathBuf,
    pub db_path: PathBuf,
    pub seed_path: PathBuf,
    pub storage_key_path: PathBuf,
}

impl WatchdogPaths {
    pub fn from_dir(data_dir: &Path) -> Self {
        Self {
            data_dir: data_dir.to_path_buf(),
            db_path: data_dir.join("watchdog.db"),
            seed_path: data_dir.join("watchdog_ed25519.seed"),
            storage_key_path: data_dir.join("storage.key"),
        }
    }
}

fn write_secret_0600(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
    }
    let tmp = path.with_extension(format!("tmp.{}", Uuid::new_v4()));
    std::fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    Ok(())
}

/// Initialize a standalone Watchdog data directory with unique Ed25519 identity, storage key,
/// SQLite WAL database, and independent Argon2id-hashed administrator credential (`FR-036`, `FR-041`).
pub fn init_watchdog_dir(
    data_dir: &Path,
    watchdog_id: String,
    admin_token_override: Option<String>,
    test_mode: bool,
    force: bool,
) -> Result<(WatchdogMetaRecord, SigningKey, Zeroizing<String>), String> {
    let paths = WatchdogPaths::from_dir(data_dir);
    if paths.seed_path.exists() && !force {
        return Err(format!(
            "watchdog already initialized at {} (pass --force to overwrite)",
            data_dir.display()
        ));
    }
    std::fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(data_dir, std::fs::Permissions::from_mode(0o700));
    }

    let sk = generate_ed25519_keypair();
    let storage_key = generate_secret32();
    let admin_tok = match admin_token_override {
        Some(t) => Zeroizing::new(t),
        None => generate_random_admin_token(),
    };
    let admin_hash = hash_watchdog_admin_token(&admin_tok)?;

    write_secret_0600(&paths.seed_path, &sk.to_bytes())?;
    write_secret_0600(&paths.storage_key_path, storage_key.as_bytes())?;

    let store = SqliteWatchdogStore::open(&paths.db_path).map_err(|e| e.to_string())?;
    let now = Utc::now().to_rfc3339();
    let meta = WatchdogMetaRecord {
        schema_version: 1,
        watchdog_id,
        admin_token_hash: admin_hash,
        test_mode,
        created_at_utc: now.clone(),
        updated_at_utc: now,
    };
    store.upsert_meta(meta.clone()).map_err(|e| e.to_string())?;
    Ok((meta, sk, admin_tok))
}

/// Load an initialized standalone Watchdog runtime from `data_dir` with crash-safe recovery.
pub fn load_watchdog_runtime(
    data_dir: &Path,
    asn_resolver: Arc<dyn AsnResolver>,
) -> Result<Arc<WatchdogRuntimeState>, String> {
    let paths = WatchdogPaths::from_dir(data_dir);
    let seed_bytes = Zeroizing::new(
        std::fs::read(&paths.seed_path)
            .map_err(|e| format!("failed reading {}: {e}", paths.seed_path.display()))?,
    );
    let seed_arr: [u8; 32] = seed_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "invalid watchdog_ed25519.seed length".to_string())?;
    let sk = SigningKey::from_bytes(&seed_arr);

    let skey_bytes = Zeroizing::new(
        std::fs::read(&paths.storage_key_path)
            .map_err(|e| format!("failed reading {}: {e}", paths.storage_key_path.display()))?,
    );
    let skey_arr: [u8; 32] = skey_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "invalid storage.key length".to_string())?;
    let storage_key = Secret32::new(skey_arr);

    let store = Arc::new(SqliteWatchdogStore::open(&paths.db_path).map_err(|e| e.to_string())?);
    let meta = store
        .get_meta()
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "watchdog database is not initialized".to_string())?;

    let audit = Arc::new(MemoryAuditSink::new());
    Ok(Arc::new(WatchdogRuntimeState::new(
        meta.watchdog_id,
        sk,
        storage_key,
        meta.admin_token_hash,
        meta.test_mode,
        store,
        audit,
        asn_resolver,
    )))
}

/// Spawn the Watchdog verification HTTP listener (or use TLS termination via `spawn_watchdog_https`).
pub async fn spawn_watchdog_http(
    bind_addr: SocketAddr,
    state: Arc<WatchdogRuntimeState>,
    enable_remote_admin: bool,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let app = http::build_watchdog_router(state, enable_remote_admin)
        .into_make_service_with_connect_info::<SocketAddr>();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((local_addr, handle))
}

/// Spawn the Watchdog listener with native `rustls` HTTPS termination.
pub async fn spawn_watchdog_https(
    bind_addr: SocketAddr,
    cert_pem: Vec<u8>,
    key_pem: Vec<u8>,
    state: Arc<WatchdogRuntimeState>,
    enable_remote_admin: bool,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let tls_config = axum_server::tls_rustls::RustlsConfig::from_pem(cert_pem, key_pem).await?;
    let std_listener = std::net::TcpListener::bind(bind_addr)?;
    std_listener.set_nonblocking(true)?;
    let local_addr = std_listener.local_addr()?;
    let app = http::build_watchdog_router(state, enable_remote_admin)
        .into_make_service_with_connect_info::<SocketAddr>();
    let handle = tokio::spawn(async move {
        let _ = axum_server::from_tcp_rustls(std_listener, tls_config)
            .serve(app)
            .await;
    });
    Ok((local_addr, handle))
}
