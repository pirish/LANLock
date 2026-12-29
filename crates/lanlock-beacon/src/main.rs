use std::{net::SocketAddr, path::PathBuf, sync::Arc};

use clap::Parser;
use ed25519_dalek::SigningKey;
use lanlock_beacon::{
    asn::TableAsnResolver, metrics::spawn_beacon_metrics_listener, spawn_beacon_http,
    spawn_beacon_https_pem, BeaconRuntimeState,
};
use lanlock_core::{
    audit::JsonlFileAuditSink, metrics::MetricsListenerConfig, store::SqliteBeaconStore,
};
use lanlock_proto::crypto::{generate_ed25519_keypair, generate_secret32, Secret32};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "lanlock-beacon",
    about = "LAN Lock v1 off-site interactive beacon"
)]
struct Args {
    #[arg(long, default_value = "0.0.0.0:8443")]
    bind: SocketAddr,
    #[arg(long, default_value = "beacon-1")]
    beacon_id: String,
    #[arg(long, default_value = "lanlock-beacon.db")]
    db_path: PathBuf,
    #[arg(long, default_value = "lanlock-beacon-audit.jsonl")]
    audit_path: PathBuf,
    /// Optional TLS certificate PEM path for native rustls HTTPS termination.
    #[arg(long)]
    tls_cert: Option<PathBuf>,
    /// Optional TLS private key PEM path for native rustls HTTPS termination.
    #[arg(long)]
    tls_key: Option<PathBuf>,
    #[arg(long, env = "LANLOCK_BEACON_KEY_HEX")]
    beacon_key_hex: Option<String>,
    #[arg(long, env = "LANLOCK_BEACON_STORAGE_KEY_HEX")]
    storage_key_hex: Option<String>,
    /// Optional dedicated HTTP/HTTPS bind address for Prometheus `/metrics` (disabled by default; `FR-057`).
    #[arg(long, env = "LANLOCK_METRICS_BIND")]
    metrics_bind: Option<SocketAddr>,
    /// Optional env var name holding a static Bearer token required on `/metrics`.
    #[arg(long)]
    metrics_auth_token_env: Option<String>,
    /// Optional PEM certificate path for native rustls TLS on the dedicated metrics listener.
    #[arg(long, env = "LANLOCK_METRICS_TLS_CERT")]
    metrics_tls_cert: Option<PathBuf>,
    /// Optional PEM private key path for native rustls TLS on the dedicated metrics listener.
    #[arg(long, env = "LANLOCK_METRICS_TLS_KEY")]
    metrics_tls_key: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .json()
        .init();

    let args = Args::parse();
    let beacon_sk = match args.beacon_key_hex {
        Some(ref h) => {
            let raw = hex::decode(h)?;
            let arr: [u8; 32] = raw
                .try_into()
                .map_err(|_| "LANLOCK_BEACON_KEY_HEX must be 32 bytes")?;
            SigningKey::from_bytes(&arr)
        }
        None => generate_ed25519_keypair(),
    };
    let storage_key = match args.storage_key_hex {
        Some(ref h) => Secret32::from_slice(&hex::decode(h)?)?,
        None => generate_secret32(),
    };

    let store = Arc::new(SqliteBeaconStore::open(&args.db_path)?);
    let audit = Arc::new(JsonlFileAuditSink::new(&args.audit_path));
    let asn = Arc::new(TableAsnResolver::default());
    let state = Arc::new(BeaconRuntimeState::new(
        args.beacon_id,
        beacon_sk,
        storage_key,
        store,
        audit,
        asn,
    ));

    let (addr, handle) = match (args.tls_cert, args.tls_key) {
        (Some(cert_path), Some(key_path)) => {
            let cert_pem = std::fs::read(cert_path)?;
            let key_pem = std::fs::read(key_path)?;
            spawn_beacon_https_pem(args.bind, cert_pem, key_pem, Arc::clone(&state)).await?
        }
        _ => spawn_beacon_http(args.bind, Arc::clone(&state)).await?,
    };

    let metrics_handle = if let Some(m_bind) = args.metrics_bind {
        let mcfg = MetricsListenerConfig::from_cli_args(
            m_bind,
            args.metrics_auth_token_env.as_deref(),
            args.metrics_tls_cert.as_deref(),
            args.metrics_tls_key.as_deref(),
        )?;
        let is_tls = mcfg.is_tls();
        let (m_addr, mh) = spawn_beacon_metrics_listener(mcfg, Arc::clone(&state)).await?;
        tracing::info!(
            metrics_addr = %m_addr,
            tls = is_tls,
            "lanlock-beacon Prometheus metrics listener active"
        );
        Some(mh)
    } else {
        None
    };

    tracing::info!(bind_addr = %addr, "lanlock-beacon listening");
    tokio::signal::ctrl_c().await?;
    handle.abort();
    if let Some(mh) = metrics_handle {
        mh.abort();
    }
    Ok(())
}
