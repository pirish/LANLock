use std::{net::SocketAddr, path::PathBuf, sync::Arc};

use clap::Parser;
use ed25519_dalek::SigningKey;
use lanlock_beacon::{
    asn::TableAsnResolver, spawn_beacon_http, spawn_beacon_https_pem, BeaconRuntimeState,
};
use lanlock_core::{audit::JsonlFileAuditSink, store::SqliteBeaconStore};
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
            spawn_beacon_https_pem(args.bind, cert_pem, key_pem, state).await?
        }
        _ => spawn_beacon_http(args.bind, state).await?,
    };

    tracing::info!(bind_addr = %addr, "lanlock-beacon listening");
    tokio::signal::ctrl_c().await?;
    handle.abort();
    Ok(())
}
