use std::{net::SocketAddr, path::PathBuf, sync::Arc};

use clap::Parser;
use ed25519_dalek::SigningKey;
use lanlock_core::{audit::JsonlFileAuditSink, store::SqliteServerStore};
use lanlock_proto::crypto::{generate_ed25519_keypair, generate_secret32, Secret32};
use lanlock_server::{admin::spawn_server_admin_http, spawn_server, ServerRuntimeState};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "lanlock-server",
    about = "LAN Lock v1 standalone protocol server"
)]
struct Args {
    #[arg(long, default_value = "0.0.0.0:7443")]
    bind: SocketAddr,
    /// Optional separate HTTP bind address for single-use token enrollment admin API (`/v1/admin/*`).
    #[arg(long)]
    admin_bind: Option<SocketAddr>,
    #[arg(long, default_value = "lanlock-server-1")]
    server_id: String,
    #[arg(long, default_value = "lanlock-server.db")]
    db_path: PathBuf,
    #[arg(long, default_value = "lanlock-server-audit.jsonl")]
    audit_path: PathBuf,
    /// Optional 64-char hex Ed25519 signing key seed (ephemeral generated if omitted).
    #[arg(long, env = "LANLOCK_SERVER_KEY_HEX")]
    server_key_hex: Option<String>,
    /// Optional 64-char hex 32-byte storage encryption key (ephemeral generated if omitted).
    #[arg(long, env = "LANLOCK_STORAGE_KEY_HEX")]
    storage_key_hex: Option<String>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .json()
        .init();

    let args = Args::parse();
    let server_sk = match args.server_key_hex {
        Some(ref hex_str) => {
            let raw = hex::decode(hex_str)?;
            let arr: [u8; 32] = raw
                .try_into()
                .map_err(|_| "LANLOCK_SERVER_KEY_HEX must be 32 bytes")?;
            SigningKey::from_bytes(&arr)
        }
        None => generate_ed25519_keypair(),
    };
    let storage_key = match args.storage_key_hex {
        Some(ref hex_str) => {
            let raw = hex::decode(hex_str)?;
            Secret32::from_slice(&raw)?
        }
        None => generate_secret32(),
    };

    let store = Arc::new(SqliteServerStore::open(&args.db_path)?);
    let audit = Arc::new(JsonlFileAuditSink::new(&args.audit_path));
    let state = Arc::new(ServerRuntimeState::new(
        args.server_id,
        server_sk,
        storage_key,
        store,
        audit,
    ));

    let (addr, handle) = spawn_server(args.bind, Arc::clone(&state)).await?;
    tracing::info!(bind_addr = %addr, "lanlock-server listening");
    let admin_handle = if let Some(admin_addr) = args.admin_bind {
        let (a_addr, a_handle) = spawn_server_admin_http(admin_addr, Arc::clone(&state)).await?;
        tracing::info!(admin_bind_addr = %a_addr, "lanlock-server admin API listening");
        Some(a_handle)
    } else {
        None
    };
    tokio::signal::ctrl_c().await?;
    handle.abort();
    if let Some(ah) = admin_handle {
        ah.abort();
    }
    Ok(())
}
