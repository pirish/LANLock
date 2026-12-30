use std::{
    io::{self, BufRead, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::Duration,
};

use chrono::Utc;
use clap::{Parser, Subcommand, ValueEnum};
use ipnet::IpNet;
use lanlock_core::{metrics::MetricsListenerConfig, model::PanicScope};
use lanlock_watchdog::{
    engine::{
        activate_maintenance, cancel_maintenance, reset_and_rearm, spawn_watchdog_engine_loop,
    },
    init_watchdog_dir, load_watchdog_runtime,
    metrics::spawn_watchdog_metrics_listener,
    model::{
        AlertWebhookFormat, AlertWebhookRecord, DeadManTargetKind, DeadManTargetRecord,
        MonitoredServerRecord, WatchdogState,
    },
    spawn_watchdog_http, spawn_watchdog_https,
    store::encrypt_watchdog_secret,
    TableAsnResolver,
};
use tracing_subscriber::EnvFilter;
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Clone, Copy, ValueEnum)]
enum CliAlertFormat {
    GenericJson,
    Ntfy,
    Gotify,
    SlackDiscord,
}

impl From<CliAlertFormat> for AlertWebhookFormat {
    fn from(f: CliAlertFormat) -> Self {
        match f {
            CliAlertFormat::GenericJson => AlertWebhookFormat::GenericJson,
            CliAlertFormat::Ntfy => AlertWebhookFormat::Ntfy,
            CliAlertFormat::Gotify => AlertWebhookFormat::Gotify,
            CliAlertFormat::SlackDiscord => AlertWebhookFormat::SlackDiscord,
        }
    }
}

#[derive(Parser)]
#[command(
    name = "lanlock-watchdog",
    about = "LAN Lock Standalone Verification Watchdog & Automated Dead-Man Switch"
)]
struct Cli {
    #[command(subcommand)]
    command: WatchdogCommand,
}

#[derive(Subcommand)]
enum WatchdogCommand {
    /// Initialize standalone Watchdog identity, storage key, SQLite DB, and independent admin token.
    Init {
        #[arg(long, default_value = "/var/lib/lanlock-watchdog")]
        data_dir: PathBuf,
        #[arg(long, default_value = "lanlock-watchdog-1")]
        watchdog_id: String,
        #[arg(long)]
        admin_token_env: Option<String>,
        #[arg(long, default_value_t = false)]
        test_mode: bool,
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Manage paired LAN Lock servers monitored by this Watchdog instance.
    Server {
        #[command(subcommand)]
        action: ServerAction,
    },
    /// Manage DNS and HTTPS dead-man switch targets for a monitored server.
    Target {
        #[command(subcommand)]
        action: TargetAction,
    },
    /// Manage pre-trip warning & delivery-failure HTTPS alert webhooks.
    Alert {
        #[command(subcommand)]
        action: AlertAction,
    },
    /// Run the standalone Watchdog verification server and monotonic countdown/retry engine.
    Run {
        #[arg(long, default_value = "/var/lib/lanlock-watchdog")]
        data_dir: PathBuf,
        #[arg(long, default_value = "0.0.0.0:8553")]
        bind: SocketAddr,
        /// Optional TLS certificate PEM path (enables native HTTPS when paired with --tls-key).
        #[arg(long)]
        tls_cert: Option<PathBuf>,
        #[arg(long)]
        tls_key: Option<PathBuf>,
        /// Enable optional remote admin endpoints authenticated by the independent Watchdog admin token.
        #[arg(long, default_value_t = false)]
        enable_remote_admin: bool,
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
    },
    /// Show Watchdog monitored server states and target delivery statuses (local or remote).
    Status {
        #[arg(long, default_value = "/var/lib/lanlock-watchdog")]
        data_dir: PathBuf,
        #[arg(long)]
        remote_url: Option<String>,
        #[arg(long)]
        admin_token_env: Option<String>,
    },
    /// Manage authenticated time-bounded maintenance windows (local or remote).
    Maintenance {
        #[command(subcommand)]
        action: MaintenanceAction,
    },
    /// Authenticated reset & re-arm after a latched TRIPPED lockdown (reverts targets to ACTIVE).
    Reset {
        #[arg(long, default_value = "/var/lib/lanlock-watchdog")]
        data_dir: PathBuf,
        #[arg(long)]
        server_id: String,
        #[arg(long)]
        reason: String,
        #[arg(long, default_value = "local-cli")]
        actor: String,
        #[arg(long)]
        remote_url: Option<String>,
        #[arg(long)]
        admin_token_env: Option<String>,
    },
}

#[derive(Subcommand)]
enum ServerAction {
    Add {
        #[arg(long, default_value = "/var/lib/lanlock-watchdog")]
        data_dir: PathBuf,
        #[arg(long)]
        server_id: String,
        #[arg(long)]
        server_pk_hex: String,
        #[arg(long, default_value_t = 3600)]
        silence_timeout_secs: u64,
        #[arg(long, default_value_t = 75)]
        warning_pct: u8,
        #[arg(long = "allowed-cidr")]
        allowed_cidrs: Vec<IpNet>,
        #[arg(long = "allowed-asn")]
        allowed_asns: Vec<u32>,
        /// Explicitly opt in to destructive duress escalation on silence timeout (default: false).
        #[arg(long, default_value_t = false)]
        escalate_to_duress: bool,
        #[arg(long)]
        remote_url: Option<String>,
        #[arg(long)]
        admin_token_env: Option<String>,
    },
    List {
        #[arg(long, default_value = "/var/lib/lanlock-watchdog")]
        data_dir: PathBuf,
        #[arg(long)]
        remote_url: Option<String>,
        #[arg(long)]
        admin_token_env: Option<String>,
    },
    Remove {
        #[arg(long, default_value = "/var/lib/lanlock-watchdog")]
        data_dir: PathBuf,
        #[arg(long)]
        server_id: String,
        #[arg(long)]
        remote_url: Option<String>,
        #[arg(long)]
        admin_token_env: Option<String>,
    },
}

#[derive(Subcommand)]
enum TargetAction {
    AddCloudflare {
        #[arg(long, default_value = "/var/lib/lanlock-watchdog")]
        data_dir: PathBuf,
        #[arg(long)]
        server_id: String,
        #[arg(long)]
        name: String,
        #[arg(long, default_value = "https://api.cloudflare.com/client/v4")]
        api_base_url: String,
        #[arg(long)]
        zone_id: String,
        #[arg(long)]
        record_id: String,
        #[arg(long)]
        record_name: String,
        #[arg(long)]
        canary_id: String,
        #[arg(long, default_value_t = 60)]
        ttl: u32,
        #[arg(long)]
        api_token_env: Option<String>,
        #[arg(long)]
        remote_url: Option<String>,
        #[arg(long)]
        admin_token_env: Option<String>,
    },
    AddDnsWebhook {
        #[arg(long, default_value = "/var/lib/lanlock-watchdog")]
        data_dir: PathBuf,
        #[arg(long)]
        server_id: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        endpoint_url: String,
        #[arg(long)]
        record_name: String,
        #[arg(long)]
        canary_id: String,
        #[arg(long)]
        verify_url: Option<String>,
        #[arg(long)]
        token_env: Option<String>,
        #[arg(long)]
        remote_url: Option<String>,
        #[arg(long)]
        admin_token_env: Option<String>,
    },
    AddRfc2136 {
        #[arg(long, default_value = "/var/lib/lanlock-watchdog")]
        data_dir: PathBuf,
        #[arg(long)]
        server_id: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        server_addr: String,
        #[arg(long)]
        zone: String,
        #[arg(long)]
        record_name: String,
        #[arg(long)]
        canary_id: String,
        #[arg(long)]
        tsig_key_name: String,
        #[arg(long, default_value_t = 60)]
        ttl: u32,
        #[arg(long, default_value_t = true)]
        use_tcp: bool,
        #[arg(long)]
        tsig_secret_b64_env: Option<String>,
        #[arg(long)]
        remote_url: Option<String>,
        #[arg(long)]
        admin_token_env: Option<String>,
    },
    AddBeacon {
        #[arg(long, default_value = "/var/lib/lanlock-watchdog")]
        data_dir: PathBuf,
        #[arg(long)]
        server_id: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        admin_base_url: String,
        #[arg(long, default_value_t = false)]
        allow_duress_escalation: bool,
        #[arg(long)]
        token_env: Option<String>,
        #[arg(long)]
        remote_url: Option<String>,
        #[arg(long)]
        admin_token_env: Option<String>,
    },
    AddHttpsWebhook {
        #[arg(long, default_value = "/var/lib/lanlock-watchdog")]
        data_dir: PathBuf,
        #[arg(long)]
        server_id: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        endpoint_url: String,
        #[arg(long)]
        verify_url: Option<String>,
        #[arg(long)]
        token_env: Option<String>,
        #[arg(long)]
        remote_url: Option<String>,
        #[arg(long)]
        admin_token_env: Option<String>,
    },
    List {
        #[arg(long, default_value = "/var/lib/lanlock-watchdog")]
        data_dir: PathBuf,
        #[arg(long)]
        remote_url: Option<String>,
        #[arg(long)]
        admin_token_env: Option<String>,
    },
    Remove {
        #[arg(long, default_value = "/var/lib/lanlock-watchdog")]
        data_dir: PathBuf,
        #[arg(long)]
        target_id: Uuid,
        #[arg(long)]
        remote_url: Option<String>,
        #[arg(long)]
        admin_token_env: Option<String>,
    },
}

#[derive(Subcommand)]
enum AlertAction {
    Add {
        #[arg(long, default_value = "/var/lib/lanlock-watchdog")]
        data_dir: PathBuf,
        #[arg(long)]
        name: String,
        #[arg(long)]
        url: String,
        #[arg(long, value_enum, default_value_t = CliAlertFormat::GenericJson)]
        format: CliAlertFormat,
        #[arg(long)]
        token_env: Option<String>,
        #[arg(long)]
        remote_url: Option<String>,
        #[arg(long)]
        admin_token_env: Option<String>,
    },
    List {
        #[arg(long, default_value = "/var/lib/lanlock-watchdog")]
        data_dir: PathBuf,
        #[arg(long)]
        remote_url: Option<String>,
        #[arg(long)]
        admin_token_env: Option<String>,
    },
    Remove {
        #[arg(long, default_value = "/var/lib/lanlock-watchdog")]
        data_dir: PathBuf,
        #[arg(long)]
        alert_id: Uuid,
        #[arg(long)]
        remote_url: Option<String>,
        #[arg(long)]
        admin_token_env: Option<String>,
    },
}

#[derive(Subcommand)]
enum MaintenanceAction {
    Start {
        #[arg(long, default_value = "/var/lib/lanlock-watchdog")]
        data_dir: PathBuf,
        #[arg(long)]
        server_id: String,
        #[arg(long)]
        duration_secs: u64,
        #[arg(long)]
        reason: String,
        #[arg(long, default_value = "local-cli")]
        actor: String,
        #[arg(long)]
        remote_url: Option<String>,
        #[arg(long)]
        admin_token_env: Option<String>,
    },
    Cancel {
        #[arg(long, default_value = "/var/lib/lanlock-watchdog")]
        data_dir: PathBuf,
        #[arg(long)]
        server_id: String,
        #[arg(long, default_value = "local-cli")]
        actor: String,
        #[arg(long)]
        remote_url: Option<String>,
        #[arg(long)]
        admin_token_env: Option<String>,
    },
}

fn read_secret(env_var: Option<&str>, prompt: &str) -> Result<Zeroizing<String>, String> {
    if let Some(var) = env_var {
        if let Ok(val) = std::env::var(var) {
            return Ok(Zeroizing::new(val));
        }
    }
    eprint!("{prompt}");
    let _ = io::stderr().flush();
    let mut line = Zeroizing::new(String::new());
    io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| format!("failed reading secret: {e}"))?;
    Ok(Zeroizing::new(
        line.trim_end_matches(&['\r', '\n'][..]).to_string(),
    ))
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .json()
        .init();

    let cli = Cli::parse();
    match cli.command {
        WatchdogCommand::Init {
            data_dir,
            watchdog_id,
            admin_token_env,
            test_mode,
            force,
        } => {
            let override_tok = admin_token_env.and_then(|v| std::env::var(v).ok());
            match init_watchdog_dir(&data_dir, watchdog_id, override_tok, test_mode, force) {
                Ok((meta, sk, admin_tok)) => {
                    println!(
                        "Initialized LAN Lock Watchdog '{}' in {}",
                        meta.watchdog_id,
                        data_dir.display()
                    );
                    println!(
                        "Watchdog Ed25519 Public Key: {}",
                        hex::encode(sk.verifying_key().to_bytes())
                    );
                    println!("Independent Admin Token (shown once — store offline!):");
                    println!("{}", admin_tok.as_str());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("lanlock-watchdog init failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        WatchdogCommand::Server { action } => match action {
            ServerAction::Add {
                data_dir,
                server_id,
                server_pk_hex,
                silence_timeout_secs,
                warning_pct,
                allowed_cidrs,
                allowed_asns,
                escalate_to_duress,
                remote_url,
                admin_token_env,
            } => {
                if let Some(url) = remote_url {
                    let tok = match read_secret(
                        admin_token_env.as_deref(),
                        "Enter Watchdog admin token: ",
                    ) {
                        Ok(t) => t,
                        Err(e) => {
                            eprintln!("{e}");
                            return ExitCode::FAILURE;
                        }
                    };
                    let body = serde_json::json!({
                        "server_id": server_id,
                        "server_ed25519_pk_hex": server_pk_hex,
                        "silence_timeout_secs": silence_timeout_secs,
                        "warning_threshold_pct": warning_pct,
                        "allowed_cidrs": allowed_cidrs,
                        "allowed_asns": allowed_asns,
                        "escalate_to_duress": escalate_to_duress,
                    });
                    return remote_admin_post(
                        &format!("{}/v1/admin/servers", url.trim_end_matches('/')),
                        &tok,
                        &body,
                    )
                    .await;
                }
                let state =
                    match load_watchdog_runtime(&data_dir, Arc::new(TableAsnResolver::default())) {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("lanlock-watchdog: {e}");
                            return ExitCode::FAILURE;
                        }
                    };
                let pk_bytes = match hex::decode(server_pk_hex.trim())
                    .ok()
                    .and_then(|v| <[u8; 32]>::try_from(v).ok())
                {
                    Some(a) => a,
                    None => {
                        eprintln!("--server-pk-hex must be 64 hex chars");
                        return ExitCode::FAILURE;
                    }
                };
                let rec = MonitoredServerRecord {
                    server_id: server_id.clone(),
                    server_ed25519_pk: pk_bytes,
                    allowed_cidrs,
                    allowed_asns,
                    silence_timeout_secs,
                    warning_threshold_pct: warning_pct,
                    escalate_to_duress,
                    state: WatchdogState::Armed,
                    remaining_secs_checkpoint: silence_timeout_secs,
                    last_checkpoint_utc: Utc::now().to_rfc3339(),
                    last_checkin_utc: None,
                    last_source_ip: None,
                    canary_epoch: 1,
                    warning_emitted_for_cycle: false,
                    maintenance: None,
                    tripped_at_utc: None,
                    tripped_reason: None,
                };
                if let Err(e) = rec.validate(state.test_mode) {
                    eprintln!("invalid server configuration: {e}");
                    return ExitCode::FAILURE;
                }
                if let Err(e) = state.store.upsert_server(rec) {
                    eprintln!("failed saving server: {e}");
                    return ExitCode::FAILURE;
                }
                println!(
                    "Paired server '{server_id}' (timeout={silence_timeout_secs}s, warning={warning_pct}%, escalate_to_duress={escalate_to_duress})"
                );
                ExitCode::SUCCESS
            }
            ServerAction::List {
                data_dir,
                remote_url,
                admin_token_env,
            } => {
                if let Some(url) = remote_url {
                    let tok = match read_secret(
                        admin_token_env.as_deref(),
                        "Enter Watchdog admin token: ",
                    ) {
                        Ok(t) => t,
                        Err(e) => {
                            eprintln!("{e}");
                            return ExitCode::FAILURE;
                        }
                    };
                    return remote_admin_get(
                        &format!("{}/v1/admin/servers", url.trim_end_matches('/')),
                        &tok,
                    )
                    .await;
                }
                let state =
                    match load_watchdog_runtime(&data_dir, Arc::new(TableAsnResolver::default())) {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("lanlock-watchdog: {e}");
                            return ExitCode::FAILURE;
                        }
                    };
                let servers = state.store.list_servers().unwrap_or_default();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&servers).unwrap_or_default()
                );
                ExitCode::SUCCESS
            }
            ServerAction::Remove {
                data_dir,
                server_id,
                remote_url,
                admin_token_env,
            } => {
                if let Some(url) = remote_url {
                    let tok = match read_secret(
                        admin_token_env.as_deref(),
                        "Enter Watchdog admin token: ",
                    ) {
                        Ok(t) => t,
                        Err(e) => {
                            eprintln!("{e}");
                            return ExitCode::FAILURE;
                        }
                    };
                    return remote_admin_delete(
                        &format!("{}/v1/admin/servers/{server_id}", url.trim_end_matches('/')),
                        &tok,
                    )
                    .await;
                }
                let state =
                    match load_watchdog_runtime(&data_dir, Arc::new(TableAsnResolver::default())) {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("lanlock-watchdog: {e}");
                            return ExitCode::FAILURE;
                        }
                    };
                match state.store.delete_server(&server_id) {
                    Ok(true) => {
                        println!("Removed monitored server '{server_id}'");
                        ExitCode::SUCCESS
                    }
                    Ok(false) => {
                        eprintln!("Server '{server_id}' not found");
                        ExitCode::FAILURE
                    }
                    Err(e) => {
                        eprintln!("Error: {e}");
                        ExitCode::FAILURE
                    }
                }
            }
        },
        WatchdogCommand::Target { action } => match action {
            TargetAction::AddCloudflare {
                data_dir,
                server_id,
                name,
                api_base_url,
                zone_id,
                record_id,
                record_name,
                canary_id,
                ttl,
                api_token_env,
                remote_url,
                admin_token_env,
            } => {
                add_target_cli(
                    &data_dir,
                    server_id,
                    name,
                    DeadManTargetKind::DnsCloudflare {
                        api_base_url,
                        zone_id,
                        record_id,
                        record_name,
                        canary_id,
                        ttl,
                    },
                    api_token_env.as_deref(),
                    "Enter Cloudflare API token: ",
                    remote_url.as_deref(),
                    admin_token_env.as_deref(),
                )
                .await
            }
            TargetAction::AddDnsWebhook {
                data_dir,
                server_id,
                name,
                endpoint_url,
                record_name,
                canary_id,
                verify_url,
                token_env,
                remote_url,
                admin_token_env,
            } => {
                add_target_cli(
                    &data_dir,
                    server_id,
                    name,
                    DeadManTargetKind::DnsWebhook {
                        endpoint_url,
                        record_name,
                        canary_id,
                        verify_url,
                    },
                    token_env.as_deref(),
                    "Enter DNS webhook bearer token (blank for none): ",
                    remote_url.as_deref(),
                    admin_token_env.as_deref(),
                )
                .await
            }
            TargetAction::AddRfc2136 {
                data_dir,
                server_id,
                name,
                server_addr,
                zone,
                record_name,
                canary_id,
                tsig_key_name,
                ttl,
                use_tcp,
                tsig_secret_b64_env,
                remote_url,
                admin_token_env,
            } => {
                add_target_cli(
                    &data_dir,
                    server_id,
                    name,
                    DeadManTargetKind::DnsRfc2136 {
                        server_addr,
                        zone,
                        record_name,
                        canary_id,
                        tsig_key_name,
                        ttl,
                        use_tcp,
                    },
                    tsig_secret_b64_env.as_deref(),
                    "Enter RFC 2136 TSIG base64 shared secret: ",
                    remote_url.as_deref(),
                    admin_token_env.as_deref(),
                )
                .await
            }
            TargetAction::AddBeacon {
                data_dir,
                server_id,
                name,
                admin_base_url,
                allow_duress_escalation,
                token_env,
                remote_url,
                admin_token_env,
            } => {
                add_target_cli(
                    &data_dir,
                    server_id,
                    name,
                    DeadManTargetKind::HttpsBeacon {
                        admin_base_url,
                        scope: PanicScope::Global,
                        allow_duress_escalation,
                    },
                    token_env.as_deref(),
                    "Enter off-site beacon DeadmanAdmin/PanicAdmin bearer token: ",
                    remote_url.as_deref(),
                    admin_token_env.as_deref(),
                )
                .await
            }
            TargetAction::AddHttpsWebhook {
                data_dir,
                server_id,
                name,
                endpoint_url,
                verify_url,
                token_env,
                remote_url,
                admin_token_env,
            } => {
                add_target_cli(
                    &data_dir,
                    server_id,
                    name,
                    DeadManTargetKind::HttpsWebhook {
                        endpoint_url,
                        verify_url,
                    },
                    token_env.as_deref(),
                    "Enter HTTPS webhook bearer token (blank for none): ",
                    remote_url.as_deref(),
                    admin_token_env.as_deref(),
                )
                .await
            }
            TargetAction::List {
                data_dir,
                remote_url,
                admin_token_env,
            } => {
                if let Some(url) = remote_url {
                    let tok = match read_secret(
                        admin_token_env.as_deref(),
                        "Enter Watchdog admin token: ",
                    ) {
                        Ok(t) => t,
                        Err(e) => {
                            eprintln!("{e}");
                            return ExitCode::FAILURE;
                        }
                    };
                    return remote_admin_get(
                        &format!("{}/v1/admin/targets", url.trim_end_matches('/')),
                        &tok,
                    )
                    .await;
                }
                let state =
                    match load_watchdog_runtime(&data_dir, Arc::new(TableAsnResolver::default())) {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("lanlock-watchdog: {e}");
                            return ExitCode::FAILURE;
                        }
                    };
                let targets = state.store.list_all_targets().unwrap_or_default();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&targets).unwrap_or_default()
                );
                ExitCode::SUCCESS
            }
            TargetAction::Remove {
                data_dir,
                target_id,
                remote_url,
                admin_token_env,
            } => {
                if let Some(url) = remote_url {
                    let tok = match read_secret(
                        admin_token_env.as_deref(),
                        "Enter Watchdog admin token: ",
                    ) {
                        Ok(t) => t,
                        Err(e) => {
                            eprintln!("{e}");
                            return ExitCode::FAILURE;
                        }
                    };
                    return remote_admin_delete(
                        &format!("{}/v1/admin/targets/{target_id}", url.trim_end_matches('/')),
                        &tok,
                    )
                    .await;
                }
                let state =
                    match load_watchdog_runtime(&data_dir, Arc::new(TableAsnResolver::default())) {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("lanlock-watchdog: {e}");
                            return ExitCode::FAILURE;
                        }
                    };
                match state.store.delete_target(&target_id) {
                    Ok(true) => {
                        println!("Removed dead-man target {target_id}");
                        ExitCode::SUCCESS
                    }
                    Ok(false) => {
                        eprintln!("Target {target_id} not found");
                        ExitCode::FAILURE
                    }
                    Err(e) => {
                        eprintln!("Error: {e}");
                        ExitCode::FAILURE
                    }
                }
            }
        },
        WatchdogCommand::Alert { action } => match action {
            AlertAction::Add {
                data_dir,
                name,
                url,
                format,
                token_env,
                remote_url,
                admin_token_env,
            } => {
                if let Some(rurl) = remote_url {
                    let tok = match read_secret(
                        admin_token_env.as_deref(),
                        "Enter Watchdog admin token: ",
                    ) {
                        Ok(t) => t,
                        Err(e) => {
                            eprintln!("{e}");
                            return ExitCode::FAILURE;
                        }
                    };
                    let alert_secret = token_env
                        .and_then(|v| std::env::var(v).ok())
                        .filter(|s| !s.trim().is_empty());
                    let fmt: AlertWebhookFormat = format.into();
                    let body = serde_json::json!({
                        "name": name,
                        "endpoint_url": url,
                        "format": fmt,
                        "secret": alert_secret,
                        "enabled": true,
                    });
                    return remote_admin_post(
                        &format!("{}/v1/admin/alerts", rurl.trim_end_matches('/')),
                        &tok,
                        &body,
                    )
                    .await;
                }
                let state =
                    match load_watchdog_runtime(&data_dir, Arc::new(TableAsnResolver::default())) {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("lanlock-watchdog: {e}");
                            return ExitCode::FAILURE;
                        }
                    };
                let aid = Uuid::new_v4();
                let (enc, nonce) = match token_env.and_then(|v| std::env::var(v).ok()) {
                    Some(tok) if !tok.trim().is_empty() => {
                        match encrypt_watchdog_secret(&state.storage_key, &aid, tok.as_bytes()) {
                            Ok((c, n)) => (Some(c), Some(n)),
                            Err(e) => {
                                eprintln!("failed encrypting alert secret: {e}");
                                return ExitCode::FAILURE;
                            }
                        }
                    }
                    _ => (None, None),
                };
                if let Err(e) = state.store.upsert_alert(AlertWebhookRecord {
                    alert_id: aid,
                    name: name.clone(),
                    endpoint_url: url,
                    format: format.into(),
                    encrypted_secret: enc,
                    secret_nonce: nonce,
                    enabled: true,
                }) {
                    eprintln!("failed saving alert webhook: {e}");
                    return ExitCode::FAILURE;
                }
                println!("Added alert webhook '{name}' ({aid})");
                ExitCode::SUCCESS
            }
            AlertAction::List {
                data_dir,
                remote_url,
                admin_token_env,
            } => {
                if let Some(url) = remote_url {
                    let tok = match read_secret(
                        admin_token_env.as_deref(),
                        "Enter Watchdog admin token: ",
                    ) {
                        Ok(t) => t,
                        Err(e) => {
                            eprintln!("{e}");
                            return ExitCode::FAILURE;
                        }
                    };
                    return remote_admin_get(
                        &format!("{}/v1/admin/alerts", url.trim_end_matches('/')),
                        &tok,
                    )
                    .await;
                }
                let state =
                    match load_watchdog_runtime(&data_dir, Arc::new(TableAsnResolver::default())) {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("lanlock-watchdog: {e}");
                            return ExitCode::FAILURE;
                        }
                    };
                let alerts = state.store.list_alerts().unwrap_or_default();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&alerts).unwrap_or_default()
                );
                ExitCode::SUCCESS
            }
            AlertAction::Remove {
                data_dir,
                alert_id,
                remote_url,
                admin_token_env,
            } => {
                if let Some(url) = remote_url {
                    let tok = match read_secret(
                        admin_token_env.as_deref(),
                        "Enter Watchdog admin token: ",
                    ) {
                        Ok(t) => t,
                        Err(e) => {
                            eprintln!("{e}");
                            return ExitCode::FAILURE;
                        }
                    };
                    return remote_admin_delete(
                        &format!("{}/v1/admin/alerts/{alert_id}", url.trim_end_matches('/')),
                        &tok,
                    )
                    .await;
                }
                let state =
                    match load_watchdog_runtime(&data_dir, Arc::new(TableAsnResolver::default())) {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("lanlock-watchdog: {e}");
                            return ExitCode::FAILURE;
                        }
                    };
                match state.store.delete_alert(&alert_id) {
                    Ok(true) => {
                        println!("Removed alert webhook {alert_id}");
                        ExitCode::SUCCESS
                    }
                    Ok(false) => {
                        eprintln!("Alert {alert_id} not found");
                        ExitCode::FAILURE
                    }
                    Err(e) => {
                        eprintln!("Error: {e}");
                        ExitCode::FAILURE
                    }
                }
            }
        },
        WatchdogCommand::Run {
            data_dir,
            bind,
            tls_cert,
            tls_key,
            enable_remote_admin,
            metrics_bind,
            metrics_auth_token_env,
            metrics_tls_cert,
            metrics_tls_key,
        } => {
            let state =
                match load_watchdog_runtime(&data_dir, Arc::new(TableAsnResolver::default())) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("lanlock-watchdog run failed: {e}");
                        return ExitCode::FAILURE;
                    }
                };
            let _engine_h = spawn_watchdog_engine_loop(Arc::clone(&state), Duration::from_secs(1));

            let metrics_handle = if let Some(m_bind) = metrics_bind {
                let mcfg = match MetricsListenerConfig::from_cli_args(
                    m_bind,
                    metrics_auth_token_env.as_deref(),
                    metrics_tls_cert.as_deref(),
                    metrics_tls_key.as_deref(),
                ) {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("lanlock-watchdog run: invalid metrics configuration: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let is_tls = mcfg.is_tls();
                match spawn_watchdog_metrics_listener(mcfg, Arc::clone(&state)).await {
                    Ok((m_addr, mh)) => {
                        tracing::info!(
                            metrics_addr = %m_addr,
                            tls = is_tls,
                            "lanlock-watchdog Prometheus metrics listener active"
                        );
                        Some(mh)
                    }
                    Err(e) => {
                        eprintln!("lanlock-watchdog failed to bind metrics listener {m_bind}: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                None
            };

            let res = match (tls_cert, tls_key) {
                (Some(cert_p), Some(key_p)) => {
                    let cert = match std::fs::read(&cert_p) {
                        Ok(b) => b,
                        Err(e) => {
                            eprintln!("failed reading TLS cert: {e}");
                            if let Some(mh) = metrics_handle {
                                mh.abort();
                            }
                            return ExitCode::FAILURE;
                        }
                    };
                    let key = match std::fs::read(&key_p) {
                        Ok(b) => b,
                        Err(e) => {
                            eprintln!("failed reading TLS key: {e}");
                            if let Some(mh) = metrics_handle {
                                mh.abort();
                            }
                            return ExitCode::FAILURE;
                        }
                    };
                    spawn_watchdog_https(bind, cert, key, state, enable_remote_admin).await
                }
                _ => spawn_watchdog_http(bind, state, enable_remote_admin).await,
            };
            match res {
                Ok((addr, handle)) => {
                    println!(
                        "lanlock-watchdog listening on {addr} (remote_admin={enable_remote_admin})"
                    );
                    let _ = handle.await;
                    if let Some(mh) = metrics_handle {
                        mh.abort();
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("lanlock-watchdog failed to bind: {e}");
                    if let Some(mh) = metrics_handle {
                        mh.abort();
                    }
                    ExitCode::FAILURE
                }
            }
        }
        WatchdogCommand::Status {
            data_dir,
            remote_url,
            admin_token_env,
        } => {
            if let Some(url) = remote_url {
                let tok =
                    match read_secret(admin_token_env.as_deref(), "Enter Watchdog admin token: ") {
                        Ok(t) => t,
                        Err(e) => {
                            eprintln!("{e}");
                            return ExitCode::FAILURE;
                        }
                    };
                return remote_admin_get(
                    &format!("{}/v1/admin/status", url.trim_end_matches('/')),
                    &tok,
                )
                .await;
            }
            let state =
                match load_watchdog_runtime(&data_dir, Arc::new(TableAsnResolver::default())) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("lanlock-watchdog: {e}");
                        return ExitCode::FAILURE;
                    }
                };
            let out = serde_json::json!({
                "watchdog_id": state.watchdog_id,
                "watchdog_ed25519_pk_hex": hex::encode(state.watchdog_sk.verifying_key().to_bytes()),
                "servers": state.store.list_servers().unwrap_or_default(),
                "deliveries": state.store.list_deliveries().unwrap_or_default(),
            });
            println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
            ExitCode::SUCCESS
        }
        WatchdogCommand::Maintenance { action } => match action {
            MaintenanceAction::Start {
                data_dir,
                server_id,
                duration_secs,
                reason,
                actor,
                remote_url,
                admin_token_env,
            } => {
                if let Some(url) = remote_url {
                    let tok = match read_secret(
                        admin_token_env.as_deref(),
                        "Enter Watchdog admin token: ",
                    ) {
                        Ok(t) => t,
                        Err(e) => {
                            eprintln!("{e}");
                            return ExitCode::FAILURE;
                        }
                    };
                    let body = serde_json::json!({
                        "server_id": server_id,
                        "duration_secs": duration_secs,
                        "reason": reason,
                        "activated_by": actor,
                    });
                    return remote_admin_post(
                        &format!("{}/v1/admin/maintenance/start", url.trim_end_matches('/')),
                        &tok,
                        &body,
                    )
                    .await;
                }
                let state =
                    match load_watchdog_runtime(&data_dir, Arc::new(TableAsnResolver::default())) {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("lanlock-watchdog: {e}");
                            return ExitCode::FAILURE;
                        }
                    };
                match activate_maintenance(&state, &server_id, duration_secs, reason, actor) {
                    Ok(srv) => {
                        println!(
                            "Maintenance active for '{}' ({}s)",
                            srv.server_id, duration_secs
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("maintenance start failed: {e}");
                        ExitCode::FAILURE
                    }
                }
            }
            MaintenanceAction::Cancel {
                data_dir,
                server_id,
                actor,
                remote_url,
                admin_token_env,
            } => {
                if let Some(url) = remote_url {
                    let tok = match read_secret(
                        admin_token_env.as_deref(),
                        "Enter Watchdog admin token: ",
                    ) {
                        Ok(t) => t,
                        Err(e) => {
                            eprintln!("{e}");
                            return ExitCode::FAILURE;
                        }
                    };
                    let body = serde_json::json!({
                        "server_id": server_id,
                        "actor": actor,
                    });
                    return remote_admin_post(
                        &format!("{}/v1/admin/maintenance/cancel", url.trim_end_matches('/')),
                        &tok,
                        &body,
                    )
                    .await;
                }
                let state =
                    match load_watchdog_runtime(&data_dir, Arc::new(TableAsnResolver::default())) {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("lanlock-watchdog: {e}");
                            return ExitCode::FAILURE;
                        }
                    };
                match cancel_maintenance(&state, &server_id, actor) {
                    Ok(srv) => {
                        println!("Maintenance cancelled; '{}' re-armed", srv.server_id);
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("maintenance cancel failed: {e}");
                        ExitCode::FAILURE
                    }
                }
            }
        },
        WatchdogCommand::Reset {
            data_dir,
            server_id,
            reason,
            actor,
            remote_url,
            admin_token_env,
        } => {
            if let Some(url) = remote_url {
                let tok =
                    match read_secret(admin_token_env.as_deref(), "Enter Watchdog admin token: ") {
                        Ok(t) => t,
                        Err(e) => {
                            eprintln!("{e}");
                            return ExitCode::FAILURE;
                        }
                    };
                let body = serde_json::json!({
                    "server_id": server_id,
                    "reason": reason,
                    "actor": actor,
                });
                return remote_admin_post(
                    &format!("{}/v1/admin/reset", url.trim_end_matches('/')),
                    &tok,
                    &body,
                )
                .await;
            }
            let state =
                match load_watchdog_runtime(&data_dir, Arc::new(TableAsnResolver::default())) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("lanlock-watchdog: {e}");
                        return ExitCode::FAILURE;
                    }
                };
            match reset_and_rearm(&state, &server_id, reason, actor).await {
                Ok(srv) => {
                    println!(
                        "Reset & re-armed '{}' (epoch {}, state {:?})",
                        srv.server_id, srv.canary_epoch, srv.state
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("reset failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn add_target_cli(
    data_dir: &Path,
    server_id: String,
    name: String,
    kind: DeadManTargetKind,
    secret_env: Option<&str>,
    prompt: &str,
    remote_url: Option<&str>,
    admin_token_env: Option<&str>,
) -> ExitCode {
    let secret = match read_secret(secret_env, prompt) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    if let Some(url) = remote_url {
        let tok = match read_secret(admin_token_env, "Enter Watchdog admin token: ") {
            Ok(t) => t,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::FAILURE;
            }
        };
        let body = serde_json::json!({
            "server_id": server_id,
            "name": name,
            "kind": kind,
            "secret": secret.as_str(),
            "enabled": true,
        });
        return remote_admin_post(
            &format!("{}/v1/admin/targets", url.trim_end_matches('/')),
            &tok,
            &body,
        )
        .await;
    }
    let state = match load_watchdog_runtime(data_dir, Arc::new(TableAsnResolver::default())) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("lanlock-watchdog: {e}");
            return ExitCode::FAILURE;
        }
    };
    let tid = Uuid::new_v4();
    let (enc, nonce) = match encrypt_watchdog_secret(&state.storage_key, &tid, secret.as_bytes()) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("failed encrypting target secret: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = state.store.upsert_target(DeadManTargetRecord {
        target_id: tid,
        server_id: server_id.clone(),
        name: name.clone(),
        kind,
        encrypted_secret: enc,
        secret_nonce: nonce,
        enabled: true,
    }) {
        eprintln!("failed saving dead-man target: {e}");
        return ExitCode::FAILURE;
    }
    println!("Added dead-man target '{name}' ({tid}) for server '{server_id}'");
    ExitCode::SUCCESS
}

async fn remote_admin_get(url: &str, token: &str) -> ExitCode {
    let client = reqwest::Client::new();
    match client
        .get(url)
        .header("authorization", format!("Bearer {}", token.trim()))
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            println!("{}", resp.text().await.unwrap_or_default());
            ExitCode::SUCCESS
        }
        Ok(resp) => {
            let code = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            eprintln!("remote admin GET failed: HTTP {code} {body}");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("remote admin GET error: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn remote_admin_post(url: &str, token: &str, body: &serde_json::Value) -> ExitCode {
    let client = reqwest::Client::new();
    match client
        .post(url)
        .header("authorization", format!("Bearer {}", token.trim()))
        .header("content-type", "application/json")
        .body(serde_json::to_vec(body).unwrap_or_default())
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            println!("{}", resp.text().await.unwrap_or_default());
            ExitCode::SUCCESS
        }
        Ok(resp) => {
            let code = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            eprintln!("remote admin POST failed: HTTP {code} {body}");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("remote admin POST error: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn remote_admin_delete(url: &str, token: &str) -> ExitCode {
    let client = reqwest::Client::new();
    match client
        .delete(url)
        .header("authorization", format!("Bearer {}", token.trim()))
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            println!("{}", resp.text().await.unwrap_or_default());
            ExitCode::SUCCESS
        }
        Ok(resp) => {
            let code = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            eprintln!("remote admin DELETE failed: HTTP {code} {body}");
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("remote admin DELETE error: {e}");
            ExitCode::FAILURE
        }
    }
}
