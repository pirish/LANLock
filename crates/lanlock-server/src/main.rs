use std::{
    io::{self, BufRead, Write},
    net::SocketAddr,
    path::PathBuf,
    process::ExitCode,
    sync::Arc,
};

use clap::{Parser, Subcommand, ValueEnum};
use lanlock_core::{
    appliance::{
        EnrollmentDescriptor, SessionSecurityConfig, SessionSecurityPreset, WatchdogPairingConfig,
        DEFAULT_AUDIT_MAX_ENTRIES,
    },
    audit::JsonlFileAuditSink,
    metrics::MetricsListenerConfig,
    store::SqliteServerStore,
};
use lanlock_proto::crypto::{generate_ed25519_keypair, generate_secret32};
use lanlock_server::{
    admin::spawn_server_admin_http,
    appliance::{
        generate_self_signed_lan_tls, init_appliance, load_appliance, reset_admin_credentials,
        AppliancePaths, InitApplianceRequest,
    },
    backup::{
        export_encrypted_backup_from_dir, restore_encrypted_backup_to_dir,
        verify_encrypted_backup_bytes, RestoreOptions,
    },
    esp32::{
        export_esp32_bundle_bytes, import_esp32_bundle_into_store, verify_esp32_bundle_bytes,
        write_esp32_bundle_file, DEFAULT_ESP32_KDF_ITERATIONS,
    },
    health::spawn_beacon_health_probe_loop,
    metrics::{spawn_server_health_http, spawn_server_metrics_listener},
    spawn_server, spawn_server_webui_https,
    watchdog_client::spawn_watchdog_heartbeat_loop,
    ServerRuntimeState,
};
use rand_core::{OsRng, RngCore};
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

#[derive(Clone, Copy, ValueEnum)]
enum CliSessionProfile {
    Strict,
    Balanced,
    Relaxed,
}

impl From<CliSessionProfile> for SessionSecurityPreset {
    fn from(p: CliSessionProfile) -> Self {
        match p {
            CliSessionProfile::Strict => SessionSecurityPreset::Strict,
            CliSessionProfile::Balanced => SessionSecurityPreset::Balanced,
            CliSessionProfile::Relaxed => SessionSecurityPreset::Relaxed,
        }
    }
}

#[derive(Parser)]
#[command(
    name = "lanlock-server",
    about = "LAN Lock v1 Raspberry Pi Zero Server Appliance, Management Web UI & Encrypted Backup CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: ServerCommand,
}

#[derive(Subcommand)]
enum ServerCommand {
    /// Secure-by-default first-run appliance initialization (unique keys, Argon2id admin, TLS cert).
    Init {
        #[arg(long, default_value = "/var/lib/lanlock-server")]
        data_dir: PathBuf,
        #[arg(long, default_value = "lanlock-server-1")]
        server_id: String,
        #[arg(long, default_value = "admin")]
        admin_user: String,
        /// Optional env var holding operator-defined admin password (>= 12 chars) for headless setup.
        #[arg(long)]
        admin_password_env: Option<String>,
        /// Optional operator-supplied TLS certificate PEM path (auto-generates self-signed LAN TLS if omitted).
        #[arg(long)]
        tls_cert: Option<PathBuf>,
        /// Optional operator-supplied TLS private key PEM path.
        #[arg(long)]
        tls_key: Option<PathBuf>,
        /// Additional SAN hostnames or LAN IPs for auto-generated TLS certificate.
        #[arg(long = "tls-san")]
        tls_sans: Vec<String>,
        /// Session timeout & lockout security profile (defaults strictly to `strict`: 15m/1h/3->30m).
        #[arg(long, value_enum, default_value_t = CliSessionProfile::Strict)]
        session_profile: CliSessionProfile,
        #[arg(long, default_value_t = DEFAULT_AUDIT_MAX_ENTRIES)]
        audit_max_entries: usize,
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Run the `:7443` client unlock service and optional HTTPS Web UI / token admin API.
    Run {
        #[arg(long, default_value = "/var/lib/lanlock-server")]
        data_dir: PathBuf,
        #[arg(long, default_value = "0.0.0.0:7443")]
        bind: SocketAddr,
        /// Optional dedicated HTTPS bind address for the Management Web UI (omit to disable Web UI cleanly).
        #[arg(long)]
        webui_bind: Option<SocketAddr>,
        /// Optional separate HTTP bind address for Bearer-token automation API (`/v1/admin/*`).
        #[arg(long)]
        admin_bind: Option<SocketAddr>,
        /// Explicitly allow one-time-console-token HTTPS `/setup` wizard if `--data-dir` is uninitialized.
        #[arg(long, default_value_t = false)]
        allow_web_init: bool,
        /// Optional runtime Watchdog URL override (`FR-036`, `I1`).
        #[arg(long)]
        watchdog_url: Option<String>,
        /// Optional runtime pinned Watchdog Ed25519 public key (64-hex).
        #[arg(long)]
        watchdog_pk_hex: Option<String>,
        /// Optional Watchdog heartbeat interval override (seconds).
        #[arg(long, default_value_t = 300)]
        watchdog_heartbeat_secs: u64,
        /// Optional Watchdog unreachable cached-grace override (seconds; 0 = strict fail-closed).
        #[arg(long, default_value_t = 0)]
        watchdog_cached_grace_secs: u64,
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
        /// Opt-in per-enrolled-client metric labels on `/metrics` (unknown callers bucketed as `unknown`; `FR-054`).
        #[arg(
            long,
            env = "LANLOCK_METRICS_PER_CLIENT_LABELS",
            default_value_t = false
        )]
        metrics_per_client_labels: bool,
        /// Background off-site beacon probe interval in seconds for cached metrics (`0` disables probing; `FR-059`).
        #[arg(long, env = "LANLOCK_METRICS_BEACON_PROBE_SECS", default_value_t = 60)]
        metrics_beacon_probe_secs: u64,
        /// Optional lightweight HTTP bind address serving only `/livez` and `/readyz` for headless deployments (`FR-053`).
        #[arg(long, env = "LANLOCK_HEALTH_BIND")]
        health_bind: Option<SocketAddr>,
    },
    /// Local physical-console / root-shell recovery: reset admin password, optionally disable TOTP 2FA.
    ResetAdmin {
        #[arg(long, default_value = "/var/lib/lanlock-server")]
        data_dir: PathBuf,
        #[arg(long)]
        admin_user: Option<String>,
        #[arg(long)]
        admin_password_env: Option<String>,
        #[arg(long, default_value_t = false)]
        disable_totp: bool,
    },
    /// Dedicated encrypted server backup export, dry-run verify, and drop-in hardware restore (`.llbak`).
    Backup {
        #[command(subcommand)]
        action: BackupCommand,
    },
    /// Format a copy-pasteable `LLDESC1:` Anaconda Enrollment Descriptor from local server identity (`FR-032`).
    Descriptor {
        #[arg(long, default_value = "/var/lib/lanlock-server")]
        data_dir: PathBuf,
        #[arg(long)]
        server_admin_url: String,
        #[arg(long)]
        server_unlock_addr: String,
        /// Optional env var holding the 64-hex enrollment token (prompts on stdin if omitted).
        #[arg(long)]
        enroll_token_env: Option<String>,
        #[arg(long)]
        policy_id: Option<uuid::Uuid>,
    },
    /// Export an encrypted `LANLOCK_ESP32_V1` companion bundle for ESP32 USB/serial provisioning (`FR-046`).
    Esp32Export {
        #[arg(long, default_value = "/var/lib/lanlock-server")]
        data_dir: PathBuf,
        #[arg(long = "out")]
        output: PathBuf,
        #[arg(long = "client-id")]
        client_ids: Vec<uuid::Uuid>,
        #[arg(long)]
        passphrase_env: Option<String>,
        #[arg(long, default_value_t = DEFAULT_ESP32_KDF_ITERATIONS)]
        kdf_iterations: u32,
    },
    /// Non-destructive dry-run verification of an encrypted `LANLOCK_ESP32_V1` companion bundle (`FR-046`).
    Esp32Verify {
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long)]
        passphrase_env: Option<String>,
    },
    /// Verify and import an encrypted `LANLOCK_ESP32_V1` companion bundle into a server store (`FR-046`).
    Esp32Import {
        #[arg(long, default_value = "/var/lib/lanlock-server")]
        data_dir: PathBuf,
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long)]
        passphrase_env: Option<String>,
    },
}

#[derive(Subcommand)]
enum BackupCommand {
    /// Export an Argon2id + ChaCha20-Poly1305 encrypted `.llbak` server backup (`0600`).
    Export {
        #[arg(long, default_value = "/var/lib/lanlock-server")]
        data_dir: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        passphrase_env: Option<String>,
    },
    /// Non-destructive dry-run verification of an encrypted `.llbak` archive.
    Verify {
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long)]
        passphrase_env: Option<String>,
    },
    /// Staging-validated atomic restore onto replacement hardware (requires `--force` on initialized dir).
    Restore {
        #[arg(long, default_value = "/var/lib/lanlock-server")]
        data_dir: PathBuf,
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long)]
        passphrase_env: Option<String>,
        #[arg(long, default_value_t = false)]
        keep_local_admin: bool,
        #[arg(long, default_value_t = false)]
        keep_local_tls: bool,
        #[arg(long, default_value_t = false)]
        force: bool,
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
        ServerCommand::Init {
            data_dir,
            server_id,
            admin_user,
            admin_password_env,
            tls_cert,
            tls_key,
            tls_sans,
            session_profile,
            audit_max_entries,
            force,
        } => {
            let password = match read_secret(
                admin_password_env.as_deref(),
                "Enter new Web UI administrator password (>= 12 chars): ",
            ) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("lanlock-server init: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let custom_cert = match tls_cert {
                Some(p) => match std::fs::read_to_string(&p) {
                    Ok(c) => Some(c),
                    Err(e) => {
                        eprintln!("lanlock-server init: failed reading --tls-cert: {e}");
                        return ExitCode::FAILURE;
                    }
                },
                None => None,
            };
            let custom_key = match tls_key {
                Some(p) => match std::fs::read_to_string(&p) {
                    Ok(k) => Some(k),
                    Err(e) => {
                        eprintln!("lanlock-server init: failed reading --tls-key: {e}");
                        return ExitCode::FAILURE;
                    }
                },
                None => None,
            };

            let req = InitApplianceRequest {
                server_id,
                admin_username: admin_user,
                admin_password: password,
                tls_sans,
                custom_tls_cert_pem: custom_cert,
                custom_tls_key_pem: custom_key,
                session_security: SessionSecurityConfig::from_preset(session_profile.into()),
                audit_max_entries,
                force,
            };
            match init_appliance(&data_dir, req) {
                Ok(loaded) => {
                    println!(
                        "Initialized LAN Lock server '{}' in {} (ed25519_pk={})",
                        loaded.meta.server_id,
                        loaded.paths.data_dir.display(),
                        hex::encode(loaded.server_sk.verifying_key().to_bytes())
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("lanlock-server init failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        ServerCommand::Run {
            data_dir,
            bind,
            webui_bind,
            admin_bind,
            allow_web_init,
            watchdog_url,
            watchdog_pk_hex,
            watchdog_heartbeat_secs,
            watchdog_cached_grace_secs,
            metrics_bind,
            metrics_auth_token_env,
            metrics_tls_cert,
            metrics_tls_key,
            metrics_per_client_labels,
            metrics_beacon_probe_secs,
            health_bind,
        } => {
            let paths = AppliancePaths::from_dir(&data_dir);
            let (state, tls_cert_pem, tls_key_pem) = if paths.is_initialized() {
                let loaded = match load_appliance(&data_dir) {
                    Ok(l) => l,
                    Err(e) => {
                        eprintln!("lanlock-server run: failed loading appliance: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let store = match SqliteServerStore::open(&loaded.paths.db_path) {
                    Ok(s) => Arc::new(s),
                    Err(e) => {
                        eprintln!("lanlock-server run: failed opening database: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let audit = Arc::new(JsonlFileAuditSink::new(&loaded.paths.audit_jsonl_path));
                let st = ServerRuntimeState::new(
                    loaded.meta.server_id.clone(),
                    loaded.server_sk,
                    loaded.storage_key,
                    store,
                    audit,
                )
                .with_appliance_context(
                    loaded.paths,
                    loaded.tls_cert_pem.clone(),
                    loaded.tls_key_pem.clone(),
                    None,
                );
                (Arc::new(st), loaded.tls_cert_pem, loaded.tls_key_pem)
            } else if allow_web_init {
                if webui_bind.is_none() {
                    eprintln!("lanlock-server run: --allow-web-init requires --webui-bind");
                    return ExitCode::FAILURE;
                }
                if let Err(e) = std::fs::create_dir_all(&paths.data_dir) {
                    eprintln!("lanlock-server run: failed creating data-dir: {e}");
                    return ExitCode::FAILURE;
                }
                let (cert_str, key_str) = match generate_self_signed_lan_tls(&[]) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("lanlock-server run: failed generating setup TLS cert: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let store = match SqliteServerStore::open(&paths.db_path) {
                    Ok(s) => Arc::new(s),
                    Err(e) => {
                        eprintln!("lanlock-server run: failed opening setup database: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let audit = Arc::new(JsonlFileAuditSink::new(&paths.audit_jsonl_path));
                let mut tok_bytes = Zeroizing::new([0u8; 32]);
                OsRng.fill_bytes(tok_bytes.as_mut());
                let setup_token = Zeroizing::new(hex::encode(tok_bytes.as_ref()));
                eprintln!("====================================================================");
                eprintln!("LAN LOCK FIRST-RUN WEB SETUP ENABLED (--allow-web-init)");
                eprintln!("One-time setup token: {}", *setup_token);
                eprintln!(
                    "Open https://{}/setup to complete initialization.",
                    webui_bind.unwrap()
                );
                eprintln!("====================================================================");

                let cert_bytes = cert_str.into_bytes();
                let key_bytes = key_str.into_bytes();
                let st = ServerRuntimeState::new(
                    "uninitialized".to_string(),
                    generate_ed25519_keypair(),
                    generate_secret32(),
                    store,
                    audit,
                )
                .with_appliance_context(
                    paths,
                    cert_bytes.clone(),
                    key_bytes.clone(),
                    Some(setup_token),
                );
                (Arc::new(st), cert_bytes, key_bytes)
            } else {
                eprintln!(
                    "lanlock-server run refused: {} is not initialized. Run `lanlock-server init --data-dir {}` first (or pass `--allow-web-init --webui-bind <ADDR>`).",
                    data_dir.display(),
                    data_dir.display()
                );
                return ExitCode::FAILURE;
            };

            if let (Some(wd_url), Some(wd_pk)) = (watchdog_url, watchdog_pk_hex) {
                state
                    .watchdog
                    .set_override_config(Some(WatchdogPairingConfig {
                        enabled: true,
                        watchdog_url: wd_url,
                        watchdog_ed25519_pk_hex: wd_pk,
                        heartbeat_interval_secs: watchdog_heartbeat_secs.max(1),
                        cached_grace_secs: watchdog_cached_grace_secs,
                        request_timeout_ms: 2_000,
                        ca_bundle_pem_path: None,
                    }));
            }
            let _watchdog_hb_handle = spawn_watchdog_heartbeat_loop(Arc::clone(&state));

            let (addr, unlock_handle) = match spawn_server(bind, Arc::clone(&state)).await {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("lanlock-server run: failed binding unlock port {bind}: {e}");
                    return ExitCode::FAILURE;
                }
            };
            tracing::info!(bind_addr = %addr, "lanlock-server CORE_UNLOCK_V1 listening");

            let webui_handle = if let Some(w_bind) = webui_bind {
                match spawn_server_webui_https(
                    w_bind,
                    tls_cert_pem,
                    tls_key_pem,
                    Arc::clone(&state),
                )
                .await
                {
                    Ok((w_addr, h)) => {
                        tracing::info!(webui_addr = %w_addr, "lanlock-server HTTPS Web UI listening");
                        Some(h)
                    }
                    Err(e) => {
                        eprintln!("lanlock-server run: failed binding HTTPS Web UI {w_bind}: {e}");
                        unlock_handle.abort();
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                None
            };

            let admin_handle = if let Some(a_bind) = admin_bind {
                match spawn_server_admin_http(a_bind, Arc::clone(&state)).await {
                    Ok((a_addr, h)) => {
                        tracing::info!(admin_addr = %a_addr, "lanlock-server token admin API listening");
                        Some(h)
                    }
                    Err(e) => {
                        eprintln!("lanlock-server run: failed binding admin API {a_bind}: {e}");
                        unlock_handle.abort();
                        if let Some(wh) = webui_handle {
                            wh.abort();
                        }
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                None
            };

            state
                .metrics
                .set_per_client_labels(metrics_per_client_labels);

            let (metrics_handle, beacon_probe_handle) = if let Some(m_bind) = metrics_bind {
                let mcfg = match MetricsListenerConfig::from_cli_args(
                    m_bind,
                    metrics_auth_token_env.as_deref(),
                    metrics_tls_cert.as_deref(),
                    metrics_tls_key.as_deref(),
                ) {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("lanlock-server run: invalid metrics configuration: {e}");
                        unlock_handle.abort();
                        if let Some(wh) = webui_handle {
                            wh.abort();
                        }
                        if let Some(ah) = admin_handle {
                            ah.abort();
                        }
                        return ExitCode::FAILURE;
                    }
                };
                let is_tls = mcfg.is_tls();
                match spawn_server_metrics_listener(mcfg, Arc::clone(&state)).await {
                    Ok((m_addr, h)) => {
                        tracing::info!(
                            metrics_addr = %m_addr,
                            tls = is_tls,
                            per_client_labels = metrics_per_client_labels,
                            "lanlock-server Prometheus metrics listener active"
                        );
                        let probe_h = if metrics_beacon_probe_secs > 0 {
                            Some(spawn_beacon_health_probe_loop(
                                Arc::clone(&state),
                                std::time::Duration::from_secs(metrics_beacon_probe_secs),
                            ))
                        } else {
                            None
                        };
                        (Some(h), probe_h)
                    }
                    Err(e) => {
                        eprintln!(
                            "lanlock-server run: failed binding metrics listener {m_bind}: {e}"
                        );
                        unlock_handle.abort();
                        if let Some(wh) = webui_handle {
                            wh.abort();
                        }
                        if let Some(ah) = admin_handle {
                            ah.abort();
                        }
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                (None, None)
            };

            let health_handle = if let Some(h_bind) = health_bind {
                match spawn_server_health_http(h_bind, Arc::clone(&state)).await {
                    Ok((h_addr, h)) => {
                        tracing::info!(health_addr = %h_addr, "lanlock-server health probe listener active");
                        Some(h)
                    }
                    Err(e) => {
                        eprintln!(
                            "lanlock-server run: failed binding health listener {h_bind}: {e}"
                        );
                        unlock_handle.abort();
                        if let Some(wh) = webui_handle {
                            wh.abort();
                        }
                        if let Some(ah) = admin_handle {
                            ah.abort();
                        }
                        if let Some(mh) = metrics_handle {
                            mh.abort();
                        }
                        if let Some(ph) = beacon_probe_handle {
                            ph.abort();
                        }
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                None
            };

            let _ = tokio::signal::ctrl_c().await;
            unlock_handle.abort();
            if let Some(wh) = webui_handle {
                wh.abort();
            }
            if let Some(ah) = admin_handle {
                ah.abort();
            }
            if let Some(mh) = metrics_handle {
                mh.abort();
            }
            if let Some(ph) = beacon_probe_handle {
                ph.abort();
            }
            if let Some(hh) = health_handle {
                hh.abort();
            }
            ExitCode::SUCCESS
        }
        ServerCommand::ResetAdmin {
            data_dir,
            admin_user,
            admin_password_env,
            disable_totp,
        } => {
            let password = match read_secret(
                admin_password_env.as_deref(),
                "Enter replacement Web UI administrator password (>= 12 chars): ",
            ) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("lanlock-server reset-admin: {e}");
                    return ExitCode::FAILURE;
                }
            };
            match reset_admin_credentials(&data_dir, admin_user.as_deref(), &password, disable_totp)
            {
                Ok(meta) => {
                    println!(
                        "Reset administrator credentials for '{}' (totp_enabled={})",
                        meta.admin.username, meta.admin.totp_enabled
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("lanlock-server reset-admin failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        ServerCommand::Backup { action } => match action {
            BackupCommand::Export {
                data_dir,
                out,
                passphrase_env,
            } => {
                let pass = match read_secret(
                    passphrase_env.as_deref(),
                    "Enter backup encryption passphrase (>= 12 chars): ",
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("lanlock-server backup export: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                match export_encrypted_backup_from_dir(&data_dir, &out, &pass) {
                    Ok(summary) => {
                        println!(
                            "Exported encrypted backup to {} (server_id={}, clients={}, policies={}, beacons={})",
                            out.display(),
                            summary.server_id,
                            summary.client_count,
                            summary.policy_count,
                            summary.beacon_count
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("lanlock-server backup export failed: {e}");
                        ExitCode::FAILURE
                    }
                }
            }
            BackupCommand::Verify {
                input,
                passphrase_env,
            } => {
                let pass = match read_secret(
                    passphrase_env.as_deref(),
                    "Enter backup decryption passphrase: ",
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("lanlock-server backup verify: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let raw = match std::fs::read(&input) {
                    Ok(b) => b,
                    Err(e) => {
                        eprintln!("lanlock-server backup verify: failed reading file: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                match verify_encrypted_backup_bytes(&raw, &pass) {
                    Ok(s) => {
                        println!(
                            "Backup VERIFIED OK: server_id={}, clients={}, policies={}, beacons={}, audit_events={}, admin={}",
                            s.server_id,
                            s.client_count,
                            s.policy_count,
                            s.beacon_count,
                            s.audit_event_count,
                            s.admin_username
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("lanlock-server backup verify FAILED: {e}");
                        ExitCode::FAILURE
                    }
                }
            }
            BackupCommand::Restore {
                data_dir,
                input,
                passphrase_env,
                keep_local_admin,
                keep_local_tls,
                force,
            } => {
                let pass = match read_secret(
                    passphrase_env.as_deref(),
                    "Enter backup decryption passphrase: ",
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("lanlock-server backup restore: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let raw = match std::fs::read(&input) {
                    Ok(b) => b,
                    Err(e) => {
                        eprintln!("lanlock-server backup restore: failed reading file: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let opts = RestoreOptions {
                    force_overwrite: force,
                    keep_local_admin,
                    keep_local_tls,
                };
                match restore_encrypted_backup_to_dir(&data_dir, &raw, &pass, opts) {
                    Ok(loaded) => {
                        println!(
                            "Restored LAN Lock server '{}' into {} (ed25519_pk={})",
                            loaded.meta.server_id,
                            loaded.paths.data_dir.display(),
                            hex::encode(loaded.server_sk.verifying_key().to_bytes())
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("lanlock-server backup restore FAILED: {e}");
                        ExitCode::FAILURE
                    }
                }
            }
        },
        ServerCommand::Descriptor {
            data_dir,
            server_admin_url,
            server_unlock_addr,
            enroll_token_env,
            policy_id,
        } => {
            let loaded = match load_appliance(&data_dir) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("lanlock-server descriptor: failed loading appliance: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let tok = match read_secret(
                enroll_token_env.as_deref(),
                "Enter 64-hex enrollment token: ",
            ) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("lanlock-server descriptor: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let pk = loaded.server_sk.verifying_key().to_bytes();
            match EnrollmentDescriptor::new(
                server_admin_url,
                server_unlock_addr,
                &pk,
                tok.as_str().to_string(),
                policy_id,
            )
            .and_then(|d| d.encode())
            {
                Ok(encoded) => {
                    println!("{encoded}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("lanlock-server descriptor failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        ServerCommand::Esp32Export {
            data_dir,
            output,
            client_ids,
            passphrase_env,
            kdf_iterations,
        } => {
            let loaded = match load_appliance(&data_dir) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("lanlock-server esp32-export: failed loading appliance: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let pass = match read_secret(
                passphrase_env.as_deref(),
                "Enter ESP32 companion bundle passphrase (>= 12 chars): ",
            ) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("lanlock-server esp32-export: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let filter = if client_ids.is_empty() {
                None
            } else {
                Some(client_ids.as_slice())
            };
            let store = match SqliteServerStore::open(&loaded.paths.db_path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("lanlock-server esp32-export: failed opening store: {e}");
                    return ExitCode::FAILURE;
                }
            };
            match export_esp32_bundle_bytes(
                &loaded.meta.server_id,
                &loaded.server_sk,
                &loaded.storage_key,
                &store,
                &pass,
                filter,
                kdf_iterations,
            )
            .and_then(|bytes| {
                write_esp32_bundle_file(&output, &bytes)?;
                Ok(bytes.len())
            }) {
                Ok(len) => {
                    println!(
                        "Exported encrypted LANLOCK_ESP32_V1 bundle ({len} bytes) to {}",
                        output.display()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("lanlock-server esp32-export FAILED: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        ServerCommand::Esp32Verify {
            input,
            passphrase_env,
        } => {
            let pass = match read_secret(
                passphrase_env.as_deref(),
                "Enter ESP32 companion bundle passphrase: ",
            ) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("lanlock-server esp32-verify: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let raw = match std::fs::read(&input) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("lanlock-server esp32-verify: {e}");
                    return ExitCode::FAILURE;
                }
            };
            match verify_esp32_bundle_bytes(&raw, &pass) {
                Ok(s) => {
                    println!(
                        "ESP32 bundle OK: server_id={} pk={} clients={} beacons={} kdf_iters={}",
                        s.server_id,
                        s.server_ed25519_pk_hex,
                        s.client_count,
                        s.beacon_count,
                        s.kdf_iterations
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("lanlock-server esp32-verify FAILED: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        ServerCommand::Esp32Import {
            data_dir,
            input,
            passphrase_env,
        } => {
            let loaded = match load_appliance(&data_dir) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("lanlock-server esp32-import: failed loading appliance: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let pass = match read_secret(
                passphrase_env.as_deref(),
                "Enter ESP32 companion bundle passphrase: ",
            ) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("lanlock-server esp32-import: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let raw = match std::fs::read(&input) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("lanlock-server esp32-import: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let store = match SqliteServerStore::open(&loaded.paths.db_path) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("lanlock-server esp32-import: failed opening store: {e}");
                    return ExitCode::FAILURE;
                }
            };
            match import_esp32_bundle_into_store(&raw, &pass, &loaded.storage_key, &store) {
                Ok(s) => {
                    println!(
                        "Imported ESP32 bundle '{}' ({} clients, {} beacons) into {}",
                        s.server_id,
                        s.client_count,
                        s.beacon_count,
                        data_dir.display()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("lanlock-server esp32-import FAILED: {e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}
