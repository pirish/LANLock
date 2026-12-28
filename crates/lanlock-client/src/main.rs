use std::{
    io::{self, Read, Write},
    path::PathBuf,
    process::ExitCode,
    time::Duration,
};

use clap::{Parser, Subcommand};
use lanlock_client::{
    adapters::{
        clevis_decrypt_jwe_with_key, clevis_encrypt_jwe_with_key, parse_clevis_jwe_header,
        unwrap_secret_with_key, wrap_secret_with_key, AdapterBindingContext,
        AdapterWrappedEnvelope, ADAPTER_CLEVIS,
    },
    askpass::{build_runtime_config, run_askpass_agent_live, AskpassOutcome},
    duress::{execute_verified_duress_with_power, LinuxPowerController},
    orchestrator::{run_unlock_orchestrator, UnlockOutcome},
    EXIT_DURESS_VERIFIED, EXIT_FALLBACK_CONSOLE,
};
use lanlock_core::{
    collectors::{
        canary::{CanaryEndpoint, LiveCanaryCollector},
        linux::{LinuxHardwareCollector, LinuxLanCollector},
    },
    config::ClientConfigBundle,
    keyprotect::AutoKeyProtectionProvider,
    luks::CryptsetupLuksBackend,
};
use lanlock_proto::crypto::{verifying_key_from_bytes, Secret32};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "lanlock-client",
    about = "LAN Lock v1 early-boot unlock client"
)]
struct Cli {
    #[command(subcommand)]
    command: ClientCommand,
}

#[derive(Subcommand)]
enum ClientCommand {
    /// Early-boot systemd-ask-password agent invoked by dracut/90lanlock.
    Askpass {
        /// Path to non-secret ClientConfigBundle JSON (`/etc/lanlock/client.json`).
        #[arg(long, default_value = "/etc/lanlock/client.json")]
        config: PathBuf,
        /// Directory containing systemd `ask.*` files.
        #[arg(long, default_value = "/run/systemd/ask-password")]
        ask_dir: PathBuf,
    },
    /// Preserved direct unlock mode outputting derived volume key(s) on stdout.
    Unlock {
        /// Path to non-secret ClientConfigBundle JSON (`/etc/lanlock/client.json`).
        #[arg(long)]
        config: PathBuf,
        /// Disable stdin console interrupt watcher.
        #[arg(long, default_value_t = false)]
        no_console_watch: bool,
    },
    /// Early-boot BusyBox keyscript mode for Debian `initramfs-tools` & Arch `mkinitcpio` (`FR-048`).
    Keyscript {
        /// Path to non-secret ClientConfigBundle JSON (`/etc/lanlock/client.json`).
        #[arg(long, default_value = "/etc/lanlock/client.json")]
        config: PathBuf,
        /// Target LUKS volume UUID or device source (`CRYPTTAB_SOURCE`).
        #[arg(long)]
        volume: Option<String>,
        /// Disable stdin console interrupt watcher.
        #[arg(long, default_value_t = false)]
        no_console_watch: bool,
    },
    /// Wrap a stdin secret under live split-secret KEK into `AdapterWrappedEnvelope` JSON (`FR-049`).
    WrapKey {
        /// Path to non-secret ClientConfigBundle JSON (`/etc/lanlock/client.json`).
        #[arg(long, default_value = "/etc/lanlock/client.json")]
        config: PathBuf,
        /// Target LUKS2 volume UUID.
        #[arg(long)]
        volume: String,
        /// Target adapter domain (`clevis` or `systemd-cryptsetup`).
        #[arg(long, default_value = "systemd-cryptsetup")]
        adapter: String,
    },
    /// Unwrap an `AdapterWrappedEnvelope` JSON from stdin via live split-secret unlock (`FR-049`).
    UnwrapKey {
        /// Path to non-secret ClientConfigBundle JSON (`/etc/lanlock/client.json`).
        #[arg(long, default_value = "/etc/lanlock/client.json")]
        config: PathBuf,
    },
    /// Encrypt stdin plaintext into RFC 7516 compact `A256GCM` JWE for the Clevis `lanlock` pin (`U1`).
    ClevisEncrypt {
        /// Path to non-secret ClientConfigBundle JSON (`/etc/lanlock/client.json`).
        #[arg(long, default_value = "/etc/lanlock/client.json")]
        config: PathBuf,
        /// Target LUKS2 volume UUID.
        #[arg(long)]
        volume: String,
    },
    /// Decrypt a Clevis `lanlock` RFC 7516 compact JWE from stdin via live split-secret unlock (`U1`).
    ClevisDecrypt {
        /// Path to non-secret ClientConfigBundle JSON (`/etc/lanlock/client.json`).
        #[arg(long, default_value = "/etc/lanlock/client.json")]
        config: PathBuf,
    },
}

fn read_stdin_bounded(max_bytes: usize) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut buf = Vec::new();
    io::stdin()
        .take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read stdin: {e}"))?;
    if buf.len() > max_bytes {
        return Err(format!("stdin payload exceeds {max_bytes} byte limit"));
    }
    Ok(Zeroizing::new(buf))
}

fn select_volume_key<'a>(
    volume_keys: &'a [(String, Secret32)],
    requested_volume: Option<&str>,
) -> Option<&'a Secret32> {
    if let Some(req) = requested_volume {
        let req_trimmed = req.trim();
        let req_uuid = req_trimmed
            .strip_prefix("UUID=")
            .or_else(|| req_trimmed.strip_prefix("/dev/disk/by-uuid/"))
            .unwrap_or(req_trimmed);
        if let Some((_, k)) = volume_keys
            .iter()
            .find(|(u, _)| u.eq_ignore_ascii_case(req_uuid) || u.eq_ignore_ascii_case(req_trimmed))
        {
            return Some(k);
        }
    }
    if volume_keys.len() == 1 {
        Some(&volume_keys[0].1)
    } else {
        None
    }
}

async fn run_live_single_unlock(
    bundle: &ClientConfigBundle,
    watch_console: bool,
) -> Result<UnlockOutcome, String> {
    let key_provider = AutoKeyProtectionProvider::default();
    let cfg = build_runtime_config(bundle, &key_provider).map_err(|e| e.to_string())?;
    let cancel = CancellationToken::new();
    let cancel_sig = cancel.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        cancel_sig.cancel();
    });
    if watch_console {
        let cancel_tty = cancel.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 1];
            if io::stdin().read(&mut buf).is_ok() {
                cancel_tty.cancel();
            }
        });
    }
    let http = reqwest::Client::builder()
        .timeout(cfg.io_timeout)
        .build()
        .map_err(|e| e.to_string())?;
    let hw = LinuxHardwareCollector::default();
    let lan = LinuxLanCollector {
        ntp_servers: bundle.network.ntp_servers.clone(),
        probe_timeout: Duration::from_millis(800),
    };
    let canary = build_canary_collector(bundle);
    Ok(run_unlock_orchestrator(&cfg, &http, &hw, &lan, &canary, cancel).await)
}

fn binding_context_from_bundle(
    bundle: &ClientConfigBundle,
    config_path: &std::path::Path,
    volume_uuid: String,
    adapter: String,
) -> AdapterBindingContext {
    AdapterBindingContext {
        adapter,
        client_id: bundle.client_id,
        volume_uuid,
        config_path: config_path.display().to_string(),
        server_pk_hex: bundle.server_pk_hex.clone(),
        beacon_pks_hex: bundle
            .beacons
            .iter()
            .map(|b| b.beacon_pk_hex.clone())
            .collect(),
        share_epoch: bundle.share_epoch,
    }
}

fn build_canary_collector(bundle: &ClientConfigBundle) -> LiveCanaryCollector {
    let mut endpoints = Vec::new();
    for c in &bundle.canaries {
        let Ok(pk_vec) = hex::decode(&c.canary_pk_hex) else {
            continue;
        };
        let Ok(pk_arr): Result<[u8; 32], _> = pk_vec.try_into() else {
            continue;
        };
        let Ok(vk) = verifying_key_from_bytes(&pk_arr) else {
            continue;
        };
        match c.transport.as_str() {
            "https" => endpoints.push(CanaryEndpoint::Https {
                url: c.target.clone(),
                verifying_key: vk,
            }),
            "dns_txt" => {
                if let Some(dns_server) = c.dns_server {
                    endpoints.push(CanaryEndpoint::DnsTxt {
                        domain: c.target.clone(),
                        dns_server,
                        verifying_key: vk,
                    });
                }
            }
            _ => {}
        }
    }
    LiveCanaryCollector::new(endpoints, Duration::from_secs(2))
}

#[tokio::main]
async fn main() -> ExitCode {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cli = Cli::parse();

    match cli.command {
        ClientCommand::Askpass { config, ask_dir } => {
            let bundle = match ClientConfigBundle::read_from_path(&config) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("lanlock-client askpass: invalid config ({e}); leaving console prompt active");
                    return ExitCode::SUCCESS;
                }
            };
            let http = match reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .build()
            {
                Ok(c) => c,
                Err(_) => return ExitCode::SUCCESS,
            };

            let cancel = CancellationToken::new();
            let cancel_sig = cancel.clone();
            tokio::spawn(async move {
                let _ = tokio::signal::ctrl_c().await;
                cancel_sig.cancel();
            });

            let key_provider = AutoKeyProtectionProvider::default();
            let luks = CryptsetupLuksBackend::default();
            let hw = LinuxHardwareCollector::default();
            let lan = LinuxLanCollector {
                ntp_servers: bundle.network.ntp_servers.clone(),
                probe_timeout: Duration::from_millis(800),
            };
            let canary = build_canary_collector(&bundle);

            match run_askpass_agent_live(
                &bundle,
                &ask_dir,
                &http,
                &key_provider,
                &luks,
                &hw,
                &lan,
                &canary,
                cancel,
                Duration::from_millis(1500),
            )
            .await
            {
                AskpassOutcome::Unlocked { .. }
                | AskpassOutcome::NoMatchingPrompts
                | AskpassOutcome::ManualOverride
                | AskpassOutcome::FallbackConsole { .. } => ExitCode::SUCCESS,
                AskpassOutcome::DuressExecuted {
                    action,
                    post_action,
                    ..
                } => {
                    eprintln!(
                        "lanlock-client askpass: executed verified opt-in duress ({action:?}, post_action={post_action:?})"
                    );
                    ExitCode::from(EXIT_DURESS_VERIFIED as u8)
                }
            }
        }
        ClientCommand::Unlock {
            config,
            no_console_watch,
        } => {
            let bundle = match ClientConfigBundle::read_from_path(&config) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("lanlock-client: invalid config: {e}");
                    return ExitCode::from(EXIT_FALLBACK_CONSOLE as u8);
                }
            };
            let key_provider = AutoKeyProtectionProvider::default();
            let cfg = match build_runtime_config(&bundle, &key_provider) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("lanlock-client: {e}");
                    return ExitCode::from(EXIT_FALLBACK_CONSOLE as u8);
                }
            };

            let cancel = CancellationToken::new();
            let cancel_sig = cancel.clone();
            tokio::spawn(async move {
                let _ = tokio::signal::ctrl_c().await;
                cancel_sig.cancel();
            });

            if !no_console_watch {
                let cancel_tty = cancel.clone();
                std::thread::spawn(move || {
                    let mut buf = [0u8; 1];
                    if io::stdin().read(&mut buf).is_ok() {
                        cancel_tty.cancel();
                    }
                });
            }

            let http = match reqwest::Client::builder().timeout(cfg.io_timeout).build() {
                Ok(c) => c,
                Err(_) => return ExitCode::from(EXIT_FALLBACK_CONSOLE as u8),
            };
            let hw = LinuxHardwareCollector::default();
            let lan = LinuxLanCollector {
                ntp_servers: bundle.network.ntp_servers.clone(),
                probe_timeout: Duration::from_millis(800),
            };
            let canary = build_canary_collector(&bundle);

            match run_unlock_orchestrator(&cfg, &http, &hw, &lan, &canary, cancel).await {
                UnlockOutcome::Unlocked { volume_keys } => {
                    let mut stdout = io::stdout().lock();
                    if volume_keys.len() == 1 {
                        let _ = stdout.write_all(volume_keys[0].1.as_bytes());
                    } else {
                        for (vol_uuid, key) in &volume_keys {
                            let _ = writeln!(stdout, "{vol_uuid}:{}", hex::encode(key.as_bytes()));
                        }
                    }
                    let _ = stdout.flush();
                    ExitCode::SUCCESS
                }
                UnlockOutcome::FallbackConsole { reason, .. } => {
                    eprintln!(
                        "lanlock-client: falling back to local console passphrase ({reason})"
                    );
                    ExitCode::from(EXIT_FALLBACK_CONSOLE as u8)
                }
                UnlockOutcome::DuressVerified { source, action, .. } => {
                    eprintln!(
                        "lanlock-client: verified opt-in duress from {source:?} ({action:?})"
                    );
                    ExitCode::from(EXIT_DURESS_VERIFIED as u8)
                }
            }
        }
        ClientCommand::Keyscript {
            config,
            volume,
            no_console_watch,
        } => {
            let bundle = match ClientConfigBundle::read_from_path(&config) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("lanlock-client keyscript: invalid config: {e}");
                    return ExitCode::from(EXIT_FALLBACK_CONSOLE as u8);
                }
            };
            match run_live_single_unlock(&bundle, !no_console_watch).await {
                Ok(UnlockOutcome::Unlocked { volume_keys }) => {
                    if let Some(key) = select_volume_key(&volume_keys, volume.as_deref()) {
                        let mut stdout = io::stdout().lock();
                        let _ = stdout.write_all(key.as_bytes());
                        let _ = stdout.flush();
                        ExitCode::SUCCESS
                    } else {
                        eprintln!("lanlock-client keyscript: target volume key not found");
                        ExitCode::from(EXIT_FALLBACK_CONSOLE as u8)
                    }
                }
                Ok(UnlockOutcome::DuressVerified { action, .. }) => {
                    let luks = CryptsetupLuksBackend::default();
                    let power = LinuxPowerController;
                    let _ = execute_verified_duress_with_power(
                        bundle.allow_duress_execution,
                        bundle.duress_mode,
                        bundle.post_duress_action,
                        action,
                        &bundle.volumes,
                        &luks,
                        &power,
                    );
                    ExitCode::from(EXIT_DURESS_VERIFIED as u8)
                }
                Ok(UnlockOutcome::FallbackConsole { reason, .. }) => {
                    eprintln!("lanlock-client keyscript: fallback to console ({reason})");
                    ExitCode::from(EXIT_FALLBACK_CONSOLE as u8)
                }
                Err(e) => {
                    eprintln!("lanlock-client keyscript: {e}");
                    ExitCode::from(EXIT_FALLBACK_CONSOLE as u8)
                }
            }
        }
        ClientCommand::WrapKey {
            config,
            volume,
            adapter,
        } => {
            let bundle = match ClientConfigBundle::read_from_path(&config) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("lanlock-client wrap-key: invalid config: {e}");
                    return ExitCode::from(EXIT_FALLBACK_CONSOLE as u8);
                }
            };
            let secret = match read_stdin_bounded(4096) {
                Ok(s) if !s.is_empty() => s,
                Ok(_) => {
                    eprintln!("lanlock-client wrap-key: empty stdin secret");
                    return ExitCode::FAILURE;
                }
                Err(e) => {
                    eprintln!("lanlock-client wrap-key: {e}");
                    return ExitCode::FAILURE;
                }
            };
            match run_live_single_unlock(&bundle, false).await {
                Ok(UnlockOutcome::Unlocked { volume_keys }) => {
                    let Some(key) = select_volume_key(&volume_keys, Some(&volume)) else {
                        eprintln!("lanlock-client wrap-key: volume {volume} not in unlocked keys");
                        return ExitCode::from(EXIT_FALLBACK_CONSOLE as u8);
                    };
                    let ctx = binding_context_from_bundle(&bundle, &config, volume, adapter);
                    match wrap_secret_with_key(key, &ctx, &secret) {
                        Ok(env) => {
                            if let Ok(json) = serde_json::to_string(&env) {
                                let mut stdout = io::stdout().lock();
                                let _ = writeln!(stdout, "{json}");
                                let _ = stdout.flush();
                                ExitCode::SUCCESS
                            } else {
                                ExitCode::FAILURE
                            }
                        }
                        Err(e) => {
                            eprintln!("lanlock-client wrap-key: {e}");
                            ExitCode::FAILURE
                        }
                    }
                }
                Ok(UnlockOutcome::DuressVerified { .. }) => {
                    ExitCode::from(EXIT_DURESS_VERIFIED as u8)
                }
                Ok(UnlockOutcome::FallbackConsole { reason, .. }) => {
                    eprintln!("lanlock-client wrap-key: denied ({reason})");
                    ExitCode::from(EXIT_FALLBACK_CONSOLE as u8)
                }
                Err(e) => {
                    eprintln!("lanlock-client wrap-key: {e}");
                    ExitCode::from(EXIT_FALLBACK_CONSOLE as u8)
                }
            }
        }
        ClientCommand::UnwrapKey { config } => {
            let raw = match read_stdin_bounded(16_384) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("lanlock-client unwrap-key: {e}");
                    return ExitCode::from(EXIT_FALLBACK_CONSOLE as u8);
                }
            };
            let env: AdapterWrappedEnvelope = match serde_json::from_slice(&raw) {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("lanlock-client unwrap-key: invalid envelope JSON: {e}");
                    return ExitCode::from(EXIT_FALLBACK_CONSOLE as u8);
                }
            };
            let cfg_path = if config.exists() {
                config
            } else {
                PathBuf::from(&env.config_path)
            };
            let bundle = match ClientConfigBundle::read_from_path(&cfg_path) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("lanlock-client unwrap-key: invalid config: {e}");
                    return ExitCode::from(EXIT_FALLBACK_CONSOLE as u8);
                }
            };
            match run_live_single_unlock(&bundle, false).await {
                Ok(UnlockOutcome::Unlocked { volume_keys }) => {
                    let Some(key) = select_volume_key(&volume_keys, Some(&env.volume_uuid)) else {
                        eprintln!("lanlock-client unwrap-key: volume key missing");
                        return ExitCode::from(EXIT_FALLBACK_CONSOLE as u8);
                    };
                    match unwrap_secret_with_key(
                        key,
                        &env,
                        &bundle.client_id,
                        &bundle.server_pk_hex,
                    ) {
                        Ok(pt) => {
                            let mut stdout = io::stdout().lock();
                            let _ = stdout.write_all(&pt);
                            let _ = stdout.flush();
                            ExitCode::SUCCESS
                        }
                        Err(e) => {
                            eprintln!("lanlock-client unwrap-key: {e}");
                            ExitCode::from(EXIT_FALLBACK_CONSOLE as u8)
                        }
                    }
                }
                Ok(UnlockOutcome::DuressVerified { action, .. }) => {
                    let luks = CryptsetupLuksBackend::default();
                    let power = LinuxPowerController;
                    let _ = execute_verified_duress_with_power(
                        bundle.allow_duress_execution,
                        bundle.duress_mode,
                        bundle.post_duress_action,
                        action,
                        &bundle.volumes,
                        &luks,
                        &power,
                    );
                    ExitCode::from(EXIT_DURESS_VERIFIED as u8)
                }
                Ok(UnlockOutcome::FallbackConsole { reason, .. }) => {
                    eprintln!("lanlock-client unwrap-key: fallback ({reason})");
                    ExitCode::from(EXIT_FALLBACK_CONSOLE as u8)
                }
                Err(e) => {
                    eprintln!("lanlock-client unwrap-key: {e}");
                    ExitCode::from(EXIT_FALLBACK_CONSOLE as u8)
                }
            }
        }
        ClientCommand::ClevisEncrypt { config, volume } => {
            let bundle = match ClientConfigBundle::read_from_path(&config) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("lanlock-client clevis-encrypt: invalid config: {e}");
                    return ExitCode::from(EXIT_FALLBACK_CONSOLE as u8);
                }
            };
            let plaintext = match read_stdin_bounded(65_536) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("lanlock-client clevis-encrypt: {e}");
                    return ExitCode::FAILURE;
                }
            };
            match run_live_single_unlock(&bundle, false).await {
                Ok(UnlockOutcome::Unlocked { volume_keys }) => {
                    let Some(key) = select_volume_key(&volume_keys, Some(&volume)) else {
                        eprintln!("lanlock-client clevis-encrypt: volume {volume} missing");
                        return ExitCode::from(EXIT_FALLBACK_CONSOLE as u8);
                    };
                    let ctx = binding_context_from_bundle(
                        &bundle,
                        &config,
                        volume,
                        ADAPTER_CLEVIS.to_string(),
                    );
                    match clevis_encrypt_jwe_with_key(key, &ctx, &plaintext) {
                        Ok(jwe) => {
                            let mut stdout = io::stdout().lock();
                            let _ = writeln!(stdout, "{jwe}");
                            let _ = stdout.flush();
                            ExitCode::SUCCESS
                        }
                        Err(e) => {
                            eprintln!("lanlock-client clevis-encrypt: {e}");
                            ExitCode::FAILURE
                        }
                    }
                }
                Ok(UnlockOutcome::DuressVerified { .. }) => {
                    ExitCode::from(EXIT_DURESS_VERIFIED as u8)
                }
                Ok(UnlockOutcome::FallbackConsole { reason, .. }) => {
                    eprintln!("lanlock-client clevis-encrypt: denied ({reason})");
                    ExitCode::from(EXIT_FALLBACK_CONSOLE as u8)
                }
                Err(e) => {
                    eprintln!("lanlock-client clevis-encrypt: {e}");
                    ExitCode::from(EXIT_FALLBACK_CONSOLE as u8)
                }
            }
        }
        ClientCommand::ClevisDecrypt { config } => {
            let raw = match read_stdin_bounded(131_072) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("lanlock-client clevis-decrypt: {e}");
                    return ExitCode::from(EXIT_FALLBACK_CONSOLE as u8);
                }
            };
            let jwe_str = match std::str::from_utf8(&raw) {
                Ok(s) => s.trim().to_string(),
                Err(_) => {
                    eprintln!("lanlock-client clevis-decrypt: non-UTF8 JWE");
                    return ExitCode::from(EXIT_FALLBACK_CONSOLE as u8);
                }
            };
            let parsed = match parse_clevis_jwe_header(&jwe_str) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("lanlock-client clevis-decrypt: {e}");
                    return ExitCode::from(EXIT_FALLBACK_CONSOLE as u8);
                }
            };
            let header = parsed.header;
            let cfg_path = if config.exists() {
                config
            } else {
                PathBuf::from(&header.clevis.lanlock.config_path)
            };
            let bundle = match ClientConfigBundle::read_from_path(&cfg_path) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("lanlock-client clevis-decrypt: invalid config: {e}");
                    return ExitCode::from(EXIT_FALLBACK_CONSOLE as u8);
                }
            };
            match run_live_single_unlock(&bundle, false).await {
                Ok(UnlockOutcome::Unlocked { volume_keys }) => {
                    let Some(key) =
                        select_volume_key(&volume_keys, Some(&header.clevis.lanlock.volume_uuid))
                    else {
                        eprintln!("lanlock-client clevis-decrypt: volume key missing");
                        return ExitCode::from(EXIT_FALLBACK_CONSOLE as u8);
                    };
                    match clevis_decrypt_jwe_with_key(
                        key,
                        &jwe_str,
                        &bundle.client_id,
                        &bundle.server_pk_hex,
                    ) {
                        Ok(pt) => {
                            let mut stdout = io::stdout().lock();
                            let _ = stdout.write_all(&pt);
                            let _ = stdout.flush();
                            ExitCode::SUCCESS
                        }
                        Err(e) => {
                            eprintln!("lanlock-client clevis-decrypt: {e}");
                            ExitCode::from(EXIT_FALLBACK_CONSOLE as u8)
                        }
                    }
                }
                Ok(UnlockOutcome::DuressVerified { action, .. }) => {
                    let luks = CryptsetupLuksBackend::default();
                    let power = LinuxPowerController;
                    let _ = execute_verified_duress_with_power(
                        bundle.allow_duress_execution,
                        bundle.duress_mode,
                        bundle.post_duress_action,
                        action,
                        &bundle.volumes,
                        &luks,
                        &power,
                    );
                    ExitCode::from(EXIT_DURESS_VERIFIED as u8)
                }
                Ok(UnlockOutcome::FallbackConsole { reason, .. }) => {
                    eprintln!("lanlock-client clevis-decrypt: fallback ({reason})");
                    ExitCode::from(EXIT_FALLBACK_CONSOLE as u8)
                }
                Err(e) => {
                    eprintln!("lanlock-client clevis-decrypt: {e}");
                    ExitCode::from(EXIT_FALLBACK_CONSOLE as u8)
                }
            }
        }
    }
}
