use std::{
    io::{self, Read, Write},
    path::PathBuf,
    process::ExitCode,
    time::Duration,
};

use clap::{Parser, Subcommand};
use lanlock_client::{
    askpass::{build_runtime_config, run_askpass_agent_live, AskpassOutcome},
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
use lanlock_proto::crypto::verifying_key_from_bytes;
use tokio_util::sync::CancellationToken;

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
    }
}
