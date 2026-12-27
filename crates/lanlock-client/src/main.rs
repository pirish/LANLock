use std::{
    io::{self, Read, Write},
    net::SocketAddr,
    path::PathBuf,
    process::ExitCode,
    time::Duration,
};

use clap::Parser;
use ed25519_dalek::SigningKey;
use lanlock_client::{
    orchestrator::{run_unlock_orchestrator, BeaconEndpointConfig, ClientConfig, UnlockOutcome},
    EXIT_DURESS_VERIFIED, EXIT_FALLBACK_CONSOLE,
};
use lanlock_core::collectors::{
    canary::LiveCanaryCollector,
    linux::{LinuxHardwareCollector, LinuxLanCollector},
};
use lanlock_proto::crypto::verifying_key_from_bytes;
use serde::Deserialize;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[derive(Debug, Parser)]
#[command(
    name = "lanlock-client",
    about = "LAN Lock v1 early-boot unlock client"
)]
struct Args {
    /// Path to JSON enrollment configuration file (contains NO secret shares or LUKS keys).
    #[arg(long)]
    config: PathBuf,
    /// Disable stdin console interrupt watcher (for non-interactive harnesses).
    #[arg(long, default_value_t = false)]
    no_console_watch: bool,
}

#[derive(Debug, Deserialize)]
struct BeaconFileEntry {
    beacon_id: String,
    exchange_url: String,
    beacon_pk_hex: String,
}

#[derive(Deserialize)]
struct EnrollmentConfigFile {
    client_id: Uuid,
    client_sk_hex: String,
    server_addr: SocketAddr,
    server_pk_hex: String,
    beacons: Vec<BeaconFileEntry>,
    beacon_threshold_m: u8,
    share_epoch: u64,
    enrolled_interface: String,
    volume_uuids: Vec<String>,
    #[serde(default)]
    use_beacon_relay: bool,
    #[serde(default)]
    allow_duress_execution: bool,
    #[serde(default = "default_retry_secs")]
    retry_budget_secs: u64,
    #[serde(default)]
    ntp_servers: Vec<String>,
}

fn default_retry_secs() -> u64 {
    180
}

fn decode_hex32(s: &str) -> Result<[u8; 32], String> {
    let v = hex::decode(s).map_err(|e| format!("bad hex: {e}"))?;
    v.try_into()
        .map_err(|_| "expected 32-byte hex key".to_string())
}

#[tokio::main]
async fn main() -> ExitCode {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let args = Args::parse();
    let raw = match std::fs::read_to_string(&args.config) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("lanlock-client: failed reading config: {e}");
            return ExitCode::from(EXIT_FALLBACK_CONSOLE as u8);
        }
    };
    let parsed: EnrollmentConfigFile = match serde_json::from_str(&raw) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("lanlock-client: invalid enrollment config: {e}");
            return ExitCode::from(EXIT_FALLBACK_CONSOLE as u8);
        }
    };

    let client_sk = match decode_hex32(&parsed.client_sk_hex) {
        Ok(b) => SigningKey::from_bytes(&b),
        Err(e) => {
            eprintln!("lanlock-client: invalid client key: {e}");
            return ExitCode::from(EXIT_FALLBACK_CONSOLE as u8);
        }
    };
    let server_pk = match decode_hex32(&parsed.server_pk_hex)
        .and_then(|b| verifying_key_from_bytes(&b).map_err(|e| e.to_string()))
    {
        Ok(pk) => pk,
        Err(e) => {
            eprintln!("lanlock-client: invalid server_pk: {e}");
            return ExitCode::from(EXIT_FALLBACK_CONSOLE as u8);
        }
    };

    let mut beacons = Vec::with_capacity(parsed.beacons.len());
    for b in parsed.beacons {
        let pk = match decode_hex32(&b.beacon_pk_hex)
            .and_then(|bytes| verifying_key_from_bytes(&bytes).map_err(|e| e.to_string()))
        {
            Ok(pk) => pk,
            Err(e) => {
                eprintln!("lanlock-client: invalid beacon_pk: {e}");
                return ExitCode::from(EXIT_FALLBACK_CONSOLE as u8);
            }
        };
        beacons.push(BeaconEndpointConfig {
            beacon_id: b.beacon_id,
            exchange_url: b.exchange_url,
            beacon_pk: pk,
            extra_headers: Vec::new(),
        });
    }

    let cfg = ClientConfig {
        client_id: parsed.client_id,
        client_sk,
        server_addr: parsed.server_addr,
        server_pk,
        beacons,
        beacon_threshold_m: parsed.beacon_threshold_m,
        share_epoch: parsed.share_epoch,
        enrolled_interface: parsed.enrolled_interface,
        volume_uuids: parsed.volume_uuids,
        use_beacon_relay: parsed.use_beacon_relay,
        allow_duress_execution: parsed.allow_duress_execution,
        retry_budget: Duration::from_secs(parsed.retry_budget_secs),
        backoff_initial: Duration::from_secs(1),
        backoff_max: Duration::from_secs(10),
        io_timeout: Duration::from_secs(5),
    };

    let cancel = CancellationToken::new();
    let cancel_sig = cancel.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        cancel_sig.cancel();
    });

    if !args.no_console_watch {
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
        ntp_servers: parsed.ntp_servers,
        probe_timeout: Duration::from_millis(800),
    };
    let canary = LiveCanaryCollector::new(Vec::new(), Duration::from_secs(2));

    match run_unlock_orchestrator(&cfg, &http, &hw, &lan, &canary, cancel).await {
        UnlockOutcome::Unlocked { volume_keys } => {
            let mut stdout = io::stdout().lock();
            if volume_keys.len() == 1 {
                // Single-volume raw 32-byte key output seam for direct cryptsetup pipe
                let _ = stdout.write_all(volume_keys[0].1.as_bytes());
            } else {
                // Multi-volume structured `<volume_uuid>:<hex_key>` output seam (one line per volume)
                for (vol_uuid, key) in &volume_keys {
                    let _ = writeln!(stdout, "{vol_uuid}:{}", hex::encode(key.as_bytes()));
                }
            }
            let _ = stdout.flush();
            ExitCode::SUCCESS
        }
        UnlockOutcome::FallbackConsole { reason, .. } => {
            eprintln!("lanlock-client: falling back to local console passphrase ({reason})");
            ExitCode::from(EXIT_FALLBACK_CONSOLE as u8)
        }
        UnlockOutcome::DuressVerified { source, action, .. } => {
            eprintln!(
                "lanlock-client: verified opt-in duress command from {source:?} ({action:?})"
            );
            ExitCode::from(EXIT_DURESS_VERIFIED as u8)
        }
    }
}
