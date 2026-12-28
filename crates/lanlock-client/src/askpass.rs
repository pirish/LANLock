use std::{
    collections::{HashMap, HashSet},
    os::unix::net::UnixDatagram,
    path::{Path, PathBuf},
    time::Duration,
};

use lanlock_core::{
    collectors::{CanaryCollector, HardwareCollector, LanCollector},
    config::ClientConfigBundle,
    keyprotect::KeyProtectionProvider,
    luks::LuksBackend,
    model::{DuressAction, PostDuressAction},
};
use lanlock_proto::crypto::{verifying_key_from_bytes, Secret32};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::{
    duress::{
        execute_verified_duress_with_power, HostPowerController, LinuxPowerController,
        MockPowerController,
    },
    orchestrator::{run_unlock_orchestrator, BeaconEndpointConfig, ClientConfig, UnlockOutcome},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskPasswordPrompt {
    pub ask_file: PathBuf,
    pub socket_path: PathBuf,
    pub id: String,
    pub message: String,
    pub matched_volume_uuid: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AskpassOutcome {
    Unlocked {
        answered_volumes: Vec<String>,
    },
    NoMatchingPrompts,
    ManualOverride,
    FallbackConsole {
        reason: String,
    },
    DuressExecuted {
        action: DuressAction,
        volumes: Vec<String>,
        post_action: PostDuressAction,
    },
}

/// Parse a `systemd-ask-password` INI file (`/run/systemd/ask-password/ask.*`) and match it
/// against enrolled target LUKS volume UUIDs.
pub fn parse_ask_file(
    ask_file: &Path,
    enrolled_volume_uuids: &[String],
) -> Option<AskPasswordPrompt> {
    let content = std::fs::read_to_string(ask_file).ok()?;
    let mut socket_path = None;
    let mut id = String::new();
    let mut message = String::new();

    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("Socket=") {
            socket_path = Some(PathBuf::from(val.trim()));
        } else if let Some(val) = trimmed.strip_prefix("Id=") {
            id = val.trim().to_string();
        } else if let Some(val) = trimmed.strip_prefix("Message=") {
            message = val.trim().to_string();
        }
    }

    let socket_path = socket_path?;
    let id_lower = id.to_ascii_lowercase();
    let msg_lower = message.to_ascii_lowercase();

    for vol_uuid in enrolled_volume_uuids {
        let target = vol_uuid.to_ascii_lowercase();
        if id_lower.contains(&target) || msg_lower.contains(&target) {
            return Some(AskPasswordPrompt {
                ask_file: ask_file.to_path_buf(),
                socket_path,
                id,
                message,
                matched_volume_uuid: vol_uuid.clone(),
            });
        }
    }
    None
}

/// Scan `ask_dir` for all active `ask.*` prompts matching enrolled LUKS volumes.
pub fn scan_matching_prompts(
    ask_dir: &Path,
    enrolled_volume_uuids: &[String],
) -> Vec<AskPasswordPrompt> {
    let Ok(entries) = std::fs::read_dir(ask_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let is_ask = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| name.starts_with("ask."));
        if is_ask {
            if let Some(prompt) = parse_ask_file(&path, enrolled_volume_uuids) {
                out.push(prompt);
            }
        }
    }
    out
}

/// Answer a `systemd-ask-password` UNIX `SOCK_DGRAM` socket with `+<hex_key>` per systemd spec.
pub fn send_askpass_reply(socket_path: &Path, key: &Secret32) -> Result<(), std::io::Error> {
    let sock = UnixDatagram::unbound()?;
    let hex_pass = Zeroizing::new(hex::encode(key.as_bytes()));
    let mut packet = Zeroizing::new(Vec::with_capacity(1 + hex_pass.len()));
    packet.push(b'+');
    packet.extend_from_slice(hex_pass.as_bytes());
    sock.send_to(&packet, socket_path)?;
    Ok(())
}

/// Convert a non-secret `ClientConfigBundle` + unsealed identity key into runtime `ClientConfig`.
pub fn build_runtime_config(
    bundle: &ClientConfigBundle,
    key_provider: &dyn KeyProtectionProvider,
) -> Result<ClientConfig, String> {
    bundle.validate().map_err(|e| e.to_string())?;
    let client_sk = key_provider
        .unseal_identity_key(
            bundle.identity_key_mode,
            Path::new(&bundle.identity_key_path),
        )
        .map_err(|e| format!("failed unsealing client identity key: {e}"))?;

    let server_pk_bytes: [u8; 32] = hex::decode(&bundle.server_pk_hex)
        .map_err(|e| format!("bad server_pk_hex: {e}"))?
        .try_into()
        .map_err(|_| "server_pk_hex must be 32 bytes".to_string())?;
    let server_pk = verifying_key_from_bytes(&server_pk_bytes).map_err(|e| e.to_string())?;

    let mut beacons = Vec::with_capacity(bundle.beacons.len());
    for b in &bundle.beacons {
        let pk_bytes: [u8; 32] = hex::decode(&b.beacon_pk_hex)
            .map_err(|e| format!("bad beacon_pk_hex: {e}"))?
            .try_into()
            .map_err(|_| "beacon_pk_hex must be 32 bytes".to_string())?;
        let beacon_pk = verifying_key_from_bytes(&pk_bytes).map_err(|e| e.to_string())?;
        beacons.push(BeaconEndpointConfig {
            beacon_id: b.beacon_id.clone(),
            exchange_url: b.exchange_url.clone(),
            beacon_pk,
            extra_headers: Vec::new(),
        });
    }

    Ok(ClientConfig {
        client_id: bundle.client_id,
        client_sk,
        server_addr: bundle.server_addr,
        server_pk,
        beacons,
        beacon_threshold_m: bundle.beacon_threshold_m,
        share_epoch: bundle.share_epoch,
        enrolled_interface: bundle.network.interface.clone(),
        volume_uuids: bundle
            .volumes
            .iter()
            .map(|v| v.volume_uuid.clone())
            .collect(),
        use_beacon_relay: bundle.use_beacon_relay,
        allow_duress_execution: bundle.allow_duress_execution,
        retry_budget: Duration::from_secs(bundle.retry_budget_secs as u64),
        backoff_initial: Duration::from_millis(bundle.backoff_initial_ms),
        backoff_max: Duration::from_millis(bundle.backoff_max_ms),
        io_timeout: Duration::from_secs(5),
    })
}

/// Run the early-boot `systemd-ask-password` agent (`FR-009`, `FR-010`, `FR-016`, `FR-021`, `FR-024`)
/// using a safe `MockPowerController` (for tests and non-poweroff callers). Production `askpass`
/// CLI invocations use `run_askpass_agent_live` with `LinuxPowerController`.
#[allow(clippy::too_many_arguments)]
pub async fn run_askpass_agent(
    bundle: &ClientConfigBundle,
    ask_dir: &Path,
    http: &reqwest::Client,
    key_provider: &dyn KeyProtectionProvider,
    luks: &dyn LuksBackend,
    hw: &dyn HardwareCollector,
    lan: &dyn LanCollector,
    canary: &dyn CanaryCollector,
    external_cancel: CancellationToken,
    secondary_wait: Duration,
) -> AskpassOutcome {
    let power = MockPowerController::default();
    run_askpass_agent_with_power(
        bundle,
        ask_dir,
        http,
        key_provider,
        luks,
        &power,
        hw,
        lan,
        canary,
        external_cancel,
        secondary_wait,
    )
    .await
}

/// Production entrypoint using `LinuxPowerController` for real early-boot hosts (`FR-024`).
#[allow(clippy::too_many_arguments)]
pub async fn run_askpass_agent_live(
    bundle: &ClientConfigBundle,
    ask_dir: &Path,
    http: &reqwest::Client,
    key_provider: &dyn KeyProtectionProvider,
    luks: &dyn LuksBackend,
    hw: &dyn HardwareCollector,
    lan: &dyn LanCollector,
    canary: &dyn CanaryCollector,
    external_cancel: CancellationToken,
    secondary_wait: Duration,
) -> AskpassOutcome {
    let power = LinuxPowerController;
    run_askpass_agent_with_power(
        bundle,
        ask_dir,
        http,
        key_provider,
        luks,
        &power,
        hw,
        lan,
        canary,
        external_cancel,
        secondary_wait,
    )
    .await
}

/// Full early-boot `systemd-ask-password` agent with injectable `HostPowerController` (`FR-024`).
#[allow(clippy::too_many_arguments)]
pub async fn run_askpass_agent_with_power(
    bundle: &ClientConfigBundle,
    ask_dir: &Path,
    http: &reqwest::Client,
    key_provider: &dyn KeyProtectionProvider,
    luks: &dyn LuksBackend,
    power: &dyn HostPowerController,
    hw: &dyn HardwareCollector,
    lan: &dyn LanCollector,
    canary: &dyn CanaryCollector,
    external_cancel: CancellationToken,
    secondary_wait: Duration,
) -> AskpassOutcome {
    let volume_uuids: Vec<String> = bundle
        .volumes
        .iter()
        .map(|v| v.volume_uuid.clone())
        .collect();

    let initial_prompts = scan_matching_prompts(ask_dir, &volume_uuids);
    if initial_prompts.is_empty() {
        return AskpassOutcome::NoMatchingPrompts;
    }

    let runtime_cfg = match build_runtime_config(bundle, key_provider) {
        Ok(c) => c,
        Err(reason) => return AskpassOutcome::FallbackConsole { reason },
    };

    // Watch for operator manual unlock: if ALL initially matched ask.* files vanish while we are
    // waiting/retrying, cancel the orchestrator immediately so we exit cleanly (< 200ms).
    let cancel = external_cancel.child_token();
    let watched_files: Vec<PathBuf> = initial_prompts.iter().map(|p| p.ask_file.clone()).collect();
    let manual_override_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag_bg = std::sync::Arc::clone(&manual_override_flag);
    let cancel_bg = cancel.clone();

    let watcher = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel_bg.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_millis(40)) => {
                    if watched_files.iter().all(|p| !p.exists()) {
                        flag_bg.store(true, std::sync::atomic::Ordering::SeqCst);
                        cancel_bg.cancel();
                        break;
                    }
                }
            }
        }
    });

    let outcome =
        run_unlock_orchestrator(&runtime_cfg, http, hw, lan, canary, cancel.clone()).await;
    cancel.cancel();
    let _ = watcher.await;

    if manual_override_flag.load(std::sync::atomic::Ordering::SeqCst) {
        return AskpassOutcome::ManualOverride;
    }

    match outcome {
        UnlockOutcome::Unlocked { volume_keys } => {
            let key_map: HashMap<String, Secret32> = volume_keys
                .into_iter()
                .map(|(u, k)| (u.to_ascii_lowercase(), k))
                .collect();

            let mut answered = HashSet::new();
            let mut answered_list = Vec::new();
            let settle_deadline = std::time::Instant::now() + secondary_wait;

            loop {
                let prompts = scan_matching_prompts(ask_dir, &volume_uuids);
                for p in prompts {
                    let norm = p.matched_volume_uuid.to_ascii_lowercase();
                    if answered.contains(&norm) {
                        continue;
                    }
                    if let Some(key) = key_map.get(&norm) {
                        if send_askpass_reply(&p.socket_path, key).is_ok() {
                            answered.insert(norm);
                            answered_list.push(p.matched_volume_uuid);
                        }
                    }
                }
                if answered.len() >= bundle.volumes.len()
                    || std::time::Instant::now() >= settle_deadline
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            // `key_map` drops and zeroizes all `Secret32` keys here.
            AskpassOutcome::Unlocked {
                answered_volumes: answered_list,
            }
        }
        UnlockOutcome::FallbackConsole { reason, .. } => AskpassOutcome::FallbackConsole { reason },
        UnlockOutcome::DuressVerified { action, .. } => {
            match execute_verified_duress_with_power(
                bundle.allow_duress_execution,
                bundle.duress_mode,
                bundle.post_duress_action,
                action,
                &bundle.volumes,
                luks,
                power,
            ) {
                Ok(report) => AskpassOutcome::DuressExecuted {
                    action: report.action,
                    volumes: report.volumes_affected,
                    post_action: report.post_action_executed,
                },
                Err(e) => AskpassOutcome::FallbackConsole {
                    reason: format!("duress refused/failed safely: {e}"),
                },
            }
        }
    }
}
