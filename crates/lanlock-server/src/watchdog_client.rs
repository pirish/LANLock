//! LAN Lock Server ↔ Standalone Watchdog client (`FR-036`, `FR-037`, `FR-044`, `SC-018`).
//!
//! Performs 2-step Ed25519 challenge-response verification check-ins (both periodic background
//! heartbeats and on-demand during client unlock verification), enforces strict fail-closed
//! defaults (`cached_grace_secs == 0`) with optional short cached-grace window that NEVER
//! overrides a received `LOCKED_DOWN` verdict, and records read-only telemetry for the Web UI.

use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use ed25519_dalek::SigningKey;
use lanlock_core::appliance::{WatchdogPairingConfig, WatchdogStatusSnapshot};
use lanlock_proto::crypto::{
    ed25519_sign, ed25519_verify, generate_nonce, verifying_key_from_bytes,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::ServerRuntimeState;

const CHECKIN_REQ_DOMAIN: &str = "lanlock-watchdog-checkin-v1";
const CHECKIN_RESP_DOMAIN: &str = "lanlock-watchdog-resp-v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchdogUnlockCheck {
    /// Watchdog not paired, OR signed `ARMED_OK` / `MAINTENANCE`, OR within optional cached grace.
    Allow,
    /// Watchdog explicitly returned signed `LOCKED_DOWN` (latched `TRIPPED`).
    LockedDown,
    /// Watchdog unreachable / invalid response and outside cached grace -> fail closed (`SOFT_FAIL`).
    UnreachableFailClosed,
}

#[derive(Serialize)]
struct ChallengeReq<'a> {
    server_id: &'a str,
}

#[derive(Deserialize)]
struct ChallengeResp {
    challenge_id: Uuid,
    watchdog_nonce_hex: String,
}

#[derive(Serialize)]
struct VerifyReq<'a> {
    server_id: &'a str,
    challenge_id: Uuid,
    server_nonce_hex: &'a str,
    reason: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_id: Option<Uuid>,
    server_sig_hex: String,
}

#[derive(Deserialize)]
struct VerifyResp {
    server_id: String,
    server_nonce_hex: String,
    watchdog_nonce_hex: String,
    verdict: String,
    state: String,
    remaining_secs: u64,
    canary_epoch: u64,
    checked_at_utc: String,
    watchdog_sig_hex: String,
}

#[derive(Default)]
struct WatchdogTelemetryInner {
    snapshot: WatchdogStatusSnapshot,
    last_armed_ok_at: Option<Instant>,
    last_known_locked_down: bool,
}

#[derive(Default)]
pub struct WatchdogClientTracker {
    override_config: Mutex<Option<WatchdogPairingConfig>>,
    inner: Mutex<WatchdogTelemetryInner>,
}

impl WatchdogClientTracker {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_override_config(&self, cfg: Option<WatchdogPairingConfig>) {
        *self.override_config.lock().unwrap() = cfg;
    }

    pub fn effective_config(&self, state: &ServerRuntimeState) -> Option<WatchdogPairingConfig> {
        if let Some(cfg) = self.override_config.lock().unwrap().clone() {
            return if cfg.enabled { Some(cfg) } else { None };
        }
        state
            .appliance_meta()
            .and_then(|m| m.watchdog)
            .filter(|w| w.enabled)
    }

    pub fn snapshot(&self, state: &ServerRuntimeState) -> WatchdogStatusSnapshot {
        let cfg = self.effective_config(state);
        let mut snap = self.inner.lock().unwrap().snapshot.clone();
        match cfg {
            Some(c) => {
                snap.paired = true;
                snap.watchdog_url = c.watchdog_url;
            }
            None => {
                snap.paired = false;
                snap.watchdog_url.clear();
            }
        }
        snap
    }
}

async fn perform_checkin(
    http: &reqwest::Client,
    cfg: &WatchdogPairingConfig,
    server_id: &str,
    server_sk: &SigningKey,
    reason: &str,
    client_id: Option<Uuid>,
) -> Result<VerifyResp, String> {
    let wd_pk_bytes: [u8; 32] = hex::decode(cfg.watchdog_ed25519_pk_hex.trim())
        .map_err(|_| "invalid watchdog_ed25519_pk_hex".to_string())?
        .try_into()
        .map_err(|_| "watchdog_ed25519_pk_hex must be 32 bytes".to_string())?;
    let wd_pk = verifying_key_from_bytes(&wd_pk_bytes)
        .map_err(|_| "invalid Watchdog Ed25519 public key".to_string())?;

    let base = cfg.watchdog_url.trim_end_matches('/');
    let timeout = Duration::from_millis(cfg.request_timeout_ms.clamp(250, 10_000));

    // Step 1: Request single-use challenge
    let chal_resp = http
        .post(format!("{base}/v1/watchdog/challenge"))
        .timeout(timeout)
        .header("content-type", "application/json")
        .body(serde_json::to_vec(&ChallengeReq { server_id }).map_err(|e| e.to_string())?)
        .send()
        .await
        .map_err(|e| format!("watchdog challenge error: {e}"))?;
    if !chal_resp.status().is_success() {
        return Err(format!(
            "watchdog challenge HTTP {}",
            chal_resp.status().as_u16()
        ));
    }
    let chal_bytes = chal_resp.bytes().await.map_err(|e| e.to_string())?;
    let chal: ChallengeResp =
        serde_json::from_slice(&chal_bytes).map_err(|e| format!("bad challenge JSON: {e}"))?;

    // Step 2: Sign and submit verify check-in
    let server_nonce_hex = hex::encode(generate_nonce());
    let req_msg = format!(
        "{CHECKIN_REQ_DOMAIN}:{server_id}:{}:{}:{server_nonce_hex}:{reason}",
        chal.challenge_id, chal.watchdog_nonce_hex
    );
    let sig_hex = hex::encode(ed25519_sign(server_sk, req_msg.as_bytes()));
    let vreq = VerifyReq {
        server_id,
        challenge_id: chal.challenge_id,
        server_nonce_hex: &server_nonce_hex,
        reason,
        client_id,
        server_sig_hex: sig_hex,
    };

    let vresp = http
        .post(format!("{base}/v1/watchdog/verify"))
        .timeout(timeout)
        .header("content-type", "application/json")
        .body(serde_json::to_vec(&vreq).map_err(|e| e.to_string())?)
        .send()
        .await
        .map_err(|e| format!("watchdog verify error: {e}"))?;
    if !vresp.status().is_success() {
        return Err(format!("watchdog verify HTTP {}", vresp.status().as_u16()));
    }
    let vbytes = vresp.bytes().await.map_err(|e| e.to_string())?;
    let parsed: VerifyResp =
        serde_json::from_slice(&vbytes).map_err(|e| format!("bad verify JSON: {e}"))?;

    // Cryptographically verify Watchdog's Ed25519 signature & nonce binding (`FR-037`)
    if parsed.server_id != server_id
        || parsed.server_nonce_hex != server_nonce_hex
        || parsed.watchdog_nonce_hex != chal.watchdog_nonce_hex
    {
        return Err("watchdog response nonce or server_id mismatch".to_string());
    }
    let wd_sig: [u8; 64] = hex::decode(parsed.watchdog_sig_hex.trim())
        .map_err(|_| "invalid watchdog_sig_hex".to_string())?
        .try_into()
        .map_err(|_| "watchdog_sig_hex must be 64 bytes".to_string())?;
    let resp_msg = format!(
        "{CHECKIN_RESP_DOMAIN}:{}:{}:{}:{}:{}:{}:{}",
        parsed.server_id,
        parsed.server_nonce_hex,
        parsed.watchdog_nonce_hex,
        parsed.verdict,
        parsed.state,
        parsed.remaining_secs,
        parsed.canary_epoch
    );
    ed25519_verify(&wd_pk, resp_msg.as_bytes(), &wd_sig)
        .map_err(|_| "watchdog response Ed25519 signature verification failed".to_string())?;

    Ok(parsed)
}

/// Execute an on-demand or periodic Watchdog check-in and evaluate unlock permission (`FR-037`, `SC-018`).
pub async fn check_watchdog_verification(
    state: &ServerRuntimeState,
    reason: &str,
    client_id: Option<Uuid>,
) -> WatchdogUnlockCheck {
    let Some(cfg) = state.watchdog.effective_config(state) else {
        return WatchdogUnlockCheck::Allow;
    };
    let server_id = state.server_id();
    let server_sk = state.server_sk();

    match perform_checkin(
        &state.http_client,
        &cfg,
        &server_id,
        &server_sk,
        reason,
        client_id,
    )
    .await
    {
        Ok(resp) => {
            let mut g = state.watchdog.inner.lock().unwrap();
            g.snapshot = WatchdogStatusSnapshot {
                paired: true,
                watchdog_url: cfg.watchdog_url.clone(),
                state: Some(resp.state.to_ascii_uppercase()),
                verdict: Some(resp.verdict.to_ascii_uppercase()),
                last_verified_utc: Some(resp.checked_at_utc.clone()),
                remaining_secs: Some(resp.remaining_secs),
                canary_epoch: Some(resp.canary_epoch),
                last_error: None,
            };
            match resp.verdict.as_str() {
                "armed_ok" | "maintenance" => {
                    g.last_armed_ok_at = Some(Instant::now());
                    g.last_known_locked_down = false;
                    WatchdogUnlockCheck::Allow
                }
                _ => {
                    // LOCKED_DOWN immediately poisons any cached grace window!
                    g.last_armed_ok_at = None;
                    g.last_known_locked_down = true;
                    WatchdogUnlockCheck::LockedDown
                }
            }
        }
        Err(err) => {
            let mut g = state.watchdog.inner.lock().unwrap();
            g.snapshot.paired = true;
            g.snapshot.watchdog_url = cfg.watchdog_url.clone();
            g.snapshot.last_error = Some(err);
            if g.snapshot.state.is_none() {
                g.snapshot.state = Some("UNREACHABLE".to_string());
            }
            // Optional short cached-grace window (disabled by default: cached_grace_secs == 0).
            // Strictly NEVER overrides a known LOCKED_DOWN state (`FR-037`, Q2).
            if cfg.cached_grace_secs > 0 && !g.last_known_locked_down {
                if let Some(last_ok) = g.last_armed_ok_at {
                    if last_ok.elapsed() <= Duration::from_secs(cfg.cached_grace_secs) {
                        return WatchdogUnlockCheck::Allow;
                    }
                }
            }
            WatchdogUnlockCheck::UnreachableFailClosed
        }
    }
}

/// Spawn the background periodic LAN Lock Server → Watchdog liveness heartbeat loop (`FR-036`, Edge Case).
pub fn spawn_watchdog_heartbeat_loop(
    state: Arc<ServerRuntimeState>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let sleep_secs = state
                .watchdog
                .effective_config(&state)
                .map(|c| c.heartbeat_interval_secs.max(1))
                .unwrap_or(15);
            if state.watchdog.effective_config(&state).is_some() {
                let _ = check_watchdog_verification(&state, "heartbeat", None).await;
            }
            tokio::time::sleep(Duration::from_secs(sleep_secs)).await;
        }
    })
}
