use std::{
    collections::HashSet,
    net::SocketAddr,
    time::{Duration, Instant},
};

use ed25519_dalek::{SigningKey, VerifyingKey};
use lanlock_core::{
    collectors::{CanaryCollector, HardwareCollector, LanCollector},
    model::DuressAction,
};
use lanlock_proto::{
    crypto::{generate_nonce, x25519_generate, Secret32},
    error::{ProtoError, ReasonCode, CAP_BEACON_RELAY, CAP_CORE_UNLOCK_V1, CAP_DURESS_TOKENS},
    frame::{Frame, MsgType},
    handshake::{
        compute_transcript_1, derive_beacon_session_ciphers, derive_server_session_ciphers,
        sign_attestation_submit, sign_beacon_share_request, verify_beacon_challenge,
        verify_duress_token, verify_server_challenge, SessionCipher,
    },
    messages::{
        AttestationBundle, BeaconChallenge, BeaconHello, BeaconShareResponse, ClientHello,
        DecisionKind, DuressToken, ProtocolErrorMsg, ServerChallenge, SignedBeaconContextReceipt,
        UnlockDecision,
    },
    shamir::{derive_luks_unlock_key, reconstruct_remote_secret},
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::transport::{send_beacon_direct, ServerTcpConnection};

#[derive(Clone)]
pub struct BeaconEndpointConfig {
    pub beacon_id: String,
    pub exchange_url: String,
    pub beacon_pk: VerifyingKey,
    /// Optional custom headers (used e.g. for reverse-proxy test fixtures).
    pub extra_headers: Vec<(String, String)>,
}

#[derive(Clone)]
pub struct ClientConfig {
    pub client_id: Uuid,
    pub client_sk: SigningKey,
    pub server_addr: SocketAddr,
    pub server_pk: VerifyingKey,
    pub beacons: Vec<BeaconEndpointConfig>,
    pub beacon_threshold_m: u8,
    pub share_epoch: u64,
    pub enrolled_interface: String,
    pub volume_uuids: Vec<String>,
    pub use_beacon_relay: bool,
    pub allow_duress_execution: bool,
    pub retry_budget: Duration,
    pub backoff_initial: Duration,
    pub backoff_max: Duration,
    pub io_timeout: Duration,
}

impl ClientConfig {
    pub fn default_retry_budget() -> Duration {
        Duration::from_secs(180)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DuressSource {
    LanLockServer,
    OffsiteBeacon,
}

#[derive(Debug)]
pub enum UnlockOutcome {
    Unlocked {
        volume_keys: Vec<(String, Secret32)>,
    },
    FallbackConsole {
        reason: String,
        last_reason_code: Option<ReasonCode>,
    },
    DuressVerified {
        source: DuressSource,
        action: DuressAction,
        token: DuressToken,
    },
}

struct PreparedBeaconSession {
    beacon_id: String,
    exchange_url: String,
    beacon_pk: VerifyingKey,
    extra_headers: Vec<(String, String)>,
    client_nonce: [u8; 32],
    beacon_nonce: [u8; 32],
    beacon_transcript_1: [u8; 32],
    cipher: SessionCipher,
    receipt: SignedBeaconContextReceipt,
}

enum AttemptResult {
    Done(UnlockOutcome),
    Retry {
        reason: String,
        code: Option<ReasonCode>,
        retry_after: Option<Duration>,
    },
}

/// Run the full LAN Lock early-boot unlock loop with bounded retries, exponential backoff,
/// immediate console cancellation, volatile key reconstruction, and zeroization on exit.
pub async fn run_unlock_orchestrator(
    config: &ClientConfig,
    http: &reqwest::Client,
    hw: &dyn HardwareCollector,
    lan: &dyn LanCollector,
    canary: &dyn CanaryCollector,
    cancel: CancellationToken,
) -> UnlockOutcome {
    if config.volume_uuids.is_empty() {
        return UnlockOutcome::FallbackConsole {
            reason: "no target LUKS volume UUIDs configured".to_string(),
            last_reason_code: None,
        };
    }
    if config.beacon_threshold_m == 0 || (config.beacon_threshold_m as usize) > config.beacons.len()
    {
        return UnlockOutcome::FallbackConsole {
            reason: "invalid beacon threshold M vs configured beacons N".to_string(),
            last_reason_code: None,
        };
    }

    let deadline = Instant::now() + config.retry_budget;
    let mut backoff = config.backoff_initial;
    let mut last_code = None;

    loop {
        if cancel.is_cancelled() {
            return UnlockOutcome::FallbackConsole {
                reason: "operator interrupted unlock at console".to_string(),
                last_reason_code: last_code,
            };
        }

        let attempt_fut = execute_single_attempt(config, http, hw, lan, canary);
        let attempt = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                return UnlockOutcome::FallbackConsole {
                    reason: "operator interrupted unlock at console".to_string(),
                    last_reason_code: last_code,
                };
            }
            res = attempt_fut => res,
        };

        match attempt {
            AttemptResult::Done(outcome) => return outcome,
            AttemptResult::Retry {
                reason,
                code,
                retry_after,
            } => {
                last_code = code;

                let now = Instant::now();
                if now >= deadline {
                    return UnlockOutcome::FallbackConsole {
                        reason: format!("retry budget exhausted: {reason}"),
                        last_reason_code: last_code,
                    };
                }

                let wait = retry_after.unwrap_or(backoff).min(deadline - now);
                backoff = (backoff * 2).min(config.backoff_max);

                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        return UnlockOutcome::FallbackConsole {
                            reason: "operator interrupted unlock at console".to_string(),
                            last_reason_code: last_code,
                        };
                    }
                    _ = tokio::time::sleep(wait) => {}
                }
            }
        }
    }
}

async fn execute_single_attempt(
    config: &ClientConfig,
    http: &reqwest::Client,
    hw: &dyn HardwareCollector,
    lan: &dyn LanCollector,
    canary: &dyn CanaryCollector,
) -> AttemptResult {
    // 1. Connect to LAN Lock server and run CLIENT_HELLO -> SERVER_CHALLENGE
    let mut conn = match ServerTcpConnection::connect(config.server_addr, config.io_timeout).await {
        Ok(c) => c,
        Err(e) => {
            return AttemptResult::Retry {
                reason: e,
                code: None,
                retry_after: None,
            }
        }
    };

    let mut requested_caps = CAP_CORE_UNLOCK_V1;
    if config.use_beacon_relay {
        requested_caps |= CAP_BEACON_RELAY;
    }
    if config.allow_duress_execution {
        requested_caps |= CAP_DURESS_TOKENS;
    }

    let (c_eph_sk, c_eph_pk) = x25519_generate();
    let client_nonce = generate_nonce();
    let client_id_bytes = *config.client_id.as_bytes();

    let hello = ClientHello {
        client_id: client_id_bytes,
        client_ephemeral_pk: c_eph_pk,
        client_nonce,
        requested_caps,
        share_epoch: config.share_epoch,
    };
    let raw_hello = match hello
        .encode()
        .and_then(|c| Frame::encode_plain(MsgType::ClientHello, c))
    {
        Ok(r) => r,
        Err(e) => {
            return AttemptResult::Done(UnlockOutcome::FallbackConsole {
                reason: format!("encode CLIENT_HELLO failed: {e}"),
                last_reason_code: None,
            })
        }
    };

    if let Err(e) = conn.send_raw(&raw_hello).await {
        return AttemptResult::Retry {
            reason: e,
            code: None,
            retry_after: None,
        };
    }

    let (chal_frame, raw_chal) = match conn.recv_frame().await {
        Ok(res) => res,
        Err(ProtoError::UnsupportedVersion(v)) => {
            return AttemptResult::Done(UnlockOutcome::FallbackConsole {
                reason: format!("incompatible server protocol version {v}"),
                last_reason_code: Some(ReasonCode::VersionIncompatible),
            });
        }
        Err(e) => {
            return AttemptResult::Retry {
                reason: format!("failed reading SERVER_CHALLENGE: {e}"),
                code: None,
                retry_after: None,
            };
        }
    };

    if chal_frame.header.msg_type == MsgType::ProtocolError {
        let code = ProtocolErrorMsg::decode(&chal_frame.payload)
            .ok()
            .and_then(|m| ReasonCode::from_u16(m.reason_code));
        if matches!(
            code,
            Some(ReasonCode::VersionIncompatible | ReasonCode::CapabilityMismatch)
        ) {
            return AttemptResult::Done(UnlockOutcome::FallbackConsole {
                reason: format!("server rejected handshake: {code:?}"),
                last_reason_code: code,
            });
        }
        return AttemptResult::Retry {
            reason: format!("server protocol error: {code:?}"),
            code,
            retry_after: None,
        };
    }

    if chal_frame.header.msg_type != MsgType::ServerChallenge || chal_frame.header.is_encrypted() {
        return AttemptResult::Done(UnlockOutcome::FallbackConsole {
            reason: "unexpected frame instead of SERVER_CHALLENGE".to_string(),
            last_reason_code: Some(ReasonCode::MalformedFrame),
        });
    }

    let server_chal = match ServerChallenge::decode(&chal_frame.payload) {
        Ok(c) => c,
        Err(e) => {
            return AttemptResult::Done(UnlockOutcome::FallbackConsole {
                reason: format!("invalid SERVER_CHALLENGE: {e}"),
                last_reason_code: Some(ReasonCode::MalformedFrame),
            })
        }
    };

    if (server_chal.negotiated_caps & CAP_CORE_UNLOCK_V1) == 0 {
        return AttemptResult::Done(UnlockOutcome::FallbackConsole {
            reason: "server does not support CORE_UNLOCK_V1".to_string(),
            last_reason_code: Some(ReasonCode::CapabilityMismatch),
        });
    }
    if config.use_beacon_relay && (server_chal.negotiated_caps & CAP_BEACON_RELAY) == 0 {
        return AttemptResult::Done(UnlockOutcome::FallbackConsole {
            reason: "BEACON_RELAY requested but not supported by server".to_string(),
            last_reason_code: Some(ReasonCode::CapabilityMismatch),
        });
    }

    if verify_server_challenge(&config.server_pk, &raw_hello, &server_chal).is_err() {
        return AttemptResult::Done(UnlockOutcome::FallbackConsole {
            reason: "server challenge Ed25519 signature verification failed".to_string(),
            last_reason_code: Some(ReasonCode::AuthFailed),
        });
    }

    let transcript_1 = compute_transcript_1(&raw_hello, &raw_chal);
    let mut server_cipher = match derive_server_session_ciphers(
        &c_eph_sk,
        &server_chal.server_ephemeral_pk,
        &transcript_1,
        true,
    ) {
        Ok(c) => c,
        Err(e) => {
            return AttemptResult::Done(UnlockOutcome::FallbackConsole {
                reason: format!("server X25519 session derivation failed: {e}"),
                last_reason_code: Some(ReasonCode::AuthFailed),
            })
        }
    };

    // 2. Contact configured off-site beacons for BEACON_HELLO -> BEACON_CHALLENGE
    //    (direct HTTPS by default, or tunneled via RELAY_REQUEST when use_beacon_relay == true)
    let mut prepared_beacons: Vec<PreparedBeaconSession> = Vec::new();
    for b_cfg in &config.beacons {
        if let Ok(session) =
            prepare_beacon_session(config, http, &mut conn, &mut server_cipher, b_cfg).await
        {
            prepared_beacons.push(session);
        }
    }

    // 3. Collect attestation signals (Hardware, Local LAN, Signed Beacon Receipts, Signed Canaries)
    let hardware = hw.collect_hardware(
        &config.enrolled_interface,
        &config.volume_uuids,
        &server_chal.server_nonce,
    );
    let local_lan = lan.collect_local_lan(&config.enrolled_interface);
    let external_net: Vec<SignedBeaconContextReceipt> =
        prepared_beacons.iter().map(|b| b.receipt.clone()).collect();
    let offsite_canaries = canary.collect_canaries();

    let bundle = AttestationBundle {
        client_id: client_id_bytes,
        server_nonce: server_chal.server_nonce,
        enrolled_interface: config.enrolled_interface.clone(),
        hardware,
        local_lan,
        external_net,
        offsite_canaries,
    };

    let submit = match sign_attestation_submit(&config.client_sk, &transcript_1, bundle) {
        Ok(s) => s,
        Err(e) => {
            return AttemptResult::Done(UnlockOutcome::FallbackConsole {
                reason: format!("signing ATTESTATION_SUBMIT failed: {e}"),
                last_reason_code: None,
            })
        }
    };

    let submit_cbor = match submit.encode() {
        Ok(c) => c,
        Err(e) => {
            return AttemptResult::Done(UnlockOutcome::FallbackConsole {
                reason: format!("encoding ATTESTATION_SUBMIT failed: {e}"),
                last_reason_code: None,
            })
        }
    };

    // 4. Request shares/verdicts from ALL prepared off-site beacons BEFORE sealing & sending
    //    ATTESTATION_SUBMIT so `server_cipher` tx sequence counters remain strictly sequential
    //    during BEACON_RELAY, any panicked/locked-out beacon overrides a seized server's ALLOW
    //    (`FR-023`, `FR-024`), and M-of-N WipeAllKeyslots quorum collects distinct verified issuers.
    let mut beacon_shares: Vec<(u8, Secret32)> = Vec::new();
    let mut seen_indices: HashSet<u8> = HashSet::new();
    let mut permanent_beacon_denials = 0usize;
    let mut last_beacon_code: Option<ReasonCode> = None;
    let mut beacon_lockout_seen = false;
    let mut verified_duress: Vec<(String, DuressSource, DuressAction, DuressToken)> = Vec::new();
    let mut seen_duress_issuers: HashSet<String> = HashSet::new();

    for b_sess in &mut prepared_beacons {
        match request_beacon_share(config, http, &mut conn, &mut server_cipher, b_sess).await {
            BeaconShareResult::Share {
                index,
                epoch,
                share,
            } => {
                if epoch == config.share_epoch && index >= 1 && seen_indices.insert(index) {
                    beacon_shares.push((index, share));
                }
            }
            BeaconShareResult::Duress(tok) => {
                if verify_duress_token(
                    &b_sess.beacon_pk,
                    &client_id_bytes,
                    &b_sess.client_nonce,
                    &b_sess.beacon_nonce,
                    &tok,
                )
                .is_ok()
                {
                    // Any cryptographically verified beacon duress ALWAYS blocks unlock (`FR-023`)
                    beacon_lockout_seen = true;
                    permanent_beacon_denials += 1;
                    last_beacon_code = Some(ReasonCode::AdminPanicActive);
                    if config.allow_duress_execution {
                        let issuer_id = format!("beacon:{}", b_sess.beacon_id);
                        if seen_duress_issuers.insert(issuer_id.clone()) {
                            verified_duress.push((
                                issuer_id,
                                DuressSource::OffsiteBeacon,
                                tok.duress_action.into(),
                                tok,
                            ));
                        }
                    }
                } else {
                    // Forged / mis-signed / replayed duress token -> unconditionally ignore (`SC-009`)
                    permanent_beacon_denials += 1;
                    last_beacon_code = Some(ReasonCode::AuthFailed);
                }
            }
            BeaconShareResult::Denied { code, transient } => {
                last_beacon_code = code;
                if matches!(
                    code,
                    Some(
                        ReasonCode::AdminPanicActive
                            | ReasonCode::DeadmanLockdown
                            | ReasonCode::ClientLockedOut
                            | ReasonCode::ClientRevoked
                    )
                ) {
                    beacon_lockout_seen = true;
                }
                if !transient {
                    permanent_beacon_denials += 1;
                }
            }
        }
    }

    // 5. Seal and submit encrypted ATTESTATION_SUBMIT to LAN Lock server and read UNLOCK_DECISION
    let enc_submit = match server_cipher.seal_frame(MsgType::AttestationSubmit, &submit_cbor) {
        Ok(e) => e,
        Err(e) => {
            if let Some(duress_out) = resolve_verified_duress_quorum(config, &verified_duress) {
                return AttemptResult::Done(duress_out);
            }
            return AttemptResult::Done(UnlockOutcome::FallbackConsole {
                reason: format!("encrypting ATTESTATION_SUBMIT failed: {e}"),
                last_reason_code: None,
            });
        }
    };
    if let Err(e) = conn.send_raw(&enc_submit).await {
        if let Some(duress_out) = resolve_verified_duress_quorum(config, &verified_duress) {
            return AttemptResult::Done(duress_out);
        }
        return AttemptResult::Retry {
            reason: e,
            code: None,
            retry_after: None,
        };
    }

    let (dec_frame, _) = match conn.recv_frame().await {
        Ok(f) => f,
        Err(e) => {
            if let Some(duress_out) = resolve_verified_duress_quorum(config, &verified_duress) {
                return AttemptResult::Done(duress_out);
            }
            return AttemptResult::Retry {
                reason: format!("failed reading UNLOCK_DECISION: {e}"),
                code: None,
                retry_after: None,
            };
        }
    };

    if dec_frame.header.msg_type != MsgType::UnlockDecision {
        if let Some(duress_out) = resolve_verified_duress_quorum(config, &verified_duress) {
            return AttemptResult::Done(duress_out);
        }
        return AttemptResult::Done(UnlockOutcome::FallbackConsole {
            reason: "unexpected response instead of UNLOCK_DECISION".to_string(),
            last_reason_code: Some(ReasonCode::MalformedFrame),
        });
    }

    let dec_pt = match server_cipher.open_frame(&dec_frame) {
        Ok(pt) => pt,
        Err(_) => {
            if let Some(duress_out) = resolve_verified_duress_quorum(config, &verified_duress) {
                return AttemptResult::Done(duress_out);
            }
            return AttemptResult::Done(UnlockOutcome::FallbackConsole {
                reason: "UNLOCK_DECISION AEAD authentication failed".to_string(),
                last_reason_code: Some(ReasonCode::AuthFailed),
            });
        }
    };

    let decision = match UnlockDecision::decode(&dec_pt) {
        Ok(d) => d,
        Err(e) => {
            if let Some(duress_out) = resolve_verified_duress_quorum(config, &verified_duress) {
                return AttemptResult::Done(duress_out);
            }
            return AttemptResult::Done(UnlockOutcome::FallbackConsole {
                reason: format!("malformed UNLOCK_DECISION: {e}"),
                last_reason_code: Some(ReasonCode::MalformedFrame),
            });
        }
    };

    // Collect verified server duress token (if any) before applying strict verdict precedence
    // (`DURESS > LOCKOUT > SOFT_FAIL > ALLOW`) and M-of-N issuer quorum (`FR-023`, `FR-024`).
    if decision.decision == DecisionKind::Duress {
        if let Some(tok) = decision.duress_token.clone() {
            if config.allow_duress_execution
                && verify_duress_token(
                    &config.server_pk,
                    &client_id_bytes,
                    &client_nonce,
                    &server_chal.server_nonce,
                    &tok,
                )
                .is_ok()
                && seen_duress_issuers.insert("server".to_string())
            {
                verified_duress.push((
                    "server".to_string(),
                    DuressSource::LanLockServer,
                    tok.duress_action.into(),
                    tok,
                ));
            }
        }
    }

    // Precedence Step 1: Verified DURESS directives (with M-of-N quorum for WipeAllKeyslots)
    if let Some(duress_out) = resolve_verified_duress_quorum(config, &verified_duress) {
        return AttemptResult::Done(duress_out);
    }

    // Precedence Step 2: Any verified beacon panic/lockout ALWAYS overrides a seized server's ALLOW
    // (local_share and beacon_shares drop & zeroize immediately).
    if beacon_lockout_seen {
        return AttemptResult::Done(UnlockOutcome::FallbackConsole {
            reason: "off-site beacon panic/lockout overrode unlock (non-destructive fail-closed)"
                .to_string(),
            last_reason_code: last_beacon_code.or(Some(ReasonCode::AdminPanicActive)),
        });
    }

    let local_share = match decision.decision {
        DecisionKind::Allow => {
            let Some(raw_share) = decision.local_share else {
                return AttemptResult::Done(UnlockOutcome::FallbackConsole {
                    reason: "server ALLOW missing local_share".to_string(),
                    last_reason_code: Some(ReasonCode::MalformedFrame),
                });
            };
            if decision.share_epoch != Some(config.share_epoch) {
                return AttemptResult::Done(UnlockOutcome::FallbackConsole {
                    reason: "server share_epoch mismatch".to_string(),
                    last_reason_code: Some(ReasonCode::EpochMismatch),
                });
            }
            Secret32::new(raw_share)
        }
        DecisionKind::Duress => {
            return AttemptResult::Done(UnlockOutcome::FallbackConsole {
                reason: "rejected invalid, unopted, or below-quorum server duress token"
                    .to_string(),
                last_reason_code: Some(ReasonCode::AuthFailed),
            });
        }
        DecisionKind::Deny => {
            let code = ReasonCode::from_u16(decision.reason_code);
            if code.is_some_and(|c| c.is_transient()) {
                return AttemptResult::Retry {
                    reason: format!("server transient denial: {code:?}"),
                    code,
                    retry_after: decision
                        .retry_after_secs
                        .map(|s| Duration::from_secs(s as u64)),
                };
            }
            return AttemptResult::Done(UnlockOutcome::FallbackConsole {
                reason: format!("server denied unlock: {code:?}"),
                last_reason_code: code,
            });
        }
    };

    // 6. Verify threshold M beacon shares were collected and reconstruct per-volume keys in RAM
    if beacon_shares.len() < config.beacon_threshold_m as usize {
        let max_possible = config
            .beacons
            .len()
            .saturating_sub(permanent_beacon_denials);
        if max_possible < config.beacon_threshold_m as usize {
            return AttemptResult::Done(UnlockOutcome::FallbackConsole {
                reason: format!(
                    "off-site beacons refused unlock ({} of {} required shares)",
                    beacon_shares.len(),
                    config.beacon_threshold_m
                ),
                last_reason_code: last_beacon_code,
            });
        }
        return AttemptResult::Retry {
            reason: format!(
                "insufficient reachable off-site beacons ({} of {} required)",
                beacon_shares.len(),
                config.beacon_threshold_m
            ),
            code: last_beacon_code,
            retry_after: None,
        };
    }

    let share_refs: Vec<(u8, &Secret32)> = beacon_shares.iter().map(|(idx, s)| (*idx, s)).collect();
    let remote_secret = match reconstruct_remote_secret(&share_refs, config.beacon_threshold_m) {
        Ok(r) => r,
        Err(e) => {
            return AttemptResult::Done(UnlockOutcome::FallbackConsole {
                reason: format!("remote secret reconstruction failed: {e}"),
                last_reason_code: Some(ReasonCode::AuthFailed),
            })
        }
    };

    let mut volume_keys = Vec::with_capacity(config.volume_uuids.len());
    for vol_uuid in &config.volume_uuids {
        match derive_luks_unlock_key(
            &local_share,
            &remote_secret,
            &client_id_bytes,
            vol_uuid,
            config.share_epoch,
        ) {
            Ok(key) => volume_keys.push((vol_uuid.clone(), key)),
            Err(e) => {
                return AttemptResult::Done(UnlockOutcome::FallbackConsole {
                    reason: format!("LUKS key derivation failed: {e}"),
                    last_reason_code: None,
                })
            }
        }
    }

    // `local_share`, `beacon_shares`, and `remote_secret` drop and zeroize here.
    AttemptResult::Done(UnlockOutcome::Unlocked { volume_keys })
}

fn resolve_verified_duress_quorum(
    config: &ClientConfig,
    verified: &[(String, DuressSource, DuressAction, DuressToken)],
) -> Option<UnlockOutcome> {
    if !config.allow_duress_execution || verified.is_empty() {
        return None;
    }
    let required_quorum = config.beacon_threshold_m.max(1) as usize;
    let wipe_all_entries: Vec<_> = verified
        .iter()
        .filter(|(_, _, a, _)| *a == DuressAction::WipeAllKeyslots)
        .collect();
    if wipe_all_entries.len() >= required_quorum {
        let (_, source, _, tok) = wipe_all_entries
            .iter()
            .find(|(_, src, _, _)| *src == DuressSource::OffsiteBeacon)
            .copied()
            .unwrap_or(wipe_all_entries[0]);
        return Some(UnlockOutcome::DuressVerified {
            source: *source,
            action: DuressAction::WipeAllKeyslots,
            token: tok.clone(),
        });
    }
    if let Some((_, source, _, tok)) = verified
        .iter()
        .find(|(_, _, a, _)| *a == DuressAction::RevokeAutoSlot)
    {
        return Some(UnlockOutcome::DuressVerified {
            source: *source,
            action: DuressAction::RevokeAutoSlot,
            token: tok.clone(),
        });
    }
    // Below-quorum WipeAllKeyslots (1..M issuers): strictly refuse unlock (`LOCKOUT` / console
    // fallback) without mutating any LUKS keyslot (`FR-023`).
    Some(UnlockOutcome::FallbackConsole {
        reason: format!(
            "wipe_all_slots below M-of-N issuer quorum ({} of {} verified issuers); refused unlock non-destructively",
            wipe_all_entries.len(),
            required_quorum
        ),
        last_reason_code: Some(ReasonCode::AdminPanicActive),
    })
}

async fn prepare_beacon_session(
    config: &ClientConfig,
    http: &reqwest::Client,
    server_conn: &mut ServerTcpConnection,
    server_cipher: &mut SessionCipher,
    b_cfg: &BeaconEndpointConfig,
) -> Result<PreparedBeaconSession, String> {
    let (cb_eph_sk, cb_eph_pk) = x25519_generate();
    let client_nonce = generate_nonce();
    let hello = BeaconHello {
        client_id: *config.client_id.as_bytes(),
        beacon_id: b_cfg.beacon_id.clone(),
        client_beacon_ephemeral_pk: cb_eph_pk,
        client_nonce,
        share_epoch: config.share_epoch,
    };
    let raw_hello = hello
        .encode()
        .and_then(|c| Frame::encode_plain(MsgType::BeaconHello, c))
        .map_err(|e| e.to_string())?;

    let raw_reply = if config.use_beacon_relay {
        server_conn
            .relay_beacon_frame(server_cipher, &b_cfg.beacon_id, raw_hello.clone())
            .await?
    } else {
        send_beacon_direct(
            http,
            &b_cfg.exchange_url,
            raw_hello.clone(),
            None,
            &b_cfg.extra_headers,
        )
        .await?
    };

    let chal_frame = Frame::decode_raw(&raw_reply).map_err(|e| e.to_string())?;
    if chal_frame.header.msg_type != MsgType::BeaconChallenge || chal_frame.header.is_encrypted() {
        return Err("expected plaintext BEACON_CHALLENGE".to_string());
    }
    let chal = BeaconChallenge::decode(&chal_frame.payload).map_err(|e| e.to_string())?;
    verify_beacon_challenge(&b_cfg.beacon_pk, &hello, &raw_hello, &chal)
        .map_err(|e| format!("beacon challenge signature invalid: {e}"))?;

    let beacon_transcript_1 = compute_transcript_1(&raw_hello, &raw_reply);
    let cipher = derive_beacon_session_ciphers(
        &cb_eph_sk,
        &chal.beacon_ephemeral_pk,
        &beacon_transcript_1,
        true,
    )
    .map_err(|e| e.to_string())?;

    let receipt = chal.to_receipt(client_nonce);
    Ok(PreparedBeaconSession {
        beacon_id: b_cfg.beacon_id.clone(),
        exchange_url: b_cfg.exchange_url.clone(),
        beacon_pk: b_cfg.beacon_pk,
        extra_headers: b_cfg.extra_headers.clone(),
        client_nonce,
        beacon_nonce: chal.beacon_nonce,
        beacon_transcript_1,
        cipher,
        receipt,
    })
}

enum BeaconShareResult {
    Share {
        index: u8,
        epoch: u64,
        share: Secret32,
    },
    Duress(DuressToken),
    Denied {
        code: Option<ReasonCode>,
        transient: bool,
    },
}

async fn request_beacon_share(
    config: &ClientConfig,
    http: &reqwest::Client,
    server_conn: &mut ServerTcpConnection,
    server_cipher: &mut SessionCipher,
    b_sess: &mut PreparedBeaconSession,
) -> BeaconShareResult {
    let req = match sign_beacon_share_request(
        &config.client_sk,
        &b_sess.beacon_transcript_1,
        *config.client_id.as_bytes(),
        b_sess.beacon_nonce,
        config.share_epoch,
    ) {
        Ok(r) => r,
        Err(_) => {
            return BeaconShareResult::Denied {
                code: None,
                transient: false,
            }
        }
    };
    let req_cbor = match req.encode() {
        Ok(c) => c,
        Err(_) => {
            return BeaconShareResult::Denied {
                code: None,
                transient: false,
            }
        }
    };
    let enc_req = match b_sess
        .cipher
        .seal_frame(MsgType::BeaconShareRequest, &req_cbor)
    {
        Ok(e) => e,
        Err(_) => {
            return BeaconShareResult::Denied {
                code: None,
                transient: false,
            }
        }
    };

    let raw_resp = if config.use_beacon_relay {
        match server_conn
            .relay_beacon_frame(server_cipher, &b_sess.beacon_id, enc_req)
            .await
        {
            Ok(r) => r,
            Err(_) => {
                return BeaconShareResult::Denied {
                    code: None,
                    transient: true,
                }
            }
        }
    } else {
        match send_beacon_direct(
            http,
            &b_sess.exchange_url,
            enc_req,
            Some(b_sess.beacon_nonce),
            &b_sess.extra_headers,
        )
        .await
        {
            Ok(r) => r,
            Err(_) => {
                return BeaconShareResult::Denied {
                    code: None,
                    transient: true,
                }
            }
        }
    };

    let resp_frame = match Frame::decode_raw(&raw_resp) {
        Ok(f) => f,
        Err(_) => {
            return BeaconShareResult::Denied {
                code: Some(ReasonCode::MalformedFrame),
                transient: false,
            }
        }
    };

    if resp_frame.header.msg_type == MsgType::ProtocolError {
        let code = ProtocolErrorMsg::decode(&resp_frame.payload)
            .ok()
            .and_then(|m| ReasonCode::from_u16(m.reason_code));
        return BeaconShareResult::Denied {
            code,
            transient: code.is_some_and(|c| c.is_transient()),
        };
    }

    if resp_frame.header.msg_type != MsgType::BeaconShareResponse {
        return BeaconShareResult::Denied {
            code: Some(ReasonCode::MalformedFrame),
            transient: false,
        };
    }

    let pt = match b_sess.cipher.open_frame(&resp_frame) {
        Ok(p) => p,
        Err(_) => {
            return BeaconShareResult::Denied {
                code: Some(ReasonCode::AuthFailed),
                transient: false,
            }
        }
    };

    let resp = match BeaconShareResponse::decode(&pt) {
        Ok(r) => r,
        Err(_) => {
            return BeaconShareResult::Denied {
                code: Some(ReasonCode::MalformedFrame),
                transient: false,
            }
        }
    };

    match resp.decision {
        DecisionKind::Allow => match (resp.share_index, resp.remote_share, resp.share_epoch) {
            (Some(index), Some(share), Some(epoch)) => BeaconShareResult::Share {
                index,
                epoch,
                share: Secret32::new(share),
            },
            _ => BeaconShareResult::Denied {
                code: Some(ReasonCode::MalformedFrame),
                transient: false,
            },
        },
        DecisionKind::Duress => match resp.duress_token.clone() {
            Some(tok) => BeaconShareResult::Duress(tok),
            None => BeaconShareResult::Denied {
                code: Some(ReasonCode::AuthFailed),
                transient: false,
            },
        },
        DecisionKind::Deny => {
            let code = ReasonCode::from_u16(resp.reason_code);
            BeaconShareResult::Denied {
                code,
                transient: code.is_some_and(|c| c.is_transient()),
            }
        }
    }
}
