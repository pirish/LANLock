//! Pure-Rust, `wasm32`-ready Cloudflare Workers Off-Site Beacon engine (`FR-062`, `FR-063`,
//! `FR-065`, `FR-068`, `FR-069`, `FR-070`).
//!
//! Shares 100% of `lanlock-proto` CBOR framing, X25519/Ed25519/ChaCha20-Poly1305 handshakes,
//! duress-token signing, `lanlock-core` at-rest share encryption, hash-chained audit sealing,
//! and Prometheus 0.0.4 rendering with the native Linux `lanlock-beacon`.

use std::net::IpAddr;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::SigningKey;
use ipnet::IpNet;
use lanlock_core::{
    audit::{AuditComponent, AuditEvent, AuditOutcome},
    metrics::{
        constant_time_eq, verify_metrics_bearer_token, ProbeResponse, PromWriter,
        PROMETHEUS_CONTENT_TYPE,
    },
    model::{
        BeaconClientRecord, BeaconClientStatus, DeadManState, DuressAction, DuressMode, PanicScope,
        PanicStateRecord, PolicyVerdict, RemoteBeaconShare,
    },
    ratelimit::{apply_failure_strike, cooldown_elapsed},
    store::{active_panic_for_client, decrypt_share_at_rest, encrypt_share_at_rest},
};
use lanlock_proto::{
    crypto::{generate_nonce, verifying_key_from_bytes, x25519_generate, Secret32},
    error::ReasonCode,
    frame::{Frame, MsgType},
    handshake::{
        compute_transcript_1, derive_beacon_session_ciphers, sign_beacon_challenge,
        sign_duress_token, verify_beacon_share_request, SessionCipher,
    },
    messages::{
        BeaconChallenge, BeaconHello, BeaconShareRequest, BeaconShareResponse, DecisionKind,
        ProtocolErrorMsg,
    },
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::state::{
    dt_from_unix_ms, extract_bearer, get_header, seal_audit_event, sha256_token_digest,
    verify_secret_token, BeaconCoreState, BeaconDispatchInput, DurableScopedToken,
    HttpRequestInput, HttpResponseOutput, PersistedBeaconChallenge, ScopedTokenKind,
    WorkerDispatchOutput,
};

const SERVICE_NAME: &str = "lanlock-beacon";
const SERVICE_VERSION: &str = env!("CARGO_PKG_VERSION");
const TOKEN_HASH_DOMAIN: &str = "lanlock-beacon-token-v1:";
const CHALLENGE_TTL_MS: i64 = 30_000;
const RATE_LIMIT_WINDOW_MS: i64 = 60_000;
const RATE_LIMIT_MAX_REQ: usize = 120;

const SHARE_OUTCOME_LABELS: [&str; 7] = [
    "granted",
    "denied_panic",
    "denied_deadman",
    "denied_unauthorized",
    "replay_rejected",
    "rate_limited",
    "error",
];
const DURESS_ACTION_LABELS: [&str; 3] =
    ["lockout_notice", "wipe_autounlock_slot", "wipe_all_slots"];

#[derive(Deserialize)]
struct BeaconEnrollRequest {
    client_id: Uuid,
    #[serde(default)]
    client_group: Option<String>,
    client_ed25519_pk_hex: String,
    share_index: u8,
    threshold_m: u8,
    total_n: u8,
    share_epoch: u64,
    remote_share_hex: String,
    #[serde(default)]
    allowed_asns: Vec<u32>,
    #[serde(default)]
    allowed_cidrs: Vec<IpNet>,
    #[serde(default)]
    duress_opt_in: bool,
}

#[derive(Deserialize)]
struct BeaconRotateRequest {
    client_id: Uuid,
    share_index: u8,
    new_share_epoch: u64,
    new_remote_share_hex: String,
}

#[derive(Deserialize)]
struct BeaconRevokeRequest {
    client_id: Uuid,
}

#[derive(Deserialize)]
struct BeaconPanicControlRequest {
    scope: PanicScope,
    #[serde(default)]
    reason: String,
    #[serde(default = "default_triggered_by")]
    triggered_by: String,
}

fn default_triggered_by() -> String {
    "admin-cli".to_string()
}

#[derive(Deserialize)]
struct BeaconReauthorizeRequest {
    client_id: Uuid,
    #[serde(default = "default_triggered_by")]
    triggered_by: String,
}

#[derive(Deserialize)]
struct BeaconDuressPolicyRequest {
    client_id: Uuid,
    #[serde(default)]
    client_group: Option<String>,
    duress_mode: DuressMode,
    #[serde(default)]
    breakglass_confirmed: bool,
    #[serde(default)]
    double_confirmation_phrase: Option<String>,
}

#[derive(Deserialize)]
struct BeaconDeadmanSetRequest {
    state: String,
    #[serde(default = "default_deadman_scope")]
    scope: PanicScope,
    #[serde(default = "default_deadman_reason")]
    reason: String,
    #[serde(default = "default_triggered_by")]
    triggered_by: String,
    #[serde(default)]
    escalate_to_duress: bool,
}

fn default_deadman_scope() -> PanicScope {
    PanicScope::Global
}

fn default_deadman_reason() -> String {
    "watchdog_deadman_update".to_string()
}

#[derive(Deserialize)]
struct CreateScopedTokenRequest {
    scope: ScopedTokenKind,
    #[serde(default = "default_token_max_uses")]
    max_uses: u32,
    #[serde(default = "default_token_ttl_secs")]
    ttl_secs: u64,
}

fn default_token_max_uses() -> u32 {
    1
}

fn default_token_ttl_secs() -> u64 {
    900
}

#[derive(Serialize)]
struct ScopedTokenSummary {
    token_id: Uuid,
    scope: ScopedTokenKind,
    remaining_uses: u32,
    unlimited_uses: bool,
    expires_at_ms: i64,
    created_at_utc: String,
}

fn decode_hex32(s: &str) -> Result<[u8; 32], &'static str> {
    let raw = hex::decode(s.trim()).map_err(|_| "invalid hex")?;
    raw.try_into().map_err(|_| "expected 32-byte hex")
}

fn parse_secrets(input: &BeaconDispatchInput) -> Result<(SigningKey, Secret32), String> {
    let sk_bytes = decode_hex32(&input.secrets.beacon_key_hex)
        .map_err(|_| "LANLOCK_BEACON_KEY_HEX must be a valid 64-hex 32-byte Ed25519 key")?;
    let vk_bytes = decode_hex32(&input.secrets.storage_key_hex)
        .map_err(|_| "LANLOCK_BEACON_STORAGE_KEY_HEX must be a valid 64-hex 32-byte key")?;
    if input.secrets.admin_token.trim().is_empty() {
        return Err("LANLOCK_BEACON_ADMIN_TOKEN must be set and non-empty".to_string());
    }
    Ok((SigningKey::from_bytes(&sk_bytes), Secret32::new(vk_bytes)))
}

fn check_rate_limit(state: &mut BeaconCoreState, key: &str, now_ms: i64) -> Result<(), u16> {
    let entry = state.rate_limits.entry(key.to_string()).or_default();
    entry.retain(|&ts| now_ms.saturating_sub(ts) < RATE_LIMIT_WINDOW_MS);
    if entry.len() >= RATE_LIMIT_MAX_REQ {
        let oldest = entry.first().copied().unwrap_or(now_ms);
        let rem_ms = RATE_LIMIT_WINDOW_MS.saturating_sub(now_ms.saturating_sub(oldest));
        return Err(((rem_ms / 1000).max(1)).min(u16::MAX as i64) as u16);
    }
    entry.push(now_ms);
    Ok(())
}

fn push_audit(
    state: &mut BeaconCoreState,
    sk: &SigningKey,
    new_audits: &mut Vec<AuditEvent>,
    ev: AuditEvent,
) {
    let sealed = seal_audit_event(
        sk,
        &mut state.audit_last_seq,
        &mut state.audit_last_hash_hex,
        ev,
    );
    new_audits.push(sealed);
}

fn error_binary_response(code: ReasonCode, msg: &str) -> HttpResponseOutput {
    let err = ProtocolErrorMsg {
        reason_code: code.as_u16(),
        message: msg.to_string(),
    };
    let raw = err
        .encode()
        .and_then(|c| Frame::encode_plain(MsgType::ProtocolError, c))
        .unwrap_or_default();
    HttpResponseOutput::binary(200, &raw)
}

fn deny_beacon(code: ReasonCode, retry_after_secs: Option<u16>) -> BeaconShareResponse {
    BeaconShareResponse {
        decision: DecisionKind::Deny,
        reason_code: code.as_u16(),
        share_index: None,
        remote_share: None,
        share_epoch: None,
        retry_after_secs,
        duress_token: None,
    }
}

fn seal_beacon_response(
    cipher: &mut SessionCipher,
    resp: BeaconShareResponse,
) -> HttpResponseOutput {
    let raw = resp
        .encode()
        .and_then(|c| cipher.seal_frame(MsgType::BeaconShareResponse, &c))
        .unwrap_or_default();
    HttpResponseOutput::binary(200, &raw)
}

/// Authorize admin route: checks master `LANLOCK_BEACON_ADMIN_TOKEN` first; if an optional
/// `allowed_scope` is specified, falls back to durable SHA-256-hashed scoped tokens (`FR-068`).
fn authorize_admin(
    state: &mut BeaconCoreState,
    master_token: &str,
    headers: &std::collections::BTreeMap<String, String>,
    allowed_scope: Option<ScopedTokenKind>,
    consume_scoped: bool,
    now_ms: i64,
) -> bool {
    let provided = extract_bearer(headers);
    if verify_secret_token(master_token, provided) {
        return true;
    }
    let Some(raw) = provided else {
        state.metrics.admin_auth_failures[0] =
            state.metrics.admin_auth_failures[0].saturating_add(1);
        return false;
    };
    let Some(scope) = allowed_scope else {
        state.metrics.admin_auth_failures[0] =
            state.metrics.admin_auth_failures[0].saturating_add(1);
        return false;
    };

    // Prune expired or exhausted scoped tokens
    state
        .scoped_tokens
        .retain(|t| t.expires_at_ms > now_ms && (t.unlimited_uses || t.remaining_uses > 0));

    let digest = sha256_token_digest(TOKEN_HASH_DOMAIN, raw);
    for tok in &mut state.scoped_tokens {
        if tok.scope == scope && constant_time_eq(tok.token_hash_hex.as_bytes(), digest.as_bytes())
        {
            if consume_scoped && !tok.unlimited_uses {
                tok.remaining_uses = tok.remaining_uses.saturating_sub(1);
            }
            state
                .scoped_tokens
                .retain(|t| t.expires_at_ms > now_ms && (t.unlimited_uses || t.remaining_uses > 0));
            return true;
        }
    }

    state.metrics.admin_auth_failures[0] = state.metrics.admin_auth_failures[0].saturating_add(1);
    false
}

/// Dispatch one Cloudflare Workers Off-Site Beacon request (`FR-062`, `FR-063`, `FR-068`, `FR-069`).
pub fn dispatch_beacon(input: BeaconDispatchInput) -> WorkerDispatchOutput {
    let mut out = WorkerDispatchOutput::default();
    let Some(req) = input.http.clone() else {
        out.http_response = Some(HttpResponseOutput::json(
            400,
            &serde_json::json!({"error": "missing_http_request"}),
        ));
        return out;
    };

    let uptime_secs = input
        .now_unix_ms
        .saturating_sub(input.started_at_unix_ms)
        .max(0) as u64
        / 1000;

    // 1. Lightweight unauthenticated probes (`FR-069`)
    if req.method == "GET" && req.path == "/livez" {
        let probe = ProbeResponse::alive(SERVICE_NAME, SERVICE_VERSION, uptime_secs);
        out.http_response = Some(HttpResponseOutput::json(
            200,
            &serde_json::to_value(probe).unwrap_or_default(),
        ));
        return out;
    }

    let (beacon_sk, storage_key) = match parse_secrets(&input) {
        Ok(pair) => pair,
        Err(reason) => {
            if req.method == "GET" && req.path == "/readyz" {
                let probe = ProbeResponse::not_ready(
                    SERVICE_NAME,
                    SERVICE_VERSION,
                    uptime_secs,
                    "missing_secrets",
                );
                out.http_response = Some(HttpResponseOutput::json(
                    503,
                    &serde_json::to_value(probe).unwrap_or_default(),
                ));
            } else {
                out.http_response = Some(HttpResponseOutput::json(
                    503,
                    &serde_json::json!({"error": "misconfigured_secrets", "detail": reason}),
                ));
            }
            return out;
        }
    };

    let mut state: BeaconCoreState = if input.state_json.trim().is_empty() {
        BeaconCoreState::default()
    } else {
        match serde_json::from_str(&input.state_json) {
            Ok(s) => s,
            Err(_) => {
                if req.method == "GET" && req.path == "/readyz" {
                    let probe = ProbeResponse::not_ready(
                        SERVICE_NAME,
                        SERVICE_VERSION,
                        uptime_secs,
                        "store_unavailable",
                    );
                    out.http_response = Some(HttpResponseOutput::json(
                        503,
                        &serde_json::to_value(probe).unwrap_or_default(),
                    ));
                } else {
                    out.http_response = Some(HttpResponseOutput::json(
                        500,
                        &serde_json::json!({"error": "corrupt_durable_state"}),
                    ));
                }
                return out;
            }
        }
    };

    if req.method == "GET" && req.path == "/readyz" {
        let probe = ProbeResponse::ready(SERVICE_NAME, SERVICE_VERSION, uptime_secs);
        out.http_response = Some(HttpResponseOutput::json(
            200,
            &serde_json::to_value(probe).unwrap_or_default(),
        ));
        return out;
    }

    // 2. Opt-in Prometheus /metrics with mandatory Bearer auth (`FR-069`, `I1`)
    if req.method == "GET" && req.path == "/metrics" {
        if !input.secrets.metrics_enabled {
            out.http_response = Some(HttpResponseOutput::text(404, "text/plain", "not found\n"));
            return out;
        }
        let Some(expected_tok) = input
            .secrets
            .metrics_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            out.http_response = Some(HttpResponseOutput::json(
                503,
                &serde_json::json!({
                    "error": "metrics_token_required",
                    "message": "METRICS_ENABLED=true requires a non-empty LANLOCK_METRICS_TOKEN secret on Cloudflare Workers"
                }),
            ));
            return out;
        };
        let auth_hdr = get_header(&req.headers, "authorization");
        if !verify_metrics_bearer_token(Some(expected_tok), auth_hdr) {
            state.metrics.admin_auth_failures[1] =
                state.metrics.admin_auth_failures[1].saturating_add(1);
            out.state_json = serde_json::to_string(&state).ok();
            let mut resp = HttpResponseOutput::text(401, "text/plain", "unauthorized\n");
            resp.headers.insert(
                "www-authenticate".to_string(),
                "Bearer realm=\"lanlock-metrics\"".to_string(),
            );
            out.http_response = Some(resp);
            return out;
        }
        let payload =
            render_beacon_metrics(&state, (input.started_at_unix_ms.max(0) as u64) / 1000);
        out.http_response = Some(HttpResponseOutput::text(
            200,
            PROMETHEUS_CONTENT_TYPE,
            &payload,
        ));
        return out;
    }

    let body_bytes = B64.decode(req.body_b64.trim()).unwrap_or_default();
    let now_ms = input.now_unix_ms;
    let mono_ms = now_ms.saturating_sub(input.started_at_unix_ms).max(0) as u64;
    let mut new_audits = Vec::new();
    let mut mutated = false;

    let resp = match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/v1/beacon/exchange") => {
            mutated = true;
            handle_exchange(
                &mut state,
                &input.secrets.beacon_id,
                &beacon_sk,
                &storage_key,
                &req,
                &body_bytes,
                now_ms,
                mono_ms,
                &mut new_audits,
            )
        }
        ("GET", "/v1/admin/identity") => {
            if !authorize_admin(
                &mut state,
                &input.secrets.admin_token,
                &req.headers,
                None,
                false,
                now_ms,
            ) {
                mutated = true;
                HttpResponseOutput::json(401, &serde_json::json!({"error": "unauthorized"}))
            } else {
                HttpResponseOutput::json(
                    200,
                    &serde_json::json!({
                        "beacon_id": input.secrets.beacon_id,
                        "beacon_ed25519_pk_hex": hex::encode(beacon_sk.verifying_key().to_bytes()),
                    }),
                )
            }
        }
        ("POST", "/v1/admin/tokens") => {
            mutated = true;
            if !authorize_admin(
                &mut state,
                &input.secrets.admin_token,
                &req.headers,
                None,
                false,
                now_ms,
            ) {
                HttpResponseOutput::json(401, &serde_json::json!({"error": "unauthorized"}))
            } else if let Ok(treq) = serde_json::from_slice::<CreateScopedTokenRequest>(&body_bytes)
            {
                let mut raw_bytes = [0u8; 32];
                OsRng.fill_bytes(&mut raw_bytes);
                let raw_token = hex::encode(raw_bytes);
                let token_id = lanlock_core::new_uuid_v4();
                let ttl_ms = (treq.ttl_secs.clamp(60, 365 * 86_400) as i64).saturating_mul(1000);
                let expires_at_ms = now_ms.saturating_add(ttl_ms);
                let unlimited_uses = treq.max_uses == 0;
                let created_at_utc = dt_from_unix_ms(now_ms).to_rfc3339();
                state.scoped_tokens.push(DurableScopedToken {
                    token_id,
                    scope: treq.scope,
                    token_hash_hex: sha256_token_digest(TOKEN_HASH_DOMAIN, &raw_token),
                    remaining_uses: treq.max_uses,
                    unlimited_uses,
                    expires_at_ms,
                    created_at_utc: created_at_utc.clone(),
                });
                let mut ev = AuditEvent::new_at(
                    AuditComponent::OffsiteBeacon,
                    None,
                    AuditOutcome::EnrollmentTokenIssued,
                    ReasonCode::Ok.as_u16(),
                    mono_ms,
                    dt_from_unix_ms(now_ms),
                );
                ev.trigger_source = Some(format!("worker_token_issued:{token_id}"));
                push_audit(&mut state, &beacon_sk, &mut new_audits, ev);
                HttpResponseOutput::json(
                    200,
                    &serde_json::json!({
                        "token_id": token_id,
                        "scope": treq.scope,
                        "token": raw_token,
                        "remaining_uses": treq.max_uses,
                        "unlimited_uses": unlimited_uses,
                        "expires_at_ms": expires_at_ms,
                        "created_at_utc": created_at_utc,
                    }),
                )
            } else {
                HttpResponseOutput::json(400, &serde_json::json!({"error": "invalid_request"}))
            }
        }
        ("GET", "/v1/admin/tokens") => {
            if !authorize_admin(
                &mut state,
                &input.secrets.admin_token,
                &req.headers,
                None,
                false,
                now_ms,
            ) {
                mutated = true;
                HttpResponseOutput::json(401, &serde_json::json!({"error": "unauthorized"}))
            } else {
                let items: Vec<ScopedTokenSummary> = state
                    .scoped_tokens
                    .iter()
                    .filter(|t| {
                        t.expires_at_ms > now_ms && (t.unlimited_uses || t.remaining_uses > 0)
                    })
                    .map(|t| ScopedTokenSummary {
                        token_id: t.token_id,
                        scope: t.scope,
                        remaining_uses: t.remaining_uses,
                        unlimited_uses: t.unlimited_uses,
                        expires_at_ms: t.expires_at_ms,
                        created_at_utc: t.created_at_utc.clone(),
                    })
                    .collect();
                HttpResponseOutput::json(200, &serde_json::json!({ "tokens": items }))
            }
        }
        ("DELETE", p) if p.starts_with("/v1/admin/tokens/") => {
            mutated = true;
            if !authorize_admin(
                &mut state,
                &input.secrets.admin_token,
                &req.headers,
                None,
                false,
                now_ms,
            ) {
                HttpResponseOutput::json(401, &serde_json::json!({"error": "unauthorized"}))
            } else {
                let id_str = p.trim_start_matches("/v1/admin/tokens/");
                match Uuid::parse_str(id_str) {
                    Ok(tid) => {
                        let before = state.scoped_tokens.len();
                        state.scoped_tokens.retain(|t| t.token_id != tid);
                        if state.scoped_tokens.len() < before {
                            let ev = AuditEvent::new_at(
                                AuditComponent::OffsiteBeacon,
                                None,
                                AuditOutcome::EnrollmentTokenRevoked,
                                ReasonCode::Ok.as_u16(),
                                mono_ms,
                                dt_from_unix_ms(now_ms),
                            );
                            push_audit(&mut state, &beacon_sk, &mut new_audits, ev);
                            HttpResponseOutput::json(
                                200,
                                &serde_json::json!({"status": "revoked", "token_id": tid}),
                            )
                        } else {
                            HttpResponseOutput::json(
                                404,
                                &serde_json::json!({"error": "token_not_found"}),
                            )
                        }
                    }
                    Err(_) => HttpResponseOutput::json(
                        400,
                        &serde_json::json!({"error": "invalid_token_id"}),
                    ),
                }
            }
        }
        ("POST", "/v1/admin/enroll") => {
            mutated = true;
            if !authorize_admin(
                &mut state,
                &input.secrets.admin_token,
                &req.headers,
                Some(ScopedTokenKind::Enroll),
                true,
                now_ms,
            ) {
                HttpResponseOutput::json(401, &serde_json::json!({"error": "unauthorized"}))
            } else {
                handle_enroll(
                    &mut state,
                    &input.secrets.beacon_id,
                    &beacon_sk,
                    &storage_key,
                    &body_bytes,
                    now_ms,
                    mono_ms,
                    &mut new_audits,
                )
            }
        }
        ("POST", "/v1/admin/rotate") => {
            mutated = true;
            if !authorize_admin(
                &mut state,
                &input.secrets.admin_token,
                &req.headers,
                Some(ScopedTokenKind::Rotate),
                true,
                now_ms,
            ) {
                HttpResponseOutput::json(401, &serde_json::json!({"error": "unauthorized"}))
            } else {
                handle_rotate(
                    &mut state,
                    &input.secrets.beacon_id,
                    &beacon_sk,
                    &storage_key,
                    &body_bytes,
                    now_ms,
                    mono_ms,
                    &mut new_audits,
                )
            }
        }
        ("POST", "/v1/admin/revoke") => {
            mutated = true;
            if !authorize_admin(
                &mut state,
                &input.secrets.admin_token,
                &req.headers,
                Some(ScopedTokenKind::Revoke),
                true,
                now_ms,
            ) {
                HttpResponseOutput::json(401, &serde_json::json!({"error": "unauthorized"}))
            } else {
                handle_revoke(
                    &mut state,
                    &beacon_sk,
                    &body_bytes,
                    now_ms,
                    mono_ms,
                    &mut new_audits,
                )
            }
        }
        ("POST", "/v1/admin/panic/arm") => {
            mutated = true;
            if !authorize_admin(
                &mut state,
                &input.secrets.admin_token,
                &req.headers,
                None,
                false,
                now_ms,
            ) {
                HttpResponseOutput::json(401, &serde_json::json!({"error": "unauthorized"}))
            } else {
                handle_panic_arm(
                    &mut state,
                    &beacon_sk,
                    &body_bytes,
                    now_ms,
                    mono_ms,
                    &mut new_audits,
                )
            }
        }
        ("POST", "/v1/admin/panic/clear") => {
            mutated = true;
            if !authorize_admin(
                &mut state,
                &input.secrets.admin_token,
                &req.headers,
                None,
                false,
                now_ms,
            ) {
                HttpResponseOutput::json(401, &serde_json::json!({"error": "unauthorized"}))
            } else {
                handle_panic_clear(
                    &mut state,
                    &beacon_sk,
                    &body_bytes,
                    now_ms,
                    mono_ms,
                    &mut new_audits,
                )
            }
        }
        ("POST", "/v1/admin/deadman/set") => {
            mutated = true;
            if !authorize_admin(
                &mut state,
                &input.secrets.admin_token,
                &req.headers,
                Some(ScopedTokenKind::Deadman),
                false,
                now_ms,
            ) {
                HttpResponseOutput::json(401, &serde_json::json!({"error": "unauthorized"}))
            } else {
                handle_deadman_set(
                    &mut state,
                    &beacon_sk,
                    &body_bytes,
                    now_ms,
                    mono_ms,
                    &mut new_audits,
                )
            }
        }
        ("GET", "/v1/admin/deadman/status") => {
            if !authorize_admin(
                &mut state,
                &input.secrets.admin_token,
                &req.headers,
                Some(ScopedTokenKind::Deadman),
                false,
                now_ms,
            ) {
                mutated = true;
                HttpResponseOutput::json(401, &serde_json::json!({"error": "unauthorized"}))
            } else {
                let mut armed_ok = 0usize;
                let mut lockdown = 0usize;
                let mut panic_duress = 0usize;
                for rec in state.clients.values() {
                    match rec.deadman_state {
                        DeadManState::ArmedOk => armed_ok += 1,
                        DeadManState::Lockdown => lockdown += 1,
                        DeadManState::PanicDuress => panic_duress += 1,
                    }
                }
                HttpResponseOutput::json(
                    200,
                    &serde_json::json!({
                        "beacon_id": input.secrets.beacon_id,
                        "total_clients": state.clients.len(),
                        "armed_ok_count": armed_ok,
                        "lockdown_count": lockdown,
                        "panic_duress_count": panic_duress,
                    }),
                )
            }
        }
        ("POST", "/v1/admin/clients/reauthorize") => {
            mutated = true;
            if !authorize_admin(
                &mut state,
                &input.secrets.admin_token,
                &req.headers,
                None,
                false,
                now_ms,
            ) {
                HttpResponseOutput::json(401, &serde_json::json!({"error": "unauthorized"}))
            } else {
                handle_reauthorize(
                    &mut state,
                    &beacon_sk,
                    &body_bytes,
                    now_ms,
                    mono_ms,
                    &mut new_audits,
                )
            }
        }
        ("POST", "/v1/admin/policy/duress") => {
            mutated = true;
            if !authorize_admin(
                &mut state,
                &input.secrets.admin_token,
                &req.headers,
                None,
                false,
                now_ms,
            ) {
                HttpResponseOutput::json(401, &serde_json::json!({"error": "unauthorized"}))
            } else {
                handle_duress_policy(
                    &mut state,
                    &beacon_sk,
                    &body_bytes,
                    now_ms,
                    mono_ms,
                    &mut new_audits,
                )
            }
        }
        ("GET", "/v1/admin/audit/export") => {
            if !authorize_admin(
                &mut state,
                &input.secrets.admin_token,
                &req.headers,
                None,
                false,
                now_ms,
            ) {
                mutated = true;
                HttpResponseOutput::json(401, &serde_json::json!({"error": "unauthorized"}))
            } else {
                let events: Vec<AuditEvent> = input
                    .audits_json
                    .as_deref()
                    .and_then(|j| serde_json::from_str(j).ok())
                    .unwrap_or_default();
                HttpResponseOutput::json(
                    200,
                    &serde_json::json!({
                        "node_ed25519_pk_hex": hex::encode(beacon_sk.verifying_key().to_bytes()),
                        "event_count": events.len(),
                        "events": events,
                    }),
                )
            }
        }
        _ => HttpResponseOutput::json(404, &serde_json::json!({"error": "not_found"})),
    };

    if mutated {
        out.state_json = serde_json::to_string(&state).ok();
    }
    out.new_audits = new_audits;
    out.http_response = Some(resp);
    out
}

#[allow(clippy::too_many_arguments)]
fn handle_exchange(
    state: &mut BeaconCoreState,
    beacon_id: &str,
    beacon_sk: &SigningKey,
    storage_key: &Secret32,
    req: &HttpRequestInput,
    raw_bytes: &[u8],
    now_ms: i64,
    mono_ms: u64,
    new_audits: &mut Vec<AuditEvent>,
) -> HttpResponseOutput {
    let frame = match Frame::decode_raw(raw_bytes) {
        Ok(f) => f,
        Err(e) => {
            let code = match e {
                lanlock_proto::error::ProtoError::UnsupportedVersion(_) => {
                    ReasonCode::VersionIncompatible
                }
                _ => ReasonCode::MalformedFrame,
            };
            return error_binary_response(code, &e.to_string());
        }
    };

    match frame.header.msg_type {
        MsgType::BeaconHello => handle_beacon_hello(
            state,
            beacon_id,
            beacon_sk,
            &req.client_ip,
            req.client_asn,
            &frame,
            raw_bytes,
            now_ms,
            mono_ms,
            new_audits,
        ),
        MsgType::BeaconShareRequest => {
            let hint_nonce = get_header(&req.headers, "x-lanlock-challenge")
                .and_then(|s| hex::decode(s.trim()).ok())
                .and_then(|v| <[u8; 32]>::try_from(v).ok());
            handle_beacon_share_request(
                state,
                beacon_sk,
                storage_key,
                &frame,
                hint_nonce,
                now_ms,
                mono_ms,
                new_audits,
            )
        }
        _ => error_binary_response(
            ReasonCode::MalformedFrame,
            "unexpected message type for beacon exchange",
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_beacon_hello(
    state: &mut BeaconCoreState,
    beacon_id: &str,
    beacon_sk: &SigningKey,
    source_ip_str: &str,
    observed_asn: u32,
    frame: &Frame,
    raw_hello: &[u8],
    now_ms: i64,
    mono_ms: u64,
    new_audits: &mut Vec<AuditEvent>,
) -> HttpResponseOutput {
    if frame.header.is_encrypted() {
        return error_binary_response(ReasonCode::MalformedFrame, "BEACON_HELLO must be plaintext");
    }
    let hello = match BeaconHello::decode(&frame.payload) {
        Ok(h) => h,
        Err(_) => return error_binary_response(ReasonCode::MalformedFrame, "invalid BEACON_HELLO"),
    };
    if hello.beacon_id != beacon_id {
        return error_binary_response(ReasonCode::UnknownClient, "unknown beacon_id");
    }

    let client_uuid = Uuid::from_bytes(hello.client_id);
    let rl_key = format!("client:{client_uuid}");
    if let Err(retry_after) = check_rate_limit(state, &rl_key, now_ms) {
        let ev = AuditEvent::new_at(
            AuditComponent::OffsiteBeacon,
            Some(client_uuid),
            AuditOutcome::DenyRateLimited,
            ReasonCode::RateLimited.as_u16(),
            mono_ms,
            dt_from_unix_ms(now_ms),
        );
        push_audit(state, beacon_sk, new_audits, ev);
        return error_binary_response(
            ReasonCode::RateLimited,
            &format!("rate limited; retry after {retry_after}s"),
        );
    }

    let deadman_state = state
        .clients
        .get(&client_uuid.to_string())
        .map(|r| r.deadman_state)
        .unwrap_or(DeadManState::ArmedOk);

    let (b_eph_sk, b_eph_pk) = x25519_generate();
    let beacon_nonce = generate_nonce();
    let mut chal = BeaconChallenge {
        beacon_id: beacon_id.to_string(),
        beacon_ephemeral_pk: b_eph_pk,
        beacon_nonce,
        observed_source_ip: source_ip_str.to_string(),
        observed_asn,
        deadman_state: deadman_state.as_u8(),
        context_receipt_sig: [0u8; 64],
        beacon_sig: [0u8; 64],
    };

    if sign_beacon_challenge(
        beacon_sk,
        &hello.client_id,
        &hello.client_nonce,
        raw_hello,
        &mut chal,
    )
    .is_err()
    {
        return error_binary_response(ReasonCode::AuthFailed, "signing failed");
    }

    let chal_cbor = match chal.encode() {
        Ok(c) => c,
        Err(_) => return error_binary_response(ReasonCode::MalformedFrame, "encode failed"),
    };
    let raw_chal = match Frame::encode_plain(MsgType::BeaconChallenge, chal_cbor) {
        Ok(r) => r,
        Err(_) => return error_binary_response(ReasonCode::MalformedFrame, "frame encode failed"),
    };
    let beacon_transcript_1 = compute_transcript_1(raw_hello, &raw_chal);

    let cipher = match derive_beacon_session_ciphers(
        &b_eph_sk,
        &hello.client_beacon_ephemeral_pk,
        &beacon_transcript_1,
        false,
    ) {
        Ok(c) => c,
        Err(_) => return error_binary_response(ReasonCode::AuthFailed, "invalid ephemeral key"),
    };
    let (tx_key, rx_key, tx_seq, rx_seq) = cipher.export_parts();

    state.challenges.retain(|c| c.expires_at_ms > now_ms);
    state.challenges.push(PersistedBeaconChallenge {
        beacon_nonce_hex: hex::encode(beacon_nonce),
        client_id: hello.client_id,
        client_nonce: hello.client_nonce,
        observed_source_ip: source_ip_str.to_string(),
        observed_asn,
        beacon_transcript_1,
        tx_key,
        rx_key,
        tx_seq,
        rx_seq,
        expires_at_ms: now_ms.saturating_add(CHALLENGE_TTL_MS),
    });

    HttpResponseOutput::binary(200, &raw_chal)
}

#[allow(clippy::too_many_arguments)]
fn handle_beacon_share_request(
    state: &mut BeaconCoreState,
    beacon_sk: &SigningKey,
    storage_key: &Secret32,
    frame: &Frame,
    hint_nonce: Option<[u8; 32]>,
    now_ms: i64,
    mono_ms: u64,
    new_audits: &mut Vec<AuditEvent>,
) -> HttpResponseOutput {
    if !frame.header.is_encrypted() {
        state.metrics.share_requests[6] += 1;
        return error_binary_response(
            ReasonCode::MalformedFrame,
            "BEACON_SHARE_REQUEST must be encrypted",
        );
    }

    state.challenges.retain(|c| c.expires_at_ms > now_ms);

    // Atomically find and consume matching single-use challenge (hinted O(1) or AEAD trial)
    let matched = if let Some(hint) = hint_nonce {
        let hint_hex = hex::encode(hint);
        if let Some(pos) = state
            .challenges
            .iter()
            .position(|c| c.beacon_nonce_hex == hint_hex)
        {
            let pending = state.challenges.remove(pos);
            let mut cipher = SessionCipher::from_parts(
                Secret32::new(pending.tx_key),
                Secret32::new(pending.rx_key),
                pending.tx_seq,
                pending.rx_seq,
            );
            cipher
                .open_frame(frame)
                .ok()
                .map(|pt| (hint, pending, cipher, pt))
        } else {
            None
        }
    } else {
        let mut found = None;
        for idx in 0..state.challenges.len() {
            let cand = &state.challenges[idx];
            let mut cipher = SessionCipher::from_parts(
                Secret32::new(cand.tx_key),
                Secret32::new(cand.rx_key),
                cand.tx_seq,
                cand.rx_seq,
            );
            if let Ok(pt) = cipher.open_frame(frame) {
                let pending = state.challenges.remove(idx);
                if let Ok(nonce) = decode_hex32(&pending.beacon_nonce_hex) {
                    found = Some((nonce, pending, cipher, pt));
                }
                break;
            }
        }
        found
    };

    let (beacon_nonce, pending, mut cipher, plaintext) = match matched {
        Some(m) => m,
        None => {
            state.metrics.share_requests[4] += 1;
            let ev = AuditEvent::new_at(
                AuditComponent::OffsiteBeacon,
                None,
                AuditOutcome::DenyAuthFailed,
                ReasonCode::NonceExpiredOrReplayed.as_u16(),
                mono_ms,
                dt_from_unix_ms(now_ms),
            );
            push_audit(state, beacon_sk, new_audits, ev);
            return error_binary_response(
                ReasonCode::NonceExpiredOrReplayed,
                "challenge nonce expired, replayed, or AEAD failed",
            );
        }
    };

    let req = match BeaconShareRequest::decode(&plaintext) {
        Ok(r) => r,
        Err(_) => {
            state.metrics.share_requests[6] += 1;
            return seal_beacon_response(
                &mut cipher,
                deny_beacon(ReasonCode::MalformedFrame, None),
            );
        }
    };

    let client_uuid = Uuid::from_bytes(pending.client_id);
    let client_key = client_uuid.to_string();

    if req.client_id != pending.client_id || req.beacon_nonce != beacon_nonce {
        state.metrics.share_requests[4] += 1;
        let ev = AuditEvent::new_at(
            AuditComponent::OffsiteBeacon,
            Some(client_uuid),
            AuditOutcome::DenyAuthFailed,
            ReasonCode::NonceExpiredOrReplayed.as_u16(),
            mono_ms,
            dt_from_unix_ms(now_ms),
        );
        push_audit(state, beacon_sk, new_audits, ev);
        return seal_beacon_response(
            &mut cipher,
            deny_beacon(ReasonCode::NonceExpiredOrReplayed, None),
        );
    }

    let rl_key = format!("client:{client_uuid}");
    if let Err(retry_after) = check_rate_limit(state, &rl_key, now_ms) {
        state.metrics.share_requests[5] += 1;
        let ev = AuditEvent::new_at(
            AuditComponent::OffsiteBeacon,
            Some(client_uuid),
            AuditOutcome::DenyRateLimited,
            ReasonCode::RateLimited.as_u16(),
            mono_ms,
            dt_from_unix_ms(now_ms),
        );
        push_audit(state, beacon_sk, new_audits, ev);
        return seal_beacon_response(
            &mut cipher,
            deny_beacon(ReasonCode::RateLimited, Some(retry_after)),
        );
    }

    let mut record = match state.clients.get(&client_key).cloned() {
        Some(r) => r,
        None => {
            state.metrics.share_requests[3] += 1;
            let ev = AuditEvent::new_at(
                AuditComponent::OffsiteBeacon,
                Some(client_uuid),
                AuditOutcome::DenyAuthFailed,
                ReasonCode::UnknownClient.as_u16(),
                mono_ms,
                dt_from_unix_ms(now_ms),
            );
            push_audit(state, beacon_sk, new_audits, ev);
            return seal_beacon_response(&mut cipher, deny_beacon(ReasonCode::UnknownClient, None));
        }
    };

    let client_pk = match verifying_key_from_bytes(&record.client_ed25519_pk) {
        Ok(pk) => pk,
        Err(_) => {
            state.metrics.share_requests[6] += 1;
            return seal_beacon_response(&mut cipher, deny_beacon(ReasonCode::AuthFailed, None));
        }
    };

    if verify_beacon_share_request(&client_pk, &pending.beacon_transcript_1, &req).is_err() {
        let locked = apply_failure_strike(
            ReasonCode::AuthFailed,
            &mut record.strike_count,
            record.lockout_threshold,
        );
        if locked && record.client_status != BeaconClientStatus::Revoked {
            record.client_status = BeaconClientStatus::LockedOut;
            record.locked_out_at_monotonic_ms = Some(now_ms.max(0) as u64);
        }
        state.clients.insert(client_key, record);
        state.metrics.share_requests[3] += 1;
        let ev = AuditEvent::new_at(
            AuditComponent::OffsiteBeacon,
            Some(client_uuid),
            AuditOutcome::DenyAuthFailed,
            ReasonCode::AuthFailed.as_u16(),
            mono_ms,
            dt_from_unix_ms(now_ms),
        );
        push_audit(state, beacon_sk, new_audits, ev);
        return seal_beacon_response(&mut cipher, deny_beacon(ReasonCode::AuthFailed, None));
    }

    if record.client_status == BeaconClientStatus::Revoked {
        state.metrics.share_requests[3] += 1;
        let ev = AuditEvent::new_at(
            AuditComponent::OffsiteBeacon,
            Some(client_uuid),
            AuditOutcome::DenyRevoked,
            ReasonCode::ClientRevoked.as_u16(),
            mono_ms,
            dt_from_unix_ms(now_ms),
        );
        push_audit(state, beacon_sk, new_audits, ev);
        return seal_beacon_response(&mut cipher, deny_beacon(ReasonCode::ClientRevoked, None));
    }

    if record.client_status == BeaconClientStatus::LockedOut {
        if cooldown_elapsed(
            record.locked_out_at_monotonic_ms,
            now_ms.max(0) as u64,
            record.lockout_cooldown_secs,
        ) {
            record.client_status = BeaconClientStatus::Active;
            record.strike_count = 0;
            record.locked_out_at_monotonic_ms = None;
        } else {
            state.metrics.share_requests[3] += 1;
            let ev = AuditEvent::new_at(
                AuditComponent::OffsiteBeacon,
                Some(client_uuid),
                AuditOutcome::DenyLockedOut,
                ReasonCode::ClientLockedOut.as_u16(),
                mono_ms,
                dt_from_unix_ms(now_ms),
            );
            push_audit(state, beacon_sk, new_audits, ev);
            return seal_beacon_response(
                &mut cipher,
                deny_beacon(ReasonCode::ClientLockedOut, None),
            );
        }
    }

    // Scoped Panic & DeadManState evaluation (linearizable strong consistency -> SC-030)
    let panics: Vec<PanicStateRecord> = state.panic_states.values().cloned().collect();
    let active_panic =
        active_panic_for_client(&panics, &client_uuid, record.client_group.as_deref());
    let panic_trigger_source = active_panic
        .as_ref()
        .map(|p| format!("admin_panic:{}", p.scope_key))
        .or_else(|| {
            if record.deadman_state == DeadManState::PanicDuress {
                Some(format!("beacon_panic:client:{client_uuid}"))
            } else {
                None
            }
        });

    if let Some(trigger_src) = panic_trigger_source {
        if record.duress_opt_in {
            record.token_epoch = record.token_epoch.saturating_add(1);
            let token_epoch = record.token_epoch;
            let action = record.duress_action;
            record.client_status = BeaconClientStatus::Revoked;
            state.remote_shares.remove(&client_key);
            state.clients.insert(client_key, record);

            if let Ok(tok) = sign_duress_token(
                beacon_sk,
                action.into(),
                pending.client_id,
                pending.client_nonce,
                beacon_nonce,
                token_epoch,
            ) {
                let mut ev = AuditEvent::new_at(
                    AuditComponent::OffsiteBeacon,
                    Some(client_uuid),
                    AuditOutcome::DuressIssued,
                    ReasonCode::AdminPanicActive.as_u16(),
                    mono_ms,
                    dt_from_unix_ms(now_ms),
                );
                ev.verdict = Some(PolicyVerdict::Duress);
                ev.trigger_source = Some(trigger_src);
                ev.duress_action = Some(action);
                push_audit(state, beacon_sk, new_audits, ev);
                let action_idx = match action {
                    DuressAction::RevokeAutoSlot => 1,
                    DuressAction::WipeAllKeyslots => 2,
                };
                state.metrics.duress_directives[action_idx] += 1;
                state.metrics.share_requests[1] += 1;
                return seal_beacon_response(
                    &mut cipher,
                    BeaconShareResponse {
                        decision: DecisionKind::Duress,
                        reason_code: ReasonCode::AdminPanicActive.as_u16(),
                        share_index: None,
                        remote_share: None,
                        share_epoch: None,
                        retry_after_secs: None,
                        duress_token: Some(tok),
                    },
                );
            }
        }
        let mut ev = AuditEvent::new_at(
            AuditComponent::OffsiteBeacon,
            Some(client_uuid),
            AuditOutcome::DenyLockedOut,
            ReasonCode::AdminPanicActive.as_u16(),
            mono_ms,
            dt_from_unix_ms(now_ms),
        );
        ev.verdict = Some(PolicyVerdict::Lockout);
        ev.trigger_source = Some(trigger_src);
        push_audit(state, beacon_sk, new_audits, ev);
        state.metrics.share_requests[1] += 1;
        return seal_beacon_response(&mut cipher, deny_beacon(ReasonCode::AdminPanicActive, None));
    }

    if record.deadman_state == DeadManState::Lockdown {
        let mut ev = AuditEvent::new_at(
            AuditComponent::OffsiteBeacon,
            Some(client_uuid),
            AuditOutcome::DenyDeadmanLockdown,
            ReasonCode::DeadmanLockdown.as_u16(),
            mono_ms,
            dt_from_unix_ms(now_ms),
        );
        ev.verdict = Some(PolicyVerdict::Lockout);
        ev.trigger_source = Some("deadman_lockdown".to_string());
        push_audit(state, beacon_sk, new_audits, ev);
        state.metrics.share_requests[2] += 1;
        return seal_beacon_response(&mut cipher, deny_beacon(ReasonCode::DeadmanLockdown, None));
    }

    // Edge-derived source IP & live BGP ASN allowlist check (`FR-063`)
    let observed_ip: IpAddr = pending
        .observed_source_ip
        .parse()
        .unwrap_or_else(|_| IpAddr::from([127, 0, 0, 1]));
    let asn_ok =
        record.allowed_asns.is_empty() || record.allowed_asns.contains(&pending.observed_asn);
    let cidr_ok = record.allowed_cidrs.is_empty()
        || record
            .allowed_cidrs
            .iter()
            .any(|net| net.contains(&observed_ip));

    if !asn_ok || !cidr_ok {
        let locked = apply_failure_strike(
            ReasonCode::PolicySignalMismatch,
            &mut record.strike_count,
            record.lockout_threshold,
        );
        if locked {
            record.client_status = BeaconClientStatus::LockedOut;
            record.locked_out_at_monotonic_ms = Some(now_ms.max(0) as u64);
        }
        state.clients.insert(client_key, record);
        state.metrics.share_requests[3] += 1;
        let ev = AuditEvent::new_at(
            AuditComponent::OffsiteBeacon,
            Some(client_uuid),
            AuditOutcome::DenyPolicyMismatch,
            ReasonCode::PolicySignalMismatch.as_u16(),
            mono_ms,
            dt_from_unix_ms(now_ms),
        );
        push_audit(state, beacon_sk, new_audits, ev);
        return seal_beacon_response(
            &mut cipher,
            deny_beacon(ReasonCode::PolicySignalMismatch, None),
        );
    }

    let share_rec = match state.remote_shares.get(&client_key) {
        Some(s) if s.share_epoch == req.share_epoch => s.clone(),
        _ => {
            state.metrics.share_requests[6] += 1;
            let ev = AuditEvent::new_at(
                AuditComponent::OffsiteBeacon,
                Some(client_uuid),
                AuditOutcome::DenyPolicyMismatch,
                ReasonCode::EpochMismatch.as_u16(),
                mono_ms,
                dt_from_unix_ms(now_ms),
            );
            push_audit(state, beacon_sk, new_audits, ev);
            return seal_beacon_response(&mut cipher, deny_beacon(ReasonCode::EpochMismatch, None));
        }
    };

    let decrypted = match decrypt_share_at_rest(
        storage_key,
        &client_uuid,
        share_rec.share_epoch,
        &share_rec.encrypted_share,
        &share_rec.storage_nonce,
    ) {
        Ok(s) => s,
        Err(_) => {
            state.metrics.share_requests[6] += 1;
            return seal_beacon_response(&mut cipher, deny_beacon(ReasonCode::AuthFailed, None));
        }
    };

    record.strike_count = 0;
    state.clients.insert(client_key, record);
    state.metrics.share_requests[0] += 1;

    let ev = AuditEvent::new_at(
        AuditComponent::OffsiteBeacon,
        Some(client_uuid),
        AuditOutcome::Allow,
        ReasonCode::Ok.as_u16(),
        mono_ms,
        dt_from_unix_ms(now_ms),
    );
    push_audit(state, beacon_sk, new_audits, ev);

    seal_beacon_response(
        &mut cipher,
        BeaconShareResponse {
            decision: DecisionKind::Allow,
            reason_code: ReasonCode::Ok.as_u16(),
            share_index: Some(share_rec.share_index),
            remote_share: Some(*decrypted.as_bytes()),
            share_epoch: Some(share_rec.share_epoch),
            retry_after_secs: None,
            duress_token: None,
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn handle_enroll(
    state: &mut BeaconCoreState,
    beacon_id: &str,
    beacon_sk: &SigningKey,
    storage_key: &Secret32,
    body: &[u8],
    now_ms: i64,
    mono_ms: u64,
    new_audits: &mut Vec<AuditEvent>,
) -> HttpResponseOutput {
    let Ok(req) = serde_json::from_slice::<BeaconEnrollRequest>(body) else {
        return HttpResponseOutput::json(400, &serde_json::json!({"error": "invalid_enroll_body"}));
    };
    let (Ok(client_pk), Ok(share_bytes)) = (
        decode_hex32(&req.client_ed25519_pk_hex),
        decode_hex32(&req.remote_share_hex),
    ) else {
        return HttpResponseOutput::json(400, &serde_json::json!({"error": "invalid_hex32"}));
    };
    let remote_share = Secret32::new(share_bytes);
    let Ok((enc_share, storage_nonce)) =
        encrypt_share_at_rest(storage_key, &req.client_id, req.share_epoch, &remote_share)
    else {
        return HttpResponseOutput::json(500, &serde_json::json!({"error": "encrypt_failed"}));
    };
    let key = req.client_id.to_string();
    state.clients.insert(
        key.clone(),
        BeaconClientRecord {
            client_id: req.client_id,
            beacon_id: beacon_id.to_string(),
            client_group: req.client_group,
            client_ed25519_pk: client_pk,
            allowed_asns: req.allowed_asns,
            allowed_cidrs: req.allowed_cidrs,
            deadman_state: DeadManState::ArmedOk,
            client_status: BeaconClientStatus::Active,
            strike_count: 0,
            lockout_threshold: 5,
            lockout_cooldown_secs: None,
            locked_out_at_monotonic_ms: None,
            duress_opt_in: req.duress_opt_in,
            duress_action: DuressAction::RevokeAutoSlot,
            token_epoch: 0,
        },
    );
    state.remote_shares.insert(
        key,
        RemoteBeaconShare {
            client_id: req.client_id,
            beacon_id: beacon_id.to_string(),
            share_index: req.share_index,
            threshold_m: req.threshold_m,
            total_n: req.total_n,
            share_epoch: req.share_epoch,
            encrypted_share: enc_share,
            storage_nonce,
        },
    );
    let ev = AuditEvent::new_at(
        AuditComponent::OffsiteBeacon,
        Some(req.client_id),
        AuditOutcome::Allow,
        ReasonCode::Ok.as_u16(),
        mono_ms,
        dt_from_unix_ms(now_ms),
    );
    push_audit(state, beacon_sk, new_audits, ev);
    HttpResponseOutput::json(
        200,
        &serde_json::json!({
            "status": "enrolled",
            "client_id": req.client_id,
            "share_epoch": req.share_epoch,
        }),
    )
}

#[allow(clippy::too_many_arguments)]
fn handle_rotate(
    state: &mut BeaconCoreState,
    beacon_id: &str,
    beacon_sk: &SigningKey,
    storage_key: &Secret32,
    body: &[u8],
    now_ms: i64,
    mono_ms: u64,
    new_audits: &mut Vec<AuditEvent>,
) -> HttpResponseOutput {
    let Ok(req) = serde_json::from_slice::<BeaconRotateRequest>(body) else {
        return HttpResponseOutput::json(400, &serde_json::json!({"error": "invalid_rotate_body"}));
    };
    let key = req.client_id.to_string();
    let Some(existing) = state.remote_shares.get(&key).cloned() else {
        return HttpResponseOutput::json(404, &serde_json::json!({"error": "client_not_found"}));
    };
    let Ok(share_bytes) = decode_hex32(&req.new_remote_share_hex) else {
        return HttpResponseOutput::json(400, &serde_json::json!({"error": "invalid_hex32"}));
    };
    let remote_share = Secret32::new(share_bytes);
    let Ok((enc_share, storage_nonce)) = encrypt_share_at_rest(
        storage_key,
        &req.client_id,
        req.new_share_epoch,
        &remote_share,
    ) else {
        return HttpResponseOutput::json(500, &serde_json::json!({"error": "encrypt_failed"}));
    };
    state.remote_shares.insert(
        key,
        RemoteBeaconShare {
            client_id: req.client_id,
            beacon_id: beacon_id.to_string(),
            share_index: req.share_index,
            threshold_m: existing.threshold_m,
            total_n: existing.total_n,
            share_epoch: req.new_share_epoch,
            encrypted_share: enc_share,
            storage_nonce,
        },
    );
    let ev = AuditEvent::new_at(
        AuditComponent::OffsiteBeacon,
        Some(req.client_id),
        AuditOutcome::Allow,
        ReasonCode::Ok.as_u16(),
        mono_ms,
        dt_from_unix_ms(now_ms),
    );
    push_audit(state, beacon_sk, new_audits, ev);
    HttpResponseOutput::json(
        200,
        &serde_json::json!({
            "status": "rotated",
            "client_id": req.client_id,
            "share_epoch": req.new_share_epoch,
        }),
    )
}

fn handle_revoke(
    state: &mut BeaconCoreState,
    beacon_sk: &SigningKey,
    body: &[u8],
    now_ms: i64,
    mono_ms: u64,
    new_audits: &mut Vec<AuditEvent>,
) -> HttpResponseOutput {
    let Ok(req) = serde_json::from_slice::<BeaconRevokeRequest>(body) else {
        return HttpResponseOutput::json(400, &serde_json::json!({"error": "invalid_revoke_body"}));
    };
    let key = req.client_id.to_string();
    state.remote_shares.remove(&key);
    if let Some(rec) = state.clients.get_mut(&key) {
        rec.client_status = BeaconClientStatus::Revoked;
    }
    let ev = AuditEvent::new_at(
        AuditComponent::OffsiteBeacon,
        Some(req.client_id),
        AuditOutcome::DenyRevoked,
        ReasonCode::ClientRevoked.as_u16(),
        mono_ms,
        dt_from_unix_ms(now_ms),
    );
    push_audit(state, beacon_sk, new_audits, ev);
    HttpResponseOutput::json(
        200,
        &serde_json::json!({ "status": "revoked", "client_id": req.client_id }),
    )
}

fn handle_panic_arm(
    state: &mut BeaconCoreState,
    beacon_sk: &SigningKey,
    body: &[u8],
    now_ms: i64,
    mono_ms: u64,
    new_audits: &mut Vec<AuditEvent>,
) -> HttpResponseOutput {
    let Ok(req) = serde_json::from_slice::<BeaconPanicControlRequest>(body) else {
        return HttpResponseOutput::json(400, &serde_json::json!({"error": "invalid_panic_body"}));
    };
    let scope_key = req.scope.scope_key();
    let now_rfc = dt_from_unix_ms(now_ms).to_rfc3339();
    state.panic_states.insert(
        scope_key.clone(),
        PanicStateRecord {
            scope_key: scope_key.clone(),
            scope: req.scope.clone(),
            armed: true,
            reason: req.reason,
            armed_at_utc: now_rfc,
            cleared_at_utc: None,
            triggered_by: req.triggered_by,
        },
    );
    let mut affected = 0usize;
    for rec in state.clients.values_mut() {
        if !req
            .scope
            .matches_client(&rec.client_id, rec.client_group.as_deref())
        {
            continue;
        }
        affected += 1;
        if rec.client_status != BeaconClientStatus::Revoked {
            rec.deadman_state = if rec.duress_opt_in {
                DeadManState::PanicDuress
            } else {
                DeadManState::Lockdown
            };
        }
    }
    let mut ev = AuditEvent::new_at(
        AuditComponent::OffsiteBeacon,
        match req.scope {
            PanicScope::Client { client_id } => Some(client_id),
            _ => None,
        },
        AuditOutcome::PanicArmed,
        ReasonCode::AdminPanicActive.as_u16(),
        mono_ms,
        dt_from_unix_ms(now_ms),
    );
    ev.verdict = Some(PolicyVerdict::Duress);
    ev.trigger_source = Some(format!("admin_panic:{scope_key}"));
    push_audit(state, beacon_sk, new_audits, ev);
    HttpResponseOutput::json(
        200,
        &serde_json::json!({
            "status": "panic_armed",
            "scope_key": scope_key,
            "affected_clients": affected,
        }),
    )
}

fn handle_panic_clear(
    state: &mut BeaconCoreState,
    beacon_sk: &SigningKey,
    body: &[u8],
    now_ms: i64,
    mono_ms: u64,
    new_audits: &mut Vec<AuditEvent>,
) -> HttpResponseOutput {
    let Ok(req) = serde_json::from_slice::<BeaconPanicControlRequest>(body) else {
        return HttpResponseOutput::json(400, &serde_json::json!({"error": "invalid_panic_body"}));
    };
    let scope_key = req.scope.scope_key();
    let now_rfc = dt_from_unix_ms(now_ms).to_rfc3339();
    let existing = state.panic_states.get(&scope_key).cloned();
    state.panic_states.insert(
        scope_key.clone(),
        PanicStateRecord {
            scope_key: scope_key.clone(),
            scope: req.scope.clone(),
            armed: false,
            reason: req.reason,
            armed_at_utc: existing
                .map(|e| e.armed_at_utc)
                .unwrap_or_else(|| now_rfc.clone()),
            cleared_at_utc: Some(now_rfc),
            triggered_by: req.triggered_by,
        },
    );
    let mut suspended = 0usize;
    for rec in state.clients.values_mut() {
        if !req
            .scope
            .matches_client(&rec.client_id, rec.client_group.as_deref())
        {
            continue;
        }
        rec.deadman_state = DeadManState::ArmedOk;
        if rec.client_status == BeaconClientStatus::Active {
            rec.client_status = BeaconClientStatus::LockedOut;
            rec.locked_out_at_monotonic_ms = Some(now_ms.max(0) as u64);
            suspended += 1;
        }
    }
    let mut ev = AuditEvent::new_at(
        AuditComponent::OffsiteBeacon,
        match req.scope {
            PanicScope::Client { client_id } => Some(client_id),
            _ => None,
        },
        AuditOutcome::PanicCleared,
        ReasonCode::Ok.as_u16(),
        mono_ms,
        dt_from_unix_ms(now_ms),
    );
    ev.trigger_source = Some(format!("admin_panic_clear:{scope_key}"));
    push_audit(state, beacon_sk, new_audits, ev);
    HttpResponseOutput::json(
        200,
        &serde_json::json!({
            "status": "panic_cleared_clients_locked_out",
            "scope_key": scope_key,
            "affected_clients": suspended,
        }),
    )
}

fn handle_deadman_set(
    state: &mut BeaconCoreState,
    beacon_sk: &SigningKey,
    body: &[u8],
    now_ms: i64,
    mono_ms: u64,
    new_audits: &mut Vec<AuditEvent>,
) -> HttpResponseOutput {
    let Ok(req) = serde_json::from_slice::<BeaconDeadmanSetRequest>(body) else {
        return HttpResponseOutput::json(
            400,
            &serde_json::json!({"error": "invalid_deadman_body"}),
        );
    };
    let desired_lockdown = match req.state.trim().to_ascii_lowercase().as_str() {
        "lockdown" | "locked_down" => true,
        "armed_ok" | "active" => false,
        _ => return HttpResponseOutput::json(400, &serde_json::json!({"error": "invalid_state"})),
    };
    let scope_key = req.scope.scope_key();
    let mut affected = 0usize;
    for rec in state.clients.values_mut() {
        if !req
            .scope
            .matches_client(&rec.client_id, rec.client_group.as_deref())
            || rec.client_status == BeaconClientStatus::Revoked
        {
            continue;
        }
        affected += 1;
        rec.deadman_state = if desired_lockdown {
            if req.escalate_to_duress && rec.duress_opt_in {
                DeadManState::PanicDuress
            } else {
                DeadManState::Lockdown
            }
        } else {
            DeadManState::ArmedOk
        };
    }
    let mut ev = AuditEvent::new_at(
        AuditComponent::OffsiteBeacon,
        None,
        if desired_lockdown {
            AuditOutcome::DenyDeadmanLockdown
        } else {
            AuditOutcome::WatchdogReset
        },
        if desired_lockdown {
            ReasonCode::DeadmanLockdown.as_u16()
        } else {
            ReasonCode::Ok.as_u16()
        },
        mono_ms,
        dt_from_unix_ms(now_ms),
    );
    ev.trigger_source = Some(format!(
        "watchdog_deadman:{}:{}:{}",
        req.triggered_by, scope_key, req.reason
    ));
    push_audit(state, beacon_sk, new_audits, ev);
    HttpResponseOutput::json(
        200,
        &serde_json::json!({
            "status": "deadman_updated",
            "state": if desired_lockdown { "lockdown" } else { "armed_ok" },
            "scope_key": scope_key,
            "affected_clients": affected,
        }),
    )
}

fn handle_reauthorize(
    state: &mut BeaconCoreState,
    beacon_sk: &SigningKey,
    body: &[u8],
    now_ms: i64,
    mono_ms: u64,
    new_audits: &mut Vec<AuditEvent>,
) -> HttpResponseOutput {
    let Ok(req) = serde_json::from_slice::<BeaconReauthorizeRequest>(body) else {
        return HttpResponseOutput::json(400, &serde_json::json!({"error": "invalid_body"}));
    };
    let key = req.client_id.to_string();
    let Some(rec) = state.clients.get_mut(&key) else {
        return HttpResponseOutput::json(404, &serde_json::json!({"error": "client_not_found"}));
    };
    rec.client_status = BeaconClientStatus::Active;
    rec.deadman_state = DeadManState::ArmedOk;
    rec.strike_count = 0;
    rec.locked_out_at_monotonic_ms = None;
    let status = rec.client_status;
    let mut ev = AuditEvent::new_at(
        AuditComponent::OffsiteBeacon,
        Some(req.client_id),
        AuditOutcome::ClientReauthorized,
        ReasonCode::Ok.as_u16(),
        mono_ms,
        dt_from_unix_ms(now_ms),
    );
    ev.trigger_source = Some(format!("admin_reauthorize:{}", req.triggered_by));
    push_audit(state, beacon_sk, new_audits, ev);
    HttpResponseOutput::json(
        200,
        &serde_json::json!({
            "status": "reauthorized",
            "client_id": req.client_id,
            "client_status": status,
        }),
    )
}

fn handle_duress_policy(
    state: &mut BeaconCoreState,
    beacon_sk: &SigningKey,
    body: &[u8],
    now_ms: i64,
    mono_ms: u64,
    new_audits: &mut Vec<AuditEvent>,
) -> HttpResponseOutput {
    let Ok(req) = serde_json::from_slice::<BeaconDuressPolicyRequest>(body) else {
        return HttpResponseOutput::json(400, &serde_json::json!({"error": "invalid_body"}));
    };
    let key = req.client_id.to_string();
    let Some(rec) = state.clients.get_mut(&key) else {
        return HttpResponseOutput::json(404, &serde_json::json!({"error": "client_not_found"}));
    };
    match req.duress_mode {
        DuressMode::FailClosedOnly => {
            rec.duress_opt_in = false;
        }
        DuressMode::WipeAutounlockSlot => {
            if !req.breakglass_confirmed {
                return HttpResponseOutput::json(
                    400,
                    &serde_json::json!({"error": "breakglass_confirmation_required"}),
                );
            }
            rec.duress_opt_in = true;
            rec.duress_action = DuressAction::RevokeAutoSlot;
        }
        DuressMode::WipeAllSlots => {
            let expected = format!("WIPE ALL SLOTS {}", req.client_id);
            if !req.breakglass_confirmed
                || req.double_confirmation_phrase.as_deref() != Some(expected.as_str())
            {
                return HttpResponseOutput::json(
                    400,
                    &serde_json::json!({"error": "double_confirmation_required"}),
                );
            }
            rec.duress_opt_in = true;
            rec.duress_action = DuressAction::WipeAllKeyslots;
        }
    }
    if req.client_group.is_some() {
        rec.client_group = req.client_group;
    }
    let ev = AuditEvent::new_at(
        AuditComponent::OffsiteBeacon,
        Some(req.client_id),
        AuditOutcome::DuressPolicyChanged,
        ReasonCode::Ok.as_u16(),
        mono_ms,
        dt_from_unix_ms(now_ms),
    );
    push_audit(state, beacon_sk, new_audits, ev);
    HttpResponseOutput::json(
        200,
        &serde_json::json!({
            "status": "duress_policy_updated",
            "client_id": req.client_id,
            "duress_mode": req.duress_mode,
        }),
    )
}

fn render_beacon_metrics(state: &BeaconCoreState, start_time_unix_secs: u64) -> String {
    let mut w = PromWriter::new();
    w.write_common_service_info(SERVICE_NAME, SERVICE_VERSION, start_time_unix_secs);

    w.family(
        "lanlock_beacon_share_requests_total",
        "Total off-site beacon share-release requests handled, by outcome.",
        "counter",
    );
    for (i, label) in SHARE_OUTCOME_LABELS.iter().enumerate() {
        w.sample_u64(
            "lanlock_beacon_share_requests_total",
            &[("outcome", label)],
            state.metrics.share_requests[i],
        );
    }

    let global_panic = state
        .panic_states
        .values()
        .any(|p| p.armed && matches!(p.scope, PanicScope::Global));
    let group_panic = state.panic_states.values().any(|p| {
        p.armed
            && matches!(
                p.scope,
                PanicScope::Group { .. } | PanicScope::Client { .. }
            )
    });
    w.family(
        "lanlock_beacon_panic_active",
        "Whether panic mode is currently active on the off-site beacon (1 = active, 0 = inactive).",
        "gauge",
    );
    w.sample_u64(
        "lanlock_beacon_panic_active",
        &[("scope", "global")],
        u64::from(global_panic),
    );
    w.sample_u64(
        "lanlock_beacon_panic_active",
        &[("scope", "client_group")],
        u64::from(group_panic),
    );

    let deadman_active = state.clients.values().any(|c| {
        matches!(
            c.deadman_state,
            DeadManState::Lockdown | DeadManState::PanicDuress
        )
    });
    w.family(
        "lanlock_beacon_deadman_lockdown_active",
        "Whether any dead-man switch lockdown is currently active on the off-site beacon (1 = active, 0 = inactive).",
        "gauge",
    );
    w.sample_u64(
        "lanlock_beacon_deadman_lockdown_active",
        &[],
        u64::from(deadman_active),
    );

    w.family(
        "lanlock_beacon_duress_directives_total",
        "Total signed duress directives emitted by the off-site beacon, by action.",
        "counter",
    );
    for (i, label) in DURESS_ACTION_LABELS.iter().enumerate() {
        w.sample_u64(
            "lanlock_beacon_duress_directives_total",
            &[("action", label)],
            state.metrics.duress_directives[i],
        );
    }

    w.family(
        "lanlock_beacon_admin_auth_failures_total",
        "Total rejected authentication attempts across off-site beacon admin and metrics surfaces.",
        "counter",
    );
    w.sample_u64(
        "lanlock_beacon_admin_auth_failures_total",
        &[("surface", "admin_api")],
        state.metrics.admin_auth_failures[0],
    );
    w.sample_u64(
        "lanlock_beacon_admin_auth_failures_total",
        &[("surface", "metrics")],
        state.metrics.admin_auth_failures[1],
    );

    w.finish()
}
