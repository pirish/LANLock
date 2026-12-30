//! Pure-Rust, `wasm32`-ready Cloudflare Workers Verification Watchdog engine (`FR-064`–`FR-070`).
//!
//! Implements 100% wire-protocol compatibility with `lanlock-watchdog` check-ins and remote admin,
//! durable alarm-driven silence countdowns, exponential-backoff HTTPS actuator retries
//! (`DnsCloudflare`, `DnsWebhook`, `HttpsBeacon`, `HttpsWebhook`, all 4 alert formats),
//! explicit `DnsRfc2136` rejection (`FR-067`), and mandatory-Bearer Prometheus `/metrics`.

use std::{collections::BTreeMap, net::IpAddr};

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::SigningKey;
use ipnet::IpNet;
use lanlock_core::{
    audit::{AuditComponent, AuditEvent, AuditOutcome},
    metrics::{verify_metrics_bearer_token, ProbeResponse, PromWriter, PROMETHEUS_CONTENT_TYPE},
};
use lanlock_proto::{
    canary::{sign_canary_record, CANARY_STATE_LOCKDOWN, CANARY_STATE_OK},
    crypto::{ed25519_sign, ed25519_verify, generate_nonce, verifying_key_from_bytes, Secret32},
    error::ReasonCode,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::state::{
    decrypt_worker_secret, dt_from_unix_ms, encrypt_worker_secret, extract_bearer, get_header,
    seal_audit_event, verify_secret_token, DispatchKind, HttpResponseOutput, OutboundHttpRequest,
    OutboundHttpResult, OutboundMeta, PersistedWatchdogChallenge, WatchdogCoreState,
    WatchdogDispatchInput, WorkerAlertFormat, WorkerAlertWebhook, WorkerDeadManTarget,
    WorkerDeliveryStatus, WorkerDispatchOutput, WorkerMaintenanceRecord, WorkerMonitoredServer,
    WorkerTargetDelivery, WorkerTargetKind, WorkerWatchdogState,
};

const SERVICE_NAME: &str = "lanlock-watchdog";
const SERVICE_VERSION: &str = env!("CARGO_PKG_VERSION");
const CHECKIN_REQ_DOMAIN: &str = "lanlock-watchdog-checkin-v1";
const CHECKIN_RESP_DOMAIN: &str = "lanlock-watchdog-resp-v1";
const CHALLENGE_TTL_MS: i64 = 30_000;
const RATE_LIMIT_WINDOW_MS: i64 = 60_000;
const RATE_LIMIT_MAX_REQ: usize = 240;
const MIN_PRODUCTION_SILENCE_SECS: u64 = 300;
const MIN_PRODUCTION_MAINTENANCE_SECS: u64 = 60;
const MAX_MAINTENANCE_SECS: u64 = 7 * 24 * 3600;

const CHECKIN_OUTCOME_LABELS: [&str; 7] = [
    "accepted",
    "rejected_auth",
    "rejected_replay",
    "rejected_source",
    "rejected_while_tripped",
    "rate_limited",
    "error",
];
const TARGET_KIND_LABELS: [&str; 3] = ["dns_txt", "https_beacon", "https_webhook"];

#[derive(Deserialize)]
struct ChallengeReq {
    server_id: String,
}

#[derive(Deserialize)]
struct VerifyReq {
    server_id: String,
    challenge_id: Uuid,
    server_nonce_hex: String,
    reason: String,
    #[serde(default)]
    client_id: Option<Uuid>,
    server_sig_hex: String,
}

#[derive(Deserialize)]
struct UpsertServerReq {
    server_id: String,
    server_ed25519_pk_hex: String,
    silence_timeout_secs: u64,
    #[serde(default = "default_warn_pct")]
    warning_threshold_pct: u8,
    #[serde(default)]
    allowed_cidrs: Vec<IpNet>,
    #[serde(default)]
    allowed_asns: Vec<u32>,
    #[serde(default)]
    escalate_to_duress: bool,
}

fn default_warn_pct() -> u8 {
    75
}

#[derive(Deserialize)]
struct UpsertTargetReq {
    #[serde(default)]
    target_id: Option<Uuid>,
    server_id: String,
    name: String,
    kind: WorkerTargetKind,
    secret: String,
    #[serde(default = "default_true")]
    enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
struct UpsertAlertReq {
    #[serde(default)]
    alert_id: Option<Uuid>,
    name: String,
    format: WorkerAlertFormat,
    endpoint_url: String,
    #[serde(default)]
    secret: Option<String>,
    #[serde(default = "default_true")]
    enabled: bool,
}

#[derive(Deserialize)]
struct MaintenanceStartReq {
    server_id: String,
    duration_secs: u64,
    reason: String,
    #[serde(default = "default_actor")]
    activated_by: String,
}

#[derive(Deserialize)]
struct MaintenanceCancelReq {
    server_id: String,
    #[serde(default = "default_actor")]
    actor: String,
}

#[derive(Deserialize)]
struct ResetReq {
    server_id: String,
    reason: String,
    #[serde(default = "default_actor")]
    actor: String,
}

fn default_actor() -> String {
    "remote-admin".to_string()
}

#[derive(Serialize)]
struct RedactedTargetSummary {
    target_id: Uuid,
    server_id: String,
    name: String,
    kind: WorkerTargetKind,
    enabled: bool,
}

#[derive(Serialize)]
struct RedactedAlertSummary {
    alert_id: Uuid,
    name: String,
    format: WorkerAlertFormat,
    endpoint_url: String,
    has_secret: bool,
    enabled: bool,
}

fn decode_hex32(s: &str) -> Result<[u8; 32], &'static str> {
    let raw = hex::decode(s.trim()).map_err(|_| "invalid hex")?;
    raw.try_into().map_err(|_| "expected 32-byte hex")
}

fn parse_secrets(input: &WatchdogDispatchInput) -> Result<(SigningKey, Secret32), String> {
    let sk_bytes = decode_hex32(&input.secrets.watchdog_key_hex)
        .map_err(|_| "LANLOCK_WATCHDOG_KEY_HEX must be a valid 64-hex 32-byte Ed25519 key")?;
    let vk_bytes = decode_hex32(&input.secrets.storage_key_hex)
        .map_err(|_| "LANLOCK_WATCHDOG_STORAGE_KEY_HEX must be a valid 64-hex 32-byte key")?;
    if input.secrets.admin_token.trim().is_empty() {
        return Err("LANLOCK_WATCHDOG_ADMIN_TOKEN must be set and non-empty".to_string());
    }
    Ok((SigningKey::from_bytes(&sk_bytes), Secret32::new(vk_bytes)))
}

fn check_rate_limit(state: &mut WatchdogCoreState, key: &str, now_ms: i64) -> bool {
    let entry = state.rate_limits.entry(key.to_string()).or_default();
    entry.retain(|&ts| now_ms.saturating_sub(ts) < RATE_LIMIT_WINDOW_MS);
    if entry.len() >= RATE_LIMIT_MAX_REQ {
        return false;
    }
    entry.push(now_ms);
    true
}

fn push_audit(
    state: &mut WatchdogCoreState,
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

fn require_admin(
    state: &mut WatchdogCoreState,
    expected: &str,
    headers: &BTreeMap<String, String>,
    sk: &SigningKey,
    now_ms: i64,
    mono_ms: u64,
    new_audits: &mut Vec<AuditEvent>,
) -> bool {
    if verify_secret_token(expected, extract_bearer(headers)) {
        return true;
    }
    state.metrics.admin_auth_failures[0] = state.metrics.admin_auth_failures[0].saturating_add(1);
    let mut ev = AuditEvent::new_at(
        AuditComponent::Watchdog,
        None,
        AuditOutcome::UnauthorizedAdminAccess,
        ReasonCode::AuthFailed.as_u16(),
        mono_ms,
        dt_from_unix_ms(now_ms),
    );
    ev.trigger_source = Some("watchdog_worker_admin_unauthorized".to_string());
    push_audit(state, sk, new_audits, ev);
    false
}

/// Compute the earliest next Durable Object alarm timestamp across all servers & pending retries (`FR-066`).
pub fn compute_next_alarm_ms(state: &WatchdogCoreState, now_ms: i64) -> Option<i64> {
    let mut earliest: Option<i64> = None;
    let mut consider = |ts: i64| {
        let clamped = ts.max(now_ms + 250);
        earliest = Some(match earliest {
            Some(cur) => cur.min(clamped),
            None => clamped,
        });
    };

    for srv in state.servers.values() {
        match srv.state {
            WorkerWatchdogState::Armed => {
                let warn_ms = srv.warning_at_ms();
                if !srv.warning_emitted_for_cycle && warn_ms > now_ms && warn_ms < srv.deadline_ms {
                    consider(warn_ms);
                } else {
                    consider(srv.deadline_ms);
                }
            }
            WorkerWatchdogState::Warning => {
                consider(srv.deadline_ms);
            }
            WorkerWatchdogState::Maintenance => {
                if let Some(ref m) = srv.maintenance {
                    consider(m.expires_at_ms);
                }
            }
            WorkerWatchdogState::Tripped => {}
        }
    }

    for d in state.deliveries.values() {
        if d.status != WorkerDeliveryStatus::Synced {
            consider(d.next_retry_at_ms);
        }
    }

    earliest
}

#[allow(clippy::too_many_arguments)]
fn build_target_outbound_request(
    watchdog_id: &str,
    watchdog_sk: &SigningKey,
    storage_key: &Secret32,
    server: &WorkerMonitoredServer,
    target: &WorkerDeadManTarget,
    desired_state: &str,
    desired_epoch: u64,
    now_ms: i64,
) -> Result<OutboundHttpRequest, String> {
    let secret_bytes = decrypt_worker_secret(
        storage_key,
        &target.target_id,
        &target.encrypted_secret,
        &target.secret_nonce,
    )?;
    let secret_str = String::from_utf8_lossy(secret_bytes.as_slice())
        .trim()
        .to_string();
    let is_locked = desired_state == "locked_down";
    let canary_state_code = if is_locked {
        CANARY_STATE_LOCKDOWN
    } else {
        CANARY_STATE_OK
    };
    let state_upper = if is_locked { "LOCKED_DOWN" } else { "ACTIVE" };
    let watchdog_pk_hex = hex::encode(watchdog_sk.verifying_key().to_bytes());
    let mut headers = BTreeMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());

    let meta_base = |verify_url: Option<String>| OutboundMeta::TargetUpdate {
        target_id: target.target_id,
        server_id: server.server_id.clone(),
        target_kind_class: target.kind.class_label().to_string(),
        desired_state: desired_state.to_string(),
        desired_epoch,
        verify_url,
    };

    match &target.kind {
        WorkerTargetKind::DnsCloudflare {
            api_base_url,
            zone_id,
            record_id,
            record_name,
            canary_id,
            ttl,
        } => {
            let txt = sign_canary_record(watchdog_sk, canary_id, canary_state_code, desired_epoch)
                .map_err(|e| format!("failed signing canary TXT: {e}"))?;
            let url = format!(
                "{}/zones/{zone_id}/dns_records/{record_id}",
                api_base_url.trim_end_matches('/')
            );
            headers.insert("authorization".to_string(), format!("Bearer {secret_str}"));
            let body = serde_json::json!({
                "type": "TXT",
                "name": record_name,
                "content": txt,
                "ttl": ttl,
            });
            Ok(OutboundHttpRequest {
                correlation_id: format!("target:{}:{desired_epoch}", target.target_id),
                method: "PUT".to_string(),
                url: url.clone(),
                headers,
                body_b64: B64.encode(serde_json::to_vec(&body).unwrap_or_default()),
                meta: meta_base(Some(url)),
            })
        }
        WorkerTargetKind::DnsWebhook {
            endpoint_url,
            record_name,
            canary_id,
            verify_url,
        } => {
            let txt = sign_canary_record(watchdog_sk, canary_id, canary_state_code, desired_epoch)
                .map_err(|e| format!("failed signing canary TXT: {e}"))?;
            if !secret_str.is_empty() {
                headers.insert("authorization".to_string(), format!("Bearer {secret_str}"));
            }
            let body = serde_json::json!({
                "record_name": record_name,
                "canary_id": canary_id,
                "epoch": desired_epoch,
                "state": state_upper,
                "txt_value": txt,
                "watchdog_pk_hex": watchdog_pk_hex,
                "watchdog_id": watchdog_id,
                "server_id": server.server_id,
            });
            Ok(OutboundHttpRequest {
                correlation_id: format!("target:{}:{desired_epoch}", target.target_id),
                method: "PUT".to_string(),
                url: endpoint_url.clone(),
                headers,
                body_b64: B64.encode(serde_json::to_vec(&body).unwrap_or_default()),
                meta: meta_base(verify_url.clone()),
            })
        }
        WorkerTargetKind::HttpsBeacon {
            admin_base_url,
            scope,
            allow_duress_escalation,
        } => {
            let base = admin_base_url.trim_end_matches('/');
            let url = format!("{base}/v1/admin/deadman/set");
            headers.insert("authorization".to_string(), format!("Bearer {secret_str}"));
            let escalate = is_locked && server.escalate_to_duress && *allow_duress_escalation;
            let body = serde_json::json!({
                "state": if is_locked { "lockdown" } else { "armed_ok" },
                "scope": scope,
                "reason": if is_locked { "watchdog_silence_timeout" } else { "watchdog_admin_reset" },
                "triggered_by": format!("watchdog:{watchdog_id}"),
                "escalate_to_duress": escalate,
            });
            Ok(OutboundHttpRequest {
                correlation_id: format!("target:{}:{desired_epoch}", target.target_id),
                method: "POST".to_string(),
                url,
                headers,
                body_b64: B64.encode(serde_json::to_vec(&body).unwrap_or_default()),
                meta: meta_base(Some(format!("{base}/v1/admin/deadman/status"))),
            })
        }
        WorkerTargetKind::HttpsWebhook {
            endpoint_url,
            verify_url,
        } => {
            if !secret_str.is_empty() {
                headers.insert("authorization".to_string(), format!("Bearer {secret_str}"));
            }
            let body = serde_json::json!({
                "watchdog_id": watchdog_id,
                "server_id": server.server_id,
                "state": desired_state,
                "canary_epoch": desired_epoch,
                "timestamp_utc": dt_from_unix_ms(now_ms).to_rfc3339(),
            });
            Ok(OutboundHttpRequest {
                correlation_id: format!("target:{}:{desired_epoch}", target.target_id),
                method: "POST".to_string(),
                url: endpoint_url.clone(),
                headers,
                body_b64: B64.encode(serde_json::to_vec(&body).unwrap_or_default()),
                meta: meta_base(verify_url.clone()),
            })
        }
        WorkerTargetKind::DnsRfc2136 { .. } => Err(
            "DnsRfc2136 is unsupported on Cloudflare Workers (raw UDP/TCP port 53 unavailable)"
                .to_string(),
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_alert_outbound_requests(
    state: &WatchdogCoreState,
    storage_key: &Secret32,
    alert_kind: &str,
    server_id: &str,
    wd_state: WorkerWatchdogState,
    remaining_secs: u64,
    message: &str,
    now_ms: i64,
) -> Vec<OutboundHttpRequest> {
    let now_rfc = dt_from_unix_ms(now_ms).to_rfc3339();
    let mut out = Vec::new();
    for wh in state.alerts.values().filter(|a| a.enabled) {
        let mut headers = BTreeMap::new();
        let (ct, body_bytes) = match wh.format {
            WorkerAlertFormat::GenericJson => {
                let v = serde_json::json!({
                    "event": alert_kind,
                    "server_id": server_id,
                    "state": wd_state.as_str(),
                    "remaining_secs": remaining_secs,
                    "message": message,
                    "timestamp_utc": now_rfc,
                });
                (
                    "application/json",
                    serde_json::to_vec(&v).unwrap_or_default(),
                )
            }
            WorkerAlertFormat::Ntfy => {
                let prio = if alert_kind == "deadman_tripped" || alert_kind == "delivery_failure" {
                    "urgent"
                } else if alert_kind == "pre_trip_warning" {
                    "high"
                } else {
                    "default"
                };
                headers.insert(
                    "title".to_string(),
                    format!("LAN Lock Watchdog: {alert_kind}"),
                );
                headers.insert("priority".to_string(), prio.to_string());
                (
                    "text/plain",
                    format!(
                        "[{alert_kind}] server={server_id} state={} remaining={remaining_secs}s — {message}",
                        wd_state.display_upper()
                    )
                    .into_bytes(),
                )
            }
            WorkerAlertFormat::Gotify => {
                let prio: u8 =
                    if alert_kind == "deadman_tripped" || alert_kind == "delivery_failure" {
                        9
                    } else if alert_kind == "pre_trip_warning" {
                        7
                    } else {
                        5
                    };
                let v = serde_json::json!({
                    "title": format!("LAN Lock Watchdog: {alert_kind}"),
                    "message": format!("server={server_id} state={} remaining={remaining_secs}s — {message}", wd_state.display_upper()),
                    "priority": prio,
                });
                (
                    "application/json",
                    serde_json::to_vec(&v).unwrap_or_default(),
                )
            }
            WorkerAlertFormat::SlackDiscord => {
                let text = format!(
                    "[LAN Lock Watchdog: {alert_kind}] server=`{server_id}` state=`{}` remaining=`{remaining_secs}s` — {message}",
                    wd_state.display_upper()
                );
                let v = serde_json::json!({ "text": text, "content": text });
                (
                    "application/json",
                    serde_json::to_vec(&v).unwrap_or_default(),
                )
            }
        };
        headers.insert("content-type".to_string(), ct.to_string());

        if let (Some(ref enc), Some(ref nonce)) = (&wh.encrypted_secret, &wh.secret_nonce) {
            if let Ok(sec) = decrypt_worker_secret(storage_key, &wh.alert_id, enc, nonce) {
                let tok = String::from_utf8_lossy(sec.as_slice()).trim().to_string();
                if !tok.is_empty() {
                    headers.insert("authorization".to_string(), format!("Bearer {tok}"));
                }
            }
        }

        out.push(OutboundHttpRequest {
            correlation_id: format!("alert:{}:{alert_kind}:{now_ms}", wh.alert_id),
            method: "POST".to_string(),
            url: wh.endpoint_url.clone(),
            headers,
            body_b64: B64.encode(body_bytes),
            meta: OutboundMeta::AlertWebhook {
                alert_id: wh.alert_id,
                alert_kind: alert_kind.to_string(),
            },
        });
    }
    out
}

fn queue_deliveries_and_build_requests(
    state: &mut WatchdogCoreState,
    watchdog_id: &str,
    watchdog_sk: &SigningKey,
    storage_key: &Secret32,
    server: &WorkerMonitoredServer,
    desired_state: &str,
    now_ms: i64,
) -> Vec<OutboundHttpRequest> {
    let now_rfc = dt_from_unix_ms(now_ms).to_rfc3339();
    let targets: Vec<WorkerDeadManTarget> = state
        .targets
        .values()
        .filter(|t| t.server_id == server.server_id && t.enabled)
        .cloned()
        .collect();
    let mut outbound = Vec::new();
    for t in targets {
        state.deliveries.insert(
            t.target_id.to_string(),
            WorkerTargetDelivery {
                target_id: t.target_id,
                server_id: server.server_id.clone(),
                desired_state: desired_state.to_string(),
                desired_epoch: server.canary_epoch,
                status: WorkerDeliveryStatus::PendingRetry,
                attempt_count: 0,
                verified_readback: false,
                next_retry_at_ms: now_ms,
                last_error: None,
                updated_at_utc: now_rfc.clone(),
            },
        );
        if let Ok(req) = build_target_outbound_request(
            watchdog_id,
            watchdog_sk,
            storage_key,
            server,
            &t,
            desired_state,
            server.canary_epoch,
            now_ms,
        ) {
            outbound.push(req);
        }
    }
    outbound
}

/// Dispatch one Cloudflare Workers Verification Watchdog HTTP, alarm, or delivery-result event.
pub fn dispatch_watchdog(input: WatchdogDispatchInput) -> WorkerDispatchOutput {
    let mut out = WorkerDispatchOutput::default();
    let now_ms = input.now_unix_ms;
    let uptime_secs = now_ms.saturating_sub(input.started_at_unix_ms).max(0) as u64 / 1000;
    let mono_ms = now_ms.saturating_sub(input.started_at_unix_ms).max(0) as u64;

    if matches!(input.kind, DispatchKind::Http) {
        if let Some(ref req) = input.http {
            if req.method == "GET" && req.path == "/livez" {
                let probe = ProbeResponse::alive(SERVICE_NAME, SERVICE_VERSION, uptime_secs);
                out.http_response = Some(HttpResponseOutput::json(
                    200,
                    &serde_json::to_value(probe).unwrap_or_default(),
                ));
                return out;
            }
        }
    }

    let (watchdog_sk, storage_key) = match parse_secrets(&input) {
        Ok(pair) => pair,
        Err(reason) => {
            if let Some(ref req) = input.http {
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
                    return out;
                }
            }
            out.http_response = Some(HttpResponseOutput::json(
                503,
                &serde_json::json!({"error": "misconfigured_secrets", "detail": reason}),
            ));
            return out;
        }
    };

    let mut state: WatchdogCoreState = if input.state_json.trim().is_empty() {
        WatchdogCoreState::default()
    } else {
        match serde_json::from_str(&input.state_json) {
            Ok(s) => s,
            Err(_) => {
                if let Some(ref req) = input.http {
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
                        return out;
                    }
                }
                out.http_response = Some(HttpResponseOutput::json(
                    500,
                    &serde_json::json!({"error": "corrupt_durable_state"}),
                ));
                return out;
            }
        }
    };

    let mut new_audits = Vec::new();
    let mut outbound = Vec::new();

    match input.kind {
        DispatchKind::Alarm => {
            handle_alarm_tick(
                &mut state,
                &input.secrets.watchdog_id,
                &watchdog_sk,
                &storage_key,
                now_ms,
                mono_ms,
                &mut new_audits,
                &mut outbound,
            );
            out.state_json = serde_json::to_string(&state).ok();
            out.new_audits = new_audits;
            out.outbound_requests = outbound;
            out.next_alarm_unix_ms = compute_next_alarm_ms(&state, now_ms);
            return out;
        }
        DispatchKind::DeliveryResults => {
            handle_delivery_results(
                &mut state,
                &storage_key,
                input.secrets.test_mode,
                &input.delivery_results,
                now_ms,
                &mut outbound,
            );
            out.state_json = serde_json::to_string(&state).ok();
            out.outbound_requests = outbound;
            out.next_alarm_unix_ms = compute_next_alarm_ms(&state, now_ms);
            return out;
        }
        DispatchKind::Http => {}
    }

    let Some(req) = input.http else {
        out.http_response = Some(HttpResponseOutput::json(
            400,
            &serde_json::json!({"error": "missing_http_request"}),
        ));
        return out;
    };

    if req.method == "GET" && req.path == "/readyz" {
        let probe = ProbeResponse::ready(SERVICE_NAME, SERVICE_VERSION, uptime_secs);
        out.http_response = Some(HttpResponseOutput::json(
            200,
            &serde_json::to_value(probe).unwrap_or_default(),
        ));
        return out;
    }

    // Opt-in Prometheus /metrics with mandatory Bearer auth (`FR-069`, `I1`)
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
        let payload = render_watchdog_metrics(
            &state,
            now_ms,
            (input.started_at_unix_ms.max(0) as u64) / 1000,
        );
        out.http_response = Some(HttpResponseOutput::text(
            200,
            PROMETHEUS_CONTENT_TYPE,
            &payload,
        ));
        return out;
    }

    let body_bytes = B64.decode(req.body_b64.trim()).unwrap_or_default();
    let mut mutated = false;

    let resp = match (req.method.as_str(), req.path.as_str()) {
        ("POST", "/v1/watchdog/challenge") => {
            mutated = true;
            let rl_key = format!("wd:chal:{}", req.client_ip);
            if !check_rate_limit(&mut state, &rl_key, now_ms) {
                state.metrics.checkins[5] += 1;
                HttpResponseOutput::json(429, &serde_json::json!({"error": "rate_limited"}))
            } else if let Ok(creq) = serde_json::from_slice::<ChallengeReq>(&body_bytes) {
                if !state.servers.contains_key(&creq.server_id) {
                    HttpResponseOutput::json(404, &serde_json::json!({"error": "unknown_server"}))
                } else {
                    state.challenges.retain(|c| c.expires_at_ms > now_ms);
                    let challenge_id = lanlock_core::new_uuid_v4();
                    let nonce_hex = hex::encode(generate_nonce());
                    state.challenges.push(PersistedWatchdogChallenge {
                        challenge_id,
                        server_id: creq.server_id,
                        watchdog_nonce_hex: nonce_hex.clone(),
                        expires_at_ms: now_ms.saturating_add(CHALLENGE_TTL_MS),
                    });
                    HttpResponseOutput::json(
                        200,
                        &serde_json::json!({
                            "challenge_id": challenge_id,
                            "watchdog_nonce_hex": nonce_hex,
                            "expires_in_secs": CHALLENGE_TTL_MS / 1000,
                        }),
                    )
                }
            } else {
                HttpResponseOutput::json(400, &serde_json::json!({"error": "invalid_request"}))
            }
        }
        ("POST", "/v1/watchdog/verify") => {
            mutated = true;
            handle_verify_checkin(
                &mut state,
                &watchdog_sk,
                &req.client_ip,
                req.client_asn,
                &body_bytes,
                now_ms,
                mono_ms,
                &mut new_audits,
            )
        }
        ("GET", "/v1/admin/status") => {
            if !require_admin(
                &mut state,
                &input.secrets.admin_token,
                &req.headers,
                &watchdog_sk,
                now_ms,
                mono_ms,
                &mut new_audits,
            ) {
                mutated = true;
                HttpResponseOutput::json(401, &serde_json::json!({"error": "unauthorized"}))
            } else {
                let servers: Vec<WorkerMonitoredServer> = state
                    .servers
                    .values()
                    .cloned()
                    .map(|mut s| {
                        s.remaining_secs_checkpoint = remaining_secs_for(&s, now_ms);
                        s
                    })
                    .collect();
                let deliveries: Vec<WorkerTargetDelivery> =
                    state.deliveries.values().cloned().collect();
                HttpResponseOutput::json(
                    200,
                    &serde_json::json!({
                        "watchdog_id": input.secrets.watchdog_id,
                        "watchdog_ed25519_pk_hex": hex::encode(watchdog_sk.verifying_key().to_bytes()),
                        "servers": servers,
                        "deliveries": deliveries,
                    }),
                )
            }
        }
        ("GET", "/v1/admin/servers") => {
            if !require_admin(
                &mut state,
                &input.secrets.admin_token,
                &req.headers,
                &watchdog_sk,
                now_ms,
                mono_ms,
                &mut new_audits,
            ) {
                mutated = true;
                HttpResponseOutput::json(401, &serde_json::json!({"error": "unauthorized"}))
            } else {
                let servers: Vec<&WorkerMonitoredServer> = state.servers.values().collect();
                HttpResponseOutput::json(200, &serde_json::json!({ "servers": servers }))
            }
        }
        ("POST", "/v1/admin/servers") => {
            mutated = true;
            if !require_admin(
                &mut state,
                &input.secrets.admin_token,
                &req.headers,
                &watchdog_sk,
                now_ms,
                mono_ms,
                &mut new_audits,
            ) {
                HttpResponseOutput::json(401, &serde_json::json!({"error": "unauthorized"}))
            } else if let Ok(sreq) = serde_json::from_slice::<UpsertServerReq>(&body_bytes) {
                let min_timeout = if input.secrets.test_mode {
                    2
                } else {
                    MIN_PRODUCTION_SILENCE_SECS
                };
                if sreq.silence_timeout_secs < min_timeout {
                    HttpResponseOutput::json(
                        400,
                        &serde_json::json!({"error": format!("silence_timeout_secs must be >= {min_timeout}")}),
                    )
                } else if let Ok(pk) = decode_hex32(&sreq.server_ed25519_pk_hex) {
                    let now_rfc = dt_from_unix_ms(now_ms).to_rfc3339();
                    let deadline_ms = now_ms
                        .saturating_add((sreq.silence_timeout_secs as i64).saturating_mul(1000));
                    let rec = WorkerMonitoredServer {
                        server_id: sreq.server_id.clone(),
                        server_ed25519_pk: pk,
                        silence_timeout_secs: sreq.silence_timeout_secs,
                        warning_threshold_pct: sreq.warning_threshold_pct.clamp(1, 99),
                        allowed_cidrs: sreq.allowed_cidrs,
                        allowed_asns: sreq.allowed_asns,
                        state: WorkerWatchdogState::Armed,
                        deadline_ms,
                        remaining_secs_checkpoint: sreq.silence_timeout_secs,
                        last_checkin_ms: None,
                        last_checkin_utc: None,
                        last_checkpoint_utc: now_rfc,
                        last_source_ip: None,
                        warning_emitted_for_cycle: false,
                        canary_epoch: 1,
                        escalate_to_duress: sreq.escalate_to_duress,
                        tripped_at_utc: None,
                        tripped_reason: None,
                        maintenance: None,
                    };
                    state.servers.insert(sreq.server_id, rec.clone());
                    HttpResponseOutput::json(200, &serde_json::to_value(rec).unwrap_or_default())
                } else {
                    HttpResponseOutput::json(
                        400,
                        &serde_json::json!({"error": "invalid_server_ed25519_pk_hex"}),
                    )
                }
            } else {
                HttpResponseOutput::json(400, &serde_json::json!({"error": "invalid_server_body"}))
            }
        }
        ("DELETE", p) if p.starts_with("/v1/admin/servers/") => {
            mutated = true;
            if !require_admin(
                &mut state,
                &input.secrets.admin_token,
                &req.headers,
                &watchdog_sk,
                now_ms,
                mono_ms,
                &mut new_audits,
            ) {
                HttpResponseOutput::json(401, &serde_json::json!({"error": "unauthorized"}))
            } else {
                let sid = p.trim_start_matches("/v1/admin/servers/");
                if state.servers.remove(sid).is_some() {
                    state.targets.retain(|_, t| t.server_id != sid);
                    state.deliveries.retain(|_, d| d.server_id != sid);
                    HttpResponseOutput::json(
                        200,
                        &serde_json::json!({"status": "deleted", "server_id": sid}),
                    )
                } else {
                    HttpResponseOutput::json(404, &serde_json::json!({"error": "server_not_found"}))
                }
            }
        }
        ("GET", "/v1/admin/targets") => {
            if !require_admin(
                &mut state,
                &input.secrets.admin_token,
                &req.headers,
                &watchdog_sk,
                now_ms,
                mono_ms,
                &mut new_audits,
            ) {
                mutated = true;
                HttpResponseOutput::json(401, &serde_json::json!({"error": "unauthorized"}))
            } else {
                let items: Vec<RedactedTargetSummary> = state
                    .targets
                    .values()
                    .map(|t| RedactedTargetSummary {
                        target_id: t.target_id,
                        server_id: t.server_id.clone(),
                        name: t.name.clone(),
                        kind: t.kind.clone(),
                        enabled: t.enabled,
                    })
                    .collect();
                HttpResponseOutput::json(200, &serde_json::json!({ "targets": items }))
            }
        }
        ("POST", "/v1/admin/targets") => {
            mutated = true;
            if !require_admin(
                &mut state,
                &input.secrets.admin_token,
                &req.headers,
                &watchdog_sk,
                now_ms,
                mono_ms,
                &mut new_audits,
            ) {
                HttpResponseOutput::json(401, &serde_json::json!({"error": "unauthorized"}))
            } else if let Ok(treq) = serde_json::from_slice::<UpsertTargetReq>(&body_bytes) {
                // FR-067 / SC-031: Explicitly reject raw UDP/TCP port 53 DnsRfc2136 on Cloudflare Workers!
                if matches!(treq.kind, WorkerTargetKind::DnsRfc2136 { .. }) {
                    HttpResponseOutput::json(
                        400,
                        &serde_json::json!({
                            "error": "unsupported_target_kind",
                            "message": "DnsRfc2136 requires raw UDP/TCP port 53 sockets which are unavailable on Cloudflare Workers; use DnsCloudflare (HTTPS API) or DnsWebhook instead."
                        }),
                    )
                } else if !state.servers.contains_key(&treq.server_id) {
                    HttpResponseOutput::json(
                        404,
                        &serde_json::json!({"error": "unknown_server_id"}),
                    )
                } else {
                    let target_id = treq.target_id.unwrap_or_else(lanlock_core::new_uuid_v4);
                    match encrypt_worker_secret(&storage_key, &target_id, treq.secret.as_bytes()) {
                        Ok((enc, nonce)) => {
                            let summary = RedactedTargetSummary {
                                target_id,
                                server_id: treq.server_id.clone(),
                                name: treq.name.clone(),
                                kind: treq.kind.clone(),
                                enabled: treq.enabled,
                            };
                            state.targets.insert(
                                target_id.to_string(),
                                WorkerDeadManTarget {
                                    target_id,
                                    server_id: treq.server_id,
                                    name: treq.name,
                                    kind: treq.kind,
                                    encrypted_secret: enc,
                                    secret_nonce: nonce,
                                    enabled: treq.enabled,
                                },
                            );
                            HttpResponseOutput::json(
                                200,
                                &serde_json::to_value(summary).unwrap_or_default(),
                            )
                        }
                        Err(e) => HttpResponseOutput::json(500, &serde_json::json!({"error": e})),
                    }
                }
            } else {
                HttpResponseOutput::json(400, &serde_json::json!({"error": "invalid_target_body"}))
            }
        }
        ("DELETE", p) if p.starts_with("/v1/admin/targets/") => {
            mutated = true;
            if !require_admin(
                &mut state,
                &input.secrets.admin_token,
                &req.headers,
                &watchdog_sk,
                now_ms,
                mono_ms,
                &mut new_audits,
            ) {
                HttpResponseOutput::json(401, &serde_json::json!({"error": "unauthorized"}))
            } else {
                let tid = p.trim_start_matches("/v1/admin/targets/");
                if state.targets.remove(tid).is_some() {
                    state.deliveries.remove(tid);
                    HttpResponseOutput::json(
                        200,
                        &serde_json::json!({"status": "deleted", "target_id": tid}),
                    )
                } else {
                    HttpResponseOutput::json(404, &serde_json::json!({"error": "target_not_found"}))
                }
            }
        }
        ("GET", "/v1/admin/alerts") => {
            if !require_admin(
                &mut state,
                &input.secrets.admin_token,
                &req.headers,
                &watchdog_sk,
                now_ms,
                mono_ms,
                &mut new_audits,
            ) {
                mutated = true;
                HttpResponseOutput::json(401, &serde_json::json!({"error": "unauthorized"}))
            } else {
                let items: Vec<RedactedAlertSummary> = state
                    .alerts
                    .values()
                    .map(|a| RedactedAlertSummary {
                        alert_id: a.alert_id,
                        name: a.name.clone(),
                        format: a.format,
                        endpoint_url: a.endpoint_url.clone(),
                        has_secret: a.encrypted_secret.is_some(),
                        enabled: a.enabled,
                    })
                    .collect();
                HttpResponseOutput::json(200, &serde_json::json!({ "alerts": items }))
            }
        }
        ("POST", "/v1/admin/alerts") => {
            mutated = true;
            if !require_admin(
                &mut state,
                &input.secrets.admin_token,
                &req.headers,
                &watchdog_sk,
                now_ms,
                mono_ms,
                &mut new_audits,
            ) {
                HttpResponseOutput::json(401, &serde_json::json!({"error": "unauthorized"}))
            } else if let Ok(areq) = serde_json::from_slice::<UpsertAlertReq>(&body_bytes) {
                let alert_id = areq.alert_id.unwrap_or_else(lanlock_core::new_uuid_v4);
                let (enc, nonce) = match areq.secret.as_deref().filter(|s| !s.trim().is_empty()) {
                    Some(sec) => {
                        match encrypt_worker_secret(&storage_key, &alert_id, sec.as_bytes()) {
                            Ok((c, n)) => (Some(c), Some(n)),
                            Err(e) => {
                                out.http_response = Some(HttpResponseOutput::json(
                                    500,
                                    &serde_json::json!({"error": e}),
                                ));
                                return out;
                            }
                        }
                    }
                    None => (None, None),
                };
                let summary = RedactedAlertSummary {
                    alert_id,
                    name: areq.name.clone(),
                    format: areq.format,
                    endpoint_url: areq.endpoint_url.clone(),
                    has_secret: enc.is_some(),
                    enabled: areq.enabled,
                };
                state.alerts.insert(
                    alert_id.to_string(),
                    WorkerAlertWebhook {
                        alert_id,
                        name: areq.name,
                        format: areq.format,
                        endpoint_url: areq.endpoint_url,
                        encrypted_secret: enc,
                        secret_nonce: nonce,
                        enabled: areq.enabled,
                    },
                );
                HttpResponseOutput::json(200, &serde_json::to_value(summary).unwrap_or_default())
            } else {
                HttpResponseOutput::json(400, &serde_json::json!({"error": "invalid_alert_body"}))
            }
        }
        ("DELETE", p) if p.starts_with("/v1/admin/alerts/") => {
            mutated = true;
            if !require_admin(
                &mut state,
                &input.secrets.admin_token,
                &req.headers,
                &watchdog_sk,
                now_ms,
                mono_ms,
                &mut new_audits,
            ) {
                HttpResponseOutput::json(401, &serde_json::json!({"error": "unauthorized"}))
            } else {
                let aid = p.trim_start_matches("/v1/admin/alerts/");
                if state.alerts.remove(aid).is_some() {
                    HttpResponseOutput::json(
                        200,
                        &serde_json::json!({"status": "deleted", "alert_id": aid}),
                    )
                } else {
                    HttpResponseOutput::json(404, &serde_json::json!({"error": "alert_not_found"}))
                }
            }
        }
        ("POST", "/v1/admin/maintenance/start") => {
            mutated = true;
            if !require_admin(
                &mut state,
                &input.secrets.admin_token,
                &req.headers,
                &watchdog_sk,
                now_ms,
                mono_ms,
                &mut new_audits,
            ) {
                HttpResponseOutput::json(401, &serde_json::json!({"error": "unauthorized"}))
            } else if let Ok(mreq) = serde_json::from_slice::<MaintenanceStartReq>(&body_bytes) {
                let min_s = if input.secrets.test_mode {
                    1
                } else {
                    MIN_PRODUCTION_MAINTENANCE_SECS
                };
                if mreq.duration_secs < min_s || mreq.duration_secs > MAX_MAINTENANCE_SECS {
                    HttpResponseOutput::json(
                        400,
                        &serde_json::json!({"error": "invalid_maintenance_duration"}),
                    )
                } else if let Some(srv) = state.servers.get_mut(&mreq.server_id) {
                    if srv.state == WorkerWatchdogState::Tripped {
                        HttpResponseOutput::json(
                            409,
                            &serde_json::json!({"error": "cannot_enter_maintenance_while_tripped"}),
                        )
                    } else {
                        let exp_ms =
                            now_ms.saturating_add((mreq.duration_secs as i64).saturating_mul(1000));
                        srv.state = WorkerWatchdogState::Maintenance;
                        srv.maintenance = Some(WorkerMaintenanceRecord {
                            started_at_utc: dt_from_unix_ms(now_ms).to_rfc3339(),
                            expires_at_utc: dt_from_unix_ms(exp_ms).to_rfc3339(),
                            duration_secs: mreq.duration_secs,
                            expires_at_ms: exp_ms,
                            reason: mreq.reason.clone(),
                            activated_by: mreq.activated_by.clone(),
                        });
                        srv.last_checkpoint_utc = dt_from_unix_ms(now_ms).to_rfc3339();
                        let snap = srv.clone();
                        let mut ev = AuditEvent::new_at(
                            AuditComponent::Watchdog,
                            None,
                            AuditOutcome::WatchdogMaintenanceChanged,
                            ReasonCode::Ok.as_u16(),
                            mono_ms,
                            dt_from_unix_ms(now_ms),
                        );
                        ev.trigger_source = Some(format!(
                            "maintenance_started:{}:{}:{}s",
                            mreq.server_id, mreq.activated_by, mreq.duration_secs
                        ));
                        push_audit(&mut state, &watchdog_sk, &mut new_audits, ev);
                        HttpResponseOutput::json(
                            200,
                            &serde_json::to_value(snap).unwrap_or_default(),
                        )
                    }
                } else {
                    HttpResponseOutput::json(404, &serde_json::json!({"error": "server_not_found"}))
                }
            } else {
                HttpResponseOutput::json(400, &serde_json::json!({"error": "invalid_body"}))
            }
        }
        ("POST", "/v1/admin/maintenance/cancel") => {
            mutated = true;
            if !require_admin(
                &mut state,
                &input.secrets.admin_token,
                &req.headers,
                &watchdog_sk,
                now_ms,
                mono_ms,
                &mut new_audits,
            ) {
                HttpResponseOutput::json(401, &serde_json::json!({"error": "unauthorized"}))
            } else if let Ok(creq) = serde_json::from_slice::<MaintenanceCancelReq>(&body_bytes) {
                if let Some(srv) = state.servers.get_mut(&creq.server_id) {
                    if srv.state != WorkerWatchdogState::Maintenance {
                        HttpResponseOutput::json(
                            409,
                            &serde_json::json!({"error": "server_not_in_maintenance"}),
                        )
                    } else {
                        srv.state = WorkerWatchdogState::Armed;
                        srv.maintenance = None;
                        srv.deadline_ms = now_ms
                            .saturating_add((srv.silence_timeout_secs as i64).saturating_mul(1000));
                        srv.remaining_secs_checkpoint = srv.silence_timeout_secs;
                        srv.warning_emitted_for_cycle = false;
                        srv.last_checkpoint_utc = dt_from_unix_ms(now_ms).to_rfc3339();
                        let snap = srv.clone();
                        let mut ev = AuditEvent::new_at(
                            AuditComponent::Watchdog,
                            None,
                            AuditOutcome::WatchdogMaintenanceChanged,
                            ReasonCode::Ok.as_u16(),
                            mono_ms,
                            dt_from_unix_ms(now_ms),
                        );
                        ev.trigger_source = Some(format!(
                            "maintenance_cancelled:{}:{}",
                            creq.server_id, creq.actor
                        ));
                        push_audit(&mut state, &watchdog_sk, &mut new_audits, ev);
                        HttpResponseOutput::json(
                            200,
                            &serde_json::to_value(snap).unwrap_or_default(),
                        )
                    }
                } else {
                    HttpResponseOutput::json(404, &serde_json::json!({"error": "server_not_found"}))
                }
            } else {
                HttpResponseOutput::json(400, &serde_json::json!({"error": "invalid_body"}))
            }
        }
        ("POST", "/v1/admin/reset") => {
            mutated = true;
            if !require_admin(
                &mut state,
                &input.secrets.admin_token,
                &req.headers,
                &watchdog_sk,
                now_ms,
                mono_ms,
                &mut new_audits,
            ) {
                HttpResponseOutput::json(401, &serde_json::json!({"error": "unauthorized"}))
            } else if let Ok(rreq) = serde_json::from_slice::<ResetReq>(&body_bytes) {
                if let Some(mut srv) = state.servers.get(&rreq.server_id).cloned() {
                    srv.state = WorkerWatchdogState::Armed;
                    srv.maintenance = None;
                    srv.canary_epoch = srv.canary_epoch.saturating_add(1);
                    srv.deadline_ms = now_ms
                        .saturating_add((srv.silence_timeout_secs as i64).saturating_mul(1000));
                    srv.remaining_secs_checkpoint = srv.silence_timeout_secs;
                    srv.warning_emitted_for_cycle = false;
                    srv.tripped_at_utc = None;
                    srv.tripped_reason = None;
                    srv.last_checkpoint_utc = dt_from_unix_ms(now_ms).to_rfc3339();
                    state.servers.insert(rreq.server_id.clone(), srv.clone());

                    let mut ev = AuditEvent::new_at(
                        AuditComponent::Watchdog,
                        None,
                        AuditOutcome::WatchdogReset,
                        ReasonCode::Ok.as_u16(),
                        mono_ms,
                        dt_from_unix_ms(now_ms),
                    );
                    ev.trigger_source = Some(format!(
                        "admin_reset:{}:{}:epoch={}:{}",
                        rreq.server_id, rreq.actor, srv.canary_epoch, rreq.reason
                    ));
                    push_audit(&mut state, &watchdog_sk, &mut new_audits, ev);

                    // U2: Immediately emit outbound ACTIVE target updates on HTTP reset dispatch!
                    outbound.extend(queue_deliveries_and_build_requests(
                        &mut state,
                        &input.secrets.watchdog_id,
                        &watchdog_sk,
                        &storage_key,
                        &srv,
                        "active",
                        now_ms,
                    ));
                    outbound.extend(build_alert_outbound_requests(
                        &state,
                        &storage_key,
                        "admin_reset",
                        &srv.server_id,
                        WorkerWatchdogState::Armed,
                        srv.silence_timeout_secs,
                        &format!(
                            "Admin '{}' reset & re-armed Watchdog: {}",
                            rreq.actor, rreq.reason
                        ),
                        now_ms,
                    ));
                    HttpResponseOutput::json(200, &serde_json::to_value(srv).unwrap_or_default())
                } else {
                    HttpResponseOutput::json(404, &serde_json::json!({"error": "server_not_found"}))
                }
            } else {
                HttpResponseOutput::json(400, &serde_json::json!({"error": "invalid_body"}))
            }
        }
        ("GET", "/v1/admin/audit/export") => {
            if !require_admin(
                &mut state,
                &input.secrets.admin_token,
                &req.headers,
                &watchdog_sk,
                now_ms,
                mono_ms,
                &mut new_audits,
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
                        "watchdog_ed25519_pk_hex": hex::encode(watchdog_sk.verifying_key().to_bytes()),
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
        out.next_alarm_unix_ms = compute_next_alarm_ms(&state, now_ms);
    }
    out.new_audits = new_audits;
    out.outbound_requests = outbound;
    out.http_response = Some(resp);
    out
}

#[allow(clippy::too_many_arguments)]
fn handle_verify_checkin(
    state: &mut WatchdogCoreState,
    watchdog_sk: &SigningKey,
    src_ip_str: &str,
    observed_asn: u32,
    body: &[u8],
    now_ms: i64,
    mono_ms: u64,
    new_audits: &mut Vec<AuditEvent>,
) -> HttpResponseOutput {
    let Ok(req) = serde_json::from_slice::<VerifyReq>(body) else {
        state.metrics.checkins[6] += 1;
        return HttpResponseOutput::json(400, &serde_json::json!({"error": "invalid_verify_body"}));
    };

    state.challenges.retain(|c| c.expires_at_ms > now_ms);
    let Some(pos) = state
        .challenges
        .iter()
        .position(|c| c.challenge_id == req.challenge_id)
    else {
        state.metrics.checkins[2] += 1;
        let mut ev = AuditEvent::new_at(
            AuditComponent::Watchdog,
            req.client_id,
            AuditOutcome::WatchdogCheckInRejected,
            ReasonCode::NonceExpiredOrReplayed.as_u16(),
            mono_ms,
            dt_from_unix_ms(now_ms),
        );
        ev.trigger_source = Some(format!("replay_or_expired_challenge:{}", req.server_id));
        push_audit(state, watchdog_sk, new_audits, ev);
        return HttpResponseOutput::json(401, &serde_json::json!({"error": "replay_or_expired"}));
    };
    let pending = state.challenges.remove(pos);

    if pending.server_id != req.server_id {
        state.metrics.checkins[1] += 1;
        return HttpResponseOutput::json(401, &serde_json::json!({"error": "server_mismatch"}));
    }

    let Some(mut srv) = state.servers.get(&req.server_id).cloned() else {
        state.metrics.checkins[1] += 1;
        return HttpResponseOutput::json(404, &serde_json::json!({"error": "unknown_server"}));
    };

    let Ok(server_pk) = verifying_key_from_bytes(&srv.server_ed25519_pk) else {
        state.metrics.checkins[1] += 1;
        return HttpResponseOutput::json(401, &serde_json::json!({"error": "invalid_server_pk"}));
    };
    let sig_ok = hex::decode(req.server_sig_hex.trim())
        .ok()
        .and_then(|v| <[u8; 64]>::try_from(v).ok())
        .is_some_and(|sig| {
            let msg = format!(
                "{CHECKIN_REQ_DOMAIN}:{}:{}:{}:{}:{}",
                req.server_id,
                req.challenge_id,
                pending.watchdog_nonce_hex,
                req.server_nonce_hex,
                req.reason
            );
            ed25519_verify(&server_pk, msg.as_bytes(), &sig).is_ok()
        });
    if !sig_ok {
        state.metrics.checkins[1] += 1;
        let mut ev = AuditEvent::new_at(
            AuditComponent::Watchdog,
            req.client_id,
            AuditOutcome::WatchdogCheckInRejected,
            ReasonCode::AuthFailed.as_u16(),
            mono_ms,
            dt_from_unix_ms(now_ms),
        );
        ev.trigger_source = Some(format!("bad_server_sig:{}:ip={src_ip_str}", req.server_id));
        push_audit(state, watchdog_sk, new_audits, ev);
        return HttpResponseOutput::json(401, &serde_json::json!({"error": "bad_signature"}));
    }

    // Optional edge-derived CIDR & ASN allowlists (`FR-064`)
    let src_ip: IpAddr = src_ip_str
        .parse()
        .unwrap_or_else(|_| IpAddr::from([127, 0, 0, 1]));
    if !srv.allowed_cidrs.is_empty() && !srv.allowed_cidrs.iter().any(|c| c.contains(&src_ip)) {
        state.metrics.checkins[3] += 1;
        let mut ev = AuditEvent::new_at(
            AuditComponent::Watchdog,
            req.client_id,
            AuditOutcome::WatchdogCheckInRejected,
            ReasonCode::PolicySignalMismatch.as_u16(),
            mono_ms,
            dt_from_unix_ms(now_ms),
        );
        ev.trigger_source = Some(format!("unauthorized_cidr:{}:{src_ip}", req.server_id));
        push_audit(state, watchdog_sk, new_audits, ev);
        return HttpResponseOutput::json(403, &serde_json::json!({"error": "unauthorized_cidr"}));
    }
    if !srv.allowed_asns.is_empty() && !srv.allowed_asns.contains(&observed_asn) {
        state.metrics.checkins[3] += 1;
        let mut ev = AuditEvent::new_at(
            AuditComponent::Watchdog,
            req.client_id,
            AuditOutcome::WatchdogCheckInRejected,
            ReasonCode::PolicySignalMismatch.as_u16(),
            mono_ms,
            dt_from_unix_ms(now_ms),
        );
        ev.trigger_source = Some(format!(
            "unauthorized_asn:{}:ip={src_ip}:asn={observed_asn}",
            req.server_id
        ));
        push_audit(state, watchdog_sk, new_audits, ev);
        return HttpResponseOutput::json(403, &serde_json::json!({"error": "unauthorized_asn"}));
    }

    let now_rfc = dt_from_unix_ms(now_ms).to_rfc3339();
    let (verdict_str, remaining_secs) = match srv.state {
        WorkerWatchdogState::Armed | WorkerWatchdogState::Warning => {
            srv.state = WorkerWatchdogState::Armed;
            srv.deadline_ms =
                now_ms.saturating_add((srv.silence_timeout_secs as i64).saturating_mul(1000));
            srv.remaining_secs_checkpoint = srv.silence_timeout_secs;
            srv.warning_emitted_for_cycle = false;
            srv.last_checkin_ms = Some(now_ms);
            srv.last_checkin_utc = Some(now_rfc.clone());
            srv.last_checkpoint_utc = now_rfc.clone();
            srv.last_source_ip = Some(src_ip_str.to_string());
            state.servers.insert(srv.server_id.clone(), srv.clone());
            state.metrics.checkins[0] += 1;
            let mut ev = AuditEvent::new_at(
                AuditComponent::Watchdog,
                req.client_id,
                AuditOutcome::WatchdogCheckInOk,
                ReasonCode::Ok.as_u16(),
                mono_ms,
                dt_from_unix_ms(now_ms),
            );
            ev.trigger_source = Some(format!(
                "checkin:{}:{}:ip={src_ip_str}",
                srv.server_id, req.reason
            ));
            push_audit(state, watchdog_sk, new_audits, ev);
            ("armed_ok", srv.silence_timeout_secs)
        }
        WorkerWatchdogState::Maintenance => {
            srv.last_checkin_ms = Some(now_ms);
            srv.last_checkin_utc = Some(now_rfc.clone());
            srv.last_source_ip = Some(src_ip_str.to_string());
            let rem = srv
                .maintenance
                .as_ref()
                .map(|m| m.expires_at_ms.saturating_sub(now_ms).max(0) as u64 / 1000)
                .unwrap_or(0);
            state.servers.insert(srv.server_id.clone(), srv.clone());
            state.metrics.checkins[0] += 1;
            ("maintenance", rem)
        }
        WorkerWatchdogState::Tripped => {
            // Latched TRIPPED: NEVER un-trip on automated server query (`FR-064`, `SC-029`)
            state.metrics.checkins[4] += 1;
            let mut ev = AuditEvent::new_at(
                AuditComponent::Watchdog,
                req.client_id,
                AuditOutcome::DenyDeadmanLockdown,
                ReasonCode::DeadmanLockdown.as_u16(),
                mono_ms,
                dt_from_unix_ms(now_ms),
            );
            ev.trigger_source = Some(format!(
                "late_checkin_while_tripped:{}:ip={src_ip_str}",
                srv.server_id
            ));
            push_audit(state, watchdog_sk, new_audits, ev);
            ("locked_down", 0)
        }
    };

    let resp_msg = format!(
        "{CHECKIN_RESP_DOMAIN}:{}:{}:{}:{verdict_str}:{}:{remaining_secs}:{}",
        srv.server_id,
        req.server_nonce_hex,
        pending.watchdog_nonce_hex,
        srv.state.as_str(),
        srv.canary_epoch
    );
    let wd_sig = hex::encode(ed25519_sign(watchdog_sk, resp_msg.as_bytes()));

    HttpResponseOutput::json(
        200,
        &serde_json::json!({
            "server_id": srv.server_id,
            "server_nonce_hex": req.server_nonce_hex,
            "watchdog_nonce_hex": pending.watchdog_nonce_hex,
            "verdict": verdict_str,
            "state": srv.state.as_str(),
            "remaining_secs": remaining_secs,
            "canary_epoch": srv.canary_epoch,
            "checked_at_utc": now_rfc,
            "watchdog_sig_hex": wd_sig,
        }),
    )
}

#[allow(clippy::too_many_arguments)]
fn handle_alarm_tick(
    state: &mut WatchdogCoreState,
    watchdog_id: &str,
    watchdog_sk: &SigningKey,
    storage_key: &Secret32,
    now_ms: i64,
    mono_ms: u64,
    new_audits: &mut Vec<AuditEvent>,
    outbound: &mut Vec<OutboundHttpRequest>,
) {
    let now_rfc = dt_from_unix_ms(now_ms).to_rfc3339();
    let server_ids: Vec<String> = state.servers.keys().cloned().collect();

    for sid in server_ids {
        let Some(mut srv) = state.servers.get(&sid).cloned() else {
            continue;
        };
        match srv.state {
            WorkerWatchdogState::Tripped => {}
            WorkerWatchdogState::Maintenance => {
                if let Some(ref m) = srv.maintenance {
                    if now_ms >= m.expires_at_ms {
                        srv.state = WorkerWatchdogState::Armed;
                        srv.maintenance = None;
                        srv.deadline_ms = now_ms
                            .saturating_add((srv.silence_timeout_secs as i64).saturating_mul(1000));
                        srv.remaining_secs_checkpoint = srv.silence_timeout_secs;
                        srv.warning_emitted_for_cycle = false;
                        srv.last_checkpoint_utc = now_rfc.clone();
                        state.servers.insert(sid.clone(), srv);
                        let mut ev = AuditEvent::new_at(
                            AuditComponent::Watchdog,
                            None,
                            AuditOutcome::WatchdogMaintenanceChanged,
                            ReasonCode::Ok.as_u16(),
                            mono_ms,
                            dt_from_unix_ms(now_ms),
                        );
                        ev.trigger_source = Some(format!("maintenance_expired_rearmed:{sid}"));
                        push_audit(state, watchdog_sk, new_audits, ev);
                    }
                }
            }
            WorkerWatchdogState::Armed | WorkerWatchdogState::Warning => {
                if now_ms >= srv.deadline_ms {
                    srv.state = WorkerWatchdogState::Tripped;
                    srv.remaining_secs_checkpoint = 0;
                    srv.canary_epoch = srv.canary_epoch.saturating_add(1);
                    srv.tripped_at_utc = Some(now_rfc.clone());
                    srv.tripped_reason = Some("silence_timeout_expired".to_string());
                    srv.last_checkpoint_utc = now_rfc.clone();
                    state.servers.insert(sid.clone(), srv.clone());

                    let mut ev = AuditEvent::new_at(
                        AuditComponent::Watchdog,
                        None,
                        AuditOutcome::WatchdogTripped,
                        ReasonCode::DeadmanLockdown.as_u16(),
                        mono_ms,
                        dt_from_unix_ms(now_ms),
                    );
                    ev.trigger_source =
                        Some(format!("silence_timeout:{sid}:epoch={}", srv.canary_epoch));
                    push_audit(state, watchdog_sk, new_audits, ev);

                    outbound.extend(queue_deliveries_and_build_requests(
                        state,
                        watchdog_id,
                        watchdog_sk,
                        storage_key,
                        &srv,
                        "locked_down",
                        now_ms,
                    ));
                    outbound.extend(build_alert_outbound_requests(
                        state,
                        storage_key,
                        "deadman_tripped",
                        &sid,
                        WorkerWatchdogState::Tripped,
                        0,
                        &format!(
                            "Silence timeout ({}s) expired; dead-man targets locked down (epoch {})",
                            srv.silence_timeout_secs, srv.canary_epoch
                        ),
                        now_ms,
                    ));
                } else if !srv.warning_emitted_for_cycle && now_ms >= srv.warning_at_ms() {
                    let rem_secs = remaining_secs_for(&srv, now_ms);
                    srv.state = WorkerWatchdogState::Warning;
                    srv.warning_emitted_for_cycle = true;
                    srv.remaining_secs_checkpoint = rem_secs;
                    srv.last_checkpoint_utc = now_rfc.clone();
                    state.servers.insert(sid.clone(), srv);

                    let mut ev = AuditEvent::new_at(
                        AuditComponent::Watchdog,
                        None,
                        AuditOutcome::WatchdogWarningSent,
                        ReasonCode::Ok.as_u16(),
                        mono_ms,
                        dt_from_unix_ms(now_ms),
                    );
                    ev.trigger_source =
                        Some(format!("pre_trip_warning:{sid}:remaining={rem_secs}s"));
                    push_audit(state, watchdog_sk, new_audits, ev);

                    outbound.extend(build_alert_outbound_requests(
                        state,
                        storage_key,
                        "pre_trip_warning",
                        &sid,
                        WorkerWatchdogState::Warning,
                        rem_secs,
                        &format!(
                            "No valid check-in received; dead-man switch trips in {rem_secs}s"
                        ),
                        now_ms,
                    ));
                }
            }
        }
    }

    // Re-dispatch any pending target retries whose backoff time has elapsed (`FR-066`)
    let due_deliveries: Vec<WorkerTargetDelivery> = state
        .deliveries
        .values()
        .filter(|d| d.status != WorkerDeliveryStatus::Synced && now_ms >= d.next_retry_at_ms)
        .cloned()
        .collect();
    for d in due_deliveries {
        let already_queued = outbound.iter().any(|r| {
            matches!(
                r.meta,
                OutboundMeta::TargetUpdate { target_id, .. } if target_id == d.target_id
            )
        });
        if already_queued {
            continue;
        }
        let Some(target) = state.targets.get(&d.target_id.to_string()).cloned() else {
            continue;
        };
        if !target.enabled {
            continue;
        }
        let Some(server) = state.servers.get(&d.server_id).cloned() else {
            continue;
        };
        if let Ok(req) = build_target_outbound_request(
            watchdog_id,
            watchdog_sk,
            storage_key,
            &server,
            &target,
            &d.desired_state,
            d.desired_epoch,
            now_ms,
        ) {
            outbound.push(req);
        }
    }
}

fn handle_delivery_results(
    state: &mut WatchdogCoreState,
    storage_key: &Secret32,
    test_mode: bool,
    results: &[OutboundHttpResult],
    now_ms: i64,
    outbound: &mut Vec<OutboundHttpRequest>,
) {
    let now_rfc = dt_from_unix_ms(now_ms).to_rfc3339();
    for res in results {
        match &res.meta {
            OutboundMeta::TargetUpdate {
                target_id,
                server_id,
                target_kind_class,
                ..
            } => {
                let kind_idx = match target_kind_class.as_str() {
                    "dns_txt" => 0,
                    "https_beacon" => 1,
                    _ => 2,
                };
                if res.ok {
                    state.metrics.target_delivery_attempts[kind_idx][0] += 1;
                } else {
                    state.metrics.target_delivery_attempts[kind_idx][1] += 1;
                }

                let mut emit_fail_alert = None;
                if let Some(d) = state.deliveries.get_mut(&target_id.to_string()) {
                    d.attempt_count = d.attempt_count.saturating_add(1);
                    d.updated_at_utc = now_rfc.clone();
                    if res.ok {
                        d.status = WorkerDeliveryStatus::Synced;
                        d.verified_readback = res.verified_readback;
                        d.last_error = None;
                        d.next_retry_at_ms = 0;
                    } else {
                        d.status = WorkerDeliveryStatus::PendingRetry;
                        d.verified_readback = false;
                        let err_msg = res
                            .error
                            .clone()
                            .unwrap_or_else(|| format!("HTTP {}", res.status));
                        d.last_error = Some(err_msg.clone());
                        let backoff_secs = if test_mode {
                            1u64
                        } else {
                            (2u64 << d.attempt_count.min(5)).min(60)
                        };
                        d.next_retry_at_ms =
                            now_ms.saturating_add((backoff_secs as i64).saturating_mul(1000));
                        if d.attempt_count == 1 || d.attempt_count % 3 == 0 {
                            emit_fail_alert = Some((d.attempt_count, err_msg));
                        }
                    }
                }
                if let Some((attempt, err_msg)) = emit_fail_alert {
                    let srv_state = state
                        .servers
                        .get(server_id)
                        .map(|s| s.state)
                        .unwrap_or(WorkerWatchdogState::Tripped);
                    let target_name = state
                        .targets
                        .get(&target_id.to_string())
                        .map(|t| t.name.clone())
                        .unwrap_or_else(|| target_id.to_string());
                    outbound.extend(build_alert_outbound_requests(
                        state,
                        storage_key,
                        "delivery_failure",
                        server_id,
                        srv_state,
                        0,
                        &format!(
                            "dead-man target '{target_name}' update failed (attempt {attempt}): {err_msg}"
                        ),
                        now_ms,
                    ));
                }
            }
            OutboundMeta::AlertWebhook { alert_kind, .. } => {
                let alert_idx = match alert_kind.as_str() {
                    "pre_trip_warning" => Some(0usize),
                    "delivery_failure" => Some(1usize),
                    _ => None,
                };
                if let Some(i) = alert_idx {
                    if res.ok {
                        state.metrics.alerts[i][0] += 1;
                    } else {
                        state.metrics.alerts[i][1] += 1;
                    }
                }
            }
        }
    }
}

fn remaining_secs_for(srv: &WorkerMonitoredServer, now_ms: i64) -> u64 {
    match srv.state {
        WorkerWatchdogState::Tripped => 0,
        WorkerWatchdogState::Maintenance => srv.remaining_secs_checkpoint,
        WorkerWatchdogState::Armed | WorkerWatchdogState::Warning => {
            srv.deadline_ms.saturating_sub(now_ms).max(0) as u64 / 1000
        }
    }
}

fn render_watchdog_metrics(
    state: &WatchdogCoreState,
    now_ms: i64,
    start_time_unix_secs: u64,
) -> String {
    let mut w = PromWriter::new();
    w.write_common_service_info(SERVICE_NAME, SERVICE_VERSION, start_time_unix_secs);

    w.family(
        "lanlock_watchdog_state",
        "Current Watchdog state machine status for each monitored LAN Lock server (one-hot gauge).",
        "gauge",
    );
    for srv in state.servers.values() {
        for (st_label, matches) in [
            ("armed", srv.state == WorkerWatchdogState::Armed),
            ("warning", srv.state == WorkerWatchdogState::Warning),
            ("maintenance", srv.state == WorkerWatchdogState::Maintenance),
            ("tripped", srv.state == WorkerWatchdogState::Tripped),
        ] {
            w.sample_u64(
                "lanlock_watchdog_state",
                &[("server_id", &srv.server_id), ("state", st_label)],
                u64::from(matches),
            );
        }
    }

    w.family(
        "lanlock_watchdog_silence_remaining_seconds",
        "Remaining silence countdown seconds before automatic dead-man trip for each monitored server.",
        "gauge",
    );
    for srv in state.servers.values() {
        w.sample_u64(
            "lanlock_watchdog_silence_remaining_seconds",
            &[("server_id", &srv.server_id)],
            remaining_secs_for(srv, now_ms),
        );
    }

    w.family(
        "lanlock_watchdog_last_checkin_age_seconds",
        "Elapsed seconds since the last verified check-in from each monitored server.",
        "gauge",
    );
    for srv in state.servers.values() {
        let age = srv
            .last_checkin_ms
            .map(|ts| now_ms.saturating_sub(ts).max(0) as u64 / 1000)
            .unwrap_or(0);
        w.sample_u64(
            "lanlock_watchdog_last_checkin_age_seconds",
            &[("server_id", &srv.server_id)],
            age,
        );
    }

    w.family(
        "lanlock_watchdog_maintenance_active",
        "Whether an authenticated maintenance snooze window is currently active (1 = active, 0 = inactive).",
        "gauge",
    );
    for srv in state.servers.values() {
        w.sample_u64(
            "lanlock_watchdog_maintenance_active",
            &[("server_id", &srv.server_id)],
            u64::from(srv.state == WorkerWatchdogState::Maintenance),
        );
    }

    w.family(
        "lanlock_watchdog_maintenance_remaining_seconds",
        "Remaining seconds in the active maintenance snooze window for each monitored server.",
        "gauge",
    );
    for srv in state.servers.values() {
        let rem = if srv.state == WorkerWatchdogState::Maintenance {
            srv.maintenance
                .as_ref()
                .map(|m| m.expires_at_ms.saturating_sub(now_ms).max(0) as u64 / 1000)
                .unwrap_or(0)
        } else {
            0
        };
        w.sample_u64(
            "lanlock_watchdog_maintenance_remaining_seconds",
            &[("server_id", &srv.server_id)],
            rem,
        );
    }

    w.family(
        "lanlock_watchdog_checkins_total",
        "Total LAN Lock server verification check-ins processed by the Watchdog, by outcome.",
        "counter",
    );
    for (i, label) in CHECKIN_OUTCOME_LABELS.iter().enumerate() {
        w.sample_u64(
            "lanlock_watchdog_checkins_total",
            &[("outcome", label)],
            state.metrics.checkins[i],
        );
    }

    w.family(
        "lanlock_watchdog_target_delivery_status",
        "Current delivery confirmation status for each configured dead-man switch target (one-hot gauge).",
        "gauge",
    );
    for t in state.targets.values() {
        let tid = t.target_id.to_string();
        let kind_label = t.kind.class_label();
        let (is_pending, is_confirmed, is_failed) = match state.deliveries.get(&tid) {
            Some(d) => match d.status {
                WorkerDeliveryStatus::Synced => (false, true, false),
                WorkerDeliveryStatus::PendingRetry => (true, false, d.last_error.is_some()),
                WorkerDeliveryStatus::Failed => (false, false, true),
            },
            None => (false, true, false),
        };
        for (st_label, active) in [
            ("pending", is_pending),
            ("confirmed", is_confirmed),
            ("failed", is_failed),
        ] {
            w.sample_u64(
                "lanlock_watchdog_target_delivery_status",
                &[
                    ("server_id", &t.server_id),
                    ("target_id", &tid),
                    ("kind", kind_label),
                    ("status", st_label),
                ],
                u64::from(active),
            );
        }
    }

    w.family(
        "lanlock_watchdog_target_delivery_attempts_total",
        "Total dead-man switch target update attempts by target channel class and result.",
        "counter",
    );
    for (i, label) in TARGET_KIND_LABELS.iter().enumerate() {
        w.sample_u64(
            "lanlock_watchdog_target_delivery_attempts_total",
            &[("kind", label), ("result", "success")],
            state.metrics.target_delivery_attempts[i][0],
        );
        w.sample_u64(
            "lanlock_watchdog_target_delivery_attempts_total",
            &[("kind", label), ("result", "error")],
            state.metrics.target_delivery_attempts[i][1],
        );
    }

    w.family(
        "lanlock_watchdog_target_pending_retries",
        "Number of pending retry attempts queued for each configured dead-man switch target (1 if retrying, 0 if synced).",
        "gauge",
    );
    for t in state.targets.values() {
        let tid = t.target_id.to_string();
        let pending = state
            .deliveries
            .get(&tid)
            .map(|d| u64::from(d.status != WorkerDeliveryStatus::Synced))
            .unwrap_or(0);
        w.sample_u64(
            "lanlock_watchdog_target_pending_retries",
            &[
                ("server_id", &t.server_id),
                ("target_id", &tid),
                ("kind", t.kind.class_label()),
            ],
            pending,
        );
    }

    w.family(
        "lanlock_watchdog_alerts_total",
        "Total pre-trip warning and delivery-failure alert webhook dispatches by result.",
        "counter",
    );
    for (i, kind_label) in [(0usize, "pre_trip_warning"), (1usize, "delivery_failure")] {
        w.sample_u64(
            "lanlock_watchdog_alerts_total",
            &[("kind", kind_label), ("result", "success")],
            state.metrics.alerts[i][0],
        );
        w.sample_u64(
            "lanlock_watchdog_alerts_total",
            &[("kind", kind_label), ("result", "error")],
            state.metrics.alerts[i][1],
        );
    }

    w.family(
        "lanlock_watchdog_admin_auth_failures_total",
        "Total rejected authentication attempts across Watchdog remote admin and metrics surfaces.",
        "counter",
    );
    w.sample_u64(
        "lanlock_watchdog_admin_auth_failures_total",
        &[("surface", "admin_api")],
        state.metrics.admin_auth_failures[0],
    );
    w.sample_u64(
        "lanlock_watchdog_admin_auth_failures_total",
        &[("surface", "metrics")],
        state.metrics.admin_auth_failures[1],
    );

    w.finish()
}
