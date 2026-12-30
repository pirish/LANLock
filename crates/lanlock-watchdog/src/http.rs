//! Axum HTTP/HTTPS endpoints for Watchdog verification check-ins and independent remote admin (`FR-036`, `FR-037`, `FR-041`).

use std::{net::SocketAddr, sync::Arc, time::Instant};

use axum::{
    body::Bytes,
    extract::{ConnectInfo, Path, State},
    http::{header, HeaderMap, StatusCode},
    routing::{delete, get, post},
    Json, Router,
};
use chrono::Utc;
use ipnet::IpNet;
use lanlock_core::audit::{AuditComponent, AuditEvent, AuditOutcome};
use lanlock_proto::{
    crypto::{generate_nonce, verifying_key_from_bytes},
    error::ReasonCode,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    engine::{activate_maintenance, cancel_maintenance, reset_and_rearm},
    metrics::{livez_handler, readyz_handler, WatchdogAuthSurface, WatchdogCheckinOutcome},
    model::{
        AlertWebhookFormat, AlertWebhookRecord, DeadManTargetKind, DeadManTargetRecord,
        MonitoredServerRecord, TargetDeliveryRecord, WatchdogState, WatchdogVerdict,
    },
    protocol::{
        sign_checkin_response, verify_checkin_request_sig, WatchdogChallengeRequest,
        WatchdogChallengeResponse, WatchdogVerifyRequest, WatchdogVerifyResponse,
    },
    store::encrypt_watchdog_secret,
    PendingWatchdogChallenge, WatchdogRuntimeState, DEFAULT_WATCHDOG_CHALLENGE_TTL,
};

fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
}

fn require_watchdog_admin(
    state: &WatchdogRuntimeState,
    headers: &HeaderMap,
) -> Result<(), StatusCode> {
    let Some(bearer) = extract_bearer(headers) else {
        state
            .metrics
            .record_admin_auth_failure(WatchdogAuthSurface::AdminApi);
        return Err(StatusCode::UNAUTHORIZED);
    };
    if state.verify_admin_token(bearer) {
        Ok(())
    } else {
        let mut ev = AuditEvent::new(
            AuditComponent::Watchdog,
            None,
            AuditOutcome::UnauthorizedAdminAccess,
            ReasonCode::AuthFailed.as_u16(),
            state.monotonic_ms(),
        );
        ev.trigger_source = Some("watchdog_remote_admin_unauthorized".to_string());
        state.record_audit(ev);
        state
            .metrics
            .record_admin_auth_failure(WatchdogAuthSurface::AdminApi);
        Err(StatusCode::UNAUTHORIZED)
    }
}

async fn challenge_handler(
    State(state): State<Arc<WatchdogRuntimeState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    body: Bytes,
) -> Result<Json<WatchdogChallengeResponse>, StatusCode> {
    let rl_key = format!("wd:chal:{}", peer.ip());
    if state.rate_limiter.check_and_record(&rl_key).is_err() {
        state
            .metrics
            .record_checkin(WatchdogCheckinOutcome::RateLimited);
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let req: WatchdogChallengeRequest =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    let exists = state
        .store
        .get_server(&req.server_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .is_some();
    if !exists {
        return Err(StatusCode::NOT_FOUND);
    }

    let challenge_id = Uuid::new_v4();
    let nonce_hex = hex::encode(generate_nonce());
    let mut cache_key = [0u8; 32];
    cache_key[..16].copy_from_slice(challenge_id.as_bytes());
    state.challenges.lock().unwrap().insert(
        cache_key,
        PendingWatchdogChallenge {
            server_id: req.server_id,
            watchdog_nonce_hex: nonce_hex.clone(),
        },
    );

    Ok(Json(WatchdogChallengeResponse {
        challenge_id,
        watchdog_nonce_hex: nonce_hex,
        expires_in_secs: DEFAULT_WATCHDOG_CHALLENGE_TTL.as_secs(),
    }))
}

async fn verify_handler(
    State(state): State<Arc<WatchdogRuntimeState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    body: Bytes,
) -> Result<Json<WatchdogVerifyResponse>, StatusCode> {
    let req: WatchdogVerifyRequest =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;

    let mut cache_key = [0u8; 32];
    cache_key[..16].copy_from_slice(req.challenge_id.as_bytes());
    // Atomic single-use challenge consumption (rejects replay immediately without resetting timer!)
    let Ok(pending) = state.challenges.lock().unwrap().consume(&cache_key) else {
        let mut ev = AuditEvent::new(
            AuditComponent::Watchdog,
            req.client_id,
            AuditOutcome::WatchdogCheckInRejected,
            ReasonCode::NonceExpiredOrReplayed.as_u16(),
            state.monotonic_ms(),
        );
        ev.trigger_source = Some(format!("replay_or_expired_challenge:{}", req.server_id));
        state.record_audit(ev);
        state
            .metrics
            .record_checkin(WatchdogCheckinOutcome::RejectedReplay);
        return Err(StatusCode::UNAUTHORIZED);
    };

    if pending.server_id != req.server_id {
        state
            .metrics
            .record_checkin(WatchdogCheckinOutcome::RejectedAuth);
        return Err(StatusCode::UNAUTHORIZED);
    }

    let mut srv = state
        .store
        .get_server(&req.server_id)
        .map_err(|_| {
            state.metrics.record_checkin(WatchdogCheckinOutcome::Error);
            StatusCode::INTERNAL_SERVER_ERROR
        })?
        .ok_or_else(|| {
            state
                .metrics
                .record_checkin(WatchdogCheckinOutcome::RejectedAuth);
            StatusCode::NOT_FOUND
        })?;

    let server_pk = verifying_key_from_bytes(&srv.server_ed25519_pk).map_err(|_| {
        state
            .metrics
            .record_checkin(WatchdogCheckinOutcome::RejectedAuth);
        StatusCode::UNAUTHORIZED
    })?;
    if verify_checkin_request_sig(&server_pk, &req, &pending.watchdog_nonce_hex).is_err() {
        let mut ev = AuditEvent::new(
            AuditComponent::Watchdog,
            req.client_id,
            AuditOutcome::WatchdogCheckInRejected,
            ReasonCode::AuthFailed.as_u16(),
            state.monotonic_ms(),
        );
        ev.trigger_source = Some(format!("bad_server_sig:{}:ip={}", req.server_id, peer.ip()));
        state.record_audit(ev);
        state
            .metrics
            .record_checkin(WatchdogCheckinOutcome::RejectedAuth);
        return Err(StatusCode::UNAUTHORIZED);
    }

    // Optional origin CIDR and ASN allowlist validation (`FR-037`, `U2`)
    let src_ip = peer.ip();
    if !srv.allowed_cidrs.is_empty() && !srv.allowed_cidrs.iter().any(|c| c.contains(&src_ip)) {
        let mut ev = AuditEvent::new(
            AuditComponent::Watchdog,
            req.client_id,
            AuditOutcome::WatchdogCheckInRejected,
            ReasonCode::PolicySignalMismatch.as_u16(),
            state.monotonic_ms(),
        );
        ev.trigger_source = Some(format!("unauthorized_cidr:{}:{src_ip}", req.server_id));
        state.record_audit(ev);
        state
            .metrics
            .record_checkin(WatchdogCheckinOutcome::RejectedSource);
        return Err(StatusCode::FORBIDDEN);
    }
    if !srv.allowed_asns.is_empty() {
        let observed_asn = state.asn_resolver.lookup_asn(src_ip);
        if !srv.allowed_asns.contains(&observed_asn) {
            let mut ev = AuditEvent::new(
                AuditComponent::Watchdog,
                req.client_id,
                AuditOutcome::WatchdogCheckInRejected,
                ReasonCode::PolicySignalMismatch.as_u16(),
                state.monotonic_ms(),
            );
            ev.trigger_source = Some(format!(
                "unauthorized_asn:{}:ip={src_ip}:asn={observed_asn}",
                req.server_id
            ));
            state.record_audit(ev);
            state
                .metrics
                .record_checkin(WatchdogCheckinOutcome::RejectedSource);
            return Err(StatusCode::FORBIDDEN);
        }
    }

    let now_utc = Utc::now().to_rfc3339();
    let (verdict, remaining_secs) = match srv.state {
        WatchdogState::Armed | WatchdogState::Warning => {
            srv.state = WatchdogState::Armed;
            srv.remaining_secs_checkpoint = srv.silence_timeout_secs;
            srv.warning_emitted_for_cycle = false;
            srv.last_checkin_utc = Some(now_utc.clone());
            srv.last_checkpoint_utc = now_utc.clone();
            srv.last_source_ip = Some(src_ip.to_string());
            let _ = state.store.upsert_server(srv.clone());

            let mono_now = Instant::now();
            let mut trackers = state.trackers.lock().expect("trackers mutex poisoned");
            trackers.insert(
                srv.server_id.clone(),
                crate::ServerMonotonicTracker {
                    last_tick: mono_now,
                    last_checkpoint: mono_now,
                    remaining_secs: srv.silence_timeout_secs,
                    maintenance_remaining_secs: 0,
                },
            );

            let mut ev = AuditEvent::new(
                AuditComponent::Watchdog,
                req.client_id,
                AuditOutcome::WatchdogCheckInOk,
                ReasonCode::Ok.as_u16(),
                state.monotonic_ms(),
            );
            ev.trigger_source = Some(format!(
                "checkin:{}:{}:ip={src_ip}",
                srv.server_id, req.reason
            ));
            state.record_audit(ev);
            state
                .metrics
                .record_checkin(WatchdogCheckinOutcome::Accepted);
            (WatchdogVerdict::ArmedOk, srv.silence_timeout_secs)
        }
        WatchdogState::Maintenance => {
            srv.last_checkin_utc = Some(now_utc.clone());
            srv.last_source_ip = Some(src_ip.to_string());
            let _ = state.store.upsert_server(srv.clone());
            let rem = srv
                .maintenance
                .as_ref()
                .map(|m| m.remaining_secs_checkpoint)
                .unwrap_or(0);
            state
                .metrics
                .record_checkin(WatchdogCheckinOutcome::Accepted);
            (WatchdogVerdict::Maintenance, rem)
        }
        WatchdogState::Tripped => {
            // Latched TRIPPED: NEVER un-trip on automated server query (`FR-041`, `SC-016`)!
            let mut ev = AuditEvent::new(
                AuditComponent::Watchdog,
                req.client_id,
                AuditOutcome::DenyDeadmanLockdown,
                ReasonCode::DeadmanLockdown.as_u16(),
                state.monotonic_ms(),
            );
            ev.trigger_source = Some(format!(
                "late_checkin_while_tripped:{}:ip={src_ip}",
                srv.server_id
            ));
            state.record_audit(ev);
            state
                .metrics
                .record_checkin(WatchdogCheckinOutcome::RejectedWhileTripped);
            (WatchdogVerdict::LockedDown, 0)
        }
    };

    let resp = sign_checkin_response(
        &state.watchdog_sk,
        &srv.server_id,
        &req.server_nonce_hex,
        &pending.watchdog_nonce_hex,
        verdict,
        srv.state,
        remaining_secs,
        srv.canary_epoch,
        now_utc,
    );
    Ok(Json(resp))
}

#[derive(Serialize)]
pub struct WatchdogAdminStatusResponse {
    pub watchdog_id: String,
    pub watchdog_ed25519_pk_hex: String,
    pub servers: Vec<MonitoredServerRecord>,
    pub deliveries: Vec<TargetDeliveryRecord>,
}

#[derive(Deserialize)]
pub struct AdminMaintenanceStartRequest {
    pub server_id: String,
    pub duration_secs: u64,
    pub reason: String,
    #[serde(default = "default_admin_actor")]
    pub activated_by: String,
}

#[derive(Deserialize)]
pub struct AdminMaintenanceCancelRequest {
    pub server_id: String,
    #[serde(default = "default_admin_actor")]
    pub actor: String,
}

#[derive(Deserialize)]
pub struct AdminResetRequest {
    pub server_id: String,
    pub reason: String,
    #[serde(default = "default_admin_actor")]
    pub actor: String,
}

fn default_admin_actor() -> String {
    "remote-admin".to_string()
}

#[derive(Serialize)]
pub struct WatchdogAuditExportResponse {
    pub watchdog_ed25519_pk_hex: String,
    pub event_count: usize,
    pub events: Vec<AuditEvent>,
}

#[derive(Deserialize)]
pub struct AdminUpsertServerRequest {
    pub server_id: String,
    pub server_ed25519_pk_hex: String,
    pub silence_timeout_secs: u64,
    #[serde(default = "default_warning_pct")]
    pub warning_threshold_pct: u8,
    #[serde(default)]
    pub allowed_cidrs: Vec<IpNet>,
    #[serde(default)]
    pub allowed_asns: Vec<u32>,
    #[serde(default)]
    pub escalate_to_duress: bool,
}

fn default_warning_pct() -> u8 {
    75
}

#[derive(Deserialize)]
pub struct AdminUpsertTargetRequest {
    #[serde(default)]
    pub target_id: Option<Uuid>,
    pub server_id: String,
    pub name: String,
    pub kind: DeadManTargetKind,
    pub secret: String,
    #[serde(default = "default_enabled_true")]
    pub enabled: bool,
}

fn default_enabled_true() -> bool {
    true
}

#[derive(Serialize)]
pub struct RedactedTargetSummary {
    pub target_id: Uuid,
    pub server_id: String,
    pub name: String,
    pub kind: DeadManTargetKind,
    pub enabled: bool,
}

#[derive(Deserialize)]
pub struct AdminUpsertAlertRequest {
    #[serde(default)]
    pub alert_id: Option<Uuid>,
    pub name: String,
    pub format: AlertWebhookFormat,
    pub endpoint_url: String,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default = "default_enabled_true")]
    pub enabled: bool,
}

#[derive(Serialize)]
pub struct RedactedAlertSummary {
    pub alert_id: Uuid,
    pub name: String,
    pub format: AlertWebhookFormat,
    pub endpoint_url: String,
    pub has_secret: bool,
    pub enabled: bool,
}

async fn admin_list_servers_handler(
    State(state): State<Arc<WatchdogRuntimeState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    require_watchdog_admin(&state, &headers)?;
    let servers = state
        .store
        .list_servers()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(serde_json::json!({ "servers": servers })))
}

async fn admin_upsert_server_handler(
    State(state): State<Arc<WatchdogRuntimeState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<MonitoredServerRecord>, StatusCode> {
    require_watchdog_admin(&state, &headers)?;
    let req: AdminUpsertServerRequest =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    let pk_bytes: [u8; 32] = hex::decode(req.server_ed25519_pk_hex.trim())
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or(StatusCode::BAD_REQUEST)?;
    let existing = state
        .store
        .get_server(&req.server_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let rec = MonitoredServerRecord {
        server_id: req.server_id.clone(),
        server_ed25519_pk: pk_bytes,
        allowed_cidrs: req.allowed_cidrs,
        allowed_asns: req.allowed_asns,
        silence_timeout_secs: req.silence_timeout_secs,
        warning_threshold_pct: req.warning_threshold_pct,
        escalate_to_duress: req.escalate_to_duress,
        state: existing
            .as_ref()
            .map(|e| e.state)
            .unwrap_or(WatchdogState::Armed),
        remaining_secs_checkpoint: existing
            .as_ref()
            .map(|e| e.remaining_secs_checkpoint.min(req.silence_timeout_secs))
            .unwrap_or(req.silence_timeout_secs),
        last_checkpoint_utc: Utc::now().to_rfc3339(),
        last_checkin_utc: existing.as_ref().and_then(|e| e.last_checkin_utc.clone()),
        last_source_ip: existing.as_ref().and_then(|e| e.last_source_ip.clone()),
        canary_epoch: existing.as_ref().map(|e| e.canary_epoch).unwrap_or(1),
        warning_emitted_for_cycle: existing
            .as_ref()
            .map(|e| e.warning_emitted_for_cycle)
            .unwrap_or(false),
        maintenance: existing.as_ref().and_then(|e| e.maintenance.clone()),
        tripped_at_utc: existing.as_ref().and_then(|e| e.tripped_at_utc.clone()),
        tripped_reason: existing.as_ref().and_then(|e| e.tripped_reason.clone()),
    };
    rec.validate(state.test_mode)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    state
        .store
        .upsert_server(rec.clone())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let mono_now = Instant::now();
    state
        .trackers
        .lock()
        .expect("trackers mutex poisoned")
        .entry(rec.server_id.clone())
        .or_insert(crate::ServerMonotonicTracker {
            last_tick: mono_now,
            last_checkpoint: mono_now,
            remaining_secs: rec.remaining_secs_checkpoint,
            maintenance_remaining_secs: rec
                .maintenance
                .as_ref()
                .map(|m| m.remaining_secs_checkpoint)
                .unwrap_or(0),
        });
    Ok(Json(rec))
}

async fn admin_delete_server_handler(
    State(state): State<Arc<WatchdogRuntimeState>>,
    headers: HeaderMap,
    Path(server_id): Path<String>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    require_watchdog_admin(&state, &headers)?;
    let deleted = state
        .store
        .delete_server(&server_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if !deleted {
        return Err(StatusCode::NOT_FOUND);
    }
    state
        .trackers
        .lock()
        .expect("trackers mutex poisoned")
        .remove(&server_id);
    Ok(Json(serde_json::json!({
        "deleted": true,
        "server_id": server_id,
    })))
}

async fn admin_list_targets_handler(
    State(state): State<Arc<WatchdogRuntimeState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    require_watchdog_admin(&state, &headers)?;
    let targets: Vec<RedactedTargetSummary> = state
        .store
        .list_all_targets()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .into_iter()
        .map(|t| RedactedTargetSummary {
            target_id: t.target_id,
            server_id: t.server_id,
            name: t.name,
            kind: t.kind,
            enabled: t.enabled,
        })
        .collect();
    Ok(Json(serde_json::json!({ "targets": targets })))
}

async fn admin_upsert_target_handler(
    State(state): State<Arc<WatchdogRuntimeState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<RedactedTargetSummary>, StatusCode> {
    require_watchdog_admin(&state, &headers)?;
    let req: AdminUpsertTargetRequest =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    if state
        .store
        .get_server(&req.server_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .is_none()
    {
        return Err(StatusCode::NOT_FOUND);
    }
    let target_id = req.target_id.unwrap_or_else(Uuid::new_v4);
    let (encrypted_secret, secret_nonce) =
        encrypt_watchdog_secret(&state.storage_key, &target_id, req.secret.as_bytes())
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let summary = RedactedTargetSummary {
        target_id,
        server_id: req.server_id.clone(),
        name: req.name.clone(),
        kind: req.kind.clone(),
        enabled: req.enabled,
    };
    state
        .store
        .upsert_target(DeadManTargetRecord {
            target_id,
            server_id: req.server_id,
            name: req.name,
            kind: req.kind,
            encrypted_secret,
            secret_nonce,
            enabled: req.enabled,
        })
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(summary))
}

async fn admin_delete_target_handler(
    State(state): State<Arc<WatchdogRuntimeState>>,
    headers: HeaderMap,
    Path(target_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    require_watchdog_admin(&state, &headers)?;
    let deleted = state
        .store
        .delete_target(&target_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if !deleted {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(Json(serde_json::json!({
        "deleted": true,
        "target_id": target_id,
    })))
}

async fn admin_list_alerts_handler(
    State(state): State<Arc<WatchdogRuntimeState>>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, StatusCode> {
    require_watchdog_admin(&state, &headers)?;
    let alerts: Vec<RedactedAlertSummary> = state
        .store
        .list_alerts()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .into_iter()
        .map(|a| RedactedAlertSummary {
            alert_id: a.alert_id,
            name: a.name,
            format: a.format,
            endpoint_url: a.endpoint_url,
            has_secret: a.encrypted_secret.is_some(),
            enabled: a.enabled,
        })
        .collect();
    Ok(Json(serde_json::json!({ "alerts": alerts })))
}

async fn admin_upsert_alert_handler(
    State(state): State<Arc<WatchdogRuntimeState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<RedactedAlertSummary>, StatusCode> {
    require_watchdog_admin(&state, &headers)?;
    let req: AdminUpsertAlertRequest =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    let alert_id = req.alert_id.unwrap_or_else(Uuid::new_v4);
    let (encrypted_secret, secret_nonce) =
        match req.secret.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(sec) => {
                let (c, n) = encrypt_watchdog_secret(&state.storage_key, &alert_id, sec.as_bytes())
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                (Some(c), Some(n))
            }
            None => (None, None),
        };
    let summary = RedactedAlertSummary {
        alert_id,
        name: req.name.clone(),
        format: req.format,
        endpoint_url: req.endpoint_url.clone(),
        has_secret: encrypted_secret.is_some(),
        enabled: req.enabled,
    };
    state
        .store
        .upsert_alert(AlertWebhookRecord {
            alert_id,
            name: req.name,
            endpoint_url: req.endpoint_url,
            format: req.format,
            encrypted_secret,
            secret_nonce,
            enabled: req.enabled,
        })
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(summary))
}

async fn admin_delete_alert_handler(
    State(state): State<Arc<WatchdogRuntimeState>>,
    headers: HeaderMap,
    Path(alert_id): Path<Uuid>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    require_watchdog_admin(&state, &headers)?;
    let deleted = state
        .store
        .delete_alert(&alert_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if !deleted {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(Json(serde_json::json!({
        "deleted": true,
        "alert_id": alert_id,
    })))
}

async fn admin_status_handler(
    State(state): State<Arc<WatchdogRuntimeState>>,
    headers: HeaderMap,
) -> Result<Json<WatchdogAdminStatusResponse>, StatusCode> {
    require_watchdog_admin(&state, &headers)?;
    let servers = state
        .store
        .list_servers()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let deliveries = state
        .store
        .list_deliveries()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(WatchdogAdminStatusResponse {
        watchdog_id: state.watchdog_id.clone(),
        watchdog_ed25519_pk_hex: hex::encode(state.watchdog_sk.verifying_key().to_bytes()),
        servers,
        deliveries,
    }))
}

async fn admin_maintenance_start_handler(
    State(state): State<Arc<WatchdogRuntimeState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<MonitoredServerRecord>, StatusCode> {
    require_watchdog_admin(&state, &headers)?;
    let req: AdminMaintenanceStartRequest =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    activate_maintenance(
        &state,
        &req.server_id,
        req.duration_secs,
        req.reason,
        req.activated_by,
    )
    .map(Json)
    .map_err(|_| StatusCode::CONFLICT)
}

async fn admin_maintenance_cancel_handler(
    State(state): State<Arc<WatchdogRuntimeState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<MonitoredServerRecord>, StatusCode> {
    require_watchdog_admin(&state, &headers)?;
    let req: AdminMaintenanceCancelRequest =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    cancel_maintenance(&state, &req.server_id, req.actor)
        .map(Json)
        .map_err(|_| StatusCode::CONFLICT)
}

async fn admin_reset_handler(
    State(state): State<Arc<WatchdogRuntimeState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<MonitoredServerRecord>, StatusCode> {
    require_watchdog_admin(&state, &headers)?;
    let req: AdminResetRequest =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    reset_and_rearm(&state, &req.server_id, req.reason, req.actor)
        .await
        .map(Json)
        .map_err(|_| StatusCode::NOT_FOUND)
}

async fn admin_audit_export_handler(
    State(state): State<Arc<WatchdogRuntimeState>>,
    headers: HeaderMap,
) -> Result<Json<WatchdogAuditExportResponse>, StatusCode> {
    require_watchdog_admin(&state, &headers)?;
    let events = state
        .store
        .list_audits()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(WatchdogAuditExportResponse {
        watchdog_ed25519_pk_hex: hex::encode(state.watchdog_sk.verifying_key().to_bytes()),
        event_count: events.len(),
        events,
    }))
}

pub fn build_watchdog_router(
    state: Arc<WatchdogRuntimeState>,
    enable_remote_admin: bool,
) -> Router {
    let mut r = Router::new()
        .route("/livez", get(livez_handler))
        .route("/readyz", get(readyz_handler))
        .route("/v1/watchdog/challenge", post(challenge_handler))
        .route("/v1/watchdog/verify", post(verify_handler));
    if enable_remote_admin {
        r = r
            .route("/v1/admin/status", get(admin_status_handler))
            .route(
                "/v1/admin/servers",
                get(admin_list_servers_handler).post(admin_upsert_server_handler),
            )
            .route(
                "/v1/admin/servers/:server_id",
                delete(admin_delete_server_handler),
            )
            .route(
                "/v1/admin/targets",
                get(admin_list_targets_handler).post(admin_upsert_target_handler),
            )
            .route(
                "/v1/admin/targets/:target_id",
                delete(admin_delete_target_handler),
            )
            .route(
                "/v1/admin/alerts",
                get(admin_list_alerts_handler).post(admin_upsert_alert_handler),
            )
            .route(
                "/v1/admin/alerts/:alert_id",
                delete(admin_delete_alert_handler),
            )
            .route(
                "/v1/admin/maintenance/start",
                post(admin_maintenance_start_handler),
            )
            .route(
                "/v1/admin/maintenance/cancel",
                post(admin_maintenance_cancel_handler),
            )
            .route("/v1/admin/reset", post(admin_reset_handler))
            .route("/v1/admin/audit/export", get(admin_audit_export_handler));
    }
    r.with_state(state)
}
