use std::sync::Arc;

use axum::{
    body::Bytes,
    extract::State,
    http::{header, HeaderMap, StatusCode},
    Json,
};
use ipnet::IpNet;
use lanlock_core::{
    audit::{AuditComponent, AuditEvent, AuditOutcome},
    model::{
        BeaconClientRecord, BeaconClientStatus, DeadManState, DuressAction, DuressMode, PanicScope,
        PanicStateRecord, PolicyVerdict, RemoteBeaconShare,
    },
    store::{active_panic_for_client, encrypt_share_at_rest},
    tokens::TokenScope,
};
use lanlock_proto::{crypto::Secret32, error::ReasonCode};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::BeaconRuntimeState;

#[derive(Deserialize)]
pub struct BeaconEnrollRequest {
    pub client_id: Uuid,
    #[serde(default)]
    pub client_group: Option<String>,
    pub client_ed25519_pk_hex: String,
    pub share_index: u8,
    pub threshold_m: u8,
    pub total_n: u8,
    pub share_epoch: u64,
    pub remote_share_hex: String,
    #[serde(default)]
    pub allowed_asns: Vec<u32>,
    #[serde(default)]
    pub allowed_cidrs: Vec<IpNet>,
    #[serde(default)]
    pub duress_opt_in: bool,
}

#[derive(Deserialize)]
pub struct BeaconRotateRequest {
    pub client_id: Uuid,
    pub share_index: u8,
    pub new_share_epoch: u64,
    pub new_remote_share_hex: String,
}

#[derive(Deserialize)]
pub struct BeaconRevokeRequest {
    pub client_id: Uuid,
}

#[derive(Serialize)]
pub struct BeaconAdminAck {
    pub status: &'static str,
    pub client_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub share_epoch: Option<u64>,
}

fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
}

fn decode_hex32(s: &str) -> Result<[u8; 32], StatusCode> {
    let raw = hex::decode(s.trim()).map_err(|_| StatusCode::BAD_REQUEST)?;
    raw.try_into().map_err(|_| StatusCode::BAD_REQUEST)
}

pub async fn enroll_handler(
    State(state): State<Arc<BeaconRuntimeState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<BeaconAdminAck>, StatusCode> {
    let bearer = extract_bearer(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
    if !state.token_store.consume(bearer, TokenScope::Enroll) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let req: BeaconEnrollRequest =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;

    let client_pk = decode_hex32(&req.client_ed25519_pk_hex)?;
    let remote_share = Secret32::new(decode_hex32(&req.remote_share_hex)?);
    let (enc_share, storage_nonce) = encrypt_share_at_rest(
        &state.storage_key,
        &req.client_id,
        req.share_epoch,
        &remote_share,
    )
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    state
        .store
        .upsert_client(BeaconClientRecord {
            client_id: req.client_id,
            beacon_id: state.beacon_id.clone(),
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
            duress_action: DuressAction::WipeAllKeyslots,
            token_epoch: 0,
        })
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    state
        .store
        .put_remote_share(RemoteBeaconShare {
            client_id: req.client_id,
            beacon_id: state.beacon_id.clone(),
            share_index: req.share_index,
            threshold_m: req.threshold_m,
            total_n: req.total_n,
            share_epoch: req.share_epoch,
            encrypted_share: enc_share,
            storage_nonce,
        })
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    state.record_audit(AuditEvent::new(
        AuditComponent::OffsiteBeacon,
        Some(req.client_id),
        AuditOutcome::Allow,
        ReasonCode::Ok.as_u16(),
        state.monotonic_ms(),
    ));

    Ok(Json(BeaconAdminAck {
        status: "enrolled",
        client_id: req.client_id,
        share_epoch: Some(req.share_epoch),
    }))
}

pub async fn rotate_handler(
    State(state): State<Arc<BeaconRuntimeState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<BeaconAdminAck>, StatusCode> {
    let bearer = extract_bearer(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
    let req: BeaconRotateRequest =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    if !state
        .token_store
        .consume(bearer, TokenScope::Rotate(req.client_id))
    {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let existing_share = state
        .store
        .get_remote_share(&req.client_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;

    if req.new_share_epoch != existing_share.share_epoch.saturating_add(1) {
        return Err(StatusCode::CONFLICT);
    }

    let new_share = Secret32::new(decode_hex32(&req.new_remote_share_hex)?);
    let (enc_share, storage_nonce) = encrypt_share_at_rest(
        &state.storage_key,
        &req.client_id,
        req.new_share_epoch,
        &new_share,
    )
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    state
        .store
        .put_remote_share(RemoteBeaconShare {
            client_id: req.client_id,
            beacon_id: state.beacon_id.clone(),
            share_index: req.share_index,
            threshold_m: existing_share.threshold_m,
            total_n: existing_share.total_n,
            share_epoch: req.new_share_epoch,
            encrypted_share: enc_share,
            storage_nonce,
        })
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    state.record_audit(AuditEvent::new(
        AuditComponent::OffsiteBeacon,
        Some(req.client_id),
        AuditOutcome::Allow,
        ReasonCode::Ok.as_u16(),
        state.monotonic_ms(),
    ));

    Ok(Json(BeaconAdminAck {
        status: "rotated",
        client_id: req.client_id,
        share_epoch: Some(req.new_share_epoch),
    }))
}

pub async fn revoke_handler(
    State(state): State<Arc<BeaconRuntimeState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<BeaconAdminAck>, StatusCode> {
    let bearer = extract_bearer(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
    let req: BeaconRevokeRequest =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    if !state
        .token_store
        .consume(bearer, TokenScope::Revoke(req.client_id))
    {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let mut rec = state
        .store
        .get_client(&req.client_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;

    rec.client_status = BeaconClientStatus::Revoked;
    state
        .store
        .upsert_client(rec)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    state.record_audit(AuditEvent::new(
        AuditComponent::OffsiteBeacon,
        Some(req.client_id),
        AuditOutcome::DenyRevoked,
        ReasonCode::ClientRevoked.as_u16(),
        state.monotonic_ms(),
    ));

    Ok(Json(BeaconAdminAck {
        status: "revoked",
        client_id: req.client_id,
        share_epoch: None,
    }))
}

#[derive(Deserialize)]
pub struct BeaconPanicControlRequest {
    pub scope: PanicScope,
    pub reason: String,
    #[serde(default = "default_triggered_by")]
    pub triggered_by: String,
}

fn default_triggered_by() -> String {
    "admin-cli".to_string()
}

#[derive(Serialize)]
pub struct BeaconPanicControlResponse {
    pub status: &'static str,
    pub scope_key: String,
    pub affected_clients: usize,
}

#[derive(Deserialize)]
pub struct BeaconReauthorizeRequest {
    pub client_id: Uuid,
    #[serde(default = "default_triggered_by")]
    pub triggered_by: String,
}

#[derive(Serialize)]
pub struct BeaconReauthorizeResponse {
    pub status: &'static str,
    pub client_id: Uuid,
    pub client_status: BeaconClientStatus,
}

#[derive(Deserialize)]
pub struct BeaconDuressPolicyRequest {
    pub client_id: Uuid,
    #[serde(default)]
    pub client_group: Option<String>,
    pub duress_mode: DuressMode,
    #[serde(default)]
    pub breakglass_confirmed: bool,
    #[serde(default)]
    pub double_confirmation_phrase: Option<String>,
}

#[derive(Serialize)]
pub struct BeaconAuditExportResponse {
    pub node_ed25519_pk_hex: String,
    pub event_count: usize,
    pub events: Vec<AuditEvent>,
}

pub async fn panic_arm_handler(
    State(state): State<Arc<BeaconRuntimeState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<BeaconPanicControlResponse>, StatusCode> {
    let bearer = extract_bearer(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
    if !state.token_store.consume(bearer, TokenScope::PanicAdmin) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let req: BeaconPanicControlRequest =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;

    let scope_key = req.scope.scope_key();
    let now = chrono::Utc::now().to_rfc3339();
    state
        .store
        .upsert_panic_state(PanicStateRecord {
            scope_key: scope_key.clone(),
            scope: req.scope.clone(),
            armed: true,
            reason: req.reason,
            armed_at_utc: now,
            cleared_at_utc: None,
            triggered_by: req.triggered_by,
        })
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let clients = state
        .store
        .list_clients()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut affected = 0usize;
    for mut rec in clients {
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
            let _ = state.store.upsert_client(rec);
        }
    }

    let mut ev = AuditEvent::new(
        AuditComponent::OffsiteBeacon,
        match req.scope {
            PanicScope::Client { client_id } => Some(client_id),
            _ => None,
        },
        AuditOutcome::PanicArmed,
        ReasonCode::AdminPanicActive.as_u16(),
        state.monotonic_ms(),
    );
    ev.verdict = Some(PolicyVerdict::Duress);
    ev.trigger_source = Some(format!("admin_panic:{scope_key}"));
    state.record_audit(ev);

    Ok(Json(BeaconPanicControlResponse {
        status: "panic_armed",
        scope_key,
        affected_clients: affected,
    }))
}

pub async fn panic_clear_handler(
    State(state): State<Arc<BeaconRuntimeState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<BeaconPanicControlResponse>, StatusCode> {
    let bearer = extract_bearer(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
    if !state.token_store.consume(bearer, TokenScope::PanicAdmin) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let req: BeaconPanicControlRequest =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;

    let scope_key = req.scope.scope_key();
    let now = chrono::Utc::now().to_rfc3339();
    let existing = state
        .store
        .get_panic_state(&scope_key)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    state
        .store
        .upsert_panic_state(PanicStateRecord {
            scope_key: scope_key.clone(),
            scope: req.scope.clone(),
            armed: false,
            reason: req.reason,
            armed_at_utc: existing
                .map(|e| e.armed_at_utc)
                .unwrap_or_else(|| now.clone()),
            cleared_at_utc: Some(now),
            triggered_by: req.triggered_by,
        })
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let clients = state
        .store
        .list_clients()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let now_ms = state.monotonic_ms();
    let mut suspended = 0usize;
    for mut rec in clients {
        if !req
            .scope
            .matches_client(&rec.client_id, rec.client_group.as_deref())
        {
            continue;
        }
        if rec.client_status != BeaconClientStatus::Revoked {
            rec.deadman_state = DeadManState::ArmedOk;
            rec.client_status = BeaconClientStatus::LockedOut;
            rec.locked_out_at_monotonic_ms = Some(now_ms);
            let _ = state.store.upsert_client(rec);
            suspended += 1;
        }
    }

    let mut ev = AuditEvent::new(
        AuditComponent::OffsiteBeacon,
        match req.scope {
            PanicScope::Client { client_id } => Some(client_id),
            _ => None,
        },
        AuditOutcome::PanicCleared,
        ReasonCode::Ok.as_u16(),
        now_ms,
    );
    ev.verdict = Some(PolicyVerdict::Lockout);
    ev.trigger_source = Some(format!("admin_panic_clear:{scope_key}"));
    state.record_audit(ev);

    Ok(Json(BeaconPanicControlResponse {
        status: "panic_cleared",
        scope_key,
        affected_clients: suspended,
    }))
}

pub async fn reauthorize_handler(
    State(state): State<Arc<BeaconRuntimeState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<BeaconReauthorizeResponse>, StatusCode> {
    let bearer = extract_bearer(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
    if !state.token_store.consume(bearer, TokenScope::PanicAdmin) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let req: BeaconReauthorizeRequest =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;

    let mut rec = state
        .store
        .get_client(&req.client_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;

    if rec.client_status == BeaconClientStatus::Revoked {
        return Err(StatusCode::CONFLICT);
    }

    let panics = state
        .store
        .list_panic_states()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if active_panic_for_client(&panics, &rec.client_id, rec.client_group.as_deref()).is_some() {
        return Err(StatusCode::CONFLICT);
    }

    rec.client_status = BeaconClientStatus::Active;
    rec.deadman_state = DeadManState::ArmedOk;
    rec.strike_count = 0;
    rec.locked_out_at_monotonic_ms = None;
    state
        .store
        .upsert_client(rec)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let mut ev = AuditEvent::new(
        AuditComponent::OffsiteBeacon,
        Some(req.client_id),
        AuditOutcome::ClientReauthorized,
        ReasonCode::Ok.as_u16(),
        state.monotonic_ms(),
    );
    ev.verdict = Some(PolicyVerdict::Allow);
    ev.trigger_source = Some(format!("reauthorize:{}", req.triggered_by));
    state.record_audit(ev);

    Ok(Json(BeaconReauthorizeResponse {
        status: "reauthorized",
        client_id: req.client_id,
        client_status: BeaconClientStatus::Active,
    }))
}

pub async fn duress_policy_handler(
    State(state): State<Arc<BeaconRuntimeState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<BeaconAdminAck>, StatusCode> {
    let bearer = extract_bearer(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
    if !state.token_store.consume(bearer, TokenScope::PolicyAdmin) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let req: BeaconDuressPolicyRequest =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;

    if let Some(expected_phrase) = req.duress_mode.confirmation_phrase() {
        if !req.breakglass_confirmed
            || req.double_confirmation_phrase.as_deref() != Some(expected_phrase)
        {
            return Err(StatusCode::BAD_REQUEST);
        }
    }

    let mut rec = state
        .store
        .get_client(&req.client_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;

    if let Some(group) = req.client_group {
        rec.client_group = Some(group);
    }
    rec.duress_opt_in = req.duress_mode != DuressMode::FailClosedOnly;
    rec.duress_action = match req.duress_mode {
        DuressMode::WipeAllSlots => DuressAction::WipeAllKeyslots,
        DuressMode::FailClosedOnly | DuressMode::WipeAutounlockSlot => DuressAction::RevokeAutoSlot,
    };
    state
        .store
        .upsert_client(rec)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let mut ev = AuditEvent::new(
        AuditComponent::OffsiteBeacon,
        Some(req.client_id),
        AuditOutcome::DuressPolicyChanged,
        ReasonCode::Ok.as_u16(),
        state.monotonic_ms(),
    );
    ev.trigger_source = Some(format!("duress_mode:{:?}", req.duress_mode));
    state.record_audit(ev);

    Ok(Json(BeaconAdminAck {
        status: "policy_updated",
        client_id: req.client_id,
        share_epoch: None,
    }))
}

pub async fn audit_export_handler(
    State(state): State<Arc<BeaconRuntimeState>>,
    headers: HeaderMap,
) -> Result<Json<BeaconAuditExportResponse>, StatusCode> {
    let bearer = extract_bearer(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
    if !state.token_store.consume(bearer, TokenScope::AuditRead) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let events = state
        .store
        .list_audits()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(BeaconAuditExportResponse {
        node_ed25519_pk_hex: hex::encode(state.beacon_sk.verifying_key().to_bytes()),
        event_count: events.len(),
        events,
    }))
}

#[derive(Deserialize)]
pub struct BeaconDeadmanSetRequest {
    #[serde(default = "default_deadman_scope")]
    pub scope: PanicScope,
    /// `"lockdown"` or `"armed_ok"`
    pub state: String,
    /// Strictly opt-in (`FR-042`, Principle 3): false by default so silence trips are non-destructive.
    #[serde(default)]
    pub escalate_to_duress: bool,
    #[serde(default = "default_deadman_reason")]
    pub reason: String,
    #[serde(default = "default_triggered_by")]
    pub triggered_by: String,
}

fn default_deadman_scope() -> PanicScope {
    PanicScope::Global
}

fn default_deadman_reason() -> String {
    "watchdog_deadman_update".to_string()
}

#[derive(Serialize)]
pub struct BeaconDeadmanSetResponse {
    pub status: &'static str,
    pub state: String,
    pub scope_key: String,
    pub affected_clients: usize,
}

#[derive(Serialize)]
pub struct BeaconDeadmanStatusResponse {
    pub beacon_id: String,
    pub total_clients: usize,
    pub armed_ok_count: usize,
    pub lockdown_count: usize,
    pub panic_duress_count: usize,
}

fn verify_deadman_bearer(
    state: &BeaconRuntimeState,
    headers: &HeaderMap,
) -> Result<(), StatusCode> {
    let bearer = extract_bearer(headers).ok_or(StatusCode::UNAUTHORIZED)?;
    // Non-consuming peek (`U1`) so Watchdog retry loops, read-back probes, and admin resets
    // never exhaust a reusable `DeadmanAdmin` or `PanicAdmin` bearer token.
    let ok = state
        .token_store
        .peek(bearer, TokenScope::DeadmanAdmin)
        .is_some()
        || state
            .token_store
            .peek(bearer, TokenScope::PanicAdmin)
            .is_some();
    if ok {
        Ok(())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

/// Authenticated Watchdog dead-man state endpoint (`FR-039`, `FR-042`).
pub async fn deadman_set_handler(
    State(state): State<Arc<BeaconRuntimeState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<BeaconDeadmanSetResponse>, StatusCode> {
    verify_deadman_bearer(&state, &headers)?;
    let req: BeaconDeadmanSetRequest =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;

    let desired_lockdown = match req.state.trim().to_ascii_lowercase().as_str() {
        "lockdown" | "locked_down" => true,
        "armed_ok" | "active" => false,
        _ => return Err(StatusCode::BAD_REQUEST),
    };

    let scope_key = req.scope.scope_key();
    let clients = state
        .store
        .list_clients()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let mut affected = 0usize;
    for mut rec in clients {
        if !req
            .scope
            .matches_client(&rec.client_id, rec.client_group.as_deref())
        {
            continue;
        }
        if rec.client_status == BeaconClientStatus::Revoked {
            continue;
        }
        affected += 1;
        rec.deadman_state = if desired_lockdown {
            // Principle 3 / FR-042: strictly non-destructive Lockdown unless BOTH Watchdog and client opted in!
            if req.escalate_to_duress && rec.duress_opt_in {
                DeadManState::PanicDuress
            } else {
                DeadManState::Lockdown
            }
        } else {
            DeadManState::ArmedOk
        };
        state
            .store
            .upsert_client(rec)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    }

    let mut ev = AuditEvent::new(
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
        state.monotonic_ms(),
    );
    ev.trigger_source = Some(format!(
        "watchdog_deadman:{}:{}:{}",
        req.triggered_by, scope_key, req.reason
    ));
    state.record_audit(ev);

    Ok(Json(BeaconDeadmanSetResponse {
        status: "deadman_updated",
        state: if desired_lockdown {
            "lockdown".to_string()
        } else {
            "armed_ok".to_string()
        },
        scope_key,
        affected_clients: affected,
    }))
}

/// Authenticated read-back verification endpoint for Watchdog dead-man state (`FR-040`).
pub async fn deadman_status_handler(
    State(state): State<Arc<BeaconRuntimeState>>,
    headers: HeaderMap,
) -> Result<Json<BeaconDeadmanStatusResponse>, StatusCode> {
    verify_deadman_bearer(&state, &headers)?;
    let clients = state
        .store
        .list_clients()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut armed_ok_count = 0usize;
    let mut lockdown_count = 0usize;
    let mut panic_duress_count = 0usize;
    for rec in &clients {
        match rec.deadman_state {
            DeadManState::ArmedOk => armed_ok_count += 1,
            DeadManState::Lockdown => lockdown_count += 1,
            DeadManState::PanicDuress => panic_duress_count += 1,
        }
    }
    Ok(Json(BeaconDeadmanStatusResponse {
        beacon_id: state.beacon_id.clone(),
        total_clients: clients.len(),
        armed_ok_count,
        lockdown_count,
        panic_duress_count,
    }))
}
