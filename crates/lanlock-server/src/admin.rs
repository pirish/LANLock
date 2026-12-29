use std::{net::SocketAddr, sync::Arc};

use axum::{
    body::Bytes,
    extract::{Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
    Json, Router,
};
use chrono::Utc;
use lanlock_core::{
    appliance::{format_fingerprint_short, format_server_fingerprint_sha256},
    audit::{AuditCheckpoint, AuditComponent, AuditEvent, AuditOutcome},
    model::{
        AttestationPolicy, ClientIdentity, ClientStatus, DuressAction, DuressMode,
        ExpectedHardwareProfile, LocalSecretShare, PanicScope, PanicStateRecord, PolicyVerdict,
        PostDuressAction, RegisteredBeaconRelay,
    },
    store::{active_panic_for_client, encrypt_share_at_rest},
    tokens::TokenScope,
};
use lanlock_proto::{crypto::Secret32, error::ReasonCode};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::ServerRuntimeState;

#[derive(Deserialize)]
pub struct BeaconRelayEnrollEntry {
    pub beacon_id: String,
    pub exchange_url: String,
    pub beacon_pk_hex: String,
}

#[derive(Deserialize)]
pub struct ServerEnrollRequest {
    pub client_id: Uuid,
    pub display_name: String,
    #[serde(default)]
    pub client_group: Option<String>,
    pub client_ed25519_pk_hex: String,
    pub expected_hardware: ExpectedHardwareProfile,
    pub policy_id: Option<Uuid>,
    pub share_epoch: u64,
    pub local_share_hex: String,
    #[serde(default)]
    pub beacons: Vec<BeaconRelayEnrollEntry>,
}

#[derive(Deserialize)]
pub struct ServerRotateRequest {
    pub client_id: Uuid,
    pub new_share_epoch: u64,
    pub new_local_share_hex: String,
}

#[derive(Deserialize)]
pub struct ServerRevokeRequest {
    pub client_id: Uuid,
}

#[derive(Serialize)]
pub struct AdminAckResponse {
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

async fn enroll_handler(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<AdminAckResponse>, StatusCode> {
    let bearer = extract_bearer(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
    if !state.token_store.consume(bearer, TokenScope::Enroll) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let req: ServerEnrollRequest =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;

    let client_pk = decode_hex32(&req.client_ed25519_pk_hex)?;
    let local_share_bytes = decode_hex32(&req.local_share_hex)?;
    let local_share = Secret32::new(local_share_bytes);

    let policy_id = match req.policy_id {
        Some(pid) => {
            if state
                .store
                .get_policy(&pid)
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
                .is_none()
            {
                return Err(StatusCode::BAD_REQUEST);
            }
            pid
        }
        None => {
            // Use the appliance's configurable default policy template when available (`FR-026(b)`),
            // cloning it into a dedicated per-client policy record so per-client edits stay isolated.
            let template = state
                .appliance_meta()
                .and_then(|m| m.default_policy_id)
                .and_then(|dpid| state.store.get_policy(&dpid).ok().flatten())
                .unwrap_or_default();
            let default_policy = AttestationPolicy {
                policy_id: Uuid::new_v4(),
                name: format!("enrolled-{}", req.client_id),
                beacon_threshold_m: template.beacon_threshold_m.max(1),
                beacon_total_n: req.beacons.len().max(1) as u8,
                ..template
            };
            let pid = default_policy.policy_id;
            state
                .store
                .upsert_policy(default_policy)
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            pid
        }
    };

    for b in &req.beacons {
        let b_pk = decode_hex32(&b.beacon_pk_hex)?;
        state
            .store
            .upsert_beacon_relay(RegisteredBeaconRelay {
                beacon_id: b.beacon_id.clone(),
                exchange_url: b.exchange_url.clone(),
                beacon_ed25519_pk: b_pk,
            })
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    }

    let storage_key = state.storage_key();
    let (enc_share, storage_nonce) =
        encrypt_share_at_rest(&storage_key, &req.client_id, req.share_epoch, &local_share)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let now = Utc::now().to_rfc3339();
    state
        .store
        .upsert_client(ClientIdentity {
            client_id: req.client_id,
            display_name: req.display_name,
            client_group: req.client_group,
            client_ed25519_pk: client_pk,
            tpm_ak_pk: None,
            expected_hardware: req.expected_hardware,
            policy_id,
            status: ClientStatus::Active,
            strike_count: 0,
            locked_out_at_monotonic_ms: None,
            soft_fail_count: 0,
            last_soft_fail_monotonic_ms: None,
            share_epoch: req.share_epoch,
            duress_panic_armed: false,
            created_at_utc: now.clone(),
            updated_at_utc: now,
        })
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    state
        .store
        .put_local_share(LocalSecretShare {
            client_id: req.client_id,
            share_epoch: req.share_epoch,
            encrypted_share: enc_share,
            storage_nonce,
        })
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    state.record_audit(AuditEvent::new(
        AuditComponent::LanLockServer,
        Some(req.client_id),
        AuditOutcome::Allow,
        ReasonCode::Ok.as_u16(),
        state.monotonic_ms(),
    ));

    Ok(Json(AdminAckResponse {
        status: "enrolled",
        client_id: req.client_id,
        share_epoch: Some(req.share_epoch),
    }))
}

async fn rotate_handler(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<AdminAckResponse>, StatusCode> {
    let bearer = extract_bearer(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
    let req: ServerRotateRequest =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    if !state
        .token_store
        .consume(bearer, TokenScope::Rotate(req.client_id))
    {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let mut client = state
        .store
        .get_client(&req.client_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;

    if req.new_share_epoch != client.share_epoch.saturating_add(1) {
        return Err(StatusCode::CONFLICT);
    }

    let new_share = Secret32::new(decode_hex32(&req.new_local_share_hex)?);
    let storage_key = state.storage_key();
    let (enc_share, storage_nonce) = encrypt_share_at_rest(
        &storage_key,
        &req.client_id,
        req.new_share_epoch,
        &new_share,
    )
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    state
        .store
        .put_local_share(LocalSecretShare {
            client_id: req.client_id,
            share_epoch: req.new_share_epoch,
            encrypted_share: enc_share,
            storage_nonce,
        })
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    client.share_epoch = req.new_share_epoch;
    client.strike_count = 0;
    client.updated_at_utc = Utc::now().to_rfc3339();
    state
        .store
        .upsert_client(client)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    state.record_audit(AuditEvent::new(
        AuditComponent::LanLockServer,
        Some(req.client_id),
        AuditOutcome::Allow,
        ReasonCode::Ok.as_u16(),
        state.monotonic_ms(),
    ));

    Ok(Json(AdminAckResponse {
        status: "rotated",
        client_id: req.client_id,
        share_epoch: Some(req.new_share_epoch),
    }))
}

async fn revoke_handler(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<AdminAckResponse>, StatusCode> {
    let bearer = extract_bearer(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
    let req: ServerRevokeRequest =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    if !state
        .token_store
        .consume(bearer, TokenScope::Revoke(req.client_id))
    {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let mut client = state
        .store
        .get_client(&req.client_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;

    client.status = ClientStatus::Revoked;
    client.updated_at_utc = Utc::now().to_rfc3339();
    state
        .store
        .upsert_client(client)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let _ = state.store.delete_local_share(&req.client_id);

    state.record_audit(AuditEvent::new(
        AuditComponent::LanLockServer,
        Some(req.client_id),
        AuditOutcome::DenyRevoked,
        ReasonCode::ClientRevoked.as_u16(),
        state.monotonic_ms(),
    ));

    Ok(Json(AdminAckResponse {
        status: "revoked",
        client_id: req.client_id,
        share_epoch: None,
    }))
}

#[derive(Deserialize)]
pub struct PanicControlRequest {
    pub scope: PanicScope,
    pub reason: String,
    #[serde(default = "default_triggered_by")]
    pub triggered_by: String,
}

fn default_triggered_by() -> String {
    "admin-cli".to_string()
}

#[derive(Serialize)]
pub struct PanicControlResponse {
    pub status: &'static str,
    pub scope_key: String,
    pub affected_clients: usize,
}

#[derive(Deserialize)]
pub struct ReauthorizeRequest {
    pub client_id: Uuid,
    #[serde(default = "default_triggered_by")]
    pub triggered_by: String,
}

#[derive(Serialize)]
pub struct ReauthorizeResponse {
    pub status: &'static str,
    pub client_id: Uuid,
    pub client_status: ClientStatus,
}

#[derive(Deserialize)]
pub struct DuressPolicyUpdateRequest {
    pub client_id: Uuid,
    #[serde(default)]
    pub client_group: Option<String>,
    pub duress_mode: DuressMode,
    #[serde(default)]
    pub trigger_on_hostile_indicator: bool,
    #[serde(default = "default_true")]
    pub trigger_on_admin_panic: bool,
    #[serde(default)]
    pub trigger_on_deadman_escalation: bool,
    #[serde(default)]
    pub post_duress_action: Option<PostDuressAction>,
    #[serde(default)]
    pub soft_fail_lockout_threshold: Option<u32>,
    #[serde(default)]
    pub soft_fail_dedup_window_secs: Option<u32>,
    #[serde(default)]
    pub breakglass_confirmed: bool,
    #[serde(default)]
    pub double_confirmation_phrase: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Serialize)]
pub struct AuditExportResponse {
    pub node_ed25519_pk_hex: String,
    pub event_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_checkpoint: Option<AuditCheckpoint>,
    pub events: Vec<AuditEvent>,
}

async fn panic_arm_handler(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<PanicControlResponse>, StatusCode> {
    let bearer = extract_bearer(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
    if !state.token_store.consume(bearer, TokenScope::PanicAdmin) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let req: PanicControlRequest =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;

    let scope_key = req.scope.scope_key();
    let now = Utc::now().to_rfc3339();
    state
        .store
        .upsert_panic_state(PanicStateRecord {
            scope_key: scope_key.clone(),
            scope: req.scope.clone(),
            armed: true,
            reason: req.reason,
            armed_at_utc: now.clone(),
            cleared_at_utc: None,
            triggered_by: req.triggered_by,
        })
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let clients = state
        .store
        .list_clients()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut affected = 0usize;
    for mut c in clients {
        if !req
            .scope
            .matches_client(&c.client_id, c.client_group.as_deref())
        {
            continue;
        }
        affected += 1;
        if c.status != ClientStatus::Revoked {
            let policy = state
                .store
                .get_policy(&c.policy_id)
                .ok()
                .flatten()
                .unwrap_or_default();
            if policy.duress_config.effective_mode() != DuressMode::FailClosedOnly {
                c.status = ClientStatus::DuressArmed;
                c.duress_panic_armed = true;
            }
            c.updated_at_utc = now.clone();
            let _ = state.store.upsert_client(c);
        }
    }

    let mut ev = AuditEvent::new(
        AuditComponent::LanLockServer,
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

    Ok(Json(PanicControlResponse {
        status: "panic_armed",
        scope_key,
        affected_clients: affected,
    }))
}

async fn panic_clear_handler(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<PanicControlResponse>, StatusCode> {
    let bearer = extract_bearer(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
    if !state.token_store.consume(bearer, TokenScope::PanicAdmin) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let req: PanicControlRequest =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;

    let scope_key = req.scope.scope_key();
    let now = Utc::now().to_rfc3339();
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
            cleared_at_utc: Some(now.clone()),
            triggered_by: req.triggered_by,
        })
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    // US3 AS2: Affected non-revoked clients transition to non-destructive `LockedOut`
    // until explicitly re-authorized via `/v1/admin/clients/reauthorize`.
    let clients = state
        .store
        .list_clients()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let now_ms = state.monotonic_ms();
    let mut suspended = 0usize;
    for mut c in clients {
        if !req
            .scope
            .matches_client(&c.client_id, c.client_group.as_deref())
        {
            continue;
        }
        if c.status != ClientStatus::Revoked {
            c.duress_panic_armed = false;
            c.status = ClientStatus::LockedOut;
            c.locked_out_at_monotonic_ms = Some(now_ms);
            c.updated_at_utc = now.clone();
            let _ = state.store.upsert_client(c);
            suspended += 1;
        }
    }

    let mut ev = AuditEvent::new(
        AuditComponent::LanLockServer,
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

    Ok(Json(PanicControlResponse {
        status: "panic_cleared",
        scope_key,
        affected_clients: suspended,
    }))
}

async fn reauthorize_handler(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<ReauthorizeResponse>, StatusCode> {
    let bearer = extract_bearer(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
    if !state.token_store.consume(bearer, TokenScope::PanicAdmin) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let req: ReauthorizeRequest =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;

    let mut client = state
        .store
        .get_client(&req.client_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;

    if client.status == ClientStatus::Revoked {
        return Err(StatusCode::CONFLICT);
    }

    let panics = state
        .store
        .list_panic_states()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if active_panic_for_client(&panics, &client.client_id, client.client_group.as_deref()).is_some()
    {
        return Err(StatusCode::CONFLICT);
    }

    let policy = state
        .store
        .get_policy(&client.policy_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .unwrap_or_default();

    let new_status = if policy.duress_config.effective_mode() != DuressMode::FailClosedOnly {
        ClientStatus::DuressArmed
    } else {
        ClientStatus::Active
    };
    client.status = new_status;
    client.duress_panic_armed = false;
    client.strike_count = 0;
    client.soft_fail_count = 0;
    client.last_soft_fail_monotonic_ms = None;
    client.locked_out_at_monotonic_ms = None;
    client.updated_at_utc = Utc::now().to_rfc3339();
    state
        .store
        .upsert_client(client)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let mut ev = AuditEvent::new(
        AuditComponent::LanLockServer,
        Some(req.client_id),
        AuditOutcome::ClientReauthorized,
        ReasonCode::Ok.as_u16(),
        state.monotonic_ms(),
    );
    ev.verdict = Some(PolicyVerdict::Allow);
    ev.trigger_source = Some(format!("reauthorize:{}", req.triggered_by));
    state.record_audit(ev);

    Ok(Json(ReauthorizeResponse {
        status: "reauthorized",
        client_id: req.client_id,
        client_status: new_status,
    }))
}

async fn duress_policy_handler(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<AdminAckResponse>, StatusCode> {
    let bearer = extract_bearer(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
    if !state.token_store.consume(bearer, TokenScope::PolicyAdmin) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let req: DuressPolicyUpdateRequest =
        serde_json::from_slice(&body).map_err(|_| StatusCode::BAD_REQUEST)?;

    if req.soft_fail_lockout_threshold == Some(0) {
        return Err(StatusCode::BAD_REQUEST);
    }
    if let Some(expected_phrase) = req.duress_mode.confirmation_phrase() {
        if !req.breakglass_confirmed
            || req.double_confirmation_phrase.as_deref() != Some(expected_phrase)
        {
            return Err(StatusCode::BAD_REQUEST);
        }
    }

    let mut client = state
        .store
        .get_client(&req.client_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;
    let mut policy = state
        .store
        .get_policy(&client.policy_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .ok_or(StatusCode::NOT_FOUND)?;

    if let Some(group) = req.client_group {
        client.client_group = Some(group);
    }

    let now = Utc::now().to_rfc3339();
    policy.soft_fail_lockout_threshold = req.soft_fail_lockout_threshold;
    if let Some(win) = req.soft_fail_dedup_window_secs {
        policy.soft_fail_dedup_window_secs = win;
    }
    policy.duress_config.mode = req.duress_mode;
    policy.duress_config.enabled = req.duress_mode != DuressMode::FailClosedOnly;
    policy.duress_config.action = match req.duress_mode {
        DuressMode::WipeAllSlots => DuressAction::WipeAllKeyslots,
        DuressMode::FailClosedOnly | DuressMode::WipeAutounlockSlot => DuressAction::RevokeAutoSlot,
    };
    policy.duress_config.trigger_on_hostile_indicator = req.trigger_on_hostile_indicator;
    policy.duress_config.trigger_on_admin_panic = req.trigger_on_admin_panic;
    policy.duress_config.trigger_on_deadman_escalation = req.trigger_on_deadman_escalation;
    policy.duress_config.post_duress_action = req.post_duress_action;
    policy.duress_config.breakglass_confirmed = req.breakglass_confirmed;
    policy.duress_config.double_confirmed_at_utc = if req.duress_mode != DuressMode::FailClosedOnly
    {
        Some(now.clone())
    } else {
        None
    };

    state
        .store
        .upsert_policy(policy)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    if client.status != ClientStatus::Revoked && client.status != ClientStatus::LockedOut {
        client.status = if req.duress_mode != DuressMode::FailClosedOnly {
            ClientStatus::DuressArmed
        } else {
            ClientStatus::Active
        };
    }
    client.updated_at_utc = now;
    state
        .store
        .upsert_client(client)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let mut ev = AuditEvent::new(
        AuditComponent::LanLockServer,
        Some(req.client_id),
        AuditOutcome::DuressPolicyChanged,
        ReasonCode::Ok.as_u16(),
        state.monotonic_ms(),
    );
    ev.trigger_source = Some(format!("duress_mode:{:?}", req.duress_mode));
    state.record_audit(ev);

    Ok(Json(AdminAckResponse {
        status: "policy_updated",
        client_id: req.client_id,
        share_epoch: None,
    }))
}

async fn audit_export_handler(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
) -> Result<Json<AuditExportResponse>, StatusCode> {
    let bearer = extract_bearer(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
    if !state.token_store.consume(bearer, TokenScope::AuditRead) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let events = state
        .store
        .list_audits()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let audit_checkpoint = state
        .store
        .get_audit_checkpoint()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(AuditExportResponse {
        node_ed25519_pk_hex: hex::encode(state.server_sk().verifying_key().to_bytes()),
        event_count: events.len(),
        audit_checkpoint,
        events,
    }))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerIdentityInfo {
    pub server_ed25519_pk_hex: String,
    pub fingerprint_sha256: String,
    pub fingerprint_short: String,
    pub unlock_port: u16,
    pub protocol_version: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapPolicySummary {
    pub policy_id: Uuid,
    pub name: String,
    pub duress_mode: DuressMode,
    pub beacon_threshold_m: u8,
    pub beacon_total_n: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapBeaconSummary {
    pub beacon_id: String,
    pub exchange_url: String,
    pub beacon_ed25519_pk_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallerBootstrapResponse {
    pub identity: ServerIdentityInfo,
    pub default_policy_id: Option<Uuid>,
    pub policies: Vec<BootstrapPolicySummary>,
    pub beacons: Vec<BootstrapBeaconSummary>,
    pub token_id: Uuid,
    pub token_remaining_uses: Option<u32>,
    pub token_expires_in_secs: u64,
}

fn build_server_identity_info(state: &ServerRuntimeState) -> ServerIdentityInfo {
    let pk = state.server_sk().verifying_key().to_bytes();
    let fp = format_server_fingerprint_sha256(&pk);
    ServerIdentityInfo {
        server_ed25519_pk_hex: hex::encode(pk),
        fingerprint_short: format_fingerprint_short(&fp),
        fingerprint_sha256: fp,
        unlock_port: 7443,
        protocol_version: 1,
    }
}

/// Unauthenticated read-only server identity endpoint for explicit fingerprint verification (`FR-032`).
/// Operators MUST visually compare or pin `fingerprint_sha256` before proceeding (no silent blind TOFU).
async fn identity_handler(
    State(state): State<Arc<ServerRuntimeState>>,
) -> Json<ServerIdentityInfo> {
    Json(build_server_identity_info(&state))
}

/// Authenticated non-consuming installer discovery endpoint (`FR-032`, `FR-037`).
/// Validates the `Enroll` bearer token using `peek()` so testing connectivity in Anaconda never
/// burns a single-use enrollment token prior to post-install execution.
async fn bootstrap_handler(
    State(state): State<Arc<ServerRuntimeState>>,
    headers: HeaderMap,
) -> Result<Json<InstallerBootstrapResponse>, StatusCode> {
    let bearer = extract_bearer(&headers).ok_or(StatusCode::UNAUTHORIZED)?;
    let tok_summary = state
        .token_store
        .peek(bearer, TokenScope::Enroll)
        .ok_or(StatusCode::UNAUTHORIZED)?;

    let default_policy_id = state.appliance_meta().and_then(|m| m.default_policy_id);
    let policies = state
        .store
        .list_policies()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .into_iter()
        .map(|p| BootstrapPolicySummary {
            policy_id: p.policy_id,
            name: p.name,
            duress_mode: p.duress_config.effective_mode(),
            beacon_threshold_m: p.beacon_threshold_m,
            beacon_total_n: p.beacon_total_n,
        })
        .collect();
    let beacons = state
        .store
        .list_beacon_relays()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .into_iter()
        .map(|b| BootstrapBeaconSummary {
            beacon_id: b.beacon_id,
            exchange_url: b.exchange_url,
            beacon_ed25519_pk_hex: hex::encode(b.beacon_ed25519_pk),
        })
        .collect();

    Ok(Json(InstallerBootstrapResponse {
        identity: build_server_identity_info(&state),
        default_policy_id,
        policies,
        beacons,
        token_id: tok_summary.token_id,
        token_remaining_uses: tok_summary.remaining_uses,
        token_expires_in_secs: tok_summary.expires_in_secs,
    }))
}

async fn admin_auth_metrics_middleware(
    State(state): State<Arc<ServerRuntimeState>>,
    req: Request,
    next: Next,
) -> Response {
    let resp = next.run(req).await;
    if resp.status() == StatusCode::UNAUTHORIZED {
        state
            .metrics
            .record_admin_auth_failure(crate::metrics::ServerAuthSurface::AdminApi);
    }
    resp
}

pub fn build_admin_router(state: Arc<ServerRuntimeState>) -> Router {
    Router::new()
        .route("/livez", get(crate::metrics::livez_handler))
        .route("/readyz", get(crate::metrics::readyz_handler))
        .route("/v1/admin/identity", get(identity_handler))
        .route("/v1/admin/bootstrap", get(bootstrap_handler))
        .route("/v1/admin/enroll", post(enroll_handler))
        .route("/v1/admin/rotate", post(rotate_handler))
        .route("/v1/admin/revoke", post(revoke_handler))
        .route("/v1/admin/panic/arm", post(panic_arm_handler))
        .route("/v1/admin/panic/clear", post(panic_clear_handler))
        .route("/v1/admin/clients/reauthorize", post(reauthorize_handler))
        .route("/v1/admin/policy/duress", post(duress_policy_handler))
        .route("/v1/admin/audit/export", get(audit_export_handler))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            admin_auth_metrics_middleware,
        ))
        .with_state(state)
}

/// Spawn the isolated enrollment management HTTP listener (separate from `:7443` `CORE_UNLOCK_V1`).
pub async fn spawn_server_admin_http(
    bind_addr: SocketAddr,
    state: Arc<ServerRuntimeState>,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let app = build_admin_router(state);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((local_addr, handle))
}
