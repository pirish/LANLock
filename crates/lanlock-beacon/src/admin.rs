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
        BeaconClientRecord, BeaconClientStatus, DeadManState, DuressAction, RemoteBeaconShare,
    },
    store::encrypt_share_at_rest,
    tokens::TokenScope,
};
use lanlock_proto::{crypto::Secret32, error::ReasonCode};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::BeaconRuntimeState;

#[derive(Deserialize)]
pub struct BeaconEnrollRequest {
    pub client_id: Uuid,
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
