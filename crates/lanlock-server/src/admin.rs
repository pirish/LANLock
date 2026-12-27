use std::{net::SocketAddr, sync::Arc};

use axum::{
    body::Bytes,
    extract::State,
    http::{header, HeaderMap, StatusCode},
    routing::post,
    Json, Router,
};
use chrono::Utc;
use lanlock_core::{
    audit::{AuditComponent, AuditEvent, AuditOutcome},
    model::{
        AttestationPolicy, ClientIdentity, ClientStatus, ExpectedHardwareProfile, LocalSecretShare,
        RegisteredBeaconRelay,
    },
    store::encrypt_share_at_rest,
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
            let default_policy = AttestationPolicy {
                policy_id: Uuid::new_v4(),
                name: format!("enrolled-{}", req.client_id),
                beacon_threshold_m: 1,
                beacon_total_n: req.beacons.len().max(1) as u8,
                ..AttestationPolicy::default()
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

    let (enc_share, storage_nonce) = encrypt_share_at_rest(
        &state.storage_key,
        &req.client_id,
        req.share_epoch,
        &local_share,
    )
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let now = Utc::now().to_rfc3339();
    state
        .store
        .upsert_client(ClientIdentity {
            client_id: req.client_id,
            display_name: req.display_name,
            client_ed25519_pk: client_pk,
            tpm_ak_pk: None,
            expected_hardware: req.expected_hardware,
            policy_id,
            status: ClientStatus::Active,
            strike_count: 0,
            locked_out_at_monotonic_ms: None,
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
    let (enc_share, storage_nonce) = encrypt_share_at_rest(
        &state.storage_key,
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

pub fn build_admin_router(state: Arc<ServerRuntimeState>) -> Router {
    Router::new()
        .route("/v1/admin/enroll", post(enroll_handler))
        .route("/v1/admin/rotate", post(rotate_handler))
        .route("/v1/admin/revoke", post(revoke_handler))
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
