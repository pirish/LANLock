use std::path::Path;

use lanlock_core::{
    audit::{verify_audit_chain_with_checkpoint, AuditCheckpoint, AuditEvent, AuditVerifyReport},
    config::ClientConfigBundle,
    model::{DuressMode, PanicScope, PostDuressAction},
};
use lanlock_proto::crypto::verifying_key_from_bytes;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum AdminOpError {
    #[error("HTTP request failed: {0}")]
    Http(String),
    #[error("remote endpoint rejected request with HTTP {0}")]
    Rejected(u16),
    #[error("invalid arguments: {0}")]
    InvalidInput(String),
    #[error("double-confirmation required before enabling destructive duress mode: {0}")]
    ConfirmationRequired(String),
    #[error("audit verification failed: {0}")]
    AuditVerification(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Deserialize)]
pub struct PanicResponse {
    pub status: String,
    pub scope_key: String,
    pub affected_clients: usize,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ReauthorizeResp {
    pub status: String,
    pub client_id: Uuid,
    pub client_status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditExportBundle {
    pub node_ed25519_pk_hex: String,
    pub event_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_checkpoint: Option<AuditCheckpoint>,
    pub events: Vec<AuditEvent>,
}

/// Parse CLI `--scope` syntax (`global`, `group:<name>`, `client:<uuid>`).
pub fn parse_panic_scope(raw: &str) -> Result<PanicScope, AdminOpError> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("global") {
        return Ok(PanicScope::Global);
    }
    if let Some(group) = trimmed.strip_prefix("group:") {
        if group.trim().is_empty() {
            return Err(AdminOpError::InvalidInput(
                "group name must not be empty".to_string(),
            ));
        }
        return Ok(PanicScope::Group {
            group: group.trim().to_string(),
        });
    }
    if let Some(cid) = trimmed.strip_prefix("client:") {
        let id = Uuid::parse_str(cid.trim())
            .map_err(|e| AdminOpError::InvalidInput(format!("invalid client UUID: {e}")))?;
        return Ok(PanicScope::Client { client_id: id });
    }
    Err(AdminOpError::InvalidInput(format!(
        "invalid scope '{raw}' (expected 'global', 'group:<name>', or 'client:<uuid>')"
    )))
}

async fn post_admin_json<T: Serialize, R: for<'de> Deserialize<'de>>(
    http: &reqwest::Client,
    target_url: &str,
    path: &str,
    token: &str,
    body: &T,
) -> Result<R, AdminOpError> {
    let url = format!("{}{}", target_url.trim_end_matches('/'), path);
    let bytes = serde_json::to_vec(body)?;
    let resp = http
        .post(&url)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(bytes)
        .send()
        .await
        .map_err(|e| AdminOpError::Http(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(AdminOpError::Rejected(resp.status().as_u16()));
    }
    let resp_bytes = resp
        .bytes()
        .await
        .map_err(|e| AdminOpError::Http(e.to_string()))?;
    Ok(serde_json::from_slice(&resp_bytes)?)
}

pub async fn panic_arm(
    http: &reqwest::Client,
    target_url: &str,
    token: &str,
    scope: PanicScope,
    reason: &str,
    triggered_by: &str,
) -> Result<PanicResponse, AdminOpError> {
    let body = serde_json::json!({
        "scope": scope,
        "reason": reason,
        "triggered_by": triggered_by,
    });
    post_admin_json(http, target_url, "/v1/admin/panic/arm", token, &body).await
}

pub async fn panic_clear(
    http: &reqwest::Client,
    target_url: &str,
    token: &str,
    scope: PanicScope,
    reason: &str,
    triggered_by: &str,
) -> Result<PanicResponse, AdminOpError> {
    let body = serde_json::json!({
        "scope": scope,
        "reason": reason,
        "triggered_by": triggered_by,
    });
    post_admin_json(http, target_url, "/v1/admin/panic/clear", token, &body).await
}

pub async fn reauthorize_client(
    http: &reqwest::Client,
    target_url: &str,
    token: &str,
    client_id: Uuid,
    triggered_by: &str,
) -> Result<ReauthorizeResp, AdminOpError> {
    let body = serde_json::json!({
        "client_id": client_id,
        "triggered_by": triggered_by,
    });
    post_admin_json(
        http,
        target_url,
        "/v1/admin/clients/reauthorize",
        token,
        &body,
    )
    .await
}

#[derive(Debug, Clone)]
pub struct DuressPolicyUpdateParams {
    pub client_id: Uuid,
    pub client_group: Option<String>,
    pub duress_mode: DuressMode,
    pub trigger_on_hostile_indicator: bool,
    pub trigger_on_admin_panic: bool,
    pub trigger_on_deadman_escalation: bool,
    pub post_duress_action: Option<PostDuressAction>,
    pub soft_fail_lockout_threshold: Option<u32>,
    pub soft_fail_dedup_window_secs: Option<u32>,
    pub breakglass_confirmed: bool,
    pub confirmation_phrase: Option<String>,
}

/// Update remote duress policy with mandatory break-glass & double-confirmation safeguards (`FR-018`)
/// and optionally synchronize the local `/etc/lanlock/client.json` ceiling.
pub async fn update_duress_policy(
    http: &reqwest::Client,
    target_url: &str,
    token: &str,
    params: &DuressPolicyUpdateParams,
    local_config_path: Option<&Path>,
) -> Result<(), AdminOpError> {
    if let Some(expected_phrase) = params.duress_mode.confirmation_phrase() {
        if !params.breakglass_confirmed {
            return Err(AdminOpError::ConfirmationRequired(
                "break-glass recovery package awareness must be confirmed (--breakglass-confirmed)"
                    .to_string(),
            ));
        }
        if params.confirmation_phrase.as_deref() != Some(expected_phrase) {
            return Err(AdminOpError::ConfirmationRequired(format!(
                "must confirm exact phrase '{expected_phrase}'"
            )));
        }
    }

    let body = serde_json::json!({
        "client_id": params.client_id,
        "client_group": params.client_group,
        "duress_mode": params.duress_mode,
        "trigger_on_hostile_indicator": params.trigger_on_hostile_indicator,
        "trigger_on_admin_panic": params.trigger_on_admin_panic,
        "trigger_on_deadman_escalation": params.trigger_on_deadman_escalation,
        "post_duress_action": params.post_duress_action,
        "soft_fail_lockout_threshold": params.soft_fail_lockout_threshold,
        "soft_fail_dedup_window_secs": params.soft_fail_dedup_window_secs,
        "breakglass_confirmed": params.breakglass_confirmed,
        "double_confirmation_phrase": params.confirmation_phrase,
    });
    let _: serde_json::Value =
        post_admin_json(http, target_url, "/v1/admin/policy/duress", token, &body).await?;

    if let Some(cfg_path) = local_config_path {
        let mut bundle = ClientConfigBundle::read_from_path(cfg_path)
            .map_err(|e| AdminOpError::InvalidInput(e.to_string()))?;
        bundle.duress_mode = params.duress_mode;
        bundle.allow_duress_execution = params.duress_mode != DuressMode::FailClosedOnly;
        bundle.post_duress_action = params.post_duress_action;
        bundle
            .write_to_path(cfg_path)
            .map_err(|e| AdminOpError::InvalidInput(e.to_string()))?;
    }

    Ok(())
}

pub async fn export_audit_log(
    http: &reqwest::Client,
    target_url: &str,
    token: &str,
) -> Result<AuditExportBundle, AdminOpError> {
    let url = format!("{}/v1/admin/audit/export", target_url.trim_end_matches('/'));
    let resp = http
        .get(&url)
        .header("authorization", format!("Bearer {token}"))
        .send()
        .await
        .map_err(|e| AdminOpError::Http(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(AdminOpError::Rejected(resp.status().as_u16()));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| AdminOpError::Http(e.to_string()))?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// Offline verification of an exported JSON audit bundle against its pinned Ed25519 node key (`FR-022`).
pub fn verify_audit_export_file(
    path: &Path,
    override_node_pk_hex: Option<&str>,
) -> Result<AuditVerifyReport, AdminOpError> {
    let raw = std::fs::read_to_string(path)?;
    let bundle: AuditExportBundle = serde_json::from_str(&raw)?;
    let pk_hex = override_node_pk_hex.unwrap_or(&bundle.node_ed25519_pk_hex);
    let pk_raw = hex::decode(pk_hex.trim())
        .map_err(|_| AdminOpError::InvalidInput("invalid node_pk_hex".to_string()))?;
    let pk_arr: [u8; 32] = pk_raw
        .try_into()
        .map_err(|_| AdminOpError::InvalidInput("node_pk_hex must be 32 bytes".to_string()))?;
    let pk = verifying_key_from_bytes(&pk_arr)
        .map_err(|e| AdminOpError::InvalidInput(format!("invalid Ed25519 verifying key: {e}")))?;
    verify_audit_chain_with_checkpoint(&bundle.events, bundle.audit_checkpoint.as_ref(), &pk)
        .map_err(|e| AdminOpError::AuditVerification(e.to_string()))
}
