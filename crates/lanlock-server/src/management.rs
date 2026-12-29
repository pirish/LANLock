//! Shared server management service boundary (`FR-047`, `U3`).
//!
//! Backed by `LocalManagementService` over `ServerRuntimeState` + SQLite WAL, and shared by:
//! 1. HTTPS Web UI HTML handlers (`webui.rs`)
//! 2. HTTPS JSON Management API (`/api/v1/mgmt/*` in `webui.rs`)
//! 3. `lanlock-tui` local-direct mode (works over SSH/serial with Web UI completely disabled)

use std::{future::Future, pin::Pin, sync::Arc, time::Duration};

use chrono::Utc;
use lanlock_core::{
    appliance::{EnrollmentDescriptor, WatchdogPairingConfig, WatchdogStatusSnapshot},
    audit::{verify_audit_chain_with_checkpoint, AuditComponent, AuditEvent, AuditOutcome},
    model::{
        AttestationPolicy, ClientIdentity, ClientStatus, DuressMode, PanicScope, PanicStateRecord,
        RegisteredBeaconRelay,
    },
    tokens::TokenScope,
};
use lanlock_proto::error::ReasonCode;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::{
    auth::{decrypt_totp_secret, verify_admin_password, verify_totp_code_at},
    backup::{export_encrypted_backup_bytes, verify_encrypted_backup_bytes, BackupVerifySummary},
    esp32::{export_esp32_bundle_bytes, DEFAULT_ESP32_KDF_ITERATIONS},
    health::{probe_all_beacons, probe_beacon_health, BeaconHealthStatus},
    metrics::{ServerAuthSurface, ServerBackupOp},
    ServerRuntimeState,
};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Error)]
pub enum ManagementError {
    #[error("authentication failed: {0}")]
    Unauthorized(String),
    #[error("account temporarily locked out for {0}s")]
    LockedOut(u64),
    #[error("validation error: {0}")]
    Validation(String),
    #[error("confirmation required: {0}")]
    ConfirmationRequired(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("internal error: {0}")]
    Internal(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthSessionInfo {
    pub username: String,
    pub session_token: String,
    pub totp_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DashboardSnapshot {
    pub server_id: String,
    pub server_ed25519_pk_hex: String,
    pub initialized: bool,
    pub total_clients: usize,
    pub active_clients: usize,
    pub locked_out_clients: usize,
    pub revoked_clients: usize,
    pub active_panics: Vec<PanicStateRecord>,
    pub beacons: Vec<RegisteredBeaconRelay>,
    pub watchdog: WatchdogStatusSnapshot,
    pub recent_audits: Vec<AuditEvent>,
    pub audit_chain_valid: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssueTokenRequest {
    pub ttl_secs: u64,
    pub max_uses: u32,
    pub server_endpoint: String,
    pub policy_id: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssueTokenResponse {
    pub token: String,
    pub descriptor: String,
    pub max_uses: u32,
    pub ttl_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientBaselinePatch {
    pub dmi_product_uuid: Option<String>,
    pub dmi_board_serial: Option<String>,
    pub nic_macs: Option<Vec<String>>,
    pub reenable_if_locked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditViewResponse {
    pub events: Vec<AuditEvent>,
    pub chain_valid: bool,
    pub chain_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertBeaconRequest {
    pub beacon_id: String,
    pub exchange_url: String,
    pub beacon_ed25519_pk_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PanicActionRequest {
    pub scope: PanicScope,
    pub reason: String,
    /// Must equal `"CONFIRM PANIC"` when arming panic mode.
    pub confirmation_phrase: String,
}

/// Shared management contract implemented by both `LocalManagementService` and `RemoteManagementService`.
pub trait ServerManagementService: Send + Sync {
    fn authenticate<'a>(
        &'a self,
        username: &'a str,
        password: &'a str,
        totp_code: Option<&'a str>,
        client_origin: &'a str,
    ) -> BoxFuture<'a, Result<AuthSessionInfo, ManagementError>>;

    fn dashboard_snapshot<'a>(
        &'a self,
    ) -> BoxFuture<'a, Result<DashboardSnapshot, ManagementError>>;

    fn list_clients<'a>(&'a self) -> BoxFuture<'a, Result<Vec<ClientIdentity>, ManagementError>>;

    fn issue_enrollment_token<'a>(
        &'a self,
        actor: &'a str,
        req: IssueTokenRequest,
    ) -> BoxFuture<'a, Result<IssueTokenResponse, ManagementError>>;

    fn set_client_status<'a>(
        &'a self,
        actor: &'a str,
        client_id: Uuid,
        status: ClientStatus,
    ) -> BoxFuture<'a, Result<ClientIdentity, ManagementError>>;

    fn update_client_baseline<'a>(
        &'a self,
        actor: &'a str,
        client_id: Uuid,
        patch: ClientBaselinePatch,
    ) -> BoxFuture<'a, Result<ClientIdentity, ManagementError>>;

    fn list_policies<'a>(
        &'a self,
    ) -> BoxFuture<'a, Result<Vec<AttestationPolicy>, ManagementError>>;

    fn upsert_policy<'a>(
        &'a self,
        actor: &'a str,
        policy: AttestationPolicy,
        confirmation_phrase: Option<&'a str>,
    ) -> BoxFuture<'a, Result<AttestationPolicy, ManagementError>>;

    fn list_audits<'a>(
        &'a self,
        limit: usize,
    ) -> BoxFuture<'a, Result<AuditViewResponse, ManagementError>>;

    fn list_beacons<'a>(
        &'a self,
    ) -> BoxFuture<'a, Result<Vec<RegisteredBeaconRelay>, ManagementError>>;

    fn upsert_beacon<'a>(
        &'a self,
        actor: &'a str,
        req: UpsertBeaconRequest,
    ) -> BoxFuture<'a, Result<RegisteredBeaconRelay, ManagementError>>;

    fn remove_beacon<'a>(
        &'a self,
        actor: &'a str,
        beacon_id: &'a str,
    ) -> BoxFuture<'a, Result<(), ManagementError>>;

    fn probe_beacons<'a>(
        &'a self,
        beacon_id: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Vec<BeaconHealthStatus>, ManagementError>>;

    fn update_watchdog_pairing<'a>(
        &'a self,
        actor: &'a str,
        cfg: WatchdogPairingConfig,
    ) -> BoxFuture<'a, Result<WatchdogStatusSnapshot, ManagementError>>;

    fn export_backup<'a>(
        &'a self,
        actor: &'a str,
        passphrase: &'a str,
    ) -> BoxFuture<'a, Result<Vec<u8>, ManagementError>>;

    fn verify_backup<'a>(
        &'a self,
        archive_bytes: &'a [u8],
        passphrase: &'a str,
    ) -> BoxFuture<'a, Result<BackupVerifySummary, ManagementError>>;

    fn export_esp32_bundle<'a>(
        &'a self,
        actor: &'a str,
        passphrase: &'a str,
        filter_client_ids: Option<Vec<Uuid>>,
    ) -> BoxFuture<'a, Result<Vec<u8>, ManagementError>>;

    fn activate_panic<'a>(
        &'a self,
        actor: &'a str,
        req: PanicActionRequest,
    ) -> BoxFuture<'a, Result<PanicStateRecord, ManagementError>>;

    fn clear_panic<'a>(
        &'a self,
        actor: &'a str,
        scope: PanicScope,
    ) -> BoxFuture<'a, Result<PanicStateRecord, ManagementError>>;
}

/// Direct local implementation backed by `ServerRuntimeState` + SQLite WAL (`FR-047`).
pub struct LocalManagementService {
    pub state: Arc<ServerRuntimeState>,
}

impl LocalManagementService {
    pub fn new(state: Arc<ServerRuntimeState>) -> Self {
        Self { state }
    }

    fn record_admin_audit(
        &self,
        client_id: Option<Uuid>,
        outcome: AuditOutcome,
        reason: ReasonCode,
        trigger_source: String,
    ) {
        let mut ev = AuditEvent::new(
            AuditComponent::LanLockServer,
            client_id,
            outcome,
            reason.as_u16(),
            self.state.monotonic_ms(),
        );
        ev.trigger_source = Some(trigger_source);
        self.state.record_audit(ev);
    }
}

impl ServerManagementService for LocalManagementService {
    fn authenticate<'a>(
        &'a self,
        username: &'a str,
        password: &'a str,
        totp_code: Option<&'a str>,
        client_origin: &'a str,
    ) -> BoxFuture<'a, Result<AuthSessionInfo, ManagementError>> {
        Box::pin(async move {
            let meta = self.state.appliance_meta().ok_or_else(|| {
                ManagementError::Unauthorized("server appliance is not initialized".to_string())
            })?;
            let sec_cfg = meta.session_security.clone();
            let throttle_key = format!("mgmt:{client_origin}:{username}");
            if let Err(rem) = self.state.login_throttle.check(&throttle_key) {
                return Err(ManagementError::LockedOut(rem));
            }

            let user_ok = username == meta.admin.username;
            let pass_ok = verify_admin_password(password, &meta.admin.password_hash);
            if !user_ok || !pass_ok {
                let locked = self
                    .state
                    .login_throttle
                    .record_failure(&throttle_key, &sec_cfg);
                self.record_admin_audit(
                    None,
                    AuditOutcome::AdminLoginFailed,
                    ReasonCode::AuthFailed,
                    format!("mgmt_login_failed:{username}:{client_origin}"),
                );
                self.state
                    .metrics
                    .record_admin_auth_failure(ServerAuthSurface::WebUi);
                if let Some(secs) = locked {
                    return Err(ManagementError::LockedOut(secs));
                }
                return Err(ManagementError::Unauthorized(
                    "invalid username or password".to_string(),
                ));
            }

            if meta.admin.totp_enabled {
                let code = totp_code.map(str::trim).unwrap_or("");
                let (ct, nonce) = match (&meta.admin.totp_secret_encrypted, meta.admin.totp_nonce) {
                    (Some(c), Some(n)) => (c, n),
                    _ => {
                        return Err(ManagementError::Internal(
                            "TOTP enabled but secret missing".to_string(),
                        ))
                    }
                };
                let secret =
                    decrypt_totp_secret(&self.state.storage_key(), ct, &nonce).map_err(|_| {
                        ManagementError::Internal("TOTP secret decrypt failed".to_string())
                    })?;
                let now_unix = Utc::now().timestamp().max(0) as u64;
                if !verify_totp_code_at(secret.as_ref(), code, now_unix) {
                    let locked = self
                        .state
                        .login_throttle
                        .record_failure(&throttle_key, &sec_cfg);
                    self.record_admin_audit(
                        None,
                        AuditOutcome::AdminLoginFailed,
                        ReasonCode::AuthFailed,
                        format!("mgmt_totp_failed:{username}:{client_origin}"),
                    );
                    if let Some(secs) = locked {
                        return Err(ManagementError::LockedOut(secs));
                    }
                    return Err(ManagementError::Unauthorized(
                        "invalid TOTP 2FA code".to_string(),
                    ));
                }
            }

            self.state.login_throttle.record_success(&throttle_key);
            let (cookie_hex, _csrf) = self.state.sessions.create(username);
            self.record_admin_audit(
                None,
                AuditOutcome::AdminLoginSuccess,
                ReasonCode::Ok,
                format!("mgmt_login_ok:{username}:{client_origin}"),
            );
            Ok(AuthSessionInfo {
                username: username.to_string(),
                session_token: cookie_hex.to_string(),
                totp_enabled: meta.admin.totp_enabled,
            })
        })
    }

    fn dashboard_snapshot<'a>(
        &'a self,
    ) -> BoxFuture<'a, Result<DashboardSnapshot, ManagementError>> {
        Box::pin(async move {
            let clients = self
                .state
                .store
                .list_clients()
                .map_err(|e| ManagementError::Internal(e.to_string()))?;
            let active_clients = clients
                .iter()
                .filter(|c| c.status == ClientStatus::Active)
                .count();
            let locked_out_clients = clients
                .iter()
                .filter(|c| c.status == ClientStatus::LockedOut)
                .count();
            let revoked_clients = clients
                .iter()
                .filter(|c| c.status == ClientStatus::Revoked)
                .count();
            let active_panics = self
                .state
                .store
                .list_panic_states()
                .unwrap_or_default()
                .into_iter()
                .filter(|p| p.armed)
                .collect();
            let beacons = self.state.store.list_beacon_relays().unwrap_or_default();
            let audits = self.state.store.list_audits().unwrap_or_default();
            let cp = self.state.store.get_audit_checkpoint().ok().flatten();
            let pk = self.state.server_sk().verifying_key();
            let audit_chain_valid =
                verify_audit_chain_with_checkpoint(&audits, cp.as_ref(), &pk).is_ok();
            let recent_audits = audits.into_iter().rev().take(25).collect();
            let watchdog = self.state.watchdog.snapshot(&self.state);
            Ok(DashboardSnapshot {
                server_id: self.state.server_id(),
                server_ed25519_pk_hex: hex::encode(pk.to_bytes()),
                initialized: self.state.is_initialized(),
                total_clients: clients.len(),
                active_clients,
                locked_out_clients,
                revoked_clients,
                active_panics,
                beacons,
                watchdog,
                recent_audits,
                audit_chain_valid,
            })
        })
    }

    fn list_clients<'a>(&'a self) -> BoxFuture<'a, Result<Vec<ClientIdentity>, ManagementError>> {
        Box::pin(async move {
            self.state
                .store
                .list_clients()
                .map_err(|e| ManagementError::Internal(e.to_string()))
        })
    }

    fn issue_enrollment_token<'a>(
        &'a self,
        actor: &'a str,
        req: IssueTokenRequest,
    ) -> BoxFuture<'a, Result<IssueTokenResponse, ManagementError>> {
        Box::pin(async move {
            if req.ttl_secs == 0 || req.max_uses == 0 {
                return Err(ManagementError::Validation(
                    "ttl_secs and max_uses must be > 0".to_string(),
                ));
            }
            let token = if req.max_uses == 1 {
                self.state
                    .token_store
                    .issue(TokenScope::Enroll, Duration::from_secs(req.ttl_secs))
                    .to_string()
            } else {
                let (_summary, tok) = self.state.token_store.issue_bounded(
                    TokenScope::Enroll,
                    Duration::from_secs(req.ttl_secs),
                    req.max_uses,
                    None,
                );
                tok.to_string()
            };
            let pk_bytes = self.state.server_sk().verifying_key().to_bytes();
            let admin_url = if req.server_endpoint.starts_with("http://")
                || req.server_endpoint.starts_with("https://")
            {
                req.server_endpoint.clone()
            } else {
                format!("https://{}", req.server_endpoint)
            };
            let unlock_addr = req
                .server_endpoint
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .to_string();
            let descriptor = EnrollmentDescriptor::new(
                admin_url,
                unlock_addr,
                &pk_bytes,
                token.clone(),
                req.policy_id,
            )
            .and_then(|d| d.encode())
            .map_err(ManagementError::Internal)?;

            self.record_admin_audit(
                None,
                AuditOutcome::EnrollmentTokenIssued,
                ReasonCode::Ok,
                format!("issue_enroll_token:by={actor}:max_uses={}", req.max_uses),
            );
            Ok(IssueTokenResponse {
                token,
                descriptor,
                max_uses: req.max_uses,
                ttl_secs: req.ttl_secs,
            })
        })
    }

    fn set_client_status<'a>(
        &'a self,
        actor: &'a str,
        client_id: Uuid,
        status: ClientStatus,
    ) -> BoxFuture<'a, Result<ClientIdentity, ManagementError>> {
        Box::pin(async move {
            let mut client = self
                .state
                .store
                .get_client(&client_id)
                .map_err(|e| ManagementError::Internal(e.to_string()))?
                .ok_or_else(|| ManagementError::NotFound(format!("client {client_id}")))?;
            client.status = status;
            if status == ClientStatus::Active {
                client.strike_count = 0;
                client.soft_fail_count = 0;
                client.locked_out_at_monotonic_ms = None;
            } else if status == ClientStatus::Revoked {
                let _ = self.state.store.delete_local_share(&client_id);
            }
            client.updated_at_utc = Utc::now().to_rfc3339();
            self.state
                .store
                .upsert_client(client.clone())
                .map_err(|e| ManagementError::Internal(e.to_string()))?;
            let audit_outcome = match status {
                ClientStatus::Active => AuditOutcome::ClientReauthorized,
                ClientStatus::LockedOut => AuditOutcome::DenyLockedOut,
                ClientStatus::Revoked => AuditOutcome::DenyRevoked,
                ClientStatus::DuressArmed => AuditOutcome::DuressPolicyChanged,
            };
            self.record_admin_audit(
                Some(client_id),
                audit_outcome,
                ReasonCode::Ok,
                format!("set_client_status:{status:?}:by={actor}"),
            );
            Ok(client)
        })
    }

    fn update_client_baseline<'a>(
        &'a self,
        actor: &'a str,
        client_id: Uuid,
        patch: ClientBaselinePatch,
    ) -> BoxFuture<'a, Result<ClientIdentity, ManagementError>> {
        Box::pin(async move {
            let mut client = self
                .state
                .store
                .get_client(&client_id)
                .map_err(|e| ManagementError::Internal(e.to_string()))?
                .ok_or_else(|| ManagementError::NotFound(format!("client {client_id}")))?;
            if let Some(dmi) = patch.dmi_product_uuid {
                client.expected_hardware.dmi_product_uuid = Some(dmi);
            }
            if let Some(board) = patch.dmi_board_serial {
                client.expected_hardware.dmi_board_serial = Some(board);
            }
            if let Some(macs) = patch.nic_macs {
                client.expected_hardware.nic_macs = macs;
            }
            if patch.reenable_if_locked && client.status == ClientStatus::LockedOut {
                client.status = ClientStatus::Active;
                client.strike_count = 0;
                client.soft_fail_count = 0;
                client.locked_out_at_monotonic_ms = None;
            }
            client.updated_at_utc = Utc::now().to_rfc3339();
            self.state
                .store
                .upsert_client(client.clone())
                .map_err(|e| ManagementError::Internal(e.to_string()))?;
            self.record_admin_audit(
                Some(client_id),
                AuditOutcome::ClientReauthorized,
                ReasonCode::Ok,
                format!("update_client_baseline:by={actor}"),
            );
            Ok(client)
        })
    }

    fn list_policies<'a>(
        &'a self,
    ) -> BoxFuture<'a, Result<Vec<AttestationPolicy>, ManagementError>> {
        Box::pin(async move {
            self.state
                .store
                .list_policies()
                .map_err(|e| ManagementError::Internal(e.to_string()))
        })
    }

    fn upsert_policy<'a>(
        &'a self,
        actor: &'a str,
        mut policy: AttestationPolicy,
        confirmation_phrase: Option<&'a str>,
    ) -> BoxFuture<'a, Result<AttestationPolicy, ManagementError>> {
        Box::pin(async move {
            let mode = policy.duress_config.effective_mode();
            if let Some(required) = mode.confirmation_phrase() {
                if confirmation_phrase.map(str::trim) != Some(required) {
                    return Err(ManagementError::ConfirmationRequired(format!(
                        "destructive duress mode {mode:?} requires confirmation phrase '{required}'"
                    )));
                }
                if mode == DuressMode::WipeAllSlots && !policy.duress_config.breakglass_confirmed {
                    return Err(ManagementError::Validation(
                        "wipe_all_slots requires breakglass_confirmed = true".to_string(),
                    ));
                }
                policy.duress_config.double_confirmed_at_utc = Some(Utc::now().to_rfc3339());
            }
            self.state
                .store
                .upsert_policy(policy.clone())
                .map_err(|e| ManagementError::Internal(e.to_string()))?;
            self.record_admin_audit(
                None,
                AuditOutcome::DuressPolicyChanged,
                ReasonCode::Ok,
                format!(
                    "upsert_policy:{}:mode={mode:?}:by={actor}",
                    policy.policy_id
                ),
            );
            Ok(policy)
        })
    }

    fn list_audits<'a>(
        &'a self,
        limit: usize,
    ) -> BoxFuture<'a, Result<AuditViewResponse, ManagementError>> {
        Box::pin(async move {
            let audits = self
                .state
                .store
                .list_audits()
                .map_err(|e| ManagementError::Internal(e.to_string()))?;
            let cp = self.state.store.get_audit_checkpoint().ok().flatten();
            let pk = self.state.server_sk().verifying_key();
            let (chain_valid, chain_error) =
                match verify_audit_chain_with_checkpoint(&audits, cp.as_ref(), &pk) {
                    Ok(_) => (true, None),
                    Err(e) => (false, Some(e.to_string())),
                };
            let take_n = if limit == 0 { audits.len() } else { limit };
            let events = audits.into_iter().rev().take(take_n).collect();
            Ok(AuditViewResponse {
                events,
                chain_valid,
                chain_error,
            })
        })
    }

    fn list_beacons<'a>(
        &'a self,
    ) -> BoxFuture<'a, Result<Vec<RegisteredBeaconRelay>, ManagementError>> {
        Box::pin(async move {
            self.state
                .store
                .list_beacon_relays()
                .map_err(|e| ManagementError::Internal(e.to_string()))
        })
    }

    fn upsert_beacon<'a>(
        &'a self,
        actor: &'a str,
        req: UpsertBeaconRequest,
    ) -> BoxFuture<'a, Result<RegisteredBeaconRelay, ManagementError>> {
        Box::pin(async move {
            if req.beacon_id.trim().is_empty() || req.exchange_url.trim().is_empty() {
                return Err(ManagementError::Validation(
                    "beacon_id and exchange_url are required".to_string(),
                ));
            }
            let pk_vec = hex::decode(req.beacon_ed25519_pk_hex.trim()).map_err(|_| {
                ManagementError::Validation("invalid beacon_ed25519_pk_hex".to_string())
            })?;
            let pk: [u8; 32] = pk_vec.try_into().map_err(|_| {
                ManagementError::Validation("beacon_ed25519_pk_hex must be 32 bytes".to_string())
            })?;
            let rec = RegisteredBeaconRelay {
                beacon_id: req.beacon_id.trim().to_string(),
                exchange_url: req.exchange_url.trim().to_string(),
                beacon_ed25519_pk: pk,
            };
            self.state
                .store
                .upsert_beacon_relay(rec.clone())
                .map_err(|e| ManagementError::Internal(e.to_string()))?;
            self.record_admin_audit(
                None,
                AuditOutcome::ClientReauthorized,
                ReasonCode::Ok,
                format!("upsert_beacon:{}:by={actor}", rec.beacon_id),
            );
            Ok(rec)
        })
    }

    fn remove_beacon<'a>(
        &'a self,
        actor: &'a str,
        beacon_id: &'a str,
    ) -> BoxFuture<'a, Result<(), ManagementError>> {
        Box::pin(async move {
            self.state
                .store
                .delete_beacon_relay(beacon_id)
                .map_err(|e| ManagementError::Internal(e.to_string()))?;
            self.record_admin_audit(
                None,
                AuditOutcome::ClientReauthorized,
                ReasonCode::Ok,
                format!("remove_beacon:{beacon_id}:by={actor}"),
            );
            Ok(())
        })
    }

    fn probe_beacons<'a>(
        &'a self,
        beacon_id: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Vec<BeaconHealthStatus>, ManagementError>> {
        Box::pin(async move {
            let relays = self
                .state
                .store
                .list_beacon_relays()
                .map_err(|e| ManagementError::Internal(e.to_string()))?;
            if let Some(id) = beacon_id {
                let target = relays
                    .into_iter()
                    .find(|r| r.beacon_id == id)
                    .ok_or_else(|| ManagementError::NotFound(format!("beacon {id}")))?;
                let st =
                    probe_beacon_health(&self.state.http_client, &target, Duration::from_secs(3))
                        .await;
                Ok(vec![st])
            } else {
                let res =
                    probe_all_beacons(&self.state.http_client, &relays, Duration::from_secs(3))
                        .await;
                self.state.metrics.update_beacon_health(res.clone());
                Ok(res)
            }
        })
    }

    fn update_watchdog_pairing<'a>(
        &'a self,
        actor: &'a str,
        cfg: WatchdogPairingConfig,
    ) -> BoxFuture<'a, Result<WatchdogStatusSnapshot, ManagementError>> {
        Box::pin(async move {
            if cfg.enabled {
                if cfg.watchdog_url.trim().is_empty() {
                    return Err(ManagementError::Validation(
                        "watchdog_url is required when enabled".to_string(),
                    ));
                }
                let pk_vec = hex::decode(cfg.watchdog_ed25519_pk_hex.trim()).map_err(|_| {
                    ManagementError::Validation("invalid watchdog_ed25519_pk_hex".to_string())
                })?;
                if pk_vec.len() != 32 {
                    return Err(ManagementError::Validation(
                        "watchdog_ed25519_pk_hex must be 32 bytes".to_string(),
                    ));
                }
            }
            let mut meta = self.state.appliance_meta().ok_or_else(|| {
                ManagementError::Internal("appliance metadata not initialized".to_string())
            })?;
            meta.watchdog = if cfg.enabled { Some(cfg.clone()) } else { None };
            meta.updated_at_utc = Utc::now().to_rfc3339();
            self.state
                .store
                .upsert_appliance_meta(meta)
                .map_err(|e| ManagementError::Internal(e.to_string()))?;
            self.record_admin_audit(
                None,
                AuditOutcome::ClientReauthorized,
                ReasonCode::Ok,
                format!("update_watchdog_pairing:enabled={}:by={actor}", cfg.enabled),
            );
            Ok(self.state.watchdog.snapshot(&self.state))
        })
    }

    fn export_backup<'a>(
        &'a self,
        actor: &'a str,
        passphrase: &'a str,
    ) -> BoxFuture<'a, Result<Vec<u8>, ManagementError>> {
        Box::pin(async move {
            let meta = self.state.appliance_meta().ok_or_else(|| {
                ManagementError::Validation(
                    "appliance metadata not initialized for backup export".to_string(),
                )
            })?;
            let (tls_cert, tls_key) = self.state.tls_pems();
            let bytes = match export_encrypted_backup_bytes(
                self.state.store.as_ref(),
                &meta,
                &self.state.server_sk(),
                &self.state.storage_key(),
                &tls_cert,
                &tls_key,
                passphrase,
            ) {
                Ok(b) => {
                    self.state
                        .metrics
                        .record_backup_op(ServerBackupOp::Export, true);
                    b
                }
                Err(e) => {
                    self.state
                        .metrics
                        .record_backup_op(ServerBackupOp::Export, false);
                    return Err(ManagementError::Validation(e.to_string()));
                }
            };
            self.record_admin_audit(
                None,
                AuditOutcome::BackupExported,
                ReasonCode::Ok,
                format!("mgmt_backup_export:by={actor}:bytes={}", bytes.len()),
            );
            Ok(bytes)
        })
    }

    fn verify_backup<'a>(
        &'a self,
        archive_bytes: &'a [u8],
        passphrase: &'a str,
    ) -> BoxFuture<'a, Result<BackupVerifySummary, ManagementError>> {
        Box::pin(async move {
            match verify_encrypted_backup_bytes(archive_bytes, passphrase) {
                Ok(s) => {
                    self.state
                        .metrics
                        .record_backup_op(ServerBackupOp::Verify, true);
                    Ok(s)
                }
                Err(e) => {
                    self.state
                        .metrics
                        .record_backup_op(ServerBackupOp::Verify, false);
                    Err(ManagementError::Validation(e.to_string()))
                }
            }
        })
    }

    fn export_esp32_bundle<'a>(
        &'a self,
        actor: &'a str,
        passphrase: &'a str,
        filter_client_ids: Option<Vec<Uuid>>,
    ) -> BoxFuture<'a, Result<Vec<u8>, ManagementError>> {
        Box::pin(async move {
            let bytes = export_esp32_bundle_bytes(
                &self.state.server_id(),
                &self.state.server_sk(),
                &self.state.storage_key(),
                self.state.store.as_ref(),
                passphrase,
                filter_client_ids.as_deref(),
                DEFAULT_ESP32_KDF_ITERATIONS,
            )
            .map_err(|e| ManagementError::Validation(e.to_string()))?;
            self.record_admin_audit(
                None,
                AuditOutcome::BackupExported,
                ReasonCode::Ok,
                format!("mgmt_esp32_export:by={actor}:bytes={}", bytes.len()),
            );
            Ok(bytes)
        })
    }

    fn activate_panic<'a>(
        &'a self,
        actor: &'a str,
        req: PanicActionRequest,
    ) -> BoxFuture<'a, Result<PanicStateRecord, ManagementError>> {
        Box::pin(async move {
            if req.confirmation_phrase.trim() != "CONFIRM PANIC" {
                return Err(ManagementError::ConfirmationRequired(
                    "panic activation requires confirmation phrase 'CONFIRM PANIC'".to_string(),
                ));
            }
            let rec = PanicStateRecord {
                scope_key: req.scope.scope_key(),
                scope: req.scope.clone(),
                armed: true,
                reason: if req.reason.trim().is_empty() {
                    "operator panic activation".to_string()
                } else {
                    req.reason.trim().to_string()
                },
                armed_at_utc: Utc::now().to_rfc3339(),
                cleared_at_utc: None,
                triggered_by: actor.to_string(),
            };
            self.state
                .store
                .upsert_panic_state(rec.clone())
                .map_err(|e| ManagementError::Internal(e.to_string()))?;
            self.record_admin_audit(
                None,
                AuditOutcome::PanicArmed,
                ReasonCode::AdminPanicActive,
                format!("mgmt_panic_activate:{}:by={actor}", rec.scope_key),
            );
            Ok(rec)
        })
    }

    fn clear_panic<'a>(
        &'a self,
        actor: &'a str,
        scope: PanicScope,
    ) -> BoxFuture<'a, Result<PanicStateRecord, ManagementError>> {
        Box::pin(async move {
            let key = scope.scope_key();
            let now = Utc::now().to_rfc3339();
            let mut rec = self
                .state
                .store
                .get_panic_state(&key)
                .map_err(|e| ManagementError::Internal(e.to_string()))?
                .unwrap_or(PanicStateRecord {
                    scope_key: key.clone(),
                    scope,
                    armed: false,
                    reason: String::new(),
                    armed_at_utc: now.clone(),
                    cleared_at_utc: Some(now.clone()),
                    triggered_by: actor.to_string(),
                });
            rec.armed = false;
            rec.cleared_at_utc = Some(now);
            self.state
                .store
                .upsert_panic_state(rec.clone())
                .map_err(|e| ManagementError::Internal(e.to_string()))?;
            self.record_admin_audit(
                None,
                AuditOutcome::PanicCleared,
                ReasonCode::Ok,
                format!("mgmt_panic_clear:{key}:by={actor}"),
            );
            Ok(rec)
        })
    }
}
