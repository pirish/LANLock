use std::path::PathBuf;

use ed25519_dalek::SigningKey;
use lanlock_core::model::ExpectedHardwareProfile;
use lanlock_proto::crypto::{ed25519_sign, Secret32};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum RegistrationError {
    #[error("HTTP registration request failed: {0}")]
    Http(String),
    #[error("peer rejected registration (HTTP {0})")]
    Rejected(u16),
    #[error("missing admin URL or enrollment token for {0}")]
    MissingCredentials(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Clone, Serialize, Deserialize)]
pub struct BeaconRelayDescriptor {
    pub beacon_id: String,
    pub exchange_url: String,
    pub beacon_pk_hex: String,
}

pub struct ServerEnrollPayload {
    pub admin_url: Option<String>,
    pub token: Option<Zeroizing<String>>,
    pub client_id: Uuid,
    pub display_name: String,
    pub client_ed25519_pk_hex: String,
    pub expected_hardware: ExpectedHardwareProfile,
    pub policy_id: Option<Uuid>,
    pub share_epoch: u64,
    pub local_share: Secret32,
    pub beacons: Vec<BeaconRelayDescriptor>,
}

pub struct BeaconEnrollPayload {
    pub beacon_id: String,
    pub admin_url: Option<String>,
    pub token: Option<Zeroizing<String>>,
    pub client_id: Uuid,
    pub client_ed25519_pk_hex: String,
    pub share_index: u8,
    pub threshold_m: u8,
    pub total_n: u8,
    pub share_epoch: u64,
    pub remote_share: Secret32,
    pub allowed_asns: Vec<u32>,
    pub duress_opt_in: bool,
}

pub struct ServerRotatePayload {
    pub admin_url: Option<String>,
    pub token: Option<Zeroizing<String>>,
    pub client_id: Uuid,
    pub new_share_epoch: u64,
    pub new_local_share: Secret32,
}

pub struct BeaconRotatePayload {
    pub beacon_id: String,
    pub admin_url: Option<String>,
    pub token: Option<Zeroizing<String>>,
    pub client_id: Uuid,
    pub share_index: u8,
    pub new_share_epoch: u64,
    pub new_remote_share: Secret32,
}

/// Registration transport supporting online single-use token APIs AND `--offline-bundle` export (`FR-015`).
pub enum RegistrationClient {
    Online(OnlineTokenRegistrationClient),
    Offline(Box<OfflineBundleRegistrationClient>),
}

impl RegistrationClient {
    pub async fn register_server(
        &self,
        payload: &ServerEnrollPayload,
    ) -> Result<(), RegistrationError> {
        match self {
            Self::Online(c) => c.register_server(payload).await,
            Self::Offline(c) => c.register_server(payload),
        }
    }

    pub async fn register_beacon(
        &self,
        payload: &BeaconEnrollPayload,
    ) -> Result<(), RegistrationError> {
        match self {
            Self::Online(c) => c.register_beacon(payload).await,
            Self::Offline(c) => c.register_beacon(payload),
        }
    }

    pub async fn rotate_server(
        &self,
        payload: &ServerRotatePayload,
    ) -> Result<(), RegistrationError> {
        match self {
            Self::Online(c) => c.rotate_server(payload).await,
            Self::Offline(c) => c.rotate_server(payload),
        }
    }

    pub async fn rotate_beacon(
        &self,
        payload: &BeaconRotatePayload,
    ) -> Result<(), RegistrationError> {
        match self {
            Self::Online(c) => c.rotate_beacon(payload).await,
            Self::Offline(c) => c.rotate_beacon(payload),
        }
    }

    pub async fn revoke_server(
        &self,
        admin_url: Option<&str>,
        token: Option<&str>,
        client_id: Uuid,
    ) -> Result<(), RegistrationError> {
        match self {
            Self::Online(c) => c.revoke_server(admin_url, token, client_id).await,
            Self::Offline(c) => c.revoke_server(client_id),
        }
    }

    pub async fn revoke_beacon(
        &self,
        beacon_id: &str,
        admin_url: Option<&str>,
        token: Option<&str>,
        client_id: Uuid,
    ) -> Result<(), RegistrationError> {
        match self {
            Self::Online(c) => {
                c.revoke_beacon(beacon_id, admin_url, token, client_id)
                    .await
            }
            Self::Offline(c) => c.revoke_beacon(beacon_id, client_id),
        }
    }
}

pub struct OnlineTokenRegistrationClient {
    pub http: reqwest::Client,
}

impl OnlineTokenRegistrationClient {
    pub fn new(http: reqwest::Client) -> Self {
        Self { http }
    }

    async fn post_json<T: Serialize>(
        &self,
        base_url: &str,
        path: &str,
        token: &str,
        body: &T,
    ) -> Result<(), RegistrationError> {
        let url = format!("{}{}", base_url.trim_end_matches('/'), path);
        let payload = serde_json::to_vec(body)
            .map_err(|e| RegistrationError::Http(format!("json encode: {e}")))?;
        let resp = self
            .http
            .post(&url)
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(payload)
            .send()
            .await
            .map_err(|e| RegistrationError::Http(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(RegistrationError::Rejected(resp.status().as_u16()));
        }
        Ok(())
    }

    async fn register_server(&self, p: &ServerEnrollPayload) -> Result<(), RegistrationError> {
        let url = p
            .admin_url
            .as_deref()
            .ok_or_else(|| RegistrationError::MissingCredentials("LAN Lock server".to_string()))?;
        let tok = p.token.as_deref().ok_or_else(|| {
            RegistrationError::MissingCredentials("LAN Lock server token".to_string())
        })?;

        let share_hex = Zeroizing::new(hex::encode(p.local_share.as_bytes()));
        let body = serde_json::json!({
            "client_id": p.client_id,
            "display_name": p.display_name,
            "client_ed25519_pk_hex": p.client_ed25519_pk_hex,
            "expected_hardware": p.expected_hardware,
            "policy_id": p.policy_id,
            "share_epoch": p.share_epoch,
            "local_share_hex": &*share_hex,
            "beacons": p.beacons,
        });
        self.post_json(url, "/v1/admin/enroll", tok, &body).await
    }

    async fn register_beacon(&self, p: &BeaconEnrollPayload) -> Result<(), RegistrationError> {
        let url = p
            .admin_url
            .as_deref()
            .ok_or_else(|| RegistrationError::MissingCredentials(p.beacon_id.clone()))?;
        let tok = p.token.as_deref().ok_or_else(|| {
            RegistrationError::MissingCredentials(format!("{} token", p.beacon_id))
        })?;

        let share_hex = Zeroizing::new(hex::encode(p.remote_share.as_bytes()));
        let body = serde_json::json!({
            "client_id": p.client_id,
            "client_ed25519_pk_hex": p.client_ed25519_pk_hex,
            "share_index": p.share_index,
            "threshold_m": p.threshold_m,
            "total_n": p.total_n,
            "share_epoch": p.share_epoch,
            "remote_share_hex": &*share_hex,
            "allowed_asns": p.allowed_asns,
            "duress_opt_in": p.duress_opt_in,
        });
        self.post_json(url, "/v1/admin/enroll", tok, &body).await
    }

    async fn rotate_server(&self, p: &ServerRotatePayload) -> Result<(), RegistrationError> {
        let url = p
            .admin_url
            .as_deref()
            .ok_or_else(|| RegistrationError::MissingCredentials("LAN Lock server".to_string()))?;
        let tok = p.token.as_deref().ok_or_else(|| {
            RegistrationError::MissingCredentials("server rotate token".to_string())
        })?;
        let share_hex = Zeroizing::new(hex::encode(p.new_local_share.as_bytes()));
        let body = serde_json::json!({
            "client_id": p.client_id,
            "new_share_epoch": p.new_share_epoch,
            "new_local_share_hex": &*share_hex,
        });
        self.post_json(url, "/v1/admin/rotate", tok, &body).await
    }

    async fn rotate_beacon(&self, p: &BeaconRotatePayload) -> Result<(), RegistrationError> {
        let url = p
            .admin_url
            .as_deref()
            .ok_or_else(|| RegistrationError::MissingCredentials(p.beacon_id.clone()))?;
        let tok = p.token.as_deref().ok_or_else(|| {
            RegistrationError::MissingCredentials(format!("{} rotate token", p.beacon_id))
        })?;
        let share_hex = Zeroizing::new(hex::encode(p.new_remote_share.as_bytes()));
        let body = serde_json::json!({
            "client_id": p.client_id,
            "share_index": p.share_index,
            "new_share_epoch": p.new_share_epoch,
            "new_remote_share_hex": &*share_hex,
        });
        self.post_json(url, "/v1/admin/rotate", tok, &body).await
    }

    async fn revoke_server(
        &self,
        admin_url: Option<&str>,
        token: Option<&str>,
        client_id: Uuid,
    ) -> Result<(), RegistrationError> {
        let url = admin_url
            .ok_or_else(|| RegistrationError::MissingCredentials("LAN Lock server".to_string()))?;
        let tok = token.ok_or_else(|| {
            RegistrationError::MissingCredentials("server revoke token".to_string())
        })?;
        let body = serde_json::json!({ "client_id": client_id });
        self.post_json(url, "/v1/admin/revoke", tok, &body).await
    }

    async fn revoke_beacon(
        &self,
        beacon_id: &str,
        admin_url: Option<&str>,
        token: Option<&str>,
        client_id: Uuid,
    ) -> Result<(), RegistrationError> {
        let url = admin_url
            .ok_or_else(|| RegistrationError::MissingCredentials(beacon_id.to_string()))?;
        let tok = token.ok_or_else(|| {
            RegistrationError::MissingCredentials(format!("{beacon_id} revoke token"))
        })?;
        let body = serde_json::json!({ "client_id": client_id });
        self.post_json(url, "/v1/admin/revoke", tok, &body).await
    }
}

/// Offline registration bundle writer (`--offline-bundle <DIR>`) for air-gapped provisioning
/// and constrained ESP32 servers with no management API (`FR-015`, Principle 4).
pub struct OfflineBundleRegistrationClient {
    pub out_dir: PathBuf,
    pub client_sk: SigningKey,
}

impl OfflineBundleRegistrationClient {
    pub fn new(out_dir: PathBuf, client_sk: SigningKey) -> Self {
        Self { out_dir, client_sk }
    }

    fn write_signed_file(
        &self,
        filename: &str,
        payload_json: serde_json::Value,
    ) -> Result<(), RegistrationError> {
        std::fs::create_dir_all(&self.out_dir)?;
        let payload_str = Zeroizing::new(serde_json::to_string(&payload_json)?);
        let sig = ed25519_sign(&self.client_sk, payload_str.as_bytes());
        let envelope = serde_json::json!({
            "schema_version": 1,
            "payload": payload_json,
            "client_sig_hex": hex::encode(sig),
        });
        let path = self.out_dir.join(filename);
        std::fs::write(&path, serde_json::to_string_pretty(&envelope)?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    fn register_server(&self, p: &ServerEnrollPayload) -> Result<(), RegistrationError> {
        // Strictly contains ONLY local_share (NEVER any remote beacon share!)
        let share_hex = Zeroizing::new(hex::encode(p.local_share.as_bytes()));
        let payload = serde_json::json!({
            "action": "enroll_server",
            "client_id": p.client_id,
            "display_name": p.display_name,
            "client_ed25519_pk_hex": p.client_ed25519_pk_hex,
            "expected_hardware": p.expected_hardware,
            "policy_id": p.policy_id,
            "share_epoch": p.share_epoch,
            "local_share_hex": &*share_hex,
            "beacons": p.beacons,
        });
        self.write_signed_file("server-registration.json", payload)
    }

    fn register_beacon(&self, p: &BeaconEnrollPayload) -> Result<(), RegistrationError> {
        // Strictly contains ONLY this beacon's remote threshold share (NEVER local_share!)
        let share_hex = Zeroizing::new(hex::encode(p.remote_share.as_bytes()));
        let payload = serde_json::json!({
            "action": "enroll_beacon",
            "beacon_id": p.beacon_id,
            "client_id": p.client_id,
            "client_ed25519_pk_hex": p.client_ed25519_pk_hex,
            "share_index": p.share_index,
            "threshold_m": p.threshold_m,
            "total_n": p.total_n,
            "share_epoch": p.share_epoch,
            "remote_share_hex": &*share_hex,
            "allowed_asns": p.allowed_asns,
            "duress_opt_in": p.duress_opt_in,
        });
        self.write_signed_file(
            &format!("beacon-{}-registration.json", p.beacon_id),
            payload,
        )
    }

    fn rotate_server(&self, p: &ServerRotatePayload) -> Result<(), RegistrationError> {
        let share_hex = Zeroizing::new(hex::encode(p.new_local_share.as_bytes()));
        let payload = serde_json::json!({
            "action": "rotate_server",
            "client_id": p.client_id,
            "new_share_epoch": p.new_share_epoch,
            "new_local_share_hex": &*share_hex,
        });
        self.write_signed_file(
            &format!("server-rotate-epoch-{}.json", p.new_share_epoch),
            payload,
        )
    }

    fn rotate_beacon(&self, p: &BeaconRotatePayload) -> Result<(), RegistrationError> {
        let share_hex = Zeroizing::new(hex::encode(p.new_remote_share.as_bytes()));
        let payload = serde_json::json!({
            "action": "rotate_beacon",
            "beacon_id": p.beacon_id,
            "client_id": p.client_id,
            "share_index": p.share_index,
            "new_share_epoch": p.new_share_epoch,
            "new_remote_share_hex": &*share_hex,
        });
        self.write_signed_file(
            &format!(
                "beacon-{}-rotate-epoch-{}.json",
                p.beacon_id, p.new_share_epoch
            ),
            payload,
        )
    }

    fn revoke_server(&self, client_id: Uuid) -> Result<(), RegistrationError> {
        let payload = serde_json::json!({
            "action": "revoke_server",
            "client_id": client_id,
        });
        self.write_signed_file("server-revoke.json", payload)
    }

    fn revoke_beacon(&self, beacon_id: &str, client_id: Uuid) -> Result<(), RegistrationError> {
        let payload = serde_json::json!({
            "action": "revoke_beacon",
            "beacon_id": beacon_id,
            "client_id": client_id,
        });
        self.write_signed_file(&format!("beacon-{beacon_id}-revoke.json"), payload)
    }
}
