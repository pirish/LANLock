use std::{net::SocketAddr, path::Path};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::model::{DuressMode, PostDuressAction};

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("config validation failed: {0}")]
    Validation(String),
    #[error("config I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("config JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityKeyMode {
    Tpm2,
    File,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetMode {
    Dhcp,
    Static,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkBootConfig {
    pub interface: String,
    pub mac_address: String,
    pub mode: NetMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub static_ip_cidr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub static_gateway: Option<String>,
    #[serde(default)]
    pub static_dns: Vec<String>,
    #[serde(default)]
    pub ntp_servers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientBeaconConfig {
    pub beacon_id: String,
    pub exchange_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin_url: Option<String>,
    pub beacon_pk_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientCanaryConfig {
    pub canary_id: String,
    pub transport: String, // "https" or "dns_txt"
    pub target: String,    // URL or domain
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_server: Option<SocketAddr>,
    pub canary_pk_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LuksKeyslotBinding {
    pub volume_uuid: String,
    pub device_path: String,
    pub luks_version: u8,
    pub cipher: String,
    pub auto_unlock_keyslot: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub breakglass_keyslot: Option<u8>,
    pub preserved_admin_keyslot: u8,
    pub share_epoch: u64,
}

/// Non-secret early-boot client configuration bundle (`/etc/lanlock/client.json`, embedded in initramfs).
/// Strictly NEVER stores split shares (`S_local`, `y_i`, `R_beacon`), `K_luks`, or recovery passphrases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientConfigBundle {
    pub schema_version: u8,
    pub client_id: Uuid,
    pub identity_key_mode: IdentityKeyMode,
    pub identity_key_path: String,
    pub server_addr: SocketAddr,
    pub server_pk_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_admin_url: Option<String>,
    pub beacons: Vec<ClientBeaconConfig>,
    pub beacon_threshold_m: u8,
    #[serde(default)]
    pub canaries: Vec<ClientCanaryConfig>,
    pub share_epoch: u64,
    pub network: NetworkBootConfig,
    pub volumes: Vec<LuksKeyslotBinding>,
    #[serde(default)]
    pub use_beacon_relay: bool,
    #[serde(default)]
    pub allow_duress_execution: bool,
    /// Local authoritative ceiling on client-side duress execution (`FR-018`). Defaults to `fail_closed_only`.
    #[serde(default)]
    pub duress_mode: DuressMode,
    /// Optional override for post-duress host action (`FR-024`); `None` uses mode-appropriate default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_duress_action: Option<PostDuressAction>,
    #[serde(default = "default_retry_budget_secs")]
    pub retry_budget_secs: u32,
    #[serde(default = "default_backoff_initial_ms")]
    pub backoff_initial_ms: u64,
    #[serde(default = "default_backoff_max_ms")]
    pub backoff_max_ms: u64,
}

fn default_retry_budget_secs() -> u32 {
    180
}

fn default_backoff_initial_ms() -> u64 {
    1000
}

fn default_backoff_max_ms() -> u64 {
    10_000
}

impl ClientConfigBundle {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.schema_version != 1 {
            return Err(ConfigError::Validation(format!(
                "unsupported schema_version {}",
                self.schema_version
            )));
        }
        if self.volumes.is_empty() {
            return Err(ConfigError::Validation(
                "at least one target LUKS volume binding is required".to_string(),
            ));
        }
        if self.beacons.is_empty() || self.beacons.len() > 16 {
            return Err(ConfigError::Validation(
                "beacons count must be in 1..=16".to_string(),
            ));
        }
        if self.beacon_threshold_m == 0 || (self.beacon_threshold_m as usize) > self.beacons.len() {
            return Err(ConfigError::Validation(format!(
                "beacon_threshold_m ({}) must be in 1..={}",
                self.beacon_threshold_m,
                self.beacons.len()
            )));
        }
        if self.retry_budget_secs < 10 || self.retry_budget_secs > 900 {
            return Err(ConfigError::Validation(
                "retry_budget_secs must be within 10..=900".to_string(),
            ));
        }
        validate_hex32(&self.server_pk_hex, "server_pk_hex")?;
        for b in &self.beacons {
            validate_hex32(&b.beacon_pk_hex, &format!("beacon {} pk", b.beacon_id))?;
        }
        if self.network.interface.trim().is_empty() {
            return Err(ConfigError::Validation(
                "network.interface must not be empty".to_string(),
            ));
        }
        if self.network.mode == NetMode::Static
            && (self.network.static_ip_cidr.is_none() || self.network.static_gateway.is_none())
        {
            return Err(ConfigError::Validation(
                "static network mode requires static_ip_cidr and static_gateway".to_string(),
            ));
        }
        Ok(())
    }

    pub fn write_to_path(&self, path: &Path) -> Result<(), ConfigError> {
        self.validate()?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)?;
        std::fs::write(path, json)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    pub fn read_from_path(path: &Path) -> Result<Self, ConfigError> {
        let raw = std::fs::read_to_string(path)?;
        let cfg: Self = serde_json::from_str(&raw)?;
        cfg.validate()?;
        Ok(cfg)
    }
}

fn validate_hex32(val: &str, field: &str) -> Result<(), ConfigError> {
    let raw = hex::decode(val)
        .map_err(|_| ConfigError::Validation(format!("{field} is not valid hex")))?;
    if raw.len() != 32 {
        return Err(ConfigError::Validation(format!(
            "{field} must decode to 32 bytes"
        )));
    }
    Ok(())
}
