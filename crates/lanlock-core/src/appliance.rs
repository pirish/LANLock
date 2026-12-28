use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const DEFAULT_AUDIT_MAX_ENTRIES: usize = 10_000;
pub const MIN_AUDIT_MAX_ENTRIES: usize = 100;

/// Pre-defined Web UI session timeout & brute-force lockout security profiles (`FR-031`, Clarifications Q5).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionSecurityPreset {
    #[default]
    Strict,
    Balanced,
    Relaxed,
    Custom,
}

/// Web UI session expiration and failed-login lockout configuration (`FR-031`).
/// Defaults strictly to `Strict`: 15m idle / 1h max / 3 consecutive failures -> 30m lockout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSecurityConfig {
    pub preset: SessionSecurityPreset,
    pub idle_timeout_secs: u64,
    pub max_lifetime_secs: u64,
    pub max_failed_logins: u32,
    pub lockout_duration_secs: u64,
}

impl SessionSecurityConfig {
    pub fn strict() -> Self {
        Self {
            preset: SessionSecurityPreset::Strict,
            idle_timeout_secs: 900,      // 15 minutes
            max_lifetime_secs: 3_600,    // 1 hour
            max_failed_logins: 3,        // 3 consecutive failures
            lockout_duration_secs: 1800, // 30 minutes
        }
    }

    pub fn balanced() -> Self {
        Self {
            preset: SessionSecurityPreset::Balanced,
            idle_timeout_secs: 1_800,   // 30 minutes
            max_lifetime_secs: 28_800,  // 8 hours
            max_failed_logins: 5,       // 5 consecutive failures
            lockout_duration_secs: 900, // 15 minutes
        }
    }

    pub fn relaxed() -> Self {
        Self {
            preset: SessionSecurityPreset::Relaxed,
            idle_timeout_secs: 7_200,   // 2 hours
            max_lifetime_secs: 86_400,  // 24 hours
            max_failed_logins: 10,      // 10 consecutive failures
            lockout_duration_secs: 300, // 5 minutes
        }
    }

    pub fn from_preset(preset: SessionSecurityPreset) -> Self {
        match preset {
            SessionSecurityPreset::Strict | SessionSecurityPreset::Custom => Self::strict(),
            SessionSecurityPreset::Balanced => Self::balanced(),
            SessionSecurityPreset::Relaxed => Self::relaxed(),
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.idle_timeout_secs < 60 {
            return Err("idle_timeout_secs must be >= 60".to_string());
        }
        if self.max_lifetime_secs < self.idle_timeout_secs {
            return Err("max_lifetime_secs must be >= idle_timeout_secs".to_string());
        }
        if self.max_failed_logins == 0 {
            return Err("max_failed_logins must be >= 1".to_string());
        }
        if self.lockout_duration_secs < 30 {
            return Err("lockout_duration_secs must be >= 30".to_string());
        }
        Ok(())
    }
}

impl Default for SessionSecurityConfig {
    fn default() -> Self {
        Self::strict()
    }
}

/// Single v1 administrator account stored only as a salted Argon2id PHC hash + optional encrypted TOTP secret (`FR-025`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminAccountRecord {
    pub username: String,
    pub password_hash: String,
    #[serde(default)]
    pub totp_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_secret_encrypted: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_nonce: Option<[u8; 12]>,
    pub updated_at_utc: String,
}

/// Durable metadata describing an initialized LAN Lock server appliance (`FR-024`, `FR-025`, `FR-031`).
/// Secret seeds (`server_ed25519_seed`, `storage_key`) and TLS private key live in `0600` files or
/// encrypted `.llbak` backups, never in plaintext logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplianceMetaRecord {
    pub schema_version: u8,
    pub server_id: String,
    pub initialized: bool,
    pub admin: AdminAccountRecord,
    #[serde(default)]
    pub session_security: SessionSecurityConfig,
    #[serde(default = "default_audit_max_entries")]
    pub audit_max_entries: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_policy_id: Option<Uuid>,
    pub created_at_utc: String,
    pub updated_at_utc: String,
}

fn default_audit_max_entries() -> usize {
    DEFAULT_AUDIT_MAX_ENTRIES
}
