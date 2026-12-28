use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

pub const DEFAULT_AUDIT_MAX_ENTRIES: usize = 10_000;
pub const MIN_AUDIT_MAX_ENTRIES: usize = 100;
pub const ENROLLMENT_DESCRIPTOR_PREFIX: &str = "LLDESC1:";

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

/// Optional LAN Lock Server pairing configuration for the standalone Watchdog (`FR-036`, `FR-037`, `FR-044`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchdogPairingConfig {
    pub enabled: bool,
    pub watchdog_url: String,
    pub watchdog_ed25519_pk_hex: String,
    #[serde(default = "default_watchdog_heartbeat_secs")]
    pub heartbeat_interval_secs: u64,
    /// Optional short grace window (default `0s` = strict fail-closed) for recent verified `ARMED_OK`
    /// responses when the Watchdog is temporarily unreachable. NEVER overrides `LOCKED_DOWN`.
    #[serde(default)]
    pub cached_grace_secs: u64,
    #[serde(default = "default_watchdog_request_timeout_ms")]
    pub request_timeout_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_bundle_pem_path: Option<String>,
}

fn default_watchdog_heartbeat_secs() -> u64 {
    300
}

fn default_watchdog_request_timeout_ms() -> u64 {
    2_000
}

impl Default for WatchdogPairingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            watchdog_url: String::new(),
            watchdog_ed25519_pk_hex: String::new(),
            heartbeat_interval_secs: default_watchdog_heartbeat_secs(),
            cached_grace_secs: 0,
            request_timeout_ms: default_watchdog_request_timeout_ms(),
            ca_bundle_pem_path: None,
        }
    }
}

/// Read-only Watchdog telemetry surfaced in the LAN Lock Server Web UI (`FR-044`).
/// Strictly observational: NEVER holds Watchdog admin credentials or exposes reset/snooze actions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchdogStatusSnapshot {
    pub paired: bool,
    pub watchdog_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_verified_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canary_epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watchdog: Option<WatchdogPairingConfig>,
    pub created_at_utc: String,
    pub updated_at_utc: String,
}

fn default_audit_max_entries() -> usize {
    DEFAULT_AUDIT_MAX_ENTRIES
}

/// Format the canonical server Ed25519 public key fingerprint as `SHA256:<64-lower-hex>` (`FR-032`).
pub fn format_server_fingerprint_sha256(ed25519_pk: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(ed25519_pk);
    format!("SHA256:{}", hex::encode(hasher.finalize()))
}

/// Format a human-friendly colon-separated uppercase prefix (`AB:CD:EF:...`) for visual confirmation.
pub fn format_fingerprint_short(fingerprint_sha256: &str) -> String {
    let hex_body = fingerprint_sha256
        .strip_prefix("SHA256:")
        .or_else(|| fingerprint_sha256.strip_prefix("sha256:"))
        .unwrap_or(fingerprint_sha256);
    let prefix: String = hex_body
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(16)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    prefix
        .as_bytes()
        .chunks(2)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join(":")
}

/// Compact `LLDESC1:<base64url>` bootstrap descriptor for zero-typo interactive/Kickstart setup (`FR-032`).
/// Sensitive because it embeds `enroll_token`; MUST be scrubbed from post-install artifacts (`FR-035`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentDescriptor {
    pub v: u8,
    pub server_admin_url: String,
    pub server_unlock_addr: String,
    pub server_pk_hex: String,
    pub server_fp_sha256: String,
    pub enroll_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<Uuid>,
}

impl EnrollmentDescriptor {
    pub fn new(
        server_admin_url: String,
        server_unlock_addr: String,
        server_pk: &[u8; 32],
        enroll_token: String,
        policy_id: Option<Uuid>,
    ) -> Result<Self, String> {
        let desc = Self {
            v: 1,
            server_admin_url,
            server_unlock_addr,
            server_pk_hex: hex::encode(server_pk),
            server_fp_sha256: format_server_fingerprint_sha256(server_pk),
            enroll_token: enroll_token.trim().to_ascii_lowercase(),
            policy_id,
        };
        desc.validate()?;
        Ok(desc)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.v != 1 {
            return Err(format!("unsupported descriptor version {}", self.v));
        }
        if !(self.server_admin_url.starts_with("https://")
            || self.server_admin_url.starts_with("http://"))
        {
            return Err("server_admin_url must start with https:// or http://".to_string());
        }
        if !self.server_unlock_addr.contains(':') {
            return Err("server_unlock_addr must be host:port".to_string());
        }
        let pk_bytes = hex::decode(self.server_pk_hex.trim())
            .map_err(|_| "server_pk_hex must be valid hex".to_string())?;
        let pk_arr: [u8; 32] = pk_bytes
            .try_into()
            .map_err(|_| "server_pk_hex must be 32 bytes (64 hex chars)".to_string())?;
        let expected_fp = format_server_fingerprint_sha256(&pk_arr);
        if !self
            .server_fp_sha256
            .trim()
            .eq_ignore_ascii_case(&expected_fp)
        {
            return Err(
                "descriptor server_fp_sha256 does not match SHA-256 of server_pk_hex".to_string(),
            );
        }
        let tok_bytes = hex::decode(self.enroll_token.trim())
            .map_err(|_| "enroll_token must be valid hex".to_string())?;
        if tok_bytes.len() != 32 {
            return Err("enroll_token must be 32 bytes (64 hex chars)".to_string());
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<String, String> {
        self.validate()?;
        let json = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        Ok(format!(
            "{ENROLLMENT_DESCRIPTOR_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(json)
        ))
    }

    pub fn decode(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let body = trimmed
            .strip_prefix(ENROLLMENT_DESCRIPTOR_PREFIX)
            .ok_or_else(|| format!("descriptor must start with {ENROLLMENT_DESCRIPTOR_PREFIX}"))?;
        let bytes = URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|e| format!("invalid base64url descriptor: {e}"))?;
        let desc: Self =
            serde_json::from_slice(&bytes).map_err(|e| format!("invalid descriptor JSON: {e}"))?;
        desc.validate()?;
        Ok(desc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enrollment_descriptor_roundtrip_and_tamper_rejection() {
        let pk = [0x42u8; 32];
        let token = hex::encode([0xABu8; 32]);
        let pid = Uuid::new_v4();
        let desc = EnrollmentDescriptor::new(
            "https://192.168.10.50:8443".to_string(),
            "192.168.10.50:7443".to_string(),
            &pk,
            token.clone(),
            Some(pid),
        )
        .expect("valid descriptor");

        let encoded = desc.encode().expect("encode");
        assert!(encoded.starts_with(ENROLLMENT_DESCRIPTOR_PREFIX));
        let decoded = EnrollmentDescriptor::decode(&encoded).expect("decode");
        assert_eq!(decoded, desc);
        assert_eq!(format_fingerprint_short(&desc.server_fp_sha256).len(), 23);

        // Tampered fingerprint must fail validation
        let mut bad = desc.clone();
        bad.server_fp_sha256 = format!("SHA256:{}", "0".repeat(64));
        assert!(bad.validate().is_err());
        let bad_json = serde_json::to_vec(&bad).unwrap();
        let bad_raw = format!(
            "{ENROLLMENT_DESCRIPTOR_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(bad_json)
        );
        assert!(EnrollmentDescriptor::decode(&bad_raw).is_err());
    }
}
