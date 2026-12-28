use ipnet::IpNet;
use lanlock_core::model::PanicScope;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const MIN_PRODUCTION_SILENCE_SECS: u64 = 60;
pub const MIN_PRODUCTION_MAINTENANCE_SECS: u64 = 60;
pub const MAX_MAINTENANCE_SECS: u64 = 7 * 24 * 3600; // 7 days

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchdogState {
    Armed,
    Warning,
    Maintenance,
    Tripped,
}

impl WatchdogState {
    pub fn as_str(&self) -> &'static str {
        match self {
            WatchdogState::Armed => "armed",
            WatchdogState::Warning => "warning",
            WatchdogState::Maintenance => "maintenance",
            WatchdogState::Tripped => "tripped",
        }
    }

    pub fn display_upper(&self) -> &'static str {
        match self {
            WatchdogState::Armed => "ARMED",
            WatchdogState::Warning => "WARNING",
            WatchdogState::Maintenance => "MAINTENANCE",
            WatchdogState::Tripped => "TRIPPED",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchdogVerdict {
    ArmedOk,
    Maintenance,
    LockedDown,
}

impl WatchdogVerdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            WatchdogVerdict::ArmedOk => "armed_ok",
            WatchdogVerdict::Maintenance => "maintenance",
            WatchdogVerdict::LockedDown => "locked_down",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchdogMetaRecord {
    pub schema_version: u8,
    pub watchdog_id: String,
    pub admin_token_hash: String,
    #[serde(default)]
    pub test_mode: bool,
    pub created_at_utc: String,
    pub updated_at_utc: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceWindowRecord {
    pub started_at_utc: String,
    pub expires_at_utc: String,
    pub duration_secs: u64,
    pub remaining_secs_checkpoint: u64,
    pub reason: String,
    pub activated_by: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitoredServerRecord {
    pub server_id: String,
    pub server_ed25519_pk: [u8; 32],
    #[serde(default)]
    pub allowed_cidrs: Vec<IpNet>,
    #[serde(default)]
    pub allowed_asns: Vec<u32>,
    pub silence_timeout_secs: u64,
    pub warning_threshold_pct: u8,
    /// Strictly opt-in (`FR-042`, Principle 3): false by default so silence trips are non-destructive.
    #[serde(default)]
    pub escalate_to_duress: bool,
    pub state: WatchdogState,
    pub remaining_secs_checkpoint: u64,
    pub last_checkpoint_utc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checkin_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_source_ip: Option<String>,
    pub canary_epoch: u64,
    #[serde(default)]
    pub warning_emitted_for_cycle: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintenance: Option<MaintenanceWindowRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tripped_at_utc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tripped_reason: Option<String>,
}

impl MonitoredServerRecord {
    pub fn warning_trigger_remaining_secs(&self) -> u64 {
        let pct = u64::from(self.warning_threshold_pct.clamp(1, 99));
        let elapsed_threshold = (self.silence_timeout_secs * pct) / 100;
        self.silence_timeout_secs.saturating_sub(elapsed_threshold)
    }

    pub fn validate(&self, test_mode: bool) -> Result<(), String> {
        if self.server_id.trim().is_empty() {
            return Err("server_id must not be empty".to_string());
        }
        let min_secs = if test_mode {
            1
        } else {
            MIN_PRODUCTION_SILENCE_SECS
        };
        if self.silence_timeout_secs < min_secs {
            return Err(format!(
                "silence_timeout_secs ({}) must be >= {min_secs}s",
                self.silence_timeout_secs
            ));
        }
        if self.warning_threshold_pct == 0 || self.warning_threshold_pct >= 100 {
            return Err("warning_threshold_pct must be between 1 and 99".to_string());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DeadManTargetKind {
    DnsCloudflare {
        api_base_url: String,
        zone_id: String,
        record_id: String,
        record_name: String,
        canary_id: String,
        #[serde(default = "default_dns_ttl")]
        ttl: u32,
    },
    DnsWebhook {
        endpoint_url: String,
        record_name: String,
        canary_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        verify_url: Option<String>,
    },
    DnsRfc2136 {
        server_addr: String,
        zone: String,
        record_name: String,
        canary_id: String,
        tsig_key_name: String,
        #[serde(default = "default_dns_ttl")]
        ttl: u32,
        #[serde(default = "default_use_tcp")]
        use_tcp: bool,
    },
    HttpsBeacon {
        admin_base_url: String,
        scope: PanicScope,
        /// Must also have `server.escalate_to_duress == true` AND client `duress_opt_in == true`.
        #[serde(default)]
        allow_duress_escalation: bool,
    },
    HttpsWebhook {
        endpoint_url: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        verify_url: Option<String>,
    },
}

fn default_dns_ttl() -> u32 {
    60
}

fn default_use_tcp() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadManTargetRecord {
    pub target_id: Uuid,
    pub server_id: String,
    pub name: String,
    pub kind: DeadManTargetKind,
    /// ChaCha20-Poly1305 encrypted credential (API token, TSIG base64 secret, or bearer token).
    pub encrypted_secret: Vec<u8>,
    pub secret_nonce: [u8; 12],
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesiredTargetState {
    Active,
    LockedDown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryStatus {
    Synced,
    PendingRetry,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetDeliveryRecord {
    pub target_id: Uuid,
    pub server_id: String,
    pub desired_state: DesiredTargetState,
    pub desired_epoch: u64,
    pub status: DeliveryStatus,
    pub attempt_count: u32,
    pub verified_readback: bool,
    pub next_retry_after_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub updated_at_utc: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertWebhookFormat {
    GenericJson,
    Ntfy,
    Gotify,
    SlackDiscord,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertWebhookRecord {
    pub alert_id: Uuid,
    pub name: String,
    pub endpoint_url: String,
    pub format: AlertWebhookFormat,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_secret: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_nonce: Option<[u8; 12]>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}
