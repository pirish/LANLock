use ipnet::IpNet;
use lanlock_proto::messages::DuressActionCode;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Four-tier deterministic policy verdict ordered by restrictiveness (`FR-017`, `FR-024`):
/// `Allow < SoftFail < Lockout < Duress`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyVerdict {
    Allow = 0,
    SoftFail = 1,
    Lockout = 2,
    Duress = 3,
}

impl PolicyVerdict {
    pub fn most_restrictive(self, other: Self) -> Self {
        if other > self {
            other
        } else {
            self
        }
    }
}

/// Per-client duress mode (`FR-018`). Default is ALWAYS `FailClosedOnly`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DuressMode {
    #[default]
    FailClosedOnly,
    WipeAutounlockSlot,
    WipeAllSlots,
}

impl DuressMode {
    pub fn confirmation_phrase(self) -> Option<&'static str> {
        match self {
            Self::FailClosedOnly => None,
            Self::WipeAutounlockSlot => Some("CONFIRM-WIPE-AUTOUNLOCK-SLOT"),
            Self::WipeAllSlots => Some("CONFIRM-WIPE-ALL-SLOTS"),
        }
    }
}

/// Configurable post-duress host action (`FR-024`, Clarifications Q2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostDuressAction {
    ConsoleFallback,
    Halt,
    Poweroff,
}

impl PostDuressAction {
    pub fn default_for(action: DuressAction) -> Self {
        match action {
            DuressAction::RevokeAutoSlot => Self::ConsoleFallback,
            DuressAction::WipeAllKeyslots => Self::Poweroff,
        }
    }
}

/// Target scope for authenticated panic arm/clear controls (`FR-023`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PanicScope {
    Global,
    Group { group: String },
    Client { client_id: Uuid },
}

impl PanicScope {
    pub fn scope_key(&self) -> String {
        match self {
            Self::Global => "global".to_string(),
            Self::Group { group } => format!("group:{}", group.trim()),
            Self::Client { client_id } => format!("client:{client_id}"),
        }
    }

    pub fn matches_client(&self, client_id: &Uuid, client_group: Option<&str>) -> bool {
        match self {
            Self::Global => true,
            Self::Group { group } => client_group
                .map(|g| g.eq_ignore_ascii_case(group.trim()))
                .unwrap_or(false),
            Self::Client { client_id: target } => target == client_id,
        }
    }
}

/// Persistent panic control flag stored on server and/or off-site beacon (`FR-023`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PanicStateRecord {
    pub scope_key: String,
    pub scope: PanicScope,
    pub armed: bool,
    pub reason: String,
    pub armed_at_utc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleared_at_utc: Option<String>,
    pub triggered_by: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientStatus {
    Active,
    LockedOut,
    DuressArmed,
    Revoked,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedHardwareProfile {
    pub dmi_product_uuid: Option<String>,
    pub dmi_board_serial: Option<String>,
    pub nic_macs: Vec<String>,
    pub luks_volume_uuids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientIdentity {
    pub client_id: Uuid,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_group: Option<String>,
    pub client_ed25519_pk: [u8; 32],
    pub tpm_ak_pk: Option<Vec<u8>>,
    pub expected_hardware: ExpectedHardwareProfile,
    pub policy_id: Uuid,
    pub status: ClientStatus,
    pub strike_count: u32,
    pub locked_out_at_monotonic_ms: Option<u64>,
    #[serde(default)]
    pub soft_fail_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_soft_fail_monotonic_ms: Option<u64>,
    pub share_epoch: u64,
    pub duress_panic_armed: bool,
    pub created_at_utc: String,
    pub updated_at_utc: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalSecretShare {
    pub client_id: Uuid,
    pub share_epoch: u64,
    pub encrypted_share: Vec<u8>, // 48 bytes: 32-byte share + 16-byte Poly1305 tag
    pub storage_nonce: [u8; 12],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteBeaconShare {
    pub client_id: Uuid,
    pub beacon_id: String,
    pub share_index: u8,
    pub threshold_m: u8,
    pub total_n: u8,
    pub share_epoch: u64,
    pub encrypted_share: Vec<u8>,
    pub storage_nonce: [u8; 12],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalCategory {
    Hardware = 1,
    LocalLan = 2,
    ExternalNet = 3,
    OffsiteCanary = 4,
}

impl SignalCategory {
    pub fn as_code(self) -> u8 {
        self as u8
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalKey {
    TpmQuote,
    DmiProductUuid,
    DmiBoardSerial,
    LuksVolumeUuid,
    NicMac,
    LanSubnet,
    GatewayIp,
    GatewayMac,
    NtpServer,
    DnsResolver,
    LanPeerMac,
    PublicIpCidr,
    PublicAsn,
    CanaryState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleMode {
    Required,
    Optional,
    QuorumMember,
    HostileIndicator,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalRule {
    pub category: SignalCategory,
    pub signal_key: SignalKey,
    pub mode: RuleMode,
    pub allowed_values: Vec<String>,
    pub hostile_values: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategoryQuorum {
    pub category: SignalCategory,
    pub signal_keys: Vec<SignalKey>,
    pub min_matches: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DuressAction {
    RevokeAutoSlot,
    WipeAllKeyslots,
}

impl From<DuressAction> for DuressActionCode {
    fn from(a: DuressAction) -> Self {
        match a {
            DuressAction::RevokeAutoSlot => DuressActionCode::RevokeAutoSlot,
            DuressAction::WipeAllKeyslots => DuressActionCode::WipeAllKeyslots,
        }
    }
}

impl From<DuressActionCode> for DuressAction {
    fn from(c: DuressActionCode) -> Self {
        match c {
            DuressActionCode::RevokeAutoSlot => DuressAction::RevokeAutoSlot,
            DuressActionCode::WipeAllKeyslots => DuressAction::WipeAllKeyslots,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuressPolicyConfig {
    #[serde(default)]
    pub mode: DuressMode,
    pub enabled: bool,
    pub action: DuressAction,
    pub trigger_on_hostile_indicator: bool,
    pub trigger_on_admin_panic: bool,
    pub trigger_on_deadman_escalation: bool,
    #[serde(default = "default_min_hostile_for_wipe_all")]
    pub min_hostile_signals_for_wipe_all: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_duress_action: Option<PostDuressAction>,
    #[serde(default)]
    pub breakglass_confirmed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub double_confirmed_at_utc: Option<String>,
}

fn default_min_hostile_for_wipe_all() -> u8 {
    2
}

impl DuressPolicyConfig {
    /// Resolve canonical `DuressMode` while staying 100% compatible with Feature 001/002
    /// structs that set `enabled: true` + `action` without specifying `mode`.
    pub fn effective_mode(&self) -> DuressMode {
        match self.mode {
            DuressMode::WipeAutounlockSlot => DuressMode::WipeAutounlockSlot,
            DuressMode::WipeAllSlots => DuressMode::WipeAllSlots,
            DuressMode::FailClosedOnly => {
                if self.enabled {
                    match self.action {
                        DuressAction::RevokeAutoSlot => DuressMode::WipeAutounlockSlot,
                        DuressAction::WipeAllKeyslots => DuressMode::WipeAllSlots,
                    }
                } else {
                    DuressMode::FailClosedOnly
                }
            }
        }
    }

    pub fn from_mode(mode: DuressMode) -> Self {
        match mode {
            DuressMode::FailClosedOnly => Self::default(),
            DuressMode::WipeAutounlockSlot => Self {
                mode,
                enabled: true,
                action: DuressAction::RevokeAutoSlot,
                ..Self::default()
            },
            DuressMode::WipeAllSlots => Self {
                mode,
                enabled: true,
                action: DuressAction::WipeAllKeyslots,
                ..Self::default()
            },
        }
    }
}

impl Default for DuressPolicyConfig {
    fn default() -> Self {
        Self {
            mode: DuressMode::FailClosedOnly,
            enabled: false,
            action: DuressAction::RevokeAutoSlot,
            trigger_on_hostile_indicator: false,
            trigger_on_admin_panic: true,
            trigger_on_deadman_escalation: false,
            min_hostile_signals_for_wipe_all: default_min_hostile_for_wipe_all(),
            post_duress_action: None,
            breakglass_confirmed: false,
            double_confirmed_at_utc: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationPolicy {
    pub policy_id: Uuid,
    pub name: String,
    pub signal_rules: Vec<SignalRule>,
    pub group_quorums: Vec<CategoryQuorum>,
    pub beacon_threshold_m: u8,
    pub beacon_total_n: u8,
    pub retry_budget_secs: u32,
    pub lockout_threshold: u32,
    pub lockout_cooldown_secs: Option<u32>,
    /// Optional opt-in non-destructive lockout after repeated `SOFT_FAIL` boots (`FR-019`).
    /// `None` (default) guarantees transient outages never lock out a client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soft_fail_lockout_threshold: Option<u32>,
    /// Window (seconds) for deduplicating retries during a single boot attempt into 1 soft-fail strike.
    #[serde(default = "default_soft_fail_dedup_window_secs")]
    pub soft_fail_dedup_window_secs: u32,
    pub duress_config: DuressPolicyConfig,
}

fn default_soft_fail_dedup_window_secs() -> u32 {
    300
}

impl Default for AttestationPolicy {
    fn default() -> Self {
        Self {
            policy_id: crate::new_uuid_v4(),
            name: "default".to_string(),
            signal_rules: Vec::new(),
            group_quorums: Vec::new(),
            beacon_threshold_m: 1,
            beacon_total_n: 1,
            retry_budget_secs: 180,
            lockout_threshold: 5,
            lockout_cooldown_secs: None,
            soft_fail_lockout_threshold: None,
            soft_fail_dedup_window_secs: default_soft_fail_dedup_window_secs(),
            duress_config: DuressPolicyConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum DeadManState {
    ArmedOk = 1,
    Lockdown = 2,
    PanicDuress = 3,
}

impl DeadManState {
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::ArmedOk),
            2 => Some(Self::Lockdown),
            3 => Some(Self::PanicDuress),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BeaconClientStatus {
    Active,
    LockedOut,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconClientRecord {
    pub client_id: Uuid,
    pub beacon_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_group: Option<String>,
    pub client_ed25519_pk: [u8; 32],
    pub allowed_asns: Vec<u32>,
    pub allowed_cidrs: Vec<IpNet>,
    pub deadman_state: DeadManState,
    pub client_status: BeaconClientStatus,
    pub strike_count: u32,
    pub lockout_threshold: u32,
    pub lockout_cooldown_secs: Option<u32>,
    pub locked_out_at_monotonic_ms: Option<u64>,
    pub duress_opt_in: bool,
    pub duress_action: DuressAction,
    pub token_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisteredBeaconRelay {
    pub beacon_id: String,
    pub exchange_url: String,
    pub beacon_ed25519_pk: [u8; 32],
}
