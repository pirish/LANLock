use ipnet::IpNet;
use lanlock_proto::messages::DuressActionCode;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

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
    pub client_ed25519_pk: [u8; 32],
    pub tpm_ak_pk: Option<Vec<u8>>,
    pub expected_hardware: ExpectedHardwareProfile,
    pub policy_id: Uuid,
    pub status: ClientStatus,
    pub strike_count: u32,
    pub locked_out_at_monotonic_ms: Option<u64>,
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
    pub enabled: bool,
    pub action: DuressAction,
    pub trigger_on_hostile_indicator: bool,
    pub trigger_on_admin_panic: bool,
    pub trigger_on_deadman_escalation: bool,
}

impl Default for DuressPolicyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            action: DuressAction::RevokeAutoSlot,
            trigger_on_hostile_indicator: false,
            trigger_on_admin_panic: true,
            trigger_on_deadman_escalation: false,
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
    pub duress_config: DuressPolicyConfig,
}

impl Default for AttestationPolicy {
    fn default() -> Self {
        Self {
            policy_id: Uuid::new_v4(),
            name: "default".to_string(),
            signal_rules: Vec::new(),
            group_quorums: Vec::new(),
            beacon_threshold_m: 1,
            beacon_total_n: 1,
            retry_budget_secs: 180,
            lockout_threshold: 5,
            lockout_cooldown_secs: None,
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
