//! Shared WASM dispatch envelopes, Durable Object state models, constant-time token helpers,
//! at-rest credential encryption, and deterministic hash-chained audit sealing (`FR-065`, `FR-068`, `FR-070`).

use std::collections::{BTreeMap, HashMap};

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signer, SigningKey};
use ipnet::IpNet;
use lanlock_core::{
    audit::{genesis_hash_hex, AuditEvent},
    metrics::constant_time_eq,
    model::{BeaconClientRecord, PanicScope, PanicStateRecord, RemoteBeaconShare},
};
use lanlock_proto::crypto::Secret32;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Identical audit signature domain used by native `ChainedAuditSigner` so `verify_audit_chain`
/// validates Worker-exported audit chains seamlessly.
const AUDIT_SIG_DOMAIN: &[u8] = b"lanlock-audit-v1";
const WATCHDOG_SECRET_AAD_PREFIX: &[u8] = b"lanlock-watchdog-secret-v1:";

pub fn dt_from_unix_ms(ms: i64) -> DateTime<Utc> {
    DateTime::from_timestamp_millis(ms).unwrap_or(DateTime::UNIX_EPOCH)
}

pub fn sha256_token_digest(domain: &str, raw_token: &str) -> String {
    let mut h = Sha256::new();
    h.update(domain.as_bytes());
    h.update(raw_token.as_bytes());
    hex::encode(h.finalize())
}

pub fn extract_bearer(headers: &BTreeMap<String, String>) -> Option<&str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .and_then(|(_, v)| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

pub fn get_header<'a>(headers: &'a BTreeMap<String, String>, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub fn verify_secret_token(expected: &str, provided: Option<&str>) -> bool {
    let trimmed_exp = expected.trim();
    if trimmed_exp.is_empty() {
        return false;
    }
    let Some(p) = provided else {
        return false;
    };
    constant_time_eq(trimmed_exp.as_bytes(), p.as_bytes())
}

/// Seal an `AuditEvent` into the node's Ed25519 hash-chain using persisted `(last_seq, last_hash_hex)`.
pub fn seal_audit_event(
    signing_key: &SigningKey,
    last_seq: &mut u64,
    last_hash_hex: &mut String,
    mut event: AuditEvent,
) -> AuditEvent {
    let next_seq = last_seq.saturating_add(1);
    let prev = if last_hash_hex.is_empty() {
        genesis_hash_hex()
    } else {
        last_hash_hex.clone()
    };
    event.seq = next_seq;
    event.prev_hash_hex = prev;
    let hash = event.compute_entry_hash();
    let hash_hex = hex::encode(hash);
    event.entry_hash_hex = hash_hex.clone();

    let mut sig_msg = Vec::with_capacity(AUDIT_SIG_DOMAIN.len() + 32);
    sig_msg.extend_from_slice(AUDIT_SIG_DOMAIN);
    sig_msg.extend_from_slice(&hash);
    let sig = signing_key.sign(&sig_msg);
    event.node_signature_hex = Some(hex::encode(sig.to_bytes()));

    *last_seq = next_seq;
    *last_hash_hex = hash_hex;
    event
}

/// Encrypt a Watchdog target/alert credential at rest with ChaCha20-Poly1305 bound to `record_id`.
pub fn encrypt_worker_secret(
    storage_key: &Secret32,
    record_id: &Uuid,
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 12]), String> {
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let cipher = ChaCha20Poly1305::new(storage_key.as_bytes().into());
    let mut aad = Vec::with_capacity(WATCHDOG_SECRET_AAD_PREFIX.len() + 16);
    aad.extend_from_slice(WATCHDOG_SECRET_AAD_PREFIX);
    aad.extend_from_slice(record_id.as_bytes());
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| "credential encryption failed".to_string())?;
    Ok((ct, nonce))
}

/// Decrypt a Watchdog target/alert credential into a zeroizing buffer.
pub fn decrypt_worker_secret(
    storage_key: &Secret32,
    record_id: &Uuid,
    ciphertext: &[u8],
    nonce: &[u8; 12],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let cipher = ChaCha20Poly1305::new(storage_key.as_bytes().into());
    let mut aad = Vec::with_capacity(WATCHDOG_SECRET_AAD_PREFIX.len() + 16);
    aad.extend_from_slice(WATCHDOG_SECRET_AAD_PREFIX);
    aad.extend_from_slice(record_id.as_bytes());
    let pt = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| "credential decryption failed".to_string())?;
    Ok(Zeroizing::new(pt))
}

// ---------- Shared HTTP & WASM Dispatch Envelopes ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpRequestInput {
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body_b64: String,
    #[serde(default = "default_client_ip")]
    pub client_ip: String,
    #[serde(default)]
    pub client_asn: u32,
}

fn default_client_ip() -> String {
    "127.0.0.1".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpResponseOutput {
    pub status: u16,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body_b64: String,
}

impl HttpResponseOutput {
    pub fn json(status: u16, value: &serde_json::Value) -> Self {
        use base64::{engine::general_purpose::STANDARD as B64, Engine};
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_string(), "application/json".to_string());
        headers.insert("cache-control".to_string(), "no-store".to_string());
        let bytes = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
        Self {
            status,
            headers,
            body_b64: B64.encode(bytes),
        }
    }

    pub fn text(status: u16, content_type: &str, body: &str) -> Self {
        use base64::{engine::general_purpose::STANDARD as B64, Engine};
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_string(), content_type.to_string());
        headers.insert("cache-control".to_string(), "no-store".to_string());
        Self {
            status,
            headers,
            body_b64: B64.encode(body.as_bytes()),
        }
    }

    pub fn binary(status: u16, raw: &[u8]) -> Self {
        use base64::{engine::general_purpose::STANDARD as B64, Engine};
        let mut headers = BTreeMap::new();
        headers.insert(
            "content-type".to_string(),
            "application/octet-stream".to_string(),
        );
        headers.insert("cache-control".to_string(), "no-store".to_string());
        Self {
            status,
            headers,
            body_b64: B64.encode(raw),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OutboundMeta {
    TargetUpdate {
        target_id: Uuid,
        server_id: String,
        target_kind_class: String,
        desired_state: String,
        desired_epoch: u64,
        verify_url: Option<String>,
    },
    AlertWebhook {
        alert_id: Uuid,
        alert_kind: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundHttpRequest {
    pub correlation_id: String,
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body_b64: String,
    pub meta: OutboundMeta,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundHttpResult {
    pub correlation_id: String,
    pub ok: bool,
    pub status: u16,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub verified_readback: bool,
    pub meta: OutboundMeta,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BeaconWorkerSecrets {
    pub beacon_id: String,
    pub beacon_key_hex: String,
    pub storage_key_hex: String,
    pub admin_token: String,
    #[serde(default)]
    pub metrics_enabled: bool,
    #[serde(default)]
    pub metrics_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchdogWorkerSecrets {
    pub watchdog_id: String,
    pub watchdog_key_hex: String,
    pub storage_key_hex: String,
    pub admin_token: String,
    #[serde(default)]
    pub test_mode: bool,
    #[serde(default)]
    pub metrics_enabled: bool,
    #[serde(default)]
    pub metrics_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DispatchKind {
    Http,
    Alarm,
    DeliveryResults,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BeaconDispatchInput {
    pub kind: DispatchKind,
    pub now_unix_ms: i64,
    pub started_at_unix_ms: i64,
    pub secrets: BeaconWorkerSecrets,
    #[serde(default)]
    pub state_json: String,
    #[serde(default)]
    pub audits_json: Option<String>,
    #[serde(default)]
    pub http: Option<HttpRequestInput>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchdogDispatchInput {
    pub kind: DispatchKind,
    pub now_unix_ms: i64,
    pub started_at_unix_ms: i64,
    pub secrets: WatchdogWorkerSecrets,
    #[serde(default)]
    pub state_json: String,
    #[serde(default)]
    pub audits_json: Option<String>,
    #[serde(default)]
    pub http: Option<HttpRequestInput>,
    #[serde(default)]
    pub delivery_results: Vec<OutboundHttpResult>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorkerDispatchOutput {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_json: Option<String>,
    #[serde(default)]
    pub new_audits: Vec<AuditEvent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http_response: Option<HttpResponseOutput>,
    #[serde(default)]
    pub outbound_requests: Vec<OutboundHttpRequest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_alarm_unix_ms: Option<i64>,
}

// ---------- Persistent Beacon Durable Object State ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopedTokenKind {
    Enroll,
    Deadman,
    Rotate,
    Revoke,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DurableScopedToken {
    pub token_id: Uuid,
    pub scope: ScopedTokenKind,
    /// SHA-256 hex digest of `"lanlock-beacon-token-v1:" || raw_token` (never plaintext).
    pub token_hash_hex: String,
    /// `0` means unlimited uses until `expires_at_ms` or explicit revocation; `>0` decrements per use.
    pub remaining_uses: u32,
    pub unlimited_uses: bool,
    pub expires_at_ms: i64,
    pub created_at_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedBeaconChallenge {
    pub beacon_nonce_hex: String,
    pub client_id: [u8; 16],
    pub client_nonce: [u8; 32],
    pub observed_source_ip: String,
    pub observed_asn: u32,
    pub beacon_transcript_1: [u8; 32],
    pub tx_key: [u8; 32],
    pub rx_key: [u8; 32],
    pub tx_seq: u64,
    pub rx_seq: u64,
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BeaconMetricsState {
    /// `[granted, denied_panic, denied_deadman, denied_unauthorized, replay_rejected, rate_limited, error]`
    pub share_requests: [u64; 7],
    /// `[lockout_notice, wipe_autounlock_slot, wipe_all_slots]`
    pub duress_directives: [u64; 3],
    /// `[admin_api, metrics]`
    pub admin_auth_failures: [u64; 2],
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BeaconCoreState {
    pub clients: BTreeMap<String, BeaconClientRecord>,
    pub remote_shares: BTreeMap<String, RemoteBeaconShare>,
    pub panic_states: BTreeMap<String, PanicStateRecord>,
    pub scoped_tokens: Vec<DurableScopedToken>,
    pub challenges: Vec<PersistedBeaconChallenge>,
    pub rate_limits: HashMap<String, Vec<i64>>,
    pub audit_last_seq: u64,
    pub audit_last_hash_hex: String,
    pub metrics: BeaconMetricsState,
}

// ---------- Persistent Watchdog Durable Object State ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerWatchdogState {
    Armed,
    Warning,
    Maintenance,
    Tripped,
}

impl WorkerWatchdogState {
    pub fn as_str(&self) -> &'static str {
        match self {
            WorkerWatchdogState::Armed => "armed",
            WorkerWatchdogState::Warning => "warning",
            WorkerWatchdogState::Maintenance => "maintenance",
            WorkerWatchdogState::Tripped => "tripped",
        }
    }

    pub fn display_upper(&self) -> &'static str {
        match self {
            WorkerWatchdogState::Armed => "ARMED",
            WorkerWatchdogState::Warning => "WARNING",
            WorkerWatchdogState::Maintenance => "MAINTENANCE",
            WorkerWatchdogState::Tripped => "TRIPPED",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerMaintenanceRecord {
    pub started_at_utc: String,
    pub expires_at_utc: String,
    pub duration_secs: u64,
    pub expires_at_ms: i64,
    pub reason: String,
    pub activated_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerMonitoredServer {
    pub server_id: String,
    pub server_ed25519_pk: [u8; 32],
    pub silence_timeout_secs: u64,
    pub warning_threshold_pct: u8,
    #[serde(default)]
    pub allowed_cidrs: Vec<IpNet>,
    #[serde(default)]
    pub allowed_asns: Vec<u32>,
    pub state: WorkerWatchdogState,
    pub deadline_ms: i64,
    pub remaining_secs_checkpoint: u64,
    pub last_checkin_ms: Option<i64>,
    pub last_checkin_utc: Option<String>,
    pub last_checkpoint_utc: String,
    pub last_source_ip: Option<String>,
    pub warning_emitted_for_cycle: bool,
    pub canary_epoch: u64,
    pub escalate_to_duress: bool,
    pub tripped_at_utc: Option<String>,
    pub tripped_reason: Option<String>,
    pub maintenance: Option<WorkerMaintenanceRecord>,
}

impl WorkerMonitoredServer {
    pub fn warning_trigger_remaining_secs(&self) -> u64 {
        let pct = self.warning_threshold_pct.clamp(1, 99) as u64;
        let elapsed_trigger = (self.silence_timeout_secs.saturating_mul(pct)) / 100;
        self.silence_timeout_secs
            .saturating_sub(elapsed_trigger)
            .max(1)
    }

    pub fn warning_at_ms(&self) -> i64 {
        let lead_ms = (self.warning_trigger_remaining_secs() as i64).saturating_mul(1000);
        self.deadline_ms.saturating_sub(lead_ms)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WorkerTargetKind {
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
        #[serde(default)]
        server_addr: String,
        #[serde(default)]
        zone: String,
        #[serde(default)]
        record_name: String,
        #[serde(default)]
        canary_id: String,
        #[serde(default)]
        tsig_key_name: String,
        #[serde(default = "default_dns_ttl")]
        ttl: u32,
        #[serde(default)]
        use_tcp: bool,
    },
    HttpsBeacon {
        admin_base_url: String,
        scope: PanicScope,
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

impl WorkerTargetKind {
    pub fn class_label(&self) -> &'static str {
        match self {
            WorkerTargetKind::DnsCloudflare { .. }
            | WorkerTargetKind::DnsWebhook { .. }
            | WorkerTargetKind::DnsRfc2136 { .. } => "dns_txt",
            WorkerTargetKind::HttpsBeacon { .. } => "https_beacon",
            WorkerTargetKind::HttpsWebhook { .. } => "https_webhook",
        }
    }

    pub fn class_index(&self) -> usize {
        match self {
            WorkerTargetKind::DnsCloudflare { .. }
            | WorkerTargetKind::DnsWebhook { .. }
            | WorkerTargetKind::DnsRfc2136 { .. } => 0,
            WorkerTargetKind::HttpsBeacon { .. } => 1,
            WorkerTargetKind::HttpsWebhook { .. } => 2,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerDeadManTarget {
    pub target_id: Uuid,
    pub server_id: String,
    pub name: String,
    pub kind: WorkerTargetKind,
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
pub enum WorkerAlertFormat {
    GenericJson,
    Ntfy,
    Gotify,
    SlackDiscord,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerAlertWebhook {
    pub alert_id: Uuid,
    pub name: String,
    pub format: WorkerAlertFormat,
    pub endpoint_url: String,
    pub encrypted_secret: Option<Vec<u8>>,
    pub secret_nonce: Option<[u8; 12]>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerDeliveryStatus {
    Synced,
    PendingRetry,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerTargetDelivery {
    pub target_id: Uuid,
    pub server_id: String,
    pub desired_state: String,
    pub desired_epoch: u64,
    pub status: WorkerDeliveryStatus,
    pub attempt_count: u32,
    pub verified_readback: bool,
    pub next_retry_at_ms: i64,
    pub last_error: Option<String>,
    pub updated_at_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedWatchdogChallenge {
    pub challenge_id: Uuid,
    pub server_id: String,
    pub watchdog_nonce_hex: String,
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WatchdogMetricsState {
    /// `[accepted, rejected_auth, rejected_replay, rejected_source, rejected_while_tripped, rate_limited, error]`
    pub checkins: [u64; 7],
    /// `[dns_txt, https_beacon, https_webhook][success, error]`
    pub target_delivery_attempts: [[u64; 2]; 3],
    /// `[pre_trip_warning, delivery_failure][success, error]`
    pub alerts: [[u64; 2]; 2],
    /// `[admin_api, metrics]`
    pub admin_auth_failures: [u64; 2],
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WatchdogCoreState {
    pub servers: BTreeMap<String, WorkerMonitoredServer>,
    pub targets: BTreeMap<String, WorkerDeadManTarget>,
    pub alerts: BTreeMap<String, WorkerAlertWebhook>,
    pub deliveries: BTreeMap<String, WorkerTargetDelivery>,
    pub challenges: Vec<PersistedWatchdogChallenge>,
    pub rate_limits: HashMap<String, Vec<i64>>,
    pub audit_last_seq: u64,
    pub audit_last_hash_hex: String,
    pub metrics: WatchdogMetricsState,
}
