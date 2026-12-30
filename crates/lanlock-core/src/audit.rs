use std::sync::{Arc, Mutex};
#[cfg(feature = "native")]
use std::{
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
};

use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

use crate::model::{DuressAction, PolicyVerdict, SignalCategory, SignalKey};

const AUDIT_SIG_DOMAIN: &[u8] = b"lanlock-audit-v1";
const AUDIT_CHECKPOINT_DOMAIN: &[u8] = b"lanlock-audit-checkpoint-v1";

pub fn genesis_hash_hex() -> String {
    "0".repeat(64)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditComponent {
    LanLockServer,
    OffsiteBeacon,
    Watchdog,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Allow,
    DenyTransientMissing,
    DenyPolicyMismatch,
    DenyAuthFailed,
    DenyLockedOut,
    DenyRevoked,
    DenyRateLimited,
    DenyDeadmanLockdown,
    DenyVersionIncompatible,
    DuressIssued,
    PanicArmed,
    PanicCleared,
    ClientReauthorized,
    DuressPolicyChanged,
    UnauthorizedAdminAccess,
    AdminLoginSuccess,
    AdminLoginFailed,
    AdminCredentialReset,
    BackupExported,
    BackupRestored,
    EnrollmentTokenIssued,
    EnrollmentTokenRevoked,
    WatchdogCheckInOk,
    WatchdogCheckInRejected,
    WatchdogWarningSent,
    WatchdogTripped,
    WatchdogMaintenanceChanged,
    WatchdogReset,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalStatus {
    Pass,
    Missing,
    Mismatch,
    HostileMatch,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalEvalSummary {
    pub category: SignalCategory,
    pub signal_key: SignalKey,
    pub status: SignalStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumEvalSummary {
    pub category: SignalCategory,
    pub matched: u8,
    pub required_k: u8,
    pub total_n: u8,
    pub passed: bool,
}

/// Structured, compile-time redacted, tamper-evident audit event (`FR-008`, `FR-022`).
/// Contains NO cryptographic shares, private keys, or reconstructed unlock secrets.
/// When chained & signed via `ChainedAuditSigner`, each entry binds `seq`, `prev_hash_hex`,
/// `entry_hash_hex`, and an Ed25519 `node_signature_hex` verifiable offline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    #[serde(default)]
    pub seq: u64,
    #[serde(default = "genesis_hash_hex")]
    pub prev_hash_hex: String,
    #[serde(default)]
    pub entry_hash_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_signature_hex: Option<String>,
    pub event_id: Uuid,
    pub recorded_at_utc: String,
    pub clock_synced: bool,
    pub monotonic_ms: u64,
    pub component: AuditComponent,
    pub client_id: Option<Uuid>,
    pub protocol_version: String,
    pub outcome: AuditOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<PolicyVerdict>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger_source: Option<String>,
    pub reason_code: u16,
    pub signal_results: Vec<SignalEvalSummary>,
    pub quorum_results: Vec<QuorumEvalSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duress_action: Option<DuressAction>,
}

/// Canonical payload hashed to produce `entry_hash_hex` (excludes `entry_hash_hex` and `node_signature_hex`).
#[derive(Serialize)]
struct CanonicalAuditBody<'a> {
    seq: u64,
    prev_hash_hex: &'a str,
    event_id: &'a Uuid,
    recorded_at_utc: &'a str,
    clock_synced: bool,
    monotonic_ms: u64,
    component: AuditComponent,
    client_id: Option<&'a Uuid>,
    protocol_version: &'a str,
    outcome: AuditOutcome,
    verdict: Option<PolicyVerdict>,
    trigger_source: Option<&'a str>,
    reason_code: u16,
    signal_results: &'a [SignalEvalSummary],
    quorum_results: &'a [QuorumEvalSummary],
    duress_action: Option<DuressAction>,
}

impl AuditEvent {
    #[cfg(not(target_arch = "wasm32"))]
    pub fn new(
        component: AuditComponent,
        client_id: Option<Uuid>,
        outcome: AuditOutcome,
        reason_code: u16,
        monotonic_ms: u64,
    ) -> Self {
        Self::new_at(
            component,
            client_id,
            outcome,
            reason_code,
            monotonic_ms,
            Utc::now(),
        )
    }

    /// Deterministic constructor using an explicitly provided UTC timestamp (required on `wasm32`
    /// where `Utc::now()` is unavailable and useful for deterministic tests).
    pub fn new_at(
        component: AuditComponent,
        client_id: Option<Uuid>,
        outcome: AuditOutcome,
        reason_code: u16,
        monotonic_ms: u64,
        now: DateTime<Utc>,
    ) -> Self {
        // Treat wall-clock years < 2024 as unsynced RTC (e.g., cold-booted Pi Zero at 1970).
        let clock_synced = now.format("%Y").to_string().parse::<i32>().unwrap_or(1970) >= 2024;
        Self {
            seq: 0,
            prev_hash_hex: genesis_hash_hex(),
            entry_hash_hex: String::new(),
            node_signature_hex: None,
            event_id: crate::new_uuid_v4(),
            recorded_at_utc: now.to_rfc3339(),
            clock_synced,
            monotonic_ms,
            component,
            client_id,
            protocol_version: "1.0".to_string(),
            outcome,
            verdict: None,
            trigger_source: None,
            reason_code,
            signal_results: Vec::new(),
            quorum_results: Vec::new(),
            duress_action: None,
        }
    }

    pub fn compute_entry_hash(&self) -> [u8; 32] {
        let body = CanonicalAuditBody {
            seq: self.seq,
            prev_hash_hex: &self.prev_hash_hex,
            event_id: &self.event_id,
            recorded_at_utc: &self.recorded_at_utc,
            clock_synced: self.clock_synced,
            monotonic_ms: self.monotonic_ms,
            component: self.component,
            client_id: self.client_id.as_ref(),
            protocol_version: &self.protocol_version,
            outcome: self.outcome,
            verdict: self.verdict,
            trigger_source: self.trigger_source.as_deref(),
            reason_code: self.reason_code,
            signal_results: &self.signal_results,
            quorum_results: &self.quorum_results,
            duress_action: self.duress_action,
        };
        let bytes = serde_json::to_vec(&body).expect("canonical audit body serializes");
        let mut hasher = Sha256::new();
        hasher.update(b"lanlock-audit-entry-v1:");
        hasher.update(&bytes);
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }
}

/// Stateful per-node hash-chain + Ed25519 audit signer (`FR-022`, Clarifications Q5).
pub struct ChainedAuditSigner {
    signing_key: SigningKey,
    state: Mutex<(u64, String)>,
}

impl ChainedAuditSigner {
    pub fn new(signing_key: SigningKey) -> Self {
        Self {
            signing_key,
            state: Mutex::new((0, genesis_hash_hex())),
        }
    }

    pub fn from_existing(signing_key: SigningKey, existing: &[AuditEvent]) -> Self {
        let (last_seq, last_hash) = existing
            .last()
            .filter(|e| e.seq > 0 && !e.entry_hash_hex.is_empty())
            .map(|e| (e.seq, e.entry_hash_hex.clone()))
            .unwrap_or_else(|| (0, genesis_hash_hex()));
        Self {
            signing_key,
            state: Mutex::new((last_seq, last_hash)),
        }
    }

    /// Assign next monotonic `seq`, bind `prev_hash_hex`, compute `entry_hash_hex`, and Ed25519-sign.
    pub fn seal(&self, mut event: AuditEvent) -> AuditEvent {
        let mut guard = self.state.lock().expect("audit signer mutex poisoned");
        let next_seq = guard.0.saturating_add(1);
        event.seq = next_seq;
        event.prev_hash_hex = guard.1.clone();

        let hash_bytes = event.compute_entry_hash();
        let hash_hex = hex::encode(hash_bytes);

        let mut msg = Vec::with_capacity(AUDIT_SIG_DOMAIN.len() + 32);
        msg.extend_from_slice(AUDIT_SIG_DOMAIN);
        msg.extend_from_slice(&hash_bytes);
        let sig = self.signing_key.sign(&msg);

        event.entry_hash_hex = hash_hex.clone();
        event.node_signature_hex = Some(hex::encode(sig.to_bytes()));

        *guard = (next_seq, hash_hex);
        event
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCheckpoint {
    pub pruned_through_seq: u64,
    pub anchor_hash_hex: String,
    pub pruned_at_utc: String,
    pub node_signature_hex: String,
}

impl AuditCheckpoint {
    fn signing_payload(pruned_through_seq: u64, anchor_hash_bytes: &[u8; 32]) -> Vec<u8> {
        let mut msg = Vec::with_capacity(AUDIT_CHECKPOINT_DOMAIN.len() + 8 + 32);
        msg.extend_from_slice(AUDIT_CHECKPOINT_DOMAIN);
        msg.extend_from_slice(&pruned_through_seq.to_be_bytes());
        msg.extend_from_slice(anchor_hash_bytes);
        msg
    }
}

/// Sign an `AuditCheckpoint` anchoring the last pruned entry's sequence and hash (`FR-031`).
#[cfg(not(target_arch = "wasm32"))]
pub fn sign_audit_checkpoint(
    signing_key: &SigningKey,
    pruned_through_seq: u64,
    anchor_hash_hex: &str,
) -> Result<AuditCheckpoint, AuditChainError> {
    sign_audit_checkpoint_at(signing_key, pruned_through_seq, anchor_hash_hex, Utc::now())
}

/// Deterministic `AuditCheckpoint` signer using an explicitly provided UTC timestamp (`wasm32`-safe).
pub fn sign_audit_checkpoint_at(
    signing_key: &SigningKey,
    pruned_through_seq: u64,
    anchor_hash_hex: &str,
    now: DateTime<Utc>,
) -> Result<AuditCheckpoint, AuditChainError> {
    let raw = hex::decode(anchor_hash_hex.trim())
        .map_err(|_| AuditChainError::InvalidCheckpointSignature)?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| AuditChainError::InvalidCheckpointSignature)?;
    let msg = AuditCheckpoint::signing_payload(pruned_through_seq, &arr);
    let sig = signing_key.sign(&msg);
    Ok(AuditCheckpoint {
        pruned_through_seq,
        anchor_hash_hex: anchor_hash_hex.to_string(),
        pruned_at_utc: now.to_rfc3339(),
        node_signature_hex: hex::encode(sig.to_bytes()),
    })
}

/// Verify an `AuditCheckpoint`'s Ed25519 signature against the issuing node's public key.
pub fn verify_audit_checkpoint(
    cp: &AuditCheckpoint,
    node_pk: &VerifyingKey,
) -> Result<(), AuditChainError> {
    let anchor_raw = hex::decode(cp.anchor_hash_hex.trim())
        .map_err(|_| AuditChainError::InvalidCheckpointSignature)?;
    let anchor_arr: [u8; 32] = anchor_raw
        .try_into()
        .map_err(|_| AuditChainError::InvalidCheckpointSignature)?;
    let sig_raw = hex::decode(cp.node_signature_hex.trim())
        .map_err(|_| AuditChainError::InvalidCheckpointSignature)?;
    let sig_arr: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| AuditChainError::InvalidCheckpointSignature)?;
    let sig = Signature::from_bytes(&sig_arr);
    let msg = AuditCheckpoint::signing_payload(cp.pruned_through_seq, &anchor_arr);
    node_pk
        .verify(&msg, &sig)
        .map_err(|_| AuditChainError::InvalidCheckpointSignature)
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AuditChainError {
    #[error("sequence gap or mismatch at index {index}: expected seq {expected}, found {found}")]
    SequenceMismatch {
        index: usize,
        expected: u64,
        found: u64,
    },
    #[error("prev_hash mismatch at seq {seq}: chain link broken")]
    PrevHashMismatch { seq: u64 },
    #[error("entry_hash mismatch at seq {seq}: entry payload tampered")]
    EntryHashMismatch { seq: u64 },
    #[error("missing node signature at seq {seq}")]
    MissingSignature { seq: u64 },
    #[error("invalid Ed25519 node signature at seq {seq}")]
    InvalidSignature { seq: u64 },
    #[error("invalid or tampered audit pruning checkpoint signature")]
    InvalidCheckpointSignature,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerifyReport {
    pub entries_verified: usize,
    pub last_seq: u64,
    pub head_hash_hex: String,
}

/// Pure offline verifier for hash-chained + Ed25519-signed node audit logs (`FR-022`).
pub fn verify_audit_chain(
    events: &[AuditEvent],
    node_pk: &VerifyingKey,
) -> Result<AuditVerifyReport, AuditChainError> {
    verify_audit_chain_with_checkpoint(events, None, node_pk)
}

/// Offline verifier supporting SD-card bounded retention via a node-signed `AuditCheckpoint` (`FR-031`).
pub fn verify_audit_chain_with_checkpoint(
    events: &[AuditEvent],
    checkpoint: Option<&AuditCheckpoint>,
    node_pk: &VerifyingKey,
) -> Result<AuditVerifyReport, AuditChainError> {
    let (mut expected_seq, mut expected_prev) = match checkpoint {
        Some(cp) => {
            verify_audit_checkpoint(cp, node_pk)?;
            (
                cp.pruned_through_seq.saturating_add(1),
                cp.anchor_hash_hex.clone(),
            )
        }
        None => (1u64, genesis_hash_hex()),
    };

    for (idx, ev) in events.iter().enumerate() {
        if ev.seq != expected_seq {
            return Err(AuditChainError::SequenceMismatch {
                index: idx,
                expected: expected_seq,
                found: ev.seq,
            });
        }
        if ev.prev_hash_hex != expected_prev {
            return Err(AuditChainError::PrevHashMismatch { seq: ev.seq });
        }

        let recomputed = ev.compute_entry_hash();
        let recomputed_hex = hex::encode(recomputed);
        if ev.entry_hash_hex != recomputed_hex {
            return Err(AuditChainError::EntryHashMismatch { seq: ev.seq });
        }

        let sig_hex = ev
            .node_signature_hex
            .as_deref()
            .ok_or(AuditChainError::MissingSignature { seq: ev.seq })?;
        let sig_bytes =
            hex::decode(sig_hex).map_err(|_| AuditChainError::InvalidSignature { seq: ev.seq })?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| AuditChainError::InvalidSignature { seq: ev.seq })?;
        let sig = Signature::from_bytes(&sig_arr);

        let mut msg = Vec::with_capacity(AUDIT_SIG_DOMAIN.len() + 32);
        msg.extend_from_slice(AUDIT_SIG_DOMAIN);
        msg.extend_from_slice(&recomputed);
        node_pk
            .verify(&msg, &sig)
            .map_err(|_| AuditChainError::InvalidSignature { seq: ev.seq })?;

        expected_prev = recomputed_hex;
        expected_seq = expected_seq.saturating_add(1);
    }

    Ok(AuditVerifyReport {
        entries_verified: events.len(),
        last_seq: expected_seq.saturating_sub(1),
        head_hash_hex: expected_prev,
    })
}

pub trait AuditSink: Send + Sync {
    fn record(&self, event: AuditEvent);
}

#[derive(Debug, Default, Clone)]
pub struct MemoryAuditSink {
    events: Arc<Mutex<Vec<AuditEvent>>>,
}

impl MemoryAuditSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> Vec<AuditEvent> {
        self.events.lock().expect("audit mutex poisoned").clone()
    }

    pub fn to_jsonl(&self) -> String {
        let events = self.snapshot();
        events
            .iter()
            .filter_map(|e| serde_json::to_string(e).ok())
            .collect::<Vec<_>>()
            .join("\n")
    }
}

impl AuditSink for MemoryAuditSink {
    fn record(&self, event: AuditEvent) {
        self.events
            .lock()
            .expect("audit mutex poisoned")
            .push(event);
    }
}

#[cfg(feature = "native")]
pub struct JsonlFileAuditSink {
    path: PathBuf,
    lock: Mutex<()>,
}

#[cfg(feature = "native")]
impl JsonlFileAuditSink {
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            lock: Mutex::new(()),
        }
    }
}

#[cfg(feature = "native")]
impl AuditSink for JsonlFileAuditSink {
    fn record(&self, event: AuditEvent) {
        let _guard = self.lock.lock().expect("audit file lock poisoned");
        if let Ok(line) = serde_json::to_string(&event) {
            if let Ok(mut f) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)
            {
                let _ = writeln!(f, "{line}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lanlock_proto::crypto::generate_ed25519_keypair;

    #[test]
    fn audit_chain_verifies_and_detects_tamper_deletion_reorder_and_wrong_key() {
        let sk = generate_ed25519_keypair();
        let pk = sk.verifying_key();
        let wrong_pk = generate_ed25519_keypair().verifying_key();

        let signer = ChainedAuditSigner::new(sk);
        let e1 = signer.seal(AuditEvent::new(
            AuditComponent::LanLockServer,
            Some(Uuid::new_v4()),
            AuditOutcome::Allow,
            0,
            100,
        ));
        let mut e2 = AuditEvent::new(
            AuditComponent::LanLockServer,
            Some(Uuid::new_v4()),
            AuditOutcome::PanicArmed,
            0x2002,
            200,
        );
        e2.verdict = Some(PolicyVerdict::Duress);
        e2.trigger_source = Some("admin_panic:global".to_string());
        let e2 = signer.seal(e2);
        let e3 = signer.seal(AuditEvent::new(
            AuditComponent::LanLockServer,
            None,
            AuditOutcome::PanicCleared,
            0,
            300,
        ));

        let chain = vec![e1.clone(), e2.clone(), e3.clone()];
        let report = verify_audit_chain(&chain, &pk).expect("valid chain verifies");
        assert_eq!(report.entries_verified, 3);
        assert_eq!(report.last_seq, 3);

        // Wrong signing key rejected
        assert_eq!(
            verify_audit_chain(&chain, &wrong_pk),
            Err(AuditChainError::InvalidSignature { seq: 1 })
        );

        // Payload modification rejected
        let mut tampered = chain.clone();
        tampered[1].reason_code = 0;
        assert_eq!(
            verify_audit_chain(&tampered, &pk),
            Err(AuditChainError::EntryHashMismatch { seq: 2 })
        );

        // Deletion / sequence gap rejected
        let deleted = vec![e1.clone(), e3.clone()];
        assert_eq!(
            verify_audit_chain(&deleted, &pk),
            Err(AuditChainError::SequenceMismatch {
                index: 1,
                expected: 2,
                found: 3
            })
        );

        // Reordering rejected
        let reordered = vec![e2.clone(), e1.clone(), e3.clone()];
        assert_eq!(
            verify_audit_chain(&reordered, &pk),
            Err(AuditChainError::SequenceMismatch {
                index: 0,
                expected: 1,
                found: 2
            })
        );

        // Signed checkpoint verifies pruned tail [e3] cleanly and rejects tampered checkpoint
        let sk_cp = generate_ed25519_keypair();
        let pk_cp = sk_cp.verifying_key();
        let signer_cp = ChainedAuditSigner::new(sk_cp.clone());
        let c1 = signer_cp.seal(AuditEvent::new(
            AuditComponent::LanLockServer,
            None,
            AuditOutcome::Allow,
            0,
            10,
        ));
        let c2 = signer_cp.seal(AuditEvent::new(
            AuditComponent::LanLockServer,
            None,
            AuditOutcome::Allow,
            0,
            20,
        ));
        let c3 = signer_cp.seal(AuditEvent::new(
            AuditComponent::LanLockServer,
            None,
            AuditOutcome::BackupExported,
            0,
            30,
        ));
        let cp = sign_audit_checkpoint(&sk_cp, c2.seq, &c2.entry_hash_hex).unwrap();
        let rep_pruned =
            verify_audit_chain_with_checkpoint(std::slice::from_ref(&c3), Some(&cp), &pk_cp)
                .unwrap();
        assert_eq!(rep_pruned.entries_verified, 1);
        assert_eq!(rep_pruned.last_seq, 3);

        // Tampered checkpoint rejected
        let mut bad_cp = cp.clone();
        bad_cp.pruned_through_seq = c1.seq;
        assert_eq!(
            verify_audit_chain_with_checkpoint(&[c3], Some(&bad_cp), &pk_cp),
            Err(AuditChainError::InvalidCheckpointSignature)
        );
    }
}
