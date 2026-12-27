use std::{
    fs::OpenOptions,
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::model::{DuressAction, SignalCategory, SignalKey};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditComponent {
    LanLockServer,
    OffsiteBeacon,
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

/// Structured, compile-time redacted audit event (FR-008, FR-010).
/// Contains NO cryptographic shares, private keys, or reconstructed unlock secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub event_id: Uuid,
    pub recorded_at_utc: String,
    pub clock_synced: bool,
    pub monotonic_ms: u64,
    pub component: AuditComponent,
    pub client_id: Option<Uuid>,
    pub protocol_version: String,
    pub outcome: AuditOutcome,
    pub reason_code: u16,
    pub signal_results: Vec<SignalEvalSummary>,
    pub quorum_results: Vec<QuorumEvalSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duress_action: Option<DuressAction>,
}

impl AuditEvent {
    pub fn new(
        component: AuditComponent,
        client_id: Option<Uuid>,
        outcome: AuditOutcome,
        reason_code: u16,
        monotonic_ms: u64,
    ) -> Self {
        let now = Utc::now();
        // Treat wall-clock years < 2024 as unsynced RTC (e.g., cold-booted Pi Zero at 1970).
        let clock_synced = now.format("%Y").to_string().parse::<i32>().unwrap_or(1970) >= 2024;
        Self {
            event_id: Uuid::new_v4(),
            recorded_at_utc: now.to_rfc3339(),
            clock_synced,
            monotonic_ms,
            component,
            client_id,
            protocol_version: "1.0".to_string(),
            outcome,
            reason_code,
            signal_results: Vec::new(),
            quorum_results: Vec::new(),
            duress_action: None,
        }
    }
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

pub struct JsonlFileAuditSink {
    path: PathBuf,
    lock: Mutex<()>,
}

impl JsonlFileAuditSink {
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            lock: Mutex::new(()),
        }
    }
}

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
