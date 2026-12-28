use std::{collections::HashMap, path::Path, sync::Mutex};

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use lanlock_core::audit::AuditEvent;
use lanlock_proto::crypto::Secret32;
use rand_core::{OsRng, RngCore};
use rusqlite::{params, Connection, OptionalExtension};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::model::{
    AlertWebhookRecord, DeadManTargetRecord, MonitoredServerRecord, TargetDeliveryRecord,
    WatchdogMetaRecord,
};

const SECRET_AAD_PREFIX: &[u8] = b"lanlock-watchdog-secret-v1:";

#[derive(Debug, Error)]
pub enum WatchdogStoreError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("secret encryption/decryption failed")]
    Crypto,
}

/// Encrypt a target or alert webhook credential at rest with ChaCha20-Poly1305 (`FR-039`, Principle 2).
pub fn encrypt_watchdog_secret(
    storage_key: &Secret32,
    record_id: &Uuid,
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 12]), WatchdogStoreError> {
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let mut aad = Vec::with_capacity(SECRET_AAD_PREFIX.len() + 16);
    aad.extend_from_slice(SECRET_AAD_PREFIX);
    aad.extend_from_slice(record_id.as_bytes());

    let cipher = ChaCha20Poly1305::new(storage_key.as_bytes().into());
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| WatchdogStoreError::Crypto)?;
    Ok((ct, nonce))
}

/// Decrypt an at-rest target or alert webhook credential into `Zeroizing<Vec<u8>>`.
pub fn decrypt_watchdog_secret(
    storage_key: &Secret32,
    record_id: &Uuid,
    ciphertext: &[u8],
    nonce: &[u8; 12],
) -> Result<Zeroizing<Vec<u8>>, WatchdogStoreError> {
    let mut aad = Vec::with_capacity(SECRET_AAD_PREFIX.len() + 16);
    aad.extend_from_slice(SECRET_AAD_PREFIX);
    aad.extend_from_slice(record_id.as_bytes());

    let cipher = ChaCha20Poly1305::new(storage_key.as_bytes().into());
    let pt = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| WatchdogStoreError::Crypto)?;
    Ok(Zeroizing::new(pt))
}

pub trait WatchdogStore: Send + Sync {
    fn get_meta(&self) -> Result<Option<WatchdogMetaRecord>, WatchdogStoreError>;
    fn upsert_meta(&self, meta: WatchdogMetaRecord) -> Result<(), WatchdogStoreError>;

    fn get_server(
        &self,
        server_id: &str,
    ) -> Result<Option<MonitoredServerRecord>, WatchdogStoreError>;
    fn list_servers(&self) -> Result<Vec<MonitoredServerRecord>, WatchdogStoreError>;
    fn upsert_server(&self, server: MonitoredServerRecord) -> Result<(), WatchdogStoreError>;
    fn delete_server(&self, server_id: &str) -> Result<bool, WatchdogStoreError>;

    fn list_targets_for_server(
        &self,
        server_id: &str,
    ) -> Result<Vec<DeadManTargetRecord>, WatchdogStoreError>;
    fn list_all_targets(&self) -> Result<Vec<DeadManTargetRecord>, WatchdogStoreError>;
    fn upsert_target(&self, target: DeadManTargetRecord) -> Result<(), WatchdogStoreError>;
    fn delete_target(&self, target_id: &Uuid) -> Result<bool, WatchdogStoreError>;

    fn get_delivery(
        &self,
        target_id: &Uuid,
    ) -> Result<Option<TargetDeliveryRecord>, WatchdogStoreError>;
    fn list_deliveries(&self) -> Result<Vec<TargetDeliveryRecord>, WatchdogStoreError>;
    fn upsert_delivery(&self, delivery: TargetDeliveryRecord) -> Result<(), WatchdogStoreError>;

    fn list_alerts(&self) -> Result<Vec<AlertWebhookRecord>, WatchdogStoreError>;
    fn upsert_alert(&self, alert: AlertWebhookRecord) -> Result<(), WatchdogStoreError>;
    fn delete_alert(&self, alert_id: &Uuid) -> Result<bool, WatchdogStoreError>;

    fn append_audit(&self, event: AuditEvent) -> Result<(), WatchdogStoreError>;
    fn list_audits(&self) -> Result<Vec<AuditEvent>, WatchdogStoreError>;
}

/// Crash-safe SQLite (`WAL`, `synchronous = FULL`, `0600`) store for standalone `lanlock-watchdog`.
pub struct SqliteWatchdogStore {
    conn: Mutex<Connection>,
}

impl SqliteWatchdogStore {
    pub fn open(db_path: &Path) -> Result<Self, WatchdogStoreError> {
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(db_path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS watchdog_meta (
                 id INTEGER PRIMARY KEY CHECK (id = 1),
                 json TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS monitored_servers (
                 server_id TEXT PRIMARY KEY,
                 json TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS deadman_targets (
                 target_id TEXT PRIMARY KEY,
                 server_id TEXT NOT NULL,
                 json TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS target_deliveries (
                 target_id TEXT PRIMARY KEY,
                 server_id TEXT NOT NULL,
                 json TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS alert_webhooks (
                 alert_id TEXT PRIMARY KEY,
                 json TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS audit_events (
                 seq INTEGER PRIMARY KEY,
                 json TEXT NOT NULL
             );",
        )?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(db_path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }
}

impl WatchdogStore for SqliteWatchdogStore {
    fn get_meta(&self) -> Result<Option<WatchdogMetaRecord>, WatchdogStoreError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let raw: Option<String> = conn
            .query_row("SELECT json FROM watchdog_meta WHERE id = 1", [], |r| {
                r.get(0)
            })
            .optional()?;
        match raw {
            Some(s) => Ok(Some(serde_json::from_str(&s)?)),
            None => Ok(None),
        }
    }

    fn upsert_meta(&self, meta: WatchdogMetaRecord) -> Result<(), WatchdogStoreError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let json = serde_json::to_string(&meta)?;
        conn.execute(
            "INSERT INTO watchdog_meta (id, json) VALUES (1, ?1)
             ON CONFLICT(id) DO UPDATE SET json = excluded.json",
            params![json],
        )?;
        Ok(())
    }

    fn get_server(
        &self,
        server_id: &str,
    ) -> Result<Option<MonitoredServerRecord>, WatchdogStoreError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let raw: Option<String> = conn
            .query_row(
                "SELECT json FROM monitored_servers WHERE server_id = ?1",
                params![server_id],
                |r| r.get(0),
            )
            .optional()?;
        match raw {
            Some(s) => Ok(Some(serde_json::from_str(&s)?)),
            None => Ok(None),
        }
    }

    fn list_servers(&self) -> Result<Vec<MonitoredServerRecord>, WatchdogStoreError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let mut stmt = conn.prepare("SELECT json FROM monitored_servers ORDER BY server_id ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(serde_json::from_str(&row?)?);
        }
        Ok(out)
    }

    fn upsert_server(&self, server: MonitoredServerRecord) -> Result<(), WatchdogStoreError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let json = serde_json::to_string(&server)?;
        conn.execute(
            "INSERT INTO monitored_servers (server_id, json) VALUES (?1, ?2)
             ON CONFLICT(server_id) DO UPDATE SET json = excluded.json",
            params![server.server_id, json],
        )?;
        Ok(())
    }

    fn delete_server(&self, server_id: &str) -> Result<bool, WatchdogStoreError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        conn.execute(
            "DELETE FROM target_deliveries WHERE server_id = ?1",
            params![server_id],
        )?;
        conn.execute(
            "DELETE FROM deadman_targets WHERE server_id = ?1",
            params![server_id],
        )?;
        let n = conn.execute(
            "DELETE FROM monitored_servers WHERE server_id = ?1",
            params![server_id],
        )?;
        Ok(n > 0)
    }

    fn list_targets_for_server(
        &self,
        server_id: &str,
    ) -> Result<Vec<DeadManTargetRecord>, WatchdogStoreError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT json FROM deadman_targets WHERE server_id = ?1 ORDER BY target_id ASC",
        )?;
        let rows = stmt.query_map(params![server_id], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(serde_json::from_str(&row?)?);
        }
        Ok(out)
    }

    fn list_all_targets(&self) -> Result<Vec<DeadManTargetRecord>, WatchdogStoreError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let mut stmt = conn.prepare("SELECT json FROM deadman_targets ORDER BY target_id ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(serde_json::from_str(&row?)?);
        }
        Ok(out)
    }

    fn upsert_target(&self, target: DeadManTargetRecord) -> Result<(), WatchdogStoreError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let json = serde_json::to_string(&target)?;
        conn.execute(
            "INSERT INTO deadman_targets (target_id, server_id, json) VALUES (?1, ?2, ?3)
             ON CONFLICT(target_id) DO UPDATE SET server_id = excluded.server_id, json = excluded.json",
            params![target.target_id.to_string(), target.server_id, json],
        )?;
        Ok(())
    }

    fn delete_target(&self, target_id: &Uuid) -> Result<bool, WatchdogStoreError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let tid = target_id.to_string();
        conn.execute(
            "DELETE FROM target_deliveries WHERE target_id = ?1",
            params![tid],
        )?;
        let n = conn.execute(
            "DELETE FROM deadman_targets WHERE target_id = ?1",
            params![tid],
        )?;
        Ok(n > 0)
    }

    fn get_delivery(
        &self,
        target_id: &Uuid,
    ) -> Result<Option<TargetDeliveryRecord>, WatchdogStoreError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let raw: Option<String> = conn
            .query_row(
                "SELECT json FROM target_deliveries WHERE target_id = ?1",
                params![target_id.to_string()],
                |r| r.get(0),
            )
            .optional()?;
        match raw {
            Some(s) => Ok(Some(serde_json::from_str(&s)?)),
            None => Ok(None),
        }
    }

    fn list_deliveries(&self) -> Result<Vec<TargetDeliveryRecord>, WatchdogStoreError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let mut stmt = conn.prepare("SELECT json FROM target_deliveries ORDER BY target_id ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(serde_json::from_str(&row?)?);
        }
        Ok(out)
    }

    fn upsert_delivery(&self, delivery: TargetDeliveryRecord) -> Result<(), WatchdogStoreError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let json = serde_json::to_string(&delivery)?;
        conn.execute(
            "INSERT INTO target_deliveries (target_id, server_id, json) VALUES (?1, ?2, ?3)
             ON CONFLICT(target_id) DO UPDATE SET server_id = excluded.server_id, json = excluded.json",
            params![delivery.target_id.to_string(), delivery.server_id, json],
        )?;
        Ok(())
    }

    fn list_alerts(&self) -> Result<Vec<AlertWebhookRecord>, WatchdogStoreError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let mut stmt = conn.prepare("SELECT json FROM alert_webhooks ORDER BY alert_id ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(serde_json::from_str(&row?)?);
        }
        Ok(out)
    }

    fn upsert_alert(&self, alert: AlertWebhookRecord) -> Result<(), WatchdogStoreError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let json = serde_json::to_string(&alert)?;
        conn.execute(
            "INSERT INTO alert_webhooks (alert_id, json) VALUES (?1, ?2)
             ON CONFLICT(alert_id) DO UPDATE SET json = excluded.json",
            params![alert.alert_id.to_string(), json],
        )?;
        Ok(())
    }

    fn delete_alert(&self, alert_id: &Uuid) -> Result<bool, WatchdogStoreError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let n = conn.execute(
            "DELETE FROM alert_webhooks WHERE alert_id = ?1",
            params![alert_id.to_string()],
        )?;
        Ok(n > 0)
    }

    fn append_audit(&self, event: AuditEvent) -> Result<(), WatchdogStoreError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let json = serde_json::to_string(&event)?;
        conn.execute(
            "INSERT INTO audit_events (seq, json) VALUES (?1, ?2)",
            params![event.seq as i64, json],
        )?;
        Ok(())
    }

    fn list_audits(&self) -> Result<Vec<AuditEvent>, WatchdogStoreError> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let mut stmt = conn.prepare("SELECT json FROM audit_events ORDER BY seq ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(serde_json::from_str(&row?)?);
        }
        Ok(out)
    }
}

#[derive(Default)]
struct InMemoryData {
    meta: Option<WatchdogMetaRecord>,
    servers: HashMap<String, MonitoredServerRecord>,
    targets: HashMap<Uuid, DeadManTargetRecord>,
    deliveries: HashMap<Uuid, TargetDeliveryRecord>,
    alerts: HashMap<Uuid, AlertWebhookRecord>,
    audits: Vec<AuditEvent>,
}

#[derive(Default)]
pub struct InMemoryWatchdogStore {
    inner: Mutex<InMemoryData>,
}

impl InMemoryWatchdogStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl WatchdogStore for InMemoryWatchdogStore {
    fn get_meta(&self) -> Result<Option<WatchdogMetaRecord>, WatchdogStoreError> {
        Ok(self.inner.lock().unwrap().meta.clone())
    }
    fn upsert_meta(&self, meta: WatchdogMetaRecord) -> Result<(), WatchdogStoreError> {
        self.inner.lock().unwrap().meta = Some(meta);
        Ok(())
    }
    fn get_server(
        &self,
        server_id: &str,
    ) -> Result<Option<MonitoredServerRecord>, WatchdogStoreError> {
        Ok(self.inner.lock().unwrap().servers.get(server_id).cloned())
    }
    fn list_servers(&self) -> Result<Vec<MonitoredServerRecord>, WatchdogStoreError> {
        let mut v: Vec<_> = self
            .inner
            .lock()
            .unwrap()
            .servers
            .values()
            .cloned()
            .collect();
        v.sort_by(|a, b| a.server_id.cmp(&b.server_id));
        Ok(v)
    }
    fn upsert_server(&self, server: MonitoredServerRecord) -> Result<(), WatchdogStoreError> {
        self.inner
            .lock()
            .unwrap()
            .servers
            .insert(server.server_id.clone(), server);
        Ok(())
    }
    fn delete_server(&self, server_id: &str) -> Result<bool, WatchdogStoreError> {
        let mut g = self.inner.lock().unwrap();
        g.targets.retain(|_, t| t.server_id != server_id);
        g.deliveries.retain(|_, d| d.server_id != server_id);
        Ok(g.servers.remove(server_id).is_some())
    }
    fn list_targets_for_server(
        &self,
        server_id: &str,
    ) -> Result<Vec<DeadManTargetRecord>, WatchdogStoreError> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .targets
            .values()
            .filter(|t| t.server_id == server_id)
            .cloned()
            .collect())
    }
    fn list_all_targets(&self) -> Result<Vec<DeadManTargetRecord>, WatchdogStoreError> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .targets
            .values()
            .cloned()
            .collect())
    }
    fn upsert_target(&self, target: DeadManTargetRecord) -> Result<(), WatchdogStoreError> {
        self.inner
            .lock()
            .unwrap()
            .targets
            .insert(target.target_id, target);
        Ok(())
    }
    fn delete_target(&self, target_id: &Uuid) -> Result<bool, WatchdogStoreError> {
        let mut g = self.inner.lock().unwrap();
        g.deliveries.remove(target_id);
        Ok(g.targets.remove(target_id).is_some())
    }
    fn get_delivery(
        &self,
        target_id: &Uuid,
    ) -> Result<Option<TargetDeliveryRecord>, WatchdogStoreError> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .deliveries
            .get(target_id)
            .cloned())
    }
    fn list_deliveries(&self) -> Result<Vec<TargetDeliveryRecord>, WatchdogStoreError> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .deliveries
            .values()
            .cloned()
            .collect())
    }
    fn upsert_delivery(&self, delivery: TargetDeliveryRecord) -> Result<(), WatchdogStoreError> {
        self.inner
            .lock()
            .unwrap()
            .deliveries
            .insert(delivery.target_id, delivery);
        Ok(())
    }
    fn list_alerts(&self) -> Result<Vec<AlertWebhookRecord>, WatchdogStoreError> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .alerts
            .values()
            .cloned()
            .collect())
    }
    fn upsert_alert(&self, alert: AlertWebhookRecord) -> Result<(), WatchdogStoreError> {
        self.inner
            .lock()
            .unwrap()
            .alerts
            .insert(alert.alert_id, alert);
        Ok(())
    }
    fn delete_alert(&self, alert_id: &Uuid) -> Result<bool, WatchdogStoreError> {
        Ok(self.inner.lock().unwrap().alerts.remove(alert_id).is_some())
    }
    fn append_audit(&self, event: AuditEvent) -> Result<(), WatchdogStoreError> {
        self.inner.lock().unwrap().audits.push(event);
        Ok(())
    }
    fn list_audits(&self) -> Result<Vec<AuditEvent>, WatchdogStoreError> {
        Ok(self.inner.lock().unwrap().audits.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{DeadManTargetKind, WatchdogState};
    use lanlock_proto::crypto::generate_secret32;

    #[test]
    fn sqlite_watchdog_store_persists_tripped_state_and_encrypted_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("watchdog.db");
        let key = generate_secret32();
        let tid = Uuid::new_v4();

        let (ct, nonce) = encrypt_watchdog_secret(&key, &tid, b"cf-secret-api-token").unwrap();
        let pt = decrypt_watchdog_secret(&key, &tid, &ct, &nonce).unwrap();
        assert_eq!(pt.as_slice(), b"cf-secret-api-token");
        // Wrong AAD (different UUID) must fail decryption
        assert!(decrypt_watchdog_secret(&key, &Uuid::new_v4(), &ct, &nonce).is_err());

        {
            let store = SqliteWatchdogStore::open(&db).unwrap();
            store
                .upsert_server(MonitoredServerRecord {
                    server_id: "srv-1".to_string(),
                    server_ed25519_pk: [0x11; 32],
                    allowed_cidrs: vec![],
                    allowed_asns: vec![],
                    silence_timeout_secs: 60,
                    warning_threshold_pct: 75,
                    escalate_to_duress: false,
                    state: WatchdogState::Tripped,
                    remaining_secs_checkpoint: 0,
                    last_checkpoint_utc: "2026-12-28T12:00:00Z".to_string(),
                    last_checkin_utc: None,
                    last_source_ip: None,
                    canary_epoch: 2,
                    warning_emitted_for_cycle: true,
                    maintenance: None,
                    tripped_at_utc: Some("2026-12-28T12:00:00Z".to_string()),
                    tripped_reason: Some("silence_timeout_expired".to_string()),
                })
                .unwrap();
            store
                .upsert_target(DeadManTargetRecord {
                    target_id: tid,
                    server_id: "srv-1".to_string(),
                    name: "cf-txt".to_string(),
                    kind: DeadManTargetKind::DnsWebhook {
                        endpoint_url: "https://dns.example.net/update".to_string(),
                        record_name: "_lanlock.example.net".to_string(),
                        canary_id: "home".to_string(),
                        verify_url: None,
                    },
                    encrypted_secret: ct,
                    secret_nonce: nonce,
                    enabled: true,
                })
                .unwrap();
        }

        // Reopen DB (simulating process restart) and confirm tripped latch survived
        let reopened = SqliteWatchdogStore::open(&db).unwrap();
        let srv = reopened.get_server("srv-1").unwrap().unwrap();
        assert_eq!(srv.state, WatchdogState::Tripped);
        assert_eq!(srv.canary_epoch, 2);
        assert_eq!(reopened.list_targets_for_server("srv-1").unwrap().len(), 1);
    }
}
