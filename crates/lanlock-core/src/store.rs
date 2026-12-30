#[cfg(feature = "native")]
use std::path::Path;
use std::{collections::HashMap, sync::Mutex};

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use lanlock_proto::crypto::Secret32;
use rand_core::{OsRng, RngCore};
#[cfg(feature = "native")]
use rusqlite::{params, Connection, OptionalExtension};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

#[cfg(feature = "native")]
use crate::{
    appliance::ApplianceMetaRecord,
    audit::AuditCheckpoint,
    model::{AttestationPolicy, ClientIdentity, LocalSecretShare, RegisteredBeaconRelay},
};
use crate::{
    audit::AuditEvent,
    model::{BeaconClientRecord, PanicStateRecord, RemoteBeaconShare},
};

#[derive(Debug, Error)]
pub enum StoreError {
    #[cfg(feature = "native")]
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("share encryption/decryption failed")]
    Crypto,
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("record not found: {0}")]
    NotFound(String),
}

fn share_aad(client_id: &Uuid, share_epoch: u64) -> [u8; 24] {
    let mut aad = [0u8; 24];
    aad[..16].copy_from_slice(client_id.as_bytes());
    aad[16..24].copy_from_slice(&share_epoch.to_be_bytes());
    aad
}

/// Encrypt a 32-byte share at rest with ChaCha20-Poly1305 bound to `(client_id || share_epoch)`.
pub fn encrypt_share_at_rest(
    storage_key: &Secret32,
    client_id: &Uuid,
    share_epoch: u64,
    plaintext_share: &Secret32,
) -> Result<(Vec<u8>, [u8; 12]), StoreError> {
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let cipher = ChaCha20Poly1305::new(storage_key.as_bytes().into());
    let aad = share_aad(client_id, share_epoch);
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext_share.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| StoreError::Crypto)?;
    Ok((ct, nonce_bytes))
}

/// Decrypt a 32-byte share at rest into a `Secret32` (zeroized on drop).
pub fn decrypt_share_at_rest(
    storage_key: &Secret32,
    client_id: &Uuid,
    share_epoch: u64,
    encrypted_share: &[u8],
    storage_nonce: &[u8; 12],
) -> Result<Secret32, StoreError> {
    let cipher = ChaCha20Poly1305::new(storage_key.as_bytes().into());
    let aad = share_aad(client_id, share_epoch);
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(storage_nonce),
                Payload {
                    msg: encrypted_share,
                    aad: &aad,
                },
            )
            .map_err(|_| StoreError::Crypto)?,
    );
    Secret32::from_slice(&pt).map_err(|_| StoreError::Crypto)
}

/// Complete snapshot of durable server tables used for atomic backup restore (`FR-027`, `FR-028`).
#[cfg(feature = "native")]
#[derive(Debug, Clone, Default)]
pub struct ServerStateSnapshot {
    pub appliance_meta: Option<ApplianceMetaRecord>,
    pub policies: Vec<AttestationPolicy>,
    pub clients: Vec<ClientIdentity>,
    pub local_shares: Vec<LocalSecretShare>,
    pub beacon_relays: Vec<RegisteredBeaconRelay>,
    pub panic_states: Vec<PanicStateRecord>,
    pub audit_checkpoint: Option<AuditCheckpoint>,
    pub audit_events: Vec<AuditEvent>,
}

// ---------- Server StateStore ----------

#[cfg(feature = "native")]
pub trait ServerStore: Send + Sync {
    fn upsert_policy(&self, policy: AttestationPolicy) -> Result<(), StoreError>;
    fn get_policy(&self, policy_id: &Uuid) -> Result<Option<AttestationPolicy>, StoreError>;
    fn list_policies(&self) -> Result<Vec<AttestationPolicy>, StoreError>;

    fn upsert_client(&self, client: ClientIdentity) -> Result<(), StoreError>;
    fn get_client(&self, client_id: &Uuid) -> Result<Option<ClientIdentity>, StoreError>;
    fn list_clients(&self) -> Result<Vec<ClientIdentity>, StoreError>;

    fn put_local_share(&self, share: LocalSecretShare) -> Result<(), StoreError>;
    fn get_local_share(&self, client_id: &Uuid) -> Result<Option<LocalSecretShare>, StoreError>;
    fn list_local_shares(&self) -> Result<Vec<LocalSecretShare>, StoreError>;
    fn delete_local_share(&self, client_id: &Uuid) -> Result<(), StoreError>;

    fn upsert_beacon_relay(&self, relay: RegisteredBeaconRelay) -> Result<(), StoreError>;
    fn get_beacon_relay(
        &self,
        beacon_id: &str,
    ) -> Result<Option<RegisteredBeaconRelay>, StoreError>;
    fn list_beacon_relays(&self) -> Result<Vec<RegisteredBeaconRelay>, StoreError>;
    fn delete_beacon_relay(&self, beacon_id: &str) -> Result<(), StoreError>;

    fn upsert_panic_state(&self, record: PanicStateRecord) -> Result<(), StoreError>;
    fn get_panic_state(&self, scope_key: &str) -> Result<Option<PanicStateRecord>, StoreError>;
    fn list_panic_states(&self) -> Result<Vec<PanicStateRecord>, StoreError>;

    fn append_audit(&self, event: &AuditEvent) -> Result<(), StoreError>;
    fn list_audits(&self) -> Result<Vec<AuditEvent>, StoreError>;
    fn get_audit_checkpoint(&self) -> Result<Option<AuditCheckpoint>, StoreError>;
    fn prune_audits_keep_newest(
        &self,
        keep_newest: usize,
        checkpoint: AuditCheckpoint,
    ) -> Result<usize, StoreError>;

    fn get_appliance_meta(&self) -> Result<Option<ApplianceMetaRecord>, StoreError>;
    fn upsert_appliance_meta(&self, meta: ApplianceMetaRecord) -> Result<(), StoreError>;

    /// Atomically replace all server tables from a validated backup snapshot (`FR-028`, `SC-012`).
    fn replace_all_state(&self, snapshot: ServerStateSnapshot) -> Result<(), StoreError>;
}

/// Find the highest-specificity armed panic record matching `(client_id, client_group)`:
/// `Client` > `Group` > `Global`.
pub fn active_panic_for_client(
    records: &[PanicStateRecord],
    client_id: &Uuid,
    client_group: Option<&str>,
) -> Option<PanicStateRecord> {
    let mut matched: Option<PanicStateRecord> = None;
    for rec in records {
        if !rec.armed || !rec.scope.matches_client(client_id, client_group) {
            continue;
        }
        let rank = match rec.scope {
            crate::model::PanicScope::Client { .. } => 3,
            crate::model::PanicScope::Group { .. } => 2,
            crate::model::PanicScope::Global => 1,
        };
        let cur_rank = matched.as_ref().map_or(0, |m| match m.scope {
            crate::model::PanicScope::Client { .. } => 3,
            crate::model::PanicScope::Group { .. } => 2,
            crate::model::PanicScope::Global => 1,
        });
        if rank > cur_rank {
            matched = Some(rec.clone());
        }
    }
    matched
}

#[cfg(feature = "native")]
#[derive(Default)]
struct InMemoryServerInner {
    appliance_meta: Option<ApplianceMetaRecord>,
    policies: HashMap<Uuid, AttestationPolicy>,
    clients: HashMap<Uuid, ClientIdentity>,
    shares: HashMap<Uuid, LocalSecretShare>,
    relays: HashMap<String, RegisteredBeaconRelay>,
    panics: HashMap<String, PanicStateRecord>,
    audit_checkpoint: Option<AuditCheckpoint>,
    audits: Vec<AuditEvent>,
}

#[cfg(feature = "native")]
#[derive(Default)]
pub struct InMemoryServerStore {
    inner: Mutex<InMemoryServerInner>,
}

#[cfg(feature = "native")]
impl InMemoryServerStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn audit_events(&self) -> Vec<AuditEvent> {
        self.inner.lock().unwrap().audits.clone()
    }
}

#[cfg(feature = "native")]
impl ServerStore for InMemoryServerStore {
    fn upsert_policy(&self, policy: AttestationPolicy) -> Result<(), StoreError> {
        self.inner
            .lock()
            .unwrap()
            .policies
            .insert(policy.policy_id, policy);
        Ok(())
    }

    fn get_policy(&self, policy_id: &Uuid) -> Result<Option<AttestationPolicy>, StoreError> {
        Ok(self.inner.lock().unwrap().policies.get(policy_id).cloned())
    }

    fn list_policies(&self) -> Result<Vec<AttestationPolicy>, StoreError> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .policies
            .values()
            .cloned()
            .collect())
    }

    fn upsert_client(&self, client: ClientIdentity) -> Result<(), StoreError> {
        self.inner
            .lock()
            .unwrap()
            .clients
            .insert(client.client_id, client);
        Ok(())
    }

    fn get_client(&self, client_id: &Uuid) -> Result<Option<ClientIdentity>, StoreError> {
        Ok(self.inner.lock().unwrap().clients.get(client_id).cloned())
    }

    fn list_clients(&self) -> Result<Vec<ClientIdentity>, StoreError> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .clients
            .values()
            .cloned()
            .collect())
    }

    fn put_local_share(&self, share: LocalSecretShare) -> Result<(), StoreError> {
        self.inner
            .lock()
            .unwrap()
            .shares
            .insert(share.client_id, share);
        Ok(())
    }

    fn get_local_share(&self, client_id: &Uuid) -> Result<Option<LocalSecretShare>, StoreError> {
        Ok(self.inner.lock().unwrap().shares.get(client_id).cloned())
    }

    fn list_local_shares(&self) -> Result<Vec<LocalSecretShare>, StoreError> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .shares
            .values()
            .cloned()
            .collect())
    }

    fn delete_local_share(&self, client_id: &Uuid) -> Result<(), StoreError> {
        self.inner.lock().unwrap().shares.remove(client_id);
        Ok(())
    }

    fn upsert_beacon_relay(&self, relay: RegisteredBeaconRelay) -> Result<(), StoreError> {
        self.inner
            .lock()
            .unwrap()
            .relays
            .insert(relay.beacon_id.clone(), relay);
        Ok(())
    }

    fn get_beacon_relay(
        &self,
        beacon_id: &str,
    ) -> Result<Option<RegisteredBeaconRelay>, StoreError> {
        Ok(self.inner.lock().unwrap().relays.get(beacon_id).cloned())
    }

    fn list_beacon_relays(&self) -> Result<Vec<RegisteredBeaconRelay>, StoreError> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .relays
            .values()
            .cloned()
            .collect())
    }

    fn delete_beacon_relay(&self, beacon_id: &str) -> Result<(), StoreError> {
        self.inner.lock().unwrap().relays.remove(beacon_id);
        Ok(())
    }

    fn upsert_panic_state(&self, record: PanicStateRecord) -> Result<(), StoreError> {
        self.inner
            .lock()
            .unwrap()
            .panics
            .insert(record.scope_key.clone(), record);
        Ok(())
    }

    fn get_panic_state(&self, scope_key: &str) -> Result<Option<PanicStateRecord>, StoreError> {
        Ok(self.inner.lock().unwrap().panics.get(scope_key).cloned())
    }

    fn list_panic_states(&self) -> Result<Vec<PanicStateRecord>, StoreError> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .panics
            .values()
            .cloned()
            .collect())
    }

    fn append_audit(&self, event: &AuditEvent) -> Result<(), StoreError> {
        self.inner.lock().unwrap().audits.push(event.clone());
        Ok(())
    }

    fn list_audits(&self) -> Result<Vec<AuditEvent>, StoreError> {
        Ok(self.inner.lock().unwrap().audits.clone())
    }

    fn get_audit_checkpoint(&self) -> Result<Option<AuditCheckpoint>, StoreError> {
        Ok(self.inner.lock().unwrap().audit_checkpoint.clone())
    }

    fn prune_audits_keep_newest(
        &self,
        keep_newest: usize,
        checkpoint: AuditCheckpoint,
    ) -> Result<usize, StoreError> {
        let mut inner = self.inner.lock().unwrap();
        let len = inner.audits.len();
        if len <= keep_newest {
            return Ok(0);
        }
        let drop_cnt = len - keep_newest;
        inner.audits.drain(0..drop_cnt);
        inner.audit_checkpoint = Some(checkpoint);
        Ok(drop_cnt)
    }

    fn get_appliance_meta(&self) -> Result<Option<ApplianceMetaRecord>, StoreError> {
        Ok(self.inner.lock().unwrap().appliance_meta.clone())
    }

    fn upsert_appliance_meta(&self, meta: ApplianceMetaRecord) -> Result<(), StoreError> {
        self.inner.lock().unwrap().appliance_meta = Some(meta);
        Ok(())
    }

    fn replace_all_state(&self, snapshot: ServerStateSnapshot) -> Result<(), StoreError> {
        let mut inner = self.inner.lock().unwrap();
        inner.appliance_meta = snapshot.appliance_meta;
        inner.policies = snapshot
            .policies
            .into_iter()
            .map(|p| (p.policy_id, p))
            .collect();
        inner.clients = snapshot
            .clients
            .into_iter()
            .map(|c| (c.client_id, c))
            .collect();
        inner.shares = snapshot
            .local_shares
            .into_iter()
            .map(|s| (s.client_id, s))
            .collect();
        inner.relays = snapshot
            .beacon_relays
            .into_iter()
            .map(|r| (r.beacon_id.clone(), r))
            .collect();
        inner.panics = snapshot
            .panic_states
            .into_iter()
            .map(|p| (p.scope_key.clone(), p))
            .collect();
        inner.audit_checkpoint = snapshot.audit_checkpoint;
        inner.audits = snapshot.audit_events;
        Ok(())
    }
}

#[cfg(feature = "native")]
pub struct SqliteServerStore {
    conn: Mutex<Connection>,
}

#[cfg(feature = "native")]
impl SqliteServerStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path_ref = path.as_ref();
        let conn = Connection::open(path_ref)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if path_ref.exists() {
                let _ = std::fs::set_permissions(path_ref, std::fs::Permissions::from_mode(0o600));
            }
        }
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS policies (
                policy_id TEXT PRIMARY KEY,
                json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS clients (
                client_id TEXT PRIMARY KEY,
                json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS local_shares (
                client_id TEXT PRIMARY KEY,
                share_epoch INTEGER NOT NULL,
                encrypted_share BLOB NOT NULL,
                storage_nonce BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS beacon_relays (
                beacon_id TEXT PRIMARY KEY,
                json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS panic_states (
                scope_key TEXT PRIMARY KEY,
                json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS appliance_meta (
                singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
                json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_checkpoint (
                singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
                json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_events (
                event_id TEXT PRIMARY KEY,
                json TEXT NOT NULL
            );",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }
}

#[cfg(feature = "native")]
impl ServerStore for SqliteServerStore {
    fn upsert_policy(&self, policy: AttestationPolicy) -> Result<(), StoreError> {
        let json = serde_json::to_string(&policy)?;
        self.conn.lock().unwrap().execute(
            "INSERT OR REPLACE INTO policies (policy_id, json) VALUES (?1, ?2)",
            params![policy.policy_id.to_string(), json],
        )?;
        Ok(())
    }

    fn get_policy(&self, policy_id: &Uuid) -> Result<Option<AttestationPolicy>, StoreError> {
        let raw: Option<String> = self
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT json FROM policies WHERE policy_id = ?1",
                params![policy_id.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        raw.map(|s| serde_json::from_str(&s))
            .transpose()
            .map_err(Into::into)
    }

    fn list_policies(&self) -> Result<Vec<AttestationPolicy>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT json FROM policies")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    fn upsert_client(&self, client: ClientIdentity) -> Result<(), StoreError> {
        let json = serde_json::to_string(&client)?;
        self.conn.lock().unwrap().execute(
            "INSERT OR REPLACE INTO clients (client_id, json) VALUES (?1, ?2)",
            params![client.client_id.to_string(), json],
        )?;
        Ok(())
    }

    fn get_client(&self, client_id: &Uuid) -> Result<Option<ClientIdentity>, StoreError> {
        let raw: Option<String> = self
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT json FROM clients WHERE client_id = ?1",
                params![client_id.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        raw.map(|s| serde_json::from_str(&s))
            .transpose()
            .map_err(Into::into)
    }

    fn list_clients(&self) -> Result<Vec<ClientIdentity>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT json FROM clients")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    fn put_local_share(&self, share: LocalSecretShare) -> Result<(), StoreError> {
        self.conn.lock().unwrap().execute(
            "INSERT OR REPLACE INTO local_shares (client_id, share_epoch, encrypted_share, storage_nonce)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                share.client_id.to_string(),
                share.share_epoch as i64,
                share.encrypted_share,
                share.storage_nonce.as_slice(),
            ],
        )?;
        Ok(())
    }

    fn get_local_share(&self, client_id: &Uuid) -> Result<Option<LocalSecretShare>, StoreError> {
        let row: Option<(i64, Vec<u8>, Vec<u8>)> = self
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT share_epoch, encrypted_share, storage_nonce FROM local_shares WHERE client_id = ?1",
                params![client_id.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((epoch, encrypted_share, nonce_vec)) => {
                if nonce_vec.len() != 12 {
                    return Err(StoreError::Crypto);
                }
                let mut storage_nonce = [0u8; 12];
                storage_nonce.copy_from_slice(&nonce_vec);
                Ok(Some(LocalSecretShare {
                    client_id: *client_id,
                    share_epoch: epoch as u64,
                    encrypted_share,
                    storage_nonce,
                }))
            }
        }
    }

    fn delete_local_share(&self, client_id: &Uuid) -> Result<(), StoreError> {
        self.conn.lock().unwrap().execute(
            "DELETE FROM local_shares WHERE client_id = ?1",
            params![client_id.to_string()],
        )?;
        Ok(())
    }

    fn list_local_shares(&self) -> Result<Vec<LocalSecretShare>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT client_id, share_epoch, encrypted_share, storage_nonce FROM local_shares",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, Vec<u8>>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (cid_str, epoch, encrypted_share, nonce_vec) = row?;
            let client_id = Uuid::parse_str(&cid_str).map_err(|_| StoreError::Crypto)?;
            if nonce_vec.len() != 12 {
                return Err(StoreError::Crypto);
            }
            let mut storage_nonce = [0u8; 12];
            storage_nonce.copy_from_slice(&nonce_vec);
            out.push(LocalSecretShare {
                client_id,
                share_epoch: epoch as u64,
                encrypted_share,
                storage_nonce,
            });
        }
        Ok(out)
    }

    fn upsert_beacon_relay(&self, relay: RegisteredBeaconRelay) -> Result<(), StoreError> {
        let json = serde_json::to_string(&relay)?;
        self.conn.lock().unwrap().execute(
            "INSERT OR REPLACE INTO beacon_relays (beacon_id, json) VALUES (?1, ?2)",
            params![relay.beacon_id, json],
        )?;
        Ok(())
    }

    fn get_beacon_relay(
        &self,
        beacon_id: &str,
    ) -> Result<Option<RegisteredBeaconRelay>, StoreError> {
        let raw: Option<String> = self
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT json FROM beacon_relays WHERE beacon_id = ?1",
                params![beacon_id],
                |row| row.get(0),
            )
            .optional()?;
        raw.map(|s| serde_json::from_str(&s))
            .transpose()
            .map_err(Into::into)
    }

    fn list_beacon_relays(&self) -> Result<Vec<RegisteredBeaconRelay>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT json FROM beacon_relays")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    fn delete_beacon_relay(&self, beacon_id: &str) -> Result<(), StoreError> {
        self.conn.lock().unwrap().execute(
            "DELETE FROM beacon_relays WHERE beacon_id = ?1",
            params![beacon_id],
        )?;
        Ok(())
    }

    fn upsert_panic_state(&self, record: PanicStateRecord) -> Result<(), StoreError> {
        let json = serde_json::to_string(&record)?;
        self.conn.lock().unwrap().execute(
            "INSERT OR REPLACE INTO panic_states (scope_key, json) VALUES (?1, ?2)",
            params![record.scope_key, json],
        )?;
        Ok(())
    }

    fn get_panic_state(&self, scope_key: &str) -> Result<Option<PanicStateRecord>, StoreError> {
        let raw: Option<String> = self
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT json FROM panic_states WHERE scope_key = ?1",
                params![scope_key],
                |row| row.get(0),
            )
            .optional()?;
        raw.map(|s| serde_json::from_str(&s))
            .transpose()
            .map_err(Into::into)
    }

    fn list_panic_states(&self) -> Result<Vec<PanicStateRecord>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT json FROM panic_states")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    fn append_audit(&self, event: &AuditEvent) -> Result<(), StoreError> {
        let json = serde_json::to_string(event)?;
        self.conn.lock().unwrap().execute(
            "INSERT INTO audit_events (event_id, json) VALUES (?1, ?2)",
            params![event.event_id.to_string(), json],
        )?;
        Ok(())
    }

    fn list_audits(&self) -> Result<Vec<AuditEvent>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT json FROM audit_events ORDER BY rowid ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    fn get_audit_checkpoint(&self) -> Result<Option<AuditCheckpoint>, StoreError> {
        let raw: Option<String> = self
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT json FROM audit_checkpoint WHERE singleton_id = 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        raw.map(|s| serde_json::from_str(&s))
            .transpose()
            .map_err(Into::into)
    }

    fn prune_audits_keep_newest(
        &self,
        keep_newest: usize,
        checkpoint: AuditCheckpoint,
    ) -> Result<usize, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let total: i64 = tx.query_row("SELECT COUNT(*) FROM audit_events", [], |r| r.get(0))?;
        if (total as usize) <= keep_newest {
            return Ok(0);
        }
        let drop_cnt = (total as usize) - keep_newest;
        tx.execute(
            "DELETE FROM audit_events WHERE rowid IN (SELECT rowid FROM audit_events ORDER BY rowid ASC LIMIT ?1)",
            params![drop_cnt as i64],
        )?;
        let cp_json = serde_json::to_string(&checkpoint)?;
        tx.execute(
            "INSERT OR REPLACE INTO audit_checkpoint (singleton_id, json) VALUES (1, ?1)",
            params![cp_json],
        )?;
        tx.commit()?;
        Ok(drop_cnt)
    }

    fn get_appliance_meta(&self) -> Result<Option<ApplianceMetaRecord>, StoreError> {
        let raw: Option<String> = self
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT json FROM appliance_meta WHERE singleton_id = 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        raw.map(|s| serde_json::from_str(&s))
            .transpose()
            .map_err(Into::into)
    }

    fn upsert_appliance_meta(&self, meta: ApplianceMetaRecord) -> Result<(), StoreError> {
        let json = serde_json::to_string(&meta)?;
        self.conn.lock().unwrap().execute(
            "INSERT OR REPLACE INTO appliance_meta (singleton_id, json) VALUES (1, ?1)",
            params![json],
        )?;
        Ok(())
    }

    fn replace_all_state(&self, snapshot: ServerStateSnapshot) -> Result<(), StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        tx.execute_batch(
            "DELETE FROM appliance_meta;
             DELETE FROM policies;
             DELETE FROM clients;
             DELETE FROM local_shares;
             DELETE FROM beacon_relays;
             DELETE FROM panic_states;
             DELETE FROM audit_checkpoint;
             DELETE FROM audit_events;",
        )?;
        if let Some(meta) = snapshot.appliance_meta {
            let json = serde_json::to_string(&meta)?;
            tx.execute(
                "INSERT INTO appliance_meta (singleton_id, json) VALUES (1, ?1)",
                params![json],
            )?;
        }
        for p in snapshot.policies {
            let json = serde_json::to_string(&p)?;
            tx.execute(
                "INSERT INTO policies (policy_id, json) VALUES (?1, ?2)",
                params![p.policy_id.to_string(), json],
            )?;
        }
        for c in snapshot.clients {
            let json = serde_json::to_string(&c)?;
            tx.execute(
                "INSERT INTO clients (client_id, json) VALUES (?1, ?2)",
                params![c.client_id.to_string(), json],
            )?;
        }
        for s in snapshot.local_shares {
            tx.execute(
                "INSERT INTO local_shares (client_id, share_epoch, encrypted_share, storage_nonce) VALUES (?1, ?2, ?3, ?4)",
                params![
                    s.client_id.to_string(),
                    s.share_epoch as i64,
                    s.encrypted_share,
                    s.storage_nonce.as_slice()
                ],
            )?;
        }
        for r in snapshot.beacon_relays {
            let json = serde_json::to_string(&r)?;
            tx.execute(
                "INSERT INTO beacon_relays (beacon_id, json) VALUES (?1, ?2)",
                params![r.beacon_id, json],
            )?;
        }
        for p in snapshot.panic_states {
            let json = serde_json::to_string(&p)?;
            tx.execute(
                "INSERT INTO panic_states (scope_key, json) VALUES (?1, ?2)",
                params![p.scope_key, json],
            )?;
        }
        if let Some(cp) = snapshot.audit_checkpoint {
            let json = serde_json::to_string(&cp)?;
            tx.execute(
                "INSERT INTO audit_checkpoint (singleton_id, json) VALUES (1, ?1)",
                params![json],
            )?;
        }
        for ev in snapshot.audit_events {
            let json = serde_json::to_string(&ev)?;
            tx.execute(
                "INSERT INTO audit_events (event_id, json) VALUES (?1, ?2)",
                params![ev.event_id.to_string(), json],
            )?;
        }
        tx.commit()?;
        Ok(())
    }
}

// ---------- Beacon StateStore ----------

pub trait BeaconStore: Send + Sync {
    fn upsert_client(&self, record: BeaconClientRecord) -> Result<(), StoreError>;
    fn get_client(&self, client_id: &Uuid) -> Result<Option<BeaconClientRecord>, StoreError>;
    fn list_clients(&self) -> Result<Vec<BeaconClientRecord>, StoreError>;

    fn put_remote_share(&self, share: RemoteBeaconShare) -> Result<(), StoreError>;
    fn get_remote_share(&self, client_id: &Uuid) -> Result<Option<RemoteBeaconShare>, StoreError>;
    fn delete_remote_share(&self, client_id: &Uuid) -> Result<(), StoreError>;

    fn upsert_panic_state(&self, record: PanicStateRecord) -> Result<(), StoreError>;
    fn get_panic_state(&self, scope_key: &str) -> Result<Option<PanicStateRecord>, StoreError>;
    fn list_panic_states(&self) -> Result<Vec<PanicStateRecord>, StoreError>;

    fn append_audit(&self, event: &AuditEvent) -> Result<(), StoreError>;
    fn list_audits(&self) -> Result<Vec<AuditEvent>, StoreError>;
}

#[derive(Default)]
struct InMemoryBeaconInner {
    clients: HashMap<Uuid, BeaconClientRecord>,
    shares: HashMap<Uuid, RemoteBeaconShare>,
    panics: HashMap<String, PanicStateRecord>,
    audits: Vec<AuditEvent>,
}

#[derive(Default)]
pub struct InMemoryBeaconStore {
    inner: Mutex<InMemoryBeaconInner>,
}

impl InMemoryBeaconStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn audit_events(&self) -> Vec<AuditEvent> {
        self.inner.lock().unwrap().audits.clone()
    }
}

impl BeaconStore for InMemoryBeaconStore {
    fn upsert_client(&self, record: BeaconClientRecord) -> Result<(), StoreError> {
        self.inner
            .lock()
            .unwrap()
            .clients
            .insert(record.client_id, record);
        Ok(())
    }

    fn get_client(&self, client_id: &Uuid) -> Result<Option<BeaconClientRecord>, StoreError> {
        Ok(self.inner.lock().unwrap().clients.get(client_id).cloned())
    }

    fn list_clients(&self) -> Result<Vec<BeaconClientRecord>, StoreError> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .clients
            .values()
            .cloned()
            .collect())
    }

    fn put_remote_share(&self, share: RemoteBeaconShare) -> Result<(), StoreError> {
        self.inner
            .lock()
            .unwrap()
            .shares
            .insert(share.client_id, share);
        Ok(())
    }

    fn get_remote_share(&self, client_id: &Uuid) -> Result<Option<RemoteBeaconShare>, StoreError> {
        Ok(self.inner.lock().unwrap().shares.get(client_id).cloned())
    }

    fn delete_remote_share(&self, client_id: &Uuid) -> Result<(), StoreError> {
        self.inner.lock().unwrap().shares.remove(client_id);
        Ok(())
    }

    fn upsert_panic_state(&self, record: PanicStateRecord) -> Result<(), StoreError> {
        self.inner
            .lock()
            .unwrap()
            .panics
            .insert(record.scope_key.clone(), record);
        Ok(())
    }

    fn get_panic_state(&self, scope_key: &str) -> Result<Option<PanicStateRecord>, StoreError> {
        Ok(self.inner.lock().unwrap().panics.get(scope_key).cloned())
    }

    fn list_panic_states(&self) -> Result<Vec<PanicStateRecord>, StoreError> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .panics
            .values()
            .cloned()
            .collect())
    }

    fn append_audit(&self, event: &AuditEvent) -> Result<(), StoreError> {
        self.inner.lock().unwrap().audits.push(event.clone());
        Ok(())
    }

    fn list_audits(&self) -> Result<Vec<AuditEvent>, StoreError> {
        Ok(self.inner.lock().unwrap().audits.clone())
    }
}

#[cfg(feature = "native")]
pub struct SqliteBeaconStore {
    conn: Mutex<Connection>,
}

#[cfg(feature = "native")]
impl SqliteBeaconStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path_ref = path.as_ref();
        let conn = Connection::open(path_ref)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if path_ref.exists() {
                let _ = std::fs::set_permissions(path_ref, std::fs::Permissions::from_mode(0o600));
            }
        }
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS beacon_clients (
                client_id TEXT PRIMARY KEY,
                json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS remote_shares (
                client_id TEXT PRIMARY KEY,
                json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS panic_states (
                scope_key TEXT PRIMARY KEY,
                json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS appliance_meta (
                singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
                json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_checkpoint (
                singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
                json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_events (
                event_id TEXT PRIMARY KEY,
                json TEXT NOT NULL
            );",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }
}

#[cfg(feature = "native")]
impl BeaconStore for SqliteBeaconStore {
    fn upsert_client(&self, record: BeaconClientRecord) -> Result<(), StoreError> {
        let json = serde_json::to_string(&record)?;
        self.conn.lock().unwrap().execute(
            "INSERT OR REPLACE INTO beacon_clients (client_id, json) VALUES (?1, ?2)",
            params![record.client_id.to_string(), json],
        )?;
        Ok(())
    }

    fn get_client(&self, client_id: &Uuid) -> Result<Option<BeaconClientRecord>, StoreError> {
        let raw: Option<String> = self
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT json FROM beacon_clients WHERE client_id = ?1",
                params![client_id.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        raw.map(|s| serde_json::from_str(&s))
            .transpose()
            .map_err(Into::into)
    }

    fn list_clients(&self) -> Result<Vec<BeaconClientRecord>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT json FROM beacon_clients")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    fn put_remote_share(&self, share: RemoteBeaconShare) -> Result<(), StoreError> {
        let json = serde_json::to_string(&share)?;
        self.conn.lock().unwrap().execute(
            "INSERT OR REPLACE INTO remote_shares (client_id, json) VALUES (?1, ?2)",
            params![share.client_id.to_string(), json],
        )?;
        Ok(())
    }

    fn get_remote_share(&self, client_id: &Uuid) -> Result<Option<RemoteBeaconShare>, StoreError> {
        let raw: Option<String> = self
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT json FROM remote_shares WHERE client_id = ?1",
                params![client_id.to_string()],
                |row| row.get(0),
            )
            .optional()?;
        raw.map(|s| serde_json::from_str(&s))
            .transpose()
            .map_err(Into::into)
    }

    fn delete_remote_share(&self, client_id: &Uuid) -> Result<(), StoreError> {
        self.conn.lock().unwrap().execute(
            "DELETE FROM remote_shares WHERE client_id = ?1",
            params![client_id.to_string()],
        )?;
        Ok(())
    }

    fn upsert_panic_state(&self, record: PanicStateRecord) -> Result<(), StoreError> {
        let json = serde_json::to_string(&record)?;
        self.conn.lock().unwrap().execute(
            "INSERT OR REPLACE INTO panic_states (scope_key, json) VALUES (?1, ?2)",
            params![record.scope_key, json],
        )?;
        Ok(())
    }

    fn get_panic_state(&self, scope_key: &str) -> Result<Option<PanicStateRecord>, StoreError> {
        let raw: Option<String> = self
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT json FROM panic_states WHERE scope_key = ?1",
                params![scope_key],
                |row| row.get(0),
            )
            .optional()?;
        raw.map(|s| serde_json::from_str(&s))
            .transpose()
            .map_err(Into::into)
    }

    fn list_panic_states(&self) -> Result<Vec<PanicStateRecord>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT json FROM panic_states")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }

    fn append_audit(&self, event: &AuditEvent) -> Result<(), StoreError> {
        let json = serde_json::to_string(event)?;
        self.conn.lock().unwrap().execute(
            "INSERT INTO audit_events (event_id, json) VALUES (?1, ?2)",
            params![event.event_id.to_string(), json],
        )?;
        Ok(())
    }

    fn list_audits(&self) -> Result<Vec<AuditEvent>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT json FROM audit_events ORDER BY rowid ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(serde_json::from_str(&r?)?);
        }
        Ok(out)
    }
}
