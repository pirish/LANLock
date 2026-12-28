use std::{
    io::{Read, Write},
    path::Path,
};

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use chrono::Utc;
use ed25519_dalek::SigningKey;
use flate2::{read::GzDecoder, write::GzEncoder, Compression};
use lanlock_core::{
    appliance::{AdminAccountRecord, ApplianceMetaRecord, SessionSecurityConfig},
    audit::{AuditCheckpoint, AuditEvent},
    model::{
        AttestationPolicy, ClientIdentity, LocalSecretShare, PanicStateRecord,
        RegisteredBeaconRelay,
    },
    store::{ServerStateSnapshot, ServerStore, SqliteServerStore, StoreError},
};
use lanlock_proto::crypto::Secret32;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::{
    appliance::{
        load_appliance, write_atomic_secret_file, ApplianceError, AppliancePaths, LoadedAppliance,
    },
    auth::{
        derive_key_argon2id, AuthError, ARGON2_M_KIB, ARGON2_P_COST, ARGON2_T_COST,
        MIN_ADMIN_PASSWORD_LEN,
    },
};

pub const BACKUP_MAGIC: &str = "LANLOCK_BACKUP_V1";
pub const BACKUP_FORMAT_VERSION: u8 = 1;

#[derive(Debug, Error)]
pub enum BackupError {
    #[error("backup passphrase must be at least {MIN_ADMIN_PASSWORD_LEN} characters long")]
    WeakPassphrase,
    #[error("backup authentication or decryption failed (wrong passphrase or tampered archive)")]
    AuthFailed,
    #[error("corrupt or unsupported backup archive: {0}")]
    InvalidFormat(String),
    #[error("target server is already initialized (pass --force or confirm overwrite to replace live state)")]
    TargetAlreadyInitialized,
    #[error("KDF error: {0}")]
    Kdf(#[from] AuthError),
    #[error("appliance error: {0}")]
    Appliance(#[from] ApplianceError),
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupEnvelopeHeader {
    pub magic: String,
    pub format_version: u8,
    pub server_id: String,
    pub created_at_utc: String,
    pub client_count: usize,
    pub policy_count: usize,
    pub beacon_count: usize,
    pub kdf: String,
    pub kdf_m_kib: u32,
    pub kdf_t_cost: u32,
    pub kdf_p_cost: u32,
    pub salt_hex: String,
    pub nonce_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedBackupFile {
    pub header: BackupEnvelopeHeader,
    pub ciphertext_b64: String,
}

/// Complete decrypted backup interior (`FR-027`). Strictly NEVER contains complete client LUKS keys.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerBackupPayload {
    pub schema_version: u8,
    pub server_id: String,
    pub server_ed25519_seed_hex: String,
    pub storage_key_hex: String,
    pub admin: AdminAccountRecord,
    pub tls_cert_pem: String,
    pub tls_key_pem: String,
    pub session_security: SessionSecurityConfig,
    pub audit_max_entries: usize,
    pub default_policy_id: Option<uuid::Uuid>,
    pub created_at_utc: String,
    pub updated_at_utc: String,
    pub policies: Vec<AttestationPolicy>,
    pub clients: Vec<ClientIdentity>,
    pub local_shares: Vec<LocalSecretShare>,
    pub beacon_relays: Vec<RegisteredBeaconRelay>,
    pub panic_states: Vec<PanicStateRecord>,
    pub audit_checkpoint: Option<AuditCheckpoint>,
    pub audit_events: Vec<AuditEvent>,
}

/// Non-secret summary returned by dry-run verification (`FR-028`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupVerifySummary {
    pub server_id: String,
    pub created_at_utc: String,
    pub client_count: usize,
    pub policy_count: usize,
    pub beacon_count: usize,
    pub audit_event_count: usize,
    pub has_audit_checkpoint: bool,
    pub admin_username: String,
    pub totp_enabled: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct RestoreOptions {
    pub force_overwrite: bool,
    pub keep_local_admin: bool,
    pub keep_local_tls: bool,
}

/// Build an authenticated, encrypted `.llbak` archive in memory from live store + keys (`FR-027`).
#[allow(clippy::too_many_arguments)]
pub fn export_encrypted_backup_bytes(
    store: &dyn ServerStore,
    meta: &ApplianceMetaRecord,
    server_sk: &SigningKey,
    storage_key: &Secret32,
    tls_cert_pem: &[u8],
    tls_key_pem: &[u8],
    passphrase: &str,
) -> Result<Vec<u8>, BackupError> {
    if passphrase.len() < MIN_ADMIN_PASSWORD_LEN {
        return Err(BackupError::WeakPassphrase);
    }

    let policies = store.list_policies()?;
    let clients = store.list_clients()?;
    let local_shares = store.list_local_shares()?;
    let beacon_relays = store.list_beacon_relays()?;
    let panic_states = store.list_panic_states()?;
    let audit_checkpoint = store.get_audit_checkpoint()?;
    let audit_events = store.list_audits()?;

    let payload = ServerBackupPayload {
        schema_version: 1,
        server_id: meta.server_id.clone(),
        server_ed25519_seed_hex: hex::encode(server_sk.to_bytes()),
        storage_key_hex: hex::encode(storage_key.as_bytes()),
        admin: meta.admin.clone(),
        tls_cert_pem: String::from_utf8_lossy(tls_cert_pem).to_string(),
        tls_key_pem: String::from_utf8_lossy(tls_key_pem).to_string(),
        session_security: meta.session_security.clone(),
        audit_max_entries: meta.audit_max_entries,
        default_policy_id: meta.default_policy_id,
        created_at_utc: meta.created_at_utc.clone(),
        updated_at_utc: meta.updated_at_utc.clone(),
        policies,
        clients,
        local_shares,
        beacon_relays,
        panic_states,
        audit_checkpoint,
        audit_events,
    };

    let json_bytes = Zeroizing::new(serde_json::to_vec(&payload)?);
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&json_bytes)?;
    let compressed = Zeroizing::new(gz.finish()?);

    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let header = BackupEnvelopeHeader {
        magic: BACKUP_MAGIC.to_string(),
        format_version: BACKUP_FORMAT_VERSION,
        server_id: payload.server_id.clone(),
        created_at_utc: Utc::now().to_rfc3339(),
        client_count: payload.clients.len(),
        policy_count: payload.policies.len(),
        beacon_count: payload.beacon_relays.len(),
        kdf: "argon2id".to_string(),
        kdf_m_kib: ARGON2_M_KIB,
        kdf_t_cost: ARGON2_T_COST,
        kdf_p_cost: ARGON2_P_COST,
        salt_hex: hex::encode(salt),
        nonce_hex: hex::encode(nonce_bytes),
    };

    let aad = serde_json::to_vec(&header)?;
    let key = derive_key_argon2id(
        passphrase.as_bytes(),
        &salt,
        header.kdf_m_kib,
        header.kdf_t_cost,
        header.kdf_p_cost,
    )?;

    let cipher = ChaCha20Poly1305::new(key.as_bytes().into());
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: compressed.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| BackupError::AuthFailed)?;

    let envelope = EncryptedBackupFile {
        header,
        ciphertext_b64: B64.encode(&ciphertext),
    };
    Ok(serde_json::to_vec_pretty(&envelope)?)
}

/// Export encrypted `.llbak` directly from an initialized `--data-dir` to `out_path` (`0600`).
pub fn export_encrypted_backup_from_dir(
    data_dir: impl AsRef<Path>,
    out_path: impl AsRef<Path>,
    passphrase: &str,
) -> Result<BackupVerifySummary, BackupError> {
    let loaded = load_appliance(&data_dir)?;
    let store = SqliteServerStore::open(&loaded.paths.db_path)?;
    let bytes = export_encrypted_backup_bytes(
        &store,
        &loaded.meta,
        &loaded.server_sk,
        &loaded.storage_key,
        &loaded.tls_cert_pem,
        &loaded.tls_key_pem,
        passphrase,
    )?;
    write_atomic_secret_file(out_path.as_ref(), &bytes)?;
    verify_encrypted_backup_bytes(&bytes, passphrase)
}

/// Decrypt, decompress, authenticate, and validate a `.llbak` archive completely in memory (`SC-012`).
/// Performs ZERO mutations to any live database or filesystem state.
pub fn decrypt_and_validate_backup(
    archive_bytes: &[u8],
    passphrase: &str,
) -> Result<
    (
        BackupEnvelopeHeader,
        ServerBackupPayload,
        SigningKey,
        Secret32,
    ),
    BackupError,
> {
    let envelope: EncryptedBackupFile = serde_json::from_slice(archive_bytes)
        .map_err(|e| BackupError::InvalidFormat(format!("invalid envelope JSON: {e}")))?;

    if envelope.header.magic != BACKUP_MAGIC {
        return Err(BackupError::InvalidFormat(format!(
            "unexpected backup magic '{}'",
            envelope.header.magic
        )));
    }
    if envelope.header.format_version != BACKUP_FORMAT_VERSION {
        return Err(BackupError::InvalidFormat(format!(
            "unsupported backup format_version {}",
            envelope.header.format_version
        )));
    }
    if envelope.header.kdf != "argon2id" {
        return Err(BackupError::InvalidFormat(format!(
            "unsupported KDF '{}'",
            envelope.header.kdf
        )));
    }
    if envelope.header.kdf_m_kib < 8_192 || envelope.header.kdf_m_kib > 262_144 {
        return Err(BackupError::InvalidFormat(
            "Argon2id memory parameter out of safe Pi Zero bounds".to_string(),
        ));
    }

    let salt = hex::decode(envelope.header.salt_hex.trim())
        .map_err(|_| BackupError::InvalidFormat("invalid salt_hex".to_string()))?;
    if salt.len() != 16 {
        return Err(BackupError::InvalidFormat(
            "salt must be 16 bytes".to_string(),
        ));
    }
    let nonce_raw = hex::decode(envelope.header.nonce_hex.trim())
        .map_err(|_| BackupError::InvalidFormat("invalid nonce_hex".to_string()))?;
    let nonce_arr: [u8; 12] = nonce_raw
        .try_into()
        .map_err(|_| BackupError::InvalidFormat("nonce must be 12 bytes".to_string()))?;

    let ciphertext = B64
        .decode(envelope.ciphertext_b64.trim())
        .map_err(|_| BackupError::InvalidFormat("invalid ciphertext_b64".to_string()))?;

    let aad = serde_json::to_vec(&envelope.header)?;
    let key = derive_key_argon2id(
        passphrase.as_bytes(),
        &salt,
        envelope.header.kdf_m_kib,
        envelope.header.kdf_t_cost,
        envelope.header.kdf_p_cost,
    )?;

    let cipher = ChaCha20Poly1305::new(key.as_bytes().into());
    let compressed = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&nonce_arr),
                Payload {
                    msg: &ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| BackupError::AuthFailed)?,
    );

    let mut decoder = GzDecoder::new(compressed.as_slice());
    let mut json_buf = Zeroizing::new(Vec::new());
    decoder
        .read_to_end(&mut json_buf)
        .map_err(|e| BackupError::InvalidFormat(format!("gzip decompression failed: {e}")))?;

    let payload: ServerBackupPayload = serde_json::from_slice(&json_buf)
        .map_err(|e| BackupError::InvalidFormat(format!("corrupt backup payload JSON: {e}")))?;

    if payload.schema_version != 1 {
        return Err(BackupError::InvalidFormat(format!(
            "unsupported payload schema_version {}",
            payload.schema_version
        )));
    }
    payload
        .session_security
        .validate()
        .map_err(BackupError::InvalidFormat)?;

    // Validate cryptographic key material before allowing restore
    let sk_raw = Zeroizing::new(
        hex::decode(payload.server_ed25519_seed_hex.trim()).map_err(|_| {
            BackupError::InvalidFormat("invalid server_ed25519_seed_hex".to_string())
        })?,
    );
    let sk_arr: [u8; 32] = sk_raw
        .as_slice()
        .try_into()
        .map_err(|_| BackupError::InvalidFormat("server seed must be 32 bytes".to_string()))?;
    let server_sk = SigningKey::from_bytes(&sk_arr);

    let vk_raw = Zeroizing::new(
        hex::decode(payload.storage_key_hex.trim())
            .map_err(|_| BackupError::InvalidFormat("invalid storage_key_hex".to_string()))?,
    );
    let storage_key = Secret32::from_slice(&vk_raw)
        .map_err(|_| BackupError::InvalidFormat("storage key must be 32 bytes".to_string()))?;

    if payload.admin.username.trim().is_empty() || payload.admin.password_hash.trim().is_empty() {
        return Err(BackupError::InvalidFormat(
            "backup missing valid admin account record".to_string(),
        ));
    }

    Ok((envelope.header, payload, server_sk, storage_key))
}

/// Non-destructive dry-run verification of an encrypted `.llbak` byte slice (`FR-028`, `SC-012`).
pub fn verify_encrypted_backup_bytes(
    archive_bytes: &[u8],
    passphrase: &str,
) -> Result<BackupVerifySummary, BackupError> {
    let (header, payload, _, _) = decrypt_and_validate_backup(archive_bytes, passphrase)?;
    Ok(BackupVerifySummary {
        server_id: payload.server_id,
        created_at_utc: header.created_at_utc,
        client_count: payload.clients.len(),
        policy_count: payload.policies.len(),
        beacon_count: payload.beacon_relays.len(),
        audit_event_count: payload.audit_events.len(),
        has_audit_checkpoint: payload.audit_checkpoint.is_some(),
        admin_username: payload.admin.username,
        totp_enabled: payload.admin.totp_enabled,
    })
}

/// Validate completely in memory, then atomically restore onto `--data-dir` (`FR-027`, `FR-028`, `SC-011`).
pub fn restore_encrypted_backup_to_dir(
    data_dir: impl AsRef<Path>,
    archive_bytes: &[u8],
    passphrase: &str,
    opts: RestoreOptions,
) -> Result<LoadedAppliance, BackupError> {
    // 1. Validate 100% of archive BEFORE touching any file or SQLite table (`SC-012`)!
    let (_header, payload, server_sk, storage_key) =
        decrypt_and_validate_backup(archive_bytes, passphrase)?;

    let paths = AppliancePaths::from_dir(&data_dir);
    let existing = if paths.is_initialized() {
        if !opts.force_overwrite {
            return Err(BackupError::TargetAlreadyInitialized);
        }
        Some(load_appliance(&data_dir)?)
    } else {
        None
    };

    let final_admin = if opts.keep_local_admin {
        existing
            .as_ref()
            .map(|e| e.meta.admin.clone())
            .unwrap_or(payload.admin)
    } else {
        payload.admin
    };

    let (final_tls_cert, final_tls_key) = if opts.keep_local_tls {
        if let Some(ref ex) = existing {
            (ex.tls_cert_pem.clone(), ex.tls_key_pem.clone())
        } else {
            (
                payload.tls_cert_pem.into_bytes(),
                payload.tls_key_pem.into_bytes(),
            )
        }
    } else {
        (
            payload.tls_cert_pem.into_bytes(),
            payload.tls_key_pem.into_bytes(),
        )
    };

    if final_tls_cert.is_empty() || final_tls_key.is_empty() {
        return Err(BackupError::InvalidFormat(
            "restored TLS certificate or private key is empty".to_string(),
        ));
    }

    std::fs::create_dir_all(&paths.data_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&paths.data_dir, std::fs::Permissions::from_mode(0o700));
    }

    let meta = ApplianceMetaRecord {
        schema_version: 1,
        server_id: payload.server_id,
        initialized: true,
        admin: final_admin,
        session_security: payload.session_security,
        audit_max_entries: payload.audit_max_entries,
        default_policy_id: payload.default_policy_id,
        watchdog: None,
        created_at_utc: payload.created_at_utc,
        updated_at_utc: Utc::now().to_rfc3339(),
    };

    // 2. Atomically write 0600 key & TLS files, then replace all SQLite tables in one transaction
    let sk_hex = Zeroizing::new(hex::encode(server_sk.to_bytes()));
    let vk_hex = Zeroizing::new(hex::encode(storage_key.as_bytes()));
    write_atomic_secret_file(&paths.server_key_path, sk_hex.as_bytes())?;
    write_atomic_secret_file(&paths.storage_key_path, vk_hex.as_bytes())?;
    write_atomic_secret_file(&paths.tls_cert_path, &final_tls_cert)?;
    write_atomic_secret_file(&paths.tls_key_path, &final_tls_key)?;

    let store = SqliteServerStore::open(&paths.db_path)?;
    store.replace_all_state(ServerStateSnapshot {
        appliance_meta: Some(meta.clone()),
        policies: payload.policies,
        clients: payload.clients,
        local_shares: payload.local_shares,
        beacon_relays: payload.beacon_relays,
        panic_states: payload.panic_states,
        audit_checkpoint: payload.audit_checkpoint,
        audit_events: payload.audit_events,
    })?;

    Ok(LoadedAppliance {
        paths,
        meta,
        server_sk,
        storage_key,
        tls_cert_pem: final_tls_cert,
        tls_key_pem: final_tls_key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::appliance::{init_appliance, InitApplianceRequest};
    use tempfile::tempdir;

    #[test]
    fn backup_export_verify_and_tamper_rejection() {
        let tmp = tempdir().unwrap();
        let dir_a = tmp.path().join("srv-a");
        let loaded = init_appliance(
            &dir_a,
            InitApplianceRequest {
                server_id: "pi-zero-a".to_string(),
                admin_username: "admin".to_string(),
                admin_password: Zeroizing::new("Super-Strong-Admin-Pass-2026!".to_string()),
                tls_sans: vec!["lanlock.lan".to_string()],
                custom_tls_cert_pem: None,
                custom_tls_key_pem: None,
                session_security: SessionSecurityConfig::strict(),
                audit_max_entries: 10_000,
                force: false,
            },
        )
        .unwrap();

        let store = SqliteServerStore::open(&loaded.paths.db_path).unwrap();
        let archive = export_encrypted_backup_bytes(
            &store,
            &loaded.meta,
            &loaded.server_sk,
            &loaded.storage_key,
            &loaded.tls_cert_pem,
            &loaded.tls_key_pem,
            "Backup-Passphrase-2026-Strong!",
        )
        .unwrap();

        // Valid verify passes
        let summary =
            verify_encrypted_backup_bytes(&archive, "Backup-Passphrase-2026-Strong!").unwrap();
        assert_eq!(summary.server_id, "pi-zero-a");
        assert_eq!(summary.admin_username, "admin");

        // Wrong passphrase fails
        assert!(matches!(
            verify_encrypted_backup_bytes(&archive, "Wrong-Passphrase-2026-Strong!"),
            Err(BackupError::AuthFailed)
        ));

        // Header tamper fails (AAD protection!)
        let mut env: EncryptedBackupFile = serde_json::from_slice(&archive).unwrap();
        env.header.server_id = "evil-server".to_string();
        let tampered_hdr = serde_json::to_vec(&env).unwrap();
        assert!(matches!(
            verify_encrypted_backup_bytes(&tampered_hdr, "Backup-Passphrase-2026-Strong!"),
            Err(BackupError::AuthFailed)
        ));

        // Truncated archive fails
        assert!(verify_encrypted_backup_bytes(
            &archive[..archive.len() / 2],
            "Backup-Passphrase-2026-Strong!"
        )
        .is_err());
    }
}
