use std::path::{Path, PathBuf};

use chrono::Utc;
use ed25519_dalek::SigningKey;
use lanlock_core::{
    appliance::{
        AdminAccountRecord, ApplianceMetaRecord, SessionSecurityConfig, DEFAULT_AUDIT_MAX_ENTRIES,
        MIN_AUDIT_MAX_ENTRIES,
    },
    model::AttestationPolicy,
    store::{ServerStore, SqliteServerStore, StoreError},
};
use lanlock_proto::crypto::{generate_ed25519_keypair, generate_secret32, Secret32};
use rcgen::generate_simple_self_signed;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::auth::{hash_admin_password, AuthError};

#[derive(Debug, Error)]
pub enum ApplianceError {
    #[error("server data directory is not initialized (run `lanlock-server init` or start with `--allow-web-init`)")]
    NotInitialized,
    #[error("server data directory is already initialized (pass `--force` to overwrite)")]
    AlreadyInitialized,
    #[error("authentication error: {0}")]
    Auth(#[from] AuthError),
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TLS generation error: {0}")]
    Tls(String),
    #[error("invalid key material: {0}")]
    InvalidKey(String),
}

/// File layout inside `--data-dir` (e.g. `/var/lib/lanlock-server`, mode `0700`):
/// - `lanlock-server.db`       (SQLite WAL/FULL, `0600`)
/// - `server-audit.jsonl`      (append-only JSONL mirror, `0600`)
/// - `server_ed25519.key`      (64-char hex Ed25519 seed, `0600`)
/// - `storage_vault.key`       (64-char hex ChaCha20-Poly1305 vault key, `0600`)
/// - `webui-tls.crt.pem`       (HTTPS Web UI certificate)
/// - `webui-tls.key.pem`       (HTTPS Web UI private key, `0600`)
#[derive(Debug, Clone)]
pub struct AppliancePaths {
    pub data_dir: PathBuf,
    pub db_path: PathBuf,
    pub audit_jsonl_path: PathBuf,
    pub server_key_path: PathBuf,
    pub storage_key_path: PathBuf,
    pub tls_cert_path: PathBuf,
    pub tls_key_path: PathBuf,
}

impl AppliancePaths {
    pub fn from_dir(dir: impl AsRef<Path>) -> Self {
        let data_dir = dir.as_ref().to_path_buf();
        Self {
            db_path: data_dir.join("lanlock-server.db"),
            audit_jsonl_path: data_dir.join("server-audit.jsonl"),
            server_key_path: data_dir.join("server_ed25519.key"),
            storage_key_path: data_dir.join("storage_vault.key"),
            tls_cert_path: data_dir.join("webui-tls.crt.pem"),
            tls_key_path: data_dir.join("webui-tls.key.pem"),
            data_dir,
        }
    }

    pub fn is_initialized(&self) -> bool {
        if !self.db_path.exists()
            || !self.server_key_path.exists()
            || !self.storage_key_path.exists()
        {
            return false;
        }
        SqliteServerStore::open(&self.db_path)
            .ok()
            .and_then(|s| s.get_appliance_meta().ok().flatten())
            .is_some_and(|m| m.initialized)
    }
}

pub struct InitApplianceRequest {
    pub server_id: String,
    pub admin_username: String,
    pub admin_password: Zeroizing<String>,
    pub tls_sans: Vec<String>,
    pub custom_tls_cert_pem: Option<String>,
    pub custom_tls_key_pem: Option<String>,
    pub session_security: SessionSecurityConfig,
    pub audit_max_entries: usize,
    pub force: bool,
}

pub struct LoadedAppliance {
    pub paths: AppliancePaths,
    pub meta: ApplianceMetaRecord,
    pub server_sk: SigningKey,
    pub storage_key: Secret32,
    pub tls_cert_pem: Vec<u8>,
    pub tls_key_pem: Vec<u8>,
}

/// Generate a self-signed LAN TLS certificate/key pair with operator SANs (`FR-025`).
pub fn generate_self_signed_lan_tls(sans: &[String]) -> Result<(String, String), ApplianceError> {
    let mut subject_alt_names = if sans.is_empty() {
        vec!["localhost".to_string(), "127.0.0.1".to_string()]
    } else {
        sans.to_vec()
    };
    if !subject_alt_names.iter().any(|s| s == "localhost") {
        subject_alt_names.push("localhost".to_string());
    }
    if !subject_alt_names.iter().any(|s| s == "127.0.0.1") {
        subject_alt_names.push("127.0.0.1".to_string());
    }
    let cert = generate_simple_self_signed(subject_alt_names)
        .map_err(|e| ApplianceError::Tls(e.to_string()))?;
    Ok((cert.cert.pem(), cert.key_pair.serialize_pem()))
}

pub fn write_atomic_secret_file(path: &Path, content: &[u8]) -> Result<(), std::io::Error> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Perform secure-by-default first-run appliance initialization (`FR-025`).
pub fn init_appliance(
    data_dir: impl AsRef<Path>,
    req: InitApplianceRequest,
) -> Result<LoadedAppliance, ApplianceError> {
    let paths = AppliancePaths::from_dir(data_dir);
    if paths.is_initialized() && !req.force {
        return Err(ApplianceError::AlreadyInitialized);
    }
    if req.admin_username.trim().is_empty() {
        return Err(ApplianceError::InvalidKey(
            "admin username must not be empty".to_string(),
        ));
    }
    req.session_security
        .validate()
        .map_err(ApplianceError::InvalidKey)?;

    std::fs::create_dir_all(&paths.data_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&paths.data_dir, std::fs::Permissions::from_mode(0o700));
    }

    let password_hash = hash_admin_password(&req.admin_password)?;
    let server_sk = generate_ed25519_keypair();
    let storage_key = generate_secret32();

    let (tls_cert_pem, tls_key_pem) = match (req.custom_tls_cert_pem, req.custom_tls_key_pem) {
        (Some(c), Some(k)) => (c, k),
        _ => generate_self_signed_lan_tls(&req.tls_sans)?,
    };

    let sk_hex = Zeroizing::new(hex::encode(server_sk.to_bytes()));
    let vault_hex = Zeroizing::new(hex::encode(storage_key.as_bytes()));
    write_atomic_secret_file(&paths.server_key_path, sk_hex.as_bytes())?;
    write_atomic_secret_file(&paths.storage_key_path, vault_hex.as_bytes())?;
    write_atomic_secret_file(&paths.tls_cert_path, tls_cert_pem.as_bytes())?;
    write_atomic_secret_file(&paths.tls_key_path, tls_key_pem.as_bytes())?;

    let store = SqliteServerStore::open(&paths.db_path)?;
    let default_policy = AttestationPolicy {
        name: "default-appliance".to_string(),
        ..AttestationPolicy::default()
    };
    let default_policy_id = default_policy.policy_id;
    store.upsert_policy(default_policy)?;

    let now = Utc::now().to_rfc3339();
    let audit_cap = req.audit_max_entries.max(MIN_AUDIT_MAX_ENTRIES);
    let meta = ApplianceMetaRecord {
        schema_version: 1,
        server_id: if req.server_id.trim().is_empty() {
            "lanlock-server-1".to_string()
        } else {
            req.server_id.trim().to_string()
        },
        initialized: true,
        admin: AdminAccountRecord {
            username: req.admin_username.trim().to_string(),
            password_hash,
            totp_enabled: false,
            totp_secret_encrypted: None,
            totp_nonce: None,
            updated_at_utc: now.clone(),
        },
        session_security: req.session_security,
        audit_max_entries: if audit_cap == 0 {
            DEFAULT_AUDIT_MAX_ENTRIES
        } else {
            audit_cap
        },
        default_policy_id: Some(default_policy_id),
        watchdog: None,
        created_at_utc: now.clone(),
        updated_at_utc: now,
    };
    store.upsert_appliance_meta(meta.clone())?;

    Ok(LoadedAppliance {
        paths,
        meta,
        server_sk,
        storage_key,
        tls_cert_pem: tls_cert_pem.into_bytes(),
        tls_key_pem: tls_key_pem.into_bytes(),
    })
}

/// Load an already-initialized appliance from `--data-dir`; refuses uninitialized directories (`FR-025`).
pub fn load_appliance(data_dir: impl AsRef<Path>) -> Result<LoadedAppliance, ApplianceError> {
    let paths = AppliancePaths::from_dir(data_dir);
    if !paths.is_initialized() {
        return Err(ApplianceError::NotInitialized);
    }

    let sk_hex = Zeroizing::new(std::fs::read_to_string(&paths.server_key_path)?);
    let sk_raw = Zeroizing::new(
        hex::decode(sk_hex.trim())
            .map_err(|_| ApplianceError::InvalidKey("corrupt server_ed25519.key".to_string()))?,
    );
    let sk_arr: [u8; 32] = sk_raw.as_slice().try_into().map_err(|_| {
        ApplianceError::InvalidKey("server_ed25519.key must be 32 bytes".to_string())
    })?;
    let server_sk = SigningKey::from_bytes(&sk_arr);

    let vk_hex = Zeroizing::new(std::fs::read_to_string(&paths.storage_key_path)?);
    let vk_raw = Zeroizing::new(
        hex::decode(vk_hex.trim())
            .map_err(|_| ApplianceError::InvalidKey("corrupt storage_vault.key".to_string()))?,
    );
    let storage_key = Secret32::from_slice(&vk_raw).map_err(|_| {
        ApplianceError::InvalidKey("storage_vault.key must be 32 bytes".to_string())
    })?;

    let tls_cert_pem = std::fs::read(&paths.tls_cert_path)?;
    let tls_key_pem = std::fs::read(&paths.tls_key_path)?;

    let store = SqliteServerStore::open(&paths.db_path)?;
    let meta = store
        .get_appliance_meta()?
        .filter(|m| m.initialized)
        .ok_or(ApplianceError::NotInitialized)?;

    Ok(LoadedAppliance {
        paths,
        meta,
        server_sk,
        storage_key,
        tls_cert_pem,
        tls_key_pem,
    })
}

/// Local console/root credential recovery: sets a new strong password and optionally disables TOTP 2FA (`FR-030`).
pub fn reset_admin_credentials(
    data_dir: impl AsRef<Path>,
    new_username: Option<&str>,
    new_password: &str,
    disable_totp: bool,
) -> Result<ApplianceMetaRecord, ApplianceError> {
    let loaded = load_appliance(&data_dir)?;
    let store = SqliteServerStore::open(&loaded.paths.db_path)?;
    let mut meta = loaded.meta;
    if let Some(u) = new_username.filter(|s| !s.trim().is_empty()) {
        meta.admin.username = u.trim().to_string();
    }
    meta.admin.password_hash = hash_admin_password(new_password)?;
    if disable_totp {
        meta.admin.totp_enabled = false;
        meta.admin.totp_secret_encrypted = None;
        meta.admin.totp_nonce = None;
    }
    let now = Utc::now().to_rfc3339();
    meta.admin.updated_at_utc = now.clone();
    meta.updated_at_utc = now;
    store.upsert_appliance_meta(meta.clone())?;
    Ok(meta)
}
