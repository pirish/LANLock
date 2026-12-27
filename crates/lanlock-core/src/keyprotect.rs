use std::{
    path::Path,
    process::{Command, Stdio},
};

use ed25519_dalek::SigningKey;
use lanlock_proto::crypto::Secret32;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::config::IdentityKeyMode;

#[derive(Debug, Error)]
pub enum KeyProtectError {
    #[error("TPM 2.0 device or tpm2-tools unavailable")]
    TpmUnavailable,
    #[error("TPM 2.0 command failed: {0}")]
    TpmFailed(String),
    #[error("invalid identity key material: {0}")]
    InvalidKey(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Seals and unseals the client's Ed25519 authentication private key for early-boot initramfs (`FR-020`).
pub trait KeyProtectionProvider: Send + Sync {
    fn seal_identity_key(
        &self,
        key_seed: &Secret32,
        dest_dir: &Path,
    ) -> Result<(IdentityKeyMode, String, Option<String>), KeyProtectError>;

    fn unseal_identity_key(
        &self,
        mode: IdentityKeyMode,
        key_path: &Path,
    ) -> Result<SigningKey, KeyProtectError>;
}

/// `0600` keyfile provider (used as explicit fallback on non-TPM hosts).
#[derive(Debug, Default, Clone)]
pub struct FileKeyProvider;

impl KeyProtectionProvider for FileKeyProvider {
    fn seal_identity_key(
        &self,
        key_seed: &Secret32,
        dest_dir: &Path,
    ) -> Result<(IdentityKeyMode, String, Option<String>), KeyProtectError> {
        std::fs::create_dir_all(dest_dir)?;
        let path = dest_dir.join("identity.key");
        let hex_seed = Zeroizing::new(hex::encode(key_seed.as_bytes()));
        std::fs::write(&path, hex_seed.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        Ok((
            IdentityKeyMode::File,
            path.to_string_lossy().to_string(),
            Some(
                "TPM 2.0 not detected; client authentication key stored as 0600 initramfs keyfile (joint seizure remains protected by off-site beacon split shares and ASN/dead-man gating)."
                    .to_string(),
            ),
        ))
    }

    fn unseal_identity_key(
        &self,
        mode: IdentityKeyMode,
        key_path: &Path,
    ) -> Result<SigningKey, KeyProtectError> {
        if mode != IdentityKeyMode::File {
            return Err(KeyProtectError::InvalidKey(
                "FileKeyProvider cannot unseal non-file key mode".to_string(),
            ));
        }
        let raw_hex = Zeroizing::new(std::fs::read_to_string(key_path)?);
        let decoded = Zeroizing::new(
            hex::decode(raw_hex.trim())
                .map_err(|_| KeyProtectError::InvalidKey("invalid hex keyfile".to_string()))?,
        );
        let arr: [u8; 32] = decoded.as_slice().try_into().map_err(|_| {
            KeyProtectError::InvalidKey("identity key must be 32 bytes".to_string())
        })?;
        Ok(SigningKey::from_bytes(&arr))
    }
}

#[derive(Serialize, Deserialize)]
struct Tpm2SealedBlob {
    schema_version: u8,
    pub_hex: String,
    priv_hex: String,
}

/// Hardware-bound TPM 2.0 sealing provider invoking standard `tpm2-tools` against `/dev/tpmrm0`.
#[derive(Debug, Default, Clone)]
pub struct Tpm2KeyProvider;

impl Tpm2KeyProvider {
    pub fn is_available() -> bool {
        Path::new("/dev/tpmrm0").exists()
            && Command::new("tpm2_createprimary")
                .arg("--version")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
            && Command::new("tpm2_unseal")
                .arg("--version")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
    }
}

impl KeyProtectionProvider for Tpm2KeyProvider {
    fn seal_identity_key(
        &self,
        key_seed: &Secret32,
        dest_dir: &Path,
    ) -> Result<(IdentityKeyMode, String, Option<String>), KeyProtectError> {
        if !Self::is_available() {
            return Err(KeyProtectError::TpmUnavailable);
        }
        std::fs::create_dir_all(dest_dir)?;
        let work = dest_dir.join(".tpm2_work");
        std::fs::create_dir_all(&work)?;
        let primary_ctx = work.join("primary.ctx");
        let pub_path = work.join("sealed.pub");
        let priv_path = work.join("sealed.priv");

        let st1 = Command::new("tpm2_createprimary")
            .args(["-C", "o", "-c", primary_ctx.to_str().unwrap_or_default()])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()?;
        if !st1.status.success() {
            let _ = std::fs::remove_dir_all(&work);
            return Err(KeyProtectError::TpmFailed(
                String::from_utf8_lossy(&st1.stderr).trim().to_string(),
            ));
        }

        let mut create_cmd = Command::new("tpm2_create")
            .args([
                "-C",
                primary_ctx.to_str().unwrap_or_default(),
                "-i",
                "-",
                "-u",
                pub_path.to_str().unwrap_or_default(),
                "-r",
                priv_path.to_str().unwrap_or_default(),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;

        if let Some(mut stdin) = create_cmd.stdin.take() {
            use std::io::Write;
            stdin.write_all(key_seed.as_bytes())?;
        }
        let st2 = create_cmd.wait_with_output()?;
        if !st2.status.success() {
            let _ = std::fs::remove_dir_all(&work);
            return Err(KeyProtectError::TpmFailed(
                String::from_utf8_lossy(&st2.stderr).trim().to_string(),
            ));
        }

        let pub_bytes = std::fs::read(&pub_path)?;
        let priv_bytes = std::fs::read(&priv_path)?;
        let _ = std::fs::remove_dir_all(&work);

        let blob = Tpm2SealedBlob {
            schema_version: 1,
            pub_hex: hex::encode(pub_bytes),
            priv_hex: hex::encode(priv_bytes),
        };
        let out_path = dest_dir.join("identity.tpm2.json");
        std::fs::write(&out_path, serde_json::to_string_pretty(&blob)?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&out_path, std::fs::Permissions::from_mode(0o600));
        }

        Ok((
            IdentityKeyMode::Tpm2,
            out_path.to_string_lossy().to_string(),
            None,
        ))
    }

    fn unseal_identity_key(
        &self,
        mode: IdentityKeyMode,
        key_path: &Path,
    ) -> Result<SigningKey, KeyProtectError> {
        if mode != IdentityKeyMode::Tpm2 {
            return Err(KeyProtectError::InvalidKey(
                "Tpm2KeyProvider requires IdentityKeyMode::Tpm2".to_string(),
            ));
        }
        if !Self::is_available() {
            return Err(KeyProtectError::TpmUnavailable);
        }
        let blob: Tpm2SealedBlob = serde_json::from_str(&std::fs::read_to_string(key_path)?)?;
        let pub_bytes = hex::decode(&blob.pub_hex)
            .map_err(|_| KeyProtectError::InvalidKey("bad tpm2 pub_hex".to_string()))?;
        let priv_bytes = hex::decode(&blob.priv_hex)
            .map_err(|_| KeyProtectError::InvalidKey("bad tpm2 priv_hex".to_string()))?;

        let work = std::env::temp_dir().join(format!("lanlock-tpm-{}", std::process::id()));
        std::fs::create_dir_all(&work)?;
        let primary_ctx = work.join("primary.ctx");
        let obj_ctx = work.join("obj.ctx");
        let pub_path = work.join("sealed.pub");
        let priv_path = work.join("sealed.priv");
        std::fs::write(&pub_path, pub_bytes)?;
        std::fs::write(&priv_path, priv_bytes)?;

        let run_step = || -> Result<Zeroizing<Vec<u8>>, KeyProtectError> {
            let st1 = Command::new("tpm2_createprimary")
                .args(["-C", "o", "-c", primary_ctx.to_str().unwrap_or_default()])
                .output()?;
            if !st1.status.success() {
                return Err(KeyProtectError::TpmFailed(
                    String::from_utf8_lossy(&st1.stderr).trim().to_string(),
                ));
            }
            let st2 = Command::new("tpm2_load")
                .args([
                    "-C",
                    primary_ctx.to_str().unwrap_or_default(),
                    "-u",
                    pub_path.to_str().unwrap_or_default(),
                    "-r",
                    priv_path.to_str().unwrap_or_default(),
                    "-c",
                    obj_ctx.to_str().unwrap_or_default(),
                ])
                .output()?;
            if !st2.status.success() {
                return Err(KeyProtectError::TpmFailed(
                    String::from_utf8_lossy(&st2.stderr).trim().to_string(),
                ));
            }
            let st3 = Command::new("tpm2_unseal")
                .args(["-c", obj_ctx.to_str().unwrap_or_default()])
                .output()?;
            if !st3.status.success() {
                return Err(KeyProtectError::TpmFailed(
                    String::from_utf8_lossy(&st3.stderr).trim().to_string(),
                ));
            }
            Ok(Zeroizing::new(st3.stdout))
        };

        let result = run_step();
        let _ = std::fs::remove_dir_all(&work);
        let unsealed = result?;
        let arr: [u8; 32] = unsealed
            .as_slice()
            .try_into()
            .map_err(|_| KeyProtectError::InvalidKey("unsealed TPM key != 32 bytes".to_string()))?;
        Ok(SigningKey::from_bytes(&arr))
    }
}

/// Auto-selecting key protection provider (`FR-020`): uses TPM 2.0 when available,
/// falling back cleanly with an explicit warning to `0600` file key protection.
#[derive(Debug, Default, Clone)]
pub struct AutoKeyProtectionProvider {
    pub force_file_fallback: bool,
}

impl KeyProtectionProvider for AutoKeyProtectionProvider {
    fn seal_identity_key(
        &self,
        key_seed: &Secret32,
        dest_dir: &Path,
    ) -> Result<(IdentityKeyMode, String, Option<String>), KeyProtectError> {
        if !self.force_file_fallback && Tpm2KeyProvider::is_available() {
            if let Ok(res) = Tpm2KeyProvider.seal_identity_key(key_seed, dest_dir) {
                return Ok(res);
            }
        }
        FileKeyProvider.seal_identity_key(key_seed, dest_dir)
    }

    fn unseal_identity_key(
        &self,
        mode: IdentityKeyMode,
        key_path: &Path,
    ) -> Result<SigningKey, KeyProtectError> {
        match mode {
            IdentityKeyMode::Tpm2 => Tpm2KeyProvider.unseal_identity_key(mode, key_path),
            IdentityKeyMode::File => FileKeyProvider.unseal_identity_key(mode, key_path),
        }
    }
}
