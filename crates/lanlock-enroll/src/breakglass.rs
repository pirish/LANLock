use std::{
    collections::HashMap,
    io::{Cursor, Read},
    path::Path,
};

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use chrono::Utc;
use flate2::{read::GzDecoder, write::GzEncoder, Compression};
use hkdf::Hkdf;
use lanlock_core::{config::LuksKeyslotBinding, luks::LuksBackend};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const ENC_ENVELOPE_MAGIC: &[u8; 10] = b"LANLOCKBG1";

#[derive(Debug, Error)]
pub enum BreakGlassError {
    #[error("LUKS operation failed: {0}")]
    Luks(#[from] lanlock_core::luks::LuksError),
    #[error("break-glass verification failed: {0}")]
    VerificationFailed(String),
    #[error("break-glass decryption failed (bad passphrase or corrupted envelope)")]
    DecryptionFailed,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakGlassKeyMode {
    DedicatedRandomKey,
    ExistingAdminPassphrase,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakGlassVolumeEntry {
    pub volume_uuid: String,
    pub device_path: String,
    pub luks_version: u8,
    pub cipher: String,
    pub auto_unlock_keyslot: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub breakglass_keyslot: Option<u8>,
    pub preserved_admin_keyslot: u8,
    pub header_backup_file: String,
    pub header_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BreakGlassManifest {
    pub schema_version: u8,
    pub recovery_fingerprint: String,
    pub client_id: Uuid,
    pub hostname: String,
    pub generated_at_utc: String,
    pub key_mode: BreakGlassKeyMode,
    pub volumes: Vec<BreakGlassVolumeEntry>,
}

pub struct BreakGlassResult {
    pub manifest: BreakGlassManifest,
    pub archive_encrypted: bool,
}

/// Generate a 160-bit CSPRNG recovery key formatted in 8 Crockford Base32 4-char groups
/// (`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`, zero ambiguous I/L/O/U characters).
pub fn generate_crockford_recovery_key() -> Zeroizing<String> {
    let mut rnd = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(rnd.as_mut());
    let mut out = Zeroizing::new(String::with_capacity(39));
    for (i, &b) in rnd.iter().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(CROCKFORD_ALPHABET[(b & 0x1F) as usize] as char);
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn render_recovery_instructions(manifest: &BreakGlassManifest, encrypted_archive: bool) -> String {
    let mut s = String::new();
    s.push_str("====================================================================\n");
    s.push_str("LAN LOCK — OFFLINE BREAK-GLASS EMERGENCY RECOVERY INSTRUCTIONS\n");
    s.push_str("====================================================================\n\n");
    s.push_str(&format!("Host:        {}\n", manifest.hostname));
    s.push_str(&format!("Client ID:   {}\n", manifest.client_id));
    s.push_str(&format!("Generated:   {}\n", manifest.generated_at_utc));
    s.push_str(&format!(
        "Fingerprint: {}\n\n",
        manifest.recovery_fingerprint
    ));
    s.push_str("These instructions require NO network access and NO LAN Lock server\n");
    s.push_str("or off-site beacon. Standard Linux rescue tools (cryptsetup, tar,\n");
    s.push_str("sha256sum) are sufficient to recover all encrypted data.\n\n");
    if encrypted_archive {
        s.push_str("NOTE: This package was stored inside an encrypted envelope.\n");
        s.push_str(
            "Decrypt it first with: lanlock breakglass-decrypt --in <file> --out <tar.gz>\n\n",
        );
    }
    s.push_str("STEP 1: Boot a standard Linux live/rescue environment and identify volumes:\n");
    s.push_str("  lsblk -f\n");
    s.push_str("  blkid\n\n");
    s.push_str("STEP 2: Unlock each enrolled LUKS volume using recovery-key.txt:\n");
    for vol in &manifest.volumes {
        s.push_str(&format!(
            "  # Volume {} ({}, LUKS{}, cipher {})\n",
            vol.volume_uuid, vol.device_path, vol.luks_version, vol.cipher
        ));
        s.push_str(&format!(
            "  cryptsetup open /dev/disk/by-uuid/{} lanlock_recovery_{}\n",
            vol.volume_uuid,
            &vol.volume_uuid[..8.min(vol.volume_uuid.len())]
        ));
    }
    s.push_str(
        "\n  When prompted for a passphrase, enter the recovery key from recovery-key.txt\n",
    );
    s.push_str("  (or your preserved administrator passphrase in slot 0).\n\n");
    s.push_str("STEP 3 (ONLY if the on-disk LUKS header is corrupted or wiped):\n");
    for vol in &manifest.volumes {
        s.push_str(&format!(
            "  echo \"{}  {}\" | sha256sum -c -\n",
            vol.header_sha256, vol.header_backup_file
        ));
        s.push_str(&format!(
            "  cryptsetup luksHeaderRestore {} --header-backup-file {}\n",
            vol.device_path, vol.header_backup_file
        ));
    }
    s.push_str(
        "\nSTEP 4: Mount recovered filesystem(s) and optionally disable LAN Lock early boot:\n",
    );
    s.push_str("  mount /dev/mapper/lanlock_recovery_<prefix> /mnt\n");
    s.push_str("  rm -f /mnt/etc/dracut.conf.d/90-lanlock.conf /mnt/etc/lanlock/client.json\n");
    s.push_str("  chroot /mnt dracut --force\n");
    s
}

/// Build and write a self-contained Break-Glass Emergency Recovery Package (`FR-012`, `SC-006`).
#[allow(clippy::too_many_arguments)]
pub fn create_breakglass_package(
    client_id: Uuid,
    hostname: &str,
    bindings: &[LuksKeyslotBinding],
    key_mode: BreakGlassKeyMode,
    recovery_key: Option<&str>,
    encrypt_passphrase: Option<&[u8]>,
    luks: &dyn LuksBackend,
    dest_path: &Path,
) -> Result<BreakGlassResult, BreakGlassError> {
    let temp_hdr_dir = std::env::temp_dir().join(format!(
        "lanlock-bg-{}-{}",
        std::process::id(),
        Uuid::new_v4()
    ));
    std::fs::create_dir_all(&temp_hdr_dir)?;

    let mut volume_entries = Vec::with_capacity(bindings.len());
    let mut header_blobs: Vec<(String, Vec<u8>)> = Vec::with_capacity(bindings.len());
    let mut fp_hasher = Sha256::new();
    fp_hasher.update(client_id.as_bytes());
    fp_hasher.update(hostname.as_bytes());

    let res = (|| -> Result<(), BreakGlassError> {
        for b in bindings {
            let hdr_rel = format!("headers/{}.luks.hdr", b.volume_uuid);
            let hdr_tmp = temp_hdr_dir.join(format!("{}.luks.hdr", b.volume_uuid));
            luks.backup_header(&b.device_path, &hdr_tmp)?;
            let hdr_bytes = std::fs::read(&hdr_tmp)?;
            let hdr_sha = sha256_hex(&hdr_bytes);
            fp_hasher.update(hdr_sha.as_bytes());
            volume_entries.push(BreakGlassVolumeEntry {
                volume_uuid: b.volume_uuid.clone(),
                device_path: b.device_path.clone(),
                luks_version: b.luks_version,
                cipher: b.cipher.clone(),
                auto_unlock_keyslot: b.auto_unlock_keyslot,
                breakglass_keyslot: b.breakglass_keyslot,
                preserved_admin_keyslot: b.preserved_admin_keyslot,
                header_backup_file: hdr_rel.clone(),
                header_sha256: hdr_sha,
            });
            header_blobs.push((hdr_rel, hdr_bytes));
        }
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&temp_hdr_dir);
    res?;

    let fp_hex = hex::encode(fp_hasher.finalize());
    let recovery_fingerprint = fp_hex[..6].to_ascii_uppercase();

    let manifest = BreakGlassManifest {
        schema_version: 1,
        recovery_fingerprint,
        client_id,
        hostname: hostname.to_string(),
        generated_at_utc: Utc::now().to_rfc3339(),
        key_mode,
        volumes: volume_entries,
    };

    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    let recovery_txt = Zeroizing::new(match (key_mode, recovery_key) {
        (BreakGlassKeyMode::DedicatedRandomKey, Some(key)) => format!(
            "# LAN Lock Dedicated Break-Glass Recovery Key\n\
             # Enter this exact string at the cryptsetup passphrase prompt:\n\
             {key}\n"
        ),
        _ => "# Break-Glass Mode: Existing Administrator Passphrase\n\
              # Your verified administrator recovery passphrase in slot 0 unlocks this volume.\n\
              # It is intentionally not duplicated in plaintext here.\n"
            .to_string(),
    });
    let instructions_txt = render_recovery_instructions(&manifest, encrypt_passphrase.is_some());

    // Build deterministic tar.gz in memory
    let tar_gz_bytes = Zeroizing::new({
        let gz = GzEncoder::new(Vec::new(), Compression::default());
        let mut tar_builder = tar::Builder::new(gz);
        let root_prefix = format!("lanlock-breakglass-{hostname}");

        append_tar_file(
            &mut tar_builder,
            &format!("{root_prefix}/manifest.json"),
            &manifest_bytes,
            0o600,
        )?;
        append_tar_file(
            &mut tar_builder,
            &format!("{root_prefix}/recovery-key.txt"),
            recovery_txt.as_bytes(),
            0o600,
        )?;
        append_tar_file(
            &mut tar_builder,
            &format!("{root_prefix}/RECOVERY-INSTRUCTIONS.txt"),
            instructions_txt.as_bytes(),
            0o644,
        )?;
        for (rel, bytes) in &header_blobs {
            append_tar_file(
                &mut tar_builder,
                &format!("{root_prefix}/{rel}"),
                bytes,
                0o600,
            )?;
        }
        let gz = tar_builder.into_inner()?;
        gz.finish()?
    });

    if let Some(parent) = dest_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let archive_encrypted = if let Some(pass) = encrypt_passphrase {
        let encrypted = encrypt_envelope(&tar_gz_bytes, pass)?;
        std::fs::write(dest_path, encrypted)?;
        true
    } else {
        std::fs::write(dest_path, tar_gz_bytes.as_slice())?;
        false
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dest_path, std::fs::Permissions::from_mode(0o600));
    }

    Ok(BreakGlassResult {
        manifest,
        archive_encrypted,
    })
}

fn append_tar_file<W: std::io::Write>(
    builder: &mut tar::Builder<W>,
    path: &str,
    data: &[u8],
    mode: u32,
) -> Result<(), std::io::Error> {
    let mut header = tar::Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(mode);
    header.set_cksum();
    builder.append_data(&mut header, path, data)
}

fn derive_archive_key(passphrase: &[u8], salt: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(salt), passphrase);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(b"lanlock-v1-breakglass-archive", key.as_mut())
        .expect("HKDF expand 32 bytes");
    key
}

pub fn encrypt_envelope(plaintext: &[u8], passphrase: &[u8]) -> Result<Vec<u8>, BreakGlassError> {
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);
    let key = derive_archive_key(passphrase, &salt);
    let cipher = ChaCha20Poly1305::new(key.as_ref().into());
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: ENC_ENVELOPE_MAGIC,
            },
        )
        .map_err(|_| BreakGlassError::DecryptionFailed)?;

    let mut out = Vec::with_capacity(ENC_ENVELOPE_MAGIC.len() + 16 + 12 + ct.len());
    out.extend_from_slice(ENC_ENVELOPE_MAGIC);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn decrypt_envelope(
    envelope: &[u8],
    passphrase: &[u8],
) -> Result<Zeroizing<Vec<u8>>, BreakGlassError> {
    let header_len = ENC_ENVELOPE_MAGIC.len() + 16 + 12;
    if envelope.len() <= header_len || &envelope[..ENC_ENVELOPE_MAGIC.len()] != ENC_ENVELOPE_MAGIC {
        return Err(BreakGlassError::DecryptionFailed);
    }
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&envelope[10..26]);
    let mut nonce_bytes = [0u8; 12];
    nonce_bytes.copy_from_slice(&envelope[26..38]);
    let ct = &envelope[38..];

    let key = derive_archive_key(passphrase, &salt);
    let cipher = ChaCha20Poly1305::new(key.as_ref().into());
    let pt = cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: ct,
                aad: ENC_ENVELOPE_MAGIC,
            },
        )
        .map_err(|_| BreakGlassError::DecryptionFailed)?;
    Ok(Zeroizing::new(pt))
}

/// Extract and verify a break-glass recovery package offline against `luks` (`FR-013`, `SC-006`).
pub fn verify_breakglass_package(
    archive_path: &Path,
    decrypt_passphrase: Option<&[u8]>,
    luks: &dyn LuksBackend,
) -> Result<BreakGlassManifest, BreakGlassError> {
    let raw = std::fs::read(archive_path)?;
    let tar_gz = if raw.starts_with(ENC_ENVELOPE_MAGIC) {
        let pass = decrypt_passphrase.ok_or(BreakGlassError::DecryptionFailed)?;
        decrypt_envelope(&raw, pass)?
    } else {
        Zeroizing::new(raw)
    };

    let gz = GzDecoder::new(Cursor::new(tar_gz.as_slice()));
    let mut archive = tar::Archive::new(gz);

    let mut manifest: Option<BreakGlassManifest> = None;
    let mut recovery_key_txt: Option<Zeroizing<String>> = None;
    let mut instructions: Option<String> = None;
    let mut headers: HashMap<String, Vec<u8>> = HashMap::new();

    for entry in archive.entries()? {
        let mut entry = entry?;
        let path_str = entry.path()?.to_string_lossy().to_string();
        let mut buf = Vec::new();
        entry.read_to_end(&mut buf)?;

        if path_str.ends_with("/manifest.json") || path_str == "manifest.json" {
            manifest = Some(serde_json::from_slice(&buf)?);
        } else if path_str.ends_with("/recovery-key.txt") || path_str == "recovery-key.txt" {
            recovery_key_txt = Some(Zeroizing::new(String::from_utf8_lossy(&buf).to_string()));
        } else if path_str.ends_with("/RECOVERY-INSTRUCTIONS.txt") {
            instructions = Some(String::from_utf8_lossy(&buf).to_string());
        } else if let Some(idx) = path_str.find("headers/") {
            headers.insert(path_str[idx..].to_string(), buf);
        }
    }

    let manifest = manifest
        .ok_or_else(|| BreakGlassError::VerificationFailed("missing manifest.json".to_string()))?;
    let instr = instructions.ok_or_else(|| {
        BreakGlassError::VerificationFailed("missing RECOVERY-INSTRUCTIONS.txt".to_string())
    })?;
    if !instr.contains("cryptsetup open") || !instr.contains("luksHeaderRestore") {
        return Err(BreakGlassError::VerificationFailed(
            "RECOVERY-INSTRUCTIONS.txt missing offline rescue commands".to_string(),
        ));
    }

    // Verify every volume's header backup SHA-256 checksum
    for vol in &manifest.volumes {
        let hdr = headers.get(&vol.header_backup_file).ok_or_else(|| {
            BreakGlassError::VerificationFailed(format!(
                "missing header backup {}",
                vol.header_backup_file
            ))
        })?;
        if sha256_hex(hdr) != vol.header_sha256 {
            return Err(BreakGlassError::VerificationFailed(format!(
                "header SHA-256 mismatch for {}",
                vol.volume_uuid
            )));
        }
    }

    // When DedicatedRandomKey mode, extract the recovery key and verify it unlocks EVERY volume!
    if manifest.key_mode == BreakGlassKeyMode::DedicatedRandomKey {
        let txt = recovery_key_txt.ok_or_else(|| {
            BreakGlassError::VerificationFailed("missing recovery-key.txt".to_string())
        })?;
        let key_line = Zeroizing::new(
            txt.lines()
                .map(str::trim)
                .find(|l| !l.is_empty() && !l.starts_with('#'))
                .ok_or_else(|| {
                    BreakGlassError::VerificationFailed(
                        "recovery-key.txt contains no recovery key".to_string(),
                    )
                })?
                .to_string(),
        );
        for vol in &manifest.volumes {
            let slot = luks.verify_key(&vol.device_path, key_line.as_bytes())?;
            if slot.is_none() {
                return Err(BreakGlassError::VerificationFailed(format!(
                    "recovery key does not unlock volume {}",
                    vol.volume_uuid
                )));
            }
        }
    }

    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lanlock_core::luks::MockLuksBackend;

    #[test]
    fn breakglass_encrypted_and_plain_roundtrip_and_instructions() {
        let luks = MockLuksBackend::new();
        luks.add_mock_volume(
            "/dev/sda2",
            "11111111-2222-3333-4444-555555555555",
            2,
            32,
            0,
            b"admin-pass",
        );
        let rec_key = generate_crockford_recovery_key();
        assert_eq!(rec_key.len(), 39);
        let bg_slot = luks
            .add_keyslot("/dev/sda2", b"admin-pass", rec_key.as_bytes())
            .unwrap();

        let bindings = vec![LuksKeyslotBinding {
            volume_uuid: "11111111-2222-3333-4444-555555555555".to_string(),
            device_path: "/dev/sda2".to_string(),
            luks_version: 2,
            cipher: "aes-xts-plain64".to_string(),
            auto_unlock_keyslot: 1,
            breakglass_keyslot: Some(bg_slot),
            preserved_admin_keyslot: 0,
            share_epoch: 1,
        }];

        let dir = std::env::temp_dir().join(format!("lanlock-bg-unit-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        // Plain tar.gz roundtrip
        let plain_path = dir.join("bg.tar.gz");
        let res = create_breakglass_package(
            Uuid::new_v4(),
            "host01",
            &bindings,
            BreakGlassKeyMode::DedicatedRandomKey,
            Some(&rec_key),
            None,
            &luks,
            &plain_path,
        )
        .unwrap();
        assert!(!res.archive_encrypted);
        let verified = verify_breakglass_package(&plain_path, None, &luks).unwrap();
        assert_eq!(
            verified.recovery_fingerprint,
            res.manifest.recovery_fingerprint
        );

        // Encrypted envelope roundtrip + wrong passphrase rejection
        let enc_path = dir.join("bg.tar.gz.enc");
        let res_enc = create_breakglass_package(
            Uuid::new_v4(),
            "host01",
            &bindings,
            BreakGlassKeyMode::DedicatedRandomKey,
            Some(&rec_key),
            Some(b"vault-passphrase"),
            &luks,
            &enc_path,
        )
        .unwrap();
        assert!(res_enc.archive_encrypted);
        assert!(verify_breakglass_package(&enc_path, Some(b"wrong"), &luks).is_err());
        verify_breakglass_package(&enc_path, Some(b"vault-passphrase"), &luks).unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }
}
