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
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::Zeroizing;

const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const ENC_ENVELOPE_MAGIC: &[u8; 10] = b"LANLOCKBG1";
const ASYM_ENVELOPE_MAGIC: &[u8; 10] = b"LANLOCKBG2";
const ASYM_HKDF_INFO: &[u8] = b"lanlock-breakglass-v2-x25519-key";
pub const BREAKGLASS_PUBKEY_PREFIX: &str = "LLBGPK1:";
pub const BREAKGLASS_PRIVKEY_PREFIX: &str = "LLBGSK1:";

#[derive(Debug, Error)]
pub enum BreakGlassError {
    #[error("LUKS operation failed: {0}")]
    Luks(#[from] lanlock_core::luks::LuksError),
    #[error("break-glass verification failed: {0}")]
    VerificationFailed(String),
    #[error("break-glass decryption failed (bad passphrase/key or corrupted envelope)")]
    DecryptionFailed,
    #[error("invalid asymmetric break-glass key: {0}")]
    InvalidAsymmetricKey(String),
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

/// Detect whether raw bytes are an encrypted `LANLOCKBG1` or `LANLOCKBG2` envelope.
pub fn detect_envelope_format(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(ENC_ENVELOPE_MAGIC) {
        Some("LANLOCKBG1")
    } else if bytes.starts_with(ASYM_ENVELOPE_MAGIC) {
        Some("LANLOCKBG2")
    } else {
        None
    }
}

/// Generate an offline X25519 recipient keypair (`LLBGPK1:...`, `LLBGSK1:...`) for `LANLOCKBG2` sealing (`FR-036`).
pub fn generate_breakglass_asymmetric_keypair() -> (String, Zeroizing<String>) {
    let secret = X25519StaticSecret::random_from_rng(OsRng);
    let public = X25519PublicKey::from(&secret);
    let pub_str = format!(
        "{BREAKGLASS_PUBKEY_PREFIX}{}",
        hex::encode(public.as_bytes())
    );
    let priv_bytes = Zeroizing::new(secret.to_bytes());
    let priv_str = Zeroizing::new(format!(
        "{BREAKGLASS_PRIVKEY_PREFIX}{}",
        hex::encode(priv_bytes.as_ref())
    ));
    (pub_str, priv_str)
}

pub fn parse_breakglass_pubkey(raw: &str) -> Result<[u8; 32], BreakGlassError> {
    let body = raw
        .trim()
        .strip_prefix(BREAKGLASS_PUBKEY_PREFIX)
        .ok_or_else(|| {
            BreakGlassError::InvalidAsymmetricKey(format!(
                "public key must start with {BREAKGLASS_PUBKEY_PREFIX}"
            ))
        })?;
    let bytes = hex::decode(body.trim())
        .map_err(|_| BreakGlassError::InvalidAsymmetricKey("invalid hex in public key".into()))?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        BreakGlassError::InvalidAsymmetricKey("public key must be 32 bytes (64 hex)".into())
    })?;
    if arr == [0u8; 32] {
        return Err(BreakGlassError::InvalidAsymmetricKey(
            "public key cannot be all-zero".into(),
        ));
    }
    Ok(arr)
}

pub fn parse_breakglass_privkey(raw: &str) -> Result<Zeroizing<[u8; 32]>, BreakGlassError> {
    let body = raw
        .trim()
        .strip_prefix(BREAKGLASS_PRIVKEY_PREFIX)
        .ok_or_else(|| {
            BreakGlassError::InvalidAsymmetricKey(format!(
                "private key must start with {BREAKGLASS_PRIVKEY_PREFIX}"
            ))
        })?;
    let bytes =
        Zeroizing::new(hex::decode(body.trim()).map_err(|_| {
            BreakGlassError::InvalidAsymmetricKey("invalid hex in private key".into())
        })?);
    let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
        BreakGlassError::InvalidAsymmetricKey("private key must be 32 bytes (64 hex)".into())
    })?;
    if arr == [0u8; 32] {
        return Err(BreakGlassError::InvalidAsymmetricKey(
            "private key cannot be all-zero".into(),
        ));
    }
    Ok(Zeroizing::new(arr))
}

/// Seal a break-glass tar.gz archive asymmetrically using ephemeral-static X25519 + HKDF-SHA256
/// + ChaCha20-Poly1305 (`LANLOCKBG2`, `FR-036`).
pub fn encrypt_envelope_asymmetric(
    plaintext: &[u8],
    recipient_pubkey_str: &str,
) -> Result<Vec<u8>, BreakGlassError> {
    let recipient_bytes = parse_breakglass_pubkey(recipient_pubkey_str)?;
    let recipient_pk = X25519PublicKey::from(recipient_bytes);
    let ephemeral_sk = X25519StaticSecret::random_from_rng(OsRng);
    let ephemeral_pk = X25519PublicKey::from(&ephemeral_sk);

    let shared = Zeroizing::new(ephemeral_sk.diffie_hellman(&recipient_pk).to_bytes());
    if *shared == [0u8; 32] {
        return Err(BreakGlassError::InvalidAsymmetricKey(
            "degenerate X25519 shared secret".into(),
        ));
    }

    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(ephemeral_pk.as_bytes());
    salt[32..].copy_from_slice(&recipient_bytes);

    let hk = Hkdf::<Sha256>::new(Some(&salt), shared.as_ref());
    let mut aead_key = Zeroizing::new([0u8; 32]);
    hk.expand(ASYM_HKDF_INFO, aead_key.as_mut())
        .expect("HKDF expand 32 bytes");

    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);

    let mut aad = [0u8; 74];
    aad[..10].copy_from_slice(ASYM_ENVELOPE_MAGIC);
    aad[10..42].copy_from_slice(ephemeral_pk.as_bytes());
    aad[42..74].copy_from_slice(&recipient_bytes);

    let cipher = ChaCha20Poly1305::new(aead_key.as_ref().into());
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| BreakGlassError::DecryptionFailed)?;

    let mut out = Vec::with_capacity(ASYM_ENVELOPE_MAGIC.len() + 32 + 12 + ct.len());
    out.extend_from_slice(ASYM_ENVELOPE_MAGIC);
    out.extend_from_slice(ephemeral_pk.as_bytes());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt an asymmetrically sealed `LANLOCKBG2` envelope using the offline X25519 private key (`LLBGSK1:...`).
pub fn decrypt_envelope_asymmetric(
    envelope: &[u8],
    recipient_privkey_str: &str,
) -> Result<Zeroizing<Vec<u8>>, BreakGlassError> {
    let header_len = ASYM_ENVELOPE_MAGIC.len() + 32 + 12;
    if envelope.len() <= header_len + 16
        || &envelope[..ASYM_ENVELOPE_MAGIC.len()] != ASYM_ENVELOPE_MAGIC
    {
        return Err(BreakGlassError::DecryptionFailed);
    }
    let priv_bytes = parse_breakglass_privkey(recipient_privkey_str)?;
    let recipient_sk = X25519StaticSecret::from(*priv_bytes);
    let recipient_pk = X25519PublicKey::from(&recipient_sk);

    let mut eph_bytes = [0u8; 32];
    eph_bytes.copy_from_slice(&envelope[10..42]);
    let ephemeral_pk = X25519PublicKey::from(eph_bytes);

    let mut nonce_bytes = [0u8; 12];
    nonce_bytes.copy_from_slice(&envelope[42..54]);
    let ct = &envelope[54..];

    let shared = Zeroizing::new(recipient_sk.diffie_hellman(&ephemeral_pk).to_bytes());
    if *shared == [0u8; 32] {
        return Err(BreakGlassError::DecryptionFailed);
    }

    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(&eph_bytes);
    salt[32..].copy_from_slice(recipient_pk.as_bytes());

    let hk = Hkdf::<Sha256>::new(Some(&salt), shared.as_ref());
    let mut aead_key = Zeroizing::new([0u8; 32]);
    hk.expand(ASYM_HKDF_INFO, aead_key.as_mut())
        .expect("HKDF expand 32 bytes");

    let mut aad = [0u8; 74];
    aad[..10].copy_from_slice(ASYM_ENVELOPE_MAGIC);
    aad[10..42].copy_from_slice(&eph_bytes);
    aad[42..74].copy_from_slice(recipient_pk.as_bytes());

    let cipher = ChaCha20Poly1305::new(aead_key.as_ref().into());
    let pt = cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload { msg: ct, aad: &aad },
        )
        .map_err(|_| BreakGlassError::DecryptionFailed)?;
    Ok(Zeroizing::new(pt))
}

/// Auto-detect `LANLOCKBG1` (passphrase) vs `LANLOCKBG2` (X25519 private key) and decrypt.
pub fn decrypt_envelope_auto(
    envelope: &[u8],
    passphrase: Option<&[u8]>,
    private_key_str: Option<&str>,
) -> Result<Zeroizing<Vec<u8>>, BreakGlassError> {
    if envelope.starts_with(ENC_ENVELOPE_MAGIC) {
        let pass = passphrase.ok_or(BreakGlassError::DecryptionFailed)?;
        decrypt_envelope(envelope, pass)
    } else if envelope.starts_with(ASYM_ENVELOPE_MAGIC) {
        let sk = private_key_str.ok_or(BreakGlassError::DecryptionFailed)?;
        decrypt_envelope_asymmetric(envelope, sk)
    } else {
        Err(BreakGlassError::DecryptionFailed)
    }
}

/// Seal and write a break-glass recovery package with either symmetric passphrase (`LANLOCKBG1`),
/// asymmetric X25519 public key (`LANLOCKBG2`), or unencrypted tar.gz (local offline media).
/// Performs full pre-seal offline verification against `luks` before writing the sealed output!
#[allow(clippy::too_many_arguments)]
pub fn create_breakglass_package_with_pubkey(
    client_id: Uuid,
    hostname: &str,
    bindings: &[LuksKeyslotBinding],
    key_mode: BreakGlassKeyMode,
    recovery_key: Option<&str>,
    encrypt_passphrase: Option<&[u8]>,
    recipient_pubkey: Option<&str>,
    luks: &dyn LuksBackend,
    dest_path: &Path,
) -> Result<BreakGlassResult, BreakGlassError> {
    if recipient_pubkey.is_none() {
        return create_breakglass_package(
            client_id,
            hostname,
            bindings,
            key_mode,
            recovery_key,
            encrypt_passphrase,
            luks,
            dest_path,
        );
    }
    let pubkey = recipient_pubkey.unwrap();
    // Build & verify plaintext tar.gz in a secure temporary file before asymmetric sealing
    let tmp_plain = std::env::temp_dir().join(format!(
        "lanlock-bg2-preseal-{}-{}.tar.gz",
        std::process::id(),
        Uuid::new_v4()
    ));
    let res = (|| -> Result<BreakGlassResult, BreakGlassError> {
        let plain_res = create_breakglass_package(
            client_id,
            hostname,
            bindings,
            key_mode,
            recovery_key,
            None,
            luks,
            &tmp_plain,
        )?;
        // Pre-seal verification ensures manifest, headers, and LUKS recovery key are 100% valid
        verify_breakglass_package(&tmp_plain, None, luks)?;
        let tar_gz = Zeroizing::new(std::fs::read(&tmp_plain)?);
        let sealed = encrypt_envelope_asymmetric(&tar_gz, pubkey)?;
        if let Some(parent) = dest_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(dest_path, &sealed)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dest_path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(BreakGlassResult {
            manifest: plain_res.manifest,
            archive_encrypted: true,
        })
    })();
    let _ = std::fs::remove_file(&tmp_plain);
    res
}

/// Post-seal structural check for `LANLOCKBG2` envelopes (when only the recipient public key is available).
pub fn verify_asymmetric_envelope_structure(archive_path: &Path) -> Result<(), BreakGlassError> {
    let raw = std::fs::read(archive_path)?;
    if !raw.starts_with(ASYM_ENVELOPE_MAGIC) || raw.len() <= 10 + 32 + 12 + 16 {
        return Err(BreakGlassError::VerificationFailed(
            "invalid or truncated LANLOCKBG2 envelope".to_string(),
        ));
    }
    if raw[10..42] == [0u8; 32] {
        return Err(BreakGlassError::VerificationFailed(
            "LANLOCKBG2 envelope contains degenerate zero ephemeral public key".to_string(),
        ));
    }
    Ok(())
}

/// Verify an encrypted `LANLOCKBG2` archive offline using the operator's `LLBGSK1:...` private key.
pub fn verify_breakglass_package_with_privkey(
    archive_path: &Path,
    private_key_str: &str,
    luks: &dyn LuksBackend,
) -> Result<BreakGlassManifest, BreakGlassError> {
    let raw = std::fs::read(archive_path)?;
    let tar_gz = decrypt_envelope_asymmetric(&raw, private_key_str)?;
    verify_tar_gz_bytes(&tar_gz, luks)
}

fn verify_tar_gz_bytes(
    tar_gz: &[u8],
    luks: &dyn LuksBackend,
) -> Result<BreakGlassManifest, BreakGlassError> {
    let gz = GzDecoder::new(Cursor::new(tar_gz));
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
    verify_tar_gz_bytes(&tar_gz, luks)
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

        // Asymmetric LANLOCKBG2 roundtrip + wrong private key & tamper rejection
        let (pub_k, priv_k) = generate_breakglass_asymmetric_keypair();
        let (_pub_other, priv_other) = generate_breakglass_asymmetric_keypair();
        let bg2_path = dir.join("bg2.llbg");
        let res_bg2 = create_breakglass_package_with_pubkey(
            Uuid::new_v4(),
            "host01",
            &bindings,
            BreakGlassKeyMode::DedicatedRandomKey,
            Some(&rec_key),
            None,
            Some(&pub_k),
            &luks,
            &bg2_path,
        )
        .unwrap();
        assert!(res_bg2.archive_encrypted);
        verify_asymmetric_envelope_structure(&bg2_path).unwrap();
        let raw_bg2 = std::fs::read(&bg2_path).unwrap();
        assert_eq!(detect_envelope_format(&raw_bg2), Some("LANLOCKBG2"));
        assert!(verify_breakglass_package_with_privkey(&bg2_path, &priv_other, &luks).is_err());
        let verified_bg2 =
            verify_breakglass_package_with_privkey(&bg2_path, &priv_k, &luks).unwrap();
        assert_eq!(
            verified_bg2.recovery_fingerprint,
            res_bg2.manifest.recovery_fingerprint
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
