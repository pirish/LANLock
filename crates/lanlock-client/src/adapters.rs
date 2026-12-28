//! Domain-separated split-secret KEK wrapping and RFC 7516 compact `A256GCM` JWE
//! helpers shared by the Clevis pin and `systemd-cryptsetup` token plugin (`FR-049`, `FR-050`, `U1`).
//!
//! Security invariants:
//! - LUKS2 token headers and Clevis JWE headers store ONLY non-secret binding metadata plus
//!   AEAD ciphertext (`AdapterWrappedEnvelope`).
//! - The unwrapping KEK is derived exclusively from the live split-secret unlock key
//!   (local server share + off-site beacon share(s)), never stored on disk.
//! - All KEK, CEK, and plaintext buffers are zeroized immediately on drop.

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce as GcmNonce, UnboundKey, AES_256_GCM};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use hkdf::Hkdf;
use lanlock_proto::crypto::Secret32;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

pub const ADAPTER_ENVELOPE_VERSION: u8 = 1;
pub const ADAPTER_CLEVIS: &str = "clevis";
pub const ADAPTER_SYSTEMD_CRYPTSETUP: &str = "systemd-cryptsetup";

#[derive(Debug, Error)]
pub enum AdapterCryptoError {
    #[error("unsupported adapter envelope version: {0}")]
    UnsupportedVersion(u8),
    #[error("invalid adapter name: {0}")]
    InvalidAdapter(String),
    #[error("binding metadata mismatch: {0}")]
    BindingMismatch(String),
    #[error("malformed encoding: {0}")]
    Malformed(String),
    #[error("AEAD encryption or authentication failed")]
    AeadFailed,
}

/// Non-secret metadata + AEAD ciphertext stored inside LUKS2 token headers or Clevis JWE headers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterWrappedEnvelope {
    pub version: u8,
    pub adapter: String,
    pub client_id: Uuid,
    pub volume_uuid: String,
    pub config_path: String,
    pub server_pk_hex: String,
    pub beacon_pks_hex: Vec<String>,
    pub share_epoch: u64,
    pub nonce_hex: String,
    pub ciphertext_b64: String,
}

#[derive(Debug, Clone)]
pub struct AdapterBindingContext {
    pub adapter: String,
    pub client_id: Uuid,
    pub volume_uuid: String,
    pub config_path: String,
    pub server_pk_hex: String,
    pub beacon_pks_hex: Vec<String>,
    pub share_epoch: u64,
}

fn canonical_adapter_aad(
    adapter: &str,
    client_id: &Uuid,
    volume_uuid: &str,
    share_epoch: u64,
) -> Vec<u8> {
    format!("lanlock-adapter-v1|{adapter}|{client_id}|{volume_uuid}|{share_epoch}").into_bytes()
}

/// Derive a 32-byte domain-separated KEK from the live split-secret unlock key.
pub fn derive_adapter_kek(
    unlock_key: &Secret32,
    volume_uuid: &str,
    adapter: &str,
) -> Result<Secret32, AdapterCryptoError> {
    if adapter != ADAPTER_CLEVIS && adapter != ADAPTER_SYSTEMD_CRYPTSETUP {
        return Err(AdapterCryptoError::InvalidAdapter(adapter.to_string()));
    }
    let hk = Hkdf::<Sha256>::new(Some(volume_uuid.as_bytes()), unlock_key.as_bytes());
    let info = format!("lanlock-adapter-kek-v1:{adapter}");
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(info.as_bytes(), okm.as_mut())
        .map_err(|_| AdapterCryptoError::AeadFailed)?;
    Ok(Secret32::new(*okm))
}

/// AEAD-wrap an arbitrary secret (e.g., Clevis CEK or LUKS2 keyslot passphrase) under the live split-secret KEK.
pub fn wrap_secret_with_key(
    unlock_key: &Secret32,
    ctx: &AdapterBindingContext,
    plaintext_secret: &[u8],
) -> Result<AdapterWrappedEnvelope, AdapterCryptoError> {
    let kek = derive_adapter_kek(unlock_key, &ctx.volume_uuid, &ctx.adapter)?;
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let aad = canonical_adapter_aad(
        &ctx.adapter,
        &ctx.client_id,
        &ctx.volume_uuid,
        ctx.share_epoch,
    );
    let cipher = ChaCha20Poly1305::new(kek.as_bytes().into());
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext_secret,
                aad: &aad,
            },
        )
        .map_err(|_| AdapterCryptoError::AeadFailed)?;
    Ok(AdapterWrappedEnvelope {
        version: ADAPTER_ENVELOPE_VERSION,
        adapter: ctx.adapter.clone(),
        client_id: ctx.client_id,
        volume_uuid: ctx.volume_uuid.clone(),
        config_path: ctx.config_path.clone(),
        server_pk_hex: ctx.server_pk_hex.clone(),
        beacon_pks_hex: ctx.beacon_pks_hex.clone(),
        share_epoch: ctx.share_epoch,
        nonce_hex: hex::encode(nonce_bytes),
        ciphertext_b64: B64URL.encode(ct),
    })
}

/// Authenticate binding metadata and unwrap the AEAD-protected secret using the live split-secret KEK.
pub fn unwrap_secret_with_key(
    unlock_key: &Secret32,
    env: &AdapterWrappedEnvelope,
    expected_client_id: &Uuid,
    expected_server_pk_hex: &str,
) -> Result<Zeroizing<Vec<u8>>, AdapterCryptoError> {
    if env.version != ADAPTER_ENVELOPE_VERSION {
        return Err(AdapterCryptoError::UnsupportedVersion(env.version));
    }
    if &env.client_id != expected_client_id {
        return Err(AdapterCryptoError::BindingMismatch(
            "client_id does not match local client config".to_string(),
        ));
    }
    if !env
        .server_pk_hex
        .eq_ignore_ascii_case(expected_server_pk_hex)
    {
        return Err(AdapterCryptoError::BindingMismatch(
            "pinned server_pk_hex does not match local client config".to_string(),
        ));
    }

    let nonce_vec = hex::decode(&env.nonce_hex)
        .map_err(|_| AdapterCryptoError::Malformed("invalid nonce_hex".to_string()))?;
    if nonce_vec.len() != 12 {
        return Err(AdapterCryptoError::Malformed(
            "nonce must be 12 bytes".to_string(),
        ));
    }
    let ct = B64URL
        .decode(&env.ciphertext_b64)
        .map_err(|_| AdapterCryptoError::Malformed("invalid ciphertext_b64".to_string()))?;

    let kek = derive_adapter_kek(unlock_key, &env.volume_uuid, &env.adapter)?;
    let aad = canonical_adapter_aad(
        &env.adapter,
        &env.client_id,
        &env.volume_uuid,
        env.share_epoch,
    );
    let cipher = ChaCha20Poly1305::new(kek.as_bytes().into());
    let pt = cipher
        .decrypt(
            Nonce::from_slice(&nonce_vec),
            Payload {
                msg: &ct,
                aad: &aad,
            },
        )
        .map_err(|_| AdapterCryptoError::AeadFailed)?;
    Ok(Zeroizing::new(pt))
}

// ---------- RFC 7516 Compact JWE (`alg: "dir"`, `enc: "A256GCM"`) for Clevis Pin (`U1`) ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClevisPinHeader {
    pub pin: String,
    pub lanlock: AdapterWrappedEnvelope,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClevisJweProtectedHeader {
    pub alg: String,
    pub enc: String,
    pub clevis: ClevisPinHeader,
}

/// Produce a standard RFC 7516 compact JWE (`alg=dir`, `enc=A256GCM`) whose ephemeral 32-byte CEK
/// is wrapped by LAN Lock's live split-secret KEK inside `clevis.lanlock`.
pub fn clevis_encrypt_jwe_with_key(
    unlock_key: &Secret32,
    ctx: &AdapterBindingContext,
    plaintext: &[u8],
) -> Result<String, AdapterCryptoError> {
    let mut cek = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(cek.as_mut());

    let mut clevis_ctx = ctx.clone();
    clevis_ctx.adapter = ADAPTER_CLEVIS.to_string();
    let wrapped_cek = wrap_secret_with_key(unlock_key, &clevis_ctx, cek.as_ref())?;

    let header = ClevisJweProtectedHeader {
        alg: "dir".to_string(),
        enc: "A256GCM".to_string(),
        clevis: ClevisPinHeader {
            pin: "lanlock".to_string(),
            lanlock: wrapped_cek,
        },
    };
    let header_json =
        serde_json::to_vec(&header).map_err(|e| AdapterCryptoError::Malformed(e.to_string()))?;
    let protected_b64 = B64URL.encode(&header_json);

    let mut iv = [0u8; 12];
    OsRng.fill_bytes(&mut iv);
    let unbound =
        UnboundKey::new(&AES_256_GCM, cek.as_ref()).map_err(|_| AdapterCryptoError::AeadFailed)?;
    let key = LessSafeKey::new(unbound);
    let mut in_out = plaintext.to_vec();
    let tag = key
        .seal_in_place_separate_tag(
            GcmNonce::assume_unique_for_key(iv),
            Aad::from(protected_b64.as_bytes()),
            &mut in_out,
        )
        .map_err(|_| AdapterCryptoError::AeadFailed)?;

    Ok(format!(
        "{protected_b64}..{}.{}.{}",
        B64URL.encode(iv),
        B64URL.encode(&in_out),
        B64URL.encode(tag.as_ref())
    ))
}

/// Parsed components of a Clevis compact JWE before decryption.
pub struct ParsedClevisJwe<'a> {
    pub header: ClevisJweProtectedHeader,
    pub protected_b64: &'a str,
    pub iv: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub tag: Vec<u8>,
}

/// Parse the protected header of a Clevis compact JWE without decrypting, returning its `AdapterWrappedEnvelope`.
pub fn parse_clevis_jwe_header(
    compact_jwe: &str,
) -> Result<ParsedClevisJwe<'_>, AdapterCryptoError> {
    let parts: Vec<&str> = compact_jwe.trim().split('.').collect();
    if parts.len() != 5 {
        return Err(AdapterCryptoError::Malformed(
            "compact JWE must have 5 dot-separated parts".to_string(),
        ));
    }
    if !parts[1].is_empty() {
        return Err(AdapterCryptoError::Malformed(
            "alg=dir JWE must have empty encrypted key segment".to_string(),
        ));
    }
    let protected_bytes = B64URL
        .decode(parts[0])
        .map_err(|_| AdapterCryptoError::Malformed("bad protected header base64url".to_string()))?;
    let header: ClevisJweProtectedHeader = serde_json::from_slice(&protected_bytes)
        .map_err(|e| AdapterCryptoError::Malformed(e.to_string()))?;
    if header.alg != "dir" || header.enc != "A256GCM" || header.clevis.pin != "lanlock" {
        return Err(AdapterCryptoError::BindingMismatch(
            "JWE header is not a valid lanlock dir/A256GCM Clevis pin".to_string(),
        ));
    }
    let iv = B64URL
        .decode(parts[2])
        .map_err(|_| AdapterCryptoError::Malformed("bad JWE IV".to_string()))?;
    let ciphertext = B64URL
        .decode(parts[3])
        .map_err(|_| AdapterCryptoError::Malformed("bad JWE ciphertext".to_string()))?;
    let tag = B64URL
        .decode(parts[4])
        .map_err(|_| AdapterCryptoError::Malformed("bad JWE tag".to_string()))?;
    if iv.len() != 12 || tag.len() != 16 {
        return Err(AdapterCryptoError::Malformed(
            "JWE IV must be 12 bytes and tag 16 bytes".to_string(),
        ));
    }
    Ok(ParsedClevisJwe {
        header,
        protected_b64: parts[0],
        iv,
        ciphertext,
        tag,
    })
}

/// Decrypt a Clevis `lanlock` compact JWE using the live reconstructed split-secret unlock key.
pub fn clevis_decrypt_jwe_with_key(
    unlock_key: &Secret32,
    compact_jwe: &str,
    expected_client_id: &Uuid,
    expected_server_pk_hex: &str,
) -> Result<Zeroizing<Vec<u8>>, AdapterCryptoError> {
    let parsed = parse_clevis_jwe_header(compact_jwe)?;
    let cek = unwrap_secret_with_key(
        unlock_key,
        &parsed.header.clevis.lanlock,
        expected_client_id,
        expected_server_pk_hex,
    )?;
    if cek.len() != 32 {
        return Err(AdapterCryptoError::AeadFailed);
    }
    let unbound = UnboundKey::new(&AES_256_GCM, cek.as_slice())
        .map_err(|_| AdapterCryptoError::AeadFailed)?;
    let key = LessSafeKey::new(unbound);
    let mut iv_arr = [0u8; 12];
    iv_arr.copy_from_slice(&parsed.iv);
    let mut combined = Zeroizing::new(Vec::with_capacity(
        parsed.ciphertext.len() + parsed.tag.len(),
    ));
    combined.extend_from_slice(&parsed.ciphertext);
    combined.extend_from_slice(&parsed.tag);
    let pt_slice = key
        .open_in_place(
            GcmNonce::assume_unique_for_key(iv_arr),
            Aad::from(parsed.protected_b64.as_bytes()),
            combined.as_mut_slice(),
        )
        .map_err(|_| AdapterCryptoError::AeadFailed)?;
    Ok(Zeroizing::new(pt_slice.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lanlock_proto::crypto::generate_secret32;

    fn sample_ctx(adapter: &str) -> AdapterBindingContext {
        AdapterBindingContext {
            adapter: adapter.to_string(),
            client_id: Uuid::new_v4(),
            volume_uuid: "vol-root-uuid-1234".to_string(),
            config_path: "/etc/lanlock/client.json".to_string(),
            server_pk_hex: "aa".repeat(32),
            beacon_pks_hex: vec!["bb".repeat(32)],
            share_epoch: 1,
        }
    }

    #[test]
    fn wrap_unwrap_and_clevis_jwe_roundtrip_and_tamper_rejection() {
        let unlock_key = generate_secret32();
        let wrong_key = generate_secret32();
        let ctx = sample_ctx(ADAPTER_SYSTEMD_CRYPTSETUP);
        let secret = b"super-secret-luks2-passphrase-99";

        let env = wrap_secret_with_key(&unlock_key, &ctx, secret).unwrap();
        let env_json = serde_json::to_string(&env).unwrap();
        assert!(!env_json.contains("super-secret-luks2-passphrase-99"));

        let pt =
            unwrap_secret_with_key(&unlock_key, &env, &ctx.client_id, &ctx.server_pk_hex).unwrap();
        assert_eq!(pt.as_slice(), secret);

        // Wrong unlock key fails closed
        assert!(
            unwrap_secret_with_key(&wrong_key, &env, &ctx.client_id, &ctx.server_pk_hex).is_err()
        );

        // Cross-adapter replay rejected via AAD
        let mut swapped = env.clone();
        swapped.adapter = ADAPTER_CLEVIS.to_string();
        assert!(
            unwrap_secret_with_key(&unlock_key, &swapped, &ctx.client_id, &ctx.server_pk_hex)
                .is_err()
        );

        // RFC 7516 compact JWE Clevis roundtrip + tamper check
        let jwe = clevis_encrypt_jwe_with_key(&unlock_key, &ctx, b"sss-share-payload-42").unwrap();
        assert_eq!(jwe.split('.').count(), 5);
        assert!(!jwe.contains("sss-share-payload-42"));
        let recovered =
            clevis_decrypt_jwe_with_key(&unlock_key, &jwe, &ctx.client_id, &ctx.server_pk_hex)
                .unwrap();
        assert_eq!(recovered.as_slice(), b"sss-share-payload-42");

        // Tampering JWE ciphertext fails tag verification
        let mut parts: Vec<String> = jwe.split('.').map(String::from).collect();
        parts[3].push('A');
        let bad_jwe = parts.join(".");
        assert!(clevis_decrypt_jwe_with_key(
            &unlock_key,
            &bad_jwe,
            &ctx.client_id,
            &ctx.server_pk_hex
        )
        .is_err());
    }
}
