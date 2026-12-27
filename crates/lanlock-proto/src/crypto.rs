use std::fmt;

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::{Zeroize, Zeroizing};

use crate::error::ProtoError;

/// Fixed-size secret byte wrapper zeroized on drop and redacted in all Debug/Display output.
/// Intentionally does NOT implement `serde::Serialize` so secrets cannot leak into audit logs.
#[derive(Clone, Zeroize)]
#[zeroize(drop)]
pub struct SecretBytes<const N: usize>([u8; N]);

impl<const N: usize> SecretBytes<N> {
    pub fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self, ProtoError> {
        if slice.len() != N {
            return Err(ProtoError::Crypto(format!(
                "expected {N} secret bytes, got {}",
                slice.len()
            )));
        }
        let mut buf = [0u8; N];
        buf.copy_from_slice(slice);
        Ok(Self(buf))
    }

    pub fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }

    pub fn ct_eq(&self, other: &Self) -> bool {
        let mut diff = 0u8;
        for (a, b) in self.0.iter().zip(other.0.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

impl<const N: usize> fmt::Debug for SecretBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<const N: usize> fmt::Display for SecretBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

pub type Secret32 = SecretBytes<32>;

pub fn generate_nonce() -> [u8; 32] {
    let mut nonce = [0u8; 32];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

pub fn generate_secret32() -> Secret32 {
    let mut buf = [0u8; 32];
    OsRng.fill_bytes(&mut buf);
    SecretBytes::new(buf)
}

pub fn generate_ed25519_keypair() -> SigningKey {
    SigningKey::generate(&mut OsRng)
}

pub fn ed25519_sign(signing_key: &SigningKey, msg: &[u8]) -> [u8; 64] {
    signing_key.sign(msg).to_bytes()
}

pub fn ed25519_verify(
    verifying_key: &VerifyingKey,
    msg: &[u8],
    sig_bytes: &[u8; 64],
) -> Result<(), ProtoError> {
    let sig = Signature::from_bytes(sig_bytes);
    verifying_key
        .verify(msg, &sig)
        .map_err(|_| ProtoError::SignatureInvalid)
}

pub fn verifying_key_from_bytes(bytes: &[u8; 32]) -> Result<VerifyingKey, ProtoError> {
    VerifyingKey::from_bytes(bytes).map_err(|e| ProtoError::Crypto(format!("bad ed25519 pk: {e}")))
}

pub fn x25519_generate() -> (X25519Secret, [u8; 32]) {
    let secret = X25519Secret::random_from_rng(OsRng);
    let public = X25519PublicKey::from(&secret).to_bytes();
    (secret, public)
}

/// Compute X25519 shared secret, rejecting low-order / all-zero outputs (RFC 7748).
pub fn x25519_shared_secret(
    our_secret: &X25519Secret,
    peer_public: &[u8; 32],
) -> Result<Secret32, ProtoError> {
    let peer = X25519PublicKey::from(*peer_public);
    let shared = our_secret.diffie_hellman(&peer);
    let bytes = shared.to_bytes();
    let mut acc = 0u8;
    for b in bytes {
        acc |= b;
    }
    if acc == 0 {
        return Err(ProtoError::Crypto(
            "rejected all-zero X25519 shared secret".to_string(),
        ));
    }
    Ok(SecretBytes::new(bytes))
}

pub fn sha256_concat(parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    let out = hasher.finalize();
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&out);
    digest
}

pub fn derive_directional_keys(
    shared_secret: &Secret32,
    transcript_hash: &[u8; 32],
    info_a_to_b: &[u8],
    info_b_to_a: &[u8],
) -> Result<(Secret32, Secret32), ProtoError> {
    let hk = Hkdf::<Sha256>::new(Some(transcript_hash), shared_secret.as_bytes());
    let mut k1 = Zeroizing::new([0u8; 32]);
    let mut k2 = Zeroizing::new([0u8; 32]);
    hk.expand(info_a_to_b, k1.as_mut())
        .map_err(|_| ProtoError::Crypto("HKDF expand failed".to_string()))?;
    hk.expand(info_b_to_a, k2.as_mut())
        .map_err(|_| ProtoError::Crypto("HKDF expand failed".to_string()))?;
    Ok((SecretBytes::new(*k1), SecretBytes::new(*k2)))
}

pub fn make_aead_nonce(seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&seq.to_be_bytes());
    nonce
}

pub fn aead_seal(
    key: &Secret32,
    nonce_bytes: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, ProtoError> {
    let cipher = ChaCha20Poly1305::new(key.as_bytes().into());
    let nonce = Nonce::from_slice(nonce_bytes);
    cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| ProtoError::AeadFailed)
}

pub fn aead_open(
    key: &Secret32,
    nonce_bytes: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ProtoError> {
    let cipher = ChaCha20Poly1305::new(key.as_bytes().into());
    let nonce = Nonce::from_slice(nonce_bytes);
    let plain = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| ProtoError::AeadFailed)?;
    Ok(Zeroizing::new(plain))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_bytes_redacts_debug_and_display() {
        let s = SecretBytes::new([0xAB; 32]);
        assert_eq!(format!("{s:?}"), "[REDACTED]");
        assert_eq!(format!("{s}"), "[REDACTED]");
    }

    #[test]
    fn x25519_rejects_all_zero_public_key() {
        let (sk, _) = x25519_generate();
        let zero_pk = [0u8; 32];
        assert!(x25519_shared_secret(&sk, &zero_pk).is_err());
    }

    #[test]
    fn aead_roundtrip_and_tamper_rejection() {
        let key = generate_secret32();
        let nonce = make_aead_nonce(0);
        let aad = b"LL\x01\x00\x03\x01\x00\x10";
        let ct = aead_seal(&key, &nonce, aad, b"hello secret").unwrap();
        let pt = aead_open(&key, &nonce, aad, &ct).unwrap();
        assert_eq!(pt.as_slice(), b"hello secret");

        let mut bad_aad = *aad;
        bad_aad[7] ^= 0x01;
        assert!(aead_open(&key, &nonce, &bad_aad, &ct).is_err());
    }
}
