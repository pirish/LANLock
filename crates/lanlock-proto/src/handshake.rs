use std::time::Duration;
#[cfg(not(target_arch = "wasm32"))]
use std::{collections::HashMap, time::Instant};

use ed25519_dalek::{SigningKey, VerifyingKey};

use crate::{
    crypto::{
        derive_directional_keys, ed25519_sign, ed25519_verify, sha256_concat, x25519_shared_secret,
        Secret32,
    },
    error::{ProtoError, CAP_CORE_UNLOCK_V1},
    frame::{Frame, MsgType},
    messages::{
        AttestationBundle, AttestationSubmit, BeaconChallenge, BeaconHello, BeaconShareRequest,
        ClientHello, DuressActionCode, DuressToken, ServerChallenge, SignedBeaconContextReceipt,
    },
};

pub const DEFAULT_CHALLENGE_TTL: Duration = Duration::from_secs(30);

/// Bidirectional AEAD session cipher with monotonic per-direction sequence counters.
#[derive(Debug)]
pub struct SessionCipher {
    tx_key: Secret32,
    rx_key: Secret32,
    tx_seq: u64,
    rx_seq: u64,
}

impl SessionCipher {
    pub fn new(tx_key: Secret32, rx_key: Secret32) -> Self {
        Self {
            tx_key,
            rx_key,
            tx_seq: 0,
            rx_seq: 0,
        }
    }

    /// Reconstruct a `SessionCipher` from persisted directional keys and sequence numbers.
    pub fn from_parts(tx_key: Secret32, rx_key: Secret32, tx_seq: u64, rx_seq: u64) -> Self {
        Self {
            tx_key,
            rx_key,
            tx_seq,
            rx_seq,
        }
    }

    /// Export directional keys and sequence numbers for encrypted durable-object persistence.
    pub fn export_parts(&self) -> ([u8; 32], [u8; 32], u64, u64) {
        (
            *self.tx_key.as_bytes(),
            *self.rx_key.as_bytes(),
            self.tx_seq,
            self.rx_seq,
        )
    }

    pub fn seal_frame(
        &mut self,
        msg_type: MsgType,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, ProtoError> {
        let seq = self.tx_seq;
        self.tx_seq = self
            .tx_seq
            .checked_add(1)
            .ok_or_else(|| ProtoError::Crypto("tx sequence overflow".to_string()))?;
        Frame::encode_encrypted(msg_type, &self.tx_key, seq, plaintext)
    }

    pub fn open_frame(&mut self, frame: &Frame) -> Result<zeroize::Zeroizing<Vec<u8>>, ProtoError> {
        let seq = self.rx_seq;
        let pt = frame.open_encrypted(&self.rx_key, seq)?;
        self.rx_seq = self
            .rx_seq
            .checked_add(1)
            .ok_or_else(|| ProtoError::Crypto("rx sequence overflow".to_string()))?;
        Ok(pt)
    }
}

/// Monotonic-clock single-use challenge cache (immune to cold-boot RTC wall-clock loss).
#[cfg(not(target_arch = "wasm32"))]
pub struct ChallengeCache<T> {
    ttl: Duration,
    entries: HashMap<[u8; 32], (Instant, T)>,
}

#[cfg(not(target_arch = "wasm32"))]
impl<T> ChallengeCache<T> {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: HashMap::new(),
        }
    }

    pub fn prune_expired(&mut self) {
        let now = Instant::now();
        self.entries
            .retain(|_, (created, _)| now.saturating_duration_since(*created) <= self.ttl);
    }

    pub fn insert(&mut self, nonce: [u8; 32], value: T) {
        self.prune_expired();
        self.entries.insert(nonce, (Instant::now(), value));
    }

    /// Atomically consume a challenge nonce once if present and within its monotonic TTL.
    pub fn consume(&mut self, nonce: &[u8; 32]) -> Result<T, ProtoError> {
        self.prune_expired();
        match self.entries.remove(nonce) {
            Some((created, val))
                if Instant::now().saturating_duration_since(created) <= self.ttl =>
            {
                Ok(val)
            }
            _ => Err(ProtoError::NonceInvalid),
        }
    }
}

// ---------- Client <-> LAN Lock Server Signing & Verification ----------

pub fn negotiate_capabilities(client_caps: u32, server_caps: u32) -> Result<u32, ProtoError> {
    let negotiated = client_caps & server_caps;
    if (negotiated & CAP_CORE_UNLOCK_V1) == 0 {
        return Err(ProtoError::CapabilityMismatch);
    }
    Ok(negotiated)
}

pub fn sign_server_challenge(
    server_sk: &SigningKey,
    raw_client_hello_frame: &[u8],
    chal: &mut ServerChallenge,
) -> Result<(), ProtoError> {
    let unsigned = chal.unsigned_cbor()?;
    let digest = sha256_concat(&[b"lanlock-v1-s-chal", raw_client_hello_frame, &unsigned]);
    chal.server_sig = ed25519_sign(server_sk, &digest);
    Ok(())
}

pub fn verify_server_challenge(
    server_pk: &VerifyingKey,
    raw_client_hello_frame: &[u8],
    chal: &ServerChallenge,
) -> Result<(), ProtoError> {
    let unsigned = chal.unsigned_cbor()?;
    let digest = sha256_concat(&[b"lanlock-v1-s-chal", raw_client_hello_frame, &unsigned]);
    ed25519_verify(server_pk, &digest, &chal.server_sig)
}

pub fn compute_transcript_1(raw_hello: &[u8], raw_challenge: &[u8]) -> [u8; 32] {
    sha256_concat(&[raw_hello, raw_challenge])
}

pub fn derive_server_session_ciphers(
    our_ephemeral_sk: &x25519_dalek::StaticSecret,
    peer_ephemeral_pk: &[u8; 32],
    transcript_1: &[u8; 32],
    is_client: bool,
) -> Result<SessionCipher, ProtoError> {
    let shared = x25519_shared_secret(our_ephemeral_sk, peer_ephemeral_pk)?;
    let (k_c2s, k_s2c) =
        derive_directional_keys(&shared, transcript_1, b"lanlock-v1-c2s", b"lanlock-v1-s2c")?;
    if is_client {
        Ok(SessionCipher::new(k_c2s, k_s2c))
    } else {
        Ok(SessionCipher::new(k_s2c, k_c2s))
    }
}

pub fn sign_attestation_submit(
    client_sk: &SigningKey,
    transcript_1: &[u8; 32],
    bundle: AttestationBundle,
) -> Result<AttestationSubmit, ProtoError> {
    let bundle_bytes = bundle.encode()?;
    let digest = sha256_concat(&[b"lanlock-v1-c-attest", transcript_1, &bundle_bytes]);
    let client_sig = ed25519_sign(client_sk, &digest);
    Ok(AttestationSubmit {
        attestation_bundle: bundle,
        client_sig,
    })
}

pub fn verify_attestation_submit(
    client_pk: &VerifyingKey,
    transcript_1: &[u8; 32],
    submit: &AttestationSubmit,
) -> Result<(), ProtoError> {
    let bundle_bytes = submit.attestation_bundle.encode()?;
    let digest = sha256_concat(&[b"lanlock-v1-c-attest", transcript_1, &bundle_bytes]);
    ed25519_verify(client_pk, &digest, &submit.client_sig)
}

// ---------- Replay-Protected Duress Token Signing & Verification ----------

pub fn sign_duress_token(
    issuer_sk: &SigningKey,
    duress_action: DuressActionCode,
    client_id: [u8; 16],
    client_nonce: [u8; 32],
    peer_nonce: [u8; 32],
    token_epoch: u64,
) -> Result<DuressToken, ProtoError> {
    let mut token = DuressToken {
        duress_action,
        client_id,
        client_nonce,
        peer_nonce,
        token_epoch,
        duress_sig: [0u8; 64],
    };
    let unsigned = token.unsigned_cbor()?;
    let digest = sha256_concat(&[b"lanlock-v1-duress", &unsigned]);
    token.duress_sig = ed25519_sign(issuer_sk, &digest);
    Ok(token)
}

pub fn verify_duress_token(
    issuer_pk: &VerifyingKey,
    expected_client_id: &[u8; 16],
    expected_client_nonce: &[u8; 32],
    expected_peer_nonce: &[u8; 32],
    token: &DuressToken,
) -> Result<(), ProtoError> {
    if &token.client_id != expected_client_id
        || &token.client_nonce != expected_client_nonce
        || &token.peer_nonce != expected_peer_nonce
    {
        return Err(ProtoError::NonceInvalid);
    }
    let unsigned = token.unsigned_cbor()?;
    let digest = sha256_concat(&[b"lanlock-v1-duress", &unsigned]);
    ed25519_verify(issuer_pk, &digest, &token.duress_sig)
}

// ---------- Client <-> Off-Site Beacon Signing & Verification ----------

fn ext_context_digest(
    client_id: &[u8; 16],
    client_nonce: &[u8; 32],
    beacon_nonce: &[u8; 32],
    beacon_id: &str,
    observed_source_ip: &str,
    observed_asn: u32,
    deadman_state: u8,
) -> [u8; 32] {
    sha256_concat(&[
        b"lanlock-v1-ext-ctx",
        client_id,
        client_nonce,
        beacon_nonce,
        beacon_id.as_bytes(),
        observed_source_ip.as_bytes(),
        &observed_asn.to_be_bytes(),
        &[deadman_state],
    ])
}

pub fn sign_beacon_challenge(
    beacon_sk: &SigningKey,
    client_id: &[u8; 16],
    client_nonce: &[u8; 32],
    raw_beacon_hello_frame: &[u8],
    chal: &mut BeaconChallenge,
) -> Result<(), ProtoError> {
    let ctx_digest = ext_context_digest(
        client_id,
        client_nonce,
        &chal.beacon_nonce,
        &chal.beacon_id,
        &chal.observed_source_ip,
        chal.observed_asn,
        chal.deadman_state,
    );
    chal.context_receipt_sig = ed25519_sign(beacon_sk, &ctx_digest);

    let unsigned = chal.unsigned_cbor()?;
    let chal_digest = sha256_concat(&[b"lanlock-v1-b-chal", raw_beacon_hello_frame, &unsigned]);
    chal.beacon_sig = ed25519_sign(beacon_sk, &chal_digest);
    Ok(())
}

pub fn verify_beacon_challenge(
    beacon_pk: &VerifyingKey,
    hello: &BeaconHello,
    raw_beacon_hello_frame: &[u8],
    chal: &BeaconChallenge,
) -> Result<(), ProtoError> {
    let ctx_digest = ext_context_digest(
        &hello.client_id,
        &hello.client_nonce,
        &chal.beacon_nonce,
        &chal.beacon_id,
        &chal.observed_source_ip,
        chal.observed_asn,
        chal.deadman_state,
    );
    ed25519_verify(beacon_pk, &ctx_digest, &chal.context_receipt_sig)?;

    let unsigned = chal.unsigned_cbor()?;
    let chal_digest = sha256_concat(&[b"lanlock-v1-b-chal", raw_beacon_hello_frame, &unsigned]);
    ed25519_verify(beacon_pk, &chal_digest, &chal.beacon_sig)
}

pub fn verify_beacon_context_receipt(
    beacon_pk: &VerifyingKey,
    client_id: &[u8; 16],
    receipt: &SignedBeaconContextReceipt,
) -> Result<(), ProtoError> {
    let ctx_digest = ext_context_digest(
        client_id,
        &receipt.client_nonce,
        &receipt.beacon_nonce,
        &receipt.beacon_id,
        &receipt.observed_source_ip,
        receipt.observed_asn,
        receipt.deadman_state,
    );
    ed25519_verify(beacon_pk, &ctx_digest, &receipt.context_receipt_sig)
}

pub fn derive_beacon_session_ciphers(
    our_ephemeral_sk: &x25519_dalek::StaticSecret,
    peer_ephemeral_pk: &[u8; 32],
    beacon_transcript_1: &[u8; 32],
    is_client: bool,
) -> Result<SessionCipher, ProtoError> {
    let shared = x25519_shared_secret(our_ephemeral_sk, peer_ephemeral_pk)?;
    let (k_cb, k_bc) = derive_directional_keys(
        &shared,
        beacon_transcript_1,
        b"lanlock-v1-cb",
        b"lanlock-v1-bc",
    )?;
    if is_client {
        Ok(SessionCipher::new(k_cb, k_bc))
    } else {
        Ok(SessionCipher::new(k_bc, k_cb))
    }
}

pub fn sign_beacon_share_request(
    client_sk: &SigningKey,
    beacon_transcript_1: &[u8; 32],
    client_id: [u8; 16],
    beacon_nonce: [u8; 32],
    share_epoch: u64,
) -> Result<BeaconShareRequest, ProtoError> {
    let mut req = BeaconShareRequest {
        client_id,
        beacon_nonce,
        share_epoch,
        client_sig: [0u8; 64],
    };
    let unsigned = req.unsigned_cbor()?;
    let digest = sha256_concat(&[b"lanlock-v1-b-req", beacon_transcript_1, &unsigned]);
    req.client_sig = ed25519_sign(client_sk, &digest);
    Ok(req)
}

pub fn verify_beacon_share_request(
    client_pk: &VerifyingKey,
    beacon_transcript_1: &[u8; 32],
    req: &BeaconShareRequest,
) -> Result<(), ProtoError> {
    let unsigned = req.unsigned_cbor()?;
    let digest = sha256_concat(&[b"lanlock-v1-b-req", beacon_transcript_1, &unsigned]);
    ed25519_verify(client_pk, &digest, &req.client_sig)
}

/// Convenience helper for verifying client hello requested capabilities.
pub fn validate_client_hello_caps(
    hello: &ClientHello,
    server_caps: u32,
) -> Result<u32, ProtoError> {
    negotiate_capabilities(hello.requested_caps, server_caps)
}
