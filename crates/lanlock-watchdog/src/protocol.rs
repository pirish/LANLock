use ed25519_dalek::{SigningKey, VerifyingKey};
use lanlock_proto::{
    crypto::{ed25519_sign, ed25519_verify},
    error::ProtoError,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::model::{WatchdogState, WatchdogVerdict};

const CHECKIN_REQ_DOMAIN: &str = "lanlock-watchdog-checkin-v1";
const CHECKIN_RESP_DOMAIN: &str = "lanlock-watchdog-resp-v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchdogChallengeRequest {
    pub server_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchdogChallengeResponse {
    pub challenge_id: Uuid,
    pub watchdog_nonce_hex: String,
    pub expires_in_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchdogVerifyRequest {
    pub server_id: String,
    pub challenge_id: Uuid,
    pub server_nonce_hex: String,
    /// `"heartbeat"` or `"unlock_verify"`
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<Uuid>,
    pub server_sig_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchdogVerifyResponse {
    pub server_id: String,
    pub server_nonce_hex: String,
    pub watchdog_nonce_hex: String,
    pub verdict: WatchdogVerdict,
    pub state: WatchdogState,
    pub remaining_secs: u64,
    pub canary_epoch: u64,
    pub checked_at_utc: String,
    pub watchdog_sig_hex: String,
}

pub fn canonical_checkin_request_bytes(
    server_id: &str,
    challenge_id: &Uuid,
    watchdog_nonce_hex: &str,
    server_nonce_hex: &str,
    reason: &str,
) -> Vec<u8> {
    format!(
        "{CHECKIN_REQ_DOMAIN}:{server_id}:{challenge_id}:{watchdog_nonce_hex}:{server_nonce_hex}:{reason}"
    )
    .into_bytes()
}

pub fn sign_checkin_request(
    server_sk: &SigningKey,
    server_id: &str,
    challenge_id: &Uuid,
    watchdog_nonce_hex: &str,
    server_nonce_hex: &str,
    reason: &str,
) -> String {
    let msg = canonical_checkin_request_bytes(
        server_id,
        challenge_id,
        watchdog_nonce_hex,
        server_nonce_hex,
        reason,
    );
    hex::encode(ed25519_sign(server_sk, &msg))
}

pub fn verify_checkin_request_sig(
    server_pk: &VerifyingKey,
    req: &WatchdogVerifyRequest,
    watchdog_nonce_hex: &str,
) -> Result<(), ProtoError> {
    let sig_bytes =
        hex::decode(req.server_sig_hex.trim()).map_err(|_| ProtoError::SignatureInvalid)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| ProtoError::SignatureInvalid)?;
    let msg = canonical_checkin_request_bytes(
        &req.server_id,
        &req.challenge_id,
        watchdog_nonce_hex,
        &req.server_nonce_hex,
        &req.reason,
    );
    ed25519_verify(server_pk, &msg, &sig_arr)
}

#[allow(clippy::too_many_arguments)]
pub fn canonical_checkin_response_bytes(
    server_id: &str,
    server_nonce_hex: &str,
    watchdog_nonce_hex: &str,
    verdict: WatchdogVerdict,
    state: WatchdogState,
    remaining_secs: u64,
    canary_epoch: u64,
) -> Vec<u8> {
    format!(
        "{CHECKIN_RESP_DOMAIN}:{server_id}:{server_nonce_hex}:{watchdog_nonce_hex}:{}:{}:{remaining_secs}:{canary_epoch}",
        verdict.as_str(),
        state.as_str()
    )
    .into_bytes()
}

#[allow(clippy::too_many_arguments)]
pub fn sign_checkin_response(
    watchdog_sk: &SigningKey,
    server_id: &str,
    server_nonce_hex: &str,
    watchdog_nonce_hex: &str,
    verdict: WatchdogVerdict,
    state: WatchdogState,
    remaining_secs: u64,
    canary_epoch: u64,
    checked_at_utc: String,
) -> WatchdogVerifyResponse {
    let msg = canonical_checkin_response_bytes(
        server_id,
        server_nonce_hex,
        watchdog_nonce_hex,
        verdict,
        state,
        remaining_secs,
        canary_epoch,
    );
    let sig_hex = hex::encode(ed25519_sign(watchdog_sk, &msg));
    WatchdogVerifyResponse {
        server_id: server_id.to_string(),
        server_nonce_hex: server_nonce_hex.to_string(),
        watchdog_nonce_hex: watchdog_nonce_hex.to_string(),
        verdict,
        state,
        remaining_secs,
        canary_epoch,
        checked_at_utc,
        watchdog_sig_hex: sig_hex,
    }
}

pub fn verify_checkin_response_sig(
    watchdog_pk: &VerifyingKey,
    resp: &WatchdogVerifyResponse,
    expected_server_id: &str,
    expected_server_nonce_hex: &str,
    expected_watchdog_nonce_hex: &str,
) -> Result<(), ProtoError> {
    if resp.server_id != expected_server_id
        || resp.server_nonce_hex != expected_server_nonce_hex
        || resp.watchdog_nonce_hex != expected_watchdog_nonce_hex
    {
        return Err(ProtoError::SignatureInvalid);
    }
    let sig_bytes =
        hex::decode(resp.watchdog_sig_hex.trim()).map_err(|_| ProtoError::SignatureInvalid)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| ProtoError::SignatureInvalid)?;
    let msg = canonical_checkin_response_bytes(
        &resp.server_id,
        &resp.server_nonce_hex,
        &resp.watchdog_nonce_hex,
        resp.verdict,
        resp.state,
        resp.remaining_secs,
        resp.canary_epoch,
    );
    ed25519_verify(watchdog_pk, &msg, &sig_arr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lanlock_proto::crypto::{generate_ed25519_keypair, generate_nonce};

    #[test]
    fn mutual_checkin_signatures_verify_and_reject_tamper() {
        let srv_sk = generate_ed25519_keypair();
        let wd_sk = generate_ed25519_keypair();
        let cid = Uuid::new_v4();
        let wd_nonce = hex::encode(generate_nonce());
        let srv_nonce = hex::encode(generate_nonce());

        let sig = sign_checkin_request(
            &srv_sk,
            "srv-1",
            &cid,
            &wd_nonce,
            &srv_nonce,
            "unlock_verify",
        );
        let req = WatchdogVerifyRequest {
            server_id: "srv-1".to_string(),
            challenge_id: cid,
            server_nonce_hex: srv_nonce.clone(),
            reason: "unlock_verify".to_string(),
            client_id: None,
            server_sig_hex: sig,
        };
        verify_checkin_request_sig(&srv_sk.verifying_key(), &req, &wd_nonce).unwrap();
        assert!(verify_checkin_request_sig(&wd_sk.verifying_key(), &req, &wd_nonce).is_err());

        let mut resp = sign_checkin_response(
            &wd_sk,
            "srv-1",
            &srv_nonce,
            &wd_nonce,
            WatchdogVerdict::ArmedOk,
            WatchdogState::Armed,
            300,
            1,
            "2026-12-28T12:00:00Z".to_string(),
        );
        verify_checkin_response_sig(
            &wd_sk.verifying_key(),
            &resp,
            "srv-1",
            &srv_nonce,
            &wd_nonce,
        )
        .unwrap();

        resp.verdict = WatchdogVerdict::LockedDown;
        assert!(verify_checkin_response_sig(
            &wd_sk.verifying_key(),
            &resp,
            "srv-1",
            &srv_nonce,
            &wd_nonce,
        )
        .is_err());
    }
}
