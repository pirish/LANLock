use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{SigningKey, VerifyingKey};

use crate::{
    crypto::{ed25519_sign, ed25519_verify},
    error::ProtoError,
    messages::SignedCanaryObservation,
};

pub const CANARY_TRANSPORT_HTTPS: u8 = 1;
pub const CANARY_TRANSPORT_DNS_TXT: u8 = 2;
pub const CANARY_STATE_OK: u8 = 1;
pub const CANARY_STATE_LOCKDOWN: u8 = 2;

const CANARY_SIGNING_PREFIX: &str = "lanlock-v1-canary:";

fn canonical_body(canary_id: &str, state: u8, epoch: u64) -> Result<String, ProtoError> {
    let state_str = match state {
        CANARY_STATE_OK => "ok",
        CANARY_STATE_LOCKDOWN => "lockdown",
        other => {
            return Err(ProtoError::InvalidCanary(format!(
                "invalid canary state code {other}"
            )))
        }
    };
    Ok(format!(
        "v=1;id={canary_id};state={state_str};epoch={epoch}"
    ))
}

/// Sign a canonical DNS-TXT / HTTPS canary record (`v=1;id=...;state=...;epoch=...;sig=...`).
pub fn sign_canary_record(
    canary_sk: &SigningKey,
    canary_id: &str,
    state: u8,
    epoch: u64,
) -> Result<String, ProtoError> {
    let body = canonical_body(canary_id, state, epoch)?;
    let msg = format!("{CANARY_SIGNING_PREFIX}{body}");
    let sig = ed25519_sign(canary_sk, msg.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig);
    Ok(format!("{body};sig={sig_b64}"))
}

/// Parse and cryptographically verify a DNS-TXT or HTTPS canary record against `canary_pk`.
pub fn parse_and_verify_canary(
    raw_record: &str,
    transport: u8,
    canary_pk: &VerifyingKey,
) -> Result<SignedCanaryObservation, ProtoError> {
    let trimmed = raw_record.trim().trim_matches('"');
    let mut version = None;
    let mut id = None;
    let mut state = None;
    let mut epoch = None;
    let mut sig_b64 = None;

    for part in trimmed.split(';') {
        let (k, v) = part
            .split_once('=')
            .ok_or_else(|| ProtoError::InvalidCanary("malformed key=value pair".to_string()))?;
        match k {
            "v" => version = Some(v),
            "id" => id = Some(v.to_string()),
            "state" => {
                state = Some(match v {
                    "ok" => CANARY_STATE_OK,
                    "lockdown" => CANARY_STATE_LOCKDOWN,
                    other => {
                        return Err(ProtoError::InvalidCanary(format!(
                            "unknown canary state: {other}"
                        )))
                    }
                })
            }
            "epoch" => {
                epoch = Some(
                    v.parse::<u64>()
                        .map_err(|_| ProtoError::InvalidCanary("invalid epoch".to_string()))?,
                )
            }
            "sig" => sig_b64 = Some(v),
            other => {
                return Err(ProtoError::InvalidCanary(format!(
                    "unexpected field: {other}"
                )))
            }
        }
    }

    if version != Some("1") {
        return Err(ProtoError::InvalidCanary(
            "unsupported canary version".to_string(),
        ));
    }
    let canary_id = id.ok_or_else(|| ProtoError::InvalidCanary("missing id".to_string()))?;
    let state = state.ok_or_else(|| ProtoError::InvalidCanary("missing state".to_string()))?;
    let epoch = epoch.ok_or_else(|| ProtoError::InvalidCanary("missing epoch".to_string()))?;
    let sig_b64 = sig_b64.ok_or_else(|| ProtoError::InvalidCanary("missing sig".to_string()))?;

    let sig_vec = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| ProtoError::InvalidCanary("invalid base64url signature".to_string()))?;
    if sig_vec.len() != 64 {
        return Err(ProtoError::InvalidCanary(
            "signature must be 64 bytes".to_string(),
        ));
    }
    let mut canary_sig = [0u8; 64];
    canary_sig.copy_from_slice(&sig_vec);

    let obs = SignedCanaryObservation {
        canary_id,
        transport,
        state,
        epoch,
        canary_sig,
    };
    verify_canary_observation(&obs, canary_pk)?;
    Ok(obs)
}

pub fn verify_canary_observation(
    obs: &SignedCanaryObservation,
    canary_pk: &VerifyingKey,
) -> Result<(), ProtoError> {
    let body = canonical_body(&obs.canary_id, obs.state, obs.epoch)?;
    let msg = format!("{CANARY_SIGNING_PREFIX}{body}");
    ed25519_verify(canary_pk, msg.as_bytes(), &obs.canary_sig)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_ed25519_keypair;

    #[test]
    fn canary_sign_parse_verify_and_reject_tamper() {
        let sk = generate_ed25519_keypair();
        let pk = sk.verifying_key();

        let rec = sign_canary_record(&sk, "home-canary-1", CANARY_STATE_OK, 42).unwrap();
        let obs = parse_and_verify_canary(&rec, CANARY_TRANSPORT_DNS_TXT, &pk).unwrap();
        assert_eq!(obs.canary_id, "home-canary-1");
        assert_eq!(obs.state, CANARY_STATE_OK);
        assert_eq!(obs.epoch, 42);

        // Tamper state from ok -> lockdown must fail signature check
        let tampered = rec.replace("state=ok", "state=lockdown");
        assert!(parse_and_verify_canary(&tampered, CANARY_TRANSPORT_DNS_TXT, &pk).is_err());

        // Unsigned record must fail
        assert!(parse_and_verify_canary(
            "v=1;id=home-canary-1;state=ok;epoch=42",
            CANARY_TRANSPORT_DNS_TXT,
            &pk
        )
        .is_err());
    }
}
