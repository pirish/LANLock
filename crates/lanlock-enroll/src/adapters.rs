//! Safe-Rust LUKS2 `type: "lanlock"` token & Clevis binding lifecycle manager (`FR-049`, `FR-050`).
//!
//! Ensures LUKS2 external token headers store ONLY non-secret binding metadata + AEAD ciphertext
//! (`AdapterWrappedEnvelope`), never plaintext keys/shares, and always preserve independent manual
//! administrator recovery keyslots (`Principle 6`).

use lanlock_client::adapters::{
    unwrap_secret_with_key, wrap_secret_with_key, AdapterBindingContext, AdapterWrappedEnvelope,
    ADAPTER_SYSTEMD_CRYPTSETUP,
};
use lanlock_core::{
    config::ClientConfigBundle,
    luks::{LuksBackend, LuksError},
};
use lanlock_proto::crypto::Secret32;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

pub const LUKS2_LANLOCK_TOKEN_TYPE: &str = "lanlock";

#[derive(Debug, Error)]
pub enum TokenAdapterError {
    #[error("LUKS operation failed: {0}")]
    Luks(#[from] LuksError),
    #[error("adapter crypto error: {0}")]
    Crypto(String),
    #[error("token validation failed: {0}")]
    Validation(String),
    #[error(
        "last keyslot guard: refusing to unbind token when no independent recovery slot remains"
    )]
    LastSlotGuard,
}

/// Canonical LUKS2 external token JSON (`type = "lanlock"`) consumed by `libcryptsetup-token-lanlock.so`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Luks2LanlockToken {
    #[serde(rename = "type")]
    pub token_type: String,
    pub keyslots: Vec<String>,
    pub lanlock: AdapterWrappedEnvelope,
}

/// Validate a LUKS2 `lanlock` token JSON string, rejecting any forbidden plaintext secret fields (`SC-022`).
pub fn validate_luks2_token_json(json_str: &str) -> Result<Luks2LanlockToken, TokenAdapterError> {
    for forbidden in [
        "\"plaintext_key\"",
        "\"local_share\"",
        "\"passphrase\"",
        "\"recovery_key\"",
    ] {
        if json_str.contains(forbidden) {
            return Err(TokenAdapterError::Validation(format!(
                "forbidden secret field {forbidden} found in LUKS2 token JSON"
            )));
        }
    }
    let tok: Luks2LanlockToken = serde_json::from_str(json_str)
        .map_err(|e| TokenAdapterError::Validation(format!("invalid token JSON: {e}")))?;
    if tok.token_type != LUKS2_LANLOCK_TOKEN_TYPE {
        return Err(TokenAdapterError::Validation(format!(
            "unexpected token type '{}'",
            tok.token_type
        )));
    }
    if tok.lanlock.adapter != ADAPTER_SYSTEMD_CRYPTSETUP {
        return Err(TokenAdapterError::Validation(format!(
            "unexpected adapter '{}'",
            tok.lanlock.adapter
        )));
    }
    if tok.keyslots.is_empty() {
        return Err(TokenAdapterError::Validation(
            "token must reference at least one LUKS2 keyslot".to_string(),
        ));
    }
    if tok.lanlock.server_pk_hex.len() != 64 || tok.lanlock.nonce_hex.len() != 24 {
        return Err(TokenAdapterError::Validation(
            "invalid server_pk_hex or nonce_hex length".to_string(),
        ));
    }
    Ok(tok)
}

/// Bind a dedicated LUKS2 keyslot to a `type = "lanlock"` token using a freshly generated
/// 32-byte high-entropy slot passphrase wrapped under the live split-secret KEK, while
/// strictly preserving the administrator's existing manual recovery keyslot (`Principle 6`).
pub fn bind_luks2_lanlock_token(
    device_path: &str,
    volume_uuid: &str,
    existing_admin_passphrase: &[u8],
    live_unlock_key: &Secret32,
    bundle: &ClientConfigBundle,
    config_path: &str,
    luks: &dyn LuksBackend,
) -> Result<(u8, Luks2LanlockToken), TokenAdapterError> {
    // Verify admin passphrase is valid and leave its slot untouched
    let admin_slot = luks
        .verify_key(device_path, existing_admin_passphrase)?
        .ok_or_else(|| {
            TokenAdapterError::Validation("existing administrator passphrase invalid".to_string())
        })?;

    let mut raw_slot_key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(raw_slot_key.as_mut());
    let slot_pass_hex = Zeroizing::new(hex::encode(raw_slot_key.as_ref()));

    let new_slot = luks.add_keyslot(
        device_path,
        existing_admin_passphrase,
        slot_pass_hex.as_bytes(),
    )?;
    if new_slot == admin_slot {
        return Err(TokenAdapterError::Validation(
            "refused overwriting existing administrator keyslot".to_string(),
        ));
    }

    let ctx = AdapterBindingContext {
        adapter: ADAPTER_SYSTEMD_CRYPTSETUP.to_string(),
        client_id: bundle.client_id,
        volume_uuid: volume_uuid.to_string(),
        config_path: config_path.to_string(),
        server_pk_hex: bundle.server_pk_hex.clone(),
        beacon_pks_hex: bundle
            .beacons
            .iter()
            .map(|b| b.beacon_pk_hex.clone())
            .collect(),
        share_epoch: bundle.share_epoch,
    };
    let wrapped = wrap_secret_with_key(live_unlock_key, &ctx, slot_pass_hex.as_bytes())
        .map_err(|e| TokenAdapterError::Crypto(e.to_string()))?;

    let token = Luks2LanlockToken {
        token_type: LUKS2_LANLOCK_TOKEN_TYPE.to_string(),
        keyslots: vec![new_slot.to_string()],
        lanlock: wrapped,
    };

    // Double-check header hygiene before returning
    let serialized =
        serde_json::to_string(&token).map_err(|e| TokenAdapterError::Validation(e.to_string()))?;
    if serialized.contains(slot_pass_hex.as_str()) {
        return Err(TokenAdapterError::Validation(
            "token hygiene violation: secret leaked into JSON".to_string(),
        ));
    }
    validate_luks2_token_json(&serialized)?;

    Ok((new_slot, token))
}

/// Unwrap and verify a `Luks2LanlockToken` against `luks` using the live split-secret key.
pub fn open_luks2_lanlock_token(
    device_path: &str,
    token: &Luks2LanlockToken,
    live_unlock_key: &Secret32,
    bundle: &ClientConfigBundle,
    luks: &dyn LuksBackend,
) -> Result<u8, TokenAdapterError> {
    let slot_pass = unwrap_secret_with_key(
        live_unlock_key,
        &token.lanlock,
        &bundle.client_id,
        &bundle.server_pk_hex,
    )
    .map_err(|e| TokenAdapterError::Crypto(e.to_string()))?;
    let slot = luks.verify_key(device_path, &slot_pass)?.ok_or_else(|| {
        TokenAdapterError::Validation("unwrapped token key failed LUKS unlock".to_string())
    })?;
    Ok(slot)
}

/// Safely unbind a `lanlock` LUKS2 token keyslot while enforcing the last-keyslot guard.
pub fn unbind_luks2_lanlock_token(
    device_path: &str,
    token_keyslot: u8,
    existing_admin_passphrase: &[u8],
    luks: &dyn LuksBackend,
) -> Result<(), TokenAdapterError> {
    let info = luks.inspect_volume(device_path)?;
    if info.active_slots.len() <= 1 {
        return Err(TokenAdapterError::LastSlotGuard);
    }
    let admin_slot = luks
        .verify_key(device_path, existing_admin_passphrase)?
        .ok_or_else(|| {
            TokenAdapterError::Validation("administrator passphrase invalid".to_string())
        })?;
    if admin_slot == token_keyslot {
        return Err(TokenAdapterError::LastSlotGuard);
    }
    luks.kill_slot(device_path, token_keyslot, Some(existing_admin_passphrase))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use lanlock_core::{
        config::{ClientBeaconConfig, IdentityKeyMode, NetMode, NetworkBootConfig},
        luks::MockLuksBackend,
    };
    use lanlock_proto::crypto::generate_secret32;
    use uuid::Uuid;

    #[test]
    fn luks2_token_bind_validate_open_and_unbind_preserves_recovery_slot() {
        let luks = MockLuksBackend::new();
        let dev = "/dev/vda2";
        let admin_pw = b"Manual-Recovery-Pass-99!";
        luks.add_mock_volume(dev, "vol-tok-1", 2, 32, 0, admin_pw);

        let bundle = ClientConfigBundle {
            schema_version: 1,
            client_id: Uuid::new_v4(),
            identity_key_mode: IdentityKeyMode::File,
            identity_key_path: "/etc/lanlock/client.key".to_string(),
            server_addr: "127.0.0.1:7443".parse().unwrap(),
            server_pk_hex: "aa".repeat(32),
            server_admin_url: None,
            beacons: vec![ClientBeaconConfig {
                beacon_id: "b1".to_string(),
                exchange_url: "https://b1.example/v1/beacon/exchange".to_string(),
                admin_url: None,
                beacon_pk_hex: "bb".repeat(32),
            }],
            beacon_threshold_m: 1,
            canaries: vec![],
            share_epoch: 1,
            use_beacon_relay: false,
            allow_duress_execution: false,
            duress_mode: Default::default(),
            post_duress_action: None,
            retry_budget_secs: 180,
            backoff_initial_ms: 500,
            backoff_max_ms: 8000,
            network: NetworkBootConfig {
                interface: "eth0".to_string(),
                mac_address: "00:11:22:33:44:55".to_string(),
                mode: NetMode::Dhcp,
                static_ip_cidr: None,
                static_gateway: None,
                static_dns: vec![],
                ntp_servers: vec![],
            },
            volumes: vec![],
        };

        let live_key = generate_secret32();
        let (slot, tok) = bind_luks2_lanlock_token(
            dev,
            "vol-tok-1",
            admin_pw,
            &live_key,
            &bundle,
            "/etc/lanlock/client.json",
            &luks,
        )
        .unwrap();
        assert_ne!(slot, 0);

        // Open with live split-secret key succeeds; wrong key fails closed
        assert_eq!(
            open_luks2_lanlock_token(dev, &tok, &live_key, &bundle, &luks).unwrap(),
            slot
        );
        assert!(open_luks2_lanlock_token(dev, &tok, &generate_secret32(), &bundle, &luks).is_err());

        // Unbind removes token slot and preserves manual recovery slot 0
        unbind_luks2_lanlock_token(dev, slot, admin_pw, &luks).unwrap();
        assert!(luks.verify_key(dev, admin_pw).unwrap().is_some());
        assert!(open_luks2_lanlock_token(dev, &tok, &live_key, &bundle, &luks).is_err());
    }
}
