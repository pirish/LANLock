//! Encrypted `LANLOCK_ESP32_V1` companion bundle export, verification, and import (`FR-046`).
//!
//! Uses PBKDF2-HMAC-SHA256 + ChaCha20-Poly1305 with canonical AAD so both `lanlock-server`
//! and zero-dependency MicroPython ESP32 firmware decrypt/verify bundles identically without
//! storing standalone LUKS unlock keys (`Principle 1`).

use std::{fs, path::Path};

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use chrono::Utc;
use ed25519_dalek::SigningKey;
use hmac::{Hmac, Mac};
use lanlock_core::{
    model::{
        AttestationPolicy, ClientIdentity, ClientStatus, DuressMode, LocalSecretShare,
        RegisteredBeaconRelay, RuleMode, SignalKey,
    },
    store::{decrypt_share_at_rest, encrypt_share_at_rest, ServerStore},
};
use lanlock_proto::crypto::Secret32;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

pub const ESP32_BUNDLE_MAGIC: &str = "LANLOCK_ESP32_V1";
pub const ESP32_BUNDLE_VERSION: u16 = 1;
pub const ESP32_KDF_NAME: &str = "pbkdf2-hmac-sha256";
pub const DEFAULT_ESP32_KDF_ITERATIONS: u32 = 100_000;
pub const MIN_ESP32_KDF_ITERATIONS: u32 = 10_000;
pub const MIN_ESP32_PASSPHRASE_LEN: usize = 12;

#[derive(Debug, Error)]
pub enum Esp32BundleError {
    #[error("passphrase must be at least {MIN_ESP32_PASSPHRASE_LEN} characters long")]
    WeakPassphrase,
    #[error("invalid ESP32 bundle format: {0}")]
    InvalidFormat(String),
    #[error(
        "ESP32 bundle decryption or authentication failed (wrong passphrase or tampered data)"
    )]
    DecryptFailed,
    #[error("store error: {0}")]
    Store(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Outer cleartext authenticated envelope written to `.llesp32` files and ESP32 flash.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Esp32BundleEnvelope {
    pub magic: String,
    pub version: u16,
    pub kdf: String,
    pub kdf_iterations: u32,
    pub salt_hex: String,
    pub nonce_hex: String,
    pub aad_hex: String,
    pub ciphertext_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Esp32BeaconTrust {
    pub beacon_id: String,
    pub exchange_url: String,
    pub beacon_ed25519_pk_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Esp32PolicySubset {
    pub policy_id: String,
    pub name: String,
    pub expected_dmi_product_uuid: Option<String>,
    pub expected_dmi_board_serial: Option<String>,
    pub expected_nic_macs: Vec<String>,
    pub expected_gateway_macs: Vec<String>,
    pub expected_subnets: Vec<String>,
    pub expected_neighbor_macs: Vec<String>,
    pub min_neighbor_quorum: u8,
    pub beacon_threshold_m: u8,
    pub max_receipt_age_secs: u64,
    pub lockout_threshold: u32,
    pub duress_mode: String,
    pub hostile_gateway_macs: Vec<String>,
    pub hostile_subnets: Vec<String>,
    pub hostile_asns: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Esp32ClientProfile {
    pub client_id: String,
    pub hostname: String,
    pub client_ed25519_pk_hex: String,
    pub share_epoch: u64,
    /// ONLY the 32-byte local server share — NEVER a complete standalone LUKS key (`Principle 1`).
    pub local_share_hex: String,
    pub status: String,
    pub strike_count: u32,
    pub policy: Esp32PolicySubset,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Esp32CompanionPayload {
    pub exported_at_utc: String,
    pub server_id: String,
    pub server_ed25519_sk_hex: String,
    pub beacons: Vec<Esp32BeaconTrust>,
    pub clients: Vec<Esp32ClientProfile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Esp32VerifySummary {
    pub server_id: String,
    pub server_ed25519_pk_hex: String,
    pub exported_at_utc: String,
    pub beacon_count: usize,
    pub client_count: usize,
    pub kdf_iterations: u32,
}

/// Pure safe-Rust RFC 2898 PBKDF2-HMAC-SHA256 deriving a 32-byte key (matches MicroPython `lanlock_crypto.py`).
pub fn pbkdf2_hmac_sha256_32(passphrase: &[u8], salt: &[u8], iterations: u32) -> Secret32 {
    let mut u = [0u8; 32];
    let mut t = Zeroizing::new([0u8; 32]);

    // Block index 1 (big-endian u32 = 1) yields 32 bytes directly.
    let mut mac =
        <HmacSha256 as Mac>::new_from_slice(passphrase).expect("HMAC accepts any key length");
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    u.copy_from_slice(&mac.finalize().into_bytes());
    t.copy_from_slice(&u);

    for _ in 1..iterations {
        let mut iter_mac =
            <HmacSha256 as Mac>::new_from_slice(passphrase).expect("HMAC accepts any key length");
        iter_mac.update(&u);
        u.copy_from_slice(&iter_mac.finalize().into_bytes());
        for (dst, src) in t.iter_mut().zip(u.iter()) {
            *dst ^= *src;
        }
    }

    Secret32::new(*t)
}

fn canonical_bundle_aad(version: u16, kdf: &str, iterations: u32, salt_hex: &str) -> Vec<u8> {
    format!("{ESP32_BUNDLE_MAGIC}|{version}|{kdf}|{iterations}|{salt_hex}").into_bytes()
}

fn summarize_policy(policy: &AttestationPolicy, client: &ClientIdentity) -> Esp32PolicySubset {
    let mut expected_gateway_macs = Vec::new();
    let mut expected_subnets = Vec::new();
    let mut expected_neighbor_macs = Vec::new();
    let mut hostile_gateway_macs = Vec::new();
    let mut hostile_subnets = Vec::new();
    let mut hostile_asns = Vec::new();

    for rule in &policy.signal_rules {
        match rule.signal_key {
            SignalKey::GatewayMac => {
                if rule.mode != RuleMode::HostileIndicator {
                    expected_gateway_macs.extend(rule.allowed_values.clone());
                }
                hostile_gateway_macs.extend(rule.hostile_values.clone());
            }
            SignalKey::LanSubnet => {
                if rule.mode != RuleMode::HostileIndicator {
                    expected_subnets.extend(rule.allowed_values.clone());
                }
                hostile_subnets.extend(rule.hostile_values.clone());
            }
            SignalKey::LanPeerMac => {
                if rule.mode != RuleMode::HostileIndicator {
                    expected_neighbor_macs.extend(rule.allowed_values.clone());
                }
            }
            SignalKey::PublicAsn => {
                hostile_asns.extend(rule.hostile_values.clone());
            }
            _ => {}
        }
    }

    let min_neighbor_quorum = policy
        .group_quorums
        .iter()
        .find(|q| q.signal_keys.contains(&SignalKey::LanPeerMac))
        .map(|q| q.min_matches)
        .unwrap_or(0);

    let duress_mode = match policy.duress_config.effective_mode() {
        DuressMode::FailClosedOnly => "fail_closed_only",
        DuressMode::WipeAutounlockSlot => "wipe_autounlock_slot",
        DuressMode::WipeAllSlots => "wipe_all_slots",
    }
    .to_string();

    Esp32PolicySubset {
        policy_id: policy.policy_id.to_string(),
        name: policy.name.clone(),
        expected_dmi_product_uuid: client.expected_hardware.dmi_product_uuid.clone(),
        expected_dmi_board_serial: client.expected_hardware.dmi_board_serial.clone(),
        expected_nic_macs: client.expected_hardware.nic_macs.clone(),
        expected_gateway_macs,
        expected_subnets,
        expected_neighbor_macs,
        min_neighbor_quorum,
        beacon_threshold_m: policy.beacon_threshold_m.max(1),
        max_receipt_age_secs: 300,
        lockout_threshold: policy.lockout_threshold.max(1),
        duress_mode,
        hostile_gateway_macs,
        hostile_subnets,
        hostile_asns,
    }
}

/// Build an authenticated, ChaCha20-Poly1305 encrypted `LANLOCK_ESP32_V1` bundle from live store state.
pub fn export_esp32_bundle_bytes(
    server_id: &str,
    server_sk: &SigningKey,
    storage_key: &Secret32,
    store: &dyn ServerStore,
    passphrase: &str,
    filter_client_ids: Option<&[Uuid]>,
    kdf_iterations: u32,
) -> Result<Vec<u8>, Esp32BundleError> {
    if passphrase.len() < MIN_ESP32_PASSPHRASE_LEN {
        return Err(Esp32BundleError::WeakPassphrase);
    }
    if kdf_iterations < MIN_ESP32_KDF_ITERATIONS {
        return Err(Esp32BundleError::InvalidFormat(format!(
            "kdf_iterations must be >= {MIN_ESP32_KDF_ITERATIONS}"
        )));
    }

    let beacons: Vec<Esp32BeaconTrust> = store
        .list_beacon_relays()
        .map_err(|e| Esp32BundleError::Store(e.to_string()))?
        .into_iter()
        .map(|b| Esp32BeaconTrust {
            beacon_id: b.beacon_id,
            exchange_url: b.exchange_url,
            beacon_ed25519_pk_hex: hex::encode(b.beacon_ed25519_pk),
        })
        .collect();

    let all_clients = store
        .list_clients()
        .map_err(|e| Esp32BundleError::Store(e.to_string()))?;
    let mut clients = Vec::new();
    for c in all_clients {
        if let Some(ids) = filter_client_ids {
            if !ids.contains(&c.client_id) {
                continue;
            }
        }
        let Some(share_rec) = store
            .get_local_share(&c.client_id)
            .map_err(|e| Esp32BundleError::Store(e.to_string()))?
        else {
            continue;
        };
        let local_share = decrypt_share_at_rest(
            storage_key,
            &c.client_id,
            share_rec.share_epoch,
            &share_rec.encrypted_share,
            &share_rec.storage_nonce,
        )
        .map_err(|e| Esp32BundleError::Store(e.to_string()))?;

        let policy = store
            .get_policy(&c.policy_id)
            .map_err(|e| Esp32BundleError::Store(e.to_string()))?
            .unwrap_or_default();

        let status_str = match c.status {
            ClientStatus::Active => "active",
            ClientStatus::LockedOut => "locked_out",
            ClientStatus::DuressArmed => "duress_armed",
            ClientStatus::Revoked => "revoked",
        }
        .to_string();

        clients.push(Esp32ClientProfile {
            client_id: hex::encode(c.client_id.as_bytes()),
            hostname: c.display_name.clone(),
            client_ed25519_pk_hex: hex::encode(c.client_ed25519_pk),
            share_epoch: share_rec.share_epoch,
            local_share_hex: hex::encode(local_share.as_bytes()),
            status: status_str,
            strike_count: c.strike_count,
            policy: summarize_policy(&policy, &c),
        });
    }

    let payload = Esp32CompanionPayload {
        exported_at_utc: Utc::now().to_rfc3339(),
        server_id: server_id.to_string(),
        server_ed25519_sk_hex: hex::encode(server_sk.to_bytes()),
        beacons,
        clients,
    };

    encrypt_esp32_payload(&payload, passphrase, kdf_iterations)
}

pub fn encrypt_esp32_payload(
    payload: &Esp32CompanionPayload,
    passphrase: &str,
    kdf_iterations: u32,
) -> Result<Vec<u8>, Esp32BundleError> {
    if passphrase.len() < MIN_ESP32_PASSPHRASE_LEN {
        return Err(Esp32BundleError::WeakPassphrase);
    }
    let pt = Zeroizing::new(
        serde_json::to_vec(payload).map_err(|e| Esp32BundleError::InvalidFormat(e.to_string()))?,
    );
    let mut salt = [0u8; 32];
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let salt_hex = hex::encode(salt);
    let aad = canonical_bundle_aad(
        ESP32_BUNDLE_VERSION,
        ESP32_KDF_NAME,
        kdf_iterations,
        &salt_hex,
    );
    let key = pbkdf2_hmac_sha256_32(passphrase.as_bytes(), &salt, kdf_iterations);
    let cipher = ChaCha20Poly1305::new(key.as_bytes().into());
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: pt.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| Esp32BundleError::DecryptFailed)?;

    let env = Esp32BundleEnvelope {
        magic: ESP32_BUNDLE_MAGIC.to_string(),
        version: ESP32_BUNDLE_VERSION,
        kdf: ESP32_KDF_NAME.to_string(),
        kdf_iterations,
        salt_hex,
        nonce_hex: hex::encode(nonce_bytes),
        aad_hex: hex::encode(&aad),
        ciphertext_hex: hex::encode(ct),
    };
    serde_json::to_vec_pretty(&env).map_err(|e| Esp32BundleError::InvalidFormat(e.to_string()))
}

/// Decrypt and authenticate a `LANLOCK_ESP32_V1` bundle without modifying live server state.
pub fn decrypt_esp32_bundle_bytes(
    bundle_bytes: &[u8],
    passphrase: &str,
) -> Result<(Esp32CompanionPayload, u32), Esp32BundleError> {
    let env: Esp32BundleEnvelope = serde_json::from_slice(bundle_bytes)
        .map_err(|e| Esp32BundleError::InvalidFormat(e.to_string()))?;
    if env.magic != ESP32_BUNDLE_MAGIC || env.version != ESP32_BUNDLE_VERSION {
        return Err(Esp32BundleError::InvalidFormat(
            "unexpected ESP32 bundle magic or version".to_string(),
        ));
    }
    if env.kdf != ESP32_KDF_NAME || env.kdf_iterations < MIN_ESP32_KDF_ITERATIONS {
        return Err(Esp32BundleError::InvalidFormat(
            "unsupported KDF or iterations below floor".to_string(),
        ));
    }

    let salt = hex::decode(&env.salt_hex)
        .map_err(|_| Esp32BundleError::InvalidFormat("invalid salt_hex".to_string()))?;
    let nonce_bytes = hex::decode(&env.nonce_hex)
        .map_err(|_| Esp32BundleError::InvalidFormat("invalid nonce_hex".to_string()))?;
    let ct = hex::decode(&env.ciphertext_hex)
        .map_err(|_| Esp32BundleError::InvalidFormat("invalid ciphertext_hex".to_string()))?;
    if salt.len() != 32 || nonce_bytes.len() != 12 || ct.len() < 16 {
        return Err(Esp32BundleError::InvalidFormat(
            "invalid salt, nonce, or ciphertext length".to_string(),
        ));
    }

    let expected_aad =
        canonical_bundle_aad(env.version, &env.kdf, env.kdf_iterations, &env.salt_hex);
    if hex::encode(&expected_aad) != env.aad_hex {
        return Err(Esp32BundleError::DecryptFailed);
    }

    let key = pbkdf2_hmac_sha256_32(passphrase.as_bytes(), &salt, env.kdf_iterations);
    let cipher = ChaCha20Poly1305::new(key.as_bytes().into());
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &ct,
                    aad: &expected_aad,
                },
            )
            .map_err(|_| Esp32BundleError::DecryptFailed)?,
    );
    let payload: Esp32CompanionPayload =
        serde_json::from_slice(&pt).map_err(|e| Esp32BundleError::InvalidFormat(e.to_string()))?;

    // Validate key/share field lengths
    let sk_bytes = hex::decode(&payload.server_ed25519_sk_hex)
        .map_err(|_| Esp32BundleError::InvalidFormat("bad server_ed25519_sk_hex".to_string()))?;
    if sk_bytes.len() != 32 {
        return Err(Esp32BundleError::InvalidFormat(
            "server_ed25519_sk_hex must be 32 bytes".to_string(),
        ));
    }
    for c in &payload.clients {
        let share = hex::decode(&c.local_share_hex)
            .map_err(|_| Esp32BundleError::InvalidFormat("bad local_share_hex".to_string()))?;
        let pk = hex::decode(&c.client_ed25519_pk_hex).map_err(|_| {
            Esp32BundleError::InvalidFormat("bad client_ed25519_pk_hex".to_string())
        })?;
        if share.len() != 32 || pk.len() != 32 {
            return Err(Esp32BundleError::InvalidFormat(
                "client key and local share must be 32 bytes".to_string(),
            ));
        }
    }

    Ok((payload, env.kdf_iterations))
}

/// Dry-run verification of an ESP32 companion bundle returning non-secret summary metadata.
pub fn verify_esp32_bundle_bytes(
    bundle_bytes: &[u8],
    passphrase: &str,
) -> Result<Esp32VerifySummary, Esp32BundleError> {
    let (payload, kdf_iterations) = decrypt_esp32_bundle_bytes(bundle_bytes, passphrase)?;
    let sk_vec = hex::decode(&payload.server_ed25519_sk_hex)
        .map_err(|_| Esp32BundleError::InvalidFormat("bad server_ed25519_sk_hex".to_string()))?;
    let sk_arr: [u8; 32] = sk_vec
        .try_into()
        .map_err(|_| Esp32BundleError::InvalidFormat("bad sk length".to_string()))?;
    let sk = SigningKey::from_bytes(&sk_arr);
    Ok(Esp32VerifySummary {
        server_id: payload.server_id,
        server_ed25519_pk_hex: hex::encode(sk.verifying_key().to_bytes()),
        exported_at_utc: payload.exported_at_utc,
        beacon_count: payload.beacons.len(),
        client_count: payload.clients.len(),
        kdf_iterations,
    })
}

/// Import verified ESP32 companion beacons, client profiles, and local shares into a live `ServerStore`.
/// Rejects tampered/wrong-passphrase bundles before mutating any state (`FR-046`).
pub fn import_esp32_bundle_into_store(
    bundle_bytes: &[u8],
    passphrase: &str,
    storage_key: &Secret32,
    store: &dyn ServerStore,
) -> Result<Esp32VerifySummary, Esp32BundleError> {
    let summary = verify_esp32_bundle_bytes(bundle_bytes, passphrase)?;
    let (payload, _) = decrypt_esp32_bundle_bytes(bundle_bytes, passphrase)?;

    for b in &payload.beacons {
        let pk_vec = hex::decode(&b.beacon_ed25519_pk_hex)
            .map_err(|_| Esp32BundleError::InvalidFormat("bad beacon pk".to_string()))?;
        let pk: [u8; 32] = pk_vec
            .try_into()
            .map_err(|_| Esp32BundleError::InvalidFormat("bad beacon pk len".to_string()))?;
        store
            .upsert_beacon_relay(RegisteredBeaconRelay {
                beacon_id: b.beacon_id.clone(),
                exchange_url: b.exchange_url.clone(),
                beacon_ed25519_pk: pk,
            })
            .map_err(|e| Esp32BundleError::Store(e.to_string()))?;
    }

    let now = Utc::now().to_rfc3339();
    for c in &payload.clients {
        let cid_vec = hex::decode(&c.client_id)
            .map_err(|_| Esp32BundleError::InvalidFormat("bad client_id".to_string()))?;
        let cid_arr: [u8; 16] = cid_vec
            .try_into()
            .map_err(|_| Esp32BundleError::InvalidFormat("bad client_id len".to_string()))?;
        let client_uuid = Uuid::from_bytes(cid_arr);

        let pk_vec = hex::decode(&c.client_ed25519_pk_hex)
            .map_err(|_| Esp32BundleError::InvalidFormat("bad client pk".to_string()))?;
        let pk: [u8; 32] = pk_vec
            .try_into()
            .map_err(|_| Esp32BundleError::InvalidFormat("bad client pk len".to_string()))?;

        let share_vec = hex::decode(&c.local_share_hex)
            .map_err(|_| Esp32BundleError::InvalidFormat("bad share".to_string()))?;
        let share_secret = Secret32::from_slice(&share_vec)
            .map_err(|_| Esp32BundleError::InvalidFormat("bad share len".to_string()))?;

        let policy_uuid = Uuid::parse_str(&c.policy.policy_id).unwrap_or_else(|_| Uuid::new_v4());
        if store
            .get_policy(&policy_uuid)
            .map_err(|e| Esp32BundleError::Store(e.to_string()))?
            .is_none()
        {
            let mut pol = AttestationPolicy {
                policy_id: policy_uuid,
                name: c.policy.name.clone(),
                beacon_threshold_m: c.policy.beacon_threshold_m.max(1),
                lockout_threshold: c.policy.lockout_threshold.max(1),
                ..AttestationPolicy::default()
            };
            pol.duress_config = match c.policy.duress_mode.as_str() {
                "wipe_autounlock_slot" => lanlock_core::model::DuressPolicyConfig::from_mode(
                    DuressMode::WipeAutounlockSlot,
                ),
                "wipe_all_slots" => {
                    lanlock_core::model::DuressPolicyConfig::from_mode(DuressMode::WipeAllSlots)
                }
                _ => lanlock_core::model::DuressPolicyConfig::default(),
            };
            store
                .upsert_policy(pol)
                .map_err(|e| Esp32BundleError::Store(e.to_string()))?;
        }

        let status = match c.status.as_str() {
            "locked_out" => ClientStatus::LockedOut,
            "duress_armed" => ClientStatus::DuressArmed,
            "revoked" => ClientStatus::Revoked,
            _ => ClientStatus::Active,
        };

        let existing = store
            .get_client(&client_uuid)
            .map_err(|e| Esp32BundleError::Store(e.to_string()))?;
        let created_at_utc = existing
            .as_ref()
            .map(|e| e.created_at_utc.clone())
            .unwrap_or_else(|| now.clone());

        store
            .upsert_client(ClientIdentity {
                client_id: client_uuid,
                display_name: c.hostname.clone(),
                client_group: existing.and_then(|e| e.client_group),
                client_ed25519_pk: pk,
                tpm_ak_pk: None,
                expected_hardware: lanlock_core::model::ExpectedHardwareProfile {
                    dmi_product_uuid: c.policy.expected_dmi_product_uuid.clone(),
                    dmi_board_serial: c.policy.expected_dmi_board_serial.clone(),
                    nic_macs: c.policy.expected_nic_macs.clone(),
                    luks_volume_uuids: vec![],
                },
                policy_id: policy_uuid,
                status,
                strike_count: c.strike_count,
                locked_out_at_monotonic_ms: None,
                soft_fail_count: 0,
                last_soft_fail_monotonic_ms: None,
                share_epoch: c.share_epoch,
                duress_panic_armed: false,
                created_at_utc,
                updated_at_utc: now.clone(),
            })
            .map_err(|e| Esp32BundleError::Store(e.to_string()))?;

        let (ct, nonce) =
            encrypt_share_at_rest(storage_key, &client_uuid, c.share_epoch, &share_secret)
                .map_err(|e| Esp32BundleError::Store(e.to_string()))?;
        store
            .put_local_share(LocalSecretShare {
                client_id: client_uuid,
                share_epoch: c.share_epoch,
                encrypted_share: ct,
                storage_nonce: nonce,
            })
            .map_err(|e| Esp32BundleError::Store(e.to_string()))?;
    }

    Ok(summary)
}

pub fn write_esp32_bundle_file(path: &Path, bytes: &[u8]) -> Result<(), Esp32BundleError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp = path.with_extension("llesp32.tmp");
    fs::write(&tmp, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use lanlock_core::store::InMemoryServerStore;
    use lanlock_proto::crypto::{generate_ed25519_keypair, generate_secret32};

    #[test]
    fn esp32_bundle_export_verify_import_and_tamper_rejection() {
        let sk = generate_ed25519_keypair();
        let storage_key = generate_secret32();
        let store = InMemoryServerStore::new();
        let pol = AttestationPolicy::default();
        store.upsert_policy(pol.clone()).unwrap();
        let cid = Uuid::new_v4();
        let cpk = generate_ed25519_keypair().verifying_key().to_bytes();
        let share = generate_secret32();
        store
            .upsert_client(ClientIdentity {
                client_id: cid,
                display_name: "rhel-node-1".to_string(),
                client_group: None,
                client_ed25519_pk: cpk,
                tpm_ak_pk: None,
                expected_hardware: Default::default(),
                policy_id: pol.policy_id,
                status: ClientStatus::Active,
                strike_count: 0,
                locked_out_at_monotonic_ms: None,
                soft_fail_count: 0,
                last_soft_fail_monotonic_ms: None,
                share_epoch: 1,
                duress_panic_armed: false,
                created_at_utc: Utc::now().to_rfc3339(),
                updated_at_utc: Utc::now().to_rfc3339(),
            })
            .unwrap();
        let (ct, nonce) = encrypt_share_at_rest(&storage_key, &cid, 1, &share).unwrap();
        store
            .put_local_share(LocalSecretShare {
                client_id: cid,
                share_epoch: 1,
                encrypted_share: ct,
                storage_nonce: nonce,
            })
            .unwrap();

        let bytes = export_esp32_bundle_bytes(
            "srv-esp32",
            &sk,
            &storage_key,
            &store,
            "Strong-ESP32-Passphrase-99!",
            None,
            10_000,
        )
        .unwrap();

        let summary = verify_esp32_bundle_bytes(&bytes, "Strong-ESP32-Passphrase-99!").unwrap();
        assert_eq!(summary.server_id, "srv-esp32");
        assert_eq!(summary.client_count, 1);

        // Wrong passphrase rejected
        assert!(verify_esp32_bundle_bytes(&bytes, "Wrong-Passphrase-12345!").is_err());

        // Tampered ciphertext rejected
        let mut tampered: Esp32BundleEnvelope = serde_json::from_slice(&bytes).unwrap();
        let mut ct_bytes = hex::decode(&tampered.ciphertext_hex).unwrap();
        ct_bytes[0] ^= 0xFF;
        tampered.ciphertext_hex = hex::encode(ct_bytes);
        let tampered_bytes = serde_json::to_vec(&tampered).unwrap();
        assert!(verify_esp32_bundle_bytes(&tampered_bytes, "Strong-ESP32-Passphrase-99!").is_err());

        // Clean import into fresh store
        let store2 = InMemoryServerStore::new();
        let sk2 = generate_secret32();
        import_esp32_bundle_into_store(&bytes, "Strong-ESP32-Passphrase-99!", &sk2, &store2)
            .unwrap();
        let restored_share_rec = store2.get_local_share(&cid).unwrap().unwrap();
        let restored_share = decrypt_share_at_rest(
            &sk2,
            &cid,
            1,
            &restored_share_rec.encrypted_share,
            &restored_share_rec.storage_nonce,
        )
        .unwrap();
        assert!(restored_share.ct_eq(&share));
    }
}
