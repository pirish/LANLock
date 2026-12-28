use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use lanlock_client::{
    askpass::build_runtime_config,
    orchestrator::{run_unlock_orchestrator, UnlockOutcome},
};
use lanlock_core::{
    collectors::{CanaryCollector, HardwareCollector, LanCollector},
    config::{
        ClientBeaconConfig, ClientCanaryConfig, ClientConfigBundle, LuksKeyslotBinding,
        NetworkBootConfig,
    },
    keyprotect::KeyProtectionProvider,
    luks::LuksBackend,
    model::ExpectedHardwareProfile,
};
use lanlock_proto::{
    crypto::{generate_ed25519_keypair, generate_secret32, Secret32},
    shamir::{derive_luks_unlock_key, split_remote_secret},
};
use serde::Serialize;
use thiserror::Error;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    breakglass::{
        create_breakglass_package, create_breakglass_package_with_pubkey,
        generate_crockford_recovery_key, verify_asymmetric_envelope_structure,
        verify_breakglass_package, BreakGlassKeyMode, BreakGlassManifest,
    },
    escrow::{escrow_upload_https, EscrowError, EscrowUploadOptions, EscrowUploadReceipt},
    initramfs::InitramfsAdapter,
    registration::{
        BeaconEnrollPayload, BeaconRelayDescriptor, BeaconRotatePayload, RegistrationClient,
        ServerEnrollPayload, ServerRotatePayload,
    },
};

#[derive(Debug, Error)]
pub enum WorkflowError {
    #[error("insufficient free LUKS keyslots on {device}: need {needed}, available {available}")]
    InsufficientKeyslots {
        device: String,
        needed: usize,
        available: usize,
    },
    #[error("existing administrator passphrase invalid for {0}")]
    InvalidAdminPassphrase(String),
    #[error("enrollment aborted: break-glass recovery package was not confirmed")]
    BreakGlassNotConfirmed,
    #[error("unenroll refused on {0}: cannot remove auto-unlock keyslot because no independent recovery slot remains")]
    LastKeyslotGuard(String),
    #[error("LUKS error: {0}")]
    Luks(#[from] lanlock_core::luks::LuksError),
    #[error("key protection error: {0}")]
    KeyProtect(#[from] lanlock_core::keyprotect::KeyProtectError),
    #[error("break-glass error: {0}")]
    BreakGlass(#[from] crate::breakglass::BreakGlassError),
    #[error("break-glass escrow upload error: {0}")]
    Escrow(#[from] EscrowError),
    #[error("registration error: {0}")]
    Registration(#[from] crate::registration::RegistrationError),
    #[error("initramfs error: {0}")]
    Initramfs(#[from] crate::initramfs::InitramfsError),
    #[error("config error: {0}")]
    Config(#[from] lanlock_core::config::ConfigError),
}

pub struct EnrollBeaconInput {
    pub beacon_id: String,
    pub exchange_url: String,
    pub admin_url: Option<String>,
    pub beacon_pk_hex: String,
    pub enroll_token: Option<Zeroizing<String>>,
    pub allowed_asns: Vec<u32>,
}

#[derive(Clone)]
pub struct EnrollEscrowConfig {
    pub endpoint_url: String,
    pub bearer_token: Option<Zeroizing<String>>,
    pub ca_bundle_pem_path: Option<PathBuf>,
    pub allow_insecure_loopback_http: bool,
}

pub struct EnrollRequest {
    pub display_name: String,
    pub devices: Vec<String>,
    pub existing_admin_passphrase: Zeroizing<Vec<u8>>,
    pub server_addr: std::net::SocketAddr,
    pub server_pk_hex: String,
    pub server_admin_url: Option<String>,
    pub server_enroll_token: Option<Zeroizing<String>>,
    pub policy_id: Option<Uuid>,
    pub beacons: Vec<EnrollBeaconInput>,
    pub beacon_threshold_m: u8,
    pub canaries: Vec<ClientCanaryConfig>,
    pub network: NetworkBootConfig,
    pub use_beacon_relay: bool,
    pub allow_duress_execution: bool,
    pub retry_budget_secs: u32,
    pub use_existing_passphrase_for_breakglass: bool,
    pub breakglass_out: PathBuf,
    pub breakglass_encrypt_passphrase: Option<Zeroizing<Vec<u8>>>,
    /// Optional `LLBGPK1:...` X25519 recipient public key for asymmetric `LANLOCKBG2` sealing (`FR-036`).
    pub breakglass_pubkey: Option<String>,
    /// Optional authenticated HTTPS escrow upload destination (`FR-036`).
    pub breakglass_escrow: Option<EnrollEscrowConfig>,
    pub confirm_escrow: bool,
    pub identity_key_dir: PathBuf,
}

pub struct EnrollOutcome {
    pub bundle: ClientConfigBundle,
    pub breakglass_manifest: BreakGlassManifest,
    pub recovery_key: Option<Zeroizing<String>>,
    pub escrow_receipt: Option<EscrowUploadReceipt>,
    pub warnings: Vec<String>,
}

/// Transactional, rollback-safe guided client enrollment (`FR-011`–`FR-017`, `FR-020`).
#[allow(clippy::too_many_arguments)]
pub async fn enroll_client<F>(
    req: &EnrollRequest,
    luks: &dyn LuksBackend,
    key_protect: &dyn KeyProtectionProvider,
    initramfs: &dyn InitramfsAdapter,
    registration: &RegistrationClient,
    hw: &dyn HardwareCollector,
    lan: &dyn LanCollector,
    confirm_breakglass: F,
) -> Result<EnrollOutcome, WorkflowError>
where
    F: FnOnce(&str) -> bool,
{
    if req.devices.is_empty() {
        return Err(WorkflowError::Config(
            lanlock_core::config::ConfigError::Validation(
                "at least one device required".to_string(),
            ),
        ));
    }

    let needed_slots = if req.use_existing_passphrase_for_breakglass {
        1usize
    } else {
        2usize
    };

    // 1. Pre-flight validation BEFORE any disk or remote mutation (`FR-017`)
    let mut inspected = Vec::with_capacity(req.devices.len());
    let mut preserved_slots = Vec::with_capacity(req.devices.len());
    for dev in &req.devices {
        let info = luks.inspect_volume(dev)?;
        let free = info.free_slots();
        if free.len() < needed_slots {
            return Err(WorkflowError::InsufficientKeyslots {
                device: dev.clone(),
                needed: needed_slots,
                available: free.len(),
            });
        }
        let admin_slot = luks
            .verify_key(dev, &req.existing_admin_passphrase)?
            .ok_or_else(|| WorkflowError::InvalidAdminPassphrase(dev.clone()))?;
        inspected.push(info);
        preserved_slots.push(admin_slot);
    }

    // 2. Baseline hardware & LAN signal discovery
    let vol_uuids: Vec<String> = inspected.iter().map(|i| i.volume_uuid.clone()).collect();
    let baseline_hw = hw.collect_hardware(&req.network.interface, &vol_uuids, &[0u8; 32]);
    let _baseline_lan = lan.collect_local_lan(&req.network.interface);

    // 3. Generate client Ed25519 identity + seal to TPM 2.0 (or 0600 file fallback with warning)
    let client_id = Uuid::new_v4();
    let client_sk = generate_ed25519_keypair();
    let client_pk_hex = hex::encode(client_sk.verifying_key().to_bytes());
    let key_seed = Secret32::new(client_sk.to_bytes());

    let mut warnings = Vec::new();
    let (identity_key_mode, identity_key_path, warn_opt) =
        key_protect.seal_identity_key(&key_seed, &req.identity_key_dir)?;
    if let Some(w) = warn_opt {
        warnings.push(w);
    }

    // 4. Generate split shares (S_local + M-of-N R_beacon) & bind LUKS keyslots with rollback tracking
    let share_epoch = 1u64;
    let local_share = generate_secret32();
    let remote_secret = generate_secret32();
    let beacon_shares = split_remote_secret(
        &remote_secret,
        req.beacon_threshold_m,
        req.beacons.len() as u8,
    )
    .map_err(|e| {
        WorkflowError::Config(lanlock_core::config::ConfigError::Validation(e.to_string()))
    })?;

    let mut added_slots: Vec<(String, u8)> = Vec::new();
    let rollback_slots = |slots: &[(String, u8)]| {
        for (dev, slot) in slots {
            let _ = luks.kill_slot(dev, *slot, Some(&req.existing_admin_passphrase));
        }
    };

    let dedicated_recovery_key = if req.use_existing_passphrase_for_breakglass {
        None
    } else {
        Some(generate_crockford_recovery_key())
    };

    let mut bindings = Vec::with_capacity(inspected.len());
    for (info, &admin_slot) in inspected.iter().zip(preserved_slots.iter()) {
        let k_luks = derive_luks_unlock_key(
            &local_share,
            &remote_secret,
            client_id.as_bytes(),
            &info.volume_uuid,
            share_epoch,
        )
        .map_err(|e| {
            rollback_slots(&added_slots);
            WorkflowError::Config(lanlock_core::config::ConfigError::Validation(e.to_string()))
        })?;
        let k_luks_hex = Zeroizing::new(hex::encode(k_luks.as_bytes()));

        let auto_slot = match luks.add_keyslot(
            &info.device_path,
            &req.existing_admin_passphrase,
            k_luks_hex.as_bytes(),
        ) {
            Ok(s) => s,
            Err(e) => {
                rollback_slots(&added_slots);
                return Err(e.into());
            }
        };
        added_slots.push((info.device_path.clone(), auto_slot));

        // Verify newly bound auto-unlock keyslot
        if luks
            .verify_key(&info.device_path, k_luks_hex.as_bytes())?
            .is_none()
        {
            rollback_slots(&added_slots);
            return Err(WorkflowError::InvalidAdminPassphrase(
                info.device_path.clone(),
            ));
        }

        let bg_slot = if let Some(ref rec_key) = dedicated_recovery_key {
            let s = match luks.add_keyslot(
                &info.device_path,
                &req.existing_admin_passphrase,
                rec_key.as_bytes(),
            ) {
                Ok(slot) => slot,
                Err(e) => {
                    rollback_slots(&added_slots);
                    return Err(e.into());
                }
            };
            added_slots.push((info.device_path.clone(), s));
            Some(s)
        } else {
            None
        };

        bindings.push(LuksKeyslotBinding {
            volume_uuid: info.volume_uuid.clone(),
            device_path: info.device_path.clone(),
            luks_version: info.luks_version,
            cipher: info.cipher.clone(),
            auto_unlock_keyslot: auto_slot,
            breakglass_keyslot: bg_slot,
            preserved_admin_keyslot: admin_slot,
            share_epoch,
        });
    }

    // 5. Generate & verify mandatory Break-Glass Emergency Recovery Package (`FR-012`, `FR-013`, `FR-036`)
    let key_mode = if req.use_existing_passphrase_for_breakglass {
        BreakGlassKeyMode::ExistingAdminPassphrase
    } else {
        BreakGlassKeyMode::DedicatedRandomKey
    };
    let bg_res = match create_breakglass_package_with_pubkey(
        client_id,
        &req.display_name,
        &bindings,
        key_mode,
        dedicated_recovery_key.as_deref().map(String::as_str),
        req.breakglass_encrypt_passphrase
            .as_deref()
            .map(Vec::as_slice),
        req.breakglass_pubkey.as_deref(),
        luks,
        &req.breakglass_out,
    ) {
        Ok(r) => r,
        Err(e) => {
            rollback_slots(&added_slots);
            return Err(e.into());
        }
    };

    let verify_res = if req.breakglass_pubkey.is_some() {
        verify_asymmetric_envelope_structure(&req.breakglass_out)
    } else {
        verify_breakglass_package(
            &req.breakglass_out,
            req.breakglass_encrypt_passphrase
                .as_deref()
                .map(Vec::as_slice),
            luks,
        )
        .map(|_| ())
    };
    if let Err(e) = verify_res {
        rollback_slots(&added_slots);
        let _ = std::fs::remove_file(&req.breakglass_out);
        return Err(e.into());
    }

    // Optional authenticated HTTPS escrow upload before confirming (`FR-036`)
    let escrow_receipt = if let Some(ref escrow) = req.breakglass_escrow {
        let opts = EscrowUploadOptions {
            endpoint_url: &escrow.endpoint_url,
            client_id,
            recovery_fingerprint: &bg_res.manifest.recovery_fingerprint,
            bearer_token: escrow.bearer_token.as_deref().map(String::as_str),
            ca_bundle_pem_path: escrow.ca_bundle_pem_path.as_deref(),
            allow_insecure_loopback_http: escrow.allow_insecure_loopback_http,
        };
        match escrow_upload_https(&req.breakglass_out, &opts).await {
            Ok(receipt) => Some(receipt),
            Err(e) => {
                rollback_slots(&added_slots);
                let _ = std::fs::remove_file(&req.breakglass_out);
                return Err(e.into());
            }
        }
    } else {
        None
    };

    // Mandatory operator confirmation or explicit unattended escrow (`FR-013`, `FR-036`)
    let confirmed = req.confirm_escrow
        || escrow_receipt.is_some()
        || confirm_breakglass(&bg_res.manifest.recovery_fingerprint);
    if !confirmed {
        rollback_slots(&added_slots);
        let _ = std::fs::remove_file(&req.breakglass_out);
        return Err(WorkflowError::BreakGlassNotConfirmed);
    }

    // 6. Register client + segregated split shares on LAN Lock server and off-site beacons
    let expected_hw = ExpectedHardwareProfile {
        dmi_product_uuid: baseline_hw.dmi_product_uuid.clone(),
        dmi_board_serial: baseline_hw.dmi_board_serial.clone(),
        nic_macs: baseline_hw
            .nic_mac
            .clone()
            .into_iter()
            .chain(std::iter::once(req.network.mac_address.clone()))
            .collect(),
        luks_volume_uuids: vol_uuids,
    };

    let relay_descriptors: Vec<BeaconRelayDescriptor> = req
        .beacons
        .iter()
        .map(|b| BeaconRelayDescriptor {
            beacon_id: b.beacon_id.clone(),
            exchange_url: b.exchange_url.clone(),
            beacon_pk_hex: b.beacon_pk_hex.clone(),
        })
        .collect();

    let server_payload = ServerEnrollPayload {
        admin_url: req.server_admin_url.clone(),
        token: req.server_enroll_token.clone(),
        client_id,
        display_name: req.display_name.clone(),
        client_ed25519_pk_hex: client_pk_hex.clone(),
        expected_hardware: expected_hw,
        policy_id: req.policy_id,
        share_epoch,
        local_share,
        beacons: relay_descriptors,
    };

    if let Err(e) = registration.register_server(&server_payload).await {
        rollback_slots(&added_slots);
        return Err(e.into());
    }

    for (b_in, (share_idx, share_secret)) in req.beacons.iter().zip(beacon_shares) {
        let b_payload = BeaconEnrollPayload {
            beacon_id: b_in.beacon_id.clone(),
            admin_url: b_in.admin_url.clone(),
            token: b_in.enroll_token.clone(),
            client_id,
            client_ed25519_pk_hex: client_pk_hex.clone(),
            share_index: share_idx,
            threshold_m: req.beacon_threshold_m,
            total_n: req.beacons.len() as u8,
            share_epoch,
            remote_share: share_secret,
            allowed_asns: b_in.allowed_asns.clone(),
            duress_opt_in: req.allow_duress_execution,
        };
        if let Err(e) = registration.register_beacon(&b_payload).await {
            rollback_slots(&added_slots);
            return Err(e.into());
        }
    }

    // 7. Write non-secret ClientConfigBundle and rebuild initramfs (rollback on dracut error!)
    let bundle = ClientConfigBundle {
        schema_version: 1,
        client_id,
        identity_key_mode,
        identity_key_path,
        server_addr: req.server_addr,
        server_pk_hex: req.server_pk_hex.clone(),
        server_admin_url: req.server_admin_url.clone(),
        beacons: req
            .beacons
            .iter()
            .map(|b| ClientBeaconConfig {
                beacon_id: b.beacon_id.clone(),
                exchange_url: b.exchange_url.clone(),
                admin_url: b.admin_url.clone(),
                beacon_pk_hex: b.beacon_pk_hex.clone(),
            })
            .collect(),
        beacon_threshold_m: req.beacon_threshold_m,
        canaries: req.canaries.clone(),
        share_epoch,
        network: req.network.clone(),
        volumes: bindings,
        use_beacon_relay: req.use_beacon_relay,
        allow_duress_execution: req.allow_duress_execution,
        duress_mode: lanlock_core::model::DuressMode::FailClosedOnly,
        post_duress_action: None,
        retry_budget_secs: req.retry_budget_secs,
        backoff_initial_ms: 1000,
        backoff_max_ms: 10_000,
    };

    if let Err(e) = initramfs.stage_config(&bundle) {
        rollback_slots(&added_slots);
        return Err(e.into());
    }

    if let Err(e) = initramfs.rebuild() {
        let _ = initramfs.rollback();
        rollback_slots(&added_slots);
        return Err(e.into());
    }

    Ok(EnrollOutcome {
        bundle,
        breakglass_manifest: bg_res.manifest,
        recovery_key: dedicated_recovery_key,
        escrow_receipt,
        warnings,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    pub client_id: Uuid,
    pub share_epoch: u64,
    pub hardware_present: bool,
    pub lan_gateway_present: bool,
    pub canaries_verified: usize,
    pub unlock_succeeded: bool,
    pub volumes_derived: usize,
    pub message: String,
}

/// Non-destructive dry-run attestation and split-secret reachability check (`US4`, `FR-015`).
pub async fn verify_client(
    bundle: &ClientConfigBundle,
    http: &reqwest::Client,
    key_protect: &dyn KeyProtectionProvider,
    hw: &dyn HardwareCollector,
    lan: &dyn LanCollector,
    canary: &dyn CanaryCollector,
) -> Result<VerifyReport, WorkflowError> {
    let mut cfg = build_runtime_config(bundle, key_protect)
        .map_err(|e| WorkflowError::Config(lanlock_core::config::ConfigError::Validation(e)))?;
    // Dry-run verify uses a bounded fast check without mutating LUKS
    cfg.retry_budget = Duration::from_secs(5);
    cfg.backoff_initial = Duration::from_millis(100);

    let vol_uuids: Vec<String> = bundle
        .volumes
        .iter()
        .map(|v| v.volume_uuid.clone())
        .collect();
    let hw_sig = hw.collect_hardware(&bundle.network.interface, &vol_uuids, &[0u8; 32]);
    let lan_sig = lan.collect_local_lan(&bundle.network.interface);
    let canary_obs = canary.collect_canaries();

    let outcome =
        run_unlock_orchestrator(&cfg, http, hw, lan, canary, CancellationToken::new()).await;

    let (unlock_succeeded, volumes_derived, message) = match outcome {
        UnlockOutcome::Unlocked { volume_keys } => {
            let n = volume_keys.len();
            // Keys immediately drop & zeroize here — never printed or persisted!
            (
                true,
                n,
                format!(
                    "dry-run attestation & split-secret reconstruction succeeded for {n} volume(s)"
                ),
            )
        }
        UnlockOutcome::FallbackConsole { reason, .. } => (false, 0, reason),
        UnlockOutcome::DuressVerified { source, action, .. } => (
            false,
            0,
            format!("WARNING: peer issued duress ({action:?}) from {source:?}"),
        ),
    };

    Ok(VerifyReport {
        client_id: bundle.client_id,
        share_epoch: bundle.share_epoch,
        hardware_present: hw_sig.dmi_product_uuid.is_some() || hw_sig.nic_mac.is_some(),
        lan_gateway_present: lan_sig.gateway_mac.is_some(),
        canaries_verified: canary_obs.len(),
        unlock_succeeded,
        volumes_derived,
        message,
    })
}

/// Regenerate and verify a fresh Break-Glass Emergency Recovery Package on an online host (`FR-012`).
pub fn export_breakglass(
    bundle: &mut ClientConfigBundle,
    hostname: &str,
    existing_admin_passphrase: &[u8],
    use_existing_passphrase: bool,
    encrypt_passphrase: Option<&[u8]>,
    dest_path: &Path,
    luks: &dyn LuksBackend,
) -> Result<BreakGlassManifest, WorkflowError> {
    for vol in &bundle.volumes {
        if luks
            .verify_key(&vol.device_path, existing_admin_passphrase)?
            .is_none()
        {
            return Err(WorkflowError::InvalidAdminPassphrase(
                vol.device_path.clone(),
            ));
        }
    }

    let mut new_rec_key = None;
    let mut added_slots: Vec<(String, u8)> = Vec::new();
    let mut old_bg_slots: Vec<(String, u8)> = Vec::new();

    if !use_existing_passphrase {
        let key = generate_crockford_recovery_key();
        for vol in &mut bundle.volumes {
            let free = luks.free_keyslots(&vol.device_path)?;
            if free.is_empty() {
                for (dev, s) in &added_slots {
                    let _ = luks.kill_slot(dev, *s, Some(existing_admin_passphrase));
                }
                return Err(WorkflowError::InsufficientKeyslots {
                    device: vol.device_path.clone(),
                    needed: 1,
                    available: 0,
                });
            }
            let slot =
                luks.add_keyslot(&vol.device_path, existing_admin_passphrase, key.as_bytes())?;
            added_slots.push((vol.device_path.clone(), slot));
            if let Some(old) = vol.breakglass_keyslot {
                old_bg_slots.push((vol.device_path.clone(), old));
            }
            vol.breakglass_keyslot = Some(slot);
        }
        new_rec_key = Some(key);
    }

    let key_mode = if use_existing_passphrase {
        BreakGlassKeyMode::ExistingAdminPassphrase
    } else {
        BreakGlassKeyMode::DedicatedRandomKey
    };

    let res = create_breakglass_package(
        bundle.client_id,
        hostname,
        &bundle.volumes,
        key_mode,
        new_rec_key.as_deref().map(String::as_str),
        encrypt_passphrase,
        luks,
        dest_path,
    )?;
    verify_breakglass_package(dest_path, encrypt_passphrase, luks)?;

    // Only after new break-glass package verifies cleanly, retire replaced break-glass slots
    for (dev, old_slot) in old_bg_slots {
        let _ = luks.kill_slot(&dev, old_slot, Some(existing_admin_passphrase));
    }

    Ok(res.manifest)
}

pub struct RotateRequest {
    pub existing_admin_passphrase: Zeroizing<Vec<u8>>,
    pub server_rotate_token: Option<Zeroizing<String>>,
    pub beacon_rotate_tokens: Vec<(String, Zeroizing<String>)>,
}

/// Safe add-verify-remove split-secret and LUKS auto-unlock keyslot rotation (`FR-011`, `FR-017`).
pub async fn rotate_client(
    bundle: &mut ClientConfigBundle,
    req: &RotateRequest,
    luks: &dyn LuksBackend,
    initramfs: &dyn InitramfsAdapter,
    registration: &RegistrationClient,
) -> Result<u64, WorkflowError> {
    // 1. Pre-flight check: >= 1 free LUKS slot + valid admin passphrase on every volume
    for vol in &bundle.volumes {
        let free = luks.free_keyslots(&vol.device_path)?;
        if free.is_empty() {
            return Err(WorkflowError::InsufficientKeyslots {
                device: vol.device_path.clone(),
                needed: 1,
                available: 0,
            });
        }
        if luks
            .verify_key(&vol.device_path, &req.existing_admin_passphrase)?
            .is_none()
        {
            return Err(WorkflowError::InvalidAdminPassphrase(
                vol.device_path.clone(),
            ));
        }
    }

    let new_epoch = bundle.share_epoch.saturating_add(1);
    let new_local_share = generate_secret32();
    let new_remote_secret = generate_secret32();
    let new_beacon_shares = split_remote_secret(
        &new_remote_secret,
        bundle.beacon_threshold_m,
        bundle.beacons.len() as u8,
    )
    .map_err(|e| {
        WorkflowError::Config(lanlock_core::config::ConfigError::Validation(e.to_string()))
    })?;

    // 2. Bind & verify NEW auto-unlock keyslot on every volume BEFORE touching old slot
    let mut new_slots: Vec<(String, u8)> = Vec::new();
    let old_slots: Vec<(String, u8)> = bundle
        .volumes
        .iter()
        .map(|v| (v.device_path.clone(), v.auto_unlock_keyslot))
        .collect();

    let rollback_new = |slots: &[(String, u8)]| {
        for (dev, s) in slots {
            let _ = luks.kill_slot(dev, *s, Some(&req.existing_admin_passphrase));
        }
    };

    for vol in &bundle.volumes {
        let k_new = derive_luks_unlock_key(
            &new_local_share,
            &new_remote_secret,
            bundle.client_id.as_bytes(),
            &vol.volume_uuid,
            new_epoch,
        )
        .map_err(|e| {
            rollback_new(&new_slots);
            WorkflowError::Config(lanlock_core::config::ConfigError::Validation(e.to_string()))
        })?;
        let k_new_hex = Zeroizing::new(hex::encode(k_new.as_bytes()));

        let slot = match luks.add_keyslot(
            &vol.device_path,
            &req.existing_admin_passphrase,
            k_new_hex.as_bytes(),
        ) {
            Ok(s) => s,
            Err(e) => {
                rollback_new(&new_slots);
                return Err(e.into());
            }
        };
        new_slots.push((vol.device_path.clone(), slot));

        if luks
            .verify_key(&vol.device_path, k_new_hex.as_bytes())?
            .is_none()
        {
            rollback_new(&new_slots);
            return Err(WorkflowError::InvalidAdminPassphrase(
                vol.device_path.clone(),
            ));
        }
    }

    // 3. Rotate shares on LAN Lock server and off-site beacons
    let srv_rot = ServerRotatePayload {
        admin_url: bundle.server_admin_url.clone(),
        token: req.server_rotate_token.clone(),
        client_id: bundle.client_id,
        new_share_epoch: new_epoch,
        new_local_share,
    };
    if let Err(e) = registration.rotate_server(&srv_rot).await {
        rollback_new(&new_slots);
        return Err(e.into());
    }

    for (b_cfg, (share_idx, share_secret)) in bundle.beacons.iter().zip(new_beacon_shares) {
        let b_tok = req
            .beacon_rotate_tokens
            .iter()
            .find(|(id, _)| id == &b_cfg.beacon_id)
            .map(|(_, t)| t.clone());
        let b_rot = BeaconRotatePayload {
            beacon_id: b_cfg.beacon_id.clone(),
            admin_url: b_cfg.admin_url.clone(),
            token: b_tok,
            client_id: bundle.client_id,
            share_index: share_idx,
            new_share_epoch: new_epoch,
            new_remote_share: share_secret,
        };
        if let Err(e) = registration.rotate_beacon(&b_rot).await {
            rollback_new(&new_slots);
            return Err(e.into());
        }
    }

    // 4. Update ClientConfigBundle & rebuild initramfs (rollback on dracut error)
    let mut updated = bundle.clone();
    updated.share_epoch = new_epoch;
    for (vol, (_, new_slot)) in updated.volumes.iter_mut().zip(new_slots.iter()) {
        vol.auto_unlock_keyslot = *new_slot;
        vol.share_epoch = new_epoch;
    }

    if let Err(e) = initramfs.stage_config(&updated) {
        rollback_new(&new_slots);
        return Err(e.into());
    }
    if let Err(e) = initramfs.rebuild() {
        let _ = initramfs.rollback();
        rollback_new(&new_slots);
        return Err(e.into());
    }

    // 5. ONLY after new slot + remote shares + initramfs succeed: kill previous auto-unlock slot
    for (dev, old_slot) in old_slots {
        let _ = luks.kill_slot(&dev, old_slot, Some(&req.existing_admin_passphrase));
    }

    *bundle = updated;
    Ok(new_epoch)
}

pub struct UnenrollRequest {
    pub existing_admin_passphrase: Zeroizing<Vec<u8>>,
    pub server_revoke_token: Option<Zeroizing<String>>,
    pub beacon_revoke_tokens: Vec<(String, Zeroizing<String>)>,
}

/// Safe unenrollment with last-remaining-keyslot guard (`FR-019`).
pub async fn unenroll_client(
    bundle: &ClientConfigBundle,
    req: &UnenrollRequest,
    luks: &dyn LuksBackend,
    initramfs: &dyn InitramfsAdapter,
    registration: &RegistrationClient,
) -> Result<(), WorkflowError> {
    // 1. Pre-flight safety guard: EVERY volume MUST retain at least one independent recovery slot!
    for vol in &bundle.volumes {
        let info = luks.inspect_volume(&vol.device_path)?;
        let other_active_slots = info
            .active_slots
            .iter()
            .filter(|&&s| s != vol.auto_unlock_keyslot)
            .count();
        if other_active_slots == 0 {
            return Err(WorkflowError::LastKeyslotGuard(vol.device_path.clone()));
        }
        let verified_slot = luks
            .verify_key(&vol.device_path, &req.existing_admin_passphrase)?
            .ok_or_else(|| WorkflowError::InvalidAdminPassphrase(vol.device_path.clone()))?;
        if verified_slot == vol.auto_unlock_keyslot {
            return Err(WorkflowError::LastKeyslotGuard(vol.device_path.clone()));
        }
    }

    // 2. Kill only the dedicated auto-unlock keyslot (preserving admin & break-glass slots)
    for vol in &bundle.volumes {
        luks.kill_slot(
            &vol.device_path,
            vol.auto_unlock_keyslot,
            Some(&req.existing_admin_passphrase),
        )?;
    }

    // 3. Remove identity keyfile/blob and clean up dracut artifacts + rebuild initramfs
    let id_path = Path::new(&bundle.identity_key_path);
    if id_path.exists() {
        let _ = std::fs::remove_file(id_path);
    }
    initramfs.cleanup()?;

    // 4. Revoke client identity on server and off-site beacons
    registration
        .revoke_server(
            bundle.server_admin_url.as_deref(),
            req.server_revoke_token.as_deref().map(String::as_str),
            bundle.client_id,
        )
        .await?;
    for b in &bundle.beacons {
        let tok = req
            .beacon_revoke_tokens
            .iter()
            .find(|(id, _)| id == &b.beacon_id)
            .map(|(_, t)| t.as_str());
        registration
            .revoke_beacon(&b.beacon_id, b.admin_url.as_deref(), tok, bundle.client_id)
            .await?;
    }

    Ok(())
}
