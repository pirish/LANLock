mod common;

use std::{sync::Arc, time::Duration};

use lanlock_beacon::{asn::TableAsnResolver, spawn_beacon_http, BeaconRuntimeState};
use lanlock_client::orchestrator::{
    run_unlock_orchestrator, BeaconEndpointConfig, ClientConfig, UnlockOutcome,
};
use lanlock_core::{
    appliance::SessionSecurityConfig,
    audit::{
        verify_audit_chain_with_checkpoint, AuditComponent, AuditEvent, AuditOutcome,
        MemoryAuditSink,
    },
    collectors::{MockCanaryCollector, MockHardwareCollector, MockLanCollector},
    model::{
        AttestationPolicy, BeaconClientRecord, BeaconClientStatus, ClientIdentity, ClientStatus,
        DeadManState, DuressAction, ExpectedHardwareProfile, LocalSecretShare,
        RegisteredBeaconRelay, RemoteBeaconShare, RuleMode, SignalCategory, SignalKey, SignalRule,
    },
    store::{
        encrypt_share_at_rest, BeaconStore, InMemoryBeaconStore, ServerStore, SqliteServerStore,
    },
};
use lanlock_proto::{
    crypto::{generate_ed25519_keypair, generate_secret32},
    messages::{DnsResolverInfo, HardwareSignals, LocalLanSignals, NtpProbeResult},
    shamir::{derive_luks_unlock_key, split_remote_secret},
};
use lanlock_server::{
    appliance::{
        init_appliance, load_appliance, reset_admin_credentials, ApplianceError,
        InitApplianceRequest,
    },
    auth::verify_admin_password,
    backup::{
        export_encrypted_backup_from_dir, restore_encrypted_backup_to_dir,
        verify_encrypted_backup_bytes, BackupError, EncryptedBackupFile, RestoreOptions,
    },
    spawn_server, ServerRuntimeState,
};
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use zeroize::Zeroizing;

/// US1 / FR-024 / FR-025 / FR-030 / FR-031 / SC-010:
/// - Uninitialized directory refuses `load_appliance`.
/// - `init_appliance` generates unique Ed25519 key, storage key, Argon2id hash, and LAN TLS cert (`0600`).
/// - Crash-safe SQLite reopen preserves state after simulated power cut.
/// - **10 concurrent booting clients** complete split-secret unlock simultaneously without timeout or error.
/// - Bounded batch audit pruning creates a node-signed `AuditCheckpoint` verifiable offline.
/// - Local `reset_admin_credentials` resets password & disables TOTP cleanly.
#[tokio::test]
async fn test_appliance_init_crash_reopen_10_concurrent_clients_and_audit_pruning() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("pi-zero");

    // 1. Uninitialized directory refuses startup!
    assert!(matches!(
        load_appliance(&dir),
        Err(ApplianceError::NotInitialized)
    ));

    // 2. Weak password rejected; strong password initializes cleanly
    assert!(init_appliance(
        &dir,
        InitApplianceRequest {
            server_id: "pi-zero-1".to_string(),
            admin_username: "admin".to_string(),
            admin_password: Zeroizing::new("short".to_string()),
            tls_sans: vec!["127.0.0.1".to_string()],
            custom_tls_cert_pem: None,
            custom_tls_key_pem: None,
            session_security: SessionSecurityConfig::strict(),
            audit_max_entries: 100,
            force: false,
        },
    )
    .is_err());

    let loaded = init_appliance(
        &dir,
        InitApplianceRequest {
            server_id: "pi-zero-1".to_string(),
            admin_username: "admin".to_string(),
            admin_password: Zeroizing::new("PiZero-Admin-Secret-2026!".to_string()),
            tls_sans: vec!["127.0.0.1".to_string(), "lanlock.lan".to_string()],
            custom_tls_cert_pem: None,
            custom_tls_key_pem: None,
            session_security: SessionSecurityConfig::strict(),
            audit_max_entries: 100,
            force: false,
        },
    )
    .unwrap();
    assert!(loaded.meta.initialized);
    assert!(verify_admin_password(
        "PiZero-Admin-Secret-2026!",
        &loaded.meta.admin.password_hash
    ));
    // Re-init without --force refused
    assert!(matches!(
        init_appliance(
            &dir,
            InitApplianceRequest {
                server_id: "dup".to_string(),
                admin_username: "admin".to_string(),
                admin_password: Zeroizing::new("Another-Strong-Pass-2026!".to_string()),
                tls_sans: vec![],
                custom_tls_cert_pem: None,
                custom_tls_key_pem: None,
                session_security: SessionSecurityConfig::strict(),
                audit_max_entries: 100,
                force: false,
            }
        ),
        Err(ApplianceError::AlreadyInitialized)
    ));

    // Spawn 1 off-site beacon for 10 concurrent booting clients
    let b_sk = generate_ed25519_keypair();
    let b_pk = b_sk.verifying_key();
    let b_storage = generate_secret32();
    let b_store = Arc::new(InMemoryBeaconStore::new());
    let b_audit = Arc::new(MemoryAuditSink::new());
    let asn_table = TableAsnResolver::new(vec![("127.0.0.1/32".parse().unwrap(), 7922)]);
    let mut b_state = BeaconRuntimeState::new(
        "bcn-load-1".to_string(),
        b_sk,
        b_storage.clone(),
        Arc::clone(&b_store) as Arc<dyn BeaconStore>,
        Arc::clone(&b_audit) as Arc<dyn lanlock_core::audit::AuditSink>,
        Arc::new(asn_table),
    );
    b_state.trusted_proxies = vec!["127.0.0.1/32".parse().unwrap()];
    let (b_addr, b_handle) = spawn_beacon_http("127.0.0.1:0".parse().unwrap(), Arc::new(b_state))
        .await
        .unwrap();
    let b_url = format!("http://{b_addr}/v1/beacon/exchange");

    // Enroll 10 distinct clients into SQLite store
    let store = SqliteServerStore::open(&loaded.paths.db_path).unwrap();
    store
        .upsert_beacon_relay(RegisteredBeaconRelay {
            beacon_id: "bcn-load-1".to_string(),
            exchange_url: b_url.clone(),
            beacon_ed25519_pk: b_pk.to_bytes(),
        })
        .unwrap();

    let mut client_specs = Vec::new();
    for i in 0..10usize {
        let cid = Uuid::new_v4();
        let c_sk = generate_ed25519_keypair();
        let c_pk = c_sk.verifying_key().to_bytes();
        let vol_uuid = format!("vol-pizero-{i:02}");
        let dmi = format!("dmi-pizero-{i:02}");
        let local_share = generate_secret32();
        let remote_secret = generate_secret32();
        let shares = split_remote_secret(&remote_secret, 1, 1).unwrap();
        let expected_key =
            derive_luks_unlock_key(&local_share, &remote_secret, cid.as_bytes(), &vol_uuid, 1)
                .unwrap();

        let pol = AttestationPolicy {
            policy_id: Uuid::new_v4(),
            name: format!("pol-{i}"),
            signal_rules: vec![SignalRule {
                category: SignalCategory::Hardware,
                signal_key: SignalKey::DmiProductUuid,
                mode: RuleMode::Required,
                allowed_values: vec![dmi.clone()],
                hostile_values: vec![],
            }],
            ..AttestationPolicy::default()
        };
        let pid = pol.policy_id;
        store.upsert_policy(pol).unwrap();

        store
            .upsert_client(ClientIdentity {
                client_id: cid,
                display_name: format!("node-{i}"),
                client_group: Some("fleet".to_string()),
                client_ed25519_pk: c_pk,
                tpm_ak_pk: None,
                expected_hardware: ExpectedHardwareProfile::default(),
                policy_id: pid,
                status: ClientStatus::Active,
                strike_count: 0,
                locked_out_at_monotonic_ms: None,
                soft_fail_count: 0,
                last_soft_fail_monotonic_ms: None,
                share_epoch: 1,
                duress_panic_armed: false,
                created_at_utc: "2026-12-27T00:00:00Z".to_string(),
                updated_at_utc: "2026-12-27T00:00:00Z".to_string(),
            })
            .unwrap();
        let (enc_loc, loc_nonce) =
            encrypt_share_at_rest(&loaded.storage_key, &cid, 1, &local_share).unwrap();
        store
            .put_local_share(LocalSecretShare {
                client_id: cid,
                share_epoch: 1,
                encrypted_share: enc_loc,
                storage_nonce: loc_nonce,
            })
            .unwrap();

        b_store
            .upsert_client(BeaconClientRecord {
                client_id: cid,
                beacon_id: "bcn-load-1".to_string(),
                client_group: Some("fleet".to_string()),
                client_ed25519_pk: c_pk,
                allowed_asns: vec![7922],
                allowed_cidrs: vec![],
                deadman_state: DeadManState::ArmedOk,
                client_status: BeaconClientStatus::Active,
                strike_count: 0,
                lockout_threshold: 5,
                lockout_cooldown_secs: None,
                locked_out_at_monotonic_ms: None,
                duress_opt_in: false,
                duress_action: DuressAction::RevokeAutoSlot,
                token_epoch: 0,
            })
            .unwrap();
        let (enc_rem, rem_nonce) =
            encrypt_share_at_rest(&b_storage, &cid, 1, &shares[0].1).unwrap();
        b_store
            .put_remote_share(RemoteBeaconShare {
                client_id: cid,
                beacon_id: "bcn-load-1".to_string(),
                share_index: shares[0].0,
                threshold_m: 1,
                total_n: 1,
                share_epoch: 1,
                encrypted_share: enc_rem,
                storage_nonce: rem_nonce,
            })
            .unwrap();

        client_specs.push((cid, c_sk, vol_uuid, dmi, expected_key));
    }

    // 3. Simulate sudden power cut: drop SQLite handle completely and reload from disk!
    drop(store);
    let reopened = load_appliance(&dir).unwrap();
    let reopened_store = Arc::new(SqliteServerStore::open(&reopened.paths.db_path).unwrap());
    let audit_sink = Arc::new(MemoryAuditSink::new());
    let srv_pk = reopened.server_sk.verifying_key();
    let srv_state = Arc::new(
        ServerRuntimeState::new(
            reopened.meta.server_id.clone(),
            reopened.server_sk,
            reopened.storage_key,
            Arc::clone(&reopened_store) as Arc<dyn ServerStore>,
            audit_sink,
        )
        .with_appliance_context(
            reopened.paths.clone(),
            reopened.tls_cert_pem,
            reopened.tls_key_pem,
            None,
        ),
    );
    let (srv_addr, srv_handle) =
        spawn_server("127.0.0.1:0".parse().unwrap(), Arc::clone(&srv_state))
            .await
            .unwrap();

    // 4. SC-010: Fire 10 concurrent booting clients simultaneously!
    let http = reqwest::Client::new();
    let mut joins = Vec::new();
    for (cid, c_sk, vol_uuid, dmi, expected_key) in client_specs {
        let cfg = ClientConfig {
            client_id: cid,
            client_sk: c_sk,
            server_addr: srv_addr,
            server_pk: srv_pk,
            beacons: vec![BeaconEndpointConfig {
                beacon_id: "bcn-load-1".to_string(),
                exchange_url: b_url.clone(),
                beacon_pk: b_pk,
                extra_headers: vec![],
            }],
            beacon_threshold_m: 1,
            share_epoch: 1,
            enrolled_interface: "eth0".to_string(),
            volume_uuids: vec![vol_uuid.clone()],
            use_beacon_relay: false,
            allow_duress_execution: false,
            retry_budget: Duration::from_secs(10),
            backoff_initial: Duration::from_millis(50),
            backoff_max: Duration::from_millis(200),
            io_timeout: Duration::from_secs(5),
        };
        let hw = MockHardwareCollector {
            signals: HardwareSignals {
                dmi_product_uuid: Some(dmi),
                dmi_board_serial: None,
                luks_volume_uuids: vec![vol_uuid],
                nic_mac: Some("02:00:00:00:00:01".to_string()),
                tpm_quote: None,
            },
        };
        let lan = MockLanCollector {
            signals: LocalLanSignals {
                ipv4_cidrs: vec!["192.168.10.20/24".to_string()],
                ipv6_cidrs: vec![],
                gateway_ip: Some("192.168.10.1".to_string()),
                gateway_mac: Some("aa:bb:cc:dd:ee:01".to_string()),
                ntp_probes: vec![NtpProbeResult {
                    server_ip: "192.168.10.1".to_string(),
                    reachable: true,
                    stratum: 2,
                    ref_id: "01020304".to_string(),
                }],
                dns_resolvers: vec![DnsResolverInfo {
                    resolver_ip: "192.168.10.53".to_string(),
                    reachable: true,
                    fingerprint: None,
                }],
                lan_peers: vec![],
            },
        };
        let canary = MockCanaryCollector {
            observations: vec![],
        };
        let h = http.clone();
        joins.push(tokio::spawn(async move {
            let out =
                run_unlock_orchestrator(&cfg, &h, &hw, &lan, &canary, CancellationToken::new())
                    .await;
            match out {
                UnlockOutcome::Unlocked { volume_keys } => {
                    assert_eq!(volume_keys[0].1.as_bytes(), expected_key.as_bytes());
                }
                other => panic!("concurrent client failed to unlock: {other:?}"),
            }
        }));
    }
    for j in joins {
        j.await.unwrap();
    }

    // 5. FR-031: Bounded SD-card audit retention (cap=100, triggers batch prune at 110) + signed checkpoint!
    for i in 0..115u64 {
        srv_state.record_audit(AuditEvent::new(
            AuditComponent::LanLockServer,
            None,
            AuditOutcome::Allow,
            0,
            i * 10,
        ));
    }
    let remaining = reopened_store.list_audits().unwrap();
    let cp = reopened_store
        .get_audit_checkpoint()
        .unwrap()
        .expect("signed checkpoint recorded after batch prune");
    assert!(remaining.len() <= 110);
    assert!(cp.pruned_through_seq >= 10);
    let rep = verify_audit_chain_with_checkpoint(&remaining, Some(&cp), &srv_pk)
        .expect("pruned chain verifies cleanly against signed checkpoint");
    assert_eq!(rep.entries_verified, remaining.len());

    // 6. FR-030: Local console reset-admin works cleanly
    let reset_meta =
        reset_admin_credentials(&dir, None, "New-Local-Recovery-Pass-2026!", true).unwrap();
    assert!(verify_admin_password(
        "New-Local-Recovery-Pass-2026!",
        &reset_meta.admin.password_hash
    ));
    assert!(!reset_meta.admin.totp_enabled);

    srv_handle.abort();
    b_handle.abort();
}

/// US3 / FR-027 / FR-028 / SC-011 / SC-012:
/// - Export encrypted `.llbak` from Server A (containing zero complete client LUKS keys).
/// - Verify 100% rejection of wrong passphrase, header tamper, ciphertext tamper, and truncation
///   WITHOUT modifying any live server state (`SC-012`).
/// - Restore onto brand-new Server B (drop-in AND `--keep-local-admin`/`--keep-local-tls`) and
///   verify Server A's previously enrolled client unlocks seamlessly against Server B on first boot (`SC-011`).
#[tokio::test]
async fn test_encrypted_backup_tamper_rejection_and_drop_in_hardware_migration() {
    let tmp = tempdir().unwrap();
    let dir_a = tmp.path().join("server-a");
    let dir_b = tmp.path().join("server-b");
    let dir_c = tmp.path().join("server-c");
    let backup_path = tmp.path().join("migration.llbak");

    let srv_a = init_appliance(
        &dir_a,
        InitApplianceRequest {
            server_id: "pi-zero-original".to_string(),
            admin_username: "admin-a".to_string(),
            admin_password: Zeroizing::new("ServerA-Original-Pass-2026!".to_string()),
            tls_sans: vec!["127.0.0.1".to_string()],
            custom_tls_cert_pem: None,
            custom_tls_key_pem: None,
            session_security: SessionSecurityConfig::strict(),
            audit_max_entries: 10_000,
            force: false,
        },
    )
    .unwrap();

    // Enroll a client on Server A + off-site beacon
    let cid = Uuid::new_v4();
    let c_sk = generate_ed25519_keypair();
    let c_pk = c_sk.verifying_key().to_bytes();
    let local_share = generate_secret32();
    let remote_secret = generate_secret32();
    let shares = split_remote_secret(&remote_secret, 1, 1).unwrap();
    let vol_uuid = "vol-migrate-01".to_string();
    let expected_key =
        derive_luks_unlock_key(&local_share, &remote_secret, cid.as_bytes(), &vol_uuid, 1).unwrap();
    let expected_key_hex = hex::encode(expected_key.as_bytes());

    let b_sk = generate_ed25519_keypair();
    let b_pk = b_sk.verifying_key();
    let b_storage = generate_secret32();
    let b_store = Arc::new(InMemoryBeaconStore::new());
    let b_audit = Arc::new(MemoryAuditSink::new());
    let asn_table = TableAsnResolver::new(vec![("127.0.0.1/32".parse().unwrap(), 7922)]);
    let mut b_state = BeaconRuntimeState::new(
        "bcn-mig-1".to_string(),
        b_sk,
        b_storage.clone(),
        Arc::clone(&b_store) as Arc<dyn BeaconStore>,
        Arc::clone(&b_audit) as Arc<dyn lanlock_core::audit::AuditSink>,
        Arc::new(asn_table),
    );
    b_state.trusted_proxies = vec!["127.0.0.1/32".parse().unwrap()];
    let (b_addr, b_handle) = spawn_beacon_http("127.0.0.1:0".parse().unwrap(), Arc::new(b_state))
        .await
        .unwrap();
    let b_url = format!("http://{b_addr}/v1/beacon/exchange");

    b_store
        .upsert_client(BeaconClientRecord {
            client_id: cid,
            beacon_id: "bcn-mig-1".to_string(),
            client_group: None,
            client_ed25519_pk: c_pk,
            allowed_asns: vec![7922],
            allowed_cidrs: vec![],
            deadman_state: DeadManState::ArmedOk,
            client_status: BeaconClientStatus::Active,
            strike_count: 0,
            lockout_threshold: 5,
            lockout_cooldown_secs: None,
            locked_out_at_monotonic_ms: None,
            duress_opt_in: false,
            duress_action: DuressAction::RevokeAutoSlot,
            token_epoch: 0,
        })
        .unwrap();
    let (enc_rem, rem_nonce) = encrypt_share_at_rest(&b_storage, &cid, 1, &shares[0].1).unwrap();
    b_store
        .put_remote_share(RemoteBeaconShare {
            client_id: cid,
            beacon_id: "bcn-mig-1".to_string(),
            share_index: shares[0].0,
            threshold_m: 1,
            total_n: 1,
            share_epoch: 1,
            encrypted_share: enc_rem,
            storage_nonce: rem_nonce,
        })
        .unwrap();

    let store_a = SqliteServerStore::open(&srv_a.paths.db_path).unwrap();
    let pol = AttestationPolicy {
        policy_id: Uuid::new_v4(),
        name: "mig-policy".to_string(),
        ..AttestationPolicy::default()
    };
    let pid = pol.policy_id;
    store_a.upsert_policy(pol).unwrap();
    store_a
        .upsert_beacon_relay(RegisteredBeaconRelay {
            beacon_id: "bcn-mig-1".to_string(),
            exchange_url: b_url.clone(),
            beacon_ed25519_pk: b_pk.to_bytes(),
        })
        .unwrap();
    store_a
        .upsert_client(ClientIdentity {
            client_id: cid,
            display_name: "rhel9-prod".to_string(),
            client_group: None,
            client_ed25519_pk: c_pk,
            tpm_ak_pk: None,
            expected_hardware: ExpectedHardwareProfile::default(),
            policy_id: pid,
            status: ClientStatus::Active,
            strike_count: 0,
            locked_out_at_monotonic_ms: None,
            soft_fail_count: 0,
            last_soft_fail_monotonic_ms: None,
            share_epoch: 1,
            duress_panic_armed: false,
            created_at_utc: "2026-12-27T00:00:00Z".to_string(),
            updated_at_utc: "2026-12-27T00:00:00Z".to_string(),
        })
        .unwrap();
    let (enc_loc, loc_nonce) =
        encrypt_share_at_rest(&srv_a.storage_key, &cid, 1, &local_share).unwrap();
    store_a
        .put_local_share(LocalSecretShare {
            client_id: cid,
            share_epoch: 1,
            encrypted_share: enc_loc,
            storage_nonce: loc_nonce,
        })
        .unwrap();
    drop(store_a);

    // 1. Export encrypted `.llbak` from Server A
    let summary =
        export_encrypted_backup_from_dir(&dir_a, &backup_path, "Strong-Backup-Passphrase-2026!")
            .unwrap();
    assert_eq!(summary.server_id, "pi-zero-original");
    assert_eq!(summary.client_count, 1);
    assert_eq!(summary.beacon_count, 1);

    let archive_bytes = std::fs::read(&backup_path).unwrap();
    // Archive MUST NOT contain plaintext reconstructed LUKS key!
    assert!(!String::from_utf8_lossy(&archive_bytes).contains(&expected_key_hex));

    // 2. SC-012: 100% rejection of wrong passphrase, header tamper, ciphertext tamper, and truncation
    assert!(matches!(
        verify_encrypted_backup_bytes(&archive_bytes, "Wrong-Backup-Passphrase-2026!"),
        Err(BackupError::AuthFailed)
    ));

    let mut env_hdr: EncryptedBackupFile = serde_json::from_slice(&archive_bytes).unwrap();
    env_hdr.header.client_count = 999;
    let bad_hdr = serde_json::to_vec(&env_hdr).unwrap();
    assert!(matches!(
        restore_encrypted_backup_to_dir(
            &dir_b,
            &bad_hdr,
            "Strong-Backup-Passphrase-2026!",
            RestoreOptions::default()
        ),
        Err(BackupError::AuthFailed)
    ));
    // Target dir_b MUST remain untouched/uninitialized after rejected restore!
    assert!(matches!(
        load_appliance(&dir_b),
        Err(ApplianceError::NotInitialized)
    ));

    let mut env_ct: EncryptedBackupFile = serde_json::from_slice(&archive_bytes).unwrap();
    let mut ct_chars: Vec<u8> = env_ct.ciphertext_b64.bytes().collect();
    ct_chars[4] = if ct_chars[4] == b'A' { b'B' } else { b'A' };
    env_ct.ciphertext_b64 = String::from_utf8(ct_chars).unwrap();
    let bad_ct = serde_json::to_vec(&env_ct).unwrap();
    assert!(verify_encrypted_backup_bytes(&bad_ct, "Strong-Backup-Passphrase-2026!").is_err());
    assert!(verify_encrypted_backup_bytes(
        &archive_bytes[..archive_bytes.len() - 25],
        "Strong-Backup-Passphrase-2026!"
    )
    .is_err());

    // 3. SC-011: Full drop-in restore onto fresh replacement Server B!
    let srv_b = restore_encrypted_backup_to_dir(
        &dir_b,
        &archive_bytes,
        "Strong-Backup-Passphrase-2026!",
        RestoreOptions::default(),
    )
    .unwrap();
    assert_eq!(
        srv_b.server_sk.verifying_key(),
        srv_a.server_sk.verifying_key()
    );
    assert_eq!(srv_b.meta.admin.username, "admin-a");
    assert_eq!(srv_b.tls_cert_pem, srv_a.tls_cert_pem);

    // Boot Server B and verify Server A's previously enrolled client unlocks on FIRST boot!
    let store_b = Arc::new(SqliteServerStore::open(&srv_b.paths.db_path).unwrap());
    let state_b = Arc::new(ServerRuntimeState::new(
        srv_b.meta.server_id.clone(),
        srv_b.server_sk.clone(),
        srv_b.storage_key.clone(),
        Arc::clone(&store_b) as Arc<dyn ServerStore>,
        Arc::new(MemoryAuditSink::new()),
    ));
    let (addr_b, handle_b) = spawn_server("127.0.0.1:0".parse().unwrap(), state_b)
        .await
        .unwrap();

    let cfg = ClientConfig {
        client_id: cid,
        client_sk: c_sk,
        server_addr: addr_b,
        server_pk: srv_a.server_sk.verifying_key(), // ORIGINAL Server A pinned public key!
        beacons: vec![BeaconEndpointConfig {
            beacon_id: "bcn-mig-1".to_string(),
            exchange_url: b_url,
            beacon_pk: b_pk,
            extra_headers: vec![],
        }],
        beacon_threshold_m: 1,
        share_epoch: 1,
        enrolled_interface: "eth0".to_string(),
        volume_uuids: vec![vol_uuid.clone()],
        use_beacon_relay: false,
        allow_duress_execution: false,
        retry_budget: Duration::from_secs(5),
        backoff_initial: Duration::from_millis(50),
        backoff_max: Duration::from_millis(100),
        io_timeout: Duration::from_secs(3),
    };
    let hw = MockHardwareCollector {
        signals: HardwareSignals {
            dmi_product_uuid: Some("dmi-mig".to_string()),
            dmi_board_serial: None,
            luks_volume_uuids: vec![vol_uuid],
            nic_mac: Some("02:00:00:00:00:01".to_string()),
            tpm_quote: None,
        },
    };
    let lan = MockLanCollector {
        signals: LocalLanSignals {
            ipv4_cidrs: vec!["192.168.10.20/24".to_string()],
            ipv6_cidrs: vec![],
            gateway_ip: Some("192.168.10.1".to_string()),
            gateway_mac: Some("aa:bb:cc:dd:ee:01".to_string()),
            ntp_probes: vec![],
            dns_resolvers: vec![],
            lan_peers: vec![],
        },
    };
    let canary = MockCanaryCollector {
        observations: vec![],
    };
    let out = run_unlock_orchestrator(
        &cfg,
        &reqwest::Client::new(),
        &hw,
        &lan,
        &canary,
        CancellationToken::new(),
    )
    .await;
    match out {
        UnlockOutcome::Unlocked { volume_keys } => {
            assert_eq!(volume_keys[0].1.as_bytes(), expected_key.as_bytes());
        }
        other => panic!("migrated client failed to unlock against Server B: {other:?}"),
    }

    // 4. Test overwrite guard (`--force` required) + `--keep-local-admin` / `--keep-local-tls` on Server C!
    let srv_c_orig = init_appliance(
        &dir_c,
        InitApplianceRequest {
            server_id: "server-c-fresh".to_string(),
            admin_username: "admin-c-local".to_string(),
            admin_password: Zeroizing::new("ServerC-Local-Pass-2026!".to_string()),
            tls_sans: vec!["server-c.lan".to_string()],
            custom_tls_cert_pem: None,
            custom_tls_key_pem: None,
            session_security: SessionSecurityConfig::balanced(),
            audit_max_entries: 10_000,
            force: false,
        },
    )
    .unwrap();
    // Without force -> rejected
    assert!(matches!(
        restore_encrypted_backup_to_dir(
            &dir_c,
            &archive_bytes,
            "Strong-Backup-Passphrase-2026!",
            RestoreOptions::default()
        ),
        Err(BackupError::TargetAlreadyInitialized)
    ));
    // With force + keep_local_admin + keep_local_tls -> preserves Server C's admin & TLS while restoring Server A's unlock state!
    let srv_c_restored = restore_encrypted_backup_to_dir(
        &dir_c,
        &archive_bytes,
        "Strong-Backup-Passphrase-2026!",
        RestoreOptions {
            force_overwrite: true,
            keep_local_admin: true,
            keep_local_tls: true,
        },
    )
    .unwrap();
    assert_eq!(srv_c_restored.meta.admin.username, "admin-c-local");
    assert_eq!(srv_c_restored.tls_cert_pem, srv_c_orig.tls_cert_pem);
    assert_eq!(
        srv_c_restored.server_sk.verifying_key(),
        srv_a.server_sk.verifying_key()
    );

    handle_b.abort();
    b_handle.abort();
}
