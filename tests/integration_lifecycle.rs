mod common;

use std::{os::unix::net::UnixDatagram, sync::Arc, time::Duration};

use common::TestRig;
use lanlock_beacon::{asn::TableAsnResolver, spawn_beacon_http, BeaconRuntimeState};
use lanlock_client::askpass::{run_askpass_agent, AskpassOutcome};
use lanlock_core::{
    audit::MemoryAuditSink,
    config::{NetMode, NetworkBootConfig},
    keyprotect::{AutoKeyProtectionProvider, KeyProtectionProvider},
    luks::{LuksBackend, MockLuksBackend},
    model::{
        ClientStatus, DuressAction, DuressPolicyConfig, RuleMode, SignalCategory, SignalKey,
        SignalRule,
    },
    store::{BeaconStore, InMemoryBeaconStore, ServerStore},
    tokens::TokenScope,
};
use lanlock_enroll::{
    breakglass::verify_breakglass_package,
    initramfs::MockInitramfsAdapter,
    registration::{OnlineTokenRegistrationClient, RegistrationClient},
    workflow::{
        enroll_client, export_breakglass, rotate_client, unenroll_client, verify_client,
        EnrollBeaconInput, EnrollRequest, RotateRequest, UnenrollRequest, WorkflowError,
    },
};
use lanlock_proto::crypto::{generate_ed25519_keypair, generate_secret32};
use lanlock_server::admin::spawn_server_admin_http;
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

#[tokio::test]
async fn test_day2_verify_rotate_breakglass_export_and_unenroll_last_slot_guard() {
    let rig = TestRig::spawn(1, 1, vec!["vol-init".to_string()], 7922, "127.0.0.1").await;
    let (admin_addr, admin_handle) = spawn_server_admin_http(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&rig.server_state),
    )
    .await
    .unwrap();
    let admin_url = format!("http://{admin_addr}");

    // Dedicated beacon with direct access to token_store
    let b_sk = generate_ed25519_keypair();
    let b_pk = b_sk.verifying_key();
    let b_store = Arc::new(InMemoryBeaconStore::new());
    let b_audit = Arc::new(MemoryAuditSink::new());
    let mut asn = TableAsnResolver::default();
    asn.add_mapping("127.0.0.0/8".parse().unwrap(), 7922);
    let b_state = Arc::new(BeaconRuntimeState::new(
        "life-beacon-1".to_string(),
        b_sk,
        generate_secret32(),
        Arc::clone(&b_store) as Arc<dyn BeaconStore>,
        b_audit,
        Arc::new(asn),
    ));
    let (b_addr, b_handle) =
        spawn_beacon_http("127.0.0.1:0".parse().unwrap(), Arc::clone(&b_state))
            .await
            .unwrap();

    let tmp = tempdir().unwrap();
    let luks = MockLuksBackend::new();
    luks.add_mock_volume(
        "/dev/vda2",
        "dddd1111-2222-3333-4444-555555555555",
        2,
        32,
        0,
        b"admin-secret",
    );
    let initramfs = MockInitramfsAdapter::new(tmp.path());
    let key_protect = AutoKeyProtectionProvider {
        force_file_fallback: true,
    };
    let http = reqwest::Client::new();
    let reg = RegistrationClient::Online(OnlineTokenRegistrationClient::new(http.clone()));

    let srv_enroll_tok = rig
        .server_state
        .token_store
        .issue(TokenScope::Enroll, Duration::from_secs(300));
    let bcn_enroll_tok = b_state
        .token_store
        .issue(TokenScope::Enroll, Duration::from_secs(300));

    let enroll_req = EnrollRequest {
        display_name: "rhel9-life".to_string(),
        devices: vec!["/dev/vda2".to_string()],
        existing_admin_passphrase: Zeroizing::new(b"admin-secret".to_vec()),
        server_addr: rig.server_addr,
        server_pk_hex: hex::encode(rig.server_pk.to_bytes()),
        server_admin_url: Some(admin_url.clone()),
        server_enroll_token: Some(srv_enroll_tok),
        policy_id: Some(rig.policy.policy_id),
        beacons: vec![EnrollBeaconInput {
            beacon_id: "life-beacon-1".to_string(),
            exchange_url: format!("http://{b_addr}/v1/beacon/exchange"),
            admin_url: Some(format!("http://{b_addr}")),
            beacon_pk_hex: hex::encode(b_pk.to_bytes()),
            enroll_token: Some(bcn_enroll_tok),
            allowed_asns: vec![7922],
        }],
        beacon_threshold_m: 1,
        canaries: vec![],
        network: NetworkBootConfig {
            interface: "eth0".to_string(),
            mac_address: "02:00:00:00:00:01".to_string(),
            mode: NetMode::Dhcp,
            static_ip_cidr: None,
            static_gateway: None,
            static_dns: vec![],
            ntp_servers: vec![],
        },
        use_beacon_relay: false,
        allow_duress_execution: false,
        retry_budget_secs: 180,
        use_existing_passphrase_for_breakglass: false,
        breakglass_out: tmp.path().join("bg1.tar.gz"),
        breakglass_encrypt_passphrase: None,
        breakglass_pubkey: None,
        breakglass_escrow: None,
        confirm_escrow: true,
        identity_key_dir: tmp.path().join("etc/lanlock"),
    };

    let mut bundle = enroll_client(
        &enroll_req,
        &luks,
        &key_protect,
        &initramfs,
        &reg,
        &rig.hw,
        &rig.lan,
        |_| true,
    )
    .await
    .unwrap()
    .bundle;

    // 1. `verify` dry-run succeeds without mutating LUKS keyslots
    let slots_before = luks.active_slots("/dev/vda2");
    let v_rep = verify_client(&bundle, &http, &key_protect, &rig.hw, &rig.lan, &rig.canary)
        .await
        .unwrap();
    assert!(v_rep.unlock_succeeded);
    assert_eq!(v_rep.volumes_derived, 1);
    assert_eq!(luks.active_slots("/dev/vda2"), slots_before);

    // 2. `rotate` add-verify-remove transitions epoch 1 -> 2, moves auto slot, preserves slot 0 & bg slot
    let old_auto_slot = bundle.volumes[0].auto_unlock_keyslot;
    let srv_rot_tok = rig.server_state.token_store.issue(
        TokenScope::Rotate(bundle.client_id),
        Duration::from_secs(300),
    );
    let bcn_rot_tok = b_state.token_store.issue(
        TokenScope::Rotate(bundle.client_id),
        Duration::from_secs(300),
    );
    let new_epoch = rotate_client(
        &mut bundle,
        &RotateRequest {
            existing_admin_passphrase: Zeroizing::new(b"admin-secret".to_vec()),
            server_rotate_token: Some(srv_rot_tok),
            beacon_rotate_tokens: vec![("life-beacon-1".to_string(), bcn_rot_tok)],
        },
        &luks,
        &initramfs,
        &reg,
    )
    .await
    .unwrap();
    assert_eq!(new_epoch, 2);
    assert_ne!(bundle.volumes[0].auto_unlock_keyslot, old_auto_slot);
    assert!(!luks.active_slots("/dev/vda2").contains(&old_auto_slot));
    assert!(luks
        .verify_key("/dev/vda2", b"admin-secret")
        .unwrap()
        .is_some());

    // Epoch 2 live dry-run verify succeeds!
    let v_rep2 = verify_client(&bundle, &http, &key_protect, &rig.hw, &rig.lan, &rig.canary)
        .await
        .unwrap();
    assert!(v_rep2.unlock_succeeded);
    assert_eq!(v_rep2.share_epoch, 2);

    // 3. `breakglass-export` regenerates a fresh verified offline recovery package
    let bg2_path = tmp.path().join("bg2.tar.gz");
    export_breakglass(
        &mut bundle,
        "rhel9-life",
        b"admin-secret",
        false,
        None,
        &bg2_path,
        &luks,
    )
    .unwrap();
    verify_breakglass_package(&bg2_path, None, &luks).unwrap();

    // 4. `unenroll` last-slot safety guard (FR-019): if ONLY auto-unlock slot remains, MUST refuse!
    let mut only_auto_luks = MockLuksBackend::new();
    let auto_slot = bundle.volumes[0].auto_unlock_keyslot;
    only_auto_luks.add_mock_volume(
        "/dev/vda2",
        "dddd1111-2222-3333-4444-555555555555",
        2,
        32,
        auto_slot,
        b"only-auto-key",
    );
    let err_guard = unenroll_client(
        &bundle,
        &UnenrollRequest {
            existing_admin_passphrase: Zeroizing::new(b"only-auto-key".to_vec()),
            server_revoke_token: None,
            beacon_revoke_tokens: vec![],
        },
        &only_auto_luks,
        &initramfs,
        &reg,
    )
    .await;
    assert!(matches!(err_guard, Err(WorkflowError::LastKeyslotGuard(_))));
    assert_eq!(only_auto_luks.active_slots("/dev/vda2"), vec![auto_slot]);
    let _ = &mut only_auto_luks;

    // 5. Normal `unenroll` removes auto-unlock slot, cleans dracut config, and revokes peers!
    let srv_rev_tok = rig.server_state.token_store.issue(
        TokenScope::Revoke(bundle.client_id),
        Duration::from_secs(300),
    );
    let bcn_rev_tok = b_state.token_store.issue(
        TokenScope::Revoke(bundle.client_id),
        Duration::from_secs(300),
    );
    unenroll_client(
        &bundle,
        &UnenrollRequest {
            existing_admin_passphrase: Zeroizing::new(b"admin-secret".to_vec()),
            server_revoke_token: Some(srv_rev_tok),
            beacon_revoke_tokens: vec![("life-beacon-1".to_string(), bcn_rev_tok)],
        },
        &luks,
        &initramfs,
        &reg,
    )
    .await
    .unwrap();

    assert!(!luks.active_slots("/dev/vda2").contains(&auto_slot));
    assert_eq!(
        luks.verify_key("/dev/vda2", b"admin-secret").unwrap(),
        Some(0)
    );
    assert!(!initramfs.config_path.exists());
    assert!(!initramfs.dracut_conf_path.exists());
    assert_eq!(
        rig.server_store
            .get_client(&bundle.client_id)
            .unwrap()
            .unwrap()
            .status,
        ClientStatus::Revoked
    );

    admin_handle.abort();
    b_handle.abort();
}

#[tokio::test]
async fn test_early_boot_opt_in_duress_safety_and_execution() {
    let mut rig = TestRig::spawn(
        1,
        1,
        vec!["eeee1111-2222-3333-4444-555555555555".to_string()],
        7922,
        "127.0.0.1",
    )
    .await;

    // Configure confirmed hostile gateway MAC rule on server
    let mut policy = rig.policy.clone();
    policy.signal_rules.push(SignalRule {
        category: SignalCategory::LocalLan,
        signal_key: SignalKey::GatewayMac,
        mode: RuleMode::HostileIndicator,
        allowed_values: vec![],
        hostile_values: vec!["66:66:66:66:66:66".to_string()],
    });
    policy.duress_config = DuressPolicyConfig {
        enabled: true,
        action: DuressAction::RevokeAutoSlot,
        trigger_on_hostile_indicator: true,
        trigger_on_admin_panic: true,
        trigger_on_deadman_escalation: false,
        ..DuressPolicyConfig::default()
    };
    rig.server_store.upsert_policy(policy.clone()).unwrap();

    let mut c_rec = rig
        .server_store
        .get_client(&rig.client_id)
        .unwrap()
        .unwrap();
    c_rec.status = ClientStatus::DuressArmed;
    rig.server_store.upsert_client(c_rec).unwrap();

    let tmp = tempdir().unwrap();
    let ask_dir = tmp.path().join("ask");
    std::fs::create_dir_all(&ask_dir).unwrap();
    let sock_path = ask_dir.join("sck.0");
    let _sock = UnixDatagram::bind(&sock_path).unwrap();
    std::fs::write(
        ask_dir.join("ask.0"),
        format!(
            "[Ask]\nId=cryptsetup:/dev/disk/by-uuid/{}\nSocket={}\n",
            rig.expected_keys[0].0,
            sock_path.display()
        ),
    )
    .unwrap();

    let luks = MockLuksBackend::new();
    luks.add_mock_volume(
        "/dev/mock0",
        &rig.expected_keys[0].0,
        2,
        32,
        0,
        b"admin-rec",
    );
    let auto_slot = luks
        .add_keyslot("/dev/mock0", b"admin-rec", b"auto-key")
        .unwrap();
    let bg_slot = luks
        .add_keyslot("/dev/mock0", b"admin-rec", b"bg-key")
        .unwrap();

    let key_provider = AutoKeyProtectionProvider {
        force_file_fallback: true,
    };
    let (mode, key_path, _) = lanlock_core::keyprotect::FileKeyProvider
        .seal_identity_key(
            &lanlock_proto::crypto::Secret32::new(rig.client_sk.to_bytes()),
            &tmp.path().join("keys"),
        )
        .unwrap();

    let mut bundle = lanlock_core::config::ClientConfigBundle {
        schema_version: 1,
        client_id: rig.client_id,
        identity_key_mode: mode,
        identity_key_path: key_path,
        server_addr: rig.server_addr,
        server_pk_hex: hex::encode(rig.server_pk.to_bytes()),
        server_admin_url: None,
        beacons: vec![lanlock_core::config::ClientBeaconConfig {
            beacon_id: rig.beacons[0].beacon_id.clone(),
            exchange_url: rig.beacons[0].exchange_url.clone(),
            admin_url: None,
            beacon_pk_hex: hex::encode(rig.beacons[0].beacon_pk.to_bytes()),
        }],
        beacon_threshold_m: 1,
        canaries: vec![],
        share_epoch: 1,
        network: NetworkBootConfig {
            interface: "eth0".to_string(),
            mac_address: "02:00:00:00:00:01".to_string(),
            mode: NetMode::Dhcp,
            static_ip_cidr: None,
            static_gateway: None,
            static_dns: vec![],
            ntp_servers: vec![],
        },
        volumes: vec![lanlock_core::config::LuksKeyslotBinding {
            volume_uuid: rig.expected_keys[0].0.clone(),
            device_path: "/dev/mock0".to_string(),
            luks_version: 2,
            cipher: "aes-xts-plain64".to_string(),
            auto_unlock_keyslot: auto_slot,
            breakglass_keyslot: Some(bg_slot),
            preserved_admin_keyslot: 0,
            share_epoch: 1,
        }],
        use_beacon_relay: false,
        allow_duress_execution: false, // DEFAULT OFF
        duress_mode: lanlock_core::model::DuressMode::FailClosedOnly,
        post_duress_action: None,
        retry_budget_secs: 10,
        backoff_initial_ms: 50,
        backoff_max_ms: 100,
    };

    let http = reqwest::Client::new();

    // 1. Default allow_duress_execution = false -> hostile indicator causes ZERO destructive ops!
    rig.lan.signals.gateway_mac = Some("66:66:66:66:66:66".to_string());
    let out_off = run_askpass_agent(
        &bundle,
        &ask_dir,
        &http,
        &key_provider,
        &luks,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
        Duration::from_millis(50),
    )
    .await;
    assert!(matches!(out_off, AskpassOutcome::FallbackConsole { .. }));
    assert_eq!(luks.active_slots("/dev/mock0"), vec![0, auto_slot, bg_slot]);

    // 2. Opt-in allow_duress_execution = true + missing signal -> ZERO destructive ops!
    bundle.allow_duress_execution = true;
    rig.lan.signals.gateway_mac = None;
    let cancel_missing = CancellationToken::new();
    let c_bg = cancel_missing.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        c_bg.cancel();
    });
    let out_missing = run_askpass_agent(
        &bundle,
        &ask_dir,
        &http,
        &key_provider,
        &luks,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        cancel_missing,
        Duration::from_millis(50),
    )
    .await;
    assert!(matches!(
        out_missing,
        AskpassOutcome::FallbackConsole { .. }
    ));
    assert_eq!(luks.active_slots("/dev/mock0"), vec![0, auto_slot, bg_slot]);

    // 3. Opt-in RevokeAutoSlot -> kills ONLY auto_unlock_keyslot, preserving slot 0 and bg_slot!
    // (Re-arm client on server since Step 1's hostile-indicator DURESS revoked server status per FR-022)
    let mut c_step3 = rig
        .server_store
        .get_client(&rig.client_id)
        .unwrap()
        .unwrap();
    c_step3.status = ClientStatus::DuressArmed;
    rig.server_store.upsert_client(c_step3).unwrap();
    rig.lan.signals.gateway_mac = Some("66:66:66:66:66:66".to_string());
    let out_revoke = run_askpass_agent(
        &bundle,
        &ask_dir,
        &http,
        &key_provider,
        &luks,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
        Duration::from_millis(50),
    )
    .await;
    assert!(matches!(
        out_revoke,
        AskpassOutcome::DuressExecuted {
            action: DuressAction::RevokeAutoSlot,
            ..
        }
    ));
    assert_eq!(luks.active_slots("/dev/mock0"), vec![0, bg_slot]);

    // 4. Opt-in WipeAllKeyslots -> erases all LUKS keyslots on verified active-nonce panic token!
    policy.duress_config.mode = lanlock_core::model::DuressMode::WipeAllSlots;
    policy.duress_config.action = DuressAction::WipeAllKeyslots;
    rig.server_store.upsert_policy(policy).unwrap();
    let mut c_rearm = rig
        .server_store
        .get_client(&rig.client_id)
        .unwrap()
        .unwrap();
    c_rearm.status = ClientStatus::DuressArmed;
    c_rearm.duress_panic_armed = true;
    rig.server_store.upsert_client(c_rearm).unwrap();
    bundle.duress_mode = lanlock_core::model::DuressMode::WipeAllSlots;
    let out_wipe = run_askpass_agent(
        &bundle,
        &ask_dir,
        &http,
        &key_provider,
        &luks,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
        Duration::from_millis(50),
    )
    .await;
    assert!(matches!(
        out_wipe,
        AskpassOutcome::DuressExecuted {
            action: DuressAction::WipeAllKeyslots,
            ..
        }
    ));
    assert!(luks.active_slots("/dev/mock0").is_empty());
}
