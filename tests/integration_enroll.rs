mod common;

use std::{sync::Arc, time::Duration};

use common::TestRig;
use lanlock_client::askpass::build_runtime_config;
use lanlock_client::orchestrator::{run_unlock_orchestrator, UnlockOutcome};
use lanlock_core::{
    config::{NetMode, NetworkBootConfig},
    keyprotect::AutoKeyProtectionProvider,
    luks::{LuksBackend, MockLuksBackend},
    tokens::TokenScope,
};
use lanlock_enroll::{
    breakglass::verify_breakglass_package,
    initramfs::MockInitramfsAdapter,
    registration::{
        OfflineBundleRegistrationClient, OnlineTokenRegistrationClient, RegistrationClient,
    },
    workflow::{enroll_client, EnrollBeaconInput, EnrollRequest, WorkflowError},
};
use lanlock_proto::crypto::generate_ed25519_keypair;
use lanlock_server::admin::spawn_server_admin_http;
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

#[tokio::test]
async fn test_guided_online_enroll_token_single_use_and_offline_breakglass_unlock() {
    let rig = TestRig::spawn(1, 2, vec!["vol-init".to_string()], 7922, "127.0.0.1").await;
    let (admin_addr, admin_handle) = spawn_server_admin_http(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&rig.server_state),
    )
    .await
    .unwrap();
    let admin_url = format!("http://{admin_addr}");

    // Issue single-use enrollment tokens on server & both beacons
    let srv_tok = rig
        .server_state
        .token_store
        .issue(TokenScope::Enroll, Duration::from_secs(300));
    let b0_tok = rig.beacons[0].handle.is_finished();
    assert!(!b0_tok);

    // Issue fresh tokens via a new beacon set where we have access to token_store
    let b0_store_tok = {
        // TestRig beacons have internal BeaconRuntimeState; let's build dedicated admin-enabled beacons
        // using real BeaconRuntimeState so we can issue single-use tokens directly.
        let mut out = Vec::new();
        for idx in 1..=2u8 {
            let b_sk = generate_ed25519_keypair();
            let b_pk = b_sk.verifying_key();
            let b_storage = lanlock_proto::crypto::generate_secret32();
            let b_store = Arc::new(lanlock_core::store::InMemoryBeaconStore::new());
            let b_audit = Arc::new(lanlock_core::audit::MemoryAuditSink::new());
            let mut asn = lanlock_beacon::asn::TableAsnResolver::default();
            asn.add_mapping("127.0.0.0/8".parse().unwrap(), 7922);
            let b_state = Arc::new(lanlock_beacon::BeaconRuntimeState::new(
                format!("enroll-beacon-{idx}"),
                b_sk,
                b_storage,
                b_store,
                b_audit,
                Arc::new(asn),
            ));
            let tok = b_state
                .token_store
                .issue(TokenScope::Enroll, Duration::from_secs(300));
            let (addr, h) = lanlock_beacon::spawn_beacon_http(
                "127.0.0.1:0".parse().unwrap(),
                Arc::clone(&b_state),
            )
            .await
            .unwrap();
            out.push((
                format!("enroll-beacon-{idx}"),
                format!("http://{addr}/v1/beacon/exchange"),
                format!("http://{addr}"),
                hex::encode(b_pk.to_bytes()),
                tok,
                b_state,
                h,
            ));
        }
        out
    };

    let tmp = tempdir().unwrap();
    let luks = MockLuksBackend::new();
    luks.add_mock_volume(
        "/dev/nvme0n1p3",
        "1111aaaa-2222-3333-4444-555555555555",
        2,
        32,
        0,
        b"my-admin-passphrase",
    );
    luks.add_mock_volume(
        "/dev/nvme0n1p4",
        "2222bbbb-2222-3333-4444-555555555555",
        2,
        32,
        0,
        b"my-admin-passphrase",
    );

    let initramfs = MockInitramfsAdapter::new(tmp.path());
    let key_protect = AutoKeyProtectionProvider {
        force_file_fallback: true,
    };
    let http = reqwest::Client::new();
    let reg = RegistrationClient::Online(OnlineTokenRegistrationClient::new(http.clone()));

    let bg_out = tmp.path().join("breakglass.tar.gz");
    let req = EnrollRequest {
        display_name: "rhel9-prod-01".to_string(),
        devices: vec!["/dev/nvme0n1p3".to_string(), "/dev/nvme0n1p4".to_string()],
        existing_admin_passphrase: Zeroizing::new(b"my-admin-passphrase".to_vec()),
        server_addr: rig.server_addr,
        server_pk_hex: hex::encode(rig.server_pk.to_bytes()),
        server_admin_url: Some(admin_url.clone()),
        server_enroll_token: Some(srv_tok.clone()),
        policy_id: Some(rig.policy.policy_id),
        beacons: b0_store_tok
            .iter()
            .map(|(id, ex, adm, pk, tok, _, _)| EnrollBeaconInput {
                beacon_id: id.clone(),
                exchange_url: ex.clone(),
                admin_url: Some(adm.clone()),
                beacon_pk_hex: pk.clone(),
                enroll_token: Some(tok.clone()),
                allowed_asns: vec![7922],
            })
            .collect(),
        beacon_threshold_m: 1,
        canaries: vec![],
        network: NetworkBootConfig {
            interface: "enp1s0".to_string(),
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
        breakglass_out: bg_out.clone(),
        breakglass_encrypt_passphrase: None,
        breakglass_pubkey: None,
        breakglass_escrow: None,
        confirm_escrow: false,
        identity_key_dir: tmp.path().join("etc/lanlock"),
    };

    let outcome = enroll_client(
        &req,
        &luks,
        &key_protect,
        &initramfs,
        &reg,
        &rig.hw,
        &rig.lan,
        |fp| fp.len() == 6,
    )
    .await
    .unwrap();

    // 1. Original admin passphrase slot 0 preserved + dedicated auto-unlock & break-glass slots added!
    assert_eq!(luks.active_slots("/dev/nvme0n1p3"), vec![0, 1, 2]);
    assert_eq!(luks.active_slots("/dev/nvme0n1p4"), vec![0, 1, 2]);
    assert_eq!(
        luks.verify_key("/dev/nvme0n1p3", b"my-admin-passphrase")
            .unwrap(),
        Some(0)
    );

    // 2. Non-TPM warning emitted cleanly (FR-020)
    assert!(!outcome.warnings.is_empty());

    // 3. Single-use server token cannot be reused (must return 401)!
    let reuse_body = serde_json::to_vec(&serde_json::json!({
        "client_id": uuid::Uuid::new_v4(),
        "display_name": "attacker",
        "client_ed25519_pk_hex": hex::encode([0u8; 32]),
        "expected_hardware": {},
        "share_epoch": 1,
        "local_share_hex": hex::encode([0u8; 32]),
        "beacons": []
    }))
    .unwrap();
    let reuse_resp = http
        .post(format!("{admin_url}/v1/admin/enroll"))
        .header("authorization", format!("Bearer {}", *srv_tok))
        .header("content-type", "application/json")
        .body(reuse_body)
        .send()
        .await
        .unwrap();
    assert_eq!(reuse_resp.status().as_u16(), 401);

    // 4. Offline break-glass recovery package unlocks BOTH volumes with zero network access (SC-006)!
    let verified = verify_breakglass_package(&bg_out, None, &luks).unwrap();
    assert_eq!(verified.volumes.len(), 2);

    // 5. Newly enrolled client immediately completes live split-secret unlock against server + beacons!
    let runtime_cfg = build_runtime_config(&outcome.bundle, &key_protect).unwrap();
    let unlock = run_unlock_orchestrator(
        &runtime_cfg,
        &http,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;
    match unlock {
        UnlockOutcome::Unlocked { volume_keys } => {
            assert_eq!(volume_keys.len(), 2);
            for (idx, (_, key)) in volume_keys.iter().enumerate() {
                let dev = &req.devices[idx];
                assert_eq!(
                    luks.verify_key(dev, hex::encode(key.as_bytes()).as_bytes())
                        .unwrap(),
                    Some(1)
                );
            }
        }
        other => panic!("expected freshly enrolled client to unlock live, got {other:?}"),
    }

    admin_handle.abort();
    for (_, _, _, _, _, _, h) in b0_store_tok {
        h.abort();
    }
}

#[tokio::test]
async fn test_unconfirmed_breakglass_full_keyslots_dracut_rollback_and_offline_bundle() {
    let rig = TestRig::spawn(1, 1, vec!["vol-rb".to_string()], 7922, "127.0.0.1").await;
    let tmp = tempdir().unwrap();
    let luks = MockLuksBackend::new();
    luks.add_mock_volume(
        "/dev/sda2",
        "9999aaaa-2222-3333-4444-555555555555",
        1,
        8,
        0,
        b"orig-admin-pass",
    );
    let initramfs = MockInitramfsAdapter::new(tmp.path());
    let key_protect = AutoKeyProtectionProvider {
        force_file_fallback: true,
    };

    let offline_dir = tmp.path().join("offline-reg");
    let reg = RegistrationClient::Offline(Box::new(OfflineBundleRegistrationClient::new(
        offline_dir.clone(),
        generate_ed25519_keypair(),
    )));

    let make_req = |use_existing_bg: bool, confirm_escrow: bool, bg_file: &str| EnrollRequest {
        display_name: "rhel9-rb".to_string(),
        devices: vec!["/dev/sda2".to_string()],
        existing_admin_passphrase: Zeroizing::new(b"orig-admin-pass".to_vec()),
        server_addr: rig.server_addr,
        server_pk_hex: hex::encode(rig.server_pk.to_bytes()),
        server_admin_url: None,
        server_enroll_token: None,
        policy_id: None,
        beacons: vec![EnrollBeaconInput {
            beacon_id: "b-esp".to_string(),
            exchange_url: rig.beacons[0].exchange_url.clone(),
            admin_url: None,
            beacon_pk_hex: hex::encode(rig.beacons[0].beacon_pk.to_bytes()),
            enroll_token: None,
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
        use_existing_passphrase_for_breakglass: use_existing_bg,
        breakglass_out: tmp.path().join(bg_file),
        breakglass_encrypt_passphrase: None,
        breakglass_pubkey: None,
        breakglass_escrow: None,
        confirm_escrow,
        identity_key_dir: tmp.path().join("etc/lanlock"),
    };

    // 1. Operator declines break-glass confirmation -> refused & all newly added slots rolled back!
    let err_unconfirmed = enroll_client(
        &make_req(false, false, "bg-abort.tar.gz"),
        &luks,
        &key_protect,
        &initramfs,
        &reg,
        &rig.hw,
        &rig.lan,
        |_| false,
    )
    .await;
    assert!(matches!(
        err_unconfirmed,
        Err(WorkflowError::BreakGlassNotConfirmed)
    ));
    assert_eq!(luks.active_slots("/dev/sda2"), vec![0]);

    // 2. Simulated dracut rebuild failure -> rolls back staged files AND newly added LUKS slots!
    initramfs.set_fail_rebuild(true);
    let err_dracut = enroll_client(
        &make_req(false, true, "bg-dracut-fail.tar.gz"),
        &luks,
        &key_protect,
        &initramfs,
        &reg,
        &rig.hw,
        &rig.lan,
        |_| true,
    )
    .await;
    assert!(matches!(err_dracut, Err(WorkflowError::Initramfs(_))));
    assert_eq!(luks.active_slots("/dev/sda2"), vec![0]);
    assert!(!initramfs.config_path.exists());
    assert!(!initramfs.dracut_conf_path.exists());
    assert_eq!(
        luks.verify_key("/dev/sda2", b"orig-admin-pass").unwrap(),
        Some(0)
    );
    initramfs.set_fail_rebuild(false);

    // 3. Full-keyslot pre-flight check: leave only 1 free slot -> default (needs 2) rejected!
    luks.fill_slots_leaving("/dev/sda2", 1);
    let err_slots = enroll_client(
        &make_req(false, true, "bg-full.tar.gz"),
        &luks,
        &key_protect,
        &initramfs,
        &reg,
        &rig.hw,
        &rig.lan,
        |_| true,
    )
    .await;
    assert!(matches!(
        err_slots,
        Err(WorkflowError::InsufficientKeyslots {
            needed: 2,
            available: 1,
            ..
        })
    ));

    // 4. With --use-existing-passphrase (needs 1 slot) + --offline-bundle -> succeeds & segregates shares!
    let ok = enroll_client(
        &make_req(true, true, "bg-tight.tar.gz"),
        &luks,
        &key_protect,
        &initramfs,
        &reg,
        &rig.hw,
        &rig.lan,
        |_| true,
    )
    .await
    .unwrap();
    assert!(ok.bundle.volumes[0].breakglass_keyslot.is_none());

    let srv_reg_txt =
        std::fs::read_to_string(offline_dir.join("server-registration.json")).unwrap();
    let bcn_reg_txt =
        std::fs::read_to_string(offline_dir.join("beacon-b-esp-registration.json")).unwrap();
    assert!(srv_reg_txt.contains("local_share_hex"));
    assert!(!srv_reg_txt.contains("remote_share_hex"));
    assert!(bcn_reg_txt.contains("remote_share_hex"));
    assert!(!bcn_reg_txt.contains("local_share_hex"));
}
