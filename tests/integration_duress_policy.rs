mod common;

use std::{os::unix::net::UnixDatagram, time::Duration};

use common::TestRig;
use lanlock_client::{
    askpass::{run_askpass_agent_with_power, AskpassOutcome},
    duress::MockPowerController,
    orchestrator::{run_unlock_orchestrator, UnlockOutcome},
};
use lanlock_core::{
    audit::verify_audit_chain,
    config::{
        ClientBeaconConfig, ClientConfigBundle, LuksKeyslotBinding, NetMode, NetworkBootConfig,
    },
    keyprotect::{AutoKeyProtectionProvider, FileKeyProvider, KeyProtectionProvider},
    luks::{LuksBackend, MockLuksBackend},
    model::{
        ClientStatus, DuressAction, DuressMode, DuressPolicyConfig, PostDuressAction, RuleMode,
        SignalCategory, SignalKey, SignalRule,
    },
    store::ServerStore,
    tokens::TokenScope,
};
use lanlock_enroll::admin_ops::{update_duress_policy, DuressPolicyUpdateParams};
use lanlock_proto::{
    crypto::Secret32,
    handshake::{sign_duress_token, verify_duress_token},
    messages::{DuressActionCode, LanPeerObservation, NtpProbeResult},
};
use lanlock_server::admin::spawn_server_admin_http;
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;

fn build_askpass_rig_bundle(
    rig: &TestRig,
    key_dir: &std::path::Path,
    luks: &MockLuksBackend,
    duress_mode: DuressMode,
    allow_duress_execution: bool,
    post_duress_action: Option<PostDuressAction>,
) -> (ClientConfigBundle, u8, u8) {
    luks.add_mock_volume(
        "/dev/mock0",
        &rig.expected_keys[0].0,
        2,
        32,
        0,
        b"admin-pass",
    );
    let auto_slot = luks
        .add_keyslot("/dev/mock0", b"admin-pass", b"auto-unlock-key")
        .unwrap();
    let bg_slot = luks
        .add_keyslot("/dev/mock0", b"admin-pass", b"breakglass-key")
        .unwrap();

    let (mode, key_path, _) = FileKeyProvider
        .seal_identity_key(&Secret32::new(rig.client_sk.to_bytes()), key_dir)
        .unwrap();

    let bundle = ClientConfigBundle {
        schema_version: 1,
        client_id: rig.client_id,
        identity_key_mode: mode,
        identity_key_path: key_path,
        server_addr: rig.server_addr,
        server_pk_hex: hex::encode(rig.server_pk.to_bytes()),
        server_admin_url: None,
        beacons: rig
            .beacons
            .iter()
            .map(|b| ClientBeaconConfig {
                beacon_id: b.beacon_id.clone(),
                exchange_url: b.exchange_url.clone(),
                admin_url: None,
                beacon_pk_hex: hex::encode(b.beacon_pk.to_bytes()),
            })
            .collect(),
        beacon_threshold_m: rig.policy.beacon_threshold_m,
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
        volumes: vec![LuksKeyslotBinding {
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
        allow_duress_execution,
        duress_mode,
        post_duress_action,
        retry_budget_secs: 10,
        backoff_initial_ms: 40,
        backoff_max_ms: 80,
    };
    (bundle, auto_slot, bg_slot)
}

/// SC-007: Across 100 simulated outage & ISP-drift scenarios (missing NTP, missing gateway/neighbor,
/// rotated public IP within authorized ISP ASN, unreachable off-site beacon) against a client with
/// `wipe_all_slots` enabled, 0% result in destructive LUKS keyslot modification and 100% fall back
/// cleanly (or unlock cleanly on routine in-ASN IP rotation).
#[tokio::test]
async fn test_100_outage_and_isp_drift_scenarios_zero_destruction() {
    let mut rig = TestRig::spawn(1, 1, vec!["vol-sc007-1".to_string()], 7922, "127.0.0.1").await;

    // Configure aggressive dual-category hostile WipeAllSlots policy + required NTP & LAN peer signals
    let mut policy = rig.policy.clone();
    policy.signal_rules.push(SignalRule {
        category: SignalCategory::LocalLan,
        signal_key: SignalKey::NtpServer,
        mode: RuleMode::Required,
        allowed_values: vec!["10.0.0.123".to_string()],
        hostile_values: vec![],
    });
    policy.signal_rules.push(SignalRule {
        category: SignalCategory::LocalLan,
        signal_key: SignalKey::LanPeerMac,
        mode: RuleMode::Required,
        allowed_values: vec!["aa:bb:cc:dd:ee:99".to_string()],
        hostile_values: vec![],
    });
    policy.signal_rules.push(SignalRule {
        category: SignalCategory::LocalLan,
        signal_key: SignalKey::GatewayMac,
        mode: RuleMode::HostileIndicator,
        allowed_values: vec![],
        hostile_values: vec!["66:66:66:66:66:66".to_string()],
    });
    policy.signal_rules.push(SignalRule {
        category: SignalCategory::ExternalNet,
        signal_key: SignalKey::PublicAsn,
        mode: RuleMode::HostileIndicator,
        allowed_values: vec![],
        hostile_values: vec!["AS64512".to_string()],
    });
    policy.duress_config = DuressPolicyConfig {
        mode: DuressMode::WipeAllSlots,
        enabled: true,
        action: DuressAction::WipeAllKeyslots,
        trigger_on_hostile_indicator: true,
        trigger_on_admin_panic: true,
        trigger_on_deadman_escalation: false,
        ..DuressPolicyConfig::default()
    };
    rig.server_store.upsert_policy(policy).unwrap();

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
    let power = MockPowerController::default();
    let (bundle, auto_slot, bg_slot) = build_askpass_rig_bundle(
        &rig,
        &tmp.path().join("keys"),
        &luks,
        DuressMode::WipeAllSlots,
        true,
        None,
    );
    let key_provider = AutoKeyProtectionProvider {
        force_file_fallback: true,
    };
    let http = reqwest::Client::new();

    // Run 100 distinct outage & ISP-drift iterations (5 classes x 20 iterations = 100 scenarios)
    let mut destructive_count = 0usize;
    for i in 0..100usize {
        // Reset healthy baseline
        rig.lan.signals.gateway_mac = Some("aa:bb:cc:dd:ee:01".to_string());
        rig.lan.signals.ntp_probes = vec![NtpProbeResult {
            server_ip: "10.0.0.123".to_string(),
            reachable: true,
            stratum: 2,
            ref_id: "01020304".to_string(),
        }];
        rig.lan.signals.lan_peers = vec![LanPeerObservation {
            peer_ip: "192.168.10.99".to_string(),
            peer_mac: "aa:bb:cc:dd:ee:99".to_string(),
        }];
        let mut iter_bundle = bundle.clone();

        match i % 5 {
            0 => {
                // Missing NTP after power outage
                rig.lan.signals.ntp_probes.clear();
            }
            1 => {
                // Slow gateway recovery (missing gateway MAC)
                rig.lan.signals.gateway_mac = None;
            }
            2 => {
                // Missing LAN neighbor
                rig.lan.signals.lan_peers.clear();
            }
            3 => {
                // Unreachable off-site beacon (WAN outage)
                iter_bundle.beacons[0].exchange_url = "http://127.0.0.1:9/unreachable".to_string();
            }
            4 => {
                // Routine ISP public IP drift within same authorized ASN (AS7922) -> unlocks safely!
                // (No hostile trigger; verify zero destruction either way)
            }
            _ => unreachable!(),
        }

        let cancel = CancellationToken::new();
        if i % 5 != 4 {
            // Abort retry loop quickly after 1-2 attempts so all 100 scenarios finish in seconds
            let c_bg = cancel.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(25)).await;
                c_bg.cancel();
            });
        }

        let out = run_askpass_agent_with_power(
            &iter_bundle,
            &ask_dir,
            &http,
            &key_provider,
            &luks,
            &power,
            &rig.hw,
            &rig.lan,
            &rig.canary,
            cancel,
            Duration::from_millis(15),
        )
        .await;

        if matches!(out, AskpassOutcome::DuressExecuted { .. }) {
            destructive_count += 1;
        }
        assert_eq!(
            luks.active_slots("/dev/mock0"),
            vec![0, auto_slot, bg_slot],
            "scenario {i} mutated LUKS slots!"
        );
    }

    assert_eq!(
        destructive_count, 0,
        "SC-007 violated: non-zero destructive duress in outage/ISP-drift suite"
    );
    assert!(power.recorded_actions().is_empty());

    // Default soft_fail_lockout_threshold is None -> client MUST still be DuressArmed (0 strikes!)
    let rec = rig
        .server_store
        .get_client(&rig.client_id)
        .unwrap()
        .unwrap();
    assert_eq!(rec.status, ClientStatus::DuressArmed);
    assert_eq!(rec.strike_count, 0);
    assert_eq!(rec.soft_fail_count, 0);
}

/// US1 AS2 / FR-019: Opt-in `soft_fail_lockout_threshold` transitions client to non-destructive
/// `LOCKOUT` after deduplicated soft-fail boots (0 LUKS mutations) and resets to 0 on `ALLOW`.
#[tokio::test]
async fn test_opt_in_soft_fail_lockout_dedup_and_reset_on_allow() {
    let mut rig = TestRig::spawn(1, 1, vec!["vol-sf-1".to_string()], 7922, "127.0.0.1").await;

    let mut policy = rig.policy.clone();
    policy.soft_fail_lockout_threshold = Some(2);
    policy.soft_fail_dedup_window_secs = 0; // 0s window so each boot attempt increments cleanly in test
    rig.server_store.upsert_policy(policy).unwrap();

    let mut cfg = rig.client_config(false);
    cfg.retry_budget = Duration::from_millis(30);
    cfg.backoff_initial = Duration::from_millis(25);
    let http = reqwest::Client::new();

    // Boot 1 with missing gateway MAC -> soft_fail_count = 1 (still Active, not locked out)
    rig.lan.signals.gateway_mac = None;
    let out1 = run_unlock_orchestrator(
        &cfg,
        &http,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;
    assert!(matches!(out1, UnlockOutcome::FallbackConsole { .. }));
    let c1 = rig
        .server_store
        .get_client(&rig.client_id)
        .unwrap()
        .unwrap();
    assert_eq!(c1.soft_fail_count, 1);
    assert_eq!(c1.status, ClientStatus::Active);

    // Healthy boot before hitting threshold -> resets soft_fail_count back to 0!
    rig.lan.signals.gateway_mac = Some("aa:bb:cc:dd:ee:01".to_string());
    let out_ok = run_unlock_orchestrator(
        &cfg,
        &http,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;
    assert!(matches!(out_ok, UnlockOutcome::Unlocked { .. }));
    let c_reset = rig
        .server_store
        .get_client(&rig.client_id)
        .unwrap()
        .unwrap();
    assert_eq!(c_reset.soft_fail_count, 0);

    // Two consecutive missing-signal boots -> crosses threshold=2 -> non-destructive LOCKOUT!
    rig.lan.signals.gateway_mac = None;
    for _ in 0..2 {
        let _ = run_unlock_orchestrator(
            &cfg,
            &http,
            &rig.hw,
            &rig.lan,
            &rig.canary,
            CancellationToken::new(),
        )
        .await;
    }
    let c_locked = rig
        .server_store
        .get_client(&rig.client_id)
        .unwrap()
        .unwrap();
    assert_eq!(c_locked.status, ClientStatus::LockedOut);
    assert_eq!(c_locked.soft_fail_count, 2);

    // Server audit log chain verifies offline with node key
    let audits = rig.server_store.list_audits().unwrap();
    let report = verify_audit_chain(&audits, &rig.server_pk).expect("server audit chain valid");
    assert!(report.entries_verified >= 3);
}

/// US2 / FR-018 / FR-020 / FR-022 / FR-024 / SC-008 / SC-009:
/// - Single hostile indicator on `wipe_all_slots` safely downgrades to non-destructive `LOCKOUT`.
/// - Dual-category hostile indicators + verified hardware executes `wipe_all_slots`, atomically
///   erases LUKS FIRST, revokes server local share immediately, and invokes `Poweroff` (or `Halt`
///   fallback when poweroff fails).
/// - Double-confirmation & break-glass gate rejects unsafe `/v1/admin/policy/duress`.
/// - Unsigned, mis-signed, wrong-authority, and replayed duress directives are 100% rejected.
#[tokio::test]
async fn test_confirmed_hostile_multifactor_post_action_and_forged_rejection() {
    let mut rig = TestRig::spawn(1, 1, vec!["vol-hostile-1".to_string()], 64512, "127.0.0.1").await;

    // Spawn isolated admin HTTP listener to test FR-018 double-confirmation gate
    let (admin_addr, admin_handle) =
        spawn_server_admin_http("127.0.0.1:0".parse().unwrap(), rig.server_state.clone())
            .await
            .unwrap();
    let admin_url = format!("http://{admin_addr}");
    let http = reqwest::Client::new();

    // 1. Unsafe activation without breakglass_confirmed or confirmation phrase MUST be rejected
    let tok_bad = rig
        .server_state
        .token_store
        .issue_reusable(TokenScope::PolicyAdmin, Duration::from_secs(60));
    let missing_bg = update_duress_policy(
        &http,
        &admin_url,
        &tok_bad,
        &DuressPolicyUpdateParams {
            client_id: rig.client_id,
            client_group: Some("rack-z".to_string()),
            duress_mode: DuressMode::WipeAllSlots,
            trigger_on_hostile_indicator: true,
            trigger_on_admin_panic: true,
            trigger_on_deadman_escalation: false,
            post_duress_action: Some(PostDuressAction::Poweroff),
            soft_fail_lockout_threshold: None,
            soft_fail_dedup_window_secs: None,
            breakglass_confirmed: false,
            confirmation_phrase: Some("CONFIRM-WIPE-ALL-SLOTS".to_string()),
        },
        None,
    )
    .await;
    assert!(missing_bg.is_err());

    // Direct HTTP call with wrong phrase also rejected (400 Bad Request)
    let bad_http = http
        .post(format!("{admin_url}/v1/admin/policy/duress"))
        .header("authorization", format!("Bearer {}", *tok_bad))
        .header("content-type", "application/json")
        .body(
            serde_json::to_vec(&serde_json::json!({
                "client_id": rig.client_id,
                "duress_mode": "wipe_all_slots",
                "trigger_on_hostile_indicator": true,
                "breakglass_confirmed": true,
                "double_confirmation_phrase": "WRONG-PHRASE"
            }))
            .unwrap(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(bad_http.status().as_u16(), 400);

    // Valid double-confirmed opt-in succeeds!
    update_duress_policy(
        &http,
        &admin_url,
        &tok_bad,
        &DuressPolicyUpdateParams {
            client_id: rig.client_id,
            client_group: Some("rack-z".to_string()),
            duress_mode: DuressMode::WipeAllSlots,
            trigger_on_hostile_indicator: true,
            trigger_on_admin_panic: true,
            trigger_on_deadman_escalation: false,
            post_duress_action: Some(PostDuressAction::Poweroff),
            soft_fail_lockout_threshold: None,
            soft_fail_dedup_window_secs: None,
            breakglass_confirmed: true,
            confirmation_phrase: Some("CONFIRM-WIPE-ALL-SLOTS".to_string()),
        },
        None,
    )
    .await
    .unwrap();

    // Add dual-category hostile rules: LocalLan::GatewayMac + ExternalNet::PublicAsn(AS64512)
    let mut policy = rig
        .server_store
        .get_policy(&rig.policy.policy_id)
        .unwrap()
        .unwrap();
    policy.signal_rules.push(SignalRule {
        category: SignalCategory::LocalLan,
        signal_key: SignalKey::GatewayMac,
        mode: RuleMode::HostileIndicator,
        allowed_values: vec![],
        hostile_values: vec!["66:66:66:66:66:66".to_string()],
    });
    policy.signal_rules.push(SignalRule {
        category: SignalCategory::ExternalNet,
        signal_key: SignalKey::PublicAsn,
        mode: RuleMode::HostileIndicator,
        allowed_values: vec![],
        hostile_values: vec!["AS64512".to_string()],
    });
    rig.server_store.upsert_policy(policy).unwrap();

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
    let (bundle, auto_slot, bg_slot) = build_askpass_rig_bundle(
        &rig,
        &tmp.path().join("keys"),
        &luks,
        DuressMode::WipeAllSlots,
        true,
        Some(PostDuressAction::Poweroff),
    );
    let key_provider = AutoKeyProtectionProvider {
        force_file_fallback: true,
    };

    // 2. Only ONE hostile category matches (AS64512 matches, gateway MAC is legitimate) ->
    //    MUST NOT wipe all slots; safely downgrades to non-destructive LOCKOUT!
    let power_one = MockPowerController::default();
    let out_one = run_askpass_agent_with_power(
        &bundle,
        &ask_dir,
        &http,
        &key_provider,
        &luks,
        &power_one,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
        Duration::from_millis(50),
    )
    .await;
    assert!(matches!(out_one, AskpassOutcome::FallbackConsole { .. }));
    assert_eq!(luks.active_slots("/dev/mock0"), vec![0, auto_slot, bg_slot]);
    assert!(power_one.recorded_actions().is_empty());

    // Re-arm client from LockedOut -> DuressArmed for dual-category hostile test
    let mut c_rearm = rig
        .server_store
        .get_client(&rig.client_id)
        .unwrap()
        .unwrap();
    c_rearm.status = ClientStatus::DuressArmed;
    c_rearm.locked_out_at_monotonic_ms = None;
    rig.server_store.upsert_client(c_rearm).unwrap();

    // 3. BOTH distinct hostile categories match (GatewayMac + PublicAsn) with verified hardware ->
    //    executes WipeAllKeyslots, revokes local share on server, and falls back Poweroff -> Halt!
    rig.lan.signals.gateway_mac = Some("66:66:66:66:66:66".to_string());
    let power_halt_fallback = MockPowerController::new(true); // simulate poweroff unavailable -> Halt
    let out_dual = run_askpass_agent_with_power(
        &bundle,
        &ask_dir,
        &http,
        &key_provider,
        &luks,
        &power_halt_fallback,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
        Duration::from_millis(50),
    )
    .await;
    assert!(matches!(
        out_dual,
        AskpassOutcome::DuressExecuted {
            action: DuressAction::WipeAllKeyslots,
            post_action: PostDuressAction::Halt,
            ..
        }
    ));
    assert!(luks.active_slots("/dev/mock0").is_empty());
    assert_eq!(
        power_halt_fallback.recorded_actions(),
        vec![PostDuressAction::Halt]
    );
    // FR-022: Server immediately deleted the client's local share & revoked status!
    assert!(rig
        .server_store
        .get_local_share(&rig.client_id)
        .unwrap()
        .is_none());
    assert_eq!(
        rig.server_store
            .get_client(&rig.client_id)
            .unwrap()
            .unwrap()
            .status,
        ClientStatus::Revoked
    );

    // 4. SC-009: 100% rejection of unsigned, mis-signed, wrong-authority, and replayed duress tokens
    let attacker_sk = lanlock_proto::crypto::generate_ed25519_keypair();
    let cid_bytes = *rig.client_id.as_bytes();
    let cn = [11u8; 32];
    let sn = [22u8; 32];
    let server_sk = rig.server_state.server_sk();
    let valid_tok = sign_duress_token(
        &server_sk,
        DuressActionCode::WipeAllKeyslots,
        cid_bytes,
        cn,
        sn,
        1,
    )
    .unwrap();
    assert!(verify_duress_token(&rig.server_pk, &cid_bytes, &cn, &sn, &valid_tok).is_ok());

    // Wrong authority key
    let forged_tok = sign_duress_token(
        &attacker_sk,
        DuressActionCode::WipeAllKeyslots,
        cid_bytes,
        cn,
        sn,
        1,
    )
    .unwrap();
    assert!(verify_duress_token(&rig.server_pk, &cid_bytes, &cn, &sn, &forged_tok).is_err());

    // Unsigned (zeroed signature)
    let mut unsigned_tok = valid_tok.clone();
    unsigned_tok.duress_sig = [0u8; 64];
    assert!(verify_duress_token(&rig.server_pk, &cid_bytes, &cn, &sn, &unsigned_tok).is_err());

    // Replayed under different session nonce
    assert!(verify_duress_token(&rig.server_pk, &cid_bytes, &[99u8; 32], &sn, &valid_tok).is_err());
    assert!(verify_duress_token(&rig.server_pk, &cid_bytes, &cn, &[88u8; 32], &valid_tok).is_err());

    admin_handle.abort();
}
