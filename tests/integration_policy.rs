mod common;

use std::time::Duration;

use common::TestRig;
use lanlock_client::orchestrator::{run_unlock_orchestrator, DuressSource, UnlockOutcome};
use lanlock_core::{
    model::{
        CategoryQuorum, ClientStatus, DeadManState, DuressAction, DuressPolicyConfig, RuleMode,
        SignalCategory, SignalKey, SignalRule,
    },
    store::{BeaconStore, ServerStore},
};
use lanlock_proto::{
    crypto::generate_ed25519_keypair,
    error::ReasonCode,
    handshake::{sign_duress_token, verify_duress_token},
    messages::DuressActionCode,
};
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn test_dynamic_ip_within_allowed_asn_and_k_of_n_local_lan_quorum() {
    let mut rig = TestRig::spawn(1, 1, vec!["vol-pol-1".to_string()], 7922, "198.51.100.10").await;

    // Policy: Hardware UUID + Public ASN strictly required, Public IP optional,
    // and Local LAN 2-of-3 quorum across GatewayMac, DnsResolver, NtpServer.
    let mut policy = rig.policy.clone();
    policy.signal_rules = vec![
        SignalRule {
            category: SignalCategory::Hardware,
            signal_key: SignalKey::DmiProductUuid,
            mode: RuleMode::Required,
            allowed_values: vec!["11111111-2222-3333-4444-555555555555".to_string()],
            hostile_values: vec![],
        },
        SignalRule {
            category: SignalCategory::ExternalNet,
            signal_key: SignalKey::PublicAsn,
            mode: RuleMode::Required,
            allowed_values: vec!["AS7922".to_string()],
            hostile_values: vec![],
        },
        SignalRule {
            category: SignalCategory::ExternalNet,
            signal_key: SignalKey::PublicIpCidr,
            mode: RuleMode::Optional,
            allowed_values: vec!["198.51.100.10/32".to_string()],
            hostile_values: vec![],
        },
        SignalRule {
            category: SignalCategory::LocalLan,
            signal_key: SignalKey::GatewayMac,
            mode: RuleMode::QuorumMember,
            allowed_values: vec!["aa:bb:cc:dd:ee:01".to_string()],
            hostile_values: vec![],
        },
        SignalRule {
            category: SignalCategory::LocalLan,
            signal_key: SignalKey::DnsResolver,
            mode: RuleMode::QuorumMember,
            allowed_values: vec!["192.168.10.53".to_string()],
            hostile_values: vec![],
        },
        SignalRule {
            category: SignalCategory::LocalLan,
            signal_key: SignalKey::NtpServer,
            mode: RuleMode::QuorumMember,
            allowed_values: vec!["192.168.10.1".to_string()],
            hostile_values: vec![],
        },
    ];
    policy.group_quorums = vec![CategoryQuorum {
        category: SignalCategory::LocalLan,
        signal_keys: vec![
            SignalKey::GatewayMac,
            SignalKey::DnsResolver,
            SignalKey::NtpServer,
        ],
        min_matches: 2,
    }];
    rig.server_store.upsert_policy(policy).unwrap();

    // Rotate public IP (optional mismatch) AND drop NTP (missing) -> 2-of-3 quorum still passes!
    rig.lan.signals.ntp_probes.clear();
    let cfg = rig.client_config(false);
    let http = reqwest::Client::new();

    let ok_outcome = run_unlock_orchestrator(
        &cfg,
        &http,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;
    assert!(matches!(ok_outcome, UnlockOutcome::Unlocked { .. }));

    // Now actively mismatch GatewayMac + DnsResolver -> quorum fails with PolicyQuorumNotMetMismatch
    rig.lan.signals.gateway_mac = Some("ff:ff:ff:00:00:99".to_string());
    rig.lan.signals.dns_resolvers[0].resolver_ip = "8.8.8.8".to_string();

    let deny_outcome = run_unlock_orchestrator(
        &cfg,
        &http,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;
    assert!(matches!(
        deny_outcome,
        UnlockOutcome::FallbackConsole {
            last_reason_code: Some(ReasonCode::PolicyQuorumNotMetMismatch),
            ..
        }
    ));
    let events = rig.server_audit.snapshot();
    let last = events.last().unwrap();
    assert_eq!(last.quorum_results.len(), 1);
    assert!(!last.quorum_results[0].passed);
}

#[tokio::test]
async fn test_transient_missing_never_locks_out_while_active_mismatch_locks_out() {
    let mut rig = TestRig::spawn(1, 1, vec!["vol-lock-1".to_string()], 7922, "127.0.0.1").await;

    let mut policy = rig.policy.clone();
    policy.lockout_threshold = 3;
    rig.server_store.upsert_policy(policy).unwrap();

    // Missing gateway_mac (transient) -> 5 attempts leave strike_count == 0 and status Active
    rig.lan.signals.gateway_mac = None;
    let mut cfg = rig.client_config(false);
    cfg.retry_budget = Duration::from_millis(120);
    let http = reqwest::Client::new();

    for _ in 0..5 {
        let out = run_unlock_orchestrator(
            &cfg,
            &http,
            &rig.hw,
            &rig.lan,
            &rig.canary,
            CancellationToken::new(),
        )
        .await;
        assert!(matches!(out, UnlockOutcome::FallbackConsole { .. }));
    }
    let rec_after_missing = rig
        .server_store
        .get_client(&rig.client_id)
        .unwrap()
        .unwrap();
    assert_eq!(rec_after_missing.strike_count, 0);
    assert_eq!(rec_after_missing.status, ClientStatus::Active);

    // Active gateway MAC mismatch -> 3 attempts trigger LockedOut
    rig.lan.signals.gateway_mac = Some("de:ad:be:ef:00:01".to_string());
    for _ in 0..3 {
        let out = run_unlock_orchestrator(
            &cfg,
            &http,
            &rig.hw,
            &rig.lan,
            &rig.canary,
            CancellationToken::new(),
        )
        .await;
        assert!(matches!(out, UnlockOutcome::FallbackConsole { .. }));
    }
    let rec_after_mismatch = rig
        .server_store
        .get_client(&rig.client_id)
        .unwrap()
        .unwrap();
    assert_eq!(rec_after_mismatch.strike_count, 3);
    assert_eq!(rec_after_mismatch.status, ClientStatus::LockedOut);
}

#[tokio::test]
async fn test_opt_in_server_hostile_duress_beacon_panic_duress_and_forged_rejection() {
    let mut rig = TestRig::spawn(1, 1, vec!["vol-dur-1".to_string()], 7922, "127.0.0.1").await;

    // Configure confirmed hostile gateway MAC rule + opt-in duress policy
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
    rig.server_store.upsert_policy(policy).unwrap();

    // 1. Client still Active (not DuressArmed) -> hostile MAC must NOT emit duress!
    rig.lan.signals.gateway_mac = Some("66:66:66:66:66:66".to_string());
    let mut cfg = rig.client_config(false);
    cfg.allow_duress_execution = true;
    let http = reqwest::Client::new();

    let out_not_armed = run_unlock_orchestrator(
        &cfg,
        &http,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;
    assert!(matches!(
        out_not_armed,
        UnlockOutcome::FallbackConsole { .. }
    ));

    // 2. Arm client (`DuressArmed`) -> confirmed hostile indicator emits verified server duress token!
    let mut c_rec = rig
        .server_store
        .get_client(&rig.client_id)
        .unwrap()
        .unwrap();
    c_rec.status = ClientStatus::DuressArmed;
    rig.server_store.upsert_client(c_rec).unwrap();

    let out_server_duress = run_unlock_orchestrator(
        &cfg,
        &http,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;
    match out_server_duress {
        UnlockOutcome::DuressVerified { source, action, .. } => {
            assert_eq!(source, DuressSource::LanLockServer);
            assert_eq!(action, DuressAction::RevokeAutoSlot);
        }
        other => panic!("expected verified server duress, got {other:?}"),
    }

    // 3. Beacon explicit admin panic (`PanicDuress` with `duress_opt_in = true`) emits verified beacon duress!
    rig.lan.signals.gateway_mac = Some("aa:bb:cc:dd:ee:01".to_string());
    let mut b_rec = rig.beacons[0]
        .store
        .get_client(&rig.client_id)
        .unwrap()
        .unwrap();
    b_rec.deadman_state = DeadManState::PanicDuress;
    b_rec.duress_opt_in = true;
    b_rec.duress_action = DuressAction::WipeAllKeyslots;
    rig.beacons[0].store.upsert_client(b_rec).unwrap();

    let out_beacon_duress = run_unlock_orchestrator(
        &cfg,
        &http,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;
    match out_beacon_duress {
        UnlockOutcome::DuressVerified { source, action, .. } => {
            assert_eq!(source, DuressSource::OffsiteBeacon);
            assert_eq!(action, DuressAction::WipeAllKeyslots);
        }
        other => panic!("expected verified beacon duress, got {other:?}"),
    }

    // 4. Forged duress token signed by attacker key MUST fail verification
    let attacker_sk = generate_ed25519_keypair();
    let forged = sign_duress_token(
        &attacker_sk,
        DuressActionCode::WipeAllKeyslots,
        *rig.client_id.as_bytes(),
        [1u8; 32],
        [2u8; 32],
        1,
    )
    .unwrap();
    assert!(verify_duress_token(
        &rig.server_pk,
        rig.client_id.as_bytes(),
        &[1u8; 32],
        &[2u8; 32],
        &forged
    )
    .is_err());
}
