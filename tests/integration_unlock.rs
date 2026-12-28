mod common;

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use common::TestRig;
use ipnet::IpNet;
use lanlock_beacon::{asn::TableAsnResolver, spawn_beacon_https_pem, BeaconRuntimeState};
use lanlock_client::orchestrator::{run_unlock_orchestrator, BeaconEndpointConfig, UnlockOutcome};
use lanlock_core::{
    audit::MemoryAuditSink,
    model::{
        BeaconClientRecord, BeaconClientStatus, DeadManState, DuressAction, RemoteBeaconShare,
    },
    store::{encrypt_share_at_rest, BeaconStore, InMemoryBeaconStore, ServerStore},
};
use lanlock_proto::crypto::{generate_ed25519_keypair, generate_secret32};
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn test_direct_unlock_multi_volume_latency_and_log_redaction() {
    let rig = TestRig::spawn(
        2,
        3,
        vec!["vol-root-0001".to_string(), "vol-data-0002".to_string()],
        7922,
        "198.51.100.10",
    )
    .await;

    let cfg = rig.client_config(false);
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();

    let start = Instant::now();
    let outcome = run_unlock_orchestrator(
        &cfg,
        &http,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;
    let elapsed = start.elapsed();

    // SC-001: unlock completes in well under 10 seconds
    assert!(elapsed < Duration::from_secs(10), "unlock took {elapsed:?}");

    let UnlockOutcome::Unlocked { volume_keys } = outcome else {
        panic!("expected Unlocked outcome, got {outcome:?}");
    };
    assert_eq!(volume_keys.len(), 2);
    assert!(volume_keys[0].1.ct_eq(&rig.expected_keys[0].1));
    assert!(volume_keys[1].1.ct_eq(&rig.expected_keys[1].1));
    // Independent per-volume keys derived from the same handshake
    assert!(!volume_keys[0].1.ct_eq(&volume_keys[1].1));

    // FR-008 & FR-010: audit logs must NOT contain any hex of local share, remote secret, or LUKS keys
    let server_jsonl = rig.server_audit.to_jsonl();
    assert!(server_jsonl.contains("\"outcome\":\"allow\""));
    let forbidden_secrets = [
        hex::encode(rig.local_share.as_bytes()),
        hex::encode(rig.remote_secret.as_bytes()),
        hex::encode(volume_keys[0].1.as_bytes()),
        hex::encode(volume_keys[1].1.as_bytes()),
    ];
    for secret_hex in &forbidden_secrets {
        assert!(
            !server_jsonl.contains(secret_hex),
            "server audit leaked secret!"
        );
        for b in &rig.beacons {
            assert!(
                !b.audit.to_jsonl().contains(secret_hex),
                "beacon audit leaked secret!"
            );
        }
    }
}

#[tokio::test]
async fn test_native_rustls_https_beacon_unlock() {
    let rig = TestRig::spawn(1, 1, vec!["vol-https-1".to_string()], 7922, "127.0.0.1").await;

    // Generate self-signed cert for localhost/127.0.0.1
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .unwrap();
    let cert_pem = cert.cert.pem().into_bytes();
    let key_pem = cert.key_pair.serialize_pem().into_bytes();

    // Stand up a native rustls HTTPS beacon sharing the exact same client/share material
    let b_sk = generate_ed25519_keypair();
    let b_pk = b_sk.verifying_key();
    let b_storage_key = generate_secret32();
    let b_store = Arc::new(InMemoryBeaconStore::new());
    let b_audit = Arc::new(MemoryAuditSink::new());

    b_store
        .upsert_client(BeaconClientRecord {
            client_id: rig.client_id,
            beacon_id: "https-beacon-1".to_string(),
            client_group: None,
            client_ed25519_pk: rig.client_sk.verifying_key().to_bytes(),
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
        encrypt_share_at_rest(&b_storage_key, &rig.client_id, 1, &rig.remote_secret).unwrap();
    b_store
        .put_remote_share(RemoteBeaconShare {
            client_id: rig.client_id,
            beacon_id: "https-beacon-1".to_string(),
            share_index: 1,
            threshold_m: 1,
            total_n: 1,
            share_epoch: 1,
            encrypted_share: enc_rem,
            storage_nonce: rem_nonce,
        })
        .unwrap();

    let mut asn = TableAsnResolver::default();
    asn.add_mapping("127.0.0.0/8".parse::<IpNet>().unwrap(), 7922);

    let b_state = BeaconRuntimeState::new(
        "https-beacon-1".to_string(),
        b_sk,
        b_storage_key,
        Arc::clone(&b_store) as Arc<dyn BeaconStore>,
        Arc::clone(&b_audit) as Arc<dyn lanlock_core::audit::AuditSink>,
        Arc::new(asn),
    );

    let (https_addr, https_handle) = spawn_beacon_https_pem(
        "127.0.0.1:0".parse().unwrap(),
        cert_pem.clone(),
        key_pem,
        Arc::new(b_state),
    )
    .await
    .unwrap();

    // Register HTTPS beacon's public key on the LAN Lock server for external-context receipt check
    rig.server_store
        .upsert_beacon_relay(lanlock_core::model::RegisteredBeaconRelay {
            beacon_id: "https-beacon-1".to_string(),
            exchange_url: format!("https://127.0.0.1:{}/v1/beacon/exchange", https_addr.port()),
            beacon_ed25519_pk: b_pk.to_bytes(),
        })
        .unwrap();

    let mut cfg = rig.client_config(false);
    cfg.beacons = vec![BeaconEndpointConfig {
        beacon_id: "https-beacon-1".to_string(),
        exchange_url: format!("https://127.0.0.1:{}/v1/beacon/exchange", https_addr.port()),
        beacon_pk: b_pk,
        extra_headers: vec![],
    }];

    let reqwest_cert = reqwest::Certificate::from_pem(&cert_pem).unwrap();
    let http = reqwest::Client::builder()
        .add_root_certificate(reqwest_cert)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let outcome = run_unlock_orchestrator(
        &cfg,
        &http,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;
    https_handle.abort();

    match outcome {
        UnlockOutcome::Unlocked { volume_keys } => {
            assert!(volume_keys[0].1.ct_eq(&rig.expected_keys[0].1));
        }
        other => panic!("expected HTTPS beacon unlock to succeed, got {other:?}"),
    }
}
