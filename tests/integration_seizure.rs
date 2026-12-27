mod common;

use std::{sync::Arc, time::Duration};

use common::TestRig;
use lanlock_client::orchestrator::{run_unlock_orchestrator, UnlockOutcome};
use lanlock_core::{
    model::{BeaconClientStatus, DeadManState, LocalSecretShare},
    store::{
        decrypt_share_at_rest, encrypt_share_at_rest, BeaconStore, ServerStore, SqliteServerStore,
    },
};
use lanlock_proto::{crypto::generate_secret32, error::ReasonCode, shamir::derive_luks_unlock_key};
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn test_foreign_asn_refused_by_beacon_and_locks_out_after_threshold() {
    let rig = TestRig::spawn(1, 1, vec!["vol-seize-1".to_string()], 7922, "198.51.100.10").await;

    // Simulate physical seizure onto a foreign network whose IP maps to ASN 0 (not allowed AS7922)
    let mut cfg = rig.client_config(false);
    cfg.beacons[0]
        .extra_headers
        .push(("x-forwarded-for".to_string(), "203.0.113.55".to_string()));
    cfg.retry_budget = Duration::from_millis(300);

    let http = reqwest::Client::new();

    // 3 consecutive foreign-ASN attempts must ALL fail AND trigger beacon lockout (threshold = 3)
    for _ in 0..3 {
        let outcome = run_unlock_orchestrator(
            &cfg,
            &http,
            &rig.hw,
            &rig.lan,
            &rig.canary,
            CancellationToken::new(),
        )
        .await;
        assert!(matches!(outcome, UnlockOutcome::FallbackConsole { .. }));
    }

    let b_rec = rig.beacons[0]
        .store
        .get_client(&rig.client_id)
        .unwrap()
        .unwrap();
    assert_eq!(b_rec.client_status, BeaconClientStatus::LockedOut);
    assert_eq!(b_rec.strike_count, 3);
}

#[tokio::test]
async fn test_deadman_lockdown_and_revoked_beacon_refusal() {
    let rig = TestRig::spawn(1, 1, vec!["vol-dm-1".to_string()], 7922, "127.0.0.1").await;
    let http = reqwest::Client::new();

    // Place beacon into Watchdog dead-man LOCKDOWN
    let mut rec = rig.beacons[0]
        .store
        .get_client(&rig.client_id)
        .unwrap()
        .unwrap();
    rec.deadman_state = DeadManState::Lockdown;
    rig.beacons[0].store.upsert_client(rec).unwrap();

    let mut cfg = rig.client_config(false);
    cfg.retry_budget = Duration::from_millis(200);
    let outcome = run_unlock_orchestrator(
        &cfg,
        &http,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;
    match outcome {
        UnlockOutcome::FallbackConsole {
            last_reason_code, ..
        } => {
            assert_eq!(last_reason_code, Some(ReasonCode::DeadmanLockdown));
        }
        other => panic!("expected non-destructive lockdown refusal, got {other:?}"),
    }

    // Revoke client on beacon -> immediate permanent refusal
    let mut rec = rig.beacons[0]
        .store
        .get_client(&rig.client_id)
        .unwrap()
        .unwrap();
    rec.deadman_state = DeadManState::ArmedOk;
    rec.client_status = BeaconClientStatus::Revoked;
    rig.beacons[0].store.upsert_client(rec).unwrap();

    let outcome2 = run_unlock_orchestrator(
        &cfg,
        &http,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;
    assert!(matches!(
        outcome2,
        UnlockOutcome::FallbackConsole {
            last_reason_code: Some(ReasonCode::ClientRevoked),
            ..
        }
    ));
}

#[tokio::test]
async fn test_offline_server_sqlite_db_and_boot_extraction_cannot_reconstruct_key() {
    let rig = TestRig::spawn(1, 1, vec!["vol-offline-1".to_string()], 7922, "127.0.0.1").await;
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("seized_server.db");

    // Persist server's encrypted local share to a real SQLite DB on disk
    let sqlite = Arc::new(SqliteServerStore::open(&db_path).unwrap());
    let (enc, nonce) =
        encrypt_share_at_rest(&rig.server_storage_key, &rig.client_id, 1, &rig.local_share)
            .unwrap();
    sqlite
        .put_local_share(LocalSecretShare {
            client_id: rig.client_id,
            share_epoch: 1,
            encrypted_share: enc,
            storage_nonce: nonce,
        })
        .unwrap();

    // Even if an adversary extracts the server DB AND storage key offline, they obtain ONLY S_local
    let stolen_rec = sqlite.get_local_share(&rig.client_id).unwrap().unwrap();
    let stolen_local = decrypt_share_at_rest(
        &rig.server_storage_key,
        &rig.client_id,
        1,
        &stolen_rec.encrypted_share,
        &stolen_rec.storage_nonce,
    )
    .unwrap();
    assert!(stolen_local.ct_eq(&rig.local_share));

    // Without live off-site beacon participation, any guess of R_beacon fails to match K_luks
    for _ in 0..10 {
        let guessed_remote = generate_secret32();
        let candidate = derive_luks_unlock_key(
            &stolen_local,
            &guessed_remote,
            rig.client_id.as_bytes(),
            "vol-offline-1",
            1,
        )
        .unwrap();
        assert!(!candidate.ct_eq(&rig.expected_keys[0].1));
    }
}

#[tokio::test]
async fn test_opaque_beacon_relay_succeeds_and_protects_share_from_server() {
    let rig = TestRig::spawn(2, 2, vec!["vol-relay-1".to_string()], 7922, "127.0.0.1").await;

    // Client unlocks with `use_beacon_relay = true` (isolated VLAN client without direct WAN egress)
    let cfg = rig.client_config(true);
    let http = reqwest::Client::new();

    let outcome = run_unlock_orchestrator(
        &cfg,
        &http,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;

    let UnlockOutcome::Unlocked { volume_keys } = outcome else {
        panic!("expected relayed unlock to succeed, got {outcome:?}");
    };
    assert!(volume_keys[0].1.ct_eq(&rig.expected_keys[0].1));

    // Confirm server audit log contains zero remote secret or reconstructed key material
    let srv_log = rig.server_audit.to_jsonl();
    assert!(!srv_log.contains(&hex::encode(rig.remote_secret.as_bytes())));
    assert!(!srv_log.contains(&hex::encode(volume_keys[0].1.as_bytes())));
}
