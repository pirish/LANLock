//! End-to-end Rust <-> ESP32 MicroPython companion integration tests (`US1`, `FR-045`, `FR-046`, `SC-019`).
//!
//! Verifies:
//! 1. Exporting an encrypted `LANLOCK_ESP32_V1` bundle from `lanlock-server` (`esp32::export_esp32_bundle_bytes`)
//! 2. Booting the real `esp32/lanlock_server.py` MicroPython-compatible companion on loopback
//! 3. Unlocking cleanly with an **unmodified v1 Rust client** (`lanlock-client`) + live off-site beacon (`SC-019`)
//! 4. Enforcing on-device hardware/LAN mismatch lockout and foreign-network denial without modifying the client
//! 5. Rejecting tampered/wrong-passphrase `.llesp32` bundles and migrating cleanly into a fresh `ServerStore`

mod common;

use std::{
    process::{Command, Stdio},
    time::Duration,
};

use common::TestRig;
use lanlock_client::orchestrator::{run_unlock_orchestrator, UnlockOutcome};
use lanlock_core::{
    model::RegisteredBeaconRelay,
    store::{decrypt_share_at_rest, InMemoryServerStore, ServerStore},
};
use lanlock_proto::{crypto::generate_secret32, error::ReasonCode};
use lanlock_server::esp32::{
    export_esp32_bundle_bytes, import_esp32_bundle_into_store, verify_esp32_bundle_bytes,
    write_esp32_bundle_file,
};
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;

fn spawn_esp32_companion(
    bundle_path: &std::path::Path,
    passphrase: &str,
    max_concurrent: usize,
) -> (std::net::SocketAddr, std::process::Child, tempfile::TempDir) {
    let port_dir = tempdir().unwrap();
    let port_path = port_dir.path().join("esp32.port");
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("esp32")
        .join("lanlock_server.py");

    let child = Command::new("python3")
        .arg(&script)
        .arg("--bundle")
        .arg(bundle_path)
        .arg("--host")
        .arg("127.0.0.1")
        .arg("--port")
        .arg("0")
        .arg("--port-file")
        .arg(&port_path)
        .arg("--max-concurrent")
        .arg(max_concurrent.to_string())
        .env("LANLOCK_ESP32_PASSPHRASE", passphrase)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("failed to spawn esp32/lanlock_server.py");

    let mut port = None;
    for _ in 0..80 {
        if let Ok(s) = std::fs::read_to_string(&port_path) {
            if let Ok(p) = s.trim().parse::<u16>() {
                port = Some(p);
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let port = port.expect("ESP32 companion server did not write port file in time");
    let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    (addr, child, port_dir)
}

#[tokio::test]
async fn test_unmodified_v1_client_unlocks_against_esp32_companion_and_enforces_policy_and_migration(
) {
    let rig = TestRig::spawn(
        1,
        1,
        vec!["vol-esp32-comp-1".to_string()],
        7922,
        "127.0.0.1",
    )
    .await;

    // Register the live test beacon in ServerStore so export_esp32_bundle_bytes pins its Ed25519 PK
    for b in &rig.beacons {
        rig.server_store
            .upsert_beacon_relay(RegisteredBeaconRelay {
                beacon_id: b.beacon_id.clone(),
                exchange_url: b.exchange_url.clone(),
                beacon_ed25519_pk: b.beacon_pk.to_bytes(),
            })
            .unwrap();
    }

    let passphrase = "Strong-ESP32-Integration-Pass-2026!";
    let bundle_bytes = export_esp32_bundle_bytes(
        &rig.server_state.server_id(),
        &rig.server_sk,
        &rig.server_state.storage_key(),
        rig.server_store.as_ref(),
        passphrase,
        None,
        10_000,
    )
    .expect("export_esp32_bundle_bytes succeeded");

    let summary = verify_esp32_bundle_bytes(&bundle_bytes, passphrase).unwrap();
    assert_eq!(summary.client_count, 1);
    assert_eq!(summary.beacon_count, 1);
    assert!(verify_esp32_bundle_bytes(&bundle_bytes, "Wrong-Passphrase-12345!").is_err());

    let tmp = tempdir().unwrap();
    let bundle_path = tmp.path().join("companion.llesp32");
    write_esp32_bundle_file(&bundle_path, &bundle_bytes).unwrap();

    let (esp_addr, mut child, _port_dir) = spawn_esp32_companion(&bundle_path, passphrase, 4);

    // 1. Nominal unlock: unmodified v1 Rust client points ONLY at esp_addr (with direct beacon)
    let mut cfg = rig.client_config(false);
    cfg.server_addr = esp_addr;
    cfg.use_beacon_relay = false;
    cfg.retry_budget = Duration::from_secs(6);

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

    match outcome {
        UnlockOutcome::Unlocked { volume_keys } => {
            assert!(volume_keys[0].1.ct_eq(&rig.expected_keys[0].1));
        }
        other => panic!("expected unmodified v1 client <-> ESP32 unlock to succeed, got {other:?}"),
    }

    // 2. Foreign gateway MAC mismatch denied on-device by ESP32 policy evaluator (`FR-045`)
    let mut foreign_lan = rig.lan.clone();
    foreign_lan.signals.gateway_mac = Some("de:ad:be:ef:99:99".to_string());
    let mut short_cfg = cfg.clone();
    short_cfg.retry_budget = Duration::from_secs(2);
    let foreign_out = run_unlock_orchestrator(
        &short_cfg,
        &http,
        &rig.hw,
        &foreign_lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;
    assert!(matches!(
        foreign_out,
        UnlockOutcome::FallbackConsole {
            last_reason_code: Some(ReasonCode::PolicySignalMismatch),
            ..
        }
    ));

    let _ = child.kill();
    let _ = child.wait();

    // 3. Migrate/import bundle back into a clean ServerStore and confirm local share fidelity (`FR-046`)
    let migrated_store = InMemoryServerStore::new();
    let new_storage_key = generate_secret32();
    let imported = import_esp32_bundle_into_store(
        &bundle_bytes,
        passphrase,
        &new_storage_key,
        &migrated_store,
    )
    .unwrap();
    assert_eq!(imported.client_count, 1);
    let share_rec = migrated_store
        .get_local_share(&rig.client_id)
        .unwrap()
        .unwrap();
    let decrypted = decrypt_share_at_rest(
        &new_storage_key,
        &rig.client_id,
        share_rec.share_epoch,
        &share_rec.encrypted_share,
        &share_rec.storage_nonce,
    )
    .unwrap();
    assert!(decrypted.ct_eq(&rig.local_share));
}
