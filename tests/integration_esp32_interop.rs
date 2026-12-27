mod common;

use std::{
    process::{Command, Stdio},
    time::Duration,
};

use common::TestRig;
use lanlock_client::orchestrator::{run_unlock_orchestrator, UnlockOutcome};
use lanlock_proto::error::ReasonCode;
use serde_json::json;
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;

fn spawn_python_esp32_server(
    cfg_json: serde_json::Value,
) -> (std::net::SocketAddr, std::process::Child, tempfile::TempDir) {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("esp32_cfg.json");
    let port_path = dir.path().join("port.txt");
    std::fs::write(&cfg_path, serde_json::to_string_pretty(&cfg_json).unwrap()).unwrap();

    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("interop")
        .join("esp32_sim_server.py");

    let child = Command::new("python3")
        .arg(&script)
        .arg("--config")
        .arg(&cfg_path)
        .arg("--port-file")
        .arg(&port_path)
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("failed to spawn python3 interop/esp32_sim_server.py");

    // Wait up to 3s for port file
    let mut port = None;
    for _ in 0..60 {
        if let Ok(s) = std::fs::read_to_string(&port_path) {
            if let Ok(p) = s.trim().parse::<u16>() {
                port = Some(p);
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let port = port.expect("python ESP32 responder did not write port file in time");
    let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    (addr, child, dir)
}

#[tokio::test]
async fn test_rust_client_unlocks_against_minimal_python_esp32_responder() {
    let rig = TestRig::spawn(1, 1, vec!["vol-esp32-1".to_string()], 7922, "127.0.0.1").await;

    let cid_hex = hex::encode(rig.client_id.as_bytes());
    let esp_cfg = json!({
        "host": "127.0.0.1",
        "port": 0,
        "max_connections": 2,
        "server_id": "esp32-sim-1",
        "server_sk_hex": hex::encode(rig.server_sk.to_bytes()),
        "clients": {
            cid_hex: {
                "client_pk_hex": hex::encode(rig.client_sk.verifying_key().to_bytes()),
                "share_epoch": 1,
                "local_share_hex": hex::encode(rig.local_share.as_bytes())
            }
        }
    });

    let (esp_addr, mut child, _tmp) = spawn_python_esp32_server(esp_cfg);

    // Point unmodified Rust client at the minimal Python ESP32 responder (CORE_UNLOCK_V1 only!)
    let mut cfg = rig.client_config(false);
    cfg.server_addr = esp_addr;
    cfg.use_beacon_relay = false;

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

    let _ = child.kill();
    let _ = child.wait();

    match outcome {
        UnlockOutcome::Unlocked { volume_keys } => {
            assert!(volume_keys[0].1.ct_eq(&rig.expected_keys[0].1));
        }
        other => panic!("expected Rust client <-> Python ESP32 unlock to succeed, got {other:?}"),
    }
}

#[tokio::test]
async fn test_incompatible_major_version_fails_closed() {
    let rig = TestRig::spawn(1, 1, vec!["vol-ver-1".to_string()], 7922, "127.0.0.1").await;

    let cid_hex = hex::encode(rig.client_id.as_bytes());
    let esp_cfg = json!({
        "host": "127.0.0.1",
        "port": 0,
        "max_connections": 1,
        "force_version_major": 2,
        "server_id": "esp32-v2-incompatible",
        "server_sk_hex": hex::encode(rig.server_sk.to_bytes()),
        "clients": {
            cid_hex: {
                "client_pk_hex": hex::encode(rig.client_sk.verifying_key().to_bytes()),
                "share_epoch": 1,
                "local_share_hex": hex::encode(rig.local_share.as_bytes())
            }
        }
    });

    let (esp_addr, mut child, _tmp) = spawn_python_esp32_server(esp_cfg);

    let mut cfg = rig.client_config(false);
    cfg.server_addr = esp_addr;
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

    let _ = child.kill();
    let _ = child.wait();

    assert!(matches!(
        outcome,
        UnlockOutcome::FallbackConsole {
            last_reason_code: Some(ReasonCode::VersionIncompatible),
            ..
        }
    ));
}
