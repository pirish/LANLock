mod common;

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use common::TestRig;
use lanlock_client::orchestrator::{run_unlock_orchestrator, UnlockOutcome};
use lanlock_core::store::ServerStore;
use lanlock_server::spawn_server;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn test_delayed_server_startup_boot_race_succeeds() {
    let rig = TestRig::spawn(1, 1, vec!["vol-race-1".to_string()], 7922, "127.0.0.1").await;

    // Reserve an ephemeral port, drop listener, and bind server after 250ms to simulate Pi Zero cold boot
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let delayed_addr = probe.local_addr().unwrap();
    drop(probe);

    let state_clone = Arc::clone(&rig.server_state);
    let delayed_handle = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let (_addr, srv_h) = spawn_server(delayed_addr, state_clone).await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
        srv_h.abort();
    });

    let mut cfg = rig.client_config(false);
    cfg.server_addr = delayed_addr;
    cfg.retry_budget = Duration::from_secs(4);
    cfg.backoff_initial = Duration::from_millis(60);
    cfg.backoff_max = Duration::from_millis(120);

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
    delayed_handle.abort();

    match outcome {
        UnlockOutcome::Unlocked { volume_keys } => {
            assert!(volume_keys[0].1.ct_eq(&rig.expected_keys[0].1));
        }
        other => panic!("expected delayed boot race unlock to succeed, got {other:?}"),
    }
}

#[tokio::test]
async fn test_single_beacon_outage_1_of_2_failover_succeeds() {
    let rig = TestRig::spawn(1, 2, vec!["vol-ha-1".to_string()], 7922, "127.0.0.1").await;

    // Kill beacon 0 while beacon 1 remains healthy
    rig.beacons[0].handle.abort();
    tokio::time::sleep(Duration::from_millis(30)).await;

    let cfg = rig.client_config(false);
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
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

    match outcome {
        UnlockOutcome::Unlocked { volume_keys } => {
            assert!(volume_keys[0].1.ct_eq(&rig.expected_keys[0].1));
        }
        other => panic!("expected 1-of-2 failover unlock to succeed, got {other:?}"),
    }
}

#[tokio::test]
async fn test_full_wan_outage_fails_closed_within_budget_zero_duress_zero_strikes() {
    let rig = TestRig::spawn(1, 2, vec!["vol-wan-1".to_string()], 7922, "127.0.0.1").await;

    // Kill all off-site beacons (regional ISP outage)
    for b in &rig.beacons {
        b.handle.abort();
    }
    tokio::time::sleep(Duration::from_millis(30)).await;

    let mut cfg = rig.client_config(false);
    cfg.retry_budget = Duration::from_millis(350);
    cfg.backoff_initial = Duration::from_millis(50);
    cfg.backoff_max = Duration::from_millis(100);
    cfg.io_timeout = Duration::from_millis(200);

    let http = reqwest::Client::builder()
        .timeout(Duration::from_millis(200))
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

    assert!(matches!(outcome, UnlockOutcome::FallbackConsole { .. }));
    assert!(
        elapsed < Duration::from_secs(3),
        "hung too long: {elapsed:?}"
    );

    // Zero strikes and zero duress events triggered during WAN outage!
    let client_after = rig
        .server_store
        .get_client(&rig.client_id)
        .unwrap()
        .unwrap();
    assert_eq!(client_after.strike_count, 0);
    assert!(!rig.server_audit.to_jsonl().contains("duress_issued"));
}

#[tokio::test]
async fn test_immediate_console_interrupt_aborts_180s_wait() {
    let rig = TestRig::spawn(1, 1, vec!["vol-skip-1".to_string()], 7922, "127.0.0.1").await;
    rig.server_handle.abort();
    tokio::time::sleep(Duration::from_millis(30)).await;

    let mut cfg = rig.client_config(false);
    cfg.retry_budget = Duration::from_secs(180);
    cfg.backoff_initial = Duration::from_secs(5);

    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        cancel_bg.cancel();
    });

    let http = reqwest::Client::new();
    let start = Instant::now();
    let outcome =
        run_unlock_orchestrator(&cfg, &http, &rig.hw, &rig.lan, &rig.canary, cancel).await;
    let elapsed = start.elapsed();

    assert!(matches!(outcome, UnlockOutcome::FallbackConsole { .. }));
    assert!(
        elapsed < Duration::from_millis(500),
        "console skip should abort immediately, took {elapsed:?}"
    );
}
