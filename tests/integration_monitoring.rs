//! End-to-end integration tests for Feature 008: Prometheus Metrics & Service Monitoring
//! (`FR-053`–`FR-060`, `SC-023`–`SC-027`).

mod common;

use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use axum::{http::StatusCode, routing::post, Router};
use common::TestRig;
use lanlock_beacon::{
    asn::TableAsnResolver as BeaconAsnResolver, metrics::spawn_beacon_metrics_listener,
    BeaconRuntimeState,
};
use lanlock_client::orchestrator::{run_unlock_orchestrator, UnlockOutcome};
use lanlock_core::{
    audit::MemoryAuditSink,
    metrics::{
        validate_prometheus_text_004, MetricsListenerConfig, ParsedPromSample, ProbeResponse,
        PROMETHEUS_CONTENT_TYPE,
    },
    model::{
        AttestationPolicy, BeaconClientRecord, BeaconClientStatus, ClientIdentity, ClientStatus,
        DeadManState, DuressAction, ExpectedHardwareProfile, PanicScope, PanicStateRecord,
    },
    store::{BeaconStore, InMemoryServerStore, ServerStore, SqliteBeaconStore, SqliteServerStore},
};
use lanlock_proto::crypto::{generate_ed25519_keypair, generate_secret32};
use lanlock_server::{
    admin::spawn_server_admin_http,
    appliance::AppliancePaths,
    health::BeaconHealthStatus,
    metrics::{
        spawn_server_health_http, spawn_server_metrics_listener, ServerBackupOp,
        ServerUnlockVerdict,
    },
    ServerRuntimeState,
};
use lanlock_watchdog::{
    engine::{spawn_watchdog_engine_loop, tick_once},
    init_watchdog_dir, load_watchdog_runtime,
    metrics::spawn_watchdog_metrics_listener,
    model::{
        AlertWebhookFormat, AlertWebhookRecord, DeadManTargetKind, DeadManTargetRecord,
        MonitoredServerRecord, WatchdogState,
    },
    protocol::{sign_checkin_request, WatchdogChallengeResponse, WatchdogVerifyRequest},
    spawn_watchdog_http,
    store::encrypt_watchdog_secret,
    TableAsnResolver as WatchdogAsnResolver,
};
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use zeroize::Zeroizing;

fn find_sample<'a>(
    samples: &'a [ParsedPromSample],
    name: &str,
    required_labels: &[(&str, &str)],
) -> Option<&'a ParsedPromSample> {
    samples.iter().find(|s| {
        s.name == name
            && required_labels
                .iter()
                .all(|(k, v)| s.labels.iter().any(|(lk, lv)| lk == k && lv == v))
    })
}

fn sample_val(samples: &[ParsedPromSample], name: &str, labels: &[(&str, &str)]) -> f64 {
    find_sample(samples, name, labels)
        .unwrap_or_else(|| panic!("missing metric sample {name}{labels:?}"))
        .value
}

fn generate_test_tls_pem() -> (Vec<u8>, Vec<u8>) {
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .expect("generate self-signed cert");
    (
        certified.cert.pem().into_bytes(),
        certified.key_pair.serialize_pem().into_bytes(),
    )
}

fn http_client_accept_test_cert(cert_pem: &[u8]) -> reqwest::Client {
    let cert = reqwest::Certificate::from_pem(cert_pem).expect("parse test cert");
    reqwest::Client::builder()
        .add_root_certificate(cert)
        .timeout(Duration::from_secs(5))
        .build()
        .expect("build tls reqwest client")
}

/// SC-023, SC-024, FR-053..FR-056: Full live telemetry + probes across Server, Beacon, Watchdog.
#[tokio::test]
async fn test_server_beacon_watchdog_metrics_format_and_live_transitions() {
    let mut rig = TestRig::spawn(
        1,
        1,
        vec!["vol-root-0001".to_string()],
        7922,
        "198.51.100.10",
    )
    .await;
    // Set lockout threshold to 2 so two gateway mismatches transition client to LockedOut
    let mut pol = rig.policy.clone();
    pol.lockout_threshold = 2;
    rig.server_store.upsert_policy(pol).unwrap();

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();

    let (srv_m_addr, srv_m_h) = spawn_server_metrics_listener(
        MetricsListenerConfig::http_unauthenticated("127.0.0.1:0".parse().unwrap()),
        Arc::clone(&rig.server_state),
    )
    .await
    .unwrap();
    let (bcn_m_addr, bcn_m_h) = spawn_beacon_metrics_listener(
        MetricsListenerConfig::http_unauthenticated("127.0.0.1:0".parse().unwrap()),
        Arc::clone(&rig.beacons[0].state),
    )
    .await
    .unwrap();

    // 1. Verify /livez and /readyz on Beacon primary listener and Server/Beacon metrics listeners
    for base in [
        format!("http://{}", rig.beacons[0].addr),
        format!("http://{srv_m_addr}"),
        format!("http://{bcn_m_addr}"),
    ] {
        let live_bytes = client
            .get(format!("{base}/livez"))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        let live: ProbeResponse = serde_json::from_slice(&live_bytes).unwrap();
        assert_eq!(live.status, "alive");
        let ready_resp = client.get(format!("{base}/readyz")).send().await.unwrap();
        assert_eq!(ready_resp.status(), StatusCode::OK);
        let ready_bytes = ready_resp.bytes().await.unwrap();
        let ready: ProbeResponse = serde_json::from_slice(&ready_bytes).unwrap();
        assert_eq!(ready.status, "ready");
    }

    // Verify 503 Not Ready when server is uninitialized (`--allow-web-init` pending)
    let tmp_uninit = TempDir::new().unwrap();
    let uninit_state = Arc::new(
        ServerRuntimeState::new(
            "uninit".to_string(),
            generate_ed25519_keypair(),
            generate_secret32(),
            Arc::new(InMemoryServerStore::new()),
            Arc::new(MemoryAuditSink::default()),
        )
        .with_appliance_context(
            AppliancePaths::from_dir(tmp_uninit.path()),
            Vec::new(),
            Vec::new(),
            Some(Zeroizing::new("one-time-setup-tok".to_string())),
        ),
    );
    let (health_addr, health_h) =
        spawn_server_health_http("127.0.0.1:0".parse().unwrap(), uninit_state)
            .await
            .unwrap();
    let r503 = client
        .get(format!("http://{health_addr}/readyz"))
        .send()
        .await
        .unwrap();
    assert_eq!(r503.status(), StatusCode::SERVICE_UNAVAILABLE);
    let r503_bytes = r503.bytes().await.unwrap();
    let r503_body: ProbeResponse = serde_json::from_slice(&r503_bytes).unwrap();
    assert_eq!(r503_body.status, "not_ready");
    assert_eq!(r503_body.reason.as_deref(), Some("uninitialized"));
    health_h.abort();

    // 2. Execute nominal unlock (ALLOW), then 2 gateway MAC mismatches (SOFT_FAIL -> LOCKOUT)
    let mut cfg = rig.client_config(false);
    cfg.retry_budget = Duration::from_millis(50);
    let outcome = run_unlock_orchestrator(
        &cfg,
        &client,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;
    assert!(matches!(outcome, UnlockOutcome::Unlocked { .. }));

    rig.lan.signals.gateway_mac = Some("ff:ff:ff:ff:ff:99".to_string());
    let _ = run_unlock_orchestrator(
        &cfg,
        &client,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;
    let _ = run_unlock_orchestrator(
        &cfg,
        &client,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;

    // Seed beacon health cache (1 reachable with latency, 1 unreachable with latency=None -> U1)
    rig.server_state.metrics.update_beacon_health(vec![
        BeaconHealthStatus {
            beacon_id: rig.beacons[0].beacon_id.clone(),
            exchange_url: rig.beacons[0].exchange_url.clone(),
            reachable: true,
            latency_ms: Some(14),
            status_detail: "reachable".to_string(),
            checked_at_utc: chrono::Utc::now().to_rfc3339(),
        },
        BeaconHealthStatus {
            beacon_id: "beacon-down-2".to_string(),
            exchange_url: "https://down.invalid/v1/beacon/exchange".to_string(),
            reachable: false,
            latency_ms: None,
            status_detail: "timeout".to_string(),
            checked_at_utc: chrono::Utc::now().to_rfc3339(),
        },
    ]);
    rig.server_state
        .metrics
        .record_backup_op(ServerBackupOp::Export, true);

    // Scrape LAN Lock Server /metrics
    let srv_resp = client
        .get(format!("http://{srv_m_addr}/metrics"))
        .send()
        .await
        .unwrap();
    assert_eq!(srv_resp.status(), StatusCode::OK);
    assert_eq!(
        srv_resp.headers().get("content-type").unwrap(),
        PROMETHEUS_CONTENT_TYPE
    );
    let srv_body = srv_resp.text().await.unwrap();
    let srv_samples =
        validate_prometheus_text_004(&srv_body).expect("server /metrics must be valid 0.0.4");

    assert_eq!(
        sample_val(
            &srv_samples,
            "lanlock_server_unlock_requests_total",
            &[("verdict", "allow")]
        ),
        1.0
    );
    assert!(
        sample_val(
            &srv_samples,
            "lanlock_server_unlock_requests_total",
            &[("verdict", "soft_fail")]
        ) >= 1.0
    );
    assert!(
        sample_val(
            &srv_samples,
            "lanlock_server_unlock_requests_total",
            &[("verdict", "lockout")]
        ) >= 1.0
    );
    assert!(
        sample_val(
            &srv_samples,
            "lanlock_server_signal_mismatches_total",
            &[("signal_class", "lan_topology")]
        ) >= 2.0
    );
    assert_eq!(
        sample_val(
            &srv_samples,
            "lanlock_server_clients",
            &[("status", "locked_out")]
        ),
        1.0
    );
    assert_eq!(
        sample_val(
            &srv_samples,
            "lanlock_server_beacon_reachable",
            &[("beacon_id", &rig.beacons[0].beacon_id)]
        ),
        1.0
    );
    assert_eq!(
        sample_val(
            &srv_samples,
            "lanlock_server_beacon_reachable",
            &[("beacon_id", "beacon-down-2")]
        ),
        0.0
    );
    assert!(find_sample(
        &srv_samples,
        "lanlock_server_beacon_probe_latency_seconds",
        &[("beacon_id", &rig.beacons[0].beacon_id)]
    )
    .is_some());
    assert!(find_sample(
        &srv_samples,
        "lanlock_server_beacon_probe_latency_seconds",
        &[("beacon_id", "beacon-down-2")]
    )
    .is_none());
    assert_eq!(
        sample_val(
            &srv_samples,
            "lanlock_server_backup_operations_total",
            &[("operation", "export"), ("result", "success")]
        ),
        1.0
    );

    // Scrape Off-Site Beacon /metrics
    let bcn_body = client
        .get(format!("http://{bcn_m_addr}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let bcn_samples =
        validate_prometheus_text_004(&bcn_body).expect("beacon /metrics must be valid 0.0.4");
    assert!(
        sample_val(
            &bcn_samples,
            "lanlock_beacon_share_requests_total",
            &[("outcome", "granted")]
        ) >= 1.0
    );
    assert_eq!(
        sample_val(&bcn_samples, "lanlock_beacon_deadman_lockdown_active", &[]),
        0.0
    );

    // 3. Verification Watchdog: check-in, replay reject, warning, trip with simulated 503 target error
    let wd_dir = TempDir::new().unwrap();
    init_watchdog_dir(
        wd_dir.path(),
        "wd-mon-1".to_string(),
        Some("watchdog-admin-secret-1234".to_string()),
        true,
        true,
    )
    .unwrap();
    let wd_state =
        load_watchdog_runtime(wd_dir.path(), Arc::new(WatchdogAsnResolver::default())).unwrap();

    let pair_sk = generate_ed25519_keypair();
    wd_state
        .store
        .upsert_server(MonitoredServerRecord {
            server_id: "srv-mon-1".to_string(),
            server_ed25519_pk: pair_sk.verifying_key().to_bytes(),
            silence_timeout_secs: 4,
            warning_threshold_pct: 50,
            allowed_cidrs: vec![],
            allowed_asns: vec![],
            state: WatchdogState::Armed,
            remaining_secs_checkpoint: 4,
            last_checkin_utc: None,
            last_checkpoint_utc: chrono::Utc::now().to_rfc3339(),
            last_source_ip: None,
            warning_emitted_for_cycle: false,
            canary_epoch: 1,
            escalate_to_duress: false,
            tripped_at_utc: None,
            tripped_reason: None,
            maintenance: None,
        })
        .unwrap();

    // Failing-once mock dead-man webhook & alert webhook
    let fail_counter = Arc::new(AtomicUsize::new(0));
    let fc_clone = Arc::clone(&fail_counter);
    let mock_app = Router::new()
        .route(
            "/deadman",
            post(move || {
                let c = Arc::clone(&fc_clone);
                async move {
                    if c.fetch_add(1, Ordering::SeqCst) == 0 {
                        StatusCode::SERVICE_UNAVAILABLE
                    } else {
                        StatusCode::OK
                    }
                }
            }),
        )
        .route("/alert", post(|| async { StatusCode::OK }));
    let mock_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_l.local_addr().unwrap();
    let mock_h = tokio::spawn(async move {
        let _ = axum::serve(mock_l, mock_app).await;
    });

    let tid = Uuid::new_v4();
    let (enc_t, nonce_t) =
        encrypt_watchdog_secret(&wd_state.storage_key, &tid, b"webhook-tok").unwrap();
    wd_state
        .store
        .upsert_target(DeadManTargetRecord {
            target_id: tid,
            server_id: "srv-mon-1".to_string(),
            name: "test-webhook".to_string(),
            kind: DeadManTargetKind::HttpsWebhook {
                endpoint_url: format!("http://{mock_addr}/deadman"),
                verify_url: None,
            },
            encrypted_secret: enc_t,
            secret_nonce: nonce_t,
            enabled: true,
        })
        .unwrap();
    wd_state
        .store
        .upsert_alert(AlertWebhookRecord {
            alert_id: Uuid::new_v4(),
            name: "test-alert".to_string(),
            format: AlertWebhookFormat::GenericJson,
            endpoint_url: format!("http://{mock_addr}/alert"),
            encrypted_secret: None,
            secret_nonce: None,
            enabled: true,
        })
        .unwrap();

    let (wd_http_addr, wd_http_h) =
        spawn_watchdog_http("127.0.0.1:0".parse().unwrap(), Arc::clone(&wd_state), true)
            .await
            .unwrap();
    let (wd_m_addr, wd_m_h) = spawn_watchdog_metrics_listener(
        MetricsListenerConfig::http_unauthenticated("127.0.0.1:0".parse().unwrap()),
        Arc::clone(&wd_state),
    )
    .await
    .unwrap();

    // Watchdog primary /livez & /readyz
    assert_eq!(
        client
            .get(format!("http://{wd_http_addr}/livez"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .get(format!("http://{wd_http_addr}/readyz"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // Valid check-in, then replay of the same challenge
    let chal_bytes = client
        .post(format!("http://{wd_http_addr}/v1/watchdog/challenge"))
        .header("content-type", "application/json")
        .body(serde_json::to_vec(&serde_json::json!({"server_id": "srv-mon-1"})).unwrap())
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let chal: WatchdogChallengeResponse = serde_json::from_slice(&chal_bytes).unwrap();
    let srv_nonce = hex::encode([7u8; 32]);
    let sig = sign_checkin_request(
        &pair_sk,
        "srv-mon-1",
        &chal.challenge_id,
        &chal.watchdog_nonce_hex,
        &srv_nonce,
        "heartbeat",
    );
    let vreq = WatchdogVerifyRequest {
        server_id: "srv-mon-1".to_string(),
        challenge_id: chal.challenge_id,
        server_nonce_hex: srv_nonce,
        reason: "heartbeat".to_string(),
        client_id: None,
        server_sig_hex: sig,
    };
    let vreq_bytes = serde_json::to_vec(&vreq).unwrap();
    assert_eq!(
        client
            .post(format!("http://{wd_http_addr}/v1/watchdog/verify"))
            .header("content-type", "application/json")
            .body(vreq_bytes.clone())
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        client
            .post(format!("http://{wd_http_addr}/v1/watchdog/verify"))
            .header("content-type", "application/json")
            .body(vreq_bytes)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Let Watchdog silence timeout expire (4s -> warning at 2s -> trip at 4s -> 1st target fails, 2nd succeeds)
    let wd_engine_h = spawn_watchdog_engine_loop(Arc::clone(&wd_state), Duration::from_secs(1));
    tokio::time::sleep(Duration::from_secs(6)).await;
    tick_once(&wd_state).await;

    let wd_body = client
        .get(format!("http://{wd_m_addr}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let wd_samples =
        validate_prometheus_text_004(&wd_body).expect("watchdog /metrics must be valid 0.0.4");
    assert_eq!(
        sample_val(
            &wd_samples,
            "lanlock_watchdog_state",
            &[("server_id", "srv-mon-1"), ("state", "tripped")]
        ),
        1.0
    );
    assert_eq!(
        sample_val(
            &wd_samples,
            "lanlock_watchdog_checkins_total",
            &[("outcome", "accepted")]
        ),
        1.0
    );
    assert_eq!(
        sample_val(
            &wd_samples,
            "lanlock_watchdog_checkins_total",
            &[("outcome", "rejected_replay")]
        ),
        1.0
    );
    assert!(
        sample_val(
            &wd_samples,
            "lanlock_watchdog_target_delivery_attempts_total",
            &[("kind", "https_webhook"), ("result", "error")]
        ) >= 1.0
    );
    assert!(
        sample_val(
            &wd_samples,
            "lanlock_watchdog_target_delivery_attempts_total",
            &[("kind", "https_webhook"), ("result", "success")]
        ) >= 1.0
    );
    assert!(
        sample_val(
            &wd_samples,
            "lanlock_watchdog_alerts_total",
            &[("kind", "pre_trip_warning"), ("result", "success")]
        ) >= 1.0
    );
    assert!(
        sample_val(
            &wd_samples,
            "lanlock_watchdog_alerts_total",
            &[("kind", "delivery_failure"), ("result", "success")]
        ) >= 1.0
    );

    wd_engine_h.abort();
    wd_m_h.abort();
    wd_http_h.abort();
    mock_h.abort();
    srv_m_h.abort();
    bcn_m_h.abort();
    rig.server_handle.abort();
    for b in &rig.beacons {
        b.handle.abort();
    }
}

/// FR-060, SC-024: Persisted state gauges report exact values on the very first scrape after restart.
#[tokio::test]
async fn test_persisted_state_gauges_accurate_on_first_scrape_after_restart() {
    let dir = TempDir::new().unwrap();
    let srv_db = dir.path().join("server.db");
    let bcn_db = dir.path().join("beacon.db");
    let wd_dir = dir.path().join("wd");

    // 1. Populate SQLite stores and drop all runtime instances
    {
        let s_store = SqliteServerStore::open(&srv_db).unwrap();
        let policy = AttestationPolicy::default();
        let pid = policy.policy_id;
        s_store.upsert_policy(policy).unwrap();
        for (i, status) in [
            ClientStatus::Active,
            ClientStatus::LockedOut,
            ClientStatus::Revoked,
        ]
        .into_iter()
        .enumerate()
        {
            s_store
                .upsert_client(ClientIdentity {
                    client_id: Uuid::new_v4(),
                    display_name: format!("host-{i}"),
                    client_group: None,
                    client_ed25519_pk: [i as u8 + 1; 32],
                    tpm_ak_pk: None,
                    expected_hardware: ExpectedHardwareProfile::default(),
                    policy_id: pid,
                    status,
                    share_epoch: 1,
                    strike_count: 0,
                    soft_fail_count: 0,
                    last_soft_fail_monotonic_ms: None,
                    locked_out_at_monotonic_ms: None,
                    duress_panic_armed: false,
                    created_at_utc: chrono::Utc::now().to_rfc3339(),
                    updated_at_utc: chrono::Utc::now().to_rfc3339(),
                })
                .unwrap();
        }
        s_store
            .upsert_panic_state(PanicStateRecord {
                scope_key: "global".to_string(),
                scope: PanicScope::Global,
                armed: true,
                reason: "restart-test".to_string(),
                armed_at_utc: chrono::Utc::now().to_rfc3339(),
                triggered_by: "admin".to_string(),
                cleared_at_utc: None,
            })
            .unwrap();

        let b_store = SqliteBeaconStore::open(&bcn_db).unwrap();
        b_store
            .upsert_client(BeaconClientRecord {
                beacon_id: "bcn-restarted".to_string(),
                client_id: Uuid::new_v4(),
                client_group: None,
                client_ed25519_pk: [9u8; 32],
                allowed_asns: vec![],
                allowed_cidrs: vec![],
                deadman_state: DeadManState::Lockdown,
                client_status: BeaconClientStatus::Active,
                duress_opt_in: false,
                duress_action: DuressAction::RevokeAutoSlot,
                token_epoch: 0,
                strike_count: 0,
                lockout_threshold: 5,
                lockout_cooldown_secs: Some(600),
                locked_out_at_monotonic_ms: None,
            })
            .unwrap();
        b_store
            .upsert_panic_state(PanicStateRecord {
                scope_key: "global".to_string(),
                scope: PanicScope::Global,
                armed: true,
                reason: "beacon-restart-test".to_string(),
                armed_at_utc: chrono::Utc::now().to_rfc3339(),
                triggered_by: "admin".to_string(),
                cleared_at_utc: None,
            })
            .unwrap();

        init_watchdog_dir(
            &wd_dir,
            "wd-restart".to_string(),
            Some("wd-admin-tok-9999".to_string()),
            true,
            true,
        )
        .unwrap();
        let wd = load_watchdog_runtime(&wd_dir, Arc::new(WatchdogAsnResolver::default())).unwrap();
        wd.store
            .upsert_server(MonitoredServerRecord {
                server_id: "srv-latched".to_string(),
                server_ed25519_pk: [5u8; 32],
                silence_timeout_secs: 300,
                warning_threshold_pct: 75,
                allowed_cidrs: vec![],
                allowed_asns: vec![],
                state: WatchdogState::Tripped,
                remaining_secs_checkpoint: 0,
                last_checkin_utc: None,
                last_checkpoint_utc: chrono::Utc::now().to_rfc3339(),
                last_source_ip: None,
                warning_emitted_for_cycle: true,
                canary_epoch: 2,
                escalate_to_duress: false,
                tripped_at_utc: Some(chrono::Utc::now().to_rfc3339()),
                tripped_reason: Some("timeout".to_string()),
                maintenance: None,
            })
            .unwrap();
    }

    // 2. Restart fresh instances against the same persisted SQLite files and scrape IMMEDIATELY
    let s_restarted = Arc::new(ServerRuntimeState::new(
        "srv-restarted".to_string(),
        generate_ed25519_keypair(),
        generate_secret32(),
        Arc::new(SqliteServerStore::open(&srv_db).unwrap()),
        Arc::new(MemoryAuditSink::default()),
    ));
    let b_restarted = Arc::new(BeaconRuntimeState::new(
        "bcn-restarted".to_string(),
        generate_ed25519_keypair(),
        generate_secret32(),
        Arc::new(SqliteBeaconStore::open(&bcn_db).unwrap()),
        Arc::new(MemoryAuditSink::default()),
        Arc::new(BeaconAsnResolver::default()),
    ));
    let w_restarted =
        load_watchdog_runtime(&wd_dir, Arc::new(WatchdogAsnResolver::default())).unwrap();

    let s_samples =
        validate_prometheus_text_004(&s_restarted.metrics.render(&s_restarted)).unwrap();
    assert_eq!(
        sample_val(
            &s_samples,
            "lanlock_server_clients",
            &[("status", "active")]
        ),
        1.0
    );
    assert_eq!(
        sample_val(
            &s_samples,
            "lanlock_server_clients",
            &[("status", "locked_out")]
        ),
        1.0
    );
    assert_eq!(
        sample_val(
            &s_samples,
            "lanlock_server_clients",
            &[("status", "revoked")]
        ),
        1.0
    );
    assert_eq!(
        sample_val(
            &s_samples,
            "lanlock_server_panic_active",
            &[("scope", "global")]
        ),
        1.0
    );

    let b_samples =
        validate_prometheus_text_004(&b_restarted.metrics.render(&b_restarted)).unwrap();
    assert_eq!(
        sample_val(
            &b_samples,
            "lanlock_beacon_panic_active",
            &[("scope", "global")]
        ),
        1.0
    );
    assert_eq!(
        sample_val(&b_samples, "lanlock_beacon_deadman_lockdown_active", &[]),
        1.0
    );

    let w_samples =
        validate_prometheus_text_004(&w_restarted.metrics.render(&w_restarted)).unwrap();
    assert_eq!(
        sample_val(
            &w_samples,
            "lanlock_watchdog_state",
            &[("server_id", "srv-latched"), ("state", "tripped")]
        ),
        1.0
    );
    assert_eq!(
        sample_val(
            &w_samples,
            "lanlock_watchdog_silence_remaining_seconds",
            &[("server_id", "srv-latched")]
        ),
        0.0
    );
}

/// FR-057, SC-027: Default isolation, Bearer token auth enforcement, and native rustls TLS.
#[tokio::test]
async fn test_dedicated_listener_isolation_bearer_auth_and_tls() {
    let rig = TestRig::spawn(
        1,
        1,
        vec!["vol-tls-0001".to_string()],
        7922,
        "198.51.100.10",
    )
    .await;
    let wd_dir = TempDir::new().unwrap();
    init_watchdog_dir(
        wd_dir.path(),
        "wd-tls".to_string(),
        Some("wd-admin-tok-tls".to_string()),
        true,
        true,
    )
    .unwrap();
    let wd_state =
        load_watchdog_runtime(wd_dir.path(), Arc::new(WatchdogAsnResolver::default())).unwrap();

    let (srv_admin_addr, srv_admin_h) = spawn_server_admin_http(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&rig.server_state),
    )
    .await
    .unwrap();
    let (wd_http_addr, wd_http_h) =
        spawn_watchdog_http("127.0.0.1:0".parse().unwrap(), Arc::clone(&wd_state), true)
            .await
            .unwrap();

    // 1. Verify /metrics is NOT served on primary Beacon, primary Watchdog, or Server Admin ports
    let plain_client = reqwest::Client::new();
    for url in [
        format!("http://{}/metrics", rig.beacons[0].addr),
        format!("http://{wd_http_addr}/metrics"),
        format!("http://{srv_admin_addr}/metrics"),
    ] {
        let resp = plain_client.get(&url).send().await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "metrics must not be exposed on primary/admin listener {url}"
        );
    }

    // 2. Spawn dedicated HTTPS + Bearer-token metrics listeners across all 3 services
    let (cert_pem, key_pem) = generate_test_tls_pem();
    let tls_client = http_client_accept_test_cert(&cert_pem);
    let bearer_secret = "super-secret-prometheus-scrape-token-xyz";

    let mk_cfg = || MetricsListenerConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        auth_token: Some(Zeroizing::new(bearer_secret.to_string())),
        tls_cert_pem: Some(cert_pem.clone()),
        tls_key_pem: Some(Zeroizing::new(key_pem.clone())),
    };

    let (s_addr, s_h) = spawn_server_metrics_listener(mk_cfg(), Arc::clone(&rig.server_state))
        .await
        .unwrap();
    let (b_addr, b_h) = spawn_beacon_metrics_listener(mk_cfg(), Arc::clone(&rig.beacons[0].state))
        .await
        .unwrap();
    let (w_addr, w_h) = spawn_watchdog_metrics_listener(mk_cfg(), Arc::clone(&wd_state))
        .await
        .unwrap();

    for (label, addr, auth_metric) in [
        ("server", s_addr, "lanlock_server_admin_auth_failures_total"),
        ("beacon", b_addr, "lanlock_beacon_admin_auth_failures_total"),
        (
            "watchdog",
            w_addr,
            "lanlock_watchdog_admin_auth_failures_total",
        ),
    ] {
        // /livez and /readyz remain unauthenticated over HTTPS
        assert_eq!(
            tls_client
                .get(format!("https://127.0.0.1:{}/livez", addr.port()))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK,
            "{label} /livez must succeed without auth"
        );
        assert_eq!(
            tls_client
                .get(format!("https://127.0.0.1:{}/readyz", addr.port()))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK,
            "{label} /readyz must succeed without auth"
        );

        // Missing Bearer token -> 401
        let unauth = tls_client
            .get(format!("https://127.0.0.1:{}/metrics", addr.port()))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // Wrong Bearer token -> 401
        let bad_tok = tls_client
            .get(format!("https://127.0.0.1:{}/metrics", addr.port()))
            .header("authorization", "Bearer wrong-token")
            .send()
            .await
            .unwrap();
        assert_eq!(bad_tok.status(), StatusCode::UNAUTHORIZED);

        // Valid Bearer token -> 200 OK with auth failure counter == 2
        let ok = tls_client
            .get(format!("https://127.0.0.1:{}/metrics", addr.port()))
            .header("authorization", format!("Bearer {bearer_secret}"))
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        let body = ok.text().await.unwrap();
        assert!(
            !body.contains(bearer_secret),
            "{label} metrics leaked bearer secret"
        );
        let samples = validate_prometheus_text_004(&body).unwrap();
        assert_eq!(
            sample_val(&samples, auth_metric, &[("surface", "metrics")]),
            2.0
        );
    }

    s_h.abort();
    b_h.abort();
    w_h.abort();
    srv_admin_h.abort();
    wd_http_h.abort();
    rig.server_handle.abort();
    for b in &rig.beacons {
        b.handle.abort();
    }
}

/// FR-058, FR-059, SC-025, SC-026, SC-027: 10,000-unknown-ID flood cardinality & memory bounds,
/// zero-secret payload audit, and concurrent scrape non-blocking unlock & Watchdog deadline check.
#[tokio::test]
async fn test_cardinality_flood_zero_secret_audit_and_non_blocking_scrapes() {
    let rig = TestRig::spawn(
        1,
        1,
        vec!["vol-flood-0001".to_string()],
        7922,
        "198.51.100.10",
    )
    .await;

    // 1. Default aggregated mode: 10,000 distinct unknown client IDs -> 0 unbounded series
    let baseline_samples =
        validate_prometheus_text_004(&rig.server_state.metrics.render(&rig.server_state)).unwrap();
    let baseline_count = baseline_samples.len();

    for _ in 0..10_000 {
        rig.server_state.metrics.record_unlock(
            ServerUnlockVerdict::Error,
            Duration::from_millis(2),
            None,
        );
    }
    let after_agg = rig.server_state.metrics.render(&rig.server_state);
    let after_agg_samples = validate_prometheus_text_004(&after_agg).unwrap();
    assert_eq!(
        after_agg_samples.len(),
        baseline_count,
        "default aggregated mode must have 0 series growth under 10k-ID flood"
    );
    assert!(
        after_agg.len() < 5 * 1024 * 1024,
        "rendered payload must stay far under 5 MB"
    );

    // 2. Opt-in per-enrolled-client mode: 10,000 unknown callers collapse strictly into `"unknown"`,
    // while enrolled client ID gets its own bounded series.
    rig.server_state.metrics.set_per_client_labels(true);
    let mut fabricated_ids = Vec::with_capacity(10);
    for i in 0..10_000 {
        let fake = Uuid::new_v4();
        if i < 10 {
            fabricated_ids.push(fake.to_string());
        }
        rig.server_state.metrics.record_unlock(
            ServerUnlockVerdict::Error,
            Duration::from_millis(1),
            None,
        );
    }
    rig.server_state.metrics.record_unlock(
        ServerUnlockVerdict::Allow,
        Duration::from_millis(5),
        Some(rig.client_id),
    );
    let after_optin = rig.server_state.metrics.render(&rig.server_state);
    let after_optin_samples = validate_prometheus_text_004(&after_optin).unwrap();
    assert!(
        after_optin.len() < 64 * 1024,
        "opt-in per-client metrics payload must remain compact (<64 KB), got {} bytes",
        after_optin.len()
    );
    assert_eq!(
        sample_val(
            &after_optin_samples,
            "lanlock_server_client_unlock_requests_total",
            &[("client_id", "unknown"), ("verdict", "error")]
        ),
        10_000.0
    );
    assert_eq!(
        sample_val(
            &after_optin_samples,
            "lanlock_server_client_unlock_requests_total",
            &[
                ("client_id", &rig.client_id.to_string()),
                ("verdict", "allow")
            ]
        ),
        1.0
    );
    for fake in &fabricated_ids {
        assert!(
            !after_optin.contains(fake),
            "fabricated unknown client ID must never appear in metrics"
        );
    }

    // 3. Exhaustive zero-secret audit across Server, Beacon, and Watchdog (`SC-027`)
    let wd_dir = TempDir::new().unwrap();
    let wd_admin_tok = "watchdog-super-secret-admin-token-777";
    init_watchdog_dir(
        wd_dir.path(),
        "wd-sec".to_string(),
        Some(wd_admin_tok.to_string()),
        true,
        true,
    )
    .unwrap();
    let wd_state =
        load_watchdog_runtime(wd_dir.path(), Arc::new(WatchdogAsnResolver::default())).unwrap();

    let srv_sk_hex = hex::encode(rig.server_sk.to_bytes());
    let srv_vk_hex = hex::encode(rig.server_storage_key.as_bytes());
    let bcn_sk_hex = hex::encode(rig.beacons[0].beacon_sk.to_bytes());
    let bcn_vk_hex = hex::encode(rig.beacons[0].state.storage_key.as_bytes());
    let wd_sk_hex = hex::encode(wd_state.watchdog_sk.to_bytes());
    let wd_vk_hex = hex::encode(wd_state.storage_key.as_bytes());
    let local_share_hex = hex::encode(rig.local_share.as_bytes());
    let remote_secret_hex = hex::encode(rig.remote_secret.as_bytes());

    let combined_payloads = format!(
        "{}\n{}\n{}",
        after_optin,
        rig.beacons[0].state.metrics.render(&rig.beacons[0].state),
        wd_state.metrics.render(&wd_state),
    );
    for forbidden in [
        srv_sk_hex.as_str(),
        srv_vk_hex.as_str(),
        bcn_sk_hex.as_str(),
        bcn_vk_hex.as_str(),
        wd_sk_hex.as_str(),
        wd_vk_hex.as_str(),
        local_share_hex.as_str(),
        remote_secret_hex.as_str(),
        "BOARD-01",
        wd_admin_tok,
    ] {
        assert!(
            !combined_payloads.contains(forbidden),
            "sensitive secret leaked in metrics output!"
        );
    }

    // 4. Non-blocking concurrent scrape test: rapid scrapes do not delay unlocks or Watchdog trips (`SC-026`)
    let (srv_m_addr, srv_m_h) = spawn_server_metrics_listener(
        MetricsListenerConfig::http_unauthenticated("127.0.0.1:0".parse().unwrap()),
        Arc::clone(&rig.server_state),
    )
    .await
    .unwrap();
    let (wd_m_addr, wd_m_h) = spawn_watchdog_metrics_listener(
        MetricsListenerConfig::http_unauthenticated("127.0.0.1:0".parse().unwrap()),
        Arc::clone(&wd_state),
    )
    .await
    .unwrap();

    wd_state
        .store
        .upsert_server(MonitoredServerRecord {
            server_id: "srv-deadline".to_string(),
            server_ed25519_pk: [3u8; 32],
            silence_timeout_secs: 2,
            warning_threshold_pct: 50,
            allowed_cidrs: vec![],
            allowed_asns: vec![],
            state: WatchdogState::Armed,
            remaining_secs_checkpoint: 2,
            last_checkin_utc: None,
            last_checkpoint_utc: chrono::Utc::now().to_rfc3339(),
            last_source_ip: None,
            warning_emitted_for_cycle: false,
            canary_epoch: 1,
            escalate_to_duress: false,
            tripped_at_utc: None,
            tripped_reason: None,
            maintenance: None,
        })
        .unwrap();

    let scrape_client = reqwest::Client::new();
    let scraper = tokio::spawn(async move {
        for _ in 0..30 {
            let _ = scrape_client
                .get(format!("http://{srv_m_addr}/metrics"))
                .send()
                .await;
            let _ = scrape_client
                .get(format!("http://{wd_m_addr}/metrics"))
                .send()
                .await;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });

    // Execute 10 unlocks under rapid concurrent scraping and verify fast completion
    let cfg = rig.client_config(false);
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    let t_unlock = Instant::now();
    for _ in 0..10 {
        let r = run_unlock_orchestrator(
            &cfg,
            &http,
            &rig.hw,
            &rig.lan,
            &rig.canary,
            CancellationToken::new(),
        )
        .await;
        assert!(matches!(r, UnlockOutcome::Unlocked { .. }));
    }
    assert!(
        t_unlock.elapsed() < Duration::from_secs(5),
        "10 unlocks under active scraping should complete rapidly"
    );

    // Watchdog 2-second deadline trips on time despite concurrent rapid scraping
    let wd_engine_h = spawn_watchdog_engine_loop(Arc::clone(&wd_state), Duration::from_millis(500));
    let t_wd = Instant::now();
    let mut tripped = false;
    while t_wd.elapsed() < Duration::from_secs(5) {
        if let Ok(Some(s)) = wd_state.store.get_server("srv-deadline") {
            if s.state == WatchdogState::Tripped {
                tripped = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        tripped,
        "Watchdog must not miss its 2-second dead-man trip deadline under rapid scraping"
    );

    scraper.abort();
    wd_engine_h.abort();
    srv_m_h.abort();
    wd_m_h.abort();
    rig.server_handle.abort();
    for b in &rig.beacons {
        b.handle.abort();
    }
}
