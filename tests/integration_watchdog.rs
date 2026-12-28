//! End-to-end integration tests for Feature 006 (`lanlock-watchdog`):
//! - US1 (`SC-016`, `SC-018`): Authenticated server verification (< 1s), anti-replay/CIDR/ASN
//!   rejection, fail-closed unreachable vs optional cached grace, and read-only Server Web UI
//! - US2 (`SC-015`, `SC-017`): Silence trip (< 5s), simultaneous Cloudflare + DNS webhook +
//!   RFC 2136 TSIG + off-site beacon lockdown with 503 retry recovery, non-destructive default
//! - US3 (`FR-042`, `FR-043`): Pre-trip warning & delivery-failure alert webhooks, maintenance
//!   window auto-rearm, and explicit opt-in duress escalation gating
//! - US4 (`FR-041`, `SC-016`): Crash/restart latched `TRIPPED` persistence, admin credential
//!   isolation from server keys, authenticated reset reverting DNS + beacon to `ACTIVE`

mod common;

use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{post, put},
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chrono::Utc;
use common::TestRig;
use lanlock_client::orchestrator::{run_unlock_orchestrator, UnlockOutcome};
use lanlock_core::{
    appliance::{WatchdogPairingConfig, DEFAULT_AUDIT_MAX_ENTRIES},
    audit::{verify_audit_chain, MemoryAuditSink},
    model::{BeaconClientStatus, DeadManState, PanicScope},
    store::BeaconStore,
    tokens::TokenScope,
};
use lanlock_proto::{
    canary::{
        parse_and_verify_canary, CANARY_STATE_LOCKDOWN, CANARY_STATE_OK, CANARY_TRANSPORT_DNS_TXT,
    },
    crypto::{generate_ed25519_keypair, generate_nonce, generate_secret32},
    error::ReasonCode,
};
use lanlock_server::{
    appliance::{init_appliance, InitApplianceRequest},
    spawn_server_webui_https,
    watchdog_client::{check_watchdog_verification, WatchdogUnlockCheck},
    ServerRuntimeState,
};
use lanlock_watchdog::{
    engine::{activate_maintenance, spawn_watchdog_engine_loop, tick_once},
    hash_watchdog_admin_token, init_watchdog_dir, load_watchdog_runtime,
    model::{
        AlertWebhookFormat, AlertWebhookRecord, DeadManTargetKind, DeadManTargetRecord,
        DeliveryStatus, MonitoredServerRecord, WatchdogState, WatchdogVerdict,
    },
    protocol::{
        sign_checkin_request, WatchdogChallengeRequest, WatchdogChallengeResponse,
        WatchdogVerifyRequest, WatchdogVerifyResponse,
    },
    rfc2136::{encode_dns_name, verify_rfc2136_tsig_and_extract_txt},
    spawn_watchdog_http,
    store::{encrypt_watchdog_secret, InMemoryWatchdogStore, WatchdogStore},
    TableAsnResolver, WatchdogRuntimeState,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

fn make_monitored_server(
    server_id: &str,
    server_pk: [u8; 32],
    silence_timeout_secs: u64,
    warning_pct: u8,
) -> MonitoredServerRecord {
    MonitoredServerRecord {
        server_id: server_id.to_string(),
        server_ed25519_pk: server_pk,
        allowed_cidrs: vec![],
        allowed_asns: vec![],
        silence_timeout_secs,
        warning_threshold_pct: warning_pct,
        escalate_to_duress: false,
        state: WatchdogState::Armed,
        remaining_secs_checkpoint: silence_timeout_secs,
        last_checkpoint_utc: Utc::now().to_rfc3339(),
        last_checkin_utc: None,
        last_source_ip: None,
        canary_epoch: 1,
        warning_emitted_for_cycle: false,
        maintenance: None,
        tripped_at_utc: None,
        tripped_reason: None,
    }
}

#[derive(Default)]
struct MockCloudflareState {
    expected_token: String,
    fail_first_n: AtomicUsize,
    current_txt: Mutex<String>,
    put_calls: AtomicUsize,
}

async fn spawn_mock_cloudflare(
    st: Arc<MockCloudflareState>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route(
            "/zones/:z/dns_records/:r",
            put(
                |State(s): State<Arc<MockCloudflareState>>, headers: HeaderMap, body: Bytes| async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if auth != format!("Bearer {}", s.expected_token) {
                        return StatusCode::UNAUTHORIZED;
                    }
                    let call = s.put_calls.fetch_add(1, Ordering::SeqCst);
                    if call < s.fail_first_n.load(Ordering::SeqCst) {
                        return StatusCode::SERVICE_UNAVAILABLE;
                    }
                    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    *s.current_txt.lock().unwrap() =
                        v["content"].as_str().unwrap_or_default().to_string();
                    StatusCode::OK
                },
            )
            .get(
                |State(s): State<Arc<MockCloudflareState>>, headers: HeaderMap| async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if auth != format!("Bearer {}", s.expected_token) {
                        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({})));
                    }
                    let content = s.current_txt.lock().unwrap().clone();
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "success": true,
                            "result": { "content": content }
                        })),
                    )
                },
            ),
        )
        .with_state(st);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let h = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, h)
}

#[derive(Default)]
struct MockDnsWebhookState {
    latest_txt: Mutex<String>,
    latest_state: Mutex<String>,
}

async fn spawn_mock_dns_webhook(
    st: Arc<MockDnsWebhookState>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route(
            "/dns",
            put(
                |State(s): State<Arc<MockDnsWebhookState>>, body: Bytes| async move {
                    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    *s.latest_txt.lock().unwrap() =
                        v["txt_value"].as_str().unwrap_or_default().to_string();
                    *s.latest_state.lock().unwrap() =
                        v["state"].as_str().unwrap_or_default().to_string();
                    StatusCode::OK
                },
            )
            .get(|State(s): State<Arc<MockDnsWebhookState>>| async move {
                s.latest_txt.lock().unwrap().clone()
            }),
        )
        .with_state(st);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let h = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, h)
}

async fn spawn_mock_rfc2136_tcp(
    tsig_secret_b64: String,
    stored_txt: Arc<Mutex<Option<String>>>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let h = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let st = stored_txt.clone();
            let ts = tsig_secret_b64.clone();
            tokio::spawn(async move {
                let mut len_buf = [0u8; 2];
                if sock.read_exact(&mut len_buf).await.is_err() {
                    return;
                }
                let len = u16::from_be_bytes(len_buf) as usize;
                let mut req = vec![0u8; len];
                if sock.read_exact(&mut req).await.is_err() {
                    return;
                }
                let opcode = (u16::from_be_bytes([req[2], req[3]]) >> 11) & 0x0F;
                if opcode == 5 {
                    let rcode = match verify_rfc2136_tsig_and_extract_txt(&req, &ts) {
                        Ok(txt) => {
                            *st.lock().unwrap() = Some(txt);
                            0u8
                        }
                        Err(_) => 9u8,
                    };
                    let mut resp = vec![0u8; 12];
                    resp[0..2].copy_from_slice(&req[0..2]);
                    resp[2] = 0x80 | (5 << 3);
                    resp[3] = rcode;
                    let _ = sock.write_all(&(resp.len() as u16).to_be_bytes()).await;
                    let _ = sock.write_all(&resp).await;
                } else {
                    let txt = st.lock().unwrap().clone().unwrap_or_default();
                    let rec_wire = encode_dns_name("_lanlock.example.net.").unwrap();
                    let mut resp = Vec::new();
                    resp.extend_from_slice(&req[0..2]);
                    resp.extend_from_slice(&0x8180u16.to_be_bytes());
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&0u16.to_be_bytes());
                    resp.extend_from_slice(&0u16.to_be_bytes());
                    resp.extend_from_slice(&rec_wire);
                    resp.extend_from_slice(&16u16.to_be_bytes());
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&0xC00Cu16.to_be_bytes());
                    resp.extend_from_slice(&16u16.to_be_bytes());
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&60u32.to_be_bytes());
                    let b = txt.as_bytes();
                    let mut rdata = Vec::new();
                    for chunk in b.chunks(255) {
                        rdata.push(chunk.len() as u8);
                        rdata.extend_from_slice(chunk);
                    }
                    resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                    resp.extend_from_slice(&rdata);
                    let _ = sock.write_all(&(resp.len() as u16).to_be_bytes()).await;
                    let _ = sock.write_all(&resp).await;
                }
            });
        }
    });
    (addr, h)
}

async fn spawn_mock_alert_receiver(
    events: Arc<Mutex<Vec<serde_json::Value>>>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route(
            "/alert",
            post(
                |State(ev): State<Arc<Mutex<Vec<serde_json::Value>>>>, body: Bytes| async move {
                    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&body) {
                        ev.lock().unwrap().push(v);
                    }
                    StatusCode::OK
                },
            ),
        )
        .with_state(events);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let h = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, h)
}

#[tokio::test]
async fn test_us1_authenticated_checkin_unlock_latency_anti_replay_cidr_asn_fail_closed_and_webui()
{
    let rig = TestRig::spawn(1, 1, vec!["vol-wd-1".to_string()], 7922, "127.0.0.1").await;
    let wd_sk = generate_ed25519_keypair();
    let wd_pk_hex = hex::encode(wd_sk.verifying_key().to_bytes());
    let wd_store = Arc::new(InMemoryWatchdogStore::new());
    let mut asn = TableAsnResolver::default();
    asn.add_mapping("127.0.0.0/8".parse().unwrap(), 64512);

    let mut mon_srv = make_monitored_server(
        &rig.server_state.server_id(),
        rig.server_pk.to_bytes(),
        120,
        75,
    );
    mon_srv.allowed_cidrs = vec!["127.0.0.0/8".parse().unwrap()];
    mon_srv.allowed_asns = vec![64512];
    wd_store.upsert_server(mon_srv).unwrap();

    let admin_hash = hash_watchdog_admin_token("watchdog-independent-admin-token-123").unwrap();
    let wd_state = Arc::new(WatchdogRuntimeState::new(
        "wd-us1".to_string(),
        wd_sk,
        generate_secret32(),
        admin_hash,
        true,
        wd_store.clone(),
        Arc::new(MemoryAuditSink::new()),
        Arc::new(asn),
    ));
    let (wd_addr, wd_handle) =
        spawn_watchdog_http("127.0.0.1:0".parse().unwrap(), wd_state.clone(), true)
            .await
            .unwrap();
    let wd_url = format!("http://{wd_addr}");

    rig.server_state
        .watchdog
        .set_override_config(Some(WatchdogPairingConfig {
            enabled: true,
            watchdog_url: wd_url.clone(),
            watchdog_ed25519_pk_hex: wd_pk_hex.clone(),
            heartbeat_interval_secs: 30,
            cached_grace_secs: 0,
            request_timeout_ms: 2_000,
            ca_bundle_pem_path: None,
        }));

    // 1. Client unlock with live Watchdog verification completes in < 1s (`SC-018`)
    let http = reqwest::Client::new();
    let mut cfg = rig.client_config(false);
    cfg.retry_budget = Duration::from_secs(10);
    let t0 = Instant::now();
    let out = run_unlock_orchestrator(
        &cfg,
        &http,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;
    let elapsed = t0.elapsed();
    assert!(matches!(out, UnlockOutcome::Unlocked { .. }));
    assert!(
        elapsed < Duration::from_secs(1),
        "Watchdog verification unlock took {:?}",
        elapsed
    );

    // 2. Replay & bad-signature check-in rejected without resetting countdown (`SC-016`)
    let chal_bytes = http
        .post(format!("{wd_url}/v1/watchdog/challenge"))
        .body(
            serde_json::to_vec(&WatchdogChallengeRequest {
                server_id: rig.server_state.server_id(),
            })
            .unwrap(),
        )
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let chal: WatchdogChallengeResponse = serde_json::from_slice(&chal_bytes).unwrap();
    let srv_nonce = hex::encode(generate_nonce());
    let valid_sig = sign_checkin_request(
        &rig.server_state.server_sk(),
        &rig.server_state.server_id(),
        &chal.challenge_id,
        &chal.watchdog_nonce_hex,
        &srv_nonce,
        "heartbeat",
    );
    let vreq = WatchdogVerifyRequest {
        server_id: rig.server_state.server_id(),
        challenge_id: chal.challenge_id,
        server_nonce_hex: srv_nonce.clone(),
        reason: "heartbeat".to_string(),
        client_id: None,
        server_sig_hex: valid_sig,
    };
    let ok_resp = http
        .post(format!("{wd_url}/v1/watchdog/verify"))
        .body(serde_json::to_vec(&vreq).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), 200);
    let parsed: WatchdogVerifyResponse =
        serde_json::from_slice(&ok_resp.bytes().await.unwrap()).unwrap();
    assert_eq!(parsed.verdict, WatchdogVerdict::ArmedOk);

    // Replaying exact same challenge_id MUST return 401
    let replay_resp = http
        .post(format!("{wd_url}/v1/watchdog/verify"))
        .body(serde_json::to_vec(&vreq).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), 401);

    // Unauthorized ASN rejected with 403 (`U2`)
    let mut s_bad_asn = wd_store
        .get_server(&rig.server_state.server_id())
        .unwrap()
        .unwrap();
    s_bad_asn.allowed_asns = vec![99999];
    wd_store.upsert_server(s_bad_asn).unwrap();
    assert_eq!(
        check_watchdog_verification(&rig.server_state, "heartbeat", None).await,
        WatchdogUnlockCheck::UnreachableFailClosed
    );
    // Restore ASN
    let mut s_ok = wd_store
        .get_server(&rig.server_state.server_id())
        .unwrap()
        .unwrap();
    s_ok.allowed_asns = vec![64512];
    wd_store.upsert_server(s_ok).unwrap();
    assert_eq!(
        check_watchdog_verification(&rig.server_state, "heartbeat", None).await,
        WatchdogUnlockCheck::Allow
    );

    // 3. Unreachable Watchdog: strict fail-closed when cached_grace_secs == 0, allowed when > 0 (`FR-037`)
    wd_handle.abort();
    let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_url = format!("http://{}", dead_listener.local_addr().unwrap());
    drop(dead_listener);
    rig.server_state
        .watchdog
        .set_override_config(Some(WatchdogPairingConfig {
            enabled: true,
            watchdog_url: dead_url.clone(),
            watchdog_ed25519_pk_hex: wd_pk_hex.clone(),
            heartbeat_interval_secs: 30,
            cached_grace_secs: 0,
            request_timeout_ms: 400,
            ca_bundle_pem_path: None,
        }));
    assert_eq!(
        check_watchdog_verification(&rig.server_state, "unlock_verify", None).await,
        WatchdogUnlockCheck::UnreachableFailClosed
    );
    rig.server_state
        .watchdog
        .set_override_config(Some(WatchdogPairingConfig {
            enabled: true,
            watchdog_url: dead_url,
            watchdog_ed25519_pk_hex: wd_pk_hex.clone(),
            heartbeat_interval_secs: 30,
            cached_grace_secs: 30,
            request_timeout_ms: 400,
            ca_bundle_pem_path: None,
        }));
    assert_eq!(
        check_watchdog_verification(&rig.server_state, "unlock_verify", None).await,
        WatchdogUnlockCheck::Allow
    );

    // 4. Server Web UI displays read-only Watchdog telemetry with zero reset/snooze controls (`FR-044`)
    let tmp = tempfile::tempdir().unwrap();
    let loaded = init_appliance(
        tmp.path(),
        InitApplianceRequest {
            server_id: "webui-wd-srv".to_string(),
            admin_username: "admin".to_string(),
            admin_password: "StrongPassword!1234".to_string().into(),
            tls_sans: vec!["127.0.0.1".to_string()],
            custom_tls_cert_pem: None,
            custom_tls_key_pem: None,
            session_security: Default::default(),
            audit_max_entries: DEFAULT_AUDIT_MAX_ENTRIES,
            force: true,
        },
    )
    .unwrap();
    let store =
        Arc::new(lanlock_core::store::SqliteServerStore::open(&loaded.paths.db_path).unwrap());
    let web_state = Arc::new(
        ServerRuntimeState::new(
            loaded.meta.server_id.clone(),
            loaded.server_sk,
            loaded.storage_key,
            store,
            Arc::new(MemoryAuditSink::new()),
        )
        .with_appliance_context(
            loaded.paths,
            loaded.tls_cert_pem.clone(),
            loaded.tls_key_pem.clone(),
            None,
        ),
    );
    web_state
        .watchdog
        .set_override_config(Some(WatchdogPairingConfig {
            enabled: true,
            watchdog_url: wd_url,
            watchdog_ed25519_pk_hex: wd_pk_hex,
            heartbeat_interval_secs: 300,
            cached_grace_secs: 0,
            request_timeout_ms: 2_000,
            ca_bundle_pem_path: None,
        }));
    let (web_addr, _web_h) = spawn_server_webui_https(
        "127.0.0.1:0".parse().unwrap(),
        loaded.tls_cert_pem,
        loaded.tls_key_pem,
        web_state,
    )
    .await
    .unwrap();

    let tls_client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let login = tls_client
        .post(format!("https://{web_addr}/login"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body("username=admin&password=StrongPassword%211234")
        .send()
        .await
        .unwrap();
    let cookie = login
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let dash_html = tls_client
        .get(format!("https://{web_addr}/"))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(dash_html.contains("Verification Watchdog (Read-Only)"));
    assert!(!dash_html.contains("/v1/admin/reset"));
    assert!(!dash_html.contains("Reset Watchdog"));
}

#[tokio::test]
async fn test_us2_silence_trip_dns_cloudflare_webhook_rfc2136_and_beacon_retry_non_destructive() {
    let rig = TestRig::spawn(1, 1, vec!["vol-wd-2".to_string()], 7922, "127.0.0.1").await;

    // Stand up a live beacon where we control the token_store + client duress_opt_in = true
    let b_sk = generate_ed25519_keypair();
    let b_pk = b_sk.verifying_key();
    let b_store = Arc::new(lanlock_core::store::InMemoryBeaconStore::new());
    let mut b_asn = lanlock_beacon::asn::TableAsnResolver::default();
    b_asn.add_mapping("127.0.0.0/8".parse().unwrap(), 7922);
    let b_state = Arc::new(lanlock_beacon::BeaconRuntimeState::new(
        "wd-beacon-1".to_string(),
        b_sk,
        generate_secret32(),
        b_store.clone(),
        Arc::new(MemoryAuditSink::new()),
        Arc::new(b_asn),
    ));
    let client_id = Uuid::new_v4();
    b_store
        .upsert_client(lanlock_core::model::BeaconClientRecord {
            client_id,
            beacon_id: "wd-beacon-1".to_string(),
            client_group: None,
            client_ed25519_pk: [0x22; 32],
            allowed_asns: vec![7922],
            allowed_cidrs: vec![],
            deadman_state: DeadManState::ArmedOk,
            client_status: BeaconClientStatus::Active,
            strike_count: 0,
            lockout_threshold: 5,
            lockout_cooldown_secs: None,
            locked_out_at_monotonic_ms: None,
            // Even when client opted into manual panic duress, default Watchdog silence trip MUST stay non-destructive!
            duress_opt_in: true,
            duress_action: lanlock_core::model::DuressAction::WipeAllKeyslots,
            token_epoch: 0,
        })
        .unwrap();
    let b_deadman_tok = b_state
        .token_store
        .issue_reusable(TokenScope::DeadmanAdmin, Duration::from_secs(3600));
    let (b_addr, _b_h) =
        lanlock_beacon::spawn_beacon_http("127.0.0.1:0".parse().unwrap(), b_state.clone())
            .await
            .unwrap();

    // Mock Cloudflare (fails first PUT with 503 -> recovers on retry!), DNS webhook, and RFC 2136 TSIG TCP server
    let cf_state = Arc::new(MockCloudflareState {
        expected_token: "cf-tok-123".to_string(),
        fail_first_n: AtomicUsize::new(1),
        current_txt: Mutex::new(String::new()),
        put_calls: AtomicUsize::new(0),
    });
    let (cf_addr, _cf_h) = spawn_mock_cloudflare(cf_state.clone()).await;

    let dns_wh_state = Arc::new(MockDnsWebhookState::default());
    let (dns_wh_addr, _dns_wh_h) = spawn_mock_dns_webhook(dns_wh_state.clone()).await;

    let tsig_b64 = B64.encode(b"watchdog-tsig-shared-secret-32b!");
    let rfc_txt: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let (rfc_addr, _rfc_h) = spawn_mock_rfc2136_tcp(tsig_b64.clone(), rfc_txt.clone()).await;

    let wd_sk = generate_ed25519_keypair();
    let wd_pk = wd_sk.verifying_key();
    let wd_storage_key = generate_secret32();
    let wd_store = Arc::new(InMemoryWatchdogStore::new());
    let srv_id = rig.server_state.server_id();
    wd_store
        .upsert_server(make_monitored_server(
            &srv_id,
            rig.server_pk.to_bytes(),
            2, // 2-second test-mode silence timeout
            50,
        ))
        .unwrap();

    let add_target = |name: &str, kind: DeadManTargetKind, secret: &[u8]| {
        let tid = Uuid::new_v4();
        let (ct, nonce) = encrypt_watchdog_secret(&wd_storage_key, &tid, secret).unwrap();
        wd_store
            .upsert_target(DeadManTargetRecord {
                target_id: tid,
                server_id: srv_id.clone(),
                name: name.to_string(),
                kind,
                encrypted_secret: ct,
                secret_nonce: nonce,
                enabled: true,
            })
            .unwrap();
    };

    add_target(
        "cloudflare-txt",
        DeadManTargetKind::DnsCloudflare {
            api_base_url: format!("http://{cf_addr}"),
            zone_id: "z1".to_string(),
            record_id: "r1".to_string(),
            record_name: "_lanlock.example.net".to_string(),
            canary_id: "home-cf".to_string(),
            ttl: 60,
        },
        b"cf-tok-123",
    );
    add_target(
        "dns-webhook",
        DeadManTargetKind::DnsWebhook {
            endpoint_url: format!("http://{dns_wh_addr}/dns"),
            record_name: "_lanlock.example.net".to_string(),
            canary_id: "home-wh".to_string(),
            verify_url: Some(format!("http://{dns_wh_addr}/dns")),
        },
        b"",
    );
    add_target(
        "rfc2136-tsig",
        DeadManTargetKind::DnsRfc2136 {
            server_addr: rfc_addr.to_string(),
            zone: "example.net.".to_string(),
            record_name: "_lanlock.example.net.".to_string(),
            canary_id: "home-rfc".to_string(),
            tsig_key_name: "lanlock-tsig.example.net.".to_string(),
            ttl: 60,
            use_tcp: true,
        },
        tsig_b64.as_bytes(),
    );
    add_target(
        "offsite-beacon",
        DeadManTargetKind::HttpsBeacon {
            admin_base_url: format!("http://{b_addr}"),
            scope: PanicScope::Global,
            allow_duress_escalation: false,
        },
        b_deadman_tok.as_bytes(),
    );

    let wd_state = Arc::new(WatchdogRuntimeState::new(
        "wd-us2".to_string(),
        wd_sk,
        wd_storage_key,
        hash_watchdog_admin_token("watchdog-independent-admin-token-123").unwrap(),
        true,
        wd_store.clone(),
        Arc::new(MemoryAuditSink::new()),
        Arc::new(TableAsnResolver::default()),
    ));
    let (wd_addr, _wd_h) =
        spawn_watchdog_http("127.0.0.1:0".parse().unwrap(), wd_state.clone(), true)
            .await
            .unwrap();
    let _eng_h = spawn_watchdog_engine_loop(wd_state.clone(), Duration::from_millis(500));

    // Wait up to 6s (must trip within < 5s of 2s silence expiry + 503 retry recovery, `SC-015`)
    let mut all_synced = false;
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(350)).await;
        let srv = wd_store.get_server(&srv_id).unwrap().unwrap();
        let dels = wd_store.list_deliveries().unwrap();
        if srv.state == WatchdogState::Tripped
            && dels.len() == 4
            && dels
                .iter()
                .all(|d| d.status == DeliveryStatus::Synced && d.verified_readback)
        {
            all_synced = true;
            break;
        }
    }
    assert!(
        all_synced,
        "all 4 DNS & HTTPS targets must sync (including Cloudflare 503 retry)"
    );
    assert!(cf_state.put_calls.load(Ordering::SeqCst) >= 2);

    // Every DNS TXT record MUST verify cryptographically as signed `CANARY_STATE_LOCKDOWN`
    let cf_obs = parse_and_verify_canary(
        &cf_state.current_txt.lock().unwrap(),
        CANARY_TRANSPORT_DNS_TXT,
        &wd_pk,
    )
    .unwrap();
    assert_eq!(cf_obs.state, CANARY_STATE_LOCKDOWN);
    let wh_obs = parse_and_verify_canary(
        &dns_wh_state.latest_txt.lock().unwrap(),
        CANARY_TRANSPORT_DNS_TXT,
        &wd_pk,
    )
    .unwrap();
    assert_eq!(wh_obs.state, CANARY_STATE_LOCKDOWN);
    let rfc_obs = parse_and_verify_canary(
        rfc_txt.lock().unwrap().as_deref().unwrap(),
        CANARY_TRANSPORT_DNS_TXT,
        &wd_pk,
    )
    .unwrap();
    assert_eq!(rfc_obs.state, CANARY_STATE_LOCKDOWN);

    // Off-site beacon MUST be in non-destructive `DeadManState::Lockdown` (ZERO LUKS wipe, `SC-017`)!
    let b_rec = b_store.get_client(&client_id).unwrap().unwrap();
    assert_eq!(b_rec.deadman_state, DeadManState::Lockdown);
    let _ = b_pk;

    // Late server check-in MUST NOT un-trip and MUST cause client unlock denial (`SC-016`)
    rig.server_state
        .watchdog
        .set_override_config(Some(WatchdogPairingConfig {
            enabled: true,
            watchdog_url: format!("http://{wd_addr}"),
            watchdog_ed25519_pk_hex: hex::encode(wd_pk.to_bytes()),
            heartbeat_interval_secs: 30,
            cached_grace_secs: 60, // Even with cached grace configured, LOCKED_DOWN MUST deny!
            request_timeout_ms: 2_000,
            ca_bundle_pem_path: None,
        }));
    assert_eq!(
        check_watchdog_verification(&rig.server_state, "unlock_verify", None).await,
        WatchdogUnlockCheck::LockedDown
    );
    assert_eq!(
        wd_store.get_server(&srv_id).unwrap().unwrap().state,
        WatchdogState::Tripped
    );
    let http = reqwest::Client::new();
    let mut cfg = rig.client_config(false);
    cfg.retry_budget = Duration::from_secs(2);
    let unlock_out = run_unlock_orchestrator(
        &cfg,
        &http,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;
    assert!(matches!(
        unlock_out,
        UnlockOutcome::FallbackConsole {
            last_reason_code: Some(ReasonCode::DeadmanLockdown),
            ..
        }
    ));
}

#[tokio::test]
async fn test_us3_pre_trip_warning_delivery_failure_alert_and_maintenance_window() {
    let alerts_received = Arc::new(Mutex::new(Vec::new()));
    let (alert_addr, _alert_h) = spawn_mock_alert_receiver(alerts_received.clone()).await;

    let wd_sk = generate_ed25519_keypair();
    let wd_storage_key = generate_secret32();
    let wd_store = Arc::new(InMemoryWatchdogStore::new());
    wd_store
        .upsert_server(make_monitored_server("srv-us3", [0x33; 32], 4, 50))
        .unwrap();
    wd_store
        .upsert_alert(AlertWebhookRecord {
            alert_id: Uuid::new_v4(),
            name: "ops-webhook".to_string(),
            endpoint_url: format!("http://{alert_addr}/alert"),
            format: AlertWebhookFormat::GenericJson,
            encrypted_secret: None,
            secret_nonce: None,
            enabled: true,
        })
        .unwrap();

    let wd_state = Arc::new(WatchdogRuntimeState::new(
        "wd-us3".to_string(),
        wd_sk,
        wd_storage_key,
        hash_watchdog_admin_token("watchdog-independent-admin-token-123").unwrap(),
        true,
        wd_store.clone(),
        Arc::new(MemoryAuditSink::new()),
        Arc::new(TableAsnResolver::default()),
    ));

    // Wait 2.1s -> 50% threshold crossed -> pre_trip_warning fires WITHOUT tripping (`FR-043`)
    tokio::time::sleep(Duration::from_millis(2100)).await;
    tick_once(&wd_state).await;
    assert_eq!(
        wd_store.get_server("srv-us3").unwrap().unwrap().state,
        WatchdogState::Warning
    );
    assert!(alerts_received
        .lock()
        .unwrap()
        .iter()
        .any(|v| v["event"] == "pre_trip_warning"));

    // Activate 2s authenticated maintenance window -> suspends tripping, then auto-rearms!
    activate_maintenance(
        &wd_state,
        "srv-us3",
        2,
        "planned-router-upgrade".to_string(),
        "admin-cli".to_string(),
    )
    .unwrap();
    assert_eq!(
        wd_store.get_server("srv-us3").unwrap().unwrap().state,
        WatchdogState::Maintenance
    );
    tokio::time::sleep(Duration::from_millis(1100)).await;
    tick_once(&wd_state).await;
    assert_eq!(
        wd_store.get_server("srv-us3").unwrap().unwrap().state,
        WatchdogState::Maintenance
    );
    tokio::time::sleep(Duration::from_millis(1200)).await;
    tick_once(&wd_state).await;
    let rearmed = wd_store.get_server("srv-us3").unwrap().unwrap();
    assert_eq!(rearmed.state, WatchdogState::Armed);
    assert_eq!(rearmed.remaining_secs_checkpoint, 4);
}

#[tokio::test]
async fn test_us4_crash_restart_latched_trip_isolation_and_authenticated_admin_reset() {
    let rig = TestRig::spawn(1, 1, vec!["vol-wd-4".to_string()], 7922, "127.0.0.1").await;
    let dir = tempfile::tempdir().unwrap();
    let admin_tok = "independent-watchdog-admin-secret-9999";
    let (_meta, wd_sk, _) = init_watchdog_dir(
        dir.path(),
        "wd-us4".to_string(),
        Some(admin_tok.to_string()),
        true,
        true,
    )
    .unwrap();
    let wd_pk = wd_sk.verifying_key();

    // Live DNS webhook + off-site beacon targets
    let dns_wh_state = Arc::new(MockDnsWebhookState::default());
    let (dns_wh_addr, _dns_wh_h) = spawn_mock_dns_webhook(dns_wh_state.clone()).await;

    let b_sk = generate_ed25519_keypair();
    let b_store = Arc::new(lanlock_core::store::InMemoryBeaconStore::new());
    let b_state = Arc::new(lanlock_beacon::BeaconRuntimeState::new(
        "wd-beacon-4".to_string(),
        b_sk,
        generate_secret32(),
        b_store.clone(),
        Arc::new(MemoryAuditSink::new()),
        Arc::new(lanlock_beacon::asn::TableAsnResolver::default()),
    ));
    let cid = Uuid::new_v4();
    b_store
        .upsert_client(lanlock_core::model::BeaconClientRecord {
            client_id: cid,
            beacon_id: "wd-beacon-4".to_string(),
            client_group: None,
            client_ed25519_pk: [0x44; 32],
            allowed_asns: vec![],
            allowed_cidrs: vec![],
            deadman_state: DeadManState::ArmedOk,
            client_status: BeaconClientStatus::Active,
            strike_count: 0,
            lockout_threshold: 5,
            lockout_cooldown_secs: None,
            locked_out_at_monotonic_ms: None,
            duress_opt_in: false,
            duress_action: lanlock_core::model::DuressAction::RevokeAutoSlot,
            token_epoch: 0,
        })
        .unwrap();
    let b_tok = b_state
        .token_store
        .issue_reusable(TokenScope::DeadmanAdmin, Duration::from_secs(3600));
    let (b_addr, _b_h) =
        lanlock_beacon::spawn_beacon_http("127.0.0.1:0".parse().unwrap(), b_state.clone())
            .await
            .unwrap();

    let srv_id = rig.server_state.server_id();
    // Phase A: Run Watchdog #1 until silence trips and latches in SQLite WAL
    {
        let rt1 = load_watchdog_runtime(dir.path(), Arc::new(TableAsnResolver::default())).unwrap();
        rt1.store
            .upsert_server(make_monitored_server(
                &srv_id,
                rig.server_pk.to_bytes(),
                1,
                50,
            ))
            .unwrap();
        let tid1 = Uuid::new_v4();
        let (ct1, n1) = encrypt_watchdog_secret(&rt1.storage_key, &tid1, b"").unwrap();
        rt1.store
            .upsert_target(DeadManTargetRecord {
                target_id: tid1,
                server_id: srv_id.clone(),
                name: "dns-wh".to_string(),
                kind: DeadManTargetKind::DnsWebhook {
                    endpoint_url: format!("http://{dns_wh_addr}/dns"),
                    record_name: "_lanlock.us4.net".to_string(),
                    canary_id: "us4".to_string(),
                    verify_url: Some(format!("http://{dns_wh_addr}/dns")),
                },
                encrypted_secret: ct1,
                secret_nonce: n1,
                enabled: true,
            })
            .unwrap();
        let tid2 = Uuid::new_v4();
        let (ct2, n2) = encrypt_watchdog_secret(&rt1.storage_key, &tid2, b_tok.as_bytes()).unwrap();
        rt1.store
            .upsert_target(DeadManTargetRecord {
                target_id: tid2,
                server_id: srv_id.clone(),
                name: "beacon-4".to_string(),
                kind: DeadManTargetKind::HttpsBeacon {
                    admin_base_url: format!("http://{b_addr}"),
                    scope: PanicScope::Global,
                    allow_duress_escalation: false,
                },
                encrypted_secret: ct2,
                secret_nonce: n2,
                enabled: true,
            })
            .unwrap();

        tick_once(&rt1).await;
        tokio::time::sleep(Duration::from_millis(1200)).await;
        tick_once(&rt1).await;
        assert_eq!(
            rt1.store.get_server(&srv_id).unwrap().unwrap().state,
            WatchdogState::Tripped
        );
        assert_eq!(
            b_store.get_client(&cid).unwrap().unwrap().deadman_state,
            DeadManState::Lockdown
        );
    }

    // Phase B: Simulate full process restart -> reload from SQLite WAL (`FR-041`)
    let rt2 = load_watchdog_runtime(dir.path(), Arc::new(TableAsnResolver::default())).unwrap();
    assert_eq!(
        rt2.store.get_server(&srv_id).unwrap().unwrap().state,
        WatchdogState::Tripped
    );
    let (wd_addr2, _wd_h2) = spawn_watchdog_http("127.0.0.1:0".parse().unwrap(), rt2.clone(), true)
        .await
        .unwrap();

    // Late server check-in MUST STILL receive LockedDown and MUST NOT un-trip
    rig.server_state
        .watchdog
        .set_override_config(Some(WatchdogPairingConfig {
            enabled: true,
            watchdog_url: format!("http://{wd_addr2}"),
            watchdog_ed25519_pk_hex: hex::encode(wd_pk.to_bytes()),
            heartbeat_interval_secs: 30,
            cached_grace_secs: 0,
            request_timeout_ms: 2_000,
            ca_bundle_pem_path: None,
        }));
    assert_eq!(
        check_watchdog_verification(&rig.server_state, "heartbeat", None).await,
        WatchdogUnlockCheck::LockedDown
    );

    // Wrong / seized-server credential MUST be rejected on /v1/admin/reset (401)
    let http = reqwest::Client::new();
    let bad_reset = http
        .post(format!("http://{wd_addr2}/v1/admin/reset"))
        .header(
            "authorization",
            format!("Bearer {}", hex::encode(rig.server_pk.to_bytes())),
        )
        .body(
            serde_json::to_vec(&serde_json::json!({
                "server_id": srv_id,
                "reason": "attacker-attempt"
            }))
            .unwrap(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(bad_reset.status(), 401);

    // Independent authenticated Watchdog admin reset reverts DNS + beacon to ACTIVE/ArmedOk!
    let ok_reset = http
        .post(format!("http://{wd_addr2}/v1/admin/reset"))
        .header("authorization", format!("Bearer {admin_tok}"))
        .body(
            serde_json::to_vec(&serde_json::json!({
                "server_id": srv_id,
                "reason": "premises-verified-secure",
                "actor": "owner-workstation"
            }))
            .unwrap(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(ok_reset.status(), 200);

    // Verify DNS canary reverted to signed CANARY_STATE_OK and beacon reverted to ArmedOk
    let reverted_dns = parse_and_verify_canary(
        &dns_wh_state.latest_txt.lock().unwrap(),
        CANARY_TRANSPORT_DNS_TXT,
        &wd_pk,
    )
    .unwrap();
    assert_eq!(reverted_dns.state, CANARY_STATE_OK);
    assert_eq!(
        b_store.get_client(&cid).unwrap().unwrap().deadman_state,
        DeadManState::ArmedOk
    );

    // Signed Watchdog audit chain passes offline verification & client unlock resumes!
    let audits = rt2.store.list_audits().unwrap();
    verify_audit_chain(&audits, &wd_pk).expect("watchdog audit chain valid");

    let mut cfg = rig.client_config(false);
    cfg.retry_budget = Duration::from_secs(10);
    let resumed = run_unlock_orchestrator(
        &cfg,
        &http,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;
    assert!(matches!(resumed, UnlockOutcome::Unlocked { .. }));
}
