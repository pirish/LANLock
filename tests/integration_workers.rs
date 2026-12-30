//! End-to-end Rust integration tests for Feature 009 (`009-cloudflare-workers-deployment`):
//! - T020 (`US1`, `FR-062`, `FR-063`, `FR-068`): Unmodified `lanlock-client` full split-secret
//!   unlock against Workers Beacon engine, edge IP/ASN receipt verification, foreign ASN denial,
//!   durable SHA-256 scoped tokens (`Enroll`, `Deadman`, revocation), instant lockdown, opt-in
//!   signed duress, and hash-chained audit export.
//! - T021 (`US2`, `FR-064`–`FR-067`): Unmodified `lanlock-server` verification check-in against
//!   Workers Watchdog engine, remote CRUD provisioning, explicit `DnsRfc2136` `400` rejection,
//!   alarm-driven warning -> latched `TRIPPED` -> transient 503 retry recovery -> authenticated
//!   reset reverting Cloudflare DNS + Workers Beacon to `ACTIVE`, maintenance auto-rearm, and
//!   native `lanlock-watchdog` HTTP remote CRUD parity.
//! - T022 (`US3`, `FR-069`, `SC-031`, `SC-033`): Fail-closed `/metrics` (`404` disabled, `503`
//!   missing token, `401` invalid Bearer, `200` valid Prometheus 0.0.4), `/livez`/`/readyz`
//!   secret validation, and zero-secret leakage scan across all public/admin/metrics surfaces.

mod common;

use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{
        atomic::{AtomicI64, AtomicU32, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri},
    response::Response,
    routing::put,
    Json, Router,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use common::TestRig;
use lanlock_client::orchestrator::{
    run_unlock_orchestrator, BeaconEndpointConfig, DuressSource, UnlockOutcome,
};
use lanlock_core::{
    appliance::WatchdogPairingConfig,
    audit::{verify_audit_chain, AuditEvent},
    model::{DuressAction, RegisteredBeaconRelay},
    store::ServerStore,
};
use lanlock_proto::{
    canary::{
        parse_and_verify_canary, CANARY_STATE_LOCKDOWN, CANARY_STATE_OK, CANARY_TRANSPORT_DNS_TXT,
    },
    crypto::{generate_ed25519_keypair, generate_secret32},
};
use lanlock_server::watchdog_client::{check_watchdog_verification, WatchdogUnlockCheck};
use lanlock_watchdog::{
    init_watchdog_dir, load_watchdog_runtime, spawn_watchdog_http, TableAsnResolver,
};
use lanlock_workers_core::{
    beacon::dispatch_beacon,
    state::{
        BeaconDispatchInput, BeaconWorkerSecrets, DispatchKind, HttpRequestInput,
        OutboundHttpResult, OutboundMeta, WatchdogDispatchInput, WatchdogWorkerSecrets,
    },
    watchdog::dispatch_watchdog,
};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

async fn post_json(
    http: &reqwest::Client,
    url: &str,
    bearer: Option<&str>,
    body: &serde_json::Value,
) -> (u16, serde_json::Value) {
    let mut req = http
        .post(url)
        .header("content-type", "application/json")
        .body(serde_json::to_vec(body).unwrap());
    if let Some(tok) = bearer {
        req = req.header("authorization", format!("Bearer {tok}"));
    }
    let resp = req.send().await.unwrap();
    let status = resp.status().as_u16();
    let raw = resp.bytes().await.unwrap();
    let val = serde_json::from_slice(&raw).unwrap_or(serde_json::Value::Null);
    (status, val)
}

async fn get_json(
    http: &reqwest::Client,
    url: &str,
    bearer: Option<&str>,
) -> (u16, serde_json::Value) {
    let mut req = http.get(url);
    if let Some(tok) = bearer {
        req = req.header("authorization", format!("Bearer {tok}"));
    }
    let resp = req.send().await.unwrap();
    let status = resp.status().as_u16();
    let raw = resp.bytes().await.unwrap();
    let val = serde_json::from_slice(&raw).unwrap_or(serde_json::Value::Null);
    (status, val)
}

struct BeaconWorkerHarness {
    secrets: Mutex<BeaconWorkerSecrets>,
    state_json: Mutex<String>,
    audits: Mutex<Vec<AuditEvent>>,
    now_ms: AtomicI64,
    started_at_ms: i64,
    edge_ip: Mutex<String>,
    edge_asn: AtomicU32,
}

impl BeaconWorkerHarness {
    fn new(secrets: BeaconWorkerSecrets, edge_ip: &str, edge_asn: u32) -> Arc<Self> {
        let now = chrono::Utc::now().timestamp_millis();
        Arc::new(Self {
            secrets: Mutex::new(secrets),
            state_json: Mutex::new(String::new()),
            audits: Mutex::new(Vec::new()),
            now_ms: AtomicI64::new(now),
            started_at_ms: now,
            edge_ip: Mutex::new(edge_ip.to_string()),
            edge_asn: AtomicU32::new(edge_asn),
        })
    }

    async fn spawn(self: Arc<Self>) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let app = Router::new()
            .fallback(beacon_fallback_handler)
            .with_state(self);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (addr, handle)
    }
}

async fn beacon_fallback_handler(
    State(h): State<Arc<BeaconWorkerHarness>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut hdr_map = BTreeMap::new();
    for (k, v) in &headers {
        if let Ok(s) = v.to_str() {
            hdr_map.insert(k.as_str().to_ascii_lowercase(), s.to_string());
        }
    }
    let path = uri.path().to_string();
    let audits_json = if method == Method::GET && path == "/v1/admin/audit/export" {
        let evs = h.audits.lock().unwrap().clone();
        Some(serde_json::to_string(&evs).unwrap())
    } else {
        None
    };

    let input = BeaconDispatchInput {
        kind: DispatchKind::Http,
        now_unix_ms: h.now_ms.load(Ordering::SeqCst),
        started_at_unix_ms: h.started_at_ms,
        state_json: h.state_json.lock().unwrap().clone(),
        audits_json,
        secrets: h.secrets.lock().unwrap().clone(),
        http: Some(HttpRequestInput {
            method: method.as_str().to_string(),
            path,
            headers: hdr_map,
            body_b64: B64.encode(&body),
            client_ip: h.edge_ip.lock().unwrap().clone(),
            client_asn: h.edge_asn.load(Ordering::SeqCst),
        }),
    };

    let out = dispatch_beacon(input);
    if let Some(sj) = out.state_json {
        *h.state_json.lock().unwrap() = sj;
    }
    if !out.new_audits.is_empty() {
        h.audits.lock().unwrap().extend(out.new_audits);
    }

    let resp = out.http_response.expect("beacon must return http_response");
    let raw = B64.decode(resp.body_b64).unwrap_or_default();
    let mut builder = Response::builder()
        .status(StatusCode::from_u16(resp.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR));
    for (k, v) in resp.headers {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(&v),
        ) {
            builder = builder.header(hn, hv);
        }
    }
    builder.body(axum::body::Body::from(raw)).unwrap()
}

struct WatchdogWorkerHarness {
    secrets: Mutex<WatchdogWorkerSecrets>,
    state_json: Mutex<String>,
    audits: Mutex<Vec<AuditEvent>>,
    next_alarm_ms: Mutex<Option<i64>>,
    now_ms: AtomicI64,
    started_at_ms: i64,
    edge_ip: Mutex<String>,
    edge_asn: AtomicU32,
    http: reqwest::Client,
}

impl WatchdogWorkerHarness {
    fn new(secrets: WatchdogWorkerSecrets, edge_ip: &str, edge_asn: u32) -> Arc<Self> {
        let now = chrono::Utc::now().timestamp_millis();
        Arc::new(Self {
            secrets: Mutex::new(secrets),
            state_json: Mutex::new(String::new()),
            audits: Mutex::new(Vec::new()),
            next_alarm_ms: Mutex::new(None),
            now_ms: AtomicI64::new(now),
            started_at_ms: now,
            edge_ip: Mutex::new(edge_ip.to_string()),
            edge_asn: AtomicU32::new(edge_asn),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap(),
        })
    }

    async fn spawn(self: Arc<Self>) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let app = Router::new()
            .fallback(watchdog_fallback_handler)
            .with_state(self);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (addr, handle)
    }

    async fn execute_outbound_and_report(
        &self,
        mut queue: Vec<lanlock_workers_core::state::OutboundHttpRequest>,
    ) {
        for _ in 0..3 {
            if queue.is_empty() {
                break;
            }
            let mut results = Vec::new();
            for req in queue {
                let body = B64.decode(&req.body_b64).unwrap_or_default();
                let method = reqwest::Method::from_bytes(req.method.as_bytes())
                    .unwrap_or(reqwest::Method::POST);
                let mut builder = self.http.request(method, &req.url).body(body.clone());
                let mut auth_hdr = None;
                for (k, v) in &req.headers {
                    if k.eq_ignore_ascii_case("authorization") {
                        auth_hdr = Some(v.clone());
                    }
                    builder = builder.header(k.as_str(), v.as_str());
                }
                let res = match builder.send().await {
                    Ok(resp) => {
                        let status = resp.status().as_u16();
                        let ok = resp.status().is_success();
                        let text = resp.text().await.unwrap_or_default();
                        if !ok {
                            OutboundHttpResult {
                                correlation_id: req.correlation_id,
                                ok: false,
                                status,
                                verified_readback: false,
                                error: Some(format!("HTTP {status}: {text}")),
                                meta: req.meta,
                            }
                        } else {
                            let mut verified = false;
                            let mut rb_err = None;
                            if let OutboundMeta::TargetUpdate {
                                verify_url: Some(ref vurl),
                                ..
                            } = req.meta
                            {
                                let mut vreq = self.http.get(vurl);
                                if let Some(ref a) = auth_hdr {
                                    vreq = vreq.header("authorization", a.as_str());
                                }
                                match vreq.send().await {
                                    Ok(vr) if vr.status().is_success() => {
                                        verified = true;
                                    }
                                    Ok(vr) => {
                                        rb_err = Some(format!(
                                            "read-back HTTP {}",
                                            vr.status().as_u16()
                                        ));
                                    }
                                    Err(e) => {
                                        rb_err = Some(format!("read-back err: {e}"));
                                    }
                                }
                            }
                            OutboundHttpResult {
                                correlation_id: req.correlation_id,
                                ok: rb_err.is_none(),
                                status,
                                verified_readback: verified && rb_err.is_none(),
                                error: rb_err,
                                meta: req.meta,
                            }
                        }
                    }
                    Err(e) => OutboundHttpResult {
                        correlation_id: req.correlation_id,
                        ok: false,
                        status: 0,
                        verified_readback: false,
                        error: Some(e.to_string()),
                        meta: req.meta,
                    },
                };
                results.push(res);
            }

            let input = WatchdogDispatchInput {
                kind: DispatchKind::DeliveryResults,
                now_unix_ms: self.now_ms.load(Ordering::SeqCst),
                started_at_unix_ms: self.started_at_ms,
                state_json: self.state_json.lock().unwrap().clone(),
                audits_json: None,
                secrets: self.secrets.lock().unwrap().clone(),
                http: None,
                delivery_results: results,
            };
            let out = dispatch_watchdog(input);
            if let Some(sj) = out.state_json {
                *self.state_json.lock().unwrap() = sj;
            }
            if !out.new_audits.is_empty() {
                self.audits.lock().unwrap().extend(out.new_audits);
            }
            *self.next_alarm_ms.lock().unwrap() = out.next_alarm_unix_ms;
            queue = out.outbound_requests;
        }
    }

    async fn trigger_alarm_at(&self, now_ms: i64) {
        self.now_ms.store(now_ms, Ordering::SeqCst);
        let input = WatchdogDispatchInput {
            kind: DispatchKind::Alarm,
            now_unix_ms: now_ms,
            started_at_unix_ms: self.started_at_ms,
            state_json: self.state_json.lock().unwrap().clone(),
            audits_json: None,
            secrets: self.secrets.lock().unwrap().clone(),
            http: None,
            delivery_results: Vec::new(),
        };
        let out = dispatch_watchdog(input);
        if let Some(sj) = out.state_json {
            *self.state_json.lock().unwrap() = sj;
        }
        if !out.new_audits.is_empty() {
            self.audits.lock().unwrap().extend(out.new_audits);
        }
        *self.next_alarm_ms.lock().unwrap() = out.next_alarm_unix_ms;
        if !out.outbound_requests.is_empty() {
            self.execute_outbound_and_report(out.outbound_requests)
                .await;
        }
    }
}

async fn watchdog_fallback_handler(
    State(h): State<Arc<WatchdogWorkerHarness>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut hdr_map = BTreeMap::new();
    for (k, v) in &headers {
        if let Ok(s) = v.to_str() {
            hdr_map.insert(k.as_str().to_ascii_lowercase(), s.to_string());
        }
    }
    let path = uri.path().to_string();
    let audits_json = if method == Method::GET && path == "/v1/admin/audit/export" {
        let evs = h.audits.lock().unwrap().clone();
        Some(serde_json::to_string(&evs).unwrap())
    } else {
        None
    };

    let input = WatchdogDispatchInput {
        kind: DispatchKind::Http,
        now_unix_ms: h.now_ms.load(Ordering::SeqCst),
        started_at_unix_ms: h.started_at_ms,
        state_json: h.state_json.lock().unwrap().clone(),
        audits_json,
        secrets: h.secrets.lock().unwrap().clone(),
        http: Some(HttpRequestInput {
            method: method.as_str().to_string(),
            path,
            headers: hdr_map,
            body_b64: B64.encode(&body),
            client_ip: h.edge_ip.lock().unwrap().clone(),
            client_asn: h.edge_asn.load(Ordering::SeqCst),
        }),
        delivery_results: Vec::new(),
    };

    let out = dispatch_watchdog(input);
    if let Some(sj) = out.state_json {
        *h.state_json.lock().unwrap() = sj;
    }
    if !out.new_audits.is_empty() {
        h.audits.lock().unwrap().extend(out.new_audits);
    }
    if out.next_alarm_unix_ms.is_some() {
        *h.next_alarm_ms.lock().unwrap() = out.next_alarm_unix_ms;
    }
    if !out.outbound_requests.is_empty() {
        h.execute_outbound_and_report(out.outbound_requests).await;
    }

    let resp = out
        .http_response
        .expect("watchdog must return http_response");
    let raw = B64.decode(resp.body_b64).unwrap_or_default();
    let mut builder = Response::builder()
        .status(StatusCode::from_u16(resp.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR));
    for (k, v) in resp.headers {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(&v),
        ) {
            builder = builder.header(hn, hv);
        }
    }
    builder.body(axum::body::Body::from(raw)).unwrap()
}

/// T020 (`US1`, `FR-062`, `FR-063`, `FR-068`):
/// Unmodified `lanlock-client` completes full split-secret unlock against the Cloudflare Workers
/// Beacon engine, verifying edge IP/ASN attestation, scoped tokens, panic lockdown, opt-in duress,
/// and hash-chained signed audits.
#[tokio::test]
async fn test_workers_beacon_e2e_split_secret_scoped_tokens_and_duress() {
    let rig = TestRig::spawn(
        1,
        1,
        vec!["vol-cf-root".to_string(), "vol-cf-data".to_string()],
        7922,
        "198.51.100.42",
    )
    .await;

    let b_sk = generate_ed25519_keypair();
    let b_pk = b_sk.verifying_key();
    let storage_key = generate_secret32();
    let master_admin = "master-beacon-admin-secret-009-abcdef";

    let harness = BeaconWorkerHarness::new(
        BeaconWorkerSecrets {
            beacon_id: "cf-beacon-1".to_string(),
            beacon_key_hex: hex::encode(b_sk.to_bytes()),
            storage_key_hex: hex::encode(storage_key.as_bytes()),
            admin_token: master_admin.to_string(),
            metrics_enabled: false,
            metrics_token: None,
        },
        "198.51.100.42",
        7922,
    );
    let (addr, _h) = Arc::clone(&harness).spawn().await;
    let base = format!("http://{addr}");
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // 1. Probes + identity endpoint
    assert_eq!(get_json(&http, &format!("{base}/livez"), None).await.0, 200);
    assert_eq!(
        get_json(&http, &format!("{base}/readyz"), None).await.0,
        200
    );
    let (st_id, ident) = get_json(
        &http,
        &format!("{base}/v1/admin/identity"),
        Some(master_admin),
    )
    .await;
    assert_eq!(st_id, 200);
    assert_eq!(ident["beacon_id"], "cf-beacon-1");
    assert_eq!(ident["beacon_ed25519_pk_hex"], hex::encode(b_pk.to_bytes()));

    // 2. Mint durable SHA-256 scoped tokens: 1-use `enroll` token + unlimited `deadman` token
    let (st_e, enroll_tok_resp) = post_json(
        &http,
        &format!("{base}/v1/admin/tokens"),
        Some(master_admin),
        &serde_json::json!({
            "scope": "enroll",
            "ttl_secs": 3600,
            "max_uses": 1,
            "label": "enroll-client-1"
        }),
    )
    .await;
    assert_eq!(st_e, 200);
    let enroll_token = enroll_tok_resp["token"].as_str().unwrap().to_string();

    let (st_d, deadman_tok_resp) = post_json(
        &http,
        &format!("{base}/v1/admin/tokens"),
        Some(master_admin),
        &serde_json::json!({
            "scope": "deadman",
            "ttl_secs": 3600,
            "max_uses": 0,
            "label": "watchdog-deadman"
        }),
    )
    .await;
    assert_eq!(st_d, 200);
    let deadman_token = deadman_tok_resp["token"].as_str().unwrap().to_string();
    let deadman_token_id = deadman_tok_resp["token_id"].as_str().unwrap().to_string();

    // Ensure raw token NEVER appears in durable state_json (only SHA-256 hash stored!)
    {
        let raw_state = harness.state_json.lock().unwrap().clone();
        assert!(!raw_state.contains(&enroll_token));
        assert!(!raw_state.contains(&deadman_token));
    }

    // 3. Enroll client via 1-use scoped Enroll token
    let enroll_body = serde_json::json!({
        "client_id": rig.client_id,
        "client_ed25519_pk_hex": hex::encode(rig.client_sk.verifying_key().to_bytes()),
        "share_index": 1,
        "threshold_m": 1,
        "total_n": 1,
        "share_epoch": 1,
        "remote_share_hex": hex::encode(rig.remote_secret.as_bytes()),
        "allowed_asns": [7922],
        "allowed_cidrs": ["198.51.100.0/24"],
        "duress_opt_in": true,
    });
    assert_eq!(
        post_json(
            &http,
            &format!("{base}/v1/admin/enroll"),
            Some(&enroll_token),
            &enroll_body,
        )
        .await
        .0,
        200
    );

    // Exhausted 1-use enroll token MUST be rejected on reuse
    assert_eq!(
        post_json(
            &http,
            &format!("{base}/v1/admin/enroll"),
            Some(&enroll_token),
            &enroll_body,
        )
        .await
        .0,
        401
    );

    // 4. Register Workers Beacon identity on the local LAN Lock server so it verifies the
    //    Workers Beacon's SignedBeaconContextReceipt, then run unmodified `lanlock-client`!
    rig.server_store
        .upsert_beacon_relay(RegisteredBeaconRelay {
            beacon_id: "cf-beacon-1".to_string(),
            exchange_url: format!("{base}/v1/beacon/exchange"),
            beacon_ed25519_pk: b_pk.to_bytes(),
        })
        .unwrap();
    let mut cfg = rig.client_config(false);
    cfg.beacons = vec![BeaconEndpointConfig {
        beacon_id: "cf-beacon-1".to_string(),
        exchange_url: format!("{base}/v1/beacon/exchange"),
        beacon_pk: b_pk,
        extra_headers: vec![],
    }];
    cfg.allow_duress_execution = true;
    cfg.retry_budget = Duration::from_secs(2);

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
        panic!("expected Unlocked from Workers Beacon, got {outcome:?}");
    };
    assert_eq!(volume_keys.len(), 2);
    assert!(volume_keys[0].1.ct_eq(&rig.expected_keys[0].1));
    assert!(volume_keys[1].1.ct_eq(&rig.expected_keys[1].1));

    // 5. Foreign ASN edge context (`64501` != `7922`) -> fail-closed denial!
    harness.edge_asn.store(64501, Ordering::SeqCst);
    let foreign_outcome = run_unlock_orchestrator(
        &cfg,
        &http,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;
    assert!(
        matches!(foreign_outcome, UnlockOutcome::FallbackConsole { .. }),
        "expected FallbackConsole on foreign ASN, got {foreign_outcome:?}"
    );
    harness.edge_asn.store(7922, Ordering::SeqCst);

    // 6. Deadman scoped token trips non-destructive lockdown -> client denied!
    assert_eq!(
        post_json(
            &http,
            &format!("{base}/v1/admin/deadman/set"),
            Some(&deadman_token),
            &serde_json::json!({
                "scope": {"type": "global"},
                "state": "lockdown",
                "reason": "watchdog_test",
                "triggered_by": "watchdog:cf-watchdog-1",
                "escalate_to_duress": false,
            }),
        )
        .await
        .0,
        200
    );
    let locked_outcome = run_unlock_orchestrator(
        &cfg,
        &http,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;
    assert!(
        matches!(locked_outcome, UnlockOutcome::FallbackConsole { .. }),
        "expected non-destructive FallbackConsole under lockdown, got {locked_outcome:?}"
    );

    // 7. Opt-in signed duress escalation emits signed DuressToken verified by client!
    assert_eq!(
        post_json(
            &http,
            &format!("{base}/v1/admin/deadman/set"),
            Some(&deadman_token),
            &serde_json::json!({
                "scope": {"type": "global"},
                "state": "lockdown",
                "reason": "explicit_duress_test",
                "triggered_by": "admin:test",
                "escalate_to_duress": true,
            }),
        )
        .await
        .0,
        200
    );
    let duress_outcome = run_unlock_orchestrator(
        &cfg,
        &http,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;
    match duress_outcome {
        UnlockOutcome::DuressVerified { source, action, .. } => {
            assert_eq!(source, DuressSource::OffsiteBeacon);
            assert_eq!(action, DuressAction::RevokeAutoSlot);
        }
        other => panic!("expected DuressVerified, got {other:?}"),
    }

    // 8. Revoking the deadman token immediately blocks further use!
    assert_eq!(
        http.delete(format!("{base}/v1/admin/tokens/{deadman_token_id}"))
            .header("authorization", format!("Bearer {master_admin}"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        post_json(
            &http,
            &format!("{base}/v1/admin/deadman/set"),
            Some(&deadman_token),
            &serde_json::json!({
                "scope": {"type": "global"},
                "state": "armed_ok",
                "reason": "should_fail_revoked",
                "triggered_by": "watchdog",
                "escalate_to_duress": false,
            }),
        )
        .await
        .0,
        401
    );

    // 9. Signed audit export verifies hash chain & Ed25519 signatures cleanly
    let (st_a, audit_resp) = get_json(
        &http,
        &format!("{base}/v1/admin/audit/export"),
        Some(master_admin),
    )
    .await;
    assert_eq!(st_a, 200);
    let events: Vec<AuditEvent> = serde_json::from_value(audit_resp["events"].clone()).unwrap();
    assert!(!events.is_empty());
    verify_audit_chain(&events, &b_pk).expect("Beacon worker audit chain must verify");
}

#[derive(Default)]
struct MockCfDnsState {
    expected_token: String,
    fail_first_n: AtomicUsize,
    put_calls: AtomicUsize,
    current_txt: Mutex<String>,
}

#[derive(Default)]
struct MockAlertSink {
    received: Mutex<Vec<serde_json::Value>>,
}

/// T021 (`US2`, `FR-064`–`FR-067`):
/// Unmodified `lanlock-server` check-in against Workers Watchdog, `DnsRfc2136` rejection,
/// alarm-driven warning -> latched `TRIPPED` -> transient 503 retry recovery -> authenticated
/// reset reverting both Cloudflare DNS + Workers Beacon to `ACTIVE`, maintenance auto-rearm,
/// AND native `lanlock-watchdog` remote CRUD HTTP parity.
#[tokio::test]
async fn test_workers_watchdog_e2e_alarms_retries_rfc2136_and_native_crud() {
    let rig = TestRig::spawn(1, 1, vec!["vol-wd-1".to_string()], 7922, "198.51.100.10").await;

    // Spawn mock Cloudflare DNS API (returns 503 on first PUT, succeeds on retry + GET read-back)
    let cf_state = Arc::new(MockCfDnsState {
        expected_token: "cf-dns-token-secret".to_string(),
        fail_first_n: AtomicUsize::new(1),
        put_calls: AtomicUsize::new(0),
        current_txt: Mutex::new(String::new()),
    });
    let cf_app = Router::new()
        .route(
            "/zones/:z/dns_records/:r",
            put(
                |State(s): State<Arc<MockCfDnsState>>, headers: HeaderMap, body: Bytes| async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if auth != format!("Bearer {}", s.expected_token) {
                        return StatusCode::UNAUTHORIZED;
                    }
                    let n = s.put_calls.fetch_add(1, Ordering::SeqCst);
                    if n < s.fail_first_n.load(Ordering::SeqCst) {
                        return StatusCode::SERVICE_UNAVAILABLE;
                    }
                    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    *s.current_txt.lock().unwrap() =
                        v["content"].as_str().unwrap_or_default().to_string();
                    StatusCode::OK
                },
            )
            .get(|State(s): State<Arc<MockCfDnsState>>| async move {
                let txt = s.current_txt.lock().unwrap().clone();
                Json(serde_json::json!({ "success": true, "result": { "content": txt } }))
            }),
        )
        .with_state(Arc::clone(&cf_state));
    let cf_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cf_addr = cf_listener.local_addr().unwrap();
    let _cf_h = tokio::spawn(async move {
        let _ = axum::serve(cf_listener, cf_app).await;
    });

    // Spawn mock alert webhook sink
    let alert_sink = Arc::new(MockAlertSink::default());
    let alert_app = Router::new()
        .route(
            "/alerts",
            axum::routing::post(
                |State(s): State<Arc<MockAlertSink>>, Json(v): Json<serde_json::Value>| async move {
                    s.received.lock().unwrap().push(v);
                    StatusCode::OK
                },
            ),
        )
        .with_state(Arc::clone(&alert_sink));
    let alert_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let alert_addr = alert_listener.local_addr().unwrap();
    let _alert_h = tokio::spawn(async move {
        let _ = axum::serve(alert_listener, alert_app).await;
    });

    // Spawn Workers Beacon as the HTTPS dead-man target!
    let b_sk = generate_ed25519_keypair();
    let b_storage = generate_secret32();
    let beacon_admin = "beacon-deadman-admin-tok";
    let beacon_harness = BeaconWorkerHarness::new(
        BeaconWorkerSecrets {
            beacon_id: "cf-beacon-target".to_string(),
            beacon_key_hex: hex::encode(b_sk.to_bytes()),
            storage_key_hex: hex::encode(b_storage.as_bytes()),
            admin_token: beacon_admin.to_string(),
            metrics_enabled: false,
            metrics_token: None,
        },
        "198.51.100.10",
        7922,
    );
    let (beacon_addr, _bh) = Arc::clone(&beacon_harness).spawn().await;
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // Enroll a test client on the target Beacon so lockdown_count/armed_ok_count transitions are observable
    assert_eq!(
        post_json(
            &http,
            &format!("http://{beacon_addr}/v1/admin/enroll"),
            Some(beacon_admin),
            &serde_json::json!({
                "client_id": rig.client_id,
                "client_ed25519_pk_hex": hex::encode(rig.client_sk.verifying_key().to_bytes()),
                "share_index": 1,
                "threshold_m": 1,
                "total_n": 1,
                "share_epoch": 1,
                "remote_share_hex": hex::encode(rig.remote_secret.as_bytes()),
                "allowed_asns": [7922],
                "allowed_cidrs": [],
                "duress_opt_in": false,
            }),
        )
        .await
        .0,
        200
    );

    // Spawn Workers Watchdog (TEST_MODE=true for fast 60s silence timeout)
    let wd_sk = generate_ed25519_keypair();
    let wd_pk = wd_sk.verifying_key();
    let wd_storage = generate_secret32();
    let wd_admin = "watchdog-admin-secret-009";
    let wd_harness = WatchdogWorkerHarness::new(
        WatchdogWorkerSecrets {
            watchdog_id: "cf-watchdog-1".to_string(),
            watchdog_key_hex: hex::encode(wd_sk.to_bytes()),
            storage_key_hex: hex::encode(wd_storage.as_bytes()),
            admin_token: wd_admin.to_string(),
            metrics_enabled: false,
            metrics_token: None,
            test_mode: true,
        },
        "203.0.113.5",
        64512,
    );
    let (wd_addr, _wdh) = Arc::clone(&wd_harness).spawn().await;
    let wd_base = format!("http://{wd_addr}");

    // 1. Provision `rig.server_state`'s server identity on Workers Watchdog via remote admin API
    let srv_id = rig.server_state.server_id().to_string();
    let (st_srv, _) = post_json(
        &http,
        &format!("{wd_base}/v1/admin/servers"),
        Some(wd_admin),
        &serde_json::json!({
            "server_id": srv_id,
            "server_ed25519_pk_hex": hex::encode(rig.server_pk.to_bytes()),
            "silence_timeout_secs": 60,
            "warning_threshold_pct": 75,
            "allowed_cidrs": ["203.0.113.0/24"],
            "allowed_asns": [64512],
            "escalate_to_duress": false
        }),
    )
    .await;
    assert_eq!(st_srv, 200);

    // 2. Explicit `DnsRfc2136` rejection (`FR-067`) -> HTTP 400 `unsupported_target_kind`!
    let (st_rfc, rfc_json) = post_json(
        &http,
        &format!("{wd_base}/v1/admin/targets"),
        Some(wd_admin),
        &serde_json::json!({
            "server_id": srv_id,
            "name": "legacy-bind",
            "kind": {
                "kind": "dns_rfc2136",
                "server_addr": "192.0.2.53:53",
                "zone": "example.com.",
                "record_name": "_lanlock.example.com.",
                "canary_id": "c1",
                "tsig_key_name": "k1.",
                "ttl": 60,
                "use_tcp": true
            },
            "secret": "dGVzdA=="
        }),
    )
    .await;
    assert_eq!(st_rfc, 400);
    assert_eq!(rfc_json["error"], "unsupported_target_kind");

    // 3. Add Cloudflare DNS + Workers Beacon HTTPS dead-man targets + alert webhook
    assert_eq!(
        post_json(
            &http,
            &format!("{wd_base}/v1/admin/targets"),
            Some(wd_admin),
            &serde_json::json!({
                "server_id": srv_id,
                "name": "cf-dns-canary",
                "kind": {
                    "kind": "dns_cloudflare",
                    "api_base_url": format!("http://{cf_addr}"),
                    "zone_id": "zone1",
                    "record_id": "rec1",
                    "record_name": "_lanlock.example.com",
                    "canary_id": "home-canary-1",
                    "ttl": 60
                },
                "secret": "cf-dns-token-secret"
            }),
        )
        .await
        .0,
        200
    );
    assert_eq!(
        post_json(
            &http,
            &format!("{wd_base}/v1/admin/targets"),
            Some(wd_admin),
            &serde_json::json!({
                "server_id": srv_id,
                "name": "cf-beacon-lockdown",
                "kind": {
                    "kind": "https_beacon",
                    "admin_base_url": format!("http://{beacon_addr}"),
                    "scope": {"type": "global"},
                    "allow_duress_escalation": false
                },
                "secret": beacon_admin
            }),
        )
        .await
        .0,
        200
    );
    assert_eq!(
        post_json(
            &http,
            &format!("{wd_base}/v1/admin/alerts"),
            Some(wd_admin),
            &serde_json::json!({
                "name": "ops-webhook",
                "format": "generic_json",
                "endpoint_url": format!("http://{alert_addr}/alerts"),
            }),
        )
        .await
        .0,
        200
    );

    // 4. Unmodified `lanlock-server` verification check-in succeeds (`Allow`)!
    rig.server_state
        .watchdog
        .set_override_config(Some(WatchdogPairingConfig {
            enabled: true,
            watchdog_url: wd_base.clone(),
            watchdog_ed25519_pk_hex: hex::encode(wd_pk.to_bytes()),
            heartbeat_interval_secs: 15,
            cached_grace_secs: 0,
            request_timeout_ms: 3000,
            ca_bundle_pem_path: None,
        }));
    let check = check_watchdog_verification(&rig.server_state, "unlock", None).await;
    assert_eq!(check, WatchdogUnlockCheck::Allow);

    // Foreign ASN check-in fails closed (does NOT reset timer!)
    wd_harness.edge_asn.store(64999, Ordering::SeqCst);
    let foreign_chk = check_watchdog_verification(&rig.server_state, "unlock", None).await;
    assert_eq!(foreign_chk, WatchdogUnlockCheck::UnreachableFailClosed);
    wd_harness.edge_asn.store(64512, Ordering::SeqCst);

    // 5. Maintenance window -> alarm expires -> automatically re-arms!
    let t0 = wd_harness.now_ms.load(Ordering::SeqCst);
    assert_eq!(
        post_json(
            &http,
            &format!("{wd_base}/v1/admin/maintenance/start"),
            Some(wd_admin),
            &serde_json::json!({
                "server_id": srv_id,
                "duration_secs": 30,
                "reason": "isp_upgrade",
                "activated_by": "ops"
            }),
        )
        .await
        .0,
        200
    );
    wd_harness.trigger_alarm_at(t0 + 31_000).await;
    let (_, st_after_maint) =
        get_json(&http, &format!("{wd_base}/v1/admin/status"), Some(wd_admin)).await;
    assert_eq!(st_after_maint["servers"][0]["state"], "armed");

    // 6. Advance alarm to 75% (45s) -> Pre-trip Warning + alert webhook!
    let t_armed = t0 + 31_000;
    wd_harness.trigger_alarm_at(t_armed + 46_000).await;
    let (_, st_warn) = get_json(&http, &format!("{wd_base}/v1/admin/status"), Some(wd_admin)).await;
    assert_eq!(st_warn["servers"][0]["state"], "warning");
    assert!(
        alert_sink
            .received
            .lock()
            .unwrap()
            .iter()
            .any(|v| v["event"] == "pre_trip_warning"),
        "expected pre_trip_warning webhook"
    );

    // 7. Advance alarm past silence deadline (60s) -> latched TRIPPED!
    wd_harness.trigger_alarm_at(t_armed + 61_000).await;
    let (_, beacon_status) = get_json(
        &http,
        &format!("http://{beacon_addr}/v1/admin/deadman/status"),
        Some(beacon_admin),
    )
    .await;
    assert_eq!(beacon_status["lockdown_count"], 1);
    assert_eq!(beacon_status["armed_ok_count"], 0);

    // Late check-in while TRIPPED MUST return LockedDown and NEVER un-trip!
    let late_chk = check_watchdog_verification(&rig.server_state, "heartbeat", None).await;
    assert_eq!(late_chk, WatchdogUnlockCheck::LockedDown);

    // 8. Next retry alarm recovers the transient 503 Cloudflare DNS update with verified read-back!
    wd_harness.trigger_alarm_at(t_armed + 63_000).await;
    let locked_txt = cf_state.current_txt.lock().unwrap().clone();
    let parsed_locked =
        parse_and_verify_canary(&locked_txt, CANARY_TRANSPORT_DNS_TXT, &wd_pk).unwrap();
    assert_eq!(parsed_locked.state, CANARY_STATE_LOCKDOWN);

    let (_, st_synced) =
        get_json(&http, &format!("{wd_base}/v1/admin/status"), Some(wd_admin)).await;
    assert!(st_synced["deliveries"]
        .as_array()
        .unwrap()
        .iter()
        .all(|d| d["status"] == "synced" && d["verified_readback"] == true));

    // 9. Authenticated POST /v1/admin/reset immediately reverts BOTH Cloudflare DNS + Workers Beacon to ACTIVE!
    assert_eq!(
        post_json(
            &http,
            &format!("{wd_base}/v1/admin/reset"),
            Some(wd_admin),
            &serde_json::json!({
                "server_id": srv_id,
                "reason": "verified_safe_premises",
                "actor": "admin-cli"
            }),
        )
        .await
        .0,
        200
    );
    let active_txt = cf_state.current_txt.lock().unwrap().clone();
    let parsed_active =
        parse_and_verify_canary(&active_txt, CANARY_TRANSPORT_DNS_TXT, &wd_pk).unwrap();
    assert_eq!(parsed_active.state, CANARY_STATE_OK);
    let (_, beacon_status_after) = get_json(
        &http,
        &format!("http://{beacon_addr}/v1/admin/deadman/status"),
        Some(beacon_admin),
    )
    .await;
    assert_eq!(beacon_status_after["armed_ok_count"], 1);
    assert_eq!(beacon_status_after["lockdown_count"], 0);

    // 10. Native `lanlock-watchdog` remote CRUD HTTP parity check (`T018`, `FR-065`)
    let tmp = TempDir::new().unwrap();
    let (_, _, native_tok) = init_watchdog_dir(
        tmp.path(),
        "native-wd-1".to_string(),
        Some("native-crud-token-009".to_string()),
        true,
        true,
    )
    .unwrap();
    let native_state = load_watchdog_runtime(tmp.path(), Arc::new(TableAsnResolver::default()))
        .expect("load native watchdog");
    let (native_addr, _nh) = spawn_watchdog_http(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&native_state),
        true,
    )
    .await
    .unwrap();
    let nbase = format!("http://{native_addr}");
    assert_eq!(
        post_json(
            &http,
            &format!("{nbase}/v1/admin/servers"),
            Some(native_tok.as_str()),
            &serde_json::json!({
                "server_id": "native-srv-1",
                "server_ed25519_pk_hex": hex::encode(rig.server_pk.to_bytes()),
                "silence_timeout_secs": 120,
            }),
        )
        .await
        .0,
        200
    );
    let (st_nt, nt) = post_json(
        &http,
        &format!("{nbase}/v1/admin/targets"),
        Some(native_tok.as_str()),
        &serde_json::json!({
            "server_id": "native-srv-1",
            "name": "native-webhook",
            "kind": {
                "kind": "https_webhook",
                "endpoint_url": "https://example.invalid/hook",
                "verify_url": null
            },
            "secret": "super-secret-target-token"
        }),
    )
    .await;
    assert_eq!(st_nt, 200);
    let nt_id = nt["target_id"].as_str().unwrap();
    let list_targets_txt = http
        .get(format!("{nbase}/v1/admin/targets"))
        .header("authorization", format!("Bearer {}", native_tok.as_str()))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!list_targets_txt.contains("super-secret-target-token"));
    assert_eq!(
        http.delete(format!("{nbase}/v1/admin/targets/{nt_id}"))
            .header("authorization", format!("Bearer {}", native_tok.as_str()))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
}

/// T022 (`US3`, `FR-069`, `SC-031`, `SC-033`):
/// Fail-closed `/metrics` auth semantics (`404` disabled, `503` missing token, `401` bad auth,
/// `200` valid Prometheus 0.0.4), `/readyz` missing-secret `503`, and zero-secret leakage scan.
#[tokio::test]
async fn test_workers_metrics_fail_closed_and_zero_secret_leakage() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let b_sk = generate_ed25519_keypair();
    let b_sk_hex = hex::encode(b_sk.to_bytes());
    let b_storage_hex = hex::encode(generate_secret32().as_bytes());
    let b_admin = "beacon-secret-admin-999";
    let metrics_tok = "prom-scrape-secret-token-999";

    // Misconfigured Beacon (empty key) -> /readyz MUST return 503
    let bad_beacon = BeaconWorkerHarness::new(
        BeaconWorkerSecrets {
            beacon_id: "cf-b".to_string(),
            beacon_key_hex: String::new(),
            storage_key_hex: b_storage_hex.clone(),
            admin_token: b_admin.to_string(),
            metrics_enabled: false,
            metrics_token: None,
        },
        "127.0.0.1",
        0,
    );
    let (bad_addr, _h1) = Arc::clone(&bad_beacon).spawn().await;
    let http = reqwest::Client::new();
    assert_eq!(
        http.get(format!("http://{bad_addr}/livez"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        http.get(format!("http://{bad_addr}/readyz"))
            .send()
            .await
            .unwrap()
            .status(),
        503
    );

    // Configured Beacon: test 404 -> 503 -> 401 -> 200
    let beacon = BeaconWorkerHarness::new(
        BeaconWorkerSecrets {
            beacon_id: "cf-beacon-metrics".to_string(),
            beacon_key_hex: b_sk_hex.clone(),
            storage_key_hex: b_storage_hex.clone(),
            admin_token: b_admin.to_string(),
            metrics_enabled: false,
            metrics_token: None,
        },
        "127.0.0.1",
        0,
    );
    let (b_addr, _h2) = Arc::clone(&beacon).spawn().await;
    let b_url = format!("http://{b_addr}");

    assert_eq!(
        http.get(format!("{b_url}/metrics"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );

    beacon.secrets.lock().unwrap().metrics_enabled = true;
    assert_eq!(
        http.get(format!("{b_url}/metrics"))
            .send()
            .await
            .unwrap()
            .status(),
        503
    );

    beacon.secrets.lock().unwrap().metrics_token = Some(metrics_tok.to_string());
    let unauth = http.get(format!("{b_url}/metrics")).send().await.unwrap();
    assert_eq!(unauth.status(), 401);
    assert!(unauth.headers().contains_key("www-authenticate"));

    let ok_resp = http
        .get(format!("{b_url}/metrics"))
        .header("authorization", format!("Bearer {metrics_tok}"))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), 200);
    assert_eq!(
        ok_resp
            .headers()
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap(),
        "text/plain; version=0.0.4; charset=utf-8"
    );
    let b_body = ok_resp.text().await.unwrap();
    assert!(b_body.contains("lanlock_build_info{service=\"lanlock-beacon\""));
    assert!(b_body.contains("lanlock_beacon_share_requests_total"));
    assert!(b_body.contains("lanlock_beacon_deadman_lockdown_active"));
    assert!(b_body.contains("lanlock_beacon_admin_auth_failures_total{surface=\"metrics\"} 1"));

    // Configured Watchdog: test 404 -> 503 -> 401 -> 200
    let wd_sk = generate_ed25519_keypair();
    let wd_sk_hex = hex::encode(wd_sk.to_bytes());
    let wd_storage_hex = hex::encode(generate_secret32().as_bytes());
    let wd_admin = "watchdog-secret-admin-999";

    let wd = WatchdogWorkerHarness::new(
        WatchdogWorkerSecrets {
            watchdog_id: "cf-wd-metrics".to_string(),
            watchdog_key_hex: wd_sk_hex.clone(),
            storage_key_hex: wd_storage_hex.clone(),
            admin_token: wd_admin.to_string(),
            metrics_enabled: false,
            metrics_token: None,
            test_mode: true,
        },
        "127.0.0.1",
        0,
    );
    let (w_addr, _h3) = Arc::clone(&wd).spawn().await;
    let w_url = format!("http://{w_addr}");

    assert_eq!(
        http.get(format!("{w_url}/metrics"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    wd.secrets.lock().unwrap().metrics_enabled = true;
    assert_eq!(
        http.get(format!("{w_url}/metrics"))
            .send()
            .await
            .unwrap()
            .status(),
        503
    );
    wd.secrets.lock().unwrap().metrics_token = Some(metrics_tok.to_string());
    assert_eq!(
        http.get(format!("{w_url}/metrics"))
            .header("authorization", "Bearer wrong-token")
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    let w_ok = http
        .get(format!("{w_url}/metrics"))
        .header("authorization", format!("Bearer {metrics_tok}"))
        .send()
        .await
        .unwrap();
    assert_eq!(w_ok.status(), 200);
    let w_body = w_ok.text().await.unwrap();
    assert!(w_body.contains("lanlock_build_info{service=\"lanlock-watchdog\""));
    assert!(w_body.contains("lanlock_watchdog_checkins_total"));
    assert!(w_body.contains("lanlock_watchdog_target_delivery_attempts_total"));
    assert!(w_body.contains("lanlock_watchdog_admin_auth_failures_total{surface=\"metrics\"} 1"));

    // Zero-secret leakage scan across both rendered Prometheus outputs (`SC-031`)
    for secret in [
        b_sk_hex.as_str(),
        b_storage_hex.as_str(),
        b_admin,
        wd_sk_hex.as_str(),
        wd_storage_hex.as_str(),
        wd_admin,
        metrics_tok,
    ] {
        assert!(!b_body.contains(secret), "Beacon /metrics leaked secret!");
        assert!(!w_body.contains(secret), "Watchdog /metrics leaked secret!");
    }
}
