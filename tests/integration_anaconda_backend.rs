//! End-to-end Rust backend integration tests for Feature 005 (`T022`):
//! - Bounded multi-use enrollment tokens (`max_uses`, exhaustion, revocation, signed audit events
//!   with zero raw token leakage)
//! - `GET /v1/admin/identity` & non-consuming `GET /v1/admin/bootstrap`
//! - `LLDESC1:` Enrollment Descriptor round-trip & tamper rejection
//! - `LANLOCKBG2` X25519 asymmetric sealing + authenticated HTTPS escrow upload + offline decrypt
//!   + offline LUKS recovery verification
//! - Rollback safety on escrow failure preserving manual LUKS slot 0

mod common;

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    body::Bytes,
    extract::{Path as AxumPath, State},
    http::{HeaderMap, StatusCode},
    routing::put,
    Router,
};
use common::TestRig;
use lanlock_core::{
    appliance::{format_server_fingerprint_sha256, EnrollmentDescriptor},
    audit::{verify_audit_chain, AuditOutcome},
    config::{NetMode, NetworkBootConfig},
    keyprotect::AutoKeyProtectionProvider,
    luks::{LuksBackend, MockLuksBackend},
    model::RegisteredBeaconRelay,
    store::ServerStore,
    tokens::TokenScope,
};
use lanlock_enroll::{
    breakglass::{
        detect_envelope_format, generate_breakglass_asymmetric_keypair,
        verify_breakglass_package_with_privkey,
    },
    initramfs::MockInitramfsAdapter,
    registration::{OnlineTokenRegistrationClient, RegistrationClient},
    workflow::{
        enroll_client, EnrollBeaconInput, EnrollEscrowConfig, EnrollRequest, WorkflowError,
    },
};
use lanlock_proto::crypto::{generate_ed25519_keypair, generate_secret32};
use lanlock_server::admin::{
    spawn_server_admin_http, InstallerBootstrapResponse, ServerIdentityInfo,
};
use zeroize::Zeroizing;

#[derive(Default)]
struct MockEscrowStore {
    expected_bearer: String,
    fail_with_500: bool,
    uploads: Mutex<Vec<(String, Vec<u8>, String)>>,
}

async fn mock_escrow_put(
    State(store): State<Arc<MockEscrowStore>>,
    AxumPath(filename): AxumPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    if store.fail_with_500 {
        return StatusCode::INTERNAL_SERVER_ERROR;
    }
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if auth != format!("Bearer {}", store.expected_bearer) {
        return StatusCode::UNAUTHORIZED;
    }
    let fmt = headers
        .get("x-lanlock-envelope-format")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    store
        .uploads
        .lock()
        .unwrap()
        .push((filename, body.to_vec(), fmt));
    StatusCode::CREATED
}

async fn spawn_mock_escrow(
    store: Arc<MockEscrowStore>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new()
        .route("/uploads/:filename", put(mock_escrow_put))
        .with_state(store);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, handle)
}

#[tokio::test]
async fn test_bounded_multi_use_tokens_bootstrap_lldesc1_and_audit_zero_leak() {
    let rig = TestRig::spawn(1, 1, vec!["vol-init".to_string()], 7922, "127.0.0.1").await;
    let b0 = &rig.beacons[0];
    rig.server_store
        .upsert_beacon_relay(RegisteredBeaconRelay {
            beacon_id: b0.beacon_id.clone(),
            exchange_url: b0.exchange_url.clone(),
            beacon_ed25519_pk: b0.beacon_pk.to_bytes(),
        })
        .unwrap();

    let (admin_addr, _admin_h) =
        spawn_server_admin_http("127.0.0.1:0".parse().unwrap(), rig.server_state.clone())
            .await
            .unwrap();
    let admin_base = format!("http://{admin_addr}");
    let http = reqwest::Client::new();

    // 1. Unauthenticated GET /v1/admin/identity returns canonical SHA256 fingerprint
    let ident_bytes = http
        .get(format!("{admin_base}/v1/admin/identity"))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let ident: ServerIdentityInfo = serde_json::from_slice(&ident_bytes).unwrap();
    let expected_fp = format_server_fingerprint_sha256(&rig.server_pk.to_bytes());
    assert_eq!(ident.fingerprint_sha256, expected_fp);
    assert_eq!(ident.protocol_version, 1);

    // 2. Issue a bounded 2-use Kickstart batch token & encode LLDESC1 descriptor
    let (tok_summary, raw_tok) = rig.server_state.token_store.issue_bounded(
        TokenScope::Enroll,
        Duration::from_secs(600),
        2,
        Some("rack-a-batch".to_string()),
    );
    let desc = EnrollmentDescriptor::new(
        admin_base.clone(),
        rig.server_addr.to_string(),
        &rig.server_pk.to_bytes(),
        raw_tok.as_str().to_string(),
        Some(rig.policy.policy_id),
    )
    .unwrap();
    let desc_str = desc.encode().unwrap();
    let decoded = EnrollmentDescriptor::decode(&desc_str).unwrap();
    assert_eq!(decoded.server_fp_sha256, expected_fp);

    // 3. Non-consuming GET /v1/admin/bootstrap returns beacons & policies without burning uses
    for _ in 0..3 {
        let resp = http
            .get(format!("{admin_base}/v1/admin/bootstrap"))
            .header("authorization", format!("Bearer {}", raw_tok.as_str()))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body = resp.bytes().await.unwrap();
        let boot: InstallerBootstrapResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(boot.token_id, tok_summary.token_id);
        assert_eq!(boot.token_remaining_uses, Some(2));
        assert_eq!(boot.beacons.len(), 1);
        assert!(!boot.policies.is_empty());
    }

    // 4. Consume both allowed uses; 3rd use fails closed
    assert!(rig
        .server_state
        .token_store
        .consume(&raw_tok, TokenScope::Enroll));
    assert!(rig
        .server_state
        .token_store
        .consume(&raw_tok, TokenScope::Enroll));
    assert!(!rig
        .server_state
        .token_store
        .consume(&raw_tok, TokenScope::Enroll));
    let exhausted = http
        .get(format!("{admin_base}/v1/admin/bootstrap"))
        .header("authorization", format!("Bearer {}", raw_tok.as_str()))
        .send()
        .await
        .unwrap();
    assert_eq!(exhausted.status(), 401);

    // 5. Issue & immediately revoke a token, logging signed audit entries with ZERO raw token leakage (U2)
    let (rev_sum, rev_tok) = rig.server_state.token_store.issue_bounded(
        TokenScope::Enroll,
        Duration::from_secs(600),
        5,
        Some("revoked-batch".to_string()),
    );
    let mut ev_issue = lanlock_core::audit::AuditEvent::new(
        lanlock_core::audit::AuditComponent::LanLockServer,
        None,
        AuditOutcome::EnrollmentTokenIssued,
        lanlock_proto::error::ReasonCode::Ok.as_u16(),
        rig.server_state.monotonic_ms(),
    );
    ev_issue.trigger_source = Some(format!("token_id={}", rev_sum.token_id));
    rig.server_state.record_audit(ev_issue);

    assert!(rig
        .server_state
        .token_store
        .revoke_by_id(rev_sum.token_id)
        .is_some());
    assert!(!rig
        .server_state
        .token_store
        .consume(&rev_tok, TokenScope::Enroll));

    let mut ev_rev = lanlock_core::audit::AuditEvent::new(
        lanlock_core::audit::AuditComponent::LanLockServer,
        None,
        AuditOutcome::EnrollmentTokenRevoked,
        lanlock_proto::error::ReasonCode::Ok.as_u16(),
        rig.server_state.monotonic_ms(),
    );
    ev_rev.trigger_source = Some(format!("token_id={}", rev_sum.token_id));
    rig.server_state.record_audit(ev_rev);

    let audits = rig.server_store.list_audits().unwrap();
    verify_audit_chain(&audits, &rig.server_pk).expect("audit chain valid");
    let serialized_audits = serde_json::to_string(&audits).unwrap();
    assert!(!serialized_audits.contains(rev_tok.as_str()));
    assert!(!serialized_audits.contains(raw_tok.as_str()));
}

#[tokio::test]
async fn test_lanlockbg2_asymmetric_escrow_enrollment_offline_unlock_and_rollback_on_escrow_fail() {
    let rig = TestRig::spawn(1, 1, vec!["vol-init".to_string()], 7922, "127.0.0.1").await;
    let (admin_addr, _admin_h) =
        spawn_server_admin_http("127.0.0.1:0".parse().unwrap(), rig.server_state.clone())
            .await
            .unwrap();

    // Dedicated beacon with direct access to token_store
    let b_sk = generate_ed25519_keypair();
    let b_pk = b_sk.verifying_key();
    let mut asn = lanlock_beacon::asn::TableAsnResolver::default();
    asn.add_mapping("127.0.0.0/8".parse().unwrap(), 7922);
    let b_state = Arc::new(lanlock_beacon::BeaconRuntimeState::new(
        "anaconda-beacon-1".to_string(),
        b_sk,
        generate_secret32(),
        Arc::new(lanlock_core::store::InMemoryBeaconStore::new()),
        Arc::new(lanlock_core::audit::MemoryAuditSink::new()),
        Arc::new(asn),
    ));
    let bcn_tok = b_state
        .token_store
        .issue(TokenScope::Enroll, Duration::from_secs(300));
    let (b_addr, _b_h) =
        lanlock_beacon::spawn_beacon_http("127.0.0.1:0".parse().unwrap(), Arc::clone(&b_state))
            .await
            .unwrap();

    let (pub_k, priv_k) = generate_breakglass_asymmetric_keypair();
    let escrow_store = Arc::new(MockEscrowStore {
        expected_bearer: "escrow-bearer-xyz".to_string(),
        fail_with_500: false,
        uploads: Mutex::new(Vec::new()),
    });
    let (escrow_addr, _esc_h) = spawn_mock_escrow(escrow_store.clone()).await;

    let (_, srv_tok) = rig.server_state.token_store.issue_bounded(
        TokenScope::Enroll,
        Duration::from_secs(300),
        2,
        Some("anaconda-escrow-test".to_string()),
    );

    let luks = MockLuksBackend::new();
    luks.add_mock_volume(
        "/dev/vda3",
        "aaaaaaaa-1111-2222-3333-444444444444",
        2,
        32,
        0,
        b"anaconda-manual-pass",
    );

    let tmp = tempfile::tempdir().unwrap();
    let bg_staging = tmp.path().join("staged.llbg");
    let req = EnrollRequest {
        display_name: "rhel9-anaconda-01".to_string(),
        devices: vec!["/dev/vda3".to_string()],
        existing_admin_passphrase: Zeroizing::new(b"anaconda-manual-pass".to_vec()),
        server_addr: rig.server_addr,
        server_pk_hex: hex::encode(rig.server_pk.to_bytes()),
        server_admin_url: Some(format!("http://{admin_addr}")),
        server_enroll_token: Some(srv_tok.clone()),
        policy_id: Some(rig.policy.policy_id),
        beacons: vec![EnrollBeaconInput {
            beacon_id: "anaconda-beacon-1".to_string(),
            exchange_url: format!("http://{b_addr}/v1/beacon/exchange"),
            admin_url: Some(format!("http://{b_addr}")),
            beacon_pk_hex: hex::encode(b_pk.to_bytes()),
            enroll_token: Some(bcn_tok),
            allowed_asns: vec![7922],
        }],
        beacon_threshold_m: 1,
        canaries: vec![],
        network: NetworkBootConfig {
            interface: "enp1s0".to_string(),
            mac_address: "02:00:00:00:00:01".to_string(),
            mode: NetMode::Dhcp,
            static_ip_cidr: None,
            static_gateway: None,
            static_dns: vec![],
            ntp_servers: vec![],
        },
        use_beacon_relay: false,
        allow_duress_execution: false,
        retry_budget_secs: 120,
        use_existing_passphrase_for_breakglass: false,
        breakglass_out: bg_staging.clone(),
        breakglass_encrypt_passphrase: None,
        breakglass_pubkey: Some(pub_k.clone()),
        breakglass_escrow: Some(EnrollEscrowConfig {
            endpoint_url: format!("http://{escrow_addr}/uploads/"),
            bearer_token: Some(Zeroizing::new("escrow-bearer-xyz".to_string())),
            ca_bundle_pem_path: None,
            allow_insecure_loopback_http: true,
        }),
        confirm_escrow: true,
        identity_key_dir: tmp.path().join("etc/lanlock"),
    };

    let reg =
        RegistrationClient::Online(OnlineTokenRegistrationClient::new(reqwest::Client::new()));
    let kp = AutoKeyProtectionProvider {
        force_file_fallback: true,
    };
    let initramfs = MockInitramfsAdapter::new(tmp.path());

    let outcome = enroll_client(
        &req,
        &luks,
        &kp,
        &initramfs,
        &reg,
        &rig.hw,
        &rig.lan,
        |_| false,
    )
    .await
    .expect("asymmetric escrow enrollment succeeds");
    assert!(outcome.escrow_receipt.is_some());
    assert_eq!(
        outcome.escrow_receipt.as_ref().unwrap().envelope_format,
        "LANLOCKBG2"
    );

    // Retrieve escrowed blob from mock server & verify offline decryption + offline LUKS unlock (SC-015)
    let uploaded = escrow_store.uploads.lock().unwrap().clone();
    assert_eq!(uploaded.len(), 1);
    assert_eq!(uploaded[0].2, "LANLOCKBG2");
    assert_eq!(detect_envelope_format(&uploaded[0].1), Some("LANLOCKBG2"));

    let downloaded_path = tmp.path().join("downloaded.llbg");
    std::fs::write(&downloaded_path, &uploaded[0].1).unwrap();
    let verified = verify_breakglass_package_with_privkey(&downloaded_path, &priv_k, &luks)
        .expect("offline LANLOCKBG2 decrypt & LUKS recovery verification passes");
    assert_eq!(
        verified.recovery_fingerprint,
        outcome.breakglass_manifest.recovery_fingerprint
    );

    // Now simulate escrow 500 failure -> LUKS slots MUST roll back cleanly, preserving manual slot 0 (SC-014)
    let failing_store = Arc::new(MockEscrowStore {
        expected_bearer: "escrow-bearer-xyz".to_string(),
        fail_with_500: true,
        uploads: Mutex::new(Vec::new()),
    });
    let (fail_escrow_addr, _fail_h) = spawn_mock_escrow(failing_store).await;
    let luks2 = MockLuksBackend::new();
    luks2.add_mock_volume(
        "/dev/vda4",
        "bbbbbbbb-1111-2222-3333-444444444444",
        2,
        32,
        0,
        b"anaconda-manual-pass",
    );
    let mut fail_req = req;
    fail_req.devices = vec!["/dev/vda4".to_string()];
    fail_req.breakglass_out = tmp.path().join("failed.llbg");
    fail_req.breakglass_escrow = Some(EnrollEscrowConfig {
        endpoint_url: format!("http://{fail_escrow_addr}/uploads/"),
        bearer_token: Some(Zeroizing::new("escrow-bearer-xyz".to_string())),
        ca_bundle_pem_path: None,
        allow_insecure_loopback_http: true,
    });

    let err = enroll_client(
        &fail_req,
        &luks2,
        &kp,
        &initramfs,
        &reg,
        &rig.hw,
        &rig.lan,
        |_| true,
    )
    .await
    .err()
    .expect("escrow failure must fail enrollment");
    assert!(matches!(err, WorkflowError::Escrow(_)));
    // Only slot 0 (manual Anaconda passphrase) remains!
    let info = luks2.inspect_volume("/dev/vda4").unwrap();
    assert_eq!(info.active_slots, vec![0]);
    assert_eq!(
        luks2
            .verify_key("/dev/vda4", b"anaconda-manual-pass")
            .unwrap(),
        Some(0)
    );
}
