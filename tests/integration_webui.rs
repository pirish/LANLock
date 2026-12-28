mod common;

use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use common::TestRig;
use lanlock_client::orchestrator::{run_unlock_orchestrator, UnlockOutcome};
use lanlock_core::{
    appliance::SessionSecurityConfig,
    audit::{AuditOutcome, MemoryAuditSink},
    model::ClientStatus,
    store::{ServerStore, SqliteServerStore},
};
use lanlock_proto::crypto::{generate_ed25519_keypair, generate_secret32};
use lanlock_server::{
    appliance::{
        generate_self_signed_lan_tls, init_appliance, AppliancePaths, InitApplianceRequest,
    },
    auth::{encode_base32_nopad, generate_totp_secret, totp_code_for_step},
    spawn_server, spawn_server_webui_https, ServerRuntimeState,
};
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

fn insecure_https_client() -> reqwest::Client {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap()
}

fn extract_cookie(resp: &reqwest::Response) -> Option<String> {
    resp.headers()
        .get_all(reqwest::header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|s| {
            s.split(';')
                .next()
                .filter(|kv| kv.starts_with("lanlock_session="))
                .map(str::to_string)
        })
}

fn extract_csrf(html: &str) -> String {
    let marker = r#"name="csrf_token" value=""#;
    let start = html.find(marker).expect("csrf_token hidden input present") + marker.len();
    let rest = &html[start..];
    let end = rest.find('"').expect("closing quote for csrf_token");
    rest[..end].to_string()
}

fn form_encode(pairs: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        out.push_str(&url_encode(k));
        out.push('=');
        out.push_str(&url_encode(v));
    }
    out
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// US2 / FR-025 / SC-013:
/// - `--allow-web-init` serves one-time-token HTTPS `/setup`, rejects bad token, initializes once,
///   and permanently locks `/setup` to `404`.
/// - 100% of unauthenticated requests to management routes are rejected and logged in the audit chain.
#[tokio::test]
async fn test_allow_web_init_wizard_and_unauthenticated_rejection_audit() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("web-init");
    std::fs::create_dir_all(&dir).unwrap();
    let paths = AppliancePaths::from_dir(&dir);
    let (cert, key) = generate_self_signed_lan_tls(&["127.0.0.1".to_string()]).unwrap();
    let store = Arc::new(SqliteServerStore::open(&paths.db_path).unwrap());
    let audit = Arc::new(MemoryAuditSink::new());
    let setup_tok = Zeroizing::new(
        "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2".to_string(),
    );

    let state = Arc::new(
        ServerRuntimeState::new(
            "uninitialized".to_string(),
            generate_ed25519_keypair(),
            generate_secret32(),
            Arc::clone(&store) as Arc<dyn ServerStore>,
            audit,
        )
        .with_appliance_context(
            paths,
            cert.as_bytes().to_vec(),
            key.as_bytes().to_vec(),
            Some(setup_tok.clone()),
        ),
    );
    let (w_addr, w_handle) = spawn_server_webui_https(
        "127.0.0.1:0".parse().unwrap(),
        cert.into_bytes(),
        key.into_bytes(),
        Arc::clone(&state),
    )
    .await
    .unwrap();
    let base = format!("https://{w_addr}");
    let http = insecure_https_client();

    // 1. GET /setup works while uninitialized; bad token rejected with 401
    let r_get = http.get(format!("{base}/setup")).send().await.unwrap();
    assert_eq!(r_get.status().as_u16(), 200);

    let r_bad = http
        .post(format!("{base}/setup"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form_encode(&[
            ("setup_token", "wrong-token"),
            ("server_id", "pi-zero-web"),
            ("username", "admin"),
            ("password", "Strong-WebInit-Pass-2026!"),
            ("preset", "strict"),
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad.status().as_u16(), 401);

    // 2. Valid one-time token initializes server and permanently locks /setup -> 404!
    let r_ok = http
        .post(format!("{base}/setup"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form_encode(&[
            ("setup_token", &setup_tok),
            ("server_id", "pi-zero-web"),
            ("username", "admin"),
            ("password", "Strong-WebInit-Pass-2026!"),
            ("preset", "strict"),
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok.status().as_u16(), 303);
    assert!(state.is_initialized());

    let r_locked = http.get(format!("{base}/setup")).send().await.unwrap();
    assert_eq!(r_locked.status().as_u16(), 404);

    // 3. SC-013: 100% of unauthenticated management routes rejected & recorded in signed audit log
    for path in [
        "/",
        "/clients",
        "/policies/default",
        "/audit",
        "/audit/export",
        "/beacons",
        "/panic",
        "/backup",
        "/settings",
    ] {
        let resp = http
            .get(format!("{base}{path}"))
            .header("accept", "application/json")
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status().as_u16(),
            401,
            "unauthenticated GET {path} must return 401"
        );
    }

    let audits = store.list_audits().unwrap();
    let unauth_cnt = audits
        .iter()
        .filter(|e| e.outcome == AuditOutcome::UnauthorizedAdminAccess)
        .count();
    assert!(unauth_cnt >= 9);

    w_handle.abort();
}

/// US2 / US3 / FR-025 / FR-026 / FR-029 / FR-031 / SC-013:
/// - Strict 3-failure login lockout (`429`), CSRF rejection (`403`), optional TOTP 2FA enable + login.
/// - Live Web UI operations (enrollment token, audit signal diagnostics, policy update, default policy,
///   lockout/reauthorize, live beacon health, panic arm/clear, encrypted backup export/verify/restore)
///   take immediate effect on `:7443`, while omitting Web UI leaves `:7443` unlocks unaffected (`FR-029`).
#[tokio::test]
async fn test_webui_lockout_csrf_totp_live_management_and_backup_flows() {
    let rig = TestRig::spawn(1, 1, vec!["vol-webui-1".to_string()], 7922, "127.0.0.1").await;
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("srv-ui");
    let loaded = init_appliance(
        &dir,
        InitApplianceRequest {
            server_id: "pi-zero-ui".to_string(),
            admin_username: "admin".to_string(),
            admin_password: Zeroizing::new("WebUI-Admin-Password-2026!".to_string()),
            tls_sans: vec!["127.0.0.1".to_string()],
            custom_tls_cert_pem: None,
            custom_tls_key_pem: None,
            session_security: SessionSecurityConfig::strict(),
            audit_max_entries: 10_000,
            force: false,
        },
    )
    .unwrap();

    // Seed rig's enrolled client + policy + beacon relay into `rig.server_state` with appliance metadata
    rig.server_store
        .upsert_appliance_meta(loaded.meta.clone())
        .unwrap();
    let (w_addr, w_handle) = spawn_server_webui_https(
        "127.0.0.1:0".parse().unwrap(),
        loaded.tls_cert_pem.clone(),
        loaded.tls_key_pem.clone(),
        Arc::clone(&rig.server_state),
    )
    .await
    .unwrap();
    // Keep TLS PEMs synced in runtime state for `/backup/export`
    rig.server_state.reload_identity_and_keys(
        loaded.meta.server_id.clone(),
        rig.server_sk.clone(),
        rig.server_storage_key.clone(),
        loaded.tls_cert_pem,
        loaded.tls_key_pem,
        false,
    );

    let base = format!("https://{w_addr}");
    let http = insecure_https_client();

    // 1. Strict default lockout after 3 consecutive failed logins (`FR-031`, `SC-013`)
    for attempt in 0..3 {
        let r = http
            .post(format!("{base}/login"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body(form_encode(&[
                ("username", "admin"),
                ("password", "Wrong-Password-Attempt!"),
            ]))
            .send()
            .await
            .unwrap();
        if attempt < 2 {
            assert_eq!(r.status().as_u16(), 401);
        } else {
            assert_eq!(r.status().as_u16(), 429);
        }
    }
    // Even valid password is blocked while locked out -> 429!
    let r_locked = http
        .post(format!("{base}/login"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form_encode(&[
            ("username", "admin"),
            ("password", "WebUI-Admin-Password-2026!"),
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(r_locked.status().as_u16(), 429);

    // Clear throttle (simulating local CLI recovery) and sign in!
    rig.server_state.login_throttle.clear_all();
    let r_login = http
        .post(format!("{base}/login"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form_encode(&[
            ("username", "admin"),
            ("password", "WebUI-Admin-Password-2026!"),
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(r_login.status().as_u16(), 303);
    let cookie = extract_cookie(&r_login).expect("session cookie issued");

    // 2. Dashboard, CSRF check, Enrollment Token generation, Beacons live health, Default Policy
    let dash_html = http
        .get(format!("{base}/"))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(dash_html.contains("pi-zero-ui"));
    let csrf = extract_csrf(&dash_html);

    // Bad CSRF token rejected with 403 Forbidden!
    let bad_csrf = http
        .post(format!("{base}/clients/enrollment-token"))
        .header("cookie", &cookie)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form_encode(&[
            ("csrf_token", "bad-csrf-value"),
            ("scope", "enroll"),
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_csrf.status().as_u16(), 403);

    // Valid CSRF issues single-use enrollment token
    let tok_page = http
        .post(format!("{base}/clients/enrollment-token"))
        .header("cookie", &cookie)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form_encode(&[
            ("csrf_token", &csrf),
            ("scope", "enroll"),
            ("ttl_secs", "600"),
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(tok_page.status().as_u16(), 200);
    assert!(tok_page
        .text()
        .await
        .unwrap()
        .contains("Issued Bearer Token"));

    // Live Beacon health probe shows rig's running beacon as reachable!
    let bcn_html = http
        .get(format!("{base}/beacons"))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(bcn_html.contains("beacon-1"));
    assert!(bcn_html.contains("reachable"));

    // 3. Lockout client in Web UI -> immediately blocks `:7443` unlock -> Re-Enable -> immediately unlocks!
    let cid = rig.client_id;
    let r_lck = http
        .post(format!("{base}/clients/{cid}/lockout"))
        .header("cookie", &cookie)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form_encode(&[("csrf_token", &csrf)]))
        .send()
        .await
        .unwrap();
    assert_eq!(r_lck.status().as_u16(), 303);

    let mut cfg = rig.client_config(false);
    cfg.retry_budget = Duration::from_millis(80);
    let out_lck = run_unlock_orchestrator(
        &cfg,
        &reqwest::Client::new(),
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;
    assert!(matches!(out_lck, UnlockOutcome::FallbackConsole { .. }));

    // Re-authorize via Web UI -> immediately restores `:7443` unlock!
    let r_re = http
        .post(format!("{base}/clients/{cid}/reauthorize"))
        .header("cookie", &cookie)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form_encode(&[("csrf_token", &csrf)]))
        .send()
        .await
        .unwrap();
    assert_eq!(r_re.status().as_u16(), 303);

    let out_ok = run_unlock_orchestrator(
        &cfg,
        &reqwest::Client::new(),
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;
    assert!(matches!(out_ok, UnlockOutcome::Unlocked { .. }));

    // 4. Audit page displays per-signal diagnostics (`GatewayMac=Pass`) & Default Policy saves cleanly
    let audit_html = http
        .get(format!("{base}/audit"))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(audit_html.contains("GatewayMac=Pass"));

    let r_def_pol = http
        .post(format!("{base}/policies/default"))
        .header("cookie", &cookie)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form_encode(&[
            ("csrf_token", &csrf),
            ("allowed_gateway_macs", "aa:bb:cc:dd:ee:01"),
            ("allowed_asns", "AS7922"),
            ("duress_mode", "fail_closed_only"),
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(r_def_pol.status().as_u16(), 303);

    // 5. Optional TOTP 2FA enrollment + enforcement on login!
    let totp_secret = generate_totp_secret();
    let totp_b32 = encode_base32_nopad(totp_secret.as_ref());
    let now_step = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 30;
    let live_code = totp_code_for_step(totp_secret.as_ref(), now_step);
    let r_totp = http
        .post(format!("{base}/settings/totp"))
        .header("cookie", &cookie)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form_encode(&[
            ("csrf_token", &csrf),
            ("action", "enable"),
            ("secret_b32", &totp_b32),
            ("totp_code", &live_code),
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(r_totp.status().as_u16(), 303);

    // Login without TOTP code is now rejected (401), login WITH live 6-digit code succeeds (303)!
    let r_no_totp = http
        .post(format!("{base}/login"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form_encode(&[
            ("username", "admin"),
            ("password", "WebUI-Admin-Password-2026!"),
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(r_no_totp.status().as_u16(), 401);

    let r_with_totp = http
        .post(format!("{base}/login"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form_encode(&[
            ("username", "admin"),
            ("password", "WebUI-Admin-Password-2026!"),
            ("totp_code", &live_code),
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(r_with_totp.status().as_u16(), 303);

    // 6. Web UI Encrypted Backup Export + Dry-Run Verify + Wrong-Passphrase Rejection + Live Restore
    let r_exp = http
        .post(format!("{base}/backup/export"))
        .header("cookie", &cookie)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form_encode(&[
            ("csrf_token", &csrf),
            ("passphrase", "WebUI-Backup-Pass-2026!"),
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(r_exp.status().as_u16(), 200);
    let bak_json = r_exp.text().await.unwrap();

    let r_ver_ok = http
        .post(format!("{base}/backup/verify"))
        .header("cookie", &cookie)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form_encode(&[
            ("csrf_token", &csrf),
            ("archive_data", &bak_json),
            ("passphrase", "WebUI-Backup-Pass-2026!"),
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ver_ok.status().as_u16(), 200);
    assert!(r_ver_ok
        .text()
        .await
        .unwrap()
        .contains("Backup Verified OK"));

    let r_ver_bad = http
        .post(format!("{base}/backup/verify"))
        .header("cookie", &cookie)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form_encode(&[
            ("csrf_token", &csrf),
            ("archive_data", &bak_json),
            ("passphrase", "Wrong-Backup-Pass-2026!"),
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ver_bad.status().as_u16(), 400);

    // Restore requires confirm_overwrite checkbox; with confirmation it restores & hot-reloads cleanly!
    let r_rest_noconf = http
        .post(format!("{base}/backup/restore"))
        .header("cookie", &cookie)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form_encode(&[
            ("csrf_token", &csrf),
            ("archive_data", &bak_json),
            ("passphrase", "WebUI-Backup-Pass-2026!"),
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(r_rest_noconf.status().as_u16(), 400);

    // Lock out client, then restore backup -> client returns to Active immediately via hot-reload!
    let mut c_mut = rig.server_store.get_client(&cid).unwrap().unwrap();
    c_mut.status = ClientStatus::LockedOut;
    rig.server_store.upsert_client(c_mut).unwrap();

    let r_rest_ok = http
        .post(format!("{base}/backup/restore"))
        .header("cookie", &cookie)
        .header("content-type", "application/x-www-form-urlencoded")
        .body(form_encode(&[
            ("csrf_token", &csrf),
            ("archive_data", &bak_json),
            ("passphrase", "WebUI-Backup-Pass-2026!"),
            ("confirm_overwrite", "true"),
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(r_rest_ok.status().as_u16(), 303);
    assert_eq!(
        rig.server_store.get_client(&cid).unwrap().unwrap().status,
        ClientStatus::Active
    );

    // 7. FR-029: Stopping/disabling the Web UI leaves `:7443` early-boot client unlocks 100% unaffected!
    w_handle.abort();
    let (isolated_addr, iso_handle) = spawn_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&rig.server_state),
    )
    .await
    .unwrap();
    cfg.server_addr = isolated_addr;
    let out_isolated = run_unlock_orchestrator(
        &cfg,
        &reqwest::Client::new(),
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;
    assert!(matches!(out_isolated, UnlockOutcome::Unlocked { .. }));

    iso_handle.abort();
}
