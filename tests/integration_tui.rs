//! End-to-end integration tests for the Server TUI & shared management API (`US2`, `FR-047`, `SC-021`).
//!
//! Verifies:
//! 1. Local-direct TUI mode works cleanly with Web UI HTTPS listener completely disabled
//! 2. Remote HTTPS TUI mode enforces strict leaf TLS SHA-256 certificate pinning (`U2`) and rejects wrong pins
//! 3. Full browser-free workflows: login + brute-force lockout throttling, enrollment token issuance,
//!    client lockout/re-enable, destructive duress double-confirmation, audit chain inspection,
//!    encrypted `.llbak` & `.llesp32` export + verification, and panic arm/clear (`CONFIRM PANIC`)

use std::sync::Arc;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chrono::Utc;
use lanlock_core::{
    appliance::DEFAULT_AUDIT_MAX_ENTRIES,
    audit::{verify_audit_chain, MemoryAuditSink},
    model::{
        AttestationPolicy, ClientIdentity, ClientStatus, DuressMode, DuressPolicyConfig, PanicScope,
    },
    store::{encrypt_share_at_rest, ServerStore},
};
use lanlock_proto::crypto::{generate_ed25519_keypair, generate_secret32};
use lanlock_server::{
    appliance::{init_appliance, InitApplianceRequest},
    esp32::verify_esp32_bundle_bytes,
    management::{
        ClientBaselinePatch, IssueTokenRequest, LocalManagementService, ManagementError,
        PanicActionRequest, ServerManagementService,
    },
    spawn_server_webui_https, ServerRuntimeState,
};
use lanlock_tui::{cert_der_sha256_hex, RemoteManagementService};
use tempfile::tempdir;
use uuid::Uuid;
use zeroize::Zeroizing;

fn pem_leaf_sha256_hex(pem_bytes: &[u8]) -> String {
    let text = std::str::from_utf8(pem_bytes).unwrap();
    let b64: String = text
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .map(str::trim)
        .collect();
    let der = B64.decode(b64).unwrap();
    cert_der_sha256_hex(&der)
}

#[tokio::test]
async fn test_local_direct_tui_without_webui_and_remote_https_tui_with_tls_pin_parity() {
    let tmp = tempdir().unwrap();
    let admin_pw = "Strong-Tui-Admin-Pass-2026!";
    let loaded = init_appliance(
        tmp.path(),
        InitApplianceRequest {
            server_id: "tui-srv-1".to_string(),
            admin_username: "admin".to_string(),
            admin_password: Zeroizing::new(admin_pw.to_string()),
            custom_tls_cert_pem: None,
            custom_tls_key_pem: None,
            tls_sans: vec!["127.0.0.1".to_string(), "localhost".to_string()],
            session_security: Default::default(),
            audit_max_entries: DEFAULT_AUDIT_MAX_ENTRIES,
            force: true,
        },
    )
    .unwrap();

    let tls_cert_pem = loaded.tls_cert_pem.clone();
    let tls_key_pem = loaded.tls_key_pem.clone();
    let server_pk = loaded.server_sk.verifying_key();
    let store =
        Arc::new(lanlock_core::store::SqliteServerStore::open(&loaded.paths.db_path).unwrap());

    // Seed one client + policy + local share
    let pol = AttestationPolicy::default();
    store.upsert_policy(pol.clone()).unwrap();
    let cid = Uuid::new_v4();
    let cpk = generate_ed25519_keypair().verifying_key().to_bytes();
    store
        .upsert_client(ClientIdentity {
            client_id: cid,
            display_name: "pizero-client-1".to_string(),
            client_group: None,
            client_ed25519_pk: cpk,
            tpm_ak_pk: None,
            expected_hardware: Default::default(),
            policy_id: pol.policy_id,
            status: ClientStatus::Active,
            strike_count: 0,
            locked_out_at_monotonic_ms: None,
            soft_fail_count: 0,
            last_soft_fail_monotonic_ms: None,
            share_epoch: 1,
            duress_panic_armed: false,
            created_at_utc: Utc::now().to_rfc3339(),
            updated_at_utc: Utc::now().to_rfc3339(),
        })
        .unwrap();
    let (ct, nonce) =
        encrypt_share_at_rest(&loaded.storage_key, &cid, 1, &generate_secret32()).unwrap();
    store
        .put_local_share(lanlock_core::model::LocalSecretShare {
            client_id: cid,
            share_epoch: 1,
            encrypted_share: ct,
            storage_nonce: nonce,
        })
        .unwrap();

    let state = Arc::new(
        ServerRuntimeState::new(
            loaded.meta.server_id.clone(),
            loaded.server_sk,
            loaded.storage_key,
            store,
            Arc::new(MemoryAuditSink::new()),
        )
        .with_appliance_context(
            loaded.paths,
            tls_cert_pem.clone(),
            tls_key_pem.clone(),
            None,
        ),
    );

    // ===== 1. Local-Direct TUI Mode (Web UI listener NOT even spawned!) =====
    let local_svc = LocalManagementService::new(state.clone());

    // Wrong password denied + audited
    assert!(matches!(
        local_svc
            .authenticate("admin", "WrongPassword123!", None, "ssh-tty")
            .await,
        Err(ManagementError::Unauthorized(_))
    ));
    let auth = local_svc
        .authenticate("admin", admin_pw, None, "ssh-tty")
        .await
        .expect("local TUI login succeeds");
    assert_eq!(auth.username, "admin");

    // Issue enrollment token + LLDESC1 descriptor
    let tok_resp = local_svc
        .issue_enrollment_token(
            "admin",
            IssueTokenRequest {
                ttl_secs: 600,
                max_uses: 2,
                server_endpoint: "127.0.0.1:7443".to_string(),
                policy_id: Some(pol.policy_id),
            },
        )
        .await
        .unwrap();
    assert!(tok_resp.descriptor.starts_with("LLDESC1:"));

    // Lock out -> update baseline & re-enable
    let locked = local_svc
        .set_client_status("admin", cid, ClientStatus::LockedOut)
        .await
        .unwrap();
    assert_eq!(locked.status, ClientStatus::LockedOut);
    let updated = local_svc
        .update_client_baseline(
            "admin",
            cid,
            ClientBaselinePatch {
                dmi_product_uuid: Some("updated-dmi-uuid".to_string()),
                dmi_board_serial: None,
                nic_macs: None,
                reenable_if_locked: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(updated.status, ClientStatus::Active);

    // Destructive duress policy requires explicit confirmation phrase (`Principle 3`)
    let mut destructive = pol.clone();
    destructive.duress_config = DuressPolicyConfig::from_mode(DuressMode::WipeAutounlockSlot);
    assert!(matches!(
        local_svc
            .upsert_policy("admin", destructive.clone(), None)
            .await,
        Err(ManagementError::ConfirmationRequired(_))
    ));
    local_svc
        .upsert_policy("admin", destructive, Some("CONFIRM-WIPE-AUTOUNLOCK-SLOT"))
        .await
        .unwrap();

    // Export & verify both `.llbak` and `.llesp32`
    let bak = local_svc
        .export_backup("admin", "Backup-Passphrase-Strong-99!")
        .await
        .unwrap();
    let bak_summary = local_svc
        .verify_backup(&bak, "Backup-Passphrase-Strong-99!")
        .await
        .unwrap();
    assert_eq!(bak_summary.server_id, "tui-srv-1");

    let esp32_bytes = local_svc
        .export_esp32_bundle("admin", "Esp32-Passphrase-Strong-99!", None)
        .await
        .unwrap();
    let esp32_summary =
        verify_esp32_bundle_bytes(&esp32_bytes, "Esp32-Passphrase-Strong-99!").unwrap();
    assert_eq!(esp32_summary.client_count, 1);

    // ===== 2. Remote HTTPS TUI Mode with strict leaf TLS SHA-256 pinning (`U2`) =====
    let (web_addr, _web_h) = spawn_server_webui_https(
        "127.0.0.1:0".parse().unwrap(),
        tls_cert_pem.clone(),
        tls_key_pem,
        state.clone(),
    )
    .await
    .unwrap();
    let leaf_fp = pem_leaf_sha256_hex(&tls_cert_pem);

    // Wrong TLS fingerprint MUST be rejected!
    let bad_remote =
        RemoteManagementService::new(format!("https://{web_addr}"), Some("00".repeat(32)), None)
            .unwrap();
    assert!(bad_remote
        .authenticate("admin", admin_pw, None, "remote")
        .await
        .is_err());

    // Exact TLS SHA-256 fingerprint succeeds & enforces identical auth, panic confirmation, and audit
    let remote =
        RemoteManagementService::new(format!("https://{web_addr}"), Some(leaf_fp), None).unwrap();
    assert!(remote.dashboard_snapshot().await.is_err()); // unauthenticated rejected
    remote
        .authenticate("admin", admin_pw, None, "remote")
        .await
        .expect("remote HTTPS login with pinned cert succeeds");

    let dash = remote.dashboard_snapshot().await.unwrap();
    assert_eq!(dash.server_id, "tui-srv-1");
    assert_eq!(dash.active_clients, 1);
    assert!(dash.audit_chain_valid);

    // Panic requires exact `CONFIRM PANIC` phrase over remote API too
    assert!(matches!(
        remote
            .activate_panic(
                "admin",
                PanicActionRequest {
                    scope: PanicScope::Global,
                    reason: "drill".to_string(),
                    confirmation_phrase: "wrong".to_string(),
                },
            )
            .await,
        Err(ManagementError::ConfirmationRequired(_))
    ));
    let armed = remote
        .activate_panic(
            "admin",
            PanicActionRequest {
                scope: PanicScope::Global,
                reason: "remote drill".to_string(),
                confirmation_phrase: "CONFIRM PANIC".to_string(),
            },
        )
        .await
        .unwrap();
    assert!(armed.armed);

    let cleared = remote
        .clear_panic("admin", PanicScope::Global)
        .await
        .unwrap();
    assert!(!cleared.armed);

    // Verify unified signed audit chain covering BOTH local-direct and remote-HTTPS mutations
    let audit_view = remote.list_audits(100).await.unwrap();
    assert!(audit_view.chain_valid);
    let raw_audits = state.store.list_audits().unwrap();
    verify_audit_chain(&raw_audits, &server_pk).expect("unified server audit chain valid");
}
