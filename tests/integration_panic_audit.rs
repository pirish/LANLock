mod common;

use std::time::Duration;

use common::TestRig;
use lanlock_client::orchestrator::{run_unlock_orchestrator, DuressSource, UnlockOutcome};
use lanlock_core::{
    audit::{verify_audit_chain, AuditChainError},
    model::{BeaconClientStatus, ClientStatus, DuressAction, DuressMode, PanicScope},
    store::{BeaconStore, ServerStore},
    tokens::TokenScope,
};
use lanlock_enroll::admin_ops::{
    export_audit_log, panic_arm, panic_clear, reauthorize_client, update_duress_policy,
    verify_audit_export_file, DuressPolicyUpdateParams,
};
use lanlock_server::admin::spawn_server_admin_http;
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;

/// US3 / FR-023 / FR-024 / SC-008 / SC-010:
/// - Arming group-scoped panic on an off-site beacon immediately blocks unlock even while a
///   seized local LAN Lock server returns `ALLOW` (`DURESS > LOCKOUT > SOFT_FAIL > ALLOW`).
/// - Erroneous panic cleared before any wipe moves clients into safe `LockedOut` suspension;
///   explicit `reauthorize` (rejected while panic active) restores normal unattended `ALLOW` unlock.
#[tokio::test]
async fn test_scoped_panic_seized_server_precedence_and_clear_reauthorize_recovery() {
    let rig = TestRig::spawn(1, 1, vec!["vol-panic-1".to_string()], 7922, "127.0.0.1").await;
    let http = reqwest::Client::new();

    // Assign client to group "rack-a" on beacon 0 (keep FailClosedOnly first to test non-destructive panic)
    let mut b_rec = rig.beacons[0]
        .store
        .get_client(&rig.client_id)
        .unwrap()
        .unwrap();
    b_rec.client_group = Some("rack-a".to_string());
    b_rec.duress_opt_in = false;
    rig.beacons[0].store.upsert_client(b_rec).unwrap();

    let beacon_base = rig.beacons[0]
        .exchange_url
        .trim_end_matches("/v1/beacon/exchange")
        .to_string();
    let b_panic_tok = rig.beacons[0]
        .state
        .token_store
        .issue_reusable(TokenScope::PanicAdmin, Duration::from_secs(60));

    // 1. Arm GROUP panic on off-site beacon while seized local LAN Lock server is healthy (returns ALLOW)
    let arm_resp = panic_arm(
        &http,
        &beacon_base,
        &b_panic_tok,
        PanicScope::Group {
            group: "rack-a".to_string(),
        },
        "burglary suspected",
        "owner-phone",
    )
    .await
    .unwrap();
    assert_eq!(arm_resp.status, "panic_armed");
    assert_eq!(arm_resp.affected_clients, 1);

    let mut cfg = rig.client_config(false);
    cfg.retry_budget = Duration::from_millis(80);
    let out_panicked = run_unlock_orchestrator(
        &cfg,
        &http,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;
    // Seized server returned ALLOW, but beacon panic overrode unlock cleanly!
    assert!(matches!(
        out_panicked,
        UnlockOutcome::FallbackConsole { .. }
    ));

    // Re-authorization MUST be refused (HTTP 409) while active panic still covers the client!
    let reauth_while_armed =
        reauthorize_client(&http, &beacon_base, &b_panic_tok, rig.client_id, "owner").await;
    assert!(reauth_while_armed.is_err());

    // 2. False alarm! Clear panic -> client remains safely suspended (`LockedOut`) until re-authorized!
    let clear_resp = panic_clear(
        &http,
        &beacon_base,
        &b_panic_tok,
        PanicScope::Group {
            group: "rack-a".to_string(),
        },
        "false alarm verified on-site",
        "owner",
    )
    .await
    .unwrap();
    assert_eq!(clear_resp.status, "panic_cleared");
    assert_eq!(clear_resp.affected_clients, 1);

    let out_still_suspended = run_unlock_orchestrator(
        &cfg,
        &http,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;
    assert!(matches!(
        out_still_suspended,
        UnlockOutcome::FallbackConsole { .. }
    ));

    // 3. Explicit administrator re-authorization restores normal unattended `ALLOW` unlock (`SC-010`)!
    let reauth_ok = reauthorize_client(&http, &beacon_base, &b_panic_tok, rig.client_id, "owner")
        .await
        .unwrap();
    assert_eq!(reauth_ok.status, "reauthorized");

    let out_restored = run_unlock_orchestrator(
        &cfg,
        &http,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;
    assert!(matches!(out_restored, UnlockOutcome::Unlocked { .. }));
}

/// US3 / FR-023 / Clarifications Q4:
/// In a 2-of-3 multi-beacon deployment:
/// - 1 panicked beacon immediately blocks unlock (even with seized server ALLOW & 2 healthy beacons)
///   and NEVER executes `WipeAllKeyslots` below quorum.
/// - 2 distinct panicked beacons satisfy the M=2 quorum, execute `WipeAllKeyslots`, and revoke their
///   remote shares (`FR-022`).
#[tokio::test]
async fn test_multi_beacon_2_of_3_panic_quorum_gating_and_share_revocation() {
    let rig = TestRig::spawn(2, 3, vec!["vol-quorum-1".to_string()], 7922, "127.0.0.1").await;
    let http = reqwest::Client::new();

    // Opt in client to WipeAllKeyslots on all 3 beacons via double-confirmed API
    for b in &rig.beacons {
        let base = b
            .exchange_url
            .trim_end_matches("/v1/beacon/exchange")
            .to_string();
        let pol_tok = b
            .state
            .token_store
            .issue(TokenScope::PolicyAdmin, Duration::from_secs(60));
        update_duress_policy(
            &http,
            &base,
            &pol_tok,
            &DuressPolicyUpdateParams {
                client_id: rig.client_id,
                client_group: None,
                duress_mode: DuressMode::WipeAllSlots,
                trigger_on_hostile_indicator: false,
                trigger_on_admin_panic: true,
                trigger_on_deadman_escalation: false,
                post_duress_action: None,
                soft_fail_lockout_threshold: None,
                soft_fail_dedup_window_secs: None,
                breakglass_confirmed: true,
                confirmation_phrase: Some("CONFIRM-WIPE-ALL-SLOTS".to_string()),
            },
            None,
        )
        .await
        .unwrap();
    }

    let mut cfg = rig.client_config(false);
    cfg.allow_duress_execution = true;
    cfg.retry_budget = Duration::from_millis(80);

    // 1. Arm panic ONLY on Beacon #3 (leaving Beacons #1 & #2 healthy + server ALLOW!)
    //    Client MUST poll all beacons, see Beacon #3's panic, REFUSE unlock (`LOCKOUT`),
    //    and MUST NOT execute `WipeAllKeyslots` because 1 < M=2!
    let b3_base = rig.beacons[2]
        .exchange_url
        .trim_end_matches("/v1/beacon/exchange")
        .to_string();
    let b3_tok = rig.beacons[2]
        .state
        .token_store
        .issue_reusable(TokenScope::PanicAdmin, Duration::from_secs(60));
    panic_arm(
        &http,
        &b3_base,
        &b3_tok,
        PanicScope::Client {
            client_id: rig.client_id,
        },
        "single beacon alert",
        "owner",
    )
    .await
    .unwrap();

    let out_below_quorum = run_unlock_orchestrator(
        &cfg,
        &http,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;
    assert!(
        matches!(out_below_quorum, UnlockOutcome::FallbackConsole { .. }),
        "1-of-2 panic MUST block unlock without executing wipe_all_slots, got {out_below_quorum:?}"
    );
    // Beacon #3 revoked its share when issuing DURESS
    assert!(rig.beacons[2]
        .store
        .get_remote_share(&rig.client_id)
        .unwrap()
        .is_none());
    assert_eq!(
        rig.beacons[2]
            .store
            .get_client(&rig.client_id)
            .unwrap()
            .unwrap()
            .client_status,
        BeaconClientStatus::Revoked
    );

    // 2. Arm panic on Beacon #1 AND Beacon #2 -> 2 distinct verified issuers meet M=2 quorum!
    for b in [&rig.beacons[0], &rig.beacons[1]] {
        let base = b
            .exchange_url
            .trim_end_matches("/v1/beacon/exchange")
            .to_string();
        let tok = b
            .state
            .token_store
            .issue(TokenScope::PanicAdmin, Duration::from_secs(60));
        panic_arm(
            &http,
            &base,
            &tok,
            PanicScope::Global,
            "confirmed seizure",
            "owner",
        )
        .await
        .unwrap();
    }

    let out_quorum_met = run_unlock_orchestrator(
        &cfg,
        &http,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;
    match out_quorum_met {
        UnlockOutcome::DuressVerified { source, action, .. } => {
            assert_eq!(source, DuressSource::OffsiteBeacon);
            assert_eq!(action, DuressAction::WipeAllKeyslots);
        }
        other => panic!("expected verified WipeAllKeyslots at M=2 quorum, got {other:?}"),
    }
    assert!(rig.beacons[0]
        .store
        .get_remote_share(&rig.client_id)
        .unwrap()
        .is_none());
    assert!(rig.beacons[1]
        .store
        .get_remote_share(&rig.client_id)
        .unwrap()
        .is_none());
}

/// FR-022 / Clarifications Q5:
/// Server & beacon audit logs are hash-chained and Ed25519-signed; exporting via
/// `GET /v1/admin/audit/export` verifies offline and detects payload tampering, entry deletion,
/// and wrong signing keys.
#[tokio::test]
async fn test_tamper_evident_audit_export_and_offline_verification() {
    let rig = TestRig::spawn(1, 1, vec!["vol-audit-1".to_string()], 7922, "127.0.0.1").await;
    let (admin_addr, admin_handle) =
        spawn_server_admin_http("127.0.0.1:0".parse().unwrap(), rig.server_state.clone())
            .await
            .unwrap();
    let admin_url = format!("http://{admin_addr}");
    let http = reqwest::Client::new();

    // Generate multiple audit events (normal unlock + panic arm + panic clear + reauthorize)
    let cfg = rig.client_config(false);
    let _ = run_unlock_orchestrator(
        &cfg,
        &http,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;

    let panic_tok = rig
        .server_state
        .token_store
        .issue_reusable(TokenScope::PanicAdmin, Duration::from_secs(60));
    panic_arm(
        &http,
        &admin_url,
        &panic_tok,
        PanicScope::Global,
        "audit drill",
        "auditor",
    )
    .await
    .unwrap();
    panic_clear(
        &http,
        &admin_url,
        &panic_tok,
        PanicScope::Global,
        "drill complete",
        "auditor",
    )
    .await
    .unwrap();
    reauthorize_client(&http, &admin_url, &panic_tok, rig.client_id, "auditor")
        .await
        .unwrap();

    // Verify client is Active again on server
    assert_eq!(
        rig.server_store
            .get_client(&rig.client_id)
            .unwrap()
            .unwrap()
            .status,
        ClientStatus::Active
    );

    // Export server audit log (requires AuditRead token; wrong scope returns 401)
    assert!(export_audit_log(&http, &admin_url, &panic_tok)
        .await
        .is_err());
    let audit_tok = rig
        .server_state
        .token_store
        .issue_reusable(TokenScope::AuditRead, Duration::from_secs(60));
    let bundle = export_audit_log(&http, &admin_url, &audit_tok)
        .await
        .unwrap();
    assert!(bundle.event_count >= 4);

    // Write exported file and verify offline with pinned server PK
    let tmp = tempdir().unwrap();
    let export_path = tmp.path().join("server-audit.json");
    std::fs::write(&export_path, serde_json::to_string_pretty(&bundle).unwrap()).unwrap();
    let report =
        verify_audit_export_file(&export_path, Some(&hex::encode(rig.server_pk.to_bytes())))
            .expect("valid server audit chain");
    assert_eq!(report.entries_verified, bundle.event_count);

    // Tamper with entry #2 reason_code -> offline verification MUST fail on seq 2!
    let mut tampered = bundle.events.clone();
    tampered[1].reason_code = 0xFFFF;
    assert_eq!(
        verify_audit_chain(&tampered, &rig.server_pk),
        Err(AuditChainError::EntryHashMismatch { seq: 2 })
    );

    // Delete entry #2 -> sequence gap detected at index 1!
    let mut deleted = bundle.events.clone();
    deleted.remove(1);
    assert_eq!(
        verify_audit_chain(&deleted, &rig.server_pk),
        Err(AuditChainError::SequenceMismatch {
            index: 1,
            expected: 2,
            found: 3
        })
    );

    // Wrong verifying key rejected!
    let wrong_pk_hex = hex::encode(
        lanlock_proto::crypto::generate_ed25519_keypair()
            .verifying_key()
            .to_bytes(),
    );
    assert!(verify_audit_export_file(&export_path, Some(&wrong_pk_hex)).is_err());

    // Also verify beacon audit export endpoint & offline chain
    let b_base = rig.beacons[0]
        .exchange_url
        .trim_end_matches("/v1/beacon/exchange")
        .to_string();
    let b_audit_tok = rig.beacons[0]
        .state
        .token_store
        .issue(TokenScope::AuditRead, Duration::from_secs(60));
    let b_bundle = export_audit_log(&http, &b_base, &b_audit_tok)
        .await
        .unwrap();
    let b_report = verify_audit_chain(&b_bundle.events, &rig.beacons[0].beacon_pk)
        .expect("beacon audit chain valid");
    assert_eq!(b_report.entries_verified, b_bundle.event_count);

    admin_handle.abort();
}
