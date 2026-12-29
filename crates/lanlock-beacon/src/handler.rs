use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Instant,
};

use axum::{
    body::Bytes,
    extract::{ConnectInfo, State},
    http::{header, HeaderMap, StatusCode},
    response::IntoResponse,
};
use lanlock_core::{
    audit::{AuditComponent, AuditEvent, AuditOutcome},
    model::{BeaconClientStatus, DeadManState, PolicyVerdict},
    ratelimit::{apply_failure_strike, cooldown_elapsed, MonotonicRateLimiter},
    store::{active_panic_for_client, decrypt_share_at_rest},
};
use lanlock_proto::{
    crypto::{generate_nonce, verifying_key_from_bytes, x25519_generate},
    error::ReasonCode,
    frame::{Frame, MsgType},
    handshake::{
        compute_transcript_1, derive_beacon_session_ciphers, sign_beacon_challenge,
        sign_duress_token, verify_beacon_share_request,
    },
    messages::{
        BeaconChallenge, BeaconHello, BeaconShareRequest, BeaconShareResponse, DecisionKind,
        ProtocolErrorMsg,
    },
};
use uuid::Uuid;

use crate::{
    asn::extract_source_ip, metrics::BeaconShareOutcome, BeaconRuntimeState, PendingBeaconChallenge,
};

pub async fn exchange_handler(
    State(state): State<Arc<BeaconRuntimeState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> impl IntoResponse {
    let source_ip = extract_source_ip(peer, &headers, &state.trusted_proxies);
    let raw_bytes = body.to_vec();

    let frame = match Frame::decode_raw(&raw_bytes) {
        Ok(f) => f,
        Err(e) => {
            let code = match e {
                lanlock_proto::error::ProtoError::UnsupportedVersion(_) => {
                    ReasonCode::VersionIncompatible
                }
                _ => ReasonCode::MalformedFrame,
            };
            return error_http_response(code, &e.to_string());
        }
    };

    match frame.header.msg_type {
        MsgType::BeaconHello => handle_beacon_hello(&state, source_ip, &frame, &raw_bytes),
        MsgType::BeaconShareRequest => {
            let hint_nonce = headers
                .get("x-lanlock-challenge")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| hex::decode(s).ok())
                .and_then(|v| <[u8; 32]>::try_from(v).ok());
            handle_beacon_share_request(&state, &frame, hint_nonce)
        }
        _ => error_http_response(
            ReasonCode::MalformedFrame,
            "unexpected message type for beacon exchange",
        ),
    }
}

fn error_http_response(
    code: ReasonCode,
    msg: &str,
) -> (StatusCode, [(header::HeaderName, &'static str); 1], Vec<u8>) {
    let err = ProtocolErrorMsg {
        reason_code: code.as_u16(),
        message: msg.to_string(),
    };
    let raw = err
        .encode()
        .and_then(|c| Frame::encode_plain(MsgType::ProtocolError, c))
        .unwrap_or_default();
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/octet-stream")],
        raw,
    )
}

fn ok_binary_response(
    raw: Vec<u8>,
) -> (StatusCode, [(header::HeaderName, &'static str); 1], Vec<u8>) {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/octet-stream")],
        raw,
    )
}

fn handle_beacon_hello(
    state: &BeaconRuntimeState,
    source_ip: IpAddr,
    frame: &Frame,
    raw_hello: &[u8],
) -> (StatusCode, [(header::HeaderName, &'static str); 1], Vec<u8>) {
    if frame.header.is_encrypted() {
        return error_http_response(ReasonCode::MalformedFrame, "BEACON_HELLO must be plaintext");
    }
    let hello = match BeaconHello::decode(&frame.payload) {
        Ok(h) => h,
        Err(_) => return error_http_response(ReasonCode::MalformedFrame, "invalid BEACON_HELLO"),
    };
    if hello.beacon_id != state.beacon_id {
        return error_http_response(ReasonCode::UnknownClient, "unknown beacon_id");
    }

    let client_uuid = Uuid::from_bytes(hello.client_id);
    let rl_key = MonotonicRateLimiter::key_for_client(&client_uuid);
    if let Err(retry_after) = state.rate_limiter.check_and_record(&rl_key) {
        let ev = AuditEvent::new(
            AuditComponent::OffsiteBeacon,
            Some(client_uuid),
            AuditOutcome::DenyRateLimited,
            ReasonCode::RateLimited.as_u16(),
            state.monotonic_ms(),
        );
        state.record_audit(ev);
        return error_http_response(
            ReasonCode::RateLimited,
            &format!("rate limited; retry after {retry_after}s"),
        );
    }

    let observed_asn = state.asn_resolver.lookup_asn(source_ip);
    let deadman_state = state
        .store
        .get_client(&client_uuid)
        .ok()
        .flatten()
        .map(|r| r.deadman_state)
        .unwrap_or(DeadManState::ArmedOk);

    let (b_eph_sk, b_eph_pk) = x25519_generate();
    let beacon_nonce = generate_nonce();
    let mut chal = BeaconChallenge {
        beacon_id: state.beacon_id.clone(),
        beacon_ephemeral_pk: b_eph_pk,
        beacon_nonce,
        observed_source_ip: source_ip.to_string(),
        observed_asn,
        deadman_state: deadman_state.as_u8(),
        context_receipt_sig: [0u8; 64],
        beacon_sig: [0u8; 64],
    };

    if sign_beacon_challenge(
        &state.beacon_sk,
        &hello.client_id,
        &hello.client_nonce,
        raw_hello,
        &mut chal,
    )
    .is_err()
    {
        return error_http_response(ReasonCode::AuthFailed, "signing failed");
    }

    let chal_cbor = match chal.encode() {
        Ok(c) => c,
        Err(_) => return error_http_response(ReasonCode::MalformedFrame, "encode failed"),
    };
    let raw_chal = match Frame::encode_plain(MsgType::BeaconChallenge, chal_cbor) {
        Ok(r) => r,
        Err(_) => return error_http_response(ReasonCode::MalformedFrame, "frame encode failed"),
    };
    let beacon_transcript_1 = compute_transcript_1(raw_hello, &raw_chal);

    let cipher = match derive_beacon_session_ciphers(
        &b_eph_sk,
        &hello.client_beacon_ephemeral_pk,
        &beacon_transcript_1,
        false,
    ) {
        Ok(c) => c,
        Err(_) => return error_http_response(ReasonCode::AuthFailed, "invalid ephemeral key"),
    };

    {
        let mut cache = state.challenges.lock().expect("beacon challenges poisoned");
        cache.insert(
            beacon_nonce,
            PendingBeaconChallenge {
                client_id: hello.client_id,
                client_nonce: hello.client_nonce,
                observed_source_ip: source_ip,
                observed_asn,
                beacon_transcript_1,
                cipher,
            },
        );
    }

    ok_binary_response(raw_chal)
}

fn handle_beacon_share_request(
    state: &BeaconRuntimeState,
    frame: &Frame,
    hint_nonce: Option<[u8; 32]>,
) -> (StatusCode, [(header::HeaderName, &'static str); 1], Vec<u8>) {
    let started = Instant::now();
    if !frame.header.is_encrypted() {
        state
            .metrics
            .record_share_request(BeaconShareOutcome::Error, started.elapsed());
        return error_http_response(
            ReasonCode::MalformedFrame,
            "BEACON_SHARE_REQUEST must be encrypted",
        );
    }

    // Atomically find and consume the matching single-use challenge (via optional header hint
    // or authenticated AEAD trial across active non-expired challenges so opaque relay works
    // without leaking beacon_nonce in plaintext).
    let matched = {
        let mut cache = state.challenges.lock().expect("beacon challenges poisoned");
        cache.consume_matching(hint_nonce, |pending| pending.cipher.open_frame(frame).ok())
    };

    let (beacon_nonce, mut pending, plaintext) = match matched {
        Some(m) => m,
        None => {
            let ev = AuditEvent::new(
                AuditComponent::OffsiteBeacon,
                None,
                AuditOutcome::DenyAuthFailed,
                ReasonCode::NonceExpiredOrReplayed.as_u16(),
                state.monotonic_ms(),
            );
            state.record_audit(ev);
            state
                .metrics
                .record_share_request(BeaconShareOutcome::ReplayRejected, started.elapsed());
            return error_http_response(
                ReasonCode::NonceExpiredOrReplayed,
                "challenge nonce expired, replayed, or AEAD failed",
            );
        }
    };

    let req = match BeaconShareRequest::decode(&plaintext) {
        Ok(r) => r,
        Err(_) => {
            state
                .metrics
                .record_share_request(BeaconShareOutcome::Error, started.elapsed());
            return seal_beacon_response(
                &mut pending.cipher,
                deny_beacon(ReasonCode::MalformedFrame, None),
            );
        }
    };

    let client_uuid = Uuid::from_bytes(pending.client_id);
    let now_ms = state.monotonic_ms();

    if req.client_id != pending.client_id || req.beacon_nonce != beacon_nonce {
        let ev = AuditEvent::new(
            AuditComponent::OffsiteBeacon,
            Some(client_uuid),
            AuditOutcome::DenyAuthFailed,
            ReasonCode::NonceExpiredOrReplayed.as_u16(),
            now_ms,
        );
        state.record_audit(ev);
        state
            .metrics
            .record_share_request(BeaconShareOutcome::ReplayRejected, started.elapsed());
        return seal_beacon_response(
            &mut pending.cipher,
            deny_beacon(ReasonCode::NonceExpiredOrReplayed, None),
        );
    }

    // Per-client rate limiting (FR-013)
    let rl_key = MonotonicRateLimiter::key_for_client(&client_uuid);
    if let Err(retry_after) = state.rate_limiter.check_and_record(&rl_key) {
        let ev = AuditEvent::new(
            AuditComponent::OffsiteBeacon,
            Some(client_uuid),
            AuditOutcome::DenyRateLimited,
            ReasonCode::RateLimited.as_u16(),
            now_ms,
        );
        state.record_audit(ev);
        state
            .metrics
            .record_share_request(BeaconShareOutcome::RateLimited, started.elapsed());
        return seal_beacon_response(
            &mut pending.cipher,
            deny_beacon(ReasonCode::RateLimited, Some(retry_after)),
        );
    }

    let mut record = match state.store.get_client(&client_uuid) {
        Ok(Some(r)) => r,
        _ => {
            let ev = AuditEvent::new(
                AuditComponent::OffsiteBeacon,
                Some(client_uuid),
                AuditOutcome::DenyAuthFailed,
                ReasonCode::UnknownClient.as_u16(),
                now_ms,
            );
            state.record_audit(ev);
            state
                .metrics
                .record_share_request(BeaconShareOutcome::DeniedUnauthorized, started.elapsed());
            return seal_beacon_response(
                &mut pending.cipher,
                deny_beacon(ReasonCode::UnknownClient, None),
            );
        }
    };

    // 1. Verify client Ed25519 signature over beacon_transcript_1
    let client_pk = match verifying_key_from_bytes(&record.client_ed25519_pk) {
        Ok(pk) => pk,
        Err(_) => {
            state
                .metrics
                .record_share_request(BeaconShareOutcome::Error, started.elapsed());
            return seal_beacon_response(
                &mut pending.cipher,
                deny_beacon(ReasonCode::AuthFailed, None),
            );
        }
    };
    if verify_beacon_share_request(&client_pk, &pending.beacon_transcript_1, &req).is_err() {
        let locked = apply_failure_strike(
            ReasonCode::AuthFailed,
            &mut record.strike_count,
            record.lockout_threshold,
        );
        if locked && record.client_status != BeaconClientStatus::Revoked {
            record.client_status = BeaconClientStatus::LockedOut;
            record.locked_out_at_monotonic_ms = Some(now_ms);
        }
        let _ = state.store.upsert_client(record);
        let ev = AuditEvent::new(
            AuditComponent::OffsiteBeacon,
            Some(client_uuid),
            AuditOutcome::DenyAuthFailed,
            ReasonCode::AuthFailed.as_u16(),
            now_ms,
        );
        state.record_audit(ev);
        state
            .metrics
            .record_share_request(BeaconShareOutcome::DeniedUnauthorized, started.elapsed());
        return seal_beacon_response(
            &mut pending.cipher,
            deny_beacon(ReasonCode::AuthFailed, None),
        );
    }

    // 2. Check lifecycle status (revoked / locked_out with optional monotonic cooldown)
    if record.client_status == BeaconClientStatus::Revoked {
        let ev = AuditEvent::new(
            AuditComponent::OffsiteBeacon,
            Some(client_uuid),
            AuditOutcome::DenyRevoked,
            ReasonCode::ClientRevoked.as_u16(),
            now_ms,
        );
        state.record_audit(ev);
        state
            .metrics
            .record_share_request(BeaconShareOutcome::DeniedUnauthorized, started.elapsed());
        return seal_beacon_response(
            &mut pending.cipher,
            deny_beacon(ReasonCode::ClientRevoked, None),
        );
    }

    if record.client_status == BeaconClientStatus::LockedOut {
        if cooldown_elapsed(
            record.locked_out_at_monotonic_ms,
            now_ms,
            record.lockout_cooldown_secs,
        ) {
            record.client_status = BeaconClientStatus::Active;
            record.strike_count = 0;
            record.locked_out_at_monotonic_ms = None;
        } else {
            let ev = AuditEvent::new(
                AuditComponent::OffsiteBeacon,
                Some(client_uuid),
                AuditOutcome::DenyLockedOut,
                ReasonCode::ClientLockedOut.as_u16(),
                now_ms,
            );
            state.record_audit(ev);
            state
                .metrics
                .record_share_request(BeaconShareOutcome::DeniedUnauthorized, started.elapsed());
            return seal_beacon_response(
                &mut pending.cipher,
                deny_beacon(ReasonCode::ClientLockedOut, None),
            );
        }
    }

    // 3. Check scoped PanicStateRecord (Global / Group / Client) AND DeadManState
    let panic_states = state.store.list_panic_states().unwrap_or_default();
    let active_panic =
        active_panic_for_client(&panic_states, &client_uuid, record.client_group.as_deref());
    let panic_trigger_source = active_panic
        .as_ref()
        .map(|p| format!("admin_panic:{}", p.scope_key))
        .or_else(|| {
            if record.deadman_state == DeadManState::PanicDuress {
                Some(format!("beacon_panic:client:{client_uuid}"))
            } else {
                None
            }
        });

    if let Some(trigger_src) = panic_trigger_source {
        if record.duress_opt_in {
            record.token_epoch = record.token_epoch.saturating_add(1);
            let token_epoch = record.token_epoch;
            let action = record.duress_action;
            // FR-022: Immediately revoke remote share & client status on DURESS
            record.client_status = BeaconClientStatus::Revoked;
            let _ = state.store.delete_remote_share(&client_uuid);
            let _ = state.store.upsert_client(record);

            if let Ok(tok) = sign_duress_token(
                &state.beacon_sk,
                action.into(),
                pending.client_id,
                pending.client_nonce,
                beacon_nonce,
                token_epoch,
            ) {
                let mut ev = AuditEvent::new(
                    AuditComponent::OffsiteBeacon,
                    Some(client_uuid),
                    AuditOutcome::DuressIssued,
                    ReasonCode::AdminPanicActive.as_u16(),
                    now_ms,
                );
                ev.verdict = Some(PolicyVerdict::Duress);
                ev.trigger_source = Some(trigger_src);
                ev.duress_action = Some(action);
                state.record_audit(ev);
                state.metrics.record_duress_directive(action);
                state
                    .metrics
                    .record_share_request(BeaconShareOutcome::DeniedPanic, started.elapsed());
                return seal_beacon_response(
                    &mut pending.cipher,
                    BeaconShareResponse {
                        decision: DecisionKind::Duress,
                        reason_code: ReasonCode::AdminPanicActive.as_u16(),
                        share_index: None,
                        remote_share: None,
                        share_epoch: None,
                        retry_after_secs: None,
                        duress_token: Some(tok),
                    },
                );
            }
        }
        // FailClosedOnly / !duress_opt_in under active panic -> non-destructive LOCKOUT
        let mut ev = AuditEvent::new(
            AuditComponent::OffsiteBeacon,
            Some(client_uuid),
            AuditOutcome::DenyLockedOut,
            ReasonCode::AdminPanicActive.as_u16(),
            now_ms,
        );
        ev.verdict = Some(PolicyVerdict::Lockout);
        ev.trigger_source = Some(trigger_src);
        state.record_audit(ev);
        state
            .metrics
            .record_share_request(BeaconShareOutcome::DeniedPanic, started.elapsed());
        return seal_beacon_response(
            &mut pending.cipher,
            deny_beacon(ReasonCode::AdminPanicActive, None),
        );
    }

    if record.deadman_state == DeadManState::Lockdown {
        let mut ev = AuditEvent::new(
            AuditComponent::OffsiteBeacon,
            Some(client_uuid),
            AuditOutcome::DenyDeadmanLockdown,
            ReasonCode::DeadmanLockdown.as_u16(),
            now_ms,
        );
        ev.verdict = Some(PolicyVerdict::Lockout);
        ev.trigger_source = Some("deadman_lockdown".to_string());
        state.record_audit(ev);
        state
            .metrics
            .record_share_request(BeaconShareOutcome::DeniedDeadman, started.elapsed());
        return seal_beacon_response(
            &mut pending.cipher,
            deny_beacon(ReasonCode::DeadmanLockdown, None),
        );
    }

    // 4. Verify source ASN & IP/CIDR allowlists (joint-seizure defense, FR-006 + FR-013 strikes)
    let asn_ok =
        record.allowed_asns.is_empty() || record.allowed_asns.contains(&pending.observed_asn);
    let cidr_ok = record.allowed_cidrs.is_empty()
        || record
            .allowed_cidrs
            .iter()
            .any(|net| net.contains(&pending.observed_source_ip));

    if !asn_ok || !cidr_ok {
        let locked = apply_failure_strike(
            ReasonCode::PolicySignalMismatch,
            &mut record.strike_count,
            record.lockout_threshold,
        );
        if locked {
            record.client_status = BeaconClientStatus::LockedOut;
            record.locked_out_at_monotonic_ms = Some(now_ms);
        }
        let _ = state.store.upsert_client(record);
        let ev = AuditEvent::new(
            AuditComponent::OffsiteBeacon,
            Some(client_uuid),
            AuditOutcome::DenyPolicyMismatch,
            ReasonCode::PolicySignalMismatch.as_u16(),
            now_ms,
        );
        state.record_audit(ev);
        state
            .metrics
            .record_share_request(BeaconShareOutcome::DeniedUnauthorized, started.elapsed());
        return seal_beacon_response(
            &mut pending.cipher,
            deny_beacon(ReasonCode::PolicySignalMismatch, None),
        );
    }

    // 5. Fetch and decrypt remote threshold share
    let share_rec = match state.store.get_remote_share(&client_uuid) {
        Ok(Some(s)) if s.share_epoch == req.share_epoch => s,
        _ => {
            let ev = AuditEvent::new(
                AuditComponent::OffsiteBeacon,
                Some(client_uuid),
                AuditOutcome::DenyPolicyMismatch,
                ReasonCode::EpochMismatch.as_u16(),
                now_ms,
            );
            state.record_audit(ev);
            state
                .metrics
                .record_share_request(BeaconShareOutcome::Error, started.elapsed());
            return seal_beacon_response(
                &mut pending.cipher,
                deny_beacon(ReasonCode::EpochMismatch, None),
            );
        }
    };

    let decrypted = match decrypt_share_at_rest(
        &state.storage_key,
        &client_uuid,
        share_rec.share_epoch,
        &share_rec.encrypted_share,
        &share_rec.storage_nonce,
    ) {
        Ok(s) => s,
        Err(_) => {
            state
                .metrics
                .record_share_request(BeaconShareOutcome::Error, started.elapsed());
            return seal_beacon_response(
                &mut pending.cipher,
                deny_beacon(ReasonCode::AuthFailed, None),
            );
        }
    };

    record.strike_count = 0;
    let _ = state.store.upsert_client(record);

    let ev = AuditEvent::new(
        AuditComponent::OffsiteBeacon,
        Some(client_uuid),
        AuditOutcome::Allow,
        ReasonCode::Ok.as_u16(),
        now_ms,
    );
    state.record_audit(ev);
    state
        .metrics
        .record_share_request(BeaconShareOutcome::Granted, started.elapsed());

    seal_beacon_response(
        &mut pending.cipher,
        BeaconShareResponse {
            decision: DecisionKind::Allow,
            reason_code: ReasonCode::Ok.as_u16(),
            share_index: Some(share_rec.share_index),
            remote_share: Some(*decrypted.as_bytes()),
            share_epoch: Some(share_rec.share_epoch),
            retry_after_secs: None,
            duress_token: None,
        },
    )
}

fn deny_beacon(code: ReasonCode, retry_after_secs: Option<u16>) -> BeaconShareResponse {
    BeaconShareResponse {
        decision: DecisionKind::Deny,
        reason_code: code.as_u16(),
        share_index: None,
        remote_share: None,
        share_epoch: None,
        retry_after_secs,
        duress_token: None,
    }
}

fn seal_beacon_response(
    cipher: &mut lanlock_proto::handshake::SessionCipher,
    resp: BeaconShareResponse,
) -> (StatusCode, [(header::HeaderName, &'static str); 1], Vec<u8>) {
    let raw = resp
        .encode()
        .and_then(|c| cipher.seal_frame(MsgType::BeaconShareResponse, &c))
        .unwrap_or_default();
    ok_binary_response(raw)
}
