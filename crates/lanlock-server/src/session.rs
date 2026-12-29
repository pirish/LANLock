use std::{
    collections::HashMap,
    sync::{atomic::Ordering, Arc},
    time::Instant,
};

use lanlock_core::{
    audit::{AuditComponent, AuditEvent, AuditOutcome, SignalStatus},
    metrics::SignalClass,
    model::{ClientStatus, PolicyVerdict},
    policy::{apply_soft_fail_dedup, evaluate_policy, PolicyDecision, PolicyEvalContext},
    ratelimit::{apply_failure_strike, MonotonicRateLimiter},
    store::{active_panic_for_client, decrypt_share_at_rest},
};
use lanlock_proto::{
    crypto::{generate_nonce, verifying_key_from_bytes, x25519_generate},
    error::{ProtoError, ReasonCode, CAP_BEACON_RELAY, CAP_DURESS_TOKENS},
    frame::{Frame, FrameHeader, MsgType, HEADER_LEN},
    handshake::{
        compute_transcript_1, derive_server_session_ciphers, negotiate_capabilities,
        sign_duress_token, sign_server_challenge, verify_attestation_submit,
    },
    messages::{
        AttestationSubmit, ClientHello, DecisionKind, ProtocolErrorMsg, RelayRequest,
        ServerChallenge, UnlockDecision,
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use uuid::Uuid;

use crate::{
    metrics::ServerUnlockVerdict,
    relay::handle_relay_request,
    watchdog_client::{check_watchdog_verification, WatchdogUnlockCheck},
    PendingServerChallenge, ServerRuntimeState,
};

async fn read_frame(stream: &mut TcpStream) -> Result<(Frame, Vec<u8>), ProtoError> {
    let mut hdr_bytes = [0u8; HEADER_LEN];
    stream
        .read_exact(&mut hdr_bytes)
        .await
        .map_err(|_| ProtoError::TruncatedFrame {
            expected: HEADER_LEN,
            actual: 0,
        })?;
    let header = FrameHeader::from_bytes(&hdr_bytes)?;
    let mut payload = vec![0u8; header.payload_len as usize];
    if !payload.is_empty() {
        stream
            .read_exact(&mut payload)
            .await
            .map_err(|_| ProtoError::TruncatedFrame {
                expected: header.payload_len as usize,
                actual: 0,
            })?;
    }
    let mut raw = Vec::with_capacity(HEADER_LEN + payload.len());
    raw.extend_from_slice(&hdr_bytes);
    raw.extend_from_slice(&payload);
    Ok((Frame { header, payload }, raw))
}

async fn write_protocol_error(stream: &mut TcpStream, code: ReasonCode, msg: &str) {
    let err_msg = ProtocolErrorMsg {
        reason_code: code.as_u16(),
        message: msg.to_string(),
    };
    if let Ok(cbor) = err_msg.encode() {
        if let Ok(raw) = Frame::encode_plain(MsgType::ProtocolError, cbor) {
            let _ = stream.write_all(&raw).await;
        }
    }
}

pub async fn handle_tcp_session(mut stream: TcpStream, state: Arc<ServerRuntimeState>) {
    // 1. Read CLIENT_HELLO
    let (hello_frame, raw_hello) = match read_frame(&mut stream).await {
        Ok(res) => res,
        Err(ProtoError::UnsupportedVersion(_)) => {
            let ev = AuditEvent::new(
                AuditComponent::LanLockServer,
                None,
                AuditOutcome::DenyVersionIncompatible,
                ReasonCode::VersionIncompatible.as_u16(),
                state.monotonic_ms(),
            );
            state.record_audit(ev);
            write_protocol_error(
                &mut stream,
                ReasonCode::VersionIncompatible,
                "unsupported protocol major version",
            )
            .await;
            return;
        }
        Err(_) => {
            write_protocol_error(
                &mut stream,
                ReasonCode::MalformedFrame,
                "malformed client hello frame",
            )
            .await;
            return;
        }
    };

    if hello_frame.header.msg_type != MsgType::ClientHello || hello_frame.header.is_encrypted() {
        write_protocol_error(
            &mut stream,
            ReasonCode::MalformedFrame,
            "expected plaintext CLIENT_HELLO",
        )
        .await;
        return;
    }

    let hello = match ClientHello::decode(&hello_frame.payload) {
        Ok(h) => h,
        Err(_) => {
            write_protocol_error(
                &mut stream,
                ReasonCode::MalformedFrame,
                "invalid CLIENT_HELLO payload",
            )
            .await;
            return;
        }
    };

    let client_uuid = Uuid::from_bytes(hello.client_id);

    // Negotiate capabilities
    let negotiated_caps = match negotiate_capabilities(hello.requested_caps, state.capabilities) {
        Ok(caps) => caps,
        Err(_) => {
            let ev = AuditEvent::new(
                AuditComponent::LanLockServer,
                Some(client_uuid),
                AuditOutcome::DenyVersionIncompatible,
                ReasonCode::CapabilityMismatch.as_u16(),
                state.monotonic_ms(),
            );
            state.record_audit(ev);
            write_protocol_error(
                &mut stream,
                ReasonCode::CapabilityMismatch,
                "missing mandatory CORE_UNLOCK_V1 capability",
            )
            .await;
            return;
        }
    };

    // Per-client rate limit check
    let rl_key = MonotonicRateLimiter::key_for_client(&client_uuid);
    if let Err(retry_after) = state.rate_limiter.check_and_record(&rl_key) {
        let ev = AuditEvent::new(
            AuditComponent::LanLockServer,
            Some(client_uuid),
            AuditOutcome::DenyRateLimited,
            ReasonCode::RateLimited.as_u16(),
            state.monotonic_ms(),
        );
        state.record_audit(ev);
        write_protocol_error(
            &mut stream,
            ReasonCode::RateLimited,
            &format!("rate limited; retry after {retry_after}s"),
        )
        .await;
        return;
    }

    // 2. Issue signed SERVER_CHALLENGE with fresh 32-byte single-use nonce + X25519 key
    let (s_eph_sk, s_eph_pk) = x25519_generate();
    let server_nonce = generate_nonce();
    let mut challenge = ServerChallenge {
        server_id: state.server_id(),
        server_ephemeral_pk: s_eph_pk,
        server_nonce,
        negotiated_caps,
        server_sig: [0u8; 64],
    };
    let server_sk = state.server_sk();
    if sign_server_challenge(&server_sk, &raw_hello, &mut challenge).is_err() {
        return;
    }
    let chal_cbor = match challenge.encode() {
        Ok(c) => c,
        Err(_) => return,
    };
    let raw_chal = match Frame::encode_plain(MsgType::ServerChallenge, chal_cbor) {
        Ok(r) => r,
        Err(_) => return,
    };
    let transcript_1 = compute_transcript_1(&raw_hello, &raw_chal);

    let mut cipher = match derive_server_session_ciphers(
        &s_eph_sk,
        &hello.client_ephemeral_pk,
        &transcript_1,
        false,
    ) {
        Ok(c) => c,
        Err(_) => {
            write_protocol_error(
                &mut stream,
                ReasonCode::AuthFailed,
                "invalid ephemeral key exchange",
            )
            .await;
            return;
        }
    };

    // Register single-use challenge with monotonic TTL
    {
        let mut cache = state.challenges.lock().expect("challenge cache poisoned");
        cache.insert(
            server_nonce,
            PendingServerChallenge {
                client_id: hello.client_id,
                client_nonce: hello.client_nonce,
                transcript_1,
            },
        );
    }

    if stream.write_all(&raw_chal).await.is_err() {
        return;
    }

    // 3. Session loop: allow optional RELAY_REQUEST frames before final ATTESTATION_SUBMIT
    const MAX_RELAY_CALLS_PER_SESSION: usize = 32;
    let mut relay_calls = 0usize;

    loop {
        let (frame, _) = match read_frame(&mut stream).await {
            Ok(f) => f,
            Err(_) => return,
        };

        let plaintext = match cipher.open_frame(&frame) {
            Ok(pt) => pt,
            Err(_) => {
                let ev = AuditEvent::new(
                    AuditComponent::LanLockServer,
                    Some(client_uuid),
                    AuditOutcome::DenyAuthFailed,
                    ReasonCode::AuthFailed.as_u16(),
                    state.monotonic_ms(),
                );
                state.record_audit(ev);
                return;
            }
        };

        match frame.header.msg_type {
            MsgType::RelayRequest => {
                if (negotiated_caps & CAP_BEACON_RELAY) == 0
                    || relay_calls >= MAX_RELAY_CALLS_PER_SESSION
                {
                    write_protocol_error(
                        &mut stream,
                        ReasonCode::CapabilityMismatch,
                        "BEACON_RELAY not negotiated or limit exceeded",
                    )
                    .await;
                    return;
                }
                relay_calls += 1;
                let req = match RelayRequest::decode(&plaintext) {
                    Ok(r) => r,
                    Err(_) => return,
                };
                let resp = handle_relay_request(&state, req).await;
                if let Ok(resp_cbor) = resp.encode() {
                    if let Ok(enc) = cipher.seal_frame(MsgType::RelayResponse, &resp_cbor) {
                        if stream.write_all(&enc).await.is_err() {
                            return;
                        }
                    }
                }
            }
            MsgType::AttestationSubmit => {
                let submit = match AttestationSubmit::decode(&plaintext) {
                    Ok(s) => s,
                    Err(_) => {
                        let _ = send_decision(
                            &mut stream,
                            &mut cipher,
                            UnlockDecision {
                                decision: DecisionKind::Deny,
                                reason_code: ReasonCode::MalformedFrame.as_u16(),
                                local_share: None,
                                share_epoch: None,
                                retry_after_secs: None,
                                failed_categories: vec![],
                                duress_token: None,
                            },
                        )
                        .await;
                        return;
                    }
                };

                let decision = process_attestation_submit(
                    &state,
                    &hello,
                    &server_nonce,
                    negotiated_caps,
                    submit,
                )
                .await;
                let _ = send_decision(&mut stream, &mut cipher, decision).await;
                return;
            }
            _ => return,
        }
    }
}

async fn send_decision(
    stream: &mut TcpStream,
    cipher: &mut lanlock_proto::handshake::SessionCipher,
    decision: UnlockDecision,
) -> Result<(), ()> {
    let cbor = decision.encode().map_err(|_| ())?;
    let enc = cipher
        .seal_frame(MsgType::UnlockDecision, &cbor)
        .map_err(|_| ())?;
    stream.write_all(&enc).await.map_err(|_| ())
}

async fn process_attestation_submit(
    state: &ServerRuntimeState,
    hello: &ClientHello,
    expected_server_nonce: &[u8; 32],
    negotiated_caps: u32,
    submit: AttestationSubmit,
) -> UnlockDecision {
    let started = Instant::now();
    let client_uuid = Uuid::from_bytes(hello.client_id);
    let now_ms = state.monotonic_ms();

    // Consume single-use challenge atomically
    let pending = {
        let mut cache = state.challenges.lock().expect("challenge cache poisoned");
        cache.consume(&submit.attestation_bundle.server_nonce)
    };
    let pending = match pending {
        Ok(p)
            if &submit.attestation_bundle.server_nonce == expected_server_nonce
                && p.client_id == hello.client_id
                && submit.attestation_bundle.client_id == hello.client_id =>
        {
            p
        }
        _ => {
            let ev = AuditEvent::new(
                AuditComponent::LanLockServer,
                Some(client_uuid),
                AuditOutcome::DenyAuthFailed,
                ReasonCode::NonceExpiredOrReplayed.as_u16(),
                now_ms,
            );
            state.record_audit(ev);
            state
                .metrics
                .record_unlock(ServerUnlockVerdict::Error, started.elapsed(), None);
            return deny_decision(ReasonCode::NonceExpiredOrReplayed, vec![], Some(1));
        }
    };

    // Load enrolled client
    let mut client = match state.store.get_client(&client_uuid) {
        Ok(Some(c)) => c,
        _ => {
            let ev = AuditEvent::new(
                AuditComponent::LanLockServer,
                Some(client_uuid),
                AuditOutcome::DenyAuthFailed,
                ReasonCode::UnknownClient.as_u16(),
                now_ms,
            );
            state.record_audit(ev);
            // Unknown/unregistered callers are strictly bucketed as `"unknown"` (`FR-058`).
            state
                .metrics
                .record_unlock(ServerUnlockVerdict::Error, started.elapsed(), None);
            return deny_decision(ReasonCode::UnknownClient, vec![], None);
        }
    };

    let policy = match state.store.get_policy(&client.policy_id) {
        Ok(Some(p)) => p,
        _ => {
            let ev = AuditEvent::new(
                AuditComponent::LanLockServer,
                Some(client_uuid),
                AuditOutcome::DenyPolicyMismatch,
                ReasonCode::PolicySignalMismatch.as_u16(),
                now_ms,
            );
            state.record_audit(ev);
            state.metrics.record_unlock(
                ServerUnlockVerdict::Error,
                started.elapsed(),
                Some(client_uuid),
            );
            return deny_decision(ReasonCode::PolicySignalMismatch, vec![], None);
        }
    };

    // Verify client Ed25519 signature over transcript_1 || attestation_bundle
    let client_pk = match verifying_key_from_bytes(&client.client_ed25519_pk) {
        Ok(pk) => pk,
        Err(_) => {
            state.metrics.record_unlock(
                ServerUnlockVerdict::Error,
                started.elapsed(),
                Some(client_uuid),
            );
            return deny_decision(ReasonCode::AuthFailed, vec![], None);
        }
    };
    if verify_attestation_submit(&client_pk, &pending.transcript_1, &submit).is_err() {
        let locked = apply_failure_strike(
            ReasonCode::AuthFailed,
            &mut client.strike_count,
            policy.lockout_threshold,
        );
        if locked && client.status != ClientStatus::Revoked {
            client.status = ClientStatus::LockedOut;
            client.locked_out_at_monotonic_ms = Some(now_ms);
        }
        let _ = state.store.upsert_client(client);
        let ev = AuditEvent::new(
            AuditComponent::LanLockServer,
            Some(client_uuid),
            AuditOutcome::DenyAuthFailed,
            ReasonCode::AuthFailed.as_u16(),
            now_ms,
        );
        state.record_audit(ev);
        let verdict = if locked {
            ServerUnlockVerdict::Lockout
        } else {
            ServerUnlockVerdict::Error
        };
        state
            .metrics
            .record_unlock(verdict, started.elapsed(), Some(client_uuid));
        return deny_decision(ReasonCode::AuthFailed, vec![], None);
    }

    // Check share epoch
    if hello.share_epoch != client.share_epoch {
        let ev = AuditEvent::new(
            AuditComponent::LanLockServer,
            Some(client_uuid),
            AuditOutcome::DenyPolicyMismatch,
            ReasonCode::EpochMismatch.as_u16(),
            now_ms,
        );
        state.record_audit(ev);
        state.metrics.record_unlock(
            ServerUnlockVerdict::SoftFail,
            started.elapsed(),
            Some(client_uuid),
        );
        return deny_decision(ReasonCode::EpochMismatch, vec![], None);
    }

    // On-demand standalone Watchdog verification (`FR-036`, `FR-037`, `SC-018`)
    match check_watchdog_verification(state, "unlock_verify", Some(client_uuid)).await {
        WatchdogUnlockCheck::Allow => {}
        WatchdogUnlockCheck::LockedDown => {
            let mut ev = AuditEvent::new(
                AuditComponent::LanLockServer,
                Some(client_uuid),
                AuditOutcome::DenyDeadmanLockdown,
                ReasonCode::DeadmanLockdown.as_u16(),
                now_ms,
            );
            ev.verdict = Some(PolicyVerdict::Lockout);
            ev.trigger_source = Some("watchdog_locked_down".to_string());
            state.record_audit(ev);
            state.metrics.record_signal_mismatch(SignalClass::Watchdog);
            state.metrics.record_unlock(
                ServerUnlockVerdict::Lockout,
                started.elapsed(),
                Some(client_uuid),
            );
            return deny_decision(ReasonCode::DeadmanLockdown, vec![], None);
        }
        WatchdogUnlockCheck::UnreachableFailClosed => {
            let mut ev = AuditEvent::new(
                AuditComponent::LanLockServer,
                Some(client_uuid),
                AuditOutcome::DenyTransientMissing,
                ReasonCode::PolicyMissingSignal.as_u16(),
                now_ms,
            );
            ev.verdict = Some(PolicyVerdict::SoftFail);
            ev.trigger_source = Some("watchdog_unreachable_fail_closed".to_string());
            state.record_audit(ev);
            state.metrics.record_signal_mismatch(SignalClass::Watchdog);
            state.metrics.record_unlock(
                ServerUnlockVerdict::SoftFail,
                started.elapsed(),
                Some(client_uuid),
            );
            return deny_decision(ReasonCode::PolicyMissingSignal, vec![], None);
        }
    }

    // Build pinned beacon verifying keys from store + extra configured beacon keys
    let mut beacon_pks = HashMap::new();
    if let Ok(relays) = state.store.list_beacon_relays() {
        for r in relays {
            if let Ok(pk) = verifying_key_from_bytes(&r.beacon_ed25519_pk) {
                beacon_pks.insert(r.beacon_id, pk);
            }
        }
    }
    for (id, pk) in &state.extra_beacon_pks {
        beacon_pks.insert(id.clone(), *pk);
    }

    let panic_states = state.store.list_panic_states().unwrap_or_default();
    let active_panic = active_panic_for_client(
        &panic_states,
        &client.client_id,
        client.client_group.as_deref(),
    );

    let ctx = PolicyEvalContext {
        beacon_pks: &beacon_pks,
        canary_pks: &state.canary_pks,
        tpm_verifier: None,
        now_monotonic_ms: now_ms,
        active_panic: active_panic.as_ref(),
    };

    let eval = evaluate_policy(&client, &policy, &submit.attestation_bundle, &ctx);

    // Record bounded per-signal-class mismatch telemetry (`FR-054`, `data-model.md` §2.1).
    for sr in &eval.signal_results {
        if matches!(
            sr.status,
            SignalStatus::Mismatch | SignalStatus::Missing | SignalStatus::HostileMatch
        ) {
            state
                .metrics
                .record_signal_mismatch(SignalClass::from(sr.signal_key));
        }
    }

    if eval.cleared_cooldown {
        client.status = if policy.duress_config.effective_mode()
            != lanlock_core::model::DuressMode::FailClosedOnly
        {
            ClientStatus::DuressArmed
        } else {
            ClientStatus::Active
        };
        client.strike_count = 0;
        client.soft_fail_count = 0;
        client.last_soft_fail_monotonic_ms = None;
        client.locked_out_at_monotonic_ms = None;
    }

    match eval.decision {
        PolicyDecision::Allow => {
            let local_share_rec = match state.store.get_local_share(&client_uuid) {
                Ok(Some(s)) if s.share_epoch == client.share_epoch => s,
                _ => {
                    let ev = AuditEvent::new(
                        AuditComponent::LanLockServer,
                        Some(client_uuid),
                        AuditOutcome::DenyPolicyMismatch,
                        ReasonCode::EpochMismatch.as_u16(),
                        now_ms,
                    );
                    state.record_audit(ev);
                    return deny_decision(ReasonCode::EpochMismatch, vec![], None);
                }
            };
            let storage_key = state.storage_key();
            let decrypted = match decrypt_share_at_rest(
                &storage_key,
                &client_uuid,
                local_share_rec.share_epoch,
                &local_share_rec.encrypted_share,
                &local_share_rec.storage_nonce,
            ) {
                Ok(s) => s,
                Err(_) => return deny_decision(ReasonCode::AuthFailed, vec![], None),
            };

            client.strike_count = 0;
            client.soft_fail_count = 0;
            client.last_soft_fail_monotonic_ms = None;
            let _ = state.store.upsert_client(client);

            let mut ev = AuditEvent::new(
                AuditComponent::LanLockServer,
                Some(client_uuid),
                AuditOutcome::Allow,
                ReasonCode::Ok.as_u16(),
                now_ms,
            );
            ev.verdict = Some(PolicyVerdict::Allow);
            ev.signal_results = eval.signal_results;
            ev.quorum_results = eval.quorum_results;
            state.record_audit(ev);
            state.metrics.record_unlock(
                ServerUnlockVerdict::Allow,
                started.elapsed(),
                Some(client_uuid),
            );

            UnlockDecision {
                decision: DecisionKind::Allow,
                reason_code: ReasonCode::Ok.as_u16(),
                local_share: Some(*decrypted.as_bytes()),
                share_epoch: Some(local_share_rec.share_epoch),
                retry_after_secs: None,
                failed_categories: vec![],
                duress_token: None,
            }
        }
        PolicyDecision::Deny {
            reason,
            outcome,
            failed_categories,
            retry_after_secs,
        } => {
            let mut final_verdict = eval.verdict;
            let mut final_outcome = outcome;
            let mut final_reason = reason;
            let mut final_trigger = eval.trigger_source;

            if eval.verdict == PolicyVerdict::Lockout {
                // Non-destructive server lockout (e.g. FailClosedOnly panic or single-signal hostile downgrade)
                if client.status != ClientStatus::Revoked {
                    client.status = ClientStatus::LockedOut;
                    client.locked_out_at_monotonic_ms = Some(now_ms);
                }
            } else if outcome == AuditOutcome::DenyTransientMissing {
                // FR-019: transient missing NEVER increments strike_count; optional boot-deduplicated soft-fail lockout
                let sf_locked = apply_soft_fail_dedup(
                    &mut client.soft_fail_count,
                    &mut client.last_soft_fail_monotonic_ms,
                    now_ms,
                    policy.soft_fail_lockout_threshold,
                    policy.soft_fail_dedup_window_secs,
                );
                if sf_locked && client.status != ClientStatus::Revoked {
                    client.status = ClientStatus::LockedOut;
                    client.locked_out_at_monotonic_ms = Some(now_ms);
                    final_verdict = PolicyVerdict::Lockout;
                    final_outcome = AuditOutcome::DenyLockedOut;
                    final_reason = ReasonCode::ClientLockedOut;
                    final_trigger = Some("soft_fail_threshold".to_string());
                }
            } else {
                let locked = apply_failure_strike(
                    reason,
                    &mut client.strike_count,
                    policy.lockout_threshold,
                );
                if locked && client.status != ClientStatus::Revoked {
                    client.status = ClientStatus::LockedOut;
                    client.locked_out_at_monotonic_ms = Some(now_ms);
                    final_verdict = PolicyVerdict::Lockout;
                    final_outcome = AuditOutcome::DenyLockedOut;
                    final_trigger = Some("strike_threshold".to_string());
                }
            }
            let _ = state.store.upsert_client(client);

            let mut ev = AuditEvent::new(
                AuditComponent::LanLockServer,
                Some(client_uuid),
                final_outcome,
                final_reason.as_u16(),
                now_ms,
            );
            ev.verdict = Some(final_verdict);
            ev.trigger_source = final_trigger;
            ev.signal_results = eval.signal_results;
            ev.quorum_results = eval.quorum_results;
            state.record_audit(ev);
            let metric_verdict = match final_verdict {
                PolicyVerdict::Allow => ServerUnlockVerdict::Allow,
                PolicyVerdict::SoftFail => ServerUnlockVerdict::SoftFail,
                PolicyVerdict::Lockout => ServerUnlockVerdict::Lockout,
                PolicyVerdict::Duress => ServerUnlockVerdict::Duress,
            };
            state
                .metrics
                .record_unlock(metric_verdict, started.elapsed(), Some(client_uuid));

            let retry = if final_verdict == PolicyVerdict::Lockout {
                None
            } else {
                retry_after_secs
            };
            deny_decision(final_reason, failed_categories, retry)
        }
        PolicyDecision::Duress { reason, action } => {
            // FR-022: Immediately revoke local unlock share on DURESS regardless of client cap negotiation
            let _ = state.store.delete_local_share(&client_uuid);
            client.status = ClientStatus::Revoked;
            client.updated_at_utc = chrono::Utc::now().to_rfc3339();
            let _ = state.store.upsert_client(client);

            if (negotiated_caps & CAP_DURESS_TOKENS) == 0 {
                // Client did not negotiate duress tokens -> share revoked & fail closed non-destructively
                let mut ev = AuditEvent::new(
                    AuditComponent::LanLockServer,
                    Some(client_uuid),
                    AuditOutcome::DenyRevoked,
                    reason.as_u16(),
                    now_ms,
                );
                ev.verdict = Some(PolicyVerdict::Lockout);
                ev.trigger_source = eval.trigger_source;
                ev.signal_results = eval.signal_results;
                ev.quorum_results = eval.quorum_results;
                state.record_audit(ev);
                state.metrics.record_unlock(
                    ServerUnlockVerdict::Lockout,
                    started.elapsed(),
                    Some(client_uuid),
                );
                return deny_decision(reason, vec![], None);
            }

            let epoch = state.token_epoch.fetch_add(1, Ordering::Relaxed) + 1;
            let server_sk = state.server_sk();
            let token = match sign_duress_token(
                &server_sk,
                action.into(),
                hello.client_id,
                pending.client_nonce,
                *expected_server_nonce,
                epoch,
            ) {
                Ok(t) => t,
                Err(_) => {
                    state.metrics.record_unlock(
                        ServerUnlockVerdict::Error,
                        started.elapsed(),
                        Some(client_uuid),
                    );
                    return deny_decision(ReasonCode::AuthFailed, vec![], None);
                }
            };

            let mut ev = AuditEvent::new(
                AuditComponent::LanLockServer,
                Some(client_uuid),
                AuditOutcome::DuressIssued,
                reason.as_u16(),
                now_ms,
            );
            ev.verdict = Some(PolicyVerdict::Duress);
            ev.trigger_source = eval.trigger_source;
            ev.signal_results = eval.signal_results;
            ev.quorum_results = eval.quorum_results;
            ev.duress_action = Some(action);
            state.record_audit(ev);
            state.metrics.record_duress_directive(action);
            state.metrics.record_unlock(
                ServerUnlockVerdict::Duress,
                started.elapsed(),
                Some(client_uuid),
            );

            UnlockDecision {
                decision: DecisionKind::Duress,
                reason_code: reason.as_u16(),
                local_share: None,
                share_epoch: None,
                retry_after_secs: None,
                failed_categories: vec![],
                duress_token: Some(token),
            }
        }
    }
}

fn deny_decision(
    reason: ReasonCode,
    failed_categories: Vec<u8>,
    retry_after_secs: Option<u16>,
) -> UnlockDecision {
    UnlockDecision {
        decision: DecisionKind::Deny,
        reason_code: reason.as_u16(),
        local_share: None,
        share_epoch: None,
        retry_after_secs,
        failed_categories,
        duress_token: None,
    }
}
