//! Monotonic countdown engine, conservative restart recovery, pre-trip warning alerts,
//! time-bounded maintenance windows, latched trips, independent persistent retries, and admin reset.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use chrono::{DateTime, Utc};
use lanlock_core::audit::{AuditComponent, AuditEvent, AuditOutcome};
use lanlock_proto::error::ReasonCode;

use crate::{
    actuators::execute_target_update,
    alerts::{dispatch_alerts, AlertEventKind, AlertPayload},
    model::{
        DeliveryStatus, DesiredTargetState, MaintenanceWindowRecord, MonitoredServerRecord,
        TargetDeliveryRecord, WatchdogState, MAX_MAINTENANCE_SECS, MIN_PRODUCTION_MAINTENANCE_SECS,
    },
    WatchdogRuntimeState,
};

const CHECKPOINT_INTERVAL_SECS: u64 = 10;

/// Crash-safe startup state recovery (`FR-038`, `FR-040`, `FR-041`):
/// - Unconditionally preserves latched `Tripped` state across Watchdog restarts.
/// - Deducts conservative wall-clock downtime (`max(0, now - last_checkpoint_utc)`) so
///   host downtime or backward clock jumps can NEVER indefinitely postpone a dead-man trip.
/// - Expires any maintenance window whose duration elapsed while stopped.
pub fn recover_state_on_startup(state: &WatchdogRuntimeState) {
    let now = Utc::now();
    let servers = state.store.list_servers().unwrap_or_default();
    let mut trackers = state.trackers.lock().expect("trackers mutex poisoned");
    let mono_now = Instant::now();

    for mut srv in servers {
        let elapsed_offline = DateTime::parse_from_rfc3339(&srv.last_checkpoint_utc)
            .ok()
            .map(|dt| {
                let diff = now
                    .signed_duration_since(dt.with_timezone(&Utc))
                    .num_seconds();
                diff.max(0) as u64
            })
            .unwrap_or(0);

        match srv.state {
            WatchdogState::Tripped => {
                // Latched forever until explicit authenticated admin reset (`FR-041`).
                srv.remaining_secs_checkpoint = 0;
            }
            WatchdogState::Armed | WatchdogState::Warning => {
                srv.remaining_secs_checkpoint = srv
                    .remaining_secs_checkpoint
                    .saturating_sub(elapsed_offline);
                srv.last_checkpoint_utc = now.to_rfc3339();
                let _ = state.store.upsert_server(srv.clone());
            }
            WatchdogState::Maintenance => {
                if let Some(mut m) = srv.maintenance.clone() {
                    let rem = m.remaining_secs_checkpoint.saturating_sub(elapsed_offline);
                    if rem == 0 {
                        srv.state = WatchdogState::Armed;
                        srv.maintenance = None;
                        srv.remaining_secs_checkpoint = srv.silence_timeout_secs;
                        srv.warning_emitted_for_cycle = false;
                    } else {
                        m.remaining_secs_checkpoint = rem;
                        srv.maintenance = Some(m);
                    }
                    srv.last_checkpoint_utc = now.to_rfc3339();
                    let _ = state.store.upsert_server(srv.clone());
                } else {
                    srv.state = WatchdogState::Armed;
                    srv.remaining_secs_checkpoint = srv.silence_timeout_secs;
                    srv.last_checkpoint_utc = now.to_rfc3339();
                    let _ = state.store.upsert_server(srv.clone());
                }
            }
        }

        trackers.insert(
            srv.server_id.clone(),
            crate::ServerMonotonicTracker {
                last_tick: mono_now,
                last_checkpoint: mono_now,
                remaining_secs: srv.remaining_secs_checkpoint,
                maintenance_remaining_secs: srv
                    .maintenance
                    .as_ref()
                    .map(|m| m.remaining_secs_checkpoint)
                    .unwrap_or(0),
            },
        );
    }
}

/// Queue independent target deliveries for a server transitioning to `desired_state`.
fn queue_target_deliveries(
    state: &WatchdogRuntimeState,
    server: &MonitoredServerRecord,
    desired_state: DesiredTargetState,
) {
    let targets = state
        .store
        .list_targets_for_server(&server.server_id)
        .unwrap_or_default();
    let now_str = Utc::now().to_rfc3339();
    for t in targets.into_iter().filter(|t| t.enabled) {
        let _ = state.store.upsert_delivery(TargetDeliveryRecord {
            target_id: t.target_id,
            server_id: server.server_id.clone(),
            desired_state,
            desired_epoch: server.canary_epoch,
            status: DeliveryStatus::PendingRetry,
            attempt_count: 0,
            verified_readback: false,
            next_retry_after_secs: 0,
            last_error: None,
            updated_at_utc: now_str.clone(),
        });
    }
}

/// Execute all pending target deliveries concurrently and independently (`FR-040`, `SC-015`).
pub async fn process_pending_deliveries(state: &Arc<WatchdogRuntimeState>, elapsed_secs: u64) {
    let deliveries = state.store.list_deliveries().unwrap_or_default();
    let mut ready = Vec::new();
    for mut d in deliveries {
        if d.status == DeliveryStatus::Synced {
            continue;
        }
        if d.next_retry_after_secs > elapsed_secs {
            d.next_retry_after_secs -= elapsed_secs;
            let _ = state.store.upsert_delivery(d);
            continue;
        }
        d.next_retry_after_secs = 0;
        ready.push(d);
    }

    if ready.is_empty() {
        return;
    }

    let targets = state.store.list_all_targets().unwrap_or_default();
    let mut handles = Vec::with_capacity(ready.len());
    for delivery in ready {
        let Some(target) = targets
            .iter()
            .find(|t| t.target_id == delivery.target_id && t.enabled)
            .cloned()
        else {
            continue;
        };
        let Some(server) = state.store.get_server(&delivery.server_id).ok().flatten() else {
            continue;
        };
        let st = Arc::clone(state);
        handles.push(tokio::spawn(async move {
            let mut updated = delivery;
            updated.attempt_count = updated.attempt_count.saturating_add(1);
            updated.updated_at_utc = Utc::now().to_rfc3339();
            match execute_target_update(
                &st.http_client,
                &st.watchdog_id,
                &st.watchdog_sk,
                &st.storage_key,
                &server,
                &target,
                updated.desired_state,
                updated.desired_epoch,
            )
            .await
            {
                Ok(out) => {
                    st.metrics
                        .record_target_delivery_attempt(&target.kind, true);
                    updated.status = DeliveryStatus::Synced;
                    updated.verified_readback = out.verified_readback;
                    updated.last_error = None;
                    updated.next_retry_after_secs = 0;
                }
                Err(err) => {
                    st.metrics
                        .record_target_delivery_attempt(&target.kind, false);
                    updated.status = DeliveryStatus::PendingRetry;
                    updated.verified_readback = false;
                    updated.last_error = Some(err.clone());
                    // Exponential backoff capped at 60s (fast 1s initial retry in test_mode)
                    let backoff = if st.test_mode {
                        1u64
                    } else {
                        (2u64 << updated.attempt_count.min(5)).min(60)
                    };
                    updated.next_retry_after_secs = backoff;

                    // Emit delivery-failure alert webhook on first failure and every 3rd retry (`FR-043`)
                    if updated.attempt_count == 1 || updated.attempt_count % 3 == 0 {
                        let alerts = st.store.list_alerts().unwrap_or_default();
                        let payload = AlertPayload {
                            event: AlertEventKind::DeliveryFailure,
                            server_id: server.server_id.clone(),
                            state: server.state,
                            remaining_secs: 0,
                            message: format!(
                                "dead-man target '{}' update failed (attempt {}): {}",
                                target.name, updated.attempt_count, err
                            ),
                        };
                        let (ok_cnt, errs) =
                            dispatch_alerts(&st.http_client, &st.storage_key, &alerts, &payload)
                                .await;
                        st.metrics.record_alert_dispatch(
                            AlertEventKind::DeliveryFailure,
                            ok_cnt,
                            errs.len(),
                        );
                    }
                }
            }
            let _ = st.store.upsert_delivery(updated);
        }));
    }

    for h in handles {
        let _ = h.await;
    }
}

/// Advance monotonic countdowns for every monitored server by one tick (`FR-038`, `FR-043`).
pub async fn tick_once(state: &Arc<WatchdogRuntimeState>) {
    let servers = state.store.list_servers().unwrap_or_default();
    let mono_now = Instant::now();
    let now_utc = Utc::now().to_rfc3339();
    let mut alerts_to_send: Vec<AlertPayload> = Vec::new();
    let mut max_elapsed = 1u64;

    for mut srv in servers {
        let elapsed_secs = {
            let mut trackers = state.trackers.lock().expect("trackers mutex poisoned");
            let entry = trackers.entry(srv.server_id.clone()).or_insert_with(|| {
                crate::ServerMonotonicTracker {
                    last_tick: mono_now,
                    last_checkpoint: mono_now,
                    remaining_secs: srv.remaining_secs_checkpoint,
                    maintenance_remaining_secs: srv
                        .maintenance
                        .as_ref()
                        .map(|m| m.remaining_secs_checkpoint)
                        .unwrap_or(0),
                }
            });
            let dt = mono_now
                .saturating_duration_since(entry.last_tick)
                .as_secs();
            if dt > 0 {
                entry.last_tick = mono_now;
            }
            dt
        };
        max_elapsed = max_elapsed.max(elapsed_secs);

        match srv.state {
            WatchdogState::Tripped => {
                // Remains latched forever until authenticated admin reset (`FR-041`).
            }
            WatchdogState::Maintenance => {
                let (expired, should_checkpoint, rem_maint) = {
                    let mut trackers = state.trackers.lock().expect("trackers mutex poisoned");
                    let t = trackers.get_mut(&srv.server_id).unwrap();
                    t.maintenance_remaining_secs =
                        t.maintenance_remaining_secs.saturating_sub(elapsed_secs);
                    let cp = mono_now
                        .saturating_duration_since(t.last_checkpoint)
                        .as_secs()
                        >= CHECKPOINT_INTERVAL_SECS;
                    if cp {
                        t.last_checkpoint = mono_now;
                    }
                    (
                        t.maintenance_remaining_secs == 0,
                        cp,
                        t.maintenance_remaining_secs,
                    )
                };
                if expired {
                    srv.state = WatchdogState::Armed;
                    srv.maintenance = None;
                    srv.remaining_secs_checkpoint = srv.silence_timeout_secs;
                    srv.warning_emitted_for_cycle = false;
                    srv.last_checkpoint_utc = now_utc.clone();
                    {
                        let mut trackers = state.trackers.lock().expect("trackers mutex poisoned");
                        if let Some(t) = trackers.get_mut(&srv.server_id) {
                            t.remaining_secs = srv.silence_timeout_secs;
                            t.last_checkpoint = mono_now;
                        }
                    }
                    let _ = state.store.upsert_server(srv.clone());
                    let mut ev = AuditEvent::new(
                        AuditComponent::Watchdog,
                        None,
                        AuditOutcome::WatchdogMaintenanceChanged,
                        ReasonCode::Ok.as_u16(),
                        state.monotonic_ms(),
                    );
                    ev.trigger_source =
                        Some(format!("maintenance_expired_rearmed:{}", srv.server_id));
                    state.record_audit(ev);
                } else if should_checkpoint {
                    if let Some(ref mut m) = srv.maintenance {
                        m.remaining_secs_checkpoint = rem_maint;
                    }
                    srv.last_checkpoint_utc = now_utc.clone();
                    let _ = state.store.upsert_server(srv);
                }
            }
            WatchdogState::Armed | WatchdogState::Warning => {
                let (rem, should_checkpoint) = {
                    let mut trackers = state.trackers.lock().expect("trackers mutex poisoned");
                    let t = trackers.get_mut(&srv.server_id).unwrap();
                    t.remaining_secs = t.remaining_secs.saturating_sub(elapsed_secs);
                    let cp = mono_now
                        .saturating_duration_since(t.last_checkpoint)
                        .as_secs()
                        >= CHECKPOINT_INTERVAL_SECS;
                    if cp {
                        t.last_checkpoint = mono_now;
                    }
                    (t.remaining_secs, cp)
                };

                if rem == 0 {
                    // Latch TRIPPED immediately (`FR-038`, `FR-041`, `SC-015`)
                    srv.state = WatchdogState::Tripped;
                    srv.remaining_secs_checkpoint = 0;
                    srv.canary_epoch = srv.canary_epoch.saturating_add(1);
                    srv.tripped_at_utc = Some(now_utc.clone());
                    srv.tripped_reason = Some("silence_timeout_expired".to_string());
                    srv.last_checkpoint_utc = now_utc.clone();
                    let _ = state.store.upsert_server(srv.clone());

                    let mut ev = AuditEvent::new(
                        AuditComponent::Watchdog,
                        None,
                        AuditOutcome::WatchdogTripped,
                        ReasonCode::DeadmanLockdown.as_u16(),
                        state.monotonic_ms(),
                    );
                    ev.trigger_source = Some(format!(
                        "silence_timeout:{}:epoch={}",
                        srv.server_id, srv.canary_epoch
                    ));
                    state.record_audit(ev);

                    queue_target_deliveries(state, &srv, DesiredTargetState::LockedDown);
                    alerts_to_send.push(AlertPayload {
                        event: AlertEventKind::DeadmanTripped,
                        server_id: srv.server_id.clone(),
                        state: WatchdogState::Tripped,
                        remaining_secs: 0,
                        message: format!(
                            "Silence timeout ({}s) expired; dead-man targets locked down (epoch {})",
                            srv.silence_timeout_secs, srv.canary_epoch
                        ),
                    });
                } else {
                    let warn_rem = srv.warning_trigger_remaining_secs();
                    let mut dirty = should_checkpoint;
                    if rem <= warn_rem && !srv.warning_emitted_for_cycle {
                        srv.state = WatchdogState::Warning;
                        srv.warning_emitted_for_cycle = true;
                        dirty = true;
                        let mut ev = AuditEvent::new(
                            AuditComponent::Watchdog,
                            None,
                            AuditOutcome::WatchdogWarningSent,
                            ReasonCode::Ok.as_u16(),
                            state.monotonic_ms(),
                        );
                        ev.trigger_source = Some(format!(
                            "pre_trip_warning:{}:remaining={}s",
                            srv.server_id, rem
                        ));
                        state.record_audit(ev);
                        alerts_to_send.push(AlertPayload {
                            event: AlertEventKind::PreTripWarning,
                            server_id: srv.server_id.clone(),
                            state: WatchdogState::Warning,
                            remaining_secs: rem,
                            message: format!(
                                "No valid check-in received; dead-man switch trips in {rem}s"
                            ),
                        });
                    }
                    if dirty {
                        srv.remaining_secs_checkpoint = rem;
                        srv.last_checkpoint_utc = now_utc.clone();
                        let _ = state.store.upsert_server(srv);
                    }
                }
            }
        }
    }

    if !alerts_to_send.is_empty() {
        let webhooks = state.store.list_alerts().unwrap_or_default();
        for a in alerts_to_send {
            let (ok_cnt, errs) =
                dispatch_alerts(&state.http_client, &state.storage_key, &webhooks, &a).await;
            state
                .metrics
                .record_alert_dispatch(a.event, ok_cnt, errs.len());
        }
    }

    process_pending_deliveries(state, max_elapsed).await;
}

/// Spawn the background 1-second monotonic Watchdog tick & retry loop.
pub fn spawn_watchdog_engine_loop(
    state: Arc<WatchdogRuntimeState>,
    tick_interval: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(tick_interval);
        loop {
            interval.tick().await;
            tick_once(&state).await;
        }
    })
}

/// Activate an authenticated strictly time-bounded maintenance/snooze window (`FR-043`).
pub fn activate_maintenance(
    state: &WatchdogRuntimeState,
    server_id: &str,
    duration_secs: u64,
    reason: String,
    activated_by: String,
) -> Result<MonitoredServerRecord, String> {
    let min_secs = if state.test_mode {
        1
    } else {
        MIN_PRODUCTION_MAINTENANCE_SECS
    };
    if duration_secs < min_secs || duration_secs > MAX_MAINTENANCE_SECS {
        return Err(format!(
            "maintenance duration must be between {min_secs}s and {MAX_MAINTENANCE_SECS}s"
        ));
    }
    let mut srv = state
        .store
        .get_server(server_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("unknown server '{server_id}'"))?;
    if srv.state == WatchdogState::Tripped {
        return Err(
            "cannot activate maintenance while server is TRIPPED; run authenticated reset first"
                .to_string(),
        );
    }

    let now = Utc::now();
    let expires = now + chrono::Duration::seconds(duration_secs as i64);
    srv.state = WatchdogState::Maintenance;
    srv.maintenance = Some(MaintenanceWindowRecord {
        started_at_utc: now.to_rfc3339(),
        expires_at_utc: expires.to_rfc3339(),
        duration_secs,
        remaining_secs_checkpoint: duration_secs,
        reason: reason.clone(),
        activated_by: activated_by.clone(),
    });
    srv.last_checkpoint_utc = now.to_rfc3339();
    state
        .store
        .upsert_server(srv.clone())
        .map_err(|e| e.to_string())?;

    {
        let mono_now = Instant::now();
        let mut trackers = state.trackers.lock().expect("trackers mutex poisoned");
        let entry = trackers.entry(server_id.to_string()).or_insert_with(|| {
            crate::ServerMonotonicTracker {
                last_tick: mono_now,
                last_checkpoint: mono_now,
                remaining_secs: srv.silence_timeout_secs,
                maintenance_remaining_secs: duration_secs,
            }
        });
        entry.last_tick = mono_now;
        entry.last_checkpoint = mono_now;
        entry.maintenance_remaining_secs = duration_secs;
    }

    let mut ev = AuditEvent::new(
        AuditComponent::Watchdog,
        None,
        AuditOutcome::WatchdogMaintenanceChanged,
        ReasonCode::Ok.as_u16(),
        state.monotonic_ms(),
    );
    ev.trigger_source = Some(format!(
        "maintenance_started:{}:{}:{}s:{}",
        server_id, activated_by, duration_secs, reason
    ));
    state.record_audit(ev);
    Ok(srv)
}

/// Cancel an active maintenance window and immediately resume `Armed` countdown (`FR-043`).
pub fn cancel_maintenance(
    state: &WatchdogRuntimeState,
    server_id: &str,
    actor: String,
) -> Result<MonitoredServerRecord, String> {
    let mut srv = state
        .store
        .get_server(server_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("unknown server '{server_id}'"))?;
    if srv.state != WatchdogState::Maintenance {
        return Err(format!("server '{server_id}' is not in maintenance mode"));
    }
    let now = Utc::now().to_rfc3339();
    srv.state = WatchdogState::Armed;
    srv.maintenance = None;
    srv.remaining_secs_checkpoint = srv.silence_timeout_secs;
    srv.warning_emitted_for_cycle = false;
    srv.last_checkpoint_utc = now;
    state
        .store
        .upsert_server(srv.clone())
        .map_err(|e| e.to_string())?;

    {
        let mono_now = Instant::now();
        let mut trackers = state.trackers.lock().expect("trackers mutex poisoned");
        if let Some(t) = trackers.get_mut(server_id) {
            t.last_tick = mono_now;
            t.last_checkpoint = mono_now;
            t.remaining_secs = srv.silence_timeout_secs;
            t.maintenance_remaining_secs = 0;
        }
    }

    let mut ev = AuditEvent::new(
        AuditComponent::Watchdog,
        None,
        AuditOutcome::WatchdogMaintenanceChanged,
        ReasonCode::Ok.as_u16(),
        state.monotonic_ms(),
    );
    ev.trigger_source = Some(format!("maintenance_cancelled:{server_id}:{actor}"));
    state.record_audit(ev);
    Ok(srv)
}

/// Authenticated administrator reset & re-arm (`FR-041`): unlatches `Tripped` → `Armed`,
/// increments `canary_epoch`, reverts all DNS & HTTPS dead-man targets to `ACTIVE`, and resets timer.
pub async fn reset_and_rearm(
    state: &Arc<WatchdogRuntimeState>,
    server_id: &str,
    reason: String,
    actor: String,
) -> Result<MonitoredServerRecord, String> {
    let mut srv = state
        .store
        .get_server(server_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("unknown server '{server_id}'"))?;

    let now = Utc::now().to_rfc3339();
    srv.state = WatchdogState::Armed;
    srv.maintenance = None;
    srv.tripped_at_utc = None;
    srv.tripped_reason = None;
    srv.remaining_secs_checkpoint = srv.silence_timeout_secs;
    srv.warning_emitted_for_cycle = false;
    srv.canary_epoch = srv.canary_epoch.saturating_add(1);
    srv.last_checkpoint_utc = now;
    state
        .store
        .upsert_server(srv.clone())
        .map_err(|e| e.to_string())?;

    {
        let mono_now = Instant::now();
        let mut trackers = state.trackers.lock().expect("trackers mutex poisoned");
        trackers.insert(
            server_id.to_string(),
            crate::ServerMonotonicTracker {
                last_tick: mono_now,
                last_checkpoint: mono_now,
                remaining_secs: srv.silence_timeout_secs,
                maintenance_remaining_secs: 0,
            },
        );
    }

    let mut ev = AuditEvent::new(
        AuditComponent::Watchdog,
        None,
        AuditOutcome::WatchdogReset,
        ReasonCode::Ok.as_u16(),
        state.monotonic_ms(),
    );
    ev.trigger_source = Some(format!(
        "admin_reset:{}:{}:epoch={}:{}",
        server_id, actor, srv.canary_epoch, reason
    ));
    state.record_audit(ev);

    // Queue and immediately dispatch ACTIVE revert updates across all configured DNS & HTTPS targets
    queue_target_deliveries(state, &srv, DesiredTargetState::Active);
    process_pending_deliveries(state, 0).await;

    let webhooks = state.store.list_alerts().unwrap_or_default();
    let payload = AlertPayload {
        event: AlertEventKind::AdminReset,
        server_id: srv.server_id.clone(),
        state: WatchdogState::Armed,
        remaining_secs: srv.silence_timeout_secs,
        message: format!(
            "Watchdog reset and re-armed by {actor} ({reason}); dead-man targets reverting to ACTIVE (epoch {})",
            srv.canary_epoch
        ),
    };
    let _ = dispatch_alerts(&state.http_client, &state.storage_key, &webhooks, &payload).await;

    Ok(srv)
}
