//! Independent DNS and HTTPS dead-man switch actuators with read-back verification (`FR-039`, `FR-040`, `FR-042`).

use chrono::Utc;
use ed25519_dalek::SigningKey;
use lanlock_proto::{
    canary::{sign_canary_record, CANARY_STATE_LOCKDOWN, CANARY_STATE_OK},
    crypto::Secret32,
};
use serde_json::Value;

use crate::{
    model::{DeadManTargetKind, DeadManTargetRecord, DesiredTargetState, MonitoredServerRecord},
    rfc2136::send_rfc2136_update_and_verify,
    store::decrypt_watchdog_secret,
};

#[derive(Debug, Clone)]
pub struct ActuatorOutcome {
    pub verified_readback: bool,
}

fn canary_state_code(desired: DesiredTargetState) -> u8 {
    match desired {
        DesiredTargetState::Active => CANARY_STATE_OK,
        DesiredTargetState::LockedDown => CANARY_STATE_LOCKDOWN,
    }
}

fn state_label_upper(desired: DesiredTargetState) -> &'static str {
    match desired {
        DesiredTargetState::Active => "ACTIVE",
        DesiredTargetState::LockedDown => "LOCKED_DOWN",
    }
}

/// Execute a single dead-man target update independently and verify read-back where supported.
#[allow(clippy::too_many_arguments)]
pub async fn execute_target_update(
    http: &reqwest::Client,
    watchdog_id: &str,
    watchdog_sk: &SigningKey,
    storage_key: &Secret32,
    server: &MonitoredServerRecord,
    target: &DeadManTargetRecord,
    desired: DesiredTargetState,
    epoch: u64,
) -> Result<ActuatorOutcome, String> {
    let secret_bytes = decrypt_watchdog_secret(
        storage_key,
        &target.target_id,
        &target.encrypted_secret,
        &target.secret_nonce,
    )
    .map_err(|e| format!("failed decrypting target secret: {e}"))?;
    let secret_str = String::from_utf8_lossy(secret_bytes.as_slice())
        .trim()
        .to_string();
    let watchdog_pk_hex = hex::encode(watchdog_sk.verifying_key().to_bytes());

    match &target.kind {
        DeadManTargetKind::DnsCloudflare {
            api_base_url,
            zone_id,
            record_id,
            record_name,
            canary_id,
            ttl,
        } => {
            let txt = sign_canary_record(watchdog_sk, canary_id, canary_state_code(desired), epoch)
                .map_err(|e| format!("failed signing canary TXT: {e}"))?;
            let url = format!(
                "{}/zones/{zone_id}/dns_records/{record_id}",
                api_base_url.trim_end_matches('/')
            );
            let body = serde_json::json!({
                "type": "TXT",
                "name": record_name,
                "content": txt,
                "ttl": ttl,
            });
            let resp = http
                .put(&url)
                .header("authorization", format!("Bearer {secret_str}"))
                .header("content-type", "application/json")
                .body(serde_json::to_vec(&body).map_err(|e| e.to_string())?)
                .send()
                .await
                .map_err(|e| format!("cloudflare PUT error: {e}"))?;
            if !resp.status().is_success() {
                return Err(format!("cloudflare PUT HTTP {}", resp.status().as_u16()));
            }
            let raw = resp.bytes().await.map_err(|e| e.to_string())?;
            if let Ok(v) = serde_json::from_slice::<Value>(&raw) {
                if v.get("success").and_then(Value::as_bool) == Some(false) {
                    return Err("cloudflare API returned success=false".to_string());
                }
            }

            // Read-back verification (`FR-040`)
            let rb = http
                .get(&url)
                .header("authorization", format!("Bearer {secret_str}"))
                .send()
                .await
                .map_err(|e| format!("cloudflare GET read-back error: {e}"))?;
            if !rb.status().is_success() {
                return Err(format!(
                    "cloudflare read-back HTTP {}",
                    rb.status().as_u16()
                ));
            }
            let rb_bytes = rb.bytes().await.map_err(|e| e.to_string())?;
            let rb_json: Value = serde_json::from_slice(&rb_bytes)
                .map_err(|e| format!("cloudflare read-back JSON error: {e}"))?;
            let actual = rb_json
                .get("result")
                .and_then(|r| r.get("content"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if actual.trim().trim_matches('"') != txt {
                return Err(format!(
                    "cloudflare read-back mismatch: expected '{txt}', got '{actual}'"
                ));
            }
            Ok(ActuatorOutcome {
                verified_readback: true,
            })
        }

        DeadManTargetKind::DnsWebhook {
            endpoint_url,
            record_name,
            canary_id,
            verify_url,
        } => {
            let txt = sign_canary_record(watchdog_sk, canary_id, canary_state_code(desired), epoch)
                .map_err(|e| format!("failed signing canary TXT: {e}"))?;
            let body = serde_json::json!({
                "record_name": record_name,
                "canary_id": canary_id,
                "state": state_label_upper(desired),
                "txt_value": txt,
                "epoch": epoch,
                "watchdog_pk_hex": watchdog_pk_hex,
            });
            let mut req = http
                .put(endpoint_url)
                .header("content-type", "application/json")
                .body(serde_json::to_vec(&body).map_err(|e| e.to_string())?);
            if !secret_str.is_empty() {
                req = req.header("authorization", format!("Bearer {secret_str}"));
            }
            let resp = req
                .send()
                .await
                .map_err(|e| format!("dns webhook PUT error: {e}"))?;
            if !resp.status().is_success() {
                return Err(format!("dns webhook PUT HTTP {}", resp.status().as_u16()));
            }

            let mut verified = false;
            if let Some(vurl) = verify_url {
                let mut vreq = http.get(vurl);
                if !secret_str.is_empty() {
                    vreq = vreq.header("authorization", format!("Bearer {secret_str}"));
                }
                let vresp = vreq
                    .send()
                    .await
                    .map_err(|e| format!("dns webhook read-back error: {e}"))?;
                if !vresp.status().is_success() {
                    return Err(format!(
                        "dns webhook read-back HTTP {}",
                        vresp.status().as_u16()
                    ));
                }
                let vtext = vresp.text().await.unwrap_or_default();
                if !vtext.contains(&txt) {
                    return Err("dns webhook read-back did not contain updated TXT record".into());
                }
                verified = true;
            }
            Ok(ActuatorOutcome {
                verified_readback: verified,
            })
        }

        DeadManTargetKind::DnsRfc2136 {
            server_addr,
            zone,
            record_name,
            canary_id,
            tsig_key_name,
            ttl,
            use_tcp,
        } => {
            let txt = sign_canary_record(watchdog_sk, canary_id, canary_state_code(desired), epoch)
                .map_err(|e| format!("failed signing canary TXT: {e}"))?;
            send_rfc2136_update_and_verify(
                server_addr,
                zone,
                record_name,
                &txt,
                *ttl,
                tsig_key_name,
                &secret_str,
                *use_tcp,
            )
            .await
            .map_err(|e| format!("RFC 2136 TSIG update failed: {e}"))?;
            Ok(ActuatorOutcome {
                verified_readback: true,
            })
        }

        DeadManTargetKind::HttpsBeacon {
            admin_base_url,
            scope,
            allow_duress_escalation,
        } => {
            let base = admin_base_url.trim_end_matches('/');
            let escalate = desired == DesiredTargetState::LockedDown
                && server.escalate_to_duress
                && *allow_duress_escalation;
            let state_str = match desired {
                DesiredTargetState::LockedDown => "lockdown",
                DesiredTargetState::Active => "armed_ok",
            };
            let body = serde_json::json!({
                "scope": scope,
                "state": state_str,
                "escalate_to_duress": escalate,
                "reason": match desired {
                    DesiredTargetState::LockedDown => "watchdog_silence_timeout",
                    DesiredTargetState::Active => "watchdog_admin_reset",
                },
                "triggered_by": format!("watchdog:{watchdog_id}"),
            });
            let resp = http
                .post(format!("{base}/v1/admin/deadman/set"))
                .header("authorization", format!("Bearer {secret_str}"))
                .header("content-type", "application/json")
                .body(serde_json::to_vec(&body).map_err(|e| e.to_string())?)
                .send()
                .await
                .map_err(|e| format!("beacon deadman/set error: {e}"))?;
            if !resp.status().is_success() {
                return Err(format!(
                    "beacon deadman/set HTTP {}",
                    resp.status().as_u16()
                ));
            }

            // Read-back verification (`FR-040`)
            let rb = http
                .get(format!("{base}/v1/admin/deadman/status"))
                .header("authorization", format!("Bearer {secret_str}"))
                .send()
                .await
                .map_err(|e| format!("beacon deadman/status read-back error: {e}"))?;
            if !rb.status().is_success() {
                return Err(format!(
                    "beacon deadman/status HTTP {}",
                    rb.status().as_u16()
                ));
            }
            let rb_bytes = rb.bytes().await.map_err(|e| e.to_string())?;
            let rb_json: Value = serde_json::from_slice(&rb_bytes)
                .map_err(|e| format!("beacon read-back JSON error: {e}"))?;
            let total = rb_json
                .get("total_clients")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if total > 0 {
                match desired {
                    DesiredTargetState::LockedDown => {
                        let locked = rb_json
                            .get("lockdown_count")
                            .and_then(Value::as_u64)
                            .unwrap_or(0)
                            + rb_json
                                .get("panic_duress_count")
                                .and_then(Value::as_u64)
                                .unwrap_or(0);
                        if locked == 0 {
                            return Err(
                                "beacon read-back shows 0 clients in lockdown after trip".into()
                            );
                        }
                    }
                    DesiredTargetState::Active => {
                        let armed = rb_json
                            .get("armed_ok_count")
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        if armed == 0 {
                            return Err(
                                "beacon read-back shows 0 clients armed_ok after reset".into()
                            );
                        }
                    }
                }
            }
            Ok(ActuatorOutcome {
                verified_readback: true,
            })
        }

        DeadManTargetKind::HttpsWebhook {
            endpoint_url,
            verify_url,
        } => {
            let canary = sign_canary_record(
                watchdog_sk,
                &server.server_id,
                canary_state_code(desired),
                epoch,
            )
            .map_err(|e| format!("failed signing webhook canary: {e}"))?;
            let body = serde_json::json!({
                "server_id": server.server_id,
                "state": state_label_upper(desired),
                "canary_record": canary,
                "epoch": epoch,
                "escalate_to_duress": desired == DesiredTargetState::LockedDown && server.escalate_to_duress,
                "watchdog_pk_hex": watchdog_pk_hex,
                "timestamp_utc": Utc::now().to_rfc3339(),
            });
            let mut req = http
                .post(endpoint_url)
                .header("content-type", "application/json")
                .body(serde_json::to_vec(&body).map_err(|e| e.to_string())?);
            if !secret_str.is_empty() {
                req = req.header("authorization", format!("Bearer {secret_str}"));
            }
            let resp = req
                .send()
                .await
                .map_err(|e| format!("https webhook POST error: {e}"))?;
            if !resp.status().is_success() {
                return Err(format!(
                    "https webhook POST HTTP {}",
                    resp.status().as_u16()
                ));
            }
            let mut verified = false;
            if let Some(vurl) = verify_url {
                let mut vreq = http.get(vurl);
                if !secret_str.is_empty() {
                    vreq = vreq.header("authorization", format!("Bearer {secret_str}"));
                }
                let vresp = vreq
                    .send()
                    .await
                    .map_err(|e| format!("https webhook read-back error: {e}"))?;
                if !vresp.status().is_success() {
                    return Err(format!(
                        "https webhook read-back HTTP {}",
                        vresp.status().as_u16()
                    ));
                }
                verified = true;
            }
            Ok(ActuatorOutcome {
                verified_readback: verified,
            })
        }
    }
}
