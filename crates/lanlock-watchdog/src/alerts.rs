//! Authenticated HTTPS pre-trip warning, trip, delivery-failure, and reset alert webhooks (`FR-043`).

use chrono::Utc;
use lanlock_proto::crypto::Secret32;
use serde::Serialize;

use crate::{
    model::{AlertWebhookFormat, AlertWebhookRecord, WatchdogState},
    store::decrypt_watchdog_secret,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertEventKind {
    PreTripWarning,
    DeadmanTripped,
    DeliveryFailure,
    AdminReset,
}

impl AlertEventKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            AlertEventKind::PreTripWarning => "pre_trip_warning",
            AlertEventKind::DeadmanTripped => "deadman_tripped",
            AlertEventKind::DeliveryFailure => "delivery_failure",
            AlertEventKind::AdminReset => "admin_reset",
        }
    }

    fn priority_str(&self) -> &'static str {
        match self {
            AlertEventKind::DeadmanTripped | AlertEventKind::DeliveryFailure => "urgent",
            AlertEventKind::PreTripWarning => "high",
            AlertEventKind::AdminReset => "default",
        }
    }

    fn gotify_priority(&self) -> u8 {
        match self {
            AlertEventKind::DeadmanTripped | AlertEventKind::DeliveryFailure => 9,
            AlertEventKind::PreTripWarning => 7,
            AlertEventKind::AdminReset => 5,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AlertPayload {
    pub event: AlertEventKind,
    pub server_id: String,
    pub state: WatchdogState,
    pub remaining_secs: u64,
    pub message: String,
}

pub fn render_alert_body(format: AlertWebhookFormat, alert: &AlertPayload) -> (String, Vec<u8>) {
    let now = Utc::now().to_rfc3339();
    match format {
        AlertWebhookFormat::GenericJson => {
            let v = serde_json::json!({
                "event": alert.event.as_str(),
                "server_id": alert.server_id,
                "state": alert.state.as_str(),
                "remaining_secs": alert.remaining_secs,
                "message": alert.message,
                "timestamp_utc": now,
            });
            (
                "application/json".to_string(),
                serde_json::to_vec(&v).unwrap_or_default(),
            )
        }
        AlertWebhookFormat::Ntfy => (
            "text/plain".to_string(),
            format!(
                "[{}] server={} state={} remaining={}s — {}",
                alert.event.as_str(),
                alert.server_id,
                alert.state.display_upper(),
                alert.remaining_secs,
                alert.message
            )
            .into_bytes(),
        ),
        AlertWebhookFormat::Gotify => {
            let v = serde_json::json!({
                "title": format!("LAN Lock Watchdog: {}", alert.event.as_str()),
                "message": format!("server={} state={} remaining={}s — {}", alert.server_id, alert.state.display_upper(), alert.remaining_secs, alert.message),
                "priority": alert.event.gotify_priority(),
            });
            (
                "application/json".to_string(),
                serde_json::to_vec(&v).unwrap_or_default(),
            )
        }
        AlertWebhookFormat::SlackDiscord => {
            let text = format!(
                "[LAN Lock Watchdog: {}] server=`{}` state=`{}` remaining=`{}s` — {}",
                alert.event.as_str(),
                alert.server_id,
                alert.state.display_upper(),
                alert.remaining_secs,
                alert.message
            );
            let v = serde_json::json!({
                "text": text,
                "content": text,
            });
            (
                "application/json".to_string(),
                serde_json::to_vec(&v).unwrap_or_default(),
            )
        }
    }
}

/// Dispatch an alert notification across all enabled configured HTTPS alert webhooks.
/// Returns `(delivered_count, errors)`.
pub async fn dispatch_alerts(
    http: &reqwest::Client,
    storage_key: &Secret32,
    webhooks: &[AlertWebhookRecord],
    alert: &AlertPayload,
) -> (usize, Vec<String>) {
    let mut delivered = 0usize;
    let mut errors = Vec::new();

    for wh in webhooks.iter().filter(|w| w.enabled) {
        let (ct, body) = render_alert_body(wh.format, alert);
        let mut req = http
            .post(&wh.endpoint_url)
            .header("content-type", ct)
            .body(body);

        if wh.format == AlertWebhookFormat::Ntfy {
            req = req
                .header(
                    "title",
                    format!("LAN Lock Watchdog: {}", alert.event.as_str()),
                )
                .header("priority", alert.event.priority_str());
        }

        if let (Some(ref enc), Some(ref nonce)) = (&wh.encrypted_secret, &wh.secret_nonce) {
            match decrypt_watchdog_secret(storage_key, &wh.alert_id, enc, nonce) {
                Ok(secret) => {
                    let tok = String::from_utf8_lossy(secret.as_slice())
                        .trim()
                        .to_string();
                    if !tok.is_empty() {
                        req = req.header("authorization", format!("Bearer {tok}"));
                    }
                }
                Err(e) => {
                    errors.push(format!("alert '{}' secret decrypt failed: {e}", wh.name));
                    continue;
                }
            }
        }

        match req.send().await {
            Ok(resp) if resp.status().is_success() => delivered += 1,
            Ok(resp) => errors.push(format!(
                "alert '{}' HTTP {}",
                wh.name,
                resp.status().as_u16()
            )),
            Err(e) => errors.push(format!("alert '{}' transport error: {e}", wh.name)),
        }
    }

    (delivered, errors)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_all_alert_webhook_formats() {
        let payload = AlertPayload {
            event: AlertEventKind::PreTripWarning,
            server_id: "lanlock-1".to_string(),
            state: WatchdogState::Warning,
            remaining_secs: 120,
            message: "75% of silence timeframe elapsed".to_string(),
        };
        for fmt in [
            AlertWebhookFormat::GenericJson,
            AlertWebhookFormat::Ntfy,
            AlertWebhookFormat::Gotify,
            AlertWebhookFormat::SlackDiscord,
        ] {
            let (_ct, bytes) = render_alert_body(fmt, &payload);
            let txt = String::from_utf8(bytes).unwrap();
            assert!(txt.contains("lanlock-1"));
            assert!(txt.contains("120"));
        }
    }
}
