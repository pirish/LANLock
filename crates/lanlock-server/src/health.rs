use std::time::{Duration, Instant};

use chrono::Utc;
use lanlock_core::model::RegisteredBeaconRelay;
use serde::{Deserialize, Serialize};

/// Live connectivity & latency diagnostic snapshot for a configured off-site beacon (`FR-026(d)`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconHealthStatus {
    pub beacon_id: String,
    pub exchange_url: String,
    pub reachable: bool,
    pub latency_ms: Option<u64>,
    pub status_detail: String,
    pub checked_at_utc: String,
}

/// Probe a single off-site beacon exchange endpoint with a bounded timeout.
/// Sending an empty POST to `/v1/beacon/exchange` yields an immediate HTTP 400/415/200 response from
/// a live `lanlock-beacon` without mutating state or consuming challenges.
pub async fn probe_beacon_health(
    http: &reqwest::Client,
    relay: &RegisteredBeaconRelay,
    timeout: Duration,
) -> BeaconHealthStatus {
    let start = Instant::now();
    let checked_at_utc = Utc::now().to_rfc3339();

    let res = http
        .post(&relay.exchange_url)
        .timeout(timeout)
        .header("content-type", "application/octet-stream")
        .body(Vec::<u8>::new())
        .send()
        .await;

    match res {
        Ok(resp) => {
            let latency_ms = start.elapsed().as_millis() as u64;
            let code = resp.status().as_u16();
            // Any 2xx or 4xx (e.g. 400 MalformedFrame on empty probe) proves TCP+TLS+HTTP reachability.
            let reachable = code < 500;
            BeaconHealthStatus {
                beacon_id: relay.beacon_id.clone(),
                exchange_url: relay.exchange_url.clone(),
                reachable,
                latency_ms: Some(latency_ms),
                status_detail: if reachable {
                    format!("reachable (HTTP {code})")
                } else {
                    format!("server error (HTTP {code})")
                },
                checked_at_utc,
            }
        }
        Err(e) => BeaconHealthStatus {
            beacon_id: relay.beacon_id.clone(),
            exchange_url: relay.exchange_url.clone(),
            reachable: false,
            latency_ms: None,
            status_detail: if e.is_timeout() {
                "timeout".to_string()
            } else {
                format!("unreachable: {e}")
            },
            checked_at_utc,
        },
    }
}

/// Probe all configured off-site beacons concurrently.
pub async fn probe_all_beacons(
    http: &reqwest::Client,
    relays: &[RegisteredBeaconRelay],
    timeout: Duration,
) -> Vec<BeaconHealthStatus> {
    let mut handles = Vec::with_capacity(relays.len());
    for r in relays {
        let client = http.clone();
        let relay = r.clone();
        handles.push(tokio::spawn(async move {
            probe_beacon_health(&client, &relay, timeout).await
        }));
    }
    let mut out = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(st) = h.await {
            out.push(st);
        }
    }
    out
}

/// Spawn a non-blocking background loop that probes registered off-site beacons on startup and
/// periodically thereafter, populating `ServerMetrics::beacon_health_cache` so `/metrics` scrapes
/// never perform outbound network I/O (`FR-054`, `FR-059`).
pub fn spawn_beacon_health_probe_loop(
    state: std::sync::Arc<crate::ServerRuntimeState>,
    interval: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let probe_timeout = Duration::from_secs(5);
        let period = interval.max(Duration::from_secs(5));
        loop {
            if let Ok(relays) = state.store.list_beacon_relays() {
                if !relays.is_empty() {
                    let results =
                        probe_all_beacons(&state.http_client, &relays, probe_timeout).await;
                    state.metrics.update_beacon_health(results);
                } else {
                    state.metrics.update_beacon_health(Vec::new());
                }
            }
            tokio::time::sleep(period).await;
        }
    })
}
