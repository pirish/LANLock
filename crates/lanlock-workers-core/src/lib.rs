//! Pure-Rust (`unsafe_code = "forbid"`), `wasm32-unknown-unknown` compatible engines for
//! Cloudflare Workers Off-Site Beacon and Verification Watchdog (`FR-062`–`FR-070`).

pub mod beacon;
pub mod state;
pub mod watchdog;

use state::{BeaconDispatchInput, HttpResponseOutput, WatchdogDispatchInput, WorkerDispatchOutput};

/// JSON entrypoint invoked by `lanlock-workers-wasm::beacon_dispatch`.
pub fn beacon_dispatch_json(input_json: &str) -> String {
    let out = match serde_json::from_str::<BeaconDispatchInput>(input_json) {
        Ok(inp) => beacon::dispatch_beacon(inp),
        Err(e) => WorkerDispatchOutput {
            http_response: Some(HttpResponseOutput::json(
                400,
                &serde_json::json!({"error": "invalid_dispatch_input", "detail": e.to_string()}),
            )),
            ..Default::default()
        },
    };
    serde_json::to_string(&out).unwrap_or_else(|_| "{}".to_string())
}

/// JSON entrypoint invoked by `lanlock-workers-wasm::watchdog_dispatch`.
pub fn watchdog_dispatch_json(input_json: &str) -> String {
    let out = match serde_json::from_str::<WatchdogDispatchInput>(input_json) {
        Ok(inp) => watchdog::dispatch_watchdog(inp),
        Err(e) => WorkerDispatchOutput {
            http_response: Some(HttpResponseOutput::json(
                400,
                &serde_json::json!({"error": "invalid_dispatch_input", "detail": e.to_string()}),
            )),
            ..Default::default()
        },
    };
    serde_json::to_string(&out).unwrap_or_else(|_| "{}".to_string())
}
