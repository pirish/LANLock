use lanlock_proto::messages::{RelayRequest, RelayResponse};

use crate::ServerRuntimeState;

pub const RELAY_STATUS_OK: u16 = 0;
pub const RELAY_STATUS_UNKNOWN_BEACON: u16 = 401;
pub const RELAY_STATUS_UNREACHABLE: u16 = 502;
pub const RELAY_STATUS_TIMEOUT: u16 = 504;

const MIN_RELAY_FRAME_LEN: usize = 8;
const MAX_RELAY_FRAME_LEN: usize = 14_336;

/// Forward an opaque, client-to-beacon end-to-end encrypted binary frame to a pre-registered
/// off-site beacon URL. Never inspects or decrypts the inner beacon payload.
pub async fn handle_relay_request(state: &ServerRuntimeState, req: RelayRequest) -> RelayResponse {
    if req.opaque_beacon_frame.len() < MIN_RELAY_FRAME_LEN
        || req.opaque_beacon_frame.len() > MAX_RELAY_FRAME_LEN
    {
        return RelayResponse {
            beacon_id: req.beacon_id,
            status: RELAY_STATUS_UNREACHABLE,
            opaque_beacon_reply: None,
        };
    }

    let relay_cfg = match state.store.get_beacon_relay(&req.beacon_id) {
        Ok(Some(cfg)) => cfg,
        _ => {
            return RelayResponse {
                beacon_id: req.beacon_id,
                status: RELAY_STATUS_UNKNOWN_BEACON,
                opaque_beacon_reply: None,
            };
        }
    };

    let response = state
        .http_client
        .post(&relay_cfg.exchange_url)
        .header("content-type", "application/octet-stream")
        .body(req.opaque_beacon_frame)
        .send()
        .await;

    match response {
        Ok(resp) if resp.status().is_success() => match resp.bytes().await {
            Ok(bytes)
                if bytes.len() >= MIN_RELAY_FRAME_LEN && bytes.len() <= MAX_RELAY_FRAME_LEN =>
            {
                RelayResponse {
                    beacon_id: req.beacon_id,
                    status: RELAY_STATUS_OK,
                    opaque_beacon_reply: Some(bytes.to_vec()),
                }
            }
            _ => RelayResponse {
                beacon_id: req.beacon_id,
                status: RELAY_STATUS_UNREACHABLE,
                opaque_beacon_reply: None,
            },
        },
        Ok(_) => RelayResponse {
            beacon_id: req.beacon_id,
            status: RELAY_STATUS_UNREACHABLE,
            opaque_beacon_reply: None,
        },
        Err(err) if err.is_timeout() => RelayResponse {
            beacon_id: req.beacon_id,
            status: RELAY_STATUS_TIMEOUT,
            opaque_beacon_reply: None,
        },
        Err(_) => RelayResponse {
            beacon_id: req.beacon_id,
            status: RELAY_STATUS_UNREACHABLE,
            opaque_beacon_reply: None,
        },
    }
}
