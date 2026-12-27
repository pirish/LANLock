use std::{net::SocketAddr, time::Duration};

use lanlock_proto::{
    error::ProtoError,
    frame::{Frame, FrameHeader, MsgType, HEADER_LEN},
    handshake::SessionCipher,
    messages::{RelayRequest, RelayResponse},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

pub struct ServerTcpConnection {
    stream: TcpStream,
    io_timeout: Duration,
}

impl ServerTcpConnection {
    pub async fn connect(addr: SocketAddr, io_timeout: Duration) -> Result<Self, String> {
        let stream = timeout(io_timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| "server connect timeout".to_string())?
            .map_err(|e| format!("server connect failed: {e}"))?;
        Ok(Self { stream, io_timeout })
    }

    pub async fn send_raw(&mut self, raw: &[u8]) -> Result<(), String> {
        timeout(self.io_timeout, self.stream.write_all(raw))
            .await
            .map_err(|_| "server write timeout".to_string())?
            .map_err(|e| format!("server write failed: {e}"))
    }

    pub async fn recv_frame(&mut self) -> Result<(Frame, Vec<u8>), ProtoError> {
        let mut hdr_bytes = [0u8; HEADER_LEN];
        timeout(self.io_timeout, self.stream.read_exact(&mut hdr_bytes))
            .await
            .map_err(|_| ProtoError::TruncatedFrame {
                expected: HEADER_LEN,
                actual: 0,
            })?
            .map_err(|_| ProtoError::TruncatedFrame {
                expected: HEADER_LEN,
                actual: 0,
            })?;

        let header = FrameHeader::from_bytes(&hdr_bytes)?;
        let mut payload = vec![0u8; header.payload_len as usize];
        if !payload.is_empty() {
            timeout(self.io_timeout, self.stream.read_exact(&mut payload))
                .await
                .map_err(|_| ProtoError::TruncatedFrame {
                    expected: header.payload_len as usize,
                    actual: 0,
                })?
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

    /// Tunnel an opaque end-to-end encrypted beacon frame through the server's `BEACON_RELAY`.
    pub async fn relay_beacon_frame(
        &mut self,
        cipher: &mut SessionCipher,
        beacon_id: &str,
        opaque_frame: Vec<u8>,
    ) -> Result<Vec<u8>, String> {
        let req = RelayRequest {
            beacon_id: beacon_id.to_string(),
            opaque_beacon_frame: opaque_frame,
        };
        let req_cbor = req.encode().map_err(|e| e.to_string())?;
        let enc = cipher
            .seal_frame(MsgType::RelayRequest, &req_cbor)
            .map_err(|e| e.to_string())?;
        self.send_raw(&enc).await?;

        let (resp_frame, _) = self.recv_frame().await.map_err(|e| e.to_string())?;
        if resp_frame.header.msg_type != MsgType::RelayResponse {
            return Err("unexpected message type in relay response".to_string());
        }
        let pt = cipher.open_frame(&resp_frame).map_err(|e| e.to_string())?;
        let resp = RelayResponse::decode(&pt).map_err(|e| e.to_string())?;
        if resp.status != 0 {
            return Err(format!("beacon relay returned status {}", resp.status));
        }
        resp.opaque_beacon_reply
            .ok_or_else(|| "missing opaque_beacon_reply".to_string())
    }
}

/// Direct HTTPS (or loopback HTTP) client for off-site beacon `/v1/beacon/exchange`.
pub async fn send_beacon_direct(
    http: &reqwest::Client,
    exchange_url: &str,
    raw_frame: Vec<u8>,
    challenge_hint: Option<[u8; 32]>,
    extra_headers: &[(String, String)],
) -> Result<Vec<u8>, String> {
    let mut req = http
        .post(exchange_url)
        .header("content-type", "application/octet-stream");
    if let Some(nonce) = challenge_hint {
        req = req.header("x-lanlock-challenge", hex::encode(nonce));
    }
    for (k, v) in extra_headers {
        req = req.header(k.as_str(), v.as_str());
    }
    let resp = req
        .body(raw_frame)
        .send()
        .await
        .map_err(|e| format!("beacon HTTP request failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("beacon HTTP status {}", resp.status()));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("beacon HTTP read failed: {e}"))?;
    Ok(bytes.to_vec())
}
