//! Pure-Rust (`#![forbid(unsafe_code)]`) RFC 2136 Dynamic DNS UPDATE + RFC 2845/4635
//! HMAC-SHA256 TSIG authentication + standard DNS TXT QUERY read-back verifier (`FR-039`, `FR-040`).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use thiserror::Error;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

const TYPE_SOA: u16 = 6;
const TYPE_TXT: u16 = 16;
const TYPE_TSIG: u16 = 250;
const CLASS_IN: u16 = 1;
const CLASS_ANY: u16 = 255;
const OPCODE_QUERY: u16 = 0;
const OPCODE_UPDATE: u16 = 5;
const TSIG_ALG_HMAC_SHA256: &str = "hmac-sha256.";
const TSIG_FUDGE_SECS: u16 = 300;

#[derive(Debug, Error)]
pub enum Rfc2136Error {
    #[error("invalid DNS name: {0}")]
    InvalidName(String),
    #[error("invalid TSIG base64 secret")]
    InvalidTsigSecret,
    #[error("network I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("DNS server returned non-zero RCODE {0}")]
    DnsRcode(u8),
    #[error("malformed DNS response: {0}")]
    MalformedResponse(String),
    #[error("DNS TXT read-back verification failed (expected record not found)")]
    ReadbackMismatch,
}

/// Encode a DNS domain name in canonical lowercase wire format (RFC 1035 / RFC 2845).
pub fn encode_dns_name(name: &str) -> Result<Vec<u8>, Rfc2136Error> {
    let trimmed = name.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return Ok(vec![0u8]);
    }
    let mut out = Vec::with_capacity(trimmed.len() + 2);
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(Rfc2136Error::InvalidName(name.to_string()));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.to_ascii_lowercase().as_bytes());
    }
    out.push(0);
    Ok(out)
}

fn encode_txt_rdata(txt: &str) -> Vec<u8> {
    let bytes = txt.as_bytes();
    let mut rdata = Vec::with_capacity(bytes.len() + (bytes.len() / 255) + 2);
    if bytes.is_empty() {
        rdata.push(0);
        return rdata;
    }
    for chunk in bytes.chunks(255) {
        rdata.push(chunk.len() as u8);
        rdata.extend_from_slice(chunk);
    }
    rdata
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Build an RFC 2136 DNS UPDATE message (DELETE old TXT RRset + ADD new TXT RR) signed with
/// an RFC 2845 / RFC 4635 HMAC-SHA256 TSIG RR.
pub fn build_signed_rfc2136_update(
    zone: &str,
    record_name: &str,
    txt_value: &str,
    ttl: u32,
    tsig_key_name: &str,
    tsig_secret_b64: &str,
) -> Result<(u16, Vec<u8>), Rfc2136Error> {
    let tsig_secret = Zeroizing::new(
        B64.decode(tsig_secret_b64.trim())
            .map_err(|_| Rfc2136Error::InvalidTsigSecret)?,
    );
    if tsig_secret.is_empty() {
        return Err(Rfc2136Error::InvalidTsigSecret);
    }

    let mut id_bytes = [0u8; 2];
    OsRng.fill_bytes(&mut id_bytes);
    let msg_id = u16::from_be_bytes(id_bytes);

    let zone_wire = encode_dns_name(zone)?;
    let rec_wire = encode_dns_name(record_name)?;
    let key_wire = encode_dns_name(tsig_key_name)?;
    let alg_wire = encode_dns_name(TSIG_ALG_HMAC_SHA256)?;
    let txt_rdata = encode_txt_rdata(txt_value);

    // Header (12 bytes): OPCODE=5 (UPDATE), ZOCOUNT=1, PRCOUNT=0, UPCOUNT=2, ARCOUNT=0 (before TSIG)
    let mut msg = Vec::with_capacity(256);
    msg.extend_from_slice(&msg_id.to_be_bytes());
    msg.extend_from_slice(&(OPCODE_UPDATE << 11).to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes()); // ZOCOUNT
    msg.extend_from_slice(&0u16.to_be_bytes()); // PRCOUNT
    msg.extend_from_slice(&2u16.to_be_bytes()); // UPCOUNT (DELETE + ADD)
    msg.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT (0 while signing per RFC 2845 §3.4.1)

    // Zone section: zone SOA IN
    msg.extend_from_slice(&zone_wire);
    msg.extend_from_slice(&TYPE_SOA.to_be_bytes());
    msg.extend_from_slice(&CLASS_IN.to_be_bytes());

    // Update 1: Delete RRset (record_name TXT ANY TTL=0 RDLEN=0)
    msg.extend_from_slice(&rec_wire);
    msg.extend_from_slice(&TYPE_TXT.to_be_bytes());
    msg.extend_from_slice(&CLASS_ANY.to_be_bytes());
    msg.extend_from_slice(&0u32.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());

    // Update 2: Add TXT RR (record_name TXT IN TTL RDATA)
    msg.extend_from_slice(&rec_wire);
    msg.extend_from_slice(&TYPE_TXT.to_be_bytes());
    msg.extend_from_slice(&CLASS_IN.to_be_bytes());
    msg.extend_from_slice(&ttl.to_be_bytes());
    msg.extend_from_slice(&(txt_rdata.len() as u16).to_be_bytes());
    msg.extend_from_slice(&txt_rdata);

    // RFC 2845 §3.4.2 TSIG signing digest: DNS message (ARCOUNT=0) || TSIG variables
    let time_signed = now_unix_secs();
    let time_48 = [
        ((time_signed >> 40) & 0xFF) as u8,
        ((time_signed >> 32) & 0xFF) as u8,
        ((time_signed >> 24) & 0xFF) as u8,
        ((time_signed >> 16) & 0xFF) as u8,
        ((time_signed >> 8) & 0xFF) as u8,
        (time_signed & 0xFF) as u8,
    ];

    let mut mac =
        HmacSha256::new_from_slice(&tsig_secret).map_err(|_| Rfc2136Error::InvalidTsigSecret)?;
    mac.update(&msg);
    mac.update(&key_wire);
    mac.update(&CLASS_ANY.to_be_bytes());
    mac.update(&0u32.to_be_bytes()); // TTL = 0
    mac.update(&alg_wire);
    mac.update(&time_48);
    mac.update(&TSIG_FUDGE_SECS.to_be_bytes());
    mac.update(&0u16.to_be_bytes()); // Error = 0
    mac.update(&0u16.to_be_bytes()); // Other Len = 0
    let mac_bytes = mac.finalize().into_bytes();

    // Assemble TSIG RDATA
    let mut tsig_rdata = Vec::with_capacity(alg_wire.len() + 6 + 2 + 2 + mac_bytes.len() + 6);
    tsig_rdata.extend_from_slice(&alg_wire);
    tsig_rdata.extend_from_slice(&time_48);
    tsig_rdata.extend_from_slice(&TSIG_FUDGE_SECS.to_be_bytes());
    tsig_rdata.extend_from_slice(&(mac_bytes.len() as u16).to_be_bytes());
    tsig_rdata.extend_from_slice(&mac_bytes);
    tsig_rdata.extend_from_slice(&msg_id.to_be_bytes()); // Original ID
    tsig_rdata.extend_from_slice(&0u16.to_be_bytes()); // Error
    tsig_rdata.extend_from_slice(&0u16.to_be_bytes()); // Other Len

    // Increment ARCOUNT to 1 and append TSIG RR
    msg[10..12].copy_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&key_wire);
    msg.extend_from_slice(&TYPE_TSIG.to_be_bytes());
    msg.extend_from_slice(&CLASS_ANY.to_be_bytes());
    msg.extend_from_slice(&0u32.to_be_bytes());
    msg.extend_from_slice(&(tsig_rdata.len() as u16).to_be_bytes());
    msg.extend_from_slice(&tsig_rdata);

    Ok((msg_id, msg))
}

/// Build a standard DNS TXT QUERY packet for read-back verification.
pub fn build_txt_query(record_name: &str) -> Result<(u16, Vec<u8>), Rfc2136Error> {
    let mut id_bytes = [0u8; 2];
    OsRng.fill_bytes(&mut id_bytes);
    let msg_id = u16::from_be_bytes(id_bytes);
    let rec_wire = encode_dns_name(record_name)?;

    let mut msg = Vec::with_capacity(12 + rec_wire.len() + 4);
    msg.extend_from_slice(&msg_id.to_be_bytes());
    msg.extend_from_slice(&((OPCODE_QUERY << 11) | 0x0100).to_be_bytes()); // RD=1
    msg.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&0u16.to_be_bytes());
    msg.extend_from_slice(&rec_wire);
    msg.extend_from_slice(&TYPE_TXT.to_be_bytes());
    msg.extend_from_slice(&CLASS_IN.to_be_bytes());
    Ok((msg_id, msg))
}

async fn exchange_dns_packet(
    server_addr: &str,
    packet: &[u8],
    use_tcp: bool,
    timeout: Duration,
) -> Result<Vec<u8>, Rfc2136Error> {
    if use_tcp {
        let mut stream = tokio::time::timeout(timeout, TcpStream::connect(server_addr))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "DNS TCP connect"))??;
        let len_prefix = (packet.len() as u16).to_be_bytes();
        tokio::time::timeout(timeout, async {
            stream.write_all(&len_prefix).await?;
            stream.write_all(packet).await?;
            let mut resp_len_buf = [0u8; 2];
            stream.read_exact(&mut resp_len_buf).await?;
            let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
            let mut resp = vec![0u8; resp_len];
            stream.read_exact(&mut resp).await?;
            Ok::<Vec<u8>, std::io::Error>(resp)
        })
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "DNS TCP exchange"))?
        .map_err(Rfc2136Error::from)
    } else {
        let bind_addr = if server_addr.starts_with('[') {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let sock = UdpSocket::bind(bind_addr).await?;
        sock.connect(server_addr).await?;
        tokio::time::timeout(timeout, async {
            sock.send(packet).await?;
            let mut buf = vec![0u8; 4096];
            let n = sock.recv(&mut buf).await?;
            buf.truncate(n);
            Ok::<Vec<u8>, std::io::Error>(buf)
        })
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "DNS UDP exchange"))?
        .map_err(Rfc2136Error::from)
    }
}

fn skip_dns_name(buf: &[u8], mut offset: usize) -> Result<usize, Rfc2136Error> {
    let mut jumps = 0;
    loop {
        if offset >= buf.len() {
            return Err(Rfc2136Error::MalformedResponse(
                "truncated DNS name".to_string(),
            ));
        }
        let len = buf[offset];
        if len == 0 {
            return Ok(offset + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if offset + 1 >= buf.len() {
                return Err(Rfc2136Error::MalformedResponse(
                    "truncated DNS compression pointer".to_string(),
                ));
            }
            return Ok(offset + 2);
        }
        offset += 1 + (len as usize);
        jumps += 1;
        if jumps > 128 {
            return Err(Rfc2136Error::MalformedResponse("DNS name loop".to_string()));
        }
    }
}

/// Parse all TXT answer strings out of a standard DNS QUERY response.
pub fn parse_txt_answers(resp: &[u8], expected_id: u16) -> Result<Vec<String>, Rfc2136Error> {
    if resp.len() < 12 {
        return Err(Rfc2136Error::MalformedResponse(
            "response shorter than 12-byte header".to_string(),
        ));
    }
    let id = u16::from_be_bytes([resp[0], resp[1]]);
    if id != expected_id {
        return Err(Rfc2136Error::MalformedResponse(
            "DNS transaction ID mismatch".to_string(),
        ));
    }
    let rcode = resp[3] & 0x0F;
    if rcode != 0 {
        return Err(Rfc2136Error::DnsRcode(rcode));
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;

    let mut off = 12usize;
    for _ in 0..qdcount {
        off = skip_dns_name(resp, off)?;
        if off + 4 > resp.len() {
            return Err(Rfc2136Error::MalformedResponse(
                "truncated question".to_string(),
            ));
        }
        off += 4;
    }

    let mut answers = Vec::new();
    for _ in 0..ancount {
        off = skip_dns_name(resp, off)?;
        if off + 10 > resp.len() {
            return Err(Rfc2136Error::MalformedResponse(
                "truncated answer header".to_string(),
            ));
        }
        let rtype = u16::from_be_bytes([resp[off], resp[off + 1]]);
        let rdlen = u16::from_be_bytes([resp[off + 8], resp[off + 9]]) as usize;
        off += 10;
        if off + rdlen > resp.len() {
            return Err(Rfc2136Error::MalformedResponse(
                "truncated answer rdata".to_string(),
            ));
        }
        if rtype == TYPE_TXT {
            let mut r = off;
            let end = off + rdlen;
            let mut s = String::new();
            while r < end {
                let slen = resp[r] as usize;
                r += 1;
                if r + slen > end {
                    break;
                }
                s.push_str(&String::from_utf8_lossy(&resp[r..r + slen]));
                r += slen;
            }
            answers.push(s);
        }
        off += rdlen;
    }
    Ok(answers)
}

/// Send an RFC 2136 TSIG-signed TXT UPDATE and verify via TXT QUERY read-back (`FR-039`, `FR-040`).
#[allow(clippy::too_many_arguments)]
pub async fn send_rfc2136_update_and_verify(
    server_addr: &str,
    zone: &str,
    record_name: &str,
    txt_value: &str,
    ttl: u32,
    tsig_key_name: &str,
    tsig_secret_b64: &str,
    use_tcp: bool,
) -> Result<(), Rfc2136Error> {
    let (upd_id, upd_pkt) = build_signed_rfc2136_update(
        zone,
        record_name,
        txt_value,
        ttl,
        tsig_key_name,
        tsig_secret_b64,
    )?;
    let resp = exchange_dns_packet(server_addr, &upd_pkt, use_tcp, Duration::from_secs(5)).await?;
    if resp.len() < 12 {
        return Err(Rfc2136Error::MalformedResponse(
            "short UPDATE response".to_string(),
        ));
    }
    let resp_id = u16::from_be_bytes([resp[0], resp[1]]);
    if resp_id != upd_id {
        return Err(Rfc2136Error::MalformedResponse(
            "UPDATE response ID mismatch".to_string(),
        ));
    }
    let rcode = resp[3] & 0x0F;
    if rcode != 0 {
        return Err(Rfc2136Error::DnsRcode(rcode));
    }

    // Read-back verification via standard TXT QUERY
    let (q_id, q_pkt) = build_txt_query(record_name)?;
    let q_resp = exchange_dns_packet(server_addr, &q_pkt, use_tcp, Duration::from_secs(5)).await?;
    let txts = parse_txt_answers(&q_resp, q_id)?;
    if txts.iter().any(|t| t == txt_value) {
        Ok(())
    } else {
        Err(Rfc2136Error::ReadbackMismatch)
    }
}

/// Verify an incoming RFC 2136 UPDATE packet's TSIG HMAC-SHA256 MAC (used in tests & mock servers).
pub fn verify_rfc2136_tsig_and_extract_txt(
    packet: &[u8],
    tsig_secret_b64: &str,
) -> Result<String, Rfc2136Error> {
    if packet.len() < 12 {
        return Err(Rfc2136Error::MalformedResponse("short packet".to_string()));
    }
    let opcode = (u16::from_be_bytes([packet[2], packet[3]]) >> 11) & 0x0F;
    if opcode != OPCODE_UPDATE {
        return Err(Rfc2136Error::MalformedResponse("not UPDATE".to_string()));
    }
    let zocount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let prcount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let upcount = u16::from_be_bytes([packet[8], packet[9]]) as usize;
    let arcount = u16::from_be_bytes([packet[10], packet[11]]) as usize;
    if arcount < 1 {
        return Err(Rfc2136Error::MalformedResponse("missing TSIG".to_string()));
    }

    let mut off = 12usize;
    for _ in 0..zocount {
        off = skip_dns_name(packet, off)?;
        off += 4;
    }
    for _ in 0..prcount {
        off = skip_dns_name(packet, off)?;
        let rdlen = u16::from_be_bytes([packet[off + 8], packet[off + 9]]) as usize;
        off += 10 + rdlen;
    }
    let mut added_txt = None;
    for _ in 0..upcount {
        off = skip_dns_name(packet, off)?;
        let rtype = u16::from_be_bytes([packet[off], packet[off + 1]]);
        let rclass = u16::from_be_bytes([packet[off + 2], packet[off + 3]]);
        let rdlen = u16::from_be_bytes([packet[off + 8], packet[off + 9]]) as usize;
        let rdata_start = off + 10;
        if rtype == TYPE_TXT && rclass == CLASS_IN && rdlen > 0 {
            let mut r = rdata_start;
            let end = rdata_start + rdlen;
            let mut s = String::new();
            while r < end {
                let slen = packet[r] as usize;
                r += 1;
                if r + slen > end {
                    break;
                }
                s.push_str(&String::from_utf8_lossy(&packet[r..r + slen]));
                r += slen;
            }
            added_txt = Some(s);
        }
        off = rdata_start + rdlen;
    }

    let tsig_start = off;
    let key_end = skip_dns_name(packet, tsig_start)?;
    let key_wire = &packet[tsig_start..key_end];
    let rtype = u16::from_be_bytes([packet[key_end], packet[key_end + 1]]);
    if rtype != TYPE_TSIG {
        return Err(Rfc2136Error::MalformedResponse(
            "expected TSIG RR".to_string(),
        ));
    }
    let tsig_rdata_start = key_end + 10;
    let alg_end = skip_dns_name(packet, tsig_rdata_start)?;
    let alg_wire = &packet[tsig_rdata_start..alg_end];
    let time_48 = &packet[alg_end..alg_end + 6];
    let fudge = &packet[alg_end + 6..alg_end + 8];
    let mac_len = u16::from_be_bytes([packet[alg_end + 8], packet[alg_end + 9]]) as usize;
    let mac_received = &packet[alg_end + 10..alg_end + 10 + mac_len];

    // Recompute RFC 2845 HMAC-SHA256 over message with ARCOUNT decremented by 1
    let mut unsigned_msg = packet[..tsig_start].to_vec();
    unsigned_msg[10..12].copy_from_slice(&((arcount - 1) as u16).to_be_bytes());
    let secret = B64
        .decode(tsig_secret_b64.trim())
        .map_err(|_| Rfc2136Error::InvalidTsigSecret)?;
    let mut mac =
        HmacSha256::new_from_slice(&secret).map_err(|_| Rfc2136Error::InvalidTsigSecret)?;
    mac.update(&unsigned_msg);
    mac.update(key_wire);
    mac.update(&CLASS_ANY.to_be_bytes());
    mac.update(&0u32.to_be_bytes());
    mac.update(alg_wire);
    mac.update(time_48);
    mac.update(fudge);
    mac.update(&0u16.to_be_bytes());
    mac.update(&0u16.to_be_bytes());
    mac.verify_slice(mac_received)
        .map_err(|_| Rfc2136Error::DnsRcode(9))?; // NOTAUTH

    added_txt.ok_or_else(|| Rfc2136Error::MalformedResponse("no TXT record added".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn rfc2136_tsig_update_and_txt_readback_roundtrip() {
        let tsig_b64 = B64.encode(b"super-secret-tsig-key-32-bytes!!");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stored_txt: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let stored_clone = stored_txt.clone();
        let tsig_clone = tsig_b64.clone();

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let st = stored_clone.clone();
                let ts = tsig_clone.clone();
                tokio::spawn(async move {
                    let mut len_buf = [0u8; 2];
                    if sock.read_exact(&mut len_buf).await.is_err() {
                        return;
                    }
                    let len = u16::from_be_bytes(len_buf) as usize;
                    let mut req = vec![0u8; len];
                    if sock.read_exact(&mut req).await.is_err() {
                        return;
                    }
                    let opcode = (u16::from_be_bytes([req[2], req[3]]) >> 11) & 0x0F;
                    if opcode == OPCODE_UPDATE {
                        let rcode: u8 = match verify_rfc2136_tsig_and_extract_txt(&req, &ts) {
                            Ok(txt) => {
                                *st.lock().unwrap() = Some(txt);
                                0
                            }
                            Err(_) => 9, // NOTAUTH
                        };
                        let mut resp = vec![0u8; 12];
                        resp[0..2].copy_from_slice(&req[0..2]);
                        resp[2] = 0x80 | ((OPCODE_UPDATE as u8) << 3);
                        resp[3] = rcode;
                        let _ = sock.write_all(&(resp.len() as u16).to_be_bytes()).await;
                        let _ = sock.write_all(&resp).await;
                    } else {
                        // Standard TXT QUERY response
                        let txt = st.lock().unwrap().clone().unwrap_or_default();
                        let q_end = skip_dns_name(&req, 12).unwrap() + 4;
                        let mut resp = Vec::new();
                        resp.extend_from_slice(&req[0..2]);
                        resp.extend_from_slice(&0x8180u16.to_be_bytes());
                        resp.extend_from_slice(&1u16.to_be_bytes());
                        resp.extend_from_slice(&1u16.to_be_bytes());
                        resp.extend_from_slice(&0u16.to_be_bytes());
                        resp.extend_from_slice(&0u16.to_be_bytes());
                        resp.extend_from_slice(&req[12..q_end]);
                        // Answer using compression pointer to offset 12
                        resp.extend_from_slice(&0xC00Cu16.to_be_bytes());
                        resp.extend_from_slice(&TYPE_TXT.to_be_bytes());
                        resp.extend_from_slice(&CLASS_IN.to_be_bytes());
                        resp.extend_from_slice(&60u32.to_be_bytes());
                        let rdata = encode_txt_rdata(&txt);
                        resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                        resp.extend_from_slice(&rdata);
                        let _ = sock.write_all(&(resp.len() as u16).to_be_bytes()).await;
                        let _ = sock.write_all(&resp).await;
                    }
                });
            }
        });

        let val = "v=1;id=home;state=lockdown;epoch=2;sig=abc123";
        send_rfc2136_update_and_verify(
            &addr.to_string(),
            "example.net.",
            "_lanlock.example.net.",
            val,
            60,
            "lanlock-tsig.example.net.",
            &tsig_b64,
            true,
        )
        .await
        .expect("RFC 2136 TSIG update + read-back succeeds");
        assert_eq!(stored_txt.lock().unwrap().as_deref(), Some(val));

        // Wrong TSIG secret must be rejected with RCODE 9 (NOTAUTH)
        let bad_b64 = B64.encode(b"wrong-key-xxxxxxxxxxxxxxxxxxxxxx");
        let err = send_rfc2136_update_and_verify(
            &addr.to_string(),
            "example.net.",
            "_lanlock.example.net.",
            "v=1;id=home;state=ok;epoch=3;sig=bad",
            60,
            "lanlock-tsig.example.net.",
            &bad_b64,
            true,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, Rfc2136Error::DnsRcode(9)));
    }
}
