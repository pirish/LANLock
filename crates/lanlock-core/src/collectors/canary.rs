use std::{
    net::{SocketAddr, UdpSocket},
    time::Duration,
};

use ed25519_dalek::VerifyingKey;
use lanlock_proto::{
    canary::{parse_and_verify_canary, CANARY_TRANSPORT_DNS_TXT, CANARY_TRANSPORT_HTTPS},
    messages::SignedCanaryObservation,
};

use crate::collectors::CanaryCollector;

#[derive(Clone)]
pub enum CanaryEndpoint {
    Https {
        url: String,
        verifying_key: VerifyingKey,
    },
    DnsTxt {
        domain: String,
        dns_server: SocketAddr,
        verifying_key: VerifyingKey,
    },
}

/// Live off-site canary fetcher supporting HTTPS GET and minimal RFC 1035 UDP DNS-TXT queries.
/// All responses MUST pass Ed25519 signature verification before inclusion (FR-004, Prohibition #2).
pub struct LiveCanaryCollector {
    pub endpoints: Vec<CanaryEndpoint>,
    pub timeout: Duration,
}

impl LiveCanaryCollector {
    pub fn new(endpoints: Vec<CanaryEndpoint>, timeout: Duration) -> Self {
        Self { endpoints, timeout }
    }

    pub async fn collect_async(&self) -> Vec<SignedCanaryObservation> {
        let mut results = Vec::new();
        let http_client = reqwest::Client::builder()
            .timeout(self.timeout)
            .build()
            .ok();

        for ep in &self.endpoints {
            match ep {
                CanaryEndpoint::Https { url, verifying_key } => {
                    if let Some(ref client) = http_client {
                        if let Ok(resp) = client.get(url).send().await {
                            if resp.status().is_success() {
                                if let Ok(body) = resp.text().await {
                                    if let Ok(obs) = parse_and_verify_canary(
                                        &body,
                                        CANARY_TRANSPORT_HTTPS,
                                        verifying_key,
                                    ) {
                                        results.push(obs);
                                    }
                                }
                            }
                        }
                    }
                }
                CanaryEndpoint::DnsTxt {
                    domain,
                    dns_server,
                    verifying_key,
                } => {
                    if let Ok(txt_records) = query_dns_txt(domain, *dns_server, self.timeout) {
                        for txt in txt_records {
                            if let Ok(obs) = parse_and_verify_canary(
                                &txt,
                                CANARY_TRANSPORT_DNS_TXT,
                                verifying_key,
                            ) {
                                results.push(obs);
                                break;
                            }
                        }
                    }
                }
            }
        }
        results
    }
}

impl CanaryCollector for LiveCanaryCollector {
    fn collect_canaries(&self) -> Vec<SignedCanaryObservation> {
        // Sync fallback for DNS-TXT endpoints; async callers should prefer `collect_async()`.
        let mut results = Vec::new();
        for ep in &self.endpoints {
            if let CanaryEndpoint::DnsTxt {
                domain,
                dns_server,
                verifying_key,
            } = ep
            {
                if let Ok(txt_records) = query_dns_txt(domain, *dns_server, self.timeout) {
                    for txt in txt_records {
                        if let Ok(obs) =
                            parse_and_verify_canary(&txt, CANARY_TRANSPORT_DNS_TXT, verifying_key)
                        {
                            results.push(obs);
                            break;
                        }
                    }
                }
            }
        }
        results
    }
}

/// Minimal RFC 1035 UDP DNS-TXT query encoder & response parser (no heavy DNS crate needed).
pub fn query_dns_txt(
    domain: &str,
    dns_server: SocketAddr,
    timeout: Duration,
) -> Result<Vec<String>, std::io::Error> {
    let tx_id: u16 = 0x4C4C;
    let mut query = Vec::with_capacity(64);
    query.extend_from_slice(&tx_id.to_be_bytes());
    query.extend_from_slice(&0x0100u16.to_be_bytes()); // Standard query, RD=1
    query.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    query.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    query.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    query.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0

    for label in domain.trim_end_matches('.').split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid DNS label",
            ));
        }
        query.push(bytes.len() as u8);
        query.extend_from_slice(bytes);
    }
    query.push(0); // root label
    query.extend_from_slice(&16u16.to_be_bytes()); // QTYPE = TXT (16)
    query.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN (1)

    let bind_addr = if dns_server.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind_addr)?;
    sock.set_read_timeout(Some(timeout))?;
    sock.set_write_timeout(Some(timeout))?;
    sock.send_to(&query, dns_server)?;

    let mut resp = [0u8; 1024];
    let n = sock.recv(&mut resp)?;
    parse_dns_txt_response(&resp[..n], tx_id)
}

pub fn parse_dns_txt_response(
    buf: &[u8],
    expected_tx_id: u16,
) -> Result<Vec<String>, std::io::Error> {
    if buf.len() < 12 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "truncated DNS header",
        ));
    }
    let rx_id = u16::from_be_bytes([buf[0], buf[1]]);
    if rx_id != expected_tx_id {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "mismatched DNS tx id",
        ));
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;

    let mut offset = 12usize;
    for _ in 0..qdcount {
        offset = skip_dns_name(buf, offset)?;
        if offset + 4 > buf.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "truncated DNS question",
            ));
        }
        offset += 4;
    }

    let mut texts = Vec::new();
    for _ in 0..ancount {
        offset = skip_dns_name(buf, offset)?;
        if offset + 10 > buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
        let rdlen = u16::from_be_bytes([buf[offset + 8], buf[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlen > buf.len() {
            break;
        }
        if rtype == 16 {
            let mut rpos = offset;
            let end = offset + rdlen;
            let mut combined = String::new();
            while rpos < end {
                let slen = buf[rpos] as usize;
                rpos += 1;
                if rpos + slen > end {
                    break;
                }
                if let Ok(s) = std::str::from_utf8(&buf[rpos..rpos + slen]) {
                    combined.push_str(s);
                }
                rpos += slen;
            }
            if !combined.is_empty() {
                texts.push(combined);
            }
        }
        offset += rdlen;
    }
    Ok(texts)
}

fn skip_dns_name(buf: &[u8], mut offset: usize) -> Result<usize, std::io::Error> {
    let mut jumps = 0;
    while offset < buf.len() {
        let len = buf[offset];
        if len == 0 {
            return Ok(offset + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if offset + 2 > buf.len() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "truncated DNS pointer",
                ));
            }
            return Ok(offset + 2);
        }
        offset += 1 + (len as usize);
        jumps += 1;
        if jumps > 64 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "DNS name loop",
            ));
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "unterminated DNS name",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lanlock_proto::{
        canary::{sign_canary_record, CANARY_STATE_OK},
        crypto::generate_ed25519_keypair,
    };

    #[test]
    fn dns_txt_udp_roundtrip_and_signature_verification() {
        let sk = generate_ed25519_keypair();
        let pk = sk.verifying_key();
        let signed_txt = sign_canary_record(&sk, "c1", CANARY_STATE_OK, 9).unwrap();

        // Spawn a tiny loopback UDP DNS responder returning the signed TXT record
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_addr = server.local_addr().unwrap();
        let txt_clone = signed_txt.clone();
        std::thread::spawn(move || {
            let mut req = [0u8; 512];
            if let Ok((n, peer)) = server.recv_from(&mut req) {
                let mut resp = Vec::new();
                resp.extend_from_slice(&req[0..2]); // tx id
                resp.extend_from_slice(&0x8180u16.to_be_bytes()); // standard response
                resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
                resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(&req[12..n]); // echo question
                                                     // Answer: pointer to offset 12 (0xC00C), TXT (16), IN (1), TTL 60
                resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x10, 0x00, 0x01, 0, 0, 0, 60]);
                let txt_bytes = txt_clone.as_bytes();
                let rdlen = (txt_bytes.len() + 1) as u16;
                resp.extend_from_slice(&rdlen.to_be_bytes());
                resp.push(txt_bytes.len() as u8);
                resp.extend_from_slice(txt_bytes);
                let _ = server.send_to(&resp, peer);
            }
        });

        let collector = LiveCanaryCollector::new(
            vec![CanaryEndpoint::DnsTxt {
                domain: "_lanlock.example.test".to_string(),
                dns_server: server_addr,
                verifying_key: pk,
            }],
            Duration::from_secs(2),
        );
        let obs = collector.collect_canaries();
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].canary_id, "c1");
        assert_eq!(obs[0].state, CANARY_STATE_OK);
        assert_eq!(obs[0].epoch, 9);
    }
}
