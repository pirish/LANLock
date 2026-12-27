use std::net::{IpAddr, SocketAddr};

use axum::http::HeaderMap;
use ipnet::IpNet;

pub trait AsnResolver: Send + Sync {
    fn lookup_asn(&self, ip: IpAddr) -> u32;
}

/// Deterministic prefix-table BGP ASN resolver supporting IPv4 and IPv6 longest-prefix match.
#[derive(Debug, Default, Clone)]
pub struct TableAsnResolver {
    entries: Vec<(IpNet, u32)>,
}

impl TableAsnResolver {
    pub fn new(mut entries: Vec<(IpNet, u32)>) -> Self {
        // Longest prefix match first
        entries.sort_by_key(|a| std::cmp::Reverse(a.0.prefix_len()));
        Self { entries }
    }

    pub fn add_mapping(&mut self, net: IpNet, asn: u32) {
        self.entries.push((net, asn));
        self.entries
            .sort_by_key(|a| std::cmp::Reverse(a.0.prefix_len()));
    }
}

impl AsnResolver for TableAsnResolver {
    fn lookup_asn(&self, ip: IpAddr) -> u32 {
        for (net, asn) in &self.entries {
            if net.contains(&ip) {
                return *asn;
            }
        }
        0
    }
}

/// Extract observed source IP, trusting `X-Forwarded-For` ONLY when the direct TCP peer
/// belongs to `trusted_proxies` (prevents source IP spoofing).
pub fn extract_source_ip(
    peer: SocketAddr,
    headers: &HeaderMap,
    trusted_proxies: &[IpNet],
) -> IpAddr {
    let peer_ip = peer.ip();
    let is_trusted_proxy = trusted_proxies.iter().any(|net| net.contains(&peer_ip));
    if is_trusted_proxy {
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            if let Some(first) = xff.split(',').next() {
                if let Ok(parsed) = first.trim().parse::<IpAddr>() {
                    return parsed;
                }
            }
        }
    }
    peer_ip
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn longest_prefix_asn_lookup_ipv4_and_ipv6() {
        let resolver = TableAsnResolver::new(vec![
            ("198.51.100.0/24".parse().unwrap(), 64512),
            ("198.51.100.128/25".parse().unwrap(), 64513),
            ("2001:db8:1::/48".parse().unwrap(), 64520),
        ]);
        assert_eq!(resolver.lookup_asn("198.51.100.5".parse().unwrap()), 64512);
        assert_eq!(
            resolver.lookup_asn("198.51.100.200".parse().unwrap()),
            64513
        );
        assert_eq!(
            resolver.lookup_asn("2001:db8:1::42".parse().unwrap()),
            64520
        );
        assert_eq!(resolver.lookup_asn("203.0.113.9".parse().unwrap()), 0);
    }

    #[test]
    fn untrusted_peer_cannot_spoof_xff() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", "198.51.100.5".parse().unwrap());
        let peer: SocketAddr = "203.0.113.99:50000".parse().unwrap();
        let trusted: Vec<IpNet> = vec!["127.0.0.1/32".parse().unwrap()];
        assert_eq!(extract_source_ip(peer, &headers, &trusted), peer.ip());

        let proxy_peer: SocketAddr = "127.0.0.1:50000".parse().unwrap();
        assert_eq!(
            extract_source_ip(proxy_peer, &headers, &trusted),
            "198.51.100.5".parse::<IpAddr>().unwrap()
        );
    }
}
