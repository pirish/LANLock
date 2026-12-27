use std::{
    fs,
    net::{Ipv4Addr, UdpSocket},
    path::Path,
    time::Duration,
};

use lanlock_proto::messages::{
    DnsResolverInfo, HardwareSignals, LanPeerObservation, LocalLanSignals, NtpProbeResult,
};

use crate::collectors::{HardwareCollector, LanCollector, TpmProvider};

#[derive(Default)]
pub struct LinuxHardwareCollector {
    pub tpm: Option<Box<dyn TpmProvider>>,
}

impl HardwareCollector for LinuxHardwareCollector {
    fn collect_hardware(
        &self,
        enrolled_interface: &str,
        expected_volume_uuids: &[String],
        server_nonce: &[u8; 32],
    ) -> HardwareSignals {
        let dmi_product_uuid =
            read_trimmed("/sys/class/dmi/id/product_uuid").map(|s| s.to_ascii_lowercase());
        let dmi_board_serial = read_trimmed("/sys/class/dmi/id/board_serial");
        let nic_mac = read_trimmed(&format!("/sys/class/net/{enrolled_interface}/address"))
            .map(|s| s.to_ascii_lowercase());

        let mut luks_volume_uuids = Vec::new();
        for uuid in expected_volume_uuids {
            let candidate = format!("/dev/disk/by-uuid/{uuid}");
            if Path::new(&candidate).exists() {
                luks_volume_uuids.push(uuid.to_ascii_lowercase());
            }
        }
        luks_volume_uuids.sort();

        let tpm_quote = self
            .tpm
            .as_ref()
            .and_then(|provider| provider.quote_nonce(server_nonce));

        HardwareSignals {
            dmi_product_uuid,
            dmi_board_serial,
            luks_volume_uuids,
            nic_mac,
            tpm_quote,
        }
    }
}

pub struct LinuxLanCollector {
    pub ntp_servers: Vec<String>,
    pub probe_timeout: Duration,
}

impl Default for LinuxLanCollector {
    fn default() -> Self {
        Self {
            ntp_servers: Vec::new(),
            probe_timeout: Duration::from_millis(800),
        }
    }
}

impl LanCollector for LinuxLanCollector {
    fn collect_local_lan(&self, enrolled_interface: &str) -> LocalLanSignals {
        let gateway_ip = parse_default_gateway_ipv4(enrolled_interface);
        let arp_entries = parse_proc_arp(enrolled_interface);
        let gateway_mac = gateway_ip.as_ref().and_then(|gw| {
            arp_entries
                .iter()
                .find(|p| &p.peer_ip == gw)
                .map(|p| p.peer_mac.clone())
        });

        let dns_resolvers = parse_resolv_conf()
            .into_iter()
            .map(|ip| DnsResolverInfo {
                resolver_ip: ip,
                reachable: true,
                fingerprint: None,
            })
            .collect();

        let ntp_probes = self
            .ntp_servers
            .iter()
            .map(|srv| probe_sntp(srv, self.probe_timeout))
            .collect();

        LocalLanSignals {
            ipv4_cidrs: Vec::new(),
            ipv6_cidrs: Vec::new(),
            gateway_ip,
            gateway_mac,
            ntp_probes,
            dns_resolvers,
            lan_peers: arp_entries,
        }
    }
}

fn read_trimmed(path: &str) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn parse_default_gateway_ipv4(iface: &str) -> Option<String> {
    let content = fs::read_to_string("/proc/net/route").ok()?;
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 3 && cols[0] == iface && cols[1] == "00000000" {
            if let Ok(gw_hex) = u32::from_str_radix(cols[2], 16) {
                // /proc/net/route stores IPv4 in host byte order (little-endian on x86/ARM)
                let bytes = gw_hex.to_ne_bytes();
                let ip = Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
                return Some(ip.to_string());
            }
        }
    }
    None
}

fn parse_proc_arp(iface: &str) -> Vec<LanPeerObservation> {
    let Ok(content) = fs::read_to_string("/proc/net/arp") else {
        return Vec::new();
    };
    let mut peers = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 6 && cols[5] == iface && cols[3] != "00:00:00:00:00:00" {
            peers.push(LanPeerObservation {
                peer_ip: cols[0].to_string(),
                peer_mac: cols[3].to_ascii_lowercase(),
            });
        }
    }
    peers
}

fn parse_resolv_conf() -> Vec<String> {
    let Ok(content) = fs::read_to_string("/etc/resolv.conf") else {
        return Vec::new();
    };
    content
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("nameserver") {
                rest.split_whitespace().next().map(|s| s.to_string())
            } else {
                None
            }
        })
        .collect()
}

/// Minimal 48-byte SNTP v4 client probe over UDP/123 (zero external dependencies).
pub fn probe_sntp(server_ip: &str, timeout: Duration) -> NtpProbeResult {
    let addr = if server_ip.contains(':') && !server_ip.starts_with('[') {
        format!("[{server_ip}]:123")
    } else {
        format!("{server_ip}:123")
    };
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return NtpProbeResult {
            server_ip: server_ip.to_string(),
            reachable: false,
            stratum: 0,
            ref_id: String::new(),
        };
    };
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));

    let mut req = [0u8; 48];
    req[0] = 0x23; // LI=0, VN=4, Mode=3 (client)
    if sock.send_to(&req, &addr).is_err() {
        return NtpProbeResult {
            server_ip: server_ip.to_string(),
            reachable: false,
            stratum: 0,
            ref_id: String::new(),
        };
    }

    let mut resp = [0u8; 48];
    match sock.recv(&mut resp) {
        Ok(n) if n >= 48 => {
            let stratum = resp[1];
            let ref_id = hex::encode(&resp[12..16]);
            NtpProbeResult {
                server_ip: server_ip.to_string(),
                reachable: stratum > 0 && stratum < 16,
                stratum,
                ref_id,
            }
        }
        _ => NtpProbeResult {
            server_ip: server_ip.to_string(),
            reachable: false,
            stratum: 0,
            ref_id: String::new(),
        },
    }
}
