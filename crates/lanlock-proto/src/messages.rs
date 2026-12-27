use std::io::Cursor;

use ciborium::Value;
use zeroize::Zeroize;

use crate::error::ProtoError;

// ---------- Canonical CBOR Helpers (RFC 8949 Section 4.2, integer-keyed maps) ----------

pub fn encode_cbor_value(val: &Value) -> Result<Vec<u8>, ProtoError> {
    let mut out = Vec::new();
    ciborium::into_writer(val, &mut out).map_err(|e| ProtoError::Cbor(e.to_string()))?;
    Ok(out)
}

pub fn decode_cbor_value(bytes: &[u8]) -> Result<Value, ProtoError> {
    ciborium::from_reader(Cursor::new(bytes)).map_err(|e| ProtoError::Cbor(e.to_string()))
}

fn cbor_uint(v: u64) -> Value {
    Value::Integer(v.into())
}

fn cbor_bytes(b: &[u8]) -> Value {
    Value::Bytes(b.to_vec())
}

fn cbor_text(s: &str) -> Value {
    Value::Text(s.to_string())
}

fn cbor_map(mut entries: Vec<(u64, Value)>) -> Value {
    // RFC 8949 Section 4.2 deterministic integer key ordering: ascending by unsigned value.
    entries.sort_by_key(|(k, _)| *k);
    Value::Map(
        entries
            .into_iter()
            .map(|(k, v)| (cbor_uint(k), v))
            .collect(),
    )
}

fn map_entries(val: &Value) -> Result<&[(Value, Value)], ProtoError> {
    match val {
        Value::Map(m) => Ok(m.as_slice()),
        _ => Err(ProtoError::Cbor("expected CBOR map".to_string())),
    }
}

fn find_key(entries: &[(Value, Value)], key: u64) -> Option<&Value> {
    for (k, v) in entries {
        if let Value::Integer(int) = k {
            if u64::try_from(*int).ok() == Some(key) {
                return Some(v);
            }
        }
    }
    None
}

fn req_bytes_fixed<const N: usize>(
    entries: &[(Value, Value)],
    key: u64,
) -> Result<[u8; N], ProtoError> {
    let v = find_key(entries, key).ok_or_else(|| ProtoError::Cbor(format!("missing key {key}")))?;
    match v {
        Value::Bytes(b) if b.len() == N => {
            let mut out = [0u8; N];
            out.copy_from_slice(b);
            Ok(out)
        }
        _ => Err(ProtoError::Cbor(format!(
            "key {key} expected {N}-byte bstr"
        ))),
    }
}

fn opt_bytes_fixed<const N: usize>(
    entries: &[(Value, Value)],
    key: u64,
) -> Result<Option<[u8; N]>, ProtoError> {
    match find_key(entries, key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bytes(b)) if b.len() == N => {
            let mut out = [0u8; N];
            out.copy_from_slice(b);
            Ok(Some(out))
        }
        _ => Err(ProtoError::Cbor(format!(
            "key {key} expected optional {N}-byte bstr"
        ))),
    }
}

fn req_bytes_vec(entries: &[(Value, Value)], key: u64) -> Result<Vec<u8>, ProtoError> {
    let v = find_key(entries, key).ok_or_else(|| ProtoError::Cbor(format!("missing key {key}")))?;
    match v {
        Value::Bytes(b) => Ok(b.clone()),
        _ => Err(ProtoError::Cbor(format!("key {key} expected bstr"))),
    }
}

fn opt_bytes_vec(entries: &[(Value, Value)], key: u64) -> Result<Option<Vec<u8>>, ProtoError> {
    match find_key(entries, key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bytes(b)) => Ok(Some(b.clone())),
        _ => Err(ProtoError::Cbor(format!(
            "key {key} expected optional bstr"
        ))),
    }
}

fn req_u64(entries: &[(Value, Value)], key: u64) -> Result<u64, ProtoError> {
    let v = find_key(entries, key).ok_or_else(|| ProtoError::Cbor(format!("missing key {key}")))?;
    match v {
        Value::Integer(int) => {
            u64::try_from(*int).map_err(|_| ProtoError::Cbor(format!("key {key} negative uint")))
        }
        _ => Err(ProtoError::Cbor(format!("key {key} expected uint"))),
    }
}

fn opt_u64(entries: &[(Value, Value)], key: u64) -> Result<Option<u64>, ProtoError> {
    match find_key(entries, key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Integer(int)) => u64::try_from(*int)
            .map(Some)
            .map_err(|_| ProtoError::Cbor(format!("key {key} negative uint"))),
        _ => Err(ProtoError::Cbor(format!(
            "key {key} expected optional uint"
        ))),
    }
}

fn req_text(entries: &[(Value, Value)], key: u64) -> Result<String, ProtoError> {
    let v = find_key(entries, key).ok_or_else(|| ProtoError::Cbor(format!("missing key {key}")))?;
    match v {
        Value::Text(s) => Ok(s.clone()),
        _ => Err(ProtoError::Cbor(format!("key {key} expected tstr"))),
    }
}

fn opt_text(entries: &[(Value, Value)], key: u64) -> Result<Option<String>, ProtoError> {
    match find_key(entries, key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Text(s)) => Ok(Some(s.clone())),
        _ => Err(ProtoError::Cbor(format!(
            "key {key} expected optional tstr"
        ))),
    }
}

fn req_bool(entries: &[(Value, Value)], key: u64) -> Result<bool, ProtoError> {
    let v = find_key(entries, key).ok_or_else(|| ProtoError::Cbor(format!("missing key {key}")))?;
    match v {
        Value::Bool(b) => Ok(*b),
        _ => Err(ProtoError::Cbor(format!("key {key} expected bool"))),
    }
}

fn req_text_array(entries: &[(Value, Value)], key: u64) -> Result<Vec<String>, ProtoError> {
    let v = find_key(entries, key).ok_or_else(|| ProtoError::Cbor(format!("missing key {key}")))?;
    match v {
        Value::Array(arr) => arr
            .iter()
            .map(|el| match el {
                Value::Text(s) => Ok(s.clone()),
                _ => Err(ProtoError::Cbor(format!("key {key} expected array<tstr>"))),
            })
            .collect(),
        _ => Err(ProtoError::Cbor(format!("key {key} expected array"))),
    }
}

fn opt_u8_array(entries: &[(Value, Value)], key: u64) -> Result<Vec<u8>, ProtoError> {
    match find_key(entries, key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(arr)) => arr
            .iter()
            .map(|el| match el {
                Value::Integer(int) => u8::try_from(*int)
                    .map_err(|_| ProtoError::Cbor(format!("key {key} expected array<u8>"))),
                _ => Err(ProtoError::Cbor(format!("key {key} expected array<u8>"))),
            })
            .collect(),
        _ => Err(ProtoError::Cbor(format!("key {key} expected array<u8>"))),
    }
}

// ---------- Core Wire Messages (0x01..0x04, 0x10..0x11, 0x21..0x24, 0x7F) ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHello {
    pub client_id: [u8; 16],
    pub client_ephemeral_pk: [u8; 32],
    pub client_nonce: [u8; 32],
    pub requested_caps: u32,
    pub share_epoch: u64,
}

impl ClientHello {
    pub fn to_cbor_value(&self) -> Value {
        cbor_map(vec![
            (1, cbor_bytes(&self.client_id)),
            (2, cbor_bytes(&self.client_ephemeral_pk)),
            (3, cbor_bytes(&self.client_nonce)),
            (4, cbor_uint(self.requested_caps as u64)),
            (5, cbor_uint(self.share_epoch)),
        ])
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        encode_cbor_value(&self.to_cbor_value())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let val = decode_cbor_value(bytes)?;
        let m = map_entries(&val)?;
        Ok(Self {
            client_id: req_bytes_fixed(m, 1)?,
            client_ephemeral_pk: req_bytes_fixed(m, 2)?,
            client_nonce: req_bytes_fixed(m, 3)?,
            requested_caps: req_u64(m, 4)? as u32,
            share_epoch: req_u64(m, 5)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerChallenge {
    pub server_id: String,
    pub server_ephemeral_pk: [u8; 32],
    pub server_nonce: [u8; 32],
    pub negotiated_caps: u32,
    pub server_sig: [u8; 64],
}

impl ServerChallenge {
    pub fn unsigned_cbor(&self) -> Result<Vec<u8>, ProtoError> {
        encode_cbor_value(&cbor_map(vec![
            (1, cbor_text(&self.server_id)),
            (2, cbor_bytes(&self.server_ephemeral_pk)),
            (3, cbor_bytes(&self.server_nonce)),
            (4, cbor_uint(self.negotiated_caps as u64)),
        ]))
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        encode_cbor_value(&cbor_map(vec![
            (1, cbor_text(&self.server_id)),
            (2, cbor_bytes(&self.server_ephemeral_pk)),
            (3, cbor_bytes(&self.server_nonce)),
            (4, cbor_uint(self.negotiated_caps as u64)),
            (5, cbor_bytes(&self.server_sig)),
        ]))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let val = decode_cbor_value(bytes)?;
        let m = map_entries(&val)?;
        Ok(Self {
            server_id: req_text(m, 1)?,
            server_ephemeral_pk: req_bytes_fixed(m, 2)?,
            server_nonce: req_bytes_fixed(m, 3)?,
            negotiated_caps: req_u64(m, 4)? as u32,
            server_sig: req_bytes_fixed(m, 5)?,
        })
    }
}

// ---------- Attestation Bundle ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmQuotePayload {
    pub quoted_bytes: Vec<u8>,
    pub signature: Vec<u8>,
    pub pcr_digest: [u8; 32],
}

impl TpmQuotePayload {
    fn to_cbor_value(&self) -> Value {
        cbor_map(vec![
            (1, cbor_bytes(&self.quoted_bytes)),
            (2, cbor_bytes(&self.signature)),
            (3, cbor_bytes(&self.pcr_digest)),
        ])
    }

    fn from_cbor_value(val: &Value) -> Result<Self, ProtoError> {
        let m = map_entries(val)?;
        Ok(Self {
            quoted_bytes: req_bytes_vec(m, 1)?,
            signature: req_bytes_vec(m, 2)?,
            pcr_digest: req_bytes_fixed(m, 3)?,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HardwareSignals {
    pub dmi_product_uuid: Option<String>,
    pub dmi_board_serial: Option<String>,
    pub luks_volume_uuids: Vec<String>,
    pub nic_mac: Option<String>,
    pub tpm_quote: Option<TpmQuotePayload>,
}

impl HardwareSignals {
    fn to_cbor_value(&self) -> Value {
        let mut entries = Vec::new();
        if let Some(ref u) = self.dmi_product_uuid {
            entries.push((1, cbor_text(u)));
        }
        if let Some(ref s) = self.dmi_board_serial {
            entries.push((2, cbor_text(s)));
        }
        entries.push((
            3,
            Value::Array(
                self.luks_volume_uuids
                    .iter()
                    .map(|s| cbor_text(s))
                    .collect(),
            ),
        ));
        if let Some(ref mac) = self.nic_mac {
            entries.push((4, cbor_text(mac)));
        }
        if let Some(ref q) = self.tpm_quote {
            entries.push((5, q.to_cbor_value()));
        }
        cbor_map(entries)
    }

    fn from_cbor_value(val: &Value) -> Result<Self, ProtoError> {
        let m = map_entries(val)?;
        let tpm_quote = match find_key(m, 5) {
            None | Some(Value::Null) => None,
            Some(v) => Some(TpmQuotePayload::from_cbor_value(v)?),
        };
        Ok(Self {
            dmi_product_uuid: opt_text(m, 1)?,
            dmi_board_serial: opt_text(m, 2)?,
            luks_volume_uuids: req_text_array(m, 3)?,
            nic_mac: opt_text(m, 4)?,
            tpm_quote,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NtpProbeResult {
    pub server_ip: String,
    pub reachable: bool,
    pub stratum: u8,
    pub ref_id: String,
}

impl NtpProbeResult {
    fn to_cbor_value(&self) -> Value {
        cbor_map(vec![
            (1, cbor_text(&self.server_ip)),
            (2, Value::Bool(self.reachable)),
            (3, cbor_uint(self.stratum as u64)),
            (4, cbor_text(&self.ref_id)),
        ])
    }

    fn from_cbor_value(val: &Value) -> Result<Self, ProtoError> {
        let m = map_entries(val)?;
        Ok(Self {
            server_ip: req_text(m, 1)?,
            reachable: req_bool(m, 2)?,
            stratum: req_u64(m, 3)? as u8,
            ref_id: req_text(m, 4)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsResolverInfo {
    pub resolver_ip: String,
    pub reachable: bool,
    pub fingerprint: Option<String>,
}

impl DnsResolverInfo {
    fn to_cbor_value(&self) -> Value {
        let mut entries = vec![
            (1, cbor_text(&self.resolver_ip)),
            (2, Value::Bool(self.reachable)),
        ];
        if let Some(ref fp) = self.fingerprint {
            entries.push((3, cbor_text(fp)));
        }
        cbor_map(entries)
    }

    fn from_cbor_value(val: &Value) -> Result<Self, ProtoError> {
        let m = map_entries(val)?;
        Ok(Self {
            resolver_ip: req_text(m, 1)?,
            reachable: req_bool(m, 2)?,
            fingerprint: opt_text(m, 3)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanPeerObservation {
    pub peer_ip: String,
    pub peer_mac: String,
}

impl LanPeerObservation {
    fn to_cbor_value(&self) -> Value {
        cbor_map(vec![
            (1, cbor_text(&self.peer_ip)),
            (2, cbor_text(&self.peer_mac)),
        ])
    }

    fn from_cbor_value(val: &Value) -> Result<Self, ProtoError> {
        let m = map_entries(val)?;
        Ok(Self {
            peer_ip: req_text(m, 1)?,
            peer_mac: req_text(m, 2)?,
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalLanSignals {
    pub ipv4_cidrs: Vec<String>,
    pub ipv6_cidrs: Vec<String>,
    pub gateway_ip: Option<String>,
    pub gateway_mac: Option<String>,
    pub ntp_probes: Vec<NtpProbeResult>,
    pub dns_resolvers: Vec<DnsResolverInfo>,
    pub lan_peers: Vec<LanPeerObservation>,
}

impl LocalLanSignals {
    fn to_cbor_value(&self) -> Value {
        let mut entries = vec![
            (
                1,
                Value::Array(self.ipv4_cidrs.iter().map(|s| cbor_text(s)).collect()),
            ),
            (
                2,
                Value::Array(self.ipv6_cidrs.iter().map(|s| cbor_text(s)).collect()),
            ),
            (
                5,
                Value::Array(self.ntp_probes.iter().map(|p| p.to_cbor_value()).collect()),
            ),
            (
                6,
                Value::Array(
                    self.dns_resolvers
                        .iter()
                        .map(|d| d.to_cbor_value())
                        .collect(),
                ),
            ),
            (
                7,
                Value::Array(self.lan_peers.iter().map(|p| p.to_cbor_value()).collect()),
            ),
        ];
        if let Some(ref ip) = self.gateway_ip {
            entries.push((3, cbor_text(ip)));
        }
        if let Some(ref mac) = self.gateway_mac {
            entries.push((4, cbor_text(mac)));
        }
        cbor_map(entries)
    }

    fn from_cbor_value(val: &Value) -> Result<Self, ProtoError> {
        let m = map_entries(val)?;
        let ntp_probes = match find_key(m, 5) {
            Some(Value::Array(arr)) => arr
                .iter()
                .map(NtpProbeResult::from_cbor_value)
                .collect::<Result<Vec<_>, _>>()?,
            _ => Vec::new(),
        };
        let dns_resolvers = match find_key(m, 6) {
            Some(Value::Array(arr)) => arr
                .iter()
                .map(DnsResolverInfo::from_cbor_value)
                .collect::<Result<Vec<_>, _>>()?,
            _ => Vec::new(),
        };
        let lan_peers = match find_key(m, 7) {
            Some(Value::Array(arr)) => arr
                .iter()
                .map(LanPeerObservation::from_cbor_value)
                .collect::<Result<Vec<_>, _>>()?,
            _ => Vec::new(),
        };
        Ok(Self {
            ipv4_cidrs: req_text_array(m, 1)?,
            ipv6_cidrs: req_text_array(m, 2)?,
            gateway_ip: opt_text(m, 3)?,
            gateway_mac: opt_text(m, 4)?,
            ntp_probes,
            dns_resolvers,
            lan_peers,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedBeaconContextReceipt {
    pub beacon_id: String,
    pub client_nonce: [u8; 32],
    pub beacon_nonce: [u8; 32],
    pub observed_source_ip: String,
    pub observed_asn: u32,
    pub deadman_state: u8,
    pub context_receipt_sig: [u8; 64],
}

impl SignedBeaconContextReceipt {
    pub fn to_cbor_value(&self) -> Value {
        cbor_map(vec![
            (1, cbor_text(&self.beacon_id)),
            (2, cbor_bytes(&self.client_nonce)),
            (3, cbor_bytes(&self.beacon_nonce)),
            (4, cbor_text(&self.observed_source_ip)),
            (5, cbor_uint(self.observed_asn as u64)),
            (6, cbor_uint(self.deadman_state as u64)),
            (7, cbor_bytes(&self.context_receipt_sig)),
        ])
    }

    pub fn from_cbor_value(val: &Value) -> Result<Self, ProtoError> {
        let m = map_entries(val)?;
        Ok(Self {
            beacon_id: req_text(m, 1)?,
            client_nonce: req_bytes_fixed(m, 2)?,
            beacon_nonce: req_bytes_fixed(m, 3)?,
            observed_source_ip: req_text(m, 4)?,
            observed_asn: req_u64(m, 5)? as u32,
            deadman_state: req_u64(m, 6)? as u8,
            context_receipt_sig: req_bytes_fixed(m, 7)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCanaryObservation {
    pub canary_id: String,
    pub transport: u8, // 1 = HTTPS, 2 = DNS_TXT
    pub state: u8,     // 1 = OK, 2 = LOCKDOWN
    pub epoch: u64,
    pub canary_sig: [u8; 64],
}

impl SignedCanaryObservation {
    pub fn to_cbor_value(&self) -> Value {
        cbor_map(vec![
            (1, cbor_text(&self.canary_id)),
            (2, cbor_uint(self.transport as u64)),
            (3, cbor_uint(self.state as u64)),
            (4, cbor_uint(self.epoch)),
            (5, cbor_bytes(&self.canary_sig)),
        ])
    }

    pub fn from_cbor_value(val: &Value) -> Result<Self, ProtoError> {
        let m = map_entries(val)?;
        Ok(Self {
            canary_id: req_text(m, 1)?,
            transport: req_u64(m, 2)? as u8,
            state: req_u64(m, 3)? as u8,
            epoch: req_u64(m, 4)?,
            canary_sig: req_bytes_fixed(m, 5)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationBundle {
    pub client_id: [u8; 16],
    pub server_nonce: [u8; 32],
    pub enrolled_interface: String,
    pub hardware: HardwareSignals,
    pub local_lan: LocalLanSignals,
    pub external_net: Vec<SignedBeaconContextReceipt>,
    pub offsite_canaries: Vec<SignedCanaryObservation>,
}

impl AttestationBundle {
    pub fn to_cbor_value(&self) -> Value {
        cbor_map(vec![
            (1, cbor_bytes(&self.client_id)),
            (2, cbor_bytes(&self.server_nonce)),
            (3, cbor_text(&self.enrolled_interface)),
            (4, self.hardware.to_cbor_value()),
            (5, self.local_lan.to_cbor_value()),
            (
                6,
                Value::Array(
                    self.external_net
                        .iter()
                        .map(|r| r.to_cbor_value())
                        .collect(),
                ),
            ),
            (
                7,
                Value::Array(
                    self.offsite_canaries
                        .iter()
                        .map(|c| c.to_cbor_value())
                        .collect(),
                ),
            ),
        ])
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        encode_cbor_value(&self.to_cbor_value())
    }

    pub fn from_cbor_value(val: &Value) -> Result<Self, ProtoError> {
        let m = map_entries(val)?;
        let hw_val = find_key(m, 4)
            .ok_or_else(|| ProtoError::Cbor("missing hardware sub-map".to_string()))?;
        let lan_val = find_key(m, 5)
            .ok_or_else(|| ProtoError::Cbor("missing local_lan sub-map".to_string()))?;
        let external_net = match find_key(m, 6) {
            Some(Value::Array(arr)) => arr
                .iter()
                .map(SignedBeaconContextReceipt::from_cbor_value)
                .collect::<Result<Vec<_>, _>>()?,
            _ => Vec::new(),
        };
        let offsite_canaries = match find_key(m, 7) {
            Some(Value::Array(arr)) => arr
                .iter()
                .map(SignedCanaryObservation::from_cbor_value)
                .collect::<Result<Vec<_>, _>>()?,
            _ => Vec::new(),
        };
        Ok(Self {
            client_id: req_bytes_fixed(m, 1)?,
            server_nonce: req_bytes_fixed(m, 2)?,
            enrolled_interface: req_text(m, 3)?,
            hardware: HardwareSignals::from_cbor_value(hw_val)?,
            local_lan: LocalLanSignals::from_cbor_value(lan_val)?,
            external_net,
            offsite_canaries,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationSubmit {
    pub attestation_bundle: AttestationBundle,
    pub client_sig: [u8; 64],
}

impl AttestationSubmit {
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        encode_cbor_value(&cbor_map(vec![
            (1, self.attestation_bundle.to_cbor_value()),
            (2, cbor_bytes(&self.client_sig)),
        ]))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let val = decode_cbor_value(bytes)?;
        let m = map_entries(&val)?;
        let bundle_val = find_key(m, 1)
            .ok_or_else(|| ProtoError::Cbor("missing attestation_bundle".to_string()))?;
        Ok(Self {
            attestation_bundle: AttestationBundle::from_cbor_value(bundle_val)?,
            client_sig: req_bytes_fixed(m, 2)?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DecisionKind {
    Allow = 1,
    Deny = 2,
    Duress = 3,
}

impl DecisionKind {
    pub fn from_u8(v: u8) -> Result<Self, ProtoError> {
        match v {
            1 => Ok(Self::Allow),
            2 => Ok(Self::Deny),
            3 => Ok(Self::Duress),
            _ => Err(ProtoError::Cbor(format!("invalid decision kind {v}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DuressActionCode {
    RevokeAutoSlot = 1,
    WipeAllKeyslots = 2,
}

impl DuressActionCode {
    pub fn from_u8(v: u8) -> Result<Self, ProtoError> {
        match v {
            1 => Ok(Self::RevokeAutoSlot),
            2 => Ok(Self::WipeAllKeyslots),
            _ => Err(ProtoError::Cbor(format!("invalid duress action {v}"))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuressToken {
    pub duress_action: DuressActionCode,
    pub client_id: [u8; 16],
    pub client_nonce: [u8; 32],
    pub peer_nonce: [u8; 32], // server_nonce or beacon_nonce
    pub token_epoch: u64,
    pub duress_sig: [u8; 64],
}

impl DuressToken {
    pub fn unsigned_cbor(&self) -> Result<Vec<u8>, ProtoError> {
        encode_cbor_value(&cbor_map(vec![
            (1, cbor_uint(self.duress_action as u64)),
            (2, cbor_bytes(&self.client_id)),
            (3, cbor_bytes(&self.client_nonce)),
            (4, cbor_bytes(&self.peer_nonce)),
            (5, cbor_uint(self.token_epoch)),
        ]))
    }

    pub fn to_cbor_value(&self) -> Value {
        cbor_map(vec![
            (1, cbor_uint(self.duress_action as u64)),
            (2, cbor_bytes(&self.client_id)),
            (3, cbor_bytes(&self.client_nonce)),
            (4, cbor_bytes(&self.peer_nonce)),
            (5, cbor_uint(self.token_epoch)),
            (6, cbor_bytes(&self.duress_sig)),
        ])
    }

    pub fn from_cbor_value(val: &Value) -> Result<Self, ProtoError> {
        let m = map_entries(val)?;
        Ok(Self {
            duress_action: DuressActionCode::from_u8(req_u64(m, 1)? as u8)?,
            client_id: req_bytes_fixed(m, 2)?,
            client_nonce: req_bytes_fixed(m, 3)?,
            peer_nonce: req_bytes_fixed(m, 4)?,
            token_epoch: req_u64(m, 5)?,
            duress_sig: req_bytes_fixed(m, 6)?,
        })
    }
}

/// Wire decision returned by LAN Lock server (`0x04`). Zeroized on drop.
#[derive(Clone)]
pub struct UnlockDecision {
    pub decision: DecisionKind,
    pub reason_code: u16,
    pub local_share: Option<[u8; 32]>,
    pub share_epoch: Option<u64>,
    pub retry_after_secs: Option<u16>,
    pub failed_categories: Vec<u8>,
    pub duress_token: Option<DuressToken>,
}

impl Drop for UnlockDecision {
    fn drop(&mut self) {
        if let Some(ref mut share) = self.local_share {
            share.zeroize();
        }
    }
}

impl std::fmt::Debug for UnlockDecision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnlockDecision")
            .field("decision", &self.decision)
            .field("reason_code", &self.reason_code)
            .field(
                "local_share",
                &self.local_share.as_ref().map(|_| "[REDACTED]"),
            )
            .field("share_epoch", &self.share_epoch)
            .field("retry_after_secs", &self.retry_after_secs)
            .field("failed_categories", &self.failed_categories)
            .field("duress_token", &self.duress_token.is_some())
            .finish()
    }
}

impl UnlockDecision {
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut entries = vec![
            (1, cbor_uint(self.decision as u64)),
            (2, cbor_uint(self.reason_code as u64)),
        ];
        if let Some(ref share) = self.local_share {
            entries.push((3, cbor_bytes(share)));
        }
        if let Some(epoch) = self.share_epoch {
            entries.push((4, cbor_uint(epoch)));
        }
        if let Some(retry) = self.retry_after_secs {
            entries.push((5, cbor_uint(retry as u64)));
        }
        if !self.failed_categories.is_empty() {
            entries.push((
                6,
                Value::Array(
                    self.failed_categories
                        .iter()
                        .map(|c| cbor_uint(*c as u64))
                        .collect(),
                ),
            ));
        }
        if let Some(ref tok) = self.duress_token {
            entries.push((7, tok.to_cbor_value()));
        }
        encode_cbor_value(&cbor_map(entries))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let val = decode_cbor_value(bytes)?;
        let m = map_entries(&val)?;
        let duress_token = match find_key(m, 7) {
            None | Some(Value::Null) => None,
            Some(v) => Some(DuressToken::from_cbor_value(v)?),
        };
        Ok(Self {
            decision: DecisionKind::from_u8(req_u64(m, 1)? as u8)?,
            reason_code: req_u64(m, 2)? as u16,
            local_share: opt_bytes_fixed(m, 3)?,
            share_epoch: opt_u64(m, 4)?,
            retry_after_secs: opt_u64(m, 5)?.map(|v| v as u16),
            failed_categories: opt_u8_array(m, 6)?,
            duress_token,
        })
    }
}

// ---------- Opaque Beacon Relay (0x10, 0x11) ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayRequest {
    pub beacon_id: String,
    pub opaque_beacon_frame: Vec<u8>,
}

impl RelayRequest {
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        encode_cbor_value(&cbor_map(vec![
            (1, cbor_text(&self.beacon_id)),
            (2, cbor_bytes(&self.opaque_beacon_frame)),
        ]))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let val = decode_cbor_value(bytes)?;
        let m = map_entries(&val)?;
        Ok(Self {
            beacon_id: req_text(m, 1)?,
            opaque_beacon_frame: req_bytes_vec(m, 2)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayResponse {
    pub beacon_id: String,
    pub status: u16, // 0 = OK, 401 = UNKNOWN_BEACON, 502 = BEACON_UNREACHABLE, 504 = TIMEOUT
    pub opaque_beacon_reply: Option<Vec<u8>>,
}

impl RelayResponse {
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut entries = vec![
            (1, cbor_text(&self.beacon_id)),
            (2, cbor_uint(self.status as u64)),
        ];
        if let Some(ref reply) = self.opaque_beacon_reply {
            entries.push((3, cbor_bytes(reply)));
        }
        encode_cbor_value(&cbor_map(entries))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let val = decode_cbor_value(bytes)?;
        let m = map_entries(&val)?;
        Ok(Self {
            beacon_id: req_text(m, 1)?,
            status: req_u64(m, 2)? as u16,
            opaque_beacon_reply: opt_bytes_vec(m, 3)?,
        })
    }
}

// ---------- Off-Site Beacon Messages (0x21..0x24) ----------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeaconHello {
    pub client_id: [u8; 16],
    pub beacon_id: String,
    pub client_beacon_ephemeral_pk: [u8; 32],
    pub client_nonce: [u8; 32],
    pub share_epoch: u64,
}

impl BeaconHello {
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        encode_cbor_value(&cbor_map(vec![
            (1, cbor_bytes(&self.client_id)),
            (2, cbor_text(&self.beacon_id)),
            (3, cbor_bytes(&self.client_beacon_ephemeral_pk)),
            (4, cbor_bytes(&self.client_nonce)),
            (5, cbor_uint(self.share_epoch)),
        ]))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let val = decode_cbor_value(bytes)?;
        let m = map_entries(&val)?;
        Ok(Self {
            client_id: req_bytes_fixed(m, 1)?,
            beacon_id: req_text(m, 2)?,
            client_beacon_ephemeral_pk: req_bytes_fixed(m, 3)?,
            client_nonce: req_bytes_fixed(m, 4)?,
            share_epoch: req_u64(m, 5)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeaconChallenge {
    pub beacon_id: String,
    pub beacon_ephemeral_pk: [u8; 32],
    pub beacon_nonce: [u8; 32],
    pub observed_source_ip: String,
    pub observed_asn: u32,
    pub deadman_state: u8, // 1=ARMED_OK, 2=LOCKDOWN, 3=PANIC_DURESS
    pub context_receipt_sig: [u8; 64],
    pub beacon_sig: [u8; 64],
}

impl BeaconChallenge {
    pub fn unsigned_cbor(&self) -> Result<Vec<u8>, ProtoError> {
        encode_cbor_value(&cbor_map(vec![
            (1, cbor_text(&self.beacon_id)),
            (2, cbor_bytes(&self.beacon_ephemeral_pk)),
            (3, cbor_bytes(&self.beacon_nonce)),
            (4, cbor_text(&self.observed_source_ip)),
            (5, cbor_uint(self.observed_asn as u64)),
            (6, cbor_uint(self.deadman_state as u64)),
            (7, cbor_bytes(&self.context_receipt_sig)),
        ]))
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        encode_cbor_value(&cbor_map(vec![
            (1, cbor_text(&self.beacon_id)),
            (2, cbor_bytes(&self.beacon_ephemeral_pk)),
            (3, cbor_bytes(&self.beacon_nonce)),
            (4, cbor_text(&self.observed_source_ip)),
            (5, cbor_uint(self.observed_asn as u64)),
            (6, cbor_uint(self.deadman_state as u64)),
            (7, cbor_bytes(&self.context_receipt_sig)),
            (8, cbor_bytes(&self.beacon_sig)),
        ]))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let val = decode_cbor_value(bytes)?;
        let m = map_entries(&val)?;
        Ok(Self {
            beacon_id: req_text(m, 1)?,
            beacon_ephemeral_pk: req_bytes_fixed(m, 2)?,
            beacon_nonce: req_bytes_fixed(m, 3)?,
            observed_source_ip: req_text(m, 4)?,
            observed_asn: req_u64(m, 5)? as u32,
            deadman_state: req_u64(m, 6)? as u8,
            context_receipt_sig: req_bytes_fixed(m, 7)?,
            beacon_sig: req_bytes_fixed(m, 8)?,
        })
    }

    pub fn to_receipt(&self, client_nonce: [u8; 32]) -> SignedBeaconContextReceipt {
        SignedBeaconContextReceipt {
            beacon_id: self.beacon_id.clone(),
            client_nonce,
            beacon_nonce: self.beacon_nonce,
            observed_source_ip: self.observed_source_ip.clone(),
            observed_asn: self.observed_asn,
            deadman_state: self.deadman_state,
            context_receipt_sig: self.context_receipt_sig,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BeaconShareRequest {
    pub client_id: [u8; 16],
    pub beacon_nonce: [u8; 32],
    pub share_epoch: u64,
    pub client_sig: [u8; 64],
}

impl BeaconShareRequest {
    pub fn unsigned_cbor(&self) -> Result<Vec<u8>, ProtoError> {
        encode_cbor_value(&cbor_map(vec![
            (1, cbor_bytes(&self.client_id)),
            (2, cbor_bytes(&self.beacon_nonce)),
            (3, cbor_uint(self.share_epoch)),
        ]))
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        encode_cbor_value(&cbor_map(vec![
            (1, cbor_bytes(&self.client_id)),
            (2, cbor_bytes(&self.beacon_nonce)),
            (3, cbor_uint(self.share_epoch)),
            (4, cbor_bytes(&self.client_sig)),
        ]))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let val = decode_cbor_value(bytes)?;
        let m = map_entries(&val)?;
        Ok(Self {
            client_id: req_bytes_fixed(m, 1)?,
            beacon_nonce: req_bytes_fixed(m, 2)?,
            share_epoch: req_u64(m, 3)?,
            client_sig: req_bytes_fixed(m, 4)?,
        })
    }
}

#[derive(Clone)]
pub struct BeaconShareResponse {
    pub decision: DecisionKind,
    pub reason_code: u16,
    pub share_index: Option<u8>,
    pub remote_share: Option<[u8; 32]>,
    pub share_epoch: Option<u64>,
    pub retry_after_secs: Option<u16>,
    pub duress_token: Option<DuressToken>,
}

impl Drop for BeaconShareResponse {
    fn drop(&mut self) {
        if let Some(ref mut s) = self.remote_share {
            s.zeroize();
        }
    }
}

impl std::fmt::Debug for BeaconShareResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BeaconShareResponse")
            .field("decision", &self.decision)
            .field("reason_code", &self.reason_code)
            .field("share_index", &self.share_index)
            .field(
                "remote_share",
                &self.remote_share.as_ref().map(|_| "[REDACTED]"),
            )
            .field("share_epoch", &self.share_epoch)
            .field("retry_after_secs", &self.retry_after_secs)
            .field("duress_token", &self.duress_token.is_some())
            .finish()
    }
}

impl BeaconShareResponse {
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let mut entries = vec![
            (1, cbor_uint(self.decision as u64)),
            (2, cbor_uint(self.reason_code as u64)),
        ];
        if let Some(idx) = self.share_index {
            entries.push((3, cbor_uint(idx as u64)));
        }
        if let Some(ref share) = self.remote_share {
            entries.push((4, cbor_bytes(share)));
        }
        if let Some(epoch) = self.share_epoch {
            entries.push((5, cbor_uint(epoch)));
        }
        if let Some(retry) = self.retry_after_secs {
            entries.push((6, cbor_uint(retry as u64)));
        }
        if let Some(ref tok) = self.duress_token {
            entries.push((7, tok.to_cbor_value()));
        }
        encode_cbor_value(&cbor_map(entries))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let val = decode_cbor_value(bytes)?;
        let m = map_entries(&val)?;
        let duress_token = match find_key(m, 7) {
            None | Some(Value::Null) => None,
            Some(v) => Some(DuressToken::from_cbor_value(v)?),
        };
        Ok(Self {
            decision: DecisionKind::from_u8(req_u64(m, 1)? as u8)?,
            reason_code: req_u64(m, 2)? as u16,
            share_index: opt_u64(m, 3)?.map(|v| v as u8),
            remote_share: opt_bytes_fixed(m, 4)?,
            share_epoch: opt_u64(m, 5)?,
            retry_after_secs: opt_u64(m, 6)?.map(|v| v as u16),
            duress_token,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolErrorMsg {
    pub reason_code: u16,
    pub message: String,
}

impl ProtocolErrorMsg {
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        encode_cbor_value(&cbor_map(vec![
            (1, cbor_uint(self.reason_code as u64)),
            (2, cbor_text(&self.message)),
        ]))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let val = decode_cbor_value(bytes)?;
        let m = map_entries(&val)?;
        Ok(Self {
            reason_code: req_u64(m, 1)? as u16,
            message: req_text(m, 2)?,
        })
    }
}
