//! Zero-dependency, `unsafe_code = "forbid"` Prometheus text format 0.0.4 exposition engine,
//! lock-free atomic counters/histograms, constant-time Bearer token authentication, and
//! lightweight `/livez` + `/readyz` health probe types (`FR-053`–`FR-060`).

#[cfg(not(target_arch = "wasm32"))]
use std::time::{SystemTime, UNIX_EPOCH};
use std::{
    fmt::Write as _,
    net::SocketAddr,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::model::SignalKey;

/// Standard Prometheus text exposition format 0.0.4 `Content-Type` header.
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Fixed latency histogram upper bounds (in seconds) covering LAN unlock, off-site beacon, and
/// degradation tail latencies (`research.md` §6).
pub const DEFAULT_LATENCY_BUCKETS: [f64; 11] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

/// Configuration errors for dedicated monitoring listeners (`FR-057`).
#[derive(Debug, Error)]
pub enum MetricsConfigError {
    #[error("metrics TLS requires both --metrics-tls-cert and --metrics-tls-key")]
    PartialTlsConfig,
    #[error("metrics auth env var '{0}' is not set or empty")]
    MissingOrEmptyAuthToken(String),
    #[error("failed reading metrics TLS file '{path}': {source}")]
    TlsIo {
        path: String,
        #[source]
        source: std::io::Error,
    },
}

/// Configuration for a dedicated, opt-in HTTP/HTTPS Prometheus metrics listener (`FR-057`).
#[derive(Clone)]
pub struct MetricsListenerConfig {
    pub bind_addr: SocketAddr,
    pub auth_token: Option<Zeroizing<String>>,
    pub tls_cert_pem: Option<Vec<u8>>,
    pub tls_key_pem: Option<Zeroizing<Vec<u8>>>,
}

impl MetricsListenerConfig {
    /// Construct a plain HTTP, unauthenticated monitoring listener config (for loopback/tests).
    pub fn http_unauthenticated(bind_addr: SocketAddr) -> Self {
        Self {
            bind_addr,
            auth_token: None,
            tls_cert_pem: None,
            tls_key_pem: None,
        }
    }

    /// Construct a monitoring listener config from CLI arguments, validating TLS cert/key pairing
    /// and ensuring any configured `--metrics-auth-token-env` resolves to a non-empty secret.
    pub fn from_cli_args(
        bind_addr: SocketAddr,
        auth_token_env: Option<&str>,
        tls_cert_path: Option<&Path>,
        tls_key_path: Option<&Path>,
    ) -> Result<Self, MetricsConfigError> {
        let auth_token = match auth_token_env {
            Some(env_name) => {
                let val = std::env::var(env_name)
                    .map_err(|_| MetricsConfigError::MissingOrEmptyAuthToken(env_name.into()))?;
                let trimmed = val.trim();
                if trimmed.is_empty() {
                    return Err(MetricsConfigError::MissingOrEmptyAuthToken(env_name.into()));
                }
                Some(Zeroizing::new(trimmed.to_string()))
            }
            None => None,
        };

        let (tls_cert_pem, tls_key_pem) = match (tls_cert_path, tls_key_path) {
            (Some(cert), Some(key)) => {
                let cert_bytes = std::fs::read(cert).map_err(|e| MetricsConfigError::TlsIo {
                    path: cert.display().to_string(),
                    source: e,
                })?;
                let key_bytes = std::fs::read(key).map_err(|e| MetricsConfigError::TlsIo {
                    path: key.display().to_string(),
                    source: e,
                })?;
                (Some(cert_bytes), Some(Zeroizing::new(key_bytes)))
            }
            (None, None) => (None, None),
            _ => return Err(MetricsConfigError::PartialTlsConfig),
        };

        Ok(Self {
            bind_addr,
            auth_token,
            tls_cert_pem,
            tls_key_pem,
        })
    }

    /// Returns true if native rustls TLS is configured on the metrics listener.
    pub fn is_tls(&self) -> bool {
        self.tls_cert_pem.is_some() && self.tls_key_pem.is_some()
    }
}

/// Constant-time byte comparison to prevent timing side-channels on Bearer token verification.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let len_diff = (a.len() ^ b.len()) as u64;
    let max_len = a.len().max(b.len());
    let mut diff: u8 = if len_diff != 0 { 1 } else { 0 };
    for i in 0..max_len {
        let ab = a.get(i).copied().unwrap_or(0);
        let bb = b.get(i).copied().unwrap_or(0);
        diff |= ab ^ bb;
    }
    diff == 0
}

/// Verify an optional `Authorization: Bearer <token>` header against the configured expected secret.
/// Returns `true` if `expected` is `None` (auth not enabled) or if the Bearer token matches in
/// constant time.
pub fn verify_metrics_bearer_token(
    expected: Option<&str>,
    authorization_header: Option<&str>,
) -> bool {
    let Some(expected_tok) = expected else {
        return true;
    };
    let Some(raw) = authorization_header else {
        return false;
    };
    let Some(provided) = raw.strip_prefix("Bearer ").map(str::trim) else {
        return false;
    };
    if provided.is_empty() {
        return false;
    }
    constant_time_eq(expected_tok.as_bytes(), provided.as_bytes())
}

/// Lightweight JSON response returned by unauthenticated `/livez` and `/readyz` probes (`FR-053`).
/// Never includes secrets, cryptographic keys, or sensitive internal state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeResponse {
    pub status: String,
    pub service: String,
    pub version: String,
    pub uptime_seconds: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl ProbeResponse {
    pub fn alive(service: &str, version: &str, uptime_seconds: u64) -> Self {
        Self {
            status: "alive".to_string(),
            service: service.to_string(),
            version: version.to_string(),
            uptime_seconds,
            reason: None,
        }
    }

    pub fn ready(service: &str, version: &str, uptime_seconds: u64) -> Self {
        Self {
            status: "ready".to_string(),
            service: service.to_string(),
            version: version.to_string(),
            uptime_seconds,
            reason: None,
        }
    }

    pub fn not_ready(
        service: &str,
        version: &str,
        uptime_seconds: u64,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            status: "not_ready".to_string(),
            service: service.to_string(),
            version: version.to_string(),
            uptime_seconds,
            reason: Some(reason.into()),
        }
    }
}

/// Current Unix wall-clock timestamp in whole seconds (used for `lanlock_process_start_time_seconds`).
#[cfg(not(target_arch = "wasm32"))]
pub fn unix_now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(target_arch = "wasm32")]
pub fn unix_now_seconds() -> u64 {
    0
}

/// Lock-free monotonically increasing Prometheus counter.
#[derive(Debug, Default)]
pub struct AtomicCounter(AtomicU64);

impl AtomicCounter {
    pub const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    #[inline]
    pub fn inc(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc_by(&self, n: u64) {
        self.0.fetch_add(n, Ordering::Relaxed);
    }

    #[inline]
    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// Point-in-time snapshot of an `AtomicHistogram` suitable for Prometheus rendering.
#[derive(Debug, Clone, PartialEq)]
pub struct HistogramSnapshot {
    pub cumulative_buckets: [u64; 11],
    pub count: u64,
    pub sum_seconds: f64,
}

/// Lock-free fixed-bucket Prometheus histogram using microsecond integer summation so updates
/// require zero locks or allocations on hot unlock/share-release paths (`FR-059`).
#[derive(Debug, Default)]
pub struct AtomicHistogram {
    /// Non-cumulative per-bucket counts for the 11 finite upper bounds.
    buckets: [AtomicU64; 11],
    /// Total observed samples (`+Inf` bucket).
    count: AtomicU64,
    /// Sum of observed durations in microseconds.
    sum_micros: AtomicU64,
}

impl AtomicHistogram {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn observe_duration(&self, d: Duration) {
        self.observe_secs(d.as_secs_f64());
    }

    #[inline]
    pub fn observe_secs(&self, secs: f64) {
        let clamped = if secs.is_finite() && secs >= 0.0 {
            secs
        } else {
            0.0
        };
        for (i, &upper) in DEFAULT_LATENCY_BUCKETS.iter().enumerate() {
            if clamped <= upper {
                self.buckets[i].fetch_add(1, Ordering::Relaxed);
                break;
            }
        }
        self.count.fetch_add(1, Ordering::Relaxed);
        let micros = (clamped * 1_000_000.0).round() as u64;
        self.sum_micros.fetch_add(micros, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> HistogramSnapshot {
        let mut cumulative = [0u64; 11];
        let mut running = 0u64;
        for (i, slot) in self.buckets.iter().enumerate() {
            running = running.saturating_add(slot.load(Ordering::Relaxed));
            cumulative[i] = running;
        }
        let raw_count = self.count.load(Ordering::Relaxed);
        // Guarantee Prometheus monotonicity invariant: +Inf >= highest finite bucket.
        let count = raw_count.max(running);
        let sum_seconds = self.sum_micros.load(Ordering::Relaxed) as f64 / 1_000_000.0;
        HistogramSnapshot {
            cumulative_buckets: cumulative,
            count,
            sum_seconds,
        }
    }
}

/// Deterministic bounded signal-class enumeration for `lanlock_server_signal_mismatches_total`
/// (`data-model.md` §2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(usize)]
pub enum SignalClass {
    HardwareIdentity = 0,
    LanTopology = 1,
    Subnet = 2,
    NtpTime = 3,
    ExternalNetwork = 4,
    BeaconCanary = 5,
    Watchdog = 6,
    Other = 7,
}

impl SignalClass {
    pub const ALL: [SignalClass; 8] = [
        SignalClass::HardwareIdentity,
        SignalClass::LanTopology,
        SignalClass::Subnet,
        SignalClass::NtpTime,
        SignalClass::ExternalNetwork,
        SignalClass::BeaconCanary,
        SignalClass::Watchdog,
        SignalClass::Other,
    ];

    pub const fn as_label(self) -> &'static str {
        match self {
            SignalClass::HardwareIdentity => "hardware_identity",
            SignalClass::LanTopology => "lan_topology",
            SignalClass::Subnet => "subnet",
            SignalClass::NtpTime => "ntp_time",
            SignalClass::ExternalNetwork => "external_network",
            SignalClass::BeaconCanary => "beacon_canary",
            SignalClass::Watchdog => "watchdog",
            SignalClass::Other => "other",
        }
    }
}

impl From<SignalKey> for SignalClass {
    fn from(key: SignalKey) -> Self {
        match key {
            SignalKey::TpmQuote
            | SignalKey::DmiProductUuid
            | SignalKey::DmiBoardSerial
            | SignalKey::LuksVolumeUuid
            | SignalKey::NicMac => SignalClass::HardwareIdentity,
            SignalKey::GatewayIp
            | SignalKey::GatewayMac
            | SignalKey::DnsResolver
            | SignalKey::LanPeerMac => SignalClass::LanTopology,
            SignalKey::LanSubnet => SignalClass::Subnet,
            SignalKey::NtpServer => SignalClass::NtpTime,
            SignalKey::PublicIpCidr | SignalKey::PublicAsn => SignalClass::ExternalNetwork,
            SignalKey::CanaryState => SignalClass::BeaconCanary,
        }
    }
}

/// Escape a Prometheus `# HELP` description string (`\` and `\n`).
pub fn escape_help(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

/// Escape a Prometheus label value (`\`, `"`, and `\n`).
pub fn escape_label_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

/// Deterministic Prometheus text exposition format 0.0.4 serializer.
#[derive(Debug, Default)]
pub struct PromWriter {
    buf: String,
}

impl PromWriter {
    pub fn new() -> Self {
        Self {
            buf: String::with_capacity(4096),
        }
    }

    /// Emit `# HELP` and `# TYPE` metadata lines for a metric family.
    pub fn family(&mut self, name: &str, help: &str, metric_type: &str) {
        let _ = writeln!(self.buf, "# HELP {name} {}", escape_help(help));
        let _ = writeln!(self.buf, "# TYPE {name} {metric_type}");
    }

    fn write_labels(&mut self, labels: &[(&str, &str)]) {
        if labels.is_empty() {
            return;
        }
        self.buf.push('{');
        for (idx, (k, v)) in labels.iter().enumerate() {
            if idx > 0 {
                self.buf.push(',');
            }
            self.buf.push_str(k);
            self.buf.push_str("=\"");
            self.buf.push_str(&escape_label_value(v));
            self.buf.push('"');
        }
        self.buf.push('}');
    }

    /// Emit a single unsigned integer sample line.
    pub fn sample_u64(&mut self, name: &str, labels: &[(&str, &str)], value: u64) {
        self.buf.push_str(name);
        self.write_labels(labels);
        let _ = writeln!(self.buf, " {value}");
    }

    /// Emit a single floating-point sample line (non-finite values clamped to `0`).
    pub fn sample_f64(&mut self, name: &str, labels: &[(&str, &str)], value: f64) {
        let safe = if value.is_finite() { value } else { 0.0 };
        self.buf.push_str(name);
        self.write_labels(labels);
        let _ = writeln!(self.buf, " {safe:.6}");
    }

    /// Emit a complete histogram series (`_bucket`, `_sum`, `_count`) for a label set.
    pub fn histogram_series(
        &mut self,
        base_name: &str,
        labels: &[(&str, &str)],
        snap: &HistogramSnapshot,
    ) {
        let bucket_name = format!("{base_name}_bucket");
        for (i, &upper) in DEFAULT_LATENCY_BUCKETS.iter().enumerate() {
            let le = format_bucket_bound(upper);
            let mut full_labels: Vec<(&str, &str)> = Vec::with_capacity(labels.len() + 1);
            full_labels.extend_from_slice(labels);
            full_labels.push(("le", &le));
            self.sample_u64(&bucket_name, &full_labels, snap.cumulative_buckets[i]);
        }
        let mut inf_labels: Vec<(&str, &str)> = Vec::with_capacity(labels.len() + 1);
        inf_labels.extend_from_slice(labels);
        inf_labels.push(("le", "+Inf"));
        self.sample_u64(&bucket_name, &inf_labels, snap.count);

        let sum_name = format!("{base_name}_sum");
        self.sample_f64(&sum_name, labels, snap.sum_seconds);

        let count_name = format!("{base_name}_count");
        self.sample_u64(&count_name, labels, snap.count);
    }

    /// Emit standard `lanlock_build_info` and `lanlock_process_start_time_seconds` families.
    pub fn write_common_service_info(
        &mut self,
        service: &str,
        version: &str,
        start_time_unix_secs: u64,
    ) {
        self.family(
            "lanlock_build_info",
            "Build and version metadata for this LAN Lock service.",
            "gauge",
        );
        self.sample_u64(
            "lanlock_build_info",
            &[("service", service), ("version", version)],
            1,
        );
        self.family(
            "lanlock_process_start_time_seconds",
            "Start time of the service process since unix epoch in seconds.",
            "gauge",
        );
        self.sample_u64(
            "lanlock_process_start_time_seconds",
            &[],
            start_time_unix_secs,
        );
    }

    pub fn finish(self) -> String {
        self.buf
    }
}

fn format_bucket_bound(bound: f64) -> String {
    // Emit clean Prometheus bounds like "0.005", "0.1", "1", "10"
    if (bound - bound.round()).abs() < f64::EPSILON {
        format!("{}", bound as u64)
    } else {
        let s = format!("{bound}");
        s
    }
}

/// Parsed Prometheus sample returned by `validate_prometheus_text_004` (used by unit & integration tests).
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedPromSample {
    pub name: String,
    pub labels: Vec<(String, String)>,
    pub value: f64,
}

fn is_valid_metric_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_' || first == ':') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
}

fn is_valid_label_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Strict validator for Prometheus text exposition format 0.0.4 (`SC-023`).
/// Verifies `# HELP` / `# TYPE` directives, valid metric/label identifiers, properly escaped quoted
/// label values, finite numeric sample values, and non-empty trailing newline.
pub fn validate_prometheus_text_004(body: &str) -> Result<Vec<ParsedPromSample>, String> {
    if !body.ends_with('\n') {
        return Err("Prometheus exposition payload must end with a trailing newline".to_string());
    }
    let mut samples = Vec::new();
    let mut declared_types: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();

    for (line_idx, raw_line) in body.lines().enumerate() {
        let lineno = line_idx + 1;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix('#') {
            let trimmed = rest.trim_start();
            if let Some(help_rest) = trimmed.strip_prefix("HELP ") {
                let mut parts = help_rest.splitn(2, ' ');
                let metric = parts.next().unwrap_or("");
                if !is_valid_metric_name(metric) {
                    return Err(format!(
                        "line {lineno}: invalid HELP metric name '{metric}'"
                    ));
                }
            } else if let Some(type_rest) = trimmed.strip_prefix("TYPE ") {
                let mut parts = type_rest.split_whitespace();
                let metric = parts.next().unwrap_or("");
                let kind = parts.next().unwrap_or("");
                if !is_valid_metric_name(metric) {
                    return Err(format!(
                        "line {lineno}: invalid TYPE metric name '{metric}'"
                    ));
                }
                if !matches!(
                    kind,
                    "counter" | "gauge" | "histogram" | "summary" | "untyped"
                ) {
                    return Err(format!("line {lineno}: invalid TYPE kind '{kind}'"));
                }
                if declared_types
                    .insert(metric.to_string(), kind.to_string())
                    .is_some()
                {
                    return Err(format!(
                        "line {lineno}: duplicate TYPE declaration for '{metric}'"
                    ));
                }
            }
            continue;
        }

        // Parse sample: metric_name[{k="v",...}] value [timestamp]
        let (name_and_labels, value_part) = if let Some(open_idx) = line.find('{') {
            // Find matching unescaped closing brace outside quotes
            let bytes = line.as_bytes();
            let mut in_quotes = false;
            let mut escaped = false;
            let mut close_idx = None;
            for (i, &b) in bytes.iter().enumerate().skip(open_idx + 1) {
                if escaped {
                    escaped = false;
                    continue;
                }
                if b == b'\\' && in_quotes {
                    escaped = true;
                    continue;
                }
                if b == b'"' {
                    in_quotes = !in_quotes;
                    continue;
                }
                if b == b'}' && !in_quotes {
                    close_idx = Some(i);
                    break;
                }
            }
            let close = close_idx
                .ok_or_else(|| format!("line {lineno}: unclosed label braces in '{line}'"))?;
            (&line[..=close], line[close + 1..].trim_start())
        } else {
            let mut parts = line.splitn(2, char::is_whitespace);
            let name = parts.next().unwrap_or("");
            let rest = parts.next().unwrap_or("").trim_start();
            (name, rest)
        };

        let (metric_name, labels) = if let Some(open_idx) = name_and_labels.find('{') {
            let name = &name_and_labels[..open_idx];
            let inner = &name_and_labels[open_idx + 1..name_and_labels.len() - 1];
            let parsed_labels = parse_label_pairs(inner, lineno)?;
            (name, parsed_labels)
        } else {
            (name_and_labels, Vec::new())
        };

        if !is_valid_metric_name(metric_name) {
            return Err(format!(
                "line {lineno}: invalid metric name '{metric_name}'"
            ));
        }

        let val_token = value_part
            .split_whitespace()
            .next()
            .ok_or_else(|| format!("line {lineno}: missing sample value"))?;
        let val: f64 = val_token
            .parse()
            .map_err(|_| format!("line {lineno}: invalid numeric value '{val_token}'"))?;
        if !val.is_finite() {
            return Err(format!("line {lineno}: non-finite value '{val_token}'"));
        }

        samples.push(ParsedPromSample {
            name: metric_name.to_string(),
            labels,
            value: val,
        });
    }

    if samples.is_empty() {
        return Err("Prometheus exposition payload contained zero samples".to_string());
    }
    Ok(samples)
}

fn parse_label_pairs(inner: &str, lineno: usize) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    let bytes = inner.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b',') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' {
            i += 1;
        }
        if i >= bytes.len() {
            return Err(format!("line {lineno}: missing '=' in label list"));
        }
        let key = inner[key_start..i].trim();
        if !is_valid_label_name(key) {
            return Err(format!("line {lineno}: invalid label name '{key}'"));
        }
        i += 1; // skip '='
        if i >= bytes.len() || bytes[i] != b'"' {
            return Err(format!("line {lineno}: expected '\"' after label '{key}='"));
        }
        i += 1; // skip opening '"'
        let mut val = String::new();
        let mut closed = false;
        while i < bytes.len() {
            let b = bytes[i];
            if b == b'\\' {
                i += 1;
                if i >= bytes.len() {
                    return Err(format!("line {lineno}: dangling escape in label '{key}'"));
                }
                match bytes[i] {
                    b'\\' => val.push('\\'),
                    b'"' => val.push('"'),
                    b'n' => val.push('\n'),
                    other => {
                        return Err(format!(
                            "line {lineno}: unsupported escape '\\{}' in label '{key}'",
                            other as char
                        ));
                    }
                }
                i += 1;
            } else if b == b'"' {
                closed = true;
                i += 1;
                break;
            } else {
                // Advance full UTF-8 char
                let ch = inner[i..].chars().next().unwrap();
                val.push(ch);
                i += ch.len_utf8();
            }
        }
        if !closed {
            return Err(format!("line {lineno}: unclosed quote for label '{key}'"));
        }
        out.push((key.to_string(), val));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prom_writer_escaping_and_validator_roundtrip() {
        let mut w = PromWriter::new();
        w.write_common_service_info("lanlock-server", "0.1.0", 1_700_000_000);
        w.family(
            "lanlock_test_counter_total",
            "Line 1\nLine 2 with \\ slash",
            "counter",
        );
        w.sample_u64("lanlock_test_counter_total", &[("note", "a\"b\\c\nd")], 42);
        let text = w.finish();
        assert!(text.contains(r#"note="a\"b\\c\nd""#));
        let parsed = validate_prometheus_text_004(&text).expect("must be valid Prometheus 0.0.4");
        assert_eq!(parsed.len(), 3);
        assert_eq!(
            parsed[2].labels[0],
            ("note".to_string(), "a\"b\\c\nd".to_string())
        );
        assert_eq!(parsed[2].value, 42.0);
    }

    #[test]
    fn atomic_histogram_buckets_are_cumulative_and_monotonic() {
        let h = AtomicHistogram::new();
        h.observe_secs(0.002); // <= 0.005
        h.observe_secs(0.05); // <= 0.05
        h.observe_secs(0.75); // <= 1.0
        h.observe_secs(25.0); // > 10.0 (+Inf only)

        let snap = h.snapshot();
        assert_eq!(snap.count, 4);
        assert_eq!(snap.cumulative_buckets[0], 1); // 0.005
        assert_eq!(snap.cumulative_buckets[3], 2); // 0.05
        assert_eq!(snap.cumulative_buckets[7], 3); // 1.0
        assert_eq!(snap.cumulative_buckets[10], 3); // 10.0
        assert!((snap.sum_seconds - 25.802).abs() < 0.001);

        let mut w = PromWriter::new();
        w.family(
            "lanlock_test_duration_seconds",
            "Test latency.",
            "histogram",
        );
        w.histogram_series(
            "lanlock_test_duration_seconds",
            &[("verdict", "allow")],
            &snap,
        );
        let text = w.finish();
        let parsed = validate_prometheus_text_004(&text).expect("valid histogram output");
        // 11 finite buckets + 1 +Inf + 1 _sum + 1 _count = 14 samples
        assert_eq!(parsed.len(), 14);
        let inf = parsed
            .iter()
            .find(|s| {
                s.name.ends_with("_bucket")
                    && s.labels.iter().any(|(k, v)| k == "le" && v == "+Inf")
            })
            .unwrap();
        assert_eq!(inf.value, 4.0);
    }

    #[test]
    fn constant_time_bearer_verification_enforces_exact_match() {
        assert!(verify_metrics_bearer_token(None, None));
        assert!(verify_metrics_bearer_token(
            Some("secret-token-123"),
            Some("Bearer secret-token-123")
        ));
        assert!(!verify_metrics_bearer_token(Some("secret-token-123"), None));
        assert!(!verify_metrics_bearer_token(
            Some("secret-token-123"),
            Some("Basic secret-token-123")
        ));
        assert!(!verify_metrics_bearer_token(
            Some("secret-token-123"),
            Some("Bearer secret-token-124")
        ));
        assert!(!verify_metrics_bearer_token(
            Some("secret-token-123"),
            Some("Bearer ")
        ));
    }

    #[test]
    fn metrics_config_rejects_partial_tls_and_missing_env_token() {
        let addr: SocketAddr = "127.0.0.1:9108".parse().unwrap();
        let err = MetricsListenerConfig::from_cli_args(
            addr,
            Some("LANLOCK_TEST_NONEXISTENT_METRICS_TOKEN_VAR"),
            None,
            None,
        )
        .err()
        .expect("missing env var must fail");
        assert!(matches!(
            err,
            MetricsConfigError::MissingOrEmptyAuthToken(_)
        ));

        let err2 = MetricsListenerConfig::from_cli_args(
            addr,
            None,
            Some(Path::new("/tmp/cert.pem")),
            None,
        )
        .err()
        .expect("partial TLS must fail");
        assert!(matches!(err2, MetricsConfigError::PartialTlsConfig));
    }

    #[test]
    fn signal_key_maps_deterministically_to_bounded_signal_class() {
        assert_eq!(
            SignalClass::from(SignalKey::DmiProductUuid),
            SignalClass::HardwareIdentity
        );
        assert_eq!(
            SignalClass::from(SignalKey::GatewayMac),
            SignalClass::LanTopology
        );
        assert_eq!(
            SignalClass::from(SignalKey::DnsResolver),
            SignalClass::LanTopology
        );
        assert_eq!(SignalClass::from(SignalKey::LanSubnet), SignalClass::Subnet);
        assert_eq!(
            SignalClass::from(SignalKey::NtpServer),
            SignalClass::NtpTime
        );
        assert_eq!(
            SignalClass::from(SignalKey::PublicAsn),
            SignalClass::ExternalNetwork
        );
        assert_eq!(
            SignalClass::from(SignalKey::CanaryState),
            SignalClass::BeaconCanary
        );
    }
}
