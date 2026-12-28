use std::path::Path;

use reqwest::Certificate;
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

use crate::breakglass::detect_envelope_format;

#[derive(Debug, Error)]
pub enum EscrowError {
    #[error("escrow URL must use https:// (got {0})")]
    InsecureUrl(String),
    #[error("refusing to upload unencrypted break-glass archive over network")]
    UnencryptedArchive,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TLS CA configuration error: {0}")]
    TlsConfig(String),
    #[error("HTTP transport error: {0}")]
    Http(String),
    #[error("escrow server rejected upload with HTTP {status}: {body}")]
    Rejected { status: u16, body: String },
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EscrowUploadReceipt {
    pub endpoint_url: String,
    pub http_status: u16,
    pub archive_sha256: String,
    pub recovery_fingerprint: String,
    pub envelope_format: String,
    pub bytes_uploaded: usize,
}

#[derive(Debug, Clone)]
pub struct EscrowUploadOptions<'a> {
    pub endpoint_url: &'a str,
    pub client_id: Uuid,
    pub recovery_fingerprint: &'a str,
    pub bearer_token: Option<&'a str>,
    pub ca_bundle_pem_path: Option<&'a Path>,
    /// Internal test-only override allowing loopback `http://127.0.0.1` mock servers.
    /// Production CLI callers always keep this `false` (`FR-036`).
    pub allow_insecure_loopback_http: bool,
}

fn build_target_url(base: &str, client_id: Uuid, fingerprint: &str) -> String {
    if base.ends_with('/') {
        format!("{base}{client_id}-{fingerprint}.llbg")
    } else {
        base.to_string()
    }
}

fn validate_url(url: &str, allow_insecure_loopback_http: bool) -> Result<(), EscrowError> {
    if url.starts_with("https://") {
        return Ok(());
    }
    if allow_insecure_loopback_http
        && (url.starts_with("http://127.0.0.1:") || url.starts_with("http://[::1]:"))
    {
        return Ok(());
    }
    Err(EscrowError::InsecureUrl(url.to_string()))
}

/// Upload an encrypted `.llbg` (`LANLOCKBG1` or `LANLOCKBG2`) Break-Glass Emergency Recovery
/// Package to an authenticated HTTPS escrow endpoint (`FR-036`).
pub async fn escrow_upload_https(
    archive_path: &Path,
    opts: &EscrowUploadOptions<'_>,
) -> Result<EscrowUploadReceipt, EscrowError> {
    validate_url(opts.endpoint_url, opts.allow_insecure_loopback_http)?;

    let bytes = std::fs::read(archive_path)?;
    let envelope_format = detect_envelope_format(&bytes)
        .ok_or(EscrowError::UnencryptedArchive)?
        .to_string();

    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let archive_sha256 = hex::encode(hasher.finalize());

    let mut builder = reqwest::Client::builder().timeout(std::time::Duration::from_secs(30));
    if let Some(ca_path) = opts.ca_bundle_pem_path {
        let pem = std::fs::read(ca_path)?;
        let cert = Certificate::from_pem(&pem)
            .map_err(|e| EscrowError::TlsConfig(format!("{}: {e}", ca_path.display())))?;
        builder = builder.add_root_certificate(cert);
    }
    let client = builder
        .build()
        .map_err(|e| EscrowError::TlsConfig(e.to_string()))?;

    let target_url = build_target_url(opts.endpoint_url, opts.client_id, opts.recovery_fingerprint);
    let mut req = client
        .put(&target_url)
        .header("content-type", "application/octet-stream")
        .header("x-lanlock-client-id", opts.client_id.to_string())
        .header("x-lanlock-recovery-fingerprint", opts.recovery_fingerprint)
        .header("x-lanlock-archive-sha256", &archive_sha256)
        .header("x-lanlock-envelope-format", &envelope_format)
        .body(bytes.clone());

    if let Some(tok) = opts.bearer_token {
        if !tok.trim().is_empty() {
            req = req.header("authorization", format!("Bearer {}", tok.trim()));
        }
    }

    let resp = req
        .send()
        .await
        .map_err(|e| EscrowError::Http(e.to_string()))?;
    let status = resp.status().as_u16();
    if !resp.status().is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(EscrowError::Rejected { status, body });
    }

    Ok(EscrowUploadReceipt {
        endpoint_url: target_url,
        http_status: status,
        archive_sha256,
        recovery_fingerprint: opts.recovery_fingerprint.to_string(),
        envelope_format,
        bytes_uploaded: bytes.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn escrow_rejects_plaintext_http_and_unencrypted_archives() {
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("plain.tar.gz");
        std::fs::write(&plain, b"not-an-encrypted-llbg-envelope").unwrap();

        let opts_http = EscrowUploadOptions {
            endpoint_url: "http://escrow.example.com/upload",
            client_id: Uuid::new_v4(),
            recovery_fingerprint: "ABCDEF",
            bearer_token: None,
            ca_bundle_pem_path: None,
            allow_insecure_loopback_http: false,
        };
        assert!(matches!(
            escrow_upload_https(&plain, &opts_http).await,
            Err(EscrowError::InsecureUrl(_))
        ));

        let opts_https = EscrowUploadOptions {
            endpoint_url: "https://escrow.example.com/upload",
            ..opts_http
        };
        assert!(matches!(
            escrow_upload_https(&plain, &opts_https).await,
            Err(EscrowError::UnencryptedArchive)
        ));
    }
}
