//! LAN Lock Server Terminal User Interface (TUI) library (`US2`, `FR-047`, `SC-021`).
//!
//! Supports hybrid management operation:
//! - **Local-Direct Mode** (default): uses `LocalManagementService` directly against the
//!   server's SQLite WAL store over SSH or serial console (works even when Web UI is disabled).
//! - **Remote HTTPS Mode** (optional): uses `RemoteManagementService` over `rustls` HTTPS
//!   with strict leaf-certificate SHA-256 DER fingerprint pinning (`U2`) or custom CA bundle.

pub mod app;
pub mod ui;

use std::{
    fs,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use lanlock_core::{
    appliance::{WatchdogPairingConfig, WatchdogStatusSnapshot},
    model::{
        AttestationPolicy, ClientIdentity, ClientStatus, PanicScope, PanicStateRecord,
        RegisteredBeaconRelay,
    },
};
use lanlock_server::{
    backup::BackupVerifySummary,
    health::BeaconHealthStatus,
    management::{
        AuditViewResponse, AuthSessionInfo, BoxFuture, ClientBaselinePatch, DashboardSnapshot,
        IssueTokenRequest, IssueTokenResponse, ManagementError, PanicActionRequest,
        ServerManagementService, UpsertBeaconRequest,
    },
};
use rustls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
    DigitallySignedStruct, SignatureScheme,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Compute the lowercase 64-hex SHA-256 digest of a DER-encoded X.509 certificate.
pub fn cert_der_sha256_hex(der: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(der);
    hex::encode(h.finalize())
}

/// Safe-Rust custom `rustls::client::danger::ServerCertVerifier` enforcing exact leaf
/// certificate SHA-256 DER digest pinning (`U2`, zero `danger_accept_invalid_certs`).
#[derive(Debug)]
struct PinnedSha256CertVerifier {
    expected_sha256_hex: String,
    crypto_provider: Arc<rustls::crypto::CryptoProvider>,
}

impl PinnedSha256CertVerifier {
    fn new(expected_sha256_hex: String) -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let norm = expected_sha256_hex
            .trim()
            .trim_start_matches("SHA256:")
            .trim_start_matches("sha256:")
            .replace(':', "")
            .to_ascii_lowercase();
        Self {
            expected_sha256_hex: norm,
            crypto_provider: Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        }
    }
}

impl ServerCertVerifier for PinnedSha256CertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let observed = cert_der_sha256_hex(end_entity.as_ref());
        if observed == self.expected_sha256_hex {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Other(rustls::OtherError(Arc::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "TLS leaf SHA-256 fingerprint mismatch: expected {}, got {observed}",
                        self.expected_sha256_hex
                    ),
                )))),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.crypto_provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.crypto_provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.crypto_provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Remote TLS/HTTPS implementation of `ServerManagementService` targeting `/api/v1/mgmt/*` (`FR-047`, `U2`).
pub struct RemoteManagementService {
    base_url: String,
    http: reqwest::Client,
    session_token: Mutex<Option<String>>,
}

impl RemoteManagementService {
    pub fn new(
        base_url: String,
        server_fingerprint_sha256: Option<String>,
        ca_bundle_pem: Option<&Path>,
    ) -> Result<Self, ManagementError> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let trimmed = base_url.trim().trim_end_matches('/').to_string();
        if !trimmed.starts_with("https://") {
            return Err(ManagementError::Validation(
                "remote TUI URL MUST use https://".to_string(),
            ));
        }

        let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(10));
        if let Some(fp) = server_fingerprint_sha256 {
            let clean = fp
                .trim()
                .trim_start_matches("SHA256:")
                .trim_start_matches("sha256:")
                .replace(':', "");
            if clean.len() != 64 || hex::decode(&clean).is_err() {
                return Err(ManagementError::Validation(
                    "server-fingerprint must be a 64-hex SHA-256 certificate digest".to_string(),
                ));
            }
            let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .map_err(|e| ManagementError::Internal(format!("TLS protocol config error: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedSha256CertVerifier::new(clean)))
            .with_no_client_auth();
            builder = builder.use_preconfigured_tls(tls_cfg);
        } else if let Some(ca_path) = ca_bundle_pem {
            let pem = fs::read(ca_path).map_err(|e| {
                ManagementError::Validation(format!("failed reading CA bundle: {e}"))
            })?;
            let cert = reqwest::Certificate::from_pem(&pem)
                .map_err(|e| ManagementError::Validation(format!("invalid CA PEM: {e}")))?;
            builder = builder.add_root_certificate(cert);
        }

        let http = builder
            .build()
            .map_err(|e| ManagementError::Internal(format!("TLS client build failed: {e}")))?;
        Ok(Self {
            base_url: trimmed,
            http,
            session_token: Mutex::new(None),
        })
    }

    fn bearer(&self) -> Result<String, ManagementError> {
        self.session_token
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| ManagementError::Unauthorized("not logged in".to_string()))
    }

    async fn decode_response<T: for<'de> Deserialize<'de>>(
        resp: reqwest::Response,
    ) -> Result<T, ManagementError> {
        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| ManagementError::Internal(e.to_string()))?;
        if status.is_success() {
            return serde_json::from_slice(&bytes)
                .map_err(|e| ManagementError::Internal(format!("bad JSON response: {e}")));
        }
        #[derive(Deserialize)]
        struct ErrBody {
            error: String,
            lockout_secs: Option<u64>,
        }
        let parsed = serde_json::from_slice::<ErrBody>(&bytes).ok();
        let msg = parsed
            .as_ref()
            .map(|e| e.error.clone())
            .unwrap_or_else(|| format!("HTTP {status}"));
        match status.as_u16() {
            401 => Err(ManagementError::Unauthorized(msg)),
            429 => Err(ManagementError::LockedOut(
                parsed.and_then(|e| e.lockout_secs).unwrap_or(60),
            )),
            404 => Err(ManagementError::NotFound(msg)),
            412 => Err(ManagementError::ConfirmationRequired(msg)),
            400 => Err(ManagementError::Validation(msg)),
            _ => Err(ManagementError::Internal(msg)),
        }
    }

    async fn get_json<T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
    ) -> Result<T, ManagementError> {
        let tok = self.bearer()?;
        let resp = self
            .http
            .get(format!("{}{path}", self.base_url))
            .header("authorization", format!("Bearer {tok}"))
            .send()
            .await
            .map_err(|e| ManagementError::Internal(format!("HTTPS request failed: {e}")))?;
        Self::decode_response(resp).await
    }

    async fn post_json<B: Serialize, T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        body: &B,
        auth: bool,
    ) -> Result<T, ManagementError> {
        let raw = serde_json::to_vec(body).map_err(|e| ManagementError::Internal(e.to_string()))?;
        let mut req = self
            .http
            .post(format!("{}{path}", self.base_url))
            .header("content-type", "application/json")
            .body(raw);
        if auth {
            let tok = self.bearer()?;
            req = req.header("authorization", format!("Bearer {tok}"));
        }
        let resp = req
            .send()
            .await
            .map_err(|e| ManagementError::Internal(format!("HTTPS request failed: {e}")))?;
        Self::decode_response(resp).await
    }
}

#[derive(Serialize)]
struct RemoteLoginReq<'a> {
    username: &'a str,
    password: &'a str,
    totp_code: Option<&'a str>,
}

#[derive(Serialize)]
struct RemoteStatusReq {
    status: ClientStatus,
}

#[derive(Serialize)]
struct RemotePolicyReq<'a> {
    policy: AttestationPolicy,
    confirmation_phrase: Option<&'a str>,
}

#[derive(Serialize)]
struct RemoteBackupExportReq<'a> {
    passphrase: &'a str,
}

#[derive(Serialize)]
struct RemoteEsp32ExportReq<'a> {
    passphrase: &'a str,
    client_ids: Option<Vec<Uuid>>,
}

#[derive(Serialize)]
struct RemoteBackupVerifyReq<'a> {
    archive_b64: String,
    passphrase: &'a str,
}

#[derive(Deserialize)]
struct RemoteBlobResp {
    data_b64: String,
}

#[derive(Serialize)]
struct RemoteClearPanicReq {
    scope: PanicScope,
}

#[derive(Deserialize)]
struct RemoteOkResp {
    #[allow(dead_code)]
    ok: bool,
}

impl ServerManagementService for RemoteManagementService {
    fn authenticate<'a>(
        &'a self,
        username: &'a str,
        password: &'a str,
        totp_code: Option<&'a str>,
        _client_origin: &'a str,
    ) -> BoxFuture<'a, Result<AuthSessionInfo, ManagementError>> {
        Box::pin(async move {
            let info: AuthSessionInfo = self
                .post_json(
                    "/api/v1/mgmt/login",
                    &RemoteLoginReq {
                        username,
                        password,
                        totp_code,
                    },
                    false,
                )
                .await?;
            *self.session_token.lock().unwrap() = Some(info.session_token.clone());
            Ok(info)
        })
    }

    fn dashboard_snapshot<'a>(
        &'a self,
    ) -> BoxFuture<'a, Result<DashboardSnapshot, ManagementError>> {
        Box::pin(async move { self.get_json("/api/v1/mgmt/dashboard").await })
    }

    fn list_clients<'a>(&'a self) -> BoxFuture<'a, Result<Vec<ClientIdentity>, ManagementError>> {
        Box::pin(async move { self.get_json("/api/v1/mgmt/clients").await })
    }

    fn issue_enrollment_token<'a>(
        &'a self,
        _actor: &'a str,
        req: IssueTokenRequest,
    ) -> BoxFuture<'a, Result<IssueTokenResponse, ManagementError>> {
        Box::pin(async move { self.post_json("/api/v1/mgmt/tokens", &req, true).await })
    }

    fn set_client_status<'a>(
        &'a self,
        _actor: &'a str,
        client_id: Uuid,
        status: ClientStatus,
    ) -> BoxFuture<'a, Result<ClientIdentity, ManagementError>> {
        Box::pin(async move {
            self.post_json(
                &format!("/api/v1/mgmt/clients/{client_id}/status"),
                &RemoteStatusReq { status },
                true,
            )
            .await
        })
    }

    fn update_client_baseline<'a>(
        &'a self,
        _actor: &'a str,
        client_id: Uuid,
        patch: ClientBaselinePatch,
    ) -> BoxFuture<'a, Result<ClientIdentity, ManagementError>> {
        Box::pin(async move {
            self.post_json(
                &format!("/api/v1/mgmt/clients/{client_id}/baseline"),
                &patch,
                true,
            )
            .await
        })
    }

    fn list_policies<'a>(
        &'a self,
    ) -> BoxFuture<'a, Result<Vec<AttestationPolicy>, ManagementError>> {
        Box::pin(async move { self.get_json("/api/v1/mgmt/policies").await })
    }

    fn upsert_policy<'a>(
        &'a self,
        _actor: &'a str,
        policy: AttestationPolicy,
        confirmation_phrase: Option<&'a str>,
    ) -> BoxFuture<'a, Result<AttestationPolicy, ManagementError>> {
        Box::pin(async move {
            self.post_json(
                "/api/v1/mgmt/policies",
                &RemotePolicyReq {
                    policy,
                    confirmation_phrase,
                },
                true,
            )
            .await
        })
    }

    fn list_audits<'a>(
        &'a self,
        limit: usize,
    ) -> BoxFuture<'a, Result<AuditViewResponse, ManagementError>> {
        Box::pin(async move {
            self.get_json(&format!("/api/v1/mgmt/audit?limit={limit}"))
                .await
        })
    }

    fn list_beacons<'a>(
        &'a self,
    ) -> BoxFuture<'a, Result<Vec<RegisteredBeaconRelay>, ManagementError>> {
        Box::pin(async move { self.get_json("/api/v1/mgmt/beacons").await })
    }

    fn upsert_beacon<'a>(
        &'a self,
        _actor: &'a str,
        req: UpsertBeaconRequest,
    ) -> BoxFuture<'a, Result<RegisteredBeaconRelay, ManagementError>> {
        Box::pin(async move { self.post_json("/api/v1/mgmt/beacons", &req, true).await })
    }

    fn remove_beacon<'a>(
        &'a self,
        _actor: &'a str,
        beacon_id: &'a str,
    ) -> BoxFuture<'a, Result<(), ManagementError>> {
        Box::pin(async move {
            let tok = self.bearer()?;
            let resp = self
                .http
                .delete(format!("{}/api/v1/mgmt/beacons/{beacon_id}", self.base_url))
                .header("authorization", format!("Bearer {tok}"))
                .send()
                .await
                .map_err(|e| ManagementError::Internal(format!("HTTPS delete failed: {e}")))?;
            let _: RemoteOkResp = Self::decode_response(resp).await?;
            Ok(())
        })
    }

    fn probe_beacons<'a>(
        &'a self,
        beacon_id: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Vec<BeaconHealthStatus>, ManagementError>> {
        Box::pin(async move {
            let path = match beacon_id {
                Some(id) => format!("/api/v1/mgmt/beacons/{id}/probe"),
                None => "/api/v1/mgmt/beacons/probe".to_string(),
            };
            self.post_json(&path, &serde_json::json!({}), true).await
        })
    }

    fn update_watchdog_pairing<'a>(
        &'a self,
        _actor: &'a str,
        cfg: WatchdogPairingConfig,
    ) -> BoxFuture<'a, Result<WatchdogStatusSnapshot, ManagementError>> {
        Box::pin(async move {
            self.post_json("/api/v1/mgmt/watchdog/pairing", &cfg, true)
                .await
        })
    }

    fn export_backup<'a>(
        &'a self,
        _actor: &'a str,
        passphrase: &'a str,
    ) -> BoxFuture<'a, Result<Vec<u8>, ManagementError>> {
        Box::pin(async move {
            let resp: RemoteBlobResp = self
                .post_json(
                    "/api/v1/mgmt/backup/export",
                    &RemoteBackupExportReq { passphrase },
                    true,
                )
                .await?;
            B64.decode(resp.data_b64)
                .map_err(|e| ManagementError::Internal(e.to_string()))
        })
    }

    fn verify_backup<'a>(
        &'a self,
        archive_bytes: &'a [u8],
        passphrase: &'a str,
    ) -> BoxFuture<'a, Result<BackupVerifySummary, ManagementError>> {
        Box::pin(async move {
            self.post_json(
                "/api/v1/mgmt/backup/verify",
                &RemoteBackupVerifyReq {
                    archive_b64: B64.encode(archive_bytes),
                    passphrase,
                },
                true,
            )
            .await
        })
    }

    fn export_esp32_bundle<'a>(
        &'a self,
        _actor: &'a str,
        passphrase: &'a str,
        filter_client_ids: Option<Vec<Uuid>>,
    ) -> BoxFuture<'a, Result<Vec<u8>, ManagementError>> {
        Box::pin(async move {
            let resp: RemoteBlobResp = self
                .post_json(
                    "/api/v1/mgmt/esp32/export",
                    &RemoteEsp32ExportReq {
                        passphrase,
                        client_ids: filter_client_ids,
                    },
                    true,
                )
                .await?;
            B64.decode(resp.data_b64)
                .map_err(|e| ManagementError::Internal(e.to_string()))
        })
    }

    fn activate_panic<'a>(
        &'a self,
        _actor: &'a str,
        req: PanicActionRequest,
    ) -> BoxFuture<'a, Result<PanicStateRecord, ManagementError>> {
        Box::pin(async move {
            self.post_json("/api/v1/mgmt/panic/activate", &req, true)
                .await
        })
    }

    fn clear_panic<'a>(
        &'a self,
        _actor: &'a str,
        scope: PanicScope,
    ) -> BoxFuture<'a, Result<PanicStateRecord, ManagementError>> {
        Box::pin(async move {
            self.post_json(
                "/api/v1/mgmt/panic/clear",
                &RemoteClearPanicReq { scope },
                true,
            )
            .await
        })
    }
}
