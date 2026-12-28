use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Algorithm, Argon2, Params, Version,
};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use hmac::{Hmac, Mac};
use lanlock_core::appliance::SessionSecurityConfig;
use lanlock_proto::crypto::Secret32;
use rand_core::{OsRng, RngCore};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

type HmacSha1 = Hmac<Sha1>;

/// OWASP low-memory Argon2id parameters tuned for Raspberry Pi Zero (512 MB RAM):
/// 19 MiB memory, 2 iterations, 1 lane.
pub const ARGON2_M_KIB: u32 = 19_456;
pub const ARGON2_T_COST: u32 = 2;
pub const ARGON2_P_COST: u32 = 1;
pub const MIN_ADMIN_PASSWORD_LEN: usize = 12;

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("password must be at least {MIN_ADMIN_PASSWORD_LEN} characters long")]
    WeakPassword,
    #[error("password hashing failed: {0}")]
    HashError(String),
    #[error("TOTP encryption/decryption failed")]
    TotpCrypto,
    #[error("invalid Base32 TOTP secret")]
    InvalidBase32,
}

fn pi_zero_argon2() -> Argon2<'static> {
    let params = Params::new(ARGON2_M_KIB, ARGON2_T_COST, ARGON2_P_COST, Some(32))
        .expect("valid static Argon2id parameters");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// Derive a 32-byte key from a passphrase + salt using Pi Zero-safe Argon2id.
pub fn derive_key_argon2id(
    passphrase: &[u8],
    salt: &[u8],
    m_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Secret32, AuthError> {
    let params = Params::new(m_kib, t_cost, p_cost, Some(32))
        .map_err(|e| AuthError::HashError(e.to_string()))?;
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    a2.hash_password_into(passphrase, salt, out.as_mut())
        .map_err(|e| AuthError::HashError(e.to_string()))?;
    Ok(Secret32::new(*out))
}

/// Hash an operator-chosen strong password into an Argon2id PHC string (`FR-025`).
pub fn hash_admin_password(password: &str) -> Result<String, AuthError> {
    if password.len() < MIN_ADMIN_PASSWORD_LEN {
        return Err(AuthError::WeakPassword);
    }
    let salt = SaltString::generate(&mut OsRng);
    pi_zero_argon2()
        .hash_password(password.as_bytes(), &salt)
        .map(|ph| ph.to_string())
        .map_err(|e| AuthError::HashError(e.to_string()))
}

/// Constant-time verification of a candidate password against an Argon2id PHC hash.
pub fn verify_admin_password(password: &str, phc_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    pi_zero_argon2()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

// ---------- RFC 6238 TOTP 2FA (HMAC-SHA1, 6 digits, 30s step, ±1 step window) ----------

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn encode_base32_nopad(data: &[u8]) -> String {
    let mut out = String::new();
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for &b in data {
        buf = (buf << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buf >> bits) & 0x1F) as usize;
            out.push(BASE32_ALPHABET[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buf << (5 - bits)) & 0x1F) as usize;
        out.push(BASE32_ALPHABET[idx] as char);
    }
    out
}

pub fn decode_base32_nopad(s: &str) -> Result<Zeroizing<Vec<u8>>, AuthError> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for ch in s.trim().chars() {
        if ch == '=' || ch == ' ' || ch == '-' {
            continue;
        }
        let u = ch.to_ascii_uppercase() as u8;
        let val = match u {
            b'A'..=b'Z' => (u - b'A') as u32,
            b'2'..=b'7' => (u - b'2' + 26) as u32,
            _ => return Err(AuthError::InvalidBase32),
        };
        buf = (buf << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Ok(Zeroizing::new(out))
}

/// Generate a fresh 160-bit (20-byte) TOTP secret.
pub fn generate_totp_secret() -> Zeroizing<[u8; 20]> {
    let mut secret = Zeroizing::new([0u8; 20]);
    OsRng.fill_bytes(secret.as_mut());
    secret
}

/// Build an authenticator-app provisioning URI (`otpauth://totp/...`).
pub fn totp_provisioning_uri(issuer: &str, username: &str, secret: &[u8]) -> String {
    let b32 = encode_base32_nopad(secret);
    format!("otpauth://totp/{issuer}:{username}?secret={b32}&issuer={issuer}&algorithm=SHA1&digits=6&period=30")
}

/// Compute 6-digit RFC 6238 TOTP code for a specific 30-second counter `step`.
pub fn totp_code_for_step(secret: &[u8], step: u64) -> String {
    let mut mac = <HmacSha1 as Mac>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0F) as usize;
    let bin_code: u32 = ((digest[offset] as u32 & 0x7F) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | (digest[offset + 3] as u32);
    format!("{:06}", bin_code % 1_000_000)
}

/// Verify a 6-digit TOTP code against `unix_secs` with ±1 step (±30s) clock-skew tolerance.
pub fn verify_totp_code_at(secret: &[u8], code: &str, unix_secs: u64) -> bool {
    let trimmed = code.trim();
    if trimmed.len() != 6 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let step = unix_secs / 30;
    for candidate_step in [step.saturating_sub(1), step, step.saturating_add(1)] {
        let expected = totp_code_for_step(secret, candidate_step);
        // Constant-time byte comparison
        let mut diff = 0u8;
        for (a, b) in expected.bytes().zip(trimmed.bytes()) {
            diff |= a ^ b;
        }
        if diff == 0 {
            return true;
        }
    }
    false
}

pub fn verify_totp_code_now(secret: &[u8], code: &str) -> bool {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    verify_totp_code_at(secret, code, now)
}

pub fn encrypt_totp_secret(
    storage_key: &Secret32,
    secret: &[u8],
) -> Result<(Vec<u8>, [u8; 12]), AuthError> {
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let cipher = ChaCha20Poly1305::new(storage_key.as_bytes().into());
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: secret,
                aad: b"lanlock-totp-v1",
            },
        )
        .map_err(|_| AuthError::TotpCrypto)?;
    Ok((ct, nonce))
}

pub fn decrypt_totp_secret(
    storage_key: &Secret32,
    ct: &[u8],
    nonce: &[u8; 12],
) -> Result<Zeroizing<Vec<u8>>, AuthError> {
    let cipher = ChaCha20Poly1305::new(storage_key.as_bytes().into());
    let pt = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ct,
                aad: b"lanlock-totp-v1",
            },
        )
        .map_err(|_| AuthError::TotpCrypto)?;
    Ok(Zeroizing::new(pt))
}

// ---------- In-Memory Web Session Store (Zero SD-Card Churn) ----------

#[derive(Debug, Clone)]
pub struct ActiveSession {
    pub username: String,
    pub csrf_token: String,
    pub created_at: Instant,
    pub last_seen_at: Instant,
}

#[derive(Default)]
pub struct WebSessionStore {
    sessions: Mutex<HashMap<[u8; 32], ActiveSession>>,
}

impl WebSessionStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn hash_cookie(raw_hex: &str) -> Option<[u8; 32]> {
        let raw = hex::decode(raw_hex.trim()).ok()?;
        if raw.len() != 32 {
            return None;
        }
        let mut h = Sha256::new();
        h.update(b"lanlock-web-session-v1:");
        h.update(&raw);
        let d = h.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&d);
        Some(out)
    }

    /// Create a fresh session, returning `(raw_cookie_hex, csrf_token)`.
    pub fn create(&self, username: &str) -> (Zeroizing<String>, String) {
        let mut cookie_bytes = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(cookie_bytes.as_mut());
        let cookie_hex = Zeroizing::new(hex::encode(cookie_bytes.as_ref()));
        let hash = Self::hash_cookie(&cookie_hex).expect("valid 32-byte hex");

        let mut csrf_bytes = [0u8; 24];
        OsRng.fill_bytes(&mut csrf_bytes);
        let csrf_token = hex::encode(csrf_bytes);

        let now = Instant::now();
        let mut guard = self.sessions.lock().expect("session mutex poisoned");
        guard.insert(
            hash,
            ActiveSession {
                username: username.to_string(),
                csrf_token: csrf_token.clone(),
                created_at: now,
                last_seen_at: now,
            },
        );
        (cookie_hex, csrf_token)
    }

    /// Validate a session cookie against idle & absolute max lifetime, updating `last_seen_at`.
    pub fn validate(&self, cookie_hex: &str, cfg: &SessionSecurityConfig) -> Option<ActiveSession> {
        let hash = Self::hash_cookie(cookie_hex)?;
        let now = Instant::now();
        let idle_limit = Duration::from_secs(cfg.idle_timeout_secs);
        let max_limit = Duration::from_secs(cfg.max_lifetime_secs);

        let mut guard = self.sessions.lock().expect("session mutex poisoned");
        guard.retain(|_, s| {
            now.saturating_duration_since(s.last_seen_at) <= idle_limit
                && now.saturating_duration_since(s.created_at) <= max_limit
        });
        let session = guard.get_mut(&hash)?;
        session.last_seen_at = now;
        Some(session.clone())
    }

    pub fn revoke(&self, cookie_hex: &str) {
        if let Some(hash) = Self::hash_cookie(cookie_hex) {
            self.sessions
                .lock()
                .expect("session mutex poisoned")
                .remove(&hash);
        }
    }

    pub fn revoke_all(&self) {
        self.sessions
            .lock()
            .expect("session mutex poisoned")
            .clear();
    }
}

// ---------- Brute-Force Login Throttle & Lockout (`FR-031`, `SC-013`) ----------

#[derive(Default)]
struct ThrottleEntry {
    failures: u32,
    locked_until: Option<Instant>,
}

#[derive(Default)]
pub struct LoginThrottleState {
    entries: Mutex<HashMap<String, ThrottleEntry>>,
}

impl LoginThrottleState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `Err(remaining_lockout_secs)` if the key is currently locked out.
    pub fn check(&self, key: &str) -> Result<(), u64> {
        let mut guard = self.entries.lock().expect("throttle mutex poisoned");
        let now = Instant::now();
        if let Some(entry) = guard.get_mut(key) {
            if let Some(until) = entry.locked_until {
                if now < until {
                    return Err(until.saturating_duration_since(now).as_secs().max(1));
                }
                entry.locked_until = None;
                entry.failures = 0;
            }
        }
        Ok(())
    }

    /// Record a failed login attempt; returns `Some(lockout_secs)` when the threshold is crossed.
    pub fn record_failure(&self, key: &str, cfg: &SessionSecurityConfig) -> Option<u64> {
        let mut guard = self.entries.lock().expect("throttle mutex poisoned");
        let now = Instant::now();
        let entry = guard.entry(key.to_string()).or_default();
        if let Some(until) = entry.locked_until {
            if now < until {
                return Some(until.saturating_duration_since(now).as_secs().max(1));
            }
            entry.locked_until = None;
            entry.failures = 0;
        }
        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= cfg.max_failed_logins {
            entry.locked_until = Some(now + Duration::from_secs(cfg.lockout_duration_secs));
            Some(cfg.lockout_duration_secs)
        } else {
            None
        }
    }

    pub fn record_success(&self, key: &str) {
        self.entries
            .lock()
            .expect("throttle mutex poisoned")
            .remove(key);
    }

    pub fn clear_all(&self) {
        self.entries
            .lock()
            .expect("throttle mutex poisoned")
            .clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2_password_hash_verify_and_weak_rejection() {
        assert!(hash_admin_password("short").is_err());
        let h = hash_admin_password("Correct-Horse-Battery-Staple-99!").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_admin_password(
            "Correct-Horse-Battery-Staple-99!",
            &h
        ));
        assert!(!verify_admin_password("Wrong-Password-12345!", &h));
    }

    #[test]
    fn totp_roundtrip_skew_window_and_encryption() {
        let secret = generate_totp_secret();
        let b32 = encode_base32_nopad(secret.as_ref());
        let decoded = decode_base32_nopad(&b32).unwrap();
        assert_eq!(decoded.as_slice(), secret.as_ref());

        let uri = totp_provisioning_uri("LANLock", "admin", secret.as_ref());
        assert!(uri.starts_with("otpauth://totp/LANLock:admin?secret="));

        let t = 1_766_000_000u64;
        let code_now = totp_code_for_step(secret.as_ref(), t / 30);
        let code_prev = totp_code_for_step(secret.as_ref(), (t / 30) - 1);
        let code_old = totp_code_for_step(secret.as_ref(), (t / 30) - 5);
        assert!(verify_totp_code_at(secret.as_ref(), &code_now, t));
        assert!(verify_totp_code_at(secret.as_ref(), &code_prev, t));
        assert!(!verify_totp_code_at(secret.as_ref(), &code_old, t));

        let key = Secret32::new([42u8; 32]);
        let (ct, nonce) = encrypt_totp_secret(&key, secret.as_ref()).unwrap();
        let pt = decrypt_totp_secret(&key, &ct, &nonce).unwrap();
        assert_eq!(pt.as_slice(), secret.as_ref());
    }

    #[test]
    fn strict_throttle_locks_out_at_3_failures_and_clears() {
        let cfg = SessionSecurityConfig::strict();
        assert_eq!(cfg.idle_timeout_secs, 900);
        assert_eq!(cfg.max_lifetime_secs, 3600);
        assert_eq!(cfg.max_failed_logins, 3);
        assert_eq!(cfg.lockout_duration_secs, 1800);

        let throttle = LoginThrottleState::new();
        assert!(throttle.check("ip:10.0.0.5").is_ok());
        assert!(throttle.record_failure("ip:10.0.0.5", &cfg).is_none());
        assert!(throttle.record_failure("ip:10.0.0.5", &cfg).is_none());
        assert_eq!(throttle.record_failure("ip:10.0.0.5", &cfg), Some(1800));
        assert!(throttle.check("ip:10.0.0.5").is_err());

        throttle.clear_all();
        assert!(throttle.check("ip:10.0.0.5").is_ok());
    }
}
