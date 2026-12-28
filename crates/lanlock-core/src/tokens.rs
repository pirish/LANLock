use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const DEFAULT_ENROLLMENT_TOKEN_TTL: Duration = Duration::from_secs(900);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenScope {
    Enroll,
    Rotate(Uuid),
    Revoke(Uuid),
    /// Authenticated panic arm/clear and client re-authorization (`FR-023`).
    PanicAdmin,
    /// Authenticated per-client duress/policy update (`FR-018`).
    PolicyAdmin,
    /// Authenticated audit log export (`FR-022`).
    AuditRead,
}

struct StoredToken {
    scope: TokenScope,
    created: Instant,
    ttl: Duration,
    reusable: bool,
}

/// Monotonic SHA-256-hashed admin & enrollment token store (`FR-015`, `FR-018`, `FR-023`).
/// Raw bearer tokens are never persisted after issuance. Single-use tokens are consumed atomically
/// on first valid use; bounded session tokens (e.g. `PanicAdmin` / `AuditRead`) remain valid until TTL.
#[derive(Default)]
pub struct EnrollmentTokenStore {
    tokens: Mutex<HashMap<[u8; 32], StoredToken>>,
}

impl EnrollmentTokenStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn hash_token(raw_bytes: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"lanlock-v1-enroll-token:");
        h.update(raw_bytes);
        let out = h.finalize();
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&out);
        digest
    }

    /// Issue a fresh 32-byte CSPRNG single-use bearer token (returned as 64-char hex).
    pub fn issue(&self, scope: TokenScope, ttl: Duration) -> Zeroizing<String> {
        self.issue_with_mode(scope, ttl, false)
    }

    /// Issue a fresh 32-byte CSPRNG reusable TTL-bounded bearer token (for multi-step panic/audit ops).
    pub fn issue_reusable(&self, scope: TokenScope, ttl: Duration) -> Zeroizing<String> {
        self.issue_with_mode(scope, ttl, true)
    }

    fn issue_with_mode(
        &self,
        scope: TokenScope,
        ttl: Duration,
        reusable: bool,
    ) -> Zeroizing<String> {
        let mut raw = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(raw.as_mut());
        let hash = Self::hash_token(raw.as_ref());

        let mut guard = self.tokens.lock().expect("token store mutex poisoned");
        let now = Instant::now();
        guard.retain(|_, v| now.saturating_duration_since(v.created) <= v.ttl);
        guard.insert(
            hash,
            StoredToken {
                scope,
                created: now,
                ttl,
                reusable,
            },
        );
        Zeroizing::new(hex::encode(raw.as_ref()))
    }

    /// Atomically verify (and consume if single-use) a bearer token matching `expected_scope`.
    pub fn consume(&self, bearer_hex: &str, expected_scope: TokenScope) -> bool {
        let Ok(raw) = hex::decode(bearer_hex.trim()) else {
            return false;
        };
        if raw.len() != 32 {
            return false;
        }
        let hash = Self::hash_token(&raw);
        let mut guard = self.tokens.lock().expect("token store mutex poisoned");
        let now = Instant::now();
        guard.retain(|_, v| now.saturating_duration_since(v.created) <= v.ttl);
        let matched = guard.get(&hash).and_then(|st| {
            if st.scope == expected_scope && now.saturating_duration_since(st.created) <= st.ttl {
                Some(st.reusable)
            } else {
                None
            }
        });
        match matched {
            Some(true) => true,
            Some(false) => {
                guard.remove(&hash);
                true
            }
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_is_single_use_and_scope_bound() {
        let store = EnrollmentTokenStore::new();
        let cid = Uuid::new_v4();
        let tok = store.issue(TokenScope::Rotate(cid), Duration::from_secs(60));
        assert!(!store.consume(&tok, TokenScope::Enroll));
        assert!(!store.consume(&tok, TokenScope::Revoke(cid)));
        assert!(!store.consume(&tok, TokenScope::PanicAdmin));
        assert!(store.consume(&tok, TokenScope::Rotate(cid)));
        assert!(!store.consume(&tok, TokenScope::Rotate(cid)));
    }

    #[test]
    fn reusable_panic_and_audit_tokens_respect_scope_and_ttl() {
        let store = EnrollmentTokenStore::new();
        let panic_tok = store.issue_reusable(TokenScope::PanicAdmin, Duration::from_secs(60));
        assert!(!store.consume(&panic_tok, TokenScope::PolicyAdmin));
        assert!(store.consume(&panic_tok, TokenScope::PanicAdmin));
        assert!(store.consume(&panic_tok, TokenScope::PanicAdmin));

        let audit_tok = store.issue_reusable(TokenScope::AuditRead, Duration::from_millis(20));
        assert!(store.consume(&audit_tok, TokenScope::AuditRead));
        std::thread::sleep(Duration::from_millis(35));
        assert!(!store.consume(&audit_tok, TokenScope::AuditRead));
    }

    #[test]
    fn expired_token_is_rejected() {
        let store = EnrollmentTokenStore::new();
        let tok = store.issue(TokenScope::Enroll, Duration::from_millis(20));
        std::thread::sleep(Duration::from_millis(35));
        assert!(!store.consume(&tok, TokenScope::Enroll));
    }
}
