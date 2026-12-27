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
}

struct StoredToken {
    scope: TokenScope,
    created: Instant,
    ttl: Duration,
}

/// Monotonic single-use SHA-256-hashed enrollment token store (`FR-015`, Prohibited Pattern #5).
/// Raw bearer tokens are never persisted after issuance and are consumed atomically on first use.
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
            },
        );
        Zeroizing::new(hex::encode(raw.as_ref()))
    }

    /// Atomically verify and consume a single-use bearer token matching `expected_scope`.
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
        let matches = guard.get(&hash).is_some_and(|st| {
            st.scope == expected_scope && now.saturating_duration_since(st.created) <= st.ttl
        });
        if matches {
            guard.remove(&hash);
            true
        } else {
            false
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
        // Wrong scope rejected without consuming
        assert!(!store.consume(&tok, TokenScope::Enroll));
        assert!(!store.consume(&tok, TokenScope::Revoke(cid)));
        // Exact scope succeeds once
        assert!(store.consume(&tok, TokenScope::Rotate(cid)));
        // Replay rejected
        assert!(!store.consume(&tok, TokenScope::Rotate(cid)));
    }

    #[test]
    fn expired_token_is_rejected() {
        let store = EnrollmentTokenStore::new();
        let tok = store.issue(TokenScope::Enroll, Duration::from_millis(20));
        std::thread::sleep(Duration::from_millis(35));
        assert!(!store.consume(&tok, TokenScope::Enroll));
    }
}
