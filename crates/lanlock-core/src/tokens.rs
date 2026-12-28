use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use chrono::Utc;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

pub const DEFAULT_ENROLLMENT_TOKEN_TTL: Duration = Duration::from_secs(900);
pub const MAX_BOUNDED_TOKEN_USES: u32 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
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
    /// Authenticated Watchdog dead-man lockdown / reset control on off-site beacons (`FR-039`, `FR-040`).
    DeadmanAdmin,
}

impl TokenScope {
    pub fn display_name(&self) -> String {
        match self {
            TokenScope::Enroll => "enroll".to_string(),
            TokenScope::Rotate(id) => format!("rotate:{id}"),
            TokenScope::Revoke(id) => format!("revoke:{id}"),
            TokenScope::PanicAdmin => "panic_admin".to_string(),
            TokenScope::PolicyAdmin => "policy_admin".to_string(),
            TokenScope::AuditRead => "audit_read".to_string(),
            TokenScope::DeadmanAdmin => "deadman_admin".to_string(),
        }
    }
}

/// Safe public summary of an active enrollment or admin token (never includes raw token material).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenSummary {
    pub token_id: Uuid,
    pub scope: TokenScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// `Some(1)` = single-use default; `Some(n)` = bounded multi-use (`FR-037`); `None` = TTL-only reusable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_uses: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_uses: Option<u32>,
    pub created_at_utc: String,
    pub expires_in_secs: u64,
}

struct StoredToken {
    token_id: Uuid,
    scope: TokenScope,
    label: Option<String>,
    created: Instant,
    created_at_utc: String,
    ttl: Duration,
    max_uses: Option<u32>,
    remaining_uses: Option<u32>,
}

impl StoredToken {
    fn to_summary(&self, now: Instant) -> TokenSummary {
        let elapsed = now.saturating_duration_since(self.created);
        let rem = self.ttl.saturating_sub(elapsed).as_secs();
        TokenSummary {
            token_id: self.token_id,
            scope: self.scope,
            label: self.label.clone(),
            max_uses: self.max_uses,
            remaining_uses: self.remaining_uses,
            created_at_utc: self.created_at_utc.clone(),
            expires_in_secs: rem,
        }
    }
}

/// Monotonic SHA-256-hashed admin & enrollment token store (`FR-015`, `FR-018`, `FR-023`, `FR-037`).
/// Raw bearer tokens are never persisted after issuance. Single-use tokens (`max_uses = Some(1)`)
/// are consumed atomically on first valid use; bounded multi-use tokens (`max_uses = Some(2..=100)`)
/// decrement atomically until exhausted; TTL-only admin tokens (`max_uses = None`) remain valid until TTL.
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

    fn decode_bearer_hash(bearer_hex: &str) -> Option<[u8; 32]> {
        let raw = hex::decode(bearer_hex.trim()).ok()?;
        if raw.len() != 32 {
            return None;
        }
        Some(Self::hash_token(&raw))
    }

    /// Issue a fresh 32-byte CSPRNG single-use bearer token (returned as 64-char hex).
    pub fn issue(&self, scope: TokenScope, ttl: Duration) -> Zeroizing<String> {
        self.issue_internal(scope, ttl, Some(1), None).1
    }

    /// Issue a fresh 32-byte CSPRNG reusable TTL-bounded bearer token (for multi-step panic/audit ops).
    pub fn issue_reusable(&self, scope: TokenScope, ttl: Duration) -> Zeroizing<String> {
        self.issue_internal(scope, ttl, None, None).1
    }

    /// Issue a bounded multi-use (or single-use when `max_uses == 1`) bearer token with metadata (`FR-037`).
    /// `max_uses` is clamped to `1..=MAX_BOUNDED_TOKEN_USES`.
    pub fn issue_bounded(
        &self,
        scope: TokenScope,
        ttl: Duration,
        max_uses: u32,
        label: Option<String>,
    ) -> (TokenSummary, Zeroizing<String>) {
        let capped = max_uses.clamp(1, MAX_BOUNDED_TOKEN_USES);
        let clean_label = label.and_then(|s| {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.chars().take(128).collect())
            }
        });
        self.issue_internal(scope, ttl, Some(capped), clean_label)
    }

    /// Issue a TTL-only reusable admin token returning both summary metadata and raw secret.
    pub fn issue_reusable_with_summary(
        &self,
        scope: TokenScope,
        ttl: Duration,
        label: Option<String>,
    ) -> (TokenSummary, Zeroizing<String>) {
        let clean_label = label.and_then(|s| {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.chars().take(128).collect())
            }
        });
        self.issue_internal(scope, ttl, None, clean_label)
    }

    fn issue_internal(
        &self,
        scope: TokenScope,
        ttl: Duration,
        max_uses: Option<u32>,
        label: Option<String>,
    ) -> (TokenSummary, Zeroizing<String>) {
        let mut raw = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(raw.as_mut());
        let hash = Self::hash_token(raw.as_ref());

        let mut guard = self.tokens.lock().expect("token store mutex poisoned");
        let now = Instant::now();
        guard.retain(|_, v| now.saturating_duration_since(v.created) <= v.ttl);

        let stored = StoredToken {
            token_id: Uuid::new_v4(),
            scope,
            label,
            created: now,
            created_at_utc: Utc::now().to_rfc3339(),
            ttl,
            max_uses,
            remaining_uses: max_uses,
        };
        let summary = stored.to_summary(now);
        guard.insert(hash, stored);
        (summary, Zeroizing::new(hex::encode(raw.as_ref())))
    }

    /// Verify a bearer token WITHOUT consuming a use (`GET /v1/admin/bootstrap`, `FR-032`).
    pub fn peek(&self, bearer_hex: &str, expected_scope: TokenScope) -> Option<TokenSummary> {
        let hash = Self::decode_bearer_hash(bearer_hex)?;
        let mut guard = self.tokens.lock().expect("token store mutex poisoned");
        let now = Instant::now();
        guard.retain(|_, v| now.saturating_duration_since(v.created) <= v.ttl);
        guard.get(&hash).and_then(|st| {
            let has_uses = st.remaining_uses.is_none_or(|rem| rem > 0);
            if st.scope == expected_scope
                && now.saturating_duration_since(st.created) <= st.ttl
                && has_uses
            {
                Some(st.to_summary(now))
            } else {
                None
            }
        })
    }

    /// Atomically verify and consume one use of a bearer token matching `expected_scope`.
    pub fn consume(&self, bearer_hex: &str, expected_scope: TokenScope) -> bool {
        let Some(hash) = Self::decode_bearer_hash(bearer_hex) else {
            return false;
        };
        let mut guard = self.tokens.lock().expect("token store mutex poisoned");
        let now = Instant::now();
        guard.retain(|_, v| now.saturating_duration_since(v.created) <= v.ttl);

        enum Action {
            Invalid,
            Keep,
            Remove,
        }

        let action = match guard.get_mut(&hash) {
            Some(st)
                if st.scope == expected_scope
                    && now.saturating_duration_since(st.created) <= st.ttl =>
            {
                match st.remaining_uses {
                    None => Action::Keep,
                    Some(0) => Action::Remove,
                    Some(1) => Action::Remove,
                    Some(rem) => {
                        st.remaining_uses = Some(rem - 1);
                        Action::Keep
                    }
                }
            }
            _ => Action::Invalid,
        };

        match action {
            Action::Keep => true,
            Action::Remove => {
                guard.remove(&hash);
                true
            }
            Action::Invalid => false,
        }
    }

    /// List all non-expired active tokens (metadata only; never returns raw token material).
    pub fn list_active(&self) -> Vec<TokenSummary> {
        let mut guard = self.tokens.lock().expect("token store mutex poisoned");
        let now = Instant::now();
        guard.retain(|_, v| now.saturating_duration_since(v.created) <= v.ttl);
        let mut out: Vec<TokenSummary> = guard.values().map(|v| v.to_summary(now)).collect();
        out.sort_by(|a, b| b.created_at_utc.cmp(&a.created_at_utc));
        out
    }

    /// Immediately revoke an active token by its `token_id` (`FR-037`).
    pub fn revoke_by_id(&self, token_id: Uuid) -> Option<TokenSummary> {
        let mut guard = self.tokens.lock().expect("token store mutex poisoned");
        let now = Instant::now();
        guard.retain(|_, v| now.saturating_duration_since(v.created) <= v.ttl);
        let key_to_remove = guard
            .iter()
            .find(|(_, v)| v.token_id == token_id)
            .map(|(k, _)| *k);
        key_to_remove.and_then(|k| guard.remove(&k).map(|v| v.to_summary(now)))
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
    fn bounded_multi_use_token_peeks_without_consuming_and_exhausts_cleanly() {
        let store = EnrollmentTokenStore::new();
        let (summary, tok) = store.issue_bounded(
            TokenScope::Enroll,
            Duration::from_secs(120),
            3,
            Some("rack-a".to_string()),
        );
        assert_eq!(summary.max_uses, Some(3));
        assert_eq!(summary.remaining_uses, Some(3));
        assert_eq!(summary.label.as_deref(), Some("rack-a"));

        // Peeking multiple times does NOT consume uses
        let p1 = store.peek(&tok, TokenScope::Enroll).expect("peek 1");
        let p2 = store.peek(&tok, TokenScope::Enroll).expect("peek 2");
        assert_eq!(p1.remaining_uses, Some(3));
        assert_eq!(p2.remaining_uses, Some(3));
        assert!(store.peek(&tok, TokenScope::PanicAdmin).is_none());

        assert!(store.consume(&tok, TokenScope::Enroll));
        assert_eq!(
            store.peek(&tok, TokenScope::Enroll).unwrap().remaining_uses,
            Some(2)
        );
        assert!(store.consume(&tok, TokenScope::Enroll));
        assert_eq!(
            store.peek(&tok, TokenScope::Enroll).unwrap().remaining_uses,
            Some(1)
        );
        assert!(store.consume(&tok, TokenScope::Enroll));
        // Exhausted on 4th use
        assert!(store.peek(&tok, TokenScope::Enroll).is_none());
        assert!(!store.consume(&tok, TokenScope::Enroll));
    }

    #[test]
    fn bounded_token_can_be_listed_and_revoked_by_id() {
        let store = EnrollmentTokenStore::new();
        let (summary, tok) = store.issue_bounded(
            TokenScope::Enroll,
            Duration::from_secs(300),
            10,
            Some("kickstart-batch".to_string()),
        );
        assert_eq!(store.list_active().len(), 1);
        let revoked = store.revoke_by_id(summary.token_id).expect("revoked");
        assert_eq!(revoked.token_id, summary.token_id);
        assert!(store.list_active().is_empty());
        assert!(!store.consume(&tok, TokenScope::Enroll));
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
