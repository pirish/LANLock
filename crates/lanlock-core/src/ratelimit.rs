#[cfg(not(target_arch = "wasm32"))]
use std::{
    collections::{HashMap, VecDeque},
    sync::Mutex,
    time::{Duration, Instant},
};

use lanlock_proto::error::ReasonCode;
#[cfg(not(target_arch = "wasm32"))]
use uuid::Uuid;

/// Monotonic sliding-window per-client rate limiter (immune to RTC wall-clock resets).
#[cfg(not(target_arch = "wasm32"))]
pub struct MonotonicRateLimiter {
    window: Duration,
    max_requests: usize,
    buckets: Mutex<HashMap<String, VecDeque<Instant>>>,
}

#[cfg(not(target_arch = "wasm32"))]
impl MonotonicRateLimiter {
    pub fn new(window: Duration, max_requests: usize) -> Self {
        Self {
            window,
            max_requests: max_requests.max(1),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `Ok(())` if allowed, or `Err(retry_after_secs)` if rate-limited.
    pub fn check_and_record(&self, key: &str) -> Result<(), u16> {
        let now = Instant::now();
        let mut map = self.buckets.lock().expect("rate limiter mutex poisoned");
        let queue = map.entry(key.to_string()).or_default();
        while let Some(&oldest) = queue.front() {
            if now.saturating_duration_since(oldest) >= self.window {
                queue.pop_front();
            } else {
                break;
            }
        }
        if queue.len() >= self.max_requests {
            let oldest = *queue.front().unwrap();
            let remaining = self
                .window
                .saturating_sub(now.saturating_duration_since(oldest));
            return Err(remaining.as_secs().max(1).min(u16::MAX as u64) as u16);
        }
        queue.push_back(now);
        Ok(())
    }

    pub fn key_for_client(client_id: &Uuid) -> String {
        format!("client:{client_id}")
    }
}

/// Evaluate whether a `locked_out` client has completed an optional monotonic cooldown.
pub fn cooldown_elapsed(
    locked_out_at_monotonic_ms: Option<u64>,
    now_monotonic_ms: u64,
    cooldown_secs: Option<u32>,
) -> bool {
    match (locked_out_at_monotonic_ms, cooldown_secs) {
        (Some(locked_at), Some(cd)) if cd > 0 => {
            now_monotonic_ms.saturating_sub(locked_at) >= (cd as u64) * 1000
        }
        _ => false,
    }
}

/// Apply FR-013 strike accounting:
/// - Transient missing-signal failures (`PolicyMissingSignal`, `PolicyQuorumNotMetMissing`, etc.)
///   NEVER increment `strike_count` and NEVER trigger lockout.
/// - Cryptographic auth failures and active signal mismatches increment `strike_count` and
///   return `true` when `lockout_threshold` is reached.
pub fn apply_failure_strike(
    reason: ReasonCode,
    strike_count: &mut u32,
    lockout_threshold: u32,
) -> bool {
    if !reason.increments_strike() {
        return false;
    }
    *strike_count = strike_count.saturating_add(1);
    *strike_count >= lockout_threshold.max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transient_missing_never_increments_strike_count() {
        let mut strikes = 0u32;
        for _ in 0..20 {
            assert!(!apply_failure_strike(
                ReasonCode::PolicyMissingSignal,
                &mut strikes,
                3
            ));
            assert!(!apply_failure_strike(
                ReasonCode::PolicyQuorumNotMetMissing,
                &mut strikes,
                3
            ));
        }
        assert_eq!(strikes, 0);
    }

    #[test]
    fn active_mismatch_and_auth_failures_lock_out_at_threshold() {
        let mut strikes = 0u32;
        assert!(!apply_failure_strike(
            ReasonCode::AuthFailed,
            &mut strikes,
            3
        ));
        assert!(!apply_failure_strike(
            ReasonCode::PolicySignalMismatch,
            &mut strikes,
            3
        ));
        assert!(apply_failure_strike(
            ReasonCode::PolicySignalMismatch,
            &mut strikes,
            3
        ));
        assert_eq!(strikes, 3);
    }

    #[test]
    fn rate_limiter_blocks_burst_exceeding_max() {
        let rl = MonotonicRateLimiter::new(Duration::from_secs(10), 2);
        assert!(rl.check_and_record("c1").is_ok());
        assert!(rl.check_and_record("c1").is_ok());
        assert!(rl.check_and_record("c1").is_err());
    }
}
