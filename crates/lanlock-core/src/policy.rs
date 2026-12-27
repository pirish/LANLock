use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
};

use ed25519_dalek::VerifyingKey;
use ipnet::IpNet;
use lanlock_proto::{
    canary::{verify_canary_observation, CANARY_STATE_OK},
    error::ReasonCode,
    handshake::verify_beacon_context_receipt,
    messages::{AttestationBundle, TpmQuotePayload},
};

use crate::{
    audit::{AuditOutcome, QuorumEvalSummary, SignalEvalSummary, SignalStatus},
    model::{
        AttestationPolicy, ClientIdentity, ClientStatus, DuressAction, RuleMode, SignalCategory,
        SignalKey, SignalRule,
    },
    ratelimit::cooldown_elapsed,
};

pub trait TpmQuoteVerifier: Send + Sync {
    fn verify_quote(
        &self,
        ak_pk: &[u8],
        expected_nonce: &[u8; 32],
        quote: &TpmQuotePayload,
    ) -> bool;
}

/// Default verifier checks that the quoted bytes bind `expected_nonce` and signature is non-empty.
pub struct BasicTpmQuoteVerifier;

impl TpmQuoteVerifier for BasicTpmQuoteVerifier {
    fn verify_quote(
        &self,
        ak_pk: &[u8],
        expected_nonce: &[u8; 32],
        quote: &TpmQuotePayload,
    ) -> bool {
        !ak_pk.is_empty()
            && !quote.signature.is_empty()
            && quote
                .quoted_bytes
                .windows(expected_nonce.len())
                .any(|w| w == expected_nonce)
    }
}

pub struct PolicyEvalContext<'a> {
    pub beacon_pks: &'a HashMap<String, VerifyingKey>,
    pub canary_pks: &'a HashMap<String, VerifyingKey>,
    pub tpm_verifier: Option<&'a dyn TpmQuoteVerifier>,
    pub now_monotonic_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    Deny {
        reason: ReasonCode,
        outcome: AuditOutcome,
        failed_categories: Vec<u8>,
        retry_after_secs: Option<u16>,
    },
    Duress {
        reason: ReasonCode,
        action: DuressAction,
    },
}

#[derive(Debug, Clone)]
pub struct PolicyEvalResult {
    pub decision: PolicyDecision,
    pub signal_results: Vec<SignalEvalSummary>,
    pub quorum_results: Vec<QuorumEvalSummary>,
    pub cleared_cooldown: bool,
}

/// Deterministic 4-category policy evaluator implementing `contracts/attestation-policy-schema.md`.
pub fn evaluate_policy(
    client: &ClientIdentity,
    policy: &AttestationPolicy,
    bundle: &AttestationBundle,
    ctx: &PolicyEvalContext<'_>,
) -> PolicyEvalResult {
    let mut cleared_cooldown = false;

    // 1. Pre-Evaluation Lifecycle Checks
    if client.status == ClientStatus::Revoked {
        return PolicyEvalResult {
            decision: PolicyDecision::Deny {
                reason: ReasonCode::ClientRevoked,
                outcome: AuditOutcome::DenyRevoked,
                failed_categories: vec![],
                retry_after_secs: None,
            },
            signal_results: vec![],
            quorum_results: vec![],
            cleared_cooldown,
        };
    }

    if client.status == ClientStatus::LockedOut {
        if cooldown_elapsed(
            client.locked_out_at_monotonic_ms,
            ctx.now_monotonic_ms,
            policy.lockout_cooldown_secs,
        ) {
            cleared_cooldown = true;
        } else {
            return PolicyEvalResult {
                decision: PolicyDecision::Deny {
                    reason: ReasonCode::ClientLockedOut,
                    outcome: AuditOutcome::DenyLockedOut,
                    failed_categories: vec![],
                    retry_after_secs: None,
                },
                signal_results: vec![],
                quorum_results: vec![],
                cleared_cooldown,
            };
        }
    }

    if client.duress_panic_armed
        && client.status == ClientStatus::DuressArmed
        && policy.duress_config.enabled
        && policy.duress_config.trigger_on_admin_panic
    {
        return PolicyEvalResult {
            decision: PolicyDecision::Duress {
                reason: ReasonCode::AdminPanicActive,
                action: policy.duress_config.action,
            },
            signal_results: vec![],
            quorum_results: vec![],
            cleared_cooldown,
        };
    }

    // 2. Cryptographic verification of external receipts, canaries, and optional TPM quote
    for receipt in &bundle.external_net {
        let Some(pk) = ctx.beacon_pks.get(&receipt.beacon_id) else {
            return auth_fail_result(cleared_cooldown);
        };
        if verify_beacon_context_receipt(pk, &bundle.client_id, receipt).is_err() {
            return auth_fail_result(cleared_cooldown);
        }
    }

    for canary in &bundle.offsite_canaries {
        let Some(pk) = ctx.canary_pks.get(&canary.canary_id) else {
            return auth_fail_result(cleared_cooldown);
        };
        if verify_canary_observation(canary, pk).is_err() {
            return auth_fail_result(cleared_cooldown);
        }
    }

    // Check TPM quote signature if present
    let tpm_verified = match (&bundle.hardware.tpm_quote, &client.tpm_ak_pk) {
        (Some(quote), Some(ak)) => {
            let verifier: &dyn TpmQuoteVerifier =
                ctx.tpm_verifier.unwrap_or(&BasicTpmQuoteVerifier);
            if !verifier.verify_quote(ak, &bundle.server_nonce, quote) {
                return auth_fail_result(cleared_cooldown);
            }
            Some(true)
        }
        (Some(_), None) => Some(false),
        (None, _) => None,
    };

    // 3. Evaluate every configured SignalRule
    let mut signal_results = Vec::with_capacity(policy.signal_rules.len());
    let mut status_by_key: HashMap<(SignalCategory, SignalKey), SignalStatus> = HashMap::new();
    let mut hostile_triggered = false;
    let mut required_mismatch_cats = HashSet::new();
    let mut required_missing_cats = HashSet::new();

    for rule in &policy.signal_rules {
        let status = evaluate_rule(rule, bundle, tpm_verified);
        signal_results.push(SignalEvalSummary {
            category: rule.category,
            signal_key: rule.signal_key,
            status,
        });
        status_by_key.insert((rule.category, rule.signal_key), status);

        if status == SignalStatus::HostileMatch && rule.mode == RuleMode::HostileIndicator {
            hostile_triggered = true;
        }
        if rule.mode == RuleMode::Required {
            match status {
                SignalStatus::Mismatch | SignalStatus::HostileMatch => {
                    required_mismatch_cats.insert(rule.category.as_code());
                }
                SignalStatus::Missing => {
                    required_missing_cats.insert(rule.category.as_code());
                }
                SignalStatus::Pass => {}
            }
        }
    }

    // 4. Evaluate CategoryQuorums (K-of-N)
    let mut quorum_results = Vec::with_capacity(policy.group_quorums.len());
    let mut quorum_mismatch_cats = HashSet::new();
    let mut quorum_missing_cats = HashSet::new();

    for q in &policy.group_quorums {
        let mut passed_cnt = 0u8;
        let mut missing_cnt = 0u8;
        for &k in &q.signal_keys {
            match status_by_key.get(&(q.category, k)).copied() {
                Some(SignalStatus::Pass) => passed_cnt = passed_cnt.saturating_add(1),
                Some(SignalStatus::Missing) | None => missing_cnt = missing_cnt.saturating_add(1),
                Some(SignalStatus::Mismatch | SignalStatus::HostileMatch) => {}
            }
        }
        let passed = passed_cnt >= q.min_matches;
        quorum_results.push(QuorumEvalSummary {
            category: q.category,
            matched: passed_cnt,
            required_k: q.min_matches,
            total_n: q.signal_keys.len() as u8,
            passed,
        });
        if !passed {
            // Step C vs Step D: if even turning all Missing into Pass cannot meet K, active mismatches caused failure.
            if passed_cnt.saturating_add(missing_cnt) < q.min_matches {
                quorum_mismatch_cats.insert(q.category.as_code());
            } else {
                quorum_missing_cats.insert(q.category.as_code());
            }
        }
    }

    // 5. Decision Precedence (Steps A -> E)
    // Step A: Confirmed hostile duress (strictly opt-in + duress_armed)
    if hostile_triggered
        && client.status == ClientStatus::DuressArmed
        && policy.duress_config.enabled
        && policy.duress_config.trigger_on_hostile_indicator
    {
        return PolicyEvalResult {
            decision: PolicyDecision::Duress {
                reason: ReasonCode::HostileIndicatorConfirmed,
                action: policy.duress_config.action,
            },
            signal_results,
            quorum_results,
            cleared_cooldown,
        };
    }

    // Step B: Active required mismatch
    if !required_mismatch_cats.is_empty() {
        let mut cats: Vec<u8> = required_mismatch_cats.into_iter().collect();
        cats.sort_unstable();
        return PolicyEvalResult {
            decision: PolicyDecision::Deny {
                reason: ReasonCode::PolicySignalMismatch,
                outcome: AuditOutcome::DenyPolicyMismatch,
                failed_categories: cats,
                retry_after_secs: None,
            },
            signal_results,
            quorum_results,
            cleared_cooldown,
        };
    }

    // Step C: Active quorum mismatch
    if !quorum_mismatch_cats.is_empty() {
        let mut cats: Vec<u8> = quorum_mismatch_cats.into_iter().collect();
        cats.sort_unstable();
        return PolicyEvalResult {
            decision: PolicyDecision::Deny {
                reason: ReasonCode::PolicyQuorumNotMetMismatch,
                outcome: AuditOutcome::DenyPolicyMismatch,
                failed_categories: cats,
                retry_after_secs: None,
            },
            signal_results,
            quorum_results,
            cleared_cooldown,
        };
    }

    // Step D: Transient missing required or quorum signal (NEVER increments strike_count, NEVER triggers duress)
    if !required_missing_cats.is_empty() {
        let mut cats: Vec<u8> = required_missing_cats.into_iter().collect();
        cats.sort_unstable();
        return PolicyEvalResult {
            decision: PolicyDecision::Deny {
                reason: ReasonCode::PolicyMissingSignal,
                outcome: AuditOutcome::DenyTransientMissing,
                failed_categories: cats,
                retry_after_secs: Some(2),
            },
            signal_results,
            quorum_results,
            cleared_cooldown,
        };
    }

    if !quorum_missing_cats.is_empty() {
        let mut cats: Vec<u8> = quorum_missing_cats.into_iter().collect();
        cats.sort_unstable();
        return PolicyEvalResult {
            decision: PolicyDecision::Deny {
                reason: ReasonCode::PolicyQuorumNotMetMissing,
                outcome: AuditOutcome::DenyTransientMissing,
                failed_categories: cats,
                retry_after_secs: Some(2),
            },
            signal_results,
            quorum_results,
            cleared_cooldown,
        };
    }

    // Step E: Allow
    PolicyEvalResult {
        decision: PolicyDecision::Allow,
        signal_results,
        quorum_results,
        cleared_cooldown,
    }
}

fn auth_fail_result(cleared_cooldown: bool) -> PolicyEvalResult {
    PolicyEvalResult {
        decision: PolicyDecision::Deny {
            reason: ReasonCode::AuthFailed,
            outcome: AuditOutcome::DenyAuthFailed,
            failed_categories: vec![],
            retry_after_secs: None,
        },
        signal_results: vec![],
        quorum_results: vec![],
        cleared_cooldown,
    }
}

fn evaluate_rule(
    rule: &SignalRule,
    bundle: &AttestationBundle,
    tpm_verified: Option<bool>,
) -> SignalStatus {
    let observed = extract_observed_values(rule.signal_key, bundle, tpm_verified);
    if observed.is_empty() {
        return SignalStatus::Missing;
    }

    // Check confirmed hostile values first (missing values never reach here!)
    if !rule.hostile_values.is_empty()
        && observed
            .iter()
            .any(|obs| matches_any(rule.signal_key, obs, &rule.hostile_values))
    {
        return SignalStatus::HostileMatch;
    }

    // For hostile_indicator-only rules with no allowed_values, non-hostile observation passes.
    if rule.mode == RuleMode::HostileIndicator && rule.allowed_values.is_empty() {
        return SignalStatus::Pass;
    }

    if rule.allowed_values.is_empty() {
        return SignalStatus::Pass;
    }

    if observed
        .iter()
        .any(|obs| matches_any(rule.signal_key, obs, &rule.allowed_values))
    {
        SignalStatus::Pass
    } else {
        SignalStatus::Mismatch
    }
}

fn extract_observed_values(
    key: SignalKey,
    bundle: &AttestationBundle,
    tpm_verified: Option<bool>,
) -> Vec<String> {
    match key {
        SignalKey::TpmQuote => match tpm_verified {
            Some(true) => vec!["verified".to_string()],
            Some(false) => vec!["unverified".to_string()],
            None => vec![],
        },
        SignalKey::DmiProductUuid => bundle
            .hardware
            .dmi_product_uuid
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .collect(),
        SignalKey::DmiBoardSerial => bundle
            .hardware
            .dmi_board_serial
            .iter()
            .map(|s| s.trim().to_string())
            .collect(),
        SignalKey::LuksVolumeUuid => bundle
            .hardware
            .luks_volume_uuids
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .collect(),
        SignalKey::NicMac => bundle
            .hardware
            .nic_mac
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .collect(),
        SignalKey::LanSubnet => bundle
            .local_lan
            .ipv4_cidrs
            .iter()
            .chain(bundle.local_lan.ipv6_cidrs.iter())
            .cloned()
            .collect(),
        SignalKey::GatewayIp => bundle.local_lan.gateway_ip.iter().cloned().collect(),
        SignalKey::GatewayMac => bundle
            .local_lan
            .gateway_mac
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .collect(),
        SignalKey::NtpServer => bundle
            .local_lan
            .ntp_probes
            .iter()
            .filter(|p| p.reachable)
            .map(|p| p.server_ip.clone())
            .collect(),
        SignalKey::DnsResolver => bundle
            .local_lan
            .dns_resolvers
            .iter()
            .filter(|d| d.reachable)
            .map(|d| d.resolver_ip.clone())
            .collect(),
        SignalKey::LanPeerMac => bundle
            .local_lan
            .lan_peers
            .iter()
            .map(|p| p.peer_mac.trim().to_ascii_lowercase())
            .collect(),
        SignalKey::PublicIpCidr => bundle
            .external_net
            .iter()
            .map(|r| r.observed_source_ip.clone())
            .collect(),
        SignalKey::PublicAsn => bundle
            .external_net
            .iter()
            .filter(|r| r.observed_asn > 0)
            .map(|r| format!("AS{}", r.observed_asn))
            .collect(),
        SignalKey::CanaryState => bundle
            .offsite_canaries
            .iter()
            .map(|c| {
                if c.state == CANARY_STATE_OK {
                    "ok".to_string()
                } else {
                    "lockdown".to_string()
                }
            })
            .collect(),
    }
}

fn matches_any(key: SignalKey, observed: &str, patterns: &[String]) -> bool {
    match key {
        SignalKey::PublicIpCidr | SignalKey::LanSubnet | SignalKey::GatewayIp => {
            // Allow exact IP/CIDR string match OR IP-inside-CIDR containment.
            let obs_ip: Option<IpAddr> = observed
                .parse::<IpAddr>()
                .ok()
                .or_else(|| observed.parse::<IpNet>().ok().map(|n| n.addr()));
            patterns.iter().any(|pat| {
                if pat.eq_ignore_ascii_case(observed) {
                    return true;
                }
                if let (Some(ip), Ok(net)) = (obs_ip, pat.parse::<IpNet>()) {
                    return net.contains(&ip);
                }
                false
            })
        }
        SignalKey::PublicAsn => {
            let norm_obs = normalize_asn(observed);
            patterns.iter().any(|pat| normalize_asn(pat) == norm_obs)
        }
        _ => patterns
            .iter()
            .any(|pat| pat.trim().eq_ignore_ascii_case(observed.trim())),
    }
}

fn normalize_asn(raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_uppercase();
    if let Some(num) = trimmed.strip_prefix("AS") {
        format!("AS{num}")
    } else {
        format!("AS{trimmed}")
    }
}
