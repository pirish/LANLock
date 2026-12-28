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
        AttestationPolicy, ClientIdentity, ClientStatus, DuressAction, DuressMode,
        PanicStateRecord, PolicyVerdict, RuleMode, SignalCategory, SignalKey, SignalRule,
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
    pub active_panic: Option<&'a PanicStateRecord>,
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
    pub verdict: PolicyVerdict,
    pub decision: PolicyDecision,
    pub trigger_source: Option<String>,
    pub signal_results: Vec<SignalEvalSummary>,
    pub quorum_results: Vec<QuorumEvalSummary>,
    pub cleared_cooldown: bool,
}

/// Apply optional boot-deduplicated `SOFT_FAIL` lockout tracking (`FR-019`, Clarifications Q3).
///
/// - When `threshold` is `None` (default), returns `false` and leaves `soft_fail_count` untouched.
/// - When `threshold` is `Some(max_sf)`, retries within `dedup_window_secs` of `last_soft_fail_ms`
///   are deduplicated as a single boot attempt. Returns `true` iff `soft_fail_count >= max_sf`,
///   signaling a strictly non-destructive transition to `PolicyVerdict::Lockout`.
pub fn apply_soft_fail_dedup(
    soft_fail_count: &mut u32,
    last_soft_fail_ms: &mut Option<u64>,
    now_ms: u64,
    threshold: Option<u32>,
    dedup_window_secs: u32,
) -> bool {
    let Some(max_sf) = threshold else {
        return false;
    };
    if max_sf == 0 {
        return false;
    }
    let window_ms = (dedup_window_secs as u64).saturating_mul(1000);
    let within_window = last_soft_fail_ms
        .map(|prev| now_ms.saturating_sub(prev) < window_ms)
        .unwrap_or(false);
    if !within_window {
        *soft_fail_count = soft_fail_count.saturating_add(1);
        *last_soft_fail_ms = Some(now_ms);
    }
    *soft_fail_count >= max_sf
}

/// Deterministic 4-tier policy evaluator implementing `contracts/policy-verdict-and-hostile-rules.md`.
pub fn evaluate_policy(
    client: &ClientIdentity,
    policy: &AttestationPolicy,
    bundle: &AttestationBundle,
    ctx: &PolicyEvalContext<'_>,
) -> PolicyEvalResult {
    let mut cleared_cooldown = false;
    let effective_duress_mode = policy.duress_config.effective_mode();

    // 1. Pre-Evaluation Lifecycle & Scoped Panic Checks
    if client.status == ClientStatus::Revoked {
        return PolicyEvalResult {
            verdict: PolicyVerdict::Lockout,
            decision: PolicyDecision::Deny {
                reason: ReasonCode::ClientRevoked,
                outcome: AuditOutcome::DenyRevoked,
                failed_categories: vec![],
                retry_after_secs: None,
            },
            trigger_source: Some("client_revoked".to_string()),
            signal_results: vec![],
            quorum_results: vec![],
            cleared_cooldown,
        };
    }

    // Active scoped panic (Global / Group / Client) OR legacy per-client duress_panic_armed
    let panic_source = ctx
        .active_panic
        .filter(|p| p.armed)
        .map(|p| format!("admin_panic:{}", p.scope_key))
        .or_else(|| {
            if client.duress_panic_armed && client.status == ClientStatus::DuressArmed {
                Some(format!("admin_panic:client:{}", client.client_id))
            } else {
                None
            }
        });

    if let Some(src) = panic_source {
        if effective_duress_mode != DuressMode::FailClosedOnly
            && policy.duress_config.trigger_on_admin_panic
        {
            let action = match effective_duress_mode {
                DuressMode::WipeAllSlots => DuressAction::WipeAllKeyslots,
                DuressMode::WipeAutounlockSlot => DuressAction::RevokeAutoSlot,
                DuressMode::FailClosedOnly => unreachable!(),
            };
            return PolicyEvalResult {
                verdict: PolicyVerdict::Duress,
                decision: PolicyDecision::Duress {
                    reason: ReasonCode::AdminPanicActive,
                    action,
                },
                trigger_source: Some(src),
                signal_results: vec![],
                quorum_results: vec![],
                cleared_cooldown,
            };
        }
        // FailClosedOnly client under active panic: non-destructive LOCKOUT (share blocked, zero wipe)
        return PolicyEvalResult {
            verdict: PolicyVerdict::Lockout,
            decision: PolicyDecision::Deny {
                reason: ReasonCode::AdminPanicActive,
                outcome: AuditOutcome::DenyLockedOut,
                failed_categories: vec![],
                retry_after_secs: None,
            },
            trigger_source: Some(src),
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
                verdict: PolicyVerdict::Lockout,
                decision: PolicyDecision::Deny {
                    reason: ReasonCode::ClientLockedOut,
                    outcome: AuditOutcome::DenyLockedOut,
                    failed_categories: vec![],
                    retry_after_secs: None,
                },
                trigger_source: Some("client_locked_out".to_string()),
                signal_results: vec![],
                quorum_results: vec![],
                cleared_cooldown,
            };
        }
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
    let mut hostile_signal_count = 0usize;
    let mut distinct_hostile_categories: HashSet<SignalCategory> = HashSet::new();
    let mut required_mismatch_cats = HashSet::new();
    let mut required_missing_cats = HashSet::new();
    let mut hardware_failed = false;

    for rule in &policy.signal_rules {
        let status = evaluate_rule(rule, bundle, tpm_verified);
        signal_results.push(SignalEvalSummary {
            category: rule.category,
            signal_key: rule.signal_key,
            status,
        });
        status_by_key.insert((rule.category, rule.signal_key), status);

        if status == SignalStatus::HostileMatch && rule.mode == RuleMode::HostileIndicator {
            hostile_signal_count = hostile_signal_count.saturating_add(1);
            distinct_hostile_categories.insert(rule.category);
        }
        if rule.category == SignalCategory::Hardware
            && matches!(rule.mode, RuleMode::Required | RuleMode::QuorumMember)
            && status != SignalStatus::Pass
        {
            hardware_failed = true;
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
            if q.category == SignalCategory::Hardware {
                hardware_failed = true;
            }
            // Step C vs Step D: if even turning all Missing into Pass cannot meet K, active mismatches caused failure.
            if passed_cnt.saturating_add(missing_cnt) < q.min_matches {
                quorum_mismatch_cats.insert(q.category.as_code());
            } else {
                quorum_missing_cats.insert(q.category.as_code());
            }
        }
    }

    let hardware_identity_verified = !hardware_failed;

    // 5. Four-Tier Decision Precedence (Steps A -> E)
    // Step A: Confirmed hostile rule evaluation (strictly requires verified hardware identity + opt-in + DuressArmed)
    if hostile_signal_count > 0
        && hardware_identity_verified
        && client.status == ClientStatus::DuressArmed
        && policy.duress_config.trigger_on_hostile_indicator
    {
        match effective_duress_mode {
            DuressMode::WipeAllSlots => {
                let min_cats =
                    policy.duress_config.min_hostile_signals_for_wipe_all.max(2) as usize;
                if distinct_hostile_categories.len() >= min_cats {
                    return PolicyEvalResult {
                        verdict: PolicyVerdict::Duress,
                        decision: PolicyDecision::Duress {
                            reason: ReasonCode::HostileIndicatorConfirmed,
                            action: DuressAction::WipeAllKeyslots,
                        },
                        trigger_source: Some(format!(
                            "hostile_rule:multi_factor({}_categories)",
                            distinct_hostile_categories.len()
                        )),
                        signal_results,
                        quorum_results,
                        cleared_cooldown,
                    };
                }
                // FR-020: Single-category hostile match on WipeAllSlots MUST NOT wipe all slots -> non-destructive LOCKOUT
                let mut cats: Vec<u8> = distinct_hostile_categories
                    .iter()
                    .map(|c| c.as_code())
                    .collect();
                cats.sort_unstable();
                return PolicyEvalResult {
                    verdict: PolicyVerdict::Lockout,
                    decision: PolicyDecision::Deny {
                        reason: ReasonCode::PolicySignalMismatch,
                        outcome: AuditOutcome::DenyLockedOut,
                        failed_categories: cats,
                        retry_after_secs: None,
                    },
                    trigger_source: Some("hostile_rule:below_multifactor_lockout".to_string()),
                    signal_results,
                    quorum_results,
                    cleared_cooldown,
                };
            }
            DuressMode::WipeAutounlockSlot => {
                return PolicyEvalResult {
                    verdict: PolicyVerdict::Duress,
                    decision: PolicyDecision::Duress {
                        reason: ReasonCode::HostileIndicatorConfirmed,
                        action: DuressAction::RevokeAutoSlot,
                    },
                    trigger_source: Some(format!(
                        "hostile_rule:revoke_auto({hostile_signal_count}_signals)"
                    )),
                    signal_results,
                    quorum_results,
                    cleared_cooldown,
                };
            }
            DuressMode::FailClosedOnly => {}
        }
    }

    // Step B: Active required mismatch
    if !required_mismatch_cats.is_empty() {
        let mut cats: Vec<u8> = required_mismatch_cats.into_iter().collect();
        cats.sort_unstable();
        return PolicyEvalResult {
            verdict: PolicyVerdict::SoftFail,
            decision: PolicyDecision::Deny {
                reason: ReasonCode::PolicySignalMismatch,
                outcome: AuditOutcome::DenyPolicyMismatch,
                failed_categories: cats,
                retry_after_secs: None,
            },
            trigger_source: Some("policy_signal_mismatch".to_string()),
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
            verdict: PolicyVerdict::SoftFail,
            decision: PolicyDecision::Deny {
                reason: ReasonCode::PolicyQuorumNotMetMismatch,
                outcome: AuditOutcome::DenyPolicyMismatch,
                failed_categories: cats,
                retry_after_secs: None,
            },
            trigger_source: Some("policy_quorum_mismatch".to_string()),
            signal_results,
            quorum_results,
            cleared_cooldown,
        };
    }

    // If a hostile indicator matched on a non-armed / fail_closed_only / unverified-HW client, deny safely (never ALLOW!)
    if hostile_signal_count > 0 {
        let mut cats: Vec<u8> = distinct_hostile_categories
            .iter()
            .map(|c| c.as_code())
            .collect();
        cats.sort_unstable();
        return PolicyEvalResult {
            verdict: PolicyVerdict::SoftFail,
            decision: PolicyDecision::Deny {
                reason: ReasonCode::PolicySignalMismatch,
                outcome: AuditOutcome::DenyPolicyMismatch,
                failed_categories: cats,
                retry_after_secs: None,
            },
            trigger_source: Some("hostile_indicator_non_duress_deny".to_string()),
            signal_results,
            quorum_results,
            cleared_cooldown,
        };
    }

    // Step D: Transient missing required or quorum signal (NEVER triggers duress; soft-fail lockout opt-in only)
    if !required_missing_cats.is_empty() {
        let mut cats: Vec<u8> = required_missing_cats.into_iter().collect();
        cats.sort_unstable();
        return PolicyEvalResult {
            verdict: PolicyVerdict::SoftFail,
            decision: PolicyDecision::Deny {
                reason: ReasonCode::PolicyMissingSignal,
                outcome: AuditOutcome::DenyTransientMissing,
                failed_categories: cats,
                retry_after_secs: Some(2),
            },
            trigger_source: Some("transient_missing_signal".to_string()),
            signal_results,
            quorum_results,
            cleared_cooldown,
        };
    }

    if !quorum_missing_cats.is_empty() {
        let mut cats: Vec<u8> = quorum_missing_cats.into_iter().collect();
        cats.sort_unstable();
        return PolicyEvalResult {
            verdict: PolicyVerdict::SoftFail,
            decision: PolicyDecision::Deny {
                reason: ReasonCode::PolicyQuorumNotMetMissing,
                outcome: AuditOutcome::DenyTransientMissing,
                failed_categories: cats,
                retry_after_secs: Some(2),
            },
            trigger_source: Some("transient_missing_quorum".to_string()),
            signal_results,
            quorum_results,
            cleared_cooldown,
        };
    }

    // Step E: Allow
    PolicyEvalResult {
        verdict: PolicyVerdict::Allow,
        decision: PolicyDecision::Allow,
        trigger_source: None,
        signal_results,
        quorum_results,
        cleared_cooldown,
    }
}

fn auth_fail_result(cleared_cooldown: bool) -> PolicyEvalResult {
    PolicyEvalResult {
        verdict: PolicyVerdict::SoftFail,
        decision: PolicyDecision::Deny {
            reason: ReasonCode::AuthFailed,
            outcome: AuditOutcome::DenyAuthFailed,
            failed_categories: vec![],
            retry_after_secs: None,
        },
        trigger_source: Some("attestation_crypto_auth_failed".to_string()),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::DuressPolicyConfig;
    use lanlock_proto::messages::{HardwareSignals, LocalLanSignals};
    use uuid::Uuid;

    fn sample_client(status: ClientStatus) -> ClientIdentity {
        ClientIdentity {
            client_id: Uuid::new_v4(),
            display_name: "unit-host".to_string(),
            client_group: Some("rack-a".to_string()),
            client_ed25519_pk: [1u8; 32],
            tpm_ak_pk: None,
            expected_hardware: Default::default(),
            policy_id: Uuid::new_v4(),
            status,
            strike_count: 0,
            locked_out_at_monotonic_ms: None,
            soft_fail_count: 0,
            last_soft_fail_monotonic_ms: None,
            share_epoch: 1,
            duress_panic_armed: false,
            created_at_utc: "2026-12-27T00:00:00Z".to_string(),
            updated_at_utc: "2026-12-27T00:00:00Z".to_string(),
        }
    }

    fn sample_bundle(client_id: Uuid, gw_mac: Option<&str>, dmi_ok: bool) -> AttestationBundle {
        AttestationBundle {
            client_id: *client_id.as_bytes(),
            server_nonce: [7u8; 32],
            enrolled_interface: "eth0".to_string(),
            hardware: HardwareSignals {
                dmi_product_uuid: Some(if dmi_ok { "dmi-ok" } else { "dmi-bad" }.to_string()),
                dmi_board_serial: None,
                luks_volume_uuids: vec!["vol-1".to_string()],
                nic_mac: Some("02:00:00:00:00:01".to_string()),
                tpm_quote: None,
            },
            local_lan: LocalLanSignals {
                ipv4_cidrs: vec!["10.0.0.2/24".to_string()],
                ipv6_cidrs: vec![],
                gateway_ip: Some("10.0.0.1".to_string()),
                gateway_mac: gw_mac.map(str::to_string),
                ntp_probes: vec![],
                dns_resolvers: vec![],
                lan_peers: vec![],
            },
            external_net: vec![],
            offsite_canaries: vec![],
        }
    }

    #[test]
    fn soft_fail_dedup_disabled_by_default_and_deduplicates_boot_retries_when_enabled() {
        let mut cnt = 0;
        let mut last = None;
        // Default None never increments
        for t in [1_000u64, 500_000, 1_000_000] {
            assert!(!apply_soft_fail_dedup(&mut cnt, &mut last, t, None, 300));
            assert_eq!(cnt, 0);
        }

        // Enabled threshold=3 with 300s dedup window
        // Boot 1: 4 retries within 60s count as 1 strike
        assert!(!apply_soft_fail_dedup(
            &mut cnt,
            &mut last,
            1_000,
            Some(3),
            300
        ));
        assert!(!apply_soft_fail_dedup(
            &mut cnt,
            &mut last,
            10_000,
            Some(3),
            300
        ));
        assert!(!apply_soft_fail_dedup(
            &mut cnt,
            &mut last,
            60_000,
            Some(3),
            300
        ));
        assert_eq!(cnt, 1);

        // Boot 2: after 300s window -> strike 2
        assert!(!apply_soft_fail_dedup(
            &mut cnt,
            &mut last,
            302_000,
            Some(3),
            300
        ));
        assert_eq!(cnt, 2);

        // Boot 3: after another 300s -> strike 3 triggers non-destructive Lockout
        assert!(apply_soft_fail_dedup(
            &mut cnt,
            &mut last,
            605_000,
            Some(3),
            300
        ));
        assert_eq!(cnt, 3);
    }

    #[test]
    fn hostile_wipe_all_requires_verified_hw_and_two_distinct_categories() {
        let client = sample_client(ClientStatus::DuressArmed);
        let mut policy = AttestationPolicy {
            signal_rules: vec![
                SignalRule {
                    category: SignalCategory::Hardware,
                    signal_key: SignalKey::DmiProductUuid,
                    mode: RuleMode::Required,
                    allowed_values: vec!["dmi-ok".to_string()],
                    hostile_values: vec![],
                },
                SignalRule {
                    category: SignalCategory::LocalLan,
                    signal_key: SignalKey::GatewayMac,
                    mode: RuleMode::HostileIndicator,
                    allowed_values: vec![],
                    hostile_values: vec!["66:66:66:66:66:66".to_string()],
                },
            ],
            duress_config: DuressPolicyConfig {
                mode: DuressMode::WipeAllSlots,
                enabled: true,
                action: DuressAction::WipeAllKeyslots,
                trigger_on_hostile_indicator: true,
                ..DuressPolicyConfig::default()
            },
            ..AttestationPolicy::default()
        };

        let empty_pks = HashMap::new();
        let ctx = PolicyEvalContext {
            beacon_pks: &empty_pks,
            canary_pks: &empty_pks,
            tpm_verifier: None,
            now_monotonic_ms: 1000,
            active_panic: None,
        };

        // 1. Single hostile category on WipeAllSlots MUST downgrade to Lockout (never WipeAllKeyslots!)
        let b_one = sample_bundle(client.client_id, Some("66:66:66:66:66:66"), true);
        let res_one = evaluate_policy(&client, &policy, &b_one, &ctx);
        assert_eq!(res_one.verdict, PolicyVerdict::Lockout);
        assert!(matches!(res_one.decision, PolicyDecision::Deny { .. }));

        // 2. Unverified hardware + hostile signal on WipeAutounlockSlot MUST NOT emit Duress!
        policy.duress_config.mode = DuressMode::WipeAutounlockSlot;
        policy.duress_config.action = DuressAction::RevokeAutoSlot;
        let b_bad_hw = sample_bundle(client.client_id, Some("66:66:66:66:66:66"), false);
        let res_bad_hw = evaluate_policy(&client, &policy, &b_bad_hw, &ctx);
        assert_eq!(res_bad_hw.verdict, PolicyVerdict::SoftFail);
        assert!(matches!(res_bad_hw.decision, PolicyDecision::Deny { .. }));

        // 3. Verified hardware + 1 hostile signal on WipeAutounlockSlot emits Duress(RevokeAutoSlot)
        let res_ok_hw = evaluate_policy(&client, &policy, &b_one, &ctx);
        assert_eq!(res_ok_hw.verdict, PolicyVerdict::Duress);
        assert!(matches!(
            res_ok_hw.decision,
            PolicyDecision::Duress {
                action: DuressAction::RevokeAutoSlot,
                ..
            }
        ));
    }
}
