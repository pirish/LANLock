#![allow(dead_code)]

use std::{net::SocketAddr, sync::Arc, time::Duration};

use ed25519_dalek::{SigningKey, VerifyingKey};
use ipnet::IpNet;
use lanlock_beacon::{asn::TableAsnResolver, spawn_beacon_http, BeaconRuntimeState};
use lanlock_client::orchestrator::{BeaconEndpointConfig, ClientConfig};
use lanlock_core::{
    audit::MemoryAuditSink,
    collectors::{MockCanaryCollector, MockHardwareCollector, MockLanCollector},
    model::{
        AttestationPolicy, BeaconClientRecord, BeaconClientStatus, ClientIdentity, ClientStatus,
        DeadManState, DuressAction, ExpectedHardwareProfile, LocalSecretShare,
        RegisteredBeaconRelay, RemoteBeaconShare, RuleMode, SignalCategory, SignalKey, SignalRule,
    },
    store::{
        encrypt_share_at_rest, BeaconStore, InMemoryBeaconStore, InMemoryServerStore, ServerStore,
    },
};
use lanlock_proto::{
    crypto::{generate_ed25519_keypair, generate_secret32, Secret32},
    messages::{DnsResolverInfo, HardwareSignals, LocalLanSignals, NtpProbeResult},
    shamir::{derive_luks_unlock_key, split_remote_secret},
};
use lanlock_server::{spawn_server, ServerRuntimeState};
use uuid::Uuid;

pub struct SpawnedBeacon {
    pub beacon_id: String,
    pub addr: SocketAddr,
    pub exchange_url: String,
    pub beacon_sk: SigningKey,
    pub beacon_pk: VerifyingKey,
    pub store: Arc<InMemoryBeaconStore>,
    pub audit: Arc<MemoryAuditSink>,
    pub state: Arc<BeaconRuntimeState>,
    pub handle: tokio::task::JoinHandle<()>,
}

pub struct TestRig {
    pub client_id: Uuid,
    pub client_sk: SigningKey,
    pub server_addr: SocketAddr,
    pub server_sk: SigningKey,
    pub server_pk: VerifyingKey,
    pub server_storage_key: Secret32,
    pub server_store: Arc<InMemoryServerStore>,
    pub server_audit: Arc<MemoryAuditSink>,
    pub server_state: Arc<ServerRuntimeState>,
    pub server_handle: tokio::task::JoinHandle<()>,
    pub beacons: Vec<SpawnedBeacon>,
    pub local_share: Secret32,
    pub remote_secret: Secret32,
    pub expected_keys: Vec<(String, Secret32)>,
    pub policy: AttestationPolicy,
    pub hw: MockHardwareCollector,
    pub lan: MockLanCollector,
    pub canary: MockCanaryCollector,
}

impl TestRig {
    pub async fn spawn(
        threshold_m: u8,
        total_n: u8,
        volume_uuids: Vec<String>,
        allowed_asn: u32,
        observed_ip: &str,
    ) -> Self {
        let client_id = Uuid::new_v4();
        let client_sk = generate_ed25519_keypair();
        let client_pk = client_sk.verifying_key().to_bytes();

        let server_sk = generate_ed25519_keypair();
        let server_pk = server_sk.verifying_key();
        let server_storage_key = generate_secret32();

        let local_share = generate_secret32();
        let remote_secret = generate_secret32();
        let remote_shares = split_remote_secret(&remote_secret, threshold_m, total_n).unwrap();

        let expected_keys: Vec<(String, Secret32)> = volume_uuids
            .iter()
            .map(|v| {
                let k = derive_luks_unlock_key(
                    &local_share,
                    &remote_secret,
                    client_id.as_bytes(),
                    v,
                    1,
                )
                .unwrap();
                (v.clone(), k)
            })
            .collect();

        let policy_id = Uuid::new_v4();
        let policy = AttestationPolicy {
            policy_id,
            name: "default-test".to_string(),
            signal_rules: vec![
                SignalRule {
                    category: SignalCategory::Hardware,
                    signal_key: SignalKey::DmiProductUuid,
                    mode: RuleMode::Required,
                    allowed_values: vec!["11111111-2222-3333-4444-555555555555".to_string()],
                    hostile_values: vec![],
                },
                SignalRule {
                    category: SignalCategory::LocalLan,
                    signal_key: SignalKey::GatewayMac,
                    mode: RuleMode::Required,
                    allowed_values: vec!["aa:bb:cc:dd:ee:01".to_string()],
                    hostile_values: vec![],
                },
                SignalRule {
                    category: SignalCategory::ExternalNet,
                    signal_key: SignalKey::PublicAsn,
                    mode: RuleMode::Required,
                    allowed_values: vec![format!("AS{allowed_asn}")],
                    hostile_values: vec![],
                },
            ],
            group_quorums: vec![],
            beacon_threshold_m: threshold_m,
            beacon_total_n: total_n,
            retry_budget_secs: 180,
            lockout_threshold: 5,
            lockout_cooldown_secs: None,
            soft_fail_lockout_threshold: None,
            soft_fail_dedup_window_secs: 300,
            duress_config: Default::default(),
        };

        let server_store = Arc::new(InMemoryServerStore::new());
        let server_audit = Arc::new(MemoryAuditSink::new());
        server_store.upsert_policy(policy.clone()).unwrap();

        let client_rec = ClientIdentity {
            client_id,
            display_name: "test-host-1".to_string(),
            client_group: None,
            client_ed25519_pk: client_pk,
            tpm_ak_pk: None,
            expected_hardware: ExpectedHardwareProfile {
                dmi_product_uuid: Some("11111111-2222-3333-4444-555555555555".to_string()),
                dmi_board_serial: Some("BOARD-01".to_string()),
                nic_macs: vec!["02:00:00:00:00:01".to_string()],
                luks_volume_uuids: volume_uuids.clone(),
            },
            policy_id,
            status: ClientStatus::Active,
            strike_count: 0,
            locked_out_at_monotonic_ms: None,
            soft_fail_count: 0,
            last_soft_fail_monotonic_ms: None,
            share_epoch: 1,
            duress_panic_armed: false,
            created_at_utc: "2026-12-26T00:00:00Z".to_string(),
            updated_at_utc: "2026-12-26T00:00:00Z".to_string(),
        };
        server_store.upsert_client(client_rec).unwrap();

        let (enc_local, local_nonce) =
            encrypt_share_at_rest(&server_storage_key, &client_id, 1, &local_share).unwrap();
        server_store
            .put_local_share(LocalSecretShare {
                client_id,
                share_epoch: 1,
                encrypted_share: enc_local,
                storage_nonce: local_nonce,
            })
            .unwrap();

        let mut beacons = Vec::new();
        for (share_index, share_secret) in remote_shares {
            let beacon_id = format!("beacon-{share_index}");
            let b_sk = generate_ed25519_keypair();
            let b_pk = b_sk.verifying_key();
            let b_storage_key = generate_secret32();
            let b_store = Arc::new(InMemoryBeaconStore::new());
            let b_audit = Arc::new(MemoryAuditSink::new());

            b_store
                .upsert_client(BeaconClientRecord {
                    client_id,
                    beacon_id: beacon_id.clone(),
                    client_group: None,
                    client_ed25519_pk: client_pk,
                    allowed_asns: vec![allowed_asn],
                    allowed_cidrs: vec![],
                    deadman_state: DeadManState::ArmedOk,
                    client_status: BeaconClientStatus::Active,
                    strike_count: 0,
                    lockout_threshold: 3,
                    lockout_cooldown_secs: None,
                    locked_out_at_monotonic_ms: None,
                    duress_opt_in: false,
                    duress_action: DuressAction::WipeAllKeyslots,
                    token_epoch: 0,
                })
                .unwrap();

            let (enc_rem, rem_nonce) =
                encrypt_share_at_rest(&b_storage_key, &client_id, 1, &share_secret).unwrap();
            b_store
                .put_remote_share(RemoteBeaconShare {
                    client_id,
                    beacon_id: beacon_id.clone(),
                    share_index,
                    threshold_m,
                    total_n,
                    share_epoch: 1,
                    encrypted_share: enc_rem,
                    storage_nonce: rem_nonce,
                })
                .unwrap();

            let mut asn_table = TableAsnResolver::default();
            asn_table.add_mapping("127.0.0.0/8".parse::<IpNet>().unwrap(), allowed_asn);
            if let Ok(ip) = observed_ip.parse::<std::net::IpAddr>() {
                let net: IpNet = match ip {
                    std::net::IpAddr::V4(v4) => IpNet::V4(ipnet::Ipv4Net::new(v4, 32).unwrap()),
                    std::net::IpAddr::V6(v6) => IpNet::V6(ipnet::Ipv6Net::new(v6, 128).unwrap()),
                };
                asn_table.add_mapping(net, allowed_asn);
            }

            let mut b_state = BeaconRuntimeState::new(
                beacon_id.clone(),
                b_sk.clone(),
                b_storage_key,
                Arc::clone(&b_store) as Arc<dyn BeaconStore>,
                Arc::clone(&b_audit) as Arc<dyn lanlock_core::audit::AuditSink>,
                Arc::new(asn_table),
            );
            b_state.trusted_proxies = vec!["127.0.0.1/32".parse().unwrap()];

            let b_state = Arc::new(b_state);
            let (addr, handle) =
                spawn_beacon_http("127.0.0.1:0".parse().unwrap(), Arc::clone(&b_state))
                    .await
                    .unwrap();
            let exchange_url = format!("http://{addr}/v1/beacon/exchange");

            server_store
                .upsert_beacon_relay(RegisteredBeaconRelay {
                    beacon_id: beacon_id.clone(),
                    exchange_url: exchange_url.clone(),
                    beacon_ed25519_pk: b_pk.to_bytes(),
                })
                .unwrap();

            beacons.push(SpawnedBeacon {
                beacon_id,
                addr,
                exchange_url,
                beacon_sk: b_sk,
                beacon_pk: b_pk,
                store: b_store,
                audit: b_audit,
                state: b_state,
                handle,
            });
        }

        let server_state = Arc::new(ServerRuntimeState::new(
            "srv-test-1".to_string(),
            server_sk.clone(),
            server_storage_key.clone(),
            Arc::clone(&server_store) as Arc<dyn ServerStore>,
            Arc::clone(&server_audit) as Arc<dyn lanlock_core::audit::AuditSink>,
        ));
        let (server_addr, server_handle) =
            spawn_server("127.0.0.1:0".parse().unwrap(), Arc::clone(&server_state))
                .await
                .unwrap();

        let hw = MockHardwareCollector {
            signals: HardwareSignals {
                dmi_product_uuid: Some("11111111-2222-3333-4444-555555555555".to_string()),
                dmi_board_serial: Some("BOARD-01".to_string()),
                luks_volume_uuids: volume_uuids,
                nic_mac: Some("02:00:00:00:00:01".to_string()),
                tpm_quote: None,
            },
        };
        let lan = MockLanCollector {
            signals: LocalLanSignals {
                ipv4_cidrs: vec!["192.168.10.20/24".to_string()],
                ipv6_cidrs: vec![],
                gateway_ip: Some("192.168.10.1".to_string()),
                gateway_mac: Some("aa:bb:cc:dd:ee:01".to_string()),
                ntp_probes: vec![NtpProbeResult {
                    server_ip: "192.168.10.1".to_string(),
                    reachable: true,
                    stratum: 2,
                    ref_id: "01020304".to_string(),
                }],
                dns_resolvers: vec![DnsResolverInfo {
                    resolver_ip: "192.168.10.53".to_string(),
                    reachable: true,
                    fingerprint: None,
                }],
                lan_peers: vec![],
            },
        };

        Self {
            client_id,
            client_sk,
            server_addr,
            server_sk,
            server_pk,
            server_storage_key,
            server_store,
            server_audit,
            server_state,
            server_handle,
            beacons,
            local_share,
            remote_secret,
            expected_keys,
            policy,
            hw,
            lan,
            canary: MockCanaryCollector::default(),
        }
    }

    pub fn client_config(&self, use_relay: bool) -> ClientConfig {
        ClientConfig {
            client_id: self.client_id,
            client_sk: self.client_sk.clone(),
            server_addr: self.server_addr,
            server_pk: self.server_pk,
            beacons: self
                .beacons
                .iter()
                .map(|b| BeaconEndpointConfig {
                    beacon_id: b.beacon_id.clone(),
                    exchange_url: b.exchange_url.clone(),
                    beacon_pk: b.beacon_pk,
                    extra_headers: vec![],
                })
                .collect(),
            beacon_threshold_m: self.policy.beacon_threshold_m,
            share_epoch: 1,
            enrolled_interface: "eth0".to_string(),
            volume_uuids: self.expected_keys.iter().map(|(v, _)| v.clone()).collect(),
            use_beacon_relay: use_relay,
            allow_duress_execution: false,
            retry_budget: Duration::from_secs(5),
            backoff_initial: Duration::from_millis(50),
            backoff_max: Duration::from_millis(200),
            io_timeout: Duration::from_secs(3),
        }
    }
}

impl Drop for TestRig {
    fn drop(&mut self) {
        self.server_handle.abort();
        for b in &self.beacons {
            b.handle.abort();
        }
    }
}
