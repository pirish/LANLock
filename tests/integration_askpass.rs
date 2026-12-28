mod common;

use std::{
    os::unix::net::UnixDatagram,
    path::Path,
    process::Command,
    sync::Arc,
    time::{Duration, Instant},
};

use common::TestRig;
use lanlock_client::askpass::{run_askpass_agent, AskpassOutcome};
use lanlock_core::{
    config::{
        ClientBeaconConfig, ClientConfigBundle, IdentityKeyMode, LuksKeyslotBinding, NetMode,
        NetworkBootConfig,
    },
    keyprotect::{AutoKeyProtectionProvider, FileKeyProvider, KeyProtectionProvider},
    luks::{LuksBackend, MockLuksBackend},
};
use lanlock_proto::crypto::Secret32;
use lanlock_server::spawn_server;
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;

fn create_ask_prompt(
    ask_dir: &Path,
    idx: usize,
    vol_uuid: &str,
) -> (std::path::PathBuf, UnixDatagram) {
    let sock_path = ask_dir.join(format!("sck.{idx}"));
    let sock = UnixDatagram::bind(&sock_path).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let ask_file = ask_dir.join(format!("ask.{idx}"));
    let ini = format!(
        "[Ask]\nPID=1\nId=cryptsetup:/dev/disk/by-uuid/{vol_uuid}\n\
         Message=Please enter passphrase for disk ({vol_uuid}):\n\
         Socket={}\n",
        sock_path.display()
    );
    std::fs::write(&ask_file, ini).unwrap();
    (ask_file, sock)
}

fn build_bundle_for_rig(
    rig: &TestRig,
    key_dir: &Path,
    luks: &MockLuksBackend,
    retry_budget_secs: u32,
) -> ClientConfigBundle {
    let key_seed = Secret32::new(rig.client_sk.to_bytes());
    let (mode, key_path, _) = FileKeyProvider
        .seal_identity_key(&key_seed, key_dir)
        .unwrap();

    let mut volumes = Vec::new();
    for (i, (vol_uuid, expected_key)) in rig.expected_keys.iter().enumerate() {
        let dev = format!("/dev/mock-vol-{i}");
        luks.add_mock_volume(&dev, vol_uuid, 2, 32, 0, b"admin-recovery-pass");
        let auto_hex = hex::encode(expected_key.as_bytes());
        let auto_slot = luks
            .add_keyslot(&dev, b"admin-recovery-pass", auto_hex.as_bytes())
            .unwrap();
        volumes.push(LuksKeyslotBinding {
            volume_uuid: vol_uuid.clone(),
            device_path: dev,
            luks_version: 2,
            cipher: "aes-xts-plain64".to_string(),
            auto_unlock_keyslot: auto_slot,
            breakglass_keyslot: None,
            preserved_admin_keyslot: 0,
            share_epoch: 1,
        });
    }

    ClientConfigBundle {
        schema_version: 1,
        client_id: rig.client_id,
        identity_key_mode: mode,
        identity_key_path: key_path,
        server_addr: rig.server_addr,
        server_pk_hex: hex::encode(rig.server_pk.to_bytes()),
        server_admin_url: None,
        beacons: rig
            .beacons
            .iter()
            .map(|b| ClientBeaconConfig {
                beacon_id: b.beacon_id.clone(),
                exchange_url: b.exchange_url.clone(),
                admin_url: None,
                beacon_pk_hex: hex::encode(b.beacon_pk.to_bytes()),
            })
            .collect(),
        beacon_threshold_m: rig.policy.beacon_threshold_m,
        canaries: vec![],
        share_epoch: 1,
        network: NetworkBootConfig {
            interface: "eth0".to_string(),
            mac_address: "02:00:00:00:00:01".to_string(),
            mode: NetMode::Dhcp,
            static_ip_cidr: None,
            static_gateway: None,
            static_dns: vec![],
            ntp_servers: vec![],
        },
        volumes,
        use_beacon_relay: false,
        allow_duress_execution: false,
        duress_mode: lanlock_core::model::DuressMode::FailClosedOnly,
        post_duress_action: None,
        retry_budget_secs,
        backoff_initial_ms: 50,
        backoff_max_ms: 150,
    }
}

#[tokio::test]
async fn test_askpass_multi_volume_unlock_via_unix_dgram_sockets() {
    let rig = TestRig::spawn(
        1,
        2,
        vec![
            "aaaa1111-2222-3333-4444-555555555555".to_string(),
            "bbbb1111-2222-3333-4444-555555555555".to_string(),
        ],
        7922,
        "127.0.0.1",
    )
    .await;

    let tmp = tempdir().unwrap();
    let ask_dir = tmp.path().join("ask");
    std::fs::create_dir_all(&ask_dir).unwrap();
    let luks = MockLuksBackend::new();
    let bundle = build_bundle_for_rig(&rig, &tmp.path().join("keys"), &luks, 15);
    assert_eq!(bundle.identity_key_mode, IdentityKeyMode::File);

    let (_ask0, sock0) = create_ask_prompt(&ask_dir, 0, &rig.expected_keys[0].0);
    let (_ask1, sock1) = create_ask_prompt(&ask_dir, 1, &rig.expected_keys[1].0);

    let http = reqwest::Client::new();
    let key_provider = AutoKeyProtectionProvider {
        force_file_fallback: true,
    };

    let outcome = run_askpass_agent(
        &bundle,
        &ask_dir,
        &http,
        &key_provider,
        &luks,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
        Duration::from_millis(200),
    )
    .await;

    match outcome {
        AskpassOutcome::Unlocked { answered_volumes } => {
            assert_eq!(answered_volumes.len(), 2);
        }
        other => panic!("expected Unlocked for both volumes, got {other:?}"),
    }

    // Verify both UNIX SOCK_DGRAM sockets received `+<hex_key>` that unlocks their LUKS volume!
    for (idx, sock) in [sock0, sock1].iter().enumerate() {
        let mut buf = [0u8; 256];
        let n = sock.recv(&mut buf).unwrap();
        assert_eq!(buf[0], b'+');
        let received_pass = &buf[1..n];
        let dev = format!("/dev/mock-vol-{idx}");
        assert!(
            luks.verify_key(&dev, received_pass).unwrap().is_some(),
            "askpass reply did not unlock {dev}"
        );
    }
}

#[tokio::test]
async fn test_askpass_staggered_boot_race_and_manual_override_and_offline_fallback() {
    let rig = TestRig::spawn(
        1,
        1,
        vec!["cccc1111-2222-3333-4444-555555555555".to_string()],
        7922,
        "127.0.0.1",
    )
    .await;

    let tmp = tempdir().unwrap();
    let ask_dir = tmp.path().join("ask");
    std::fs::create_dir_all(&ask_dir).unwrap();
    let luks = MockLuksBackend::new();
    let http = reqwest::Client::new();
    let key_provider = AutoKeyProtectionProvider {
        force_file_fallback: true,
    };

    // 1. Staggered power-outage boot race: server binds 250ms after askpass starts
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let delayed_addr = probe.local_addr().unwrap();
    drop(probe);

    let st_clone = Arc::clone(&rig.server_state);
    let delayed_srv = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let (_a, h) = spawn_server(delayed_addr, st_clone).await.unwrap();
        tokio::time::sleep(Duration::from_secs(4)).await;
        h.abort();
    });

    let mut bundle_race = build_bundle_for_rig(&rig, &tmp.path().join("k1"), &luks, 10);
    bundle_race.server_addr = delayed_addr;
    let (ask_f1, sock1) = create_ask_prompt(&ask_dir, 10, &rig.expected_keys[0].0);

    let race_out = run_askpass_agent(
        &bundle_race,
        &ask_dir,
        &http,
        &key_provider,
        &luks,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
        Duration::from_millis(100),
    )
    .await;
    delayed_srv.abort();
    assert!(matches!(race_out, AskpassOutcome::Unlocked { .. }));
    let mut rbuf = [0u8; 256];
    let n = sock1.recv(&mut rbuf).unwrap();
    assert!(n > 1);
    assert_eq!(rbuf[0], b'+');
    let _ = std::fs::remove_file(&ask_f1);

    // 2. Concurrent manual override: operator types passphrase at console/IPMI -> ask.* deleted mid-retry!
    rig.server_handle.abort();
    tokio::time::sleep(Duration::from_millis(20)).await;

    let mut bundle_override = build_bundle_for_rig(&rig, &tmp.path().join("k2"), &luks, 180);
    bundle_override.backoff_initial_ms = 5000;
    let (ask_f2, _sock2) = create_ask_prompt(&ask_dir, 20, &rig.expected_keys[0].0);
    let ask_f2_bg = ask_f2.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(90)).await;
        let _ = std::fs::remove_file(ask_f2_bg);
    });

    let start = Instant::now();
    let override_out = run_askpass_agent(
        &bundle_override,
        &ask_dir,
        &http,
        &key_provider,
        &luks,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
        Duration::from_millis(100),
    )
    .await;
    assert_eq!(override_out, AskpassOutcome::ManualOverride);
    assert!(
        start.elapsed() < Duration::from_millis(600),
        "manual override should abort immediately"
    );

    // 3. Offline timeout fallback: server dead, bounded retry budget expires cleanly -> FallbackConsole
    let mut bundle_offline = build_bundle_for_rig(&rig, &tmp.path().join("k3"), &luks, 10);
    bundle_offline.retry_budget_secs = 10; // validate() range 10..=900; cancel via token after 200ms
    let (_ask_f3, _sock3) = create_ask_prompt(&ask_dir, 30, &rig.expected_keys[0].0);
    let cancel_short = CancellationToken::new();
    let cancel_bg = cancel_short.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        cancel_bg.cancel();
    });
    let offline_out = run_askpass_agent(
        &bundle_offline,
        &ask_dir,
        &http,
        &key_provider,
        &luks,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        cancel_short,
        Duration::from_millis(50),
    )
    .await;
    assert!(matches!(
        offline_out,
        AskpassOutcome::FallbackConsole { .. }
    ));
}

#[test]
fn test_dracut_module_shellcheck_and_systemd_switchroot_lifecycle() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mod_setup = root.join("dracut/90lanlock/module-setup.sh");
    let path_unit = root.join("dracut/90lanlock/lanlock-luks-askpass.path");
    let svc_unit = root.join("dracut/90lanlock/lanlock-luks-askpass.service");

    // bash -n syntax check
    let st = Command::new("bash")
        .arg("-n")
        .arg(&mod_setup)
        .status()
        .unwrap();
    assert!(st.success(), "module-setup.sh failed bash -n");

    // shellcheck if available
    if Command::new("shellcheck").arg("--version").output().is_ok() {
        let sc = Command::new("shellcheck").arg(&mod_setup).status().unwrap();
        assert!(sc.success(), "module-setup.sh failed shellcheck");
    }

    let mod_txt = std::fs::read_to_string(&mod_setup).unwrap();
    assert!(mod_txt.contains("network crypt systemd"));
    assert!(mod_txt.contains("/usr/libexec/lanlock/lanlock-client"));
    assert!(mod_txt.contains("tpm2_unseal"));

    let path_txt = std::fs::read_to_string(&path_unit).unwrap();
    assert!(path_txt.contains("DirectoryNotEmpty=/run/systemd/ask-password"));
    assert!(path_txt.contains("Conflicts=initrd-switch-root.target"));

    let svc_txt = std::fs::read_to_string(&svc_unit).unwrap();
    assert!(svc_txt.contains("Type=oneshot"));
    assert!(svc_txt.contains("Conflicts=initrd-switch-root.target"));
    assert!(svc_txt.contains("RemainAfterExit=no"));
}
