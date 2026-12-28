//! End-to-end integration tests for Debian (`initramfs-tools`) & Arch (`mkinitcpio`) adapters
//! (`US3`, `FR-048`, `SC-020`).
//!
//! Verifies:
//! 1. Syntax & lifecycle validation of all Debian `initramfs-tools/` and Arch `mkinitcpio/` hooks
//! 2. `InitramfsToolsAdapter` and `MkinitcpioAdapter` (BusyBox `encrypt` + systemd `sd-encrypt`)
//!    staging, DHCP/static rendering, failure rollback, and unenroll cleanup
//! 3. Debian `lanlock-keyscript` wrapper executing live fail-closed fallback to mock askpass
//! 4. Full enrollment + offline break-glass unlock + unenroll workflow using Debian & Arch adapters

mod common;

use std::{path::Path, process::Command};

use common::TestRig;
use lanlock_core::{
    config::{
        ClientBeaconConfig, ClientConfigBundle, IdentityKeyMode, LuksKeyslotBinding, NetMode,
        NetworkBootConfig,
    },
    keyprotect::AutoKeyProtectionProvider,
    luks::{LuksBackend, MockLuksBackend},
};
use lanlock_enroll::{
    breakglass::decrypt_envelope_auto,
    initramfs::{
        render_initramfs_net_conf, render_mkinitcpio_dropin, InitramfsAdapter,
        InitramfsToolsAdapter, MkinitcpioAdapter,
    },
    registration::{OfflineBundleRegistrationClient, RegistrationClient},
    workflow::{enroll_client, unenroll_client, EnrollBeaconInput, EnrollRequest, UnenrollRequest},
};
use lanlock_proto::crypto::generate_ed25519_keypair;
use tempfile::tempdir;
use uuid::Uuid;
use zeroize::Zeroizing;

fn sample_bundle(cid: Uuid, mode: NetMode) -> ClientConfigBundle {
    ClientConfigBundle {
        schema_version: 1,
        client_id: cid,
        identity_key_mode: IdentityKeyMode::File,
        identity_key_path: "/etc/lanlock/client.key".to_string(),
        server_addr: "127.0.0.1:7443".parse().unwrap(),
        server_pk_hex: "11".repeat(32),
        server_admin_url: None,
        beacons: vec![ClientBeaconConfig {
            beacon_id: "b1".to_string(),
            exchange_url: "https://beacon.example/v1/beacon/exchange".to_string(),
            admin_url: None,
            beacon_pk_hex: "22".repeat(32),
        }],
        beacon_threshold_m: 1,
        canaries: vec![],
        share_epoch: 1,
        use_beacon_relay: false,
        allow_duress_execution: false,
        duress_mode: Default::default(),
        post_duress_action: None,
        retry_budget_secs: 180,
        backoff_initial_ms: 500,
        backoff_max_ms: 8000,
        network: NetworkBootConfig {
            interface: "ens3".to_string(),
            mac_address: "aa:bb:cc:dd:ee:10".to_string(),
            mode,
            static_ip_cidr: (mode == NetMode::Static).then(|| "192.168.77.20/24".to_string()),
            static_gateway: (mode == NetMode::Static).then(|| "192.168.77.1".to_string()),
            static_dns: if mode == NetMode::Static {
                vec!["192.168.77.1".to_string()]
            } else {
                vec![]
            },
            ntp_servers: vec![],
        },
        volumes: vec![LuksKeyslotBinding {
            volume_uuid: "vol-distro-1".to_string(),
            device_path: "/dev/vda2".to_string(),
            luks_version: 2,
            cipher: "aes-xts-plain64".to_string(),
            auto_unlock_keyslot: 1,
            breakglass_keyslot: None,
            preserved_admin_keyslot: 0,
            share_epoch: 1,
        }],
    }
}

#[test]
fn test_debian_and_arch_hook_scripts_syntax_and_switchroot_lifecycle() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
    let sh_scripts = [
        "initramfs-tools/hooks/lanlock",
        "initramfs-tools/scripts/init-premount/lanlock-net",
        "initramfs-tools/scripts/local-bottom/lanlock-cleanup",
        "initramfs-tools/lib/lanlock-keyscript",
        "mkinitcpio/hooks/lanlock",
    ];
    for rel in sh_scripts {
        let p = repo.join(rel);
        let status = Command::new("sh")
            .arg("-n")
            .arg(&p)
            .status()
            .expect("sh -n runs");
        assert!(status.success(), "sh -n failed for {rel}");
    }

    let bash_scripts = [
        "mkinitcpio/install/lanlock",
        "mkinitcpio/install/sd-lanlock",
    ];
    for rel in bash_scripts {
        let p = repo.join(rel);
        let status = Command::new("bash")
            .arg("-n")
            .arg(&p)
            .status()
            .expect("bash -n runs");
        assert!(status.success(), "bash -n failed for {rel}");
    }

    // Arch sd-encrypt systemd service stops cleanly on switch-root (zero post-boot daemon!)
    let unit =
        std::fs::read_to_string(repo.join("mkinitcpio/systemd/lanlock-askpass.service")).unwrap();
    assert!(unit.contains("Conflicts=initrd-switch-root.target"));
    assert!(unit.contains("lanlock-client askpass"));
}

#[test]
fn test_initramfs_tools_and_mkinitcpio_adapters_stage_rollback_and_cleanup() {
    let tmp = tempdir().unwrap();
    let cid = Uuid::new_v4();

    // 1. Debian initramfs-tools adapter (static IPv4 + rollback on rebuild failure)
    let deb_cfg = tmp.path().join("deb/client.json");
    let deb_net = tmp.path().join("deb/initramfs-net.conf");
    let mut deb = InitramfsToolsAdapter::with_paths(deb_cfg.clone(), deb_net.clone(), false);
    deb.update_bin = "/bin/false".to_string(); // simulate `update-initramfs -u` failure!
    deb.stage_config(&sample_bundle(cid, NetMode::Static))
        .unwrap();
    assert!(deb_cfg.exists());
    let rendered = std::fs::read_to_string(&deb_net).unwrap();
    assert!(rendered.contains("LANLOCK_NET_MODE='static'"));
    assert!(rendered.contains("LANLOCK_STATIC_CIDR='192.168.77.20/24'"));
    assert!(deb.rebuild().is_err());
    deb.rollback().unwrap();
    assert!(!deb_cfg.exists());
    assert!(!deb_net.exists());

    // 2. Arch mkinitcpio BusyBox + systemd modes
    for systemd_mode in [false, true] {
        let tag = if systemd_mode { "arch-sd" } else { "arch-bb" };
        let cfg = tmp.path().join(format!("{tag}/client.json"));
        let net = tmp.path().join(format!("{tag}/initramfs-net.conf"));
        let dropin = tmp.path().join(format!("{tag}/90-lanlock.conf"));
        let arch = MkinitcpioAdapter::with_paths(
            cfg.clone(),
            net.clone(),
            dropin.clone(),
            systemd_mode,
            true,
        );
        arch.stage_config(&sample_bundle(cid, NetMode::Dhcp))
            .unwrap();
        let dropin_text = std::fs::read_to_string(&dropin).unwrap();
        assert_eq!(dropin_text, render_mkinitcpio_dropin(systemd_mode));
        let net_text =
            render_initramfs_net_conf(&sample_bundle(cid, NetMode::Dhcp).network).unwrap();
        assert!(net_text.contains("LANLOCK_NET_MODE='dhcp'"));
        arch.rebuild().unwrap();
        arch.cleanup().unwrap();
        assert!(!cfg.exists());
        assert!(!dropin.exists());
    }
}

#[test]
fn test_debian_keyscript_falls_back_cleanly_to_console_askpass_when_client_unavailable() {
    let tmp = tempdir().unwrap();
    let mock_askpass = tmp.path().join("mock-askpass");
    std::fs::write(
        &mock_askpass,
        "#!/bin/sh\nprintf 'manual-console-passphrase'\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&mock_askpass, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let keyscript =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("initramfs-tools/lib/lanlock-keyscript");
    let out = Command::new("sh")
        .arg(&keyscript)
        .env("LANLOCK_CLIENT_BIN", "/nonexistent/lanlock-client")
        .env("LANLOCK_CONFIG", "/nonexistent/client.json")
        .env("LANLOCK_ASKPASS_BIN", &mock_askpass)
        .env("CRYPTTAB_NAME", "cryptroot")
        .output()
        .expect("run lanlock-keyscript");
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "manual-console-passphrase"
    );
}

#[tokio::test]
async fn test_debian_and_arch_full_enroll_breakglass_verify_and_unenroll_parity() {
    let rig = TestRig::spawn(1, 1, vec!["vol-deb-arch-1".to_string()], 7922, "127.0.0.1").await;
    let tmp = tempdir().unwrap();

    // Test both InitramfsToolsAdapter and MkinitcpioAdapter inside the real `enroll_client` workflow
    for (name, adapter) in [
        (
            "debian",
            Box::new(InitramfsToolsAdapter::with_paths(
                tmp.path().join("deb_enr/client.json"),
                tmp.path().join("deb_enr/initramfs-net.conf"),
                true,
            )) as Box<dyn InitramfsAdapter>,
        ),
        (
            "arch",
            Box::new(MkinitcpioAdapter::with_paths(
                tmp.path().join("arch_enr/client.json"),
                tmp.path().join("arch_enr/initramfs-net.conf"),
                tmp.path().join("arch_enr/90-lanlock.conf"),
                true,
                true,
            )) as Box<dyn InitramfsAdapter>,
        ),
    ] {
        let luks = MockLuksBackend::new();
        let dev = format!("/dev/vda-{name}");
        let manual_pass = b"Admin-Manual-Recovery-99!";
        luks.add_mock_volume(&dev, &format!("vol-{name}-1"), 2, 32, 0, manual_pass);

        let bg_out = tmp.path().join(format!("{name}-bg.llbg"));
        let key_dir = tmp.path().join(format!("{name}-keys"));
        let offline_dir = tmp.path().join(format!("{name}-offline"));
        let key_protect = AutoKeyProtectionProvider::default();
        let reg = RegistrationClient::Offline(Box::new(OfflineBundleRegistrationClient::new(
            offline_dir,
            generate_ed25519_keypair(),
        )));

        let req = EnrollRequest {
            display_name: format!("{name}-host"),
            devices: vec![dev.clone()],
            existing_admin_passphrase: Zeroizing::new(manual_pass.to_vec()),
            server_addr: rig.server_addr,
            server_pk_hex: hex::encode(rig.server_pk.to_bytes()),
            server_admin_url: None,
            server_enroll_token: None,
            policy_id: Some(rig.policy.policy_id),
            beacons: vec![EnrollBeaconInput {
                beacon_id: rig.beacons[0].beacon_id.clone(),
                exchange_url: rig.beacons[0].exchange_url.clone(),
                admin_url: None,
                beacon_pk_hex: hex::encode(rig.beacons[0].beacon_pk.to_bytes()),
                enroll_token: None,
                allowed_asns: vec![7922],
            }],
            beacon_threshold_m: 1,
            canaries: vec![],
            network: sample_bundle(Uuid::new_v4(), NetMode::Dhcp).network,
            use_beacon_relay: false,
            allow_duress_execution: false,
            retry_budget_secs: 60,
            use_existing_passphrase_for_breakglass: false,
            breakglass_out: bg_out.clone(),
            breakglass_encrypt_passphrase: Some(Zeroizing::new(
                b"Breakglass-Passphrase-99!".to_vec(),
            )),
            breakglass_pubkey: None,
            breakglass_escrow: None,
            confirm_escrow: false,
            identity_key_dir: key_dir,
        };

        let res = enroll_client(
            &req,
            &luks,
            &key_protect,
            adapter.as_ref(),
            &reg,
            &rig.hw,
            &rig.lan,
            |_fp| true,
        )
        .await
        .expect("distro enrollment succeeds");

        // Break-glass recovery unlocks volume offline with zero network (`SC-020`)
        let bg_bytes = std::fs::read(&bg_out).unwrap();
        let tar_gz =
            decrypt_envelope_auto(&bg_bytes, Some(b"Breakglass-Passphrase-99!"), None).unwrap();
        assert!(!tar_gz.is_empty());
        assert_eq!(res.breakglass_manifest.volumes.len(), 1);
        let rec_key = res.recovery_key.expect("generated recovery key included");
        assert!(luks
            .verify_key(&dev, rec_key.trim().as_bytes())
            .unwrap()
            .is_some());
        assert!(luks.verify_key(&dev, manual_pass).unwrap().is_some());

        // Unenroll removes auto-unlock slot while keeping manual passphrase intact!
        unenroll_client(
            &res.bundle,
            &UnenrollRequest {
                existing_admin_passphrase: Zeroizing::new(manual_pass.to_vec()),
                server_revoke_token: None,
                beacon_revoke_tokens: vec![],
            },
            &luks,
            adapter.as_ref(),
            &reg,
        )
        .await
        .expect("distro unenroll succeeds");
        assert!(luks.verify_key(&dev, manual_pass).unwrap().is_some());
    }
}
