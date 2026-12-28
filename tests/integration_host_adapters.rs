//! End-to-end integration tests for Optional Clevis Pin & `systemd-cryptsetup` Token Plugin
//! (`US4`, `FR-049`, `FR-050`, `SC-022`).
//!
//! Verifies:
//! 1. Standalone Clevis `lanlock` RFC 7516 compact `A256GCM` JWE + live split-secret unlock
//! 2. 2-of-2 Clevis Shamir Secret Sharing (`tpm2` + `lanlock`) composition & fail-closed outage fallback
//! 3. Zero plaintext secret leakage in Clevis JWE headers and LUKS2 `type: "lanlock"` token JSON
//! 4. Compiling `adapters/systemd-cryptsetup/libcryptsetup-token-lanlock.c` with `gcc` against
//!    `mock_libcryptsetup.h` and executing the real C ABI (`cryptsetup_token_version`, `validate`,
//!    `dump`, `open`, `buffer_free`) end-to-end (including tamper & fail-closed rejection)
//! 5. Verified opt-in duress enforcement before any adapter key unwrap (`Principle 3`)

mod common;

use std::{path::Path, process::Command};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine};
use common::TestRig;
use lanlock_client::{
    adapters::{
        clevis_decrypt_jwe_with_key, clevis_encrypt_jwe_with_key, AdapterBindingContext,
        ADAPTER_CLEVIS,
    },
    duress::{execute_verified_duress_with_power, MockPowerController},
    orchestrator::{run_unlock_orchestrator, UnlockOutcome},
};
use lanlock_core::{
    config::{
        ClientBeaconConfig, ClientConfigBundle, IdentityKeyMode, LuksKeyslotBinding, NetMode,
        NetworkBootConfig,
    },
    luks::{LuksBackend, MockLuksBackend},
    model::{DuressAction, DuressMode, DuressPolicyConfig, PostDuressAction},
    store::ServerStore,
};
use lanlock_enroll::adapters::{
    bind_luks2_lanlock_token, open_luks2_lanlock_token, unbind_luks2_lanlock_token,
    validate_luks2_token_json,
};
use lanlock_proto::shamir::{reconstruct_remote_secret, split_remote_secret};
use tempfile::tempdir;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn test_clevis_standalone_and_2_of_2_sss_tpm2_plus_lanlock_and_fail_closed() {
    let rig = TestRig::spawn(1, 1, vec!["vol-clevis-1".to_string()], 7922, "127.0.0.1").await;
    let http = reqwest::Client::new();

    // 1. Live split-secret unlock on authorized LAN produces KEK base material
    let live_key = match run_unlock_orchestrator(
        &rig.client_config(false),
        &http,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await
    {
        UnlockOutcome::Unlocked { volume_keys } => volume_keys[0].1.clone(),
        other => panic!("expected live unlock for Clevis encrypt, got {other:?}"),
    };

    let ctx = AdapterBindingContext {
        adapter: ADAPTER_CLEVIS.to_string(),
        client_id: rig.client_id,
        volume_uuid: "vol-clevis-1".to_string(),
        config_path: "/etc/lanlock/client.json".to_string(),
        server_pk_hex: hex::encode(rig.server_pk.to_bytes()),
        beacon_pks_hex: vec![hex::encode(rig.beacons[0].beacon_pk.to_bytes())],
        share_epoch: 1,
    };

    // 2. Compose a 2-of-2 Clevis SSS policy combining a local `tpm2` share + `lanlock` JWE pin!
    let luks_master_slot_key = lanlock_proto::crypto::generate_secret32();
    let shares = split_remote_secret(&luks_master_slot_key, 2, 2).unwrap();
    let tpm2_share = shares[0].1.clone();
    let lanlock_share = shares[1].1.clone();

    let lanlock_jwe =
        clevis_encrypt_jwe_with_key(&live_key, &ctx, lanlock_share.as_bytes()).unwrap();

    // Inspect JWE protected header: ZERO plaintext secret or local_share leakage (`SC-022`)
    let header_raw = B64URL
        .decode(lanlock_jwe.split('.').next().unwrap())
        .unwrap();
    let header_str = String::from_utf8(header_raw).unwrap();
    assert!(header_str.contains("\"pin\":\"lanlock\""));
    assert!(!header_str.contains(&hex::encode(lanlock_share.as_bytes())));
    assert!(!header_str.contains(&hex::encode(rig.local_share.as_bytes())));

    // 3. Re-unlock on authorized LAN -> unwrap LAN Lock SSS share -> combine with TPM2 share -> recover exact key!
    let boot_key = match run_unlock_orchestrator(
        &rig.client_config(false),
        &http,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await
    {
        UnlockOutcome::Unlocked { volume_keys } => volume_keys[0].1.clone(),
        other => panic!("expected boot unlock for Clevis decrypt, got {other:?}"),
    };
    let unwrapped_share_bytes = clevis_decrypt_jwe_with_key(
        &boot_key,
        &lanlock_jwe,
        &rig.client_id,
        &hex::encode(rig.server_pk.to_bytes()),
    )
    .unwrap();
    let recovered_share =
        lanlock_proto::crypto::Secret32::from_slice(&unwrapped_share_bytes).unwrap();
    let reconstructed =
        reconstruct_remote_secret(&[(1, &tpm2_share), (2, &recovered_share)], 2).unwrap();
    assert!(reconstructed.ct_eq(&luks_master_slot_key));

    // 4. Outage / offline beacon -> fail closed cleanly (TPM2 share alone CANNOT unlock 2-of-2 SSS!)
    let mut offline_cfg = rig.client_config(false);
    offline_cfg.beacons[0].exchange_url = "http://127.0.0.1:1/v1/beacon/exchange".to_string();
    offline_cfg.retry_budget = std::time::Duration::from_secs(1);
    let outage = run_unlock_orchestrator(
        &offline_cfg,
        &http,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;
    assert!(matches!(outage, UnlockOutcome::FallbackConsole { .. }));

    // 5. Verify shell syntax of POSIX Clevis pin wrappers (`U1`, `C1`)
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
    for rel in [
        "adapters/clevis/clevis-encrypt-lanlock",
        "adapters/clevis/clevis-decrypt-lanlock",
    ] {
        assert!(Command::new("sh")
            .arg("-n")
            .arg(repo.join(rel))
            .status()
            .unwrap()
            .success());
    }
    assert!(Command::new("bash")
        .arg("-n")
        .arg(repo.join("adapters/clevis/clevis-luks-lanlock-setup.sh"))
        .status()
        .unwrap()
        .success());
}

#[tokio::test]
async fn test_systemd_cryptsetup_c99_token_plugin_abi_header_hygiene_and_verified_duress() {
    let rig = TestRig::spawn(1, 1, vec!["vol-token-1".to_string()], 7922, "127.0.0.1").await;
    let http = reqwest::Client::new();
    let tmp = tempdir().unwrap();

    // 1. Live unlock -> bind LUKS2 `type: "lanlock"` token preserving manual recovery keyslot 0
    let live_key = match run_unlock_orchestrator(
        &rig.client_config(false),
        &http,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await
    {
        UnlockOutcome::Unlocked { volume_keys } => volume_keys[0].1.clone(),
        other => panic!("expected live unlock, got {other:?}"),
    };

    let luks = MockLuksBackend::new();
    let dev = "/dev/vda2";
    let admin_pw = b"Recovery-Passphrase-99!";
    luks.add_mock_volume(dev, "vol-token-1", 2, 32, 0, admin_pw);

    let bundle = ClientConfigBundle {
        schema_version: 1,
        client_id: rig.client_id,
        identity_key_mode: IdentityKeyMode::File,
        identity_key_path: tmp.path().join("client.key").display().to_string(),
        server_addr: rig.server_addr,
        server_pk_hex: hex::encode(rig.server_pk.to_bytes()),
        server_admin_url: None,
        beacons: vec![ClientBeaconConfig {
            beacon_id: rig.beacons[0].beacon_id.clone(),
            exchange_url: rig.beacons[0].exchange_url.clone(),
            admin_url: None,
            beacon_pk_hex: hex::encode(rig.beacons[0].beacon_pk.to_bytes()),
        }],
        beacon_threshold_m: 1,
        canaries: vec![],
        share_epoch: 1,
        use_beacon_relay: false,
        allow_duress_execution: true,
        duress_mode: DuressMode::WipeAutounlockSlot,
        post_duress_action: Some(PostDuressAction::ConsoleFallback),
        retry_budget_secs: 30,
        backoff_initial_ms: 200,
        backoff_max_ms: 1000,
        network: NetworkBootConfig {
            interface: "eth0".to_string(),
            mac_address: "aa:bb:cc:dd:ee:01".to_string(),
            mode: NetMode::Dhcp,
            static_ip_cidr: None,
            static_gateway: None,
            static_dns: vec![],
            ntp_servers: vec![],
        },
        volumes: vec![LuksKeyslotBinding {
            volume_uuid: "vol-token-1".to_string(),
            device_path: dev.to_string(),
            luks_version: 2,
            cipher: "aes-xts-plain64".to_string(),
            auto_unlock_keyslot: 1,
            breakglass_keyslot: None,
            preserved_admin_keyslot: 0,
            share_epoch: 1,
        }],
    };

    let (slot, token) = bind_luks2_lanlock_token(
        dev,
        "vol-token-1",
        admin_pw,
        &live_key,
        &bundle,
        "/etc/lanlock/client.json",
        &luks,
    )
    .unwrap();
    assert_eq!(slot, 1);

    let token_json = serde_json::to_string(&token).unwrap();
    validate_luks2_token_json(&token_json).unwrap();
    assert_eq!(
        open_luks2_lanlock_token(dev, &token, &live_key, &bundle, &luks).unwrap(),
        1
    );

    // 2. Compile real C99 `libcryptsetup-token-lanlock.c` with `gcc` and execute its exported ABI!
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
    let c_dir = repo.join("adapters/systemd-cryptsetup");
    let so_path = tmp.path().join("libcryptsetup-token-lanlock.so");
    let compile = Command::new("gcc")
        .args([
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fPIC",
            "-std=gnu99",
            "-DLANLOCK_USE_MOCK_CRYPTSETUP",
            "-shared",
            "-o",
        ])
        .arg(&so_path)
        .arg(c_dir.join("libcryptsetup-token-lanlock.c"))
        .status()
        .expect("gcc builds C99 libcryptsetup plugin");
    assert!(compile.success(), "C99 token plugin compilation failed");

    // Build a tiny C ABI driver testing version, validate (good + forbidden secret), open (success + fail-closed), buffer_free
    let mock_client_ok = tmp.path().join("mock-lanlock-ok");
    std::fs::write(
        &mock_client_ok,
        "#!/bin/sh\ncat >/dev/null\nprintf 'unwrapped-luks-secret-42'\n",
    )
    .unwrap();
    let mock_client_fail = tmp.path().join("mock-lanlock-fail");
    std::fs::write(&mock_client_fail, "#!/bin/sh\nexit 10\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&mock_client_ok, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&mock_client_fail, std::fs::Permissions::from_mode(0o755))
            .unwrap();
    }

    let harness_c = tmp.path().join("abi_harness.c");
    let harness_bin = tmp.path().join("abi_harness");
    let token_file = tmp.path().join("token.json");
    std::fs::write(&token_file, &token_json).unwrap();

    std::fs::write(
        &harness_c,
        r#"
#include <assert.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mock_libcryptsetup.h"

int main(int argc, char **argv) {
    assert(argc == 3);
    void *h = dlopen(argv[1], RTLD_NOW);
    assert(h != NULL);

    const char *(*fn_ver)(void) = dlsym(h, "cryptsetup_token_version");
    int (*fn_val)(struct crypt_device *, const char *) = dlsym(h, "cryptsetup_token_validate");
    void (*fn_dump)(struct crypt_device *, const char *) = dlsym(h, "cryptsetup_token_dump");
    int (*fn_open)(struct crypt_device *, int, char **, size_t *, void *) = dlsym(h, "cryptsetup_token_open");
    void (*fn_free)(void *, size_t) = dlsym(h, "cryptsetup_token_buffer_free");
    assert(fn_ver && fn_val && fn_dump && fn_open && fn_free);
    assert(strcmp(fn_ver(), "1.0.0") == 0);

    FILE *f = fopen(argv[2], "rb");
    assert(f != NULL);
    char buf[8192];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    buf[n] = '\0';
    fclose(f);

    struct crypt_device cd = { .token_json = buf };
    assert(fn_val(&cd, buf) == 0);
    assert(fn_val(&cd, "{\"type\":\"lanlock\",\"local_share\":\"leaked\"}") != 0);
    fn_dump(&cd, buf);

    char *key = NULL;
    size_t key_len = 0;
    int r = fn_open(&cd, 0, &key, &key_len, NULL);
    if (getenv("EXPECT_FAIL")) {
        assert(r != 0);
        assert(key == NULL);
    } else {
        assert(r == 0);
        assert(key_len == strlen("unwrapped-luks-secret-42"));
        assert(memcmp(key, "unwrapped-luks-secret-42", key_len) == 0);
        fn_free(key, key_len);
    }
    dlclose(h);
    return 0;
}
"#,
    )
    .unwrap();

    let build_harness = Command::new("gcc")
        .arg("-O2")
        .arg("-I")
        .arg(&c_dir)
        .arg(&harness_c)
        .arg("-ldl")
        .arg("-o")
        .arg(&harness_bin)
        .status()
        .expect("gcc builds ABI harness");
    assert!(build_harness.success());

    // Execute C ABI happy path
    let run_ok = Command::new(&harness_bin)
        .arg(&so_path)
        .arg(&token_file)
        .env("LANLOCK_CLIENT_BIN", &mock_client_ok)
        .status()
        .unwrap();
    assert!(run_ok.success());

    // Execute C ABI fail-closed path (client exits 10 -> token_open returns -EPERM, NULL buffer)
    let run_fail = Command::new(&harness_bin)
        .arg(&so_path)
        .arg(&token_file)
        .env("LANLOCK_CLIENT_BIN", &mock_client_fail)
        .env("EXPECT_FAIL", "1")
        .status()
        .unwrap();
    assert!(run_fail.success());

    // 3. Verified opt-in duress wipes ONLY the auto-unlock token slot 1 and preserves recovery slot 0 (`Principle 3` & `6`)
    let mut pol = rig
        .server_store
        .get_policy(&rig.policy.policy_id)
        .unwrap()
        .unwrap();
    pol.duress_config = DuressPolicyConfig::from_mode(DuressMode::WipeAutounlockSlot);
    pol.duress_config.trigger_on_admin_panic = true;
    rig.server_store.upsert_policy(pol).unwrap();
    rig.server_store
        .upsert_panic_state(lanlock_core::model::PanicStateRecord {
            scope_key: "global".to_string(),
            scope: lanlock_core::model::PanicScope::Global,
            armed: true,
            reason: "seizure drill".to_string(),
            armed_at_utc: chrono::Utc::now().to_rfc3339(),
            cleared_at_utc: None,
            triggered_by: "admin".to_string(),
        })
        .unwrap();

    let mut duress_cfg = rig.client_config(false);
    duress_cfg.allow_duress_execution = true;
    let out = run_unlock_orchestrator(
        &duress_cfg,
        &http,
        &rig.hw,
        &rig.lan,
        &rig.canary,
        CancellationToken::new(),
    )
    .await;
    match out {
        UnlockOutcome::DuressVerified { action, .. } => {
            assert_eq!(action, DuressAction::RevokeAutoSlot);
            let power = MockPowerController::new(false);
            execute_verified_duress_with_power(
                bundle.allow_duress_execution,
                bundle.duress_mode,
                bundle.post_duress_action,
                action,
                &bundle.volumes,
                &luks,
                &power,
            )
            .unwrap();
        }
        other => panic!("expected verified duress outcome, got {other:?}"),
    }
    // Slot 1 erased; manual recovery slot 0 remains 100% intact!
    assert!(open_luks2_lanlock_token(dev, &token, &live_key, &bundle, &luks).is_err());
    assert!(luks.verify_key(dev, admin_pw).unwrap().is_some());
    // Attempting unbind on the last remaining manual slot 0 is refused by LastSlotGuard
    assert!(unbind_luks2_lanlock_token(dev, 0, admin_pw, &luks).is_err());
}
