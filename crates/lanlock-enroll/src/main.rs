use std::{
    io::{self, BufRead, Write},
    net::SocketAddr,
    path::PathBuf,
    process::ExitCode,
    time::Duration,
};

use clap::{Parser, Subcommand, ValueEnum};
use lanlock_core::{
    collectors::{
        canary::LiveCanaryCollector,
        linux::{LinuxHardwareCollector, LinuxLanCollector},
    },
    config::{ClientConfigBundle, NetMode, NetworkBootConfig},
    keyprotect::AutoKeyProtectionProvider,
    luks::CryptsetupLuksBackend,
    model::{DuressMode, PostDuressAction},
};
use lanlock_enroll::{
    admin_ops::{
        panic_arm, panic_clear, parse_panic_scope, reauthorize_client, update_duress_policy,
        verify_audit_export_file, DuressPolicyUpdateParams,
    },
    breakglass::decrypt_envelope,
    initramfs::DracutAdapter,
    registration::{
        OfflineBundleRegistrationClient, OnlineTokenRegistrationClient, RegistrationClient,
    },
    workflow::{
        enroll_client, export_breakglass, rotate_client, unenroll_client, verify_client,
        EnrollBeaconInput, EnrollRequest, RotateRequest, UnenrollRequest, WorkflowError,
    },
};
use lanlock_proto::crypto::generate_ed25519_keypair;
use uuid::Uuid;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "lanlock",
    about = "LAN Lock v1 client enrollment & lifecycle CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliNetMode {
    Dhcp,
    Static,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliDuressMode {
    FailClosedOnly,
    WipeAutounlockSlot,
    WipeAllSlots,
}

impl From<CliDuressMode> for DuressMode {
    fn from(m: CliDuressMode) -> Self {
        match m {
            CliDuressMode::FailClosedOnly => DuressMode::FailClosedOnly,
            CliDuressMode::WipeAutounlockSlot => DuressMode::WipeAutounlockSlot,
            CliDuressMode::WipeAllSlots => DuressMode::WipeAllSlots,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum CliPostDuressAction {
    ConsoleFallback,
    Halt,
    Poweroff,
}

impl From<CliPostDuressAction> for PostDuressAction {
    fn from(a: CliPostDuressAction) -> Self {
        match a {
            CliPostDuressAction::ConsoleFallback => PostDuressAction::ConsoleFallback,
            CliPostDuressAction::Halt => PostDuressAction::Halt,
            CliPostDuressAction::Poweroff => PostDuressAction::Poweroff,
        }
    }
}

#[derive(Subcommand)]
enum PanicAction {
    /// Immediately arm panic mode (blocks share release & arms opted-in duress directives).
    Arm {
        #[arg(long)]
        target: String,
        #[arg(long)]
        token: String,
        /// Target scope: `global`, `group:<name>`, or `client:<uuid>`
        #[arg(long)]
        scope: String,
        #[arg(long)]
        reason: String,
        #[arg(long, default_value = "admin-cli")]
        triggered_by: String,
    },
    /// Clear panic mode (targeted non-revoked clients remain suspended until explicitly re-authorized).
    Clear {
        #[arg(long)]
        target: String,
        #[arg(long)]
        token: String,
        /// Target scope: `global`, `group:<name>`, or `client:<uuid>`
        #[arg(long)]
        scope: String,
        #[arg(long)]
        reason: String,
        #[arg(long, default_value = "admin-cli")]
        triggered_by: String,
    },
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Commands {
    /// Guided client enrollment with LUKS binding, break-glass recovery package, and dracut rebuild.
    Enroll {
        #[arg(long = "device", required = true)]
        devices: Vec<String>,
        #[arg(long)]
        interface: String,
        #[arg(long, default_value = "00:00:00:00:00:00")]
        mac_address: String,
        #[arg(long, default_value = "lanlock-host")]
        display_name: String,
        #[arg(long)]
        server_addr: SocketAddr,
        #[arg(long)]
        server_pk_hex: String,
        #[arg(long)]
        server_admin_url: Option<String>,
        #[arg(long)]
        server_enroll_token: Option<String>,
        #[arg(long)]
        policy_id: Option<Uuid>,
        /// Format: `ID=EXCHANGE_URL,ADMIN_URL,PK_HEX,TOKEN` (ADMIN_URL/TOKEN optional for --offline-bundle)
        #[arg(long = "beacon", required = true)]
        beacons: Vec<String>,
        #[arg(long, default_value_t = 1)]
        beacon_threshold: u8,
        #[arg(long, value_enum, default_value_t = CliNetMode::Dhcp)]
        net_mode: CliNetMode,
        #[arg(long)]
        static_ip: Option<String>,
        #[arg(long)]
        static_gw: Option<String>,
        #[arg(long = "static-dns")]
        static_dns: Vec<String>,
        #[arg(long = "ntp-server")]
        ntp_servers: Vec<String>,
        #[arg(long, default_value_t = false)]
        use_relay: bool,
        #[arg(long, default_value_t = false)]
        allow_duress: bool,
        #[arg(long, default_value_t = 180)]
        retry_budget_secs: u32,
        #[arg(long, default_value_t = false)]
        use_existing_passphrase: bool,
        #[arg(long)]
        offline_bundle: Option<PathBuf>,
        #[arg(long)]
        breakglass_out: PathBuf,
        #[arg(long, default_value_t = false)]
        confirm_escrow: bool,
        #[arg(long, default_value_t = false)]
        skip_initramfs: bool,
        #[arg(long, default_value = "/etc/lanlock/client.json")]
        config_out: PathBuf,
        #[arg(long, default_value = "/etc/dracut.conf.d/90-lanlock.conf")]
        dracut_conf_out: PathBuf,
    },
    /// Non-destructive dry-run attestation and split-secret reachability verification.
    Verify {
        #[arg(long, default_value = "/etc/lanlock/client.json")]
        config: PathBuf,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Safe add-verify-remove split-secret and LUKS auto-unlock keyslot rotation.
    Rotate {
        #[arg(long, default_value = "/etc/lanlock/client.json")]
        config: PathBuf,
        #[arg(long, default_value = "/etc/dracut.conf.d/90-lanlock.conf")]
        dracut_conf: PathBuf,
        #[arg(long)]
        server_rotate_token: Option<String>,
        /// Format: `BEACON_ID=TOKEN`
        #[arg(long = "beacon-rotate-token")]
        beacon_rotate_tokens: Vec<String>,
        #[arg(long)]
        offline_bundle: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        skip_initramfs: bool,
    },
    /// Regenerate and verify a fresh offline Break-Glass Emergency Recovery Package.
    BreakglassExport {
        #[arg(long, default_value = "/etc/lanlock/client.json")]
        config: PathBuf,
        #[arg(long)]
        breakglass_out: PathBuf,
        #[arg(long, default_value_t = false)]
        use_existing_passphrase: bool,
    },
    /// Decrypt an encrypted break-glass envelope back to a standard .tar.gz offline.
    BreakglassDecrypt {
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long = "out")]
        output: PathBuf,
    },
    /// Safely revoke the dedicated auto-unlock keyslot, dracut config, and remote registrations.
    Unenroll {
        #[arg(long, default_value = "/etc/lanlock/client.json")]
        config: PathBuf,
        #[arg(long, default_value = "/etc/dracut.conf.d/90-lanlock.conf")]
        dracut_conf: PathBuf,
        #[arg(long)]
        server_revoke_token: Option<String>,
        /// Format: `BEACON_ID=TOKEN`
        #[arg(long = "beacon-revoke-token")]
        beacon_revoke_tokens: Vec<String>,
        #[arg(long)]
        offline_bundle: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        skip_initramfs: bool,
    },
    /// Arm or clear authenticated panic mode on a LAN Lock server or off-site beacon.
    Panic {
        #[command(subcommand)]
        action: PanicAction,
    },
    /// Explicitly re-authorize a suspended client after panic clear or soft-fail lockout.
    Reauthorize {
        #[arg(long)]
        target: String,
        #[arg(long)]
        token: String,
        #[arg(long)]
        client_id: Uuid,
        #[arg(long, default_value = "admin-cli")]
        triggered_by: String,
    },
    /// Configure per-client tiered duress mode, post-duress host action, and soft-fail lockout.
    DuressPolicy {
        #[arg(long)]
        target: String,
        #[arg(long)]
        token: String,
        #[arg(long)]
        client_id: Uuid,
        #[arg(long)]
        client_group: Option<String>,
        #[arg(long, value_enum)]
        mode: CliDuressMode,
        #[arg(long, default_value_t = false)]
        trigger_on_hostile_indicator: bool,
        #[arg(long, default_value_t = true)]
        trigger_on_admin_panic: bool,
        #[arg(long, default_value_t = false)]
        trigger_on_deadman_escalation: bool,
        #[arg(long, value_enum)]
        post_action: Option<CliPostDuressAction>,
        #[arg(long)]
        soft_fail_lockout_threshold: Option<u32>,
        #[arg(long)]
        soft_fail_dedup_window_secs: Option<u32>,
        /// Confirm verified offline Break-Glass Recovery Package exists (`FR-018`).
        #[arg(long, default_value_t = false)]
        breakglass_confirmed: bool,
        /// Non-interactive double-confirmation phrase (`CONFIRM-WIPE-AUTOUNLOCK-SLOT` or `CONFIRM-WIPE-ALL-SLOTS`).
        #[arg(long)]
        confirm_phrase: Option<String>,
        /// Optional local `/etc/lanlock/client.json` to synchronize local duress ceiling.
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Verify hash-chain continuity and Ed25519 signatures of an exported node audit log offline.
    AuditVerify {
        #[arg(long = "input")]
        input: PathBuf,
        #[arg(long)]
        node_pk_hex: Option<String>,
    },
}

fn read_passphrase_from_env_or_prompt(
    env_var: &str,
    prompt: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if let Ok(val) = std::env::var(env_var) {
        return Ok(Zeroizing::new(val.into_bytes()));
    }
    eprint!("{prompt}");
    let _ = io::stderr().flush();
    let mut line = Zeroizing::new(String::new());
    io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| format!("failed reading passphrase: {e}"))?;
    let trimmed = line.trim_end_matches(&['\r', '\n'][..]).as_bytes().to_vec();
    Ok(Zeroizing::new(trimmed))
}

fn parse_beacon_arg(spec: &str) -> Result<EnrollBeaconInput, String> {
    let (id, rest) = spec.split_once('=').ok_or_else(|| {
        format!("invalid --beacon spec '{spec}' (expected ID=EXCHANGE_URL,ADMIN_URL,PK_HEX,TOKEN)")
    })?;
    let parts: Vec<&str> = rest.split(',').collect();
    if parts.len() < 3 {
        return Err(format!("invalid --beacon spec '{spec}'"));
    }
    let exchange_url = parts[0].to_string();
    let admin_url = if parts[1].is_empty() {
        None
    } else {
        Some(parts[1].to_string())
    };
    let beacon_pk_hex = parts[2].to_string();
    let enroll_token = parts
        .get(3)
        .filter(|s| !s.is_empty())
        .map(|s| Zeroizing::new((*s).to_string()));
    Ok(EnrollBeaconInput {
        beacon_id: id.to_string(),
        exchange_url,
        admin_url,
        beacon_pk_hex,
        enroll_token,
        allowed_asns: Vec::new(),
    })
}

fn parse_kv_tokens(specs: &[String]) -> Vec<(String, Zeroizing<String>)> {
    specs
        .iter()
        .filter_map(|s| {
            s.split_once('=')
                .map(|(k, v)| (k.to_string(), Zeroizing::new(v.to_string())))
        })
        .collect()
}

fn workflow_exit_code(err: &WorkflowError) -> ExitCode {
    match err {
        WorkflowError::InsufficientKeyslots { .. } | WorkflowError::InvalidAdminPassphrase(_) => {
            ExitCode::from(2)
        }
        WorkflowError::BreakGlassNotConfirmed => ExitCode::from(3),
        WorkflowError::LastKeyslotGuard(_) => ExitCode::from(4),
        _ => ExitCode::FAILURE,
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cli = Cli::parse();

    let http = match reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!("lanlock: failed initializing HTTP client: {e}");
            return ExitCode::FAILURE;
        }
    };

    match cli.command {
        Commands::Enroll {
            devices,
            interface,
            mac_address,
            display_name,
            server_addr,
            server_pk_hex,
            server_admin_url,
            server_enroll_token,
            policy_id,
            beacons,
            beacon_threshold,
            net_mode,
            static_ip,
            static_gw,
            static_dns,
            ntp_servers,
            use_relay,
            allow_duress,
            retry_budget_secs,
            use_existing_passphrase,
            offline_bundle,
            breakglass_out,
            confirm_escrow,
            skip_initramfs,
            config_out,
            dracut_conf_out,
        } => {
            let parsed_beacons = match beacons
                .iter()
                .map(|s| parse_beacon_arg(s))
                .collect::<Result<Vec<_>, _>>()
            {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("lanlock enroll: {e}");
                    return ExitCode::from(2);
                }
            };
            let admin_pass = match read_passphrase_from_env_or_prompt(
                "LANLOCK_ADMIN_PASSPHRASE",
                "Enter existing LUKS administrator passphrase: ",
            ) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("lanlock enroll: {e}");
                    return ExitCode::from(2);
                }
            };

            let key_dir = config_out
                .parent()
                .unwrap_or_else(|| std::path::Path::new("/etc/lanlock"))
                .to_path_buf();

            let req = EnrollRequest {
                display_name,
                devices,
                existing_admin_passphrase: admin_pass,
                server_addr,
                server_pk_hex,
                server_admin_url,
                server_enroll_token: server_enroll_token.map(Zeroizing::new),
                policy_id,
                beacons: parsed_beacons,
                beacon_threshold_m: beacon_threshold,
                canaries: Vec::new(),
                network: NetworkBootConfig {
                    interface,
                    mac_address,
                    mode: match net_mode {
                        CliNetMode::Dhcp => NetMode::Dhcp,
                        CliNetMode::Static => NetMode::Static,
                    },
                    static_ip_cidr: static_ip,
                    static_gateway: static_gw,
                    static_dns,
                    ntp_servers: ntp_servers.clone(),
                },
                use_beacon_relay: use_relay,
                allow_duress_execution: allow_duress,
                retry_budget_secs,
                use_existing_passphrase_for_breakglass: use_existing_passphrase,
                breakglass_out: breakglass_out.clone(),
                breakglass_encrypt_passphrase: None,
                confirm_escrow,
                identity_key_dir: key_dir,
            };

            let reg = match offline_bundle {
                Some(dir) => RegistrationClient::Offline(Box::new(
                    OfflineBundleRegistrationClient::new(dir, generate_ed25519_keypair()),
                )),
                None => RegistrationClient::Online(OnlineTokenRegistrationClient::new(http)),
            };
            let luks = CryptsetupLuksBackend::default();
            let key_protect = AutoKeyProtectionProvider::default();
            let initramfs = DracutAdapter::with_paths(config_out, dracut_conf_out, skip_initramfs);
            let hw = LinuxHardwareCollector::default();
            let lan = LinuxLanCollector {
                ntp_servers,
                probe_timeout: Duration::from_millis(800),
            };

            let res = enroll_client(
                &req,
                &luks,
                &key_protect,
                &initramfs,
                &reg,
                &hw,
                &lan,
                |fp| {
                    eprintln!(
                        "Break-glass recovery package written to: {}",
                        breakglass_out.display()
                    );
                    eprint!("Confirm offline backup by typing recovery fingerprint [{fp}]: ");
                    let _ = io::stderr().flush();
                    let mut input = String::new();
                    io::stdin().lock().read_line(&mut input).is_ok()
                        && input.trim().eq_ignore_ascii_case(fp)
                },
            )
            .await;

            match res {
                Ok(out) => {
                    for w in out.warnings {
                        eprintln!("WARN: {w}");
                    }
                    println!(
                        "Enrolled client {} (epoch {}, fingerprint {})",
                        out.bundle.client_id,
                        out.bundle.share_epoch,
                        out.breakglass_manifest.recovery_fingerprint
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("lanlock enroll failed: {e}");
                    workflow_exit_code(&e)
                }
            }
        }
        Commands::Verify { config, json } => {
            let bundle = match ClientConfigBundle::read_from_path(&config) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("lanlock verify: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let key_protect = AutoKeyProtectionProvider::default();
            let hw = LinuxHardwareCollector::default();
            let lan = LinuxLanCollector {
                ntp_servers: bundle.network.ntp_servers.clone(),
                probe_timeout: Duration::from_millis(800),
            };
            let canary = LiveCanaryCollector::new(Vec::new(), Duration::from_secs(2));

            match verify_client(&bundle, &http, &key_protect, &hw, &lan, &canary).await {
                Ok(report) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&report).unwrap_or_default()
                        );
                    } else {
                        println!(
                            "Client {} (epoch {}): unlock_ok={}, hw={}, lan_gw={}, canaries={}, msg={}",
                            report.client_id,
                            report.share_epoch,
                            report.unlock_succeeded,
                            report.hardware_present,
                            report.lan_gateway_present,
                            report.canaries_verified,
                            report.message
                        );
                    }
                    if report.unlock_succeeded {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(e) => {
                    eprintln!("lanlock verify failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Commands::Rotate {
            config,
            dracut_conf,
            server_rotate_token,
            beacon_rotate_tokens,
            offline_bundle,
            skip_initramfs,
        } => {
            let mut bundle = match ClientConfigBundle::read_from_path(&config) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("lanlock rotate: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let admin_pass = match read_passphrase_from_env_or_prompt(
                "LANLOCK_ADMIN_PASSPHRASE",
                "Enter existing LUKS administrator passphrase: ",
            ) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("lanlock rotate: {e}");
                    return ExitCode::from(2);
                }
            };
            let reg = match offline_bundle {
                Some(dir) => RegistrationClient::Offline(Box::new(
                    OfflineBundleRegistrationClient::new(dir, generate_ed25519_keypair()),
                )),
                None => RegistrationClient::Online(OnlineTokenRegistrationClient::new(http)),
            };
            let luks = CryptsetupLuksBackend::default();
            let initramfs = DracutAdapter::with_paths(config, dracut_conf, skip_initramfs);
            let req = RotateRequest {
                existing_admin_passphrase: admin_pass,
                server_rotate_token: server_rotate_token.map(Zeroizing::new),
                beacon_rotate_tokens: parse_kv_tokens(&beacon_rotate_tokens),
            };
            match rotate_client(&mut bundle, &req, &luks, &initramfs, &reg).await {
                Ok(epoch) => {
                    println!("Rotated client {} to epoch {epoch}", bundle.client_id);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("lanlock rotate failed: {e}");
                    workflow_exit_code(&e)
                }
            }
        }
        Commands::BreakglassExport {
            config,
            breakglass_out,
            use_existing_passphrase,
        } => {
            let mut bundle = match ClientConfigBundle::read_from_path(&config) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("lanlock breakglass-export: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let admin_pass = match read_passphrase_from_env_or_prompt(
                "LANLOCK_ADMIN_PASSPHRASE",
                "Enter existing LUKS administrator passphrase: ",
            ) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("lanlock breakglass-export: {e}");
                    return ExitCode::from(2);
                }
            };
            let luks = CryptsetupLuksBackend::default();
            match export_breakglass(
                &mut bundle,
                "lanlock-host",
                &admin_pass,
                use_existing_passphrase,
                None,
                &breakglass_out,
                &luks,
            ) {
                Ok(m) => {
                    let _ = bundle.write_to_path(&config);
                    println!(
                        "Exported verified break-glass package (fingerprint {}) to {}",
                        m.recovery_fingerprint,
                        breakglass_out.display()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("lanlock breakglass-export failed: {e}");
                    workflow_exit_code(&e)
                }
            }
        }
        Commands::BreakglassDecrypt { input, output } => {
            let pass = match read_passphrase_from_env_or_prompt(
                "LANLOCK_BREAKGLASS_PASSPHRASE",
                "Enter break-glass archive passphrase: ",
            ) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("lanlock breakglass-decrypt: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let raw = match std::fs::read(&input) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("lanlock breakglass-decrypt: {e}");
                    return ExitCode::FAILURE;
                }
            };
            match decrypt_envelope(&raw, &pass) {
                Ok(pt) => {
                    if let Err(e) = std::fs::write(&output, pt.as_slice()) {
                        eprintln!("lanlock breakglass-decrypt: {e}");
                        return ExitCode::FAILURE;
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = std::fs::set_permissions(
                            &output,
                            std::fs::Permissions::from_mode(0o600),
                        );
                    }
                    println!("Decrypted break-glass tarball to {}", output.display());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("lanlock breakglass-decrypt failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Commands::Unenroll {
            config,
            dracut_conf,
            server_revoke_token,
            beacon_revoke_tokens,
            offline_bundle,
            skip_initramfs,
        } => {
            let bundle = match ClientConfigBundle::read_from_path(&config) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("lanlock unenroll: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let admin_pass = match read_passphrase_from_env_or_prompt(
                "LANLOCK_ADMIN_PASSPHRASE",
                "Enter existing LUKS administrator passphrase: ",
            ) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("lanlock unenroll: {e}");
                    return ExitCode::from(2);
                }
            };
            let reg = match offline_bundle {
                Some(dir) => RegistrationClient::Offline(Box::new(
                    OfflineBundleRegistrationClient::new(dir, generate_ed25519_keypair()),
                )),
                None => RegistrationClient::Online(OnlineTokenRegistrationClient::new(http)),
            };
            let luks = CryptsetupLuksBackend::default();
            let initramfs = DracutAdapter::with_paths(config, dracut_conf, skip_initramfs);
            let req = UnenrollRequest {
                existing_admin_passphrase: admin_pass,
                server_revoke_token: server_revoke_token.map(Zeroizing::new),
                beacon_revoke_tokens: parse_kv_tokens(&beacon_revoke_tokens),
            };
            match unenroll_client(&bundle, &req, &luks, &initramfs, &reg).await {
                Ok(()) => {
                    println!("Unenrolled client {}", bundle.client_id);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("lanlock unenroll failed: {e}");
                    workflow_exit_code(&e)
                }
            }
        }
        Commands::Panic { action } => match action {
            PanicAction::Arm {
                target,
                token,
                scope,
                reason,
                triggered_by,
            } => {
                let parsed_scope = match parse_panic_scope(&scope) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("lanlock panic arm: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                match panic_arm(&http, &target, &token, parsed_scope, &reason, &triggered_by).await
                {
                    Ok(resp) => {
                        println!(
                            "Panic ARMED on {} (scope={}, affected_clients={})",
                            target, resp.scope_key, resp.affected_clients
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("lanlock panic arm failed: {e}");
                        ExitCode::FAILURE
                    }
                }
            }
            PanicAction::Clear {
                target,
                token,
                scope,
                reason,
                triggered_by,
            } => {
                let parsed_scope = match parse_panic_scope(&scope) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("lanlock panic clear: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                match panic_clear(&http, &target, &token, parsed_scope, &reason, &triggered_by)
                    .await
                {
                    Ok(resp) => {
                        println!(
                            "Panic CLEARED on {} (scope={}, suspended_clients={}). Run `lanlock reauthorize` for each client to resume unattended unlock.",
                            target, resp.scope_key, resp.affected_clients
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("lanlock panic clear failed: {e}");
                        ExitCode::FAILURE
                    }
                }
            }
        },
        Commands::Reauthorize {
            target,
            token,
            client_id,
            triggered_by,
        } => match reauthorize_client(&http, &target, &token, client_id, &triggered_by).await {
            Ok(resp) => {
                println!(
                    "Re-authorized client {} on {} (status={})",
                    resp.client_id, target, resp.client_status
                );
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("lanlock reauthorize failed: {e}");
                ExitCode::FAILURE
            }
        },
        Commands::DuressPolicy {
            target,
            token,
            client_id,
            client_group,
            mode,
            trigger_on_hostile_indicator,
            trigger_on_admin_panic,
            trigger_on_deadman_escalation,
            post_action,
            soft_fail_lockout_threshold,
            soft_fail_dedup_window_secs,
            breakglass_confirmed,
            confirm_phrase,
            config,
        } => {
            let duress_mode: DuressMode = mode.into();
            let final_phrase = if let Some(expected) = duress_mode.confirmation_phrase() {
                if let Some(p) = confirm_phrase {
                    Some(p)
                } else {
                    eprintln!(
                        "WARNING: Enabling destructive duress mode `{duress_mode:?}` can permanently erase LUKS keyslots/data!"
                    );
                    eprint!("Type exact confirmation phrase [{expected}]: ");
                    let _ = io::stderr().flush();
                    let mut line = String::new();
                    let _ = io::stdin().lock().read_line(&mut line);
                    Some(line.trim().to_string())
                }
            } else {
                None
            };

            let params = DuressPolicyUpdateParams {
                client_id,
                client_group,
                duress_mode,
                trigger_on_hostile_indicator,
                trigger_on_admin_panic,
                trigger_on_deadman_escalation,
                post_duress_action: post_action.map(Into::into),
                soft_fail_lockout_threshold,
                soft_fail_dedup_window_secs,
                breakglass_confirmed,
                confirmation_phrase: final_phrase,
            };
            match update_duress_policy(&http, &target, &token, &params, config.as_deref()).await {
                Ok(()) => {
                    println!(
                        "Updated duress policy for client {} on {} (mode={:?})",
                        client_id, target, duress_mode
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("lanlock duress-policy failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Commands::AuditVerify { input, node_pk_hex } => {
            match verify_audit_export_file(&input, node_pk_hex.as_deref()) {
                Ok(report) => {
                    println!(
                        "Audit chain VERIFIED: {} entries (last_seq={}, head_hash={})",
                        report.entries_verified, report.last_seq, report.head_hash_hex
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Audit chain verification FAILED: {e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}
