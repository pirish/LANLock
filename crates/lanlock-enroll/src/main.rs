use std::{
    io::{self, BufRead, Write},
    net::SocketAddr,
    path::PathBuf,
    process::ExitCode,
    time::Duration,
};

use clap::{Parser, Subcommand, ValueEnum};
use lanlock_core::{
    appliance::EnrollmentDescriptor,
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
    adapters::{bind_luks2_lanlock_token, unbind_luks2_lanlock_token, validate_luks2_token_json},
    admin_ops::{
        panic_arm, panic_clear, parse_panic_scope, reauthorize_client, update_duress_policy,
        verify_audit_export_file, DuressPolicyUpdateParams,
    },
    breakglass::{decrypt_envelope_auto, generate_breakglass_asymmetric_keypair},
    initramfs::{
        detect_initramfs_backend, DracutAdapter, InitramfsAdapter, InitramfsBackendKind,
        InitramfsToolsAdapter, MkinitcpioAdapter,
    },
    registration::{
        OfflineBundleRegistrationClient, OnlineTokenRegistrationClient, RegistrationClient,
    },
    workflow::{
        enroll_client, export_breakglass, rotate_client, unenroll_client, verify_client,
        EnrollBeaconInput, EnrollEscrowConfig, EnrollRequest, RotateRequest, UnenrollRequest,
        WorkflowError,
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
enum CliInitramfsBackend {
    Auto,
    Dracut,
    InitramfsTools,
    Mkinitcpio,
    MkinitcpioSd,
}

fn build_initramfs_adapter(
    choice: CliInitramfsBackend,
    config_path: PathBuf,
    dracut_conf_path: PathBuf,
    skip_rebuild: bool,
) -> Box<dyn InitramfsAdapter> {
    let kind = match choice {
        CliInitramfsBackend::Auto => detect_initramfs_backend(),
        CliInitramfsBackend::Dracut => InitramfsBackendKind::Dracut,
        CliInitramfsBackend::InitramfsTools => InitramfsBackendKind::InitramfsTools,
        CliInitramfsBackend::Mkinitcpio => InitramfsBackendKind::MkinitcpioBusyBox,
        CliInitramfsBackend::MkinitcpioSd => InitramfsBackendKind::MkinitcpioSystemd,
    };
    match kind {
        InitramfsBackendKind::Dracut => Box::new(DracutAdapter::with_paths(
            config_path,
            dracut_conf_path,
            skip_rebuild,
        )),
        InitramfsBackendKind::InitramfsTools => Box::new(InitramfsToolsAdapter::with_paths(
            config_path,
            PathBuf::from("/etc/lanlock/initramfs-net.conf"),
            skip_rebuild,
        )),
        InitramfsBackendKind::MkinitcpioBusyBox => Box::new(MkinitcpioAdapter::with_paths(
            config_path,
            PathBuf::from("/etc/lanlock/initramfs-net.conf"),
            PathBuf::from("/etc/mkinitcpio.conf.d/90-lanlock.conf"),
            false,
            skip_rebuild,
        )),
        InitramfsBackendKind::MkinitcpioSystemd => Box::new(MkinitcpioAdapter::with_paths(
            config_path,
            PathBuf::from("/etc/lanlock/initramfs-net.conf"),
            PathBuf::from("/etc/mkinitcpio.conf.d/90-lanlock.conf"),
            true,
            skip_rebuild,
        )),
    }
}

#[derive(Subcommand)]
enum TokenAction {
    /// Bind a dedicated LUKS2 keyslot to a `type = "lanlock"` systemd-cryptsetup token (`FR-049`).
    Bind {
        #[arg(long)]
        device: String,
        #[arg(long)]
        volume_uuid: String,
        #[arg(long, default_value = "/etc/lanlock/client.json")]
        config: PathBuf,
        #[arg(long)]
        token_out: PathBuf,
    },
    /// Validate a LUKS2 `type = "lanlock"` token JSON file for schema and zero-secret hygiene.
    Validate {
        #[arg(long = "in")]
        input: PathBuf,
    },
    /// Print non-secret binding metadata of a LUKS2 `type = "lanlock"` token JSON file.
    Status {
        #[arg(long = "in")]
        input: PathBuf,
    },
    /// Safely unbind a LAN Lock LUKS2 token keyslot while preserving manual recovery slot(s).
    Unbind {
        #[arg(long)]
        device: String,
        #[arg(long)]
        keyslot: u8,
    },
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
        server_addr: Option<SocketAddr>,
        #[arg(long)]
        server_pk_hex: Option<String>,
        #[arg(long)]
        server_admin_url: Option<String>,
        #[arg(long)]
        server_enroll_token: Option<String>,
        /// Safe Linux FD (`/proc/self/fd/<fd>`) supplying transient LUKS passphrase (`FR-035`).
        #[arg(long)]
        luks_passphrase_fd: Option<u32>,
        /// Safe Linux FD supplying 64-hex server enrollment token (`FR-035`).
        #[arg(long)]
        server_enroll_token_fd: Option<u32>,
        /// Safe Linux FD supplying an `LLDESC1:...` Enrollment Descriptor (`FR-032`, `FR-035`).
        #[arg(long)]
        descriptor_fd: Option<u32>,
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
        /// Safe Linux FD supplying optional `LANLOCKBG1` break-glass archive passphrase (`FR-035`).
        #[arg(long)]
        breakglass_passphrase_fd: Option<u32>,
        /// Optional `LLBGPK1:...` X25519 recipient public key for `LANLOCKBG2` sealing (`FR-036`).
        #[arg(long)]
        breakglass_pubkey: Option<String>,
        /// Optional authenticated `https://` escrow upload endpoint (`FR-036`).
        #[arg(long)]
        breakglass_escrow_url: Option<String>,
        /// Safe Linux FD supplying optional Bearer token for HTTPS escrow upload (`FR-035`).
        #[arg(long)]
        breakglass_escrow_token_fd: Option<u32>,
        /// Optional custom PEM CA bundle for HTTPS escrow server verification.
        #[arg(long)]
        breakglass_escrow_ca_bundle: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        confirm_escrow: bool,
        #[arg(long, default_value_t = false)]
        skip_initramfs: bool,
        /// Print machine-readable JSON enrollment summary for Anaconda GUI/TUI integration.
        #[arg(long, default_value_t = false)]
        json_summary: bool,
        #[arg(long, default_value = "/etc/lanlock/client.json")]
        config_out: PathBuf,
        #[arg(long, default_value = "/etc/dracut.conf.d/90-lanlock.conf")]
        dracut_conf_out: PathBuf,
        /// Target Linux initramfs generator (`auto`, `dracut`, `initramfs-tools`, `mkinitcpio`, `mkinitcpio-sd`).
        #[arg(long, value_enum, default_value_t = CliInitramfsBackend::Auto)]
        initramfs: CliInitramfsBackend,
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
        /// Target Linux initramfs generator (`auto`, `dracut`, `initramfs-tools`, `mkinitcpio`, `mkinitcpio-sd`).
        #[arg(long, value_enum, default_value_t = CliInitramfsBackend::Auto)]
        initramfs: CliInitramfsBackend,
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
    /// Generate an offline X25519 keypair (`LLBGPK1:` / `LLBGSK1:`) for `LANLOCKBG2` Kickstart sealing (`FR-036`).
    BreakglassKeygen {
        #[arg(long = "pub")]
        pub_out: PathBuf,
        #[arg(long = "priv")]
        priv_out: PathBuf,
    },
    /// Decrypt an encrypted break-glass envelope (`LANLOCKBG1` or `LANLOCKBG2`) back to a standard .tar.gz offline.
    BreakglassDecrypt {
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long = "out")]
        output: PathBuf,
        /// Safe Linux FD supplying passphrase for `LANLOCKBG1` decryption.
        #[arg(long)]
        passphrase_fd: Option<u32>,
        /// Path to offline X25519 private key file (`LLBGSK1:...`) for `LANLOCKBG2` decryption.
        #[arg(long)]
        private_key: Option<PathBuf>,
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
        /// Target Linux initramfs generator (`auto`, `dracut`, `initramfs-tools`, `mkinitcpio`, `mkinitcpio-sd`).
        #[arg(long, value_enum, default_value_t = CliInitramfsBackend::Auto)]
        initramfs: CliInitramfsBackend,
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
    /// Manage optional `systemd-cryptsetup` LUKS2 `type = "lanlock"` external tokens (`FR-049`, `FR-050`).
    Token {
        #[command(subcommand)]
        action: TokenAction,
    },
}

fn read_secret_from_fd(fd: u32) -> Result<Zeroizing<Vec<u8>>, String> {
    let path = format!("/proc/self/fd/{fd}");
    let mut raw = Zeroizing::new(
        std::fs::read(&path).map_err(|e| format!("failed reading secret from fd {fd}: {e}"))?,
    );
    while matches!(raw.last(), Some(b'\n' | b'\r')) {
        raw.pop();
    }
    Ok(raw)
}

fn read_secret_string_from_fd(fd: u32) -> Result<Zeroizing<String>, String> {
    let bytes = read_secret_from_fd(fd)?;
    let s = String::from_utf8(bytes.to_vec())
        .map_err(|e| format!("fd {fd} contained non-UTF8 secret: {e}"))?;
    Ok(Zeroizing::new(s))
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
            luks_passphrase_fd,
            server_enroll_token_fd,
            descriptor_fd,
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
            breakglass_passphrase_fd,
            breakglass_pubkey,
            breakglass_escrow_url,
            breakglass_escrow_token_fd,
            breakglass_escrow_ca_bundle,
            confirm_escrow,
            skip_initramfs,
            json_summary,
            config_out,
            dracut_conf_out,
            initramfs: initramfs_choice,
        } => {
            if breakglass_passphrase_fd.is_some() && breakglass_pubkey.is_some() {
                eprintln!(
                    "lanlock enroll: --breakglass-passphrase-fd and --breakglass-pubkey are mutually exclusive"
                );
                return ExitCode::from(2);
            }

            let parsed_desc = match descriptor_fd {
                Some(fd) => {
                    let raw = match read_secret_string_from_fd(fd) {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("lanlock enroll: {e}");
                            return ExitCode::from(2);
                        }
                    };
                    match EnrollmentDescriptor::decode(&raw) {
                        Ok(d) => Some(d),
                        Err(e) => {
                            eprintln!("lanlock enroll: invalid descriptor: {e}");
                            return ExitCode::from(2);
                        }
                    }
                }
                None => None,
            };

            let resolved_server_addr = match server_addr.or_else(|| {
                parsed_desc
                    .as_ref()
                    .and_then(|d| d.server_unlock_addr.parse::<SocketAddr>().ok())
            }) {
                Some(a) => a,
                None => {
                    eprintln!("lanlock enroll: --server-addr or valid --descriptor-fd is required");
                    return ExitCode::from(2);
                }
            };
            let resolved_server_pk_hex = match server_pk_hex
                .or_else(|| parsed_desc.as_ref().map(|d| d.server_pk_hex.clone()))
            {
                Some(pk) => pk,
                None => {
                    eprintln!(
                        "lanlock enroll: --server-pk-hex or valid --descriptor-fd is required"
                    );
                    return ExitCode::from(2);
                }
            };
            let resolved_server_admin_url = server_admin_url
                .or_else(|| parsed_desc.as_ref().map(|d| d.server_admin_url.clone()));
            let resolved_policy_id =
                policy_id.or_else(|| parsed_desc.as_ref().and_then(|d| d.policy_id));

            let resolved_enroll_token = if let Some(fd) = server_enroll_token_fd {
                match read_secret_string_from_fd(fd) {
                    Ok(t) => Some(t),
                    Err(e) => {
                        eprintln!("lanlock enroll: {e}");
                        return ExitCode::from(2);
                    }
                }
            } else if let Some(t) = server_enroll_token {
                Some(Zeroizing::new(t))
            } else {
                parsed_desc
                    .as_ref()
                    .map(|d| Zeroizing::new(d.enroll_token.clone()))
            };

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
            let admin_pass = if let Some(fd) = luks_passphrase_fd {
                match read_secret_from_fd(fd) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("lanlock enroll: {e}");
                        return ExitCode::from(2);
                    }
                }
            } else {
                match read_passphrase_from_env_or_prompt(
                    "LANLOCK_ADMIN_PASSPHRASE",
                    "Enter existing LUKS administrator passphrase: ",
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("lanlock enroll: {e}");
                        return ExitCode::from(2);
                    }
                }
            };

            let bg_passphrase = match breakglass_passphrase_fd {
                Some(fd) => match read_secret_from_fd(fd) {
                    Ok(p) => Some(p),
                    Err(e) => {
                        eprintln!("lanlock enroll: {e}");
                        return ExitCode::from(2);
                    }
                },
                None => None,
            };

            let escrow_cfg = match breakglass_escrow_url {
                Some(url) => {
                    let bearer = match breakglass_escrow_token_fd {
                        Some(fd) => match read_secret_string_from_fd(fd) {
                            Ok(t) => Some(t),
                            Err(e) => {
                                eprintln!("lanlock enroll: {e}");
                                return ExitCode::from(2);
                            }
                        },
                        None => None,
                    };
                    Some(EnrollEscrowConfig {
                        endpoint_url: url,
                        bearer_token: bearer,
                        ca_bundle_pem_path: breakglass_escrow_ca_bundle,
                        allow_insecure_loopback_http: false,
                    })
                }
                None => None,
            };

            let key_dir = config_out
                .parent()
                .unwrap_or_else(|| std::path::Path::new("/etc/lanlock"))
                .to_path_buf();

            let req = EnrollRequest {
                display_name,
                devices,
                existing_admin_passphrase: admin_pass,
                server_addr: resolved_server_addr,
                server_pk_hex: resolved_server_pk_hex,
                server_admin_url: resolved_server_admin_url,
                server_enroll_token: resolved_enroll_token,
                policy_id: resolved_policy_id,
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
                breakglass_encrypt_passphrase: bg_passphrase,
                breakglass_pubkey,
                breakglass_escrow: escrow_cfg,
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
            let initramfs = build_initramfs_adapter(
                initramfs_choice,
                config_out,
                dracut_conf_out,
                skip_initramfs,
            );
            let hw = LinuxHardwareCollector::default();
            let lan = LinuxLanCollector {
                ntp_servers,
                probe_timeout: Duration::from_millis(800),
            };

            let res = enroll_client(
                &req,
                &luks,
                &key_protect,
                initramfs.as_ref(),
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
                    for w in &out.warnings {
                        eprintln!("WARN: {w}");
                    }
                    if json_summary {
                        let summary = serde_json::json!({
                            "client_id": out.bundle.client_id,
                            "share_epoch": out.bundle.share_epoch,
                            "recovery_fingerprint": out.breakglass_manifest.recovery_fingerprint,
                            "enrolled_volumes": out.breakglass_manifest.volumes.iter().map(|v| v.volume_uuid.clone()).collect::<Vec<_>>(),
                            "recovery_key": out.recovery_key.as_deref().map(String::as_str),
                            "escrow_receipt": out.escrow_receipt,
                            "warnings": out.warnings,
                        });
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&summary).unwrap_or_default()
                        );
                    } else {
                        println!(
                            "Enrolled client {} (epoch {}, fingerprint {})",
                            out.bundle.client_id,
                            out.bundle.share_epoch,
                            out.breakglass_manifest.recovery_fingerprint
                        );
                    }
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
            initramfs: initramfs_choice,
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
            let initramfs =
                build_initramfs_adapter(initramfs_choice, config, dracut_conf, skip_initramfs);
            let req = RotateRequest {
                existing_admin_passphrase: admin_pass,
                server_rotate_token: server_rotate_token.map(Zeroizing::new),
                beacon_rotate_tokens: parse_kv_tokens(&beacon_rotate_tokens),
            };
            match rotate_client(&mut bundle, &req, &luks, initramfs.as_ref(), &reg).await {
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
        Commands::BreakglassKeygen { pub_out, priv_out } => {
            let (pub_str, priv_str) = generate_breakglass_asymmetric_keypair();
            if let Some(p) = pub_out.parent() {
                let _ = std::fs::create_dir_all(p);
            }
            if let Some(p) = priv_out.parent() {
                let _ = std::fs::create_dir_all(p);
            }
            if let Err(e) = std::fs::write(&pub_out, format!("{pub_str}\n")) {
                eprintln!("lanlock breakglass-keygen: failed writing public key: {e}");
                return ExitCode::FAILURE;
            }
            if let Err(e) = std::fs::write(&priv_out, format!("{}\n", priv_str.as_str())) {
                eprintln!("lanlock breakglass-keygen: failed writing private key: {e}");
                return ExitCode::FAILURE;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&priv_out, std::fs::Permissions::from_mode(0o600));
            }
            println!(
                "Generated LANLOCKBG2 X25519 keypair:\n  Public (safe for Kickstart): {} ({})\n  Private (store offline 0600): {}",
                pub_str,
                pub_out.display(),
                priv_out.display()
            );
            ExitCode::SUCCESS
        }
        Commands::BreakglassDecrypt {
            input,
            output,
            passphrase_fd,
            private_key,
        } => {
            let raw = match std::fs::read(&input) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("lanlock breakglass-decrypt: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let priv_str = match private_key {
                Some(p) => match std::fs::read_to_string(&p) {
                    Ok(s) => Some(Zeroizing::new(s)),
                    Err(e) => {
                        eprintln!("lanlock breakglass-decrypt: failed reading private key: {e}");
                        return ExitCode::FAILURE;
                    }
                },
                None => None,
            };
            let pass_opt = if priv_str.is_some() {
                None
            } else if let Some(fd) = passphrase_fd {
                match read_secret_from_fd(fd) {
                    Ok(p) => Some(p),
                    Err(e) => {
                        eprintln!("lanlock breakglass-decrypt: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                match read_passphrase_from_env_or_prompt(
                    "LANLOCK_BREAKGLASS_PASSPHRASE",
                    "Enter break-glass archive passphrase: ",
                ) {
                    Ok(p) => Some(p),
                    Err(e) => {
                        eprintln!("lanlock breakglass-decrypt: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            };
            match decrypt_envelope_auto(
                &raw,
                pass_opt.as_deref().map(Vec::as_slice),
                priv_str.as_deref().map(String::as_str),
            ) {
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
            initramfs: initramfs_choice,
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
            let initramfs =
                build_initramfs_adapter(initramfs_choice, config, dracut_conf, skip_initramfs);
            let req = UnenrollRequest {
                existing_admin_passphrase: admin_pass,
                server_revoke_token: server_revoke_token.map(Zeroizing::new),
                beacon_revoke_tokens: parse_kv_tokens(&beacon_revoke_tokens),
            };
            match unenroll_client(&bundle, &req, &luks, initramfs.as_ref(), &reg).await {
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
        Commands::Token { action } => match action {
            TokenAction::Bind {
                device,
                volume_uuid,
                config,
                token_out,
            } => {
                let bundle = match ClientConfigBundle::read_from_path(&config) {
                    Ok(b) => b,
                    Err(e) => {
                        eprintln!("lanlock token bind: invalid config: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let admin_pass = match read_passphrase_from_env_or_prompt(
                    "LANLOCK_ADMIN_PASSPHRASE",
                    "Enter existing LUKS administrator passphrase: ",
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("lanlock token bind: {e}");
                        return ExitCode::from(2);
                    }
                };
                let key_protect = AutoKeyProtectionProvider::default();
                let cfg = match lanlock_client::askpass::build_runtime_config(&bundle, &key_protect)
                {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("lanlock token bind: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let hw = LinuxHardwareCollector::default();
                let lan = LinuxLanCollector {
                    ntp_servers: bundle.network.ntp_servers.clone(),
                    probe_timeout: Duration::from_millis(800),
                };
                let canary = LiveCanaryCollector::new(vec![], Duration::from_secs(2));
                let live_key = match lanlock_client::orchestrator::run_unlock_orchestrator(
                    &cfg,
                    &http,
                    &hw,
                    &lan,
                    &canary,
                    tokio_util::sync::CancellationToken::new(),
                )
                .await
                {
                    lanlock_client::orchestrator::UnlockOutcome::Unlocked { volume_keys } => {
                        match volume_keys
                            .into_iter()
                            .find(|(u, _)| u.eq_ignore_ascii_case(&volume_uuid))
                            .map(|(_, k)| k)
                        {
                            Some(k) => k,
                            None => {
                                eprintln!(
                                    "lanlock token bind: volume {volume_uuid} not present in live unlock keys"
                                );
                                return ExitCode::FAILURE;
                            }
                        }
                    }
                    other => {
                        eprintln!("lanlock token bind: live attestation failed ({other:?})");
                        return ExitCode::FAILURE;
                    }
                };
                let luks = CryptsetupLuksBackend::default();
                match bind_luks2_lanlock_token(
                    &device,
                    &volume_uuid,
                    &admin_pass,
                    &live_key,
                    &bundle,
                    &config.display().to_string(),
                    &luks,
                ) {
                    Ok((slot, tok)) => {
                        let json = serde_json::to_string_pretty(&tok).unwrap_or_default();
                        if let Err(e) = std::fs::write(&token_out, format!("{json}\n")) {
                            eprintln!("lanlock token bind: failed writing token file: {e}");
                            return ExitCode::FAILURE;
                        }
                        println!(
                            "Bound LUKS2 lanlock token on {device} keyslot {slot} -> {} (import via `cryptsetup token import {device} < {}`)",
                            token_out.display(),
                            token_out.display()
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("lanlock token bind failed: {e}");
                        ExitCode::FAILURE
                    }
                }
            }
            TokenAction::Validate { input } => {
                let raw = match std::fs::read_to_string(&input) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("lanlock token validate: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                match validate_luks2_token_json(&raw) {
                    Ok(tok) => {
                        println!(
                            "LUKS2 token VALID: type={} adapter={} client_id={} volume_uuid={} keyslots={:?}",
                            tok.token_type,
                            tok.lanlock.adapter,
                            tok.lanlock.client_id,
                            tok.lanlock.volume_uuid,
                            tok.keyslots
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("lanlock token validate FAILED: {e}");
                        ExitCode::FAILURE
                    }
                }
            }
            TokenAction::Status { input } => {
                let raw = match std::fs::read_to_string(&input) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("lanlock token status: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                match validate_luks2_token_json(&raw) {
                    Ok(tok) => {
                        println!(
                            "type={} client_id={} volume_uuid={} share_epoch={} server_pk={}... keyslots={:?}",
                            tok.token_type,
                            tok.lanlock.client_id,
                            tok.lanlock.volume_uuid,
                            tok.lanlock.share_epoch,
                            &tok.lanlock.server_pk_hex[..16],
                            tok.keyslots
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("lanlock token status: {e}");
                        ExitCode::FAILURE
                    }
                }
            }
            TokenAction::Unbind { device, keyslot } => {
                let admin_pass = match read_passphrase_from_env_or_prompt(
                    "LANLOCK_ADMIN_PASSPHRASE",
                    "Enter existing LUKS administrator passphrase: ",
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("lanlock token unbind: {e}");
                        return ExitCode::from(2);
                    }
                };
                let luks = CryptsetupLuksBackend::default();
                match unbind_luks2_lanlock_token(&device, keyslot, &admin_pass, &luks) {
                    Ok(()) => {
                        println!(
                            "Unbound LAN Lock token keyslot {keyslot} from {device} (manual recovery slot preserved)"
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("lanlock token unbind failed: {e}");
                        ExitCode::FAILURE
                    }
                }
            }
        },
    }
}
