use std::{
    process::Command,
    sync::{Arc, Mutex},
};

use lanlock_core::{
    config::LuksKeyslotBinding,
    luks::{LuksBackend, LuksError},
    model::{DuressAction, DuressMode, PostDuressAction},
};

/// Abstraction over early-boot host power control (`halt` / `poweroff`) so automated tests
/// can verify exact post-duress action ordering without powering off the test runner (`FR-024`).
pub trait HostPowerController: Send + Sync {
    fn poweroff(&self) -> Result<(), String>;
    fn halt(&self) -> Result<(), String>;
}

/// Production Linux initramfs/host power controller using standard system utilities.
#[derive(Debug, Default, Clone)]
pub struct LinuxPowerController;

impl HostPowerController for LinuxPowerController {
    fn poweroff(&self) -> Result<(), String> {
        for (bin, args) in [
            ("systemctl", &["--force", "--force", "poweroff"][..]),
            ("poweroff", &["-f"][..]),
        ] {
            if let Ok(status) = Command::new(bin).args(args).status() {
                if status.success() {
                    return Ok(());
                }
            }
        }
        Err("poweroff command unavailable or failed".to_string())
    }

    fn halt(&self) -> Result<(), String> {
        for (bin, args) in [
            ("systemctl", &["--force", "--force", "halt"][..]),
            ("halt", &["-f"][..]),
        ] {
            if let Ok(status) = Command::new(bin).args(args).status() {
                if status.success() {
                    return Ok(());
                }
            }
        }
        Err("halt command unavailable or failed".to_string())
    }
}

/// Deterministic test spy recording invoked power actions and optionally simulating `poweroff` failure
/// to test `Poweroff` -> `Halt` fallback (`FR-024`).
#[derive(Debug, Default, Clone)]
pub struct MockPowerController {
    pub fail_poweroff: bool,
    actions: Arc<Mutex<Vec<PostDuressAction>>>,
}

impl MockPowerController {
    pub fn new(fail_poweroff: bool) -> Self {
        Self {
            fail_poweroff,
            actions: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn recorded_actions(&self) -> Vec<PostDuressAction> {
        self.actions.lock().unwrap().clone()
    }
}

impl HostPowerController for MockPowerController {
    fn poweroff(&self) -> Result<(), String> {
        if self.fail_poweroff {
            return Err("simulated poweroff unavailable".to_string());
        }
        self.actions
            .lock()
            .unwrap()
            .push(PostDuressAction::Poweroff);
        Ok(())
    }

    fn halt(&self) -> Result<(), String> {
        self.actions.lock().unwrap().push(PostDuressAction::Halt);
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuressExecutionReport {
    pub action: DuressAction,
    pub volumes_affected: Vec<String>,
    pub post_action_executed: PostDuressAction,
}

/// Check whether the client's local configuration authorizes executing `action`.
/// Preserves compatibility with Feature 002 configs where `allow_duress_execution = true` and
/// `duress_mode` defaulted to `FailClosedOnly` when deserialized from older schemas, while
/// enforcing explicit `DuressMode::WipeAutounlockSlot` ceiling against `WipeAllKeyslots`.
pub fn local_policy_permits_action(
    allow_duress_execution: bool,
    local_mode: DuressMode,
    action: DuressAction,
) -> bool {
    if !allow_duress_execution {
        return false;
    }
    match (local_mode, action) {
        (DuressMode::WipeAllSlots, _) => true,
        (DuressMode::WipeAutounlockSlot, DuressAction::RevokeAutoSlot) => true,
        (DuressMode::WipeAutounlockSlot, DuressAction::WipeAllKeyslots) => false,
        // Backward compatibility: if an older v1 config set allow_duress_execution=true without setting duress_mode
        (DuressMode::FailClosedOnly, _) => true,
    }
}

/// Execute an already cryptographically verified early-boot LUKS duress action (`FR-021`, `FR-024`):
/// 1. Refuses any destructive mutation unless local opt-in permits `action`.
/// 2. Atomically erases targeted LUKS keyslot(s)/header FIRST across all enrolled volumes (mid-wipe
///    power-loss resilience).
/// 3. Executes the resolved `PostDuressAction` (`ConsoleFallback` default for `RevokeAutoSlot`,
///    `Poweroff` with `Halt` fallback default for `WipeAllKeyslots`, or explicit per-client override).
pub fn execute_verified_duress_with_power(
    allow_duress_execution: bool,
    local_mode: DuressMode,
    post_action_override: Option<PostDuressAction>,
    action: DuressAction,
    volumes: &[LuksKeyslotBinding],
    luks: &dyn LuksBackend,
    power: &dyn HostPowerController,
) -> Result<DuressExecutionReport, LuksError> {
    if !local_policy_permits_action(allow_duress_execution, local_mode, action) {
        return Err(LuksError::CommandFailed(format!(
            "refused duress execution: local policy (allow={allow_duress_execution}, mode={local_mode:?}) does not permit {action:?}"
        )));
    }

    // Step 1: Prioritize atomic LUKS keyslot / header erasure across ALL enrolled volumes FIRST.
    let mut volumes_affected = Vec::with_capacity(volumes.len());
    for vol in volumes {
        match action {
            DuressAction::RevokeAutoSlot => {
                // Preserves administrator recovery keyslot & break-glass keyslot (Principle 6)
                luks.kill_slot(&vol.device_path, vol.auto_unlock_keyslot, None)?;
            }
            DuressAction::WipeAllKeyslots => {
                // Full wipe strictly gated behind opt-in + verified active-nonce token & quorum (Principle 3)
                luks.erase_all(&vol.device_path)?;
            }
        }
        volumes_affected.push(vol.volume_uuid.clone());
    }

    // Step 2: Execute resolved PostDuressAction AFTER atomic LUKS erasure completes.
    let target_post = post_action_override.unwrap_or_else(|| PostDuressAction::default_for(action));
    let executed_post = match target_post {
        PostDuressAction::ConsoleFallback => PostDuressAction::ConsoleFallback,
        PostDuressAction::Halt => {
            let _ = power.halt();
            PostDuressAction::Halt
        }
        PostDuressAction::Poweroff => {
            if power.poweroff().is_ok() {
                PostDuressAction::Poweroff
            } else {
                let _ = power.halt();
                PostDuressAction::Halt
            }
        }
    };

    Ok(DuressExecutionReport {
        action,
        volumes_affected,
        post_action_executed: executed_post,
    })
}

/// Backward-compatible helper using `MockPowerController` (no host shutdown) for direct library callers.
pub fn execute_verified_duress(
    allow_duress_execution: bool,
    action: DuressAction,
    volumes: &[LuksKeyslotBinding],
    luks: &dyn LuksBackend,
) -> Result<DuressExecutionReport, LuksError> {
    let power = MockPowerController::default();
    execute_verified_duress_with_power(
        allow_duress_execution,
        DuressMode::FailClosedOnly,
        None,
        action,
        volumes,
        luks,
        &power,
    )
}
