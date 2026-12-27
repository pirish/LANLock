use lanlock_core::{
    config::LuksKeyslotBinding,
    luks::{LuksBackend, LuksError},
    model::DuressAction,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DuressExecutionReport {
    pub action: DuressAction,
    pub volumes_affected: Vec<String>,
}

/// Execute an already cryptographically verified early-boot LUKS duress action (`FR-021`).
/// Strictly refuses any destructive mutation unless `allow_duress_execution` is explicitly `true`.
pub fn execute_verified_duress(
    allow_duress_execution: bool,
    action: DuressAction,
    volumes: &[LuksKeyslotBinding],
    luks: &dyn LuksBackend,
) -> Result<DuressExecutionReport, LuksError> {
    if !allow_duress_execution {
        return Err(LuksError::CommandFailed(
            "refused duress execution: local allow_duress_execution opt-in is false".to_string(),
        ));
    }

    let mut volumes_affected = Vec::with_capacity(volumes.len());
    for vol in volumes {
        match action {
            DuressAction::RevokeAutoSlot => {
                // Preserves administrator recovery keyslot & break-glass keyslot (Principle 6)
                luks.kill_slot(&vol.device_path, vol.auto_unlock_keyslot, None)?;
            }
            DuressAction::WipeAllKeyslots => {
                // Full wipe strictly gated behind opt-in + verified active-nonce token (Principle 3)
                luks.erase_all(&vol.device_path)?;
            }
        }
        volumes_affected.push(vol.volume_uuid.clone());
    }

    Ok(DuressExecutionReport {
        action,
        volumes_affected,
    })
}
