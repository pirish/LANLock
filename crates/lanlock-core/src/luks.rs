use std::{
    collections::{BTreeMap, HashMap},
    io::Write,
    path::Path,
    process::{Command, Stdio},
    sync::{Arc, Mutex},
};

use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum LuksError {
    #[error("LUKS volume not found: {0}")]
    VolumeNotFound(String),
    #[error("no free LUKS keyslots on {0}")]
    NoFreeKeyslots(String),
    #[error("invalid passphrase or key for {0}")]
    InvalidKey(String),
    #[error("keyslot {slot} not active on {device}")]
    SlotNotActive { device: String, slot: u8 },
    #[error("cryptsetup command failed: {0}")]
    CommandFailed(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LuksVolumeInfo {
    pub volume_uuid: String,
    pub device_path: String,
    pub luks_version: u8,
    pub cipher: String,
    pub total_slots: u8,
    pub active_slots: Vec<u8>,
}

impl LuksVolumeInfo {
    pub fn free_slots(&self) -> Vec<u8> {
        (0..self.total_slots)
            .filter(|s| !self.active_slots.contains(s))
            .collect()
    }
}

/// Distro-agnostic LUKS keyslot lifecycle backend (`FR-011`, `FR-014`, `FR-017`, `FR-021`).
pub trait LuksBackend: Send + Sync {
    fn inspect_volume(&self, device_path: &str) -> Result<LuksVolumeInfo, LuksError>;

    fn free_keyslots(&self, device_path: &str) -> Result<Vec<u8>, LuksError> {
        Ok(self.inspect_volume(device_path)?.free_slots())
    }

    /// Add `new_key` into a free keyslot authorized by `existing_passphrase`, returning the new slot index.
    fn add_keyslot(
        &self,
        device_path: &str,
        existing_passphrase: &[u8],
        new_key: &[u8],
    ) -> Result<u8, LuksError>;

    /// Verify whether `key` unlocks `device_path`, returning `Some(slot_index)` if valid or `None`.
    fn verify_key(&self, device_path: &str, key: &[u8]) -> Result<Option<u8>, LuksError>;

    /// Remove a specific LUKS keyslot (`RevokeAutoSlot`, rollback, rotation cleanup, or `unenroll`).
    fn kill_slot(
        &self,
        device_path: &str,
        slot: u8,
        authorizing_key: Option<&[u8]>,
    ) -> Result<(), LuksError>;

    /// Erase all LUKS keyslots on `device_path` (strictly for verified opt-in `WipeAllKeyslots` duress).
    fn erase_all(&self, device_path: &str) -> Result<(), LuksError>;

    /// Back up raw binary LUKS header to `dest_path`.
    fn backup_header(&self, device_path: &str, dest_path: &Path) -> Result<(), LuksError>;
}

// ---------- Production Linux `cryptsetup` Backend ----------

#[derive(Debug, Default, Clone)]
pub struct CryptsetupLuksBackend {
    pub cryptsetup_bin: Option<String>,
}

impl CryptsetupLuksBackend {
    fn bin(&self) -> &str {
        self.cryptsetup_bin.as_deref().unwrap_or("cryptsetup")
    }
}

impl LuksBackend for CryptsetupLuksBackend {
    fn inspect_volume(&self, device_path: &str) -> Result<LuksVolumeInfo, LuksError> {
        let out = Command::new(self.bin())
            .args(["luksDump", device_path])
            .output()?;
        if !out.status.success() {
            return Err(LuksError::CommandFailed(
                String::from_utf8_lossy(&out.stderr).trim().to_string(),
            ));
        }
        let text = String::from_utf8_lossy(&out.stdout);
        parse_luks_dump(device_path, &text)
    }

    fn add_keyslot(
        &self,
        device_path: &str,
        existing_passphrase: &[u8],
        new_key: &[u8],
    ) -> Result<u8, LuksError> {
        let before = self.inspect_volume(device_path)?;
        let free = before.free_slots();
        let target_slot = *free
            .first()
            .ok_or_else(|| LuksError::NoFreeKeyslots(device_path.to_string()))?;

        // Pass existing passphrase + newline + new key via stdin pipes using cryptsetup --batch-mode
        let mut child = Command::new(self.bin())
            .args([
                "luksAddKey",
                "--batch-mode",
                "--key-slot",
                &target_slot.to_string(),
                "--key-file",
                "-",
                device_path,
                "-",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;

        if let Some(mut stdin) = child.stdin.take() {
            let mut combined = Zeroizing::new(Vec::with_capacity(
                existing_passphrase.len() + 1 + new_key.len(),
            ));
            combined.extend_from_slice(existing_passphrase);
            combined.push(b'\n');
            combined.extend_from_slice(new_key);
            stdin.write_all(&combined)?;
        }

        let output = child.wait_with_output()?;
        if !output.status.success() {
            return Err(LuksError::CommandFailed(
                String::from_utf8_lossy(&output.stderr).trim().to_string(),
            ));
        }
        Ok(target_slot)
    }

    fn verify_key(&self, device_path: &str, key: &[u8]) -> Result<Option<u8>, LuksError> {
        let mut child = Command::new(self.bin())
            .args([
                "open",
                "--type",
                "luks",
                "--test-passphrase",
                "--verbose",
                "--key-file",
                "-",
                device_path,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(key)?;
        }
        let output = child.wait_with_output()?;
        if !output.status.success() {
            return Ok(None);
        }
        // Parse "Key slot N unlocked." from stdout/stderr if present, else fallback to first active slot
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        for line in combined.lines() {
            if let Some(rest) = line.strip_prefix("Key slot ") {
                if let Some(num_str) = rest.split_whitespace().next() {
                    if let Ok(slot) = num_str.parse::<u8>() {
                        return Ok(Some(slot));
                    }
                }
            }
        }
        let info = self.inspect_volume(device_path)?;
        Ok(info.active_slots.first().copied())
    }

    fn kill_slot(
        &self,
        device_path: &str,
        slot: u8,
        authorizing_key: Option<&[u8]>,
    ) -> Result<(), LuksError> {
        let mut cmd = Command::new(self.bin());
        cmd.args([
            "luksKillSlot",
            "--batch-mode",
            "-q",
            device_path,
            &slot.to_string(),
        ]);
        if authorizing_key.is_some() {
            cmd.args(["--key-file", "-"]);
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn()?;
        if let (Some(key), Some(mut stdin)) = (authorizing_key, child.stdin.take()) {
            stdin.write_all(key)?;
        }
        let output = child.wait_with_output()?;
        if !output.status.success() {
            return Err(LuksError::CommandFailed(
                String::from_utf8_lossy(&output.stderr).trim().to_string(),
            ));
        }
        Ok(())
    }

    fn erase_all(&self, device_path: &str) -> Result<(), LuksError> {
        let out = Command::new(self.bin())
            .args(["erase", "--batch-mode", "-q", device_path])
            .output()?;
        if !out.status.success() {
            return Err(LuksError::CommandFailed(
                String::from_utf8_lossy(&out.stderr).trim().to_string(),
            ));
        }
        Ok(())
    }

    fn backup_header(&self, device_path: &str, dest_path: &Path) -> Result<(), LuksError> {
        if let Some(parent) = dest_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if dest_path.exists() {
            let _ = std::fs::remove_file(dest_path);
        }
        let out = Command::new(self.bin())
            .args([
                "luksHeaderBackup",
                device_path,
                "--header-backup-file",
                dest_path.to_str().unwrap_or_default(),
            ])
            .output()?;
        if !out.status.success() {
            return Err(LuksError::CommandFailed(
                String::from_utf8_lossy(&out.stderr).trim().to_string(),
            ));
        }
        Ok(())
    }
}

fn parse_luks_dump(device_path: &str, text: &str) -> Result<LuksVolumeInfo, LuksError> {
    let mut version = 2u8;
    let mut uuid = String::new();
    let mut cipher = "aes-xts-plain64".to_string();
    let mut active_slots = Vec::new();
    let mut in_keyslots = false;

    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(v) = trimmed.strip_prefix("Version:") {
            version = v.trim().parse::<u8>().unwrap_or(2);
        } else if let Some(u) = trimmed.strip_prefix("UUID:") {
            uuid = u.trim().to_ascii_lowercase();
        } else if let Some(c) = trimmed.strip_prefix("Cipher name:") {
            cipher = c.trim().to_string();
        } else if let Some(c) = trimmed.strip_prefix("cipher:") {
            cipher = c.trim().to_string();
        } else if trimmed == "Keyslots:" {
            in_keyslots = true;
        } else if in_keyslots {
            if !line.starts_with(' ') && !line.starts_with('\t') && !trimmed.is_empty() {
                in_keyslots = false;
            } else if let Some((slot_str, rest)) = trimmed.split_once(':') {
                if rest.contains("luks2") {
                    if let Ok(slot) = slot_str.trim().parse::<u8>() {
                        active_slots.push(slot);
                    }
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix("Key Slot ") {
            if rest.contains("ENABLED") {
                if let Some((slot_str, _)) = rest.split_once(':') {
                    if let Ok(slot) = slot_str.trim().parse::<u8>() {
                        active_slots.push(slot);
                    }
                }
            }
        }
    }

    if uuid.is_empty() {
        return Err(LuksError::CommandFailed(format!(
            "unable to parse LUKS UUID for {device_path}"
        )));
    }
    active_slots.sort_unstable();
    active_slots.dedup();

    Ok(LuksVolumeInfo {
        volume_uuid: uuid,
        device_path: device_path.to_string(),
        luks_version: version,
        cipher,
        total_slots: if version == 1 { 8 } else { 32 },
        active_slots,
    })
}

// ---------- Deterministic In-Memory Mock LUKS Backend for Automated Tests ----------

#[derive(Clone)]
struct MockLuksVolume {
    volume_uuid: String,
    device_path: String,
    luks_version: u8,
    cipher: String,
    total_slots: u8,
    slots: BTreeMap<u8, Zeroizing<Vec<u8>>>,
    header_bytes: Vec<u8>,
}

#[derive(Default, Clone)]
pub struct MockLuksBackend {
    volumes: Arc<Mutex<HashMap<String, MockLuksVolume>>>,
}

impl MockLuksBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_mock_volume(
        &self,
        device_path: &str,
        volume_uuid: &str,
        luks_version: u8,
        total_slots: u8,
        initial_slot: u8,
        initial_passphrase: &[u8],
    ) {
        let mut slots = BTreeMap::new();
        slots.insert(initial_slot, Zeroizing::new(initial_passphrase.to_vec()));
        let header_bytes = format!("LUKS{luks_version}-MOCK-HEADER-{volume_uuid}").into_bytes();
        self.volumes.lock().unwrap().insert(
            device_path.to_string(),
            MockLuksVolume {
                volume_uuid: volume_uuid.to_ascii_lowercase(),
                device_path: device_path.to_string(),
                luks_version,
                cipher: "aes-xts-plain64".to_string(),
                total_slots,
                slots,
                header_bytes,
            },
        );
    }

    /// Fill remaining slots up to `leave_free` free slots (useful for full-keyslot pre-flight tests).
    pub fn fill_slots_leaving(&self, device_path: &str, leave_free: u8) {
        let mut guard = self.volumes.lock().unwrap();
        if let Some(vol) = guard.get_mut(device_path) {
            let target_active = vol.total_slots.saturating_sub(leave_free);
            for s in 0..vol.total_slots {
                if vol.slots.len() >= target_active as usize {
                    break;
                }
                vol.slots
                    .entry(s)
                    .or_insert_with(|| Zeroizing::new(format!("dummy-slot-{s}").into_bytes()));
            }
        }
    }

    pub fn active_slots(&self, device_path: &str) -> Vec<u8> {
        self.volumes
            .lock()
            .unwrap()
            .get(device_path)
            .map(|v| v.slots.keys().copied().collect())
            .unwrap_or_default()
    }
}

impl LuksBackend for MockLuksBackend {
    fn inspect_volume(&self, device_path: &str) -> Result<LuksVolumeInfo, LuksError> {
        let guard = self.volumes.lock().unwrap();
        let vol = guard
            .get(device_path)
            .ok_or_else(|| LuksError::VolumeNotFound(device_path.to_string()))?;
        Ok(LuksVolumeInfo {
            volume_uuid: vol.volume_uuid.clone(),
            device_path: vol.device_path.clone(),
            luks_version: vol.luks_version,
            cipher: vol.cipher.clone(),
            total_slots: vol.total_slots,
            active_slots: vol.slots.keys().copied().collect(),
        })
    }

    fn add_keyslot(
        &self,
        device_path: &str,
        existing_passphrase: &[u8],
        new_key: &[u8],
    ) -> Result<u8, LuksError> {
        let mut guard = self.volumes.lock().unwrap();
        let vol = guard
            .get_mut(device_path)
            .ok_or_else(|| LuksError::VolumeNotFound(device_path.to_string()))?;
        if !vol
            .slots
            .values()
            .any(|k| k.as_slice() == existing_passphrase)
        {
            return Err(LuksError::InvalidKey(device_path.to_string()));
        }
        let next_slot = (0..vol.total_slots)
            .find(|s| !vol.slots.contains_key(s))
            .ok_or_else(|| LuksError::NoFreeKeyslots(device_path.to_string()))?;
        vol.slots
            .insert(next_slot, Zeroizing::new(new_key.to_vec()));
        Ok(next_slot)
    }

    fn verify_key(&self, device_path: &str, key: &[u8]) -> Result<Option<u8>, LuksError> {
        let guard = self.volumes.lock().unwrap();
        let vol = guard
            .get(device_path)
            .ok_or_else(|| LuksError::VolumeNotFound(device_path.to_string()))?;
        for (&slot, stored) in &vol.slots {
            if stored.as_slice() == key {
                return Ok(Some(slot));
            }
        }
        Ok(None)
    }

    fn kill_slot(
        &self,
        device_path: &str,
        slot: u8,
        authorizing_key: Option<&[u8]>,
    ) -> Result<(), LuksError> {
        let mut guard = self.volumes.lock().unwrap();
        let vol = guard
            .get_mut(device_path)
            .ok_or_else(|| LuksError::VolumeNotFound(device_path.to_string()))?;
        if let Some(auth) = authorizing_key {
            if !vol.slots.values().any(|k| k.as_slice() == auth) {
                return Err(LuksError::InvalidKey(device_path.to_string()));
            }
        }
        if vol.slots.remove(&slot).is_none() {
            return Err(LuksError::SlotNotActive {
                device: device_path.to_string(),
                slot,
            });
        }
        Ok(())
    }

    fn erase_all(&self, device_path: &str) -> Result<(), LuksError> {
        let mut guard = self.volumes.lock().unwrap();
        let vol = guard
            .get_mut(device_path)
            .ok_or_else(|| LuksError::VolumeNotFound(device_path.to_string()))?;
        vol.slots.clear();
        Ok(())
    }

    fn backup_header(&self, device_path: &str, dest_path: &Path) -> Result<(), LuksError> {
        let guard = self.volumes.lock().unwrap();
        let vol = guard
            .get(device_path)
            .ok_or_else(|| LuksError::VolumeNotFound(device_path.to_string()))?;
        if let Some(parent) = dest_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(dest_path, &vol.header_bytes)?;
        Ok(())
    }
}
