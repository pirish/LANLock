# ESP32 / MicroPython Companion Server Guide

The **LAN Lock ESP32 Companion** (`esp32/`) is a stripped-down, sub-watt, Linux-free MicroPython 1.22+ unlock server implementing the exact unmodified v1 `CORE_UNLOCK_V1` (`0x0001`) TCP wire protocol (`FR-045`, `FR-046`).

---

## Architecture & Security Model

- **Zero Client Protocol Changes**: Unmodified v1 RHEL, Debian, and Arch clients unlock against the ESP32 companion by pointing solely at its LAN IP (`:7443`) and pinned Ed25519 fingerprint (`SC-019`).
- **Split-Secret Joint-Seizure Defense (Principle 1)**: The companion bundle (`LANLOCK_ESP32_V1`) stores **only** each client's 32-byte `local_share`—never a complete standalone LUKS unlock key. Clients contact off-site beacons directly (`CAP_BEACON_RELAY` is intentionally omitted on ESP32).
- **Full Core On-Device Policy Verification**:
  - Mutual Ed25519 authentication & single-use bounded monotonic `ChallengeCache` (anti-replay)
  - Hardware identity (`dmi_product_uuid`, `dmi_board_serial`, `nic_mac`), LAN gateway MAC, subnet CIDR, and neighbor MAC quorum evaluation
  - Signed off-site beacon receipt signature and `ARMED_OK` / `LOCKDOWN` / `PANIC_DURESS` verification
  - Tiered lockout strikes (missing signals fail soft with zero strikes; mismatches increment strikes and persist atomic lockout)
  - Bounded in-RAM Ed25519-signed ring-buffered audit log (minimizing SPI flash wear)
- **No Unauthenticated Wi-Fi Captive Portal**: Provisioning is performed strictly over USB/serial with encrypted `LANLOCK_ESP32_V1` bundles (`PBKDF2-HMAC-SHA256` + `ChaCha20-Poly1305`).

---

## 1. Export an Encrypted Companion Bundle from `lanlock-server`

```bash
export LANLOCK_ESP32_PASSPHRASE="Strong-Unique-ESP32-Passphrase-99!"

# Export all enrolled clients (or filter with --client-id <uuid>)
lanlock-server esp32-export \
  --data-dir /var/lib/lanlock-server \
  --out /tmp/home-companion.llesp32 \
  --passphrase-env LANLOCK_ESP32_PASSPHRASE

# Dry-run verify integrity & decryptability without mutating any state
lanlock-server esp32-verify \
  --in /tmp/home-companion.llesp32 \
  --passphrase-env LANLOCK_ESP32_PASSPHRASE
```

---

## 2. Flash MicroPython & Provision Over USB/Serial

1. Flash official MicroPython 1.22+ firmware for your target board (ESP32, ESP32-S3, or ESP32-C3) using `esptool.py`.
2. Create `/lanlock_net.json` (station Wi-Fi SSID/PSK or static IP) and `/lanlock_device.json` (`bundle_path`, `bundle_passphrase`, `port`, `max_concurrent_sessions`) on LittleFS.
3. Upload the companion modules and push the encrypted bundle:

```bash
./esp32/flash_and_provision.sh /dev/ttyUSB0 /tmp/home-companion.llesp32
```

### Day-2 USB/Serial Operations (`esp32/provision.py`)

```bash
# Check provisioned status & client count
python3 esp32/provision.py status --port /dev/ttyUSB0

# Fetch and cryptographically verify the signed ring-buffered audit log
python3 esp32/provision.py audit --port /dev/ttyUSB0 --verify-pk <64-hex-server-pk>

# Pull encrypted bundle backup for migration onto replacement hardware
python3 esp32/provision.py pull --port /dev/ttyUSB0 --output /tmp/backup.llesp32
lanlock-server esp32-import --data-dir /var/lib/lanlock-server --in /tmp/backup.llesp32

# Wipe flash bundle cleanly before decommissioning
python3 esp32/provision.py wipe --port /dev/ttyUSB0
```

---

## 3. Enabling ESP32 Hardware Flash Encryption & Secure Boot v2

For physical seizure protection on ESP32 / ESP32-S3 / ESP32-C3, enable Espressif **Flash Encryption (Release Mode)** and **Secure Boot v2** before deploying on your LAN:

1. Generate a Secure Boot v2 RSA-3072 or ECDSA signing key offline via `espsecure.py generate_signing_key`.
2. Build MicroPython with `CONFIG_SECURE_FLASH_ENC_ENABLED=y`, `CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y`, and `CONFIG_SECURE_BOOT_V2_ENABLED=y`.
3. Burn the eFuses (`FLASH_CRYPT_CNT` / `SPI_BOOT_CRYPT_CNT` and `DIS_DOWNLOAD_ICACHE` / JTAG disable) per Espressif's production release procedure so raw SPI flash extraction yields ciphertext even if the microcontroller is physically desoldered.
4. Keep an offline copy of your `.llesp32` bundle or primary Pi Zero `.llbak` backup for rapid hardware replacement.
