# LAN Lock Server Appliance (Pi Zero), Management Web UI & Encrypted Backup Guide

**Applies to**: `lanlock-server` v1 (Raspberry Pi Zero / ARM & x86_64 Linux)  
**Specification**: [specs/004-server-appliance-webui-backup/spec.md](../specs/004-server-appliance-webui-backup/spec.md)

---

## 1. Raspberry Pi Zero Appliance Deployment (`FR-024`, `FR-025`)

`lanlock-server` is designed to idle well under `100 MB` RAM on a 512 MB Raspberry Pi Zero while surviving sudden power cuts via SQLite WAL + `synchronous = FULL` atomic storage and bounded SD-card audit retention.

### Install Binary & Hardened Systemd Service

```bash
sudo deploy/pi-zero/install-pi-zero.sh ./target/release/lanlock-server
```

1. Edit `/etc/lanlock-server/lanlock-server.env` to bind the HTTPS Web UI strictly to your trusted LAN / management VLAN IP (or omit `--webui-bind` entirely in `/etc/systemd/system/lanlock-server.service` to disable the Web UI without affecting `:7443` early-boot client unlocks, `FR-029`):

```env
LANLOCK_WEBUI_BIND=192.168.10.5:8443
RUST_LOG=info
```

2. Initialize the appliance securely (zero default passwords exist; `lanlock-server run` refuses to start uninitialized by default):

```bash
# Interactive initialization (auto-generates Ed25519 identity, 32-byte vault key & self-signed LAN TLS cert):
sudo -u lanlock lanlock-server init \
  --data-dir /var/lib/lanlock-server \
  --server-id pi-zero-lan \
  --admin-user admin \
  --tls-san 192.168.10.5 \
  --tls-san lanlock.lan \
  --session-profile strict

# Or headless/scripted provisioning with custom TLS certificate & env password:
export LANLOCK_INIT_PASS="Your-Strong-12+-Char-Admin-Pass!"
sudo -E -u lanlock lanlock-server init \
  --data-dir /var/lib/lanlock-server \
  --admin-password-env LANLOCK_INIT_PASS \
  --tls-cert /etc/lanlock-server/tls.crt \
  --tls-key /etc/lanlock-server/tls.key
unset LANLOCK_INIT_PASS
```

3. Start and verify auto-start on power recovery:

```bash
sudo systemctl enable --now lanlock-server.service
sudo systemctl status lanlock-server.service
```

### Optional One-Time-Token HTTPS Web Setup Wizard (`--allow-web-init`)

If you prefer browser-based first-run setup on a fresh Pi Zero:

```bash
sudo -u lanlock lanlock-server run \
  --data-dir /var/lib/lanlock-server \
  --bind 0.0.0.0:7443 \
  --webui-bind 192.168.10.5:8443 \
  --allow-web-init
```

The server prints a single-use 256-bit setup token to the console and serves `https://192.168.10.5:8443/setup`. As soon as initialization completes, `/setup` permanently locks (`HTTP 404`).

---

## 2. Authenticated HTTPS Web UI Workflows (`FR-026`, `FR-031`)

Connect from a LAN browser to `https://<LANLOCK_WEBUI_BIND>/login`. Every management route enforces an authenticated `HttpOnly; SameSite=Strict; Secure` session cookie, logs any unauthorized access attempt in the signed audit chain (`SC-013`), and verifies a per-session CSRF token on every state-changing `POST`.

- **Dashboard (`/`)**: Server ID, uptime, client counts (`active`, `locked_out`, `duress_armed`, `revoked`), active panic banner, beacon count, and recent audit/mismatch events.
- **Clients (`/clients`)**: View enrolled clients, generate single-use Bearer enrollment/admin tokens (displayed once), suspend (`Lockout`), re-enable (`Re-Enable`), or permanently `Revoke` clients with immediate effect on `:7443`.
- **Per-Client & Default Policies (`/clients/<uuid>/policy`, `/policies/default`)**: Update allowed gateway MACs/ASNs (e.g., after replacing a router), configure optional `soft_fail_lockout_threshold`, or opt in to destructive duress modes (requiring explicit break-glass confirmation + exact phrase `CONFIRM-WIPE-AUTOUNLOCK-SLOT` or `CONFIRM-WIPE-ALL-SLOTS`).
- **Tamper-Evident Audit Log (`/audit`, `/audit/export`)**: Inspect per-signal `Pass`/`Missing`/`Mismatch`/`HostileMatch` diagnostics and download the signed JSON audit export (including any `audit_checkpoint`) for offline verification with `lanlock audit-verify`.
- **Off-Site Beacons (`/beacons`)**: Add/update off-site beacon endpoints and view live TCP/TLS/HTTP reachability and latency probes.
- **Emergency Panic (`/panic`)**: Arm or clear scoped (`global`, `group:<name>`, `client:<uuid>`) panic mode with explicit confirmation safeguards.
- **Settings & Optional TOTP 2FA (`/settings`)**:
  - Choose session timeout & brute-force lockout presets:
    - **`strict` *(default)***: `15m` idle / `1h` max session; `3` failed logins → `30m` lockout
    - **`balanced`**: `30m` idle / `8h` max session; `5` failed logins → `15m` lockout
    - **`relaxed`**: `2h` idle / `24h` max session; `10` failed logins → `5m` lockout
  - Configure SD-card audit retention cap (`audit_max_entries`, default `10,000`).
  - Toggle optional **RFC 6238 TOTP 2FA** (scan the `otpauth://` URI or Base32 secret in any authenticator app and verify a live 6-digit code before activation).

---

## 3. SD-Card Write Endurance & Checkpointed Audit Verification (`FR-031`)

To protect Raspberry Pi Zero SD cards over multi-year operation:
- Sessions and failed-login throttle counters live purely in volatile RAM (zero flash writes on page loads).
- Persistent audit logs automatically prune in 10%-hysteresis batches when retained entries exceed `audit_max_entries + 10%` (default `11,000 → 10,000`), atomically recording a node-signed `AuditCheckpoint` (`pruned_through_seq`, `anchor_hash_hex`, Ed25519 signature).
- Offline verification (`lanlock audit-verify --input lanlock-audit-export.json --node-pk-hex <PK>`) verifies the checkpoint signature and validates chain continuity from `pruned_through_seq + 1` onward.

---

## 4. Local Console Recovery: Forgotten Password / Lost TOTP (`FR-030`)

If you forget the Web UI password, lose your TOTP authenticator device, or trigger a strict login lockout, reset credentials directly from the Pi Zero console or SSH root shell:

```bash
sudo systemctl stop lanlock-server.service
sudo -u lanlock lanlock-server reset-admin \
  --data-dir /var/lib/lanlock-server \
  --disable-totp
sudo systemctl start lanlock-server.service
```

---

## 5. Encrypted Backup, Dry-Run Verification & < 5-Minute Hardware Migration (`FR-027`, `FR-028`, `SC-011`, `SC-012`)

Every `.llbak` archive is encrypted with **Argon2id** (`19 MiB`, Pi Zero-safe) + **ChaCha20-Poly1305** with authenticated header AAD and `gzip` compression. Archives contain the server Ed25519 identity, encrypted local share vault, clients, policies, beacons, panic states, audit log/checkpoint, hashed admin credentials/TOTP, and TLS cert/key — **never any complete client LUKS keys**.

### Export Encrypted Backup (CLI or Web UI `/backup`)

```bash
sudo -u lanlock lanlock-server backup export \
  --data-dir /var/lib/lanlock-server \
  --out /root/lanlock-server-2026-12-27.llbak
```

### Non-Destructive Dry-Run Verification

Test decryptability, AEAD integrity, and schema validity anytime without touching live state:

```bash
lanlock-server backup verify --in /root/lanlock-server-2026-12-27.llbak
```

### Drop-In Restore onto Replacement Pi Zero Hardware (< 5 Minutes)

```bash
# Install binary & service on fresh Pi Zero, then restore BEFORE starting the service:
sudo -u lanlock lanlock-server backup restore \
  --data-dir /var/lib/lanlock-server \
  --in /root/lanlock-server-2026-12-27.llbak

# Optional overrides if replacing onto a host with fresh admin credentials or a new TLS cert:
#   --keep-local-admin --keep-local-tls --force

sudo systemctl start lanlock-server.service
```

All previously enrolled clients immediately unlock against the replacement Pi Zero on their very first boot with **zero client re-enrollment** (`SC-011`). Corrupted, tampered, truncated, or wrong-passphrase archives are 100% rejected during staging before any live state is touched (`SC-012`).
