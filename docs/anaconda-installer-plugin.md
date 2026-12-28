# RHEL Anaconda Installer Plugin (Day-Zero Enrollment)

This guide covers packaging, interactive GUI/TUI installation, unattended Kickstart provisioning, bounded multi-use tokens, asymmetric (`LANLOCKBG2`) and passphrase (`LANLOCKBG1`) break-glass escrow, secret scrubbing verification, and failure recovery for the **LAN Lock Anaconda Modular Addon** (`org_lanlock_enrollment`) on RHEL 9+, Rocky Linux 9+, AlmaLinux 9+, and Fedora.

---

## 1. Architecture & Safety Guarantees

- **Zero Post-Install Plumbing**: Installs `lanlock`, `lanlock-client`, and the `90lanlock` `dracut` module into `/mnt/sysroot`, binds a dedicated LUKS auto-unlock keyslot, rebuilds initramfs, and exports a verified Break-Glass Emergency Recovery Package before first reboot.
- **No Blind Trust-On-First-Use (TOFU)**: Interactive installs display the server's SHA-256 identity fingerprint (`GET /v1/admin/identity`) for explicit visual confirmation (or accept a pinned `LLDESC1:` Enrollment Descriptor). Unattended Kickstart installs strictly require a pinned `server-fingerprint`.
- **Non-Consuming Connectivity Checks**: Testing connectivity and fetching configured off-site beacons/policies (`GET /v1/admin/bootstrap`) peeks at the enrollment token without consuming a use, so single-use tokens are never burned before post-install enrollment runs.
- **Fail-Safe Rollback**: Any enrollment failure rolls back staged `/etc/lanlock/client.json`, `/etc/dracut.conf.d/90-lanlock.conf`, and newly added LUKS slots, leaving the Anaconda manual LUKS passphrase in slot 0 completely untouched and writing a post-boot reminder to `/etc/motd.d/90-lanlock-remediation`.
- **Zero Leaked Secrets**: Transient LUKS passphrases, enrollment tokens, descriptors, break-glass passphrases, and escrow Bearer tokens are passed exclusively over inherited Unix pipe FDs (`--*-fd`, never CLI argv) and unconditionally scrubbed from `/root/anaconda-ks.cfg` and `/var/log/anaconda/*` on both success and failure.
- **Default Duress Posture**: Newly enrolled systems inherit `fail_closed_only` unless explicitly opted into destructive duress via server policy.

---

## 2. Delivery & Packaging (`updates.img` or RPM Repository)

LAN Lock supports **hybrid client provisioning**: during post-install, the addon uses `lanlock-client` / `lanlock-dracut` RPM packages if present or installable via DNF, and automatically falls back to a SHA-256-verified self-contained payload bundled inside the installer overlay image so stock RHEL-family ISOs work out of the box.

### Option A: Bootable `updates.img` Overlay (Stock RHEL / Rocky / Alma / Fedora ISOs)

```bash
# 1. Build release client binaries
source "$HOME/.cargo/env"
cargo build --workspace --release

# 2. Build the gzip-cpio Anaconda updates overlay (includes addon + D-Bus + bundled binaries)
./deploy/anaconda/build-updates-img.sh --out ./lanlock-anaconda-updates.img

# 3. Serve lanlock-anaconda-updates.img on your LAN HTTP/PXE server and boot ISO with:
#    inst.updates=http://<pxe-host>/lanlock-anaconda-updates.img
```

Pass `--no-binaries` if you host `lanlock-client` and `lanlock-dracut` in an internal RPM repository instead.

### Option B: Internal RPM Repository

Build RPMs using [deploy/anaconda/lanlock-anaconda-addon.spec](../deploy/anaconda/lanlock-anaconda-addon.spec):
- `lanlock-client` (`/usr/bin/lanlock`, `/usr/bin/lanlock-client`)
- `lanlock-dracut` (`/usr/lib/dracut/modules.d/90lanlock/`)
- `lanlock-anaconda-addon` (`/usr/share/anaconda/addons/org_lanlock_enrollment/` + D-Bus service/policy)

---

## 3. Issuing Tokens & `LLDESC1:` Enrollment Descriptors

### Single-Host & Fleet Kickstart Tokens (Web UI)

1. Sign in to the LAN Lock Server HTTPS Web UI (`https://<server-ip>:8443/clients`).
2. Under **Generate Enrollment / Admin Token & Anaconda Descriptor**:
   - **Scope**: `enroll`
   - **Max Uses**: `1` (default, single-use) or `2..100` for a bounded multi-host Kickstart batch
   - **TTL**: e.g., `900` seconds (15 minutes)
   - **Optional Label**: e.g., `rack-a-kickstart`
   - **Optional Policy Hint**: pre-selects the target policy profile
   - **Server Admin URL & Unlock Address**: embedded in the generated descriptor
3. Copy either the raw 64-hex token (for Kickstart `enroll-token=`) or the compact **`LLDESC1:...` Enrollment Descriptor** (for zero-typo interactive setup).
4. Monitor remaining uses or immediately revoke any active batch token from the **Active Tokens** table (every issuance and revocation is recorded in the server's Ed25519-signed audit chain without ever logging raw token bytes).

### Offline CLI Descriptor Formatting

```bash
LANLOCK_ENROLL_TOKEN="<64-hex-token>" lanlock-server descriptor \
  --data-dir /var/lib/lanlock-server \
  --server-admin-url https://192.168.10.50:8443 \
  --server-unlock-addr 192.168.10.50:7443 \
  --enroll-token-env LANLOCK_ENROLL_TOKEN
```

---

## 4. Interactive Installation Walkthrough (GUI & TUI)

1. Boot the RHEL-family installer with `inst.updates=http://<lan-host>/lanlock-anaconda-updates.img`.
2. Configure **Network & Host Name** first (if offline, the LAN Lock spoke warns before connectivity tests).
3. Configure **Installation Destination** with **Encrypt my data (LUKS)** enabled.
   - If LUKS is not enabled, the **LAN Lock Disk Encryption** spoke remains inactive (`Disabled — enable LUKS disk encryption in Storage first`).
4. Open **LAN Lock Disk Encryption** (works identically in GTK3 GUI and serial/IPMI text mode):
   - **Fast Path**: Paste your `LLDESC1:...` Enrollment Descriptor (pre-fills URL, pinned SHA-256 fingerprint, token, and optional policy hint).
   - **Manual Path**: Enter the Server Admin URL, click **Verify Fingerprint**, compare the displayed `SHA256:...` / short fingerprint out-of-band against the LAN Lock Server Web UI, explicitly confirm trust, and enter your enrollment token.
   - Click **Test Connectivity & Fetch Beacons/Policies** to validate the token (non-consuming) and populate configured off-site beacons and policies.
   - Select your **Break-Glass Export Target**:
     - **Removable Media / Local Path**: e.g., mounted USB flash drive (`/run/media/...`)
     - **Authenticated HTTPS Escrow**: `https://...` endpoint with `LLBGPK1:` public key or passphrase
     - **No removable media attached**: Select **Interactive Printable Recovery Sheet** — during installation completion, the spoke displays the 6-char recovery fingerprint and 160-bit Crockford recovery key and refuses to finalize enrollment until you explicitly confirm recording it offline.
5. Finish installation and reboot; the newly installed host automatically attests and unlocks on first boot.

---

## 5. Unattended Kickstart Provisioning (`%addon org_lanlock_enrollment`)

See the full annotated template in [deploy/anaconda/kickstart-example.ks](../deploy/anaconda/kickstart-example.ks).

### Complete Directive Reference

| Directive | Required | Default | Description |
|-----------|----------|---------|-------------|
| `enabled` | Yes (or `server-admin-url`/`descriptor`) | `false` | Activates day-zero LAN Lock enrollment |
| `server-admin-url=<url>` | Yes (unless `descriptor`) | — | LAN Lock Server management API base URL |
| `server-unlock-addr=<host:port>` | No | `<admin-host>:7443` | LAN Lock `:7443` `CORE_UNLOCK_V1` address |
| `server-fingerprint=<SHA256:...>` | **Mandatory** (or via `descriptor`) | — | Pinned SHA-256 fingerprint of server Ed25519 PK (no blind TOFU) |
| `enroll-token=<64-hex>` | **Mandatory** (or via `descriptor`) | — | Single-use or bounded multi-use enrollment token (scrubbed post-install) |
| `descriptor=<LLDESC1:...>` | Alternative | — | Compact descriptor replacing URL/fingerprint/token/policy (scrubbed post-install) |
| `policy-id=<uuid>` | No | Server default policy | Explicit policy UUID |
| `beacon=<id>,<exchange_url>,<64-hex-pk>` | No | Discovered from server | Repeatable off-site beacon override |
| `beacon-threshold=<M>` | No | `1` | Minimum off-site beacon shares required |
| `device=<path>` | No | All LUKS volumes | Restrict enrollment to specific LUKS block device(s) |
| `retry-budget=<secs>` | No | `120` | Early-boot power-outage retry budget (`10..3600`) |
| `breakglass-mode=<mode>` | **Mandatory** | — | `removable_media`, `local_path`, or `https_escrow` (`interactive_printable` forbidden in Kickstart) |
| `breakglass-dest=<path-or-https-url>` | **Mandatory** | — | Destination path or `https://` escrow upload endpoint |
| `breakglass-pubkey=<LLBGPK1:...>` | Required for `https_escrow` (or passphrase) | — | Asymmetric X25519 public key for secret-free `LANLOCKBG2` sealing |
| `breakglass-passphrase=<secret>` | Alternative to `breakglass-pubkey` | — | Symmetric `LANLOCKBG1` archive passphrase (scrubbed post-install) |
| `escrow-token=<secret>` | Optional (`https_escrow`) | — | Bearer token for `PUT` escrow upload (scrubbed post-install) |
| `escrow-ca-bundle=<path>` | Optional (`https_escrow`) | System trust store | Custom PEM CA bundle for internal HTTPS escrow server |
| `failure-mode=<mode>` | No | `continue_with_manual_luks` | `continue_with_manual_luks` (rollback & keep manual LUKS bootable) or `abort` (halt build) |

---

## 6. Asymmetric Break-Glass Escrow (`LANLOCKBG2`) & Offline Recovery

For secret-free Kickstart pipelines, generate an offline X25519 escrow keypair once on your admin workstation:

```bash
lanlock breakglass-keygen --pub ./escrow.pub --priv ./escrow.key
# Store escrow.key (0600, LLBGSK1:...) offline in your vault.
# Put ONLY the public key (LLBGPK1:...) in Kickstart: breakglass-pubkey=LLBGPK1:...
```

When an installing host uploads its `LANLOCKBG2`-sealed `.llbg` archive to your HTTPS escrow endpoint (`PUT`), it sends headers:
- `Content-Type: application/octet-stream`
- `X-LanLock-Client-Id: <uuid>`
- `X-LanLock-Recovery-Fingerprint: <6-char>`
- `X-LanLock-Archive-Sha256: <64-hex>`
- `X-LanLock-Envelope-Format: LANLOCKBG2` (or `LANLOCKBG1`)

### Offline Decryption & Rescue Unlock (Zero Network Required)

```bash
# Decrypt LANLOCKBG2 (asymmetric private key):
lanlock breakglass-decrypt --in host-A1B2C3.llbg --out recovery.tar.gz --private-key ./escrow.key

# Or decrypt LANLOCKBG1 (symmetric passphrase):
lanlock breakglass-decrypt --in host-A1B2C3.llbg --out recovery.tar.gz

# Extract & follow RECOVERY-INSTRUCTIONS.txt using standard cryptsetup:
tar -xzf recovery.tar.gz
cat lanlock-breakglass-*/RECOVERY-INSTRUCTIONS.txt
```

---

## 7. Verifying Token Scrubbing & Recovering From Install Failure

### Post-Install Scrubbing Verification

After first boot, confirm zero provisioning tokens remain on disk:

```bash
sudo grep -E "enroll-token|escrow-token|breakglass-passphrase|LLDESC1:" \
  /root/anaconda-ks.cfg /var/log/anaconda/* 2>/dev/null || echo "CLEAN"
```

### Recovering If Day-Zero Enrollment Failed (`continue_with_manual_luks`)

1. Boot the host and enter your Anaconda manual LUKS passphrase at the console prompt.
2. Inspect `/etc/motd.d/90-lanlock-remediation` for the exact failure reason (e.g., unreachable server, expired token, or escrow outage).
3. Issue a fresh enrollment token on the LAN Lock Server and run `sudo lanlock enroll ...` once networking is verified.
4. Remove `/etc/motd.d/90-lanlock-remediation` once `sudo lanlock verify` reports healthy attestation.
