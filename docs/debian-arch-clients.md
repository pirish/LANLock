# Debian (`initramfs-tools`) & Arch (`mkinitcpio`) Client Guide

LAN Lock reuses the exact same minimal `lanlock-client` binary and `lanlock` enrollment CLI across RHEL (`dracut`), Debian/Ubuntu (`initramfs-tools`), and Arch Linux (`mkinitcpio`) (`FR-048`, `SC-020`, Constitution Principle 5).

---

## Debian 12/13 & Ubuntu LTS (`initramfs-tools`)

### 1. Install Early-Boot Hooks

Copy the shared binaries and `initramfs-tools/` module files onto the target host:

```bash
sudo install -m 0755 lanlock lanlock-client /usr/bin/
sudo install -m 0755 initramfs-tools/hooks/lanlock /etc/initramfs-tools/hooks/lanlock
sudo install -m 0755 initramfs-tools/scripts/init-premount/lanlock-net /etc/initramfs-tools/scripts/init-premount/lanlock-net
sudo install -m 0755 initramfs-tools/scripts/local-bottom/lanlock-cleanup /etc/initramfs-tools/scripts/local-bottom/lanlock-cleanup
sudo install -D -m 0755 initramfs-tools/lib/lanlock-keyscript /usr/lib/lanlock/lanlock-keyscript
```

### 2. Configure `/etc/crypttab`

Append `keyscript=/usr/lib/lanlock/lanlock-keyscript` to your LUKS entry in `/etc/crypttab`:

```text
cryptroot UUID=<luks-volume-uuid> none luks,discard,keyscript=/usr/lib/lanlock/lanlock-keyscript
```

### 3. Enroll & Rebuild Initramfs

```bash
sudo lanlock enroll \
  --initramfs initramfs-tools \
  --device /dev/sda2 \
  --interface eth0 \
  --server-addr 192.168.10.5:7443 \
  --server-pk-hex <64-hex-server-pk> \
  --beacon "b1=https://beacon.example.com/v1/beacon/exchange=<64-hex-beacon-pk>" \
  --breakglass-out /media/usb/debian-host.llbg
```

- `lanlock enroll` stages `/etc/lanlock/client.json` and `/etc/lanlock/initramfs-net.conf`, generates and verifies your offline Break-Glass Recovery Package, and runs `update-initramfs -u -k all` (rolling back cleanly if initramfs generation fails).
- **Kernel Upgrades**: Because `/etc/initramfs-tools/hooks/lanlock` is a native `initramfs-tools` hook, future kernel updates automatically embed `lanlock-client` without re-enrollment.
- **Outage & Console Override**: If the server or beacon is offline (or you press a key / Ctrl+C at the console), `lanlock-keyscript` immediately hands off to `/lib/cryptsetup/askpass` for your manual recovery passphrase.

---

## Arch Linux (`mkinitcpio`)

LAN Lock supports **both** standard Arch initramfs architectures:

### Option A: Classic BusyBox `encrypt` Hook

```bash
sudo install -m 0755 lanlock lanlock-client /usr/bin/
sudo install -D -m 0755 mkinitcpio/install/lanlock /usr/lib/initcpio/install/lanlock
sudo install -D -m 0755 mkinitcpio/hooks/lanlock /usr/lib/initcpio/hooks/lanlock

sudo lanlock enroll \
  --initramfs mkinitcpio \
  --device /dev/nvme0n1p2 \
  --interface enp1s0 \
  ...
```

Ensure `lanlock` appears **before** `encrypt` in your `HOOKS` order (or via `/etc/mkinitcpio.conf.d/90-lanlock.conf`). If automatic unlock fails or is interrupted, the standard `encrypt` hook immediately prompts for your manual passphrase, and `run_cleanuphook` tears down early-boot networking before switch-root.

### Option B: Systemd `sd-encrypt` Hook (Recommended on Systemd Initrd)

```bash
sudo install -m 0755 lanlock lanlock-client /usr/bin/
sudo install -D -m 0755 mkinitcpio/install/sd-lanlock /usr/lib/initcpio/install/sd-lanlock
sudo install -D -m 0644 mkinitcpio/systemd/lanlock-askpass.service /usr/lib/systemd/system/lanlock-askpass.service

sudo lanlock enroll \
  --initramfs mkinitcpio-sd \
  --device /dev/nvme0n1p2 \
  --interface enp1s0 \
  ...
```

`sd-lanlock` installs the transient `lanlock-askpass.service` (`Conflicts=initrd-switch-root.target`), providing identical multi-volume unlock and immediate console override to RHEL `dracut/90lanlock` with zero residual post-boot daemons.

---

## Day-2 Lifecycle & Unenrollment

```bash
# Dry-run attestation verification without rebooting
sudo lanlock verify --config /etc/lanlock/client.json

# Rotate split unlock secret safely (add-verify-remove)
sudo lanlock rotate --config /etc/lanlock/client.json

# Cleanly unenroll (auto-detects initramfs-tools or mkinitcpio, preserves manual recovery passphrase)
sudo lanlock unenroll --initramfs auto --config /etc/lanlock/client.json
```
