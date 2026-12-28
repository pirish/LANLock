# LAN Lock Unattended RHEL 9 / Rocky 9 / AlmaLinux 9 / Fedora Kickstart Example
#
# Usage:
#   Boot stock RHEL-family ISO with kernel arguments:
#     inst.ks=https://pxe.internal.lan/kickstart-example.ks \
#     inst.updates=https://pxe.internal.lan/lanlock-anaconda-updates.img
#
# Notes:
#   - Replace server-admin-url, server-unlock-addr, server-fingerprint, enroll-token,
#     breakglass-dest, and breakglass-pubkey with values from your LAN Lock Server Web UI.
#   - Using `breakglass-pubkey=LLBGPK1:...` seals break-glass recovery packages asymmetrically
#     (`LANLOCKBG2`) so this Kickstart file NEVER contains a secret recovery passphrase.
#   - All sensitive tokens (`enroll-token`, `escrow-token`, `descriptor`, `breakglass-passphrase`)
#     are automatically scrubbed from `/root/anaconda-ks.cfg` and `/var/log/anaconda/*` before reboot.

text
eula --agreed
reboot --eject

# Networking (DHCP on primary NIC)
network --bootproto=dhcp --device=link --activate --hostname=rhel9-lanlock-01.internal.lan

# Storage with mandatory LUKS2 encryption (manual recovery passphrase preserved in slot 0)
ignoredisk --only-use=vda
clearpart --all --initlabel
part /boot/efi --fstype="efi" --size=512
part /boot --fstype="xfs" --size=1024
part pv.01 --fstype="lvmpv" --grow --encrypted --luks-version=luks2 --passphrase=REPLACE_WITH_STRONG_MANUAL_RECOVERY_PASSPHRASE
volgroup vg_sys pv.01
logvol / --fstype="xfs" --name=lv_root --vgname=vg_sys --grow

%packages
@^minimal-environment
cryptsetup
dracut-network
# Optional if hosting an internal LAN Lock RPM repository (otherwise bundled payload is used):
# lanlock-client
# lanlock-dracut
%end

%addon org_lanlock_enrollment
    enabled
    server-admin-url=https://192.168.10.50:8443
    server-unlock-addr=192.168.10.50:7443
    # Pinned SHA-256 fingerprint of LAN Lock Server Ed25519 identity (mandatory; zero blind TOFU)
    server-fingerprint=SHA256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
    # Single-use or bounded multi-use (e.g. max_uses=5) enrollment token from Web UI (scrubbed post-install)
    enroll-token=0000000000000000000000000000000000000000000000000000000000000000
    # Alternative single-line bootstrap (uncomment to replace server-*/enroll-token above):
    # descriptor=LLDESC1:...
    # Optional explicit policy UUID (omit to use server default policy)
    # policy-id=11111111-2222-4333-8444-555555555555
    # Optional explicit off-site beacon override (omit to auto-discover from trusted server)
    # beacon=primary,https://beacon1.example.net/v1/exchange,2222222222222222222222222222222222222222222222222222222222222222
    beacon-threshold=1
    retry-budget=180
    # Mandatory unattended break-glass escrow (asymmetric LANLOCKBG2 public-key sealed over HTTPS)
    breakglass-mode=https_escrow
    breakglass-dest=https://escrow.internal.lan/lanlock/uploads/
    breakglass-pubkey=LLBGPK1:1111111111111111111111111111111111111111111111111111111111111111
    escrow-token=REPLACE_WITH_ESCROW_UPLOAD_BEARER_TOKEN
    # Failure behavior: `continue_with_manual_luks` (safe default) or `abort` (strict pipeline)
    failure-mode=continue_with_manual_luks
%end
