# Optional Clevis Pin & `systemd-cryptsetup` Adapter Guide

For environments already standardized on **Clevis / Cockpit** (including Shamir Secret Sharing combining `tpm2` + `lanlock`) or **`systemd-cryptsetup` LUKS2 external tokens**, LAN Lock provides thin host-framework adapters that delegate 100% of attestation, split-secret reconstruction, and verified opt-in duress enforcement to the shared `lanlock-client` core (`FR-049`, `FR-050`, `SC-022`).

---

## Threat-Model & Security Guarantees

- **Split-Secret Requirement Preserved (Principle 1)**: Both adapters derive a domain-separated key-encryption key (`HKDF-SHA256`) strictly from the live split-secret key (local LAN Lock server share + off-site beacon share(s)). Possessing the disk + local server without the off-site beacon cannot unwrap the Clevis JWE or LUKS2 token.
- **Zero Plaintext Secrets in LUKS2 / JWE Headers (Principle 2)**: LUKS2 token JSON and Clevis JWE headers store **only** non-secret binding metadata (`client_id`, `volume_uuid`, pinned `server_pk_hex`, `share_epoch`) plus ChaCha20-Poly1305 AEAD ciphertext.
- **Tiered Duress & Fail-Closed Preserved (Principle 3)**: Missing/ambiguous signals fail closed cleanly to the host framework's interactive passphrase prompt with zero LUKS keyslot modification. Verified signed duress directives are enforced by `lanlock-client` *before* any wrapped key is decrypted or returned.
- **Recovery Keyslots Preserved (Principle 6)**: Binding always uses a dedicated LUKS2 keyslot, keeping your manual administrator recovery keyslot and offline Break-Glass Recovery Package intact.

---

## 1. Clevis `lanlock` Pin (`adapters/clevis/`)

### Install the Pin Executables

```bash
sudo install -m 0755 adapters/clevis/clevis-encrypt-lanlock /usr/bin/clevis-encrypt-lanlock
sudo install -m 0755 adapters/clevis/clevis-decrypt-lanlock /usr/bin/clevis-decrypt-lanlock
```

Both pins are thin POSIX `/bin/sh` wrappers invoking `lanlock-client clevis-encrypt` / `lanlock-client clevis-decrypt` (RFC 7516 compact `alg=dir`, `enc=A256GCM` JWE) with zero Python, `jose`, or `openssl` dependencies.

### Standalone Binding

```bash
sudo ./adapters/clevis/clevis-luks-lanlock-setup.sh /dev/sda2 <luks2-volume-uuid> standalone
```

### Composite 2-of-2 Shamir Secret Sharing (`tpm2` + `lanlock`)

Require **both** local measured-boot TPM2 state **and** LAN Lock off-site-beacon attested LAN presence:

```bash
sudo ./adapters/clevis/clevis-luks-lanlock-setup.sh /dev/sda2 <luks2-volume-uuid> sss-tpm2
```

Equivalent direct `clevis` command:

```bash
sudo clevis luks bind -d /dev/sda2 sss \
  '{"t":2,"pins":{"tpm2":[{}],"lanlock":[{"config":"/etc/lanlock/client.json","volume":"<luks2-volume-uuid>"}]}}'
```

---

## 2. `systemd-cryptsetup` LUKS2 External Token Plugin (`adapters/systemd-cryptsetup/`)

### Build & Install `libcryptsetup-token-lanlock.so`

Requires `gcc` and `cryptsetup-devel` / `libcryptsetup-dev`:

```bash
make -C adapters/systemd-cryptsetup
sudo make -C adapters/systemd-cryptsetup install
# Installs /usr/lib64/cryptsetup/libcryptsetup-token-lanlock.so
```

### Bind, Validate, Inspect & Unbind a LUKS2 Token

```bash
# 1. Bind a dedicated LUKS2 keyslot and generate non-secret `type: "lanlock"` token JSON
sudo lanlock token bind \
  --device /dev/sda2 \
  --volume-uuid <luks2-volume-uuid> \
  --config /etc/lanlock/client.json \
  --token-out /tmp/lanlock-token.json

# 2. Verify zero plaintext secret hygiene before importing into LUKS2 header
lanlock token validate --in /tmp/lanlock-token.json
lanlock token status --in /tmp/lanlock-token.json

# 3. Import into LUKS2 header and test via cryptsetup / systemd-cryptsetup
sudo cryptsetup token import /dev/sda2 < /tmp/lanlock-token.json
sudo rm -f /tmp/lanlock-token.json
sudo cryptsetup open --test-passphrase --token-only /dev/sda2

# 4. Safely unbind later (enforces LastSlotGuard so manual recovery slot is never erased)
sudo lanlock token unbind --device /dev/sda2 --keyslot 1
```
