# Contract: Debian/Arch Initramfs Modules, Clevis Pin & `systemd-cryptsetup` Adapter (`US3` & `US4`)

**Scope**: `FR-048`, `FR-049`, `FR-050`, `FR-051`, `SC-020`, `SC-022`

---

## 1. Shared `lanlock-client` Subcommand Extensions

Preserves existing `askpass` and `unlock` subcommands verbatim while adding three thin subcommands reusing `run_unlock_orchestrator` with zero protocol duplication:

1. **`lanlock-client keyscript --config <path> --volume <uuid-or-source> [--no-console-watch]`**
   - Intended for BusyBox `cryptsetup-initramfs` (`initramfs-tools`) and Arch BusyBox `encrypt` (`mkinitcpio`).
   - Runs full attestation + split-secret unlock with bounded power-outage retry while monitoring console input for immediate operator override.
   - On `Unlocked`: writes raw unlock key bytes for the target volume to `stdout`, zeroizes memory, exits `0`.
   - On `FallbackConsole` / interrupt / timeout: writes nothing to `stdout`, exits `EXIT_FALLBACK_CONSOLE (10)` so the wrapper script immediately invokes the native console passphrase prompt (`/lib/cryptsetup/askpass` or `cryptsetup open`).
   - On `DuressVerified`: executes verified opt-in duress action if `allow_duress_execution = true`, writes nothing to `stdout`, exits `EXIT_DURESS_VERIFIED (42)`.

2. **`lanlock-client wrap-key --config <path> --volume <uuid> --adapter <clevis|systemd-cryptsetup>`**
   - Reads raw secret payload (up to 4 KiB) from `stdin`.
   - Runs live split-secret unlock via `run_unlock_orchestrator` to derive `kek = HKDF-SHA256(unlock_key, volume_uuid, "lanlock-adapter-kek-v1:" || adapter)`.
   - AEAD-encrypts payload with ChaCha20-Poly1305 + canonical AAD binding `(adapter, client_id, volume_uuid, share_epoch)`.
   - Writes `AdapterWrappedEnvelope` JSON (non-secret metadata + ciphertext only) to `stdout`, zeroizes KEK and payload, exits `0`.

3. **`lanlock-client unwrap-key --config <path>`**
   - Reads `AdapterWrappedEnvelope` JSON from `stdin`.
   - Validates `version`, `client_id`, `volume_uuid`, and pinned `server_pk_hex` against `config`.
   - Runs live split-secret unlock via `run_unlock_orchestrator` (enforcing verified opt-in duress BEFORE returning anything; failing closed on outage/mismatch).
   - Derives KEK, verifies AEAD tag + AAD, writes raw unwrapped secret bytes to `stdout`, zeroizes memory, exits `0`.
   - On failure/tamper/outage: writes zero bytes to `stdout`, exits non-zero (`EXIT_FALLBACK_CONSOLE` or `EXIT_DURESS_VERIFIED`).

4. **`lanlock-client clevis-encrypt --config <path> --volume <uuid>` & `lanlock-client clevis-decrypt --config <path>`**
   - `clevis-encrypt`: generates an ephemeral 32-byte A256GCM CEK + 12-byte IV, wraps the CEK via `wrap_secret(..., "clevis")` into `AdapterWrappedEnvelope`, encrypts `stdin` plaintext using `aws-lc-rs` AES-256-GCM with the base64url JWE protected header as AAD, zeroizes CEK/plaintext, and emits RFC 7516 compact JWE on `stdout`.
   - `clevis-decrypt`: parses RFC 7516 compact JWE from `stdin`, checks `alg == "dir"`, `enc == "A256GCM"`, `clevis.pin == "lanlock"`, recovers the CEK via live `unwrap_secret` (enforcing verified opt-in duress or failing closed), verifies AES-256-GCM tag over JWE header AAD + ciphertext, writes plaintext to `stdout`, and zeroizes memory.

---

## 2. Distro Initramfs Adapter Contracts (`US3`)

### Debian / Ubuntu (`initramfs-tools/`)
- `initramfs-tools/hooks/lanlock` — `PREREQ="cryptroot"`, copies `/usr/bin/lanlock-client`, `/etc/lanlock/client.json`, `/etc/lanlock/initramfs-net.conf`, and `/usr/lib/lanlock/lanlock-keyscript` into initramfs.
- `initramfs-tools/scripts/init-premount/lanlock-net` — brings up DHCP or static IPv4/IPv6 network from `/etc/lanlock/initramfs-net.conf` (fails softly to allow manual passphrase boot).
- `initramfs-tools/lib/lanlock-keyscript` — invokes `lanlock-client keyscript`; if exit code != `0`, immediately falls back to `/lib/cryptsetup/askpass "Enter passphrase for $CRYPTTAB_NAME: "`.
- `initramfs-tools/scripts/local-bottom/lanlock-cleanup` — tears down early-boot IP config and transient files before `switch-root`.
- `InitramfsToolsAdapter` (`lanlock enroll --initramfs initramfs-tools`) — stages config + net drop-in, runs `update-initramfs -u`, rolls back cleanly on rebuild failure.

### Arch Linux (`mkinitcpio/`)
- **BusyBox `encrypt` mode**:
  - `mkinitcpio/install/lanlock` — bundles `/usr/bin/lanlock-client`, `/etc/lanlock/client.json`, `/etc/lanlock/initramfs-net.conf`, `ip`, `dhcpcd`/`udhcpc` fallback, and runtime hook.
  - `mkinitcpio/hooks/lanlock` — `run_hook()` configures early-boot networking, unlocks enrolled LUKS volumes via `lanlock-client keyscript` + `cryptsetup open`, falls back cleanly to standard `encrypt` console prompt on failure/interrupt, and `run_cleanuphook()` strips early-boot network state before switch-root.
- **Systemd `sd-encrypt` mode**:
  - `mkinitcpio/install/sd-lanlock` + `mkinitcpio/systemd/lanlock-askpass.service` — adds `/usr/bin/lanlock-client`, `/etc/lanlock/client.json`, and the transient `systemd-ask-password` agent service (`lanlock-client askpass`) bound to `cryptsetup.target` with `Conflicts=initrd-switch-root.target` (matching RHEL `dracut/90lanlock` lifecycle).
- `MkinitcpioAdapter` (`lanlock enroll --initramfs mkinitcpio|mkinitcpio-sd`) — stages `/etc/mkinitcpio.conf.d/90-lanlock.conf`, runs `mkinitcpio -P`, rolls back cleanly on rebuild failure.

---

## 3. Clevis Pin Contract (`adapters/clevis/`)

- **`clevis-encrypt-lanlock <CONFIG_JSON>`** (thin POSIX `/bin/sh` wrapper, zero Python/`jose`/`openssl` deps):
  - Parses `<CONFIG_JSON>` (`{"config": "/etc/lanlock/client.json", "volume": "<uuid>"}`) and delegates `stdin` directly to `lanlock-client clevis-encrypt --config "$cfg" --volume "$vol"`, emitting RFC 7516 compact JWE on `stdout`.
- **`clevis-decrypt-lanlock`** (thin POSIX `/bin/sh` wrapper):
  - Delegates `stdin` compact JWE directly to `lanlock-client clevis-decrypt`, writing plaintext to `stdout` on success (or zero bytes and non-zero exit on fail-closed/duress).
- **SSS Composability**: Works identically inside Clevis Shamir Secret Sharing (`clevis encrypt sss '{"t":2,"pins":{"tpm2":[{}],"lanlock":[{"config":"/etc/lanlock/client.json","volume":"<uuid>"}]}}'`).

---

## 4. `systemd-cryptsetup` LUKS2 Token Plugin Contract (`adapters/systemd-cryptsetup/`)

- **Shared library**: `/usr/lib64/cryptsetup/libcryptsetup-token-lanlock.so` (built from auditable C99 `adapters/systemd-cryptsetup/libcryptsetup-token-lanlock.c`).
- **Exported `libcryptsetup` v2 ABI symbols**:
  - `cryptsetup_token_version()` -> `"1.0.0"`
  - `cryptsetup_token_validate(cd, json)` -> returns `0` iff `type == "lanlock"` and `lanlock` object has required non-secret binding fields + `ciphertext_b64` and contains NO forbidden plaintext secret fields.
  - `cryptsetup_token_dump(cd, json)` -> prints non-secret client ID, volume UUID, share epoch, and pinned server fingerprint (never prints secrets).
  - `cryptsetup_token_open(cd, token, buffer, buffer_len, usrptr)` / `cryptsetup_token_open_pin(...)` -> pipes token `lanlock` JSON into `/usr/bin/lanlock-client unwrap-key --config <config_path>`, copies stdout key into allocated buffer on exit `0`, returns `-EPERM` / `-ENOENT` on fail-closed/duress.
  - `cryptsetup_token_buffer_free(buffer, buffer_len)` -> scrubs key bytes via `explicit_bzero` and frees memory.
- **Enrollment CLI integration (`lanlock token bind|validate|status|unbind`)**:
  - Generates a dedicated high-entropy LUKS2 keyslot passphrase (preserving existing recovery passphrase + verifying break-glass package), wraps it via `lanlock-client wrap-key --adapter systemd-cryptsetup`, and imports the `type: "lanlock"` JSON token via `cryptsetup token import`.
