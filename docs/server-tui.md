# Server Terminal User Interface (TUI) Guide

`lanlock-tui` is a lightweight, keyboard-driven Terminal User Interface for headless Raspberry Pi Zero and Linux LAN Lock servers (`FR-047`, `SC-021`). It reuses the exact same `ServerManagementService` core, Argon2id + TOTP authentication, brute-force lockout throttling, destructive-action confirmations, and tamper-evident audit chain as the HTTPS Web UI.

---

## Hybrid Connection Modes

### 1. Local-Direct Mode (Default — Works with Web UI Disabled!)

SSH into your Raspberry Pi Zero (or attach via local serial console) and launch `lanlock-tui` directly against the appliance data directory. Because it operates over SQLite WAL (`synchronous = FULL`, `busy_timeout`), it works even when `lanlock-server run` is started **without** `--webui-bind`:

```bash
lanlock-tui --data-dir /var/lib/lanlock-server
```

### 2. Remote HTTPS Mode (Optional)

Connect over your LAN/management VLAN to an appliance running with `--webui-bind`, verifying the server's exact leaf TLS certificate SHA-256 fingerprint (never blind TOFU):

```bash
lanlock-tui \
  --remote-url https://192.168.10.5:8443 \
  --server-fingerprint SHA256:<64-hex-leaf-cert-sha256>
```

Or validate against a private LAN CA bundle:

```bash
lanlock-tui \
  --remote-url https://lanlock.home.arpa:8443 \
  --ca-bundle /etc/lanlock/lan-ca.pem
```

---

## Keyboard Controls (`80x24` Compatible)

| Key | Action |
| :--- | :--- |
| `1`–`7` / `Tab` / `Shift+Tab` | Switch between the 7 management tabs |
| `Up`/`Down` or `j`/`k` | Move selection cursor in lists |
| `r` | Refresh server snapshot, clients, policies, and audit log |
| `?` | Open keyboard help overlay |
| `Esc` | Cancel/close active modal |
| `q` / `Ctrl+C` | Exit cleanly and restore terminal screen |

### Tab-Specific Actions

1. **Dashboard (`1`)**: Server identity fingerprint, client counts, active panic count, audit chain verification badge, and **Read-Only Verification Watchdog status** (`ARMED`/`WARNING`/`MAINTENANCE`/`TRIPPED`, remaining margin, last verified timestamp — intentionally zero Watchdog reset or snooze controls).
2. **Clients (`2`)**: `t` issues an enrollment token + `LLDESC1:` descriptor; `l` locks out selected client; `a` re-enables selected client.
3. **Policies (`3`)**: Inspects attestation & tiered duress policies (destructive duress modes require explicit double confirmation).
4. **Audit (`4`)**: Scrollable tamper-evident audit log with per-signal mismatch diagnostics and offline Ed25519 chain validation status.
5. **Beacons/WD (`5`)**: Lists configured off-site beacons; `p` runs a live reachability and latency probe; displays read-only Watchdog pairing telemetry.
6. **Backup/ESP32 (`6`)**: `b` exports an encrypted Pi Zero appliance backup (`.llbak`); `e` exports an encrypted ESP32 companion bundle (`.llesp32`). Passphrases are masked (`*`), stored in `Zeroizing<String>`, and never written to scrollback.
7. **Panic (`7`)**: `Shift+P` opens a typed confirmation modal requiring `CONFIRM PANIC` to arm global panic; `Shift+C` clears global panic.

---

## Security & Scrollback Hygiene

`lanlock-tui` runs inside the terminal's alternate screen buffer and installs an RAII `TerminalGuard` that automatically leaves the alternate screen and restores raw mode on exit or panic, preventing passwords, enrollment tokens, or audit details from persisting in SSH scrollback.
