# Implementation Plan: RHEL Anaconda Installer Plugin for Day-Zero Enrollment

**Branch**: `005-rhel-anaconda-installer-plugin` | **Date**: 2026-12-28 | **Spec**: [spec.md](spec.md)

**Input**: Feature specification from `/specs/005-rhel-anaconda-installer-plugin/spec.md`

## Summary

Deliver day-zero LAN Lock client enrollment during RHEL-family (RHEL 9+, Rocky 9+, Alma 9+, Fedora) Anaconda OS installations in both interactive (GTK3 GUI & Simpleline TUI) and unattended Kickstart (`%addon org_lanlock_enrollment`) modes. The implementation pairs targeted, zero-bloat Rust extensions—bounded multi-use enrollment tokens, non-consuming `/v1/admin/identity` & `/v1/admin/bootstrap` discovery endpoints, `LLDESC1:` Enrollment Descriptors, X25519 asymmetric break-glass sealing (`LANLOCKBG2`), authenticated HTTPS escrow upload, and FD-based secret handoff in `lanlock`—with a modular Python 3 Anaconda D-Bus addon (`org_lanlock_enrollment`), hybrid RPM-repo/bundled-payload client installer, transactional rollback & unconditional artifact scrubber, `updates.img`/RPM packaging, automated Rust + Python test suites, and full operator documentation.

## Technical Context

**Language/Version**: Rust 1.86+ (workspace `edition = "2021"`, `unsafe_code = "forbid"`) for server/enrollment extensions; Python 3.9+ (stdlib + optional `dasbus`/`pykickstart`/`pyanaconda`/`gi.repository.Gtk`/`simpleline` runtime adapters) for the native RHEL 9+/Fedora Anaconda modular addon; POSIX Bash for `updates.img` packaging script.

**Primary Dependencies**:
- *Rust (zero new workspace crates)*: reuses existing `x25519-dalek`, `hkdf`, `chacha20poly1305`, `sha2`, `base64`, `axum`, `reqwest` (rustls), `clap`, `serde`, `zeroize`, `uuid`.
- *Python Anaconda Addon*: Pure Python 3 stdlib (`dataclasses`, `urllib`, `ssl`, `subprocess`, `json`, `re`, `shutil`, `base64`, `hashlib`, `os`, `tempfile`, `pathlib`) for all testable core logic; lazy-imported `pyanaconda`, `dasbus`, `pykickstart`, `gi.repository.Gtk`, and `simpleline` strictly inside runtime adapter modules.

**Storage**: Existing SQLite server store (`lanlock-core`, unchanged schema); in-memory `EnrollmentTokenStore` extended with bounded `max_uses` + revocation ID; target `/mnt/sysroot/etc/lanlock/` and `/boot` initramfs produced by `lanlock enroll`; encrypted `.llbg` break-glass packages written to removable/local paths or uploaded via HTTPS escrow.

**Testing**: `cargo test --workspace` (new `tests/integration_anaconda_backend.rs` + unit tests in `lanlock-core`, `lanlock-enroll`, `lanlock-server`), `python3 -m unittest discover -s anaconda/tests -v` (comprehensive unit + simulated Kickstart/GUI/TUI/rollback/scrubber integration tests), `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `bash -n deploy/anaconda/build-updates-img.sh`.

**Target Platform**: RHEL 9+, Rocky Linux 9+, AlmaLinux 9+, and Fedora Anaconda installer environments (x86_64 & aarch64); LAN Lock server appliance (Raspberry Pi Zero ARM & Linux x86_64).

**Project Type**: Multi-component Rust workspace + native Python 3 Anaconda modular D-Bus installer addon + installer packaging scripts + operator documentation.

**Performance Goals**: Interactive spoke configuration and live connectivity/discovery test completes in `< 3 minutes` (`SC-016`); server `/v1/admin/identity` and `/v1/admin/bootstrap` respond in `< 200 ms` on Pi Zero; `lanlock-client` initramfs binary size remains unchanged (`<= 10 MiB` unstripped).

**Constraints**: Zero new Rust dependencies; zero modifications to `:7443` `CORE_UNLOCK_V1` wire protocol (ESP32 v2 compatibility); zero blind TOFU; zero secrets on CLI argv, `/root/anaconda-ks.cfg`, `/var/log/anaconda/*`, or `/boot`; rollback on any enrollment failure leaves manual Anaconda LUKS passphrase 100% untouched.

**Scale/Scope**: Single-host interactive installs and multi-host Kickstart batches (bounded multi-use tokens `1..=100` uses); multi-volume LUKS systems; GUI + TUI parity.

## Constitution Check

*GATE: Evaluated before Phase 0 and re-verified after Phase 1 design.*

| Principle | Compliance Status | Verification Notes |
|-----------|-------------------|--------------------|
| **Principle 1: Cryptographic Joint-Seizure Defense** | PASS | Anaconda addon delegates strictly to `lanlock enroll`; split shares remain isolated across local server and off-site beacon(s); neither server, beacon, escrow, nor `/boot` ever holds a complete LUKS unlock key. |
| **Principle 2: Secure by Default & Fail-Closed Boot Safety** | PASS | Explicit fingerprint verification in GUI/TUI and mandatory pinned fingerprint in Kickstart (zero blind TOFU); HTTPS-only escrow; FD-based secret passing (no argv leaks); unconditional post-install scrubbing of `/root/anaconda-ks.cfg` and logs; rollback preserves manual LUKS bootability. |
| **Principle 3: Tiered Duress Discipline** | PASS | Hosts enrolled via Anaconda inherit `fail_closed_only` default duress policy; addon never enables destructive duress silently. |
| **Principle 4: Minimal, Constrained-Hardware Wire Protocol** | PASS | `:7443` `CORE_UNLOCK_V1` wire framing is completely untouched; new `/v1/admin/identity` and `/v1/admin/bootstrap` endpoints live strictly on the isolated management API. |
| **Principle 5: Minimal Early-Boot Footprint & Distro-Agnostic Core** | PASS | `lanlock-client` and `lanlock-proto` receive zero changes or dependencies; RHEL Anaconda glue lives entirely under `anaconda/org_lanlock_enrollment/` calling the distro-agnostic `lanlock` CLI. |
| **Principle 6: Mandatory Recoverability & Break-Glass** | PASS | Enrollment refuses to finalize without verified break-glass export (removable/local path, HTTPS escrow with `LANLOCKBG1`/`LANLOCKBG2`, or operator-confirmed interactive printable/scannable sheet). Anaconda's manual LUKS passphrase is preserved untouched. |
| **Principle 7: Spec-Driven Boundaries & Verification Gates** | PASS | `spec.md` remains technology-agnostic; `plan.md`/`contracts/` define concrete formats; automated Rust + Python integration suites validate nominal installs, failure rollback, fingerprint rejection, `LANLOCKBG2`, and token scrubbing. |
| **Principle 8: Documentation Required** | PASS | Plan includes dedicated operator guide `docs/anaconda-installer-plugin.md` plus `docs/README.md` index update covering `updates.img`/RPM packaging, GUI/TUI walkthroughs, Kickstart `%addon` reference, escrow setup, and troubleshooting. |

## Project Structure

### Documentation (this feature)

```text
specs/005-rhel-anaconda-installer-plugin/
├── plan.md                                             # This file
├── research.md                                         # Phase 0 architecture decisions
├── data-model.md                                       # Phase 1 entities & state machines
├── quickstart.md                                       # Phase 1 end-to-end validation guide
├── contracts/
│   ├── anaconda-kickstart-and-bootstrap-api.md         # Kickstart %addon, D-Bus & server APIs
│   └── breakglass-asymmetric-and-escrow.md             # LANLOCKBG2, HTTPS escrow & CLI FD flags
├── checklists/
│   └── requirements.md                                 # Spec quality checklist (16/16 PASS)
└── tasks.md                                            # Phase 2 (/speckit-tasks)
```

### Source Code (repository root)

```text
crates/
├── lanlock-core/src/
│   ├── tokens.rs                # Bounded multi-use tokens (max_uses, peek, list_active, revoke_by_id)
│   └── appliance.rs             # EnrollmentDescriptor (LLDESC1: encode/decode/verify) + fingerprint helper
├── lanlock-server/src/
│   ├── admin.rs                 # GET /v1/admin/identity & GET /v1/admin/bootstrap (non-consuming peek)
│   ├── webui.rs                 # Multi-use token form, LLDESC1 descriptor output, active tokens + revoke
│   └── main.rs                  # `lanlock-server descriptor` helper subcommand
└── lanlock-enroll/src/
    ├── breakglass.rs            # LANLOCKBG2 X25519 asymmetric sealing, keygen & auto-detect decrypt
    ├── escrow.rs                # NEW: Authenticated HTTPS break-glass escrow upload & verification
    ├── workflow.rs              # Support asymmetric public-key sealing & escrow upload in enroll_client
    └── main.rs                  # FD-based secret flags, breakglass-keygen, breakglass-decrypt --private-key, --json-summary

anaconda/
├── org_lanlock_enrollment/
│   ├── __init__.py
│   ├── model.py                 # LanLockAddonConfig, FailureMode, BreakGlassMode, LLDESC1 parser
│   ├── kickstart.py             # %addon org_lanlock_enrollment parser & scrubbed generator
│   ├── discovery.py             # /v1/admin/identity fingerprint check & /v1/admin/bootstrap fetch
│   ├── luks_probe.py            # Anaconda Storage / crypttab LUKS volume discovery
│   ├── payload.py               # Repo-first + bundled-payload client & dracut provisioning
│   ├── scrubber.py              # Unconditional secret scrubber for anaconda-ks.cfg & logs
│   ├── installer_task.py        # Transactional sysroot enrollment, FD handoff, escrow & rollback
│   ├── service/
│   │   ├── __init__.py
│   │   └── lanlock_service.py   # Anaconda Modular D-Bus service (KickstartModule + InstallTask)
│   ├── gui/
│   │   ├── __init__.py
│   │   └── spokes/
│   │       ├── __init__.py
│   │       ├── lanlock_spoke.py     # GTK3 NormalSpoke + controller (LUKS guard, verify, printable sheet)
│   │       └── lanlock_spoke.glade  # GTK3 UI definition
│   └── tui/
│       ├── __init__.py
│       └── spokes/
│           ├── __init__.py
│           └── lanlock_spoke.py     # Simpleline NormalTUISpoke (full serial/IPMI console parity)
├── dbus/
│   ├── org.fedoraproject.Anaconda.Addons.LanLock.service
│   └── org.fedoraproject.Anaconda.Addons.LanLock.conf
└── tests/
    ├── test_kickstart_and_model.py
    ├── test_discovery_and_spokes.py
    ├── test_installer_task_and_rollback.py
    └── test_scrubber_and_payload.py

deploy/anaconda/
├── build-updates-img.sh         # Builds bootable inst.updates cpio overlay with optional bundled binaries
├── lanlock-anaconda-addon.spec  # RPM spec for lanlock-client, lanlock-dracut, lanlock-anaconda-addon
└── kickstart-example.ks         # Annotated Kickstart example with LUKS + LLDESC1/LLBGPK1 HTTPS escrow

docs/
├── README.md                    # Updated documentation index
└── anaconda-installer-plugin.md # NEW: Complete Anaconda GUI/TUI/Kickstart/escrow operator guide

tests/
└── integration_anaconda_backend.rs  # NEW: End-to-end Rust tests for bounded tokens, bootstrap, LLDESC1, LANLOCKBG2, HTTPS escrow & FD enrollment
```

**Structure Decision**: Extend existing Rust crates (`lanlock-core`, `lanlock-server`, `lanlock-enroll`) strictly where protocol/token/break-glass capabilities belong while keeping `lanlock-proto` and `lanlock-client` completely untouched; place the RHEL-specific Anaconda Python 3 addon in a dedicated top-level `anaconda/` directory (mirroring `dracut/90lanlock/` and `deploy/pi-zero/`) with full standalone Python `unittest` coverage and installer packaging under `deploy/anaconda/`.

## Complexity Tracking

No Constitution violations — all 8 principles pass cleanly without exceptions.
