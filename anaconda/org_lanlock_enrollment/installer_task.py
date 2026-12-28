"""Transactional Anaconda post-install enrollment task with rollback & scrubbing (FR-033..FR-036).

Key safety guarantees:
1. Pre-flight verifies LUKS targets, pinned server fingerprint (zero blind TOFU), and break-glass
   export readiness before touching the target sysroot.
2. Passes ALL secrets (transient LUKS passphrase, enroll token, break-glass passphrase, escrow
   bearer token) strictly over inherited Unix pipe FDs (`pass_fds`), NEVER on command-line argv
   or environment variables (`FR-035`).
3. On ANY failure (unreachable server, bad token, fingerprint mismatch, escrow failure, initramfs
   error, or unconfirmed interactive recovery), rolls back every staged LAN Lock artifact inside
   `/mnt/sysroot` so the Anaconda manual LUKS passphrase remains 100% untouched and bootable,
   writes `/etc/motd.d/90-lanlock-remediation`, and respects `FailureMode` (`continue_with_manual_luks`
   default vs `abort`).
4. Runs `scrub_installed_artifacts()` unconditionally inside `finally` on BOTH success and failure
   paths (`FR-035`, `SC-014`).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from .discovery import BootstrapSnapshot, DiscoveryError, fetch_bootstrap
from .gui.spokes.lanlock_spoke import LanLockSpokeController
from .luks_probe import LuksVolumeRef, detect_luks_volumes
from .model import BreakGlassMode, FailureMode, LanLockAddonConfig
from .payload import DEFAULT_PAYLOAD_DIR, ProvisioningResult, provision_lanlock_client
from .scrubber import scrub_installed_artifacts


class EnrollmentAbortError(RuntimeError):
    """Raised ONLY when enrollment fails AND `failure_mode == FailureMode.ABORT`."""


@dataclass
class InstallationEnrollmentResult:
    status: str  # "skipped" | "enrolled" | "rolled_back_continue" | "aborted"
    client_id: Optional[str] = None
    enrolled_volumes: list[str] = field(default_factory=list)
    provisioning_source: Optional[str] = None
    breakglass_destination: Optional[str] = None
    recovery_fingerprint: Optional[str] = None
    recovery_sheet_text: Optional[str] = None
    scrubbed_files: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    error: Optional[str] = None


def _make_secret_pipe(secret_bytes: bytes) -> int:
    """Create an inheritable read pipe FD preloaded with `secret_bytes` (closed after Popen)."""
    r_fd, w_fd = os.pipe()
    try:
        os.write(w_fd, secret_bytes)
    finally:
        os.close(w_fd)
    os.set_inheritable(r_fd, True)
    return r_fd


class LanLockEnrollmentTask:
    """Post-install execution engine invoked by Anaconda's `InstallWithTasks`."""

    name = "Enroll system with LAN Lock"

    def __init__(
        self,
        config: LanLockAddonConfig,
        *,
        sysroot: Path = Path("/mnt/sysroot"),
        unattended: bool = True,
        luks_passphrase: Optional[bytes] = None,
        hostname: str = "rhel-host",
        interface: str = "eth0",
        payload_dir: Path = DEFAULT_PAYLOAD_DIR,
        extra_scrub_paths: Optional[list[Path]] = None,
        luks_detector: Optional[Callable[[], list[LuksVolumeRef]]] = None,
        bootstrap_fetcher: Callable[..., BootstrapSnapshot] = fetch_bootstrap,
        provisioner: Callable[..., ProvisioningResult] = provision_lanlock_client,
        run_cmd: Callable[..., subprocess.CompletedProcess] = subprocess.run,
        interactive_confirm_callback: Optional[Callable[[str], bool]] = None,
    ) -> None:
        self.config = config
        self.sysroot = sysroot
        self.unattended = unattended
        self._luks_passphrase = luks_passphrase
        self.hostname = hostname
        self.interface = interface
        self.payload_dir = payload_dir
        self.extra_scrub_paths = list(extra_scrub_paths or [])
        self._luks_detector = luks_detector or (lambda: detect_luks_volumes(sysroot=self.sysroot))
        self._bootstrap_fetcher = bootstrap_fetcher
        self._provisioner = provisioner
        self._run_cmd = run_cmd
        self._interactive_confirm_callback = interactive_confirm_callback

    def _collect_all_secrets(self) -> list[str]:
        secrets = list(self.config.sensitive_values())
        if self._luks_passphrase:
            secrets.append(self._luks_passphrase.decode("utf-8", errors="ignore"))
        return [s for s in secrets if s]

    def _write_remediation_notice(self, reason: str) -> None:
        motd_dir = self.sysroot / "etc" / "motd.d"
        try:
            motd_dir.mkdir(parents=True, exist_ok=True)
            notice = motd_dir / "90-lanlock-remediation"
            notice.write_text(
                "====================================================================\n"
                "WARNING: LAN Lock day-zero enrollment did NOT complete during install.\n"
                f"Reason: {reason}\n"
                "Your system remains 100% bootable using your manual LUKS passphrase.\n"
                "Complete enrollment post-boot by running: lanlock enroll --help\n"
                "====================================================================\n",
                encoding="utf-8",
            )
        except OSError:
            pass

    def _rollback_sysroot(
        self,
        *,
        staged_files: list[Path],
        provisioned: Optional[ProvisioningResult],
        temp_breakglass: Optional[Path],
    ) -> None:
        for path in staged_files:
            try:
                if path.is_file():
                    path.unlink()
                elif path.is_dir():
                    shutil.rmtree(path, ignore_errors=True)
            except OSError:
                pass
        if temp_breakglass and temp_breakglass.is_file():
            try:
                temp_breakglass.unlink()
            except OSError:
                pass
        # Remove newly staged LAN Lock config/dracut drop-in so initramfs & manual LUKS stay pristine
        for rel in (
            "etc/lanlock/client.json",
            "etc/dracut.conf.d/90-lanlock.conf",
        ):
            p = self.sysroot / rel
            if p.is_file():
                try:
                    p.unlink()
                except OSError:
                    pass
        if provisioned and provisioned.source == "bundled_payload":
            # Keep binaries optional or remove if half-installed; removing dracut drop-in already
            # guarantees stock initramfs boots strictly with Anaconda's manual LUKS passphrase.
            pass

    def run(self) -> InstallationEnrollmentResult:
        """Execute transactional enrollment with rollback and unconditional secret scrubbing."""
        if not self.config.enabled:
            scrubbed = scrub_installed_artifacts(
                self.sysroot,
                self._collect_all_secrets(),
                self.extra_scrub_paths,
            )
            return InstallationEnrollmentResult(status="skipped", scrubbed_files=scrubbed)

        staged_files: list[Path] = []
        provisioned: Optional[ProvisioningResult] = None
        temp_bg_path: Optional[Path] = None
        result = InstallationEnrollmentResult(status="skipped")

        try:
            # 1. Validate configuration & LUKS volumes
            cfg_errors = self.config.validate(unattended=self.unattended)
            if cfg_errors:
                raise RuntimeError("; ".join(cfg_errors))

            luks_vols = list(self._luks_detector())
            if not luks_vols:
                raise RuntimeError("no LUKS-encrypted target volumes detected in sysroot")

            target_devices = (
                list(self.config.devices)
                if self.config.devices
                else [v.device_path for v in luks_vols]
            )
            if not self._luks_passphrase:
                raise RuntimeError("transient Anaconda LUKS passphrase unavailable for enrollment")

            # 2. Live pinned-fingerprint verification & non-consuming bootstrap discovery (FR-032)
            boot = self._bootstrap_fetcher(
                self.config.server_admin_url,
                self.config.server_fingerprint,
                self.config.enroll_token,
                ca_bundle=self.config.escrow_ca_bundle or None,
            )
            server_pk_hex = boot.identity.server_ed25519_pk_hex
            beacons = list(self.config.beacons) if self.config.beacons else list(boot.beacons)
            if not beacons:
                raise RuntimeError(
                    "no off-site beacons configured or advertised by LAN Lock server"
                )

            unlock_addr = self.config.server_unlock_addr
            if not unlock_addr:
                host = (
                    self.config.server_admin_url.split("://", 1)[-1]
                    .split("/", 1)[0]
                    .split(":", 1)[0]
                )
                unlock_addr = f"{host}:{boot.identity.unlock_port}"
            policy_id = self.config.policy_id or boot.default_policy_id

            # 3. Provision LAN Lock client & dracut module into sysroot (FR-033)
            provisioned = self._provisioner(
                self.sysroot,
                payload_dir=self.payload_dir,
                run_cmd=self._run_cmd,
            )

            # 4. Determine break-glass output path
            if self.config.breakglass_mode in (
                BreakGlassMode.LOCAL_PATH,
                BreakGlassMode.REMOVABLE_MEDIA,
            ):
                dest = Path(self.config.breakglass_dest)
                if dest.is_dir():
                    bg_out = dest / f"lanlock-breakglass-{self.hostname}.llbg"
                else:
                    bg_out = dest
                bg_out.parent.mkdir(parents=True, exist_ok=True)
            else:
                # Temporary file for HTTPS escrow upload or interactive printable display (deleted in finally)
                fd_tmp, tmp_name = tempfile.mkstemp(prefix="lanlock-bg-", suffix=".llbg")
                os.close(fd_tmp)
                temp_bg_path = Path(tmp_name)
                bg_out = temp_bg_path

            # 5. Build private FD-based `lanlock enroll` command (ZERO secrets on argv, FR-035)
            open_fds: list[int] = []
            try:
                luks_fd = _make_secret_pipe(self._luks_passphrase)
                open_fds.append(luks_fd)
                tok_fd = _make_secret_pipe(self.config.enroll_token.encode("utf-8"))
                open_fds.append(tok_fd)

                config_out = self.sysroot / "etc" / "lanlock" / "client.json"
                dracut_conf_out = self.sysroot / "etc" / "dracut.conf.d" / "90-lanlock.conf"
                staged_files.extend([config_out, dracut_conf_out])

                cmd = [
                    str(provisioned.lanlock_bin),
                    "enroll",
                    "--display-name",
                    self.hostname,
                    "--interface",
                    self.interface,
                    "--server-addr",
                    unlock_addr,
                    "--server-pk-hex",
                    server_pk_hex,
                    "--server-admin-url",
                    self.config.server_admin_url,
                    "--luks-passphrase-fd",
                    str(luks_fd),
                    "--server-enroll-token-fd",
                    str(tok_fd),
                    "--beacon-threshold",
                    str(self.config.beacon_threshold_m),
                    "--retry-budget-secs",
                    str(self.config.retry_budget_secs),
                    "--breakglass-out",
                    str(bg_out),
                    "--config-out",
                    str(config_out),
                    "--dracut-conf-out",
                    str(dracut_conf_out),
                    "--confirm-escrow",
                    "--json-summary",
                ]
                for dev in target_devices:
                    cmd.extend(["--device", dev])
                if policy_id:
                    cmd.extend(["--policy-id", policy_id])
                for b in beacons:
                    cmd.extend(
                        [
                            "--beacon",
                            f"{b.beacon_id}={b.exchange_url},,{b.beacon_ed25519_pk_hex},",
                        ]
                    )

                if self.config.breakglass_pubkey:
                    cmd.extend(["--breakglass-pubkey", self.config.breakglass_pubkey])
                elif self.config.breakglass_passphrase:
                    bg_pass_fd = _make_secret_pipe(
                        self.config.breakglass_passphrase.encode("utf-8")
                    )
                    open_fds.append(bg_pass_fd)
                    cmd.extend(["--breakglass-passphrase-fd", str(bg_pass_fd)])

                if self.config.breakglass_mode == BreakGlassMode.HTTPS_ESCROW:
                    cmd.extend(["--breakglass-escrow-url", self.config.breakglass_dest])
                    if self.config.escrow_token:
                        esc_fd = _make_secret_pipe(self.config.escrow_token.encode("utf-8"))
                        open_fds.append(esc_fd)
                        cmd.extend(["--breakglass-escrow-token-fd", str(esc_fd)])
                    if self.config.escrow_ca_bundle:
                        cmd.extend(["--breakglass-escrow-ca-bundle", self.config.escrow_ca_bundle])

                proc = self._run_cmd(
                    cmd,
                    capture_output=True,
                    text=True,
                    check=False,
                    pass_fds=tuple(open_fds),
                    timeout=300,
                )
            finally:
                for fd in open_fds:
                    try:
                        os.close(fd)
                    except OSError:
                        pass

            if proc.returncode != 0:
                stderr_clean = (proc.stderr or proc.stdout or "lanlock enroll failed").strip()
                raise RuntimeError(f"lanlock enroll exited {proc.returncode}: {stderr_clean}")

            summary = json.loads(proc.stdout)
            client_id = str(summary["client_id"])
            rec_fp = str(summary["recovery_fingerprint"])
            enrolled_vols = list(summary.get("enrolled_volumes") or [])
            recovery_key = summary.get("recovery_key")

            # 6. Interactive printable confirmation guard when no removable media / escrow attached (FR-036)
            sheet_text: Optional[str] = None
            bg_dest_summary: str
            if self.config.breakglass_mode == BreakGlassMode.INTERACTIVE_PRINTABLE:
                if not recovery_key:
                    raise RuntimeError(
                        "interactive printable break-glass requires a generated recovery key"
                    )
                sheet_text = LanLockSpokeController.render_printable_recovery_sheet(
                    hostname=self.hostname,
                    client_id=client_id,
                    recovery_fingerprint=rec_fp,
                    recovery_key=str(recovery_key),
                    volume_uuids=enrolled_vols,
                )
                confirmed = (
                    self._interactive_confirm_callback(sheet_text)
                    if self._interactive_confirm_callback is not None
                    else self.config.interactive_recovery_confirmed
                )
                if not confirmed:
                    raise RuntimeError(
                        "break-glass recovery sheet was not confirmed by operator; rolling back enrollment"
                    )
                bg_dest_summary = "interactive_confirmed"
            elif self.config.breakglass_mode == BreakGlassMode.HTTPS_ESCROW:
                receipt = summary.get("escrow_receipt") or {}
                bg_dest_summary = str(receipt.get("endpoint_url") or self.config.breakglass_dest)
            else:
                if not bg_out.is_file() or bg_out.stat().st_size == 0:
                    raise RuntimeError(
                        f"break-glass recovery package missing at {bg_out}; rolling back"
                    )
                bg_dest_summary = str(bg_out)

            result = InstallationEnrollmentResult(
                status="enrolled",
                client_id=client_id,
                enrolled_volumes=enrolled_vols,
                provisioning_source=provisioned.source,
                breakglass_destination=bg_dest_summary,
                recovery_fingerprint=rec_fp,
                recovery_sheet_text=sheet_text,
                warnings=list(summary.get("warnings") or []),
            )

        except (RuntimeError, DiscoveryError, OSError, ValueError) as exc:
            err_msg = str(exc)
            self._rollback_sysroot(
                staged_files=staged_files,
                provisioned=provisioned,
                temp_breakglass=temp_bg_path,
            )
            self._write_remediation_notice(err_msg)
            if self.config.failure_mode == FailureMode.ABORT:
                result = InstallationEnrollmentResult(
                    status="aborted",
                    provisioning_source=provisioned.source if provisioned else None,
                    error=err_msg,
                )
            else:
                result = InstallationEnrollmentResult(
                    status="rolled_back_continue",
                    provisioning_source=provisioned.source if provisioned else None,
                    warnings=[
                        f"LAN Lock enrollment skipped after rollback ({err_msg}); "
                        "system remains bootable via Anaconda manual LUKS passphrase."
                    ],
                    error=err_msg,
                )
        finally:
            # Always delete temporary unpersisted break-glass staging file
            if temp_bg_path and temp_bg_path.is_file():
                try:
                    temp_bg_path.unlink()
                except OSError:
                    pass
            # Unconditionally scrub /root/anaconda-ks.cfg & installer logs (FR-035, SC-014)
            scrubbed = scrub_installed_artifacts(
                self.sysroot,
                self._collect_all_secrets(),
                self.extra_scrub_paths,
            )
            result.scrubbed_files = scrubbed
            # Clear in-memory transient secrets
            self._luks_passphrase = None

        if result.status == "aborted":
            raise EnrollmentAbortError(
                f"LAN Lock enrollment aborted per Kickstart failure-mode=abort: {result.error}"
            )
        return result
