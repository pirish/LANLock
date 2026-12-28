"""Integration tests for transactional enrollment, rollback safety, printable confirm & scrubbing (T021)."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from org_lanlock_enrollment.discovery import (
    BootstrapSnapshot,
    DiscoveredPolicy,
    DiscoveryError,
    ServerIdentitySnapshot,
)
from org_lanlock_enrollment.installer_task import EnrollmentAbortError, LanLockEnrollmentTask
from org_lanlock_enrollment.luks_probe import LuksVolumeRef
from org_lanlock_enrollment.model import (
    BeaconRef,
    BreakGlassMode,
    FailureMode,
    LanLockAddonConfig,
    format_fingerprint_short,
    format_server_fingerprint_sha256,
)
from org_lanlock_enrollment.payload import ProvisioningResult

SERVER_PK = "33" * 32
SERVER_FP = format_server_fingerprint_sha256(SERVER_PK)
BEACON_PK = "44" * 32
ENROLL_TOK = "55" * 32
LUKS_PASS = b"AnacondaManualLuksPass!2026"
ESCROW_TOK = "escrow-secret-token-777"
BG_PUBKEY = "LLBGPK1:" + "66" * 32


def _mock_bootstrap(*args, **kwargs) -> BootstrapSnapshot:
    return BootstrapSnapshot(
        identity=ServerIdentitySnapshot(
            server_ed25519_pk_hex=SERVER_PK,
            fingerprint_sha256=SERVER_FP,
            fingerprint_short=format_fingerprint_short(SERVER_FP),
            unlock_port=7443,
            protocol_version=1,
        ),
        default_policy_id="11111111-2222-4333-8444-555555555555",
        policies=[
            DiscoveredPolicy(
                policy_id="11111111-2222-4333-8444-555555555555",
                name="default",
                duress_mode="fail_closed_only",
                beacon_threshold_m=1,
                beacon_total_n=1,
            )
        ],
        beacons=[
            BeaconRef(
                beacon_id="b1",
                exchange_url="https://beacon.example.net/v1/exchange",
                beacon_ed25519_pk_hex=BEACON_PK,
            )
        ],
        token_id="tok-1",
        token_remaining_uses=2,
        token_expires_in_secs=900,
    )


def _make_provisioner(sysroot: Path):
    def _prov(sr: Path, **kwargs) -> ProvisioningResult:
        return ProvisioningResult(
            source="bundled_payload",
            lanlock_bin=sr / "usr/local/bin/lanlock",
            lanlock_client_bin=sr / "usr/local/bin/lanlock-client",
            dracut_module_dir=sr / "usr/lib/dracut/modules.d/90lanlock",
            installed_files=[],
        )

    return _prov


def _seed_sysroot_artifacts(sysroot: Path) -> tuple[Path, Path]:
    (sysroot / "root").mkdir(parents=True, exist_ok=True)
    (sysroot / "var/log/anaconda").mkdir(parents=True, exist_ok=True)
    ks = sysroot / "root/anaconda-ks.cfg"
    log = sysroot / "var/log/anaconda/anaconda.log"
    ks.write_text(
        f"%addon org_lanlock_enrollment\n  enroll-token={ENROLL_TOK}\n  escrow-token={ESCROW_TOK}\n%end\n",
        encoding="utf-8",
    )
    log.write_text(
        f"DEBUG enroll-token={ENROLL_TOK} pass={LUKS_PASS.decode()} Authorization: Bearer {ESCROW_TOK}\n",
        encoding="utf-8",
    )
    return ks, log


class InstallerTaskAndRollbackTests(unittest.TestCase):
    def test_nominal_https_escrow_enrollment_passes_secrets_via_fds_and_scrubs_artifacts(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            sysroot = Path(td)
            ks, log = _seed_sysroot_artifacts(sysroot)

            cfg = LanLockAddonConfig(
                enabled=True,
                server_admin_url="https://192.168.10.50:8443",
                server_unlock_addr="192.168.10.50:7443",
                server_fingerprint=SERVER_FP,
                fingerprint_confirmed=True,
                enroll_token=ENROLL_TOK,
                breakglass_mode=BreakGlassMode.HTTPS_ESCROW,
                breakglass_dest="https://escrow.internal.lan/uploads/",
                breakglass_pubkey=BG_PUBKEY,
                escrow_token=ESCROW_TOK,
            )

            captured_cmd: list[str] = []
            captured_fd_contents: dict[str, bytes] = {}

            def fake_run(cmd, **kwargs):
                captured_cmd.extend(cmd)
                # Verify ZERO secrets appear in argv!
                joined = " ".join(cmd)
                self.assertNotIn(ENROLL_TOK, joined)
                self.assertNotIn(LUKS_PASS.decode(), joined)
                self.assertNotIn(ESCROW_TOK, joined)

                # Read passed FDs just like `lanlock enroll` does via /proc/self/fd/<fd>
                for flag in (
                    "--luks-passphrase-fd",
                    "--server-enroll-token-fd",
                    "--breakglass-escrow-token-fd",
                ):
                    idx = cmd.index(flag)
                    fd = int(cmd[idx + 1])
                    captured_fd_contents[flag] = os.read(fd, 4096)

                # Stage config & dracut dropin as `lanlock enroll` would
                cfg_out = Path(cmd[cmd.index("--config-out") + 1])
                dracut_out = Path(cmd[cmd.index("--dracut-conf-out") + 1])
                cfg_out.parent.mkdir(parents=True, exist_ok=True)
                dracut_out.parent.mkdir(parents=True, exist_ok=True)
                cfg_out.write_text('{"client_id":"cid-ok"}', encoding="utf-8")
                dracut_out.write_text('add_dracutmodules+=" lanlock "\n', encoding="utf-8")

                summary = {
                    "client_id": "11111111-1111-4111-8111-111111111111",
                    "share_epoch": 1,
                    "recovery_fingerprint": "A1B2C3",
                    "enrolled_volumes": ["vol-uuid-1"],
                    "recovery_key": "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-1111-2222",
                    "escrow_receipt": {
                        "endpoint_url": "https://escrow.internal.lan/uploads/11111111.llbg",
                        "http_status": 201,
                    },
                    "warnings": [],
                }
                return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(summary), stderr="")

            task = LanLockEnrollmentTask(
                cfg,
                sysroot=sysroot,
                unattended=True,
                luks_passphrase=LUKS_PASS,
                luks_detector=lambda: [LuksVolumeRef("/dev/vda3", "vol-uuid-1")],
                bootstrap_fetcher=_mock_bootstrap,
                provisioner=_make_provisioner(sysroot),
                run_cmd=fake_run,
            )
            res = task.run()

            self.assertEqual(res.status, "enrolled")
            self.assertEqual(res.recovery_fingerprint, "A1B2C3")
            self.assertEqual(captured_fd_contents["--luks-passphrase-fd"], LUKS_PASS)
            self.assertEqual(captured_fd_contents["--server-enroll-token-fd"], ENROLL_TOK.encode())
            self.assertEqual(
                captured_fd_contents["--breakglass-escrow-token-fd"], ESCROW_TOK.encode()
            )
            self.assertIn("--breakglass-pubkey", captured_cmd)

            # Verify /root/anaconda-ks.cfg & installer logs have ZERO leaked secrets (SC-014)
            for p in (ks, log):
                txt = p.read_text(encoding="utf-8")
                self.assertNotIn(ENROLL_TOK, txt)
                self.assertNotIn(ESCROW_TOK, txt)
                self.assertNotIn(LUKS_PASS.decode(), txt)

    def test_failure_rollback_continue_with_manual_luks_and_abort_modes(self) -> None:
        failure_cases = [
            (
                "unreachable_server",
                lambda *a, **k: (_ for _ in ()).throw(DiscoveryError("server unreachable")),
                None,
            ),
            (
                "fingerprint_mismatch",
                lambda *a, **k: (_ for _ in ()).throw(
                    DiscoveryError("server fingerprint mismatch")
                ),
                None,
            ),
            (
                "initramfs_or_escrow_error",
                _mock_bootstrap,
                lambda cmd, **kw: (
                    (
                        Path(cmd[cmd.index("--config-out") + 1]).parent.mkdir(
                            parents=True, exist_ok=True
                        )
                    ),
                    Path(cmd[cmd.index("--config-out") + 1]).write_text("partial"),
                    subprocess.CompletedProcess(cmd, 1, stdout="", stderr="dracut rebuild failed"),
                )[-1],
            ),
        ]

        for label, boot_fn, run_fn in failure_cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as td:
                    sysroot = Path(td)
                    ks, log = _seed_sysroot_artifacts(sysroot)

                    cfg = LanLockAddonConfig(
                        enabled=True,
                        server_admin_url="https://192.168.10.50:8443",
                        server_fingerprint=SERVER_FP,
                        fingerprint_confirmed=True,
                        enroll_token=ENROLL_TOK,
                        breakglass_mode=BreakGlassMode.LOCAL_PATH,
                        breakglass_dest=str(sysroot / "usb/bg.llbg"),
                        failure_mode=FailureMode.CONTINUE_WITH_MANUAL_LUKS,
                    )
                    task = LanLockEnrollmentTask(
                        cfg,
                        sysroot=sysroot,
                        unattended=True,
                        luks_passphrase=LUKS_PASS,
                        luks_detector=lambda: [LuksVolumeRef("/dev/vda3", "vol-uuid-1")],
                        bootstrap_fetcher=boot_fn,
                        provisioner=_make_provisioner(sysroot),
                        run_cmd=run_fn
                        or (
                            lambda cmd, **kw: subprocess.CompletedProcess(
                                cmd, 0, stdout="{}", stderr=""
                            )
                        ),
                    )
                    res = task.run()
                    self.assertEqual(res.status, "rolled_back_continue")
                    self.assertFalse((sysroot / "etc/lanlock/client.json").exists())
                    self.assertFalse((sysroot / "etc/dracut.conf.d/90-lanlock.conf").exists())
                    self.assertTrue((sysroot / "etc/motd.d/90-lanlock-remediation").is_file())
                    # Scrubbing MUST still run on failure! (SC-014)
                    self.assertNotIn(ENROLL_TOK, ks.read_text(encoding="utf-8"))
                    self.assertNotIn(LUKS_PASS.decode(), log.read_text(encoding="utf-8"))

        # Verify `abort` failure mode raises EnrollmentAbortError while still rolling back & scrubbing
        with tempfile.TemporaryDirectory() as td:
            sysroot = Path(td)
            ks, log = _seed_sysroot_artifacts(sysroot)
            cfg = LanLockAddonConfig(
                enabled=True,
                server_admin_url="https://192.168.10.50:8443",
                server_fingerprint=SERVER_FP,
                fingerprint_confirmed=True,
                enroll_token=ENROLL_TOK,
                breakglass_mode=BreakGlassMode.LOCAL_PATH,
                breakglass_dest=str(sysroot / "usb/bg.llbg"),
                failure_mode=FailureMode.ABORT,
            )
            task = LanLockEnrollmentTask(
                cfg,
                sysroot=sysroot,
                unattended=True,
                luks_passphrase=LUKS_PASS,
                luks_detector=lambda: [LuksVolumeRef("/dev/vda3", "vol-uuid-1")],
                bootstrap_fetcher=lambda *a, **k: (_ for _ in ()).throw(
                    DiscoveryError("expired token 401")
                ),
                provisioner=_make_provisioner(sysroot),
            )
            with self.assertRaises(EnrollmentAbortError):
                task.run()
            self.assertNotIn(ENROLL_TOK, ks.read_text(encoding="utf-8"))
            self.assertNotIn(LUKS_PASS.decode(), log.read_text(encoding="utf-8"))

    def test_interactive_media_free_printable_recovery_refuses_silent_discard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sysroot = Path(td)
            _seed_sysroot_artifacts(sysroot)

            def fake_enroll(cmd, **kw):
                summary = {
                    "client_id": "22222222-2222-4222-8222-222222222222",
                    "share_epoch": 1,
                    "recovery_fingerprint": "DEADBEEF"[:6],
                    "enrolled_volumes": ["vol-uuid-root"],
                    "recovery_key": "1234-5678-ABCD-EFGH",
                    "warnings": [],
                }
                return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(summary), stderr="")

            cfg = LanLockAddonConfig(
                enabled=True,
                server_admin_url="https://192.168.10.50:8443",
                server_fingerprint=SERVER_FP,
                fingerprint_confirmed=True,
                enroll_token=ENROLL_TOK,
                breakglass_mode=BreakGlassMode.INTERACTIVE_PRINTABLE,
                failure_mode=FailureMode.CONTINUE_WITH_MANUAL_LUKS,
            )

            # 1. Operator cancels confirmation -> rolled back (never silently discards break-glass, SC-015)
            task_reject = LanLockEnrollmentTask(
                cfg,
                sysroot=sysroot,
                unattended=False,
                luks_passphrase=LUKS_PASS,
                luks_detector=lambda: [LuksVolumeRef("/dev/vda3", "vol-uuid-root")],
                bootstrap_fetcher=_mock_bootstrap,
                provisioner=_make_provisioner(sysroot),
                run_cmd=fake_enroll,
                interactive_confirm_callback=lambda sheet: False,
            )
            res_reject = task_reject.run()
            self.assertEqual(res_reject.status, "rolled_back_continue")
            self.assertIn("not confirmed", res_reject.error or "")

            # 2. Operator reviews recovery sheet and confirms -> enrolled cleanly
            seen_sheets: list[str] = []

            def accept_sheet(sheet: str) -> bool:
                seen_sheets.append(sheet)
                return "1234-5678-ABCD-EFGH" in sheet

            task_ok = LanLockEnrollmentTask(
                cfg,
                sysroot=sysroot,
                unattended=False,
                luks_passphrase=LUKS_PASS,
                luks_detector=lambda: [LuksVolumeRef("/dev/vda3", "vol-uuid-root")],
                bootstrap_fetcher=_mock_bootstrap,
                provisioner=_make_provisioner(sysroot),
                run_cmd=fake_enroll,
                interactive_confirm_callback=accept_sheet,
            )
            res_ok = task_ok.run()
            self.assertEqual(res_ok.status, "enrolled")
            self.assertEqual(res_ok.breakglass_destination, "interactive_confirmed")
            self.assertEqual(len(seen_sheets), 1)


if __name__ == "__main__":
    unittest.main()
