"""Tests for %addon org_lanlock_enrollment Kickstart parsing, validation & scrubbing (T025)."""

from __future__ import annotations

import unittest

from org_lanlock_enrollment.kickstart import (
    KickstartParseError,
    generate_kickstart_addon,
    parse_kickstart_addon,
)
from org_lanlock_enrollment.model import (
    BreakGlassMode,
    EnrollmentDescriptor,
    FailureMode,
    format_server_fingerprint_sha256,
)
from org_lanlock_enrollment.service.lanlock_service import LanLockServiceCore

SERVER_PK = "aa" * 32
SERVER_FP = format_server_fingerprint_sha256(SERVER_PK)
BEACON_PK = "bb" * 32
ENROLL_TOK = "cc" * 32
BG_PUBKEY = "LLBGPK1:" + "dd" * 32


class KickstartAndModelTests(unittest.TestCase):
    def test_valid_kickstart_defaults_failure_mode_and_redacts_secrets_on_serialize(self) -> None:
        lines = [
            "enabled",
            "server-admin-url=https://192.168.10.50:8443",
            "server-unlock-addr=192.168.10.50:7443",
            f"server-fingerprint={SERVER_FP}",
            f"enroll-token={ENROLL_TOK}",
            f"beacon=primary,https://beacon.example.net/v1/exchange,{BEACON_PK}",
            "breakglass-mode=https_escrow",
            "breakglass-dest=https://escrow.internal.lan/lanlock/uploads/",
            f"breakglass-pubkey={BG_PUBKEY}",
            "escrow-token=super-secret-escrow-bearer",
        ]
        cfg = parse_kickstart_addon(lines)
        self.assertTrue(cfg.enabled)
        # Omitted failure-mode defaults safely to continue_with_manual_luks (Q3 / FR-034)
        self.assertEqual(cfg.failure_mode, FailureMode.CONTINUE_WITH_MANUAL_LUKS)
        self.assertEqual(cfg.breakglass_mode, BreakGlassMode.HTTPS_ESCROW)
        self.assertEqual(cfg.breakglass_pubkey, BG_PUBKEY)

        serialized = generate_kickstart_addon(cfg)
        self.assertIn("%addon org_lanlock_enrollment", serialized)
        self.assertIn(f"server-fingerprint={SERVER_FP}", serialized)
        self.assertIn(f"breakglass-pubkey={BG_PUBKEY}", serialized)
        # Zero sensitive tokens or passphrases in generated /root/anaconda-ks.cfg (FR-035)
        self.assertNotIn(ENROLL_TOK, serialized)
        self.assertNotIn("super-secret-escrow-bearer", serialized)
        self.assertNotIn("enroll-token", serialized)
        self.assertNotIn("escrow-token", serialized)

    def test_kickstart_with_lldesc1_descriptor_and_abort_mode(self) -> None:
        desc = EnrollmentDescriptor(
            v=1,
            server_admin_url="https://192.168.10.50:8443",
            server_unlock_addr="192.168.10.50:7443",
            server_pk_hex=SERVER_PK,
            server_fp_sha256=SERVER_FP,
            enroll_token=ENROLL_TOK,
        ).encode()

        svc = LanLockServiceCore()
        svc.process_kickstart_lines(
            [
                f"descriptor={desc}",
                "breakglass-mode=local_path",
                "breakglass-dest=/mnt/usb-escrow/host.llbg",
                "breakglass-passphrase=archive-secret-pass",
                "failure-mode=abort",
            ]
        )
        self.assertTrue(svc.unattended_mode)
        self.assertEqual(svc.config.failure_mode, FailureMode.ABORT)
        out_ks = svc.generate_kickstart_section()
        self.assertNotIn("LLDESC1:", out_ks)
        self.assertNotIn(ENROLL_TOK, out_ks)
        self.assertNotIn("archive-secret-pass", out_ks)
        self.assertIn("failure-mode=abort", out_ks)

    def test_kickstart_rejects_unsafe_or_missing_required_fields(self) -> None:
        # 1. Missing pinned fingerprint (blind TOFU forbidden, FR-032)
        with self.assertRaises(KickstartParseError):
            parse_kickstart_addon(
                [
                    "enabled",
                    "server-admin-url=https://192.168.10.50:8443",
                    f"enroll-token={ENROLL_TOK}",
                    "breakglass-mode=local_path",
                    "breakglass-dest=/mnt/usb/bg.llbg",
                ]
            )

        # 2. Unattended interactive_printable forbidden (FR-036)
        with self.assertRaises(KickstartParseError):
            parse_kickstart_addon(
                [
                    "enabled",
                    "server-admin-url=https://192.168.10.50:8443",
                    f"server-fingerprint={SERVER_FP}",
                    f"enroll-token={ENROLL_TOK}",
                    "breakglass-mode=interactive_printable",
                ]
            )

        # 3. Plaintext HTTP escrow forbidden (FR-036)
        with self.assertRaises(KickstartParseError):
            parse_kickstart_addon(
                [
                    "enabled",
                    "server-admin-url=https://192.168.10.50:8443",
                    f"server-fingerprint={SERVER_FP}",
                    f"enroll-token={ENROLL_TOK}",
                    "breakglass-mode=https_escrow",
                    "breakglass-dest=http://escrow.internal.lan/upload",
                    f"breakglass-pubkey={BG_PUBKEY}",
                ]
            )

        # 4. HTTPS escrow without pubkey or passphrase forbidden (no unencrypted remote upload)
        with self.assertRaises(KickstartParseError):
            parse_kickstart_addon(
                [
                    "enabled",
                    "server-admin-url=https://192.168.10.50:8443",
                    f"server-fingerprint={SERVER_FP}",
                    f"enroll-token={ENROLL_TOK}",
                    "breakglass-mode=https_escrow",
                    "breakglass-dest=https://escrow.internal.lan/upload",
                ]
            )

        # 5. Unknown failure-mode rejected immediately
        with self.assertRaises(KickstartParseError):
            parse_kickstart_addon(
                [
                    "enabled",
                    "server-admin-url=https://192.168.10.50:8443",
                    f"server-fingerprint={SERVER_FP}",
                    f"enroll-token={ENROLL_TOK}",
                    "breakglass-mode=local_path",
                    "breakglass-dest=/mnt/usb/bg.llbg",
                    "failure-mode=ignore_and_pray",
                ]
            )


if __name__ == "__main__":
    unittest.main()
