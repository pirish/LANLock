"""Tests for server discovery (anti-TOFU), LUKS/network guards, and GUI/TUI spoke parity (T017)."""

from __future__ import annotations

import http.server
import json
import threading
import unittest

from org_lanlock_enrollment.discovery import (
    DiscoveryError,
    fetch_bootstrap,
    fetch_server_identity,
    verify_pinned_server_identity,
)
from org_lanlock_enrollment.gui.spokes.lanlock_spoke import LanLockSpokeController
from org_lanlock_enrollment.luks_probe import LuksVolumeRef
from org_lanlock_enrollment.model import (
    BreakGlassMode,
    EnrollmentDescriptor,
    format_fingerprint_short,
    format_server_fingerprint_sha256,
)
from org_lanlock_enrollment.tui.spokes.lanlock_spoke import LanLockTUIView

SERVER_PK_HEX = "11" * 32
BEACON_PK_HEX = "22" * 32
ENROLL_TOKEN = "ab" * 32
POLICY_ID = "12345678-1234-4123-8123-123456789abc"


class _MockServerHandler(http.server.BaseHTTPRequestHandler):
    token_uses = 3

    def log_message(self, format, *args):  # noqa: A002
        pass

    def do_GET(self):  # noqa: N802
        fp = format_server_fingerprint_sha256(SERVER_PK_HEX)
        ident = {
            "server_ed25519_pk_hex": SERVER_PK_HEX,
            "fingerprint_sha256": fp,
            "fingerprint_short": format_fingerprint_short(fp),
            "unlock_port": 7443,
            "protocol_version": 1,
        }
        if self.path == "/v1/admin/identity":
            body = json.dumps(ident).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == "/v1/admin/bootstrap":
            auth = self.headers.get("Authorization", "")
            if auth != f"Bearer {ENROLL_TOKEN}":
                self.send_response(401)
                self.end_headers()
                return
            payload = {
                "identity": ident,
                "default_policy_id": POLICY_ID,
                "policies": [
                    {
                        "policy_id": POLICY_ID,
                        "name": "homelab-default",
                        "duress_mode": "fail_closed_only",
                        "beacon_threshold_m": 1,
                        "beacon_total_n": 1,
                    }
                ],
                "beacons": [
                    {
                        "beacon_id": "primary",
                        "exchange_url": "https://beacon.example.net/v1/exchange",
                        "beacon_ed25519_pk_hex": BEACON_PK_HEX,
                    }
                ],
                "token_id": "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                "token_remaining_uses": self.__class__.token_uses,
                "token_expires_in_secs": 880,
            }
            body = json.dumps(payload).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return

        self.send_response(404)
        self.end_headers()


class DiscoveryAndSpokesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockServerHandler)
        cls.port = cls.httpd.server_address[1]
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def test_anti_tofu_identity_and_non_consuming_bootstrap(self) -> None:
        ident = fetch_server_identity(self.base_url)
        self.assertEqual(ident.server_ed25519_pk_hex, SERVER_PK_HEX)
        self.assertTrue(ident.fingerprint_sha256.startswith("SHA256:"))

        # Empty fingerprint rejected (zero blind TOFU)
        with self.assertRaises(DiscoveryError):
            verify_pinned_server_identity(self.base_url, "")

        # Wrong fingerprint rejected
        with self.assertRaises(DiscoveryError):
            verify_pinned_server_identity(self.base_url, "SHA256:" + "00" * 32)

        # Correct fingerprint succeeds & non-consuming bootstrap returns beacons/policies
        boot1 = fetch_bootstrap(self.base_url, ident.fingerprint_sha256, ENROLL_TOKEN)
        boot2 = fetch_bootstrap(self.base_url, ident.fingerprint_sha256, ENROLL_TOKEN)
        self.assertEqual(boot1.token_remaining_uses, 3)
        self.assertEqual(boot2.token_remaining_uses, 3)
        self.assertEqual(len(boot1.beacons), 1)
        self.assertEqual(boot1.default_policy_id, POLICY_ID)

        # Wrong token rejected with 401
        with self.assertRaises(DiscoveryError):
            fetch_bootstrap(self.base_url, ident.fingerprint_sha256, "ff" * 32)

    def test_luks_absent_guard_and_network_offline_guard(self) -> None:
        # 1. No LUKS configured -> spoke inactive in both GUI controller and TUI view
        ctrl_no_luks = LanLockSpokeController(
            luks_detector=lambda: [],
            network_checker=lambda: True,
        )
        self.assertFalse(ctrl_no_luks.is_sensitive)
        self.assertIn("LUKS", ctrl_no_luks.hub_status)
        self.assertFalse(ctrl_no_luks.set_enabled(True))
        tui_no_luks = LanLockTUIView(ctrl_no_luks).render_menu()
        self.assertIn("NOT enabled in Storage", tui_no_luks)

        # 2. LUKS present, network offline -> warns clearly before connectivity test (U1)
        vols = [LuksVolumeRef("/dev/vda3", "11111111-2222-3333-4444-555555555555")]
        ctrl_offline = LanLockSpokeController(
            luks_detector=lambda: vols,
            network_checker=lambda: False,
        )
        self.assertTrue(ctrl_offline.is_sensitive)
        self.assertTrue(ctrl_offline.set_enabled(True))
        self.assertIn("Network offline", ctrl_offline.hub_status)
        ok, _, msg = ctrl_offline.fetch_identity_for_confirmation(self.base_url)
        self.assertFalse(ok)
        self.assertIn("Network is offline", msg)
        tui_offline = LanLockTUIView(ctrl_offline).render_menu()
        self.assertIn("WARNING: Network is offline", tui_offline)

    def test_descriptor_import_explicit_confirm_and_printable_recovery_gate(self) -> None:
        vols = [LuksVolumeRef("/dev/vda3", "11111111-2222-3333-4444-555555555555")]
        ctrl = LanLockSpokeController(
            luks_detector=lambda: vols,
            network_checker=lambda: True,
        )

        # Manual inspect without explicit confirm refuses blind TOFU
        ok, ident, _ = ctrl.fetch_identity_for_confirmation(self.base_url)
        self.assertTrue(ok)
        self.assertIsNotNone(ident)
        self.assertFalse(ctrl.config.fingerprint_confirmed)
        ok_conf, _ = ctrl.confirm_inspected_fingerprint(False)
        self.assertFalse(ok_conf)

        # Import LLDESC1 descriptor -> pins fingerprint + discovers beacons/policies
        fp = format_server_fingerprint_sha256(SERVER_PK_HEX)
        desc = EnrollmentDescriptor(
            v=1,
            server_admin_url=self.base_url,
            server_unlock_addr="127.0.0.1:7443",
            server_pk_hex=SERVER_PK_HEX,
            server_fp_sha256=fp,
            enroll_token=ENROLL_TOKEN,
            policy_id=POLICY_ID,
        ).encode()
        ok_imp, _ = ctrl.import_descriptor(desc)
        self.assertTrue(ok_imp)
        self.assertTrue(ctrl.config.fingerprint_confirmed)

        ok_disc, boot, _ = ctrl.test_and_discover()
        self.assertTrue(ok_disc)
        self.assertIsNotNone(boot)
        self.assertEqual(len(ctrl.config.beacons), 1)
        self.assertEqual(ctrl.config.policy_id, POLICY_ID)

        # Without removable media, printable recovery blocks completion until explicitly confirmed
        ctrl.confirm_interactive_printable_recovery(False)
        self.assertEqual(ctrl.config.breakglass_mode, BreakGlassMode.INTERACTIVE_PRINTABLE)
        self.assertFalse(ctrl.is_completed)
        sheet = ctrl.render_printable_recovery_sheet(
            hostname="rhel9-test",
            client_id="cid-1",
            recovery_fingerprint="A1B2C3",
            recovery_key="ABCD-EFGH-1234-5678",
            volume_uuids=["11111111-2222-3333-4444-555555555555"],
        )
        self.assertIn("ABCD-EFGH-1234-5678", sheet)
        self.assertIn("cryptsetup open", sheet)

        ctrl.confirm_interactive_printable_recovery(True)
        self.assertTrue(ctrl.is_completed)
        tui_ready = LanLockTUIView(ctrl).render_menu()
        self.assertIn("CONFIRMED", tui_ready)
        self.assertIn("Confirm Printable Recovery Recorded: YES", tui_ready)


if __name__ == "__main__":
    unittest.main()
