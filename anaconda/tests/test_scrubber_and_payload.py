"""Unit tests for deterministic secret scrubbing (I3) and hybrid client provisioning (T020)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from org_lanlock_enrollment.payload import ProvisioningError, provision_lanlock_client
from org_lanlock_enrollment.scrubber import REDACTED_MARKER, scrub_installed_artifacts, scrub_text


class ScrubberAndPayloadTests(unittest.TestCase):
    def test_scrubber_redacts_bare_and_dashed_keys_descriptors_bearer_and_exact_secrets(
        self,
    ) -> None:
        raw_token = "a1" * 32
        raw_desc = "LLDESC1:eyJ2IjoxLCJlbnJvbGxfdG9rZW4iOiJhMWExIn0"
        raw_pass = "SuperSecret-LUKS-Passphrase-99!"
        raw_bg_pass = "VaultPass-42"
        raw_esc_tok = "escrow-bearer-998877"

        sample = (
            "%addon org_lanlock_enrollment\n"
            f"    enroll-token={raw_token}\n"
            f"    descriptor={raw_desc}\n"
            f"    breakglass-passphrase={raw_bg_pass}\n"
            f"    escrow-token={raw_esc_tok}\n"
            "%end\n"
            f"CMD: lanlock enroll --enroll-token={raw_token} --breakglass-passphrase {raw_bg_pass}\n"
            f"HTTP: Authorization: Bearer {raw_esc_tok}\n"
            f"LOG: transient passphrase was {raw_pass}\n"
        )
        scrubbed = scrub_text(
            sample,
            exact_secrets=[raw_token, raw_desc, raw_pass, raw_bg_pass, raw_esc_tok],
        )
        for secret in (raw_token, raw_desc, raw_pass, raw_bg_pass, raw_esc_tok):
            self.assertNotIn(secret, scrubbed)
        self.assertIn(REDACTED_MARKER, scrubbed)

        # Also test structural redaction even when exact_secrets is empty (e.g. post-crash scrub)
        struct_scrubbed = scrub_text(sample, exact_secrets=[])
        self.assertNotIn(raw_token, struct_scrubbed)
        self.assertNotIn(raw_desc, struct_scrubbed)
        self.assertNotIn(raw_bg_pass, struct_scrubbed)
        self.assertNotIn(raw_esc_tok, struct_scrubbed)

    def test_scrub_installed_artifacts_cleans_ks_and_anaconda_logs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sysroot = Path(td)
            (sysroot / "root").mkdir(parents=True)
            (sysroot / "var/log/anaconda").mkdir(parents=True)
            ks = sysroot / "root/anaconda-ks.cfg"
            prog_log = sysroot / "var/log/anaconda/program.log"

            tok = "bc" * 32
            ks.write_text(
                f"%addon org_lanlock_enrollment\n  enroll-token={tok}\n%end\n", encoding="utf-8"
            )
            prog_log.write_text(f"INFO Authorization: Bearer {tok}\n", encoding="utf-8")

            scrubbed_files = scrub_installed_artifacts(sysroot, exact_secrets=[tok])
            self.assertEqual(len(scrubbed_files), 2)
            self.assertNotIn(tok, ks.read_text(encoding="utf-8"))
            self.assertNotIn(tok, prog_log.read_text(encoding="utf-8"))

    def test_hybrid_provisioning_rpm_first_bundled_fallback_and_sha256_tamper_rejection(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            payload = root / "payload"
            (payload / "bin").mkdir(parents=True)
            (payload / "dracut/90lanlock").mkdir(parents=True)
            (payload / "bin/lanlock").write_bytes(b"#!/bin/sh\necho lanlock\n")
            (payload / "bin/lanlock-client").write_bytes(b"#!/bin/sh\necho client\n")
            (payload / "dracut/90lanlock/module-setup.sh").write_bytes(b"#!/bin/sh\n")

            manifest = {
                "bin/lanlock": hashlib.sha256((payload / "bin/lanlock").read_bytes()).hexdigest(),
                "bin/lanlock-client": hashlib.sha256(
                    (payload / "bin/lanlock-client").read_bytes()
                ).hexdigest(),
                "dracut/90lanlock/module-setup.sh": hashlib.sha256(
                    (payload / "dracut/90lanlock/module-setup.sh").read_bytes()
                ).hexdigest(),
            }
            (payload / "sha256-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

            # 1. DNF unavailable -> falls back cleanly to SHA-256 verified bundled payload
            sysroot_fb = root / "sysroot_fb"
            sysroot_fb.mkdir()

            def dnf_fail(cmd, **kwargs):
                return subprocess.CompletedProcess(cmd, returncode=1, stdout="", stderr="no repo")

            res = provision_lanlock_client(sysroot_fb, payload_dir=payload, run_cmd=dnf_fail)
            self.assertEqual(res.source, "bundled_payload")
            self.assertTrue((sysroot_fb / "usr/local/bin/lanlock").is_file())
            self.assertTrue(
                (sysroot_fb / "usr/lib/dracut/modules.d/90lanlock/module-setup.sh").is_file()
            )

            # 2. Preinstalled detection on second run
            res_pre = provision_lanlock_client(sysroot_fb, payload_dir=payload, run_cmd=dnf_fail)
            self.assertEqual(res_pre.source, "preinstalled")

            # 3. RPM repo succeeds when DNF installs into /usr/bin
            sysroot_rpm = root / "sysroot_rpm"
            sysroot_rpm.mkdir()

            def dnf_ok(cmd, **kwargs):
                (sysroot_rpm / "usr/bin").mkdir(parents=True, exist_ok=True)
                (sysroot_rpm / "usr/lib/dracut/modules.d/90lanlock").mkdir(
                    parents=True, exist_ok=True
                )
                (sysroot_rpm / "usr/bin/lanlock").write_bytes(b"rpm-lanlock")
                (sysroot_rpm / "usr/bin/lanlock-client").write_bytes(b"rpm-client")
                (sysroot_rpm / "usr/lib/dracut/modules.d/90lanlock/module-setup.sh").write_bytes(
                    b"rpm"
                )
                return subprocess.CompletedProcess(cmd, returncode=0, stdout="ok", stderr="")

            res_rpm = provision_lanlock_client(sysroot_rpm, payload_dir=payload, run_cmd=dnf_ok)
            self.assertEqual(res_rpm.source, "rpm_repo")

            # 4. Tampered bundled payload is rejected on SHA-256 mismatch
            (payload / "bin/lanlock").write_bytes(b"TAMPERED!")
            sysroot_bad = root / "sysroot_bad"
            sysroot_bad.mkdir()
            with self.assertRaises(ProvisioningError):
                provision_lanlock_client(sysroot_bad, payload_dir=payload, run_cmd=dnf_fail)


if __name__ == "__main__":
    unittest.main()
