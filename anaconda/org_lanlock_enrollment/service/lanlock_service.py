"""Anaconda Modular D-Bus Service (`org.fedoraproject.Anaconda.Addons.LanLock`, FR-031).

Implements both a standalone testable `LanLockServiceCore` and (when `pyanaconda.modules` /
`dasbus` are installed inside the live RHEL 9+/Fedora installer) the native D-Bus
`KickstartModule` wrapper.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from .. import DBUS_OBJECT_PATH, DBUS_SERVICE
from ..discovery import DiscoveryError, fetch_bootstrap
from ..model import LanLockAddonConfig


class LanLockServiceCore:
    """Pure-Python service core backing the Anaconda Modular D-Bus addon."""

    service_name = DBUS_SERVICE
    object_path = DBUS_OBJECT_PATH

    def __init__(self, config: Optional[LanLockAddonConfig] = None) -> None:
        self.config = config or LanLockAddonConfig()
        self.unattended_mode: bool = False

    def import_descriptor(self, raw_descriptor: str) -> tuple[bool, str]:
        try:
            desc = self.config.apply_descriptor(raw_descriptor)
            return True, f"Imported descriptor for {desc.server_admin_url}"
        except ValueError as exc:
            return False, str(exc)

    def test_and_discover(self, ca_bundle: Optional[str] = None) -> tuple[bool, str]:
        if not self.config.fingerprint_confirmed or not self.config.server_fingerprint.strip():
            return False, json.dumps(
                {"error": "pinned server fingerprint must be explicitly verified before connecting"}
            )
        try:
            boot = fetch_bootstrap(
                self.config.server_admin_url,
                self.config.server_fingerprint,
                self.config.enroll_token,
                ca_bundle=ca_bundle,
            )
            self.config.server_pk_hex = boot.identity.server_ed25519_pk_hex
            if boot.beacons and not self.config.beacons:
                self.config.beacons = list(boot.beacons)
            if not self.config.policy_id and boot.default_policy_id:
                self.config.policy_id = boot.default_policy_id
            return True, json.dumps(
                {
                    "fingerprint_sha256": boot.identity.fingerprint_sha256,
                    "fingerprint_short": boot.identity.fingerprint_short,
                    "default_policy_id": boot.default_policy_id,
                    "policy_count": len(boot.policies),
                    "beacon_count": len(boot.beacons),
                    "token_remaining_uses": boot.token_remaining_uses,
                }
            )
        except DiscoveryError as exc:
            return False, json.dumps({"error": str(exc)})

    def process_kickstart_lines(self, lines: list[str]) -> None:
        from ..kickstart import parse_kickstart_addon

        self.config = parse_kickstart_addon(lines)
        self.unattended_mode = True

    def generate_kickstart_section(self) -> str:
        from ..kickstart import generate_kickstart_addon

        return generate_kickstart_addon(self.config)

    def build_install_task(
        self,
        *,
        sysroot: Path = Path("/mnt/sysroot"),
        luks_passphrase: Optional[bytes] = None,
    ):
        from ..installer_task import LanLockEnrollmentTask

        return LanLockEnrollmentTask(
            config=self.config,
            sysroot=sysroot,
            unattended=self.unattended_mode,
            luks_passphrase=luks_passphrase,
        )


def run_dbus_service() -> None:
    """Entry point invoked by Anaconda's `/usr/libexec/anaconda/start-module`."""
    try:
        from pyanaconda.modules.common.base import KickstartBaseModule  # type: ignore
    except ImportError as exc:
        raise RuntimeError(
            "pyanaconda.modules is only available inside a live RHEL/Fedora Anaconda environment"
        ) from exc

    class LanLockAnacondaModule(KickstartBaseModule):  # pragma: no cover
        def __init__(self) -> None:
            super().__init__()
            self._core = LanLockServiceCore()

        def process_kickstart(self, data) -> None:
            addon = getattr(data.addons, "org_lanlock_enrollment", None)
            if addon is not None and getattr(addon, "lines", None):
                self._core.process_kickstart_lines(list(addon.lines))

        def setup_kickstart(self, data) -> None:
            addon = getattr(data.addons, "org_lanlock_enrollment", None)
            if addon is not None:
                addon.serialized_override = self._core.generate_kickstart_section()

        def install_with_tasks(self):
            return [self._core.build_install_task()]

    module = LanLockAnacondaModule()
    module.run()
